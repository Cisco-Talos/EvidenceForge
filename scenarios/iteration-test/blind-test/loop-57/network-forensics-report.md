# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 81  
**Synthetic-Confidence Score:** 69

## Executive Summary

The six-hour network export reproduces several production behaviors, including separate proxy legs, DNS cache aging, direction-specific TCP accounting, and TLS 1.2 certificate visibility. The strongest evidence of synthesis is in how sources render the same traffic. Every firewall ICMP connection repeats the echo type and code in fields intended for sequence and identifier values, while several endpoint records report a TCP failure before the last observed SYN on the same tuple. The evidence supports a synthetic verdict while leaving room for collection or export transformations to explain some findings.

## Evidence For Synthetic

- [schema_or_format] All 305 ICMP builds and 305 teardowns in `fw-perimeter/cisco_asa.log` use the suffixes `faddr/8 gaddr/0 laddr/0` across 269 distinct address triplets. ASA message 302020 uses the foreign-address suffix for the ICMP sequence and the global and local suffixes for the identifier. At 13:07:04 UTC, firewall line 167 uses `10.10.3.10/8`, `10.10.2.11/0`, and `10.10.2.11/0`. For the same echo exchange, `zeek-dmz/conn.json:80`, UID `CxYjjzO6GwTOSlsHFj`, correctly presents `8/0` as the ICMP type and code. The constant firewall values across inbound and outbound sources look like a type/code pair carried into fields with different meanings. Selective normalization of ICMP identifiers in the export could also produce this pattern.
- [contract_gap] Eight of ten source-host `rsyslogd` records with `FLOW CONNECT` and `outcome=failure` timestamp the failure 0.35–2.27 seconds before the last observed SYN on the same TCP/514 tuple. For `DB-PROD-01.meridianhcs.local/ecar.json:51`, failure is timestamped 13:26:55.834 UTC. Both `zeek-core/conn.json:869` and `zeek-db/conn.json:19` report three originator packets, zero replies, and history `S`, with the last SYN at approximately 13:26:58.053 and 13:26:58.108 respectively. This is a lifecycle discrepancy if the eCAR timestamp denotes when the source learned the final outcome. An exporter stamping the attempt's start and enriching it with the final outcome later, or a source-clock difference, would reduce the finding's weight.
- [distribution_texture] For 63 exact five-tuple Snort-to-Zeek joins at core and 75 at perimeter, the alert timestamp falls 229–320 ms and 218–306 ms after the respective Zeek flow start, with medians of 251 and 248 ms. The same band covers submillisecond DNS, HTTP user-agent signatures, TLS fingerprints, and scan alerts. For example, `snort-core/snort_alert.log:1` timestamps a DNS query alert at 13:15:13.728915, 242 ms after the start of the matching 0.829 ms exchange in `zeek-core/conn.json:492`. Common timestamp processing or independent sensor clock offsets could explain the band, so its regularity carries less weight than the firewall field issue.
- [environment_or_collection_plausibility] In `zeek-dmz/dns.json`, 31 proxy-origin NXDOMAIN responses cover a small repeated set of discovery and stale infrastructure labels, including 8 ISATAP variants, 14 WPAD variants, 5 `printer01` queries, and 4 `oldserver` queries. All 31 match UDP/53 tuples owned by `/usr/lib/systemd/systemd-resolved` on `PROXY-01`. At 13:09:11.894 UTC, `zeek-dmz/dns.json:24` records `isatap.meridianhcs.local` for UID `CoKSkGLBdFkyzSfkDC7`, corresponding to `PROXY-01.meridianhcs.local/ecar.json:79`. An application can ask a Linux resolver for any of those names, but recurring Windows-oriented discovery vocabulary on a Linux proxy is unusual for the observed role. Resolver ownership identifies the query sender and leaves the requesting application unknown.

## Evidence For Real

- The proxy example at 13:01:43 UTC has a credible causal chain. On the DMZ sensor, `cache.fullstory.io` resolved to `151.101.73.224` in 33.32 ms, and the proxy opened TCP/443 to the answer about 13 ms after the reply. The outbound TLS SNI matches the query. The proxy's two directional tunnel counters, 4,421 and 4,070 bytes, match the upstream TCP payload, and the downstream payload includes the 456 and 121 bytes of additional CONNECT control traffic. See `zeek-dmz/dns.json:1`, `zeek-dmz/conn.json:6`–`8`, `zeek-dmz/ssl.json:1`, and `PROXY-01.meridianhcs.local/proxy_access.log:1`.
- Visible traffic distinguishes successful, blocked, refused, and partially observed TCP sessions. At 13:01:23 UTC, an ASA access-group denial for `10.10.3.10:45200 → 10.10.2.30:8080` matches a lone SYN, zero response packets, and `S0` in `zeek-dmz/conn.json:3`. The immediately preceding perimeter SYN timeout has a different ASA lifecycle and a matching unacknowledged SYN. See `fw-perimeter/cisco_asa.log:1`–`5`.
- A proxy request to the Ubuntu archive around 15:05:21 UTC shows a genuine-looking package management profile: a 25.04-second TCP/80 connection, 270,118-byte HTTP response, Debian APT user agent, and a matching perimeter alert on the same tuple. The payload and duration are differentiated from common short proxy connections. See `zeek-dmz/conn.json:4820`, `zeek-dmz/http.json:914`, and `snort-perimeter/snort_alert.log:39`.
- Two Mac-to-Mac SSH sessions preserve the direction, ephemeral port, and order of network open and native authentication. For the first tuple, `10.10.1.41:49432 → 10.10.1.42:22`, Zeek starts the session at 14:24:24.204 UTC, eCAR records endpoint flows at 14:24:25.220 and 14:24:25.366, and the responder's Unified Log accepts authentication at 14:24:36.539. The reciprocal session at 16:02 uses a different source port and a different authentication method. See `zeek-core/conn.json:2472` and `:6837` and the matching Mac eCAR and Unified Log records.

## Detailed Analysis

### Coverage and transport

I counted 23,841 Zeek connection rows across three sensors, with sensor-specific UIDs. Core contributed 12,425 rows, DMZ 10,971, and DB 445. The observation window is approximately 13:00–19:00 UTC on 2 November 2026. It covers part of one Monday and supports comparisons within that interval. There is insufficient time coverage to evaluate overnight behavior or compare weekdays to weekends.

| Sensor | TCP | UDP | ICMP | TCP SF | TCP S0 | TCP RSTO/RSTR | TCP REJ |
|---|---:|---:|---:|---:|---:|---:|---:|
| Core | 6,999 | 5,033 | 393 | 5,266 | 1,387 | 237 | 43 |
| DMZ | 9,420 | 1,247 | 304 | 6,712 | 2,456 | 173 | 35 |
| DB | 384 | 51 | 10 | 308 | 7 | 53 | 0 |

All 2,456 DMZ TCP `S0` rows carry one SYN and no response. The 14:00 UTC hour accounts for 1,427 of them, while that hour also has the highest overall flow count at core and DMZ. Failed and blocked probe traffic therefore explains much of the peak. Core and DB also preserve multi-SYN one-way flows, including the syslog examples. In the gap-aware byte check, I added the entire reported `missed_bytes` value as a conservative allowance to each direction before comparing its IPv4 TCP payload and minimum header budget. No lower-bound violations remained. The UDP packet counters also followed payload plus 28 bytes of IPv4 and UDP headers per reported datagram.

Core shows 1,986 connections to port 88 with a recognized Kerberos analyzer, 1,134 TCP LDAP connections, 60 DHCP renewals, and one-way UDP syslog. The DB sensor shows 298 MySQL-tagged connections from `10.10.3.10` to `10.10.4.10:3306`. Their interarrival gaps run from about 53 ms to 690 seconds, with a median of about 22 seconds. This mix is consistent with bursty application queries and a separate database observation point. I saw no NTP on destination port 123 in the three Zeek exports. The placement and duration of the capture do not make its absence informative for authenticity.

### DNS, HTTP, and TLS

I resolved every DNS, HTTP, and SSL row to its local sensor's connection UID and compared four endpoint fields and timing. All 4,573 DNS, 5,880 HTTP, and 3,901 SSL rows matched endpoints and fell within the associated connection interval at a 1 ms tolerance. DNS replies also fell within the matched flow interval at that tolerance. Completeness alone had no effect on the score. The protocol details inside those joins were more informative.

Core DNS includes 2,473 A queries, 299 AAAA queries, 168 PTR queries, and 102 SRV queries. For example, `zeek-core/dns.json:1` has an LDAP SRV query answered by `10.10.2.11` with two internal domain controllers and 300-second TTLs. Core median DNS RTT was 4.0 ms and the 90th percentile was 102.85 ms. Recursive answers showed cache-like decay. For `api.snapcraft.io`, `zeek-dmz/dns.json:8` and `:54` show the same resolver, client, and two A answers about 642.08 seconds apart, with TTLs decreasing from 1,146 to 504 seconds. Twenty-one of 28 consecutive same-client, same-resolver, same-answer recursive A pairs observed before the prior TTL expired aged as expected to within two seconds. The other seven allow ordinary explanations such as refresh or multiple cache backends. Public names were treated as potentially sanitized.

Among completed external-origin flows to the DMZ web host `10.10.3.10`, 660 were TLS on port 443 and 82 were HTTP on port 80. The explicit proxy sent 2,708 completed connections to outside port 443 and 180 to outside port 80. Core HTTP is dominated by CONNECT, which explains why many `http.json` records correspond to eventual encrypted browsing. The proxy also records 407 authentication requirements, 403 denials, and 502–504 errors. Among 1,624 unambiguous inspected tunnel setup joins identified by client IP, source port, and CONNECT target, client-side Zeek payload equals the proxy's CONNECT control plus tunnel bytes in both directions.

TLS counts across sensors were 2,457 TLS 1.3, 1,441 TLS 1.2, and 3 rows without a negotiated version. The DB sensor reports only TLS 1.2 in its 14 TLS observations. DMZ includes modern AES-GCM and ChaCha20 suites, as well as TLS 1.2 ECDHE with RSA or ECDSA. All TLS 1.3 handshakes omit certificate FUIDs, consistent with passive visibility of encrypted handshake content. For visible chains, I checked that FUIDs resolve to the certificate and file records, the file SHA-1 matches the certificate fingerprint, and TLS 1.2 certificate key types match the negotiated ECDHE authentication suite. Those checks found no mismatches.

### Internal sessions and sensor timing

Core contains 453 successful TCP/445 connections, 55 successful TCP/22 connections, and 16 successful TCP/3389 connections. Completed SMB sessions span about 0.11–119 seconds. Port 3389 sessions range from subsecond connections to nearly 55 minutes. A source-port-specific match is necessary before interpreting repeated port 22 or 3389 activity as the same session. The Mac sessions demonstrate this: the second TCP/22 direction reverses at 16:02, and its native auth record appears about eight seconds after flow start. One successful transport from the DB to the proxy uses TCP/5985 without a service classification. That port alone provides insufficient evidence of WinRM.

Across core and DMZ, 5,533 candidate observations matched by protocol and four endpoint fields within half a second. The core timestamps concentrate around 114 ms later, and packet counts differ between sensors on some flows. I treated these as independent views of the same flows and took the clock difference into account when interpreting raw timestamps. The multiple-SYN syslog examples have corroborating Zeek timing wherever DB and core both see the flow. A capture of the endpoint clock or an eCAR field contract would distinguish a premature final outcome from intentional start-time enrichment.

## Synthetic Indicator Summary

| Category | Source family | Observed scope | Effect on synthetic-confidence score |
|---|---|---|---|
| `schema_or_format` | ASA ICMP and Zeek ICMP | 305 builds and 305 teardowns with the same `8/0/0` across 269 address triplets | High. Looks like reuse of type/code as sequence/identifier across different device formats. |
| `contract_gap` | eCAR, core Zeek, DB Zeek | 8 of 10 source-side failed, multi-SYN `rsyslogd` connection records, on two hosts | Moderate to high. Several failures precede the observed end of the same attempt by more than two seconds. The eCAR timestamp contract matters. |
| `distribution_texture` | Snort and Zeek | 138 exact tuple joins across core and perimeter | Moderate. Diverse signature types track flow start with very similar delay distributions. Shared timestamp processing is plausible. |
| `environment_or_collection_plausibility` | Zeek DNS and proxy eCAR | 31 NXDOMAINs for repeated discovery and stale-host labels from one Linux proxy | Low. The queries are possible, and the original requesting application is unobserved. |

## Realism Score by Category

- **Field format accuracy:** 7 — Zeek protocol and certificate fields are largely coherent, while the ASA ICMP suffixes have an apparent field-semantics error.
- **Temporal patterns:** 7 — DNS RTTs and application bursts vary credibly, while both IDS feeds show a narrow flow-relative offset across different triggers.
- **Cross-source correlation:** 8 — Proxy legs, DNS, TLS, NAT, and endpoint SSH align closely. Source-side syslog failure timestamps are ambiguous against visible retries.
- **Behavioral realism:** 8 — Role-specific flows, asymmetric capture, a range of TCP outcomes, and variation in transfer sizes and connection lifetimes are plausible.
- **Environmental consistency:** 7 — Core, DMZ, and DB visibility align with observed roles. Repeated discovery lookups from the Linux proxy are less well explained.

## Recommendations

- If this were synthetic, carry packet-level ICMP identifier and sequence into the ASA records independently of Zeek type and code. Preserve distinctions between concurrent echo exchanges and document any privacy transformation of those fields.
- Derive endpoint TCP failure timestamps from the connection's failure or exhaustion of retries. When a normalized flow record is anchored to the first attempt, expose the completion timestamp or document the meaning of the existing timestamp.
- Timestamp Snort signatures from the packet or transaction that satisfies each rule. Keep forensics comparisons between sensors calibrated to a documented clock offset.
- Tie recurring discovery and stale-name lookups to a client or proxy function that plausibly issues those names.
