# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 93  
**Synthetic-Confidence Score:** 82

## Executive Summary

The DNS, TLS, proxy, and firewall records account for traffic in ways that would support normal network investigation. The strongest evidence of synthesis is a repeatable SSH timing defect, where five receiver logs place the first daemon connection message and password rejection after the matching TCP connection has already finished, including cases corroborated by a second Zeek sensor and receiver endpoint telemetry.

## Evidence For Synthetic

- [hard_contradiction] As timestamped, five SSH password rejections occur 0.759–2.791 seconds after the matching TCP FIN exchange or responder reset. On MAIL-EDGE-01, Zeek reports the responder reset at 16:05:13.626017 UTC and the receiver eCAR record names the `sshd` PID on the same tuple at 16:05:13.552. That PID first reports the connection at 16:05:16.164037 in syslog, then reports password rejection at 16:05:16.417037. At DB-PROD-01 and in two PROXY-01 cases, a second Zeek sensor also puts the connection end before the first daemon message.
- [distribution_texture] For 45 exact-tuple SSH connections with a matched core Zeek row and a receiver `Accepted` message, the first `sshd Connection from` message arrives 3.467–5.639 seconds after the SYN, with a median of 3.800 seconds. Examples at APP-INT-01, DB-PROD-01, and PROXY-01 cluster around a similar delay across several hours. The near-universal multi-second gap is especially suspect because the delay persists on connections too short to accommodate it. This is related to the first finding and contributes less independent weight.
- [schema_or_format] All 174 multi-datagram, one-way UDP syslog flows on the core sensor omit `duration`. They report two to five originator packets across 16 senders. For example, core `CEiGmBch3DMUQCHc0UI` at 13:26:51.097617 carries five packets and 4,977 payload bytes without a measured span. The DMZ export also omits duration in all 11 multi-datagram UDP `S0` rows. This looks like a record-shaping convention applied by state. A documented field-suppression rule in the export would explain it.

## Evidence For Real

- The sensor views fit the apparent topology. Core is dominated by workstation-to-proxy traffic, resolver traffic and AD services. The database view contains 298 MySQL connections and represents both normal completions and resets. DMZ contains public inbound traffic and proxy egress, with TLS 1.3 leading there and TLS 1.2 leading on the database segment.
- The DNS responses exhibit authoritative internal discovery, public recursive answers, negative responses, and variable TTLs and response times. All 4,582 DNS records matched a same-sensor connection and agreed on endpoints, with response timing inside the corresponding transport span.
- Proxy and packet telemetry use compatible measurement scopes. For all 1,920 exact-port core matches and 1,922 DMZ matches for identified proxy tunnel setups, the control-message bytes plus tunnel bytes equal the corresponding directional TCP payload counts. The tunnel spans fit their transport spans. The proxy also records 407 authentication challenges, 403 policy denials, and 502, 503 and 504 gateway failures.
- Successful SSH traffic shows credible lifecycle behavior in the same collection. The long session from `10.10.3.10:55159` to APP-INT-01 starts at 15:14:58.399875 in core Zeek and has same-port password acceptance at 15:15:07.786827. The core connection ends at 18:56:59.081023, with PAM close recorded for the same daemon PID at 18:57:00. The two timestamps are compatible with source timing and PAM cleanup.

## Detailed Analysis

### Scope and joins

I parsed 25,036 Zeek connection observations from 2 November 2026, approximately 13:00–19:00 UTC, plus the accompanying protocol records. Each sensor has independent UIDs. I used same-sensor UID and endpoint joins for DNS, HTTP and TLS, and exact transport tuples plus time for relevant firewall, proxy, endpoint and overlapping-sensor records. Counts of observations across sensors can include the same traffic twice. The six-hour daytime slice permits comparisons within the window and leaves overnight traffic untested. I used the hostnames and private address ranges as collection context and treated public names as potentially sanitized.

### Connection states, lateral traffic and endpoint timing

Core shows 5,770 established and closed TCP observations, 1,424 unanswered SYNs, 182 originator resets and 89 responder resets. Much of the unanswered traffic comes from two hosts, including 1,241 of 1,424 core S0 rows from `10.10.3.10`. Single-SYN probe traffic can legitimately dominate this distribution. Core successful SMB and SSH median durations are approximately 3.43 seconds and 1,952 seconds respectively. The short SMB exchanges include file-open and SYSVOL activity, while SSH includes sessions lasting many minutes. The exposure of internal administrative services is consistent with segment roles.

The table gives the latest observed TCP end across matching sensors. TCP ends are computed from Zeek `ts + duration`. All timestamps are UTC on the collection date. Each receiver records the connection and failure on the same `sshd` PID and source port.

| Receiver and source | Core Zeek UID | Latest TCP end | Receiver `Connection from` | Receiver `Failed password` |
| --- | --- | --- | --- | --- |
| DB-PROD-01, `10.10.2.27:55989` | `CD8bpWdAUdflsIDid6R` | 16:05:03.928343, db sensor | 16:05:05.335918 | 16:05:05.944918 |
| MAIL-CLIN-01, `10.10.2.30:52199` | `C9toEEkKAl6cbc7SaKF` | 16:05:08.866492 | 16:05:09.325984 | 16:05:09.625984 |
| PROXY-01, `10.10.2.26:56708` | `CkLq0XgvPhMkSDJZBET` | 16:05:10.405027 | 16:05:11.704026 | 16:05:12.096026 |
| MAIL-EDGE-01, `10.10.2.26:42990` | `CAG2YSeqgoL06xFZ9u` | 16:05:13.626017, responder reset | 16:05:16.164037 | 16:05:16.417037 |
| PROXY-01, `10.10.2.21:34787` | `CYt7nPkRxn5oNDLczy` | 16:38:33.071240 | 16:38:34.744035 | 16:38:35.471035 |

The supporting syslog sequences are at lines 125–127 on DB-PROD-01, 220–222 on MAIL-CLIN-01, 265–267 on MAIL-EDGE-01, and 144–146 and 167–169 on PROXY-01. The two PROXY-01 rows also appear in DMZ as `Cbj3kCaEjjpG8Ppawhn` and `CtBwGZaHl82HFMh5ED`, with closes within 115 ms of core. The DB-PROD-01 sensors differ by about 65 ms. Receiver eCAR flow times fall inside the observed transport interval for all five, including the same daemon PID for three. A per-feed timestamp rewrite could create the discrepancy in a production export, but would need to explain the repeated family-specific order reversal and the endpoint flow alignment. Later reporting of PAM or daemon cleanup alone would be compatible with a closed socket. In these rows, the first daemon connection message and the authentication decision both fall after closure.

### DNS, TLS and external paths

Core DNS contains 2,462 A queries, 323 AAAA, 155 PTR and 105 SRV, with authoritative AD discovery at the apparent domain resolvers. `CEsv18DVnnZj8OBsumh` at 13:00:02.485600 is a 5.734 ms SRV query for `_ldap._tcp.meridianhcs.local` with DC-01 and DC-02 answers. Core DNS RTT spans 0.113 ms to 2.389 s. The UDP payload counts accommodate the reported questions and the tested A and AAAA response sizes. DHCP records show renewals around half their 3,600, 7,200 and 14,400 second leases, including for hosts identified by the lease records as Macs. Cached answers, pre-window queries and proxy-side resolution all limit the inference that a particular client-side DNS event must precede each outbound flow.

DMZ records show 2,616 TLS 1.3 and 1,234 TLS 1.2 handshakes, with two rows lacking a negotiated version. The TLS 1.3 cipher mix includes AES-GCM and ChaCha20-Poly1305. Referenced certificate rows agreed with the recorded leaf key type, issuer chain and validity interval. HTTP-to-HTTPS counts depend heavily on the leg observed. The core sensor sees 2,990 HTTP CONNECT records to the explicit proxy, which record setup of encrypted tunnels to the target. The proxy separately logs intercepted requests. ASA shows inbound static NAT and outbound proxy PAT. At 13:00:12, connection `1681560` uses a private proxy source port `57381` and a translated port `50802`.

### Timing and collection limits

Core hourly connection counts from 13:00 UTC were 1,919, 3,376, 1,643, 1,894, 2,112 and 1,989. Bursts are evident, including 1,644 records in one five-minute bucket. Independently clocked sensors or source-specific timestamp conventions can explain modest shifts. For example, the DNS query with UID `CXTW1TD5G2YNWyC6aJI` and its matching core Snort alert differ by approximately 234 ms. I treated that as clock or alert-timestamp uncertainty. I also excluded a lone orphan SMB mapping on `CbzVU59iXyCLqX9sC1d` from scoring because there is no evidence that its underlying connection had to open within the collection window. Packet captures, device clock offsets and original exporter settings were unavailable.

## Synthetic Indicator Summary

| Category | Source family | Scope | Score impact |
| --- | --- | --- | --- |
| hard_contradiction | Zeek TCP, receiver SSH syslog, eCAR FLOW | Five exact-tuple sessions on four receivers | High. In the exported chronology the daemon observes the connection and rejects authentication after the transport has finished, including a responder reset and three corroborated multisensor cases. |
| distribution_texture | Zeek TCP and SSH syslog | 45 matched successful authentications | Moderate. Multi-second delays before the daemon's first connection message recur across hosts, with the short-flow contradiction showing where the pattern breaks. |
| schema_or_format | Zeek UDP | 174 core and 11 DMZ multi-packet `S0` observations | Low to moderate. Omission of the packet span follows state even when multiple datagrams were seen. |

## Realism Score by Category

- **Field format accuracy:** 8 — DNS, TLS and HTTP fields follow credible protocol constraints, with a systematic missing-datagram-span issue in the one-way UDP records.
- **Temporal patterns:** 6 — Baseline bursts and service lifetimes vary plausibly, while SSH connection logging shows a persistent delay and several visible order reversals.
- **Cross-source correlation:** 7 — Tuple, NAT, TLS, and proxy byte relationships hold, with a substantial exception for short SSH lifecycles.
- **Behavioral realism:** 8 — Workstation proxy traffic, internal administration, mail, service monitoring and unsolicited probes show meaningful variation.
- **Environmental consistency:** 9 — Sensor roles and service placement fit the visible organization, with plausible platform-specific network traffic and collection boundaries.

## Recommendations

- If this were synthetic, derive the SSH daemon's connection and authentication timestamps from the same transport lifetime that produces the FIN or reset. Validate exact-tuple order across sensors and receiver records for short failed sessions as well as long successful sessions. Preserve the separate timing of post-close cleanup.
- If this were synthetic, derive one-way UDP duration from the first and last observed datagrams. Preserve field omission for observations with no measurable span and verify multi-packet exports against the recorded packet counts.
