# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 88  
**Synthetic-Confidence Score:** 78

## Executive Summary

The network records model a credible segmented enterprise, with protocol-aware traffic, sensor-specific observations, and several well-supported endpoint correlations. The strongest evidence for synthetic generation is a repeatable byte-accounting discrepancy on direct proxy tunnels, reinforced by uniform single-packet failed TCP connections across three sensors and one SMB mapping without its same-sensor transport record.

## Evidence For Synthetic

- [contract_gap] Three direct CONNECT tunnels in the strictest matched cohort gave the client 1,230 to 1,283 more TLS-stream bytes than the upstream connection received. The proxy declared the CONNECT control-message scope separately, the client-facing Zeek counters reproduced both proxy totals exactly, and both legs ended `SF` with `missed_bytes=0`. See proxy lines 939, 1824, and 5314 and the corresponding pairs in `zeek-dmz/conn.json` at lines 2089/2091, 5234/5236, and 10827/10828.
- [distribution_texture] Every TCP `S0` row used exactly one originator packet, zero responder packets, zero payload on both sides, and history `S`. This applied to 1,424 core, 2,229 DMZ, and 6 DB observations, including public probes, internal fan-out, and separated internal ACL denies. Single-shot scans and short client timeouts explain some of the traffic. The uniformity across these observation paths and uses is the tell.
- [distribution_texture] For 9,054 established and normally closed TCP observations with `history=ShADadfF` and zero missed bytes, calculating `ip_bytes - payload_bytes - 52 × packets` lands on exactly 4, 8, or 12 bytes for 6,558 originator directions and 6,392 responder directions. The same fairly even three-value concentration appears in web, database, LDAP, and other traffic. A 52-byte IPv4/TCP header is consistent with TCP timestamps. The evidence is the similar residual distribution across unrelated stacks and paths, including repeated connections between the same endpoint pair.
- [contract_gap] `zeek-core/smb_mapping.json:125` shows a disk-share mapping on `10.10.1.22:59391 → 10.10.2.20:445` at 17:35:24.870808 UTC. The mapping UID `CbzVU59iXyCLqX9sC1d` and tuple have no parent `conn.json` record. The file server independently records access to the same share from that IP and source port at 17:35:24.679803 UTC. The exception occurs well inside the capture window and could be due to a selective export or an unfinished transport.

## Evidence For Real

- The network roles are coherent. Directory-service traffic clusters around `10.10.2.10` and `10.10.2.11`. The core observes endpoint-to-proxy CONNECT traffic, the DMZ observes outbound proxy TLS and inbound portal traffic, and the DB sensor sees 298 MySQL connections from the web host to the database. The 14:10:42.373447 UTC database-sensor MySQL row has an independently timed DMZ observation and a destination endpoint FLOW on the same tuple. See `zeek-db/conn.json:99`, `zeek-dmz/conn.json:1966`, and `DB-PROD-01.meridianhcs.local/ecar.json:140`.
- Application traffic shows meaningful variation. Core DNS includes A, AAAA, PTR, SRV, TXT, MX, and negative responses, with a median RTT of 3.935 ms and a 95th percentile of 212.154 ms. HTTP includes CONNECT, request reuse within persistent connections, cache validation responses, proxy authentication and denials, and gateway failures. DMZ TLS distinguishes TLS 1.2 from TLS 1.3, and parsed TLS 1.2 leaf keys agree with the negotiated authentication family.
- Separate observations show realistic clock offsets and packet-loss effects. Core and DMZ records for the same proxy connection at 13:15:06 UTC report the same payload counts. The core observes one fewer responder packet and an 849-byte gap, with the corresponding history marker. The same sensor offset appears on DNS and other dual-observed services. See `zeek-core/conn.json:410` and `zeek-dmz/conn.json:215`.
- The firewall, IDS, and endpoint telemetry show plausible sequencing. ASA connection 1681558 records an inbound TCP build through a destination NAT and teardown 30 seconds later for SYN Timeout with zero bytes. The DMZ sensor records one SYN with no reply. A different probe at 13:01:13 UTC appears as an ICMP echo and response in `zeek-dmz/conn.json:6` and an ICMP alert in `snort-perimeter/snort_alert.log:1`. A DB SSH session has the expected sequence from transport to host authentication and teardown.

## Detailed Analysis

### Scope, packet states and timing

I parsed every JSON line in the three Zeek connection files and joined 4,582 DNS, 6,720 HTTP, and 4,300 TLS observations to parent connections by UID within each sensor. The connection totals were 12,933 core, 11,628 DMZ, and 475 DB. Connection start timestamps span approximately 13:00–19:00 UTC on 2026-11-02, covering a six-hour daytime slice. Many paths have overlapping sensor coverage, so counts across files are observations. The supplied window supports intra-day measurements and leaves overnight behavior unresolved.

Per-sensor state distributions have several plausible features. The DB sensor has 237 successful connections among its 298 MySQL observations, alongside 27 originator resets and 25 responder resets. Successful core LDAP has a median duration of 2.805 seconds and successful SMB a median of 3.434 seconds. Successful SSH sessions include second-scale, minute-scale and multi-hour intervals. TCP flows in the `S0` cohort show the single-SYN behavior described above across the entire six hours. For example, `zeek-dmz/conn.json:8,12,93` shows exactly one attempted SYN on three different proxy-to-monitoring-host tuples. At least two align with ASA ACL denies in `fw-perimeter/cisco_asa.log:11,20`. The first example at `zeek-dmz/conn.json:1` is an externally originated timeout. Core and DMZ overlap inflates the raw observation count, while these examples establish more than one underlying class of network activity.

The overall core and DMZ peaks at 14:00 UTC were 3,376 and 2,960 connection records respectively. DMZ `S0` records during that hour included 269 for TCP/443, 259 each for TCP/445 and TCP/80, 252 for TCP/22, and 249 for TCP/3306. That concentration helps explain the shared peak. The core-DMZ median timestamp difference across approximate tuple matches was 114.27 ms. For TCP/8080 it was 114.38 ms, and for DNS 114.38 ms. This consistent offset explains many apparent subsecond ordering inversions between the two source clocks. I used same-sensor timing for the proxy egress comparison.

### Proxy, HTTP and TLS

I tested the 980 proxy rows with `proxy_action=tunnel` and `byte_scope=connect-control-message`. The strict join retained 751 rows with one client IP, authority, and time-matched DMZ CONNECT, one egress flow from the proxy to a TLS connection with the same SNI within one second, exact client-facing TCP accounting after adding the separately logged CONNECT control bytes, and `SF` and zero missed bytes on both legs. Both egress directional byte counts matched the tunnel counters on 611 of the 751 cases. Tightening the join further yielded 488 cases with an exact upstream transmit count, an egress open within 0.5 seconds after the CONNECT timestamp, and close times within 0.5 seconds. In that set, 453 also agreed exactly downstream, 12 had more than 1,000 extra bytes arriving upstream, and three had more than 1,000 extra bytes already forwarded to the client.

| CONNECT time UTC | Authority | Proxy log line | DMZ conn lines, client and egress | Downstream tunnel bytes | Upstream responder bytes | Excess forwarded |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| 14:11:55.304991 | `api.snapcraft.io` | 939 | 2089 / 2091 | 4,152 | 2,922 | 1,230 |
| 15:19:51.994550 | `www.cloudflare.com` | 1824 | 5234 / 5236 | 4,279 | 2,996 | 1,283 |
| 18:34:25.993604 | `widget.eventpulse.co` | 5314 | 10827 / 10828 | 4,295 | 3,059 | 1,236 |

In the Cloudflare case, the client-facing connection UID `CBuUWRkI9kQiNNlINa` records 3,161 originator and 4,465 responder bytes. These equal the logged CONNECT-control counts of 454 and 186 plus the tunnel counts of 2,707 and 4,279. The upstream UID `CVNvL7mElt9mCyGIwO1`, matched by SNI in `zeek-dmz/ssl.json:1568`, also records exactly 2,707 originator bytes but only 2,996 responder bytes. A clean example is `static.licdn.com` at 13:03:06.738057 UTC. There, proxy line 2 and DMZ connection lines 14–15 agree on both tunnel directions after removing control bytes.

A server can send material that a proxy never delivers downstream when the client closes. The reverse discrepancy carries more weight for an opaque tunnel because the forwarded bytes need a source. An unobserved upstream leg, a sampling artifact, or accounting metadata with a different scope could explain the three positive exceptions. The records give a strong join through SNI, timing, direction and exact upstream transmit counts. No explicit proxy identifier spans both TCP legs, so the discrepancy supports a contract gap rather than a conclusive proof from packet payload.

Other protocols render coherently. All HTTP, DNS, and TLS UIDs had same-sensor parent flows, with identical tuples and application timestamps within their connection intervals where duration was present. The largest set of core HTTP rows is CONNECT, so I treated it as TLS proxy setup when evaluating plaintext web traffic. A normal browser sequence on `zeek-core/http.json:30–36` reuses a UID for one page and six assets, mixes 200 and 304 responses, and carries zero response body length on the 304s. In DMZ TLS, 2,616 rows negotiated TLS 1.3 and 1,234 TLS 1.2, alongside two rows without a negotiated version. All visible SSL certificate UIDs resolved in the corresponding X.509 file, adjacent chain subject and issuer names aligned, and none of the referenced leaves fell outside its displayed validity interval.

### DNS, segmentation and lateral traffic

Core DNS included 2,261 successful A queries, 323 successful AAAA, 146 successful PTR and 105 successful SRV, plus NXDOMAIN for A, PTR and TXT. The early authoritative SRV request in `zeek-core/dns.json:1` uses UDP with a 5.734 ms response and a 300-second TTL. Positive answer TTLs have a mix of fixed internal values and variable external values. At 13:15:06.651973 UTC the DMZ observes proxy DNS for `res.cdn.office.net` return `13.107.6.171` among its answers, and at 13:15:06.707858 the same source opens a connection to that address. The corresponding SNI is present at 13:15:06.734864. See `zeek-dmz/dns.json:30`, `zeek-dmz/conn.json:217`, and `zeek-dmz/ssl.json:63`. DHCP supplies lease renewal records at intervals near half of the displayed lease lifetime. The core also observes Kerberos, LDAP, and SMB between identifiable internal roles.

The 17:35:24 UTC SMB exception is supported on the host by Windows Security records 273585 and 273586, with a type 3 logon followed by share access on `ClinicalExports` from `10.10.1.22:59391`. This confirms the host side of the SMB activity and makes the gap specific to the same-sensor transport record. It is the single missing parent in 178 core SMB mapping observations. All 312 SMB file records joined to their parent UIDs. Given the isolated exception and the possibility that a live transport had yet to finalize by export, it carries less weight than the repeatable proxy inconsistency.

An SSH example shows the value of entity-specific correlation. `zeek-db/conn.json:349` starts the session from `10.10.1.41:62908` at 17:30:32.923752 UTC. Database endpoint FLOW appears at 17:30:33.714, and sshd records connection acceptance and authentication at 17:30:36.610618 and 17:30:43.701232. The Zeek flow ends around 18:01:13.570, with the endpoint logout at 18:01:15.556. The MAC client attribution comes from its DHCP and normalized endpoint records. I treated the network observation as independent of any native macOS collector.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `contract_gap` | Proxy access and DMZ Zeek HTTP, TLS, and conn | Three strong positive byte discrepancies in a 488-row tightly matched subset, with an exact-match control | High. The purported direct tunnel delivered more bytes than its observed one-to-one upstream path supplied. |
| `distribution_texture` | Zeek TCP conn | 3,659 `S0` observations across three sensors | Moderate. The exact single-SYN shape spans unrelated activity and observation paths. |
| `distribution_texture` | Zeek TCP conn | 9,054 clean normally closed TCP observations across unrelated services | Moderate. Three evenly represented small deviations from a fixed per-packet overhead recur across service and host roles. |
| `contract_gap` | Zeek SMB mapping and conn, corroborated by Windows Security | One interior-window mapping in 178 rows | Low. The observation is specific and isolated, with a plausible collection or flush explanation. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — Connection histories, protocol flags, certificate chains, and HTTP responses are internally coherent in the examined records.
- **Temporal patterns:** 8/10 — Bursts, sensor offsets, and durations are plausible, with uniform single-SYN failures across the observation paths.
- **Cross-source correlation:** 7/10 — Most protocol and endpoint joins support the visible timelines, with direct tunnel discrepancies and one unresolved SMB parent.
- **Behavioral realism:** 7/10 — Web session reuse, DNS mix, and infrastructure traffic are credible, with recurring packet-accounting patterns across distinct services.
- **Environmental consistency:** 9/10 — Directory, proxy, DMZ, and database flows generally match the roles and visibility inferred from the logs.

## Recommendations

- If synthetic, derive both legs of a direct CONNECT tunnel from the same relayed byte stream. Apply proxy buffering, TLS inspection, retries, or collection truncation explicitly and emit the corresponding path and accounting when those effects change directional byte counts.
- If synthetic, vary unanswered connection attempts by traffic origin, timeout behavior, and sensor visibility. Preserve credible single-shot scans and represent SYN retransmissions where client retry timers would run before the event ends.
- If synthetic, derive TCP IP-byte counts from endpoint-specific handshake options, segmentation, and capture effects. Validate the joint distributions of packet counts and IP overhead for each endpoint and protocol family.
- If synthetic, validate parent-flow availability for observed SMB mappings at export. Retain enough same-sensor lifecycle information to explain a mapping when collection filters or export boundaries omit the connection summary.
