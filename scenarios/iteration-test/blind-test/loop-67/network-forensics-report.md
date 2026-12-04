# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 93  
**Synthetic-Confidence Score:** 83

## Executive Summary

The strongest evidence is a synchronized change in OCSP response timestamps across the enterprise CA and several distinct public CA identities. The same dataset also assigns four interleaved SYN header sizes to a single short scan attributed to one process, and repeatedly produces Snort CONNECT alerts on complete flows Zeek leaves unclassified. The proxy, firewall, and remote-access records provide credible wire accounting and lifecycle evidence, which limits how broadly these defects should be applied.

## Evidence For Synthetic

- [distribution_texture] In all 122 Zeek OCSP records across the core, database, and DMZ sensors, `thisUpdate` falls in one of two UTC hours on November 2. All 54 observations before 16:00 report 11:00–11:59, and all 68 after 16:00 report 15:00–15:59. Deduplicating on issuer hashes, certificate serial, and update times leaves 74 distinct status objects across ten issuer-hash pairs. The common turnover includes the enterprise CA and public issuer identities. This is the strongest evidence of timing tied to the collection window.
- [distribution_texture] In `zeek-core/conn.json`, 1,236 one-SYN flows from `10.10.3.10` toward `10.10.2.0/24` at 14:40:12.910–14:40:19.220 use four interleaved IP packet sizes. In `WEB-EXT-01.meridianhcs.local/ecar.json`, 1,222 of these flows join to one Nmap process, PID `3061767`, by tuple and time. Within those 1,222 records, the sizes are 40 (134), 52 (900), 60 (125), and 64 (63) bytes. Every one has zero TCP payload. The same four-way distribution recurs across all five destination ports in the sweep.
- [contract_gap] All six Snort alerts labelled HTTP CONNECT tunnel attempts align by exact tuple and within 0.30 seconds to a same-scope Zeek connection with answered TCP, data both ways and zero reported missed bytes. The matched connections have no HTTP analyzer service and no transaction row. For example, `snort-perimeter/snort_alert.log` line 50 at 15:13:53.231977 matches DMZ UID `CCyBJBj4NJqpFi1Gf`, whose payload totals are 144 and 602 bytes. A signature can recognize partial or malformed syntax that Zeek cannot parse, so the repeated discrepancy carries less weight than the OCSP and SYN evidence.
- [environment_or_collection_plausibility] Near the end of the visible window, core connection starts fall from 24 at 18:54 to 13, 11, 9, 8, and 2 in successive minutes. DMZ starts also drop to 10 or fewer per minute from 18:54 through 18:59. A collection cutoff or export selection can explain a taper, so this carries limited weight. The six-hour window cannot establish an overnight traffic pattern.

## Evidence For Real

- All 4,385 DNS, 5,062 HTTP, and 3,408 TLS records join to a local connection UID with the same tuple. Their recorded times fall inside their respective transport intervals. In 912 uniquely joined successful CONNECT transactions, both directional proxy tunnel byte counters equal the corresponding upstream Zeek payload totals, and the downstream totals add the CONNECT control bytes in the proper direction.
- DNS contains authoritative internal answers, recursive external answers, NXDOMAINs, no-answer AAAA results, SRV lookups, PTR responses, and observed request failures. Core median recorded RTT is 4.505 ms and the 95th percentile is about 237 ms. Suffix-search noise includes the authoritative NXDOMAIN for `api.snapcraft.io.meridianhcs.local` at 13:16:50.529959 from the same proxy/resolver pair as an earlier positive answer for the base name.
- Network vantage differs by role. Core has 2,097 TCP or UDP connections to port 88 and 1,139 to TCP/389, concentrated on the two DNS/DC addresses. The database sensor has 283 TCP/3306 connections, all to `10.10.4.10`, with a mix of successful, reset, and partial flows. The DMZ records a public-facing service, outbound proxy traffic, and unanswered public probes.
- The transport-to-endpoint sequence is coherent for the SSH tuple `10.10.3.10:58042 → 10.10.2.30:22`. DMZ and core Zeek report the open, the initiating and receiving eCAR sources observe the flow, and the target's SSH log and eCAR session record show acceptance several seconds later. The target logout follows the last transport packet by about six seconds.

## Detailed Analysis

### Scope and method

I parsed every JSON line in the three Zeek sensor directories and measured the full distributions of the principal network tables. I also examined the ASA, proxy, web, and Snort records and used selected eCAR and syslog fields to corroborate network ownership and ordering. Times below use UTC on November 2, 2026. I inferred the year of the short-form firewall and IDS timestamps from the matching dated records. Counts are log rows unless marked as unique. Cross-sensor duplication was expected. I did not use outside DNS, IP ownership, or packet captures.

### Flow states, service placement, and timing

| Sensor | Connections | TCP SF | TCP S0 | TCP RSTO or RSTR | Leading responder ports |
|---|---:|---:|---:|---:|---|
| Core | 12,044 | 4,959 | 1,388 | 246 | UDP/53, TCP/8080, UDP/88, TCP/389 |
| Database | 437 | 298 | 3 | 54 | TCP/3306, UDP/53, TCP/443 |
| DMZ | 9,711 | 5,705 | 2,245 | 192 | TCP/443, TCP/8080, UDP/53, TCP/80 |

The long-tail transport states include `REJ`, `S1`, `S2`, `S3`, and TCP `OTH`. The two larger sensors report a roughly 114 ms clock offset on overlapping flows. Its 5th–95th percentile range is -116.2 to -112.4 ms for 879 matched UDP flows on the DNS path from `10.10.3.20` to `10.10.2.10:53`. Same-sensor TCP four-tuples did not overlap in the visible connection intervals. For TCP packet accounting, apparent shortfalls against a minimum 40-byte IPv4/TCP overhead per packet all had enough reported missed bytes to account for the shortfall under a simple gap allowance. I did not infer drops from differences in payload and IP-byte counters alone.

A dense sweep near 14:40 accounts for most of the jump in core volume in the 14:00 hour. Connection count and scan speed are plausible. The concern is the near-independent variation in zero-payload SYN size within one scanner process and one short run. For example, `CWh0WDF4oa38uFBfnxB` is a 64-byte SYN at 14:40:12.910388, `Cd7YtTLVrRY5c4mPvlf` a 40-byte SYN at 14:40:13.085728, and `CeKj2jTbEALQyT6L7g` a 60-byte SYN at 14:40:13.147950. Packet options are unavailable, so custom probes or path transformations remain possible. Several public sources show the expected fixed-size appearance when inspected under the same method. For instance, all 165 DMZ one-SYN rows from `185.220.233.25` have 52 IP bytes.

Core contains 717 port-445 connections, including 452 `SF` and 248 `S0`, with SYSVOL and file-share observations in the SMB logs. The same sensor contains 19 successful TCP/3389 connections and 54 successful TCP/22 connections. Longer remote sessions coexist with short probes. The target SSH sequence above joins core UID `CW66Bg5JvhgyTwEttH` at 15:14:54.968847, an APP-INT-01 inbound flow at 15:14:57.691, sshd connection at 15:14:59.272508, acceptance at 15:15:06.238672, and eCAR login at 15:15:06.385. Core transport ends at 18:56:58.679111 and eCAR logout follows at 18:57:04.818. The corresponding Snort scan classification remains a heuristic and can coexist with an established session.

### DNS, HTTP, proxy, TLS, and OCSP

Core DNS has 2,364 A, 284 AAAA, 151 PTR, 100 SRV and 314 TXT queries, with additional NS, SOA and MX rows. The records show both a common 300-second TTL for internal records and more varied external TTLs. A DNS result can predate a connection by substantial time because of caching or pooled connections. I used exact queries and returned addresses where present and did not require DNS immediately before each connection. The scoped port mix shows HTTPS is dominant externally. The large volume of HTTP rows largely reflects HTTP CONNECT at the explicit proxy and should not be counted as cleartext application browsing.

At 13:00:47 the proxy records a successful CONNECT from `10.10.1.22`, control counts of 343 and 208 bytes, and tunnel counts of 4,794 and 42,417 bytes. DMZ client UID `CxUeXsA8wSkA9T3KLE7` records 5,137 and 42,625 bytes. Upstream UID `CNqv8GVdbFoGGnKA0` records 4,794 and 42,417, and the firewall supplies separate TCP connection IDs `1681562` and `1681563` and a dynamic NAT translation. I found no visible inversion of downstream CONNECT and upstream TLS start in the 912 exact byte-correlated joins. In 224 uniquely time- and request-matched Zeek/web access candidates, numeric response body sizes agreed.

TLS version/cipher combinations were semantically compatible, and the visible TLS 1.2 RSA/ECDSA authentication suites agreed with the leaf key types. DMZ records 1,946 TLS 1.3 rows, 1,026 TLS 1.2 rows, and two without a negotiated version. Established TLS 1.3 lacks certificate chain fields as expected for an encrypted handshake without decryption. Among DMZ source IP, server IP, and SNI groups with at least 20 observations, all 36 retain one negotiated version and cipher. One server can select a consistent suite across clients, especially through a proxy, so I gave this pattern little independent weight.

For OCSP, I linked `ocsp.json` through file IDs and connection UIDs to HTTP responder hosts. The decoded HTTP GET requests contained the same issuer hashes and certificate serial as the corresponding logged response in all 122 cases. Six DMZ responder hostnames and the enterprise responder share the same transition. For example, the DMZ observes `FNljsiAHeG7JGYKP8L` at 15:56:12.053995 from the DigiCert-named responder with `thisUpdate=11:53:49`, then observes `F3xCBscmWKoVVO4dIt` from that responder at 16:09:59.313347 with `thisUpdate=15:15:34`. The Google-named responder has `Fy0q9sSXMQxKjpb5wC` at 15:40:53.027332 with `thisUpdate=11:10:33` and `FfPndA1vdvhi82d7F7` at 16:07:58.755701 with `thisUpdate=15:49:14`. The enterprise CA shows the same pair of one-hour bands. These are issuer assertion times with multi-day validity. Responder caching can explain repeated timestamps for one object. It offers a poorer explanation for the same clean collection-hour split across 74 distinct objects and multiple apparent issuing organizations. A sanitized export that remapped these assertion times could generate the pattern while retaining underlying production traffic.

## Synthetic Indicator Summary

| Category | Affected family | Scope | Effect on score |
|---|---|---|---|
| distribution_texture | Zeek OCSP, X.509, files and HTTP | 122 observations, 74 distinct status objects, ten issuer-hash pairs | Large. Independent validity assertions fall into the same two one-hour bands and turn over across the same collection boundary. |
| distribution_texture | Zeek TCP and eCAR process/flow | 1,222 uniquely attributed one-SYN flows from one Nmap process | Moderate. Four distinct header-size shapes recur in a homogeneous sweep with zero payload. |
| contract_gap | Snort and Zeek HTTP | Six exact-tuple CONNECT alert matches in two scopes | Modest. Repeated payload-signature alerts lack companion HTTP classification despite two-way payload and zero recorded gaps. |
| environment_or_collection_plausibility | Core and DMZ Zeek connections | Final six minutes of the daytime window | Small. Export filtering and capture shutdown are viable explanations for the shared taper. |

## Realism Score by Category

- **Field format accuracy:** 9 — TCP, DNS, HTTP, TLS, and certificate fields pass the checked structural and protocol consistency tests.
- **Temporal patterns:** 6 — Useful burst and service timing coexist with strikingly synchronized OCSP assertion windows.
- **Cross-source correlation:** 8 — The proxy and SSH lifecycle checks are strong, with a narrow repeated discrepancy in CONNECT detection.
- **Behavioral realism:** 7 — Service mix, user/proxy traffic and probes are plausible, while the single-process SYN header-size variation is hard to explain.
- **Environmental consistency:** 8 — Infrastructure and sensor roles are coherent, and the short daytime window leaves broader traffic schedules untested.

## Recommendations

- If the data were synthetic, derive OCSP freshness and rotation from issuer- or responder-specific schedules, and retain the same assertion across observations until its publication or cache state changes.
- If the data were synthetic, tie each scan's SYN packet shape to the emitting process and the specific probe profile. Preserve different TCP option layouts where the observed tool or path warrants them.
- If the data were synthetic, derive the Snort CONNECT alert and Zeek analyzer outcome from the same modeled payload and observation conditions. Preserve real parser rejection where the payload warrants an alert without a parseable HTTP transaction.
- If the data were synthetic, validate the final-minute arrival gradient against the capture policy and apply explicit export-window rules consistently across sources.
