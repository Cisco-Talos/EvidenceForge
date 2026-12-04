# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 78

## Executive Summary

The traffic resembles a segmented enterprise network, with coherent proxy and NAT accounting, ordinary name resolution and directory traffic, and SSH sessions that agree with the server's authentication records. A subset of DNS TXT replies falls below the wire-size minimum for the recorded question and answer, and packet timestamps show narrow, repeatable source-specific offsets across different protocols and traffic directions.

## Evidence For Synthetic

- [contract_gap] In `zeek-core/dns.json` and `zeek-core/conn.json`, 52 of 196 UDP TXT records with answers have 5–6 fewer responder payload bytes than the minimum for a normal response echoing the logged question. At 17:45:58.337557 UTC, UID `C9OhvWxTs7v5vDeMqpb` records one reply of 107 bytes with `missed_bytes=0`. The 56-byte dotted question name and 27-byte TXT answer require at least 113 bytes using conservative DNS record overhead. Name rewriting during sanitization could alter this calculation, so it is evidence of a wire-accounting gap under the visible fields.
- [distribution_texture] All 5,341 unique core/DMZ flow joins within one second place the core start 110.067–118.303 ms after the DMZ start, with a median around 114 ms across both origin directions. Within 1,181 closer DNS matches keyed additionally on DNS transaction ID, question, query type, and answer data, the core RTT is greater for 578 and smaller for 603. On a simple DMZ-client-to-core-resolver path, the outer sensor should enclose the inner measurement. A clock offset can explain the start differences, while mirrored capture queues or asymmetric routing would also be needed to explain the near-symmetric RTT differences.
- [distribution_texture] The Snort packet timestamps are consistently about a quarter second after the native Zeek connection start, including where the entire matching one-query, one-response DNS exchange takes only a few milliseconds. All 49 core DNS alerts had this offset in the 219–300 ms range, median 249 ms. The 27 perimeter DNS alerts show a 225–268 ms range, median 242 ms. The same pattern extends to other rule families on both sensors. An export timestamp or systematic clock skew is possible, although the logs show no evidence of a shared timestamp convention that would establish either.

## Evidence For Real

- Two independently recorded sides of the first visible proxy exchange agree at the appropriate byte scope. The 13:00:08 UTC `proxy_access.log` CONNECT to `api.snapcraft.io:443` has 531 and 146 control bytes plus 2,872 and 29,234 tunnel bytes. The DMZ client leg reports 3,403 and 29,380 TCP payload bytes, the egress leg reports 2,872 and 29,234 payload bytes, and the ASA records the egress source-port translation. The downstream TLS handshake supplies the same SNI.
- In the core sensor, the 13:00:03.987111 UTC query by `10.10.1.31` resolves `FILE-SRV-01.meridianhcs.local` to `10.10.2.20`. The same client starts an SMB connection to that address at 13:00:05.356835 UTC and maps the `ClinicalExports` share about 120 ms into that flow.
- An SSH session from `10.10.3.10:60189` to `10.10.2.30:22` starts at 15:15:01.087517 UTC in core Zeek. The server logs the matching connection at 15:15:05.666010, successful authentication at 15:15:13.185996, and PAM close at 18:57:00.954668 UTC, about 2.19 seconds after the Zeek transport ends.
- DNS includes positive and negative A responses, AAAA with and without IPv6 answers, PTR, SRV, TXT, MX, SOA, and NS records. For example, the core sensor sees `isatap.meridianhcs.local` NXDOMAIN for `10.10.1.32` at 13:04:43.274570 UTC. DHCP records carry consistent client addresses and lease periods with renewals near the expected midpoint.
- The DMZ shows TLS 1.2 and 1.3, resumed sessions, several cipher suites, and failed handshakes. The DB segment shows TLS 1.2 only. Repeated TLS 1.2 connections to the same endpoint/SNI consistently use the same leaf fingerprint, and the passive observation pattern withholds certificate chain file references on TLS 1.3 where the certificate messages are encrypted.

## Detailed Analysis

### Scope and joins

The three Zeek connection files contain 22,955 rows, with 12,099 at the core, 10,418 in the DMZ, and 438 at the DB sensor. Those figures count sensor observations. The joins below use the provided UTC timestamps and exact protocol and tuple, with a same-sensor UID for protocol companions. I joined the 4,398 DNS, 5,447 HTTP, and 3,589 TLS records to their own sensor's connection records. Each of those rows had a matching connection UID and tuple. Where a duration was present, the protocol timestamp fell within its connection interval. HTTP request and response bodies fit within their corresponding TCP payload counters. That internal consistency provides the basis for testing packet invariants and timing.

### DNS contents and wire accounting

The core resolver traffic includes 2,223 positive A answers, 258 successful AAAA responses (90 with returned addresses), 138 successful PTR responses, 102 successful SRV responses, and 223 NXDOMAIN responses across query types. Median RTT is 3.788 ms, with a long tail through 2.279 seconds. The DMZ median is 21.674 ms. Some low TTLs vary across repeated queries and the internal directory answers include fixed longer TTLs, consistent with different cache and authority behavior. DNS joins to outbound activity were evaluated against visible answers and client roles. Cached responses, persistent sessions, and proxy-side resolution can all explain the absence of a fresh lookup.

For UID `C9OhvWxTs7v5vDeMqpb`, `10.10.2.30:51633` queries `10.10.2.11:53` and Zeek reports a 49.789 ms RTT. The reply budget is 107 DNS payload bytes. A normal response echoing the question needs a 12-byte DNS header, 58 bytes for the encoded 56-character dotted name, 4 bytes for QTYPE and QCLASS, a minimum 1-byte answer owner, 10 bytes of fixed resource-record fields, and at least 28 bytes for the TXT string and its length octet. That is 113 bytes before EDNS or additional records, and a 1-byte owner already gives the data the benefit of the smallest possible owner encoding. Across the successful TXT family, 45 replies fall 6 bytes below that bound and seven fall 5 bytes below it. This is a repeated payload-accounting pattern rather than a judgment about the queried domain. A question omitted from a response, exceptional message encoding, or a privacy rewrite that preserved the original byte counter could alter the bound. The affected records do not disclose the raw packets.

### Packet time across Zeek and Snort

The 5,341 core/DMZ pairs use the same protocol and endpoints and a unique match within one second. The direction invariant is visible at 13:00:08.525769 DMZ / 13:00:08.642431 core for `10.10.2.40:59412 → 10.10.3.20:8080` and at 13:01:02.642030 DMZ / 13:01:02.757954 core for `10.10.3.20:46121 → 10.10.2.10:53`. For the stricter DNS comparison, UID `Cw9itbbRfjLhuESHcB` at the DMZ and `CiCDj23jNlFHXfmwQ6` at the core share `10.10.3.10:36603 → 10.10.2.10:53`, question and transaction ID, and report RTTs of 2.689 ms and 4.326 ms respectively. Fixed inter-sensor clock skew cancels out of each sensor's short RTT. The near-even split of RTT differences is consistent with perturbed timestamps and could also reflect capture-path jitter if the topology does not provide nested observation.

For a separate example, `zeek-core/dns.json` UID `C8hsbYEZ0AH2L9CjD` and its connection record put the `10.10.1.42:59316 → 10.10.2.11:53` query at 13:00:11.530849 UTC and close the exchange at 13:00:11.534424 UTC. `snort-core/snort_alert.log` identifies the same TLD and tuple at 13:00:11.760080 UTC, 225.656 ms after the full exchange. Median delays from flow start are comparable across other core alert families, at approximately 253 ms for BitTorrent, 251 ms for HTTP CONNECT, and 269 ms for STUN. A stable clock correction or logging layer could account for much of this effect, so I treat it as distribution evidence rather than a stand-alone chronology contradiction.

### Proxy, TLS, and firewall behavior

There are 3,676 DMZ destination-port-443 observations versus 733 on port 80. The core sees 2,444 port-8080 flows and 2,367 HTTP CONNECT requests, including a mix of success, authentication challenges, gateway failures, and policy denials. In `proxy_access.log`, 1,390 inspectable tunnel IDs each have a setup and one or more inspected requests. I found no inspected request before its own setup at the recorded second precision, nor did the summed recorded inspected byte counts exceed the corresponding tunnel counters. Destination names span enterprise SaaS, update services, package registries, and the organization's public application. The records support those roles through observed HTTP, proxy, and SNI fields.

The DMZ TLS rows include 1,982 established TLS 1.3 sessions and 1,180 established TLS 1.2 sessions. Suites include `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`, and `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`. In the early proxy example, DMZ `http.json` UID `COhS2xCGeefmZmLPNX` timestamps CONNECT at 13:00:08.623068 UTC. The separate proxy egress flow `C33fS9njSsSrgJ5EOt` begins at 13:00:08.665590 UTC and negotiates TLS at 13:00:08.865614 UTC. The ASA translates `10.10.3.20:50990` to `203.14.220.1:2825`. One-second ASA timestamps support the join without establishing sub-second order. Across 9,452 joined ASA build/teardown and DMZ Zeek TCP/UDP flows, the TCP durations showed no difference greater than two seconds where Zeek provided a duration. Distinct firewall UDP teardown timing is consistent with idle state lifetime.

### Segmentation, traffic intensity, and lateral movement

The DB sensor sees 262 MySQL connections from `10.10.3.10` to `10.10.4.10`, including 198 normal closes and a mix of responder/originator resets and partial observations. DHCP identifies multiple endpoint roles, and the core sensor includes 2,006 Kerberos, 1,137 LDAP, and 60 DHCP connections. The 60 DHCP rows are renewals. For example, `MAC-MROSS-01` receives 7,200-second leases at 13:00:31 and 13:59:27 UTC, consistent with state already established before the visible interval.

Core hourly volumes are 1,778, 3,055, 1,709, 1,627, 2,031, and 1,899. The 14:00 hour includes a port sweep. From 14:40:07.996773 to 14:40:15.976358 UTC, `10.10.3.10` sends MySQL-port traffic to 253 distinct addresses in `10.10.2.0/24`, yielding 248 `S0`, four `REJ`, and one `RSTO`. The source's targeted database traffic and the subnet sweep are distinguishable by role, destination fan-out, and state. Core port 445 likewise includes 469 normal completions and 247 unanswered attempts. Port 3389 includes 19 normal completions, 41 unanswered attempts, and two rejections. This contrasts with the single established core port-5985 flow from `10.10.3.10` to `10.10.2.20` at 16:40:13.364536 UTC. The roughly 13:00–19:00 UTC sample can support hour-to-hour and scan-vs-service analysis. The supplied window leaves overnight activity untested.

## Synthetic Indicator Summary

| Category | Source family | Scope | Why it affected the score |
|---|---|---|---|
| `contract_gap` | Core Zeek DNS and connection statistics | 52 of 196 TXT responses with returned data | The same 5–6-byte wire-size shortfall recurs when the logged question is echoed, implicating per-transaction payload accounting. |
| `distribution_texture` | Core and DMZ Zeek | 5,341 flow pairs and 1,181 exact DNS transaction comparisons | Nearly identical offsets across both traffic directions plus symmetric RTT differences suggest a source-clock or timestamping model. |
| `distribution_texture` | Core and perimeter Snort with Zeek | 76 DNS alerts, with similar lags in unrelated rule families | A narrow post-start lag recurs regardless of application duration, including packet alerts timestamped after milliseconds-long DNS exchanges. |

## Realism Score by Category

- **Field format accuracy:** 8 — Zeek UID, tuple, TLS, and HTTP fields agree on most checks, with a recurring wire accounting issue in TXT traffic.
- **Temporal patterns:** 6 — Hourly demand and scan bursts vary, while the sensor-to-sensor lag and alert offsets are unusually regular.
- **Cross-source correlation:** 8 — Proxy, NAT, Zeek and SSH corroboration is strong, with clock and packet-time semantics limiting sub-second reconstruction.
- **Behavioral realism:** 8 — Directory, database, SMB, interactive SSH, and proxy traffic vary in duration and connection state by role.
- **Environmental consistency:** 8 — Workstations, directory servers, proxy, internet-facing application, and DB have distinct and internally plausible visibility.

## Recommendations

- If this were synthetic, derive DNS query and response byte counters from the full encoded message, including the echoed question, answer owner encoding, TXT string length octets, and optional EDNS records. Validate that privacy rewrites preserve both message lengths and the interpretation of the counters.
- If this were synthetic, use a common packet timeline to derive first-packet times and RTTs across sensor taps, then apply documented clock skew or capture-queue delay where the network path warrants it. Check the same-packet relationships in both traffic directions.
- If this were synthetic, timestamp each IDS row from the packet that triggered its rule and keep collector arrival time separately where that distinction is modeled. Include short DNS exchanges and multi-packet HTTP/SSH signatures in the timing checks.
