# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic
**Verdict Confidence:** 93
**Synthetic-Confidence Score:** 85

## Executive Summary

The six-hour export has credible network segmentation, transport behavior, and application-layer detail. The strongest departures are inconsistent byte counts across explicitly labeled proxy tunnels, a wide spread in firewall lifetimes for equivalent DNS exchanges, and two IDS feeds whose alert times cluster at nearly the same delay from flow start across unrelated protocols. Several bidirectional UDP flows also carry a connection state that conflicts with their packet histories.

## Evidence For Synthetic

- [contract_gap] At 15:14:35 UTC, `PROXY-01.meridianhcs.local/proxy_access.log` line 1381 labels a successful CONNECT as `proxy_action=tunnel` and records 556 client-to-server tunnel bytes. Core UID `CZHvchu3shwMv6c320X` accounts for all 556 bytes plus the 254-byte CONNECT request. The corresponding DMZ TLS flow `CwT6mlVJo8fNV8a9Qqy` reports 813 originator bytes, 257 more than the tunnel carried. The reverse stream agrees at 37,381 bytes and both Zeek legs report zero missed bytes. I found 16 differing client-to-server counts among 86 conservatively paired tunnels with zero reported missed bytes on both legs.
- [distribution_texture] `fw-perimeter/cisco_asa.log` reports UDP connection durations of 2–118 seconds for 919 paired proxy-to-resolver exchanges from `10.10.3.20` to `10.10.2.10:53` with one packet each way and matching Zeek IP byte totals. Even successful A lookups for the same name show this spread. Connections `1687171` and `1689791` both carry 151 bytes for `pypi.org` but log 5- and 75-second durations. Their Zeek packet spans are 25.319 and 34.373 ms.
- [distribution_texture] Of 145 Snort alerts, 130 match a Zeek transport tuple within one second on the corresponding sensor. Every matched alert lands 221–311 ms after connection start. The medians are 249.790 ms on core and 252.716 ms on perimeter. The band covers DNS-query signatures, TCP connection-scan alerts, TLS fingerprint alerts, and STUN. A consistent collector delay could contribute, but the same narrow band across sensors and trigger types points to fixed-offset alert placement.
- [hard_contradiction] `zeek-core/conn.json` UID `CRffOpbnU7o7unSJ3f` at 17:05:04.005837 UTC and `zeek-dmz/conn.json` UIDs `CG92wTt2VPy0eaRkGW` and `CcxCAngBI7WfmNNfEm` all report UDP `conn_state=OTH` even though `history=Dd`, both endpoints sent payload, and `missed_bytes=0`. For native Zeek UDP connection state, traffic in both directions yields `SF`. A transformed export with a different state definition could explain these three rows.
- [distribution_texture] Repeated OCSP GETs with identical encoded requests and matching issuer hashes, serial, `thisUpdate`, and `nextUpdate` have widely differing clean response body sizes. In the core records, four responses for serial `295968C837D7341195EA6EA38A0AD934` measure 1,545, 1,481, 2,228, and 2,279 bytes. A response can vary through encoded fields outside those logged, so the evidence is the recurrence across internal and public responders, along with the size spread.

## Evidence For Real

- Connection state and duration vary meaningfully by role and service. Core includes 5,066 completed TCP flows, 1,404 unanswered SYNs, 260 resets, and 44 rejections. Established SSH sessions span much longer intervals than DNS or typical web requests. At the perimeter, unanswered probes coexist with completed traffic and NAT-aware firewall lifecycle records.
- DNS includes A, AAAA, TXT, PTR, and SRV traffic, as well as smaller NS, MX, and SOA populations on core. Responses include negative results such as `wpad` for workstation `10.10.1.33` at 13:57:42.335891 UTC. Core DNS median RTT is 3.762 ms with a 99th percentile of approximately 977 ms. The combination of local, recursive, and reverse lookups has plausible role and latency differences.
- Application-layer and transport observations often agree in ways that preserve protocol semantics. Successful CONNECT transactions have zero HTTP response body length while the proxy accounts for the tunnel payload separately. TLS 1.3 records omit visible certificate chains, and TLS 1.2 full handshakes include certificate evidence with compatible leaf key types. Inspected chains have consistent issuer and subject relationships, and each X.509 fingerprint matches the SHA-1 of its referenced certificate file.
- Role boundaries are visible across independently named sources. The DB sensor's 273 MySQL flows originate from `10.10.3.10` and target `10.10.4.10:3306`. The core sensor sees DNS, Kerberos, LDAP, and file sharing. eCAR and DHCP identify Macs on the workstation segment, while Zeek records ordinary proxy connections for those addresses.

## Detailed Analysis

### Scope, routing, and transport

I parsed the JSON records for the three Zeek sensors and used tuples and timestamps to compare them with Snort, firewall, proxy and selected endpoint records. Timestamps below are on November 2, 2026, in UTC. The Zeek connection window extends from 13:00:03.868779 to 18:59:50.397458. Core, DMZ and DB carry 12,230, 10,481 and 430 connection rows respectively. These are per-sensor counts. The same traffic can appear at multiple sensors with different UIDs. All 4,385 DNS, 5,547 HTTP and 3,668 TLS records joined to local Zeek connections and agreed on the logged endpoint tuple. Their timestamps fell within the respective connection spans. I used matching as a basis for comparing fields and timing.

Core TCP is approximately 74% `SF` and 21% `S0`. The corresponding DMZ shares are 70% and 27%. On core, TCP/8080 has 2,483 completions among 2,487 flows. DMZ shows more unanswered traffic on externally probed ports, including 411 of 422 TCP/445 and 90 of 91 TCP/3389 flows in `S0`. The rest of the core TCP population shows rejections, resets and partial closes. Core carries 2,106 Kerberos-port flows across TCP and UDP and 1,143 TCP/389 flows. No port-123 flow appears in the three sensor exports. The traffic visible in this six-hour interval cannot establish the deployment's NTP collection or overnight behavior.

Core hourly counts are 1,681, 3,138, 1,770, 1,758, 2,146 and 1,737. The DMZ has a simultaneous 14:00 UTC peak. Both see several thousand of the same network exchanges by tuple and time, so the shared peak is partly a shared vantage observation. The data show daytime variation and network probing. They cover portions of a single day, limiting any inference about weekday cycles, overnight backups, or shift changes.

The anomalous UDP state is clearest in core UID `CRffOpbnU7o7unSJ3f`, from `10.10.1.31:65159` to `34.104.202.247:3478`. It records a 399-byte datagram from the originator and a 153-byte datagram from the responder, exactly one packet per side. The core Snort feed identifies a STUN Binding Request for the same tuple at 17:05:04.267426. Two perimeter observations on UDP/3478 have the same `OTH` and bidirectional `Dd` combination. The state issue is narrowly scoped to three connections. For TCP, I separately tested the lower bound of 40 IPv4 and TCP header bytes per observed packet plus the stream payload. Every deficit occurred on rows with nonzero `missed_bytes`, where Zeek can infer stream bytes in gaps.

### DNS, firewall, and timing

Core recorded 2,348 A, 297 AAAA, 264 TXT, 158 PTR and 103 SRV requests, plus 18 requests across three other types. All answers had a corresponding TTL, and observed positives and negative results carried appropriate answer presence or absence. There are familiar local suffix and single-label misses. The 60 DHCP observations are renewals with `REQUEST` and `ACK`. Renewal intervals on eight identified clients cluster near half their lease time, with lease durations from 3,600 to 14,400 seconds. Renewal-only coverage is compatible with pre-existing leases.

A clear name-to-flow link is `CmN2OeyFuu5qT4yxIk` in `zeek-core/dns.json`, where `10.10.1.31` resolves the file server to `10.10.2.20` at 13:00:03.868779 with RTT 0.678 ms. Core then opens SMB flow `C48vC73LynYi2GtPwPK` to `10.10.2.20:445` at 13:00:05.356666, followed by the matching ClinicalExports share mapping at 13:00:05.476774. Another mapped SMB flow, `CxQhZyV63qeVw3uEu`, has both the SYSVOL mapping and a policy-file read on the same flow.

ASA lifetimes legitimately run past the last packet while state awaits removal. The issue is the breadth of those lifetimes under closely matching conditions. I paired ASA UDP build and teardown by connection ID, then joined the build to DMZ Zeek by exact endpoint tuple and time. Among same-direction proxy-to-resolver flows with exactly one request and one response and equal IP byte totals, the 919 records to `10.10.2.10:53` have durations spanning nearly two minutes. Restricting further to 36 successful A lookups for `pypi.org` gives 5–75 seconds, with a median of 21. The 5- and 75-second examples have identical byte totals and ordinary packet-level RTTs. A stateful firewall with a consistent DNS rule would usually have a much tighter idle or inspection timer. Multiple policies or asynchronous cleanup could widen it. The records show the same interface pair, resolver and application and supply no indication of a different class of termination.

For the IDS check, I matched the closest flow within one second on both endpoint addresses, both ports and the protocol, allowing reversed orientation. Core has 61 matches and perimeter has 69. Core ranges from 222.144 to 296.605 ms and perimeter from 221.385 to 311.238 ms. In core, the `.to` DNS-query alert at 18:52:59.893647 matches `CiP6HurqS3eoN9O6q5`, whose packet span is 9.267 ms and start is 18:52:59.612219. The alert timestamp falls approximately 272 ms after the observed response. Across both sensors, 75 of the 77 joined DNS alerts appear after the measured response. The duration for the matching SSH scan alert's connection is about 13,321 seconds, yet its alert also appears about 297 ms after flow start. A stable offset is plausible in aggregated timestamps. Device clock data and packet-level alert timestamps would be needed to determine its origin.

### Proxy, HTTP, and TLS

DMZ records 3,844 TCP/443 flows and 696 TCP/80 flows, with both established traffic and probes. Its TLS log contains 2,288 TLS 1.3 records and 1,011 TLS 1.2 records, plus four without a negotiated version. There is a modern mix of AES-GCM and ChaCha20 and some TLS 1.2 CBC on older-looking paths. Windows update, package repositories, CDNs, application vendors and direct public sessions appear alongside local application traffic. DNS precedes many proxy TLS opens on the same DMZ sensor. For example, `CrKKi9aPNqEkAtovIG` at 13:01:06.058447 provides a reply after 78.030 ms that includes `13.107.45.51`. The proxy uses that address in `CdBarDHJeoQ6OfAIqR` at 13:01:06.140502 and presents `static.licdn.com` as SNI.

To test tunnel accounting, I paired successful CONNECT access rows with core HTTP and TCP flows by client, CONNECT authority, time, and the sums of control and tunnel bytes. I identified the DMZ outbound TLS leg by proxy address, destination port, SNI, matching server-to-client tunnel count, start proximity within 700 ms, and duration within 50 ms of the reported tunnel duration. I kept the 86 pairs with one candidate at each step and zero reported missed bytes on both legs. In 16, originator bytes differ by −138 to +257 between the tunnel and the upstream connection. At 15:14:35 the proxy records 556 client tunnel bytes and 37,381 server tunnel bytes. Core shows 810 client bytes and 37,610 server bytes, which include 254 and 229 control bytes respectively. The matched TLS connection shows 813 client bytes and 37,381 server bytes with ordinary `ShADadfF` history and `SF`. The correspondence is strongest in the server direction. A tunnel that transparently forwards TLS should preserve its application byte stream in each direction, while actual interception or additional upstream data would warrant explicit evidence. The sample was selected for unambiguous matches with reverse agreement. It does not estimate the mismatch rate for every CONNECT.

The OCSP observation is independent of TLS chain visibility. I grouped Zeek HTTP FUIDs by identical GET host and URI, OCSP issuer hashes and certificate serial, and the reported status interval. The body length varied in 5 of 9 observed groups on core, 17 of 70 on DMZ, and the one group on DB. Core `ocsp.json` FUIDs `F2gQ7MVOAziYG1ScMaI`, `FjBcp2G5magW8A3kVV`, `FUDNQnVvpHQbdYPIdj`, and `FDabhxPgd6yEmTHwMb` offer a clear example. They all report the same certificate status period and their referenced HTTP GETs and file rows agree on size, yet the bodies differ by up to 798 bytes across the four requests. In DMZ a repeated public-responder request for serial `440DCCFD963F57DB9C` ranges from 1,317 to 1,851 bytes for the same status epoch. Cached signed responses typically have a stable representation. Encoding, responder-certificate inclusion, or different responder implementations can also vary, and the supplied records do not expose enough structure to isolate those explanations.

### Weighing the alternatives

A sanitized production export could preserve the strong application semantics while changing collection timestamps or normalizing some connection state. A local firewall policy could also account for some spread in UDP lifetime, and hidden proxy-side activity could explain a particular tunnel. The evidence against production comes from the combination of byte-accounting breaks on apparently intact CONNECT legs, a broad timer distribution under the same observed DNS policy conditions, and tightly constrained alert placement across unrelated trigger types. The narrow UDP state conflict adds a separate source-native defect. The score reflects those observable issues and gives substantial weight to the credible surrounding traffic.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Why it affected the score |
| --- | --- | --- | --- |
| `contract_gap` | Proxy, Zeek HTTP and Zeek TLS/connection | 16 of 86 selected gap-free tunnel pairs | Transparent tunnel payload totals disagree with the corresponding upstream stream. Strong effect. |
| `distribution_texture` | ASA and Zeek DNS/connection | 919 paired two-packet flows to one resolver | Teardown lifetimes span 2–118 seconds, with substantial variation even within one successful query name and type. Strong effect. |
| `distribution_texture` | Snort and Zeek connection | 130 joined alerts across two sensors | Diverse signature families share a 221–311 ms start-relative timestamp band. Strong effect with collection-clock uncertainty. |
| `hard_contradiction` | Zeek UDP connection state | 3 connections on core and DMZ | `OTH` conflicts with native UDP state for two active endpoints. Clear effect with narrow scope. |
| `distribution_texture` | Zeek OCSP, HTTP and file analysis | 23 grouping keys across three sensors | Identical requests and unchanging status windows often have substantially different complete body lengths. Supporting effect. |

## Realism Score by Category

- **Field format accuracy:** 8 — Zeek application fields and certificate records are coherent overall, with three contradictory UDP state values.
- **Temporal patterns:** 5 — Business-hour volumes and protocol RTTs vary credibly while firewall lifetimes and IDS alert placement depart from expected timing.
- **Cross-source correlation:** 7 — Most protocol, transport and routing relationships are plausible, with recurrent upstream tunnel byte discrepancies.
- **Behavioral realism:** 8 — Host roles, proxy usage, DNS lookups, service activity and scan noise are distinguishable and plausible within the observed period.
- **Environmental consistency:** 8 — Core, perimeter and DB visibility reflect distinct roles, with the strongest anomalies concentrated in how a few source families represent the same traffic.

## Recommendations

- If this were synthetic, derive both legs of a successful CONNECT tunnel from the same directional stream totals. Keep request and response control bytes separate from tunnel traffic and represent upstream injection or interception explicitly when modeled.
- If this were synthetic, derive ASA DNS teardown from the actual inspection or idle timer for the corresponding policy. Use packet timestamps and documented termination conditions to explain deviations within an otherwise homogeneous traffic class.
- If this were synthetic, time IDS alerts from the packet or protocol field that satisfies the signature, then apply sensor-specific clock and collection behavior.
- If this were synthetic, derive Zeek UDP connection state and history from the same packet-direction observations and validate bidirectional rows against the native state rules.
- If this were synthetic, reuse the serialized OCSP response for a given cache entry and derive HTTP body length and file size from those bytes. Model any representation changes that produce distinct response lengths.
