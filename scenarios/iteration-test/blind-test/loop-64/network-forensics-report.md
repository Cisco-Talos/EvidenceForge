# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 82  
**Synthetic-Confidence Score:** 69

## Executive Summary

The network records behave like a well-modeled production capture across DNS, TLS, routing, NAT, and firewall enforcement. The clearest discrepancy is in opaque proxy tunnels, where client-side byte accounting reconciles with the proxy but a recurring subset of clean upstream connections carries a different payload count. Late endpoint connection timestamps and a narrow IDS timing pattern add weight, though both depend on how the collectors assign timestamps.

## Evidence For Synthetic

- [contract_gap] Opaque CONNECT tunnels show a directional byte discrepancy with no corresponding Zeek gap. Of 688 uniquely matched proxy tunnels with a same-sensor upstream connection opening within 0.5 seconds, bilateral FIN closure, and `missed_bytes=0` on both legs, 94 (13.7%) differed between the proxy's tunnel byte counters and the upstream TCP payload counters. For `public.tableau.com` at 13:05:32 UTC, `PROXY-01.meridianhcs.local/proxy_access.log` line 6 records 535 client tunnel bytes. The ingress connection's 853 bytes equal 318 CONNECT control bytes plus the 535 tunnel bytes. The upstream connection records 639 client bytes, while both sides agree on 11,486 server tunnel bytes. Both paths are visible in `zeek-dmz/conn.json` under `CNo33GBczBRkw80wnkv` and `CWEMgXBnipxNTHJgCxE`. This would require proxy behavior, counter scope, or a join ambiguity beyond what the recorded tunnel mode and surrounding records explain.
- [contract_gap] On established TCP/445 flows, 37 of 930 matching endpoint `FLOW/CONNECT` observations were more than 350 ms after the latest same-tuple Zeek close, and seven were more than a second late. At 18:04:09.051871, `zeek-core/conn.json` records `C5orLGVyh3BUWvDpC2` from `10.10.2.10:56744` to `10.10.2.21:445`, with `duration=0.199710`, `conn_state=SF`, `history=ShADadfF`, and `missed_bytes=0`. `FILE-LNX-01.meridianhcs.local/ecar.json` line 1310 reports the inbound CONNECT at 18:04:10.716, 1.464 seconds after closure. Endpoint delivery lag or a different timestamp definition could produce this ordering, so I scored the pattern as an observation inconsistency.
- [distribution_texture] The microsecond Snort timestamps often track a narrow offset from flow start across signatures with different packet triggers. The 71 core alerts have a median offset of 251 ms and an interquartile range of 243–264 ms against the nearest tuple in `zeek-core/conn.json`. The 102 perimeter alerts have a median of 248 ms and an interquartile range of 236–267 ms against `zeek-dmz/conn.json`. For example, the perimeter APT user-agent alert at 15:05:21.015561 follows the flow open by 223 ms and the HTTP request by 197 ms, below the 225–268 ms range for the 27 perimeter packet-query DNS alerts. Clock offsets, capture paths, or export timing could produce a substantial part of this pattern. I weighted it below the byte discrepancy.

## Evidence For Real

- The three Zeek sensors expose distinct vantage points. Core sees client-to-resolver, directory, and SMB traffic. DMZ exposes proxy ingress and public egress. Database traffic includes 262 MySQL-analyzed connections, with all 198 successful observations of that service in `zeek-db/conn.json` sourced from the web tier at `10.10.3.10` and destined for `10.10.4.10`. The mix of successful sessions, resets, and refusals is plausible for a service path.
- Firewall records support observed placement and reachability. For 422 inside/DMZ ACL denials in `fw-perimeter/cisco_asa.log`, the same tuple appears at the source-side Zeek sensor as `S0`, with one originating packet and no reply. For example, at 13:07:13 the firewall denies `10.10.3.10:48344 → 10.10.2.30:8080`, and DMZ UID `CMf3bhFkA4o8WYS0yf` records the unanswered attempt. An allowed egress leg at 13:00:08 carries a matching dynamic NAT translation for proxy source port 50990.
- DNS exhibits operational variety. `zeek-core/dns.json` contains A, AAAA, PTR, SRV, TXT, MX, SOA, and NS. There are empty successful AAAA responses for internal names, NXDOMAIN for `isatap.meridianhcs.local`, occasional SERVFAIL and REFUSED responses, and both UDP and TCP DNS. The DHCP renewals on multiple clients vary around half the advertised lease interval.
- Transport and application semantics generally agree. HTTP body counts fit the enclosing TCP payload. TLS 1.2 certificate-bearing connections pair RSA and ECDSA suites with compatible leaf keys, and the observed leaf SANs cover the associated SNI values. For example, on `C33fS9njSsSrgJ5EOt` the TLS 1.2 connection to `api.snapcraft.io` links to leaf FUID `Fj1xLMP7Dt2NSnCEP9u` and a separate issuer certificate.
- Independent capture copies show realistic observation differences. For example, a Core/DMZ pair at 13:08:16 (`CIEX1n2JVb2KgBFMrRe` / `CehqGPLzai6OdpGFvdG`) has the same payload counters, but the DMZ side sees fewer packets, reports 2,195 missed bytes, and records gap flags. That is consistent with a different capture outcome.

## Detailed Analysis

### Scope and method

I parsed the three Zeek sensor exports and checked the TCP, UDP, and ICMP distributions, the DNS, HTTP, and TLS rows by sensor-local UID, and selected cross-source relationships in files, certificates, firewall, IDS, proxy, DHCP, and eCAR telemetry. Zeek contains 12,099 Core, 10,418 DMZ, and 438 database connection records. I used the visible approximately 13:00–19:00 UTC window on 2026-11-02 and interpreted ASA and Snort timestamps in that window using matching tuples. This window supports within-day comparisons. It gives no basis for judging night or weekend behavior.

### Transport, coverage, and lateral activity

Core has 9,696 `SF`, 1,626 `S0`, 444 `OTH`, 160 `RSTO`, 81 `RSTR`, and 41 `REJ` connections, plus 51 established-without-full-close records across `S1`, `S2`, and `S3`. DMZ has a higher `S0` share (2,515/10,418) than Core (1,626/12,099). Most of the DMZ `S0` rows are TCP with one SYN and no responder packet. Both external scanning and firewall-filtered internal attempts contribute to that mix. A tuple/transport match within five seconds identified 5,347 Core/DMZ copies with a median clock observation offset of 114 ms. I treated these as different views of shared flows when interpreting volume and protocol distributions.

Core's 2,006 port-88 and 1,137 port-389 records and DNS SRV lookups for `_kerberos._tcp.meridianhcs.local` are consistent with directory infrastructure at `10.10.2.10` and `10.10.2.11`. Baseline SMB includes controller-to-controller activity and file-server traffic, with distinguishable mappings such as `ClinicalExports` and file-access rows. Among successful Core connections on representative admin ports, the median duration is 3.45 seconds on TCP/445, 22.6 minutes on 3389, and 44.6 minutes on 22. Port numbers or duration alone cannot attribute an interactive session.

### DNS and web protocols

All 4,398 DNS, 5,447 HTTP, and 3,589 TLS rows had a same-sensor parent connection with an identical address and port tuple and an application timestamp inside the parent interval. For DNS, the recorded RTT also fits inside its enclosing interval. In the Core view, DNS RTT spans 82 microseconds to 2.279 seconds. TTLs include common internal settings and shorter or declining external values, while repeated authoritative answers for the same question and client/resolver pair retain stable TTLs. In the DMZ, 509 proxy-originated TLS sessions had a same-origin DNS answer containing the destination address within one second before the TLS timestamp. For `public.tableau.com`, DNS UID `CVV3zBy77rI66Pk92P` at 13:05:32.837151 answered `44.238.150.91` and `44.238.151.91`. The 30.978 ms RTT places the answer before the upstream TCP open at 13:05:32.883739. I treated other lookups as potentially cached or outside the capture path.

In DMZ HTTP, 2,284 successful CONNECT transactions exceed the observed plain HTTP GET count of 440. CONNECT failures include 403, 407, 502, 503, and 504. The 3,167 DMZ TLS observations include 1,984 TLS 1.3, 1,180 TLS 1.2, and three rows without a negotiated version. Client proxy-control traffic and upstream TLS are separate legs. Counting every CONNECT as a plaintext web visit would overstate plaintext application traffic. Core hourly flow counts for 13:00 through 18:59 UTC were 1,778, 3,055, 1,709, 1,627, 2,031, and 1,899. A workstation proxy client at `10.10.1.21` also shows bursts, with a 2.15-second median and 105.8-second 90th-percentile gap between 433 successful HTTP connection starts.

### Proxy accounting and observation timing

I isolated `proxy_action=tunnel` records with explicit control and tunnel counters. I matched the client side by client IP, CONNECT host, and timestamp and the upstream side by proxy origin, SNI, destination port, and time. This excludes inspected tunnels marked `tunnel-setup` or `ssl-inspect`. All 892 unique client-side pairs reconcile both ingress TCP payload counters as control plus tunnel bytes. Of those, 885 also had a unique upstream TLS candidate in a two-second search window. In the stricter 688-pair subset, a second example at 13:13:50 UTC is `static.clearstream.io`. Proxy line 123 and ingress UID `CPQ0oSmxIx0XL6bHE8` imply 3,172 server tunnel bytes. Upstream UID `CTW2minSv0YwjsE5doL` records 4,426 server bytes. Both direct joins show normal TCP closure and zero reported loss. Buffering, unlogged proxy behavior, or an SNI/time mispair could account for individual cases. A measured source-specific scope for the two counters would make the distinction testable.

For endpoint timing I joined eCAR `FLOW/CONNECT` and successful Zeek TCP by four-tuple and compared each endpoint timestamp to the latest close among matching sensor views. Seventeen of the 37 late TCP/445 records are inbound to `FILE-LNX-01`, including six of the seven more than one second late. The concentration makes collector-specific timing plausible. By contrast, none of 390 observed MySQL connection directions had the endpoint report more than 350 ms after the latest Zeek close. The normalized record name `CONNECT` and `timestamp_ms` leave event time and observation time ambiguous. For the two Mac addresses, the eCAR records and DHCP observations establish endpoint and address associations, with no assumption that a Zeek observation is Mac-native telemetry.

All 173 alerts had a corresponding candidate on the expected Zeek sensor by transport/endpoints and nearest time. DNS signatures agree with the visible query suffixes in examples. For alerts keyed to a protocol field, I compared the alert both to transport open and to the application record. An APT user-agent example is `CqqqEFFmASel3Z899P0` in `zeek-dmz/http.json` at 15:05:20.818438, with the corresponding Snort alert at 15:05:21.015561. A packet-aligned DNS comparison provides a rough clock reference. The supplied records do not establish that the two collectors share one clock or identical packet paths, which limits the conclusion to timing texture.

## Synthetic Indicator Summary

| Category | Affected source family | Observed scope | Effect on synthetic-confidence score |
|---|---|---|---|
| `contract_gap` | Explicit proxy and DMZ Zeek TCP/TLS | 94 of 688 tightly matched opaque tunnels with zero Zeek gap counters | Largest contribution. Upstream payload diverges despite exact ingress reconciliation and clean closure on both legs. |
| `contract_gap` | eCAR endpoint FLOW and Zeek TCP | 37 of 930 TCP/445 endpoint observations exceed the latest observed close by more than 350 ms, and seven by more than one second | Moderate contribution. The lag is concentrated by host and leaves an unreported distinction between event and observation time. |
| `distribution_texture` | Snort and Core/DMZ Zeek | 173 alerts across both sensors, spanning DNS, ICMP, HTTP, TLS, and other TCP/UDP signatures | Small contribution. Alert timing clusters near one transport-relative offset across different triggers, with plausible clock or export explanations. |

## Realism Score by Category

- **Field format accuracy:** 9 — Zeek tuples, TCP histories, byte minima, DNS answers, HTTP body sizes, and TLS leaf fields passed the direct checks.
- **Temporal patterns:** 8 — Human-scale bursts and different service cadences are visible. IDS-relative timing and some late endpoint observations reduce the score.
- **Cross-source correlation:** 7 — Network protocols join cleanly. The opaque proxy counter gap and endpoint timing remain visible.
- **Behavioral realism:** 8 — Proxy usage, DNS and DHCP, public probing, and internal service traffic have plausible observed patterns.
- **Environmental consistency:** 8 — Core, DMZ, database, proxy, and firewalls have distinct, coherent coverage within the six-hour window.

## Recommendations

- If these are synthetic records, derive opaque tunnel payload counters once for both relay legs. When counters differ because of a proxy decision or partial capture, represent that reason and its byte scope in the relevant records.
- For endpoint FLOW rows, preserve the occurrence time separately from delayed collection when both are modeled. Check that established TCP CONNECT events use the same occurrence interval as their matching flow, especially on short SMB sessions.
- Anchor IDS alerts to the packet or application phase evaluated by the signature, and apply any sensor clock or delivery effects separately. Validate the offsets on signatures tied to packets with visible DNS or HTTP companions.
