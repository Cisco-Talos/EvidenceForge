# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 92  
**Synthetic-Confidence Score:** 82

## Executive Summary

The network telemetry is convincing at the sensor level, with role-specific traffic, realistic DNS cache behavior and consistent overlap between observation points. Nine ordinary CONNECT tunnels report fewer downstream bytes than the linked origin's TLS 1.2 certificate chain alone would require, including eight cases where both Zeek legs reported zero missed bytes. A narrow SSH authentication delay across several servers provides secondary evidence of synthetic timing.

## Evidence For Synthetic

- [contract_gap] Plain, successful CONNECT tunnels violate TLS byte conservation. In `PROXY-01.meridianhcs.local/proxy_access.log` line 1372, a tunnel to `registry.npmjs.org` reports 2,291 downstream tunnel bytes at 15:13:44 UTC. The corresponding DMZ client leg `CnAYzGVIkGoKKwfCFr` and origin leg `C5Yh4FBsWKQk3noTSby` both report zero missed bytes. The origin leg has 3,684 server payload bytes, including two observed TLS 1.2 certificates totaling 2,937 bytes. The transparent tunnel would need to carry both certificates before it could carry the rest of the server handshake and response. Nine of 817 uniquely matched plain tunnels exhibit this certificate-byte shortfall.
- [distribution_texture] All 16 tuple-matched public-key SSH authentications sampled across APP-INT-01, DB-PROD-01, WEB-EXT-01 and PROXY-01 take 6.631–13.218 seconds from first TCP observation to the receiver's `Accepted publickey` message, with a 9.516-second median and no fast cases. For example, `zeek-core/conn.json` UID `Cy1TwdRf7jX1qxEfFwE` opens at 13:12:01.912927 and DB-PROD-01 accepts the same source tuple at 13:12:11.540821. Three matched password successes fall in the same band. Shared client or authentication policy could account for these delays, so this carries less weight than the tunnel failure.
- [weak_signal] Six of eight DHCP clients have a first visible `REQUEST/ACK` by 13:04:37.730155 even though their leases span 3,600, 7,200 and 14,400 seconds. For example, `zeek-core/dhcp.json` places MAC-MROSS-01's 7,200-second lease renewal at 13:00:31.176521 and WS-OHADDAD-01's 14,400-second renewal at 13:04:02.332106. Workstation wake-up at the start of a workday is a plausible explanation. I gave the common phase little weight.

## Evidence For Real

- DNS caching is internally coherent. In `zeek-core/dns.json`, 20 consecutive nonauthoritative A response pairs for the same client, resolver, name and answer set arrived within the prior TTL. All 20 TTLs decayed by the elapsed time to within two seconds. For example, `C9QeMfLDwBtPJGG3Jq` gives `ocsp.digicert.com` a TTL of 443 at 16:30:51.155866, and `CbhOuKFjGHSy8jO2EW` gives the same result a TTL of 200 precisely 243.048 seconds later.
- The connection profiles fit the collection points. The DB sensor records 273 MySQL connections, including 221 successful sessions from `10.10.3.10` to `10.10.4.10`. At the perimeter, 411 of 422 DMZ port-445 attempts are unanswered, whereas the core has 444 successful port-445 flows and 224 SMB file observations. The resulting distinction between external probing and internal file access is credible.
- The firewall's state machine and the passive sensor's state machine produce distinct but compatible timing. Core UID `CyyEBXUw8QvJZ9u5sAH` at 14:40:34.983857 has a single SYN and no qualifying connection duration. The corresponding ASA connection 1685167 builds at 14:40:35 and closes at 14:41:05 with `SYN Timeout`.
- The TLS and file records preserve protocol distinctions. None of the 2,460 TLS 1.3 rows claims a visible certificate chain. Where a leaf is present for an established TLS session with SNI, the names match the 704 tested SNI observations. All 1,308 certificate fingerprints match the SHA-1 digest of their corresponding Zeek file records.
- Content controls produce plausible telemetry. The DMZ records 2,450 CONNECT requests alongside some plain HTTP and upstream TLS. The proxy source distinguishes authentication responses, TLS inspection and transparent tunnels. Snort's DNS suffix alerts match the observed query suffix on all 77 tuple-joined alerts across the two sensors, including NXDOMAIN, SERVFAIL and normal responses.

## Detailed Analysis

### Capture scope and connection behavior

The three Zeek sensors contain 23,141 connection records dated November 2, 2026. Core connection starts span 13:00:03.868779–18:59:50.397458 UTC. The roughly six-hour daytime window is sufficient to compare bursts and role-specific patterns. Overnight behavior falls outside the observation window.

I joined each DNS, HTTP and TLS record to `conn.json` by sensor-local UID and compared all four tuple fields. All 4,385 DNS, 5,547 HTTP and 3,668 TLS records had matching tuples, and their timestamps fit inside the corresponding connection intervals within 1 ms. Across sensors, I matched using the tuple, protocol and time. For example, 1,148 cross-sensor DNS pairs matched on tuple, query, transaction ID and query type. The DMZ timestamp led core by 110.740–117.929 ms, with a median lead of 114.229 ms. This supports using one sensor's clocks for subsecond causal ordering. I found no same-sensor duplicate TCP tuple with overlapping connection intervals exceeding 30 ms.

Core TCP includes 5,066 `SF`, 1,404 `S0`, 156 `RSTO`, 104 `RSTR` and 44 `REJ` records, alongside several partial-observation states. At 14:40:29 UTC, the core sees 201 attempts from `10.10.3.10` in one second, including 193 `S0` and eight resets or refusals. The same source reaches 254 distinct destinations in a 30-second window. In contrast, core's 44 successful SSH sessions range from 0.258 seconds to about 3.7 hours, with a median of 2,188 seconds. Its 12 successful RDP sessions have a median duration of 888 seconds. The burst and the established administrative sessions have distinct transport signatures.

I compared SYN/open timestamps with 19 tuple-matched SSH accepted messages across four Linux syslogs, taking one Zeek observation per authentication. All matched acceptances occurred within their flows. The anomaly is the slow, tight cluster for the public-key path, which persists across clients and targets. A consistent enterprise authentication policy or workload could yield the same pattern in production.

### DNS and web protocols

Core DNS includes 2,156 positive A responses and 182 A NXDOMAINs, 108 AAAA responses with answers and 189 empty NOERROR AAAA responses, and 158 PTR observations. It also shows SRV, TXT, MX, NS and SOA traffic and 23 single-label NXDOMAINs. I saw no direct same-client consecutive bare-name and suffixed retry within two seconds, so the single-label failures show lookup noise with no observed Windows suffix-search sequence. Core DNS RTT has a 3.779 ms median and a 2.152-second maximum. Core also sees 2,106 port-88 connections and 1,143 port-389 connections, concentrated around recipients `10.10.2.10` and `10.10.2.11`.

On the external leg I found 491 DMZ TLS observations where a matching proxy DNS response returned the actual destination address and completed before the TCP open, with the DNS request within 250 ms of that open. For instance, DNS UID `CrKKi9aPNqEkAtovIG` completes around 13:01:06.136477 and the proxy opens `CdBarDHJeoQ6OfAIqR` to one of the returned addresses at 13:01:06.140502. DNS caches and existing connections can account for other flows. Port 443 dominates the DMZ over port 80 at 3,844 versus 696 TCP rows. Core HTTP is dominated by CONNECT to the explicit proxy. Observed outbound SNI includes operating-system updates, office services, software registries and hosted web applications.

### Transparent CONNECT and TLS byte accounting

I screened 974 successful plain `proxy_action=tunnel` rows with byte counters and port 443. A strict join required a unique DMZ client-side CONNECT within two seconds of the second-resolution proxy row, with the same client and host and exact TCP payload totals for the proxy's CONNECT-control plus tunnel counts. It then required a unique established egress TLS observation from the proxy within 600 ms of that CONNECT, with the same SNI and the egress originator payload exactly matching the tunnel's client-to-server bytes. This yielded 817 pairs. Their external TCP opens follow the client CONNECT requests by 7–138 ms when measured on the same sensor. Across those pairs, 77 downstream totals differ between legs, which can include legitimate buffering or early close. The stronger result is nine full TLS 1.2 handshakes whose downstream tunnel could not hold the certificates seen on the origin leg.

| UTC and proxy line | DMZ client UID | DMZ egress UID | Client-side tunnel bytes | Origin server certificate bytes |
| --- | --- | --- | ---: | ---: |
| 13:00:37, line 1 | `CCXtAKbMFjMfQGvI1BP` | `CmoezxyEUXUWa1Vi86` | 2,292 | 2,723 |
| 15:13:44, line 1372 | `CnAYzGVIkGoKKwfCFr` | `C5Yh4FBsWKQk3noTSby` | 2,291 | 2,937 |
| 18:51:25, line 4368 | `Cq2wveUOntb2xnVFir` | `CmGV6Dggd8AWWZwIFW` | 2,496 | 3,470 |

In the first case, the client leg reports 2,530 total responder payload bytes with no missed bytes. Those are exactly the 238 bytes of CONNECT control traffic plus the reported 2,292 tunnel bytes. The full, established TLS 1.2 egress session reports certificate FUIDs `FRyFsEh4MAbEtjYGgt` and `F3GNFM9DOAN0vd2a1UI`, and `zeek-dmz/files.json` records their sizes as 1,161 and 1,562 bytes. Even the entire client-leg payload cannot contain that chain. The known 32 missed bytes on the origin leg cannot shrink the fully observed certificate files. Eight of the nine cases have zero missed bytes on both legs. If the proxy terminated separate TLS sessions without recording that action, or the inferred legs were mispaired despite the timing and byte agreement, this conclusion would weaken. The separate inspection records show that this collection can label TLS bumping explicitly. The repeated shortfalls under the reported transparent mode account for most of the verdict.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `contract_gap` | Proxy access, Zeek conn, HTTP, TLS and files | Nine strict full-handshake pairs, eight with loss-free counters on both legs | High. Reported transparent tunnels cannot carry their correlated certificate chains. |
| `distribution_texture` | Zeek conn and server SSH syslog | Sixteen public-key and three password successes across four servers | Moderate. Multiple servers and authentication paths share a narrow, slow time-to-auth range. |
| `weak_signal` | Zeek DHCP | Six of eight first visible client renewals in the first five minutes | Low. The start of the workday makes the shared phase possible. |

## Realism Score by Category

- **Field format accuracy:** 9 — The examined Zeek fields, certificate references and ASA records are structurally credible.
- **Temporal patterns:** 8 — Sensor offsets, protocol ordering and bursts look realistic, with an overly concentrated SSH authentication delay.
- **Cross-source correlation:** 7 — Tuple, DNS and firewall state agree. A subset of transparent tunnels fails bytes-on-wire accounting.
- **Behavioral realism:** 8 — The traffic distinguishes interactive sessions, automated probes, enterprise infrastructure and web usage.
- **Environmental consistency:** 9 — DNS, domain infrastructure, proxy, web and DB observed roles fit their traffic and collection points.

## Recommendations

- If this were synthetic, derive client and origin TCP payloads for a transparent CONNECT from the same forwarded TLS byte stream. Reconcile that stream against observed certificate bytes and represent any actual proxy termination using its inspection action and separate TLS sessions.
- If this were synthetic, model SSH time-to-authentication by client and authentication method. Include a fast path for cached or immediately available keys and longer paths where visible negotiation, key prompts or policy explain them.
- If this were synthetic, carry DHCP state into the observation window when clients were already active. Let first-visible renewals follow each lease's existing phase and cluster them when the endpoint evidence supports a shared startup or wake-up.
