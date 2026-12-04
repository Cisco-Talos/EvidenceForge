# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 84  
**Synthetic-Confidence Score:** 73

## Executive Summary

The network records are likely synthetic. They model DNS, proxy traffic, TLS, and internal administration convincingly, but Snort alert timestamps show almost the same quarter-second delay from flow start across two sensors and several protocols. A TCP establishment discrepancy between Zeek and the firewall and a pronounced one-second peak in successful proxy tunnels add independent reasons for the verdict.

## Evidence For Synthetic

- [contract_gap] Snort's DNS-query alerts generally occur after the entire corresponding DNS exchange in Zeek. At least 54 of 56 uniquely matched core DNS-query alerts and all 30 matched perimeter DNS-query alerts trail the last observed packet by more than 10 ms. For core UID `CYpLLQD1cJZEup5J7T`, the DNS flow starts at 18:40:15.324981 UTC and lasts 0.535 ms. The same tuple's alert is at 18:40:15.599845, 274.329 ms after the visible exchange. An independent clock offset or export that uses alert write time could account for this.
- [distribution_texture] For all 65 uniquely matched core alerts and 98 perimeter alerts, the median alert timestamp is approximately 250 ms after the corresponding sensor's flow start. The same narrow band covers DNS, ICMP, HTTP, TLS, and scan alert families, despite different triggering packets and flow lifetimes. The 5th–95th percentile intervals are 235–278 ms in the core and 228–281 ms at the perimeter. This pattern suggests a common delay from connection start. It could also reflect a shared ingestion process.
- [contract_gap] At 18:09:30 UTC, both Zeek views label `10.10.3.20:55611 → 10.10.2.20:135` as `S1` even though each reports only one packet per side, no payload, and history `Sh`, which records a SYN and SYN/ACK. Cisco ASA connection `1690339` reports zero bytes and a 30-second `SYN Timeout`. The observed traffic and firewall agree on an incomplete handshake. The Zeek state label suggests establishment. Five other Zeek observations have the same `S1` and two-packet combination, including the duplicate view of this tuple.
- [distribution_texture] In the core, 1,084 of 2,496 successful HTTP CONNECT connections last between 0.925 and 1.175 seconds. That peak is spread across all 20 originating addresses and 146 target hostnames. It includes office and identity services, package and update traffic, and third-party web assets. The same proxy could impose a common timing policy, though the successful tunnels beyond the peak follow a much wider distribution.
- [weak_signal] In core DNS, 35 of 46 distinct IPv6 answers have the lower 64 bits set to exactly `1`, across distinct prefixes. The 53 occurrences include `pypi.org` at 13:05:43.617474 and `ocsp.globalsign.com` at 13:09:02.325850. This points to a shared address-assignment convention across names that appear to represent different services. The addressing pattern could also come from sanitization, so it affects the score only slightly.

## Evidence For Real

- The connection mix changes substantially by vantage and service. Of 445 database-sensor flows, 298 target TCP/3306. The core observes 1,986 destination-port-88 flows, 1,134 on 389, and 715 on 445. Most perimeter observations of TCP/445 and all 98 on TCP/3389 are unanswered `S0` attempts. The core independently records 16 successful RDP connections.
- DNS shows credible resolver behavior. The core has 2,473 A, 299 AAAA, 168 PTR, and 102 SRV queries, along with 226 NXDOMAIN, 17 SERVFAIL, and 3 REFUSED responses. For example, `isatap.meridianhcs.local` at 13:09:12.009951 is an authoritative NXDOMAIN and bare `isatap` at 13:14:20.387250 is a nonauthoritative NXDOMAIN. The core median DNS RTT is 4.001 ms, with a 95th percentile of 222.316 ms and a long tail above one second.
- The proxy accounting reflects the actual separation between CONNECT control traffic and the tunnel. The first `proxy_access.log` entry and core UID `CRfD0B5JpOiQq9B0ZE` agree on both client-facing TCP payload totals. The perimeter shows the corresponding upstream DNS response before the TLS connection, and the upstream TCP payload totals equal the logged tunnel bytes.
- TLS includes cipher suites consistent with the negotiated versions and visible certificate key types. The DMZ has 2,280 TLS 1.3 and 1,237 TLS 1.2 rows, plus one incomplete negotiation with the version unset. The database vantage's 14 TLS records are all TLS 1.2. Observed certificate files include individual leaves and leaf/intermediate chains, with issuer-subject relationships and file SHA-1 fingerprints that agree where joined.
- Endpoint and network observations corroborate distinct lifecycle phases. On 2 November, the core records a TCP/3389 connection at 13:52:08.129045, both endpoint eCAR feeds observe its tuple, and the receiving file server records Windows Security event 4624, LogonType 10, at 13:52:15.7920281 for the same source address and port.

## Detailed Analysis

### Scope and method

I examined the supplied Zeek core, DMZ, and database JSON streams, the Snort core and perimeter alert streams, Cisco ASA syslog, proxy and public-web access logs, and selected endpoint records for network corroboration. Times below are UTC on 2 November 2026. For ASA and Snort records lacking a year or offset, I used the date and time alignment with the corresponding Zeek tuple. The visible Zeek connection window spans approximately 13:00–19:00 UTC, so the extract cannot establish overnight behavior or a full workday pattern.

I joined network analyzers to `conn.json` by UID within each sensor. For the three Zeek files named `dns.json`, `http.json`, and `ssl.json`, all 4,573 DNS, 5,880 HTTP, and 3,901 TLS records joined to connection rows with the same origin and responder tuple. Their timestamps fall within the observed connection intervals where duration is present. This supports the interpretation of the individual flows. The match rate carries no independent authenticity weight.

I joined across sensors by transport and endpoint tuple within a short time window. For 5,533 core-to-DMZ candidate pairs within three seconds, the DMZ starts a median of 114.243 ms ahead of the core. For 124 core-to-database pairs, the database sensor starts a median of 61.581 ms after the core. Zeek UIDs differ across the vantages. These systematic offsets matter when comparing records across clocks, especially subsecond DNS.

### Flow states, visibility, and lateral traffic

| Zeek vantage | Total connections | TCP | TCP SF | TCP S0 | TCP RSTO / RSTR / REJ |
| --- | ---: | ---: | ---: | ---: | ---: |
| Core | 12,425 | 6,999 | 5,266 | 1,387 | 144 / 93 / 43 |
| DMZ | 10,971 | 9,420 | 6,712 | 2,456 | 104 / 69 / 35 |
| Database | 445 | 384 | 308 | 7 | 31 / 22 / 0 |

The one-minute core peak at 14:40 contains 1,564 flows, including 1,236 unclassified `S0` observations. The DMZ sees the same burst. The next-highest core minute has 93 flows, so that single minute explains much of the apparent 14:00-hour spike. The change in states supports a scanning burst and provides no basis to infer altered user activity. There are also service-specific differences outside the burst. Core TCP/445 has 453 normal finishes, core TCP/3389 has 16, and TCP/22 includes sessions lasting from fractions of a second to hours. The database segment is dominated by successful and reset MySQL connections rather than proxy traffic.

I matched 9,960 ASA connection-build records unambiguously to a DMZ Zeek tuple within 1.5 seconds, allowing the endpoints to appear in reverse order in the ASA display. Among the matches are 6,403 normal finishes paired with `TCP FINs` and 2,152 `S0` connections paired with `SYN Timeout`. A separate join produced 332 unique ACL-deny matches, all `S0`, which is compatible with observation on the attempted leg. One exception is core UID `CtjGa4O7bQxmbh1exQt` at 18:09:30.843450 and DMZ UID `CLEWeGCUoIjfus2COKA` at 18:09:30.728212. The DMZ row's duration is 48.147 ms, and the two TCP packets are a SYN and SYN/ACK. ASA lines 23597 and 23618 report a build at 18:09:30 and a zero-byte SYN timeout at 18:10:00. This is a joint state-label discrepancy within the visible window. A packet capture or the exact analyzer's state classification rules would resolve whether the discrepancy stems from a rendering decision or capture behavior.

For successful internal RDP, core UID `CtVojQSzHIPBBpIVHsU` connects `10.10.1.35:65255` to `10.10.2.20:3389`, lasts 253.706 seconds, and finishes normally. The eCAR inbound and outbound flows occur at 13:52:08.455 and 13:52:08.933, respectively. `FILE-SRV-01.meridianhcs.local/windows_event_security.xml` then records the Type 10 logon from IPv4-mapped `::ffff:10.10.1.35`, source port 65255. A long SSH transport from `10.10.3.10:40944` to `10.10.2.30:22` begins near 15:15:01 in core UID `CNud6zsUvhFJ7qVj2D` and DMZ UID `CaUHiZIWtDXWRTuec7`. The `WEB-EXT-01` and `APP-INT-01` eCAR observations independently identify its originating and receiving roles. This establishes the transport and its visibility across segments. Application authentication requires its own evidence.

### DNS and IDS timing

Core DNS shows both domain-service discovery and ordinary lookup behavior. The first visible query at 13:00:03.275026 is SRV for `_ldap._tcp.meridianhcs.local`, receiving two controller targets with 300-second TTLs. Individual public destinations show shorter variable TTLs and occasional long RTTs. The resolution/connect sequence is clearest where all observations share a vantage, since a direct-connect process could also use an earlier cached answer.

The core Snort timestamps range from 229 to 320 ms after the flow starts for 65 uniquely matched alerts. The perimeter ranges from 218 to 306 ms for 98 uniquely matched alerts, out of 106 total. I matched by transport and endpoints, including source and destination ports where present, within ten seconds. For DNS query alerts I also tested the offset against the end of the conn row. In the 18:40:15 example, the flow has history `Dd`, one query and one reply transaction, with no missed bytes. For another example at the perimeter, UID `CcTmkHmEQCPLulA4h0Z` starts at 18:44:11.075553, lasts 1.076 ms, and the matching DNS query alert fires at 18:44:11.328221. Even ICMP rows with both observed directions share the pattern. For DMZ UID `CckCYbOCK5zVfKL9vCE`, the 11.488 ms exchange begins at 17:50:17.731220 and the alert occurs at 17:50:17.997769. The similar delay across short packet-level alerts and longer flows contributes more to the score than any single timestamp. The records cannot establish how Snort's clock or export timestamp was assigned.

### HTTP, proxy, and TLS

Core HTTP consists of 2,591 CONNECT records, 176 GETs, and four POSTs. In contrast, the DMZ records 3,518 TLS sessions, concentrated on port 443. The two families reflect the explicit proxy and public edge, so a direct ratio of all HTTP rows to TLS rows would double-count some application activity. The proxy log also includes 403 and 407 failures and 502 and 504 gateway errors alongside successful tunnels. Public web server logs include probes, application traffic, and internally initiated health checks. The pair of `/health` requests from `10.10.2.10` at 13:11:24 and 13:11:25 correspond to two separate DMZ HTTP UIDs, `CzEpDBasCkAr6hHCVx` and `C7zOmFflHX1dvSMGMdv`.

For the first proxy record, a client-facing HTTP CONNECT to `cache.fullstory.io` appears in core UID `CRfD0B5JpOiQq9B0ZE`. The captured client payload totals are 4,877 bytes out and 4,191 bytes in. Proxy control bytes are 456 and 121, and its tunnel bytes are 4,421 and 4,070. Both sums reproduce the client-facing counts. The DMZ observes the DNS answer `151.101.73.224` at about 13:01:43.052395 after adding the RTT to the DNS start time, followed by upstream UID `C1KDMD6b28H7V9cSHLT` at 13:01:43.065548. The upstream TCP payload is 4,421 and 4,070 bytes. This agreement gives the byte fields a sensible operational meaning across observation points.

The narrow peak in successful client-side CONNECT duration is visible in all 20 originating addresses. For example, `tracking.wellbridge.com` UID `CmEiKJsK5tUUpVKu3` lasts 0.994847 s, `sharepoint.com` UID `Cr5VvejK9xphmhWV3l` lasts 0.999852 s, and `ctldl.windowsupdate.com` UID `C8jzuRc6Y9LTryoBi3` lasts 0.953814 s. Over 43% of successful core CONNECTs fall in the narrow band despite a 2.011 s median across all successful CONNECTs and a maximum of 167.175 s. The alternative explanations include a short-request mode created by the common proxy or by its client mix. The packet and proxy accounting passed the tested joins, which lowers the weight of the timing concentration.

In the DMZ, `TLS_AES_128_GCM_SHA256` is the leading TLS 1.3 cipher and `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` leads TLS 1.2. Among the 744 DMZ TLS records exposing a certificate chain, 617 have two elements and 127 have one. The observed SANs and SNI cover local service entries and a broad external mix, including package delivery, collaboration, monitoring, and the public portal. I found no visible TLS 1.2 cipher/certificate key-type contradiction or issuer/next-subject mismatch in the supplied two-element chains. Logs alone do not verify the cryptographic signatures or what a client trusted.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `contract_gap` | Snort DNS alerts and Zeek DNS/conn | At least 54 core and 30 perimeter query alerts fall more than 10 ms after the visible exchange | High. Query alerts consistently lag the full event under the recorded clocks. A timestamp remapping could account for this. |
| `distribution_texture` | Snort and Zeek conn | 163 uniquely matched alerts, two vantages, several protocols | High, considered jointly with the DNS timing issue. Both vantages show the same narrow delay from connection start across events with different trigger semantics. |
| `contract_gap` | Zeek conn and Cisco ASA | Six Zeek observations with `S1` and only `Sh`, including one two-vantage tuple corroborated as a SYN timeout by ASA | Moderate. The corroborated tuple exposes a specific state-label inconsistency. |
| `distribution_texture` | Core Zeek conn and HTTP CONNECT | 1,084 successful tunnels in a quarter-second band across 20 sources and 146 hostnames | Moderate. The peak is broad in workload and client coverage. A common proxy policy remains plausible. |
| `weak_signal` | Zeek DNS AAAA | 35 of 46 distinct IPv6 answers share interface identifier `1` across prefixes | Low. A shared address construction or sanitization convention could reproduce the pattern. |

## Realism Score by Category

- **Field format accuracy:** 8/10 — Zeek state histories, DNS fields, and visible TLS chain and file fields are broadly coherent, with a small set of questionable TCP state labels.
- **Temporal patterns:** 6/10 — Traffic varies substantially by service and minute, while IDS timestamps and proxy durations exhibit strong concentrations.
- **Cross-source correlation:** 8/10 — Proxy bytes and RDP sequencing agree across sources. The firewall handshake exception and IDS packet timing lower the score.
- **Behavioral realism:** 8/10 — Domain-service traffic, public scanning, resolver errors, explicit proxy traffic, and internal administration vary by role and protocol.
- **Environmental consistency:** 8/10 — Core, perimeter, and database distributions support the inferred topology and application roles, with modest templating in some public-address and proxy behavior.

## Recommendations

- If synthetic, timestamp packet-triggered IDS alerts from the triggering packet or application message and apply an explicit sensor clock model. If the feed exposes processing or ingestion time, use a separate field so analysts can recover the event time.
- If synthetic, drive TCP state and firewall teardown labels from the same handshake observations. Include flows that end after SYN/ACK without a final ACK in validation across Zeek and ASA views.
- If synthetic, condition successful CONNECT lifetimes on workload and transfer behavior and compare the resulting close-time distributions across the observed client and destination mix. Preserve the validated split between control-channel and tunnel bytes.
- If synthetic, review the IPv6 answer vocabulary across unrelated providers and address prefixes. If sanitizing records, keep the original lower-bit diversity where the transformation permits it.
