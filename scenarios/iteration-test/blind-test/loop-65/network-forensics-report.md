# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 92  
**Synthetic-Confidence Score:** 86

## Executive Summary

The network records form a credible picture of a mixed-OS enterprise, with different sensor views, plausible DNS and TLS behavior, and coherent firewall and SSH lifecycles. The strongest synthetic indicator is a repeated byte-budget contradiction across clear pass-through CONNECT tunnels: in seven flows without reported packet gaps on either leg, the established upstream TLS 1.2 certificate chain is larger than the entire downstream response could have carried. Alert timing and TCP SYN packet-size patterns provide additional, lower-weight evidence.

## Evidence For Synthetic

- [hard_contradiction] `PROXY-01.meridianhcs.local/proxy_access.log:197` reports a successful pass-through CONNECT at 13:15:43 UTC with just 1,207 server-to-client tunnel bytes. The client leg in `zeek-dmz/conn.json:379` independently accounts for all 1,328 responder bytes as 121 HTTP response bytes plus 1,207 tunnel bytes. The established, non-resumed upstream TLS 1.2 session `CmMzzsU81nqFCSZRLE` carried two complete certificate files totaling 2,698 bytes. Even the entire client-leg response is 1,370 bytes smaller than the certificates alone. At 14:48:24 UTC, proxy line 1104 repeats the problem with 1,881 tunnel response bytes and 2,937 certificate bytes. Both legs in both examples report `SF` and `missed_bytes=0`.
- [distribution_texture] The 33 unique perimeter Snort DNS matches put the alert timestamp 222–261 ms after the corresponding Zeek UDP request, all with substantively matching domain suffixes. Perimeter TCP alerts tied to events at different protocol stages still cluster around the same delay from TCP flow start. In three JA3 examples, subtracting even the smallest observed DNS offset puts the alert 75–155 ms before its matching Zeek TLS record. Clock offset, tap location and timestamp processing could contribute. The narrow recurrence across unrelated rule types and the apparent alignment to flow starts are the relevant indicators.
- [distribution_texture] The core sensor observes 1,235 unanswered single-SYN flows from `10.10.3.10` in an 11.303-second burst at 14:40 UTC. The IPv4 SYN lengths mix 52, 60, 40 and 64 bytes in counts of 941, 121, 114 and 59 within that single source burst. Those lengths recur in roughly similar proportions for the core sensor's separate `10.10.2.40` probe traffic, while multiple recurring external probe sources each retain one fixed size. The churn in inferred TCP option length within one apparent sweep is more telling than the volume or regularity of the sweep. A raw-packet tool or multiple source stacks sharing an address could produce such variation.

## Evidence For Real

- The sensor views are differentiated. `zeek-core/conn.json` contains 12,359 records, 12,321 local-to-local, including 1,986 connections to port 88 and 1,150 to port 389. In the database view, 321 of 491 records concern MySQL from the DMZ application-facing host to `10.10.4.10`, with varied interarrival times and both successful and reset states. The DMZ view includes 2,762 outbound and 1,524 inbound external flows alongside internal transit traffic.
- DNS looks like enterprise resolver traffic. DC-facing resolvers handle A, AAAA, PTR, SRV and TXT traffic, and `zeek-core/dns.json` includes observed NXDOMAINs for `wpad.meridianhcs.local` and `isatap.meridianhcs.local`. The core median RTT is 4.4 ms with a 2.33 s maximum. The sample for `LOG-MON-01.meridianhcs.local` at 13:09:50.999 UTC returns `10.10.2.40` in 1.333 ms and is followed by the matching TLS flow approximately 522 ms after that answer.
- Some paths reconcile beyond simple UID matches. The first proxy access record at 13:00:02 UTC reports 1,784/6,172 tunnel bytes and 476/232 CONNECT control bytes. The DMZ client leg has 2,260/6,404 TCP payload bytes, while the corresponding upstream leg has 1,784/6,172. ASA shows the client's connection, the proxy's outbound connection and the corresponding PAT translation as separate lifecycles.
- The SSH session on `10.10.3.10:46402 → 10.10.2.30:22` illustrates useful source-native sequencing. Zeek and ASA confirm transport at 15:15:10 UTC, application-side eCAR records the inbound flow at 15:15:11.646, and `APP-INT-01` records accepted authentication at 15:15:28.907. Zeek and ASA place FIN teardown around 18:56:58, ahead of PAM's session close at 18:57:01.706. The Snort scan alert on that tuple can coexist with the observed successful session.

## Detailed Analysis

### Traffic mix and transport behavior

I parsed 23,222 Zeek connection rows across three sensors and counted overlapping observations as separate sensor records. The visible window is approximately 13:00–19:00 UTC on November 2, 2026. The core view shows 1,626, 3,194, 1,839, 1,792, 2,124 and 1,784 records per hour. A distinct 14:40 burst explains much of the second hour's increase, and the six-hour window supports no inference about overnight volume. The DMZ has 8,809 TCP rows, including 6,205 `SF`, 2,328 `S0`, 121 `RSTO`, 75 `RSTR` and 35 `REJ`. Outside the core's 14:40 burst, 156 of the remaining 162 core `S0` rows still show a single originator packet, largely repeated probe paths involving the monitoring and DMZ hosts. In the DMZ, each of the remaining 1,093 `S0` rows outside the same burst has one originator packet. Reconnaissance and collection position are plausible explanations for mostly one-shot SYNs, so I weighted the within-source packet-size churn more heavily.

The monitored services have sensible durations and topology. In the core, the 448 successful SMB flows coexist with host and file-share evidence including `\\DC-02\SYSVOL` and `\\FILE-SRV-01\ClinicalExports`. Successful SSH and RDP flows often last tens of minutes, while the database sensor's MySQL flows have a median observed duration of about 2.5 seconds. The DMZ has 3,732 TCP port-443 flows versus 655 on port 80. Port 8080 carries 2,710 flows, heavily weighted toward visible HTTP proxy exchanges. DMZ TLS spans 2,107 TLS 1.3 and 1,097 TLS 1.2 records, plus two without negotiated versions. TLS 1.3 uses AES-GCM and ChaCha20-Poly1305, and the database view has 40 TLS 1.2 records. I found no issue in the checked TLS 1.2 cipher-to-leaf-key matches or X.509 fingerprint-to-file-hash relationships. DHCP renewals link the two Mac-named clients to distinct addresses and MACs. Core LDAP, Kerberos and SMB evidence supports a directory-managed segment without requiring those protocols from each device.

### DNS and UID joins

All 4,571 DNS, 5,504 HTTP and 3,709 SSL records resolve to same-sensor `conn.json` UIDs with matching four-tuples. Their timestamps fall within the recorded connection intervals. In cross-sensor comparison, 5,099 uniquely paired core/DMZ TCP or UDP tuples had a median core-minus-DMZ start offset of 114.2 ms, with a 109.7–118.2 ms range. These offsets support a clock or observation-path effect when comparing nearby events. I treated the logged DNS names as potentially sanitized and checked whether observed answers fit the visible path. Three DMZ TLS flows opened between a matching DNS query and its recorded answer. One is `cache.hotjar.co`, where flow `CDjlNzdfskoKdMdUmZC` opens at 13:38:27.385 and query `Co20lPNwXmtlZlcLky` implies an answer at 13:38:27.638. A cached answer can explain that sequence.

### Proxy TLS byte bounds

For the 967 successful proxy rows labeled `proxy_action=tunnel`, I matched DMZ HTTP observations using client IP, CONNECT URI, HTTP status, user agent and proximity within 1.15 seconds of the second-granularity access timestamp. For 738 unique downstream joins, proxy CONNECT-control bytes plus tunnel bytes reproduce both `conn.json` TCP payload counters. I then matched a unique upstream TLS row for 718 of those using the same SNI, the proxy IP `10.10.3.20`, an external responder and a two-second timing bound. The final pair identity is inferred because the proxy log omits an upstream flow ID. Upstream payload counters differ in one or both directions in 102 inferred pairs. Byte-accounting differences and data left buffered at teardown can explain some of those mismatches, so I treated the general mismatch count as descriptive.

Eight of the 718 pairs fail a narrower protocol bound. The upstream TLS record is established and non-resumed TLS 1.2, and the complete certificate files alone exceed the reported downstream tunnel response. Seven of the eight have zero `missed_bytes` in both flow records. For example, the 13:15:43 client and server legs start within 222 ms of one another and the selected upstream leg carries exactly the reported 2,645 client-to-server tunnel bytes. Its certificates, `FLi8QMdkM2lrVIPv5O` and `FOkMA0V4UYMjhmlQXpo`, contain 1,269 and 1,429 bytes in `zeek-dmz/files.json:94–95`. The matching upstream SNI and start time, both FIN lifecycles, and the matching byte count in the other direction support the join. The 14:48:24 pair `Cty68nWEUbpqkuHLSd` / `CYDpcCH3R4rHJF3venN` has the same asymmetry, with exactly 4,025 client-to-server bytes on both legs and upstream certificate files of 1,332 and 1,605 bytes. A pass-through client's full TLS 1.2 handshake needs those server handshake bytes before the client's Finished. A mislabeled TLS-terminating policy or a bad cross-leg association could explain an individual case. The access log separately labels `tunnel-setup` and `ssl-inspect` rows for bumped transactions, and the low downstream counter is independently corroborated by the same sensor's client-leg flow.

### Alert clock comparison

Each of the 33 uniquely matched perimeter DNS alerts lands on a UDP transaction with one originator packet. The median shift from its Zeek request is 243 ms. At 17:09:17 the perimeter JA3 alert is stamped `17:09:17.779826`, the matching flow `CMXqHPzaO9lPBCr2P95` starts at `17:09:17.532056`, and its TLS record is stamped `17:09:17.687627`. Subtracting the most conservative 222 ms DNS-derived offset puts the alert about 130 ms before its TLS record. Equivalent comparisons for `CrkgqQDBflLZmU2lMM` and `CtxReZun4KFrysJw5jy` put the alerts about 75 ms and 155 ms before TLS. That comparison assumes the Zeek TLS timestamp tracks the observed TLS exchange and the Snort alert timestamp preserves the triggering packet's time. Without capture or collection configuration, the evidence supports a timing texture finding. The underlying DNS suffix matches and checked HTTP user-agent alerts are semantically plausible.

## Synthetic Indicator Summary

| Category | Affected source family | Scope and effect on score |
|---|---|---|
| `hard_contradiction` | Proxy access and Zeek HTTP, TCP, TLS and files | Eight inferred pass-through legs cannot fit their upstream TLS certificate chains into the entire downstream response, including seven pairs without reported gaps on either leg. This drove the score into the highest rubric band. |
| `distribution_texture` | Snort perimeter and Zeek DNS, TCP and TLS | 33 DNS matches establish a tight timestamp shift. Three JA3 alerts then appear early by 75–155 ms under even the most conservative observed offset. Contributed moderately given uncertainty about timestamp semantics. |
| `distribution_texture` | Zeek TCP | One source's 1,235 single-SYN flows have four interleaved IP packet sizes, with a similar mix in another internal source's probes. Contributed modestly because scanner implementation can explain some variation. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — Conn states, DNS types and TLS chain references are generally consistent with the log families and the observed packet counts.
- **Temporal patterns:** 7/10 — Role-specific durations and burst sizes are credible, with narrow flow-relative alert timings across several protocol stages.
- **Cross-source correlation:** 6/10 — UID, socket and SSH lifecycle alignment is good, while repeated TLS tunnel byte bounds fail.
- **Behavioral realism:** 8/10 — Directory traffic, web activity and administration coexist plausibly, with unusual SYN size churn within one source's sweep.
- **Environmental consistency:** 9/10 — DMZ, core and database observation profiles differ in the way the visible roles suggest.

## Recommendations

- If this were synthetic, derive both legs of a pass-through CONNECT from one bidirectional TLS byte stream. Include CONNECT control bytes only on the client leg and validate that each full TLS 1.2 handshake's certificate bytes fit through the downstream tunnel. When the proxy terminates TLS, record the inspection policy and the separate TLS legs explicitly.
- If this were synthetic, anchor DNS signatures to the query packet and TLS fingerprints to the ClientHello, then model sensor clock offsets separately. Check trigger ordering after applying those offsets.
- If this were synthetic, make SYN option length and retransmissions track the sending stack, scanner profile and attempt outcome. Reserve abrupt option changes for evidence of a profile or sender change.
