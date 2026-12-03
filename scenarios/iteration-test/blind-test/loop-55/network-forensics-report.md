# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 81  
**Synthetic-Confidence Score:** 72

## Executive Summary

The network records plausibly represent a segmented enterprise with directory services, an explicit proxy, a public web tier, and a protected database. The strongest evidence for synthetic generation is the uniform single-SYN treatment of failed TCP flows, including internal logging traffic, and the narrow SSH authentication delays shared by eight independently logged servers. Proxy, IDS, and DNS records add weaker timing evidence, while the protocol and cross-source consistency checks leave room for a real capture with specific filtering or export behavior.

## Evidence For Synthetic

- [distribution_texture] Every one of the 3,850 TCP `S0` observations across `zeek-core`, `zeek-dmz`, and `zeek-db` has `history=S`, `orig_pkts=1`, and no duration. A single probe is credible for reconnaissance. The same shape covers seven failed DB-to-collector TCP/514 flows independently visible at core and DB. For source port 33458, `zeek-core/conn.json:869` starts at 13:26:54.892864 UTC and `zeek-db/conn.json:19` starts at 13:26:54.948197 UTC. Port 514 had other successful flows between those hosts. The repeated one-packet failure model extends across uses with different retry expectations.
- [distribution_texture] Among 46 SSH acceptances matched to transport by source IP and port, all 37 public-key acceptances require 5.706–14.013 seconds from the nearest same-tuple SYN, with a median of 9.846 seconds and 29 in the 8–12 second band. The matches span eight servers. For example, `zeek-core/conn.json:2670` to `PROXY-01.meridianhcs.local/syslog.log:116` takes 5.706 seconds, and `zeek-core/conn.json:10150` to `APP-INT-01.meridianhcs.local/syslog.log:236` takes 14.013 seconds. Interactive key unlocking, multiple offered identities, or an authentication dependency can produce individual delays. The absence of a fast mode across all eight receivers is the tell.
- [distribution_texture] Among 768 successful proxy CONNECTs joined to the outbound TLS leg by SNI and exact bidirectional tunnel payload bytes, downstream TCP always ends first on the same DMZ clock. The upstream close tail has a median of 0.265 seconds and a range of 0.018–7.539 seconds. At `zeek-dmz/conn.json:6287–6288`, a tunnel for `docs.google.com` ends on the client leg at 15:53:52.698105 and upstream at 15:54:00.237095. One proxy implementation could impose that shutdown order, so this is supporting evidence with a limited sample.
- [weak_signal] Core Snort timestamps for 56 paired UDP DNS query alerts lag Zeek's query start by 0.229–0.320 seconds, with a median of 0.249 seconds. The perimeter pairs have a median of 0.237 seconds across 30 alerts, with a range of 0.218–0.265 seconds. For `CutiwTf1zHbZdzRBIN`, `zeek-core/dns.json:165` reports a 0.829 ms round trip starting at 13:15:13.487182, while `snort-core/snort_alert.log:1` is stamped 13:15:13.728915. A stable clock offset or alert export timestamp could explain the pattern, so it received little weight.
- [weak_signal] Six different qualified names queried by `10.10.3.20` have a successful A lookup followed within one second by an A query with the local suffix appended and an NXDOMAIN reply. For example, `zeek-core/dns.json:788–789` answers `static.licdn.com` at approximately 14:31:42.512803 and records the suffixed query at 14:31:42.716083. The DMZ sensor observes the same two transactions. A resolver ordinarily stops this search path after obtaining usable answers. DNS records lack caller identity, and separate clients or resolver paths on the proxy could explain the sequence.

## Evidence For Real

- The sensor views follow a plausible topology. Core observes 1,986 connections to port 88, 1,134 to TCP/389, and 715 to TCP/445, while 298 of 445 DB-sensor connections are TCP/3306 from `10.10.3.10` to `10.10.4.10`. The Web-to-DB path has bursts and a long timing tail. Its median interarrival is 21.53 seconds and the observed extremes are 0.054 and 690.38 seconds.
- The positive and negative transport evidence has semantic depth. Established TCP connections show data and FIN history, with resets, rejects, and partially established flows also present. On one cross-sensor MySQL connection, the DB sensor loses one packet in each direction relative to the DMZ sensor, with payload differences of 37 and 67 bytes, `missed_bytes=104`, and `Gg` in history. The corresponding transport rows are `zeek-dmz/conn.json:578` and `zeek-db/conn.json:17`.
- DNS mixes A, AAAA, PTR, SRV, and mail-related types where their roles fit. Core has 226 NXDOMAIN, 17 SERVFAIL, and 3 REFUSED rows. Its median DNS RTT is 4.001 ms and the 99th-percentile sample is 1.031 seconds. Names such as `wpad`, `wpad.meridianhcs.local`, and `isatap.meridianhcs.local` recur among negative responses. TTLs have both stable internal values and declining or varying external values. Successful AAAA responses can contain no answers.
- TLS behavior varies by location. The DB sensor reports TLS 1.2 on its internal TLS sessions. The DMZ mixes TLS 1.2 ECDHE suites and TLS 1.3 AES-GCM and ChaCha20 suites. In the DMZ, 744 full TLS 1.2 handshakes expose certificates and 2,277 established TLS 1.3 sessions omit visible certificate chains, consistent with passive visibility. The visible TLS 1.2 leaf public-key types agree with suite authentication, and all file-linked certificate fingerprints checked agree with the file SHA-1 values.
- The proxy models different wire phases. At 13:01:43.015775, `zeek-dmz/http.json:1` reports a CONNECT for `cache.fullstory.io` from `10.10.2.40` to `10.10.3.20:8080`. The proxy lookup reply arrives at approximately 13:01:43.052395, the upstream TCP starts at 13:01:43.065548, and TLS is seen at 13:01:43.220272. The 456/121-byte CONNECT control traffic and 4,421/4,070-byte tunnel traffic in `PROXY-01.meridianhcs.local/proxy_access.log:1` add to 4,877/4,191 bytes on the ingress connection. HTTP 304 responses are bodyless and many failed CONNECTs carry a response with a corresponding file object.

## Detailed Analysis

### Collection, transport, and traffic timing

The supplied interval is approximately 13:00–19:00 UTC on November 2, 2026. I examined 23,841 Zeek connection observations across three sensors, with 12,425 at core, 10,971 at DMZ, and 445 at DB. Those counts include overlapping views of the same traffic. The UID is local to each sensor. I joined across sensors by protocol and full tuple within one second and found 5,533 core–DMZ candidate pairs, with the DMZ about 114 ms earlier at the median. The corresponding core–DB median offset is about 62 ms in the other direction. These offsets and sensor-specific gaps are compatible with independent capture clocks.

Core activity varies from 3,170 conn rows in the 14:00 hour to 1,625 in the 16:00 hour. For one repeat proxy client, `10.10.1.41`, the core median interval is 1.72 seconds and the 90th-percentile interval is 42.54 seconds across 571 client-to-proxy TCP/8080 observations. The supplied hours allow evidence of bursts and changes in volume within the workday. I did not infer overnight behavior or a weekly schedule from them.

The basic state and accounting checks found no TCP or UDP record with fewer IP bytes than its packet counts require, and no TCP flow with an overlapping second connection on the same full tuple within a sensor. No clean `SF` TCP record lacked FIN evidence from either direction. Core records 55 completed SSH connections, 16 completed RDP connections, and 453 completed SMB connections. Their durations separate into plausible uses, with SMB showing a median of 3.80 seconds and successful TCP/3389 a median of 1,192 seconds. The near-total mix of one-packet SYN failures in the observed classes differs from this richer successful-flow texture. The largest set comes from `10.10.3.10` probing a regular port set, where single SYNs are particularly plausible. The internal TCP/514 examples carry more weight than that scan volume.

### DNS, proxy, and application consistency

The 4,573 DNS observations span the two likely domain controllers or resolvers at `10.10.2.10` and `10.10.2.11`; local SRV and reverse lookups support their role. DNS request sizes could carry the logged questions, DNS replies had plausible minimum lengths, and answer and TTL arrays correspond wherever present. Core's 60 DHCP observations are visible renewals with REQUEST and ACK. For example, `zeek-core/dhcp.json:1,12,21` records a two-hour lease on `10.10.1.41` and approximately hourly renewals. A client in renewal can use a unicast route, so these records give no basis for requiring the initial broadcast exchange.

Across all sensors I tested Zeek DNS, HTTP, TLS, and SMTP transactions against conn records for sensor-local UID membership, tuple alignment, and whether the logged protocol timestamp fell inside the transport interval. All rows in these four families passed. I compared body and file sizes against directional transport payload totals and found no attached file larger than the matching direction's payload. Five HTTP response file references lacked a corresponding file row, and one SMB mapping lacked a matching core conn row. Because these exports contain other selective collection gaps and no firm boundary for the affected operations, I did not score those isolated missing rows.

On the proxy, 2,640 CONNECT access rows match a DMZ HTTP record by client, authority, user agent, status, and a 1.5-second time tolerance. The stricter sample of 768 has a single upstream TLS leg by authority, time, and both tunnel byte counts. I used that sample to measure the direction of the TCP close tail and found that the upstream leg always finishes later. In 222 of those joins, a nearby DNS response contains the egress destination IP. Each of the 222 observed replies completes before the egress flow begins. Unobserved lookups can reflect DNS cache reuse and receive no penalty. HTTP CONNECTs dominate the proxy-facing HTTP log, so the raw count of HTTP records should not be read as the amount of cleartext application data.

### Endpoint correlation, IDS, and firewall

The longest observed SSH connection links `10.10.3.10:40944` to `10.10.2.30:22`. `zeek-core/conn.json:5421` starts at 15:15:01.705697 and measures 13,317.523595 seconds. The matching `APP-INT-01.meridianhcs.local/syslog.log:126–127` accepts authentication at 15:15:13.406050 and opens PAM at 15:15:13.571223. PAM closes at 18:57:00.954668 in line 271, roughly 1.73 seconds after Zeek's last observed packet. The close and authentication both fit the observed session. Of 53 accepted SSH records, seven had no TCP flow match in the tested transport window. All seven occur after 18:02, some close to the end of collection, where deferred conn reporting can leave open sessions outside the export. I scored the measured authentication distribution for the matches, with no deduction for the seven unmatched.

Firewall records add coherent perimeter traffic context. I parsed 10,029 ASA TCP/UDP builds and 10,023 teardowns. Completed pairs agreed on the tuple and reported durations agreed with the whole-second timestamp difference within one second. A short-scope join on the real-address tuple and the open time matched 10,021 of the completed pairs to a Zeek record in one orientation. The two unmatched tuples are compatible with sensors having different visibility. Dynamic NAT identifies internal proxy egress on the firewall, preserving the distinction between the public and internal source views. A paired Snort record indicates a rule observation, and the roughly quarter-second query timestamp lag remains ambiguous between collector timing, a clock offset, and synthetic placement.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on synthetic-confidence score |
|---|---|---|---|
| `distribution_texture` | Zeek TCP | 3,850 TCP S0 observations, including seven internal DB-to-collector failures captured at two sensors | Strong. A uniform one-SYN failure pattern spans scan traffic and applications that commonly retry. |
| `distribution_texture` | Zeek and SSH syslog | 37 matched key-based acceptances on eight servers | Strong. Every visible key-based negotiation takes several seconds, with 29 in a narrow four-second band. |
| `distribution_texture` | Proxy and Zeek TCP/TLS | 768 successful tunnels with uniquely matched upstream TLS legs | Moderate. An invariant close order and one-sided timing tail are compatible with a single proxy policy. |
| `weak_signal` | Snort and Zeek DNS | 56 core and 30 perimeter matched query alerts | Low. Compact timestamp offsets apply across different DNS queries and could reflect export timing. |
| `weak_signal` | Zeek DNS at core and DMZ | Six unique transactions with a qualified A lookup followed by a suffixed failure | Low. The pattern resembles an unnecessary fallback, but application ownership is unavailable. |

## Realism Score by Category

- **Field format accuracy:** 9 — Plausible transport history and packet accounting, appropriate TLS certificate coverage, and coherent cross-source byte counts.
- **Temporal patterns:** 6 — Bursts, drift, and RTT tails coexist with uniform SYN failures and narrowly distributed SSH authentication timing.
- **Cross-source correlation:** 9 — Local protocol tuples, proxy control and tunnel counts, and overlapping sensor views agree on the main facts.
- **Behavioral realism:** 7 — Service and browsing behavior are varied, with narrower-than-expected failure and authentication profiles.
- **Environmental consistency:** 9 — Directory, proxy, public web tier, log collection, and database paths are consistent with the evidence from the views provided.

## Recommendations

- If synthetic, vary failed TCP packet histories by client behavior. Preserve single-SYN probes for fast scanners and include measured application retry cadence for unresponsive TCP log forwarding.
- If synthetic, give public-key SSH handshakes a fast mode as well as slower modes associated with user interaction or shared dependencies. Carry each delay into the matching network and endpoint evidence.
- If synthetic, account for client-driven, upstream-driven, and timeout-driven tunnel closures where the observed proxy implementation permits them. Derive each leg's close from the same tunnel lifecycle.
- If synthetic, preserve the distinction between IDS packet timestamps and collector receipt times. For DNS, tie suffix-search follow-ups to the requesting process and the preceding resolver outcome.
