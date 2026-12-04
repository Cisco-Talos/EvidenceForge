# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 83  
**Synthetic-Confidence Score:** 74

## Executive Summary

The network records are likely synthetic. The strongest evidence is the concentration of SSH closes just after hourly boundaries, the narrow authentication delays across multiple Linux systems, and the repeated offset between Snort DNS alerts and the corresponding packets visible to Zeek. Much of the transport and protocol evidence is internally convincing, particularly the proxy paths, DHCP renewals, and TLS certificate visibility.

## Evidence For Synthetic

- [distribution_texture] In `zeek-core/conn.json`, 27 of 56 successful SSH connections end in the first three minutes of an hour, compared with 11 openings in those same minute ranges. Among the 44 connections lasting more than a minute, 21 close in those three-minute ranges. Six such flows opened at different points between 13:00:02 and 13:20:27 UTC and then ended between 14:00:24 and 14:01:23 across file, proxy, mail, application, web, and database hosts. This is compatible with a common wall-clock policy, but the concentration recurs across roles and differs from the observed RDP close pattern.
- [distribution_texture] Across 43 Linux SSH authentication records matched to a TCP/22 connection by both addresses and the client port, every accepted authentication was 5.288–13.201 seconds after Zeek's connection start and 4.933–12.502 seconds after the matching eCAR inbound flow. The narrow range spans multiple source and destination hosts and includes both password and public-key authentication. For example, `FILE-LNX-01/syslog.log` records acceptance on client port `50457` at 13:00:10.037135, 7.566 seconds after core UID `Cs7zjMiCfEMwpmDHBc` starts. The consistent ordering is sound. The lack of faster accepts across the matched population is the signal.
- [distribution_texture] For 62 DNS alerts joined to core Zeek and 37 joined to DMZ Zeek by protocol and both address-port pairs, the Snort timestamps were respectively 224–305 ms and 218–285 ms after the Zeek query times. In 98 of the 99 observations, the Snort timestamp also followed the DNS response seen by Zeek. On client port `51321`, the DNS exchange in DMZ UID `C0fYUHHdrpB7gr94Mqm` lasted 6.639 ms, and the perimeter Snort alert fell 234 ms after its start. The same tuple on the core side had a 7.110 ms exchange and a 248 ms offset to its corresponding alert. A collector clock or alert output that uses reporting time could explain this pattern. The recurrence and tight bounds across different DNS outcomes and two source pairs make it persuasive as a distribution cue.
- [contract_gap] A small subset of the ASA lifecycle reasons disagree with what DMZ Zeek reports on the same tuples. Across 9,056 ASA build and teardown pairs joined to DMZ Zeek by protocol, tuple, and a two-second start tolerance, 16 ASA `TCP FINs` closes correspond to Zeek states other than `SF`, including four `S1` records. For ASA connection `1682537`, Zeek UID `CFWgFtxbASio51sYUN` reports `ShADd`, `S1`, and `missed_bytes=0`. Zeek shows data in both directions and no FIN, while ASA reports both opening and a `TCP FINs` teardown at 13:44:19. Different capture visibility or teardown semantics can produce this result. I treat it as a collection discrepancy with limited weight.
- [weak_signal] Three separate successful RDP sessions from `10.10.1.99` to `10.10.1.35:3389` start at 16:01:16, 16:20:20, and 16:44:58, use different client ports, transfer markedly different volumes, and last 592.634205, 592.635603, and 592.634304 seconds. Three sessions on the same host pair could share a fixed policy or automation timer. The 1.4 ms span across three completed transport durations is noteworthy in conjunction with the other timing patterns.

## Evidence For Real

- The sensors show distinct collection roles. Of 11,974 core connections, 11,933 are marked internal at both ends. DMZ has 2,594 local-origin/external-destination and 1,589 external-origin/local-destination rows among 9,965. The database segment sees 282 connections from `10.10.3.10` to `10.10.4.10:3306` among 464 total, with 229 clean completions and reset and partial-capture tails. Internal TCP/3389 includes normal completed paths to directory and file servers, whereas all 112 DMZ TCP/3389 records are unresponded `S0`. Those distinctions make sense for the apparent roles.
- The three sensors' 4,416 DNS, 5,176 HTTP, and 3,493 SSL records each agree with their own connection UID and four address-port fields. Their timestamps fall inside the associated flow intervals. All DHCP rows have the expected client/server port pair, a matching UDP exchange, and plausible T1 renewals. For example, the client lease for `MAC-MROSS-01` is 7,200 seconds and its renewals span roughly one hour each with variation.
- TLS visibility matches passive observation. Every TLS 1.3 row lacks server certificate file references, while TLS 1.2 has both certificate-bearing full handshakes and abbreviated sessions. Where references are present, SSL, file hashes, X.509 identity, and captured parent signing algorithms agree. The observed TLS 1.2 and 1.3 cipher suites suit the reported versions.
- Proxy control messages and application transactions agree when matched by client source port. For the inspected tunnel `PT-656cf4522509020d` from `10.10.1.42:61460`, the setup control counts of 209 client and 195 server bytes, plus 1,688 and 45,054 tunnel bytes, exactly account for the 1,897 and 45,249 directional payload bytes in DMZ UID `CHk9GZun4ljHAEDH8p`. The same tunnel identity and client port appear on its decrypted HTTP access row.
- Network-derived evidence explains endpoint action timing. The Linux file server's sample public-key authentication follows the matching inbound eCAR flow on port `50457`, and its PAM close at 14:00:52.738 follows the 14:00:50.057 Zeek close by roughly 2.7 seconds. Core SMB contains 229 file rows that each have an earlier matching share mapping on the same UID. The presence of coherent lifecycles across protocols was positive evidence.

## Detailed Analysis

### Scope and traffic mix

I parsed every core, DMZ, and database Zeek connection, DNS, HTTP, and SSL JSON row. I joined protocol rows to connections within each sensor and compared overlapping sensors by transport and full oriented tuple, allowing for different clocks. I compared firewall records by ASA connection ID within the firewall log and by protocol and tuple against DMZ Zeek. Endpoint review focused on selected matching flow and authentication records. All clock times here are UTC on November 2, 2026. ASA and Snort lack complete dates or offsets in individual lines. The working interpretation uses the Zeek, eCAR, and proxy dates and their tuple agreement.

The flow-open timestamps run approximately 13:00–19:00 UTC. Core hourly openings were 1,661, 3,156, 1,597, 1,776, 2,016, and 1,768. DMZ counts were 1,416, 2,845, 1,180, 1,536, 1,373, and 1,615. The 14:00 hour spike includes a dense group of unresponded short observations from `10.10.3.10` across multiple core destination ports. The database side did not have the same spike. The window measures a daytime slice and cannot establish an overnight baseline.

Core TCP was 4,949 `SF`, 1,405 `S0`, 138 `RSTO`, 98 `RSTR`, 27 `REJ`, and 71 other states. DMZ had 5,851 `SF`, 2,345 `S0`, 118 `RSTO`, 73 `RSTR`, 30 `REJ`, and 31 other states. In both files, high `S0` rates are concentrated in scan-like address/port groups. All 2,345 DMZ TCP `S0` connections are one observed originator packet with history `S`, which fits a SYN-only observation. The small unsuccessful TCP/514 sample in the database segment contains multiple originator packets per attempt, consistent with retries. The record set includes both responder and originator resets, one-sided FINs, partial handshakes, and missing bytes in completed flows. I found no same-direction TCP tuple reuse beginning before a prior matching flow's recorded finish within a sensor.

Core port 53 totals 3,214 connections, with 1,995 port 88, 1,116 port 389, 705 port 445, and 60 port 67 connections. ICMP echo requests carry type 8, code 0 and include unanswered rows on both core and DMZ. As an example of differentiated lateral traffic, DMZ has 399 TCP/445 connections but only three `SF`, compared with 445 `SF` out of 705 on core. No destination port 123 rows appear. The records establish selected routed collection and a six-hour slice, so the lack of observed NTP provides no independent provenance evidence.

### DNS

Core DNS has 2,364 A, 300 AAAA, 265 TXT, 160 PTR, 104 SRV, and a smaller group of NS, MX, and SOA queries. By response code, core recorded 2,953 NOERROR, 227 NXDOMAIN, 24 SERVFAIL, and one REFUSED. Core includes search-suffix-shaped failures such as `wpad`, `wpad.local`, `wpad.meridianhcs.local`, and external-looking names with `.meridianhcs.local` appended. There are NOERROR AAAA rows with no answer, a reasonable representation of a name lacking an IPv6 record.

For all three sensors the response RTT fits the matching connection duration, and the answer and TTL arrays have equal lengths. Median core DNS RTT is 3.922 ms and median DMZ RTT 16.176 ms. Positive TTLs include 30, 300, 1,800, and 3,600 seconds, as well as varying shorter residual values. For proxy-originating TLS flows with a same-sensor, same-client, same-name DNS answer containing the destination address within ten seconds, 1,005 matched the time test and the median connection start was 24 ms after the answer. A nearby later DNS reply also occurs with reused destinations and concurrent requests. DNS cache state and application-level request ownership are unknown, so those later replies are insufficient to infer a backwards dependency.

### Web, proxy, TLS, and certificates

Raw port-80 observations include requests, redirects, an ordinary 304 population, and status 404. On core, 2,255 HTTP rows have the `CONNECT` method, with 2,139 successful responses. DMZ has 3,042 SSL rows and 2,705 HTTP rows, of which 2,289 are CONNECT. The dominant pattern is HTTP proxy control carrying HTTPS traffic. Using those HTTP rows as a denominator for plain end-user HTTP would overstate application traffic in the clear.

Port-matched setup inspections agree across the access log and Zeek. I grouped 1,243 proxy tunnel IDs, each with one setup and at least one inspection row. Extending the join to include several seconds of proxy logging delay recovered the two cases outside the initial two-second window. For example, client port `50535` has a successful Zeek CONNECT in DMZ at 17:07:04.703749 and the proxy setup row at 17:07:08, still within the flow’s 5.732-second interval. Joining on host/name/whole seconds alone would falsely combine separate tunnels. One DMZ port-80 record has HTTP response body length slightly above the corresponding Zeek TCP response bytes. UID `C7GxhWrHsM0mshOhrm` records 102,441 body bytes versus 101,845 responder payload bytes and 812 missed bytes with gap history. I gave this no weight as a wire-budget contradiction.

For TLS I checked version/cipher compatibility, certificate references, chain direction, signing key compatibility, the name on the leaf, certificate validity at observation time, and SHA-1 agreement between X.509 and file rows. For core UID `C5FwMKeFn3HRQFOC7P` the TLS 1.2 session reports `LOG-MON-01.meridianhcs.local` and file ID `F1c7pCQ46b1yUzAh4v`. The files row records 1,253 certificate bytes and its SHA-1 agrees with the X.509 fingerprint. The name appears in the certificate SAN. Public DMZ names span CDN, productivity, package repository, cloud login, and first-party web portal identities. Certificate identity stays stable for visible repeated leaf certificates, while TLS 1.3 suppresses the passive certificate trail.

### Transport observation and remote administration

The 5,179 core and DMZ flow pairs found by tuple and under 0.5 seconds of start proximity had a median core delay of 114.2 ms. This offset is present regardless of whether traffic originates in or terminates in the DMZ. A relative clock offset can explain the direction-independent shift. Many pairs have different packet, gap, or history counts without losing address and port agreement, consistent with different observation points. I used this offset as a caveat when judging event ordering across sensors.

Forty-three Linux accepts matched Zeek TCP/22 flows in the inspection window, and all matched accepts occurred after transport open and before close. Their PAM closes were from 0.522 seconds earlier to 3.567 seconds later than the corresponding Zeek flow close, consistent with separate endpoint and transport lifecycle records. Nine late-window accepts lacked a matching finalized Zeek connection in the search. Sessions can remain active past the export boundary, so I did not score these as missing transport. The short authentication delay range and the concentration of close times at the hour stood out despite correct endpoint ordering. Core shows longer Windows RDP sessions ending at a variety of wall-clock times and one 0.254-second TCP/3389 transport that could represent a brief negotiation. I did not infer an authenticated RDP session from transport alone.

The ASA pairs had chronological build and teardown records where both were visible, with elapsed durations consistent at whole-second precision. On tuple-matched Zeek flows, 5,570 ASA TCP FINs teardowns matched `SF` and 2,098 SYN timeouts matched `S0`. The small close-reason discrepancy in the synthetic evidence remains compatible with selective packet visibility. Even the ASA `SYN Timeout` example `1683629` and Zeek `CExLCmmpGMJliTTEl9L` can be reconciled: Zeek sees a SYN and SYN-ACK, but no final ACK or application traffic. I found no conclusive network-level impossibility in those lifecycle pairs.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Zeek SSH | 27 of 56 core successful flows close in each hour’s first three minutes across distinct host roles | High. Open times and RDP show materially different timing. |
| `distribution_texture` | Zeek, eCAR, Linux SSH syslog | 43 independent accepts joined by tuple with 5.288–13.201 seconds from network open | Moderate. Distinct hosts and both authentication modes share a narrow lower and upper bound. |
| `distribution_texture` | Snort and Zeek DNS | 99 tuple matches across core and perimeter observations | Moderate. Narrow positive timing offsets recur. Unknown clock and export handling limits attribution. |
| `contract_gap` | ASA and DMZ Zeek TCP | 16 FIN teardown state disagreements among 9,056 tuple-matched ASA lifecycles | Low. Concrete differing closure observations can reflect asymmetric capture. |
| `weak_signal` | Core Zeek RDP | Three transports on one host pair finish within 1.4 ms of the same duration | Low. A shared expiry policy or scheduled client behavior is possible. |

## Realism Score by Category

- **Field format accuracy:** 9 — Transport shapes, TLS version/cipher pairs, DNS answer sizes, proxy counters, and certificate references pass the checks performed.
- **Temporal patterns:** 5 — Strong hourly SSH close concentration and narrowly bounded cross-source event offsets reduce realism.
- **Cross-source correlation:** 8 — Tuple, byte-count, and lifecycle matches hold widely, with a small firewall closure disagreement and unknown per-sensor clocks.
- **Behavioral realism:** 7 — Ordinary file access, administrative sessions, client DNS, web flows, and retransmission patterns are plausible. Shared timing across SSH roles stands out.
- **Environmental consistency:** 8 — Directory, proxy, DMZ web, and database flows fit the inferred network roles and routing scope.

## Recommendations

- If this were synthetic, vary SSH session lifetimes with host role and task, and tie closures to activity, idle policy, or explicit scheduled maintenance. This would preserve sharp hourly boundaries where the environment calls for them while reducing the observed recurrence across unrelated roles.
- Model SSH connect-to-accept timing by authentication mode and host. Include faster accepts and longer delays where the corresponding collection path and authentication behavior support them.
- Derive query-alert timestamps from the triggering DNS observation and represent sensor clock offset or collection delay separately if the export uses reporting time. Compare against the matched 218–305 ms bands.
- Carry the same observed TCP shutdown phases into the firewall and Zeek views when their paths see the same packets. Where the paths differ, model which packets each sensor can see before assigning a close state.
