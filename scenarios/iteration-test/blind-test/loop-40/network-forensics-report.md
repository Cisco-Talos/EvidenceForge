# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 96  
**Synthetic-Confidence Score:** 87

## Executive Summary

The records portray a plausible segmented enterprise with a forward proxy, domain infrastructure, internal administration, and database traffic. The strongest synthetic signals are an exact packet-byte ceiling that recurs in successful TCP sessions across unrelated protocols, and opaque proxy tunnels that report delivering more bytes than their likely upstream legs received. A uniform one-SYN pattern and a localized DNS serialization artifact reinforce that assessment.

## Evidence For Synthetic

- [distribution_texture] **Exact 1,500-byte packet averages on complete bulk transfers.** There are 35 TCP directions across `zeek-core/conn.json` and `zeek-dmz/conn.json` where the IP byte total equals exactly 1,500 times the packet count. These are successful rows with `missed_bytes=0` and histories recording small control packets as well as data. At 13:33:32.223 UTC, DMZ UID `CVCUEZMTXSPoQyDO0H` reports 137,602,500 response IP bytes for 91,735 packets. At 13:24:52.822, external TLS UID `CIBDATfrMIpCZ5ThOd` reports 1,182,000 for 788. With a 1,500-byte MTU, small handshake and ACK packets would pull the mean below that ceiling. A larger or offloaded path could produce such a mean incidentally, but exact repetition across SMB, HTTP, TLS, and RDP, with zero means above 1,500 in the successful no-gap corpus, strongly suggests an accounting clamp.
- [contract_gap] **Opaque proxy tunnels fail to conserve payload across their likely legs.** At 14:11:55 UTC, `PROXY-01.meridianhcs.local/proxy_access.log:939` reports a successful opaque CONNECT with 129 response control bytes and 4,152 downstream tunnel bytes. DMZ client-leg UID `Cg5rhwG61YIRktrsHNJ` reports 4,281 response bytes, exactly the sum. The unique nearby proxy-originated TLS connection with the same SNI, `Cv75PT3X4VcgedkWsx`, has the correct 2,150 client-side tunnel bytes but only 2,922 response bytes. Both DMZ legs are `SF` with zero missed bytes. Across 746 likely clean pairs, 139 disagree in one or both directions and 13 include a smaller upstream responder total. The upstream join is inferred from SNI and timing.
- [distribution_texture] **Every unanswered TCP row contains exactly one observed SYN.** All 3,659 TCP `S0` observations across the three Zeek sensors have `orig_pkts=1`, `resp_pkts=0`, and `history=S`. The pattern includes scans and denied traffic, where individual single-SYN rows are plausible, but also 1,943 ASA-tracked connections with `SYN Timeout` and observations across hundreds of endpoint pairs. A packet-capture or export policy that keeps only the first SYN could explain this uniformity. The established TCP rows retain retransmit markers, so any such policy would need to act specifically on failed opens.
- [schema_or_format] **TXT length descriptors are rendered inside DNS answer values.** All 189 successful core TXT responses use `TXT <length> <text>` strings, with the stated length exactly matching the text following the prefix. At 17:45:14.533 UTC, `zeek-core/dns.json` UID `CkEB26n5S90z1D2zsD0` renders `TXT 12 r67s2qGkf_9Q`. The same UID in `conn.json` reports a one-packet response with 106 payload bytes, enough for the 12-byte TXT data and a conventional repeated-question response with compressed answer owner, while including the prefix as TXT content requires 113. This supports a presentation-layer transformation. It has less weight because an export or sanitizer could decorate the value and alter name lengths.
- [contract_gap] **One SMB mapping lacks its own same-sensor transport record despite an in-window client lifecycle.** At 17:35:24.871 UTC, core `smb_mapping.json:125` shows UID `CbzVU59iXyCLqX9sC1d` for `10.10.1.22:59391 → 10.10.2.20:445` with share `ClinicalExports`. Both endpoints record the identical tuple in eCAR. The originating endpoint records the same `smbclient` process from 17:35:20.134 to 17:35:29.919. The mapping UID and tuple have no `conn.json` companion. This isolated omission has low weight because a collection or export gap could produce it.

## Evidence For Real

- **Sensor contents fit the inferred topology.** Core sees 1,366 UDP Kerberos flows, 653 TCP Kerberos flows, and 1,179 LDAP flows. The DB sensor is dominated by 298 MySQL connections from `10.10.3.10` to `10.10.4.10`. Public client and scanner traffic is concentrated at the DMZ web endpoint `10.10.3.10`, while outward HTTPS is strongly associated with `10.10.3.20`, the proxy.
- **Many opaque tunnels conserve bytes as expected.** The 13:03:06 UTC CONNECT to `static.licdn.com` on proxy line 2 reports 2,047 client and 19,350 server tunnel bytes, which match DMZ upstream UID `C4GCe2oyxDNx5Yk7Zn` exactly. The CONNECT headers are counted separately. The proxy also records SSL-inspected HTTP requests with their own tunnel IDs and explicit client ports.
- **Network and host records agree on a macOS client’s SSH sequence.** `MAC-MROSS-01` executes `/usr/bin/ssh` at 17:30:21.096 UTC in its Endpoint Security export. Core and DB sensors see `10.10.1.41:62908 → 10.10.4.10:22` at 17:30:32.853 and 17:30:32.924. DB eCAR records the incoming flow at 17:30:33.714. DB syslog records key acceptance at 17:30:43.701 and session open at 17:30:43.826. The core transport closes around 18:01:13.499, before the macOS process exit at 18:01:14.280 and DB session close at 18:01:15.280.
- **DNS, TLS and access control show plausible protocol behavior.** Core DNS has positive answers, AAAA NODATA, NXDOMAIN, SERVFAIL, and REFUSED, including local suffix-search failures. TLS 1.2 exposes certificate chains in full handshakes, while the TLS 1.3 summaries omit encrypted certificate material. The first ASA-recorded inbound attempt to port 8443 gets a `SYN Timeout`; DMZ UID `CCmcfMCDz7kJtIpbt4` likewise records no response. Separately, Snort's 13:01:13.469 public-source ICMP alert matches the DMZ echo flow `CCRiRpxQGkHV4A9bV` with both request and reply bytes.

## Detailed Analysis

### Scope and method

I parsed the supplied JSON and line-oriented logs locally and used UTC on November 2, 2026. The three sensors supplied 25,036 connection observations, including 12,933 core, 11,628 DMZ, and 475 DB. Mirrored paths can contribute multiple observations of a single flow. Within each sensor I joined Zeek records on UID and verified endpoint tuples and visible intervals. I matched across sensors and to ASA using tuple and time, and used explicit source ports for the SSH checks. The connection starts cover about six hours beginning at 13:00 UTC, so overnight behavior falls outside the dataset.

### TCP states, accounting, and time distribution

Core TCP has 5,770 `SF`, 1,424 `S0`, 182 `RSTO`, 89 `RSTR`, and 28 `REJ` rows. DMZ TCP has 7,483 `SF`, 2,229 `S0`, 116 `RSTO`, 80 `RSTR`, and 31 `REJ`. The states and histories broadly agree. For example, every TCP `SF` row has FIN markers in both directions. The one-SYN result concerns packet counts across failed opens, distinct from the relative number of failed and successful connections.

The packet ceiling appears in 24 core and 11 DMZ observations among 12,139 successful, zero-gap TCP rows. Some record the same transfer on different sensors. Multiple distinct services and transfer directions are involved. Core SMB UID `CgNDFgf5AwSHs8ewlc` at 13:00:58.442 has `orig_pkts=2383` and `orig_ip_bytes=3574500` alongside `history=ShADadfF`. DMZ external TLS UID `C2ozWk4kWUz8PjVHax` at 18:49:34.706 has `orig_pkts=1484`, `orig_ip_bytes=2226000`, and `history=ShADadTtFf`. Both calculations land exactly on 1,500 per packet. Packet-level records and capture MTU metadata would be needed to verify a physical impossibility for any one flow. The distribution of aggregate values supports the finding independently of any one MTU assumption.

Core hourly starts are 1,919, 3,376, 1,643, 1,894, 2,112, and 1,989. A corresponding DMZ peak at 14:00 UTC includes bursts, with repeated external HTTPS in the surrounding period and concentrated internal failed-open observations. The busy hour is consistent with the activity mix, and the short observation window does not support a daily rhythm assessment. Sixty core DHCP records contain `REQUEST,ACK` with per-client lease times of 3,600, 7,200, or 14,400 seconds. Renewals track roughly half those terms. For example, `10.10.1.41` renews at 13:00:31, 13:59:27, and 15:02:07 with the same address and MAC.

### DNS and connection precedence

Core has 2,462 A, 323 AAAA, 202 TXT, 155 PTR, and 105 SRV queries. Of the 323 AAAA rows, 212 have NOERROR with zero answers. Terms such as `wpad`, `wpad.meridianhcs.local`, and `isatap` appear among NXDOMAIN rows. Core DNS RTT has a median of 3.94 ms, a 90th percentile of 91.3 ms, and a maximum of 2.39 s. TTLs include 30-second public answers and 300- or 1,800-second internal answers. The unusual TXT group around 17:45–18:00 UTC uses lower TTLs and labels with high apparent variability. The score reflects the answer representation, independently of whether that activity merits investigation.

All 4,582 DNS observations matched a local connection UID and tuple, with reported DNS RTT ending within the transport duration to timestamp precision. As a specific lookup-to-use example, DMZ DNS UID `CUKzbQ7rmDZQnpOGIT` resolves `accounts.google.com` for proxy `10.10.3.20` at 14:16:57.014 UTC with RTT 0.062826 s and includes `142.250.80.46`. The same proxy negotiates TLS with that address and SNI at 14:16:57.137 in UID `CTSDAr0o2IeBKLe15`. A fresh lookup need not appear before every connection because of caches and pre-window state.

### HTTP, TLS, and perimeter accounting

DMZ has 3,852 TLS summaries, of which 2,616 name TLS 1.3 and 1,234 name TLS 1.2, plus two rows without a negotiated version. TLS 1.3 uses AES-GCM and ChaCha20-Poly1305 while TLS 1.2 largely uses ECDHE-authenticated AES. DMZ also has 3,511 HTTP summaries, including 2,897 successful CONNECTs. Counting those CONNECT messages as ordinary unencrypted application browsing would misstate the traffic mix. HTTP also includes plain GETs, redirects, 304 and 206 responses, and proxy failure codes. Every DNS, HTTP, and TLS row matched its local connection by UID, tuple and interval. For TLS chains with visible files, the X.509 and file references resolve and the observed certificate bytes fit within their connection's payload.

For the proxy byte check, I took rows explicitly labeled `proxy_action=tunnel`, identified a unique DMZ CONNECT by client, host and time, required exact control-plus-tunnel totals against the front connection, and found a unique upstream connection from `10.10.3.20` with the same TLS SNI and a start within 0.8 s of the front connection's start. I required both legs to be `SF` with zero missed bytes. Of the 746 resulting pairs, 607 conserve both directions, 139 have a discrepancy, and 40 differ in responder payload by more than 500 bytes. In 13 pairs the downstream response exceeds the candidate received upstream bytes. The largest such discrepancy is 2,194 bytes at 18:06:29 UTC, `proxy_access.log:4570`, front UID `COCFuKrFNzahLyqw9d` and upstream UID `CE782v3VHeJextJWoJ6`. A match can be mistaken without a direct upstream association. Smaller downstream amounts could result from an early downstream close. Greater downstream amounts in a tunnel described as opaque, under clean overlapping flows, carry more evidentiary weight.

Of 488 ASA ACL denials, 316 have a unique corresponding DMZ tuple and time under a two-second tolerance with inbound address translation accounted for. All 316 are `S0` in Zeek. Among uniquely matched ASA lifecycles and DMZ flows, the ASA byte totals do not fall below the sum of the Zeek payload counters. ASA UDP timeout teardowns can occur roughly 120 seconds after the last UDP exchange, explaining their longer lifetimes compared with Zeek DNS RTT.

### Lateral traffic and observation boundaries

Core has 726 TCP/445 observations, with 470 `SF` and 247 `S0`. Short share or policy accesses coexist with longer transfers. `smb_mapping.json` and `smb_files.json` show, for example, a DC SYSVOL mapping followed by a policy file open on UID `CYu95mt94sgxdy9SKHe`. Core has 58 successful SSH sessions, ranging from 1.86 s to 13,320.68 s, and 18 successful RDP connections. External attempts to DMZ TCP/3389 were all `S0`, and port 5985 is represented mostly by failed probes. DB-port 3306 has 237 successful MySQL flows on the DB sensor, with durations from 0.069 to 28.684 s and a median of 3.09 s.

I checked 55 Linux syslog SSH acceptance records. All 45 with a visible PAM close had a corresponding TCP/22 observation, and the ten with no visible PAM close also had no corresponding Zeek connection record. For three of those ten, ASA retains a matching build with no teardown. This is consistent with the Zeek export including completed flow records and weakens any inference based on these missing SSH rows. The SMB example differs because an in-window short-lived client process and same-sensor mapping establish the tuple well before the window ends. I did not infer a macOS native network collector from the Zeek rows.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Influence on score |
| --- | --- | --- | --- |
| `distribution_texture` | Zeek TCP packet and byte counters | 35 exact ceiling observations in core and DMZ, across SMB, HTTP, TLS, and RDP | High. Repeated exact ceiling values and the lack of observations above that average point to an aggregate calculation. |
| `contract_gap` | Proxy access, Zeek HTTP, TCP and TLS | 139 of 746 likely opaque tunnel pairs have a byte disparity, including 13 where the downstream response exceeds the upstream response | High. Inconsistent byte accounting affects the same apparent relayed streams. The missing direct leg ID limits certainty about individual pairs. |
| `distribution_texture` | Zeek TCP and ASA timeout lifecycles | All 3,659 TCP `S0` observations are one-SYN rows, including 1,943 associated with ASA SYN timeouts | Moderate. Fully uniform retry visibility across sensors and failure contexts suggests a shared simplified profile. |
| `schema_or_format` | Zeek DNS and UDP byte accounting | 189 formatted TXT answers, with 56 requiring more response bytes if the prefix were literal on a conventional DNS reply | Low. The evidence points to a rendering transformation that could also occur in an export. |
| `contract_gap` | Zeek SMB/conn and endpoint eCAR | One verified missing connection companion during an in-window client lifecycle | Low. A localized collector or export omission could explain it. |

## Realism Score by Category

- **Field format accuracy:** 7 — The protocol fields and references are generally coherent, with a localized TXT representation issue and a recurrent packet-counter ceiling.
- **Temporal patterns:** 8 — The session durations, lease cadence, and activity bursts vary credibly. Failed TCP opens lack variation in observed retries.
- **Cross-source correlation:** 7 — Endpoint, sensor, and firewall lifecycles usually align, with substantive byte inconsistencies in opaque proxy relays.
- **Behavioral realism:** 8 — Plausible AD and database behavior, proxy policy outcomes, application traffic, scans, and remote administration span the observed environment.
- **Environmental consistency:** 9 — Sensor coverage and service traffic fit the apparent roles and paths, with a bounded SMB companion gap.

## Recommendations

- If synthetic, aggregate IP-byte and packet totals from a feasible mix of control packets, data segment sizes, and retransmissions on the modeled path. Check large successful transfers for exact ceiling artifacts.
- If synthetic, share a conserved payload ledger between the two legs of opaque CONNECT tunnels, with separate counters for CONNECT control bytes. Give intercepted or locally terminated TLS an explicit policy outcome and carry an upstream association for verification.
- If synthetic, let failed-open packet count vary with originator behavior and visibility. Preserve scan and deny cases with one SYN, and represent retries for a subset of timeouts where the path would observe them.
- If synthetic, render TXT answer data separately from any display length descriptor and verify its encoded size against the UDP response. Apply the same export scope to SMB mapping records and transport companions where both are visible in the window.
