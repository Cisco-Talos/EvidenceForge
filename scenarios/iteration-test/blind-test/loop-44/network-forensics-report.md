# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 80  
**Synthetic-Confidence Score:** 71

## Executive Summary

The network data has production-like segmentation, varied connection behavior, and credible endpoint corroboration across a six-hour window. The strongest contrary evidence comes from successful CONNECT tunnels that report delivering more response payload than their matching upstream TLS connections carried, even when both legs report clean closes and zero missed bytes. Three unresolved HTTP file references and one SMB mapping without its same-sensor parent connection add evidence of inconsistent telemetry construction or export.

## Evidence For Synthetic

- [contract_gap] Seven of 444 conservatively matched, zero-missed-byte CONNECT tunnel pairs have more than 500 additional server-to-client payload bytes on the client leg. The excess spans seven destinations and ranges from 628 to 1,309 bytes. In the calendar example at 14:19 UTC, the proxy reports 4,438 tunneled reply bytes and both client-leg sensors agree with that count after 214 control bytes are added. The uniquely matched upstream TLS flow reports 3,129 reply bytes. A transparent byte relay cannot produce the extra bytes.
- [contract_gap] Three proxy-error HTTP records explicitly reference a response FUID absent from that sensor's `files.json`. The peer sensor captured the same transaction and emitted its file record in all three cases. This affects core port 62921 at 16:22:04 UTC and DMZ ports 46641 at 15:15:38 UTC and 51267 at 17:05:27 UTC. Per-sensor output filtering or export loss could produce this footprint.
- [contract_gap] At 17:35:24.870808 UTC, `zeek-core/smb_mapping.json` records a ClinicalExports mapping with UID `CbzVU59iXyCLqX9sC1d`. The same-sensor connection export has neither that UID nor its exact TCP tuple. Both endpoint flow logs and the receiving Windows Security log establish that the tuple and share access occurred inside the window.
- [distribution_texture] The two directory servers and both file servers emit 158 core-sensor ICMP echo observations outside the sweep. All 158 consist of exactly one request and one successful reply, yet each source hops among a broad mixture of small common sizes and irregular large sizes. For example, `10.10.2.10` uses 26 distinct request sizes across 47 observations and sends a 1,428-byte request at 13:15:56.235884 UTC (`CGhN2jb2syucF1CLznH`). A shared diagnostic policy could explain this. The combination receives low weight.

## Evidence For Real

- The sensors observe meaningfully different parts of the network. Core sees 2,019 Kerberos and 1,179 LDAP connections, concentrated at `10.10.2.10` and `10.10.2.11`. The database sensor sees 298 MySQL-classified connections, including 237 graceful closes with a median duration near 3.09 seconds. DMZ is dominated by proxy and external TLS traffic.
- There are successful closes, originator and responder resets, rejected SYNs, incomplete handshakes, and capture gaps. Across 17,930 TCP observations, 13,564 were `SF` and 3,659 were `S0`, with much of the latter attributable to a visible scan. None of the zero-gap TCP rows had directional IP byte totals below the corresponding payload bytes plus the minimum IPv4/TCP headers.
- DNS has positive A and AAAA answers, AAAA no-data, PTR, SRV, MX and TXT, multiple response codes, and widely dispersed latency. Among 3,266 core observations, the median RTT was 3.94 ms and the 90th percentile 91.62 ms. All 86 Snort DNS alerts with an explicit TLD that I checked matched a Zeek tuple with that suffix on the corresponding sensor.
- Native sources agree on multiple independent sessions. For example, the DMZ web connection and server access log agree on a 35,896-byte `GET /login` response at 13:01:25 UTC. Zeek records established SSH on both MAC-MROSS hosts and the receiving Unified Logs record auth acceptance for the same respective client IPs and source ports inside the observed connection intervals.

## Detailed Analysis

### Scope, connection states, and traffic mix

I parsed 12,933 core, 11,628 DMZ, and 475 database connection observations. Counts are per sensor and include the same flow when multiple sensors observed it. Timestamps below are UTC on November 2, 2026. Ports, tuples, UIDs, duration and protocol-specific fields came from the supplied text or JSON records. There were no packet captures, capture-health metrics, or collector-configuration records to adjudicate counter semantics and observation gaps directly.

Core counts by hour from 13 through 18 UTC were 1,919, 3,376, 1,643, 1,894, 2,112 and 1,989. Of the 1,548 observations at 14:40, 1,522 originated at `10.10.3.10` and were 254 ICMP echo tuples with state `OTH`, 1,241 TCP `S0`, 15 TCP `REJ`, 11 TCP `RSTO`, and one TCP `RSTR`. The ICMP observations covered the local server subnet. Roughly 20 seconds later the same source made clustered probes on 22, 80, 443, 445, and 3306, with closely corresponding DMZ observations. This burst explains the peak. The window supplies no overnight comparison, so working-hour or overnight activity patterns cannot be assessed.

In DMZ, 3,856 port-443 TCP observations were identified as SSL, 3,120 port-8080 TCP observations as HTTP, and 358 port-80 TCP observations as HTTP. Of 3,511 DMZ HTTP transactions, 3,032 were CONNECT, so the raw HTTP row count considerably overstates cleartext web browsing. Web, authenticated proxy, database, SSH, internal DNS, directory services, DHCP renewals and syslog traffic are all distinguishable in the visible collection. The absence of a given alternate protocol or endpoint source carries no weight here.

### CONNECT accounting and proxy observation

I joined DMZ HTTP 200 CONNECT transactions to their same-sensor client-leg connection by UID. I paired proxy transactions by client IP, target authority, and a 1.5-second window to accommodate the access log's whole-second precision. Upstream TLS candidates had proxy origin `10.10.3.20`, the same SNI, and an SSL timestamp within 220 ms of the CONNECT observation. I required unique proxy and TLS candidates and unique upstream use among the joined rows. The 444 strict pairs also had `SF` and `missed_bytes=0` on both legs, exact agreement between proxy client-to-server tunnel bytes and upstream `orig_bytes`, and exact agreement between the sum of control and tunnel bytes and DMZ client-leg payload in each direction.

The server-to-client byte total differed in 32 of these 444 strict pairs. Seven exceeded the upstream counterpart by over 500 bytes. Each of those seven had a single same-SNI candidate even when the upstream time window was expanded to three seconds. Examples follow.

| CONNECT transaction UTC | Client-leg UID | Upstream TLS UID | Proxy tunnel reply bytes | Upstream reply bytes |
| --- | --- | --- | ---: | ---: |
| 14:13:00.962057, `cache.newrelic.com` | `Cktl3CEVyDko92ZkQ0` | `CaLfkFInSQVWLyKqPL` | 4,329 | 3,519 |
| 14:18:59.927807, `calendar.google.com` | `CyC9vw7QoiDW93vxGY` | `C5FN5ADISgsRJmX8zr` | 4,438 | 3,129 |
| 14:26:44.003054, `api.mediquant.com` | `CikBeoCmuzY3X0HNKpz` | `CuDRuI3m5xZILobB53` | 3,541 | 2,798 |
| 15:19:51.994550, `www.cloudflare.com` | `CBuUWRkI9kQiNNlINa` | `CVNvL7mElt9mCyGIwO1` | 4,279 | 2,996 |

For the Cloudflare example, `proxy_access.log` line 1824 records `proxy_action=tunnel`, 186 control reply bytes and 4,279 tunnel reply bytes. The DMZ client leg and core UID `CXJVUhARxPinBbmW9K` both report exactly 4,465 reply bytes. The upstream flow carries 2,996 reply bytes, although its originator payload is exactly the reported 2,707 client-to-server tunnel bytes. The firewall independently built and later closed both matching tuples, with upstream translation for the proxy's local port 42528. TCP framing or buffering could change packet counts or leave bytes undelivered to the client. It cannot explain a downstream payload surplus on an opaque byte relay. Alternate explanations include unlogged response generation or TLS interception, a different upstream association, and upstream capture errors that never surfaced in the missed-byte field. The access rows show no such mode or condition, so I score this as a repeated contract gap.

### DNS, TLS and web transactions

All 15,602 DNS, HTTP and SSL application records across the three sensors resolved to a same-sensor connection with the same four endpoint fields and an in-interval timestamp. Core DNS included 2,261 A/NOERROR rows, 323 AAAA/NOERROR rows, 146 PTR/NOERROR rows, and 206 NXDOMAIN rows across A, PTR and TXT. Common NXDOMAIN strings included `wpad.local`, `wpad`, `wpad.meridianhcs.local`, and `isatap`. At 13:00:04.594900, `CDkQBKLeskWyVcK2pP` resolved FILE-SRV-01 to `10.10.2.20` with a 5.815 ms RTT. The matching client opened TCP/445 to that IP about 1.20 seconds after the DNS reply. A lookup preceded an SMB connection to that specific server within five seconds for 53 of 57 core positive single-address A responses assigning that IP.

TLS 1.3 accounted for 2,616 of 3,852 DMZ SSL rows and one of 38 database SSL rows. TLS 1.2 records had consistent ECDHE authentication and compatible observed leaf key types. All listed certificate-chain FUIDs resolved to file records, whose SHA-1 values matched parsed certificate fingerprints where an X.509 row existed. There were no observed issuer-to-subject mismatches in adjacent parsed chain entries. The named destinations span corporate web and mail, package registries, cloud services, and CDNs. I used the names as log-internal join values and drew no inference from public DNS or ownership.

Of 206 DMZ HTTP transactions to the web server's plaintext port, 196 had a unique match in the server access log by client IP, method, URI, status and a 1.5-second window. All 196 response-body lengths agreed. The three missing HTTP FUIDs are more specific than an absent capture family. Core HTTP line 1575 reports 651 bytes of text/html for `receiver.citrix.com` with FUID `F0W8GmZfYEDL6CER5C`. DMZ HTTP line 1743 reports the same 407 and length for source port 62921, accompanied by a complete 651-byte file row. In the opposite direction, DMZ HTTP lines 1123 and 2124 lack the referenced 1,029-byte and 29-byte files respectively, and core retains both corresponding file rows. There are 896 core/DMZ HTTP response-FUID references in total.

### Internal services, firewall lifecycle, and endpoint corroboration

Routine-looking SMB share mappings precede all 312 corresponding file actions in the core data. The only SMB mapping without a parent among 178 mappings is ClinicalExports. On `10.10.1.22:59391 → 10.10.2.20:445`, outbound eCAR FLOW occurs at 17:35:24.369 and receiver eCAR FLOW at 17:35:25.798. FILE-SRV-01 Security events 4624 and 5140 identify the peer and port at 17:35:24.5916231 and 17:35:24.6798030. Event 5145 shows the file access at 17:35:25.1326139. These are independent reasons to trust that the share activity occurred despite the missing Zeek parent.

The macOS SSH observations have reasonable transport-to-auth ordering. Core UID `C7Ymi5A20VZeWAGaX` opens at 14:24:26.771185 with a 632.232-second duration. The receiving host's eCAR FLOW follows at 14:24:27.358, and its Unified Log accepts authentication from `10.10.1.41:58356` at 14:24:32.785824. In the reverse direction, UID `CnYGCuRzGGUhGredaHH` opens at 16:02:00.961874 and the receiver's Unified Log matches source port 64841 at 16:02:07.079572. These comparisons use the Unified Log for auth and eCAR for normalized flow discovery.

The firewall export contains 10,682 TCP/UDP builds and 10,677 matched teardowns, with no teardown preceding its recorded build and no elapsed duration mismatch beyond one second. Unclosed records include late DNS flows with idle expiry beyond the cutoff and SSH builds near the end of the collection. The logs support policy-dependent visibility, including 316 same-tuple, near-time DMZ Zeek/ASA deny joins, all with no observed responder.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Why it affected the score |
| --- | --- | --- | --- |
| `contract_gap` | Proxy access and Zeek HTTP/SSL/conn | Seven downstream reply surpluses greater than 500 bytes in 444 strict CONNECT joins | Strongest indicator. Header bytes are explicitly accounted for, reported capture gaps were excluded, and each target has a single local upstream candidate. |
| `contract_gap` | Zeek HTTP/File Analysis | Three missing response FUIDs among 896 core/DMZ references, each retained by the peer sensor under its own FUID | Moderate evidence of uneven companion-record retention or emission. |
| `contract_gap` | Zeek SMB Mapping/conn | One missing connection among 178 mappings. Both endpoint flows and Windows auditing corroborate activity | Moderate evidence of a transport export gap inside the collection interval. |
| `distribution_texture` | Zeek core ICMP | 158 one-request, one-reply observations from four server IPs with high size dispersion | Low weight. A uniform echo structure with a wide variety of payload sizes could also reflect a shared diagnostics configuration. |

## Realism Score by Category

- **Field format accuracy:** 9 — Native-looking fields and consistent TLS, DNS and TCP value semantics across the records checked.
- **Temporal patterns:** 8 — Clear flow intervals, traffic volume changes within the window, and variable DNS response times.
- **Cross-source correlation:** 6 — Strong tuple and event matching generally, with repeatable CONNECT payload divergences and several confirmed missing companions.
- **Behavioral realism:** 8 — Coherent proxy, directory, web, database and remote administration activity, with some unusually patterned ICMP traffic.
- **Environmental consistency:** 9 — Distinct sensor views and system roles, credible perimeter policy behavior, and platform-appropriate records where present.

## Recommendations

- If this were synthetic, derive both sides of a transparent CONNECT tunnel from common directional payload counts. Keep CONNECT control bytes separate and represent interception, locally generated replies, and partial relay explicitly where they change byte accounting.
- If this were synthetic, preserve referenced response FUIDs through sensor filtering and export or represent the intentional absence in the collection metadata. Check HTTP-to-file references within each sensor independently.
- If this were synthetic, retain the SMB parent flow whenever an in-window mapping is included under its UID, or record the intentional source-specific suppression or export gap.
- If this were synthetic, assign echo payload sizes and packet grouping by source and probe purpose. Reserve irregular or MTU-oriented sizes for diagnostics whose other records support that behavior.
