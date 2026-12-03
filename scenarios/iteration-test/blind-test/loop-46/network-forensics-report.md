# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 96  
**Synthetic-Confidence Score:** 86

## Executive Summary

The strongest evidence is a byte-accounting contradiction in successful opaque proxy tunnels. In several isolated matches, the client-facing tunnel carries more server data than fits in the entire observed server-to-proxy IP traffic, with perimeter firewall counters corroborating the upstream Zeek totals. The combination of that discrepancy, unusually sparse source-port reuse, and uniform certificate lifetimes favors a synthetic verdict.

## Evidence For Synthetic

- [contract_gap] An opaque CONNECT tunnel reported 4,152 server-to-client tunnel bytes at 14:11:55 UTC, and the client-facing Zeek flow confirms the amount after subtracting 129 CONNECT control bytes. The matched loss-free upstream flow `Cv75PT3X4VcgedkWsx` records only 2,922 responder TCP payload bytes and 3,238 responder IP bytes. The firewall's teardown for the same upstream tuple reports 5,632 bytes, exactly the sum of Zeek's two IP byte counters. A second isolated example at 15:19:52 repeats the discrepancy.
- [distribution_texture] Across 7,568 core, 9,965 DMZ, and 397 database TCP observations, no complete TCP tuple reappears within a sensor. The core view also has 1,029 UDP/53 flows from the proxy to one resolver using 1,029 distinct source ports, with broadly dispersed jumps throughout the available range. Transaction IDs do repeat on the same resolver path, so the absence of repeats is specific to source-port allocation.
- [distribution_texture] In `zeek-dmz/x509.json`, 111 of 211 distinct non-CA certificate fingerprints have precisely 199 days of validity. That includes every observed leaf in four named issuer cohorts spanning Amazon, DigiCert, and Microsoft. The concentration spans distinct certificate identities and issuance dates. Several other issuer cohorts show materially more variation.
- [contract_gap] In `zeek-core/dns.json` and `zeek-core/conn.json`, 56 answered TXT transactions from `10.10.2.30` toward two resolvers record response payloads five or six bytes below a conservative size bound for a standard reply echoing the displayed question and carrying its displayed TXT answer. All 56 concern one suffix, so consistent name sanitization could explain the mismatch. This is corroborating evidence with limited scoring weight.

## Evidence For Real

- Core, DMZ, and database Zeek views have distinct traffic mixes. Core observes 1,179 TCP/389 LDAP flows and 2,019 flows to TCP or UDP port 88, while 298 of the database view's 475 flows are application-server traffic to database TCP/3306. Across the visible database links, `SF`, initiator resets, responder resets, and half-close states all appear.
- DNS includes positive A, AAAA, PTR, SRV, TXT, and MX responses plus NXDOMAIN and rarer errors. Core has 20 NXDOMAIN results for `wpad.local` and 10 for `wpad.meridianhcs.local`, alongside AD locator requests. An exact answer-to-destination match precedes TCP start on `CBRMWleEDfW6Vv4jCt` by 402 ms.
- The HTTP logs distinguish successful CONNECT, authentication challenges, policy denials, and gateway failures. The proxy distinguishes opaque tunnels from inspected TLS and records subsequent inspected requests with tunnel IDs. TLS evidence is internally coherent across suite and certificate key types, SANs where available, certificate references, and file hashes.
- On `CYu95mt94sgxdy9SKHe`, a three-step sequence progresses from TCP open to the `SYSVOL` share mapping to a policy-file open. DHCP leases similarly renew close to the expected half-lease period, with jitter and stable client assignments. The perimeter also records successful traffic, ACL denials, and firewall timeouts against unanswered SYNs.

## Detailed Analysis

### Collection, connection states, and timing

The supplied Zeek connection starts cover approximately 13:00–19:00 UTC on November 2, 2026. The three views contain 12,933 core, 11,628 DMZ, and 475 database connection records. I treated each as a separate observation view, and paired them by protocol, four-tuple, and approximate start time where appropriate. I used endpoint records to corroborate host ownership where available. For example, DHCP and normalized endpoint flow records both identify `10.10.1.41` as MAC-MROSS-01. Nighttime and maintenance-cycle activity fall outside the usable observation window.

Core recorded 5,770 TCP `SF`, 1,424 `S0`, 182 `RSTO`, 89 `RSTR`, and 28 `REJ` rows. A single internal source, `10.10.3.10`, accounts for 1,241 one-SYN core records from 14:40:23.258804 to 14:40:33.775387, explaining most of the 14:00-hour spike. DMZ has 2,229 TCP `S0` records, including 699 from outside to local addresses. The matching firewall build and teardown records include 1,946 TCP SYN timeouts at 30 seconds, compatible with a configured timeout. Core SMB spans many short connections and a longer tail, with the 10th, median, and 90th percentiles for successful TCP/445 flows at 1.38, 3.43, and 70.93 seconds. Successful core SSH similarly spans short exchanges and long-lived sessions. One observable session, `C5EHuKREx8iv33pEbH`, starts at 15:14:58.399875 and lasts 13,320.681 seconds.

Across 5,798 corresponding core and DMZ non-ICMP flows after excluding DHCP, the core start is approximately 110–118 ms later, demonstrating why small cross-sensor timing gaps need care. For instance, the matched core Snort DNS-query alert at 13:09:34.161893 follows Zeek's `CXTW1TD5G2YNWyC6aJI` start by roughly 234 ms, consistent with a wider directional offset across the matched IDS corpus. I also checked minimum IPv4/TCP header overhead and found no directional shortfall that survived allowing for the full reported capture loss.

The source ports do show unusual long-term behavior. In core, `10.10.1.21 → 10.10.3.20:8080/TCP` uses 664 distinct ports between 32782 and 60814, with a median absolute jump of 8,023 between successive observations. `10.10.1.41` uses 486 distinct ports to the same proxy endpoint. The proxy's busiest DNS path, `10.10.3.20 → 10.10.2.10:53/UDP`, uses 1,029 different ports from 32777 to 60984, with a median jump of 8,682. As an illustrative comparison, independent uniform draws from that 28,208-port span would yield about 18.75 equal-port pairs in 1,029 draws. Host stacks, NAT, and redaction can avoid reuse, so the comparison serves as a reference for the observed distribution. The pattern's breadth across unrelated clients and across UDP and TCP is more informative than any one path. Core DHCP retains the expected reuse of fixed client port 68.

### DNS and UID linkage

Joining within each Zeek sensor returns exact endpoint tuples for all 4,582 DNS, 6,720 HTTP, and 4,300 TLS records. Their protocol timestamps fall within the corresponding recorded connection intervals to within a 1 ms tolerance where a duration is available. Core DNS contains 2,462 A, 323 AAAA, 202 TXT, 155 PTR, and 105 SRV records. At 13:00:23.803829, DNS `CqDTqAQqrbe8DbtZGF` starts an A lookup for FILE-LNX-01 from `10.10.4.10`. The reply contains `10.10.2.21` after 6.255 ms. TLS connection `CBRMWleEDfW6Vv4jCt` to that address begins at 13:00:24.212460. A prior observed answer is useful evidence when present, and clients can use cached answers or pre-existing state.

The TXT size check uses one UDP reply, the 12-byte DNS header, the encoded original question and its 4-byte type/class, at least 11 bytes of answer record structure, and the TXT length octet and data. At 17:45:04.220006, `CBfIuJymrEzOwKmjT` shows a 51-character query name and a 15-byte TXT string, requiring at least 96 bytes under that model. Zeek reports one 91-byte response payload and `missed_bytes=0`. The discrepancy extends to 56 rows from 17:45:04 to 17:59:56, split 25 and 31 across the two resolvers. This bound assumes the ordinary echoed question and the displayed name length. A rewritten name or a reply carrying an atypically omitted question would affect the result.

### Proxied web traffic, TLS, and perimeter evidence

Core HTTP contains 2,858 successful CONNECT transactions to port 8080, so treating every HTTP row as cleartext browsing would misrepresent traffic composition. The proxy records 1,935 tunnel IDs for inspected sessions, and each joins to one CONNECT and one or more same-client, same-authority request records. DMZ Zeek records 2,616 TLS 1.3 sessions and 1,234 TLS 1.2 sessions with known versions. TLS 1.3 commonly uses AES-GCM and also includes ChaCha20. Named TLS 1.2 sessions include ECDHE-RSA and ECDHE-ECDSA suites. All displayed chain references resolve to X.509 and file rows in the same view, and X.509 fingerprints agree with the corresponding file SHA-1 values. The 199-day leaf-validity cluster includes Amazon RSA 2048 M01 (38 distinct leaves), DigiCert Global G2 TLS RSA SHA256 2020 CA1 (62), Microsoft Azure RSA TLS Issuing CA 08 (7), and DigiCert SHA2 Extended Validation Server CA (4). For example, `FFwB4Yer29eaHOXaTyW` spans July 14, 2026 15:55:43 to January 29, 2027 15:55:43, and `FSp8DudB1oxDoaFyISa` spans July 7, 2026 14:34:21 to January 22, 2027 14:34:21. A shared issuance policy could contribute to this distribution.

For opaque tunnels, I joined the proxy line to a unique successful Zeek client-side CONNECT by client, host, and timestamp within 1.5 seconds. I then required a unique same-SNI upstream TLS flow from the proxy, with its TCP start within one second of the CONNECT event, successful completion, and zero reported capture loss on both legs. Of 749 resulting pairs, 609 agree on both tunnel byte counts. Of the rest, 13 have fewer upstream responder TCP payload bytes than the proxy reports forwarding to the client, and 32 have fewer upstream originator TCP payload bytes than the proxy reports accepting from the client. The latter direction could include locally buffered bytes that never reached upstream. Excess bytes sent to the client are harder to reconcile for a tunnel identified as opaque.

| Proxy access log | Client-side DMZ Zeek UID and responder payload | Upstream DMZ Zeek UID and responder counters | Matching ASA teardown |
|---|---|---|---|
| Line 939, 14:11:55, `api.snapcraft.io`, 4,152 tunneled response bytes plus 129 control bytes | `Cg5rhwG61YIRktrsHNJ`, 4,281 bytes | `Cv75PT3X4VcgedkWsx`, 2,922 TCP payload bytes, 3,238 IP bytes | Line 5110, connection 1683511, 5,632 total bytes. Zeek reports 2,394 originator plus 3,238 responder IP bytes. |
| Line 1824, 15:19:52, `www.cloudflare.com`, 4,279 tunneled response bytes plus 186 control bytes | `CBuUWRkI9kQiNNlINa`, 4,465 bytes | `CVNvL7mElt9mCyGIwO1`, 2,996 TCP payload bytes, 3,312 IP bytes | Line 12407, connection 1686277, 6,491 total bytes. Zeek reports 3,179 originator plus 3,312 responder IP bytes. |

Both cases retain a unique matching upstream SNI within ten seconds, and both agree exactly on the corresponding client-to-server tunnel byte count. The proxy access log identifies the client and authority. The upstream socket match is an inference from timing, SNI, directional byte counts, and ASA tuples. A second opaque upstream leg with unobserved matching data could change that inference.

## Synthetic Indicator Summary

| Category | Affected sources | Scope and scoring impact |
|---|---|---|
| `contract_gap` | Proxy access, DMZ Zeek HTTP/SSL/conn, perimeter ASA | Highest impact. The client receives opaque tunnel payload larger than the plausible upstream byte supply on isolated matched routes, with independent firewall corroboration. |
| `distribution_texture` | Core, DMZ, database Zeek conn | High impact. Stable absence of TCP tuple reuse, plus unusually persistent non-reuse on a busy DNS client path, suggests shared allocation behavior across distinct systems. Overlapping sensor observations are counted as corroboration. |
| `distribution_texture` | DMZ Zeek X.509 | Moderate impact. One exact validity interval dominates four named issuer cohorts across 111 distinct leaf certificates. Shared issuance practice is plausible. |
| `contract_gap` | Core Zeek DNS/conn | Low impact. A repeated five- or six-byte gap under ordinary reply encoding is localized to one suffix and could result from anonymization. |

## Realism Score by Category

- **Field format accuracy:** 9 — JSON and protocol fields are coherent in almost all checked relationships, with an isolated conditional DNS size issue.
- **Temporal patterns:** 8 — Traffic bursts have observable causes, DHCP renewals vary around lease timers, and protocol event timing follows the visible connection intervals.
- **Cross-source correlation:** 7 — Joins, topology, and many counters agree. Some opaque routes disagree specifically on the payload carried.
- **Behavioral realism:** 8 — Traffic and connection states reflect the apparent host roles, while source-port reuse is unusually sparse across protocols and clients.
- **Environmental consistency:** 9 — DNS, AD, web ingress, proxied egress, file sharing, and database traffic fit their visible segments and roles.

## Recommendations

- If synthetic, use a single directional byte budget for each opaque CONNECT tunnel, then derive both TCP legs and proxy counters from what each leg actually observes. Track CONNECT control bytes separately, and record whether buffering, cancellation, or an additional upstream leg accounts for any difference.
- Model port selection and reuse per host stack and protocol over time, with collision handling for live sockets and expiry where appropriate. Validate against busy same-destination TCP and UDP cohorts.
- Use issuer- and certificate-specific validity periods and preserve chain and fingerprint identity across sensors. Check validity histograms at the unique-certificate level.
- Validate UDP DNS payload lengths after any hostname rewrite. Include the displayed question and answer in the check, and preserve a clear byte-count relationship when a sanitized name differs in length.
