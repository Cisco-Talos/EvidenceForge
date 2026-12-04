# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 91  
**Synthetic-Confidence Score:** 82

## Executive Summary

The six-hour network capture has convincing segmentation, proxy and firewall behavior, and detailed DNS, TLS, SSH and RDP correlation. The strongest evidence for synthetic generation is an exact TCP/445 join that carries a Windows NTLMv2 wrong-password result in only 33 responder payload bytes. That byte count cannot accommodate a single complete direct-hosted SMB reply, and the same neighborhood contains an unusually short RDP authentication exchange and a separate missing Zeek transport record for corroborated SMB activity.

## Evidence For Synthetic

- [hard_contradiction] In `zeek-core/conn.json:6687`, UID `C9Ykw7cw6WaUIALpPt` joins `10.10.1.99:42069 → 10.10.1.35:445` at 16:00:40.258505 UTC to a Windows Security 4625 with NTLMv2 and wrong-password substatus `0xc000006a` on WS-AJOHNSON-01. The connection shows a SYN, SYN-ACK, payload in both directions, a responder reset and `missed_bytes=0`. Its `resp_bytes=33` is smaller than the 36-byte minimum for even one framed SMB1 response or the 68-byte minimum for SMB2, before any authentication content.
- [contract_gap] For the same host pair, `zeek-core/conn.json:6683` UID `C91TSHezW235JZsrD7`, TCP/3389 source port 44377, records 330 client and 75 server payload bytes with no reported gaps. The exact tuple has Security 4625 with `NtLmSsp`, `Negotiate` and wrong-password substatus. The recorded payload is difficult to reconcile with RDP pre-authentication negotiation and credential validation. The visible fields do not identify the negotiated RDP security mode, so this carries less weight than the SMB framing bound.
- [contract_gap] `zeek-core/smb_mapping.json:106` has UID `CRlYWswlL8lcSy7JP3` at 17:35:24.870594 UTC for `10.10.1.22:57046 → 10.10.2.20:445`. That UID and tuple are absent from core `conn.json`. Both endpoint flow records and the target's 4624, 5140 and 5145 support a live exchange. Client termination at 17:35:29.920 UTC provides an in-window endpoint lifecycle boundary. This was the only orphan among the 156 core SMB mapping records, so an isolated export loss remains plausible.
- [distribution_texture] All 3,836 TCP `S0` rows across the three Zeek exports carry one origin packet, zero responder packets, history `S` and no duration. The shape holds across both perimeter probes and internal service attempts, including 128 attempts from `10.10.3.10` to `10.10.2.30:8080` over 5½ hours using 128 different source ports. Single-probe scanners explain much of this. Uniform single-SYN treatment across all visible failure populations is the weaker distribution signal.

## Evidence For Real

- The network roles separate cleanly in the observed traffic. Core has 3,218 UDP/53, 1,973 TCP or UDP/88, 1,137 TCP/389 and 715 TCP/445 records. The DB sensor sees 306 MySQL connections from `10.10.3.10` to `10.10.4.10`, with successful, reset and partial states. The DMZ sensor sees 3,803 TCP/443 connections and the proxy traffic expected on TCP/8080.
- The initial Teams proxy transaction has distinct client and upstream legs. The DMZ CONNECT record on `10.10.1.32:51345 → 10.10.3.20:8080` at 13:00:06.845001 UTC shows `200 Connection Established`. Upstream TLS has SNI `teams.microsoft.com` on `10.10.3.20:53166 → 13.107.246.40:443` at 13:00:06.992673 UTC. ASA connection IDs 1681558 and 1681559 capture the two legs, and ASA translates the upstream source to `203.14.220.1:46079`. Proxy access gives separate control and tunneled byte counts.
- The positive SMB and RDP behavior largely fits protocol and endpoint expectations. The successful RDP flow from `10.10.1.99:40790` opens before the target Type 10 logon, runs 2,335 seconds, and aligns with a target disconnect followed by a later reconnect on the same Windows logon ID. The failed auth records retain a distinct Type 3 outcome.
- Selected encrypted and unencrypted mail traffic exposes different fields. Core shows 56 STARTTLS-related SMTP rows associated with TLS and a 220 reply, without envelope or content fields populated. The 23 plaintext SMTP rows expose envelope, delivery and file information. The source distinction is consistent with the observed encryption boundary.

## Detailed Analysis

### Capture scope and transport

I parsed the nearby host logs as independent measurements and used UTC throughout. The three Zeek connection exports contain 23,137 rows from 13:00:01.674816 through 18:59:34.364186 UTC on November 2, 2026. Those counts are sensor observations and can include multiple views of the same connection. Core's six hourly bins contain 1,619, 3,127, 1,924, 1,708, 2,014 and 1,784 connections. The DMZ has a corresponding 14:00 UTC maximum of 2,883. The sample supports conclusions about bursts and concurrent services during the observed window. Overnight activity falls outside it.

TCP outcomes varied by path. Core counts include 5,168 `SF`, 1,377 `S0`, 164 `RSTO`, 98 `RSTR` and 42 `REJ`. DMZ counts include 6,266 `SF`, 2,452 `S0`, 124 `RSTO`, 77 `RSTR` and 38 `REJ`. DB MySQL alone shows 250 `SF`, 31 `RSTO`, 15 `RSTR`, five `OTH`, three `S3` and two `S2` flows, with a median duration near 2.45 seconds. Core TCP/445 has 456 successful flows and 248 no-reply flows. Core successful TCP/22 flows include both subsecond and multi-hour observations. Core also shows WinRM port 5985, DHCP and syslog. With no local capture policy or broader time range, I assigned no penalty for invisible services.

I joined across sensors by protocol and full tuple within one second. Of 5,342 core–DMZ pairs, 518 differ in a packet or IP-byte counter, while 515 differ in reported `missed_bytes`. The median DMZ start is 114 ms earlier than core. These sensor differences are compatible with clock offset and sensor-specific loss. Some close ICMP pairs report different lengths, although the tuple omits echo identifier and sequence number. For one such pair, `cisco_asa.log:3225–3226` contains two same-second matching address-pair ICMP builds. I assigned no authenticity penalty to those ambiguous joins.

### SMB and RDP authentication

| TCP destination and source port | Core Zeek start and duration | Target Windows 4625 time | TCP payload, origin / response |
| --- | --- | --- | --- |
| 3389 / 59720 | 16:00:29.762755, 65.330 ms | 16:00:28.9952547 | 712 / 261 bytes |
| 3389 / 44377 | 16:00:32.424054, 564.387 ms | 16:00:31.6431900 | 330 / 75 bytes |
| 445 / 42069 | 16:00:40.258505, 16.602 ms | 16:00:39.4427072 | 669 / 33 bytes |

WS-AJOHNSON-01 eCAR lines 532–537 independently record both protocol destination ports and failure outcomes for these source ports and addresses. The three Zeek rows are at lines 6681, 6683 and 6687. For the first long RDP session, the flow opens at 16:01:17.540747 and its calculated close is 16:40:12.908651. The matching Windows 4779 is at 16:40:12.0917692. A second RDP flow (UID `CaUeVecZWXnT1UW9Hs`) closes at 16:57:08.549507 and the corresponding 4779 is at 16:57:07.7260743. The roughly 0.82-second differences are stable enough to explain the apparent authentication-before-SYN ordering. Adding 0.82 seconds to each target 4625 timestamp places all three failures within their Zeek intervals. I used the clock comparison to support the joins and based the synthetic finding on the payload budgets.

The SMB exchange is the most decisive. Direct-hosted SMB uses a four-byte framing header before either dialect's SMB header. The two headers alone require 36 bytes for SMB1 and 68 for SMB2. The target log identifies a specific user's bad password under `NtLmSsp` and `NTLM V2`, which indicates the host processed credentials. The Zeek row records only 33 responder TCP payload bytes from SYN through reset and shows no capture gap. An undocumented capture omission or rapid reuse of the exact tuple would change the interpretation, but the record shows a complete visible transport lifecycle and the companion sources identify a single tightly aligned attempt. For RDP port 44377 the 75-byte budget is separately suspect, with no visible security-mode negotiation record to make a comparably strict bound.

For the independent SMB mapping gap at 17:35 UTC, the source eCAR line 601 records outbound TCP/445 at 17:35:24.370. The target Windows Security log records Type 3 logon at 17:35:24.5914967, share access at 17:35:24.6798039, and a detailed file access check at 17:35:25.1326132 with target logon ID `0xf86decd`. The target eCAR line 1071 supplies the same inbound tuple. A nearby source process termination and a strong exact tuple join make a flow extending beyond the six-hour capture unlikely. Target eCAR and Security timestamps can differ because the two sources observe different points of the exchange, so the small difference between their timestamps is unscored.

### DNS, HTTP and TLS

The core DNS export has 3,216 records with successful A, AAAA, PTR, SRV, TXT, MX, SOA and NS traffic, plus NXDOMAIN, SERVFAIL and REFUSED responses. The 276 AAAA rows include 92 positive answers and 184 without answers. Negative results for `wpad`, `wpad.local`, `isatap` and local suffix variants fit the presence of Windows endpoints. Core DNS RTT has a 4.18 ms median and a 1.225 s 99th percentile, with a 0.196 ms minimum. As one internal example, UID `C26JIxzilW3zUXHf4Z` resolves `FILE-LNX-01.meridianhcs.local` to `10.10.2.21` from the DB host at 13:01:09.227324, with a 6.462 ms RTT. The same host's TLS record with that SNI and destination, UID `C6Eqm6tXgPQtHbGHoUk`, appears at 13:01:10.991847. The independent DB sensor preserves the same sequence with its own UIDs and timestamps. A single DMZ lookup whose response follows a same-name connection has viable cache or concurrent-resolution explanations.

I joined every DNS, HTTP and TLS record to its sensor's `conn.json` using UID. All 13,634 rows joined on the same address and port tuple and landed within the logged connection intervals. Across the visible HTTP transactions, method, URI and status-line minima plus summed body lengths fit the corresponding directional TCP payload sizes. Distinct tracker, update, business application and internal destinations are visible, and the proxy CONNECT pattern explains much of the apparent HTTP volume. I used neither domain provenance nor cross-source matching completeness as evidence for synthetic generation.

The DMZ lists 2,196 TLS 1.3 and 1,029 TLS 1.2 sessions plus one record without a version. TLS 1.3 uses AES-GCM and ChaCha20-Poly1305. TLS 1.2 uses mostly ECDHE with AES-GCM and some AES-CBC. All 18 DB SSL records use TLS 1.2 against internal services. In checked chains, file hashes match `x509.json` fingerprints and SSL file identifiers point back to the same connection. I decoded the path-encoded GET request fields of all 121 OCSP transactions across the three sensors and found the issuer-name and issuer-key hash bytes and the serial integer equal to the values in the companion OCSP response records. The TLS and OCSP linkage is therefore substantive at the field level.

### Firewall, intrusion alerts and SSH

ASA transport pairs and dynamic translations preserve traffic direction and teardown lifecycles. For example, the external TCP/3389 SYN to WEB-EXT at 13:00:11 reaches the DMZ sensor and the host's UFW block record. ASA creates an inbound connection entry and times it out after 30 seconds with zero transfer bytes. This explains a firewall build without established network traffic. Snort's core and perimeter DNS alerts on `10.10.3.20:59633 → 10.10.2.11:53` at 13:17:58 have different sensor timestamps and corresponding Zeek DNS observations.

I extracted 50 successful sshd authentication messages across server syslogs. Forty-nine match an inbound endpoint flow by receiving host, client IP and source port. All forty-nine show endpoint transport observed before the corresponding sshd acceptance. For instance, APP-INT-01 sees `10.10.1.35:58407` as core Zeek TCP/22 at 13:14:22.207618, inbound eCAR at 13:14:23.598, and an accepted public-key login at 13:14:27.931845. The 2,811-second Zeek flow is compatible with a session remaining open after authentication.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `hard_contradiction` | Core Zeek TCP/SMB, Windows Security, endpoint flows | One confirmed TCP/445 tuple | Largest weight. Responder bytes cannot contain a complete minimum-size SMB reply in the transport that the host ties to NTLMv2 credential validation. |
| `contract_gap` | Core Zeek TCP/RDP, Windows Security, endpoint flows | Two related RDP failures, strongest on source port 44377 | Moderate corroboration. Very low responder payload for observed credential validation, with security-mode uncertainty. |
| `contract_gap` | Core Zeek SMB mapping and connection exports, endpoint flows, Windows Security | One of 156 mappings | Small weight. A confirmed in-window SMB exchange has a mapping UID without its usual transport companion. |
| `distribution_texture` | Zeek connection exports | 3,836 TCP `S0` rows across three sensors | Small weight. Single-probe behavior covers all observed unanswered sessions across disparate traffic populations. |

## Realism Score by Category

- **Field format accuracy:** 8 — DNS, HTTP, TLS and cert representations largely fit their source semantics, with a material SMB transport byte defect.
- **Temporal patterns:** 8 — Bursts and session lengths vary, and a stable clock difference explains the apparent authentication ordering. Unanswered TCP attempts lack observable retry forms.
- **Cross-source correlation:** 7 — Protocol and sensor joins are generally sound. Exact SMB and RDP host-to-wire joins expose the main defects.
- **Behavioral realism:** 8 — Proxy, MySQL, SMTP and remote administration have plausible paths and lifecycles. A handful of auth failures carry implausibly little traffic.
- **Environmental consistency:** 9 — Workstation, domain-controller, proxy, mail, file, web and DB traffic align with visible roles and network placement.

## Recommendations

If synthetic generation produced these logs:

- Derive responder payload and lifecycle counters from the same SMB negotiation and authentication exchange as the endpoint result. The transport budget should include framing, protocol headers and the authentication exchange even when the final state is a reset.
- Preserve the RDP security mode and accumulated transport bytes for failed negotiations and credential attempts. The wrong-password record for source port 44377 needs a transport interval and byte budget compatible with the selected exchange.
- Keep the core connection row linked to the SMB mapping UID when both are retained. If an export policy removes a companion record, carry the corresponding export or sensor-loss context into the package.
- Model retransmissions for retrying clients in the observed unattended internal service families where appropriate. Single-packet probes can retain simple `S0` form.
