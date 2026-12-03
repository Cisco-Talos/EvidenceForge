# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 95  
**Synthetic-Confidence Score:** 90

## Executive Summary

The capture represents a credible segmented network, with distinct database, directory, mail, and proxy traffic and plausible agreement across independent sources. The strongest evidence of synthesis is a universal client-first TCP payload history that reverses the greeting order for completed classic MySQL and SMTP sessions, including hundreds of observations with zero reported missed bytes.

## Evidence For Synthetic

- [hard_contradiction] Every completed TCP/3306 connection classified as `mysql` shows originator payload `D` before responder payload `d` in `zeek-db/conn.json` and `zeek-dmz/conn.json`. Classic MySQL begins with a server handshake before the client can answer. All 223 connections appear at both vantage points, with zero `missed_bytes` at both on 195. For example, the DB sensor's `CjZmANBdqJf9wU5dlhq` at 13:01:16.563417 UTC and DMZ sensor's `CQfJw1vCkr9GG5lYqvA` at 13:01:16.391629 UTC both show `ShADadfF` for `10.10.3.10:38338 → 10.10.4.10:3306`, with a complete SYN exchange and no reported content gap.
- [hard_contradiction] All 79 decoded successful SMTP sessions in `zeek-core/smtp.json` have the same client-first payload order in `zeek-core/conn.json`. SMTP normally starts with a server `220` greeting before the client sends `EHLO` or `HELO`. The pattern affects 56 STARTTLS sessions and 23 plaintext sessions, with zero reported missed bytes on 70. For example, `C0YN12FjWqSNLZsv1Zd` at 13:08:51 UTC is a completed mail-submission flow on port 587 with a visible `HELO` value and STARTTLS transition. The accompanying TCP record reports `ShADadfF` and `missed_bytes=0`. The same pattern occurs on a plaintext port-25 delivery with a visible queue acknowledgment at 13:12:18 UTC, UID `CIDjAO870PgLGjEiE`.
- [distribution_texture] The payload ordering holds for every TCP observation whose history records payload in both directions. The totals are 5,168 at core, 346 at DB, and 5,909 at DMZ. Zero observations place `d` before `D`, even across services that initiate application exchanges differently. This measures the reach of the same history defect.

## Evidence For Real

- Segmented port distributions track the roles evident in the logs. The DB sensor saw 283 TCP/3306 flows among 437 connections. Core has 2,097 port-88 flows across TCP and UDP, 1,139 TCP/389 flows, and 717 TCP/445 flows. The portal's TCP/3306 path is visible from both the DMZ and DB segments.
- DNS has credible internal and external texture. Core's 3,220 rows include directory locator SRV requests, 284 AAAA queries with `NOERROR` including 200 empty answers, reverse lookups, legacy discovery names returning `NXDOMAIN`, and resolver failures. At the DMZ sensor, the proxy received `104.18.75.212` for `www.statuspage.com` at 13:00:02.357235 UTC before connecting to that address and presenting the same SNI under UID `C3MPTu83ybFXmDqVzYT` at 13:00:04.889862 UTC. The TLS handshake is marked established and the transport later resets, a coherent combination.
- The proxy demonstrates coherent control-message and tunnel accounting. At 13:00:47 UTC, the proxy access log records `CONNECT drive.google.com:443`, HTTP 200, with 343 client-to-proxy and 208 proxy-to-client control bytes. The reported tunnel counts of 4,794 and 42,417 add to the respective core TCP payload totals of 5,137 and 42,625 under UID `C9uVzcQG4Tsvm0s6UEj`. The DMZ's outbound TLS flow `CNqv8GVdbFoGGnKA0` has those tunnel byte totals and the expected SNI. The firewall records a translated outbound row for that outbound tuple.
- The intrusion-detection path has coherent sensor-local references. The proxy's query from source port 51321 for a `.cloud` name returned `NXDOMAIN` in both Zeek DNS views around 13:10:00.8 UTC. Core and perimeter Snort instances logged a `.cloud` query alert on that same source and resolver tuple within about 0.3 seconds.
- TLS evidence includes TLS 1.2 and 1.3, current AEAD suites, some legacy TLS 1.2 CBC, resumed sessions, and a small number of incomplete handshakes. I found no issuer-to-subject breaks in the visible multi-certificate chains, incompatible visible TLS 1.2 certificate key types, or mismatches between OCSP GET request certificate identifiers and the linked OCSP response records.

## Detailed Analysis

### Scope and method

I parsed 22,192 connection observations from the three Zeek sensors and joined each sensor's DNS, HTTP, SSL, SMTP, and SMB records to its own UID namespace. I compared sensors using transport protocol, address and port tuple, and a one-second start tolerance. The overlap estimates refer to observations of the same connection, so counts summed across sensors can include duplicates. I used the firewall, proxy access, Snort, and endpoint FLOW exports to check selected paths and confirm host roles. All times below are UTC on November 2, 2026.

### Transport and application behavior

TCP outcomes vary by sensor. Core has 4,959 `SF`, 1,388 `S0`, 155 `RSTO`, 91 `RSTR`, and 42 `REJ` records. DMZ has 5,705 `SF`, 2,245 `S0`, 126 `RSTO`, 66 `RSTR`, and 43 `REJ`. The higher DMZ no-response count is compatible with repeated probes against the externally visible portal and a burst from the portal toward internal addresses. Many long SSH and RDP flows are distinct from much shorter administrative protocol requests. For example, median successful duration at core is roughly 2,421 seconds for SSH, 1,159 seconds for RDP, and 4.10 seconds for SMB.

The flaw is specifically in the sequence of observed payload directions. In Zeek TCP history, `D` records originator payload and `d` records responder payload. A history such as `ShADadfF` places the first client payload before the first server payload, following a visible SYN and SYN-ACK. At the DB and DMZ taps, 211 and 206 respective completed MySQL observations have no reported missed bytes, and 195 clean pairs show at both sensors the client-first order. The DB endpoint FLOW at 13:01:17.290 UTC records the first sample's exact inbound tuple. The DB system log also names a MySQL service, supporting the application role independently of the port.

SMTP provides a second protocol check. The UID `CIDjAO870PgLGjEiE` ties `10.10.2.25:25` to decoded `HELO`, an envelope, and a `250` queue acknowledgment. Its `conn.json` row says `SF`, `ShADadfF`, and `missed_bytes=0`. For UID `C0YN12FjWqSNLZsv1Zd`, the SMTP analyzer's `220` in `last_reply` specifically accepts STARTTLS, and the SSL row begins about 353 ms later. That application-layer transition fits the protocol. The first TCP payload direction still conflicts with the earlier SMTP greeting. Isolated collector loss or an SMTP client that speaks prematurely could explain individual examples. The visible handshakes, clean dual-sensor MySQL pairs, completed SMTP transactions, and total absence of server-first histories across all three sensors make those explanations unlikely at this scale.

I also checked packet and byte accounting. All 155 TCP direction observations that fell below the minimum IPv4/TCP header-plus-payload bound carried both reported missed bytes and a gap marker. The sole HTTP record with a directional body length greater than the corresponding connection payload was a DMZ response on UID `C7GxhWrHsM0mshOhrm` with 812 reported missed bytes. I excluded these from the synthetic score because TCP sequence gaps can account for the differences.

### DNS, TLS, and collection boundaries

Core DNS response times ranged from 0.11 ms to 2.14 seconds, with common TTLs of 300, 30, 1,800, 86,400, and 1 seconds. The short and long TTLs coexist with local locator records and external names. The `www.statuspage.com` join demonstrates answer-to-address causality where DNS and egress share the same proxy origin. Positive DNS-to-connection checks require allowance for resolver caching and separate client/proxy observation paths.

Among 3,408 SSL observations across the sensors, 3,401 were marked established. DMZ accounts for all seven incomplete handshakes. TLS 1.3 handshakes lack passive certificate-chain rows, consistent with encrypted certificate messages. A TLS 1.2 core example is `C5FwMKeFn3HRQFOC7P` at 13:00:59.409705 UTC. Its chain FUID `F1c7pCQ46b1yUzAh4v` joins to both the X.509 row and the TLS file record, with the same SHA-1 in those sources and matching monitoring-server identity in the SNI and certificate.

The connection window is about six hours, 13:00 through 18:59 UTC, which supports within-window burst analysis. For example, at 14:40–14:44 UTC the core volume rose to 1,731 records, including 1,236 `S0` and 254 `OTH` observations from `10.10.3.10`, consistent with an internal sweep driving the peak. Core's 60 DHCP exchanges show known clients renewing their existing addresses. For `MAC-MROSS-01`, the 7,200-second lease renewed at roughly one-hour intervals, supporting continuity into the capture from earlier lease state. The window leaves overnight and weekend behavior unmeasured.

### Internal access and external traffic

The lateral ports have distinct operational uses and failure modes. In core, UID `CnqttJNt0r8y2Kst7` links a Windows client's TCP/445 flow to a `SYSVOL` mapping and a policy-file read at 13:04:44.043532 UTC. SSH and RDP include long sessions and short or unanswered attempts. The DMZ's `S0` observations include six hours of varied probe intervals from several external sources toward the web host, with a different burst profile from the brief internal sweep. The mix of direct inbound portal traffic and proxy-to-external connections gives a credible distinction between public service exposure and user egress.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Why it affected the score |
|---|---|---|---|
| `hard_contradiction` | Zeek TCP and MySQL flow classification | 223 paired classic MySQL connections, 195 with zero missed bytes in both views | TCP history reverses the server-first handshake on completed connections. |
| `hard_contradiction` | Zeek TCP, SMTP, and STARTTLS | 79 SMTP transactions, 70 with zero missed bytes | TCP history places client payload before the required SMTP greeting on both delivery and submission paths. |
| `distribution_texture` | Zeek TCP across core, DB, and DMZ | 11,423 observations with payload history in both directions, zero server-first | Shows that the same direction pattern spans protocols and collection points, supporting one systematic rendering defect. |

## Realism Score by Category

- **Field format accuracy:** 6 — Connection and application fields are internally credible in many places, but the TCP history misrepresents server greetings.
- **Temporal patterns:** 8 — Service-dependent durations, DNS response times, and within-window activity bursts are plausible.
- **Cross-source correlation:** 7 — UID, tuple, timing, and proxy byte joins work well, while SMTP application evidence exposes the conflict with TCP history.
- **Behavioral realism:** 7 — Proxy, directory, SMB, and probe activity fit the observed roles, with a systematic defect in bidirectional TCP behavior.
- **Environmental consistency:** 9 — Segmentation and traffic mix support the portal, database, proxy, mail, and directory roles inferred from the logs.

## Recommendations

- If this were synthetic, derive TCP history from protocol-aware packet direction and ordering. Explicitly validate that gap-free classic MySQL and SMTP flows record server data before client data, including SMTP sessions that later upgrade with STARTTLS.
- If this were synthetic, compare the history distributions by service and capture point. Use protocol fixtures or packet-derived records to verify both server-first and client-first exchanges, alongside deliberate loss cases that carry the corresponding observation markers.
