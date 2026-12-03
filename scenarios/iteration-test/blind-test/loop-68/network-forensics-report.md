# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic
**Verdict Confidence:** 88
**Synthetic-Confidence Score:** 76

## Executive Summary

The capture has credible network segmentation, service mixes, and cross-source relationships. The strongest evidence of synthesis is a repeated packet-budget failure in SMTP, accompanied by a MySQL history pattern that reverses the order of application data exclusively on abnormal TCP closes and a localized disagreement between proxy and Zeek response accounting.

## Evidence For Synthetic

- [hard_contradiction] In `zeek-core/smtp.json` and `zeek-core/conn.json`, seven of 20 completed cleartext deliveries with zero reported TCP gaps have only four responder packets, including the SYN/ACK. The server needs separate turns for its greeting, HELO/EHLO reply, `354` permission to send the body, and final `250` acceptance. Another seven of 50 zero-gap SMTP STARTTLS sessions joined to established `ssl.json` rows have the same four-packet budget. UID `C5ITncGCLPAsqxLSgc` is an example at 14:24:49.992 UTC.
- [contract_gap] The classic MySQL server sends the initial application greeting. Of 263 zero-gap MySQL rows with an observed opening handshake and payload both ways in `zeek-db/conn.json`, all 211 `SF` rows record responder data first, while all 52 `RSTO`, `RSTR`, `S2`, or `S3` rows record originator data first. The DMZ view repeats the separation. At 13:12:53.612 UTC, UID `CJokRYALZx0Pyff1AGf` has `history=ShADdR` and 1,043 client bytes before the first recorded responder data segment.
- [contract_gap] At 14:32:04 UTC, `PROXY-01.meridianhcs.local/proxy_access.log` line 657 reports a 258-byte response entity and `wire_sc_bytes=258` for a rejected `CONNECT static.akamai.net:443`. The matching `zeek-dmz/http.json` row `CiFVVnPMuoCA6wK774` reports a zero-length body and the matching lossless `conn.json` row has 792 responder TCP payload bytes. A nonempty response entity and the complete HTTP wire response cannot both be 258 bytes because the latter includes the response line and headers.

## Evidence For Real

- The core view contains abundant Kerberos, LDAP, DNS and SMB alongside proxy traffic. The DB view is dominated by one TCP/3306 application path. The DMZ view contains public inbound HTTPS, proxy egress, and failed inbound probes. These are compatible collections of traffic for the roles visible in the records.
- DNS has realistic distinctions between local authority and recursive answers. All 1,381 successful internal authoritative core answers retain a fixed TTL within each resolver, query, type, and returned RRset group. The records include A, AAAA, PTR and service discovery, as well as NXDOMAIN and SERVFAIL outcomes.
- A DMZ DNS answer for `www.statuspage.com` supplies `104.18.75.212` at 13:00:02.357 UTC plus 1.145 ms of RTT. The proxy opens TCP/443 to that address at 13:00:04.654 UTC. The firewall identifies the original source socket and its translated socket for that connection.
- A CONNECT example from `10.10.1.22` to the proxy at 13:00:47 UTC separates HTTP control bytes from TLS tunnel bytes. The request precedes the outbound connection, the TLS SNI agrees with the CONNECT authority, and the proxy counters reconcile with the two Zeek flows. The report details the byte counts below.
- SSH flow and host timing agree in checked records. An exact tuple match for `10.10.1.31:51640` to DB-PROD-01 gives a DB-sensor TCP start at 13:20:27.614, successful public-key authentication at 13:20:38.220, and a host session close at 14:01:13.281 UTC inside a 2,443.539-second TCP interval.

## Detailed Analysis

### Collection, transport and timing

I parsed the three Zeek sensor directories and examined related ASA, Snort, proxy, web, and endpoint connection evidence. All times below are UTC on November 2, 2026. I counted 12,044 core, 9,711 DMZ, and 437 DB connection rows, with start times spanning approximately 13:00–19:00. This is a partial day. It supports an assessment of traffic variation within the capture and leaves overnight behavior untested.

The core had 4,959 established and normally terminated TCP rows (`SF`), 1,388 unanswered TCP openings (`S0`), 155 originator resets, 91 responder resets, and 42 rejections, along with smaller populations of incomplete or midstream states. Core hourly totals varied from 1,597 to 3,156. One busy proxy client, `10.10.1.42`, had 350 successful core TCP/8080 observations. Its median interarrival time was 2.78 seconds, the 90th percentile was 183 seconds, and the longest gap was about 16 minutes. There are both clustered and quiet periods. The five-port internal probing burst around 14:40 contributes to the peak. The unanswered opening records have zero payload and no responder packets, which is consistent with what the records claim to observe.

Core and DMZ sensor copies normally use independent UIDs. I compared ordered endpoint tuples plus protocol and a time window. About 5,100 core flows have corresponding DMZ candidates within 200 ms. The median DMZ start is approximately 114 ms earlier, with a similar offset across major ports. Cross-sensor ordering near that difference is ambiguous without a common clock reference. The MySQL finding uses each sensor's own `history` rather than ordering records across clocks. In ASA, 7,687 TCP build/teardown IDs and 1,158 UDP build/teardown IDs paired. Logged durations agree with the coarse syslog time to within one second. An ASA connection build on its own establishes that the firewall tracked the connection, which is compatible with a Zeek `S0` and a later ASA SYN timeout.

### Application behavior and packet budgets

The SMTP packet budget uses TCP rows with `missed_bytes=0` and visible handshake and termination history. At 13:18:07.269, `CN3MDyo2ZnpSdFxTFx` records `250 2.0.0 Ok: queued`, a sender, a recipient, and an attachment reference. The TCP row reports `ShAdDafF`, `orig_pkts=6`, `resp_pkts=4`, and 717 responder payload bytes. The four-packet count can fit at most three application-bearing responder packets after the SYN/ACK, even if the final acceptance shares a FIN. SMTP PIPELINING can group envelope replies, while the greeting, HELO/EHLO, `354` and final acceptance remain distinct causal turns. The cleartext exceptions include both external mail relay and internal relay traffic. For the STARTTLS example, the SMTP server must greet the client, answer HELO/EHLO, and send the `220` upgrade response before TLS server traffic. On the same UID Zeek records established TLS 1.2 at 14:24:50.086. Missing packets or analyzer-specific counting might explain an isolated anomaly, but the gaps recur in otherwise complete flow summaries across those paths.

For the MySQL comparison I required `service=mysql`, `missed_bytes=0`, `history` beginning `Sh`, and both data markers `D` and `d`. I then compared the first positions of those markers. The 52 DB abnormalities comprise 30 `RSTO`, 15 `RSTR`, six `S2`, and one `S3`. The first example has the same socket and `ShADdR` ordering in `zeek-dmz/conn.json` under UID `CIS1oeftH8VTfEuSW3o`. The anomaly spans roughly 13:12–18:32. These sensor views represent overlapping traffic and I used them for corroboration. A malformed client can send data before receiving a greeting, but the clean split across every abnormal close category on a recurring web-to-database application path makes that explanation less persuasive than TCP history being assigned from the close state.

### DNS, HTTP and TLS

The core has 3,220 DNS records, including 2,160 successful A, 284 successful AAAA, 137 successful PTR, and 100 successful SRV queries. It also has 191 A NXDOMAINs. Core DNS RTT has a 4.5-ms median and a long tail above two seconds. All 314 TXT observations are from `10.10.2.30` in a single domain family between 17:45 and 18:53. This can be one active application behavior, so I use the concentration for interpretation only. Each DNS, HTTP, and TLS record joined its local connection UID with the same endpoint tuple and a timestamp contained in the connection interval. This helped narrow the issues to observed protocol semantics.

Core `http.json` has 2,175 CONNECT, 208 GET, and 15 POST records. TCP/8080 proxy traffic accounts for much of the apparent HTTP visibility. The larger DMZ TLS view has 1,946 TLS 1.3 records, 1,026 TLS 1.2 records, and two client-hello-only rows without a negotiated version. Successful and failed handshakes, resumptions, and selective certificate visibility coexist. All 1,426 X.509 records across the three sensors link to a file record with the same SHA-1 fingerprint. Among chains with two entries, the leaf issuer name agrees with the following certificate subject. I found no SNI-to-leaf SAN mismatch in the visible certificate chains with an SNI.

In the 13:00:47 CONNECT example, the DMZ client-side HTTP request `CxUeXsA8wSkA9T3KLE7` is at 13:00:47.429 and the upstream flow `CNqv8GVdbFoGGnKA0` starts at 13:00:47.462. The proxy logs 343 request-control bytes and 208 response-control bytes, plus 4,794 and 42,417 tunnel bytes. The client-side TCP flow carries 5,137 and 42,625 bytes in those directions, exactly reconciling control plus tunnel. The outbound TLS connection carries 4,794 and 42,417 and records `drive.google.com` as SNI. For the 14:32:04 rejected CONNECT, the status and request fields agree across the proxy and Zeek logs while the byte scopes do not. In 1,447 uniquely matched proxy and DMZ HTTP rows using client, method, target, user agent and a 1.25-second window, just this one disagreed on the logged body length. The discrepancy is localized and could arise in a proxy export or normalization step.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `hard_contradiction` | Core Zeek SMTP, TCP, TLS | Seven completed cleartext deliveries and seven established STARTTLS sessions with zero reported gaps | Principal driver. Recorded packet counts cannot fit the required server turns under ordinary capture semantics. |
| `contract_gap` | DB and DMZ Zeek TCP/MySQL | 52 qualifying abnormal-close observations per sensor across one application path | Large effect. Transport state perfectly predicts reversal of a server-first application protocol. |
| `contract_gap` | Proxy access and DMZ Zeek HTTP/TCP | One uniquely matched HTTP 403 CONNECT | Small effect. One response contradicts its own wire/body accounting and the joined protocol log. |

## Realism Score by Category

- **Field format accuracy:** 8 — Protocol schemas and certificate fields are internally coherent overall, with application packet budgets that fail on a subset of SMTP flows.
- **Temporal patterns:** 8 — Traffic includes bursts, quiet periods, and plausible application triggers. The available window covers six hours.
- **Cross-source correlation:** 8 — Sensor, proxy and endpoint relationships mostly reconcile, with a concrete exception in the rejected CONNECT response.
- **Behavioral realism:** 6 — Repeated SMTP turn-count problems and termination-dependent MySQL greeting order stand out against otherwise plausible service behavior.
- **Environmental consistency:** 9 — Traffic paths and concentrations fit the observed proxy, directory, file, database, and public web roles.

## Recommendations

- If this were synthetic, derive SMTP connection packet counters from the actual command/reply sequence and TCP lifecycle. Check completed DATA and STARTTLS variants against minimum responder packet budgets, including sessions with pipelining.
- Preserve the MySQL server greeting order in the packet history independently of the termination state. Model deliberate client-first errors through distinct protocol evidence and verify the result on each sensor's view.
- Derive HTTP entity length, proxy wire bytes, and client-leg TCP payload from the same CONNECT rejection response. Validate positive body lengths against minimum complete HTTP message size and check Zeek response metadata on the client leg.
