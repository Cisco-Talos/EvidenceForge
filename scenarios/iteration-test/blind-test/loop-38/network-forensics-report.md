# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 98  
**Synthetic-Confidence Score:** 88

## Executive Summary

The capture has plausible network segmentation, protocol mixes, DNS cache behavior, and variation between sensors. Three independent tests favored a synthetic origin: repeated downstream byte surpluses in opaque CONNECT tunnels, microsecond-identical close times on separate plain HTTP proxy legs, and remote authentication records that disagree with their underlying transports.

## Evidence For Synthetic

- [contract_gap] Nine conservatively joined opaque CONNECT tunnels have more server-to-client tunnel payload than the entire corresponding upstream TCP leg. For the `calendar.google.com` tunnel in `PROXY-01.meridianhcs.local/proxy_access.log` line 1087, the proxy reports 4,438 tunneled bytes to the client. The matching DMZ upstream flow `C5FN5ADISgsRJmX8zr` contains 3,129 server payload bytes. Both DMZ legs closed with `SF` and zero `missed_bytes`, and their client-to-origin tunnel payload agrees at 4,002 bytes.
- [distribution_texture] In `zeek-dmz/conn.json`, 55 of 58 independently matched plain HTTP proxy transactions have exactly equal client-leg and upstream-leg close times at microsecond resolution. The TCP opens are separated by 52–247 ms. The same pattern spans several different origin systems and both small responses and a 101,697,299-byte download. This finding concerns the precision of distinct TCP packet timelines.
- [contract_gap] Five matched Linux SSH failed-password events occur 0.759–2.791 s after the end of their observed TCP exchange. Four of those exchanges ended with `SF`, one with `RSTR`. On `PROXY-01`, `zeek-core/conn.json` UID `CYt7nPkRxn5oNDLczy` ends at 16:38:33.071240 UTC, while the exact same source port is logged by `sshd` as a new connection at 16:38:34.744035 and as a failed password at 16:38:35.471035.
- [contract_gap] Both core and database sensors show a complete TCP/3389 flow from `10.10.4.10:55969` to `10.10.2.27:3389` with just 61 bytes of server TCP payload and zero missed bytes. The target's Security event 4625 record 1448390 identifies an account-disabled NTLMv2 network logon on that exact tuple. The recorded server payload has insufficient room for a conventional RDP negotiation plus TLS and NTLMv2 challenge exchange.

## Evidence For Real

- The three sensor roles have measurably different traffic. `zeek-db` sees 298 TCP/3306 flows, all destined for `10.10.4.10`, out of 475 flows. `zeek-core` sees 2,019 TCP and UDP Kerberos flows and 1,179 TCP/389 flows concentrated on `10.10.2.10` and `10.10.2.11`. The DMZ sees most external TLS and inbound probes.
- Transport state varies with the application and path. The DB sensor sees 237 normal closes, 27 originator resets and 25 responder resets on TCP/3306, plus half-closed and midstream records. The core sees both short TCP/22 attempts and sessions lasting tens of minutes to hours. An `SF` transport can support an unsuccessful application-level login.
- Core DNS has varied RCODEs and types, including A, AAAA, TXT, PTR and SRV, with examples of suffix-related `wpad` and `isatap` failures. DHCP exchanges show lease renewal near half the advertised lease with per-client variation. For instance, `MAC-MROSS-01` renews a 7,200 s lease at intervals of 3,537–3,759 s.
- Joins generally respect individual sensor and protocol semantics. DNS, HTTP, and TLS records retain tuples and fall inside their same-sensor connections. Certificate FUIDs link to file records and the linked SHA-1 matches the X.509 fingerprint. Core and database taps sometimes differ by one observed packet with corresponding gap indicators. These are credible observation differences.
- The proxy distinguishes access decisions, CONNECT control messages, and inspected HTTP requests. Example ASA connection IDs 1683722 and 1683723 corroborate the separate client and NAT-translated upstream flows for the calendar tunnel. The same proxy architecture can explain why a sensor sees large numbers of HTTP CONNECT records while the external leg is predominantly TLS.

## Detailed Analysis

### Scope and transport distributions

I parsed 25,036 Zeek connection records, 4,582 DNS records, 6,720 HTTP records and 4,300 SSL records across `zeek-core`, `zeek-dmz` and `zeek-db`. I checked companion files and used the proxy log, ASA, Snort, Linux syslog, normalized eCAR and Windows Security records for selected joins. Counts are sensor observations. All times below are UTC on 2026-11-02. The capture covers roughly 13:00–19:00, allowing a comparison of activity within the window.

| Sensor | All flows | TCP SF | TCP S0 | TCP REJ | TCP RSTO / RSTR | TCP S1–S3 / OTH |
|---|---:|---:|---:|---:|---:|---:|
| Core | 12,933 | 5,770 | 1,424 | 28 | 182 / 89 | 44 / 31 |
| DMZ | 11,628 | 7,483 | 2,229 | 31 | 116 / 80 | 19 / 7 |
| DB | 475 | 311 | 6 | 0 | 37 / 31 | 9 / 3 |

The table's flow totals include UDP and ICMP. Core hourly volumes from 13:00 onward were 1,919, 3,376, 1,643, 1,894, 2,112 and 1,989. The 14:00 increase coincides with a substantial scan component. `10.10.3.10` alone originates 1,241 of the 1,424 core TCP `S0` observations. That concentration gives context to the high `S0` fraction. Within each sensor I found no overlapping measured TCP lifetimes for an identical directional five-tuple. I found both source-native packet accounting and plausible workload shapes in the broad transport sweep.

### DNS, TLS, and observed network paths

Core DNS logged 2,462 A, 323 AAAA, 202 TXT, 155 PTR and 105 SRV questions, with 206 NXDOMAIN, 14 SERVFAIL and three REFUSED responses. Core median DNS RTT was about 3.94 ms, versus 25.59 ms in the DMZ. On a bounded correlation of DMZ TLS SNI to the nearest same-client A record within ten seconds, 1,111 of 1,302 pairs had the DNS query first, with the TLS destination in every corresponding answer. The remaining 191 pairs leave room for an earlier cached answer or an independent later lookup. Domains may have been sanitized.

The core's `http.json` contains 2,990 CONNECTs of 3,190 messages. The DMZ logs 2,616 TLS 1.3 and 1,234 TLS 1.2 negotiations, including one unestablished TLS 1.2 observation, plus two without a negotiated version. AES-GCM dominates with 275 TLS 1.3 ChaCha20-Poly1305 observations. Certificate joins showed internally consistent fingerprints, validity windows, and issuer-to-subject linkage when both certificates were present. TLS 1.3 certificate coverage is consistent with the encryption of the certificate handshake. HTTP/HTTPS proportions depend on the observed leg. The six-hour dataset supports no inference about overnight operations.

### Independent proxy leg timing and byte budgets

For plain HTTP, I uniquely matched DMZ client→`10.10.3.20:8080` requests to subsequent `10.10.3.20`→origin TCP/80 requests within 0.9 s by method, host, path after stripping the scheme and authority, response status, and response body length. I then added `ts + duration` independently in `zeek-dmz/conn.json`. The first example, `CLi4q20wbUEDnQX18Q` and `CtL1GD71aUO83NSeJn`, ends on both legs at 13:03:48.865905. The Citrix download pairs `CAUOKsX3hOwYBwFpeX` and `ChJzCCxhVAZvoGidDd`, with both close times equal to 16:47:50.109767. For the latter, matching `files.json` SHA-1 and body sizes also substantiate the join. The upstream file completed at 16:47:47.521013, and the downstream file at 16:47:50.109764. Shared application shutdown can couple the legs, but packet-level closure at exactly the same microsecond in 55 of 58 independently identified transactions is unlikely. A within-dataset comparison of 2,193 uniquely matched CONNECT/TLS candidates yields a broad close-time distribution with a median offset of approximately 259 ms.

For opaque CONNECT, I restricted the proxy rows to `proxy_action=tunnel` and successful CONNECT, tied the proxy counters to client-leg Zeek payload including control bytes, and paired uniquely by the corresponding upstream SNI and timing. Among 941 candidates, 746 had `SF` and no reported missing bytes on either leg. Thirteen of those 746 had a downstream server-byte surplus. Nine remained after also requiring exact outbound tunnel-byte equality and only one same-SNI upstream flow within ±10 seconds. The `calendar.google.com` example was independently supported by the ASA session and NAT records. Downstream TCP payload is 4,652 bytes, of which 214 are CONNECT control and 4,438 are tunneled data. The entire matched origin response is 3,129 bytes. TCP buffering and retransmission can change timing and packet counts, but a byte relay cannot manufacture 1,309 extra unique received bytes. A collection or transaction-association defect could explain isolated mismatches. Its recurrence across multiple domains and clean flows supports the finding.

### Remote authentication and endpoint context

An SSH search by originating IP and exact source port yielded 57 `sshd` connection opens, 45 accepted authentications and six failed-password events with temporally corresponding observed transport. Accepted authentications fell within their matching transports. For five failures the endpoint first logged accepting the TCP connection after the observed flow had closed or reset, then logged receipt of the attempted password. A second example beyond the proxy is `DB-PROD-01.meridianhcs.local/syslog.log` lines 125–126. Core UID `CD8bpWdAUdflsIDid6R` ends at 16:05:03.863043, then `sshd` logs the connection at 16:05:05.335918 and the password failure at 16:05:05.944918. Logging delay or clock skew can affect an individual correlation. Here the effect repeats across four independently logged receivers and falls selectively on the short failed transports.

For the Mail Finance RDP attempt, the same tuple is recorded by `zeek-core/conn.json` UID `Cd5Vj4A29YkJbFCTj5` and `zeek-db/conn.json` UID `CiQzEfqU1GB6GsbDdQ`. Both show 194 originator bytes, 61 responder bytes, a 221 ms transport, and `ShADadFf` with four packets in each direction. `MAIL-FIN-01.meridianhcs.local/windows_event_security.xml` records inbound TCP/3389 in 5156 record 1448389 and records `NtLmSsp`, `NTLM V2`, and substatus `0xc0000072` in 4625 record 1448390. The small payload is credible for a negotiation probe. An NTLMv2 credential exchange over the recorded RDP path requires the server to send an RDP negotiation and framed authentication challenge, with TLS framing and handshake traffic for NLA. Zeek states alone cannot diagnose failure, but the byte budget does not support the claimed endpoint event on this tuple.

Positive controls included the long SSH flow `C5EHuKREx8iv33pEbH` from `10.10.3.10:55159` to `10.10.2.30:22`. The core starts it at 15:14:58.399875, the Snort alert appears at 15:14:58.654198 on the same tuple, and the destination records SSH acceptance at 15:15:07.786827. The flow ends at 18:56:59.081027 and the destination records an eCAR logout at 18:57:02.467. The IDS label alone does not establish a scan. DHCP maps `10.10.1.41` and `10.10.1.42` to the Mac workstations, and the core sees one completed SSH transport between them, `C7Ymi5A20VZeWAGaX`. Its Zeek flow characterizes network observation. I also found one core SMB tree mapping, `CbzVU59iXyCLqX9sC1d`, with no same-UID `conn.json` row. Endpoint FLOW records corroborate its tuple, and this isolated observation difference carries little authenticity weight.

## Synthetic Indicator Summary

| Category | Affected sources | Scope | Effect on score |
|---|---|---|---|
| `contract_gap` | Proxy access and DMZ Zeek HTTP, TLS and TCP | Nine conservatively isolated opaque CONNECT joins | High. Downstream tunnel payload exceeds traffic carried by the paired upstream responses. |
| `distribution_texture` | DMZ Zeek HTTP and TCP | 55 of 58 independently matched forwarded HTTP pairs | High. Separate TCP lifecycles terminate at the exact same displayed microsecond repeatedly despite variable starts, payloads, and delivery times. |
| `contract_gap` | Zeek TCP and Linux sshd | Five password failures across four receivers | Moderate to high. Both connection-open and password events trail visible TCP teardown or reset. |
| `contract_gap` | Core and DB Zeek, Windows Security and eCAR | One specific RDP tuple observed by two taps | Moderate. The available responder payload is inconsistent with the logged NTLMv2 attempt over the recorded path. |

## Realism Score by Category

- **Field format accuracy:** 9 — Zeek tuples, packet accounting, HTTP statuses, DNS replies, and certificate fields generally support native-style joins.
- **Temporal patterns:** 6 — Per-role TCP duration has meaningful variance, while forwarded HTTP close times and short SSH sequences show clear timing artifacts.
- **Cross-source correlation:** 6 — Most joins are coherent, with repeated proxy relay deficits and unsupported endpoint authentication evidence on specific transports.
- **Behavioral realism:** 7 — Protocol and destination choices are plausible, with some relay and authentication behaviors inconsistent with the packets represented in the logs.
- **Environmental consistency:** 9 — Site segmentation, resolver placement, DHCP behavior, and database concentration fit the observed hosts and sensor paths.

## Recommendations

- If this were synthetic, derive opaque CONNECT traffic on both legs from the same byte stream. Account explicitly for buffering, interrupted delivery, control messages, and separately terminated TLS when inspection occurs.
- If this were synthetic, give each forwarded HTTP leg its own TCP close sequence and last-packet timing. Model independent FIN and ACK propagation even when the application links the transaction lifetimes.
- If this were synthetic, derive failed-password and disabled-account records from actual modeled exchange phases. Budget transport bytes for negotiation and credential exchange, and allow daemon messages to reflect when those phases occur on the connection.
