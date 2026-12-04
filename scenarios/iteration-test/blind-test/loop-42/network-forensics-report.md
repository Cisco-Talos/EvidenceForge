# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 76  
**Synthetic-Confidence Score:** 66

## Executive Summary

The capture looks like a carefully modeled enterprise network, with credible proxy behavior, service placement, TCP byte accounting, and sensor-specific clock drift. The strongest signs of synthesis are a systematic omission of elapsed time on multi-packet, one-way UDP records and an unpaired, mid-window SMB mapping even though both endpoints observed that exact flow. SYN-only attempts are also unusually uniform outside the main scan, but policy and capture filtering could explain part of that pattern.

## Evidence For Synthetic

- [contract_gap] The Core and DMZ Zeek connection logs omit `duration` on all 273 one-way UDP rows, including 185 observations with multiple originating packets. For example, Core UID `CEiGmBch3DMUQCHc0UI` at 13:26:51.097617 records five datagrams to UDP/514 and 4,977 payload bytes, with zero responder packets and no duration. DMZ UID `Cc9V3lcsHx6KYQhFLv` at 13:05:20.885942 records three datagrams and 3,005 payload bytes with the same omission. The blanket omission tracks response state despite the recorded packet counts. A custom export could suppress these durations.
- [contract_gap] At 17:35:24.870808, `zeek-core/smb_mapping.json` line 125 records a successful-looking disk tree mapping, UID `CbzVU59iXyCLqX9sC1d`, from `10.10.1.22:59391` to `10.10.2.20:445`. No Zeek connection row has either that UID or that TCP tuple. The client and server eCAR logs both record the exact tuple in this window. This is a source-local orphan for an observed application exchange. Independent export loss could produce the same symptom.
- [distribution_texture] All 3,659 TCP `S0` sensor records consist of exactly one originating SYN, no response packets, and no duration. The main 14:40 scan explains much of the volume. The shape also holds for all 15 Core TCP/514 `S0` attempts, all five DB TCP/514 `S0` attempts, and smaller groups on administrative and external paths. This is a secondary signal. Single-probe tools and how sensors or exporters handle unanswered SYNs can produce this shape.

## Evidence For Real

- Zeek and proxy records at 13:00:12 reconcile through separate wire-byte scopes. The first CONNECT row in `PROXY-01.meridianhcs.local/proxy_access.log` carries 450/166 bytes of control traffic and 4,812/2,389 tunnel bytes, summing to 5,262/2,555 TCP payload bytes on Core UID `CIhkDUVILzgJMdFWLP`.
- The Core and DMZ sensor clocks are offset by roughly 114 ms on overlapping TCP/UDP tuples. The DB clock moves progressively later than the DMZ clock during the six-hour window. For 5,154 Core/DMZ matched tuples where both reported zero missed bytes, all six payload, packet, and IP-byte counters agree. Where counters differ, the Zeek gap flags can explain the difference. At 14:10:20, Core UID `Cge19dsdeeWBsVfiE` has 61 fewer origin bytes and 60 more responder bytes than DMZ UID `CGn4j1FYXi7KW84p0`. The two records report gaps of 61 and 60 bytes and carry opposite-direction gap flags.
- The protocol mix varies by observation point. Core sees frequent DNS, Kerberos, and LDAP, while 298 of the DB sensor's 475 flows are MySQL from the web host to the database. Core DHCP has eight stable MAC/address pairings and renewal intervals clustered near half the lease lifetime.
- At 14:31:47, Zeek observes a long TCP/22 session from `10.10.1.42:62864` to `10.10.3.10:22`. The receiving host identifies that source port in SSH connection, authentication, and session records. By comparison, the brief DB-to-mail TCP/3389 flow at 16:05:01 has only 194/61 payload bytes and the destination eCAR explicitly records a failed login. A clean TCP close and failed application authentication can coexist.

## Detailed Analysis

### Scope and methods

All times are UTC on November 2, 2026. I parsed 25,036 records from the three Zeek connection feeds, spanning approximately 13:00–19:00, and examined their companion protocol rows. I joined application rows to `conn.json` by UID within each sensor and compared endpoint fields, timestamps and payload bounds. I joined TCP and UDP observations between sensors using protocol, both addresses and ports, and a one-second start-time tolerance. I used ASA, proxy, Snort, and selected endpoint network and session records for independent checks. The six-hour capture supports within-window volume analysis. Overnight and multi-day behavior are outside that window.

### Connection state, traffic shape, and firewall

| Sensor | Connection rows | TCP SF | TCP S0 | TCP REJ | TCP RSTO/RSTR | UDP SF/S0 |
|---|---:|---:|---:|---:|---:|---:|
| Core | 12,933 | 5,770 | 1,424 | 28 | 182/89 | 4,692/226 |
| DMZ | 11,628 | 7,483 | 2,229 | 31 | 116/80 | 1,289/47 |
| DB | 475 | 311 | 6 | 0 | 37/31 | 49/0 |

The three feeds include retransmission, reset, rejection, partial and gap histories. At 14:40 UTC, 1,243 Core TCP `S0` observations cluster around an internal scan. Core hourly volume rises to 3,376 at 14:00 and drops to 1,643 in the following hour, with additional minute-scale bursts across the window. I treated the scan volume as an explanation of the burst. Its presence does not increase the authenticity score in either direction.

For the multi-datagram case at 13:05:20, the ASA prints connection `1681594` with the same tuple and 3,089 IP bytes. Its 120-second UDP teardown duration includes firewall state lifetime, so that value cannot substitute for Zeek's elapsed packet time. The two independent byte descriptions substantiate that this row represents several datagrams. Every one-way UDP row across the two observing Zeek feeds drops the duration field, including all 174 multi-packet cases in Core and 11 in DMZ. Rows visible at two sensors can represent the same traffic. The counts describe observations.

The ASA recorded 10,677 paired TCP/UDP builds and teardowns with on-record times. In those pairs the difference between printed wall-clock times and logged duration was always zero or one second. The remaining five builds had no teardown in the export. Two examples are UDP/53 connections opened near 18:59:20, consistent with expiration beyond the window. For matched Zeek and ASA TCP observations, the usual outcomes agree, including 7,171 DMZ `SF` rows paired with ASA `TCP FINs` and 1,943 `S0` rows paired with ASA `SYN Timeout`. ASA's reset-side labels and Zeek's originator/responder labels refer to different orientations.

### DNS, HTTP, TLS and certificates

Core DNS contains 2,462 A, 323 AAAA, 155 PTR, and 105 SRV queries alongside TXT, MX, NS and SOA. There are 206 NXDOMAINs, including `wpad`, `wpad.meridianhcs.local`, `isatap`, and retired-looking internal names. Of 323 AAAA queries, 212 return NOERROR without answers. Core median DNS RTT is 3.94 ms and the 90th percentile is 91.62 ms. Authoritative TTLs are stable for repeated identical answer sets per server. A recursive example also has plausible countdown and refresh behavior. The same server returns 8 seconds for one relay A record at 13:08:47.844805, then 119 seconds 8.888 seconds later.

At 13:03:44 on the DMZ sensor, a client GET for `www.wellbridge.app` reaches the proxy at .089390. The proxy initiates an A query at .093149, receives `13.107.220.136` after 30.336 ms, and opens the matching upstream TCP/80 flow at .144157. The upstream GET at .177281 returns a 301 with 354 body bytes, also recorded on the client-facing leg. This sequence distinguishes the client's HTTP request from the later proxy-initiated DNS and upstream transport. Cached lookups can precede the capture window or serve multiple flows.

Core has 2,990 CONNECT records among 3,190 HTTP observations, including 2,858 successful tunnels and distinct authentication, deny and upstream error statuses. DMZ coverage includes 2,616 established TLS 1.3 and 1,233 established TLS 1.2 rows, plus three failed negotiations. TLS 1.3 is dominated by AES-GCM with some ChaCha20-Poly1305; TLS 1.2 has GCM and CBC suites. In observed certificate chains the leaf public-key type agrees with the TLS 1.2 suites that specify RSA or ECDSA authentication. Every referenced TLS chain FUID had a corresponding files and X.509 record with a matching SHA-1 fingerprint and connection reference. The passive TLS 1.3 rows carry no certificate-chain FUIDs, which is plausible given encrypted certificate messages.

Across the three sensors all 4,582 DNS, 6,720 HTTP, and 4,300 TLS rows resolved to a same-sensor connection UID and agreed on the fields shared with that connection. I found no instances of an individual HTTP body exceeding its direction's TCP payload budget. These are integrity checks. The scoped SMB discrepancy is the exception relevant to the verdict.

### Internal services and endpoint corroboration

Port 445 includes ordinary SYSVOL, NETLOGON and file-share activity alongside the orphan. The 17:35 case is bounded by `WS-OHADDAD-01.meridianhcs.local/ecar.json` line 554, with source-side CONNECT at 17:35:24.369, and `FILE-SRV-01.meridianhcs.local/ecar.json` line 1176, with target-side CONNECT at 17:35:25.798. The other 177 Core SMB mappings join to a connection, and all 312 SMB file rows join. The orphan occurs well inside the capture window, so a boundary cannot explain the missing connection for this UID. Selective record loss or an inconsistency in the way sources were exported remain credible alternatives.

On the SSH example, Core UID `C1ELG5v08UFMVD7qI7Z` begins at 14:31:47.075613. `WEB-EXT-01.meridianhcs.local/syslog.log` lines 294–297 record connection, acceptance and session opening at 14:31:50.907432, 14:31:56.928078 and 14:31:57.606380. The transport interval ends near 15:00:46.52 and logind removes the session at 15:00:48.897828. That short cleanup delay is plausible. Source-side normalized eCAR provides endpoint corroboration. Zeek rows on these tuples are observations from network sensors.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on synthetic-confidence score |
|---|---|---|---|
| `contract_gap` | Zeek connection and ASA UDP records | 185 multi-packet one-way UDP observations across Core and DMZ | Largest contribution. Elapsed packet time is uniformly omitted despite multi-packet accounting in both feeds. |
| `contract_gap` | Zeek SMB and endpoint flow records | One Core tree mapping with two exact-tuple endpoint observations | Bounded contribution. Confirms a missing record link for a real-looking, mid-window exchange in the export. |
| `distribution_texture` | Zeek TCP records | 3,659 `S0` observations across three sensors, including non-scan service paths | Small contribution after accounting for the scan, collection policy and possible single-probe behavior. |

## Realism Score by Category

- **Field format accuracy:** 8/10 — Most protocol fields and byte budgets are coherent, with a repeated duration omission on multi-packet UDP.
- **Temporal patterns:** 8/10 — Bursts, DHCP renewal jitter, DNS timing and inter-sensor drift are plausible, while unanswered TCP attempts have a narrow shape.
- **Cross-source correlation:** 8/10 — Network and endpoint joins generally hold, with a definite source-local orphan on a corroborated SMB tuple.
- **Behavioral realism:** 8/10 — Proxy controls, DNS outcomes, service paths and transport versus authentication results are credible.
- **Environmental consistency:** 9/10 — Core, DMZ and DB show distinct, role-consistent traffic mixes and collection paths.

## Recommendations

- If this were synthetic, derive one-way UDP duration from first and last observed packets when multiple datagrams are counted. Preserve the firewall's separate state-expiration timing.
- If this were synthetic, apply the intended collection or export behavior consistently to SMB mapping and connection companions. In a design that models selective export loss, validate how analysts can tell it from a broken connection reference.
- If this were synthetic, validate the one-SYN distribution separately for scanners and ordinary service attempts. Generate retransmission evidence when the originating client actually retries and the sensor would observe those packets.
