# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 68  
**Synthetic-Confidence Score:** 57

## Executive Summary

The network records behave like a segmented enterprise capture with a forward proxy, domain services, and separate database monitoring. An orphaned SMB tree mapping for a short-lived client and unusually tight timing in two remote-access families make synthetic data more likely, though the protocol joins, traffic mix, and collection boundaries leave a plausible production explanation.

## Evidence For Synthetic

- [contract_gap] In `zeek-core/smb_mapping.json:112`, UID `CIqj0rYutwWy4bwwBEt` records a disk share mapping at 17:35:24.870695 UTC for `10.10.1.22:54232 → 10.10.2.20:445`. Neither the UID nor that TCP tuple has a companion row in the three Zeek connection streams. The same tuple appears in both endpoint eCAR streams. The source eCAR also ties the flow to `/usr/bin/smbclient` PID 114134, which terminates at 17:35:29.920 UTC. The mapping was observed by the core sensor and the client exited roughly 84 minutes before the visible core window ended. Selective export or loss of a connection record remains possible.
- [distribution_texture] Two established RDP connections on the same host pair have nearly identical lifetimes despite different source ports, starts, and byte counts. The core rows `CXBVrSvnKDbHn0cFUe` and `CHop5N68G4BRSfydth` open at 16:01:16.601712 and 16:44:58.759096 UTC and last 1,644.955557 and 1,644.955296 seconds, a difference of 261 µs. They use source ports 39728 and 40492. Target eCAR independently records both inbound tuples. A shared connection timer could produce closely matched lifetimes. The non-round duration and sub-millisecond match on two distinct flows make this a limited but concrete signal.
- [distribution_texture] All 14 matched Windows Security 4624 Type 10 logons occur 6.82–10.20 seconds after the Zeek TCP open, spanning five destination hosts. Among 40 matched SSH accept events across several Linux hosts, the 29 public-key events occur 6.08–12.93 seconds after the open, with 25 rounding to 9–11 seconds. The 11 password events occupy a separate, still narrow 10.19–15.88-second band. Human interaction and shared client defaults can shape these distributions, so I gave the clustering less weight than the missing same-sensor SMB record.

## Evidence For Real

- The connection mix changes with sensor placement and service. At the core, TCP resets and partial connections coexist with 5,118 TCP `SF` observations. At the database sensor, 262 of 438 connection rows belong to one application-to-database TCP/3306 path. That path includes successful flows, originator and responder resets, and partial connections. The service-specific lifetimes range from subsecond RDP and SSH probes to interactive sessions lasting tens of minutes or more.
- The traces distinguish the two legs of the forward proxy. For the 13:00:08 UTC `api.snapcraft.io` tunnel, the client-to-proxy Zeek flow has 3,403 originator bytes and 29,380 responder bytes. Those values equal the sums of the proxy's CONNECT control and tunnel counters. The separate upstream flow carries 2,872 and 29,234 bytes, which are the tunnel counters alone. ASA logs separate connection IDs and a source translation for the upstream leg.
- Paired core and DMZ sensors report consistent DNS transaction fields, HTTP status and method, and TLS negotiation details after allowing for sensor-local IDs and an approximately 114 ms clock offset. The connection rows show observer-specific differences in packet counts, gaps and history. Those differences are credible given distinct capture paths.
- The DNS mix includes authoritative internal answers, recursive public answers, Windows-style names such as `wpad` and `isatap.meridianhcs.local`, plus empty `NOERROR` AAAA responses. The DMZ has a mix of TLS 1.2 and 1.3, RSA and ECDSA TLS 1.2 exchanges, resumed sessions, and a small number of failed handshakes. Observed certificate visibility behaves as expected for passive TLS.

## Detailed Analysis

### Scope, topology, and time

I read the three Zeek JSON sensor exports and used ASA, Snort, proxy, selected syslog and endpoint records for independent checks. The core connection window runs from 2026-11-02 13:00:03.987111 through 18:59:56.069257 UTC. Connection counts are 12,099 core, 10,418 DMZ and 438 database, totaling 22,955 observations before cross-sensor deduplication. All example times below use UTC. The six-hour window supports within-window comparisons. Day-to-day cadence and overnight maintenance remain unobserved.

The A records and observed service patterns identify `10.10.2.10` and `10.10.2.11` as internal DNS/domain controllers, `10.10.3.20` as the explicit proxy, and `10.10.4.10` as the database-segment server. The DMZ and DB sensors both see `10.10.3.10 → 10.10.4.10:3306`. Core DHCP and matching endpoint flow evidence associate `10.10.1.41` and `10.10.1.42` with the two named Macs. The client OS mix and monitored traffic paths explain why Windows domain infrastructure dominates the core while web traffic dominates the DMZ.

### Transport, state, and volume

Among core TCP rows I counted 5,118 `SF`, 1,387 `S0`, 160 `RSTO`, 81 `RSTR`, 41 `REJ`, and 75 across `OTH`, `S1`, `S2`, and `S3` combined. The DMZ had 6,110 TCP `SF` and 2,460 TCP `S0`. Typical successful core durations differ by service. Median durations are about 3.45 seconds for SMB, 1.92 seconds for proxy TCP/8080, 1,358 seconds for RDP and 2,674 seconds for SSH. Individual ranges include subsecond RDP observations and multi-hour SSH transport. In a within-sensor comparison of established TCP rows, I found zero same-tuple interval overlaps greater than 20 ms. Simple IPv4/TCP byte-budget shortfalls were confined to rows reporting stream gaps or missing bytes. TCP sequence-space payload and captured IP-byte counters can diverge in those rows, so the shortfalls carry no weight in my score.

The busiest ten-minute bucket was 14:40–14:49 UTC, with 1,885 core and 1,858 DMZ observations. In the first half of that bucket, the core shows 1,240 one-way attempts from `10.10.3.10` to 253 distinct destination addresses, concentrated on a five-port set. A concentrated scan explains much of the TCP `S0` volume and makes interpreting it as general network failure misleading. Across the six individual hours the core counts are 1,778, 3,055, 1,709, 1,627, 2,031 and 1,899. The shorter activity bursts provide more useful evidence than daily seasonality in this slice.

### DNS, DHCP, and infrastructure

Core DNS has 2,223 successful A, 258 successful AAAA, 138 successful PTR, 102 successful SRV and 233 aggregate NXDOMAIN records. There are also successful TXT, MX, NS and SOA replies and a small number of REFUSED and SERVFAIL responses. The median core DNS RTT is 3.79 ms, versus 21.67 ms at the DMZ. DNS UDP payloads were large enough to accommodate the questions and the minimum response payload tested for direct A and AAAA answers. Across all three captures, answer and TTL list lengths matched. Core DHCP shows 60 REQUEST/ACK observations spanning eight clients. For example, `MAC-MROSS-01` holds a 7,200-second lease and renews at about 59–63-minute intervals. TGT and service-ticket traffic is consistent with the core's 2,006 Kerberos-tagged TCP/UDP observations on port 88 and 1,137 TCP/389 observations. I made no inference from the absence of NTP on these monitored paths.

One direct DNS-to-TLS example appears in the DMZ. Resolver transaction `CvKltNWT0sdkfQuXJZ` for `pypi.org` opens at 13:23:48.661377 and yields A answers `151.101.0.223` and `151.101.64.223` after 51.375 ms. TCP connection `C6QIu6eOdLm47hFuvf` opens approximately 12 ms after that answer, to an IP in the returned set, and its TLS record carries the same server name. Other connections can reuse cached results. Proxy CONNECT itself may precede the proxy's resolver query because it expresses the client's request to the proxy.

### HTTP, TLS, and perimeter correlation

Every one of 4,398 DNS, 5,447 HTTP and 3,589 TLS rows across the three sensors joins to a same-sensor `conn.json` UID and matches the four endpoint fields. None of those application timestamps leads the connection open or exceeds the recorded duration by over a millisecond where a duration exists. The subset with response bodies stayed within the direction's TCP byte budget per visible HTTP record. Port 443 and HTTP CONNECT dominate the outbound web profile. For example, the DMZ observes 2,502 TLS-classified outbound TCP/443 connections from `10.10.3.20` toward internet addresses versus 199 identified HTTP TCP/80 connections. Core HTTP has 2,242 successful CONNECTs plus 403, 407, 502, 503 and 504 results. HTTP transaction depth varies on reused connections.

The first snapcraft example joins `zeek-core/http.json` and `conn.json` (`CALkZV35eHeSmoo8fJ`), the first access-log row in `PROXY-01.meridianhcs.local/proxy_access.log`, `zeek-dmz/ssl.json` and `conn.json` (`C33fS9njSsSrgJ5EOt`), and ASA connection IDs 1681558 and 1681559. The source-side proxy port `50990` maps to `203.14.220.1:2825`. Across 2,408 unambiguous matches between proxy CONNECT records and DMZ HTTP rows by source, target, status, timestamp and source port when available, neither directional sum of tunnel and control bytes exceeded the same connection's TCP payload. On the ASA source I counted 9,530 paired connection builds and teardowns and two builds without teardown, both late-session SSH. I also counted 2,783 paired dynamic translations.

The DMZ TLS version and cipher pairs are coherent. Of 3,167 TLS rows, 1,984 use TLS 1.3, including two unestablished attempts. None of the TLS 1.3 rows advertises a captured certificate chain. The TLS 1.2 leaf key types agree with the visible suites and all explicit SNI-to-leaf SAN comparisons matched. All 1,607 X.509 rows have a same-sensor file record whose SHA-1 matches the displayed fingerprint. Example `F3InmRYYnguvqIyrH` identifies the `LOG-MON-01.meridianhcs.local` leaf in the core and accompanies TLS connection `CAjyBTxF2frbzu2K1h`. Snort adds protocol-specific detail. In the DMZ export, the 13:00:36.969053 APT user-agent alert on `10.10.3.20:60224 → 104.18.57.68:80` matches an HTTP request on that tuple with an APT user-agent. Across the two Snort sensors, all 76 DNS suffix alerts that I joined by tuple within five seconds match the Zeek query suffix.

### Remote access and SMB

For SSH, 40 distinct `Accepted` rows have a matching source address and port on a destination TCP/22 flow in at least one sensor. Those acceptance timestamps lie inside the completed transports. For example, database syslog line 82 at 14:12:57.669508 matches `10.10.1.35:65320 → 10.10.4.10:22` (core UID `CNAiaioUZAKeXYOMv4`, DB UID `C1NuZUh8Imykrkkt2A`). Six accepted logons with no corresponding Zeek connection start after 18:03 UTC. Two have late ASA connection builds without teardown, consistent with the connection export window and visible longer SSH lifetimes. For RDP, I normalized IPv4-mapped IPv6 addresses in Windows Security. All 14 Type 10 logons match a core destination TCP/3389 flow in `SF`, with logon occurring inside the transport interval. For example, FILE-SRV-01 Security reports `10.10.1.35:53474` at 13:33:29.6837496 and core UID `C9knXrH9zRxMntZHdfy` opened at 13:33:21.655642. These successful remote-access paths have credible event order despite the timing clusters described above.

The core logs 155 SMB mapping and 271 SMB file records. Exactly one mapping lacks a connection join. In addition to the same-sensor mapping evidence, `WS-OHADDAD-01.meridianhcs.local/ecar.json:536` reports the outbound tuple at 17:35:24.398 and `FILE-SRV-01.meridianhcs.local/ecar.json:1016` reports it inbound at 17:35:25.263. The process termination is in the source eCAR at line 537. Since application analysis and both endpoints observed the connection well inside the window, the gap warrants more weight than the unmatched SSH records near the boundary. The other 154 mappings and all SMB file rows join to core connections.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `contract_gap` | Zeek SMB and conn, corroborated by endpoint eCAR | 1 of 155 SMB mappings | Strongest indicator. An observed in-window mapping and identified client process have no core conn companion. Selective export is possible. |
| `distribution_texture` | Zeek RDP conn and endpoint FLOW | Two distinct TCP connections | Small sample with unusually precise repetition of a non-round lifetime. |
| `distribution_texture` | Zeek conn, Windows Security and SSH syslog | 14 matched RDP logons and 40 matched SSH accepts | Repeated narrow timing bands across destination hosts support a synthetic interpretation. Shared client and operator behavior remain plausible. |

## Realism Score by Category

- **Field format accuracy:** 9 — Transport state, DNS fields, TLS cipher/certificate relationships and proxy accounting are credible across the tested rows.
- **Temporal patterns:** 7 — Traffic bursts and service-specific lifetimes are plausible. Remote-access authentication delays and one repeated RDP duration show more regularity.
- **Cross-source correlation:** 8 — Proxy, ASA and sensor joins support independent reconstruction. One confirmed in-window SMB mapping lacks its connection record.
- **Behavioral realism:** 8 — Traffic varies by service, internal role and collection point. The remote-access delay distributions have limited spread.
- **Environmental consistency:** 9 — Proxy, directory, database, and mixed-client activity agree with the inferred segmentation.

## Recommendations

- If this were synthetic, retain the core conn record whenever an observed SMB mapping belongs to a connection that finishes inside the export window. If the connection stream is sampled independently, document that sampling so analysts can interpret unmatched SMB UIDs.
- If this were synthetic, vary remote authentication timing with observed drivers such as client setup, route latency, authentication mode and user input. Investigate why the two distinct RDP transports on `10.10.1.99 → 10.10.1.35` have the same non-round lifetime to within a fraction of a millisecond.
