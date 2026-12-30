# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic\
**Verdict Confidence:** 96\
**Synthetic-Confidence Score:** 88

## Executive Summary

The network records reproduce plausible DNS, proxy, certificate and endpoint relationships across three observation points. Two specific problems favor synthetic data. Several established TLS 1.2 handshakes require more client transmissions than Zeek counted, and the first sender of MySQL data changes systematically with the eventual TCP close state.

## Evidence For Synthetic

- [hard_contradiction] Three full TLS 1.2 handshakes have only three originator packets including a SYN and a pure ACK, leaving one for two causally separate client transmissions. One example is UID `CSA0Nf3FUs3U8OzQff` at 16:47:01.891311 in `zeek-dmz/conn.json:8031` and `zeek-dmz/ssl.json:2545`. All three show zero missed bytes.
- [contract_gap] Another 127 full TLS 1.2 sessions have four client packets and history `ShADadfF`, including the client's FIN after the server FIN. This is a broader manifestation of the same packet accounting issue. For example, see `zeek-core/conn.json:801` and `zeek-core/ssl.json:32`.
- [distribution_texture] On one application-to-database path, all 221 normally closed MySQL sessions have server data first. All 51 reset or half-closed sessions with a visible opening handshake have client data first. Both `zeek-db/conn.json` and `zeek-dmz/conn.json` show this split, including 48 anomalous sessions with zero missed bytes on both sensors.

## Evidence For Real

- The client request, proxy DNS lookup, upstream TCP open and TLS negotiation for `public.tableau.com` occur in plausible order. The tunnel accounts for the bytes observed on both sides, down to the control message sizes in `PROXY-01.meridianhcs.local/proxy_access.log:3`.
- The core DNS sample includes 223 NXDOMAINs, seven SERVFAILs and six refusals among 3,323 transactions. `zeek-dmz/dns.json:4–6` shows a public A lookup, a failed search-suffix variant and a reverse lookup for the returned address.
- The network has distinct short infrastructure exchanges, multi-minute interactive sessions and a sharp burst of unanswered probes. At 13:50:00.147061, `zeek-core/conn.json:1485` records a 1,749.73-second RDP connection with about six times as much response as request data.
- Among 955 TLS sessions with an available first certificate reference, all 858 RSA-authenticated handshakes used RSA leaf keys and all 97 ECDSA-authenticated handshakes used ECDSA leaf keys. Repeated certificate fingerprints retained consistent certificate metadata.

## Detailed Analysis

### Scope and joins

I used the copied logs for 2 November 2026, approximately 13:00–19:00 UTC. Line numbers are one-based. The 24,654 connection observations comprise 12,735 core, 11,506 DMZ and 413 database records. A session can appear on more than one sensor. For protocol joins I used sensor and UID, checked both IPs and ports, and compared the protocol timestamp with the connection start and duration. All 4,624 DNS, 6,536 HTTP and 4,210 SSL observations passed these checks. File references were joined within sensor by FUID. I did not infer an ordering failure from missing initiators, possible cached DNS answers or the window boundaries.

### TCP packet counts and TLS handshake progress

In Zeek history, uppercase letters describe the originator. In `ShADdr`, the client sends a SYN (`S`), a pure ACK (`A`) and data (`D`). The history records the first data transmission in a direction, so the number of data letters alone cannot establish how many segments were sent. Here the decisive constraint is the separate field `orig_pkts=3`. After SYN and ACK, only one observed client packet remains.

| Sensor and connection line | SSL line | UTC start | UID | History |
|---|---:|---|---|---|
| zeek-dmz 5338 | 1576 | 15:21:53.696819 | `C5aaSfy2kI4T3iLAj` | `ShADadf` |
| zeek-dmz 8031 | 2545 | 16:47:01.891311 | `CSA0Nf3FUs3U8OzQff` | `ShADdr` |
| zeek-core 12169 | 406 | 18:39:13.852659 | `C8tAdB19O5qavLdjs8` | `ShADadf` |

Each SSL row says `version=TLSv12`, `resumed=false`, `established=true`, with ECDHE and a certificate chain. The client must send ClientHello, receive the server's handshake parameters and then send the client key exchange. Those client messages cannot be carried in a single packet. In the second example, the server certificate is independently recorded in `zeek-dmz/files.json:1436` at 16:47:02.011493 as `FgremugSGFPRA4kCb`. The observed SYN, counted packets and completed handshake all belong to the same UID.

In 127 additional records with zero missed bytes, four originator packets cover SYN, ACK, data and a client FIN following the server FIN. At 13:26:03.843814, UID `CAKNKSgzu0QRBov15` shows exactly those four packets and SSL history `CsxknGIi`. Piggybacking the client key exchange on that last FIN would place it after the server had already closed its sending direction, precluding the required server handshake completion. The 127 observations comprise 121 DMZ, four core and two database rows. I excluded client-first FIN cases from this count. A collector rewriting counters could create a similar discrepancy, so the records establish a consistency problem more directly than they establish provenance.

### MySQL first data direction

I matched 274 distinct TCP tuples from `10.10.3.10` to `10.10.4.10:3306` across the database and DMZ sensors. All matching starts differed by less than 188 ms. I counted each tuple once and excluded two `OTH` connections lacking a visible handshake.

| TCP state | Server data first | Client data first |
|---|---:|---:|
| SF | 221 | 0 |
| RSTO | 0 | 30 |
| RSTR | 0 | 16 |
| S2 or S3 | 0 | 5 |

At 13:03:59.162873, `zeek-db/conn.json:5` shows `ShAdDaFf`, consistent with the normal MySQL server greeting. At 13:09:10.129735, line 13 shows `ShADdR`, 2,246 client bytes and 4,034 response bytes. The DMZ sees the same source port 52409, byte counts and data order at line 113. Unsolicited traffic to a MySQL port or capture loss could explain individual cases. The separation by eventual close state across this one host pair, including the 48 cases with no reported gaps on either sensor, is difficult to explain that way. I treated this as a distribution clue rather than an impossible individual packet.

### DNS, web and TLS behavior

Core DNS includes 2,492 A, 320 AAAA, 171 PTR, 101 SRV and 221 TXT queries. Median RTT was 3.99 ms and the 90th percentile was 100.58 ms. Common TTLs included 30, 300 and 1,800 seconds. In the DMZ, the client CONNECT in `http.json:5` at 13:03:29.236553 precedes the proxy's A query at .240714 in `dns.json:2`. The 60.549 ms RTT places the response at .301263. The proxy opens TCP to returned address `44.238.150.91` at .315808 in `conn.json:16`, then identifies the same SNI at .379021 in `ssl.json:3`. The client-side 5,353 and 13,501 bytes in `conn.json:14` equal the upstream 4,843 and 13,266 plus 510 and 235 control bytes respectively.

Of 3,418 DMZ HTTP rows, 2,947 are CONNECT requests. Counting these as ordinary cleartext web activity would overstate HTTP use. The DMZ SSL sample includes 2,406 established TLS 1.3 and 1,363 established TLS 1.2 sessions. The proxy logs distinguish tunnel setup from inspected requests, for example the shared tunnel ID on lines 31–32. Snort's APT alert at 15:05:21.178808 in `snort-perimeter/snort_alert.log:32` agrees with `zeek-dmz/http.json:951` on the tuple and Debian APT user agent.

### Timing, infrastructure and remote access

The core sees 1,944 port 88 connections, 1,125 on 389 and 60 DHCP records. Among completed, identified services, median durations were about 20 ms for Kerberos, 3.86 seconds for SMB, 1,702 seconds for RDP and 2,333 seconds for SSH. Several patterns coexist. A large transfer to `10.10.2.20:445` at 13:00:05.357129 in `zeek-core/conn.json:3` carries 119,613,292 client bytes. At 14:40 UTC, `10.10.3.10` alone accounts for 1,235 core TCP S0 observations across 252 destinations. That burst explains much of the core's 1,630 S0 records. I did not infer a daily cycle or lack of overnight traffic from this six-hour slice.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| hard_contradiction | Zeek conn and SSL | Three established, full TLS 1.2 handshakes | Strongest evidence. Recorded client packets cannot accommodate the observed handshake. |
| contract_gap | Zeek conn and SSL | 127 further server-first FIN observations across three sensors | Shows the packet issue recurs. Counted as supporting evidence for the same defect. |
| distribution_texture | Zeek MySQL connections | 272 paired sessions with visible handshakes | First payload direction separates exactly by closing state on one path. Independent support for the verdict. |

## Realism Score by Category

- **Field format accuracy:** 9 — The JSON fields, identifier relationships and certificate metadata are consistently usable.
- **Temporal patterns:** 8 — Bursts, varied RTTs and proxy setup delays fit the observed traffic.
- **Cross-source correlation:** 6 — Strong tuple and file linkage exposes a repeated conflict between TLS progress and TCP packet counts.
- **Behavioral realism:** 6 — Service-specific durations are plausible, but the MySQL direction split is conspicuous.
- **Environmental consistency:** 9 — Directory, proxy, public web, mail and database paths fit their apparent roles.

## Recommendations

If this were synthetic, I would make two changes.

- Derive packet counts from the observed handshake and application exchanges before applying capture loss or close behavior. Check that a full TLS 1.2 exchange with a visible SYN and pure ACK retains distinct client transmissions before and after the server handshake. Test both FIN directions and resets.
- Determine MySQL greeting order from the protocol exchange before selecting a close state. Allow a normal server greeting followed by a later reset. Model genuinely client-first probes and missing greeting packets separately, then compare the resulting histories on both sensors.
