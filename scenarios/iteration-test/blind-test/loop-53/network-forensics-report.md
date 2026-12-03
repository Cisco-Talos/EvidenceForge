# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 78  
**Synthetic-Confidence Score:** 69

## Executive Summary

The network records closely resemble production telemetry, including distinct proxy legs, sensor-specific packet loss, and consistent passive TLS certificate visibility. A repeated DNS wire-length discrepancy and an isolated mid-window SMB mapping without its same-sensor connection provide the strongest evidence for synthetic generation. The failure-traffic distribution adds weaker support.

## Evidence For Synthetic

- [contract_gap] In `zeek-core/dns.json`, 86 of 271 successful TXT transactions from `10.10.2.30` to the two internal resolvers have transport response byte counts too small for an ordinary DNS response containing the displayed question and answer. UID `CkoRbhL4EsEFPOAVR1v` at 17:45:06.586225 UTC (`dns.json:2343`, `conn.json:9917`) has a 63-byte ASCII question name, a 27-byte TXT value and one 114-byte UDP response payload. The minimum is 120 bytes even with an unrealistically short one-byte RR owner name. This suggests inconsistent wire accounting. A nonstandard responder that omits the question or an export that changes DNS values could also explain it.
- [contract_gap] `zeek-core/smb_mapping.json:95` records a disk-share mapping for `10.10.1.22:33957 → 10.10.2.20:445` under UID `CA85o9gpoNb3K428f8` at 17:35:24.870253 UTC. No same-sensor connection exists by UID or tuple. The file server independently records the inbound tuple at 17:35:25.477 (`FILE-SRV-01.meridianhcs.local/ecar.json:1056`). The core sensor records connections well before and after this event, and 139 other mapping rows have their connection companion. An isolated lost or filtered connection record remains a plausible collection explanation.
- [distribution_texture] All 3,850 TCP `S0` observations across three sensors have exactly one originator packet, zero responder packets, history `S`, and no duration. Many are single-probe scan observations, for which this shape is plausible. The exact same shape includes 11 distinct port 514 connections attributed to `rsyslogd` across two Linux senders, including `zeek-core/conn.json:338` at 13:12:32.851751 UTC and `zeek-core/conn.json:869` at 13:26:54.892864 UTC. Failed service connections with a single SYN are possible, while the absence of a small retransmission tail across different originators and behaviors suggests a shared template.

## Evidence For Real

- TCP states and connection durations vary with the visible service. The core sensor records 5,266 TCP `SF`, 1,387 `S0`, 144 `RSTO`, 93 `RSTR`, 43 `REJ`, and a tail of other states. Among core `SF` connections, TCP/8080 has a median duration near 1.85 seconds, TCP/445 near 3.8 seconds, TCP/3389 near 20 minutes, and TCP/22 near 32 minutes.
- Different observation layers preserve the same event while expressing different semantics. At 13:00:15.901491, `zeek-dmz/conn.json:1` saw a single 52-byte SYN on `45.33.26.161:45021 → 10.10.3.10:80`. The web host reported a local firewall block with the same tuple, TCP flags and 52-byte size. The ASA recorded a connection build and 30-second SYN timeout for the translated ingress (`fw-perimeter/cisco_asa.log:1–2`).
- DNS has distinct local and external populations, several valid query types, and a latency tail. The core `dns.json` contains 2,473 A, 299 AAAA, 293 TXT, 168 PTR, and 102 SRV rows, plus MX, NS, and SOA. It contains 226 NXDOMAINs including WPAD and suffix-search examples, alongside 17 SERVFAIL and three REFUSED rows. Median core RTT is 4.0 ms with a 95th percentile near 222 ms.
- TLS certificate visibility follows the handshake. None of the 2,457 TLS 1.3 records exposes certificate file IDs. Resumed TLS 1.2 rows also omit certificate chains, while visible full handshakes show appropriate RSA or ECDSA leaf keys, named issuers and valid observation times where certificate files are present.
- The DMZ and core sensors show genuine-looking differences in visibility for the same TCP flow. At 13:01:43, `zeek-core/conn.json:19` reports seven client packets and zero missed bytes on a proxy connection. `zeek-dmz/conn.json:6` reports six client packets and 46 missed bytes with a gap marker, while retaining the same tuple and TCP sequence-derived byte counts.

## Detailed Analysis

### Scope and method

I parsed all Zeek JSON records in core, DMZ, and DB directories, including 23,841 connection rows, 4,573 DNS rows, 5,880 HTTP rows, and 3,901 TLS rows. The visible connection starts on November 2, 2026 span roughly 13:00–19:00 UTC. Counts are observations per sensor. A flow at two sensors may have different UIDs. Within one sensor I joined by UID and checked tuple and time consistency. Across sensors and endpoint records I used the directional tuple and time proximity, with extra allowance for second-resolution ASA records. I checked the proxy, ASA, Snort, and normalized endpoint records for specific corroborating examples. I did not have packet data or collector configuration to verify how an export transformed fields or applied filters.

### Flow states, service roles, and timing

The core sensor shows DNS on port 53 (3,358 rows), Kerberos on 88 (1,986), LDAP on 389 (1,134), SMB on 445 (456 service-labelled rows), and a mix of TCP and UDP syslog, plus SSH and RDP. The reciprocal LDAP sessions between `10.10.2.10` and `10.10.2.11` support directory infrastructure roles. The DB sensor sees 298 MySQL connections from `10.10.3.10` to `10.10.4.10`, with 239 clean closes as well as resets, partial closes, and midstream observations. The matching DMZ and DB tuple observations have small sensor-relative differences in durations. Core records 16 established RDP sessions largely between internal machines, while the DMZ's 98 port 3389 observations are all `S0`. Those distinctions fit mixed operating systems and segmented access. The eCAR `FLOW` records provide normalized endpoint corroboration within their visible scope.

Five-minute flow counts range from 40 to 1,700 at core and 24 to 1,636 at DMZ. The 14:00 UTC hour is the largest at both sensors, with 3,170 and 2,813 observations respectively. Excluding TCP `S0` gives 1,908 and 1,386 observations in that hour, so the shared spike is largely failed attempts. Routine traffic remains variable. The six-hour sample can support conclusions about bursts and activity within the window. A full-day cycle is outside its scope.

Across the core, DMZ, and DB sensors, I found no overlapping TCP intervals for the same four-tuple within a sensor. Among records with complete packet and byte counters and no missed bytes, the IP-byte totals meet the minimum IPv4/TCP or IPv4/UDP overhead bounds. The `S0` texture is a narrower question about traffic diversity. Among 2,482 `S0` observations matched to named originating processes, 2,453 matches carry the same scanner binary and 29 carry other processes, including `rsyslogd` and Windows service images. Some events appear at multiple sensors. The service subset is the meaningful counterweight to the many ordinary single-SYN probes.

### DNS and packet accounting

Within each sensor, every DNS UID resolves to a connection with the same tuple, with the DNS timestamp inside the connection interval. DNS RTT never exceeds the matched duration beyond a 10-microsecond tolerance. Typical local DNS shows authoritative directory responses with stable TTLs, while external resolution through the internal DNS servers shows a wider TTL and latency spread. `zeek-core/dns.json:1` is an SRV lookup for the enterprise LDAP service with both named DCs, `AA=true`, two 300-second TTLs, and 1.32 ms RTT. Negative PTR lookups, short and suffix-qualified WPAD names, and IPv6 answers carried over observed IPv4 transport look reasonable.

For the discrepant TXT example, the query payload of 81 bytes exactly fits the displayed 63-byte name and the DNS header and question overhead. A response with the same question begins at that same 81-byte footprint. The TXT RR needs ten fixed bytes, at least one owner-name byte, one TXT length byte, and 27 value bytes, for a conservative total of 120. A same-name compressed owner pointer gives 121. The connection records only 114 bytes, and `resp_pkts=1` and `missed_bytes=0`. Across the cohort the discrepancy repeats by 5 or 6 bytes under the conservative bound. I checked the two resolvers and the shared suffix together, and did not count duplicate sensor observations. The arithmetic concerns encoding of the displayed values and survives uncertainty about whether the name resolves publicly. The supplied DNS log has no response question-count field, so omission of the echoed question or a transformation of the displayed values cannot be ruled out.

DHCP appears in the core view. Sixty REQUEST/ACK observations for eight clients join to UDP 68→67 flows, with stable lease assignments and realistic renewal cadence near half the recorded 3,600-, 7,200-, or 14,400-second lease durations. For example, `zeek-core/dhcp.json:1` identifies MAC-MROSS-01 as `10.10.1.41` and shows a 7,200-second lease. This identifies the platform by the visible record context and does not attribute Zeek rows to a native macOS collector.

### Proxy, HTTP, TLS, and IDS

The core's 2,591 HTTP CONNECT rows are all on port 8080, and 2,496 have status 200. The same family has 407, 403, 502, 503 and 504 failures. The DMZ network view contains 3,518 visible SSL observations on TCP/443, including the proxy's egress and public portal ingress. Higher apparent HTTP counts in the core are expected at the cleartext proxy leg and cannot be read as a plain-HTTP browsing ratio.

For example, `zeek-core/http.json:1` records a 200 CONNECT to `cache.fullstory.io:443`, with zero HTTP response-body bytes. The proxy export (`PROXY-01.meridianhcs.local/proxy_access.log:1`) separates 456/121 control bytes from 4,421/4,070 tunnel bytes. The core client leg contains 4,877/4,191 TCP payload bytes. The DMZ egress flow `10.10.3.20:46466 → 151.101.73.224:443` contains 4,421/4,070 TCP payload bytes and a TLSv13 handshake with the requested SNI (`zeek-dmz/conn.json:8`, `ssl.json:1`). The ASA identifies the separate NAT translation and connection. In a plain HTTP example, the matched APT proxy egress uses port 80, an APT HTTP user agent, and a 704-byte response body. The Snort alert on the egress tuple lands within its TCP flow (`zeek-dmz/http.json:3`, `conn.json:20`, `snort-perimeter/snort_alert.log:1`).

Across 1,560 X.509 rows the recorded fingerprint matches the corresponding file SHA-1. For observed two-certificate chains, the leaf issuer equals the intermediate subject, and the second certificate is marked as a CA. In the core example at 13:02:39.504949, SNI `LOG-MON-01.meridianhcs.local` maps to a TLS 1.2 RSA certificate with a matching SAN (`zeek-core/ssl.json:1`, `files.json:1`, `x509.json:1`). All 125 OCSP GET responses included in core and DMZ matched the issuer name hash, issuer key hash and serial encoded in the respective request URI. These relationships support protocol fidelity beyond the mere overlap of UIDs.

### SMB and observation limits

The core sensor sees client and server port 445 traffic, SMB mapping, and SMB file actions. The mid-window mapping in `zeek-core/smb_mapping.json:95` is the single unmatched mapping UID. All 245 core SMB file rows, and all DNS, HTTP, SSL and SMTP rows in these checks, have a same-sensor connection by UID and tuple within the observed interval. Because the endpoint also saw the relevant SMB transport, the finding concerns one missing record in the observed Zeek family, with no evidence that the application transaction itself was fabricated. A `conn` export omission is enough to produce this shape.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `contract_gap` | Core Zeek DNS and conn | 86 successful TXT transactions, one sender and two resolvers | Main reason for a synthetic verdict. The recorded UDP lengths repeatedly fail a conservative ordinary DNS encoding bound. |
| `contract_gap` | Core Zeek SMB mapping and conn, with endpoint corroboration | One of 140 mappings, 17:35:24.870253 UTC | Raises the score modestly. A normally expected in-window connection companion is absent and the tuple is visible at the endpoint. |
| `distribution_texture` | Zeek conn with endpoint process attribution | 3,850 TCP S0 observations, including 11 distinct syslog connections across two originating hosts | Slight increase. The service subset shows the same one-SYN-only shape as thousands of probe observations. Sampling and service timeout behavior are alternatives. |

## Realism Score by Category

- **Field format accuracy:** 9 — Zeek conn, DNS, HTTP, TLS, and certificate fields are generally internally coherent, with an exception in TXT wire-size accounting.
- **Temporal patterns:** 9 — Flow timing, sensor clock offsets, renewals, and service-specific duration ranges are plausible, with some uniformity among failed TCP attempts.
- **Cross-source correlation:** 8 — Proxy, Zeek, ASA, IDS, and endpoint examples agree in detail, with one missing SMB connection companion.
- **Behavioral realism:** 8 — The service and application populations fit the visible network, with unusually narrow failed-connect texture and a DNS response-size problem.
- **Environmental consistency:** 9 — Server placement, DC and DB behavior, proxy egress, and zone-specific service visibility are coherent within the six-hour window.

## Recommendations

- If this were synthetic, calculate TXT transaction wire lengths from the full DNS response, including the echoed question, RR encoding, and optional data, then derive UDP and IP counters from that response. If an export alters DNS values, retain enough metadata to distinguish original wire measurements from rewritten fields.
- If this were synthetic, apply export filtering consistently to related SMB observations or preserve an explicit record of the connection export gap for UID `CA85o9gpoNb3K428f8`.
- If this were synthetic, model failed service connections with sender- and policy-appropriate SYN retransmission and cancellation behavior. Keep single-SYN histories for probes and cases where the visible source or application behavior supports them.
