# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 97  
**Synthetic-Confidence Score:** 84

## Executive Summary

Two successful opaque CONNECT tunnels have too few recorded client-facing bytes to carry the certificates observed in their established upstream TLS 1.2 handshakes. IDS timestamps tend to follow the start of a flow by about a quarter of a second even when the named trigger requires later application data, while failed TCP attempts and authoritative empty DNS answers have unusually uniform properties. Most connection, protocol, NAT, and endpoint records are coherent, including many tunnels whose byte counts reconcile in both directions.

## Evidence For Synthetic

- [hard_contradiction] Two successful opaque proxy tunnels cannot account for the bytes needed to complete their reported TLS handshakes. The `graph.microsoft.com` CONNECT at 14:23:39 UTC in `PROXY-01.meridianhcs.local/proxy_access.log` line 1136 reports 2,692 tunneled server-to-client bytes. The matching upstream TLS 1.2 connection `Cv31g5H8S3sW7eyilUA` records 2,961 bytes of complete responder certificates alone. At 16:58:28, the `smtp.office365.com` CONNECT on line 3356 reports 2,353 tunneled bytes against 3,080 bytes of responder certificates on `C72mUIG1JxqTX4aykB`. Both upstream handshakes are established and non-resumed, and Zeek reports zero missed bytes and an `SF` state on all four TCP legs.
- [contract_gap] In `snort-perimeter/snort_alert.log`, the JA3 alert at 14:36:39.451558 for the tuple of `CSop3G9XC93dzRLVm5` follows the DMZ Zeek connection start by 241.159 ms but precedes the same sensor's TLS timestamp by 73.291 ms. The same inversion occurs for `CdpF4w4Cjgk98Piew` at 17:23:06 and `CT2rSqEMJYXRjq6OOQ` at 17:31:02. Across both IDS exports, 175 of 176 alerts fall 217–312 ms after the matching Zeek flow opens. DNS-query alerts provide a useful clock check because the query is at flow start. Their offsets are positive, so a single stable IDS clock offset does not resolve the JA3 inversions.
- [environment_or_collection_plausibility] In `zeek-core/dns.json` and `zeek-db/dns.json`, 101 authoritative UDP AAAA responses have `NOERROR`, no listed answers and under 50 bytes of UDP response payload. This leaves insufficient room for a standard echoed question and the zone SOA used for negative caching. At 13:00:05.253069, `CC39BLZdlAEGfQOPyf` has 47 payload bytes total and a 75-byte IP packet, consistent with an echoed question and IPv4/UDP headers. The pattern spans both resolver addresses and the ordinary internal hostname traffic.
- [distribution_texture] All 3,659 TCP `S0` observations across the three `conn.json` exports contain exactly one originator packet, no responder packets and history `S`. Some observations repeat across sensors and most are consistent with scanning or filtering. The absence of any repeated same-tuple SYN extends to internal health-style traffic and to the 1,946 firewall teardowns labeled `SYN Timeout` with a matching Zeek `S0` record.
- [contract_gap] The SMB mapping at `zeek-core/smb_mapping.json` line 125 uses UID `CbzVU59iXyCLqX9sC1d` for `10.10.1.22:59391 → 10.10.2.20:445` at 17:35:24.870808. No connection with that UID or tuple appears in the network records. This is one isolated exception among 178 mappings. Selective collection or an export omission remains plausible, so this finding contributes little to the verdict.

## Evidence For Real

- The three Zeek sensors expose substantially different footprints. The core sees 2,019 Kerberos and 1,179 LDAP connections, the database sensor sees 298 MySQL connections to `10.10.4.10`, and the DMZ sees the bulk of external TLS and scans. Exact five-tuple matches between core and DMZ have a stable median DMZ timestamp offset of –114 ms, while durations differ by at most roughly 2 ms. Some of those pairs have different packet counts and gap flags, consistent with independent sensor visibility.
- The TLS version, cipher, certificate and file relationships are coherent within the upstream sensor. In the DMZ, 2,616 of 3,852 SSL records use TLS 1.3 and 1,234 use TLS 1.2. TLS 1.3 and resumed TLS 1.2 records omit certificate chains, consistent with passive observation. Every reported chain identifier joins to its certificate and file records in each sensor. All 744 two-certificate chains have matching leaf issuer and issuing certificate subject strings. All 55 established, non-resumed TLS 1.2 sessions without a chain have positive connection `missed_bytes`.
- Opaque CONNECT accounting often works. The 13:03:06 `static.licdn.com` CONNECT has 2,047 outbound and 19,350 inbound tunneled bytes, matching upstream UID `C4GCe2oyxDNx5Yk7Zn` in both directions. The client-facing Zeek payload includes the separate CONNECT control bytes. The proxy also distinguishes inspected requests, auth-required responses and gateway errors.
- The source-specific state semantics provide useful corroboration. All 130 uniquely joined outside-interface ASA reset teardowns with a Zeek reset or rejection have direction consistent with the outside/inside endpoint. For example, ASA connection `1681774` has `TCP Reset-O` when outside endpoint `23.72.151.46:443` sends the responder reset in DMZ Zeek `CksyJ9f76ygK1MulGB`. ASA connection `1682032` has `TCP Reset-I` when the local proxy originates the reset in `Cvbk5LWPbEkOIE4BTW`.
- Lateral traffic reflects distinct host roles and session types. At 15:01:32.155939, `zeek-core/conn.json` UID `C9hm8QQF0W4mJUGmYhp` shows `10.10.1.42:49188 → 10.10.2.30:22`. APP-INT-01 records the incoming eCAR FLOW at 15:01:34.143, SSH public-key acceptance at 15:01:40.910373, eCAR login at 15:01:41.975 and logout at 16:00:30.835. DHCP identifies `10.10.1.42` as MAC-MROSS-02. Separately, SMB tree mappings and file accesses show routine `SYSVOL` activity on a controller, as in UID `CYu95mt94sgxdy9SKHe` at 13:05:19.784302.

## Detailed Analysis

### Connections, topology, and volume

The visible interval is 13:00–19:00 UTC on November 2, 2026. I parsed 25,036 Zeek connection observations across the core (12,933), DMZ (11,628) and database (475) sensors. Totals count observations and can include the same flow in two views. Core TCP contains 5,770 `SF`, 1,424 `S0`, 182 `RSTO` and 89 `RSTR` records, with smaller counts of rejection, half-close and midstream states. DMZ TCP contains 7,483 `SF`, 2,229 `S0` and 196 originator or responder resets. The mix and large volumes of one-shot scan traffic are credible on these footprints. The more specific issue is that every `S0` follows the same single-packet shape, including flows given a firewall timeout and flows from non-scanner hosts. Sender-specific retry policy or filtering could explain some of these observations.

Successful core TCP/25, TCP/445 and TCP/3389 connections have median durations of 3.85 seconds, 3.43 seconds and 35.11 minutes respectively. The core and DMZ hourly counts peak at 14:00 UTC, with 3,376 and 2,960 records in that hour. During one earlier DMZ burst, the external source `185.70.41.45` generates 397 flow records between 13:31 and 13:53, with a mix of completed and reset TLS connections. The observed window supports a burstiness check but does not establish overnight or weekend baselines.

### DNS and name-to-flow ordering

Core DNS includes 2,462 A, 323 AAAA, 202 TXT, 155 PTR and 105 SRV rows, with 206 NXDOMAIN, 14 SERVFAIL and three REFUSED outcomes. Familiar negatives include `wpad.local`, `wpad.meridianhcs.local`, `isatap` and stale printer names. Core successful DNS RTT has a median of 4.48 ms and a 95th percentile of 214 ms. These distributions and the concentration of port 53, LDAP and Kerberos around `10.10.2.10` and `10.10.2.11` fit internal recursive resolvers co-located with AD infrastructure.

Of the 179 UDP, single-response, authoritative AAAA rows with `NOERROR` and no listed answers, 101 have fewer than 50 response bytes. The minimum used for this check is a 12-byte DNS header, a question of at least five bytes, and an SOA RR of at least 33 bytes even under the shortest theoretical name encoding. The bound does not depend on the displayed name having its original length. Many of the observed packets are precisely the size of the echoed question, and an additional 63 across all three sensors have only 11 more bytes. This is consistent with a repeated empty-answer template or a nonconforming resolver and weaker evidence than the tunnel discrepancy.

For name-to-flow timing I compared completed DNS responses against connection opening using same-sensor, same-client, exact name and answer IP matches. The DMZ shows 1,942 visible TLS opens after an unexpired matching answer and 278 for which a matching response appears only later. The latter count can arise from pre-window cache state, separate resolver visibility, or a connection using a different name that resolves to the same address. I do not score that count. As one representative close pair, `C5dki0Ysq2IuN5qWJzR` opens 119 ms before the first visible matching DNS response for its `fonts.medflow.co` address.

### HTTP, TLS, and proxy accounting

I joined 4,582 DNS, 6,720 HTTP and 4,300 SSL observations to same-sensor connection records. Every row has a matching tuple and UID, and its event timestamp is inside the observed connection interval to 1 ms. Successful CONNECT responses report zero HTTP entity-body bytes. On the proxy, 3,150 rows are CONNECT, including 54 status 407, 51 status 403 and 30 gateway errors. Among 2,915 successful CONNECTs, 980 report opaque tunneling and 1,935 mark tunnel setup with TLS peek. Separate rows record SSL inspection. The distinction matters because a terminating proxy can establish a separate upstream TLS session with different encrypted bytes.

For the 980 opaque entries, I first matched the proxy log to a client-facing DMZ HTTP record using client IP, method, target, status and a timestamp within 1.3 seconds. I required exact equality between the CONNECT control bytes plus tunnel bytes and each client-facing Zeek payload count. This identified 970 unique downstream matches. For each I looked for one proxy-originated TLS connection with the same SNI, starting within two seconds of the client connection and closing within 500 ms of it. Requiring its originator payload to equal `tunnel_cs_bytes` yielded 641 matched pairs. In the 504 pairs with `SF` and zero missed bytes on both legs, 469 conserve reverse bytes, 28 have more upstream responder bytes and seven have fewer. Routine buffering near teardown could account for some mismatches.

The two certificate examples are stronger because the upstream Zeek handshake is established. For `graph.microsoft.com`, the client-facing connection `C5qcb1DSvmOANFrgKPy` opens at 14:23:39.745661 and records 2,869 total responder payload bytes, including 177 CONNECT control bytes. The upstream flow opens 153 ms later, has the same 2,422 tunneled client bytes and records 4,372 server bytes. In `zeek-dmz/files.json` lines 391–392, FUIDs `F8vYQyOWpN8yu0ICVn5` and `FcqOONBQiF6T6ASeAZe` contain 1,427 and 1,534 certificate bytes with zero file gaps. For `smtp.office365.com`, downstream UID `Ce1ebShYZQJBATpbX4` records 2,487 total responder bytes including 134 control bytes. The upstream flow opens 127 ms later, matches the 1,036 tunneled client bytes and records 4,447 server bytes. The complete 1,475-byte and 1,605-byte files are on lines 1279–1280. In both cases, even the entire client-facing TCP responder payload is smaller than the certificate list alone. An ordinary transparent byte relay cannot complete the new TLS 1.2 handshake with that downstream delivery. Unreported TLS termination or a wrong flow linkage could change that conclusion. The exact bidirectional downstream accounting, unique same-SNI contemporaneous egress and exact outbound tunnel count make those explanations less likely.

### Firewall and IDS timing

Using exact tuples and nearby timestamps, the firewall denies consistently attach to unanswered Zeek attempts for all 479 matched TCP and UDP denies. Its reset reasons agree with the interface side where a reset originates on the matched samples, and the source records build and teardown for 10,679 connection IDs. I saw three build-only IDs and excluded them from closure judgments.

All 176 IDS rows have nearby corresponding Zeek records. With the exception of one ICMP record, their timestamps fall roughly a quarter-second after the matched connection start. For example, the core DNS query `CXTW1TD5G2YNWyC6aJI` begins at 13:09:33.927857 and completes after 1.442 ms. The IDS query alert is at 13:09:34.161893. For short DNS queries this looks like an ordinary clock or collection offset when viewed in isolation. The comparable DMZ interval for application alerts is more revealing. The JA3 times maintain essentially the same flow-open offset even when the TLS analyzer sees its first handshake data 0.276–0.314 seconds after the TCP open. Without packet captures or exported clock calibration, this remains a cross-source timing issue and a distribution indicator.

## Synthetic Indicator Summary

| Category | Affected sources | Scope | Effect on score |
|---|---|---|---|
| `hard_contradiction` | Proxy access, DMZ Zeek conn/HTTP/SSL/files | Two clean opaque tunnels carry fewer downstream bytes than their established upstream TLS 1.2 certificate list. Another 33 clean pairs disagree on reverse counts. | Primary evidence. The two certificate bounds survive a generous counting convention and differ from the majority of otherwise comparable tunnels. |
| `contract_gap` | Core and perimeter Snort, corresponding Zeek sensors | 175 of 176 alerts cluster 217–312 ms after flow open, including three JA3 alerts ahead of their TLS record. | Material evidence of flow-open scheduling. Clock uncertainty limits certainty on individual alerts. |
| `environment_or_collection_plausibility` | Zeek DNS and conn across three sensors | 101 tiny authoritative empty AAAA responses across two resolver addresses. | Moderate evidence of a repeated wire-format omission, with a potential real resolver explanation. |
| `distribution_texture` | Zeek conn and ASA | All 3,659 TCP `S0` observations have one SYN. | Moderate evidence because the same texture spans scan, health-style and timeout observations. |
| `contract_gap` | Core SMB mapping and conn | One missing parent tuple/UID among 178 SMB mappings. | Minor evidence because selective export can cause an isolated orphan. |

## Realism Score by Category

- **Field format accuracy:** 9 — TCP histories, UDP framing, HTTP body semantics and TLS cipher/certificate fields are generally consistent.
- **Temporal patterns:** 7 — Bursts, long-lived sessions and per-sensor offsets look plausible, while IDS trigger timing is too tightly anchored to flow open.
- **Cross-source correlation:** 6 — Most exact joins preserve semantics, but two opaque tunnels fail the minimum byte bound required by their TLS handshake.
- **Behavioral realism:** 7 — Service durations and endpoint interactions show variety, but the one-packet failed TCP profile and clustered alert timing narrow that variety.
- **Environmental consistency:** 8 — Sensor placement, resolver roles and database, proxy and endpoint relationships fit together, with a narrower authoritative DNS issue.

## Recommendations

- If this were synthetic, carry the same encrypted TLS stream and byte accounting across both legs of an opaque tunnel. Derive its downstream byte count from the upstream protocol evidence, including certificates and TLS framing. Represent interception explicitly when the proxy actually terminates TLS.
- Timestamp IDS alerts using the packet or application event that triggers the rule. Apply sensor clock skew and collection delay after selecting that trigger.
- Include the DNS authority-section SOA and its wire length when modeling ordinary authoritative NODATA responses. Retain empty authoritative responses only where the modeled resolver behavior supports them.
- Draw distinct retransmission behavior for one-shot scans, OS-initiated connections and deadline-bound health checks, and carry the resulting packet history into corresponding firewall timeout records.
- Verify that exporting SMB mappings and transport records preserves the UID and tuple of the parent connection when both source types cover the same observation.
