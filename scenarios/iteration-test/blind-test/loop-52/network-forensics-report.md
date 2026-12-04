# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 95  
**Synthetic-Confidence Score:** 88

## Executive Summary

The records depict a coherent segmented network, with a believable mix of DNS, directory services, managed web egress, remote administration, and perimeter noise. In a strongly corroborated sample of explicit CONNECT tunnels, the proxy reports delivering more upstream data than the observed upstream TCP connections carried, while TCP capture-gap placement and IDS query timing repeat across multiple sensors.

## Evidence For Synthetic

- [hard_contradiction] At 14:53:16 UTC, proxy access line 1405 reports an explicit tunnel to `pypi.org:443` with 1,371 upstream and 2,863 downstream tunnel bytes. In `zeek-dmz/conn.json`, the successful upstream flow `C8oadH4cC8dF8M4Xwf` has exactly 1,371 originator bytes but only 1,582 responder bytes. The successful client leg `CNQdP7PePDALf4mRHk` has 2,977 responder bytes, exactly 2,863 tunnel bytes plus 114 proxy control bytes. Both legs have `missed_bytes=0`. ASA connection records 1685757 and 1685758 tie the legs to the same interval, and their teardown wire totals equal the respective Zeek IP-byte sums. Twelve of 546 strongly matched tunnels with zero reported loss on both legs show the same downstream excess.
- [distribution_texture] All 1,348 successful TCP records with positive `missed_bytes` put all `G/g` gap markers after both `F/f` FIN markers. This holds for 582 core, 735 DMZ, and 31 database records, across HTTP, TLS, SMB, MySQL, LDAP, and other services. The DMZ proxy flow `ChMufFZpDSsPEEfEB5` at 13:01:42.931655 ends `fFG` with 46 missed bytes. The core SMB flow `CFWiXEUD7SpmUAztolK` at 13:00:05.356765 ends `FfG` with 32,768 missed bytes. Late gap detection is individually possible. Its invariant placement across protocols, traffic sizes, and sensors is the tell.
- [contract_gap] DNS query alerts are consistently late relative to matching Zeek query packets. Of 56 core and 30 perimeter DNS alerts matched to the corresponding nominal Zeek view by UDP tuple and time, 54 core and all 30 perimeter alerts are stamped after the DNS reply. Core alert line 1 is at 13:15:13.728915, while UID `CutiwTf1zHbZdzRBIN` starts at 13:15:13.487182 and ends at 13:15:13.488011. A clock or export-time convention could explain this, so it carries less weight than the tunnel byte discrepancy.
- [distribution_texture] Successful TCP/3306 sessions from the same web-server/database pair are nearly flat across the 1–5 second bins (41, 41, 44, 43), then drop to two sessions in the entire 5–10 second band before returning to 30 sessions between 11.1 and 29.6 seconds. Core TCP/389 has a similar sharp discontinuity at five seconds (183 in 4–5 seconds and nine in 5–6 seconds). Distinct application workloads or timeout settings can create bands, so this is supporting evidence.
- [contract_gap] An interior-window SMB mapping in `zeek-core/smb_mapping.json` line 95 points to `CA85o9gpoNb3K428f8` at 17:35:24.870253 with no same-sensor connection UID. Four core HTTP response file references and one DMZ reference also lack their same-sensor file records. For example, `CHiwSdhIZUI0yqmeuPN` references `Fcwq3fC7DFHUdKFDyiA` at 15:22:15.292458 and its parent connection reports zero missed bytes. Selective exports can leave orphan references, so these localized gaps carry limited weight.

## Evidence For Real

- The segmented views differ in recognizable ways. Core has 1,986 UDP/TCP connections to port 88 and 1,134 TCP connections to port 389, with both directory-controller addresses recurring as endpoints. The database view contains 298 MySQL flows from `10.10.3.10` to `10.10.4.10`. At the perimeter, traffic includes inbound attempts that time out, successful public-facing TLS, and outbound proxy NAT translations. The 259 core UDP/514 flows are one-way, as expected for UDP syslog.
- The core DNS log contains A, AAAA, TXT, PTR, SRV, MX, NS, and SOA questions, with 226 NXDOMAINs alongside smaller SERVFAIL and REFUSED populations. The set includes suffix-search-like failures such as `www.bing.com.meridianhcs.local` and `wpad.meridianhcs.local`. The 13:01:43 proxy transaction supplies a plausible DNS-to-transport sequence. DMZ DNS UID `CyGrKBKaEoyftdGVkf` resolves `cache.fullstory.io` to `151.101.73.224` before upstream connection `C1KDMD6b28H7V9cSHLT`, whose TLS SNI repeats the queried name.
- The DMZ has 3,514 established TLS records on port 443 against 376 HTTP transactions on port 80. The HTTP count includes plain-web and ancillary traffic. TLS 1.2 and 1.3 coexist, with AES-GCM and ChaCha20, resumptions and failed handshakes. Certificate FUIDs resolve through `files.json` and `x509.json`, and adjacent chain entries agree on issuer and subject. Explicit proxying, TLS inspection, and transparent tunnels make raw HTTP row counts a poor substitute for a wire-level HTTP/HTTPS ratio.
- At 15:15:01, both Zeek sensors observe `10.10.3.10:40944 → 10.10.2.30:22` (core `CNud6zsUvhFJ7qVj2D`, DMZ `CaUHiZIWtDXWRTuec7`). APP-INT-01 logs sshd acceptance at 15:15:12.569276, then PAM session open and logind session creation. The process-specific PAM close at 18:57:00 and eCAR logout at 18:57:03.978 are consistent with the Zeek transport ending near 18:56:59. Case-specific service roles also show up across sources. The Mac endpoint at `10.10.1.41` reports Chrome-owned outbound proxy flows and is separately identifiable in core DHCP.

## Detailed Analysis

**Scope and connection timing.** The three Zeek connection files contain 12,425 core, 10,971 DMZ, and 445 database rows from roughly 13:00 to 18:59 UTC, November 2, 2026. All 4,573 DNS, 5,880 HTTP, and 3,901 TLS rows joined to a same-sensor connection with the same tuple and an in-window timestamp within that connection. Match totals include observations of the same traffic at multiple sensors. Comparing across sensors by protocol, four endpoints, and time yielded 5,260 core/DMZ matches. Each kept a sensor-specific UID. Median DMZ timestamps led core by 114.3 ms, while packet counts and reported losses differed on some views. Those differences are plausible sensor behavior. Core median volume was 28 connection starts per minute, with a 1,564-row minute at 14:40 that included 1,236 unanswered TCP opens. This burst and the wide span between short transactions and multi-hour SSH are credible. A six-hour window gives no sound basis for an overnight comparison or an assertion about missing NTP.

**Proxy and byte scope.** I began with the 916 successful proxy records explicitly tagged `proxy_action=tunnel` and `byte_scope=connect-control-message`. The client join used source address, CONNECT target and timestamp within two seconds. The upstream join used proxy source address, matching SNI, an overlapping connection interval and a close within one second of the client leg. Of 801 unique matches on both legs, 719 also matched the proxy's reported tunnel-originator bytes exactly, and all 719 reconciled client-side response bytes with control plus tunnel bytes. Of these, 546 reported no missing bytes on either leg. Of those, 498 matched downstream exactly and 36 had more bytes on the upstream leg, which the proxy could have received without forwarding. The remaining 12 show the opposite. At 13:12:54, proxy line 43 also reports a 2,962-byte downstream tunnel, while upstream UID `C0efRabI5erZLybCEei` carries 2,489 responder bytes and client UID `CD7iY6KOgCqxvsfvC5` carries precisely 2,962 plus 131 control bytes. The correlation uses timing, endpoint identity, and an exact originator-side byte fingerprint because the proxy export has no common connection ID. A hidden second transport or undocumented interception could affect individual pairings, but the repeated discrepancy in records labeled as tunnels and the available firewall corroboration make that explanation weak.

**DNS and alerts.** The core DNS median RTT is about 4 ms and the 90th percentile about 103 ms, consistent with short local replies and slower forwarding. An outbound connection may use a cached result, so an immediately preceding DNS query is not required. The alert comparison concerns a different question. A query-triggered alert in native packet time should relate to the query, and a shared flow-start/response calculation supplies a concrete check. The median query-to-alert delta was 248.6 ms at core and 237.3 ms at perimeter. In the absence of packet capture and clock metadata, this measures the exported timestamp relationship, not necessarily the detection time.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `hard_contradiction` | Proxy access, Zeek DMZ, ASA corroboration | 12 of 546 strongly matched explicit tunnels with zero reported loss | Strongest evidence. A transparent tunnel cannot deliver additional upstream payload on the observed pair. |
| `distribution_texture` | Zeek TCP connection history | All 1,348 successful TCP rows with capture gaps, across three sensors | Strong. Gap placement is invariant across unrelated workloads and capture views. |
| `contract_gap` | Snort and Zeek DNS | 84 of 86 matched query alerts occur after the observed reply | Moderate. Timestamp semantics or clock offsets remain plausible explanations. |
| `distribution_texture` | Zeek database and core TCP | MySQL and LDAP connection durations | Supporting. Several unrelated services show abrupt timing-band boundaries. |
| `contract_gap` | Zeek SMB, HTTP and files | One unresolved SMB connection UID and five unresolved HTTP response file references | Limited. Export filtering could produce the same gaps. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — Native-looking field types, optional elements, and certificate structure are largely consistent.
- **Temporal patterns:** 7/10 — Plausible bursts and long sessions coexist with highly regular gap placement and delayed query alerts.
- **Cross-source correlation:** 7/10 — Tuples, UIDs, and lifecycle timing usually reconcile, but a well-matched tunnel subset fails downstream byte accounting.
- **Behavioral realism:** 8/10 — Managed web use, directory services, scans, and administrative sessions mix credibly, with some overly sharp duration bands.
- **Environmental consistency:** 9/10 — Sensor coverage and observed platform and service roles are generally coherent.

## Recommendations

- If synthetic, derive both legs of a transparent CONNECT tunnel from the same directional byte stream and account separately for proxy control bytes. Use the proxy's inspection classification when it terminates TLS and produces independent client- and server-side streams.
- If synthetic, derive Zeek history gap placement from the timing of the packet loss and the relevant acknowledgment. Tie DNS query alert timestamps to the triggering packet and apply collection latency independently when the export records it.
- If synthetic, model MySQL and LDAP lifetimes using service- and workload-specific connection reuse, idle timers, and reset behavior. Carry file and connection companions through any filter that retains their explicit references, or document the export rule that permits orphan references.
