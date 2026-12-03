# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 70  
**Synthetic-Confidence Score:** 63

## Executive Summary

I judge the export more likely synthetic. The strongest finding is a repeatable ordering inversion in normalized macOS process and authentication telemetry, where the exact executable that logged a successful SSH authentication appears to start after the corresponding login in eCAR. Windows session and process joins, Zeek protocol joins, and ASA connection accounting are otherwise consistently production-like.

## Evidence For Synthetic

- [contract_gap] Both Macs place the SSH server's transition to `sshd-session` after the normalized successful login, despite matching ES PID versions that put the transition before the Unified Log acceptance. On MAC-MROSS-02, ES global sequence 54 records PID 99697 transitioning to `sshd-session` with PID version 6472847 at 14:24:31.208068Z. Unified Log records the acceptance at 14:24:35.206464Z from that PID and executable. eCAR line 185 records the successful login at 14:24:36.023Z and line 189 records the matching executable transition at 14:24:36.027Z. The other Mac shows the same reversal with a different user authentication mechanism and tuple. An ingestion-time interpretation could explain the behavior, but the single time field in the supplied eCAR records gives analysts no way to recover the occurrence order.
- [contract_gap] The `zeek-core/smb_mapping.json` record at line 93 and 17:35:24.871449Z gives UID `C4bqaKVpaYQLPkuTrz` for the tuple `10.10.1.22:59392 → 10.10.2.20:445`. Neither that UID nor its exact tuple appears in any supplied `conn.json`. This is the sole unresolved UID among 129 core SMB mappings. A collector gap or a connection still open at the end of the capture could explain the single record, so it carries limited weight.
- [distribution_texture] Of 5,346 candidate core-to-DMZ Zeek connection pairs joined on the full tuple, protocol and directional payload totals within 0.5 seconds, the core timestamp was later by a narrow 110.461–118.556 ms across six hours. One HTTP pair is `C4QyvKNATdBw3FqSSe` at 18:14:18.922622Z and `Cz0waBQVCJoR0OPcan` at 18:14:18.812161Z. A persistent sensor clock skew can explain the direction and much of the consistency. This received low weight and concerns the shape of the offsets.
- [weak_signal] Windows Security 4624 Version 2 leaves `RestrictedAdminMode` at the dash placeholder on all eight Type 10 logons across five hosts, including DC-01 record 28250593. This field is applicable to RemoteInteractive logons, so a detector that distinguishes Yes from No would see an unknown value for every visible RDP login. The Windows builds and exact export path are unspecified, which limits the conclusion.

## Evidence For Real

- Windows Security and Sysmon preserve their own event shapes and timestamps. DC-01's 4688 records 28250594 and 28250597 carry hex process identifiers as expected. Sysmon records 3290519 and 3290520 carry decimal PIDs and the matching parent `ProcessGuid`. They also distinguish the SYSTEM parent from the domain user. The chain agrees on logon ID `0x545efe9`.
- The same RDP case distinguishes transport disconnect from session logoff. `zeek-core/conn.json` records the start of UID `C0gyInCD9UPMDzFCeIG` at 14:57:33.487662Z and a duration of 392.735138 seconds. DC-01 records the Type 10 login at 14:57:42.0283529Z, RDP disconnect at 15:04:06.4002431Z, and session logoff at 15:17:46.4949544Z.
- The Mac endpoint export preserves process and file identity through several operations. On MAC-MROSS-01, ES sequences 88–90 retain inode 4398046511106 while file size increases from zero to 2,012 bytes and a temporary document is renamed. Sequence 141 represents a later replacement with the existing-file destination branch and the source's new inode.
- The Zeek proxy records distinguish a 200 CONNECT with zero HTTP response-body bytes from a 407 challenge that can carry a response body. TLS 1.2 captures expose certificate references when visible. The sampled TLS 1.3 records omit those references and retain observable handshake metadata. All 1,308 declared TLS-chain FUID references across the three sensors resolve in both the corresponding X.509 and Files data.
- A Linux SSH session is visible at consistent milestones across both Zeek sensors, ASA and proxy syslog. For the connection from `10.10.1.31:49670`, PROXY-01 lines 1–3 show connection, accepted public key and PAM session open under PID 2616914. Line 69 reports the session closure just after the computed Zeek transport end.

## Detailed Analysis

I parsed the 17,780 Windows Security and 11,606 Sysmon events from ten hosts, and 23,141 Zeek connection rows from the core, DMZ and database sensors. I parsed both Mac endpoint exports and their associated Unified Log and eCAR records. I also checked the Linux syslog headers and ASA message pairs. The time examples below are on November 2, 2026 and are shown in UTC where the sources carry UTC. Host references are the short forms of the supplied directory names.

| Source and record | Time or key | Detection-oriented observation |
|---|---|---|
| DC-01 Security 4624, record 28250593 | 14:57:42.0283529Z | Version 2, Level 0, success keywords `0x8020000000000000`, Type 10, IPv4-mapped client address and port 50252. The working join key is the target logon ID. |
| DC-01 Security 4688, record 28250594 | 14:57:42.5659657Z | Version 2 uses `NewProcessId=0x10a4`, creator PID `0x10a0`, token elevation and mandatory-label fields. |
| DC-01 Sysmon 1, record 3290519 | 14:57:42.3955416Z | Version 5, Level 4, PID 4260 and parent PID 4256 agree with the Security event after decoding both hex values. |
| DC-01 Sysmon 1, record 3290520 | 14:57:44.9847872Z | The next process names PID 4260 and the previous event's process GUID as its parent. |
| DC-01 Security 4779, record 28250836 | 15:04:06.4002431Z | Uses `LogonID`, `SessionName=RDP-Tcp#6` and `ClientAddress=10.10.1.31`. The transport closes about 0.18 seconds earlier. |
| DC-01 Security 4634, record 28251519 | 15:17:46.4949544Z | Version 0, same SID, Type 10 and `TargetLogonId=0x545efe9`. |
| DC-01 Security 4768, record 28245388 | 13:03:23.7991453Z | Machine account target and `ServiceName=krbtgt`. The account SID, service SID and status have separate roles. |
| DC-01 Security 4769, record 28245281 | 13:00:18.3707849Z | Version 0 names `DC-01$` as the service account, with the client IP and port also visible in WFP record 28245280. |
| DC-01 Security 1102, record 1 | 18:42:20.0702537Z | Microsoft-Windows-Eventlog provider and namespaced `UserData/LogFileCleared`. The channel's visible record-number reset accompanies the event. |
| FILE-SRV-01 Security 5145, record 271811 | 13:05:48.1419681Z | Preserves separate share and relative object path fields, a hexadecimal access mask and multiline access-token identifiers. |
| Core Zeek DNS, line 1 | 13:00:03.868779Z | UID `CmN2OeyFuu5qT4yxIk` joins to the same UDP/53 tuple in `conn.json`. QTYPE 1, QCLASS 1, NOERROR and RTT are represented with the expected types. |
| Core Zeek SMB Files, line 1 | 13:04:44.043646Z | `SMB::FILE_READ` for SYSVOL uses UID `CxQhZyV63qeVw3uEu` and FUID `FeipCp8MPfysT9eBuBu`. The linked Files row reports 13,083 bytes and consistent file direction. |
| Core Zeek HTTP, line 1 | 13:00:37.805519Z | UID `CSq0sCAqB8gkLkbWLP8` logs CONNECT and status 200 with zero HTTP response body. The proxy's corresponding access log explicitly separates control and tunnel byte counts. |
| MAC-MROSS-01 ES sequence 89 | 15:40:43.933743Z | Notification CLOSE has `modified=true` and the original file inode. The surrounding CREATE and RENAME have separate event types and payloads. |
| MAC-MROSS-01 Unified Log, line 2 | 15:42:09.009673Z | The kernel writer has `processID=0` and the policy message refers separately to PID 42008. This records the policy outcome and supplies no successful execution evidence. |
| MAC-MROSS-02 ES sequence 54 | 14:24:31.208068Z | Notification EXEC uses an actor and target that retain PID 99697 as the PID version and executable change. |
| PROXY-01 syslog, line 3 | 13:00:15.855117Z | RFC 5424-style header separates `sshd` and PID 2616914 from the PAM message, which follows accepted public-key authentication by about 52 ms. |
| ASA perimeter TCP connection 1681559 | 13:00:14–13:00:18 | Build records the real and mapped web destination. Teardown repeats the connection ID, reports three seconds and describes normal FIN closure. |

For Windows 4634, 383 of 388 terminations had a visible 4624 with the same host and logon ID, matching SID and logon type, and a preceding event time. The remaining five have no visible start. Type 7 unlocks can reuse an existing logon ID. The workstation locks and unlocks for `0x254febf` on WS-AJOHNSON-01 are consistent with a continuing session. Of 791 Sysmon process terminations, 740 had a visible matched creation, with no reversed timestamps or image/PID disagreement. I also checked process GUID uses across parent fields and process-access actor and target fields. The visible records support treating the GUID as a host-scoped correlation key. Audit Success and Failure keywords differ in the expected way for 4624 and 4625. The Version 0 Kerberos events are interpretable as an older template because the capture does not establish the hosts' update levels.

All 13,600 Zeek DNS, HTTP and SSL records joined to their source sensor's connection by UID and agreed on the tuple. No protocol timestamp in that set fell outside the referenced connection by more than one millisecond. HTTP body-length checks and DNS answer/TTL array-length checks passed. I tested a minimal TCP packet-overhead bound and found that the apparent shortfalls occurred on records with missed bytes. TCP sequence-based byte accounting and capture gaps explain why those shortfalls are insufficient by themselves. The ASA check found 8,314 paired TCP builds and teardowns, with the lone unpaired build near the end of the window at 18:41:50. None of the paired records differed by more than two seconds between reported duration and visible start-to-end wall time.

On macOS, the samples carry ES message version 11 and ARM64 executable metadata. I used the supplied version, decoded shape and actor/target relationships without inferring a specific OS build. Native fork and exec/exit sequences use distinct process audit-token generations. The selected ES records and their JSON wrapper are separate from Unified Log and the normalized eCAR feeds. For the two SSH comparisons, the join used the receiving host, source port, local port, daemon PID, executable and PID version. The outgoing connection for MAC-MROSS-02 began at 14:24:26.141893Z, and its inbound eCAR flow row appeared at 14:24:26.553Z, before both native authentication and normalized login. On MAC-MROSS-01, Zeek UID `C1B9QD95DnS1WFK2XsO` opened at 16:02:02.087110Z, ES sequence 96 observed the daemon exec at 16:02:07.278044Z, and Unified Log recorded successful public-key authentication at 16:02:08.243284Z. eCAR lines 340 and 343 instead give the login and matching PID 44182/version 2501201 transition at 16:02:10.018Z and 16:02:10.024Z. The two confirmed inversions occur in eCAR process timing around SSH. On MAC-MROSS-02, 60 of 62 exact ES-to-eCAR exec joins matched within one second, with the identified daemon transition lagging by 4.819 seconds.

Linux roles and daemon names are consistent with the logs inspected. FILE-LNX-01 shows Samba service and audit output, MAIL-EDGE-01 shows Postfix and Dovecot, and WEB-EXT-01 has kernel UFW records whose embedded uptime timestamps imply a stable boot reference. Ten-minute sysstat entries recur on different minute offsets across hosts, consistent with Cron scheduling. I excluded pattern regularity attributable to the scheduler from the authenticity score.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `contract_gap` | macOS ES, Unified Log and eCAR | Exact process transition around SSH login on both receiving hosts | Highest weight. The ordering is contrary to the native process writer and can invalidate an event-time correlation. |
| `contract_gap` | Zeek SMB and connection telemetry | One of 129 core mappings | Low weight. Its connection context cannot be joined in the supplied window. |
| `distribution_texture` | Zeek core and DMZ connections | 5,346 likely duplicate flow observations | Low weight. The tight timestamp offset spans unrelated traffic families. Stable clock skew remains plausible. |
| `weak_signal` | Windows Security 4624 v2 | Eight Type 10 records on five hosts | Low weight. Every accompanying restricted-admin field is an unknown placeholder under an unspecified Windows and collection profile. |

## Realism Score by Category

- **Field format accuracy:** 8/10 — Windows provider and event templates, Zeek datatypes and the sampled ES event arms support source-aware parsing.
- **Temporal patterns:** 7/10 — Native clocks and transport phase timing are coherent. Normalized Mac SSH process timestamps lag enough to invert active process and login ordering.
- **Cross-source correlation:** 8/10 — Windows lifecycle and Zeek protocol joins work well. Two matched Mac SSH chains invert process ordering, and one observed SMB mapping has no visible connection join.
- **Behavioral realism:** 8/10 — RDP disconnect and eventual logoff are distinct, SSH auth methods and session transitions vary, and proxy rejection and TLS outcomes are differentiated.
- **Environmental consistency:** 8/10 — Host roles agree with service names and traffic, with platform differences visible at the endpoint.

## Recommendations

- If this were synthetic, preserve occurrence time on normalized macOS process and session records and carry collector arrival time in its own field. Exercise an end-to-end assertion on both matched SSH cases that the server executable's occurrence precedes its accepted-auth record.
- If this were synthetic, verify the SMB mapping UID against the matching sensor's connection output and identify flows that legitimately remain open across the capture boundary.
- If this were synthetic, calibrate the 110–119 ms core/DMZ offset against measured clocks or document the modeled sensor skew so time-based joins can correct for it.
- If this were synthetic, compare `RestrictedAdminMode` in the Type 10 fixtures with native Version 2 captures from the intended Windows release and export path. Preserve the observed distinction among Yes, No and unavailable values.
