# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 78  
**Synthetic-Confidence Score:** 67

## Executive Summary

The records support realistic investigations across Windows, Linux, macOS, and network sensors. The strongest sign of synthesis is a recurring SMB timing problem on FILE-LNX-01, where server authentication and successful file operations are timestamped after the matching Zeek TCP session finishes. Tight RDP authentication delays across several hosts reinforce that judgment, although collection delay or clock alignment could explain part of the evidence.

## Evidence For Synthetic

- [contract_gap] Of 46 FILE-LNX-01 eCAR SMB logins joined to a successful `zeek-core/conn.json` flow by source IP, source port, and destination, 10 are timestamped more than 50 ms after the flow's calculated end. The largest excess was 1.444 s. Native Samba logs exhibit the same inversion for independently identifiable file operations. For example, Zeek UID `CxvQb6SD6axLaGFX9I` ends at 18:18:57.856 UTC. The Samba log reports successful NTLMSSP authentication at 18:18:58.564, then an open at 18:18:59.027 and a write at 18:18:59.118. Host clock skew or deferred logging remains possible. The recurring gap makes the supplied timestamps unreliable as event times for short SMB sessions.
- [distribution_texture] All 13 Windows Security 4624 Type 10 events match an established core Zeek RDP connection by client IP, client port, and receiver. Every authentication lands 6.646–9.786 s after the corresponding connection start, with a median of 8.437 s, across five receiving hosts and three source addresses. DC-01 record `28247790` is +8.229 s and WS-AJOHNSON-01 record `130561` is +6.646 s. Common client or server settings could produce clustering. The narrow range across different paths and identities provides secondary evidence for a common timing model.
- [weak_signal] `zeek-core/smb_mapping.json` line 95 records a mapping to `ClinicalExports` at 17:35:24.870 from `10.10.1.22:33957` to `10.10.2.20:445` with UID `CA85o9gpoNb3K428f8`. The parent UID is absent from that sensor's connection export even though this occurred well inside the window. This was the only orphan among 140 core SMB mappings. A lost or filtered record is plausible and this contributes little by itself.

## Evidence For Real

- Two SSH hops join across endpoint telemetry, host authentication, more than one Zeek sensor, and Cisco ASA. The WEB-EXT-01 session has the same source port at each vantage point, shows explicit authentication and shell activity, and closes within about one second across the observed sources.
- macOS process and authentication data agree at the PID level. On MAC-MROSS-02 the Unified Log accepts a keyboard-interactive/PAM session at 14:24:36.538885 under PID 210. Endpoint Security shows the login's server process changing images before acceptance and a logged-in user's shell afterward. This has real diagnostic value for separating a TCP connection, an authentication decision, and the user process.
- The selected SMB logs contain materially different outcomes. FILE-LNX-01 `syslog.log` lines 389–398 show a successful Kerberos session for `lina.nguyen`, a successful write, and a second session whose open of a different path returns `not_found`. Application evidence distinguishes the actions a hunter should investigate.
- I found meaningful source variation. Zeek reports 12,425 core, 10,971 DMZ, and 445 database connections. Core traffic includes substantial DNS, Kerberos, SMB, and LDAP, while the database sensor records 298 MySQL connections. For one APP-to-DB SSH tuple, the DB and core sensors agree on endpoints and direction, while packet counts, missed-byte accounting, and history differ. That is plausible for two capture paths.
- Across the three Zeek sensors, all 5,880 HTTP records passed basic checks for zero body length on HEAD and 204/304 outcomes and for body totals within matching zero-loss TCP payload totals. Sysmon process create/exit pairs with both events visible retained consistent process GUIDs, PIDs, and images across ten Windows hosts.

## Detailed Analysis

### Scope and method

The logs cover roughly 13:00–19:00 UTC on 2 November 2026. I counted 23 endpoint directories, 38 distinct eCAR principal strings including service and system identities, and 38,225 eCAR rows. Endpoint observations place clients in `10.10.1.0/24`, core services in `10.10.2.0/24`, edge web and proxy services in `10.10.3.0/24`, and the observed database server at `10.10.4.10`. I used Windows Security XML and Sysmon, Linux syslog, macOS Endpoint Security and Unified Log, and normalized endpoint data. Network pivots used Zeek protocol records, Zeek connections, and ASA. I joined network activity on exact tuples or sensor-local UIDs, endpoint activity on process or logon identity, and file pivots on host, path, and adjacent observations.

### Linux and network investigation

The first strong pivot is an inbound password-authenticated root session on WEB-EXT-01. `syslog.log` line 441 reports acceptance from `10.10.1.32:55537` at 14:39:37.648. The WEB-EXT-01 eCAR login uses `0x136cf3aa` and reports a shell followed by network discovery and scanning in that session. The core Zeek flow `Czh6rhQdeeAcnHqiIja` opens at 14:39:26.365 and ends at 15:23:28.052. Cisco ASA connection `1684211` supplies independent build and teardown rows for the same endpoints, and the host eCAR log reports logout at 15:23:28.884. One later scanner wave accounts for 1,262 process-attributed failed TCP connection rows on WEB-EXT-01. That volume affects hunt visibility, and Zeek distinguishes silent targets, rejections, and resets. A reset from a listening target provides evidence of reachability and leaves higher-level authentication unproven.

At 15:15:12.569, APP-INT-01 `syslog.log` line 126 records root password acceptance from `10.10.3.10:40944`. The source IP is WEB-EXT-01's observed address. The matching core Zeek flow `CNud6zsUvhFJ7qVj2D` opens at 15:15:01.706. APP-INT-01 eCAR session `0x15270d7f` scopes the later SSH client process that reaches DB-PROD-01. The source and destination login records establish the two hops. The original workstation user's involvement and the origin of the root credentials remain uncertain.

DB-PROD-01 records a distinct root session on port `40715` at 18:15:10.225. The eCAR records associate a SQL export and compressed archive with it. A separate reverse SSH tuple, with client port `55021`, has an archive read on DB-PROD-01 and an archive creation on APP-INT-01. Core and database sensors record about 449 KB of originator payload on this short flow. On APP-INT-01 the archive is then read by PID 3433488, whose process record belongs to the earlier root session. An SMB connection from that process uses source port `39080`. Zeek records the write of the matching filename on the ClinicalResearch share. FILE-LNX-01 attributes the successful write to directory principal `svc_mhsync` over NTLMSSP. The local root process and the SMB identity belong to separate security contexts. The path and transfer evidence support staging through FILE-LNX-01 while leaving file contents and any destination outside the share unresolved.

That last handoff is also the best timing test. Same-UID Zeek records at 18:18:57.385 and 18:18:57.477 place the file open and write within the 984 ms TCP lifetime. Samba logs the same filename and success roughly 1.6 s later. A similar join for `vendor-review.pdf` on UID `CqkcaqO2TzFqJKSw1Y` shows the Zeek connection ending at 15:12:39.977. FILE-LNX-01 reports Kerberos authentication at 15:12:40.435 and file write at 15:12:40.823, while the corresponding Zeek write is at 15:12:39.282. This affects both a routine document write and the staged archive, with different clients and authentication protocols. The records establish a repeatable source timing disagreement and leave the cause of the offset unresolved.

### Windows and macOS checks

On DC-01, Security record `28255942` logs a Type 3 Kerberos session for `aisha.johnson` at 17:00:10.914 with logon ID `0x558f1a0`. Record `28255945` uses that same subject logon ID for installation of `PSEXESVC` at 17:00:12.860. Security 4688 and Sysmon 1 then show the service process on the target. At 17:15 a separate `WmiPrvSE.exe`-parented process chain precedes creation of `svc_dirsync` and its addition to Domain Admins. Windows Security records `28256591` and `28256604` carry the same account SID. These records establish execution and the directory change. Identity continuity from the earlier service install into the later changes would need another pivot. The Security channel also records event 1102 at 18:42:26.644 with record ID 1, explaining the visible record-number reset. Prior events could have been forwarded or archived before that clear.

MAC-MROSS-01 has a native kernel policy message at 15:42:09.010 that names PID 47104 and MeetingAssist as an attempted execution the policy would not allow. I found no corresponding successful execution in Endpoint Security or eCAR around that timestamp, so the attempt supplies no basis for attributing subsequent activity to MeetingAssist. Separately, the core Zeek SSH flow `CE24N6RHLxB6L2ip4z` from MAC-MROSS-02 starts at 16:02:00.182. The client eCAR flow attributes it to `/usr/bin/ssh`. The MAC-MROSS-01 Unified Log accepts public-key authentication at 16:02:08.567, and Endpoint Security records the new shell at 16:02:08.675. The host files contain different macOS export types with different semantics. Their sample sizes and unavailable collection settings limit how far I can generalize their coverage.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| contract_gap | Zeek core, Samba syslog, eCAR | 10 of 46 matched FILE-LNX-01 SMB sessions log in after the calculated wire end by over 50 ms. Native rows corroborate two exact-file examples. | Highest weight. Attack and routine operations show the same recorded ordering problem. |
| distribution_texture | Windows Security, Zeek core | 13 of 13 Type 10 joins in a 3.14-second-wide band from wire open to successful login. | Moderate weight. Common software and settings are plausible, but the spread is narrow across multiple paths. |
| weak_signal | Zeek core SMB | One unmatched SMB mapping out of 140, inside the capture window. | Low weight. Routine loss or filtering is plausible. |

## Realism Score by Category

- **Field format accuracy:** 8 — The inspected Windows event, Zeek, and macOS fields support source-specific interpretation and usable joins.
- **Temporal patterns:** 6 — SMB introduces recurring ambiguity in cause and effect, and matched RDP authentication delays occupy a narrow range.
- **Cross-source correlation:** 8 — Exact tuples, process and logon identifiers, and file paths support meaningful pivots. SMB timing is the main limitation.
- **Behavioral realism:** 8 — Authentication choices, service and process boundaries, scan outcomes, and file operations have coherent evidence.
- **Environmental consistency:** 8 — The clients, core services, DMZ, and database segments present distinct and plausible protocol mixes.

## Recommendations

- If this were synthetic, align Samba and endpoint event timestamps to the corresponding SMB transport interval. Preserve the observed source-specific delay in a separate collection timestamp if it is intentional. Verify on both short document writes and short archive transfers.
- If this were synthetic, calibrate RDP connection-to-login timing with samples from multiple client types, target classes, and authentication modes. Include realistic variation while preserving transport-before-authentication order.
- If this were synthetic, test that the same sensor retains connection records for visible SMB mappings or documents any export filter that removes those parent records. The orphaned `ClinicalExports` mapping is a concrete test case.
