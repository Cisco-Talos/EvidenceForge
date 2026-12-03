# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 90  
**Synthetic-Confidence Score:** 79

## Executive Summary

The records preserve convincing Windows process and logon lifecycles, Mac fork-to-exec identity, and Linux SSH session ordering. The strongest synthesis signals are an exact microsecond reconstruction pattern in both Mac-native exports, narrow connection-to-authentication timing across Linux SSH and Windows RDP, and repeated operator and process patterns across hosts.

## Evidence For Synthetic

- [distribution_texture] Every Mac Endpoint Security (ES) record and every Unified Log record lands on the same exact host-specific microsecond-to-Mach mapping. All 354 Mach values across the two hosts are divisible by 24, and every ES wall-clock string ends in three zeroes in the apparent nine-digit fractional field. This suggests timestamp reconstruction or normalization. Privacy sanitization could produce the same arithmetic.
- [distribution_texture] On eight Linux receivers, all 46 public-key SSH accepts with a matching inbound endpoint flow fell 3.653–14.576 seconds after that flow, with a median of 9.431 seconds. The 37 with unique core Zeek matches fell 5.833–14.103 seconds after the network sensor's opening timestamp. Windows RDP showed another narrow distribution. All 16 Security Type 10 logons were 6.297–8.353 seconds after matching target eCAR connections, with a median of 7.724 seconds.
- [distribution_texture] Some Linux sessions change working directories repeatedly between routine diagnostics whose arguments are already absolute. On MAIL-CLIN-01, syslog.log lines 162, 165, 168 and 171 show the same user and pts/2 cycling through /home/deploy, /srv/app, /tmp and /home/admin between 15:16:52.354111Z and 15:17:00.375470Z. Similar patterns appear on the production database server, proxy and file server.
- [environment_or_collection_plausibility] On both Macs, eCAR attributes creation and deletion of an endpoint-inventory plist to the same root /bin/sh process object over five hours apart. Both native execs show one shell-image argument and no TTY. Three separate launchd activations run between those file operations on each host. A shell could stay open for later removal, but the repetition across both hosts looks templated.

## Evidence For Real

- Windows Sysmon distinguishes process instances from reused or pre-window numeric PIDs. On WS-AJOHNSON-01, Sysmon records 30296 and 30300 describe dllhost.exe PID 5124 using one GUID, matching Security records 129948 and 129950. Its svchost.exe parent carries a DCOM launch command line, and the two source timestamps show small, distinct offsets. System images generally have stable hashes by build, with independently represented hash sets for builds 19041, 22621, 17763 and 20348.
- Windows roles have distinct activity. Domain controllers show machine-account network logons and many Kerberos tickets, FILE-SRV-01 carries share and object-access auditing, and workstations show screen unlocks and application processes under explorer.exe. DC-01 Event 1102 at 18:42:26.1488535Z has the Eventlog provider, LogFileCleared user data, and record number 1 after the Security channel reset.
- MAC-MROSS-01 uses Terminal and /usr/bin/login. MAC-MROSS-02 uses iTerm's server and shell launcher. Incoming SSH on Mac 02 shows PID 224 successively execing launch and SSH images before an authenticated shell runs under audit session 100004. The reverse SSH session has a distinct auth method and tuple.
- Linux service profiles vary by role. FILE-LNX-01 carries Samba and Samba-audit traffic, the mail servers carry Postfix queue and Dovecot or SMTP events, and Linux workstations show desktop and network-management daemons. On APP-INT-01 the same sshd PID carries connection, authentication and PAM session open, followed by logind and a matching eCAR SSH login.

## Detailed Analysis

### Windows process creation and session lifecycles

I parsed all 10 Windows Security and Sysmon file pairs, comprising 18,020 Security and 11,805 Sysmon events. I matched creation events by host, PID, case-insensitive full executable path and time within five seconds. All 1,048 Sysmon Event 1 records matched a Security 4688 record, and 1,030 also matched an eCAR process creation under the same test. Every paired parent PID agreed. I checked Sysmon references against visible creation and termination boundaries for the exact GUID, including the source and target of Event 10. No checked relationship fell more than one second outside a visible lifetime boundary. PIDs or GUIDs without a visible boundary remained open for the collection window.

The Security 4624 population contains 435 Type 5, 404 Type 3, 16 Type 10, 14 Type 2, seven Type 7 and two Type 9 successes. Seven unlock records appear on four workstations. I found no non-unlock 4624 success timestamped after a 4634 for the same non-built-in logon ID. The observed desktop startup sequence from smss.exe through winlogon.exe, userinit.exe and explorer.exe appears on both servers and workstations alongside role-specific service starts.

RDP ordering is internally coherent, with a notably narrow time distribution. I matched all Type 10 records by destination host and inbound eCAR tuple after normalizing IPv4-mapped IPv6 addresses. On DC-02, Security record 25378885 logged 10.10.1.35:50229 at 13:48:29.8988257Z, 6.297 seconds after eCAR line 718. On MAIL-FIN-01, record 1449829 logged 10.10.1.31:62167 at 17:59:08.4738166Z, 8.353 seconds after eCAR line 860. The 16 matches cover five target hosts. Standardized clients or interactive credential entry can account for individual delays. Their concentration within roughly two seconds across the population suggests a common delay profile.

### Linux authentication, administration and host texture

I paired accepted SSH events against the same target's inbound eCAR TCP/22 connections using the remote IP and source port. For the 37 public-key events also visible in core Zeek, I required one possible full-tuple match within five seconds of the endpoint connect. For example, LOG-MON-01 syslog.log line 109 records acceptance at 14:53:31.271892Z, 5.833 seconds after Zeek UID C1NCy2FfSllSXbvq7J6 opened. The same log's connection message at line 108 was only 0.401 seconds before acceptance. Across all 46 public-key cases, the same-PID native connection-to-accept interval ranged from 0.401 to 11.506 seconds, with a median of 5.952 seconds. The slow center of the distribution is visible within the SSH log itself.

APP-INT-01 lines 111–114 show PID 3409226 logging the connection from 10.10.1.42:49188 at 15:01:35.930123Z, public-key acceptance at 15:01:40.910373Z, PAM session open at 15:01:41.026031Z, and logind session 187 at 15:01:41.666643Z. APP-INT-01 eCAR line 214 describes the same tuple and SSH login at 15:01:41.975Z. The timing distribution appears unusual across the fleet, while the individual lifecycles are coherent.

I counted 108 sudo command records, comprising 61 exact command strings. Several generic diagnostics recur across four or five hosts and three or four users. That fits standardized operations. The rapidly changing working directories on one terminal provide the more discriminating detail. For example, DB-PROD-01 shows lina.nguyen on pts/5 using /home/ops, /home/admin, /tmp and /etc in its first four sudo commands. Role-specific histories and service-daemon output provide counterevidence. Ten Linux hosts each show 36 sysstat cron records across six hours on their ten-minute schedules with subsecond delays. Common cron configuration explains that cadence, so I gave it little verdict weight.

### macOS source semantics, clocks and lifecycles

I read both ES streams, both Unified Log streams, both eCAR streams and the available extended shell histories. The ES records declare schema_version=1 and message version=11. I converted the wall strings to integer microseconds and subtracted the Mach value divided by 24. On MAC-MROSS-01, all 164 ES and three Unified Log records reduce exactly to 2026-10-21T12:16:08.599319Z. On MAC-MROSS-02, all 185 ES and two Unified Log records reduce exactly to 2026-10-06T12:58:21.625101Z. For example, on Mac 01 the first ES row has time 2026-11-02T13:00:26.430242000Z and mach_time=24946987942152. The loginwindow row has time 2026-11-02 13:02:49.143751+0000 and machTimestamp=24950413066368. Both yield the same anchor and zero remainder. The discriminating detail is the identical microsecond discretization of the monotonic counters on both hosts and in two export formats. The files establish the discretization more clearly than they establish its cause.

For the first inter-Mac SSH session, zeek-core/conn.json records 10.10.1.41:58356 to 10.10.1.42:22 at epoch 1793629466.771185. The receiver's Unified Log accepts keyboard-interactive authentication at 14:24:32.785824Z. ES line 64 records /bin/zsh at 14:24:32.952836Z under PID 230, audit session 100004 and PID version 6473297. The same lifetime appears across eCAR lines 234–236 with a stable process object ID through the image transition. On the reverse session, Unified Log reports public-key acceptance at 16:02:07.079572Z on Mac 01, and ES line 107 shows PID 49193 execing /bin/zsh at 16:02:07.266207Z. The two sources and eCAR support distinct transport, authentication and process stages. ES audit session IDs, POSIX session IDs and normalized eCAR logon IDs carry distinct meanings in these records.

On Mac 01, ES lines 90–92 show VS Code PID 32785 creating and closing .review-notes.md.c54432f5.tmp and then renaming the file. eCAR lines 391–394 use one object ID for the temporary filename and the rename to review-notes.md. After a later file replacement, eCAR line 614 assigns the same destination path a different object ID. This preserves the difference between a file identity and its name.

The inventory job is a lower-confidence anomaly. Mac 01 eCAR lines 69 and 753 place plist creation and deletion at 13:21:47.359Z and 18:40:53.514Z under one PID 31082 process object. Mac 02 lines 42 and 589 place the same two actions at 13:23:13.926Z and 18:42:30.311Z under one PID 89632 process object. The intervals are 5 h 19 m 6.155 s and 5 h 19 m 16.385 s. On Mac 01, the ES activation at 13:31:23.851023Z identifies the inventory label in xpcproxy, followed by /usr/bin/sw_vers and process exit. Mac 02 shows the same activation pattern at 13:43:05.340748Z. These observations establish job activations and later file removal. Registration and unload times remain unresolved. A retained shell could explain the timing, so this is a plausibility issue.

The AppleSystemPolicy Unified Log record on Mac 01 at 15:42:09.009673Z says policy would disallow MeetingAssist PID 47104. I found no matching successful exec or child effects that would contradict the message. The Unified Log projection and selected ES event classes limit stronger conclusions about the policy lifecycle.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| distribution_texture | macOS ES and Unified Log | 354 records on two hosts | High. Every monotonic value falls on a microsecond grid whose exact wall-to-Mach transform is shared across two export formats. |
| distribution_texture | Linux syslog, eCAR and core Zeek | 46 public-key logons on eight receivers, including 37 Zeek confirmations | High. Delays concentrate around 9–10 seconds from transport and around 6 seconds within native SSH logs. |
| distribution_texture | Windows Security and eCAR | 16 RDP logons on five target hosts | Medium. Same-tuple transport-to-logon delays stay inside a 2.056-second band. |
| distribution_texture | Linux syslog | Multiple administrative users and server roles | Medium. Working directories repeatedly change on one terminal in diagnostic bursts using absolute paths. |
| environment_or_collection_plausibility | macOS eCAR and ES | Endpoint-inventory files on both Macs | Low. One minimally described root shell owns file creation and removal over the same five-hour interval on each host. Managed orchestration could explain it. |

## Realism Score by Category

- **Field format accuracy:** 9 — File identities, process GUIDs, Windows channel metadata and Mac audit identity fields behave coherently in the examined records.
- **Temporal patterns:** 5 — Mac timestamp precision and SSH and RDP delay distributions are unusually uniform.
- **Cross-source correlation:** 9 — Checked process identity, transport tuples and session ordering remain coherent across sources.
- **Behavioral realism:** 7 — Role-specific activity coexists with reusable-looking working-directory and diagnostic patterns.
- **Environmental consistency:** 8 — Endpoint telemetry reflects distinct platforms and roles, with a narrow anomaly in dual-Mac inventory process attribution.

## Recommendations

- If this were synthetic, preserve observable native Mach tick precision or identify reconstructed counters when rebasing timestamps. Keep per-source timestamp precision visible in the exports.
- Model connection, authentication and session setup latency separately. Validate public-key SSH and RDP timing by host and client to represent routinely fast connections and plausible slower cases.
- Keep each shell's working directory stable until an observed or modeled directory change. Preserve role-specific choices in repeated diagnostics.
- Tie inventory file actors to the process lifetimes that create or remove the file. Preserve distinct timestamps for file creation, activation, process exit, unload and deletion.
