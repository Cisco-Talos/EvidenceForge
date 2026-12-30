# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic\
**Verdict Confidence:** 96\
**Synthetic-Confidence Score:** 78

## Executive Summary

Windows process identities, remote logons and Linux SSH evidence hold up well to reconstruction. I judge the slice likely synthetic primarily because both Macs repeat a highly specific timing pattern across shell commands and assign nearly consecutive thread IDs across hours of activity. Linux working directories and workstation software choices add weaker support. I found no decisive instance of a visible child predating its identified parent.

## Evidence For Synthetic

- [distribution_texture] In `macos_endpoint_security.ndjson`, 10 of 56 zsh forks fall into three groups with identical fractional seconds through six decimal places within each group. MAC-MROSS-01 lines 35, 38, 41 and 44 repeat `.198588` over 81 seconds. Lines 53, 56 and 59 repeat `.487145`. MAC-MROSS-02 lines 86, 89 and 92 repeat `.965208`. The last three nanosecond digits vary.
- [distribution_texture] On both Macs, 87 of 89 processes with visible exec and exit records have an exit `thread.thread_id` exactly one higher than the final exec's. This includes a 33-minute SSH client on MAC-MROSS-02, lines 100 and 110, with IDs 27896 and 27897. Multiple other processes ran between these records.
- [distribution_texture] In 105 Linux `syslog.log` sudo command records with a PWD, all working directories come from seven paths. Of 84 successive pairs within the same parent shell, 72 change directories. The 34 paths under `/home` all refer to admin, deploy or ops, never the named invoking user.
- [environment_or_collection_plausibility] All six Windows workstations launch at least two of `vpnui.exe`, `PanGPA.exe` and `ZSATray.exe` in the visible six hours. Three launch all three. WS-SMARTINEZ-01 starts GlobalProtect at 15:07:09.675 and AnyConnect at 15:07:19.962, then launches GlobalProtect twice more. This broad overlap carries limited weight because shared deployment and migration are plausible.

## Evidence For Real

- WS-PPATEL-01 `windows_event_sysmon.xml` record 739650 at 13:10:02.602 identifies taskhostw.exe PID 5876, parent svchost.exe PID 5060. Security 4688 record 358248 uses 0x16f4 and 0x13c4. The same process in `ecar.json` lines 13 and 16 runs from 13:10:02.655 to 13:10:29.113. The records agree on identity despite distinct observation times.
- DC-01 `windows_event_security.xml` transitions from record 28260828 at 18:42:24.731 to 1102 record 1 at 18:42:25.060 and two 4689 records numbered 2 and 3. The log-clear event has a visible consequence for that channel's record sequence.
- DB-PROD-01 shows a sustained SSH session with consistent port, principal and shell parentage across Zeek, eCAR, sshd, PAM and logind. The same user's later session uses a different port and login session ID.
- MAC-MROSS-01 `macos_endpoint_security.ndjson` lines 88–90 show Code creating, closing and renaming a temporary file. Later closes on `review-notes.md` at lines 118 and 137 retain the replacement inode 4398046511704, distinct from the earlier unlinked file's inode 4398046511455.

## Detailed Analysis

### Scope and matching method

I examined 29,385 Windows Security and Sysmon records on ten hosts, 40,281 eCAR records across 23 hosts, 319 macOS Endpoint Security records, and selected unified logs, Linux syslog, shell histories and Zeek flows. Times are UTC on 2026-11-02. XML references use EventRecordID and JSON references use one-based line numbers. I compared only visible endpoints for lifecycle checks. A process or login crossing a collection boundary can legitimately have just one endpoint.

### Windows process and logon lifecycles

I converted Security hexadecimal PIDs to decimal and matched host and PID across process starts, checking for reuse in the Sysmon starts. All 986 shared Security 4688 and Sysmon 1 keys agree on image path ignoring case. The 978 keys also present in eCAR PROCESS/CREATE agree on path and parent PID across all three. Each of 274 host, path and version groups had one consistent Sysmon Hashes value, including groups with unavailable metadata. I found no parent start after child start in 275 visible Sysmon parent GUID joins, or child start after parent exit in 136 joins to visible parent terminations.

For example, WS-MCHEN-01 Sysmon records 525330–525332 show winlogon PID 7712 at 14:44:14.451, userinit 7724 at 14:44:15.508 and explorer 7732 at 14:44:15.785. Security 4624 record 949066 at 14:44:15.304 names caller 0x1e20 (7712), followed by userinit and explorer using LUID 0x5b24be3. This workstation also launches administrative MMC consoles and SSH, while WS-EBROOKS-01 shows Outlook, Zoom and Power BI.

The 786 successful logons comprise 383 network, 372 service, 13 remote interactive, 12 interactive, four unlock and two new-credentials logons. Matching 4634 by host, LUID and type yielded 376 network pairs with median duration 14.436 seconds and 13 remote interactive pairs with median 2,690.751 seconds. I excluded recurring built-in service identities and unlocks from that duration comparison. On WS-AJOHNSON-01 the lock at 18:20:13.047, type 7 at 18:34:37.144 and unlock at 18:34:37.643 refer to 0x26dae01.

### macOS clocks, threads and interactive use

The first matching group of forks from PID 29956 occurred at 13:48:41.198588334, 13:49:08.198588166, 13:49:43.198588671 and 13:50:02.198588398. The following execs run curl, bash, ls and id in that order, also represented in the user's zsh history. The second group runs bash and two cat commands. The other Mac's group runs dscl, find and du, separated by 22 and 41 seconds. Shell history has only whole-second resolution, so the precision finding rests on the Endpoint Security fork records alone. Independent command launches preserving the same microsecond across uneven intervals on two hosts suggest integer offsets from a common start time. Scripted input or timestamp reconstruction is possible.

For thread IDs, I paired exits to the last exec on the same host and PID, checking start time for reuse. The +1 pattern occurs in 42 of 43 pairs on MAC-MROSS-01 and 45 of 46 on MAC-MROSS-02. Both exceptions are sshd-session at +2. MAC-MROSS-01 uses only 102 distinct thread IDs between 73813 and 73925 while fork-child pidversions span 2486906 to 2526940. MAC-MROSS-02 uses 111 between 27813 and 27933 as fork-child pidversions span 6461515 to 6508803. On the second host, ssh PID 16099 runs from 15:54:02.827 to 16:27:37.164. An intervening ssh PID 17360 also has adjacent exec and exit IDs 27904 and 27905. The tight numbering and repeated pairing are difficult to reconcile with ordinary intervening system activity. An exporter remapping identifiers could account for some of this effect.

### Linux session and command context

Zeek core `conn.json` line 5886 reports 10.10.1.41:60294 to 10.10.4.10:22 at 15:29:08.865, UID Cx3MRM2og3AWZWxkHl. DB-PROD-01 eCAR line 302 sees the inbound flow at 15:29:09.329. Syslog lines 95–97 show sshd PID 1392202, public-key acceptance for maya.ross at 15:29:19.903 and PAM open at 15:29:20.071. eCAR lines 304–305 show login for session 403 at 15:29:20.075 followed by bash PID 1392234 under that sshd. Syslog line 123 closes PAM at 16:28:15.320 and eCAR line 366 logs out at 16:28:15.369. A later connection uses port 61593 and session 505.

For sudo, I joined host and sudo PID to eCAR PROCESS/CREATE and grouped by parent actor UUID. Each of 21 parent groups retained a consistent TTY. Across them, PWD counts were /srv/app 20, /var/log 19, /etc 18, /home/deploy 14, /tmp 14, /home/admin 13 and /home/ops 7. For example, DB-PROD-01 syslog lines 9 and 13 move from /home/deploy to /srv/app for grep and iostat under lina.nguyen's bash PID 1372815, session 277. PROXY-01 shows marcus.chen using /home/ops, /home/deploy, /etc and /srv/app on pts/2 from 13:04 to 13:42. Directory changes are legitimate shell built-ins. The unusual feature is the combination of frequent changes and the same small set of generic paths across unrelated machines and tasks.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| distribution_texture | macOS Endpoint Security | 10 of 56 zsh forks in three groups on two hosts | Strong. Uneven whole-second intervals preserve the fractional microsecond. |
| distribution_texture | macOS Endpoint Security | 87 of 89 exec/exit pairs | Strong. Consecutive thread IDs persist even for long-running clients. |
| distribution_texture | Linux syslog and eCAR | 105 sudo PWD records across 11 hosts | Moderate. Seven paths and frequent changes within individual shells. |
| environment_or_collection_plausibility | Windows Sysmon | Six workstations | Low. Multiple access clients recur across the fleet. |

## Realism Score by Category

- **Field format accuracy:** 9 — Source-specific PID encodings, GUID links and macOS audit tokens are internally coherent.
- **Temporal patterns:** 6 — Session durations vary plausibly, but multiple shell command groups preserve the same fractional microsecond.
- **Cross-source correlation:** 9 — Visible Windows parentage and sampled SSH flow, authentication and session transitions agree.
- **Behavioral realism:** 6 — Distinct user tools are visible, with frequent directory changes drawn from a very small common set.
- **Environmental consistency:** 7 — Host roles are discernible. The recurring access-client overlap and dense Mac thread numbering weaken the impression of independent endpoints.

## Recommendations

If this were synthetic, I would make the following changes.

- Model shell input and process launch timing separately. Check the distribution of fractional seconds across commands launched by a single shell.
- Allocate thread identities according to process and thread lifetimes, including unrelated activity between visible records. Validate short utilities and long SSH sessions separately.
- Carry the shell's working directory forward until the task implies a change. Choose home and project paths from the current account and host.
- Tie client launches to software inventories and deployment state. Where several clients coexist, model which ones start in each session.
