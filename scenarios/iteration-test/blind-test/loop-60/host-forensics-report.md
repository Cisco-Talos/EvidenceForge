# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 88  
**Synthetic-Confidence Score:** 75

## Executive Summary

The strongest synthetic indicators are repeated submicrosecond phases in macOS shell forks, unusually synchronized Linux SSH session closures, and Postfix worker identities that persist across hours and service ports. Windows process identities, RDP disconnect and logoff sequences, macOS SSH provenance, and macOS file identity are internally coherent, which lowers the synthetic-confidence score.

## Evidence For Synthetic

- [distribution_texture] Three groups of distinct macOS shell forks repeat the same fraction of a second within 0.62 μs, despite irregular 19–41 second gaps. On MAC-MROSS-01, Endpoint Security rows 35, 38, 41, and 44 place four separate child PIDs at fractions ranging from `.198588166` to `.198588671`. The same phase pattern appears in raw `mach_time`, in a second group on that host, and on MAC-MROSS-02.
- [distribution_texture] Eighteen of 34 Linux SSH sessions with both an accepted authentication and a same-PID PAM close end in the first two minutes of an hour. Twenty-one end in the first five minutes. The 34 pairs span eight hosts, and the closes cluster across simultaneous sessions with different start times, elapsed durations, accounts, and server roles.
- [environment_or_collection_plausibility] Both Linux mail servers report a single `postfix/smtpd` PID for all visible inbound SMTP connections over several hours. MAIL-EDGE-01 uses 2278153 for 37 connections over 5 h 42 min. MAIL-CLIN-01 uses 692061 for 15 over 4 h 55 min. Matching Zeek records place the same reported worker on traffic to ports 25 and 587. Both hosts have spans of roughly 45 minutes between matched connections assigned to the worker. Worker pooling, frontend configuration, and field rewriting are possible collection explanations.

## Evidence For Real

- Windows process creation agrees across native and normalized evidence. Of 893 eCAR `PROCESS/CREATE` rows across ten Windows hosts, 891 have a Sysmon Event 1 with the same host, PID, and case-insensitive image path. The two exceptions are independently visible in Security 4688. A concrete match on WS-EBROOKS-01 joins Security 4688 record 949145, Sysmon 1 record 359541, and eCAR row 6 on `conhost.exe` PID 4204 and parent `csrss.exe` PID 3316.
- The Windows remote-session evidence distinguishes the TCP connection, remote interactive logon, disconnect, reconnection, and final logoff. Nine visible Type 10 starts have matching Zeek `SF` transport and follow through to Security 4634 on the same LUID. On WS-AJOHNSON-01, two Security 4778 reconnects reuse the Windows LUID and have separate incoming transport tuples.
- The Macs have distinct terminal process trees and boot context. MAC-MROSS-01 uses Terminal, while MAC-MROSS-02 uses iTerm2 and a user-local iTermServer before `login` and `zsh`. On both, the Endpoint Security process identity reflects a continuing PID and start time across exec transitions, while eCAR uses a continuing process object ID.
- Linux roles differ both in daemon telemetry and shell history. FILE-LNX-01 has Samba and Samba audit records, DB-PROD-01 has multipath and database-client activity, and WS-LNGUYEN-01 has GNOME session evidence and a developer tool mix. The key fingerprint visible for Marcus Chen on APP-INT-01 and MAIL-EDGE-01 agrees with the shared source address, which is plausible reuse of one client's key across destinations.

## Detailed Analysis

### Scope and method

The packet contains ten Windows hosts with Security, Sysmon and eCAR, eleven Linux hosts with syslog and eCAR, and two Macs with Endpoint Security, Unified Log, zsh history and eCAR. A subset of Linux hosts includes bash history. I used the November 2, 2026 interval around 13:00–19:00 UTC and compared event identity and timing within the visible files. XML references below use `EventRecordID`. NDJSON, JSON and syslog references use one-based line numbers. I treated export records as observations and allowed for source-specific collection latency, pre-window state and incomplete source coverage.

### macOS process, file and SSH evidence

The Endpoint Security exports contain 160 and 175 rows, respectively, with `schema_version=1`, `version=11`, and notification actions. Exec records include ARM64 CPU type. I could infer the export schema and platform from these fields, while the installed macOS product release remains unverified. Unified Log supplies a handful of specific observations. Shell history timestamps are floor-to-second command records, and eCAR carries its own normalized identities.

The repeated fork timing appears at both timestamp levels:

| Host | Endpoint Security rows | Fork wall-clock times UTC | Fractional spread |
|---|---|---|---:|
| MAC-MROSS-01 | 35, 38, 41, 44 | 13:48:41.198588334, 13:49:08.198588166, 13:49:43.198588671, 13:50:02.198588398 | 0.505 μs |
| MAC-MROSS-01 | 53, 56, 59 | 14:37:50.487145122, 14:38:28.487145404, 14:38:57.487145736 | 0.614 μs |
| MAC-MROSS-02 | 80, 83, 86 | 15:30:55.965208104, 15:31:17.965208469, 15:31:58.965208600 | 0.496 μs |

The first two rows in the first group differ by 647,999,995 monotonic ticks, five ticks from exactly 27 seconds at the approximately 24 MHz rate observed on the host. The respective children have different PIDs and their `start_time` values retain the shared phase at microsecond precision. Their corresponding extended history lines record the same whole seconds. The repetition is consistent with anchoring multiple second-resolution commands to one high-resolution phase. Whole-second history entries by themselves would be ordinary. Scheduled or instrumented input could also synchronize commands, but the phase stability over distinct, irregular commands is difficult to reconcile with routine shell and process scheduling.

MAC-MROSS-01 Endpoint Security rows 1–7, at 13:07:32 UTC, show PID 29954 move from a forked `launchd` image through `xpcproxy` into Terminal. PID 29955 goes through `login`. PID 29956 then becomes `zsh`. The local user session uses `auid=501`, `asid=100002`. At 16:02:07.723229 the host's Unified Log shows an incoming SSH public-key acceptance from `10.10.1.42:54363`. Endpoint Security rows 101–115 show the remote `sshd-session` and descendant shell under `asid=100003`, including terminal exits. The eCAR login and logout at rows 339 and 369 retain one normalized logon ID, `0x899ea1b`. Zeek core `conn.json` row 6608, UID `CATzheADOc0q7ebIUI`, sees the correct tuple open at 16:02:01.612428. The transport, authentication, shell, and logout sequence fits the respective source semantics.

File activity has concrete identity continuity. MAC-MROSS-01 Endpoint Security rows 86–88 show VS Code create, modify and rename a temporary file at 15:40:43 UTC. Later closes under `review-notes.md` keep device 16777240 and inode 4398046511704. An earlier file at that path had inode 4398046511455 and was unlinked. The Unified Log policy message at 15:42:09.009673 names MeetingAssist and PID 47104. The visible Endpoint Security and eCAR process records contain no execution or child attribution for that PID. Separately, the eCAR create and delete of the inventory LaunchDaemon plist on each Mac establish file activity. Registration, activation and unload remain unestablished.

### Linux authentication, workload and service PIDs

I matched accepted `sshd` messages and `pam_unix(sshd:session)` close messages by host and daemon-child PID. The first-two-minute clustering includes parallel sessions within and across roles. On DB-PROD-01, PIDs 1390196 and 1392056 start at 15:10:24.664855 and 15:27:52.878107. They end at 16:00:36.267604 and 16:00:39.014822. On WEB-EXT-01, PIDs 3084334 and 3084673 start at 17:20:11.166479 and 17:23:32.455249 and end at 18:00:20.671972 and 18:00:59.493247. Their eCAR session closes preserve the clustering. A centrally scheduled operator workflow or time policy could concentrate closes, and the evidence here is descriptive. The repeated wall-clock concentration amid diverse session lengths matters more than the volume of authentication events.

The underlying SSH sequences are generally plausible. APP-INT-01 syslog rows 160–163 tie an inbound tuple from `10.10.1.41:49975` to `sshd` PID 3424545, accepted authentication, PAM open and logind session 378. The corresponding eCAR FLOW at 17:02:18.299 precedes authentication at 17:02:33.717387, and the eCAR session logout at 17:11:00.991 is near the PAM close at 17:11:01.382478. Two Linux laptops show GNOME, package, hardware and network services. The recurring sysstat CRON on ten hosts runs every ten minutes at a host-specific minute phase and is compatible with a managed schedule.

The SMTP process reuse is less convincing. MAIL-EDGE-01 syslog rows 125 and 168 report PID 2278153 for two inbound connections at 13:53:14.854342 and 14:38:29.064118. Zeek core `conn.json` rows 1541 and 2819 show a port 25 connection ending at 13:53:18.363628 and a port 587 connection starting at 14:38:29.422964. MAIL-CLIN-01 exhibits the same worker identity pattern with different PID and volume. Long worker survival and shared service identity remain possible under custom settings, a fronting relay or anonymization. Stable PIDs for the queue manager and other long-lived daemons are expected.

### Windows process and logon lifecycles

I parsed both XML channels across all ten Windows hosts and checked Sysmon dependencies with a visible same-GUID creation or termination. None of the tested dependent rows occurred before the matching create or after the matching terminate. The WS-EBROOKS-01 `conhost.exe` retains its Sysmon ProcessGuid from Event 1 record 359541 at 13:01:52.7171048 to Event 5 record 359542 at 13:02:44.1987766. Its eCAR object ID likewise persists from row 6 to row 7. Workstation trees have browser, Office, and updater activity. WS-MCHEN-01 has repeated Explorer-to-RDP client and PowerShell-to-SSH relationships. Server process trees lean toward WMI, service hosts and scheduled-task hosts. Multiple Windows build families are visible in executable version fields, whose values describe file versions.

Across all ten Security exports there are 392 Type 5 service logons, 378 Type 3 network logons, nine Type 10 remote interactive, eight Type 2 interactive, four Type 7 unlocks, and two Type 9 new-credentials logons. For 375 Type 3 sessions with an observed 4624 and 4634 join, the median is approximately 10.94 seconds, with some sessions lasting hours. RDP LUID `0x26fcbc9` on WS-AJOHNSON-01 starts at 16:01:25.9446474 and is disconnected at 16:04:56.7958030. It reconnects at 16:20:25.9658203 and 16:45:04.5726846, after fresh eCAR inbound flows with source ports 45623 and 48946. Security 4634 at 18:55:02.8625114 closes that LUID. A disconnected desktop session can retain its LUID after the TCP transport closes. The DC-01 Security record-ID reset aligns with Event 1102 at 18:42:22.4126098, which can appear in a combined view of pre-clear and post-clear records.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | macOS Endpoint Security and zsh history | Three fork groups across both Macs | High. Distinct process births repeat a submicrosecond phase across irregular intervals in both wall-clock and monotonic timestamps. |
| `distribution_texture` | Linux syslog and normalized session evidence | 34 closed SSH sessions across eight hosts | Moderate to high. Eighteen closes concentrate in the first two minutes of the hour despite different starts and session lengths. |
| `environment_or_collection_plausibility` | Linux Postfix syslog and Zeek connections | Both mail hosts and 52 matched inbound connections | Moderate. Each source assigns one smtpd PID to traffic spanning two ports and hours of observation, with long idle gaps between matches. |

## Realism Score by Category

- **Field format accuracy:** 9 — Source-specific Windows, Linux and macOS records are structurally plausible, with process and file identity fields carrying useful distinctions.
- **Temporal patterns:** 5 — The Mac shell-fork phases and cross-host Linux SSH close clustering are the strongest deviations.
- **Cross-source correlation:** 9 — Process, RDP and SSH joins respect the visible source semantics and preserve key identifiers.
- **Behavioral realism:** 7 — Workstation and server activity diverge credibly, while multi-host session closing shows unusually strong wall-clock concentration.
- **Environmental consistency:** 7 — Software and role placement mostly fit the hosts, while both Linux mail workers show unusual persistence and reuse across observed service ports.

## Recommendations

- If synthetic, preserve independent high-resolution timing for shell process births and use it consistently for the wall-clock, monotonic and process start fields. When a source supplies only whole seconds, retain that precision until a model supplies a defensible fractional time.
- If synthetic, derive Linux SSH session duration from the session's work and transport lifecycle. Use synchronized logoff times on hosts with an explicit shared operator workflow or policy.
- If synthetic, model SMTP worker allocation, idle retirement and per-service process identity. Carry the same observed worker identity through the worker's lifetime and the associated SMTP records.
