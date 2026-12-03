# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 89  
**Synthetic-Confidence Score:** 78

## Executive Summary

The strongest authenticity issue is a Mac shell-history duration field that reads zero for every entry on both endpoints, including interactive SSH clients independently observed for nine to sixteen minutes. Windows and Linux authentication records show bounded timing patterns that add weight, while coherent process ancestry, file identity, application roles and transport correlation support the possibility of a collected and transformed production excerpt.

## Evidence For Synthetic

- [contract_gap] All 42 entries in the two `zsh_history/maya.ross.zsh_history` files have zero in the extended-history elapsed-seconds field. Exact argument-vector matches at the recorded start second link three interactive SSH entries to Endpoint Security (ES) process lifetimes of 648.762, 536.969 and 970.890 seconds. For two entries, Zeek also records established connections lasting 635.378 and 958.885 seconds. The same zero appears for other commands measured above one second, including a 14.610-second client process from the local shell on MAC-MROSS-01. The evidence establishes a duration-representation inconsistency. A collector or sanitizer that zeroed this field remains a credible explanation.
- [distribution_texture] The Windows Security Type 3 logon-duration tail is sharply bounded on the busiest hosts. Of 340 host-and-LogonId pairs on DC-01, DC-02 and FILE-SRV-01, 339 ended within 31 seconds of 4624, including all 140 DC-01 sessions and all 61 FILE-SRV-01 sessions. DC-02 has one 5,787.859-second exception. The paired workstation sessions reach approximately 59 seconds, with a separate long example on WS-PPATEL-01. This looks like distinct bounded duration pools. Very short transactions and common service behavior make this a statistical clue.
- [distribution_texture] Across ten Windows hosts, all 893 matched Security 4688 provider timestamps follow the corresponding Sysmon 1 embedded `UtcTime` by 36.414–640.793 ms. The low end of the delay is similar for every host, from 36.414 ms on WS-AJOHNSON-01 to 41.152 ms on DC-01. Channel-specific timestamping can produce a consistent direction. The shared lower edge and spread across both busy servers and workstations add modest evidence of a common timing rule.
- [weak_signal] Linux SSH authentication-to-PAM-open times are tightly bounded among 46 sessions with both start and close, from 47.025 to 177.784 ms across eight hosts. Forty-four of those session lengths are in the 512.930–3,576.470 second band, with one 28.950-second and one 13,307.380-second session on APP-INT-01. Common software and an administrative workflow can produce similar delays. This is supplementary evidence only.

## Evidence For Real

- Windows process identity is coherent across the supplied channels. Of 895 Sysmon process creates, 893 match Security 4688 and 885 match normalized eCAR `PROCESS/CREATE` on host, PID, full path and a two-second window. Parent PID agrees in every respective matched set. Sysmon process GUIDs used in process and child evidence respect observed creation and exit ordering at the available millisecond precision.
- The Windows workstation and server processes fit their visible roles. WS-EBROOKS-01's interactive chain goes from `smss.exe` through `winlogon.exe` and `userinit.exe` to `explorer.exe`, with later Explorer-spawned Outlook and Edge. The DCs show `services.exe` starting DFS replication and the file server has repeated share-level 5140 and detailed 5145 events. All six Windows workstations have both lock/unlock and Type 7 records. Repeated process hashes are stable per host and executable path/version in the Sysmon creates examined, and the server and workstation Windows binaries show distinct build groups where disclosed.
- Mac ES preserves fork, exec and exit relationships, including changes in audit state and the use of two different local terminal stacks. MAC-MROSS-01 also carries a Code editor temporary-file rename and subsequent close under the new path with the same device/inode, and its eCAR file object ID follows the rename.
- Linux SSH evidence includes 44 accepted public-key and nine accepted password records, with failed-password activity in several host exports. Repeated principal, originating address and algorithm combinations retain a stable key fingerprint across servers where observed. Process/session evidence joins to network observations, and UFW kernel uptime stamps on WEB-EXT-01 advance monotonically over 899 rows from 13:00:15 to 18:56:39. Human use also varies by role. The Linux developer workstation history emphasizes Git, editors and Docker, while the database workstation history includes MySQL and PostgreSQL clients.

## Detailed Analysis

### Scope and join criteria

The main visible window is 2026-11-02 13:00–19:00 UTC. The supplied host exports cover ten Windows endpoints, eleven Linux endpoints and two Mac endpoints, each with eCAR. This assessment uses local records only. Times below are UTC. A numeric PID by itself cannot resolve a process lifetime. Windows process joins use full image path and local time as well as PID, with GUID and parent PID checks after the join. Mac history joins use the actual argument array and recorded start second, then match exit using PID plus audit token PID version. Short collector delays, forwarder filtering and lifetimes crossing the window can explain unmatched records.

### Mac shell duration and platform behavior

| Host and history line | ES start and exit | Observed elapsed |
| --- | --- | ---: |
| MAC-MROSS-01, line 8, PID 38272 | 14:24:11.198302717 and 14:34:59.960736839, ES lines 57–58 | 648.762 s |
| MAC-MROSS-01, line 19, PID 60088 | 17:02:02.964537061 and 17:10:59.933723688, ES lines 134–135 | 536.969 s |
| MAC-MROSS-02, line 11, PID 17360 | 16:01:48.534008378 and 16:17:59.423670985, ES lines 100 and 104 | 970.890 s |
| MAC-MROSS-01, line 4, PID 33968 | 13:48:41.210264880 and 13:48:55.819900008, ES lines 39–40 | 14.610 s |

The SSH client entries were interactive, with no background marker or explicit detachment option in the history. On MAC-MROSS-01 the clients have parent PID 29956, the visible local Zsh, and share `/dev/ttys001`. The MAC-MROSS-02 client has local Zsh parent 88417 and `/dev/ttys000`. Independently, `zeek-core/conn.json` lines 2472 and 6837 show established SSH connections with the corresponding eCAR client FLOW source ports 49432 and 63944. The receiving Mac's Unified Log identifies accepted keyboard-interactive authentication for the first, and accepted public-key authentication for the second. This makes the many-minute process lifetimes attributable to those interactive commands even allowing for second rounding and different record clocks.

The receive-side lifecycle associated with port 63944 is coherent. On MAC-MROSS-01, ES lines 99–113 show launchd starting PID 49188, with successive images including the SSH helper and daemon. Unified Log records public-key acceptance at 16:02:08.566504. By the fork at 16:02:08.652126, the root parent is bound to audit user 501 and audit session 100004, then the user shell execs with effective UID 501 at 16:02:08.675459. The eCAR session uses a separate normalized `logon_id` of `0x899e979`, and eCAR login and logout share its session object and tuple. Across both Macs all 318 visible ES fork, exec and exit rows have eCAR counterparts on PID, path and time. Source timing offsets vary by host and cluster, consistent with a separate normalized sensor or collection path.

For filesystem evidence, MAC-MROSS-01 ES lines 96–98 show a Code editor temporary file created and modified, then renamed to `review-notes.md` at 15:40:43.953903. ES line 126 closes it at 16:20:22.450899, preserving device 16777240 and inode 4398046511106. The corresponding eCAR rename and close, lines 444 and 542, share object ID `777a76cf-63d8-5558-a901-378208713ca3`. Both Macs also record eCAR file creation and deletion for the endpoint-inventory launch plist. Those actions establish file activity. Separately, the observed launchd process chains establish execution of their recorded images, and assignment to a specific plist would require a direct job identity link. The AppleSystemPolicy message at 15:42:09.009673 on MAC-MROSS-01 is an explicit would-disallow decision for MeetingAssist PID 47104. The matching ES/eCAR evidence does not assert a successful exec of that PID. I found no verified native ES schema defect.

### Windows process and authentication lifecycles

At 13:07:20 on WS-EBROOKS-01, Security 4688 record 949140 creates PID `0xfcc` (`userinit.exe`) from `winlogon.exe` under target LogonId `0xa3fcf68`. Security record 949141 then creates PID `0xfe8` (`explorer.exe`) from that process. Sysmon records 359543 and 359544 carry the same IDs in decimal, link the exact userinit process GUID as Explorer's parent and keep the same user LogonId. eCAR lines 6 and 7 carry the corresponding creator relationship and eCAR line 10 subsequently terminates userinit. Lock record 949444, Type 7 record 949457 and unlock record 949458 later agree on the established workstation session.

Type 3 durations use paired Security 4624 and 4634 events for the same host, target LogonId and type. Examples include DC-01 records 28256576/28256578 at 1.310 seconds, FILE-SRV-01 records 271935/271943 at 28.648 seconds, and DC-02 records 25383031/25385493 at 5,787.859 seconds. Most Windows remote-interactive sessions last much longer than the network-authentication pairs. WS-AJOHNSON-01 records 130561/131228 span about 2 hours 54 minutes for Type 10 LogonId `0x26fcbb3`. DC-01 has an in-window Security 1102 at 18:42:26.6435322, with record ID 1 and later Security events continuing in the low record-ID range. This explains the channel record-number discontinuity. The supplied channels establish interactive session startup and observable software maintenance through process evidence, with boot timing outside the findings.

### Linux SSH, service roles and baseline

APP-INT-01 `syslog.log` lines 4–7 show PID 3379505 reporting a connection, accepted key, PAM session open and new logind session 148. The eCAR inbound FLOW at 13:02:18.746 uses the same `10.10.1.35:50169` to `10.10.2.30:22` tuple as Zeek UID `CXkOM6cWNK5epvnZHdf` at 13:02:16.598874. The eCAR login at 13:02:24.302 carries session 148. PAM closes at 14:00:44.591891 and the eCAR session logs out at 14:00:51.734, close to the Zeek interval endpoint. All 46 visible matched accept/open/close triplets follow that order locally. The separately observed boundary-only records were left out of duration calculations.

Mail syslogs contain Postfix and Dovecot, the Linux file server contains Samba and Samba audit rows, and desktop syslog shows NetworkManager, GNOME and related device services. Typical ten-minute sysstat cron runs recur with host-specific offsets and subsecond dispatch jitter. That cadence is normal for one shared package configuration and does not drive the assessment. The Bash histories use different program mixes, including distinctly different development and database workloads.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on synthetic-confidence score |
| --- | --- | --- | --- |
| `contract_gap` | macOS Zsh history, ES, eCAR, Zeek | Both Mac endpoints and all 42 history rows, with several timed process matches | High. The elapsed field is constant even where exact matching and transport evidence establish minute-scale execution. |
| `distribution_texture` | Windows Security 4624/4634 | Three server hosts and 340 pairs | Medium. The great majority cluster beneath a common threshold with a single long exception. |
| `distribution_texture` | Windows Security 4688 and Sysmon 1 | Ten hosts and 893 matched creates | Low to medium. The shared, one-sided delay band resembles a channel timing profile. |
| `weak_signal` | Linux SSH and PAM syslog | Eight hosts and 46 complete triplets | Low. Similar delays and duration bounds can also reflect software and usage conventions. |

## Realism Score by Category

- **Field format accuracy:** 8 — XML, structured syslog and ES/eCAR records are internally legible, while the native-looking Zsh duration field loses the observed distinctions.
- **Temporal patterns:** 6 — Source clocks and lifecycle ordering largely align, with compressed Windows session tails and zeroed Mac command durations.
- **Cross-source correlation:** 8 — Process, session, file and transport identity generally carries across sources, with a material exception in shell duration.
- **Behavioral realism:** 8 — Application use, service activity, interactive sessions and maintenance vary with host role.
- **Environmental consistency:** 8 — Host roles, platform-specific evidence and principal continuity are coherent within the supplied collection scope.

## Recommendations

- If this were synthetic, derive the Zsh extended-history elapsed field from the shell command's own lifetime and waiting behavior. Preserve elapsed whole seconds for long foreground commands, and label the field explicitly if it is suppressed in the exported data.
- If this were synthetic, model Windows Type 3 lifetimes using the conditions of the underlying protocol and session, including teardown, reuse, idle time and long-lived traffic. Recheck the duration tail separately on servers and workstations.
- If this were synthetic, calibrate Security/Sysmon timestamp differences against the timestamping basis of each channel and host load. Review whether the shared lower edge survives under multiple real source profiles.
- If this were synthetic, calibrate the Linux accept-to-PAM timing and session duration distribution independently across hosts and SSH session types using measured timestamps.
