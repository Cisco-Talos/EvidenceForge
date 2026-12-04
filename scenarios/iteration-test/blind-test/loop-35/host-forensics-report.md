# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 87  
**Synthetic-Confidence Score:** 75

## Executive Summary

The strongest evidence is the combination of fleet-wide Windows process timestamp bounds, tightly bounded domain-controller network logons, a conspicuous sequence of macOS file identities, and internally awkward Linux package-maintenance messages. Process ancestry, remote-session ordering, and macOS file replacement are otherwise coherent. Collection or sanitization could account for individual patterns, so the verdict rests on their accumulation across distinct source families.

## Evidence For Synthetic

- [distribution_texture] Across the ten Windows Security/Sysmon host pairs, Sysmon Event 1 precedes the matching Security 4688 in all 927 matched process starts. The differences range from 35.2 to 641.8 ms, with a median of 133.0 ms and a minimum between 35 and 40 ms on each host. Matched exits in these channels show both orderings. A provider or export pipeline could introduce a consistent direction of delay. The shared floor and range are more diagnostic than the direction itself.
- [distribution_texture] All 276 one-to-one type 3 Security 4624/4634 pairs on DC-01 and DC-02 are between 1.59 and 30.15 seconds, across 17 principal names on each controller and 15 and 13 distinct initiating IPs respectively. The five-second bins below 30 seconds contain 47, 59, 50, 33, 39 and 46 pairs, with the two remaining pairs just above 30 seconds. A common short-lived transaction pattern is possible. The broad spread below a near-identical ceiling suggests an imposed duration range.
- [distribution_texture] On MAC-MROSS-01, the four new files represented by Endpoint Security create records occupy successive inode values beginning at exactly 2^42. The values run from 4398046511104 through 4398046511107 on device 2876, spanning over three hours and including named files and temporary atomic-save files. The exact numerical start and successive allocation suggest generated or remapped file identities.
- [contract_gap] In MAIL-CLIN-01 syslog, the same unattended-upgrade PID 40611 reports separate no-upgrade run IDs 644862 and 920550 only 0.635 seconds apart at 13:11:22.647450Z and 13:11:23.282072Z. On FILE-LNX-01, PID 21665 reports no upgradable packages at 13:06:42.186486Z and a man-db trigger for tzdata 0.919 seconds later. A wrapper or pending package work could explain an isolated sequence. The repeated pattern is more consistent with loosely coupled daemon message templates.
- [distribution_texture] Across 11 Linux syslogs, 101 of 109 sudo command records fall in the first two hours of the six-hour observation period, including 78 in the first hour. Nine exact command strings occur on four different hosts apiece. The strings include package inventory, systemd timer enumeration and identical diagnostic sampling arguments across different host roles. Shared administrative practices or the start of a shift reduce its weight.

## Evidence For Real

- The Windows records preserve ordinary parentage such as services.exe to svchost.exe, csrss.exe to conhost.exe, and svchost.exe to WmiPrvSE.exe. Workstations include browsers, updaters, endpoint tooling, Group Policy and search processes. DC-01 and DC-02 account for most observed Kerberos events, and FILE-SRV-01 has distinct share and object-access auditing.
- On APP-INT-01, the SSH session from 10.10.1.31:50990 has an established Zeek connection, a matching inbound eCAR FLOW, SSH acceptance and later PAM open under the same daemon PID, then PAM close within the transport lifetime.
- The Mac sessions distinguish stable process lifetime from evolving exec images. MAC-MROSS-01 uses Terminal and MAC-MROSS-02 uses iTerm2 with its own server and launcher. Both retain the Unix parent, responsible process, and audit session separately. The remote sessions distinguish the SSH supervisor from the user shell.
- MAC-MROSS-01 shows a realistic editor atomic save. A temporary file keeps inode 4398046511106 through close and rename, and a later close under the destination name retains the same inode. The next replacement names that inode as the existing destination and supplies a different source inode.

## Detailed Analysis

### Scope and method

I examined the endpoint JSON/XML, Linux syslogs and shell histories, and selected Zeek connection records for transport checks. Host names omit the common domain suffix. All times refer to November 2, 2026 UTC. The Windows channels, Linux daemon names and Ubuntu Jammy package-origin messages, and macOS process paths and Endpoint Security event envelopes establish platform scope. The macOS Endpoint Security message version is 11, and the records reviewed do not establish the exact OS release. I treated eCAR as normalized evidence and shell history as command-entry evidence. Unpaired starts and stops near the observation boundaries carry no negative weight.

### Windows process and session evidence

I joined Security Event 4688 to Sysmon Event 1 or eCAR PROCESS/CREATE on host, PID converted to the same base, normalized image path, and a ±2-second tolerance. There were 927 Sysmon joins and 920 eCAR joins among 931 Security rows. Matched creator PIDs agreed. On WS-MCHEN-01, Security EventRecordID 949055 records runas.exe PID 0x1d9c at 14:50:34.9094151Z with creator PID 0x1d48. Sysmon EventRecordID 525350 records the same process at 14:50:34.8652661Z under GUID {7b2a0e3f-a33a-6ae8-5000-001023302e26}. eCAR records the same process and parent at 14:50:34.984Z with process object ID b077484f-a1a6-4db1-9487-45aa6db2340e.

No Sysmon create preceded an observed creation of its exact parent GUID by more than 100 ms or followed an observed termination of that parent. ProcessAccess and CreateRemoteThread source and target GUIDs also agreed with observed PID and image values and stayed within their lifetimes where record pairs were present. Process-start hashes stayed consistent within each host for a given path and file version. The timing asymmetry is specific to process starts. Of 791 matched Security 4689/Sysmon 5 exits, 226 had a Security timestamp earlier than the Sysmon timestamp, compared with zero of 927 matched starts.

For durations I selected same-host target Logon IDs with exactly one type 3 4624 and its 4634. The DC-01 upper example is EventRecordIDs 28253190 and 28253206, 29.997 seconds apart. The DC-02 upper example is 25386432 and 25386452, 30.152 seconds apart. RDP sessions on the controllers last tens of minutes, and the workstation files contain type 7 unlocks and workstation lock and unlock audit events. This bounds the timing finding to network sessions on the DCs.

### Linux shell and authentication evidence

On APP-INT-01, Zeek UID C22KOcQy2Md2lw8BTU opens at 14:29:03.894374Z and an inbound eCAR FLOW at 14:29:05.098Z covers the same source tuple. Target syslog shows connection, acceptance and PAM open under sshd PID 3400627 at 14:29:07.365583Z, 14:29:12.645249Z and 14:29:12.747346Z respectively. PAM closes at 15:01:09.325087Z and the Zeek connection ends about 0.166 seconds later.

History exports carry role-dependent activity. DB-PROD-01 histories contain MySQL work, WEB-EXT-01 contains web service diagnostics, and workstation histories include development and container tooling. Package maintenance and sudo command cadence are weaker portions of that picture. The package messages cited above use a stable process identity with separate run IDs or adjacent outcomes that imply different package states. The recurring sudo command strings span endpoints, app hosts, mail hosts and monitoring infrastructure.

### macOS process, file, and policy evidence

At 13:07:32.811343Z, MAC-MROSS-01 ES shows launchd fork PID 25527, which progresses through xpcproxy and Terminal with the same process start time. The child chain reaches login and zsh, with audit UID 501 and audit session 100002 on the shell. On MAC-MROSS-02 the corresponding chain beginning at 13:12:07.845472Z includes iTerm2, its server, login, and ShellLauncher before zsh.

On MAC-MROSS-01, an inbound eCAR FLOW at 16:02:04.360Z precedes native launchd fork and the exec of sshd-session by PID 44182 at 16:02:07.278044Z. Unified Log records successful public-key authentication for the same PID and source tuple at 16:02:08.243284Z. The normalized eCAR exec timestamp follows the native auth timestamp, which is compatible with a reporting delay. MAC-MROSS-02 has a corresponding sequence at 14:24, with a different auth method and source tuple.

The create times behind the inode finding are 14:39:29.808867Z, 14:42:06.911806Z, 15:40:43.810295Z and 17:53:15.631033Z for project-notes.md, review-notes.md and two temporary saves. An exporter remapping inodes would reduce the weight of this finding. Separately, the AppleSystemPolicy message at 15:42:09.009673Z reports that policy would disallow MeetingAssist under PID 42008. I found no visible successful ES exec for that PID or matching eCAR process creation. The visible evidence supports a policy decision without establishing any ensuing launch.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
| --- | --- | --- | --- |
| distribution_texture | Windows Security and Sysmon | All ten paired Windows hosts, 927 starts | High. Every matched start has the same direction of delay and a tightly shared nonzero floor. |
| distribution_texture | Windows Security | 276 network session pairs across two DCs | Moderate to high. Many principals and initiating hosts share a broadly filled duration range with a sharp ceiling. |
| distribution_texture | macOS Endpoint Security | Four observed file creates on one Mac | Moderate. The exact power-of-two start and consecutive inode values are consistent with artificial allocation or remapping. |
| contract_gap | Linux syslog | Unattended-upgrade PIDs on two hosts | Moderate. Separate no-upgrade runs are exceptionally close, and a reported no-op borders immediate package-trigger activity. |
| distribution_texture | Linux syslog | 109 sudo events across 11 hosts | Low to moderate. Exact command recurrence and first-hour concentration reduce diversity across otherwise differentiated hosts. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows, Linux and macOS records are generally coherent for their stated sources.
- **Temporal patterns:** 6 — SSH timing is credible, while Windows process-start delays and DC type 3 lifetimes have unusually shared bounds.
- **Cross-source correlation:** 9 — Windows process identity and parentage, Linux SSH transport and auth, and macOS native-to-EDR process relationships agree where observed.
- **Behavioral realism:** 7 — User and application differences are visible, with repetitive portions of sudo and unattended maintenance activity.
- **Environmental consistency:** 8 — Domain controller, file, web, database, and workstation roles are recognizable, with some repeated operational behavior across unlike roles.

## Recommendations

- If synthetic, calibrate Sysmon and Security process-start offsets with provider-specific measurements under varying host load. Preserve each source's timestamp meaning.
- If synthetic, make DC type 3 lifetimes depend on protocol, initiating host, and activity through the session. Include a longer duration tail when those relationships support it.
- If synthetic, allocate file identities within a volume namespace shared by background file activity. Carry identity through rename and issue a new identity for a replacement file.
- If synthetic, render unattended-upgrade messages from a single invocation state and package outcome. Attribute deferred work to the process performing it, and vary sudo behavior by workload and operator role.
