# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 82  
**Synthetic-Confidence Score:** 71

## Executive Summary

The endpoint evidence supports realistic process, authentication, and file lifecycles across Windows, Linux, and macOS. The strongest clues are an exact power-of-two inode sequence in macOS file events, unusually constrained timing across independent Windows RDP sessions, and shared parameter patterns in Linux host firewall logs. The macOS filesystem evidence carries the most weight, while fleet configuration and export processing could account for some of the timing and background activity patterns.

## Evidence For Synthetic

- [distribution_texture] All five Endpoint Security CREATE events on MAC-MROSS-01 allocate a single uninterrupted series of inodes beginning at exactly 4,398,046,511,104 (2^42). The events range from 14:39:29 to 18:32:10 UTC. Sequential allocation is plausible, but the exact numeric boundary and uninterrupted allocation across several editing bursts resemble a counter scoped to the exported events.
- [environment_or_collection_plausibility] Both Macs use one device number for all regular filesystem objects represented in Endpoint Security. On MAC-MROSS-01 st_dev is 2876 for Apple's /sbin/launchd, the root directory, application executables, and user documents. On MAC-MROSS-02 it is 692 even for a helper under the user's Library and Apple's binaries. Both separately identify the TTY device. A stock modern Mac's system and writable data volumes ordinarily have distinct device identities, although the export could have remapped them.
- [distribution_texture] All 16 Windows Security 4624 type 10 authentications occurred 7.075–9.856 seconds after the corresponding Zeek TCP start, spanning five destination hosts and three clients, including a Linux endpoint. Preconfigured credentials or uniform automation could explain some similarity. The complete range is under three seconds for sessions with otherwise substantially variable durations.
- [distribution_texture] WEB-EXT-01 reports 688 blocked SYNs from ten addresses. Each of the four busiest sources, accounting for 585 records, has a fixed IP length and TTL pair. Every observed source draws its advertised TCP window from the same three values, 1024, 14600, and 65535. Variation of the window within sources whose other observed fingerprint fields stay fixed suggests a shared field pool. Scanner behavior or traffic replay remains plausible.
- [environment_or_collection_plausibility] The same snapd-desktop-integration.configure hook message appears on nine hosts, including public web, mail, file, and monitoring servers as well as Linux workstations. WEB-EXT-01 and MAIL-CLIN-01 each have four such entries. Shared software deployment is plausible, although the role spread and exact message repetition suggest a common maintenance pool.
- [weak_signal] All 349 Endpoint Security rows fit a fixed per-host 24 MHz wall time to Mach ticks mapping within one Mach tick (41.7 ns) of each stream's first-row mapping. All five Unified Log records fit the corresponding host mapping within one microsecond, consistent with their timestamp precision. An exporter can derive both values from the same clock, so this adds limited weight.

## Evidence For Real

- Every one of 1,048 Sysmon Event 1 records across ten Windows hosts joins to a Security 4688 by host, PID, and case-insensitive executable path within five seconds. Of those, 1,030 also have an eCAR PROCESS/CREATE match by host, PID, and path within ten seconds. I found no visible Sysmon child creation outside the recorded parent's lifetime and no Event 3, 10, or 22 reference outside the lifetime of a process with a visible corresponding boundary.
- Windows system service logons, workstation unlocks, network authentication, and RDP have distinct mixes and lifetimes. The endpoint application mix varies. WS-AJOHNSON-01 shows heavier PowerShell, SSH, and RDP use, while WS-EBROOKS-01 shows Outlook, Slack, browser, and sync clients.
- All 57 native SSH accepts in Linux syslog and macOS Unified Log have an earlier tuple-matched inbound eCAR FLOW and a later successful eCAR login for the same user. Forty-seven also join to successful Zeek TCP sessions. The tuple, role, and ordering checks held across both OS families.
- MAC-MROSS-01 preserves file identity across its observed edit sequence. At 15:40:43 UTC Code closes a temporary file and the subsequent rename preserves its inode. Later closes of the destination refer to that inode. At 17:53:15 UTC the next atomic replacement uses a new inode and Endpoint Security records the prior destination inode as the existing file.
- Every WEB-EXT-01 UFW drop joins to a Zeek DMZ record by IP addresses and ports. Each Zeek row shows one originator SYN, no response packets, conn_state=S0, and an originator IP byte count equal to UFW's IP length. The records support each other on the wire behavior represented by the endpoint.

## Detailed Analysis

All cited times are UTC on 2026-11-02. The supplied endpoints comprise ten Windows hosts with Security and Sysmon XML, eleven Linux hosts with syslog, and two macOS hosts with Endpoint Security and Unified Log exports. The macOS Endpoint Security message version field is 11. eCAR is present across all three OS families. The main observation window is approximately 13:00–19:00. I allowed for process and session state already present at the first record and state that persists beyond the last record.

### Windows process and session lifecycles

On WS-AJOHNSON-01, Sysmon Event 1 record 30296 describes PID 5124 (0x1404), dllhost.exe, with svchost.exe parent PID 4304 and native UtcTime 13:02:04.851. Security 4688 record 129948 has the same image, parent, PIDs, and SYSTEM context at 13:02:04.9737224. Its Sysmon Event 5 at 13:03:26.947 retains the same process GUID. Common image paths and versions have consistent Sysmon hash sets, for example all 83 observations of WmiPrvSE.exe version 10.0.20348.1.

Across Security 4624 I counted 435 type 5, 404 type 3, 16 type 10, 14 type 2, seven type 7, and two type 9 events. Network logons joined to logoff typically lasted seconds (median 11.1 seconds), while the 15 paired RDP sessions had a median duration of about 51 minutes. On WS-MCHEN-01 the type 7 event at 17:05:51.835 repeats the interactive logon ID 0x6ce84e9. The later type 2 logoff closes that session at 17:48:35.466.

The RDP joins used the source port after normalizing Security's IPv4-mapped IPv6 representation. FILE-SRV-01 Security record 272847 logs 10.10.1.35:62826 at 15:43:48.586. Matching Zeek connection CG7iI0AE8PjYMY412FL began 7.075 seconds earlier and lasted 3,349.731 seconds. On MAIL-FIN-01, Security record 1449829 logs 10.10.1.31:62167 at 17:59:08.474, 9.856 seconds after Zeek connection CxHkMvNCCR5wNCz7BB began. All 16 connections had earlier source and destination eCAR observations. The evidence supports the transport and logon ordering, while the limited range of opening-to-authentication delays is the statistical anomaly.

### Linux authentication and background work

APP-INT-01 syslog.log lines 111–114 carry the initial connection, public-key acceptance, PAM session open, and logind session creation for maya.ross from 10.10.1.42:49188. The same sshd PID 3409226 closes the session at 16:00:29.854865 and logind removes session 187 at 16:00:30.750282 (lines 143–144). Zeek core UID C9hm8QQF0W4mJUGmYhp has matching transport and APP-INT-01 eCAR line 297 records logout at 16:00:30.835.

Across the ten Linux hosts with CRON records I counted 360 identical sysstat job lines, 36 per host, split between minute phases :05 and :06. All are logged 40–354 ms after their scheduled minute. Several host roles have distinguishable background activity. DB-PROD-01 contains 85 multipathd rows, FILE-LNX-01 has 159 smbd and 149 smbd_audit rows, and MAIL-EDGE-01 has 74 Postfix smtpd and 72 qmgr rows. The scheduled sysstat job would be readily explained by fleet management. The recurrence of the same desktop-specific hook across dissimilar roles is the narrower concern.

WEB-EXT-01 syslog.log lines 1, 11, and 12 show 185.220.233.25 retaining TTL 117 and IP length 52 across different attempts. Across all 131 records from that source the window values split 48/51/32 among 1024/14600/65535. The first record matches Zeek DMZ UID CCmcfMCDz7kJtIpbt4. The matching UFW and Zeek lengths establish that the limited window vocabulary is visible in internally coherent packet records.

### macOS identity and file lifecycles

MAC-MROSS-02 Endpoint Security lines 50–57 track PID 224 from a launchd fork through successive images xpcproxy, sshd-keygen-wrapper, sshd, and sshd-session. The PID and process start time persist while image-specific pidversion values advance. A distinct child PID 225 returns an exit notification. Unified Log line 2 records SSH acceptance at 14:24:32.785824 for 10.10.1.41:58356, after inbound flow and before the remote shell exec at 14:24:32.952836 (Endpoint Security line 64). The audit identity changes independently of the normalized eCAR logon identifier. The zsh history records command input, with Endpoint Security supplying observed execution and exit evidence when present.

On MAC-MROSS-01, Endpoint Security lines 66, 68, 90, 143, and 153 show the consecutive inode sequence across five distinct file lifetimes, including a deleted file and three temporary files. The first entry is project-notes.md at 14:39:29.808867699 and the last is the temporary precursor to work-notes.md at 18:32:10.350172502. Rename and replacement records use the expected file identities. The concern is how those identities were allocated. The shared st_dev value on system and writable home paths is a separate qualification on using the fields as raw filesystem identifiers.

On both Macs, eCAR records creation and subsequent deletion of an inventory LaunchDaemon plist. Those fields substantiate file activity. Job registration, activation, and removal from launchd each require corresponding evidence. MAC-MROSS-01 Unified Log line 2 records a kernel AppleSystemPolicy message at 15:42:09.009673 saying policy would not allow PID 47104 for MeetingAssist. The observed records are compatible with a rejected execution attempt. A successful exec would require its own evidence.

## Synthetic Indicator Summary

| Category | Source family and scope | Effect on score |
| --- | --- | --- |
| distribution_texture | macOS Endpoint Security, all five CREATEs on MAC-MROSS-01 | High. A consecutive inode series beginning at an exact high power of two spans several hours of separate file lifetimes. |
| environment_or_collection_plausibility | macOS Endpoint Security, both hosts | Moderate. System-volume and writable data paths share device IDs in both exports. A device-ID remapping could explain this. |
| distribution_texture | Security, eCAR, Zeek, all 16 Windows type 10 sessions | Moderate. A narrow transport-to-authentication range holds across endpoints and client platforms. |
| distribution_texture | Linux kernel firewall syslog, 688 SYN drops on WEB-EXT-01 | Moderate. The same three-value TCP window pool appears across multiple distinct, stable length/TTL profiles. |
| environment_or_collection_plausibility | Linux syslog, nine hosts with the desktop integration hook | Low to moderate. The hook recurs across dissimilar server and workstation roles. |
| weak_signal | macOS Endpoint Security and Unified Log, both hosts | Low. Sub-precision agreement with a fixed clock mapping can arise in a common exporter. |

## Realism Score by Category

- **Field format accuracy:** 8 — Windows process fields and macOS event relationships are coherent, with macOS device identity the main uncertainty.
- **Temporal patterns:** 6 — Lifecycle durations vary plausibly, while the RDP opening-to-authentication interval is narrowly constrained across clients and servers.
- **Cross-source correlation:** 9 — Windows process, Unix SSH, and host-firewall evidence align on identity, ordering, and field meaning.
- **Behavioral realism:** 8 — Application use, server services, authentication methods, and editing lifecycles vary meaningfully. The shared scan window pool stands out.
- **Environmental consistency:** 7 — Host roles are distinguishable, though shared desktop hooks and flattened mount device identities warrant caution.

## Recommendations

- If this were synthetic, allocate file identities within a modeled volume that accounts for background file creation. Preserve identity through rename and use distinct device identities for macOS system, data, and TTY mounts.
- If this were synthetic, model RDP opening-to-authentication delay from the client and authentication path, including the timing of cached credentials and interactive input where relevant.
- If this were synthetic, derive host firewall IP length, TTL, TCP window, flags, and options together from a sender's packet profile. Preserve coherent packet accounting in the associated sensor record.
- If this were synthetic, attach desktop snap hooks to hosts that have the relevant package and use host-specific software inventories to drive maintenance logs.
