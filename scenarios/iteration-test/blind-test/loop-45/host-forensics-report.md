# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 79

## Executive Summary

The host records preserve credible process, session, and file relationships across Windows, Linux, and macOS. The strongest synthetic evidence is in the recorded timestamps and identifiers. Both Macs show repeated microsecond-level fork timestamps across distinct processes and an exact wall-clock relationship in their machine-clock fields, while every matched Windows process creation has the same direction of inter-source delay.

## Evidence For Synthetic

- [distribution_texture] Distinct macOS forks recur at the same microsecond within the second. In MAC-MROSS-01 `macos_endpoint_security.ndjson` lines 36, 39, 42, and 45, child PIDs 33968, 34002, 34068, and 34098 have `start_time` values at 13:48:41.198588, 13:49:08.198588, 13:49:43.198588, and 13:50:02.198588 UTC. A second group on that host shares `.487145`, and three forks on MAC-MROSS-02 share `.965208`. Reuse is consistent with applying distinct whole-second offsets to one high-resolution timestamp.
- [distribution_texture] Across both Macs, all 349 ES `mach_time` and all five Unified Log `machTimestamp` values are divisible by 24. For each host, the wall-clock difference between any row and its first ES row equals the machine-clock difference divided by 24 ticks per microsecond, with zero residual at the stored precision. This is consistent with deriving both fields from a single microsecond-resolution time axis. An export that reconstructed or normalized timestamps could produce this artifact.
- [distribution_texture] All 1,048 Sysmon 1 records across 10 hosts had a same-host, same-image, same-PID Security 4688 within two seconds. For every pair, the Security `TimeCreated` was later than Sysmon `TimeCreated` by 35–649 ms. The strictly one-sided lag with a common lower edge appears throughout the different build and workload groups. A consistent host collector or provider delay could explain an ordering preference. The fleet-wide timing bounds drove this finding.
- [distribution_texture] MAC-MROSS-01 ES records report five created files at inodes 4,398,046,511,104 through 4,398,046,511,108, exactly `2^42` through `2^42+4`. Those creates span almost four hours and include named documents and temporary save files. The metadata looks like a dedicated sequence assigned to the surfaced file lifecycles. Scoped inode remapping during export or anonymization is another plausible explanation.
- [distribution_texture] All 297 paired type 3 logons on the domain controllers last 1.309–30.350 seconds across Kerberos, NTLM, machine accounts, and people. The duration histograms spread through that range and terminate near the same upper edge on both controllers. Short DC sessions are plausible given the role. The common cutoff across authentication packages and principals is the informative feature, especially beside the longer tail of type 3 sessions elsewhere in the Windows records.

## Evidence For Real

- Windows Sysmon process identities are stable across the process references tested. In 828 paired Sysmon 1/5 lifecycles, every exit followed creation and retained the image and PID under the same `ProcessGuid`. Populated hash sets for the tested common binaries stayed stable for a host and reported file version, with different versions visible across the fleet.
- Windows desktop unlocks reuse the relevant interactive identity. On WS-AJOHNSON-01, Security records 130146, 130205, and 130206 show lock, type 7 logon, and unlock for `aisha.johnson` and `TargetLogonId=0x25d3b2c`. The 4800 and 4801 records agree on `SessionId=2`. Type 2, 3, 5, 7, 9, and 10 events are visible across the Windows collection, including failed interactive, network, and batch attempts.
- The Linux logs distinguish server and desktop workloads. MAIL-EDGE-01 syslog includes Postfix SMTP, queue management and delivery records, and Dovecot. FILE-LNX-01 has 159 `smbd` and 149 `smbd_audit` records. The Linux workstations surface NetworkManager and other desktop services. History entries further differentiate APP-INT-01 container tooling from DB-PROD-01 database clients and administrative work.
- macOS tracks fork, successive executable images, audit identity, and responsible process distinctly in the observed local terminal and SSH trees. The VS Code save and replacement traces on MAC-MROSS-01 also carry coherent file identity through temporary-file creation and rename.
- All 55 Linux SSH accept records and both macOS native SSH accept records have matching inbound eCAR flow and successful SSH session evidence. The two Mac-to-Mac SSH directions also agree with Zeek on addresses and source ports. The matching transport, auth, and process records support the sequence of the observed activities.

## Detailed Analysis

### Scope and method

I parsed Windows Security and Sysmon XML for 10 hosts, Linux syslog for 11 hosts, and the two Macs' Endpoint Security and Unified Log NDJSON. I grouped normalized eCAR records on all 23 hosts by process and session identity, checked shell-history timestamps and executable names, and used Zeek connection rows for selected SSH and RDP tuple checks. Timestamps below are UTC on 2026-11-02 unless otherwise stated. Native Windows process versions separate `10.0.20348.1`, `10.0.17763.1`, `10.0.19041.1`, and `10.0.22621.1` groups. The Macs declare ES message version 11 and export schema version 1. The exact macOS product build remains unconfirmed. I evaluated only lifecycle transitions evidenced in the visible window.

### Windows process trees and timing

I joined Sysmon 1 and Security 4688 on host, numeric PID, case-insensitive full image path, and a two-second tolerance. I also joined eCAR PROCESS/CREATE with the same keys and obtained 1,030 matches. On DC-01, Sysmon record 3288907 identifies PID 3292 running `conhost.exe` at 13:00:03.089738. Security 4688 record 28245268 identifies the same process at 13:00:03.198781. eCAR records its creation at 13:00:03.128 under object `bd050ddf-8d43-4849-8494-3eb77a7be245`. Across all ten hosts the Windows source timestamps showed the one-sided separation described above. The median Security-minus-Sysmon delay by host varied from 115 to 164 ms. The lower edge stayed between 35 and 45 ms across hosts.

Common associations include `services.exe` starting `svchost.exe`, `csrss.exe` starting `conhost.exe`, and `winlogon.exe` starting `userinit.exe` before `explorer.exe`. The observed Sysmon create/exit pairs and other references had consistent identities. I examined populated hashes separately from the `-` placeholder. The latter occurs for multiple unrelated images and conveys no binary identity. eCAR actor references with visible process boundaries showed no case in which the actor appeared more than one second before its creation or after its termination.

### Windows session lifecycle

I paired 4624 with 4634 by host, `TargetLogonId`, and `TargetUserSid`. The DC-01 type 3 durations were 1.309–30.350 s (165 pairs), and DC-02 durations were 1.819–30.041 s (132 pairs). This includes 215 Kerberos and 82 NTLM pairs. For a short human-account example, DC-01 records 28256866 and 28256870 bound a 1.309 s NTLM session for `priya.patel`. Records 28250256 and 28250277 bound a 30.350 s Kerberos session for `WS-MCHEN-01$`. Other hosts show a longer right tail. The maximum paired type 3 duration is 8,271.588 s on FILE-SRV-01 and 7,640.255 s on WS-AJOHNSON-01. The distinction could reflect short-lived DC authentication work and persistent resources on other servers. Shared timing bounds across both controllers still resemble an assigned duration range.

The two DCs also show 273 type 5 records, all using the three well-known System, Local Service, and Network Service SID/LUID combinations. Those combinations can refer to long-lived token contexts. I found no basis to interpret each of those records as a unique new session that requires a separate 4634. The fall in DC-01 Security record numbering at 18:42:26.1488535 is at event 1102, an audit-log clearing record, and carries no independent authenticity weight.

### Linux host activity and SSH

On APP-INT-01, syslog lines 111–113 and 143 show the connection from `10.10.1.42:49188`, accepted authentication, PAM open, and PAM close for the same sshd PID 3409226. The times are 15:01:35.930123, 15:01:40.910373, 15:01:41.026031, and 16:00:29.854865. eCAR lines 213 and 214 give the matching inbound flow and session login. Zeek core line 5308 reports the matching tuple and an `SF` connection lasting 3,535.832 s. In the full Linux SSH join, auth-to-eCAR-login offsets varied in sign and by host, while inbound FLOW was earlier than accepted auth in all 55 cases. That is consistent with independent endpoint rendering times and viable visible transport order.

Ten Linux hosts each log 36 copies of the same `debian-sa1` cron job over the six-hour window. The job runs every ten minutes, at minute 5 or 6 modulo ten by host, within 40–354 ms after the minute across the ten files. This regularity has a straightforward managed-fleet explanation and gets little weight in the verdict. As a counterpoint, WEB-EXT-01's 688 kernel log records with embedded uptime imply an epoch varying over approximately 0.239 s. The Linux fields therefore preserve a wall/monotonic residual absent from both Mac export pairs.

### macOS process identity, clocks, and file state

MAC-MROSS-01 ES lines 3–8 show launchd's child PID 29954 executing first `xpcproxy` and then Terminal at a fixed process start time, with PID version changing at each exec. Terminal forks PID 29955, which execs `login`. Its child PID 29956 then execs `zsh` and retains Terminal's PID as the responsible process. MAC-MROSS-02 instead records iTerm, its server helper, `login`, and ShellLauncher before `zsh`. Within each host I found no case where an observed process's PID and PID version pair acquired a second start time.

For the time texture check I grouped the ES fork child `start_time` values by their six-digit fraction. MAC-MROSS-01 had 46 fork rows and 41 distinct fractions, including a group of four and a group of three. MAC-MROSS-02 had 57 rows and 55 distinct fractions, including a third group of three. The latter group occurs at 15:30:55.965208, 15:31:17.965208, and 15:31:58.965208 on lines 99, 102, and 105. These are separate forks seconds apart, each supported by its own PID and exec transition. The corresponding shell-history entries contain timestamp seconds that agree with the executions. The repeated microsecond phase specifically concerns the reported start clock and can coexist with accurate command-level ordering.

For the machine clock check I compared each combined ES and Unified Log series with the first ES timestamp from the same host. On MAC-MROSS-01, the first ES row at 13:00:26.430242 has `mach_time=24946987942152`, and Unified Log line 1 at 13:02:49.143751 has `machTimestamp=24950413066368`. The arithmetic is exact at 24 ticks per microsecond. Every other row on both Macs follows the same per-host conversion. This is a finding about reported clock texture, independent of any assumption about mandatory native field names.

The file save evidence shows good identity handling apart from the tight inode allocation. For example, ES lines 90–92 show creation of a temporary document at 15:40:43.810295, modified close, and rename to `review-notes.md`, preserving inode 4,398,046,511,106. Lines 120 and 138 retain that inode for later closes under the destination name. ES line 145 identifies that inode as the existing destination for replacement by inode 4,398,046,511,107. eCAR lines 391–394 and 611–614 likewise preserve each source file's object ID through rename.

### macOS authentication, policy, and launch boundaries

On MAC-MROSS-02 the matching SSH eCAR inbound flow starts at 14:24:27.358. Unified Log PID 224 (`sshd-session`) records accepted auth at 14:24:32.785824 for `10.10.1.41:58356`. ES fork evidence moves into audit user 501 and ASID 100004 before the remote shell is visible. eCAR records successful session login at 14:24:33.816 and logout at 14:35:10.609 under the separate normalized ID `0x138a4fd9`. Zeek core line 2773 identifies UID `C7Ymi5A20VZeWAGaX`, with an `SF` transport lasting 632.232 s. On MAC-MROSS-01 the reverse direction matches source port 64841, with eCAR inbound FLOW at 16:02:03.441, native accepted auth at 16:02:07.079572, and eCAR session login at 16:02:08.648. The reverse Zeek connection is UID `CnYGCuRzGGUhGredaHH`.

MAC-MROSS-01 Unified Log line 2 at 15:42:09.009673 reports a security-policy refusal for MeetingAssist PID 47104. I found no matching ES fork or exec, or eCAR process creation for that PID and image. The visible record supports a policy refusal and supplies no basis to infer execution. On both Macs eCAR records create and delete observations for the same LaunchDaemon plist path over five hours apart. These records establish file activity. Registration, execution and unloading remain unestablished. The available ES and Unified Log subsets do not establish an audit subscription for every operation eCAR can report.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Why it affected the score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS ES fork metadata | Three groups on two Macs | Several distinct high-resolution starts preserve exactly the same phase over whole-second offsets. |
| `distribution_texture` | macOS ES and Unified Log | 354 rows across two hosts | All reported raw machine-clock values lie on the same 24-tick grid as the serialized UTC values. |
| `distribution_texture` | Windows Security and Sysmon | 1,048 process pairs across 10 hosts | Every matched Security record trails Sysmon with the same bounded direction of delay. |
| `distribution_texture` | macOS ES file metadata | Five creates across approximately four hours on MAC-MROSS-01 | File identifiers occupy five consecutive slots starting exactly at `2^42`. |
| `distribution_texture` | Windows Security authentication | 297 paired type 3 sessions on two DCs | Two controllers exhibit a shared upper duration edge across Kerberos, NTLM, and varied principals. |

## Realism Score by Category

- **Field format accuracy:** 8 — The observed identifiers and source layouts are coherent. The Mac clock fields exhibit a precision artifact.
- **Temporal patterns:** 5 — Verified SSH ordering and plausible background tasks coexist with repeated high-resolution phases and bounded Windows delays.
- **Cross-source correlation:** 9 — The tested normal process, SSH, and file joins retain stable identities and credible lifecycle order.
- **Behavioral realism:** 8 — Workload-specific user and service activity is visible across workstations and servers.
- **Environmental consistency:** 8 — Host roles, Windows build groups, macOS terminal choices, and observed service placement are largely credible.

## Recommendations

- If synthetic, capture or model wall time and monotonic time from the same event with native precision and independent sampling error. Preserve realistic differences between the ES and Unified Log clock representations. Assign separate subsecond start phases to distinct forks.
- If synthetic, model Windows provider latencies by channel, build, and local workload. Validate the resulting `TimeCreated` differences for a sampled process family on real hosts so the same minimum delay does not appear across the fleet.
- If synthetic, allocate file identities within a modeled volume that accounts for intervening filesystem activity. Preserve the inode across a rename and allocate a new one for replacement.
- If synthetic, derive DC network-logon lifetimes from the underlying resource and client behavior. Include a per-workload tail where sustained authentication or resource use supports it.
