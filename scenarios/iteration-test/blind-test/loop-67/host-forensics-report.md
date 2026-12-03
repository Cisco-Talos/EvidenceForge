# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 90  
**Synthetic-Confidence Score:** 78

## Executive Summary

The strongest evidence comes from the timing of Linux SSH session closures, which collect just after hourly boundaries across eight servers despite varied authentication times. Windows process creation also shows an unusually consistent provider delay across ten computers, and both macOS Endpoint Security exports expose gapless counters and tightly reconstructed clocks. The process trees, authentication lifecycles and network joins are generally coherent across all three platforms.

## Evidence For Synthetic

- [distribution_texture] Linux `syslog.log` places 22 of 52 SSH PAM closures in minutes `:00` and `:01` across eight hosts. Restricting the count to connections with visible successful authentication and closure on the same host and sshd PID gives 20 of 44 in those two minutes, compared with 2 of 54 successful authentications. On APP-INT-01, five different PIDs close near the start of five consecutive hours. Their authentication times range from `:09` to `:46`. This clustering is compatible with a fleet-wide hourly policy, but the visible closure records have ordinary PAM session-close messages and the clustering crosses users, servers and session lengths.
- [distribution_texture] On all ten Windows computers, all 914 Sysmon Event 1 process creations joined to a Security 4688 by host, numeric PID and image, and the Security `TimeCreated` was **always** 35.8–651.6 ms later than Sysmon's process `UtcTime`. The median was 139.6 ms, with quartiles at 82.9 and 237.8 ms. A later Security write is individually consistent with provider latency. The common floor and sign across workstations, application servers and both domain controllers are the unusual part.
- [environment_or_collection_plausibility] In `macos_endpoint_security.ndjson`, MAC-MROSS-01 reports `global_seq_num` 0 through 162 and MAC-MROSS-02 reports 0 through 183, both without any gaps. These small streams cover roughly 5 hours 45 minutes apiece, include general process notifications and contain gaps of many minutes between activities. For example, on MAC-MROSS-01 adjacent global sequences 52–53 jump from 14:24:11.973940185 to 14:34:58.756412640 UTC. On both Macs, reconstructing the wall clock from a single anchor and each ES `mach_time` at 24 MHz stays within 41 ns throughout. Selective export with renumbering and rebasing would explain this appearance. The records give no provenance for the counters, so this carries less weight than the Linux distribution.

## Evidence For Real

- Windows process records contain consistent process identity and role-appropriate parents. DC-01 Sysmon record 3289195 attributes PID 3604 `WmiPrvSE.exe` to a SYSTEM `svchost.exe` lineage. Security 4688 record 28246203 and eCAR CREATE `588eda2a-9d22-4e1e-9172-f0f6bb8201cc` describe the same process. On the DC-01 export, Security 1102 at 18:42:20.7315712 starts at record ID 1, between pre-clear record 28260919 and a new 4689 at record 2.
- Linux SSH records show multiple authentication mechanisms, useful credential continuity and complete session chains. For example, the same RSA fingerprint is associated with aisha.johnson from 10.10.1.35 on MAIL-EDGE-01 at 13:12:12 and LOG-MON-01 at 13:50:53. APP-INT-01 separately shows password authentication, PAM opening and systemd-logind session ownership in the expected order.
- macOS Endpoint Security and eCAR show different local terminal trees and distinguish exec transitions from new PIDs. Both Macs show an inbound SSH flow, a Unified Log acceptance record, and an ES shell exec associated with a separate audit session. SSH account attribution, transport tuples and later close times agree within each visible session.
- Windows endpoint user activity is differentiated. Sysmon records 30471 and 525280 show Aisha Johnson's `explorer.exe` launching an RDP client and Marcus Chen's launching MMC, respectively. Marcus Chen's workstation also shows Postman, VS Code and Notepad++, while Evelyn Brooks's includes Outlook, Acrobat and a VPN client. Linux histories likewise show Lina Nguyen's developer activity (`git`, `vim`, `code`, Docker and npm) and Omar Haddad's database clients (`psql`, `mysql`).

## Detailed Analysis

### Scope and identity joins

I parsed the ten hosts with Windows Security and Sysmon XML, the eleven hosts with Linux syslog, and the two Macs with Unified Log and Endpoint Security JSON. I examined eCAR records on those hosts, shell histories where supplied, and Zeek connection records for matched session tuples. Dates and examples below are 2026-11-02 UTC unless stated otherwise. I joined Windows process observations by host, PID and case-folded image, selecting the nearest time, and checked lifecycle edges separately using Sysmon process GUIDs. Linux PAM/auth sequences were grouped by host and sshd PID. For macOS I used process audit tokens and execution transitions, then checked eCAR lifetimes by object UUID.

### Windows process and session behavior

WS-AJOHNSON-01 Sysmon Event 1 record 30471 describes `mstsc.exe` PID 5324, GUID `{fd907e59-9578-6ae8-5d00-0000f91316a5}`, under `explorer.exe`. The Sysmon process time is 13:51:52.212, eCAR CREATE `78a129b0-edcb-444e-a842-1cdea086c42c` is at 13:51:52.317, and Security 4688 record 130092 is at 13:51:52.3387918. On DC-01, Sysmon records 3289195 and 3289204 repeat the same four-hash tuple for `WmiPrvSE.exe` across different PIDs. Across the available Sysmon rows, I found no exact-GUID parent born after its child, termination preceding creation, or dependent Event 3/7/8/10/11/13/22 more than 100 ms outside a matching known lifetime edge. The close correspondence supports the records as forensic artifacts. It is the shape of the 4688 delay distribution that contributes to the synthetic score.

I counted 389 type 5 service logons, 354 type 3 network logons, 15 type 10 remote interactive logons, seven type 2 local interactive logons, five type 7 unlocks and two type 9 new-credentials logons in Security 4624. Among matched type 3 sessions, the median duration was 11.75 seconds, with a tail over three hours. The 15 matched type 10 sessions ranged from 14.9 minutes to 2.9 hours. On WS-EBROOKS-01, Security 4624 record 949506 is a type 7 unlock at 14:53:36.7984201, and the host shows both lock and unlock audit events in the window. On DC-01 the earlier 4688s still pair with post-clear 4689 records despite the record-number reset. Short observations at collection boundaries and unobserved boots carry no weight in the verdict.

For network corroboration, 7,441 Sysmon Event 3 records each had one eCAR FLOW candidate on the same endpoint and exact directional transport tuple. There was one disagreement between Sysmon `Initiated` and eCAR `direction`, a DC-01 UDP/88 connection to the same local IP at 17:02:07.7507787. Local traffic can have both initiator and receiver observations, so that row carries no synthetic weight.

### Linux SSH and background activity

APP-INT-01 sshd PID 3384855 records a connection from 10.10.1.21:60295 at 13:18:36.174511, accepts lina.nguyen at 13:18:44.903674 and opens PAM at 13:18:44.979510. Logind creates session 246 at 13:18:45.412194. PAM closes at 14:01:25.277774 and logind removes 246 at 14:01:25.707630. Across the 53 Linux SSH successes whose tuple I could match to an endpoint FLOW, the flow preceded acceptance by 4.93 to 13.88 seconds. The visible transport and PAM close edges generally differ by seconds.

The whole-hour pattern remains when removing closes with no visible authentication. On 14:00–14:01 alone, six servers close six successful sessions for four users whose acceptance times fall between 13:00 and 13:20. For example, FILE-LNX-01 PID 2768871 authenticates priya.patel at 13:00:10.037135 and closes at 14:00:52.738213. On WEB-EXT-01, PID 3041994 authenticates marcus.chen at 13:20:35.687153 and closes at 14:00:26.035839. At 15:00:29.833093 and 15:00:29.850953, PROXY-01 and APP-INT-01 close sessions for different users that began at 14:49:19 and 14:46:59. The repeated hour-boundary concentration has more diagnostic value than any single close.

Ten Linux hosts show the same ten-minute sysstat cron task, which is consistent with a common Debian-family package and scheduling policy. WEB-EXT-01 also has 725 UFW kernel messages with a monotonic uptime bracket and a wall-minus-uptime offset spanning approximately 0.24 seconds. Host-dependent traffic and maintenance are visible, including samba share closes on FILE-LNX-01 and `apt-daily.service` starting and deactivating around 17:10:35 on WEB-EXT-01. These facts support a coherent environment.

### macOS process, policy and SSH evidence

On MAC-MROSS-01, ES global sequence 6 at 13:07:32.930364775 shows PID 29956 exec from `login` into `zsh` with pidversion 2486911 changing to 2486912, audit session 100002, original parent 29955 and responsible PID 29954. On MAC-MROSS-02, sequences 8 and 9 track PID 88415 through `login`, iTerm's ShellLauncher and `zsh`, with eCAR process object `3c12aae8-7fe4-4e48-8489-151bfebadeb5` staying stable across the image transitions. On MAC-MROSS-01 the local zsh history starts with `id`, `sw_vers` and `uname` at 13:07:35, :37 and :38, consistent at whole-second resolution with ES sequences 8, 11 and 14. The exports identify ES message version 11 and include ARM64 exec-image fields. A precise installed macOS build was unavailable from the reviewed records, so I did not score a version-specific schema allegation.

For the MAC-MROSS-02 inbound SSH session, Zeek-core UID `CzW9XFJdXc5XMn68Ai` starts at 14:24:26.148355 on 10.10.1.41:59201 → 10.10.1.42:22. eCAR sees the incoming flow at 14:24:26.949, Unified Log PID 219 accepts keyboard-interactive/PAM at 14:24:33.539705, and ES sequence 63 shows PID 235 entering `zsh` in audit session 100003 at 14:24:33.669125946. The eCAR SSH LOGIN and LOGOUT share `logon_id=0x11f4930f`. Zeek ends at 14:34:58.486827, ES shows the shell exiting at 14:34:59.261097907, and eCAR closes the session at 14:35:09.840. The opposite-direction session on MAC-MROSS-01 follows the same ordering with public-key authentication and different source port and process identities.

MAC-MROSS-01 Unified Log records a kernel security-policy refusal for MeetingAssist PID 47104 at 15:42:09.009673. I found no ES fork target, exec target or eCAR process for that PID. Separately, eCAR records creation and deletion of the same endpoint-inventory LaunchDaemon plist by a stable shell process on each Mac. File records alone support those file transitions. The reviewed data supplies no separate observation of registration, activation or unloading of that job.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Linux SSH and PAM syslog | 20 of 44 matched sessions close in minutes `:00` or `:01` across eight Linux hosts | High. Closure concentration persists across accounts, start times and host roles. |
| `distribution_texture` | Windows Security and Sysmon | All 914 paired creations across ten Windows hosts | Moderate. One common bounded delay across roles and hours can reflect a shared timing model or collection behavior. |
| `environment_or_collection_plausibility` | macOS Endpoint Security | 347 records across two streams of about six hours each | Moderate. Gapless counters from zero and tick-precise clock mapping suggest exporter reconstruction. Export normalization remains a credible explanation. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows XML, ES notifications and RFC 5424-style syslog have credible field structure and identities.
- **Temporal patterns:** 6 — Linux PAM close times cluster at the hour, and Windows process timing shows a narrow shared provider offset.
- **Cross-source correlation:** 9 — Process identities, audit sessions, SSH tuples and endpoint lifecycle edges hold up across the samples and aggregate joins.
- **Behavioral realism:** 8 — Desktop software, Linux account activity and service noise differ credibly across roles, with reduced realism in SSH closure cadence.
- **Environmental consistency:** 8 — Host and service roles generally agree across sources, while the Mac capture metadata leaves uncertainty about how those streams were exported.

## Recommendations

- If this were synthetic, let Linux SSH closure times reflect per-session activity, explicit idle policy and logout behavior. Model an hourly cutoff only on hosts and sessions subject to that policy.
- If this were synthetic, sample Windows provider latency from observed per-channel and per-host timing, including variation around the lower bound, while preserving PID, GUID and lifetime consistency.
- If this were synthetic, retain native ES sequence numbers through filtering and identify any exporter reindexing or reconstructed clock in metadata. That would distinguish source observations from transformations applied during export.
