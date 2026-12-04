# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 87  
**Synthetic-Confidence Score:** 76

## Executive Summary

The telemetry supported a credible hunt across Windows, Linux, macOS, and the network, with substantive joins through socket tuples, logon IDs, and process identities. Several timing and host-behavior patterns favor synthetic generation, especially submicrosecond repetition in macOS process timestamps and nearly identical durations for two separate RDP transports. I found no decisive contradiction in the sampled process and authentication lifecycles.

## Evidence For Synthetic

- [distribution_texture] Three bursts of distinct macOS fork events preserve the same fractional second to within a microsecond. In `MAC-MROSS-01/macos_endpoint_security.ndjson`, the forks at 13:48:41.198588334, 13:49:08.198588166, 13:49:43.198588671, and 13:50:02.198588398 have four different child PIDs and a fractional-time spread of 505 ns. Its 14:37:50, 14:38:28, and 14:38:57 forks do the same within 614 ns. On `MAC-MROSS-02`, the 15:30:55, 15:31:17, and 15:31:58 forks repeat within 496 ns. Integer-second scheduling or a timestamp transformation could produce each burst. Repetition on both endpoints increases its weight.
- [distribution_texture] `zeek-core/conn.json` lines 6829 and 8035 show two successful TCP/3389 transports from `10.10.1.99` to `10.10.1.35` on different source ports, 56032 and 42493. The initial connection and later reconnect have wire durations of 1192.106991 s and 1192.107087 s, a 96 µs difference. Packet and byte counts vary substantially. The associated Windows disconnects also fall about 1191.30 s after the respective connection starts. A shared timeout can explain similar durations. The submillisecond match at a non-round duration is unusual and this was the only repeated millisecond duration among the 14 successful RDP records longer than 10 s across the three sensors.
- [distribution_texture] Sysmon Event 10 shows the same `msiexec.exe` → `services.exe` relationship on all ten Windows endpoints. Each host uses exactly one source ProcessGUID and one target ProcessGUID for the entire set of those records. Nine hosts record the relationship over spans from roughly 1 h 24 min to 5 h 16 min. DC-01 alone records 15 accesses from the same source GUID, from 13:22:43.435 to 18:38:42.895. Both DCs exhibit over five hours of recurring access by one installer process instance. A common deployment could produce some overlap, while the repeated lifecycle shape across DCs, mail, file, and workstation roles increases the weight.
- [distribution_texture] Ten Linux endpoints each contributed exactly 36 `sysstat` jobs over the six-hour sample and exactly four normalized process observations per job. A ten-minute CRON schedule explains the job count. The additional fingerprint is the common shape of the process intervals across unlike hosts: 360 linked shell-to-helper creates appear 61–350 ms apart, and all 360 helper lifetimes fall between 1.052 and 2.431 s. This was secondary evidence because uniform deployment and the same lightweight workload can account for much of it.
- [environment_or_collection_plausibility] The Linux syslogs repeatedly report active `snapd-desktop-integration` tasks on hosts whose traffic and services suggest server roles. There are 14 matching rows on FILE-LNX-01, 11 on WEB-EXT-01, 10 on LOG-MON-01, and five on PROXY-01. FILE-LNX-01 line 115 records a completed integration task at 14:02:49.328. A shared Ubuntu image is plausible. The recurring desktop workload across the public web, file, monitoring, and proxy roles adds modest weight to the other baseline regularities.

## Evidence For Real

- Native and normalized endpoint records and Zeek establish both Mac-to-Mac SSH sessions. The tuple, auth method, remote shell, UID change, and exit order tell a consistent story for forward keyboard-interactive and reverse public-key authentication.
- On WS-AJOHNSON-01, the first RDP transport ends around the native disconnect, and the reconnect keeps logon ID `0x26fcbb3`. The same logon ID subsequently identifies the interactive token in Security and Sysmon. A separate Type 9 logon later distinguishes the local `aisha.johnson` principal from the outbound `marcus.chen` principal in normalized telemetry.
- FILE-LNX-01 offers credible native Linux corroboration across several distinct sessions. At 14:02:29.556, `sshd` accepts Priya Patel's public key on source port 65123, PAM opens the session using UID 3843, and logind records session 263. Zeek shows TCP opening seven seconds earlier on that exact tuple. A later password acceptance for Marcus Chen and repeated public-key sessions have separate tuples and PIDs.
- Ordinary and security-relevant observations coexist. The perimeter ASA recorded 456 explicit ACL-deny messages that could be parsed as TCP/UDP five-tuples. Within two seconds, 453 of those tuples had a Zeek record, all in `S0`. The sample also has proxy tunnels and software traffic, SMB file activity, varied connection close states, failed logons, and DHCP observations.
- Positive macOS file evidence includes VS Code creating temporary files, closing them after modification, and renaming them to the intended document path. For example, on MAC-MROSS-01 at 15:40:43.810–15:40:43.954 the created temporary file and subsequent rename share inode 4398046511106. The normalized file sequence corroborates this path under the same editor PID.

## Detailed Analysis

### Scope and method

I worked from the 117 supplied files. Endpoint coverage consists of 23 hosts with normalized eCAR telemetry, ten with Windows Security and Sysmon XML, eleven with Linux syslog, and two with macOS Endpoint Security and Unified Log exports. I counted 38,225 eCAR records, 17,390 Windows Security records, 11,454 Sysmon records, and 23,841 connections across Zeek core, DB, and DMZ sensors. Other sources include ASA, Snort, web and proxy access logs, protocol companions, and shell history. The working window is 13:00–19:00 UTC on 2026-11-02. Hostnames in citations are shortened by dropping the recorded `.meridianhcs.local` suffix.

Address and service activity imply a client group on `10.10.1.x`, directory and internal service hosts on `10.10.2.x`, edge proxy and web hosts on `10.10.3.x`, and a database host on `10.10.4.x`. Ten distinct human-style names appear in the eCAR principal field, in addition to service and machine identities. Host placement and role were inferred from the observed records. The supplied macOS process and application paths support platform-specific analysis. The exact macOS build was unverified.

### macOS network, execution, and identity pivots

On MAC-MROSS-01, native Endpoint Security reports UID 501 executing the Homebrew curl binary at 13:48:41.210 with a local destination named `connector-check.sh`. The eCAR client flow for PID 33968 identifies source port 53811, which matches proxy access line 664. The proxy returned HTTP 200 and 3,535 bytes for that script at 13:48:44, and eCAR shows the local file creation at 13:48:45.081. Endpoint Security shows Bash invoking the same local script at 13:49:08.207 as UID 501. This establishes a download and later shell invocation. The records do not establish that the later security-policy denial for `MeetingAssist` at 15:42:09.010 relates to that script. The denial establishes a blocked attempt for PID 47104. The two eCAR observations of creation and deletion of the inventory LaunchDaemon plist on each Mac establish file operations. The records I sampled leave registration and activation unverified.

For forward SSH, `zeek-core/conn.json` line 2472 records UID `CMpBIF5TXpAordeenzf`, source `10.10.1.41:49432`, destination `10.10.1.42:22`, started at 14:24:24.204. The receiving Mac's Unified Log shows keyboard-interactive/PAM acceptance at 14:24:36.539. The Endpoint Security chain on that host moves from privileged `sshd-session` to UID 501 and `zsh` PID 244 at 14:24:36.633. The sender's normalized flow attributes the tuple to native SSH client PID 38272. For the return SSH session, line 6837 records UID `CE24N6RHLxB6L2ip4z` starting at 16:02:00.182 from `10.10.1.42:63944`. MAC-MROSS-01 reports public-key acceptance for the local name at 16:02:08.567 and executes the remote shell under UID 501 at 16:02:08.675. This shows two authenticated sessions and local user privilege boundaries. It leaves the public key's enrollment and the operator's identity open.

### Windows interactive session, privilege and domain pivots

WS-AJOHNSON-01 Security record ID 130561 is a Type 10 login at 16:01:24.744 and records `10.10.1.99:56032`. Zeek shows transport established at 16:01:18.098. Security 4779 for `RDP-Tcp#3` records a disconnect at 16:21:09.396 and 4778 records a reconnect at 16:45:04.454 under the same logon ID. The reconnect transport starts at 16:44:58.760 on source port 42493. The evidence shows final logoff for that ID at 18:55:01.099, which permits processes in the same session between disconnect and reconnect.

Security 4688 record 130736 and Sysmon Event 1 record 31190 identify PID 6048, `ms-index-service.exe`, at 16:45:04. The Security record indicates high integrity. Sysmon Event 10 shows the same process GUID accessing LSASS at 16:45:07.797 with `GrantedAccess=0x1FFFFF`, followed by Event 8 at 16:45:07.938 and process exit around 16:45:17. This is a defensible credential-access lead. Successful acquisition or reuse of credentials requires separate evidence.

DC-01 shows a Type 3 Kerberos logon for the same account from `10.10.1.35` at 17:00:10.914, followed by a `PSEXESVC` install at 17:00:12.860 under the same DC-side logon ID `0x558f1a0`. Sysmon shows the corresponding service binary written at 17:00:12.554 and executed under `services.exe` as SYSTEM at 17:00:13.206. Nearby Zeek SMB and RPC traffic supports the path. The DC later shows creation of `svc_dirsync` at 17:15:06.189 and addition to Domain Admins at 17:15:11.004. Those changes have SYSTEM as the recorded subject. Temporal proximity alone leaves human attribution open.

### What the controls showed

For all ten Windows hosts I checked same-host, same-ProcessGUID references in the selected Sysmon access, network, image-load, file, registry, and DNS events against visible process lifetimes. The comparison at whole-second precision found no early or late references for visible lifecycle bounds. I also checked Zeek protocol references by sensor and UID. The matched DNS, HTTP, TLS, SMB, SMTP, and file records agreed with each matched connection's endpoint tuple wherever the protocol event includes it, and the timestamps fell inside the corresponding connection interval. One SMB mapping in the core capture had no connection summary. A connection can remain open beyond the capture or a summary can be lost, so that isolated record had no bearing on the score.

Systematic Linux clock or collection offsets can explain some apparent subsecond inter-source inversions. For example, the LOG-MON-01 eCAR CRON shell create timestamp precedes the same-PID syslog CMD message on all 36 matched jobs by 0.468–0.972 s, while the same comparisons on APP-INT-01 and FILE-LNX-01 run in the other direction. I treated these as timestamp-provenance and delivery uncertainty. The primary authenticity indicators depend on within-source patterns, independent of any global alignment assumption.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Why it affected the score |
|---|---|---|---|
| `distribution_texture` | macOS Endpoint Security | Three command bursts across both Macs | Distinct forks separated by tens of seconds retain the same fractional wall-clock phase within 0.7 µs. |
| `distribution_texture` | Zeek connection and Windows RDP session telemetry | One initial/reconnect pair with independent network tuples | Wire durations differ by 96 µs at a non-round interval even as the payload and packet counts change. |
| `distribution_texture` | Windows Sysmon ProcessAccess | All ten hosts, nine with spans over an hour | The same image-to-image access relationship recurs per host using only one source and target instance across unlike roles. |
| `distribution_texture` | Linux syslog and normalized process telemetry | 360 CRON jobs on ten hosts | A realistic schedule explains frequency. The narrow common process timings add secondary evidence. |
| `environment_or_collection_plausibility` | Linux syslog | Web, proxy, monitoring, file, and other service hosts | Repeated desktop integration tasks appear on diverse service roles. Common images remain a viable explanation. |

## Realism Score by Category

- **Field format accuracy:** 9 — Native source fields supported the tested joins, including Windows logon IDs, Mac audit-token identities, and network tuples.
- **Temporal patterns:** 6 — Most lifecycles align, with measurable fine-grained timing repetition in selected macOS and RDP records.
- **Cross-source correlation:** 9 — The sampled network, endpoint, and auth relationships were coherent across Windows, Linux, and macOS.
- **Behavioral realism:** 7 — The suspicious activity is actionable for investigations, while parts of the Windows and Linux background show repeated lifecycle shapes.
- **Environmental consistency:** 8 — The service roles and subnet usage are coherent. Recurring desktop integration on several infrastructure hosts makes the OS profiles slightly less convincing.

## Recommendations

- If synthetic, introduce independent subsecond variation into macOS process timing for commands with whole-second history timestamps. Preserve the fork, exec, and exit order and reconcile the machine-clock timestamps with those events.
- If synthetic, give each RDP reconnect its own interaction period and wire close timing while keeping the established session identity and matching endpoint disconnect. If a policy controls both durations, make the timeout visible and account for jitter in both records.
- If synthetic, vary Windows Installer process lifetimes and access frequency with the work carried out on each host. Keep ProcessGUID continuity tied to each actual process instance.
- If synthetic, keep legitimate CRON schedules and let the observed subprocess delays reflect per-host load and job behavior. Align desktop-integration workloads with the installed software on each depicted role.
