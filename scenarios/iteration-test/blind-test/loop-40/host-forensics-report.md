# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 92  
**Synthetic-Confidence Score:** 78

## Executive Summary

The strongest sign of reconstruction is in the two macOS exports, where the Endpoint Security and Unified Log tick counters agree exactly with microsecond wall time in all 354 records, and several clusters of independent shell forks repeat the same microsecond within the second. Windows and Linux process, authentication, and network correlations generally work, so the verdict rests primarily on timestamp provenance and a smaller set of source-specific patterns.

## Evidence For Synthetic

- [distribution_texture] Every macOS Endpoint Security `mach_time` and Unified Log `machTimestamp` is divisible by 24. For each host, subtracting the first Endpoint Security timestamp pair yields exactly 24 ticks per wall-clock microsecond in every subsequent or preceding record, with zero residual using integer arithmetic. This suggests an exported counter derived from a shared microsecond representation. A fixed nominal counter frequency alone would not explain why two raw-looking sources both lose every finer tick.
- [distribution_texture] On MAC-MROSS-01, four separate zsh forks from PID 29956 have the same fractional second `.198588` at 13:48:41, 13:49:08, 13:49:43, and 13:50:02 UTC. A second cluster from that shell repeats `.487145` at 14:37:50, 14:38:28, and 14:38:57. MAC-MROSS-02 repeats `.965208` at 15:30:55, 15:31:17, and 15:31:58 for three forks from PID 88417. These distinct child launches have separately varying fork-to-exec delays. Whole-second scheduling offsets are plausible for automated activity, but repeated microsecond equality in these interactive shell records is strong evidence of timestamp construction or transformation.
- [environment_or_collection_plausibility] Both macOS Endpoint Security files present their modern ARM64 system binaries and mutable user files as sharing one `st_dev` per host. On MAC-MROSS-01, `/sbin/launchd`, the Homebrew curl executable, and user-created documents report 2876. On MAC-MROSS-02, `/sbin/launchd`, the iTerm user-library helper, and the home working directory report 692. TTY records retain a separate device value of 16777217 on both hosts. The system/data collapse is unusual for ordinary modern macOS volumes, particularly since devfs remains distinct. A metadata redactor or nonstandard storage layout could produce it.
- [distribution_texture] Ten Linux hosts across application, file, mail, proxy, web, monitoring, laptop, and workstation roles each show 36 CRON records for the identical sysstat job. Every row is within 40–354 ms after second zero, and every host uses one of just two phases within each ten-minute interval. Standard fleet provisioning could explain the job and common phases. The restricted job mix across distinct roles gives this observation limited weight.
- [schema_or_format] On APP-INT-01, the public-key success for root at 18:16:01.916844 from 10.10.4.10:57387 ends at `ssh2`. The other visible successful public-key messages use the key algorithm and fingerprint suffix, including three earlier successes from the same server. A selective redaction is plausible. This is one source-native inconsistency within an otherwise joined SSH lifecycle.

## Evidence For Real

- Windows process records show workstation-specific software and operator behavior. On WS-EBROOKS-01, `explorer.exe` starts Outlook, Edge, Slack, and Dropbox after a local logon, while WS-MCHEN-01 includes more RDP and console administration activity. Common Windows service and monitoring processes coexist with those user launches.
- FILE-SRV-01 shows a coherent SMB audit lifecycle for `0xf6e3848` around 14:17:55 UTC. Security 4624 type 3, 5140, 5145, 4656, 4663, 4658, and 4634 align on the account, share path, and file handle where those fields apply. RDP session disconnect and eventual logoff also appear as distinct events.
- Linux workloads have role-dependent native artifacts. APP-INT-01 contains Ubuntu Jammy unattended-upgrade messages. FILE-LNX-01 contains Samba and Samba audit events. The two Linux mail hosts contain Postfix and Dovecot activity, and the workstation/laptop cohort contains GNOME, NetworkManager, and desktop services. Shell histories include distinct database-client, web administration, editor, and monitoring activity.
- macOS process lifetimes are coherent in both local and remote use. Forked processes retain their PID and start time across exec transitions, while the image and pidversion advance. Local and SSH audit sessions are distinguishable from POSIX sessions, and responsible-process identity is distinct from immediate parentage. File create, modified close, rename, and later access preserve the expected device/inode relationship on the first Mac.

## Detailed Analysis

### Scope and joining criteria

The supplied November 2, 2026 records cover approximately 13:00–19:00 UTC. I examined the 10 Windows Security/Sysmon exports, 11 Linux syslog exports and associated Bash histories, both macOS Endpoint Security and Unified Log exports and their zsh histories, and 23 eCAR streams. I also used Zeek connection records for the two observed Mac-to-Mac SSH tuples. Timestamps below are UTC. Windows process joins used the host, PID, executable basename, and a one-second window, with GUIDs then used to test within-Sysmon identity and lifetime. Network joins used five-tuples and direction. I treated source-specific identifiers and data written outside the recording window as unresolved where the records did not establish them.

### Windows process and session lifecycles

Across the ten Windows hosts, all 1,048 visible Sysmon Event 1 records joined to Security 4688 by PID, image basename, and timing. Of those, 1,030 joined to eCAR PROCESS/CREATE by the same criteria. On WS-EBROOKS-01, Sysmon Event 1 record `359537` at 13:00:36.632957 shows the new `smss.exe` PID 4072 and matches Security record `949137` and eCAR event `7b209deb-6c09-4cde-a40c-c91e652117f9`. The following Sysmon record `359538` has the expected `winlogon.exe` child. Repeated hashes were internally consistent for each same-host path, original filename, and file-version group. Among the joined Sysmon records I found no process-name/PID conflicts for visible Event 1/3/5/22 references, and no same-GUID network event more than 50 ms after its visible Event 5. I also checked the ten Windows exporters for 5156 agreement with same-tuple eCAR and Sysmon network events and found no disagreements in direction or in the populated PID values among the joined records.

Windows client sessions include interactive, network and service logons, and visible type 7 unlocks on four workstations. For example, WS-EBROOKS-01 Security record `949140` opens interactive LUID `0xa3effa8` at 13:00:39.337896. The same LUID appears in two type 7 unlocks and in 4801, with terminal session 2. DC-01 Security 4624 record `28247393` shows an inbound type 10 logon from `::ffff:10.10.1.35` at 13:46:16.616558, after Sysmon observes session `winlogon.exe`. For that LUID `0x540ad07`, Sysmon records `userinit.exe` at 13:46:17.121734 and `explorer.exe` at 13:46:19.425104, Security records RDP disconnect at 14:30:24.803114, and the type 10 logoff follows at about 14:45:27. I did not find a non-built-in LUID process creation occurring after its visible 4634 in the Sysmon Event 1 rows. Type 5 sessions repeatedly use the built-in service LUIDs, which I did not count as repeated user-session identities.

The DC-01 Security channel records an audit-log clear at 18:42:26.1488535 with EventRecordID 1 following the previous epoch's last visible ID `28261221`. The subsequent 246 rows use the new epoch, ending at EventRecordID 732. A forwarded export can retain pre-clear records. The reset, provider, event payload, and later record numbering are internally consistent.

### Linux service and SSH evidence

I matched 55 Linux syslog SSH success records to the server's eCAR inbound TCP/22 FLOW by source address/port and to an eCAR successful USER_SESSION/LOGIN within five seconds using the account and source address. All 55 matching inbound flow timestamps precede the syslog acceptance. As a concrete example, APP-INT-01 observes a connection from 10.10.1.42:49188 at 15:01:35.930123, accepts the key at 15:01:40.910373 under PID 3409226, records PAM open at 15:01:41.026031, and records logind session 187 at 15:01:41.666643. The same SSH PID later records close at 16:00:29.854865, followed by removal of session 187. The matching eCAR login uses LUID `0x152558d8`, a separate normalized identifier. I counted 46 public-key and nine password successes. The root public-key example above was the only public-key success that omitted the suffix entirely.

CRON was visible for every Linux host except DB-PROD-01. The ten reporting hosts each emitted one job on every ten-minute tick from 13:05 to 18:55 or 13:06 to 18:56. The 360 observed within-minute delays have a median of 177 ms. The shared job is compatible with a standard install, and the regular cadence alone is ordinary cron behavior. The job mix across all of these roles is what makes the aggregate somewhat uniform. Bash history content otherwise provided role differentiation. For example, DB-PROD-01's Maya Ross history contains database clients, whereas the Lina Nguyen workstation history contains editor and Git activity. The command lines were treated as evidence only.

### macOS process, clock and policy evidence

The Endpoint Security messages carry message version 11 and export schema version 1. The exec records declare CPU type 16777228 (ARM64), and the visible Apple service paths are consistent with a modern macOS release. The exact OS build was unavailable. I used the observed field relationships rather than assigning schema defects based on the build. The two files contain 164 and 185 Endpoint Security records with five Unified Log rows. The first ES anchor for MAC-MROSS-01 is `13:00:26.430242` at tick `24946987942152`. The first anchor for MAC-MROSS-02 is `13:12:08.061713` at tick `56007034478688`. For every ES and Unified row, the integer difference from the per-host anchor was equal to 24 times the wall-clock difference in microseconds, including the Unified loginwindow message that precedes the first ES record on MAC-MROSS-02. This observation does not depend on assuming any particular macOS version, absence of expected events, or a guessed clock offset between sources.

MAC-MROSS-01's local session shows launchd forking PID 29954, that PID switching through xpcproxy into Terminal, and subsequent child PIDs 29955 and 29956 becoming `login` and `zsh` respectively. At 16:02:07.079572 the Unified Log records public-key acceptance from `10.10.1.42:64841` by `sshd-session` PID 49188. Endpoint Security global sequences 107–121 associate the same PID with the launchd-to-sshd exec transitions and a successful user-side branch with audit session 100004. PID 49193 becomes zsh at 16:02:07.266207 as UID 501. eCAR records the tuple's inbound FLOW at 16:02:03.441 and the normalized login at 16:02:08.648, with Zeek `CnYGCuRzGGUhGredaHH` corroborating the connection. MAC-MROSS-02 similarly correlates port 58356 with Unified keyboard-interactive acceptance, Endpoint Security PID 224 as the monitor, and Zeek `C7Ymi5A20VZeWAGaX`. Both transport intervals enclose accepted auth and shell startup. The end of a shell, the end of the SSH monitor, the network close, and normalized logout have separately plausible timestamps.

For file identity, on MAC-MROSS-01 a Code process creates, closes, and renames a temporary copy into `review-notes.md` around 15:40:44, preserving device 2876 and inode 4398046511106. A different temporary copy with inode 4398046511107 later replaces the path. This is consistent with file replacement. Separately, eCAR shows a root shell creating an inventory LaunchDaemon plist at 13:21:47.359, then xpcproxy with the matching inventory job label yielding a root `sw_vers` process at 13:31:25.003. Two later executions and the eventual plist deletion at 18:40:53.514 have separate records. These support file creation, observed activation, and file deletion. A registration transaction and unloading are unobserved. The other Mac exhibits a similar inventory job under the same label, compatible with centrally managed deployment.

The first Mac's Unified Log emits an AppleSystemPolicy denial for MeetingAssist PID 47104 at 15:42:09.009673. Neither its ES file nor its eCAR stream shows a successful exec for that PID or binary. The visible policy record is consistent with a blocked launch and provides no basis to infer that the application or a child ran. The ES fork/exec/exit rows were interpreted as observations. Plist evidence and policy evidence were evaluated independently.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| distribution_texture | macOS Endpoint Security and Unified Log | Two hosts, all 354 tick fields | High. Exact cross-export conversion at microsecond granularity suggests reconstructed raw-like counters. |
| distribution_texture | macOS Endpoint Security | Three interactive shell fork clusters on two hosts | High. Independent fork events reuse exact fractional timestamps despite uneven intervals and variable fork-to-exec timing. |
| environment_or_collection_plausibility | macOS Endpoint Security | System and mutable-data file metadata on two hosts | Moderate. A per-host device collapse is compatible with sanitization but atypical of modern standard macOS volume separation. |
| distribution_texture | Linux syslog | 360 CRON records across ten hosts | Low. Shared fleet provisioning can explain the timing, while the identical observed job mix adds minor cumulative support. |
| schema_or_format | Linux sshd syslog | One of 46 public-key successes | Low. One accepted key lacks the suffix consistently visible elsewhere. Redaction is a plausible alternative. |

## Realism Score by Category

- **Field format accuracy:** 8 — Windows XML and Linux syslog field identities hold up well. Mac clock values are internally parseable but lack raw-looking sub-microsecond variation.
- **Temporal patterns:** 5 — SSH and Windows session order is credible. The two Mac timestamp patterns and limited Linux cron diversity reduce temporal realism.
- **Cross-source correlation:** 9 — Joins preserve process, session, and network identity, and the visible outcomes are coherent across endpoint and network sources.
- **Behavioral realism:** 8 — User software, administration tools, and background services vary by platform and role. Some shell and scheduler timing has unusually uniform texture.
- **Environmental consistency:** 8 — Most host roles align with service telemetry. The two Macs' system/data device metadata is atypical for standard installations.

## Recommendations

If the dataset were synthetic, the following changes would improve it.

- Preserve the measurable precision and independent sampling of macOS monotonic counters through collection and export. Vary timestamp capture within command bursts, especially for user-driven forks whose relative offsets are currently in whole seconds.
- Preserve distinct device identities for the system volume, writable data volume, removable or network mounts, and devfs when modeling or anonymizing macOS file metadata.
- Reflect Linux scheduler configuration and collection differences by host role where the deployment warrants them, while retaining the expected periodic sysstat cadence on hosts that run it.
- Apply one coherent Linux public-key success format within a source. Preserve key type and fingerprint syntax or document field-level sanitization that removes it.
