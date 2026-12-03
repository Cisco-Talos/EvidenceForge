# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 96  
**Synthetic-Confidence Score:** 73

## Executive Summary

The endpoint records have coherent process trees, session identities, and host-to-network timelines across Windows, Linux, and macOS. The strongest evidence of synthesis is in native-looking macOS timestamps, where distinct interactive forks inherit the same subsecond phase across three bursts and both Mac SSH session leaders exit within 2.3 ms of a minute boundary. A recurring Linux service-message pool and a bounded Windows event-delay distribution provide additional, lower-weight evidence.

## Evidence For Synthetic

- [distribution_texture] Three bursts of `/bin/zsh` forks hold subsecond phase across distinct children. In `MAC-MROSS-01/macos_endpoint_security.ndjson` lines 35, 38, 41, and 44, PID 29956 forks four children at 13:48:41.198588334, 13:49:08.198588166, 13:49:43.198588671, and 13:50:02.198588398 UTC on November 2. The 27-, 35-, and 19-second gaps each depart from a whole second by less than 0.6 µs. The same host repeats the pattern at lines 53, 56, and 59, and MAC-MROSS-02 repeats it at lines 95, 98, and 101. The underlying `mach_time` deltas show the same pattern. The matched zsh history entries have seconds resolution, so these highly stable fractions are a feature of the native-looking records.
- [distribution_texture] Both incoming Mac SSH sessions have different durations and start phases, yet their native session leaders exit just before different exact minutes. MAC-MROSS-01 PID 49188 exits at 16:17:59.997784252 (ES line 115) and MAC-MROSS-02 PID 224 at 14:34:59.997846194 (ES line 84). The two normalized eCAR logout rows then appear 9.297 s and 9.504 s after the respective native exits. A shared session deadline or export convention could create rounded timestamps. This particular combination of a near-identical pre-minute exit phase and similar later logout offsets adds weight to the repeated shell-fork structure.
- [environment_or_collection_plausibility] `snapd` repeatedly reports work for `snapd-desktop-integration` on hosts whose other telemetry supports app, mail, monitoring, and public web server roles. There are 10 such messages on APP-INT-01, 12 on LOG-MON-01, 9 on MAIL-EDGE-01, and 12 on WEB-EXT-01 over about six hours. APP-INT-01 `syslog.log` shows a completed task at 13:20:00.935729 and a wait for the configure hook at 13:37:02.319329. WEB-EXT-01 shows the same classes at 13:21:17.890898 and 14:09:05.433777. A common image could carry the same package. The frequency and shared message patterns suggest a background message pool applied across different host roles.
- [distribution_texture] Across 10 Windows hosts and several visible binary build families, all 967 joined Security 4688 records have a `TimeCreated` 35.767–644.738 ms after the matching Sysmon process occurrence time, with a 148.270 ms median. Sysmon’s own `TimeCreated` minus `UtcTime` spans 0.152–77.919 ms, with a 1.412 ms median. The shared direction and range of the first delay earn modest weight. Provider timing or export normalization can also produce an asymmetry, and the matching rate itself supports the joins.

## Evidence For Real

- Windows process identities hold across independent-looking records. On WS-AJOHNSON-01, Sysmon record 30296 and Security record 129948 agree on `SearchProtocolHost.exe` PID 5216, parent `SearchIndexer.exe` PID 4636, the command line, and the SYSTEM session `0x3e7`. The eCAR create row at 13:01:26.164 has the same PID, image, ancestry, and logon ID. On each Windows host, observed executable paths with repeated starts keep the same hash and reported version. Windows Search hashes differ across the observed `10.0.19041.1` and `10.0.22621.1` binary file versions.
- DC-01's Security log visibly crosses a channel clear. A 5156 at 18:42:24.5156321 has `EventRecordID=28261197`, followed by 1102 at 18:42:26.1952353 with ID 1 and then 5156 and 4769 with IDs 3 and 4. The clear explains the sequence reset, and the resumed channel has plausible gaps.
- Linux PAM and logind evidence supports session lifecycles. APP-INT-01 `syslog.log` lines 43–46 show the socket, public-key acceptance, PAM open, and logind session 216 for the same user, with the connection/auth/PAM messages using `sshd` PID 3387352. Lines 86–87 show PAM close and removal of session 216. The client eCAR flow, target eCAR flow, and Zeek tuple `10.10.1.42:61880 → 10.10.2.30:22` precede authentication.
- The Mac sources handle process and file transitions credibly. MAC-MROSS-01 ES lines 1–3 show one PID 29954 with a stable start time through launchd, xpcproxy, and Terminal, with changing PID versions. The terminal lineage then starts `login` and `zsh` on `/dev/ttys000`. In lines 86–88 and 116, Code creates and writes a temporary notes file, renames it, and subsequently writes through the final pathname while retaining device 16777240 and inode 4398046511704.

## Detailed Analysis

### Window and collection scope

The reviewed data covers part of November 2, 2026, approximately 13:00–19:00 UTC. It includes 10 Windows hosts with Security/Sysmon exports, 11 Linux hosts with syslog, and two Macs with Endpoint Security and Unified Log exports. I parsed 37,840 eCAR rows from all 23 hosts and used selected Zeek tuples to validate endpoint timelines. I treated binary file versions as build clues and judged the Mac Endpoint Security records at their declared message version 11. The files provide a short window for assessing daily routines or background coverage.

### Windows process trees and logons

I matched 967 of 968 Sysmon Event 1 records to a unique Security 4688 on host, integer PID, case-folded image, and a ±2-second occurrence window, out of 973 total 4688s. Every match agreed on parent PID, parent image, and command line. A separate same-host/PID/image eCAR join returned 959 Sysmon process starts, with consistent parent PIDs and principal names after stripping Windows domain prefixes. The terminal Sysmon joins used `ProcessGuid`. Of the 779 Event 1/5 pairs, every observed end follows its start. Among visible parent joins, the parent PID, image, and creation order are consistent. No non-creation/non-termination Sysmon event with a matching GUID and `UtcTime` was more than 200 ms outside that process's visible lifetime.

Some process families dominate the collected creation stream: `taskhostw.exe` from `svchost.exe` (152), `WmiPrvSE.exe` from `svchost.exe` (146), `dllhost.exe` from `svchost.exe` (120), and `conhost.exe` from `csrss.exe` (107) collectively account for 525/968 starts. Their parentage is plausible and the selected activity differs by host. For example, WS-DRAMIREZ-01 has Power BI, Webex, and browsers under Diego Ramirez, while WS-MCHEN-01 shows much more PowerShell, cmd, and SSH under Marcus Chen. Session-scoped `smss.exe` children on hosts including DC-01 and FILE-SRV-01 show different Terminal Session IDs across starts.

For the visible 4624/4634 pairs, 339 type 3 sessions have a median of 8.41 s with a long tail, whereas nine type 10 pairs have a 48.75-minute median. For example, DC-01 records 28247806 and 28251033 bind a type 10 session for Marcus Chen to `0x6d87563` from 13:57:41.7938538 through 15:09:10.6146722. WS-AJOHNSON-01, WS-MCHEN-01, and several other workstations contribute type 7 events alongside 4800/4801 lock/unlock rows. I scored matched visible lifecycles and treated unmatched endpoints as potentially window- or collection-dependent.

### Linux workload and session observations

I found 38 same-PID `sshd` accept → PAM open → PAM close chains, with observed open-to-close intervals from 24 seconds to 3 hours 42 minutes. I joined 45 eCAR SSH LOGINs to syslog accepts on host, user, source IP, and source port. The role-specific evidence includes `smbd`/`smbd_audit` on FILE-LNX-01 and Postfix/Dovecot on the mail servers, with different SSH authentication methods and plausible reuse of a user's public-key fingerprint across hosts. Lina Nguyen's APP-INT-01 bash history emphasizes Git and development tools, while Marcus Chen's on the same host has more system, network, and service diagnostics. Ten Linux hosts each emit 36 runs of the same sysstat cron job, beginning at :05 or :06 and recurring at ten-minute intervals. This cadence is compatible with a shared image and scheduled job and did not affect the score by itself.

### macOS identity, policy, and source alignment

MAC-MROSS-01's local Terminal and MAC-MROSS-02's iTerm/ShellLauncher sequences keep fork, exec, and POSIX session identities distinct. The SSH process trees use audit session 100003, separate from the local GUI audit session 100002, and the remote shell presence in ES agrees with the direction of the normalized flow. For example, from MAC-MROSS-02 to MAC-MROSS-01, Zeek `conn.json` UID `CjiZl9QvfsODac8FKM` opens at 16:01:57.955185, MAC-MROSS-01's eCAR inbound flow appears at 16:01:59.164, Unified Log accepts the key at 16:02:03.861640, and ES shows the remote zsh exec at 16:02:04.005200289. The connection closes at 16:17:59.565801 before the native session leader exit at 16:17:59.997784252. The reverse case, Zeek UID `CG5m3m4K9xbw4MnVDN`, also preserves the connection → acceptance → shell order. The two late eCAR logout records could reflect a timestamping or export delay, so I counted their similarity as timing texture rather than an ordering violation.

MAC-MROSS-01 Unified Log shows an AppleSystemPolicy denial for MeetingAssist PID 47104 at 15:42:09.009673. The reviewed ES events and normalized process rows contain no successful exec for that PID and image. The policy row establishes a denial, without establishing application startup, child execution, or user action. I found no visible contradictory process termination or launch-item lifecycle in these Mac records.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS Endpoint Security and zsh history | Seven consecutive-fork gaps across three bursts on both Macs | High. Submicrosecond phase retention across distinct forks suggests a shared scheduled timestamp origin or reconstruction. |
| `distribution_texture` | macOS Endpoint Security, eCAR, and Zeek | Both Mac-to-Mac SSH lifecycles | Moderate. Different-duration sessions share nearly identical minute-edge exit placement and similarly delayed normalized logouts. |
| `environment_or_collection_plausibility` | Linux syslog | App, monitoring, mail, and public web servers | Moderate. Repeated desktop integration lifecycle vocabulary crosses materially different observed host roles. |
| `distribution_texture` | Windows Security and Sysmon | 967 joined process starts, 10 hosts | Low. A fleet-wide one-sided delay band adds supporting evidence, with provider instrumentation as an alternative. |

## Realism Score by Category

- **Field format accuracy:** 9 — Event payloads preserve meaningful Windows GUID/PID distinctions and Mac audit versus POSIX identity.
- **Temporal patterns:** 5 — The Mac repeated subsecond phases and minute-edge terminations are visible despite credible event ordering.
- **Cross-source correlation:** 9 — Windows process joins and both Mac SSH tuples are coherent across source families.
- **Behavioral realism:** 8 — Service and user activity is substantially differentiated by role, with some concentrated background activity.
- **Environmental consistency:** 7 — Linux role-specific sources are present, alongside recurring desktop-integration messages on multiple infrastructure roles.

## Recommendations

- If this were synthetic, derive interactive event timing at the process-occurrence layer and propagate independent, plausible scheduler delay. Repeated manual commands should exhibit ordinary variation in both wall time and Mach ticks even when history only preserves seconds.
- Model native SSH termination relative to transport and child exit with independent variation across hosts. If normalized endpoint timestamps include delayed logout observation, preserve that source behavior explicitly and test the offset distribution across session types.
- Condition recurring daemon messages on installed packages and host role, including whether each daemon is actually active. The visible mix of server and workstation Snap activity should follow the modeled image and service state.
- Measure native Security 4688 versus Sysmon timing on several Windows build and load profiles, then reproduce the observed shapes and tails while retaining stable process identity and ancestry.
