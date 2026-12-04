# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 95  
**Synthetic-Confidence Score:** 88

## Executive Summary

The clearest evidence comes from both Macs. Across two nominally native sources, their Mach counters reproduce wall-clock microseconds exactly and put tick zero at the recorded start of PID 1. File metadata also assigns one device per host to both system binaries and user data, while the Windows process trees and Linux and macOS SSH lifecycles show substantial source-specific realism.

## Evidence For Synthetic

- [distribution_texture] The two Macs' 349 Endpoint Security records and five Unified Log records obey the same exact relationship between elapsed wall time and Mach ticks on each host. Every counter is divisible by 24, and each counter changes by exactly 24 ticks per elapsed wall-clock microsecond. The implied zero point on each host exactly equals the Endpoint Security `start_time` recorded for PID 1. This is strong evidence that the counters were constructed from wall-clock values and a launchd start anchor, or rebuilt by an export transform.
- [environment_or_collection_plausibility] Endpoint Security reports the same `st_dev` for signed system binaries, third-party application executables and data-volume paths on each Apple Silicon host. On `MAC-MROSS-01`, `/bin/zsh`, Visual Studio Code, Homebrew curl and a user document all report 2876. On `MAC-MROSS-02`, launchd, iTerm2 and its helper under `/Users` all report 692. The device collapse is unexpected for conventional modern macOS System/Data volume separation. Device-ID rewriting during sanitization is a possible explanation.
- [distribution_texture] Several Linux daemons cycle through a small set of state-oriented messages. On `APP-INT-01`, one `irqbalance` PID (39958) emits 14 copies of the IRQ 16 affinity-ban message and repeatedly classifies the same AHCI IRQ for CPU 0 or says its affinity hint keeps it there. At 16:31:46.113154 it reports the ban, then at 16:32:20.306286 it reports the CPU 0 affinity hint. On the same host, snapd PID 36059 logs the identical wait for the `microk8s.configure` hook at 13:11:43, 13:17:41 and 14:09:06, among other times. Repeated sampling, configuration changes or stuck work could produce some of this texture, so it carries less weight than the Mac measurements.

## Evidence For Real

- Windows process identity is coherent across native channels and eCAR. All 1,048 Sysmon Event 1 records across the ten Windows hosts had a Security 4688 counterpart within two seconds by host, image path and PID. Parent image, parent PID and command line agreed for those pairs. The study's collection assumptions permit that coverage. The meaningful control here is that the joined records describe credible parentage and lifecycles.
- Windows data distinguishes roles and background work. On `WS-MCHEN-01`, Sysmon record 525441 shows Explorer launching VS Code under Marcus Chen. On `WS-AJOHNSON-01`, records 30416 and 31295 show Outlook and Excel under Aisha Johnson. On `WS-EBROOKS-01`, records 359732 and 360140 show a SYSTEM Defender utility and servicing worker. The file server supplies share and object-handle evidence, while the domain controllers carry heavier Kerberos and network-logon traffic.
- Both Macs retain plausible distinctions between launchd, XPC proxy, app, login and shell. On `MAC-MROSS-02`, PID 88414 keeps its start time as it advances through launchd, XPC proxy and iTerm2 images with different `pidversion` values. A separate PID 88417 proceeds from login through ShellLauncher to zsh while the iTerm2 PID remains the responsible process.
- Linux SSH shows failed pre-authentication and successful sessions with variable outcomes and lifetimes. For example, `APP-INT-01` PID 3416576 records a failed password followed by a pre-auth close, whereas PID 3409226 records a key acceptance, PAM open, a tracked EDR session and a later PAM close. The first visible `APP-INT-01` line is a credible session closure from activity already underway at the window boundary.

## Detailed Analysis

### Scope and platform

I examined the local records for the six-hour visible slice on 2026-11-02, with times below in UTC. I parsed Security and Sysmon XML for ten Windows hosts, normalized endpoint JSON for 23 hosts, native Endpoint Security and Unified Log exports for two Macs, Linux syslog for 11 hosts, and shell-history and Zeek records for scoped comparisons. Windows executable versions include 10.0.19041, 10.0.22621, 10.0.17763 and 10.0.20348 families. Linux records show Ubuntu-family services and an explicit `jammy-updates` reference on `APP-INT-01`. Both Macs report Endpoint Security message version 11 and ARM64 exec records, while the exact marketing release is unresolved from the examined records.

### Mac clocks and files

I converted the ES `time` and Unified Log `timestamp` strings to integer epoch microseconds, then computed `Mach counter − 24 × epoch microseconds` for every record. Each host produced exactly one result across both files.

| Host | ES / Unified Log rows | Distinct clock intercepts | Wall time implied at Mach tick zero | Visible launchd start |
|---|---:|---:|---|---|
| `MAC-MROSS-01` | 164 / 3 | 1 | 2026-10-21 12:16:08.599319 | Same value, ES line 2 |
| `MAC-MROSS-02` | 185 / 2 | 1 | 2026-10-06 12:58:21.625101 | Same value, ES line 1 |

For example, on `MAC-MROSS-01` the ES row at 13:00:26.430242 carries 24946987942152 ticks, and Unified Log line 1 at 13:02:49.143751 carries 24950413066368. The difference of 3425124216 ticks is exactly 24 times 142713509 microseconds, with both values on the same 24-tick grid. A common rate is expected. The exact grid discards every sub-microsecond tick residue, and the start of launchd is a user-space milestone after the system clock has already started. The two hosts' exact PID 1 anchors strengthen the inference that the exported fields were reconstructed. A sanitizer that recalculated clocks may also explain the result, so I treat it as evidence about the delivered telemetry.

On `MAC-MROSS-01`, ES line 8 identifies `/bin/zsh` (inode 2992473), line 35 identifies the VS Code executable (2992522), line 37 identifies Homebrew curl (2992539), and line 120 identifies the edited document (4398046511106). All report device 2876. On `MAC-MROSS-02`, lines 1, 3 and 5 put `/sbin/launchd`, iTerm2 and its user-library helper on device 692. Executable inodes for the system-directory and application references examined fall in ranges 2992445–2992534 and 2509760–2509867 respectively. The records otherwise hold executable stat and signing identity steady across process references. A privacy transform or atypical image presentation could account for the device field, so the device and inode findings are weighed independently of the clock inference.

There is also good file-lifecycle detail. On `MAC-MROSS-01`, ES lines 90–92 show VS Code PID 32785 creating, closing and renaming a temporary note at 15:40:43.810295–15:40:44.057191. At 16:20:22.450898, line 120 references the resulting document with inode 4398046511106. The file identity survives the pathname change as expected. The single AppleSystemPolicy row at 15:42:09.009673 says policy would not allow MeetingAssist PID 47104. I found no successful exec identified for that PID and image in the supplied ES or eCAR files. The policy record alone does not establish later user action, a successful child, registration of a launch item, or persistence.

### Windows process and session lifecycles

I joined Event 1 to Event 4688 using same-host PID, with hexadecimal Security PIDs converted to integers, and case-insensitive image path. I selected the nearest time within two seconds. eCAR paired for 1,030 events within three seconds by PID and image. There were 815 instances where the same Sysmon ProcessGuid and normalized eCAR process object also had termination records. Among visible Sysmon parent creation references, I found no parent PID or image disagreement or parent creation following the child by more than 300 ms. The checks do not require creation of an already-running parent or termination after the end of the sample.

An example is `WS-AJOHNSON-01`. Sysmon Event 1 record 30296 at 13:02:04.852745 and Security 4688 record 129948 at 13:02:04.973722 show `dllhost.exe` PID 5124 under `svchost.exe` PID 4304. eCAR records the same child and parent at 13:02:05.100. The same binary's Sysmon hash tuple is consistent for the sampled Windows build group, while builds such as those on the domain controllers and file server have distinct tuples.

The Windows channels distinguish interactive, network, service, RDP, new-credentials and unlock logons. On `DC-01`, 165 visible Type 3 pairs span 1.309 to 30.350 seconds with a median of 12.638 seconds, while three Type 10 pairs run approximately 50–59 minutes. `FILE-SRV-01` has much longer network sessions as well, including a paired Type 3 session lasting 8,271.588 seconds. On `WS-MCHEN-01`, Security 4800 record 948965 at 14:22:23.166957 and 4801 record 949086 at 14:50:27.846906 preserve the logon ID and session index through a lock/unlock pair. Later Type 7 events with the same identifier are consistent with unlock behavior. I found no sufficient evidence in the selected channels to characterize fleet-wide boot cadence or to infer behavior over multiple workdays.

### SSH and user activity

On `APP-INT-01`, Zeek `conn.json` UID `C9hm8QQF0W4mJUGmYhp` opens the SSH tuple from 10.10.1.42:49188 at 15:01:32.155939. The destination eCAR flow follows at 15:01:34.143. At 15:01:40.910373 syslog PID 3409226 accepts the public key, PAM opens at 15:01:41.026031 and eCAR reports login at 15:01:41.975. PAM closes at 16:00:29.854865 and eCAR closes the same session object at 16:00:30.835. These are distinct records with plausible offsets. `FILE-LNX-01` additionally shows Samba share connects and auditable operations, while the workstation syslogs show desktop services and DHCP. The ten-minute sysstat cadence includes different minute phases on different hosts, as fixed scheduling can produce.

The Mac SSH examples distinguish network transport, native accept and normalized session identifiers. On `MAC-MROSS-02`, for source port 58356, the eCAR inbound flow is at 14:24:27.358, Unified Log acceptance is at 14:24:32.785824 and eCAR login follows at 14:24:33.816. eCAR closes the same session object at 14:35:10.609. On `MAC-MROSS-01`, the return connection on source port 64841 shows eCAR flow at 16:02:03.441, Unified Log acceptance at 16:02:07.079572 and eCAR login at 16:02:08.648, then the same session object logs out at 16:18:12.653. I also found exact argument-vector matches between all 45 Mac zsh history entries and ES exec observations. The history rows have one-second timestamp precision and all report zero elapsed seconds. The history write policy is unknown, so those durations were not used to score process lifetimes.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Mac Endpoint Security and Unified Log | All 354 native records, both hosts | High. Exact per-host integer clocks anchored to the start of launchd indicate timestamp reconstruction. |
| `environment_or_collection_plausibility` | Mac Endpoint Security file stat | Both hosts, system and data-volume paths | Moderate. Native-looking device metadata collapses normally distinct volume identities. |
| `distribution_texture` | Linux daemon syslog | Clearest on `APP-INT-01` | Low. A narrow set of repeated state messages includes frequent switches in apparent IRQ treatment, with plausible operational alternatives. |

## Realism Score by Category

- **Field format accuracy:** 7 — Windows event payloads and Mac process snapshots are detailed, with atypical Mach counter and device metadata on both Macs.
- **Temporal patterns:** 6 — Windows and SSH lifecycles have realistic variation, while both Mac native clocks follow an exact reconstruction rule.
- **Cross-source correlation:** 9 — Process identity, path and parentage agree across Windows sources, and tuple-specific native SSH acceptance follows transport observation.
- **Behavioral realism:** 8 — User tools, service activity, login methods and process relationships vary by host, with some repetitive Linux daemon texture.
- **Environmental consistency:** 7 — The topology is reflected in domain controller, file, mail and workstation evidence, with unexpected Mac system/data device identity.

## Recommendations

- If this were synthetic, model a separate boot clock and launchd start on each Mac. Retain raw tick resolution in native-looking exports or document that timestamp sanitization reconstructed the counters.
- If this were synthetic, retain distinct pseudonymous filesystem devices for the macOS System and Data volumes and preserve file identity through renames. Document any deliberate flattening of native device IDs.
- If this were synthetic, tie recurring Linux affinity and snap hook messages to persistent IRQ policy and snap change state, including genuine state changes when the behavior switches.
