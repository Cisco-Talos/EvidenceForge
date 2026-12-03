# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 97  
**Synthetic-Confidence Score:** 84

## Executive Summary

The endpoint records preserve credible Windows logon trees, Linux SSH sessions, and two distinct macOS terminal workflows. The strongest evidence of synthesis is in the macOS exports. The two hosts' native clocks are reconstructed exactly from their PID 1 start times, and three file saves have symmetric microsecond gaps alongside a consecutive inode sequence starting at a power of two.

## Evidence For Synthetic

- [distribution_texture] Across both Macs, all 349 rows in `macos_endpoint_security.ndjson` and all five rows in `macos_unified_log.ndjson` have the same exact relationship. The Mach counter is the wall-clock interval since that host's reported PID 1 start, multiplied by 24 MHz. A shared 24 MHz timebase is plausible. Independent captures resolving exactly to the launchd process start, with every tick value on a 24-tick grid, suggest a constructed export or a clock rewritten during collection.
- [distribution_texture] In `MAC-MROSS-01/macos_endpoint_security.ndjson`, three Code temporary files have native CREATE and RENAME timestamps whose exact midpoint is the modified CLOSE. The equal gaps are 123,448 µs at 15:40:43, 59,192 µs at 17:53:15, and 296,556 µs at 18:32:10. The different scales make the repeated symmetry more telling than ordinary clock resolution.
- [distribution_texture] The same host's five new file identities on `st_dev=2876` span 14:39:29 to 18:32:10 and run from `st_ino=0x40000000000` through `0x40000000004` without gaps. Every CREATE also sets birthtime to the event timestamp to the microsecond. A privacy remap could produce a compact sequence. The clean starting value and the independently measured timing patterns increase its weight.
- [distribution_texture] Machine-account type 3 logons in both domain controllers' `windows_event_security.xml` have the same sharp upper tail. For 215 exact same-host, same-LUID 4624/4634 pairs, machine sessions range from 1.527–30.350 s on DC-01 and 1.819–30.041 s on DC-02. A common client fleet can produce short sessions. The shared cutoff across many accounts and both controllers adds moderate evidence.

## Evidence For Real

- Windows process ownership holds across sources. On DC-01, Sysmon Event 1 record `3288907` shows `csrss.exe` PID 2252 spawning `conhost.exe` PID 3292 at 13:00:03.0897386Z. Security 4688 record `28245268` has parent `0x8cc` and child `0xcdc` at 13:00:03.1987818Z. eCAR has a corresponding process creation at 13:00:03.128Z. At 13:46:17Z on the same host, a distinct RDP session has the expected SYSTEM Winlogon to user-context Userinit to Explorer chain.
- The Macs show distinct shell workflows. MAC-MROSS-01 opens Terminal.app, then runs `login` and zsh. MAC-MROSS-02 opens iTerm2 and reaches zsh through a separate iTermServer and ShellLauncher. The forked child PID, image changes at exec, real and effective user IDs, and responsible PIDs preserve their source-specific meanings.
- Linux service evidence varies by role. FILE-LNX-01 has 159 `smbd` and 149 `smbd_audit` rows. MAIL-EDGE-01 has a Postfix and Dovecot mix. WEB-EXT-01 has 688 firewall messages with an increasing kernel timestamp. DB-PROD-01 has 85 multipathd messages and a database-heavy Bash history.
- APP-INT-01 records connection, public-key acceptance, PAM open, and PAM close under the same sshd PID. Its accepted ED25519 fingerprint also appears on MAC-MROSS-01 for the same principal and source IP. Zeek and endpoint FLOW records agree on the two Macs' SSH socket tuples, while accepted methods and session durations vary.

## Detailed Analysis

### Scope and method

I reviewed 10 Windows hosts, 11 Linux hosts, and two Macs, spanning approximately 13:00–19:00 UTC on November 2, 2026. Host names below omit the common domain suffix. I parsed Windows XML and endpoint JSON, joined lifecycles on host-local identifiers, checked selected native log messages and shell histories, and used Zeek for transport corroboration. The window supports within-session behavior and role comparisons. Multi-day routines and full reboot histories remain unverified.

### Windows process trees, sessions, and source joins

All 1,048 distinct Sysmon Event 1 process GUIDs matched exactly one Security 4688 on the same host, numeric PID, and case-insensitive image path within two seconds. Parent PID and image agreed for those matches. Of the same activity, 1,030 process creations matched an eCAR PROCESS/CREATE within the same tolerance. There was no contradiction demonstrated by the 18 records without a match under that join. The 83 `WmiPrvSE.exe` rows with file version `10.0.20348.1` used one hash tuple, while the `10.0.17763.1` rows for that path used a different tuple. The records support distinct binary cohorts. Exact OS patch levels remain unverified.

Process parents vary plausibly with activity. `services.exe` starts `svchost.exe`, SearchIndexer starts SearchFilterHost, and Explorer starts interactive apps or admin tools. WS-AJOHNSON-01 has 18 PowerShell, 11 SSH, and eight MSTSC process creations. WS-DRAMIREZ-01 is quieter and includes Search and Adobe service activity. On WS-EBROOKS-01, a SYSTEM session-manager and Winlogon chain leads to Evelyn's type 2 logon `0xa3effa8` at 13:00:39.3378965Z. Userinit and Explorer follow at 13:00:39.5246408Z and 13:00:39.9825814Z. Two later type 7 events use the interactive LUID, and the same channel contains lock and unlock records. Built-in service LUIDs represent separate well-known identities and do not establish the beginning of an interactive session.

The 215 DC machine network logon pairs have tighter durations than other observed Windows sessions. FILE-SRV-01 contains type 3 pairs up to 8,271.59 s, and its type 10 pairs range from 932.30 to 4,882.64 s. This role-scoped comparison gives the cutoff less weight than the macOS findings. In the DC-01 RDP example, Zeek `CFRnlmRltDYyiXPhb2` records an SF connection from `10.10.1.35:54912` to `10.10.2.10:3389` at 13:46:07.473462Z. Target eCAR FLOW is at 13:46:08.325Z, and Security 4624 is at 13:46:16.6165582Z for LUID `0x540ad07`. Sysmon's user-context Userinit follows those observations.

### Linux syslog, shell history, and endpoint role

APP-INT-01 records an SSH connection at 15:01:35.930123Z, public-key acceptance at 15:01:40.910373Z, PAM open at 15:01:41.026031Z, and PAM close at 16:00:29.854865Z for Maya Ross under sshd PID 3409226. FILE-LNX-01's sshd PID 2786307 records its connection at 13:41:30.252757Z, accepts a different principal and key at 13:41:30.954192Z, and opens PAM at 13:41:31.004018Z. Its close follows approximately 32 minutes later. APP-INT-01's history emphasizes Docker and Git, DB-PROD-01 has PostgreSQL and MySQL utilities, and WS-LNGUYEN-01 shows multiple editors and development tools. These patterns support the inferred roles. A history entry establishes the recorded input.

Ten Linux hosts each show 36 firings of a sysstat cron task at a ten-minute cadence. A standardized package explains the pattern well. In WEB-EXT-01's 688 kernel rows, subtracting the bracketed kernel uptime from outer timestamps gives a common offset within a roughly 0.24-second band, consistent with logging delay and a stable boot interval.

### macOS native clocks, process lineage, and policy evidence

The files contain version 11 Endpoint Security notifications, Unified Log records, normalized eCAR, and extended zsh history. ES message version and OS build are separate fields. Shell history contains version queries without their results. I checked the native ES PID, process start, executable image, and audit changes as separate fields. I found no instance of an observed process still acting under the same PID and start time after its native exit.

ES reports launchd's start as `2026-10-21T12:16:08.599319Z` on MAC-MROSS-01 and `2026-10-06T12:58:21.625101Z` on MAC-MROSS-02. I subtracted the corresponding launchd start from each ES or Unified wall time in integer microseconds, multiplied by 24, and compared the result to `mach_time` or `machTimestamp`. The residual is exactly zero for all 164 ES plus three Unified rows on the first host and all 185 ES plus two Unified rows on the second. For example, MAC-MROSS-02 has `mach_time=56007034478688` at 13:12:08.061713Z, exactly 2,333,626.436612 seconds after its launchd start multiplied by 24 MHz. The exact origin shared by both source families on each host is significant. A timestamp-normalizing collector could produce the signature by regenerating both native-looking fields.

On MAC-MROSS-01, PID 29954 transitions from the fork image of launchd through xpcproxy into Terminal.app. `login` runs as PID 29955 with effective UID 0. Zsh runs as PID 29956 with effective UID 501, audit session 100003, and responsible PID 29954. On MAC-MROSS-02, PID 88414 becomes iTerm2, PID 88415 becomes iTermServer, and PID 88417 becomes ShellLauncher then zsh within one lifetime. The second Mac's history records a version query at 13:12:12Z and native ES shows the same executable at 13:12:12.569260Z.

The MAC-MROSS-02 SSH connection has a Zeek start at 14:24:26.771185Z, target eCAR inbound FLOW at 14:24:27.358Z, and Unified Log acceptance from PID 224 at 14:24:32.785824Z. ES shows PID 224 progressing through multiple exec images to `sshd-session`, then forking into a user audit session at 14:24:32.937807Z. The eCAR login at 14:24:33.816Z has the same object ID and logon ID as its logout at 14:35:10.609Z. The reverse session on MAC-MROSS-01 starts in Zeek at 16:02:00.961874Z. Unified Log accepts a public key at 16:02:07.079572Z, and eCAR records login at 16:02:08.648Z. Normalized logon IDs and native audit session IDs track separate entities.

MAC-MROSS-01's Unified Log contains an AppleSystemPolicy message saying it “would not allow process” PID 47104 for the MeetingAssist executable at 15:42:09.009673Z. I found no matching successful ES exec or eCAR process lifecycle for that PID and executable. The record supports a policy rejection observation. The observed Code edits have their own file identity and actor, with no link in the supplied logs to launch-item activation.

### macOS file identity and timestamp checks

The table shows the exact ES event-time fields for Code PID 32785. The CLOSE records specify `modified=true`. Each rename preserves the temporary file identity, also reflected in eCAR's file object UUIDs.

| Temporary file | CREATE UTC | CLOSE UTC | RENAME UTC | Gap on each side of CLOSE |
| --- | --- | --- | --- | ---: |
| `.review-notes.md.c54432f5.tmp` | 15:40:43.810295 | 15:40:43.933743 | 15:40:44.057191 | 123,448 µs |
| `.review-notes.md.3f3fedfb.tmp` | 17:53:15.631033 | 17:53:15.690225 | 17:53:15.749417 | 59,192 µs |
| `.work-notes.md.87de0735.tmp` | 18:32:10.350172 | 18:32:10.646728 | 18:32:10.943284 | 296,556 µs |

The earlier `project-notes.md` and initially deleted `review-notes.md` take the first two inodes at 14:39 and 14:42. The three temporary files occupy the next three. The 15:40 temporary file takes inode `0x40000000002`, still associated with its final destination name in subsequent CLOSE records at 16:20 and 17:31. The lifecycle correctly distinguishes replacement and identity preservation. The reported allocation and timing drive the authenticity finding.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on synthetic-confidence score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS ES and Unified Log | Both Mac hosts, all 354 records | Major. Every tick value is exactly reconstructed from wall time and the reported PID 1 start timestamp. |
| `distribution_texture` | macOS ES file telemetry | MAC-MROSS-01, all three temporary-file renames | Major. Record triplets share exact microsecond midpoint scheduling across different time intervals. |
| `distribution_texture` | macOS ES stat metadata | MAC-MROSS-01, five new file identities | Corroborating. Consecutive inodes start at a round binary boundary across nearly four hours, with birth timestamps exactly tied to event time. |
| `distribution_texture` | Windows Security | Two domain controllers, 215 machine-account network logon pairs | Moderate. A common cutoff truncates the upper tail across machine accounts, though fleet behavior could contribute. |

## Realism Score by Category

- **Field format accuracy:** 8 — Windows XML identifiers and Mac event structures are coherent in the examined fields. Mac timing and file metadata have mechanical patterns.
- **Temporal patterns:** 5 — Session times vary, while the Mac clock reconstruction and exact file-save midpoints expose repetitive timing rules.
- **Cross-source correlation:** 9 — Windows process ownership, Mac SSH tuples, and Mac file-object continuity agree across the examined sources.
- **Behavioral realism:** 8 — Interactive tools, OS-specific session processes, and server workloads vary within the review window.
- **Environmental consistency:** 8 — Domain, file, mail, database, web, and workstation evidence support distinct roles with coherent identities.

## Recommendations

- If synthetic, model boot and userspace-start timestamps independently and preserve the differences between wall-clock and monotonic source times. Disclose when an export reconstructs a native clock field.
- For file saves, model independent timings for create, write, close, and rename. Allocate file identifiers at the volume level and preserve each identity across its renames.
- Derive DC network logoff durations from the protocol or workload associated with each paired logon. Keep fast machine-account sessions and model role-specific long tails.
