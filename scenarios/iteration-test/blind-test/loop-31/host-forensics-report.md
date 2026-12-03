# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic
**Verdict Confidence:** 89
**Synthetic-Confidence Score:** 76

## Executive Summary

Three clusters of macOS Endpoint Security forks preserve the exact same subsecond phase across human shell activity, and all 538 Linux irqbalance messages reduce to four almost evenly represented templates. The Windows process and session evidence, Linux SSH chains, and macOS file and process identities are largely coherent, so the verdict rests primarily on recurring timing and message distributions.

## Evidence For Synthetic

- [distribution_texture] Both Macs' `macos_endpoint_security.ndjson` files show clusters of distinct interactive-shell forks at the exact same fractional second. On MAC-MROSS-01, shell PID 25529 forks at 13:48:41.198588000, 13:49:08.198588000, 13:49:43.198588000, and 13:50:02.198588000, then uses a different fixed fraction, `.487145000`, for three forks between 14:37 and 14:39. On MAC-MROSS-02, shell PID 88255 uses `.965208000` at 15:30:55, 15:31:17, and 15:31:58. In each cluster, the child exec offsets vary by milliseconds. The local `zsh_history` files contain the same executable names in those whole seconds. This combination is consistent with constructing several fork timestamps on a shared fractional anchor, or reconstructing fine-grained timestamps from shell history.
- [distribution_texture] Across the 11 Linux `syslog.log` files, all 538 `irqbalance` rows fall into four message shapes after substituting numbers and device names. The four counts are 140 NUMA balancing summaries, 135 affinity-mask skips, 132 CPU classifications, and 131 affinity hints. On APP-INT-01, the same four classes account for all 59 rows, including balancing summaries at 13:25:23.676494 and 13:25:29.136153. FILE-LNX-01 and LOG-MON-01 retain the same vocabulary with different hardware labels. Common daemon versions and verbosity can explain shared strings. Near parity across the fleet and the absence of any other irqbalance message shape within the sample add weight to the timing evidence.
- [distribution_texture] All 927 same-host PID-and-image matches between Windows Security 4688 and Sysmon 1 place Security's `System/TimeCreated` after Sysmon's by 35.2–641.8 ms. The median is 133.0 ms. This holds across ten hosts with workstation, file, mail, and domain-controller roles. For example, WS-AJOHNSON-01 PID 5364 is logged by Sysmon at 13:02:41.1315525 and by Security at 13:02:41.1728651. A consistent difference between providers is plausible. The tight lower bound across environments is secondary evidence of a common timing rule.

## Evidence For Real

- WS-AJOHNSON-01 `windows_event_sysmon.xml` records PowerShell PID 5364 under Explorer, then OpenSSH PID 5380 under PowerShell. Sysmon 1 record 30299 references the PowerShell ProcessGuid from record 30298. Security 4688 records 129952 and 129954 agree on the PIDs, and both eCAR rows assign the same session `0x254febf`. The eCAR SSH creation's `actorID` matches the PowerShell creation's `objectID`.
- WS-AJOHNSON-01 Security record 130605 locks session 3 at 16:07:55.138, and records 130636 and 130637 report the type 7 unlock and the 4801 unlock at 16:20:40.939 and 16:20:41.077. The user's logon ID stays `0x254febf`, distinct from the remote-interactive session `0x26db420`.
- APP-INT-01 `syslog.log` shows SSH accept, PAM open, logind session registration, PAM close, and logind removal. The same tuple and its start precede authentication in eCAR and Zeek. This is credible behavior across three collection points.
- On MAC-MROSS-01, Visual Studio Code PID 28425 keeps a file's identity through in-place updates and changes it when an atomic save replaces the file. The native record shows original inode 4398046511105 at 14:42:06, then unlinks it. The next temp file, inode 4398046511106, is renamed into the document path at 15:40:44 and retains that identity in later closes. At 17:53:15 the second temp file is inode 4398046511107, while the rename's existing destination still identifies inode 4398046511106. eCAR changes the destination path's file object identity at each replacement.

## Detailed Analysis

### Scope and Windows process and session lifecycle

All times are UTC on 2026-11-02. I parsed ten Security and ten Sysmon XML files, eCAR on 23 hosts, and all 11 Linux syslog files and shell histories from the supplied directory. I examined both Macs' Endpoint Security and Unified Log exports and used Zeek connection records for selected tuple checks. Platform and role judgments came from the record families, binary metadata, and service behavior. Collection covers approximately 13:00–19:00 UTC. Left- and right-censored sessions and selected event coverage carry no authenticity penalty.

Of 931 Security 4688 rows, 927 match a Sysmon 1 by host, PID and image. Of those, 916 also match an eCAR process creation by host, PID and image. In all 927 Windows pairs, Sysmon's LogonId agrees with the 4688 target logon ID when present and the creator's session when the target is absent. For example, WS-MCHEN-01 Security record 949007 says SYSTEM started `userinit.exe` in Marcus Chen's target session `0x6d0365e`. Sysmon 1 record 525315 assigns that target session to PID 7460 and identifies SYSTEM as the parent user. Other observed families include Windows Update, directory-service processes, Defender tooling, Group Policy updates, file-share auditing and separate sets of user application launches. Sysmon process hashes stay stable within the sampled versions of frequently executed binaries. Parent and termination checks on visible Sysmon ProcessGuids found no repeated process creation GUIDs or obvious post-exit activity.

Security 4624/4634 joins on host and logon ID found 371 completed type 3 sessions with a 12.9-second median and a range from 1.5 seconds to about 2 hours and 43 minutes. Eight completed type 10 sessions range from about 20 minutes to 2 hours and 54 minutes. The domain controllers are dominated by service and network logons, while workstations show unlock and interactive evidence. DC-01's Security record 28261098 at 18:42:19.795 is followed by event 1102 at 18:42:20.070 with record ID 1, a reset associated with the visible audit-log clear.

### Linux session lifecycle and operational activity

APP-INT-01's SSH connection for PID 3400627 from 10.10.1.31:50990 has Zeek UID `C22KOcQy2Md2lw8BTU`, opening at 14:29:03.894. eCAR records inbound flow at 14:29:05.098. Syslog shows public-key acceptance at 14:29:12.645, PAM opening at 14:29:12.747, and new logind session 183 at 14:29:13.257. eCAR records login for session 183 at 14:29:13.539. Zeek's duration implies connection end at 15:01:09.159, close to the PAM close at 15:01:09.325 and eCAR logout at 15:01:10.318. Of 43 syslog accepts joined to eCAR auth and inbound flow by user and source tuple, 36 also matched a Zeek connection. All 36 show transport before auth and transport still open at acceptance. Seven have uncertain sensor coverage.

The syslog workload includes Postfix queue activity on both mail hosts, Samba activity on FILE-LNX-01, and NetworkManager and desktop-service records on Linux workstations. Shell histories include database clients on DB-PROD-01 and development tooling on WS-LNGUYEN-01. Familiar command reuse and the regularly scheduled sysstat cron job fit a monitored fleet. The scored Linux artifact is the distribution of the irqbalance messages.

### macOS process, login, and policy evidence

The ES exports declare schema version 1 and message version 11. On MAC-MROSS-01, PID 25527 moves through `xpcproxy` to Terminal at 13:07:32.835499, with its pidversion changing from 2482478 to 2482479 and its process start time staying fixed. The shell under `login` has audit UID 501, audit session 100002 and POSIX session 25528. On MAC-MROSS-02, iTerm2, its server, `login` and ShellLauncher precede zsh. The new executable images use successive pidversions while retaining process lifetimes and parent and responsible-process identities. Both hosts show a separate SSH audit session 100003, with a tuple corroborated in Unified Log and eCAR. For example, on MAC-MROSS-02 the inbound eCAR flow at 14:24:26.553 precedes Unified Log acceptance at 14:24:35.206, the shell exec at 14:24:35.428, and the eCAR login at 14:24:36.023. These are distinct observation and event times.

On MAC-MROSS-01, Unified Log at 15:42:09.009673 explicitly says policy would disallow the executable associated with PID 42008. The visible ES and eCAR process data provide no corroborating execution by that PID. Separately, eCAR's file records show an inventory plist was created and later removed on both Macs. Those records support file changes. The visible rows do not establish registration, activation, job exit or unload. Neither the policy observation nor the selected source coverage changes the score.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Score impact |
| --- | --- | --- | --- |
| `distribution_texture` | macOS Endpoint Security, compared with zsh history | Ten fork records in three clusters across both Macs | High. Separate high-resolution forks share exact fractional anchors while exec delays vary and the corresponding history has whole-second precision. |
| `distribution_texture` | Linux syslog | 538 irqbalance messages across the sampled fleet | Medium. Four messages alone account for all observed daemon output, with highly balanced aggregate counts. |
| `distribution_texture` | Windows Security and Sysmon | 927 process creations on ten hosts | Secondary. One narrow, one-sided provider timestamp relationship holds across all sampled roles. |

## Realism Score by Category

- **Field format accuracy:** 9 — XML and endpoint structures preserve expected role, image, token and identity distinctions in the inspected rows.
- **Temporal patterns:** 5 — The Mac fork phase clusters and Windows provider delay distribution reveal shared timing patterns.
- **Cross-source correlation:** 9 — Windows process identity, Linux SSH tuple ordering, and macOS file identity are coherent across observed sources.
- **Behavioral realism:** 7 — Role-specific application use and service activity coexist with repetitive Linux daemon output.
- **Environmental consistency:** 8 — Workstation, server and controller workloads vary plausibly, with Linux daemon message selection showing the strongest shared texture.

## Recommendations

- If these records were synthetic, preserve measured subsecond endpoint timestamps where available. When deriving fork observations from second-resolution history, model within-second launch times independently and keep precision aligned with the source.
- If synthetic, sample irqbalance message frequency and vocabulary from each host's logging settings and observed device or affinity changes. The four common message shapes should appear at rates driven by local conditions.
- If synthetic, derive Security and Sysmon observation delays from paired native samples collected under different loads and operating-system builds. Preserve the measured distribution of provider arrival times across roles.
