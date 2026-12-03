# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 96  
**Synthetic-Confidence Score:** 89

## Executive Summary

The most discriminating evidence comes from the clocks. All 326 macOS Endpoint Security and Unified Log timestamps map exactly to an integer-microsecond wall clock and a round-hour boot anchor on each Mac, while all 927 Windows process-creation joins exhibit the same sharply bounded channel offset and a subset of Linux eCAR logins precede native authentication. Process identity, transport tuples, and same-source lifecycles are otherwise largely coherent.

## Evidence For Synthetic

- [distribution_texture] Every macOS Endpoint Security `mach_time` and Unified Log `machTimestamp` is divisible by 24 and is an exact affine function of the row's wall-clock microseconds. On both Macs the fitted zero point is exactly 13:00:00 UTC on a different date, equal to the visible PID 1 start time. This pattern spans 320 Endpoint Security records and all six Unified Log records, including SSH, loginwindow, and kernel policy messages.
- [distribution_texture] In all 927 matched Windows process creations across 10 hosts, Security 4688 has a later `SystemTime` than Sysmon Event 1. The difference spans 35.164–641.797 ms, and the minimum on every host lies between 35.164 and 39.953 ms. The sharply shared lower edge across domain controllers, workstations, and member servers is a stronger indicator than match completeness.
- [contract_gap] On Linux, 16 of 43 successful SSH eCAR `USER_SESSION/LOGIN` rows precede their same-host syslog `Accepted` record by more than 100 ms. On LOG-MON-01 at 18:58, eCAR marks a successful login for `priya.patel` at 18:58:26.662, 813.213 ms before native acceptance and 921.192 ms before PAM opens the session. A source export offset could explain the ordering. In the supplied timestamps, its direction and magnitude are systematic by host.

## Evidence For Real

- Windows process identity remains consistent across views. On WS-MCHEN-01 the three records for PanGPA PID 6816 agree on parent PID 6780 and logon ID `0x6c0a30d`. Sysmon assigns TerminalSessionId 5, and Security subsequently records a lock, type 7 unlock logon, and workstation unlock in that same session.
- Linux native SSH rows have coherent transport, authentication, PAM, and logind phases. On APP-INT-01, PID 3400627 logs the client connection at 14:29:07.365583, accepts the corresponding public key at 14:29:12.645249, and opens the PAM session at 14:29:12.747346. Logind creates session 183 at 14:29:13.256698. The key fingerprint recurs for the same account across destination hosts.
- macOS process and file records preserve identities across meaningful transitions. On MAC-MROSS-01, successive exec images retain SSH PID 44182 and its process start time while the audit-token PID version advances. The editor’s atomic save at 15:40:43–44 preserves inode 4398046511106 from the temporary file to the later document observations.
- Host roles have distinct source-visible profiles. DC-01 carries 1,072 Security 4769 service-ticket events in the visible window. FILE-SRV-01 carries share and object-access records, mail servers carry Postfix and Dovecot activity, and Linux workstations carry NetworkManager and desktop-service messages.

## Detailed Analysis

### Scope and method

The endpoint sample covers 10 Windows hosts, 11 Linux syslog hosts, and two macOS hosts. The records are dated 2026-11-02 and largely cover 13:00–19:00 UTC. I parsed the Windows XML by host and channel, paired Security 4688 and Sysmon Event 1 by PID and image using the closest event in a two-second window, and compared matched create records with eCAR and available Sysmon lifecycle references. I joined Linux SSH acceptance to same-host eCAR using the client IP and source port, inspected both Macs’ Endpoint Security and Unified Log files, and checked selected SSH tuples in Zeek. Timestamps below are UTC. Filenames are relative to the supplied log directory and host names omit the common DNS suffix.

### Windows process and session lifecycles

The 927 process joins agree on numeric parent PID and command line. On WS-MCHEN-01, Sysmon record 525185 observes PanGPA at 13:07:36.7346291, Security record 948735 observes the corresponding 4688 at 13:07:36.9352731, and eCAR observes PID 6816 at 13:07:36.872. This is compatible with collection latency for an individual process. The cross-host distribution carries the weight. Its minimum is 35.164 ms on WS-AJOHNSON-01, 35.916 ms on DC-01, 35.402 ms on FILE-SRV-01 and 39.328 ms on MAIL-FIN-01, with comparable floors on the remaining hosts. I found no same-Sysmon dependent event more than one second before a visible creation or after a visible termination for the corresponding ProcessGUID under the tested joins.

The Windows trees show `services.exe` launching service processes and `explorer.exe` launching interactive applications. WS-MCHEN-01's `svchost.exe` version 10.0.22621.1 keeps the same SHA256 over four Event 1 instances. Its Chrome 120.0.6099.225 records also retain a stable hash across distinct process GUIDs. Security includes type 2, 3, 5, 7, 9 and 10 successes across hosts. On WS-MCHEN-01, the old interactive LUID `0x6c0a30d` is already active at the first visible PanGPA launch and persists through 4800 record 949341, type 7 4624 record 949363 and 4801 record 949364. The visible type 3 LUID `0x6d0fed4` opens at 14:50:26.5363747 and closes at 14:50:30.6896032. The window permits separate pre-existing and still-active sessions.

### Linux SSH and host texture

All 43 syslog acceptance rows have matching eCAR ingress flows and successful SSH logins. All matching flows precede the native acceptance. APP-INT-01 shows native-before-eCAR ordering consistently. For the 10.10.1.31:50990 connection, Zeek `zeek-core/conn.json` line 2532 starts at 14:29:03.894374, the native acceptance is 14:29:12.645249, and the eCAR login is 14:29:13.539. On LOG-MON-01, `syslog.log` lines 295–296 instead put the public-key acceptance at 18:58:27.475213 and PAM open at 18:58:27.583192, after `ecar.json` line 985's successful login at 18:58:26.662. PROXY-01 repeats that direction in all four matches, and WEB-EXT-01 does so by more than 100 ms in five of six matches. MAIL-CLIN-01 contributes the remaining three cases beyond 100 ms. The agreement on host, client tuple and principal makes these comparable lifecycle observations. The discrepancy remains compatible with undocumented source-specific timestamp transformations.

Linux records vary by role and include cron, privileged session open and close records, resolver fallback, and relay activity. The routine cron rows repeat a single sysstat command among the hosts that show cron. A shared system package and scheduled collection readily account for its cadence and vocabulary, so this repetition receives no independent weight.

### macOS clock, process, and file semantics

For each host, I subtracted the first row's tick count and first row's wall-clock microseconds from every subsequent row in that host's combined, ordered Endpoint Security and Unified Log history. Each tick delta equals 24 times its microsecond delta with zero residual. In MAC-MROSS-01, Unified Log line 1 at 13:02:49.088740 has 24887258129760 ticks, and Endpoint Security line 1 at 13:07:32.811343 has 24894067472232 ticks. The tick difference is 6809342472 over 283722603 microseconds. In MAC-MROSS-02, Unified Log line 1 at 13:04:18.924354 has 55993414184496 ticks, and Endpoint Security line 1 at 13:12:07.845472 has 56004668291328 ticks. The difference is 11254106832 over 468921118 microseconds. The fitted clock origins are 2026-10-21 13:00:00 and 2026-10-06 13:00:00 respectively. All Endpoint Security records display nanosecond fields ending in `000`. Timestamp reconstruction or a shared export transform can explain these properties, which give the rendered clocks the appearance of a common projection from whole microseconds.

The files identify distinct source contracts through ES message version 11, Unified Log fields such as `bootUUID`, and normalized eCAR properties. On MAC-MROSS-01, the 16:02:07 fork and exec sequence preserves the lifetime of PID 44182 through several exec images. Unified Log records its public-key acceptance at 16:02:08.243284, then the ES fork/exec chain reaches PID 44187 as `/bin/zsh` at 16:02:08.397555 with audit UID 501 and audit session ID 100003. eCAR ingress at 16:02:04.360, the eCAR SSH login at 16:02:10.018, and Zeek UID `C1B9QD95DnS1WFK2XsO` describe the same client tuple. The other Mac has ingress at 14:24:26.553, Unified Log acceptance at 14:24:35.206464, and eCAR login at 14:24:36.023, matching Zeek UID `C6JcJlZfxTkxlW7llU`. On MAC-MROSS-01 the 16:04 and 16:05 zsh history entries align to the seconds of visible fork activity by the remote shell.

In MAC-MROSS-01 Endpoint Security lines 89–91, Code PID 28425 creates and closes a temporary file and renames it into place. At 17:53:15 another temporary file with inode 4398046511107 replaces the destination previously associated with inode 4398046511106, and eCAR switches to the new file object identity. The 15:42:09 Unified Log policy message names a candidate process but establishes no successful execution or downstream effect. This limited collection and the positive file-lifecycle checks provide no supported native schema or launch-policy contradiction.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS Endpoint Security and Unified Log | Two Macs, 326 records | High. Both source clocks reduce to the same exact microsecond projection per host, including round-hour clock origins. |
| `distribution_texture` | Windows Security and Sysmon | 10 hosts, 927 process-creation pairs | High. Every offset has the same sign and the distribution has a shared lower edge across roles. |
| `contract_gap` | Linux SSH syslog and eCAR | 16 of 43 joins across four hosts | Moderate. Several early successful logins recur under identifiable source profiles. A source clock or observation transform remains plausible. |

## Realism Score by Category

- **Field format accuracy:** 9 — Representative Windows XML, macOS JSON, and RFC 5424 syslog fields support source-specific interpretation.
- **Temporal patterns:** 4 — Exact subsecond clock projection on the Macs and the common Windows channel offset floor dominate the temporal assessment.
- **Cross-source correlation:** 8 — Process identity and network tuples align well, with a repeated Linux authentication ordering discrepancy.
- **Behavioral realism:** 8 — Visible process trees, unlock behavior, editor file identity changes, and remote shell lifecycles are plausible.
- **Environmental consistency:** 8 — Distinct directory, file-service, mail, and workstation profiles explain much of the visible source mix.

## Recommendations

- If this were synthetic, retain per-source clock semantics and precision for macOS. Model raw monotonic ticks before timestamp formatting and account for how each source records wall time.
- If this were synthetic, use empirically observed Security and Sysmon timestamp relationships by host and load so the same minimum delay does not appear across all host roles.
- If this were synthetic, anchor normalized Linux SSH login to native authentication and PAM session state. Where source timestamps represent different observation points, preserve that meaning in the export.
