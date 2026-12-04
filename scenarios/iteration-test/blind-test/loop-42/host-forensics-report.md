# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 88  
**Synthetic-Confidence Score:** 82

## Executive Summary

The endpoint records preserve convincing process, session, and file identities, especially across Windows Security, Sysmon, and eCAR. The strongest evidence for synthetic origin is a microsecond-derived Mach clock shared by two macOS sources on both Macs, corroborated by incompatible Postfix delay components and a narrow Samba share-session distribution.

## Evidence For Synthetic

- [distribution_texture] On both Macs, every one of the 349 Endpoint Security (ES) records and five Unified Log records has a Mach timestamp divisible by 24. Each host has a single exact intercept for `Mach ticks − 24 × UTC microseconds` across both sources. For example, `MAC-MROSS-01/macos_endpoint_security.ndjson` line 1 reads `13:00:26.430242Z`, Mach `24946987942152`, and the loginwindow record in its Unified Log reads `13:02:49.143751Z`, Mach `24950413066368`. The 24 MHz rate is plausible. The complete loss of tick resolution below one microsecond and exact reconstruction across independent source types are more informative than the rate.
- [distribution_texture] Both Macs contain separate runs of fork events locked to one microsecond phase across irregular whole-second intervals. On `MAC-MROSS-01`, ES lines 36, 39, 42, and 45 have fractional second `.198588000` across three intervals of 27, 35, and 19 seconds. Lines 54, 60, and 63 use `.487145000`. On `MAC-MROSS-02`, lines 99, 102, and 105 use `.965208000`, with intervals of 22 and 41 seconds. Other forks show distinct fractional timestamps. This local phase locking is consistent with offsets applied to a single anchor per group.
- [contract_gap] `MAIL-EDGE-01/syslog.log` lines 64–70 show one enqueue and one removal for queue ID `6CCE75CDD7C`. Three local deliveries through PID `2296658` report different times before queue-manager entry, `0.35`, `0.23`, and `0.36` seconds, in the first component of `delays=`. The same problem appears for the two local deliveries by PID `707466` under queue ID `9BD17880B1` on `MAIL-CLIN-01` (lines 78–84). The rows agree on cumulative delivery timing while assigning recipient-specific values to a shared receive phase.
- [distribution_texture] On `FILE-LNX-01/syslog.log`, 52 of 53 complete, PID-linked Samba share connections have exactly one file path in the audited file operations. The 53 observed connect-to-close intervals span 0.868–3.733 seconds, with a 2.329-second median. This includes browsing, writes, reads, and access denials across several clients and paths. PID `2828238` is the sole three-file group. The population looks more like individual file transactions wrapped in short share connections than a mixed population of persistent and short-lived share use.

## Evidence For Real

- Across 10 Windows hosts, all 1,048 Sysmon process creations matched a Security 4688 by host, PID, executable path, and time within two seconds. Of these, 1,030 also matched eCAR PROCESS/CREATE. Matched parent PIDs and explicit target logon IDs agreed. Same-host binary hashes remained stable, and the hosts used multiple release-coherent versions of Windows binaries.
- Windows local and remote sign-in evidence has coherent session semantics. On `WS-MCHEN-01`, Security EventRecordIDs `948965`, `949085`, and `949086` show lock, Type 7 unlock authentication, and unlock confirmation for LogonID `0x6ce84e9`. On `DC-01`, the RDP transport from `10.10.1.35:54912` precedes the corresponding Type 10 sign-in, and the matching process creation records preserve the session bootstrap ancestry.
- The Macs have distinct Terminal and iTerm process trees and consistent process identities through exec. On `MAC-MROSS-01`, the same VS Code process also produces different edit lifecycles. An inode is created and unlinked, while a separate inode survives a temporary-file rename and later edits under the destination pathname. ES source and normalized eCAR representations preserve these distinctions.
- Linux syslog reflects host roles. The mail systems show distinct SMTP intake, queue, SMTP or local delivery, and removal stages. `FILE-LNX-01` has matching Samba user, client IP, share, path, and worker PID evidence. `DB-PROD-01` contains recurring `multipathd` messages, while three Linux client hosts carry NetworkManager events with embedded timestamps that lead their syslog envelopes by variable, measurable delays.
- The macOS SSH sessions have traceable network tuples, pre-auth service processes, native auth messages, user shells, and exit sequences. For the inbound session on `MAC-MROSS-01`, Zeek, eCAR, and Unified Log all carry source port `64841`. The native process evidence distinguishes the pre-auth service from the post-auth remote audit session.

## Detailed Analysis

### Scope and method

The endpoint inventory contained 23 hosts with eCAR, including 10 with paired Windows Security and Sysmon XML, 11 with Linux syslog, and two with ES, Unified Log, and zsh history. The records cover roughly six hours on November 2, 2026. All times below are UTC and short host names identify the matching `.meridianhcs.local` directories. I parsed the Windows XML by event type, joined processes on host, PID, case-folded full image path, and time, and checked explicit parent and logon fields where comparable. I joined macOS fork, exec, and exit records to eCAR using operation, PID, image, and nearest timestamp. I grouped Linux worker records by host, application, PID, or service-native queue ID as appropriate and sampled transport records for identifiable tuples.

The Windows release inferences rest on visible file versions. For example, WmiPrvSE reports `10.0.20348.1` on `DC-01` and `10.0.19041.1` on `WS-AJOHNSON-01`. The Mac ES records declare message `version=11` and contain arm64 executable metadata and macOS service paths. The exact macOS release is unconfirmed. The Linux syslog envelope is RFC 5424-shaped and some hosts identify Ubuntu Jammy update channels. The six-hour slice supports within-window checks. It provides limited evidence about day-to-day routine or processes and sessions that span the boundaries.

### Windows process trees, sessions, and endpoint identity

The process sample included 1,054 Security 4688 records, 1,048 Sysmon Event 1 records, 868 Sysmon Event 5 records, and 731 Sysmon Event 10 records. Within each Sysmon host, references to visible process GUIDs retained a single PID and image. Across visible create-to-exit pairs I found no process-access or parent-GUID reference more than 500 ms outside the owning process lifetime. I also found no Event 3 record more than one second outside that process GUID's visible lifetime and no attributed Event 1 process more than one second outside a paired visible logon-to-logoff window. The 18 Sysmon starts without a qualifying eCAR match are compatible with source selection or delay.

On `DC-01`, Sysmon Event 1 record `3289567` shows `winlogon.exe` PID 3564 with parent `smss.exe` PID 3544 at `13:46:14.6666655`. Security 4688 record `28247392` at `13:46:14.9139577` agrees on hexadecimal PIDs `0xdec` and `0xdd8`, and eCAR line 730 reports PID 3564 and parent 3544 at `13:46:14.846`. The process carries SYSTEM LogonID `0x3e7`. The target's eCAR inbound TCP/3389 flow starts at `13:46:08.325`, while Security 4624 record `28247393` at `13:46:16.6165582` carries client `::ffff:10.10.1.35`, port `54912`, and a separate user LogonID.

Security 4624 yielded 435 Type 5, 404 Type 3, 16 Type 10, 14 Type 2, seven Type 7, and two Type 9 records. For 398 Type 3 entries with a visible matching Type 3 4634, durations range from 1.309 seconds to about 2 hours 18 minutes, with an 11.041-second median. Fifteen matched Type 10 pairs have a much longer median of about 51 minutes. There are source-visible lock and unlock records, interactive session initialization, search workers, WMI, management agents, scheduled activity, and update-related processes. Workstation application launch patterns cover multiple browsers, Office, VPN software, and different editors. A single weekday slice cannot establish morning routines or repeat intervals across days.

### macOS native and normalized evidence

The clock test used integer arithmetic. I converted each wall-clock timestamp to UTC microseconds and subtracted 24 times that integer from the reported Mach value. This yielded exactly one value per Mac across ES and Unified Log. Wall time derived from a collector's monotonic clock anchor could explain the linear relation. The stronger indication of reconstruction is that the Mach fields themselves all fall on the wall-time microsecond grid and that repeated local groups share a phase across widely spaced fork events. The affine-clock and local-phase findings describe related timing evidence, so I discounted their overlap in the score.

On `MAC-MROSS-01`, ES lines 2–8 show a launchd fork followed by successive xpcproxy and Terminal execs at PID 29954, then child PIDs 29955 and 29956 for login and zsh. On `MAC-MROSS-02`, lines 1–10 show iTerm launch and a separate server process ahead of login and zsh. The PID and process start timestamp persist through exec, the exec target carries a new pidversion, and the responsible process can differ from the immediate parent. Of the 333 combined fork, exec, and exit records, 333 had an eCAR match by PID, image, event role, and a ten-second window. The source timestamps differ, often by roughly one second on the first Mac and a few hundred milliseconds on the second, which supports treating these as observations with source-specific delays.

For the inbound session on `MAC-MROSS-01`, Zeek `conn.json` line 6988 shows tuple `10.10.1.42:64841 → 10.10.1.41:22`, state `SF`, onset `16:02:00.961`, and duration 958.845299 seconds. The matching target eCAR FLOW at `16:02:03.441` precedes Unified Log acceptance at `16:02:07.079572` and eCAR USER_SESSION/LOGIN at `16:02:08.648`. ES lines 105–107 show a new audit session `100004`, two distinct forks, and the shell exec in PID 49193. Native shell exit at `16:17:59.861258` is close to the Zeek connection end at about `16:17:59.807`. The eCAR session logout follows at `16:18:12.653` with the same normalized logon ID and tuple as the login. These records support transport, authentication, and process lifetime as distinct phases.

The AppleSystemPolicy message at `15:42:09.009673` explicitly reports denial for PID 47104 and the MeetingAssist executable. The visible records support the denial, with no matching successful exec or child effects attributed to the blocked PID. The visibility of isolated selected native records limits inferences about other launch item registrations, execution, unloads, and removal.

The file sample also distinguishes pathname and inode. ES lines 68–70 show `review-notes.md` with inode `4398046511105` created, modified, and unlinked at `14:42:07.049419`. Lines 90–92 use a new inode `4398046511106` on a temporary pathname before renaming it to `review-notes.md` at `15:40:43.953903`. eCAR lines 391–394 preserve the replacement's object ID across rename, with later opens and closes on lines 470–471 and 557–558 retaining that ID. Another temporary inode replaces it at `17:53:15.722098`. This is coherent state tracking within the observed window.

### Linux service and workflow evidence

The APP-INT SSH episode begins with connection from `10.10.1.42:49188` at `15:01:35.930123`, followed by public-key acceptance at `15:01:40.910373`, PAM open at `15:01:41.026031`, and logind session 187 at `15:01:41.666643`. PID `3409226` closes the PAM session at `16:00:29.854865`. This is a plausible long-lived remote session. Other connections terminate in pre-auth, and some early close records fit sessions that started before the collection window. Bash histories have role-dependent vocabulary, including container and editor work on developer hosts and service and database inspection on servers. History records provide shell input and timing with limited authority about execution outcomes.

Samba record identity is otherwise consistent. For worker `2805623` on `FILE-LNX-01`, lines 167–172 identify the user and a write to `ClinicalResearch/Team/vendor-review.pdf`. Zeek connection UID `CPxLOcXcpT5L617XER9` and its SMB mapping and file records cover the same share and relative path at the same time. The matching eCAR inbound tuple uses source port `50546`, and eCAR FILE/WRITE includes the same worker PID and complete local path. The concern is the nearly universal short, single-file pattern across the population. A fleet of per-file clients or a targeted collection filter could contribute to that shape.

The Postfix totals themselves look coherent. For `6CCE75CDD7C` the three `delay=` values, 0.98, 1.06, and 1.15 seconds, track the elapsed time from the first SMTP record, and their delivery timestamps are separated by 84.192 ms and 84.191 ms. The first `delays=` component measures the age before the shared queue-manager phase. Those values swing by 130 ms within a single queue activation and local-delivery process. Variable service time can explain different later phases. Separate recipient-specific queue activations could explain the first component if they were visible. Here the intake, activation, and removal form one queue lifecycle. Similar divergence on both Linux mail hosts strengthens the inference that component values were assigned per recipient independently.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS ES and Unified Log | 354 records across two hosts and two source types | High. Every Mach value lies on an exact wall-time microsecond grid. Clock reconstruction during export is a plausible alternative. |
| `distribution_texture` | macOS ES | Three repeated fractional-time groups across both hosts | Moderate. Independent fork groups share exact microsecond phase over irregular whole-second offsets. Related to the clock finding. |
| `contract_gap` | Linux syslog, Postfix | Multi-recipient messages on both Linux mail hosts | Moderate to high. One queue entry reports recipient-specific pre-queue intervals for the same local agent. |
| `distribution_texture` | Linux syslog, Samba | 53 complete PID-linked share connections on one server | Moderate. A 52-of-53 single-file distribution and uniformly short share lifetimes concentrate around one workflow. |

## Realism Score by Category

- **Field format accuracy:** 8 — Windows, Linux, and Mac fields are generally plausible and parseable. Postfix phase semantics are weaker than its field shapes.
- **Temporal patterns:** 5 — SSH and Windows process lifecycles have credible timing, while the Mac clock grid and file-service durations exhibit strong regularity.
- **Cross-source correlation:** 9 — Process, session, and tuple joins preserve identity and usually preserve meaningful temporal ordering.
- **Behavioral realism:** 7 — Varied process trees and administrative activity coexist with highly concentrated Samba share behavior.
- **Environmental consistency:** 8 — Host roles, Windows release cohorts, and platform-specific source shapes are broadly credible within the six-hour window.

## Recommendations

- If this were synthetic, retain native Mach ticks independently of formatted wall time, and apply source-specific timestamp conversion and precision at export. Test for systematic loss of native tick precision and repeated microsecond phase across independent process lifetimes.
- If this were synthetic, calculate Postfix phase durations from the queue lifecycle. Reuse shared intake and queue-entry timestamps across recipients, and vary only stages with recipient-specific work or a recorded queue transition.
- If this were synthetic, add a measured mix of persistent and short Samba sessions with path and operation counts appropriate to each client. Keep share lifetimes independent of individual file operations while preserving the audit, endpoint, and transport relationships.
