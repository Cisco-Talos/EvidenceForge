# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 82  
**Synthetic-Confidence Score:** 72

## Executive Summary

The endpoint records show production-like process ancestry, account and session relationships, and file lifecycles across Windows, Linux, and macOS. I favor synthetic origin because the two Macs' wall and Mach timestamps follow an exact conversion down to one clock tick for almost six hours, Windows process audit timing has the same bounded one-sided pattern across ten hosts, and several Linux background services cycle through narrow message pools.

## Evidence For Synthetic

- [distribution_texture] Each Mac's entire `macos_endpoint_security.ndjson` has one fixed conversion between wall time and `mach_time`. At 24 MHz, the implied wall-time intercept spans 41 ns across 163 records on MAC-MROSS-01 and 41.33 ns across 174 on MAC-MROSS-02. That is within one tick on both hosts over about 5 h 45 min. A serializer that derives wall time from a single monotonic anchor could produce this, so it suggests generated or rebased timestamps rather than proving synthetic processes.
- [distribution_texture] Across ten Windows hosts, all 878 Sysmon Event 1 records matched a Security Event 4688 with the same PID, image, creator PID and command line. Every Security `SystemTime` followed its Sysmon counterpart by 35.116–648.900 ms, with a median of 139.7 ms. The recurring lower bound and absence of any reversals across hosts and process families count more than the join rate. For example, WS-AJOHNSON-01 recorded `svchost.exe` at 13:07:33.5098654Z (Sysmon 30309) and 13:07:33.6872322Z (Security 129954). Consistent provider ordering is plausible, but a shared fixed floor across the sample is unusual.
- [distribution_texture] Linux `syslog.log` contains 557 `irqbalance` records across 11 hosts. Each host emits only three or four distinct exact message bodies. WEB-EXT-01 emits 120 records in four forms, including 32 copies of the same skipped IRQ 86 report and 31 copies of the same two-move NUMA summary. APP-INT-01 emits 79 in four forms, including 22 copies of the zero-move NUMA summary. Stable hardware and selective severity filtering could explain some repetition. The narrow vocabulary, coupled with repeatedly identical counts of balancing moves on hosts with different roles, is more suggestive.
- [environment_or_collection_plausibility] The server `snapd` logs frequently reference the same desktop integration snap across unrelated services. WEB-EXT-01 reports checks for `snapd-desktop-integration` at 13:18:43.703793Z and 13:18:45.002047Z, followed by a completed task at 13:42:45.257708Z. APP-INT-01 reports waiting for its configure hook at 13:05:09.258186Z and completing a task for it at 13:57:04.535524Z. MAIL-EDGE-01 also reports waiting for that hook at 13:15:54.482475Z. A common image could explain installation. Repeated activity for that package on web, mail and application servers mildly reinforces the shared background message pattern.
- [weak_signal] Two TCP/88 self-connections on DC-01 have the same endpoints and PID in three endpoint sources, but eCAR calls them outbound while Sysmon records `Initiated=false` and Security 5156 records inbound. At 16:48:44Z, the tuple is `10.10.2.10:61856 → 10.10.2.10:88`, PID 2336, Security 28255504, Sysmon 3292004 and eCAR `b35a56ce-f6bf-40de-a311-66147a5e41b8`. A same-host connection can be observed from either side, which makes this weak evidence of inconsistent direction labeling.

## Evidence For Real

- Windows includes service, network, interactive, unlock and remote-interactive sessions. On WS-AJOHNSON-01, logon ID `0x26935ad` appears in a Type 2 logon at 13:51:50.8121121Z, a workstation lock at 18:20:13.0467127Z, and both a Type 7 logon and an unlock shortly after 18:34:37Z. Matching process evidence assigns the same session to the user's RDP client and Outlook launches.
- DC-01's Security event 1102 at 18:42:23.4604587Z uses the Eventlog provider and the `UserData/LogFileCleared` payload. Its record ID is 1, and subsequent 4689 records have IDs 2, 3 and 4. That is a convincing channel lifecycle inside the visible window.
- APP-INT-01 has a Linux SSH connection, accepted password, PAM open and logind session allocation under a single source tuple. It later records matching PAM and logind close evidence. The Zeek transport begins before authentication and ends near the close messages.
- The two Macs show distinct GUI terminal lineages and coherent process identities through exec. MAC-MROSS-01's Terminal launch maintains PID 29954 and its start time through `launchd → xpcproxy → Terminal`, while the ES audit token's PID version changes. MAC-MROSS-02 uses iTerm2, iTermServer and ShellLauncher in its local session. The remote Mac sessions have distinct audit session IDs and use different authentication methods.
- MAC-MROSS-01 shows realistic atomic-save file semantics. ES records inode `4398046511874` for the new temporary file, a modified close, and a rename over the previous target inode `4398046511704`. eCAR preserves the temporary file's object identity across that rename.
- Linux shell histories and Windows user process lists show role-specific activity. Lina Nguyen's workstation history includes 10 Git commands, six Vim commands and three each for npm and Cargo. On the Windows endpoints, Aisha Johnson and Marcus Chen have repeated MMC and RDP client activity, while Diego Ramirez's records include browser, VPN and Office processes. The two mail hosts show varying Postfix queue activity, with 15 queue IDs on MAIL-CLIN-01 and 36 on MAIL-EDGE-01.

## Detailed Analysis

### Scope and source identity

I examined endpoint evidence for 23 hosts over the visible November 2, 2026 window, approximately 13:00–19:00 UTC. Ten hosts supply Windows Security/Sysmon XML, eleven supply Linux-style syslog and two supply macOS Unified Log and Endpoint Security NDJSON. Each also has an eCAR export. Zeek connections were used for transport joins. I treated eCAR as normalized endpoint evidence and shell history as command input rather than execution outcome. The Mac ES records declare message version 11 and present ARM64 exec image fields. An exact macOS product build is unverified from these records, so I limited native comparisons to fields and relationships visible directly in the export.

### Windows processes, logons and network ownership

I joined process starts by host and numeric PID, taking the nearest Security 4688 and checking the image, parent PID and command line. Across 878 joined starts, those fields agreed. Security supplied one additional 4688 on DC-02. Across the sampled Event 1, 3, 5, 7, 11, 13 and 22 records, repeatedly observed Sysmon GUIDs kept the same PID, image and user where populated. Hash strings for the same path on the same host were stable. WS-AJOHNSON-01's Sysmon 30471 at 13:51:52.2128833Z identifies PID 5324, `mstsc.exe`, parent `explorer.exe` and logon ID `0x26935ad`. Security 130092 matches PID `0x14cc` and image at 13:51:52.3387918Z. Service and Windows background lineages include 32 `services.exe → svchost.exe` starts, Defender tooling, Group Policy refresh and disk cleanup activity. Session bootstraps show the expected relationships among `smss.exe`, `winlogon.exe`, `userinit.exe` and the user shell.

Joining 4624 and 4634 on host and non-built-in target logon ID yielded 355 pairs. The 342 Type 3 pairs were all forward in time, with 321 shorter than 30 seconds. Five unpaired logoffs were all in the first 37 minutes and had Type 2 or Type 10, consistent with already-established sessions when collection began. FILE-SRV-01 provided 43 complete handle lifecycles keyed by handle, logon ID and PID. All 43 opened and closed in order, with 37 recording an intervening 4663 access. Handle `0xfbe86bea` opened at 13:00:05.9704832Z, recorded a write access at 13:00:06.1459007Z and closed at 13:00:09.7044242Z under the same principal, logon ID and process.

I found 7,262 distinct per-host five-tuples represented in eCAR FLOW, Security 5156 and Sysmon 3. All agreed on PID. Two differed on direction, both DC-01 self-connections to Kerberos with source ports 60477 and 61856. For an ordinary outbound example, WS-AJOHNSON-01's `10.10.1.35:56794 → 10.10.2.25:22` appears in Security 130832 at 17:15:05.6619018Z, Sysmon 31305 at 17:15:05.8683833Z and eCAR `ecf0cc00-a5e2-4523-8397-7bb4c0573ca9` at 17:15:06.113Z.

### Linux execution and background activity

On APP-INT-01, Zeek UID `C8N2LnNnTEP2opGkI` puts the TCP/22 open at 13:18:31.702431Z. The sshd connection message follows at 13:18:36.174511Z, password acceptance at 13:18:44.903674Z, PAM open at 13:18:44.979510Z and eCAR login at 13:18:44.983Z. eCAR links Lina Nguyen to source port 60295 and session `246`. Zeek's transport ends at 14:01:23.420735Z, followed by PAM close at 14:01:25.277774Z and logind removal at 14:01:25.707630Z. The Linux files record both password and public-key successes, and they include workload-specific evidence such as Samba open/read/write and sharing-violation outcomes, mail queue IDs, and DB-PROD-01 multipath reports.

There are 359 ten-minute `sysstat` cron records on ten Linux hosts. Minute offsets differ in two groups, with one missed slot on FILE-LNX-01. The schedule is consistent with centrally managed periodic jobs and was not scored. The IRQ texture comes from program content at irregular timestamps. For instance, WEB-EXT-01 repeats the exact skipped-IRQ body at 13:01:02.707121Z and 13:01:05.535024Z while its other IRQ entries repeat just three alternative bodies over the full window.

### Mac clocks, process lifetimes and policy

I parsed the ES wall timestamps as integer nanoseconds and computed `125 × mach_time − 3 × UTC_nanoseconds` per event, which is three times the implied clock intercept for a 24 MHz counter. The full spans were 123 and 124 in that expression, or 41 ns and 41.33 ns. MAC-MROSS-01 ranges from 13:07:32.842963287Z at tick 24957221847462 to 18:54:59.850356172Z at tick 25457550024892. The five Unified Log entries also fit the corresponding host clock conversions within a microsecond, matching their exported timestamp precision. This measures a common clock conversion in the supplied export. Its origin could be replay, normalization or synchronized capture.

Native process lifetimes and their eCAR observations were joined by host, PID, exec image and a four-second search window. The first Terminal fork on MAC-MROSS-01 is ES global sequence 0 at 13:07:32.842963287Z, while its eCAR UUID `42357758-044f-42e1-ad70-182bc5d0d03a` appears at 13:07:34.021Z and persists into the Terminal exec. The paired Mac-to-Mac SSH sessions have TCP/22 opens followed by endpoint inbound flows, Unified Log acceptance, and ES shell execution. On MAC-MROSS-02 the accepted keyboard-interactive login at 14:24:33.539705Z is followed by the remote shell at 14:24:33.669125946Z. Its remote audit session ID is 100003, distinct from local iTerm-related audit session 100002. eCAR logout follows the server's visible ES exit by about ten seconds on both Macs. That lag can reflect delayed normalized session closure and did not independently affect the score.

On MAC-MROSS-01, eCAR shows the endpoint inventory plist created at 13:21:47.359Z. A subsequent eCAR job-control record for PID 32290 corresponds to ES executions of `xpcproxy` and `sw_vers` at 13:31:23.851023637Z and 13:31:23.857061767Z, then exit at 13:31:24.247862402Z. The later file deletion is a distinct observation. The visible process and file records support activation and file removal, while the registration and unload states remain unverified. The AppleSystemPolicy message at 15:42:09.009673Z says it would not allow MeetingAssist PID 47104. I found no matching successful ES execution or eCAR process start for that app. This is compatible with the policy observation and gives no evidence of successful execution.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | macOS Endpoint Security and Unified Log | 337 ES events on both Macs, with five Unified Log checks | Largest effect. The fixed clock intercept holds to one hardware tick for nearly six hours on both systems. A common export conversion could explain it. |
| `distribution_texture` | Windows Sysmon and Security | 878 matched starts on 10 Windows hosts | Substantial effect. All Security records lag Sysmon with a shared floor and similar bounded scale, including across user and service processes. |
| `distribution_texture` | Linux syslog | 557 IRQ records on 11 Linux hosts | Substantial effect. Irregularly timed records repeatedly reuse only three or four exact strings per host, including identical reported action counts. |
| `environment_or_collection_plausibility` | Linux syslog | Web, mail and application server examples | Minor effect. Common desktop snap activity across distinct server roles could arise from a shared image. |
| `weak_signal` | eCAR, Sysmon and Security | Two DC-01 local Kerberos tuples | Minimal effect. Same-host client and server observations may explain different direction labels. |

## Realism Score by Category

- **Field format accuracy:** 9 — Native Windows fields, Mac audit tokens and file metadata, and Linux syslog envelopes are internally plausible.
- **Temporal patterns:** 6 — Individual session timelines work, while Mac clock conversion and Windows creation lag show unusually regular source timing.
- **Cross-source correlation:** 9 — Process, file and session identities line up across sources, with ambiguous direction on two self-connections.
- **Behavioral realism:** 7 — User and server activity varies by role, though Linux IRQ message vocabulary and count diversity are narrow.
- **Environmental consistency:** 8 — Windows, Linux and macOS roles are coherent overall, with frequent desktop snap activity on several server roles.

## Recommendations

- If synthetic, model the acquisition clock for each source. When native wall time and Mach time are independently captured, model the precision and drift of that capture. When the serializer derives one from the other, record that relationship in the export profile.
- If synthetic, use observed per-provider Windows process publication latency, with realistic variations by host load and collection path. Preserve process identity while calibrating the relative timing on matched 4688 and Sysmon 1 records.
- If synthetic, have Linux IRQ messages follow changing observed state, including activity counts, IRQ mappings and the host's logging level. Gate snap background activity on the package inventory associated with each host role.
- If synthetic, preserve the client or accept-side observation in normalized same-host flow records so direction can be compared directly with the corresponding Sysmon and WFP events.
