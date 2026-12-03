# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 95  
**Synthetic-Confidence Score:** 84

## Executive Summary

Sysmon assigns two IDs to active processes and logging threads simultaneously on two Windows hosts. Security and eCAR independently corroborate the process lifetimes, and a consistent minimum delay between Windows process-create sources adds evidence of generated timing. Linux SSH and macOS process lifecycles hold up well under cross-source checks.

## Evidence For Synthetic

- [hard_contradiction] On MAIL-FIN-01, Sysmon records 781245 and 781274 bracket `dllhost.exe` PID 4112 from 15:20:52.684 to 15:25:19.210 UTC on November 2. Three interior records report that same integer as `System/Execution/@ThreadID` under reporting PID 2904. Record 781260 is one example at 15:23:44.698. Windows allocates active process and thread IDs from a shared namespace. Security records 1447951 and 1448003 independently establish the process lifetime for PID `0x1010` (4112).
- [hard_contradiction] The same defect appears on WS-EBROOKS-01. Sysmon records 359964 and 360001 bracket `dllhost.exe` PID 4804 from 16:21:00.208 to 16:43:12.264. Seven interior records attribute thread 4804 to reporting PID 1888, including record 359982 at 16:33:41.923. Security records 949847 and 949930 corroborate the process identity as `0x12c4` (4804). The repetition across workstation and server roles strengthens the finding.
- [distribution_texture] All 914 unique same-host process-create pairs have Security 4688 timestamped 35.2–648.9 ms after Sysmon 1, with a 138.1 ms median. The observed minima on all ten hosts lie within 35.2–42.2 ms despite differing Windows builds and event volumes. The evidence is the shared directional delay and tight lower edge. Different provider paths or a shared export pipeline could account for some of the shape.
- [environment_or_collection_plausibility] WS-MCHEN-01 predominantly reports Windows system executables with build `10.0.22621.1`. Its serviced `TiWorker.exe` path contains `10.0.22621.3155` (Sysmon record 525532). Nonetheless, the in-place `System32\gpresult.exe` reports `10.0.20348.1` (525443), and `System32\mstsc.exe` reports `10.0.19041.1` in eight launches (first visible record 525238). On WS-PPATEL-01, another predominantly 22621 host, three `gpupdate.exe` launches report `10.0.19041.1` (first record 739942). Version resources describe individual executables, and separately serviced or copied binaries remain possible. I gave this limited weight.

## Evidence For Real

- Windows process trees have credible ownership across the visible roles. WS-DRAMIREZ-01 Sysmon record 319963 has `services.exe` PID 5752 starting SYSTEM-owned `spoolsv.exe` PID 6696 in session 0. Security record 235849 gives the same IDs in hex (`0x1678` and `0x1a28`). The workstations show search indexer workers and interactive application launches. WS-MCHEN-01 shows more MMC, RDP client, PowerShell, and SSH activity than other workstations in the extract. `taskhostw.exe` hashes remain stable within hosts and separate into four observed build groups across the ten hosts.
- Windows session evidence preserves distinctions among interactive sign-ins, network and service sessions, workstation lock/unlock, and RDP disconnect/reconnect. On WS-AJOHNSON-01, records 130089, 130961, 131017, and 131018 link local interactive logon, lock, Type 7 unlock authentication, and the unlock event through LUID `0x26935ad`. The separate Type 10 session `0x278d30f` carries its own RDP session name and reconnect history.
- Linux evidence differs materially by role. FILE-LNX-01 syslog lines 27–32 link Kerberos authentication, a Samba share connection, file open/read/close, and share disconnect. The mail servers carry Postfix queue activity and Dovecot records, DB-PROD-01 carries storage multipath events, and desktop systems have GNOME, NetworkManager, and firmware/update activity. Linux Bash histories show correspondingly different tool usage, including development activity on WS-LNGUYEN-01 and database clients in DB-PROD-01 user history.
- macOS Endpoint Security exports preserve process identity through fork and exec, and the two hosts have different Unified Log boot UUIDs and different terminal application lineages. Network, native, and normalized records agree on the client tuples in both observed Mac-to-Mac SSH sessions. Native VS Code file records on MAC-MROSS-01 distinguish temporary creation, close, and rename during ordinary editing.

## Detailed Analysis

### Windows process lifetime and provider metadata

I checked 10 Windows hosts, 11 Linux hosts, and 2 macOS hosts using native-style host exports and eCAR. All timestamps below are UTC on November 2, 2026. Windows process joins used host, integer PID, image path with case normalized, and a four-second timestamp tolerance. The 914 Sysmon Event 1 matches in Security 4688 were unique within that window, and every matched creator PID agreed. I also found 900 same-host eCAR PROCESS/CREATE matches within that window. The joins establish reliable process identity for the following conflict.

| Host | Active process evidence | Conflicting Sysmon provider metadata | Independent eCAR evidence |
| --- | --- | --- | --- |
| MAIL-FIN-01 | Sysmon records 781245 / 781274. Process GUID `{bef5213c-aa54-6ae8-7302-00008f71b1a5}`, PID 4112. | Records 781260, 781261, and 781271 report `ProcessID="2904" ThreadID="4112"` in the System Execution header. | Lines 402 and 415 identify the same normalized process object at 15:20:52.853 and 15:25:19.281. |
| WS-EBROOKS-01 | Sysmon records 359964 / 360001. Process GUID `{2fa70b62-b86c-6ae8-9a02-0000278c3f40}`, PID 4804. | Seven records report `ProcessID="1888" ThreadID="4804"` inside the lifetime, including 359965 at 16:22:19.242 and 359982 at 16:33:41.923. | Lines 454 and 493 identify the same normalized process object at 16:21:00.578 and 16:43:12.476. |

The conflict involves the Sysmon XML header's execution thread, distinct from the process identified by the event payload. The overlaps last far longer than the observed differences in provider timestamping. A sanitizer or exporter that independently rewrote the IDs in headers and payloads could create this defect in an otherwise real capture. The records provide no mapping that demonstrates such a transformation.

One further indicator is less decisive. On DC-02, Sysmon Event 10 record 1370655 at 15:36:27.405 gives `SourceThreadId=3156` for `svchost.exe` PID 5128. Event 3 record 1370654 at 15:36:27.170 places execution thread 3156 under Sysmon reporting PID 2000. Across the capture, eight Event 10 records assign the TID to PID 5128 and 984 headers assign it to PID 2000. The rows are timestamped separately, leaving TID reuse possible here.

### Windows sessions and timing

The initial Type 2 login for LUID `0x26935ad` at 13:51:50.812 on WS-AJOHNSON-01 precedes its `userinit.exe` at 13:51:50.950 and `explorer.exe` at 13:51:51.414. The same LUID appears later in Type 7 records, consistent with unlocking an existing session. On the same host, `RDP-Tcp#3` uses LUID `0x278d30f` across 4779/4778 transitions and logs off at 18:55:02.151. A pre-window session can account for the independent 13:35:35 Type 2 logoff. Server logs include substantial Type 3 and Type 5 activity, and built-in service identities use their reserved IDs.

The Security-minus-Sysmon timing floor recurs across roles and builds. The smallest gaps observed were 35.2 ms on WS-EBROOKS-01, 36.6 ms on DC-02, 37.5 ms on FILE-SRV-01, and 42.2 ms on WS-PPATEL-01. In the eCAR joins, the same comparison had a median of 163.9 ms and one negative value. Provider recording and normalized observation are distinct time points. The repeated delay floor in Security 4688 is corroborating evidence, separate from the process/thread identity conflict.

### Linux SSH, background activity, and histories

Of 54 Linux `sshd` acceptance rows across eight hosts, 53 matched inbound eCAR FLOW and success LOGIN rows by host and client address/port. The FLOW preceded authentication in all 53, by 4.93–13.88 seconds. On APP-INT-01, `10.10.1.21:60295 → 10.10.2.30:22` starts at 13:18:31.702 in `zeek-core/conn.json` (UID `C8N2LnNnTEP2opGkI`), appears in eCAR at 13:18:33.006, and reaches acceptance, PAM open, and logind session 246 between 13:18:44.904 and 13:18:45.412. eCAR logs out the same session object at 14:01:25.284. FILE-LNX-01 lines 2–5 and 131–132 establish analogous beginning and ending phases for PID 2768871 and logind session 179. The offset from Zeek close to PAM close varied across matched sessions.

Ten hosts with sampled cron records each show 36 sysstat invocations over the six-hour window, split between minute offsets `:05` and `:06` per host and repeated every ten minutes. A shared cron schedule explains that regularity. SSH and interactive histories include both commonplace diagnostic tools and role-specific work. The visible window and scoped collection support conclusions about the observed sequences and provide limited evidence about full-day usage or boot coverage.

### macOS process identity, authentication, and policy

The two native Endpoint Security exports contain 347 version-11 notification rows across fork, exec and exit, plus file events on MAC-MROSS-01. MAC-MROSS-01 rows 1–3 show PID 29954 inheriting the launchd image, then executing xpcproxy and Terminal. Its process start stays at 13:07:32.842963 while its PID version advances 2486906 → 2486907 → 2486908. The normalized eCAR records retain one process object and three execution identities. Terminal's descendant PID 29956 becomes zsh with audit UID 501, audit session 100002, POSIX session 29955, PPID 29955, and responsible PID 29954. These are separate identity fields with coherent values. The native Mach and wall clocks also agree to about a microsecond under a 24 MHz rate for the visible Endpoint Security and Unified Log records on each host.

On MAC-MROSS-02, `10.10.1.41:59201 → 10.10.1.42:22` begins at 14:24:26.148 in `zeek-core/conn.json` (UID `CzW9XFJdXc5XMn68Ai`) and appears as inbound eCAR FLOW at 14:24:26.949. Unified Log records `sshd-session` PID 219 accepting authentication at 14:24:33.540. Native ES then shows the user child PID 234 and shell PID 235 under audit session 100003. The eCAR SSH session uses a different normalized logon ID, `0x11f4930f`, and reports logout at 14:35:09.840. The daemon and child exit observations and transport close support that lifecycle. MAC-MROSS-01 shows the reciprocal tuple in a later session, with public-key acceptance at 16:02:06.477. Native file evidence also holds together. MAC-MROSS-01 ES rows 89–91 show VS Code creating and closing a temporary file before a rename at 15:40:43.954.

MAC-MROSS-01 Unified Log row 2 records an AppleSystemPolicy rejection for the MeetingAssist path and candidate PID 47104 at 15:42:09.010. It establishes a policy refusal. The visible rows establish no corresponding successful child execution or subsequent launch-item state. I treated the native notifications as observations and assessed the supplied process and file transitions without assuming an OS release from the ES message version.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on the score |
| --- | --- | --- | --- |
| `hard_contradiction` | Windows Sysmon, corroborated by Security and eCAR | Ten interior records across MAIL-FIN-01 and WS-EBROOKS-01 | Decisive. The reported PIDs and execution TIDs overlap in the same host namespace during confirmed process lifetimes. |
| `distribution_texture` | Windows Security and Sysmon | 914 process-create matches across ten hosts | Moderate. Every 4688 trails Sysmon 1 by at least 35.2 ms, and host minima cluster within 7 ms. |
| `environment_or_collection_plausibility` | Windows Sysmon process metadata | WS-MCHEN-01 and WS-PPATEL-01 | Small. Several in-place system tools report a different build from nearby components. Per-component servicing or custom images are plausible. |

## Realism Score by Category

- **Field format accuracy:** 7 — The formats read coherently, with a material Windows execution-header identity defect.
- **Temporal patterns:** 7 — SSH, sessions and ordinary activity show variation, while Windows process-create delays have a shared lower bound.
- **Cross-source correlation:** 9 — Process ownership and session transport reconcile across independently formatted records, including the records that expose the Windows defect.
- **Behavioral realism:** 8 — Application use, background tasks, Linux service behavior, and Mac process lineages fit their visible contexts.
- **Environmental consistency:** 8 — Roles and most binary builds remain consistent within hosts, with a few Windows component-version exceptions.

## Recommendations

- If this were synthetic, allocate Windows process IDs and provider thread IDs from a shared host namespace. Validate every `System/Execution` TID against active process lifetimes, and hold assignments across all records for the emitting process and thread.
- If this were synthetic, calibrate Windows process creation timestamps against native provider measurements by Windows build and collection path. Preserve the process identities across records while representing the observed clock and recording-delay distributions.
- If this were synthetic, bind Windows executable paths, hashes, and version resources to a coherent per-host software inventory. Represent build exceptions in terms of the relevant component or its separately installed binary.
