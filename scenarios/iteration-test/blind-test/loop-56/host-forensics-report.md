# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic
**Verdict Confidence:** 96
**Synthetic-Confidence Score:** 83

## Executive Summary

The endpoint data preserves many properties of a production collection, including Windows process identity across Security, Sysmon and eCAR and reciprocal macOS SSH sessions visible at the endpoint and network sensor. The strongest synthetic evidence is in the native-looking macOS records, where multiple clusters of interactive shell forks repeat their fractional timestamp within less than a microsecond across irregular gaps, and five files created hours apart are assigned the consecutive inodes starting at exactly 2^42. Several fleet-wide Windows and Linux distributions reinforce the verdict, with plausible collection or configuration explanations for those weaker signals individually.

## Evidence For Synthetic

- [distribution_texture] On `MAC-MROSS-01`, `macos_endpoint_security.ndjson` lines 38, 41, 44 and 47 record four forks of local shell PID `29956` at `13:48:41.198588334Z`, `13:49:08.198588166Z`, `13:49:43.198588671Z` and `13:50:02.198588398Z`. The gaps are approximately 27, 35 and 19 seconds, yet the phase spread is only 505 ns. The same file has another three-fork cluster at `.487145` (lines 59, 62 and 65). `MAC-MROSS-02` independently repeats the pattern at `.965208` with 22- and 41-second gaps (lines 83, 86 and 89). The fork clock travels with the repeated phase in the native records; this signal is distinct from the seconds resolution of the shell histories.
- [distribution_texture] `MAC-MROSS-01` Endpoint Security create notifications report distinct files with inodes `4398046511104` through `4398046511108`, exactly `2^42 + 0..4`, all on `st_dev=16777240`. These are all five visible notifications of this type, from `14:39:29.808867699Z` through `18:32:10.350172502Z`. This is an unusually tidy allocation pattern in an active user environment. It could also arise if inode sanitization assigned contiguous identifiers, a transformation the evidence cannot resolve.
- [contract_gap] On `MAC-MROSS-02`, the local zsh recorded for outbound SSH PID `17360` at `16:01:48.534Z` is also the parent of `/bin/cat` PID `17785` at `16:05:43.042Z`, while the SSH process and its Zeek connection are still active until `16:17:59Z`. Both children have tty `/dev/ttys000` and POSIX session `88416`. The visible invocation requests a tty and has no trailing background operator in the shell history. Job control or an omitted transition could explain overlap, so this is a moderate concern about the visible foreground lifecycle.
- [distribution_texture] In `DC-01/windows_event_security.xml`, 140 matched Security type 3 logons span approximately `1.31–30.04` seconds from 4624 to 4634. All 61 such pairs on `FILE-SRV-01` finish in `1.65–28.65` seconds. These tight upper bounds across distinct DC and file-sharing workloads sit alongside visibly longer remote interactive logons and a long type 3 pair on `DC-02`. A collector or workload that selects short transactions could produce a similar effect.
- [environment_or_collection_plausibility] Each of the 10 Linux hosts displaying the Debian-family sysstat cron entry shows exactly 36 identical invocations at its fixed ten-minute phase. On each of the same 10 hosts, the observed `anacron` start lands in the first 28 minutes of the six-hour window. The hosts span a laptop, desktops, mail, proxy, file, monitoring and web servers. A fleet image and a shared maintenance window could explain the common schedule. Its concentration across diverse roles provides weak corroboration.

## Evidence For Real

- Native Windows process identity survives multiple cross-checks. For example, `WS-MCHEN-01` Security 4688 record `948727` and Sysmon 1 record `525182` identify PID `7220`, `svchost.exe`, parent `services.exe` PID `5872`, and the same Schedule service launch. Sysmon gives a stable process GUID, System integrity and executable hashes. Local process ancestry includes `smss.exe`, `winlogon.exe`, `userinit.exe` and `explorer.exe`, and the shell and service process roles generally fit their users and hosts.
- Windows authentication varies by role. `DC-01` and `DC-02` carry heavier network, credential validation and Kerberos traffic. `WS-MCHEN-01` pairs Security 4800 and 4801 for session `5` with a type 7 unlock on LUID `0x6c86005`, and a separate type 9 credential-use logon has a matching 4634 under its own LUID. `DC-01` Security event 1102 at `18:42:26.6435322Z` uses `UserData/LogFileCleared`, and the visible record IDs reset from `28260826` to `1`, followed by post-clear events.
- Linux authentication shows differentiated password and public-key use, stable UID and key identity across a user's servers, and coherent `sshd` and PAM timing. `FILE-LNX-01/syslog.log` lines 111–113 and 170 track PID `2794047`, `priya.patel`, source port `65123` and the same SSH session through connection, authentication, PAM open and PAM close. Its Samba evidence independently carries host-appropriate share names, account identity and PID across connect, open, read, close and disconnect.
- The macOS records distinguish the local Terminal and iTerm launch trees from remote shell trees. On `MAC-MROSS-01` local PID `29954` transitions from `launchd` through `xpcproxy` to Terminal, while separate PID `29956` becomes the user zsh. On `MAC-MROSS-02`, iTerm's server, `login` and ShellLauncher appear in the local branch. Forked process identity, image changes on exec, and audit session and POSIX session fields remain distinguishable. Across the two Macs, process image identity is internally stable, while native file and process records retain distinct paths and persistent identifiers.

## Detailed Analysis

### Scope and method

I examined the `2026-11-02` window, approximately `13:00–19:00 UTC`, using the endpoint exports for 10 Windows, 11 Linux and two macOS hosts. I parsed Windows XML and native/normalized JSON exports and joined only directly observable identifiers. Windows process comparisons used host, PID and the closest same-kind timestamp within two seconds with subsequent image and command checks. I compared exact network five-tuples where network evidence clarified host activity. A start or stop beyond the observation window is compatible with the verdict in either direction.

### Windows and endpoint normalization

Of 900 Security 4688 process creates, 892 have a Sysmon 1 join and 890 have an eCAR PROCESS/CREATE join under the stated window. The joined images agree, and the Sysmon joins also agree on command line. Of 775 Security 4689 terminations, 770 join Sysmon 5 and 765 join eCAR TERMINATE with matching images. Across visible Sysmon GUIDs with PID and image fields, I found zero GUID/PID or GUID/image conflicts and zero reversed matched create/terminate pairs. In separate eCAR checks across all 23 hosts, no paired visible process UUID terminated before its create or acted over one second outside its observed lifetime. Unmatched rows can reflect source policy or the observation window.

The workstations show role and user differentiation within the collection. For example, `WS-MCHEN-01` records seven explorer-launched `mstsc.exe` processes and five explorer-launched PowerShell processes, while `WS-DRAMIREZ-01` shows browser, Outlook, Acrobat and cloud sync launches with no explorer-launched `mstsc.exe` in the window. `WS-PPATEL-01` shows administrative console and Postman use. On `WS-MCHEN-01`, Sysmon IDs 1 and 10 show `services.exe` as the parent of Windows service processes and performing low-access queries against LSASS. The same host's first outbound WFP record, Security `948718`, joins eCAR `ecar.json` line 1 and Zeek `CjSGZKQ67xJaeVnCUfu` on `10.10.1.31:58172 → 10.10.2.11:53/udp`, with endpoint PID `5916` identified as `svchost.exe`.

### Linux authentication, background, and user activity

For `FILE-LNX-01` the observed inbound SSH from `10.10.1.32:65123` opens at Zeek `14:02:22.063Z` (`CerI2rEKcNEYCEu1hm`), reaches eCAR FLOW at `14:02:23.716Z`, shows syslog `Accepted publickey` at `14:02:30.946914Z` and PAM open at `14:02:31.029313Z`. Zeek transport closes at `15:01:21.993Z` and PAM closes at `15:01:25.792166Z`. In the same host's syslog, PID `2774665` ties the `Shared` share connection at `13:15:01.230413Z` to the file open/read/close and subsequent disconnect at `13:15:04.795321Z`. Two SSH close-only records near `13:01Z` are compatible with pre-window sessions.

Bash histories show the expected differences between a developer workstation (`WS-LNGUYEN-01`, with git, editors and Docker) and database access (`DB-PROD-01`, with database tools). The exposed web host's 899 kernel UFW rows preserve an increasing kernel clock across the collection. The wall-clock-minus-kernel-time difference has only 0.239 seconds of total spread. A shared Linux baseline is credible, with Samba, Postfix and workstation-specific services providing further role distinctions. The unusually concentrated service schedule is independent of this positive role differentiation.

### macOS process, file, and session evidence

The native Endpoint Security messages report `version=11` on both Macs, distinct from the Unified Log shape and the eCAR normalization. The visible `fork`/`exec`/`exit` sequences distinguish process lifetime from successive exec images. A nominal 24 MHz conversion of the Mach clock yields consistent per-host origins with the Unified Log entries. An OS marketing release or build was not established by the supplied records. In particular, execution of `sw_vers` does not supply its output. I did not assign a native-schema defect based on unverified release or serializer assumptions.

`MAC-MROSS-02` accepted the inbound connection from `10.10.1.41:49432` at `14:24:36.538885Z` in its Unified Log. Zeek `CMpBIF5TXpAordeenzf` and inbound eCAR FLOW precede acceptance, its native `sshd-session`→`zsh` transition follows at `14:24:36.633124286Z`, and its shell exit at `14:34:59.763780461Z` is compatible with Zeek and the source client exit. The opposite direction at `16:02Z` shows the same transport-authentication relationship. The simultaneous local child activity on one outbound client and repeated fractional fork phases merit attention even with this credible cross-source ordering.

The macOS file metadata also preserves correct continuity where it is visible. On `MAC-MROSS-01`, the first temporary review-notes file retains inode `4398046511106` through the rename and later writes, and the replacement gets `4398046511107`. eCAR similarly retains object `777a76cf-63d8-5558-a901-378208713ca3` through the first rename and subsequent closes, then uses the replacement's different identifier. Those consistent identities sharpen the allocation-pattern observation. The log-visible identifier values are part of content, separate from the timestamp metadata of the supplied files.

`MAC-MROSS-01` Unified Log line 2 records an AppleSystemPolicy rejection for MeetingAssist at `15:42:09.009673Z`, PID `47104`. This supports a blocked attempt. The eCAR create and delete of the endpoint-inventory plist on each Mac establish those file actions while registration, activation and unload require their own evidence. I treated the timing of separate `/usr/bin/sw_vers` executions as process observations and did not infer a plist-to-job causal link from timing alone.

## Synthetic Indicator Summary

| Category | Source family | Scope | Weight in the synthetic-confidence score |
| --- | --- | --- | --- |
| `distribution_texture` | Native macOS Endpoint Security | Ten forks in three clusters across both Macs | High. Irregular whole-second delays repeat their fractional clock phase with sub-microsecond spreads. |
| `distribution_texture` | Native macOS file metadata | Five file creates on `MAC-MROSS-01` over nearly four hours | High. Exact consecutive identifiers start at a power-of-two boundary. An undocumented remapping remains possible. |
| `contract_gap` | macOS Endpoint Security, zsh history, eCAR, and Zeek | Local client shell on `MAC-MROSS-02` around `16:01–16:18Z` | Moderate. A visibly tty-requesting SSH client overlaps another local child of the same shell. Omitted job control is a competing explanation. |
| `distribution_texture` | Windows Security | 201 matched type 3 pairs across DC and file server | Moderate. The bulk of the lifecycles falls below the same narrow duration threshold despite distinct workloads. |
| `environment_or_collection_plausibility` | Linux syslog | Ten hosts with visible cron and anacron | Low. The start concentration supports the assessment, while a common fleet image and maintenance policy are plausible. |

## Realism Score by Category

- **Field format accuracy:** 8/10 — Windows event structure and native/normalized identity fields are persuasive, with highly patterned native file identifiers on a Mac.
- **Temporal patterns:** 5/10 — The six-hour schedule and source delays show variety, but sub-microsecond fork phase repetition is pronounced.
- **Cross-source correlation:** 9/10 — Strong process and tuple identity, plus credible network and authentication ordering across native and normalized records.
- **Behavioral realism:** 7/10 — Workstation and server behavior differ by role, with a local shell lifecycle ambiguity and short Windows network-logon distributions.
- **Environmental consistency:** 8/10 — Windows domain, Linux server roles and macOS local and remote trees are coherent, with Linux fleet scheduling unusually concentrated.

## Recommendations

- If this were synthetic, vary the fractional timing of interactive shell activity while preserving history ordering and native clock consistency. Keep per-process fork, exec and exit relationships coherent when varying high-resolution timestamps.
- If this were synthetic, allocate file IDs with plausible volume-level spacing while preserving identity across rename and replacement. Document identifier remapping when applicable so an allocator artifact can be distinguished from a privacy transformation.
- If this were synthetic, capture the visible shell or job-control transition that permits local child execution during an interactive outbound session, or sequence the local child using the same foreground lifecycle as the SSH client.
- If this were synthetic, base network logon duration and maintenance distributions on the observed service and host profile. Preserve real fixed cron phases where a common configuration accounts for them.
