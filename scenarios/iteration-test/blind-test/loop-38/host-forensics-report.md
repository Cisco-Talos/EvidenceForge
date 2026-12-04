# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 72  
**Synthetic-Confidence Score:** 63

## Executive Summary

The strongest authenticity concerns are a sharp duration ceiling for network logon sessions on both domain controllers, a narrow Linux daemon message vocabulary shared across server roles, and a macOS history export that records zero elapsed seconds even for commands with long, independently visible lifetimes. The endpoint evidence otherwise holds up well, including Windows process identities, Linux SSH session boundaries, and macOS exec transitions, so I judge the data likely synthetic with meaningful room for production collection or export effects.

## Evidence For Synthetic

- [distribution_texture] In `DC-01/windows_event_security.xml` and `DC-02/windows_event_security.xml`, 294 of 297 joined Type 3 4624→4634 pairs ended in under 30 seconds. The longest on either controller was 30.350 seconds. The near-identical ceiling persisted across machine and user accounts and both recorded authentication packages, while the same event types on other Windows hosts include much longer sessions. On DC-01, records 28245423→28245442 and 28250256→28250277 span 22.816 and 30.350 seconds, respectively. The cutoff is consistent with a shared session-duration policy, which could also be a production implementation.
- [distribution_texture] Linux server `syslog.log` files repeatedly cycle through small `irqbalance` vocabularies. Each of APP-INT-01, DB-PROD-01, FILE-LNX-01, LOG-MON-01, MAIL-CLIN-01, MAIL-EDGE-01, PROXY-01 and WEB-EXT-01 has exactly four distinct message bodies from `irqbalance` despite 44–83 rows apiece and differing IRQ and interface choices. The size of each host-specific vocabulary is more telling than any individual repeated message. Stable interrupt assignments and a narrowly filtered export could account for some repetition.
- [contract_gap] All 45 rows across both `zsh_history/maya.ross.zsh_history` files store zero elapsed seconds. On MAC-MROSS-01, history line 8 at 14:24:12 matches the full argv of native ES exec PID 38274 at 14:24:12.592931Z, whose exit is at 14:34:59.773701Z and whose TCP session is separately observed. MAC-MROSS-02 history line 9 similarly matches PID 9189 at 15:01:22.462231Z, which exits at 16:00:42.306731Z. This field loses meaningful duration across the export. An incremental or shared shell history configuration that persists commands before completion could produce zeros on real systems, so this is supporting evidence rather than a proven native contradiction.
- [weak_signal] Ten Linux hosts across server and workstation roles each yield exactly 36 `CRON` rows of a single sysstat command and nothing else under that program tag. The only two schedule phases are minute 05 or 06, plus 10-minute increments. On APP-INT-01 the sequence starts at 13:05:00.304063Z, while WS-OHADDAD-01 starts at 13:06:00.143827Z. Standard packages or an export filter can readily explain the regularity, so the uniform composition carries little weight by itself.

## Evidence For Real

- The ten Windows hosts yielded 1,048 Sysmon Event 1 records. Each had a Security 4688 counterpart on the same host within two seconds, joined by PID and image, with consistent parent PID and command line. On WS-AJOHNSON-01, Sysmon Event 1 record 30296 shows `dllhost.exe` PID 5124 under `svchost.exe` PID 4304 at 13:02:04.852745Z. Security 4688 record 129948 expresses those PIDs in hex as `0x1404` and `0x10d0` at 13:02:04.973722Z. The eCAR CREATE at 13:02:05.100Z and TERMINATE at 13:03:27.104Z share object ID `79ce4d31-504d-487d-aed6-84723abf52d7`.
- The native macOS sources distinguish local Terminal or iTerm ancestry from remote `sshd-session` ancestry, and distinguish exec image transitions from process replacement. MAC-MROSS-01 shows a remote zsh process at 16:02:07.266207Z with PID 49193, effective UID 501, audit session 100004 and tty `/dev/ttys002`. The local Terminal session uses a different audit session and tty. The native file lifecycle also tracks the specific file through a save and rename rather than relying solely on pathname.
- Linux workload signals vary by role. MAIL-EDGE-01 has a Postfix SMTP, cleanup, queue and delivery sequence for queue ID `94CB7CDEF` around 13:08:51–13:09:04Z. FILE-LNX-01 has Samba audit operations, and WS-LNGUYEN-01 shows NetworkManager and a DHCP lease sequence with a renewal interval that predicts the next request closely. These records look like distinct application and host activity, with some shared distribution-level messages.
- WEB-EXT-01 shows coherent host and wire observations. Its 13:00:07.508067Z kernel block for `185.220.233.25:35968 → 10.10.3.10:8443` joins to `zeek-dmz/conn.json` UID `CCmcfMCDz7kJtIpbt4`, with state `S0`, history `S` and one 52-byte originator IP packet. For all 688 block records, the nearest matching observed protocol and four-tuple within 12 seconds showed `S0`. This makes the interpretation of that source pair coherent.

## Detailed Analysis

### Scope and method

The visible endpoint window is approximately 13:00–19:00 UTC on November 2, 2026. Paths in this report abbreviate host directories by omitting the shared DNS suffix. I parsed the Security and Sysmon XML on ten Windows hosts, eCAR NDJSON on 23 endpoints, syslog on eleven Linux hosts and both macOS hosts’ native ES, Unified Log and zsh history exports. I used Zeek only to corroborate selected endpoint actions. I treated process and session initiations and terminations outside collection as possible, and used event-level identifiers for ordering checks where those identifiers were available.

### Windows process and session lifecycles

The process trees show plausible divisions of work. `explorer.exe` launches browsers on workstations, `services.exe` launches `svchost.exe` and updater services, and `SearchIndexer.exe` starts the associated protocol and filter hosts. For example, Sysmon Event 1 record 30328 on WS-AJOHNSON-01 shows `TiWorker.exe` under `svchost.exe`, as SYSTEM in terminal session 0, while records 30406–30407 show a separate `smss.exe → winlogon.exe` transition for session 3. DC-01 and DC-02 concentrate much of their process activity in `WmiPrvSE.exe`, `taskhostw.exe`, `dllhost.exe` and `conhost.exe`. On WS-MCHEN-01, the process run includes seven Explorer-launched `mstsc.exe` instances and five Explorer-launched editor instances. Software version fields distinguish observed Windows build families, and I found no within-host hash changes among repeated Event 1 observations of the same image path and `FileVersion`.

For every Sysmon creation with a visible parent termination by the exact parent ProcessGuid, the parent was still in its observed lifetime at the child creation. A broader eCAR scan found zero rows attributable to a known actor UUID more than one second before its CREATE or more than one second after its TERMINATE. This comparison used `actorID` against the process lifecycle `objectID` and did not substitute PID for lifetime identity.

Windows authentication varied with host role. WS-MCHEN-01 records a Type 2 logon at 13:34:55.049271Z with target LogonID `0x6ce84e9`, reuse on two Type 7 workstation unlocks, and a Type 2 4634 at 17:48:35.466946Z. DC-01 at 18:42 has a Security 1102 log-clear record followed by a reset of the Security record numbers, which explains the observed rollover. I saw Type 2, 3, 5, 7, 9 and 10 logons across the Windows hosts. The Type 3 duration check joined 398 visible 4624→4634 pairs by host, target LogonID and type. File-server and workstation data provided contrasts to the controller cutoff. FILE-SRV-01 records 272804→273725 span 8,271.588 seconds and WS-AJOHNSON-01 records 130574→131084 span 7,640.255 seconds. That specificity is why the controller concentration matters more than the overall proportion of short logons.

### Linux syslog and host-role context

DB-PROD-01 syslog lines 166–168 give a traceable SSH open for `maya.ross` from `10.10.1.41:62908` on `10.10.4.10:22`. Zeek core UID `CUlkj34pZAP1fOHezMf` starts at 17:30:32.853421Z. The server eCAR inbound FLOW arrives at 17:30:33.714Z, then syslog reports connection, accepted public key and PAM open at 17:30:36.610618, 17:30:43.701232 and 17:30:43.826475Z. eCAR opens the same session at 17:30:43.975Z under LogonID `0x11859d6c` and system session ID `319`. Its close at 18:01:15.556Z is between the PAM close and systemd-logind removal. The source Mac’s eCAR FLOW attributes the outbound socket to SSH PID 64117. This is a direct temporal and identity match from the human-facing process through server-side session removal.

The Linux daemon texture varies by mechanism. WEB-EXT-01 kernel uptime values increased monotonically across all 688 UFW blocks, and the implied uptime-to-wall-clock offset stayed within a 0.240-second band. The locally reported `dhclient` renewal in 1,885 seconds on WS-LNGUYEN-01 at 13:01:20.081809Z corresponds to the next request at 13:32:45.604463Z. In contrast, WEB-EXT-01 uses just four distinct `irqbalance` bodies in 83 records, including 26 copies of a CPU 2 affinity hint for IRQ 86. APP-INT-01 likewise uses four bodies in 61 records, including 20 reports of zero IRQs moved on NUMA node 0. These are genuine source-visible distribution differences, though a single day of selected messages cannot establish the daemon’s full output vocabulary.

### macOS process identity, history, and policy

The ES exports carry `schema_version=1` and message `version=11`. They contain 164 records on MAC-MROSS-01 and 185 on MAC-MROSS-02. Both show increasing Mach timestamps, globally increasing sequence numbers, and per-type sequence deltas compatible with the global deltas. I checked PID and start time together, then followed the successive image identities using `pidversion`. For example, on MAC-MROSS-01 at 13:07:32.783937Z the Terminal child PID 29955 execs `/usr/bin/login` with pidversion 2486923, and at 13:07:32.806664Z its child PID 29956 execs zsh with pidversion 2486925. Both snapshots carry audit session 100003 and preserve visible parent and responsible-process distinctions. I found no later ES use of a process lifetime after its visible native exit. ES message version and observed program paths establish source shape and platform, with insufficient evidence to pin an exact OS build.

The MAC-MROSS-01 zsh history records zero seconds for foreground-style SSH that ES and eCAR place at approximately 647 and 1,853 seconds of process lifetime. The nearby Zeek transactions and accepted remote sessions support sustained connections and rule out a fleeting launch. I matched by full argv, executable, host and start time rather than basename alone. The zeros also affect shorter commands, including a `curl` lifetime of about 10.14 seconds at 13:48:41Z. This is a real limitation for deriving elapsed time from the history export. The recorded history options are unknown, so the mismatch carries less weight than an intrinsically impossible process timestamp.

The native file records demonstrate observed identity continuity. At 15:40:43.933743Z a modified CLOSE on MAC-MROSS-01 carries device 2876, inode 4398046511106 and a temporary notes pathname. The same inode is the RENAME source at 15:40:44.057191Z and appears under the destination notes pathname in a later CLOSE at 16:20:22.450898Z. At 17:53:15.749417Z a later replace uses a distinct source inode, 4398046511107, and reports the earlier inode on the existing destination. That separates updates to a file from replacement at a path.

The MAC-MROSS-01 Unified Log at 15:42:09.009673Z reports an AppleSystemPolicy block for MeetingAssist and PID 47104. The associated native and normalized process exports show no successful process image under that PID and path. The denial therefore stands on its own, with no inferred child execution or successful effects from the blocked image. The visible evidence also supports assessing separate launch registration, activation and removal steps only when those transitions have their own records.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Windows Security | 297 joined controller Type 3 sessions across Kerberos and NTLM | Largest contribution. Both controllers have almost the same 30-second ceiling while other roles retain longer sessions. |
| `distribution_texture` | Linux syslog | 8 server hosts, each with four distinct irqbalance messages | Moderate contribution. Message counts and host hardware context vary, but the size of the recurrent vocabulary is fixed. |
| `contract_gap` | macOS zsh history, ES, eCAR | 45 history rows on 2 Macs, with long positively matched processes | Modest corroboration. Zero elapsed time loses supported command duration, with early history persistence as a production explanation. |
| `weak_signal` | Linux syslog CRON | 360 records on 10 hosts | Small contribution. Exact schedule follow-through is expected, while a single shared command family may reflect collection or templating. |

## Realism Score by Category

- **Field format accuracy:** 8 — Windows, Linux, and macOS records pass the main structure and identity checks, with bounded history duration fidelity.
- **Temporal patterns:** 6 — Process and SSH timing holds up, while controller logon lifetimes and Linux scheduled output are unusually concentrated.
- **Cross-source correlation:** 9 — Process, file and SSH identities match with source-specific timestamps and distinct semantics.
- **Behavioral realism:** 7 — Workstations and service hosts show role-appropriate activity, with a narrow recurring Linux daemon vocabulary.
- **Environmental consistency:** 8 — Distinct operating systems, binaries, service roles, and sensor perspectives remain coherent in the visible window.

## Recommendations

- If this were synthetic, derive controller network logon lifetimes from the observed workload so that authentication packages and connection families produce plausible tails where appropriate.
- If this were synthetic, make the Linux daemon message mix reflect host configuration and workload. The two-phase sysstat schedule can remain wherever its package and collection profile support it.
- If this were synthetic, emit history duration according to the modeled shell configuration. When the history mode records elapsed time on completion, derive the stored value from the matched command lifetime. When the mode persists before completion, document that behavior so zero values can be interpreted accurately.
