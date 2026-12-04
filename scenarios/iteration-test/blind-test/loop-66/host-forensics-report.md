# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 91  
**Synthetic-Confidence Score:** 76

## Executive Summary

The Windows processes and SSH sessions generally retained credible identities and lifecycles across independently shaped records. I judged the dataset likely synthetic because three separate RDP connections had virtually identical durations, both Macs recorded tightly grouped exits of long-running applications near the end of observation, and one Mac reported two apparently same-profile Chrome browser processes running in parallel for over five hours.

## Evidence For Synthetic

- [distribution_texture] Three separate RDP connections for the same `WS-AJOHNSON-01` user session lasted 776.136494, 776.138199, and 776.137111 seconds in `zeek-core/conn.json`. Their spread was 1.705 ms despite different source ports, start times, and packet counts. The matching Security 4624/4778/4779 records and eCAR flows establish that these were separate transport legs of one user session.
- [environment_or_collection_plausibility] On `MAC-MROSS-02`, Endpoint Security lines 22, 27, 182, and 183 show two top-level Chrome lifetimes overlapping for over five hours. The browser processes share UID 501, ASID 100002, the same value of `HOME`, and the same executable inode and code-directory hash. Neither recorded launch specifies a separate data directory. Same-profile Chrome launches generally hand off to the running browser and the second launcher exits promptly. An unobserved profile override could explain the overlap.
- [distribution_texture] Endpoint Security logged 9 of 46 exits in the final 1.414 seconds of `MAC-MROSS-01` and 13 of 57 in the final 2.116 seconds of `MAC-MROSS-02`. The cohorts included independently started browser, terminal, and productivity processes. All 103 native exit records across the two hosts had `stat=0`. An orderly logout can produce a burst, so the repeated shape and clean exit-status distribution carry more weight than any single exit.
- [environment_or_collection_plausibility] Linux syslog shows the same snap desktop-integration configuration hook repeatedly on servers serving different roles. `APP-INT-01` logged it six times, `MAIL-EDGE-01` four, `PROXY-01` three, and `WEB-EXT-01` once. A reused Ubuntu image could account for the package on servers. Its repeated configuration-hook activity across these roles makes this a secondary signal.
- [contract_gap] `MAC-MROSS-01/ecar.json` lines 73–74 share timestamp `13:31:24.999` UTC. The file presents a `job_control` transition attributed to PID 32290’s `xpcproxy` execution before the record that introduces that same execution ID. The following execution inherits the resulting group/session values. This is a tie-order defect for consumers replaying the export in file order. Millisecond precision prevents a finding of impossible wall-clock order.

## Evidence For Real

- Across ten Windows hosts, all 914 visible Sysmon Event 1 process starts matched a local Security 4688 by PID and image within one second. The pairs agreed on parent PID and command-line text. The eCAR join recovered 900 starts, with a median absolute timestamp difference of 164 ms and a maximum of 826 ms for the matched records.
- Across 7,514 same-host Windows Security 5156 and Sysmon 3 joins on protocol and the connection tuple within three seconds, PID, transport direction, and image basename agreed. Different path representations were appropriate to the two sources.
- Windows usage differs by user and role. `WS-MCHEN-01` shows eight `mstsc.exe`, eight `mmc.exe`, and five `ssh.exe` launches by Marcus Chen. On `WS-PPATEL-01`, Priya Patel’s visible processes feature Outlook, Edge, Firefox, and the VPN client. Servers show a stronger service-host and WMI presence. The same executable generally retains its hashes on one host, while system executable versions and hashes vary between host builds.
- `FILE-LNX-01/syslog.log` shows SSH authentication, PAM open, and PAM close under PID 2768871. The tuple matches Zeek, eCAR has an inbound flow ahead of authentication, and the elapsed endpoint session agrees closely with Zeek’s transport lifetime.
- macOS Endpoint Security keeps fork, exec, and exit distinct. Terminal and iTerm have different local process ancestry, and each Mac’s accepted SSH session has its own audit session identifier and shell. The editor’s temporary-file rename retains native inode identity and the corresponding normalized file identity.

## Detailed Analysis

All times below are UTC on 2026-11-02. I examined ten Windows Security/Sysmon pairs, eleven syslog hosts, both Macs’ Endpoint Security, Unified Log and zsh history, and their normalized eCAR streams. I used Zeek connection records for endpoint-linked transport checks. Hostnames in examples abbreviate their matching `.meridianhcs.local` directory names. I used the Endpoint Security export’s declared message version 11 and compared fields and identities as represented in the records. A precise installed macOS build could not be established from the supplied observations.

### Windows process identity, audit records, and user sessions

On `WS-MCHEN-01`, Sysmon Event 1 record 525178 has PID 6816, GUID `{7b2a0e3f-89ec-6ae8-6e02-0010427cb708}`, and image `taskhostw.exe` under `svchost.exe` at `13:02:36.2485929`. Security 4688 record 948726 reports the same creation at `13:02:36.3704283`. Sysmon Event 5 record 525179 reports the same process GUID and PID at `13:02:50.6296017`, with Security 4689 record 948727 at `13:02:50.7336504`. Across joined Sysmon references, I found no use of the same process GUID with another image or PID, and no joined reference more than one second before creation or after termination. `taskhostw.exe` on WS-MCHEN-01 has file version `10.0.22621.1`; DC-01 system records include build `10.0.20348.1`, consistent with a separate server build.

Local interactive, network, service, new-credentials, unlock, and remote-interactive activity are visible. On `WS-AJOHNSON-01`, Security 4624 record 130089 gives interactive session `0x26935ad` at `13:51:50.8121121`. The same ID is later present in 4800, type 7 4624, and 4801 records. The original logon precedes its `userinit.exe` and `explorer.exe` starts. A join using the last successful logon by ID alone would appear to put those starts before logon because it would choose a later unlock. Built-in service identity `0x3e7` also recurs and is present in processes already active at the left edge. I evaluated those lifecycles using the event type and account as well as the identifier. DC-01 Security record 1 is Event 1102 at `18:42:20.7315712`, following record 28260919 about a second earlier. A collection spanning a cleared Security channel can preserve both portions of that ID sequence.

### RDP lifecycle and near-identical transport lengths

On `WS-AJOHNSON-01`, Security 4624 record 130540 opens remote-interactive logon `0x278d30f` at `16:01:24.5962570`. Security 4778 records 130619 and 130733 mark later reconnects at `16:20:25.7089506` and `16:45:04.2512343`. Each period ends with Security 4779 for `RDP-Tcp#3`, and 4634 at `18:55:02.1510726` closes the same logon. Inbound eCAR flows on WS-AJOHNSON-01 at lines 573, 661, and 802 and outbound flows on `LT-MRIVERA-02` at lines 182, 197, and 218 corroborate the distinct ports. All three flows precede the corresponding endpoint login or reconnect evidence.

| Source port | Zeek UID | Zeek start UTC | Duration (s) | Originator / responder packets |
|---|---|---|---:|---:|
| 46681 | `CyOlnD4f6hZNWx42Ny` | 16:01:17.542322 | 776.136494 | 571 / 1146 |
| 47763 | `CpWH4vCR7rI1ChwbgQB` | 16:20:20.324221 | 776.138199 | 415 / 841 |
| 50855 | `CdyxZAjtrz6ssHwyai` | 16:44:58.758949 | 776.137111 | 333 / 165 |

These three transports stayed open for almost exactly the same duration despite different traffic volumes, with the corresponding disconnects 0.80–0.82 seconds before the Zeek close. A fixed timeout could give a tight cluster. Of the supplied Zeek RDP connections with durations longer than a minute, only this same-client/target set contained durations within 10 ms of one another. I weight this as repeated timing texture in one well-identified session.

### Linux sessions and daemon activity

Across 54 successful Linux SSH authentication messages, 53 had both a target eCAR FLOW on the same client IP and port and a USER_SESSION/LOGIN for the same user within three seconds. On `FILE-LNX-01`, syslog lines 3, 4, and 131 show accepted public-key authentication at `13:00:10.037135`, PAM open at `13:00:10.169556`, and PAM close at `14:00:52.738213` under PID 2768871. The eCAR inbound flow is at `13:00:04.096`, and Zeek UID `Cs7zjMiCfEMwpmDHBc` first saw the tuple `10.10.1.32:50457 → 10.10.2.21:22` at `13:00:02.471113` with duration 3647.585518 seconds. That puts transport close about seven seconds before PAM close. The majority of accepted sessions with an available Zeek tuple show transport opening first. Several Zeek misses coincide with incomplete sessions near the end of collection. I treated these as coverage limits.

Host roles are visible in syslog. `FILE-LNX-01` shows `smbd` and `smbd_audit`; mail hosts show Postfix and Dovecot; workstation records include GNOME, PackageKit, and DHCP. Ten hosts have exactly 36 ten-minute `sysstat` cron launches, at minutes staggered by one minute across host groups. Common software and a fixed cron schedule explain this. By comparison, repeated desktop snap hook messages on server roles are less plausible as generic background. See `APP-INT-01/syslog.log` line 13 at `13:05:09.258186`, `MAIL-EDGE-01` line 41 at `13:15:54.482475`, `PROXY-01` line 115 at `14:27:27.675408`, and `WEB-EXT-01` line 889 at `17:42:29.912529`. The same hook can appear on a common image, so I gave this limited weight in the verdict.

### macOS process, file, login, and policy evidence

On `MAC-MROSS-01`, Endpoint Security lines 1–7 show PID 29954 retain one process start through the `launchd`, `xpcproxy`, and Terminal execution images. Terminal forks PID 29955, which executes `login`. Its child PID 29956 executes `zsh`. On `MAC-MROSS-02`, lines 1–10 show the iTerm server and shell launcher between corresponding stages. For a remote example, `MAC-MROSS-01/macos_unified_log.ndjson` records accepted SSH authentication at `16:02:06.477324` under PID 49188, followed by Endpoint Security fork/exec of remote shell PID 49193 around `16:02:06.59–06.60` with ASID 100003. The local shell has ASID 100002. The numeric audit session is independent of the normalized eCAR logon identifier. Shell history supports timing corroboration at second precision. On the second Mac, history lines 3 and 22 record absolute-path `/bin/pwd` invocations that correspond to Endpoint Security lines 18 and 155, with the execs later in the same recorded second.

The dual-Chrome finding concerns the leading browser executables, each directly parented by PID 1. Renderer and helper children have their own executable paths. On `MAC-MROSS-02`, ES lines 22 and 27 put their execs at `13:15:37.193189906` and `13:27:09.259300799`. The first has `--new-window`, and the second has only the executable argument. Both report inode 2509866, the same code-directory hash and home directory. Lines 182–183 record separate exits at `18:56:59.556009353` and `18:56:59.656351190`. The overlapping lifetime is therefore visible in the native-shaped export without relying on eCAR coverage. The end-of-window burst around these exits starts at `18:56:57.639949736` on the second Mac and at `18:54:58.436318997` on the first. The corresponding normalized local logout observations follow at `18:57:12.581` and `18:55:01.020` respectively.

On the first Mac at `15:40:43.953903125`, ES line 91 records a rename from a temporary editor file to `review-notes.md`. The source inode 4398046511704 reappears on a later close of the destination path at `16:20:22.450898837`. In eCAR, lines 241–244 and 327–328 preserve object ID `50c356dd-d688-51ad-8e72-f757f14c1d1f` through the write, rename, and later close. At `17:53:15.722098720`, the next rename supplies a distinct source inode 4398046511874 and the old destination inode in the replacement variant. The normalized replacement likewise carries the new object ID.

The endpoint inventory plist has separate eCAR file create and delete observations on both Macs. Separate root launches of `sw_vers` are visible under `launchd` via `xpcproxy`. On the first Mac, the first of those executions has an eCAR ordering tie between `job_control` and `exec`; native Endpoint Security lines 28–31 supply a fork, successive execs, and exit for PID 32290. Plist creation, launch observation, process exit and plist deletion support those individual facts. Registration and unload remain unverified. The first Mac’s Unified Log at `15:42:09.009673` records an ASP policy denial for MeetingAssist PID 47104. I found no corresponding successful exec or child for that PID in the supplied endpoint observations. I treated the Unified Log denial as a policy observation and the Endpoint Security notifications as observations of their own recorded event types.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Influence |
|---|---|---|---|
| `distribution_texture` | Windows Security, eCAR, Zeek | Three RDP transport legs for one session | High. The full connection durations vary by only 1.705 ms across distinct starts and traffic volumes. |
| `environment_or_collection_plausibility` | macOS Endpoint Security | Two Chrome browser lifetimes on MAC-MROSS-02 | High. The same visible browser profile inputs support two multi-hour overlapping leaders. |
| `distribution_texture` | macOS Endpoint Security, eCAR | Both Macs’ final application exit bursts | Moderate. Both show a highly concentrated terminal cluster across several application families and clean statuses throughout the visible exit set. |
| `environment_or_collection_plausibility` | Linux syslog | Repeated desktop integration activity on app, mail, proxy, and external web roles | Low to moderate. A standard image is an alternative explanation, but the repetition across roles weakens the background profile. |
| `contract_gap` | macOS eCAR | One root process’s same-millisecond exec/job-control tie | Low. The file order reverses the reference order for a consumer replaying it. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows fields, Linux service messages, and macOS identity and file variants are consistently shaped for their sources.
- **Temporal patterns:** 6 — RDP transport duration reuse and the two tightly grouped macOS exit bursts stand out.
- **Cross-source correlation:** 9 — Windows process and WFP joins, Linux SSH timing, and macOS process/file identity generally agree.
- **Behavioral realism:** 7 — Role-specific application use and SSH lifecycles are credible, with an atypical parallel Chrome lifetime on one Mac.
- **Environmental consistency:** 7 — Most service roles are distinguishable, with desktop integration hooks recurring on several server roles.

## Recommendations

- If synthetic, give independent RDP reconnect transports their own duration model and preserve the dependency between each transport close and the matching 4779 observation. If a specific timeout determines the duration, represent the relevant timer in the modeled endpoint behavior.
- If synthetic, represent same-profile browser handoff with short-lived launch processes or a continuing browser lifetime. Include distinct profile context when the model intends persistent simultaneous browser leaders.
- If synthetic, tie group exits to a modeled, host-specific shutdown or logout when such an event occurs. Preserve otherwise active process lifetimes across the collection boundary.
- If synthetic, emit snap hook activity from host-specific installed packages and maintenance transitions. Retain shared desktop tooling on server images where that deployment is intentional.
- If synthetic, retain causal ordering for eCAR records whose timestamps round to the same millisecond so transitions follow the execution identity they reference.
