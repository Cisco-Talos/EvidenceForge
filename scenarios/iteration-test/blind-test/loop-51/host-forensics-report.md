# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 91  
**Synthetic-Confidence Score:** 77

## Executive Summary

The strongest synthetic indicators are in routine Linux telemetry. Public-key SSH authentication falls into a narrow timing band across unrelated server roles, and ten Linux hosts share an unusually uniform sysstat schedule with a repeatable disagreement between native cron and normalized process timestamps. Windows process lineage and macOS session and file lifecycles hold up under cross-source checks, so the verdict rests on the recurring baseline patterns and the identified timing gap.

## Evidence For Synthetic

- [distribution_texture] In eight Linux servers’ `syslog.log` files, 34 of 40 public-key successes arrived from 5.0 to under 8.0 seconds after the explicit SSH “Connection from” message for the same server PID and client IP/port. Twenty-nine fell in the five- and six-second bins. For example, `MAIL-EDGE-01/syslog.log` lines 89–90 show 5.726 seconds, and `WEB-EXT-01/syslog.log` lines 198–199 show 5.810 seconds. A shared authentication dependency could explain some clustering, but the same narrow band recurs on mail, web, application, monitoring, file, database and proxy systems.
- [contract_gap] Join each sysstat `PROCESS/CREATE` in `ecar.json` to the cron `CMD` in syslog by host and by child PPID equaling the cron record's PID. The apparent child start precedes the cron message for 142 of 360 joined invocations, including all 36 on `LOG-MON-01` and all 36 on `PROXY-01`. For example, `LOG-MON-01/ecar.json` line 377 records child PID 767036 with PPID 767035 at 14:45:59.489 UTC, while `LOG-MON-01/syslog.log` line 126 records PID 767035 announcing dispatch at 14:46:00.235376. Same-host reporting latency or different timestamp semantics can account for subsecond reversal, so this is a timing gap in the supplied evidence.
- [distribution_texture] Ten Linux hosts each have exactly 36 sysstat cron records in six hours. Their schedules fall on minute 05 or 06 modulo ten, and all 360 messages are timestamped between 40.270 and 336.766 ms after the scheduled minute. This includes a laptop, workstations and several server roles. A common fleet image plausibly explains the scheduled minutes. The uniformly narrow dispatch-time distribution and the directionally stable offset for particular hosts make this a supporting signal.
- [environment_or_collection_plausibility] A common snapd vocabulary appears on outward-facing web and mail systems along with desktop and internal systems. `MAIL-EDGE-01/syslog.log` has 11 messages for `snapd-desktop-integration`, including repeated change-task, refresh, and configure-hook messages from PID 19805 from 14:04 through 18:40 UTC. This package activity is possible on a mail gateway, particularly with a shared host image. The repeated desktop-specific maintenance across roles is an additional low-weight signal.
- [distribution_texture] Across ten Windows Security exports, all 442 Type 5 successes use the same `services.exe` / Advapi / Negotiate shape and are restricted to the three built-in principals and their standard logon IDs. There are 150 on `DC-01`, 131 on `DC-02`, 61 on `MAIL-FIN-01`, 55 on `FILE-SRV-01`, and six to ten per workstation. `DC-01` records 28245327 and 28245351 show successive LOCAL SERVICE successes with `TargetLogonId=0x3e5` at 13:01:55.3814601 and 13:02:22.1226229 UTC. Built-in identities and repeated service authentication are legitimate. The evidence here is the limited variety and high recurrence across several server roles.

## Evidence For Real

- On ten Windows hosts, 974 of 976 Sysmon 1 records matched a Security 4688 by host, decimal-converted PID, image and timestamp within one second. For matched records the creator/parent PIDs, command lines where available, and effective logon IDs agreed. Of the same 976 Sysmon creations, 968 matched an eCAR `PROCESS/CREATE` by host, PID, image and timestamp within one second.
- Windows client and server roles show credible process trees. `WS-MCHEN-01` has Explorer spawning PowerShell and RDP clients, with PowerShell spawning OpenSSH. `WS-DRAMIREZ-01` shows SearchIndexer spawning SearchProtocolHost and SearchFilterHost, plus user browsers spawned by Explorer. Common executables have stable hashes per host and variant hashes across file builds.
- On `FILE-LNX-01`, the inbound flow from `10.10.1.32:63743`, sshd authentication as `priya.patel`, PAM open, logind session 191, eCAR login and bash session form a coherent sequence. PAM close, logind removal, shell and sshd exit, and eCAR logout are all visible. The Linux desktop histories also show role differences. `lina.nguyen` has 12 Git, eight Code, and five Docker entries on her workstation, while DB host activity under the same user includes seven MySQL and three psql entries.
- The two Macs show different local terminal trees and remote authentication methods. Terminal leads to `login` and `zsh` on `MAC-MROSS-01`. iTerm2, its user-directory helper, `login`, ShellLauncher and `zsh` are visible on `MAC-MROSS-02`. The corresponding SSH sessions join to Zeek, endpoint flows, Unified Log, ES, and normalized login/logout records.
- `MAC-MROSS-01` file records distinguish same-name files and replacement over time. The first `review-notes.md` uses inode 4398046511105, a subsequent rename brings inode 4398046511106 into that name, and the next replacement brings inode 4398046511107 into it. eCAR changes file identities at the corresponding boundaries.

## Detailed Analysis

### Scope and method

I inspected the Windows Security and Sysmon exports for ten Windows systems, the syslog and available Bash histories for eleven Linux systems, native-style Endpoint Security and Unified Log exports plus zsh histories for both Macs, and eCAR for all 23 endpoint hosts. I used the core Zeek connection records to check both inter-Mac SSH sessions. All cited times are UTC on November 2, 2026. Where file paths use short hostnames, the source folder appends `.meridianhcs.local`.

### Windows process and session ownership

Sysmon process identities were consistent when grouped by host and ProcessGUID. I found no changing PID/image pairs for a GUID with both fields available, no duplicate Sysmon births, and no dependent records more than 200 ms outside a visible create/terminate boundary when the same ProcessGUID was available. Similarly, no visible child creation materially inverted a visible birth or death of its recorded parent GUID. An unmatched creation can reflect capture or timing, so I did not take the small join residual as synthetic evidence.

Security logons include interactive, network, service, remote interactive, unlock and NewCredentials use across relevant hosts. On `WS-AJOHNSON-01`, logon ID `0x25d1cea` starts with Type 2 at 13:32:11 (record 130055) and is reused by Type 7 unlock at 16:14:38 (130597) and 18:34:37 (131109). On `DC-01`, Event 1102 at 18:42:21.7542519 has the clear-audit-log UserData, and Security record IDs transition from 28261078 to 1 then 3. Sysmon has its own sequence. I treated the clear and sequence transition as related channel evidence.

### Linux dispatch and authentication

I matched 53 successful native SSH pairs by host, sshd PID, client IP and source port. The 40 public-key pairs included four under two seconds and two above nine seconds, with the remaining 34 between five and eight seconds. The 13 password authentications were more dispersed, including 3.730 and 11.837 seconds on `DB-PROD-01`. For the uniquely matched remote login tuples, the destination eCAR flow preceded login. The timing texture comes from the native connection-to-accept interval, so different eCAR and syslog reporting delays alone cannot explain it.

Within the `FILE-LNX-01` example, eCAR line 277 is at 13:44:44.147, native connection at 13:44:47.443550 and public-key accept at 13:44:49.147693 (syslog lines 115–116), then eCAR login at 13:44:51.210 and bash at 13:44:51.898 (lines 279–280). Syslog closes and removes the session at 14:00:32 (lines 133–134), with normalization and process closure continuing through eCAR logout at 14:00:43.094 (line 343). Labels and IDs are source-specific, and these events support the same activity.

The sysstat pairs yield highly repeatable, host-specific differences. The child-minus-CRON offset on `LOG-MON-01` is -746 to -184 ms, on `PROXY-01` -631 to -13 ms, and on `FILE-LNX-01` +1425 to +2114 ms. Thus both the tight recurring shape and the persistent sign reversal can be reproduced from visible fields. A source timestamp policy would help distinguish clock normalization from separate event scheduling.

### macOS native and normalized semantics

Both Endpoint Security exports declare message version 11 and carry native-style fork, exec and exit records. Matching by PID, pidversion and executable confirms successive executable images within a lifetime. For example, `MAC-MROSS-01/macos_endpoint_security.ndjson` lines 1–3 show PID 29954 advancing from launchd’s forked image to xpcproxy to Terminal, keeping the same process start while pidversion advances. The local terminal association uses audit UID 501 and ASID 100003, while the inbound SSH shell PID 49201 uses ASID 100004 and POSIX session ID 49201 (line 109). The macOS release/build is unverified from those message version fields.

For port 60273, `zeek-core/conn.json` line 2207 observes the 14:24:26.697 connection. `MAC-MROSS-02` records the inbound flow at 14:24:27.441, keyboard-interactive/PAM accept at 14:24:36.298829, and normalized login at 14:24:37.258. Its peer has matching outbound eCAR evidence linked to SSH PID 38285 and an ES exit at 14:34:59.420765, after the connection's 14:34:58.732 observed end. The reverse-direction connection, port 64700, begins at 16:02:03.213 (Zeek line 6700). `MAC-MROSS-01` has public-key acceptance at 16:02:09.239015 and the subsequent remote shell and process exits.

The inventory LaunchDaemon file is created at 13:21:47.359 on `MAC-MROSS-01` and 13:23:13.926 on `MAC-MROSS-02` (eCAR lines 61 and 40). Later native ES records tie xpcproxy to the corresponding job label and a same-PID exec to `sw_vers`, with visible process exit. Registration time and eventual unload are unverified. File deletion late in the window records removal of the plist. In a distinct sequence, the `MAC-MROSS-01` Unified Log at 15:42:09.009673 records a negative security policy message for MeetingAssist and PID 47104. I found no matching successful execution or downstream effect in the supplied endpoint records.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Linux sshd syslog | 34 of 40 public-key connection-to-accept intervals in a three-second band across eight servers | Primary indicator because it recurs across roles and uses timing from one source |
| `contract_gap` | Linux cron syslog and eCAR | 142 of 360 joined process timestamps precede cron dispatch, including all joins on two hosts | Material. Stable source-specific offsets offer an alternative explanation |
| `distribution_texture` | Linux cron syslog | 360 records on ten hosts with identical counts and a narrow post-minute timing band | Supporting. A common fleet image and predictable task timing remain plausible |
| `environment_or_collection_plausibility` | Linux snapd syslog | Repeated desktop snap maintenance on server roles, with 11 examples on the mail edge | Low. Shared package provisioning could explain the footprint |
| `distribution_texture` | Windows Security | 442 Type 5 successes using three repeating built-in account profiles across ten hosts | Low. Typical account semantics combined with repeated profile shape and volume |

## Realism Score by Category

- **Field format accuracy:** 9/10 — Parsed event shapes and identity fields agree across Windows XML, syslog, and the macOS exports examined.
- **Temporal patterns:** 6/10 — Linux public-key auth and cron dispatch have unusually narrow fleet-wide distributions.
- **Cross-source correlation:** 8/10 — Strong process and session joins survive direct checks, with a repeatable cron/eCAR timestamp gap.
- **Behavioral realism:** 8/10 — Desktop applications, command histories and remote session chains vary credibly by user and role.
- **Environmental consistency:** 7/10 — Host roles are legible, though several daemon and service lifecycle profiles recur across unlike systems.

## Recommendations

If the records were synthetic, the following changes would improve their realism.

- Vary SSH handshake and authentication timing with verification method, client behavior, server configuration and local workload. Calibrate the public-key distribution against measured connection-to-accept intervals.
- Anchor native cron dispatch and normalized child process creation to the same execution timeline. Preserve observed collection delays as explicit source metadata when possible.
- Model sysstat schedules and snap maintenance from host configuration and installed packages. Include desktop integration on servers when that host image actually uses it.
- Tie Windows Type 5 distributions to service installations, startup, restart, and reauthentication behavior for the observed server roles. Sample the volume and principal mix against comparable host and collection profiles.
