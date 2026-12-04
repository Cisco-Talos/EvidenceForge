# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 90  
**Synthetic-Confidence Score:** 78

## Executive Summary

The strongest evidence is in native timestamps. On eight Linux hosts, nearly half of the SSH sessions with a visible beginning and end close within the first two minutes of an hour, and three batches of macOS shell forks hold the same fractional second within one microsecond across irregular gaps. Windows process trees, macOS process identities, and routine Linux activity otherwise show substantial production-like detail.

## Evidence For Synthetic

- [distribution_texture] PAM closes in Linux `syslog.log` cluster just after the hour across unrelated host roles. Of 46 SSH sessions with a visible accept, PAM open, and PAM close joined on host and PID, 22 (48%) closed in minutes 00–01. Only one of all 53 visible accepts was in those minutes. On `PROXY-01`, six of eight fully observed sessions closed in that two-minute window. This pattern survives restricting the sample to lifecycles wholly inside the visible window and is corroborated by Zeek transport finish times.
- [distribution_texture] Native shell forks in both `macos_endpoint_security.ndjson` files show repeated sub-microsecond phase alignment. On `MAC-MROSS-01`, four forks from zsh PID 29956 at 13:48:41, 13:49:08, 13:49:43, and 13:50:02 share a fractional second within 505 ns, despite inter-fork gaps of approximately 27, 35, and 19 seconds. A separate batch from that shell and one from zsh PID 88417 on `MAC-MROSS-02` have the same shape. The corresponding monotonic counters reproduce the alignment, making the signal visible in the endpoint events as well as the wall-clock representation. Timed terminal automation or timestamp rewriting could also produce this pattern.
- [contract_gap] For both tuple-matched Mac-to-Mac SSH sessions, eCAR `USER_SESSION/LOGOUT` trails Zeek’s transport end by 13.7–16.0 seconds, while native shell and daemon exits and eCAR process terminations occur close to the transport end. This gets modest weight because the sources can report different lifecycle milestones or use different delivery delays. The consistent difference matters when treating the normalized logout timestamp as an exact endpoint close time.
- [weak_signal] Across 13 Windows Type 10 logons on five hosts, the exact source IP and port matched a successful TCP/3389 connection in `zeek-core/conn.json`. Authentication followed Zeek’s connection start by a narrow 6.65–9.79 seconds despite variable session lengths and several destinations. Shared client settings, workflow, or infrastructure could yield this concentration, so it carries limited independent weight.

## Evidence For Real

- Windows process identity survived strong joins. Of 900 Security 4688 events, 893 matched a Sysmon 1 on the same host by executable path, numeric PID, and timestamp within three seconds. All 893 agreed on parent image. Examples include `services.exe` spawning `svchost.exe`, `csrss.exe` spawning `conhost.exe`, and `SearchIndexer.exe` spawning `SearchFilterHost.exe`. The checked Sysmon full-binary hashes were stable for a given host, path, and file version.
- Windows desktop session behavior included distinct local interactive, network, service, unlock, remote interactive, and new-credentials logon types across hosts. `WS-AJOHNSON-01` recorded lock, Type 7, and unlock on the same logon ID `0x25f9783`, with different durations on two occasions. The domain controllers showed substantially more Kerberos service-ticket evidence than the workstations, consistent with their visible roles.
- Linux authentication ties the SSH tuple, SSH daemon PID, PAM session, systemd session, and normalized eCAR session together. Host roles also show up in routine evidence. `FILE-LNX-01` has `smbd` and `smbd_audit`, the mail hosts have Postfix activity, and the graphical workstations have NetworkManager and desktop processes. The histories contain role-specific activity, such as database-client diagnostics on `DB-PROD-01` and repository and container tooling on `APP-INT-01`.
- macOS records distinguish fork inheritance, successive exec images, and process termination. Terminal and iTerm have different shell startup trees, local and remote shells have distinct audit sessions, and file identity survives VS Code’s temporary-file save and rename sequence. The network rows provide separate transport evidence for the SSH sessions.

## Detailed Analysis

### Scope and method

I parsed the Security and Sysmon XML for ten Windows hosts, the syslog files for eleven Linux hosts, both Mac Endpoint Security and Unified Log exports, and the 38,225 eCAR rows across 23 hosts. I inspected both shell-history formats and used the supplied Zeek connection records for bounded SSH and RDP tuple joins. Times in this report are UTC on 2026-11-02. I keyed process matches to host and the available lifetime identifiers, and treated first or last observations near collection edges as potentially truncated lifecycles.

### Windows process trees and sessions

On `WS-MCHEN-01`, Security 4688 record 948727 at 13:01:39.0374693 reports `svchost.exe` with `NewProcessId=0x1c34`. Sysmon 1 record 525182 at 13:01:38.9638508 reports PID 7220, parent `services.exe`, and ProcessGuid `{7b2a0e3f-89b2-6ae8-ca00-000081b0e676}`. The eCAR PROCESS CREATE at 13:01:39.067 has PID 7220, the same parent image, and `logon_id=0x3e7`. Subsequent eCAR module loads use the created process’s object identifier as the actor. As a transport sanity check on a different process, Security 5156 record 948718 and eCAR at 13:00:02.708 both report PID 5916 and UDP from `10.10.1.31:58172` to `10.10.2.11:53`. Zeek reports that same tuple at 13:00:03.275026.

I checked Sysmon references against visible creation and termination records by ProcessGuid using the payload’s `UtcTime`. The test found zero references over one second before matched creation or after matched termination and zero conflicting images where events reported the same `ProcessGuid` and `Image` fields. Security session checks found zero reversals over one second for visible non-reserved logon IDs referenced by process, share, lock, or related audit records with matching starts or ends.

`WS-AJOHNSON-01` Security records 130213, 130237, and 130238 show a lock at 14:19:09.477, Type 7 at 14:28:23.666, and unlock at 14:28:24.118. Its later lock/unlock pair spans about 14 minutes, compared with about nine minutes in the earlier pair. As a remote example, `DC-01` Security record 28247790 reports Type 10 from `::ffff:10.10.1.35:56874` at 13:53:23.513. Zeek UID `CXHlwnAxywp3O7LmIjM` places the corresponding TCP/3389 flow before authentication and shows a successful connection lasting about 27 minutes. The same formal join worked across the 13 Type 10 records, with the relatively narrow authentication delay described above.

### Linux SSH and background activity

On `APP-INT-01`, Zeek UID `CXkOM6cWNK5epvnZHdf` opens at 13:02:16.599. Target eCAR observes the inbound flow at 13:02:18.746. In `syslog.log`, sshd PID 3379505 reports the connection, key acceptance at 13:02:23.581402, and PAM open at 13:02:23.653885. The systemd-logind new-session row at 13:02:24.300366 gives session 148, which target eCAR also reports in its login row at 13:02:24.302. PAM closes at 14:00:44.591891, about 1.15 seconds after the Zeek start plus duration, and logind removes session 148 at 14:00:44.856610. This was typical of the basic source ordering. Of 53 accepts, all 53 had a corresponding PAM open under the same PID, with 46 also having a same-PID close.

One timing shape stands out within those 46 complete lifecycles. At `PROXY-01`, sshd PIDs 2625057 and 2640220 accepted at 13:08:16.080494 and 13:47:22.393882 but both closed in the 14:01 minute, at 14:01:25.236894 and 14:01:13.450267. Other examples include PID 735218 on `MAIL-CLIN-01`, accepted at 15:14:01.748629 and closed at 16:00:37.868698, and PID 1417805 on `DB-PROD-01`, accepted at 17:30:32.560457 and closed at 18:01:18.145370. All 46 complete lifecycles had a corresponding successful Zeek flow when joined by client endpoint and start time. This puts the concentration in session behavior as well as the endpoint records. Coordinated operator work or centralized maintenance could contribute to the pattern. Its presence across file, app, database, mail, proxy, monitoring, and web roles makes it a strong distribution signal. In comparison, the regular ten-minute sysstat cron cadence has an explicit scheduler mechanism and is consistent with package-driven background work.

### macOS process lifetime, file activity, and policy

The Mac exports carry ES message `version=11`. On `MAC-MROSS-01`, PID 29954 successively appears as inherited `launchd`, `xpcproxy`, and Terminal under PID versions 2486919–2486921. Terminal forks PID 29955, which execs `login`. PID 29956 ultimately execs zsh and stays in audit session 100003. On `MAC-MROSS-02`, the iTerm tree adds `iTermServer-3.7.6` and `ShellLauncher`. PID 88417 becomes zsh with PID version 6461526 under audit session 100002. Comparing every recorded occurrence by host, PID and PID version gave stable executable paths and process start times. The eCAR MODIFY rows preserve the process object identifier across successive exec images. The normalized `logon_id` and the ES `asid` serve different purposes in the observed chains.

At `MAC-MROSS-01` on 15:40:43, ES sequence 112 records VS Code PID 32785 closing a temporary file with inode 4398046511704. Sequence 113 renames that inode to `review-notes.md`, and sequence 141 closes the renamed file at 16:20:22. The 17:53 replacement uses a different inode. The eCAR category also shows both hosts writing and later deleting `/Library/LaunchDaemons/com.meridianhcs.endpoint-inventory.plist`. The observations establish file operations. Registration, activation, unload, and file removal are distinct milestones. For the separate `MeetingAssist` case, the `MAC-MROSS-01` Unified Log contains an AppleSystemPolicy denial at 15:42:09.009673 naming PID 47104 and the executable path. That is policy decision evidence. A successful execution claim would need a separately authenticated success record.

The strongest Mac anomaly arises in fork timing. ES sequences 53, 56, 59, and 62 on `MAC-MROSS-01` have fractional-nanosecond values 198588334, 198588166, 198588671, and 198588398. Monotonic counter differences are 647999995, 840000013, and 455999993 ticks, within 13 ticks of exact whole-second increments at the observed 24 MHz rate. Sequences 74, 77, and 80 on the same Mac have a spread of 614 ns. Sequences 82, 85, and 88 on `MAC-MROSS-02` have a spread of 496 ns. All three batches contain commands with corresponding extended-history entries at whole-second resolution. The history and the native timestamps are distinct evidence. The observed phase retention among the forks is the scored feature.

### macOS peer SSH timing

On `MAC-MROSS-02`, the Unified Log records `sshd-session` PID 210 accepting the connection from `10.10.1.41:49432` at 14:24:36.538885. The ES startup shows the transferred-in user audit session 100003 and zsh PID 244 at 14:24:36.633124. Zeek UID `CMpBIF5TXpAordeenzf` implies a transport end at 14:34:59.582. ES records PID 244 exiting at 14:34:59.764 and PID 210 at 14:34:59.998, followed by eCAR process termination at 14:35:00.296 for PID 210. The tuple-matched eCAR logout is 14:35:15.622. In the reverse direction, Zeek UID `CE24N6RHLxB6L2ip4z` ends at 16:17:59.067, the `MAC-MROSS-01` SSH user shell exits at 16:17:59.412, its parent SSH daemon exits at 16:17:59.998, and eCAR reports logout at 16:18:12.752. Here the native corroboration is strong and the distinction between process end and normalized logout remains important for timing inference.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Linux syslog and corroborating Zeek `conn.json` | 22 of 46 complete SSH sessions across eight Linux hosts end in the first two minutes of an hour | High. Different hosts and authentication times repeatedly yield a narrow completion window. |
| `distribution_texture` | macOS Endpoint Security, with supporting zsh history | Three shell-fork batches on two Macs, each retaining one fractional-second phase within 614 ns | High. The phase appears in both timestamp representations across independently spaced fork records. |
| `contract_gap` | macOS Unified Log, Endpoint Security, eCAR, and Zeek | Two matched Mac-to-Mac SSH sessions with a 13.7–16.0 s difference from transport close to normalized logout | Low. Native process end agrees with transport, and normalized session completion can carry its own delay. |
| `weak_signal` | Windows Security and Zeek | Thirteen successful RDP matches with a 6.65–9.79 s transport-to-auth interval | Low. The concentration is consistent enough to inspect and could arise from common infrastructure or workflows. |

## Realism Score by Category

- **Field format accuracy:** 9 — XML identities, Sysmon hashes, ES token and inode fields, and the normalized eCAR fields were broadly consistent in the checks performed.
- **Temporal patterns:** 5 — Native Linux SSH closures concentrate after the hour, and native Mac shell forks repeat a sub-microsecond phase across irregular human-scale intervals.
- **Cross-source correlation:** 8 — Windows identities and SSH tuples remain consistent across sources, with a modest ambiguity around normalized Mac logout timing.
- **Behavioral realism:** 7 — Distinct OS and application behavior is visible, with narrower session and command timing than expected from varied users and services.
- **Environmental consistency:** 8 — Domain, mail, file-server, development, and GUI workstation roles are visible in the process and application evidence, with the main cross-role anomaly in SSH termination timing.

## Recommendations

- If this were synthetic, generate SSH session lengths and closure times from per-session or per-host behavior. Reserve minute-of-hour clustering for activity with a concrete common scheduler or operator workflow.
- If this were synthetic, use independent scheduling variation around separate terminal launches and derive monotonic and wall timestamps from that same live timeline. Preserve the regular phase for routines with an explicit timed trigger.
- If this were synthetic, preserve native SSH process and transport milestones and make the normalized session-event timestamp semantics explicit. A separate observation timestamp would retain collector latency while keeping session-end correlations interpretable.
- If this were synthetic, vary the transport-to-auth delay for RDP using observable login-path factors such as interactive input, credential reuse, and handshake latency.
