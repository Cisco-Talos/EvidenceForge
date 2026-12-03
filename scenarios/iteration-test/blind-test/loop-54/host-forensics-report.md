# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 82  
**Synthetic-Confidence Score:** 72

## Executive Summary

The host telemetry has convincing process and session lifecycles across Windows, Linux, and macOS, including SSH authentication, process image changes, and matched network observations. The strongest evidence of synthesis is in the macOS Endpoint Security thread and exit-status distributions, Windows build metadata reused across distinct workstation profiles, and eCAR session identity changes at workstation unlock.

## Evidence For Synthetic

- [distribution_texture] The two macOS Endpoint Security exports record about six hours each, with newly allocated PID versions advancing by 39,991 on MAC-MROSS-01 and 50,655 on MAC-MROSS-02. Across those spans, the observed thread identifiers occupy bands just 127 and 126 integers wide. Most identifiers first appear in consecutive groups as a new fork/exec chain is observed. This resembles identifier assignment for the visible records. The export could have compacted the identifiers as part of sanitization.
- [distribution_texture] Every macOS ES EXIT carries `stat=0` across 101 exits and two hosts. This covers terminal utilities, SSH helpers, application exits, and browser subprocesses. The range of activities and exit mechanisms makes a single value across this corpus unusual. A success-filtered export could produce it.
- [environment_or_collection_plausibility] Sysmon records show both `mstsc.exe` and `gpupdate.exe` with Windows 19041 metadata at their normal System32 paths on hosts whose other in-box binaries report 22621. WS-MCHEN-01 carries the same 19041 version and SHA-256 for seven `mstsc.exe` starts as WS-AJOHNSON-01. Four `gpupdate.exe` starts across WS-MCHEN-01 and WS-PPATEL-01 also share the 19041-host hash. Corporate image customization or an unusual servicing state could explain individual binaries, while the repeated cross-build reuse makes common enrichment a strong alternative.
- [contract_gap] Five Windows workstations report a continuing interactive logon ID and terminal session ID at unlock while eCAR assigns a new `USER_SESSION` objectID to each unlock. eCAR uses the same objectID between login and logout in complete network and SSH sessions. Recovering the interactive lifetime from eCAR therefore requires the native logon ID and session ID. The provider could be packaging unlock as a separate authentication object, but the records use the same normalized `USER_SESSION/LOGIN` semantics.
- [distribution_texture] Across 11 Linux syslog files, all 104 parsed sudo command records draw their working directory from the same seven paths. They include `/srv/app` on a developer workstation and `/home/deploy` on a laptop. Across the 10 hosts with cron rows, all 360 rows show the same sysstat task at one of two wall-clock phases, within 337 ms of the scheduled minute. A standardized fleet and selective collection can explain the cron pattern, so the small directory pool across different roles carries more weight.

## Evidence For Real

- Process identity and parentage line up across Windows Security, Sysmon, and eCAR. The WS-EBROOKS-01 interactive chain runs through session-manager PID 4024, winlogon PID 4028, userinit PID 4044, and Explorer PID 4072. Sysmon reports the parent chain at 13:07:18.640–13:07:20.936 UTC. Security 4624 record 949139 and eCAR line 5 identify the associated logon, and Security, Sysmon, and eCAR observe short-lived setup processes leaving shortly afterward.
- Linux SSH records distinguish transport, authentication, PAM, systemd-logind, shell activity, and shutdown. On APP-INT-01, one connection correlates across a host-native SSH flow, Zeek, and eCAR by source IP and port. Close evidence carries the same native session number, LUID, and remote port even when the source timestamps differ.
- Both Mac hosts preserve real process structure through successive execs, including changing PID versions under an unchanged PID and start time. MAC-MROSS-01 launches Terminal, then login and zsh. MAC-MROSS-02 launches iTerm, its user-scoped helper, login, and zsh. The remote SSH sessions distinguish root service processes from user shells and preserve the remote endpoints through closure.
- Native macOS file observations preserve file identity across atomic replacement. On MAC-MROSS-01, ES lines 96–98 capture creation, modified close, and rename of the temporary file at 15:40:43 UTC. Subsequent closes on the destination name retain inode 4398046511106. eCAR lines 441–444, 541–542, and 687–688 preserve the same file object across the rename and later access.
- Some evidence varies in ways consistent with host roles. Linux mail systems contain Postfix and Dovecot work, the Linux file server contains Samba audit activity, and developer histories include Git and container tooling. Windows captures vary in applications, service parents, and ratios of interactive, network, and service logons. WEB-EXT-01’s UFW block records also agree with Zeek one-SYN, no-reply records on IP packet lengths.

## Detailed Analysis

### Scope and method

The records span 2026-11-02, approximately 13:00–19:00 UTC. I examined Windows Security and Sysmon XML from 10 hosts, syslog and available Bash history from 11 Linux hosts, and Endpoint Security NDJSON, Unified Log NDJSON, and zsh history from two Macs. I used normalized eCAR records on those hosts and sampled Zeek connections by observed tuple. Citations refer to event record IDs for XML or one-based file lines for text and NDJSON. Hostnames are shortened to their first label.

Windows process comparisons used same-host PID and case-insensitive full path within eight seconds. I then compared parent identities independently. Within Sysmon, I used ProcessGuid and the event’s own `UtcTime` to compare process creation, termination, connect, and DNS activity. For macOS, I joined exec records on PID, PID version, and full image path and joined fork/exit using PID and path where unique. Exact Windows/Linux editions and macOS product release were unavailable to establish directly. The Windows file metadata supports several build families. The Mac records support a modern ARM64 environment from native paths and CPU fields. Declared ES message version 11 describes the message schema.

### Windows processes, authentication, and service roles

Of 900 Security 4688 records, 893 matched Sysmon Event 1 and 883 also matched eCAR process creation. The linked Security and Sysmon records agreed on parent PID/image and command line. For the WS-EBROOKS-01 session-manager example, Security 949137 reports child PID `0xfb8` and parent `0xce8`, Sysmon 359541 reports their decimal equivalents 4024 and 3304, and eCAR line 3 uses the same decimal IDs. eCAR line 9 terminates the same process object at 13:07:21.614. Checks of visible Sysmon ProcessGuid lifetimes found no significant post-exit network or DNS use within the selected joins. I treated unmatched events as plausible coverage gaps.

Windows 4624 records include network type 3, service type 5, local interactive type 2, unlock type 7, and remote interactive type 10. WS-AJOHNSON-01 and WS-MCHEN-01 also show type 9. As an illustrative short network session, WS-EBROOKS-01 Security records 949151 and 949153 carry `0xa3ff20f`, and eCAR lines 37–38 preserve objectID `c4a2cdee-e34e-481e-9842-484d9f95e3b3` over roughly 8.4 seconds. For the same host’s interactive session, Security records 949139, 949444, 949457, and 949458 track logon, lock, and unlock for the same identity. The native unlock at 14:33:34 carries session ID 2 and LUID `0xa3fcf68`. eCAR line 252 creates object `79ee4509-60fb-48e3-aa75-d3faa021308a` with the same LUID and session ID, while the original login on line 5 uses `65b5fc0a-3799-43d2-ac9e-44e2e67598f7`. I observed the same type-2-to-type-7 object split on WS-AJOHNSON-01, WS-DRAMIREZ-01, WS-PPATEL-01, and WS-SMARTINEZ-01. The native event identifies an unlock. The observed defect is in normalized session identity.

Thirteen observed type 10 events had matching inbound eCAR transport and established Zeek rows. On FILE-SRV-01, Zeek core line 1700 opens at 13:52:08.129, endpoint FLOW line 185 follows at 13:52:08.455, and Security 4624 record 272053 follows at 13:52:15.792. Security 4779 record 272078 disconnects at 13:56:21.653, close to the Zeek transport end of 13:56:21.835, and Security 4634 record 272166 ends the session at 14:13:14.449. Disconnect and full logoff timing show distinct lifecycles.

Windows binaries generally vary correctly by build cohort. The strongest exception is build reuse on mixed workstations. WS-MCHEN-01 Sysmon record 525182 has `svchost.exe` version `10.0.22621.1`, and records 525305 and 525315 corroborate that build family via Explorer and conhost. Record 525289 has System32 `mstsc.exe` version `10.0.19041.1` and SHA-256 beginning `749F1878EC3676AC`, identical to WS-AJOHNSON-01 record 30482. Sysmon record 525354 on WS-MCHEN-01 and records 740010, 740314, and 740474 on WS-PPATEL-01 each show System32 `gpupdate.exe` version `10.0.19041.1` and SHA-256 beginning `D6E112FAD5E4E9A1`, as do WS-AJOHNSON-01 record 31203 and WS-DRAMIREZ-01 record 320198. I infer copied enrichment or a shared binary catalog as a possibility, with moderate weight because servicing and file-version metadata can vary by binary.

### Linux sessions, routine administration, and uptime

For 53 observed Linux SSH accepts, 52 had matching eCAR FLOW and successful USER_SESSION rows. In all 52 cases the eCAR flow preceded the host's native accepted-authentication message. Forty-six of the accepts joined a Zeek connection on source address, source port, and time. When two sensors saw the DB segment, some rows had separate Zeek UIDs for the same tuple. I did not require a network match for every native authentication.

On APP-INT-01, eCAR FLOW line 3 observes `10.10.1.35:50169` at 13:02:18.746. The same SSH connection has syslog lines 4–7 from OpenSSH connection, public-key accept and PAM open through systemd-logind session 148. eCAR line 5 logs that session on at 13:02:24.302. At close, syslog lines 79–80 report PAM close and session removal at 14:00:44.592 and 14:00:44.857. eCAR lines 155–156 record sshd PID 3379505 ending and then session 148 logging out. The DB-PROD-01 export begins with closure of session 313 around 13:00:47, which is compatible with a session established before the window.

Linux application evidence includes plausible GNOME workstation activity, mail processing, log forwarding, and distinct shell histories. The sudo texture is flatter than the broader history. All 104 sudo commands used `/home/ops`, `/home/admin`, `/etc`, `/srv/app`, `/home/deploy`, `/var/log`, or `/tmp`. Examples include WS-LNGUYEN-01 lines 182 and 185 at `/home/deploy`, LT-MRIVERA-02 line 42 at `/home/deploy`, and APP-INT-01 line 61 at `/srv/app`. Per-role directories appear in the history and other syslog contexts, so the footprint is specific to the sudo working-directory field.

The cron records are all for sysstat, starting near either :05 or :06 before repeating every ten minutes. Across the 360 rows the fractional timestamp ranges from .020835 to .336766 seconds. Examples are APP-INT-01 line 8 at 13:05:00.072446 and FILE-LNX-01 line 15 at 13:06:00.208708. The same distribution on workstation, file, proxy, application, and mail hosts is consistent with disk images sharing a default scheduled job. I assign it low weight because the visible asset mixture does not imply independent scheduler configuration.

### macOS process identity, SSH, file operations, and policy

MAC-MROSS-01 ES lines 1–7 show PID 29954 close to launchd’s fork retaining its birth timestamp while its PID version changes from 2486919 to 2486920 and then 2486921 as the image changes through xpcproxy to Terminal. Login and zsh occupy subsequent PIDs and retain the local audit session. MAC-MROSS-02 ES lines 1–10 show corresponding but distinct iTerm client, iTerm server, login, and zsh images. I verified fork child parent tokens and core inherited credentials for the 100 fork rows, and PID/start-time continuity with changing PID versions for the 117 exec rows. The normalized Mac process records provide a separate stable process object and per-exec identity.

The Mac SSH sessions show source-side clients, network flows, and target-side authentication and shell events. MAC-MROSS-02 eCAR line 169 shows inbound flow for `10.10.1.41:49432` at 14:24:25.220. Its Unified Log line 2 reports sshd-session PID 210 accepting keyboard-interactive/PAM at 14:24:36.539, and its ES lines 59–62 show the transition to the user shell under PID 244. eCAR reports user session `0x138a4eb3`, while the ES audit token carries ASID 100003. The other direction has MAC-MROSS-01 Unified Log line 3 showing public-key auth at 16:02:08.567 for `10.10.1.42:63944`, after endpoint FLOW line 489. ES lines 111–113 identify the user shell through PID 49201 and ASID 100004. The same-host Unified Log and ES Mach clocks are consistent with a 24 MHz tick rate. The matched eCAR process rows lag ES by about 1.01–1.67 s on the first host and 0.22–0.72 s on the second. Those differences are plausible for source-level timestamping.

The native ES export’s thread ranges are the concern. On MAC-MROSS-01, 106 observed thread IDs lie between 73813 and 73939 while the visible fork/exec PID versions advance from 2486919 to 2526910. On MAC-MROSS-02, 116 thread IDs lie between 27813 and 27938 while PID versions advance from 6461517 to 6512172. ES and Unified Log reuse pertinent thread IDs consistently, such as 73910 for the first Mac’s sshd-session PID 49188. Native thread IDs normally have spacing from other allocation activity even when endpoint visibility is selective. The compact bands are therefore more suggestive of reassignment than simple filtering. I did not find any case where an ES thread ID attached to multiple PIDs.

The 101 ES exit statuses are all zero. Examples range from MAC-MROSS-01 ES line 10 (`id`) and line 110 (sshd-auth), to lines 160–167 (browser helpers and GUI processes), and MAC-MROSS-02 ES lines 157–167 (shell, login, helper, browser, conferencing, office and terminal exits). Across both machines this is an unusual lack of exit-status variation, independent of whether the application selection is realistic.

The eCAR LaunchDaemon file creation and deletion records on MAC-MROSS-01 lines 73 and 844 and MAC-MROSS-02 lines 38 and 614 show file-path operations by the respective root shells. The visible actions establish neither job registration nor job state. The MAC-MROSS-01 Unified Log line 2 reports an AppleSystemPolicy refusal at 15:42:09.009673 for a named application and PID 47104. I did not observe a successful exec or child associated with that PID and path. The policy message is evidence for the blocked attempt. Its narrow export and the sparse macOS Unified Log sources carry no authenticity penalty.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| distribution_texture | macOS ES | 334 records across two hosts | High. Thread IDs span about 126 values per host while visible PID versions span about 40,000–51,000. Identifier remapping is a possible explanation. |
| distribution_texture | macOS ES | 101 exit records on two hosts | Medium. One raw wait status across multiple roles and exit paths suggests a status default or selection filter. |
| environment_or_collection_plausibility | Windows Sysmon | Two 22621 workstations plus 19041 comparison hosts | Medium. Two System32 utility families reuse a 19041 version/hash tuple against a different cohort of core binaries. |
| contract_gap | Windows Security and eCAR | Five interactive workstations | Medium. Native unlock records retain LUID and session number while normalized session object UUIDs change. |
| distribution_texture | Linux syslog | 104 sudo commands and 360 cron rows | Low to medium. Fixed cross-role path vocabulary and a tightly repeated cron profile can also follow from managed configuration or selective export. |

## Realism Score by Category

- **Field format accuracy:** 8 — Native XML, syslog, and macOS record shapes are convincing, with some host-build metadata and process outcome fields showing limited variation.
- **Temporal patterns:** 7 — Authentication chains and transport/session closes are ordered plausibly. Dense identifier ranges and repetitive maintenance observations reduce realism.
- **Cross-source correlation:** 8 — Strong process, network, and file joins, with a normalized identity gap at Windows unlock.
- **Behavioral realism:** 7 — Role-specific applications, working sessions, and shell histories capture individual activity. Sudo working directories and Mac exit values have a narrow range.
- **Environmental consistency:** 7 — The mixed fleet has coherent roles and build groups. Cross-build System32 utility metadata is an exception.

## Recommendations

- If this were synthetic, populate macOS thread fields from a per-host activity model with realistic allocation spacing and preserve reuse by the same thread across ES and Unified Log records. Derive raw exit status from the observed lifecycle and command outcome at each exit.
- If this were synthetic, select Windows utility versions and hashes from each host’s installed build and servicing history. Apply that same identity wherever the binary appears.
- If this were synthetic, retain the original eCAR session object at workstation unlock and represent each reauthentication as an event linked to that session.
- If this were synthetic, draw sudo working directories from the user’s shell state and tasks on the destination host. Carry any common cron schedule through realistic host and collector timing, while preserving the regular timing expected from sysstat.
