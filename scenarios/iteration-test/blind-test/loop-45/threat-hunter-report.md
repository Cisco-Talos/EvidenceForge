# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 87  
**Synthetic-Confidence Score:** 75

## Executive Summary

The Windows and macOS records support useful pivots from transport to authentication and process activity, and the Linux records trace a database archive to a Samba share. The strongest synthetic indicator is a repeatable timing inversion on the Samba server: all 52 workers I could match logged service activity before their corresponding endpoint process creation. Two Windows service-install sessions also lack a transport with their recorded source port, and unsuccessful TCP sessions show unusually uniform packet counts across a wide range of paths.

## Evidence For Synthetic

- [contract_gap] On `FILE-LNX-01`, all 52 Samba worker PIDs with a matching unique process creation logged service activity in `syslog.log` before their `PROCESS/CREATE` in `ecar.json`. The median lead was 1.535 seconds. PID `2832065` connected to `ClinicalResearch` at `18:18:56.903180` and logged a successful write at `18:18:57.382041`, ahead of eCAR creation at `18:18:58.240`. The same transfer's Zeek connection had already closed by `18:18:57.740253`, before the receiver's eCAR login at `18:18:59.091`.
- [contract_gap] Two Windows service installs join cleanly to Security event 4624 via the target host's logon ID, but the recorded source port does not join to a matching Zeek or target WFP 5156 connection. On `DC-01`, record `28256199` puts `10.10.1.35:62421` at `17:00:10.9161445`, while the SMB and RPC traffic around the install uses `54607` and `54608` after `17:00:12`. On `DC-02`, record `25384414` puts `10.10.2.10:56965` at `17:25:28.2551635`, while the visible SMB and RPC traffic uses `55059` and `55060` after `17:25:30`. An additional unobserved authentication transport is possible. Repetition across the two observed operations makes the source-port mismatch significant.
- [distribution_texture] All 3,659 Zeek TCP `S0` observations across core, DB and DMZ have `history=S` and `orig_pkts=1`. That includes broad scans, 163 probes from the apparent monitoring host `10.10.2.40` to the public web and proxy hosts, and five unsuccessful DB-to-monitor TCP/514 attempts. A scanner can intentionally send one SYN per tuple, so the lack of any multi-SYN examples across all these paths is stronger evidence than the single-packet scan behavior alone.
- [environment_or_collection_plausibility] `snapd` reports repeated `microk8s.configure` or `snapd-desktop-integration.configure` hook waits across Linux systems with different observed duties. The app server, public web server, both Linux mail servers, monitoring host, Samba server and two Linux workstations all report the exact `microk8s.configure` wait, 22 times in total. The desktop integration hook appears 21 times across seven systems. A shared image could account for package placement. The replay of the same hook-wait vocabulary across distinct workloads during one six-hour window receives limited weight.

## Evidence For Real

- The `WS-AJOHNSON-01` RDP flow, Security login, desktop startup, disconnection and later logoff are distinguishable. Core Zeek observes `10.10.1.99:47311 → 10.10.1.35:3389` at `16:01:17.384244` (`CDziNrdp4jXyr6evtIU`). Security 4624 at `16:01:25.0103383` carries the same source and port and logon ID `0x26fcbcb`. Security 4779 records disconnection at `16:53:19.3028983` shortly before the flow ends, while 4634 records the eventual logoff at `18:55:02.5313255`.
- Both Mac-to-Mac SSH directions preserve the roles of client exec, TCP open, native server authentication, target shell exec and teardown. For example, MAC-MROSS-01 records inbound public-key authentication from MAC-MROSS-02 (`10.10.1.42`) using the same source port recorded in Zeek. The separate AppleSystemPolicy message explicitly denies a third-party process on MAC-MROSS-01, and I found no successful execution supporting downstream effects for that attempt.
- Exact filename and identity pivots make the DB staging trail usable. eCAR identifies the local root shell, file creation, archive process and transfer process on `DB-PROD-01`. `APP-INT-01` records root authentication and archive creation for the SSH leg. `FILE-LNX-01` then attributes the SMB leg to directory identity `svc_mhsync`. The source process's Linux principal and the destination service principal differ in a plausible way.
- Baseline duties are recognizable from the records. Postfix activity dominates the mail role among relevant daemon messages, Samba operations concentrate on the Linux file server, and the DB Zeek sensor records 298 MySQL connections, including both successful and reset states. All 688 `WEB-EXT-01` kernel `[UFW BLOCK]` TCP records I joined by tuple and within two seconds map to DMZ Zeek `S0` observations. This is useful negative evidence for a hunt.

## Detailed Analysis

### Coverage and huntability

The supplied files cover approximately `2026-11-02 13:00–19:00 UTC`. I counted 23 endpoint folders with eCAR records: 10 Windows hosts, 11 Linux hosts and two macOS hosts based on the native source families present. The network records include a client segment around `10.10.1.x`, internal services around `10.10.2.x`, a web/proxy segment around `10.10.3.x`, and a DB host at `10.10.4.10`. Address and host roles are inferred from the records. I did not infer organization-wide user or asset counts outside this slice.

The files hold 40,161 eCAR rows, 18,020 Windows Security events, 11,805 Sysmon events, 4,198 Linux syslog lines, 349 Mac Endpoint Security notifications, five Mac Unified Log export rows, and 25,036 Zeek connection observations across three sensors. The Zeek total includes overlapping visibility. I also inspected Bash and Zsh history, web and proxy access logs, ASA and Snort, and Zeek protocol records. Native Mac claims below use the Endpoint Security and Unified Log exports. Protocol joins use packet-sensor records separately from host-local evidence.

The Windows process pivot is strong. Across the ten Windows hosts, I matched 1,046 Security 4688 events to a unique Sysmon Event 1 within one second using the same image and command line. The paired hexadecimal Security `NewProcessId` and decimal Sysmon `ProcessId` agree in all 1,046 cases. For Sysmon events with a locally observed creation I found no disagreement on the matched ProcessGuid's PID or image. Windows background evidence includes Kerberos service ticket activity, remote administration, network filtering, and workstation processes. These give a hunter ordinary alternatives to test before interpreting a login or process in isolation.

### Windows access and directory changes

The RDP connection from `10.10.1.99` gives a target-side session pivot on `WS-AJOHNSON-01`. Sysmon on the workstation records `winlogon.exe` at `16:01:23.7839452` and the user-context `userinit.exe` at `16:01:25.3900561`. The workstation's later explicit-credentials record at `18:00:45.2033067` associates `aisha.johnson`, logon ID `0x26fcbcb`, and target identity `marcus.chen`. The event establishes the explicit credential use on the workstation. Credential provenance and remote effects remain unresolved.

At `17:00:13.0071367` Sysmon on `DC-01` records creation of `C:\Windows\PSEXESVC.exe`. Security 4697 follows at `17:00:13.3134505` under `aisha.johnson`, then Sysmon shows execution under SYSTEM with `services.exe` as parent at `17:00:16.0718007`. The second service install on `DC-02` at `17:25:33.2643163` is attributed to `marcus.chen` in 4697 using network logon ID `0xcd7b4f0`. The process `DirectoryCacheSvc.exe` appears under SYSTEM at `17:25:35.2450008`. The network source for this second logon is `DC-01`, as are the corresponding SMB and RPC flows in `zeek-core/conn.json`. The username is a security principal, so the source need not be the user's workstation. In both cases the logon-ID join supports installation attribution within Windows. The nonmatching source ports weaken the exact flow-to-logon join.

On `DC-01`, Security 4720 at `17:15:05.8263805` creates `svc_dirsync` with SID ending `-8941`. Security 4728 at `17:15:10.4848269` associates that account's DN with `Domain Admins` and a group SID ending `-512`. The same host later records service and task registration at `17:19:44.0951479` and `17:19:47.8878183`. A Security 1102 under SYSTEM at `18:42:26.1488535` carries a reset `EventRecordID=1`, and 4726 at `18:50:30.1350227` shows deletion of the account with the original SID. These are observable directory and audit effects. The continued presence of pre-clear records in the supplied export is consistent with prior collection.

### SSH, database staging and SMB transfer

`zeek-core/dhcp.json` identifies `10.10.1.41` as `MAC-MROSS-01`, and Unified Log plus network records identify `.42` as the peer. At `14:24:26.771185` Zeek opens `.41:58356 → .42:22` under UID `C7Ymi5A20VZeWAGaX`. `MAC-MROSS-02/macos_unified_log.ndjson` records accepted keyboard-interactive/PAM authentication for `maya.ross` at `14:24:32.785824`; MAC-MROSS-02's Endpoint Security export shows the corresponding session chain reach `/bin/zsh` at `14:24:32.952836`. In the reverse direction, UID `CnYGCuRzGGUhGredaHH` opens at `16:02:00.961874` from `.42:64841`; MAC-MROSS-01's Unified Log records acceptance at `16:02:07.079572`, followed by the target shell at `16:02:07.266207`. Both connections end around the last native endpoint observations (respectively `14:34:59` and `16:17:59`). Separately, the policy denial at `15:42:09.009673` on MAC-MROSS-01 names PID `47104` and `MeetingAssist`. It is evidence of the denial and cannot establish subsequent execution or persistence.

`DB-PROD-01/syslog.log` records `maya.ross` using public-key authentication from `.41:62908` at `17:30:43.701232`, after the DB sensor saw TCP/22 open at `17:30:32.923752`. Later, a separate root password login from `APP-INT-01` at `18:15:11.584508` has DB eCAR session `379`. I found evidence of the separate identities and sessions. Attribution for the later root login reaches the source host and account shown in the authentication record.

For that later session, DB eCAR associates PID `1422599` with creation of `/tmp/rpt_0318.sql` at `18:15:18.761` and PID `1422623` with creation of its compressed counterpart at `18:15:38.992`. PID `1422655` then owns the outbound SSH flow `.4.10:57387 → .2.30:22` and a file read. On the DB sensor, UID `CUGm1IuEz8E8uD0Qt4` reports 3,559,290 originator bytes in the SSH connection, and `APP-INT-01/ecar.json` observes creation of `/tmp/.cache/rpt_0318.sql.gz` at `18:16:28.890`. This establishes an internal transfer with corroborating artifacts and a useful pivot by archive name. No conclusion about off-network disclosure follows from this leg.

The next leg is `10.10.2.30:32859 → 10.10.2.21:445`, UID `CVRtY9gaLKCHjoDkUp`. Zeek reports a write of 3,541,930 bytes to `Integration\DB-Staging\rpt_0318.sql.gz` under the `ClinicalResearch` share at `18:18:57.198237`. The native Samba log shows NTLMSSP success for `svc_mhsync` at `18:18:56.869280`, followed by successful open, write and close. It places the share connection of PID `2832065` 1.337 seconds ahead of eCAR process creation on the same receiver. The client's eCAR archive read and the server's eCAR file write share `18:18:59.092`, 1.352 seconds after the Zeek connection-end timestamp. Delayed collection could explain individual inter-source differences. In this case, the systematic Samba PID comparison and the relative placement of execution, file access and transport timestamps mean a reviewer cannot reconstruct the worker lifecycle from the combined timestamps without a source-specific latency model. I treat this as a correlation defect, with collection timestamp semantics as a possible contributing explanation.

### Traffic and baseline texture

The Zeek single-SYN finding counts sensor observations. A rough cross-sensor deduplication by IPs, ports and UTC second leaves 2,547 tuples, including 1,842 local-to-local observations. Five DB-to-monitor TCP/514 failures remain visible alongside completed TCP/514 connections in that path's broader syslog traffic. Single-SYN scans are credible, and the logged kernel blocks confirm a substantial share of inbound scan observations. It is the universal absence of retransmitted SYNs even outside the external scan traffic that shifts the authenticity assessment.

I checked protocol structure and correlation before scoring that distribution. For the records with corresponding connection UIDs, I found no HTTP, DNS, SSL, SMTP or SMB tuple conflicts in the inspected sensor logs. One SMB share-map row (`CbzVU59iXyCLqX9sC1d`, around `17:35:24.871`) lacked a same-sensor `conn.json` companion. Endpoint eCAR on `WS-OHADDAD-01` and `FILE-SRV-01` shows the exact TCP/445 tuple, so the data still support a source-to-server pivot without assuming the reason for the missing Zeek row. I did not score that isolated gap as evidence of fabrication. Similarly, the 36 ten-minute `sysstat` cron records on each of ten Linux hosts fit a common scheduling policy. I did not score periodicity of that job as synthetic.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `contract_gap` | Linux Samba syslog, eCAR, Zeek SMB and TCP | 52 PID joins on `FILE-LNX-01`, plus a fully traced 3.54 MB SMB write | High. Most direct lifecycle evidence for a file transfer has consistent source-dependent timing inversions. |
| `contract_gap` | Windows Security/WFP and Zeek | Two matched service-install logons on separate DCs | Moderate. The target logon IDs join to installation, but the authentication source ports cannot be joined to the visible transport for either. |
| `distribution_texture` | Zeek TCP | 3,659 `S0` sensor observations across three sensors | Moderate. The invariant one-SYN packet count extends from one-shot scans into failed infrastructure connections. |
| `environment_or_collection_plausibility` | Linux system logs | Repeated snap hook messages across servers and workstations | Low. A shared base image is plausible, but the repeated package hook activity is weakly differentiated by role. |

## Realism Score by Category

- **Field format accuracy:** 9 — Native source fields carry usable roles and identifiers, and the sampled process and protocol joins agree on their core fields.
- **Temporal patterns:** 6 — Mac SSH and workstation RDP have plausible timing, while Samba worker start times consistently trail evidence emitted by the same worker.
- **Cross-source correlation:** 7 — File, session, process and transport pivots are often viable. The timing and source-port defects obstruct specific authentication and transfer pivots.
- **Behavioral realism:** 8 — Mixed authentication modes, distinct identities and visible file effects are operationally coherent, with scan behavior losing detail in TCP retry counts.
- **Environmental consistency:** 8 — The major host and sensor roles are credible. Common snap hook churn cuts across roles with weak differentiation.

## Recommendations

- If this were synthetic, preserve the Samba worker's execution and authentication times before placing share open, write and close events. When a normalized collector adds delay, retain the occurrence timestamp or represent collection time separately so the original order can be recovered.
- If this were synthetic, carry the accepted authentication transport's actual source port into the Windows network logon. If service installation uses a different connection from session creation, model the prior connection independently and preserve the logon and flow facts for both.
- If this were synthetic, retain one-shot scans and add the variation implied by ordinary client and service retry policies for failed infrastructure TCP connections.
- If this were synthetic, tie snap package placement and hook activity to host inventory and update state, especially for desktop integration and container tooling on infrastructure servers.
