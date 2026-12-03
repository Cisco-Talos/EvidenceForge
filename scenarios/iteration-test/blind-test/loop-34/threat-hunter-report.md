# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic
**Verdict Confidence:** 93
**Synthetic-Confidence Score:** 82

## Executive Summary

The records support credible Windows, Linux, and macOS hunting pivots through network connections, authentication, process execution, and file operations. The strongest authenticity signals are repeated microsecond-level fork timing on both Macs, three effectively identical RDP transport durations despite distinct traffic, and synchronized file metadata across unrelated third-party executables. Two Windows service-installation paths also lose their exact authentication-to-transport pivot.

## Evidence For Synthetic

- [distribution_texture] Native macOS Endpoint Security fork records reuse exact nonzero fractional seconds across separate commands. On MAC-MROSS-01, four forks at `13:48:41.198588000Z`, `13:49:08.198588000Z`, `13:49:43.198588000Z`, and `13:50:02.198588000Z` lead to distinct `curl`, `bash`, `ls`, and `id` executions. Another cluster on the same Mac repeats `.487145000Z` and a third on MAC-MROSS-02 repeats `.965208000Z`. Ten of 97 fork records fall into these three clusters. The preserved fraction changes by cluster, and associated exec and exit timestamps vary at subsecond granularity.
- [distribution_texture] Three Zeek TCP/3389 intervals from `10.10.1.99` to WS-AJOHNSON-01 in `zeek-core/conn.json` last `887.865532`, `887.866576`, and `887.866366` seconds. Their 1.044 ms spread contrasts with changes in source port, payload and packet totals, including responder payloads of 655,676, 1,166,278, and 1,658,118 bytes. Windows 4778 and 4779 records identify two reconnects and separate disconnects for these intervals.
- [distribution_texture] Across the two `macos_endpoint_security.ndjson` files, all 16 distinct host/path observations for third-party executables under `/Applications`, `/opt/homebrew`, or the user's home directory have `st_mtimespec=2026-10-15T00:00:00.000000000Z`. Fourteen also have that exact `st_birthtimespec`. This includes Homebrew curl, VS Code, Slack, Outlook, DBeaver, and Zoom. A managed image could contribute common dates, so the evidence weight comes from the identical midnight modification timestamp across unrelated packages and both hosts.
- [contract_gap] At `17:00:10.9145635Z`, DC-01 Security 4624 and its eCAR counterpart assign source port `58820` to successful logon `0x555493f`. Security 4697 links the same logon to the `PSEXESVC` installation, while the nearby matching Zeek and Windows 5156 SMB/RPC transports use `61084` and `61085`. A second service-installation pivot on DC-02 reports logon source port `63476` with observed SMB/RPC ports `54055` and `54056`. The service and account pivots work, while the authentication port has no matching route within the supplied observations for either server. An independently collected or earlier connection could account for the absent exact join.
- [contract_gap] `zeek-core/smb_mapping.json` records UID `C4bqaKVpaYQLPkuTrz` for `10.10.1.22:59392 → 10.10.2.20:445` at `17:35:24.871449Z`. Both endpoint eCAR files corroborate that tuple. There is no matching same-sensor `conn.json` row by UID or tuple, whereas 128 of 129 mapping rows have a same-sensor connection UID. This is a localized loss of a normally available pivot and could occur during export or selective collection.

## Evidence For Real

- All eight successful Windows Security 4624 Type 10 events join by source address and port to established Zeek TCP/3389 connections. Each authentication falls within the corresponding transport interval. On WS-AJOHNSON-01, 4778 and 4779 carry the original `0x26db420` across two reconnects with new source ports.
- Both directions of Mac-to-Mac SSH expose an analyst-usable chain from Zeek TCP/22 through destination eCAR FLOW, Unified Log accepted authentication, native Endpoint Security shell execution, and eCAR session observation. The earlier session uses keyboard-interactive authentication and the later session uses a public key. The peer and source port match on each join.
- The SMB investigation preserves client operation, network identity, server result, and change in file size. The Windows client at 18:01 reads the later 68,985-byte version of `pipeline-manifest.json` after Omar Haddad's write at 15:26. The Samba audit also shows a separate `sharing_violation` on a subsequent open.
- Windows account and process details discriminate between local and outbound identities. At `18:00:45.8375845Z`, WS-AJOHNSON-01 Security 4624 Type 9 records a local `aisha.johnson` identity with outbound `marcus.chen`. FILE-LNX-01's subsequent Samba access uses `marcus.chen` from the workstation address.
- Background activity differs by function. The DB Zeek sensor contains 273 MySQL flows from `10.10.3.10` to `10.10.4.10:3306`, while the core sensor carries workstation proxy traffic, directory traffic, SMB, and a mix of normal and failed connections. The Windows data includes disabled-account failures on MAIL-FIN-01 and wrong-password failures on workstations. Among 43 Linux syslog SSH acceptances, 36 had a Zeek match by source address and port, and every matched acceptance fell within its connection interval using a 200 ms tolerance.

## Detailed Analysis

### Environment and signal-to-noise

The visible window spans approximately 13:00–19:00 UTC on November 2, 2026. The supplied records cover 23 hosts with eCAR, of which 10 have Windows Security and Sysmon, 11 have Linux syslog, and two have macOS Endpoint Security and Unified Log exports. Zeek sensors labeled core, DMZ, and DB accompany a perimeter ASA, two Snort sources, a proxy access log, and a web access log. The core Zeek connection file has 23 distinct internal `10.10.x.x` origin addresses across the `10.10.1`, `10.10.2`, `10.10.3`, and `10.10.4` address groups. eCAR session rows contain 26 principal strings, including people, service identities, operating-system identities, and machine accounts.

The main collections contain 37,433 eCAR rows, 17,780 Windows Security events, 11,606 Sysmon events, and 23,141 Zeek connections across the three sensors. Overlapping Zeek views mean connection counts describe sensor observations. Windows Security includes 11,773 WFP permit events and 2,096 Kerberos service ticket records, while Sysmon includes 707 process-access events and 11 remote-thread events. The standout LSASS activity can be prioritized by the combination of source process, target, access, and subsequent thread creation. A generic process-access or remote-thread alert would surface other activity, including system processes on several hosts.

### Windows endpoint and identity pivots

On WS-AJOHNSON-01, Zeek UID `CD2Ae4MMzp1GQsM1Xb` establishes an RDP transport at `16:01:18.641065Z`, and Windows Security 4624 records its Type 10 authentication at `16:01:25.7620464Z`. Security 4779 marks disconnect at `16:16:05.6889745Z`. The next two connections begin at `16:21:50.083524Z` and `16:44:58.759068Z`, with 4778 reconnects at `16:21:55.6281007Z` and `16:45:04.3342619Z`. All three observed disconnects are within one second of their respective Zeek closes. A common timeout could explain similar duration at coarse resolution. The nearly identical microsecond-resolved durations are distinct from normal source-clock offsets and stand out among 14 RDP-labeled core Zeek connections whose other durations vary substantially.

Sysmon on WS-AJOHNSON-01 shows PID `6024` executing `ms-index-service.exe` at high integrity at `16:45:04.2976256Z`, accessing LSASS PID `4292` with `GrantedAccess=0x1FFFFF` at `16:45:08.7585437Z`, and creating a remote thread at `16:45:08.8968639Z`. eCAR reports the same source and target in `THREAD/REMOTE_CREATE` at `16:45:08.852Z`. The process GUID joins the creation and process access. These records support remote-thread creation and a credential-access hypothesis. The observed effects stop short of establishing credential recovery.

On DC-01, Security logon ID `0x555493f` links a network logon to the `PSEXESVC` 4697 service record. eCAR subsequently shows the service process under `services.exe` and a child process under the service. At 17:15, Security 4720, 4724, 4738, and 4728 preserve the new `svc_dirsync` identity ending in RID `2188` through creation, password reset, account change, and Domain Admins membership. The 1102 audit-log clear at `18:42:20.0702537Z` is accompanied by a visible Security EventRecordID reset to 1 in the export, and 4726 records deletion of the same account at `18:50:30.3730345Z`. The two service-installation port gaps limit attribution to the exact network transport. They preserve the account and service lifecycle evidence.

### macOS execution and cross-platform file activity

The first Mac SSH pivot uses Zeek UID `C6JcJlZfxTkxlW7llU` from `10.10.1.41:62772` to `10.10.1.42:22`. The connection opens at `14:24:26.141893Z`, destination eCAR sees inbound transport at `14:24:26.553Z`, Unified Log records accepted authentication at `14:24:35.206464Z`, and Endpoint Security observes host `sshd-session` transitioning to `zsh` at `14:24:35.428Z`. eCAR records session login at `14:24:36.023Z`. The reverse pivot at 16:02 uses port `54545`, with Zeek UID `C1B9QD95DnS1WFK2XsO`, matching inbound and outbound eCAR FLOWs, accepted public-key authentication, and a destination shell exec.

MAC-MROSS-01 eCAR attributes `connector-check.sh` creation to PID `29678` at `13:48:42.960Z`. Native Endpoint Security separately observes `bash` referencing that script at `13:49:08.207155Z` and records its exit with status zero. That establishes an observed interpreter execution distinct from the earlier download. The Unified Log policy message about MeetingAssist at `15:42:09.009673Z` supplies a separate policy observation. The `endpoint-inventory.plist` file observations establish placement and removal, with separate evidence needed to assign a registration or activation to that file. The native process-time and file-metadata distributions remain the Mac signals that affect the verdict.

For `pipeline-manifest.json`, MAC-MROSS-01 eCAR records a read at `15:11:26.327Z` and a write at `15:13:15.465Z`. Zeek SMB UIDs `CQpuDCQRSvG9ly6EF7` and `C4hboNaclDXMGunsUf` connect those operations to Samba audit entries on FILE-LNX-01. Zeek shows the successful write at 71,993 bytes, then records Omar's later write at 68,985 bytes. Samba identifies the users and the server-local path. The `18:01:37.092716Z` read from WS-AJOHNSON-01 under Zeek UID `CKS5xpnSdPzBbX8S5F` sees that same later byte count. This pivot works with source IP, share and relative path, operation, time, and byte count across sources with distinct visibility.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS Endpoint Security | 10 of 97 fork records in three clusters on two hosts | High. Commands preserve one fractional timestamp across whole-second offsets even though the same stream records independently varying exec and exit times. |
| `distribution_texture` | Zeek RDP with Windows session corroboration | Initial connection and two reconnects on one RDP path | High. Independently observed TCP intervals repeat within 1.044 ms despite different source ports and traffic volumes. |
| `distribution_texture` | macOS Endpoint Security executable stat | 16 host/path observations across two Macs | Medium. Unrelated vendor binaries share exact midnight modification times and most share exact birth times. A common imaging or export policy remains possible. |
| `contract_gap` | Windows Security, eCAR, and Zeek | Two service-installation paths across both DCs | Medium. A specific logon is linked to each service, but its source port cannot be joined to the observed SMB/RPC activity. |
| `contract_gap` | Zeek SMB mapping and connection | One mapping UID out of 129 | Low. A same-sensor join is missing despite evidence for the exact tuple on both endpoints. |

## Realism Score by Category

- **Field format accuracy:** 8 — Native fields and identifiers generally support parsing and attribution. The exact shared Mac executable timestamps reduce metadata realism.
- **Temporal patterns:** 6 — Most observed ordering works, with repeated subsecond timing and transport-duration fingerprints on otherwise distinct activity.
- **Cross-source correlation:** 8 — SSH, RDP, and SMB pivots generally preserve identity, direction, and ordering. Two Windows auth-port joins and one SMB UID join are unresolved.
- **Behavioral realism:** 8 — Observed sessions, process contexts, user identities, ordinary failure modes, and shared-file evolution support practical hunting.
- **Environmental consistency:** 8 — Internal roles, segmentation and relative source volume are plausible within the window. The cloned-looking third-party executable metadata weakens the Mac host variation.

## Recommendations

- If synthetic, derive each macOS process fork timestamp from its actual event timing at native precision. Preserve whole-second quantization only in sources such as shell history that expose it.
- If synthetic, give each RDP reconnect its own transport lifetime and retain the shared Windows session identity. If a timeout determines duration, model the timer's application and the final packet timing.
- If synthetic, derive executable stat fields from realistic per-package build and installation metadata, retaining exact shared dates for the paths that have a common provenance.
- If synthetic, align the Type 3 source port to the transport that actually established the authentication context. Preserve the separate TCP connections used for subsequent SMB and RPC activity.
- If synthetic, emit or explicitly account for the missing same-sensor transport accompanying the SMB mapping at 17:35:24, so the observed tree connect can be followed to its connection state and duration.
