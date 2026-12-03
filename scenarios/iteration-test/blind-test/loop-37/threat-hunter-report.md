# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 75

## Executive Summary

The records support a hunt across macOS, Linux, Windows, and the proxy, with enough network and endpoint evidence to distinguish credential use, file changes, and data transfers. I judge the dataset synthetic because unrelated Linux systems exhibit the same constrained administrative behavior, the macOS filesystem metadata shows consecutive inode allocation across hours of activity, and a few independent source comparisons reveal timing and client-identity anomalies.

## Evidence For Synthetic

- [distribution_texture] I matched 108 Linux sudo command records in the form `TTY=… ; PWD=… ; USER=root ; COMMAND=…` across 11 hosts. Each host has 5–18 matching records, with zero exact command repeats within any host. All 108 working directories come from the same seven paths, including `/home/ops`, `/home/admin`, `/home/deploy`, and `/srv/app`. Several commands repeat across unrelated roles. For example, the same timer inventory appears at 13:05:37 on `DB-PROD-01`, 13:36:50 on `LOG-MON-01`, 14:09:04 on `LT-MRIVERA-02`, and 14:33:11 on `FILE-LNX-01`. Common administration could explain the command overlap. The combination of host-local nonrepetition and a fleet-wide working-directory pool is stronger evidence.
- [distribution_texture] On `MAC-MROSS-01`, the five Endpoint Security `create` notifications at lines 66, 68, 90, 143, and 153 have consecutive inode numbers `4398046511104`–`4398046511108` on `st_dev=2876`. The first is exactly 2⁴². The notifications span 14:39:29.809–18:32:10.350, and the parent Documents directory on the same device has inode `2061341048679`. Filtering explains why only some creations reached this export. Consecutive identities over nearly four hours on the observed user volume and the power-of-two starting value are consistent with an independent counter or identifier remapping.
- [contract_gap] The same `/usr/bin/curl` image and local logon `0x136f7696` on `WS-LNGUYEN-01` correspond to `curl/7.88.1` on the 15:12:27 ValeWorks tunnel and `curl/7.81.0` on the 16:36:40 ValeWorks POST. The eCAR process command lines at lines 289 and 607 show no explicit User-Agent override. Proxy lines 1717–1718 and 2948 and Zeek HTTP rows identify the corresponding requests. The same `curl/7.88.1` version string also appears on the other two platforms' ValeWorks downloads from different executable paths. Local config, a binary replacement, or intermediary rewriting could account for the difference. The records do not establish those explanations.
- [contract_gap] Three `pipeline-manifest.json` operations on `FILE-LNX-01` are recorded as completed by Samba and then repeated by host eCAR with the same server PID 1.43–1.91 seconds after Samba closes the file. The corresponding eCAR server timestamp is identical to the Mac client's timestamp to the millisecond on two of those operations and 1 ms apart on the third. Collection latency can legitimately put an observation after close, but the stable cross-host timing pattern obscures when the actual operations took place.
- [environment_or_collection_plausibility] Both Macs show a root `/bin/sh` execution with no arguments, followed by creation and deletion of the same inventory plist by that exact process UUID. On `MAC-MROSS-01` the file exists from 13:21:47.359 to 18:40:53.514, and on `MAC-MROSS-02` from 13:23:13.926 to 18:42:30.311. The periods differ by only 10.230 seconds. A centrally scheduled task could produce a paired pattern. Keeping a bare root shell as the recorded actor for both operations over more than five hours on both Macs warrants scrutiny. File records alone establish the plist placement and removal.

## Evidence For Real

- The client and network pieces of the ValeWorks downloads line up. Each has a host-specific client IP and source port, a CONNECT entry, and the inspected GET tied to the same proxy tunnel identifier. Network bytes vary substantially by artifact. The Mac path also has a native Endpoint Security exec record followed by a curl exit with status 0, while Windows Sysmon independently identifies the subsequent executable on disk and logs both its creation as a process and its termination.
- Two reciprocal Mac SSH sessions have established TCP observations, native SSH acceptance messages with exact client ports, and separate eCAR login and logout events. The sessions use different authentication methods. Among 47 accepted SSH messages paired by client tuple and time across the dataset, the acceptance fell inside the observed connection interval every time.
- The Windows workstation keeps the local and network identities distinguishable. At 18:00:45 on `WS-AJOHNSON-01`, Security 4648 records Aisha using Marcus's explicit credentials. Security 4624 type 9 records Aisha as the local target account and Marcus as the outbound user. The file servers subsequently identify Marcus from Aisha's workstation address, while the local PowerShell events retain Aisha's principal. This is a plausible network-credentials boundary.
- The corpus includes mundane activity and actual operational noise. Examples include Windows network logon and service-account failures, DNS resolver degradation and recovery, scheduled Linux activity, and Samba logging a `sharing_violation` on Omar's later open attempt at 15:26:10.806 after his recorded write at 15:26:04.573. Network connection states and volumes also vary across sensors.

## Detailed Analysis

### Scope and approach

I inventoried 117 files and 23 endpoint hosts with eCAR, comprising 10 Windows systems with Security and Sysmon XML, 11 systems with Linux syslog, and two Macs with ES and Unified Log. I observed ten distinct dotted user principals in eCAR. The four prominent internal address ranges are `10.10.1.x` through `10.10.4.x`. The sensor and endpoint evidence supports workstation, directory and file service, DMZ/proxy, and database roles. The visible event window is approximately 13:00–19:00 UTC on November 2, 2026. Zeek has 12,933 core, 11,628 DMZ, and 475 database-sensor connection rows. Observations across sensors can represent the same connection. There are 5,882 proxy rows, 29,239 ASA lines, 67 core IDS alerts, and 109 perimeter IDS alerts. The two Mac native ES extracts contain 164 and 185 notifications. The ES exec records advertise the arm64 CPU type and message version 11. They provide no direct macOS release string, and the shell history shows a version query without its result.

I joined flows using addresses, ports, timestamps, and sensor-local UIDs. I matched process and file observations by process identity, logon ID, file path, and time. I excluded missing-source judgments where the collection or boundaries could explain the absence. In particular, sparse Unified Log can be a targeted export. The supplied domains may be sanitized.

### Support-tool activity and a separate archive upload

| UTC | Local evidence | Network evidence |
|---|---|---|
| 13:48 | `MAC-MROSS-01` ES lines 37–38 record Maya's curl PID 33968 executing as UID 501 at 13:48:41.210 and exiting with status 0 at 13:48:51.354. eCAR lines 198–200 show the download path and outbound port 49687. ES line 40 records a later Bash exec with the script path in its arguments. | Proxy lines 706–707 join port 49687 to tunnel `PT-98ff4f29761e54c5` and report HTTP 200 with a 1,626-byte response. `zeek-core/conn.json` line 1686 has UID `C5nVJhqXA2C66WUgn5`. |
| 14:45–14:47 | `WS-MCHEN-01` eCAR lines 325 and 333–334 associate PID 7516 with the download path and TCP port 62688. Sysmon records 525336 and 525347 identify the subsequently executed `connector-check.exe` as PID 7520 from 14:46:18.735 to 14:47:17.911. | Proxy lines 1346–1347 show HTTP 200 and 122,659,093 response-body bytes. Core Zeek reports 122,830,218 responder payload bytes on `CsIVFtOBVU9UhVgLp`, consistent with additional wire data. |
| 15:12–15:13 | `WS-LNGUYEN-01` eCAR lines 289–301 track curl PID 3252590, local file creation, permission change and subsequent execution of the downloaded filename. | Proxy lines 1717–1718 show HTTP 200 with 5,969 body bytes on TCP source port 48111. Core Zeek reports UID `CmEcgmDgySbfO1rJmof`. |
| 16:35–16:37 | Linux shell history and eCAR lines 598–612 associate the creation of the support archive and its later read by curl PID 3264223 with the same user. | Proxy line 2948 and DMZ HTTP lines 1876–1877 show the two legs of an HTTP POST returning 200. DMZ files lines 1130 and 1133 give 1,572,864 bytes for the named gzip member with zero missing bytes. ASA lines 17623–17625 and 17661–17665 record the connections and NAT lifecycle. |

The ValeWorks records confirm execution and transfer at the indicated boundaries. They do not reveal the downloaded payloads' content or establish who authorized them. The archive transaction is consistent with a support workflow. A reported archive read at 16:36:41.075, curl termination at 16:36:41.266, the unattributed eCAR FLOW row at 16:36:41.747, and the ASA teardown at 16:37:04 jointly show that endpoint observation, attribution, and TCP closure have different times. Buffered data or a connection outliving its initiating process are plausible, and the endpoint termination row has no exit status to resolve the sequence further.

### Mac identities, remote hosts, and shared files

The 14:24 session from `10.10.1.41:58356` to MAC-MROSS-02 maps to Zeek core `C7Ymi5A20VZeWAGaX` and the destination Unified Log acceptance via keyboard-interactive PAM at 14:24:32.785824. ES distinguishes the root session helper and the user's shell context. The return session at 16:02 from `10.10.1.42:64841` maps to core `CnYGCuRzGGUhGredaHH` and public-key acceptance at 16:02:07.079572. Later accepted SSH on `APP-INT-01` at 17:02:23.654 and `DB-PROD-01` at 17:30:43.701 joins by source ports 63659 and 62908 to `CpqKVpePwMS89ECQzq` and `Co4MTdCi7SU0XBhxKAp`, respectively. A separate `WEB-EXT-01` session accepts `root` from `10.10.1.41:50245` at 14:59:52.890 on Zeek core `C5nncLY4m9qRZA0L7cH`. The IP identifies an originating host. It does not establish which account or person controls that host.

For the share, the Zeek SMB mapping and file rows bind ports and file operations to `\\FILE-LNX-01\ClinicalResearch`. Core Zeek logs the manifest read at 15:11:24.822 (UID `CWFmHHSgWS3uiqnSiI0`) and write at 15:13:14.687 (UID `CAJeDMdRFbCWMfABvM0`). The following table compares Samba's native completion and close with eCAR across endpoints.

| Operation | Samba operation / close and server PID | Server eCAR | Mac client eCAR |
|---|---|---|---|
| First read | 15:11:25.056 / 15:11:25.104, PID 2805489 (syslog 162–163) | 15:11:26.536 (line 588) | 15:11:26.536 (MAC-MROSS-01, line 346) |
| Write | 15:13:14.809 / 15:13:14.985, PID 2805683 (179–180) | 15:13:16.893 (605) | 15:13:16.892 (MAC-MROSS-01, 351) |
| Later read | 18:42:14.549 / 18:42:14.582, PID 2837923 (571–572) | 18:42:16.113 (1477) | 18:42:16.113 (MAC-MROSS-02, 586) |

The logged write is an observable change to a shared artifact. Omar's later successful write and a later read with the post-write 68,985-byte size make it unsafe to attribute later manifest contents to the first writer. The inventory plist operations belong to separate UID 0 processes. A Unified Log AppleSystemPolicy message for a different app, MeetingAssist PID 47104 at 15:42:09 on MAC-MROSS-01, expressly says that security policy would not allow the process. I did not attribute successful execution or child activity to that endpoint message.

### Windows collection and egress

On `WS-AJOHNSON-01`, Sysmon records 31231 and 31233 link an unusual process to full-access LSASS ProcessAccess and CreateRemoteThread at 16:45:01. These show process access and thread creation. They give no direct evidence of extracted credentials. The later Security events 131035 and 131036 support a separate observed explicit-credential and outbound identity change. On `FILE-SRV-01`, record 273745 accepts Marcus from `10.10.1.35:62822` at 18:01:11.167, and subsequent 5140/5145 rows show Finance share and file access. On the Linux share, Samba records a manifest read by Marcus from the same workstation IP at 18:01:31.597. Local eCAR lines 1242–1253 show Research files created and an archive created under the Aisha-local session. At 18:25:20.790 curl PID 7048 reads that archive, and eCAR and proxy evidence join port 61811 to an inspected POST with 18,783,258 client request bytes and HTTP 200 (proxy lines 5057–5058). This presents a materially different egress pattern from the ticketed vendor upload. Authorization or linkage to the earlier LSASS access remains undetermined.

On `DC-01`, Security records 28256883 and 28256901 show a service-like account created and added to Domain Admins. Records 28257085 and 28257090 show service installation and task registration, with an independent eCAR observation of the service image executing at 17:29:17.530. The native 1102 audit-clear event at 18:42:26.149 is Security record 1 and marks the record-number discontinuity. I treated event registration and process execution as independently evidenced phases.

I also checked the linked Zeek HTTP, SSL, DNS, SMTP, and SMB file records for tuple disagreements, protocol event timestamps more than a second beyond the matched connection interval, HTTP bodies larger than the parent connection payload, and S0 connections claiming a successful protocol response. These checks produced no examples among the rows tested. In the Sysmon extracts, I found no references placed outside the visible creation-to-exit interval for the same process GUID. Those results weigh against treating the dataset as widely inconsistent.

## Synthetic Indicator Summary

| Category | Source family and scope | Effect on score |
|---|---|---|
| `distribution_texture` | Linux sudo, 108 command rows on 11 hosts | Strong. Host-local nonrepetition and seven shared PWD values span server and workstation roles. |
| `distribution_texture` | macOS ES, five distinct file objects on one device | Strong. Inodes start at 2⁴² and increment by one over 3h53m. Export-time remapping is a plausible alternative. |
| `contract_gap` | Linux eCAR, proxy, and Zeek HTTP, two ValeWorks transactions | Moderate. The same executable path and session advertise two curl versions without an explicit change in the command records. |
| `contract_gap` | Samba and two Mac eCAR feeds, three shared-file operations | Moderate. Same-operation eCAR timestamps on separate hosts match to 1 ms while the server's native records place the observed operation and close considerably earlier. |
| `environment_or_collection_plausibility` | Two Mac eCAR feeds, root inventory plist lifecycle | Secondary. The same long-lived root-shell pattern appears on both Macs, consistent with either a scheduled fleet operation or modeled activity. |

## Realism Score by Category

- **Field format accuracy:** 8 — Parsed Windows XML and Linux syslog were readable, and the sampled Mac ES file records retained meaningful inode and rename relationships.
- **Temporal patterns:** 7 — Causal ordering generally held, with close cross-host timing in normalized SMB rows and a narrow Linux sudo command pattern.
- **Cross-source correlation:** 8 — Exact transport, identity, and file pivots are available across the OS and network boundaries, with unresolved proxy User-Agent and SMB timestamp semantics.
- **Behavioral realism:** 7 — Local and outbound credential identities and file-operation boundaries are plausible. Privileged command selection is unusually constrained across Linux hosts.
- **Environmental consistency:** 8 — Roles and service paths agree with the observed topology. The two Macs' root inventory activity is unusually similar.

## Recommendations

- If synthetic, vary Linux administrative command sequences by user, role, and current directory. Repeat common checks within a host where the workflow calls for it, and keep command context consistent across tty activity.
- If synthetic, assign file identities in the context of the represented volume. Preserve identity through rename and replacement while allowing intervening filesystem allocations or document any export-time remapping.
- If synthetic, bind reported client version to the observed executable and its configuration. A version change should have visible provenance when the dataset places both transactions in the same session.
- If synthetic, distinguish the SMB operation time and independent endpoint observations in the normalized schema. Preserve an explicit collection timestamp where delayed reporting is intended.
- If synthetic, represent the inventory plist operations with their observed script or management actor and independently evidenced stages. Apply timing from the task's actual per-host lifecycle.
