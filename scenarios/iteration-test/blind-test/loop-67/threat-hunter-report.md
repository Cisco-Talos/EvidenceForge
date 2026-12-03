# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 92  
**Synthetic-Confidence Score:** 75

## Executive Summary

The dataset supports credible hunts across Windows, macOS, Linux, and the network, with enough ordinary activity to make several high-volume transfers ambiguous. Three RDP legs have almost identical packet-level lifetimes, and clean TCP records repeatedly show packet and byte totals consistent with rounding every packet up to 1,500 bytes. A same-sensor HTTP ordering anomaly provides additional evidence, while a separate Samba timing discrepancy is largely explainable by a stable source offset.

## Evidence For Synthetic

- [distribution_texture] The three completed RDP connections from `LT-MRIVERA-02` to `WS-AJOHNSON-01` last **776.136494**, **776.138199**, and **776.137111** seconds, a spread of **1.705 ms**. They started at 16:01:17, 16:20:20, and 16:44:58 UTC and carried 449,355, 75,656, and 480,665 originator payload bytes. All three reference the same Windows RDP session through Security events 4624, 4778, and 4779. In `zeek-core/conn.json`, the other 16 successful TCP/3389 flows vary from 0.091 to 3,142.227 seconds. A deterministic disconnect policy could cause repetition on one path, but the repeated subsecond duration is unusually precise for distinct bidirectional TCP lifetimes.
- [distribution_texture] Across `zeek-core/conn.json` and `zeek-dmz/conn.json`, **38 TCP rows** have more than ten packets in a direction and an IP-byte total of **exactly 1,500 × packets** in that direction. The pattern spans SMB, proxied HTTP, TLS, and RDP. At 14:09:48, the two legs of one large proxy download have `resp_ip_bytes=155605500` for 103,737 packets and `resp_ip_bytes=155217000` for 103,478 packets. Both show a completed handshake and orderly close (`ShADadfF`, zero missed bytes), so those directions include short control packets. Larger-than-1,500-byte packets could compensate in an individual flow. The exact aggregate across many large and small flows is a strong arithmetic fingerprint.
- [contract_gap] On the DMZ Zeek sensor, HTTP UID `Cdlx8EcQ1GdFJOXuybG` links a successful multipart POST to both a 1,572,864-byte request attachment and a complete 96-byte response entity. The response is visible at **16:51:06.366853**, about **1.034 s** before the recorded request attachment duration ends at **16:51:07.401508**. An application can send a final response early, but the record pair is a poor fit for interpreting the 200 as confirmation that the whole attachment had already arrived. The corresponding downstream leg shows a much smaller overlap of about 36 ms. Both comparisons use local timestamps from a single sensor.

## Evidence For Real

- The RDP investigation has realistic pivots even though its transport durations are suspect. A Type 10 logon points to the exact original endpoint and source port, while reconnects and disconnects retain the original Windows logon ID across three distinct TCP tuples. The reconnect at 16:45:04 puts the subsequent LSASS access in the correct interactive session.
- The two Mac SSH sessions independently join client process, TCP tuple, receiving host authentication, and normalized session lifecycle. The target records use keyboard-interactive/PAM in one direction and public key in the other, under the same named local user. The connection closes and client exits are closely spaced.
- Successful local root SSH evidence, client process/file activity, directory-scoped NTLMSSP authentication, and the Samba receiver's write audit preserve distinct identity boundaries in the Linux staging path. The Samba write also joins to a network file record by FUID and direction, with a 10,019-byte observed payload.
- Mixed background activity gives plausible alternative hypotheses. DC-01 and DC-02 have 1,028 and 1,059 Security 4769 records, and the finance server records failures for disabled accounts such as `svc_deploy`. Linux logs show SSH, sudo, maintenance and role-specific Postfix or Samba chatter. The 175 IDS records include broad DNS/TLD rules, STUN, scan, and policy traffic. DHCP renewals on the visible client hosts vary around their lease half-lives.

## Detailed Analysis

### Scope and investigative baseline

The sampled window is **2 November 2026, approximately 13:00–19:00 UTC**. I counted 23 endpoints with normalized eCAR records and inferred 10 Windows, 11 Linux, and two macOS systems from the endpoint sources. There are 36,829 eCAR records and 22,192 Zeek connection records across three sensors, which can observe the same connection. There are 3,896 proxy access records and 23,784 perimeter firewall records. I used the hostnames and addresses together to infer client (`10.10.1.*`), internal service (`10.10.2.*`), proxy/DMZ (`10.10.3.*`), and database (`10.10.4.*`) segments. Windows server Sysmon records include core binaries with build `10.0.20348.1`. The Mac Endpoint Security export exposes message version 11 and wrapper schema version 1. I did not infer an exact macOS release from those fields or from browser user agents.

The strongest pivots use a transport tuple plus the local session or process identity, with Zeek UIDs scoped per sensor. Event counts or a shared source address alone provide limited attribution. In particular, a 435,454,237-byte client-to-server SMB transfer at 17:55:08 shares the `ClinicalExports` destination with a 119,613,292-byte client-to-server transfer visible at the beginning of the window. High volume identifies leads but cannot by itself distinguish routine moves from staging. Similarly, the 16:51 multipart support-ticket upload has identifiers that connect a workstation archive to the proxy and HTTP attachment analyzer. Its application purpose is unverified and the records supply an ordinary-business explanation.

### Windows remote access, credential access, and service execution

`WS-AJOHNSON-01/windows_event_security.xml` record **130540** shows a successful Type 10 logon for `aisha.johnson` at **16:01:24.596**, from `10.10.1.99:46681` to `10.10.1.35`, logon ID `0x278d30f`. The client eCAR flow is present on the Linux laptop, and the core sensor observed the connection starting at **16:01:17.542**. Security records 130588, 130619, 130678, 130733, and 130791 retain `RDP-Tcp#3`, the same client address, and the same logon ID while the transport tuple changes.

| Core Zeek UID | Client port | Transport opens UTC | Duration (s) | Client / server TCP payload bytes |
|---|---:|---|---:|---:|
| `CyOlnD4f6hZNWx42Ny` | 46681 | 16:01:17.542322 | 776.136494 | 449,355 / 1,666,092 |
| `CpWH4vCR7rI1ChwbgQB` | 47763 | 16:20:20.324221 | 776.138199 | 75,656 / 1,211,159 |
| `CdyxZAjtrz6ssHwyai` | 50855 | 16:44:58.758949 | 776.137111 | 480,665 / 186,856 |

The observed Windows disconnects are approximately 0.819, 0.798, and 0.821 seconds before the respective wire-level closes, compatible with application teardown preceding the last packet. The duration fingerprint comes from the lifetimes themselves. Among the 61 core TCP `SF` connections longer than 300 seconds, these three were the only group sharing a duration when rounded to hundredths.

The third RDP leg is the most interesting. At **16:45:04.212**, Sysmon creates high-integrity `ms-index-service.exe` PID 6004 with logon ID `0x278d30f`. At **16:45:07.640**, Sysmon record **31210** shows it accessing `lsass.exe` PID 4292 with `GrantedAccess=0x1FFFFF`. Record **31211** shows a remote thread into that same process at **16:45:07.780**. eCAR corroborates both the actor and target. This is strong evidence of injection into a credential-bearing process. The rows establish the observed action and support credential access as a hypothesis, with credential extraction or later credential reuse requiring separate evidence.

A plausible lateral-movement pivot follows at **17:00**. The core sensor observes SMB and RPC from `10.10.1.35` to DC-01; Security 4624 record **28256018** shows the workstation address and `aisha.johnson` logon ID `0x6f8f852`. Record **28256020** attributes `PSEXESVC` installation to that same network logon. Security 4688 record **28256021** and Sysmon 1 record **3292130** identify the corresponding process running as SYSTEM, and Sysmon observes its child and later exit. The Security 4624 source port is zero, so this pivot uses address, time, and service context. Administrative service execution is possible and the preceding LSASS access raises the interest of this use.

At **18:01**, eCAR records creation of `cache_7f3a.zip` on the workstation. PID 6652 reads the same file object at **18:25:20.754** and connects from port **62226** to the proxy. That tuple joins to core UID `C0AUhbcI0oaAsqMbre` and to the two proxy records sharing tunnel ID `PT-b2600e2ed35dc08e`. Proxy inspection shows a POST to `api.westbridge-services.net` with 18,783,258 request wire bytes and status 200. DMZ TLS UID `CZnlcf2SsmRIDJHdgn` and ASA connection **1689570** corroborate the outbound leg. The inspected byte count supports a substantial upload, while the archive's contents and the server's later handling are unknown.

### macOS download, execution, and account boundaries

DHCP and eCAR associate the two Macs with `10.10.1.41` and `10.10.1.42`. At **13:48** on `MAC-MROSS-01`, proxy lines 333–334 connect client port 57522 to a successful 952-byte GET for `connector-check.sh`. The normalized endpoint reports creation in the user's Downloads directory. The ES records then show PID 34002 successfully executing Bash with that file as an argument at **13:49:08.208**, followed by exit status zero at **13:49:10.934**. This establishes execution separately from download and provides no direct evidence of the script's effects.

The two-way SSH pivot is technically coherent. Core Zeek UID `CzW9XFJdXc5XMn68Ai` opens at **14:24:26.148** from `10.10.1.41:59201` to `10.10.1.42:22`. The second Mac's Unified Log records successful keyboard-interactive/PAM authentication at **14:24:33.540**. In the other direction, UID `CZyr3L5ujZ7R36soKwt` opens at **16:02:00.408** from port 49665, and the first Mac's Unified Log records accepted public key at **16:02:06.477**. Both eCAR logins and logouts match those tuples and retain their own local session identity. Similar names in Windows directory or Samba authentication should be joined through the observed role and session evidence rather than assumed to share the Mac's UID.

The **15:42:09.009673** AppleSystemPolicy message on the first Mac says policy would disallow `MeetingAssist` PID 47104. I found no corresponding confirmed execution in the supplied records. The separate endpoint-inventory plist has normalized creation and deletion records, while ES/eCAR show executions with an `xpcproxy` label that matches the inventory name. That supports observation of the inventory launch. The plist placement, launchd registration, execution, and eventual unload remain distinct facts. The later S3 CONNECT from `MAC-MROSS-02` carries about 4.85 MB outbound, but its eCAR flow has no process attribution and the sensor has no cleartext request. Neither the policy message nor a nearby shell or file record establishes its payload.

### Linux staging and timestamp interpretation

Around **18:15**, Zeek sees `APP-INT-01` connect to `DB-PROD-01` over SSH from port 58262. DB syslog records successful root password authentication and eCAR session **444** contains the `mysqldump`, `gzip`, and `scp` process and file records for `rpt_0318.sql.gz`. A separate reverse TCP/22 tuple using port **48966** joins the DB transfer process to the app server's successful root public-key authentication and receiver-side file creation. The later app-to-file-server TCP/445 tuple from port **40643** links a root local `smbclient` process to the directory-scoped `svc_mhsync` session on the receiver. The file name then joins to a Samba audit write, a Zeek SMB write, and file FUID `F8DO2Qm4gec0jmRRyna`. This supports one file-staging path. The supplied logs independently show only the network file hash on the SMB leg.

The raw joins appear reversed for several short SMB flows. For example, core UID `CAORh1I32EM3WVklsv` closes at **18:18:57.612** and logs its write at **18:18:57.188**, while FILE-LNX-01 records native NTLMSSP success at **18:18:58.328** and the audit write at **18:18:58.828**. Across 15 unambiguous matches by share, path, origin IP, and operation within eight seconds, 10 native audit rows appear after the Zeek flow closes. The native-to-wire operation timestamp difference has a median of **1.553 s**. This regular offset substantially explains the apparent inversion, so I did not score this as a physical contradiction. For comparison, the problematic multipart POST is a same-sensor join and cannot be corrected by applying a host-to-sensor offset.

Routine Linux maintenance shows similarly stable schedules, with one `debian-sa1` cron invocation every ten minutes across ten Linux hosts that logged cron. That cadence is consistent with centrally configured jobs on similar builds. I did not score it as a fingerprint, and short-window omissions of a shell entry, unselected ES notification, or background facility did not factor into the verdict.

## Synthetic Indicator Summary

| Category | Affected source family | Observed scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Core Zeek TCP and Windows RDP Security | Three RDP transports for one session, compared with 16 other successful core RDP connections | High. A common 776.137-second duration survives changes in transport start, reconnect port, and byte volume. |
| `distribution_texture` | Zeek core and DMZ TCP packet accounting | 38 connection rows across four port families, including related proxy legs | High. Repeated exact aggregate MTU products are unlikely to describe packet lengths across flows that include control packets. |
| `contract_gap` | Zeek DMZ HTTP and file analyzers | One multipart upload with two observed proxy legs | Moderate. A complete upstream success response appears about one second before the attachment observation ends. Early response is possible, so this is weaker than the distribution evidence. |

## Realism Score by Category

- **Field format accuracy:** 8 — Native Windows event shapes, Zeek protocol UIDs, and macOS event identity were usable. Repeated exact TCP byte/packet arithmetic reduces fidelity.
- **Temporal patterns:** 6 — Human and background activity vary, but three RDP transport lifetimes converge at unusually fine precision and one HTTP response phase is questionable.
- **Cross-source correlation:** 8 — RDP, SSH, SMB, proxy, and Windows process joins resolve through independent identifiers. Short SMB flows need host-to-sensor offset calibration.
- **Behavioral realism:** 8 — Workstation use, interactive administration, service installation and execution, and plausible upload activity give hunters meaningful competing explanations.
- **Environmental consistency:** 8 — The sensor mix and host traffic generally fit the apparent roles, with role-specific authentication, file access and background traffic.

## Recommendations

- If synthetic, derive each reconnect's transport lifetime from its own activity or from an explicitly observed timeout. Validate application disconnect time and the final transport packets independently.
- Derive TCP packet and IP-byte counters from a packet-size and control-packet model. Include short SYN, ACK, and FIN packets and a partially filled final data segment where applicable. Check both proxy legs separately.
- For a multipart acceptance response, ensure file-observation duration and response timing describe the same transaction. If the server intentionally replies while receiving the body, preserve evidence that supports that behavior.
- Where native and sensor timestamps intentionally differ, preserve their clock or collection context. Test staging hunts on short SMB flows with the source offsets applied so an apparent close cannot be mistaken for a contradictory session lifecycle.
