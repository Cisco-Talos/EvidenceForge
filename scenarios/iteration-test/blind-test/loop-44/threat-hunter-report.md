# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 77  
**Synthetic-Confidence Score:** 71

## Executive Summary

The dataset supports credible hunts across macOS, Linux, and Windows, including exact-tuple SSH pivots, authenticated SMB transfers, and a Windows service installation tied to a specific logon session. The strongest evidence for synthetic origin is the repeated placement of downloader file creation before the corresponding transfer on three platforms, including a same-channel inversion in Windows Sysmon. A Linux upload whose endpoint process exits near the start of the observed connection and a Windows service-install logon with an unresolved source port add weight, although either gap could occur in production collection.

## Evidence For Synthetic

- [contract_gap] Three curl downloads to different platform destinations have the same file-before-transfer ordering. In `WS-MCHEN-01/windows_event_sysmon.xml`, event 11 record `525326` gives `CreationUtcTime=14:45:37.152` for `connector-check.exe`, and event 3 record `525327` gives `UtcTime=14:45:39.400` for that curl process's connection to the proxy from port `62688`. Independently, Zeek core and DMZ start the tuple at `14:45:39.621` and `14:45:39.508`. The same order appears in eCAR and both sensors for `MAC-MROSS-01` at `13:48:43.214` versus `13:48:44.117` or later, and `WS-LNGUYEN-01` at `15:12:25.938` versus `15:12:27.102` or later. The proxy records tie all three exact client ports to successful inspected downloads. A file-create record alone can represent a placeholder, so the conclusion rests on the same curl process claiming the create and the repetition across platform-specific transfers.
- [contract_gap] At `16:36:41.266`, `WS-LNGUYEN-01/ecar.json` line 612 terminates curl PID `3264223`, which had just read the named support archive. The client-to-proxy flow starts around `16:36:40.6` and the client and upstream connections both remain open until `16:37:04`. The client tuple is visible in eCAR line 613 at `16:36:41.747`, with actor and PID absent. This weakens the process-to-transfer pivot for a 1,573,258-byte successful POST that otherwise joins across proxy, Zeek, and ASA. TCP close can outlive its application and the records do not give packet-level response completion time, so this is a lifecycle and attribution gap with a plausible alternative explanation.
- [contract_gap] `DC-01/windows_event_security.xml` record `28256199` reports a Kerberos type-3 logon for `aisha.johnson` at `17:00:10.916` from `10.10.1.35:62421`. The same logon ID `0x558f1a0` installs `PSEXESVC` at `17:00:13.313`. At that source and destination, the nearby WFP and Zeek records show the SMB and RPC connections on client ports `54607` and `54608`. I found no Zeek tuple from this source on `62421`. A separate authentication transport or selective coverage could account for the port; the directly evidenced gap is that the logon's own transport cannot be attributed to the visible SMB/RPC activity by tuple.
- [weak_signal] Proxy lines `706–707`, `1346–1347`, and `1717–1718` give the same `curl/7.88.1` client string for the macOS, Windows, and Linux downloads. The Linux endpoint uses `/usr/bin/curl` under the same user for the later support upload, which appears as `curl/7.81.0` in proxy line `2948` and on both Zeek legs. I found no explicit user-agent change in either Linux invocation. Per-invocation configuration, proxy rewriting, or a binary change remains possible, so the fingerprint contributes little on its own.

## Evidence For Real

- Both directions of Mac-to-Mac SSH join on source address and port before the receiver's accepted-auth record and shell creation. The forward login uses keyboard-interactive PAM and the reverse login uses public key. Their source-native records distinguish the root SSH worker from the UID 501 user shell, and one core connection records `missed_bytes=974` without losing the tuple pivot.
- `FILE-LNX-01/syslog.log` and Zeek show durable file identity and content changes across several users. Two reads of the same risk-register file at `13:37` and `16:05` return 1,387 bytes with the same SHA-256. The manifest changes size after successive writes, and the SMB audit records a separate `sharing_violation` at `15:26:10.806`.
- The Windows baseline includes failed authentication with both disabled-account and bad-password results, service account activity, workstation lock/unlock, and narrow-access process opens alongside a high-access LSASS event. The Linux baseline includes competing SSH sessions and source-specific service activity. For example, `WEB-EXT-01/syslog.log` shows Maya's password-authenticated session overlapping a separate root login. `APP-INT-01/syslog.log` records the cron origin of its ten-minute sysstat schedule and eCAR shows the paired shell and sampler processes.
- The proxy and perimeter traffic distinguish inspected downloads, ordinary CONNECT tunnels, and a forwarded HTTP upload. For the upload, independent transport records preserve the two different legs and the ASA translation. I also matched 86 DNS suffix alerts between the two Snort files and their respective Zeek sensors within three seconds using source and destination addresses and ports. Every matched query had the suffix named in the alert.

## Detailed Analysis

### Scope, signal, and pivots

The activity covers approximately 13:00–19:00 UTC on November 2, 2026. I counted 23 eCAR endpoints and ten person-style endpoint principals. There are ten Windows hosts with Security and Sysmon XML, eleven Linux hosts with syslog and selected shell histories, and two Macs with Endpoint Security, Unified Log, and zsh history. Linux package messages establish Ubuntu Jammy activity on several hosts. The Mac Endpoint Security exports identify message version 11 and include ARM64 execution metadata; an exact macOS release is unconfirmed. The network evidence includes 12,933 core, 11,628 DMZ, and 475 database sensor connection records, with overlap between viewpoints. The internal traffic shows client, service, DMZ, and database address groups across `10.10.1.x` through `10.10.4.x`. Proxy-01 recorded 5,882 requests, Web-Ext-01 recorded 778, and the perimeter ASA recorded 29,237 messages.

Several activity types are readily separated by entity and timing. `WEB-EXT-01/ecar.json` shows 1,514 network rows associated with two `nmap` processes during the 14:39–14:41 burst. Line 1245 starts the second process under root with logon ID `0x136cf411`. The earlier `maya.ross` SSH login on the same host carries `0x136bfc6d`. Shared host and overlapping time alone would incorrectly assign the scan to Maya. `zeek-core/conn.json` and `zeek-dmz/conn.json` both record the scan burst with mostly unanswered TCP opens and a smaller set of rejects or resets. The `WEB-EXT-01` process attribution also distinguishes that burst from ordinary database traffic. Of 298 MySQL connections in the database sensor, all originated from `10.10.3.10`. The web endpoint attributes 293 outbound connections to the database at `10.10.4.10` to the Apache process under `www-data`.

### Mac, Linux, and SMB

| Pivot | Evidence and conclusion |
| --- | --- |
| MAC-MROSS-01 to MAC-MROSS-02 | Core connection `C7Ymi5A20VZeWAGaX` opens from `10.10.1.41:58356` at `14:24:26.771`. The target Unified Log accepts keyboard-interactive PAM at `14:24:32.786`. Target ES line 64 executes zsh as UID 501 at `14:24:32.953`, after auth. Zeek closes around `14:34:59.003` and the ES worker exits at `14:34:59.998`. |
| MAC-MROSS-02 to WEB-EXT-01 | DMZ connection `CpcsYz4TI7IlaUZ9gzJ` opens from `10.10.1.42:62864` at `14:31:46.961`. ASA connection `1684087` matches the tuple. The target accepts a password for `maya.ross` at `14:31:56.928`, PAM opens UID 2176, and systemd assigns session 290. eCAR binds the client flow to the Mac's local shell context. The source was not the separate inbound SSH shell on that Mac. |
| MAC-MROSS-02 to MAC-MROSS-01 | Core connection `CnYGCuRzGGUhGredaHH` opens from `10.10.1.42:64841` at `16:02:00.962`. The target Unified Log accepts public key at `16:02:07.080` and ES line 107 executes the UID 501 shell at `16:02:07.266`. The key fingerprint matches an earlier public-key login from the same source to APP-INT-01 at `15:01:40.910`. |
| MAC-MROSS-01 to DB-PROD-01 | `zeek-db/conn.json` line 349 opens from `10.10.1.41:62908` at `17:30:32.924`. DB syslog lines 166–169 show the exact tuple, a different public-key fingerprint, and session 319. That session closes at `18:01:15.280`, about 1.7 seconds after the database sensor's transport ends. |
| MAC-MROSS-02 to FILE-LNX-01 | At `16:05:56`, Zeek SMB READ uses connection `CYcAzS2UQovZsOI1Em` and file UID `FVk1CkE8UYBX6SOdQV`. The Samba audit logs a successful read by `maya.ross` from `10.10.1.42`. The endpoint file-read record is attributed to local `cat` PID `17785`, with ES exec at `16:05:43.042` and exit at `16:06:07.345`. This is a separate local shell context from the contemporaneous outbound SSH client. |

The Mac downloader path merits separate treatment from the AppleSystemPolicy record. `MAC-MROSS-01/macos_endpoint_security.ndjson` line 40 observes a Bash execution at `13:49:08.207` whose arguments name the downloaded connector script. That supports interpreter execution under UID 501, with effects requiring their own evidence. `macos_unified_log.ndjson` line 2 reports a policy refusal for MeetingAssist at `15:42:09.010`, involving a different executable. I found no positive MeetingAssist execution or resulting child evidence. The same username on the Mac and Linux targets carries UID 501 and UID 2176 respectively, and the SSH records support treating those as distinct host identities.

The SMB write also has an independently visible outcome. `MAC-MROSS-01/ecar.json` line 351 records a `tee` write to the mounted manifest around `15:13:16.892`. Zeek SMB connection `CAJeDMdRFbCWMfABvM0` carries 71,993 written bytes, and `FILE-LNX-01/syslog.log` line 179 confirms the server-side write by `maya.ross`. The 68,985-byte version is attributable to a later writer, `omar.haddad`, and is then seen on two later reads. A basename alone would lose the revision history.

### Windows privilege and transfer branches

At `16:45:01.106`, `WS-AJOHNSON-01/windows_event_sysmon.xml` record `31231` shows `ms-index-service.exe` opening LSASS with access mask `0x1FFFFF`. This is higher access than routine process opens sampled on the DCs, an appropriate hunt lead whose effect requires separate evidence. At `17:00:13.313`, DC-01 Security event 4697 attributes the `PSEXESVC` installation to the `aisha.johnson` logon ID described above. At `17:15:05.826`, event 4720 creates `svc_dirsync`, and at `17:15:10.485` event 4728 adds the same SID to Domain Admins. The accompanying WMI-provider, command-shell, and account-management process telemetry supports investigation of execution lineage. At `17:19:44.095` and `17:19:47.888`, events 4697 and 4698 observe a separate service installation and scheduled-task registration. At `18:42:26.149`, event 1102 is record ID 1 immediately after the previous 28-million-range record IDs. Account deletion follows at `18:50:30.135`. These are strong reasons to investigate the DC and do not establish that the LSASS event caused the later account actions.

On the Linux branch, a tar process creates the support archive at `16:36:00.605`. Curl PID `3264223` starts at `16:36:14.345` and reads that archive at `16:36:41.075`. Zeek core HTTP line 1696 logs the successful POST through the proxy, and DMZ HTTP lines 1876–1877 show the client and upstream legs with the same request and response body lengths. ASA connections `1688143` and `1688144` independently close at `16:37:04` after 23 seconds, and the ASA logs the upstream source translation. The proxy's authenticated identity and the eCAR archive path support the transfer hypothesis. Because the eCAR flow omits the actor and the flow summary does not identify when the server response arrived, the exact process-to-wire lifecycle remains unresolved. The archive's actual contents and the recipient's authorization are also unconfirmed.

### Negative checks and uncertainty

I tested local Zeek UID joins and timing on DNS, HTTP, SSL, SMTP, SMB, and DHCP. Among those records with a connection UID, a single SMB mapping had no local connection row. I did not find an application timestamp more than one millisecond outside an available parent connection interval, a recorded HTTP body exceeding the direction's entire connection payload, or a duplicate overlapping TCP four-tuple among positive-duration records in any one sensor. On Windows I checked Sysmon references from process access and child creation against visible creation and termination of the same process GUID. The resolved references showed no PID/image contradictions or lifetime violations above one second. These checks constrain the score. The strongest negative evidence is localized to file-transfer sequencing and attribution, with ordinary telemetry generally showing internally compatible lifecycles.

## Synthetic Indicator Summary

| Category | Source family | Scope | Why it affected the score |
| --- | --- | --- | --- |
| `contract_gap` | Sysmon, eCAR, proxy, Zeek | Three OS-specific downloads | Repeated file creation before transport, anchored by a native Windows same-process, same-channel ordering issue. High weight. |
| `contract_gap` | eCAR, proxy, Zeek, ASA | One Linux support upload on two network legs | The attributed reader terminates about half a second after the wire connection begins, leaving a 23-second joined transfer without a process binding. Moderate weight. |
| `contract_gap` | Windows Security, WFP, Zeek | One privileged DC-01 logon and linked service install | The logon ID joins the service installation, while the recorded source port does not join the visible surrounding path. Limited weight. |
| `weak_signal` | Proxy, Zeek, eCAR | Three downloads and a later Linux upload | Repeated version fingerprint plus a change for the same Linux user and executable path. Possible collection or configuration explanation. Low weight. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — The inspected source-native fields support practical pivots, including Windows record identifiers and Mac audit tokens.
- **Temporal patterns:** 7/10 — Schedules, burst timing, and most session lifecycles are credible. The downloader creation and upload termination timing stand out.
- **Cross-source correlation:** 8/10 — SSH and SMB pivots hold across endpoint and wire evidence. Several transfer and privileged-auth joins lose accurate timing or attribution.
- **Behavioral realism:** 8/10 — Administrative activity, shared-file revisions, and scan bursts have distinguishable process and session contexts.
- **Environmental consistency:** 9/10 — Client, service, DMZ, and database perspectives show plausible role-dependent traffic and mixed-OS account behavior.

## Recommendations

- If this were synthetic, place the downloader's destination creation during the matched response interval for these direct curl transfers. Represent an earlier placeholder with its own process or operation where applicable.
- If this were synthetic, align the Linux archive reader, client connection, and proxy request lifecycle with the actual endpoint flow owner and response timing. Preserve the distinction between curl exit and TCP teardown if the socket remains visible after the process exits.
- If this were synthetic, carry the initiating transport tuple into the Windows network logon when it refers to the observed connection. If a different connection carries authentication, make that relationship traceable in the evidence supporting the service operation.
- If this were synthetic, use the invoked binary's user-agent fingerprint for the direct downloads, or reflect any override or proxy rewrite consistently in the recorded request.
