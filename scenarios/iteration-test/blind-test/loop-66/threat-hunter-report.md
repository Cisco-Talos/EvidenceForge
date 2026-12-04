# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 93  
**Synthetic-Confidence Score:** 78

## Executive Summary

The records support realistic investigations across macOS, Windows, Linux and network sensors, including SSH session attribution, a server-confirmed SMB write and a proxy-confirmed outbound upload. Repeated submicrosecond timing on distinct macOS process launches and fixed response accounting for every visible MSI download across three vendor domains point to generated or reconstructed telemetry.

## Evidence For Synthetic

- [distribution_texture] Native-shaped macOS Endpoint Security exports show three separate clusters of fork notifications with the same fractional microsecond across distinct commands and seconds. On MAC-MROSS-01, lines 35, 38, 41 and 44 show PIDs 33968, 34002, 34068 and 34098 at 13:48:41.198588334, 13:49:08.198588166, 13:49:43.198588671 and 13:50:02.198588398 UTC. MAC-MROSS-02 shows a separate three-event cluster sharing the `.965208` microsecond (lines 86, 89 and 92). The same apparent fractional phase persists across irregular gaps lasting tens of seconds within each cluster.
- [distribution_texture] The proxy's reported `wire_sc_bytes` minus the HTTP access-log response byte count is exactly 50 for all seven successful forwarded MSI downloads in `PROXY-01…/proxy_access.log` (lines 32, 430, 461, 830, 1104, 2955 and 3000). Cisco, Duo and Palo Alto URLs produce the same delta despite bodies ranging from 9,895,185 to 151,072,400 bytes. The other 25 successful forwarded responses have 23 distinct deltas and none equals 50. A proxy could apply package-specific byte accounting, but the hard boundary at a file family across unrelated origins looks like a fixed accounting rule.
- [environment_or_collection_plausibility] All seven visible MSI transfers originate from the two domain controllers, including six from DC-02. For example, `zeek-core/http.json` shows DC-02 collecting a Duo Windows Logon installer at 14:09:48, a Cisco endpoint client at 15:11:17 and a Palo Alto GlobalProtect installer at 17:39:10. Package staging could explain the placement. Concentrating several distinct endpoint software packages exclusively on DCs in this sample nevertheless makes the observed role mix less convincing. This indicator carries limited independent weight because it concerns the same transfers as the proxy byte pattern.
- [weak_signal] Across all 347 Endpoint Security rows, each Mac's wall time and `mach_time` agree with a single fixed-rate 24 MHz conversion to within one tick over more than five hours. A stable shared clock or export conversion can produce this behavior. It gains weight alongside the fork phase reuse but carries little weight on its own.

## Evidence For Real

- The two Mac-to-Mac SSH sessions preserve different authentication methods and observable process privilege transitions. The first uses keyboard-interactive/PAM from `10.10.1.41:59201` and the reverse path uses public-key authentication from `10.10.1.42:49665`. Both have a sensor-visible connection followed by native Unified Log acceptance and a user-shell lifecycle.
- Native Windows events distinguish account administration from service and task activity. DC-01 records creation, password reset, a change in account state and then a Domain Admins membership addition against the same SID. The Security audit clear later appears at record ID 1, and subsequent account deletion appears at record ID 407.
- The background includes distinguishable failures alongside reasonable operational activity. MAIL-FIN-01 shows three Type 4 failures for `svc_deploy` with substatus `0xc0000072`, while FILE-LNX-01 records a sharing violation after an earlier successful write by the same user to the same manifest. The sensors also show denied, reset and completed transport, varied proxy results and periodic DHCP renewals.
- Protocol records withstand the cross-source joins a hunter needs. All 4,385 DNS, 3,408 TLS and 5,062 HTTP rows joined a connection on the same sensor by UID. I found no joined DNS answer on a flow with zero responder packets and no established TLS transaction or HTTP response on an unanswered or rejected connection.

## Detailed Analysis

### Scope and method

The records span 2026-11-02 from about 13:00 to 19:00 UTC. I counted 88 files, 23 eCAR monitored IPs over four visible internal ranges (`10.10.1.x` through `10.10.4.x`), and 10 distinct personal-style principals in eCAR session events. The endpoint files comprise 10 pairs of Windows Security and Sysmon, 11 Linux syslogs and two Macs with Endpoint Security and Unified Log exports. The network sources comprise three Zeek sensors, two Snort alert streams, a perimeter ASA, explicit proxy access and externally facing web access. Volume includes 36,829 eCAR, 17,496 Windows Security, 11,421 Sysmon, 22,192 Zeek connection, 23,784 ASA and 3,896 proxy records. The observed counters describe the supplied window and source mix.

I pivoted using sensor-local UIDs, source/destination tuples, host-local PID and process generation identifiers, Windows SID and logon ID, and Samba source identity and share. For the Windows lifecycle control I joined visible Sysmon process create/exit to references carrying the same ProcessGuid and found no reference outside a corresponding visible lifetime. I treated network and endpoint timestamps as observations with different capture latency.

### Download, execution and outward transfer

The earliest connector pivot I traced is MAC-MROSS-01. Endpoint Security line 36 records PID 33968 executing Homebrew curl at 13:48:41.209636. Zeek core connection `C13rsmxIMFfRqPEAF4` opens at 13:48:44.197856 on source port 57522, and proxy lines 333–334 show a CONNECT and a successful 952-byte response for `connector-check.sh` under the same tunnel and client port. Mac eCAR line 90 records creation of the download path, and line 94 records a later Bash execution referencing that path. The creation event establishes that the destination file was opened or created, while the later process evidence supports script invocation. Neither establishes the script's effect.

The same support hostname shows successful connector downloads for WS-MCHEN-01 at 14:45:39 and WS-LNGUYEN-01 at 15:12:27 (proxy lines 952 and 1135). Both endpoints show the downloaded executable starting afterward (eCAR lines 548 and 285, respectively). Separately, WS-LNGUYEN-01 eCAR line 497 at 16:51:06.358 shows curl reading `/tmp/mhs-support-48217.tar.gz`. That process's outbound flow uses source port 35894 (line 499), which joins Zeek core HTTP line 1424 and the DMZ client-leg HTTP line 1588. A separate DMZ proxy egress leg at HTTP line 1589 carries the same support-case path and 1,573,258-byte request with a 200 response. This supports an outbound transfer of the support archive and leaves its contents and authorization unresolved.

### Remote access and shared-file activity

- At 14:24:26.148355, Zeek core UID `CzW9XFJdXc5XMn68Ai` opens from MAC-MROSS-01 to MAC-MROSS-02 on TCP/22. MAC-MROSS-02 Unified Log reports accepted keyboard-interactive/PAM authentication at 14:24:33.539705 with the same source port, 59201. Native Endpoint Security lines 62–64 show an sshd-session child initially created under root, a subsequent fork under UID 501, and that child's shell exec. At 16:02, UID `CZyr3L5ujZ7R36soKwt` joins a reverse-direction public-key session from MAC-MROSS-02 with another visible UID 501 shell on MAC-MROSS-01. That key's fingerprint also appears on APP-INT-01 at 15:42:58.687131 from MAC-MROSS-02. The records show a shared credential fingerprint across those two authentications. The same account string on Linux and macOS uses different visible numeric IDs, so an account-name join alone would overstate the principal link.
- MAC-MROSS-01 then gives a distinct SMB identity pivot. On Zeek core UID `C80XhE5C4a5DnHLGp`, source port 49695 connects to FILE-LNX-01 on TCP/445 at 15:13:13.404507. The sensor shows the `ClinicalResearch` share mapping and a write of 71,993 bytes to `Integration/Manifests/pipeline-manifest.json` (SMB lines 27 and 44 in the respective files). Mac eCAR line 205 attributes a corresponding file write to PID 43623, and FILE-LNX-01 syslog lines 228–232 show NTLMSSP authentication, share access and a successful write by `maya.ross`. Omar Haddad later writes the same manifest and encounters a sharing violation on a subsequent open. The mixed outcomes make a filename-only alert insufficient to attribute changes.
- Under macOS launch and application policy, the normalized exports show root creation and deletion of `com.meridianhcs.endpoint-inventory.plist` on both Macs. These are file lifecycle observations. I found affirmative evidence of successful user shell execution in the separate SSH activity. The ASP message about MeetingAssist in MAC-MROSS-01 Unified Log line 2 reports a restrictive policy assessment. The supplied process stream provides no same-path successful exec or subsequent effect.

### Windows host and directory pivots

A MAIL-FIN-01 Type 10 logon for `marcus.chen` at 14:45:50.0757866 (Security record 1447501) carries `10.10.1.31:52335`. That exact tuple maps to Zeek core TCP/3389 UID `CQ4o3OEZm0A1veaoLQM`, which starts at 14:45:42.131606 and closes at 14:52:42.137394. On DC-01, Security records 28256740, 28256743, 28256746 and 28256749 record changes to `svc_dirsync` from 17:15:05 to 17:15:10, ending in the Domain Admins group addition. Records 28256947 and 28256954 then show a service install and scheduled-task registration. DC-01 eCAR line 4053 shows `DeviceSyncSvc.exe` running at 17:30:55.252. The service registration and subsequent execution establish two separate facts. Those records do not establish that the scheduled task itself launched the executable.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| distribution_texture | macOS Endpoint Security | Three fork clusters across both Macs | High. Distinct PID lifecycles reuse the same microsecond phase even across irregular multi-second gaps. |
| distribution_texture | Explicit proxy access | All seven forwarded MSI 200s, three origins, 25 non-MSI 200s as a comparison group | High. An exact byte delta tracks one payload family even when body sizes and vendors vary. |
| environment_or_collection_plausibility | Proxy and Zeek | Seven MSI transfers from DC-01 and DC-02 | Limited. The concentration suggests unusual endpoint package staging on DCs. |
| weak_signal | macOS Endpoint Security | 347 records across two hosts | Low. A wall-clock conversion may explain the constant relationship with monotonic timestamps. |

## Realism Score by Category

- **Field format accuracy:** 8 — Investigative identifiers, directional byte counts and event fields generally support plausible source-level interpretation.
- **Temporal patterns:** 5 — Repeated macOS fork phases at microsecond precision are difficult to attribute to normal independent process launches.
- **Cross-source correlation:** 9 — Exact-tuple joins support successful transport, authentication and observed host effects, with plausible collection delays.
- **Behavioral realism:** 8 — The client and server activity includes different authentication methods, distinct privilege levels and competing accesses to the same share.
- **Environmental consistency:** 7 — Most traffic follows visible server roles, with the domain-controller concentration of installer downloads as an exception.

## Recommendations

- If this were synthetic, vary shell launch timing independently between commands while preserving their fork, exec and exit dependencies. Derive wall and monotonic times from an explicitly modeled host clock.
- If this were synthetic, derive response byte accounting from the emitted HTTP response and variable headers on the appropriate proxy leg. Exercise the same response accounting across installer and non-installer transfers.
- If this were synthetic, tie third-party package downloads to each host's documented software distribution role or use dedicated staging infrastructure for the visible MSI transfers.
