# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 86  
**Synthetic-Confidence Score:** 69

## Executive Summary

Most of the dataset would be usable in a SIEM. Windows process and logon lifecycles, cross-source SSH ordering, and Zeek transaction joins generally hold up. A provider-version mismatch affects all 11,643 Windows Filtering Platform events, and an independently corroborated SMB mapping has a broken Zeek transport reference. Those defects, together with a narrow Linux daemon-message distribution across host roles, favor synthetic generation, though field projection could explain the largest finding.

## Evidence For Synthetic

- [schema_or_format] Every Security 5156 event on all ten Windows hosts declares `Version=1` and omits both `FilterOrigin` and `InterfaceIndex`, the two fields that the version 1 Filtering Platform connection template adds to the earlier payload. DC-01 Security record 28245276 at 13:00:10.7756044 UTC illustrates the mismatch. It contains the earlier field set through `RemoteMachineID` and retains a coherent PID, protocol, direction and tuple. A parser keyed to the declared version loses filter-origin and interface context fleet-wide.
- [contract_gap] `zeek-core/smb_mapping.json` line 125 records UID `CbzVU59iXyCLqX9sC1d` for `10.10.1.22:59391 → 10.10.2.20:445` at 17:35:24.870808 UTC. The core connection table has no row for that UID or tuple. Client and server endpoint FLOW observations and two Windows file-share events independently place that same tuple in the window. A sensor-local SMB-to-transport join therefore fails for an observed connection that the SMB analyzer itself processed. The other 177 mappings join, which makes this a localized gap. Selective export or capture policy remains possible.
- [distribution_texture] The role-diverse Linux hosts each show an unusually narrow `irqbalance` message vocabulary. APP-INT-01 emits 61 rows for a single IRQ and NUMA profile using four distinct message payloads. FILE-LNX-01 emits 67 rows using the same four message shapes for its assigned IRQ and device, and WEB-EXT-01 emits 83 using the same shapes. Repeated balancing summaries are normal. The limited per-host diagnostics across application, file, web, mail and logging roles add modest weight.
- [environment_or_collection_plausibility] Refresh activity for `snapd-desktop-integration` occurs on seven server-role hosts, including APP-INT-01 line 4 at 13:02:19.264541 UTC, FILE-LNX-01 line 107 at 14:26:33.635490, and WEB-EXT-01 line 854 at 17:20:21.697392. The affected host roles are evidenced by the application, SMB, mail, proxy and web records. A shared machine image can explain the spread, so this is a low-weight environment signal.

## Evidence For Real

- The DC-01 Security and Sysmon streams agree on the DNS process and the inbound UDP tuple at 13:00:10. Security 5156 record 28245276 and Sysmon 3 record 3288910 both carry PID 2420 and `10.10.1.31:52012 → 10.10.2.10:53`. The process image is a kernel device path in Security and a drive-letter path in Sysmon, and Sysmon supplies the GUID and `Initiated=false`.
- The DC-01 `FILE-SRV-01$` Type 3 logon at 13:04:37.9674442 UTC and logoff at 13:05:00.7833857 UTC share `TargetLogonId=0x53b859e`, principal SID, and type. The WS-MCHEN-01 records also preserve an interactive logon ID through two unlocks before the Type 2 logoff, consistent with unlocks of a continuing session.
- The first core HTTP `CONNECT` returns 200 with zero HTTP response-body bytes, while its associated proxy row records 166 response control bytes and 2,389 tunnel bytes. The connection shows 2,555 responder payload bytes, equal to those fields combined. This is a useful distinction for byte-based proxy detection.
- The Mac and Linux SSH joins keep source-specific semantics. MAC-MROSS-01 presents an SSH authentication message from `sshd-session` under Unified Log and a separate endpoint FLOW and session login. APP-INT-01 has separate OpenSSH acceptance and PAM open/close records tied by the SSH process ID. Both correlate on the source port.
- MAC-MROSS-01 Endpoint Security lines 90–92 preserve the same device and inode through a temporary file's creation, modified close and rename, with the new destination represented as a directory and name. Later activity on the destination preserves that inode. This is strong evidence for file-oriented detections that need identity across path changes.

## Detailed Analysis

All times below are UTC on 2026-11-02. Host references omit the shared DNS suffix. I parsed 18,020 Security and 11,805 Sysmon records across ten hosts, 40,161 normalized eCAR rows, 25,036 Zeek connections, 349 Endpoint Security messages, and five Unified Log rows. I used host-local record or process identity, sensor-local UIDs and endpoint tuples where appropriate. The examples below are selected by field contract and lifecycle, with aggregate checks where the evidence supports them.

| Source and record | Fields and relationships checked |
| --- | --- |
| DC-01 Security 4624/4634, records 28245423/28245442 | Type 3, the domain-shaped machine SID ending `-1021`, user `FILE-SRV-01$`, and `0x53b859e` agree. The logon represents remote IPv4 using `::ffff:10.10.2.20`, a form endpoint parsers should normalize for a network join. |
| DC-01 Security 4688/4689, records 28245268/28245272 | `NewProcessId=0xcdc` and the termination PID match. The hexadecimal PID equals 3292, and the reported image is `conhost.exe`. 4688 declares version 2 with creator and target subject fields. |
| DC-01 Sysmon 1/5, records 3288907/3288909 | PID 3292 and process GUID `{83eb9c06-8953-6ae8-2902-00104d00f27b}` match from creation at 13:00:03.0897386 to exit at 13:00:06.7072459. This ties back to the separate Security lifecycle. Sysmon `UtcTime` has millisecond precision and the event envelope retains finer precision. |
| DC-01 Security 5156 and Sysmon 3, records 28245276/3288910 | Both report inbound DNS traffic at 13:00:10. The Security record uses `Direction=%%14592`, transport protocol number 17 and `LayerRTID=44`. Sysmon uses `Initiated=false` and `Protocol=udp`. The Security version/payload issue is independent of the good tuple join. |
| DC-01 Security 1102, record 1 | At 18:42:26.1488535 the provider changes to `Microsoft-Windows-Eventlog` and the subject is in namespaced `UserData/LogFileCleared`. An `EventData`-only parser would drop that subject. The reset of the Security channel record ID is consistent with this event. |
| `zeek-core/conn.json` and `dns.json`, line 1 in both | UID `CEsv18DVnnZj8OBsumh`, the four tuple fields, and the 13:00:02.485600 start agree. DNS has numeric query and response types, paired answer and TTL arrays, and `rtt=0.005734`, consistent with the UDP connection interval. |
| `zeek-core/http.json` line 1 and `conn.json` line 6 | UID `CIhkDUVILzgJMdFWLP`, `10.10.1.36:62027 → 10.10.3.20:8080`, and HTTP transaction timing agree. The request occurs about 147 ms after the connection starts. The proxy's 450 control and 4,812 tunnel request bytes sum to the connection's 5,262 originator payload bytes. |
| `zeek-core/smb_mapping.json` line 125 and FILE-SRV-01 Security 5140/5145 records 273586/273587 | The share is `ClinicalExports`. Windows records a share access at 17:35:24.6798030, then an access check with read mask `0x120089` at 17:35:25.1326139, both from the SMB mapping source port. Client and server eCAR rows timestamp their corresponding endpoint FLOW observations at 17:35:24.369 and 17:35:25.798. The client FLOW identifies the SMB client process, which terminates in line 555 at 17:35:29.919. The missing sensor transport row prevents enriching this mapping with Zeek connection duration and bytes. |
| MAC-MROSS-01 Endpoint Security lines 2–4 | All three are version 11 notification records. The launchd fork child has PID 29954 and PID version 2486919. The first `exec` names the existing child as actor and xpcproxy as target with PID version 2486920. The second preserves PID and start time as the executable changes to Terminal with PID version 2486921. The Terminal exit appears at line 164. |
| MAC-MROSS-01 Unified Log line 3 and `zeek-core/conn.json` line 6988 | Zeek UID `CnYGCuRzGGUhGredaHH` opens the TCP/22 flow at 16:02:00.961874. Destination eCAR FLOW line 401 arrives at 16:02:03.441. Unified Log's `sshd-session` message records public-key acceptance at 16:02:07.079572, followed by eCAR LOGIN line 417 at 16:02:08.648. The incoming tuple uses client port 64841. |

**Windows lifecycle and parsing.** The ten Security files contain 878 successful logons and 422 logoffs. Of the logoffs, 419 have an in-window same-host logon-ID match. This check accounts for continuing unlockable sessions as on WS-MCHEN-01, where logon ID `0x6ce84e9` begins as Type 2, then has Type 7 events and a final Type 2 logoff. Three logoffs have no visible initiating event, and pre-window sessions can account for those. For non-built-in logon IDs with comparable in-window rows, the 4688 scan found no process creation preceding all its matching logons or following all their matching logoffs. Where the Sysmon scan found process GUIDs also present in create/terminate records, it found consistent PID and image values and no dependent records beyond the recorded lifecycle by over 30 ms. Kerberos service ticket activity can use previously issued TGTs, so the ratio of 37 observed 4768s to 2,001 observed 4769s carries little weight in a six-hour slice.

**Network source correlation.** Across the three Zeek sensors, all 4,582 DNS, 6,720 HTTP and 4,300 TLS rows join a same-sensor connection by UID and endpoint tuple. Their timestamps are within 1 ms of or inside the recorded connection interval. The 312 SMB file rows also join. I checked packet/header lower bounds after allowing TCP payload inferred through missed bytes. That allowance accounts for the apparent payload and IP byte deficits. The ASA build/teardown pair for connection 1681559, lines 2 and 5, has a four-second reported duration across second-resolution timestamps at 13:00:11 and 13:00:16. Independent rounding can account for the apparent second of difference. The export lacks a single uniform timestamp precision across channels, which is consistent with the individual source formats.

**Linux and macOS scope.** The Linux syslog envelope uses version 1 with RFC 3339 timestamps, program and PID, and separate message text. Ubuntu Jammy update messages give package-release context on hosts such as APP-INT-01. On that host, `syslog.log` lines 112–113 show SSH acceptance at 15:01:40.910373 for source port 49188 and the PAM session open at 15:01:41.026031, both under PID 3409226. Line 143 closes the session under that PID at 16:00:29.854865. The eCAR inbound flow and login for this tuple occur at 15:01:34.143 and 15:01:41.975. On the Macs, executable paths, native Endpoint Security messages and the ARM64 CPU type in sampled EXEC records establish platform context. The records give an Endpoint Security message version, and the OS build remains unverified. I found 42 complete fork/exec/exit chains on MAC-MROSS-01 and 53 on MAC-MROSS-02 using PID and start time with explicit exec-time audit token transitions. MAC-MROSS-01 Unified Log line 2 carries an AppleSystemPolicy denial message concerning a named executable at 15:42:09.009673. That message establishes the logged policy disposition. A successful execution, child process, or persistence activation would each require its own evidence. The file categories present are consistent with a selected native ES feed and a separate normalized EDR feed.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on assessment |
| --- | --- | --- | --- |
| `schema_or_format` | Windows Security | 11,643 of 11,643 Event 5156 records on ten hosts | A systematic mismatch between declared provider version and payload leaves two expected fields unavailable to version-aware parsing. |
| `contract_gap` | Zeek SMB and connection, corroborated by eCAR and Security | One of 178 core SMB mappings | A protocol analyzer row is present, but its UID and endpoint tuple have no transport row in the matching sensor export. |
| `distribution_texture` | Linux syslog | `irqbalance` across 11 hosts | Small per-host message vocabularies across distinct device and service roles suggest a shared message pool. |
| `environment_or_collection_plausibility` | Linux syslog | Seven server-role hosts | Desktop integration refresh messages recur across server images. A shared production image is a plausible alternative explanation. |

## Realism Score by Category

- **Field format accuracy:** 7 — Native payloads are generally usable, with a fleet-wide WFP provider-version mismatch.
- **Temporal patterns:** 9 — Selected process, remote authentication and network transactions have coherent source-specific ordering and precision.
- **Cross-source correlation:** 9 — Process, login, proxy and SSH pivots generally work, with one missing Zeek SMB transport companion.
- **Behavioral realism:** 8 — Mixed interactive and automated activity, domain logon lifecycle and platform-native file behavior coexist with a very narrow IRQ diagnostic distribution.
- **Environmental consistency:** 8 — Endpoint and sensor roles fit the observed workloads, with desktop package refreshes prevalent on server-role Linux hosts.

## Recommendations

- If the data is generated, validate Event 5156 against the template for its declared provider version. Fill `FilterOrigin` and `InterfaceIndex` from the modeled Windows host and filtering decision when emitting version 1.
- Preserve the connection record for an emitted SMB mapping, or reflect selective connection retention in explicit export metadata. Test the same-sensor mapping-to-connection join for UID `CbzVU59iXyCLqX9sC1d` and the endpoint tuple.
- Derive routine Linux daemon and package-update messages from configured host devices and installed package inventories. The current spread of `snapd-desktop-integration` and the per-host `irqbalance` vocabulary are the concrete cases to exercise.
