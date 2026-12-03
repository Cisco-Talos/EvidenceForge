# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 88  
**Synthetic-Confidence Score:** 78

## Executive Summary

The strongest evidence is in the two Macs’ native-style exports. All 354 Endpoint Security and Unified Log records share an exact per-host mapping from UTC microseconds to Mach counter ticks, which strongly suggests that the clocks were reconstructed during generation or export. Windows, Linux, and Zeek are largely consistent at the record and lifecycle level, although RDP transitions cluster in narrow timing bands and one mid-window SMB mapping has an unresolved connection UID.

## Evidence For Synthetic

- [distribution_texture] Every `mach_time` or `machTimestamp` across both Macs is divisible by 24. For each host, `mach_delta = 24 × UTC_delta_in_whole_microseconds` exactly for all 349 ES and five Unified Log rows, with the same intercept across the two source families on that host. For example, on `MAC-MROSS-01` the ES event at `13:00:26.430242000Z` has `24946987942152` ticks and the Unified Log entry at `13:02:49.143751+0000` has `24950413066368`. A collector could intentionally rebuild timestamps this way, so the finding establishes a timing projection in the visible export more strongly than it establishes the origin of the underlying events.
- [distribution_texture] All 16 Windows Security 4624 type 10 events linked by source address and port to established TCP/3389 in `zeek-core/conn.json` fall 7.075–9.856 seconds after open. The matching 4779 disconnects also show tight host-specific offsets from Zeek close. All five `FILE-SRV-01` observations are 176–196 ms before close, and all five `MAIL-FIN-01` observations are 750–796 ms after close. Common software, clock skew, and reporting delay can account for some of this clustering. The combination of the tight authentication interval and repeated close offsets across several hours makes it a secondary signal.
- [contract_gap] `zeek-core/smb_mapping.json` line 125 records `uid=CbzVU59iXyCLqX9sC1d` at `17:35:24.870808Z`, from `10.10.1.22:59391` to `10.10.2.20:445`, and no same-sensor connection row resolves that UID. The other 177 mapping UIDs resolve. An incomplete export or a connection still open at export time could account for this one orphan. It is a small, concrete limitation for SMB detection rules that enrich by UID.

## Evidence For Real

- Windows audit events preserve meaningful source-specific conventions. Security 4624 v2 and 4634 v0 pair a Kerberos type 3 logon for `FILE-SRV-01$` with its logoff using host-local Logon ID `0x53b859e`. The single Security record-number reset occurs on Event 1102, whose Eventlog provider and namespaced `LogFileCleared` payload are appropriate for a clear. System and event-specific Sysmon timestamps are distinct, and the parser recovered several real-looking logging delays beyond 10 ms.
- The network logs preserve protocol-specific differences. An example TLS 1.2 connection exposes certificate material with a consistent `cert_chain_fuids` → `files.fuid` → `x509.id` join. Across the three sensors, established TLS 1.3 rows do not claim plaintext certificate chains. DNS records include varied outcomes such as `NXDOMAIN`, `SERVFAIL`, and `REFUSED`, and failed TCP handshake rows use `S0` with no responder packets.
- Layer-specific observability is plausible. `WEB-EXT-01/syslog.log` line 1 reports a host UFW block at `13:00:07.508067Z` for a SYN from `185.220.233.25:35968` to TCP/8443. `zeek-dmz/conn.json` line 1 shows the same tuple with `S0`, history `S`, and zero responder packets. The ASA built its perimeter connection state at `13:00:07`, which is consistent with the host subsequently blocking the packet.
- Mac process identity is consistent within the visible ES records. Fork, exec, and exit preserve start time when execution replaces the image. Audit-token PID version advances through the visible replacements. Linux SSH records also preserve realistic differences between successful and unsuccessful authentication. On `APP-INT-01`, syslog identifies successful public-key authentication and PAM open under one SSH daemon PID, followed by a distinct `systemd-logind` session record.

## Detailed Analysis

I parsed the XML by channel namespace and the Zeek, ES, Unified Log, and eCAR exports as one JSON object per line. The visible window is approximately `13:00–19:00Z` on November 2. I used relative file paths below and omitted the shared DNS suffix from host directories. `DC-01` and `DC-02` carry Windows domain controller audit and DNS roles, supported by the Kerberos and inbound DNS rows. The `DC-01` Sysmon sample reports a Windows Server-family binary version `10.0.20348.1`. `APP-INT-01` has Ubuntu Jammy service records. Both Macs supply ES message version 11, Unified Log, and normalized eCAR. The exact macOS build and current Windows servicing levels cannot be established from these records.

### Representative record checks

| Record | What the parser and field check found |
|---|---|
| `DC-01` Security 4624, record `28245423` | Version 2, task 12544, level/opcode 0, success keyword `0x8020000000000000`. Type 3, Kerberos, mapped IPv4 source `::ffff:10.10.2.20`, valid domain SID and expected string-encoded hexadecimal logon ID. |
| `DC-02` Security 4625, `25382349` | Version 0, task 12544, failure keyword `0x8010000000000000`. Status `0xc000006d` with disabled-account substatus `0xc0000072`, type 3. |
| `DC-01` Security 4634, `28245442` | Version 0, task 12545. The target SID, name, domain, type and ID match the earlier 4624 after 22.816 seconds. |
| `DC-01` Security 4688, `28245268` | Version 2, task 13312. `NewProcessId=0xcdc`, creator `ProcessId=0x8cc`, `ParentProcessName=csrss.exe`, mandatory label `S-1-16-16384`. These are distinct creator and new process fields. |
| `DC-01` Security 4768, `28247344` | Version 0, task 14339, success. `ServiceName=krbtgt`, status `0x0`, preauthentication type 2, source field uses mapped IPv4. |
| `DC-01` Security 4769, `28245300` | Version 0, task 14337, success. Kerberos service-account name `DC-01$`, status `0x0`, and a null Logon GUID. The service account and the client principal are carried in distinct fields. |
| `DC-01` Security 4771, `28248517` | Version 0, task 14339, failure. `Status=0x18` and preauthentication type 2 are consistent with invalid preauthentication. The version-specific payload has no 4769-only fields. |
| `DC-01` Security 5140, `28245976` | Version 1, task 12808, success. The wildcard server prefix in `\\*\NETLOGON`, remote client port `55452`, and access mask `0x1` are plausible share-access fields. |
| `DC-01` Security 5156, `28245276` | Version 1, task 12810, success. Decimal `ProcessID=2420`, NT device path, `Direction=%%14592` and UDP protocol number 17, client port 52012 and server port 53. |
| `DC-01` Security 1102, `1` | Eventlog provider, informational level, task 104, keyword `0x4020000000000000`. `LogFileCleared` appears under namespaced `UserData` and carries the SYSTEM subject. |
| `DC-01` Sysmon 1, `3288907` | Version 5, level 4, task 1, opcode 0 and operational keyword `0x8000000000000000`. Decimal PIDs 3292 and 2252 map to 4688’s hexadecimal PIDs for `conhost.exe` and its creator. The record includes process GUID, parent GUID, Logon ID and integrity level. |
| `DC-01` Sysmon 3, `3288910` | Version 5, task 3, `Initiated=false`, UDP, `SourceIsIpv6=false` and TCP-independent port field values. PID 2420, image `dns.exe` and tuple agree with the corresponding 5156 roughly 29 ms earlier. |
| `DC-01` Sysmon 10, `3288943` | Version 3, task 10. `SourceProcessId=2352`, `TargetProcessId=2336`, separate GUIDs/images and `GrantedAccess=0x1400`. The mask is about process access rights. |
| `DC-01` Sysmon 22, `3288951` | Version 5, task 22. PID 2372, `QueryStatus=0` and semicolon-terminated `QueryResults=10.10.2.11;` retain Sysmon-style formatting. |
| `zeek-core/dns.json` and `conn.json`, line 1 | `CEsv18DVnnZj8OBsumh` is UDP/53 in both, with numeric port fields, SRV type 33, two answers/two TTLs and 5.734 ms RTT. The lossless parent shows one packet in each direction and 28 bytes of IPv4/UDP overhead per packet. |
| `zeek-core/ssl.json`, line 1 | `CBRMWleEDfW6Vv4jCt` has TLS 1.2, an ECDHE/RSA cipher, SNI and chain linkage. The leaf ID `FCYCs7Wh1Jz2GFIMBz` also occurs in `files.json` and `x509.json` with the same SHA-1 fingerprint as the file hash. |
| `APP-INT-01/syslog.log`, lines 111–114 | RFC 5424-style SSH rows use PRI 86, UTC microseconds, daemon PID 3409226, and explicit source tuple. Connection → accepted public key → PAM open → logind session 187 appears in order. |
| `MAC-MROSS-01/macos_endpoint_security.ndjson`, lines 2–4 | Version 11, notify action. The fork child is initially `launchd`. Two execs of PID 29954 transition audit token `pidversion` from 2486919 to 2486920 to 2486921, ending in Terminal. Process start time stays at `13:07:32.734331Z`. The actor and exec target fields preserve the old and new images. |
| `MAC-MROSS-01/macos_unified_log.ndjson`, line 2 | At `15:42:09.009673Z` the kernel/AppleSystemPolicy writer reports a policy block for MeetingAssist PID 47104. `processID=0` is the writer identity and PID 47104 occurs in the message. The message does not establish successful process execution or any subsequent effects. |
| `MAC-MROSS-02/ecar.json`, lines 215 and 231 | Inbound `FLOW/CONNECT` at `14:24:27.358Z`, followed by successful SSH `USER_SESSION/LOGIN` at `14:24:33.816Z`. Both use remote `10.10.1.41:58356` and agree with the Unified Log accepted-authentication record at `14:24:32.785824Z`. Zeek UID `C7Ymi5A20VZeWAGaX` opened at `14:24:26.771185Z`. |

### Correlation, timing, and detection implications

- **Windows sessions and process lifetimes.** Of 422 Security 4634 records, 418 resolve to a unique earlier same-host 4624 by `TargetLogonId` with matching user SID, name, domain, and type. Four lack a unique visible start. A logoff-only boundary state is plausible. For Sysmon process GUIDs, I found no conflicting PID/image pairs or parent GUID created after its child. I found no same-GUID process-dependent sample more than one second before its visible create or after its visible exit. All 2,001 4769 records carry a null Logon GUID, so that field is not a usable universal join key in this slice. The 37 visible 4768s do not bound the number of possible 4769s because the tickets span collection boundaries and can be reused.
- **RDP timing.** For every matching connection, I subtracted Zeek `ts` from type 10 4624 `SystemTime` to measure login delay, and subtracted `ts+duration` from the same host/logon ID's 4779 time to measure disconnect offset. For `FILE-SRV-01`, UID `CA2pk6Z702TDT37Tsk` closes at `13:40:00.910789Z`, with Security 4779 record `272002` at `13:40:00.7320751Z`. For `MAIL-FIN-01`, UID `CMnwGB6K4hItOU6NKx` closes at `14:31:42.263781Z`, with Security record `1447338` at `14:31:43.0247879Z`. Both are plausible individually. The narrow bands recur on multiple sessions to those hosts.
- **Zeek connection and packet accounting.** I parsed 25,036 `conn.json` rows across core, DB, and DMZ. The 4,582 DNS, 6,720 HTTP, and 4,300 TLS records link to same-sensor connection UIDs without tuple clashes. The 232 distinct certificate fingerprints each retain consistent parsed certificate identity and metadata. No lossless IPv4 connection fell below its payload plus the minimum IP/transport headers. In the proxy comparison, 1,811 uniquely paired lossless successful CONNECTs matched the sum of the recorded control and tunnel bytes in both directions. For ASA UDP lifecycles, rows such as connection `1681573` show a `0:02:00` state lifetime despite Zeek UID `CzaYoq0bOXQiellhzM` measuring `0.030388` seconds of DNS traffic. An inactivity timeout is compatible with that difference.
- **macOS semantics and precision.** All 349 ES rows have version 11 and action type 1. I observed process fork, exec and exit plus file create, close, rename and unlink. Per-type `seq_num` increments fit within corresponding global sequence steps. Across the visible ES stream, I found no process start after its event time or use of the same audit-token PID/version after an observed exit. The Unified Log includes a loginwindow/app writer, an AppleSystemPolicy kernel sender, and an SSH session writer. For the timestamp check, I used one ES record as a host-local anchor and compared integer ticks against integer UTC microseconds for both families, including Unified Log rows before the first ES timestamp. All residuals were zero and the counters had no sub-microsecond remainder. Matching 121 native exec targets to normalized process modifications by PID, PID version and path found eCAR 1.006–1.627 seconds later on MAC-MROSS-01 and 0.220–0.871 seconds later on MAC-MROSS-02. Those non-overlapping ranges are compatible with host-specific collection delays. The raw-looking native clocks’ exact reconstruction is the stronger signal.

## Synthetic Indicator Summary

| Category | Source family and scope | Score impact |
|---|---|---|
| `distribution_texture` | 354 Mac ES and Unified Log records, covering both hosts and nearly six hours | High. All raw-looking clock values lie on the same exact UTC-derived microsecond grid within each host. This would also be consistent with an explicitly rebased export. |
| `distribution_texture` | Windows Security and Zeek RDP, 16 sessions on five destination hosts | Medium. Both the connection-to-logon interval and several host-specific disconnect offset bands show unusually little variation. Stable clock differences could explain some of the effect. |
| `contract_gap` | Zeek SMB mapping, 1 of 178 same-sensor mapping rows | Low. The exact UID join fails for a visible mapping and the logs leave room for collection-boundary effects. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows versioned field shapes, numeric/string conventions, Zeek tuples, and Mac actor/target representations are plausible.
- **Temporal patterns:** 6 — The exact Mac counter grid and clustered RDP timing reduce fidelity despite coherent ordering.
- **Cross-source correlation:** 9 — Session, process, protocol, certificate and tuple joins hold broadly, with one unresolved SMB mapping.
- **Behavioral realism:** 8 — Auth failures, TLS negotiation, firewall handling, and mixed service activity have plausible visible outcomes.
- **Environmental consistency:** 9 — Windows domain services, Linux application and mail roles, and Mac-native endpoint records have appropriately distinct source coverage.

## Recommendations

- If this were synthetic, preserve independent timing behavior in native-style ES and Unified Log exports. If an export intentionally rebases or quantizes both clocks, declare that transformation so the Mach fields cannot be mistaken for original counter samples.
- If this were synthetic, vary RDP transport-to-authentication and transport-close-to-disconnect intervals using client, server, and collection timing. Test variation within each destination across multiple sessions.
- If this were synthetic, verify that a visible SMB mapping retains a same-sensor connection reference. Where an export can omit a still-open connection, expose that collection behavior so UID-based detection can handle it correctly.
