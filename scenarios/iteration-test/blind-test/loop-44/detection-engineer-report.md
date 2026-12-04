# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 93  
**Synthetic-Confidence Score:** 83

## Executive Summary

The strongest evidence is that two macOS telemetry sources on each Mac reproduce the same exact wall-clock-to-Mach-tick formula for every record, down to the tick. Windows logon field ordering and the near-identical distribution of TCP history strings across unrelated applications add independent evidence, even though the Windows, Linux, macOS and Zeek records support many useful detection joins.

## Evidence For Synthetic

- [distribution_texture] All 349 records in the two `macos_endpoint_security.ndjson` exports and all five records in the two `macos_unified_log.ndjson` exports fit `mach_ticks = 24 × UTC_epoch_microseconds + host_constant` with **zero residual**. For example, on MAC-MROSS-01 the ES exit at `13:00:26.430242Z` has `mach_time=24946987942152`. The Unified Log event at `13:02:49.143751Z` has `machTimestamp=24950413066368`. The difference is exactly 24 ticks per elapsed microsecond. A 24 MHz clock is plausible. The exact microsecond grid and shared intercept across both exports for each host point to reconstructed timestamps. An export process that rebuilds a clock field could also produce this pattern from genuine events.
- [schema_or_format] All 878 Security 4624 version 2 records put `LogonGuid` directly after `LogonType`, ahead of `LogonProcessName`, `AuthenticationPackageName` and `WorkstationName`. The Windows v2 event template places it after `WorkstationName`. DC-01 record `28245423` at `13:04:37.9674442Z` is one example. A named-field parser can still ingest the data. A positional v2 decoder will assign the wrong values to four properties.
- [distribution_texture] The exact TCP history `ShADadfF` occurs at nearly the same rate among successful TCP sessions for several unrelated applications. It appears in 2,056/3,068 core HTTP proxy connections, 664/969 core LDAP connections, 440/644 core Kerberos TCP connections, 303/470 core SMB connections, 158/237 DB-sensor MySQL connections and 2,489/3,742 DMZ TLS connections. The reuse extends to common retransmission and alternate FIN sequences. This is consistent with a shared packet-history model across app families. Any individual history string is plausible.
- [distribution_texture] On MAC-MROSS-01, the five ES create notifications all allocate successive inode numbers starting exactly at `2^42` on `st_dev=2876`. The first is `4398046511104` for `project-notes.md` at `14:39:29.808867Z` and the last is `4398046511108` for a temporary editor file at `18:32:10.350172Z`. This resembles an allocated range for the visible file activity. The focused file export or identifier sanitization could contribute, so I weighted it below the clock finding.

## Evidence For Real

- DC-01 cross-channel process records align on image and PID, using the native representations for each source. Security 4688 reports child `0xcdc` and parent `0x8cc`. Sysmon 1 reports child `3292`, parent `2252` and the same parent image, `csrss.exe`. The corresponding exit appears in both channels, and Sysmon preserves the process GUID.
- Windows records distinguish network logon, interactive logon, workstation unlock and remote interactive logon. On WS-MCHEN-01 the initial type 2 logon, subsequent type 7 unlocks and type 2 logoff share `0x6ce84e9`. A join to the latest 4624 would report an apparent type mismatch. Including the initial type 2 event explains it.
- The two Mac SSH sessions include different native authentication methods. MAC-MROSS-01 reports public-key acceptance and MAC-MROSS-02 reports keyboard-interactive/PAM acceptance. Each can be joined via the client tuple and timestamp to its respective inbound eCAR FLOW, eCAR session lifecycle and Zeek connection. Native SSH process notifications include distinct pre-exec and post-exec audit tokens.
- Linux SSH and PAM rows exhibit believable source semantics, including accepted public-key and password logins, failed passwords and pre-authentication disconnects. APP-INT-01 PID `3409226` ties the connection message, accepted public key, PAM open and PAM close to one session. The service and PAM records support a Linux attribution at the platform level.
- Zeek preserves application differences within a connection. For instance, the first core DNS record's request identifiers and tuple match its UDP connection, and the RTT matches the short connection duration. A core TLS certificate file and X.509 export both carry FUID `FCYCs7Wh1Jz2GFIMBz` with the same SHA-1 fingerprint.

## Detailed Analysis

### Method and sample

I parsed 18,020 Security events in ten XML exports, 11,805 Sysmon events in ten XML exports, 25,036 Zeek connections across three sensors, both Mac ES streams and both Unified Log exports. I checked cross-host eCAR process identifiers using the target fields on process-open events. The examples below use UTC on November 2, 2026. Paths are relative to the supplied log directory and endpoint FQDN suffixes are omitted in the table.

| Source and record | Time or key | Fields checked and detection interpretation |
| --- | --- | --- |
| DC-01 Security 4688, `28245268` | `13:00:03.1987818Z` | Version 2, level 0, task 13312, opcode 0 and audit-success keywords. `NewProcessId=0xcdc`, creator `ProcessId=0x8cc`, system logon `0x3e7`, and system integrity SID `S-1-16-16384`. |
| DC-01 Sysmon 1, `3288907` | `13:00:03.0897386Z` | Version 5, level 4, task 1. The hexadecimal Security PIDs decode to Sysmon's decimal 3292 and 2252. The child, parent image and millisecond `UtcTime` are appropriate for the source. |
| DC-01 Security 4689 and Sysmon 5, `28245272` and `3288909` | `13:00:06.9495824Z`, `13:00:06.7072459Z` | Both terminate `conhost.exe` for the same PID. Sysmon repeats process GUID `{83eb9c06-8953-6ae8-2902-00104d00f27b}`. |
| DC-01 Security 5156 and Sysmon 3, `28245276` and `3288910` | `13:00:10.7756044Z`, `13:00:10.8044931Z` | WFP records UDP as protocol 17 and the DNS process as PID 2420. Sysmon's `Initiated=false` agrees with the observed direction from `10.10.1.31:52012` to `10.10.2.10:53`. |
| DC-01 Security 4624 and 4634, `28245423` and `28245442` | `13:04:37.9674442Z`, `13:05:00.7833857Z` | Kerberos network logon and logoff for `FILE-SRV-01$`, same SID, type 3 and LUID `0x53b859e`. Its IPv4-mapped client address parses as `10.10.2.20`. |
| DC-01 Security 4624, `28247393` | `13:46:16.6165582Z` | Type 10 with `User32`, `Negotiate`, `winlogon.exe` and source address `::ffff:10.10.1.35` and source port `54912`. |
| FILE-SRV-01 Security 5145, 4656 and 4658, `271807`–`271809` | `13:05:48.1419689Z`–`13:05:48.2939875Z` | Share check then filesystem handle request and close. `Desktop\timesheet.docx` corresponds to `D:\Users\Desktop\timesheet.docx`. All carry LUID `0xf6524fc`. The handle records share `0x2a183e9d` and PID `0x4`. |
| DC-01 Security 1102, `1` | `18:42:26.1488535Z` | The provider changes to `Microsoft-Windows-Eventlog`. The subject is under `UserData/LogFileCleared` in the Event Log manifest namespace. The audit-clear event coincides with the record-ID reset. |
| DC-01 Sysmon 10, `3288943`, and eCAR line 32 | `13:04:15.9006458Z`, `13:04:15.876Z` | Source PID 2352 opens target PID 2336 with access mask `0x1400` in both views. eCAR's `actorID` is the source UUID and `objectID` is the target UUID. |
| zeek-core `conn.json` and `dns.json`, `CEsv18DVnnZj8OBsumh` | `13:00:02.485600Z` | Shared UID and UDP tuple, `10.10.1.31:56703` to `10.10.2.11:53`. Both report `0.005734` seconds for the one-request, one-response exchange. DNS represents answers and TTLs as parallel arrays. |
| MAC-MROSS-01 ES fork and exec, lines 2–3 | `13:07:32.734331Z`, `13:07:32.739261Z` | The fork child and exec actor are PID 29954, version 2486919. The exec target is `xpcproxy`, same PID with version 2486920. Event type and actor/target layout support that join. |
| MAC-MROSS-01 Unified Log, line 3 | `16:02:07.079572+0000` | Writer `/usr/libexec/sshd-session`, PID 49188, reports public-key acceptance from `10.10.1.42:64841`. ES observes PID 49188 as the same executable before this event and its exit afterward. |
| APP-INT-01 `syslog.log`, lines 111–113 and 143 | `15:01:35.930123Z`–`16:00:29.854865Z` | RFC 5424-like transport fields, `sshd` PID 3409226, connection then authentication then PAM session open and close. Linux process and user semantics are consistent within the sample. |

### Windows joins and event version

I joined 419 of 422 Security 4634 records to an earlier 4624 on the same computer using the actual target LUID. The three remaining logoffs occur within the first 17 minutes of the individual exports and can refer to sessions that began before collection. The apparent type 7-to-type 2 change on WS-MCHEN-01 disappears when accounting for the original interactive 4624 at `13:34:55.0492715Z` and subsequent unlock events. I found no visible Sysmon GUID link that changed PID or image or lay more than one second outside its matched event 1 or event 5 boundary.

DC-01 Sysmon reports `10.0.20348.1` for the sampled Windows binary, consistent with the Server 2022 build family. A binary file version alone leaves patch level unresolved. The DCs have 37 version 0 TGT requests (4768) and 2,001 version 0 service-ticket requests (4769). The first TGS is at `13:00:59.1201267Z` and the first visible TGT on the same DC is at `13:45:20.5314369Z`. Cached or pre-window TGTs can support the earlier TGS, so a simple time-ordered join across all users would overcount defects.

### Network joins and history texture

All 15,602 combined DNS, HTTP and TLS records matched a same-sensor `conn.json` UID with the same endpoint tuple. Their timestamps fell within the connection lifetime using a 3 µs start tolerance and 1 ms end tolerance. A single core SMB mapping lacked a conn UID match, consistent with isolated collection loss. Core TLS UID `CBRMWleEDfW6Vv4jCt` at `13:00:24.250768Z` also illustrates the expected join from `cert_chain_fuids` through `files.json` to `x509.json`. For the TCP history check I grouped only `proto=tcp` and `conn_state=SF` records by the logged `service` and destination port, then counted exact history strings. The dominant history pattern remains near two-thirds of the sample across applications and sensors with different traffic profiles. I found no violation in the checked TCP/UDP packet versus IP-byte minimums.

### macOS source semantics and clock test

The ES rows declare message `version=11` and `action_type=1` and carry event-specific `fork`, `exec`, `exit` and file payloads. I treated the rows as notifications. MAC-MROSS-01's Unified Log policy message at `15:42:09.009673+0000` is attributed to the kernel and names an application and PID. It supplies policy evidence without establishing a later execution, any child process, or any file effect. The editor create, modified close, unlink and rename examples contain different payloads and preserve the file inode through a rename. Where ES and eCAR coexist, ES actor and target audit tokens support process joins and eCAR FLOW and USER_SESSION rows support connection and session joins. The records establish the platform and declared message version. Exact SDK and serializer field availability remain unverified.

I converted each timestamp to integer UTC microseconds since the Unix epoch, multiplied by 24 and subtracted the product from its native Mach field. The result was `-43022039246383656` for all 167 records on MAC-MROSS-01 and `-42990996039002424` for all 187 records on MAC-MROSS-02. All ES timestamps have three trailing zero nanosecond digits. This provides stronger evidence of field reconstruction than numerical agreement on chronology alone. Timing detection across the two exports should treat the clocks as one derived timebase until provenance is established.

For the SSH session into MAC-MROSS-01, Zeek UID `CnYGCuRzGGUhGredaHH` starts at `16:02:00.961874Z`. The matching inbound eCAR FLOW is at `16:02:03.441Z`. Unified Log records authentication at `16:02:07.079572Z`, ES observes the post-auth shell exec at `16:02:07.266207Z` and eCAR records the successful SSH login at `16:02:08.648Z`. This supports detection joins across layers while preserving the distinctions among connection, authentication, shell execution and normalized session visibility.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on synthetic-confidence score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS ES and Unified Log | 354 records, two hosts, two export families | Highest weight. A single affine transformation recreates both Mach clocks exactly for every supplied row per host. |
| `schema_or_format` | Windows Security XML | All 878 version 2 logons across ten hosts | High weight. A native payload template field is displaced in every record of one important event family. |
| `distribution_texture` | Zeek TCP connections | Core, DB and DMZ sensor examples across six application groups | Moderate weight. Similar fractions for exact setup, data, retransmission and close histories persist across application roles. |
| `distribution_texture` | macOS ES file notifications | Five creates on one Mac over nearly four hours | Supporting weight. Consecutive visible identifiers begin at an exact power of two. |

## Realism Score by Category

- **Field format accuracy:** 8 — Parseable XML and JSON with recognizable source fields and types, with a repeatable positional 4624 template discrepancy.
- **Temporal patterns:** 6 — Valid local ordering in the sampled lifecycles, with a fully reconstructible Mach timebase on both Macs.
- **Cross-source correlation:** 9 — Host-scoped GUID and session joins and sensor-scoped UID and tuple joins are generally usable.
- **Behavioral realism:** 8 — SSH authentication and editor activity distinguish plausible lifecycle stages, while TCP history distributions are similar across unrelated workloads.
- **Environmental consistency:** 8 — Windows DC and file server, Linux service hosts and Mac workstation records generally fit their inferred roles and source coverage.

## Recommendations

- If this were synthetic, preserve independent monotonic and realtime clock behavior in macOS exports. Model or preserve native precision and any actual export transforms, and label transformed clocks so detections can account for dependence.
- If this were synthetic, serialize Windows XML from versioned event templates and compare ordered EventData keys with reference events. Include both name-based and positional ingestion tests for version 2 logons.
- If this were synthetic, derive TCP histories from application-specific packet and close behavior. Compare exact-string distributions by service and sensor before shipping the logs.
- If this were synthetic, model inode allocation in the filesystem across visible and unobserved activity, or identify the inode values as transformed, while retaining identity across close and rename.
