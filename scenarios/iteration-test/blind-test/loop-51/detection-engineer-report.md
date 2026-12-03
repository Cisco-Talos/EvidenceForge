# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 87  
**Synthetic-Confidence Score:** 75

## Executive Summary

The records support credible detection joins across Windows Security and Sysmon, network sensors, and macOS and Linux SSH telemetry. The strongest evidence for synthesis is the fixed relationship between macOS Endpoint Security wall and monotonic timestamps across both hosts, reinforced by a missing Zeek SMB transport reference and repeated desktop-package activity on Linux servers with distinct roles.

## Evidence For Synthetic

- [distribution_texture] On both Macs, every Endpoint Security timestamp lies within a single 24 MHz tick of a host-specific straight-line conversion between UTC and `mach_time` over almost six hours. The residual spans 0.992 ticks for 166 records on MAC-MROSS-01 and 0.984 ticks for 177 records on MAC-MROSS-02. The range holds across fork, exec and exit events on both hosts and across file events on MAC-MROSS-01. A common native clock or deliberate export conversion can explain a close relationship. The exact integer-tick quantization over these intervals and across both hosts looks like timestamps derived from one input clock at export or construction.
- [contract_gap] `zeek-core/smb_mapping.json` line 105 records a mapping of the `ClinicalExports` share at 17:35:24.870319 UTC with UID `CIErv6y9ad7VooJOCf` and tuple `10.10.1.22:33469 → 10.10.2.20:445`. The UID and matching tuple are absent from all three supplied `conn.json` files. This is an interior-window reference in a collection with extensive SMB transport coverage. Selective omission of a single connection is plausible and gives this gap limited weight on its own.
- [environment_or_collection_plausibility] The exact package `snapd-desktop-integration` appears in 73 `snapd` rows on eight Linux endpoints, including 70 rows on seven server-role hosts. Examples include completed package tasks on WEB-EXT-01 at 13:01:05.411431 UTC and MAIL-CLIN-01 at 13:32:02.113136, and a package configure hook on PROXY-01 at 14:01:11.596644. The other server roles are application, file, monitor and mail edge. The spread is compatible with a common OS image, but active desktop-package maintenance across the web, proxy, mail and infrastructure tiers weakens role-specific background realism.
- [weak_signal] All five sampled `create` targets in `MAC-MROSS-01/macos_endpoint_security.ndjson` have strictly consecutive inode numbers, `4398046511104` through `4398046511108`, across 3 hours 52 minutes and multiple note saves and temporary-file operations. All use `st_dev=2876`, which is also the value for the host's ES executable records under `/sbin`, `/System` and `/Users` file targets. Sequential allocation or a sanitized filesystem identity could explain this. I gave it low weight because the record set does not establish the host's mount layout or total filesystem activity.

## Evidence For Real

- Windows field shapes are convincing across the audited types. Security 4624 v2 and 4688 v2 retain version-specific names and hex logon and process IDs. Security 1102 puts its subject in namespaced `UserData/LogFileCleared`, uses the Eventlog provider, and is the row at which DC-01's Security record IDs restart.
- Windows identity joins behave well when scoped to host and lifecycle. Across ten hosts, 399 distinct host/logon IDs have both a Security 4624 and 4634 and agree on visible order, target SID and logon type. For 763 Sysmon host/process GUIDs with create and terminate rows, the checked one-to-one lifecycles had no reversed ordering or same-GUID network event after termination. The records also distinguish Security hexadecimal PID from Sysmon decimal PID.
- Packet and application accounting reacts to actual field conditions. Apparent TCP packet-versus-payload deficits were associated with gap history and positive `missed_bytes`; all pass the minimum IPv4/TCP header allowance once the declared missing bytes are included. Across the three sensors, the checked gap-free HTTP body and single-connection file sizes fit within their flow payloads.
- macOS records distinguish notification actors and exec targets by audit token and PID version. The inbound SSH flows on both Macs precede authentication, and the two methods differ. The MAC-MROSS-01 AppleSystemPolicy denial at 15:42:09.009673 identifies a rejected attempt, with no same-PID execution claimed by the supplied ES and eCAR records.
- Linux SSH records support the progression from transport through accepted key and PAM open to logind and teardown. Mail records show queue-specific and recipient-specific timing. For example, on MAIL-EDGE-01 queue `F9E843FA40` has separately timestamped recipient outcomes, recipient-specific delivery delays, and a later queue removal.

## Detailed Analysis

### Scope and method

I parsed the supplied Security and Sysmon XML on ten Windows hosts, the eCAR JSON Lines on 23 endpoints, the three Zeek sensor directories and the two Macs' ES and Unified Log files. The Windows totals were 17,602 Security and 11,560 Sysmon records. Zeek `conn.json` contained 12,321 core, 466 DB and 10,580 DMZ rows. I ran bulk structural and identity checks and documented 20 representative inspection entries below. All times shown are UTC on November 2, 2026. Host short names identify directories bearing the `.meridianhcs.local` suffix.

| Inspected record | Observed fields and detection consequence |
|---|---|
| DC-01 Security 5156, record 28245272, 13:00:10.7237629 | `ProcessID=2420`, lowercase native device path ending in `dns.exe`, `Protocol=17`, source port 49283 and destination `10.10.2.10:53`. The object field and integer event data are suitable for a WFP filter. |
| DC-01 Sysmon 3, record 3288907, 13:00:10.7568366 | `Version=5`, `Level=4`, `Task=3`, `Opcode=0`, provider-specific channel and `ProcessId=2420`. The UDP source and destination ports agree with 5156 and the image is a DOS-style path. |
| DC-01 Security 4688, record 28245302, 13:01:15.0037866 | `Version=2`, `Level=0`, `Task=13312`, audit-success keyword. `NewProcessId=0xdec` and creator `ProcessId=0x924` convert to 3564 and 2340. Target context placeholders retain the v2 fields. |
| DC-01 Sysmon 1, record 3288914, 13:01:14.9685843 | `ProcessId=3564`, `ParentProcessId=2340`, `Image` ending in `dllhost.exe`, parent `svchost.exe`, and braced `ProcessGuid`. Creation agrees across sources after normalizing the PID representation. |
| DC-01 Security 4624, record 28245529, 13:07:51.7885099 | `Version=2`, `Task=12544`, `Keywords=0x8020000000000000`, type 3 and IPv4-mapped source `::ffff:10.10.2.27`. Domain machine account `MAIL-FIN-01$` has a domain SID and `TargetLogonId=0x53becfd`. |
| DC-01 Security 4634, record 28245537, 13:08:09.1950853 | `Version=0`, `Task=12545`, type 3, same logon ID and SID as 4624. Sixteen-plus seconds separate the records. The logoff event contains no source-address field. |
| DC-01 Security 4769, record 28245290, 13:00:56.4528450 | `ServiceName=DC-01$`, requestor `DC-02$@MERIDIANHCS.LOCAL`, `IpAddress=::ffff:10.10.2.11`, `TicketEncryptionType=0x12`, `Status=0x0`. The service-ticket shape and success metadata are consistent with the declared version 0. |
| DC-01 Security 4768, record 28246023, 13:18:44.1548728 | `ServiceName=krbtgt`, `TargetUserName=MAIL-EDGE-01$`, `Status=0x0`, AES ticket, IPv4-mapped `10.10.2.25`. A TGT can predate the window and the 4769 sample concerns a different client. |
| DC-01 Security 1102, record 1, 18:42:21.7542519 | Eventlog provider, v0, level 4, task 104 and subject `SYSTEM` in `LogFileCleared`. Rules expecting every event entirely under `EventData` will drop the subject fields. |
| Zeek core conn/DNS UID `CBHPTnH5AjDM5m783ic`, 13:00:01.674816 | Same UDP tuple and time in both sources. The DNS row has IN SRV, one transaction ID, two answers, two TTLs, and an RTT of 1.925 ms, equal to the lifetime of this one-query flow. Connection carries one packet in each direction and 28 bytes per IPv4/UDP header. |
| Zeek core HTTP UID `CjFr1gfOo7vl9JQtvAk`, 13:00:06.960449 | HTTP CONNECT targets `teams.microsoft.com:443`, with `status_code=200` and zero response body. The matching local proxy flow and access log describe a successful tunnel and distinguish control bytes from tunnel bytes. |
| Zeek DMZ SSL UID `C6mjuafCx4JnmWiHHn`, 13:00:06.992673 | TLS 1.3 and `TLS_AES_128_GCM_SHA256` on `10.10.3.20:53166 → 13.107.246.40:443`. The SNI agrees with the proxy CONNECT target. ASA translation maps local port 53166 to 46079 and the teardown follows the same connection ID. |
| Zeek core X.509 ID `FSiTR6kAmLOjFoEr9z`, 13:01:11.000425 | Leaf with FILE-LNX-01 subject, SANs, 2048-bit RSA and issuing CA; FUID appears first in the cert chain of SSL UID `C6Eqm6tXgPQtHbGHoUk`. A certificate join uses file identity. |
| Zeek core SMB mapping UID `CIErv6y9ad7VooJOCf`, 17:35:24.870319 | Mapping has an SMB share type, standard originator/responder keys and a valid UNC shape. The referenced transport cannot be recovered by UID or tuple from the supplied sensor connection logs. |
| APP-INT-01 syslog, 13:14:27.931845 | RFC 5424-style header, `sshd` PID 3383760, public-key acceptance for `aisha.johnson`, source port 58407. A preceding connection and subsequent PAM open share the same writer PID. |
| APP-INT-01 eCAR USER_SESSION LOGIN, 13:14:29.606 | Millisecond epoch, UUID object identity, principal, source tuple, session ID and outcome. The matching eCAR FLOW was at 13:14:23.598 and Zeek UID `CXjBxFnlP5EtYideXt` at 13:14:22.207618. |
| MAC-MROSS-02 Unified Log, 14:24:36.298829 | Writer PID 224, image `/usr/libexec/sshd-session`, timezone offset and microsecond wall timestamp. SSH acceptance specifies keyboard-interactive/PAM and source port 60273. |
| MAC-MROSS-01 Unified Log, 15:42:09.009673 | Kernel writer PID 0 and AppleSystemPolicy sender path. The policy message names PID 47104, distinct from the writer, and says it would not allow the process. This supports detecting an attempted execution denied by policy. |
| MAC-MROSS-01 ES exec, global sequence 115, 16:02:08.459923140 | Declared `schema_version=1`, ES `version=11`, notification `action_type=1`, event-type 9. Actor `sshd` and exec target `sshd-session` use PID 49188 with different PID versions, 2506228 and 2506230. The event carries target signing and executable stat fields. |
| MAC-MROSS-01 ES rename, global sequence 109, 15:40:43.953903125 | Code PID 32785 and PID version 2489779 rename the temporary file to the note path. The source has its own stat, and `destination_type=1` carries the new directory plus filename. This is a file event that forms an atomic-save pattern with observed create and modified close. |

### Lifecycle, clock and collection interpretation

**Windows.** The bulk order check used host-scoped Security `TargetLogonId` for login and logoff and host-scoped Sysmon `ProcessGuid` for process creation, exit and network references. For a PID bridge between sources, EventRecordID is channel-specific while Security `ProcessId` may be hexadecimal and Sysmon `ProcessId` decimal. All 7,509 Sysmon network rows agree with their IPv6 booleans based on address representation. The coexistence of 19041, 22621, 17763 and 20348 executable version families supports multiple Windows builds. Those file versions alone cannot establish patch level, and I treated the older Kerberos manifests as declared schemas.

**Network.** I indexed UIDs per sensor, verified matching tuples where the application record supplied one and checked timestamps against the connection interval. The orphaned SMB mapping is the only missing parent detected across the examined UID-bearing application, file and DHCP references. The other 148 core SMB mappings and all 267 SMB file rows had a corresponding core connection. TLS chain FUIDs all resolved in the local X.509 data and leaf issuer and next certificate subject agreed where both were visible. One example where naive packet validation fails is core UID `CC4qBVdNC5FKAHyzk9`, at 13:00:05.359598. Its 119,613,292 originator bytes and 87,729 packets would require at least 123,122,452 IP bytes without a gap. The recorded 123,089,684 IP bytes plus 32,768 missed bytes reach exactly that allowance, and the `G` history shows an originator gap. Accounting for capture gaps matters before attributing anomalies to the feed.

**Linux and macOS SSH.** On APP-INT-01, `sshd` accepts the public key at 13:14:27.931845 and opens PAM at 13:14:28.050810, followed by logind session 204 at 13:14:28.749148. The matching Zeek connection ends at approximately 14:01:13.653422, the syslog session closes at 14:01:14.270097 and logind removes 204 at 14:01:14.610515. On MAC-MROSS-02, core UID `CDvBRGyoK0lyWYv2iG` opens at 14:24:26.697348, eCAR FLOW records 14:24:27.441, Unified Log accepts at 14:24:36.298829, and eCAR LOGIN follows at 14:24:37.258. The reverse-direction session uses port 64700 and UID `CHdav1Tz4iFPBIGe5m`, with public-key acceptance at 16:02:09.239015 and LOGIN at 16:02:11.059 on MAC-MROSS-01. These checks use application session semantics for eCAR and Unified Log, transport semantics for Zeek, and process-transition evidence for ES. Initiations and terminations outside the excerpt are compatible with its boundaries.

**macOS clock and filesystem observations.** I parsed the ES times at nanosecond precision as integers. On each host, for each ES event, I calculated `mach_time - UTC_nanoseconds × 24/1000` using exact rational arithmetic. The max-minus-min spreads are 0.992 and 0.984 ticks, respectively. The five Unified Log rows, whose wall timestamps are printed to microseconds, fit the same host-specific clock relationship within 18 ticks. The measured rate and the stated nanosecond precision are plausible individually. It is the near-exact fixed conversion across hours and event types that informs the score. Both ES files consistently declare version 11 and describe ARM64 exec targets. The supplied data does not pin a precise macOS release or establish how the exporter fills every versioned field, so I limited schema judgments to visible dispatch, identity and file relationships.

**Operational impact.** The missing SMB parent is consequential for rules that use an inner join to enrich share activity with flow volume, duration, or state. Potentially sanitized DNS labels carry no weight in the verdict. The Windows, Linux and macOS examples show that correlation rules can be exercised successfully, provided that the ingest distinguishes PID representation, in-record clock precision and exceptions such as Windows Eventlog `UserData`.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on synthetic-confidence score |
|---|---|---|---|
| `distribution_texture` | macOS ES and Unified Log | All 343 ES rows and five Unified rows, two hosts | The repeated fixed conversion with sub-tick ES residuals is the strongest sign of constructed time values. A shared export conversion remains plausible. |
| `contract_gap` | Zeek SMB and connection | One of 149 core SMB mappings, interior to the window | Specific record cannot be correlated to backing transport, even by tuple. A selectively omitted connection could explain the orphan, which limits the weight. |
| `environment_or_collection_plausibility` | Linux syslog | 70 desktop-package messages on seven server-role hosts | Repeated package maintenance across divergent roles suggests shared background traffic. A fleet image can create the same pattern. |
| `weak_signal` | macOS ES file stat | Five separated file-creation events on one host | Consecutive inodes and a common device ID reinforce the appearance of simplified filesystem identity. The observed subset and possible sanitization make this low weight. |

## Realism Score by Category

- **Field format accuracy:** 9 — Source-specific Windows fields, integer and hex layouts, Zeek dotted keys and the sampled ES event payloads are credible.
- **Temporal patterns:** 6 — Session and packet timing show meaningful variation, while the two ES timebases exhibit a fixed conversion over nearly six hours.
- **Cross-source correlation:** 9 — Sampled SSH, native endpoint and network relationships hold, with one confirmed missing SMB-to-flow reference.
- **Behavioral realism:** 8 — Varied authentication methods and role-specific application behavior are visible, though repeated desktop maintenance reduces differentiation among Linux systems.
- **Environmental consistency:** 7 — Windows build families and network roles are coherent, with Linux desktop-package placement and macOS filesystem identity less convincing.

## Recommendations

If this were synthetic, these changes would improve it.

- Generate the macOS wall and monotonic timestamp representations from a per-host clock model that reflects the documented behavior of each exporter. Preserve same-boot coherence and native rounding while modeling drift, corrections and conversion boundaries where those exporters exhibit them.
- Validate same-sensor SMB mapping UIDs against connection records and model any selective collection loss explicitly. Use the observed case at 17:35:24.870319 as a regression fixture for flow correlation.
- Derive package maintenance from role-specific Linux inventory. Preserve shared packages where the inventory supports them and account for the server tiers currently recording `snapd-desktop-integration`.
- Use a per-volume filesystem identity and realistic inode allocation for the macOS ES file activity. Preserve the same device/inode pair across events when it represents the same file through rename.
