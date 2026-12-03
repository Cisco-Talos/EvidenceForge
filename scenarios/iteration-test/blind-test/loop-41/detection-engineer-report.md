# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 92  
**Synthetic-Confidence Score:** 75

## Executive Summary

The supplied Windows, Zeek, and endpoint records support most joins a detection stack would use. On the Macs, two distinct native export families share an exact wall-clock-to-Mach-clock mapping, and every observed create/close/rename sequence places the close at the exact temporal midpoint. Four mid-window Zeek references also fail to resolve in the supplied logs, including an SMB flow corroborated by endpoint records.

## Evidence For Synthetic

- [distribution_texture] All 354 native macOS records, spanning 349 Endpoint Security notifications and five Unified Log records, have a Mach timestamp exactly equal to 24 ticks per displayed UTC microsecond plus a host-specific constant. Within each host, both exporters have the same constant and zero residual throughout the window. A shared clock or export conversion can explain the cross-source alignment. The stronger tell is that all three same-inode create → close → rename sequences on MAC-MROSS-01 place the close at the precise wall-clock and Mach-clock midpoint, at three different spacings.
- [contract_gap] At 17:35:24.870808Z, `zeek-core/smb_mapping.json:125` emits UID `CbzVU59iXyCLqX9sC1d` for `10.10.1.22:59391 → 10.10.2.20:445`. Both UID and tuple are absent from the supplied connection logs. The event is inside the sensor's six-hour window. FILE-SRV-01's Security 4624 and 5140 and eCAR inbound flow corroborate the tuple and activity. The other 177 core SMB mappings have same-sensor connection companions.
- [contract_gap] Three Zeek proxy transactions have explicit response FUIDs with no matching file record. The proxy returned a 407 with 651 response bytes at 16:22:04.218218Z on core and 502 and 503 responses with 1,029 and 29 bytes on DMZ at 15:15:38.370958Z and 17:05:27.840830Z. The HTTP UIDs resolve normally to connection rows. The unresolved FUIDs remove a detection pivot directly asserted by the transaction. File-export filtering could also account for the three gaps.
- [distribution_texture] Same-tuple DNS query alerts in Snort fast-alert text consistently lag the Zeek first-packet timestamp. The 57 core alerts lag 222.171–306.318 ms and 29 perimeter DNS alerts lag 101.771–165.074 ms. The same 29 DNS tuples and signature IDs appear at both Snort sensors. Separate clock offsets could account for some disagreement. The perimeter DNS and non-DNS cohorts have distinct offsets, and the offset is far longer than the packet exchange in the anchor examples. This is supporting evidence given the unknown sensor and export clock semantics.
- [environment_or_collection_plausibility] The same `snapd-desktop-integration` vocabulary appears on a broad mix of Linux hosts, including APP-INT-01, LOG-MON-01, FILE-LNX-01, WEB-EXT-01, PROXY-01, and both mail servers. Its concentration is unexpected for these inferred service roles. A common Ubuntu image or retained packages could explain the footprint.

## Evidence For Real

- All 4,582 Zeek DNS, 6,720 HTTP, and 4,300 TLS records join to the same sensor's connection UID and tuple, with application timestamps within their associated transport bounds at the tested tolerance. DNS has NXDOMAIN, SERVFAIL, and REFUSED outcomes. HTTP has proxy authentication and upstream failures. TLS includes resumption and interrupted handshakes. The supplied TLS certificate chains occur on non-resumed TLS 1.2 connections, and their certificate and file references resolve.
- A same-host `TargetLogonId` was available for 419 of 422 Windows 4634 events. Unambiguous pairs retained the account, SID, logon type, and ordering. The 57 FILE-SRV-01 audited handles all have ordered request and close evidence, and 47 include an access record whose requested operation fits the opening access mask. DC-01's 1102 audit-log clear uses `UserData/LogFileCleared` and is followed by a new record-ID sequence.
- The Mac SSH exchanges exhibit coherent actor and target identities, packet-to-auth ordering, and endpoint session closure. For `10.10.1.41:58356 → 10.10.1.42:22`, Zeek sees transport at 14:24:26.771185Z, MAC-MROSS-02 eCAR observes inbound flow at 14:24:27.358Z, and its Unified Log shows SSH acceptance at 14:24:32.785824Z. The subsequent normalized account login and logout carry the same `objectID` and `logon_id`.
- MAC-MROSS-01's temporary-file sequences retain each source inode from creation through close and rename. The rename variants distinguish a new pathname and a replacement. At 17:53:15.749417Z, the source inode is `4398046511107` and the replaced destination inode is `4398046511106`. The eCAR records preserve the normalized file object within each sequence.
- Linux syslog differentiates host roles through visible evidence, including Samba file auditing on FILE-LNX-01, Postfix queues on the mail hosts, and desktop services on Linux workstations. ASA TCP build and teardown records retain the same connection IDs, and the observed pairs' duration fields agree with second-resolution message times within one second.

## Detailed Analysis

### Sampled parser and field checks

I parsed the namespaced XML and line-delimited JSON, checked record shapes, then spot-checked the following 18 records across source families. Times are UTC on November 2, 2026. Hosts are abbreviated before the shared DNS suffix. References are relative to the supplied logs directory.

| Source and record | Field or semantic check |
| --- | --- |
| FILE-SRV-01 Security, 4624 / 273585 at 17:35:24.5916231 | Version 2, successful audit keyword, Type 3, `NtLmSsp` and NTLM V2, source address `::ffff:10.10.1.22`, port 59391, account LUID `0xf86decd`. |
| DC-01 Security, 4634 / 28253134 at 15:51:20.3190943 | Success audit, Type 3, `TargetLogonId=0x55057c0` in the target field. |
| FILE-SRV-01 Security, 5140 / 273586 at 17:35:24.6798030 | Version 1 share access, same account LUID in `SubjectLogonId`, mapped IPv4 source and `IpPort=59391`. |
| FILE-SRV-01 Security, 4656 / 273372 at 17:01:59.2314693 | Version 1 object handle request, `HandleId=0xaecc61bc`, process `0x4`, mask `0x120089`. |
| FILE-SRV-01 Security, 4658 / 273375 at 17:02:06.0037734 | Version 0 closing record, same handle and process. |
| MAIL-FIN-01 Security, 4688 / 1448141 at 15:42:23.5797967 | Version 2, new process `0x10ec`, parent `0x968`, mandatory label `S-1-16-16384`. |
| MAIL-FIN-01 Sysmon, 1 / 781370 at 15:42:23.5200628 | Version 5 process creation, PID 4332 and PPID 2408, exactly the decimal equivalents of the paired 4688. Both GUID fields have canonical grouping. |
| MAIL-FIN-01 Sysmon, 3 / 781491 at 16:08:21.4192994 | Version 5, `Initiated=true`, UDP service tuple with destination port 53 and process PID 2460. |
| DC-01 Sysmon, 10 / 3291371 at 15:57:14.9327428 | Version 3, exact `SourceProcessGUID` and `TargetProcessGUID` names, `GrantedAccess=0x1000`. Its field casing matters to exact-key consumers. |
| WS-DRAMIREZ-01 Sysmon, 22 / 320500 at 15:56:08.2377401 | Version 5, `QueryStatus=0` and `QueryResults=10.10.2.10;` for DC-01. |
| DC-02 Security, 4768 / 25382087 at 15:50:57.2552961 | Version 0, `ServiceName=krbtgt`, success `0x0`, preauthentication `2`, encryption `0x17`. |
| DC-02 Security, 4769 / 25381987 at 15:46:34.6369483 | Version 0, service account `DC-02$` and a SID, success `0x0`, encryption `0x17`, all-zero LogonGuid. |
| DC-01 Security, 1102 / 1 at 18:42:26.1488535 | Level 4 and task 104. The Windows Eventlog namespace encloses the clear subject in `UserData`. Prior record 28261221 predates the clear. |
| `zeek-core/dns.json:205` at 13:22:05.746722 | UID `CvAgSUMXPNAVOStqRw` has a unique same-sensor companion at `conn.json:690`. The `rtt=0.001024` s fits the UDP connection duration and the query tuple. |
| `zeek-core/dhcp.json:1` at 13:00:31.010439 | REQUEST/ACK renewal, lease 7,200 s. The referenced tuple is UDP 68 → 67 with assigned and client IP `10.10.1.41`. |
| MAC-MROSS-01 Endpoint Security, global sequence 112 at 16:02:06.087655 | `version=11`, notification `action_type=1`, `event.exec` with actor `/usr/sbin/sshd` and target `/usr/libexec/sshd-session`. PID stays 49188 and its version moves from 2506222 to 2506224. |
| MAC-MROSS-01 Unified Log, line 2 at 15:42:09.009673 | PID 0 and process image `/kernel`, with AppleSystemPolicy as sender. The message reports a block and names PID 47104 as its subject. |
| MAC-MROSS-02 eCAR inbound flow at 14:24:27.358 | `FLOW/CONNECT` uses epoch milliseconds, numeric endpoint values as strings in `properties`, and `direction=INBOUND`. The row's lack of a PID leaves process attribution unspecified. |

### Windows authentication, process, and object audit

The XML contained 18,020 Security and 11,805 Sysmon events across 10 hosts. The Security events use the Microsoft Security Auditing provider and its success and failure keywords. Sysmon records use the Sysmon provider, informational level, and event-specific version and field shapes. Validation of 31,438 populated SID-like EventData values and 17,542 GUID fields found valid syntactic forms. The Sysmon process hash properties use expected digest lengths for the populated algorithms.

Within a host I keyed Sysmon references by `ProcessGuid`, then checked the reference's PID and image against the visible process start. I found no linked process use more than 3 ms before start or after termination and no child start referencing a visibly terminated parent GUID. Windows Security 4688/4689 joins were scoped to host and PID. Termination-only records remain possible for processes that predate collection. Similarly, a 4634 without an earlier collected 4624 can represent pre-window state. The main successful logon patterns are consistent with Type 5 local service activity, Type 3 NTLM or Kerberos network access, and source-bearing Type 10 remote interactive activity. The DC Kerberos exports use legacy event versions and mostly empty correlation GUIDs. The sample leaves the DC release and patch level unknown. Service tickets can reuse cached TGTs, which limits inferences from the ratio of 4769 to 4768 records.

The Windows eCAR records distinguish an actor PID from the accessed process. In DC-01's PROCESS/OPEN record at epoch milliseconds 1793624655876, PID 2352 is the source and PID 2336 is the target. The row objectID equals target_process_uuid, while source_process_uuid differs. A detector joining objectID directly to the top-level PID would incorrectly collapse those identities.

### Network integrity, timing, and missing references

I indexed 25,036 `conn` records by sensor and UID. DNS, HTTP, and TLS joins had no tuple mismatches, and their application start rows had no interval violations using 1 ms before the connection start and 20 ms after its end as tolerances. HTTP body lengths did not exceed the associated transport payload accounting. I also found 312 matching SMB file rows and 177 matching SMB mappings. The unmatched mapping was otherwise supported by FILE-SRV-01's Security records 273585 and 273586 and `ecar.json:1176`. The Zeek mapping was around 1 hour 24 minutes before the last core connection timestamp. Its occurrence within the collection window and its exact endpoint corroboration make the incomplete transport join especially significant.

The HTTP file check resolved 928 of 931 explicit references in the same sensor's `files.json`:

| Source | Transaction UID | Unresolved response FUID | Status and body |
| --- | --- | --- | --- |
| `zeek-core/http.json:1575` | `CYqfBQzlvhud4ooPmPL` | `F0W8GmZfYEDL6CER5C` | 407, 651 bytes |
| `zeek-dmz/http.json:1123` | `CoVAVAoHJprmZxc0BA` | `Fy7BWvY2lwxT7N4WYU` | 502, 1,029 bytes |
| `zeek-dmz/http.json:2124` | `C8syYMfvpnOU8SHnTd` | `FV9AtOh6UvSyii9AZb` | 503, 29 bytes |

For Snort I joined protocol and tuple to the nearest Zeek connection, using bidirectional lookup and UTC alignment. On the tuple `10.10.3.20:35804 → 10.10.2.11:53`, the core Zeek row begins at 13:22:05.746722Z and lasts 1.024 ms. The paired perimeter and core Snort alerts report 13:22:05.848493Z and 13:22:05.968893Z. Across 29 paired DNS alerts the core median was 117.478 ms later than perimeter, with a range of 74.655 to 173.064 ms. Perimeter TCP alerts, which can depend on a later packet or reassembly, had a median of 253.518 ms after the nearest Zeek connection start. Different paths and clocks may contribute to the spread. I treated this as a cohort-level timestamp artifact given the lack of independent clock calibration.

### macOS endpoint telemetry and export clocks

Both macOS Endpoint Security files consistently declare message version 11 and carry notification action type, event-specific payloads, audit tokens, and per-type and global sequence counters. The observed Mach rate and endpoint CPU metadata are compatible with the exported platform context. The exact macOS release remains unverified. PID and PID version together kept process image, start time, and executable metadata coherent. Apple platform processes often have no team identifier in these data, while signed third-party observations have team identifiers and different validation categories. For SSH the native exec target, unified auth writer, and eCAR session have different roles. For example, the MAC-MROSS-02 exec target becomes `sshd-session` at 14:24:31.838474Z, logs acceptance at 14:24:32.785824Z, and forks before the shell exec at 14:24:32.952836Z. Corresponding eCAR timestamps are offset by subsecond to roughly one-second intervals. The policy log for PID 47104 supplies a policy outcome. I found no same-PID exec record corroborating a launch and treated the native notifications, policy output, and normalized flow records according to their own semantics.

For the clock test I parsed each timestamp into an integer count of microseconds since midnight UTC and subtracted 24 times that count from the logged Mach value. The result was exactly `23823153616344` for all 167 rows on MAC-MROSS-01 and `54866360997576` for all 187 rows on MAC-MROSS-02. All three temp-file save sequences on MAC-MROSS-01 have equal intervals on both sides of the close.

| ES global sequence | UTC start → close → rename | Gap on each side |
| --- | --- | --- |
| 104–106 | 15:40:43.810295 → 15:40:43.933743 → 15:40:44.057191 | 123.448 ms |
| 157–159 | 17:53:15.631033 → 17:53:15.690225 → 17:53:15.749417 | 59.192 ms |
| 167–169 | 18:32:10.350172 → 18:32:10.646728 → 18:32:10.943284 | 296.556 ms |

A common wall-time reconstruction could produce the affine relation. It would still leave the exact midpoints in the Mach deltas unexplained unless the reconstruction also synthesized some event times. This combination suggests authored timing.

### Linux source interpretation

The RFC 5424-style prefix keeps timestamp, hostname, application, and PID separate. APP-INT-01's `unattended-upgr` record at 13:04:47.125361Z names Ubuntu Jammy update origins. That supports a distribution inference for this host. The sample includes coherent SSH session openings and varied source roles. For example, on DB-PROD-01 `syslog.log:153` records accepted SSH at 17:12:46.055866Z inside a Zeek-DB TCP/22 connection starting 17:12:35.812918Z with state `SF`. Desktop-related snap packages appear across many inferred server roles. Examples include WEB-EXT-01 at 13:00:11.019399Z, APP-INT-01 at 13:02:19.264541Z and PROXY-01 at 13:08:02.633463Z. Asset or image information would be needed to distinguish common package provisioning from overly broad activity templates. Ordinary shared `sysstat` scheduling fits centrally deployed cron configuration.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on synthetic-confidence score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS Endpoint Security and Unified Log | 354 native rows across two hosts, three temp-file chains on one host | Strongest signal. Two exports share a precise clock conversion and three saves repeat an exact midpoint. |
| `contract_gap` | Zeek SMB and connection, Windows and eCAR corroboration | One of 178 SMB mappings | Material because the SMB row asserts the UID and exact tuple, while independent host sources establish the connection mid-window. |
| `contract_gap` | Zeek HTTP and file analysis | Three of 931 explicit HTTP file references on two sensors | Material for file and hash pivots. Isolated export omissions remain plausible. |
| `distribution_texture` | Snort and Zeek | 57 core and 29 perimeter UDP DNS alerts, including 29 paired alerts | Supporting timer cohort. Per-sensor clock offsets and capture or export delays constrain interpretation. |
| `environment_or_collection_plausibility` | Linux syslog | Desktop-package messages on multiple service host roles | Low weight. Shared image provisioning could produce the same footprint. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — Windows event shapes, Zeek value types, and event-specific macOS payloads generally support conventional parsing.
- **Temporal patterns:** 6/10 — Most lifecycles appear plausible, with exact midpoint placement and cohort-level alert offsets reducing realism.
- **Cross-source correlation:** 8/10 — Core identity and tuple joins hold at scale. Four explicit Zeek companion references are unresolved.
- **Behavioral realism:** 8/10 — The records preserve distinct session, process, transport, and file behaviors with varied outcomes. Reconstructed file timing limits precision-level realism.
- **Environmental consistency:** 8/10 — Service telemetry broadly fits the inferred roles, with low-weight desktop-package activity across several server roles.

## Recommendations

If this were synthetic, the following changes would improve it.

- Preserve native wall-clock and monotonic timestamp precision for both Mac export families. Vary the time before and after file close independently based on the lifecycle.
- Verify application UID and FUID references against same-sensor connection and file records after filtering. Where collection intentionally removes the companion, document that coverage or preserve an explicit reference status in the export.
- Model Snort alert time from the triggering packet or documented alert-processing time, with explicit clock offsets where needed. Validate on known DNS packet tuples and distinguish packet timestamp from export and processing delay.
- Tie package-specific maintenance messages to a host's software inventory or shared fleet image so server and desktop package evidence reflects the environments represented.
