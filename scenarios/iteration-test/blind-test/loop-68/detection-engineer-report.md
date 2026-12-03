# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 72  
**Synthetic-Confidence Score:** 65

## Executive Summary

Most of the dataset behaved as usable telemetry in parser and correlation tests across Windows, Linux, macOS, and the network sensors. The strongest sign of synthesis was a repeatable protocol classification gap on all six public TCP/8080 flows associated with Snort HTTP CONNECT alerts. A shared software activity pattern across Linux server roles and a narrow RDP authentication timing range added weight, although collection policy, a common system image, and a standardized client fleet remain plausible explanations.

## Evidence For Synthetic

- [contract_gap] All six successful public TCP/8080 flows tied to Snort signature `1:2000560:10` carry payload in both directions, have `missed_bytes=0`, and have neither a Zeek `service` classification nor a corresponding `http.json` row. For example, at `2026-11-02 15:13:53.231977` the perimeter alert labels `10.10.3.10:36297 → 34.104.94.53:8080` as an HTTP CONNECT tunnel attempt. Zeek DMZ UID `CCyBJBj4NJqpFi1Gf` has 144 originator bytes, 602 responder bytes and `conn_state=SF`. The same sensors identify internal TCP/8080 CONNECT traffic routinely. A Snort header or content match can fire on a request that Zeek declines to parse, and destination-based analyzer configuration is possible. The repeatable split still makes a detector that requires both the alert and the protocol row lose this entire observable class.
- [environment_or_collection_plausibility] The same `snapd` activity vocabulary spans an integration server, a Samba file server, a log monitor, both Linux mail servers, an explicit proxy, and a public-facing web host. Each of those seven hosts records work for `snapd-desktop-integration` and all seven also mention work for `lxd` and `microk8s`. Examples of desktop integration records include `FILE-LNX-01` at `13:00:01.647292Z`, `WEB-EXT-01` at `13:12:54.259641Z`, and `PROXY-01` at `14:24:01.400170Z`. This package combination is possible on a shared Linux image. Its repeated presence across distinct infrastructure roles is a moderate signal of a common activity pool.
- [distribution_texture] All 15 Security 4624 Type 10 logons join to successful Zeek TCP/3389 flows by client IP and port, with only 7.054–9.966 seconds between sensor open and Windows audit time. The band spans the two domain controllers, file and mail servers, and the Windows workstation reached by the Linux laptop. For example, the DC-01 logon at `13:43:33.9967717Z` follows Zeek UID `Cg7YZbVl4hAPZfiMId` by 8.060 seconds, while workstation record `130540` follows UID `CyOlnD4f6hZNWx42Ny` by 7.054 seconds. The small sample and shared authentication environment make this a weak contributor. The timing distribution, independent of join coverage, is the evidence.

## Evidence For Real

- Windows audit records retain usable native distinctions. Security 4624 v2 has hex logon identifiers, mapped IPv4 when a remote address is present, and appropriate logon-type-specific fields. Security 4771 uses failure-audit keywords and Kerberos status `0x18`. Security 1102 uses the Eventlog provider and namespaced `UserData/LogFileCleared` with subject identity. On DC-01 its record number resets to 1 and subsequent Security rows are numbered 2 and 3.
- Host-local lifecycle joins withstand checks that preserve identity and time. Of 371 Windows 4634 logoffs, 366 match a 4624 on the same host with the same logon ID, account and logon type in chronological order. In the Sysmon export, all visible references to a process GUID with an observed create or terminate stayed within the corresponding visible lifetime. The Linux SSH example below likewise maintains the transport, authentication, and PAM stages.
- The network data preserves protocol-specific accounting. For the firewall TCP connection `1681560`, Zeek DMZ reports an originator reset on the same private tuple and the two IP-byte counters sum to the ASA teardown’s 5,711 bytes. Across 129 Zeek HTTP GET/OCSP response joins, locally decoding the URL produced issuer-name hash, issuer-key hash, and certificate serial values that matched the response fields in every pair.
- The native macOS data preserves distinctions that are meaningful to a detector. ES fork and exec use separate actor and child or target identities, exec can retain the PID and advance the audit token’s PID version, and a file’s device and inode persist across a close and rename. Unified Log associates SSH acceptance with the process image and PID seen in the ES execution chain.

## Detailed Analysis

### Record-level inspection

The inspected window centers on 13:00–19:00 UTC on 2026-11-02. Paths below are relative to the supplied logs directory and host names are shortened for readability. The table documents 19 representative record checks in UTC. XML field names and namespaces, JSON field types, source-specific timestamps, identifiers, and paired records were parsed locally.

| Source and record | Fields inspected and result |
| --- | --- |
| DC-01 Security 5156, record `28245303`, `13:01:12.9178629Z` | v1, Level 0, Task 12810, Opcode 0, success keywords. Decimal ports `58723 → 88`, NT device-path LSASS image, inbound `%%14592`. |
| DC-01 Security 4769, record `28245304`, `13:01:12.9245041Z` | v0, Task 14337, success keywords, `Status=0x0`, AES ticket type `0x12`, mapped client IP, same source port and a 6.64 ms lead from WFP authorization to the KDC audit. |
| DC-01 Security 4624, record `28245543`, `13:07:47.7032926Z` | v2, Task 12544, success keywords. Type 3 account `FILE-SRV-01$`, logon ID `0x6d054ad`, source `10.10.2.20:53555` after mapped IPv4 normalization. |
| DC-01 Security 4634, record `28245546`, `13:07:52.9902169Z` | v0, Task 12545. Same user SID, account, Type 3 and logon ID, 5.287 seconds after 4624. |
| DC-02 Security 4625, record `25382726`, `16:25:15.0978142Z` | v0, Level 0, Task 12544, failure keywords `0x8010000000000000`. Network NTLM Type 3, `Status=0xc000006d`, `SubStatus=0xc0000072`. |
| DC-01 Security 4771, record `28253199`, `15:58:31.6563969Z` | v0, Task 14339. `ServiceName=krbtgt`, `PreAuthType=2`, `Status=0x18`, `IpAddress=::ffff:10.10.1.99`. The Kerberos parser can distinguish this from NTLM failure. |
| DC-01 Security 1102, record `1`, `18:42:20.7315712Z` | v0, Level 4, Task 104, Eventlog provider GUID, separate `LogFileCleared` namespace with `SubjectUserSid=S-1-5-18`, `SubjectLogonId=0x3e7`. An EventData-only extractor would miss the subject. |
| DC-01 Sysmon 1, record `3288934`, `13:02:31.7841223Z` | v5, Level 4, Task 1, Opcode 0. Payload UTC to milliseconds, decimal PID 3484, `conhost.exe` image, parent PID 2252 and a separately formatted parent GUID, Windows Server build family 20348. |
| DC-01 Sysmon 3, record `3288908`, `13:00:02.6908140Z` | v5, Level 4, Task 3. `dns.exe`, inbound `Initiated=false`, UDP client port 59968, IPv4 destination port 53, matching the DNS flow below. |
| DC-01 Sysmon 10, record `3288910`, `13:00:30.0954080Z` | v3, Level 4, Task 10. Source PID 2424 and thread ID 9016, target PID 2524, source and target GUIDs and users, hex granted access and module-offset call trace. |
| FILE-LNX-01 syslog, `13:00:10.037135Z` | RFC 5424-style prefix `<86>1`, PID 2768871 and public-key acceptance from `10.10.1.32:50457`. The record follows a connection message under the same PID. |
| FILE-LNX-01 eCAR, UUID `8e224e99-f5f1-4f85-930b-8588730ee78c`, `13:00:10.736Z` | Integer `timestamp_ms`, `USER_SESSION/LOGIN`, `session_type=ssh`, matching client IP and port. The endpoint flow appeared at `13:00:04.096Z`, after Zeek opened the same TCP/22 tuple at `13:00:02.471113Z`. |
| Zeek DMZ `conn.json`, UID `CS0G27GG1tqk1rmnSC`, `13:00:02.357235Z` | UDP `10.10.3.20:59968 → 10.10.2.10:53`, `history=Dd`, one packet each way, 28 bytes of IPv4/UDP overhead per direction. |
| Zeek DMZ `dns.json`, same UID and time | Transaction ID 6927, integer qtype and rcode, boolean flags, A answer and matched TTL array, RTT 1.145 ms within the flow. |
| Zeek core `http.json`, UID `ClIO0u1jBhIuv6FyZ0`, `13:01:02.171077Z` | HTTP 1.1 GET, status 200, response FUID `FDgjBvdFwn8V8cXv05` and OCSP response MIME type. The decoded URL contains the response’s certificate identifier. |
| Zeek core `ocsp.json`, FUID `FDgjBvdFwn8V8cXv05`, `13:01:02.213646Z` | SHA-1 issuer hashes, serial `2A9B319C1EAC30EBEAE02F06ACC689E070BC`, `certStatus=good`, ordered update times. |
| MAC-MROSS-01 native ES `fork`, line 1, `13:07:32.842963287Z` | Message version 11, event type 11, notify action. Launchd actor PID 1, PID version 2, child PID 29954 and PID version 2486906, distinct parent audit token and a child start time consistent with the event. |
| MAC-MROSS-01 native ES `exec`, line 2, `13:07:32.847217241Z` | Event type 9, notify action. Actor PID 29954 describes the previous image, target PID 29954 has version 2486907 and executable `/usr/libexec/xpcproxy`, with the same process start time. |
| MAC-MROSS-01 Unified Log, line 3, `16:02:06.477324Z` | UTC wall time with microseconds, Mach timestamp and boot UUID, writer PID 49188 and sender image `/usr/libexec/sshd-session`, same source tuple as the SSH authentication message. The matching ES execution is at `16:02:05.545309841Z`. |

### Windows, identity and time

I parsed Security and Sysmon XML from 10 hosts using the Windows event namespace and joined by host before comparing IDs. Five 4634 logoffs lacked a matching in-window 4624. A pre-window session or a collection gap can explain those cases. The checks found zero matched logoffs preceding their selected logon or changing the account, SID, or logon type. The 914 Sysmon Event 1 process creates provided process GUID anchors. No nonzero GUID mapped to conflicting PID/image pairs or showed a visible reference before creation or after termination. Among 43 FILE-SRV-01 audited file handles grouped by handle, logon ID and process, 36 showed 4656 → 4663 → 4658 and seven showed a handle request followed by close, a plausible outcome for an unused audited access right.

Several Windows/Zeek comparisons benefit from calibrating the sources. On WS-AJOHNSON-01, 4625 record `130529` shows a failed network logon at `16:00:27.7593340Z`, before the matched Zeek timestamp on its face. The same host’s WFP record `130528` authorized that exact inbound port-445 tuple at `16:00:27.7309347Z`, 28.4 ms before the logon audit. Across the two DCs, all 2,087 TGS audits matched a same-host WFP authorization on the client tuple and port 88, and all followed that authorization. Typical endpoint–sensor offsets differed by host. A 4769 also cannot be assigned a fresh TGT merely by searching for the nearest prior 4768, since an existing TGT can be reused.

### Network protocol and volume checks

I indexed all 22,192 connection rows by sensor and UID. Among 13,302 UID-bearing DNS, HTTP, SSL, SMB and SMTP records, 13,301 matched a connection on the same sensor. No matched row changed the four address/port fields or fell outside the visible transport interval at a two-microsecond tolerance. I checked lower bounds on observed IP bytes and on UDP DNS question wire length and found no undersized records in those tests. I also joined representative proxy and firewall rows. The `drive.google.com:443` proxy CONNECT at `13:00:47` reports 343 outbound control bytes and 4,794 outbound tunnel bytes, plus 208 inbound control and 42,417 inbound tunnel bytes. Both directional sums match the corresponding Zeek core flow UID `C9uVzcQG4Tsvm0s6UEj`. Snort curl alerts also have matching Zeek HTTP user agents, such as UID `CxMC8Am47kAbipsLAn9` at `14:14:11`.

The unmatched SMB mapping and the unclassified public CONNECT class have different implications. One orphan is compatible with ordinary observation loss. The public CONNECT group is differentiated by application label, destination scope, and consistent two-way payload with zero reported missing bytes. The detector-visible issue is the systematic loss of request semantics for that group. The supplied logs do not show the sensor analyzer policy or full payload, so I treat this as a moderate contract gap.

### macOS and Linux source semantics

I parsed 347 native ES notifications and five Unified Log exports across the two Macs and checked native sources separately from eCAR and shell history. ES lifecycle checks keyed to `(pid,pidversion)` found no event after the same identity’s observed exit and no process start later than the observed event. On MAC-MROSS-01 at `15:40:43.933743567Z`, ES reports a modified close on a temporary file, inode `4398046511704`, size 2,012 bytes. Its rename at `15:40:43.953903125Z` identifies that inode as the source and describes a new-path destination. A later close observes the same inode under the destination path. ES declared message version 11, while the supplied process and log records support a recent Apple Silicon platform. They leave the exact OS release uncertain, so I avoided build-specific schema deductions. The Unified Log policy message for MeetingAssist at `15:42:09.009673Z` names PID 47104 and the app path. I found no corresponding execution from that identity in the supplied process exports, so the policy message supplies no visible lifecycle contradiction.

The Linux audit examples preserve different layers of the same SSH session. On FILE-LNX-01 the Zeek open precedes both endpoint flow registration and the authpriv acceptance, with the exact client port tying the rows together. In the Linux fleet, the `sysstat` CRON records keep a 10-minute recurrence and split into minute phases 05 and 06. All 360 timestamps are within 0.040–0.352 seconds after the minute. A shared and staggered timer accounts for that regularity. The cross-role snap package activity contributed to the score because the messages independently identify those packages on systems performing distinct server functions.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on the score |
| --- | --- | --- | --- |
| `contract_gap` | Snort and Zeek HTTP/conn | All six successful public TCP/8080 tuples with signature `1:2000560:10`, spanning core and perimeter | Largest contributor. A detector joining the Snort signature to the Zeek HTTP record loses every example in the class despite captured payload in both directions. Analyzer policy and signature specificity constrain the inference. |
| `environment_or_collection_plausibility` | Linux syslog, snap activity | Seven hosts spanning public web, proxy, mail, integration, file and monitoring roles | Moderate contributor. Shared task messages identify the same desktop integration, container and Kubernetes snap names across different roles. A standard image could account for the overlap. |
| `distribution_texture` | Windows Security and Zeek RDP | 15 Type 10 events across five Windows targets | Small contributor. The 2.912-second span of connection-to-auth deltas is narrow across separate endpoints and client contexts. Sample size and shared infrastructure limit the signal. |

## Realism Score by Category

- **Field format accuracy:** 9 — Reviewed XML fields, protocol JSON types and native ES identities were structurally usable.
- **Temporal patterns:** 8 — SSH, Windows local audit and ES lifecycles retain plausible order and precision. RDP connect-to-auth intervals are comparatively compressed.
- **Cross-source correlation:** 8 — Windows session IDs, proxy accounting, Zeek UIDs and OCSP fields support independent joins. The public CONNECT class has an application-level gap.
- **Behavioral realism:** 8 — Flows include varied durations and outcomes, including resets, unmatched records and long-lived sessions. RDP authentication timing has a narrow observed range.
- **Environmental consistency:** 7 — Platform and role evidence generally agrees across sources. The same snap activity vocabulary across specialized Linux servers weakens role differentiation.

## Recommendations

- If this were synthetic, make Zeek’s classification of public TCP/8080 consistent with the modeled application traffic. Emit the parsed CONNECT transaction for a fully observable HTTP request. If Snort is intended to fire on an incomplete or malformed request, give the matching flow and analyzer state source-visible evidence of that condition.
- If this were synthetic, tie snapd task records to software inventories by host role. Retain desktop integration activity on servers where the scenario establishes that package and model workloads specific to each server elsewhere.
- If this were synthetic, derive RDP connection-to-auth time from authentication and client phases, with variation by host, authentication method and session context. Keep the demonstrated transport-before-auth relationship.
