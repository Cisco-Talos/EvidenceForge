# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 77

## Executive Summary

Windows Security and normalized Linux SSH session IDs increase with wall time at almost exactly the same rate across hosts with different operating systems and workloads. That distribution, a shared lower bound on Windows process-audit delays, and a broken Zeek connection reference outweigh the strong Windows, macOS, and network lifecycle evidence. Most of the records would still be useful for testing SIEM parsers and correlation rules.

## Evidence For Synthetic

- [distribution_texture] Native Windows Security 4624 Type 3 and Type 10 `TargetLogonId` values advance at about 136.5 decimal units per second across different roles. The first-to-last rates were 136.584 on DC-01, 136.550 on DC-02, and 136.506 on FILE-SRV-01. Eight Linux hosts with two or more normalized SSH `USER_SESSION/LOGIN` rows carrying a hex `logon_id` had first-to-last rates of 136.449–136.700. Distinct host offsets with this nearly identical rate across two operating systems suggest a common time-based allocator. Deterministic anonymization could leave a similar trace.
- [distribution_texture] All 914 matched Sysmon 1 and Security 4688 process-start records had Security `System.TimeCreated` later by 35.110–648.839 ms, with a median of 139.357 ms. Every host's minimum was between 35.110 and 43.300 ms. A common collection pipeline could produce a directional lag. The recurring lower bound on native timestamps across different hosts is the indicator.
- [contract_gap] `zeek-core/smb_mapping.json` has an in-window row at 17:35:24.870695 UTC for `CIqj0rYutwWy4bwwBEt`, `10.10.1.22:54232 → 10.10.2.20:445`, with no same-UID or same-tuple connection row among the three supplied sensors. FILE-SRV-01 records 4624, 5140 and 5145 for the client and port between 17:35:24.5913304 and 17:35:25.1326139 UTC. The join breaks despite independent evidence of activity on that transport. Selective export or row loss could explain the single failure.
- [weak_signal] The two TCP/3389 legs around the WS-AJOHNSON-01 disconnect and reconnect lasted 1,644.955557 and 1,644.955296 seconds, a difference of 0.261 ms despite substantially different packet and byte totals. The records have distinct source ports (39728 and 40492) and UIDs (`CXBVrSvnKDbHn0cFUe` and `CHop5N68G4BRSfydth`). This case is compatible with reused duration or centrally controlled timing.
- [weak_signal] The Linux syslog files contain 359 CRON records across ten hosts with byte-identical message bodies. Nine hosts contributed exactly 36, and WEB-EXT-01 contributed 35. Every record falls on minute 5 or minute 6 modulo ten according to the host, from the proxy and mail roles to user endpoints. A common managed job is a credible explanation, so this carries little weight.

## Evidence For Real

- FILE-SRV-01 preserves the SMB sequence from Type 3 logon through share access, detailed access check, handle request, actual access and handle close. At 13:00:05–13:00:09 UTC, Security records 271773–271778 share the appropriate session or handle identifier. The requested mask `0x12019f` and observed `0x2` retain distinct meanings.
- DC-01's Event 1102 uses the Eventlog provider and namespaced `UserData/LogFileCleared`. The Security channel resets its record ID to 1 at 18:42:22.4253834 UTC. The host and logon ID still link an RDP session opened before the clear to its later disconnect and logoff.
- Windows retains distinct Security/Sysmon providers, channel-specific levels and keywords, hex Security process IDs, and decimal Sysmon PIDs. The visible Type 10 logon sources and ports matched successful TCP/3389 sessions. The matching Linux SSH authentications fell within the identified Zeek connection intervals.
- MAC-MROSS-01's version-11 Endpoint Security records preserve PID 29954 across a fork and successive exec transitions, with PID versions 2486906, 2486907 and 2486908 and full audit tokens. The Unified Log's `sshd-session` PID 49188 at 16:02:07.101600 UTC agrees with the nearby native ES actor. Their monotonic clocks advance by approximately 24 MHz between those records.
- Zeek retains distinct TCP outcomes, directional packet counts, data gaps, and resumed TLS sessions. Protocol rows that join by UID retain the corresponding connection tuple and fall within the connection interval at a 1 ms tolerance.

## Detailed Analysis

### Scope and parsing

I analyzed records covering approximately 13:00–19:00 UTC on November 2, 2026. I parsed 17,416 Windows Security events and 11,321 Sysmon events across ten hosts, 22,955 Zeek connections from three sensors, and 37,518 normalized eCAR rows across 23 hosts. The two Mac hosts supplied 330 Endpoint Security messages, five Unified Log records, and 43 extended zsh history entries. All times below are UTC. Log file references use the short form of the host directories, which add `.meridianhcs.local`.

Sysmon file metadata on DC-01 includes 10.0.20348.1, consistent with the Windows Server 2022 family. Kerberos service and directory replication evidence support the controller roles. Linux hosts have RFC 5424-style records from sshd, systemd and other Linux services. The two Mac hosts have separate Unified Log, Endpoint Security, normalized EDR and history formats. The export identifies ES message version 11. The precise macOS build is unverified, so native checks are limited to the observed message shapes and relationships. The eCAR records had integer millisecond timestamps, JSON-object properties, and 37,518 unique, well-formed version-4 record UUIDs. String-valued properties such as ports require conversion for numeric comparisons.

### Representative records

| Source and record | UTC time | Field or relationship checked |
|---|---|---|
| DC-01 Security 5156, #28245268 | 13:00:04.1682257 | Version 1, Level 0, Task 12810, audit-success keyword, inbound direction `%%14592`, UDP protocol 17, and decimal PID 2420. |
| DC-01 Sysmon 3, #3288907 | 13:00:04.2013920 | Version 5, Level 4, Task 3. PID 2420, `dns.exe`, `Initiated=false`, and `10.10.1.31:53640 → 10.10.2.10:53` agree with Security 5156. |
| Zeek core conn, `C5jFqjcRGUGVLVPndu` | 13:00:03.987111 | UDP, `SF`, `Dd`, one packet each way, 58/86 payload bytes and 86/114 IP bytes. The 28-byte differences fit IPv4 and UDP headers. |
| Zeek core DNS, `C5jFqjcRGUGVLVPndu` | 13:00:03.987111 | Numeric A/NOERROR values agree with the labels and IPv4 answer `10.10.2.20`. `rtt=0.000910` s matches the connection duration. |
| FILE-SRV-01 Security 4624, #271773 | 13:00:05.2928161 | Version 2, LogonType 3, `TargetLogonId=0xf647a28` and IPv4-mapped source `::ffff:10.10.1.31` on port 52488. |
| FILE-SRV-01 Security 5140, #271774 | 13:00:05.2965186 | `SubjectLogonId=0xf647a28`, matching client/port, native share syntax, and `AccessMask=0x1`. |
| FILE-SRV-01 Security 5145, #271775 | 13:00:05.9658107 | Same share, session, and client, with a relative target below the share. The share-level decision precedes the filesystem handle request. |
| FILE-SRV-01 Security 4656, #271776 | 13:00:05.9872787 | Version 1, Task 12800 and handle `0x2a4c79b8` with file path and requested access mask. |
| FILE-SRV-01 Security 4663, #271777 | 13:00:06.1459007 | Same handle and session with access mask `0x2` and access code `%%4417`. |
| FILE-SRV-01 Security 4658, #271778 | 13:00:09.7044242 | Same handle, process and session at closure. The handle-close shape omits the object name and access mask. |
| DC-01 Security 4688, #28245919 | 13:15:47.9360844 | Version 2. `NewProcessId=0xd88` names `dfsr.exe`, with `services.exe` as parent and `0x3e7` for the SYSTEM subject. |
| DC-01 Sysmon 1, #3289099 | 13:15:47.7942643 | Same process start has decimal PID 3464, version 5 fields and a provider-native `ProcessGuid`. The join requires hex/decimal conversion. |
| DC-01 Security 4768, #28246045 | 13:17:42.3843574 | Version 0 success, machine account, `krbtgt` with domain RID 502, IPv4-mapped client, `PreAuthType=2`, and AES ticket type `0x11`. |
| DC-01 Security 4769, #28245411 | 13:04:43.3242462 | Version 0 TGS success for a different client, service account, ticket type `0x12` and an all-zero LogonGuid. A cached ticket may predate the capture. |
| DC-01 Security 1102, #1 | 18:42:22.4253834 | Eventlog provider, Level 4, `UserData/LogFileCleared`, SYSTEM SID `S-1-5-18`, and `SubjectLogonId=0x3e7`. |
| APP-INT-01 syslog, sshd PID 3379993 | 13:03:58.472758 | PRI 86 and accepted authentication for `10.10.1.21:39349`. Zeek `CtYr3SFwFjCKBKtQ6p` opened at 13:03:45.192304, and eCAR recorded the corresponding login at 13:03:58.626. |
| MAC-MROSS-01 ES, global sequence 0 | 13:07:32.734331898 | Version 11, notification, fork event 11, parent PID 1 and child PID 29954, with parent token, start time and executable stat data. |
| MAC-MROSS-01 ES, global sequence 1 | 13:07:32.739261183 | Exec event 9 retains PID 29954, advances PID version to 2486907, and identifies `xpcproxy` through the exec target. |
| MAC-MROSS-01 Unified Log, PID 40562 | 13:02:49.143751 | `loginwindow` writer with subsystem `com.apple.loginwindow.logging` and category `Standard`. Includes wall time, `machTimestamp`, boot UUID, and separate sender metadata. |

### Session identity and timestamp distributions

I decoded Windows Security 4624 `TargetLogonId` as hex, restricted the analysis to Type 3 or 10 values above 5000 decimal to omit well-known small IDs, and divided each host's first-to-last ID increment by elapsed time. For Linux I decoded eCAR `logon_id` on `USER_SESSION/LOGIN` rows with `session_type=ssh`, using each host's first and last millisecond timestamps. The selected hosts below agree to within about 0.2%.

| Host and source | Eligible rows | First UTC and ID | Last UTC and ID | Units/sec |
|---|---:|---|---|---:|
| DC-01 Security 4624 | 161 | 13:00:58.354653, `0x53b0c24` | 18:56:54.652332, `0x5678e6d` | 136.584 |
| DC-02 Security 4624 | 166 | 13:04:26.814325, `0xcb71472` | 18:55:13.694212, `0xce2eed9` | 136.550 |
| FILE-SRV-01 Security 4624 | 68 | 13:00:05.292816, `0xf647a28` | 18:54:29.118159, `0xf90c492` | 136.506 |
| APP-INT-01 eCAR SSH | 10 | 13:03:58.626, `0x1516a243` | 18:15:47.431, `0x153d961a` | 136.449 |
| LOG-MON-01 eCAR SSH | 9 | 13:47:07.972, `0x2d4bb1d` | 18:58:23.826, `0x2fba0d8` | 136.496 |
| MAIL-EDGE-01 eCAR SSH | 4 | 15:01:28.383, `0xf28463c` | 18:44:05.158, `0xf441f52` | 136.638 |

The stable rate spans Windows' locally unique logon identifiers and a normalized Linux field. Both can legitimately use serial allocation. The unexpected feature is the rate agreement across independent hosts and source families. The six-hour window limits the inference about longer-term allocation. A SIEM should treat the values as opaque, host-scoped identifiers. ID differences provide no reliable measure of login volume or elapsed time.

For process-start timing I selected the nearest Sysmon 1 record to Security 4688 on the same host, within one second, using converted PID and case-insensitive image path. The 10th and 90th percentiles of Security-minus-Sysmon event time were 53.003 and 367.580 ms. PID/image-matched Security 4689 and Sysmon 5 termination offsets included both signs. A consistently modeled or measured process-start logging latency could explain the observed timing. I found no evidence here that a process ran before it existed.

### Lifecycle joins and limits

- Matching 4624 and 4634 on host, SID and hex logon ID found no reversed matched session or Type disagreement. Two closures lacked a visible opener, which is compatible with the window boundary. Sysmon 3 and 22 records whose ProcessGuid had a visible Sysmon 1 or 5 produced no out-of-order network or DNS observation. I also compared Sysmon parent, source and target GUIDs to the PID, image and native UTC fields when their process creations were present.
- All 14 visible Type 10 login events matched established Zeek TCP/3389 connections by client IP, source port and target. For example, DC-01 logged Type 10 for `0x5480f81` at 14:45:15.6474716, after `CfeoJyuMiJ2Z2VAvIL` opened at 14:45:07.258888. The 4779 disconnect at 14:54:08.9490288 followed the network close by about 180 ms. Logoff followed at 15:06:43.5269776. Transport, disconnect and session end remain distinct stages.
- Of 46 Linux syslog accepted SSH messages, 40 matched a Zeek TCP/22 connection by client IP and port in a five-minute search window and fell within its interval. Six had no observed tuple. The APP-INT-01 case also has the same source port in eCAR.
- Across all examined Zeek JSON protocol records with a direct `uid` field, 13,937 of 13,938 matched a connection on the same sensor, with no four-tuple mismatches or interval violations beyond 1 ms. The orphan SMB mapping has corroboration in FILE-SRV-01 Security records #273368, #273369 and #273370. The missing conn row prevents a direct join from the share to its transport state and volume. The local evidence cannot determine whether the row was dropped during generation, collection or export.
- A TCP byte-accounting comparison across the three sensors found 157 directions where reported payload plus minimum IPv4/TCP headers exceeded observed IP bytes. All occurred on connections reporting capture gaps, and every deficit fit within the recorded `missed_bytes`. Sequence-space payload estimates and observed-packet counters can differ in those cases.
- On MAC-MROSS-01, the ES create, close and rename at 15:40:43.810295383, 15:40:43.933743567 and 15:40:43.953903125 concern the same temporary file and writer, Code PID 32785, before the rename to `review-notes.md`. The Unified Log kernel policy message at 15:42:09.009673 is a distinct observation. Its wording does not establish an authorization outcome for those file operations. I used ES audit tokens and image identity for process joins, normalized eCAR fields for EDR activity, and zsh history as shell-history evidence.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Windows Security and Linux eCAR | Nine Windows hosts with at least two eligible Type 3/10 records and eight Linux hosts with at least two eligible SSH logins | High. Near-linear clock-to-ID growth at a shared rate spans unrelated roles and OS families. |
| `distribution_texture` | Windows Security and Sysmon | 914 process starts across ten hosts | Moderate. Native timestamps have a shared lag floor, with different behavior for process exits. |
| `contract_gap` | Zeek SMB and Windows Security | One confirmed mid-window tuple and UID | Low. The UID join fails where the endpoint establishes the same SMB activity. |
| `weak_signal` | Zeek TCP and Windows Security | Two RDP transport legs between the same hosts | Low. Durations agree within 0.261 ms despite distinct byte and packet volumes. |
| `weak_signal` | Linux syslog | 359 CRON messages across ten hosts | Low. Exact payload reuse and two schedule phases are also compatible with a centrally deployed job. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows envelopes and identifiers, ES fields, and Zeek records preserve source-specific representations.
- **Temporal patterns:** 5 — Session-ID rates and the Windows process-start lag floor recur across hosts and roles.
- **Cross-source correlation:** 9 — Windows, Linux, Mac and Zeek records retain usable causal joins, with one confirmed SMB reference gap.
- **Behavioral realism:** 7 — Remote sessions and file operations preserve individual lifecycle stages. The near-identical RDP durations and CRON reuse reduce variation.
- **Environmental consistency:** 8 — Role-specific audit and protocol evidence is broadly coherent, with unusually similar CRON behavior across workstations and servers.

## Recommendations

- If synthetic, derive Windows logon IDs from a host- and boot-scoped allocation model whose increments follow local activity. Give normalized Linux SSH session IDs an independent allocation model and preserve each ID across the session lifecycle.
- Calibrate native event times and ingestion times separately from representative Windows captures. Compare the lower tail, median and upper tail across host roles, and retain the distinct timing behavior of process starts and exits.
- Validate direct Zeek protocol references against the exported connection records after retention and filtering. Preserve the parent when the collection profile promises same-sensor correlation, or document the collection condition that led to the missing parent.
- Measure RDP reconnect durations independently from the initial session unless a timeout policy governs both legs. Model scheduled jobs per applicable host group and retain duplicated messages where a shared deployment accounts for them.
