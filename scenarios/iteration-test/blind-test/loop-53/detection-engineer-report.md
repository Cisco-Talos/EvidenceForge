# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic
**Verdict Confidence:** 76
**Synthetic-Confidence Score:** 67

## Executive Summary

Most records would be usable in a SIEM, with credible Windows provider fields, Linux authentication messages, Zeek joins, and macOS process identities. The clearest synthetic indicator is an hourly concentration of Linux SSH closes across eight servers, even when the sessions opened at very different times. A recurring Windows process-access pattern and one unresolved Zeek SMB reference also lower confidence in the collection's authenticity.

## Evidence For Synthetic

- [distribution_texture] **Linux SSH closes cluster at the hour.** In the eight Linux server `syslog.log` exports with SSH activity, I paired each `pam_unix(sshd:session): session closed` with an earlier successful SSH authentication on the same host, sshd PID, and account. Of 46 pairs, 22 (48%) ended in the first two minutes of the hour, across five successive interior hour boundaries. At 16:00–16:01 UTC six sessions ended on six servers. On APP-INT-01, SSH PIDs `3379505` and `3393286` authenticated at 13:02:22.661808 and 13:41:53.446320, then closed at 14:00:43.612596 and 14:00:58.738977, respectively. The different session ages and recurring wall-clock concentration would affect the baseline used for time-of-day or session-duration detections. A shared cutoff policy is possible, but ordinary per-session timeouts would not explain that distribution on their own.
- [contract_gap] **The nearest Sysmon process-access row often has insufficient rights to explain its paired remote thread.** All eight Event 8 rows have an adjacent Event 10 row for the same source and target process GUIDs within 4–167 ms by payload `UtcTime`. Seven of those Event 10 rows report `GrantedAccess=0x1010` (limited query plus VM read, with no thread-create right). For example, DC-01 records `3290589` and `3290590` describe WmiPrvSE and svchost in the same 79 ms window. MAIL-FIN-01 records `781169` and `781170` show the same rights and source/target image pair at a 163 ms separation. A previously opened or duplicated handle could support the thread. The repeated pattern still matters to rules that join Event 8 to the nearest access record by both process GUIDs and treat that access as the causal one.
- [contract_gap] **One Zeek SMB mapping refers to a connection that the same sensor export does not contain.** Core `smb_mapping.json` line 95 at 17:35:24.870253 UTC has UID `CA85o9gpoNb3K428f8`, tuple `10.10.1.22:33957 → 10.10.2.20:445`, and share `\\FILE-SRV-01\ClinicalExports`. Neither the UID nor the tuple resolves in core `conn.json`. The other 139 core mapping rows join by UID, so this is a concrete break in a usable same-sensor reference. A selective export or dropped row could cause it in production, so I gave the isolated case limited weight.

## Evidence For Real

- Windows Security and Sysmon preserve distinct native field names and timestamp conventions. On DC-01, Security 4688 record `28245303` describes WmiPrvSE with hex `NewProcessId=0xdec`; Sysmon Event 1 record `3288914` identifies the same image and decimal PID `3564`. The Sysmon payload time is `13:01:11.875`, its XML envelope time is `13:01:11.8755431Z`, and the Security event was recorded at `13:01:12.1022441Z`. Across 10 Sysmon exports, GUID-based joins with visible starts and exits showed no process use outside those lifetimes beyond 1 ms. The events also preserve the different `SourceProcessGuid` and `SourceProcessGUID` spellings for IDs 8 and 10, respectively.
- Session identities work for actual hunts. DC-01 Security records `28245408` and `28245420` agree on the machine SID, Type 3, and `TargetLogonId=0x53b76ca` in the right order. On WS-AJOHNSON-01, Type 10 session `0x26fcbb3` has a disconnect at 16:21:09.3964706, a reconnect at 16:45:04.4543456, and another disconnect at 17:04:50.0616931. The reconnect explains the second disconnect under the same logon ID.
- Zeek protocol and file references support real detector joins. Core TLS UID `CjpD390TBx5fSDGtkpm` links the TCP interval to certificate FUID `FkD1T5mNMvPMDpMbs0`; the file and X.509 records agree on the SHA-1 value. I checked 23,841 connection rows across three sensors and found no repeated connection UID within a sensor. The sampled DB SSH connection has distinct core and DB UIDs and start times for the same tuple, as expected for distinct observation points.
- MAC-MROSS-01 ES lines 1–2 distinguish the launchd actor from its child, then preserve the child's numerical PID across its first exec and change PID version. On both Macs, native Unified Log SSH authentication follows the corresponding ES exec and normalized inbound eCAR flow for the right connection. The two sources preserve distinct wall-clock precision and observations.
- The visible Linux key-authentication sample includes RSA and ECDSA keys formatted as canonical 32-byte SHA-256 fingerprints, with a stable fingerprint for the same user's key across servers. The macOS Unified Log sample adds ED25519. Linux, macOS, and RDP session lifetimes include evidence for different authentication mechanisms and durations.

## Detailed Analysis

I used provider/channel, host, and record ID for Windows audit samples. For process joins I used the host and Sysmon GUID, and for Zeek protocol joins I used the sensor and UID, then checked the four-tuple and the connection interval. I read native macOS ES, Unified Log, and normalized eCAR separately. Time examples are UTC on 2026-11-02. File paths below identify the supplied logs. Windows host directory names end in `.meridianhcs.local`.

### Representative record checks

| Source and record | Field and detection check |
| --- | --- |
| DC-01 Security 4624 `28245408` | Version 2, Level 0, Task 12544, Opcode 0, audit-success Keywords `0x8020000000000000`. Type 3 with Kerberos, an IPv4-mapped source IP, a domain machine-account SID, and hex target LogonID. The all-zero LogonGUID is permissible. |
| DC-01 Security 4634 `28245420` | Version 0 and Task 12545. Target SID, account, Type 3, and `0x53b76ca` agree with the 4624 24.203 seconds earlier. |
| DC-01 Security 4768 `28246922` | Version 0 shape. `ServiceName=krbtgt`, service RID 502, `PreAuthType=2`, AES128 ticket type `0x11`, status `0x0`, and an IPv4-mapped client address. |
| DC-01 Security 4769 `28245294` | Version 0 TGS shape with realm-qualified client, machine service account, ticket options, and separate result status. A TGS may use a pre-existing TGT. |
| DC-01 Security 4771 `28253313` | Version 0 and audit-failure Keywords `0x8010000000000000`. Pre-authentication type `2`, failure status `0x18`, and source `::ffff:10.10.1.99`. |
| DC-01 Security 5156 `28245269` | Version 1, decimal PID `2376`, NT device path, outbound direction `%%14593`, IPv4 layer 48, and UDP protocol `17` for destination port 514. The matching Sysmon Event 3 uses `Protocol=udp` and `Initiated=true`. |
| DC-01 Security 4688 `28245303` | Version 2, distinct creating PID `0x924` and created PID `0xdec`, NT-style executable path, token-elevation resource ID, and system-integrity SID `S-1-16-16384`. |
| DC-01 Security 1102 `1` | Microsoft-Windows-Eventlog provider. The clearing user's fields reside in the namespaced `UserData/LogFileCleared` payload, with the Security record-ID sequence restarting at this event. |
| FILE-SRV-01 Security 4656 `271776` | Handle `0xc2f92927`, PID `0x4`, and `SubjectLogonId=0xf647a28` agree with access and close records `271777` and `271778`. The `0x2` operation on the handle follows the request for `0x12019f`. |
| DC-01 Sysmon Event 1 `3288914` | Version 5, Level 4, Task 1, and correct separation of `ProcessGuid` and `ParentProcessGuid`; the sampled hashes use the expected hexadecimal widths. |
| DC-01 Sysmon Event 8 `3290590` | Version 2 with separate actor/target process GUIDs and `NewThreadId=13340`; the closest Event 10 only shows read/query rights. |
| DC-01 Sysmon Event 10 `3290589` | Version 3, uppercase `GUID` suffix on actor and target field names, hex access mask `0x1010`, and separate call-trace field. |
| Core Zeek DNS line 1 | SRV `qtype=33`, DNS transaction ID, two answers and two TTLs. UID `CjSGZKQ67xJaeVnCUfu` agrees with conn line 1 on flow and UDP transport. |
| Core Zeek HTTP line 1 | CONNECT authority in `uri`, status 200, body lengths zero, and numeric ports. UID `CRfD0B5JpOiQq9B0ZE` points to the proxy TCP connection. |
| Core Zeek SSL line 1 | TLSv12 cipher name and certificate FUID `FkD1T5mNMvPMDpMbs0`; matching files line 1 reports the responder as sender and 1,253 seen/total bytes, and X.509 line 1 uses the same FUID in `id`. |
| DB-PROD-01 Linux syslog line 69 | RFC 5424 priority `<86>`, six-digit wall-clock precision, `sshd` PID `1383358`, and successful RSA authentication for source port `63053`. The opening transport is visible at 14:13:11.167960 in core Zeek, before the 14:13:21.988290 authentication. |
| MAC-MROSS-01 ES line 2 | Message `version=11`, notification Event 9, `event.exec.target` nested separately from the actor. PID `29954` changes from PID version `2486919` to `2486920`, keeping its process start time. |
| MAC-MROSS-01 ES line 69 | Notification Event 12 has `event.close.target` and `modified=true`, for the same path created at line 68. The close observation records a file change. |
| MAC-MROSS-01 Unified Log line 2 | PID 0 and `processImagePath=/kernel` identify the writer. AppleSystemPolicy is the sender image. PID `47104` occurs in the message text as the process under discussion and has no matched execution in the supplied ES/eCAR observations. |
| MAC-MROSS-01 eCAR line 489 | Millisecond-timestamped inbound `FLOW/CONNECT` for `10.10.1.42:63944 → 10.10.1.41:22`; it precedes the distinct normalized `USER_SESSION/LOGIN` at line 505. |

### Windows correlation and field typing

On WS-EBROOKS-01, Security Type 2 logon `949139` begins at 13:07:20.6141967 without a remote IP. Its target logon ID `0xa3fcf68` appears as the target in 4688 `949140` at 13:07:20.9086670. In that 4688 the creator is SYSTEM and the target user is the interactive account. Sysmon Event 1 for the same userinit process has decimal PID `4044`, parent PID `4028`, and terminal session 2. That relationship tests a detection engine's ability to distinguish the creating subject from the new process's target token.

The Security 4634 rows with visible counterparts in 4624 matched on prior time, target SID, account, and logon type. Windows keeps Type 2 interactive, Type 3 network, Type 5 service, Type 7 unlock, Type 9 NewCredentials, and Type 10 remote-interactive semantics distinct. For example, WS-AJOHNSON-01 Security `131012` retains the local user identity while putting the alternate identity in `TargetOutboundUserName`. Thirteen Type 10 records matched the source address and source port of a successful Zeek TCP/3389 interval. All authentication records fell inside those intervals, 6.646 to 9.786 seconds after the observed opens. I did not infer a separate network logon for local interactive activity or require every TGS to have a new in-window TGT.

For Sysmon, the `UtcTime` payload and seven-digit XML envelope are distinct. Event 1 envelope latency ranged from approximately 0.2 to 81 ms. I checked visible process creation against Sysmon Event 5 termination and observed uses in network, module-load, DNS, registry, child-create, and both actor and target roles in process-access and remote-thread rows. I did not treat pre-window parent identities or an absent terminal event for live processes as defects.

### Network parsing and collection boundaries

The protocol join sweep covered DNS, HTTP, TLS, SMB mapping and file activity where present, and SMTP, checking both tuple and time. The one unresolved SMB mapping was the only absent connection in that sweep. The joined records had no tuple disagreements or protocol timestamps more than 5 ms outside their recorded connection intervals. The joined HTTP sample correctly distinguishes CONNECT from an application request carrying a response body. The joined TLS certificates have consistent FUID references.

I also paired 10,023 Cisco ASA TCP/UDP built and teardown messages by connection ID. All paired elapsed durations were within two seconds of their displayed duration. As an edge example, `fw-perimeter/cisco_asa.log` lines 1–2 describe connection `1681558`, its inbound NAT mapping, and a zero-byte SYN timeout 30 seconds later. A connection build record by itself did not establish an application session.

### Linux and macOS lifecycle timing

The SSH close histogram was based only on matching in-window authentication and close events. Unmatched close messages were excluded. The boundary peak persists at 14:00, 15:00, 16:00, 17:00, and 18:00, with 5, 4, 6, 3 and 4 pairs in the first two minutes, respectively. At 16:00:24–16:01:04, the six closing sessions were on MAIL-EDGE-01, LOG-MON-01, DB-PROD-01, WEB-EXT-01, MAIL-CLIN-01, and PROXY-01. Comparing time stamps within each tuple also shows valid transport-before-auth ordering. For DB-PROD-01, both Zeek sensors time the TCP open about 11 seconds before accepted authentication. I treated the precise ten-minute cadence of the visible `sysstat` cron job as normal scheduled work.

For MAC-MROSS-01, core Zeek UID `CE24N6RHLxB6L2ip4z` opens at 16:02:00.181769, eCAR line 489 records the inbound FLOW at 16:02:02.126, ES line 104 records the exec into `sshd-session` for PID `49188` at 16:02:05.324230952, Unified Log line 3 observes acceptance at 16:02:08.566504, and eCAR line 505 observes session login at 16:02:10.322. On MAC-MROSS-02, core UID `CMpBIF5TXpAordeenzf` opens at 14:24:24.203715, eCAR line 169 observes the inbound flow at 14:24:25.220, ES line 52 observes the SSH server exec for PID `210` at 14:24:29.326957570, and Unified Log line 2 records accepted auth at 14:24:36.538885. The PID/thread references on the Unified entries agree with the actors visible in ES.

Both ES exports declare message version 11. The sampled execs identify ARM64 and carry distinct audit, effective UID, PID-version, code-signing, and executable stat values. The five Unified Log rows show writer and sender identities and microsecond timestamps with UTC offsets. The exact macOS product build and eslogger exporter build were unavailable in the observed values, so I did not score unfamiliar version-specific optional fields. In particular, the policy message's writer PID 0, sender AppleSystemPolicy, and embedded candidate PID carry different roles. It has no observed child execution to credit. Native ES file creates, modified closes, and renames capture separate observations. I did not infer activation or successful execution from a path write or from `action_type=1`.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | Linux PAM/sshd syslog | 22 of 46 in-window pairs across eight hosts and five consecutive interior hour boundaries | Main driver. The close histogram clusters by wall clock across roles and accounts despite widely different session ages. |
| `contract_gap` | Windows Sysmon Events 8 and 10 | Seven of eight remote-thread notifications, spanning three of the four reporting hosts, have a nearest same-pair access with mask `0x1010` | Moderate. Repeated proximal joins imply a misleading causal access, while filtering or previously held rights could explain individual pairs. |
| `contract_gap` | Zeek core SMB mapping and connection | One of 140 mapping records has an unresolved UID and tuple | Small. The feature-level join fails for one record, with selective export or observation loss plausible. |

## Realism Score by Category

- **Field format accuracy:** 9 — XML provider shapes, payload casing, fingerprint encodings, typed Zeek fields, and sampled macOS actor/target shapes are credible.
- **Temporal patterns:** 7 — Source precision and event order are generally plausible, with the hourly Linux SSH close concentration a notable exception.
- **Cross-source correlation:** 9 — Most tested identity, tuple, and ordering contracts hold. One SMB mapping loses its connection, and adjacent Windows access events need cautious interpretation.
- **Behavioral realism:** 7 — Session mechanisms and lifetimes vary, but repeated wall-clock close phases and read-only access near remote-thread events affect hunt baselines.
- **Environmental consistency:** 8 — The supplied host roles, source families, native paths, and collection boundaries are mostly credible; a common SSH cutoff could explain the shared timing if present in production.

## Recommendations

- If this were synthetic, test Linux SSH closes conditioned on their previous authentication times and host roles. Retain a sharp wall-clock peak where a modeled policy or terminal lifecycle explains it. A regression check on the first two minutes of interior hours would catch the current cross-host concentration.
- If this were synthetic, align Sysmon access masks and timing with the process-handle relationship being represented. Where the adjacent read/query access is independent of a remote-thread event, give the pair source behavior that does not imply the read access supplied the thread-create right.
- If this were synthetic, check every emitted SMB mapping UID against the matching connection export for that sensor, including intentionally filtered or dropped companions. Retaining the connection for the line 95 mapping or modeling its export loss consistently would make the join behavior more useful for detection testing.
