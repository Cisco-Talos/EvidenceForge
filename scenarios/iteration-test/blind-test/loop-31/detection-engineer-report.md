# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic
**Verdict Confidence:** 93
**Synthetic-Confidence Score:** 83

## Executive Summary

The dataset is convincing enough to exercise native-format parsers and most endpoint and network joins, but two independent source families contain artifacts that would alter detection results. Windows marks every observed wrong-password NTLM validation as an audit success, and all 326 macOS clock readings reduce to wall time rounded to microseconds with two host origins exactly on the hour. An export pipeline could account for some of these findings, which limits certainty about provenance from the files alone.

## Evidence For Synthetic

- [hard_contradiction] All four Windows Security 4776 records with `Status=0xc000006a` use `Keywords=0x8020000000000000` (Audit Success), identical to the 160 records with `Status=0x0`. The wrong-password records are DC-01 record 28253328 at 15:58:31.3535427Z and DC-02 records 25382218, 25382222 and 25382225 at 16:00:29.4101508Z, 16:00:35.6372763Z and 16:00:37.2765528Z. DC-02's adjacent 4771 failure, record 25382220 at 16:00:29.4769631Z, correctly uses the Audit Failure keyword `0x8010000000000000`. A detector using the outcome bit will miss the four NTLM failures.
- [distribution_texture] Both Macs' Endpoint Security `mach_time` and Unified Log `machTimestamp` have zero remainder modulo 24 for all 326 records. Each Mach counter is exactly reproducible as 24 times the integer UTC microseconds elapsed from a host-specific, round-hour origin, with zero residual across both exports. On MAC-MROSS-01 the origin is 2026-10-21 13:00:00 UTC (157 ES and four Unified Log records); on MAC-MROSS-02 it is 2026-10-06 13:00:00 UTC (163 ES and two Unified Log records). A 24 MHz clock is plausible. Its raw tick phase should ordinarily contain information below the wall clock's displayed microsecond, while this export preserves none and makes both origins exact to one hour. That points to a constructed clock or a reconstructing exporter.
- [distribution_texture] MAC-MROSS-01 Endpoint Security `create` notifications 63, 65, 88 and 139 report four independent file creations at 14:39:29.808867Z, 14:42:06.911806Z, 15:40:43.810295Z and 17:53:15.631033Z. Their `st_ino` values are exactly 4398046511104 through 4398046511107, starting at 2^42 and increasing by one through more than three hours. Normal sequential allocation or identity sanitization could contribute, but a counter starting at a power-of-two boundary and consuming precisely one slot per visible creation is a second deterministic pattern independent of the clock field.
- [contract_gap] In MAIL-EDGE-01 `syslog.log` lines 54–60, Postfix queue ID `6CCE75CDD7C` entered the active queue with `nrcpt=3`. The queue manager logged `removed` at 13:23:44.300336Z before the third `postfix/local` success at 13:23:44.427579Z. The 127 ms inversion can be explained by the independently queued log records of two daemons or later timestamping at collection. I assign it less weight than the audit outcome and clock patterns.

## Evidence For Real

- Windows Security logon records correlate as expected within each host. Of 388 Event 4634 logoffs, 383 had an already visible 4624 matching LogonID, SID and logon type, with no inversions among those joins. The five remaining starts could lie outside the sample. The first DC-01 example used a machine principal with a Type 3 Kerberos network logon and an IPv4-mapped IPv6 client address.
- Independent Windows sources describe the same process instance using their native representations. DC-01's Sysmon 1 and Security 4688 identify the same image, child PID and parent PID, with decimal Sysmon IDs and hexadecimal Security IDs and a roughly 313 ms event-time difference. FILE-SRV-01 links detailed SMB access, an object handle request, object use and close with precise rights and stable session and handle identity.
- Zeek gave plausible per-protocol tuples and state semantics. All 13,600 DNS, HTTP and TLS rows joined a `conn.json` UID on the same sensor, agreed on present tuple fields, and stayed within the connection interval using a 2 ms tolerance. The sensors showed unanswered attempts, resets, content gaps, and both TCP and UDP DNS. The selected POST's multipart metadata preserved the distinction between body bytes and individual file bytes.
- Native endpoint records reflected platform differences. APP-INT-01's SSH successful authentication followed its Zeek connection open by 8.751 seconds, while both Macs had inbound eCAR transport sightings before Unified Log authentication and later normalized login records. MAC-MROSS-01 ES retains the SSH daemon's PID across an image replacement and changes the audit-token PID version.
- The Linux mail files show genuine-looking role-specific differences in queue paths and SMTP timing. Most parsed mail transactions agreed with queue lifecycle order, including the regular SMTP relay path and local Maildir delivery. The web origin's second-resolution access timestamps and body byte count also agree with nonidentical, subsecond Zeek observations.

## Detailed Analysis

I parsed all ten host pairs of Windows Security/Sysmon XML, the three Zeek sensor directories, the two Mac ES/Unified Log pairs, and normalized eCAR records. I checked Linux syslog envelopes and selected SSH and Postfix lifecycles. Host names in the table abbreviate the directory names, and timestamps are UTC on 2026-11-02. The table contains 20 individually inspected records.

| No. | Record | Fields and detection implications |
| --- | --- | --- |
| 1 | DC-01 Security 4624, record 28245705, 13:10:30.3364089Z | Version 2, Type 3, Kerberos, machine target `MAIL-FIN-01$`, ID `0x5388d09`, source address `::ffff:10.10.2.27` and port `55001`. |
| 2 | DC-01 Security 4634, record 28245724, 13:10:49.8084721Z | Same type, target SID ending in 1025 and LogonID. The elapsed interval is 19.472 seconds. |
| 3 | DC-01 Security 4688, record 28245320, 13:01:37.2023469Z | Version 2, new PID `0xe48` for `taskhostw.exe`, creator PID `0x930` for `svchost.exe`, and integrity label `S-1-16-16384`. |
| 4 | DC-01 Sysmon 1, record 3288923, 13:01:36.8896748Z | Version 5, Level 4, decimal PID 3656 and parent PID 2352, with corresponding paths, GUIDs and millisecond `UtcTime`. |
| 5 | DC-01 Security 4776, record 28253328, 15:58:31.3535427Z | Version 0, `MICROSOFT_AUTHENTICATION_PACKAGE_V1_0`, wrong-password error and Audit Success keyword. |
| 6 | DC-02 Security 4771, record 25382220, 16:00:29.4769631Z | Version 0, failed Kerberos preauthentication with `Status=0x18`, `PreAuthType=2` and Audit Failure keyword. |
| 7 | DC-01 Security 5156, record 28245280, 13:00:18.3670663Z | Version 1, inbound UDP protocol 17 from `10.10.2.21:52587` to `10.10.2.10:88`. The row identifies process 2336 and an NT device path for `lsass.exe`. |
| 8 | DC-01 Security 4769, record 28245281, 13:00:18.3707849Z | Same client and port as 5156, with the address in IPv4-mapped IPv6 form. Reports a successful service-ticket request with encryption type `0x17`. |
| 9 | DC-01 Security 1102, record 1, 18:42:20.0702537Z | Eventlog provider, `UserData/LogFileCleared` payload, subject SID `S-1-5-18`. The visible record-ID counter resets at this event. |
| 10 | FILE-SRV-01 Security 4656, record 271778, 13:00:05.9709815Z | Object type `File`, handle `0xb013d0ff`, access request mask `0x12019f`, PID `0x4`. |
| 11 | FILE-SRV-01 Security 4663, record 271779, 13:00:06.1459007Z | Same path and handle, with actual used access mask `0x2`, a subset of the request. |
| 12 | FILE-SRV-01 Security 4658, record 271780, 13:00:09.7044244Z | Same process, session and handle in the close event. Object path can be carried from the earlier record. |
| 13 | Core Zeek `conn.json`, UID `CmN2OeyFuu5qT4yxIk`, 13:00:03.868779Z | UDP DNS, state `SF`, history `Dd`, one packet in each direction and exactly 28 bytes of IPv4 and UDP headers on each side. |
| 14 | Core Zeek `dns.json`, same UID and timestamp | Type A, `NOERROR`, RTT 678 µs, with one IPv4 answer and one TTL in aligned arrays. |
| 15 | Core Zeek `ssl.json`, UID `CCXiRbHc0H05hSGXTZQ`, 13:06:08.663693Z | Established TLS 1.2, matching TLS 1.2 ECDHE cipher, `resumed=false`, certificate FUID `FrZNoHrI8oEq9ysjqF` joins the X.509 record. |
| 16 | DMZ Zeek `http.json`, UID `CSM22nkheZLsmcRnrG`, 13:00:14.846370Z | GET response status 200 and 16,095 body bytes. WEB-EXT-01 logs the same client and bytes at 13:00:15, and ASA teardown records 17,626 connection bytes, a different measurement scope. |
| 17 | APP-INT-01 `syslog.log` line 83, 14:29:12.645249Z | RFC 5424-style envelope, `<86>1`, app name `sshd`, PID 3400627, accepted publickey from `10.10.1.31:50990`. Zeek `C22KOcQy2Md2lw8BTU` opened at 14:29:03.894374Z on destination port 22. |
| 18 | MAC-MROSS-02 `macos_endpoint_security.ndjson`, 14:24:31.208068Z | Version 11, event type 9, notify action 1. `exec.target` replaces the `sshd` image with `sshd-session` at PID 99697, moving PID version from 6472845 to 6472847. |
| 19 | MAC-MROSS-02 `macos_unified_log.ndjson`, 14:24:35.206464+0000 | Writer `/usr/libexec/sshd-session`, PID 99697, accepted keyboard-interactive/PAM authentication from `10.10.1.41:62772`. |
| 20 | MAC-MROSS-02 `ecar.json`, 14:24:36.023Z | `USER_SESSION/LOGIN` with the same client tuple, `session_type=ssh`, `outcome=success`, and `logon_id=0x138a19e0`. An inbound FLOW precedes it at 14:24:26.553Z. |

### Windows field handling and joins

I checked event versions, provider and channel, level, opcode and named data field shapes per event ID. Audit events use Security-Auditing's audit level and source-native field encodings while Sysmon uses informational events and a separate occurrence timestamp. Domain SIDs stayed consistent per SID across the checked records. Hexadecimal Security PIDs and decimal Sysmon PIDs need numeric normalization before joining. I tested Sysmon process use against visible creates and terminations using the same GUID and the native `UtcTime`. No visible lifetime inversion or GUID/PID/image conflict surfaced in that scan. 4776 is the material exception for outcome normalization. Treating Security event ID alone as the outcome would also misclassify the mixed-result 4776 family.

### Network and Linux checks

I examined per-sensor DNS, HTTP and TLS joins against 23,141 total Zeek connections. For IPv4 TCP rows without recorded gaps or retransmission, payload, IP bytes and packet counts showed internally plausible header arithmetic. In core TCP traffic, all 550 rows with a `G` or `g` content-gap history also had nonzero `missed_bytes`. The HTTP part-length differences were explainable by multipart framing. The representative core POST at 16:32:04.163810Z had 1,573,258 request-body bytes, two parts of 50 and 1,572,864 bytes, and 1,573,700 originator transport-payload bytes.

Linux showed distinct service roles and delivery paths. I joined representative SSH auth lines by client address and port, compared them to the visible transport intervals, and inspected queue IDs rather than assuming strict order across unrelated Postfix processes. The single observed removal-before-delivery deserves attention because it would invert a queue lifecycle rule, but the size of the inversion is also compatible with minor exporter timing differences. Fixed ten-minute sysstat records across hosts are consistent with a shared cron package and were not part of the score.

### macOS source semantics

The ES rows declare envelope schema version 1 and message version 11. I checked distinct actor/target structures in fork, exec and exit, and destination-union structures and metadata in create and rename. The file sequences on MAC-MROSS-01 maintain individual inode identity through modified closes and distinguish a rename to a new path from replacement of an existing target. Those relationships are credible even though the original inode allocations look constructed.

The ES action discriminant in the sample is `NOTIFY`. The MAC-MROSS-01 Unified Log at 15:42:09.009673+0000 records a kernel AppleSystemPolicy message regarding PID 42008. Its source fields distinguish `processImagePath=/kernel` from the AppleSystemPolicy sender. I read that row as an observed policy message and found no direct proof there of later execution or child effects. Thin Unified Log coverage and selected ES event families were excluded from scoring.

For the clock check, I converted wall stamps to integer UTC microseconds and computed `UTC_us − mach_ticks / 24` for every ES and Unified Log row. The division is exact in every case. Each host produced a single value, and both values are aligned to 13:00:00 UTC on their respective dates. The strongest production explanation is common postprocessing that rebuilt both native-looking tick fields from UTC. Both exports otherwise carry plausible source-specific timestamp formats, which makes the loss of all tick-level information consequential for systems treating their time representations as independently measured.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on synthetic-confidence score |
| --- | --- | --- | --- |
| `hard_contradiction` | Windows Security 4776 | Four failures on two DCs, all observed wrong-password validations | High. The audit bit disagrees with the authentication error and changes a SIEM rule result. |
| `distribution_texture` | macOS ES and Unified Log | All 326 rows across two hosts and two source formats | High. Identical tick phase and exact wall-time reconstruction across both source types, with round-hour origins, indicate a common arithmetic transformation. |
| `distribution_texture` | macOS ES file metadata | Four files on one host over 3 hours 14 minutes | Moderate. A gap-free run beginning at exactly 2^42 adds separate evidence of counter-based construction, albeit on a small sample. |
| `contract_gap` | Linux Postfix syslog | One of 51 visible queues across two Linux mail hosts | Low. Queue removal appears before the final delivery, with a short enough interval for export skew to account for it. |

## Realism Score by Category

- **Field format accuracy:** 8 — Windows, Zeek and Mac records mostly preserve source-native fields, but NTLM failure keywords are materially wrong.
- **Temporal patterns:** 7 — Network and endpoint timing varies realistically, while both Mac clock fields collapse to an exact affine form and one Postfix lifecycle briefly inverts.
- **Cross-source correlation:** 9 — Host-scoped identity and per-sensor tuple joins generally preserve the expected event relationships.
- **Behavioral realism:** 9 — Variable protocol outcomes and role-specific behavior appear throughout the collection, including failed authentication and distinct local and remote mail paths.
- **Environmental consistency:** 9 — Application, file and identity patterns generally fit the Windows, Linux and macOS host roles visible in the data.

## Recommendations

- If synthetic, derive the 4776 Audit Success or Audit Failure keyword from credential-validation status. Add a check that any wrong-password record fails an Audit Success predicate and satisfies an Audit Failure predicate.
- If synthetic, preserve raw monotonic tick precision or clearly label reconstructed clock fields. Verify that source-native ES and Unified Log clock exports retain plausible tick phase even when wall time is rounded to microseconds.
- If synthetic, initialize file inodes from volume state and account for allocations outside the selected export. Retain the current stability of per-file identity across close and rename.
- If synthetic, generate Postfix removal after the queue's final recorded recipient completion when representing source occurrence times. If deliberately exercising collection disorder, preserve the distinct occurrence and ingestion times when available.
