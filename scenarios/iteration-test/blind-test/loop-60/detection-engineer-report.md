# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 89  
**Synthetic-Confidence Score:** 72

## Executive Summary

The strongest signal is in the macOS Endpoint Security exports. Multiple groups of shell-driven process launches retain virtually identical fractional timestamps across unequal gaps of tens of seconds, and the thread IDs across almost six hours of mixed activity fit in unusually small ranges on both Macs. Windows event payloads, Zeek joins, and multi-source authentication sequences otherwise hold up well enough that most ordinary detection and correlation rules would see credible input.

## Evidence For Synthetic

- [distribution_texture] Three groups of interactive-looking ES forks share a fractional second within 0.62 microseconds per group, despite unequal intervals. On `MAC-MROSS-01/macos_endpoint_security.ndjson`, sequences 34, 37, 40 and 43 read `13:48:41.198588334Z`, `13:49:08.198588166Z`, `13:49:43.198588671Z`, and `13:50:02.198588398Z`. The fork subjects are one shell PID and PID version. The next record in each pair executes a distinct child image, and fork-to-exec latency varies across the group. Sequences 52, 55 and 58 form a second group on that Mac, and sequences 79, 82 and 85 form a third on MAC-MROSS-02. The repeated fractional phase is consistent with placing separate launches on whole-second offsets from a shared timestamp and retaining a nanosecond display.
- [distribution_texture] In almost six hours per Mac, the ES streams plus Unified Log occupy 102 of the 111 IDs from 73813–73923 on MAC-MROSS-01 and 123 of the 132 IDs from 27813–27944 on MAC-MROSS-02. Reuse of the same thread ID within a shell or daemon is sensible. Near-contiguous IDs across distinct browser, terminal, shell, login, and service activity on both hosts are harder to reconcile with selected observations of normally interleaved system-wide thread allocations. The range alone permits pseudonymization or an export-time remap.
- [distribution_texture] The two Mac time representations also follow an exact fixed transform. For all 335 ES records, subtracting `mach_time` from `floor(unix_time_nanoseconds × 24 / 1000)` yields one constant per host with zero variation. The five Unified Log records agree with the same host constants to within 7–23 ticks, which fits that export’s microsecond truncation. A common kernel timebase or systematic export conversion can explain this relationship. It adds weight when considered alongside the repeated fractional phases and tightly packed thread IDs.
- [contract_gap] In `zeek-core/smb_mapping.json`, UID `CH1uAilziFlk4yms7` records mapping `ClinicalExports` at 17:35:24.869988 UTC on `10.10.1.22:56754 → 10.10.2.20:445`. The same sensor’s `conn.json` has neither that UID nor that tuple. The other 140 mappings join. An earlier-started transport, delayed connection logging, or export filtering could account for the single orphan, so this event has low weight.

## Evidence For Real

- Windows Security channel records use compatible event versions and field conventions in the inspected samples. The 5156/3 tuple join produced 7,658 pairs within 500 milliseconds across the ten Windows hosts. Every matched pair agreed on direction, process ID, and executable basename. The channels use different field names and path representations, as expected.
- Of 394 Security 4634 logoffs, 385 match a same-host 4624 with the same LogonID, SID, account, domain and type in the right order. The other nine had no visible start, consistent with the window boundary or collection. All nine Type 10 logons joined a successful Zeek TCP/3389 flow that started before authentication. On DC-01, Security 1102 uses the Eventlog provider and a namespaced `UserData/LogFileCleared` payload, with a corresponding channel record-number reset.
- Both Mac SSH sessions join transport, normalized endpoint flow, accepted authentication and a new shell in the right order. The two sessions have different source tuples and authentication mechanisms. The denied MeetingAssist line on MAC-MROSS-01 identifies PID 47104 at 15:42:09.009673 UTC. The visible ES records contain no successful exec for that PID or executable.
- For 2,251 inter-sensor TCP pairs with unique five-tuples per sensor, start times within two seconds, state `SF`, and `missed_bytes=0` in both records, originator and responder payload counts matched. In less complete capture, sensor-local missed bytes and history can differ. At 15:10:14.779388/15:10:14.839788 UTC, for example, core UID `CiBnDJG0imSQL0DFA0` has no missed bytes and DB UID `CmKCMT6hqVaE5e4r6c` reports 109 missed bytes with the direction-specific history marker.
- Linux service families are role-consistent. On MAIL-CLIN-01, the queue ID `8F81B6C4B46` appears at SMTP acceptance, cleanup, queue scheduling, local delivery and removal between 13:33:58.035905 and 13:34:01.403796 UTC. On APP-INT-01, native SSH and normalized endpoint records agree on the remote tuple and SSH server PID.

## Detailed Analysis

I parsed all ten Security and ten Sysmon XML files, the three Zeek sensor families, both native Mac exports, the normalized endpoint JSON and the Linux syslog files. I joined the records on source-native identities and inspected the sample below. All times are UTC on 2026-11-02. Host directory names below omit the shared `.meridianhcs.local` suffix.

| Source | Record or time | Field check |
|---|---|---|
| WS-MCHEN-01 Security 5156 | Record 948718 at 13:00:02.0548433 | Version 1, level 0, task 12810, opcode 0, audit-success keyword `0x8020000000000000`. Decimal PID 5916, outbound, protocol 17, and `10.10.1.31:54260 → 10.10.2.11:53`. |
| WS-MCHEN-01 Sysmon 22 | Record 525176 at 13:00:02.0911571 | Version 5, level 4, opcode 0, task 22 and `0x8000000000000000`. PID 5916, stable process GUID and `QueryStatus=0` for directory service discovery. Sysmon `UtcTime` is millisecond precision and the XML envelope has seven fractional digits. |
| Zeek core DNS | UID `CZgYTJ6fzCLuTIIPN1` at 13:00:02.621190 | Same UDP tuple as the WFP row, qtype 33, two SRV target names and two TTLs. The conn has one originator and one responder packet. IPv4 UDP minimum overhead accounts for the difference between payload and IP byte totals in both directions. |
| DC-01 Security 4624 and 4634 | Records 28245715 and 28245726 | `MAIL-FIN-01$`, type 3, LogonID `0x53c4747`. Kerberos logon at 13:10:41.2640276 and matching logoff at 13:10:56.9810546. |
| DC-01 Security 4625 | Record 28259663 at 18:16:14.8707698 | Audit-failure keyword `0x8010000000000000`, network type 3, `Status=0xc000006d`, and disabled-account substatus `0xc0000072`. Source is an IPv4-mapped IPv6 address. |
| DC-01 Security 4688 | Record 28245338 at 13:02:14.8952463 | Version 2 includes subject, target, creator PID, parent name and mandatory label. Target null SID and empty-account placeholders coexist with the SYSTEM creator fields. |
| DC-01 Sysmon 1 | Record 3288926 at 13:02:14.5854276 | Process ID 3840 corresponds to hexadecimal `0xf00` in 4688, with the same image and a separate ProcessGuid. |
| DC-01 Security 4768 and 4769 | Records 28247367 and 28245335 | Legacy version 0 layouts distinguish a ticket-granting ticket for `krbtgt` from a service-ticket request to `DC-01$`. The samples have distinct requesting identities. Their timestamps are insufficient to infer a TGT→TGS relationship, and a cached ticket can predate collection. |
| FILE-SRV-01 Security 5145/4656/4663/4658 | Records 271775–271778 at 13:00:05–13:00:09 | Share access uses the expected relative path and logon ID. The subsequent three handle rows preserve `0x372e748e`; requested mask `0x12019f` permits observed write mask `0x2`; the close follows the operation. |
| WS-AJOHNSON-01 Security 4624 and Zeek core TCP | Record 130550, UID `Cc07QDWb7iaLDlzSXu` | Type 10 logon with source `::ffff:10.10.1.99` and port 47090 occurred 8.509 seconds after the matching connection began. The Zeek connection had state `SF` and lasted approximately 220 seconds. |
| APP-INT-01 syslog and eCAR | 14:23:00.598–14:23:09.207 | Normalized `sshd` process creation identifies PID 3402581. The native connection and accepted-key records carry the same PID and tuple `10.10.1.31:52846`. The normalized inbound FLOW precedes both native acceptance and normalized LOGIN. |
| MAC-MROSS-02 Zeek core and eCAR | UID `CZRjwOHthiUFyKSTIl` | Zeek starts the flow at 14:24:28.103980 and endpoint FLOW follows at 14:24:28.532. Both report `10.10.1.41:51723 → 10.10.1.42:22`. The corresponding eCAR login and logout share objectID `0bfda365-b96a-4ed2-956a-4b66eb6f2183` and session ID `0x138a5011`. |
| MAC-MROSS-02 Unified Log and ES | 14:24:36.590785, ES sequences 55–57 | The native auth writer is `sshd-session` PID 229, reporting keyboard-interactive/PAM. ES observes the process forking a helper and the shell transition follows at 14:24:36.783544593. The exec actor and target share PID 249 with distinct image and token version. |
| MAC-MROSS-01 ES file lifecycle | Sequences 61 and 62 at 14:39:29.808867699 and 14:39:30.336791907 | `Code` PID 32785 creates and closes `project-notes.md`. The device and inode persist, size changes from 0 to 947 and birth time stays stable. |

**Windows and SIEM behavior.** The sampled Windows envelopes preserve provider, channel, task, opcode, keyword, and event-specific field names across both audit channels. Across 30,967 populated SID fields explicitly checked, the observed text matched SID syntax and the subauthority ranges tested. The Sysmon PID/image join found no inconsistencies across observed nonzero process GUIDs, including parent, source and target roles. The build labels in Sysmon indicate server and client families with different version stems. They provide limited servicing information, so I treated the older Kerberos event layouts as compatible with the evidence available. A pair of workstation 4800 lock events precede a visible type 7 unlock with the same LogonID. The lock and unlock can refer to an already-existing interactive session, so I excluded these from defects.

**Network semantics.** I checked Zeek connection references, tuples and timestamps for DNS, HTTP, SMB, TLS, SMTP, DHCP and file logs where a UID is provided. The only missing `conn` reference in those checks was the SMB example above. For successful TCP connections with `missed_bytes=0`, payload-plus-minimum-header checks produced no deficit. Preliminary byte deficits disappear when accounting for the recorded missing stream bytes. All 237 distinct certificate fingerprints maintained a consistent issuer, serial, valid-time bounds, key length and signature algorithm across the supplied observations. The ASA build and teardown subset also matched within the one-second resolution of the source.

**Mac native exports and normalized records.** ES declares message version 11, has ARM64 exec metadata, and uses per-process audit tokens, signing metadata and event-specific unions. The visible ES rows are all notifications. The action result field supplies part of the notification envelope, and I did not interpret a generic result value as proof that a distinct policy decision permitted execution. The separate Unified Log writer and sender fields support the AppleSystemPolicy and sshd-session observations. MAC-MROSS-01’s other SSH tuple is `10.10.1.42:54363 → 10.10.1.41:22`. The Zeek start is 16:02:01.612428, endpoint inbound FLOW is 16:02:03.016, Unified Log acceptance is 16:02:07.723229, and ES shell exec is 16:02:07.865563803. These joins remain useful even though neither Mac’s native timing texture looks fully organic. A plist write or deletion was counted as a file observation. Activation and unload would require additional evidence.

**Interpretation of the timing evidence.** The submicrosecond phase reuse occurs in three separate groups on two hosts. MAC-MROSS-01 sequences 34–43 span forks of curl, bash, ls and id after unequal whole-second offsets of 27, 35 and 19 seconds. Its second group spans 38 and 29 seconds. MAC-MROSS-02 sequences 79, 82 and 85 use `.965208104`, `.965208469`, and `.965208600` after offsets of 22 and 41 seconds, with execs of dscl, find and du. Local capture provides no explanation for that precision alone. A production pipeline reconstructing event time from a whole-second source, combined with thread-ID remapping, could produce part of this signature. I have no collection provenance to validate that alternative. The repeated high-precision phase at the native ES layer carries substantially more weight in my decision than the isolated network join gap.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | macOS ES | Three groups spanning ten fork records on two hosts | High. Different child executions at irregular whole-second offsets preserve a fractional phase to within 0.62 microseconds per group. |
| `distribution_texture` | macOS ES and Unified Log | Both hosts over most of the six-hour slice | Moderate. Mixed workloads occupy almost every thread ID within two unusually narrow ranges. |
| `distribution_texture` | macOS ES and Unified Log | 335 ES rows and five Unified Log rows | Low independently. Zero variation in the per-host ES clock conversion strengthens the evidence of a common construction or export-time transformation. |
| `contract_gap` | Zeek SMB mapping and connection | One of 141 core mappings | Low. The mapping cannot be joined within the export, and filtering or lifecycle timing could account for the gap. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — The checked event envelopes, identity fields, file metadata and Zeek record shapes were credible for the represented sources.
- **Temporal patterns:** 6/10 — Cross-source ordering works well, while native Mac shell-fork phases and clock arithmetic reveal repeated precision patterns.
- **Cross-source correlation:** 9/10 — Windows process and session identities, network tuples and both Mac SSH lifecycles join cleanly, with one observed SMB mapping orphan.
- **Behavioral realism:** 8/10 — Role-specific mail and endpoint behavior, authentication outcomes and lifecycle variation support realistic detections, with formulaic timing within some shell activity.
- **Environmental consistency:** 8/10 — The platform and service differences are visible in the evidence, while both Mac exports have unusually compact thread-ID ranges after almost six hours of activity.

## Recommendations

- If this were synthetic, model each interactive fork with independently sampled subsecond timing before deriving the corresponding exec and native clock fields. Add a check for fractional phase reuse across irregular intervals within the same process instance.
- If this were synthetic, model thread allocation separately from the subset of threads observed in the exports. Retain stable IDs for long-lived threads and allow for intervening host activity when assigning IDs to newly observed threads.
- If this were synthetic, verify that each in-window SMB mapping can join its sensor-local transport record, or represent the collection decision that excludes the connection.
