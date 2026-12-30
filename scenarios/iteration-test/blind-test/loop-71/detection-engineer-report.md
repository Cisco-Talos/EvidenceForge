# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic\
**Verdict Confidence:** 95\
**Synthetic-Confidence Score:** 84

## Executive Summary

The data should parse well in a SIEM, and many identity and lifecycle joins withstand detailed testing. The strongest evidence of synthesis is a repeating 256-step allocation pattern in Windows Security execution thread IDs on all ten Windows hosts. A separate split in how process creation records represent the caller and target at login reinforces the verdict, although neither observation proves an impossible event sequence.

## Evidence For Synthetic

- [distribution_texture] In the ten `windows_event_security.xml` files, 13,578 records with `System/Execution/@ProcessID=4` fall into host-specific bands of thread IDs. In file order, all 207 changes between those bands advance by exactly one 256-ID block. On DC-01, three successive populated ranges are 1975068–1975212, 1975324–1975468 and 1975580–1975724. The same fixed stride recurs under other provider PIDs on both DCs. This is the principal reason for the score.
- [contract_gap] In all 25 observed Sysmon 1 launches of `userinit.exe`, the parent is SYSTEM's `winlogon.exe` and the child runs as the logging-in user. Security 4688 version 2 represents this transition differently in exactly the 12 local and 13 remote interactive cases. All 12 local cases show SYSTEM as creator and the user as target. All 13 remote cases show the user as creator, a null target SID and zero target logon ID. On WS-AJOHNSON-01 compare Security records 130233 and 130603 with Sysmon 30618 and 31066. Impersonation can distinguish the effective caller from a parent process owner, so I give this moderate weight.
- [environment_or_collection_plausibility] All 231 successful Type 3 computer-account logons on DC-01 and DC-02 show `ElevatedToken=%%1842` (Yes), including every one of 133 workstation-account logons. Only two of 72 non-computer Type 3 logons on those DCs have this value. For example, DC-01 Security 28245433 shows an elevated network logon by MAIL-FIN-01$ at 13:05:09.3400329Z. The exact boundary by account class would warrant checking domain privilege policy before trusting token-based rules. This is supporting evidence only.

## Evidence For Real

- DC-01 Security 28245433 and 28245435 agree on account, SID, Type 3 and logon ID `0x6cfe4db`, with logoff at 13:05:11.0534584Z. All 394 logoffs with a matching visible non-service session start passed ordering and identity checks.
- On FILE-SRV-01, Security 271775–271778 trace a share access check, handle request, write and close. The transition from mask `0x12019f` to the specific write right `0x2` preserves the file identity and handle `0x7177b178` across the applicable events.
- The DC-01 Security log changes provider and payload format for 1102 at 18:42:25.0603537Z. The record counter goes from 28260828 to 1, then 2 and 3. A parser limited to Security-Auditing's EventData would miss the actual clear record.
- Zeek, Windows and eCAR preserve protocol-specific details. For example, `zeek-core/dns.json` line 1 and `conn.json` line 1 use UID `C0sbbOIESDYFw2vUh` for a UDP query from 10.10.1.31:53078 to 10.10.2.10:53. DC-01 Security 28245268, Sysmon 3288907 and `ecar.json` line 1 identify the inbound DNS server process as PID 2420.

## Detailed Analysis

### Scope and parsing

All times below are UTC on 2026-11-02. Short host names identify directories ending in `.meridianhcs.local`. Windows numbers following a host and channel refer to EventRecordID. I parsed the 20 Windows XML files, 40,281 eCAR rows and all three Zeek directories. The Windows records span 13:00:02.3097627Z to 18:59:47.0650505Z. I used the supplied data alone and checked field semantics against expected source behavior without consulting external manifests.

The 17,603 Security and 11,782 Sysmon records include 29,384 EventData payloads and one UserData payload. I compared the System metadata and ordered field names by event ID and version. All 32,012 checked SID-shaped values, including integrity labels and remote identity fields, and 17,240 EventData GUIDs passed syntax checks. Syntax alone does not establish identity.

### Record-level checks

| Host and channel | Event and record | Observed result |
|---|---|---|
| DC-01 Security | 5156 v1 · 28245268 | Task 12810, decimal ProcessID, protocol 17, inbound direction and an NT device path for dns.exe. |
| DC-01 Sysmon | 3 v5 · 3288907 | Initiated=false, UDP, destination port 53, same PID. UtcTime has milliseconds and SystemTime has seven fractional digits. |
| DC-01 Security | 4688 v2 · 28245319 | NewProcessId 0xe14 and creator 0x930 convert to 3604 and 2352. MandatoryLabel identifies System integrity. |
| DC-01 Sysmon | 1 v5 · 3288923 and 5 v3 · 3288924 | The taskhostw creation and termination share ProcessGuid, PID and image from 13:01:36.614 to 13:01:44.480. |
| DC-01 Security | 4769 v0 · 28245362 | DC-02$ requested DC-01$ with status 0 and encryption type 0x12. Record 28245361 shows the TCP/88 flow from the same source port 53571. |
| DC-01 Security | 4768 v0 · 28247577 | krbtgt service SID ends in 502. PreAuthType 2 and status 0 follow UDP/88 record 28247576. |
| DC-01 Security | 4771 v0 · 28248577 | Audit failure keyword 0x8010000000000000, status 0x18 and source port 42249 agree with the preceding KDC flow. |
| DC-01 Security | 4625 v0 · 28254183 | Failure status 0xc000006d, substatus 0xc0000072, Type 3 and NTLM package have separate fields. |
| DC-01 Security | 4672 v0 · 28245659 | LOCAL SERVICE, SID S-1-5-19, logon 0x3e5 and a multiline privilege list. |
| FILE-SRV-01 Security | 5145, 4656, 4663, 4658 · 271775–271778 | Relative name resolves beneath ClinicalExports, followed by handle use and close under logon 0xf4d52b8. |
| DC-01 Security | 4698 v0 · 28256846 | TaskContent parses as nested XML with a Task Scheduler namespace and a time trigger. |
| DC-01 Security | 1102 v0 · 1 | Microsoft-Windows-Eventlog, task 104, level 4 and UserData/LogFileCleared. |

Security 4624 v2 contains the linked logon, elevation and outbound identity fields. Both audit success and failure keywords occur for 4776. Sysmon uses its Operational channel, level 4 and event-specific task numbers. The mixed casing of ProcessGUID in Sysmon 10 and ProcessGuid in Sysmon 1 merits event-specific field mapping.

### Thread identity and timing

I grouped Security events by host and provider execution PID, keeping file order. For each group I took thread IDs modulo 256, placed the block boundary immediately after the largest unused arc in those residues, then examined the quotient of each offset-adjusted ID divided by 256. The offset uses only the numeric values. The time order was a separate test. This procedure allows a group of IDs to wrap across a low-byte boundary.

| Host and provider PID | Rows | First record in three successive bands | Inclusive thread ID ranges |
|---|---:|---|---|
| DC-01 · 4 | 4,579 | 28245371 at 13:03:22, 28246495 at 13:27:44, 28247614 at 13:51:15 | 1975068–1975212, 1975324–1975468, 1975580–1975724 |
| DC-01 · 2336 | 1,656 | 28245362 at 13:03:05, 28246379 at 13:25:00, 28247465 at 13:48:31 | 1253740–1253828, 1253996–1254084, 1254252–1254340 |
| DC-02 · 5096 | 1,612 | 25377598 at 13:06:27, 25378103 at 13:23:09, 25378588 at 13:40:03 | 3266128–3266164, 3266384–3266420, 3266640–3266676 |

A worker pool can reuse IDs, and Windows IDs commonly have a four-byte stride. The unusual feature is wholesale replacement of the pool in increasing blocks with the same low-byte range over and over. The independent provider PIDs have different transition times. Even DC-02 PID 5096, with just ten distinct low-byte values, progresses through 23 successive blocks without returning to an earlier block. A sanitizer that remapped IDs by provider and time bucket could create this effect. Such a transformation would itself compromise worker-lifetime analytics. I found no direct evidence establishing whether such a remapping was applied.

### Process and authentication correlation

I matched 986 Sysmon 1 records to Security 4688 using host and normalized child PID. Image, command line, parent image and parent PID agreed in all 986. For 275 parent GUIDs with visible creation events, the parent's image, user, command line and PID also agreed. I found no reversed start or termination ordering in 1,765 Sysmon process references with visible starts and 1,318 with visible ends.

The caller distinction matters for rules attributing process launches. At 14:28:43 on WS-AJOHNSON-01, Security 130233 uses subject SYSTEM with logon 0x3e7 and target aisha.johnson with 0x26cbfa5. At 16:01:24, 130603 uses aisha.johnson as subject with 0x278d1ff and target S-1-0-0. Sysmon 31066 connects the latter child PID 6216 to SYSTEM's PID 6212. Both events use 4688 v2. A rule using only SubjectUserName would count the same parent-to-child identity transition differently depending on the session type. Effective caller impersonation remains a plausible explanation.

For the Type 3 elevation comparison, the DCs show 114 and 117 computer logons respectively. FILE-SRV-01$ and MAIL-FIN-01$ account for 98 of those rows. The six workstation accounts supply the remaining 133. The computer suffix alone provides unusually strong predictive power for the elevation field in this sample. Domain group membership and token policy are unavailable here.

### Network and eCAR checks

I keyed 24,654 Zeek connections by sensor and UID. All 4,624 DNS, 6,536 HTTP and 4,210 SSL records joined with matching endpoint tuples and timestamps within the observed connection intervals. A single SMB mapping on `zeek-core/smb_mapping.json` line 88 had no same-sensor connection row. I assigned no penalty for this isolated absence. I also excluded TCP byte discrepancies associated with nonzero missed_bytes from the score.

Of 1,966 Kerberos events with a unique same-host 5156 source address and port match to destination 88, one self-directed UDP request on DC-02 had Security 4769 record 25383076 about 14 ms ahead of 5156 record 25383077. Provider logging latency and tuple ambiguity make that insufficient to establish reversed causality. A visible TGS can use a cached ticket acquired before capture.

All eCAR row IDs were unique. Hostnames agreed with the source directories. Among actorID references with matching same-host process objectIDs, none of 7,631 references predated a visible CREATE and none of 5,963 followed a visible TERMINATE. APP-INT-01's PROCESS/MODIFY at timestamp_ms 1793624494706 retains PID 36047 through the image change from agetty to login. The subsequent PROCESS/CREATE at 1793624502372 identifies that login process as the shell's parent.

## Synthetic Indicator Summary

| Category | Source family | Scope | Influence |
|---|---|---|---|
| distribution_texture | Windows Security System/Execution | Ten hosts, 13,578 PID 4 rows, 207 successive block transitions, also reproduced under other PIDs | High. Fixed arithmetic across independent worker pools dominates the verdict. |
| contract_gap | Security 4688 and 4624, Sysmon 1 | 12 local and 13 remote userinit launches | Moderate. The effective creator representation splits exactly by logon type, with impersonation a possible alternative. |
| environment_or_collection_plausibility | DC Security 4624 | 231 of 231 computer-account Type 3 logons marked elevated | Low. Unusual privilege distribution, subject to local policy. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — XML namespaces, typed field shapes, event versions and JSON structures support ordinary parsing.
- **Temporal patterns:** 6/10 — Worker thread pools change in recurring numerical blocks despite realistic local event timing.
- **Cross-source correlation:** 9/10 — Process, logon, handle and network joins held up well. Creator attribution merits a closer look.
- **Behavioral realism:** 7/10 — The sharp split in login process attribution affects how user activity would be interpreted.
- **Environmental consistency:** 7/10 — Machine-account token elevation across both DCs deserves a policy check.

## Recommendations

If this were synthetic, I would prioritize the following changes.

1. Preserve provider worker identities across realistic overlapping lifetimes and retire individual workers independently. Test Security thread-ID ranges over time for repeated whole-pool shifts of 256.
2. Represent the effective creator, parent process owner and target token separately for userinit launches. Verify the local and RDP cases on the same Windows build, especially when impersonation is involved.
3. Derive Type 3 token elevation from the target host's account rights and token policy. Check representative ordinary workstation accounts against the DC privilege configuration before assigning elevated status.
