# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 74  
**Synthetic-Confidence Score:** 65

## Executive Summary

The supplied telemetry would support most of the authentication, process, and network joins I tested. I assess it as likely synthetic because the native macOS records show unusually regular file identities and Unified Log program counters, a Windows RDP reconnect nearly duplicates its predecessor’s microsecond-resolution duration, and one corroborated SMB share access has an unresolved Zeek connection reference. The evidence is consistent with a realistic simulation or an export that transformed selected fields.

## Evidence For Synthetic

- [distribution_texture] All five `senderProgramCounter` values in the two `macos_unified_log.ndjson` files are exact multiples of 16 KiB. They are `0x10000` for both `loginwindow` records, `0x18000` for the AppleSystemPolicy sender, and `0x1c000` for both `sshd-session` records. A common binary can account for repeated offsets at the same call site. The page alignment across three different sender images and message types is the suspicious part. A privacy export that masks addresses to page boundaries would explain it.
- [distribution_texture] The five native ES `create` records on MAC-MROSS-01 assign inode IDs `4398046511104` through `4398046511108` in exact order from 14:39:29 to 18:32:10 UTC. They start exactly at 2⁴². The operations span nearly four hours and appear on the same volume, `st_dev=16777240`. Each allocation happens to be the next ID despite the intervening activity. A shared counter in an export or a tightly isolated allocation workload remains possible.
- [distribution_texture] Two distinct RDP connections from `10.10.1.99` to WS-AJOHNSON-01 have durations of `1192.106991` and `1192.107087` seconds in `zeek-core/conn.json` (lines 6829 and 8035). The ports, byte counts, and connection histories differ, and the endpoint logs show the user disconnected and reconnected. A 96 µs difference between the initial connection and its reconnect suggests reuse of a planned interval. I found one such pair and give it limited weight.
- [distribution_texture] Among 893 Sysmon 1 and Security 4688 pairs joined independently by same-host PID, image, and parent PID, the Security XML header time follows the Sysmon XML header time by 35.534–639.075 ms. All ten hosts have a minimum between 35.534 and 40.251 ms, while termination pairs have offsets in both directions. The similarity of the lower bound across host roles suggests a shared rule for the delay. Provider timing semantics and a uniform collection policy remain credible explanations.
- [contract_gap] One of 140 core SMB mappings has no `conn.json` row under its UID or its five-tuple near the event time. The mapping at 17:35:24.870253 UTC (`CA85o9gpoNb3K428f8`, `10.10.1.22:33957 → 10.10.2.20:445`) has destination-side Security 5140 and 5145 corroboration for the same share and client port. Nothing in the delivered Zeek connection files resolves the mapping. A lost or selectively excluded connection row could produce this isolated defect in production.

## Evidence For Real

- Security, Sysmon, and Zeek have source-specific schemas and type conventions. Security 4624 v2 carries `TargetLogonId` and an IPv4-mapped address for the network example. Sysmon 1 v5 carries a decimal PID, `ProcessGuid`, and parent fields. Sysmon 10 v3 uses the distinct names `SourceProcessGUID` and `TargetProcessGUID`. Those differences matter in field extraction.
- The 376 visible Security 4624/4634 pairs agree on host, logon ID, SID, account, domain, and logon type, with the logoff after the logon. DC-01’s Security `EventRecordID` resets at the visible 1102 log clear. Windows auditing can exhibit both properties in live deployments.
- Zeek HTTP, DNS, TLS, and SMB file records correlate by sensor-local UID and consistent tuples in the supplied window. I found no aggregate HTTP body length larger than the corresponding directional TCP payload. TLS 1.3 records show no exported certificate chain FUIDs, consistent with ordinary passive collection.
- Native macOS login messages and SSH authentication messages align with the right endpoint, and the two Mac-to-Mac SSH connections have distinct authentication methods. SSH transports open before the receiving host’s eCAR login, with native ES process observations and Unified Log authentication in between. Other macOS ES records correctly preserve actor, file identity, and file size changes through save and rename operations.
- Linux syslog carries different host-role signatures, including Samba on FILE-LNX-01, Postfix and Dovecot on the mail hosts, and UFW kernel messages on WEB-EXT-01. One sampled SSH PID carries acceptance, PAM open, and PAM close in order. Pre-window or post-window session activity can account for several single-sided observations.

## Detailed Analysis

I parsed 10 Security XML files, 10 Sysmon XML files, 23 normalized eCAR files, the two native Mac Endpoint Security and Unified Log exports, and the three Zeek sensor directories. I parsed authentication and scheduling records from 11 Linux syslogs and sampled firewall and IDS record formats. Source paths below are relative to the supplied logs directory. All sample times are UTC on 2 November 2026.

### Record inspection

| Source and record | Time | Fields and detector implications |
| --- | --- | --- |
| DC-01 Security 4776 #28245268 | 13:00:05.5841882 | Version 0, Level 0, Task 14336, Opcode 0, success keywords `0x8020000000000000` and `Status=0x0`. Account and workstation appear as separate fields. |
| DC-01 Security 4624 #28245408 | 13:04:12.7309522 | Version 2, Task 12544, success keywords, Type 3 and Kerberos. `TargetLogonId=0x53b76ca`, source address `::ffff:10.10.2.20` and port 54327, and account `FILE-SRV-01$`. |
| DC-01 Security 4634 #28245420 | 13:04:36.9338692 | Task 12545, matching Type 3, target SID and LUID `0x53b76ca`. 24.203 seconds after the logon. |
| DC-01 Security 4688 #28245303 | 13:01:12.1022441 | Version 2, Task 13312. `NewProcessId=0xdec` and creator `ProcessId=0x924`, with `ParentProcessName` and `MandatoryLabel`. |
| DC-01 Sysmon 1 #3288914 | 13:01:11.8755431 | Version 5, Level 4, Task 1, Opcode 0. `UtcTime` is millisecond precision. Decimal process and parent IDs 3564 and 2340 agree with the matching Security 4688 record. |
| DC-01 Sysmon 10 #3288942 | 13:03:56.1304525 | Version 3 and Task 10, source PID 2444 and target PID 2524, both process GUIDs, hexadecimal `GrantedAccess=0x1010`, and a module-relative call trace. |
| DC-01 Security 4769 #28245294 | 13:00:51.6755196 | Version 0, Task 14337, success keywords and status. Service `DC-01$`, source `::ffff:10.10.2.11`, port 55481, `TicketEncryptionType=0x11` and an all-zero LogonGuid sentinel. |
| WS-AJOHNSON-01 Security 4778 #130735 | 16:45:04.4543456 | Version 0 and Task 12551. `LogonID=0x26fcbb3`, session `RDP-Tcp#3` and `ClientAddress=10.10.1.99`. The LUID is shared with the earlier Type 10 logon. |
| DC-01 Security 1102 #1 | 18:42:26.6435322 | Eventlog provider, Version 0, Level 4 and Task 104. Subject fields are under `UserData/LogFileCleared`, and the preceding same-channel record number is 28260826. |
| Core Zeek DNS line 1 | 13:00:03.275026 | `CjSGZKQ67xJaeVnCUfu`, Type 33/SRV, successful response, two answers and two TTLs. DNS RTT 1.320 ms. The transport and endpoint fields agree with the UDP connection row. |
| Core Zeek HTTP line 1 | 13:01:43.128573 | `CRfD0B5JpOiQq9B0ZE`, CONNECT, request/response body lengths zero, `200 Connection Established`, destination port 8080. HTTP transaction and proxy role are distinct from a direct HTTPS session. |
| Core Zeek SMB mapping line 95 | 17:35:24.870253 | `CA85o9gpoNb3K428f8`, `share_type=DISK`, port 445. The share event is corroborated by destination audit records and has an unresolved same-sensor UID join. |
| FILE-SRV-01 Security 5140 #273427 | 17:35:24.6798035 | Share `ClinicalExports` from `::ffff:10.10.1.22` and source port 33957. Event 5145 #273428 independently names an object on that share at 17:35:25.1326132. |
| APP-INT-01 syslog line 5 | 13:02:23.581402 | RFC 5424 framing and PID 3379505. An accepted public key from `10.10.1.35:50169` includes key type and fingerprint, followed by PAM success for the same PID. |
| MAC-MROSS-01 ES line 68 | 14:39:29.808867699 | `schema_version=1`, message `version=11`, `event_type=13`, `action_type=1`. A create notification from PID 32785, PID version 2489779, identifies a zero-length file and inode 4398046511104. |
| MAC-MROSS-01 ES line 69 | 14:39:30.336791907 | Close notification with `modified=true` and `was_mapped_writable=false`. Same actor tuple and inode as line 68, with the file now 947 bytes. |
| MAC-MROSS-01 Unified Log line 3 | 16:02:08.566504 | `Info` from `/usr/libexec/sshd-session`, PID 49188. Public-key acceptance from `10.10.1.42:63944` matches core Zeek UID `CE24N6RHLxB6L2ip4z`. |
| MAC-MROSS-01 eCAR line 505 | 16:02:10.322 | `USER_SESSION/LOGIN`, `session_type=ssh`, `outcome=success`, exact remote IP and port, and LUID `0x899e979`. Line 536 later closes the same normalized session object. |

### Identity and ordering

The Security channel held 381 logoffs. The five without a visible opening event have the same evidentiary status as a session that was already open at capture start or came through a collection gap. The 376 matched logoffs agreed with the visible opening event and had forward ordering. The sampled RDP reconnect preserves the remote desktop session LUID and receives a fresh TCP connection. Exact-duration reuse is the texture issue in that join. The 13 Type 10 logons all map to observed, already-open Zeek sessions with matching source ports, and the recorded login follows connection start by 6.65–9.79 seconds.

Of 895 Sysmon creations, 893 paired with Security 4688 under the same-host PID, executable, and parent-identity check. For Sysmon events on GUIDs with visible same-host creation or termination, I found no event-local `UtcTime` outside that lifetime for the observed process. I compared XML header times separately from the event body clock when measuring provider delays. A SIEM should preserve both representations, and normalize the PID radix before joining Security, Sysmon, or eCAR.

### Collection and protocol semantics

The Zeek sensors supplied 12,425 core, 445 database-segment, and 10,971 DMZ connections. Each sensor’s `conn.json` had unique UIDs. Against those per-sensor indexes, DNS, HTTP, TLS, SMTP, DHCP, SMB file, and file-analysis references resolved and the available tuples agreed. The orphaned SMB mapping is the one unresolved connection reference in the families checked. Its corroborating share-access records place it well inside the capture window. That makes an isolated export or generation omission plausible and limits the defect’s scope.

I observed successful DNS responses lacking an answer for some AAAA requests as well as NXDOMAIN, SERVFAIL, and REFUSED results. These are plausible separate outcomes for rules to distinguish. As an example of firewall lifecycle evidence, ASA connection `1681558` has a TCP build at 13:00:16 and a SYN-timeout teardown at 13:00:46 with zero bytes and a 30-second duration. The native logger’s second-resolution envelope is consistent with that sequence. Among 360 scheduled sysstat `CRON` records on 10 Linux hosts, all timestamps are between 20.835 and 336.766 ms after the scheduled second. The 10-minute cadence is expected from cron, and a managed fleet could share the narrow delay distribution, so I gave this check very little independent weight.

### macOS source boundaries

All 117 observed ES exec records across the two hosts carry ARM64 CPU type `16777228`, with two CPU subtypes. The capture declares ES message version 11 and wrapper schema version 1. The exact OS build and exporter implementation are not established by the rows. I checked file and process identity and notification semantics against the supplied shape and did not infer native field or enum errors from version-dependent differences.

On MAC-MROSS-01, Zeek records the inbound SSH transport opening at 16:02:00.181769, eCAR sees the inbound FLOW at 16:02:02.126, and the native ES exec at 16:02:05.324230952 changes PID 49188’s image to `sshd-session` with target PID version 2506227. Unified Log then records acceptance from the same remote tuple before the normalized login. On MAC-MROSS-02, Zeek UID `CMpBIF5TXpAordeenzf` opens at 14:24:24.203715 and the native writer’s PID 210 matches the receiving ES process before the 14:24:36.538885 keyboard-interactive/PAM acceptance. The observed fields also make it possible to distinguish a file close, rename, process exit, and login as separate facts.

The AppleSystemPolicy row at 15:42:09.009673 is a policy statement about PID 47104 with the kernel as the writer and AppleSystemPolicy as the sender. Its wording alone cannot establish a corresponding ES authorization decision or downstream execution state. I used the program counter as a lexical field check and attributed no independent lifecycle defect to that row.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS Unified Log | All five messages, three sender images | Page-boundary offsets recur across unrelated call sites. This carried moderate weight because privacy masking could explain it. |
| `distribution_texture` | Native macOS ES file events | Five distinct allocations over nearly four hours | A power-of-two starting inode and uninterrupted increments suggest a scoped allocator or export-time rewriting. |
| `distribution_texture` | Zeek RDP and Windows Security | One initial connection and one reconnect, with different flow fields | The duration repeats within 96 µs across separate connection lifetimes. |
| `distribution_texture` | Windows Security and Sysmon | 893 paired process creations on 10 hosts | A common minimum lag suggests a shared delay rule, with a common provider path as a plausible explanation. |
| `contract_gap` | Zeek SMB, with Windows share audit corroboration | One of 140 SMB mappings | A detector cannot enrich this mapping through its expected same-sensor UID. |

## Realism Score by Category

- **Field format accuracy:** 8 — Windows event-specific XML, Zeek JSON types, and the macOS source distinctions are largely well formed. Unified Log’s program counter alignment merits checking.
- **Temporal patterns:** 7 — Most event ordering is coherent, with narrow cross-provider Windows lags and a near-duplicate RDP interval.
- **Cross-source correlation:** 9 — Observed process, authentication, and flow identities generally resolve, with one isolated SMB connection join gap.
- **Behavioral realism:** 8 — Linux daemon activity, RDP reconnect, Mac file save behavior, and distinct SSH methods are plausible.
- **Environmental consistency:** 8 — Source families follow visible roles, such as KDC and SMB audit on Windows, mail and web daemons on Linux, and ARM64 Endpoint Security on the Macs.

## Recommendations

If the records are synthetic, these changes would improve their use for detection validation.

- Validate that each interior Zeek SMB mapping retains its same-sensor connection reference, or disclose connection filtering that can leave protocol rows with unresolved UIDs.
- Use call-site offsets of the observed sender images for Mac Unified Log data, or identify the address masking policy in the export metadata.
- Generate native Mac file identities with volume-level allocation behavior across writers and intervening activity. Preserve inode continuity on close and rename.
- Model provider delays by native event family and host collection path. Include empirically measured variance where available, particularly at the lower end of the Security-to-Sysmon creation lag.
- Derive the initial RDP connection and reconnect durations from their respective disconnect and transport-close observations.
