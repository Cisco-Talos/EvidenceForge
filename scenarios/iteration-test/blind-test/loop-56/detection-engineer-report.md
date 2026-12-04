# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 87  
**Synthetic-Confidence Score:** 76

## Executive Summary

The logs are likely synthetic. The leading evidence is a recurring millisecond-scale reversal in tightly paired Kerberos audits on both domain controllers, alongside nearly identical TCP history distributions across unlike services. Windows process and session lifecycles, Zeek identifiers and certificate references, and macOS SSH activity otherwise hold up well under record-level correlation.

## Evidence For Synthetic

- [contract_gap] On the two DCs, 37 of 39 successful Kerberos 4768 events have a successful 4769 within 28.231 ms on the same DC, account, client IP and client port. The 4769 timestamp and record ID come first in 20 of those pairs. Seventeen of the reversed pairs each correspond to a single visible Zeek UDP Kerberos connection with two packets in each direction and zero reported missed bytes. For example, DC-01 Security records 28246921 and 28246922 show a service ticket for `WS-SMARTINEZ-01$` at 13:34:46.6816790 UTC and a TGT at 13:34:46.6884680 UTC on `10.10.1.36:62136`. The joined Zeek UID is `CNuLq4UZuPnvCeReIS`. A cached TGT and parallel audit delivery can explain individual pairs. The strong clustering on the same socket and the frequency of reversal across both DCs suggest that correlated audit events received independently adjusted timestamps. The logs do not establish which TGT a given request consumed.
- [distribution_texture] Zeek `conn.json` assigns an unusually similar mixture of TCP `history` strings to established sessions across protocols and monitoring zones. `ShADadfF` represents 65.1% of core HTTP (1,780/2,734), 65.6% of core LDAP (607/926), 65.0% of DMZ HTTP (1,970/3,032), and 65.5% of DMZ TLS (2,236/3,412). `ShADadTtFf`, with payload retransmission markers in both directions, is also tightly grouped at 8.5–9.4% across those groups. Core HTTP and LDAP share a sensor, while DMZ TLS is a different service and capture zone. The combination of repeated closure and retransmission proportions is consistent with a common history distribution across workloads.
- [distribution_texture] On MAC-MROSS-01, all five observed Endpoint Security `create` notifications for new documents or editor temporary files use the same device with sequential inodes 4398046511104 to 4398046511108, starting at exactly 2^42. The first at 14:39:29.808867699 UTC and last at 18:32:10.350172502 UTC span almost four hours. Subsequent file observations retain those inodes correctly. An allocator or privacy transform can produce a sequence, but the exact starting boundary and uninterrupted allocation across several distinct save episodes look like assigned export values. This is supporting evidence with a small sample.
- [contract_gap] Core `smb_mapping.json` at 17:35:24.870253 UTC has UID `CA85o9gpoNb3K428f8` for `10.10.1.22:33957 → 10.10.2.20:445`, with no matching UID or connection tuple in any supplied Zeek `conn.json`. FILE-SRV-01 Security 4624, 5140 and 5145 show matching client address and port near the same time, and the share access names `ClinicalExports`. This is a single confirmed join gap for a visible transaction. Collection or export loss could explain it, so it carries little weight.

## Evidence For Real

- Windows identity and lifecycle checks were robust. All 376 same-host 4624/4634 joins in which both ends were visible agreed on account, SID and logon type and had the expected order. In 893 same-host Security 4688 to Sysmon 1 joins based on child PID and image within five seconds, the creator PID and parent image agreed. Sysmon event shapes preserve important case distinctions, including `SourceProcessGuid` in Event 8 and `SourceProcessGUID` in Event 10.
- The matched network companions resemble telemetry from protocol analyzers. Zeek DNS, HTTP and TLS tuples agreed with local connection rows. The HTTP body counts stayed within matched connection payload counts, and X.509 fingerprints were consistent with file hash fields for joined certificate IDs. Capture gaps occur in packet and file accounting. One overlapping observation from the DB and DMZ sensors, for `10.10.3.10:47461 → 10.10.4.10:3306`, has the same payload counts of 915 and 47,254 with separate UIDs and start times about 170 ms apart.
- Native and normalized Mac telemetry supports direction, process identity and sequence. A reverse SSH leg shows transport first, then the target's `sshd-session` process, acceptance in Unified Log and a normalized session login with the same client tuple. The native Endpoint Security events carry audit-token PID versions, event-specific union members and consistent process and file identities. The two Mac sources also show different terminal application trees and different SSH authentication methods.
- APP-INT-01 `syslog.log` lines 4–7 and 79–80 give a coherent OpenSSH, PAM and logind lifecycle. The server reports the peer tuple, accepts a public key, opens the PAM session, and identifies logind session 148. The original SSH PID and logind session return in the correctly ordered close and removal messages. WEB-EXT-01's 899 kernel-format UFW records also maintain a consistent relationship between wall time and kernel uptime, with a roughly 0.24-second spread in the inferred boot offset.

## Detailed Analysis

### Parsing and coverage

I parsed 17,390 Security records and 11,454 Sysmon records from ten Windows hosts, 23,841 connection records from three Zeek sensors, 38,225 normalized eCAR records across 23 hosts, 4,303 syslog records, 334 macOS Endpoint Security notifications, and five Unified Log entries. The active window is approximately 13:00–19:00 UTC on 2026-11-02. I keyed Windows sessions by host and logon ID, Sysmon processes by host and process GUID, Zeek observations by sensor and UID, and Mac execution phases by host, PID and PID version where available. I used tuple plus time when joining across different source families. Windows executable versions are consistent with Server 2019/2022 and workstation Windows 10/11 builds across the corresponding hosts. The Mac ES envelopes declare message version 11 and the exec records show ARM64 CPU types. The exact installed macOS release is not established by this export. The Linux syslog records use an RFC 5424-style envelope and distinguish SSH, PAM, logind, mail services, scheduled jobs and kernel messages.

### Representative field checks

All times below are UTC on 2026-11-02. Windows records are identified by `EventRecordID`. Short host names correspond to directories under the `meridianhcs.local` suffix.

| Source and locator | Field and detection check |
| --- | --- |
| DC-01 Security 4624, 28245408 at 13:04:12.7309522 | Version 2, Level 0 and audit-success keywords `0x8020000000000000`. The Kerberos Type 3 login has a domain machine SID and mapped IPv4 `::ffff:10.10.2.20`. |
| DC-01 Security 4634, 28245420 at 13:04:36.9338692 | Target logon ID `0x53b76ca`, account `FILE-SRV-01$`, SID and Type 3 match the 4624. |
| DC-01 Security 4688, 28245303 at 13:01:12.1022441 | Version 2 has the expected creator and target-subject fields. Child PID `0xdec` and creator PID `0x924` convert to 3564 and 2340. The target-subject SID is the null SID. |
| DC-01 Sysmon 1, 3288914 at 13:01:11.8755431 | Version 5, Level 4 and Task 1. Decimal PIDs 3564 and 2340, WmiPrvSE image and svchost parent agree with the 4688. Millisecond `UtcTime` and higher-precision XML `SystemTime` agree once rounded. |
| DC-01 Security 5156, 28245269 at 13:00:06.9109794 | The XML uses `ProcessID`, numeric protocol `17`, an NT device path, direction token `%%14593` and port 514. |
| DC-01 Sysmon 3, 3288907 at 13:00:07.1941846 | PID 2376, svchost image, UDP, and source port 62216 agree with the Windows Filtering Platform record. This channel has its own timestamp. |
| DC-01 Security 4769, 28246921 at 13:34:46.6816790 | Success `0x0`, service `DC-01$`, source port 62136 and an account qualified by realm. Closely paired with the next 4768. |
| DC-01 Security 4768, 28246922 at 13:34:46.6884680 | Service `krbtgt`, status `0x0`, pre-authentication type 2, encryption type `0x11`, and source port 62136. |
| DC-01 Security 4771, 28253313 at 15:58:31.2139156 | Failure mask `0x8010000000000000`, status `0x18` and pre-authentication type 2 have the expected failure shape. |
| DC-01 Security 1102, record 1 at 18:42:26.6435322 | Eventlog provider, Level 4 and a namespaced `UserData/LogFileCleared` block. Earlier exported records have an older record-ID sequence, consistent with a retained pre-clear stream followed by the reset. |
| FILE-SRV-01 Security 4663, 271777 at 13:00:06.1459007 | The write-data mask `0x2` is narrower than the requested mask in 4656. Handle `0xc2f92927` and PID `0x4` persist from 4656 through the 4658 close. |
| APP-INT-01 syslog line 5 at 13:02:23.581402 | `<86>1`, sshd PID 3379505, successful public-key authentication and peer port 50169. PAM opens the same account under that PID. |
| Core Zeek DNS, `CjSGZKQ67xJaeVnCUfu` at 13:00:03.275026 | Numeric qtype 33, `SRV`, two answers and two TTLs, UDP port 53. Its connection has the same tuple, one packet each way and duration equal to the reported 1.320-ms DNS RTT. |
| Core Zeek TLS, `CjpD390TBx5fSDGtkpm` at 13:02:39.504949 | TLS 1.2 ECDHE-RSA AES-GCM negotiation. The certificate FUID `FkD1T5mNMvPMDpMbs0` connects TLS, files and X.509 records. |
| Core Zeek SSH, `CE24N6RHLxB6L2ip4z` at 16:02:00.181769 | TCP/22, `SF`, duration 958.885148 seconds and matching client endpoint `10.10.1.42:63944`. |
| MAC-MROSS-01 eCAR, `c8f21660-e8dd-4db0-91ed-ec7beef2c019` at 16:02:02.126 | Millisecond epoch, action `FLOW/CONNECT`, onboard direction `INBOUND` and the same client port and server tuple as the Zeek flow. |
| MAC-MROSS-01 Endpoint Security, global sequence 119 at 16:02:05.324230952 | `action_type=1`, `event_type=9` and `event.exec.target` observe the same PID 49188 as it takes the `sshd-session` image. |
| MAC-MROSS-01 Unified Log, 16:02:08.566504 | Writer and sender `/usr/libexec/sshd-session`, PID 49188, public-key acceptance from `10.10.1.42:63944`. The eCAR SSH login follows at 16:02:10.322 with that client tuple. |
| MAC-MROSS-01 Endpoint Security, global sequence 111 at 15:40:43.810295383 | Visual Studio Code PID 32785 and PID version 2489779 act on an editor temporary file. The create notification carries `existing_file` data with size 0. Close and rename preserve its device and inode, and close reports the new size of 2,012 bytes. |
| MAC-MROSS-01 Unified Log, 15:42:09.009673 | PID 0, `/kernel` writer and AppleSystemPolicy sender image. The text reports a policy decision about PID 47104 and MeetingAssist. I found no successful exec for that PID and image in the inspected ES or eCAR streams. |

### Correlation results and interpretation

- **Windows.** The Security population contains 792 successful logons and 381 logoffs. Five logoffs had no visible opener, compatible with sessions starting outside the observation window. Of 900 Security 4688 records, 893 joined the Sysmon creation sample. Across the Sysmon records tested, no process GUID changed PID or image, and no tested GUID activity appeared after its visible termination or before its visible creation. In Kerberos, the 20 reversed pairs appear across both machine and user accounts. Same-port matching and record IDs sharpen the issue. Audit publication order, cached credentials, and the lack of message-level evidence limit what can be inferred about the underlying AS and TGS request order.
- **Zeek.** I tested matching UIDs in DNS, HTTP, TLS, SMTP and SMB companion logs against the connection table of the same sensor. Of 14,818 scalar UID references, 14,817 resolved, with no matched tuple discrepancies or companion timestamps outside their connection window at microsecond tolerance. Separate array references, such as file `conn_uids`, were inspected where relevant. The SMB outlier has corroborating endpoint evidence, so the share access remains visible to a detection rule that searches both sources.
- **Linux.** The scheduled sysstat entries account for the regular `CRON` series. Ten hosts have one every ten minutes with a phase at minutes 5 or 6 past each ten-minute boundary, consistent with packaged or managed schedules. I excluded the scheduled periodicity from the score. SSH auth outcomes, PAM session lifecycles and daemon-specific message formats carry more weight in the Linux assessment.
- **macOS.** Each Endpoint Security export's observed layout is internally consistent under its own schema version, with the six-digit Unified Log timestamp, nanosecond ES timestamp and millisecond eCAR timestamp treated separately. Signed process data includes an audit token, PID version and code-signing fields. I joined 318 native process observations to normalized eCAR process records by host, PID, phase and PID version for exec. For PID 32785, the normalized lifecycle preserves the fork, exec and exit transition while file observations keep the editor identity and distinguish create, modified close, rename and unlink. The Unified Log policy row records a policy decision. The standalone normalized plist create/delete records establish file observations, while launch-item state would require its own registration or activation evidence.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `contract_gap` | Windows Security and Zeek Kerberos | 37 tightly paired TGT/TGS records on two DCs, 20 reversals by both timestamp and record ID | High. Same-socket pairing across many accounts suggests misordered correlated audit timestamps under a common event model. |
| `distribution_texture` | Zeek TCP connections | Core HTTP and LDAP, DMZ HTTP and TLS, over 10,000 established flows combined | High. Different workloads share a nearly identical mixture of directional shutdown and retransmission markers. |
| `distribution_texture` | macOS Endpoint Security file metadata | Five file creates on one Mac over almost four hours | Moderate. The allocation series starts at a round power of two and advances by one for every visible create. |
| `contract_gap` | Zeek SMB and Windows Security | One mapping record in core, corroborated on FILE-SRV-01 | Low. The endpoint confirms the share activity and the same-sensor connection record is missing from the export. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows event keys and encodings, Zeek JSON fields and the observed Mac event unions are coherent.
- **Temporal patterns:** 7 — Most lifecycles hold, while paired Kerberos audit times show repeated millisecond-scale reversals.
- **Cross-source correlation:** 8 — Socket, process, certificate and session joins are sound across nearly all tested records, with a Kerberos ordering caveat and one orphaned SMB record.
- **Behavioral realism:** 7 — Platform-native activity varies by role, while TCP history mixtures remain unusually similar across services.
- **Environmental consistency:** 8 — DC, file, web, mail, Linux and Mac roles align with source observations, with uniform-looking inode allocation in one file sample.

## Recommendations

- If synthetic, model new-TGT acquisition, cached-ticket use and the service-ticket audit as distinct cases. Preserve ordering for the new-TGT-dependent cases even at the submillisecond audit jitter seen here.
- If synthetic, condition TCP history and packet accounting on the workload, flow duration and observation point. Compare distributions of directional closing and retransmission markers separately for HTTP, TLS and LDAP.
- If synthetic, have file metadata reflect host filesystem allocations across the entire observation window, including intervening unreported allocations. Keep the inode stable through a file's observed lifecycle.
- If synthetic, audit the same-sensor SMB mapping-to-connection join at export time. Where an intentional source-specific drop explains an orphan, represent that collection behavior consistently.
