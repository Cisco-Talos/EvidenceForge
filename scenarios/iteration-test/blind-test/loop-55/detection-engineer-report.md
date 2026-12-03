# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Inconclusive  
**Verdict Confidence:** 76  
**Synthetic-Confidence Score:** 56

## Executive Summary

The Windows, Linux, macOS, Zeek, and firewall exports preserve source-specific representations and produce coherent results for most of the detection joins I tested. One SMB mapping refers to a missing Zeek connection even though both endpoint exports bound the session well inside the capture window. Repeated maintenance patterns and narrow RDP timing add some weight toward synthetic generation, while fleet policy, collection delay, and selective export could account for the visible exceptions.

## Evidence For Synthetic

- [contract_gap] In `zeek-core/smb_mapping.json`, the 17:35:24.870253Z mapping to `ClinicalExports` names UID `CA85o9gpoNb3K428f8` for TCP `10.10.1.22:33957 → 10.10.2.20:445`. The UID and tuple are absent from the supplied Zeek connection exports. The client eCAR file identifies the socket owner as `smbclient`, PID 114134, and records its exit at 17:35:29.920Z. The server Security file records the corresponding Type 3 logon, object access, and logoff by 17:35:28.7087164Z. Core Zeek logged 56 other connections within one minute of the mapping. The missing connection prevents a reliable UID-based join for an otherwise corroborated activity.
- [distribution_texture] Ten Linux hosts spanning workstation, laptop, application, mail, file, proxy, monitoring, and web roles each emit exactly 36 CRON records for the same sysstat job, with the 360 records falling within 0.021–0.337 seconds of their scheduled minute. Each of these ten hosts also has exactly one five-message anacron chain. The recurring CRON schedule is plausible on managed systems. The identical selection of jobs and event counts across those roles gives the background a uniform appearance. Examples include 13:05:00.072446Z on APP-INT-01 and 13:05:00.189249Z on LT-MRIVERA-02.
- [weak_signal] All 13 visible Security 4624 Type 10 records join to successful TCP/3389 connections with authentication 6.646–9.786 seconds after the connection starts. The median is 8.437 seconds across five destination hosts. Examples include FILE-SRV-01 record 272053 at 7.663 seconds and MAIL-FIN-01 record 1448278 at 9.786 seconds. Shared Windows clients and authentication settings could produce a concentrated distribution, and the sample is small.
- [weak_signal] Normalized macOS SSH logout records trail the corresponding server-side Endpoint Security `sshd-session` exits by 12.754 and 15.624 seconds. For the session to MAC-MROSS-02, Zeek closes at 14:34:59.581772Z, the ES daemon exits at 14:34:59.997937853Z, and eCAR logs out at 14:35:15.622Z. The reciprocal session to MAC-MROSS-01 shows the same relationship at 16:17:59.066917Z, 16:17:59.997641469Z, and 16:18:12.752Z. This could reflect delayed reporting or session-accounting semantics. The eCAR records alone would overstate observed transport duration by approximately 14–16 seconds if treated as packet timestamps.

## Evidence For Real

- The Security exports preserve Security-specific SIDs, access-mask and message-resource encodings, audit keywords, seven-digit system timestamps, and Microsoft-Windows-Eventlog `UserData` for 1102. The Sysmon files keep channel-specific EventData, `UtcTime` precision, and case-sensitive field names. All 895 Sysmon process-create records have a ProcessGuid time component that falls in the same whole second as `UtcTime`, and all observed use of the same GUID maps to one PID per host.
- The Windows audit chain distinguishes remote logon, access-mask request, actual access, and handle close. On FILE-SRV-01, Security records 273429–273431 preserve handle `0xf9814ac0` across 4656, 4663, and 4658. The request is `0x120089` and the exercised right is the narrower `0x1`.
- Zeek distinguishes packet accounting from reassembled payload, retains failure states and capture gaps, and omits certificate-chain fields on TLS 1.3 sessions. The assumption of a complete IPv4/TCP packet accounting ledger held for every TCP conn with zero missed bytes I checked. TCP rows that failed this simple calculation all declared capture gaps, where the stream's inferred bytes and observed IP bytes need not add up.
- Linux accepted-authentication, PAM and network flow records resolve into different lifecycle stages. On APP-INT-01, the `sshd` PID and port connect the public-key acceptance to a later PAM close and to the core sensor's TCP/22 observation.
- The macOS data captures PID-version transitions at exec, stable file identity through rename, and different identities when a target path is replaced. The first Mac's Unified Log security-policy message at 15:42:09.009673Z identifies the kernel writer and AppleSystemPolicy sender for MeetingAssist. The reviewed ES and eCAR streams show no successful execution of that image. The message supports a policy decision, and process or file effects would require independent evidence.
- Firewall NAT, connection teardown, and denied-traffic observations differ in ways expected from the device's vantage point. In this sample, 453 ASA deny-to-Zeek five-tuple matches within three seconds all resolve to Zeek `S0` connections. The ASA teardown durations checked against matched build timestamps had no difference above three seconds at the available second-level precision.

## Detailed Analysis

### Scope and detection joins

I parsed 17,390 Security and 11,454 Sysmon XML events across ten Windows hosts, 38,225 eCAR JSON rows, 23,841 Zeek connection rows across three sensors, 334 Endpoint Security messages, and five Unified Log records. I checked 14,354 DNS, HTTP, and TLS records against their sensor-local `conn.json` UIDs and socket tuples. All of those records matched, and all fell within the visible connection interval with a 10 ms tolerance at the end. The core SMB mapping file contains 140 records, with the single UID gap documented above. Capture filtering or a missing export row could account for that gap in real data.

Of 381 Security 4634 records, 376 join to an earlier same-host 4624 with the same logon ID, logon type, user, and SID. Five lacked a visible start, which is compatible with a bounded collection window. I found no inversion for Sysmon process lifecycle references when the corresponding create or terminate event with the same GUID was visible. Record IDs on DC-01 Security restart at 1 with event 1102 at 18:42:26.6435322Z. Earlier records remain in the delivered combined export, consistent with collecting them before the clear. The ES source declares message version 11. Platform clues include Windows provider metadata and `WinSxS` paths, Linux systemd and PAM, and Apple's ES audit tokens and Unified Log process paths. Specific host OS builds are uncertain from this sample.

### Representative records

All times are UTC on 2026-11-02. Windows IDs in the locator column are `EventRecordID` values and ES sequence numbers are `global_seq_num` values. Host labels below omit the shared DNS suffix.

| Source and locator | Time | Field and detection check |
| --- | --- | --- |
| DC-01 Security 28245269, Event 5156 v1 | 13:00:06.9109794 | Delivery to destination port 514 uses WFP's numeric protocol 17, decimal `ProcessID=2376`, and an NT device path for `svchost.exe`. |
| DC-01 Sysmon 3288907, Event 3 v5 | 13:00:07.1941846 | The same UDP five-tuple and PID match Security. The source-specific event uses `Protocol=udp` and `Initiated=true`. |
| DC-01 Security 28245303, Event 4688 v2 | 13:01:12.1022441 | `NewProcessId=0xdec`, creator `ProcessId=0x924`, and `NewProcessName` identifying WmiPrvSE resolve to child PID 3564 and parent PID 2340. |
| DC-01 Sysmon 3288914, Event 1 v5 | 13:01:11.8755431 | Same image and child/parent PIDs as the 4688 above. `ProcessGuid` and `ParentProcessGuid` are separate, with hash values labeled by algorithm. |
| DC-01 Security 28245408, Event 4624 v2 | 13:04:12.7309522 | Kerberos Type 3 logon for FILE-SRV-01$ uses mapped IPv4 `::ffff:10.10.2.20` and logon ID `0x53b76ca`. |
| DC-01 Security 28245420, Event 4634 v0 | 13:04:36.9338692 | The logoff preserves the logon ID, SID, account and type from 28245408. |
| DC-01 Security 28246922, Event 4768 v0 | 13:34:46.6884680 | Successful TGT request from a workstation machine account names `krbtgt`, service SID ending in `-502`, and preauthentication type 2. The prior observed 4769 events can belong to cached tickets or earlier sessions. |
| DC-01 Security 1, Event 1102 v0 | 18:42:26.6435322 | The provider switches to Microsoft-Windows-Eventlog. Actor fields are in namespaced `UserData/LogFileCleared`. |
| Zeek core conn `CjSGZKQ67xJaeVnCUfu` | 13:00:03.275026 | UDP DNS has one packet per direction, IP totals of 74 and 195 bytes, and payload totals of 46 and 167 bytes, consistent with a 28-byte IPv4/UDP overhead. |
| Zeek core DNS `CjSGZKQ67xJaeVnCUfu` | 13:00:03.275026 | Same tuple as conn. The `SRV` query has `qtype=33`, two answers, two TTLs and an RTT equal to the sensor's two-packet connection duration. |
| Zeek core TLS `CjpD390TBx5fSDGtkpm` | 13:02:39.504949 | Full TLS 1.2 handshake with a version-compatible cipher and certificate file UID `FkD1T5mNMvPMDpMbs0`. |
| Zeek core X.509 `FkD1T5mNMvPMDpMbs0` | 13:02:39.516521 | End-entity certificate subject agrees with the TLS SNI for LOG-MON-01. Certificate fields use Zeek-style dotted keys and the observation is inside the certificate's validity interval. |
| Zeek core SMB mapping `CA85o9gpoNb3K428f8` | 17:35:24.870253 | Share mapping has a plausible TCP tuple and corroboration from both endpoints. The corresponding Zeek connection row is missing. |
| APP-INT-01 syslog, sshd PID 3379505 | 13:02:23.581402 | Accepted public key from `10.10.1.35:50169`, with core Zeek transport opening at 13:02:16.598874Z. |
| APP-INT-01 syslog, sshd PID 3379505 | 14:00:44.591891 | PAM session closes on the same daemon PID 1.152 seconds after the corresponding Zeek transport close. |
| MAC-MROSS-01 ES sequence 16 | 13:07:32.734331898 | Version 11 `fork` notification identifies launchd PID 1 as actor and PID 29954 with PID version 2486919 as child. Child executable metadata still describes the inherited launchd image. |
| MAC-MROSS-01 ES sequence 17 | 13:07:32.739261183 | The `exec` notification retains the old image on the actor and records xpcproxy as the target, PID 29954 and PID version 2486920. Normalized eCAR retains one process identity across distinct execution identities. |
| MAC-MROSS-01 ES sequence 113 | 15:40:43.953903125 | Rename from a temporary file to `review-notes.md`, with inode 4398046511106 retained by later native close records. The eCAR row preserves a stable object UUID through that rename. |
| MAC-MROSS-02 Unified Log, `sshd-session` PID 210 | 14:24:36.538885 | The message identifies keyboard-interactive/PAM and source `10.10.1.41:49432` after Zeek connection `CMpBIF5TXpAordeenzf` opens at 14:24:24.203715Z and before the eCAR login at 14:24:37.274Z. |

The ASA and Zeek differences were assessed using the visible socket and time relationships. I treated Windows pre-window logons, in-flight transport, selected Sysmon event types, source-native event keys, and normalized eCAR fields according to their respective source semantics. Counts and quantization checks use the records as supplied.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on assessment |
| --- | --- | --- | --- |
| `contract_gap` | Zeek SMB and conn, corroborated by Linux and Windows endpoints | 1 of 140 core SMB mappings | Strongest issue. The endpoints show an in-window SMB socket with a short-lived owning process and a closed server session, but the mapped sensor UID and tuple are missing from conn. |
| `distribution_texture` | Linux syslog | 360 equivalent CRON messages and ten five-message anacron chains across ten host roles | Moderate weight. Fleet policy can account for a common schedule. Repeated event selection across diverse roles creates a visible uniform pattern. |
| `weak_signal` | Windows Security and Zeek core | 13 RDP logons across five destinations | Low weight. The narrow connect-to-logon band merits comparison with a larger sample from different client and network conditions. |
| `weak_signal` | macOS ES, normalized eCAR, Zeek core | Both visible Mac-to-Mac SSH sessions | Low weight. Native end timestamps agree closely and both normalized logout times add a larger lag, which may reflect reporting behavior. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows provider differences, Zeek keys and types, and macOS audit-token fields parse consistently in the checked records.
- **Temporal patterns:** 8 — Most tested ordering is coherent. The RDP timing band and redundant maintenance schedule have limited variation.
- **Cross-source correlation:** 8 — Most exact joins succeed. The corroborated SMB session lacks a core Zeek conn row and macOS eCAR SSH logout timing needs source context.
- **Behavioral realism:** 8 — File operations, SSH stages, and firewall actions preserve distinct lifecycles. Linux maintenance activity repeats uniformly across host roles.
- **Environmental consistency:** 8 — Services and visibility generally fit their observed host roles. Common Linux job selection across unlike hosts could reflect centralized management.

## Recommendations

- If this were synthetic, retain the core Zeek connection for the SMB mapping on `10.10.1.22:33957 → 10.10.2.20:445`. If the missing row represents a deliberate collection condition, make that condition visible in the sensor or export metadata.
- If this were synthetic, represent the normalized Mac SSH session close consistently with the source definition of the eCAR timestamp. Where reporting delay is intentional, expose the distinction between occurrence time and observed time so a SIEM can calculate the right duration.
- If this were synthetic, keep periodic CRON jobs fixed where supported by fleet policy and vary supplemental maintenance content by platform image and host role. Derive the wider RDP timing distribution from observed client, network, and authentication conditions when their variation is available.
