# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 92  
**Synthetic-Confidence Score:** 83

## Executive Summary

Five failed logons for `svc_mgmt` join on exact ports to SSH and SMB streams whose reported packet budgets cannot support the application exchanges recorded by the destination hosts. The strongest counterevidence is the consistency of successful activity across native and normalized endpoint logs, packet-derived telemetry, and application audit records, including a Windows RDP reconnect and competing writes to a clinical research file share.

## Evidence For Synthetic

- [hard_contradiction] Three Linux OpenSSH servers report `Failed password` for `svc_mgmt` on exact source tuples around 16:09 UTC. Their Zeek captures each show just four packets per direction, including connection setup and teardown, and all report `missed_bytes=0`. APP-INT-01 source port 35135 (`CCuFdJRcXuRSXDo2kl`), FILE-LNX-01 port 56378 (`CHqZIhRCGgaSBOYf8o`), and DB-PROD-01 port 48565 (`CwdFRXCFCQi6KRS1b`, also `CaBqlUTt6LYY38jrb` on the DB sensor) lack room for the successive application turns required by an OpenSSH password attempt. This conclusion assumes the reported packet counts and histories represent the connections they describe.
- [hard_contradiction] Two Windows `svc_mgmt` failures show the same problem over SMB. FILE-SRV-01 Security 4625 record 272822 and `zeek-core/conn.json` line 6985 agree on `10.10.2.27:60705 → 10.10.2.20:445`. The Zeek history `ShADadr` with three origin packets leaves one client data packet after the SYN and pure ACK. Even SMB negotiation followed by the first session setup requires a second client request once the server has responded. DC-02 record 25382314 explicitly reports NTLM V2 on `10.10.3.10:48315 → 10.10.2.11:445`, yet both Zeek sensors show four packets each way through FIN teardown. The two protocol families point to the same trace-construction problem.
- [contract_gap] On the three failed Linux SSH attempts, eCAR records the failed login 23, 48, and 69 milliseconds after the target's inbound FLOW. The same-host native syslogs put the failed password 329, 562, and 292 milliseconds after sshd's own connection notification. sshd has already accepted the socket when it logs the notification, so the eCAR gap compresses a longer interval later in the same exchange. Different timestamp or intake semantics could explain some of the discrepancy. The repeated subtype-specific pattern supports the packet finding and is counted as part of the same defect.
- [distribution_texture] Ten Linux hosts report exactly 36 `CRON` rows each, every one for `sysstat`. All 360 rows fall within the first 0.337 seconds of one of two ten-minute schedules, offset only by one minute. The hosts span a desktop, laptop, file server, mail tiers, web server, proxy, application server, and monitoring server. Centrally managed OS images and a narrow export filter could produce much of this pattern, so it carries modest weight.

## Evidence For Real

- Windows Security IDs 4624, 4779, 4778, and 4634 preserve RDP logon ID `0x26fcbb3` across an original connection from `10.10.1.99:56032`, disconnect, reconnect from source port 42493, second disconnect, and eventual logoff. Each connection has its own Zeek tuple and lifetime.
- Mac-to-Mac SSH joins through DHCP host attribution, exact Zeek tuples, eCAR transport and session records, native accepted-auth messages, and Endpoint Security process trees. The receiving ES shell inherits a local user identity following authentication, and the source-side SSH client and server session processes exit around transport closure.
- The Samba investigation discriminates between competing writes. The 15:13 Mac write to `pipeline-manifest.json` and the 15:26 Linux write have different sizes and hashes. Subsequent reads from Windows and a second Mac match the later Linux write. A neighboring `sharing_violation` shows an open that did not result in a write.
- The background supports plausible alternative leads. It includes role-specific DNS and Kerberos use, failed desktop sign-ins, routine RDP between administrative systems, DHCP renewals, Linux maintenance, changing TLS/HTTP traffic, mail relays, web scans, and active Samba shares. Native and network source timestamps have measurable offsets. The offsets explain some apparent inversions and matter to a real hunt.

## Detailed Analysis

### Collection and approach

The observed window is 2026-11-02, approximately 13:00–19:00 UTC. The 38,225 eCAR records run from 13:00:01.993 to 18:59:47.831. The dataset has 23 named endpoint hosts with eCAR, including ten Windows Security/Sysmon hosts, eleven hosts with Linux-style syslog, and two Macs with Endpoint Security and Unified Log exports. Observed addresses cluster in `10.10.1.x` through `10.10.4.x`, with workstation, internal-service, perimeter web/proxy, and database roles inferred from DHCP, local processes, and traffic. DHCP explicitly identifies `10.10.1.41` and `.42` as the two Macs and `.99` as LT-MRIVERA-02. Named human identities recur alongside machine accounts, UNIX system users, and service principals.

Zeek recorded 12,425 core, 10,971 DMZ, and 445 database-sensor connections, including overlapping observations. The core's largest families were DNS (3,358), HTTP (2,734), Kerberos (1,986), LDAP (1,134), SMB (456), and syslog (359), with 61 SSH and 16 RDP connections. The DMZ saw 3,523 TLS and 3,046 HTTP flows. The DB sensor saw 298 MySQL flows, all from `10.10.3.10` to `10.10.4.10:3306`; the DMZ sensor observed those same flows. There were 27,098 ASA rows, 5,029 proxy rows, and 171 Snort alerts. Core hourly connection counts varied from 1,625 to 3,170. The observed source mix gives a hunter several independent ways to locate and validate a lead. The six-hour view provides limited evidence about the organization's traffic outside this interval.

I joined network records by address, port, protocol, and time, kept Zeek UIDs sensor-local, joined Windows activity by host and logon or process identity, and distinguished session authentication from file access. Across the Windows Sysmon files I checked visible dependent process records against matching create/exit GUIDs, and across the two Mac Endpoint Security streams I checked same-PID and PID-version lifecycles. Those checks found coherent lifecycles.

### Failed authentication transport

The target Linux records and nearest Zeek connections are below. Times are UTC. Host prefixes in the source references omit the common `.meridianhcs.local` suffix.

| SSH target and source port | Native password failure | Zeek connection | Origin / responder packets and payload |
|---|---|---|---|
| APP-INT-01, 35135 | `syslog.log` 165, 16:09:27.832070 | `zeek-core/conn.json` 6993, `CCuFdJRcXuRSXDo2kl` | 4 / 4, 1,040 / 422 bytes, `ShADadfF` |
| FILE-LNX-01, 56378 | `syslog.log` 304, 16:09:27.816170 | `zeek-core/conn.json` 6994, `CHqZIhRCGgaSBOYf8o` | 4 / 4, 1,238 / 853 bytes, `ShADadfF` |
| DB-PROD-01, 48565 | `syslog.log` 127, 16:09:24.143406 | `zeek-core/conn.json` 6987 and `zeek-db/conn.json` 237 | 4 / 4 on both sensors, 1,681 / 854 bytes, `ShADadr` |

The histories account for SYN, SYN-ACK, pure ACKs, and FIN or reset. The remaining application packets would have to carry identification, key exchange, transition to protected transport, and password authentication. Several of those stages depend on peer replies, so consolidating payload within a single send cannot supply the missing turns. The DB example has the same budget on a second sensor. The fourth failed OpenSSH login located by exact source address, source port, and time has a materially different shape. At 15:30 on LOG-MON-01, source port 55208 joins to `CFTgWBkH0qFE9NWEaL` with 5 / 14 packets and 2,518 / 14,015 payload bytes. Across the Linux syslogs I found 53 explicit `Accepted` lines and matched 46 to a Zeek SSH connection with the same source IP and port within three minutes. None of those 46 had a direction below six packets.

The SMB evidence is orthogonal to the SSH password mechanics. On FILE-SRV-01 the native 4625 identifies `NtLmSsp`, a Type 3 attempt and disabled-account substatus for the same source port that Zeek represents with one client data packet. On DC-02 the `NtLmSsp` record additionally identifies NTLM V2. Its core and DMZ connections show the same 4 / 4 packet budget and full TCP close. These failed flows share `missed_bytes=0`; an undisclosed capture policy or reconstruction could affect the indicated packet budgets. The profile is difficult to square with two sensors agreeing and other successful and failed connections carrying more plausible counts.

### Remote access and privileged activity

WS-AJOHNSON-01 Security record 130561 observes a Type 10 logon at 16:01:24.744 on client port 56032. Zeek core `Cgvx65UuLbJbyiSuJ1` opens at 16:01:18.098 and projects a 16:21:10.205 close. Security record 130649 observes the first disconnect at 16:21:09.396. A new Zeek connection, `CINoqpJHnLzBfLV3vX0`, opens at 16:44:58.759 from the same IP on port 42493. The same Windows session reconnects at 16:45:04.454 (4778 record 130735), disconnects at 17:04:50.061 (4779), and logs off at 18:55:01.099 (4634). The renewed port and late logoff remain compatible with a disconnected terminal session. Across exact Windows Filtering Platform and Zeek tuples, WS-AJOHNSON-01's timestamp is usually about 0.8 seconds earlier than the core sensor, accounting for the disconnect times.

The same logon contains a strong process-investigation lead after the reconnect. Sysmon record 31190 gives PID 6048 and High integrity for `ms-index-service.exe` at 16:45:04.415. Records 31195 and 31196 tie the same GUID to access and a remote thread in `lsass.exe` PID 4292. eCAR lines 742 and 755–757 agree on actor, target, logon ID, and event progression. The records support a thread-creation observation. Credential retrieval and any relationship to later account activity remain unverified. On DC-01 the SID ending `-2428` can independently be followed from account creation (Security 4720 at 17:15:06.189), password and account changes, to the Domain Admins add (4728, record 28256604 at 17:15:11.004), then account deletion after an 1102 log-clear event. The group add and deletion are observable effects with their own identity and audit trail.

On the Macs, Zeek UIDs `CMpBIF5TXpAordeenzf` and `CE24N6RHLxB6L2ip4z` identify SSH in opposite directions. For the first, MAC-MROSS-02's Unified Log accepts `maya.ross` by keyboard-interactive PAM at 14:24:36.538 from `10.10.1.41:49432`. ES lines 59–61 tie the accepted-auth PID 210 to forks and the resulting `/bin/zsh`, and eCAR line 185 records the same tuple and user. The reverse connection uses port 63944 and public-key auth at 16:02:08.566 on MAC-MROSS-01. Its native ES lines 111–113 likewise lead from the receiving SSH process to a shell. APP-INT-01 later records a distinct Linux SSH login on port 63885 with local UID 2176 and logind session 243 for the same username; the Mac shell uses UID 501. Those are host-local identities in distinct namespaces. eCAR's Mac SSH logout rows trail native process exit by about 13–16 seconds, a difference consistent with session state tracking and endpoint notification using different closure milestones.

### File and transfer evidence

MAC-MROSS-01's port 53811 connects to the proxy and yields a successful inspected response for `connector-check.sh` at 13:48:44. Proxy lines 663–664 share `PT-603169b6f5b2f5f4`; Zeek core UID `CxdSRCApwzrMJiXHT`, native ES curl execution at 13:48:41.210, and eCAR file creation at 13:48:45.081 support a download. A later ES event observes `/bin/bash` execution at 13:49:08.207. At 15:42:09.009 a separate Unified Log message from the kernel reports that security policy would disallow the MeetingAssist image. That message supplies no successful execution of that image. The root LaunchDaemon plist create/delete records concern a different path and establish filesystem actions. Repeated `sw_vers` launches by launchd provide additional process observations. Attribution to specific launch-item registration or activation would require a job-level link.

On FILE-LNX-01 the 15:13 Mac write pairs server audit line 204 with Zeek UID `CSDi4unxD5DNuIWw5DX`, 71,993 bytes and SHA-256 beginning `44d6d2f6`. The 15:26 write from `10.10.1.22` pairs audit line 230 with `CWlCvFHNpzKw0TfmE`, 68,985 bytes and hash prefix `bc02b5c3`. Reads on `CPL9M4MmLbI20xvlF` at 18:01 and `CAGXhwFGwSD7X46XwoQ` at 18:42 match the latter write byte-for-byte in the available hash evidence. At 18:18, DB-PROD-01 and APP-INT-01 eCAR, an SSH transport with 449,083 origin bytes, and later SMB payload of 425,469 bytes support staging `rpt_0318.sql.gz` from DB through APP to the Samba share. The Linux root client process and the directory SMB identity `svc_mhsync` are different principals. DC-02 Security 4776 record 25385639 shows successful validation for that account from APP-INT-01 at 18:18:57.713. Exact WFP-to-Zeek matches on DC-02 show an offset near +0.78 seconds across DNS, Kerberos, LDAP, and SMB. Adjusted for that offset, validation plausibly precedes the Zeek share mapping at 18:18:56.998. FILE-LNX-01's own native authentication, tree connection, write, and close are also ordered.

A separate outbound upload is observable at 17:15. WS-LNGUYEN-01 eCAR follows archive creation and read. Proxy line 3312 reports 200, and DMZ HTTP records 2090 and 2091 record the same 1,573,258-byte request body and archive name on the client and external proxy legs. The associated file records report 1,572,864 archive bytes per leg. This supports transmission to the observed endpoint. The archive's contents and any connection to the 18:18 share write remain unverified.

## Synthetic Indicator Summary

| Category | Affected sources | Scope | Score impact |
|---|---|---|---|
| `hard_contradiction` | Linux OpenSSH syslog and Zeek core/DB | Three SSH password failures across APP-INT-01, FILE-LNX-01, DB-PROD-01 | High. Observed control packets leave too few peer-dependent application exchanges. |
| `hard_contradiction` | Windows Security and Zeek core/DMZ | Two Type 3 failures across FILE-SRV-01 and DC-02 | High. Reproduces the packet-budget issue in a separate authentication protocol, with multi-sensor confirmation for DC-02. |
| `contract_gap` | Linux eCAR and syslog | The same three SSH failures | Supports the transport finding. The endpoint timing independently compresses the authentication interval. |
| `distribution_texture` | Linux syslog | Ten hosts, 360 CRON rows covering six hours | Low. The observed schedule and job mix are uniform across roles, with a plausible shared-image explanation. |

## Realism Score by Category

- **Field format accuracy:** 8 — Native Windows, Linux and Mac records retain useful process, audit, and account distinctions. The packet-budget defect concerns the reported activity across sources.
- **Temporal patterns:** 7 — Connection and hourly distributions vary, and sensor offsets are coherent. Failed SSH timing is locally compressed, and visible cron is highly uniform.
- **Cross-source correlation:** 7 — Exact joins work across Windows, Mac, proxy, and SMB. The failed transport joins expose a concrete protocol inconsistency.
- **Behavioral realism:** 7 — RDP reconnects, distinct account scopes and competing file writes resemble operational evidence. Five failed authentication flows lack the transport their host-side results require.
- **Environmental consistency:** 8 — DNS and directory activity, client and server roles, a distinct database segment, and share access patterns support the inferred deployment.

## Recommendations

- If this were synthetic, derive the packet counts, histories, byte budgets, and timing of failed SSH and SMB flows from the application stage they reached. A failure at the password or account-status stage should carry the preceding negotiation evidence. Early transport failures should carry only the results they actually reached.
- If this were synthetic, preserve a consistent ordering for transport open, credential evaluation, and close in endpoint views. Preserve the meaning of each timestamp and document intake or clock offsets so investigators can compare syslog and eCAR without inferring impossible delays.
- If this were synthetic, reflect host roles in the observed scheduled job mix or document the filtering that made all visible cron rows belong to `sysstat`. Keep the regular schedule where it is supported by the platform.
