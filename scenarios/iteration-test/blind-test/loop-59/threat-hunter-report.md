# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 88  
**Synthetic-Confidence Score:** 76

## Executive Summary

The dataset supports several convincing pivots across Windows, Linux, macOS, and the network sensors. The strongest authenticity concern is a pair of separate RDP connections whose durations agree within 96 microseconds at 19 minutes and 52.107 seconds, despite different payload volumes and a 43-minute gap between their starts. Narrow authentication timing across additional hosts and a file-creation attribution discrepancy on the database server reinforce that finding.

## Evidence For Synthetic

- [distribution_texture] Two RDP transports on `zeek-core/conn.json` lines 6829 and 8035 use different UIDs and source ports, yet last 1192.106991 and 1192.107087 seconds. The streams carry 90,742 and 497,511 originator payload bytes. Windows Security confirms that they are separate legs of one desktop session. Their disconnect events also precede the respective Zeek connection ends by nearly identical intervals, 0.809 and 0.805 seconds. A session policy could account for similar timeouts, but the match at this non-round duration and precision is unusual.
- [distribution_texture] All 13 Windows Security 4624 Type 10 events joined to Zeek by source IP, source port and TCP/3389 fell 6.646–9.786 seconds after connection start. In a separate join, all 37 Linux `sshd` public-key accepts with visible port-22 transport fell 5.706–14.013 seconds after start, with a 9.846-second median. The repeating lower bounds span different target roles and several hours. Client, authentication and collection policies can constrain these distributions, so the limited window and sample size make this supporting evidence.
- [contract_gap] On DB-PROD-01, `bash_history/root.bash_history` lines 1–2 record shell redirection to `/tmp/rpt_0318.sql` at 18:15:17 UTC. `ecar.json` lines 520–521 record the `mysqldump` process at 18:15:18.024, then attribute creation of that same output file at 18:15:18.876 to the dump executable and its process UUID. The shell opens the redirection target before the dump executable starts. A normalized collector may assign logical ownership to the post-exec process, making this an attribution and timing concern whose weight depends on the export semantics.

## Evidence For Real

- On the Macs, both directions of SSH have matching tuples in Zeek and eCAR, closely followed by the appropriate Unified Log acceptance and an Endpoint Security-observed shell. The records distinguish keyboard-interactive/PAM from public-key authentication and show the local UID 501 after the server runs as root.
- On MAC-MROSS-01, Endpoint Security captures VS Code PID 32785 creating, closing and renaming a temporary file at 15:40:43.810–15:40:43.954. A later close of the renamed file at 16:20:22.451 preserves inode 4398046511704. This is a coherent application and filesystem lifecycle, with later atomic replacement visible under a different inode.
- The packet and application logs include short probes, resets, lost-byte indicators, TCP disconnects that preserve an authenticated Windows session, and SMB transport successes that coexist with account failures. These distinctions preserve useful investigative signal. For example, Zeek reports an established responder-reset SMB stream on port 49089, while the Windows target separately records a failed account logon.
- Role-specific background activity provides meaningful alternatives during the hunt. WS-EBROOKS-01 records a failed workstation unlock at 14:33:24.264, MAIL-FIN-01 has disabled-account batch failures for `svc_deploy`, and Postfix queue messages distinguish local from relayed delivery. MAIL-EDGE-01's `F9E843FA40` is visible in Zeek's SMTP acceptance and in separate local and remote delivery records for three recipients.

## Detailed Analysis

### Collection and orientation

The visible window is approximately 13:00–19:00 UTC on 2026-11-02. The 23 endpoint directories with eCAR records include 10 Windows hosts with Security and Sysmon, 11 hosts with Linux syslog, and two Macs with Endpoint Security and Unified Log exports. The eCAR records show 10 human-style session principals in addition to service and machine identities. Windows Security contains 17,390 XML events. The three Zeek `conn.json` files contain 23,841 rows, with additional firewall, IDS, proxy, web and protocol records. Endpoint/flow pairs place workstations on 10.10.1.x, internal services on 10.10.2.x, DMZ services on 10.10.3.x and DB-PROD-01 at 10.10.4.10. The scope supports a targeted hunt across ingress, authentication, process lineage and staging.

### Windows pivots

At 15:58–16:01, source 10.10.1.99 connects to WS-AJOHNSON-01 over SMB. The target's Security 4625 records show wrong-password results for multiple account names. The same address has a Kerberos network logon at 16:00:41.076, then a separate RDP logon at 16:01:24.744. The RDP source port 56032 joins Zeek UID `Cgvx65UuLbJbyiSuJ1` and the target's eCAR login on LUID `0x26fcbb3`. That establishes several events from one network address while leaving the source operator and credential origin open.

| Event | Initial RDP leg | Reconnected RDP leg |
|---|---|---|
| Zeek connection start | 16:01:18.098147 | 16:44:58.759803 |
| Source port | 56032 | 42493 |
| Zeek duration | 1192.106991 s | 1192.107087 s |
| Windows session observation | 4624 Type 10 at 16:01:24.744 | 4778 at 16:45:04.454 |
| Windows 4779 disconnect | 16:21:09.396 | 17:04:50.062 |

Both 4779 events and the 4778 carry LUID `0x26fcbb3`. The 4634 at 18:55:01.099 marks the eventual logoff. This is consistent with disconnect and reconnect semantics and allows an analyst to distinguish the desktop session from each transport. The sub-millisecond duration repeat is the authenticity concern.

### macOS action and privilege boundaries

On MAC-MROSS-01, Endpoint Security lines 39–43 show Homebrew curl PID 33968 at 13:48:41.210, exit status zero at 13:48:55.820, and a subsequent Bash exec as PID 34002 at 13:49:08.207 with the downloaded script named in its arguments. eCAR records creation of `connector-check.sh`, and the curl flow on source port 53811 joins Zeek and the proxy's successful inspected GET. Those are distinct download and execution observations. At 15:42:09.009, Unified Log's AppleSystemPolicy message states that it would not allow PID 47104, `MeetingAssist`. The visible record supports a denial and supplies no successful execution outcome for that app. The separate `endpoint-inventory.plist` create and delete records on both Macs establish filesystem activity by root processes. They supply no registration or activation decision.

For the first Mac-to-Mac SSH session, Zeek UID `CMpBIF5TXpAordeenzf` begins at 14:24:24.203715 from 10.10.1.41:49432 to 10.10.1.42:22. MAC-MROSS-02 Unified Log records PAM acceptance at 14:24:36.538885, and ES line 61 records the shell exec at 14:24:36.633124 under euid 501. The reverse session uses 10.10.1.42:63944, Zeek UID `CE24N6RHLxB6L2ip4z`, public-key acceptance at 16:02:08.566504 and shell exec at 16:02:08.675459. DHCP ties the client addresses to the Mac names. At 17:02:27.937, APP-INT-01 accepts the user name `maya.ross` with Linux UID 2176. The macOS local audit identity and the Linux account are independently evidenced privilege boundaries.

### Linux lateral activity and staging

WEB-EXT-01 accepts a root SSH session from 10.10.1.32:55537 at 14:39:37.135. Its eCAR records identify two scan processes under the resulting session, with 255 and 1,265 eCAR flow records between their respective process-create and process-terminate events. APP-INT-01 subsequently accepts root from the web server's 10.10.3.10:40944 at 15:15:13.406. Later APP-INT-01 opens the SSH connection from 10.10.2.30:40715 used for DB-PROD-01's root login at 18:15:10.145. These records establish source hosts and session boundaries. Attribution to a single operator is an inference.

The database host records `mysqldump`, subsequent compression and an outbound file transfer. Its transfer connection on source port 55021 matches receiver-side root authentication and a file creation on APP-INT-01 at 18:16:27.289. APP-INT-01 later reads the same local archive through a process that connects to FILE-LNX-01 on TCP/445 from port 39080. Zeek UID `CxvQb6SD6axLaGFX9I` records a 425,469-byte SMB write. FILE-LNX-01's `smbd_audit` lines 523–525 report successful open, write and close for the file under directory account `svc_mhsync`. This supports internal staging and preserves the distinction between the source Linux root process and the account presented to Samba.

Seven of 53 Linux `sshd` accepts lacked a matching Zeek connection in the supplied window, all after 18:02. For example, the 18:40 Mac-to-WEB-EXT-01 connection appears independently at both endpoints and has an accepted public-key login on the server. A connection continuing past the export boundary can account for the missing Zeek connection summary, so I gave those absences no weight.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Zeek conn and Windows Security | Initial and resumed RDP transport for one Windows LUID | High. Separate flows differ by only 96 µs in duration and have similarly timed disconnect records. |
| `distribution_texture` | Zeek, Windows Security and Linux syslog | 13 initial RDP logons and 37 matched public-key SSH accepts | Moderate. The lower bounds and narrow delays persist across hosts and roles. |
| `contract_gap` | Bash history and Linux eCAR | One database output file | Moderate. The file-creation attribution follows the eventual executable even though shell redirection opens the file before exec. |

## Realism Score by Category

- **Field format accuracy:** 9 — Native records and normalized fields generally retain the distinctions needed for investigative pivots.
- **Temporal patterns:** 6 — The repeated RDP duration and bounded authentication delays carry the strongest evidence of constructed timing.
- **Cross-source correlation:** 8 — IP, port, process, session and file pivots work across several boundaries, with one notable executable-attribution discrepancy.
- **Behavioral realism:** 8 — The records distinguish credential contexts, failed attempts, long-lived sessions and independently observed effects.
- **Environmental consistency:** 9 — The observed segmentation, service roles, platform-specific telemetry and operating noise fit together.

## Recommendations

- If this were synthetic, derive each RDP connection lifetime from its own observed session activity and terminating condition. Retain shared session identity over reconnects and exercise a documented timeout when a repeated duration has an environmental cause.
- If this were synthetic, vary transport-to-authentication timing using baseline measurements by client, auth method and target class. Include fast automated successes where the source profile supports them.
- If this were synthetic, render a redirection target's creation with the executable and timing of the open operation. If eCAR intentionally names the eventual output producer, preserve that attribution separately from the file operation's process identity.
