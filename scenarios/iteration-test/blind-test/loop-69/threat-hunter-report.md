# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 88  
**Synthetic-Confidence Score:** 77

## Executive Summary

The records support credible hunts across Windows, Linux and macOS, with native authentication, process and network evidence agreeing on many consequential details. The strongest synthetic signal is the timing of three separate RDP connections that serve one Windows logon session and each last approximately 776.137 seconds, within 1.705 milliseconds of one another despite materially different traffic. A short SSH failure cluster and unusually homogeneous cron exports add weight, with room for collection artifacts to explain parts of both findings.

## Evidence For Synthetic

- [distribution_texture] `zeek-core/conn.json` gives three established RDP connections from `10.10.1.99` to `10.10.1.35:3389` durations of `776.136494`, `776.138199` and `776.137111` seconds, on distinct source ports `46681`, `47763` and `50855`. The responding endpoint logs a disconnect for each one. Responder payload varies from 186,856 to 1,666,092 bytes. The other 16 complete RDP connections in the same sensor have individually distinct durations when rounded to centiseconds. A client-side timer remains possible, but the common duration to within 1.705 ms is unusual even within a single persistent desktop session.
- [contract_gap] In the `svc_mgmt` failure cluster, tuple-confirmed SSH authentication messages repeatedly fall outside the recorded transport interval. `FILE-LNX-01/syslog.log` logs a connection at 16:25:09.407682 and a bad password at 16:25:10.237682 on client port `64751`. Core Zeek UID `CudvaPmLMAeHAzcnBDJ` ends at 16:25:06.153280, having recorded only 0.393986 s and a responder reset. The native interval from the connection message to the bad password is 0.830 s. `LOG-MON-01` port `34736` and `PROXY-01` port `49897` also report failed authentication after their sensor closes on the raw timestamps. Clock offsets and daemon logging latency complicate comparisons across hosts. The relative timing on FILE-LNX-01 and the reset-versus-close descriptions make the discrepancy harder to explain solely by a constant clock offset.
- [distribution_texture] Every Linux syslog export containing `CRON` has exactly 36 records for that program over six hours. Across ten such hosts, the only visible cron job is for `sysstat`, always on one of two ten-minute phases. On `LT-MRIVERA-02` the sequence runs from 13:05:00.207075 to 18:55:00.298466. On `WEB-EXT-01` it runs from 13:06:00.239667 to 18:56:00.316404. Both endpoints have other diverse syslog content. A centrally deployed job with a collection filter could yield this pattern, so this finding carries low weight.

## Evidence For Real

- Windows session behavior is internally identifiable. On `WS-AJOHNSON-01`, Security 4624, 4778 and 4779 show a Type 10 session, two reconnects and three disconnects that retain logon ID `0x278d30f`. Zeek identifies three separate transport connections. Sysmon Events 10 and 8 later record access to LSASS and a remote thread using the same source/target process identifiers and thread context as the normalized eCAR records.
- The two Macs sustain believable native pivots. The 14:24 connection to MAC-MROSS-02 uses keyboard-interactive PAM, while the reciprocal 16:02 connection to MAC-MROSS-01 records ED25519 public-key authentication. Both can be followed from Zeek through the destination Unified Log into Endpoint Security user-shell creation and exit. The first uses a shell with no visible TTY and the second uses `/dev/ttys001`. Normalized eCAR session identities remain distinct.
- Protocol and application details provide useful controls. A core Zeek SMB session at 13:04:44.043532 shows a read of the scheduled tasks policy under SYSVOL on DC-02. At 13:09:03.952194, MAIL-EDGE-01 Postfix queue ID `94CB7CDEF` shows a successful delivery to a relay on TCP/25 with a `2.0.0` DSN. The same relay address appears in core Zeek SMTP earlier in the mail transaction window. The visible network includes DNS, DHCP renewals, role-appropriate Kerberos and LDAP, and zone-specific traffic.

## Detailed Analysis

### Collection scope and baseline

I parsed the endpoint JSON, Windows XML, Zeek protocol JSON and Linux syslog for recurring keys, timestamps and activity classes. The main observation window is 2026-11-02 13:00–19:00 UTC. Twenty-three hosts publish eCAR, including ten with Security and Sysmon XML, eleven with Linux syslog, and two with macOS Endpoint Security and Unified Log records. Linux Bash histories, Mac zsh histories, web and proxy access telemetry, Cisco ASA and two IDS feeds add context. The 26 observed eCAR session principal strings include people, machine accounts, built-in service identities and failed-attempt identities. They are observations of names, with independent local and domain namespaces.

Endpoint address and role pivots place workstations on `10.10.1.x`, central directory and application services on `10.10.2.x`, a web and an explicit proxy endpoint on `10.10.3.x`, and DB-PROD-01 at `10.10.4.10`. The core, DMZ and database sensors have 12,044, 9,711 and 437 Zeek connection rows respectively. These are sensor record counts. For example, the same MAC-MROSS-02 to DB-PROD-01 SSH tuple appears with different UIDs at core and database sensors. The core sensor sees 1,661 to 3,156 rows per hour, with a clear peak in the second hour. The database sensor is dominated by TCP/3306 with 283 rows, while the core has 3,230 connections to port 53 and 2,097 to port 88. Role-specific mix and variable hourly counts make the baseline useful for hunts. Neither the six-hour capture nor the configured source selection justifies extrapolating to whole-day collection breadth.

I found no same-host reference more than one second after an eCAR process termination for the matching source process UUID. In the three Zeek sensors, single-connection file observations with zero reported missed bytes fit the matched-direction connection byte totals. The sampled protocol companions were overwhelmingly inside their matching network intervals. These checks help isolate the timing concerns to particular activity families.

### Windows authentication and lateral movement

The lead originates from a Linux endpoint, `LT-MRIVERA-02` at `10.10.1.99`. At 16:00:27–38, `WS-AJOHNSON-01/windows_event_security.xml` records three failed network logons for different accounts from that address, followed by successful Type 3 NTLM for `aisha.johnson` at 16:00:40.8057154. The failures join to core Zeek by client ports `40503`, `36561` and `44834`. The successful Type 3 event reports `IpPort=0`, so its evidence is at the actor, host and time level. A subsequent RDP connection and Type 10 logon on client port `46681` are unambiguous.

| Client port | Zeek UID | Zeek start UTC | Duration (s) | Windows Security 4779 UTC |
|---|---|---|---:|---|
| 46681 | `CyOlnD4f6hZNWx42Ny` | 16:01:17.542322 | 776.136494 | 16:14:12.8598471 |
| 47763 | `CpWH4vCR7rI1ChwbgQB` | 16:20:20.324221 | 776.138199 | 16:33:15.6647446 |
| 50855 | `CdyxZAjtrz6ssHwyai` | 16:44:58.758949 | 776.137111 | 16:57:54.0751717 |

Security 4778 records the two reconnects at 16:20:25.7089506 and 16:45:04.2512343. All three transports are `SF` with the same client-first FIN ordering in `history=ShADadfF`, with markedly different packet counts and application volumes. In this series, repeated Windows event linkage gives confidence that these are separate lifetimes. The timing anomaly comes from the measured durations, independent of how many data sources match.

The third transport links to actual endpoint activity. In the same Windows session, Security 4688 records an elevated `ms-index-service.exe` process at 16:45:04.4008803. Sysmon 10 records PID 6004 receiving access mask `0x1FFFFF` to LSASS PID 4292 at 16:45:07.6420128. Sysmon 8 records a remote thread in that target at 16:45:07.7823025. This supports a process-injection finding and investigation of credential access. The thread record alone does not establish a credential dump or identify material obtained.

At 17:00:10.9151042, DC-01 Security 4624 records Type 3 Kerberos authentication from the workstation as `aisha.johnson`, logon `0x6f8f852`. Its normalized file telemetry shows the `PSEXESVC.exe` file, Security 4697 ties service installation to that network logon, and eCAR shows execution under `SYSTEM` by 17:00:12.560. DC-02 later records Type 3 NTLM from DC-01 as `marcus.chen` at 17:25:28.2553607, a service installation tied to `0xc899b23` at 17:25:33.2643166, and SYSTEM execution of `DirectoryCacheSvc.exe`. These pivots substantiate remote service execution and a change in authenticated identity. The logs do not establish how that identity was acquired. DC-01 also records the creation, privilege changes and later deletion of the same `svc_dirsync` SID. Its Security record IDs restart at the visible 1102 clear event, which gives the reset an observed explanation.

### Linux SSH timing and macOS attribution

The `svc_mgmt` cluster spans disabled-account Windows failures and bad-password Linux failures beginning around 16:25. These use different destination-dependent failure states. On FILE-LNX-01, timestamps for port 64751 put the daemon connection, failed password and client-close message at 16:25:09.407682, 16:25:10.237682 and 16:25:10.767177, an interval of 1.359495 s. Zeek gives a 0.393986 s reset transport for that tuple, 4 packets in each direction and zero missed bytes. On LOG-MON-01 and PROXY-01, the raw failed-password messages are 1.136 s and 2.220 s after the respective sensor ends. For comparison, successful SSH sessions on FILE-LNX-01 commonly show a roughly 5–7 s gap from the Zeek start to the daemon connection log and remain open for many minutes. Daemon timestamps can include scheduling or buffering delays. Even allowing for these offsets, the traces make it difficult to determine where each short failure falls in its visible transport lifetime.

For MAC-MROSS-01, Endpoint Security records the Homebrew curl execution at 13:48:41.209636098 with a destination path ending in `Downloads/connector-check.sh`. It joins via client port `57522` to proxy `CONNECT` status 200 and then a separate outbound DMZ TLS record, UID `CyBGWb9oB2nRhUVl5Am`, at 13:48:44.477232. eCAR attributes the local file create to curl PID `33968`. Native Endpoint Security separately shows `/bin/bash` PID `34002` with the same script path at 13:49:08.208228459 and exit status 0 at 13:49:10.934156660. This establishes execution of the downloaded path, without attributing privilege changes to it. The 15:42:09.009673 Unified Log entry for `MeetingAssist` is a kernel security-policy denial. It does not substantiate execution. The earlier root-owned endpoint-inventory plist create on the two Macs establishes file placement independently of that denial. The eCAR file operations supply no ground for claiming launchd activation.

The machine-to-machine SSH joins give separate evidence of authenticated access. Core UID `CzW9XFJdXc5XMn68Ai` opens at 14:24:26.148355 from MAC-MROSS-01 to MAC-MROSS-02. The latter accepts keyboard-interactive/PAM on port `59201` at 14:24:33.539705 and its Endpoint Security shell starts at 14:24:33.669125946. The reverse tuple `CZyr3L5ujZ7R36soKwt` opens at 16:02:00.408040, followed by inbound eCAR flow, Unified Log public-key acceptance at 16:02:06.477324 and Endpoint Security shell exec at 16:02:06.600497658. That same key fingerprint is visible in native APP-INT-01 SSH authentication from MAC-MROSS-02 on port `62521` at 15:42:58.687131, supported by a separate Zeek connection. This identifies reuse of a key credential and two authenticated paths. It does not identify whether the local user was in control on both occasions.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Zeek TCP with Windows Security RDP session joins | Three independent RDP transports for one desktop session | Large. A 1.705 ms duration spread on different transport segments stands apart from the rest of the same sensor's RDP distribution. |
| `contract_gap` | Zeek TCP and Linux sshd syslog | Four tuple-verified `svc_mgmt` failures with nominally late auth, strongest on FILE-LNX-01 | Moderate. Open, authentication and close boundaries are difficult to reconcile for short attempts. Source-clock offsets and timestamping delay leave uncertainty. |
| `distribution_texture` | Linux cron syslog | All 360 cron rows across ten endpoints with different roles | Small. Identical volumes, one account/job and two repeated phases can result from centralized scheduling and selective forwarding. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows Security/Sysmon, macOS Endpoint Security and Zeek identifiers and fields sustain native pivots.
- **Temporal patterns:** 6 — Separate RDP transports repeat their duration within 1.705 ms and some brief SSH attempts have disagreeing time boundaries.
- **Cross-source correlation:** 8 — Tuples, session IDs and process GUIDs support joins even across OS families, with weaker alignment in the failed SSH cluster.
- **Behavioral realism:** 8 — Transport reconnects, key reuse, token elevation and service execution have corroborating source records with distinct evidence limits.
- **Environmental consistency:** 8 — Traffic mix tracks server roles and network segments. Cron exports have a much narrower texture across diverse hosts.

## Recommendations

- If this were synthetic, derive each RDP connection duration from its own disconnect trigger and activity. When one explicit timeout policy explains repeated durations, reflect its trigger and natural measurement variation across the transport and endpoint event.
- If this were synthetic, carry failed SSH transport through the final authentication exchange and observed close. Verify relative lifecycle intervals after known sensor and endpoint clock transformations, including short reset paths.
- If this were synthetic, align cron content with the stated collection policy and host scheduling configuration. Where full cron coverage is intended, include the role-specific jobs and scheduling variation that coexist with a centrally managed sysstat job.
