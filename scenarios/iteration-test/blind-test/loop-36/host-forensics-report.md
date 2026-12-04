# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 96  
**Synthetic-Confidence Score:** 87

## Executive Summary

The strongest indicator is the macOS clock encoding. Every Endpoint Security and Unified Log record on both Macs has a Mach timestamp that can be reconstructed exactly from wall-clock microseconds and the recorded launchd start time. The endpoint records also assign one Postfix worker per Linux mail host to two listener roles and compress the Mac SSH authentication process chain around the login event. Windows process and session correlations remain substantially production-like, and the possibility of timestamp reconstruction during export keeps the provenance verdict below certainty.

## Evidence For Synthetic

- [distribution_texture] All 326 macOS Endpoint Security and Unified Log rows satisfy the same exact conversion, `mach_ticks = 24 × wall_microseconds_since_launchd_start`, with zero remaining ticks. Both formats on each host yield the same start anchor to the microsecond. An export can round wall time to microseconds, but a separately preserved 24 MHz Mach counter would normally vary by sub-microsecond ticks. The concentration on one integer tick residue across two hosts and two formats is the strongest generator or reconstruction fingerprint.
- [environment_or_collection_plausibility] Both Linux mail hosts give one `postfix/smtpd` PID all observed inbound SMTP and submission traffic over hours, even where eCAR identifies that PID as the `smtp` inet service and explicitly gives the flow destination as port 587. On MAIL-EDGE-01, PID 2265298 owns 24 port-25 and 13 port-587 sessions. On MAIL-CLIN-01, PID 682323 owns 7 port-25 and 8 port-587 sessions. A shared backend or socket redirection could explain the port mapping, but the projected worker identity across the entire observed sample on both hosts is atypical.
- [contract_gap] On both Macs, eCAR success records for incoming SSH precede the corresponding `sshd-session` exec by 4–6 ms and the `sshd-auth` exec by 8–9 ms. Native ES and Unified Log instead place those exec transitions before authentication. On MAC-MROSS-02, native `sshd-session` exec leads the acceptance message by almost 4 seconds. The eCAR timestamps are consistent with buffering or decoupled record arrival, but contain a recurring, specific misordering for the same PID and execution identity.

## Evidence For Real

- Windows Sysmon Event 1 and Security 4688 aligned by host and numeric PID within three seconds for all 927 visible Sysmon creations. The same test included eCAR PROCESS/CREATE for 916 of those records. The overlapping records agreed on the image, command line and parent image, and I found zero Sysmon uses more than 250 ms outside the observed create–exit interval when joining by ProcessGUID.
- Windows background and user activity varied by host role. DC-01 showed 146 of 152 process creates as SYSTEM, including `conhost.exe` under `csrss.exe` and `WmiPrvSE.exe` under `svchost.exe`. WS-MCHEN-01 showed frequent Explorer launches of PowerShell, MMC and Remote Desktop, while WS-SMARTINEZ-01 showed Outlook, Webex, VPN clients and cloud-drive applications.
- Linux syslog showed both public-key and password SSH authentication, differentiated foreground services by host role, and maintained daemon PIDs. APP-INT-01 PID 3400627 carried the same SSH peer through connection, key acceptance, PAM opening and PAM closing, with matching eCAR and Zeek transport observations.
- macOS ES represented process lifetime and execution image separately. On MAC-MROSS-01, PID 25527 kept its start time through `launchd`, `xpcproxy` and Terminal while its pidversion advanced. The terminal shell had its own lifetime and retained the terminal’s responsible PID. Both Mac streams represented remote login with distinct audit and POSIX session identifiers.
- MAC-MROSS-01 tracked a genuine-looking atomic save. ES seq 88–90 creates, closes and renames the first temporary file using inode 4398046511106. Later closes on the destination path use the same inode, and the second rename identifies inode 4398046511107 as the replacement and 4398046511106 as the existing destination. eCAR preserves the incoming file’s object ID across the rename.

## Detailed Analysis

### Coverage and method

I parsed the supplied native-looking records and normalized eCAR records for November 2, 2026, approximately 13:00–19:00 UTC. The 23 endpoints comprised 10 Windows hosts with Security and Sysmon XML, 11 Linux hosts with syslog, and two Macs with ES and Unified Log exports. I checked per-host identifiers and lifecycles in 37,433 eCAR rows, using host, PID, time and process image to join process events and using network tuples to spot-check transport. Windows joins used a three-second window, while the same-source lifecycle check allowed 250 ms. File counts, collection omissions and the six-hour capture edges received no score weight on their own. Times below are UTC.

### Windows process identity and logon lifecycle

WS-MCHEN-01 illustrates credible process agreement in the three feeds. Sysmon record 525181 at 13:01:29.4219996 identifies PID 7192, `svchost.exe`, under Services PID 5872. Security record 948724 at 13:01:29.5058694 carries the same PIDs as `0x1c18` and `0x16f0`. eCAR `87c380ba-4675-4724-b451-3a8ec64e7401` at 13:01:29.523 preserves the image and parent. The Sysmon hash set stayed consistent within a host for the same reported image path and version across the examined process-creation and image-load records. Host-to-host differences for paths reporting `FileVersion=-` provide insufficient evidence of a contradiction.

I joined Security 4624 and 4634 by host and Logon ID for visible pairs. On DC-01 and DC-02, 137 and 139 paired Type 3 sessions closed after their starts. The individual domain-controller sessions were concentrated between about 1.6 and 30.2 seconds, with machine accounts distributed over most of the range. This uniform-looking short-session shape has limited weight because the DCs largely observed similar infrastructure operations and because the sample includes both user and machine traffic.

There was role-specific variation in interactive sessions. On WS-MCHEN-01, Security record 949059 at 14:50:38.0481979 records a Type 9 `seclogo` event with local target `marcus.chen` and outbound user `marcus.chen-admin`. Records 949341 and 949364 bracket a lock and unlock for session 5 and Logon ID `0x6c0a30d`, with Type 7 immediately before the unlock. On DC-01, Zeek UID `C0gyInCD9UPMDzFCeIG` opens TCP from `10.10.1.31:50252` to `10.10.2.10:3389` at 14:57:33.488, followed by the target eCAR FLOW at 14:57:35.251 and Security Type 10 at 14:57:42.028. The transport interval ends around 15:04:06.223, close to the recorded RDP disconnect at 15:04:06.400. The same Logon ID, `0x545efe9`, logs off at 15:17:46.495. Keeping the disconnected Windows session alive after TCP transport ends fits normal RDP behavior.

DC-01’s Security Event 1102 at 18:42:20.070 carries the Eventlog provider, an XML `UserData` record under the eventlog manifest namespace, and Record ID 1. Later records use the restarted sequence. Earlier records can survive in a collector after an endpoint log clear. Service and update activity appears through processes such as the BITS-hosting `svchost.exe` and updater children under `services.exe`. The window and source selection limit conclusions about boot and update lifecycles.

### Linux authentication, background processes and mail workers

On APP-INT-01, `syslog.log` shows an incoming connection from `10.10.1.31:50990` at 14:29:07.365583, public-key acceptance at 14:29:12.645249, PAM session open at 14:29:12.747346 and PAM close at 15:01:09.325087. Zeek UID `C22KOcQy2Md2lw8BTU` begins at 14:29:03.894374 and closes at about 15:01:09.159. The matching eCAR FLOW precedes eCAR LOGIN. The available Bash histories include administration on the application, file and database hosts, and syslog distinguishes regular daemon work from login shells. For example, FILE-LNX-01 carries `smbd` and audit records while WS-LNGUYEN-01 shows NetworkManager, GNOME and gdm-password activity. The 358 visible sysstat CRON rows on ten hosts occur between .040 and .337 seconds after the configured minute boundary, and each participating host uses a stable ten-minute cadence. Shared cron packaging explains that cadence, so I did not score it.

Postfix normally separates the smtp and submission services in its master-managed listener configuration. MAIL-EDGE-01 `syslog.log` lines 18 and 33 start two distinct client sessions under PID 2265298. eCAR lines 40 and 61 identify the same executable, worker service name `smtp` and PID, but the session from `10.10.1.36:52738` is on local TCP/587 and the one from `185.58.85.86:51061` is on TCP/25. Zeek UIDs `CGM7wKi8qQBpK7C6MjF` and `CEk2quZ3IIDZZZcwuzB` confirm those advertised tuples. MAIL-CLIN-01 repeats the pattern with PID 682323, eCAR lines 70 and 111, and Zeek UIDs `C5fRp1JaDlTTrSUzRN` and `CALDmlYkFDtkaK4WTc`. The edge worker spans observed connects from 13:08:51 through 18:51:22, and the clinical worker from 13:33:57 through 18:28:38. The network intervals I joined were sequential. The evidence is therefore repeated ownership across services and duration, with a residual possibility of listener remapping or collector attribution to a stable representative worker.

### macOS clock integrity, process identity and policy evidence

The two ES files declare message version 11. The clock finding follows directly from the supplied integer values and requires no assumptions about event enum support. For the first MAC-MROSS-01 ES row, launchd PID 1 starts at `2026-10-21T13:00:00Z`, and the wall time at `2026-11-02T13:07:32.811343000Z` is 1,037,252,811,343 microseconds later. Multiplying this interval by 24 yields the observed `mach_time` of 24,894,067,472,232. The same equality holds for the remaining 156 ES records and four Unified Log records on that host. On MAC-MROSS-02, the anchor is `2026-10-06T13:00:00Z`; the first event at `2026-11-02T13:12:07.845472000Z` yields exactly 56,004,668,291,328 ticks, and all remaining 162 ES plus two Unified Log records satisfy that anchor. A 24 MHz nominal frequency is plausible. Perfect microsecond quantization of the integer counter across every record in both formats indicates likely regeneration from wall time or explicit counter rounding during export.

ES distinguishes local terminal lineage. MAC-MROSS-01 uses Terminal, login and zsh. MAC-MROSS-02 uses iTerm2, iTermServer, login and a ShellLauncher-to-zsh exec within PID 88255. The original parent and responsible process are independently visible. For remote sessions, the ES listener transitions from audit session 100000 with an unset audit UID to session 100003 with audit UID 501, and the privileged monitor can retain effective UID 0. The eCAR `logon_id` is a separate normalization identifier.

The cross-source discrepancy concerns the two observed incoming Mac SSH sessions:

- MAC-MROSS-01 ES global seq 96 places PID 44182’s `sshd-session` exec at 16:02:07.278044 and seq 99 places the `sshd-auth` exec at 16:02:07.299740. Unified Log line 3 records successful public-key authentication at 16:02:08.243284. eCAR `d609d19e` records successful login at 16:02:10.018, while `9a6408a3` and `ae2db375` put those same executions at 16:02:10.024 and 16:02:10.027.
- MAC-MROSS-02 ES global seq 54 and 57 place the same two preauthentication stages for listener PID 99697 and helper PID 99699 at 14:24:31.208068 and 14:24:31.238500. Unified Log line 2 records successful keyboard-interactive authentication at 14:24:35.206464. eCAR `e1901fec` records success at 14:24:36.023, then `e7915256` and `bbf1613a` record the exec transitions at 14:24:36.027 and 14:24:36.031. The destination eCAR FLOW and the matching completed Zeek transport occur before authentication in both cases.

MAC-MROSS-01 Unified Log line 2 at 15:42:09.009673 is an explicit security policy denial for the MeetingAssist executable and references PID 42008. It supports the blocked attempt. Child execution, launch-item registration and file effects would each require separate evidence. The supplied sources give no positive indication of those transitions for this denial.

## Synthetic Indicator Summary

| Category | Affected source family | Visible scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS Endpoint Security and Unified Log | 326 of 326 records on two hosts obey the exact shared wall-to-Mach formula with zero sub-microsecond residue | High. The raw-looking counters carry a strong shared derivation fingerprint. |
| `environment_or_collection_plausibility` | Linux Postfix syslog, eCAR and Zeek | One PID per mail host accounts for 52 inbound sessions across ports 25 and 587, with the endpoint records identifying the worker service as `smtp` | Moderate. Repeated worker identity and service ownership imply atypical attribution or listener setup. |
| `contract_gap` | macOS eCAR, ES and Unified Log | Both visible incoming Mac SSH sessions show eCAR success before the preauthentication execs that native records timestamp earlier | Moderate. This reverses identifiable operational dependencies in the eCAR view. Independent collector latency remains a possible explanation. |

## Realism Score by Category

- **Field format accuracy:** 8 — The Windows and Linux fields and the Mac process/file shapes support reliable joins. The Mach counters show exact shared quantization.
- **Temporal patterns:** 6 — Windows RDP and Linux SSH lifecycles show realistic variation, while the Mac wall/Mach conversion and normalized SSH ordering lower the score.
- **Cross-source correlation:** 8 — Process identity and transport tuples agree widely, with a reproducible macOS native-to-eCAR SSH timing discrepancy.
- **Behavioral realism:** 8 — Workstation and server process mixes, PAM sequences and atomic saves fit host roles, with low variation in the long-lived SMTP worker mapping.
- **Environmental consistency:** 8 — Hosts show platform-appropriate services and session types. The two Linux mail hosts show the same atypical worker attribution across listeners.

## Recommendations

- If this were synthetic, use an underlying monotonic clock with sub-microsecond tick resolution and serialize wall time through the source’s own conversion. If an export deliberately reconstructs Mach values, label them as derived.
- If this were synthetic, model the individual Postfix listeners and distinguish worker identity for delivery versus authenticated submission. Reuse worker PIDs within a service according to a plausible worker lifetime and record any listener redirection explicitly.
- If this were synthetic, preserve preauthentication exec, authentication and shell readiness in event time when projecting macOS SSH into eCAR. If record availability introduces batching, expose a separate observation timestamp.
