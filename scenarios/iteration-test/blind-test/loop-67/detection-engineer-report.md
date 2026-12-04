# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 72  
**Synthetic-Confidence Score:** 65

## Executive Summary

The strongest evidence for synthetic generation is the narrow transport-to-logon delay across five RDP targets, supported by unusually smooth Windows logon ID advancement and a single confirmed orphaned Zeek SMB mapping. The dataset is nevertheless credible for many SIEM workflows. Native identifiers, process and session lifecycles, host-specific clock offsets, and most protocol joins are internally consistent.

## Evidence For Synthetic

- [distribution_texture] All 15 Security 4624 type-10 records match unique established TCP/3389 flows in `zeek-core/conn.json`. The recorded logon delay spans just 7.054–9.966 seconds across five targets and three source IPs, while the corresponding flow durations span 420–3,142 seconds. Examples include DC-02 record 25378551 and UID `CoCjk6WxvjO6lvZHXb` at the upper end and WS-AJOHNSON-01 record 130540 and UID `CyOlnD4f6hZNWx42Ny` at the lower end. Shared NLA settings and automated credentials could produce this pattern, so it carries moderate weight.
- [distribution_texture] Consecutive non-reserved Security 4624 logon ID increments closely track elapsed wall time at three hosts. Pearson correlation between the two consecutive differences is 0.9735 on DC-01 (138 intervals), 0.9775 on DC-02 (139), and 0.9723 on FILE-SRV-01 (62). DC-01's first 15 intervals longer than one second advance at roughly 174–187 ID units per second. These IDs are allocation-dependent, and stable background workloads can produce some linearity. The repeat across servers with different activity is a moderate signal.
- [contract_gap] `zeek-core/smb_mapping.json` line 87 at 17:35:24.870129Z reports UID `CyzgkV2CNRDPfdxQAyw` for `10.10.1.22:36630 → 10.10.2.20:445`. The same sensor's connection export contains neither its UID nor that tuple. FILE-SRV-01 Security records 273355–273357 and eCAR row 1009 corroborate the tuple and share access. A production export filter or isolated collection loss could explain this join failure, so its effect on the verdict is small.

## Evidence For Real

- Native Windows process identities retain meaningful structure. Sysmon Event 1 record 3288934 on DC-01 has `ProcessGuid={83eb9c06-89e7-6ae8-5002-00100610d2f9}`. In the observed layout `0x6ae889e7` is the event's UTC epoch second, and the first GUID component remains stable for that host. Direct parsing also preserved Windows-native path separators, message resource tokens, and provider-specific XML namespaces.
- FILE-SRV-01 shows a consistent negative clock offset relative to the core Zeek sensor. Median inbound WFP 5156 offset is −184 ms for matched TCP/445 tuples and −185 ms for matched TCP/135 tuples. DC-01 and DC-02 have positive offsets that remain similar across DNS, Kerberos, LDAP and SMB. This explains why comparing raw host and sensor event times can invert a causal sequence.
- The macOS exports preserve producer-specific semantics. On MAC-MROSS-01, ES rows 89–91 show a temporary file created at size zero, closed modified at 2,012 bytes, and renamed with a stable inode. Separate Unified Log records identify login, kernel policy and SSH writers. Cross-export SSH evidence tracks the same PID and source tuple without treating endpoint network flows as Apple ES messages.
- Linux SSH records show realistic connection, authentication and PAM transitions. APP-INT-01 `syslog.log` lines 28–29 and its eCAR records tie an inbound flow to the same SSH source port, then place the session login within milliseconds of PAM opening. This supports detection that distinguishes a connection from an authenticated session.
- The network records support meaningful analysis beyond field shape. Core TLS UID `C5FwMKeFn3HRQFOC7P` has a plausible TLS 1.2 cipher, the linked certificate carries the same SHA-1 fingerprint in X.509 and file telemetry, and the observed application and certificate records sit inside the TCP interval.

## Detailed Analysis

All times below are on 2026-11-02 UTC. I parsed all 10 Security XML files (17,496 events), 10 Sysmon XML files (11,421 events), eCAR files, and the three Zeek sensors' connection and application files. I also parsed Linux syslog envelopes and both Macs' ES and Unified Log exports. The table records a close review of 20 representative observations. Names in the host column refer to the host directory with its supplied DNS suffix.

| Source and record | Time | Detector-facing checks |
|---|---|---|
| DC-01 Security 4624, record 28245442 | 13:05:09.0688838 | Version 2, Level 0, Opcode 0, audit success `0x8020000000000000`, type 5, SYSTEM SID `S-1-5-18`, LUID `0x3e7`, source address and port `-`. |
| DC-01 Security 4624, record 28245543 | 13:07:47.7032926 | Type 3 Kerberos, machine account `FILE-SRV-01$`, LUID `0x6d054ad`. |
| DC-01 Security 4634, record 28245546 | 13:07:52.9902169 | Version 0, same machine SID, type and LUID as record 28245543. |
| DC-02 Security 4625, record 25382726 | 16:25:15.0978142 | Version 0, audit failure `0x8010000000000000`, type 3 and IPv4-mapped source address. `Status=0xc000006d` and `SubStatus=0xc0000072` retain generic and specific failure codes. |
| DC-01 Security 4688, record 28245356 | 13:02:32.0709910 | Version 2. Hex parent PID `0x8cc` and parent image `csrss.exe` match the Sysmon pair. `MandatoryLabel=S-1-16-16384` and `TokenElevationType=%%1936` preserve native values. |
| DC-01 Sysmon 1, record 3288934 | 13:02:31.7841223 | Version 5, Level 4, Opcode 0. Decimal parent PID 2252 and image agree with Security 4688. `SystemTime` and event payload `UtcTime` have distinct precision. |
| DC-01 Security 4769, record 28245304 | 13:01:12.9245041 | Version 0, service account `DC-01$`, domain SID ending `1019`, success status and AES-256 ticket encryption code `0x12`. |
| DC-01 Security 1102, record 1 | 18:42:20.7315712 | `Microsoft-Windows-Eventlog` provider, Level 4 and `UserData/LogFileCleared` with its own namespace. Record IDs decrease across this clear, consistent with an export containing both eras of the channel. |
| FILE-SRV-01 Security 5140, record 273356 | 17:35:24.6798039 | Share access resolves to local session `0xf70c6b3` from 4624 record 273355 and source port 36630. |
| FILE-SRV-01 Security 5145, record 273357 | 17:35:25.1326137 | Relative target and share path appear in separate fields with the same source tuple and session. |
| Core Zeek SMB mapping, line 87 | 17:35:24.870129 | Corroborated by Windows share access and endpoint flow. Missing same-sensor `conn` UID and tuple make a UID-only correlation fail. |
| Core Zeek DNS, line 1 | 13:00:02.423770 | `CXMg4kiJfJVgc7ftspz` joins conn line 2. The SRV query includes numeric `qtype=33`, an answer array, and two TTLs for two answers. |
| Core Zeek SSL, line 1 | 13:00:59.409705 | `C5FwMKeFn3HRQFOC7P` joins conn line 16, with `version=TLSv12`, ECDHE/RSA CBC suite and server certificate FUID `F1c7pCQ46b1yUzAh4v`. |
| Core Zeek X.509, line 1 | 13:00:59.420013 | `id=F1c7pCQ46b1yUzAh4v` and the fingerprint match `files.json` line 1. |
| APP-INT-01 eCAR, ID `78d0e616-2015-4745-a59c-9b3d09742559` | 13:18:33.006 | `FLOW/CONNECT` has an inbound tuple with string-encoded ports and no attributed process. |
| APP-INT-01 syslog, line 28 | 13:18:44.903674 | RFC 5424 envelope has app `sshd`, PID 3384855 and accepted password authentication from the same source IP and port. |
| APP-INT-01 syslog, line 29 | 13:18:44.979510 | Same PID opens PAM session before the paired eCAR `USER_SESSION/LOGIN` at 13:18:44.983. |
| MAC-MROSS-01 ES, row 2 | 13:07:32.847217241 | Export declares ES message version 11 and event 9 `exec`. The notification has actor PID 29954 with pidversion 2486906 and target PID 29954 with version 2486907. The preceding fork gives the actor's prior identity, and the following exec uses the new identity. |
| MAC-MROSS-01 Unified Log, row 2 | 15:42:09.009673 | AppleSystemPolicy sender under PID 0 reports that execution of MeetingAssist would not be allowed. Use as policy denial evidence for that attempt. The supporting exports reviewed do not establish subsequent execution by the denied process. |
| MAC-MROSS-02 Unified Log, row 2 | 14:24:33.539705 | `sshd-session` writer PID 219 accepts keyboard-interactive/PAM from `10.10.1.41:59201`. eCAR row 155 shows transport at 14:24:26.949 and row 171 records session login at 14:24:34.298. |

**Windows correlation and time.** I matched 366 of 371 Security 4634 records to earlier local 4624 records by LUID, SID and logon type. The five unmatched logoffs have no conflicting visible start. By PID and within 10 seconds, 914 Security 4688 observations match Sysmon Event 1 records across the 10 hosts, with agreement on child image, parent PID and parent image. Query logic needs to normalize Windows hexadecimal and decimal PIDs, keep LUIDs host-scoped, and parse the 1102 payload from `UserData`.

RDP starts precede their paired type-10 logons. DC-02's UID `CoCjk6WxvjO6lvZHXb` opens at 13:42:53.261846Z and the paired logon occurs 9.966 seconds later. WS-AJOHNSON-01's UID `CyOlnD4f6hZNWx42Ny` opens at 16:01:17.542322Z with its logon 7.054 seconds later. Treat the observed delay range as a property of this capture when testing rule windows.

For SMB, raw FILE-SRV-01 Security logon times precede 58 matched Zeek openings by 58–181 ms. The largely constant offset is also measured with independently named WFP tuple records. On all five tuples where both 5156 and 4624 were present on FILE-SRV-01, WFP came first in the host's time. For example, record 272455 at 14:59:36.9752387Z precedes record 272456 by 9.3 ms even though Zeek UID `C5zEwyiLY7A4eXDkZg3` starts at 14:59:37.165085Z. This supports clock offset as the explanation. Host-specific alignment is necessary for narrow correlation rules.

**Zeek, firewall and normalized telemetry.** I checked 13,302 DNS, HTTP, SSL, SMTP, SMB file and SMB mapping rows by four-tuple and same-sensor UID against 22,192 connection rows. There were 13,301 successful joins, including all DNS/HTTP/SSL joins. No joined protocol record fell more than 5 ms before its connection start or more than 50 ms past a reported connection end. File and certificate references and SHA-1 fingerprints agreed in checked records. For the orphaned SMB mapping, eCAR row 1009 on FILE-SRV-01 shows the same inbound connection at 17:35:25.216Z, preserving an independent fallback pivot. The ASA connection records produced 8,846 matched build/teardown pairs by connection ID and transport, with one open TCP connection visible in this sample. Across eCAR, I matched 2,993 attributed FLOW records against a visible same-host CREATE or TERMINATE of the actor UUID, with no PID conflict or timing inversion greater than one second. eCAR PROCESS/OPEN identifies access actors and targets separately, so its top-level PID cannot be treated as the target PID.

**macOS evidence classes.** The two Macs supply 347 Endpoint Security rows and five Unified Log rows. I used the declaration of ES message version 11 when interpreting actor/target shapes and checked visible lifecycles using PID plus pidversion. I could not establish an exact OS build from these records. The 575 process/signing hash strings examined across event actors, fork children and exec targets are 40 hex characters, and image and start times remain consistent for the same process token. For the file activity at 15:40:43Z on MAC-MROSS-01, ES rows 89–91 show creation, modified close and rename of the same inode `4398046511704`. Later row 119 tracks it under its destination name. Unified Log keeps a separate boot UUID, process and sender paths, and a wall-clock timestamp with offset. On MAC-MROSS-01, the eCAR timestamp for the SSH wrapper launch is later than the Unified Log authentication message for PID 49188. Native ES puts that identity's fork at 16:02:05.445502951Z, before authentication at 16:02:06.477324Z. A rule should preserve source clocks and use the ES lifecycle and normalized identity together. The supplied shell histories give limited execution context. Their duration fields were not used to infer process or network lifetimes.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Windows Security and core Zeek | All 15 matched RDP sessions across five targets | A common 7.054–9.966 s start-to-logon window across differentiated connections is the largest positive signal. Shared client or authentication behavior remains plausible. |
| `distribution_texture` | Windows Security | 339 consecutive non-reserved 4624 LUID intervals across three servers | Uniform-looking allocation rates at several hosts reinforce the timing signal. The underlying allocation volume is unavailable. |
| `contract_gap` | Zeek SMB and connection | One interior SMB mapping, supported by Windows and eCAR | Breaks a same-sensor UID pivot. The isolated scope and plausible export loss limit its effect. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — Windows provider-specific fields and structured Sysmon identities parse cleanly, and the sampled Zeek, eCAR and macOS representations support typed extraction.
- **Temporal patterns:** 7/10 — Host-specific clock offsets and ordinary source latency are credible. RDP start-to-logon timing and LUID progression show limited variation.
- **Cross-source correlation:** 9/10 — Windows process and session joins and Zeek protocol references largely agree. One core SMB mapping has an unresolved connection UID.
- **Behavioral realism:** 8/10 — Linux SSH and macOS process and file timelines show plausible transitions. Measured RDP authentication delays are unusually concentrated.
- **Environmental consistency:** 9/10 — The records support distinct Windows, Linux, macOS, and network roles, with source-specific clock and export conventions.

## Recommendations

- If synthetic, vary RDP authentication latency according to client and user interaction, negotiation, and target load while keeping the successful TCP transport before Security logon and within its observed lifecycle.
- If synthetic, derive Windows LUID progression from fluctuating account, token and process allocation activity. Preserve host-local identity stability for all associated events.
- If synthetic, apply an explicit connection and application observation policy to core SMB. When testing loss tolerance, record which same-sensor artifacts are filtered so the observed reference gap is reproducible in SIEM tests.
