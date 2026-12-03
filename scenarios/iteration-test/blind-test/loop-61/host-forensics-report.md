# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 98  
**Synthetic-Confidence Score:** 89

## Executive Summary

The endpoint data preserves convincing Windows process lifecycles, macOS fork and exec identities, and Linux SSH session ownership. Its timing is less convincing. Samba and Zeek copy the spacing between file operations to within a microsecond in 33 of 35 joined pairs while varying the offset between transactions, and both Macs show distinct groups of fork notifications that recur at essentially identical subsecond phases.

## Evidence For Synthetic

- [distribution_texture] FILE-LNX-01 Samba audit events and `zeek-core/smb_files.json` preserve identical OPEN-to-READ or OPEN-to-WRITE spacing in 25 of 35 matched pairs. Eight more agree to within 1 µs. The apparent shift between the two clocks at OPEN ranges from 1.488955 to 1.703491 seconds. For example, Zeek lines 20–21 and Samba syslog lines 101–102 both place a file read 96.560 ms after its open with a 1.523422-second shift. A different transaction, Zeek lines 67–68 and syslog lines 242–243, reproduces a 111.228 ms gap with a 1.550986-second shift. That combination of changing transaction offsets and near-identical within-transaction spacing looks like two source clocks derived from a common transaction timeline.
- [distribution_texture] Both macOS Endpoint Security exports show command bursts where several separate fork notifications reuse a subsecond phase. MAC-MROSS-01 lines 35, 38, 41, and 44 span 81 seconds and fall within a 0.505 µs range of fractional seconds. Lines 53, 56, and 59 repeat a different phase within 0.614 µs. MAC-MROSS-02 lines 86, 89, and 92 repeat a third phase within 0.496 µs. The Mach counters preserve the same regularity as the wall-clock fields. The three distinct phases across two hosts are strong evidence of a reused fractional timestamp within each burst.
- [distribution_texture] Across ten Linux hosts, 38 of 44 matched SSH connection records show a 2.550–3.185-second gap from the eCAR creation of the same `sshd` PID to the syslog connection message. The other six fall between −0.705 and +0.098 seconds, with a gap between the two groups. APP-INT-01 PID 3424540 is an example of the first group at +2.998 seconds, and PID 3433104 is an example of the second at +0.098 seconds. An application or collector can produce multiple timing modes. Their narrow ranges across several server roles make this a supporting signal.
- [weak_signal] All 959 joined Windows Security 4688 records follow the matched Sysmon process-create payload time by at least 35.9 ms. Host-level median delays fall in a 110–163 ms band across domain controllers, member servers, and workstations. Those delays have a substantial upper tail, including records over 600 ms. A common audit or export pipeline could account for the shared lower bound.
- [weak_signal] The sole CRON message on ten Linux hosts is the same `sysstat` job. Each host shows exactly 36 invocations in the six-hour slice, all on minute 5 or minute 6 modulo ten, and exactly 36 corresponding shell and 36 `debian-sa1` creates in eCAR. For example, APP-INT-01 syslog line 12 at 13:05:00.180772 and FILE-LNX-01 line 10 at 13:06:00.176332 each match their endpoint child process parent PID. A managed fleet can legitimately deploy the same schedule, so this observation carries little weight on its own.

## Evidence For Real

- Windows process records agree on process identity, hierarchy, and exit. On WS-AJOHNSON-01, Sysmon Event 1 record 30407 and Event 5 record 30486 carry the same ProcessGuid for PID 5204, `mstsc.exe`. Security records 130047 and 130128 use hexadecimal PID `0x1454`, while eCAR lines 64 and 182 retain one object ID across create and terminate. The parent `explorer.exe` and the roughly 18-minute life of the client process are plausible.
- RDP transport and the target desktop lifecycle align. DC-01 eCAR line 707 observes an inbound TCP/3389 flow at 13:41:09.130 from `10.10.1.35:56674`. Security record 28247222 shows the corresponding Type 10 logon at 13:41:16.717 with logon ID `0x5401080`. The next session-init records connect that ID to `userinit.exe` and `explorer.exe`.
- MAC-MROSS-01 shows a Terminal login chain, while MAC-MROSS-02 shows iTerm2, its server process, `login`, then a shell launcher and `zsh`. The records distinguish separate forks from successive executable images in one PID. The two hosts share version-like executable identifiers where expected, while their volume and inode identities differ.
- Linux authentication exhibits plausible differences in credential type, account UID, transport tuple, and session length. DB-PROD-01 records Aisha’s recurring RSA fingerprint with matching account UID across sessions. APP-INT-01 records an ED25519 fingerprint for Maya from `10.10.1.42` that also appears in the accepted key event on MAC-MROSS-01. FILE-LNX-01 includes successful share operations and a separate, explicit sharing violation at 15:26:12.133657.
- The slice contains credible role-specific background. Windows workstations show Explorer-launched Outlook and browser processes, and the administrative workstation frequently starts `mstsc.exe` and MMC. Linux mail hosts emit Postfix or Dovecot activity, the file server emits Samba audit traffic, and the database host emits `multipathd` and database client activity. Desktop Linux hosts also show GNOME, device, or package-management activity.

## Detailed Analysis

### Scope and method

I reviewed the supplied six-hour slice on 2026-11-02, approximately 13:00–19:00 UTC. It contains Windows Security and Sysmon on ten hosts, Linux syslog on eleven hosts, and macOS Unified Log and Endpoint Security on two hosts. I used eCAR as normalized endpoint telemetry and Zeek for independent network observations. The endpoint review covered process identity, parentage and timing, logon and exit, selected authentication and filesystem activity, and clock behavior. Paths here are relative to the supplied study log directory. Timestamps are UTC.

### Windows process and logon lifecycles

I joined 959 Sysmon Event 1 records to Security 4688 and eCAR PROCESS CREATE by host, numeric PID, case-folded image path, and a two-second window. All 959 matched a Security create and 953 matched both companion sources. Security creator PIDs agreed with Sysmon parent PIDs for the matching records. For visible Sysmon creates, a same-GUID scan found no tested process activity before its creation and no overlapping visible creates of a PID. There was no hash variation among repeated Event 1 records for a given host, image path and file version. The `OUTLOOK.EXE` image on WS-AJOHNSON-01 and WS-EBROOKS-01, for example, shows version `16.0.17628.20006` and the same SHA-256 prefix `0F09C44EDF1F1837`.

The process-create comparison used the Sysmon Event 1 payload `UtcTime` for latency, distinct from the Sysmon system-header `TimeCreated`. The smallest Security delay was 35.944 ms on WS-DRAMIREZ-01, and the largest was 654.092 ms on WS-SMARTINEZ-01. A concrete comparison on WS-AJOHNSON-01 puts the PID 5204 Sysmon payload at 13:34:53.822, the Security create at 13:34:53.9369660, and the eCAR create at 13:34:54.122. Similar short delays and longer tails appear across hosts. The relative times are consistent with three different collection paths, though the fleet-wide floor is conspicuous.

The Security data contains interactive, network, service, unlock and remote-interactive logons. WS-AJOHNSON-01 shows four Type 7 logons and four 4801 workstation unlocks. DC-01 has 172 visible Type 3 login/logoff matches on 176 Type 3 logon IDs and four Type 10 login/logoff matches. For those matched network sessions on DC-01, the median recorded duration is about 12.2 seconds. The four matched RDP sessions span materially longer intervals. I found 18 Type 10 logons across five hosts with matching inbound TCP/3389 eCAR observations by the client IP and port. Their connection observations lead the Security login timestamps by approximately 5.55–9.22 seconds. Local and service sessions can outlive the collection window. The visible audit clear on DC-01 at 18:42:20.7896963 accounts for the event record sequence restarting at 1.

### Linux authentication and file activity

APP-INT-01 syslog lines 162–164 and 170 follow one SSH child, PID 3424540. The connection from `10.10.1.41:61800` is logged at 17:02:18.746046, the password acceptance at 17:02:26.417585, PAM open at 17:02:26.550504 and PAM close at 17:11:00.963479. Its eCAR login and logout share session ID `465`, the same tuple, and the same session object. Zeek UID `CnXlVY0bQUeYaajZk` shows an established SSH connection for that tuple. A similarly coherent FILE-LNX-01 example uses PID 2795638 for an acceptance at 14:11:20.627531 and a PAM close at 15:00:32.161135. Early close-only examples on that server can belong to sessions active at collection start.

For the systematic timing check, I matched a syslog `Connection from` line to the eCAR `/usr/sbin/sshd` PROCESS CREATE with the same host and PID, confirming against the inbound tuple. The broad group with a 2.550–3.185-second gap spans file, proxy, application, database and mail systems, with a much smaller group near zero. This is a pattern in source-relative timing. It does not establish impossible ordering.

For the Samba clock check, I matched successful `open`, `read` and `write` records on FILE-LNX-01 to Zeek `SMB::FILE_*` records destined for `10.10.2.21`, using source IP, operation, normalized share/path and a five-second candidate window. I compared operations only when the Zeek UID and path agreed and server-side records shared a PID. Repeated operations under one UID remained separate observations.

| Zeek UID | Zeek records | Samba syslog records | Gap in both sources | Server time minus Zeek time |
| --- | --- | --- | ---: | ---: |
| `CoLRRDPBL8APR7tHVEz` | 5–6 | 31–32 | 194.089 ms | 1.488955 s |
| `CGVQ3fWkK3SqXLrk3` | 20–21 | 101–102 | 96.560 ms | 1.523422 s |
| `CEAH5lc56iI6oOAZaX` | 63–64 | 233–234 | 114.509 ms | 1.664016 s |
| `CITOBOyDSjBA54hsms` | 67–68 | 242–243 | 111.228 ms | 1.550986 s |

Both outliers are repeated OPEN/READ pairs under UID `CliwRH4MGiSlpRhhzkB`, with differences of 0.998 and 0.999 ms. The matched path, user and action are plausible, including a matching client-side process in several cases. For example, MAC-MROSS-01 eCAR line 232 records a `tee` write to the mounted `pipeline-manifest.json` path at 15:13:15.540, while Samba syslog records the successful write on the server path at 15:13:16.000660. The authenticity concern is the repeated microsecond agreement of intervals from two different collection points despite materially different transaction offsets. A real-data export that assigns both sources' times from a shared upstream record could explain it. The formats and operation-specific fields otherwise present the timing as separate sensor and host observations.

### macOS execution, policy and clocks

The two Macs provide version 11 Endpoint Security messages and export schema version 1. Exec `image_cputype` is 16777228, consistent with ARM64. The logs show invocations of the OS version utility, with no captured version output in the records reviewed. I used the reported message version, process tokens, and native and normalized source shapes for comparison.

MAC-MROSS-01 ES lines 1–7 trace launchd to Terminal, login and zsh. Terminal PID 29954 keeps its process start through two execs, with pidversions 2486906, 2486907 and 2486908 for launchd, xpcproxy and Terminal images. MAC-MROSS-02 lines 1–10 record a different path through iTerm2 and `iTermServer-3.7.6`, with PID 88417 holding multiple images before zsh. Its local shell has POSIX session ID 88416 and audit session ID 100003. The corresponding eCAR logon ID is a distinct normalized identifier for the local login. On MAC-MROSS-01, ES lines 86–88 and 116 show the same device and inode 4398046511704 through a temporary-file create and close, rename into a stable filename, and later close of the renamed file.

Network and native SSH observations agree on transport and auth. One connection from MAC-MROSS-01 to MAC-MROSS-02 has Zeek UID `CaYsWD5TWGfZABAcNI`, destination TCP/22, duration 630.449661 seconds, and eCAR tuple source port 53562. MAC-MROSS-02 records `sshd-session` PID 234 accepting at 14:24:38.817751, followed by the remote shell exec at 14:24:38.932469, shell exit at 14:34:59.397183 and session leader exit at 14:34:59.997602. The 15:42:09.009673 MAC-MROSS-01 Unified Log policy record reports a rejected process path for PID 47104. The eCAR records that create and later remove an inventory plist on the two Macs establish those file operations. Job registration, launch and removal of a loaded job require their own evidence. The policy record itself provides no evidence of a successful exec or child effects.

The timing evidence comes from the fork events themselves. For MAC-MROSS-01 lines 35, 38, 41 and 44, the reported fractions after the decimal are `198588334`, `198588166`, `198588671` and `198588398` nanoseconds. Distinct children of PID 29956 therefore start at whole-second offsets of 0, 27, 62 and 81 with a fractional spread of approximately 505 ns. For the same host, lines 53, 56 and 59 report `487145122`, `487145404` and `487145736` nanoseconds across another 67 seconds. MAC-MROSS-02 lines 86, 89 and 92 report `965208104`, `965208469` and `965208600` nanoseconds across 63 seconds. Their Mach deltas show the same phase within the same submicrosecond spreads. Of all 328 ES rows, the pairwise mapping within each host is consistent with a nominal 24 MHz conversion and less than one tick of residual from an affine fit anchored at the first row. Such an affine relation can come from a shared clock. Its significance is that the repeated fractions across separate process events persist in both clock fields, beyond a display formatting issue.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Why it affected the score |
| --- | --- | --- | --- |
| `distribution_texture` | Linux Samba audit and Zeek SMB | 35 matched OPEN-to-READ or OPEN-to-WRITE pairs on the file server | The independent-looking source timestamps reproduce subintervals to 1 µs in 33 cases while changing the offset between transactions. This is the strongest indicator. |
| `distribution_texture` | macOS Endpoint Security | Ten fork rows in three separate groups on two hosts | Nanosecond timestamps repeat a distinct fractional phase within each group across tens of seconds, in both wall clock and Mach time. |
| `distribution_texture` | Linux OpenSSH syslog and eCAR | 44 PID/tuple-matched SSH connections on ten hosts | The connection-log-to-process-create offsets occupy two narrow modes with a gap, consistent with two shared event timing paths. |
| `weak_signal` | Windows Security and Sysmon | 959 process-create pairs on ten hosts | A common lower delay bound is compatible with a uniform collection pipeline and carries limited weight. |
| `weak_signal` | Linux cron and eCAR | 360 sysstat job invocations on ten hosts | Single-job uniformity contributes little because common fleet configuration readily explains it. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows IDs, audit fields and endpoint identity types look credible, as do the examined macOS, Linux and eCAR field shapes.
- **Temporal patterns:** 4 — The within-transaction SMB timing and three recurring macOS phases are difficult to explain as independent native observations.
- **Cross-source correlation:** 7 — Windows, SSH and SMB identities align well, while the SMB timestamps give the source pair a common timing signature.
- **Behavioral realism:** 8 — Process trees, sessions and file operations fit their observed roles. Recurring service patterns are credible under a managed fleet.
- **Environmental consistency:** 8 — Windows domain roles, Linux application and infrastructure roles, and distinct Mac client setups fit the host evidence. The six-hour window and selected sources constrain conclusions about activity outside the slice.

## Recommendations

- If this were synthetic, model Samba host and Zeek sensor observations separately within each transaction. Preserve causal order and plausible cross-source offsets, allowing each operation's server processing and sensor observation time to differ.
- If this were synthetic, derive each macOS fork time from the process occurrence at subsecond resolution, then convert that timestamp into a consistent Mach value. Jitter between separate command starts would remove repeated fractional anchors.
- If this were synthetic, tie OpenSSH connection messages and endpoint process observations to the local listener and child lifecycle. Use host- and load-dependent processing and collection delays to reflect the role differences visible across the SSH sources.
