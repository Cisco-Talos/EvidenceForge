# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 84  
**Synthetic-Confidence Score:** 76

## Executive Summary

The dataset is likely synthetic. The strongest evidence is the narrow, one-sided Security-to-Sysmon creation delay across ten Windows hosts and the concentration of Linux SSH session closures shortly after hour boundaries across eight servers. The source formats and cross-source joins generally worked as expected, which kept the score below the strongest synthetic band.

## Evidence For Synthetic

- [distribution_texture] On ten Windows hosts, 893 Sysmon Event 1 records matched a Security 4688 by host, PID and image. Security’s `TimeCreated` followed Sysmon’s in every match by **35.36–639.08 ms**. Each host’s minimum fell between **35.36 and 40.25 ms** and each host’s median between **110.72 and 187.40 ms**. An audit provider can lag another provider. The unusually consistent positive floor across workstations, file and mail servers, and domain controllers is the tell.
- [distribution_texture] In eight Linux servers’ `syslog.log` files, **22 of 46** SSH PAM sessions with an observed open and close on the same `sshd` PID ended **24.01–91.56 seconds after the hour**. This included 6 of 8 at PROXY-01, which closed sessions at 14:01:25.803341, 14:01:14.016700 and 17:01:12.626126 UTC, among others. The two sessions ending around 14:01 had opened at 13:08:16.806894 and 13:47:23.207540. Different start times and lifetimes converged on a narrow wall-clock interval across different server roles. A shared administrative schedule could produce some clustering.
- [weak_signal] The two macOS Endpoint Security exports each contain **167** records even though their visible event mixes differ. Their final per-type sequence values are identical for `fork` (52), `exec` (61) and `exit` (51). MAC-MROSS-01 begins at global sequence 16 and includes 16 file notifications, while MAC-MROSS-02 begins at 0 and consists of process notifications. The end counters give the volume match more weight than the equal row totals alone. Two hosts provide a small sample, and common filtering and managed workloads are plausible.

## Evidence For Real

- Windows authentication preserves distinct event types and identifiers. Of 381 observed Security 4634 records, 376 had an earlier same-host 4624 with the same Logon ID, account, SID, domain and logon type. In Sysmon, any tested event that referred to an observed process creation by Process GUID agreed on PID and image. GUID-linked events also respected the observed lifetime.
- DNS, TLS, HTTP and Zeek connection schemas largely support normal ingest and joins. All sampled DNS answer vectors had aligned TTL vectors, and the full DNS pass found the same. Genuine-looking variation includes TCP resets and unsuccessful handshakes, protocol negotiation variation, capture gaps, and different byte counters for some shared network observations.
- Native host details were preserved across platforms. Linux PAM timing and eCAR session IDs track an observed SSH session. macOS shows the same PID surviving an exec with a new PID version and executable identity, and its eCAR summary preserves that transition. Separate file notifications capture the actor, object and change outcome.
- The files contain legitimate reasons for apparent anomalies. Examples include a Security log record-number reset at an explicit 1102 on DC-01, end-of-window sessions, process dependencies already active when collection begins, Zeek `missed_bytes`, and different local and mapped addresses in firewall telemetry.

## Detailed Analysis

I parsed 17,390 Security and 11,454 Sysmon events across ten Windows hosts, 38,225 normalized eCAR records across 23 hosts, 23,841 Zeek connection records across three sensors, and 334 macOS Endpoint Security records and five Unified Log records across two hosts. I inspected Linux syslog and ancillary HTTP, proxy, firewall and alert formats. The main observed interval is 2026-11-02 13:00–19:00 UTC. Windows Server build family 20348 is visible in DC-01 Sysmon process file metadata. The Linux interpretation follows syslog producer and process evidence such as `systemd-logind`, `sshd` and `/bin/bash`. The macOS release itself was undetermined from the reviewed records. ES message version 11 and export schema version 1 were explicit on both Macs.

### Windows event parsing and joins

- **4624 and 4634.** In DC-01’s `windows_event_security.xml`, records 28245408 and 28245420 at 13:04:12.7309522 and 13:04:36.9338692 respectively carry `TargetLogonId=0x53b76ca`, type 3, and the same account SID. The 4624 uses version 2, logon task 12544, level/opcode 0, success keyword `0x8020000000000000`, an IPv4-mapped client address and hex Logon ID. The 4634 uses version 0 and the session-end task. In the same file, 4625 record 28253715 is audit failure with `Status=0xc000006d`, `SubStatus=0xc0000072` and a type-3 source tuple.
- **Kerberos and RDP.** DC-01’s 4768 record 28246922 at 13:34:46.6884680 carries `ServiceName=krbtgt`, successful status, `PreAuthType=2` and a mapped client address and port. The 4769 layout separately exposes `LogonGuid`, and its all-zero value appears on records such as 28245294. Ticket caching and the capture boundary limit causal inferences from a missing same-window TGT. DC-01’s 4624 record 28247790 uses type 10, `User32`, `Negotiate`, and client port 56874. Zeek-core UID `CXHlwnAxywp3O7LmIjM` has that client tuple to DC-01 TCP/3389 and begins 8.23 seconds before authentication. The session logoff and the transport close represent separate lifecycle boundaries.
- **4688, Sysmon 1, and 5156.** DC-01 Security 4688 record 28245303 at 13:01:12.1022441 uses version 2, `NewProcessId=0xdec`, parent `ProcessId=0x924`, `ParentProcessName` and `MandatoryLabel=S-1-16-16384`. Sysmon Event 1 record 3288914 at 13:01:11.8755431 has decimal PID 3564, parent 2340, matching images, Process GUID and algorithm-tagged hashes. eCAR process creation row `13193489-72aa-4388-a7e6-4db385516635` also carries PID 3564, PPID 2340 and the same image and parent. Security 5156 record 28245269 instead uses decimal `ProcessID=2376`, an NT-device application path, tokenized direction and protocol 17. The PID conversion and field-name casing are material to a SIEM join.
- **Sysmon 8, 10 and 22.** DC-01 records 3288941 and 3288942 use `SourceProcessGuid` and `SourceProcessGUID` respectively for PID 2444, with matching target GUID and PID 2524. Event 8 exposes `NewThreadId=12616` and event 10 exposes `GrantedAccess=0x1010`. These audit observations are distinct operations. Their approximately 2.3 ms separation does not establish which access handle the thread used. Event 22 record 3288963 carries `QueryStatus=0` and the `lsass.exe` identity for a DC-02 name query. Sysmon `UtcTime` uses millisecond precision in the reviewed records while XML `TimeCreated` preserves seven fractional digits.
- **SMB object audit.** At FILE-SRV-01, Security 4624 → 5140 → 5145 → 4656 → 4663 → 4658 → 4634 appear in that order from records 271773 through 271779. The share checks use client port 53383 and logon `0xf647a28`. The handle request, use and close agree on `0xc2f92927` and PID `0x4`. Those fields allow the detection stack to distinguish a share-level check from an audited object access.

### Zeek and network parsing

- The protocol logs use source fields such as `id.orig_h`, integer `id.orig_p`, numeric `ts` and protocol-specific types. Joining DNS, HTTP, TLS, SMB and SMTP records to their sensor’s connection records yielded a single missing UID in `zeek-core/smb_mapping.json`, `CA85o9gpoNb3K428f8` at 17:35:24.870253. For joined records the observed tuples agree, and the protocol timestamps fall inside the connection interval to a 1 ms tolerance. A handful of missing HTTP or SMB file UIDs are consistent with export selection so I excluded them from the score.
- `zeek-core/dns.json` UID `CPrcdzzRWfdY7RArqH` at 13:00:05.252841 carries an A answer `10.10.2.20`, TTL `1800.0`, and coherent authoritative and recursion flags for a server that can run both functions. `zeek-core/ssl.json` UID `CjpD390TBx5fSDGtkpm` carries TLS 1.2 with an era-appropriate cipher suite and certificate FUID `FkD1T5mNMvPMDpMbs0`; its SSL file record has the same connection UID and `seen_bytes=total_bytes=1253`. The 181 TCP directions whose sequence-level payload plus minimum headers exceeded observed IP octets all had nonzero `missed_bytes` and deficits within that amount. The observed arithmetic is consistent with loss.
- `zeek-core/http.json` UID `CRfD0B5JpOiQq9B0ZE` records an HTTP/1.1 CONNECT with status 200 and a zero response body at 13:01:43.128573. The proxy access export separately identifies control-message and tunnel byte scopes. The HTTP status/body checks found no payload on HEAD or 204/304 across the observed Zeek and access logs. Maintaining the distinct byte scopes matters for rules that aggregate HTTP response sizes.

### Linux and macOS session and process semantics

- APP-INT-01 SSH client tuple `10.10.1.35:50169 → 10.10.2.30:22` starts in Zeek-core as UID `CXkOM6cWNK5epvnZHdf` at 13:02:16.598874. Receiver eCAR shows an inbound FLOW at 13:02:18.746, followed by syslog public-key acceptance at 13:02:22.661808 and a PAM open at 13:02:22.734291 under `sshd` PID 3379505. The receiver eCAR login and logout share a session object, source tuple, Logon ID and session number. Zeek’s calculated end is 14:00:43.439664 and PAM records closure at 14:00:43.612596. The sequence supports an actual transport-to-authentication pivot in the SIEM. Regular Linux `sysstat` cron observations at ten-minute boundaries are compatible with a configured job. The synthetic timing finding concerns interactive SSH PAM closes.
- MAC-MROSS-01 ES records at 13:07:32.734331898 and 13:07:32.739261183 show launchd PID 1 forking PID 29954, followed by PID 29954 execing `/usr/libexec/xpcproxy` with a PID-version change from 2486919 to 2486920. Parent PID, audit identity and executable signing fields are available in both process objects. The eCAR MODIFY recorded at 13:07:33.918 carries the same PID and previous/current image and PID versions. ES file CREATE and CLOSE at 14:39:29.808867699 and 14:39:30.336791907 show the same VS Code actor PID/version and separate file-event payloads. The close has `modified=true`. Numeric notification action type 1 identifies observations. Its result field alone provides no authorization decision.
- MAC-MROSS-02 Unified Log records `/usr/libexec/sshd-session` accepting keyboard-interactive/PAM for port 49432 at 14:24:36.538885. Zeek `CMpBIF5TXpAordeenzf` opens at 14:24:24.203715 and the normalized receiver FLOW at 14:24:25.220 precedes accepted authentication and the eCAR login at 14:24:37.274. Unified Log uses UTC offset timestamps and boot UUIDs, while ES uses nanosecond UTC plus Mach ticks. Those representations remain distinguishable. MAC-MROSS-01’s Apple System Policy message at 15:42:09.009673 comes from a kernel writer and identifies a policy judgment for PID 47104. I found no corresponding ES EXEC target or eCAR process matching that PID and app, so the message alone supports no claim of executed child effects.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | Windows Security and Sysmon | 893 process matches across ten hosts | The common lower latency bound and universally positive delay are consistent with a shared timestamp rule. |
| `distribution_texture` | Linux SSH PAM syslog | 22 of 46 paired closures across eight servers | Closures concentrate within a 68-second interval following the hour across sessions of different lengths. |
| `weak_signal` | macOS Endpoint Security | Two hosts, 334 records total | Identical row totals and terminal process-event sequence counters despite different visible event mixes give limited additional support. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows versioned event layouts, source-specific timestamp precision, Zeek field shapes and macOS export distinctions were generally usable.
- **Temporal patterns:** 6 — Repeated Windows audit offsets and the Linux SSH closure concentration give otherwise coherent timelines a shared structure.
- **Cross-source correlation:** 9 — Host-local process, session and file identity joins and full network tuple joins supported investigation.
- **Behavioral realism:** 7 — Services and protocols varied by role, while SSH closes retained a stronger wall-clock pattern than their opens.
- **Environmental consistency:** 8 — Observed host roles, process families and network paths were generally compatible, with unexplained macOS export count symmetry.

## Recommendations

- If synthetic, calibrate Security and Sysmon creation latency separately for server and workstation capture profiles, keeping the audit timestamps tied to the same process identity. Compare per-host latency floors and tails against observed Windows captures.
- If synthetic, give interactive SSH sessions host- and user-specific durations and close causes. Reserve clock-based termination clusters for sessions with a shared scheduler or explicit timeout.
- If synthetic, derive macOS per-type ES counters and export bounds from each host’s own subscription and observed event stream. Preserve legitimate divergence in process volume and filtering across hosts.
