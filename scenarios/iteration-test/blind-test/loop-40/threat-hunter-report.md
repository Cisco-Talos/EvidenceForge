# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 76

## Executive Summary

The records support several independent hunts, including a cross-platform support-tool download, remote SSH sessions, an archive upload, and service-backed execution on a domain controller. The clearest authenticity issues are the shared raw-clock and thread-allocation patterns on the two Macs and the repeated ordering of curl output-file creation ahead of the corresponding connection on three platforms. The strongest pivots retain credible protocol, identity, and privilege boundaries, which keeps the synthetic-confidence score below the highest band.

## Evidence For Synthetic

- `[distribution_texture]` All 349 Endpoint Security `mach_time` values and five Unified Log `machTimestamp` values fall exactly on 24-tick boundaries. On each host, the same boot offset and 24 MHz slope reconstruct every exported wall timestamp to its microsecond precision across both sources. The observed thread IDs also fill 99 of 101 consecutive slots on MAC-MROSS-01 and 124 of 125 on MAC-MROSS-02 after the initial gaps. The two hosts share almost all the same initial gaps relative to their independent starting thread IDs. This resembles a common export-time clock and ID construction. Rounding and pseudonymization could account for parts of the pattern.
- `[contract_gap]` The three support-tool downloads show the output file created by the same curl process roughly 2.2–2.5 seconds before its matched endpoint connection. Windows confirms the order independently within Sysmon for one `ProcessGuid`. For WS-MCHEN-01 at 14:45:37.152, Event 11 names the output file and its actual creation time, followed by the same process's Event 3 at 14:45:39.400. Matching Zeek and proxy records place the transfer later as well. A file-create event alone says nothing about payload arrival, but the repeated ordering for an ordinary curl output file across three implementations of the same workflow is an unconvincing causal fit.
- `[distribution_texture]` On WS-MCHEN-01, Sysmon Events 525347 and 525349 report the downloaded support executable and its downloader both terminating at exactly 14:47:17.910 in `UtcTime`. Each has its own PID and process GUID, and both originated under Explorer. The matching download transports closed about 91 seconds earlier, and no additional Sysmon Event 3 appears for the downloader PID in the visible window. One joint termination is possible through session or job cleanup. The shared timestamp and the unexplained lifetime stand out for this short, completed transfer.
- `[contract_gap]` The Linux archive upload remains verifiable through the proxy and firewall, but its endpoint process pivot breaks. WS-LNGUYEN-01 eCAR lines 607, 611, and 612 show curl PID 3264223 start, read the archive at 16:36:41.075, and terminate at 16:36:41.266. The matching client `FLOW/CONNECT` at 16:36:41.747 has empty PID and principal, while the Zeek client leg opens at 16:36:40.687. Delayed observation can explain that field loss. The result still differs materially from the process-bound flow and leaves the PID association inferential.
- `[weak_signal]` The Mac Homebrew binary, Windows System32 binary, and Linux `/usr/bin/curl` all produce `curl/7.88.1` in the three connector download proxy rows. The same Linux curl image later appears as `curl/7.81.0` in the archive upload, and the visible download and upload arguments contain no user-agent override. Config files or a proxy override are possible, so this adds only limited weight.

## Evidence For Real

- Network, system, and application traffic reflect different roles. The domain controllers dominate Windows auditing, and the database sensor shows 237 successful MySQL flows alongside reset and partial states. Linux includes cron, package activity, and log forwarding. Core DNS includes ordinary successful lookups alongside 190 NXDOMAIN A queries, plus SERVFAIL and REFUSED outcomes. These provide plausible alternative leads for a hunter.
- The exact TCP tuples and different authentication methods of the reciprocal Mac SSH sessions align with accepted-authentication messages, inbound flows, shell execution, and logout. The app and database server sessions also expose the expected Linux PAM and logind transitions.
- The proxy clearly distinguishes CONNECT control bytes, tunnel totals, decrypted HTTP response-body size, and the separate upstream connection. For the 122,659,093-byte Windows response, the client and upstream TCP byte counts are both plausible and differ in the expected direction for independent legs.
- On DC-01, the observed network, service, and child-process evidence separately supports the progression from SMB/RPC access to service registration and service-backed execution. Later, Security Event 1102 coincides with a visible Security channel record-ID reset within the window, and Sysmon preserves the earlier process evidence.

## Detailed Analysis

### Scope and hunting conditions

The main window spans approximately 13:00–19:00 UTC on 2026-11-02. I counted 23 eCAR endpoint hostnames, with ten Windows hosts, eleven hosts providing Linux-style syslog, and two Macs. Visible traffic places workstations in 10.10.1.x, inside services and directory controllers in 10.10.2.x, the public web endpoint and proxy in 10.10.3.x, and the database in 10.10.4.x. The eCAR session records contain ten distinct dotted personal account names. Counts are records, since the same event or flow can appear in multiple sources.

| Source | Records |
|---|---:|
| Windows Security / Sysmon | 18,020 / 11,805 |
| eCAR | 40,161 |
| Zeek connections, core / DMZ / DB | 12,933 / 11,628 / 475 |
| Zeek DNS / HTTP | 4,582 / 6,720 |
| Proxy / ASA | 5,882 / 29,237 |
| Linux-style syslog | 4,198 |
| Mac Endpoint Security / Unified Log | 349 / 5 |
| Snort, core / perimeter | 67 / 109 |

The two controllers account for 11,988 Security rows. Hunting by error or alert volume alone would be noisy. Perimeter scans and low-priority TLD alerts coexist with ordinary service activity, while the three connector downloads emerge by grouping a destination across OS-specific proxy paths. The five Unified Log rows look like a scoped export. Its size did not affect my score.

### Support artifacts and data movement

All times below are UTC. Filenames refer to paths under the supplied logs tree.

| Time | Pivot | What the sources establish |
|---|---|---|
| 13:48–13:49 | MAC-MROSS-01, 10.10.1.41:49687 → proxy | Proxy lines 706–707 pair the CONNECT and inspected 1,626-byte GET response under one tunnel ID. Core Zeek UID `C5nVJhqXA2C66WUgn5` identifies the client leg and DMZ UID `CIuCELvZSXccYsX5PR` the upstream leg. Native Endpoint Security rows 37 and 40 support curl execution and a later Bash execution. EDR line 199 identifies the output as `connector-check.sh`. |
| 14:45–14:46 | WS-MCHEN-01, 10.10.1.31:62688 → proxy | Proxy lines 1346–1347 pair the inspected GET with the Windows transfer. Sysmon record 525326 names `connector-check.exe` as curl's output and record 525336 shows later execution under Marcus Chen. Core UID `CsIVFtOBVU9UhVgLp` and DMZ upstream UID `Cm0gy4dM82msk47EHF` give independent byte counts for the two legs. |
| 15:12–15:13 | WS-LNGUYEN-01, 10.10.1.21:48111 → proxy | Proxy lines 1717–1718 record the successful 5,969-byte Linux download. eCAR lines 289–291 identify downloader PID 3252590 and its output. Line 300 records execution as Lina Nguyen after an observed permission change, under the same Linux logon ID. |
| 16:35–16:37 | WS-LNGUYEN-01 → proxy → external support destination | eCAR line 600 identifies the archive created by tar. Core HTTP line 1696 and DMZ HTTP line 1877 independently identify the same archive filename, 1,573,258-byte POST body, and 200 result. ASA connection IDs 1688143 and 1688144 establish the client and translated upstream legs. The archive and transfer are observable. The logs do not establish whether case MHS-48217 and the recipient were authorized. |

The download-create pattern is visible in the same eCAR stream on each endpoint. The Mac records are 13:48:43.214 vs. 13:48:45.734, Windows 14:45:37.149 vs. 14:45:39.560, and Linux 15:12:25.938 vs. 15:12:28.374. Endpoint and sensor clocks can disagree, but the corresponding network starts postdate the file creates too, and Windows reproduces the order on one native provider. For the Linux upload, the HTTP timestamp establishes transaction start, so it need not follow the endpoint read. The Teardown timestamps include connection lifetime and do not establish when the HTTP body finished.

### Remote access and privilege

- MAC-MROSS-01 to MAC-MROSS-02 via port 58356: core Zeek UID `C7Ymi5A20VZeWAGaX` opens at 14:24:26.771. MAC-MROSS-02's Unified Log shows accepted keyboard-interactive/PAM at 14:24:32.785824 and its ES log records the user shell at 14:24:32.952836. eCAR ties login and logout to `0x138a4fd9`. The reverse session via source port 64841 aligns with core UID `CnYGCuRzGGUhGredaHH`, accepted public-key authentication at 16:02:07.079572 and eCAR session `0x899e9b8`. These attest SSH use between the hosts. Authorization and motive are not visible.
- SSH from MAC-MROSS-01 to APP-INT-01 and DB-PROD-01 is separately attributable by ports 63659 and 62908. The app server records password acceptance at 17:02:23.654152, and the DB server records public-key acceptance at 17:30:43.701232. The respective PAM opens, logind session IDs, and later closes provide corroboration within the visible window. The Linux records resolve `maya.ross` to UID 2176, independently of the Mac UID 501.
- The Mac MeetingAssist message at 15:42:09.009673 explicitly reports a kernel-policy rejection on MAC-MROSS-01. It supports a blocked attempt. I found no evidence in that branch that would support describing it as successful execution, child execution, or persistence. A notification of a file operation or a shell-history entry likewise proves only the observation that it records.
- DC-01 records a type 3 Kerberos logon for `aisha.johnson`, logon ID `0x558f1a0`, at 17:00:10.9161445. Core Zeek shows separate SMB and RPC transports from the same host (source ports 54607 and 54608). The logon's source port is 62421, so it is an account and source-host pivot rather than an exact transport join. Sysmon records 3292215–3292219 link the SMB/RPC neighborhood to file creation of `PSEXESVC.exe`, service launch under `services.exe`, and a SYSTEM command process. Security Event 4697 links the installation to the preceding logon ID. Subsequent DC-01 evidence shows creation of `svc_dirsync`, a reset and account change, addition to Domain Admins, service and task registration, then Security log clearing and account deletion. This supports service execution, domain account and group changes, scheduled-task registration, and log clearing as distinct observed behaviors.

### Native clocks and lifecycle texture

For both Macs I compared the integer nanosecond wall-time fields to the integer Mach counters. The ES records report message version 11. Example anchors on MAC-MROSS-01 are ES line 2 at 13:07:32.734331 with `mach_time=24957219240288` and Unified Log line 2 at 15:42:09.009673 with `machTimestamp=25179849848496`. The exact 24-tick-per-microsecond transform also holds independently for MAC-MROSS-02, with a different intercept. A stable counter rate is normal. The exact microsecond flooring of *raw* tick values across all 354 observations is the relevant texture. The similarly allocated thread IDs are a separate field signal, with both hosts showing unused offsets +1 through +8, +10 through +12, +14, +16, +18 and +19, and +21 and +22 relative to their first observed thread ID. This is an export fingerprint assessment. I did not infer a specific macOS release from ES message version.

As a control, I matched Sysmon process GUIDs for visible parent creation and termination in the ten Windows hosts. I found no child creation more than 200 ms after a matched parent's termination. I also found no Mac ES reuse of a visible terminated PID/version in a later fork, exec, or exit record. On the network side, 6,057 uniquely paired core and DMZ five-tuples have a median timestamp difference of 114.3 ms, and 621 of those pairs vary in history flags. I treated the stable offset as a potential sensor clock difference and gave no evidentiary weight to the straightforward match rate.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Mac Endpoint Security and Unified Log | Both Macs, 354 timestamps and two thread-ID ranges | High. Two otherwise different host profiles share exact tick quantization and unusually similar thread-ID allocation. |
| `contract_gap` | eCAR, Sysmon, Zeek and proxy | Three connector downloads, independently confirmed in Windows native events | High. The same premature output-create ordering recurs across all three endpoint platforms. |
| `distribution_texture` | Windows Sysmon | One downloader and one separately launched executable | Moderate. A completed one-shot transfer is followed by a long downloader lifetime and an exactly coincident exit. |
| `contract_gap` | Linux eCAR and Zeek | One HTTP upload | Low to moderate. The transport begins in Zeek before process exit, but delayed endpoint observation loses the process pivot. |
| `weak_signal` | Proxy and endpoint process data | Three downloads and one Linux comparison | Low. Identical user agents may be configured, although the later call from the same Linux executable differs. |

## Realism Score by Category

- **Field format accuracy:** 8/10 — Native files are structurally usable, with engineered-looking precision in the Mac clock fields.
- **Temporal patterns:** 6/10 — Background activity and SSH phases vary, while the repeated download ordering and exact paired Windows exit are unconvincing.
- **Cross-source correlation:** 8/10 — Independent transport and authorization pivots generally work, with weaker attribution at the Linux upload's endpoint boundary.
- **Behavioral realism:** 7/10 — The SSH, service, and account activity is operationally coherent. The downloader lifecycle is less convincing.
- **Environmental consistency:** 8/10 — Platform and role boundaries are broadly credible, with minor client-version and collector texture issues.

## Recommendations

- If synthetic, derive raw Mac counters and thread IDs from independently advancing host state, or explicitly identify these fields as rounded or remapped in the export.
- If synthetic, model curl output creation against the actual transfer phase for each client. Keep placeholder creation and bytes written distinguishable, and end the downloader based on its own operation.
- If synthetic, retain the archive uploader's process identity when its socket opens and carry that identity through delayed endpoint observations. Reflect any intentional attribution loss in the normalization contract.
- If synthetic, derive the HTTP user agent from the modeled executable and per-request configuration so the Linux download and upload differences are explainable.
