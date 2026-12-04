# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 92  
**Synthetic-Confidence Score:** 73

## Executive Summary

The strongest evidence is a timing artifact in three macOS Endpoint Security process bursts. Ten shell forks across two hosts preserve their fractional-second phase to within 505 nanoseconds per burst while landing at irregular whole-second intervals that match the corresponding shell history. Windows and Zeek preserve many of the fields and correlations a SIEM would use, but several cross-host timing distributions and the uniform Windows process-exit status reinforce the synthetic assessment.

## Evidence For Synthetic

- [distribution_texture] In `MAC-MROSS-01/macos_endpoint_security.ndjson` lines 36, 39, 42, and 45, four forks from the same shell occur at 13:48:41.198588334, 13:49:08.198588166, 13:49:43.198588671, and 13:50:02.198588398 UTC. The whole-second gaps are 27, 35, and 19 seconds, with a 505 ns spread in the fractional part. Lines 54, 60, and 63 on that host and lines 99, 102, and 105 on `MAC-MROSS-02` repeat the effect with independent fractional phases and irregular gaps. Each fork shares its UTC second with a corresponding Zsh extended-history entry. The repetition points to time expansion from a whole-second timeline. Reconstructing timestamp precision during export or sanitization is another possible explanation.
- [distribution_texture] Across ten Windows hosts, all 1,048 Sysmon 1 records with a Security 4688 match recorded a Sysmon `SystemTime` 35.157–649.211 ms earlier. The median lead was about 142 ms. In 868 matched process exits, the corresponding Sysmon 5 timestamp can be either earlier or later than 4689, spanning a 607.160 ms lead through a 443.718 ms lag. Windows capture paths can impose an ordering. A shared floor and ceiling across ten hosts, specific to creation, give the timing the appearance of a bounded per-event offset.
- [distribution_texture] Within the same Windows files, all 874 Security 4689 records report `Status=0x0`, and all 1,054 Security 4688 records use one of three fixed `TokenElevationType` and `MandatoryLabel` pairings. The latter models familiar System, elevated high, and limited medium contexts, but has no variation within each type. A narrow audit selection or homogeneous workloads could contribute, so this carries less weight than the macOS timing.
- [contract_gap] In `zeek-core/smb_mapping.json` line 125, UID `CbzVU59iXyCLqX9sC1d` records a disk share mapping at 17:35:24.870808 UTC on `10.10.1.22:59391 → 10.10.2.20:445`. The same sensor's connection export has neither that UID nor that tuple. This breaks an SMB-to-transport lookup mid-window. The connection export could have been filtered independently, which limits this finding's authenticity weight.

## Evidence For Real

- Security and Sysmon preserve event-specific representations that matter to parsing. Security 4624 v2 distinguishes caller and target logon IDs, IPv4-mapped source addresses, and resource-string tokens. Sysmon event 10 uses `SourceProcessGUID` and `TargetProcessGUID`, while event 8 uses `SourceProcessGuid` and `TargetProcessGuid`. DC-01's Security 1102 uses namespaced `UserData` and accompanies a visible reset of the Security record sequence.
- 419 of 422 Windows 4634 records resolve to an earlier 4624 on the same host with matching logon ID, SID, name, domain, and logon type. The other three have no visible opener. In the matched process starts, Security’s hexadecimal PIDs and Sysmon’s decimal PIDs resolve to the same numerical parent PIDs.
- Zeek maintains sensor-local UIDs and matching protocol tuples. Its traffic includes UDP failures, incomplete handshakes, TCP resets, and visible packet loss. All 200 TCP direction-level cases where sequence-derived payload plus minimum IP/TCP headers exceed observed IP bytes had capture gaps large enough to account for the difference.
- On the Macs, ES fork/exec/exit records carry consistent process identity through a normal terminal bootstrap. The file events preserve file identity across a temporary-file rename. The Unified Log SSH records name the server process and line up with normalized endpoint FLOW and session records.

## Detailed Analysis

### Coverage and correlation method

Parsed all 18,020 Windows Security and 11,805 Sysmon events across ten host pairs, 40,161 eCAR rows across 23 hosts, 25,036 Zeek connection records across three sensors, and both macOS Endpoint Security and Unified Log exports. Checked Linux SSH accepts and corresponding network/session rows. Timestamps below refer to November 2, 2026, in UTC. Host directory names omit the shared `.meridianhcs.local` suffix. XML anchors use `EventRecordID`; text and JSON anchors use one-based line numbers.

For Windows process comparisons I joined on host, numerical PID, and case-insensitive image path, then chose the nearest match within three seconds. For Windows session closes I joined on host and target logon ID and compared the account and logon type. For Zeek companion logs I joined on sensor-local `uid` or declared UID arrays, checked the four tuple fields where present, and compared protocol-record times with transport intervals where a duration was present.

### Windows XML

| Source and record | Field and lifecycle validation |
| --- | --- |
| DC-01 Security 4688 v2, record 28245268 | `SystemTime` 13:00:03.1987818, task 13312, level and opcode 0, success keyword `0x8020000000000000`. `NewProcessId=0xcdc` and `ProcessId=0x8cc` encode child PID 3292 and parent PID 2252. The image and parent are `conhost.exe` and `csrss.exe`. |
| DC-01 Sysmon 1 v5, record 3288907 | `SystemTime` 13:00:03.0897386, level 4, task 1, opcode 0. Decimal PIDs 3292 and 2252 map to the Security row, and the Sysmon logon ID `0x3e7` agrees with the Security subject. Both process and parent GUIDs are well formed. |
| DC-01 Security 4624 v2 and 4634 v0, records 28245423 and 28245442 | At 13:04:37.9674442, `FILE-SRV-01$` logs on with type 3, Kerberos, and source `::ffff:10.10.2.20:59549` represented in separate fields. At 13:05:00.7833857, 4634 closes the same `0x53b859e` with the same SID, user, and type. The corresponding eCAR login and logout preserve one session object identifier. |
| DC-01 Security 4769 v0, record 28245300 | At 13:00:59.1201267 the ticket request has client `DC-02$@MERIDIANHCS.LOCAL`, service `DC-01$`, a named service SID, `Status=0x0`, and AES256 `0x12`. A service ticket may use a cached TGT from before the collection window. |
| DC-01 Security 4768 v0, record 28247344 | At 13:45:20.5314369 the target is `MAIL-EDGE-01$`, service is `krbtgt`, its SID ends in `-502`, and success uses AES128 `0x11` with preauthentication type 2. The row fits the declared legacy event version. File metadata such as `10.0.20348.1` on conhost supports a Server 2022 build family and leaves OS patch level unresolved. |
| DC-01 Security 5156 v1, record 28245276 | At 13:00:10.7756044, PID 2420 in the NT device path for `dns.exe` records source `10.10.1.31:52012` and destination `10.10.2.10:53`; protocol 17 and direction token `%%14592` agree with the eCAR inbound UDP flow. |
| DC-01 Security 1102 v0, record 1 | At 18:42:26.1488535 the Eventlog provider records namespaced `LogFileCleared` data with SYSTEM SID and logon ID `0x3e7`. The preceding visible Security record ID was 28261221. |
| WS-AJOHNSON-01 Security 4800 and 4801, records 130146 and 130206 | Lock and unlock at 14:05:01.6403476 and 14:22:06.2823620 preserve the same account SID, logon ID `0x25d3b2c`, and terminal session 2. |
| WS-AJOHNSON-01 Security 4624 v2, record 130580 | At 16:01:25.0103383 the type 10 remote-interactive logon reports source `10.10.1.99:47311`. The same tuple's TCP/3389 connection in `zeek-core/conn.json` line 6973 starts at 16:01:17.384244, has state `SF`, and spans the authentication time. |

The XML parsed and familiar versions exposed their expected named fields. Security 4625 uses the audit-failure keyword and separates generic failure from the more specific substatus. Sysmon's seven-digit `SystemTime` and three-digit `UtcTime` are different fields, and I used the former for provider comparisons. No matched Sysmon process GUID in this check disagreed on explicit PID or image. All 16 type 10 logons matched `SF` TCP/3389 intervals that had opened 7.075–9.856 seconds before authentication. The RDP timing is tight, though similar client paths and shared infrastructure make that a secondary sign.

### Zeek and Linux authentication

| Source and record | Field and lifecycle validation |
| --- | --- |
| `zeek-core/dns.json` and `conn.json`, both line 1 | UID `CEsv18DVnnZj8OBsumh`, start 13:00:02.485600, same UDP/53 tuple. DNS qtype 33 is `SRV`, with `NOERROR`, two answers, and two TTLs. DNS RTT and connection duration both equal 0.005734 seconds. |
| `zeek-core/ssl.json`, `files.json`, and `x509.json`, line 1 of each | At about 13:00:24.25, established TLS 1.2 UID `CBRMWleEDfW6Vv4jCt` refers to certificate file `FCYCs7Wh1Jz2GFIMBz`. The certificate fan-out preserves the same file ID and SHA-1 fingerprint. A second sensor emits different IDs for the same tuple and certificate fingerprint. |
| `zeek-core/smb_mapping.json` and `smb_files.json`, both line 1 | UID `CYu95mt94sgxdy9SKHe` and the TCP/445 tuple agree across the share map at 13:05:19.784302 and file open at 13:05:20.191392. |
| `zeek-core/conn.json`, line 6495 | UID `Ch3prSCVEsI3aCZLmYZ` records an SMB connection with a gap. Its responder counter shortfall is 32,768 bytes under minimum IPv4/TCP headers, consistent with the logged 32,774 missed bytes and the gap in `history`. |
| APP-INT-01 `syslog.log` line 112 and `ecar.json` lines 213–214 | Zeek UID `C9hm8QQF0W4mJUGmYhp` opens at 15:01:32.155939. The target eCAR inbound FLOW follows at 15:01:34.143, SSH accepts the key for the same client IP and port at 15:01:40.910373, and eCAR logs the session at 15:01:41.975. |

All 55 Linux SSH success rows checked have a target eCAR inbound FLOW for the source IP and port. The 45 with a visible Zeek tuple have transport open before acceptance on at least one sensor, with the exchange inside a visible transport interval. Source placement is generally plausible. Syslog records show PAM, OpenSSH, and system packages on Linux, SMB and WFP data on Windows, and separate native endpoint exports on the Macs.

### macOS and normalized endpoint events

| Source and record | Field and lifecycle validation |
| --- | --- |
| MAC-MROSS-01 Endpoint Security, lines 2–4 | The v11 message reports notification fork type 11, then two exec type 9 records with actor/target roles. PID 29954 stays stable across the transition from `launchd` through `xpcproxy` to Terminal, and `pidversion` progresses from 2486919 to 2486921. |
| MAC-MROSS-01 Endpoint Security, lines 90–92 and 120 | At 15:40:43, CREATE and modified CLOSE produce a temporary editor file, then RENAME moves it to its user-facing name. Subsequent CLOSE observes the same device and inode 4398046511106 under the new name. |
| MAC-MROSS-01 Unified Log, lines 2–3 | The 15:42:09.009673 policy message names `/kernel` as the process and AppleSystemPolicy as sender. The message establishes a policy observation. It supplies no ES authorization transaction or evidence of a child execution. At 16:02:07.079572 the separate SSH acceptance names PID 49188 in `/usr/libexec/sshd-session`; the client port 64841 is present in the earlier eCAR transport row and later session login. |

The ES records declare exporter `schema_version=1` and message `version=11`. Exec includes target audit token and execution context, fork includes a child, and exit has an integer status. Native notification sequences are contiguous both globally within each file and by event type across 349 retained rows. On each host a single 24 MHz conversion aligns `mach_time` with wall time to about one tick. That alignment is compatible with export-side reconstruction and supports the fractional-phase finding. Both Macs have ARM64 exec fields, and I did not establish a precise macOS product build or use thin Unified Log coverage as a defect. eCAR's UUIDs, millisecond time fields, and process/session semantics form a distinct normalized representation. I did not find an in-window eCAR process termination preceding a matched same-object create.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS ES and Zsh history | Three bursts, ten forks, both Macs | High. Multiple shared fractional phases at distinct, irregular whole-second intervals indicate timestamp conditioning. |
| `distribution_texture` | Windows Security and Sysmon | 1,048 process starts across ten hosts, compared with 868 exits | Moderate. The cross-host creation offsets share a sharp range and a single direction. |
| `distribution_texture` | Windows Security | 874 exits and 1,054 process starts | Low to moderate. Exit status is uniformly successful and token/label pairs cover only three points. |
| `contract_gap` | Zeek SMB and connection records | One mid-window share mapping | Low. The supplied transport join fails for the exact tuple, with independent collection filtering a credible alternative. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows provider envelopes, event layouts, identifier types, and representative Zeek and ES records are largely source-appropriate.
- **Temporal patterns:** 5 — Fork phases repeat at sub-microsecond precision across manually spaced actions, and Windows process creation has a tightly bounded provider lead.
- **Cross-source correlation:** 9 — Auth, process, file, and network joins generally preserve identity and order, with the concrete mid-window SMB gap.
- **Behavioral realism:** 7 — Role-appropriate workloads and heterogeneous network outcomes coexist with narrow process status and privilege variation.
- **Environmental consistency:** 9 — Domain, Linux server, Windows workstation, Mac endpoint, and sensor records describe coherent roles and collection boundaries.

## Recommendations

- If synthetic, generate each macOS fork's subsecond event time from the process lifecycle and use that same event to derive shell history at its native whole-second resolution. Preserve wall time and mach time according to the declared collector behavior.
- If synthetic, calibrate Windows process-create provider timing against observed host and workload distributions. Exercise varied process exit status and token/integrity combinations supported by the modeled process and account.
- If synthetic, reconcile the orphaned SMB mapping with the sensor's transport export policy. Retain the connection where its collection scope includes the tuple, or ensure filtering explains that deliberate join gap.
