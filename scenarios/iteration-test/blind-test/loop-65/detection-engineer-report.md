# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 79  
**Synthetic-Confidence Score:** 69

## Executive Summary

The export would support most of the SIEM joins I tested, including Windows process and session joins and Linux and macOS SSH timelines. The strongest signs of synthesis are the four-message vocabulary that accounts for every observed Linux irqbalance event across eleven machines, and session timing patterns that recur across independent endpoints. One Zeek SMB tree-mapping event loses its transport join even though both endpoints corroborate the activity.

## Evidence For Synthetic

- [distribution_texture] Every one of the eleven Linux `syslog.log` files contains exactly four distinct irqbalance message bodies despite a combined 530 rows and separate roles ranging from workstations to database, web, mail and file servers. In each file, all per-IRQ messages describe only one stable vector and device. `WEB-EXT-01` emits 120 observations of four exact strings, with counts of 31, 30, 30 and 29. That includes 29 identical passes reporting two IRQs moved, 31 identical affinity-hint messages and 30 identical classification messages for IRQ 86, CPU 2 and `mlx5_comp1`. `FILE-LNX-01` reuses the same IRQ, CPU and device in the hint and classification messages. Collection targeted at a few known strings could produce similar results. The uniform vocabulary and repeated body counts across all eleven roles are still conspicuous.
- [distribution_texture] In `macos_endpoint_security.ndjson` on the two Macs, the server-side `sshd-session` exits land at `14:34:59.997846194Z` and `16:17:59.997784252Z`. The exits occur about 2.154 ms and 2.216 ms before their respective exact minute boundaries, with only 62 µs between the two offsets. In each case a different Mac initiated the session and the source used a different authentication method. The same connections end in Zeek at `14:34:59.772781Z` and `16:17:59.565801Z`, with normalized session LOGOUT records at `14:35:09.502Z` and `16:18:09.295Z`. Each logout lands about 9.729 s after the Zeek close. Two observations give this limited scope, but the repeated timing is visible across multiple clocks and independent sessions.
- [distribution_texture] All nine Windows Security 4624 Type 10 logons across `DC-01`, `DC-02`, `FILE-SRV-01`, `MAIL-FIN-01` and `WS-AJOHNSON-01` occur 7.550–9.096 s after the matching `zeek-core/conn.json` start. The nine span three client IPs and include both server administration and a workstation login. The consistent near-eight-second delay across this mix is a timing-texture signal of modest weight. A shared RDP client and authentication configuration could produce a narrow distribution.
- [contract_gap] `zeek-core/smb_mapping.json` line 102 registers `ClinicalExports` at `17:35:24.870730Z`, UID `Cexo2ZiIUXdsVLhm7X`, for `10.10.1.22:46841 → 10.10.2.20:445`. No supplied Zeek connection row carries that UID or exact tuple. Client and server eCAR rows carry the tuple and the Windows target shows a matching Type 3 logon, share activity and logoff by `17:35:28.9205466Z`. The same sensor demonstrably saw SMB application traffic. A lost or filtered connection row remains plausible, so this isolated failure has limited weight.

## Evidence For Real

- Windows event envelopes were internally consistent across ten Windows hosts. In `DC-01/windows_event_security.xml`, the 1102 event uses the Eventlog provider and a separate `UserData/LogFileCleared` payload. The Security record counter resets from 28,261,197 to 1 at that event. Other Security records use the Security Auditing provider and named `EventData` fields. Sysmon preserves its separate Operational channel, informational level and provider.
- Within one second on the same host and after normalizing hexadecimal Security PIDs, 967 of 973 Security 4688 records join to a Sysmon 1 on PID and case-normalized image, and every one of those pairs agrees on parent image and PID. 826 of 832 Security 4689 records similarly join Sysmon 5. Where a unique in-window creation exists for a Sysmon process GUID, the inspected dependent event schemas agree on PID and image, with compatible creation and exit ordering.
- All 353 Windows Security 4634 records with a unique visible 4624 identified by host and logon ID match on account/SID and logon type, with the 4624 earlier in time. Of 358 total 4634s, five have no visible 4624. The capture opens with pre-existing activity, and 4624 Type 7 unlocks can reuse the existing session identifier. For instance, on `WS-DRAMIREZ-01` the visible 4800 at `13:44:23.5418812Z` and Type 7 at `14:07:00.7222697Z` both use `0xcf36999`, already present on a 4688 at `13:11:19.4385161Z`.
- `zeek-dmz/conn.json` and `WEB-EXT-01/syslog.log` independently describe the behavior expected when UFW drops an inbound TCP SYN. Matching by exact tuple within two seconds yielded 785 Zeek observations. Each reports one originator packet, zero responder packets, state `S0` and the same IPv4 packet length as the UFW record.
- The two macOS datasets preserve per-event-type and global Endpoint Security counters, stable PID and PID-version identities, distinct pre-/post-exec process objects and coherent wall and Mach clocks. On `MAC-MROSS-01`, an atomic document-save sequence carries inode `4398046511704` from the temporary file through the rename and into later closes on the destination path.

## Detailed Analysis

I parsed the supplied XML, JSON/NDJSON and text records locally. Paths below are relative to the supplied log root, with `.meridianhcs.local` omitted from host directory names for readability. All times are UTC on 2026-11-02. The main observation window is 13:00–19:00. I used native event time where available, retained each source's precision and joined by source-native identity wherever possible.

### Record-level validation

| Source and record locator | Field or relationship checked |
| --- | --- |
| `DC-01/windows_event_security.xml` 5156, record 28245268 | Version 1, Task 12810, Level/Opcode 0, success keyword mask `0x8020000000000000`. Decimal PID, NT device path, inbound direction and protocol 17 describe the matching inbound UDP DNS tuple. |
| Same file, 4776, record 28245269 | Version 0 and Task 14336. MSV authentication package and status `0x0` appear with a client workstation in the named credential-validation fields. |
| Same file, 1102 at `18:42:26.1952353Z` | Eventlog provider, Version 0, Level 4, Task 104, Opcode 0 and `0x4020000000000000`. Namespaced log-clear audit payload identifies `S-1-5-18` and `0x3e7`. |
| `WS-DRAMIREZ-01/windows_event_security.xml` 4688, record 235883 | Version 2 with target-subject fields, mandatory integrity label `S-1-16-8192`, creator PID `0x1898` and new PID `0x19c0`. |
| `WS-DRAMIREZ-01/windows_event_sysmon.xml` Sysmon 1, record 319986 | PID and parent converted to 6592 and 6296, respectively. Image, parent, logon ID and the process GUID support process attribution. Native event time is a millisecond string and the XML envelope preserves seven fractional digits. |
| `WS-MCHEN-01/windows_event_sysmon.xml` Sysmon 22, record 525176 | `QueryStatus=0`, a semicolon-delimited SRV result list, integer PID and a brace-delimited ProcessGuid in the expected slots. |
| `FILE-SRV-01/windows_event_security.xml` 4624, record 273386 | Version 2, network Type 3, `NtLmSsp` with NTLM V2, key length 128, IPv4-mapped client address and source port 46841. |
| Same file, 5140 and 5145, records 273387–273388 | Same SID, logon ID and IP/port. The share and local path are stable, and 5145 supplies a relative target and a more specific access mask. |
| Same file, 4634, record 273392 | Same logon ID `0xf70c6b3`, account, SID and network logon type as 273386. |
| `zeek-core/dns.json` line 1 and `conn.json` line 3 | UID `CQRNpI7Qv7nuNPWQcmK`, identical UDP tuple and query/connection start. Two A answers align with two TTLs. RTT `0.611401` fits the UDP exchange, and the IP-byte counts are payload plus 28 bytes in each direction. |
| `APP-INT-01/syslog.log` lines 44–45, 86 | PID 3387352 accepts a key at `13:25:15.964128Z`, opens PAM at `13:25:16.130674Z` and closes at `14:05:34.654899Z`. Matching Zeek UID `CAAdF4uJNEC4WXoBP8` begins at `13:25:05.890942Z`, and the corresponding inbound eCAR flow precedes the login. |
| `MAC-MROSS-01/macos_endpoint_security.ndjson` lines 89, 94 and 115 | Launchd fork child PID 49188 leads through execs to `sshd-session`. Exec updates the PID version while retaining PID and start time. The exit uses the post-exec PID version 2506206 and wait status 0. |
| `MAC-MROSS-01/macos_unified_log.ndjson` line 3 | The writer and sender image are `sshd-session`, PID 49188. The accepted ED25519 auth message is after the ES image transition and agrees with Zeek and eCAR on the client IP and port 49890. |

### Network joins and timing

I joined 14,282 UID-bearing DNS, HTTP, TLS, SMB and SMTP records against the connection file of the same sensor. Of those, 14,281 match. On the matches, the tuple fields agree and application timestamps fit the visible connection interval with a 5 ms tolerance. DNS RTTs fit those intervals and HTTP body lengths, including summed bodies for multi-transaction connections, fit the direction-specific TCP payload figures. Across 23,222 connection records I also checked IPv4/TCP/UDP byte minima, payload direction against TCP history, and packet counts against the presence of TLS and DNS responses. I found no contradictory results in these checks.

The Type 10 timing pattern uses exact source IP/port, a destination port of 3389 and the corresponding destination-host eCAR flow. For example, `DC-01` record 28247806 logs on at `13:57:41.7938538Z` following the start of `CVk5k9pMolWRLRrgGx` at `13:57:33.764680Z` (8.029 s). `FILE-SRV-01` record 272586 follows `CAF0LuSjA8226Gf0Cu` by 9.096 s. The workstation record 130501 follows `Cu69esJBH4P6NkUtu0` by 7.550 s. All nine transport connections are `SF` and authentication takes place during the visible connection lifetime.

The orphan SMB mapping appears at 17:35, with nearby activity in the sensor files through 18:59. Endpoint visibility includes both eCAR FLOW directions and the server's event 5145 audit for an accessed file. Windows logoff bounds the security session, while TCP could persist beyond that logoff. As a result, the missing UID impairs a SIEM join and remains a small collection or emission issue.

### macOS semantics and collection scope

I treated the Unified Log rows as writer/subsystem records and the Endpoint Security rows as version 11 notifications. The latter use event-specific union branches and per-type counters rather than one common event shape. Both Mac exports retain PID/PPID, audit-token PID version, signing fields and file stat metadata. Within this bounded sample, I found no actor reuse after a visible exit under the same PID version and no disagreement between a fork's logged parent audit token and the acting process audit token. The exports establish the ES message version and leave the exact macOS builds undetermined.

The Unified Log policy message on `MAC-MROSS-01` at `15:42:09.009673Z` comes from the kernel/AppleSystemPolicy path and names a would-block decision for PID 47104. The sampled records provide no corresponding child execution or effects. I kept that policy observation separate from ES authorization, process execution and file state when scoring. A signed and stable process identity can also survive outside this window, and I gave no weight to the small Unified Log file size by itself.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
| --- | --- | --- | --- |
| distribution_texture | Linux syslog | 530 irqbalance events, 11 hosts | Largest contribution. Four exact bodies per host and one IRQ/device per host persist across different system roles. |
| distribution_texture | macOS Endpoint Security, Zeek and eCAR | Two reciprocal SSH sessions | Moderate contribution for matched minute-edge behavior and a repeated logout offset. Two sessions limit generalization. |
| distribution_texture | Windows Security, Zeek and eCAR | Nine Type 10 logons, five target hosts | Modest contribution for narrow, similar handshake-to-authentication timing. A standard client configuration remains plausible. |
| contract_gap | Zeek SMB/conn and endpoint evidence | One of 152 core SMB mappings | Small contribution. The orphan UID is operationally meaningful for a SIEM, and a collection issue could explain it. |

## Realism Score by Category

- **Field format accuracy:** 9 — The Windows, Zeek, syslog and macOS records I inspected retain versioned shapes and meaningful field types.
- **Temporal patterns:** 6 — Cross-source order is generally coherent, with noticeable repetition around remote-session anchors.
- **Cross-source correlation:** 9 — Process and authentication joins usually work, with one corroborated SMB mapping lacking its same-sensor transport record.
- **Behavioral realism:** 7 — Realistic SSH, RDP and application behaviors coexist with a very limited daemon vocabulary.
- **Environmental consistency:** 8 — Windows domain-controller roles and Linux service roles are evident, although the IRQ reporting profile repeats across different types of hardware and roles.

## Recommendations

- If this were synthetic, make irqbalance emission depend on a fuller per-host inventory of devices, CPU affinities and actual balancing outcomes. Applied to this export, that would replace the same four-message repertoire seen across all eleven Linux hosts.
- If this were synthetic, draw SSH client, server and telemetry shutdown delays from separate lifecycle behavior and account for authentication method and client type in RDP login timing. Keep the existing tuple joins and causal order.
- If this were synthetic, check that SMB tree mappings retain a valid same-sensor connection UID when the analyzer publishes them, including when a connection overlaps capture or flush boundaries.
