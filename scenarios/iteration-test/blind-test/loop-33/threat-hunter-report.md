# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 79  
**Synthetic-Confidence Score:** 67

## Executive Summary

The records support realistic pivots across SSH, SMB, Windows directory activity, and web downloads, with enough ordinary traffic to require host, process, and session attribution. The strongest synthetic indicators are a repeated inversion between download file creation and its supporting network connection on three platforms, and unusually concentrated Linux administrative working directories across otherwise different host roles. Individual export or collection artifacts could explain some discrepancies, so my confidence is below the highest band.

## Evidence For Synthetic

- [contract_gap] The three observed `connector-check` downloads all record curl creating the output file before the matching proxy connection. The same-host Windows pair is especially informative. On `WS-MCHEN-01`, Sysmon Event 11 record `525325` puts file creation by PID `7508` at `14:45:37.086` UTC, and Security Event 5156 record `949019` puts authorization of that PID's outbound connection from port `52704` to `10.10.3.20:8080` at `14:45:39.022`. The proxy records HTTP 200 at `14:45:39`. The Linux and macOS endpoint records reproduce the order with different client ports and download paths. The earlier records are file creation observations, so they establish neither transfer completion nor successful execution. A distinct output-file precreation step could explain the ordering, but the files are attributed to the respective curl processes, their command lines show ordinary output-file downloads, and the visible record pairs follow the same pattern across all three hosts.
- [distribution_texture] All 107 sudo command records across the 11 Linux `syslog.log` files use one of seven `PWD` values. `/home/deploy`, `/home/ops`, `/home/admin`, and `/srv/app` account for 64 of 107 observations, spanning user workstations and database, proxy, mail, and monitoring roles. For example, `MAIL-EDGE-01/syslog.log` lines 118, 121, and 124 put the same user and `pts/0` in `/home/admin`, `/home/ops`, then `/home/admin` within 11 seconds for three unrelated diagnostics. Those directory changes are possible. The limited shared vocabulary across these different roles carries more weight than the single interactive cluster.
- [schema_or_format] `APP-INT-01/syslog.log` line 221 at `18:15:50.937493` is the only one of 36 Linux `Accepted publickey` records that ends after `ssh2` with no visible key type or fingerprint. The same host and daemon format supply a key type and fingerprint for adjacent successful events, including line 227. This is a low-weight source-format inconsistency. Collector filtering or selective redaction could account for the omission.
- [environment_or_collection_plausibility] Ordinary UNC filesystem operations on `WS-AJOHNSON-01` are paired with Windows connection-authorize events naming the initiating `powershell.exe` process on destination TCP/445. Security records `131041` and `131044` name PIDs `6476` and `6496` on the same WFP connection layer where the host also emits `System`-owned SMB. A UNC path is ordinarily backed by the Windows SMB redirector, so an application-level attribution that looks like native socket ownership deserves scrutiny. I gave this limited weight because provider enrichment or capture-layer attribution could explain it.

## Evidence For Real

- The `MAC-MROSS-01` manifest write has a client event with PID `38806` and UID 501, core Zeek SMB evidence for `10.10.1.41:53310` to `10.10.2.21:445`, a partial file analysis with 491 missing bytes, and a Samba `write|success` result. The same filename later has another writer and a corroborated subsequent read, whose size and recovered hash match the second write. That evidence describes changing file contents and differing visibility across sources.
- `WEB-EXT-01/syslog.log` contained 787 UFW block rows. Joining on all four TCP tuple fields within five seconds matched 786 rows to `zeek-dmz/conn.json`; all 786 were `S0`. This is plausible evidence of attempts blocked before a reply. Core DNS also preserves 206 NXDOMAIN, 12 SERVFAIL, and five REFUSED outcomes among 3,188 rows.
- On `DC-01`, Security Events 4720, 4724, 4738, 4728, and 4726 follow the same `svc_dirsync` SID ending `-2188`, while the Domain Admins group has its own SID ending `-512`. The log-clear event at `18:42:20.0702537` uses the Eventlog provider and begins a new record-ID sequence at `1`, with later account deletion at ID `393`. These distinctions make the administrative evidence materially more credible.
- At `15:40:43`–`15:40:44` on `MAC-MROSS-01`, Endpoint Security lines 89–91 capture an editor's temporary file create, modified close, and rename into the destination path. The file inode follows the object through the rename and separates it from the prior copy of the same path. eCAR captures related operations in its own format and at a later observation time.

## Detailed Analysis

### Collection scope and traffic baseline

The sampled sensors cover approximately `2026-11-02 13:00:00`–`19:00:00` UTC. I counted 23 endpoint directories with 37,433 eCAR records, 10 Windows hosts with 17,780 Security and 11,606 Sysmon events, 11 Linux hosts with 4,089 syslog records, and two Mac hosts with 320 Endpoint Security rows and separate Unified Log and shell-history exports. Three Zeek sensors contribute 23,141 connection rows among 41,214 Zeek records. The proxy has 4,379 access records, the ASA stream has 25,529 rows, and the two Snort sensors have 145 alerts. Sensor copies of the same traffic are included in those raw counts.

Observed addresses distinguish workstations in `10.10.1.x`, internal servers and domain controllers in `10.10.2.x`, a proxy and web-facing tier in `10.10.3.x`, and a database listener at `10.10.4.10`. Core traffic has substantial DNS, web, Kerberos, LDAP, SMB and syslog volume, while 273 of 430 database-sensor connections are MySQL. This division is consistent with different collection positions. Periodic cron and DHCP activity, blocked external connections, directory authentication, routine SSH, and competing share activity provide background against which to hunt. The Linux sudo `PWD` concentration was my strongest baseline-texture concern. Cron periodicity and sparseness of particular selected sources received no penalty.

### File delivery, execution, and identity

I joined all three `connector-check` downloads by source address and client port through endpoint observations, Zeek core connections, and proxy access records. On the Mac, `ecar.json` lines 95–96 put output creation at `13:48:42.960` and the matching flow at `13:48:45.820`. Zeek core UID `Cfoh9rZeKN8PEemszL` opens at `13:48:44.257`, and the proxy sends HTTP 200 for the Mac script with a 9,439-byte body. On Linux, eCAR lines 276–277 report creation at `15:12:26.355` and the matching flow at `15:12:28.102`, while Zeek core UID `CLCE3105DFuEhXAUO1M` opens at `15:12:27.144`. The Windows sequence above has the same direction and is visible in two native host channels. Each file-create timestamp precedes its earliest matching Zeek connection by roughly 0.7–2.4 seconds across the supplied sensors. This is a timing and attribution issue for the download itself. The execution evidence is separable. Mac Endpoint Security lines 39–40 observe the subsequent script interpreter and its exit, Windows shows a new executable PID `7516` with its own Sysmon process GUID, and Linux eCAR has a separate executable process create and terminate at lines 288–289.

At `15:42:09.009673`, `MAC-MROSS-01/macos_unified_log.ndjson` line 2 explicitly reports that policy would not allow `MeetingAssist` for PID `42008`. The record is a policy outcome. I found no corresponding successful execution for that path/PID in that Mac's collected Endpoint Security stream and did not attribute effects to it. Likewise, the two Macs' `endpoint-inventory.plist` entries describe file placement and later deletion. The evidence for those files alone does not establish launch-item registration, activation or unload. The macOS assessment uses the distinctions visible in the supplied message versions and record families and makes no blanket claim about native schema conformance.

### Remote access and collection pivots

The 14:24 Mac-to-Mac session can be joined using origin `10.10.1.41:62772`, receiver `10.10.1.42:22`, and Zeek core UID `C6JcJlZfxTkxlW7llU`. The transport opens at `14:24:26.141893`, the receiver's Unified Log accepts `maya.ross` at `14:24:35.206464`, and receiver eCAR reports the session at `14:24:36.023`. A later Mac-to-Linux session uses the same username but the Linux side references UID 2176 and its own session state. I did not assume that the local Mac UID, Linux UID, SSH key inventory and SMB identities share a namespace. Across all endpoints I could match 45 of 46 eCAR SSH login records to an inbound flow using source IP/port and destination TCP/22 on the receiver. Every matched inbound observation preceded its login. The unmatched row alone carries no synthetic penalty.

At `15:14:58.414576`, core Zeek UID `CINP7XlHRpDdMM2k26` opens for `10.10.3.10:40306` to `10.10.2.30:22`. `APP-INT-01/syslog.log` lines 113–116 record connection, authentication, PAM and logind, and eCAR line 245 records root shell PID `3409180` under logon `0x15253984`. The same shell is recorded as the parent of an SSH client at `18:14:42.160` inside that still-active session. The subsequent database SSH flow, core UID `CpEsMLsWeR7BE9b4WOb`, opens at `18:14:57.105933` on port `39333`; `DB-PROD-01/syslog.log` lines 164–167 record root authentication and session establishment.

Database eCAR lines 474–486 support generation, compression, and a read of the resulting archive by a transfer process. The reverse tuple `10.10.4.10:49550` → `10.10.2.30:22` is visible in core and database Zeek, and the receiver associates a file creation with that session. At `18:18:57`, the staged archive is visible in Samba `open`, `write`, and `close` successes as `svc_mhsync` from `10.10.2.30`, linked to Zeek SMB UID `CFwPynTaHlKZYVFGsFj` and a 17,238-byte file-analysis record. This establishes the share write. Separate HTTPS connections from the Mac to the application server establish those transport observations, with insufficient evidence to identify the bytes delivered over HTTPS. Missing evidence of a later disposition did not lower the score.

### Windows directory and share evidence

At `17:00:12`, `DC-01/windows_event_security.xml` Event 4697 records `PSEXESVC` installation attributed to `aisha.johnson`, and eCAR line 3468 reports the corresponding `SYSTEM` process start. The later `svc_dirsync` group change has its own subject and account identifiers and should be investigated as a separate effect. On the share side, the `18:01:37` Samba record names `marcus.chen` for a read sourced from `10.10.1.35`, while process/file observations on that Windows endpoint name `aisha.johnson`. This establishes different observed local and SMB identities. Existing remote credentials can account for the split, and the logs alone do not establish how those credentials were selected. The synthetic concern I scored for these records is application attribution at the Windows WFP layer, independent of the account-name difference.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Why it affected the score |
| --- | --- | --- | --- |
| `contract_gap` | Endpoint eCAR, Windows Sysmon/Security, Zeek, proxy | Three output-file downloads across Windows, Linux and macOS | Recurring early application-attributed file creation, including a same-host native Windows pair preceding connection authorization. Highest weight. |
| `distribution_texture` | Linux syslog sudo | 107 commands across 11 Linux hosts | Seven working directories explain the entire sample across different host roles, with rapid switches between generic account directories on a single TTY. Moderate weight. |
| `schema_or_format` | Linux syslog SSH | One of 36 public-key accepts | The record with no key metadata is out of family on the same host and daemon format. Low weight. |
| `environment_or_collection_plausibility` | Windows Security/WFP and SMB | Two verified application-attributed UNC connections on `WS-AJOHNSON-01` | Socket ownership differs from the usual redirector path. Collector attribution remains an alternative. Low weight. |

## Realism Score by Category

- **Field format accuracy:** 8 — Source-specific forms and identifiers usually hold up, with a local fingerprint-format inconsistency in the SSH stream.
- **Temporal patterns:** 7 — Periodic background and many lifecycle timings are credible, with repeated early file-create ordering on the curl downloads.
- **Cross-source correlation:** 8 — Full tuples, process IDs, file identifiers and session state support practical joins, including the SSH and Samba pivots.
- **Behavioral realism:** 7 — Distinct principals, failed share activity and background operations behave plausibly, while repetitive working-directory selection weakens interactive texture.
- **Environmental consistency:** 8 — Segment roles and source mixes agree with the principal services and host types, with a qualification for Windows SMB attribution.

## Recommendations

- If synthetic, validate download output creation against the matching connection and application response timing for each native client. Preserve any real precreation as its own observed action and report creation and completion independently.
- If synthetic, derive sudo `PWD` from the host role, user, and shell session's working directory. Update it through observable changes and use the relevant application, database, mail, or user paths where supported by the session.
- If synthetic, align `Accepted publickey` fields within the same OpenSSH logging configuration. Use a consistent redaction convention if key identifiers must be removed.
- If synthetic, verify the WFP process and layer against the connection owner for ordinary UNC reads. Carry the initiating PowerShell identity in process or file-access observations where that is the supported attribution.
