# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 92  
**Synthetic-Confidence Score:** 78

## Executive Summary

Most records are convincing SIEM inputs, including versioned Windows event XML, Zeek protocol and transport joins, and distinct macOS process and session observations. The strongest synthetic fingerprint is the identical microsecond-to-Mach-tick reconstruction across both Mac hosts and both native-looking sources, reinforced by repeated Linux process timing inversions and a specifically corroborated orphan Zeek SMB record. A timestamp-normalizing export and selective record loss could explain parts of the evidence, which is why the synthetic-confidence score remains below 81.

## Evidence For Synthetic

- [distribution_texture] Every one of the 349 Endpoint Security `mach_time` values and five Unified Log `machTimestamp` values on `MAC-MROSS-01` and `MAC-MROSS-02` is divisible by 24. Every value is also exactly 24 times the integer Unix wall-clock microsecond plus a single constant per host shared by both sources. On `MAC-MROSS-01`, for example, the ES exit at `13:00:26.430242000Z` has tick `24946987942152`, and the Unified Log loginwindow record at `13:02:49.143751+0000` has tick `24950413066368`. The difference is exactly 24 ticks per microsecond. Both hosts preserve the relationship for the full visible span. The zero remainder throughout the native-looking raw clock fields is stronger evidence of timestamp reconstruction than the displayed wall-clock precision alone.
- [contract_gap] On `LOG-MON-01` and `PROXY-01`, eCAR places the matched `/usr/lib/sysstat/debian-sa1` child before the native `CRON` job command message for all 36 invocations on each host. At `13:06:00.305261Z`, the `LOG-MON-01/syslog.log` command record has PROCID `745439`. Its `ecar.json` shows the corresponding shell instance with PID `745439` at `13:05:59.331Z` and the job child with PID `745444`, PPID `745439`, at `13:05:59.660Z`. The median child-minus-CRON timestamp is about −564 ms for this host and −360 ms for the proxy. The count comes from exact PID and parent-PID joins. Syslog receipt-time stamping or a source clock offset could produce the same inversion, so it is a cross-source timing defect in the exported view, with qualified weight.
- [contract_gap] `zeek-core/smb_mapping.json` records UID `CbzVU59iXyCLqX9sC1d` at `17:35:24.870808Z` for `10.10.1.22:59391 → 10.10.2.20:445`, share `\\FILE-SRV-01\ClinicalExports`. That UID and directional tuple have no matching record in the supplied Zeek `conn.json` files. The client eCAR FLOW at `17:35:24.369Z` and File Server Security 4624, 5140 and 5145 at `17:35:24.5916231Z`, `17:35:24.6798030Z` and `17:35:25.1326139Z` independently corroborate the tuple. The 5140 and 5145 also corroborate the share. This is one same-sensor analyzer-to-transport orphan out of 178 SMB mappings. A dropped or filtered connection summary, or a connection continuing past export, remains possible.
- [weak_signal] Six Sysmon Event 1 records give `TiWorker.exe` a WinSxS servicing-stack directory ending in the same identity suffix `none_7c91d6e7c9f7f1f5` across three component versions. Examples are `WS-AJOHNSON-01` record `30328` with `10.0.19041.3636`, `WS-MCHEN-01` record `525337` with `10.0.22621.3155`, and `MAIL-FIN-01` record `780914` with `10.0.20348.2322`. The matching eCAR process images preserve these same path strings. This has the appearance of a reused component path template. No component manifest was supplied to verify the suffix, so it contributes little to the score.

## Evidence For Real

- In Windows Security XML, 419 of 422 Event 4634 records had a preceding same-host 4624 matching Logon ID, user, SID and logon type. None matched only a future start or a conflicting identity in the file. The three unmatched logoffs can reflect sessions outside the visible scope. For example, `DC-01` records `28245423` and `28245442` connect a type 3 login and logoff for `FILE-SRV-01$` on `0x53b859e`. The same set distinguishes interactive, network, unlock, service, new-credentials and RDP logon types. A 4779 RDP disconnect retains its original session's Logon ID, and a 1102 audit-clear record uses namespaced `UserData` and accounts for the subsequent `EventRecordID` reset on `DC-01`.
- On `FILE-SRV-01`, Security 5140/5145 evidence for `\\*\Users` and `Desktop\timesheet.docx` uses the same source port `53086` and Logon ID `0xf6524fc`. Security 4656/4658 then bracket local file-handle activity on `0x2a183e9d` under PID `0x4`. Zeek SMB UID `CVdHFBa6XsQggUteQp` ties the matching tuple, share and relative path to a protocol observation. The different names and identifiers by source are plausible.
- Zeek DNS, HTTP and TLS UIDs matched same-sensor `conn.json` without observed tuple conflicts across all 4,582 DNS, 6,720 HTTP and 4,300 SSL records. The spot checks also found correct direction and byte accounting for HTTP file evidence, and plausible TLS visibility. A TLS 1.2 session has file and X.509 records for its certificates, while TLS 1.3 samples expose handshake metadata without presenting an observed certificate chain.
- On `APP-INT-01`, Zeek UID `C9hm8QQF0W4mJUGmYhp` opens `10.10.1.42:49188 → 10.10.2.30:22` at `15:01:32.155939Z`. Inbound eCAR FLOW occurs at `15:01:34.143Z`, sshd accepts public-key authentication at `15:01:40.910373Z`, PAM opens the session at `15:01:41.026031Z`, systemd-logind assigns session `187` at `15:01:41.666643Z` and eCAR LOGIN carries `187` at `15:01:41.975Z`. This is observable separation between transport, authentication, PAM and session state.
- macOS ES preserves process identity through fork and exec. On `MAC-MROSS-01`, PID `49188` enters as a launchd child with `pidversion=2506219` and becomes `sshd-session` with `pidversion=2506224`; the Unified Log writer is then PID `49188` and the same network tuple joins to eCAR LOGIN/LOGOUT. A separate VS Code temporary file keeps device `2876` and inode `4398046511106` through close, rename and later observations at the final path. These are credible detection pivots.

## Detailed Analysis

### Scope and method

I parsed the 18,020 Security events and the Sysmon XML on ten Windows hosts, 40,161 eCAR records, 25,036 Zeek connection records and their protocol logs, both Macs' native-looking NDJSON, and scoped Linux syslog evidence. I treated November 2, 2026 and UTC as the basis for the times shown below. I joined Windows identities by host, SID, Logon ID or PID as appropriate, Zeek by sensor and UID, eCAR by host and object identity, Linux cron by PID and PPID, and macOS by host and audit-token PID and PID version. The selected group below covers eighteen records. High-volume checks supplement the manual sample.

| Source and record | Field-level result |
|---|---|
| `DC-01` Security 4624 v2 `28245423` | Level `0`, Task `12544`, Opcode `0`, audit-success Keywords `0x8020000000000000`. Type 3 and Kerberos with a machine identity, IPv4-mapped source and decimal port. |
| `DC-01` Security 4634 v0 `28245442` | Task `12545`, same Logon ID, SID, account and type as the 4624, about 22.8 s later. |
| `DC-01` Security 4768 v0 `28247344` | `krbtgt`, successful `Status=0x0`, `TicketEncryptionType=0x11`, `PreAuthType=2` and IPv4-mapped client address. |
| `DC-01` Security 4769 v0 `28245300` | `ServiceName=DC-01$`, `Status=0x0`, `TicketEncryptionType=0x12`; a service-ticket request distinct from the sampled TGT. |
| `DC-01` Security 4771 v0 `28248517` | Audit-failure Keywords `0x8010000000000000`, `Status=0x18`, and `PreAuthType=2` on the failed request. |
| `DC-01` Security 1102 v0, `18:42:26.1488535Z` | Eventlog provider, Security channel, namespaced `LogFileCleared`, subject SID `S-1-5-18`, Logon ID `0x3e7`, record ID `1`. |
| `WS-EBROOKS-01` Sysmon 1 v5 `359537` | Informational Level `4`, Opcode `0`, decimal process and parent PIDs and independently formed process GUIDs. Payload time `13:00:36.631` precedes envelope `13:00:36.6329575Z` by about 2 ms. |
| `WS-EBROOKS-01` Sysmon 7 v3 `359543` | Separate `Image` and `ImageLoaded` for an Office process and its Office DLL. |
| `WS-EBROOKS-01` Sysmon 10 v3 `359577` | `SourceProcessGUID`, `TargetProcessGUID` and hexadecimal `GrantedAccess=0x1410`. |
| `FILE-SRV-01` Security 4656 v1 `271808` | File request handle `0x2a183e9d`, PID `0x4`, user Logon ID `0xf6524fc`. |
| `FILE-SRV-01` Security 4658 v0 `271809` | The same handle and process close about 142 ms later. |
| `zeek-core/dns.json`, `CEsv18DVnnZj8OBsumh` | `ts` matches the UDP conn start, `rtt=0.005734` matches conn duration, two answers and two TTLs, and corresponding one-packet payload and IP byte fields are consistent. |
| `zeek-core/ssl.json`, `CBRMWleEDfW6Vv4jCt` | TLS 1.2 and suite agree. The first certificate's FUID `FCYCs7Wh1Jz2GFIMBz` joins to the file and X.509 records. |
| `zeek-dmz/ssl.json`, `CjO7xMpA6ZTAXNyhXW9` | TLS 1.3 and suite agree. It exposes SNI while the certificate chain is outside plaintext handshake visibility. |
| `APP-INT-01/syslog.log`, `15:01:40.910373Z` | RFC 5424-style header, authpriv/informational PRI `86`, `sshd` PID `3409226` and accepted public-key source port `49188`. |
| `APP-INT-01/ecar.json`, `15:01:41.975Z` | Millisecond time and `USER_SESSION/LOGIN` record with session `187`, source `10.10.1.42:49188` and same session object as the visible logout. |
| `MAC-MROSS-01/macos_endpoint_security.ndjson`, `16:02:06.087655000Z` | Message v11, `event_type=9`, `action_type=1`. The exec actor and target retain PID `49188` while PID version advances. The target provides signing and executable file metadata. |
| `MAC-MROSS-01/macos_unified_log.ndjson`, `15:42:09.009673+0000` | PID 0 and `/kernel` identify the writer; the sender is AppleSystemPolicy. PID `47104` and the application path occur inside the policy message. |

### Windows and network control checks

Of 1,054 Security 4688 records, 295 had a prior 4688 for the same creator PID on that host. All 295 reported the same parent image as the earlier event. Missing prior PID hits are compatible with long-lived parents and a bounded capture. Syntactically valid hexadecimal Windows PIDs and Logon IDs, well-known SID forms, braced GUIDs, resource tokens and separate audit success/failure metadata survived the sampled parsing. The 4768 and 4769 records in the table appeared in different client contexts. Requiring a visible one-for-one 4768 for each 4769 would incorrectly penalize tickets already acquired or cached.

The TCP and UDP packet/header lower-bound check found no connection whose captured IP bytes were smaller than the reported payload plus minimum headers when `missed_bytes=0`. The SMB orphan stands apart from the successful joins, and the stronger evidence there is the specific mapping, tuple and corroborating Windows share telemetry rather than the overall join rate.

### macOS clock and event semantics

I calculated `Mach ticks − 24 × integer UTC microseconds` directly from each supplied row. For `MAC-MROSS-01`, the residual is `−43022039246383656` in 164 ES and three Unified Log rows. For `MAC-MROSS-02`, it is `−42990996039002424` in 185 ES and two Unified rows. Every ES wall timestamp ends in three zero fractional digits. A common raw clock naturally creates correlated times, and exporters can round displayed wall time. Keeping zero sub-microsecond remainder in the raw-looking tick field throughout both independent formats suggests that the field was reconstructed or deliberately quantized. The records establish that artifact without identifying whether it was introduced by generation or by a shared export transformation.

The ES `schema_version=1` wrapper and `version=11` message payload are separately declared. I checked observable fork/exec/exit and file-operation identities without inferring a precise macOS build from the exporter. In the incoming SSH case, native ES establishes the relevant `sshd-session` executable at `16:02:06.087655000Z`, before the Unified Log acceptance at `16:02:07.079572+0000`. The normalized eCAR exec timestamp follows native acceptance, which should be accounted for in cross-source detection windows. AppleSystemPolicy reports that it would disallow execution for the specified PID and path. The v11 ES notifications and the normalized process records in the supplied window do not establish successful execution for that denied identity. A notification's result-shaped envelope does not by itself establish an authorization decision.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | macOS ES and Unified Log | 354 rows, two hosts, both source types | High weight. The full raw-clock fields occupy an exact microsecond grid shared by native-looking sources on each host. |
| `contract_gap` | Linux RFC 5424 syslog and endpoint eCAR | 72 of 72 exact-PID jobs on two hosts with consistent inverted phase order | Medium weight. Detection windows sorted by the recorded fields can put a job's child before command logging. Source timestamp policy could explain it. |
| `contract_gap` | Zeek SMB and connection logs | One of 178 SMB mappings, independently supported by Windows and eCAR | Low to medium weight. It breaks a concrete analyzer join, with ordinary observation loss an alternative explanation. |
| `weak_signal` | Windows Sysmon and normalized eCAR | Six TiWorker paths, three nominal component versions | Low weight. It suggests a shared path formatter, with the component identity unverified. |

## Realism Score by Category

- **Field format accuracy:** 9 — XML and JSON parse cleanly, and the sampled versioned data, identifiers and resource values are largely source-appropriate.
- **Temporal patterns:** 6 — Native-looking Mac clock precision and systematic Linux job inversions reduce confidence despite realistic application and authentication timing in several controls.
- **Cross-source correlation:** 8 — Most same-sensor and endpoint identity joins work, with a specific SMB orphan and uncertainty about timestamp semantics.
- **Behavioral realism:** 8 — SSH authentication, process image transitions, file changes and session teardown retain their distinct lifecycle stages.
- **Environmental consistency:** 8 — Windows resource access, Linux services and macOS endpoint roles look plausible, with a small question around Windows servicing paths.

## Recommendations

- If synthetic, retain raw monotonic event precision on macOS or disclose the quantization in export metadata. Exercise clock comparison across ES and Unified Log before packaging.
- If synthetic, preserve cron command and child-process causal order when exporting occurrence time. If a field represents collection or ingestion time, provide an explicit time basis so a detection can choose the right clock.
- If synthetic, carry the Zeek conn observation for the cited SMB UID where it is in scope, or describe the specific filtering or window boundary so consumers can recognize legitimate analyzer orphans.
- If synthetic, verify WinSxS package directory strings against source OS and component manifests before using them in both process formats.
