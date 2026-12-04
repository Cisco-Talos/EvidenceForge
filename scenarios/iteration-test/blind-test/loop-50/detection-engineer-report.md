# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 73  
**Synthetic-Confidence Score:** 62

## Executive Summary

The strongest synthetic indicators are a narrow, multi-second delay before Linux SSH connection messages across eight hosts and the same small range of pipe identifiers in two macOS Endpoint Security streams. Most records preserve usable source-native fields, identities, and lifecycles, including the tricky cases of Windows session unlocks, process replacement on macOS, and overlapping Zeek sensors. A consistent identifier rewrite and shared collection timing could explain some of the artifacts, so this is a likely-synthetic verdict with meaningful uncertainty.

## Evidence For Synthetic

- [distribution_texture] Across eight Linux hosts, 44 native `sshd` “Connection from” messages with matched Zeek TCP/22 tuples arrive 3.196–5.746 seconds after connection start, with a median of 3.776 seconds. This is the early server connection announcement. On `APP-INT-01`, port 58407 joins `zeek-core/conn.json` UID `CXjBxFnlP5EtYideXt` at `13:14:22.207618Z` to `syslog.log` at `13:14:27.612216Z`, a delay of 5.405 seconds. `sshd` reports public-key acceptance just 0.320 seconds after that announcement. The elevated floor across roles and clients is more diagnostic than the later authentication latency. A common connection wrapper or timestamp convention could contribute.
- [distribution_texture] Across both `macos_endpoint_security.ndjson` streams, every observed `exec.fds[].pipe.pipe_id` is in the same interval from `1000000` through `1000009`. MAC-MROSS-01 uses `1000001` through `1000006`, including two descriptors for the same pipe in the login exec at `13:07:32.783937820Z`. MAC-MROSS-02 uses `1000000` through `1000009` during a separate boot, with iTerm and related launches instead of Terminal. Approximate overlap would be easy to explain. Two long-lived systems producing only compact, consecutive IDs at the same round-number origin is consistent with a shared allocator convention or export-time reassignment. This is a distribution finding and does not depend on a claim that IDs must be unique across hosts.
- [contract_gap] CORE SMB has one `smb_mapping.json` connection UID and two `smb_files.json` file UIDs without their indicated companion rows. Mapping UID `CRlYWswlL8lcSy7JP3` at epoch `1793640924.870594` points to the in-window tuple `10.10.1.22:57046 → 10.10.2.20:445`. File UID `Fji5yJLr23B3qyULOg`, at epoch `1793635861.206570`, points to a read on a connection that is present. These are small join gaps. Connection finalization outside the window or downstream file filtering can account for them.

## Evidence For Real

- Windows distinguishes source-native event envelopes. DC-01 Security Event 1102 at `18:42:22.8115119Z` uses the Eventlog provider and namespaced `UserData/LogFileCleared`, with the Security channel record ID restarting at 1. The standard security-audit events use the Security-Auditing provider and `EventData`. A parser can distinguish an actual log-clear event from an accidental record-order regression.
- Windows logon and process identity work in sampled edge cases. WS-SMARTINEZ-01 uses the same principal, SID, GUID and LUID through Type 2 logon, lock, Type 7 unlock, workstation-unlocked, and Type 2 logoff. No in-window parent image or termination image conflicts surfaced in the Security process-lifecycle scan. Sysmon's visible ProcessGuid/PID/image sequences are internally coherent.
- The two macOS exports maintain meaningful distinctions among process, responsible process and event targets. A fork allocates a child PID and version, while exec preserves PID and changes the version. On MAC-MROSS-01, VS Code issues both rename-to-new-path and rename-over-existing-file notifications with matching destination union arms. One Unified Log row names a policy denial while the supplied native ES records do not show a corresponding execution of that application.
- Zeek has substantive transport and protocol diversity. TCP histories distinguish normal closure, refusals, retransmissions, and content gaps. In each sensor, the TCP gap characters agree with positive `missed_bytes`. X.509 metadata is stable across repeats of 211 fingerprints, and linked X.509 and file rows agree on their SHA-1 fingerprints. Independently observed traffic can carry distinct UIDs across sensors.
- eCAR correlation does not require treating payloads as native OS events. MAC-MROSS-02's inbound TCP flow precedes a matching Unified Log SSH acceptance and eCAR login. Linux provides PAM and logind evidence alongside SSH announcements. ASA connection IDs consistently support pairing build and teardown messages.

## Detailed Analysis

### Scope and method

I parsed 17,632 Windows Security records, 11,422 Sysmon records, 23,137 Zeek connections, all 349 native Endpoint Security notifications, and all five macOS Unified Log rows, with targeted checks in Linux syslog, eCAR, the proxy and ASA. The main interval is approximately `2026-11-02 13:00–19:00 UTC`. `unattended-upgr` names Ubuntu Jammy on APP-INT-01, while the Mac ES exec records use ARM64 CPU type `16777228` and ES message version 11. The exact macOS release and Windows patch baselines are unresolved in the supplied records. The review scored native fields and observable lifecycles within those limits.

### Representative record checks

Times in this table are UTC on November 2 unless an epoch is given.

| Record | Detection and parsing check |
|---|---|
| DC-01 Security 4776, `13:00:05.5841882`, record `28245268` | The MSV1_0 package, workstation, `Status=0x0`, and audit-success keyword `0x8020000000000000` fit a successful credential validation. All three failure instances in the bundle pair `0xc000006a` with the audit-failure keyword. |
| DC-01 Security 4624, `13:01:55.3814601`, record `28245327` | Version 2 service logon, Type 5, `Advapi`, `LOCAL SERVICE` SID `S-1-5-19`, reserved LUID `0x3e5`, and placeholder source address and port. |
| DC-01 Security 4672, `13:01:55.4056580`, record `28245328` | `SubjectLogonId=0x3e5` and the same SID follow the service logon by 24 milliseconds. |
| DC-01 Security 4688, `13:01:15.0037866`, record `28245302` | Version 2 includes creator `ProcessId=0x924`, separate `NewProcessId=0xdec`, `ParentProcessName`, target identity fields, and `MandatoryLabel=S-1-16-16384`. |
| DC-01 Security 5156, `13:00:10.7237629`, record `28245272` | WFP uses decimal PID 2420, IP protocol number 17, direction `%%14592`, and a native device path for `dns.exe`. |
| DC-01 Sysmon 3, `13:00:10.7568366`, record `3288907` | The same DNS tuple and PID appear with `Initiated=false`, protocol `udp`, a DOS image path, and `UtcTime=2026-11-02 13:00:10.755`. |
| MAIL-FIN-01 Security 4625, `14:43:18.7251931`, record `1447440` | Type 4 batch logon, `Status=0xc000006d` and `SubStatus=0xc0000072`, with `IpAddress=-`. The substatus supplies account-disabled detail. |
| DC-01 Security 4771, `16:15:28.3418956`, record `28254131` | KDC pre-auth failure `0x18`, `PreAuthType=2`, and IPv4-mapped `IpAddress=::ffff:10.10.1.31`. This join needs IP normalization. |
| DC-01 Security 1102, `18:42:22.8115119`, record `1` | The Eventlog namespace and `UserData` leg are relevant to XML field extraction and record-ID deduplication. |
| FILE-SRV-01 Security 4656, 4663, 4658, `13:00:05.9702688–13:00:09.7044242`, records `271776–271778` | Same subject LUID `0xf647a28`, PID `0x4`, and handle `0xa92795f3`; open and access carry the object name, and close carries the handle. |
| CORE Zeek DNS and conn, epoch `1793624401.674816`, UID `CBHPTnH5AjDM5m783ic` | Exact UDP tuple join and 1.925 ms query RTT. Answers and TTLs are arrays of equal length. This export exposes SRV target names and gives the detection stack no service port to use. |
| DMZ Zeek HTTP and conn, UID `C9NcNs0Ubk8inPTj9Gs`, epoch `1793624406.726901` open | CONNECT request at `1793624406.845001`, 200 status, and a matching 1.790635-second TCP connection. The same downstream leg has a separately scoped CORE UID. |
| DB Zeek SSL, files and X.509, UID `CXmGhE1FqNmpm6G198g` and FUID `F2f3z6WxevuQ2NKTi6` | TLS 1.2 reports a certificate chain. The file SHA-1 and X.509 fingerprint both equal `43e521283ed308a7fc18a4c720c60dcd300ce161`. |
| MAC-MROSS-01 ES fork and exec, lines 1–3, `13:07:32.734331898–13:07:32.761895386` | Launchd forks PID 29954 with version 2486919. Exec transitions it through xpcproxy and Terminal under versions 2486920 and 2486921, respectively. |
| MAC-MROSS-01 ES rename, lines 94 and 145, `15:40:43.953903125` and `17:53:15.722098720` | VS Code PID 32785/version 2489779 renames one temporary file to a new path (type 1) and another over an existing file (type 0). Both destination discriminators match the exported union arm. |
| MAC-MROSS-01 Unified Log, line 2, `15:42:09.009673` | `processID=0` and writer `/kernel` accompany an AppleSystemPolicy sender path and a denial message for the meeting application. This supports a policy event. Successful execution would require its own evidence. |
| MAC-MROSS-02 Unified Log and eCAR, lines 2 and 121/137/175, `14:24:27.441–14:35:14.386` | The inbound flow, native acceptance, eCAR login and logout agree on `10.10.1.41:60273`. Native acceptance is `14:24:36.298829`, with the eCAR login about 0.96 seconds later. |

### Correlation, ordering, and source boundaries

Of 420 Security 4634 records, 415 have a preceding visible 4624 for the same host and LUID. Five are compatible with sessions already open when collection began. A naïve latest-record join reports a mismatched type on WS-SMARTINEZ-01. The full chain resolves it: record `488116` creates LUID `0xc14a061` as Type 2, `489023` locks it, `489081` logs the Type 7 unlock, `489082` confirms the unlock, and `489671` logs off the original Type 2 session. The two DCs account for all 44 visible TGT and 1,963 service-ticket records. Ticket reuse, credential caches, and the capture window prevent using a same-window TGT requirement for every TGS.

I joined 14,141 Zeek DNS, HTTP, SSL, SMB and SMTP records to `conn.json` within each sensor. All but the SMB mapping identified above had a corresponding UID. Matched records had the same tuple and fell within the connection interval when a duration was present. All 115 successful SRV rows across the three sensors expose only target names. This limits field-based detections, though a DNS answer summary can legitimately project selected RDATA fields. No summed HTTP request or response body lengths exceeded their respective connection direction's bytes in the zero-missed-byte checks. ASA had 9,539 TCP/UDP build IDs and 9,537 teardown IDs, with no duplicated ID within either operation and no observed teardown preceding its matching build. End-of-window and source-position effects remain plausible for partial records.

In the native Mac ES exports, fork, exec and exit identities stay consistent when keyed by PID and PID version. The process image, start time and executable identity remained stable for each observed instance. Unified Log uses microsecond timestamps with a UTC offset, while ES provides nanosecond UTC timestamps and Mach ticks. Both sources agree on the local temporal order. eCAR uses its own millisecond clock, object UUIDs and event actions. I treated the eCAR `FLOW` and session rows as normalized observations and native ES fork/exec/exit as process observations. A normalized file open or a Unified Log message does not create an ES notification by inference.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on synthetic-confidence score |
|---|---|---|---|
| `distribution_texture` | Linux SSH and Zeek | 44 joined early-connection messages across eight Linux hosts | Largest effect. A shared 3.196–5.746-second band precedes authentication and appears on several independent Linux host roles. |
| `distribution_texture` | macOS Endpoint Security | Two separate boots, all observed exec pipe descriptors | Moderate effect. Both streams use the same round-number block for consecutive, observed pipe identifiers. |
| `contract_gap` | Zeek SMB and file analysis | One connection reference and two file references on CORE | Small effect. Join loss is observable, but finalization or filtering could cause it. |

## Realism Score by Category

- **Field format accuracy:** 8 — The sampled Windows XML, Zeek JSON, and macOS event types are usable with source-specific extraction, including Windows Event 1102 UserData and Mac ES destination unions.
- **Temporal patterns:** 6 — Native lifecycles mostly preserve order, with an unusually narrow and elevated SSH accept delay across hosts.
- **Cross-source correlation:** 9 — Windows logon IDs, Zeek tuples, certificate hashes and observed Mac SSH sessions support robust joins, with a few orphan SMB references.
- **Behavioral realism:** 7 — Service and user logons, keyboard-interactive and public-key SSH, process replacement, and file saves vary in meaningful ways, with repeated SSH staging texture.
- **Environmental consistency:** 8 — Linux, Windows and macOS evidence fits the visible host roles, with distinct sensor viewpoints and a few repeated identifier conventions.

## Recommendations

- If this were synthetic, vary the delay from TCP acceptance to the first SSH server message by host and client connection behavior. Include near-immediate announcements and let a separate observation model account for clock and forwarding delays.
- If this were synthetic, preserve native pipe IDs when generating Endpoint Security-shaped records, or use an explicitly documented normalized identifier with appropriate within-host reuse across descriptors.
- If this were synthetic, check whether the SMB mapping and file exceptions arise at the collection boundaries. Preserve the relevant conn/file identities through export if the chosen profile promises those joins.
