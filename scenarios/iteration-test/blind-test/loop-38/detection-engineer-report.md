# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 92  
**Synthetic-Confidence Score:** 79

## Executive Summary

The records mostly behave like native security telemetry under parsing, field checks, and identity joins. Two patterns point to synthesis: certificate references and X.509 rows drop out systematically according to a later TCP termination state even when Zeek reports complete certificate objects, and both Macs have clusters of independent shell forks stamped at identical microsecond offsets. The Windows Security and Sysmon samples, in particular, retained the detail needed for realistic detection testing.

## Evidence For Synthetic

- [contract_gap] Three Zeek sensors suppress native certificate relationships on the same class of connection. Of 961 established, non-resumed TLS 1.2 ECDHE rows, the 822 with `conn_state=SF` and `missed_bytes=0` all carry `cert_chain_fuids`, and their same-UID SSL certificate files have matching X.509 rows. All 49 with `missed_bytes=0` that end in `RSTO`, `RSTR`, `S2`, or `S3` omit the chain field and X.509 rows even though their same-sensor `files.json` rows contain complete certificate objects with `X509` in `analyzers`. On `zeek-core`, UID `CtPnw8VzYfGo2SwJHd` is established at `13:06:48.316943Z`, has a complete 1,253-byte certificate `Fc37NxXmyp3j9XJXR1F` logged at `13:06:48.326305Z`, and ends with `RSTO` about 0.9 seconds after the TCP start. The future close state has no obvious packet or file-level explanation for the missing certificate relationships.
- [distribution_texture] The source-native Endpoint Security wall clocks show three groups of shell forks with exact fractional-second reuse. `MAC-MROSS-01` has four separate forks at `13:48:41.198588Z`, `13:49:08.198588Z`, `13:49:43.198588Z`, and `13:50:02.198588Z`, then three at `14:37:50.487145Z`, `14:38:28.487145Z`, and `14:38:57.487145Z`. `MAC-MROSS-02` has a third run at `15:30:55.965208Z`, `15:31:17.965208Z`, and `15:31:58.965208Z`. The corresponding Zsh history times have integer-second precision. The native fork timestamps add the same microsecond remainder to distinct history seconds within each group, while surrounding forks and their exec children have varied fractional times.
- [weak_signal] The Windows records show a narrow TCP-to-logon delay across all 16 observed successful Type 10 logons. Matching the source address and client port to the core TCP/3389 rows gives 7.07–9.86 seconds on five target hosts. Session durations range from roughly 301 to 3,514 seconds. For example, `CG7iI0AE8PjYMY412FL` starts at `15:43:41.511775Z` and the file server logs success at `15:43:48.5867374Z`. `CxHkMvNCCR5wNCz7BB` starts at `17:58:58.618256Z` and the mail server logs success at `17:59:08.4738166Z`. Common client configuration and automated credential submission could account for the concentration. This carries little weight.

## Evidence For Real

- The Windows providers use role-specific templates and representations. For instance, `WS-EBROOKS-01` Security 4688 record `949137` uses version 2, hex process IDs, an elevation message token, and a mandatory label SID. Sysmon record `359537` records the same `smss.exe` process with decimal PID 4072, parent 3304, and a distinct GUID. Process-ID interpretations and standard SID values survive the join.
- Cisco ASA build and teardown records were internally consistent for all 10,679 paired TCP/UDP connection IDs. Endpoint identities and transport protocol agree. Wall time and printed lifetime differ by at most a second, consistent with whole-second timestamps. Zeek also records the unacknowledged TCP SYNs that Web server UFW reports blocking. All 688 exact tuple joins within a second were `S0` with zero response packets.
- Certificate identity is stable across observation points. Across 1,560 X.509 rows and 213 distinct fingerprints, the parsed certificate metadata did not contradict itself within a fingerprint, and no observed issuer and serial pair mapped to different fingerprints. At `13:00:24Z`, core and database sensors assign different UIDs and FUIDs to the same flow while retaining the leaf's SHA-1 fingerprint `43e521283ed308a7fc18a4c720c60dcd300ce161`.
- macOS retains the distinction between a fork, a successive exec, an exit, an SSH server writer, and a normalized session. On `MAC-MROSS-01`, ES notifications follow the same PID through `launchd`, `xpcproxy`, and Terminal while varying the audit identity. The incoming SSH session at `16:02:07Z` links the server's Unified Log writer, its prior ES exec, and the normalized inbound FLOW on the same client port.
- The visible log boundaries accommodate pre-existing state and differing timestamp precision. A Mac ES exit at `13:00:26.430242Z` carries a process start at `12:31:22.633844Z`, before the main collection window. Linux also shows some early SSH PAM closes without visible openings. Both are plausible in a bounded export.

## Detailed Analysis

### Scope and method

I parsed the Windows XML from ten host folders, the eCAR NDJSON in the endpoint folders, both macOS Endpoint Security and Unified Log exports, and native Zeek JSON on core, DMZ, and database sensors. I joined protocol records within each sensor by UID and joined endpoint and transport records by host, tuple, identity, and time as applicable. Examples below use UTC on 2 November 2026. The Zeek connection records span approximately 13:00–19:00 UTC. The paths use short host names for the corresponding `.meridianhcs.local` folders.

Windows files identify their audit providers and event versions. GNOME and package-management tags identify Linux desktops and servers, and both Macs report ARM64 exec image types in the native ES feed. ES `version=11` and `schema_version=1` are message and export versions, respectively. The visible `sw_vers` process rows record execution, and do not establish a specific macOS release or build. My macOS checks use the fields and identities observable in the exports and do not depend on a particular OS build's full native schema.

### Record-level checks

| # | Record | Verification |
|---|---|---|
| 1 | `WS-MCHEN-01/windows_event_security.xml` 4624 record `948825` at `13:34:55.0492715Z` | Version 2, Level 0, Opcode 0, audit success `0x8020000000000000`. Type 2 has blank-equivalent IP and port, target `marcus.chen`, and LUID `0x6ce84e9`. |
| 2 | Same host, 4634 record `949717` at `17:48:35.4669464Z` | Type 2 closes the same target SID and LUID. Type 7 events with that LUID at `14:50:27Z` and `17:05:51Z` are unlocks on the session. |
| 3 | `WS-AJOHNSON-01/windows_event_security.xml` 4625 record `130213` at `14:23:27.7767297Z` | Version 0 and audit failure keyword `0x8010000000000000`. Type 2 and blank-equivalent IP/port fit a local attempt. Failure status `0xc000006d` and substatus `0xc000006a` are distinct fields. |
| 4 | `WS-EBROOKS-01/windows_event_security.xml` 4688 record `949137` at `13:00:36.7430248Z` | Version 2 process creation uses `NewProcessId=0xfe8`, creator `ProcessId=0xce8`, principal SID `S-1-5-18`, and integrity SID `S-1-16-16384`. |
| 5 | Same host, `windows_event_sysmon.xml` Event 1 record `359537` at `13:00:36.6329575Z` | Decimal PIDs 4072 and 3304 match the preceding Security fields, with the same images. `ProcessGuid={2fa70b62-8974-6ae8-aa00-0000441257de}` gives a process instance key distinct from the PID. |
| 6 | `WS-AJOHNSON-01/windows_event_security.xml` 5156 record `129960` at `13:05:40.2651503Z` | Version 1 with numeric UDP protocol `17`, message-token direction `%%14593`, and an NT device path for `svchost.exe`. A SIEM should keep the application's native path encoding when mapping this event. |
| 7 | `DC-01/windows_event_security.xml` 4769 record `28245300` at `13:00:59.1201267Z` | Version 0 and audit success. Client account `DC-02$` uses an IPv4-mapped IPv6 address `::ffff:10.10.2.11`. Service account `DC-01$` carries a domain SID and encryption type `0x12`. |
| 8 | Same DC, 4768 record `28247417` at `13:46:38.9758620Z` | Version 0, service `krbtgt` with RID 502, success status, and a source IP/port. A ticket-granting ticket can be reused for multiple service tickets and may have been acquired before the visible window. |
| 9 | Same DC, 4698 record `28257090` at `17:19:47.8878183Z` | Version 0 includes `TaskName` and embedded `TaskContent`. The latter parses independently as Task Scheduler XML in its native namespace. |
| 10 | Same DC, 1102 record `1` at `18:42:26.1488535Z` | The log-clear event carries its payload in native `UserData`. Its `EventRecordID=1` explains the visible channel counter reset. |
| 11 | `zeek-core/dns.json` row 1 and `conn.json` row 1 at `13:00:02.485600Z` | UID `CEsv18DVnnZj8OBsumh` joins on all four socket fields. DNS is UDP/53, qtype 33, RTT 5.734 ms, and the answer and TTL arrays have the same length. |
| 12 | `zeek-core/http.json` row 1 at `13:00:12.107953Z` | UID `CIhkDUVILzgJMdFWLP` follows the matching core connection start at `13:00:11.961120Z`. It is an HTTP/1.1 CONNECT with authority form and 200. `PROXY-01/proxy_access.log` agrees at whole-second precision and reports separate control and tunnel byte counters. |
| 13 | `zeek-core/ssl.json`, `files.json`, and `x509.json` first rows at `13:00:24Z` | Full TLS 1.2 handshake UID `CBRMWleEDfW6Vv4jCt` links to the parsed certificate FUID `FCYCs7Wh1Jz2GFIMBz`. The leaf's file SHA-1 matches the X.509 fingerprint. |
| 14 | `zeek-core/ssl.json` row 6 at `13:06:48.316943Z` | TLS 1.2 record `CtPnw8VzYfGo2SwJHd` establishes with an ECDHE_RSA cipher. Its certificate file is present and complete, but the chain reference and X.509 record are missing. The data-wide split by final TCP state makes this a meaningful export defect. |
| 15 | `zeek-core/smb_files.json` write at `14:17:56.032002Z` | UID `CIdLhDUseH1vJ9EJx6` has a TCP/445 parent on the same tuple. FUID `FSbTs4y0uZU5LwN5Zx` joins to an originator-side SMB file with 2,395 total bytes, matching the SMB write size. |
| 16 | `FILE-LNX-01/syslog.log` SSH acceptance at `13:41:30.954192Z` | Client `10.10.1.35:56437` matches `zeek-core/conn.json` UID `CmoftahRuZxlWEIsfI`, which opens at `13:41:24.826791Z`. Daemon PID 2786307 opens PAM at `13:41:31.004018Z` and closes it at `14:13:26.659535Z`. |
| 17 | `MAC-MROSS-01/macos_endpoint_security.ndjson` rows 2–4 at `13:07:32Z` | `launchd` forks PID 29954. Two notified execs preserve the PID and start time, change `pidversion` from 2486919 to 2486920 to 2486921, and end in signed Terminal with user AUID 501 and audit session 100003. The eCAR exec rows carry the same successive PID versions. |
| 18 | Same Mac, `macos_unified_log.ndjson` row 2 at `15:42:09.009673Z` | The record has process ID 0 and sender image `AppleSystemPolicy`. PID 47104 and the application image are in the message text. The row supports a policy denial message from the kernel context. I found no successful ES exec for that image. |
| 19 | Same Mac, Unified Log row 3 at `16:02:07.079572Z` | `/usr/libexec/sshd-session` PID 49188 accepts a public key from `10.10.1.42:64841`. Zeek UID `CnYGCuRzGGUhGredaHH` opens 6.118 seconds earlier. eCAR inbound FLOW and session login are at `16:02:03.441Z` and `16:02:08.648Z`. The native ES exec into the accepting image is at `16:02:06.087655Z`. |
| 20 | Same Mac, Endpoint Security row 92 at `15:40:44.057191Z` | A notified rename by Code PID 32785, PID version 2489777, uses a source file object and a destination union with `destination_type=1` and `new_path`. Nearby create and modified-close notifications carry the same actor and the temporary file. This is file activity evidence. |

### Correlation coverage and remaining uncertainty

The three Zeek connection files contain 25,036 distinct sensor-local UIDs. All observed DNS, HTTP, TLS, SMTP and SMB file records matched their local transport UIDs and tuples. All of these records were inside their corresponding connection intervals at a 1 ms tolerance. One SMB mapping row, `CbzVU59iXyCLqX9sC1d`, at `17:35:24.870808Z` lacks a local `conn.json` entry. A same-tuple inbound normalized FLOW exists at `17:35:25.798Z` on `FILE-SRV-01`. One SMB read also lacks the `files.json` row for its stated FUID. Isolated omissions can arise in a real export, so I gave them no additional score. The TLS issue is distinct because its omissions split systematically by final transport state while the same export records intact certificate files.

The SSL check groups established non-resumed ECDHE TLS 1.2 records by final state and TCP missing-byte indicator, then follows SSL file FUIDs to the sensor's X.509 output. Of the 49 clean non-`SF` sessions, 15 are on core, two are on database, and 32 are on DMZ. Every session has at least one SSL certificate with `seen_bytes=total_bytes`, `missing_bytes=0`, and `timedout=false`. For example, DMZ UID `C6sxkERG6c7gGTrXhF` at `13:04:55.053706Z` also has two complete certificate files (1,417 and 1,712 bytes) and ends in `RSTR`. Each file advertises X.509 analysis and has neither a chain link nor an X.509 row. A label on a file analyzer alone does not prove successful decoding. The all-or-none split across three sensors is the finding. Ninety qualifying handshakes with nonzero TCP missing bytes were left outside the clean comparison.

The two Mac ES files contain 349 notifications, including 121 execs. The event-specific shapes, top-level process identity, target or child identity, binary metadata, and notification semantics held up in the samples. I matched every fork, exec and exit to a normalized row by PID, operation and image on the same host. The normalized rows lag the native rows by approximately 1.00–1.63 seconds on the first host and 0.22–0.88 seconds on the second. This is compatible with a host-dependent collection delay. The repeated microseconds are in the native fork times themselves, and are independent of how the normalized feed timestamps the same events. The Unified Log writer and sender remain separate fields, and the policy event is not evidence of subsequent process execution. The ES `action_type=1` rows are notifications, so the nested `action.result` was not counted as an authorization decision.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `contract_gap` | Zeek SSL, connection, files and X.509 | All three sensors. 49 established non-resumed TLS 1.2 sessions with clean packet accounting and non-`SF` closure, compared with 822 clean `SF` sessions. | High. Same-sensor certificate records prove that the objects were observed. Their reference and parsed-record omission tracks eventual transport state and would bias certificate joins. |
| `distribution_texture` | macOS Endpoint Security and Zsh history | Ten shell forks in three groups across two Macs. Each group repeats its own exact microsecond remainder over different whole seconds. | High. This is consistent with interpolating native event times in batches from whole-second activity. |
| `weak_signal` | Windows Security and Zeek RDP transport | 16 successful sessions on five Windows targets. | Low. The narrow auth delay suggests a timing pool, though consistent client policy or automation can produce a similar result. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows audit templates, UID/tuple fields, ES audit tokens and native path representations worked in the checked records.
- **Temporal patterns:** 6 — Lifecycle order generally holds, with exact microsecond repetition across separate Mac fork events.
- **Cross-source correlation:** 7 — Process, auth and network identity joins hold broadly, but TLS certificate joins have a systematic transport-state bias.
- **Behavioral realism:** 8 — Source-specific records include local failures, remote sessions, failed connections and pre-window exits, with limited timing variation in the sampled RDP logons.
- **Environmental consistency:** 9 — Endpoint source selection and service activity vary plausibly by host role, and overlapping sensors keep distinct local identities.

## Recommendations

- If this were synthetic, retain parsed certificate records and the SSL chain links when the handshake and certificate transfer are observed. Apply certificate loss to the actual packet or analyzer failure, even when the eventual TCP close is a reset or half-close.
- If this were synthetic, give each interactive fork its own subsecond timestamp and derive Endpoint Security wall time, monotonic time, and process start from that occurrence. Keep Zsh history at the shell's own recorded precision.
- If this were synthetic, tie the delay between an RDP connection and authentication to the client mode. For the 16-session pattern here, measurements from automated and manually interactive sessions would help calibrate the spread.
