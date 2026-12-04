# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic
**Verdict Confidence:** 86
**Synthetic-Confidence Score:** 74

## Executive Summary

The Windows event schemas, Zeek protocol joins and host-specific process lifecycles would generally support SIEM detection and correlation. The clearest synthetic signal is the timing on both macOS hosts, where separate interactive shell launches reuse a submicrosecond offset from the whole second and the Endpoint Security clock fields obey an exact host-wide conversion. Normalized endpoint flow records also use `CONNECT` and `failure` for some TCP sessions that completed an application exchange before resetting, which could distort connection-failure detections.

## Evidence For Synthetic

- [distribution_texture] Native-looking Endpoint Security fork timestamps reuse the fractional second across interactive actions tens of seconds apart. In `MAC-MROSS-01/macos_endpoint_security.ndjson`, the same `/bin/zsh` process, PID 29956 and PID version 2486912, forks at 13:48:41.198588334Z, 13:49:08.198588166Z, 13:49:43.198588671Z and 13:50:02.198588398Z. The fractional seconds span only 505 ns. On MAC-MROSS-02 another `/bin/zsh` process, PID 88415 and PID version 6461524, forks at 15:30:55.965208104Z, 15:31:17.965208469Z and 15:31:58.965208600Z, a 496 ns span. The fork seconds line up with whole-second entries in the respective zsh histories. The pattern is consistent with reconstructing nanosecond timestamps from coarser activity times.
- [distribution_texture] All 347 Endpoint Security rows exactly satisfy one 24 MHz wall-clock-to-Mach conversion per host. The five Unified Log timestamps are consistent with those same host constants to within their displayed microsecond precision. One stable clock relationship can occur on a real host. The exact conversion across several hours and across both exports increases the weight of the repeated interactive fork phase. I treated the clocks and fork phase as related evidence.
- [contract_gap] Both zsh history exports contain a zero elapsed-time field for every entry, 25 of 25 and 22 of 22. Four history rows match Endpoint Security exec argument tokens and have a same-PID-version exit 647 to 3,265 seconds later. For example, MAC-MROSS-01 history line 9 matches PID 38274 and PID version 2495268, which ran from 14:24:11.973940185Z to 14:34:58.756412640Z. Shell history write options can record zero duration for long-running processes. This evidence has limited independent weight and supports the reconstruction hypothesis alongside the repeated phase.
- [contract_gap] The normalized eCAR `FLOW/CONNECT` outcome conflates failed establishment with later stream failure in the visible records as a SIEM consumer would read it. At WEB-EXT-01, eCAR record `cfd59c9d-1a93-41bc-a58e-c1f475226d6a` at 13:06:50.825Z says `outcome=failure`. The same tuple in `zeek-dmz/conn.json` and `http.json`, UID `C6hFPtwx4yVJSBtPIn`, shows an established TCP handshake and a 301 response with a 459-byte body before the originator reset. I also found 191 same-host eCAR failure/Sysmon Event 3 TCP tuple matches within three seconds. An exporter may intend `failure` to describe the final transport outcome. The supplied rows leave detection consumers to infer that distinction.

## Evidence For Real

- Windows Security and Sysmon stay close to event-specific conventions. For example, Security 4624 carries a version 2 record, audit-success keywords and an IPv4-mapped source address for a Type 3 Kerberos logon. Security 4688 carries hexadecimal PIDs and an image and parent image. Sysmon Process Create and Process Terminate carry the same process GUID and decimal PID for a matching lifetime.
- Network sensors exhibit coherent capture-specific differences. On the flow from `10.10.2.26:35382` to `10.10.3.20:8080`, Zeek core UID `CvufpXZjcMYT5qpoj` reports 17 response packets and 248 missed bytes, and DMZ UID `CSdCLRtACCjGZRuA1` reports 18 response packets and zero missed bytes. The core history adds responder-side `g`. Its IP byte count is 300 lower, which is consistent with losing one packet with 248 bytes of payload and 52 bytes of IP and TCP overhead.
- TLS certificate visibility follows the negotiated TLS version. In the supplied Zeek logs, TLS 1.2 records with chain references resolve through `files.json` and `x509.json`, and TLS 1.3 records carry no chain FUIDs. All 1,426 X.509 fingerprints match the SHA-1 field of the corresponding certificate file record.
- macOS process and file observations preserve meaningful identities. On MAC-MROSS-01, Endpoint Security sees a child keep its PID across an exec while its PID version changes and the executable becomes `xpcproxy`. A separate editor file lifecycle keeps the same device and inode from create through close as the size grows from 0 to 947 bytes.
- APP-INT-01 provides convincing Linux SSH sequencing. Zeek sees the TCP session open before OpenSSH reports the connection and acceptance. PAM reports session open before the normalized login, and the PAM and normalized logout land within about 6 ms of one another. The session and transport use the same source tuple.

## Detailed Analysis

All timestamps below are UTC on 2026-11-02. Host names are shortened to the first DNS label. I parsed 17,496 Windows Security events, 11,421 Sysmon events, 36,829 eCAR records, 22,192 Zeek connection records and their available protocol companions, along with both macOS Endpoint Security exports, both Unified Log exports and relevant shell and Linux syslog records. The visible slice is approximately 13:00–19:00. I used the supplied records and expected source semantics and could not independently establish the exact collection agent, OS build or exporter configuration.

### SIEM field and event checks

| Records inspected | Record, time and fields checked |
|---|---|
| DC-01 Security 4624 and 4634 | Records 28245543 and 28245546 at 13:07:47.7032926Z and 13:07:52.9902169Z. `FILE-SRV-01$`, `TargetLogonId=0x6d054ad` and Type 3 are consistent across login and logout. The login has version 2, level and opcode 0, keywords `0x8020000000000000`, Kerberos and source `::ffff:10.10.2.20:53555` when composed from address and port fields. |
| DC-01 Security 4688 and 4689 | Records 28245356 and 28245384 at 13:02:32.0709910Z and 13:03:23.8343476Z. `NewProcessId=0xd9c` is the later exit `ProcessId` for `conhost.exe`. The version 2 create carries parent PID `0x8cc`, parent image `csrss.exe` and `SubjectLogonId=0x3e7`. |
| DC-01 Sysmon 1 and 5 | Records 3288934 and 3288944 at 13:02:31.7841223Z and 13:03:23.6291778Z. Decimal PID 3484 equals Security PID `0xd9c`. Both Sysmon events identify `conhost.exe` with GUID `{83eb9c06-89e7-6ae8-5002-00100610d2f9}`. Sysmon v5 create and v3 terminate have level 4, opcode 0 and millisecond `UtcTime` fields. |
| DC-01 Security 4768 and 4769 | Record 28246249 at 13:22:54.7091220Z is a successful TGT request for `WS-DRAMIREZ-01$` with service `krbtgt`. Record 28245304 at 13:01:12.9245041Z is a successful service ticket for a different principal, `DC-02$@MERIDIANHCS.LOCAL`, to service `DC-01$`. Both are v0 with status `0x0` and encryption type `0x12`. Different principals and ticket caching prevent using the timestamps as a causal pair. |
| DC-01 Security 5156 | Record 28245268 at 13:00:00.4578575Z uses version 1, `ProcessID=2372`, outbound `Direction=%%14593`, `Protocol=17` and destination port 53. The network record uses decimal PID and protocol fields and an NT device application path. |
| DC-01 Security 1102 | At 18:42:20.7315712Z, record ID 1 is a Security audit-log clear. It stores the subject fields in `UserData/LogFileCleared`, the event-specific path for this audit record. A retained export can include both sides of the record ID reset. |
| Zeek core conn and DNS | `CxhgLQJ2ALE1jUYXAb` at 13:00:02.471271Z. Same UID and tuple, UDP, one packet and 28 bytes of IP/UDP overhead in each direction. Connection duration and DNS RTT are both 0.000859 s. The A answer and TTL arrays each have one element. |
| Zeek core SSL, file and X.509 | `C5FwMKeFn3HRQFOC7P` at 13:00:59.409705Z has an established, unresumed TLS 1.2 handshake. Its certificate FUID `F1c7pCQ46b1yUzAh4v` connects the SSL, SSL file and X.509 rows. The 40-character fingerprint `61c2ffe5557cb932e97317235c4f81b5f9b89508` matches the file SHA-1. |
| Zeek DMZ conn and HTTP | UID `C6hFPtwx4yVJSBtPIn` opens at 13:06:50.852475Z, history `ShADadR`, with application payload in each direction. Its HTTP record at 13:06:50.877894Z has transaction depth 1, status 301 and response length 459. `WEB-EXT-01/web_access.log` records that client and a 301 with 459 bytes at 13:06:51Z. |
| MAC-MROSS-01 ES fork, exec and file close | At 13:07:32.842963287Z, ES v11 notification type 11 identifies a fork by launchd PID 1 with child `(29954, 2486906)`. At 13:07:32.847217241Z, notification type 9 identifies the child's exec into `xpcproxy` with target `(29954, 2486907)`. At 14:39:30.336791907Z, type 12 identifies a close by editor PID 32785 for inode `4398046511244`, size 947 bytes. The event bodies distinguish child, exec target and file target. |

Across the Windows records, 31,534 inspected SID fields and 16,925 GUID fields were syntactically parseable. For 366 of 371 Security 4634 records there was an earlier 4624 with the same host, logon ID, target SID and logon type. Five logoffs had no visible prior matching logon and can reflect pre-window sessions. I found no logoff preceding its matching visible login. I found no Sysmon PID or image mismatch for events linked to a visible Process Create by process GUID, and no observed use of those same GUIDs after their visible termination. I did not infer a missing logon or process creation from an otherwise unpaired closing event.

### macOS time and source semantics

I parsed Endpoint Security wall time to integer Unix nanoseconds and calculated `mach_time - floor(unix_ns × 24 / 1000)`. The result was exactly `-43022039246383656` for all 163 MAC-MROSS-01 records and `-42990996039002424` for all 184 MAC-MROSS-02 records. For Unified Log I used its displayed microseconds. The offsets relative to the ES-derived host constants were 10, 13 and 17 Mach ticks on host 01 and 3 and 0 on host 02. This is within 24 ticks, the number of ticks per displayed microsecond. The clock scale is plausible for Apple Silicon. The clock formula gains evidentiary weight from the reused fractional offsets on unscheduled shell activity.

I compared zsh Extended History event start seconds and executable argument tokens to ES exec records, then measured time to the exit with the same PID and PID version. MAC-MROSS-01 PIDs 37495 and 38274 ran for 3,265.302 and 646.782 seconds. MAC-MROSS-02 PIDs 14737 and 17360 ran for 1,123.583 and 970.727 seconds. No explicit shell background operator appeared in those four history entries. Collection and shell settings can affect how duration is written and the installed zsh configuration is unknown.

On MAC-MROSS-02, Zeek UID `CzW9XFJdXc5XMn68Ai` for `10.10.1.41:59201 → 10.10.1.42:22` opens at 14:24:26.148355Z. Destination eCAR inbound FLOW arrives at 14:24:26.949Z. The Unified Log acceptance at 14:24:33.539705Z names the same source IP and port, and its writer is `/usr/libexec/sshd-session`, PID 219. ES already shows PID 219 executing that image at 14:24:31.275716399Z, and eCAR places the login at 14:24:34.298Z. The launch sequence and source latency survive a multi-source join. The MAC-MROSS-01 kernel/AppleSystemPolicy row at 15:42:09.009673Z reports a policy refusal for PID 47104. I found no successful ES exec for that PID in the visible file. I interpreted the ES rows as notifications with event-specific actor and target fields and kept them separate from policy decisions and normalized FLOW records.

### Network and Linux corroboration

The Zeek join used UID within a sensor and protocol plus the four directional address/port fields to check application records against connection records. All HTTP, DNS, SSL, SMTP and SMB file rows joined to a same-sensor connection with consistent tuples where the protocol record supplied them. The one unmatched SMB mapping was at 17:35:24.870129Z with UID `CyzgkV2CNRDPfdxQAyw`. An SMB connection can remain open beyond the export, so I did not use the missing summary as a synthetic indicator. The only aggregate HTTP response-body count that exceeded its connection's response-payload count was DMZ UID `C7GxhWrHsM0mshOhrm`, a reset with 812 missed bytes and responder-side gap evidence. It did not provide a clean byte-accounting contradiction.

On APP-INT-01, the TCP/22 session from `10.10.1.21:60295` opens in `zeek-core/conn.json` as `C8N2LnNnTEP2opGkI` at 13:18:31.702431Z. `syslog.log` records connection, password acceptance and PAM session open for sshd PID 3384855 at 13:18:36.174511Z, 13:18:44.903674Z and 13:18:44.979510Z. `ecar.json` records the same source tuple as a successful SSH login at 13:18:44.983Z. Session close at 14:01:25.277774Z in PAM and logout at 14:01:25.284Z in eCAR follow the Zeek flow end at 14:01:23.420735Z. Native application and process details remain usable across the normalized fields.

I checked eCAR process `actorID` and target process UUIDs where the same host supplied process creates or terminates. No checked row referenced one of those stable process UUIDs more than 5 ms after its visible termination, and no checked actor preceded its visible creation. The ambiguity with `CONNECT/failure` is about the phase represented by the outcome. Among matched explicit failure rows, Zeek shows both no-response or rejection states and established streams that reset. A detection that counts handshake failures needs a distinct establishment signal.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Endpoint Security, Unified Log and zsh history | Two macOS hosts, 347 ES rows for the clock calculation and examples of reused shell fork phase on each host | High. The repeated submicrosecond phase on interactive forks is the primary signal. The exact clock conversion supports a common reconstruction mechanism. |
| `contract_gap` | zsh history and Endpoint Security | Both history files, with four checked long-lived SSH examples and no recorded elapsed duration | Moderate when combined with the phase evidence. A legitimate zsh write mode could explain the zero values alone. |
| `contract_gap` | Normalized endpoint FLOW, Sysmon, Zeek and web access | Repeated cross-source pattern, including 191 same-host Sysmon/eCAR tuple matches and a fully observed HTTP example | Moderate. A rule can misclassify established sessions as failed handshakes. The exporter may intentionally summarize final outcome. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows, Zeek and macOS records generally retain their source-specific field shapes, timestamp representations and value types.
- **Temporal patterns:** 5 — The submicrosecond shell fork phase recurs on separate hosts, and ES wall and Mach clocks track one exact host formula throughout.
- **Cross-source correlation:** 8 — Identity and lifecycle joins usually hold, with a material ambiguity in normalized TCP connection outcomes.
- **Behavioral realism:** 8 — Windows service activity, Linux SSH sessions and macOS process and file lifecycles behave coherently within the observed slice.
- **Environmental consistency:** 8 — Host-specific telemetry and sensor-specific capture differences are plausible for the inferred Windows, Linux and macOS roles.

## Recommendations

- If this were synthetic, generate variably spaced native shell activity at its own timestamp precision, then derive whole-second history times. Populate the elapsed-time field from the shell behavior being represented or document the history mode that writes entries before their duration is known.
- If this were synthetic, model macOS wall-clock sampling and continuous Mach ticks using the host clock relationship and plausible clock adjustment and timestamp rounding. Apply the same clock behavior across the native records emitted by each host.
- If this were synthetic, distinguish TCP establishment from eventual reset or application outcome in normalized FLOW events. A failed handshake and a reset after an observed HTTP response should have distinct fields or lifecycle events so failed-connection rules can count them separately.
