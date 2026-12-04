# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 77

## Executive Summary

The Windows, Linux, macOS, and network records mostly support the joins and field extraction a SIEM would use. The strongest authenticity signals are an exact reconstruction of native macOS Mach ticks from rounded wall times, a one-sided Windows process creation delay across ten hosts, and sequential filesystem identities that begin at a power of two. A collector that rewrites timestamps and file IDs could explain individual findings, but the combination favors synthetic telemetry.

## Evidence For Synthetic

- [distribution_texture] Both macOS hosts have an exact wall-clock-to-Mach-tick conversion on every visible record across Endpoint Security and Unified Log. All 349 ES `time` values end in `000` at the nanosecond position, and every one of the 354 Mach timestamps is a multiple of 24. With wall time expressed as whole microseconds after 13:00 UTC, `Mach ticks - 24 × wall microseconds` yields exactly `24946353616344` for all 167 MAC-MROSS-01 records and `55989560997576` for all 187 MAC-MROSS-02 records. The zero residual across both native-looking formats reveals microsecond quantization of the field presented as raw Mach time.
- [distribution_texture] Across ten Windows hosts, every one of 1,048 one-to-one Security 4688 / Sysmon 1 matches places Security `System/TimeCreated` 35.157–649.211 ms after Sysmon, with a median of 141.527 ms. For the 868 matched Security 4689 / Sysmon 5 exits, 221 Security timestamps precede Sysmon, and the median offset is 72.100 ms. This is a consistent bias in the creation timestamps across sources on the same host, with different behavior for termination. A provider delay can be real, so this is a texture finding rather than a native ordering violation.
- [distribution_texture] On MAC-MROSS-01 the `st_ino` values of five independently created files are precisely `4398046511104` through `4398046511108`, beginning at `2^42`. They span 14:39:29.808867–18:32:10.350172 UTC and cover multiple files and separate editor saves. The allocation sequence is much more regular than the surrounding event activity. A privacy export could remap file IDs with a counter.
- [environment_or_collection_plausibility] The macOS ES `stat.st_dev` values collapse writable and protected filesystem paths onto a single device per host. MAC-MROSS-01 reports device `2876` for `/usr/bin/ssh` and new files in `/Users/maya.ross/Documents`. MAC-MROSS-02 reports `692` for `/sbin/launchd` and an executable under the user's Library. The observed platform tooling is consistent with a modern macOS installation, where the standard APFS system and data volume layout gives those paths distinct device IDs. Export normalization or a custom storage configuration remains a possible explanation.
- [contract_gap] All 688 WEB-EXT-01 UFW TCP blocks match a single Zeek DMZ SYN by tuple and IP length, yet Syslog minus Zeek start time ranges from −635.810 to +304.744 ms, with 514 Syslog headers preceding the sensor start. For example, kernel Syslog line 963 is at 18:12:06.652126 UTC while Zeek UID `CbGebDGIf0Np4nmuv0` starts at 18:12:07.287936 UTC. At the other end, Syslog line 534 follows `CbBfQUkGJZKcfy83zvu` by 304.744 ms. The sign changes and nearly one-second spread matter when ordering single-packet observations in the SIEM. Capture placement, clock synchronization, and forwarding delay are unspecified, so this carries less weight than the on-host findings.

## Evidence For Real

- Windows Security and Sysmon use distinct field representations consistently. DC-01 Security 4688 record `28245268` uses hex PID `0xcdc` and hex parent PID `0x8cc`. Sysmon 1 record `3288907` uses decimal values 3292 and 2252 for the same process and parent. Every matched creation agreed on parent PID. Sysmon 5 record `3288909` reuses the creation GUID for PID 3292.
- DC-01 preserves host-local logon identity. Security 4624 record `28245423` and 4634 record `28245442` agree on the machine account `FILE-SRV-01$`, SID ending in `-1021`, LUID `0x53b859e`, and LogonType 3. The visible audit-log clear at 18:42:26.1488535 UTC has its own Eventlog provider and `UserData/LogFileCleared` payload and explains the Security channel record ID reset to 1.
- The three Zeek sensors preserve connection identity and source semantics. Of 16,171 rows in the tested protocol logs with scalar UIDs, 16,170 joined to a connection on the same sensor. Each joined record retained the connection tuple and fit the visible connection interval to within a 10 μs tolerance. Across 1,650 X.509 rows the certificate fingerprint matched the SHA-1 on the corresponding `files.json` object.
- The two Macs have coherent process lifecycles and source roles. In 103 visible ES fork events the child matches the parent for UID/GID and audit credentials, executable, signature, process group, and session. The events preserve separate process identities across fork and image transitions. Unified Log SSH successes identify a running `sshd-session` and follow a corresponding inbound TCP/22 observation.
- Independent network observations preserve packet semantics. WEB-EXT-01 Syslog line 1 records `LEN=52` for a blocked SYN from `185.220.233.25:35968` to `10.10.3.10:8443`. Zeek DMZ line 1 shows the same tuple, `orig_ip_bytes=52`, `history=S`, and zero response packets. ASA connection `1681558` shows the external address translation at the edge and a later SYN timeout with zero transferred bytes.

## Detailed Analysis

### Scope and method

I parsed 18,020 Windows Security events and 11,805 Sysmon events from ten hosts, 40,161 normalized eCAR rows across 23 hosts, 349 Endpoint Security records and five Unified Log records from two Macs, and 4,198 Syslog records from eleven hosts. I inspected three Zeek sensors with 25,036 connection rows and checked companion DNS, HTTP, TLS, SMB, and SMTP records. All times below are UTC on 2026-11-02 unless marked otherwise. Host short names refer to their corresponding log folders. The supplied records support a roughly 13:00–19:00 observation window.

I joined Security and Sysmon process starts and exits by host, numeric PID, case-folded image path, and a unique match within three seconds. I checked same-host logons by LUID, Sysmon activity by GUID, and eCAR lifecycle references by object or actor UUID. I used sensor-local UIDs for Zeek joins, and I used exact transport tuples plus time proximity for cross-source flows. I evaluated observed lifecycles inside the collection window, allowing for state that began earlier or continued later.

### Representative source field checks

| Source and record | Observed fields and detection implications |
| --- | --- |
| DC-01 Security `28245268`, 4688 at 13:00:03.1987818 | Version 2, Level 0, Opcode 0, success Keywords `0x8020000000000000`. `NewProcessId=0xcdc`, creator `ProcessId=0x8cc`, `MandatoryLabel=S-1-16-16384`, and `ParentProcessName` support ordinary process extraction. |
| DC-01 Sysmon `3288907`, Event 1 at 13:00:03.0897386 | Version 5, Level 4, Task 1, Opcode 0, Keywords `0x8000000000000000`, millisecond `UtcTime`, brace-wrapped process GUID and decimal PIDs. PID 3292 and parent PID 2252 agree with Security. |
| DC-01 Sysmon `3288909` and Security `28245272`, Events 5 and 4689 | Sysmon terminates the GUID from Event 1 at 13:00:06.7072459. Security at 13:00:06.9495824 reports `ProcessId=0xcdc`, the same image and `Status=0x0`. |
| DC-01 Security `28245276` and Sysmon `3288910`, Events 5156 and 3 | WFP uses protocol ID 17 and direction resource `%%14592`. Sysmon uses `udp`. Both describe PID 2420 and `10.10.1.31:52012 → 10.10.2.10:53`. |
| DC-01 Security `28245423` and `28245442`, Events 4624 and 4634 | Version 2 logon shows a network session with IPv4-mapped client address `::ffff:10.10.2.20`, port `59549` and LUID `0x53b859e`. The Version 0 logoff retains that LUID, SID and type. |
| DC-01 Security `28245300`, 4769 at 13:00:59.1201267 | `ServiceName=DC-01$`, an AD service SID, `TicketEncryptionType=0x12`, IPv4-mapped client address and `Status=0x0` fit the declared Version 0 event. |
| DC-01 Security `28247344`, 4768 at 13:45:20.5314369 | `ServiceName=krbtgt`, RID 502, `PreAuthType=2` and `TicketEncryptionType=0x11` fit a TGT request in the declared version. A service ticket can use a TGT minted outside the visible window. |
| DC-01 Security `28247393`, 4624 at 13:46:16.6165582 | Type 10, `winlogon.exe`, and `::ffff:10.10.1.35:54912` match Zeek core UID `CFRnlmRltDYyiXPhb2`, a successful TCP/3389 flow that opened 9.143 s earlier and remained open during the logon. |
| DC-01 Security `1`, 1102 at 18:42:26.1488535 | The Microsoft-Windows-Eventlog provider gives Level 4, Task 104 and Keywords `0x4020000000000000`. Namespaced `LogFileCleared` contains the actor SID and LUID in `UserData`. |
| Zeek core `conn.json` and `dns.json`, line 1 | UID `CEsv18DVnnZj8OBsumh` and tuple match. `qtype=33`, `qtype_name=SRV`, `rcode=0`, `rcode_name=NOERROR`, and two answer TTLs align. The connection duration and DNS RTT both give 5.734 ms. |
| Zeek core `http.json`, line 1, and PROXY-01 `proxy_access.log`, line 1 | The CONNECT for the same host and client succeeds with status 200. Zeek shows zero request and response body length. The proxy exposes separate control bytes and tunnel bytes. These fields have distinct counting scopes. |
| Zeek core `ssl.json`, `files.json`, and `x509.json`, line 1 in each | TLS 1.2 uses `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. The first chain FUID `FCYCs7Wh1Jz2GFIMBz` corresponds to an RSA certificate whose SHA-1 matches the file digest. |
| FILE-LNX-01 `syslog.log`, SSH PID 2786307 | RFC 5424 header and RFC 3339 time parse cleanly. Public-key acceptance at 13:41:30.954192, PAM session open at 13:41:31.004018 and PAM close at 14:13:26.659535 share the daemon PID. Zeek core UID `CmoftahRuZxlWEIsfI` opened transport before acceptance. |
| MAC-MROSS-01 `macos_endpoint_security.ndjson`, global sequences 16–18 | A Version 11 notification fork records `launchd` as actor and a child PID 29954 with pidversion 2486919. Successive exec targets carry pidversions 2486920 and 2486921 under PID 29954 as the image changes through `xpcproxy` to Terminal. |
| MAC-MROSS-01 `macos_endpoint_security.ndjson`, global sequences 80–81 | VS Code PID 32785 creates a zero-byte file with inode `4398046511104`. Its close notification 527.924 ms later preserves the inode, reports `modified=true`, and shows 947 bytes. |
| MAC-MROSS-01 `macos_unified_log.ndjson`, line 2 | PID 0 and `processImagePath=/kernel` identify the writer. The sender is the AppleSystemPolicy extension. The message describes a policy denial for PID 47104 and names the target binary. The message and corroborating fields support a policy decision observation. |
| MAC-MROSS-02 `macos_unified_log.ndjson`, line 2, and `ecar.json` | At 14:24:32.785824 `sshd-session` PID 224 reports acceptance for the client tuple in core UID `C7Ymi5A20VZeWAGaX`. The normalized eCAR `FLOW/CONNECT` is earlier at 14:24:27.358, and `USER_SESSION/LOGIN` is observed at 14:24:33.816. The sources represent different phases and observation times. |

### Lifecycle and collection interpretation

The Windows event samples use meaningful native field names, token values and provider metadata. There are 419 logoff rows with a visible 4624 LUID match among the 422 total. The three other logoffs can be explained by pre-window sessions. I found no SID or logon-type mismatch or reversed order among the unambiguous pairs. Likewise, visible Sysmon GUIDs retained consistent numeric PID and image identities, and none had a later visible reference following its Event 5. All 16 visible Windows type-10 successes matched an established core RDP connection using the recorded client port. The log shape alone leaves the Windows update level and provider timing behavior uncertain.

The macOS notification union arms align consistently with fork, exec, exit, create, close, rename, and unlink. The actor and target preserve separate audit tokens, the children inherit the parent credentials at fork, and neither host shows activity after an ES exit for the same PID and pidversion. The execution path, signing metadata, and executable stat fields form coherent identities inside the export. The policy decision at 15:42:09.009673 can be investigated independently of process execution telemetry. I kept source-local timing separate from eCAR collection time. A normalized process termination can lag the native notification and still preserve the process lifecycle. The exact macOS product point release is unclear from the observed records, so I based the schema assessment on the declared message version and visible semantics.

The single SMB UID with no same-sensor `conn.json` companion, `CbzVU59iXyCLqX9sC1d`, occurs at 17:35:24.870808 in `zeek-core/smb_mapping.json` line 125. Both corresponding endpoints report the same TCP/445 tuple in eCAR. A connection record emitted at close can fall beyond the export window, and the visible evidence provides no firm close time for this UID. This gap received no synthetic-score weight. The tested TLS certificates and HTTP body counts fit the associated transport byte budgets. Across 10,677 ASA TCP/UDP build/teardown pairs, firewall durations agree with the observed wall-clock spans within one second, consistent with the timestamp resolution.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS ES and Unified Log | 354 records, two hosts, exact integer 24 MHz conversion and complete tick quantization | High. Two native-looking timestamp fields visibly derive from microsecond values. |
| `distribution_texture` | Windows Security and Sysmon | 1,048 process starts across ten hosts, compared with 868 process exits | High. The signed creation lag has a universal lower bound and a different pattern from termination on the same hosts. |
| `distribution_texture` | macOS ES file metadata | Five file creations on one host over nearly four hours | Moderate. Consecutive file identifiers starting exactly at `2^42` resemble counter assignment. |
| `environment_or_collection_plausibility` | macOS ES stat metadata | Two Macs, protected system files and user-writable paths | Moderate. Device identity lacks differentiation expected on ordinary modern APFS installations. |
| `contract_gap` | Linux kernel Syslog and Zeek DMZ | 688 paired single-SYN firewall observations on one host | Low to moderate. Timing disagreements matter for sequencing, with plausible capture and export explanations. |

## Realism Score by Category

- **Field format accuracy:** 8 — Native Windows provider fields, Zeek types, Syslog headers, and macOS event payloads mostly parse and carry the intended semantics. MAC filesystem metadata is the clearest weakness.
- **Temporal patterns:** 6 — Windows creation offsets and quantized Mach clocks repeat across systems, and single-packet timing differs by up to hundreds of milliseconds.
- **Cross-source correlation:** 9 — Windows process and logon identities, Zeek transaction joins, and independent observations of SSH, RDP, and firewall events are generally coherent.
- **Behavioral realism:** 8 — Process transitions, SSH and PAM lifecycle phases, file writes and renames, and packet-level firewall outcomes support plausible detections.
- **Environmental consistency:** 7 — Host roles are consistent with their source coverage. Device IDs flatten the macOS system and data volume layout.

## Recommendations

- If synthetic, generate Mach ticks at the resolution of the represented clock and derive each format's wall-time encoding from that representation. Validate tick residues and conversion across both macOS sources.
- If synthetic, use locally measured Security/Sysmon process creation delays by OS and provider, and retain the distinction between native event time and collection time.
- If synthetic, assign file IDs from the volume's broader allocation history and preserve device boundaries for APFS system and data volumes before producing ES stat metadata.
- If synthetic, preserve a common packet-time reference for a firewall SYN observed by both the endpoint and sensor. Model and expose observation or transport latency independently when it affects the exported timestamp.
