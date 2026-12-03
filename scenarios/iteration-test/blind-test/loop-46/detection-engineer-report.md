# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 87  
**Synthetic-Confidence Score:** 76

## Executive Summary

The exports are largely usable for detection and correlation, including a Linux SSH session that joins coherently across the network, authentication and normalized endpoint records. The synthetic verdict rests on three repeatable patterns that go beyond match rates. Both Windows domain controllers omit the realm from every version 0 service-ticket account, Windows process starts have a common one-sided timestamp lag across ten hosts, and the firewall shows exact second-level coupling of every dynamic translation's lifetime to one transport connection.

## Evidence For Synthetic

- [schema_or_format] All 2,001 Security Event 4769 version 0 records across `DC-01` and `DC-02` carry a bare SAM-style `TargetUserName`. The conventional native representation for the account requesting a service ticket is realm-qualified in that field. At `13:04:36.2106981Z`, for example, `DC-01` record `28245420` carries `FILE-SRV-01$` and a separate `TargetDomainName=MERIDIANHCS.LOCAL`. Both machine and human principals follow the same pattern. A realm match against the native account field would miss the whole observed series. A privacy transform or export normalization could produce the same shape.
- [distribution_texture] For all 1,048 same-host process-start pairs across ten Windows hosts, Security 4688 `TimeCreated` follows Sysmon 1 `TimeCreated` by 35.157–649.211 ms. Every host's minimum falls in the narrow 35–46 ms band. The same comparison for process exits ranges from −443.718 to +607.160 ms across 868 pairs. A host-wide clock offset alone cannot produce both patterns.
- [distribution_texture] In `fw-perimeter/cisco_asa.log`, all 3,372 dynamic translations match the build and teardown times of their corresponding transport connections to the second. The set spans 3,364 TCP and eight UDP translations with lifetimes from zero to 124 seconds at the displayed precision. For lines 3–7, both the PAT mapping of `10.10.3.20/57381` to `203.14.220.1/50802` and TCP connection `1681560` open at `13:00:12` and close at `13:00:16`. The signal is the absence of any observable translation linger across that population. Per-flow PAT behavior and second-level timestamps could contribute to the pattern.

## Evidence For Real

- The Windows XML retains provider-specific versions, event-data names, keyword masks and PID encodings. `DC-01` Security 4688 record `28245268` uses the hex child and parent PIDs `0xcdc` and `0x8cc`. Sysmon 1 record `3288907` uses decimal `3292` and `2252` for the same child and parent. The child's Sysmon 5 record preserves its process GUID. The single Security 1102 also records its subject in `UserData` and coincides with a channel record-ID reset.
- `FILE-SRV-01` records a meaningful SMB-to-local-object progression at `13:05:48Z`. A 5145 share access check and 4656 handle request refer to the same user, logon ID and file. A 4658 then closes the same handle and keeps the process ID. The path forms differ in ways the sources' scopes explain.
- Zeek retains distinct transport and application semantics. There are UDP DNS request/reply identifiers and RTTs, HTTP CONNECT status records and established TLS handshakes with protocol-appropriate cipher suites. Both endpoints' tuple fields match their sensor-local `conn` UID when present. TLS certificate file IDs resolve to both `files` and `x509`; repeated certificate fingerprints retain the same certificate fields.
- The two Mac hosts have separate boot UUIDs, coherent Mach clocks, and exec records that change the process image and PID version while preserving the PID. On `MAC-MROSS-01`, a file-create, modified-close and rename sequence retains the same device and inode and advances size from zero to 2,012 bytes. The eCAR file sequence preserves the same actor and paths.
- In `APP-INT-01`, a Zeek SSH flow, eCAR inbound flow, OpenSSH public-key acceptance, PAM open and later endpoint logout all describe one connection. The remote tuple is preserved and recorded times account for a transport opening before authentication and PAM cleanup after transport close.

## Detailed Analysis

### Windows audit, Sysmon and WFP

I parsed all 20 XML exports from ten Windows hosts, checked the system header and ordered event-data keys by channel and event version, then calculated correlations by host. Timestamps below are UTC on November 2, 2026.

| Host and records | Observed fields and detection implications |
| --- | --- |
| `DC-01` Security 4688 `28245268`, Sysmon 1 `3288907` and Sysmon 5 `3288909` | `conhost.exe` starts at `13:00:03.0897386` in Sysmon and `13:00:03.1987818` in Security. Child PID 3292 and parent 2252 agree after conversion. Sysmon records the exit at `13:00:06.7072459` with the same `ProcessGuid`. |
| `DC-01` Security 5156 `28245276` and Sysmon 3 `3288910` | At `13:00:10.7756044` and `13:00:10.8044931`, the two providers describe UDP from `10.10.1.31:52012` to `10.10.2.10:53`. WFP uses numeric protocol `17`, inbound direction `%%14592` and layer ID `44`. Sysmon carries `udp` and the endpoint process ID 2420. |
| `DC-01` Sysmon 10 `3288943` | At `13:04:15.9006458`, the event has distinct source and target process GUIDs, a source PID of 2352 and `GrantedAccess=0x1400`. It parses as a process-access notification with a bitmask. |
| `DC-01` Security 4769 `28245420`, 4624 `28245423` and 4634 `28245442` | The 4769 for `FILE-SRV-01$` and service `DC-01$` precedes the Type 3 Kerberos logon and carries the same source host, a separate KDC source port and encryption type `0x12`. The 4634 closes logon `0x53b859e` at `13:05:00.7833857` for the same principal and type. |
| `DC-01` Security 4768 `28247344` and 1102 `1` | At `13:45:20.5314369`, the TGT row requests `krbtgt` with pre-authentication type `2` and encryption type `0x11`. At `18:42:26.1488535`, the Security clear is recorded as ID `1`, following `28261221` in the export. |
| `FILE-SRV-01` Security 5145 `271807`, 4656 `271808` and 4658 `271809` | Ordered at `13:05:48.1419689`, `13:05:48.1524171` and `13:05:48.2939875`. The file check and handle creation retain logon ID `0xf6524fc`. The handle creation and close both carry handle `0x2a183e9d` and PID `0x4`. |

The start-pair lag used the nearest record with the same host, normalized image path and PID within one second. Median Security-minus-Sysmon lag was 141.6 ms. `DC-01` shows both extremes. Its PID 5780 start differs by 35.157 ms, while its PID 3604 start differs by 649.211 ms. The per-host median ranges from 115 to 164 ms. Separate provider pathways can create an asymmetric delivery lag. The finding concerns the displayed source-provider times and the shared lower bound, which a SIEM should account for when applying tight ordering windows.

I found 419 of 422 visible 4634 records had a preceding 4624 with the same host, logon ID, account and logon type. This includes a Type 2 desktop session on `WS-MCHEN-01` whose two intermediate Type 7 unlock records retained its ID before the Type 2 closure. Three closes had no visible start and could have begun before collection. Each sample used the local host when interpreting logon IDs, process IDs and WFP runtime filter IDs.

### Zeek and firewall ingestion

I joined the three sensors' application records by sensor and UID against 25,036 connection records. All 4,582 DNS, 6,720 HTTP and 4,300 TLS rows resolved to a connection, and their logged address and port tuples agreed. Three example flows show why separate mappings matter.

| Source and time | Field check |
| --- | --- |
| `zeek-core/dns.json` `13:00:02.485600` | `CEsv18DVnnZj8OBsumh` has source port 56703, query type 33, two answers and two TTLs. Its UDP `conn` duration and DNS RTT are both 5.734 ms. |
| `zeek-core/http.json` `13:00:12.107953` | `CIhkDUVILzgJMdFWLP` has `method=CONNECT`, `trans_depth=1` and `status_code=200`. The HTTP time falls 146.833 ms into the TCP flow. |
| `zeek-core/ssl.json` `13:00:24.250768` | `CBRMWleEDfW6Vv4jCt` has an established TLS 1.2 session with `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. The TLS row falls 38.308 ms into its flow. |

One `zeek-core/smb_mapping.json` row for UID `CbzVU59iXyCLqX9sC1d` at `17:35:24.870808` lacked a `conn` match, while 177 peers resolved. Connection logs may be written on termination and some long sessions may remain open at collection's end. Similarly, the ASA audit found five connection builds without a visible teardown, including an SSH connection opened at `18:03:10`. These open-ended observations have low diagnostic value for provenance. For 10,677 TCP and UDP connection pairs with both edges visible, the ID and endpoint tuple matched and elapsed time agreed with the reported duration to within a second.

### Linux, macOS and normalized endpoint telemetry

For `APP-INT-01`, Zeek SSH UID `C9hm8QQF0W4mJUGmYhp` opens at `15:01:32.155939` on `10.10.1.42:49188 → 10.10.2.30:22`. The eCAR inbound FLOW follows at `15:01:34.143`. The server accepts the key at `15:01:40.910373`, and PID 3409226 opens the PAM session at `15:01:41.026031`. eCAR associates the login and logout with `0x152558d8` and the same remote port. Zeek's close time implied by duration is `16:00:27.988051`, followed by PAM close at `16:00:29.854865` and endpoint logout at `16:00:30.835`. The clocks and timestamp precision make this a practical correlation rather than an exact-time join.

The 349 macOS Endpoint Security records declare message version 11 and use notification action type `1`. The observed payloads distinguish `fork.child`, `exec.target`, `exit.stat` and file operations. On `MAC-MROSS-01` at `16:02:06.087655`, PID 49188 changes from `/usr/sbin/sshd` with PID version 2506222 to `/usr/libexec/sshd-session` with PID version 2506224. Its Unified Log acceptance at `16:02:07.079572` names PID 49188 and the same remote port as the endpoint flow. The source family preserves different timestamp types. Unified Log uses wall time and `machTimestamp`, ES uses wall time and `mach_time`, and eCAR carries integer milliseconds. I found no ES lifecycle evidence of MeetingAssist execution following the kernel policy message at `15:42:09.009673`. The message supports a policy outcome, and the file operations I sampled support distinct facts about their own paths and actor. Exact macOS release provenance remains unverified.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `schema_or_format` | Windows Security Kerberos | 2,001 version 0 service-ticket records from two DCs | Raises the score because a native realm-based account query would systematically fail. Export transformations remain a plausible explanation. |
| `distribution_texture` | Windows Security and Sysmon | 1,048 process creations and 868 exits across ten hosts | Raises the score because of the start-specific lag floor and one-sided distribution, with exits as a same-host control. |
| `distribution_texture` | Cisco ASA connection and translation syslog | 3,372 TCP and UDP mappings | Raises the score because every translation has zero observed delay at both lifecycle edges. Device policy and timestamp granularity limit the inference. |

## Realism Score by Category

- **Field format accuracy:** 8 — Provider and event-version shapes largely hold, with systematic realm omission in the native-style 4769 account field.
- **Temporal patterns:** 7 — Transport, authentication and process ordering hold well, while the common Windows lag floor and zero-linger NAT pattern reduce variation.
- **Cross-source correlation:** 9 — Windows identity joins, Zeek dependencies and SSH tuples generally preserve their original source semantics.
- **Behavioral realism:** 8 — Distinct authentication mechanisms, interactive and service activity, and file or process lifecycle transitions are visible.
- **Environmental consistency:** 9 — Controller, endpoint, server and security appliance sources support their observed roles and collection boundaries.

## Recommendations

- If the telemetry were synthetic, preserve the native-style realm-qualified account value in Security 4769 while keeping the separately reported realm consistent. Exercise a parser rule that uses the realm suffix on both user and machine principals.
- Calibrate 4688 and Sysmon 1 timing against same-host provider exports, including the observed behavior of different host classes and provider paths. Compare the lower bound, sign and quantiles against the matched 4689 and Sysmon 5 pairs as a control.
- Test ASA translation aging against the specific PAT policy being modeled. Preserve independent translation retention where that policy allows it, and retain separate connection and translation lifetimes in validation so collectors can observe it.
