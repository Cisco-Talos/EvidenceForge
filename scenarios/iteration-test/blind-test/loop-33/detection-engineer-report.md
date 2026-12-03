# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 87  
**Synthetic-Confidence Score:** 75

## Executive Summary

The dataset is broadly usable for field-based detections and correlates well across Windows, Linux, macOS, and the network sensors. I assess it as synthetic because macOS clock and identifier fields show signs of reconstruction and all Windows 4624 version 2 records share the same departure from the native field order. Source-preserving collection with subsequent reserialization or sanitization remains a plausible explanation for some of these patterns.

## Evidence For Synthetic

- [distribution_texture] All 320 records in the two `macos_endpoint_security.ndjson` files have nanosecond-formatted wall times ending in `000`. Within each host, all 320 `mach_time` values and all six independent `macos_unified_log.ndjson` `machTimestamp` values are exactly 24 ticks per wall-clock microsecond since the `/sbin/launchd` start time in the ES data. The reconstructed origins are `2026-10-21T13:00:00Z` and `2026-10-06T13:00:00Z`. The 24 MHz ratio is plausible. The absence of sub-microsecond variation in the raw tick values across both export families and both hosts is the signal.
- [distribution_texture] The ES exports use compact blocks of thread IDs over almost six hours. `MAC-MROSS-01` uses 100 unique IDs in the 111-value range `73813–73923`, and `MAC-MROSS-02` uses 114 in the 124-value range `27813–27936`. The first newly observed IDs after the launchd thread start at the same relative offset on both hosts, `+11`, and are assigned consecutively over distinct processes at the start of the first terminal chain. Since other processes also allocate kernel thread IDs, the density is unusual for selective host telemetry over this interval. A deliberate identifier remap could also yield this result.
- [distribution_texture] On `MAC-MROSS-01`, the four ES create notifications at `14:39:29.808867`, `14:42:06.911806`, `15:40:43.810295`, and `17:53:15.631033` have sequential inode values `4398046511104–4398046511107`, starting exactly at (2^{42}). On all four records, atime, mtime, ctime, and birth time equal the ES event's timestamp through its last nonzero digit. Each property can arise naturally. Together, a power-of-two start, consecutive allocation across three hours, and timestamps equal to the independent notification time resemble assigned metadata.
- [schema_or_format] All 809 version 2 Security 4624 events, across ten host files, put `LogonGuid` directly after `LogonType`. In the native version 2 template, `LogonProcessName`, `AuthenticationPackageName`, and `WorkstationName` precede `LogonGuid`. DC-02 record `25377568` at `13:04:44.0171612Z` illustrates the difference. Name-based XML extraction succeeds, while a positional template consumer would assign those four values to the wrong names.

## Evidence For Real

- Windows payload values generally honor channel-specific types and conventions. Of 931 Security 4688 records, 927 had one Sysmon Event 1 on the same host within one second for the same child PID. All 927 agreed on child path, parent PID and path, command line, and the applicable logon ID. The Security and Sysmon representations use their expected hexadecimal and decimal PID encodings.
- The same SSH tuple is visible on two Zeek sensors and in Linux sshd/PAM and endpoint records. For the DB-PROD-01 connection from `10.10.1.31:58899`, core saw 27 origin packets and 34,306 origin IP bytes, while the DB sensor saw 26 packets and 33,898 IP bytes with 356 missed payload bytes. A 408-byte IP packet including 52 bytes of headers accounts for the observation difference. The Zeek transport and inbound endpoint FLOW precede successful auth on the same tuple.
- On the DMZ sensor, I could pair 1,473 successful HTTP CONNECT requests with an unambiguous upstream TLS candidate within two seconds using the proxy address and authority/SNI. Every observed upstream TLS timestamp followed its paired CONNECT request. For 1,368 unambiguous proxy-access to client-leg Zeek matches with no reported loss, Zeek's TCP byte counts equaled proxy control bytes plus tunnel bytes separately in both directions.
- The ES process and file fields preserve distinct semantics. The first `MAC-MROSS-01` fork and two execs retain PID `25527` through image replacement while the audit-token PID version changes from `2482477` to `2482478` and `2482479`. The later editor rename retains inode `4398046511106` from the temporary path to the final path in a subsequent close notification. Platform binaries and third-party applications have distinct signing metadata.

## Detailed Analysis

### Scope and parsing

I parsed the ten per-host Security XML files and ten Sysmon XML files by namespace and event ID, joining records by the appropriate host-local process or logon identity. I parsed 23 eCAR JSON streams, all 23,141 Zeek connection records across three sensors, both macOS ES and Unified Log exports, and selected syslog, proxy, and firewall records. The dominant window is approximately 13:00–19:00 UTC on November 2, 2026. DC Security Kerberos and SMB audit traffic identifies Windows domain services, Linux sshd/PAM and systemd-logind records identify Linux auth, and ES plus Unified Log data identify the two Mac endpoints. The records do not establish the exact Windows or macOS release build, so I draw no release- or patch-specific conclusions from legacy Kerberos fields or unfamiliar ES fields.

### Record-level checks

| Source and record | UTC time or pair | Detection and parser implications |
| --- | --- | --- |
| DC-02 Security 4624 `25377568` | `13:04:44.0171612` | Version 2, Level 0, Task 12544, Opcode 0, audit-success keywords `0x8020000000000000`, network LogonType 3, domain SID and target LUID `0xcb5c02d`. The field order around `LogonGuid` differs from the versioned template. |
| DC-02 Security 5140 `25377569` | `13:04:44.0918410` | SYSVOL share access has subject LUID `0xcb5c02d` and the same IPv4-mapped client address and source port, `::ffff:10.10.1.34:51922`. |
| DC-02 Security 4634 `25377570` | `13:04:47.0513596` | Closes the network logon with the same target account, LUID, and type. Of 388 Security 4634 rows, 383 had an earlier 4624 for their host and LUID. Five lacked a visible 4624, which can reflect boundary or selection effects. |
| DC-02 Security 4688 `25377490` | `13:01:05.9719627` | Version 2 creation of `WmiPrvSE.exe` has `NewProcessId=0x1a94`, creator `ProcessId=0x13fc`, SYSTEM logon `0x3e7`, and system integrity SID `S-1-16-16384`. |
| DC-02 Sysmon 1 `1368547` | `13:01:05.8754957` | `ProcessId=6804` and `ParentProcessId=5116` match those hex values. `UtcTime` has millisecond precision, while SystemTime has seven decimal digits. Different provider observation times are compatible with the same process creation. |
| DC-02 Security 4769 `25377471` and 4768 `25378109` | `13:00:28.7058100`, `13:22:14.0689810` | The first is a successful service ticket request for `DC-02$` and the second is a different principal's successful TGT request for `krbtgt`. Both use encryption type `0x12` and IPv4-mapped Kerberos client fields. These records cannot be ordered as a single auth sequence. Previously cached TGTs can predate the window. |
| WS-AJOHNSON-01 Security 4624 `130566` and 4778 `130655` | `16:01:25.7620464`, `16:21:55.6281007` | LogonType 10 and later `RDP-Tcp#4` reconnect retain logon ID `0x26db420` and client `10.10.1.99`. The original Zeek RDP connection `CD2Ae4MMzp1GQsM1Xb` on source port `57338` opens at `16:01:18.641065`, before target auth. |
| Core Zeek DNS and conn `CmN2OeyFuu5qT4yxIk` | `13:00:03.868779` | The DNS query and transport share a UDP tuple. `rtt=0.000678` is within connection duration and the single packet each way accounts for exactly 28 bytes of IPv4/UDP overhead on top of the 58-byte request and 86-byte response. All 4,385 DNS, 5,547 HTTP, and 3,668 TLS rows had same-sensor connection joins with matching tuples. |
| Core Zeek SMB files `CxQhZyV63qeVw3uEu` | `13:04:44.043646` | The file read uses the DC-02 share tuple, lands inside the Zeek connection interval, and yields FUID `FeipCp8MPfysT9eBuBu`, linking to a 13,083-byte `files.json` observation flowing server to client. A different SMB mapping UID had no visible conn row, which could reflect a connection crossing the collection window. |
| DB-PROD-01 eCAR rows 25 and 27, syslog line 18 | `13:12:03.359`, `13:12:11.540821`, `13:12:11.803` | Inbound FLOW, sshd authentication, and `USER_SESSION/LOGIN` are in that order on source port `58899`. The normalized row uses SSH session type and session ID `339`. Across Linux syslog, all 43 visible accepted SSH tuples had matching inbound FLOW and eCAR LOGIN records. The accepted line and normalized LOGIN can occur in either order in the observed streams. |
| MAC-MROSS-01 ES rows 1–3 | `13:07:32.811343000` to `13:07:32.835499000` | Version 11 uses `action_type=1` for notifications. The fork child is separate from its parent actor, and the exec target carries the new path and PID version. Row 1 has `mach_time=24894067472232`. Row 2 has `24894067692816`. The difference equals exactly (9191 \times 24) ticks. |
| MAC-MROSS-01 ES rows 89–91 and 119 | `15:40:43.810295000` to `16:20:22.450898000` | Create, modified close, and rename use a staged path with inode `4398046511106`. Rename carries a new-path destination and the later modified close identifies the same inode under the final path. |
| MAC-MROSS-01 Unified Log, kernel message | `15:42:09.009673` | `processID=0`, writer `/kernel`, and the policy text names PID 42008. The message records a policy assessment for that PID. An execution result or child activity would require separate evidence. |
| Perimeter ASA connection `1681558` | `13:00:05` and `14:01:28` | TCP build 302013 and teardown 302014 agree on protocol, endpoints, and connection ID. The 1:01:22 reported duration is within one second of the difference between second-resolution syslog timestamps. |

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS ES and Unified Log | 326 records across two hosts and two exports | High. All raw tick values reconstruct exactly from the same rounded wall-clock representation on each host. |
| `distribution_texture` | macOS ES | Both hosts, nearly six hours per host | Moderate. Thread-ID blocks are exceptionally compact despite visibly separate actors and gaps between collections. |
| `distribution_texture` | macOS ES file-create metadata | Four creates over more than three hours on MAC-MROSS-01 | Moderate. An exact power-of-two inode origin, contiguous identities, and notification-synchronized stat fields point to assigned metadata. |
| `schema_or_format` | Windows Security 4624 v2 | 809 events, ten hosts | Moderate. The same field order deviation changes positional decoding across the entire event family. A general exporter could explain it. |

## Realism Score by Category

- **Field format accuracy:** 8 — Schemas and values largely survive parser checks, with a reproducible 4624 template-order issue and overregular macOS stat fields.
- **Temporal patterns:** 7 — Most visible lifecycle and protocol sequences make sense, while the macOS monotonic timing looks reconstructed from wall time.
- **Cross-source correlation:** 9 — Process, auth, and transport joins preserve identity and ordering, with packet-loss differences consistent across sensors.
- **Behavioral realism:** 8 — The SSH, RDP, SMB, and proxy lifecycles have source-specific detail, alongside unusually regular macOS thread and file identities.
- **Environmental consistency:** 9 — DC, workstation, Linux service, Mac endpoint, and network sensor fields generally agree with their observed roles.

## Recommendations

- If synthetic, preserve independently captured tick precision when rendering ES and Unified Log timestamps, or explicitly document reconstructed clock values in the export metadata.
- If synthetic, allocate ES thread IDs and file identifiers with gaps that account for intervening system activity. Derive file stat timestamps from filesystem actions and preserve identity through rename and close.
- If synthetic, emit 4624 Data elements in their native versioned order and verify the XML against both name-based and positional consumers.
