# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 87  
**Synthetic-Confidence Score:** 77

## Executive Summary

The strongest production departure is in timestamp construction. Each Mac's Endpoint Security wall and Mach times fit the same per-host calculation to within one hardware tick over almost six hours, and nearly half of the core sensor's successful SSH connections end in the first five minutes of an hour despite substantially more dispersed starts. Windows identity and process joins, Zeek protocol and file joins, and both Mac-to-Mac SSH authentications otherwise hold up well under parser-level checks.

## Evidence For Synthetic

- [distribution_texture] Across all 167 records per host in the two `macos_endpoint_security.ndjson` files, subtracting UTC epoch seconds multiplied by 24,000,000 from `mach_time` produces residual spans of 0.984 and 0.992 ticks respectively. That is under 42 ns of variation per host across the full record windows, including records with different event types and actor PIDs. Unified Log's five microsecond-resolution display timestamps also land within about 22 ticks of the respective ES conversion. A shared conversion is plausible in an export, but the precision and stability across this period make the clock fields resemble a fixed derivation.
- [distribution_texture] In `zeek-core/conn.json`, 26 of 55 successful SSH connections end in the first five minutes of an hour, compared with 7 of 55 starts in that phase. The close concentration spans eight destination addresses. UIDs `CXkOM6cWNK5epvnZHdf` and `CbyKKjFH1bSN71gQIw` start at 13:02:16.598874 and 13:08:09.505467 UTC and end at 14:00:43.439664 and 14:01:25.203800. A shared operational schedule could explain part of the result, so I treat it as timing texture.
- [contract_gap] In `FILE-SRV-01/windows_event_security.xml`, record 273052 reports a successful NTLM Type 3 `ANONYMOUS LOGON` from `10.10.2.21:41857` at 16:45:38.1850931. The same TCP/445 tuple in `zeek-core/conn.json`, UID `CJs4IYktnAfdX6Tl2r`, starts at 16:45:38.368889, about 184 ms later. A second matched SMB example has the same direction of skew. The eCAR observations for the first tuple show transport before login on their own clock. The Windows-to-Zeek discrepancy affects correlation at subsecond thresholds and could reflect clock offset or observation semantics.
- [weak_signal] `zeek-core/smb_mapping.json` contains an interior-window `ClinicalExports` mapping at 17:35:24.870253, UID `CA85o9gpoNb3K428f8`, with no same-sensor `conn.json` row against which to validate its connection interval. It is one of 140 mapping rows. Selective export could explain the omitted row and makes this a low-weight finding.

## Evidence For Real

- Across 10 documented Windows hosts, 376 of 381 Security 4634 rows matched an observed prior 4624 on hostname, logon ID, SID and logon type. An unmatched boundary example is an early Type 2 logoff for `0x24ab9d1` on WS-AJOHNSON-01, whose first records already show activity in that session. This is compatible with collection starting mid-session.
- A PID-and-image join within three seconds produced 893 Windows Security 4688 and Sysmon 1 matches across the 10 hosts. Every joined pair also agreed on the creator or parent PID after hexadecimal-to-decimal conversion. Dependent Sysmon records with a visible same-GUID create and terminate were within that process lifetime.
- Zeek's 23,841 connection rows from core, DMZ and DB parsed successfully. All 4,573 DNS, 5,880 HTTP and 3,901 TLS rows matched their same-sensor connection UID and four-tuple. The tested complete TCP flows had plausible packet minima and byte accounting. DNS records included positive results, NXDOMAIN, SERVFAIL and REFUSED. TLS leaf file hashes and X.509 records supported recurring certificate identities across observations.
- Both Mac-to-Mac authentications agree across eCAR transport, Zeek, Unified Log and ES on direction, remote source ports, process IDs where available, and lifecycle ordering. The traces distinguish keyboard-interactive/PAM from public-key authentication and include separate normalized SSH login and logout records.
- Linux RFC 5424-style headers carry `sshd` PIDs separate from message bodies. For APP-INT-01 PID 3379505, connection, accepted public key, PAM open and PAM close occur in order and use a consistent account. Cisco ASA connection teardown durations also matched the difference between build and teardown timestamps to within a second for all 10,023 parsed paired TCP/UDP records with durations.

## Detailed Analysis

I parsed the 17,390 Windows Security and 11,454 Sysmon XML records, the Zeek JSON produced by all three sensors, both Macs' ES and Unified Log files, and the eCAR records. I also parsed Linux SSH lifecycle rows and perimeter ASA connection messages. All timestamps below refer to 2026-11-02 UTC. Host names omit the common domain suffix. Correlation keys included the Windows host and logon ID, the Sysmon process GUID, the Zeek sensor and UID, and the remote IP and port for SSH. I used only the delivered files. ES message version 11 is visible in the envelope, while an exact macOS release and Windows update revision could not be established from the checked records.

### Windows field and lifecycle samples

| Source and locator | Checked evidence |
|---|---|
| DC-01 Security 4776, record 28245268, 13:00:05.5841882 | Version 0 with `0x8020000000000000`, the NTLM authentication package name, workstation `WS-MCHEN-01` and success status `0x0`. The payload identifies an account and workstation in the credential-validation context. |
| DC-01 Security 5156, record 28245269, 13:00:06.9109794 | Version 1, decimal `ProcessID=2376`, outbound resource token `%%14593`, a device path for `svchost.exe` and numeric protocol `17`. Sysmon 3 record 3288907 observes the corresponding UDP process and source port 62216. |
| DC-01 Security 4688, record 28245303, 13:01:12.1022441 | Version 2, `NewProcessId=0xdec` and creator `ProcessId=0x924`. Sysmon 1 record 3288914 at 13:01:11.8755431 has `ProcessId=3564`, `ParentProcessId=2340` and `WmiPrvSE.exe`. The two sources use different PID representations and timestamp precision. |
| DC-01 Security 4624 and 4634, records 28245408 and 28245420 | At 13:04:12.7309522, a Type 3 Kerberos login for `FILE-SRV-01$` uses a domain SID, `TargetLogonId=0x53b76ca` and mapped IPv4 address `::ffff:10.10.2.20`. The 13:04:36.9338692 logoff preserves its ID, SID and Type 3. |
| FILE-SRV-01 Security 5140 and 5145, records 271774 and 271775 | A Type 3 SMB logon ID `0xf647a28` carries into the share audit at 13:00:05.3085642 and the named relative file access at 13:00:05.9658107, both from source port 53383. |
| FILE-SRV-01 Security 4656, 4663 and 4658, records 271776–271778 | The same session and PID `0x4` request, use and close file handle `0xc2f92927`. The request and access refer to the same object at 13:00:05.9776456 and 13:00:06.1459007. The close follows at 13:00:09.7044242. |
| DC-01 Security 4768 and 4771, records 28246921 and 28253313 | The 13:34:46.6884687 TGT event uses `krbtgt`, status `0x0`, encryption type `0x11` and a mapped client IPv4 address. The later 15:58:31.2139156 preauthentication failure for a different request is marked with failure Keywords and status `0x18`. A cached ticket can legitimately account for a TGS row without a visible TGT in this window. |
| DC-01 Security 1102, record 1, 18:42:26.6435322 | The provider is `Microsoft-Windows-Eventlog` and the event has Level 4. Its record-ID reset agrees with the later 18:50:30.1499784 Security 4726 at record 442. The clear event has a different payload container from the audit provider's named `EventData` records. |

Across Security events, audit-success and audit-failure Keywords differ in the expected direction. All tested 4624, 4634 and 4688 SID fields were well-formed textual SIDs, and none of the Sysmon 3 IPv6 flags contradicted their address strings. The matched SMB timing inversion could affect joins driven by a single ascending timeline. By comparison, all 13 visible Type 10 records joined to a completed Zeek TCP/3389 connection and followed its first packet. The lag ranged from 6.646 to 9.786 seconds. This interval is compatible with remote authentication and negotiation in the observed sessions.

### Zeek, syslog and endpoint samples

| Source and locator | Checked evidence |
|---|---|
| `zeek-core/dns.json` and `conn.json`, UID `CjSGZKQ67xJaeVnCUfu`, 13:00:03.275026 | The UDP request to port 53 has `qtype=33` and `qtype_name=SRV`. Its two displayed answers have two TTL entries, and DNS RTT and connection duration both equal 1.32 ms. |
| `zeek-core/http.json` and `files.json`, UID `Cfas1GV8QDWKSMBepJ`, 13:02:39.961831 | The HTTP GET records a 704-byte response. FUID `FDKiagwiPQTtFUHt0N` resolves to a 704-byte file on the same flow, observed at 13:02:40.285248. |
| `zeek-core/ssl.json`, `files.json` and `x509.json`, UID `CjpD390TBx5fSDGtkpm`, 13:02:39.504949 | A TLS 1.2 row uses an ECDHE–RSA cipher and refers to FUID `FkD1T5mNMvPMDpMbs0`. The file is parsed as a PKIX certificate and its SHA-1 matches the associated X.509 fingerprint. |
| APP-INT-01 `syslog.log`, PID 3379505 | At 13:02:22.786104, sshd observes a TCP/22 connection on host address `10.10.2.30` from `10.10.1.35:50169`. It accepts an RSA key at 13:02:23.581402 and PAM opens the account session at 13:02:23.653885. The session closes at 14:00:44.591891. |
| MAC-MROSS-01 ES global sequence 16 and 17, 13:07:32.734331898 and 13:07:32.739261183 | The fork identifies `launchd` as parent and provides a child audit token for PID 29954 and PID version 2486919. The exec preserves the PID and start time while its target has version 2486920 and the platform binary `xpcproxy`. |
| MAC-MROSS-01 ES global sequence 83 and 84, 14:39:29.808867699 and 14:39:30.336791907 | The create and modified close of `Documents/project-notes.md` carry the same device, inode and owner. Size and block count increase from zero to 947 and 8 respectively. The actor is VS Code, PID 32785 and PID version 2489779. |
| MAC-MROSS-02 Unified Log and ES, 14:24:36.538885 | A keyboard-interactive/PAM acceptance for source `10.10.1.41:49432` identifies `sshd-session` PID 210. ES observes that PID with version 6473257 and shows a post-auth child fork. Zeek UID `CMpBIF5TXpAordeenzf` begins at 14:24:24.203715 and the destination eCAR SSH login follows at 14:24:37.274. |
| MAC-MROSS-01 Unified Log and ES, 16:02:08.566504 | A public-key acceptance for source `10.10.1.42:63944` identifies `sshd-session` PID 49188. Zeek UID `CE24N6RHLxB6L2ip4z` starts at 16:02:00.181769, inbound eCAR transport at 16:02:02.126, and eCAR SSH login at 16:02:10.322. Later eCAR logout reuses session identity `0x899e979`. |
| MAC-MROSS-01 Unified Log, 15:42:09.009673 | PID 0 and `/kernel` are the process fields. `AppleSystemPolicy.kext` is the sender. The policy message mentions MeetingAssist and PID 47104. The delivered records support a policy observation, with no separate ES exec confirming that application ran. |

The macOS ES rows use separate actor and target fields, numeric audit-token credentials, and per-event payloads for the declared version. The sampled execs distinguish third-party signing information, including Chrome's team identifier, from Apple platform binaries. Credential transitions within the same PID are compatible with the observed process identities. I treated eCAR as normalized evidence and the Mac Unified Log samples as an export with its own microsecond display precision. The exact ES ABI and whether an exporter reconstructed wall time remain unverified. The score rests on the observed clock transform and cross-source timing behavior.

For the Mac clock check, I split each wall timestamp into whole seconds and its decimal fractional component to preserve nanosecond precision. For each ES row I calculated `mach_time - 24000000 × wall_epoch_seconds`. MAC-MROSS-01 residuals range from `-43022039246383656.984` to `-43022039246383656.000`. MAC-MROSS-02 ranges from `-42990996039002424.992` to `-42990996039002424.000`. These spans are smaller than one integer tick on both hosts. The corresponding Unified Log residuals are within the discrepancy attributable to one microsecond of displayed precision. This is a plausible output from two clocks represented through a single conversion, although the uniformity is unusual enough to require knowing the exporter's clock semantics before using the fields to test time drift.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | macOS ES and Unified Log | 334 ES rows across two hosts and five corroborating Unified Log rows | Largest effect. The fixed-rate fit persists across hours and event shapes with sub-tick residuals. Export-time clock conversion is a plausible explanation. |
| `distribution_texture` | Zeek SSH | 55 successful core SSH sessions, with first-five-minute closings across eight addresses | Moderate effect. Starts and finishes have different wall-clock phase distributions. Scheduled work could contribute to the concentration. |
| `contract_gap` | Windows Security, Zeek and normalized eCAR | Matched SMB sessions on FILE-SRV-01, with the clearest inversion about 184 ms | Small effect. Session ordering depends on the source used for the join. Clock offsets and collection-stage timestamp semantics could account for it. |
| `weak_signal` | Zeek SMB | One of 140 core mappings lacks a same-sensor connection row | Small effect. The isolated orphan compromises a straightforward join and is consistent with collection filtering. |

## Realism Score by Category

- **Field format accuracy:** 9 — Parsed records generally preserve expected native structures and typed fields, with release-specific details left open where revision metadata was unavailable.
- **Temporal patterns:** 6 — Mac clock residuals and the concentration of SSH endings provide the strongest evidence of constructed timing.
- **Cross-source correlation:** 8 — Stable process, authentication and flow joins support usable detections, with some SMB inversion at subsecond thresholds.
- **Behavioral realism:** 8 — Visible administrative activity has source-specific process and auth lifecycles, with unusually concentrated SSH session endings.
- **Environmental consistency:** 8 — Domain controller, Windows file-server, Linux SSH and Mac workstation roles agree with their observed source families.

## Recommendations

If this were synthetic, the following changes would improve its realism.

- Represent acquisition and display clocks using a verified ES and Unified Log capture/export path. Preserve real distinctions between monotonic-clock capture and wall-clock assignment and document any inferred clock conversion.
- Calibrate SSH session completion against comparable managed environments. When hourly closure comes from a scheduled workload or control, tie that concentration to the hosts and jobs that use it.
- Preserve the SMB transport-to-authentication relationship for matched tuples and account for known observation delays at export. A downstream analytic should be able to handle the expected tolerance explicitly.
- Where SMB mapping events intentionally survive flow selection, indicate the collection gap so SIEM users can distinguish a filtered connection row from an invalid UID.
