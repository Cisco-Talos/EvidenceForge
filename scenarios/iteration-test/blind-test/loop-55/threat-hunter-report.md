# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 76

## Executive Summary

This November 2, 2026 capture supports practical hunting across Windows, Linux, macOS, proxy, and network telemetry. The strongest authenticity signal is a repeated microsecond-level timestamp pattern in nominally native macOS Endpoint Security fork events on both Macs. The pattern, together with a repeated Windows Kerberos audit-order anomaly, outweighs several credible cross-source lifecycles and the variety of ordinary traffic.

## Evidence For Synthetic

- [distribution_texture] In `MAC-MROSS-01/macos_endpoint_security.ndjson`, four different `/bin/zsh` forks have exactly the same first six fractional digits at `13:48:41.198588334`, `13:49:08.198588166`, `13:49:43.198588671`, and `13:50:02.198588398` UTC (global sequence 53, 56, 59, 62). A second group on that Mac shares `.487145` at three irregularly spaced times. On `MAC-MROSS-02`, sequence 82, 85, and 88 shares `.965208` around 15:31 UTC. The rest of the fork timestamps on those hosts vary at microsecond granularity. One-second shell-history precision can explain the recorded seconds, while the repeated fractional phase in kernel-event timestamps suggests that groups were placed on a common subsecond anchor.
- [distribution_texture] All five native file-create events on `MAC-MROSS-01` identify VS Code as the process, span `14:39:29.808867699` to `18:32:10.350172502` UTC, and allocate exactly five consecutive inode values starting at `4398046511104`, equal to 2^42, on device `16777240`. The slice may have been deliberately curated and sequential allocation is possible. The power-of-two starting point and uninterrupted counter across document creates and temporary replacement files make this useful supporting evidence alongside the timing finding on the same source.
- [contract_gap] `DC-01/windows_event_security.xml` shows eight Kerberos cases in which a successful 4769 service ticket audit precedes a successful 4768 TGT audit for the same base account, source IP, and port on a `zeek-core/conn.json` UDP/88 tuple with two packets each way. One is the laptop machine account on source port `48961` at `17:18:24.0222911` and `17:18:24.0223672`, respectively (Zeek UID `CbTJmlwdpYA5L8Sqkc`). A cached TGT can permit this order and close audit timestamps can reflect independent delivery. The recurring reverse order for the same short transport and account, including at ordinary machine-account activity, weakens the packet-to-audit lifecycle when using 4768 as the observed issuance.
- [environment_or_collection_plausibility] On `WS-AJOHNSON-01`, native Security 4688 and Sysmon 1 identify a medium-integrity, limited-token `cmd.exe` (PID 5980) at 16:20:18 UTC as the creator and parent of high-integrity, elevated PID 6048 at 16:45:04 UTC. Sysmon 10 shortly afterward shows PID 6048 receiving `0x1FFFFF` on `lsass.exe`, and Sysmon 8 shows a remote thread at `16:45:07.937`. The records establish a privilege transition that needs an explanation beyond ordinary child-token inheritance. A broker, alternate token, or process-parent reassignment is plausible, and these records do not establish the state of LSASS protection. I weighted this as a narrow plausibility concern.

## Evidence For Real

- Zeek DHCP ties `10.10.1.41` and `10.10.1.42` to the two Macs. Two SSH sessions in opposite directions have separate client ports, successful TCP, endpoint flows, destination authentication with different methods, and subsequent closes. Native macOS process records match the user shells and the observed network interval.
- Windows RDP pivots remain valid through disconnect and reconnect. A TCP/3389 flow from the Linux laptop `10.10.1.99:56032` to `10.10.1.35` begins at `16:01:18.098147`, followed by the target's type 10 event at `16:01:24.7440024`. A second TCP connection at `16:44:58.759803` leads to event 4778 at `16:45:04.4543456` with the original logon ID `0x26fcbb3`. Both 4779 disconnects occur within about one second of their respective Zeek connection ends.
- The Linux-backed `ClinicalResearch` share supports separate, observable file revisions. On `FILE-LNX-01`, Samba audit records show a successful write by a second user followed by a separate `sharing_violation` and later readers. Zeek SMB file size and SHA-256 agree for the second write and later reads, while the earlier write had a different size and hash. The local Mac UID and the Samba effective UID belong to distinct identity namespaces.
- The baseline shows role and transport diversity. `zeek-db/conn.json` has 298 MySQL flows from the web tier to the database, core traffic is dominated by DNS, HTTP, Kerberos, and LDAP, and DMZ traffic carries the external HTTP and TLS load. The three connection logs include established, unanswered, reset, and partial flows. `MAIL-FIN-01` shows repeated disabled-account batch-logon failures for `svc_deploy` at 14:43, 15:42, and 17:02 UTC. `FILE-LNX-01` has 129 Samba audit records spanning ordinary access as well as the notable manifest events.
- A source-local consistency sweep found no inverted process creation and termination pairs or Sysmon reference/PID errors among the matched process objects tested on the ten Windows hosts. Same-sensor Zeek joins had plausible HTTP, SMB, and file byte counts and protocol event times. Those checks establish that the core pivots generally work.

## Detailed Analysis

### Scope and baseline

The principal capture window is approximately 13:00–19:00 UTC on November 2, 2026. I identified 23 host directories with normalized eCAR, comprising ten with Windows Security/Sysmon XML, eleven with Linux-style syslog, and two with macOS Endpoint Security, Unified Log, and shell history. eCAR records 26 distinct login principal strings, including built-in services and machine accounts. The endpoint evidence suggests four internal address ranges, `10.10.1.x` through `10.10.4.x`, with clients, directory and shared services, a proxy/web DMZ, and a database segment. The three Zeek connection files have 12,425 core, 10,971 DMZ, and 445 database rows. The perimeter ASA contributes 27,098 lines and the core and perimeter Snort logs have 65 and 106 lines respectively. Connections observed at more than one sensor can repeat across those volumes.

The counts reflect different observation points. Of 3,439 unambiguous core-to-DMZ tuple matches with the same packet and IP-byte counts under the comparison filter, DMZ timestamps averaged 114.33 ms earlier, with a 1.16 ms standard deviation. This supports a stable cross-sensor time offset. Timing comparisons within a native source, or across sources with a known offset, carry more weight than close ordering on different devices. The macOS Endpoint Security files each have 167 events and correspond to distinct boot contexts in the Unified Logs. I evaluated the event values and their timing. Source selection and the short collection window can explain sparse native macOS logging.

### Support download, execution, and authorization

The domain `support.valeworks-health.net` pivots from the proxy to one Mac, a Windows workstation, and a Linux workstation. For the initial Mac event, `PROXY-01/proxy_access.log` records a successful GET of a 3,535-byte script at 13:48:44 UTC, after an explicit proxy CONNECT on source port `53811`. The CONNECT is visible in core Zeek as `CxdSRCApwzrMJiXHT`. eCAR links curl PID 33968 to the download file and proxy flow. Native Endpoint Security then shows bash PID 34002 referencing that download path in its recorded arguments under local UID 501 at 13:49:08 and exiting with status zero. The download, subsequent execution, and exit status establish separate facts. Separately, `MAC-MROSS-01/macos_unified_log.ndjson` records AppleSystemPolicy refusing `MeetingAssist` PID 47104 at 15:42:09.009673 UTC. I found no successful execution to tie to that denied process.

The comparable Windows artefact runs as PID 7948 on `WS-MCHEN-01` at 14:46:18.835 UTC and loads ordinary Windows libraries. The downloaded Linux artefact runs as PID 3252682 on `WS-LNGUYEN-01` at 15:13:06.381 UTC. The Linux user later creates an archive and curl reads it shortly before the proxy's successful POST to the support domain's case attachment endpoint at 17:15:20 UTC. The records support execution and an outbound data-transfer pivot. The expectedness of the support domain and case remains unresolved from logs alone, so I did not use the repeated domain as proof of malicious attribution or authenticity.

### Remote access and account scope

The two Macs provide a credible authentication counterexample. At 14:24, core Zeek UID `CMpBIF5TXpAordeenzf` observes `10.10.1.41:49432` to `10.10.1.42:22` from `14:24:24.203715` to `14:34:59.581772`. The receiver's Unified Log accepts `maya.ross` via keyboard-interactive/PAM at `14:24:36.538885`, and the native shell exec follows at `14:24:36.633124286`. The reverse flow `CE24N6RHLxB6L2ip4z` opens at `16:02:00.181769` with source port `63944`. The other Mac records acceptance via ED25519 public key at `16:02:08.566504` and the shell exec at `16:02:08.675458810`. The kernel process exits and the eCAR session logouts are consistent with transport close and somewhat later bookkeeping. The shared username across the Macs does not establish a shared local account or shared credential.

On Windows, failed attempts from `10.10.1.99` stand out by source, volume, and account breadth. `DC-01` event 4771 for `aisha.johnson` at `15:58:31.2139156` with `Status=0x18` matches source port `46761` and Zeek UID `CoDBvNdTBvWnfkqA0f`. `DC-02` follows with preauthentication failures for `diego.ramirez` and `sophia.martinez` around 16:00:32 and 16:00:41 UTC. The distinct successful RDP flow and session logon are more reliable evidence of access than the failures alone. The remote thread on `lsass.exe` is directly observed under the reconnected session. The available telemetry does not establish that credentials were recovered as a result.

At 18:00:45, Security 4648 records use of `marcus.chen` credentials by `aisha.johnson`, and event 4624 type 9 preserves Aisha as the local identity (new logon ID `0x27eb7ea`) while naming Marcus in the outbound identity field. The endpoint later records PID 6828 and Aisha creating a local manifest copy while the Samba audit identifies Marcus at the remote share. That is coherent with separate local and outbound credentials. eCAR shows PID 6852 creating the local archive at 18:01:47.517 and curl PID 6868 reading it at 18:25:21.020. That PID connects to the proxy from `10.10.1.35:61026` at 18:25:21.769. The proxy records a successful POST in tunnel `PT-8e56b395be7ed9c7` at 18:25:22 with 18,783,258 client-to-proxy bytes attributed to the request.

### Shared-file history and evidence boundaries

At 15:11, Zeek SMB UID `C2so4Jswh5uBzzmLJtu` observes a read of `pipeline-manifest.json` from `10.10.2.21` to the first Mac, with 73,841 bytes and SHA-256 beginning `242cbfdf`. The first Mac writes 71,993 bytes with SHA-256 beginning `44d6d2f6` on `CSDi4unxD5DNuIWw5DX` at 15:13. On the receiving Linux server, Samba logs a successful write by `maya.ross` at `15:13:15.730240`. Then `omar.haddad` writes a separate 68,985-byte revision from `10.10.1.22` at 15:26, with SHA-256 beginning `bc02b5c3` on `CWlCvFHNpzKw0TfmE`. Samba records the sharing violation at `15:26:11.943338`. The same second-write size and hash appear in later reads by Marcus at 18:01 and Maya from the second Mac at 18:42. These facts establish access and version order. They leave the purpose and content of each modification open.

I treated logon and process records near both window boundaries as potentially linked to state outside the slice. I also counted certificate and network byte consistency as affirmative realism checks. The 199-day lifetime spike in the X.509 population is compatible with bulk CA issuance policy, so I did not weight it independently.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | Native macOS Endpoint Security | Three same-phase fork groups across both hosts | High. Irregular wall-clock gaps retain a near-identical microsecond phase within each cluster. |
| `distribution_texture` | Native macOS Endpoint Security file metadata | All five native creates on one Mac | Low to moderate. Consecutive inode values starting at a power of two corroborate the endpoint timing texture. |
| `contract_gap` | Windows Security, Zeek core Kerberos | Eight same-tuple reverse-order pairs on DC-01 | Moderate. Packet-to-audit consistency supports the join, while asynchronous audit behavior limits the finding's strength. |
| `environment_or_collection_plausibility` | Windows Security and Sysmon | One RDP session and privileged target operation | Low. The granted permissions and remote thread are visible, with an elevation boundary that the records leave unresolved. |

## Realism Score by Category

- **Field format accuracy:** 8 — XML, JSON, and audit records generally support the expected field joins and process identity checks.
- **Temporal patterns:** 6 — SSH and RDP lifecycles align, while the native Mac fork timestamps repeat fractional anchors.
- **Cross-source correlation:** 8 — Tuple, session, process, proxy, and file pivots are strong, with a recurring Kerberos audit-order caveat.
- **Behavioral realism:** 8 — Distinct authentication methods, revisions, access failures, and protected-process access are distinguishable in the records.
- **Environmental consistency:** 7 — Roles and traffic across client, proxy, directory, and DB segments are plausible, with a local elevation transition that needs corroboration.

## Recommendations

- If this were synthetic, preserve the original fractional phase when shifting native macOS events as a group. When sourcing history-anchored events separately, give each fork its own source-native subsecond timing and maintain consistent mach and wall-clock values.
- If this were synthetic, vary APFS inode allocation between distinct file lifecycles, while preserving the inode through rename and replacement operations where appropriate.
- If this were synthetic, tie Kerberos audit timestamps to the observed AS and TGS transactions. Where a cached TGT or asynchronous audit delivery explains a reversed pair, make the stored transport and event timing consistent with that case.
- If this were synthetic, model the elevation mechanism and the effective token used for protected-process access on the Windows endpoint so the process and authentication records can support the privilege transition.
