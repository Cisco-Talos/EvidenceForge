# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 88  
**Synthetic-Confidence Score:** 76

## Executive Summary

The clearest synthetic tell is in the Samba audit and Zeek SMB records. Across 31 of 32 connections with multiple matched operations, the server and sensor timestamps preserve the spacing between operations to within one microsecond, while the offset varies by connection. The dataset otherwise supports useful hunts across macOS SSH and SMB, Windows process access and remote service execution, and proxy-mediated downloads, though one Windows logon source port prevents an exact transport pivot.

## Evidence For Synthetic

- [distribution_texture] FILE-LNX-01 Samba audit timestamps behave like shifted copies of Zeek SMB transaction timelines. I matched 76 successful operations over 40 Zeek connection UIDs and 10 client IPs. For 19 of 32 UIDs with multiple matched operations, the server-minus-sensor offset was identical for every matched operation at the logged microsecond precision. It was within one microsecond for 31 of 32. The offset varied between transactions. It was exactly 1.488746 seconds for both operations on UID `CjeRVv4QqNRbxTRYI`, exactly 1.687819 seconds for both on `CzLH0KYTsNIZ7vNpC`, and exactly 1.578928 seconds for both on `CubgGVdPF4EBbEWxu7`. The pattern spans routine documents, integration traffic and the manifest of investigative interest. The matching itself is plausible. The transaction-specific preservation of the intervals is the tell.
- [contract_gap] The same Samba timing behavior can invert an operation and the end of its transport in a combined timeline. The successful Samba audit operation was timestamped after the corresponding Zeek connection interval in 32 of 76 matches. For MAC-MROSS-02’s manifest read, `zeek-core/conn.json` line 11768 records an orderly close around 18:42:15.478 and zero missed bytes. The server records the successful open at 18:42:16.171201 and read at 18:42:16.217986 in FILE-LNX-01 `syslog.log` lines 581–582. Clock skew, collector timestamping or audit delivery can affect a cross-source join, so this is a chronology defect in the supplied timestamps. It reinforces the first bullet and is counted as part of the same finding.
- [contract_gap] DC-01 Security 4624 record 28256088 and eCAR line 3492 both give `aisha.johnson`’s Type 3 logon source as `10.10.1.35:51377` at 17:00:10.914 and 17:00:10.895, respectively. The same LUID, `0x558f1a0`, is the subject of Service Install 4697 record 28256091 for `PSEXESVC`. The SMB and RPC flows visible at this time from that host to that DC carry client ports 54356 and 54357, respectively, across WFP, Sysmon, eCAR and Zeek. A separate authentication connection could account for the difference. The actual Type 3 source tuple has no corroborating connection in the supplied window, so the account-to-service link is stronger than the session-to-transport link.

## Evidence For Real

- On APP-INT-01, Zeek sees `10.10.1.35:58407 → 10.10.2.30:22` at 13:14:22.207618 under UID `CXjBxFnlP5EtYideXt`. APP-INT-01 `syslog.log` lines 18–20 and 80 supply the connection tuple, RSA public-key acceptance, PAM session open for local UID 2528, and its close at 14:01:14.270097 under sshd PID 3383760. The Zeek connection lasts about 46 minutes and 51 seconds. The same fingerprint appears for that user reaching other Linux targets, which fits normal reuse of a client identity.
- Each direction of Mac-to-Mac SSH has a unique originating source port, an orderly Zeek transport, destination auth, and endpoint shell evidence. The methods differ across the two directions, with keyboard-interactive/PAM into MAC-MROSS-02 and public key into MAC-MROSS-01. The paired destination eCAR logins and logouts preserve their own session IDs.
- The suspect Windows process access on WS-AJOHNSON-01 has a repeatable endpoint pivot. Security 4688/4689, Sysmon 1/5 and eCAR PROCESS CREATE/TERMINATE agree on the short-lived PID 6024. Sysmon 10 and 8 show the same source interacting with LSASS PID 4292. High integrity and a named user are visible in Sysmon, and the thread and process-open records can be distinguished from routine access to LSASS by system processes elsewhere in the bundle.
- An HTTP download at 16:03:13 links a proxy access record to the client-facing and upstream legs, Zeek HTTP responses, file analysis and PE parsing. The 51,561,383-byte response and SHA-1 stay consistent while the Zeek UIDs and FUIDs vary by sensor and leg. The transfer is observable independently of whether the endpoint later ran the executable.
- The baseline presents credible distractions. Snort yields 167 alerts, with many DNS suffix alerts and some scan, ICMP and TLS fingerprint events. Four potential-RAT JA3 alerts show the proxy IP as origin, so an alert-only hunt would require recovering the client leg before assigning endpoint ownership. Routine Zeek traffic includes DHCP renewals, mixed connection outcomes, SMB reads and writes, and SMTP STARTTLS with distinct SMTP and TLS stages.

## Detailed Analysis

### Scope and method

The supplied telemetry spans approximately 13:00–19:00 UTC on November 2, 2026. I counted 23 host directories with eCAR, 10 with Windows Security and Sysmon XML, 11 with Unix-style syslog, and two with macOS Endpoint Security, Unified Log and local shell history. Network sources include three Zeek sensors, two Snort sensors, one ASA perimeter log, and the proxy and external web access logs. The dominant host addresses associate `10.10.1.x` with workstations, `10.10.2.x` with directory and shared services, `10.10.3.x` with proxy/web hosts and `10.10.4.10` with DB-PROD-01. I counted nine distinct human-shaped `first.last` principal labels in eCAR LOGIN records and treated them as observed labels. Machine, service and local account namespaces have their own evidence.

The main source volumes were 38,296 eCAR records, 17,632 Windows Security events, 11,422 Sysmon events, 23,137 Zeek conn rows, 25,679 ASA lines, 4,367 syslog lines and 4,493 proxy access lines. The macOS sources included 349 Endpoint Security notifications and five Unified Log exports. eCAR contributes some host/session views and the Zeek sensors can overlap, so the record counts describe collection volume. None of the conclusions depends on interpreting a deliberately selected event set as comprehensive. I kept native and normalized endpoint timelines distinct and used explicit scope, tuple, handle, UID or LUID when available.

### Samba and macOS file pivots

I joined Zeek `smb_files.json` operations for `10.10.2.21` to successful `smbd_audit` events by client IP, share, operation and normalized file path. I required one candidate within five seconds and used each audit row once. The sample contained 42 opens, 25 reads and nine writes. Offsets ranged from about 1.489 to 1.704 seconds, with a 1.587231-second median. Example matches follow. All timestamps are UTC.

| Zeek UID and operation | Zeek record and timestamp | FILE-LNX-01 `syslog.log` record and timestamp | Offset |
| --- | --- | --- | --- |
| `CjeRVv4QqNRbxTRYI` open | Line 2 at 13:15:00.293127 | Line 41 at 13:15:01.781873 | +1.488746 s |
| Same UID read | Line 3 at 13:15:00.487216 | Line 42 at 13:15:01.975962 | +1.488746 s |
| `CzLH0KYTsNIZ7vNpC` open | Line 135 at 16:37:47.399541 | Line 348 at 16:37:49.087360 | +1.687819 s |
| Same UID write | Line 136 at 16:37:47.508314 | Line 349 at 16:37:49.196133 | +1.687819 s |
| `CubgGVdPF4EBbEWxu7` open | Line 259 at 18:42:14.592273 | Line 581 at 18:42:16.171201 | +1.578928 s |
| Same UID read | Line 260 at 18:42:14.639058 | Line 582 at 18:42:16.217986 | +1.578928 s |

A collector that adds a common timestamp translation to each transaction could produce this pattern. An independent server VFS clock and wire sensor should generally preserve some independent variation in request handling, audit timing and network observation within a transaction. The variation in offset by transaction alongside near-identical intervals within transactions is what changed the verdict.

The manifest path remains a usable hunt pivot. MAC-MROSS-01 eCAR lines 269 and 274 show PID 43411 reading and PID 43623 writing `/Volumes/ClinicalResearch/Integration/Manifests/pipeline-manifest.json` at 15:11:25.937 and 15:13:15.780. Zeek records the read and write as different connections with different directions and extracted content hashes. Samba attributes both to `maya.ross` from `10.10.1.41`. MAC-MROSS-02 eCAR line 579 records a read from the same mounted path at 18:42:16.293 under PID 38641. Samba maps this access from `10.10.1.42` to `maya.ross`, UID 2176. Native Mac SSH process events elsewhere name local effective UID 501. Those are observed identities at their respective boundaries. The transfer records establish a read, a subsequent write, and a later read from another machine. The records supply no payload semantics from which to judge whether the content change was authorized or harmful.

### macOS remote sessions and policy outcome

| Source and destination | Network visibility | Endpoint evidence |
| --- | --- | --- |
| MAC-MROSS-01 `10.10.1.41:60273` to MAC-MROSS-02 `10.10.1.42:22` | `zeek-core/conn.json` line 2207, UID `CDvBRGyoK0lyWYv2iG`, opens 14:24:26.697348 and lasts 632.035496 s | Destination eCAR inbound FLOW at 14:24:27.441, Unified Log accepts keyboard-interactive/PAM for `maya.ross` at 14:24:36.298829, native ES has PID 244 execute `/bin/zsh` at 14:24:36.409, and eCAR has session LOGIN at 14:24:37.258 and LOGOUT at 14:35:14.386. |
| MAC-MROSS-02 `10.10.1.42:50611` to MAC-MROSS-01 `10.10.1.41:22` | `zeek-core/conn.json` line 6697, UID `C3aM8vjGELjRs5yZl8`, opens 16:02:01.658952 and lasts 957.599005 s | Destination eCAR inbound FLOW at 16:02:02.980, Unified Log accepts ED25519 public-key auth for `maya.ross` at 16:02:07.892449, native ES has PID 49193 execute `/bin/zsh` at 16:02:08.083, and eCAR has session LOGIN at 16:02:09.495 and LOGOUT at 16:18:11.839. |

The same MAC-MROSS-01 Unified Log records AppleSystemPolicy saying it “would not allow” PID 47104 to run the MeetingAssist app executable at 15:42:09.009673. I treated this as evidence of the reported policy outcome, with no successful child execution attributed to that PID. Both Macs have eCAR CREATE and DELETE records for an endpoint inventory LaunchDaemon plist attributed to host-specific root shell process IDs. Native Endpoint Security also shows subsequent `launchd` to `xpcproxy` to `sw_vers` executable transitions on both Macs. These records support file and process observations. Registration, activation of a specific launch item and unload require attribution to that item. Shared managed activity is plausible and did not affect the score.

### Windows process and remote-service pivots

On WS-AJOHNSON-01, Sysmon 1 record 31194 starts `ms-index-service.exe` at 16:45:04.1785958 as `MERIDIANHCS\aisha.johnson`, with high integrity and LogonId `0x26fcbc7`. Sysmon 10 record 31195 shows PID 6024 opening LSASS PID 4292 at 16:45:07.1919959 with `GrantedAccess=0x1FFFFF`. Sysmon 8 record 31196 shows a remote thread from the same source PID to the same target at 16:45:07.3358464. The source terminates at 16:45:11.8827300 under the same ProcessGuid. eCAR lines 765 and 774–777 and Security records 130728–130729 support the pivot. That is evidence of unusual access and a remote thread. Credentials obtained, if any, are unresolved.

At 17:00 on DC-01, Security 4624 and 4697 join the Type 3 logon to service installation by LUID. WFP records 28256087 and 28256090, Sysmon records 3292129 and 3292130, and Zeek UIDs `CJdSrz2LwU0DDthTOE` and `CiZ8JX4hfz2A3in90EV` support contemporaneous SMB and RPC. Sysmon 11 record 3292131 observes `C:\Windows\PSEXESVC.exe` created under `System` at 17:00:11.7106048, Security 4697 names LocalSystem as the service account, and Sysmon and Security subsequently record the service executable and its child under SYSTEM. This supports remote-service execution as an investigative hypothesis. The endpoint join by LUID and process parentage survives the source port problem described above. The same account label appeared in both phases. Linking the earlier LSASS interaction to the later credential use would require additional evidence.

### Context for signal and volume

The proxy record at 16:03:13, line 2169, attributes a successful Citrix installer download to client `10.10.2.10`. Zeek core UID `Cwixn2B80esGsA6MH3`, DMZ client-leg UID `CNA92aUNbd7opKURKU`, and DMZ upstream UID `CNajVnsS7f9IMuI8tF` all carry the same body length, 51,561,383 bytes. The three file records give SHA-1 `09d56162f3b2b261d6c3eb0141be6cd6a9d295c6`, and the PE records identify AMD64 Windows GUI binaries. A download from a directory server merits investigation given its role. The supplied evidence shows transfer and a client-side connection to the proxy. Retention and execution on the endpoint remain open.

I also matched Linux SSH acceptance to TCP/22 by source IP, ephemeral port and time. Forty-one of 50 accepted-auth lines had a match within 60 seconds. Some had sensor duplicates and all matched candidates were `SF`. The nine unmatched lines all occurred in the final hour, and collection boundaries can account for some transport rows. I used this check to establish how often the pivot worked in the supplied subset.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on the score |
| --- | --- | --- | --- |
| `distribution_texture` | FILE-LNX-01 Samba VFS audit and Zeek SMB | 76 pairs, 40 UIDs, 10 clients | High. 31 of 32 multi-operation UIDs preserve relative timing within one microsecond despite a varying offset by transaction. |
| `contract_gap` | Samba VFS audit and Zeek TCP/SMB | 32 of 76 matched operations timestamped after connection end | Reinforces the timing finding. I counted it together with the offset pattern. |
| `contract_gap` | Windows Security and eCAR session records against WFP, Sysmon and Zeek transport | One investigated DC-01 Type 3 logon and service installation | Moderate. The account-to-install join holds. The logon’s advertised ephemeral port cannot be linked to either contemporaneous SMB or RPC connection. |

## Realism Score by Category

- **Field format accuracy:** 8/10 — The investigated fields supported native Windows XML, Zeek and macOS joins and maintained sensor-specific IDs.
- **Temporal patterns:** 5/10 — The Samba timestamps preserve wire spacing at near-microsecond precision and regularly place audit events after the transport interval.
- **Cross-source correlation:** 7/10 — SSH, proxy, process and SMB entities pivot well. Samba timing and the DC Type 3 source port limit two higher-confidence timeline joins.
- **Behavioral realism:** 8/10 — Process privilege context, alternate SSH auth methods, background service activity and alert noise support plausible triage.
- **Environmental consistency:** 8/10 — Host roles, subnet placement and traffic largely fit a mixed workstation, server, directory, database and DMZ environment.

## Recommendations

- If this were synthetic, give Samba VFS operations and Zeek wire observations distinct occurrence and reporting times. Derive them from their positions in the SMB request/response lifecycle, and preserve plausible independent timestamp variation between operations on the same connection. One regression check should detect near-exact translation of an entire transaction across sources. Another should flag effects recorded after completed transports when no distinct source clock or delivery delay explains the reported timestamps.
- If this were synthetic, carry the actual transport tuple into the DC network logon when the logon is caused by that transport. If it uses a separate connection, associate the separate tuple with its own corroborating evidence when collected. Verify the pivot from DC-01’s Security `IpPort` to endpoint and network records while retaining the already consistent `TargetLogonId` to service-install attribution.
