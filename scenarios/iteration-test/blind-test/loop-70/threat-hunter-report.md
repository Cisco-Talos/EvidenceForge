# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 91  
**Synthetic-Confidence Score:** 78

## Executive Summary

The records support useful hunts across Windows, Linux, macOS, and the network. I judge the set likely synthetic because the same download-timestamp inversion recurs on three platforms, SMB authentication timestamps repeatedly fall outside their keyed network sessions, and Kerberos ticket encryption varies unusually evenly across stable client and service groups.

## Evidence For Synthetic

- [distribution_texture] Successful Event 4769 records on both domain controllers mix AES256, AES128, and RC4 broadly, including within a single requesting principal, source IP, service account, and ticket-option combination. Of 130 groups with at least five events, 126 used multiple encryption types and 81 used all three. DC-02 records 25378186 and 25378190 show the same DC-to-DC tuple of identity fields switching from AES256 to RC4 within 1.246 seconds.
- [contract_gap] The same downloader and local artifact are visible before the associated client-to-proxy connection on all three platforms. On WS-MCHEN-01, native Sysmon Event 11 timestamps the creation of `connector-check.exe` at 14:45:36.418, 2.762 seconds before Event 3 for the same curl process GUID. Zeek puts the keyed connection later still, at 14:45:39.288 in the DMZ. Linux and macOS repeat the ordering in normalized telemetry. A locally created or truncated empty path and delayed observations are possible, but the recurrence across these three pivots makes the recorded file creation a poor timestamp for the arrival of downloaded content.
- [contract_gap] In 10 of 39 exact-tuple Samba login pivots to FILE-LNX-01, the normalized successful login is stamped after the matched Zeek TCP close. The archive write at 18:18 is also logged on the wire 278 ms before the only visible DC Windows credential validation for the account and workstation. This is a systematic observation-time problem for short SMB sessions, with collector latency or source-clock differences plausible.
- [environment_or_collection_plausibility] Seven Linux server-role hosts show `snapd-desktop-integration` task completion, refresh checks, or configuration hooks in `syslog.log`. Examples are APP-INT-01 at 13:05:09.258186, FILE-LNX-01 at 13:00:01.647292, and WEB-EXT-01 at 13:12:54.259641. A shared installed image could account for the package, but the broad placement across web, mail, proxy, file, app, and monitoring roles weakens role-specific baseline plausibility.
- [weak_signal] `zeek-core/smb_mapping.json` line 87 has the 17:35:24.872496 mapping for UID `CD9xDzyz3w5Fe6tyOz` without a corresponding connection row in that sensor's supplied export. Both endpoints record the same transport tuple, so the observed gap is in the network export. Selective retention or record loss could explain one outlier.

## Evidence For Real

- Native evidence supports several independent pivots. An outside HTTPS request maps to a web access record, a TLS connection, Apache parentage, and a socket held by the resulting shell. The later SSH pivot from the web server is visible in ASA, both Zeek vantage points, two endpoints, and destination SSH authentication.
- The Linux-to-Samba transfer preserves the distinction between client process identity and network identity. On APP-INT-01 the SMB client is local `root`, while the FILE-LNX-01 audit for the same transfer names directory account `svc_mhsync`. DC-02 Event 4776 independently shows successful account validation. The large SSH and SMB transport byte counts are consistent with the recorded 900,724-byte SMB write.
- The Mac SSH exchange is traceable in both directions, including accepted keyboard-interactive/PAM in one direction and accepted ED25519 public key in the other. The server-side Endpoint Security notifications show an SSH service chain and a UID 501 shell after acceptance. Unified Log records a separate blocked `MeetingAssist` launch, with no matching successful execution observed.
- Background activity has source- and role-specific texture. DNS includes successes, negative answers, and server failures. WEB-EXT-01 syslog line 1 blocks the scan SYN from `185.220.88.13:15098` at 13:00:07.668765, while ASA lines 7–8 show the NAT-mapped tuple building and then timing out with zero bytes. The two domain controllers contribute 11,538 of the 17,048 Windows Security records. The perimeter and database Zeek sensors show very different volumes and service mixes.

## Detailed Analysis

### Collection scope and baseline

The main network observation window is November 2, 2026, approximately 13:00 to 19:00 UTC. There are 23 endpoint directories with normalized eCAR records, comprising ten with Windows Security and Sysmon XML, eleven with Linux syslog, and two with macOS Endpoint Security and Unified Log. Bash and zsh history are available for selected accounts. Network sources include core, DMZ, and database Zeek, two Snort feeds, ASA, proxy access, and Apache access. The exports contain 36,718 eCAR rows, 17,048 Windows Security events, 11,113 Sysmon events, 4,277 Linux syslog messages, and 22,403 Zeek connection observations across sensors. The 337 macOS Endpoint Security rows and five Unified Log rows support individual pivots within a narrower apparent collection scope. The visible macOS rows advertise Endpoint Security message version 11. The operating system build is unverified, and HTTP user-agent platform strings do not identify it.

The host and protocol observations place workstations on `10.10.1.x`, directory and application services on `10.10.2.x`, web and proxy in the `10.10.3.x` DMZ, and the database on `10.10.4.x`. Zeek sees 269 distinct addresses across those ranges, 254 in `10.10.2.x`, where one scanning source probes nearly the full subnet. That figure describes addresses seen in packet tuples. The endpoint collection covers 23 named hosts, and the visible authentication records identify ten named user principals plus local, machine, and service accounts.

Core Zeek hourly connection counts are 1,661, 3,156, 1,597, 1,776, 2,016, and 1,768. The second-hour peak reduces to 1,867 when excluding `S0`. WEB-EXT-01 accounts for 1,237 core `S0` records and 1,237 distinct destination-IP/port pairs between 14:40:12.910 and 16:32:07.242, concentrated on five ports. A systematic scanner explains that pattern. Long-running background service categories, periodic maintenance, disabled-account noise, and UFW drops also have usable evidence. The uniform ten-minute sysstat series on ten Linux hosts is corroborated by cron logs and is consistent with a common schedule.

For the Windows baseline, Event 4769 encryption distributions are 698 AES256, 138 AES128, and 155 RC4 on DC-01, and 683, 154, and 158 on DC-02. I grouped by controller, requesting principal, source IP, service name, ticket options, and status, then filtered to groups with five or more records. For example, 81 successful DC-02$ requests to DC-01$ from `10.10.2.11` with `TicketOptions=0x40810000` split 48 AES256, 18 AES128, and 15 RC4. On DC-02, events 25378186 and 25378190 at 13:29:47.5001497 and 13:29:48.7459941 show DC-01$ to DC-02$ from `10.10.2.10`, the same service SID and options, but different encryption. Source ports differ, and the supplied version 0 audit rows do not include client-advertised encryption types. This leaves room for differing negotiation inputs. The breadth and proportions across groups, including the machine-to-machine stream, drive the finding.

### Web foothold and Linux lateral movement

`WEB-EXT-01/web_access.log` line 417 shows a POST from `185.70.41.45` to the application's upload endpoint at 14:20:17 returning 200. `zeek-dmz/conn.json` shows incoming TLS from `185.70.41.45:55763` at 14:20:17.412765, on the same tuple as endpoint FLOW line 871. Endpoint eCAR then shows Apache spawning a shell under `www-data` at 14:20:19.176. A resulting Bash process, PID 3058177, owns a flow to `45.33.32.30:8443`, visible in the DMZ Zeek capture at 14:20:22.831409. The parentage and outbound socket make execution a stronger inference than the HTTP status alone. The SQL error at 14:20:22.789721 references remote port 53218, a different socket from the selected upload pivot. A later root SSH login at 14:39:38.885224 comes from an internal workstation at `10.10.1.36:52594`. These observations independently support hunting for web execution and reviewing privileged login activity. Their causal relationship is unresolved.

The same web server later connects to APP-INT-01 as `10.10.3.10:58042`. Zeek core UID `CW66Bg5JvhgyTwEttH` begins at 15:14:54.968847, ASA connection 1685589 is built at 15:14:54, and APP-INT-01 sshd accepts a password for root at 15:15:06.238672. Both Snort sensors report a potential SSH scan on the tuple, while Zeek records an established connection and APP-INT-01 shows a successful session and root shell. The transport evidence disambiguates an alert that could otherwise be treated as a failed probe.

### Database collection and SMB staging

APP-INT-01 uses this root session to reach DB-PROD-01 over `10.10.2.30:40630 → 10.10.4.10:22`. Zeek core and DB open the connection at 18:14:55.140249 and 18:14:55.210577. DB-PROD sshd accepts root at 18:15:06.321558. DB eCAR shows `mysqldump` creating `/tmp/rpt_0318.sql` at 18:15:15.364. The root history records compression between the dump and transfer activity. An SCP process reads the archive and the reverse SSH transport from `10.10.4.10:57388` carries 910,197 origin bytes. APP-INT-01 then records an sshd-owned create of `/tmp/.cache/rpt_0318.sql.gz` at 18:16:16.916. This evidence supports internal movement of the archive.

The next pivot is `10.10.2.30:38152 → 10.10.2.21:445`, Zeek core UID `CimZUUEtcoOXsoiMMv`. Its start is 18:18:56.456764, its file write at 18:18:57.042167 records 900,724 bytes, and its computed TCP close is 18:18:57.459891. DC-02 Event 4776 record 25385886 at 18:18:57.3204215 validates `svc_mhsync` with workstation `APP-INT-01`. FILE-LNX eCAR then timestamps inbound FLOW at 18:18:58.221, successful SMB login at 18:18:58.249, and the server write at 18:18:58.534. Samba audit confirms the open, write, and close under `/srv/samba/ClinicalResearch/Integration/DB-Staging/` from the same origin address. The APP-INT client read at 18:18:58.250 also falls after the TCP close. The evidence supports staging on an internal share.

I compared each of the 39 SMB logins to the nearest core Zeek connection with the exact source address, source port, and FILE-LNX destination, with a maximum 30-second matching window. The observed start-to-login delay quartiles were about 1.79, 1.91, and 2.19 seconds. Ten login timestamps and thirteen of 99 matched inbound FLOW timestamps fall after the computed close. The same file path and transfer identity persist across sources, but the clocks or observation stages need calibration before interpreting this as a real-time causal sequence.

### Cross-platform connector downloads

| Host | Local file CREATE UTC | First observed DMZ Zeek transport UTC | Join |
|---|---|---|---|
| MAC-MROSS-01 | 13:48:44.043, eCAR line 90 | 13:48:44.084651, UID `CmOKDxrPClFdCI3nqr` | Curl PID 33968, port 57522, proxy GET returns 952 bytes |
| WS-MCHEN-01 | 14:45:36.418, Sysmon Event 11 record 525391 | 14:45:39.288119, UID `CdTvWuIJPf8pvFbNEdn` | Curl PID 7872, process GUID `{7b2a0e3f-a20f-6ae8-4502-0000d9354846}`, port 57784, proxy GET returns 122,659,093 bytes |
| WS-LNGUYEN-01 | 15:12:27.302, eCAR line 274 | 15:12:27.485632, UID `CnFJKqGZJa5jDdgKfL` | Curl PID 3252590, port 59030, proxy GET returns 11,302 bytes |

Proxy access lines 334, 952, and 1135 show three related artifact names retrieved from the same support host. The Windows case supplies the strongest comparison because the native Sysmon network event 525395 shares the file event's process GUID and occurs 2.762 seconds later on the same host. Windows Sysmon Event 1 record 525400 independently establishes execution of the downloaded path at 14:46:18.733. Linux eCAR line 285 shows execution of `/tmp/connector-check` at 15:13:06.381. On macOS, Endpoint Security line 39 shows Bash receiving the downloaded script path as an argument at 13:49:08.208228459, with a corresponding zsh history entry and normalized process observation. This supports script invocation. Successful side effects require their own observations. The `MeetingAssist` policy refusal at 15:42:09.009673 on the same Mac concerns a different executable. The available rows do not establish its activation or connect it to the script.

### Windows privilege indicators and lifecycle control checks

On DC-01, Security Event 4624 record 28255947 at 17:00:10.9151047 shows a type 3 logon for `aisha.johnson` from `10.10.1.35`, with LogonId `0x6f8f852`. The source port is unspecified in the Security event. Zeek core sees that source open SMB to DC-01 at 17:00:12.158229. Sysmon records the service binary being created at 17:00:13.2388389, Security Event 4697 binds the service installation to the network logon at 17:00:13.5456162, and Sysmon records the service image starting under SYSTEM at 17:00:25.7961367. The account-creation and Domain Admins add at 17:15 use the same target SID ending in `-1846`. Event 1102 logs the Security audit clear at 18:42:23.4604587 and resets the record sequence, while a later Event 4726 identifies the account deletion. On DC-02, Event 4697 identifies the separate `DirectoryCacheSvc` install under `marcus.chen`. These are independently meaningful account, service, and audit changes. Their malicious intent and common operator remain inferences.

Across all ten native Sysmon exports, tested Events 3, 7, 11, 13, and 22 with matching visible Event 1 or 5 process GUIDs did not occur outside the recorded process interval at a 1 ms tolerance. Both Mac Endpoint Security exports also had no tested use after observed exit for a matching PID and PID version, and the SSH sample on each host preserved transport, acceptance, and user-shell order. Tests were restricted to visible lifecycle relationships. The timing defects reported above coexist with generally good process and connection lifecycles.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Weight in score |
|---|---|---|---|
| `distribution_texture` | Windows Security 4769 | 1,986 events on two DCs, with broad mixing within 126 of 130 groups containing five or more successful requests | High. The same three encryption types recur across stable identity and service groups, including close DC-to-DC observations. |
| `contract_gap` | Windows Sysmon, endpoint eCAR, Zeek, proxy | Three keyed downloads on three endpoint platforms | Moderate to high. Same-host Sysmon corroborates the largest inversion. An empty output path or source timing semantics remain possible. |
| `contract_gap` | Zeek SMB, Samba, eCAR, Windows Security | 10 of 39 keyed Linux SMB logins after the Zeek close, including an archive-transfer pivot | Moderate. Joins work, but short sessions expose an observation timestamp problem. |
| `environment_or_collection_plausibility` | Linux syslog | Desktop integration package activity on seven server-role hosts | Low to moderate. Shared provisioning could explain the package distribution. |
| `weak_signal` | Zeek SMB mapping and connection exports | One unmatched core SMB mapping with endpoint transport corroboration | Low. Selective collection or loss is plausible. |

## Realism Score by Category

- **Field format accuracy:** 9 — Parsed native structures and identifiers support the observed workflows, including process GUIDs, PID versions, and Windows audit succession.
- **Temporal patterns:** 6 — Background cadence is plausible, while the repeated download and SMB clock inversions complicate forensic ordering.
- **Cross-source correlation:** 8 — Tuple, path, process, and identity joins work across the sources I tested, with residual SMB timing and export gaps.
- **Behavioral realism:** 8 — The shared service infrastructure, alternative credential paths, and ordinary operating noise support realistic hunts. Kerberos encryption texture weakens the identity baseline.
- **Environmental consistency:** 7 — Role and segment mix is largely coherent, though desktop integration on seven server roles warrants scrutiny.

## Recommendations

- If synthetic, condition Kerberos ticket encryption on client advertisement, service account keys, and domain policy. Test stability for busy client, service, and ticket-option combinations.
- If synthetic, represent output-path creation and received file content as separate observations when the file opens before data arrives. Verify their placement against the keyed proxy tunnel and connection events on Windows, Linux, and macOS.
- If synthetic, align short SMB flow and authentication timestamps or expose occurrence and observation times separately. Preserve the order between directory validation, session establishment, and file operations when those facts are available.
- If synthetic, make Snap package activity role-specific or reflect the shared image explicitly in its visible runtime behavior. Check the collection path for the orphaned SMB mapping if complete network pivots are expected.
