# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 84  
**Synthetic-Confidence Score:** 72

## Executive Summary

The dataset supports credible investigations from workstation execution through remote access and file staging. Two patterns suggest synthetic generation, especially a shared floor on PID growth across 13 Linux and Mac systems and recurring connection records whose timestamps fall after the final observed packet. Collection latency or timestamp rewriting could explain the ordering, so I weighted the PID distribution more heavily.

## Evidence For Synthetic

- [distribution_texture] Process IDs on every Unix-like host advance at least 1.5385 PID units per second over every tested interval of at least 30 seconds between consecutive observed eCAR process creations with nondecreasing PIDs. This covers 875 pairs across 11 Linux hosts and both Macs. Examples include `WS-LNGUYEN-01…/ecar.json` lines 651 and 653, with PID 3269878 at 17:30:12.352 and 3269980 at 17:31:18.649, and `MAC-MROSS-01…/ecar.json` lines 68 and 80, with PID 31082 at 13:18:54.074 and 32290 at 13:31:24.997. Servers, laptops, and workstations can all allocate processes continuously, but a shared lower envelope across these roles and operating systems is consistent with a time-based PID allocator.
- [contract_gap] In 656 of 3,815 joined outbound TCP eCAR `FLOW/CONNECT` records, the endpoint timestamp falls after the final packet reflected in every matching Zeek observation. There are 282 gaps over 0.5 seconds, covering the observed data's Windows, Linux, and Mac endpoints. For example, `FILE-LNX-01…/ecar.json` line 405 shows the `sssd` LDAP connect at 14:39:04.874, 1.438 seconds after `zeek-core/conn.json` line 2738 ends the same tuple. Native Windows records exhibit the same issue on sampled Kerberos tuples. This limits temporal pivots using the exported fields. Sensor clock bias, dispatch delay, and event timestamp semantics remain plausible explanations.

## Evidence For Real

- Native macOS execution notifications preserve fork and exec transitions, stable PIDs across exec, and changing audit-token PID versions. On `MAC-MROSS-01`, Endpoint Security lines 35–37 corroborate the process behind the proxy request using PID 33968, while lines 38–40 and zsh history entry 5 independently distinguish a later interpreter execution from the download.
- Complete SSH lifecycles preserve distinct authentication methods and host-local identities. The two Mac-to-Mac sessions share the correct port on opposing endpoint views. A keyboard-interactive PAM login on `MAC-MROSS-02` and a later public-key login on `MAC-MROSS-01` both fit their transport and native user-shell timing.
- Ordinary activity gives credible alternative explanations for alert and file-access pivots. `FILE-LNX-01…/syslog.log` includes multiple principals using the same research manifest and records a sharing violation around 15:26. `APP-INT-01…/syslog.log` shows scheduled sysstat jobs and parallel SSH sessions under other accounts during the Mac-to-Linux activity.
- The traffic mix varies by observation point. The database sensor has 438 connection records, 262 of them from the external web server tier to the MySQL service. The core sensor includes LDAP, Kerberos, SMB and DHCP. On the latter, `zeek-core/dhcp.json` line 8 records the `10.10.1.21` renewal at 13:32:45.622857 with a 3,600-second lease, ahead of the corresponding Linux dhclient DHCPACK in `WS-LNGUYEN-01…/syslog.log` line 33 at 13:32:46.163.

## Detailed Analysis

### Scope and analytic method

The eCAR files cover 13:00:03.420 through 18:59:58.083 UTC on November 2, 2026, with 37,518 records across 23 endpoints. I identified ten Windows hosts by Security and Sysmon XML, eleven Linux hosts by syslog and process paths, and two Macs by their separate Endpoint Security, Unified Log, and zsh exports. The eCAR success-labelled login records cover 23 distinct principal strings, including persons, service identities, machine accounts, and built-in principals. That is a count of observed names. The records support client addresses in `10.10.1.x`, directory and internal services in `10.10.2.x`, web and proxy infrastructure in `10.10.3.x`, and a database tier in `10.10.4.x`. I did not infer subnet masks or exact OS releases from the names.

I used process identity and session identifiers within each host, and address/port tuples across hosts and sensors. Zeek provides 22,955 connection rows across core, DMZ and database sensors. Those include overlapping observations. The proxy has 4,446 request records, ASA has 25,683 records, and Snort has 173 alerts across two sensors. These volumes support simultaneous administrative, application, and security activity. The six-hour export offers limited evidence about full-day collection or long-term baselines.

### Download, execution, and policy on the Macs

The proxy records successful requests for platform-specific connector files from the same support origin. The Mac, Windows and Linux requests appear at 13:48:44, 14:45:39, and 15:12:27 in `PROXY-01…/proxy_access.log` lines 539, 1104 and 1326. The Mac request is tied to client `10.10.1.41:62411`. That tuple matches the Mac eCAR curl PID 33968 in lines 112–116 and `zeek-core/conn.json` line 1531. The endpoint separately records the file creation in Downloads. A second native PID, 34002, execs the shell interpreter at 13:49:08.207, and zsh history identifies the downloaded file as the interpreter input. This supports execution of an interpreter with that file as input. The visible evidence leaves the script's downstream effects unresolved.

At 15:42:09.009673, `MAC-MROSS-01…/macos_unified_log.ndjson` line 2 records an AppleSystemPolicy message saying policy would not allow PID 47104 to run `MeetingAssist`. That message supports a blocked attempt. Attribution of execution or effects would require a separate successful observation. Separately, the normalized endpoint records show the creation and later deletion of an inventory plist on both Macs. Those are file operations. Registration, activation, and unload each require distinct evidence.

### Remote access and staged file

- At 14:24:26.071832, core Zeek UID `Cu8FSk4bDMa3407Yu4H` records `10.10.1.41:51394 → 10.10.1.42:22`. The destination Mac records keyboard-interactive/PAM acceptance at 14:24:33.754805 and Endpoint Security records PID 235 execing zsh at 14:24:33.884. The reverse connection has its own tuple and UID `CNDiBLhD3OsZHjHItfV` at 16:02:00.124115, followed by public-key acceptance at 16:02:07.101600 and shell execution at 16:02:07.299. The two directions represent separate authenticated sessions.
- The same local Mac user appears as Linux UID 2176 on `APP-INT-01`. On the later Mac-to-app connection, core UID `CqSxM1FfVHZK0tCzI4g` starts at 17:48:40.104568, the app's syslog records password acceptance at 17:48:54.025663, and eCAR captures the user shell in SSH session 325. The later root database connection belongs to a different APP-INT-01 session. Its eCAR process record at 18:14:41.142 carries session 176 and logon ID `0x15270d61`, which trace to the root login from `10.10.3.10:60189` at 15:15:13.321 in the same file. This distinction matters for attributing the database access.
- The database authenticates root from the application host at 18:15:05.175509 in `DB-PROD-01…/syslog.log` line 183. Database eCAR lines 516–525 capture the dump, compression, and file read by the transfer process. Zeek core and database sensors both see the return SSH transfer on source port 33476. APP-INT-01 observes the same archive basename in its staging directory at 18:16:09.176. At 18:18:57.428532, core Zeek sees the SMB write within UID `Ce9ceyQDjthiSoJbQn`, and `files.json` line 601 observes 25,406 bytes under FUID `FVpn2d7qm79fEVVP6J2`. FILE-LNX-01 syslog lines 512–514 record the server-side open/write/close under `svc_mhsync`. Path, time, and transfer provenance support internal staging. A complete hash comparison to the database-side source file or proof of delivery beyond the observed share would require further evidence.
- Windows affords similarly direct pivots. DC-01 Security event 4697 at 17:00:12.4120318 and its eCAR service create at 17:00:12.344 both identify `PSEXESVC` and `aisha.johnson`. Later Security events 4720 and 4728 at 17:15:06.1172109 and 17:15:12.0538583 associate `svc_dirsync` with account creation and Domain Admins membership. Those are individually attributable to the audit subjects. A common operator across the Windows and Mac paths would require additional identity evidence.

### Timestamp checks and process-ID distribution

I joined actor-attributed outbound eCAR TCP connects to Zeek on the exact four endpoint fields and a three-second start-time window. I retained positive-duration Zeek connections marked `SF` and compared the endpoint time with the latest `ts + duration` from all matched sensors. None of the joined tuples had multiple candidate rows from the same sensor. The 656 post-close observations span 11 endpoint hosts and nine destination ports. For 568 of them, every matching sensor reports `missed_bytes=0`. A native example uses the tuple `10.10.1.34:50541 → 10.10.2.10:88`. `zeek-core/conn.json` line 11950 reports UID `CpEMq1bftQQVowAWKpV` ending at 18:51:12.364398. DC-01 Security 5156 record 432 and Sysmon 3 record 3293771 follow at 18:51:12.4643945 and 18:51:12.4848368. The source workstation's 5156 record 237065 is stamped 18:51:13.1513608, alongside eCAR line 692 at 18:51:13.147. This is a mismatch between the exported connection-event timeline and packet timeline. It can result from a clock offset or audit/rendering delay, and I did not treat it as an impossible underlying network event.

The SMB archive pivot shows the operational consequence. Zeek sees the wire write at 18:18:57.428532 and the final packet at 18:18:57.817460. The sender's eCAR `FLOW/CONNECT` and local archive read appear at 18:18:58.129 and 18:18:58.576. The receiver eCAR successful SMB login is also at 18:18:58.576. The path and tuple establish the relationship, but comparing raw timestamps alone would place the local read and authenticated session after the packet exchange.

I also compared numeric PIDs between consecutive normalized process creation records on each Unix-like host. Of the 875 nondecreasing pairs at least 30 seconds apart, none advances more slowly than 1.5385 PID units per second. Restricting the comparison to gaps of at least 60 seconds yields 739 pairs with the same minimum and a median of about 2.285. In that longer sample the sole decreasing pair is a visible Mac wrap from 97264 to 219. The effect spans different roles. For example, `LOG-MON-01…/ecar.json` lines 990 and 996 advance 222 PID units in 142.470 seconds. PID distance is a noisy proxy for allocations, and collection may omit process creations. The observation is the repeated lower bound across varied workloads and machines, leaving a common modeling or PID-remapping process as a plausible explanation.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on the score |
| --- | --- | --- | --- |
| `distribution_texture` | eCAR process creation | 875 consecutive nondecreasing PID pairs over at least 30 seconds on 13 Linux and Mac endpoints | Strongest indicator. The same lower envelope spans workstations, file servers, application and database hosts, mail, and monitoring infrastructure. |
| `contract_gap` | eCAR, Windows WFP and Sysmon, Zeek | 656 of 3,815 matched TCP session records on 11 hosts, plus native confirmation on sampled Kerberos tuples | Moderate. Exported timestamps misorder short transactions. Clock offsets or collection delay could account for the discrepancy. |

## Realism Score by Category

- **Field format accuracy:** 9 — Sampled native Windows event IDs and Mac process identities support expected pivots, with distinct Endpoint Security and Unified Log semantics.
- **Temporal patterns:** 6 — Application and session ordering generally works, with a shared PID-growth floor and recurring subsecond timestamp inversions.
- **Cross-source correlation:** 8 — Proxy, Zeek, SSH auth and Samba agree on identity and tuple, with short exchanges requiring care about clocks.
- **Behavioral realism:** 8 — Host-local privilege and session boundaries hold, and several file and identity operations have corroborating effects.
- **Environmental consistency:** 8 — Traffic distribution and service roles fit the topology visible in the records.

## Recommendations

- If synthetic, vary process allocation by measured host and workload activity, including idle and burst intervals. Test the distribution of PID increments across Linux and macOS endpoints and retain valid fork, exec, exit, and wrap behavior.
- If synthetic, preserve an occurrence timestamp for endpoint connect and file operations and record observation or ingestion time separately when modelling delayed reporting. Use the short Kerberos and SMB examples to verify that a hunter can recover the order without relaxing exact-tuple pivots.
