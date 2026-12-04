# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 91  
**Synthetic-Confidence Score:** 76

## Executive Summary

The strongest authenticity signal is in macOS Endpoint Security, where three clusters of distinct shell forks on two Macs repeat the same submicrosecond clock phase within each cluster and agree with the whole-second shell-history timestamps. That pattern suggests that some observations were retimed or replayed onto a common study timeline. The Windows RDP and Linux and Mac SSH pivots otherwise preserve host, account, transport, and process relationships well enough to support a practical investigation.

## Evidence For Synthetic

- [distribution_texture] Native-style macOS Endpoint Security timestamps carry a recurring whole-second placement signature in human-facing shell activity. On MAC-MROSS-01, `macos_endpoint_security.ndjson` lines 38, 41, 44, and 47 record shell forks at **13:48:41.198588334**, **13:49:08.198588166**, **13:49:43.198588671**, and **13:50:02.198588398** UTC. The subsecond spread is 505 ns despite intervals of 27, 35, and 19 seconds across four different executables. A second cluster on that host, lines 59, 62, and 65, stays within 614 ns of the same phase across 38- and 29-second gaps. On MAC-MROSS-02, lines 83, 86, and 89 stay within 496 ns across 22- and 41-second gaps. The corresponding `maya.ross.zsh_history` records carry the same integer seconds and the fork events' `mach_time` deltas track those shifts at roughly 24 million ticks per second. Independent actions can line up on a common clock, but the recurrence across three bursts, with two different shells and several apparent interactive utilities, favors replay or retiming over native scheduling. This can arise in a mixed dataset that retained authentic source fragments.
- [contract_gap] `zeek-core/smb_mapping.json` line 95 at **17:35:24.870253** gives UID `CA85o9gpoNb3K428f8` to an SMB mapping for FILE-SRV-01's `ClinicalExports` share. The associated TCP tuple is **10.10.1.22:33957 → 10.10.2.20:445**. No Zeek connection stream contains that UID or matching tuple. FILE-SRV-01 Security records **273426**, **273427**, and **273428** record the same source IP and port for network logon, share access, and an access check. FILE-SRV-01 `ecar.json` line 1056 also records the exact tuple. The gap breaks a pivot inside Zeek for a transaction that the mapping analyzer and server both observed. A dropped, filtered, or unflushed connection row could explain one case, so this carries moderate weight.
- [distribution_texture] Of 54 successful SSH logins in eCAR on ten target hosts, all followed the nearest matching inbound TCP/22 flow by **5.469–15.101 seconds**, with a median of **9.513 seconds** and a middle 50% between **8.478 and 10.180 seconds**. The same narrow lag band covers workstation-to-server public-key use, interactive password and PAM cases, and a server-to-server transfer. For example, APP-INT-01 eCAR lines 405/407 place a password login **14.321 s** after the inbound flow, and lines 825/827 place the DB-PROD-01 root public-key transfer login **5.892 s** after its flow. A shared observation policy or uniformly interactive captures could contribute. The lack of faster cases across this particular mix makes a common timing prior plausible.

## Evidence For Real

- The Mac SSH sessions have convincing independent details. Zeek sees established connections on both directions of the host pair, Unified Log distinguishes keyboard-interactive/PAM from public key, and Endpoint Security shows `launchd`, per-connection SSH helpers, child shells running as UID 501, actual child utility lifetimes, and ordered exits. Server eCAR carries the source port into session records and carries the local session ID into the shell and its descendants.
- Windows RDP shows an actual lifecycle that can be reconstructed. A 16:01 TCP session from 10.10.1.99 closes around 16:21, then a fresh source port reconnects around 16:45 to the same Windows logon ID. The Windows session persists between disconnect and reconnect. Zeek, Security, Sysmon, and eCAR independently supply network, process, and session anchors.
- Background conditions vary by role and source. Across the three Zeek sensors, the database sensor is dominated by TCP/3306 (**298 of 445** connection rows), while the core has substantial DNS, Kerberos, LDAP, and proxy traffic. Ubuntu/Debian-style syslog includes recurring sysstat cron and maintenance, postfix appears on mail hosts, and `FILE-LNX-01/syslog.log` contains 129 `smbd_audit` messages. Zeek DHCP includes multiple client lease lengths and repeated renewals.
- The macOS endpoint data includes ordinary application state transitions, including VS Code creating a zero-length file, then closing it as modified at 947 bytes with the same inode in MAC-MROSS-01 Endpoint Security lines 68–69. Lines 96–98 preserve the inode through a later atomic-save sequence using a temporary name and rename. These are useful file-identity details when testing alternatives to a malicious explanation.

## Detailed Analysis

### Scope and method

The main observed window is **2026-11-02, approximately 13:00–19:00 UTC**. I counted **22 endpoint host directories**, including ten with Windows Security and Sysmon XML, ten with Linux-style syslog, and two with macOS Endpoint Security and Unified Log. The telemetry provides examples of client, server, DMZ, and database activity across **10.10.1.*** through **10.10.4.***. Endpoint and DHCP evidence supports attribution of the two Macs to **10.10.1.41** and **10.10.1.42**. Normalizing case and removing domain qualifiers from eCAR session principals yielded 26 distinct displayed names, including ten human-style names. This is a count of displayed labels and can collapse distinct local and domain identities.

I counted **38,225** eCAR records, **17,390** Windows Security events, **11,454** Sysmon events, **23,841** Zeek connection rows across three sensors, **4,303** endpoint syslog lines, **5,029** proxy entries, **27,098** firewall lines, and **171** alerts across two Snort streams. Distinct sensor rows can describe the same connection. As a timing control, Windows Sysmon process creation and exit were joined by host and GUID. Among observed matching lifecycles across ten hosts, I found zero exits before their creation and zero timestamp violations for visible references to the matched processes. I also joined Zeek DNS, HTTP, TLS, SMB, and SMTP records to connection rows by sensor and UID. The cited SMB mapping was the only missing UID among those tested families. For matching rows, the supplied protocol fields agreed on the shared connection tuple.

### macOS download, execution, and remote sessions

The MAC-MROSS-01 script download is attributable. Proxy lines **663–664** link a successful CONNECT and inspected GET, with **3,535 response body bytes**, to client source port **53811** and tunnel `PT-603169b6f5b2f5f4`. Zeek core connection line **1612** supplies the same port and proxy tuple. MAC-MROSS-01 eCAR lines **177–179** associate the destination file `connector-check.sh` and that flow with curl PID **33968**. At **13:49:08.207342374**, Endpoint Security line **42** separately shows Bash PID **34002** launched with that script as an argument. Line **43** records a zero exit status. This establishes the observed interpreter invocation and exit, while child execution or effects require their own evidence. The distinct **15:42:09.009673** AppleSystemPolicy message references `MeetingAssist` and PID **47104**. That policy message supplies no process lineage, launch-item registration, or effect that links it to the earlier script.

At **14:24:24.203715**, Zeek core line **2472** opens `CMpBIF5TXpAordeenzf` from **10.10.1.41:49432** to **10.10.1.42:22**. MAC-MROSS-02 Unified Log line **2** records accepted keyboard-interactive/PAM at **14:24:36.538885**. Endpoint Security line **61** shows the session's zsh PID **244** at **14:24:36.633124286**, and eCAR lines **185** and **187–190** associate the shell with `0x138a4eb3`. The reverse path begins at **16:02:00.181769** in Zeek core line **6837**, from **10.10.1.42:63944** to **10.10.1.41:22**. The receiving Mac records public-key acceptance at **16:02:08.566504**, then zsh PID **49201** and subsequent utility processes under eCAR session `0x899e979`. Both Zeek closes are within roughly half a second of visible endpoint SSH exits. eCAR session summaries are separately timestamped. The local UID and audit session IDs do not establish identity with similarly named Linux and directory accounts.

### Windows remote access and directory activity

The first RDP session from **10.10.1.99:56032** to WS-AJOHNSON-01 begins at **16:01:18.098147** in Zeek core line **6829**. Windows Security record **130561** logs successful Type 10 authentication for `aisha.johnson` at **16:01:24.7440024**, with logon ID `0x26fcbb3`. Record **130649** disconnects it at **16:21:09.3964706**. Zeek line **8035** then records a new established connection from the same address, this time on port **42493**, around **16:44:58.759803**. Windows record **130735** reconnects the original logon ID. Sysmon records **31190**, **31194–31197** and eCAR lines **742–757** show the subsequent PID **6048** process, access to LSASS, creation of a thread in LSASS, and process exit. The observed access and thread creation warrant investigation by themselves. They supply no direct observation of credential recovery.

On DC-01, Security record **28255942** records a Kerberos network logon at **17:00:10.9140128** from **10.10.1.35**. The same local logon ID appears on the PSEXESVC service installation at **17:00:12.8603567**, followed by a Sysmon process start as SYSTEM at **17:00:13.2062925**. Later Security records tie `svc_dirsync` creation, password reset, account change, Domain Admins addition, and eventual deletion to the same SID. An independent Sysmon process record places `wevtutil.exe` at **18:42:22.5126523**, followed by Security 1102 at **18:42:26.6435322**. The same export includes earlier records and a new run of record IDs after the clear. A forwarded or merged export can preserve both sets, so I did not score their coexistence as a contradiction.

### Linux account and transfer boundaries

At **17:02:12.441846**, Zeek core line **8471** opens **10.10.1.41:63885 → 10.10.2.30:22**. APP-INT-01 syslog lines **205–206** record password acceptance and PAM session open for `maya.ross` at **17:02:27.937154** and **17:02:28.051133**. The session runs as Linux UID **2176**, an independent observation from the Mac's UID 501. APP-INT-01 eCAR lines **405–408** link the network flow, login, and authenticated account's shell through the same tuple and local session.

At **18:14:53.402734**, the core sensor sees APP-INT-01 connect to DB-PROD-01 over SSH. The DB sensor corroborates the flow with a sensor-specific UID. DB-PROD-01 syslog lines **164–165** log successful password authentication and PAM for root. DB-PROD-01 eCAR lines **518–529** associate the root session with database export, compression, and an outbound transfer process that read the resulting compressed file. The reverse SSH connection with source port **55021** appears on both sensors around **18:15:52**. APP-INT-01 syslog lines **251–252** associate that tuple with root, and eCAR line **830** records the receiving SSH daemon PID creating a file with the matching basename at **18:16:27.289**. This supports a transfer hypothesis on the observed network path. It does not establish byte-for-byte identity or subsequent disclosure. The receiving `Accepted publickey` syslog line omits the key fingerprint that accompanies every other such Linux acceptance in these logs. Without the receiver's native logging context, I did not score that one difference.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on synthetic-confidence score |
|---|---|---|---|
| `distribution_texture` | macOS Endpoint Security and zsh history | Three distinct timing clusters on two Macs | Largest effect. Repeated submicrosecond phase with irregular whole-second spacing is consistent with replay from seconds-resolution timestamps. |
| `contract_gap` | Zeek SMB and connection data, corroborated by endpoint sources | One core SMB mapping in 140 records | Moderate effect. The exact tuple has several independent observations, but its Zeek transport row is absent and the UID pivot fails. |
| `distribution_texture` | eCAR SSH flow and session data | 54 successful logins across ten target hosts | Smaller effect. The authentication lag cluster spans different initiators and authentication modes. A collection effect is possible. |

## Realism Score by Category

- **Field format accuracy:** 8 — The sampled source families expose workable native and normalized fields for independent pivots.
- **Temporal patterns:** 5 — Relative lifecycle ordering is generally coherent, while several activity bursts betray whole-second placement at nanosecond precision.
- **Cross-source correlation:** 8 — Key endpoint and network pivots are usable, with an evidenced SMB UID gap.
- **Behavioral realism:** 8 — Remote sessions, privilege boundaries, process lineage, and background service noise support plausible competing explanations.
- **Environmental consistency:** 8 — Host roles, segments, source volumes, and protocol mix align in the visible scope.

## Recommendations

- If this were synthetic, preserve observed inter-event offsets when placing shell actions on a study timeline. When the input time has only second precision, sample credible independent delays and keep wall and monotonic clocks consistent.
- If this were synthetic, validate the Zeek SMB mapping's UID and transport row as a pair. If the export deliberately filters connection rows, document that behavior and preserve an alternate same-sensor pivot.
- If this were synthetic, measure and model transport-to-login delays by activation context, authentication method, and observed collection latency. Include rapid machine-driven public-key authentication where the operating context supports it.
