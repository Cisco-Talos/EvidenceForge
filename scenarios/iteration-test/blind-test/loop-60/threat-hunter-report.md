# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 95  
**Synthetic-Confidence Score:** 79

## Executive Summary

The records support several credible investigations across macOS, Linux, Windows and network telemetry, including a three-platform download and execution cluster, a confirmed SMB write, and high-risk account and service activity on domain controllers. The strongest authenticity issues are repeated sub-microsecond timing phases in native-looking macOS process telemetry and two Windows service pivots whose recorded network logons lead their apparent initiating connections. The Windows joins lack a source port on the logon events, which leaves room for a separate authentication path.

## Evidence For Synthetic

- [distribution_texture] Shell fork times repeat their fractional second to within hundreds of nanoseconds across distinct launches spaced tens of seconds apart. In `MAC-MROSS-01/macos_endpoint_security.ndjson`, rows 35, 38, 41 and 44 place forks of curl, Bash, ls and id at `13:48:41.198588334`, `13:49:08.198588166`, `13:49:43.198588671` and `13:50:02.198588398`. The spread in fractional phase is 505 ns. The second cohort on that host spans 614 ns, and a three-fork cohort on `MAC-MROSS-02` spans 496 ns. Corresponding `mach_time` deltas track whole seconds at approximately 24 million ticks per second to within tens of ticks. The same pattern on separate hosts and across unrelated child processes suggests the events were placed on whole-second offsets within each cohort. History's second-level timestamps alone would be normal. The evidence is the repeated phase in raw Endpoint Security times.
- [contract_gap] On DC-01, Security event 4624 at `17:00:10.9140129` records a successful NTLM network logon for `aisha.johnson` from `10.10.1.35`. The apparent SMB transport opens at `17:00:11.711218` in `zeek-core/conn.json`, and the same destination controller's Security 5156 and Sysmon 3 report that tuple at about `17:00:11.85`. DC-02 repeats the relationship for `marcus.chen` from DC-01. Its successful logon at `17:25:28.2567391` precedes the apparent SMB connection by 2.823 seconds in Zeek and 3.626 seconds in the destination's Security 5156. No core connection from either client to its target overlapped its cited logon. Source port zero in both 4624s leaves some join uncertainty. Both destination Security files show the same ordering without a cross-clock comparison, and the controller-local eCAR join reproduces it.
- [distribution_texture] Across 5,396 unique TCP, UDP and ICMP five-tuple pairs present once per file and within one second in `zeek-core/conn.json` and `zeek-dmz/conn.json`, the core sensor timestamp always trails the DMZ sensor by 110.299–118.617 ms. The mean difference is 114.234 ms and its sample standard deviation is 1.121 ms. The narrow offset across traffic classes is consistent with a sensor-wide timestamp adjustment. A stable inter-sensor clock bias or export correction is a credible production explanation, so this is supporting evidence only.

## Evidence For Real

- Proxy access joins operated at both the connection and request levels. At `13:48:44`, proxy lines 286–287 tie a CONNECT and an inspected GET to the same client source port 49833 and tunnel ID. Zeek core observed the client-side CONNECT on that port, while Zeek DMZ recorded TLS to the upstream server. The Mac recorded a file create and later successful exits of Bash invocations referencing the downloaded file.
- Mac-to-Mac SSH sessions linked by source port across network flow, destination Unified Log and eCAR. The two observed directions use different authentication methods. Endpoint Security and eCAR show the destination's root-owned SSH service chain and the subsequent shell with user credentials.
- The SMB pivot preserved separate identity scopes. The Mac's interactive and remote shell context uses local UID 501. Samba records the file write under directory identity `maya.ross` with effective UID 2176 and NTLMSSP for that session. Later Samba access by the same name with Kerberos also has UID 2176. This is consistent with distinct local and directory account namespaces.
- There was useful background and competing evidence. DHCP shows renewal-style REQUEST/ACK and different lease lengths. Zeek carries NXDOMAIN and SERVFAIL as well as successful DNS answers. Samba has both a confirmed write and a later sharing violation for the same path under another user. Windows Security records include ordinary service and computer accounts alongside the suspect service activity. Linux Postfix records retain queue IDs between receipt, cleanup, queueing, delivery and removal.

## Detailed Analysis

### Scope and process

All times are UTC on November 2, 2026. Zeek core spans `13:00:01.805624` to `18:59:50.458` approximately. I found 37,496 eCAR records across 23 hosts and ten distinct human-style principals in eCAR, a lower bound on users. Ten hosts have Windows Security and Sysmon. Eleven hosts have Linux syslog. Two Mac workstations provide Endpoint Security, Unified Log and shell history. Endpoint address pairs and observed services place clients predominantly in `10.10.1.x`, domain and internal servers in `10.10.2.x`, the web edge and explicit proxy in `10.10.3.x`, and the database in `10.10.4.x`. The three Zeek sensors contain 12,364 core, 10,306 DMZ and 420 DB connection records. Their counts include overlap. The firewall contains 25,354 rows, the proxy 4,390 requests and the core and perimeter Snort files 80 and 119 alerts, respectively. I joined network legs by UID within a sensor or tuple and time across sensors. For endpoint effects, I used process identifiers, explicit logon/session references and matching account and path fields.

### Application delivery and outbound transfer

`MAC-MROSS-01` eCAR lines 61–65 attribute the `connector-check.sh` creation to curl PID 33968. Lines 286–287 of `PROXY-01/proxy_access.log` and Zeek core UID `Co9plwIlaowvQI8BiY` tie that activity to the vendor-themed hostname `support.valeworks-health.net`. Native Endpoint Security lines 39–40 confirm a Bash exec and zero exit status for PID 34002 just after `13:49:08`. The same file also appears in a separate Bash lifecycle at `14:37:50`. Zero exit status describes the observed shell process. It does not establish all effects of the downloaded script.

Pivoting on the hostname identifies Windows and Linux downloads of platform-specific tools. At `14:45:39` proxy lines 890–891 record a GET of a Windows binary. Workstation eCAR records curl PID 7872 creating the file and PID 7896 executing it at `14:46:18.836`, with subsequent module loads. At `15:12:27` proxy lines 1179–1180 record the Linux download. The Linux endpoint has the local file creation, a permission-change process and executable creation at `15:13:06.381`. Together these give stronger evidence of execution than the proxy transactions alone.

At `16:31:38.922` the Lina Nguyen workstation records creation of `mhs-support-48217.tar.gz`. Its curl process reads that path, and at `16:32:06` proxy line 2326 records a successful POST to the corresponding case endpoint. Zeek HTTP UID `CaDxHAu6SGBoEuwjVe` on the client-to-proxy leg and `CXyPpSYwlHrT230eoO` on the proxy-to-server leg both record a 1,573,258-byte request body. The matching file records report 1,572,864 bytes for the named archive and 50 bytes for a JSON part, consistent with multipart framing. This substantiates transfer of the archive. Authorization, payload contents and any link to subsequent domain-controller actions remain unresolved.

### Remote access, file changes and macOS policy

Zeek core UID `CZRjwOHthiUFyKSTIl` opens `10.10.1.41:51723 → 10.10.1.42:22` at `14:24:28.103980`. `MAC-MROSS-02/macos_unified_log.ndjson` records keyboard-interactive/PAM acceptance at `14:24:36.590785`, and eCAR labels the session `0x138a5011`. UID `CATzheADOc0q7ebIUI` records the reverse direction on client port 54363 at `16:02:01.612428`, with public-key acceptance at `16:02:07.723229` on `MAC-MROSS-01`. Two Linux pivots also held. A session from `10.10.1.42:64824` to `WEB-EXT-01` precedes its `15:42:38.456130` sshd acceptance, and one from `10.10.1.41:49975` to `APP-INT-01` precedes its `17:02:33.717387` acceptance. Several remote sessions were already closing near the beginning of the observation window. These logins show routes and authenticated identities. Their purpose remains open.

At `15:13:14.073686`, `zeek-core/smb_files.json` line 58 records a 71,993-byte write of `Integration/Manifests/pipeline-manifest.json` on the `ClinicalResearch` share. Core UID `C1CvuIiRUlP15AHMbW`, client port 60735 and `FILE-LNX-01` eCAR auth session `7ea342c4-1d5f-4c24-8c78-db53075f319e` tie the Mac endpoint path to Samba's write. Samba Syslog line 212 records a successful write at `15:13:15.625295`. Omar Haddad writes the same file at `15:26:05.912595` using a different session and later receives a sharing violation. Subsequent reads under Marcus Chen and Maya Ross both report 68,985 bytes in Zeek, consistent with the later write. The logs establish modification and access, with intent and content unresolved.

On `MAC-MROSS-01`, the Unified Log at `15:42:09.009673` identifies a policy block for `MeetingAssist` PID 47104. I could find no successful exec of that application in the supplied records. Separately, the eCAR inventory plist create and delete bracket recurring root-owned `sw_vers` execs on both Macs. The app policy row and the inventory job observations describe different effects. The Endpoint Security records identify a version-11 message layout and ARM image metadata. The exact macOS OS build is unknown.

### Domain-controller escalation and cleanup

On DC-01, Security record `28255960` installs `PSEXESVC` under the same logon ID `0x558f1a0` that Security record `28255955` assigned to Aisha Johnson. Sysmon record `3292085` adds a file creation for the service binary, `3292087` starts it under `services.exe` as SYSTEM, and `3292088` records its command-shell child. At `17:15:06`–`17:15:11`, Security records creation of `svc_dirsync` and adds its exact SID to Domain Admins. Sysmon shows two matching account-management process launches under WMI-spawned shells. This supports creation of a privileged account and remote-service-style execution as investigative hypotheses on the observed identities.

Later, `DeviceSyncSvc` and a scheduled task are registered on DC-01. DC-02 records Marcus Chen's logon followed by registration of `DirectoryCacheSvc` under the same network logon. Sysmon shows the service starting as SYSTEM. At `18:42:22.4126098` DC-01 records Security event 1102 with Record ID 1 after an event-log management process appears in Sysmon, and subsequent Security record IDs restart. `svc_dirsync` is deleted at `18:50:30.3299105`. That record sequence supports log clearing and account removal. The pre-clear records could have been forwarded or merged into the export. The authentication-versus-transport ordering issue limits confidence in assigning the two service installations to the specific observed SMB connections.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | macOS Endpoint Security | Three repeated fork cohorts on two Macs | Highest weight. Both wall and monotonic clocks retain whole-second spacing to sub-microsecond precision across foreground child launches. |
| `contract_gap` | Windows Security, Sysmon, eCAR and Zeek | Two destination domain controllers and their apparent inbound SMB sessions | High weight. Independent destination records place the apparent SMB transport after successful NTLM authentication. An unspecified source port leaves an alternate join possible. |
| `distribution_texture` | Zeek core and DMZ | 5,396 unique tuple pairs | Low weight. Tight, consistently signed timestamp offsets are compatible with sensor clock bias or export correction. |

## Realism Score by Category

- **Field format accuracy:** 9 — Native-style Windows records, macOS audit tokens, process identities and distinct network and proxy field semantics held up in the sampled pivots.
- **Temporal patterns:** 5 — Repeated fractional-second phases survive in both Mac clocks and across two hosts.
- **Cross-source correlation:** 7 — SSH, SMB and upload pivots work, with consequential authentication-order gaps in two Windows service investigations.
- **Behavioral realism:** 8 — Separate downloads and execs, alternative authentication methods, competing writes and service staging support realistic investigation.
- **Environmental consistency:** 8 — Endpoint identities, host roles, segmentation, traffic and source mix are plausible for the visible window.

## Recommendations

- If synthetic, vary the actual Endpoint Security event times for independently scheduled shell launches. Check fractional-second distributions in both wall and monotonic clocks after rendering.
- If synthetic, tie Windows network logons to their actual authentication transports, including the tuple where available. Validate inbound transport, authentication and service-install order using both network timestamps and the destination's Security event stream.
- If synthetic, calibrate sensor clock offsets and observation delays against capture placement and path. Test residual timing by direction and protocol across matched connections.
