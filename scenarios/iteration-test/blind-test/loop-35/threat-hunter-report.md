# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 84

## Executive Summary

The mixed-platform records support credible pivots from network traffic to endpoint sessions, processes, and file activity. Three details point to synthetic construction or reconstruction. Both Macs show tightly packed numeric thread IDs over nearly six hours, three operating systems record download output creation ahead of the associated network connections, and the native Windows logon tuples for two service installations fail to match the visible SMB and RPC transport.

## Evidence For Synthetic

- [distribution_texture] On MAC-MROSS-01, the 157 rows of `macos_endpoint_security.ndjson` and four Unified Log rows contain 102 distinct thread IDs in the inclusive range 73813–73923. On MAC-MROSS-02, 163 Endpoint Security rows and two Unified Log rows contain 115 distinct IDs in 27813–27936. Each host is missing only nine values, with the same early holes relative to its minimum at offsets 2–8 and 10. The records span hours and attribute the IDs to different applications, shells, file operations, and SSH daemons. This looks like identifiers allocated over a selected event set or explicitly reindexed. A privacy transform that preserves the same IDs across the two export families could explain it.
- [contract_gap] All three `connector-check` HTTPS downloads have file creation ahead of the matching transport. The strongest case is WS-MCHEN-01 around 14:45 UTC. Sysmon 11 record 525325 reports `connector-check.exe` created at 14:45:37.086 by curl PID 7508, and Sysmon 3 record 525327 attributes the later connection at 14:45:39.331 to the same ProcessGuid `{7b2a0e3f-a20f-6ae8-9600-0000178fa04f}`. Local Security 5156 logs the connection at 14:45:39.022, and Zeek locates the SYN-bearing flow around the same time. The same file-before-transport ordering occurs on the two other operating systems. These are file-create markers without a size or completion claim, so an independently created empty output or timestamp transformation remains possible. The repeated offset and the within-Sysmon comparison make the sequence materially suspicious.
- [contract_gap] The source address and logon ID can be followed to two Windows service installs, but doing the exact source-port pivot on the shown Security 4624 events fails. On DC-01, record 28256057 reports source `10.10.1.35:58820` for logon `0x555493f` at 17:00:10.914. Zeek and destination WFP identify subsequent SMB/RPC from the same source IP on ports 61084 and 61085. On DC-02, record 25384391 reports `10.10.2.10:63476` for logon `0xcd657ef` at 17:25:28.255. Zeek and destination WFP identify the later SMB/RPC source ports as 54055 and 54056. No source-to-destination tuple matching the asserted logon port appears in the supplied Zeek or eCAR records for either pair. An independently collected authentication connection remains possible. The two repeated divergences weaken attribution of those service actions to the visible transport.
- [weak_signal] Proxy rows 496–497, 1063–1064, and 1341–1342 use the exact client string `curl/7.88.1` for three different binary paths on macOS, Windows, and Linux. Linux endpoint rows 275 and 439 associate both the download and the later case upload with `/usr/bin/curl` on WS-LNGUYEN-01. The later upload from that same workstation uses `curl/7.81.0` in proxy row 2221 and both Zeek sensors. Changes to the binary, client configuration, or proxy header handling are plausible over the interval. I gave this low weight on its own.

## Evidence For Real

- The SSH paths preserve both network and privilege boundaries. WS-MCHEN-01 eCAR ties Windows OpenSSH PID 7320 to `10.10.1.31:60616 → 10.10.3.10:22`. Zeek core UID `CxrBidD12iBOKZXDqNt` opens at 14:39:27.294. WEB-EXT-01 syslog shows `sshd` seeing that tuple, then accepting public-key authentication for remote Linux account `root` at 14:39:36.245 and opening a PAM session.
- The Mac-to-Mac and Mac-to-Linux examples preserve distinct account representations and authentication methods. The Mac receiver logs keyboard-interactive/PAM for `maya.ross` on the first direction. On the reverse path the other Mac logs public-key authentication, then Endpoint Security sees a UID 501 shell. The DB receiver logs public-key authentication with PAM resolving the account as local UID 2176, tied to the same source tuple in core and DB Zeek.
- The DC-01 Security export represents a credible audit-log rollover after the clear. Record 28261098 at 18:42:19.794 is followed by event 1102, record 1, at 18:42:20.070, with post-clear records 10, 13, and 14. eCAR independently shows the short-lived log-management process as SYSTEM. The continued visibility of pre-clear records can arise through forwarding or an earlier export.
- The dataset includes credible competing explanations and role-specific activity. Zeek core DNS has 182 A-query NXDOMAINs, 189 AAAA NOERROR responses with no answer, and separate SERVFAIL and REFUSED outcomes. DB Zeek contains 273 application-tier flows to database port 3306. WEB-EXT-01 has UFW blocks and ordinary periodic sysstat children interspersed with rarer interactive activity.

## Detailed Analysis

### Scope and signal-to-noise

The records cover roughly 13:00–19:00 UTC on November 2, 2026. I counted 23 eCAR endpoint feeds and 37,433 eCAR rows. The endpoint-native sources include ten Windows Security and ten Sysmon exports, eleven Linux syslog feeds, two macOS Endpoint Security and two Unified Log exports, and selected shell histories. The network side includes Zeek sensors for core, DMZ, and database segments with 12,230, 10,481, and 430 connection rows respectively, 145 combined Snort alerts, perimeter ASA logs, 4,379 proxy records, and 899 public web access records. These are per-source counts. An observed network connection can appear on multiple sensors. I counted 26 distinct eCAR principals observed in login rows, including people, machine accounts, and service identities.

The private addresses support at least workstation, server, DMZ, and database segments in `10.10.1.*` through `10.10.4.*`. The 254 server-segment IPs seen by core Zeek include scan targets. They do not establish 254 active hosts. For example, `10.10.3.10` generated 1,237 core SYN-only records across five destination ports around 14:40:27–14:40:36. WEB-EXT-01 eCAR associates the later TCP probes with PID 3050301, a TCP-connect scan process created at 14:40:24.067. That is distinct from PID 3050125, the host-discovery process, which terminated at 14:40:22.713 after 251 ICMP eCAR observations. The two process identities make this a coherent multi-stage pivot. Flow volume alone would overstate both the inventory and the number of distinct suspicious processes.

### Remote access and service execution

RDP provides a positive control for the tuple pivot. Core conn UID `CD2Ae4MMzp1GQsM1Xb` shows an established session from `10.10.1.99:57338` to WS-AJOHNSON-01 `10.10.1.35:3389` at 16:01:18.641. The workstation's Security 4624 record 130566 reports the same port and source address for Type 10 logon `0x26db420` at 16:01:25.762. Later command discovery and a Security 4778 reconnect reference that same logon ID. The source is also visible under LT-MRIVERA-02 eCAR.

At 17:00 on DC-01, the named Aisha Johnson Type 3 session links by LUID to Security 4697 record 28256061 registering PSEXESVC. Sysmon 11 record 3292099 records the service binary's creation at 17:00:11.986, and eCAR independently shows it executing as SYSTEM at 17:00:15.203. Core Zeek UIDs `C9OswCt2mL2g4jVrUw` and `CWFMf4ckzttCGvbMf` match destination WFP on SMB/RPC source ports 61084/61085. The logon's port 58820 gives no equivalent join. On DC-02, the Marcus Chen Type 3 authentication from DC-01 links by LUID to a 4672 privilege event and the DirectoryCacheSvc service installation at 17:25:33.264. Again the transports match WFP and Zeek on two different ports than the logon. The service registration and execution claims are much stronger than the claim that the visible SMB/RPC connection supplied each authentication.

Further directory effects are directly observed. DC-01 Security records the creation of `svc_dirsync` at 17:15:05.814, a password reset and account change, Domain Admins membership at 17:15:13.860, and removal of the same account SID ending in 2188 at 18:50:30.373. Security 4697 and 4698 also distinguish DeviceSync service registration from task registration, and eCAR later observes the service binary process. These support an account-persistence and service-execution hunt. The supplied events do not establish that any given person operated the account or that the new account was used to log in.

### Native Mac and Linux pivots

Core UID `C6JcJlZfxTkxlW7llU` opens `10.10.1.41:62772 → 10.10.1.42:22` at 14:24:26.141 and ends at 14:34:59.535. MAC-MROSS-02 Unified Log records acceptance at 14:24:35.206, and Endpoint Security records the user shell at 14:24:35.428. In the reverse direction, core UID `C1B9QD95DnS1WFK2XsO` starts at 16:02:02.087, and MAC-MROSS-01 Unified Log names the source tuple on its acceptance at 16:02:08.243. ES then observes the shell under UID 501 at 16:02:08.397. MAC-MROSS-01's DB leg is separately supported by core UID `CSywGwE9Jrx6kURQkE`, DB-native authentication at 14:28:33.105 from `10.10.1.41:62103`, and PAM closure at 15:01:29.395. The joined records establish session acceptance. Local UID 501 and a PAM-resolved UID 2176 are valid representations in different account namespaces.

The `MeetingAssist` Apple System Policy message at 15:42:09.009 belongs to Unified Log and names a specific application path and PID. I found no matching successful ES exec for it. The policy message therefore cannot support downstream execution or persistence attribution. The successful shell interpreter observation for a separate downloaded script establishes an interpreter run, with the script's effects left unresolved. No native Mac schema defect was inferred from message version 11 or the shape of the ES notification union.

### Transfer and data access

The exact tuple and proxy tunnel IDs allow a stronger pivot than the domain alone. On MAC-MROSS-01, eCAR row 95 reports the download output created at 13:48:42.960. The matching connection from port 59614 opens at 13:48:44.143 in DMZ Zeek and at 13:48:44.257 in core. The proxy records the request and HTTP 200 in rows 496–497 under `PT-11d43c38d27ab81c`. On WS-LNGUYEN-01, eCAR row 276 puts the output creation at 15:12:26.355 and DMZ Zeek puts the connection from port 35444 at 15:12:27.029. On Windows, the native ordering corroborates the eCAR pattern with the same process identity. Later file use or execution increases confidence in the artifact pivot, while providing no evidence that the output contained data at the earlier create timestamp.

The strongest evidence of outbound data transfer is the 16:32 Linux support upload. Endpoint eCAR row 443 attributes a read of `/tmp/mhs-support-48217.tar.gz` to curl PID 3261472. Core Zeek HTTP UID `CSeAt90UXBLhsxIhYy` and DMZ upstream UID `CchKVCOxH9XyEMRqBL8` record a multipart POST with a 1,573,258-byte body and HTTP 200. Proxy row 2221 records the same case path and 1,573,700 client wire bytes at 16:32:04 UTC. A response and matched file transfer establish delivery to the logged destination. The telemetry does not resolve the sensitivity of the archive contents or whether the transfer was authorized. I did not use the mere presence of the download and upload on the same domain to link them to Windows directory activity.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | macOS Endpoint Security and Unified Log | Both hosts, across the collection window | High. Combined host-wide thread-ID spans are exceptionally compressed, with corresponding early gaps. |
| `contract_gap` | Sysmon, Windows Security, eCAR, Zeek, proxy | Three downloads on three OS families | High. The repeated ordering survives a within-host, same-ProcessGuid comparison on Windows. The earliest file records do not establish content. |
| `contract_gap` | Windows Security, Sysmon, Zeek | Two target DC service installations | Moderate. The LUID pivot succeeds, but both asserted source-port joins fail against independently corroborated network tuples. |
| `weak_signal` | Proxy, Zeek HTTP, eCAR | Three download clients and one Linux upload | Low. A shared user-agent value is plausible, with the later same-path Linux version change supporting a templating interpretation. |

## Realism Score by Category

- **Field format accuracy:** 8 — Native Windows fields and source distinctions were mostly usable, including process identity, audit provider, logon IDs, and Unix event fields. macOS thread values showed unusual allocation.
- **Temporal patterns:** 6 — SSH and RDP ordered well, but download file creation preceded transport in the same pattern across platforms.
- **Cross-source correlation:** 7 — Exact SSH, RDP, and proxy pivots worked. Two consequential Windows service auth tuples could not be joined to the visible transports.
- **Behavioral realism:** 8 — Separate discovery modes, SSH privilege transitions, recipient-side authentication evidence, and differentiated file creation, execution, and transfer observations supported a usable hunt.
- **Environmental consistency:** 8 — Segment roles and filter behavior fit the observed service traffic. Six hours limits conclusions about broader host utilization or user behavior.

## Recommendations

- If synthetic, preserve thread-ID gaps and relative issuance from the full host activity stream through filtering and export. If numeric IDs are deliberately reindexed for privacy, document that transform for both Mac sources.
- If synthetic, keep download destination creation, first observed network open, and receipt of output bytes as separately timed events. Verify within-source native event order for the process responsible for each file and tuple.
- If synthetic, tie the Security 4624 source port to the corresponding observed inbound connection, or preserve independent evidence for the separate authentication transport when service control reuses authenticated state.
- If synthetic, derive the client user-agent string from the observed binary and proxy behavior, including an explicit override or version change whenever consecutive requests from the same executable disagree.
