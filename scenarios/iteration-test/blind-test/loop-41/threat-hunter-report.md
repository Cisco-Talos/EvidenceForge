# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 89  
**Synthetic-Confidence Score:** 73

## Executive Summary

The records support a credible hunt from a Linux laptop through a Windows workstation to a domain controller, with separate evidence of file staging and a large outbound upload. I assess the dataset as synthetic because the most plausible transport for a domain-controller login disagrees with the recorded client port and timing, one Zeek SMB transaction loses its same-sensor connection record despite endpoint corroboration, and both Macs show exact reconstruction-like relationships between their wall and monotonic clocks.

## Evidence For Synthetic

- [contract_gap] DC-01 Security 4624 at 17:00:10.916 UTC and the local eCAR login agree on an inbound `aisha.johnson` Type 3 session from `10.10.1.35:62421` with LogonID `0x558f1a0`. Security 4697 at 17:00:13.313 attributes the `PSEXESVC` install to the same LogonID. Both endpoints and Zeek see the associated-looking SMB and RPC traffic using source ports `54607` and `54608`, with the first transport open after the recorded login. A separate precursor session or collection gap could explain the login, but the visible evidence cannot establish that prerequisite.
- [distribution_texture] On MAC-MROSS-01 and MAC-MROSS-02, the 349 Endpoint Security and five Unified Log timestamps satisfy the exact same integer linear relation within each host. Every Mach counter is divisible by 24 and each counter equals 24 times the Unix wall-clock microsecond plus a host-specific constant. The two source formats exhibit zero residual over several hours. An export or sanitization pipeline that rederived clocks could explain this result, so I treat it as a strong distribution fingerprint with an alternative explanation.
- [contract_gap] `zeek-core/smb_mapping.json` row 125 shows UID `CbzVU59iXyCLqX9sC1d` at 17:35:24.870808 for `10.10.1.22:59391 → 10.10.2.20:445`. Both endpoint eCAR files record the tuple and the client attributes it to `smbclient`. The same sensor's `conn.json` contains neither that UID nor that tuple, although the other 177 SMB mappings resolve. A connection-level filter or export omission is possible. The concrete issue is loss of the same-sensor pivot in the middle of an otherwise visible exchange.
- [distribution_texture] All 3,659 TCP `S0` rows across core, DMZ and DB have a single originator packet and no duration. This shape fits one-shot scan probes, but the group also contains recurring TCP/514 traffic toward LOG-MON-01, including `10.10.1.99` at 13:41:39, 13:43:02 and 14:02:31. The complete absence of retries within the lifetime of those tuples is a weak indicator on its own. It matters here because the same narrow packet shape spans scan traffic and recurring flows from managed endpoints.

## Evidence For Real

- The RDP pivot is supported by the client, the network and Windows authentication. `zeek-core/dhcp.json` row 31 ties `10.10.1.99` to LT-MRIVERA-02. Zeek connection `CDziNrdp4jXyr6evtIU` starts at 16:01:17.384 from `10.10.1.99:47311` to WS-AJOHNSON-01 port 3389, and source eCAR sees the tuple at 16:01:17.851. Target Security 4624 records Type 10 from the same tuple at 16:01:25.010. Earlier attempts include an SMB reset at 15:58:31 and an RDP reset at 16:00:31.
- macOS SSH has believable protocol and identity detail. At 14:24, the first Mac connects from `10.10.1.41:58356` to the second Mac and the target Unified Log reports keyboard-interactive/PAM acceptance. At 16:02, the second Mac connects from `10.10.1.42:64841` to the first and the target reports ED25519 public-key acceptance. Zeek and destination eCAR establish transport in advance of successful authentication in both directions. eCAR tracks the resulting remote sessions separately from the local GUI sessions.
- SMB operations exhibit useful contention and version history. The same clinical manifest is read, written by two principals, and read again on a second Mac. FILE-LNX-01 records a sharing violation after a successful write by `omar.haddad`. Zeek reports file sizes of 73,841, then 71,993, then 68,985 bytes, and later reads report 68,985 bytes.
- Packet and policy details reconcile in a way that supports normal network investigation. The 688 WEB-EXT-01 UFW TCP block lines have Zeek matches by tuple within three seconds. Each match is a one-packet `S0` and its originator IP byte count matches the kernel's `LEN`. The 23 eCAR host identities have distinct local addresses. Zeek's DB sensor is dominated by MySQL, while the core sensor includes substantial DNS, Kerberos, LDAP and SMB.
- Background noise includes machine-account authentication, periodic DHCP renewals, Postfix stages, system-service activity and service-account password failures. APP-INT-01, DB-PROD-01, MAIL-CLIN-01, MAIL-EDGE-01, PROXY-01 and WEB-EXT-01 all show `svc_mgmt` failures followed by preauthentication closure around 16:05. That is compatible with an administrative process attempting stale credentials across part of the fleet.
- DC-01's Security export preserves a native-looking log-clear boundary. Sysmon 1 shows `wevtutil.exe` at 18:42:18.136, and Security 1102 at 18:42:26.148 carries the SYSTEM subject in `UserData/LogFileCleared` and resets `EventRecordID` to 1. An archive or collection taken during the window could preserve the pre-clear records.

## Detailed Analysis

### Environment and source coverage

Most records cover 13:00–19:00 UTC on 2026-11-02. There are 23 endpoint identities with eCAR, totaling 40,161 records. Ten endpoints have Windows Security and Sysmon, eleven have Linux syslog and two have macOS Endpoint Security and Unified Log. Selected Linux and Mac user histories supplement endpoint evidence. The three Zeek sensors report 12,933 core, 11,628 DMZ and 475 DB connection records. ASA, two Snort vantage points, proxy access and web access provide policy and application context. These figures count sensor observations, including flows seen at more than one vantage.

eCAR local addresses distinguish the client segment `10.10.1.x`, infrastructure `10.10.2.x`, the proxy and web tier `10.10.3.x`, and DB-PROD-01 at `10.10.4.10`. Named accounts include at least ten person-style principals, plus machine, service and local identities. I used host-local LogonIDs and process identities only within their host and joined network observations by tuple and time. I used matching UIDs only within each Zeek sensor. As checks, the sampled Zeek application families showed no HTTP or established TLS record outside its matching transport interval by more than 10 ms, and a Sysmon full-file scan found no non-lifecycle observation a full second before a matching GUID's creation or after its exit.

### Windows endpoint, directory and transfer pivots

1. **Remote access and process access.** The 16:01 RDP tuple supports remote interactive access by `aisha.johnson` on WS-AJOHNSON-01, whose Security LogonID is `0x26fcbcb`. At 16:45:01.196, Sysmon 8 shows `ms-index-service.exe` PID 6164 creating a remote thread in `lsass.exe` PID 4292. eCAR row 883 shows the same source PID opening the process at 16:45:01.109 under `0x26fcbcb`. This establishes process access and remote-thread creation. The rows supply no proof of extracted credential material.
2. **Service execution and directory changes.** DC-01's network logon, SMB and RPC cluster and service and process records support a lateral-service hypothesis. The transport gap remains as described above. Security 4688 records `PSEXESVC.exe` under SYSTEM at 17:00:16.143 and its child `cmd.exe` at 17:00:18.348. Security 4720, 4724, 4738 and 4728 at 17:15:05–10 link `svc_dirsync` by SID from creation through addition to Domain Admins. Separate Security 4697 and 4698 document installation of `DeviceSyncSvc` and registration of a `DeviceSync` task at 17:19:44 and 17:19:47, and Sysmon 1 observes `DeviceSyncSvc.exe` PID 4936 at 17:29:17.450. The service start and registration are observable separately. Proxy traffic begins at 17:30 from DC-01, with the first eCAR FLOW lacking a PID, so attribution of the recurrent traffic to the service stays at hypothesis level.
3. **Alternate network identity and staging.** WS-AJOHNSON-01 Security 4648 at 18:00:45.203 shows `aisha.johnson` supplying explicit credentials for `marcus.chen`. Security 4624 at 18:00:45.476 records local Type 9 session `0x27eb7f0` under Aisha's identity. FILE-LNX-01 then audits `marcus.chen` reading from source address `10.10.1.35` and Zeek SMB UID `CGj5RuQsFvVpYlqnBom` shows the same manifest and tuple. The local file records remain attributed to Aisha. eCAR row 1253 shows archive creation at 18:01:38.033 and row 1362 shows PID 7048 reading it at 18:25:20.790. The same PID opens source port 61811 and the proxy links CONNECT and the successful POST with tunnel ID `PT-361864f106009e39`. Proxy POST client bytes are 18,783,258 and the client-to-proxy Zeek flow carries 18,809,638 originator bytes. That supports a large upload consistent with the archive, without independent packet content or a hash proving precisely what the receiver obtained.
4. **DNS is a distinct lead.** From 17:44:59 to 17:59:56, Zeek core shows 201 TXT queries from APP-INT-01 `10.10.2.30` to the two resolvers under `ns1.westbridge-services.cloud`. Of these, 189 return NOERROR, six NXDOMAIN, three REFUSED and three SERVFAIL. The first tuple matches eCAR under `systemd-resolved`, which supplies the transport owner. The observed labels and cadence support a DNS tunneling hypothesis. DNS wire and process attribution alone leave the initiating application and payload purpose unresolved.

### macOS endpoint evidence and privilege boundaries

On MAC-MROSS-01, ES row 37 observes the curl executable at 13:48:41.210 and eCAR row 199 records the new file `connector-check.sh`. ES row 40 at 13:49:08.207 shows Bash execution with the downloaded path among its arguments. This ties a specific file to an execution observation separately from the download. The 15:42:09 Unified Log kernel policy message names `MeetingAssist` and PID 47104. The message supplies policy evidence only. The later eCAR outbound connection has no source process identity.

Root eCAR file creation and deletion of `com.meridianhcs.endpoint-inventory.plist` on both Macs establish changes to the path. They leave registration, activation and unloading unresolved. The SSH evidence can establish lateral authentication independently. At 15:13:14.808, FILE-LNX-01 audits the successful manifest write from `10.10.1.41` under `maya.ross`; Zeek core SMB files row 60 independently shows a write and eCAR records the client process and path. The subsequent change from `10.10.1.22` carries Omar's own Samba identity. I did not equate either Samba principal with Linux root or a Mac directory credential.

The clock finding concerns the values actually serialized. On MAC-MROSS-01, for example, ES uses `24946987942152` at 13:00:26.430242000 and Unified Log uses `24950413066368` at 13:02:49.143751. The difference is 3,425,124,216 ticks over 142,713,509 microseconds, exactly 24 ticks per microsecond. A full integer check gives one constant per Mac across both formats. The records contain ES message version 11 but do not establish the precise operating-system release or export transform. I did not score a macOS event-schema violation.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `contract_gap` | Windows Security, eCAR, Zeek | DC-01 network logon attached to the PSEXESVC installation | Moderate to high. The primary remote-service pivot has a different client port and the transport opens later. |
| `distribution_texture` | macOS Endpoint Security and Unified Log | All 354 records across two Macs | High. An exact integer reconstruction spans both native-looking exports and the entire window, with export normalization remaining plausible. |
| `contract_gap` | Zeek SMB and connection, corroborated by eCAR | One of 178 core SMB mappings | Low. A confirmed endpoint tuple cannot be followed to its same-sensor connection record. |
| `distribution_texture` | Zeek connection | All 3,659 TCP `S0` rows | Low. Single-SYN scans are plausible, while recurring non-scan tuples share the same uniform representation. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows XML and Linux syslog present useful native fields, and Zeek accounting reconciles with the observed host firewall packet lengths.
- **Temporal patterns:** 7 — Retries, protocol phases and DHCP renewals have plausible timing. Exact macOS clock reconstruction and single-packet failure texture reduce natural variation.
- **Cross-source correlation:** 8 — RDP, SSH, archive transfer and SMB are directly pivotable. The service-session transport and one SMB mapping lose their expected join.
- **Behavioral realism:** 8 — Distinct account contexts, unsuccessful probes, share contention and background service behavior support meaningful competing hypotheses.
- **Environmental consistency:** 9 — Directory, workstation, mail, database, proxy and web roles agree with visible service mixes and endpoint addresses.

## Recommendations

- If synthetic, bind the DC-01 Type 3 authentication to its actual initiating transport and preserve that tuple's earlier connection-open timestamp. If a distinct precursor login is intended, give that session its own evidence and retain the relationship between the login and the service installation.
- Preserve original Mach values when building Endpoint Security and Unified Log exports. If clocks are reconstructed during sanitization, record the timing transformation in collection metadata.
- Preserve the same-sensor connection row for emitted SMB mapping UIDs or make connection-level filtering explicit. Use the `59391 → 445` exchange as a consistency check.
- Keep the observed one-shot behavior for stateless probes and derive repeated SYN observations for failed client connections from their own observed retry and drop behavior.
