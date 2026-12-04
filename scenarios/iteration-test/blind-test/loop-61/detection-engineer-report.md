# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 73  
**Synthetic-Confidence Score:** 63

## Executive Summary

The telemetry is generally suitable for SIEM parsing and correlation across Windows, Linux, macOS, and network sources. Linux SSH timing carries the clearest sign of modeling, and an otherwise well-corroborated SMB session lacks its same-sensor connection record. Those findings tip the verdict toward synthetic, with room for a standardized SSH environment or selective delivery to explain the observed defects.

## Evidence For Synthetic

- [distribution_texture] Matching every accepted Linux SSH public-key record to inbound eCAR `FLOW/CONNECT` produced 32 tuples across eight servers. Every flow-to-accept interval fell between 5.26 and 13.19 seconds, with a median of 9.31 seconds. The 24 with an additional Zeek transport match ranged from 5.38 to 13.66 seconds with a 10.07-second median. The complete absence of a fast component across both measurements is unusual for public-key authentication across diverse users, clients, and host roles. A uniformly configured pre-authentication dependency or client interaction could produce this distribution.
- [contract_gap] `zeek-core/smb_mapping.json:106` records the `ClinicalExports` tree mapping at 17:35:24.869912Z for UID `ClA7sE2hCur1JNheAs`, source `10.10.1.22:36452` and destination `10.10.2.20:445`. No supplied Zeek connection row contains the UID or this exact tuple. The destination's Security records 273475–273480 and eCAR line 1132 corroborate the same connection and a completed file-handle lifecycle. The other 150 core mappings resolve to their connection UID. This is a specific same-sensor association failure. Differential filtering or delivery loss remains plausible for one row.

## Evidence For Real

- Windows provider headers, channel-specific payloads and typed fields were consistent in the sample. For example, DC-01 Security 1102 record 1 at 18:42:20.7896963Z uses the Eventlog provider with a namespaced `LogFileCleared` UserData block and a SYSTEM subject. The prior Security sequence ends in its previous, much higher ID range. The following events resume at low record IDs.
- Windows lifecycle joins work on recorded identifiers. Across ten hosts, 428 distinct host-and-LogonID pairs have both 4624 and 4634 in the export, and 789 host-and-ProcessGuid identities have both Sysmon create and terminate notifications. These matched IDs showed no inversion or PID, image, username, or logon-type mismatch on the checked fields.
- The two Mac endpoint streams contain internally coherent fork, exec, and exit observations, with fork child PIDs, exec actor and target roles, and PID-version updates. MAC-MROSS-01 also shows a temporary file closed after a write and then renamed while preserving device/inode identity. This is useful evidence for lifecycle and file-identity rules.
- The network sources include conditions that affect real parsing and joins. Zeek DNS has NXDOMAIN, SERVFAIL, REFUSED, and successful responses. TCP includes resets, rejects, partial captures, and records with missing bytes. In one core/DMZ observation of the same inbound proxy tuple at 17:47:20Z, the application byte counts agree, but core reports four origin packets and six missed bytes where DMZ reports five origin packets and zero missed bytes. The same connection's UID differs by sensor.
- In Linux authentication, the same `sshd` PID logs accepted authentication and PAM session opening in the correct order for all 41 inspected pairs. For APP-INT-01 source `10.10.1.41:61800`, a Zeek TCP connection, inbound endpoint flow, accepted password, PAM open, endpoint login, PAM close, and endpoint logout appear in sequence.

## Detailed Analysis

### Scope and method

I parsed 18,301 Security XML events and 11,862 Sysmon XML events from ten hosts, 24,287 connection records across the core, DMZ, and database Zeek sensors, and the adjacent application logs. I also parsed all 23 endpoint eCAR streams, all 328 macOS Endpoint Security records and five Unified Log records, and SSH auth records from the Linux syslog export. The record timestamps place the visible window around 13:00–19:00 UTC on November 2, 2026. Platform assignments come from the observed record families and values. A DC-01 `conhost.exe` version of `10.0.20348.1` supports a Windows Server 2022 component, the Linux unattended-upgrade messages identify Ubuntu Jammy on several hosts, and the two MAC endpoints carry Apple process, audit-token, and boot fields. The Mac Endpoint Security records declare ES message version 11 and export schema version 1. Exact platform release, serializer provenance, and collection configuration are unknown.

### Windows audit schemas and rule joins

| Selected records | Field and correlation checks |
|---|---|
| DC-01 Security 5156 #28245268, 13:00:02.9305813Z, and Sysmon 3 #3288907, 13:00:02.9518984Z | On both streams the destination is `10.10.2.10:53`, the source is `10.10.1.31:62040`, and DNS PID is 2420. Security uses the decimal `ProcessID`, numeric IP protocol 17, inbound message token `%%14592`, and a device path. Sysmon uses `Protocol=udp`, `Initiated=false`, a DOS path, and its own named fields. |
| DC-01 Security 4688 #28245294, 13:00:59.9319850Z, and Sysmon 1 #3288916, 13:00:59.5961906Z | Windows stores new PID `0xe78` and creator PID `0x8cc` in Security v2. Sysmon v5 stores 3704 and 2252 as decimal strings. Both locate the same child and parent images. The integrity label `S-1-16-16384` agrees with Sysmon's `System` integrity level. |
| DC-01 Security 4689 #28245297, 13:01:08.6666431Z, and Sysmon 5 #3288917, 13:01:08.4034092Z | The v0 Security termination uses `Status=0x0` and the same PID/path as creation. Sysmon v3 uses the same `ProcessGuid` as its create record, `{83eb9c06-898b-6ae8-a602-00109c36b64b}`. The two providers' timestamp differences are subsecond. |
| FILE-SRV-01 Security 4624 #273475, 17:35:24.5913623Z, and 5145 #273477, 17:35:25.1326131Z | Network logon type 3 keeps the source address as IPv4-mapped IPv6 and preserves port `36452`. The detailed share-access record uses `SubjectLogonId=0xf86decd` from the earlier logon's `TargetLogonId` and carries a share-relative target. |
| DC-01 Security 4768 #28246730, 13:31:41.7879279Z, and DC-02 Security 4771 #25382178, 16:00:39.4488908Z | Success and failure carry different audit keyword masks, `0x8020000000000000` and `0x8010000000000000`, respectively. The 4768 is the legacy v0 shape, with `PreAuthType=2` and `TicketEncryptionType=0x12`. The 4771 holds failure status `0x18`. The DC update level is unknown. |
| DC-01 Security 1102 #1, 18:42:20.7896963Z | Field extraction requires the event-specific `UserData` path. A decoder that expects every Security-channel event under `EventData` would discard the actor for this valid shape. |

The 4624 records include interactive types 2 and 7, service type 5, network type 3, remote-interactive type 10, and new credentials type 9. Source-IP presence varied by use of a remote logon type. The Sysmon application references were joined against visible process creation and termination by host and GUID, including parent, source, and target GUID fields. I found no visible Sysmon event with a reference outside its observed lifetime. Identity-only opens or closes can straddle the capture boundary. Legacy 4768/4769 version-0 rows can be ingested as such, and cached tickets limit the meaning of a missing nearby TGT.

### Zeek joins, application timing, and accounting

| Selected records | Field and correlation checks |
|---|---|
| `zeek-core/conn.json:1` and `dns.json:1`, UID `CQjg6NPbshHAPXX77o`, 13:00:02.738266Z | The DNS row has matching endpoints, UDP protocol, and the same first-packet timestamp. Its `rtt=0.015703` matches the connection duration. Two response answers have two TTLs. |
| `zeek-dmz/ssl.json:5` and `x509.json:1`, UID `CxKSbAqu6GJqOEq1g0C`, 13:02:36.975733Z SSL time | TLS 1.2 presents two certificate FUIDs. The first, `FWmeyGcCkBAzWGeb1A`, is also in `files.json:1`, with a matching SHA-1 fingerprint and connection UID. None of the TLS 1.3 observations listed server certificate FUIDs, consistent with passive visibility. |
| `zeek-core/smb_mapping.json:106`, 17:35:24.869912Z, and FILE-SRV-01 `ecar.json:1132`, 17:35:25.066Z | The inbound endpoint row corroborates the SMB tree tuple. Windows Security 4656, 4663, and 4658 show ordered handle request, access, and close. Zeek flow-level analytics have no corresponding session row to enrich the mapping. |

I joined application rows by UID within each sensor and compared the tuple and timestamp to the connection span. Across DNS, HTTP, SMB files, SMB mappings, SMTP, and SSL, the orphaned SMB mapping was the only missing connection found. No matched row moved outside its observed connection span beyond the 10 ms tolerance used for application timestamps at close. A separate packet-accounting check found no captured IPv4 TCP/UDP sides with zero reported missing bytes where payload plus minimum per-packet IP and transport headers exceeded the reported IP bytes. I kept firewall connection duration separate from Zeek packet duration because, for example, Cisco ASA UDP connection state may linger through its idle timeout.

### Linux and macOS authentication and endpoint telemetry

- APP-INT-01 `syslog.log:163–164` has password acceptance at 17:02:26.417585Z and PAM open at 17:02:26.550504Z for PID 3424540. The preceding eCAR inbound flow is 17:02:15.512Z. The same flow appears in `zeek-core/conn.json:8870` with UID `CnXlVY0bQUeYaajZk`, from 17:02:14.331854Z for 524.248711 seconds. eCAR lines 370 and 388 keep session object ID `65d22ddc-dc31-4473-ba29-7c758678b858` from login to logout. This illustrates a viable tuple and session join with distinct producer latencies.
- The public-key distribution covers, among other records, WEB-EXT-01 `syslog.log:281` at 14:18:03.424304Z near the lower end, APP-INT-01 `syslog.log:194` at 18:04:15.216447Z 9.21 seconds after endpoint flow, and PROXY-01 `syslog.log:163` at 16:35:15.892901Z near the upper end. Password success also lacks a fast component in the nine samples, although a password prompt can plausibly account for such a range. The public-key sample bears more on the verdict.
- MAC-MROSS-01 `macos_endpoint_security.ndjson:1–2` reports `launchd` forking PID 29954, then an exec changing that PID's audit-token PID version from 2486906 to 2486907 and its executable to `xpcproxy`. The start time remains stable across the two images. MAC-MROSS-01 ES lines 86–88 show a temporary file created, closed with `modified=true`, and renamed with a new-path destination. The source file at close and rename is inode 4398046511704 on device 16777240. Line 139 later shows an existing-file destination when a subsequent temporary file replaces the same pathname.
- MAC-MROSS-01 `macos_unified_log.ndjson:3` has `sshd-session` report accepted public-key authentication from `10.10.1.42:64164` at 16:02:06.571479Z. Zeek core observed the transport at 16:02:00.842314Z, eCAR line 325 observed the inbound flow at 16:02:02.126Z, and line 341 logged the matching SSH session at 16:02:08.100Z. The five Unified Log timestamps across both Macs agree with their own hosts' roughly 24 MHz Endpoint Security monotonic clock projection to within a microsecond. In line 2, the kernel reports an AppleSystemPolicy denial at 15:42:09.009673Z with the denied PID and path. The native Endpoint Security rows are notifications and eCAR is a normalized endpoint source.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on synthetic-confidence score |
|---|---|---|---|
| `distribution_texture` | Linux SSH syslog, endpoint eCAR, Zeek | 32 matched public-key successes across eight servers, with an independent Zeek start for 24 | Primary upward weight. Both observations show the same multi-second floor, with no fast exchanges in the tested set. |
| `contract_gap` | Zeek core SMB and connection, with Windows and eCAR corroboration | One of 151 tree mappings | Secondary upward weight. A concrete parent-flow join fails within the time window. Selective loss can explain a single missing event. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — Representative Windows, Zeek, Linux syslog, and Mac records preserve typed data and source-specific payload differences.
- **Temporal patterns:** 7/10 — Most observed lifecycles follow source-native order. The public-key timing lacks a fast component.
- **Cross-source correlation:** 9/10 — Sampled endpoint identities, session joins, and network tuples generally agree. The SMB parent UID is an isolated exception.
- **Behavioral realism:** 8/10 — The dataset shows meaningful variation in connection outcome, packet visibility, auth results, and file lifecycles. Observed successful public-key exchanges retain a narrow timing band.
- **Environmental consistency:** 9/10 — The observed Windows, Linux, and macOS roles carry compatible telemetry and formats, with visibility differing by sensor position.

## Recommendations

- If this were synthetic, derive SSH transport-to-accept time from authentication method, client interaction, address resolution, and server policy. Include fast LAN public-key handshakes and reserve longer waits for modeled causes. Check the resulting distribution separately against the endpoint and Zeek start times.
- If this were synthetic, align observation and filtering for Zeek SMB tree mappings and their parent flows, or provide the collection rule that can deliberately orphan one. Retain a regression check of UID linkage within each sensor using the 17:35 `ClinicalExports` example.
