# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 76  
**Synthetic-Confidence Score:** 65

## Executive Summary

The records are largely plausible inputs for a SIEM, with consistent process identities, network tuples, and source-specific timestamps. I lean synthetic because of a recurring mismatch in Windows remote-thread and process-access evidence, narrowly repeated Linux network state transitions, and a tightly bounded timing pattern across Zeek sensors. Each signal has a plausible collection or system explanation, so I assign more weight to their recurrence across independent source families.

## Evidence For Synthetic

- [contract_gap] Seven Sysmon Event 8 records have an Event 10 for the same source and target Process GUIDs within 166 ms whose `GrantedAccess=0x1010` represents read and limited query access. That access alone cannot account for remote thread creation. On DC-01, the same-GUID-pair `dllhost.exe` to `winlogon.exe` records even place the access after thread creation in both the event payload timestamps and the channel timestamps (record 3288941 at 13:03:56.1281774 UTC, record 3288942 at 13:03:56.1304525 UTC). A separate existing handle could explain either observation. Seven close pairings with the same inadequate access mask are the source-local pattern that carries weight.
- [distribution_texture] Forty visible NetworkManager device state transitions across the three Linux workstations show exactly two transition types. WS-OHADDAD-01 PID 22390 emits `disconnected -> prepare` for `ens160` at 17:27:02.201026 and 17:27:02.768932 UTC, then again at 17:28:36.473988 UTC (syslog lines 163–165). These are distinct native message timestamps. A real daemon can retry after returning to disconnected. A state-transition detection rule would see three identical starts and no intervening returns. A common state-message filter across the three endpoints could produce this distribution.
- [distribution_texture] For 5,532 Zeek core/DMZ connections matched by exact five-tuple and nearest start time, the DMZ sensor timestamp precedes core by 110.476–117.945 ms. That narrow range applies to traffic initiated both toward and away from the DMZ across the visible window. A stable timestamp insertion offset could explain the sign, but the nearly fixed magnitude across several traffic classes and thousands of flows makes this a moderate indicator of modeled collection timing.
- [contract_gap] Zeek core `smb_mapping.json` line 95 has a mid-window mapping at 17:35:24.870253 UTC for UID `CA85o9gpoNb3K428f8`, from `10.10.1.22:33957` to `10.10.2.20:445`. The UID has no `conn.json` record across the three sensors. All other 139 core mappings resolve locally. This breaks a specific analyst pivot from a share observation to transport and carries low weight because a single dropped or filtered row could explain it. In the reverse direction, 12 Zeek core connections tagged `dns` with `SF` and zero `missed_bytes` lack matching DNS rows. The gaps are small enough for ordinary export filters to remain plausible.

## Evidence For Real

- All 20 Windows XML files parse as namespaced event records. The `1102` on DC-01 uses the separate Windows Eventlog provider and `UserData/LogFileCleared` at 18:42:26.6435322 UTC, with a corresponding Security channel record-ID reset. A parser that assumes `EventData` for every Security event would miss the clear actor.
- Windows process identities cross sources in the form a detection pipeline expects. On DC-01, WmiPrvSE starts under `svchost.exe` as Sysmon PID 3564 and Security `NewProcessId=0xdec`. The names, parent identity, and effective logon ID agree. A host-scoped join by PID and image matched 893 of 900 Security 4688 records to Sysmon Event 1 within one second. All 893 agreed on parent PID, parent image, effective logon ID, and the sampled integrity-level mapping.
- The tied Linux firewall observations carry matching packet detail. All 899 WEB-EXT-01 kernel UFW block rows join within two seconds on source and destination IP and port to Zeek DMZ `S0` with one originator packet, no responder, and `history=S`. UFW `LEN` equals Zeek `orig_ip_bytes` in every case. The sizes vary with 674 packets at 52 bytes, 222 at 60 bytes, and three at 40 bytes.
- On the two Macs, source shapes and event semantics agree with a modern macOS collection. Match keys include PID version for ES and the remote source tuple for SSH across ES, Unified Log, normalized endpoint records, and Zeek. Both Macs show fork, one or more exec image transitions, and exit where applicable. File records on MAC-MROSS-01 preserve device, inode, and birth time across a temporary file's write and rename into place.

## Detailed Analysis

### Record scope and method

I parsed 17,390 Security records representing 29 event IDs, 11,454 Sysmon records representing nine event IDs, 38,225 normalized eCAR rows, 23,841 Zeek connection rows across three sensors, 4,303 Linux syslog lines, 334 macOS Endpoint Security rows, and five Unified Log rows. The wider export also includes proxy, web, firewall, alert, and shell history files. I used 2026-11-02 UTC across sources. Windows `TimeCreated` has seven fractional digits and Sysmon `UtcTime` has three. Zeek uses fractional epoch seconds, eCAR uses epoch milliseconds, Linux syslog gives an RFC 5424 header and a UTC timestamp, and the ASA text has whole seconds without a year. I inferred the ASA date from adjacent evidence. No commands in the records were executed.

Platform cues include Windows Server binary version `10.0.20348.1` on DC-01, a Windows 10-generation servicing component on WS-AJOHNSON-01, Ubuntu Jammy package-source messages on Linux hosts, and separate macOS ES and Unified Log exports on the two Macs. The Mac records declare ES message version 11. The records I reviewed did not establish an exact macOS build. I treated eCAR as normalized output, with optional PID and actor fields, and used source-native rules only for the corresponding native sources.

### Representative record checks

The table records 20 event-level checks. Times are UTC on November 2. Windows record IDs refer to the named host and channel.

| Source and locator | Field or relationship checked |
| --- | --- |
| DC-01 Security 5156 v1, record 28245269, 13:00:06.9109794 | Audit-success envelope, numeric protocol 17, direction resource `%%14593`, and device path for `svchost.exe`. |
| DC-01 Sysmon 3 v5, record 3288907, 13:00:07.1941846 | PID 2376 and UDP from `10.10.2.10:62216` to `10.10.2.21:514` agree with 5156. Decimal PID and protocol string are appropriate to this source. |
| DC-01 Security 4769 v0, record 28245294, 13:00:51.6755196 | `DC-02$@MERIDIANHCS.LOCAL` requests the `DC-01$` service ticket. AES128 code `0x11` and IPv4-mapped IPv6 source are syntactically coherent. |
| DC-01 Security 4688 v2, record 28245303, 13:01:12.1022441 | New PID `0xdec`, parent PID `0x924`, parent path `svchost.exe`, subject logon ID `0x3e7`, and System mandatory label `S-1-16-16384`. |
| DC-01 Sysmon 1 v5, record 3288914, 13:01:11.8755431 | The same WmiPrvSE process appears as PID 3564, parent PID 2340, with System integrity, a ProcessGuid, and tagged hashes. Channel time differs by roughly 227 ms between sources. |
| DC-01 Security 4624 v2, record 28245408, 13:04:12.7309522 | Network LogonType 3 for `FILE-SRV-01$`, Kerberos, mapped IPv4, and target logon ID `0x53b76ca`. |
| DC-01 Security 4634 v0, record 28245420, 13:04:36.9338692 | Account, SID, LogonType 3, and `0x53b76ca` close the matching session about 24.2 seconds later. |
| DC-01 Security 4768 v0, record 28246921, 13:34:46.6884687 | `krbtgt`, status `0x0`, pre-auth type 2, and empty certificate fields describe the legacy event shape and password/key pre-auth. |
| DC-01 Security 1102 v0, record 1, 18:42:26.6435322 | Level 4, opcode 0, keyword `0x4020000000000000`, Eventlog provider, and `LogFileCleared` actor `S-1-5-18`. |
| DC-01 Sysmon 8 v2, record 3288941, 13:03:56.1281774 | The remote-thread row uses `SourceProcessGuid` and `TargetProcessGuid`, with a hex start address and an inferred module and function. |
| DC-01 Sysmon 10 v3, record 3288942, 13:03:56.1304525 | The access row spells its fields `SourceProcessGUID` and `TargetProcessGUID`. The IDs match the preceding Event 8, while the rights are read/query. Preserve source field casing on ingest. |
| FILE-SRV-01 Security 5145 v0, record 271775, 13:00:05.9658107 | Network source port 53383, `ClinicalExports` share, relative file path, and subject `0xf647a28` correlate with host logon and core Zeek SMB. |
| Zeek core `smb_mapping.json` line 1, 13:00:05.476873 | UID `CFWiXEUD7SpmUAztolK` links to core `conn.json` line 3 with source port 53383 and destination port 445. |
| Zeek core `dns.json` line 1, 13:00:03.275026 | Query `_ldap._tcp.meridianhcs.local`, qtype 33, SRV reply array, and matching UDP transport UID `CjSGZKQ67xJaeVnCUfu`. |
| Zeek core `ssl.json` line 1, 13:02:39.504949 | TLS 1.2 with an ECDHE RSA AES256 suite. The certificate FUID is also the X.509 record's ID and the `files.json` FUID. |
| APP-INT-01 syslog, 13:02:23.581402 | SSH public-key success for source port 50169 and sshd PID 3379505 follows transport open and precedes PAM session open. |
| APP-INT-01 eCAR, 13:02:24.302 | A successful SSH `USER_SESSION/LOGIN` includes source port string `50169`, logon ID `0x151673e7`, and session 148. |
| MAC-MROSS-01 ES, global sequence 72, 14:24:11.198302717 | Notify-exec has an actor `/bin/zsh` and target `/usr/bin/ssh`, the same PID 38272 and PID versions 2495281 and 2495282 respectively. |
| MAC-MROSS-01 ES, global sequence 111, 15:40:43.953903125 | The rename uses the new-path destination form. It follows the modified close of the temporary file. The resulting destination is later observed with the original device and inode. |
| MAC-MROSS-01 Unified Log, 15:42:09.009673 | The kernel row reports a security-policy denial for PID 47104. The ES export has no successful notify-exec for that image. The kernel message alone does not support a successful child execution. |

### Correlation and detection behavior

**Windows.** Of 381 Security 4634 events, 376 had an earlier host-local 4624 with the same non-well-known logon ID, and five had no visible start. The unmatched ends are compatible with pre-window state or collection. On WS-MCHEN-01 the later type 7 unlock at 17:54:41.6045736 UTC reuses an existing interactive logon ID. Processes under that ID before the unlock are expected. Grouping by host and ProcessGuid yielded consistent PID and image values among the Sysmon rows and no observed references that preceded the corresponding process create or followed its terminate. The high-value exception for detection logic is the nearby Event 8/Event 10 pattern. The single Event 8 pair whose Event 10 has `0x1FFFFF` is WS-AJOHNSON-01 records 31195 and 31196. The access precedes creation by 141 ms there.

**Zeek and firewall.** The approximately 8 ms span of core/DMZ offsets persisted in three large subnet groups. I found 2,761 matches for DMZ-to-inside, 2,343 for workstation-to-DMZ, and 428 for inside-server-to-DMZ. The DB joins showed a different offset range, for example DB observations 53.784–74.999 ms after core for 105 DB-to-inside pairs. A single reference clock per sensor with stable transport and timestamp placement is a reasonable real-data explanation. The typical Zeek companion links preserve tuple and connection interval. An apparent shortfall in IP bytes versus TCP payload plus minimum headers was always covered by reported `missed_bytes` in the records that displayed it. ASA connection builds and teardowns matched protocol and logged duration within one second whenever both were present.

**Linux and macOS SSH.** Zeek UID `CXkOM6cWNK5epvnZHdf` records the APP-INT-01 transport at 13:02:16.598874 UTC. The Linux server logs authentication then PAM open, and syslog and eCAR both identify session 148. The PAM close at 14:00:44.591891 is after the Zeek interval ends at about 14:00:43.440. For the Mac-to-Mac SSH session on source port 49432, core Zeek UID `CMpBIF5TXpAordeenzf` opens at 14:24:24.203715, the receiver eCAR FLOW is at 14:24:25.220, and MAC-MROSS-02 Unified Log records keyboard-interactive success at 14:24:36.538885 from `sshd-session` PID 210. The receiver's ES shell exec follows at 14:24:36.633124286 with PID 244, and eCAR marks the successful login at 14:24:37.274. The apparent normalized login delay is compatible with collection and the source-specific observation being recorded. It would be misleading to require the normalized login timestamp to precede the native authentication evidence.

**macOS file telemetry.** On MAC-MROSS-01, a temporary file appears with device `16777240`, inode `4398046511704`, and size zero at 15:40:43.810295383. PID 32785 from Visual Studio Code reports a modified close with size 2012, then a rename. The inode and birth time persist when the file is seen under its destination path at 16:20:22.450898837. This is the right correlation key for an atomic save. It is also a distinct event family from the Unified Log and the zsh history. The five Unified Log records use boot UUIDs and monotonic timestamps consistent with the ES clock at the visible resolution. I found no clock contradiction.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `contract_gap` | Windows Sysmon | Seven of eight exact-GUID-pair remote-thread / nearby process-access pairs across three hosts use a read/query mask. One access follows the thread event. | Highest weight. The observed access is insufficient to explain the accompanying thread creation, although an existing or filtered handle remains possible. |
| `distribution_texture` | Linux NetworkManager syslog | Forty transitions, two edge types, three endpoints, including repeated same-interface starts 0.568 seconds apart. | Moderate weight. The same narrow sequence pattern repeats across independent endpoint logs and has a collection-filter explanation. |
| `distribution_texture` | Zeek timestamps | 5,532 core/DMZ five-tuple matches from three subnet groups, with the same tightly bounded time difference for both traffic directions. | Moderate weight. A common clock offset and consistent buffering remain plausible. |
| `contract_gap` | Zeek protocol joins | One unresolvable SMB mapping mid-window and 12 confirmed core DNS services with no protocol row. | Low weight. These are specific broken pivots in observed traffic and ordinary logging filters or export loss could explain them. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows event envelopes, source-specific field casing, and protocol record types generally support normal parsing.
- **Temporal patterns:** 7 — Host-level ordering is credible, with a narrowly bounded inter-sensor timing distribution and two repeated Linux transition types.
- **Cross-source correlation:** 8 — Host, network, and authentication joins are strong, with isolated broken Zeek pivots and questionable nearby Sysmon access/thread pairs.
- **Behavioral realism:** 7 — Mail, SSH, file, and interactive activity can be followed through sensible lifecycles, while repeated Sysmon and NetworkManager patterns narrow the behaviors visible to detectors.
- **Environmental consistency:** 8 — Linux workstation, Windows domain, Mac endpoint, and firewall roles are broadly consistent with the recorded coverage and traffic.

## Recommendations

- If this were synthetic, derive paired Sysmon thread and access observations from the same process and handle lifecycle. Preserve query-only accesses as observations distinct from a handle with thread-creation rights.
- If this were synthetic, let NetworkManager transitions follow each interface's state and emit the relevant reset or failure edges when the collection includes complete state changes. Apply any intended message filter consistently with the stated source profile.
- If this were synthetic, derive the Zeek timestamps from individual sensor capture and delivery behavior, including offset and jitter supported by the modeled collection. Preserve the association of a protocol record with its transport under the same configured export and loss policy.
