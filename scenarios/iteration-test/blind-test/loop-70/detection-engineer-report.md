# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 72  
**Synthetic-Confidence Score:** 63

## Executive Summary

Most records would survive ordinary SIEM parsing and correlation, including Windows Security and Sysmon event shapes, Zeek protocol joins, and macOS SSH process ancestry. The strongest residual clues are a short, corroborated SMB session with an unresolved Zeek connection reference and narrow, similarly patterned thread-ID allocations across two separate macOS boots. An export filter, identifier remapping, or coordinated desktop activity could account for some of the evidence.

## Evidence For Synthetic

- [distribution_texture] Both `MAC-MROSS-0*` hosts show tightly packed thread IDs in `macos_endpoint_security.ndjson` over almost six hours. MAC-MROSS-01 has 102 distinct IDs between 73813 and 73925, and MAC-MROSS-02 has 121 between 27813 and 27943. Both traces begin with launchd on the bottom of the observed range, then a launchd child at exactly +11 followed immediately by distinct thread IDs at +12, +13, +14, and +15 across exec and fork notifications. The similarly packed allocations are consistent with IDs being assigned to the events selected for an export. Identifier remapping during sanitization could produce a related pattern.
- [contract_gap] `zeek-core/smb_mapping.json` line 87 reports `CD9xDzyz3w5Fe6tyOz` at 17:35:24.872496 UTC for `10.10.1.22:39514 → 10.10.2.20:445`. The UID and tuple have no `conn.json` companion in the supplied sensors, though the other 129 core SMB mapping references resolve. Endpoint FLOW records on both ends and server Security records 273342–273350 corroborate the session. The same server recorded its logoff at 17:35:28.9436155, and the originating eCAR client process ended at 17:35:29.919. Both occurred more than an hour before the visible sensor window ended. A selective conn export or a sensor recording gap remains plausible.
- [distribution_texture] The last nine notifications on MAC-MROSS-01 and last twelve on MAC-MROSS-02 are all process exits packed into 1.414 and 1.620 seconds respectively, ending at 18:54:59.850356172 and 18:56:59.820218114. Across both hosts the clusters include a shell and its login process, three Chrome helpers, the Chrome parent and the host's terminal application. The normalized local session logs do show nearby logouts, which makes coordinated workstation activity plausible. I gave this corroborating weight alongside the thread-ID pattern.
- [weak_signal] Across ten Linux syslog files, all 359 records tagged `CRON` represent the same `sysstat` job. Every record falls 31–352 ms after a whole minute, with each host fixed in the minute-05 or minute-06 ten-minute slot. Nine hosts each have 36 records, and FILE-LNX-01 has 35. A managed fleet and selective syslog forwarding could readily account for the narrow slice. This contributed little on its own.

## Evidence For Real

- All 20 Windows XML files parsed. The 355 earlier matching 4624 records for 360 observed 4634 events agree on host, target Logon ID, SID and logon type. Five unpaired logoffs can plausibly refer to sessions already active at collection start. Sysmon process GUIDs retained consistent PID and image values across the observed process, parent, network, and process-access records.
- Zeek record shapes preserved protocol behavior and source-specific references. All 4,416 DNS rows reference a visible same-sensor connection and their measured RTT fits its recorded lifetime with a 1 ms tolerance. Across 3,493 SSL rows, reported TLS 1.3 sessions have no certificate FUIDs. Reported TLS 1.2 certificate FUIDs join through the file and certificate layers. Certificate fingerprint and file SHA-1 match for all 1,389 X.509 rows.
- Independent sensor views preserve plausible capture differences. For `10.10.1.33:63970 → 10.10.3.10:443`, the DMZ sees six originator packets and zero missed bytes while the core sees five and seven missed bytes. The core originator payload is seven bytes shorter, and both sensors record a responder reset. Source-level clock offsets of roughly 114 ms for this example can explain small ordering differences across views.
- The Mac endpoints show process roles and file identities coherent with the native traces. PID 49188 on MAC-MROSS-01 progresses from a launchd child through distinct exec-target PID versions to `sshd-session`. The subsequent credential binding preserves its current PID version while switching to audit UID 501 and ASID 100003. On the same host, file create, close, and rename preserve the inode of a temporary file through an atomic-save sequence.
- Native Linux auth records preserve PAM and logind stages and the authentication text includes canonical unpadded SHA-256 fingerprints. An ED25519 fingerprint presented by `maya.ross` from `10.10.1.42` matches on a Mac receiver and a later Linux receiver, consistent with one client key used across servers.

## Detailed Analysis

### Windows Security and Sysmon

I parsed 17,048 Security events and 11,113 Sysmon events across ten Windows hosts. All times below are UTC on November 2, 2026. The checks used the declared event version, keeping native provider and channel metadata separate from the normalized eCAR fields. Representative record-level checks are shown below.

| Source and record | UTC time | Fields checked |
| --- | --- | --- |
| DC-01 Security 28245269, EID 5156 v1 | 13:00:01.9813288 | Success keyword, decimal application PID, NT device path, outbound direction `%%14593`, and protocol 6. The socket `10.10.2.10:56479 → 10.10.2.11:389` matches Zeek UID `CBeiWhTBomjrM5E5gf`. |
| DC-01 Security 28245304, EID 4769 v0 | 13:01:12.9245041 | Machine principal in realm-qualified form, destination service account, `Status=0x0`, AES256 encryption type `0x12`, and a mapped IPv4 client address. |
| DC-01 Security 28246249, EID 4768 v0 | 13:22:54.7091220 | `ServiceName=krbtgt`, service SID ending in RID 502, `PreAuthType=2`, and successful status. Existing ticket reuse can explain a 4769 without a new in-window 4768. |
| DC-01 Security 28245356, EID 4688 v2 | 13:02:32.0709910 | Hex `NewProcessId=0xd9c`, creator PID `0x8cc`, `conhost.exe` with parent `csrss.exe`, and a system integrity mandatory label. |
| DC-01 Sysmon 3288934, EID 1 v5 | 13:02:31.7841223 | Decimal PIDs 3484 and 2252 match the Security record. Both files identify `conhost.exe` under `csrss.exe` and the subject LUID `0x3e7`. Sysmon includes a distinct ProcessGuid and labeled hashes. |
| DC-01 Security 28245543 and 28245546, EIDs 4624 v2 and 4634 v0 | 13:07:47.7032926 and 13:07:52.9902169 | Network logon and later logoff preserve `FILE-SRV-01$`, Type 3 and `TargetLogonId=0x6d054ad`. |
| DC-01 Security 28253183, EID 4771 v0 | 15:58:31.6563968 | KDC preauthentication failure uses audit-failure keywords, status `0x18`, `krbtgt` service and a mapped IPv4 address. |
| DC-01 Security 28256819, EID 4698 v0 | 17:20:00.4562876 | `TaskContent` parses as its own namespaced XML document after standard decoding of the outer event XML. |
| DC-01 Security 1, EID 1102 v0 | 18:42:23.4604587 | Clear event carries the Eventlog `UserData/LogFileCleared` structure. The subsequent Security channel records use the new record-ID sequence. |
| WS-MCHEN-01 Sysmon 525176, EID 22 v5 | 13:00:01.8960846 | `QueryStatus=0`, service locator query name, SRV data, GUID, decimal PID, and three-digit native `UtcTime`. |
| FILE-SRV-01 Security 271773–271779 | 13:00:05.2931504–13:00:12.3594560 | EIDs 4624, 5140, 5145, 4656, 4663, 4658 and 4634 preserve LUID `0xf4d52b8`. The file handle `0xfbe86bea` is requested, used with `AccessMask=0x2`, then closed. |

The Windows sample carries the success/failure keyword distinction and typed event shapes, including the use of named XML `EventData` elements for most audit operations. I found no ticket status and keyword conflicts in 4768, 4769, 4771 or 4776. I found no Sysmon GUID-bearing event landing more than 500 ms outside a visible create or terminate of that GUID on the same host. On WS-DRAMIREZ-01, several process events use LUID `0xcf36999` before EID 4624 record 236067. That 4624 is a Type 7 unlock following a matching 4800 and immediately preceding a matching 4801. The evidence supports an existing interactive logon session before the visible unlock.

### Network and Linux session evidence

I indexed 22,403 Zeek connections by sensor and UID, then joined DNS, SSL, HTTP, SMTP, files, SMB, and DHCP companions. Joined protocol records retained the recorded tuple where their native schemas provide it. The core SMB mapping at `17:35:24.872496` is the only unresolved connection reference in those joins. The `smb_mapping` row itself shows that the core sensor observed the application exchange. On FILE-SRV-01, 4624 record 273342 and 5140 record 273343 tie the account `omar.haddad`, LUID `0xf70c6b3`, source port 39514 and the `ClinicalExports` share together. The in-window logoff and client process exit make this stronger than a network row absent near an unknown session boundary.

As a control, `zeek-core/ssl.json` line 1 reports TLS 1.2 on UID `C5FwMKeFn3HRQFOC7P`, with a certificate FUID that matches lines 1 of both `files.json` and `x509.json`. The file value `sha1=61c2ffe5557cb932e97317235c4f81b5f9b89508` matches the X.509 fingerprint. The linked timestamps proceed from 13:00:59.409705 to 13:00:59.413041 to 13:00:59.420013. In `zeek-core/dns.json` line 1, `qtype=33`, `qclass=1` and `rcode=0` accompany two AD service locator answers and two TTLs. I examined TCP packet/byte bounds for capture artifacts. Every direction below the expected payload-plus-minimum-header bound reported enough missed bytes to account for the gap.

`FILE-LNX-01/syslog.log` lines 2–5 record the TCP socket at 13:00:09.111778, accepted public-key auth at 13:00:10.037135, PAM open at 13:00:10.169556 and logind session 179 at 13:00:10.733942. Core Zeek UID `Cs7zjMiCfEMwpmDHBc` began at 13:00:02.471113 and covered those events. The method-specific session was distinct from the nearby sudo PAM session. Nine Linux SSH accepts lacked a qualifying Zeek tuple in the supplied views. Each was a late-window session with endpoint FLOW observations and no same-session eCAR logout in the window. This is plausible if the exported `conn` summary would have been emitted at closure after the export cutoff.

### macOS and normalized eCAR

The two Mac files expose different evidence surfaces. The Endpoint Security exports declare `schema_version=1` and message `version=11`. The exec fields include `image_cputype=16777228`, consistent with ARM64, and actor, child and target structures preserve separate audit-token roles. Unified Log timestamps use six fractional digits and a UTC offset, while ES uses RFC 3339 with nine fractional digits. The wall-clock and Mach-tick pairs on each device are internally consistent at a 24 MHz tick rate. I could infer the architecture and message version from the records. The precise OS build and any export-side renumbering behavior are unverified.

- MAC-MROSS-01 ES lines 92, 93 and 97 show a launchd fork at 16:02:03.218567215 with child PID 49188 and PID version 2506203, followed by exec targets `xpcproxy` and `sshd-session` with the same PID and versions 2506204 and 2506208. Unified Log line 3 reports public-key acceptance from `10.10.1.42:59804` at 16:02:04.240156. The core Zeek TCP/22 tuple had opened 6.057 seconds earlier. ES line 104 has the actor under the same PID version, now with audit UID 501 and ASID 100003.
- MAC-MROSS-02 Unified Log line 2 reports keyboard-interactive/PAM acceptance from `10.10.1.41:59201` at 14:24:33.539705. Core Zeek shows the TCP/22 tuple opening 7.391 seconds earlier. The matching native ES actor at the subsequent fork on line 62 is `/usr/libexec/sshd-session`, PID 219, with audit UID 501 and ASID 100003.
- MAC-MROSS-01 ES lines 89–91 trace a temporary file at 15:40:43.810295383, 15:40:43.933743567 and 15:40:43.953903125. All three records preserve device 16777240 and inode 4398046511704. Close and rename preserve the 2,012-byte size. This is consistent with the file's contents being committed and its name changing.
- MAC-MROSS-01 Unified Log line 2 identifies kernel PID 0 and the AppleSystemPolicy sender at 15:42:09.009673. The message refers to evaluation of process 47104. I found no native exec notification or normalized process creation for that PID. I treat the message as evidence of a policy evaluation and leave execution outcome and side effects unconfirmed. ES `action_type=1` records are notifications, so a result placeholder alone does not establish an authorization decision.

The synthetic case for macOS rests on the narrow observed thread ID distributions and their common structure across two boot identities. An export that remaps or subsets identifiers could explain the data. The ES PID versions, signing fields and file inode chains were materially more convincing than the thread-ID texture. I found no basis to impose Windows logon event requirements or eCAR FLOW fields on the native Mac exports.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| distribution_texture | macOS Endpoint Security | Two hosts and 337 notifications | Strongest patterned artifact. Thread IDs are concentrated in narrow bands with the same startup offsets on two separate boots. Sanitization remains plausible. |
| contract_gap | Zeek SMB and conn | One of 130 SMB mappings, with independent endpoint corroboration | A straightforward same-sensor join breaks despite a short session established well within the window. An exporter could have filtered the connection. |
| distribution_texture | macOS Endpoint Security and eCAR | Two end-of-session event clusters | Two late process-exit bursts show closely parallel coverage and timing. Observed local logouts provide a viable production explanation. |
| weak_signal | Linux syslog | 359 CRON records across ten hosts | Repeated timing and job selection are consistent with central deployment or a collection filter. Limited weight. |

## Realism Score by Category

- **Field format accuracy:** 9 — Native XML structures, Zeek values and macOS actor and target fields parsed cleanly in the sample.
- **Temporal patterns:** 7 — Protocol stages generally line up with native clocks, with unusually compressed Mac exit groups.
- **Cross-source correlation:** 8 — Process, session and protocol keys usually resolve, with one well-corroborated SMB exception.
- **Behavioral realism:** 7 — Auth methods, role-specific activity and lifecycle changes have detail, with narrower Mac thread and Linux scheduler variation than expected.
- **Environmental consistency:** 8 — Endpoint platforms, mail and storage roles, network coverage and expected timing agree across the sampled sources.

## Recommendations

- If this were synthetic, preserve the same-sensor Zeek connection reference for completed SMB mappings such as `CD9xDzyz3w5Fe6tyOz`. If collection can omit a conn row, preserve export metadata that explains the filter or gap.
- If this were synthetic, model thread allocation at the host and boot level, including gaps for threads absent from the filtered view and reuse of a thread across events when warranted. Revisit the repeated near-boundary exit waves against the associated desktop lifecycle.
- If this were synthetic, reproduce the observed Linux CRON mix using the modeled deployment and forwarding policy. The uniform `sysstat`-only forwarding profile across servers and workstations is plausible when that policy is explicit.
