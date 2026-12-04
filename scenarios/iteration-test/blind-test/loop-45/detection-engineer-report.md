# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 83  
**Synthetic-Confidence Score:** 68

## Executive Summary

The six-hour capture is largely plausible at the field and lifecycle level, including Windows process identity and macOS SSH authentication across endpoint and network views. I favor synthetic because one Zeek SMB record has a broken same-sensor connection reference, while the RDP timing, Windows executable-version fields, and macOS file inode allocation show repeated patterns consistent with templating. Collection filtering and telemetry normalization could account for some of these findings.

## Evidence For Synthetic

- [contract_gap] `zeek-core/smb_mapping.json` line 125 has UID `CbzVU59iXyCLqX9sC1d` at 17:35:24.870808 UTC for `10.10.1.22:59391 → 10.10.2.20:445`. The UID and exact tuple are absent from core `conn.json`. The same tuple appears independently in the client’s outbound eCAR FLOW and the server’s inbound eCAR FLOW, so there is a transport to investigate. This is the only broken UID among the 178 core SMB mappings. It prevents an ordinary sensor-local pivot to duration, TCP state, and byte counts. A connection-specific export or collection loss is possible.
- [schema_or_format] Every one of the 16 version-2 Security 4624 records with `LogonType=10` carries a literal dash in `RestrictedAdminMode`, the field intended to carry the yes/no state for RemoteInteractive logons. DC-01 record `28247393` at 13:46:16.6165582 is one example. Its other version-2 token flags are present as resource tokens. A uniform compatibility default or exporter transformation could explain the value. A SIEM rule dependent on the flag gets no value from any observed RDP success.
- [distribution_texture] All 16 Type 10 logons matched a core TCP/3389 flow by client address and ephemeral port. Their Security 4624 timestamps followed the TCP starts by 7.075–9.856 seconds, with a median of 8.323 seconds across two DCs, two member servers and a workstation. Two near endpoints of the timing range are FILE-SRV-01 at 15:43:48.5867374 and MAIL-FIN-01 at 17:59:08.4738166. Common client configuration can narrow timing, but the same approximately three-second band across these systems suggests a shared timing profile.
- [distribution_texture] Sysmon Event 1 on DC-01 reports `10.0.20348.1` for 147 Windows System32 process starts covering 16 distinct executable names, including `conhost.exe`, `taskhostw.exe`, and `svchost.exe`. DC-02 shows the same value in 139 starts covering 12 names. FILE-SRV-01 instead reports a repeated `10.0.17763.1` in 103 starts covering nine names. The clean per-host base-version repetition across executable types looks like a host-level default in a per-file field. It remains possible for individual binaries to retain base versions, and this field alone cannot establish patch status.
- [weak_signal] The five file-create notifications in `MAC-MROSS-01/macos_endpoint_security.ndjson` carry consecutive inodes `4398046511104–4398046511108` on `st_dev=2876`, starting at exactly 2⁴². They span 14:39:29.808867–18:32:10.350172 and include direct document creation and temporary files used for rename-based saves. The aligned start and compact range look like a dedicated allocation sequence. Selective capture, filesystem allocation behavior, or consistent anonymization could account for this small sample.

## Evidence For Real

- Windows Security and Sysmon parse as XML with distinct providers, channels, event versions, and event-specific names. DC-01 maps successful Type 3 logon `0x53b859e` for `FILE-SRV-01$` to the later 4634 for the same SID and logon type. Of the same-host LogonID groups, 418 have exactly one visible 4624 followed by one 4634. Other lifecycle shapes include the workstation lock/unlock sequence and sessions already active when the capture begins.
- Windows Security 4688 and Sysmon Event 1 agree on process identity and parent fields. On DC-01 at 13:00:03, Security records hexadecimal child PID `0xcdc` as `conhost.exe` and parent PID `0x8cc` as `csrss.exe`. Sysmon reports the child as decimal `3292` and carries an independent process GUID. I also matched 128-bit eCAR identifiers to numeric PIDs using the appropriate actor or target role, with no contradictory PID assignments across the 23 endpoint files.
- The native Mac process evidence reflects POSIX image replacement. MAC-MROSS-01 ES record 13 keeps PID `29958` and audit session `100003` while moving from `zsh` PID version `2486933` to `sw_vers` PID version `2486934`. Normalized eCAR shows a create, an image modification, and termination under one process object ID. File creates, modified closes and rename notifications preserve distinct operations and file identities.
- The Mac and Linux SSH traces support both sequence and endpoint identity. MAC-MROSS-02 inbound eCAR FLOW, Unified Log `sshd-session` acceptance, and normalized SSH login carry the same source address and port in that order. On APP-INT-01 the same `sshd` PID writes connection, public-key acceptance, and PAM session-open messages before `systemd-logind` registers the session.
- Zeek reconstructions preserve useful sensor differences. In a core/DB pair for the same TLS tuple at approximately 17:06:29 UTC, the core view has `missed_bytes=10`, four originator packets and `history=ShADadRG`. The DB view has zero missed bytes, five originator packets and `history=ShADadR`. The lower core originator payload differs by 10 bytes. This distribution supports sensor-local visibility. The DNS-to-TLS example below also retains concrete field and certificate consistency.

## Detailed Analysis

### Collection scope and checks

I parsed all 20 Windows XML exports, totaling 18,020 Security and 11,805 Sysmon events. I checked all 25,036 Zeek connection rows across three sensor views and joined protocol rows within the originating sensor. I parsed 349 macOS ES version-11 notices, five Unified Log messages and the normalized endpoint data from both Macs. Representative records below are dated November 2, 2026 UTC. Host prefixes identify directories with the common `.meridianhcs.local` suffix.

| Source and representative records | Field and timing checks |
| --- | --- |
| DC-01 Security 4624/4634 at 13:04:37.9674442 and 13:05:00.7833857 | Version 2 success and version 0 logoff have level and opcode 0 and audit-success keywords `0x8020000000000000`. The mapped IPv4 source, network LogonType 3, security ID, and matched LUID are coherent. |
| DC-02 Security 4625 record `25382349` at 16:05:16.3159256 | Audit-failure keywords `0x8010000000000000`, status `0xc000006d` and substatus `0xc0000072` are compatible with a failed logon due to a disabled account. |
| DC-01 Security 4768 at 13:45:20.5314369 and 4769 at 13:00:59.1201267 | The 4768 targets `krbtgt` and has pre-authentication type 2. The 4769 names a service account and has a service-ticket field set. The principals differ across these two examples, and a TGS earlier in the window can use a ticket obtained before collection began. |
| DC-01 Security 4688 and Sysmon 1 at 13:00:03.1987818 and 13:00:03.0897386 | The hexadecimal and decimal PIDs agree. Sysmon `UtcTime=2026-11-02 13:00:03.089` has millisecond precision. The Security header has the finer 100 ns representation expected of its timestamp type. |
| Core Zeek DNS and conn rows for `CqDTqAQqrbe8DbtZGF`, then conn, ssl and files for `CBRMWleEDfW6Vv4jCt` | DNS starts at 13:00:23.803829 with a 6.255 ms RTT and returns `10.10.2.21`. TCP/443 to that address starts at 13:00:24.212460 with TLS 1.2 and SNI for the same server. The first certificate's file UID `FCYCs7Wh1Jz2GFIMBz` appears in the TLS chain, files log and X.509 log. The files SHA-1 and certificate fingerprint agree. |
| APP-INT-01 `syslog.log` lines 111–114 and core Zeek `C9hm8QQF0W4mJUGmYhp` | TCP begins at 15:01:32.155939. The host subsequently reports peer `10.10.1.42:49188`, public-key acceptance at 15:01:40.910373, PAM open at 15:01:41.026031, and logind session creation at 15:01:41.666643. |
| MAC-MROSS-02 endpoint FLOW, Unified Log line 2 and endpoint LOGIN for peer `10.10.1.41:58356` | Zeek opens TCP/22 at 14:24:26.771185. The normalized FLOW at 14:24:27.358 precedes `sshd-session` acceptance at 14:24:32.785824 and the matching normalized LOGIN at 14:24:33.816. Logout reuses the eCAR object ID and the SSH LUID. |

### Matching and source semantics

For Windows process tests I matched Sysmon on its ProcessGuid and used the event-specific source and target fields. The overlapping Security 4688-to-Sysmon 1 comparison used same-host child PID plus a one-second time bound and checked both executable paths and parent PIDs. Windows audit event pairs used host and LogonID. The sample includes both reused well-known service LUIDs and four interactive LUIDs recurring in workstation unlock records for the same user. A per-user or PID-only join would have yielded false identity contradictions.

The ES stream exposes message version 11, numeric notification action type, process and parent audit tokens, signing details, and file stat structures. A MAC-MROSS-01 policy message at 15:42:09.009673 uses the kernel as process writer and AppleSystemPolicy as sender image. It establishes a policy diagnostic for the named application. The record alone establishes neither successful exec nor process side effects. On the same Mac, the 15:40:43 file create, modified close and rename preserve inode `4398046511106` as the temporary source moves into the document path. The same inode appears on a later close of the destination. Those file relationships provide stronger behavioral evidence than an inferred UI or policy outcome. The capture supports the presence of macOS and the ES message version. I could not independently establish a precise macOS release from those records.

For Zeek I compared tuple fields where a companion exposed them, then checked transport-relative timing for the protocol observations. Sensor-local UIDs are the correct join keys. Shared tuples across distinct sensors had a repeatable clock offset and some packet visibility differences. The SMB orphan survives a search by UID and exact tuple and is a different issue from cross-sensor clock offset. On FILE-SRV-01, a separate normal SMB example at 13:05:47–48 pairs Security 5140 and 5145 for the same share, stream tuple, and path visible in core `smb_mapping.json` and `smb_files.json`.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `contract_gap` | Zeek SMB and connection data | 1 of 178 SMB mappings on core | Concrete pivot failure for one in-window SMB connection. Moderate weight because capture or export loss remains plausible. |
| `schema_or_format` | Windows Security RDP logons | 16 of 16 Type 10 4624 v2 records | Uniformly unavailable field where the event type calls for a meaningful flag. Affects restricted-admin detections. |
| `distribution_texture` | Core Zeek and Windows Security | 16 RDP flows across five targets | Tight common auth delay across different hosts and users. Moderate weight given the sample and possible client policy. |
| `distribution_texture` | Windows Sysmon process creation | Hundreds of System32 starts | Run-wide per-host version repetition across distinct images, consistent with a per-host metadata default. |
| `weak_signal` | macOS ES file notifications | Five creates on one Mac | An exact 2⁴² start and consecutive inode allocation. Low weight because the capture is small and can be filtered or scrubbed. |

## Realism Score by Category

- **Field format accuracy:** 8 — XML audit headers, process PIDs, Zeek keys and Mac audit tokens parse coherently, with one repeated concern in the RDP flag.
- **Temporal patterns:** 7 — Most causal ordering and timestamp precision hold up, with an unusually tight TCP-to-RDP-authentication band.
- **Cross-source correlation:** 8 — Process, TLS/DNS, SMB and SSH pivots generally work. One SMB mapping has a broken transport UID.
- **Behavioral realism:** 8 — The records preserve account type, audit role, process identity, and file- and session-lifecycle distinctions.
- **Environmental consistency:** 7 — Source placement reflects differing endpoint and application roles, while Windows executable versions show unusually narrow within-host variation.

## Recommendations

- If this were synthetic, retain or reconcile the core connection row when emitting an SMB mapping against that UID. Test the join after source filtering so the relationship remains usable.
- If this were synthetic, use the actual RemoteInteractive authentication mode to populate `RestrictedAdminMode` and validate version-2 output against native Type 10 records from the intended Windows builds.
- If this were synthetic, sample RDP TCP-to-logon intervals by client/authentication behavior and target conditions. Preserve the attached TCP flow and vary latency across comparable cases.
- If this were synthetic, source Sysmon executable metadata from per-image fixtures consistent with the host's software inventory. If inode identifiers are modeled or anonymized, preserve volume-local file identity without assigning consecutive IDs to every visible create across a multi-hour window.
