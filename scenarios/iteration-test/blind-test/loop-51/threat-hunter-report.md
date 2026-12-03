# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 84  
**Synthetic-Confidence Score:** 76

## Executive Summary

The dataset supports practical multi-source hunts across a mixed Windows, Linux, and macOS environment. The strongest evidence of synthesis is an outcome-dependent gap in Windows network logons, reinforced by unusually uniform macOS exit outcomes and repetitive Linux daemon telemetry. Several investigations nevertheless retain credible socket, identity, file, and process transitions.

## Evidence For Synthetic

- [contract_gap] Across six Windows workstations, **0 of 40** successful Type 3 logons with a usable remote IP and nonzero source port have a matching source IP, source port, and destination IP in any of the three Zeek connection logs or the endpoint flow records within two minutes. The same workstations also have **0 of 40** matching local Windows Security 5156 events. All four comparably pivotable Type 3 failures on `WS-AJOHNSON-01` have a matching 5156 and Zeek flow. For example, at 16:00:39.461 Security record 130538 and Zeek core UID `C9Ykw7cw6WaUIALpPt` agree on source `10.10.1.99:42069`. The subsequent Type 3 success at 16:00:45.251, Security record 130539, reports `10.10.1.99:52578`, which has no flow to that workstation. The same Zeek and eCAR join matches **336 of 346** successful Type 3 records on the two domain controllers and Windows file server. Selective auditing is plausible, but the outcome-by-role split spans host-local and network telemetry and materially degrades ordinary hunt pivots.
- [contract_gap] The 17:00 service-based lateral movement on `DC-01` contains a concrete session-to-transport gap. At 17:00:10.895 the destination eCAR logon identifies `10.10.1.35:62494` and logon ID `0x558f1a0`. Security 4697 record 28256061 uses the same ID for the subsequent `PSEXESVC` installation. Zeek core shows the same source and destination on SMB and RPC at 17:00:20.497 and 17:00:21.493, using ports `62442` and `62443`. Neither the time nor the source ports allow those visible flows to establish the earlier reported logon. An earlier unobserved connection could account for it. I treated this as a targeted example of the authentication coverage weakness and did not give it independent weight.
- [distribution_texture] Every visible native macOS Endpoint Security exit has `event.exit.stat=0`, across **49** exits on `MAC-MROSS-01` and **55** on `MAC-MROSS-02`. These exits include user shells, short-lived command utilities, SSH clients and helpers, and background jobs. For example, the 14:03:36.119 curl exit and 14:03:39.082 bash exit on the first Mac both report zero. Success-only selection could produce this texture. The sample spans enough kinds of execution to merit moderate weight.
- [distribution_texture] IRQ balancing has a conspicuously large and repetitive share of Linux syslog across different server roles. `DB-PROD-01` has 62 IRQ records in 201 syslog lines, `LOG-MON-01` has 64 in 272, and `APP-INT-01` has 62 in 276. Across the 11 Linux exports, 265 of 526 `irqbalance` records are ban or affinity-hint messages. For example, `APP-INT-01` records the IRQ 16 affinity hint at 13:07:09.998 and `DB-PROD-01` records that same message family 20 times. Fleet-wide verbose collection could account for some repetition. The recurring share across differently tasked servers makes the baseline feel less varied. I excluded the regular ten-minute `sysstat` cron messages from this finding because scheduled execution explains that cadence.

## Evidence For Real

- In both directions, Mac-to-Mac SSH sessions join on the full socket tuple and preserve the expected order of transport, authentication, and shell setup. The receivers record distinct authentication methods. The evidence is specific enough to avoid attributing the sessions to a shared credential merely because the local account names agree.
- The SMB manifest has visible state across platforms. `MAC-MROSS-01` writes `pipeline-manifest.json` at 15:13 and Zeek records 71,993 bytes. `WS-OHADDAD-01` writes 68,985 bytes at 15:26, and subsequent reads at 17:41, 18:01, and 18:42 report 68,985 bytes. The Linux server records a separate sharing violation at 15:26:12.056. Named content, state changes, and a failed operation are visible from the expected roles.
- The Windows logs preserve distinctions between bad-password network attempts, a disabled batch identity, ordinary computer-account use, and a remote-interactive logon. For example, `MAIL-FIN-01` has three Type 4 failures for `svc_deploy` with substatus `0xc0000072`, while `WS-AJOHNSON-01` reports wrong-password substatus `0xc000006a` during the 16:00 cluster. Those account and logon-type distinctions help triage.
- A high-volume outbound upload on `WS-AJOHNSON-01` can be followed from a local file read through the originating process, client-to-proxy TCP leg, inspected proxy request, and upstream TLS observation. Proxy request bytes and Zeek transport bytes differ in the expected direction and magnitude for different measurement boundaries.

## Detailed Analysis

### Scope and method

The delivered window is approximately 13:00–19:00 UTC on 2026-11-02. There are 23 named endpoint directories with normalized eCAR, 10 with Windows Security and Sysmon XML, 11 with Linux syslog, and two with macOS Endpoint Security, Unified Log, and zsh history. The network exports cover Zeek core, DMZ, and DB views, two Snort sensors, an ASA firewall, and a proxy access log. I counted 12,321 core, 10,580 DMZ, and 466 DB Zeek connection rows, including overlapping sensor observations, plus 4,672 proxy and 26,098 ASA rows. The internal address ranges expose workstation, internal server, DMZ, and DB roles across `10.10.1.x` through `10.10.4.x`. The normalized principal field has 37 distinct labels across endpoints, including machine accounts and OS/service identities.

For logon-to-flow pivots I normalized IPv4-mapped IPv6, kept target host identity in the key, and joined on source address and port to flows reaching the audited target within ±120 seconds. Destination port is absent from some logon records and was omitted from that initial join. The local 5156 cross-check searched the workstation’s whole supplied Security export for the same source address and port. For strict process pivots I used host plus process GUID, UUID, or the macOS audit token as available. In ten Sysmon exports I found no case of one of the tested process references preceding an observed create or following an observed exit with the same GUID. I infer platform and role from the recorded providers, process paths, and services.

### Windows hunt

Zeek core DHCP line 31 identifies `10.10.1.99` as `LT-MRIVERA-02` at 15:43:44.165. At 16:01:17.873, Zeek UID `CyPV0BUbEC9mu6sh9A` starts a roughly 29-minute TCP/3389 flow to `WS-AJOHNSON-01`, with matching outgoing and incoming eCAR flows. The target’s successful Type 10 event at 16:01:25.665 carries source port `42736` and logon ID `0x26fcba2`. `userinit.exe`, `explorer.exe`, and Outlook follow under that desktop identity. Later, Sysmon records the high-integrity `ms-index-service.exe` at 16:45:04.245, process access to SYSTEM-owned LSASS and creation of a thread in it at 16:45:07, with corresponding eCAR events. This supports suspicious process access and injection. Successful recovery of a particular credential would require separate evidence.

DC-01 Security records document `svc_dirsync` creation at 17:15:06.191, addition to Domain Admins at 17:15:11.059, a service and scheduled task at 17:19:44, log clearing at 18:42:21.754, and deletion of the account at 18:50:30.572. The 1102 record starts a new visible Security record sequence at ID 1. I treated the pre-clear and post-clear records as an aggregate collection. Near the end, `WS-AJOHNSON-01/ecar.json` lines 1074 and 1146–1148 connect `cache_7f3a.zip` creation and a later curl read with the outbound client port `53905`. Proxy lines 4253–4254 give that socket a CONNECT and inspected POST with the same tunnel ID and `cs_bytes=18783258`. Zeek core `CGkNNzIIkDNv2uAe2q9` has `orig_bytes=18810012` and DMZ TLS `CHmU5tySyfiDQKLCkII` identifies the upstream hostname. This is persuasive evidence of a large transfer following staging. The records do not establish the archive’s complete contents.

### Linux and macOS hunts

At 15:15:03 the ASA opens connection 1685831 from `WEB-EXT-01` to `APP-INT-01`, and both Snort sensors see port `42229`. At 15:15:09.583 `APP-INT-01/syslog.log` records accepted root authentication on that tuple. At 18:14:53.549 `zeek-db/conn.json` records the subsequent APP-to-DB SSH connection, followed by accepted root authentication on `DB-PROD-01` at 18:15:04.093. Database eCAR records SQL and gzip outputs, with the compressed file then read by the SCP process. A separate SSH connection in the reverse direction uses source port `54732`, followed by a receiving file create on APP at 18:16:22.871. At 18:18:57.209 Zeek SMB UID `CXIIWa5gpdWd3orNq` records writing the similarly named archive to the file server. The server’s Samba audit attributes that successful write to `svc_mhsync` at 18:18:58.851. The SSH account and Samba identity represent different authentication boundaries. The matching basename and consecutive observations support a staging hypothesis, with independent hashes needed to establish identical bytes at each hop.

On macOS the first reciprocal SSH pivot starts at 14:24:26.697 in Zeek core, UID `CDvBRGyoK0lyWYv2iG`, with source `10.10.1.41:60273`. The receiver’s Unified Log accepts keyboard-interactive/PAM at 14:24:36.299 and native Endpoint Security records the resulting zsh exec at 14:24:36.410. The reverse session starts at 16:02:03.213, UID `CHdav1Tz4iFPBIGe5m`, with source `10.10.1.42:64700`. The first Mac accepts public-key authentication at 16:02:09.239 and its Endpoint Security shell exec follows at 16:02:09.354. Both have later receiver logout records. Separately, eCAR records the curl-created `connector-check.sh` on the first Mac at 14:03:31.068, while Endpoint Security shows bash executing with that script as an argument at 14:03:36.142. The 15:42:09.010 Unified Log policy message for the unrelated `MeetingAssist` binary represents a separate observed policy outcome. The supplied native ES records do not show a successful execution of that app. The eCAR file lifecycle for the root-owned inventory plist and subsequent `sw_vers` execution associated with its job label support an observable inventory job. File removal alone does not prove job unload.

## Synthetic Indicator Summary

| Category | Affected sources | Scope | Effect on score |
|---|---|---|---|
| `contract_gap` | Windows Security, eCAR, Zeek | Six workstation targets plus one noteworthy DC session pivot | High. Coverage follows role and authentication outcome across multiple observers. |
| `distribution_texture` | Native macOS Endpoint Security | 104 exits on two hosts | Moderate. All wait statuses are zero across heterogeneous processes. |
| `distribution_texture` | Linux syslog | Multiple server roles in eleven Linux exports | Moderate. Repetitive IRQ housekeeping dominates several otherwise different hosts. |

## Realism Score by Category

- **Field format accuracy:** 8/10 — Most inspected records retain source-specific fields, including normalized versus native Mac process records and Windows authentication and process tokens.
- **Temporal patterns:** 8/10 — The SSH, RDP, file, and transport examples follow credible ordering, with visible variation between sources.
- **Cross-source correlation:** 6/10 — Strong file and process joins coexist with a systematic successful network logon blind spot.
- **Behavioral realism:** 8/10 — Distinct credential boundaries, file operations, and routine administrator activity create plausible alternative explanations for many individual signals.
- **Environmental consistency:** 7/10 — Sensor placement and role-specific network traffic are plausible, while IRQ message volume and exit outcomes are too uniform for the visible mix.

## Recommendations

- If this were synthetic, model the observed workstation transport behind successful network logons when they carry a remote address and port. Where a collection filter removes that transport, reflect the same scope consistently across success and failure, or represent the underlying difference in protocol or visibility in the associated records.
- If this were synthetic, take macOS exit outcomes from the observed action and process lifecycle, including naturally occurring nonzero and signal terminations for the selected process families.
- If this were synthetic, calibrate `irqbalance` severity and event volume to each host’s configuration and activity. Preserve the independent routine Windows, macOS, and Linux noise that already makes the dataset huntable.
