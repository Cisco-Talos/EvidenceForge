# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 92  
**Synthetic-Confidence Score:** 78

## Executive Summary

Most of the dataset would behave credibly in a SIEM, including Windows process identity, Zeek protocol joins, and SSH authentication timing across endpoint and network sources. The strongest synthetic indicators are an exactly reconstructed macOS hardware clock across two export families and a single reported filesystem device for both protected system paths and writable user files. A same-sensor SMB join gap and highly uniform Linux scheduler output add smaller signals.

## Evidence For Synthetic

- **[distribution_texture]** Every Endpoint Security (ES) `mach_time` on both Macs is an exact multiple of 24 ticks, and all 349 declared nanosecond timestamps end in `000`. All 349 ES rows and all five Unified Log rows obey exactly `ΔMach ticks = 24 × ΔUTC microseconds` within each host, with zero tick residual over nearly six hours. The nominal rate can be legitimate. Identical microsecond quantization in raw-looking tick fields across both sources and hosts is the artifact. A pipeline that reconstructs hardware timestamps during sanitization could also produce it.
- **[environment_or_collection_plausibility]** MAC-MROSS-01 ES reports `st_dev=2876` for `/`, `/usr/bin/ssh`, Apple Terminal under `/System/Applications`, and a user document while a third-party editor creates and writes it at 14:39:29–14:39:30 UTC. MAC-MROSS-02 similarly reports `st_dev=692` for `/`, `/sbin/launchd`, and third-party iTerm under `/Applications`. On a standard macOS split System/Data configuration, protected system content and writable data have distinct filesystem device identities. A custom filesystem or export that remaps device IDs could account for this, and the exact OS build and mount table are unavailable.
- **[contract_gap]** In `zeek-core/smb_mapping.json` line 125, UID `CbzVU59iXyCLqX9sC1d` at 17:35:24.870808 UTC records `10.10.1.22:59391 → 10.10.2.20:445` for `ClinicalExports`. Neither that UID nor the four-field endpoint/port tuple appears in any supplied `conn.json`. Three Windows Security records corroborate the server-side session and share access. This is a localized gap affecting a same-sensor UID join. Export selection or a connection that outlasted collection remain possible.
- **[distribution_texture]** Across ten Linux hosts spanning application, file, mail, proxy, web, monitoring, and workstation roles, all 360 `CRON` records are for the same `sysstat` job. Each host has exactly 36 records at ten-minute intervals with phase minute 05 or 06 and timestamp offsets confined to 40.270–353.750 ms after the scheduled minute. A centrally deployed job and a selective collector could explain this, so it carries little weight on its own.

## Evidence For Real

- The Windows XML uses source-specific identifiers and types. In `DC-01/windows_event_security.xml`, Event 4688 v2 shows child PID `0xcdc` and creator PID `0x8cc`, which appear as decimal `3292` and `2252` in Sysmon Event 1 v5. The Sysmon create and exit rows share a process GUID. Event 1102 has its own Eventlog provider and namespaced `UserData`, and record numbering visibly restarts there.
- Zeek DNS, HTTP, SMTP, and TLS rows preserve sensor-local connection identity, and TLS certificate FUID chains join to the corresponding certificate and file rows. DNS contains legitimate negative responses and varied query types. In DHCP, the visible intervals cluster around the expected renewal points for 3,600-, 7,200-, and 14,400-second leases, with variable timing across clients.
- Native Linux SSH logs and macOS Unified Log distinguish authentication from normalized eCAR session records and network TCP evidence. The same remote IP and source port persist, and the joined examples place transport before authentication. On MAC-MROSS-01, ES also preserves device/inode identity through a file create, modified close, rename, and later close.
- Firewall connection records have plausible source-native connection IDs and endpoint positions. In `fw-perimeter/cisco_asa.log`, connection `1681560` shows an external endpoint, inside-to-outside port translation, a TCP FIN teardown, and matching translation retirement. The native seconds resolution is distinct from the surrounding subsecond Zeek data.

## Detailed Analysis

I parsed 18,020 Security records and 11,805 Sysmon records from ten Windows hosts, 25,036 Zeek connection rows from three sensors, both macOS native-looking NDJSON streams, and the eCAR host records. I checked Linux syslog authentication using message text, PID, and TCP source tuple and parsed firewall build and teardown pairs. The timestamps below are for November 2, 2026, UTC. Host references omit the common `.meridianhcs.local` suffix for readability.

| Sample records | Source semantics and SIEM impact |
| --- | --- |
| `DC-01` Security 4688 v2 #28245268 and 4689 v0 #28245272, plus Sysmon 1 v5 #3288907 and 5 v3 #3288909 | The `conhost.exe` start records at 13:00:03.1987818 and 13:00:03.0897386 share PID 3292 and creator PID 2252. Its Sysmon GUID `{83eb9c06-8953-6ae8-2902-00104d00f27b}` terminates at 13:00:06.7072459, followed by Security termination for PID `0xcdc` at 13:00:06.9495824. Provider-specific formatting and capture latency are credible. |
| `WS-MCHEN-01` Security 4624 v2 #948825 and #949529, 4801 #949531, 4634 #949717 | LUID `0x6ce84e9` opens as interactive type 2 at 13:34:55.0492715, is reused by unlock type 7 at 17:05:51.8352636, and retains type 2 at logoff at 17:48:35.4669464. A latest-row-per-LUID join incorrectly labels this a mismatch. Event 4801 establishes the unlock meaning. |
| `DC-01` Security 4624 v2 #28247393 and `zeek-core/conn.json` UID `CFRnlmRltDYyiXPhb2` | Type 10 logon at 13:46:16.6165582 carries `::ffff:10.10.1.35` and source port 54912. After IPv4-mapped IPv6 normalization, the TCP/3389 flow starts at 13:46:07.473462 and has state `SF` and duration 2,657.089845 seconds. |
| `DC-01` Security 4769 v0 #28245300 and 4768 v0 #28247344, plus 1102 #1 | 4769 has a successful machine-account service-ticket request with `TicketEncryptionType=0x12`. 4768 has `ServiceName=krbtgt`, `Status=0x0`, and `TicketEncryptionType=0x11`. They are different principals. Ticket caching and the window prevent requiring an observed TGT before every TGS. Event 1102 at 18:42:26.1488535 explains the Security record-ID reset and needs its own XML parsing path. |
| `FILE-SRV-01` Security #273585–273587, plus `zeek-core/smb_mapping.json` line 125 | Events 4624, 5140, and 5145 at 17:35:24.5916231, 17:35:24.6798030, and 17:35:25.1326139 preserve LUID `0xf86decd`, IPv4-mapped client address and client port 59391. The mapping path agrees with the Windows `ClinicalExports` share. Without a transport row, the SMB UID cannot enrich a same-sensor connection search. |
| `zeek-core/dns.json` UID `CEsv18DVnnZj8OBsumh` and `zeek-core/ssl.json` UID `CBRMWleEDfW6Vv4jCt` | The DNS SRV row has matching answer/TTL counts, numeric qtype 33 and the same tuple as its connection. The TLSv12 row's server certificate FUID `FCYCs7Wh1Jz2GFIMBz` joins to `files.json` and `x509.json`. The file sender and receiver agree with responder-originated TLS data. |
| `APP-INT-01/syslog.log` lines 111–113, 143 and `ecar.json` rows 213–214, 297 | Zeek UID `C9hm8QQF0W4mJUGmYhp` opens TCP/22 at 15:01:32.155939. eCAR observes an inbound flow at 15:01:34.143. At 15:01:40.910373 PID 3409226 logs public-key acceptance from source port 49188. PAM opens at 15:01:41.026031 and eCAR login follows at 15:01:41.975. PAM closes at 16:00:29.854865 and the eCAR logout preserves LUID `0x152558d8`. |
| `MAC-MROSS-01` ES global sequences 16–17 and 80–81, plus Unified Log and eCAR SSH | The fork identifies child PID 29954/version 2486919. The exec notification carries the old process and an exec target with the same PID and version 2486920, with different signing identities. The file-create and modified-close records retain inode `4398046511104` and show size 0 then 947. Separately, the 16:02:07.079572 Unified Log SSH acceptance from port 64841 follows an eCAR inbound flow at 16:02:03.441 and precedes its eCAR login at 16:02:08.648. |

Across the Windows population, 1,003 of 1,054 Security 4688 rows matched Sysmon process creates on host, numeric PID, and case-insensitive image within 0.5 seconds, with matching parent PIDs for all those pairs. Matched Sysmon exits preserved process identity and followed their creates. The LUID check found 419 of 422 Security 4634 rows with an observed non-reserved 4624. The apparent type difference resolved to the unlock example above. The 4769 records carry zero LogonGuid, so there is no nonzero GUID join to validate for those records. The logs establish some Windows binary build families through version fields but leave exact patch state unresolved.

The Zeek join found no tuple discrepancies for DNS, HTTP, SMTP, or TLS rows with connection UIDs. All 1,650 TLS server certificate references examined linked to a file row and an X.509 row. I found no payload size above IP byte totals. A tighter minimum-header calculation only failed on loss-bearing TCP rows and was reconciled by the missing-byte budget, consistent with sequence-derived byte accounting. In the ASA file, 10,677 parsed teardowns matched their builds by ID and tuple, with reported duration agreeing within the one-second text precision.

For macOS, both ES files declare message version 11. Their fork, exec, exit, and file-operation payloads have distinct actor/target structures. Audit-token PID version and signing identity were usable for the sampled process joins. Unified Log shows a kernel writer and an AppleSystemPolicy sender for the 15:42:09.009673 message on MAC-MROSS-01, while the SSH message uses `/usr/libexec/sshd-session` as writer and sender. I interpret the policy text as a policy message and ES actions as notifications. Version-specific native field omissions require an exact OS/export contract and did not affect the score. The exact clock result comes from comparing source-native values. The 13:00:26.430242 ES row is at tick `24946987942152`, and the 13:02:49.143751 Unified Log row at tick `24950413066368`, yielding 3,425,124,216 ticks over 142,713,509 microseconds. The same calculation holds throughout both hosts.

## Synthetic Indicator Summary

| Category | Source family and scope | Effect on the score |
| --- | --- | --- |
| `distribution_texture` | macOS ES and Unified Log, all 354 rows on both hosts | High. Both native-looking sources expose the same complete loss of sub-microsecond hardware-clock resolution. |
| `environment_or_collection_plausibility` | macOS ES file and executable metadata, both hosts | Medium to high. The system and data sides of standard macOS storage are represented as one device per host. |
| `contract_gap` | Zeek Core SMB mapping, one of 178 rows | Low to medium. Endpoint records corroborate one operation, but the connection UID is absent where the same analyzer's transport join would normally resolve. |
| `distribution_texture` | Linux RFC 5424 scheduler rows, 360 rows on ten hosts | Low. The same limited timing texture spans several roles and could also come from a shared package and a message filter. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — Windows and Zeek shapes, datatypes, and source-specific IDs mostly support standard parser behavior.
- **Temporal patterns:** 7/10 — Transport and lifecycle orders hold in sampled joins, with conspicuous exact clock reconstruction on macOS.
- **Cross-source correlation:** 9/10 — Strong process and protocol identity, with an isolated SMB mapping that lacks its own sensor's transport row.
- **Behavioral realism:** 8/10 — Authentication, process, and file lifecycles behave credibly, with a uniform Linux scheduler subset.
- **Environmental consistency:** 7/10 — The Windows, Linux, and sensor roles align with the observed sources, while macOS device identity flattens the expected storage topology.

## Recommendations

- If this were synthetic, preserve the native tick resolution when rendering ES and Unified Log. If an exporter intentionally reconstructs Mach ticks, document the representation as transformed so precision-sensitive sequence detections can account for it.
- Render separate filesystem devices for the macOS System and Data volumes where that configuration applies. Keep stable device/inode pairs for a file across rename and close.
- Validate the same-sensor `smb_mapping` UID-to-connection join. Make filtered, still-open, and otherwise intentionally unmatched connections distinguishable in the export contract.
- If the Linux syslog selection is intended to represent general cron activity, include the configured jobs and timing for the different host roles. If it deliberately selects the `sysstat` family, document that selection so recurrence can be interpreted correctly.
