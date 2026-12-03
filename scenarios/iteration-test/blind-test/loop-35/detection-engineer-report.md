# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 95  
**Synthetic-Confidence Score:** 86

## Executive Summary

The logs are likely synthetic. Windows Security Event 5156 repeatedly assigns the same filter runtime identifier to two distinct Windows Filtering Platform layers on the same host, which contradicts the native filter object model. The two Mac archives show exact clock relationships across different source families, while the Windows process, Zeek protocol, and SSH session joins held up in the records examined.

## Evidence For Synthetic

- [hard_contradiction] In `DC-02.meridianhcs.local/windows_event_security.xml`, Event 5156 record `25377674` at `13:07:44.9108163Z` assigns `FilterRTID=20780` to outbound `LayerRTID=48`. Record `25377675` at `13:07:45.0786023Z` assigns the same ID to inbound `LayerRTID=44`, 167.786 ms later. A WFP runtime filter ID identifies a filter object with one layer. Four IDs exhibit this pattern across three hosts, involving 700 of the 11,773 Event 5156 rows.
- [distribution_texture] All 326 Endpoint Security and Unified Log timestamps across the two Mac archives satisfy `mach ticks = 24 × wall-clock microseconds since the host's inferred anchor` exactly. The anchors are `2026-10-21T13:00:00Z` and `2026-10-06T13:00:00Z`, exactly matching the respective `launchd` start times. Every ES wall timestamp has three trailing zero fractional digits, and every corresponding native tick count is divisible by 24. This is consistent with constructing both clock fields from one microsecond timestamp. Export-time clock normalization could also produce it.
- [distribution_texture] Every ES create on `MAC-MROSS-01` carries one of four consecutive inode numbers beginning at exactly 2⁴² over a period of 3 h 13 min. The 28 distinct executable inodes sampled on the same `st_dev=2876` fall between `2992445` and `2992539`. The file creates are coherent through close, unlink, and rename, but their power-of-two allocation boundary and perfect succession look like a distinct object counter. The sample is small and restricted to one editor's observed creates.
- [distribution_texture] Core Zeek timestamps are 110.461–118.556 ms later than DMZ for 5,320 unique same-protocol/four-endpoint-field pairs within one second. The median is 114.226 ms and standard deviation is 1.108 ms across TCP, UDP, and ICMP combined. Separately, 46 exact-tuple Snort core DNS alerts trail the Zeek core transaction start by 222.144–281.762 ms. This weakly favors a stable per-export timing model. Fixed collector offsets, buffering, or timestamp conversion could account for the pattern.
- [contract_gap] One of 129 mappings in `zeek-core/smb_mapping.json` has no same-sensor `conn.json` UID. The mapping `C4bqaKVpaYQLPkuTrz` appears at `17:35:24.871449Z`, using `10.10.1.22:59392 → 10.10.2.20:445` and the `ClinicalExports` share. This would break a same-sensor SIEM join, though a dropped connection record could account for a single orphan.

## Evidence For Real

- The 383 same-host Security 4624/4634 pairs I could join on non-well-known logon IDs agree on account, SID, domain and logon type, and close after login. The workstation records also distinguish initial Type 2 logon from Type 7 unlock. On `WS-PPATEL-01`, Logon ID `0xd9f40cf` is visible in a Type 2 at `15:40:37.8589385Z`, a 4688 process creation 827 ms later, and a Type 7 unlock at `17:27:25.6245871Z`.
- The 927 Security 4688 and Sysmon 1 pairs matched unambiguously by host, PID, image and a two-second timestamp window agree on parent PID, parent image and command-line text. Across all eight Type 10 logons, the IPv4-mapped source address and source port join a Zeek TCP/3389 flow in state `SF`, and the logon falls between its open and close.
- Zeek DNS, HTTP, SSL and SMTP protocol records follow expected visibility boundaries. For example, `zeek-core/http.json` logs a successful CONNECT with zero HTTP body bytes, and certificate chains appear on TLS 1.2 sessions while none are attached to TLS 1.3 records in the three supplied sensor exports. The latter fits passive TLS visibility.
- The Mac records separate kernel policy, application execution, process identity, and file activity. In `MAC-MROSS-01`, the Unified Log kernel policy message for PID `42008` at `15:42:09.009673Z` expresses a negative policy decision. The supplied ES stream contains no successful exec of that image. In an independent file sequence, the two rename variants and their eCAR object IDs follow a plausible atomic-save lifecycle.
- Linux PAM and SSH evidence shows ordinary differences in authentication outcomes. `MAIL-CLIN-01/syslog.log` reports a failed password at `17:22:28.375699Z` and a preauthentication close at `17:22:30.268748Z` for the same PID and peer. `DB-PROD-01/syslog.log` shows a separate successful public-key authentication within matching Zeek core and DB sensor TCP/22 intervals.

## Detailed Analysis

### Parsing and representative record checks

I parsed 17,780 Security XML records and 11,606 Sysmon XML records across ten Windows hosts, both Mac native exports and both normalized Mac eCAR streams, all three Zeek sensors, and selected Linux and perimeter records. Times below are UTC on November 2, 2026, unless stated otherwise. XML event record IDs belong to the named channel and host. The supplied records constrain product and OS versions unevenly, so comparisons are limited to visible event versions and corroborated source semantics.

| Record | Detection and parser check |
|---|---|
| `DC-02/windows_event_security.xml`, 5156 `25377674`, `13:07:44.9108163Z` | Decimal WFP process identifier and NT device path. `FilterRTID=20780` occurs at outbound layer `48`, violating the binding when joined to the next record. |
| `DC-02/windows_event_security.xml`, 5156 `25377675`, `13:07:45.0786023Z` | Same filter ID at inbound layer `44`. Direction resource token `%%14592` agrees with that layer, which rules out a mere inversion of the direction label. |
| `WS-PPATEL-01/windows_event_security.xml`, 4624 `358758`, `15:40:37.8589385Z` | Version 2, Level 0, Task 12544, Opcode 0 and audit-success keywords. Type 2, SID ending in `-1004`, and source address `-` fit console login. |
| Same Security channel, 4688 `358760`, `15:40:38.6860540Z` | Version 2, Task 13312, hexadecimal child PID `0x1830`, parent `0x181c`, and the preceding logon ID. The parent image is `userinit.exe`. |
| Same Security channel, 4624 `359261`, `17:27:25.6245871Z` | Type 7 retains `0xd9f40cf` and is followed by Event 4801. A last-row-wins 4624 lookup would incorrectly move the start of this session to the unlock time. |
| `DC-01/windows_event_security.xml`, 4768 `28245388`, `13:03:23.7991453Z` | Version 0 legacy Kerberos shape, Task 14339, `krbtgt`, AES256 identifier `0x12`, preauthentication type `2`, and IPv4-mapped client address. |
| Same Security channel, 4769 `28248417`, `14:10:48.4419722Z` | Version 0, Task 14337, service target `WS-AJOHNSON-01$`, zero status, and all-zero `LogonGuid`, which is a supported unavailable value. TGT record `28248416` precedes it by about 1.18 ms. |
| `WS-AJOHNSON-01/windows_event_sysmon.xml`, 10 `30296`, `13:01:59.2649613Z` | Version 3, Level 4 and Task 10. `SourceProcessGUID` and `TargetProcessGUID` are distinct, `GrantedAccess=0x1000`, and payload `UtcTime` has Sysmon's millisecond representation. |
| `DC-01/windows_event_sysmon.xml`, 7 `3292196`, `17:07:56.4439364Z` | Version 3 image-load layout distinguishes actor `lsass.exe` from a VMware module with `Signed=true` and `SignatureStatus=Valid`. |
| `FILE-SRV-01/windows_event_security.xml`, 4656/4663/4658 `271778`–`271780`, `13:00:05.9709815Z`–`13:00:09.7044244Z` | The request, access and close agree on handle `0xb013d0ff`, process `0x4`, and subject logon ID. The actual access `0x2` is a subset of requested `0x12019f`. |
| `zeek-core/dns.json` and `conn.json`, UID `CmN2OeyFuu5qT4yxIk`, `13:00:03.868779Z` | UDP/53, `A`, `NOERROR`, aligned answer and TTL vectors, and matching four endpoint fields. DNS RTT and connection duration both equal 678 μs. |
| `zeek-core/http.json`, UID `CSq0sCAqB8gkLkbWLP8`, `13:00:37.805519Z` | HTTP/1.1 CONNECT authority-form URI, `200 Connection Established`, zero body lengths and transaction depth 1. |
| `zeek-core/smb_files.json` and `files.json`, UID `CxQhZyV63qeVw3uEu`, FUID `FeipCp8MPfysT9eBuBu`, `13:04:44Z` | The SMB read on port 445 joins a 13,083-byte XML file record. Content flows from the responder with `is_orig=false`. |
| `DB-PROD-01/syslog.log`, sshd PID `1367751`, `13:12:11.540821Z` | Successful public-key authentication for peer `10.10.1.31:58899`, within the intervals of Core UID `Cy1TwdRf7jX1qxEfFwE` and DB UID `C93ifniu5gvSHbzZKsj`. The sensors differ in gap and packet counters while agreeing on tuple and outcome. |
| `MAC-MROSS-01/macos_endpoint_security.ndjson`, sequence `0`–`2`, `13:07:32.811343Z`–`13:07:32.835499Z` | Version 11 typed `fork` and `exec` notifications carry actor and child/target objects. Child PID `25527` is retained as the audit-token PID version advances `2482477 → 2482478 → 2482479`. |
| Same ES archive, sequence `88`–`90`, `15:40:43.810295Z`–`15:40:44.057191Z` | The temporary file creation and modified close preserve its inode, and rename uses the `new_path` destination variant. eCAR carries the file object ID through the rename and later edits. |
| Same Mac, `macos_unified_log.ndjson`, PID `44182`, `16:02:08.243284Z` | `sshd-session` reports public-key authentication from `10.10.1.42:54545`. ES has that process image in place by `16:02:07.278044Z`, Zeek records the flow at `16:02:02.087110Z`, and eCAR records the SSH login using the same peer at `16:02:10.018Z`. |
| Same Mac, `macos_unified_log.ndjson`, PID `0`, `15:42:09.009673Z` | Distinct `processImagePath=/kernel` and sender image `AppleSystemPolicy` describe a kernel message about a policy denial, while `42008` in the string identifies the affected process. |

### Windows filtering and authentication

The WFP defect survives a per-host grouping by `FilterRTID` and `LayerRTID`. On `DC-02`, `20780` is used in 308 receive/accept rows and 183 connect rows, interleaved across the six-hour window. Filter `20811` is similarly shared by 92 receive/accept and 75 connect rows. On `MAIL-FIN-01`, `27199` appears in 15 receive/accept and 25 connect rows, and on `WS-AJOHNSON-01`, `32173` appears once on each layer. Reinstallation or restart would be a possible concern for isolated, well-separated reuse. Here the same aliases recur on both sides of each other on DC-02 and MAIL-FIN-01, and DC-02 has the adjacent-record example above. A WFP detection enriching 5156 by filter runtime ID could assign the wrong rule or layer even with correct IP and process parsing.

Security source joins preserve types and identifier formats. The Type 10 logon on DC-01, record `28250593` at `14:57:42.0283529Z`, uses `::ffff:10.10.1.31:50252` in the address and port fields and joins Core UID `C0gyInCD9UPMDzFCeIG` from `14:57:33.487662Z` through `15:04:06.222800Z`. All eight Type 10 records carry `RestrictedAdminMode=-`. Treat that value as unknown in detection logic because the export gives no rendered restricted-admin value or corroborating client setting. I did not assign synthetic weight to it. Security 4768 and 4769 declare version 0, so I used their legacy field shape. File-version values on individual DC executables could not establish the KDC update or manifest revision.

### Network and perimeter

Across the three sensors, 4,385 DNS, 5,547 HTTP, 3,668 SSL, 79 SMTP, and 224 SMB file records had a connection record with matching same-sensor UID and endpoint fields. Each joined protocol timestamp fell in its connection interval within a 1 ms tolerance. The one SMB mapping orphan is a limited exception. Across the 23,141 connection rows, no same-sensor TCP tuple pair overlapped by more than 1 ms, and the sampled packet accounting obeyed its conservative payload/header bound after crediting reported gaps. Core and DMZ latency estimates were calculated only where each sensor had exactly one row on the protocol and endpoint tuple. For a concrete alert join, the Core Snort `.tk` alert at `13:14:42.997114Z` matches DNS UID `CJvF0xouxR8d28RS3e` at `13:14:42.763060Z`, with RTT `0.001660` s. The roughly 234 ms difference is too large to attribute to the measured DNS round trip. The export supplies no clock-sync or ingest timestamp metadata to establish its cause. ASA yielded 9,496 matched build/teardown pairs with stable displayed endpoints and one build without a visible teardown, consistent with ordinary boundary or observation effects.

### Mac native and normalized evidence

All ES records declare message version 11 and notification action type `1`. I treated the numeric result wrapper as a serialized notification field and required process or file evidence for execution claims. Fork and exec target fields carried distinct executable metadata, signing flags and audit tokens. Normalized eCAR uses a persistent process object ID plus a separate execution ID to represent exec within the process. I found no same-audit-token PID/version events occurring after their visible ES exit, or actor UUID records occurring more than 20 seconds after a visible eCAR termination.

The Mac clock result describes precision and synchronization across exports, while the inode result describes source-native object allocation. For the latter, ES sequence `63`, `65`, `88`, and `139` have `st_ino` values `4398046511104` through `4398046511107`, all with `st_dev=2876`. Sequence `90` at `15:40:44.057191Z` moves `4398046511106` under a new name, and sequence `141` at `17:53:15.749417Z` replaces it with source inode `4398046511107`. eCAR reflects the identity transition correctly. These tests neither establish a specific macOS patch level nor require an Endpoint Security coverage family absent from the supplied records.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `hard_contradiction` | Windows Security 5156 | Four cross-layer filter IDs across three hosts, involving 700 rows | Primary evidence. A native runtime filter ID has one layer, and the repeated assignments are interleaved. |
| `distribution_texture` | macOS ES and Unified Log | 320 ES and six Unified records across two hosts | Material corroboration. Every wall/tick pair follows an exact 24 MHz affine relationship at microsecond precision and the two offset anchors share an exact hour boundary. |
| `distribution_texture` | macOS ES file events | Four observed creates over more than three hours on one device | Supportive. A distinct counter begins at a power of two and advances by one for every observed create. |
| `distribution_texture` | Zeek and Snort | 5,320 intersensor Zeek comparisons and 46 Core alert-to-DNS matches | Secondary support. Narrow offsets recur across widely separated times, with plausible explanations in collection. |
| `contract_gap` | Zeek SMB mapping | One of 129 same-sensor mappings | Small weight. Loss or filtering could explain a single broken join. |

## Realism Score by Category

- **Field format accuracy:** 8 — Native layouts are usable across sampled event types, with a material WFP identifier binding error.
- **Temporal patterns:** 7 — Session ordering and source precision generally fit, with exact Mac clock coupling and narrow intersensor lag bands.
- **Cross-source correlation:** 9 — Windows process joins, protocol UIDs and authentication tuples withstand checks, with one observed SMB mapping orphan.
- **Behavioral realism:** 8 — Visible authentication, editor file replacement, SSH and transport state transitions support ordinary endpoint and network behavior, with stylized allocation in the Mac file sample.
- **Environmental consistency:** 8 — Host roles and observable source scope generally agree with traffic and events. Repeated cross-layer WFP identities and highly uniform clock relationships reduce confidence in the source modeling.

## Recommendations

- If this were synthetic, give each WFP filter object a stable runtime ID unique within the host's active WFP instance, and bind the ID to exactly one layer. Add a same-host 5156 check for cross-layer IDs within the visible collection window.
- Preserve the different precision and time semantics of native macOS wall and monotonic clocks, and record exporter clock conversion when both fields are reconstructed from the same timestamp. Verify that captured inode allocations for newly created files share the observed volume's allocation behavior and continue to preserve identities through renames and replacements.
- Record the clock basis of each sensor and whether alert time is packet time or an ingest-adjusted timestamp. Where feasible, calibrate the intersensor delay and clock offset distributions against representative multi-sensor traffic.
- Verify why SMB mapping UID `C4bqaKVpaYQLPkuTrz` has no connection row. If this represents intentional source loss, preserve that observation behavior and provide collection metadata sufficient for analysts to interpret the orphan.
