# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 91  
**Synthetic-Confidence Score:** 77

## Executive Summary

The most diagnostic evidence is the macOS Endpoint Security export, where each ARM64 host assigns one device ID to objects on the system and user-data sides of the APFS volume group. The Snort alert timestamps and ASA translation lifetimes also show repeated timing patterns across otherwise different traffic. Windows event structure, Zeek protocol joins, and both Mac SSH lifecycles are convincing enough that I would expect most ordinary SIEM detections to behave realistically.

## Evidence For Synthetic

- [contract_gap] On both Mac hosts, `macos_endpoint_security.ndjson` assigns the same `st_dev` to the root filesystem, platform executables, and per-user files. On MAC-MROSS-01, the `/sbin/launchd` observation at 13:07:32.734331898Z and the `/Users/maya.ross/Documents/project-notes.md` create at 14:39:29.808867699Z both use 2876. MAC-MROSS-02 similarly reports 692 for `/sbin/launchd` and a per-user application helper under `/Users`. The paths represent distinct APFS system and data volumes on standard ARM64 macOS installations. Device-ID normalization could cause this in a production-derived export, although `/dev/ttys*` retains a separate `st_dev` of 16777217 on both hosts.
- [distribution_texture] On MAC-MROSS-01, all five distinct files explicitly created by the visible ES create notifications receive consecutive inode numbers, exactly 4,398,046,511,104 through 4,398,046,511,108. The first is exactly 2^42. These allocations span 14:39:29 through 18:32:10 and cover notes, an independent temporary write, and later editor save operations. Filtering can hide activity, but the visible sequence looks like a per-export counter applied to observed paths.
- [contract_gap] Across both Snort files, 138 of 139 port-bearing alerts have a Zeek connection with the same protocol and directed five-tuple within ten seconds. The matched alerts are uniformly 102–320 ms after the Zeek connection start. For 82 of 86 matched DNS-query alerts, that puts the alert over 50 ms past Zeek's last observed packet. For example, `snort-core/snort_alert.log` line 1 reports 13:15:13.728915 for the DNS query on `10.10.2.21:60903 → 10.10.2.11:53`. The exact tuple in `zeek-core/conn.json` line 492 opens at 13:15:13.487182Z and lasts 0.829 ms. Collector timestamp semantics and sensor skew could contribute. The pattern is stronger than that single discrepancy because it recurs across both sensors, and short TCP content alerts show it too.
- [distribution_texture] In `fw-perimeter/cisco_asa.log`, all 2,990 matched dynamic translation and transport lifecycles share the same logged second at both build and teardown. For connection 1681562, the translation and TCP connection both start at 13:01:43 and both end at 13:01:45. Two thousand nine hundred eighty-three matches are TCP and seven are UDP. Second-precision timestamps can mask small differences, and the NAT policy is unknown. The all-record teardown lockstep and complete absence of independently surviving matched translations nevertheless look modeled.
- [contract_gap] `zeek-core/smb_mapping.json` line 95 logs UID `CA85o9gpoNb3K428f8` at 17:35:24.870253Z for `10.10.1.22:33957 → 10.10.2.20:445`, but none of the three supplied `conn.json` files contains that UID. This isolated exception carries low weight because retention, filtering, or an unflushed connection could leave a legitimate mapping orphaned.

## Evidence For Real

- Across ten Windows hosts, 376 of 381 Security 4634 records join to an earlier 4624 on the same host and logon ID. Every joined pair agrees on target SID, user, domain, and logon type. On DC-01, `FILE-SRV-01$` has network logon ID `0x53b76ca` at 13:04:12.7309522Z and logs off at 13:04:36.9338692Z. The five unmatched logoffs allow plausible prior session state or collection filtering.
- A three-second, same-host directed-tuple join links 7,634 of 7,640 Sysmon Event 3 records to Security Event 5156. Joined rows agree on process ID, direction, and transport even though the two providers encode the fields differently. For UDP source port 62216 on DC-01, Security record 28245269 uses `Protocol=17` and `Direction=%%14593`, and Sysmon record 3288907 uses `Protocol=udp` and `Initiated=true`. Both identify PID 2376.
- Zeek preserves independent source semantics. NXDOMAIN carries no fabricated answer, the sampled TLS 1.2 and 1.3 cipher names fit the negotiated version, and HTTP 204/304 and HEAD rows have zero body length. The 23,841 connection records also have direction-specific packet and IP-byte counters consistent with minimum header sizes.
- The two Mac SSH sessions have complementary remote tuples and plausible process stages. On MAC-MROSS-02, the 14:24 inbound session progresses from process exec to Unified Log acceptance to normalized login. On MAC-MROSS-01, an independent 16:02 inbound public-key session follows the same order with different PID, source port, audit session, and transport duration.
- APP-INT-01's Linux syslog shows the accepted public-key and PAM session-open messages on the same `sshd` PID and source tuple, then a session close nearly an hour later. WS-LNGUYEN-01's DHCP REQUEST/ACK records have plausible renewal intervals and small, varying source observation offsets.

## Detailed Analysis

I parsed all 17,390 Security events, 11,454 Sysmon events, 23,841 Zeek connections, both Mac ES exports (334 records), the five Mac Unified Log records, and the supplied eCAR, Linux syslog, ASA and Snort files for the targeted checks below. Times refer to November 2, 2026 UTC. Windows rows are identified by channel and EventRecordID. Numbers for line-oriented files are one-based. Raw packet captures, original EVTX files, and collector configurations were unavailable, which limits conclusions about capture or exporter behavior.

| Source and record | Fields checked and what the SIEM can infer |
|---|---|
| DC-01 Security 28245408, Event 4624 v2 | Kerberos network logon type 3, a domain machine SID and account name, hexadecimal logon ID, and IPv4-mapped client address. |
| DC-01 Security 28245420, Event 4634 v0 | Same SID, account and type 3 as 28245408, joined by `0x53b76ca`. |
| DC-01 Security 28253715, Event 4625 v0 | Audit failure keyword `0x8010000000000000`, NTLM, generic failure status `0xc000006d` and disabled-account substatus `0xc0000072`. |
| DC-01 Security 28245303, Event 4688 v2 | Hexadecimal PID `0xdec` and process path agree with Sysmon PID 3564. Mandatory label `S-1-16-16384` is compatible with `SYSTEM`. |
| DC-01 Sysmon 3288914, Event 1 v5 | A 23-field process-create record. Parent PID 2340, parent GUID and image provide a stronger process identity than PID alone. XML creation time and millisecond `UtcTime` are consistent. |
| DC-01 Sysmon 3288918, Event 5 v3 | Process termination identifies `dllhost.exe` PID 3604 and a process GUID. Across observed Sysmon lifecycles, I found no referenced GUID with conflicting PID or image or activity after a visible termination. |
| DC-01 Security 28246922, Event 4768 v0 | `krbtgt` service SID ends in RID 502. Success status, AES encryption code and preauthentication type are coherent. |
| DC-01 Security 28245294, Event 4769 v0 | Service-ticket record includes client principal, service account SID, ticket fields and mapped source address. A corresponding TGT can predate this collection window. |
| FILE-SRV-01 Security 271776–271778, Events 4656 v1 / 4663 v1 / 4658 v0 | Handle `0xc2f92927`, subject logon ID `0xf647a28` and ProcessId `0x4` are consistent from open to access to close. The narrower access-used mask `0x2` is contained in the requested mask `0x12019f`. |
| DC-01 Security 28245269 / Sysmon 3288907, 5156 v1 / 3 v5 | The two Windows channels agree on the flow and its owner, including the different field encodings noted above. |
| `zeek-core/dns.json` 165 / `conn.json` 492 | UID `CutiwTf1zHbZdzRBIN` has identical endpoints and a measured RTT equal to the single-packet-per-direction transport duration. |
| `zeek-core/http.json` 61 | UID `CGMjCrb0P14Z2RfF0i` records an HTTP/1.1 CONNECT 200 and resolves to the matching connection. |
| `zeek-dmz/ssl.json` 40 | UID `CwDlZpyAfAzytrEOyYJ`, TLSv13 and `TLS_AES_256_GCM_SHA384` are coherent. Among rows with certificate chains, the file and X.509 references resolve. |
| `zeek-core/dhcp.json` 2 / WS-LNGUYEN-01 `syslog.log` 3–5 | The requested address and DHCP server agree. Zeek sees REQUEST/ACK from 13:01:19.298563Z and explicitly carries a 3,600-second lease. The client logs its ACK and a 1,885-second renewal timer. |
| APP-INT-01 `syslog.log` 4–6, 79 | RFC 5424 timestamps and process ID 3379505 carry the same SSH client tuple into acceptance and PAM open. PAM close is later at 14:00:44.591891Z. |
| MAC-MROSS-02 ES 52 / Unified Log 2 / eCAR 185 | `sshd-session` PID 210 is the exec target at 14:24:29.326957570Z and the Unified Log writer at 14:24:36.538885Z. Normalized login follows at 14:24:37.274Z and retains source port 49432. |
| MAC-MROSS-01 ES 96–98, 126 | For the editor's write and rename, ES keeps inode 4398046511106 and file size 2,012 through create, modified close and rename. The later modified close on the destination retains that inode and shows a different file size. |
| MAC-MROSS-01 Unified Log 2 | The policy line identifies `/kernel` as writer, `AppleSystemPolicy` as sender and PID 47104 in the event message. It is policy evidence. No successful exec for that PID/path or downstream child execution was established in the supplied records. |

**Windows audit and process fidelity.** Security XML preserves the namespace, version-specific field order, Windows timestamp precision, audit keyword distinction, and the difference between decimal Sysmon PIDs and hexadecimal Security process fields. Sysmon includes event-specific case spelling such as `SourceProcessGUID` in Event 10. DC-01's Security record IDs reset to 1 at its Event 1102 at 18:42:26.6435322Z while Sysmon stays in its own sequence. I did not score older file-version numbers as proof of host patch levels because individual binary versions can differ from OS update build numbers.

**Network and Linux evidence.** The DNS, TLS, HTTP, SMTP and SMB-file Zeek rows I could join to a connection preserved their directional tuple. The DNS, certificate and connection counters supported parser-level joins. This is distinct from the Snort timing finding. There were 86 suffix-matched DNS alerts, and 77 were over 100 ms after Zeek's last recorded packet. A TCP content example is `snort-core` line 10. The alert at 13:58:03.028211 falls 117 ms after the end of the exact fully observed connection `CyQDGXGSa7zeM7SlrUM` in `zeek-core/conn.json` line 1836. Alert timestamps that represent deferred recording would be a different contract from packet time. In the ASA data, I paired 305011/305012 by protocol and original-to-translated socket, then joined 302013/302014 and 302015/302016 through the matching addresses and ports. The teardown pattern repeats for both transport types even though connection durations vary. In the Linux logs, distinctions among public-key acceptance, PAM open, privilege-related events, and session close are preserved.

**macOS native and normalized evidence.** Both hosts declare ES message version 11 and schema version 1. All 117 execs report ARM64 CPU type 16777228, with CPU subtype 0 or the signed ARM64e subtype value. In the SSH exec chain on MAC-MROSS-01, PID 49188 transitions from a launchd fork to `xpcproxy`, the SSH wrapper, `sshd`, and `sshd-session`. The PID remains stable across exec and the audit-token PID version changes. The final target's PID version 2506227 carries through to its observed exit. On the wire, `CE24N6RHLxB6L2ip4z` establishes TCP/22 from `10.10.1.42:63944` at 16:02:00.181769Z, followed by target eCAR FLOW at 16:02:02.126Z, Unified Log public-key acceptance at 16:02:08.566504Z, and target eCAR LOGIN at 16:02:10.322Z. Those are useful distinct observations. For filesystem integrity, the repeated `st_dev` collapse across system and data paths is consequential because file identities are ordinarily volume-scoped. On MAC-MROSS-01 the same export retains distinct one-shot inode allocations for observed creates and preserves the inode across an atomic rename, so the flattening is specifically in volume identity.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| contract_gap | macOS ES file metadata | Both ARM64 hosts and multiple root, system, application, and user paths | High. Shared device IDs erase a native volume distinction that matters for file identity. A rewritten export remains plausible. |
| distribution_texture | macOS ES inode allocation | Five creates over almost four hours on MAC-MROSS-01 | Moderate. The exact power-of-two counter and contiguous values resemble allocated fixture IDs. |
| contract_gap | Snort and Zeek | Both alert feeds, 138 joined port-bearing alerts, with 82 DNS examples over 50 ms after the matching flow | High. Preserves reference integrity while placing content alerts outside observed packet activity in a repeated time band. |
| distribution_texture | ASA dynamic translation timing | All 2,990 matching translation/transport pairs | Moderate. Exact build-second pairing is natural. Teardown-second lockstep across every joined pair suggests a common lifecycle, subject to unknown ASA policy and timestamp precision. |
| contract_gap | Zeek SMB mapping | One of 140 mapping rows | Low. A missing connection reference has ordinary collection explanations. |

## Realism Score by Category

- **Field format accuracy:** 8 — Windows event shapes, Zeek fields and macOS event variants are largely credible, with suspect APFS device identity.
- **Temporal patterns:** 6 — Endpoint lifecycles are coherent, with recurring fixed-band Snort timing and ASA teardown lockstep.
- **Cross-source correlation:** 8 — Windows provider joins, Zeek references and both SSH paths work, with a material clock-semantic problem and one isolated SMB orphan.
- **Behavioral realism:** 8 — Service, interactive, and remote sessions show different authentication behavior. The Mac SSH privilege and process transitions remain distinct.
- **Environmental consistency:** 7 — Host roles, protocol placement and OS-specific sources generally agree. Both Mac hosts flatten the expected system/data volume split.

## Recommendations

If this were synthetic, these changes would improve the observed source behavior.

- Model APFS system, data, and device filesystem identifiers separately and preserve them in ES `st_dev`. Allocate inodes by filesystem state so distinct visible creates need not advance in a contiguous range.
- Source Snort content alerts from packet-level occurrence times. If the intended field reflects later alert processing or forwarding, expose that timestamp distinction explicitly so a SIEM can distinguish actual event ordering from delivery.
- Give ASA translations independent lifecycle state and representative timeout behavior. Allow a translation to survive or be reused when the modeled policy permits it.
- Preserve the referenced transport row for the SMB mapping outlier when it belongs in the same observation window, or represent the simulated collection condition that explains the missing row.
