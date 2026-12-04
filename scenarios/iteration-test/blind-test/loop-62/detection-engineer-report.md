# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 86  
**Synthetic-Confidence Score:** 74

## Executive Summary

The logs would support most ordinary SIEM parsing and correlation, including Windows authentication, process lineage, DNS, and macOS SSH. The strongest evidence for synthesis is the narrow quarter-second delay between connection open and every matched TCP or UDP Snort alert across two sensors, including DNS alerts whose entire packet exchange already ended. A repeated Linux daemon vocabulary and one mid-window SMB reference gap give independent, lower-weight support.

## Evidence For Synthetic

- [distribution_texture] All 148 TCP and UDP alerts in the two `snort_alert.log` files had one Zeek connection with the same directed five-tuple within two seconds. Measured from the matched connection's first observed packet, all alerts landed in a 216–312 ms band. The core median was 252 ms over 67 alerts and the perimeter median was 249 ms over 81. DNS query, STUN, TCP scan, BitTorrent, HTTP user-agent, and TLS fingerprint signatures share the band despite different packet and application-layer trigger points. For example, core alert line 1 is timestamped 229.231 ms after the matching Zeek open (UID `C8hsbYEZ0AH2L9CjD`) and 225.656 ms after the end of its single-query, single-reply exchange. All 59 such DNS exchanges with duration below 10 ms show the same ordering. The evidence supports assigning alerts relative to connection start. Shared collector timestamping or a clock offset could account for much of the absolute delay.
- [distribution_texture] Ten of eleven Linux `syslog.log` files containing `irqbalance` records have exactly four distinct message bodies each, even at volumes from 10 to 109 events. `LOG-MON-01` has 83 records and repeatedly classifies IRQ 137 on `ens192` for CPU 3 or reports its affinity or exclusion. `WEB-EXT-01` has 109 records, all from a similarly narrow set centered on IRQ 86 on `mlx5_comp1` and a NUMA summary. Stable hardware, daemon verbosity, or message selection can produce repetition. The identical vocabulary size across these different systems and event counts gives it weight.
- [contract_gap] `zeek-core/smb_mapping.json` line 112 at 17:35:24.870695 has UID `CIqj0rYutwWy4bwwBEt` and tuple `10.10.1.22:54232 → 10.10.2.20:445`. Core `conn.json` contains neither that UID nor an alternate record for the tuple. Client and server eCAR show the same tuple around 17:35:24–25, Windows Security records 273368–273370 capture the target authentication and share access, and the client's owning process terminates at 17:35:29.920. A dropped or filtered connection row remains plausible. This was the sole missing Zeek connection reference in the join audit.

## Evidence For Real

- Native Windows records parsed with event-specific field names and versions. I matched 420 of 422 visible Event 4634 records to an earlier host-local Event 4624 agreeing on Logon ID, SID, principal, and logon type. Two RemoteInteractive logoffs can reflect pre-window sessions. The audit-channel record number reset on `DC-01` coincides with Event 1102 at 18:42:22.4253834.
- Zeek application records consistently matched connection tuple and time bounds where referenced connections were present. TLS 1.2 certificate rows linked through the file and X.509 records, with matching SHA-1 and certificate fingerprint in the example below. DNS included NXDOMAIN, REFUSED, SERVFAIL, and successful answers across several record types.
- The macOS sources distinguished SSH acceptance in Unified Log from subsequent process fork and exec notifications in Endpoint Security and session records in eCAR. Both hosts show that ordering on the same network tuple, with different client authentication methods. Linux `sshd` and PAM used separate records for acceptance and session opening.

## Detailed Analysis

**Scope and method.** I parsed 20 Windows XML files, 23 endpoint eCAR files, 11 Linux syslog files, two pairs of macOS Unified Log and Endpoint Security files, Zeek JSON from three sensors, and two Snort alert streams. The principal window on November 2, 2026 runs roughly 13:00–19:00 UTC. The Windows provider and channel identify endpoint sources. Linux roles and collection follow daemon and host records. The two Mac hosts provided their own Unified Log and Endpoint Security exports, alongside normalized eCAR and network observations. The Endpoint Security envelope reports message version 11 throughout 330 rows. The data supports ARM64 through exec image CPU type 16777228 and supports the logged `sshd-session` path. The analysis leaves the exact macOS release unverified.

**Checks on 19 individual records.** Times are UTC. Paths below are relative to the supplied log directory. Host labels abbreviate their DNS suffix.

| Record | Time | Detection and parsing check |
|---|---|---|
| `DC-01/windows_event_security.xml` 28245268, Event 5156 v1 | 13:00:04.1682257 | WFP uses decimal EventData `ProcessID=2420`, protocol 17, inbound direction token, and native device path for DNS. Matches the Zeek tuple beginning at 13:00:03.987111. |
| `DC-01/windows_event_security.xml` 28245295, Event 4624 v2 | 13:00:58.3546536 | Type 3, `NtLmSsp`, NTLM V2, IPv4-mapped address `::ffff:10.10.2.11`, Logon ID `0x53b0c24`, and success audit keywords. |
| `DC-01/windows_event_security.xml` 28245307, Event 4634 v0 | 13:01:05.7005682 | Matches the preceding record on Logon ID, SID, principal, and Type 3. |
| `DC-01/windows_event_security.xml` 28245411, Event 4769 v0 | 13:04:43.3242462 | KDC service-ticket event uses a realm-qualified client, a machine service principal, AES ticket encryption `0x12`, and successful status `0x0`. |
| `DC-01/windows_event_security.xml` 28246045, Event 4768 v0 | 13:17:42.3843574 | TGT event names `krbtgt`, has domain RID 502 for the service, pre-authentication type 2, and ticket encryption type `0x11`. A TGS can use a previously issued TGT. |
| `DC-01/windows_event_security.xml` 28245919, Event 4688 v2 | 13:15:47.9360844 | Hexadecimal child PID `0xd88` and parent PID `0x91c`, system integrity SID `S-1-16-16384`, and `services.exe` parent for `dfsr.exe`. |
| `WS-EBROOKS-01/windows_event_sysmon.xml` 359538, Event 1 v5 | 13:04:19.3967799 | Operational channel and informational level, decimal child PID 4104, millisecond EventData `UtcTime`, process GUID and parent fields. The same PID appears in eCAR process create line 3 at 13:04:19.662. |
| `DC-01/windows_event_security.xml` 28249891, Event 4624 v2 | 14:45:15.6474716 | Type 10 and `Negotiate` on remote client port 57218. `zeek-core/conn.json` line 4515 has the successful RDP connection opening 8.389 s earlier. All 14 visible Type 10 events had a unique tuple match to `SF` transport. |
| `zeek-core/conn.json` line 1 | 13:00:03.987111 | UDP flow `C5jFqjcRGUGVLVPndu` has one packet each way. Payload and IP byte counters differ by 28 bytes per direction, consistent with IPv4 plus UDP. |
| `zeek-core/dns.json` line 1 | 13:00:03.987111 | Same UID and tuple. Transaction ID 7108, A and NOERROR fields, one returned address and one TTL. |
| `zeek-core/ssl.json` line 1 | 13:03:18.201205 | Established TLS 1.2, SNI and one certificate FUID for UID `CAjyBTxF2frbzu2K1h`. |
| `zeek-core/files.json` line 6 | 13:03:18.205015 | Joins the TLS FUID `F3InmRYYnguvqIyrH` back to that connection. Source SSL, responder-to-originator, X509 analysis, and 1,253 observed bytes. |
| `zeek-core/x509.json` line 1 | 13:03:18.210708 | X.509 `id` matches the FUID, its fingerprint matches the file SHA-1, and its validity interval contains the observation date. |
| `snort-core/snort_alert.log` line 1 | 13:00:11.760080 | Rule triplet, classification, priority, and UDP tuple parse. The same tuple's two visible packets in `zeek-core/conn.json` line 5 finish by 13:00:11.534424. |
| `APP-INT-01/syslog.log` line 13 | 13:03:58.472758 | RFC 5424-style header parses authpriv/info, process 3379993, and password acceptance. Zeek sees its input tuple at 13:03:45.192304. |
| `APP-INT-01/syslog.log` line 14 | 13:03:58.623744 | PAM session opens for the same user and PID 151 ms later. All 46 visible Linux acceptance messages had a following PAM open for the same PID. |
| `MAC-MROSS-01/macos_unified_log.ndjson` line 3 | 16:02:07.101600 | `sshd-session` is both the writer and sender. The row contains the client port and public-key acceptance under PID 49188. |
| `MAC-MROSS-01/macos_endpoint_security.ndjson` line 101 | 16:02:07.265247030 | Fork notification `action_type=1`, `event_type=11`. Actor audit token has PID 49188, PID version 2506209. Child 49192 inherits the executable path and identifies PID 49188 as its parent in the parent audit token. |
| `MAC-MROSS-01/ecar.json` line 296 | 16:02:08.933 | LOGIN uses source port 53482, principal, and session `objectID`. The inbound FLOW precedes it at 16:02:01.617. LOGOUT line 338 carries the same object and Logon ID. |

**Correlation follow-through.** Where a matching Sysmon create record was visible, each linked event followed or coincided with creation and agreed on the PID and image for the same Process GUID. On macOS, the ES fork child's inherited executable, parent token, and subsequent exec target form a coherent chain. The exec payload distinguishes old and new images with the same numeric PID and successive PID versions. The kernel's AppleSystemPolicy message on `MAC-MROSS-01` at 15:42:09.009673 identifies PID 47104 and a policy outcome for that attempted launch. The macOS examination treats an ES notification as an observed event and used matching execution or lifecycle evidence to infer what ran.

**Timing interpretation.** The Snort file timestamps have month/day and microseconds. I used the matching Zeek day and UTC alignment for the five-tuple timing check. Nineteen alerts appeared on both Snort feeds with matching rule IDs and tuples. In those pairs, Zeek core clock time was consistently 113.5–116.3 ms ahead of Zeek DMZ, and the two independently measured Snort-minus-Zeek delays differed by only −16.1 to +39.3 ms. Stable inter-sensor offsets are compatible with production. The narrower issue is that the within-pair delay distribution stays centered around a quarter second across protocols, rule families and packet lifetimes, including matched DMZ HTTP and TLS cases. The sources provide timestamped text and connection summaries, so a common receipt-time assignment remains a viable collection explanation.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Snort and Zeek | 148 unique matches, including 59 short DNS exchanges | Primary. Both feeds share a narrow offset from transport open across different detection mechanisms. |
| `distribution_texture` | Linux syslog | Ten hosts with four `irqbalance` message bodies each | Moderate. Different hardware and event volumes preserve the same small vocabulary size. |
| `contract_gap` | Zeek SMB and endpoint corroboration | One of 155 core SMB mappings | Low. Both endpoint directions corroborate the mid-window exchange. Filtering or a dropped row could produce the orphan. |

## Realism Score by Category

- **Field format accuracy:** 9 — Sampled XML, JSON, RFC 5424-style syslog, and ES notification fields were coherent.
- **Temporal patterns:** 5 — IDS timing shows a shared narrow offset across protocol triggers and sensor pairs.
- **Cross-source correlation:** 8 — Joins generally preserve endpoint roles, transport, and identity. One SMB mapping loses its parent connection.
- **Behavioral realism:** 7 — Multiple authentication methods and session lifetimes coexist with limited Linux daemon vocabulary.
- **Environmental consistency:** 8 — Host roles, platform scope, certificate identity, and endpoint-versus-network views are coherent.

## Recommendations

If this dataset were synthetic, the following changes would improve realism.

- Timestamp Snort detections from their triggering packet or application phase. Preserve that timestamp if the collector adds a receipt time. Use single-query DNS exchanges as a regression check.
- Build `irqbalance` messages from host-specific IRQ and CPU state and daemon verbosity. Let classification and affinity reports follow allocation or state changes.
- Preserve the `conn` row for SMB mappings that survive export and whose transport finishes in the window, or document the collection filter responsible for the orphan.
