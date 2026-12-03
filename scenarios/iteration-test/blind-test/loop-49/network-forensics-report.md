# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 93  
**Synthetic-Confidence Score:** 86

## Executive Summary

The three Zeek sensors show a believable network with directory services, an explicit proxy, a public web tier, and a database segment. Two Windows NTLM failures on TCP/3389 match Zeek flows that carry too few packets and bytes for the recorded authentication exchanges. A completed SMB session and two loss-free HTTP transfers also have gaps in the corresponding Zeek records.

## Evidence For Synthetic

- [hard_contradiction] Two RDP flows cannot account for the NTLM authentication reported by their Windows receivers. In `zeek-core/conn.json`, `CfLsfd1Ob8sIqFi908` carries 284 originator bytes and 64 responder bytes, lasts 17.907 ms, and reports zero missed bytes. Windows event 4625 on WS-AJOHNSON-01 identifies the exact source address and port, NTLM, and a bad-password failure. A second flow, `Cd5Vj4A29YkJbFCTj5` in Core and `CiQzEfqU1GB6GsbDdQ` in DB, carries 194 and 61 payload bytes and corresponds to a disabled-account failure on MAIL-FIN-01. The reported TCP exchanges cannot carry ordinary Windows RDP negotiation followed by the NTLM exchange required for those account-specific results.
- [contract_gap] `zeek-core/smb_mapping.json` records the `ClinicalExports` share mapping for UID `CbzVU59iXyCLqX9sC1d` at 17:35:24.870808 UTC. Core has no connection record for the UID or TCP tuple. WS-OHADDAD-01 eCAR identifies the exact socket's client process and its termination five seconds later. FILE-SRV-01 Security records the read under its network logon and logs off that same identity at 17:35:34.2067607. Both sides show an in-window end to the observed activity.
- [contract_gap] Two flows in `zeek-dmz/conn.json` have `service=http`, state `SF`, and zero missed bytes. The same sensor's `files.json` records response bodies with zero missing bytes and no timeout, while `http.json` has no row for either UID. One is a 455-byte HTML body at 13:05:16 UTC under `CCkOubLudzGkkuGL37`. The other is a 133,593,652-byte MSI body at 13:33:32 under `CUQ6oleqqkP87nSpjYa`. Selective transaction-log filtering could explain the gaps and limits their weight.

## Evidence For Real

- Zeek sensor volumes follow the roles visible in the records. Core sees 2,019 TCP and UDP Kerberos flows combined, 1,179 connections tagged LDAP, and SMB share and file activity. DB sees 298 MySQL flows from `10.10.3.10` to `10.10.4.10`, with both orderly and reset closures. DMZ sees public-facing HTTP and TLS, explicit proxy paths, and inbound probes.
- TCP state and duration vary with service and outcome. Core contains 5,770 established, orderly closed TCP connections, 1,424 unanswered attempts, 182 originator resets, 89 responder resets, and smaller counts of incomplete states. Across the three sensors, no TCP connection with zero missed bytes fell below the IPv4/TCP minimum header-plus-payload accounting bound.
- Core DNS includes A, AAAA, PTR, SRV, TXT, MX, NS, and SOA. NXDOMAIN examples include `wpad.local`, a suffix-qualified printer lookup, and reverse lookups. Median response time is about 3.94 ms on Core and 25.78 ms on DMZ. A DMZ proxy lookup for `static.sharepointonline.com` returns `13.107.138.9` at 13:32:04.071952, before the matching TLS record at 13:32:04.100816.
- Client proxy traffic and proxy egress are visible on separate TCP legs. At 13:00:12, the proxy access log reports a successful CONNECT to `accounts.google.com:443`. DMZ Zeek shows the client leg to `10.10.3.20:8080`, then an outbound TLS flow from the proxy with the matching SNI. ASA logs the client connection separately from the egress connection and allocates and tears down a dynamic public-port translation for the egress tuple.
- TLS behavior varies across paths. DMZ records 2,616 established TLS 1.3 sessions and 1,233 established TLS 1.2 sessions, plus three unsuccessful handshakes. Full TLS 1.2 sessions can expose certificate chains, and TLS 1.3 rows omit chain identifiers. Linked TLS 1.2 leaf key types agree with their cipher-suite authentication algorithms.
- Snort classifications match the visible query in sampled records. The 13:09:34.161893 `.to` alert matches the UDP tuple for Core DNS UID `CXTW1TD5G2YNWyC6aJI`, whose query at 13:09:33.927857 uses that suffix and returns NXDOMAIN. The neighboring `.cloud` alert likewise matches `CzHBLz5UJXj7vzgDn0`.

## Detailed Analysis

### Transport, timing, and sensor placement

I parsed all 25,036 Zeek connection records across Core, DB, and DMZ. Counts describe observations at each sensor. Some tuples are visible at more than one vantage point. The connection window is approximately 13:00–19:00 UTC on November 2, 2026. Core hourly counts are 1,919, 3,376, 1,643, 1,894, 2,112, and 1,989. The 14:40 minute contains 1,522 Core observations originating at `10.10.3.10` across 254 addresses. DMZ sees the same burst. That concentration is consistent with a sweep, and the capture does not include an overnight period from which to infer a diurnal cycle.

For a routed flow example, DB UID `CeNPZhpAagnojags6bp` and DMZ UID `CIv2qrggxhwG675Jbis` record MySQL from `10.10.3.10:39467` to `10.10.4.10:3306`. Both see 2,929 and 32,017 payload bytes over about 520 ms. Their start times differ by 171 ms, consistent with differing sensor timing. Separate sensor and endpoint clocks can also account for subsecond ordering differences in the RDP examples. The packet and payload counts provide the stronger evidence there.

All 3,659 TCP `S0` observations contain a single originator SYN and no response. The largest contiguous search cohort accounts for many of those observations. One-packet probes and ACL drops are visible elsewhere, so this uniformity has limited value by itself. In the ASA log, 1,946 `SYN Timeout` teardowns consistently report 30 seconds and zero bytes, consistent with a configured network timer. Five ASA connection builds lack a matching teardown, three for SSH and two for DNS at 18:59:20. Those sessions could close after the covered interval.

### RDP authentication versus observed payload

| Sensor evidence | Endpoint evidence | Assessment |
|---|---|---|
| Core UID `CfLsfd1Ob8sIqFi908`, `10.10.1.99:55997 → 10.10.1.35:3389`, 16:00:31.853269 through 16:00:31.871176 UTC. `RSTR`, history `ShADadr`, packet counts 3/4, payload bytes 284/64, zero missed bytes. | WS-AJOHNSON-01 Security records 130569 and 130570 identify the tuple and a type-3 NTLM failure with substatus `0xc000006a` at 16:00:31.0449150. Its eCAR row 614 carries the exact tuple and `bad_password`. | The history and three originating packets imply one data-bearing packet after the SYN and pure ACK. Ordinary RDP negotiation and later NTLM credential validation require separate client transmissions and more server payload. |
| Core UID `Cd5Vj4A29YkJbFCTj5` and DB UID `CiQzEfqU1GB6GsbDdQ`, `10.10.4.10:55969 → 10.10.2.27:3389`. Both record `SF`, history `ShADadFf`, packet counts 4/4, payload bytes 194/61, zero missed bytes, and about 221 ms of traffic. | MAIL-FIN-01 Security records 1448389 and 1448390 identify the tuple and a type-3 NTLM failure with substatus `0xc0000072` at 16:05:01.7205279. Its eCAR row 539 carries the exact tuple and `account_disabled`. | Two vantage points agree on the small exchange. Its responder payload cannot hold setup and the protected authentication exchange implied by the account result. |

These are failed network authentication events. An ordinary interactive RDP control flow in Core has enough traffic to support a session, such as UID `CRe1trC3XKeA7xOy76` at 13:33:07.553145, which lasts 833.594 seconds and carries 177,562 originator and 1,298,247 responder bytes. An `SF` TCP close can coexist with application authentication failure. The transport budget is the discrepancy.

### SMB and HTTP lifecycle

Most checked protocol rows join to a same-sensor Zeek connection with the same tuple. All 4,582 DNS, 6,720 HTTP, and 4,300 SSL rows matched their connection UIDs and tuples. Application timestamps fell inside the corresponding visible interval with a 1 ms comparison tolerance. All 312 SMB file rows and 177 of 178 SMB mapping rows also joined. The missing SMB parent is unusual because the source eCAR identifies `smbclient` PID 114134 using the exact port, and tracks that same process to termination. The receiver's 4624, 5140, 5145, 4656, 4663, 4658, and 4634 records connect share access and the read to logon ID `0xf86decd`. An isolated collection drop remains possible.

To test the inverse HTTP join, I checked every HTTP file observation against `http.json` by UID. Two DMZ flows have complete file and connection evidence with no corresponding transaction. A third Core case, `CUfn0r3gxpZazVmvCG`, has seven missed connection bytes and a six-byte file gap. I treat that case as ambiguous. The DMZ's MSI file record has a precise response byte count consistent with the broader TCP payload, making raw HTTP observability clear even though the transaction log has a gap.

### DNS, TLS, and infrastructure

Within Core, DHCP reports 60 request/acknowledgment exchanges for eight devices, with stable per-device MAC and IP assignments. Lease values of 3,600, 7,200, and 14,400 seconds produce renewals near their respective half-lease points. For example, MAC-MROSS-01 at `10.10.1.41` renews after 3,537 and 3,759 seconds on successive intervals. The DHCP evidence identifies the client in the network capture, while its OS-specific endpoint evidence is a distinct source.

I joined the DNS response timestamps to same-sensor flows using the request timestamp plus `rtt`. None exceeded its transport end by more than 1 ms. The DNS view shows enterprise resolver behavior, authoritative directory lookups, short external TTLs, and policy or failure responses. Local resolution, cache reuse, and proxy-side resolution can each account for connections without a new visible lookup. The traffic mix strongly favors encrypted external application traffic. DMZ has 3,856 `ssl` connections on 443 and 358 `http` connections on 80, while 2,897 successful CONNECT transactions on 8080 represent tunnel setup.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `hard_contradiction` | Zeek TCP, Windows Security, eCAR | Two NTLM failure tuples, one visible at two Zeek sensors | High. Native endpoint records specify authentication outcomes that require an exchange beyond the reported packet and payload budget. |
| `contract_gap` | Zeek SMB mapping and conn, eCAR, Windows Security | One exact mapping tuple in Core | Moderate. Source process termination and target network logoff make an open connection at the capture boundary unlikely. |
| `contract_gap` | Zeek HTTP, files, and conn | Two loss-free DMZ transfers, plus one ambiguous Core example | Moderate. Same-sensor file analysis and TCP closure establish observed HTTP exchanges, with selective HTTP record filtering a plausible explanation for the missing rows. |

## Realism Score by Category

- **Field format accuracy:** 8 — Zeek protocol fields and TLS chains are internally plausible across the checked records, with materially insufficient TCP payload for two authentication outcomes.
- **Temporal patterns:** 8 — Hourly variation, one large sweep, and variable DNS RTTs and lease renewals give the six-hour window credible timing.
- **Cross-source correlation:** 6 — Most application tuples agree with parent flows, alongside contradictory authentication payloads and a closed SMB lifetime with no Core connection row.
- **Behavioral realism:** 8 — Proxy tunnels, directory replication, application-to-database traffic, scans, and administrative flows vary in recognizable ways.
- **Environmental consistency:** 8 — Sensor placement and the observable service mix fit the roles of the Core, DB, and DMZ networks.

## Recommendations

- If this were synthetic, derive the RDP transport duration, packet history, and byte counts from the stage the attempt reaches. A reported Windows credential failure requires a transport with capacity for negotiation and authentication.
- If this were synthetic, tie SMB connection emission to the observed transport lifetime and corresponding share and file evidence, including when the initiating client process terminates inside the collection window.
- If this were synthetic, apply documented HTTP transaction filters consistently with the same sensor's file and connection records. Review the two loss-free DMZ examples when validating that policy.
