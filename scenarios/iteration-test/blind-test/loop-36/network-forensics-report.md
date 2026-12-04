# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 83  
**Synthetic-Confidence Score:** 73

## Executive Summary

The captures depict a segmented network with a web tier, a forward proxy, domain services, and a database segment. Repeated cases of established TLS on too few reported client packets and missing durations on multi-datagram UDP flows were the strongest evidence of generated or transformed telemetry. Protocol joins, service-specific traffic, and credentialed remote sessions generally held up under review.

## Evidence For Synthetic

- [hard_contradiction] On nine distinct flows across the core, database, and DMZ captures, Zeek identifies established TLS and reports only three originator packets with no missed bytes. For example, `zeek-core/conn.json:152` records `ShADdr`, three originator packets, and zero missed bytes, while `zeek-core/ssl.json:4` marks resumed TLS 1.2 as established and records `CsiI`. The history accounts for a SYN, pure ACK, and one originator data packet. The TLS client must transmit a ClientHello and later respond to the server's handshake flight. The database tap also reports the same packet counts and histories for that tuple.
- [schema_or_format] Duration is absent in every one-way UDP record, including 202 multi-datagram records in `zeek-core/conn.json` and eight in `zeek-dmz/conn.json`. At 13:02:31.408497 UTC, `C5ehgquhOonjJ1RzM` records three originator datagrams totaling 3,036 UDP payload bytes with no duration. One-way traffic is normal for UDP syslog, while its observed first-to-last-packet interval remains meaningful.
- [distribution_texture] Of 36 successful SSH authentications that could be paired with visible transport, 31 fell 8.5–10.7 seconds after the nearest matching Zeek transport start. The concentration spanned eight Linux receivers, 30 public-key authentications, and six password authentications. For example, the two transport-to-auth intervals were 9.19 s for WEB-EXT-01 and 9.94 s for PROXY-01. Shared collection delays or an authentication front end could contribute to the pattern, so this clue carries less weight than the on-wire inconsistencies.
- [contract_gap] An SMB mapping at 17:35:24.871449 UTC has no paired connection in the same sensor's log. `zeek-core/smb_mapping.json:93`, UID `C4bqaKVpaYQLPkuTrz`, records a successful share mapping for `10.10.1.22:59392 → 10.10.2.20:445` well inside the collection window. One independently dropped connection row could explain the gap. It had little effect on the score.

## Evidence For Real

- Core, DMZ, and database taps have distinct traffic profiles. The database tap records 273 identified MySQL sessions from the DMZ web host to the database, while inter-workstation and domain-controller traffic dominates the core. The DMZ shows repeated inbound probes alongside normal web and proxy traffic.
- DNS, HTTP, and TLS transactions align with connection tuples and visible lifetimes. In the DMZ, the proxy's `pypi.org` answer completed at 13:20:55.010179 UTC and transport to the returned `151.101.0.223` started 20.23 ms later. Zeek then records an established TLS 1.3 session for that SNI. See `zeek-dmz/dns.json:66`, `zeek-dmz/conn.json:393`, and `zeek-dmz/ssl.json:108`.
- In the first proxy example, the 13:00:37 CONNECT entry reports 443/238 request/response control bytes and 3,872/2,292 client-side tunnel bytes. Their directional totals equal the 4,315/2,530 bytes on the client leg in `zeek-core/conn.json:12`. The 8080 client leg and 443 upstream leg are visible as separate connections in `fw-perimeter/cisco_asa.log:4–9`, with translation to a public-side source port on the upstream leg.
- Endpoint authentication often strengthens interpretation of the network service. At 14:21:39.557290 UTC, the core sees a 1,322.7-second RDP flow to MAIL-FIN-01. The same source port, 53228, appears in its inbound eCAR flow and its Type 10 logon about eight seconds after the network start. See `zeek-core/conn.json:2313` and `MAIL-FIN-01.meridianhcs.local/ecar.json:239–242`.

## Detailed Analysis

### Coverage, state, and cadence

I reviewed the full six-hour capture on November 2, 2026 and used UTC throughout. The three Zeek taps contain 23,141 connection rows. Counts represent sensor observations and include traffic seen at multiple taps. TCP state distributions differ by observation point.

| Sensor | Total rows | TCP | TCP SF | TCP S0 | TCP RSTO or RSTR | TCP REJ |
|---|---:|---:|---:|---:|---:|---:|
| Core | 12,230 | 6,826 | 5,066 | 1,404 | 260 | 44 |
| DB | 430 | 359 | 291 | 6 | 41 | 5 |
| DMZ | 10,481 | 8,965 | 6,287 | 2,415 | 185 | 30 |

The core's `S0` volume is substantially explained by a burst at 14:40:27–14:40:36 UTC. The DMZ web host, 10.10.3.10, sent 1,237 unacknowledged TCP probes to 252 addresses across destination ports 22, 80, 443, 445, and 3306 in the measured subset. Its hourly effect is visible in both the core and DMZ. The database tap remains between 60 and 79 records per hourly bin. Its narrower arrival profile is plausible for the visible service. The 13:00–19:00 UTC window gives no basis to evaluate overnight volume or backup cadence.

I matched 5,320 unique core–DMZ protocol/four-tuple pairs within 0.5 seconds. The two sensors agree on the transport states, with the DMZ timestamps consistently leading by roughly 114 ms. The stable offset is consistent with a difference in sensor clocks. It is important for subsecond ordering. The same-sensor application joins below avoid that offset. ASA records also distinguish ordinary FIN closes and SYN timeouts. One visible SSH example starts at 13:00:05.748486 in `zeek-dmz/conn.json:1` on the tuple logged by ASA at 13:00:05 and accepted by the proxy host at 13:00:15.802864.

The UDP duration defect is scoped to the one-way `S0` rendering. Every two-way UDP `SF` record has a duration. In the core, the 202 affected multi-datagram observations are all syslog, including one record with six datagrams. Seven of the eight DMZ examples are syslog and one is DNS-port traffic. The data show enough packet observations to compute elapsed time. A customized export which deliberately suppresses this field on `S0` could explain the defect.

### DNS, HTTP, and TLS

All 4,385 DNS, 5,547 HTTP, and 3,668 TLS records joined on UID and matching tuple to a local connection row. I checked for transactions outside the observed flow interval, response bodies greater than available connection payload, and DNS response times beyond the parent duration. These checks found no violations. One of 129 core SMB mappings lacked its parent. Other analyzed SMB file and SMTP records had matching owners and plausible intervals.

The core DNS source includes 2,348 A queries, 297 AAAA, 158 PTR, and 103 SRV, plus TXT, NS, MX, and SOA. There are 206 NXDOMAINs, including `isatap`, `isatap.meridianhcs.local`, and `wpad.local`. Core DNS median RTT was 3.76 ms and the 95th percentile was 235 ms, consistent with a mix of local and recursive answers. DHCP supplies grounded address-to-host mappings for two Macs and several workstations. Their usual renewals are near half lease time, with variation in the intervals. The Mac-associated network observations show explicit proxy use and direct infrastructure traffic. The native platform is derived from endpoint and DHCP evidence. The proxy User-Agent alone would be insufficient.

The DMZ records 3,844 observed TCP sessions targeting port 443 and 696 targeting port 80. CONNECT requests to the proxy on 8080 account for much of the visible HTTP application traffic. The HTTP rows include authentication-required, denied, success, and upstream-error responses. Visible TLS includes current TLS 1.3 AEAD suites and TLS 1.2 ECDHE, with negotiation stable for many repeated internal originator/destination pairs. Every exported certificate chain FUID resolved to the matching file and X.509 rows. Parsed leaf key types were compatible with the linked TLS 1.2 suites. The linked leaf certificate dates cover the handshake times. TLS 1.3 rows omit passive certificate chains, as expected for encrypted handshake messages.

TLS state creates the sharper problem. At 13:06:26.959295, `CZNccfCiCasp6EheA` represents TCP from `10.10.4.10:60702` to `10.10.2.40:443`. The core reports `orig_pkts=3`, `orig_bytes=768`, `missed_bytes=0`, and `history=ShADdr`. Its SSL record at 13:06:27.056534 shows established, resumed TLS 1.2, `ssl_history=CsiI`. The database sensor repeats the three-packet and TLS history evidence in `zeek-db/conn.json:7` and `zeek-db/ssl.json:1`. At 13:39:24.405611, `CUWiHsQ8H8EdCwD1ubz` represents external-to-DMZ TCP with the same three originator packets and no missed bytes, followed by established, non-resumed TLS 1.3 in `zeek-dmz/ssl.json:478`. The record places the first client data after the SYN handshake and reports a single originator data packet. Standard handshakes require another client data flight after server data, including when the server later resets the transport. Early data carried in a SYN or a packet-counter transformation would change this interpretation. There is no visible indication of either in the strongest example, which also reproduces at the DB tap.

### Internal sessions and alert correlation

Routine lateral traffic includes LDAP and Kerberos to the domain services, SYSVOL over SMB, established RDP to Windows servers, and SSH to Linux servers, with multiple users and source hosts. Longer sessions vary substantially. Core SSH has a median established duration near 2,157 seconds, and observations range from subsecond to multiple hours. Endpoint session IDs and syslog help distinguish successful logins from open ports. For the SSH timing test I used the closest successful port-22 transport with the same source address and source port and with the server acceptance inside the visible connection interval. Its median delay was 9.80 seconds and its range 5.92–13.22 seconds. With no packet capture there is insufficient detail to locate how much of that time was negotiation, client input, or collection delay, and an organizationally consistent setup could explain some of the clustering.

On the core tap, 263 TXT requests from `10.10.2.30` to the two internal resolvers target one name family between 17:44:59.536308 and 17:59:57.654160 UTC. They include 243 NOERROR responses, 13 NXDOMAINs, six SERVFAILs, and one REFUSED. This gives the burst a distinct qtype, host, and resolver signature. Snort identifies some of these tuples as TLD alerts. Query names and alerts support an anomalous DNS activity cluster. They do not establish the intent or contents of a transfer. I assigned no synthetic weight to the compactness of the activity or to the naming of the domains.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `hard_contradiction` | Zeek conn and SSL | 10 observations of nine distinct established TLS flows across three taps | High. TCP packet counts and histories fail to account for separate TLS client flights. |
| `schema_or_format` | Zeek conn | 210 multi-datagram UDP S0 observations across core and DMZ | Medium. Duration omission tracks state even when a packet interval exists. |
| `distribution_texture` | Zeek SSH and Linux syslog | 31 of 36 matched acceptances near a two-second-wide band across eight servers | Medium-low. The concentration is shared by two authentication methods. |
| `contract_gap` | Zeek SMB mapping and conn | One mapping in the middle of the window | Low. Independent collector loss is plausible. |

## Realism Score by Category

- **Field format accuracy:** 8 — Structured fields, bytes, histories, and certificate records are broadly credible, with a systematic UDP duration omission.
- **Temporal patterns:** 7 — Scan bursts, service runtimes, and resolver latencies vary credibly, while SSH acceptance times are narrowly concentrated.
- **Cross-source correlation:** 8 — Four-tuples, TLS chain objects, proxy legs, and remote logons align well. A small TLS subset disagrees with the connected TCP histories.
- **Behavioral realism:** 8 — External probes, application traffic, TCP states, and internal service flows produce plausible workload differences by network segment.
- **Environmental consistency:** 9 — The proxy, identity infrastructure, and database tier yield distinct observations that fit their roles.

## Recommendations

- If generated, derive TCP packet counts and history from the TLS message flights and connection close. Verify that the client data observed before and after the first server handshake flight is reflected in the packet counts.
- If generated, derive duration from the first and last observed datagrams on multi-packet UDP flows, regardless of reply state.
- If generated, derive SSH acceptance times from negotiation, authentication method, and client behavior. Verify the resulting spread separately for public-key and password sessions across receivers.
- If generated, ensure application records and their connection records share a collection decision when published for the same sensor. Where a real collection loss is intentional, maintain enough context to identify that condition.
