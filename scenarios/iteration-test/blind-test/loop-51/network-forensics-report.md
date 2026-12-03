# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 91  
**Synthetic-Confidence Score:** 78

## Executive Summary

The strongest evidence of synthetic generation is the repeated external DNS and TLS profile. Across hundreds of names the address selection is fixed, and every frequently observed external DMZ TLS name has a single version and cipher while the frequently observed internal services vary. The traffic has credible segment roles, transport accounting, and application lifecycles, with a few isolated breaks in same-sensor references.

## Evidence For Synthetic

- [distribution_texture] Every nonempty SNI in `zeek-dmz/ssl.json` mapped to one destination address across 3,274 records and 495 names, including 162 names seen more than once. Of 65 SNI values seen at least 10 times, 62 used exactly one TLS version and cipher. All three variable profiles were internal destinations. For example, all 87 `github-releases.githubusercontent.com` rows used TLS 1.3 with ChaCha20, all 85 `ctldl.windowsupdate.com` rows used TLS 1.3 with AES-128-GCM, and all 57 `na139.salesforce.com` rows used TLS 1.2 with ECDHE-RSA AES-128-CBC-SHA256. A proxy and consistent server policy can produce stability for an individual service. The breadth of identical per-name behavior across unrelated services is more suggestive of fixed per-destination settings.
- [distribution_texture] Each of the 407 names with a positive A answer in `zeek-core/dns.json` and each of the 382 in `zeek-dmz/dns.json` had a single *ordered* answer vector after case-folding the name. This held for longer-running repeat traffic with multiple answers. The same ordered pair appeared for all 38 observed `pypi.org` queries on each sensor, and the same ordered triple for all 14 `login.microsoftonline.com` queries on each sensor. The mirrored observations are one set of transactions. Stable resolver ordering and privacy transforms could contribute, so the evidence comes from the volume and consistency of the observed ordering and its agreement with the TLS address model.
- [contract_gap] Two mid-window DMZ HTTP records name response-file IDs that are absent from the supplied file records. At 14:45:10.484425 UTC, `zeek-dmz/http.json:680` reports a 403 CONNECT with a 231-byte body and `resp_fuids=["FIzTigGNnaWUTdj5Yw"]`. At 15:05:20.823096 UTC, line 846 reports a 200 GET with a 270,118-byte body and `resp_fuids=["FfZl8bXDJqImjgfEBJ"]`. Both parent TCP connections were `SF` with `missed_bytes=0` in `zeek-dmz/conn.json:4097` and `:4586`. At 17:35:24.870319 UTC `zeek-core/smb_mapping.json:105` also names UID `CIErv6y9ad7VooJOCf` for `10.10.1.22:33469 → 10.10.2.20:445`, with no matching core connection by UID or tuple. Export or logging loss can explain these individual gaps.
- [weak_signal] Snort DNS alerts had similarly centered but jittered times relative to their matched Zeek query starts on two sensor pairs. The lag ranged from 218–302 ms for 53 core alerts and 222–289 ms for 32 perimeter alerts. For example, the first core alert at 13:17:58.183421 UTC follows the Zeek start by 228 ms on a 0.468 ms query. Its perimeter counterpart follows its local Zeek start by 253 ms on a 0.659 ms query. The 32 paired residuals after subtracting the corresponding Zeek sensor-to-sensor time difference spanned −57 to +25 ms. A clock or collection path difference can account for a constant skew, and the lack of capture-clock configuration limits how much weight the remaining jitter deserves.

## Evidence For Real

- Segment profiles differed in ways that match the inferred topology. `zeek-core/conn.json` concentrates on DNS, Kerberos, LDAP, explicit proxy traffic, and internal SMB. In `zeek-db/conn.json`, 303 of 466 records target TCP/3306 and all 246 successful TCP/3306 sessions are `10.10.3.10 → 10.10.4.10`. The DMZ sees the egress proxy, Internet-facing web traffic, outbound TLS, and external probes.
- The first CONNECT has credible transport and application boundaries. `proxy_access.log:1` lists 498 client control bytes plus 782 tunnel bytes and 164 server control bytes plus 23,991 tunnel bytes. Core UID `CjFr1gfOo7vl9JQtvAk` reports 1,280 and 24,155 TCP stream bytes respectively. The matching HTTP transaction has status 200 with zero HTTP body bytes. The firewall identifies a separate outbound connection and source translation for the upstream leg.
- The 3,742 Zeek TLS rows include 2,427 TLS 1.3 observations, none with a visible certificate chain in the passive TLS log. TLS 1.2 certificate-marked records had matching x509 and file IDs. The advertised leaf key type matched the authenticated TLS cipher family in all 808 examined chains, and all 1,460 x509 fingerprints matched their associated file SHA-1 values. The HTTP OCSP request carried the same issuer-name hash, issuer-key hash, and numeric certificate serial as the linked response across all 140 records checked, treating DER INTEGER padding as encoding.
- Complete and partial transport are distinguishable. Among the 6,974 core TCP records, there were 5,254 `SF`, 1,379 `S0`, 147 `RSTO`, 94 `RSTR`, and smaller rejection and partial-state groups. Comparing connection counters on the same approximate flow across Zeek sensors found modest differences in observed packet counts and missed bytes. In clean TCP observations, the difference between IP bytes and stream bytes met the minimum IPv4/TCP header total implied by the packet counters. HTTP body totals stayed within the corresponding stream bytes in both directions.
- SSH and SMB checks produced plausible independent evidence. Matching server-side SSH accept records by source IP and port yielded 43 login observations and 63 corresponding Zeek sensor observations, all established and closed normally. Every sized SMB read and write fit inside its connection’s responder or originator stream bytes respectively.

## Detailed Analysis

### Coverage, timing, and transport

The Zeek connection files contained 12,321 core, 10,580 DMZ, and 466 database records. The visible window runs approximately 13:00–19:00 UTC on November 2, 2026. Counts by hour for core were 1,619, 3,127, 1,924, 1,707, 2,140, and 1,804. DMZ counts were 1,563, 2,883, 1,648, 1,444, 1,531, and 1,511. The shared 14:00-hour peak includes a short burst of 1,234 core TCP SYN-only observations from the web host to `10.10.2.0/24` in about ten seconds, concentrated on TCP/22, 80, 443, 445, and 3306. Most destinations were probed on all five ports. That is consistent with scanning behavior and does not establish artificial clocking. This daytime window does not support an inference about overnight backups or monitoring.

I joined application rows to connection UIDs within each sensor and used protocol, endpoint tuple, and a time window across sensors. All 4,529 DNS, 5,685 HTTP, and 3,742 SSL rows had same-sensor connection matches with matching endpoints and an application timestamp inside the connection interval. The database window includes a well-scoped MySQL lane, with successful TCP/3306 durations from 0.080 seconds to 29.368 seconds and a median of 2.960 seconds. A core/DMZ tuple join recovered approximately 5,500 overlaps and showed a typical DMZ offset of about −114 ms relative to core. Repeated ICMP can create multiple time-window candidates, so these overlap totals are approximate.

The firewall lifecycle was generally coherent. Its TCP built/teardown records paired on 8,411 connection IDs. Of 9,575 unambiguous firewall build-to-DMZ flow matches within one second, no TCP teardown marked `TCP FINs` was linked to a Zeek `S0`. None of the 432 ASA deny records had a target-side inbound eCAR FLOW match within five seconds using the exact tuple. The timing precision and offset differences across sources warrant using same-source order to assess events separated by milliseconds.

### DNS and TLS

The core sensor shows AD-style SRV queries, A and AAAA lookups, reverse PTR requests, and a smaller mix of TXT, MX, NS, and SOA. There are 205 core and 33 DMZ AAAA queries with `NOERROR` and no answer, a plausible negative answer distinct from NXDOMAIN. Core NXDOMAINs include `wpad`, `wpad.local`, `isatap`, and names under the local suffix. Some qnames may be sanitized, so I used the syntax, repetition and recorded answer relationships. The first record, `zeek-core/dns.json:1`, is an SRV query to `10.10.2.11` with a 1.925 ms RTT, matching the UDP flow duration. The core RTT range was 0.196 ms to 2.236 s. DHCP records from eight clients show several lease periods and renewal spacing near half of the advertised lease with client-level jitter. DHCP host names associate the two observed Macs with `10.10.1.41` and `10.10.1.42`. Their network records remain sensor observations.

For external TLS from the proxy, I linked 623 connections to a same-proxy, same-name DNS response returning the destination address, using the nearest query within two seconds of the TLS timestamp. In 565 cases the answer arrived before the TLS observation. The remaining cases are compatible with cache reuse or closely spaced independent transactions. A close timestamp match cannot show that a specific query was a prerequisite to a connection. The important artifact is the fixed positive A-vector order and selected TLS address across repeated traffic, alongside highly consistent TLS suites on the external lane. Internally the same sensor records multiple negotiated profiles for `ehr-portal.meridianhcs.com`, `WEB-EXT-01.meridianhcs.local`, and `LOG-MON-01.meridianhcs.local`.

### Proxy, web, and file observation

The core logged 2,702 HTTP transactions, 2,362 of which were successful CONNECTs on port 8080. The DMZ logged 2,967 HTTP transactions with 2,413 successful CONNECTs on 8080 and 3,284 SSL rows, with the usual caveat that some core and DMZ records observe the same sessions. Thus the raw HTTP total largely represents proxy setup traffic. Direct web rows include 200, 301, 302, 304, and 404. Proxy logs distinguish denied and authentication-required CONNECTs, opaque tunnels, and SSL inspection with child requests tied to a tunnel ID. All 1,496 inspected tunnel IDs had one setup record followed by one or more same-client, same-port requests.

In 2,551 unambiguous proxy/HTTP joins, 2,549 agreed on proxy response size versus parsed HTTP body length. The two 504s at 14:43:03 UTC and 16:17:30 UTC reported 252 and 291 in the access log’s response-size slot, while both Zeek sensors recorded zero body bytes. In both cases the proxy also used the same value for `wire_sc_bytes` and explicitly labeled the byte scope as `connect-control-message`. I treated that as a likely difference in scope or logging convention. The two missing DMZ HTTP FUIDs are separate cases with explicit file references and completed TCP transactions.

### Lateral and service traffic

Core observed 347 TCP/22 flows with 48 `SF`, and 56 TCP/3389 flows with 20 `SF`. Successful SSH includes both short and long sessions, with a median duration of about 2,453 seconds in core. For example, `zeek-db/conn.json:407` reports `10.10.4.10:54732 → 10.10.2.30:22` with UID `Ci6le8N5stSyixUA5sG`, and `APP-INT-01` syslog line 246 accepts authentication for that source port at 18:16:09.769090 UTC, 6.20 seconds after observed transport start and 12.43 seconds before transport close. Core recorded 455 successful SMB connections, including recurring server-to-server traffic, and a single successful TCP/5985 connection, `zeek-core/conn.json:899`. Port numbers alone do not establish the purpose or authorization of a connection.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Zeek SSL and DNS | 495 DMZ TLS names, 65 frequently repeated names, and 407 core and 382 DMZ DNS names with positive A answers | Largest contribution. The external lane repeatedly selects one address vector, one address and one TLS profile per name across heterogeneous services. |
| `contract_gap` | Zeek HTTP/files and SMB/conn | Two direct HTTP file references and one named SMB connection missing from their own sensor files | Moderate contribution. Explicit references are unresolved mid-window despite surrounding protocol coverage. |
| `weak_signal` | Snort and Zeek | 85 DNS alert observations across two sensor pairs, including 32 seen on both | Small contribution. Common timing shape with tens of milliseconds of residual variation, subject to clock and capture-path uncertainty. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — Connection counters, DNS message structure, TLS cipher and certificate relationships, and parsed OCSP IDs were internally credible.
- **Temporal patterns:** 7/10 — Packet and session lifetimes varied, while the inferred alert timing shape was unusually similar across the two IDS paths.
- **Cross-source correlation:** 8/10 — Most exact tuple and source-local joins held, with three concrete unresolved file or transport references.
- **Behavioral realism:** 6/10 — The service and scan traffic is plausible, but external DNS answer order, egress selection, and TLS negotiation are too repetitive at this scale.
- **Environmental consistency:** 8/10 — Segmented placement, proxy path, database scope, and endpoint roles fit the visible records.

## Recommendations

- If this were synthetic, derive external address choice from resolver answers and cache state. Give multi-address services plausible variation in address ordering, fallback, and selection, and tie TLS negotiation to client capabilities and server policy.
- If this were synthetic, carry file and connection references through the source’s observation rules as one lifecycle. Preserve the same-sensor file metadata for an HTTP response that still advertises a FUID, and retain the parent record for an SMB mapping that still advertises its connection UID.
- If this were synthetic, derive Snort timestamps from the triggering packet and the sensor’s capture clock. Keep any collector ingestion delays in separate fields so short DNS transactions can be checked against packet time.
