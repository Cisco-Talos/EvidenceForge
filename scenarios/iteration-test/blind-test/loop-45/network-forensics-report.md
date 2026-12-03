# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 84

## Executive Summary

The supplied logs represent a segmented enterprise with credible DNS, TLS, proxy, firewall, and remote-session behavior. Opaque tunnels appear to forward more response data than their upstream flows carried, identical OCSP lookups repeatedly produce widely varying body sizes during the same status interval, and JA3 alert times cluster around TCP opens even when the associated TLS records are substantially later.

## Evidence For Synthetic

- [contract_gap] At 14:19:00 UTC, `PROXY-01.meridianhcs.local/proxy_access.log` line 1087 records an opaque CONNECT to `calendar.google.com:443` with 4,438 tunneled response bytes. DMZ Zeek records 4,652 response bytes on the client leg, which is the tunnel count plus the 214-byte CONNECT response, but records only 3,129 response bytes on the corresponding upstream TLS leg. Both connections are `SF` with `missed_bytes=0`. A distinct example at 15:19:52 gives 4,279 client tunnel bytes against 2,996 upstream bytes. [`zeek-dmz/conn.json` lines 2324–2325 and 5234–5236.]
- [distribution_texture] At 13:09:19 and 13:09:23 UTC, two identical OCSP GETs from the same proxy to `93.184.220.29:80` return complete bodies of 1,527 and 1,049 bytes. The decoded CertID and reported status, `thisUpdate`, and `nextUpdate` agree. All 26 repeated responder/URI/status-interval groups in the DMZ show variable lengths, with a maximum within-group spread of 1,398 bytes. The same pattern appears in the core and database captures. [`zeek-dmz/http.json` lines 30–31, `files.json` lines 40 and 43, and `ocsp.json` lines 2–3.]
- [contract_gap] At 14:36:39.451558 UTC, the perimeter Snort JA3 alert for `10.10.3.20:47248 → 20.205.248.66:443` is 241 ms after the matching DMZ TCP start and 73 ms before the associated TLS timestamp. On 29 uniquely matched perimeter DNS alerts, Snort is 217–279 ms *later* than the Zeek query on the same tuple. Three of six matched JA3 alerts already precede their TLS records before any correction for this offset. [`snort-perimeter/snort_alert.log` line 31, `zeek-dmz/conn.json` line 2747, and `zeek-dmz/ssl.json` line 1227.]
- [contract_gap] One core SMB mapping in the middle of the window has no corresponding connection in the same sensor export. `zeek-core/smb_mapping.json` line 125, UID `CbzVU59iXyCLqX9sC1d`, maps `ClinicalExports` at 17:35:24.870808 UTC from `10.10.1.22:59391` to `10.10.2.20:445`. The other 177 mappings resolve to a core connection record. Selective loss or removal of one record is plausible, so this contributes little to the score.

## Evidence For Real

- Zeek and ASA distinguish failed external ingress, normally closed connections, and resets. For example, ASA connection `1681558` is built inbound at 13:00:07 and expires after 30 seconds with zero bytes and `SYN Timeout`. The corresponding DMZ connection `CCmcfMCDz7kJtIpbt4` has one originator packet, no responder packet, and history `S`. [`fw-perimeter/cisco_asa.log` lines 1 and 9 and `zeek-dmz/conn.json` line 1.]
- DNS includes A, AAAA, PTR, SRV, MX, and TXT behavior with nonuniform RTT and authoritative TTLs. Core NXDOMAINs include `wpad.meridianhcs.local`, `isatap`, and search-suffix-shaped names. In one causal join, a proxy DNS reply for `docs.google.com` precedes a TLS row by 15.8 ms, for the same proxy originator and one of the returned IPv4 addresses. [`zeek-dmz/dns.json` line 128 and `ssl.json` line 527.]
- TLS and OCSP preserve difficult protocol details. The three Zeek sensors contain 2,807 TLS 1.3 rows with no passive certificate chain attached, and visible TLS 1.2 chains agree with issuer, leaf public-key type, and SNI where comparable. All 159 OCSP response records join to HTTP response files and match the issuer hashes and serial decoded from the HTTP GET's DER CertID.
- A specific database SSH session has visible, consistent network and host lifecycles. Zeek DB sees `10.10.1.41:62908 → 10.10.4.10:22` open at 17:30:32.923752 UTC, DB eCAR observes the inbound flow at 17:30:33.714, and `sshd` accepts the key at 17:30:43.701232. The Zeek interval ends at 18:01:13.569832, 1.71 seconds before PAM closes the session. [`zeek-db/conn.json` line 349 and `DB-PROD-01.meridianhcs.local` eCAR lines 404–406 and syslog lines 167–175.]

## Detailed Analysis

### Sensor scope, transport, and environment

The 25,036 Zeek connection observations cover about 13:00–19:00 UTC on November 2, 2026, across core (12,933), DMZ (11,628), and database (475) views. Counts include observations of some connections at multiple sensors. Core has 5,770 TCP `SF`, 1,424 `S0`, 182 `RSTO`, 89 `RSTR`, and 28 `REJ`. Of the core `S0` rows, 1,243 fall in the 14:40 UTC minute during a broad sweep. The probe burst explains much of the state skew. I did not extrapolate overnight traffic from a daytime window.

Core shows UDP/TCP Kerberos, LDAP, DNS, SMB, DHCP renewals, syslog, and administrative SSH/RDP. The 60 DHCP renewals on eight hosts share one server and show jitter around half the configured leases. The DB view is dominated by TCP/3306, including 237 completed flows from the visible web tier at `10.10.3.10` to `10.10.4.10`. Endpoint eCAR links a representative connection to Apache. Internal SMB includes SYSVOL mappings and policy reads. The different port mixes and visible endpoint corroboration support the inferred sensor placement. No same-sensor overlapping identical five-tuples were observed. I applied endpoint platform expectations only where endpoint evidence established the role.

### Protocol joins and proxy byte accounting

Same-sensor UID joins covered all 4,582 DNS, 6,720 HTTP, and 4,300 TLS rows. The address and port fields agree with the linked connection records, and the application timestamps fall within the linked connection intervals. The DMZ observes 2,897 successful CONNECTs along with authentication challenges, policy denials, plain HTTP, and upstream TLS with multiple TLS 1.2 and TLS 1.3 cipher suites. Web access log line 1 independently aligns with DMZ HTTP line 2 on source address, time, request, 200 status and 35,896 response body bytes. The captures support a modern explicit proxy deployment by traffic mix and behavior.

For the limiting byte test, I joined access rows to DMZ CONNECT by client, authority and time, then required a unique external proxy TLS flow with the matching SNI and port starting within 250 ms after the CONNECT. Both Zeek sides had to be `SF` and have `missed_bytes=0`. I excluded `tunnel-setup`/peek records and their linked decrypted transactions, because TLS interception has two independent byte budgets. Of 731 qualifying opaque tunnels, 139 differ in at least one byte direction. The strongest subset consists of 13 where the recorded tunneled response exceeds the whole upstream TCP response payload. At 14:19, the proxy's inbound and outbound eCAR observations at lines 1575–1576 and ASA rows 5726–5733 independently identify both candidate sockets. NAT and the CONNECT control bytes are accounted for in this comparison. No connection identifier directly binds the legs, so another upstream socket or unreported visibility loss could explain individual cases.

### TLS status responses and IDS event timing

OCSP joins were made by HTTP response FUID, followed by local parsing of the URL-encoded DER request. The 13:09:19/23 example repeats the same request path, client, responder IP, HTTP status, and reported OCSP validity interval. Core has comparable same-responder repeats. For example, one client receives 2,193 and 1,515 bytes for the same request and status interval at 14:31:12 and 14:37:12 UTC [`zeek-core/http.json` lines 746 and 753]. Multiple responder backends and different included signing certificates could cause some variation. The consistency of the variation across every repeated group within each sensor is the discriminator.

For IDS timing I used unique tuple matches within four seconds. The 29 perimeter DNS signature rows give a 246 ms median Snort-minus-Zeek clock difference and a 217–279 ms range. Their queries agree with the alerted TLDs. HTTP User-Agent alerts track their matching application observations more closely after allowing the same offset. The six JA3 alerts remain clustered near the TCP start, even on tuples where the TLS annotation follows the start by 201–314 ms. This fits a flow-start timestamp used for some packet-content alerts. Different analyzer timestamp meanings or capture clocks remain possible, as the review has no packet timestamps to independently establish the exact ClientHello time.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| contract_gap | Proxy access, DMZ Zeek, eCAR, ASA | 13 of 731 clean, uniquely paired opaque tunnels have more downstream response bytes than upstream payload | High. Full transfer accounting disagrees even after excluding CONNECT control and inspected TLS. |
| distribution_texture | Zeek HTTP, files, OCSP | 26 of 26 repeated DMZ groups, 3 of 3 core groups and 1 of 1 DB group show changing complete response body lengths | High. Variation persists for identical request and status epochs and spans hundreds of bytes. |
| contract_gap | Perimeter Snort and DMZ Zeek | Six matched JA3 alerts, three before their TLS annotations on raw clocks | Moderate. Observed DNS clock alignment reinforces the discrepancy, with some uncertainty about analyzer time semantics. |
| contract_gap | Core Zeek SMB | One orphan among 178 mappings | Low. An isolated source-export loss is a credible explanation. |

## Realism Score by Category

- **Field format accuracy:** 9 — Native fields, connection histories, TLS visibility, and decoded OCSP CertIDs generally hold up.
- **Temporal patterns:** 7 — The transport and session intervals show useful variety, while JA3 timing shows unusually strong dependence on flow start.
- **Cross-source correlation:** 7 — Same-sensor joins and representative endpoint links agree, with recurring byte-budget discrepancies on opaque CONNECT.
- **Behavioral realism:** 7 — The environment shows plausible service behavior and varied traffic, with repeated OCSP size variation across responder groups.
- **Environmental consistency:** 9 — The role-specific DNS, AD, database, proxy, and inbound web traffic fit the observed network layout.

## Recommendations

- If synthetic, have both legs of an opaque CONNECT account for the same relayed byte stream and record any early-close truncation or observation loss at the affected leg. Keep the two TLS sessions of inspected connections independently accounted for.
- If synthetic, reuse the same encoded OCSP response for a given responder, CertID, and validity interval, with changes in size tied to observable changes in response contents or responder behavior.
- If synthetic, timestamp IDS signatures tied to TLS fields from the packet or message that triggers the alert, then apply the sensor's clock offset and jitter.
- If synthetic, keep SMB mapping visibility coherent with the underlying connection unless a documented collection condition can explain a dropped parent row.
