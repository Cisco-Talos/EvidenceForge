# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 93  
**Synthetic-Confidence Score:** 80

## Executive Summary

The network records look synthetic because several otherwise plausible sources disagree about the same traffic, and the TCP counts and durations show strong regularities across distinct network paths. The proxy records provide the clearest example. In nine closely matched, cleanly closed candidate tunnels, the proxy reports sending more tunneled response data to the client than the corresponding upstream connection carried.

## Evidence For Synthetic

- [contract_gap] Two-sided proxy accounting breaks on a subset of successful CONNECT tunnels. At 15:19:52 UTC, `proxy_access.log:1824` records 4,279 tunneled response bytes for `www.cloudflare.com`, with 186 control bytes separately scoped. The downstream Zeek flow has exactly 4,465 response bytes. The sole matching upstream TLS flow within 20 seconds has the same SNI, the expected DNS answer as its destination, all 2,707 expected client tunnel bytes, and only 2,996 response bytes. Both Zeek flows are `SF` with `missed_bytes=0` (`zeek-dmz/conn.json:5234,5236`, `zeek-dmz/http.json:1170`, `zeek-dmz/ssl.json:1568`, `zeek-dmz/dns.json:446`).
- [distribution_texture] Every one of the 3,659 TCP `S0` observations has exactly one originator packet, zero responder packets, `history=S`, and an unset duration. That shape is plausible for many scans and individual rejects. The same shape also covers all the observed workstation, server, and infrastructure attempts without replies, including time-spread traffic to application listeners and management ports.
- [distribution_texture] Successful connection durations have abrupt lower edges shared across service populations. The minimum across 401 DMZ connections with non-CONNECT HTTP transactions and state `SF` was 0.459 s, close to the core minimum of 0.462 s across 141 such connections. The minimum among 3,743 DMZ connections with established TLS and state `SF` was 0.825 s. Core and database-sensor `SF` port-443 minima were 0.857 and 0.898 s. These edges held across small and large transfers, LAN and Internet paths, and independent TLS hosts and clients.
- [contract_gap] `zeek-core/smb_mapping.json:125` reports a disk share mapping at 17:35:24.870808 for `10.10.1.22:59391 → 10.10.2.20:445` on UID `CbzVU59iXyCLqX9sC1d`. The originating and receiving endpoint FLOW records confirm that exact tuple. None of the three connection files contains the UID or tuple, despite the mapping appearing over an hour before the end of the capture and 177 of 178 SMB mapping observations having their own transport record.

## Evidence For Real

- Sensor views have distinct scope and timing. A five-tuple join within 0.5 s found 6,244 inter-sensor TCP/UDP pairs. Core and DMZ observations had an approximately 115 ms clock offset, while particular sensors showed different gaps and packet histories for the same tuple. The database sensor was dominated by MySQL, the core by proxy, DNS and directory traffic, and the DMZ by proxy egress and inbound web traffic.
- Protocol artifacts are internally coherent in many respects. All 4,582 DNS, 6,720 HTTP and 4,300 TLS rows joined a same-sensor connection with the correct tuple and a timestamp within its lifetime to 1 ms tolerance. No HTTP response body exceeded its connection's response-byte budget. TLS metadata distinguishes encrypted TLS 1.3 certificate exchanges from visible TLS 1.2 chain material, and the certificate FUIDs link to file and X.509 records.
- Multiple sources agree in their own units. At 13:00:12 UTC, the proxy control and tunnel totals add to the payload bytes on the two independent Zeek views of the `10.10.1.36:62027 → 10.10.3.20:8080` path. The ASA records a separate outbound connection and translated port to the public TLS destination. At 13:01:25 UTC, the web access log's 35,896-byte body agrees with the corresponding plaintext HTTP transaction and fits within the Zeek transport's 36,088 response bytes.
- The core shows routine AD, file, mail and address-management behavior. Examples include domain controller SRV and PTR records, SYSVOL and NETLOGON mappings, SMTP STARTTLS, recurring unicast DHCP renewals, and management connections with both successes and failures. DMZ traffic includes ordinary web requests, conditional HTTP results and public probes.

## Detailed Analysis

All times below are UTC on 2026-11-02. File numbers are one-based line numbers. I counted observations per sensor, then joined protocol records using the sensor-local UID and compared sensors using the IP addresses, ports, protocol and a time window.

### Connection states, rates and service timing

| Sensor | Connection observations | SF | TCP S0 | All S0 | Observation span |
|---|---:|---:|---:|---:|---|
| Core | 12,933 | 10,462 | 1,424 | 1,650 | 13:00:02–18:59:38 |
| DB | 475 | 360 | 6 | 6 | 13:00:12–18:57:05 |
| DMZ | 11,628 | 8,772 | 2,229 | 2,276 | 13:00:07–18:59:23 |

Core connection rates by UTC hour were 1,919, 3,376, 1,643, 1,894, 2,112 and 1,989. DMZ rates were 1,738, 2,960, 1,429, 1,738, 1,784 and 1,979. The 14:00 peak predominantly reflects unsuccessful traffic from `10.10.3.10`, which accounts for 1,241 core and 1,277 DMZ `S0` observations during that hour. The six-hour slice supports conclusions about traffic in the observed daytime window.

The single-SYN pattern survived inspection of non-peak periods and different paths. One public example is `185.220.233.25:35968 → 10.10.3.10:8443` at 13:00:07.630686, which agrees with the ASA's 30 s SYN timeout (`zeek-dmz/conn.json:1`, `fw-perimeter/cisco_asa.log:1,9`). The observed internal pattern includes 125 DMZ records for `10.10.3.10 → 10.10.2.30:8080` spanning the window, including `zeek-dmz/conn.json:138`. The core also has 38 unanswered attempts from `10.10.2.40` to the proxy's SSH port and 26 to its TCP/5900 port. ASA logs confirm that some internal probes were denied, including the tuple at `zeek-core/conn.json:282` and `fw-perimeter/cisco_asa.log:274`. The notable result is the total absence of a captured SYN retransmission among any TCP `S0` records, given the variety of sources and dispositions.

Successful durations show useful separation by application. Core `SF` port-22 durations run from about 1.86 s to more than 13,000 s, consistent with short operations and interactive use. The 237 `SF` database-sensor MySQL connections from `10.10.3.10` to `10.10.4.10` have a 0.069–28.684 s span and a median of 3.091 s. The HTTP and TLS lower tails are comparatively clipped. Even small successful HTTP transactions share the same approximately 0.46 s floor as bulkier responses. For example, a 353-byte response from the internal web server took place on a 0.481 s connection in the core view (`zeek-core/http.json:1901`, `zeek-core/conn.json:8825`). Successful proxy CONNECT flows have another clear edge just below 0.9 s (`zeek-core/conn.json:6753`, `zeek-dmz/conn.json:5972`). Common application idle timers or a collection filter could create some floors. Their appearance across services, direct and proxied flows, and public and local endpoints is stronger evidence than any individual duration.

### DNS and TLS

Core DNS includes 2,261 A/NOERROR and 323 AAAA/NOERROR observations, along with 155 PTR and 105 SRV observations. `zeek-core/dns.json:643` shows a suffix-appended NXDOMAIN, and `zeek-core/dns.json:1` shows successful LDAP service discovery. TTLs include 30, 300, 1,800 and 86,400 s as well as varying values in between. The core successful DNS transport median was about 4 ms. UDP dominates the supplied scope, with ten TCP DNS observations and no truncated responses in the DNS rows. A mixed client population can query for IPv6 records even when the captured flows use IPv4.

For direct DNS-to-flow timing, `zeek-dmz/dns.json:446` shows the proxy querying `www.cloudflare.com` at 15:19:51.999074, with an RTT of 61.215 ms. The observed TLS transport to returned address `104.16.133.229` starts at 15:19:52.083258. The AAAA lookup follows at 15:19:52.801538. DNS is therefore consistent with the selected server on this path. Preexisting cache state and proxy-side resolution are plausible for destinations without a nearby client query.

The DMZ has 2,616 TLS 1.3 and 1,234 TLS 1.2 records, plus two without a negotiated version. AES-GCM dominates and ChaCha20 appears in the TLS 1.3 set. Certificates are visible on some full TLS 1.2 handshakes, while all 2,807 TLS 1.3 observations across the three sensors lack certificate FUIDs. That is consistent with passive visibility. For example, `zeek-core/ssl.json:1` has a TLS 1.2 leaf FUID `FCYCs7Wh1Jz2GFIMBz` which links to the corresponding file and X.509 rows, whose names fit the SNI. Repeated X.509 fingerprints carry consistent certificate attributes. The volume of clear HTTP is substantially affected by explicit proxying. 2,990 of 3,190 core HTTP observations are CONNECT requests, including failures.

### Proxy, web, and perimeter reconstruction

For successful proxy rows with all counters present, I matched the DMZ client side by originating IP, CONNECT host, timestamp within 1.2 s, and the exact sum of control and tunnel bytes in both directions. This selected 2,891 of 2,915 rows. I then required a unique candidate DMZ upstream TLS row with matching SNI, from the proxy, within 350 ms of the HTTP transaction and with an exact match of the tunnel's client-direction byte count. That selected 736 rows, of which 573 had both legs `SF` with zero Zeek missed bytes. Of those 573, 531 upstream response totals equaled the reported tunneled server bytes, 33 were larger, and nine were smaller.

| CONNECT host | Proxy line | Downstream payload out of proxy | Proxy-reported tunnel response | Observed upstream response | Apparent tunnel excess |
|---|---:|---:|---:|---:|---:|
| `calendar.google.com` | 1087 | 4,652 B | 4,438 B | 3,129 B | 1,309 B |
| `www.cloudflare.com` | 1824 | 4,465 B | 4,279 B | 2,996 B | 1,283 B |

For `calendar.google.com` the only proxied TLS flow with that SNI within 20 s opened 233 ms after the companion client connection, sent exactly 4,002 client bytes, and ended roughly 3.71 s later than the downstream connection. Downstream 4,652 is exactly the reported tunnel total plus 214 CONNECT response bytes (`zeek-dmz/conn.json:2324,2325`, `zeek-dmz/http.json:665`, `zeek-dmz/ssl.json:1067`). The positive `www.cloudflare.com` DNS result strengthens its pairing independently. Excess data upstream could reflect buffering or early client close. Extra bytes delivered downstream require another data source, termination and re-encryption, a measurement or pairing issue, or an inaccurate record. The visible records describe a tunnel. Its inferred pairing depends on matching host, direction, timing and byte counts. Resolving the excess would require a shared proxy transaction ID or capture payload.

The public-facing observations help establish what the corpus can cross-check. Matching plaintext web transactions on client IP, method, path, status and logged second yielded 142 pairs and zero application-body mismatches. For an example, compare `WEB-EXT-01.meridianhcs.local/web_access.log:1` with `zeek-dmz/http.json:2` and `zeek-dmz/conn.json:9` for UID `CTzXl1AbA0zkf1RQhx`. There were 479 same-tuple ASA deny/Zeek observations within 1.5 s, all Zeek `S0`. The ASA logs also show translated public egress and separate internal access rules. These independently corroborate which paths could pass traffic. A perimeter ICMP alert at 13:01:13 and an outbound package-management user-agent alert at 13:13:20 fit the perimeter IDS role.

### Internal access and endpoint ownership

The core observed 470 `SF` port-445 flows, 58 `SF` port-22 flows, and 18 `SF` port-3389 flows. SMB paths include DC SYSVOL and NETLOGON and separate business shares on file servers. All 312 `smb_files.json` rows have an earlier mapping for the same share and UID. The exception in the mapping-to-transport direction is the ClinicalExports mapping at 17:35:24.870808. `WS-OHADDAD-01.meridianhcs.local/ecar.json:554` reports an outbound FLOW with the `smbclient` image at 17:35:24.369, and `FILE-SRV-01.meridianhcs.local/ecar.json:1176` reports the matching inbound tuple at 17:35:25.798. A flow that outlived the collection or an export policy that filtered a single record could explain an orphan. Exact endpoint agreement, the substantial time left in the window, and the surrounding same-sensor SMB join pattern make it a specific gap worth weighting.

I interpreted short RDP transport observations as possible probes or negotiation without inferring a successful interactive session from `SF` alone. The eCAR network observations were used for tuple and direction evidence. DHCP associates `10.10.1.41` and `10.10.1.42` with the two Mac hostnames and shows 7,200 s leases renewing around hourly, a reasonable renewal period. The Zeek files report network observations for those endpoints independently of what their native host collectors may record.

## Synthetic Indicator Summary

| Category | Source family | Affected scope | Effect on score |
|---|---|---|---|
| `contract_gap` | Proxy access, DMZ Zeek HTTP/TLS/conn, DNS where available | Nine of 573 conservative candidate tunnel joins show a downstream response excess despite clean observed TCP closures | High. Byte accounting breaks after separating HTTP control data from tunneled data. |
| `distribution_texture` | Zeek core, DB and DMZ connection observations | All 3,659 TCP `S0` observations | High. The retransmission tail is absent across Internet scans, ACL denies and varied internal application attempts. |
| `distribution_texture` | Zeek successful HTTP, TLS and proxy traffic | Hundreds of HTTP flows and thousands of TLS or CONNECT flows | Moderate to high. Service populations have sharply bounded lower tails that persist across different paths and hosts. |
| `contract_gap` | Zeek SMB, Zeek conn, endpoint FLOW | One in-window SMB mapping with an endpoint-confirmed exact tuple | Moderate. Two endpoint observations and the mapping reference the same tuple, which is absent throughout the connection export. |

## Realism Score by Category

- **Field format accuracy:** 8/10 — Fields and transaction references support protocol analysis, including correct HTTP body budgeting and meaningful distinction between TLS certificate visibility modes.
- **Temporal patterns:** 6/10 — Service durations show a credible range overall, but short connection lifetimes show sharp edges across independent paths.
- **Cross-source correlation:** 7/10 — The core, DMZ, ASA and proxy agree on many joinable events, with specific exceptions in transparent tunnel accounting and SMB transport.
- **Behavioral realism:** 7/10 — Ordinary directory, file, web and management behaviors are visible, while the unsuccessful TCP population exhibits a single packet pattern.
- **Environmental consistency:** 8/10 — The observed services and their traffic directions fit the segmented network and role assignments.

## Recommendations

- If this were synthetic, derive successful CONNECT counters from a shared record of bytes forwarded upstream and delivered downstream. Exercise interrupted tunnels, buffered data and separate control bytes with checks that cover both observed legs.
- If this were synthetic, vary failed TCP attempts by the source behavior and path. Preserve one-packet scans, and include realistic retransmission and timeout sequences when stateful applications encounter silent drops.
- If this were synthetic, derive short-flow timing from latency, transaction size, protocol negotiation and close behavior. Verify the lower tail by service, destination class and actual response size.
- If this were synthetic, trace the transport and share mapping for `CbzVU59iXyCLqX9sC1d` through sensor selection and connection export. Confirm the same-sensor connection is included when retention covers the mapping and its lifecycle, or document and apply the export rule that causes the gap.
