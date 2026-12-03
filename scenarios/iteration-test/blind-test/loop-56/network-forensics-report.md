# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 95  
**Synthetic-Confidence Score:** 79

## Executive Summary

The records depict a credible mixed-OS enterprise with an explicit proxy, segmented monitoring, directory traffic, administrative sessions, and service activity. Bare CONNECT tunnels repeatedly disagree with the byte counts on their apparent upstream TLS streams, and 40% of successful core SSH connections finish within the first 90 seconds of an hour despite opening at widely different times. The many sound protocol and cross-source relationships keep the appearance score below the highest band.

## Evidence For Synthetic

- [contract_gap] The proxy's bare `proxy_action=tunnel` rows usually reconcile with both TCP legs, but 141 of 890 comparable cases with exactly one nearby external SNI candidate have a different directional payload total on the upstream leg. At 13:06:02 UTC on November 2, proxy access line 6 and DMZ ingress UID `C5Tl5ybSBJHULJKnay5` establish post-CONNECT payload totals of 376 client bytes and 2,185 server bytes. The proxy's DNS transaction `ChtLqvbhQblOeMqK0p` resolved the requested host to the destination of the sole observed SNI match, and upstream UID `CRdoEHlQ1zj6KPN9a` has 728 client bytes and 4,386 server bytes. Both TCP legs completed with `missed_bytes=0`. The same application log explicitly labels its SSL-inspected sessions using different fields and actions.
- [distribution_texture] In `zeek-core/conn.json`, 22 of 55 successful TCP/22 connections ended during the first 90 seconds of the hour, compared with one of 55 openings in that interval. The 22 endings fall between 22 and 90 seconds after five consecutive hourly boundaries and span 8 destinations. Three examples are `CXkOM6cWNK5epvnZHdf`, which ended at 14:00:43.440 UTC, `Clse3VxArabnCjvkO`, which ended at 15:01:11.085, and `CTEiSGSV3fITOM8g4ha`, which ended at 17:00:53.635. A shared session policy could create a boundary effect. The repeated narrow phase across different hosts and sessions, alongside broadly distributed starts, suggests a common scheduled lifetime in the data.
- [distribution_texture] Every TCP initiation tuple is unique within each sensor's connection export, even for busy internal clients returning to the same peer over almost six hours. Core recorded 571 different source ports for `10.10.1.41 → 10.10.3.20:8080`, 426 for `10.10.1.21 → 10.10.3.20:8080`, and 334 for `10.10.1.42 → 10.10.3.20:8080`. Database-associated traffic from `10.10.3.10 → 10.10.4.10:3306` used 298 different ports in the DB export. Reuse of the same numeric port across different peers is visible, so the aggregate pattern resembles a port allocation rule scoped to the complete tuple. Native allocators may also reduce reuse, especially for a fixed peer, which makes this supporting evidence.
- [weak_signal] Core minus DMZ connection-start timestamps range narrowly from +110.476 to +117.945 ms on 5,524 shared tuples. Even within that range, 2,431 of 2,745 shared HTTP transactions retain their connection-start-to-request interval to within 1 microsecond across sensors, while 4,005 shared connection durations differ. The first shared CONNECT yielded request offsets of 84.119 ms and 84.120 ms on core and DMZ respectively. Highly stable path latency or shared capture infrastructure could explain this pattern. It provides secondary evidence for a common timestamp transformation applied per flow.

## Evidence For Real

- The connection histories support distinct native states across the three sensors, including orderly FIN exchanges, resets, refusals, and unanswered SYNs. For example, DMZ UID `CD2cMaNPRZCf5Htmi` carries a single 52-byte IP packet with no responder packets, and the ASA records its corresponding build and a SYN timeout 30 seconds later. Selected busy flows carry gap indicators, and the other sensor can preserve evidence across the gap.
- The data show distinct visibility and roles. The DB sensor recorded 298 connections on TCP/3306, all from the apparent DMZ web server into the production database. Core recorded 1,986 Kerberos-port flows over TCP and UDP, 1,134 on TCP/389, 715 on TCP/445, and 60 DHCP renewals. DMZ recorded the bulk of proxy egress and the inbound public web traffic.
- DNS includes Windows-style discovery and failed suffix searches, mail and reverse lookups, and both fast internal answers and a slower tail. In core, 226 NXDOMAIN rows include `wpad.meridianhcs.local`, `isatap`, and `www.bing.com.meridianhcs.local`. The 3,346 core DNS RTTs have a median of about 4 ms and a maximum of 2.37 seconds.
- Proxy, packet-stream, and certificate evidence can tell the same story across capture points. In the `cache.fullstory.io` exchange just after 13:01:43 UTC, the proxy resolver returned the same IP used by the upstream TLS socket, after which the TLS analyzer recorded the matching SNI. The proxy counts 456/121 bytes of CONNECT control traffic and 4,421/4,070 tunnel bytes. The ingress stream reports 4,877/4,191 and the egress reports 4,421/4,070.
- Observed protocol lifecycles can be independently validated. All 46 SSH accepts joined to a Zeek tuple occur inside the reported transport interval. Snort's suffix alerts join to matching DNS query suffixes, and 170 of 171 alert lines join to a same-side Zeek transport by direction, tuple, protocol, and approximate time.

## Detailed Analysis

### Collection, timestamps, and transport

The Zeek connection exports cover approximately 13:00–18:59 UTC on November 2, 2026. I parsed 23,841 connection records, including 12,425 core, 10,971 DMZ, and 445 DB records. Counts are sensor observations and include overlap. The six core hourly buckets have 1,853, 3,170, 1,798, 1,625, 2,068, and 1,911 records. The roughly ten-second burst at 14:40 explains much of the second-hour peak. Core captured 1,233 unanswered TCP initiations from the public-facing web server `10.10.3.10`, directed at 252 internal addresses on five ports. It resembles a genuine scan burst. A six-hour daytime excerpt only supports within-window comparisons of workload and background infrastructure.

Core TCP had 5,266 `SF`, 1,387 `S0`, 144 `RSTO`, 93 `RSTR`, and 43 `REJ`, along with smaller counts of `S1`, `S2`, `S3`, and `OTH`. A large portion of the `S0` volume is concentrated in the internal fan-out and in external single-SYN probes to the DMZ. I checked the directional reset and FIN history codes against their associated TCP states and counted packet and byte fields separately. Repeat-visible examples preserve most transport fields, with capture-sensitive differences. For example, core `C4mvaFhbgxF9lxVJT0E` and DMZ `CASWq0FpAKAbpbAbKtk` identify the same TLS tuple. Core records 82 missed bytes, one fewer response packet, and 11,999 response payload bytes versus 12,081 at DMZ. This is consistent with asymmetric capture loss.

Hourly SSH closes are corroborated by the application layer. For example, `DB-PROD-01.meridianhcs.local/syslog.log` accepted public-key authentication at 14:13:22.047 for source port 63053, and closed that session at 15:01:13.401, two seconds after the associated FIN-complete core flow. Other target SSH logs corroborate the same narrow hourly close phase. Successful core SSH duration spans 0.285 seconds to 3.70 hours, with a median of about 32 minutes. Core TCP/3389 has 16 successful sessions with a median duration of about 20 minutes and no comparable first-90-second close spike. This confines the observed hour-boundary pattern to SSH among the compared services. Seven additional SSH accepts have no tuple in the supplied Zeek connection files. Some occur late in the slice, when the transport could still be open.

### DNS, HTTP, TLS, and file relationships

Same-sensor UID joins yielded exact tuple agreement for all 4,573 DNS, 5,880 HTTP, and 3,901 TLS records. Their application timestamps fall within the corresponding reported transport intervals. HTTP body lengths are supported by their transport payload counters. I also checked directions and sizes of linked Zeek file records against the corresponding flow streams.

Core DNS is dominated by A queries with a realistic mix of AAAA, TXT, PTR, SRV, and occasional MX, SOA, and NS. The first row in `zeek-core/dns.json` is an authoritative SRV response for `_ldap._tcp.meridianhcs.local` from `10.10.2.11`, with two directory-server names and 300-second TTLs. Proxy DNS uses primarily `10.10.2.10`; the DNS answer for `cache.fullstory.io` arrived at roughly 13:01:43.052, calculated from query time plus RTT, before the upstream TCP connection at 13:01:43.066. Cache hits can support connections beyond the immediately visible DNS exchange. Most externally bound successful DMZ web traffic is TLS. The observed `SF` counts for TCP/443 and TCP/80 are 2,708 and 180, respectively, for local origins reaching external responders.

The TLS logs contain 2,457 TLS 1.3 and 1,441 TLS 1.2 records, along with three records without a negotiated version. The cipher tables combine TLS 1.3 AES-GCM and ChaCha20 suites with ECDHE-RSA and ECDHE-ECDSA on TLS 1.2. The DMZ SNI mix includes corporate services and recognizable SaaS, package, and CDN traffic. Among observed leaf certificates with DNS SANs, 858 of 858 matched the logged SNI under exact or one-label wildcard matching. Linked certificate files and X.509 records agree on the SHA-1 fingerprint, and chains with multiple visible certificates join issuer to subject. As expected for passive visibility, TLS 1.3 rows carry no cleartext certificate chain.

The clean proxy mismatch at 13:06:02 anchors the strongest join. In `zeek-dmz/http.json`, the client CONNECT occurred at 13:06:02.583. Proxy-source DNS returned `172.217.64.66` at about 13:06:02.653, followed by the only observed matching SNI socket at 13:06:02.677. Firewall connections 1681613 and 1681614 identify both legs and the translated egress port. Removing the recorded 442 client and 120 server control bytes from the ingress stream's 818/2,305 bytes gives the exact 376/2,185 tunnel counts, while the upstream stream carries 728/4,386. A second clean example at 15:49:32 pairs `Cs6ozkJHZx2KA9mxqk4` with `C0yOKx2HHbHXZbWNex` against the same SNI, an initiation 34 ms after the CONNECT request, and ASA egress connection 1687150. Its bare tunnel reports 471/1,226, compared with 817/4,133 upstream. Candidate counting used the ingress timestamp, matching outbound SNI, and exactly one outbound socket initiation in the following 2.4 seconds. Individual cases could involve an intermediary transform, asymmetric instrumentation, or a different upstream socket. The repeated mismatch in otherwise coherent bare tunnels makes a labeling or byte-accounting defect the stronger inference. SSL-inspected transactions carry `ssl_bump` plus a `tunnel_id` and can have separate TLS legs with different byte totals.

### Host roles and investigations

The public host's fan-out, the later successful SSH connection to `10.10.2.30`, and the TXT concentration on that destination all stand up to network pivots. The SSH flow `CNud6zsUvhFJ7qVj2D` opened at 15:15:01.706 and ran for 13,317.524 seconds. The target's SSH log records acceptance at 15:15:13.406 for the same source IP and port. Beginning at 17:44:58, `10.10.2.30` issued 293 TXT queries, 292 during 17:44–17:59 and one at 18:45:09. All share an external suffix, with individually varying query labels and a mix of successful and negative results. This is a concrete DNS investigation lead and provides no standalone basis for the authenticity verdict.

The two Mac addresses, `10.10.1.41` and `10.10.1.42`, are supported by DHCP hostnames and independently by their normalized eCAR FLOW records. Both use the explicit proxy heavily, and the core sensor records DHCP, DNS, SMB, and selected SSH and directory traffic involving them. The DB-to-proxy connection on TCP/5985 is visible with the same tuple at DB, DMZ, and both endpoints. The Zeek service is unset, and the eCAR rows identify the tuple and direction only, so TCP/5985 alone gives insufficient evidence for a WinRM identification. Here the transport correlation is strong and the application is unknown.

## Synthetic Indicator Summary

| Category | Affected source family | Scope and effect on score |
|---|---|---|
| `contract_gap` | Proxy access, Zeek HTTP/TLS/connection, ASA | High weight. 141 of 890 single-candidate bare-tunnel comparisons disagree on stream payload. Verified examples have coherent tuple, timing, hostname and firewall support, with zero reported missed bytes on either leg. |
| `distribution_texture` | Zeek connection and Linux SSH | High weight. 22 of 55 core successful SSH closes land 22–90 seconds after the hour across five successive hourly boundaries, with one opening in the first 90 seconds. |
| `distribution_texture` | Zeek TCP connections | Moderate weight. Zero repeated TCP initiation tuples across sensors, including busy same-peer sessions over most of the six-hour window. Real allocation and export behavior could suppress reuse. |
| `weak_signal` | Paired Zeek transport and application timestamps | Low weight. The paired clocks have narrowly bounded flow-specific skew, and most HTTP request intervals survive to within a microsecond despite differences in whole-flow durations. Shared processing is an alternative explanation. |

## Realism Score by Category

- **Field format accuracy:** 9 — TCP state, directional counters, DNS fields, and TLS certificate references largely behave as expected.
- **Temporal patterns:** 6 — Interactive activity and scan bursts vary convincingly, but hourly SSH close concentration stands out.
- **Cross-source correlation:** 7 — Sensor-local joins and most transport/application sequences are strong, with recurring exceptions in bare proxy tunnel byte accounting.
- **Behavioral realism:** 8 — Service roles, volume asymmetry, scan patterns, and background traffic are credible, with unusually strong TCP tuple non-reuse.
- **Environmental consistency:** 9 — Directory, user, proxy, DMZ, and database roles are supported by independent sources and sensible traffic distributions.

## Recommendations

- If this were synthetic, derive both legs of a pass-through CONNECT from one directional byte stream. Model loss and early termination explicitly, and use separate, recognizable mode and byte counters when the proxy terminates TLS.
- If this were synthetic, make administrative SSH duration depend on the actual work and session behavior. Preserve repeat hourly closures only where a shared expiration policy can be supported in the records.
- If this were synthetic, allocate ephemeral ports according to host-specific ranges and socket state, including reuse of a fully retired tuple during a multi-hour capture.
- If this were synthetic, derive transport and application timestamps from shared packet times and an explicit sensor clock model, with path and observation differences reflected in the same packet timeline.
