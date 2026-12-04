# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 80  
**Synthetic-Confidence Score:** 70

## Executive Summary

The network records look likely synthetic because three independent source families show unusually consistent rendering choices. Firewall ACL identifiers change on every nonzero deny, proxy ingress always closes normally, and Snort timestamps cluster tightly around flow start across signatures that inspect different packets. A substantial amount of the packet accounting and protocol evidence is production-like, including decoded OCSP requests, exact proxy byte scopes, and a multi-hour SSH session observed at several points.

## Evidence For Synthetic

- [distribution_texture] In `fw-perimeter/cisco_asa.log`, 364 of 445 `106023` ACL denies use `[0x0, 0x0]`. The remaining 81 pairs are all unique and every component is printed with exactly four hexadecimal digits. Nine nonzero pairs occur for TCP from `10.10.3.10` to `10.10.2.30:8080` under `dmz_access_in`, with fresh pairs as the source port changes. For example, at 13:22:21 the pair is `[0x43a5, 0x0571]` and at 13:52:53 it is `[0x2cc7, 0x5041]`. A stable ACL would normally produce repeated identifiers when the same rule matches. Source-port-specific rules or identifier anonymization could contribute, though the pattern spans both named ACLs.
- [distribution_texture] All 2,809 DMZ Zeek connections to `10.10.3.20:8080` are analyzed as HTTP and end in `SF`. In the same export, 57 of 2,867 proxy-originated TLS/443 connections have another TCP state, including 33 `RSTO` and nine `RSTR`. The proxy can gracefully close a connection after returning any HTTP status. Zero client or proxy resets, one-sided closes, or partial captures over the entire ingress family still suggests that one lifecycle was used for all front-leg outcomes.
- [distribution_texture] All 153 Snort alerts had a same-protocol, same-tuple match within three seconds in the corresponding Zeek sensor. Every alert fell 182–308 ms after the Zeek flow start, including single-packet ICMP signatures, DNS query signatures, and signatures on later TCP content. The clustering is unusual across different packet positions. A Snort clock offset or a collector that writes processing timestamps is plausible, so the timestamp relationship is a distribution signal.
- [environment_or_collection_plausibility] The DMZ Zeek sensor recorded 27 one-packet, zero-payload UDP attempts, all matched to ASA ACL denies. Seventeen targeted syslog/514 and ten targeted Kerberos/88. For example, at 13:06:07.950956 the proxy sent 28 IP bytes and zero UDP payload bytes to `10.10.2.10:88` under UID `CXGTpR7niDhVfbluK5d`. Empty datagrams are possible as probes. Their concentration among these denies looks like blocked UDP was modeled differently from ordinary protocol activity.
- [environment_or_collection_plausibility] The same observed HTTP host and destination tuple used for verified OCSP responses also serves four successful JSON or binary reporting requests forwarded from the domain controllers. At 13:50:03 the upstream flow `CGNBPC47o0kIL14J7d` posts 3,235 JSON bytes to `/api/v1/collect` and receives 30,365 JSON bytes. At 15:01:21 `CVnoKSaAmxZbHCE1Ek` posts binary data to `/report`. Both use the same host and destination `93.184.220.29:80` as the decoded OCSP flow `Cb8dk8txSzBH007J4`. A shared HTTP service or many-to-one sanitization could explain this. The concern comes from the mixed application roles at a common observed endpoint.

## Evidence For Real

- Zeek sensor coverage tracks network placement. The core sees domain controller and workstation activity, the DMZ sees most external web traffic, and 291 of the DB sensor's 443 flows follow `10.10.3.10 → 10.10.4.10:3306`. The web endpoint associates the first such connection with its Apache process, which agrees with the apparent web-to-database relationship.
- When the same traffic is visible at two sensors, the rows carry sensor-local UIDs and a bounded clock difference. For example, the 15:15 SSH flow has matching application byte totals in core and DMZ, while the core reports a 324-byte gap and one fewer originator packet. DNAT/PAT direction and lifetime also agree with ASA flow pairs.
- DNS includes successful A and AAAA replies, reverse lookup requests, directory-service discovery, empty successful AAAA responses, and `NXDOMAIN`, `SERVFAIL`, and `REFUSED`. The core DNS RTT varies from 0.116 ms to 2.318 s, with a median of 3.682 ms. TTLs include 1, 30, 300, 1,800, 3,600, and 86,400 seconds plus many other values.
- TLS uses version-appropriate ciphers and credible X.509 chains. Locally decoding the base64 and ASN.1 in 145 tagged OCSP GET paths joined to responses by file ID gave the same issuer-name hash, issuer-key hash, and serial number as `ocsp.json` in every pair.
- Application logs preserve distinct HTTP behaviors and byte scopes. The web access log includes repeated asset requests, cache hits, partial responses, rate limiting, and method-appropriate empty HEAD bodies. The proxy shows HTTP forwarding, opaque tunnels, TLS inspection with per-transaction tunnel IDs, and denial and authentication responses.

## Detailed Analysis

### Connection states, sensor scope, and firewall

I parsed 24,287 Zeek connection records, including 12,731 core, 11,113 DMZ, and 443 DB rows. Counts describe sensor observations and include traffic visible at multiple sensors. Connection starts cover November 2, 2026 from about 13:00 to 19:00 UTC. Core counts by hour were 1,915, 3,136, 1,958, 1,817, 2,030, and 1,875. The 14:00 rise appears in the DMZ as well. Six hours support comparisons within this sample. Overnight activity and weekday effects require a longer observation window.

The core TCP mix includes 5,559 `SF`, 1,442 `S0`, 163 `RSTO`, 72 `RSTR`, 30 `REJ`, and several rarer states. The substantial `S0` fraction includes subnet-wide probes, such as repeated single-SYN attempts from the DMZ web host to inside TCP/445 and TCP/3306. All 2,189 ASA `SYN Timeout` rows use a 30-second teardown, consistent with a firewall timeout. Many of those Zeek rows have no duration because they carry only the first observed SYN. Port 22 and port 3389 have both uncompleted attempts and established sessions. Inside SMB also includes ordinary `SYSVOL`, `NETLOGON`, and file-share access. The broad state and role variety makes the uniform proxy front leg stand out.

I paired ASA TCP/UDP build and teardown messages by connection ID. Of 10,265 builds, one had no visible teardown. Using the real endpoint tuples, reversing the direction of ASA outbound messages, I found 10,195 unique matches to DMZ Zeek within 1.4 seconds. For 6,527 matched TCP `SF` records, the ASA teardown timestamp was within a second of Zeek's computed end. For example, inbound connection `1681559` maps `96.224.241.250:55155` to `10.10.3.10:443`. Its ASA total of 4,882 bytes equals the two Zeek IP counters, while the two Zeek application payload counters sum to 4,082. The concentration of problems in ACL hash variation is therefore more informative than simple alignment of the rest of the firewall logs.

### DNS, TLS, HTTP, and the proxy path

Across the three sensors I joined 4,555 DNS, 6,181 HTTP, and 3,929 TLS rows to their sensor-local `conn.json` records by UID. The joined address and port fields matched. DNS responses stayed within the measured flow window after accounting for the logged RTT. The proxy example at 13:03:01 shows DMZ DNS UID `CY18woFBymFuzCDfp3` querying at 13:03:01.226900 with a 47.325 ms RTT and returning `23.45.84.162`. The upstream TCP connection `CLucTVNsvng3A2FhJm` opens toward that IP at 13:03:01.284077, about 9.9 ms later, and supplies the same hostname in SNI. This is evidence of a usable DNS-to-connection relationship. Other clients could have cached answers or resolved outside the capture path. The core's LDAP, Kerberos, DHCP, and SMB observations fit the visible clients and servers. The capture supports IPv4 flows and AAAA lookups, so I drew no conclusion about campus-wide IPv6 or NTP use.

A proxy access record at 13:01:22 reports 347 client control bytes, 246 server control bytes, and tunnel payload of 3,452 client and 23,601 server bytes. Those values sum to the client-side Zeek TCP totals of 3,799 and 23,847 for source port 61039 on DMZ UID `CcBUN7kbfQ4FD4J2M4`. The upstream TLS flow `CBURWbRFdM4dJOdf5z` uses source port 40862 and carries just the tunnel byte counts. ASA connection `1681566` translates that port to 9799 and supplies the upstream destination. For 1,645 inspection setups with a unique join on client IP, explicit source port, CONNECT hostname, status, and time, Control plus tunnel bytes equaled the front-leg Zeek counters in each of those joined records. The 5,154 proxy access lines include application transactions inside inspected tunnels as well as CONNECT requests, so those lines and the network connection count measure different things.

The 3,929 TLS records include 2,433 TLS 1.3 observations, 1,492 TLS 1.2 observations, and four without a logged negotiated version. TLS 1.3 has AES-GCM and ChaCha20-Poly1305, while TLS 1.2 includes RSA- and ECDSA-authenticated suites as appropriate to the visible leaf keys. All referenced server-chain files had local `files.json` and `x509.json` counterparts. I found no attached TLS 1.2 leaf whose key type contradicted the selected authentication suite. Passive TLS 1.3 typically hides the certificate behind encryption, so the missing chain fields on those rows are compatible with the observation model.

### IDS timing and a correlated SSH session

The core and DMZ Zeek start timestamps show a roughly 114 ms offset on the 5,729 uniquely paired observations, so I compared each Snort export to its corresponding Zeek sensor. A DNS alert at 13:27:16.965176 on the perimeter matches UID `CCaPYAh9R4vMR5Fq3Bd`, which starts at 13:27:16.731307 and is complete after 0.843 ms. The corresponding core alert uses the same DNS signature and tuple. The roughly quarter-second timing relative to connection start recurs for very short DNS and ICMP exchanges and for TCP alerts. The raw records do not establish a common Snort/Zeek packet clock, so I did not infer physically impossible alert order.

At 15:15:00.339707 the DMZ sees `10.10.3.10:48643 → 10.10.2.30:22` under UID `CvzwIifWyzhS3NFhzR`. The core sees the same tuple at 15:15:00.452476 under UID `Cxfg2v3hS1FKuszcFU`. ASA connection `1686189` opens at 15:15:00 and closes with TCP FINs at 18:56:59. On APP-INT-01 the inbound eCAR flow is first, followed by sshd connection and authentication entries at 15:15:05 and 15:15:12, then a PAM session close at 18:57:02. That multihour connection and its distinct transport, application, and collection timestamps are compatible with real remote interactive activity. Snort labels the tuple as a potential SSH scan, which is a signature observation and does not determine whether the SSH connection authenticated.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | Cisco ASA | 81 unique nonzero ACL hash pairs across two ACLs, including repeated source/destination patterns | High. Strong fingerprint of per-record identifier generation if the hash fields were preserved. |
| `distribution_texture` | Zeek and proxy | All 2,809 ingress proxy TCP/8080 connections have `SF` across six hours | Moderate to high. The same service lacks the close-state variability present on its upstream leg. |
| `distribution_texture` | Snort and Zeek | 153 alerts across two IDS sensors and multiple packet types | Moderate. Timestamp clustering survives comparison within each sensor pair, subject to clock and collector uncertainty. |
| `environment_or_collection_plausibility` | ASA and Zeek | 27 matched ACL-denied UDP datagrams at Kerberos and syslog ports | Moderate. Denials repeatedly pair with datagrams that have no application payload. |
| `environment_or_collection_plausibility` | Zeek HTTP and OCSP | Four client reporting transactions sent to a verified OCSP responder endpoint | Low. Service role leakage is plausible and shared hosting or sanitization remains possible. |

## Realism Score by Category

- **Field format accuracy:** 8 — Zeek, TLS, and ASA row shapes pass most checks, with recurring ACL identifier texture.
- **Temporal patterns:** 7 — DNS, transport, and endpoint times vary plausibly, while Snort alerts concentrate at a common offset from flow start.
- **Cross-source correlation:** 9 — DNS response timing, TLS and file links, paired proxy byte scopes, and SSH transport/session sequencing are coherent.
- **Behavioral realism:** 7 — The data includes directed traffic, failed connections, and realistic web diversity, with uniform proxy ingress and empty blocked UDP.
- **Environmental consistency:** 8 — Segmentation, identity services, web, database, and mail roles are supported by traffic, with a small set of misfit HTTP transactions.

## Recommendations

- If these records were synthetic, derive nonzero ASA deny hash pairs from the matching ACL entry and context so equivalent hits can reuse identifiers.
- If these records were synthetic, give the proxy front leg realistic outcomes for early client disconnects, resets, interrupted uploads, and partial capture alongside normal FIN closes.
- If these records were synthetic, timestamp IDS observations from the packet or threshold event that triggers the signature and carry collector delay in a separate field where applicable.
- If these records were synthetic, preserve the originating UDP datagram payload on the firewall ingress side for blocked Kerberos or syslog traffic. Use zero-length datagrams for explicitly modeled probes.
- If these records were synthetic, associate HTTP reporting paths and content types with the application that owns the observed destination and keep OCSP response services distinct when the topology supports separate endpoints.
