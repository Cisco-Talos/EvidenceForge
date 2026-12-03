# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 87  
**Synthetic-Confidence Score:** 74

## Executive Summary

The network records resemble a segmented enterprise deployment, with coherent DNS, proxy, TLS, firewall, mail and database evidence. The strongest indications of synthesis are a repeated same-sensor DHCP timing discrepancy, uniformly single-packet TCP timeouts across different types of traffic, and tightly bounded timings for remote authentication and a DNS TXT burst. These findings suggest synthetic data with substantial protocol and collection detail.

## Evidence For Synthetic

- [contract_gap] All 60 `zeek-core/dhcp.json` entries report one UID and one REQUEST/ACK exchange. Each matching `zeek-core/conn.json` record has one UDP packet in each direction. The DHCP start is nevertheless 63–923 µs later than the connection start in every case, and in 44 cases the DHCP timestamp plus its duration places the ACK more than 1 µs before the last connection packet. For `CutorFZEtkNOdp3YyN`, the connection starts at 13:00:31.010233 and lasts 336.634 ms, while DHCP starts at 13:00:31.010439 and lasts 335.647 ms. The same two packets imply a 0.781 ms difference at the ACK. Both rows come from the same sensor. Export-time timestamp transformations could produce this pattern.
- [distribution_texture] Every TCP `S0` observation in three `conn.json` files has exactly one originator packet, zero responder packets, `history=S`, and no duration. The 3,659 observations represent 2,415 distinct four-tuples. This includes expected one-shot scans, plus isolated connections such as the Mac at `10.10.1.41:64411` to the internal log collector on TCP/514 at 14:08:21.854031 (`CvmmINRyLLUZjIGA7K`) and the proxy at `10.10.3.20:55046` to an external TLS service at 14:53:52.819722 (`CpXTCz73HF2KKeWzQs`). A stateless scanner can explain the dominant bursts. Identical behavior among ordinary-looking endpoints, services and observation points is harder to explain with one scan profile.
- [distribution_texture] All 16 normalized successful Windows Type 10 logons with a source port match an established TCP/3389 connection. Their transport-start-to-logon delay sits between 7.073 and 9.844 seconds across five destination hosts. In the separate SSH sample, none of the 37 public-key acceptances matched to a Zeek flow falls below 5.833 seconds after connection start. For example, `PROXY-01.meridianhcs.local/syslog.log` line 48 records public-key acceptance at 13:36:40.267363, 5.844 seconds after `C8bVdaH6nAaecvJuqih` opened. These delays are individually credible. Their repeated lower bounds and concentration across services and hosts are the suspicious features.
- [distribution_texture] In `zeek-core/dns.json`, 201 TXT transactions from `10.10.2.30` to two resolvers between 17:44:59.452997 and 17:59:56.062416 have RTTs from 41.869 to 349.767 ms. Successes, NXDOMAIN, REFUSED and SERVFAIL all occupy that narrow range. The six complete 50 ms bins from 50 to 350 ms each contain 26–39 observations, giving the burst an unusually flat latency distribution with abrupt edges. The source's other TXT query is a 0.890 ms NXDOMAIN at 18:45. The burst could reflect a single application or upstream service that deliberately varies its response time, so this carries moderate weight.
- [contract_gap] The exported files contain a small number of dangling same-sensor references. `zeek-core/smb_mapping.json` line 125 reports an established share mapping for `CbzVU59iXyCLqX9sC1d` on `10.10.1.22:59391 → 10.10.2.20:445` at 17:35:24.870808, with no same-sensor `conn.json` UID. Three of 931 Zeek HTTP file references lack the named FUID in the same sensor's file export, including `F0W8GmZfYEDL6CER5C` on a core CONNECT 407 and two DMZ CONNECT error responses. Selective export or a connection that outlasts the window can explain some missing records. These are low-weight findings.

## Evidence For Real

- Network roles differ materially by observation point. The database sensor captures 298 MySQL-labeled flows from `10.10.3.10` to `10.10.4.10:3306`, including 237 `SF`, 52 resets and nine other states. The core sensor has 2,019 port-88 and 1,179 port-389 flows. The DMZ is dominated by proxy client connections and internet-facing TLS.
- The first Google CONNECT has well-formed evidence on both sides of the proxy. `zeek-core/http.json` records a 200 CONNECT from `10.10.1.36:62027` to `10.10.3.20:8080` around 13:00:12 on UID `CIhkDUVILzgJMdFWLP`. The DMZ sees the proxy at `10.10.3.20:57381` connect to `142.250.80.46:443`, with the same SNI on `CjO7xMpA6ZTAXNyhXW9`. The firewall independently records connection 1681560 and the mapped source socket `203.14.220.1:50802`.
- All 4,555 UDP DNS rows with one packet in each direction match the same-sensor connection start and duration. Core DNS also has A, AAAA, PTR, SRV, TXT, MX, NS and SOA queries, multiple failure codes, domain-controller discovery, and negative searches such as `wpad` and `wpad.meridianhcs.local`. Among 479 firewall denies with a Zeek match by tuple and time, every match is `S0`.
- TLS behavior is credible for a passive sensor. DMZ SSL records include 2,616 TLS 1.3 and 1,234 TLS 1.2 observations, with two of unknown version. No TLS 1.3 row exposes a certificate FUID. Visible TLS 1.2 certificate links agree with the file hashes, issuer names and key types. When SMTP upgrades to TLS, the SMTP analyzer records the cleartext 220 response and leaves message fields empty across 56 sessions.
- File and endpoint evidence also aligns where observable. Core SMB mapping `CYu95mt94sgxdy9SKHe` opens the DC-02 SYSVOL share at 13:05:19.784302, before a file-open record at 13:05:20.191392, within the identified TCP session. At 15:01:32.155939, core UID `C9hm8QQF0W4mJUGmYhp` starts the TCP/22 session from the second Mac to the Linux application host. Both endpoint FLOW observations precede the server's 15:01:40.910373 public-key acceptance.

## Detailed Analysis

### Collection and transport

I read 25,036 connection records, 4,582 DNS records, 6,720 HTTP records and 4,300 SSL records across the core, DMZ and database Zeek sensors. I joined protocol records to connection records by same-sensor UID and compared repeated observations by protocol, four-tuple and start time. I used the same source and destination ports for external log joins when available. Times are UTC on November 2, 2026. The visible period is approximately 13:00–19:00 UTC, which supports comparison across hours and gives no basis for overnight activity claims.

Core connection counts by hour are 1,919, 3,376, 1,643, 1,894, 2,112 and 1,989. Activity comes in bursts. For example, 664 successful proxy connections from `10.10.1.21` have a median gap of 1.684 seconds and a maximum gap of about 1,072 seconds. On core TCP/22, 313 of 382 observations are `S0`, while the 58 `SF` sessions span about 1.9 seconds to 3.7 hours. Positive TCP/3389 sessions can last tens of minutes. Sensitive-port traffic contains both failed probes and plausible longer-lived sessions. For 45 of 55 Linux OpenSSH acceptances, a Zeek connection with the matching client IP and source port envelops the successful authentication. The ten unmatched acceptances occur in the last hour. Three have firewall builds without visible teardowns. This supports right-censoring of open sessions.

### DNS, proxy, HTTP and TLS

Recursive DNS cache behavior is plausible in the subset I examined. For repeated successful A replies from the same client and resolver for a given name, I found neither changed answer sets nor unchanged TTLs when a repeat arrived more than one second later and at least one second before the prior TTL elapsed. One visible resolution-to-flow example is the database server querying for `FILE-LNX-01` at 13:00:23.859174 and starting TLS to the returned `10.10.2.21` address shortly afterward. Resolver identities and TTLs vary by record type. The TXT issue is concentrated in one traffic group and does not characterize the rest of DNS.

The proxy access log has 3,050 CONNECT records, 2,769 HTTPS GET/POST records and 63 explicit HTTP GET/POST records. The tunnel ID and client source port on inspected traffic distinguish the cleartext CONNECT control transaction from the decrypted proxy requests. I matched all 1,935 CONNECT records carrying explicit tunnel byte fields and a client source port to at least one Zeek sensor using client tuple, destination authority and status. There was no client-leg byte deficit in the observed zero-gap flows with those explicit keys. Zeek's DMZ HTTP records for the public web server describe cleartext port 80. The server access log supplies application visibility for additional requests. Modern TLS usage is consistent with this collection path.

### IDS and perimeter

The firewall uses reversible client/server tuples and an explicit external mapping. The first TCP connection, 1681558, is a one-packet inbound attempt to port 8443. Its Zeek `S0` agrees with the firewall's zero-byte SYN Timeout 30 seconds later. That timeout is consistent with firewall state aging. An ET DNS `.top` signature at 13:56:08.574668 on `10.10.1.42:55487 → 10.10.2.11:53` has the indicated suffix in the matching core DNS query. All 86 DNS suffix alerts across both sensors with these signatures match a query with the advertised suffix. The perimeter APT user-agent alert at 13:13:20.721982 matches a cleartext port-80 request on UID `CCxzHafeFPOzhjOEK` with a Debian APT user agent. These joins corroborate specific packet content and transport outcomes. The authenticity judgment rests on the timing and packet-shape defects described above.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `contract_gap` | Zeek DHCP and connection | All 60 same-sensor two-packet renewals | Strong evidence of inconsistent packet-derived timestamps, with small absolute error |
| `distribution_texture` | Zeek TCP connection | 3,659 TCP `S0` observations, 2,415 tuples | Moderate weight for uniform timeout packet shape extending beyond bulk scans |
| `distribution_texture` | Zeek, eCAR and Linux syslog | 16 RDP logons and 37 matching public-key SSH acceptances | Moderate weight for repeatable timing bounds across hosts and protocols |
| `distribution_texture` | Zeek DNS | 201 TXT exchanges on two resolvers | Moderate weight for a nearly flat, sharply bounded RTT distribution |
| `contract_gap` | Zeek SMB and HTTP/file export | One absent connection UID and three absent FUIDs | Low weight given possible visibility and export artifacts |

## Realism Score by Category

- **Field format accuracy:** 9 — Connection, protocol, certificate and firewall fields are coherent in most checked records.
- **Temporal patterns:** 6 — Ordinary traffic bursts vary, but several protocol and authentication timings have suspiciously consistent bounds.
- **Cross-source correlation:** 8 — Protocol, endpoint, proxy and perimeter joins support common events, with a systematic DHCP timestamp discrepancy and a few dangling references.
- **Behavioral realism:** 7 — Long-lived sessions, scans, bursty browsing and background traffic coexist. TCP timeout packet counts are unusually uniform.
- **Environmental consistency:** 9 — The core, DMZ and database records reflect different paths and protocol roles, and the proxy and endpoint evidence supports the inferred topology.

## Recommendations

If this were synthetic, the following changes would improve its network realism.

- Use the same observed REQUEST and ACK timestamps when deriving both same-sensor DHCP and connection intervals for a two-packet exchange.
- Preserve single-SYN behavior for stateless scans. Model retries and their intervals for unanswered ordinary TCP connects according to the initiating stack, service and observation point.
- Derive transport-to-authentication delays from the actual protocol stages and authentication method, with room for prompt key or credential exchange and variation from client interaction or server processing.
- Model TXT response latency by resolver cache behavior, upstream response class and queue effects. Validate the resulting distribution separately for successful responses and errors.
- Validate references against the emitted observation window. Preserve collectable UID and FUID relationships when both records should be included in the resulting export.
