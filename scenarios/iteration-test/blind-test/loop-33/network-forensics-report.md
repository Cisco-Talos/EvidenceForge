# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 93  
**Synthetic-Confidence Score:** 84

## Executive Summary

The six-hour dataset presents a coherent segmented network with resolver, proxy, firewall, TLS, endpoint, and application evidence that usually agrees. The strongest synthetic indicators are clean proxy tunnels that report forwarding more server data than the associated upstream connection carried and firewall DNS teardown times that vary by nearly two minutes for equivalent two-packet exchanges. A single unpaired SMB mapping and a rapidly changing SYN fingerprint provide additional, lower-weight evidence.

## Evidence For Synthetic

- `[contract_gap]` Ten independently matched transparent CONNECT tunnels have `tunnel_sc_bytes` above the upstream Zeek `resp_bytes` despite both TCP legs showing `SF` and zero `missed_bytes`. At 14:16:14 UTC, proxy log line 823 reports 4,074 tunnel bytes from the server for `assets.signalwire.dev`. In `zeek-dmz/conn.json`, client-side line 2064 has exactly 4,288 responder bytes, matching 214 bytes of CONNECT control plus 4,074 tunneled bytes. The upstream line 2066 has only 2,372 responder bytes. The difference is 1,702 bytes, and even the upstream IP total is only 2,584 bytes.
- `[distribution_texture]` Across 919 same-path, byte-matched proxy-to-resolver UDP/53 exchanges, the firewall reports 102 different integer teardown durations spanning 2–118 seconds. Zeek reports one packet in each direction for every selected flow. Among 36 same-name `pypi.org` A exchanges with identical byte counts and response code, firewall durations span 5–75 seconds, exemplified by `fw-perimeter/cisco_asa.log` lines 14782 and 22123. A fixed idle timer on that path would produce a much tighter cluster.
- `[contract_gap]` `zeek-core/smb_mapping.json` line 93 reports a share mapping at 17:35:24.871449 UTC for UID `C4bqaKVpaYQLPkuTrz`. No Zeek connection record contains that UID or the exact `10.10.1.22:59392 → 10.10.2.20:445` tuple. Both endpoint collectors record the TCP connection, and the process that owned the socket exits about five seconds after the mapping. This is a single, mid-window orphan with a plausible export-loss explanation.
- `[weak_signal]` A 9.31-second run of 1,237 single-SYN probes from `10.10.3.10` uses four IP packet lengths, 40, 52, 60 and 64 bytes, interleaved on the same destination ports. Core lines 4374–4375 show 60 and 52 bytes to the same host 4.5 ms apart. The two sensors agree on the individual packet sizes. A raw-packet tool can vary its options, so this observation carries little weight on its own.

## Evidence For Real

- In `zeek-dmz/dns.json` line 1, the proxy's `static.licdn.com` A query starts at 13:01:06.058447 UTC, returns `13.107.45.51` among its answers, and has a 78.03 ms RTT. The proxy's TCP connection to that exact address begins about four milliseconds after the DNS response, and its TLS SNI is `static.licdn.com` (`zeek-dmz/conn.json` line 7, `ssl.json` line 2).
- The same SSH session appears in `zeek-core/conn.json` line 5 and `zeek-dmz/conn.json` line 1 with the same endpoint tuple and directional counters. Cisco ASA connection 1681558 opens at 13:00:05 and tears down with TCP FINs at 14:01:28. Its 3,682-second reported duration agrees with Zeek once the firewall's one-second timestamp precision is considered.
- The perimeter HTTP request on `zeek-dmz/http.json` line 1 and the web access log line 1 share client, URI, response size and status. The 16,095-byte response also appears in the Zeek file record, while the ASA build shows the private web host and its mapped public address. These are mutually compatible application, flow, and NAT views.
- The SSL and certificate records show meaningful protocol differences. DMZ TLS 1.3 sessions have no passive peer certificate references, while 610 TLS 1.2 records have one or two. The inspected two-certificate chains agree on the leaf issuer and intermediate subject, and complete SSL file lengths stay consistent per certificate fingerprint across sensors.

## Detailed Analysis

### Collection and transport

The network window is November 2, 2026, approximately 13:00–19:00 UTC. I parsed 12,230 core, 10,481 DMZ and 430 database connection rows and checked protocol references inside each sensor first. All 4,385 DNS, 5,547 HTTP and 3,668 TLS rows resolve to a `conn.json` UID with the same endpoints, and their timestamps lie within the corresponding observed connection. The files I used are logs, so there is no packet capture to use for reassembly or independent confirmation of appliance settings.

Of 6,826 core TCP rows, 5,066 are `SF`, 1,404 are `S0`, 156 are `RSTO`, 104 are `RSTR` and 44 are `REJ`. The short scan accounts for 1,237 of the core `S0` rows, which explains much of the 14:00 UTC volume spike. Hourly core counts are 1,681, 3,138, 1,770, 1,758, 2,146 and 1,737. This window provides limited evidence about an overnight baseline or weekly schedule. The apparent TCP byte-accounting shortfalls are accompanied by marked capture gaps large enough to account for them.

The core contains 2,106 TCP and UDP port-88 connections, 1,143 TCP port-389 connections, client DHCP renewals and SMB mappings. The database sensor is weighted toward the web host's MySQL traffic. Long successful SSH and RDP sessions coexist with failed connection attempts, and the database sensor has four established SSH flows. These service mixtures fit a segmented enterprise. For the broad SYN scan, both sensors report identical packet lengths on the same tuples. The per-packet variation is unusual within that brief run, although the logs cannot identify the scanner's exact packet construction or rule out intentional option variation.

### DNS and firewall aging

The DNS logs include A, AAAA, PTR, TXT and SRV records, with core `NXDOMAIN` responses for `wpad`, `wpad.meridianhcs.local` and `isatap`, among others. Core median RTT is 3.779 ms with a tail past two seconds. TTLs include common 30, 300 and 1,800 second values and a wide range of smaller residual values. These are plausible features of mixed cached answers, internal service resolution and unsuccessful lookups.

For the firewall timing comparison I joined ASA UDP teardown records to DMZ Zeek flows by the endpoints and ephemeral port, checked teardown time minus ASA duration against Zeek start within 1.25 seconds, and required ASA bytes to equal the two Zeek IP packet totals. For `10.10.3.20 → 10.10.2.10:53`, the resulting 919 flows have a 34.459 ms median Zeek on-wire duration and a 22-second median ASA lifetime. The difference between those clocks is expected for a stateful firewall. The evidence is the spread in the firewall's own duration under tightly comparable conditions. The two `pypi.org` examples each have 151 IP bytes in the firewall and one request and one response in Zeek, with Zeek durations of 25.319 and 34.373 ms (`zeek-dmz/conn.json` lines 6275 and 9114). Their firewall durations differ by 70 seconds. Policy differences or state-table pressure could explain some variation, though the scope and distribution make those weaker explanations without corroborating device events.

### HTTP, TLS and proxy byte accounting

DMZ established TCP flows crossing the local boundary include 3,138 port-443 flows and 244 port-80 flows. Core HTTP is dominated by CONNECT requests to `10.10.3.20:8080`, with successful tunnels and access denials or authentication challenges. This reconciles a large core HTTP count with the TLS-heavy perimeter. DMZ SSL rows include 2,288 TLS 1.3 and 1,011 TLS 1.2 records, plus four without a negotiated version recorded. The TLS 1.3 ciphers are modern AES-GCM and ChaCha20 suites, and TLS 1.2 includes both AEAD and some CBC.

I matched a successful downstream CONNECT to the proxy record by client, authority, second-scale timing and exact downstream payload accounting in each direction. I then required a unique same-SNI upstream TLS candidate within 1.25 seconds of the downstream start, with upstream originator bytes exactly matching `tunnel_cs_bytes`. I found 847 candidates, with the upstream SYN and TLS observation following the CONNECT in each. In the 667 pairs where both legs show `SF` and zero reported loss, 608 match on server-to-client tunneled bytes and ten have fewer upstream bytes than the tunnel reports delivering. The latter differ by 6–1,702 bytes. A separate example at 14:50:12 UTC, proxy line 1088 and DMZ connection lines 4253–4254, has the same 963 upstream client bytes on both records, but 4,157 forwarded responder bytes versus 2,770 upstream payload bytes.

This accounting would be incompatible with an ordinary single-upstream opaque relay if both captures and the labels are complete. The evidence is a strong cross-source contract gap because the proxy record supplies no explicit upstream connection ID or appliance-specific definition of those custom counters. Small gaps can arise at capture or accounting boundaries. The larger deficits exceed even the respective upstream IP totals.

### SMB companion evidence

The missing same-sensor connection for the 17:35 mapping is bounded by two endpoint FLOW rows. `WS-OHADDAD-01.meridianhcs.local/ecar.json` line 527 observes the outgoing connection at 17:35:24.430 UTC, `FILE-SRV-01.meridianhcs.local/ecar.json` line 1085 observes it inbound at 17:35:25.950 UTC, and the client process terminates at 17:35:29.396 UTC (line 528). The remaining 128 core SMB mapping rows have local connection UIDs. This specific anomaly has a reasonable selective loss explanation and contributes less than the repeated proxy and firewall findings.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `contract_gap` | Proxy and DMZ Zeek HTTP/TLS/conn | Ten of 667 high-specificity joins with complete-looking TCP accounting | Highest weight. The reported downstream tunnel can exceed the visible upstream data by more than 1 KB. |
| `distribution_texture` | ASA UDP teardown and DMZ Zeek DNS/conn | 919 same-path, one-request/one-response DNS flows | High weight. The range persists for identical query name, type and packet totals, despite subsecond DNS timing. |
| `contract_gap` | Core Zeek SMB/conn and endpoint FLOW | One of 129 SMB share mappings | Low weight. Endpoint evidence brackets the flow, while one or more export filters could account for the missing carrier row. |
| `weak_signal` | Core and DMZ Zeek conn | One burst of 1,237 probes | Low weight. TCP header length variation is rapid and broadly mixed, but possible for custom raw packets. |

## Realism Score by Category

- **Field format accuracy:** 9 — Zeek records exhibit coherent protocol tuples, history, file references and TLS certificate visibility.
- **Temporal patterns:** 7 — Application ordering is generally credible, with unusually variable state expiration for comparable DNS transactions.
- **Cross-source correlation:** 7 — Most matched flows and NAT lifecycles agree, with repeated tunnel byte deficits and a resolved endpoint tuple missing its Zeek carrier.
- **Behavioral realism:** 8 — Roles, well-known services, response codes, and the mix of sparse and bursty periods are credible within the observed hours.
- **Environmental consistency:** 8 — Directory services, proxy, public web ingress and database segregation agree across sensors. Firewall DNS aging weakens the apparent collection consistency.

## Recommendations

- If this were synthetic, derive both legs of an opaque CONNECT tunnel and the proxy counters from one directional byte ledger. Preserve visible distinctions among CONNECT control bytes, tunneled bytes, and measured capture loss. Keep the egress connection identity available for validation.
- Apply a stable, policy-scoped DNS idle timer and use matching packet or firewall evidence to account for exceptions. The same resolver path and one-query exchange should have consistent aging behavior unless a distinct cause affects it.
- Verify SMB mapping and connection UID relationships through export. When intentional capture gaps remove a carrier, make such gaps traceable in the collection metadata.
- Keep SYN option shapes consistent with the observed scanner mode or packet source. If options vary within a stream, model the packet-level cause for that behavior.
