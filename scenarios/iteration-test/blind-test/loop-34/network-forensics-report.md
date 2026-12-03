# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic
**Verdict Confidence:** 89
**Synthetic-Confidence Score:** 72

## Executive Summary

The network records reproduce a segmented enterprise convincingly, including proxy DNS resolution, TLS negotiation, firewall decisions, and administrative traffic. The strongest exceptions are three short TCP/22 flows whose servers report the connection after the recorded transport end, tightly clustered authentication delays across two remote-access protocols, and repeated proxy byte-count artifacts across software downloads.

## Evidence For Synthetic

- [contract_gap] Three same-tuple SSH pairs put the server's `Connection from` message 1.103–3.059 seconds after the Zeek `SF` transport end. In the clearest example, `zeek-core/conn.json` UID `CLPYBqiEw2GVQcDMa` ends at 17:32:09.771436 UTC, while `LOG-MON-01/syslog.log` reports the incoming connection at 17:32:12.352184 UTC. The same flow carries one client byte and four server bytes with `missed_bytes=0`, enough for a raw TCP probe but too short for a complete SSH identification line. The byte counts make the observed `service=ssh` label questionable for a protocol-confirming Zeek analyzer.
- [distribution_texture] All 36 successful internal SSH accepts linked to core TCP/22 connection starts by client address and port arrive 5.92–13.22 seconds later, with a median of 9.83 seconds. All 30 public-key accepts exceed five seconds across several hosts and clients. Eight Windows Type 10 logons linked to exact-port RDP flows likewise all occur 7.12–8.86 seconds after arrival. The scarcity of fast accepts and the concentration across operating systems and authentication methods suggest shared timing assumptions.
- [distribution_texture] All ten plain HTTP forwarded responses over 1 MB in `PROXY-01/proxy_access.log` report exactly 50 bytes more for `wire_sc_bytes` than for the response body. The responses span two clients and four vendor origins. At 13:04:41 UTC, one download reports a 144,321,823-byte body and 144,321,873 proxy wire bytes, while its single Zeek transaction on UID `Cl1Qf2Huz5mgJfUPCb` has 144,322,015 responder TCP payload bytes. The repeated 50-byte allowance is the signal. A proxy-specific accounting convention could explain the difference from Zeek on an individual transfer.
- [contract_gap] `zeek-core/smb_mapping.json` records mounted share `ClinicalExports` on UID `C4bqaKVpaYQLPkuTrz` at 17:35:24.871449 UTC, with no corresponding connection UID or tuple in any Zeek connection file. Both endpoints record the exact TCP tuple `10.10.1.22:59392 → 10.10.2.20:445`, and the client process terminates at 17:35:29.396 UTC, around 84 minutes before the collection ends. This is a specific missing connection companion for a positively observed mapping with bounded client activity. A selective connection export could also explain the isolated gap.

## Evidence For Real

- The sensor populations track their roles. `zeek-core/conn.json` has 2,106 port 88 and 1,143 port 389 records, while `zeek-db/conn.json` has 273 MySQL-labeled port 3306 records among 430 connections. The database sensor includes resets, rejects and partial closes alongside successes, and established MySQL sessions span 60 ms to 29.4 s.
- The DMZ sensor separates the proxy's client and origin legs. At 13:01:06.052641 UTC, `10.10.1.42:61477` requests a CONNECT for `static.licdn.com`. The proxy receives a DNS response by 13:01:06.136477 containing `13.107.45.51`, opens TCP/443 to that address 4.025 ms later, and records established TLS 1.3 on UID `CdBarDHJeoQ6OfAIqR`.
- One inbound HTTPS portal connection, UID `CuidNuFEJtF2z6i6MRW`, reports the RSA-authenticated TLS 1.2 cipher `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`. Its X.509 leaf uses an RSA key and its issuer matches the linked intermediate's subject. Across the export, X.509 fingerprints agree with repeated certificate fields and all linked certificates are within their logged validity periods at the corresponding TLS timestamp.
- Firewall and IDS can be reconciled by tuple and capture time. Of 530 ASA denials, 524 matched a Zeek tuple within three seconds, all `S0`. All 130 TCP/UDP Snort alerts matched a sensor tuple within ten seconds. The 15 ICMP alerts matched by address pair and time, and the DNS suffix in each checked, parseable DNS alert label agreed with the joined DNS query.
- Normal traffic remains bursty after the 14:39–14:40 scan is set aside. Core minutes show a median of 27 starts, with a 90th percentile of 50. At 16:53 the core measures 53 port 8080 starts and 20 port 53 starts among 81 connections as two client hosts become active. Most minutes remain well below this peak.

## Detailed Analysis

### Connection states and session lifecycle

I checked all 23,141 Zeek connection records across core, DMZ and database sensors. The core has 5,066 TCP `SF`, 1,404 TCP `S0`, 156 `RSTO`, 104 `RSTR`, and 44 `REJ` rows. At 14:40 the large core burst consists primarily of 1,237 `S0` flows from `10.10.3.10` across five destination ports. Other sessions show varied persistence, including core TCP/445 success durations of 0.113–119.130 seconds and TCP/3389 success durations of 0.850–3,405.383 seconds. I found no overlapping `SF` intervals for the same TCP endpoint tuple within a sensor. Complete IPv4 TCP directions with no sign of a payload gap or retransmission satisfy the expected header-size bounds and four-byte alignment.

Matching the SSH pre-authentication samples by exact four-tuple gives the following rendered order. Zeek end is the connection start `ts` plus `duration`.

| Server | Core Zeek UID | Transport end UTC | Server `Connection from` UTC | Difference |
|---|---|---|---|---:|
| MAIL-CLIN-01 | `C1vlisOlZ2dsCGhE9s` | 17:22:26.614523 | 17:22:27.717699 | 1.103 s |
| LT-MRIVERA-02 | `C5m7ZJxUW1HW7tIwc1` | 17:32:01.039506 | 17:32:04.098797 | 3.059 s |
| LOG-MON-01 | `CLPYBqiEw2GVQcDMa` | 17:32:09.771436 | 17:32:12.352184 | 2.581 s |

Host clock offsets, delayed logging and delayed application socket handling can affect the apparent order. Multiple targets and both TCP FINs on each flow make the discrepancy worth scoring as a contract gap. Full-duration sessions reproduce the expected order. For instance, the core observed `C4beGkgwFA4cdblaSo` open at 13:00:05.862529 for `10.10.1.31:49670 → 10.10.3.20:22`. The server accepted its public key at 13:00:15.802864 and opened the PAM session at 13:00:15.855117. On RDP, the `DC-02` Security 4624 Type 10 record for source port 65362 at 14:45:49.2659817 joins UID `C1Zx9AtEqgF4mq3hOBl`, which opened at 14:45:40.410140. I compared transport opens to accepted auth records across clients and targets and excluded seven SSH accepts lacking an in-window connection join from these latency statistics.

### DNS, web and encryption

All 4,385 DNS, 5,547 HTTP and 3,668 TLS records joined to the same-sensor connection by UID and had identical endpoint tuples. The core has successful A, AAAA, PTR, SRV, NS, MX, SOA and TXT responses, and observed NXDOMAIN, SERVFAIL and REFUSED. A core DNS RTT median of 3.779 ms compares with 27.823 ms in the DMZ. The core's failed lookups include `wpad.meridianhcs.local`, `isatap.meridianhcs.local`, and concatenated search-suffix names. DHCP records include repeated REQUEST/ACK renewals with stable address/MAC associations across lease lengths of 3,600, 7,200 and 14,400 seconds.

The 2,614 core HTTP rows include 2,405 proxy CONNECTs. The DMZ has 2,450 CONNECTs and 3,303 TLS records, with 2,288 TLS 1.3 and 1,011 TLS 1.2. Many outbound flows are proxy-mediated, while SaaS, software updates, CDN and inbound web sessions contribute distinct traffic. Comparing TLS to HTTP row totals without accounting for client tunnels would overstate cleartext browsing. Fifty-three unique, close-time matches on method, normalized URI, status and body sizes between the DMZ proxy's plain HTTP legs all put the client's request before the outbound HTTP request. The proxy's unusually flat byte allowance is confined to the large-forward class. Other proxy HTTP rows have varied wire-minus-body overhead, and the ten large-body transactions have diverse origins and sizes.

### Collection boundaries

The dataset covers 13:00–19:00 UTC on November 2, 2026. The sample shows variation during the observed period and gives no overnight or weekend comparison. Overlapping captures have stable relative timestamp offsets and differences consistent with sensor-specific loss. On `10.10.1.41:63094 → 10.10.3.10:443`, core `CtrChVoC3BoolevGvA` reports 131 missed bytes, with 13 fewer origin bytes and 118 fewer response bytes than DMZ `CpTnaFCtWjQCzd8VHS`. I used same-sensor times for DNS and HTTP ordering and endpoint records for the SSH, SMB and RDP comparisons. A lease associates `10.10.1.41` with a Mac, while the related proxy and Zeek records describe what the network saw.

## Synthetic Indicator Summary

| Category | Affected sources | Scope | Effect on score |
|---|---|---|---|
| `contract_gap` | Zeek conn, Linux sshd | Three short, exact-tuple TCP/22 joins on separate targets | Largest impact. Reported transport ends precede the host connection reports, with one flow too short for a complete SSH identification line. |
| `distribution_texture` | Zeek conn, Linux sshd, Windows Security | 36 SSH accepts and eight RDP logons | Moderate impact. Cross-host authentication delays show almost no fast tail. |
| `distribution_texture` | Proxy access, Zeek HTTP and conn | Ten large plain HTTP forwards across four origins | Moderate impact. Exactly 50 additional wire bytes are reported despite variable payload and TCP response overhead. |
| `contract_gap` | Zeek SMB mapping and conn, eCAR | One bounded SMB client activity | Small impact. The mapping UID and endpoint tuple lack a matching connection companion. |

## Realism Score by Category

- **Field format accuracy:** 8 — Connection counters and TLS fields largely fit their record semantics, with one questionable SSH application label.
- **Temporal patterns:** 6 — Traffic bursts vary, while SSH and RDP authentication delays cluster across hosts.
- **Cross-source correlation:** 7 — DNS, web, TLS, firewall and endpoint joins work, with short SSH timing and isolated SMB reference gaps.
- **Behavioral realism:** 8 — Segmented infrastructure, proxy use, background failures and remote administrative sessions are recognizable.
- **Environmental consistency:** 9 — Sensor roles and endpoint service placement generally agree, including database, directory and proxy traffic.

## Recommendations

- If synthetic, derive short SSH probe labels, server accept and close times, and TCP intervals from one observed session timeline. Preserve explicit source timestamp semantics and confirm the minimum protocol bytes before assigning an application label.
- If synthetic, vary delays from TCP open to authenticated SSH and RDP by client behavior, host load and authentication method. Include fast public-key accepts where the environment supports them.
- If synthetic, calculate forwarded response wire sizes from actual per-transaction headers and framing, or document the accounting convention used for `wire_sc_bytes`.
- If synthetic, keep short, completed SMB mapping exports paired with their same-sensor connection rows when that capture covers the transport. Preserve the source-specific reason when the connection lies outside collection.
