# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 87/100  
**Synthetic-Confidence Score:** 72/100

## Executive Summary

The network records are largely coherent at the transport and application layers, including explicit proxy tunnels, DNS resolution, and firewall state. Three details favor synthetic telemetry: a corroborated SMB mapping has no connection record on its own sensor, public-key SSH authentication has a narrow multi-second timing range across several LAN hosts, and the TXT answer presentation disagrees with the recorded datagram size when read literally. A targeted export, delayed IDS logging, and client-side key prompts could explain individual findings.

## Evidence For Synthetic

- [contract_gap] `zeek-core/smb_mapping.json:95` reports a `DISK` mapping to `FILE-SRV-01`’s `ClinicalExports` share at `17:35:24.870253 UTC` on UID `CA85o9gpoNb3K428f8`. There is no corresponding row by UID or exact tuple `10.10.1.22:33957 → 10.10.2.20:445` in `zeek-core/conn.json`. Both endpoint eCAR files record the exact TCP tuple within 0.61 seconds of the mapping. This is one of 140 mapping rows and occurs more than four hours into the capture. A targeted connection-log filter or isolated logging loss could produce the same gap.
- [distribution_texture] Destination eCAR and `sshd` syslog correlate 43 accepted public-key authentications on destination host, source IP, and source port. Acceptance trails the inbound `FLOW` observation by 4.671–12.686 seconds, with a median of 9.363 seconds. Nine matched password accepts span 5.870–15.021 seconds, with a median of 10.468 seconds. For example, on `APP-INT-01`, the inbound flow from `10.10.1.35:50169` is logged at `13:02:18.746 UTC` and public-key acceptance at `13:02:23.581402 UTC`. Key prompts, slow lookups, and prior authentication attempts can delay an individual session. The absent fast tail across 43 public-key exchanges and the similarity to password timing are the evidence here.
- [schema_or_format] All 271 successful TXT replies in `zeek-core/dns.json` belong to one source and domain group. In 86, the matching one-response UDP flow has insufficient DNS payload for the literal logged TXT string plus the echoed question and a minimal compressed answer. In UID `CkoRbhL4EsEFPOAVR1v` at `17:45:06.586225 UTC`, `answers[0]` begins `TXT 20 ` and contains 20 more characters. The literal string requires at least 121 DNS payload bytes under those conditions, while the connection reports 114. Interpreting `TXT 20 ` as presentation metadata resolves the difference. This is evidence of a distinct representation for the TXT family, with a custom export remaining a plausible explanation.
- [weak_signal] The IDS timestamps for DNS query alerts show a consistent positive displacement against Zeek packet time. For 56 core and 30 perimeter alerts, exact tuples lead to a one-request, one-response UDP DNS exchange in the corresponding Zeek view. Median alert lag from Zeek query time is 249 ms at core and 237 ms at the perimeter. In `snort-core/snort_alert.log:20`, the alert time is `16:06:44.541899 UTC`, while Zeek UID `COU0k7F4cRcLGQm46Hb` starts at `16:06:44.312922 UTC` and its reply follows after 0.739 ms. Alert write time or clock offsets could explain this, so it contributes little to the score.

## Evidence For Real

- The six-hour slice has meaningful burst structure and role differences. At core, `10.10.1.41`’s 571 successful proxy flows have a median interarrival time of 1.72 seconds, with a 90th percentile of 42.54 seconds. The DB view is dominated by the web frontend’s connections to TCP/3306, with a median successful flow duration of 2.97 seconds. Long-lived SSH sessions and short web transactions coexist within the same window.
- All 4,573 DNS, 5,880 HTTP, and 3,901 TLS rows across the three sensors join on UID and exact tuple to their own sensor’s `conn.json`. Their timestamps fall inside the corresponding transport intervals. Aggregate request and response bodies for the visible plain HTTP transactions fit their respective TCP payload budgets. These checks establish protocol coherence and are compatible with either origin.
- The perimeter ASA shows protocol and policy edges visible in Zeek. Of 456 ACL denials, 453 joined by exact tuple and close timestamp to a Zeek flow. Every matched flow was `S0` with no reverse traffic. TCP teardowns distinguish `TCP FINs`, `TCP Reset-O`, `TCP Reset-I`, and `SYN Timeout`. Inbound and outbound records preserve distinct mapped and real addresses.
- DNS reflects role-appropriate behavior. Core records include 2,473 A, 299 AAAA, 293 TXT, 168 PTR, and 102 SRV queries, plus smaller MX, NS and SOA counts. The collection includes `NXDOMAIN`, `SERVFAIL` and `REFUSED`. AAAA queries sometimes receive `NOERROR` with no answers. `wpad` and `isatap` appear in bare and suffixed forms, and authoritative internal answers have consistent per-name TTLs.
- TLS record shapes distinguish full TLS 1.2 handshakes, resumption, and incomplete negotiation. The 873 TLS rows with visible certificate-chain references have those file records present. The captured leaf key types agree with their TLS 1.2 authentication cipher choices, and direct two-certificate chains agree on leaf issuer and issuer subject. Certificate omission from the passively observed TLS 1.3 handshakes is consistent with encrypted handshake messages.

## Detailed Analysis

### Transport mix and timing

The three Zeek `conn.json` files contain 12,425 core, 10,971 DMZ, and 445 DB observations. These are sensor-local counts. A connection seen by two sensors can have two UIDs. The core starts at `2026-11-02 13:00:03 UTC` and spans nearly six hours, approximately 08:00–14:00 Eastern. The data support a local business-hours assessment. Overnight patterns are outside the available window.

`SF` accounts for 10,039 core rows and 7,915 DMZ rows. `S0` accounts for 1,647 core rows and 2,500 DMZ rows. At core, 1,318 of the 1,647 `S0` rows occur during the UTC 14:00 hour, including sustained probes from `10.10.3.10` across internal targets. The same hour has fewer core `SF` records than the prior hour (1,461 versus 1,697). The connection spike therefore reflects a change in traffic mix. Across the sensors, established TCP rows with normal close show FINs from both sides, and checks for overlapping observed handshakes on an identical four-tuple found none. Cases that appeared to fall below the TCP header-plus-payload bound were consistent with their recorded `missed_bytes` allowance.

### Proxy, DNS, TLS and firewall sequence

An early tunnel provides a traceable example. In the DMZ sensor, the client leg from `10.10.2.40:40567` into `10.10.3.20:8080` starts at `13:01:42.931655 UTC` under UID `ChMufFZpDSsPEEfEB5`. The `CONNECT` request is logged at `13:01:43.015775 UTC`. The proxy’s A lookup on UID `CyGrKBKaEoyftdGVkf` completes at approximately `13:01:43.052395 UTC` with answer `151.101.73.224`. The outbound connection on UID `C1KDMD6b28H7V9cSHLT` starts at `13:01:43.065548 UTC` and the TLS log at `13:01:43.220272 UTC` shows the requested SNI.

`proxy_access.log:1` separates CONNECT control bytes (456 client and 121 server) from tunnel bytes (4,421 client and 4,070 server). The two scopes sum to the client-side Zeek TCP payloads of 4,877 and 4,191 bytes. The egress Zeek flow carries the tunnel-byte counts exactly. ASA connections `1681561` and `1681562` corroborate the two legs and the latter’s source translation. This also explains the traffic distribution. On the DMZ sensor, 2,644 of 3,085 HTTP rows are plaintext CONNECT control traffic. The other 441 are GET or POST, while `ssl.json` has 3,518 TLS observations. The access log additionally shows that inspected HTTP requests occur inside the proxy. Across all 1,628 tagged tunnel groups, each inspection row used the parent client port, fit within its tunnel’s reported interval at whole-second precision, and fit under the logged byte budget.

### DNS presentation and alerts

The analysis of `CkoRbhL4EsEFPOAVR1v` uses a 12-byte DNS header, 69 bytes for the echoed question including QTYPE and QCLASS, 12 bytes for the compressed answer header, and 28 bytes for a length-prefixed, 27-character TXT value. The reported response is 114 bytes with `resp_pkts=1` and `missed_bytes=0`. Dropping the 7-character textual prefix reduces the minimum from 121 to exactly 114. All 86 short cases in the one TXT family pass the length check if that prefix is a display wrapper. A/AAAA answer-length checks found no short datagrams under the same echoed-question assumption. The contents and timing of the suspicious DNS cluster were treated as network evidence, without attributing intent from its format alone.

The Snort comparison matches exact source and destination addresses and ports, selects the closest Zeek DNS transaction, and uses the corresponding sensor rather than comparing absolute clocks across zones. The consistent displacement can arise from a timestamp convention or collector latency. Packet capture or collector metadata would resolve the distinction.

### Internal access and endpoint corroboration

Core network traffic includes 1,986 port-88 and 1,134 port-389 connections alongside 60 DHCP observations. The core has 715 TCP/445 observations, including 453 `SF`. It has 56 TCP/3389 observations with 16 `SF`. The `SF` medians are 3.80 seconds for SMB and 1,192 seconds for RDP, separating brief file-service traffic from lasting interactive sessions. One-off or unusual service access remains plausible in this topology.

For SSH, all 54 matched destination eCAR `USER_SESSION/LOGIN` records follow their inbound flow. The 52 Syslog accepts with matching inbound eCAR flows enabled a separate estimate of authentication latency by method. Forty-six of those also join to core Zeek SSH, and all 46 accepts occur before the transport interval ends. The concrete issue is the narrow public-key latency profile. For SMB, `WS-OHADDAD-01.meridianhcs.local/ecar.json:564` records the outbound flow at `17:35:24.812 UTC` and `FILE-SRV-01.meridianhcs.local/ecar.json:1056` records the inbound view at `17:35:25.477 UTC`. Their modest timestamp difference is compatible with observer latency. The missing same-sensor Zeek connection removes the duration, TCP state, and byte counters that normally validate the mapping on that tuple.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Why it affected the score |
|---|---|---|---|
| `contract_gap` | Zeek SMB / connection / eCAR | One of 140 core mappings, corroborated by both endpoints | A mid-window, exact-tuple mapping loses the transport companion from its own sensor export. |
| `distribution_texture` | SSH transport / eCAR / Linux syslog | 43 public-key and 9 password accepts | Public-key accepts have no fast tail and track the password latency distribution across hosts. |
| `schema_or_format` | Zeek DNS / connection | 86 of 271 successful TXT replies | Reported UDP payload lengths fit the bare TXT content but fall short for the literal displayed answers under normal reply framing. |
| `weak_signal` | Snort / Zeek DNS | 86 matched query alerts across two sensors | Quarter-second lag is consistent and affects forensic timing, with logging delay or clock skew still viable. |

## Realism Score by Category

- **Field format accuracy:** 8/10 — TCP, HTTP, TLS, and certificate fields are coherent, while the TXT representation requires an undocumented interpretation.
- **Temporal patterns:** 7/10 — Bursts and protocol duration differences look credible, while public-key SSH timing is unusually constrained.
- **Cross-source correlation:** 8/10 — Proxy, DNS, TLS, and firewall flows align, with one corroborated SMB mapping missing its Zeek connection.
- **Behavioral realism:** 8/10 — Client bursts, short web exchanges, longer interactive sessions, and scan traffic vary by role and interval.
- **Environmental consistency:** 8/10 — Perimeter, core, and DB traffic profiles fit the visible topology and explain much of the source-family mix.

## Recommendations

- If this were synthetic, preserve the same-sensor `conn` record whenever an SMB analyzer record exposes that flow’s UID. Where a collection filter intentionally splits those families, expose the filter or observation scope so a missing match can be interpreted correctly.
- Model public-key and password authentication timing with separate distributions that include fast key-agent handshakes, when applicable, and slower sessions for key prompts, retries, or identity lookup delay. Maintain the verified flow-to-authentication ordering.
- Emit TXT values in the native analyzer representation and put any type or display-length metadata in distinct fields. Generate packet accounting and DNS output from the same answer data.
- Record the IDS timestamp convention and use a per-sensor time basis when producing or correlating query alerts. Distinguish packet observation time from alert write time where both are available.
