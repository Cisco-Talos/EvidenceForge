# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 77  
**Synthetic-Confidence Score:** 64

## Executive Summary

The firewall records give comparable DNS exchanges widely different teardown lifetimes despite matching packet counts, byte totals and resolver paths. The Zeek records show coherent transport state, proxy byte accounting and endpoint authentication timing, so the verdict rests chiefly on the firewall lifetime distribution.

## Evidence For Synthetic

- [distribution_texture] In `fw-perimeter/cisco_asa.log`, 919 UDP/53 connections from `10.10.3.20` to `10.10.2.10` match a single query and reply in `zeek-dmz/conn.json`. The firewall teardown byte count equals the two Zeek IP packet totals in every match. Firewall lifetimes span 2–118 seconds with 102 distinct values. For two successful `app.powerbi.com` A lookups with the same answers and the same 72- and 116-byte IP packets, ASA IDs `1683185` and `1686073` report 116 and 7 seconds respectively. The Zeek exchanges lasted 33.625 and 33.913 milliseconds. This spread on the same resolver path is difficult to reconcile with a consistent idle timer or DNS inspection policy.
- [weak_signal] `zeek-core/smb_mapping.json` line 93 records a disk-share mapping to the `ClinicalExports` share on FILE-SRV-01 at 17:35:24.871449 UTC with UID `C4bqaKVpaYQLPkuTrz`. The UID and its tuple `10.10.1.22:59392 → 10.10.2.20:445` have no connection row in the supplied Zeek exports. The other 128 mappings have a connection in the same sensor. A flow finalized after the export or selective record loss could explain this single case, which carried little weight.

## Evidence For Real

- TCP outcomes and durations vary with the activity. In `zeek-core/conn.json`, 5,066 TCP rows report `SF` and 1,404 report `S0`, alongside resets, refusals and one-sided closes. Successful SSH connections range from subsecond connections to a session of about 3.7 hours. Many unreturned SYNs are concentrated in related bursts across multiple ports, as expected from scanning.
- Sensors show distinct service roles. Core contains 2,106 port-88 Kerberos connections and 1,143 port-389 LDAP connections. The database sensor shows 273 MySQL connections to `10.10.4.10:3306` from `10.10.3.10`, the address serving web traffic. The DMZ shows client traffic to the explicit proxy and outbound TLS to software repositories, productivity services and CDN endpoints.
- SSH acceptance follows transport establishment. For `10.10.1.31:49670 → 10.10.3.20:22`, two Zeek sensors see an established connection starting near 13:00:05.8 UTC, with proxy-side public-key acceptance at 13:00:15.802864 UTC in `PROXY-01.meridianhcs.local/syslog.log` line 2. All 36 SSH acceptance records with a matching host tuple in the comparison window fell inside at least one observed transport interval.
- Core DNS includes authoritative local responses, recursive answers, A, AAAA, PTR and SRV queries, and negative responses for names such as `wpad` and its suffix variants. TLS includes versions 1.2 and 1.3, session resumption and incomplete handshakes. Linked TLS 1.2 certificates agree with the reported chain identities and cipher authentication key types.

## Detailed Analysis

### TCP, service mix and visibility

I examined 23,141 Zeek connection rows across the core, DMZ and database sensors. The window on 2 November 2026 runs from approximately 13:00 to 19:00 UTC, which supports a within-window comparison. Core volume rises from 1,681 rows in the 13:00 hour to 3,138 in the 14:00 hour and falls to 1,770 in the 15:00 hour. The DMZ peaks in the same hour. The database sensor stays between 60 and 79 rows per hour. In the core log, the 14:40 UTC burst from `10.10.3.10` includes repeated `S0` rows against groups of destinations and the same set of five service ports. This scan-like traffic accounts for part of the peak.

TCP state summaries agree with FIN direction in every `S2` and `S3` row. I found no same-sensor TCP tuple whose visible intervals overlapped for more than 100 milliseconds, and no TCP or UDP IP byte total below the minimum implied by payload bytes and packet counts after allowing for reported capture gaps. Core and DMZ have 5,340 unambiguous same-tuple observations within one second, with the DMZ clock about 114 milliseconds earlier. I used same-sensor timestamps to test protocol ordering. The visible service distribution is sensitive to capture placement, including TCP port 514 log forwarding in core and DMZ web and proxy traffic. The six-hour capture cannot establish an overnight pattern.

### DNS and firewall state

I joined firewall build and teardown messages on ASA connection ID, then matched their opens to DMZ Zeek by ordered tuple, protocol and time. The example cohort requires a unique match within 1.25 seconds, one packet in each direction and a DNS responder on port 53. The most common ASA duration in this 919-flow cohort is 21 seconds, seen only 33 times.

| ASA connection ID | DMZ Zeek UID | Zeek start UTC | DNS wire duration | ASA duration | ASA bytes |
| --- | --- | --- | --- | --- | --- |
| 1683185 | `CRZwZHsPUdprUF3LZE` | 14:10:56.250612 | 33.625 ms | 116 s | 188 |
| 1686073 | `CF4AJECbRRMRPjSJgxS` | 15:21:12.812471 | 33.913 ms | 7 s | 188 |

The respective firewall build and teardown line pairs are 4144 and 4709, and 11715 and 11721. The `zeek-dmz/dns.json` rows have the same question, resolver, response code and answer addresses. ASA duration measures the firewall state lifetime, so a teardown long after a reply can be valid. It is the wide spread for comparable exchanges that stands out. It recurs on other resolver paths. For example, 71 single-exchange flows from `10.10.3.10` to `10.10.2.11:53` yield 42 durations over 4–114 seconds. By comparison, the same firewall export contains groups of `SYN Timeout` teardowns with a consistent 30-second duration. An atypical firewall policy or cleanup scheduler remains possible given the absence of an appliance configuration in the supplied records.

All 4,385 DNS rows join on UID and tuple to a same-sensor connection. Each transaction's start plus RTT falls within the associated connection duration to within five microseconds. Among DMZ TLS observations from the proxy, 1,517 had a visible earlier matching proxy-origin A answer whose TTL covered the TLS observation. Other matches can depend on cache entries learned earlier or outside the capture path. One IDS cross-check also fits. The UDP flow `10.10.3.20:40575 → 10.10.2.11:53` appears in DMZ and core Zeek at 13:31:13.151631 and 13:31:13.265689 UTC, and the perimeter and core Snort alerts for the DNS query follow in the same order.

### HTTP, proxy and TLS

Direct HTTP on port 80 is visible, while most port-8080 HTTP rows are CONNECT requests. CONNECT describes the proxy control leg, and port-443 TLS observations can describe a separate upstream leg. On `zeek-core/http.json` line 1, UID `CSq0sCAqB8gkLkbWLP8` shows a 200 CONNECT from `10.10.1.33:53461` to `10.10.3.20:8080` at 13:00:37.805519 UTC. The connection payload totals are 4,315 client bytes and 2,530 server bytes. The first line of `PROXY-01.meridianhcs.local/proxy_access.log` shows 443 and 238 CONNECT control bytes plus 3,872 and 2,292 tunnel bytes, respectively. Those totals reconcile in both directions. The 2,459 matched core port-8080 HTTP records agreed on status in a join using client, method, target and a one-second allowance.

All 3,668 TLS rows join to a connection by UID and tuple. TLS 1.3 dominates in the DMZ, with 2,288 observations against 1,011 TLS 1.2 observations and four without a negotiated version. The database sensor has 16 TLS 1.2 rows and one incomplete negotiation. Every referenced leaf certificate is within its observed validity period. The 591 observed adjacent certificate pairs agree by issuer and subject distinguished names and have compatible signer key types. Passive TLS 1.3 visibility is more limited because the certificate exchange is encrypted.

### Internal SMB, SSH and RDP

Core shows 444 established SMB connections, 44 successful SSH connections and 12 successful RDP connections. SMB mappings include domain-controller SYSVOL and service shares such as ClinicalExports. On `CxQhZyV63qeVw3uEu`, the core SMB read and file records agree on the FUID and 13,083-byte policy XML size. The standout unpaired mapping at 17:35 has no visible connection lifetime and may therefore be a collection effect. The mix of successful internal connections, resets, refusals and unanswered SYNs is consistent with administration and probe traffic sharing those networks.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | ASA UDP state and Zeek DNS/connection records | 919 one-query/one-reply flows on the largest resolver path, with similar behavior on adjacent paths | Primary evidence. Comparable packet timing and exact byte accounting leave an unusually broad spread in firewall state lifetimes. |
| `weak_signal` | Zeek SMB mapping and connection records | One mapping, at 17:35:24.871449 UTC | Minimal weight. Export boundaries or selective record loss could explain the absent connection. |

## Realism Score by Category

- **Field format accuracy:** 9 — Zeek TCP states, transport flags, packet accounting and certificate relationships are internally coherent.
- **Temporal patterns:** 6 — Transport and application times look plausible, while the DNS firewall lifetimes have an unusually broad spread.
- **Cross-source correlation:** 9 — Network tuples, proxy byte scopes and SSH acceptance intervals corroborate one another across sources.
- **Behavioral realism:** 8 — The logs contain infrastructure traffic, varied web sessions, administration and failed probes.
- **Environmental consistency:** 8 — The core, DMZ and database sensors show plausible service roles, with uncertainty about the firewall inspection configuration.

## Recommendations

- If this were synthetic, drive ASA UDP teardown from the configured idle or DNS inspection policy and the last observed packet. Use policy or observed cleanup behavior to account for teardown-time variation.
- If the isolated SMB mapping came from a synthetic flow that ended within the export window, check that export and filtering retain its connection UID. Allow connection summaries for long-lived sessions to fall beyond the window.
