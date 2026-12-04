# Network Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 77  
**Synthetic-Confidence Score:** 67

## Executive Summary

The network records look likely synthetic because routine database traffic has unusually smooth and tightly bounded byte distributions, and an in-window Zeek SMB mapping lacks its own connection record despite corroboration from both endpoints. The DNS cache behavior, proxy byte accounting, TLS certificate references, and remote-session chronology are credible enough to leave room for a sanitized production capture with export loss and workload-specific limits.

## Evidence For Synthetic

- [distribution_texture] The 213 successful MySQL connections in `zeek-db/conn.json` all run from `10.10.3.10` to `10.10.4.10:3306`. Every client byte count is between 205 and 4,998 and every server byte count is between 673 and 49,305. The server volumes occupy all ten 5,000-byte bands below 50,000, with 15 to 30 connections in each band. The smooth spread across a narrow, sharply bounded range, combined with the absence of a successful connection lasting 30 seconds or longer, looks more like sampled flow parameters than the volume and lifetime mix of this specific workload.
- [contract_gap] At 17:35:24.869988 UTC, `zeek-core/smb_mapping.json` records UID `CH1uAilziFlk4yms7` for `10.10.1.22:56754 → 10.10.2.20:445` and share `ClinicalExports`. The UID and tuple are both absent from the captured Zeek connection files. The source and destination eCAR records carry the tuple, and FILE-SRV-01 Security records 273433 and 273434 carry the source port and share within 0.3 seconds of the mapping. This is one missing companion out of 141 core SMB mapping rows, consistent with an isolated export or observation defect as well as an incomplete simulation.
- [environment_or_collection_plausibility] Core TCP/514 traffic looks unusually short-lived for ongoing forwarding. All 77 `SF` TCP/514 rows last between 0.113 and 5.341 seconds, with a median of 2.276 seconds. eCAR attributes different short connections to the same long-running forwarding process on APP-INT-01. A collector or sender with short-lived batch connections could produce this pattern, so it carries less weight than the MySQL distribution.
- [weak_signal] Seven of the eight clients in `zeek-core/dhcp.json` have their first visible renewal by 13:08:10.565 UTC, although the leases span one, two, and four hours. Every observed exchange is a unicast REQUEST/ACK, and later renewals cluster near each client's expected half-lease interval. The visible onset is unusually concentrated for clients with independent phases. Earlier shared provisioning, a collection schedule, or a prior network event could explain it.

## Evidence For Real

- The network roles and vantage points agree. The core sees Windows-domain traffic and named SMB shares. The DMZ sees web and proxy activity, internet-originated probes, and proxy egress. The DB sensor is dominated by traffic to TCP/3306. For ASA connection 1681558, the firewall records an inbound SYN timeout mapped to `10.10.3.10:443`, and DMZ Zeek UID `CllEUWun91aCxqWBCq` records one originator packet and no responder packets.
- DNS shows credible cache behavior. In `zeek-core/dns.json`, the same proxy and resolver exchange `ctldl.windowsupdate.com` answers at 16:39:50.213667 UTC and 17:06:04.538632 UTC, retaining the same two A records. The TTLs fall from 2,389 to 815 seconds across roughly 1,574 seconds, consistent with cache aging. Core also shows empty AAAA answers, reverse lookups and failed WPAD/ISATAP lookups.
- Proxy accounting survives an exact match by client source port. At 16:15:44 UTC, proxy tunnel `PT-4ee3a493113855cd` reports 346 request control bytes plus 5,129 tunnel bytes, and 208 response control bytes plus 446,702 tunnel bytes. Core Zeek UID `CE1boCPcq9xxQLZBGmH` for client port 43194 records precisely 5,475 originator and 446,910 responder payload bytes. DMZ Zeek UID `CJIrcsdsHbownGKpbxM` reports the same directional totals.
- Remote access events preserve transport, alert and endpoint ordering. For the SSH tuple `10.10.3.10:60009 → 10.10.2.30:22`, DMZ transport opens at 15:14:58.723422 UTC, the perimeter IDS alerts at 15:14:59.030925, and APP-INT-01 accepts authentication at 15:15:10.233106. The transport ends shortly before the endpoint closes the session, and the endpoint eCAR LOGIN and LOGOUT share a session object.

## Detailed Analysis

### Scope, transport and timing

I examined six hours on 2 November 2026, using UTC for comparisons. The three Zeek connection files contain 23,090 rows across the core, DMZ and DB sensors. Counts are observations at each sensor, so a physical connection can contribute rows to multiple files. I joined protocol rows to transport by UID within each sensor and compared sensors and endpoints by protocol, IPs, ports and time.

| Sensor | Connection rows | TCP SF | TCP S0 | TCP REJ | TCP RSTO | TCP RSTR |
|---|---:|---:|---:|---:|---:|---:|
| Core | 12,364 | 5,181 | 1,411 | 55 | 171 | 117 |
| DMZ | 10,306 | 6,166 | 2,262 | 40 | 116 | 77 |
| DB | 420 | 265 | 7 | 10 | 35 | 24 |

The transport has useful variation. Most unanswered TCP attempts contain a single observed SYN, while productive SSH and RDP sessions run for tens of minutes or longer. Core connection starts rise from 1,639 in the 13:00 hour to 3,192 in the 14:00 hour, then fall to 1,758 in the 15:00 hour. The window supports burst analysis but cannot establish overnight behavior. Core and DMZ connection timestamps also exhibit a consistent relative offset. In 5,396 unambiguous same-tuple pairs less than three seconds apart, core timestamps were 110.3–118.6 ms later. The offset and differing application timestamp semantics matter for subsecond cross-source comparisons.

### DNS, HTTP and TLS

All 4,559 DNS rows, 5,522 HTTP rows and 3,725 TLS rows resolved to local connection UIDs with matching tuples and application timestamps inside the recorded connection interval. I checked directional HTTP body totals against connection payload totals. I also cross-checked certificate FUID references, chain issuer/subject linking, leaf validity intervals and SNI against certificate names when both were supplied.

The core's 3,292 DNS rows include 2,443 A, 301 AAAA, 153 PTR and 101 SRV queries, plus less common record types. The median response time is 4.339 ms and the 99th percentile is approximately 1.267 s. The 278 TXT queries all come from `10.10.2.30`, with 277 under one namespace. I treated that cluster as activity specific to one host and namespace when judging baseline DNS diversity. A later DNS exchange can reflect refresh of an earlier cached answer and is insufficient to establish inverted connection order.

Core and DMZ HTTP totals are dominated by explicit proxy CONNECTs on 8080. The DMZ has 2,440 such HTTP records and 3,216 TLS observations across its visible paths. The TLS counts include 2,109 TLS 1.3 and 1,107 TLS 1.2 observations. The TLS 1.2 and 1.3 cipher names match their protocol versions, and the TLS 1.3 records omit certificates that a passive sensor would not ordinarily see. The exact-port joins are important because different connections from the same client can reach the same CONNECT target within one second. The captured HTTP and TLS counts describe the sensor paths and cannot establish an organization-wide plaintext fraction.

### Infrastructure and lateral traffic

Core observed 1,995 Kerberos-classified port 88 rows, 1,161 LDAP-classified port 389 rows and 60 DHCP exchanges. SMB traces include SYSVOL, NETLOGON and named file-service shares. Successful RDP rows include `10.10.1.35:55224 → 10.10.2.20:3389` at 15:55:33.429485 UTC, UID `Cwa6Q6wPETVr9Idwzx`, lasting about 43 minutes. FILE-SRV-01 eCAR records a matching login at 15:55:42.063 UTC. This is a separate supported example of successful remote access amid routine management and unanswered probing.

The port 514 flows give a second view of the baseline. Two APP-INT-01 flows to `10.10.2.40` last 2.534 seconds at 13:01:10.314359 UTC and 3.141 seconds at 13:05:23.143694 UTC. The APP-INT-01 eCAR FLOW rows on source ports 37659 and 48774 have the same process identity and PID 36007 for `rsyslogd`. That evidence makes recurring reconnects worth investigating while leaving sender- or collector-side batching as a plausible explanation.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | Zeek DB transport | 213 successful MySQL flows in one application-to-DB pair | Largest effect. The payload histogram looks unusually flat, with sharp count bounds and uniformly short sessions. |
| `contract_gap` | Zeek core SMB and eCAR / Windows Security | One mapping at 17:35:24.869988 UTC | Moderate effect. Endpoint evidence confirms the missing transport’s exact tuple and in-window activity. |
| `environment_or_collection_plausibility` | Zeek core TCP syslog and eCAR | 77 successful TCP/514 flows across several hosts | Modest effect. Short connection lifetimes repeat on an ongoing forwarding path. |
| `weak_signal` | Zeek core DHCP | Seven of eight clients first renew within about eight minutes | Small effect. Renewal onset is concentrated across different lease lengths, with plausible shared causes. |

## Realism Score by Category

- **Field format accuracy:** 9 — Transport, DNS, TLS and proxy fields held up under accounting and reference checks.
- **Temporal patterns:** 8 — Bursts, caching and remote timing look credible, with some service lifetimes and DHCP onset unusually concentrated.
- **Cross-source correlation:** 8 — Exact proxy, firewall and endpoint associations work well, with an isolated in-window SMB connection gap.
- **Behavioral realism:** 7 — Remote access and role-specific traffic are credible, while the database byte distribution and forwarding lifetimes are stylized.
- **Environmental consistency:** 8 — The observed network roles and vantage points fit an enterprise deployment, with some uncertain collection and forwarding details.

## Recommendations

- If synthetic, derive MySQL payload sizes and lifetimes from a mix of login, health check, small and large query, and connection reuse behavior for the observed application pair.
- If synthetic, keep an in-window SMB mapping and its transport UID together through export, or preserve an explicit reason the connection record was unavailable.
- If synthetic, model TCP syslog using the forwarding policy of each sender and collector, including persistent connections and batching where applicable.
- If synthetic, give DHCP clients independent renewal phases before the visible window unless the network records support a shared provisioning or restart event.
