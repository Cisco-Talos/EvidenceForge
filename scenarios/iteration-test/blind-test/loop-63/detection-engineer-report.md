# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 82  
**Synthetic-Confidence Score:** 69

## Executive Summary

The strongest indicator is a timing boundary shared by all ten Windows hosts. Across 914 matched process starts, Security Event 4688 follows Sysmon Event 1 by at least 35 ms, while the corresponding process-exit reports occur in either order. One isolated SMB correlation gap and weaker timing similarities across Linux and RDP add weight to a synthetic verdict, although the source-native fields and most tested lifecycles are credible.

## Evidence For Synthetic

- [distribution_texture] The ten Windows hosts share a process-start timing floor across both servers and workstations. Using the native `System/TimeCreated/@SystemTime` fields, Security 4688 follows its paired Sysmon 1 by 35.110–648.839 ms (median 139.357 ms) in all 914 matches. The per-host minima cluster at 35.110–43.300 ms. For example, DC-01 Sysmon record 3289099 records PID 3464 at 13:15:47.7942643 UTC and Security record 28245919 records the same creation at 13:15:47.9360844 UTC. In the equivalent 778 exit joins, 227 Security 4689 timestamps precede their Sysmon 5 timestamp. The boundary applies specifically to process creation and would create a recurring time-order bias in cross-channel detections. A shared instrumentation or export behavior could produce an event-specific ordering, so this is evidence of a repeated timing pattern.
- [contract_gap] `zeek-core/smb_mapping.json` line 112 records a successful-looking disk share mapping at 17:35:24.870695 UTC under UID `CIqj0rYutwWy4bwwBEt` and tuple `10.10.1.22:54232 → 10.10.2.20:445/TCP`. None of the three supplied `conn.json` files contains that UID or exact tuple. The FILE-SRV-01 Security records 273368–273374 and both endpoint eCAR exports corroborate that specific connection. The other 154 core mapping rows have same-sensor conn matches. This is one broken native correlation in a well-covered cohort. An exporter filter or loss of a single `conn` record remains plausible.
- [weak_signal] Two other timing distributions merit limited weight. All 14 Type 10 logons match successful Zeek RDP flows, with their Security records falling 6.821–10.195 seconds after flow open across five target hosts. The other 13 delays lie in 7.582–10.195 seconds. The uniformly short range is more notable than the successful joins, though consistent RDP clients, clock offsets, and authentication policy could produce similar behavior. Separately, the ten Linux hosts emitting CRON have just two phase schedules, and all 359 visible records occur 40.270–336.766 ms after their scheduled minute with the same sysstat job text. Shared provisioning is a credible explanation, especially because the DB host does not show that CRON cohort.

## Evidence For Real

- On FILE-SRV-01, Security records 271773–271778 show a Type 3 NTLM logon, share and target checks, handle request, exercised access, and handle close. The records retain logon ID `0xf647a28`. Events 4656, 4663, and 4658 carry handle `0x2a4c79b8`. The exercised access mask `0x2` is a subset of requested `0x12019f`. The event order and separation between requested rights and exercised rights support native audit semantics.
- The Security channel on DC-01 resets its record numbering when Event 1102 appears at 18:42:22.4253834 UTC. The clear comes from the Eventlog provider, carries a namespaced `UserData/LogFileCleared` payload, and appears at record 1 immediately after the last pre-clear Security record 28260844. The Sysmon counter continues. A collector retaining pre-clear events makes this an internally credible channel lifecycle.
- Zeek shows varied network outcomes. Core DNS contains 223 NXDOMAIN, 8 SERVFAIL and 8 REFUSED responses alongside 2,930 NOERROR rows. One validated UDP DNS request shares the expected tuple with endpoint Sysmon and WFP records. In TLS, the certificate FUID and SHA-1 join across the SSL, files and X.509 records examined. TLS 1.3 sessions in the supplied traces have no certificate-chain FUIDs, which is consistent with passive capture.
- The macOS sources preserve distinct identities and clocks. On MAC-MROSS-01, a fork and subsequent exec use the same PID and advance its audit-token PID version while retaining the actor and target distinction. A separate AppleSystemPolicy Unified Log message identifies the denied MeetingAssist launch at 15:42:09.009673 UTC. The supplied records contain no successful execution of that image over the decision window.
- The Linux mail relay includes realistic per-hop queue identity. At 13:33:51.237956 UTC, MAIL-EDGE-01 logs message ID `<1000015Z2F7Y.1001YWKPO0@meridianhcs.com>` with queue ID `760F087BD0B`. Its relay acknowledgment names the downstream queue `8F81B6C4B46`, which MAIL-CLIN-01 logs under the same message ID at 13:33:58.927406 UTC and later removes after local delivery.

## Detailed Analysis

### Scope and parsing

I parsed 17,416 Security events and 11,321 Sysmon events across ten Windows systems, 22,955 Zeek connection records across three sensors, and the 330 Endpoint Security records and five Unified Log records from two Macs. I checked Linux syslog headers across eleven hosts and used normalized eCAR records for endpoint corroboration. Times below use UTC on November 2, 2026. Windows examples cite provider-local record IDs. Line numbers in newline-delimited logs are one-based. Platform-specific checks were limited to sources that identify the relevant platform. Exact OS patch levels were unavailable in the sampled records, so release-sensitive differences in optional fields were not scored.

### Eighteen source-record checks

| Source and record | Time (UTC) | Parsed fields and result |
|---|---|---|
| DC-01 Security 4624 v2, 28245295 | 13:00:58.3546536 | Type 3, `NtLmSsp`/`NTLM`, IPv4-mapped client `::ffff:10.10.2.11:63178`, target ID `0x53b0c24`, domain SID ending in `-1003`. |
| DC-01 Security 4634 v0, 28245307 | 13:01:05.7005682 | Same target SID, ID and logon type as 28245295, 7.346 s later. |
| DC-01 Security 4688 v2, 28245919 | 13:15:47.9360844 | `NewProcessId=0xd88`, creator `ProcessId=0x91c`, image `dfsr.exe`, subject logon `0x3e7`, mandatory label `S-1-16-16384`. |
| DC-01 Sysmon 1 v5, 3289099 | 13:15:47.7942643 | Decimal PID 3464 and parent 2332 match 4688. `IntegrityLevel=System` agrees with the mandatory label. Distinct process and parent GUIDs and millisecond `UtcTime=13:15:47.793`. |
| DC-01 Security 5156 v1, 28245268 | 13:00:04.1682257 | PID 2420, inbound direction resource `%%14592`, application NT device path ending in `dns.exe`, UDP protocol 17 and correct source/server tuple. |
| DC-01 Sysmon 3 v5, 3288907 | 13:00:04.2013920 | `Initiated=false`, PID 2420, DNS resolver destination port 53 and tuple `10.10.1.31:53640 → 10.10.2.10:53`. |
| DC-01 Security 4768 v0, 28246045 | 13:17:42.3843574 | `APP-INT-01$` receives a ticket from `krbtgt`, service SID ends in `-502`, status `0x0`, encryption type `0x11`, pre-authentication type 2. |
| DC-01 Security 4769 v0, 28246046 | 13:17:42.3947632 | Realm-qualified `APP-INT-01$` requests a ticket for `DC-01$` from the same client port 36032, 10.406 ms after the TGT audit on the same DC. The same TCP tuple is visible in core conn line 568. |
| DC-01 Security 1102 v0, 1 | 18:42:22.4253834 | `Microsoft-Windows-Eventlog`, Level 4, Task 104, Opcode 0, Keywords `0x4020000000000000`, `UserData/LogFileCleared` actor `SYSTEM`/`0x3e7`. |
| `zeek-core/dns.json:1` | 13:00:03.987111 | `uid=C5jFqjcRGUGVLVPndu`, `qtype=1`, `qtype_name=A`, answer `10.10.2.20`, single TTL, RTT `0.00091`. Core conn line 1 uses the same UDP UID and endpoint tuple and reports one packet per direction. |
| `zeek-core/conn.json:4515` | 14:45:07.258888 | `uid=CfeoJyuMiJ2Z2VAvIL`, TCP/3389, `service=rdp`, state `SF`, duration 541.509764 s. DC-01 Security 4624 record 28249891 joins on source tuple and follows open by 8.389 s. |
| `zeek-core/ssl.json:1` | 13:03:18.201205 | TLS 1.2, `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, established and not resumed. Chain FUID `F3InmRYYnguvqIyrH` joins core files line 6 and X.509 line 1. |
| `zeek-core/x509.json:1` | 13:03:18.210708 | Version 3 and RSA 2048-bit key. Fingerprint `61c2ffe5557cb932e97317235c4f81b5f9b89508` matches files line 6 `sha1`, and the certificate validity interval includes observation. |
| `APP-INT-01/syslog.log:13` | 13:03:58.472758 | Version 1 syslog header with app `sshd`, PID 3379993, password accepted from `10.10.1.21:39349` for `lina.nguyen`. |
| `APP-INT-01/syslog.log:14` | 13:03:58.623744 | Same PID and user in PAM session-open after credential acceptance. Line 72 closes the session under that PID at 14:00:34.021214. |
| MAC-MROSS-01 Endpoint Security line 1 | 13:07:32.734331898 | Message version 11, event type 11 and `action_type=1`. Actor PID 1 has executable `/sbin/launchd`, child PID 29954 has PID version 2486906. |
| MAC-MROSS-01 Endpoint Security line 2 | 13:07:32.739261183 | Message version 11, event type 9 and `action_type=1`. Exec actor is PID 29954/version 2486906, target same PID/version 2486907 and image `/usr/libexec/xpcproxy`. |
| MAC-MROSS-01 Unified Log line 2 | 15:42:09.009673 | UTC offset representation, PID 0, writer `/kernel`, sender image in AppleSystemPolicy, application path and denied policy message for PID 47104. Empty subsystem and category are retained. |

### Windows correlation and timing

I joined Sysmon 1 and Security 4688 on host and numeric PID, choosing the closest start within two seconds, then confirmed image, creator PID, and subject or target logon ID. The 914 joins also agreed on mandatory integrity level. The 778 exit joins used the same host and numeric PID procedure with Sysmon 5 and Security 4689. The exit deltas span −306.295 to +630.235 ms, which provides a check against explaining the start floor as a constant whole-channel clock offset. Observed Sysmon process-GUID references agree with visible process lifecycles within the 7 ms timestamp allowance used for the check. Pre-window processes and sessions remain possible. Where a 4634 matched an in-window 4624 on local logon ID, the SID, type and ordering were consistent.

The sampled Security success events use the audit-success keyword mask and Level 0. The failed 4625 and 4771 records use the audit-failure mask. Sysmon uses the operational provider and Level 4. Windows `SystemTime` fields retain seven subsecond digits, whereas Sysmon payload `UtcTime` has milliseconds. The sample above shows why SIEM joins should account for source timestamps, decimal versus hexadecimal PIDs and distinct local identifiers. A ticket request with no observed TGT would still be compatible with ticket caching, reuse, or collection scope.

### Network and normalized endpoint observations

I checked Zeek UIDs against conn within each sensor and checked every paired DNS, HTTP and SSL tuple for address, port and protocol agreement where the fields were present. All 4,398 DNS rows, 5,447 HTTP rows and 3,589 SSL rows linked to matching conn records. I found no HTTP bodies on 1xx/204/304 responses, no HTTP bodies exceeding the matched TCP payload, and no inconsistent TLS-version/cipher pairs in the supplied values. Every observed SSL certificate-chain FUID resolved to a file and X.509 record. The TCP byte-accounting rows with apparent header shortfalls had positive reported gaps sufficient to explain them, so they were excluded from the synthetic score. The SMB orphan is interior to the collection window, with source endpoint eCAR line 536 at 17:35:24.398 UTC and Windows Security Type 3 record 273368 at 17:35:24.5913304 UTC. A missing conn record changes the outcome of a strict same-sensor SMB-to-transport join.

### macOS source semantics

On MAC-MROSS-01, Endpoint Security file records for actor PID 32785/version 2489764 include a modified close on a temporary file at 15:40:43.933743567 UTC (line 87), then a rename at 15:40:43.953903125 UTC (line 88). The distinct notification records capture separate file operations. The process records preserve actor and target audit tokens and use different payload shapes for fork, exec, exit, create, close, rename and unlink. The ES records are notifications. Treat the result wrapper as notification metadata and establish a launch decision from a source that records that decision. The five Unified messages have separately typed timestamps and writer fields, with monotonic and wall-clock deltas agreeing with the first ES clock reference on each host to approximately a microsecond under a 24 MHz conversion.

Normalized eCAR egress and ingress FLOW rows provide independent observations of SSH. For example, core Zeek UID `CNDiBLhD3OsZHjHItfV` opens from `10.10.1.42:53482` at 16:02:00.124115 UTC. MAC-MROSS-01 eCAR line 280 observes ingress at 16:02:01.617 UTC. Its Unified Log records public-key acceptance at 16:02:07.101600 UTC and eCAR line 296 records successful SSH login at 16:02:08.933 UTC. Zeek closes transport at 16:17:59.228674 UTC and eCAR line 338 logs session logout at 16:18:12.545 UTC. The source timestamps describe separate transport and application lifecycle phases.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| Distribution texture | Windows Security and Sysmon | 914 process starts across ten hosts | Largest effect. Uniform ordering and an abrupt lower edge repeat across endpoint roles and differ from the corresponding exit distribution. |
| Contract gap | Zeek SMB/core conn | One of 155 same-sensor mapping UIDs | Moderate effect. The exact session is established by endpoint evidence, while the native SMB UID fails its conn join. Individual export loss remains a credible explanation. |
| Weak signal | Windows Security with Zeek RDP, and Linux syslog CRON | 14 RDP logons and 359 CRON records across ten hosts | Small effect. Timing concentrates across several systems, with standard client and provisioning behavior offering plausible explanations. |

## Realism Score by Category

- **Field format accuracy:** 9 — Sampled Windows event fields, Zeek native fields and macOS audit-token shapes are credible and parse cleanly.
- **Temporal patterns:** 6 — Process-start timing has a shared floor across ten hosts, while exits and other source delays show broader behavior.
- **Cross-source correlation:** 8 — Windows process IDs, Zeek certificates and macOS SSH relationships are coherent, with one exact SMB transport join missing.
- **Behavioral realism:** 8 — Session, file-handle and mail-queue evidence preserve distinct lifecycle phases and credible variations.
- **Environmental consistency:** 9 — The observed Windows domain, Linux application and mail systems, and macOS workstations have source-appropriate roles and coverage.

## Recommendations

- If synthetic, use observed source-native event timing to calibrate the Security 4688 and Sysmon 1 relationship on workstations and servers. Validate the distribution on `SystemTime` and preserve timestamp precision. Remove the universal positive delay floor unless it is part of a measured collection profile.
- If synthetic, verify that Zeek SMB mapping and conn exports retain a shared UID after observation and export filtering. When exercising independent source loss, include a way to identify the affected coverage so the isolated bundle gap is interpretable.
- If synthetic, validate the RDP connect-to-logon timing distribution across different client paths and authentication conditions. Preserve the observed transport-before-logon ordering. Retain common CRON schedules where shared provisioning explains them and validate per-host execution jitter against comparable systems.
