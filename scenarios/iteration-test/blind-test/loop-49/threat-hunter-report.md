# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 90  
**Synthetic-Confidence Score:** 79

## Executive Summary

The records support credible hunts across Linux, Windows, macOS, and the perimeter, including an RDP session tied to LSASS access and a separate endpoint-to-proxy archive upload. The strongest synthetic evidence is the packet distribution for a Linux TCP connect sweep and the same one-SYN pattern across unrelated sources. Both Mac endpoint exports also use the same exact wall-time-to-tick calculation with host-specific constants, a degree of uniformity consistent with generated or reconstructed timestamps.

## Evidence For Synthetic

- [distribution_texture] A single `WEB-EXT-01` Linux process (PID 3061793) performed a TCP connect sweep at 14:40 UTC. In `zeek-core/conn.json`, all 1,241 `S0` observations for the sweep have a single SYN and no retransmission. The lone SYN to the same destination can have four different IPv4 lengths across destination ports. For `10.10.2.29`, the five lengths were 60, 40, 64, 52, and 52 bytes at records 3618, 3810, 4070, 4239, and 4515. Of 254 destinations with `S0` observations, 190 exhibit more than one length. Linux TCP options, per-route policy, middleboxes, or a sanitized capture could account for individual variations. This many within-destination variations from the same connect-mode process, along with the uniform one-packet outcome, is substantially harder to explain.
- [distribution_texture] The one-SYN outcome extends to every TCP `S0` row at all three Zeek sensors. Core has 1,424, DMZ has 2,229, and DB has 6, with overlapping observations counted at each sensor. All have `orig_pkts=1` and `history=S`. For example, core record 282 shows `10.10.2.40:51874 → 10.10.3.20:5900` at 13:10:13.656443 with the same outcome, outside the large sweep. Collection that retained only first attempts could produce this pattern. The distribution still warrants weight because it spans external scanners, internal sources, and ordinary failures.
- [distribution_texture] Every version-11 Endpoint Security row on each Mac has `mach_time = floor((wall_time_ns − offset_ns) × 3 / 125)`, with a constant offset of 1792584968599319000 ns on `MAC-MROSS-01` (164/164 rows) and 1791291501625101000 ns on `MAC-MROSS-02` (185/185). The timestamps are reported with nine fractional digits. The single-tick-wide residual includes process, file, and exit observations over approximately six hours. Native clocks can have a common timebase, and export-time reconstruction remains plausible. This is evidence about timestamp construction, independent of whether the reported activity happened.
- [distribution_texture] For 5,474 uniquely matched core/DMZ connections, core timestamps are always later by 109.802–118.460 ms, with a 114.254 ms median. Core record 6 and DMZ record 2 for the same 13:00 TCP/8080 tuple differ by 117.556 ms. Core record 51 and DMZ record 21 for a UDP/53 tuple differ by 114.097 ms. The matched set spans HTTP, DNS, SSH, TLS, and unlabeled TCP/UDP connections. A common capture pipeline or stable clock bias could cause this. The narrow, consistently signed range across several kinds of traffic gives it modest weight.
- [weak_signal] The core sensor records 36 DNS names from 16 clients that use the same word, hyphen, eight-alphanumeric-character pattern under five TLDs. Examples include `sync-sod65zcy.to` at 13:09:33.927857 from `10.10.2.25` and `metrics-4rqo3nyz.top` at 13:56:08.340296 from `10.10.1.42`. The fixed width and vocabulary across client roles resemble a shared template. Consistent privacy rewriting or a centrally deployed test could explain the naming, so it received little weight.

## Evidence For Real

- The RDP source tuple spans a reset attempt and subsequent successful connection, endpoint flow, 4624 Type 10, and disconnect. After resolving the IPv4-mapped address, Windows record 130580 matches core Zeek UID `CDziNrdp4jXyr6evtIU`, source port 47311, and the normalized session logon ID `0x26fcbcb`. The session survives the transport disconnect, as Windows sessions can.
- Eight Linux servers collectively show 55 OpenSSH acceptance messages. Each maps to a successful local eCAR SSH login for the same user and source tuple, with an inbound flow. macOS adds useful independent distinctions. The two opposing Mac-to-Mac sessions authenticate with keyboard-interactive/PAM and public key respectively. Login, SSH process ownership, and the active network tuples support those distinctions.
- The archive upload has a file create/read trail, client process attribution, an inspected proxy request, two observed TCP legs, and a firewall translation and teardown. Proxy application bytes, TLS payload bytes, and firewall totals describe different layers and agree in direction and approximate scale.
- The baseline includes `svc_mgmt` bad-password and disabled-account noise, Kerberos and LDAP, DHCP, TLS inspection, and routine browsing. `WEB-EXT-01/web_access.log` repeatedly reports 93,466 bytes for the same fingerprinted JavaScript bundle when served as HTTP 200, alongside scanning traffic and dynamic pages. The cacheable asset remains consistent across clients and times.

## Detailed Analysis

### Collection and baseline

I inventoried 117 files across 29 directories. There are 23 endpoint/host groups, including 10 Windows, 11 with Linux syslog, and 2 with macOS Endpoint Security and Unified Log. The remaining six directories are three Zeek sensors, two Snort sensors, and the Cisco ASA perimeter. Proxy and web access logs live in their host directories. The common window runs approximately 13:00–19:00 UTC on November 2, 2026. Timestamps below are UTC. Host labels omit the common `.meridianhcs.local` suffix.

The logs show `10.10.1.x` workstations, `10.10.2.x` internal services, `10.10.3.x` DMZ services including the proxy and public web server, and a `10.10.4.x` database segment. There are 40,161 eCAR records, 29,237 ASA lines, 25,036 Zeek connection observations across the three sensors, 18,020 Windows Security events, 11,805 Sysmon events, 5,882 proxy rows, and 4,198 syslog lines. Zeek connections include 1,130 distinct IPs across both directions, including external clients and IPs hit in the sweep. Proxy rows contain nine named users. Endpoint principals also include machine and service accounts.

Routine systems generate useful noise. Around 16:05, Linux hosts report failed SSH passwords for `svc_mgmt` from several internal systems and Windows hosts report disabled-account failures for the same account name. Those are events in separate credential namespaces. A shared deployment or stale management credentials are plausible. Ten Linux hosts show 36 sysstat cron launches each, with recurring ten-minute intervals split between two minute phases. Consistent scheduling and packages can genuinely produce that pattern. Their other messages include role-specific mail queues, resolver degradation, package maintenance, and web firewall blocks.

### Web host to internal discovery

`WEB-EXT-01/syslog.log` records a successful root public-key login from `10.10.1.36:51906` at 14:39:36.645194, followed by PAM and logind session activation. On that host eCAR records a root discovery process at 14:39:57.602 and logs 252 outbound ICMP attempts under its PID. A separate root connect-scan process starts at 14:40:20.251. Its 1,262 eCAR-attributed TCP flows are visible over roughly 11 seconds. Core Zeek sees 1,268 TCP connections from this source to the internal range in that minute, including 15 rejects and 12 reset outcomes. Three probes to SSH servers return short responder payloads with zero originator application bytes, consistent with unsolicited SSH identification banners.

The role and successful authentication establish an observed path from workstation to web server. The subsequent process telemetry and network attempts substantiate internal discovery, with high confidence for scan behavior and limited evidence about the actor's intent. The outlier volume makes this an easy pivot, while the capture's packet geometry drives the authenticity finding. A compressed sweep is plausible. The uniform `S0` packet count and the diversity of header lengths for the same TCP connect process and destination are the specific issues.

### Windows remote session, sensitive process access, and upload

Core Zeek observes a reset from `10.10.1.99:55997` to `10.10.1.35:3389` at 16:00:31.853269. A second tuple, `10.10.1.99:47311 → 10.10.1.35:3389`, establishes at 16:01:17.384244. `LT-MRIVERA-02/ecar.json` record 169 shows the outbound flow. `WS-AJOHNSON-01/windows_event_security.xml` record 130580 shows Type 10 success for `aisha.johnson`, logon ID `0x26fcbcb`, at 16:01:25.0103383. The Zeek flow ends near 16:53:20 and Windows 4779 reports a disconnect at 16:53:19.3028983. Event 4634 reports the original session logout at 18:55:02.5313255. This distinction permits work under a disconnected but still active session.

Within that session, Security 4688 record 130769 and Sysmon 1 record 31230 identify PID 6164, `ms-index-service.exe`, spawned by the command interpreter. Sysmon identifies high integrity. Sysmon 10 record 31231 reports `GrantedAccess=0x1FFFFF` to `lsass.exe`; record 31232 reports a lower mask to `winlogon.exe`. Sysmon 8 record 31233 and the target process access records substantiate remote thread creation and a credible credential-access hypothesis. They establish process activity, with the contents of any credential material unresolved.

A later explicit-credentials event names `marcus.chen` at 18:00:45.2033067. The subsequent Type 9 event identifies `aisha.johnson` as the local identity and gives the new context `0x27eb7f0`. In this context eCAR records PowerShell creating `cache_7f3a.zip` at 18:01:38.033 (record 1253) and a separate upload client reading it at 18:25:20.790 (record 1362). The client then connects from `10.10.1.35:61811` to `10.10.3.20:8080`. Proxy records 5057–5058 pair the tunnel and inspected POST by both tunnel ID and client port. The POST reports 18,783,258 client-to-server bytes and status 200. The upstream Zeek SSL flow `C6NefT48luHgPTwa33u` reports 18,813,333 originator payload bytes to `45.33.32.30:443`. ASA records 26070 and 26075 corroborate the proxy source port and external translation. This supports an outbound archive-transfer hypothesis. Authorization and archive contents remain unverified.

### Mac and Linux identity boundaries

At 14:24 core Zeek UID `C7Ymi5A20VZeWAGaX` shows SSH from `10.10.1.41:58356` to `10.10.1.42:22`. The `MAC-MROSS-02` Unified Log identifies keyboard-interactive/PAM acceptance at 14:24:32.785824. The destination eCAR login uses the same tuple and the subsequent local shell is associated with the user. At 16:02 the relationship reverses. Core Zeek UID `CnYGCuRzGGUhGredaHH` opens from `10.10.1.42:64841` to `10.10.1.41:22`; `MAC-MROSS-01` Unified Log records public-key acceptance at 16:02:07.079572. Both Endpoint Security collections show the corresponding SSH process lineage, and both local eCAR streams distinguish an SSH transport from a session login.

At 17:30:43.701232, `DB-PROD-01/syslog.log` record 167 shows the same account name arriving from Mac `.41` using an ED25519 key with a different fingerprint from that used in the earlier reverse Mac session. Linux PAM reports local UID 2176, while the Mac Endpoint Security user context shows UID 501. Core Zeek UID `CUlkj34pZAP1fOHezMf` and DB UID `Co4MTdCi7SU0XBhxKAp` both identify the tuple. Session close and logind removal at 18:01:15.280041 and 18:01:16.345932 track the TCP close within a few seconds. Credential scope and user identity agree with a real mixed fleet.

Separately, `MAC-MROSS-01/macos_unified_log.ndjson` record 2 reports AppleSystemPolicy denying PID 47104 for `MeetingAssist.app` at 15:42:09.009673. The reviewed evidence supports the policy denial. The Endpoint Security and eCAR records provide no affirmative basis to attribute later SSH, child execution, launch-item registration, or persistence to that PID. The raw Endpoint Security and Unified Log records provide distinct kinds of evidence, with the local zsh history serving as additional context about interactive intent.

### Timing and validation limits

For the intersensor timestamp comparison I joined on the origin and response tuple, transport protocol, connection state, history, and both payload byte totals, retaining keys unique at each sensor. This deliberately avoids uncertain duplicate pairs. For the Mac test I derived an offset from integer wall-clock nanoseconds and raw tick counts, then verified the formula for every Endpoint Security row on each Mac. Shared clocks and export normalization are the main production alternatives for both results. Broader capture context would help distinguish normalization from generation.

I checked basic TCP packet budgets from zero-loss rows, HTTP body size and observation order against the same-sensor connection, and DNS question and answer shape against packet length and TTL arrays. These checks did not expose packet-budget violations in zero-loss rows or ordering violations in the HTTP sample. Rows with nonzero `missed_bytes` often have inferred payload totals that exceed the observed packet budget and were excluded from that inference. The task scope supplied a six-hour excerpt, so I treated pre-window starts and post-window endings as ordinary possibilities.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on synthetic-confidence score |
| --- | --- | --- | --- |
| `distribution_texture` | Linux eCAR and Zeek TCP | 1,241 unanswered sweep tuples in core plus other probes across three sensors | High. Both the uniform one-SYN outcome and the changing SYN length under the same connect-scan process need a collection or stack explanation. |
| `distribution_texture` | Native macOS Endpoint Security export | 349 rows across two Macs | Moderate to high. An exact constant-offset floor operation accounts for every tick timestamp, consistent with clock reconstruction or generation. |
| `distribution_texture` | Core and DMZ Zeek | 5,474 uniquely matched connection observations | Moderate. Several network behaviors share an unusually narrow intersensor timestamp offset. |
| `weak_signal` | Core Zeek DNS | 36 names from 16 clients | Low. A repeated name form can arise from privacy rewriting or shared test infrastructure. |

## Realism Score by Category

- **Field format accuracy:** 8/10 — Native Windows and macOS records preserve identity details, and network byte and tuple fields are generally coherent.
- **Temporal patterns:** 6/10 — Local session timing is plausible, with highly regular timestamp relationships across the Mac exports and the network sensors.
- **Cross-source correlation:** 9/10 — SSH, RDP, discovery, and upload pivots preserve identities, lifecycle, and network roles.
- **Behavioral realism:** 7/10 — Discovery, routine admin activity, and transfer records are persuasive, with a narrow packet-outcome distribution for failed TCP connects.
- **Environmental consistency:** 8/10 — Workstations, directory servers, proxy, web server, and database have distinguishable roles and operating-system-specific evidence.

## Recommendations

- If this were synthetic, derive SYN headers from the source stack and path for a given process. Use a mix of unanswered connection lifecycles that accounts for retransmission, local timeout, connection abort, and first-packet-only sensor coverage.
- If this were synthetic, model distinct capture clocks or document timestamp normalization. The two Mac integer conversions and the narrow Zeek sensor offset are measurable across thousands of records.
- If this were synthetic, vary background DNS query shapes by actor or application and preserve the DNS label structure through any privacy transformation.
