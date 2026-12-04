# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 90  
**Synthetic-Confidence Score:** 78

## Executive Summary

The records are sufficiently faithful for most Windows, Zeek, Linux and macOS detection joins. The strongest evidence for synthetic construction is a recurring payload mismatch on both sides of successful CONNECT tunnels and an exact, shared conversion between native-format macOS monotonic counters and exported wall timestamps. Smaller anomalies in exit-status diversity, Linux scheduling texture and one SMB connection join reinforce that assessment.

## Evidence For Synthetic

- [contract_gap] At 14:19:00 UTC, `PROXY-01/proxy_access.log` gives `tunnel_sc_bytes=4438` for `calendar.google.com:443`. The matching `zeek-dmz/conn.json` client leg `CyC9vw7QoiDW93vxGY` reports 4,652 response payload bytes, equal to the tunnel plus 214 CONNECT-control bytes. Its matching egress leg `C5FN5ADISgsRJmX8zr` has only 3,129 response payload bytes. Both legs report `SF` and `missed_bytes=0`, and the outbound tunnel payload agrees at 4,002 bytes. Among 663 uniquely paired clean captures, 50 have a response discrepancy and 10 show more downstream tunnel payload than the observed upstream TLS leg supplied. A documented proxy accounting convention, an alternate upstream path or a join error could explain individual cases. A bidirectional payload-conservation test for the visible transparent-tunnel interpretation would fail repeatedly.
- [distribution_texture] On both Macs, all 349 Endpoint Security messages and all five Unified Log messages have counters on a 24-tick grid. For each host, subtracting one record's wall timestamp and Mach counter yields exactly 24 counter ticks per elapsed wall-clock microsecond for every record in both files. The nominal 24 MHz frequency is plausible for ARM64. The exact sub-microsecond quantization and shared affine mapping over almost six hours suggest a common clock reconstruction. An export that deliberately reconstructs both fields could produce this signature and remain compatible with real underlying telemetry.
- [distribution_texture] Every one of the 874 Security 4689 records across ten Windows hosts has process exit `Status=0x0`. The sample covers 71 executable basenames, including 25 PowerShell, 15 OpenSSH, 15 Remote Desktop client and 13 command-shell exits. For example, `DC-01` records `28248108` and `28256230` show zero for PowerShell and the command shell. High clean-exit rates are plausible. A single exit value across this variety and volume suppresses the outcome variation a SIEM would ordinarily process. A successful-exit selection could also explain it.
- [distribution_texture] Ten Linux hosts each show exactly 36 `CRON` records, all from the same sysstat job, on one of two phases spaced one minute apart. The phases are stable over six hours and all logged starts are 40–354 ms past the minute. For example, the application server starts at 13:05:00.304063 UTC and the public web server at 13:06:00.151356 UTC. Package defaults and centrally managed schedules explain the command and periodicity. The combined uniformity of observed command mix, start offset range and completion of every slot across application, edge, monitoring and workstation roles is a weaker indicator.
- [contract_gap] `zeek-core/smb_mapping.json` UID `CbzVU59iXyCLqX9sC1d` maps `10.10.1.22:59391 → 10.10.2.20:445` at 17:35:24.870808 UTC, but no supplied Zeek `conn.json` has that UID or tuple. The same tuple is independently corroborated by FILE-SRV-01 Security 4624, 5140 and 5145 and by both endpoint eCAR FLOW views. This single gap affects session reconstruction. An isolated export omission or connection close outside the interval remains plausible.

## Evidence For Real

- Security and Sysmon use provider-specific event shapes with realistic build differences. Sysmon 1 conhost records on DC-01, FILE-SRV-01, WS-AJOHNSON-01 and WS-MCHEN-01 show versions `10.0.20348.1`, `10.0.17763.1`, `10.0.19041.1` and `10.0.22621.1`, respectively. Among 731 Sysmon 10 records with 179 distinct `CallTrace` strings, no exact trace was shared by hosts from different conhost build groups.
- Windows records distinguish filtered record-number gaps from a channel clear. DC-01 Security 1102 carries the Eventlog provider and namespaced `UserData/LogFileCleared` payload for SYSTEM at 18:42:26.1488535 UTC. The channel's record ID goes from `28261221` to `1` at that event and then rises again. This preserves a consequence detection rules can use.
- Source-specific timing and fields agree in representative host and network joins. A Windows WFP permit and a Sysmon network event identify the same DNS listener PID and tuple on DC-01. A remote SSH connection to APP-INT-01 opens before accepted authentication, PAM session open and logind registration. The reverse-direction Mac SSH sessions also distinguish the actual authentication methods.
- On MAC-MROSS-01, the file observer distinguishes create, modified close, unlink, and rename to a new versus an existing destination. The 15:40 temporary-file replacement and 17:53 replacement preserve this distinction. Similarly, the ES fork and exec messages preserve PID across image replacement while changing PID version. The normalized process stream retains its process object identity and describes the execution transition explicitly.

## Detailed Analysis

All timestamps below are UTC on 2026-11-02. Endpoint paths use short hostnames for readability. I parsed the Security and Sysmon XML on all ten Windows hosts, 40,161 eCAR JSON records, 25,036 Zeek connection records and 16,171 protocol records with singular UIDs, and all 354 ES and Unified Log messages. I also parsed Linux syslog headers and sampled firewall, proxy, IDS and web-access records. I treated the XML document wrapper and the eCAR object schema as export conventions and tested native event fields inside those conventions. The six-hour window limits conclusions about boot state, retention, patch level and late closures.

| Source and representative records | Detection check |
|---|---|
| DC-01 Security 4624 `28245423` at 13:04:37.9674442 and 4634 `28245442` at 13:05:00.7833857 | Version 2 successful network logon, audit-success keywords `0x8020000000000000`, mapped IPv4 address `::ffff:10.10.2.20`, and Type 3 match account `FILE-SRV-01$` and LUID `0x53b859e` through logoff. |
| WS-MCHEN-01 Security 4624 `948825`, `949085`, `949529` and 4634 `949717` | LUID `0x6ce84e9` begins with Type 2 at 13:34:55, is recorded again with Type 7 at two unlocks, and closes as Type 2 at 17:48:35. A join keyed only to the latest 4624 would misclassify this legitimate unlock pattern. |
| DC-02 Security 4768 `25377707` and 4769 `25377708` at 13:08:14 | Same account `WS-OHADDAD-01$` and client IP `::ffff:10.10.1.22`. A successful `krbtgt` request precedes the service ticket for `DC-02$` by 418 microseconds. Both record `0x12` encryption. Other service tickets may use a previously obtained TGT. |
| DC-01 Security 5156 `28245276` and Sysmon 3 `3288910` near 13:00:10.8 | WFP `ProcessID=2420`, UDP `Protocol=17`, `%%14592` and a device path for DNS align with Sysmon's decimal PID, native image path, `Protocol=udp`, `Initiated=false` and source/destination tuple. Security and Sysmon capitalization is source-specific. |
| DC-01 Security 4688 `28245268` and Sysmon 1 `3288907` at 13:00:03 | New process ID `0xcdc` equals Sysmon PID 3292 and parent ID `0x8cc` equals Sysmon parent PID 2252. Images agree as conhost and csrss. Sysmon adds the separate process GUID and hash list. Across all hosts, I saw zero visible duplicate create or terminate records per Sysmon ProcessGuid and zero same-GUID references in the selected Sysmon events clearly outside visible process bounds. |
| FILE-SRV-01 Security 5145 `271807`, 4656 `271808` and 4658 `271809` at 13:05:48 | The network share-relative path and Windows object path resolve to the same file. The local handle `0x2a183e9d` and subject LUID `0xf6524fc` connect handle request and close in order. |
| WS-AJOHNSON-01 Security 4624 `130580` and `zeek-core/conn.json` UID `CDziNrdp4jXyr6evtIU` | TCP/3389 from `10.10.1.99:47311` opens at 16:01:17.384244 UTC. The Type 10 success with matching mapped client IP and source port follows at 16:01:25.0103383. |
| `zeek-core/dns.json` and `conn.json` UID `CEsv18DVnnZj8OBsumh` | The same UDP/53 tuple and start timestamp carry the SRV query and a 5.734 ms connection duration equal to DNS RTT. DNS field checks covered DNS rcode names, numeric types, answer/TTL cardinality and missing answers. |
| `zeek-core/ssl.json` UID `CBRMWleEDfW6Vv4jCt`, `files.json` FUID `FCYCs7Wh1Jz2GFIMBz` and its X.509 row | An established TLS 1.2 session links the leaf certificate via the FUID. The file SHA-1 and certificate fingerprint both equal `43e521283ed308a7fc18a4c720c60dcd300ce161`. Across all three sensors, leaf issuer chains, applicable cipher/key types, certificate names and leaf validity intervals passed the checks on available linked records. |
| APP-INT-01 `syslog.log` and Zeek UID `C9hm8QQF0W4mJUGmYhp` | SSH opens at 15:01:32.155939 and sshd accepts the matching source tuple at 15:01:40.910373. The same sshd PID 3409226 records PAM open at 15:01:41.026031, followed by new logind session 187. |
| MAC-MROSS-01 ES sequences 16, 17 and 18 at 13:07:32 and its eCAR PROCESS records for PID 29954 | The fork child starts as launchd, then exec targets xpcproxy and Terminal. PID versions advance `2486919 → 2486920 → 2486921`. The normalized object `4bc2066d-79c4-4026-a9eb-c503b207bb62` stays stable across the image changes. |
| MAC-MROSS-02 Unified Log at 14:24:32.785824, its ES sequences 67 and 76, and Zeek UID `C7Ymi5A20VZeWAGaX` | TCP from `10.10.1.41:58356` opens at 14:24:26.771185. PID 224 becomes sshd-session before its keyboard-interactive/PAM acceptance message. A distinct child execs zsh afterward. MAC-MROSS-01's reverse connection uses a public-key message from its own sshd-session process. |
| MAC-MROSS-01 Unified Log at 15:42:09.009673 | Kernel PID 0 and the AppleSystemPolicy sender report policy blocking process 47104. I found no same-PID successful execution observation for that path. This message establishes the policy report only. ES `action_type=1` records elsewhere are notifications and cannot be treated as authorization decisions. |
| WEB-EXT-01 kernel, ASA connection `1681558` and DMZ Zeek UID `CCmcfMCDz7kJtIpbt4` around 13:00:07 | Perimeter flow creation for `185.220.233.25:35968` and an endpoint UFW block agree with a single 52-byte SYN and no DMZ Zeek reply. Firewall permit and endpoint drop describe different observation points. |

I tested Zeek protocol joins within each sensor. Of 16,171 singular UID rows, 16,170 joined to a connection with the same four-tuple. The one unmatched row is the SMB example. Among matched protocol events, none were more than one millisecond outside a recorded connection interval when checking available duration, and no HTTP body length exceeded matching directional transport payload on a connection with zero reported missed bytes. This supports normal parser and correlation behavior while leaving the distinct proxy relay discrepancy visible.

I paired proxy rows only when the client IP and CONNECT hostname resolved to a single DMZ HTTP record within 1.1 seconds, both local Zeek byte totals exactly matched the proxy's control-plus-tunnel values, and exactly one established proxy-origin TLS record on port 443 matched SNI, opening proximity and client-to-server tunnel payload. I retained 839 pairs. Of the 663 where both DMZ connection legs reported zero missed bytes, 613 matched response bytes, 40 had extra upstream bytes and 10 had fewer upstream bytes. Extra upstream bytes could remain undelivered during shutdown. The opposite direction is harder to reconcile with a transparent tunnel and matters for transfer-size detections. The join uses observable matching fields because the proxy and Zeek exports expose no shared tunnel identifier.

For the macOS clock comparison I used integer elapsed microseconds, separately per boot, since a different origin is expected per host. For example, MAC-MROSS-01 ES sequences 16 and 17 are 4,930 microseconds apart, corresponding to exactly 118,320 Mach ticks. The same integer relation predicts the later Unified Log timestamps from an endpoint-security reference. ES message version 11 and ARM64 exec fields support a modern macOS representation, while the exports do not establish the exact OS build or how the serializer obtains both clock attributes. I did not infer schema defects from the declared version.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| `contract_gap` | Proxy access, Zeek HTTP/TLS/conn | 50 of 663 paired clean CONNECTs, including 10 byte deficits upstream | High. Transparent-tunnel accounting fails in repeated, concrete joins. |
| `distribution_texture` | macOS ES and Unified Log | 354 records across two hosts and boots | High. Native-format counters and wall timestamps lie on a shared exact conversion across exporters. |
| `distribution_texture` | Windows Security 4689 | 874 exits, 71 names, ten hosts | Moderate. The exit-status field has no outcome variation. |
| `distribution_texture` | Linux syslog CRON | 360 events across ten hosts | Low. Shared package and fleet scheduling are credible explanations for much of the pattern. |
| `contract_gap` | Zeek SMB mapping and conn | One mid-window SMB mapping independently corroborated by endpoint records | Low. A specific same-sensor UID pivot fails, with ordinary collection explanations available. |

## Realism Score by Category

- **Field format accuracy:** 9 — Sampled Windows, Zeek, Linux and macOS fields preserve source-specific representations.
- **Temporal patterns:** 7 — Visible causal ordering is strong, while the macOS clock grid and Linux cron texture are conspicuously regular.
- **Cross-source correlation:** 7 — Most native identifiers and event lifecycles align, with material response byte disagreements across paired tunnels.
- **Behavioral realism:** 8 — SSH, RDP and macOS process behavior show varied and coherent lifecycles, while Windows exit outcomes lack diversity.
- **Environmental consistency:** 9 — Host roles, builds, software paths, sensor placements and login semantics are coherent in the visible interval.

## Recommendations

- If synthetic, derive both CONNECT legs from one directional relay byte model. Carry control bytes separately and represent undelivered upstream bytes, observation gaps and mode changes explicitly. Verify representative loss-free transparent tunnels end to end.
- If synthetic, represent native monotonic counter precision and wall-clock export precision independently. If exact reconstruction is an intentional export transform, expose that transform in the export's schema or collection metadata.
- If synthetic, carry meaningful process exit outcomes into Security 4689 and use success, failure and termination codes where the underlying process behavior supports them.
- If synthetic, reflect which cron facilities and jobs each host role actually runs and collects. Retain exact cadence for installed package schedules.
- If synthetic, preserve the connection tuple and UID for in-window SMB mappings, or capture the specific source-loss or late-close state that makes the companion unavailable.
