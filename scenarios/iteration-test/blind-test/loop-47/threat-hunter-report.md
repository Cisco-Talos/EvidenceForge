# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 92  
**Synthetic-Confidence Score:** 82

## Executive Summary

The dataset supports credible hunts across Windows, Linux and macOS, with several leads that can be followed from an endpoint to authentication or network evidence. The strongest authenticity defect is a Linux upload whose originating curl process ends roughly 15 seconds before the application response, reinforced by deterministic timestamp derivation on both Macs and a weaker break in two Windows logon-to-network pivots.

## Evidence For Synthetic

- [contract_gap] WS-LNGUYEN-01.meridianhcs.local/ecar.json lines 607, 611 and 612 tie curl PID 3264223 and process UUID c1a9ae98-42f4-4b09-9033-91ba75667d70 to the same support-case POST and archive read, then record that process terminating at 16:36:41.266 UTC. In zeek-core/http.json line 1696, the POST names the same archive, case and destination. Its conn.json row 8171 and files.json rows 435 and 437 share UID CbCtwSQamWBqXFXIQ. Zeek sees the 1,572,864-byte archive until 16:36:56.427723 and the HTTP 200 response body begin at 16:36:56.929956. The only process tied to the synchronous upload has already terminated. eCAR line 613 records the exact proxy tuple with no process identity.
- [distribution_texture] All 349 macOS Endpoint Security records and five Unified Log records across both Macs fall on a 24-tick-per-microsecond grid, with a different fixed intercept per host and exactly zero residual. The clocks advance at a plausible rate. Even the native-looking raw tick fields carry precisely the quantization of the exported wall-clock timestamps. An exporter could have reconstructed the tick values, so this demonstrates derivation in the supplied records and carries less weight than the upload lifecycle.
- [contract_gap] In both domain controller service installations, the successful Windows Type 3 logon and subsequent 4697 share a LUID, while the logon's source port fails the direct pivot to the visible service-related TCP legs. DC-01 records port 62421 before the 54607 SMB and 54608 RPC legs. DC-02 records port 56965 before the 55059 SMB and 55060 RPC legs. Windows Security 5156 and endpoint FLOW confirm those service-related tuples. A separate prior channel could account for either logon, so this repeated pivot gap carries limited weight.
- [distribution_texture] MAC-MROSS-01.meridianhcs.local/ecar.json lines 261–266 report six local bad-password attempts at 14:32:22.175, :27.175, :29.175, :34.175, :37.175 and :43.176. Lines 398–399 show a later pair exactly five seconds apart at 15:58:24.242 and :29.242. The whole-second spacing with essentially fixed millisecond phase suggests a shared timer or scripted placement. A timed authentication mechanism or normalized event times could also account for the pattern.

## Evidence For Real

- The reciprocal Mac SSH flows pivot on exact TCP tuples and use distinct authentication methods. Zeek core conn.json lines 2773 and 6988, the respective target Unified Log records, endpoint SSH sessions, and native ES shell executions all support the pivots.
- The support hostname delivered platform-specific files to three clients. PROXY-01.meridianhcs.local/proxy_access.log lines 706–707, 1346–1347 and 1717–1718 carry paired CONNECT and inspected GET records. Client source ports 49687, 62688 and 48111 tie those downloads to endpoint curl evidence and distinct Zeek connections. The large Windows download has a 122,659,093-byte body within 122,830,218 responder payload bytes on the client-proxy connection.
- The Linux upload has coherent network byte scopes. Zeek sees a 1,572,864-byte archive within a 1,573,258-byte HTTP request body and 1,573,700 originator payload bytes. Proxy access reports 1,573,700 client bytes and a 96-byte HTTP 200 response body. This agreement makes the endpoint lifecycle gap meaningful.
- For background traffic, joining the WEB-EXT-01 UFW deny events to DMZ Zeek on TCP tuple within two seconds yielded 688 matches, all S0. The earliest is about 13:00:07 from 185.220.233.25 to WEB-EXT-01 port 8443. The core sensor also has 89 RSTR, 182 RSTO and 28 REJ records, alongside directory, web, mail and administration traffic.

## Detailed Analysis

### Scope and method

The endpoints cover 23 hosts, comprising ten Windows hosts with Security and Sysmon XML, eleven Linux hosts with syslog, and two Macs with Endpoint Security, Unified Log and zsh history. The approximate observation window is 2026-11-02 13:00–19:00 UTC. Zeek observed traffic involving 10.10.1, 10.10.2, 10.10.3 and 10.10.4 address groups, plus remote addresses. A proxy and web server have separate access logs. eCAR principals include ten distinct names using a first.last convention, plus machine and service identities. This is a count of observed labels. Ubuntu jammy update messages establish a package context on FILE-LNX-01. Mac Endpoint Security message version 11 identifies the representation.

I counted 40,161 eCAR rows, 18,020 Security events, 11,805 Sysmon events, 4,198 syslog records, 25,036 Zeek connection rows, 5,882 proxy entries, 778 web entries, 29,237 ASA lines and 176 IDS alerts. Zeek rows are sensor observations and may describe the same connection from two vantage points. The DCs account for 11,988 Security events. The proxy and web server account for 12,004 eCAR records. This volume and concentration fit the visible roles. All 4,582 exported DNS and 6,720 HTTP rows had a matching UID in the same sensor's connection file. No HTTP body exceeded the corresponding TCP payload on the checked records without missed bytes.

### Support connector and Linux upload

On MAC-MROSS-01, eCAR lines 198–200 and the proxy at 13:48:44 tie Homebrew curl to the downloaded connector-check.sh file. Native ES line 40 observes Bash with that file in its arguments at 13:49:08.207342, and line 41 records status 0 at process exit. On WS-MCHEN-01, curl creates connector-check.exe at 14:45:37.149 and PID 7520 runs it at 14:46:18.835, followed by module loads in eCAR lines 346–351. On WS-LNGUYEN-01, eCAR lines 289–301 link proxy download, local file creation and execution of /tmp/connector-check at 15:13:07.057. Matching the hostname and distinct files establishes a lead. Authorization and business purpose remain unresolved.

At 16:36 on WS-LNGUYEN-01, eCAR line 600 records creation of /tmp/mhs-support-48217.tar.gz and line 606 records tar's exit at 16:36:12.507. Two curl instances overlap. PID 3264217 uses client port 35223 and ends at 16:36:24.865. PID 3264223 names the archive and exact case endpoint in its arguments, reads the file at 16:36:41.075 and terminates at 16:36:41.266, with the same UUID across the read and termination. Endpoint port 41033 has no PID or principal. Attribution to PID 3264223 rests on the unique archive and destination, client host, and close timing of the records.

The corresponding core Zeek tuple opens at 16:36:40.686565. It observes the archive at 16:36:40.871018 for 15.556705 seconds, the response body at 16:36:56.929956 and TCP close at 16:37:04.249349. A socket can outlive its creator, and the deciding observation here is the application response. The recorded foreground curl normally waits for that response. The DMZ sensor's client-side archive row for UID CURzBFHs6ZYxxBCg7 independently puts archive completion near 16:36:56.453. A clock correction of the magnitude needed to explain the process exit would move the only observed file read well past the beginning of the corresponding archive transfer. A process or socket handoff could change attribution, but there is no second identified owner in the records.

### Windows activity and directory change

At 16:45 on WS-AJOHNSON-01, Sysmon records 31230, 31231, 31233 and 31234 show a high-integrity ms-index-service.exe starting, accessing LSASS with GrantedAccess 0x1FFFFF, creating a remote thread in LSASS, and terminating. eCAR line 884 shares source PID 6164, target PID 4292 and thread ID 18768. This supports an LSASS-focused investigation. The records do not establish that the thread acquired credentials or that later credentials originated from it.

At 17:00 on DC-01, Security 4624 record 28256199 logs aisha.johnson via Kerberos with LUID 0x558f1a0. Record 28256203 links PSEXESVC installation to that LUID, and 28256206 shows the service executable starting as SYSTEM. At 17:25 on DC-02, 4624 record 25384414 shares LUID 0xcd7b4f0 with 4697 record 25384419 for DirectoryCacheSvc. Record 25384421 shows subsequent SYSTEM execution. Core Zeek lines 8836–8837 and 9638–9639 and destination Security 5156 evidence support the SMB/RPC legs from the expected source hosts. In both cases the logged source port differs from those service-related connections. The observed legs open about two to four seconds after the initial successful logon. These local account joins hold, while an exact join from the recorded logon to transport remains unresolved.

DC-01 Security records 28256883, 28256894 and 28256901 show creation, a password reset attempt, and Domain Admins membership for the svc_dirsync SID ending in -8941 at 17:15:05–10. Event 1102 clears the Security log at 18:42:26.1488535 and uses record number 1. Record 345 deletes that SID at 18:50:30.1350227. The observed counter reset fits a Security clear, and survival of earlier events fits retained forwarding or a combined export.

### macOS and Linux session pivots

Zeek core UID C7Ymi5A20VZeWAGaX opens from 10.10.1.41:58356 to 10.10.1.42:22 at 14:24:26.771185. MAC-MROSS-02 Unified Log accepts keyboard-interactive PAM for maya.ross at 14:24:32.785824, then ES line 64 sees the target shell at 14:24:32.952836. The reverse UID CnYGCuRzGGUhGredaHH opens from 10.10.1.42:64841 to 10.10.1.41:22 at 16:02:00.961874. MAC-MROSS-01 accepts an ED25519 public key at 16:02:07.079572, then ES line 107 sees the target shell at 16:02:07.266207. The target shells have UID 501 and audit session 100004 on their respective hosts. These IDs are local and cannot be used as shared account keys. The MAC-MROSS-01 source also pivots to DB-PROD-01 over SSH. eCAR line 556, two Zeek sensors, and DB-PROD-01 syslog line 167 agree on client port 62908. The credentials' provenance remains open.

MAC-MROSS-01 Unified Log reports a policy denial at 15:42:09.009673 for MeetingAssist PID 47104. The Bash connector executions are distinct observations. eCAR on each Mac attributes creation and removal of /Library/LaunchDaemons/com.meridianhcs.endpoint-inventory.plist to a root shell process. This proves reported file placement and removal. Registration, activation and unload would require separate evidence.

For the Mac clock check, I converted each UTC wall timestamp to integer epoch microseconds, multiplied by 24 and subtracted from the raw mach_time or machTimestamp. All 167 observations on MAC-MROSS-01 yielded the same residual of −43,022,039,246,383,656. All 187 on MAC-MROSS-02 yielded −42,990,996,039,002,424. This observation concerns timestamp precision and derivation across different event classes and both hosts. The arithmetic requires no assumption about an OS-specific schema error.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| contract_gap | Linux eCAR, Zeek HTTP and files, proxy | One identified upload across two Zeek sensors | High. The originating curl process ends 15.7 seconds before the observed application response. |
| distribution_texture | macOS Endpoint Security and Unified Log | All 354 rows on two hosts | High. Both source families share exact per-host timestamp derivation and quantization. Export normalization remains plausible. |
| contract_gap | Windows Security, eCAR, Zeek connections | Two service installs on two DCs | Low. The local session joins hold and the network legs cannot establish the logged source port. |
| distribution_texture | macOS eCAR | Two short local authentication bursts on one host | Low. Whole-second spacing with shared millisecond phase suggests a common timer or scripted placement. |

## Realism Score by Category

- **Field format accuracy:** 8 — Sampled records parse and use source-specific fields with coherent byte and identity scopes. Native-looking Mac ticks carry exact wall-clock quantization.
- **Temporal patterns:** 6 — SSH and Windows service lifecycles are mostly plausible, while the Linux upload outlasts its client process and Mac clocks carry exact derivation.
- **Cross-source correlation:** 7 — SSH tuples, proxy byte scopes and Windows LUID joins hold. Upload ownership and two Windows authentication tuples remain gaps.
- **Behavioral realism:** 8 — Authentication methods, rejected traffic, Windows privilege transitions and OS-specific execution are credible. The foreground upload lifecycle is the major exception.
- **Environmental consistency:** 8 — Host roles and event volume fit the apparent mixed fleet. Timestamp treatment is unusually uniform across the Macs' native-looking outputs.

## Recommendations

- If synthetic, keep the Linux upload process alive through the observed HTTP response and retain its identity on the matching client FLOW. For deliberately asynchronous uploads, represent the owner that completes the transaction.
- If synthetic, preserve source-acquired Mac clock values or document exporter derivation. For simulated native channels, model each timestamp representation with its own expected precision.
- If synthetic, match Type 3 logon source ports to the originating connection where visible. If a prior connection supplies the authenticated identity, represent the link to that session.
- If synthetic, vary the timing of independent local password attempts. Retain fixed-phase times where a timed mechanism produces the events.
