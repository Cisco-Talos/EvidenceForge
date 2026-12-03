# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 86  
**Synthetic-Confidence Score:** 71

## Executive Summary

The records support credible pivots across Windows, Linux, macOS, and the network, including an audit-log clear and two independently attributable SSH sessions. I assess the data as synthetic because the client-port joins fail selectively around Windows administrative activity, and two Postfix deliveries assign different connection-setup durations to recipients of the same observed SMTP transaction.

## Evidence For Synthetic

- [contract_gap] Windows Security event 4624 has a nonzero client source port for 302 type 3 logons across the two domain controllers. Zeek matches 297 by endpoint pair and port within 10 seconds. The five exceptions all have nearby same-peer service flows on other ports and lack a matching DC Security 5156 record. At 17:00:10.916 UTC on DC-01, event 4624 gives client port 62421, while the ensuing SMB and RPC flows use 54607 and 54608. At 17:25:28.255 on DC-02, event 4624 gives 56965, while SMB and RPC use 55059 and 55060. Both logon IDs are reused in subsequent service-install audit events, making the broken transport join operationally consequential.
- [contract_gap] MAIL-EDGE-01 records two different Postfix SMTP connection-setup times for recipients of one delivery. On 13:12:25.718 and 13:12:25.898, PID 2295180 logs the same queue ID `F9E843FA40`, relay, and remote acceptance ID `653158520`, but the third `delays` component is 0.75 and 3.49 seconds. The matching Zeek SMTP row `CGpfyeLQoMXyLpQNin` contains both recipients in a single transaction. The same discrepancy appears at 16:07:43 for queue `9935F87760E` and Zeek UID `CqDIcxofe0bjLGmE5K`. Within each transaction, the recipients share a relay conversation and its connection setup.
- [distribution_texture] Ten Linux hosts each log one five-record Anacron lifecycle, all initiated within the first 28 minutes. Each reports exactly one job, either `cron.daily` or `logrotate`, and only three scheduled delay values appear (2, 5, and 11 minutes). The cohort includes mail, proxy, monitoring, file, web, and desktop roles. Coordinated fleet scheduling could produce this. I gave it low weight given the six-hour observation window and the plausible delay-to-start intervals.

## Evidence For Real

- DC-01 records the two consequential account changes with the same SID ending in `-8941`. Event 4720 creates the account at 17:15:05.826, event 4728 identifies that SID as the newly added member of Domain Admins at 17:15:10.485, and event 4726 deletes it at 18:50:30.135. Its Security event 1102 at 18:42:26.149 resets the channel record ID to 1, and the next visible channel events use record IDs 2, 3, and 4.
- The ten Sysmon exports contain 1,048 process creation events and 868 process termination events. On a host-scoped GUID join, every reference with an observed creation or termination falls within its visible bound, and the GUID-to-PID and GUID-to-image joins agree. This check allows processes to cross the collection boundaries.
- The two Mac SSH sessions have independent tuple and lifecycle evidence. Each Zeek TCP connection starts before endpoint authentication, then Endpoint Security shows the server-side fork and shell execution. The sessions use different directions and authentication methods, and the process exit times are near the respective transport closes.
- Role-specific traffic appears alongside generic workstation and service activity. Zeek records 298 port 3306 flows identified as MySQL in the database view, file and directory activity such as SMB and LDAP in the core view, and patterned but varied DHCP renewals. In `zeek-core/dhcp.json`, MAC-MROSS-01 retains its address over six acknowledgments with a 7,200-second lease and renewals close to one hour apart. WS-DRAMIREZ-01 uses a 3,600-second lease and renews near half-hour intervals.
- A host-role inference remains testable across layers. The first client-to-proxy CONNECT in `zeek-core/http.json`, UID `CIhkDUVILzgJMdFWLP` at 13:00:12.108, agrees with the proxy access row at 13:00:12 for `accounts.google.com:443`. The DMZ TLS row `CjO7xMpA6ZTAXNyhXW9` shows the proxy’s outbound TLS server name, and the ASA firewall records both the proxy connection and dynamic translation. Of the TLD DNS alerts I tested, 57 core and 29 perimeter alerts joined uniquely to matching Zeek query suffixes by tuple and time.

## Detailed Analysis

### Environment and collection

The records cover approximately 13:00–19:00 UTC on November 2, 2026. I counted 23 endpoint directories with 40,161 eCAR records, plus 18,020 Security events and 11,805 Sysmon events from ten Windows endpoints, 4,198 syslog rows from eleven Linux endpoints, and 349 Endpoint Security notifications and five Unified Log records from two Macs. Additional sources include host web and proxy access logs, selected shell histories, three Zeek vantage points, two Snort feeds, and a perimeter ASA feed. The Zeek core view has 12,933 connection records, the DMZ view 11,628, and the database view 475. Some flow observations recur across sensors.

The 23 distinct internal origin addresses in the core connection log fall into 10.10.1.*, 10.10.2.*, 10.10.3.*, and 10.10.4.*. Observed roles are consistent with client, server and directory, DMZ, and database networks. I counted ten distinct person-shaped eCAR login names across the endpoints, alongside machine and service identities. This is a lower bound on observed user scope because the count covers eCAR LOGIN rows and uses a name-shape filter. Shared name strings across platforms could represent different local and directory identities.

The collection contains background distributions with meaningful variation. Core hourly connection counts range from 1,643 to 3,376. The perimeter feed includes routine curl, APT, STUN, and DNS signatures as well as scan and JA3 alerts. Mail delivery logs have queue lifecycle evidence, and DHCP shows several lease periods across the workstations. These are usable distractions during a hunt, and sparse records from a particular source remain compatible with a selective export.

### Windows incident pivots

1. **Endpoint access.** On WS-AJOHNSON-01, normalized process creation at 16:44:58 shows `ms-index-service.exe`. Sysmon event 10 at 16:45:01.106 and eCAR PROCESS/OPEN at 16:45:01.109 identify source PID 6164 accessing LSASS PID 4292 with access `0x1FFFFF`. Sysmon event 8 at 16:45:01.196 records the same source and target GUIDs for a remote thread. This is evidence of process access and a remote thread with possible credential-access intent. The records reviewed do not establish a credential dump or credential transfer.
2. **Remote service change.** DC-01 logs Aisha Johnson's Kerberos network logon from `10.10.1.35` as `0x558f1a0` at 17:00:10.916. At 17:00:13.313, Security 4697 records `PSEXESVC` installation under that same logon ID. Sysmon shows the service process at 17:00:16.072 and its child shell at 17:00:18.168, both under SYSTEM. These are credible host-side pivots from authentication to service execution. The exact transport tied to that logon remains unresolved. At 17:00:12.395 and 17:00:13.058 the core sensor records same-peer SMB and RPC connections `CUetFuxTkB5suiZGf1d` and `CCFP4t5EBrLBcjanWvt` on other source ports.
3. **Directory and secondary-controller changes.** DC-01 records SYSTEM-owned account creation, password reset, account change, and Domain Admins membership for the same new account around 17:15. It separately records service installation at 17:19:44.095 and task registration at 17:19:47.888. On DC-02, Marcus Chen's network logon `0xcd7b4f0` from DC-01 at 17:25:28.255 owns the later `DirectoryCacheSvc` install at 17:25:33.264. DC-02 Sysmon event 3 and Zeek agree on SMB source port 55059 and RPC source port 55060. The Security and eCAR login records give 56965. The observed privilege changes and remote execution evidence suffice to scope defensive follow-up while leaving the account-use transitions open.
4. **Audit clear and aftermath.** Process telemetry records `wevtutil.exe` at 18:42:18.137 on DC-01. Security 1102 and the channel record reset follow at 18:42:26.149. The export preserves both the local change and the subsequent channel history. Earlier records surviving in a combined export are consistent with upstream collection.

For a control on the transport gap, I normalized IPv4-mapped addresses and joined DC Security type 3 logons with nonzero source ports to same-peer, same-source-port Zeek TCP rows in a ±10-second window. The target DC addresses were 10.10.2.10 and 10.10.2.11. DC-01 matched 165 of 168 and DC-02 matched 132 of 134. The five mismatches use ports 53089 (DC-01 14:41:21.982), 62421 (DC-01 17:00:10.916), 62192 (DC-02 17:10:39.878), 56965 (DC-02 17:25:28.255), and 54026 (DC-01 17:44:44.677). The targets still have near-time same-peer service flows. Collection loss on a separate leg is possible, so I treated this as a cross-source attribution gap, with higher weight for the repeat on both controllers.

### Mail, proxy, and macOS pivots

- At 13:12:19.059, MAIL-EDGE-01's cleanup log names the message that will be delivered under queue `F9E843FA40`. Its qmgr log opens the queue for three recipients. One is delivered locally and two are forwarded to the finance relay. In Zeek `CGpfyeLQoMXyLpQNin`, the envelope recipients and remote reply match both Postfix SMTP delivery lines, and Zeek reports one transaction. Postfix's recipient rows agree on the message, process, recipient host, and final relay acceptance. Their connection-setup values disagree by 2.74 seconds. At 16:07:43 the second instance shows the same issue on the same delivery path, with connection-setup values of 2.12 and 1.13 seconds. This is a discrepancy in the reported delivery phases even though the overall queue lifecycle, envelope, and route are plausible.
- At 16:36:40, PROXY-01 logs a case-attachment POST by `lina.nguyen@meridianhcs.local` from `10.10.1.21`, returned status 200. Core Zeek HTTP UID `CbCtwSQamWBqXFXIQ` and the DMZ upstream UID `CGJawblVg3Z53SzDVh` both show a 1,573,258-byte request body and a 96-byte response. This establishes an accepted upload, with content and authorization undetermined from the transport evidence.
- The core Zeek flow `C7Ymi5A20VZeWAGaX` runs from `10.10.1.41:58356` to `10.10.1.42:22` starting at 14:24:26.771. The receiver's inbound eCAR FLOW appears at 14:24:27.358. Its Unified Log records keyboard-interactive/PAM acceptance at 14:24:32.786, and its Endpoint Security records the server-side shell exec at 14:24:32.953. The reverse-direction flow `CnYGCuRzGGUhGredaHH` from `10.10.1.42:64841` starts at 16:02:00.962. MAC-MROSS-01 records inbound FLOW at 16:02:03.441, public-key acceptance at 16:02:07.080, and shell exec at 16:02:07.266. The Mac SSH evidence is anchored on host, transport tuples, and process roles. The shared username `maya.ross` leaves directory credential equivalence undetermined.
- The `MeetingAssist` entry at 15:42:09.010 on MAC-MROSS-01 is a Unified Log kernel policy message about PID 47104. The supplied Endpoint Security and eCAR files show no observed successful `MeetingAssist` execution. I did not infer child activity, persistence activation, or a dependency between that policy record and either SSH session. I used the Mac records for lifecycle pivots, with no native schema finding that depends on an assumed macOS release.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `contract_gap` | Windows Security, Sysmon, eCAR, and Zeek | Five network logons across both domain controllers, including two service-install sequences | Strong. A normally reliable source-port join fails repeatedly on administrative events while the nearby endpoint and sensor transport records agree with each other. |
| `contract_gap` | Linux Postfix syslog and Zeek SMTP | Two mail queues on the edge-to-finance route | Strong. Each SMTP transaction has one observed relay acceptance for both recipients, with nonmatching setup durations in its two delivery rows. |
| `distribution_texture` | Linux syslog | Ten host roles with an Anacron lifecycle near collection start | Low. Identical lifecycle length, one-job execution, and a narrow set of delays add a templated quality. Fleet policy remains a plausible alternative. |

## Realism Score by Category

- **Field format accuracy:** 8 — Parsed endpoint and network records carry coherent identifiers and fields, with a semantics problem in the Postfix delay breakdown.
- **Temporal patterns:** 8 — Network rates and DHCP phases vary, and process and audit ordering hold in the tested rows. The Anacron cohort is unusually compact.
- **Cross-source correlation:** 7 — Most network logon, SMTP, DNS-alert, and Mac SSH pivots work. Five DC authentication-to-transport joins break around administrative activity.
- **Behavioral realism:** 8 — LSASS access, service execution, directory account changes, mail deliveries, and Mac SSH are recognizable through evidence from the relevant host and privilege context.
- **Environmental consistency:** 8 — Observed roles and segmentation explain most volume and source mix. Maintenance timing looks unusually consistent across dissimilar Linux roles.

## Recommendations

- If this were synthetic, use the actual transport tuple for each Windows logon that reports a client port, including service-related logons. Where a different or unobserved transport leg is intended, preserve source-native attribution or expose the relevant collection distinction.
- If this were synthetic, derive the shared pre-queue and SMTP connection phases once for a queue item and an outbound delivery transaction. Use the same setup duration for recipients sharing the observed relay connection, with separate timing only for separate delivery work.
- If this were synthetic, schedule Anacron by host policy with role-appropriate job sets and start phases. Where hosts share maintenance policy, preserve that coherence along with legitimate variation in which jobs are due.
