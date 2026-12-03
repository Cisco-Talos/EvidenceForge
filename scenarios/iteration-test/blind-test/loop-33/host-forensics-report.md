# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 84

## Executive Summary

The endpoint records preserve credible process identities and session lifecycles across Windows, Linux, and macOS. Exact macOS clock arithmetic and file-event spacing carry the most weight, with corroboration from a shared inferred boot time on the Linux web server, compressed macOS SSH timings in eCAR, and a sharp cutoff in Windows domain-controller logon durations.

## Evidence For Synthetic

- [distribution_texture] Across 320 Endpoint Security records and six Unified Log rows on two Macs, wall time minus monotonic time at 24 ticks per microsecond is constant to the tick on each host. Both reconstructed clock origins and the corresponding recorded launchd start times fall at exactly 13:00:00.000000 UTC on separate dates. All 787 Linux kernel firewall records on WEB-EXT-01 imply a boot time within 238.078 ms of MAC-MROSS-02's exact clock origin.
- [distribution_texture] Three separate file lifecycles in MAC-MROSS-01's Endpoint Security export place the close exactly halfway between create and unlink or rename at microsecond precision. Their paired intervals are 82.320 ms, 123.448 ms, and 59.192 ms. In each case the close record's file modification time is itself exactly halfway between create and close.
- [contract_gap] Pre-authentication SSH helper events shift into a post-login eCAR burst on both Macs. On MAC-MROSS-02, Endpoint Security records PID 99698 exiting before PID 99700 is forked. eCAR reverses the two helper exits while preserving their identities and timestamps both just after successful login. Collector batching could contribute, but the abrupt change in delay within both SSH lifecycles obscures occurrence time.
- [distribution_texture] Event 4624-to-4634 durations for Type 3 logons on DC-01 and DC-02 terminate sharply near 30 seconds across both machine and user accounts and across Kerberos and NTLM. All 276 joined pairs end within 30.152 seconds. Other Windows hosts in the same export show a longer tail.
- [environment_or_collection_plausibility] Seven Linux infrastructure hosts report maintenance or refresh activity for the same desktop integration package. A shared operating system image could account for this, so I weighted it lightly.

## Evidence For Real

- All 927 Windows Sysmon Event 1 rows join to a same-host Security 4688 on PID and image within one second. The visible GUID-linked parent and child create records preserve order. Security contains network, service, local interactive, remote interactive, unlock, and new-credentials logons.
- SSH and RDP records preserve transport and authentication semantics. On APP-INT-01, the same client tuple appears in Zeek, eCAR, and native SSH authentication, with plausible delays through PAM teardown. On FILE-SRV-01, an incoming TCP/3389 flow precedes a matching Windows Type 10 success and the user's shell startup.
- macOS process lifetimes distinguish forks, execs, and credential changes. On MAC-MROSS-01, PID 25527 keeps its start time while its image changes from launchd to xpcproxy to Terminal. The AppleSystemPolicy denial in that Mac's Unified Log records a rejected execution attempt. I found no successful execution attributed to the rejected PID in Endpoint Security or eCAR.
- Linux activity varies by role. WS-LNGUYEN-01's Bash history shows Git, build, and editor activity. DB-PROD-01's Bash history includes database clients. WEB-EXT-01 shows kernel firewall observations, and FILE-LNX-01 has Samba activity alongside SSH administration. APP-INT-01's Bash history includes an apparent mistyped utility name without a matching eCAR process.

## Detailed Analysis

### Scope and method

The visible records span approximately 13:00–19:00 UTC on 2026-11-02. Ten hosts have Windows Security and Sysmon XML, eleven have Linux syslog, and two have macOS Endpoint Security and Unified Log exports. All 23 have normalized eCAR. I joined Windows events within host by image and PID, Sysmon lifetimes and parents by GUID, and network sessions by tuple. I used eCAR process UUIDs within that source and PID, image and time to link processes to native records. I treated shell history as input and used visible in-window pairs for duration checks.

### macOS clock and file timing

In `MAC-MROSS-01/macos_endpoint_security.ndjson` line 1, wall time is `13:07:32.811343000Z` and the monotonic counter is `24894067472232`. Subtracting the counter at 24 MHz yields `2026-10-21 13:00:00.000000Z`, the exact launchd `start_time` in the same record. The same calculation for line 1 on MAC-MROSS-02 gives `2026-10-06 13:00:00.000000Z`, again equal to launchd's start. Every record in each Mac's two native exports produces that host's same origin. In `WEB-EXT-01/syslog.log` line 3, wall time `2026-11-02T13:01:26.677228Z` minus kernel uptime `2332886.652286` seconds yields `2026-10-06T13:00:00.024942Z`. Across all 787 rows the inferred difference from the Mac's origin is between 2.304 and 238.078 ms. An exporter that converts one clock into the other can explain the linear relationship alone. The round-hour origins, exact launchd equality, and shared Linux boot time make the combined result more indicative of a constructed timeline.

The following rows in `MAC-MROSS-01/macos_endpoint_security.ndjson` refer to the same device and inode within each chain. The first rename also preserves the inode across the new path. Each clock interval shown is exact to the recorded microsecond.

| Lines | Create | Close | Unlink or rename | Gap on each side of close |
|---|---|---|---|---|
| 66–68 | `14:42:06.911806` | `14:42:06.994126` | `14:42:07.076446` | 82.320 ms |
| 89–91 | `15:40:43.810295` | `15:40:43.933743` | `15:40:44.057191` | 123.448 ms |
| 140–142 | `17:53:15.631033` | `17:53:15.690225` | `17:53:15.749417` | 59.192 ms |

### macOS SSH and policy

On MAC-MROSS-02, Zeek connection `C6JcJlZfxTkxlW7llU` opens at `14:24:26.141` for `10.10.1.41:62772` to port 22. Unified Log records acceptance at `14:24:35.206464` and Endpoint Security shows the post-auth audit session `100003` and shell setup. In Endpoint Security lines 54, 56, 59, and 60, PID 99698 forks at `14:24:31.199767` and exits at `14:24:31.221402`. PID 99700 forks later and exits at `14:24:31.257221`. The matching eCAR login is `14:24:36.023`. eCAR timestamps the exits at `14:24:36.040` for PID 99700 and `14:24:36.047` for PID 99698. The same shift appears for MAC-MROSS-01 PID 44183, forked at `16:02:07.268149` in Endpoint Security and recorded as a create at `16:02:10.022` in eCAR, four milliseconds after eCAR login.

At `15:42:09.009673`, MAC-MROSS-01's Unified Log records AppleSystemPolicy rejecting MeetingAssist PID 42008. I found no successful Endpoint Security or eCAR process activity for that PID. The Unified Log diagnosis, Endpoint Security EXEC notifications, and normalized eCAR process records each tell a different part of the lifecycle.

### Windows processes and logons

In WS-AJOHNSON-01 Sysmon record `30298`, Explorer PID 5128 parents PowerShell PID 5364 in the user's logon `0x254febf`. The first visible Type 7 record for that logon is an unlock at `16:20:40.9385034`, consistent with the session already being active. Across Windows hosts, none of the 197 Sysmon Event 1 relationships with a visible parent creation showed the parent starting after the child. Hash sets in repeated observations of the same executable path were stable within each host.

On FILE-SRV-01, the inbound eCAR flow for `10.10.1.35:61426` arrives at `14:45:17.644`, and Security record `272384` carries the same source as IPv4-mapped IPv6 for Type 10 logon `0xf6fe045` at `14:45:25.5674484`. Sysmon records `1644529` and `1644530` show userinit then Explorer within 2.3 seconds of logon. The domain-controller Type 3 durations are comparatively compressed. DC-01's 137 matched sessions span 1.770–29.997 seconds and DC-02's 139 span 1.595–30.152 seconds. For example, DC-02 machine account `WS-DRAMIREZ-01$` on logon ID `0xcdf9905` logs in at `18:39:31.0812845` and logs off at `18:40:01.2330467`. A short-transaction service profile could contribute to the distribution. The same ceiling across populations and both controllers accounts for part of the score.

### Linux native and normalized evidence

In `APP-INT-01/syslog.log` lines 82–84, SSH PID 3400627 observes the connection, accepts public-key authentication at `14:29:12.645249`, then opens the PAM session at `14:29:12.747346`. The matching eCAR flow is at `14:29:05.098`, and its login at `14:29:13.539` carries session ID `183`. Zeek `C22KOcQy2Md2lw8BTU` ends at `15:01:09.159`, PAM closes at `15:01:09.325087`, and eCAR logs out at `15:01:10.318`.

I observed `snapd-desktop-integration` on APP-INT-01, FILE-LNX-01, LOG-MON-01, MAIL-CLIN-01, MAIL-EDGE-01, PROXY-01, and WEB-EXT-01, as well as three Linux workstations. WEB-EXT-01 syslog line 333 records a configure-hook wait at `14:42:40.386025`. Common provisioning remains plausible. The package activity is more uniform than the otherwise role-specific server evidence.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| distribution_texture | macOS Endpoint Security, Unified Log, Linux syslog | 326 Mac records and 787 kernel records | High. Exact clock arithmetic, two round-hour origins, and a shared boot time across operating systems. |
| distribution_texture | macOS Endpoint Security | Three file chains | High. Repeated exact midpoint timing in native event and stat fields. |
| contract_gap | macOS Endpoint Security and eCAR | Two SSH sessions | Moderate. Normalized occurrence times shift around login and reverse one visible exit order. |
| distribution_texture | Windows Security | 276 Type 3 pairs on two domain controllers | Moderate. Shared cutoff near 30 seconds across different security principals and auth packages. |
| environment_or_collection_plausibility | Linux syslog | Seven infrastructure hosts | Low. Desktop package activity across roles may reflect a common OS image. |

## Realism Score by Category

- **Field format accuracy:** 9 — Fields carry coherent process, session, and file identities across the observed native exports and eCAR.
- **Temporal patterns:** 4 — Exact clock origins and file-event interpolation are difficult to reconcile with ordinary independent capture.
- **Cross-source correlation:** 8 — Windows and Linux joins preserve identity and ordering, while normalized Mac SSH helper timestamps obscure pre-auth ordering.
- **Behavioral realism:** 8 — Windows process hierarchies, interactive behavior, and Linux administrative work vary by host and user.
- **Environmental consistency:** 8 — Role-specific services fit most of the inventory, with desktop package maintenance across much of the Linux server fleet.

## Recommendations

- If synthetic, derive monotonic time from each host's boot clock and retain the bootstrap delay before launchd starts. Model clock synchronization independently from boot time.
- If synthetic, model write, close, rename, and unlink timing from distinct filesystem operations. Preserve file identity through path changes and vary write-to-close and close-to-rename intervals independently.
- If synthetic, preserve native occurrence time when normalizing SSH helper activity into eCAR. Use a separate field for receipt or publication time when the collector batches events.
- If synthetic, derive Windows Type 3 session lengths from the workload and the connection or credential lifecycle represented by those logons.
- If synthetic, include desktop package refresh events on infrastructure hosts where the modeled OS image installs the package.
