# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 97  
**Synthetic-Confidence Score:** 83

## Executive Summary

The endpoint records show credible Windows process and authentication lifecycles, Linux SSH and PAM sequences, and macOS process and file identities. The clearest indications of synthesis are separate timing and distribution patterns across all three platforms, especially macOS shell activity spaced at exact second offsets with sub-microsecond residuals, Linux SSH closes clustered just after the hour, and the narrow spread of Windows RDP logon timing across five hosts.

## Evidence For Synthetic

- [distribution_texture] Both Macs have interactive `zsh` fork bursts whose timestamps preserve the same fractional second within sub-microsecond tolerance. In `MAC-MROSS-01/macos_endpoint_security.ndjson`, global sequence numbers 53, 56, 59, and 62 are at `13:48:41.198588334Z`, `13:49:08.198588166Z`, `13:49:43.198588671Z`, and `13:50:02.198588398Z`. Successive gaps differ from 27, 35, and 19 seconds by −168, +505, and −273 ns. A second burst on that host and another on `MAC-MROSS-02` repeat the pattern. The corresponding shell histories have whole-second timestamps, consistent with an inferred conversion from coarse timestamps to fractional times using one anchor per burst.
- [distribution_texture] Across eight Linux servers, 22 of 46 SSH sessions with both an accepted authentication and a matching PAM close fall within the first two minutes of the hour. Only one of 53 observed accepted authentications falls in those same two minute bins, and the cluster recurs across distinct hosts and users. For example, `APP-INT-01/syslog.log` lines 79 and 81 close sessions at `14:00:44.591891Z` and `14:00:59.718251Z`, followed by `PROXY-01` lines 78 and 81 at `14:01:13.450267Z` and `14:01:25.236894Z`. The visible sessions span durations from 29 seconds to 3 hours 42 minutes.
- [distribution_texture] The `irqbalance` output in all 11 Linux `syslog.log` files has exactly four unique message bodies per host across 500 records. The same four message forms recur across hardware and roles, including 107 records on `WEB-EXT-01`, 70 on `APP-INT-01`, 67 on `FILE-LNX-01`, and 10 on `LT-MRIVERA-02`. A shared daemon version or operating configuration can produce recurring messages. The fixed per-host vocabulary across several hundred records contributes to the score.
- [distribution_texture] All 899 `[UFW BLOCK]` logged headers in `WEB-EXT-01/syslog.log` have distinct source ports across 12 source IPs, while three TCP window sizes account for all 899 SYNs in nearly equal counts. Each of the four most active source IPs has a fixed observed TTL and packet length yet uses the same three window sizes throughout its traffic. This points to separately assigned header fields, with no requirement that any specific scanner or TCP stack use a single window.
- [distribution_texture] In all 13 visible Windows Security 4624 type 10 logons, authentication falls 6.664–8.703 seconds after the same client-address and client-port inbound eCAR TCP/3389 FLOW on five destination hosts. The ordering is credible. The tight band across both server and workstation targets with multiple users and source addresses suggests a common delay model. Standardized clients or automation can also narrow the spread, so this carries less weight than the macOS and Linux timing results.

## Evidence For Real

- Windows XML uses credible host-specific versions, record IDs, provider metadata, hexadecimal Security PIDs, and Sysmon GUIDs. Of 895 Sysmon process creations, 883 join to both Security 4688 and eCAR PROCESS CREATE by host, PID, image, and a three-second window. Matched Security and eCAR parent PIDs agree with Sysmon, and the matched Security/Sysmon command-line fields agree. The visible Sysmon parent and termination chains checked by GUID agree in identity and time.
- Windows workstation and server activity has meaningful distinctions. `WS-PPATEL-01` shows user unlocks plus SearchIndexer and Defender activity. `DC-01` and `DC-02` carry Kerberos ticket traffic and service logons at substantially higher volumes. `FILE-SRV-01` shows SMB-related events 5140/5145 and paired handle activity. The visible same-LUID network logons and logoffs give coherent session identity and ordering.
- Linux SSH sequences preserve connection, acceptance, PAM open, and visible PAM close on the same PID. On `FILE-LNX-01`, a public-key authentication at `14:02:30.946914Z` from `10.10.1.32:65123` and the PAM open 82 ms later use PID `2794047`. The matching inbound eCAR FLOW is at `14:02:23.716Z` and the eCAR login is at `14:02:31.710Z`. That SSH PID closes the session at `15:01:25.792166Z`.
- The two Macs represent distinct shell and session paths. `MAC-MROSS-01` has an ES launchd → xpcproxy → Terminal sequence. `MAC-MROSS-02` shows iTerm2 and its helper before login and zsh. The native process start time persists across successive executable changes within the same PID, and the eCAR process UUID persists across fork and exec representations of one lifetime.
- macOS file activity distinguishes actual file identity across create, modify, unlink, and rename. The two Mac SSH sessions also align Unified Log source addresses and ports with endpoint FLOW and session records, and the two native login messages show different authentication methods.

## Detailed Analysis

### Scope and correlation criteria

I examined the Windows Security, Sysmon, and eCAR files for ten hosts, the syslog and available bash history files for 11 Linux hosts, and both Mac hosts’ Endpoint Security, Unified Log, zsh history, and eCAR files. I used Zeek connection records for the web server’s blocked SYN sample. Host references below omit the shared DNS suffix. Times are UTC on November 2, 2026. I used exact process GUIDs, eCAR process UUIDs, host-local PID and image pairs, login IDs, or traffic tuples as appropriate to the source. Realism findings rely on positive record relationships within the visible interval.

### Windows process and logon lifecycles

On `WS-PPATEL-01`, Sysmon 1 record `739645` reports `SearchFilterHost.exe`, PID `5868` and parent `SearchIndexer.exe` PID `5216` at `13:00:43.8335424Z`. Security 4688 record `358233` reports the same process at `13:00:43.9165088Z` with PID `0x16ec`, parent `0x1460`, and SYSTEM logon ID `0x3e7`. Its eCAR PROCESS CREATE is at `13:00:43.962Z` with the same PID, parent and executable. The displayed SearchFilterHost file version is `10.0.22621.1` on this host. The dominant versions elsewhere distinguish the two domain controllers’ `10.0.20348.1` from the Windows file server’s `10.0.17763.1`. Named executable paths generally keep their Sysmon hashes consistent within a given version. Versionless records are evaluated separately from version-labeled binaries.

The Windows authentication records show types 2, 3, 5, 7, 9, and 10. As examples, `WS-PPATEL-01` Security records `358443`, `359330`, and `359538` carry the same user's logon ID `0xd957464` for interactive sign-in and later unlock logging, with two adjacent 4801 entries identifying terminal session 2. `DC-01` has 140 matched type 3 start/end pairs for 142 visible type 3 logons. Windows service identities such as SYSTEM use well-known LUIDs and may be visible through the entire window.

The remote interactive process chain has coherent order. On `DC-01`, the inbound FLOW for `10.10.1.35:56874` is at `13:53:15.961Z`. Sysmon records `3289726` and `3289727` report session 6 `smss.exe` and `winlogon.exe` before Security 4624 record `28247790` at `13:53:23.5132543Z`. Sysmon then shows the same session's `userinit.exe` at `13:53:24.0788751Z` and its `explorer.exe` child at `13:53:30.2103447Z`. This is one of the 13 tuple-matched logons in the narrowly distributed pre-authentication interval.

### Linux daemon, shell, and flow observations

Exactly 52 of 53 `sshd` accepted-authentication records have one destination eCAR inbound TCP/22 FLOW and one eCAR LOGIN for the same source address and port within 60 seconds. Each of those 52 FLOW records precedes LOGIN. A `MAIL-CLIN-01` accepted authentication on source port `60124` is the exception to this join. The source file records the TCP connection, acceptance, and PAM open. The collection scope allows a gap in the endpoint counterpart. Bash histories also show different activity counts and gaps across users and hosts. For example, the `marcus.chen` history contains 56 time-stamped entries on `MAIL-CLIN-01` and seven on `DB-PROD-01`. These are observations of stored commands. I used the daemon and endpoint records to establish session and process activity.

The Linux SSH closing concentration persists when restricting the sample to a PAM close on the same host and same sshd PID after an `Accepted` record. There are nine closes in minute 00 and 13 in minute 01, with corpora from eight servers contributing pairs. The median paired duration is about 40 minutes. This aligns with a recurring hour boundary more closely than with a single session-duration policy. Ten Linux logs also each show 36 identical sysstat CRON bodies, at one fixed minute offset per host every ten minutes, with execution timestamp fractions ranging from 21 to 337 ms after the minute. Shared sysstat configuration is a credible explanation for CRON alone. The four-message `irqbalance` vocabulary and concentration of SSH closes are separate signals.

On `WEB-EXT-01` the 899 SYN denials have plausible 40-, 52-, or 60-byte logged IP lengths. At `13:00:15.537088Z` line 1 reports `45.33.26.161:45021` to `10.10.3.10:80`, `TTL=55`, `LEN=52`, and `WINDOW=1024`. Across that source IP's 181 records, all preserve that TTL and length while 67 show window 1024, 60 show 14600, and 54 show 65535. The overall window totals are 289, 303, and 307 respectively. Network sensor correlation is plausible. Each denial matches a `zeek-dmz/conn.json` TCP tuple within three seconds with `conn_state=S0` and `history=S`, in agreement with a visible client SYN and no response. The synthetic indicator comes from the port and header-value distributions.

### macOS process images, policy, and file lifecycles

The supplied ES payloads declare schema version 1 and message version 11. They show notification action type 1 for the observed exec, fork, and exit events. I used the observed process identity and lifecycle relationships. The export provides limited evidence for exact macOS release or native serializer implementation.

On `MAC-MROSS-01`, ES sequences 19–22 show Terminal PID `29954` spawning PID `29955`, which execs `/usr/bin/login` while retaining its start time. PID `29955` forks `29956`, which execs zsh. The shell's POSIX session ID, `29955`, is distinct from its audit session ID, `100003`. The repeated fork timing is visible specifically on that zsh parent. The independent `MAC-MROSS-02` burst from zsh PID `88417` has forks at `15:30:55.965208104Z`, `15:31:17.965208469Z`, and `15:31:58.965208600Z`, yielding 22- and 41-second increments with only 365 ns and 131 ns residuals. The recurring pattern uses different fractional anchors per burst. It is consistent with a rendering workflow that starts from relative whole-second times. On each host, the ES wall-clock values and `mach_time` advance at the same 24 MHz conversion within one tick across all 167 records. A collector may use a shared clock conversion, so I gave this latter observation no separate weight.

For the `MAC-MROSS-01` inbound SSH session, the eCAR FLOW at `16:02:02.126Z` and the Unified Log acceptance at `16:02:08.566504Z` identify `10.10.1.42:63944`. The ES session process is PID `49188`. The observed shell PID `49201` is created after authentication, reaches the zsh image at `16:02:08.675458810Z`, and exits at `16:17:59.411717181Z`. The eCAR session has matching LOGIN/LOGOUT identity `0x899e979` at `16:02:10.322Z` and `16:18:12.752Z`. The LOGOUT describes the normalized remote-session lifetime at a different recording point from a POSIX process exit.

On `MAC-MROSS-01`, the Unified Log policy message at `15:42:09.009673Z` identifies PID `47104` and an application path. It provides affirmative rejection wording. The inspected ES and eCAR records contain no successful process execution for that PID and path. Separately, eCAR records on both Macs attribute creation and later deletion of an endpoint inventory launch-daemon plist to long-lived root shells. Those observations establish file actions and actor identity. A job’s registration, activation, and unload require their own evidence. The VS Code activity on `MAC-MROSS-01` provides an independent file-identity check. The first `review-notes.md` is unlinked at `14:42:07.049419747Z` with inode `4398046511105`. A temporary file with inode `4398046511106` is renamed into that path at `15:40:43.953903125Z`, and the later close at `16:20:22.450898837Z` retains the replacement inode.

## Synthetic Indicator Summary

| Category | Source family | Affected scope | Weight in the score |
|---|---|---|---|
| `distribution_texture` | macOS ES and zsh history | Three bursts spanning both Macs | High. Separate interactive fork clusters share fractional timing far below typical scheduling variation. |
| `distribution_texture` | Linux sshd and PAM | 22 of 46 paired closes across the eight-server sample | High. Session closing times collect just after the hour despite broad durations and distinct opening times. |
| `distribution_texture` | Linux irqbalance | All 11 Linux hosts, 500 messages | Moderate. Four message bodies per host recur across disparate roles and volumes. |
| `distribution_texture` | Linux UFW kernel syslog | 899 denial records, 12 observed source IPs | Moderate. Port uniqueness and the uniform three-value TCP window pool reinforce one another. |
| `distribution_texture` | Windows Security and eCAR | 13 RDP joins across five destination hosts | Low to moderate. The flows precede authentication, with a two-second-wide gap band across every join. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows fields, Linux daemon identities, and macOS process and file metadata are generally coherent within the observed schemas.
- **Temporal patterns:** 5 — The macOS fractional anchors, clustered Linux SSH closes, and narrow Windows RDP delays recur across endpoint roles.
- **Cross-source correlation:** 9 — Windows process, SSH transport and session, and Linux firewall-to-Zeek matches preserve the relevant identities and sequence.
- **Behavioral realism:** 7 — Endpoint software and user activity vary by role, with an overly small Linux daemon message pool and signs of scheduled session behavior.
- **Environmental consistency:** 8 — Directory services, shares, mail, workstations, and Mac paths show distinct host roles and plausible collection.

## Recommendations

If these records were synthetic, the following changes would improve them.

- Preserve the shell history's actual timestamp precision while giving native macOS process events their own observed or modeled scheduling times. Compare the distribution of fractional-second differences for repeated interactive forks on both hosts.
- Generate Linux session closes from each session's activity, disconnect, idle policy, or other demonstrated cause. Validate the resulting distribution by host, minute of hour, and paired session duration.
- Give irqbalance messages state for hardware topology, affinity hints, and completed balancing passes. Check message vocabulary and recurrence on the highest-volume hosts.
- Keep scan sender behavior internally consistent over time. Validate TCP options, window sizes, IP lengths, and source-port reuse per sender while preserving the credible UFW-to-Zeek tuple match.
- Preserve transport-before-authentication ordering for RDP and validate the delay distribution against differences in client, authentication, and observed network conditions.
