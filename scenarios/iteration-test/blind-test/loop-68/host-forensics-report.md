# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 84  
**Synthetic-Confidence Score:** 72

## Executive Summary

The endpoint data looks like a carefully modeled mixed-platform environment. Process identities, privilege changes, file replacements, and remote-session lifecycles hold together across sources, while exact macOS timestamp derivation and unusually bounded Windows and Linux timing favor synthetic generation or substantial export-time reconstruction. A real fleet with synchronized collectors, standardized builds, and aggressive sanitization could account for some of these traits.

## Evidence For Synthetic

- [distribution_texture] The two macOS Endpoint Security exports share a precise timestamp rule. Across all 347 ES messages, subtracting `mach_time / 24,000,000` from wall time yields a single offset per host with a total spread of about 41 nanoseconds, one clock tick, over nearly six hours. Inferred offsets are 2026-10-21 12:16:08.599319 UTC on MAC-MROSS-01 and 2026-10-06 12:58:21.625101 UTC on MAC-MROSS-02. The five Unified Log rows fit the respective offsets within their one-microsecond displayed precision. This shows a fixed arithmetic relationship across the exports. A collector that reconstructs timestamps on export could produce the same result.
- [distribution_texture] All five CREATE notifications in MAC-MROSS-01’s `macos_endpoint_security.ndjson` reproduce the event wall time truncated to microseconds in every inode timestamp. For example, line 89 records `15:40:43.810295383Z` and the destination file’s access, modification, change, and birth times are all `15:40:43.810295000Z`. The same equality holds on lines 64, 66, 142, and 152. Equal timestamps within a newly created inode are reasonable. Matching every stat snapshot to the ES event with the same truncation rule is additional evidence of constructed timestamps, with a small sample from one actor.
- [distribution_texture] All 914 matched Windows process creations have Security 4688 `SystemTime` later than Sysmon Event 1 `SystemTime`, by 35.2 to 648.9 ms across ten hosts. The median difference is 138.1 ms. Every Sysmon Event 1 PID is unique within its host over this slice, although values move up and down and many observed processes exit. Different provider write paths and a selected channel export could explain either observation. I give some weight to their combination across servers and workstations.
- [distribution_texture] On eight Linux hosts, all 54 observed OpenSSH acceptance messages lead to the same-PID PAM session-open line in 49.9 to 177.9 ms across password and public-key authentication. One example is APP-INT-01’s PID 3384855, which accepts at `13:18:44.903674Z` and opens PAM at `13:18:44.979510Z`. A standardized PAM configuration can make host timings similar. The compact range across server roles adds modest weight alongside the other source timing patterns.
- [contract_gap] Both macOS SSH captures preserve identities across ES and eCAR, but the normalized exit order differs from native ES for the same two SSH daemon lifetimes. On MAC-MROSS-01, ES records child PID 49192 exiting at `16:17:59.828830721Z` before parent 49188 at `16:17:59.997551927Z`. eCAR gives the parent `16:18:01.109Z` and the child `16:18:01.405Z`. MAC-MROSS-02 shows the same reversal for parent 219 and child 234. Differential collection latency can account for this, so it carries little weight on its own.

## Evidence For Real

- WS-EBROOKS-01 has a credible interactive Windows process tree. Sysmon records 359543, 359545, and 359546 show SYSTEM's `winlogon.exe`, the user’s `userinit.exe`, and `explorer.exe` in terminal session 2. The interactive `0xb7caa98` LogonID carries into Explorer-launched VPN and Outlook processes and repeats in Security lock and unlock activity later that day.
- Windows server and workstation records exhibit different operating patterns. Sysmon reports predominant system-image versions `10.0.20348.1` on the DCs, `10.0.17763.1` on FILE-SRV-01, and `10.0.19041.1` or `10.0.22621.1` on workstations. Hash sets stay stable for each observed host and image path. Sysmon shows session-0 COM surrogate activity as well as interactive Office, VPN, browser, and admin-console activity.
- Linux login and daemon logs have plausible local context. APP-INT-01 joins SSH acceptance and PAM to systemd-logind session 246 and eCAR’s SSH session from `10.10.1.21:60295`. DB-PROD-01’s `multipathd` and database utilities, FILE-LNX-01’s Samba messages, and WS-LNGUYEN-01’s GNOME and developer tooling fit distinct inferred roles.
- Both Mac records handle successive executable images within a single process lifetime. MAC-MROSS-01 PID 29954 progresses from launchd to xpcproxy to Terminal with increasing native pidversions and stable start time. MAC-MROSS-02 has an iTerm server and ShellLauncher between the graphical app and zsh. eCAR preserves a lifetime UUID while identifying each exec separately.
- The observed Mac SSH network and authentication order is coherent. For the `10.10.1.42:49665` connection to MAC-MROSS-01, Zeek starts the flow at `16:02:00.408040Z`, Unified Log records public-key acceptance at `16:02:06.477324Z`, and ES shows the authenticated audit session and zsh by `16:02:06.600497658Z`. The reverse flow uses keyboard-interactive authentication and has the same relationship between transport, authentication, and shell.
- The Mac editor shows both in-place edits and temporary-file replacement. The temporary path in MAC-MROSS-01 ES lines 89–91 has inode `4398046511704`, which remains visible on `review-notes.md` at the `16:20:22.450898837Z` modified close. At `17:53:15.722098720Z`, another rename replaces that older inode. Multiple logical saves produce different, coherent file lifecycles.

## Detailed Analysis

### Scope and collection

The main observed interval is 2026-11-02 from approximately 13:00 to 19:00 UTC. I parsed all 17,496 Security and 11,421 Sysmon XML events from ten Windows hosts, the eleven Linux syslog streams, both macOS ES and Unified Log streams, and the endpoint eCAR records. I sampled shell histories for user and host mix and checked selected network tuples in `zeek-core/conn.json`. The Mac exports declare schema 1 and ES message version 11. The histories contain version-query invocations, which supply no OS release result. I based Mac judgments on the supplied fields and related observations, with no release-specific schema defect asserted.

### Windows process and session lifecycle

I joined Security 4688 to Sysmon 1 within six seconds using host, PID, and case-insensitive image path. That matched 914 of 916 Security creations, with matching parent PID and command-line fields in all 914 pairs. An equivalent eCAR process-create join matched 902 of 916. Among Sysmon records with a visible parent CREATE, all 211 joins agreed on parent PID, image, principal, and ordering. For GUIDs seen in both a Sysmon creation and termination, I found no termination before creation. Example process records on WS-EBROOKS-01 include Sysmon 359542 and Security 949150 for `smss.exe` PID 4028, with native header timestamps `13:04:54.1134388Z` and `13:04:54.1804197Z`.

Security 4624 contains service, network, interactive, unlock, remote interactive, and new-credentials types. I joined 366 of 371 4634s to an earlier 4624 using host, target principal, LogonID, and type. The 349 matched network logons have a median 11.75-second visible lifetime and a multi-hour tail. All 15 remote-interactive pairs have visible start and end, and their durations range from about 15 minutes to 2 hours 54 minutes. Five 4624 unlocks carry the existing login identity where it is visible. For example, WS-EBROOKS-01 Security 949153 records local interactive login at `13:04:56.0403136Z`. Records 949477, 949506, and 949507 capture lock, type-7 logon, and unlock on the same LogonID later. On DC-01, Event 1102 at `18:42:20.7315712Z` explains the abrupt Security record-ID reset to 1. Adjacent records 2 and 3 follow in order.

For a remote-interactive cross-check, WS-MCHEN-01 eCAR records `mstsc.exe` PID 8828 at `15:33:24.815Z`, then an outbound RDP connection from `10.10.1.31:50938` to `10.10.2.11:3389` at `15:33:28.326Z`. The outbound FLOW lacks process attribution, so the nearby client launch only supplies context. Zeek UID `C6ATXbX6GyXgT4Bm13` records the same tuple with state `SF`. DC-02 records an inbound eCAR FLOW at `15:33:28.800Z`, eCAR login at `15:33:35.813Z`, and Security 4624 type 10 at `15:33:35.8479108Z` with LogonID `0xc7ac53d`. The joined records support transport before authentication.

### Linux authentication and background activity

There are 54 visible same-PID SSH accept/PAM-open pairs and 44 matching same-PID closes. Close-only examples near the start, such as APP-INT-01 PID 3373205 at `13:15:57.593595Z`, are compatible with sessions predating the collection window. APP-INT-01 PID 3384855 closes its PAM session at `14:01:25.277774Z`, about 42 minutes after opening. The available Linux sources show full acceptance and open sequences, preauthentication disconnects, and host-appropriate applications. On LT-MRIVERA-02, PID 3429434 ends an attempted login at `14:30:50.591932Z` with a preauthentication disconnect. Its lifecycle distinguishes transport from session creation.

Ten syslog hosts carry 36 sysstat CRON rows each, with staggered schedules at minute 5 or 6 modulo ten and individual subsecond delays. On APP-INT-01, CRON at `13:05:00.279496Z` shares PID 3380376 with a `/bin/sh` eCAR process creation whose parent is `/usr/sbin/cron`. The scheduled cadence and matching child provenance are plausible under a shared package or fleet configuration. The selected history files distinguish Linux developer tooling on WS-LNGUYEN-01 from database work on DB-PROD-01. The short window supports an observation about role-specific activity and leaves daily routine uncertain.

### macOS process, session, and file evidence

ES `fork`, `exec`, and `exit` notifications preserve native process lineage. On MAC-MROSS-01 at `13:07:32Z`, PID 29954 keeps a start time across two execs with pidversions 2486906 through 2486908. Its `xpcproxy` identity transitions from effective UID 0 to 501 before the Terminal image, while the later login child can enter and leave a privileged image before zsh. eCAR represents the credential changes separately from exec. POSIX group or session IDs, audit session `100002`, and eCAR LogonID `0x7316928` describe separate identities.

For the reverse-direction SSH records, ES reports an sshd-auth process of effective UID 75 before it exits and shows the parent bind to audit session `100003` around authentication. The native `sshd-session` parents and user shells exit within about 1.5 seconds of the corresponding Zeek flow ends. Normalized eCAR logouts follow about 10 to 11 seconds after those ends and after the process terminations. This is consistent with a separate session-close observation. The two normalized daemon exit inversions warrant the timing caveat above.

The MAC-MROSS-01 Unified Log row at `15:42:09.009673+0000` comes from AppleSystemPolicy in kernel PID 0 and reports that security policy would disallow MeetingAssist at PID 47104. The supplied ES and eCAR records contain no successful exec or process creation for that PID and image that would contradict the policy message. Both Macs have eCAR file creation and later removal of the endpoint-inventory plist, attributable to persistent shell identities 31082 and 89632 respectively. These observations establish file operations. The records leave job registration, activation, and unload unresolved. The supplied native and normalized logs use different collection scopes, so the event-family presence alone has no bearing on the score.

## Synthetic Indicator Summary

| Category | Source family | Scope | Weight in score |
|---|---|---|---|
| `distribution_texture` | macOS ES and Unified Log | 347 ES messages and five Unified Log records on two Macs | Strongest indicator. Both exported time representations fit a common fixed arithmetic conversion on each host for the full observed window. A shared reconstruction step remains plausible. |
| `distribution_texture` | macOS ES file lifecycle | All five visible CREATE notifications on MAC-MROSS-01 | Supports the timestamp reconstruction inference. New-file timestamps all equal the event timestamp truncated to microseconds. |
| `distribution_texture` | Windows Security and Sysmon | 914 process joins across ten hosts | Moderate. A strictly one-sided bounded source delay accompanies zero in-host PID recurrences among observed creates. Provider behavior and selection can contribute. |
| `distribution_texture` | Linux OpenSSH and PAM | 54 accept/open pairs across eight hosts | Modest. Same-host open delays lie in a narrow range across different host roles and authentication methods. |
| `contract_gap` | macOS ES and eCAR | Two pairs of observed SSH daemon exits | Low. eCAR changes the native ordering of the same identified exits, which variable collector lag can explain. |

## Realism Score by Category

- **Field format accuracy:** 9 — Native headers, signatures, audit tokens, and source-specific identities are internally credible, with several exact timestamp relationships.
- **Temporal patterns:** 6 — Session lengths and scheduled work vary plausibly, while native and normalized clock relationships look constructed in several families.
- **Cross-source correlation:** 9 — Process, session, and transport identities agree in sampled joins, with two measurable Mac exit-order reversals.
- **Behavioral realism:** 8 — Distinct user tools, background activity, login types, and file lifecycles fit the implied roles.
- **Environmental consistency:** 9 — Host versions, user contexts, service placement, and sensor perspectives form a coherent mixed fleet.

## Recommendations

- If this were synthetic, model native monotonic, wall-clock, and inode timestamp sampling explicitly. Preserve source precision and give the renderer sufficient information to distinguish event time, file-stat time, and collector time.
- If this were synthetic, calibrate provider write delays and PID reuse on independent endpoint samples by OS version and workload. Include the natural tails and occasional timing reversals where supported by those samples.
- If this were synthetic, calibrate successful accept-to-PAM-open latency against each modeled authentication stack and host type. Keep a consistent contract for eCAR event time and collector observation time so close-order differences are interpretable.
