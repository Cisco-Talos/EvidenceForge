# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 89  
**Synthetic-Confidence Score:** 76

## Executive Summary

The Windows process trees and the Linux and macOS SSH records mostly hold together across native logs, eCAR and network evidence. Three terminal-attached SSH commands with zero-second zsh history durations lived for 9–16 minutes, and every Linux host's irqbalance stream reduced to the same four message shapes. Timestamp construction on both Macs adds weaker evidence because an export can derive wall time from a monotonic clock.

## Evidence For Synthetic

- [contract_gap] Both `zsh_history/maya.ross.zsh_history` files assign an elapsed duration of zero to every entry, including three exactly matched terminal-attached SSH executions. On MAC-MROSS-01, lines 8 and 19 match Endpoint Security (ES) exec sequences 72 and 149 and lifetimes of 648.762 and 536.969 seconds. On MAC-MROSS-02, line 11 matches ES exec sequence 99 and a lifetime of 970.890 seconds. The argument vectors match, and each process has a TTY and a corresponding Zeek connection lasting minutes. A history exporter could zero durations, but these records present the values as ordinary populated extended-history durations.
- [distribution_texture] All 11 Linux hosts emit exactly four distinct `irqbalance` message bodies apiece, omitting only the syslog headers from the comparison. Each host uses the same four message shapes with host-local values. WEB-EXT-01 has 107 rows divided 31/18/30/28 across those shapes, FILE-LNX-01 has 67 divided 30/14/12/11, and APP-INT-01 has 70 divided 16/16/20/18 when aligned by message shape. The pattern also appears on Linux desktops. Stable irqbalance output is plausible on a single host. The same four-message mixture spanning servers and workstations is the informative feature.
- [distribution_texture] Across all 167 ES rows per Mac, the relative wall timestamps follow one 24 MHz monotonic-to-wall mapping per host to roughly 42 ns across nearly six hours. The five Unified Log rows extend each mapping to within the presented microsecond precision. This is consistent with timestamp derivation in a renderer or export. It is a supporting signal, not proof of the data's origin.
- [environment_or_collection_plausibility] The same desktop-integration snap appears repeatedly in syslog across a file server, integration server, monitoring server, proxy, public web server and Linux workstations. FILE-LNX-01 references `snapd-desktop-integration` in 11 of 70 snapd records, beginning at 13:03:02.375391Z. WEB-EXT-01 has seven of 92 such references, beginning at 13:01:02.202939Z. A common image could explain this, so the finding is weaker than the irqbalance texture and the history duration discrepancy.

## Evidence For Real

- The Windows channels carry stable process identity. On DC-01, Sysmon 1 record `3288914` at 13:01:11.8755431Z, Security 4688 record `28245303` at 13:01:12.1022441Z, and eCAR `PROCESS/CREATE` at 13:01:11.921Z agree on `WmiPrvSE.exe`, PID 3564 and its parent PID 2340. `services.exe` to `svchost.exe` on FILE-SRV-01 and `csrss.exe` to `conhost.exe` on WS-SMARTINEZ-01 also join cleanly.
- Windows interactive, unlock, service and network logons have different roles and lifetimes. On WS-DRAMIREZ-01, a type 2 logon at 13:10:38.6901983Z is followed by three type 7 events under the same user session. DC-01 has a median 11.83 seconds among 140 paired type 3 sessions and a 782.75–2968.89 second range among its three paired type 10 sessions.
- Linux records show local role differences and credible activity. FILE-LNX-01 has Samba audit open, read and close records for one document under PID 2774665 from 13:15:01.777138Z to 13:15:02.113241Z. WS-LNGUYEN-01 shell history includes 10 `git`, seven `emacs` and five `docker` invocations among 61 entries, while its named-user history on DB-PROD-01 includes `pg_isready`, `psql` and `mysql`.
- On MAC-MROSS-02, the 14:24 SSH connection appears in Zeek before the inbound eCAR flow. Unified Log then records sshd-session PID 210 accepting the same source tuple, followed by ES session-child and shell evidence and a successful normalized login. The native process record retains audit session and execution-image transitions that could easily have been flattened away.

## Detailed Analysis

### Scope and collection

The observed endpoint window is approximately 13:00–19:00 UTC on November 2, 2026. I parsed Security and Sysmon XML and eCAR records on ten Windows hosts, syslog and eCAR on eleven Linux hosts, and ES, Unified Log, eCAR and shell histories on both Macs. I inspected Zeek only to join specific endpoint tuples. I used host and channel data to infer workstation, directory, mail, file, database, application, web and monitoring roles. I used Windows executable versions as build-family clues and the `jammy` apt origins as evidence of Ubuntu 22.04-family software on some Linux hosts. Both Mac ES streams declare message version 11, which I treated as an ES message version. The supplied records did not establish an exact macOS product build. I did not extrapolate daily user routines from one business-hours slice or score absent event families.

### Windows process, session and system activity

I joined Sysmon Event 1 to Security 4688 and eCAR `PROCESS/CREATE` on host, PID and case-insensitive image path within two seconds. Of 895 Sysmon creates, 893 had a Security match and 885 had an eCAR match. The 900 total 4688s and 892 eCAR creates also show small collection asymmetries. Where a Sysmon create and termination were both available, a subsequent Sysmon activity row did not occur more than one second after termination under the same GUID. I also checked visible created parents for image and temporal consistency. The few visible starts with only a subset of companion sources are compatible with selective collection.

System activity has identifiable ancestry. On WS-AJOHNSON-01, the WinSxS servicing-stack `TiWorker.exe` creation at 13:02:25.9758873Z in Sysmon and 13:02:26.0797236Z in Security uses PID 5268 and a `svchost.exe` parent. On FILE-SRV-01, Sysmon 1 record `1644287` at 13:04:56.1947803Z shows `services.exe` PID 3320 parenting `svchost.exe` PID 4788, also visible in 4688 and eCAR. Hash tuples for `taskhostw.exe` are stable within visible `10.0.19041.1`, `10.0.22621.1`, `10.0.17763.1` and `10.0.20348.1` version groups, with different sets between versions. Workstation explorer children vary by host. WS-SMARTINEZ-01 includes Outlook, Dropbox, Chrome and enterprise client applications, while the reviewed servers are primarily system process trees.

For authentication I distinguished service-account identifiers and type 7 unlock reuse from distinct login sessions. WS-MCHEN-01 Security 4688 shows a `marcus.chen` process under `0x6c86005` at 13:12:55.7658204Z, well before that ID's visible type 7 unlock at 17:54:41.6045736Z. A prior session can explain that sequence. I did not force-pair service logons using shared built-in LUIDs. Security log clearing on DC-01 also provides context for its late channel-record-ID reset.

### Linux host activity and SSH

FILE-LNX-01 supplies a full SSH sequence for `priya.patel` on source port 65123. Zeek `CerI2rEKcNEYCEu1hm` starts at 14:02:22.063646Z, SSH logs the incoming connection at 14:02:27.435203Z, accepts a public key at 14:02:29.555951Z, and opens PAM at 14:02:29.638350Z under PID 2794047. The eCAR inbound flow and login occur on opposite sides of the auth record, as expected after allowing for endpoint and network timing differences. Other servers record both password and public-key authentication, failed attempts, and sessions continuing across visible bounds. I did not treat small differences between syslog and eCAR timestamps as lifecycle failures. APP-INT-01 and FILE-LNX-01 also show six regularly scheduled sysstat entries per hour, with different phase minutes. The scheduler's fixed cadence is expected.

The daemon texture is more revealing than the cron cadence. Linux hosts from different roles repeat a balancing-pass result, device classification, affinity hint and skipped-IRQ message using one device/IRQ and a small fixed parameter set on each host. For example, APP-INT-01 at 13:06:48.867141Z logs IRQ 16 on `ahci`, while FILE-LNX-01 at 13:23:41.599689Z logs skipped IRQ 86 on `mlx5_comp1`. Every host has all four shapes despite the range from six entries on WS-OHADDAD-01 to 107 on WEB-EXT-01. A shared filter restricted to those messages could produce this shape. The logs do not indicate that such a filter was configured. I counted occurrences within the visible daemon outputs and did not infer that other Linux sources had to be present.

### macOS evidence and execution lifecycles

The Mac files represent three distinct kinds of evidence, plus normalized eCAR. The ES export shows fork, successful exec notifications and exit by PID and audit-token fields. Unified Log provides application and policy messages. Extended zsh history provides an independently interpretable command-start time and duration. On MAC-MROSS-01, ES sequences 20–22 show Terminal's child becoming `login` and its child becoming `zsh`, with changing PID versions across exec while PID stays constant on each exec transition. On MAC-MROSS-02, the SSH handler PID 210 becomes `sshd-session` in the same process lifetime. At 14:24:36.538885Z Unified Log reports accepted authentication from 10.10.1.41:49432, ES sequence 58 shows the same handler with audit user 501 and audit session 100003 at 14:24:36.601840025Z, and eCAR login follows at 14:24:37.274Z. Audit session 100003 and normalized logon ID `0x138a4eb3` are different identifiers.

For the duration comparison, I matched same-second start time and full argument vector between each SSH history entry and ES exec, verified terminal presence, and paired exit by PID and PID version. In all three commands the recorded invocation shows no background request. I joined the client flows to corresponding Zeek tuples as an independent duration check.

| Host and history line | Native exec and exit UTC | ES PID | Native process duration | Zeek core |
|---|---|---:|---:|---|
| MAC-MROSS-01 line 8 | 14:24:11.198302717Z to 14:34:59.960736839Z | 38272 | 648.762 s | `CMpBIF5TXpAordeenzf`, 635.378 s |
| MAC-MROSS-01 line 19 | 17:02:02.964537061Z to 17:10:59.933723688Z | 60088 | 536.969 s | `CkgOVuxCuFXpoI78EpQ`, 526.165 s |
| MAC-MROSS-02 line 11 | 16:01:48.534008378Z to 16:17:59.423670985Z | 17360 | 970.890 s | `CE24N6RHLxB6L2ip4z`, 958.885 s |

The difference between process and transport durations is expected because the process can run before TCP opens. The discrepancy is between those durations and a recorded zero seconds in the history. Short commands can genuinely round to zero. Here all 42 history rows use zero, including the three long-lived foreground SSH commands.

I compared the wall time delta from each host's first ES event with the corresponding `mach_time` delta divided by 24,000,000. MAC-MROSS-01's residuals were −23 to +18 ns and MAC-MROSS-02's were −22 to +19.33 ns. The continuity is compatible with an exporter storing both representations of a single clock. I assigned it limited weight without independent collector provenance. ES and eCAR process-state fields agreed where both supplied them across 318 matched Mac fork, exec and exit observations. The repeated PID versions and credentials were treated as positive coherence, not as an authenticity defect.

MAC-MROSS-01 Unified Log records an AppleSystemPolicy rejection for PID 47104 and the MeetingAssist executable at 15:42:09.009673Z. I found no successful ES exec or process-create eCAR for that PID/path. The policy line is evidence of the rejection, not execution or a child outcome. Likewise, the ES create, modified close and rename under Code PID 32785 at 15:40:43 support a file-save operation. They do not establish job registration, job activation or a launched process. These visible paths did not produce a policy or launch lifecycle contradiction.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on synthetic-confidence score |
|---|---|---|---|
| contract_gap | zsh extended history, ES, eCAR and Zeek | Both Mac exports, 42 zero durations and three tied to known long foreground processes | High. Three separate identity and duration joins demonstrate a consistent mismatch rather than simple timing noise. |
| distribution_texture | Linux syslog irqbalance | Eleven hosts of different roles, six to 107 records per host | High. Each host's entire stream uses the same four shapes with fixed host parameters. |
| distribution_texture | ES and Unified Log clocks | Both Macs over nearly six hours | Low to moderate. Near-tick-exact time conversion suggests a derived representation and can also result from export behavior. |
| environment_or_collection_plausibility | Linux snapd syslog | Multiple server roles and workstations | Low. Repeated desktop-integration maintenance on servers is compatible with a common image. |

## Realism Score by Category

- **Field format accuracy:** 8 — Windows native fields and Mac process identities are largely coherent, with a repeated misleading duration in the populated shell-history field.
- **Temporal patterns:** 6 — The main activity joins have plausible order and duration, while extended history drops long durations and the ES timing follows an unusually exact mapping.
- **Cross-source correlation:** 8 — Native Windows and normalized process identities align, and the inspected SSH sessions link coherently across host and network sources apart from the history duration.
- **Behavioral realism:** 7 — Different users and host roles have credible application and command mixes, while background daemon behavior repeatedly uses four fixed message shapes.
- **Environmental consistency:** 7 — The visible workstation and server activity largely fits their roles, with repeated desktop snap maintenance across infrastructure hosts.

## Recommendations

- If this were synthetic, populate extended zsh duration from the observed foreground command lifecycle at native whole-second resolution. Preserve an explicit indication of unavailable duration if the history export drops it.
- If this were synthetic, derive Linux IRQ messages from the devices, affinity masks, workload and logging configuration of each host. Include the changes and repeated observations that those conditions actually produce.
- If this were synthetic, follow the source-specific clock semantics for ES timestamps and Unified Log exports. When one clock is converted into another representation, preserve that export behavior consistently and identify the applied conversion in accompanying source metadata.
- If this were synthetic, tie snapd maintenance to the software explicitly installed on each modeled host. Preserve a shared image where intended so cross-role package overlap has a consistent basis.
