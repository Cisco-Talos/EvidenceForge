# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 96  
**Synthetic-Confidence Score:** 86

## Executive Summary

The endpoint records have credible process trees, session lifecycles, and file identities across Windows, Linux, and macOS. The strongest synthetic signatures sit in the macOS export fields. Every machine tick value in both native-style exports lies on the same microsecond grid as its wall time, and five separate file births use consecutive inodes starting at an exact power of two. Repeated ordering differences between Linux SSH logs and eCAR add independent evidence, though different timestamp semantics could explain part of that pattern.

## Evidence For Synthetic

- [distribution_texture] All 354 records across the two macOS Endpoint Security and Unified Log export pairs obey the exact relation `machine ticks = 24 × UTC epoch microseconds + host-specific constant`. Each tick value is divisible by 24. This is stronger than agreement between two clocks. Both exports present finer-grained machine counters yet show consistently rounded or reconstructed values, even across distinct event providers and recording paths. An exporter that deliberately requantized native counters could produce the same pattern.
- [distribution_texture] On `MAC-MROSS-01`, all five Endpoint Security `create` records for different user files received consecutive inode values from `4398046511104` (`2^42`) to `4398046511108` on device `2876`, from 14:39:29.808867 to 18:32:10.350172 UTC. Repeated closes and renames preserve these values, so the signature concerns how distinct file identities are assigned. A stable remapping during export could also explain it.
- [contract_gap] Of 55 Linux SSH success joins between `syslog.log` and `ecar.json`, 26 eCAR `USER_SESSION/LOGIN` timestamps precede the same host's OpenSSH `Accepted` message, including 21 by more than 50 ms. `LOG-MON-01` shows five of five early, including `aisha.johnson` at 17:26:29.891 for source port `60061`, before OpenSSH acceptance at 17:26:30.742135 and PAM session opening at 17:26:30.867095. Separately stamped collectors can invert nearby records, so this is a repeated timing inconsistency with a plausible production explanation.
- [environment_or_collection_plausibility] Ten Linux hosts spanning application, mail, file, proxy, perimeter web, laptop, and workstation roles each have exactly 36 `CRON` records for the same `sysstat` collection job, and every recorded `CRON` row on those hosts belongs to that single job. The scheduled cadence itself is credible. The same narrow observed inventory across divergent roles is the artifact, with a central allowlist or common operating-system image as a plausible explanation.
- [weak_signal] Across all ten Windows hosts, each of the 1,048 matched Sysmon 1 and Security 4688 pairs placed Security `TimeCreated` 35.157–649.211 ms after Sysmon `TimeCreated`, with a median of 141.527 ms. The one-sided bounded distribution is compatible with a consistent provider-delay policy. I gave it little weight because the two providers may timestamp different stages of reporting.

## Evidence For Real

- On `WS-AJOHNSON-01` the Security 4688 event `129948` and Sysmon 1 event `30296` record the same `dllhost.exe` PID `5124` and `svchost.exe` parent PID `4304`, using decimal and hexadecimal according to each source. eCAR independently expresses the same parent relationship. Sysmon 5 reuses the original ProcessGUID when the process terminates.
- `WS-MCHEN-01` ties interactive login, two lock/unlock cycles and eventual logoff to the same Windows logon ID. The domain controllers carry Kerberos service-ticket activity and much more short-lived network authentication than the workstations. `WS-AJOHNSON-01` and `WS-MCHEN-01` show more remote administration clients than the workstation of Diego Ramirez.
- Linux SSH records contain ordered connection, authentication, PAM and logind steps, with separate success and preauthentication failure paths. Host roles have distinct syslog texture. `FILE-LNX-01` has 149 `smbd_audit` records, `MAIL-EDGE-01` shows Postfix and Dovecot, and `DB-PROD-01` has 85 `multipathd` records.
- macOS records distinguish fork, successive exec images, exits, and effective-credential changes. macOS file operations preserve device/inode identity through a rename and yield a different identity when a replacement is moved over the same path. The two Mac-to-Mac SSH flows can be tied to endpoint direction, specific source ports, OpenSSH authentication method and session exit.

## Detailed Analysis

### Scope and collection

The supplied records cover roughly 13:00–19:00 UTC on 2026-11-02. I parsed the Security and Sysmon XML from ten Windows endpoints, compared their eCAR process rows, and inspected Linux syslog, available bash histories and paired eCAR records across 11 Linux hosts. I reviewed the two Mac exports as separate Endpoint Security, Unified Log, zsh history and normalized eCAR sources, and joined selected eCAR flows to Zeek TCP tuples. The Mac records advertise Endpoint Security message version 11. The exact OS build is unverified, and the findings use visible field values and relationships. I treated leading exits and trailing live sessions as collection-window boundaries.

### macOS clock and process identity

I converted each wall timestamp to integer UTC microseconds and subtracted 24 times that value from its machine counter. The residual stayed exactly `-43022039246383656` for all 167 records from `MAC-MROSS-01` and `-42990996039002424` for all 187 from `MAC-MROSS-02`. For example, `MAC-MROSS-01` Endpoint Security row 1 has `mach_time=24946987942152` at 13:00:26.430242000, and its Unified Log row 3 has `machTimestamp=25208603526072` at 16:02:07.079572. Both satisfy the same exact formula. The linear slope is plausible for machine time within a boot. The striking result is the complete absence of tick residue below one microsecond in any record on either machine. The inferred zero-tick wall times also precede recorded PID 1 start times by about 1.0 seconds on each host, which preserves a credible boot relationship.

At 13:12:08.061713 on `MAC-MROSS-02`, launchd forks PID `88414`. PID `88414` then execs xpcproxy and iTerm2, with consecutive pidversions `6461529`, `6461530`, and `6461531` across those states. The chain continues through iTermServer, login, ShellLauncher and zsh. The zsh process has immediate parent PID `88416` and responsible PID `88414`. For remote SSH on the same host, Zeek `C7Ymi5A20VZeWAGaX` shows TCP port pair `58356 → 22` at 14:24:26.771185. Inbound eCAR FLOW is at 14:24:27.358, Unified Log records keyboard-interactive/PAM acceptance at 14:24:32.785824, and Endpoint Security reports the user shell at 14:24:32.952836. The local shell has audit session ID `100003`, and the remote shell uses `100004`. PID `230` exits at 14:34:59.465091. These are coherent local and remote lifecycles with distinct Unix and normalized session identifiers.

### macOS file, application policy and launch items

On `MAC-MROSS-01`, Code PID `32785` creates `project-notes.md` at 14:39:29.808867, then closes it with size `947`. It creates and unlinks the first `review-notes.md` at 14:42, with inode `4398046511105`. The 15:40:43.953903 rename moves a temporary file with inode `4398046511106` into the `review-notes.md` path. Later closes on that path still report `4398046511106`. At 17:53:15.722098 a new temporary file with inode `4398046511107` replaces it. eCAR uses distinct file object IDs for the replacements and preserves their identities through rename. The separate roles of path and file object are well modeled. The sequential birth inodes across the whole set are the distribution flag.

The 15:42:09.009673 Unified Log line reports an AppleSystemPolicy rejection for MeetingAssist and refers to PID `47104`. The visible Mac process records do not substantiate successful execution or subsequent effects from that attempt. eCAR also reports creation and later deletion of `/Library/LaunchDaemons/com.meridianhcs.endpoint-inventory.plist` on both Macs. Those rows establish observed file operations. Launch-item registration, activation and unloading would require their own evidence and remain unverified.

### Windows process and session integrity

I joined Sysmon 1 to Security 4688 using host, numeric PID, case-folded image and nearest creation time, then checked the parent PID and image. All 1,048 Sysmon 1 rows paired to Security within one second, with agreement on the parent fields. 1,030 had an eCAR process creation within one second on the same PID and image. There were 828 visible Sysmon create/exit pairs using the exact ProcessGUID, with no inverted pairs. For the `WS-AJOHNSON-01` example, Sysmon 1 timestamps `dllhost.exe` at 13:02:04.8527450, Security 4688 follows at 13:02:04.9737224, and eCAR creates PID `5124` at 13:02:05.100. Sysmon 5 at 13:03:26.9502814 repeats GUID `{fd907e59-89cc-6ae8-2100-00001eca01e4}`.

On `WS-MCHEN-01`, Type 2 Event 4624 `948825` starts Marcus Chen's logon ID `0x6ce84e9` at 13:34:55.0492715. Events 4800/4801 bracket the unlocks, and Type 7 Event 4624 reuses that logon ID at 14:50:27 and 17:05:51. Event 4634 `949717` ends the Type 2 session at 17:48:35.4669464. Treating each unlock as a new session would produce a false mismatch. Across the Windows sample, domain controller Type 3 pairs typically last seconds, whereas remote and interactive sessions can last tens of minutes or hours. Windows shows the strongest host-level authenticity in this sample.

### Linux SSH and periodic background activity

I matched on host, principal, source IP and source port. All 55 visible OpenSSH acceptance messages had a corresponding eCAR success for the same tuple. The pattern differs by destination. APP-INT, DB-PROD and FILE-LNX always show eCAR later than acceptance. LOG-MON always shows eCAR earlier, and WEB-EXT does so in 9 of 11 joins. On `WEB-EXT-01`, OpenSSH accepts `maya.ross` on port `62864` at 14:31:56.928078. eCAR line 920 reports successful login at 14:31:56.542. The same four-tuple has a successful Zeek flow beginning at 14:31:47.075613 in `zeek-core/conn.json`. The network timeline supports the transport and independent timestamping remains a plausible explanation for the subsecond endpoint inversion.

By comparison, `APP-INT-01` records acceptance on source port `49188` at 15:01:40.910373, PAM opening at 15:01:41.026031, logind session `187` at 15:01:41.666643, and eCAR success at 15:01:41.975 with the same session ID. eCAR signs out the same logon at 16:00:30.835. The shell history contains varied command families and uneven spacing. Its timestamps are shell artifact evidence with second granularity.

For `CRON`, five hosts use minutes ending in 5 and five use minutes ending in 6. The 360 observations all fall within 0.040270–0.353750 seconds of the scheduled minute. The steady timing fits scheduled performance sampling. I assign modest weight to the workload-wide single-job composition because an organization-wide sysstat configuration or export filter could account for it.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| distribution_texture | macOS Endpoint Security and Unified Log | 354 records across two Macs | Highest impact. Machine counters occupy an exact shared microsecond grid with their wall timestamps across both export families. |
| distribution_texture | macOS Endpoint Security file observations | Five visible file births over nearly four hours on one Mac | High impact. Each distinct object receives the next inode from a precisely aligned starting value. |
| contract_gap | Linux OpenSSH syslog and eCAR | 26 of 55 same-host and same-tuple SSH login joins on five hosts | Moderate impact. The sign of the offset clusters by host, and some successful-login rows precede both authentication and PAM opening. |
| environment_or_collection_plausibility | Linux syslog | Ten hosts across distinct roles | Low impact. Identical narrow cron workload could reflect a fleet image or an export filter. |
| weak_signal | Windows Security and Sysmon | 1,048 process pairs on ten hosts | Low impact. The uniform direction and bounded provider delay are also consistent with provider behavior. |

## Realism Score by Category

- **Field format accuracy:** 8 — Native-style fields are populated consistently, with detectable machine-time quantization and unusually patterned file identities.
- **Temporal patterns:** 6 — Endpoint activity and session durations vary plausibly, with perfectly gridded machine clocks and host-specific SSH timestamp offsets.
- **Cross-source correlation:** 8 — Process, file, and flow identities generally agree, with repeated Linux authentication timestamp reversals in normalized records.
- **Behavioral realism:** 8 — User process trees, process credentials, session transitions and role-specific activity are credible.
- **Environmental consistency:** 8 — Host roles are well differentiated, with a narrow shared cron inventory across heterogeneous Linux hosts.

## Recommendations

- If this were synthetic, preserve the full-resolution machine tick counter separately from wall UTC and model each export's timestamp conversion explicitly.
- If this were synthetic, assign macOS inode identities from a plausible per-volume allocation history and preserve existing device/inode identity through rename and replacement.
- If this were synthetic, derive Linux authentication acceptance, PAM opening and eCAR login from the same event sequence. When a record carries observation time, retain it in a separate field alongside event time so collection delay is visible.
- If this were synthetic, make the Linux cron coverage policy visible and vary the observed job inventory by host role when the collection profile supports it.
