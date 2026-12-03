# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 96  
**Synthetic-Confidence Score:** 86

## Executive Summary

The clearest synthetic signal is in the macOS Endpoint Security records, where distinct interactive shell forks on two hosts repeatedly land on exactly the same microsecond within a second, with corresponding whole-second strides in the reported hardware clock. A Windows file audit reverses the order of handle request and use, while Linux SSH shows a narrower authentication-delay band than I would expect across this fleet. Process identities and most session and file lifecycles otherwise agree across the supplied endpoint and network sources.

## Evidence For Synthetic

- [distribution_texture] In `MAC-MROSS-01/macos_endpoint_security.ndjson`, shell forks at 13:48:41, 13:49:08, 13:49:43, and 13:50:02 UTC all occur at `.198588000Z` and create four different child PIDs. A second run on that Mac repeats `.487145000Z` three times, and a run on `MAC-MROSS-02` repeats `.965208000Z` three times. Each group contains distinct commands with whole-second spacing in zsh history. Native `mach_time` carries the same exact spacing. This looks like a high-resolution timestamp anchor reused for each group of commands from a coarser timeline.
- [contract_gap] `FILE-SRV-01/windows_event_security.xml` record 273018 logs 4663 access at 16:33:33.2950230Z, 8.3138 ms before the 4656 request in record 273019. Both events use process `0x4`, subject logon ID `0xf7d6536`, handle `0x41283a21`, and path `D:\Shared\Projects\status-update-final.txt`. Record 273020 then reports 4658 close. Both the event timestamp and the Security channel record order show the inversion. Its short duration leaves room for delayed provider reporting.
- [distribution_texture] In Linux `syslog.log`, 36 of 43 successes with visible same-PID connection and authentication records take 5.0–7.3 seconds across eight hosts and both password and public-key authentication. Examples include 5.511 s for public key on `FILE-LNX-01` at 13:44:34, 6.703 s for password on `MAIL-CLIN-01` at 13:24:42, and 5.997 s for public key on `MAIL-EDGE-01` at 13:09:41. Shared client or access controls could explain some clustering. The range also contains outliers elsewhere, so I treat this as corroboration.

## Evidence For Real

- The 927 Sysmon Process Create records on 10 Windows hosts match Security 4688 by host and PID within three seconds. The matching rows agree on child and parent images, parent PID, and command line. Of those starts, 916 also match a nearby eCAR PROCESS CREATE and agree on executable path. A concrete match is `WS-AJOHNSON-01` PID 5364, with Sysmon record 30298 at 13:02:41.1315525Z, Security record 129952 at 13:02:41.1728651Z, and eCAR at 13:02:41.378Z.
- macOS process records preserve the distinction between a PID lifetime and successive executable identities. On `MAC-MROSS-01`, PID 25527 starts at 13:07:32.811343Z as a child of launchd and keeps that start time when it execs xpcproxy and then Terminal. The PID version advances from 2482477 to 2482479 and Terminal runs with audit UID 501. The normalized records use one process object across CREATE and MODIFY. Terminal exits at 18:54:59.718867Z.
- The macOS native file records and normalized file evidence preserve the same identity across a temporary file rename and later writes. At 15:40:44.057191Z, `MAC-MROSS-01` renames an inode ending in 1106. Later closes at 16:20:22.450898Z and 17:31:55.305686Z report that same inode at the new path. The normalized RENAME and subsequent CLOSE records retain object ID `777a76cf-63d8-5558-a901-378208713ca3`.
- `FILE-LNX-01` shows transport, accepted key, PAM open, logind session creation, and eventual closure of one SSH connection. The accepted key at 13:44:34.438837Z belongs to `sshd` PID 2786687 for client `10.10.1.35:63172`. Zeek UID `CQq6SuVkfYC7tHsS3nB` reports the matching tuple, eCAR logs session login at 13:44:35.944Z, and PAM closes at 14:40:59.710255Z.
- Linux service placement varies with host role. `FILE-LNX-01` has `smbd` and `smbd_audit` activity, the mail hosts have Postfix queue and Dovecot activity, and `DB-PROD-01` has recurring multipathd observations. Workstation records include NetworkManager, DHCP, firmware checks, and desktop activity. Windows controller authentication volume is much higher than the workstation volume, and both controllers show a mix of Kerberos encryption types.

## Detailed Analysis

### Windows process and session evidence

I parsed the Security and Sysmon XML and joined process starts to eCAR by host, numeric PID, and timestamp proximity. Sysmon GUIDs were used for lifetime checks. The dominant background parents were consistent with the images they ran, including `services.exe` for `svchost.exe`, `svchost.exe` for `taskhostw.exe` and `WmiPrvSE.exe`, and `csrss.exe` for `conhost.exe`. Within each host, the same reported image path and file version kept a stable Sysmon hash set. The workstation records include launcher and application diversity such as Explorer children for browsers, mail, and administrative tools. I found no process creation after the recorded termination of its exact visible parent GUID in this check.

Security 4624 records include 376 Type 3, 407 Type 5, eight Type 7, seven Type 2, eight Type 10, and three Type 9 logons. There are 372 Type 3 4634 records in the visible window. Across the workstations, visible unlocks include repeated Type 7 records on `WS-AJOHNSON-01` tied to `0x254febf` at 16:20:40.9385034Z and 18:34:37.4967213Z. The data spans only a portion of one day, so logons or processes open at a boundary can reasonably have their companion outside the export.

The `FILE-SRV-01` audit sequence is the isolated exception I found when grouping 4656, 4663, and 4658 by process ID, handle, and subject logon ID. Of 41 groups, 34 follow request, access, close and six follow request, close. The remaining group is the documented access-before-request case. Because both events are close together and produced by the same audit provider, timestamp assignment or emission concurrency remains an alternative to an incorrect underlying sequence.

### macOS native timing, process identity, and policy evidence

I grouped native ES message-version-11 fork records whose parent executable was `/bin/zsh` by fractional timestamp and then traced the forked PID into exec. Each Mac had 27 such fork records. The first `MAC-MROSS-01` group comprises global sequence numbers 34, 37, 40, and 43 with children 29678, 29725, 29784, and 29816. The corresponding `mach_time` increments are exactly 648,000,000, 840,000,000, and 456,000,000 ticks for intervals of 27, 35, and 19 seconds. In the second `MAC-MROSS-01` group, sequence numbers 54, 57, and 60 share microsecond 487145. The `MAC-MROSS-02` group uses sequence numbers 85, 88, and 91 and children 13190, 13236, and 13310. Exec lag still varies within each group. Whole-second precision is expected in the zsh history timestamps. Repeating a specific microsecond and preserving that exact interval in both clocks for different interactive processes is the higher-weight artifact.

SSH observations on the Macs exhibit sensible order. On `MAC-MROSS-02`, Zeek UID `C6JcJlZfxTkxlW7llU` opens at 14:24:26.141Z, eCAR records the inbound flow at 14:24:26.553Z, Unified Log records acceptance by PID 99697 at 14:24:35.206464Z, and ES records the user shell exec at 14:24:35.428Z. The native sshd session leader exits around 14:34:59.997Z, near the transport end at 14:34:59.535Z, followed by normalized logout at 14:35:10.639Z. Endpoint audit UIDs and audit session IDs remain distinct from the normalized `logon_id`.

The Unified Log `AppleSystemPolicy` entry on `MAC-MROSS-01` at 15:42:09.009673Z records rejection for attempted PID 42008. The ES and eCAR process exports show no successful process for that PID. eCAR file operations on the endpoint-inventory plist describe creation and removal, with both operations on each host attributed to its own visible root shell lifetime. Registration, activation, and unload are unestablished by those file rows. I did not infer native event shape errors from uncertain OS-build details or infer missing lifecycle steps from selective Unified Log coverage.

### Linux activity and collection scope

I paired each visible Linux SSH connection to an accepted-authentication line using the reported host and sshd PID. I observed several typical sub-sequences with same-PID PAM opens and closes, independent logind IDs, both authentication methods, and preauthentication closures. The clustering of acceptance time across distinct target roles is narrower than the overall 0.393–9.602 s span suggests. It does not establish a protocol violation. Ten hosts with CRON emit 358 sysstat records with regular ten-minute spacing and small fractional jitter, with host-specific phases and an occasional missing slot. Scheduled monitoring naturally produces that regularity. The samples cover a mix of user diagnostics, desktop activity, service maintenance, and scheduled tasks, with only a short view of longer-term variation.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on synthetic-confidence score |
| --- | --- | --- | --- |
| distribution_texture | macOS Endpoint Security and zsh history | Three groups, 10 shell forks across two Macs | Primary evidence. Distinct commands reuse exact microsecond anchors while their child PIDs, exec times, and whole-second positions vary. |
| contract_gap | Windows Security object access | One of 41 handle groups on the file server | Concrete local inversion in both timestamp and record order. The millisecond scale limits certainty about the underlying operation order. |
| distribution_texture | Linux syslog | 36 of 43 paired successful SSH sessions across eight Linux hosts | Modest corroboration. A common delay band spans multiple host roles and both reported auth methods. Shared client behavior is a viable explanation. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows XML, Linux syslog, and the macOS exports carry source-specific fields and generally coherent identities.
- **Temporal patterns:** 5 — macOS shell fork groups repeat precise subsecond values, and the Linux SSH acceptance-delay band is narrow.
- **Cross-source correlation:** 9 — Process, file, and transport joins preserve the observed identities and ordering.
- **Behavioral realism:** 8 — The endpoints show plausible user launches, service processes, shell activity, and session lifecycles.
- **Environmental consistency:** 8 — Windows, Linux, and macOS observations fit the roles visible in the records. The short export limits longer-horizon checks.

## Recommendations

- If this were synthetic, give each interactive shell launch its own subsecond scheduling delay and derive its wall-clock and monotonic timestamps from the same instant. Keep second-resolution history aligned with that launch.
- If this were synthetic, check the ordering of Windows 4656, 4663, and 4658 by process, subject logon ID, and handle before writing Security channel timestamps and record IDs.
- If this were synthetic, vary SSH connection-to-authentication delays by authentication method, client behavior, and remote host conditions. Preserve the corresponding transport, authentication, PAM, and logind order.
