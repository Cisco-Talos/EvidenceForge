# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 93  
**Synthetic-Confidence Score:** 85

## Executive Summary

The records support credible investigations across Windows, Linux, macOS, and the network, including reciprocal SSH sessions and a database archive traced into a Samba share. The strongest evidence of synthesis is separate from the activity under investigation. Both macOS hosts expose the same exact transformation between microsecond wall time and Mach counters in every row of two different native-format exports, and multiple shell process groups repeat their subsecond launch times to the microsecond.

## Evidence For Synthetic

- [distribution_texture] On both Macs, every Mach counter is an exact multiple of 24. For each host, subtracting 24 times UTC epoch microseconds from the Mach counter produces one identical integer across its Endpoint Security and Unified Log records. This covers 354 rows across nearly six hours. The result is consistent with reconstructing one clock field from a microsecond timestamp. Export-time quantization could produce the same pattern.
- [distribution_texture] Ten of 61 Endpoint Security forks attributed to `/bin/zsh` fall into three exact microsecond-phase matches. On `MAC-MROSS-01`, forks at 13:48:41, 13:49:08, 13:49:43, and 13:50:02 all carry `.198588`, while three later forks carry `.487145`. On `MAC-MROSS-02`, three forks at 15:30:55, 15:31:17, and 15:31:58 all carry `.965208`. These are distinct child PIDs and distinct commands at irregular whole-second intervals. The nearby native-format records show other subsecond phases.
- [contract_gap] At 17:35:24.870808, `zeek-core/smb_mapping.json:125` identifies the `ClinicalExports` mapping with UID `CbzVU59iXyCLqX9sC1d` and tuple `10.10.1.22:59391 → 10.10.2.20:445`. Both endpoints log that tuple, and the Windows file server logs Type 3 authentication, a share access, and a path-level access check. The same sensor's `conn.json` contains neither the mapping UID nor the tuple. The other 177 mapping rows have a matching connection. A selective export or dropped row remains plausible.
- [contract_gap] At 18:14:55 both endpoints record TCP/22 for `10.10.2.30:37373 → 10.10.4.10:22`, and the destination records accepted root authentication at 18:15:11.584508. The tuple is absent from all three Zeek connection files. Core and DB sensors both show the reverse-direction archive transfer that opens roughly one minute later. Asymmetric routing or source filtering could explain the missing forward leg. The effect is a specific loss of network pivotability for a confirmed session.
- [environment_or_collection_plausibility] Refresh and hook messages for `snapd-desktop-integration` appear across seven apparent infrastructure systems covering the integration app, Samba server, log monitor, clinical mail, edge mail, proxy, and external web roles. Examples include `WEB-EXT-01/syslog.log:5` at 13:00:11 and `PROXY-01/syslog.log:19` at 13:08:02. The three Linux workstation or laptop logs also carry these messages. A shared Ubuntu image could account for the package placement. Role-insensitive distribution makes this a secondary signal.

## Evidence For Real

- Each Mac-to-Mac SSH session has a source client, a matching transport tuple, destination authentication, and a distinct target shell lifecycle. Authentication differs between the two directions. The presentation preserves the difference between UNIX audit identities, local login sessions, and normalized SSH sessions.
- Windows account management records preserve the same account SID through creation, password reset, account change, group membership, and deletion. On `DC-01`, Security event 1102 at 18:42:26.148854 has Record ID 1 after 28261221. Subsequent records carry the new low sequence. The Security export preserves evidence from both sides of the clear.
- Legitimate and suspicious activity share the same paths. A normal-looking repeat access to `risk-register-final.txt` stays consistent at 1,387 bytes across two SMB reads. The selected account and parent shell show that a nearby reverse SSH login does not own the later local SMB activity. The proxy carries background browser traffic with bursty timing and variable byte counts.
- Clock offsets, packet loss and visibility differ across network views. For the DB-to-App archive flow, both sensors report 3,559,290 origin payload bytes. Core reports 32,768 missed bytes and 26 fewer origin packets than the DB sensor. That distinction matters when deciding which view can support packet-level analysis.
- Transport pivoting is generally practical. In the tested Zeek exports, UID-bearing DNS, HTTP, SSL, SMTP, and SMB file rows all joined to the same sensor's connection table. Across the firewall deny check, 479 same-tuple Zeek matches within two seconds were all `S0`, consistent with denied initiation. A deny statistic here counts sensor rows and may include two views of a tuple.

## Detailed Analysis

### Scope and background

The main record window on November 2, 2026 runs from 13:00 to 19:00 UTC. The normalized eCAR corpus contains 40,161 rows across 23 endpoint directories, including 10 with Windows Security and Sysmon, 11 with Linux syslog, and two with native-format macOS records. There are 26 distinct eCAR login principal labels across human, host, and service accounts. Those labels count displayed principals and do not establish the size of the directory. The visible private segments are `10.10.1.0/24` through `10.10.4.0/24`. The three Zeek sensors provide 25,036 connection rows, including overlapping views; the perimeter firewall has 29,237 rows, the proxy has 5,882, and both IDS feeds total 176.

Host behavior differs by service. The two domain controllers account for 11,988 Security events with substantial Kerberos and connection auditing, the database sensor shows 298 MySQL connections, and the Linux mail hosts show queue, delivery and authentication activity. The Linux sysstat jobs provide a useful contrast for the macOS clock finding. Ten hosts each have 36 copies of the same explicitly periodic `debian-sa1` job, with visible jitter around the scheduled minutes. Scripted shell forks that return to an exact microsecond phase have a different signature from that periodic job.

The Mac exports declare Endpoint Security message version 11 and show Apple platform binaries and Apple Silicon CPU metadata. I did not establish an exact macOS build or assume an unobserved audit subscription. The timing test uses fields present in the records and does not depend on an exact OS build.

### macOS timing and action attribution

I converted the visible wall timestamps to integer UTC epoch microseconds and evaluated `mach_counter − 24 × epoch_microseconds` for every row. The calculated result is `-43022039246383656` on all 167 records from `MAC-MROSS-01` and `-42990996039002424` on all 187 records from `MAC-MROSS-02`. This includes every Endpoint Security `mach_time` and Unified Log `machTimestamp` value available. For example, the first ES row on `MAC-MROSS-01` combines 13:00:26.430242000 with 24,946,987,942,152. The AppleSystemPolicy Unified Log record on that same host at 15:42:09.009673 carries 25,176,222,928,272, exactly the same relationship. The repeated raw-counter residues add evidence beyond the expected result that timestamps share a boot-relative clock. A privacy or export step that rounded both fields would fit the finding.

The native fork batches are localized. On `MAC-MROSS-01` the relevant ES rows are 36, 39, 42, 45 and 54, 60, 63. On `MAC-MROSS-02` they are rows 99, 102 and 105. The child times move by exact whole seconds within each group while the subsequent execs have independently varying offsets. A replay or transformation that preserves one phase for a group of shell starts would explain both observations.

The hunt starts from a vendor-branded download with three platform-specific artifacts. Proxy rows 706–707 show a 1,626-byte macOS script response and inspection metadata at 13:48:44. The Mac's eCAR attributes file creation to curl PID 33968. Its ES subsequently observes Bash as PID 34002 and shell history names the downloaded file. That supports execution of the script. The Windows and Linux artifacts have their own later proxy responses at 14:45:39 and 15:12:27 and process creates on `WS-MCHEN-01` and `WS-LNGUYEN-01`. The Windows artifact's 122,659,093-byte proxy response fits the roughly 122.8 MB of response-direction bytes on both Zeek legs. The records support distinct platform executions. A shared download label does not establish a common payload or the causal source of later credentials.

On `MAC-MROSS-01`, Unified Log records an AppleSystemPolicy block for MeetingAssist PID 47104 at 15:42:09.009673. It supplies a policy outcome for the app attempt. The `com.meridianhcs.endpoint-inventory.plist` file on both Macs has distinct PID-linked create and delete evidence. Those file events establish placement and removal, while registration, loading and any child activity remain unconfirmed.

### SSH and SMB credential boundaries

- `MAC-MROSS-01 → MAC-MROSS-02`. Core Zeek UID `C7Ymi5A20VZeWAGaX` opens at 14:24:26.771185 on client port `58356`. The target's eCAR inbound flow appears at 14:24:27.358. Unified Log records keyboard-interactive/PAM acceptance for `maya.ross` at 14:24:32.785824, and ES reports an exec into the target shell PID 230 at 14:24:32.952836 with effective UID 501. The shell exits at 14:34:59.465091. The later SSH logout is a separate observation.
- `MAC-MROSS-02 → MAC-MROSS-01`. Core UID `CnYGCuRzGGUhGredaHH` opens at 16:02:00.961874 on client port `64841`; the target accepts an ED25519 key at 16:02:07.079572 and opens normalized session `0x899e9b8`. The same key fingerprint is accepted from `10.10.1.42` on `APP-INT-01` at 15:01:40.910373 and 18:08:42.463656. This identifies a recurring credential across endpoints. Key provenance and authorization history remain unestablished.
- The Windows and Samba access trails use their own credential context. The 15:11:26 read and 15:13:17 write of `pipeline-manifest.json` from `MAC-MROSS-01` join Zeek UIDs `CWFmHHSgWS3uiqnSiI0` and `CAJeDMdRFbCWMfABvM0` to different directory-scoped `maya.ross` sessions reporting NTLMSSP and effective UID 2176 on `FILE-LNX-01`. At 16:05:57, port `60035` from `MAC-MROSS-02` instead joins the read of the risk register to Kerberos and UID 2176. The 16:05 client file read is owned by a process descended from the Mac's local shell PID 88417. This ownership places the event in the local context despite the nearby reverse SSH session.

### File movement and Windows confirmation

The 18:14 App-to-DB root authentication has no Zeek transport pivot. The next leg is substantially better supported. The DB eCAR records a database export and compression under root session `0x118b2270`; its file telemetry ties one archive read at 18:16:02.792 to the SCP client PID 1422655. On `APP-INT-01`, syslog confirms root public-key acceptance on port `57387` at 18:16:01.916844 and eCAR records creation of the corresponding destination file at 18:16:28.890. A distinct local root process PID 3433488 later reads the staged archive while the target Samba server authenticates directory account `svc_mhsync` on port `32859`. Samba audit records open, successful write and close by PID 2832065. Zeek UID `CVRtY9gaLKCHjoDkUp` links the named file and 3,541,930 bytes to that SMB tuple. The archive name and shape persist through the handoff, and a hash comparison with the DB-side file remains unavailable. This evidence establishes a network transfer to the internal share.

The Linux support-bundle traffic is a separate branch. At 16:36:40, proxy row 2948 records an HTTP 200 on the attachment upload, and Zeek records the corresponding multipart body and archive name on the client-proxy and proxy-upstream legs. At 16:36:41.075, Linux eCAR ties the local archive read to curl PID 3264223. The paths, host, timing, and size support that upload as a distinct observed external transfer. They do not establish that it contained the database archive staged much later.

The Windows hunt supports an independent privileged sequence. On `DC-01`, event 4697 records the service installation attributed to `aisha.johnson` at 17:00:13. Later, events 4720, 4724, 4738, and 4728 share the `svc_dirsync` SID ending `-8941`, which is added to the group with SID ending `-512`. The account is deleted with the same SID at 18:50:30. Linking within the Security channel by SID and Record ID preserves the action and actor distinctions. I found no direct evidence that the macOS SSH identity caused those changes.

## Synthetic Indicator Summary

| Category | Affected sources | Scope | Effect on score |
|---|---|---|---|
| `distribution_texture` | macOS Endpoint Security and Unified Log | 354 rows across two hosts | High. Independent-looking clock fields reduce to an exact per-host transform on a 24-tick grid. |
| `distribution_texture` | macOS Endpoint Security | 10 of 61 zsh-attributed forks across both Macs | High. Distinct PIDs recur at the exact same microsecond phase within three groups of launches. |
| `contract_gap` | Zeek Core SMB, Windows Security, eCAR | One confirmed file-share tuple within the window | Moderate. The protocol export advertises a UID that the same sensor's transport export cannot resolve. |
| `contract_gap` | Zeek and Linux SSH/eCAR | One accepted App-to-DB root session | Moderate. Both endpoints corroborate the tuple, and the matching network path appears on closely related traffic. |
| `environment_or_collection_plausibility` | Linux syslog | Seven apparent infrastructure hosts | Low. Desktop-integration package activity spans several different server roles. |

## Realism Score by Category

- **Field format accuracy:** 8 — Security, syslog and normalized records expose useful native fields and stable identifiers. The repeated Mac clock representation is the main anomaly.
- **Temporal patterns:** 5 — Bursty web traffic and variable source delay both appear, alongside the exact Mac clock grid and repeated shell launch phases.
- **Cross-source correlation:** 8 — Exact tuples, process lineage, and account context hold across many pivots. The SMB mapping and App-to-DB connection leave two confirmed operations with incomplete network joins.
- **Behavioral realism:** 8 — Platform-specific downloads, distinct authentication methods, account scopes, and file ownership support believable action attribution.
- **Environmental consistency:** 7 — The Windows directory, Linux server and mixed workstation roles have recognizably different traffic. The shared desktop package on the infrastructure hosts stands out.

## Recommendations

- If this were synthetic, derive exported Mach counters from a native-resolution clock model, retaining the host's boot offset while allowing sub-microsecond tick residues. If an export transform is the cause, record which timing fields it quantizes.
- Preserve distinct subsecond scheduling for shell forks across commands that currently share a microsecond phase. Validate the fork-to-exec interval and the distribution of fork phases for each batch.
- Retain or explain the companion `conn` row for the `ClinicalExports` SMB mapping and document any per-route observation decision that removes the App-to-DB SSH tuple from all network sensors.
- Condition desktop-integration package chatter on the modeled host image and role. Preserve the observed package evidence for infrastructure hosts that actually use the shared image.
