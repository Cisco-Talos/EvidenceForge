# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 95  
**Synthetic-Confidence Score:** 92

## Executive Summary

Two independent platform findings drive the synthetic assessment. Every supplied macOS kernel-clock value is exactly recoverable from a microsecond wall clock and a host-specific offset, while every Windows session-initialization process with a visible termination survives far beyond session bootstrap and outlives its Winlogon child. Many process, session and file relationships look production-like, including preserved macOS exec identity and a Linux SSH session traceable from network transport to session removal.

## Evidence For Synthetic

- [hard_contradiction] The macOS records expose an apparent clock-construction fingerprint. Across 349 version 11 Endpoint Security notifications and five Unified Log events, the native Mach-clock fields all fall on a 24-tick grid and satisfy the same exact equation within each endpoint, with zero residual for roughly six hours. For example, the first and last `MAC-MROSS-01/macos_endpoint_security.ndjson` records pair `13:00:26.430242Z` with `24946987942152` and `18:54:59.773061Z` with `25457548169808`. Even its independently formatted AppleSystemPolicy log at `15:42:09.009673Z` reports the exact predicted `25179849848496`. A 24 MHz timebase is plausible. Universal whole-microsecond quantization and exact agreement between these fields indicate reconstructed timestamp metadata, whether during generation or by a clock-rewriting export.
- [contract_gap] Windows per-session `smss.exe` behaves as a session-lifetime process. Across all ten `windows_event_sysmon.xml` files, 30 nonzero-terminal-session SMSS children are identified by their process GUID and linked to a Winlogon child by its parent GUID. All 20 with a matching Event 5 survive between 12.8 minutes and 4.23 hours and outlive their respective Winlogon process. The ordinary Windows session-specific SMSS initializes the new session and exits after bootstrap. On `WS-AJOHNSON-01`, terminal session 3 starts SMSS PID 5336 at `13:32:50.0759606Z` (record 30406), then Winlogon PID 5340 at `13:32:51.2861910Z` (30407). Winlogon exits at `15:27:19.4388017Z` (30886), and the original SMSS exits at `15:27:19.9641904Z` (30888). Security 4689 record 130444 and eCAR line 482 independently report the same late termination at `15:27:20.0525754Z` and `15:27:20.219Z`. Several other SMSS instances terminate five to fourteen minutes after their Winlogon child.
- [environment_or_collection_plausibility] The macOS Endpoint Security file metadata collapses normally distinct system and user-data volume identities. In `MAC-MROSS-01/macos_endpoint_security.ndjson` line 6, the system Terminal executable, its `/usr/bin/login` target and working directory `/Users/maya.ross` all report `st_dev=2876`. The same device number also covers the corresponding Documents records. On `MAC-MROSS-02`, the analogous login event at line 7 has device 692 for `/usr/bin/login` and user-home objects. Modern macOS normally exposes separate device identities for its System and Data volumes even with a unified path namespace. A stat anonymizer or atypical mount arrangement could explain these values, so this observation carries substantially less weight than the first two.

## Evidence For Real

- Windows channels preserve recognizable provider-specific evidence and separate timings. On `WS-AJOHNSON-01`, Sysmon 1 record 30296 and Security 4688 record 129948 describe the same COM Surrogate PID, 5124 in decimal and `0x1404` in hexadecimal, with parent PID 4304/`0x10d0` and SYSTEM logon `0x3e7`. The DLL host is a child of the DCOM Launch service host. A host, image, PID and time join matched all 1,048 Sysmon 1 records to one Security 4688 occurrence, with agreement on parent PID and effective logon ID. The normalized eCAR process-create join matched 1,030 of 1,048 within four seconds. These checks establish coherent event semantics and supply an audit trail for the lifecycle findings.
- Windows endpoint behavior varies across hosts and channels. `WS-AJOHNSON-01` shows Security 4800, 4624 Type 7 and 4801 around a workstation unlock, linked by logon ID `0x25d3b2c`. `WS-SMARTINEZ-01` has PanGPA, ZSATray and Dropbox launches alongside browser and shell processes, while `WS-MCHEN-01` has more RDP, SSH and management-console activity. Domain controllers carry much heavier service and network-authentication evidence. On `DC-01`, the Security channel's EventRecordID resets from 28261221 to 1 at the visible 1102 audit-log-clear event at `18:42:26.1488535Z` and advances again thereafter.
- Mac process and file identity are internally coherent. On `MAC-MROSS-01`, PID 49188 progresses through several exec images with successive PID versions, while eCAR preserves one process object ID and distinct execution IDs. At `15:40:43Z`, the editor creates, modifies and renames a temporary file. A later close of the final path still reports the same device and inode, 2876 and 4398046511106. A subsequent replacement distinguishes the new temporary inode from the destination's existing inode.
- Linux logs carry host-specific background activity and multi-layer session evidence. `FILE-LNX-01/syslog.log` has Samba and per-operation audit messages. `MAIL-EDGE-01/syslog.log` has Postfix and Dovecot records. On `APP-INT-01`, a single SSH client tuple links a Zeek-established connection, sshd acceptance, PAM open and close, systemd-logind session 187 and a paired normalized login and logout.

## Detailed Analysis

### Windows process ownership and sessions

I parsed the ten host pairs and joined Sysmon 1 and 5 by host and ProcessGuid. The SMSS check selected `smss.exe` instances with `TerminalSessionId>0` and identified the matching `winlogon.exe` child by ParentProcessGuid. The 20 fully observed SMSS lifetimes have a median of 60.6 minutes, and all 20 terminations follow their own Winlogon termination. I excluded the ten SMSS starts without a visible matching termination from the duration test. On `WS-MCHEN-01`, session 1 SMSS PID 6820 appears in record 525230 at `13:34:52.2349407Z`, owns Winlogon PID 6848 and terminates in record 525671 at `17:48:31.6688114Z`, 0.578 s after the corresponding Winlogon termination. On `FILE-SRV-01`, the shortest paired SMSS lifetime is still 770.3 s, of which 316.3 s follow Winlogon's termination (records 1644383, 1644410 and 1644433). The pattern spans workstations and servers. Security and normalized eCAR exits corroborate the late terminations on all three cited hosts.

Other Windows evidence resolves well. I matched creation records by host, numeric PID, case-insensitive image and a two-second time window, then separately compared parent IDs and chose the Security TargetLogonId when populated, falling back to SubjectLogonId. Workstation lock and unlock events also preserve session ownership. On `WS-AJOHNSON-01`, records 130146, 130205 and 130206 show a lock at `14:05:01.6403476Z`, Type 7 authentication at `14:22:05.7471231Z` and unlock at `14:22:06.2823620Z`, linked to the same logon ID and terminal session. Domain controller `DC-01` shows network, service and remote-interactive Type 3, 5 and 10 logons, with authentication packages consistent with those categories.

### macOS clock, process and file evidence

I compared integer ticks against integer UTC microseconds using a per-host reference. For every supplied macOS native row, `ticks - reference_ticks = 24 × (UTC_microseconds - reference_UTC_microseconds)`. The 167 rows from the first Mac and 187 from the second each have zero exceptions. Every native wall-time fraction in the Endpoint Security stream ends in three zeros at nanosecond display precision. If interpreted as an elapsed clock, the origins derived from the equations are `2026-10-21 12:16:08.599319Z` and `2026-10-06 12:58:21.625101Z`, about one second before each host's recorded launchd start. Those are plausible origins for a reconstruction. The diagnostic feature is the tick grid and exact shared transformation, while a stable timebase and plausible uptime are expected individually. A sanitization method that rebuilds both clocks at microsecond precision could reproduce this fingerprint. The supplied native rows carry no transformation indicator.

On `MAC-MROSS-01`, Endpoint Security lines 93–98 show launchd forking PID 49188 and the same PID changing image through xpcproxy, the SSH wrapper, sshd and sshd-session, with PID versions 2506219 through 2506224 and a separately identified fork. The server Unified Log accepts the public key at `16:02:07.079572Z`, then the target shell, PID 49193, execs at `16:02:07.266207Z`. In eCAR, inbound flow row 401 is at `16:02:03.441Z`, successful login row 417 at `16:02:08.648Z`, shell termination row 458 at `16:18:01.264Z` and logout row 460 at `16:18:12.653Z`. The normalized login ID, Endpoint Security audit session and POSIX session are distinct identifiers. Matching the native forks, execs and exits to eCAR by PID, event meaning, image and time gave delays of 1.005–1.628 s on the first Mac and 0.218–0.880 s on the second Mac.

The AppleSystemPolicy Unified Log message at `15:42:09.009673Z` attaches a policy rejection to PID 47104. I found no same-PID successful Endpoint Security exec or eCAR process evidence to contradict that rejection, so it supplies no authenticity penalty. The editor file records were evaluated separately. In lines 90–92, VS Code closes a modified temporary file and renames it at `15:40:43.953903Z`. Line 120 sees the final path at `16:20:22.450898Z` with the same inode. I used the raw JSON shapes as exported source records, and the macOS message version as an Endpoint Security format identifier. It does not identify an exact operating system release.

### Linux endpoint and transport evidence

The `APP-INT-01` session from `10.10.1.42:49188` to `10.10.2.30:22` has a Zeek start of `15:01:32.155939Z` in `zeek-core/conn.json` line 5308 (UID `C9hm8QQF0W4mJUGmYhp`, state `SF`). The host eCAR flow follows at `15:01:34.143Z`. In `syslog.log` lines 111–114, sshd PID 3409226 reports the connection, public-key acceptance at `15:01:40.910373Z`, PAM open at `15:01:41.026031Z` and logind session 187 follows at `15:01:41.666643Z`. Zeek's interval ends at `16:00:27.988051Z`, shortly before PAM close and logind removal, and normalized logout follows at `16:00:30.835Z` with the same tuple, session 187 and logon ID `0x152558d8`. Differences among transport close, session close and observation times remain plausible.

The background mix in Linux syslog differentiates file, mail, database and workstation roles. Ten Linux hosts show a ten-minute sysstat schedule with two minute phases and sub-second dispatch variation. That is compatible with installed cron jobs and contributes no synthetic penalty. Bash history lines use coarse epoch timestamps and belong to an independent user-facing record of shell activity. I treated process and authentication sources as the stronger timing observations. The records include sessions active across the dataset boundaries, and those censored sessions were excluded from lifecycle findings.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
|---|---|---|---|
| `hard_contradiction` | macOS Endpoint Security and Unified Log | All 354 native clock pairs on two Macs | High. Both claimed native clock fields appear to have been rebuilt from rounded wall times. |
| `contract_gap` | Windows Sysmon session process lifecycle | 30 observed session-specific SMSS starts on ten hosts and 20 fully observed lifetimes | High. Every observed terminal phase places the session initializer after Winlogon termination and far past bootstrap. |
| `environment_or_collection_plausibility` | macOS Endpoint Security file stat metadata | System and user-home objects on both Macs | Low. Shared System/Data device IDs are atypical for standard modern macOS volume layouts, with sanitization and unusual mounts as alternatives. |

## Realism Score by Category

- **Field format accuracy:** 8/10 — Windows provider fields and macOS identity structure are convincing, with a macOS device-identity concern.
- **Temporal patterns:** 5/10 — Endpoint clocks are exactly reconstructed and per-session SMSS duration is implausible. Linux session intervals are varied and coherent.
- **Cross-source correlation:** 8/10 — Windows process joins, Linux SSH sessions and macOS execution changes have stable identifiers and plausible observation offsets.
- **Behavioral realism:** 6/10 — Host roles and user applications vary credibly. Windows session bootstrap process lifetimes conflict with normal operation.
- **Environmental consistency:** 7/10 — Server and workstation activity aligns with apparent roles, while both Macs flatten the expected System/Data distinction.

## Recommendations

- If synthetic, retain or generate a native monotonic timestamp with its native resolution and model the mapping to wall time separately. When exporting rewritten clocks, document the transform and which clock fields were regenerated.
- If synthetic, terminate each Windows per-session SMSS child after session initialization, with the linked Winlogon and shell lifecycles continuing through their own session phases. Cross-check this directly by ProcessGuid and ParentProcessGuid.
- If synthetic, use distinct stable file-device identifiers for mounted System and Data volumes in macOS records when that arrangement is intended. Keep each device and inode pair stable through renames and distinguish the old and new inode on replacements.

All times above are UTC on 2026-11-02 unless otherwise noted. Host references omit the common `.meridianhcs.local` directory suffix. XML record numbers refer to EventRecordID, and JSON and syslog line numbers are one-based.
