# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 86  
**Synthetic-Confidence Score:** 76

## Executive Summary

Windows remote access, cross-platform SSH, and a Linux archive transfer all support credible threat-hunting pivots. I judge the bundle likely synthetic because both Macs' native exports reuse exact clock formulas anchored to the observation window, with additional evidence of flattened connection outcomes and curated shell histories. A sanitization pipeline that rewrote clocks and filtered records could account for some of these patterns.

## Evidence For Synthetic

- [distribution_texture] All 326 rows across the two `macos_endpoint_security.ndjson` and two `macos_unified_log.ndjson` files obey an exact integer relation between their native-looking Mach counters and printed UTC timestamps. Both sets of counters advance exactly 24 ticks per microsecond and are all divisible by 24. Their fitted origins fall at 13:00:00 UTC exactly 12 and 27 whole days before the study's 13:00:00 UTC start. The 787 kernel firewall entries on the Linux `WEB-EXT-01/syslog.log` independently cluster around that same 27-day origin, with 2–238 ms of wall-time lag.
- [distribution_texture] All 3,825 TCP `S0` records across the three Zeek `conn.json` files contain exactly one originator packet and `history="S"`. A documented scanning workload accounts for much of the internal concentration. The one-packet rule also extends to ordinary application attempts, including a five-tuple match to the `rsyslogd` connection on DB-PROD-01 at 13:30:32 UTC and failed outbound proxy and Windows service connections. The pattern suppresses retransmission variation across otherwise distinct TCP clients and capture locations.
- [distribution_texture] The 251 non-comment Bash history entries across 21 nonempty user history files on 10 Linux hosts contain 185 distinct command strings. Each individual history has zero exact repeats. Across users on each host, there is one repeat in the entire set, the same hostname inspection in two PROXY-01 profiles. Fifty-eight strings recur on other hosts, so the scarcity of repetition is specifically local. This fits curated exports or local history deduplication, with the similar pattern across hosts increasing the likelihood of scripted selection.
- [contract_gap] `zeek-core/smb_mapping.json` line 93 records a mapping at 17:35:24.871449 from `10.10.1.22:59392` to `10.10.2.20:445` on UID `C4bqaKVpaYQLPkuTrz`. FILE-SRV-01 eCAR line 1085 independently records an inbound connect on that tuple at 17:35:25.950, but the UID and tuple have no matching connection row in any Zeek sensor file. Selective connection export or capture loss could explain this isolated orphan.

## Evidence For Real

- The four failed logons to WS-AJOHNSON-01 near 16:00 UTC include separate RDP and SMB outcomes, with distinct account names and matching ports. The successful later RDP session joins across Zeek, the source and destination eCAR records, and event 4624 using source port 57338. A measured Windows clock offset explains why some endpoint records appear earlier than the network records.
- The macOS SSH observations preserve useful differences. MAC-MROSS-02 records keyboard-interactive PAM authentication at 14:24:35.206464 UTC. MAC-MROSS-01 records public-key authentication at 16:02:08.243284 UTC. Both pivot into correctly directed, established Zeek flows and local Endpoint Security process activity with different user and privileged process identities.
- The Linux database activity pivots from a root SSH session to a database dump, an archive, a separate return SSH connection with source-side file read, and a receiver-side creation. The identifiers and timings support the transfer without claiming more than the records show.
- Routine background activity has role-specific signals. MAIL-FIN-01 shows disabled-account failures for batch identity `svc_deploy` at 14:43:18, 15:42:35, and 17:02:42 UTC, while MAIL-EDGE-01 logs Postfix and Dovecot activity and FILE-LNX-01 logs both Samba service and Samba audit activity.
- Of 14,032 Zeek DNS, SMTP, HTTP, TLS, SMB file, and SMB mapping records, 14,031 matched a same-sensor connection by UID with the same tuple and a protocol timestamp within 10 ms of the recorded connection interval. Packet captures on overlapping sensors preserve different histories and packet counts on some matched flows. Independently, 786 web-server UFW TCP block records matched single-packet Zeek flows by tuple and time, and each reported the same IP packet length in both sources.

## Detailed Analysis

### Coverage and environment

Structured endpoint and network records span approximately 13:00:01 to 18:59:51 UTC on November 2, 2026. The endpoint scope is 23 hosts with 37,433 eCAR rows, including 10 Windows hosts with Security and Sysmon XML, 11 hosts with Linux syslog, and two Macs with Endpoint Security, Unified Log, and Zsh history. I counted 17,780 Windows Security events and 11,606 Sysmon events from parsed XML rather than from line counts. The network scope includes 23,141 Zeek connections across core, DMZ, and database views, 25,529 perimeter ASA records, 145 Snort alerts, 4,379 explicit proxy access records, and 899 public web access records. Across eCAR login observations there are 26 distinct principal strings, including user accounts, service identities, and machine accounts. These strings do not establish 26 people or a common cross-platform account namespace.

The logs place Windows and Linux workstations and the two Macs in the `10.10.1.x` address range, directory and shared infrastructure in `10.10.2.x`, proxy and public web services in `10.10.3.x`, and DB-PROD-01 at `10.10.4.10`. Inbound eCAR rows and DHCP evidence support key host/IP mappings. For example, the Macs use `10.10.1.41` and `10.10.1.42`, while LT-MRIVERA-02 uses `10.10.1.99`. I treated the six-hour window and the selected source coverage as boundaries.

### Windows access, process injection, and domain privileges

At 15:58:30.333723 UTC, WS-AJOHNSON-01 Security event 4625, record 130551, reports a bad password for `aisha.johnson` from `10.10.1.99:40342`. The same host's event 5156, Sysmon event 3, and inbound eCAR flow identify TCP destination 3389. Zeek UID `CpIe16uZ4UiL3fLrt2` shows a reset. The nearby SMB attempts from ports 42660, 41431, and 56373 include both completed and reset TCP transport and distinct credential failures. A transport that completes can still carry an application authentication failure.

The four Windows failures appear about 0.73–0.80 s before their matching Zeek start timestamps. A control cohort of 219 outbound WS-AJOHNSON-01 TCP event 5156 records matched to core Zeek by tuple has a median Windows-minus-Zeek offset of −0.822 s and a range of −0.840 to −0.781 s. The five inbound event 5156 matches fall between −0.822 and −0.816 s, and within the Windows Security clock each of the four event 5156 records precedes its event 4625. This supported treating the uncorrected time inversion as an ordinary clock-domain difference.

The successful RDP pivot begins with core Zeek UID `CD2Ae4MMzp1GQsM1Xb` at 16:01:18.641065 UTC, from `10.10.1.99:57338` to `10.10.1.35:3389`, with `SF` and an approximately 888-second duration. WS-AJOHNSON-01 Security event 4624, record 130566, records a successful type 10 `aisha.johnson` logon at 16:01:25.7620464 UTC with logon ID `0x26db420`. The same LUID later appears in the 16:45:04.445416 Security process creation and Sysmon event 1 for PID 6024, `ms-index-service.exe`. Sysmon event 10 records `0x1FFFFF` access to `lsass.exe` PID 4292 at 16:45:08.7585437, and event 8 records a remote thread at 16:45:08.8968639. The PID and process GUID support the access and thread evidence. A credential extraction result is unverified.

On DC-01, the type 3 logon from `10.10.1.35:58820` at 17:00:10.9145635 UTC has LUID `0x555493f`. Event 4697 associates that LUID with `PSEXESVC` installation at 17:00:12.2938629, while event 4688 separately records the service process under SYSTEM at 17:00:14.8776750. At 17:15, account creation and privileged group membership records link by SID ending `-2188` to `svc_dirsync`. A separate, later event 1102 resets the visible Security record sequence on DC-01. These observations support service execution and directory changes. Identity continuity across stages remains an investigative hypothesis because an account name is evidence about the authenticated security context.

### Mac SSH, package and launch-item evidence

The 14:24:26.141893 UTC core Zeek flow `C6JcJlZfxTkxlW7llU` connects MAC-MROSS-01 port 62772 to MAC-MROSS-02 port 22. MAC-MROSS-02 Unified Log records PAM acceptance under PID 99697, followed by Endpoint Security observations of the privileged SSH process and `maya.ross`'s user process. Its eCAR login at 14:24:36.023 UTC carries the same source IP and port. The reverse flow `C1B9QD95DnS1WFK2XsO` begins at 16:02:02.087110 UTC with source port 54545, with public-key acceptance and Endpoint Security process observations on MAC-MROSS-01. A later native SSH acceptance on APP-INT-01 at 18:16:39.791826 UTC has the same source IP and visible key fingerprint as that reverse session. This supports credential linkage without identifying the person operating it.

MAC-MROSS-01 eCAR records a download into the user's Downloads directory at 13:48:42.960 UTC. Its Unified Log separately records a MeetingAssist policy denial at 15:42:09.009673 UTC. Those records support a file write and a blocked attempt respectively. The eCAR `FILE CREATE` and `FILE DELETE` for the endpoint-inventory plist on both machines establish placement and removal. Separate observations of inventory-related processes provide leads for activation. The file actions and the policy denial establish no successful execution of the denied item.

For the clock check, I measured elapsed whole microseconds from 13:00:00 UTC and used integer arithmetic. The invariant `mach counter - (24 × elapsed microseconds)` yields exactly `24883200000000` on every MAC-MROSS-01 row and `55987200000000` on every MAC-MROSS-02 row, across both native export families. An internally consistent timebase is reasonable. The diagnostic pattern is full collapse onto a microsecond grid and the deliberate-looking selection of whole-day origins sharing the dataset start time. A timestamp anonymization or replay system could produce the same positive pattern.

### Linux staging and transfer

Core Zeek UID `CpEsMLsWeR7BE9b4WOb` starts at 18:14:57.105933 UTC from APP-INT-01 port 39333 to DB-PROD-01 port 22. The database sensor sees the same tuple under its own UID. DB-PROD-01 syslog line 165 records an accepted password for the Linux root account from the matched source at 18:15:07.783407 UTC. Its eCAR session uses LUID `0x1185ef73` and local SSH session 390. Endpoint telemetry then records creation of the SQL file and its compressed counterpart in that session.

The return tuple `10.10.4.10:49550 → 10.10.2.30:22` starts at 18:15:44.306524 UTC under core UID `CoQeNZSBHFcAaYbn4G`. DB-PROD-01 eCAR links it to an SCP process and records a read on the matching archive at 18:15:51.999 UTC. APP-INT-01 accepts a separate public-key root session for source port 49550 at 18:15:50.937493 and reports the matching archive basename appearing under its temporary directory at 18:16:08.581. These are distinct credentials and sessions with matching transfer evidence. The later `maya.ross` SSH session to APP-INT-01 and a receiver-side file read extend the lead. The final read has no visible process or principal on its eCAR row, leaving the later actor and any onward transfer unverified.

### Signal-to-noise and alternative explanations

A WEB-EXT-01 network scan at 14:39–14:41 UTC is visible by matching application process, network tuples, and dense short-lived flow rows. Large bursts are expected for the identified program. The baseline also includes repeated SSH, SMB, Kerberos, DNS, SMTP, and proxy activity, Windows credential failures, and timed Linux maintenance. The hunt is feasible amid these competing signals, and case compactness carries no scoring weight.

The SYN evidence comes from 1,404 core, 6 database, and 2,415 DMZ rows, counted per sensor. Some are duplicate observations of a packet on different sensors, so these are not 3,825 unique attempts. Scanners can intentionally issue one SYN. Ordinary application examples are more informative, such as the failed DB-PROD-01 `rsyslogd` flow from port 35101 to LOG-MON-01 port 514 at 13:30:32 UTC, seen as a single SYN by both core UID `C0qAPHe7VVOHSqPYTx` and database UID `CrP8QctCTbSTpTq0Lk`. The IP byte accounting and matching ASA outcomes otherwise generally align. In particular, an apparent TCP header-budget deficit occurred only when the relevant Zeek row declared enough missed bytes to account for it, so I excluded it from the score.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS Endpoint Security and Unified Log, with corroboration from Linux kernel syslog | All 326 native Mac rows across both endpoints. WEB-EXT-01 has 787 firewall rows with the same inferred 27-day origin as MAC-MROSS-02 | Largest effect. Exact arithmetic makes the counters consistent with reconstruction from printed wall time, and the chosen origin aligns with the study window. |
| `distribution_texture` | Zeek connection summaries, with eCAR process pivots | Every TCP `S0` row from three sensors. Ordinary application cases sit alongside large scanning cohorts | Moderate effect. Scanner semantics explain many rows, and complete flattening extends across other visible clients. |
| `distribution_texture` | Bash history | 251 entries across 10 hosts and 21 nonempty files | Moderate effect. Individual histories have no repeats and there is only one repeat across users on a host, despite repeat vocabulary across hosts. Shell history retention or study selection remains plausible. |
| `contract_gap` | Zeek SMB mapping and conn, eCAR | One SMB connection orphan, with endpoint corroboration on the same tuple | Small effect. It breaks one otherwise usable UID pivot and could arise from selective export. |

## Realism Score by Category

- **Field format accuracy:** 8 — Parsed fields and identifiers are usable across sources, with the exact Mac counter quantization reducing confidence in native clock fidelity.
- **Temporal patterns:** 6 — Session ordering is generally credible after clock calibration, with synthetic-looking boot anchoring and flattened failed-flow texture.
- **Cross-source correlation:** 9 — Zeek UID, endpoint authentication, process, and Linux file pivots work, with one localized SMB connection orphan.
- **Behavioral realism:** 8 — Mixed authentication outcomes, process lifecycles, and role-specific background are credible, while Bash history repetition is unusually suppressed.
- **Environmental consistency:** 8 — Evidence follows plausible endpoint and service boundaries with coherent addressing, identity, and traffic roles.

## Recommendations

- If synthetic, derive each Mac's tick values from a host-specific clock history with realistic precision and offsets. Choose boot epochs independently of the observation window across platforms.
- If synthetic, preserve measured variation in no-response TCP behavior for ordinary clients, including retransmissions when warranted, and keep intentionally single-probe scanner traffic represented separately in the data.
- If synthetic, preserve naturally repeated interactive shell entries and model shell-level history policies where they explain selective retention.
- If synthetic, preserve the Zeek connection reference for visible SMB mapping events or document the source selection that can leave a mapping orphaned.
