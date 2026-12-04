# Loop 63 blind realism assessment

Revision 628 separates release eligibility from packaged modification
time and host placement at the installed-file provisioner. This is a
family-level fix that serves every Mac native process projection using
installed executable stat. The package retains its release-owned mtime.
Placement is sampled within the eligible period and the configured
age and boot limits. Tight windows keep the existing boundary fallback.
All 104 focused tests passed, including a shared-binary two-host check
and a full preboot chronology case. One extended test was deselected.
[Family contract and archive control](family-contract.md)

The same 15 third-party host and path placements went from one shared
mtime to 12 distinct values. All 15 birth timestamps are distinct, and
zero placements share the old midnight anchor in mtime or birthtime.
Thirteen identical birth/change/mtime triples became zero. Shared binary
mtimes remain possible where deployments carry the same content. Only
the two native Mac Endpoint Security files changed. All other 115
data files are byte-identical.
[Timestamp census](macos-package-time-census.json) · [File comparison](data-diff-from-62.json)

Across both files, 62 rows changed only installed file stat. The
placement chronology also reordered the modeled file inode allocation,
so four timestamp fields and the inode field change together. The
three shared mtimes in the census join the same Chrome executable
or helper path across hosts. Automated evaluation passed at **98.29**
on **143,625** records.
[Native field comparison](native-package-field-diff.json)

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 84 | 72 |
| Detection Engineer | Synthetic | 82 | 69 |
| Network Forensics | Synthetic | 94 | 78 |
| Host/EDR Forensics | Synthetic | 92 | 79 |
| Mean | Likely synthetic | | **74.50** |

The five-loop rolling mean is **74.15**. All verdicts agree, and
no deliberation threshold triggered. The host reviewer did not
repeat the common package midnight finding. Small score movement is
consistent with reviewer variation and the signal elsewhere in the bundle.

## Independent findings

| Priority | Finding | Reviewer evidence | Scope and owner |
|---|---|---|---|
| P1 | macOS preauthentication eCAR session attribution | Host found both SSH receiving helper chains already carry the subsequent user login ID, including helpers that exit before authentication. Native ES still reports unset user audit origin. | Repeated session ownership issue. Separate reserved identity from source-visible process origins before changing timing. |
| P1 | Windows per-session CSRSS startup coverage | Host found 20 per-terminal-session bootstraps with SMSS and Winlogon but no new CSRSS in three endpoint sources. | Repeated lifecycle or profile coverage issue. Needs exact Windows session and platform ownership. |
| P1 | Windows Security/Sysmon process start offset | Detection observed 914 matched process starts across ten hosts with Security trailing Sysmon by 35.110 to 648.839 ms. Time differences have both signs for matched exits. | Shared source timing floor. Provider capture calibration is needed before replacing it. |
| P2 | Endpoint connection time and PID distribution | Threat hunter matched 656 of 3,815 attributed endpoint connects after the last observed packet and found a shared lower PID growth envelope on 13 systems. | Separate timing and process allocator owners. Clock and collector latency qualify apparent contradictions. |
| P2 | Network sensor timestamp texture | Network reported 5,341 exact overlapping core and DMZ pairs with 110–118 ms separation and consistent Snort lead/lag texture. | Sensor clock and alert timing are distinct owners. |

The reported 52 TXT shortfalls reproduce when the display prefix is
counted as TXT data. Decoding the native string-length presentation
leaves zero shortfalls among 196 exact core joins. The orphan SMB UID
is unchanged from loop 62 and intentionally filtered. Original scores
remain recorded.
[TXT calibration](dns-txt-presentation-calibration.json) ·
[SMB collection calibration](../loop-62/smb-collection-calibration.json)

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
