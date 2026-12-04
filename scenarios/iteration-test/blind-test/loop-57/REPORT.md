# Loop 57 blind realism assessment

Revision 621 applies the existing Windows Security dependent-order
check when a Kerberos audit belongs to an exact admitted WFP transport.
A process identity on the receiver no longer exempts that transport's
audits from the ordering check. Timing remains bounded by the same
transport's source-clock close. The new TCP and UDP regression cases
both reproduced the inversion on revision 620. All 349 focused tests
passed with the repair. [Family contract](family-contract.md)

The instrumented replay tied **37** successful TGT/TGS pairs to exact
admitted WFP transport owners. All 37 remain visible. All **20**
service-ticket inversions were corrected. The 20 service-ticket
observations moved at microsecond resolution. All 37 TGTs retained
their microsecond timestamps. Record sequence and its submicrosecond
rendering changed for the affected pairs. The only affected logs are
the Windows Security exports from DC-01 and DC-02. There were no
additions or removals, and the other **115** files are byte-identical.
[Baseline](kerberos-pair-baseline.json) ·
[Paired census](kerberos-pair-census.json) ·
[Native XML comparison](windows-kdc-native-diff.json) ·
[File comparison](data-diff-from-56.json)

Automated evaluation passed at **98.49** across **148,185** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 91 | 76 |
| Detection Engineer | Synthetic | 87 | 77 |
| Network Forensics | Synthetic | 81 | 69 |
| Host/EDR Forensics | Synthetic | 89 | 75 |
| Mean | Likely synthetic | | **74.25** |

The five-loop rolling mean is **74.45**. All verdicts agree and no
deliberation threshold triggered. The panel evaluates the whole bundle.

## Independent findings

| Priority | Finding | Evidence |
|---|---|---|
| P1 | ASA ICMP connection header fields | All 305 native builds and all 305 teardowns used the same numeric fields across 269 address triplets. The network reviewer suspected the renderer reused echo type and code where native ASA writes sequence and identifier fields. |
| P1 | macOS file stats | The host reviewer confirmed five successive document inodes starting at exactly 2^42 over almost four hours. The same notification-derived first timestamps recur across those records. |
| P2 | TCP syslog failure time | Eight of ten source eCAR failure outcomes in the two-host sample precede the last SYN on the same tuple by 0.35–2.27 seconds. Connection-start accounting is an alternative explanation. |
| P2 | SSH close clustering | The detection reviewer found 26 of 55 core sensor SSH finishes in the first five minutes of an hour versus seven starts. |
| P2 | macOS clock and lifecycle texture | The detection reviewer measured near-exact 24 MHz affine conversion over both hosts. The threat hunter corroborated repeated submicrosecond phase of explicitly authored shell forks. Native exporter capture is required to verify the clock conversion inference. |

The threat hunter also found the previously calibrated intentionally
filtered SMB transport. [Collection calibration](../loop-54/loop-53-finding-calibration.json)

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
