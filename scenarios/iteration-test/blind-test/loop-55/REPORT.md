# Loop 55 blind realism assessment

Revision 619 puts the modeled APFS startup device in the Darwin
packed disk range. The modeled root, system binaries and data files
share their host's presented device. A read-only ARM64 Mac control
confirmed that ordinary stat returns a shared value on the tested
sealed and data mounts. Their block-device nodes had distinct rdev
values. Apple's ES API documents stat-equivalent metadata.

The change updates 344 st_dev fields on each Mac, from 2,876 to
16,777,240 and from 692 to 16,777,223. The other stat and ES fields
compare exactly, and 115 unrelated files are byte-identical. Root
inode 2 and the separate devfs device remain consistent with the
frozen source policy. The repair covers device representation. The
runtime inode pattern identified by the prior panel remains a
separate candidate. The focused provisioning, boot, directory,
checkpoint, and file workload run passed 116 tests, and all 105
config files validated. [Family contract](family-contract.md) ·
[Read-only host control](host-stat-control.txt) ·
[Before](apfs-device-baseline.json) · [After](apfs-device-census.json) ·
[File comparison](data-diff-from-54.json)

Automated evaluation passed at **98.49** across **148,185** records.

## Scores

| Reviewer | Initial assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 94 | 76 |
| Detection Engineer | Inconclusive | 76 | 56 |
| Network Forensics | Synthetic | 81 | 72 |
| Host/EDR Forensics | Synthetic | 89 | 78 |
| Mean | Likely synthetic | | **70.50** |

The five-loop rolling initial mean is **74.65**. Initial verdict
disagreement triggered deliberation. All four revised verdicts are
Synthetic, with a mean of **77.50**. Detection Engineering changed
its verdict after confirming two independent evidence families.
[Deliberation](deliberation.md)

## Independent findings

| Priority | Finding | Evidence |
|---|---|---|
| P1 | Native Mac shell fork timing phases | Ten observed forks fall into three repeated microsecond groups across two Macs. The panel reproduced them in both clock fields and tied them to the exact shell commands. |
| P1 | Internal syslog TCP failure evidence | All 3,850 observed S0 rows contain a single TCP SYN. Seven exact ordinary forwarding attempts appear in both the core and DB sensors and tie to the same sender process and receiver endpoint in eCAR. |
| P2 | Native shell history duration | Three exact foreground SSH commands record zero history duration with native process spans of 537–971 seconds. Immediate history writing remains a credible explanation. |
| P2 | Mac runtime inode sequence | Five visible creates start at inode 2^42 and occupy consecutive identities over almost four hours. Endpoint filter coverage can explain some density, while the power-of-two starting point is measurable. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) · [Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
