# Loop 45 blind realism assessment

Revision 606 corrects the position of `LogonGuid` in Windows Security
Event 4624 Version 2 XML. All 878 rendered events across ten Windows
hosts and six logon types now match the reference sequence. The exact
comparison establishes that each field value, timestamp, and record
position is preserved. All 379 focused tests and 105 configuration
checks passed. [Family contract](family-contract.md) ·
[Before](windows-4624-field-order-baseline.json) ·
[After](windows-4624-field-order.json) ·
[Field isolation](windows-4624-field-isolation.json)

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 87 | 75 |
| Detection Engineer | Synthetic | 83 | 68 |
| Network Forensics | Synthetic | 94 | 84 |
| Host/EDR Forensics | Synthetic | 94 | 79 |
| Mean | Likely synthetic | | **76.50** |

Automated evaluation passed at **98.46** across **156,952** records.
The rolling five-loop initial mean is **75.80**. The four verdicts
agree and the synthetic-confidence scores span 16 points. The Windows
schema census isolates the verified change in the evidence.

## Independent findings

| Priority | Finding | Evidence and disposition |
|---|---|---|
| P0 | Opaque CONNECT accounting | The network report associates 731 clean opaque pairs and finds 13 with greater downstream reply bytes. The exact earlier fixture establishes a shared planning defect for some inputs. |
| P1 | Samba worker source order | The threat hunter finds service records ahead of all 52 joined eCAR worker starts. The split between canonical process creation, authentication ownership and source timing needs qualification. |
| P1 | macOS Mach precision and shell fork timing | Host forensics confirms both hosts' clock quantization and repeated fractional start phases across separate shell children. The previous boot-anchor repair has a separate scope. |
| P1 | OCSP same-response byte sizes | The network panel observes different complete response sizes within the same URI, responder and status epoch across 30 repeated sensor groups. Confirm exact response cache identity and independent sensor duplicates before repair. |
| P2 | Other source correlations | The panel found missing SMB connection visibility, exact Windows administrative authentication ports without a joined transport, and JA3 alert timing close to transport start. Each needs its own capture and ownership control. |

[Threat Hunter](threat-hunter-report.md) ·
[Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) ·
[Host/EDR Forensics](host-forensics-report.md)
