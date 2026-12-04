# Loop 47 blind realism assessment

Revision 608 renders the documented native account-and-realm form in
Windows Security Event 4769. All 2,001 records in the frozen benchmark
now carry the qualified name, including 1,980 machine accounts. The
comparison found only changes to that field in the two domain-controller
Security XML files. The other 115 data files are byte-identical.
Evaluator account joins map legacy bare names and native qualified names
to the same principal. The regression and 207 focused cases passed.
[Family contract](family-contract.md) ·
[Field census](windows-4769-principal-census.json) ·
[File comparison](data-diff-from-46.json)

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 92 | 82 |
| Detection Engineer | Synthetic | 88 | 78 |
| Network Forensics | Synthetic | 87 | 74 |
| Host/EDR Forensics | Synthetic | 90 | 79 |
| Mean | Likely synthetic | | **78.25** |

Automated evaluation passed at **98.46** across **156,952** records.
The rolling five-loop initial blind mean was **77.05**. The four
independent verdicts agree and the deliberation threshold did not trigger.

## Independent findings

| Priority | Finding | Evidence and disposition |
|---|---|---|
| P0 | Linux HTTP client lifecycle | The threat hunter found a process identity shared by the archive and client command, yet the process exits 15.664 seconds before the matched response begins. Check the canonical process, transport, and application owner before attributing the discrepancy to source clocks. |
| P1 | macOS native clock precision | Three reviewers independently found the same exact per-host mapping from wall-clock microseconds to the Mach counter on all 354 events. The original nanosecond fields and boot anchor offer a bounded control. |
| P1 | Same-sensor DHCP coverage and TCP timeout shape | Network forensics found that all 60 paired single-request DHCP events begin after their matching connection record and 44 ACK estimates finish more than a microsecond before the last associated packet. All 3,659 TCP S0 rows contain one originator packet. Collection and transport policy need separate checks. |
| P1 | SSH and RDP authentication timing | The host reviewer verified a long public-key acceptance delay on 46 unique Linux tuples and a narrow delay band for all 16 Windows RDP logons. Detection independently found narrow, host-specific RDP disconnect offsets. |
| P1 | Opaque CONNECT accounting | An exact planner reproduction remains open from earlier loops. This panel's independently matched explicit-port samples showed strong client/proxy/peer joins. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) · [Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
