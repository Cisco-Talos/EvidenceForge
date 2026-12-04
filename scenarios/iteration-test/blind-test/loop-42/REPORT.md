# Loop 42 blind realism assessment

Revision 603 uses separate canonical phase weights for macOS document
saves while preserving the close anchor and the scheduler's existing
deadline. All 170 focused cases passed. Five completed writes retain
their placement between create and close, and none land at the midpoint.
All four visible rename or cleanup phases follow the close, with no tail
gap equal to the full create-to-close interval. Only the affected Mac's
Endpoint Security and eCAR files changed. The other 115 files match the
preceding loop byte for byte. [Family contract](family-contract.md) ·
[Before](macos-document-baseline.json) · [After](macos-document-phases.json) ·
[Byte comparison](data-diff-from-41.json)

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 86 | 71 |
| Detection Engineer | Synthetic | 94 | 77 |
| Network Forensics | Synthetic | 76 | 66 |
| Host/EDR Forensics | Synthetic | 88 | 82 |
| Mean | Likely synthetic | | **74.00** |

Automated evaluation passed at **98.46** across **156,952** records.
The rolling five-loop blind mean was **77.70**. The verdicts agreed and
the score range was 16 points. The initial blind mean fell 4.50 points.
The targeted census measures the repair. Score variation across independent
panels limits attribution of the overall change.

## Independent findings

| Priority | Finding | Evidence and disposition |
|---|---|---|
| P1 | macOS native clock precision | Both endpoint-focused reviewers found an exact per-host 24-tick relation over all 354 native records. Local fork phases and sequential file allocation are separate leads. |
| P1 | Postfix recipient delay components | Two reviewers corroborated divergent queue-entry or connection-setup durations for recipient deliveries sharing one queue and, in the remote cases, one SMTP transaction. The previously repaired queue timestamp ordering still holds. |
| P1 | Windows network-logon client port | Five of 302 domain-controller network logons with a nonzero client port lack a matching port in Zeek and Windows connection records. Other port joins usually hold. Determine whether a distinct authentication transport is modeled for these logons. |
| P2 | Zeek UDP duration and SMB coverage | The network panel confirmed 185 multi-datagram one-way observations with no duration. An isolated SMB mapping lacks a matching Zeek connection, and the reviewers differed on whether the collection window could explain it. |
| P2 | Windows and Linux source timing distributions | The detection report found a consistent Security-versus-Sysmon process-create offset and a wider UFW-versus-Zeek header offset. Provider latency and independent clocks remain plausible. |

[Threat Hunter](threat-hunter-report.md) ·
[Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) ·
[Host/EDR Forensics](host-forensics-report.md)

[Carryover probes](carryover-probes.json) · [Windows SMB audit census](smb-audit-census.json)
