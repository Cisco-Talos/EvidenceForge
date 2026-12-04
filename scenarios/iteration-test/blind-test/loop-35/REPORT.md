# Loop 35 blind realism assessment

Generation behavior revision 595 assigns one source observation group to
each host-local Postfix queue. The regenerated census found no
delivery-after-removal inversions among 51 visible pairs, down from one.
Thirty-two focused tests and the routed local and relay mail test passed.
The two mail syslogs hold all changes. The other 113 visible data files
match the previous loop byte for byte. [Family contract](family-contract.md),
[rendered census](postfix-queue-timing.json), and [file comparison](postfix-bundle-diff.json).

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 94 | 84 |
| Detection Engineer | Synthetic | 95 | 86 |
| Network Forensics | Synthetic | 92 | 82 |
| Host/EDR Forensics | Synthetic | 87 | 75 |
| Mean | Confidently synthetic | | **81.75** |

Automated evaluation passed at **98.38** across **143,736** records. The
five-loop rolling blind mean was **78.45**. All four reviewers agreed on
the verdict, with an 11-point range. The initial mean rose 5.75 points.
The principal examples behind that change were in unchanged data files.

## Independent evidence and disposition

| Priority | Finding | Disposition |
|---|---|---|
| P0 | Windows Filtering Platform runtime filter IDs reuse different layers | The Detection Engineer identified four affected IDs across three hosts. The root census confirmed 700 of 11,773 observations. Selected for loop 36. [Native filter structure](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0) |
| P0 | Transparent CONNECT budgets cannot contain the origin certificate chain | Nine of 817 conservative joins reproduced this known defect. Eight have no Zeek missed-byte flags on either leg. The current split planning paths need a shared, prepublication byte budget. |
| P1 | macOS boot anchors and native identity allocation | The independent clock findings support the shared boot planner candidate. Dense thread-ID ranges and four exact consecutive runtime inodes beginning at 2^42 are separate identity observations. |
| P1 | Download and service-logon correlation | Same-process file creation preceded the joined download transport in multiple formats. Two DC service-install chains lack the attributed 4624 source-port join. Application file-open semantics and auth/transport ownership require qualification before repair. |
| P2 | Endpoint duration distributions and Linux maintenance cadence | Shared Windows process-start delay bounds and repeated Linux update messages reinforce source timing and workload candidates. |

[Threat Hunter report](threat-hunter-report.md) ·
[Detection Engineer report](detection-engineer-report.md) ·
[Network Forensics report](network-forensics-report.md) ·
[Host/EDR Forensics report](host-forensics-report.md) ·
[WFP census](windows-wfp-filter-identity.json)
