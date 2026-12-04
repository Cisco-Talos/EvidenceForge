# Loop 34 blind realism assessment

Generation behavior revision 594 derives Zeek UDP connection state from the
observed packet directions and applies the same rule to ground truth. The
regenerated census checked all 6,256 UDP connections. Three states changed
from `OTH` to `SF` in two Zeek connection files. The remaining 113 data files
were byte-identical. All 80 focused tests passed. Re-evaluation of the prior
bundle confirmed that old ground truth remains readable. [Family
contract](family-contract.md) and [rendered proof](zeek-udp-state-probe.json).

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 93 | 82 |
| Detection Engineer | Synthetic | 79 | 64 |
| Network Forensics | Synthetic | 89 | 72 |
| Host/EDR Forensics | Synthetic | 96 | 86 |
| Mean | Likely synthetic | | **76.00** |

Automated evaluation passed at **98.38** across **143,736** records. The
five-loop rolling blind mean was **69.05**. The four standalone verdicts
agreed and the score range was 22 points.

## Independent evidence and disposition

- [Threat Hunter](threat-hunter-report.md) identified repeated macOS fork
  fractions and three RDP lifetimes of 887.866 seconds alongside successful
  RDP, SSH, and SMB joins. Authored timing is frozen for this series.
- [Detection Engineer](detection-engineer-report.md) recovered exact 24-tick
  clock scaling across 326 macOS observations. Thirteen HTTP response file
  references lacked matching file rows in the sampled projection and require
  qualification against observation coverage.
- [Network Forensics](network-forensics-report.md) matched three tiny TCP/22
  connections that closed 1.103–3.059 seconds before the associated server
  connection lines. Source timing and pre-auth connection ownership need
  qualification. The proxy's fixed response overhead remains visible.
- [Host/EDR Forensics](host-forensics-report.md) measured ten repeated macOS
  fork fractions and a Windows 4663 handle use observed 8.314 milliseconds
  before its matching 4656 request. The canonical request precedes access by
  39.470 ms, which isolates the inversion to the Security timing projection.
  [Joined order evidence](windows-smb-handle-order.json).
