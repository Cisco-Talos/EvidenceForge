# Loop 33 blind realism assessment

Generation behavior revision 593 derives the canonical NTLM validation outcome
from its status and projects it into the Windows Security audit keyword. The
raw census verifies Audit Failure on all four failed events and Audit Success
on all 160 successful ones. The two domain controller Security files contain
the data changes. The other 113 data files match loop 32 byte for byte.
[Family contract](family-contract.md) and [rendered proof](windows-4776-audit-keywords.json).

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 79 | 67 |
| Detection Engineer | Synthetic | 87 | 75 |
| Network Forensics | Synthetic | 93 | 84 |
| Host/EDR Forensics | Synthetic | 94 | 84 |
| Mean | Likely synthetic | | **77.50** |

Automated evaluation passed at **98.38** across **143,736** records. The
five-loop rolling blind mean is **63.50**. Agreement on the verdict and a
17-point score range satisfy the standalone panel criteria. The 0.50-point
increase in blind mean includes a 20-point network reviewer increase on
byte-identical network evidence.

## Independent evidence and priorities

- [Threat Hunter](threat-hunter-report.md) measured several local file creates
  before the joined download transport across platforms, along with successful
  SSH and archive pivots. The relevant file creation semantics and canonical
  request boundaries require qualification.
- [Detection Engineer](detection-engineer-report.md) reproduced the Mac clock
  grid and reported reordered 4624 fields. The raw census confirmed the field
  order in all 809 observations. Windows process and network joins held broadly.
- [Network Forensics](network-forensics-report.md) found ten opaque CONNECT
  downstream byte excesses in 667 conservative joins and reproduced the ASA
  connection-lifetime range across 919 comparable DNS exchanges.
- [Host/EDR Forensics](host-forensics-report.md) measured three Mac filesystem
  operation chains with exact interval reuse and midpoint write metadata.
  The Linux uptime probe placed one host's boot near the same wall-clock
  anchor as a Mac, independently supporting a common boot planner cause.

| Priority | Finding | Category | Disposition |
|---|---|---|---|
| P1 | HTTP and CONNECT shared owner gaps | Hard contradiction and contract gap | The timing and stream-budget families remain open, with the CONNECT disparity independently reproduced. |
| P1 | Mac boot and document save phases | Distribution texture | The boot planner uses whole days. The document planner directly uses a reused delay for successive phases. Both have standalone owner candidates. |
| P1 | ASA connection-table timer | Distribution texture | The device policy should own idle expiry. The current projection samples a timeout independently per datagram flow. |
| P2 | Windows v2 4624 field order | Schema or format | Original reviewer rating unlabeled. The shared template produces the mismatch, including every source-verified instance. [Microsoft event 4624 XML](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624) |
| P2 | Download file-open phase | Contract gap under qualification | The reviewed joins support timing follow-up. Collector offsets, application behavior, and write-sink open semantics matter for interpreting the source evidence. |
| Closed | NTLM audit keyword | Hard contradiction | The scoped native and canonical fix passed all 176 focused tests and the full regenerated census. |
