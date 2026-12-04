# Loop 41 blind realism assessment

Revision 602 keeps the Windows Security handle request, access, and
close in order for a single detailed SMB audit sequence. The focused
regression reproduced the defect on the old planner and passed with the
new one. All 254 focused cases and the rendered SMB integration case
passed. The checkpoint probe loaded both a populated audit index and a
legacy base. [Family contract](family-contract.md)

All 47 comparable complete SMB handle groups follow the expected
order. Loop 40 already passed this census, and all 117 native data
files match the preceding loop byte for byte. The controlled test
demonstrates the correction, and the full benchmark confirms the
change preserves its existing observations.
[Rendered census](smb-audit-census.json) · [Byte comparison](data-diff-from-40.json)

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 89 | 73 |
| Detection Engineer | Synthetic | 92 | 75 |
| Network Forensics | Synthetic | 93 | 82 |
| Host/EDR Forensics | Synthetic | 97 | 84 |
| Mean | Likely synthetic | | **78.50** |

Automated evaluation passed at **98.46** across **156,952** records.
The rolling five-loop blind mean was **78.95**. The four initial
verdicts agreed and the scores ranged over 11 points, so the panel
did not deliberate. The one-point shift in blind mean from loop 40
measures variation between panels viewing byte-identical evidence.

## Independent findings

| Priority | Finding | Evidence and disposition |
|---|---|---|
| P1 | macOS file-save phases and clock precision | Detection and host forensics independently found three save sequences where close is exactly halfway between create and rename, at three different spans. The 354 native records also fit an exact per-host conversion from wall-clock microseconds to Mach ticks. Shared export normalization could explain the clock relation alone. |
| P1 | Failed SSH receiver timing | Network forensics joined five receiver accept and rejection sequences that are logged after the matched TCP close across four hosts. Three have two supporting sensors. Check canonical rejection time, transport teardown, and collector latency as separate observations. |
| P2 | UDP observation span | Every one of 174 core and 11 DMZ multi-packet one-way flows lacks duration. Confirm Zeek's native semantics and whether any of the datagrams occupy distinct capture timestamps. |
| P2 | Zeek companion coverage | Detection found one unmatched SMB transport and three unresolved HTTP file references. Other exact joins generally held across the sensors. Account for source loss, capture boundary, and incomplete transfers before changing projection. |
| Qualified | Opaque CONNECT bytes | The network analyst's exact-port rejoin found no discrepancy across 1,920 core and 1,922 DMZ matches. The previous controlled separate reproduction remains open for its specific inputs. |

[Threat Hunter](threat-hunter-report.md) ·
[Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) ·
[Host/EDR Forensics](host-forensics-report.md)
