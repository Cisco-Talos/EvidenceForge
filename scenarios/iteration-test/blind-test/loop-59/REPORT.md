# Loop 59 blind realism assessment

Revision 624 models intervening filesystem allocations in the atomic
macOS document inode reservation. The same committed file identity
follows create, close, rename and unlink. Modify-in-place retains its
existing inode. The checkpoint code still reads the same host-counter
shape and custom profiles without the new range keep a unit step.
All **211** focused tests and **105** configuration checks passed.
[Family contract and APFS control](family-contract.md)

The same five document creates now begin 140 inodes above the
configured floor, then advance by **211, 249, 170 and 87**. All
**16** affected native records differ solely in the corresponding
inode fields. **23** matching eCAR file rows have new object and
event IDs, and ten derived times shift by at most one millisecond.
The two exports are from the same Mac. All other **115** files are
byte-identical, with no additions or removals.
[Native census](macos-document-inode-census.json) ·
[eCAR census](macos-document-ecar-census.json) ·
[File comparison](data-diff-from-58.json)

Automated evaluation passed at **98.49** across **148,185** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 88 | 76 |
| Detection Engineer | Synthetic | 76 | 65 |
| Network Forensics | Synthetic | 84 | 73 |
| Host/EDR Forensics | Synthetic | 90 | 78 |
| Mean | Likely synthetic | | **73.00** |

The five-loop rolling mean is **74.45**. All verdicts agree and no
deliberation threshold triggered. The four reports did not repeat
the consecutive document inode finding.

## Independent findings

| Priority | Finding | Evidence |
|---|---|---|
| P1 | Linux SSH closure distribution | Host forensics confirmed 22 of 46 fully observed sessions close in the first two minutes of an hour across eight hosts. Only one of 53 accepts fell in the same bins. |
| P1 | Linux NetworkManager activation states | Detection found 40 transitions across three endpoints covering only two state pairs. On WS-OHADDAD-01 the same PID and interface restart the first edge in 0.568 seconds without visible intervening states. Collector selection remains an alternative. |
| P2 | IDS time concentration | Network forensics joined 163 exact Snort and Zeek tuples across two vantages with timestamps clustering around a quarter-second lag. Clock alignment can explain part of this signal. |
| P2 | RDP connection-duration repeat | Threat hunter matched distinct transport ports to the same Windows reconnected session. The two non-round durations differ by 96 microseconds. |
| P2 | Windows access correlation | Detection identified mismatched semantics in nearby process-access and remote-thread telemetry. Separate handles and selective collection qualify the finding. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
