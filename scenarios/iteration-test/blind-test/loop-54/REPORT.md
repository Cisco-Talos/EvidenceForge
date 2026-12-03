# Loop 54 blind realism assessment

Revision 618 puts native Linux SSH lifecycle headers on the receiver
clock shared by its endpoint records. It uses the originator's event
time and retains configured observation delay in timing provenance.
All 52 exact receiver, principal and source tuple joins remain.
Endpoint success before native acceptance falls from 20 cases to zero,
with the closest success appearing 55.465 ms after acceptance. No
observed Zeek transport opens after its matching native acceptance.

The revision 617 diagnostic replay isolated the receiver clock and
still had 16 inverted joins. Its largest lead was 147.864 ms. Keeping
collector delay out of native timestamps removes this remainder. The
final version passed 212 routine dispatcher and source-timing tests
and 11 slow exact SSH source and deadline tests. The first candidate
received automated evaluation and was excluded from blind scoring.
[Family contract](family-contract.md) ·
[Clock-only candidate](unreviewed-clock-only-candidate-617/diagnostic-status.md) ·
[Before](linux-ssh-auth-clock-baseline.json) · [After](linux-ssh-auth-clock-census.json)

The change altered 324 timestamps across the eight receiver syslog
files. The other 109 files are byte-identical, and the native message
and header fields beyond the timestamp reconcile as a multiset.
Automated evaluation passed at **98.49** across **148,185** records.
[File comparison](data-diff-from-53.json)

The coordinator separately reproduced and calibrated two loop 53
review findings. All 271 selected TXT answers fit after removing the
Zeek presentation prefixes. Ground truth attributes the observed
SMB parent omission to modeled collector loss.
[Calibration census](loop-53-finding-calibration.json)

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 92 | 83 |
| Detection Engineer | Synthetic | 91 | 77 |
| Network Forensics | Synthetic | 91 | 77 |
| Host/EDR Forensics | Synthetic | 82 | 72 |
| Mean | Likely synthetic | | **77.25** |

The five-loop rolling mean is **75.35**. All four reviewers agree on
the verdict, with clear deliberation thresholds. The network reviewer
independently decoded the TXT presentation fields and verified the
wire-length control.

## Independent findings

| Priority | Finding | Evidence |
|---|---|---|
| P1 | Failed SSH and SMB transport packet budgets | The threat hunter joined three Linux and two Windows credential failures to transport records with very few packets in either direction. Same-tuple observations on two sensors support both families. Measure the canonical packet and supported progress contract before attributing the gap to capture. |
| P1 | APFS volume and inode identity | Detection found shared device identities across inferred system and data objects in both Mac exports. Visible mutable file inodes started in an exact consecutive range. Host forensics separately measured narrow thread-ID bands and zero native process exit statuses. Normalize only after verifying provider and volume semantics. |
| P1 | Opaque CONNECT remaining stream asymmetry | Network forensics found two strongly inferred upstream legs carrying more payload than the relay counters. Loop 53 corrected upstream response undercounts. The remaining directions and potential close/drain cases require independent attribution. |
| P2 | IDS timestamp and failed-connection texture | Detection found 82 of 86 matched query alerts more than 50 ms after the last observed DNS packet. Network forensics also saw one initiating packet on all 3,850 TCP S0 observations. Sensor clock and collection boundaries limit both conclusions. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) · [Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
