# Loop 64 blind realism assessment

Revision 629 separates the canonical startup and cleanup reservation
from the session projected onto a macOS eCAR process. A known native
audit session with an unset audit UID omits the process logon ID.
At audit bind the authenticated processes acquire the existing
session ID. This is a source-native single schema repair. The
canonical reservation continues to coordinate transport and cleanup.
All 301 focused renderer, receiver, and session lifecycle tests passed.
[Family contract](family-contract.md)

Across the two Mac eCAR files, 37 process rows lost the unauthenticated
logon ID. They include 28 SSH startup and exit records and nine
baseline xpcproxy service transitions with explicit unset audit UIDs.
The corresponding content-derived record IDs changed. Process object
IDs, timestamps, event counts, and both authenticated audit-bind
records agree exactly with the prior bundle. The other 115 data
files are byte-identical, including native Endpoint Security and Unified
Log evidence.
[Record comparison](macos-audit-logon-census.json) · [File comparison](data-diff-from-63.json)

Automated evaluation passed at **98.29** across **143,625** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 89 | 73 |
| Detection Engineer | Synthetic | 94 | 77 |
| Network Forensics | Synthetic | 82 | 69 |
| Host/EDR Forensics | Synthetic | 83 | 74 |
| Mean | Likely synthetic | | **73.25** |

The five-loop rolling mean is **74.20**. The verdicts agree and the
eight-point synthetic-confidence range required no deliberation.
The panel did not repeat the preauthentication logon attribution finding.

## Independent findings

| Priority | Finding | Reviewer evidence | Scope and owner |
|---|---|---|---|
| P1 | Shared Windows and Linux session identifier clock rate | Detection measured 136.506–136.584 ID units per second on three Windows hosts and 136.449–136.700 across eight normalized Linux SSH cohorts. | Shared durable identity allocator and activity model. Investigate source schemes, checkpoint and monotonic uniqueness before changing allocation. |
| P1 | Windows Security and Sysmon process start offset | Detection and host both found all 914 start pairs on ten hosts with Security 35.110–648.839 ms after Sysmon. Matched exits have both signs. | Shared source timing and source observation calibration. |
| P1 | Opaque proxy upstream accounting | Network found 94 of 688 unique same-sensor CONNECT matches with more egress TCP payload than expected from ingress tunnel counts, with both legs established and reporting no gaps. | Proxy transport accounting and CONNECT setup boundaries. Quantify handshake, retransmission and observation semantics before adjusting payload generation. |
| P2 | Repeated Mac fork time phase | Hunter found three fork bursts across both Mac hosts holding fractional-second phase within 0.614 microseconds over unequal whole-second gaps. | Baseline actor timing or authored cadence. Check eligible activity timing and source clock lineage. |
| P2 | Near-identical independent RDP lifetimes and host offset bands | Hunter and detection matched separate reconnect flows within 0.261 ms despite different traffic. Host observed narrow per-host Zeek close to Windows disconnect bands. | Canonical duration and source offset are distinct contracts. |
| P2 | Mac process lifetime timing and exit status texture | Host found 82 of 91 repeated eCAR process identities preserve their native ES offsets within a 5 ms spread and all 98 native exits show zero status. Windows Security reports 780 zero exits. | Preserve modeled actor lifetime and inspect the terminal status and source delay projections independently. |

The apparent unmatched SMB file UID is the same intentional collection
loss reproduced in loop 62.
[SMB collection calibration](../loop-62/smb-collection-calibration.json)

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
