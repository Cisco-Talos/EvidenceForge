# Loop 61 blind realism assessment

Revision 626 adds a shared workload profile for ordinary TCP database
traffic. This is a family-level fix at the baseline transport request
owner. One workload class supplies directional payload medians and
within-class variation for the inbound, outbound and infrastructure
paths. Each downstream sensor consumes the canonical network ledger.
The existing random draws still advance the caller stream the same
way. Different network ledgers can influence subsequent generation.
The classes are modeled priors.
[Family contract](family-contract.md)

The previous database-sensor sample had 213 connections, a median
response of 26,263 bytes, and zero responses above 50,000 bytes. The
new sample has 233 connections, a median of 2,272 bytes, and 14 above
50,000 bytes. Responses below 5,000 bytes account for 150 connections,
up from 18. The old and new UID sets are disjoint. Two native data
files are byte-identical, 110 common files changed, and five were
added while five were removed. The census is a population comparison.
[Database census](database-payload-census.json) · [File comparison](data-diff-from-60.json)

All 168 focused tests and 105 configuration checks passed. The
focused test run had one skip. PostgreSQL and syslog sibling checks
cover shared payload and caller RNG behavior.

In the candidate, 215 exact unique no-gap MySQL tuples are visible
on both the DMZ and database sensors. All 215 agree on request and
response byte totals. Automated evaluation passed at **98.14**
across **152,247** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 87 | 77 |
| Detection Engineer | Synthetic | 73 | 63 |
| Network Forensics | Synthetic | 80 | 70 |
| Host/EDR Forensics | Synthetic | 98 | 89 |
| Mean | Likely synthetic | | **74.75** |

The five-loop rolling mean is **73.90**. Verdicts agree and no
deliberation threshold triggered. Loop 60's mean was 73.25. Reviewers
surfaced other concrete issues, and broad baseline resampling limits
attribution of the score change to this repair.

## Independent findings

| Priority | Finding | Reviewer evidence | Scope and owner |
|---|---|---|---|
| P1 | ASA ACL hash identity | Network found that all 81 nonzero deny pairs were unique, even on repeated policy paths where only source port changed. | Repeated source-native issue. High leverage and a bounded policy-identity repair if confirmed. |
| P1 | Samba and network file-operation timestamp spacing | Host found 33 of 35 exact path and operation pairs reproduce within-transaction gaps within one microsecond. | Repeated cross-source timing issue. High leverage with risk to SMB action ordering if changed at the wrong layer. |
| P1 | Linux SSH authentication and process timing | Detection found 32 of 32 matching public-key accepts after 5.26 to 13.19 seconds. Host identified a gap between two bands of receiver process-to-syslog delay. | Repeated across hosts. Source timing or canonical action headroom could account for it. |
| P2 | macOS fork timing | Host confirmed recurring submicrosecond phase across the same three explicitly timed clusters. | Repeated and high leverage, with authored benchmark intent governing exact offsets. |
| P2 | Uniform proxy ingress TCP state | Network found 2,809 of 2,809 client connections with SF. | Dataset-wide in this path. Completion-rate calibration and visibility would be needed before changing it. |

The independent SMB orphan corresponds to intentional collection loss.
[Collection calibration](smb-collection-calibration.json)

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
