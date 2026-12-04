# Loop 56 blind realism assessment

Revision 620 allows sampled unanswered Linux rsyslog TCP forwarding
attempts to include multiple observed SYNs. The canonical attempt
budget limits retried packets. Zeek reports the elapsed packet span
once there is more than one observation. The packet ledger preserves
zero application and responder bytes and one native S history marker.
The 738 focused tests passed, and all 105 config files validated.
[Family contract](family-contract.md)

The seven fully matched DB relay tuples are the same in both replays.
The two sensors agree on their packet counts. Four attempts now
have two SYNs each, two have three SYNs, and the brief attempted
connection has one. The same owner repair adds repeats on four
application-server forwarding tuples. The changed files contain
16 Zeek connection rows and 20 eCAR flow rows. The other 112 files
are byte-identical, and visible file and row counts are stable.
[Before](rsyslog-syn-baseline.json) · [After](rsyslog-syn-census.json) ·
[File comparison](data-diff-from-55.json)

Automated evaluation passed at **98.49** across **148,185** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 94 | 83 |
| Detection Engineer | Synthetic | 87 | 76 |
| Network Forensics | Synthetic | 95 | 79 |
| Host/EDR Forensics | Synthetic | 96 | 83 |
| Mean | Confidently synthetic | | **80.25** |

The five-loop rolling mean is **75.40**. All four verdicts agree and
no deliberation threshold triggered. The repeated Mac phase pattern
remains visible to blind reviewers, consistent with the prior
qualification about authored child timing.

## Independent findings

| Priority | Finding | Evidence |
|---|---|---|
| P1 | Same-socket Windows Kerberos audit order | Detection matched 37 close same-controller, account and source-port TGT/TGS records. Twenty log TGS first, and 17 of those reversals join to isolated two-query, two-response UDP transport with no reported gaps. Cached TGTs and logging timing qualify individual examples. |
| P1 | Opaque CONNECT full-stream asymmetry | Network forensics found 141 unequal payload pairs among 890 unambiguous time/name candidates. The strongest upstream-excess case also joins by proxy DNS address and ASA. This is distinct from the repaired downstream overrun. |
| P1 | Baseline SSH close cadence | Network found 22 of 55 successful core TCP/22 flows closing 22–90 seconds after five consecutive hour boundaries, versus one open during the same phase. |
| P2 | macOS inode allocation and other source texture | Both host-focused reviewers identified the same explicitly timed fork clusters. Host forensics also confirmed five consecutive mutable inodes starting at 2^42. Detection observed stable TCP history proportions across applications. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) · [Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
