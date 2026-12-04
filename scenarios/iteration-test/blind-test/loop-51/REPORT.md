# Loop 51 blind realism assessment

Revision 614 preserves the qualified SMB or RDP credential exchange
through its exact TCP state. The frozen replay retains all four prior
source and destination tuples. Every canonical credential disposition
now falls inside its connection interval. The SMB reset rises from
33 to 1,149 responder bytes and moves from closure 43.893 milliseconds
before authentication to closure 78.425 milliseconds after it. The
other SMB response is 719 bytes. Both RDP responses exceed 2,100 bytes.
[Family contract](family-contract.md) ·
[Before](windows-failed-auth-transport-baseline.json) ·
[After](windows-failed-auth-transport-census.json)

The first candidate exposed secondary generic reset truncation. The
second candidate preserved that exchange and changed unrelated default
request identities. Both diagnostic bundles are retained. Neither was
presented to reviewers. The final version preserves the existing
digest for unaffected requests and includes the new fact for the
completed exchange. The 174 focused routine cases, 84 slow identity
cases, and configuration validation pass. A further run passed 72
authentication and identity compatibility cases, including three
pre-existing exact digest witnesses.

The replay still changes the baseline broadly. Of 119 files, 111
common files changed, two were added, and two were removed. The exact
tuple census is the targeted repair measurement. The blind score
applies to the complete regenerated bundle. [File comparison](data-diff-from-50.json)

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 84 | 76 |
| Detection Engineer | Synthetic | 87 | 75 |
| Network Forensics | Synthetic | 91 | 78 |
| Host/EDR Forensics | Synthetic | 91 | 77 |
| Mean | Likely synthetic | | **76.50** |

Automated evaluation passed at **98.25** across **146,421** records.
The five-loop rolling initial blind mean was **77.20**. The four
reviewers agree on the verdict, with no deliberation trigger.

## Independent findings

| Priority | Finding | Evidence and disposition |
|---|---|---|
| P0 | Workstation successful network logon transport | The threat hunter found no endpoint or sensor flow for 40 of 40 successful Windows workstation Type 3 source tuples. All four comparable failures and 336 of 346 DC/file-server successes joined. Verify source-port and target-role policy before emitting or removing any tuple. |
| P1 | Linux SSH and cron timing | Host forensics found 34 of 40 public-key accepts concentrated at 5–8 seconds after the native connection announcement. It also found 142 of 360 cron child starts before the matching native dispatch timestamp, with complete inversions on two hosts. |
| P1 | External DNS and TLS variation | Network forensics found fixed ordered A answers in both core and DMZ and a single destination IP per SNI for all 495 names observed in DMZ. The busiest external names repeatedly select one TLS version and cipher. Check configured site capabilities and network planning separately. |
| P2 | Linux maintenance role placement and source joins | Detection found 70 desktop integration maintenance messages across seven server-role hosts and an orphan SMB mapping. The network reviewer added two unresolved HTTP file references. Separate baseline package eligibility from source loss. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) · [Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
