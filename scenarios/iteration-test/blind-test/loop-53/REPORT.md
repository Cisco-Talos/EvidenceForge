# Loop 53 blind realism assessment

Revision 616 carries the admitted client's opaque CONNECT response
payload into the canonical origin TCP accounting, with the CONNECT
control response removed. The exact fixture now reconciles 3,532
relayed bytes with 3,532 upstream bytes, up from 3,031. The 18 controlled
trials have zero response overruns after the change. The 221 focused
tests cover the proxy and network admission paths, including inspection
and application reuse. [Family contract](family-contract.md) ·
[Exact fixture before](opaque-connect-owner-probe-before.json) ·
[Exact fixture after](opaque-connect-owner-probe-after.json)

Both full replays yield 552 strongly joined tunnels with no reported
gaps. Downstream overruns fall from 12 to zero, and exact response
matches rise from 504 to 516. The 36 upstream excess observations
remain. The representative PyPI flow kept its original UID and now
carries all 2,863 relayed bytes upstream, compared with 1,582 before.
Across the full sample, 26 DMZ Zeek connection records and 24 perimeter
ASA records changed. The other 115 visible files are byte-identical.
[Before](opaque-connect-response-baseline.json) ·
[After](opaque-connect-response-census.json) ·
[File comparison](data-diff-from-52.json)

Automated evaluation passed at **98.49** across **148,185** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 78 | 67 |
| Detection Engineer | Synthetic | 76 | 67 |
| Network Forensics | Synthetic | 78 | 69 |
| Host/EDR Forensics | Synthetic | 88 | 77 |
| Mean | Likely synthetic | | **70.00** |

The five-loop rolling mean is **75.35**. All four verdicts agree and
the deliberation thresholds were clear. Network forensics independently
reported coherent proxy bytes in its sample. The score moved nine
points, and the panel scored the complete bundle independently.

## Independent findings

| Priority | Finding | Evidence |
|---|---|---|
| P1 | DNS TXT response sizing | The network reviewer found 86 single-answer TXT responses with UDP payload below a conventional echoed question plus the displayed answer. A response that omits the question remains a possible explanation. Check the canonical wire model. |
| P1 | Linux SSH auth ordering and session-close clustering | Host forensics found eCAR success before native Accepted in 20 of 52 exact tuples. Detection found 22 of 46 matched PAM closes in the first two minutes after the hour. Clock transforms, source collection, and canonical scheduling are distinct factors. |
| P1 | Same-sensor SMB orphan | Three reviewers found a mid-window Zeek SMB mapping without its same-tuple core conn row. Target eCAR independently observes the inbound flow. |
| P2 | SMB telemetry joins after wire close | The threat hunter found 10 of 46 eCAR SMB logins after exact Zeek close by more than 50 ms. It corroborated two of those with native Samba timestamps and noted that collector or host offsets could account for some cases. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) · [Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
