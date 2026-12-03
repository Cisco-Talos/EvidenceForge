# Loop 46 blind realism assessment

Revision 607 applies the Linux receiver's endpoint clock to its native
Samba syslog headers. The focused regression reproduced the missing
clock projection, and 183 focused cases and two rendered Samba
integration cases passed. All 52 unique worker joins remain available.
The median interval from Samba service syslog to the worker's eCAR
start fell from 1.535 seconds to 90 milliseconds. Service records
still lead eCAR collection in 41 of the 52 pairs, with a maximum lead
of 382 milliseconds. The canonical example places the worker start
before tree activity. The remaining difference needs provider latency
analysis. [Family contract](family-contract.md) ·
[Before](samba-receiver-clock-baseline.json) · [After](samba-receiver-clock-census.json)

The changed evidence consists of 308 headers in the Samba server's
syslog. The record bodies and remaining 116 files match the prior
bundle. [Source comparison](samba-clock-isolation.json)

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 88 | 74 |
| Detection Engineer | Synthetic | 87 | 76 |
| Network Forensics | Synthetic | 96 | 86 |
| Host/EDR Forensics | Synthetic | 96 | 86 |
| Mean | Confidently synthetic | | **80.50** |

Automated evaluation passed at **98.46** across **156,952** records.
The rolling five-loop blind mean is **76.20**. The four verdicts agree.
The four-point rise in blind mean reflects a new panel and broad
readout across evidence, including the unchanged network files.

## Independent findings

| Priority | Finding | Evidence and disposition |
|---|---|---|
| P0 | Opaque CONNECT response accounting | The network reviewer found three example mismatches and corroborated upstream totals across Zeek and firewall counters in two cases. Exact synthetic request pairs already reproduce the underlying planner defect. |
| P1 | macOS clock precision and fork scheduling | Host and threat reviewers independently confirm the tick grid and repeated native shell-fork phases. The two issues have separate clock and action timing owners. |
| P1 | Windows 4769 account naming | Detection reports unqualified client account names in all 2,001 Version 0 service-ticket records. Check the documented successful event and realm conventions before changing output. |
| P1 | HTTP response timing | The threat hunter found a same-sensor response file beginning 16.9 ms into an 11.585-second request file. Determine the request and response phases and whether the HTTP semantics allow early response. |
| P2 | Linux SSH and Windows provider timing | Host forensics reports 26 of 55 Linux normalized login records precede matched OpenSSH acceptance, with the sign depending on host. Detection also finds a shared Windows provider lower bound. Confirm clock ownership and latency policies independently. |

[Threat Hunter](threat-hunter-report.md) ·
[Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) ·
[Host/EDR Forensics](host-forensics-report.md)
