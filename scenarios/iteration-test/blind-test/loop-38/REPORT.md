# Loop 38 blind realism assessment

Revision 599 applies the eCAR session login floor after the Mac process
has adopted an authenticated audit origin. The two exact receiver
executable observations now precede login by **1.448 and 1.698 seconds**.
Both appeared 3 ms after login in loop 37. The corresponding Mac Endpoint
Security and Unified Log events, timestamps and PID versions match the
prior run. Only the two Mac eCAR files changed among 117 data files.
Seventy focused tests and 19 routed integration cases passed, including
the transport and authenticated shell lifecycle controls.
[Family contract](family-contract.md),
[rendered identity joins](macos-ssh-native-ecar-order.json), and
[file comparison](preauth-bundle-diff.json).

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 94 | 78 |
| Detection Engineer | Synthetic | 92 | 79 |
| Network Forensics | Synthetic | 98 | 88 |
| Host/EDR Forensics | Synthetic | 72 | 63 |
| Mean | Likely synthetic | | **77.00** |

Automated evaluation passed at **98.46** across **156,864** records.
The five-loop rolling blind mean was **77.65**. The four standalone
verdicts agreed and the score range was 25 points. The blind mean fell
3.25 points. Network files stayed byte-identical while the network
reviewer score increased five points.

## Independent evidence and disposition

| Priority | Finding | Disposition |
|---|---|---|
| P0 | Certificate export depends on the eventual TCP end state | Detection reported no SSL chain references or X.509 rows in all 49 clean non-SF TLS 1.2 ECDHE observations with complete certificate files. All 822 comparable clean SF observations joined. Root reproduced the full counts and found the state condition in both source admission and the X.509 emitter. Selected for loop 39. [Census](zeek-tls-certificate-projection.json) |
| P0 | Forwarded HTTP and opaque CONNECT contracts | The threat hunter found an egress upload response that predated the same-sensor file analysis completion. Network forensics found 55 identical close timestamps in 58 comparable plain HTTP pairs, and nine opaque tunnels with inadequate upstream payload. Shared request-phase and stream-budget ownership remains open. |
| P1 | Failed transport and endpoint timing | Network forensics found five SSH failure records after corresponding transport close. Threat hunting found uniform single-SYN evidence across 3,659 TCP S0 rows. Network also measured a low-byte failed RDP/NLA case. The physical and observed time bounds warrant separate controls. |
| P1 | Endpoint workload and authored timing | Reviewers noted the repeated native Mac fork fractions, Type 3 session duration ceiling, and repeated IRQ vocabulary. Zsh history elapsed time has a plausible incremental-export explanation. |

[Threat Hunter](threat-hunter-report.md) ·
[Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) ·
[Host/EDR Forensics](host-forensics-report.md)
