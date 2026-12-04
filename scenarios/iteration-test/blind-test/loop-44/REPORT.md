# Loop 44 blind realism assessment

Revision 605 schedules macOS PID 1 within the user-space startup
sequence. All 67 focused boot, collector, and installed file cases
passed. All 354 native records still recover the same per-host kernel
origin as loop 43. The visible `launchd` starts follow those origins by
1.000879 and 1.071112 seconds. Both Macs' Endpoint Security and eCAR
files changed. The remaining 113 native files match byte for byte.
[Family contract](family-contract.md) · [Census](macos-kernel-launchd-census.json) ·
[Byte comparison](data-diff-from-43.json)

The exact opaque CONNECT owner control confirms 12 mismatches across
18 requests, including six full TLS 1.2 handshakes and six TLS 1.3
handshakes. All six large explicit payload controls agree. The paired
transport admission change remains open. [Control](opaque-connect-owner-control.json)

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 77 | 71 |
| Detection Engineer | Synthetic | 93 | 83 |
| Network Forensics | Synthetic | 80 | 71 |
| Host/EDR Forensics | Synthetic | 93 | 78 |
| Mean | Likely synthetic | | **75.75** |

Automated evaluation passed at **98.46** across **156,952** records. The
rolling five-loop initial mean is **76.00**. The four verdicts agree and
the score range is 12 points. The controlled census verifies the startup
correction independently of the blind scores.

## Independent findings

| Priority | Finding | Evidence and disposition |
|---|---|---|
| P0 | Opaque CONNECT accounting | Seven of 444 strictly associated pairs exceed the inferred upstream reply payload by over 500 bytes. The exact controlled reproduction confirms this family under selected fresh requests. |
| P1 | Mac native precision and Windows schema order | Detection found affine Mach tick quantization across 354 rows and a field order mismatch in all 878 Windows 4624 v2 examples. The fixed kernel anchor and native timestamp precision are distinct. |
| P1 | Linux DHCP state evidence | Host forensics identified 11 NetworkManager renew-to-bound transitions across three hosts that are substantially separated from visible DHCP exchanges. Its 18 `dhclient` acknowledgements matched nearby wire activity. |
| P2 | File creation before visible transfer | Threat hunting found the pattern on three platforms, including one same-provider Windows check. Opening an empty destination before the network exchange is plausible, so check file content and completion timing before changing generation. |
| P2 | Windows timestamp distribution and Zeek references | Host forensics found only positive Security-to-Sysmon process-create offsets. Network forensics found three missing HTTP file rows and one SMB connection gap. Provider latency, source scope, and deliberate record loss need to be evaluated before repair. |

[Threat Hunter](threat-hunter-report.md) ·
[Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) ·
[Host/EDR Forensics](host-forensics-report.md)
