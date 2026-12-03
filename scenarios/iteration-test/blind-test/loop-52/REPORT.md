# Loop 52 blind realism assessment

Revision 615 leaves an unavailable source port on Windows Type 3
successes when the authenticating service supplied no exact port and
the generator modeled no owned transport. The native Security export
retains the remote address. Forty workstation success records carried
unsupported nonzero ports on the preceding replay. All 23 successes
in the current replay retain the remote address and show an unavailable
port. All four workstation failures still join to transport and WFP
evidence. Each of 339 DC and file-server successes with a positive port
joins to observed transport. Three assertions reproduced the prior
behavior. The focused run passed all 571 selected tests. [Family
contract](family-contract.md) · [Before](windows-type3-port-baseline.json) ·
[After](windows-type3-port-census.json)

The change avoids consuming a baseline RNG draw for an unavailable
port, which shifted later activity. The frozen replay retained two
identical files, changed 114 common files, added one, and removed
three. The source-port census measures the targeted contract. The panel
reviews the whole regenerated bundle. [File comparison](data-diff-from-51.json)

Automated evaluation passed at **98.49** across **148,185** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 87 | 76 |
| Detection Engineer | Synthetic | 84 | 76 |
| Network Forensics | Synthetic | 95 | 88 |
| Host/EDR Forensics | Synthetic | 89 | 76 |
| Mean | Likely synthetic | | **79.00** |

The five-loop rolling mean is **77.35**. The four reviewers agree on
the verdict and the deliberation thresholds were clear.

## Independent findings

| Priority | Finding | Evidence |
|---|---|---|
| P0 | Opaque CONNECT downstream byte accounting | The network reviewer identified 12 of 546 strongly matched tunnels where the proxy reports forwarding more payload than the upstream transport carried. In one example the proxy reports 2,863 bytes and the upstream flow records 1,582. Both Zeek legs report no content gap and corroborating ASA teardowns agree with their respective IP-byte totals. |
| P1 | macOS extended shell history duration | All 42 history entries show zero seconds. Three foreground SSH commands join to native process lifetimes of 648.762, 536.969, and 970.890 seconds. |
| P1 | Common timestamps across different source paths | The detection reviewer observed a positive 35–639 ms Security delay on all 893 paired Windows 4688/Sysmon 1 process starts and 22 of 46 SSH PAM closes in a 24–92 second window after the hour. The threat hunter found repeat sub-microsecond Mac fork phases and two RDP transport durations within 96 microseconds. |
| P2 | Network event-history and alert projection | All 1,348 observed established TCP records with content gaps place the first gap annotation after both FIN markers. Eighty-four of 86 matched DNS query alerts appear after the corresponding response. Check the native semantics of each timestamp and ordered field. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) · [Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
