# Loop 36 blind realism assessment

The loop 35 panel identified Windows Filtering Platform IDs shared
across layers. In revision 597, the regenerated census found zero
cross-layer IDs across **11,773** Event 5156 records. Only the outbound
FilterRTID field changed in 5,064 records across ten Windows Security
files. The other 105 files were byte-identical. All 155 focused tests
passed. [Family contract](family-contract.md),
[native census](windows-wfp-filter-identity.json), and
[row comparison](windows-wfp-filter-diff.json).

The earlier revision 596 OCSP run remains an
[unscored diagnostic](unreviewed-ocsp-generation-behavior596/README.md).
The scored run began after the preceding panel and its report were complete.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 87 | 70 |
| Detection Engineer | Synthetic | 70 | 63 |
| Network Forensics | Synthetic | 83 | 73 |
| Host/EDR Forensics | Synthetic | 96 | 87 |
| Mean | Likely synthetic | | **73.25** |

Automated evaluation passed at **98.38** on **143,736** records. The rolling
five-loop blind mean was **77.10**. The four standalone verdicts agreed,
with a 24-point score range. The blind mean fell 8.50 points. Network
evidence stayed byte-identical even as its independent score fell 9 points.

## Independent evidence and disposition

| Priority | Finding | Disposition |
|---|---|---|
| P0 | macOS eCAR SSH preauthentication process sequence | Detection and host forensics independently joined both Mac cases by exact process identity. The native processing events precede authentication, while eCAR timestamps place the daemon transition after LOGIN. Qualify the reserved session, initial receiver fork and source timing boundaries together before changing the graph. |
| P1 | macOS clock and boot phase | The panel recovered all 326 native Mach timestamps from wall time. Endpoint Security and Unified Log both reveal distinct boots pinned to 13:00 UTC. The root census reproduced that shared wall-clock phase. Loop 37 targets the boot planner; the microsecond grid remains a separate timestamp representation issue. |
| P1 | Zeek handshake and datagram duration | Network forensics reported nine distinct TLS handshakes with thin client packet budgets and 210 multi-packet UDP observations with no duration. The UDP cases include 209 syslog observations, useful for testing the canonical one-way forwarding path. |
| P1 | Authored fork timing and perimeter background | Threat hunting reproduced repeated Mac fork fractions and a narrow TCP window pool in 787 WEB-EXT block records. The canonical authored inputs remain fixed for the series. |
| P2 | Postfix worker representation | Host forensics observed one worker on each host across matched relay and submission ports. Listener redirection and attribution are viable alternate explanations. |

[Threat Hunter](threat-hunter-report.md) ·
[Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) ·
[Host/EDR Forensics](host-forensics-report.md) ·
[Native boot census](macos-native-boot-consistency.json) ·
[Exact SSH identity and timing joins](macos-ssh-native-ecar-order.json)
