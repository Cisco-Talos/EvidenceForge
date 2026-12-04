# Loop 60 blind realism assessment

Revision 625 removes independently sampled NetworkManager device,
global-connectivity and lease state messages. The DHCP action now
emits the native bound-address notice on Linux workstations after
acknowledged IPv4 leases, using the exact live daemon and the shared
lease lifecycle. All **322** focused tests passed, with one existing
skip. All **105** configuration checks passed.
[Family contract and NetworkManager references](family-contract.md)

The previous replay contained **40** unowned device transitions,
**21** global state notices, and **24** independent lease notices.
Those rows are absent. All **18** emitted replacement notices join to
one same-host DHCP ACK and bound record. They follow the ACK by
**2.000 to 38.011 ms** in the visible syslog. Three workstations
contribute the records. No link activation is inferred from renewing
a lease.
[Lease census](networkmanager-dhcp-census.json)

Changing the generic template pool also changed later samples in the
shared baseline stream. **111** common data files changed, two were
byte-identical, and four each were added and removed. The file count
stayed at **117** and the authored scenario and input hashes stayed
fixed. This broader change limits attribution of the panel score to
the NetworkManager repair.
[File comparison](data-diff-from-59.json)

Automated evaluation passed at **98.38** across **143,870** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 95 | 79 |
| Detection Engineer | Synthetic | 89 | 72 |
| Network Forensics | Synthetic | 77 | 67 |
| Host/EDR Forensics | Synthetic | 88 | 75 |
| Mean | Likely synthetic | | **73.25** |

The five-loop rolling mean is **75.00**. All verdicts agree and no
deliberation threshold triggered. No panelist repeated the Linux
NetworkManager transition finding.

## Independent findings

| Priority | Finding | Evidence |
|---|---|---|
| P1 | macOS authored shell-fork phase | Three reviewers found the repeated submicrosecond phase across distinct fork bursts on both Macs. The declared whole-second behavior and earlier native-clock qualification still apply. |
| P1 | Linux SSH close cadence | Host forensics found 18 of 34 matched closes in the first two minutes of an hour across eight hosts. |
| P2 | Windows DC SMB and network logon pairing | Threat hunter found two apparent logons before initiation on the same receiver. The recorded logons have unavailable source ports, so a distinct transport remains possible. |
| P2 | MySQL and syslog transport texture | Network forensics found tightly bounded byte distributions among 213 successful MySQL connections and recurring short TCP syslog sessions. |
| P2 | Cross-sensor and native clock distributions | Reviewers measured stable Zeek clock separation and near-exact Mac wall-to-Mach conversion. Export and clock relationships remain credible alternatives. |

The network and detection reviewers again found one SMB mapping with
no corresponding connection record. Sealed evidence confirms the
same UID is intentionally filtered by modeled collection loss while
the mapping is expected present. Panel scores are preserved.
[Collection calibration](smb-collection-calibration.json)

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
