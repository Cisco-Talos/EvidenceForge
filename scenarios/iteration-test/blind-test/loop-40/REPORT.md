# Loop 40 blind realism assessment

Revision 601 uses the device's configured two-minute UDP idle timer
after last observed activity. The full comparison joined 1,026
ASA build/teardown pairs to two-packet Zeek DNS observations. All
1,026 reported idle intervals were within one second of 120 seconds
at ASA's displayed precision. The two build-only connections had
estimated expiries after the 19:00 UTC collection cutoff. The ASA log
contains all data changes. The remaining 116 files match loop 39
byte for byte. All 252 focused tests, the slow firewall timing
control, and configuration validation across 105 files passed.
[Family contract](family-contract.md),
[joined idle census](asa-udp-joined-dns-idle-census.json), and
[file comparison](asa-udp-bundle-diff.json).

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 94 | 76 |
| Detection Engineer | Synthetic | 86 | 69 |
| Network Forensics | Synthetic | 96 | 87 |
| Host/EDR Forensics | Synthetic | 92 | 78 |
| Mean | Likely synthetic | | **77.50** |

Automated evaluation passed at **98.46** across **156,952** records.
The five-loop rolling blind mean was **77.90**. The standalone
verdicts agreed and the score range was 18 points. The initial blind
mean fell four points. Most of the source evidence was byte-identical,
so the score movement alone cannot attribute a change in realism to
the timer policy.

## Independent evidence and disposition

| Priority | Finding | Disposition |
|---|---|---|
| P0 | Opaque proxy tunnel stream accounting | The network panel again found strict pairings where the downstream tunnel reports bytes absent upstream. This requires shared allocation of the two transport budgets and TLS material before publication. |
| P1 | Mac native clock and authored phase patterns | The host and threat-hunting panels independently reconstructed all 354 native counters at exactly 24 ticks per wall-clock microsecond, and found repeated independent shell-fork fractions. |
| P1 | Packet ledger and source ordering | Network forensics found 35 exact 1,500-byte per-packet aggregates across clean TCP directions. Threat hunting identified local download opens ahead of the matched network records across platforms. Packet accounting, application open semantics, and collector timing need distinct controls. |
| P2 | Isolated Zeek SMB mapping gap | Detection corroborated the flow with endpoint and Windows audit sources, while the mapping lacked a Zeek connection row. The isolated pattern is consistent with source loss and merits coverage qualification. |
| Qualified | Windows Event 5156 missing-field allegation | Microsoft's raw Version 1 XML itself omits both fields. Microsoft documents their addition to blocked events 5152 and 5157. The panel's observation is preserved and its conclusion cannot establish a general 5156 contract. [5156 XML](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5156) and [filter-origin documentation](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/filter-origin-documentation) |

[Threat Hunter](threat-hunter-report.md) ·
[Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) ·
[Host/EDR Forensics](host-forensics-report.md)

## Carryover verification

The final corpus retains the SMTP, NTLM, Zeek UDP state, Postfix,
WFP, Mac boot, Mac SSH and TLS certificate controls.
[SMTP and Dovecot](carryover-probes.json) ·
[NTLM and UDP](prior-source-native-regression-census.json) ·
[Postfix](postfix-queue-timing.json) ·
[WFP](windows-wfp-filter-identity.json) ·
[Mac boot](macos-native-boot-consistency.json) ·
[Mac SSH](macos-ssh-native-ecar-order.json) ·
[TLS certificates](zeek-tls-certificate-projection.json)
