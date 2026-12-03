# Loop 62 blind realism assessment

Revision 627 is a family-level fix at the ordered firewall-policy
matcher. Both baseline decision paths and routed connection planning
can carry the first matching rule into the existing ASA fields.
A known denying rule can report a repeatable firewall and ACL
scoped identifier. Defaults and force-only denials carry the absent
metadata indication. The second hash remains absent because the
policy does not model expanded object groups.
[Family contract and Cisco reference](family-contract.md)

The previous ASA export reported 81 unique nonzero hash pairs on
445 denials. The candidate has 425 denies with zero metadata. The
frozen benchmark defines permit rules and an implicit default deny.
Focused controls cover the explicit-deny sibling, filename-independent
scope, and differentiation across firewalls and rules. All 255
focused tests and 105 configuration checks passed.

Removing the packet-owned draws resampled unrelated baseline data.
Of common data files, 110 changed and two were byte-identical. Five
were added and five removed. The authored input hashes remain fixed.
[ASA census](asa-deny-hash-census.json) · [File comparison](data-diff-from-61.json)

Automated evaluation passed at **98.29** across **143,625** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 96 | 86 |
| Detection Engineer | Synthetic | 86 | 74 |
| Network Forensics | Synthetic | 68 | 57 |
| Host/EDR Forensics | Synthetic | 92 | 84 |
| Mean | Likely synthetic | | **75.25** |

The five-loop rolling mean is **74.10**. The four assessments agree,
and the score range of 29 did not trigger deliberation. The network
review did not repeat the ASA hash finding. Reviewer weighting and
baseline resampling limit causal attribution of the 0.50-point
increase in the whole-bundle score.

## Independent findings

| Priority | Finding | Reviewer evidence | Scope and owner |
|---|---|---|---|
| P1 | Third-party Mac executable metadata cohort | Host measured 15 paths across both Macs with the same exact midnight mtime, and 13 with matching birthtime and ctime. | Repeated across vendors and hosts. Installed artifact provisioning and file stat semantics own this representation. |
| P1 | Samba operation clock translation | Threat hunter found 33 of 34 multi-operation UIDs retain a nearly constant inter-source offset within each UID, with offsets varying between UIDs. | Cross-source timing owner. Confirm network and endpoint observation semantics before adjusting. |
| P1 | Two-leg upload body timing | Threat hunter found an origin response body seen before a matching upload observation's reported lifetime ended. | Proxy and file observation owners. Confirm observed duration semantics and request-body gating. |
| P2 | IDS onset delay | Detection found 148 exact Snort and Zeek matches across signatures within the same 216–312 ms band. | Sensor time and alert projection. An independent clock may explain much of the absolute gap. |
| P2 | Mac shell and RDP timing patterns | Multiple reviewers found authored Mac fork clusters and a nearly identical duration on two RDP reconnection legs. | Check authored timing before attributing either exact interval to projection. |

The isolated SMB mapping is preserved alongside intentional
transport collection loss. [Collection calibration](smb-collection-calibration.json)

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
