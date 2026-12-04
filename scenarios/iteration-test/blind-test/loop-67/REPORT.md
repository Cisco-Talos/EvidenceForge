# Loop 67 blind realism assessment

Revision 633 orders the existing responder payload marker before
client payload in complete classic MySQL and SMTP histories. The
shared canonical transaction owns the application greeting. Native
source renderers receive the same settled history. The repair also
removes MySQL from the generic client-first payload floor, so a
one-direction greeting does not fabricate a client request. All 237
focused tests passed, with 31 extended tests deselected.
[Family contract and protocol sources](family-contract.md)

All **223** established MySQL flows at each of its two sensors
now start with responder data. Their **195** exact no-gap cross-sensor
matches agree. All **79** decoded SMTP flows do the same, including
56 STARTTLS and 23 plaintext observations. The prior bundle showed
client data first in every one of these cohorts.

Exactly 525 Zeek records changed and every difference is confined to
the history field. Every affected row retains the complete marker
multiset, directional packet and byte totals, and exact connection
ID and timestamp. The remaining 114 data files are byte-identical.
[TCP greeting census](tcp-greeting-census.json) · [File comparison](data-diff-from-66.json)

Automated evaluation passed at **98.58** over **138,944** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 92 | 75 |
| Detection Engineer | Synthetic | 72 | 65 |
| Network Forensics | Synthetic | 93 | 83 |
| Host/EDR Forensics | Synthetic | 90 | 78 |
| Mean | Likely synthetic | | **75.25** |

The five-loop rolling mean is **75.75**. No deliberation threshold
triggered. The blind panel did not repeat the greeting finding.
The network reviewer also reported exact proxy accounting in 912
joined tunnel samples.

## Independent findings

| Priority | Finding | Reviewer evidence | Scope and owner |
|---|---|---|---|
| P1 | OCSP responders share an update schedule | Network observed 122 records across three sensors and ten issuer identities. All switch together from 11:00 to 15:00 UTC thisUpdate cohorts at a 16:00 collection boundary. The sample contains 74 deduplicated objects. | Canonical responder cache publication and authority identity. |
| P1 | Linux SSH closes cluster at hour boundaries | Host found 20 of 44 same-PID open-and-close pairs closing in minutes 00–01, compared with two of 54 available accepts. | Baseline session horizon or canonical close scheduler. |
| P1 | RDP timing has tightly repeated patterns | Hunter reproduced three reconnect lifetimes within 1.705 ms. Detection measured all 15 uniquely joined Type 10 auths 7.054–9.966 seconds past transport starts. | Reconnect longevity and authentication timing have separate owners. |
| P2 | Windows process source ordering and Mac stream metadata | Host found Security later than Sysmon on all 914 matches. Mac native sequence counters restart at zero and have no gaps across both visible streams. Export collection semantics can explain the documented samples. | Endpoint timing and source sequence projection. |
| P2 | TCP size ceiling and IDS HTTP nonrecognition | Hunter found 38 rows at an exact directional MTU ceiling. Network found six CONNECT alerts with no corresponding HTTP decode in complete, data-bearing sensor flows. | Directional packet accounting and source observation alignment. |
| P2 | Smooth per-host Windows LUID progression | Detection found a strong time correlation on three servers. The prior near-identical slope across platform families is distinct from smooth per-host motion. | Remaining allocator model calibration. |

The apparent SMB authentication inversion clears after host clock
calibration using unrelated WFP matches. The missing SMB connection
has the same authored time and tuple as the collection control.
[SMB collection control](../loop-62/smb-collection-calibration.json)

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
