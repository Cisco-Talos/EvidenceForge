# Loop 39 blind realism assessment

Revision 600 preserves completed TLS certificate analysis across the
later TCP teardown. All 49 clean non-SF TLS 1.2 ECDHE observations
that previously had orphan certificate files now have matching SSL
references and X.509 records. The 822 clean SF controls still join.
The complete difference consists of 51 SSL chain fields and 90 new
X.509 rows across six files. The other 111 files are byte-identical.
All 163 focused tests passed. The old authoritative bundle retained
its exact score and record count when re-evaluated.
[Family contract](family-contract.md),
[certificate census](zeek-tls-certificate-projection.json), and
[file comparison](zeek-cert-bundle-diff.json).

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 88 | 76 |
| Detection Engineer | Synthetic | 90 | 78 |
| Network Forensics | Synthetic | 97 | 84 |
| Host/EDR Forensics | Synthetic | 95 | 88 |
| Mean | Confidently synthetic | | **81.50** |

Automated evaluation passed at **98.46** across **156,954** records.
The five-loop rolling blind mean was **78.75**. The four standalone
verdicts agreed and the score range was 12 points. The initial mean
increased 4.50 points. The host score alone increased 25 points on
byte-identical host evidence.

## Independent evidence and disposition

| Priority | Finding | Disposition |
|---|---|---|
| P0 | Shared opaque CONNECT payload budget | Detection and network forensics both verified byte discrepancies in strict pairings. The strongest observations include fully captured upstream TLS certificate files larger than the entire downstream tunnel response. Repair needs a common budget before publishing the two transport legs. |
| P1 | Exact native Mac clock quantization | Three reviewers reproduced the exact 24-tick affine mapping from wall-clock microseconds across all 354 visible Mac Endpoint Security and Unified Log rows. Varying host boot times fixed the cross-host phase alignment. The clock grids remain a separate precision contract. |
| P1 | ASA datagram state expiry | The loop 37 network panel measured 98 displayed durations for 1,028 comparable two-packet DNS exchanges. This confirmed earlier panels. Root rejoined all 1,028 in the current bundle, with reported ASA duration minus Zeek duration ranging from 1.961 to 118.105 seconds. The device policy owns this bounded fix. Selected for loop 40. [Joined census](asa-udp-joined-dns-idle-census.json) |
| P1 | IDS timing and Windows process-exit clustering | The network reviewer found alert event times later than short observed flows and the threat hunter reproduced concentrated Windows process exits. Sensor clock semantics and workload scheduling need separate controls. |
| P2 | Mac native volume identity and DNS negative answers | The file-stat test and small authoritative AAAA answers warrant native capture qualification before changing either model. The panel found substantial consistent process, SSH and proxy pivots. |

[Threat Hunter](threat-hunter-report.md) ·
[Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) ·
[Host/EDR Forensics](host-forensics-report.md)
