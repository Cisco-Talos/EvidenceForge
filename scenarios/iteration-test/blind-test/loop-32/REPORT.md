# Loop 32 blind realism assessment

The source-native STARTTLS projection now includes both confirmed analyzers
when the modeled handshake completed and the connection has payload in both
captured directions. The [family contract](family-contract.md) records
the source and the scope of the repair. Generation used revision 592 and the
same four authored input hashes.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 87 | 79 |
| Detection Engineer | Synthetic | 90 | 76 |
| Network Forensics | Synthetic | 77 | 64 |
| Host/EDR Forensics | Synthetic | 96 | 89 |
| Mean | Likely synthetic | | **77.00** |

Automated evaluation passed at **98.38** across **143,736** records. The
five-loop rolling synthetic-confidence mean is **57.10**. All verdicts agree,
the confidence mean is 87.5, and the score range is 25. These results required
the standalone assessment only.

Direct byte comparisons found a single modified source file, core Zeek
`conn.json`. All 56 affected rows changed from `smtp` to `ssl,smtp` in their
service field. The 23 plaintext SMTP controls retain `smtp`. The other 114
record files are byte-identical. The realistic rendering of the field is
verified by the probe and native fixture. The three-point difference in
blind mean is a descriptive result with substantial role-to-role variation.

## Standalone evidence and priorities

- [Threat Hunter](threat-hunter-report.md) identified two Windows service
  installation pivots whose remote logon source ports differed from the
  reviewed SMB/RPC transports. The report also notes macOS SSH native and
  normalized chronology differences and clustered authentication latency.
- [Detection Engineer](detection-engineer-report.md) independently reproduced
  exact host-clock reconstruction and ten clustered Mac forks. It found many
  coherent protocol UID joins and one unresolved SMB mapping with possible
  collection explanations.
- [Network Forensics](network-forensics-report.md) reproduced the ASA lifetime
  distribution across 919 equivalent DNS connections. The panel allowed for
  firewall policy and collection detail, and the root code audit confirmed
  per-flow variation in the timer generator.
- [Host/EDR Forensics](host-forensics-report.md) matched both inferred Mac
  clock origins to visible PID 1 and measured the same 326-record timing grid.
  It also found 16 Linux eCAR login timestamps more than 100 ms ahead of
  matching syslog acceptance rows. Source clock and delivery differences
  require separate qualification.

| Priority | Finding | Classification and category | Disposition |
|---|---|---|---|
| P0 | Audit Success on failed 4776 | Carried new family, hard contradiction | The current bundle still has the four failed records. Revision 593 derives the canonical result and started loop 33 after focused gates passed. |
| P1 | Wire response order and CONNECT accounting | Carried sibling defects, hard contradiction and contract gap | Shared HTTP timing and opaque relay ownership remain open. The targeted HTTP probe reproduced the earlier response inversion in this bundle. |
| P1 | Clock alignment and uptime distribution | Repeated family, distribution texture | The boot planner's whole-day selection explains the identical wall-clock phases. A prospective boot-owner change can verify that part independently of the native submicrosecond profile. |
| P1 | ASA connection-table timers | Repeated family, distribution texture | The observer's per-flow delay explains the observed spread. The device policy owns the UDP idle timer for connection state. |
| P1 | Windows service and SSH endpoint pivots | New family, contract gap | Verify exact canonical relationships and the source timestamp projection before selecting changes. |
| P2 | UDP native Zeek state | Carried new family, hard contradiction | Three datagram observations reproduce the earlier mismatch. Controls for native state derived from captured packet roles are ready for loop 34. |

Thirty-five routine tests and the end-to-end STARTTLS submission and relay
test passed. The behavior manifest and Ruff gates passed. The score artifact
contains all four independent reports and their original results.
