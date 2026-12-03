# Loop 31 blind realism assessment

Loop 31 measures the November 20 benchmark on dev commit `25353f95` and
generation behavior revision 591. Generation succeeded and the authoritative
bundle passed integrity verification. The four authored hashes match the epoch.
Ninety-five of 115 files are byte-identical to loop 30. The visible changes are
in 19 eCAR files and one macOS Endpoint Security file.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 86 | 76 |
| Detection Engineer | Synthetic | 93 | 83 |
| Network Forensics | Synthetic | 93 | 85 |
| Host/EDR Forensics | Synthetic | 89 | 76 |
| Mean | Likely synthetic | | **80.00** |

Automated evaluation passed at **98.38** across **143,736** records.
The five-loop rolling synthetic-confidence mean is **50.25**. The initial
verdicts agree and the scores span nine points, so the standalone panel
satisfies the assessment without deliberation.

The blind mean rose by 45.25 points from loop 30. Network telemetry is
byte-identical to loop 30 and the network score rose from 28 to 85.
The crossover in score and unchanged bytes identifies reviewer focus and
weighting as major contributors. The panel uncovered concrete faults the
deterministic acceptance criteria currently miss.

## Independent evidence

- [Threat Hunter](threat-hunter-report.md) confirmed viable Windows, Linux and
  macOS pivots across the sources. Exact Mach reconstruction and a uniform
  one-SYN pattern across 3,825 failed connections raised the score. Traffic
  policy and provenance influence the weight of that second observation.
- [Detection Engineer](detection-engineer-report.md) found an incorrect
  Audit Success keyword on all four failed Windows 4776 events. The reviewer
  measured exact Mach reconstruction across all 326 native Mac records and
  consecutive file inodes beginning at a power-of-two boundary on one host.
- [Network Forensics](network-forensics-report.md) found inconsistent opaque
  CONNECT directional bytes in 16 of 86 conservatively joined tunnels.
  Three Zeek UDP rows with captured packets in both directions used `OTH`.
  ASA duration, IDS alert offsets and OCSP response sizes raised
  distribution concerns that require verified owner or collection evidence.
- [Host/EDR Forensics](host-forensics-report.md) identified ten Mac fork rows
  concentrated on exact fractional seconds and all 538 irqbalance rows
  distributed over four templates. Windows process-token projection and
  Linux SSH lifecycle joins generally held.

## Ranked findings

The priority and categories below come from synthesis. Original reviewer
priorities are unlabeled.

| Priority | Finding | Classification and category | Evidence and disposition |
|---|---|---|---|
| P0 | Failed NTLM audit outcome | New family, hard contradiction | Four 4776 failures on two domain controllers carry the success keyword. The shared canonical builder currently inherits the success result. Failed and successful controlled cases are staged for loop 33. [Microsoft event specification](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4776) |
| P1 | HTTP/1.1 response body order | Sibling defect, hard contradiction | The first-seen order reverses by 81.058 ms and 73.716 ms across two views of one physical connection. The HTTP channel owns transaction phases and the network timing planner owns source projection. [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.3.2) |
| P1 | Opaque CONNECT stream budget | Sibling defect, contract gap | Sixteen of 86 conservative joins reproduce the family. Exact pairing and negotiated TLS floors remain part of the repair contract. |
| P1 | Windows PID/TID overlap | Sibling defect, hard contradiction | The root probe found a DC-02 process with a live peer process's ID as its primary thread ID, visible at creation and termination. The shared host identity namespace belongs to StateManager. [Microsoft's Windows kernel event reference](https://learn.microsoft.com/en-us/archive/msdn-magazine/2009/september/core-os-events-in-windows-7-part-1) |
| P1 | Zeek UDP state | New family, hard contradiction | Three loss-free, bidirectional UDP observations carry `OTH`. The adapter should project the captured packet roles into native UDP state and retain a response-only control. [Zeek 6.2.1 connection script](https://raw.githubusercontent.com/zeek/zeek/v6.2.1/scripts/base/protocols/conn/main.zeek) |
| P1 | Mac clock precision and boot alignment | New family, distribution texture | Threat Hunter and Detection Engineer independently found exact microsecond-grid reconstruction in 326 native records. Clock transformation is also compatible with that pattern. A repair requires the native clock owner and should retain exact ordering between observations. |
| P2 | SMTP analyzer labels | Sibling defect, schema or format | The carryover probe confirmed 56 STARTTLS UIDs with established TLS and the single SMTP label, alongside 23 plaintext controls. The scoped source-native repair is in generation for loop 32. [Zeek SMTP captures](https://docs.zeek.org/en/current/reference/logs/smtp.html) |
| P2 | Linux daemon message generation | Sibling defect, distribution texture | Repeated IRQ diagnostics span 11 hosts at near-convergent proportions. Host eligibility, logging policy and daemon behavior are the relevant owners. |
| P2 | OCSP, firewall, IDS and Postfix texture | Unproven, distribution texture or contract gap | The reported sizes and offsets are reproducible samples. Identifying the proper invariants requires the original response representation, state expiry model, capture clocks and delivery logging policy. |
| P3 | Authored Mac fork phases | Recurring benchmark limitation, distribution texture | The authored operations own this schedule. A new scenario revision would establish a different benchmark experiment. |

The Dovecot carryover probe passed across 20 visible logout summaries.
The reports were produced independently from a checksum-verified copy of the
115 data files. The initial roles and synthetic-confidence means are retained
directly in the score artifact.
