# Loop 66 blind realism assessment

Revision 632 gives successful pure opaque TCP/443 CONNECT one
directional relay payload. The client adds its CONNECT request and
response bytes. Before client publication the planner previews the
configured TLS 1.2 certificate chain and maximum optional handshake
framing in a cancelled material overlay. The upstream transaction
continues to own certificate publication and actual resumption state.
This conservative reservation can also cover a shorter resumed
handshake. The change covers the relay, leaving independent per-leg
packet and capture behavior in place. All 18 controlled exchanges
agree in both directions. There were 265 focused passes and two
extended tests deselected.
[Family contract](family-contract.md) · [Controlled pairs](opaque-tls-relay-exact-probe.json)

The prior dataset reproduces all eight inferred certificate shortfalls,
including seven with no recorded capture gaps. The revision finds
**zero shortfalls across 176 complete TLS 1.2 chains**. Both relay
directions agree on all **666** unique inferred pairs, including all
521 with no recorded capture gaps. The prior bundle agreed on 616 of
718 inferred pairs and 481 of 564 without recorded gaps. The join
uses the same sensor, exact client-side counters, SNI, and bounded time.
Cohorts changed because baseline activity resampled. Three of 113
common files are byte-identical, with four added and three removed.
[Benchmark census](opaque-tls-relay-benchmark-census.json) · [File comparison](data-diff-from-65.json)

Automated evaluation passed at **98.58** across **138,944** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 93 | 78 |
| Detection Engineer | Synthetic | 86 | 74 |
| Network Forensics | Synthetic | 95 | 90 |
| Host/EDR Forensics | Synthetic | 91 | 76 |
| Mean | Likely synthetic | | **79.50** |

The five-loop rolling mean is **75.75**. All verdicts agree. The
16-point spread required no deliberation. The reviewers did not
repeat the opaque TLS certificate budget issue. The network
reviewer instead found a universal TCP history-order bias.

## Independent findings

| Priority | Finding | Reviewer evidence | Scope and owner |
|---|---|---|---|
| P1 | Server-first protocols have client-first TCP histories | Network found 223 completed MySQL connections at both DB and DMZ sensors with client data before server data. Of these, 195 exact pairs have no reported gap at either sensor. The same order applies to 79 completed SMTP connections, including 70 with no reported gap. | Shared TCP history construction and protocol semantics. |
| P1 | Repeated native shell timestamps | Hunter and detection found three Mac shell fork bursts that reuse a submicrosecond fractional phase over unequal gaps. Previously noted exact wall/Mach mapping and all-zero zsh durations add distribution evidence, with source recording semantics still relevant. | Canonical shell cadence and source clock contracts are distinct. |
| P2 | Independent RDP reconnects share almost identical lifetimes | Host matched three starts, Security 4778 reconnects, eCAR on both endpoints and Zeek. The three durations differ by 1.705 ms across a 776-second cohort. | Canonical reconnect duration owner. |
| P2 | Mac exit cohort and overlapping Chrome identities | Host found at least nine normal exits inside two seconds on each Mac and long-lived top-level Chrome processes sharing visible identity on one host. A separate hidden profile remains possible. | Window-end settlement versus local browser singleton policy. |
| P2 | Installer proxy overhead is fixed at 50 bytes | Hunter counted all seven installer responses at this exact delta across three vendors. Twenty-five other forwarded HTTP 200 records used 23 distinct deltas. | Proxy response transfer budget and emitted headers. |
| P2 | eCAR CONNECT failures coexist with completed payload | Detection found 191 joined Windows TCP tuples with Sysmon Event 3 and eCAR CONNECT failure. A concrete HTTP 301 exchange completed before reset. | Endpoint FLOW disposition must distinguish connect outcome and later transport reset. |

The broad dataset changes and new findings limit attribution of the
3.25-point blind movement to the relay repair.

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
