# Loop 65 blind realism assessment

The session allocator uses a host-level workload budget, varying hourly
anchors, and bounded minute and subsecond offsets. Direct allocation,
preview and staged cohorts share the same candidate arithmetic. The
allocator preserves range, uniqueness, reservations, checkpoint owner
state, and chronological sanity for out-of-order requests.
[Family contract](family-contract.md)

Among hosts with at least four eligible logons across three hours,
native Windows rates spread from the previous **136.506–136.584** to
**124.459–192.439** ID units per second. Linux normalized SSH rates
spread from **136.449–136.700** to **119.072–180.968**. All 348
visible matched Windows Type 3/10 closes follow their opens. Only two
of 112 common files match byte for byte, with four added and five
removed. Identity-dependent timing and baseline activity resampled,
so the raw bundle score cannot isolate the allocator's effect.
[Allocation census](logon-allocation-census.json) · [File comparison](data-diff-from-64.json)

The initial revision 630 attempt failed because a process-owned
network interval crossed a frozen SSH transport close. Revision 631
treats that close as the ownership deadline and leaves a foreground
completion whose grace crosses the deadline with the exact SSH
continuation. The candidate finishes generation. The same observed
process and shell both have terminal eCAR records, and the two
network sensors each saw the same 16 attempted tuples. The eCAR
timestamps put the child exit 229 ms after its shell exit. This
remaining source timestamp-order discrepancy is separate from the
child-first canonical teardown verified by the exact regression.
[Recovery census](ssh-deadline-recovery-census.json)

The allocator and service projection gate had 514 focused passes.
The recovery gate had 96 routine and 52 extended passes. An
isolated rerun with the prior allocator reproduced stale service
projection hashes. The new golden outputs retain the exact Windows
and eCAR LogonID join, and retry output still matches the reference
byte for byte.

Automated evaluation passed at **98.16** across **144,364** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 94 | 77 |
| Detection Engineer | Synthetic | 79 | 69 |
| Network Forensics | Synthetic | 92 | 86 |
| Host/EDR Forensics | Synthetic | 96 | 73 |
| Mean | Likely synthetic | | **76.25** |

The five-loop rolling mean is **74.80**. The verdicts agree and
the 17-point range required no deliberation. No reviewer repeated
the shared session counter slope.

## Independent findings

| Priority | Finding | Reviewer evidence | Scope and owner |
|---|---|---|---|
| P1 | Opaque CONNECT TLS certificate budget | Network isolated eight inferred TLS 1.2 pass-through tunnels whose downstream response was smaller than upstream DER certificate bytes alone. Seven have no recorded misses on either leg. | Shared proxy payload negotiation and upstream TLS framing. The reviewer inferred leg correspondence since no shared upstream ID is exported. |
| P1 | Mac shell event phase locking | Hunter and host found three bursts with repeated submicrosecond wall-clock phase over 63–81 seconds. Native Mach timestamps preserve the same relationship. | Shell scheduling or authored cadence. Compare immutable author offsets and actual resolved timestamps before adapting the cadence. |
| P2 | Linux irqbalance message cohort | Detection found 530 records across 11 hosts with four bodies and one invariant shared IRQ/device combination. Host found a separate snapd desktop integration repetition on several servers. | Daemon-native content and workload eligibility. |
| P2 | Exact-minute Mac SSH exits and Windows remote logon delay | Detection and host observe two Mac SSH parent exits about 2.2 ms before minute boundaries with consistent normalized logout delay. Detection finds nine Windows Type 10 logons with first-packet delays from 7.550 to 9.096 seconds. | Session lifecycles and source clocks. The platforms have distinct owners. |
| P2 | Quantized local Windows failure timing | Hunter finds all 14 neighboring Type 2/7 Security failure gaps at or below a minute sit within a millisecond of whole seconds. | Failed logon scheduler and its authored event scope. |
| P2 | Snort and SYN timing and length patterns | Network sees fixed alert offsets after clock pairing across protocols and exact SYN length cohorts. | Sensor projection separated from packet accounting. |

The apparent workstation SMB ordering clears when the reviewer
calibrates the local WFP-to-Zeek offset on an unrelated independent
flow. The missing SMB sibling remains a known collection-loss control.
[Loop 62 calibration](../loop-62/smb-collection-calibration.json)

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
