# Loop 70 blind realism assessment

Revision 636 reserves the modeled Sysmon provider process ID and
worker IDs in the shared Windows State allocator. The source uses the
same deterministic host pool for exact publication and ordinary
worker reuse. Ordinary and staged process allocation, primary thread
planning, and explicit worker allocation respect provider occupancy.
The 624 focused tests passed, with 93 extended tests deselected.
The regression forces both allocator cursors onto the provider pool
and verifies successful placement in other IDs.
[Family contract and Microsoft references](family-contract.md)

The baseline census reproduces **10** provider ThreadIDs overlapping
separately observed live processes, across 746 complete native
process lifetimes. Eight Event 10 subject thread references also
reuse an observed provider worker ID. The candidate has **zero**
of either overlap across **11,113 Sysmon observations and 708 complete
lifetimes** on ten Windows hosts. All ten host-level sets of observed
provider PIDs and TIDs match exactly. Only six of 115 common data
files are byte-identical, with three added and two removed. Changes
to canonical process identities resampled other generated activity,
so the report treats this as a broad bundle comparison with an
independent targeted regression. The scope is the modeled Sysmon
provider, with other Windows provider IDs outside this verification.
[Provider reservation census](sysmon-provider-reservation-census.json) · [File comparison](data-diff-from-69.json)

Automated evaluation passed at **98.45** across **139,356** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 91 | 78 |
| Detection Engineer | Synthetic | 72 | 63 |
| Network Forensics | Synthetic | 83 | 74 |
| Host/EDR Forensics | Synthetic | 82 | 72 |
| Mean | Likely synthetic | | **71.75** |

The five-loop rolling mean is **74.85**. All four verdicts agreed,
and the 15-point spread required no deliberation. The host reviewer
did not repeat the Sysmon provider ID overlap. Broad baseline
resampling limits attribution of the 2.75-point blind reduction.

## Independent findings

| Priority | Finding | Reviewer evidence | Scope and owner |
|---|---|---|---|
| P1 | Repeated Linux SSH close phase | Network found 27 of 56 core successful SSH closes in the first three minutes of an hour and bounded 5.288–13.201 s auth delay on 43 exact tuple joins. | Baseline scheduling, transport close interval, and separate authentication observation timing. |
| P1 | Kerberos ticket encryption varies within stable groups | Hunter found multiple encryption types in 126 of 130 groups with five or more Security 4769 events. Eighty-one used all three observed types. | Service and credential capability negotiation. Stable observed grouping does not establish the exact client capabilities. |
| P1 | Native macOS clock and thread texture | Host found all 337 ES rows fit a fixed 24 MHz host conversion within one tick. Detection found compressed thread ranges with mirrored offsets and exit waves. | Native clock and thread allocation owners. Export rebasing could explain the clock relationship. |
| P2 | Windows process start source lag | Host reproduced one-sided Security lag of 35.116–648.900 ms in all 878 exact Sysmon creation joins across ten hosts. | Source timing and collection semantics. |
| P2 | Linux background daemon message repetition | Host found 557 irqbalance rows across eleven systems with three to four exact messages per host. | Daemon event eligibility and distribution profile. |
| P2 | File and SMB timestamp relationships | Hunter found three file CREATE observations before matched proxy transport and 10 of 39 exact-tuple SMB logins after Zeek close. Source clock and create-before-transfer behavior qualify the examples. | Document file action semantics and source clock differences before attributing a shared contradiction. |

Detection's missing SMB transport UID again corresponds to the
collection-loss control by time and tuple. Network found all 13,085
Zeek DNS, HTTP, and TLS observations joined their local transport.
[SMB collection calibration](../loop-62/smb-collection-calibration.json)

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
