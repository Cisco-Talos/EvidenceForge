# Loop 49 blind realism assessment

Revision 610 projects one native occurrence inside the existing
canonical microsecond. Each of the 349 ES records now matches the
integer Mach conversion of its native wall time. Sixteen still land
on an exact microsecond tick, down from 349. All five Unified Log rows
use ticks inside the enclosing wall microsecond. Both boot anchors,
all calendar microseconds, record order, and all fields outside the
clock pair match the prior output. Only the four Mac native files
changed. [Family contract](family-contract.md) ·
[Clock census](macos-native-clock-census.json) ·
[File comparison](data-diff-from-48.json)

The 363 focused cases and 11 integration cases pass. The source-profile
checks reject a changed wall nanosecond or Mach tick. Restored State
projects the same prepared observation.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 90 | 79 |
| Detection Engineer | Synthetic | 92 | 73 |
| Network Forensics | Synthetic | 93 | 86 |
| Host/EDR Forensics | Synthetic | 82 | 71 |
| Mean | Likely synthetic | | **77.25** |

Automated evaluation passed at **98.46** across **156,952** records.
The five-loop rolling initial blind mean was **78.50**. The four
reviewers agree on the verdict, with no deliberation trigger.

## Independent findings

| Priority | Finding | Evidence and disposition |
|---|---|---|
| P0 | RDP authentication and transport span | Network forensics found two exact-tuple Windows authentication failures with only 61 or 64 responder payload bytes. Trace the failure phase and transport evidence together. |
| P1 | Modeled TCP timeouts | The threat hunter found 1,241 single-SYN outcomes attributed to one Linux process. On 190 of 254 destinations, source SYN lengths vary between attempts. Qualify the common socket plan and capture view. |
| P1 | macOS action cadence and file identities | Detection identified ten shell forks with fixed microsecond-scale phases in three groups. Host forensics found five consecutive native inode IDs beginning at a power of two. The clock repair preserves these separate canonical patterns. |
| P1 | Windows process-source latency and session bootstrap | Detection reproduced the process-create provider offset in all 1,048 matched rows. The prior host report's 20 complete per-session SMSS lifetimes remain open. These checks have separate owners. |
| P2 | Connection parent and application visibility gaps | Network and detection independently confirmed one mid-window SMB mapping without a same-sensor connection. The network reviewer found two HTTP file observations without a matching HTTP transaction on that sensor. Check the source's visibility and expiry decisions. |

The Mach and wall fields continue to follow one shared physical timebase.
The remaining one-tick residual discussed by reviewers follows integer
conversion. Fixed spacing of shell actions is a separate scheduling
finding.

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) · [Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
