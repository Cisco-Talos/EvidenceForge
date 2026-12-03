# Loop 68 blind realism assessment

Revision 634 gives each OCSP responder and issuer key pair a
deterministic status publication phase. The issuer's certificate
status and request bytes retain their canonical ownership, and
repeated lookups in one publication window retain their status
validity times. The independently sampled transport owner remains
in place. All 70 focused tests passed, including request round-trip,
cache stability, shared-responder independent issuer schedules and
transport timing.
[Family contract](family-contract.md)

The prior 122 observations switched between two thisUpdate hours
at a single UTC boundary. The revised 129 observations span six
thisUpdate hours before 16:00 UTC and seven after it, with six
hours shared across those observation slices. All ten issuer
identities remain present. Every observed validity interval
contains its response observation time. The 118 shared sensor
file IDs retain issuer, serial and status. Their changes are the
two status update times and the rendered observation timestamp,
which shifted by −200 to +197 ms. Seven additional observations
remain after churn of four removed and 11 added observations.
Eighty-six of 117 data files are byte-identical. The other 31
include dependent OCSP transport and endpoint evidence, so the
aggregate blind score does not isolate response publication.
[Publication census](ocsp-publication-census.json) · [File comparison](data-diff-from-67.json)

Automated evaluation passed at **98.58** across **138,950** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 89 | 80 |
| Detection Engineer | Synthetic | 72 | 65 |
| Network Forensics | Synthetic | 88 | 76 |
| Host/EDR Forensics | Synthetic | 84 | 72 |
| Mean | Likely synthetic | | **73.25** |

The five-loop rolling mean is **75.50**. The verdicts agree, and the
15-point spread required no deliberation. No reviewer repeated the
synchronized responder publication. Detection also confirmed the
OCSP request and response identity joins.

## Independent findings

| Priority | Finding | Reviewer evidence | Scope and owner |
|---|---|---|---|
| P1 | SMTP packets below the dialogue floor | Network found four total responder packets on seven of 20 zero-gap completed plaintext deliveries and seven of 50 confirmed STARTTLS sessions. Those totals include SYN/ACK, leaving insufficient independently timed greeting, command and data response phases. | Canonical SMTP exchange and derived directional packet ledger. |
| P1 | Abnormal MySQL closes retain client-first histories | For the same known MySQL peer and complete TCP opening, 52 abnormal connections per sensor with payload both ways and no gaps still show client data before greeting. Successful connections are responder-first. | Extend protocol order only where the remaining transport history establishes the opening. |
| P1 | Three RDP legs share nearly identical lifetimes | Hunter reproduced 1.705 ms total duration spread over three separate 776-second transports. | Canonical reconnect lifetime planning. |
| P2 | Mac source clocks and compact kernel thread IDs | Host found all 347 ES wall and Mach times fit one exact clock transformation per Mac. Hunter found the same uncommon three gaps in tightly packed native thread ID ranges on both hosts. | Clock provenance and thread allocation are separate contracts. |
| P2 | Rejected CONNECT response accounting | Network found one same-observation CONNECT denial with an entity length in the proxy record that exceeds the HTTP parser's visible body evidence. | Proxy error body and HTTP framing owner. |
| P2 | Snort alerts without matching HTTP analysis | Detection and network isolated the same six TCP/8080 CONNECT alerts with data both ways and no Zeek HTTP decode. Analyzer policy and signature semantics remain possible. | Sensor presentation and canonical application tagging. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
