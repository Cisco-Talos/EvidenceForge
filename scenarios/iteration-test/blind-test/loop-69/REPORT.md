# Loop 69 blind realism assessment

Revision 635 includes the SMTP dialogue in the canonical TCP packet
ledger. The existing transport history retains its control packets,
and the dialogue reserves data segments for distinct command and
reply turns. Successful STARTTLS adds upgrade and handshake
turns. Wire IP bytes are reconciled only for directions whose
packet totals increase. The scenario, payload bytes, and session
identities remain the same. The focused suite had 231 passes and
31 extended tests deselected.
[Family contract](family-contract.md)

In the prior no-gap cohort, the responder fell below the modeled
dialogue floor in all 20 plaintext and 50 STARTTLS flows. Seven
from each group had four total responder packets. The regenerated
core cohort has zero shortfalls across **20 plaintext and 49
STARTTLS flows**, in both directions. All 69 shared rows change
only packet and IP-byte counts and satisfy the MTU and TCP/IP
header bounds. One STARTTLS UID acquired 13 reported capture-loss
bytes and dropped out of the zero-gap cohort. A total of 78 core
SMTP rows and 44 ASA rows changed. The other 115 files are
byte-identical.
[Dialogue census](smtp-dialogue-packet-census.json) · [Field comparison](smtp-transport-field-diff.json) · [File comparison](data-diff-from-68.json)

Automated evaluation passed at **98.58** across **138,950** records.

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 88 | 77 |
| Detection Engineer | Synthetic | 71 | 64 |
| Network Forensics | Synthetic | 89 | 73 |
| Host/EDR Forensics | Synthetic | 95 | 84 |
| Mean | Likely synthetic | | **74.50** |

The five-loop rolling mean is **75.75**. The four verdicts agree,
and the 20-point spread required no additional deliberation.
Network did not repeat the SMTP packet budget issue.

## Independent findings

| Priority | Finding | Reviewer evidence | Scope and owner |
|---|---|---|---|
| P1 | Windows provider ThreadID overlaps live PID | Host found ten Sysmon System Execution thread IDs equal to concurrently live, separate process IDs on two Windows hosts. Security and eCAR corroborate both process lifetimes. Host also found a separate provider and event subject thread collision on DC-02. | Windows shared kernel client-ID allocation and provider thread identity. |
| P1 | RDP reconnect durations remain tightly repeated | Hunter found the same three distinct transports within 1.705 ms at about 776 seconds, with diverging payloads and independent starts. | Durable RDP session lifetime versus each reconnect's transport. |
| P2 | ASA FIN reasons versus Zeek transport history | Network matched 20 ASA FIN teardowns to partial FIN histories, including 18 with no reported missed payload and matching directional IP-byte totals. Packet selection could explain individual cases. | Canonical TCP close state and source visibility. |
| P2 | Pass-through TLS SNI and negotiated profile texture | Network found 48 well-covered destinations with one version and cipher combination each across mixed clients. | Canonical TLS peer and client negotiation model. |
| P2 | Zeek ICMP grouping | Detection found 736 separate echo flows, including 28 adjacent subsecond same-tuple sequences. Per-exchange export is a plausible explanation. | Canonical exchange and per-sensor aggregation choices. |
| P2 | Linux SSH coverage and small close shifts | Hunter and detection found short-session timing and a single eCAR coverage gap, with filtering and clock effects possible. | Endpoint source observation and transport/session correlation. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
