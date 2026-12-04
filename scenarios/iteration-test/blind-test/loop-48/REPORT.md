# Loop 48 blind realism assessment

Revision 609 preserves the live authored multipart client during
physical transport admission. The client owns the same eCAR flow,
archive read, and process lifetime. The prior endpoint exit was 15.671
seconds before the visible response finished. It is now 15.599 seconds
after the response, and the canonical exit follows its transport close
by 7.710 seconds. The client's FLOW and exit plus the proxy's inbound
FLOW change. Their transport tuple, network bytes, and the other 115
data files match the prior bundle. [Family contract](family-contract.md) ·
[Before](http-client-lifetime-baseline.json) ·
[After](http-client-lifetime-census.json) ·
[Source comparison](http-client-lifetime-source-isolation.json)

The 347 focused unit cases and four HTTP upload integration cases pass.
The direct and explicit-proxy controls both preserve the process object
and close after transport. Both routes lost the actor and exited before
transport close with the prior age check. [Rendered controls](http-client-lifetime-controls.json)

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 89 | 72 |
| Detection Engineer | Synthetic | 92 | 78 |
| Network Forensics | Synthetic | 88 | 78 |
| Host/EDR Forensics | Synthetic | 95 | 92 |
| Mean | Likely synthetic | | **80.00** |

Automated evaluation passed at **98.46** across **156,952** records.
The five-loop rolling initial blind mean was **78.20**. The four
reviewers agree on the verdict, with no deliberation trigger.

## Independent findings

| Priority | Finding | Evidence and disposition |
|---|---|---|
| P0 | macOS native clock quantization | Three reviewers independently measured exact 24-tick microsecond quantization on all 354 ES and Unified Log records. Check the single boot-clock projection and keep source timestamps coherent. |
| P0 | Opaque CONNECT wire accounting | Network forensics found 1,230–1,283 excess downstream bytes in three closely matched tunnels from one sensor. The known exact planner reproduction identifies a corresponding owner-level gap. |
| P1 | Windows per-session SMSS lifetime | Host forensics linked 30 initializer processes to Winlogon on ten hosts and observed 20 exits after the respective Winlogon exits. The shortest of those initializer lifetimes exceeded 12 minutes. Confirm the native account and teardown phase against the lifecycle owner. |
| P1 | Linux cron timing and job cadence | Detection found 36 endpoint process starts on each of two hosts before the exact-PID native CRON command message. The threat hunter reports two repeated minute offsets across 360 commands on ten hosts. Check clock projection and workload scheduling separately. |
| P2 | One Zeek SMB conversation parent | Three reviewers independently found a same-sensor mapping lacking a matching connection row or tuple. Check the canonical transport and exact visibility decision. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) · [Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
