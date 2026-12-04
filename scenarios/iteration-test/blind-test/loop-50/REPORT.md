# Loop 50 blind realism assessment

Revision 611 closes the Windows interactive session initializer after it
launches Winlogon. In the prior bundle, 20 fully observed SMSS lifetimes
all ended after Winlogon with a median SMSS lifetime of 3,637.46 seconds.
The new bundle shows 24 exact per-session SMSS-to-Winlogon GUID joins
across ten hosts. Every initializer exits after Winlogon starts and
within 2.455 seconds of that start. All 17 pairs with both exits visible
show Winlogon outliving its initializer. The median manager lifetime is
3.237 seconds. Local and RDP regressions reproduced the old lifetime
and now pass. [Family contract](family-contract.md) ·
[Before](windows-session-smss-baseline.json) ·
[After](windows-session-smss-census.json)

The selected 621 routine cases, 72 RDP slow cases, and three additional
checkpoint cases passed. RDP restores both pending and completed
initializer handoffs with their exact identity and due time.

This changes the generated baseline broadly under the same authored
inputs. The bundle has 119 files and 144,960 records, with 112 files
changed, five added, and three removed. ASA, Zeek connection, eCAR, and
proxy streams account for the largest record-count changes. The blind
score applies to the complete new realization. [File comparison](data-diff-from-49.json) ·
[Source-count comparison](source-count-deltas-from-49.json)

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 88 | 76 |
| Detection Engineer | Synthetic | 73 | 62 |
| Network Forensics | Synthetic | 91 | 82 |
| Host/EDR Forensics | Synthetic | 83 | 76 |
| Mean | Likely synthetic | | **74.00** |

Automated evaluation passed at **98.20** across **144,960** records.
The five-loop rolling initial blind mean was **78.00**. The four
reviewers agree on the verdict, with no deliberation trigger.

## Independent findings

| Priority | Finding | Evidence and disposition |
|---|---|---|
| P0 | Windows failed-authentication transport budget | Network forensics matched a native bad-password event to a complete SMB capture with 33 responder bytes. Two earlier RDP cases showed similar small budgets. Correcting for an independently measured clock offset resolves the apparent timing inversion. |
| P1 | Samba and Zeek operation projection | The threat hunter found 31 of 32 multi-operation connections preserving relative operation spacing within a microsecond across sources, and 32 visible VFS records after sensor close. Verify source clocks and the packet planner before interpreting those offsets. |
| P1 | macOS filesystem allocation and shell timing | Host forensics independently reproduced five consecutive file identities starting at a power of two, and recurring shell fork phases. Detection also found a shared small native pipe-ID range. |
| P1 | SSH connection announcement latency | Detection measured 44 native SSH connection announcements, from 3.196 to 5.746 seconds after matching Zeek SYNs across eight Linux hosts. Check canonical packet-to-server timing and source clock projection. |
| P2 | SMB parent coverage gaps | More than one panel observed a small set of missing same-source UID or file joins. Qualify collection conditions against canonical visibility before changing coverage. |

[Threat Hunter](threat-hunter-report.md) · [Detection Engineer](detection-engineer-report.md) · [Network Forensics](network-forensics-report.md) · [Host/EDR Forensics](host-forensics-report.md)
