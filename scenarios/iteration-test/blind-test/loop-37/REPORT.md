# Loop 37 blind realism assessment

Revision 598 keeps the prior coarse uptime seed for each host and adds an
independent sub-day component. Across all 354 Mac observations, Endpoint
Security and Unified Log agree on each host's boot. MAC-MROSS-01 moved to
12:16:08.599319 UTC and MAC-MROSS-02 to 12:58:21.625101 UTC, on their
prior boot dates. Linux kernel evidence is consistent with a separate
12:07:09 UTC boot on WEB-EXT-01. Seventy-two boot and state tests, 33
Sysmon tests and one native Mac workspace checkpoint/resume test passed.

The boot anchor has broad downstream effects. Of 115 previous data files,
109 changed, two remained byte-identical and four were absent. Six new
shell-history files appeared. The compiled authored inputs and collection
settings stayed fixed. [Family contract](family-contract.md),
[Mac census](macos-native-boot-consistency.json),
[Linux census](linux-kernel-estimated-boot-origins.json), and
[file comparison](boot-phase-bundle-diff.json).

## Scores

| Reviewer | Assessment | Verdict confidence | Synthetic-confidence score |
|---|---|---:|---:|
| Threat Hunter | Synthetic | 94 | 75 |
| Detection Engineer | Synthetic | 97 | 87 |
| Network Forensics | Synthetic | 95 | 83 |
| Host/EDR Forensics | Synthetic | 94 | 76 |
| Mean | Confidently synthetic | | **80.25** |

Automated evaluation passed at **98.45** across **156,864** records.
The five-loop rolling blind mean was **77.75**. The four standalone
verdicts agreed and the score range was 12 points. The mean rose seven
points from loop 36 across a materially different rendered dataset.

## Independent evidence and disposition

| Priority | Finding | Disposition |
|---|---|---|
| P0 | Preauthentication Mac eCAR order | Detection again joined the exact executable and found both eCAR transitions 3 ms after login when native evidence shows both before authentication. An independent public-engine trace shows the session floor moving a preauth fork, which then becomes an execution frontier. Selected for loop 38. [Exact joins](macos-ssh-native-ecar-order.json) and [source trace](macos-ssh-ecar-timing-trace.jsonl). |
| P0 | Opaque CONNECT byte schedules | Detection found 11 surplus cases in 759 conservative joins. Fixing the gap requires a joint transport and TLS budget before either leg publishes. |
| P1 | Firewall UDP idle aging and TCP dynamic PAT timing | Network forensics measured 98 lifetime buckets for 1,028 comparable two-packet DNS exchanges. Detection independently found native TCP PAT timers tied to flow close across 3,364 rows. These are separate source lifecycle contracts. |
| P1 | Proxy, Linux, and native identity texture | Reviewers cited shared proxy asset templates, repeatable Linux cron and sudo patterns, and regular runtime inode allocation. The three-OS endpoint and SSH hunts still produced coherent joins. |
| P2 | Native Windows process audit delays | Host forensics joined 1,048 Security and Sysmon starts with a 35–649 ms gap. A collector latency distribution can explain the ordering, while the common bounds across hosts remain visible. |

[Threat Hunter](threat-hunter-report.md) ·
[Detection Engineer](detection-engineer-report.md) ·
[Network Forensics](network-forensics-report.md) ·
[Host/EDR Forensics](host-forensics-report.md)
