# Loop 71 · Pre-PR assessment of shared sensor identity

## Scope and decision

**Open the PR for review.** The ICMP metadata warning was fixed and rechecked
after the assessment. The main realism findings also reproduce on local dev.

The canonical November 20 benchmark ran on `fix/shared-sensor-identity` at
`4f927e8c` with the existing inputs, seed 42, 23 systems, nine named users, a
two-hour warmup and six hours of collection. A separate export of local
`dev` at `f23af7da` ran on the same machine with the same inputs and Python
environment. Only the feature dataset went to the blind panel. The control
establishes whether a finding appeared on this branch.

The benchmark uses three Zeek, two IDS and one firewall capture, all on
distinct appliances. It exercises compatibility, NAT, file references and
sensor startup. The shared-host case remains covered separately by the
[Halcyon Trust verification](../../../../docs/worklog/2026-12-29-shared-captures.md).
This assessment did not change the generator, evaluator, scenarios, packs or
previous loop reports.

## Automated results

[Validation](validation.json) passed with zero errors, eight warnings and 95
informational messages. Warnings cover legacy segment-based firewall placement,
two pre-window Mac logons and their two unavailable authentication observations,
and three inferred download connections. Bundle integrity and authored input
comparison passed. The [JSON report](automated-eval.json) and local verbose
log came from the same evaluation. The validation and supplemental probe
reports use repository-relative paths.

| Measure | Local dev | Feature |
|---|---:|---:|
| Overall | 92.6095 | 92.6107 |
| Acceptance | PASS | PASS |
| Records | 155,069 | 155,082 |
| Parseability | 100.00 | 100.00 |
| Plausibility | 96.47 | 96.48 |
| Causality | 99.99 | 99.99 |
| Timing | 68.98 | 68.98 |
| Ground-truth agreement | 97.61 | 97.61 |
| IDS integrity | 133/133 | 133/133 |
| Field disagreements | 18 | 4 |
| Supplemental probe flags | 90 | 83 |

**Score movement.** Loop 70 scored 98.45. The latest five prior scores set a
96.58 investigation threshold. The present timing score explains most of the
drop. Both builds use the newer [record-based volume measure](../../../../src/evidenceforge/evaluation/pillars/timing.py#L528).
Loop 70 reported 1,200 background records per unit of signal. The current
feature run counts 134,556 background records against 16,771 distinct visible
campaign records, or 8.02 per campaign record against a 200 target. This
scored zero. System regularity scored 67.87, down from 94.83. Both scores
match local dev. The anomaly-rate target had insufficient independent
reference evidence. Neither target failed a mandatory gate.

**Rendered changes.** Of 119 existing data files, 117 match byte for byte,
including the ASA and IDS logs. The only changed files are the core and DMZ
HTTP logs. Seven rows lost a response file ID and its MIME type where no
matching local file existed. The other fields are unchanged. Six new files
contain three packet-filter and ten reporter startup records. The 50 additional
campaign and four additional red-herring observations used by volume scoring
match the number of newly attributed PAT lifecycle rows in those sections.
[File hashes](data-diff-from-dev.json) · [Evaluation and row comparison](evaluation-diff-from-dev.json)

**Ground truth.** All 86 diagnostic keys and all per-action scores matched
the control, with 15,612 correct and 54 incorrect checks. Several diagnostics
can refer to one failed check. The largest diagnostic groups by source were
eCAR (36), syslog (12), Zeek files (9) and ASA (8). The 97.61 score clears
the 95 threshold while leaving real gaps.

## Findings from the pipeline

1. **P1 · Legacy firewall denials.** Four `evt-001` probes to the same public VIP
   (ports 22, 3306, 8080 and 8443) each have an expected 106023 and no native
   denial. Both builds show the same eight diagnostics. The
   [scan planner](../../../../src/evidenceforge/generation/engine/storyline.py#L4495)
   resolves the real target, then uses the public address for the destination
   interface. All four receipts say outside to outside without NAT, which
   [ASA publication](../../../../src/evidenceforge/generation/emitters/cisco_asa.py#L475)
   suppresses. Resolve the policy boundary and interface once in the network
   planner and test permitted and denied VIP traffic together. High analyst
   impact, moderate implementation risk. This predates the branch.
2. **P2 · OCSP companions.** Four complete HTTP responses across two captures
   lack OCSP records. They represent two proxied transactions, visible on
   core lines 234 and 857 and DMZ lines 264 and 926. The first transaction
   has an HTTP file receipt without OCSP facts in `evt-email-007`. Trace
   analyzer eligibility through proxy and file planning before changing
   rendering. Moderate impact and risk. Both builds retain these four
   field disagreements.
3. **P3 · ASA evaluation warning, resolved after the run.** At `4f927e8c` the
   parser added `icmp_build_epoch` to the native fields of 300 ICMP teardowns
   for collection-window auditing. The field appeared in zero raw rows and
   triggered one deduplicated warning. In `1ad86231` the [ASA parser](../../../../src/evidenceforge/evaluation/parsers/cisco_asa.py#L221)
   stores the matched time in evaluation metadata. All 300 teardowns retained
   their build times across 28,864 ASA records. Re-evaluating the same 155,082
   records produced zero unknown ASA field warnings. Only the evaluation time
   and resource measurements differed in the JSON report. The original
   assessment results above remain tied to `4f927e8c`.

**Supplemental probe triage.** The [probe](realism-probe.json) returned exit
code 1 on both builds. It dropped the seven stale file references and added no
flags. Its 83 flags are not 83 confirmed defects. All 64 service flags treat
absent byte counters as zero despite data history. Nine of 13 OCSP flags
involve incomplete files. One Linux PID check ran on macOS. Another check
treated concurrent scan attempts as an SSH session. Three syslog observations
lead eCAR process publication by 45–136 ms, which may reflect separate source
clocks. One client process ended 813 seconds after the matched flow closed,
worth checking against session reuse and cleanup behavior. [Capture counts](capture-checks.json)

## Independent reviews

The reviewers received separate data-only instructions and the same verified
copy of 125 log files. No scenario, scoring history, code or ground truth was
provided. [Review provenance](blind-review-provenance.json) · [Score artifact](scores.json)

**[Threat hunter](threat-hunter-report.md)** judged the evidence synthetic
with 89 verdict confidence and a 76 synthetic-confidence score. Both unusual
proxy self-requests accompany uploads with inconsistent curl versions. The
reviewer reconstructed database transfers and authentication chains successfully.

**[Detection engineer](detection-engineer-report.md)** judged it synthetic
with 95 verdict confidence and an 84 synthetic-confidence score. The systematic
Windows thread-ID spacing dominated the verdict, despite strong identity and
lifecycle joins. Masking or impersonation could explain some individual findings.

**[Network forensics](network-forensics-report.md)** judged it synthetic with
96 verdict confidence and an 88 synthetic-confidence score. Packet budgets for
established TLS handshakes and MySQL greeting direction drove the result.
All 15,370 DNS, HTTP and SSL observations joined their own sensor's transport.

**[Host forensics](host-forensics-report.md)** judged it synthetic with
96 verdict confidence and a 78 synthetic-confidence score. Repeated macOS
microsecond fractions and consecutive thread IDs stood out. Windows and SSH
lifecycles were generally coherent.

All four verdicts agree. The average verdict confidence was 94 and the
synthetic-confidence score spread was 12. No deliberation was triggered.

## Past 10 loops

Lower blind scores are better. Only standalone reviews count toward rolling
means. Automated scores use each run's contemporary evaluation rules.

| Loop | Automated | Hunter | Detection | Network | Host | Mean synthetic-confidence score | Interpretation | Deliberation | Rolling 5 |
|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|
| 62 | 98.29 | 86 | 74 | 57 | 84 | 75.25 | likely synthetic | — | 74.10 |
| 63 | 98.29 | 72 | 69 | 78 | 79 | 74.50 | likely synthetic | — | 74.15 |
| 64 | 98.29 | 73 | 77 | 69 | 74 | 73.25 | likely synthetic | — | 74.20 |
| 65 | 98.16 | 77 | 69 | 86 | 73 | 76.25 | likely synthetic | — | 74.80 |
| 66 | 98.58 | 78 | 74 | 90 | 76 | 79.50 | likely synthetic | — | 75.75 |
| 67 | 98.58 | 75 | 65 | 83 | 78 | 75.25 | likely synthetic | — | 75.75 |
| 68 | 98.58 | 80 | 65 | 76 | 72 | 73.25 | likely synthetic | — | 75.50 |
| 69 | 98.58 | 77 | 64 | 73 | 84 | 74.50 | likely synthetic | — | 75.75 |
| 70 | 98.45 | 78 | 63 | 74 | 72 | 71.75 | likely synthetic | — | 74.85 |
| 71 | 92.61 | 76 | 84 | 88 | 78 | 81.50 | confidently synthetic | — | 75.25 |

The standalone mean increased from 71.75 to 81.50. Detection and network
reviews account for most of the change. I independently reproduced the main
TLS, MySQL, provider thread, shell timing and proxy self-request patterns on
**both** current builds. [Recount by build](review-checks.json). The two
builds did not receive separate blind scores. The historical increase cannot
establish an effect of this branch.

## Prioritized improvements

These priorities rank potential loss of realism across the product. They are
separate from the decision to integrate the sensor changes. The strongest
packet contradiction ranks first, followed by high-frequency distribution
patterns and corroborated source-specific gaps. The panel did not assign
P0–P4 labels. The pipeline rows come from independent checks.

| Priority | Source and issue | Category | Original priority | Impact | Evidence, proposed owner and risk |
|---|---|---|---|---|---|
| P0 | Network · TLS packet accounting | hard_contradiction | not labeled | High | Three full TLS 1.2 sessions have only three client packets including a SYN and a pure ACK. Another 127 have a related server-first close conflict. Check handshake phases against directional packet budgets before sensor projection, then regress all three sensors and loss profiles. High change risk. |
| P1 | Network · MySQL greeting order | distribution_texture | not labeled | High | On the same endpoint pair, all 221 normal closes are server-first and all 51 reset or half-closed sessions are client-first. Plan the application greeting independently of the eventual close state and test reset paths. Moderate risk. |
| P1 | Detection · Windows provider thread spacing | distribution_texture | not labeled | High | Each of 207 changes in PID 4 thread-ID bands advanced by 256 across ten hosts. Review provider pool allocation and worker reuse across time, with a non-PID-4 control. Moderate risk. |
| P1 | Host · macOS command timing and thread allocation | distribution_texture | not labeled | High | Ten of 56 zsh forks repeat one of three microsecond fractions, while 87 of 89 observed exits use the final exec thread ID plus one. Inspect shell scheduling and host thread ownership across concurrent tasks. Moderate risk. |
| P1 | Hunter · Proxy self-requests and client versions | contract_gap | not labeled | High | Both path-only GETs among 47 proxy GETs point back to the proxy and accompany uploads with different curl versions. Trace endpoint selection and client metadata across proxy planning and automatic command expansion. Moderate risk. |
| P1 | Pipeline · Missing inbound denials | contract_gap | not labeled | High | Four scans have no matching ASA denial. Resolve real destination interfaces for VIP policy decisions and reconcile projection with expected evidence. Moderate risk. |
| P2 | Detection · Creator identity at logon | contract_gap | not labeled | Medium | Security 4688 creator and target treatment splits exactly between 12 local and 13 remote starts of userinit. Check effective caller and impersonation semantics against native samples before changing the session planner. Moderate risk. |
| P2 | Host · Linux sudo working directories | environment_or_collection_plausibility | not labeled | Medium | Within the same parent shell, 72 of 84 successive commands change directory, sampled from seven paths. Carry working directory with session state and test user-specific paths. Moderate risk. |
| P2 | Hunter and Detection · Desktop sessions and caller identity | contract_gap | not labeled | Medium | Four of six workstations show overlapping local shells. Check privilege changes under the same logon ID against the session and token model. Distinguish impersonation and explicit elevation before changing behavior. Moderate risk. |
| P2 | Hunter · Coupled process exits | distribution_texture | not labeled | Medium | Three distinct processes on WS-MCHEN-01 exited within 2 ms. Review independent command lifetime and parent teardown rules. Low risk. |
| P2 | Pipeline · OCSP file joins | contract_gap | not labeled | Medium | Four complete responses covering two proxied transactions have no matching analyzer record. Trace shared proxy and file-analyzer facts across both captures. Moderate risk. |
| P2 | Pipeline · Volume and regularity | distribution_texture | not labeled | Medium | The current scorer measures an 8.02 to 1 background ratio and 67.87 system regularity. Review stream timing and whether this deliberately low-baseline workload is representative before tuning generation. Moderate risk. |
| P3 | Detection · Elevated machine logons | environment_or_collection_plausibility | not labeled | Low | All 231 observed computer-account Type 3 logons on the DCs were marked elevated. Check reference policy and token construction before changing generation. Low risk. |
| P3 | Host · Windows client overlap | weak_signal | not labeled | Low | All six workstations launch at least two VPN or access clients. Check whether role-specific installation profiles justify this deployment before adjusting software selection. Low risk. |
| P3 | Pipeline · ASA metadata warning | schema_or_format | not labeled | Low | Resolved in `1ad86231`. Regression coverage includes in-memory and disk-backed evaluation. |

## Recommendation

**Open the feature PR for review.** No new missing evidence, failed mandatory
gate or native log regression surfaced relative to local dev. The existing
firewall VIP issue warrants
a focused follow-up because it hides four expected denials. The broader
realism priority is the TCP/TLS packet ledger. The same blind findings can
coexist with high automated scores because the current checks measure schema,
joins and broad timing without fully reconciling packet counts with protocol
phases or looking for repeated provider allocation patterns.

Disabled and off-path sensor cases are covered by prior targeted tests.
This single standalone assessment did not include a new shared-host benchmark,
a new release suite, a scenario rewrite, or any product fixes.
