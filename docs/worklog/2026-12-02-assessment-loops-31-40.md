# Benchmark assessment loops 31–40

Continue the `2026-11-20-realism` epoch on the canonical `scenarios/iteration-test` workload. Loop 30 is the last prior scored loop. The four authored inputs match the epoch hashes. Loop 31 establishes a baseline on dev commit `25353f95`, generation behavior revision 591, after 23 intervening behavior revisions. Generation, automated evaluation and independent blind review each have their own evidence. The loop directories retain the results.

## Carryover from loop 30

- HTTP/1.1 response ordering and paired opaque CONNECT budgets are verified sibling defects in the older bundle. Retest against the new baseline before attributing the same defects to revision 591.
- The authored macOS command timing is a benchmark constraint. The authored data remains fixed for this continuation.
- Zeek SMTP STARTTLS analyzer labels are a bounded candidate. Zeek's default connection script serializes the confirmed analyzer set, and its native SMTP example shows `ssl,smtp` on a connection that upgrades in-band. Scope any projection change to observed SMTP plus TLS. A bare port, canonical service hint, or format filter cannot establish analyzer confirmation. Plaintext SMTP and implicit TLS are sibling controls. [Zeek 6.2.1 connection script](https://raw.githubusercontent.com/zeek/zeek/v6.2.1/scripts/base/protocols/conn/main.zeek) and [native SMTP capture](https://docs.zeek.org/en/current/reference/logs/smtp.html).
- Linux daemon repetition, browser identity mix and unbound shell history exits remain weak or unproven absent stronger controls. The Dovecot positive-bytes/zero-count repair is an exact-regression check.

## Loop 31

Authored scenario validation passed. The fresh run uses a new output bundle directory and the existing locked Python environment. It uses the scenario's default seed and source selection. Source behavior will be held fixed through generation and evaluation. Carryover probes and panel review follow the completed bundle.

Generation completed and the authoritative bundle passed integrity verification.
JSON evaluation passed at 98.3813 across 143,736 records. Of 115 visible data
files, 95 are byte-identical to loop 30. Changes occur in 19 eCAR files and
one macOS Endpoint Security file. The probes reproduced one mirrored HTTP
response-order inversion, 56 STARTTLS rows missing the second analyzer label,
and zero Dovecot counter regressions across 20 logout summaries. The four
independent reviewers received a new SHA-verified copy of the 115 record files.

The STARTTLS baseline test reproduced the field discrepancy at both the
submission and relay hops. The loop 32 candidate contract records the scope and
capture conditions for the source-native projection.

All four loop 31 reviewers completed. Their standalone synthetic-confidence
scores were 76, 83, 85 and 76, for a mean of 80.00 and a five-loop rolling
mean of 50.25. The 31st assessment is indexed as complete.

## Loop 32

Revision 592 adds the two analyzer labels to Zeek's native STARTTLS connection
projection. The original rendered bundle test failed on the label. The
corrected test passed for both submission and relay and 35 routine focused
tests passed. Ruff and behavior-surface validation passed. Full regeneration
started while the independent loop 31 reports were in progress.

The loop 31 panel identified four failed 4776 records with Audit Success.
The root probe reproduced all four and found an additional verified live
Windows PID/TID overlap. The staged loop 33 NTLM controls now identify three
expected failures and three passing success controls. The revised fixture
includes the required host metadata. Loop 32 uses revision 592 while loop 33
production changes await its completed generation and evaluation.

Loop 32 generation and automatic evaluation passed at 98.3813 across 143,736
records. The regenerated bundle contains all 56 expected dual labels and 23
plaintext rows with the SMTP label. Exactly 56 rows in one file changed, each
in the service field. The other 114 files match loop 31 byte for byte.

## Loop 33

Revision 593 derives the canonical NTLM outcome from the validation status.
The Windows renderer uses that outcome for the 4776 keyword. All 176 focused
Windows, validation, and failed-logon tests passed. Ruff and behavior validation
passed. Full generation started while the loop 32 blind review was in progress.

The loop 31 network reviewer found three bidirectional UDP connections labeled
OTH. The rendered census and three direct negative controls reproduced the
Zeek state mismatch. The next candidate will project state from capture counts
and record its native value in new sensor evidence. Older evidence can continue
to use the recorded state hint. The subsequent Postfix candidate will reuse the
coherent syslog observation policy for host-local queue lifecycles.

The completed loop 32 panel's individual scores were 79, 76, 64 and 89,
averaging 77.00. Both panels independently identified ASA timer variation
and native Mac time patterns. The source audit traced the initial boot
alignment to the whole-day kernel uptime selection.

Loop 33 generation and evaluation passed at 98.3813 across 143,736 records.
The raw XML census verified 160 successful 4776 records and all four
failed records with their matching audit keywords. The changes are confined
to the two DC Security files. The loop 33 independent panel is in progress.

## Loop 34

Revision 594 derives the Zeek native UDP state from each sensor's captured
packet directions and records that projection in new ground-truth views.
All 80 focused network and ground-truth tests passed. Re-evaluating the
revision 593 bundle with the new evaluator retained its score, count,
and acceptance result. Full generation started after the focused gates.

The Postfix before-control reproduced the missing observation group on a
queue containing both local delivery and a downstream relay. The baseline
census found one reversed retirement among 51 queues with visible removal
and delivery. The OCSP before-census found size variation in every repeated
clean-response group across the three sensors.

Loop 33's blind panel completed at 67, 75, 84, and 84, for a mean of 77.50.
The separate collectors independently supported the boot-phase and ASA
timer candidates. The 4624 field-order probe confirms the detection review's
809 samples. The Windows peer-PID lifetime was corroborated with Sysmon
start and end records on the same host.

Loop 34 generation passed. The rendered census covered 6,256 UDP records
and found zero remaining disagreements with captured packet direction.
Exactly three state fields changed in two Zeek connection files. The
automated score was 98.3813 with 143,736 records. The panel is in progress.

## Loop 35

Revision 595 attaches Postfix queue records to the existing coherent syslog
observation group. Thirty-two focused tests and the routed mail generation
test passed. The full run is active on revision 595.

The OCSP before-control was corrected to use two discrete transport
identities for the same request. It reproduces different sizes of 2,009
and 1,125 bytes in one responder cache epoch. The source evidence, candidate
contracts and separate unmodified outputs remain in their loop directories.

Loop 34's standalone panel scored 82, 64, 72, and 86. The mean was 76.00.
Network reviewers identified TCP/22 pre-auth timing discrepancies. A host
reviewer reported a Windows handle-use record before the matching request.
Those examples require source-timing and lifecycle qualification.

Loop 35 generation completed. The full regenerated census covered 51
queues with visible removal and delivery, with zero inversions. Both mail
syslogs changed and 113 files remained byte-identical to loop 34.

The loop 34 Windows handle finding is reproduced against the authoritative
SMB occurrence IDs. Canonical open preceded read by 39.470 ms, while source
Security 4663 preceded 4656 by 8.3138 ms. The shared source timing planner
orders 4656 after 5145 on the open occurrence but fails to keep it before the
later occurrence's 4663 projection for the same handle. Preserve the source
finding for a dedicated handle-group timing repair.
[Joined chronology](../../scenarios/iteration-test/blind-test/loop-34/windows-smb-handle-order.json).

## Loop 36

Revision 596 derives the cached OCSP body size from the responder, request,
validity window and status. The per-transport delay sampler and file
observation identifier remain scoped to each request. Twelve OCSP contract
and runtime timing tests passed. Generation is in progress with loop 35's
standalone reviewers working from the verified dataset.

### Panel sequencing correction

The user pointed out that the preceding blind reports should determine the
next change. The initial OCSP run started from prior findings while the loop 35
panel was still underway. It is provisional. Complete and read all four loop
35 reports before selecting the repair for the scored loop 36. Record the
actual selection decision and its evidence. Subsequent candidate selection,
production changes, and generation begin after the preceding loop's blind
panel and report are complete.

Loop 35's complete blind scores were 84, 86, 82, and 75, for a mean of
81.75 and a rolling mean of 78.45. The Detection Engineer reported a
new WFP filter identity defect. A full source census independently
confirmed four cross-layer filter IDs across three hosts and 700 affected
5156 records. After the complete panel, select that source-native family
for the scored loop 36. Preserve the revision 596 OCSP run as an
unscored diagnostic and restore its isolated code changes before the
scored regeneration.

The archived OCSP diagnostic passed automated evaluation at 98.3812 across
143,731 records. Its clean joined repeat groups had no varying body sizes.
The diagnostic contains no blind score and contributes no trend data. See
[the archived trial](../../scenarios/iteration-test/blind-test/loop-36/unreviewed-ocsp-generation-behavior596/README.md).

The WFP control reproduced a shared runtime ID for inbound and outbound
Security records. The corrected native allocation gives each layer a
disjoint range inside each host policy bucket. All 155 focused tests passed.
Whole-tree Ruff and format checks passed. The scored generation started
after the loop 35 report and score were sealed. The serial runner checks
the previous score, report and completed index before each generation.

The scored loop 36 completed generation. The native WFP census found
zero cross-layer IDs in all 11,773 Event 5156 records. There were 107
distinct host-local IDs instead of 103. Exactly 5,064 outbound audit
rows changed their FilterRTID across ten Security files. All other fields
and 105 other data files were byte-identical to loop 35.

Loop 36 passed at 98.3813 across 143,736 records. Its complete panel
scored 70, 63, 73, and 87, with a mean of 73.25 and rolling mean of
77.10. Two reviewers independently reproduced the shared Mac clock
grid and the receiver-side SSH native versus eCAR ordering discrepancy.
The completed report selects boot-phase alignment for loop 37, backed
by a full census in both Mac native sources. The eCAR discrepancy
requires a startup and reserved-session ownership check before repair.

## Loop 37

The chronology regression reproduced a whole-day boot age. Revision 598
retains the existing coarse uptime seed and applies a separate host-specific
sub-day seed. The canonical boot remains shared with installed-file
chronology, the Mac boot clock and native Windows process identity. All 72
focused boot, chronology, and Mac SSH state tests passed. Whole-tree Ruff
and behavior validation passed. Full generation only began after the loop 36
report and score were sealed. Additional Sysmon and checkpoint checks are
running on revision 598.

The additional Sysmon routine selection passed all 33 tests and the slow
native Mac workspace checkpoint/resume test passed independently. The
benchmark generation remains active.

Loop 37 generation and deterministic evaluation passed at 98.4547 across
156,864 records. The material boot change affects many downstream identities
and activities. The two Macs retain their prior coarse dates and now have
different sub-day boot times. In all 354 Endpoint Security and Unified Log
observations, both native sources for each host recover the same boot.
The Linux UFW sibling changed from a median boot estimate near 13:00 UTC
to 12:07:09 UTC. Four fresh blind reviewers are assessing the 117 verified
data files.

The Mac SSH discrepancy remains present on both hosts. An independent
read-only timing trace of an existing public Mac receiver test identifies
the observed login floor applied to the preauthentication fork. That
spread becomes the process-wide frontier used for the next executable
transition. This explains how one early fork moves later process phases
in eCAR while the native files retain canonical order.
[Chronology](../../scenarios/iteration-test/blind-test/loop-37/macos-ssh-native-ecar-order.json)
and [trace](../../scenarios/iteration-test/blind-test/loop-37/macos-ssh-ecar-timing-trace.jsonl).

Loop 37's completed panel scored 75, 87, 83, and 76, for a mean of
80.25 and a rolling mean of 77.75. Detection confirmed the SSH exact-pid
inversion on both Macs. The completed report and its independent
source timing trace select that eCAR family for loop 38. The lower
level ASA and document candidates remain provisional until future panels.

## Loop 38

The routed regression reproduced the receiver executable six milliseconds
after login. Revision 599 keeps the process-local eCAR clock for an explicitly
unattributed Mac audit session and still applies the login floor after the
canonical credentials adopt authenticated audit ownership. Seventy focused
timing, Mac process and cross-source tests passed. All 19 routed integration
cases passed, including authenticated shell, transport visibility, and
collection-filter controls. Whole-tree Ruff and behavior validation passed.
The full benchmark generation started after the loop 37 panel was sealed.

The 38th benchmark reproduced the two exact preauth process joins.
Both transitions moved from 3 ms after the login to 1.448 s and
1.698 s before it. The native process and auth facts were unchanged.
Of 117 data files, only the two Mac eCAR files differ from loop 37.
[Chronology](../../scenarios/iteration-test/blind-test/loop-38/macos-ssh-native-ecar-order.json)
and [file comparison](../../scenarios/iteration-test/blind-test/loop-38/preauth-bundle-diff.json).

Loop 38 passed automated evaluation at 98.4605 across 156,864 records.
The complete panel scored 78, 79, 88, and 63, with a mean of 77.00
and a rolling mean of 77.65. Detection's TLS certificate projection
finding reproduced in the complete census, with 49/49 non-SF gaps and
822/822 clean SF successes. The confirmed state predicates in the
source admission and X.509 emitter inform the loop 39 selection.

## Loop 39

Revision 600 shares certificate transport eligibility between source
admission and the X.509 renderer. Established TLS evidence can survive
a later reset or half-close. Legacy SF compatibility and the existing
file visibility criteria still apply. The routed regression showed four
pre-change failures across RSTO, RSTR, S2 and S3, with eleven controls
passing. All 163 focused tests passed after the repair, including the
legacy partial-handshake and sensor analyzer visibility controls.
Whole-tree Ruff and behavior checks passed. Generation starts after the
completed loop 38 report. A separate re-evaluation checks the previous
authoritative bundle under this evaluator.

The revision 600 evaluator also accepted the existing loop 38 bundle
with precisely the original 156,864 records and 98.4605030462 score.
That validates the existing authoritative expectations after the new
handshake fact was added to newly generated evidence.

Loop 39 generated and evaluated successfully at 98.4605 across 156,954
records. All 49 previously missing packet-clean non-SF TLS 1.2 ECDHE
joins now resolve to the complete file and X.509 records. Each of the
822 clean SF controls still joins. The file comparison shows 51 SSL
rows with a newly populated chain reference and 90 new X.509 rows
across the six targeted files. The other 111 files are byte-identical.
The four independent loop 39 reviews are in progress.

Loop 39's complete panel scored 76, 78, 84, and 88, for a mean of
81.50 and a rolling mean of 78.75. The panel reconfirmed opaque
CONNECT byte defects and native Mac clock quantization. The completed
report selects the independently verified ASA UDP device timer for
the last loop. Its clean benchmark proof contains 1,028 matching
native ASA and Zeek DNS exchanges over 98 displayed lifetime buckets.

## Loop 40

Revision 601 uses a configured device UDP idle timer after the last
observed activity and applies bounded processing latency. Actual ASA
routes reserve matching terminal headroom. The default and custom
policy tests reproduced the previous independent timer and missing
headroom. All 252 focused tests and one slow firewall-timing control
passed. Configuration validation passed across 105 files, and Ruff
and behavior checks passed. Generation started after the completed
loop 39 report and score. The full routine unit suite is also running.

The final generated bundle has 1,028 comparable ASA UDP connection
builds and 1,026 closings. Every close is within one second of the
120-second idle interval measured against the matched Zeek last activity.
The two build-only connections have estimated expiry around 19:01:20 UTC,
after the 19:00 collection boundary. This change affects only the ASA
log. The remaining 116 data files exactly match loop 39.

Final retained-family probes verify 56 STARTTLS labels, 23 plaintext
SMTP controls, all 207 NTLM audit outcomes, all 6,303 UDP capture states,
no WFP cross-layer IDs in 11,643 Event 5156 rows, and no Postfix queue
order problems in 51 joined queues. The Mac boot and SSH timing checks
and the TLS certificate checks also pass on this bundle. The final
pipelined-response probe found no repeat of the original reversal in
24 visible multi-transaction conversations per applicable sensor.

The final panel scored 76, 69, 87, and 78, with a mean of 77.50 and
a rolling mean of 77.90. Automated evaluation passed at 98.4605 across
156,952 records. All ten scored loops passed their evaluation and
retained the four original reviews. Earlier 32–35 overlapped the prior
panel. The provisional OCSP diagnostic is unscored. All scored
generations 36–40 started after the preceding score and report were
complete. The continuation audit verified the authored file hashes,
source receipts, score arithmetic, and byte inventory of every blind copy.

The supplemental whole-unit suite was stopped after the assessment
finished. It recorded 9,055 passes and 11 skips before interruption.
The final focused and configuration checks completed successfully.

The complete routine suite ran in six shards. Across the initial run
and targeted reruns, 21,454 cases passed and 134 skipped. Both the nine
macOS retained-file artifact case failures and the missing
`ecar.file-object-uuid` rule witness reproduced with the same errors on
a clean copy of `25353f95`. The Studio helper, ownership, and runtime
cleanup failures cleared with local loopback and process inspection
access. The launchd reference setup case passed on isolated reruns on
both revisions. The same-LAN scan integration fixture now treats an
empty ASA capture as zero deny records. All four cases passed on rerun,
including both cases that require a deny record.

[Series summary](../../scenarios/iteration-test/blind-test/SERIES-SUMMARY.md) ·
[Final report](../../scenarios/iteration-test/blind-test/loop-40/REPORT.md) ·
[Audit](../../scenarios/iteration-test/blind-test/series-audit-through-40.json) ·
[Dashboard](../../scenarios/iteration-test/blind-test/assessment-effectiveness-dashboard-loops-21-40.svg)
