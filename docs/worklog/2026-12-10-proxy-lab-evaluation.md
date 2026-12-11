# Studio proxy lab evaluation

The latest drafts of Lab 1.2 Echo Anomaly and Lab 1.3 Quantum Drift each failed the
95% ground-truth agreement gate. Lab 1.1 Quantum Entanglement supplied a passing comparison.
All three Studio runs have a captured resolved scenario. The replays use those inputs,
including their original seeds, output target, warmup, time windows and 24-hour checkpoint cadence.

## Original evidence

| Lab | Studio generation | Studio overall | Studio ground-truth agreement | Original decision |
| --- | --- | ---: | ---: | --- |
| 1.1 | `20261208-142212-1618334b` | 99.11237245837768 | 100 | Pass |
| 1.2 | `20261209-221524-1af23aed` | 89.04530674173415 | 85.22653370867073 | Fail |
| 1.3 | `20261210-173014-9230e939` | 90.24843579354157 | 86.58303268111553 | Fail |

Independent counts by client, destination, method, path, status and multiplicity accounted for
all 363 campaign and 192 red-herring HTTP requests in Lab 1.2 and all 44 campaign and eight
red-herring requests in Lab 1.3. The drafts and Halcyon Trust pack expressed the intended traffic.
Ground-truth agreement was the only failed gate in either Studio report. Lab 1.2 reported
463 missing or duplicate observations and two HTTP status disagreements. Lab 1.3 reported
112 missing or duplicate observations and 17 HTTP status disagreements.

## Root causes and ownership

| Issue | Owner | Correction |
| --- | --- | --- |
| Invented plaintext CONNECTs, missing setups across clock seconds, simultaneous or reused tunnels | Generator ground truth and evaluator | Share the physical tunnel identity and phase timestamps. Reconcile one setup per tunnel and one row per visible request, with the precision and fields of the selected target. |
| Unrelated browsing inherited an authored status through a shared process | Generator ground truth and evaluator | Retain process ownership while giving each independent transaction its own intent and outcome. Reconcile the authored destination, request and status against the corresponding transaction or beacon sequence entry. |
| Organic anomaly scoring | Evaluator | Sample assessable background records, attribute proxy decisions and users, report per-source counts, and compare with independent controls for the noise setting and source mix. |
| Diurnal pattern | Evaluator | Attribute interactive sessions, shell commands and browser navigation to modeled users. Count active minutes in local time and expose source, hour and off-shift contributions. |
| Perfect scores with zero observations | Evaluator | Report diversity, burstiness and rate plausibility as unmeasured when there are too few observations for the check. |
| Inflated background-to-campaign ratio | Evaluator | Compare distinct bound records within campaign source/format pairs. Count red herrings separately and disclose uncertain historical ownership. |
| Missing investigative pivots in proxy-only logs | Evaluator | Read client, authenticated principal and destination from bound proxy evidence. Resolve qualified users against the scenario's account namespace. |
| Tunnel IDs reconstructed with the default seed during evaluation | Evaluator | Reproduce physical observations under the captured scenario seed after reconstructing the authored intents. This applies to historical and current receipts. |

Generation behavior revision 654 records the new receipt semantics. The transaction and
attribution changes are in `80986c3f`. Historical receipts remain readable. The same input
validator, authored scenarios and organization pack are used for all three comparisons.
Read-only validation passed on all three frozen inputs with the original findings. Labs 1.1
and 1.2 had no warnings. Lab 1.3 had 35 warnings for typed facts outside the selected source
coverage. These describe collection visibility and were separate from the failed agreement gate.

An initial Lab 1.3 replay exposed a generator regression in revision 654. Its proxy and web logs
matched, but 111 Windows Security XML files differed. A derived tunnel field had changed the
network request digest before the tunnel was allocated. Plaintext requests also lost their
provisional status too early. Both changed Windows Filtering Platform thread IDs and timestamp
offsets. Revision 655 (`69b9e04e`) excludes the derived field from request identity and clears
the provisional status when it records a plaintext observation. Three fixed-seed requests
reproduced the original IDs with both the public and planner encoders.
The next Lab 1.3 checkpoint provided an independent check on the Windows effect. All 934
proxy-bound event 5156 observations from three previously affected hosts matched the original
Windows XML by timestamp, thread ID and connection tuple. None matched revision 654 on those
same fields.

## Calibration and regression coverage

The baseline-only fixture in `tests/fixtures/eval/anomaly-reference-office.yaml` covers four
office users, an explicit proxy, an intranet and Windows Security auditing. Each reference run
has one hour of warmup and eight hours of collection. Seeds 11, 29 and 47 establish source
intervals independently at each of the four suspicious-noise settings. Seed 71 checks the
intervals on held-out data. The evaluator weights available intervals by the observed source
mix and reports the raw sample when a reference lacks support. These are synthetic office
controls. No records from the three acceptance labs enter the reference.

All 16 full control replays reproduced their stored detections and sample sizes. At every noise
setting the held-out proxy rate, Windows Security rate and combined rate fell within the
corresponding reference interval. Web-access controls had no organic detections, which leaves
that source without a numeric reference. The built Python wheel contained the verified counts.
Commit `0d78725c` contains the evaluator metrics and reference data.
Commit `80948247` adds the three lowest-scoring users, their local peak hours, off-shift
minutes and contributing sources to the measure text displayed in the Studio scorecard.
The full report preserves ten user breakdowns. Lab 1.1's report matched after this change,
apart from the evaluation timestamp and runtime diagnostics.

The exhaustive calibration fixture is reproducible with
`uv run pytest -m soak --no-cov tests/integration/test_anomaly_reference.py`.
Transaction regressions cover plaintext GET/POST, refused setup, phase-specific clocks, same-second
collisions, reuse across time, repeated requests, unrelated browser traffic, and corrupted
client, tunnel, cardinality and status evidence.

A separate half-hour office replay used seed 11, one warmup hour and the pre-fix generator
from `4357326d`. Its six student-facing files matched revision 655 byte for byte (3,845,965
bytes), including 2,310 Windows Filtering Platform events. Four proxy records covered the
two plaintext requests and the inspected request with its CONNECT setup. This case also caught
an evaluator bug concealed by the three Studio labs' common seed of 42. The seed-11 tunnel
was initially rejected despite matching the log. After the evaluator correction, the original
and new office bundles each passed all three ground-truth checks. Commit `c442eb1c` covers
this correction. The automated tests exercise four seed/export combinations and still reject
missing, duplicated and misattributed evidence.
The same office input also produced six byte-identical files with the Splunk export
(4,550,653 bytes) and six with SOF-ELK® (2,970,577 bytes). The historical and new receipts
passed all three ground-truth checks for each export.

For a historical Lab 1.3 receipt, changing the parsed intranet health response from 304 to 500
in memory added exactly one native factual disagreement. Its original 304 passed the comparison
with its own occurrence. The mutation left the stored bundle intact.

The 20-record retail regression corpus has one account with five attributable activities,
zero users with 30 active minutes and no verified campaign record bindings. Its ten eligible
background observations contain three rare shell commands and one rare Windows process.
The shell, syslog and Zeek mix has no anomaly reference. These facts remove four unsupported
scores from the reviewed snapshot. The remaining 11/11 timing checks give timing 100 and the
original three measured plausibility components give 52.49216915020543. Their weighted overall
score is 64.21947085897993. Source counts and acceptance criteria are identical to the prior
snapshot.

## Re-evaluation of original Studio bundles

The corrected evaluator passed the original Lab 1.2 bundle at 81.83674016157482 overall,
with 1,241/1,241 correct ground-truth checks. It passed the original Lab 1.3 bundle at
93.28546901136187, with 549/549 correct. Four historical HTTP intents in Lab 1.2 and five
in Lab 1.3 included transactions to other destinations. The evaluator verified the native
records, reported the ownership uncertainty, and withheld the two diagnostics that need
reliable campaign/background labels. These counts describe the old receipts.

Lab 1.1's original bundle passed at 77.63299322234047. Its original Studio evaluation
awarded 100 for diversity, burstiness and rate plausibility with no eligible user comparison,
user or rate check. The raw anomaly count stayed at 80 of 5,000. The low-noise web controls
had zero detections in 20,000 sampled observations across four seeds, so the corrected report
gives the measured 1.60% without assigning a numeric anomaly score. The remaining plausibility
measure scored 88.16496611170233. The corrected volume ratio was 5,285 background records
divided by 560 distinct campaign records, or 9.4375:1, against the existing 200:1 target.
It excluded 1,476 red-herring records and 467 artifact-catalog records. The prior 1,946:1
used the four authored storyline steps as its denominator and awarded 100.
An independent count from the web access log reproduced the split without any evaluator
bindings. Of 7,321 rows, exactly 560 came from the two authored campaign client IPs and
1,476 from the two red-herring client IPs. The two sets were disjoint. The remaining
5,285 rows were background. One authored scan alone generated hundreds of visible rows.

Each of the five pillars carries 20% of the overall score. Removing the unsupported timing
scores left volume adequacy as the only measurable timing check in this web-only lab. It scored
zero under the existing volume rubric. The size of the overall change reflects that weighting.

| Lab 1.1 pillar | Original | Corrected | Overall points lost |
| --- | ---: | ---: | ---: |
| Timing | 100 | 0 | 20 |
| Plausibility | 95.56186229188836 | 88.16496611170233 | 1.47937923603721 |
| Parseability, causality and ground-truth agreement | 100 each | 100 each | 0 |

## Test results

- The final routine suite passed **21,626 tests**, with 156 skipped and 2,540 extended tests
  deselected. This includes the three transport-identity regressions in `69b9e04e` and the
  additional seed/export case in `c442eb1c`. Studio helper tests ran with their required
  local socket and process-inspection access.
- Revision 655 passed all 84 network identity tests and eight selected slow integration
  tests for source agreement and explicit proxy storylines. All 16 independent calibration
  replays passed. Four held-out source-mix checks also passed in the routine suite.
- All 38 routine source-agreement integration cases passed after the seed correction,
  including the altered-evidence controls.
- The reviewed 20-record report matched exactly in memory and with forced spill. Lint,
  formatting, wheel reference-data verification and the generation behavior manifest check
  passed.

## Fresh full-size replays

All three replay commands use seed 42 and the default native target from the Studio
generation manifest. For each published bundle the CLI checks the authoritative manifest,
and a separate comparison hashes every original and replayed file under `data/` by relative
path. A separate parser counts the authored HTTP signatures in the student-facing sources.

| Lab | Generator revision | Fresh overall score | Ground-truth checks | Hard gates passed | Decision | Identical native files | Identical native bytes |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| 1.1 | 655 | 77.63299322234047 | 2,036/2,036 | 9/9 | Pass | 1/1 | 1,454,728 |
| 1.2 | 654 | 82.03595668427045 | 555/555 | 9/9 | Pass | 1/1 | 306,661,588 |
| 1.3 | 655 | 94.44416999331122 | 73/73 | 11/11 | Pass | 131/131 | 2,141,469,691 |

The final evaluator (`c442eb1c`) passed each completed bundle. All 133 native files matched
their Studio originals byte for byte, totaling 2,449,586,007 bytes. An independent count
recovered all 607 authored HTTP requests across Labs 1.2 and 1.3, including red herrings.
For those two labs the changed evidence files were `GROUND_TRUTH.json`, `GROUND_TRUTH.md`
and `GROUND_TRUTH_EVENTS.jsonl`. The bundle manifests record their new hashes.

Both full Lab 1.1 replays, on revisions 654 and 655, produced that result. On revision 655,
the ground truth, artifact catalog, collection profiles and resolved input also matched their
original SHA-256 hashes. Each pillar and acceptance criterion equaled the corrected evaluation
of the original Studio bundle. The only unmet Lab 1.1 comparison was the requested overall
score floor of 99.11237245837768. The verified difference was **−21.47937923603721 points**.

Lab 1.3 passed all 11 applicable hard gates on revision 655. The independent source count
again found all 44 campaign and eight red-herring requests. Its 123 authored occurrence
receipts included 14 forwarded proxy requests and three inspected requests with setup.
The reduced ground-truth check count reflects the narrower attribution of background activity.
The source counts, including 1,412,257 Windows Security records, matched the original bundle.

The remaining Lab 1.3 diurnal score of 28.26210970582566 describes its weekend observations.
Of 122 modeled users, 33 had at least 30 active minutes and a window that included both
working and off-shift hours. Another 86 lacked that contrast and three had fewer than 30 active
minutes. For example, all 56 observed active minutes for one user fell off shift, with a
Sunday 13:00 local peak. The raw anomaly count was 61 of 5,000. The source mix included
web access, which lacked a qualified independent reference.

The first full Lab 1.2 replay (revision 654) passed all nine applicable hard gates at
82.03595668427045, with 555/555 ground-truth checks and no uncertain HTTP intents. All 555
authored requests had a tunnel setup and a corresponding request row. This accounts for the
726 campaign rows and 384 red-herring rows in the proxy log. Its 748,284 background rows
gave a measured 1,030.69:1 ratio against the medium-intensity target of 2,000:1. The
evaluator recovered 10/10 visible investigative links and evaluated 122 users for local
activity and diversity. The 73 anomalies in 5,000 eligible observations (1.46%) fell just
below the proxy-only reference interval of 1.68%–4.94%, giving an anomaly score of 87.15.
User diversity scored 31.03 and time-of-day activity scored 45.54.

A second Lab 1.2 run was started to compare all three on revision 655 after the Windows
identity fix. Lab 1.2 exports only proxy logs. Its original bundle and first full replay had
both passed, and the first replay's single proxy log matched the original SHA-256 hash.
At the user's request the extra run was stopped after 51 of 80 simulated hours.
The Lab 1.2 result above comes from the completed revision 654 bundle.
