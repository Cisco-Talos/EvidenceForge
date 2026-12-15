# Studio evaluation criteria and saved-measurement previews

This extends the [scenario-specific evaluation settings](2026-12-11-scenario-evaluation-policy.md)
in Studio. See [Edit evaluation criteria](../studio.md#edit-evaluation-criteria) for the authoring
and comparison workflow.

## Authoring and saved reports

- **Author → Evaluation criteria** and **Properties → Evaluation criteria** show the 24 checks by
  pillar. Scenario, organization and industry drafts can override individual fields and return
  to inheritance. Published and legacy sources are read-only.
- The review uses the existing compiler, selected pack versions and evaluator defaults. Saving
  verifies both the reviewed source and the upstream settings. Changes use the existing
  Properties transaction and retain each field in its owning YAML file. Ambiguous YAML edits
  fail before writing.
- The scorecard leads with the saved verdict and separates required misses, advisory results,
  missing evidence, inapplicable checks and disabled checks. Scores appear alongside native
  measurements, references and field origins. Historical reports retain their recorded
  decisions and thresholds. Missing historical settings stay unknown.
- Full evaluation explicitly offers the captured settings or a separate comparison using
  a matching saved draft. Both read the original logs. Comparison history stays separate
  from the main score and includes a view of changed checks, measurements and targets.
  Differences in evidence or evaluator versions are flagged.

## Preview boundaries

The opt-in preview reads a saved main report for a selected scenario generation. It applies
the current edits to one check without saving a draft, reading logs, starting a job, estimating
an overall score or issuing an acceptance verdict. Pack settings need a scenario context
before they can be previewed.

A threshold edit can reuse a recorded score. A reference edit must reproduce the original
score with the same evaluator version and sufficient measurements. Volume, user similarity,
distribution fit, compatible anomaly bands and single-user burstiness share scoring functions
with the full evaluator. Missing observations, ambiguous aggregates and unsupported changes
need re-evaluation. A mismatch or uncertain provenance is flagged even if a score can be
estimated. A comparison takes baseline intensity from the selected run.

Studio distinguishes the resolved content including criteria from the inputs to generation.
The comparison excludes duplicated authored YAML in `sources/` while retaining the compiled
scenario, configuration, selected pack identities and data assets. These are display identities
only. Generation behavior revision 657 records no impact on generated logs, ground truth or
bundle integrity checks.

## Verification

- In an isolated Studio workspace, checked the editor and scorecards in both themes using
  copies of saved Lab 1.1 reports. Changing only the ratio left generation current. Saving,
  refreshing and restoring inheritance returned the temporary draft to its original settings.
- On the original Lab 1.1 reports, all 24 preview scores and decisions matched the previously
  completed draft comparison. The main score was 77.63/100 and the comparison was 95.38/100.
  The 10:1 full-credit reference produced 88.75/100 from 5,285 ÷ 560 requests. The historical
  Lab 1.2 report lacked the reference data to preview that edit. Hashes of the inspected
  draft and reports stayed unchanged. No lab generation or full evaluation ran.
- All 543 Studio tests passed across 51 files. The generated API types check and production
  web build passed. Vite reported its large JavaScript chunk warning.
- The focused Python regression run covered Studio, evaluation, desktop, artifact properties,
  composition and the generation manifest. It passed 1,361 tests with 16 skipped and 32
  deselected. After correcting replacement of a first YAML key in a single save, 57 focused
  tests passed, including two new regressions. An in-memory check of 3,072 YAML transitions
  also passed, including combinations of additions, removals and inline comments.
- Ruff lint and formatting, the generation behavior manifest check and Git whitespace checks
  passed.

## Follow-up on the Studio startup timeout

The affected macOS launch reached helper readiness in 39.65 seconds. The launcher had
already timed out at 24 seconds. Subsequent launches reached that helper, but the renderer
also had a separate 15-second limit for loading the workspace. The host was under heavy
load before the reboot. The log did not record which HTTP request timed out on each retry.

After the reboot, a read-only benchmark using a temporary copy of the Studio database
reproduced the slow first read. The workspace held 35 items, 12 generations and nine
evaluations. The same four changed scenarios needed compilation on both runs.

| Cold read | Before | After |
|---|---:|---:|
| Saved job summaries | 11.46 s | 2.72 s |
| Current scenario comparisons | 13.30 s | 5.61 s |
| Total including starter and validation checks | 25.01 s | 8.59 s |

The first poll now records progress signatures for completed runs without rebuilding
their summaries. Actual updates run off the event loop. Concurrent snapshot requests share
the cache, with the event cursor recorded before reading so changes during the load can
be replayed. Captured YAML uses the safe libyaml loader when available. The current scenario
comparison hashes the JSON-compatible input to the writer directly, avoiding a full YAML
write and parse. Generation behavior revision 658 has no effect on emitted evidence.

Verified helpers get up to 120 seconds to index. The renderer reports **Opening workspace**
and allows a separate 120 seconds to read the library. Ordinary API deadlines remain unchanged.
The source-run desktop helper reached readiness in 9.38 seconds and completed the first
snapshot 9.46 seconds after it began. Later workspace reads took 0.51 and 0.67 seconds.
All 12 captured files matched their stored hashes and both display identities matched
the previous parser. A separate installed build opened during the window check and was
closed. Its readiness timeout in the log belongs to that other build.

The follow-up passed 545 frontend tests, 281 focused Python tests including native
helper and ownership integration, and three focused checks after adding a regression
that blocks progress reads while heartbeats continue. Generated types, the production
web build, Ruff and the behavior manifest check passed.

## Run inspection and saved scorecards

**Generate & Evaluate** opens the selected generation directly below its row. The main
evaluation remains the default, including after a failed retry. A comparison link selects
that specific report. The row retains the main score while viewing comparisons. Unfinished runs
open on progress and recovery controls. The [Studio guide](../studio.md#inspect-a-run)
covers the three tabs and saved results.

The evaluation leads with acceptance, overall score and linked exceptions. **Records by
source** is the first expandable row. Its header shows the total and number of sources.
The same breakdown opens by default in **Files & Sources**. Pillars expand independently
in a fixed order. Each check has one decision and the ground-truth pillar owns its
diagnostics. Unmatched historical criteria and additional messages remain accessible.
Filters change visibility only. The comparison view puts failed requirements and score
changes first and preserves differences in observed measurements and source counts.

Verified with 551 passing Studio tests across 51 files, generated API types, the production
web build, Ruff lint and format checks, and Git whitespace checks. Vite retained its large
JavaScript chunk warning. Isolated Chromium checks used the saved report projections with
fixture run metadata in both themes, including a narrow viewport. They displayed 7,788
records for Lab 1.1, 750,864 for Lab 1.2 and 2,215,181 for Lab 1.3 at the recorded passing
scores of 77.63, 81.84 and 93.29. The separate required-volume report failed at 77.63
and the draft comparison scored 95.38. No generation, evaluation or migration was needed.

The inline follow-up keeps the workspace header, neighboring runs and imported bundles
visible. Each row toggles independently by click, Enter or Space. Updating job snapshots
preserves manual collapses. Activity links still open the requested run and result.
The row now owns the input warning and generation progress bar.

All 555 Studio tests passed, along with the production build, Ruff and whitespace checks.
Isolated Chromium checks covered both themes, multiple open runs, keyboard collapse,
the last row in a short window and narrow layouts using the same saved lab reports.

## Integration with workflow completion

The merge with `dev` at `b661f2d0` preserves its generation history through revision 669.
The evaluation branch entries previously numbered 654–658 now occupy revisions 670–674.
The earlier lab notes identify the revisions used when those bundles were generated.

The inline scorecard groups workflow requirements with their saved milestones, follow-ons
and diagnostics. These requirements contribute to the same verdict and findings as the
configured checks. The merged field agreement check retains attachment verification when
enabled. The merge passed 711 focused routine Python tests, 15 extended cases, all 556
Studio tests, the production build, API types, Ruff, version and behavior manifest checks.
