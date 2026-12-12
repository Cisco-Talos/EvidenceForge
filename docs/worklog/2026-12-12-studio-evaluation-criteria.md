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
