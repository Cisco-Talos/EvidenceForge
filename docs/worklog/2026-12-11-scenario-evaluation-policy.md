# Scenario-specific evaluation settings

The retained Studio bundles for Labs 1.1, 1.2 and 1.3 all passed with their default
settings. Every pillar and overall score matched the saved, corrected evaluation at full
precision. All three evaluations used the original logs, resolved inputs and ground truth.

| Original Studio bundle | Parseability | Plausibility | Causality | Timing | Ground truth | Overall | Verdict |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1.1 · `20261208-142212-1618334b` | 100 | 88.16 | 100 | 0 | 100 | 77.63 | Pass |
| 1.2 · `20261209-221524-1af23aed` | 100 | 31.03 | 100 | 78.15 | 100 | 81.84 | Pass |
| 1.3 · `20261210-173014-9230e939` | 100 | 91.05 | 100 | 75.38 | 100 | 93.29 | Pass |

The historical Studio reports for those same run IDs preserve the original scores before
the evaluator repairs.

| Lab | Parseability | Plausibility | Causality | Timing | Ground truth | Overall | Recorded verdict |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1.1 | 100 | 95.56 | 100 | 100 | 100 | 99.11 | Pass |
| 1.2 | 100 | 60.00 | 100 | 100 | 85.23 | 89.05 | Fail |
| 1.3 | 100 | 84.41 | 100 | 80.25 | 86.58 | 90.25 | Fail |

Ground-truth agreement was the only failed requirement on both 1.2 and 1.3. The corrected
evaluator reconciled the original evidence at 100%, above the required 95%. The 31.03
plausibility score in Lab 1.2 comes from the advisory user-diversity measure. It represents
a real below-target finding and does not by itself fail the lab.

## Why a change in policy changes the verdict

Lab 1.1 had 5,285 background requests and 560 campaign requests on the same source.
The measured ratio was 9.4375:1. The evaluator counted another 1,476 requests as red herrings.
The three reports used the same verified file inventory and gave identical native measurements.
The SHA-256 of that inventory is
`7674588f89c42f985ce2462ebbdb8490828c70e80579973511e44e469377b119`. An independent
hash check matched all 133 native log files across the three labs to their original manifests.

| Lab 1.1 volume setting | Minimum | Volume score | Volume decision | Overall | Required-check verdict |
| --- | ---: | ---: | --- | ---: | --- |
| Advisory, inherited 200:1 | 70 | 0 | Below target | 77.63 | Pass |
| Required, inherited 200:1 | 70 | 0 | Failed | 77.63 | Fail |
| Required, authored 10:1 | 70 | 88.75 | Passed | 95.38 | Pass |

Promoting volume to required changed acceptance while preserving the overall score.
Changing its full-credit reference to 10:1 gave full credit at 10:1 and zero at 5:1.
The observed 9.4375:1 fell 88.75% of the way between them. These were two separately
saved comparisons. The Lab 1.1 draft and its original verdict retain the advisory 200:1 setting.

Before the earlier evaluator repairs, Lab 1.1 scored 99.11237245837768. The corrected
default result of 77.63299322234047 is 21.47937923603721 points lower. The old volume
calculation divided by four authored steps, and empty samples received full credit. Counting
560 actual campaign requests accounts for the 20 overall points lost to timing. Removing
unmeasured plausibility scores accounts for the remaining 1.47937923603721 points.
The previous investigation records the independent source counts, the original gate failures
in Labs 1.2 and 1.3, and which corrections affected generated evidence.
[Earlier lab evaluation and root causes](2026-12-10-proxy-lab-evaluation.md)

## Implementation and verification

- All 24 existing check IDs are discoverable through `eforge schema evaluation --json`.
  Scenarios and packs can set a role, minimum, aspirational score and supported native references.
  Each field inherits from the engine defaults, industry packs, organization and scenario in
  order. Peer-industry conflicts name their sources. The two protected record checks require
  100%. Validation describes the resolved volume target in recorded-event units.
- The evaluator applies the effective settings to each run. A missing required measurement
  prevents a pass. Advisory misses, disabled checks and inapplicable checks have distinct
  decisions. Each new report records the field origins, effective policy fingerprint, evaluator
  version and, for an authoritative bundle, the SHA-256 of its verified file inventory.
- Studio captures a comparison's policy at queue time and retains it in a separate report.
  Historical reports show their saved verdict. Reference and verdict details absent from the
  original report are labeled unavailable. CLI comparisons accept authored and resolved inputs.
- The scenario, industry, organization, pack, validation, configuration and evaluation skills
  point to the shared reference. The authoring walkthrough installed both Claude Code and
  ChatGPT/Codex forms into a clean temporary project, discovered the available volume settings,
  validated the example override, inspected its resolved field origins and explained the
  saved comparison against the original lab. The project-local installer refreshed both forms.
  All 155 installed Markdown files matched the clean installation byte for byte.
- Generator compatibility revision 656 captures the new resolved metadata. Two executions of
  the same small scenario at seed 671, one with an evaluation override and one without,
  produced byte-identical SHA-256 hashes for all nine native log files.
- Automated coverage includes pack publish/import, historical bundle integrity, protected
  checks, native-reference boundaries, missing evidence and applicability, disabled weights,
  in-memory and forced-spill scoring, concurrent evaluations, snapshot retention, CLI text/JSON
  agreement, Studio scorecards and installation of both skill forms.

The final routine Python suite passed 21,665 tests in 42m 29s, with 156 skipped and 2,540
extended or soak cases deselected. Four focused extended tests also passed, including the
10,005-file inventory and historical resolved-bundle checks. All 524 Studio tests passed
across 50 files. The Studio production build, API binding check, Ruff lint and format checks,
and generation-behavior manifest check passed.

The local JSON reports are under
`.artifacts/scenario-evaluation-policy-2026-12-11/reports/`. The parent directory contains
the two comparison inputs and the `verification/` logs. The [evaluation guide](../evaluation.md)
gives the CLI commands and explains the thresholds and report fields.
