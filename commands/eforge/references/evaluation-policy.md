# Evaluation settings

Use `eforge schema evaluation --json` to look up a check in the installed engine's
`checks` map. Each entry gives its ID, default role, minimum, aspirational score,
protected status and supported reference parameters with their units and bounds.
Numerical values in `reference` use native units. Both score targets use 0–100.

## Author a requirement through chat

For “make the web exercise require at least 70 on volume, with full credit at ten
background records per campaign record,” edit the scenario's top-level YAML:

```yaml
evaluation:
  checks:
    timing.volume_adequacy:
      role: required
      minimum: 70
      reference:
        full_credit_ratio: 10
```

For a sector-wide expectation, put the same block in the industry manifest. For
an organization-wide expectation, put it in the organization manifest. Use the
smallest scope the author requested. Preserve unrelated fields. Defaults apply
first, then industry packs, the organization, and finally the scenario. Every
field, including each reference parameter, inherits independently. Two industry
packs assigning different values to the same field conflict even when the
organization or scenario also sets it. Explain both named sources to the author.

For example, an industry can set `minimum: 70`, an organization can set
`role: "off"`, and one scenario can re-enable that check with `role: advisory`.
The scenario inherits 70 and any other references. Removing a field restores its
inherited setting. Write `"off"` in quotes for portable YAML. Off checks contribute
zero weight. Record schema conformance (`parseability.spec_conformance`) and
format constraints (`parseability.format_constraints`) always require 100.

## Check units and feasibility

Volume counts distinct attributed records in the campaign's formats and source
instances. Red herrings are counted separately. A storyline step can yield many
records. Its authored count cannot predict the observed ratio. Other references
include cosine similarity (0–1), interval coefficient of variation, on-shift
percent (0–100), actions per time window (seconds), transfer rate (Gb/s),
percent anomalous, and Jensen–Shannon divergence. A supplied expectation
expresses the author's requirement. A packaged anomaly band incorporates
independently collected reference samples. The evaluator owns record matching,
sample eligibility, visibility, parsers, and scoring curves.

## Verify, compare and explain

```sh
eforge validate scenario.yaml --json
eforge resolve scenario.yaml --explain-composition --json
eforge eval original-bundle --format json
eforge eval original-bundle --policy-from scenario.yaml --format json --report-file comparison.json
```

Inspect `composition.evaluation.checks` for effective fields and their origins.
A comparison accepts an authored or verified resolved scenario, uses only its
evaluation declarations, and reads evidence, population, times and ground truth
from the original bundle. Comparisons save a new report and refuse to overwrite an
existing path. Omit `--report-file` for a unique comparison file in the current
directory, or use `--report-file -` when a caller already captures stdout.

Explain the recorded verdict first. Report each required miss, advisory result
below target, disabled check and relevant evidence limitation. Cite measured
units, denominator, thresholds, sources and the score. Genuinely inapplicable
checks are excluded. Missing required evidence prevents a pass. Aspirational
targets describe headroom. For comparisons, identify the evidence digest, policy
fingerprints and evaluator versions before interpreting a score change.

For example, 5,285 ÷ 560 is 9.4375 background requests per campaign request.
The volume curve gives zero at or below half the full-credit ratio and 100 at the
full-credit ratio. A required 200:1 target with minimum 70 fails here. A 10:1
target gives 88.75 and passes the same minimum. The counts are identical.
