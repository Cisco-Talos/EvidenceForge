# Evaluation regression oracle

`reference-f93a25bf.json` was generated from an untouched `git archive f93a25bf src` export,
using `eval/good` and `scenarios/retail-store-ftp-attack.yaml` from these fixtures. It is the
pre-streaming evaluator's complete JSON report with only `evaluated_at` omitted.

Historical reports remain available for comparison. The memory and forced-spill tests compare
with the reviewed `reference-example-validation-fixes.json`, omitting the evaluation timestamp
and resource diagnostics. The installed evaluator version is asserted separately. The policy-aware oracle retains every original pillar and sub-score value and captures field-level decisions and native measurements. Change its expected fields only for independently reviewed behavior.
The [evaluation guide](../../../docs/evaluation.md#verification) links the worklogs documenting
those changes and the larger retained-bundle comparisons.

`anomaly-reference-office.yaml` is a baseline-only reference scenario. The calibration test
replays the three training seeds and a held-out seed at each suspicious-noise setting, then
checks native detections against the packaged reference counts.
