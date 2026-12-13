# Evaluation rules and authored settings

The installed engine owns record rules, parsing, source visibility, matching, sample eligibility
and the scoring curves. Packaged defaults live in `src/evidenceforge/config/evaluation/`.
An engine rule change requires a developer change to its owning evaluator and regression tests.

Authors can configure the documented numeric references and score thresholds in the
`evaluation.checks` section of a scenario or pack manifest. Discover the supported inventory
with `eforge schema evaluation --json`. The two parseability checks always require 100%.
Read `/eforge:references:evaluation-policy` for scope, examples and re-scoring.

Project config overlays and environment variables cannot replace the packaged rule files.
