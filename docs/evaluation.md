# Evaluation resources and scaling

`eforge eval` reads the full dataset without fixed corpus-byte, file-count, or record-count
ceilings. It runs independently of generation and does not modify the input bundle.

```bash
uv run eforge eval /path/to/bundle --format json
uv run eforge eval /path/to/bundle --memory-budget-mib 128 --scratch-dir /path/to/scratch
```

The scratch directory must already exist and be writable. Each run creates its own private
subdirectory and removes that directory after success, failure, or interruption. Evaluation never
cleans unrelated files in the selected parent. Scratch storage is disposable, without a persistent
cache or resume contract. A forcibly killed process can leave an abandoned private directory.

## Memory and disk

The default 256 MiB budget controls retained evaluation working state. It is a spill threshold,
not a hard total-RSS ceiling. Runtime allocations, captured scenario/compact authored metadata,
individual parser records, SQLite caches, and temporarily active iterators also consume memory.
The detailed canonical occurrence sidecar is streamed. Existing per-record and metadata input
protections remain enforced.

The evaluator parses each source record once and validates it during ingestion. It shares user,
service, distribution, process-frequency and source-identity facts across checks. Source records
have run-local stable identities so disk spill cannot change duplicate detection or schema-invalid
record exclusion. Growing collections and ordering work move to SQLite; small later working sets
can continue using available memory. Complete failure counters remain separate from bounded
report examples. Existing statistical score definitions and sampling contracts are unchanged;
large corpora do not select a reduced-coverage evaluation mode.

Scratch consumption grows with the facts/indexes required by the dataset and can exceed the input
size. A smaller memory budget can increase disk I/O. Unavailable storage fails the evaluation with
an actionable diagnostic and no completed report; there is no silent truncation or partial pass.
CLI JSON stdout remains one report on success, with progress/errors on stderr.

`report.supplementary.evaluation_resources` records the selected working-memory threshold, the
estimated peak retained scoring state, and whether the scoring workspace spilled. Integrity
verification uses a separate workspace with the same resource policy. The estimate is not measured
process RSS. Elapsed phase timings are exposed through progress callbacks and benchmark measurements.

## Compatibility

- CLI and Studio use the same default resource policy.
- `--allow-large-evaluation` is accepted as a deprecated no-op for historical queued commands.
- The Python `EvaluationLimits` constructor type remains available for compatibility; its legacy
  corpus ceilings no longer reject input. Use `EvaluationEngine(memory_budget_bytes=...,
  scratch_dir=...)` for resource controls.
- Existing score definitions, applicability, source attribution, acceptance gates, and legacy
  schema-3/4 behavior remain. Removing corpus ceilings does not waive per-record validation,
  source restrictions, bundle integrity, or scenario-comparison checks.
- Persistent caching, parallel workers, and generation/evaluation overlap are outside this change.

## Scoring policy and applicability

Evaluation rules and source-verification contracts come from the installed engine. Bundles
retain their frozen scenario and generation inputs; those inputs do not restore an older
version of the evaluator. Corrected evaluation rules can therefore change a retained bundle's
score after an engine upgrade, without changing the bundle or its authored scenario.

Unavailable evidence is reported explicitly. HTTP comparisons require a uniquely identifiable
transaction, and incomplete OCSP captures cannot prove a missing analyzer response. Stateful IDS
suppression is checked against exact sensor/signature counts and the ordered alert digest.
Typed process references supply causal timing constraints; unrelated adjacent storyline steps
do not imply a deadline. Service cadence requires enough starts of the same identified task,
and distribution references apply only to their declared host populations. Organic anomaly
rates use eligible background observations and exclude matched authored injections. Proxy
diagnostics distinguish policy and gateway failures, origin errors, and authentication challenges.
The numeric comparison weights independent source-specific office controls for the scenario's
suspicious-noise setting. Where a source lacks sufficient reference data, the report gives the
observed counts and explains the missing comparison.

Volume adequacy compares distinct campaign records with background records on the same source
instances and formats, with red-herring counts reported separately. Historical HTTP receipts
with unresolved ownership limit that comparison. Diurnal diagnostics use one active minute per
modeled user, local work schedules and interactive evidence. The report includes the contributing
sources and busiest local hours for the lowest-scoring users.

### Scenario-specific acceptance

The required-check verdict answers whether the evidence meets the effective requirements.
A required check below its minimum or missing required evidence fails acceptance. An advisory
miss is **below target**. An inapplicable check has no score. An off check identifies who disabled
it and receives zero weight. The overall score averages the active pillar scores. Aspirational
targets are informational. A score of 31 on an advisory pillar can accompany a passing verdict.

Authors can set `evaluation.checks` on the scenario, industry manifest or organization manifest.
Studio exposes the same fields under [Properties → Evaluation criteria](studio.md#edit-evaluation-criteria).
A [single-check preview](studio.md#preview-using-saved-measurements) can use a saved report
without scanning logs. A full comparison evaluates the original evidence.
The installed inventory and bounds are available through `eforge schema evaluation --json`.
An example for a quiet web scenario follows.

```yaml
evaluation:
  checks:
    timing.volume_adequacy:
      role: required
      minimum: 70
      reference:
        full_credit_ratio: 10
```

Every field inherits independently from defaults through industry packs and the organization
to the scenario. Peer industries must agree when they declare the same field. Use
`eforge resolve scenario.yaml --explain-composition --json` to inspect the effective targets
and their origins. A narrower scope can restore an off check with `role: advisory` or
`role: required`. Both parseability checks always require 100. The deterministic evaluator
controls source matching, record contracts and sample eligibility.

Required workflow occurrences and follow-ons come from the original scenario and its
recorded lifecycle. They must all meet their requirements for acceptance. The evaluator
reports these as separate checks with no pillar weight. Changing `evaluation.checks` in
a comparison leaves those workflow requirements intact.

**Why did this pass?** Lab 1.1's captured evidence has 5,285 background web requests and
560 campaign requests, or 9.4375:1. Its default 200:1 volume reference yields 0/100. Volume
is advisory, and all required checks passed, so its overall 77.63 passes. Promoting volume to
required at minimum 70 fails on the same evidence. Using the example's 10:1 reference gives
88.75/100 for volume, since the existing curve rises linearly between 5:1 and 10:1.
A scenario author's target states an expectation. The anomaly scorer identifies separately
when its reference comes from independent calibration data.

### Compare two policies on the same evidence

In Studio, save the draft, choose **Re-evaluate** on the run, then **Compare with
current draft criteria**. **Re-evaluate with captured criteria** continues to use the
bundle's settings. The CLI provides both operations as well.

```sh
eforge eval retained-bundle --format json --report-file captured.json
eforge eval retained-bundle --policy-from proposed.yaml --format json --report-file comparison.json
```

`--policy-from` accepts authored or resolved input. Only evaluation declarations and their
origins are taken from it. The captured run supplies its scenario, baseline intensity, actors,
collection times, logs and ground truth. Without an explicit path a comparison saves a unique file in the
working directory (beside the bundle if invoked inside it). `--report-file -` selects stdout
only. Report paths must be new and outside the evidence bundle.

Compare `evaluation_policy.evidence_digest` (verified file inventory), `evaluator_version`,
`mode`, and `fingerprint`. Identical fingerprints denote identical effective settings,
independent of authorship. For calibrated references inspect each scored population's
`applied_reference` alongside its `measurement`. Legacy evidence without a manifest has
no verified evidence digest. An earlier Studio report retains its saved verdict and may lack
the fingerprint or per-check policy. Re-score to obtain a contemporary comparison.

## Verification

The evaluator's regression oracle in `tests/fixtures/eval/reference-f93a25bf.json` was produced by
an untouched export of pre-change dev commit `f93a25bf`, using the tracked good corpus and retail
scenario. That historical report is retained. The reviewed replacement,
`tests/fixtures/eval/reference-example-validation-fixes.json`, records the intentional
applicability, anomaly-population and unmeasured-timing corrections described in the
[example validation worklog](worklog/2026-11-16-example-validation-fixes.md).
The [pivot and host inventory changes](worklog/2026-12-08-studio-validation-runtime.md#process-account-pivots-and-host-inventory) update that report for source-qualified links and grouped Windows collection.
The [Studio lab evaluation](worklog/2026-12-10-proxy-lab-evaluation.md) records changes to human
activity, calibrated anomaly rates and comparable campaign-record counts.
Tests compare both memory and forced-spill paths against the replacement report, excluding
only `evaluated_at` and resource diagnostics.

The implementation worklog records larger retained-bundle old/new comparisons, memory and timing
measurements, including performance limitations. Fresh-process measurements include integrity
verification and scoring; an ordinary operating-system file cache may be warm. No benchmark needs
to regenerate a dataset.

Measure an existing bundle and compare it with a previously saved reference report:

```bash
uv run python scripts/benchmark_evaluation.py /path/to/bundle \
  --output-dir /path/to/measurements --label candidate \
  --compare-report /path/to/reference-report.json
```

Use identical scenario/configuration inputs and compatibility flags for both runs. Measurements
must be written outside the input bundle. Labels cannot overwrite earlier measurements.

### Fixed workload memory regression gate

The large-corpus correctness test separately verifies all 500,002 records, including a malformed
final record, exact denominators, spill and scratch cleanup. It does not impose a total-RSS limit.

Run the resource gate in its own process, outside pytest and coverage:

```bash
uv run python -m scripts.check_evaluation_memory --output-dir /path/to/new-memory-results
```

The versioned profile in `tests/fixtures/eval/memory-workloads.yaml` fixes three corpus sizes,
two workload families and a 16 MiB working-state budget. Distinct process identities stress
cardinality; correlated eCAR and Zeek rows exercise process, file, tuple, UID, DNS and TLS indexes.
Each case must retain exact source populations, pass schema validation, spill and clean its scratch.
The gate then checks both absolute RSS and the largest growth above the smallest corpus in each
family. These envelopes apply to the fixed fixtures, not arbitrary user scenarios or the default
256 MiB working-state budget, and finite scaling checks do not prove bounds for every input.

Each evaluator starts in a fresh process, prepares its inputs/imports, reports readiness and waits
until the external observer is sampling. RSS is sampled every 10 ms during evaluation, with the
baseline and final resident set also included. Very brief peaks between samples can be missed.
Process-lifetime `ru_maxrss` remains diagnostic: on Linux it can retain pre-exec parent history.
Do not subtract two high-water marks to estimate evaluation memory. A controlled retained-parent
probe checks that unrelated parent allocations do not inflate the sampled worker metric; later
workers may have lower startup RSS. Import bytecode and OS caches may be warm.

The extended release workflow requires separate native memory jobs on Linux x86_64/ARM64,
macOS ARM64 and Windows x86_64 using Python 3.12. Reports retain source/harness/profile identities,
input hashes, interpreter details, baseline/peak RSS, sample counts and evaluator resource facts,
including on envelope failure. Ordinary OS caches may be warm; no persistent evaluator cache is
used. Recalibration requires inspecting complete native measurements and documenting headroom,
rather than raising a limit until CI passes. `--measure-only` collects calibration evidence without
enforcing candidate limits; release workflow calls cannot select that bypass.
Recovery of a historical tagged source without this harness retains its original
gates through an explicit source-bound compatibility policy. That policy rejects
current sources containing the harness and cannot excuse a failed memory job.
