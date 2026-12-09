# Input validation and evidence validation

`validate-config` checks effective supported configuration and packaged record contracts.
`validate`, `resolve`, and `generate` preflight the required package contracts alongside their
existing scenario and configuration checks. Passing input validation does not mean that generated
evidence has been evaluated. `generate` does not automatically run dataset evaluation.

Run `eforge eval <bundle> --format json` to assess evidence. Schema compliance and objective
record correctness require 100%: a single malformed or contradictory record fails acceptance.
A completed report still exits 0 even when `acceptance_passed` is false. Engine failures exit 22
and must never be presented as successful acceptance. Existing report keys remain; sub-scores
also expose bounded `sample_findings` with rule ID, format/variant, fields, category, severity,
outcome, and message. Counts cover all records, not just these diagnostic samples.

Realism diagnostics are separate from objective correctness. Sparse endpoint metadata, zero-duration
observations, and unusual certificate validity intervals can be legitimate evidence. Specialized
lifecycle, collection-visibility, cryptographic, and cross-record evaluators retain their ownership;
partial observation does not excuse contradictions within a visible record.

For off-hours findings, read the resolved persona's `work_hours`, `work_timezone` (defaulting
to the scenario timezone), and `work_days`. Attribute the post-midnight portion of an
overnight shift to its local start day. Check the actor before counting update or service
traffic as user activity.

When checking domain identity, compare a Windows domain user's short account prefix with
`environment.netbios_domain` or its first-DNS-label default. Compare host suffixes and
Kerberos realms with `environment.domain`. These fields can legitimately differ for one account.

Rules and thresholds are package-owned developer interfaces. They cannot be overridden in scenario
YAML, `.eforge/config`, pack catalogs, or environment variables. Supported Scenario 1.0/2.0, overlay
syntax and merge precedence, pack/release schemas, and project-root resolution are unchanged.
Do not add a threshold override or weaken a rule to make a dataset pass.


## Validation coverage and execution failures

Every parser source has an explicit package-owned validation route. Generated native formats use
packaged format schemas. The bounded macOS export readers use explicit `native_codec` routes backed
by versioned nested wire models; they do not register generation emitters or flat-schema diagnostic
rules. Email manifest entries retain structural artifact validation and email consistency checks.
An unknown source or missing validator/schema is an engine error, never an implicitly passing record.
Empty email sections and optional metadata remain valid.

A failed scoring pillar stops evaluation with exit 22 and no quality report. Successful JSON mode
writes one report object to stdout; warnings and progress go to stderr. A completed report may still
fail acceptance and exit 0. Use `--verbose` for an execution-failure traceback. Do not interpret a
partial collection of pillar scores as an overall quality result.

Developer coverage checks reconcile all parser routes, native schemas, emitter registrations, and
rendering paths. Routine tests render, parse, and validate every native format and supported Windows
variant. The slow iteration-scenario gate checks fresh-process byte equality, bundle integrity,
complete evaluation, and exact record validation, including email artifacts and observation gaps.

Returned `evaluation_error` findings abort evaluation just like raised exceptions, including
realism diagnostics and artifact validators. The diagnostic identifies the rule, source, variant,
and fields. The library `validate_event` API still returns `valid=False`, errors, and findings;
the scoring boundary raises the execution error.

Malformed records remain in source counts and exact schema acceptance. After those failures are
recorded, malformed records are omitted from the typed distribution and cross-source indexes used
by later pillars. Those pillar scores describe the usable evidence; they cannot override failed
schema acceptance. Cross-field contradictions in otherwise well-typed records remain available to
specialized evaluators. Missing optional observations and source-native conversions retain their
existing semantics.

## SOF-ELK® Windows Snare

Snare has an explicit representation contract. Current output preserves available canonical Windows
fields and compatible SOF-ELK display aliases; XML requirements remain unchanged for XML. A field
present in raw Snare is not necessarily indexed by SOF-ELK. Historical repeated account labels are
retained without inventing subject/target scope. Inspect `unavailable_check_count` and
`sample_unavailable_findings` for historical coverage limits; do not describe those checks as passed.
Malformed fields and contradictory aliases still fail exact acceptance. Projection definitions,
like rules and thresholds, are package-owned and are not configuration overlays. Temporal-integrity
findings remain independent of representation/schema results.
The frozen upstream parsers do not index zero ports or the preserved ParentImage/CurrentDirectory
paths; do not infer absence of those facts from missing indexed fields. Supplied Sysmon UtcTime
remains distinct from TimeCreated and controls the upstream event timestamp.
