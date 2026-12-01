# CI and release workflow redesign

The agreed order is faster full PR feedback, then prerelease qualification and
publication reuse. The target is under 25 minutes for a representative PR on
which all checks execute fresh. Requiring branch protection on `dev` is deferred.
Both Linux architectures remain release and native CI targets.

## PR CI

The sampled fresh PR runs took about 32–36 minutes. macOS Studio finished last,
with Windows Studio near it. The [first successful sample](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/44806671780)
and [second successful sample](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/44796557830)
finished in about 32 and 34 minutes. Linux Studio finished by 22 minutes in
the samples. Routine sharding and all existing native platforms remain in the
aggregate gate.

macOS and Windows Studio service and lifecycle tests now run beside desktop
checks and builds. They have separate evidence identities. The desktop job
still builds, verifies and uploads its Apple Silicon test ZIP even when it can
reuse desktop test results. Historical source snapshots that do not emit the
split-policy output keep the original combined Studio job. New service jobs
upload JUnit case timings without rerunning tests.

Measure representative fresh GitHub-hosted runs from workflow creation to
`Required CI` completion. Compare the same type of source changes and runner
images against the samples, accounting for queue and setup time. Record the
last job, runner time, reuse, failures and retries separately. If the service
suite still sets the pace, use the JUnit durations to decide whether to split
it further. The 25-minute target has not been measured on the redesigned
workflow.

## Releases

The [clean qualification sample](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/45882881940)
took 2 hours 43 minutes, with 53 minutes of installer work following the test
gates. New prerelease qualifications run installer builds alongside the test
gates and record a receipt only after the complete aggregate passes. Artifacts
and receipts have 14-day retention. An explicit release dispatch identifies
the qualification run. It verifies the producer, workflow policy, commit,
artifact IDs, archive digests and individual installer checksums, then publishes
the same files. Stable publication remains automatic on the exact merged
`main` commit.

All four release artifacts use the common packaged verifier. The macOS DMG
and both Linux AppImages now also launch the packaged Studio app and verify
checkpoint suspension and exact resume using the runtime installed by the
app. The Windows verifier keeps its per-scope installed app and checkpoint
checks and uses the same startup and checkpoint harness. Platform-specific
installer checks remain required. Historical annotated-tag recovery retains
the original snapshot policy.

## Verification so far

- All 175 focused workflow, evidence, and release tests passed. Actionlint
  passed with only the repository's existing concurrency queue syntax
  diagnostic excluded. Ruff and `git diff --check` passed.
- The shared packaged checkpoint harness passed using the local macOS
  development interpreter to exercise the harness itself.
- A read-only replay of the download and checksum code accepted all eight
  files in the four actual installer archives from the clean qualification.
  This exercised the Actions artifact API, archive digests, and unpacked file
  checks. It did not execute those installers.

## Hosted verification still needed

The first hosted validation should confirm the full native PR gate, then a
qualification run for a new prerelease candidate. Confirm all four installers
and the receipt are available without a tag or release. Validate publication
using that run ID when publication is explicitly authorized. Starter timing
budgets are 2–2½ hours for successful qualification and 5–10 minutes for
the later dispatch, excluding installer review. These are estimates from the
previous workflow, not measured results from the redesign.

## First hosted run and RC4 follow-up

- [PR #519](https://github.com/Cisco-Talos/EvidenceForge/pull/519) passed
  [full CI](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/46489400830)
  in about 36 minutes. Both halves of macOS Studio passed in about 18 minutes.
  Windows Studio service was last at 35m35s. The two platforms collected 688
  cases each. JUnit recorded 34.3 minutes of case time on Windows and 17.3 on
  macOS. Windows asset, service, and pack lifecycle modules took about
  18½ minutes together. The next PR performance pass should balance the
  Windows suite across runners using the exact case timings.
- The [post-merge CI run](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/46496164212)
  reused all 16 routine shards and all four native recovery jobs.
- [RC4 Release #140](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/46496191645)
  passed required release CI and coverage. All three POSIX installer jobs
  timed out waiting for helper discovery. A local reproduction confirmed that
  the native runtime install can create the custom scratch root and data
  directory with mode 755, which Python refuses for explicit storage overrides.
  The packaged smoke now creates those directories with the production private
  directory helper before starting the shell. The installer artifact checks
  continue to use the actual native GUI and authenticated helper.
- Windows release CI passed the Studio service suite in 26m31s, but the
  installer workflow's duplicate copy hit its 30-minute timeout. The release
  aggregate now requires that same source gate only through release CI, while
  the Windows installer keeps its packaged verification. The Linux installer
  source recovery jobs likewise defer to release CI in the same release run.
  Standalone installer workflows retain their source checks.
- The corrected Linux release-mode installers passed on
  [x86_64](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/46503084296)
  and [ARM64](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/46503089370).
  The macOS smoke passed locally from an earlier RC4 DMG and in a
  [hosted probe using the extracted PR app](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/46508173797).
  The release gate now copies the signed app from the DMG, detaches the image and
  rechecks the signature before launching the installed copy. The startup harness
  reports only bounded lifecycle phase names if helper discovery fails.
- Release #140 also rejected the frozen Juniper Vale examples at the zero
  factual disagreement gate (57 findings for 1.0.2 and 44 for 1.1.0).
  A synthetic TXT row reproduced the issue: the evaluator decoded the
  observed value while the independently reconstructed requirement expected
  its rendered source value. Source agreement now compares the native value
  directly. The existing 1.1.0 bundle passed re-evaluation with zero findings
  and scores of 100 for source schema, canonical invariants, and scenario
  completeness. This changes evaluation only. The generation behavior digest
  remains at revision 586.

## Second qualification follow-up

- In [RC4 qualification](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/46519764578),
  the Linux x86_64 installer passed. The ARM64 packaged CLI passed, but the
  GUI launcher contained XML in `AppRun.wrapped` and could not execute. The
  Linux packaging script stages the upstream AppRun binary in a build-local
  cache only after verifying the pinned SHA-256 for the target architecture.
- Windows frontend CI exposed an ordering race in the pack-review test. An
  environment refresh could consume its queued review response. The mock now
  serves review and environment requests by endpoint and method.
- Slow shard 1 of the first qualification exhausted the 120-minute runner limit
  during the Talus Acceptance Files demo. The shard also schedules a second full
  generation of that demo. A prior capture produced 2.24 million records. Both
  full demo runs are now in the on-demand soak tier. Routine import and validation
  remain, and all other examples retain both extended generation checks.
- Qualification uses the existing verified-result checks for every eligible job.
  Linux release coverage still requires instrumented results, and each native
  release installer must pass its packaged checks. Annotated-tag recovery still
  forces the extended gate after workflow corrections.

## RC4 release candidate with final documentation

[The third qualification](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/46531150297)
passed all extended shards, 76% Linux coverage, and all four installer checks after a targeted
Windows retry. The three other installers kept their original artifact IDs and archive digests.
The separate receipt job skipped on both the retry and a receipt-only attempt. Qualification now
records and uploads the receipt in the successful release gate using the validated dispatch scope.
The publication verifier requires those steps to have succeeded in that gate. The final RC4
snapshot also includes the README highlights and the stable-release blocker for per-job hashing.
PR CI caught an unauthenticated GitHub API rate limit in the AppImage packaging unit tests.
Those tests now use offline fixtures, and native builds can fetch the checksum-pinned launcher
from either upstream download route.

The [next qualification](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/46564454643)
verified all four installers and completed slow shard 6 twice with 392 passed and one skipped.
GitHub returned HTTP 502 to the workflow-wide job-list request after pytest both times, so no
reusable result was recorded for that shard. CI evidence now uses the current job's native ID
from the runner. The qualification receipt likewise names its gate job so the publisher can
retrieve and validate that single job directly.

[Qualification for `d832d2b`](https://github.com/Cisco-Talos/EvidenceForge/actions/runs/46595831840)
passed all release tests and installer checks after a shard 4 retry. Both slow-test recording
and the receipt gate reached execution. The receipt import failed because the shard recorder's
type annotation imported pytest in a runtime-only environment. That import now runs only for
type checking. Keep `d832d2b` as the RC4 source and use the corrected release-workflow revision
so the successful test evidence remains eligible.
