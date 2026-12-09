# EvidenceForge engine performance

## Iteration-test evaluator baseline

The `codex/engine-performance` branch starts from `dev` at `89b3157a`. The engine,
iteration-test authored inputs, and dependency lock match `v3.0.0`. The first
measurement uses the full canonical iteration-test workload with seed 42, two
hours of warm-up, six hours of collection, and the default output target. Scenario
validation found zero errors. Resolution captured the packaged
`evidenceforge/technology@1.0.0` industry pack and the effective configuration.
The resolved input was generated once on the primary Mac with Python 3.12.12.
The bundle contains 166 hashed files and 159,949,246 logical bytes including the
manifest. Its manifest SHA-256 is
`d8da8b895b53b6f3df7ac74d7c3a4d6a333d9e3526c98333b033074ba0f9b81e`.

The local evidence is under
`.artifacts/performance/iteration-eval-2026-12-04.CSCw9w/`. The directory holds
validation and generation metadata, the frozen authoritative bundle, the benchmark
launcher, JSON reports and measurements, and the cProfile capture. The bundle
and measurements are local ignored artifacts. The staged evaluation checkout
on the dedicated benchmark Mac is pinned to the same commit on
`codex/engine-performance`. It uses macOS 27.0.1 on Apple Silicon
(MacBookPro18,2, 10 logical CPUs) and Python 3.12.16 with the locked dependencies.
The launcher records the commit, manifest and resolved-input hashes, lockfile
hash, evaluator path, process CPU time, and periodic system CPU and load samples.

The protocol uses three fresh evaluator processes at the default 256 MiB
working-state threshold, then one cProfile run for attribution. The evaluator
verifies the same immutable bundle each time. Process RSS is sampled externally
at 50 ms and scratch usage at 200 ms. The scratch and platform temporary paths
are private to each run. Filesystem caches may be warm. cProfile elapsed times
include tracing cost. Report comparisons ignore only the evaluation timestamp
and workspace resource diagnostics.

| Trial | Process wall | Evaluator CPU | Peak sampled RSS | Peak sampled scratch, allocated |
| --- | ---: | ---: | ---: | ---: |
| 1 | 118.324 s | 117.817 s | 484.1 MiB | 256.6 MiB |
| 2 | 114.502 s | 114.482 s | 402.4 MiB | 256.0 MiB |
| 3 | 114.799 s | 114.757 s | 402.7 MiB | 256.7 MiB |

Median total wall time was 114.799 s. Median phase times were 42.883 s for
Plausibility, 34.606 s for Causality, 31.309 s for ingestion, 2.457 s for Timing,
and 0.534 s for bundle verification. The remaining time covered setup, scenario
compilation, report writing, and cleanup. Paired with the first run, the other
unprofiled reports matched. All three verified the authoritative manifest and
passed acceptance at 98.2637/100 on 140,418 records across 24 populated sources.
All used SQLite spill and removed the scratch files. The observation manifest
was loaded.

The interval ending at the Anomaly Rate sub-score callback took about 40.5 s
and includes shared ground-truth agreement preparation inside Plausibility.
The first Causality callback, Causal Ordering, arrived about 30.1 s after the
pillar started, including setup before that sub-score. The later Ground Truth Agreement
pillar reuses the cached result, so its own 0.01 s timer does not represent all
of the agreement work. See `src/evidenceforge/evaluation/pillars/plausibility.py`
and `src/evidenceforge/evaluation/pillars/ground_truth.py`.

## Profile attribution

The three timed runs were within 3.4% of one another on the research Mac.
Evaluator CPU time was within 0.51 s of process wall in each. Median sampled
host CPU utilization was 11.3% during the three runs on the 10-core host.

The separate cProfile capture contains 240.509 profiled seconds. These are
inclusive call-path timings where stated and can overlap. Use the unprofiled
runs for the baseline wall-clock figure.

- **Ground-truth candidate matching.** `evaluate_ground_truth` took 92.985 s
  inclusive under Plausibility. `_fields_match` accounted for 56.519 s inclusive
  over 4,908,054 calls, overwhelmingly in two candidate scans in
  `ground_truth_agreement.py`. Reducing the candidate set before field matching
  is the largest first experiment. Preserve selector alternatives, normalized
  field comparisons, and exact match ordering.
- **Causality email trace lookup.** Eight `_search_for_email_event` calls took
  27.510 s inclusive, about 58% of the profiled Causality pillar. They scan
  all source families even though each email event can match only a subset.
  Restrict candidate sources before decoding, then measure an indexed lookup
  while checking report equality. Preserve exact-identity fallback semantics.
- **Repeated SQLite record hydration.** `EvaluationWorkspace.decode` took
  43.131 s inclusive across all phases. The workspace issued 2,486,725 record
  decompressions, or about 17.7 per input row in aggregate. Reducing repeated
  retrieval and decoding addresses both time and scratch I/O without relying
  on a larger memory budget. Benchmark ingestion in isolation if this remains
  substantial after eliminating redundant scoring scans.

The standalone cProfile command captured the complete call graph and quality
report. Its script namespace caused Pydantic to reject the final benchmark
metrics model, so that invocation has no metrics footer. An independent
comparison confirmed the profile's complete quality report matched the timed
reference with the documented exclusions. The local benchmark launcher now
imports the benchmark as a normal module for profiling. Profiled measurement
serialization passed a targeted smoke check on the research Mac.

## Evaluation follow-ups

Generation is the immediate focus. Keep the frozen bundle and the three
evaluation reports as the reference for these later experiments.

1. Narrow the candidate sets used by ground-truth field matching before
   decoding or comparing full records. Preserve selector alternatives, exact
   identity and field matching, and the current candidate ordering.
2. Filter email trace searches to eligible source formats before iterating
   their records. If needed, test an indexed lookup that preserves identity
   matches outside the ordinary time window and the existing fallback order.
3. After reducing scans, compare the original and optimized evaluator on the
   same bundle at 256 MiB and at the first tested budget that avoids spill, if
   feasible. Measure wall time, phase time, peak process RSS, scratch usage,
   spill status, and record reloads. Require report equality with the baseline
   apart from the evaluation timestamp and workspace resource diagnostics.
4. If the larger workload still spills and repeat decoding remains material,
   measure cache hits and reloads before testing a different allocation within
   the memory budget. The threshold covers estimated retained working state.
   The decoded-record cache is capped at 32 MiB at budgets of 256 MiB and above.

The historical [256/512 MiB comparison](2026-11-11-streaming-evaluation.md#current-acceptance-measurements)
observed 56.532 s and 401 MiB peak RSS at 256 MiB, versus 53.053 s and 637 MiB
at 512 MiB. These runs overlapped routine tests. They motivate measuring the
tradeoff on the frozen reference before changing the default.

## Generation priorities

The local bundle creation took 563.22 s on the primary Mac during normal desktop
use. The subsequent research Mac measurements below establish the initial
generation reference and phase attribution.

- Start with the unchanged six-hour `iteration-test` and record whole-process
  wall time, CPU, peak RSS, and working disk. Use a separate `--profile` run for
  system traffic, canonical state and timing, emitter work, and finalization.
  The [September profile](2026-09-07-generation-performance-optimization.md#all-source-runs)
  spent 746 of 874 profiled seconds in system traffic on its all-source fixture.
  Recheck the current hot paths before choosing an implementation.
- Time the engine and CLI manifest passes and the staged swap separately. Both
  manifest writes hash the registered bundle on the CLI path. Test consolidating
  the hashing if it is material. Preserve the final inventory and digests,
  CLI overrides, bundle verification, and direct engine callers.
- Use a longer copy of `iteration-test` with only the collection duration changed
  when investigating checkpoint cadence, retained-state growth, or sorting.
  Use Talus to verify shortlisted changes on its larger topology. Its
  [qualification run](2026-12-03-release-3.0.0.md#local-bundled-scenario-qualification)
  spent 98m generating. An earlier [Talus run](2026-11-27-talus-acceptance-files.md#november-30-talus-checkpoint-recovery)
  spent about 11m finalizing after resume. Profile source publication on current
  builds before extending the proven Windows Security and Sysmon batching
  approach to other output paths.

## Generation measurements on the benchmark Mac

The frozen six-hour workload with two hours of warm-up ran sequentially at
`89b3157a` under CPython 3.12.16 on the research Mac. The input SHA-256 was
`87134855ef76ad3b72b4b97e798524952387709cb4e2e206a8a9a424e730dacb`.
The two full CLI runs used fresh output roots and the default 24-hour cadence.
The second used the engine's 100 Hz sampler and local diagnostic wrappers for
low-frequency stage boundaries. RSS was sampled every 50 ms and allocated
working disk every 500 ms. Local metadata and scripts are in
`.artifacts/performance/iteration-gen-2026-12-04.hTTjDx/`.

| Run | Process wall | Process CPU | Peak sampled RSS | Peak sampled allocated working disk |
| --- | ---: | ---: | ---: | ---: |
| Plain | 766.227 s | 785.697 s | 642.4 MiB | 274.4 MiB |
| Profiled | 772.347 s | 780.614 s | 693.7 MiB | 301.0 MiB |

Both bundles independently passed authoritative integrity verification. All
166 deterministic registered files, including 116 data files, matched by
SHA-256. The manifest metadata also matched after excluding creation time and
the optional profile. The single plain/profiled pair measures wall time and
attribution. More plain repeats would quantify run-to-run variation.

- **Baseline.** The profile measured 712.249 s of baseline work, including
  603.705 s in system traffic. The 67,456 main-thread samples had no drops.
  Deterministic RSA primality testing accounted for 45,431 exclusive samples
  (67.35%). One modular exponentiation line accounted for 40,723 samples
  (60.37%). Proxy CONNECT TLS response sizing accounted for 28,598 RSA samples
  and canonical network certificate preparation for another 14,201. Benchmark
  a portable big-integer modular exponentiation backend against Python's
  current `pow`, keeping the RNG stream and public material unchanged. Measure
  cache misses and unused speculative material before changing cache behavior.
  An exact sizing shortcut must account for chain selection using the leaf
  fingerprint.
- **Ground-truth ledger.** `record` accounted for 11.4% of inclusive samples and
  includes `_bind_dns_use`, which accounted for 6.8% exclusive. Most DNS binding
  samples fell on an already-indexed presence check. Reduce statement round
  trips while preserving occurrence identity, single-use requests, tie order,
  and application transport reuse. Re-rank this after improving RSA.
- **Finalization.** Windows Security sealing took 39.524 of 47.560 s. Jinja
  template compilation appeared in 2,945 of 3,335 Windows seal samples.
  Investigate reusing an immutable compilation artifact while preserving
  renderer isolation, exact XML, and retry/recovery. Windows Security's batched
  publish step took 0.117 s. The two full-bundle hash passes took about 0.102 s
  each, and the fresh staged swap took 0.002 s. Both are low priority for this
  fixture.

### Checkpoint diagnostic

The two full runs reached zero scheduled 24-hour checkpoints. A separate
instrumented run requested cooperative suspension at simulated hour four,
after the two warm-up hours and two collection hours. It exited successfully
and read-only recovery selected the new collection cursor at hour four. This
was the first checkpoint, with 30 participant heads totaling 28,348,672 bytes.

| Measured span | Wall time |
| --- | ---: |
| Entire checkpoint boundary | 3.618 s |
| State retirement and barrier preparation | 1.294 s |
| Participant preparation and acknowledgment, excluding the store | 1.784 s |
| Store publication, including hashing and durable I/O | 0.533 s |

Checkpoint publication already consumes immutable participant drafts. In a
future prototype, one bounded background publisher could overlap that part
with generation. Foreground capture still needs the exact emitter and state
boundary. Acknowledgments must apply to the sealed sequence so subsequent
events stay dirty, and the previous durable checkpoint remains recoverable
until the new index is published. A fork of the live engine would also inherit
emitter, SQLite, and lock state and require a separate Windows approach.

The measured store phase accounts for about 15% of this boundary. Prioritize
the generation CPU hotspots. If a late Talus checkpoint takes materially
longer, compare owner preparation and publication separately before designing
an asynchronous path.

## TLS RSA material

The first optimization derives deterministic, RSA-shaped public material for
modeled TLS leaves and issuers. The generator emits certificate metadata,
fingerprints and issuer hashes. It keeps the synthetic modulus inside the
registry. Every observation of the same identity in a run reuses the same
material. A certificate renewal can retain that material while changing its
fingerprint. DKIM DNS records and generic RSA callers keep factored RSA
material.

Cryptographic checkpoint heads now record the derivation used by the run.
The new reader loads legacy heads with the original derivation and preserves
it through later checkpoints. Version 2 heads reference version 1 identity
segments. Generation behavior revision 639 records the output change. Fresh
runs can produce different fingerprints, file IDs, chain selections, and
OCSP observations relative to 3.0.0.

The tests introduced before the implementation reproduced prime searches in
certificate preparation, OCSP, and checkpoint generation. The focused suite
then passed 254 tests, including the legacy digest fixture, stable seeded
identity and renewal, SHA-1 and SHA-256 OCSP request agreement, and DKIM
modulus validation.

### Iteration-test result

The revision 639 candidate ran on the benchmark Mac with the same frozen input,
Python 3.12.16, measurement launcher, and 24-hour cadence as the plain
baseline. The candidate was an isolated archive of `89b3157a` with the
production patch applied. That patch has SHA-256
`e8186a0f9fc269a60877f3eaba5c6a3c63b4f440427ab28b15d4f75ec1ab91c6`.

| Run | Process wall | Process CPU | Peak sampled RSS | Peak sampled allocated working disk |
| --- | ---: | ---: | ---: | ---: |
| Original | 766.227 s | 785.697 s | 642.4 MiB | 274.4 MiB |
| Synthetic TLS material | 253.329 s | 253.039 s | 641.6 MiB | 274.6 MiB |

That saves 512.898 s of wall time, a 66.94% reduction or 3.02× speedup.
Median sampled host utilization was 12.2% during each run. The single
before-and-after pair provides little evidence about memory or disk savings.
Local timing and verification metadata are in
`.artifacts/performance/tls-rsa-2026-12-04.Qwmdur/`. The full candidate bundle
is retained on the benchmark Mac.

Deterministic evaluation verified the candidate bundle and passed all 13
applicable hard criteria. Overall quality was 98.625 on 142,517 records,
compared with 98.264 on 140,418 baseline records. The emitted DKIM, OCSP and
TLS-chain checks agreed on all 922 scorable candidate cases. Eight partial
OCSP responses were unscored. The equivalent baseline probe agreed on 928 of
930 scorable cases and found two OCSP request-to-response mismatches. The
quality check used a fresh candidate corpus alongside checkpoint testing, so
its wall time is outside the evaluation-performance comparison.

A fresh process resumed the optimized run from simulated hour four. Both
bundles passed authoritative hash verification and all 169 deterministic
files matched, including 119 data files. The existing smaller fresh-process
SIGINT and moved-bundle test also passed.

A separate field comparison of those same bundles matched all 1,501 X.509
fingerprints and every MD5, SHA-1, and SHA-256 value across 1,603 certificate
file records, including matching absent values. It also matched 790 TLS
certificate-chain references and the issuer hashes and serial numbers in 132
OCSP responses and 140 HTTP requests with decoded DER bodies. The field counts
are in `resume-fingerprint-comparison.json` alongside the timing artifacts.

### Checkpoint creation and restore after the change

The same low-frequency instrumentation measured the first hour-four
checkpoint on the research Mac. Both runs had 30 participant heads.

| Span | Original | Optimized |
| --- | ---: | ---: |
| Entire checkpoint boundary | 3.618 s | 3.498 s |
| State retirement and barrier preparation | 1.294 s | 1.005 s |
| Participant preparation and acknowledgment, excluding the store | 1.784 s | 1.967 s |
| Store publication | 0.533 s | 0.518 s |
| Fresh-process `checkpoint verify` | approx. 296.04 s | 12.18 s |

The creation measurements are close. The checkpoint writer seals existing
material identities. The restore reader reconstructs public material from
those identities, so synthetic TLS material reduced full verification time
by about 24×. Both verifications used the candidate engine and hydrated all
30 participants in scratch. The legacy estimate uses the report file's
creation and last-write timestamps and overlapped other verification work.
The optimized run used `/usr/bin/time` and verified exact compatibility.
The legacy checkpoint verified as load-compatible with material behavior
drift. Its TLS identities retain the original derivation and normal resume
confirmation applies. These are single measurements at hour four of
`iteration-test`.

### Talus generation estimate

The frozen Talus qualification took 98m 23s to generate. The hour counter
reached 48 at 86m 05s, leaving about 12m 18s outside the hour-generation
progress span. Talus uses transparent proxying. Explicit proxy CONNECT
response sizing accounted for 28,598 of 67,456 samples in the original
`iteration-test` baseline profile.

- Removing those CONNECT prime-search samples leaves 16,833 of 38,858 samples
  in other TLS prime searches. Applying that fraction to the Talus hour span
  while holding other time fixed gives about 61m total and 37m saved.
- The frozen Talus bundle has roughly eight times as many distinct emitted
  RSA certificate fingerprints as the iteration bundle. Scaling the
  iteration canonical-network RSA samples by this ratio gives about 19m of
  avoided work, plus some issuer work. Emitted fingerprints approximate the
  work performed. Cache reuse, speculative derivation and differences in
  hardware and event mix affect this estimate.

Use about 70m for a fresh Talus generation as a planning estimate, or roughly
28m saved. The two estimates suggest about 60–80m. A paired run of the frozen
Talus workload is needed to measure the actual improvement.

## Generation profile after the TLS change

Commit `5cf4a85c` landed on `dev`. A fresh profile of that commit on the
benchmark Mac used the same frozen input, source set, and 24-hour checkpoint
cadence. It ran in 260.850 s with 22,191 samples and zero drops. The
ground-truth ledger's `record` accounted for 32.84% of inclusive samples.
`_bind_dns_use` accounted for 19.82% of exclusive samples. That indexed
SQLite lookup warrants separate call-count and elapsed-time measurements.
Windows Security sealing took 39.703 s out of 47.798 s of finalization.

The first branch experiment after the TLS change reuses immutable compiled
code for the built-in Windows Security template. Each exact row still gets
its own sandbox and template namespace. The tests require exact XML and
fresh environments. They also verify finalization, retry, and checkpoint
recovery through the normal entry points.

| Profiled iteration-test span | Merged TLS build | Windows template experiment |
| --- | ---: | ---: |
| Total process wall time | 260.850 s | 220.162 s |
| Finalization | 47.798 s | 10.366 s |
| Windows Security sealing | 39.703 s | 2.276 s |

The paired run saved 40.688 s of wall time (15.60%). All 169 deterministic
bundle files matched after both bundles passed authoritative verification.
Windows Security sealing stacks invoking Jinja `from_string` fell from
2,974 samples to zero. The 261 focused exact projection, Windows and Sysmon
finalization, and fresh-process resume tests passed. Raw profiles and the
comparison are in `.artifacts/performance/post-tls-profile-2026-12-04.qHRbT2/`.

### Next generation target

In the 220.162 s profile with both optimizations, the ground-truth ledger's
`record` appeared in 7,235 of 18,878 samples (38.33%). DNS-to-connection
binding accounted for 4,384 exclusive samples (23.22% of the full profile).
The indexed check for an existing connection binding accounted for 4,075
of those samples. The sampler reports active stacks. Direct timings are
needed to establish the cost of individual SQL calls.

Use one targeted `iteration-test` run to count and time the existing-binding
check and its hits, unused request matches, answer candidates read, transport
reuse lookups, and writes. Measure time waiting for the ledger lock separately
from work performed under it. Use these results to choose which calls to
eliminate or combine. Preserve DNS answer selection, one-time request
consumption, reuse of the transport's DNS relationship, and exact checkpoint
replay. Verify bundle hashes on the small fixture before testing Talus.

### Direct ledger measurements

The diagnostic ran on `ea91bc12` on the benchmark Mac using the frozen input
and normal checkpoint cadence. A temporary probe measured elapsed and
calling-thread CPU time around ledger methods, lock acquisition and hold,
SQLite execute/fetch calls, and occurrence-ID derivation. It ran without the
stack sampler. Generation took 220.316 s. All 169 deterministic files matched
the prior verified bundle. Raw counters and verification are in
`.artifacts/performance/ledger-diagnostic-2026-12-04.6m10vz/`.

| Operation | Calls | Elapsed | Calling-thread CPU |
| --- | ---: | ---: | ---: |
| Ledger `record`, including DNS linking | 61,579 | 11.751 s | 6.296 s |
| Capture source expectations | 61,579 | 6.817 s | 6.354 s |
| DNS linking within `record` | 61,579 | 3.023 s | 1.770 s |
| Existing binding execute and fetch | 32,682 | 0.461 s | 0.364 s |
| Unused request execute and fetch | 32,682 | 0.998 s | 0.355 s |
| `record` lock acquisition | 61,579 | 0.031 s | 0.036 s |

The existing-binding check found zero already-bound occurrences on this
run. The subsequent request lookup found 4,586 requests, of which 3,964
produced a direct binding. The fallback inherited 160 bindings across 1,600
transport lookups. Exact recovery can revisit prior occurrences, so request
consumption and duplicate protection still apply. The direct measurements
put the potential savings from eliminating the hot lookup below half a
second. Measure network publication preparation and commit directly before
choosing a larger change.

### Direct network publication measurements

The follow-up timed network planning, source projection, and lifecycle
materialization on the same build and frozen input. It took 223.635 s and its
169 deterministic bundle files matched the verified ledger run. The raw
counters and verification are in the diagnostic artifact's `network/`
directory. These spans are inclusive and overlap.

| Operation | Calls | Elapsed | Calling-thread CPU |
| --- | ---: | ---: | ---: |
| Network execution, excluding nested invocations | 19,920 | 150.724 s | 144.882 s |
| Network publication preparation | 27,080 | 48.454 s | 48.279 s |
| Dispatcher projection timing | 50,131 | 33.202 s | 33.105 s |
| Lifecycle materialization | 27,045 | 29.418 s | 29.161 s |
| Endpoint clock projection | 152,427 | 7.625 s | 7.595 s |
| Constant clock wander cache access | 304,854 | 0.734 s | 0.747 s |

About 27.8 s of dispatcher projection timing occurred inside network
execution. The earlier sampled breakdown points to per-source `plan_event`
and network sensor observation planning. Start there and look for work that
can be shared across projections of the same event while retaining each
source's clock, visibility, observation delay, and checkpoint guarantees.
Lifecycle materialization is a separate candidate. The measured constant
wander cache and DNS existence checks are both subsecond opportunities on
this fixture.

### Source projection clock input reuse

The dispatcher now plans and finalizes each admitted target in one pass.
Endpoint FLOW intervals and each sensor observation reuse an immutable
clock key and specification across their timestamps. Each clock projection
still runs in its original order, with the original lookup and audit counts.
Behavior revision 641 declares the refactor.

Before implementation, the added endpoint test reproduced two profile reads
for one FLOW interval and the sensor test found multiple equal clock keys and
specifications within one observation. The tests pin projected times, clock
lookups, and logical audit samples. The extreme-skew SSH and RDP fixtures
configure offsets through the actual clock projection path.

The sequential unprofiled runs on the benchmark Mac used the same frozen
input, Python interpreter and default 24-hour checkpoint cadence. The
baseline was `ea91bc12`. The candidate production patch has SHA-256
`ee8e181e3f1f2632a180ada1066d457f99fe4dbb421c13544f3fd960b4d8f7af`.

| Iteration-test run | Wall time | Process CPU | Peak sampled RSS |
| --- | ---: | ---: | ---: |
| Baseline | 217.746 s | 217.313 s | 631.2 MiB |
| Clock input reuse | 216.647 s | 216.196 s | 633.4 MiB |

The observed wall reduction was 1.100 s (0.51%). A single pair leaves the
steady-state speedup uncertain at this magnitude. Both uninterrupted
bundles passed authoritative verification and all 169 deterministic files,
including 119 data files, matched. Local benchmark metadata are in
`.artifacts/performance/projection-optimization-2026-12-04.FXlDSg/`.

A separate candidate run suspended at hour four and resumed in a fresh
process with the exact resume policy. The completed manifest confirms
exact classification and the hour-four cursor. The resumed bundle passed
authoritative verification and all 169 deterministic files matched both
uninterrupted bundles. The focused timing, projection, recovery, and
SSH/RDP skew checks passed 593 tests in total.

### Next target after source projection

Network lifecycle materialization took 29.418 s across 27,045 calls in the
direct `iteration-test` diagnostic. Start with the closed-transport path,
which registers a simulated connection, closes it, and issues the receipt
used by publication and recovery. Prior samples point to the registry
commit, especially close processing and route-index work. Time the claimed
commit's validation and lock acquisition, transport insertion and close,
route updates, and receipt construction before selecting a change. Keep
single-use admission, the canonical transition sequence, retry behavior,
and exact checkpoint output.

### Direct lifecycle commit measurements

The detailed timing run on `943cfdce` took 223.136 s and matched all 169
deterministic files from the verified projection run. The temporary probe
and raw measurements are in
`.artifacts/performance/lifecycle-diagnostic-2026-12-04.sboSBM/`.
Nested spans overlap.

| Operation | Calls | Elapsed |
| --- | ---: | ---: |
| Network lifecycle materialization | 27,080 | 33.218 s |
| Connection composite materialization | 27,080 | 25.003 s |
| Claimed registry commit | 26,037 | 11.577 s |
| Registry preparation across prepare and claim | 52,074 | 4.413 s |
| Partition close request | 26,037 | 4.376 s |
| Partition terminal close | 26,037 | 2.621 s |
| Subject lock acquisition and identity check | 64,969 | 2.437 s |
| Packed transport decode inside primitive commit | 234,438 | 1.929 s |
| Expected close controls | 78,111 | 0.486 s |

Of 26,037 registry commits, 26,002 were fresh unbound transports and 35 were
fresh transports with a session binding. The optimization shares one
locked transport entry for close request and terminal close in the common
fresh unbound case. It also passes that authenticated entry to the
existing transition and descendant checks, avoiding repeated packed-row
lookups. The public close path and the prepared path share those checks and
writes. The regression passed snapshot, transition, route, receipt, and
retry comparisons on the original implementation, then failed because the
fresh path acquired the subject twice. It passes with one acquisition.

### Lifecycle close benchmark

The uninstrumented candidate used the same frozen `iteration-test` input,
Python interpreter, and 24-hour checkpoint cadence as the projection run
on the research Mac. The candidate production patch has SHA-256
`68b23f08045bf218ace7f7f43b85b5eea72520357a9e1d366458a58c8abce08a`.

| Iteration-test run | Wall time | Process CPU | Peak sampled RSS |
| --- | ---: | ---: | ---: |
| Baseline at `943cfdce` | 216.647 s | 216.196 s | 633.4 MiB |
| Lifecycle close entry reuse | 214.988 s | 214.397 s | 633.5 MiB |

The observed wall reduction was 1.659 s (0.77%). A single pair leaves the
repeatable speedup uncertain at this magnitude. Both uninterrupted bundles
passed authoritative verification, with equal SHA-256 digests for all 169
deterministic files, including 119 data files.

The adapter fixture published 2,000 unique fresh unbound transports in
each of five alternating baseline and candidate trials on the primary
Mac with Python 3.12.12. With plans built before timing, median process
CPU time for publication fell from 0.520 s to 0.444 s (14.7%). Every
pair used less process CPU with the change. This measures registry
publication on the narrow fixture.

A separate candidate run saved a checkpoint after four simulated hours
and resumed from it in a fresh process. The completed manifest records
the hour-four cursor, exact classification and policy, and identical
before and after behavior fingerprints. The resumed bundle passed
authoritative verification and matched all 169 deterministic files from
both uninterrupted runs. All 182 focused lifecycle, recovery, and
generation behavior tests passed. Local timing and verification metadata
are in `.artifacts/performance/lifecycle-optimization-2026-12-04.QDMu7G/`.

## Evaluation scan optimizations

The iteration-test benchmark reuses the immutable 140,418-record bundle
from the evaluator baseline. The benchmark Mac verified its original
manifest SHA-256 before staging the experiments. The evaluator code at
the `89b3157a` control matches the evaluator code at `943cfdce`. Each
variant uses a fresh Python 3.12.16 process and private scratch storage.
Report comparisons exclude `evaluated_at` and workspace resource diagnostics.

The untimed candidate census reconstructed the native requirements and
counted their original time-window rows. Source-port selectors in eCAR
and Cisco ASA accounted for 2,246,467 of 2,435,484 candidate visits in one
pass. Only about 10,400 of those candidates shared the expected port. The
ordered secondary buckets store record references through the spill
workspace. Ground-truth matching still tests every predicate and reports
the original candidate counts. Numeric port encodings share the existing
integer comparison semantics.

The email trace change checks source eligibility before iterating a record
sequence. Across eight iteration-test email-message lookups it removes
915,544 of 1,123,344 record visits, while preserving source order and the
exact-identity lookup outside the normal time window. The isolated run
passed report comparison and saved 14.373 s (12.54%). The four new ground
truth tests and two email tests failed before their fixes. The combined
focused ground-truth, causality, and storage suite passed 142 tests. The
expanded six-case port test also passed, covering interval absences and
the exact UID lookup outside the normal window, with and without spill.

| Iteration-test at 256 MiB | Process wall | Saved vs. control | Peak sampled RSS | Peak allocated scratch |
| --- | ---: | ---: | ---: | ---: |
| Control | 114.616 s | — | 403.0 MiB | 256.8 MiB |
| Source-port candidate index | 96.873 s | 17.743 s (15.48%) | 480.4 MiB | 256.0 MiB |
| Email format selection | 100.243 s | 14.373 s (12.54%) | 482.0 MiB | 256.8 MiB |
| Both changes | 79.329 s | 35.287 s (30.79%) | 480.6 MiB | 256.9 MiB |

The latest control matched the preceding three-run median of 114.799 s.
Each changed configuration has one timed run. The independent changes
reduced Plausibility from 42.692 s to 22.838 s and Causality from 34.522 s
to 17.533 s, respectively. All four runs passed at 98.2637/100 with equal
reports. Scratch was cleaned up after each run. One earlier control also
peaked at 484.1 MiB RSS, so the sample peaks do not establish a memory
regression or a memory saving at this budget.

Both changes at the 512 MiB budget took 74.091 s, saving another 5.238 s
(6.60% relative to the combined 256 MiB run). Peak sampled RSS rose from
480.6 MiB to 643.0 MiB. Both budgets still spilled and used about 257 MiB
of peak allocated scratch. The higher budget produced the same report.
Keep 256 MiB as the default. After the scan reductions, ingestion is the
largest remaining iteration-test phase at 31.726 s, about 40% of wall
time. Profile parsing, native validation, and spill insertion separately,
and measure decode misses again before proposing a cache change.

A disposable iteration-test checkout also replaced recursive size
accounting with an iterative walk. At the same 256 MiB budget, the report
and workspace resource counters matched the combined control. Parsing
and ingestion fell from 31.726 s to 30.925 s, but total process time was
79.299 s versus 79.329 s, a 0.030 s reduction (0.04%). This pair provides
no material end-to-end win. The prototype stays out of the working branch.

The iteration-test timing, phase, and report files are under
`.artifacts/performance/evaluation-optimization-2026-12-04.OaKzUz/results/`.

### Talus qualification bundle

The retained 3.0.0 qualification bundle had 2,221,107 records and 237
manifest entries. Its manifest SHA-256 was
`ac5f23c2e6425d5273a260ab80b521ff11cb533d112b6a2483439ab81a163cdb`.
Both variants ran sequentially on the research Mac at 256 MiB. The
control and candidate matched the saved qualification report and passed
at 96.9479/100. Both spilled and cleaned up scratch.

| Talus at 256 MiB | Process wall | Ingestion | Plausibility | Causality | Peak sampled RSS | Peak allocated scratch |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Control | 1054.342 s | 655.608 s | 145.270 s | 206.098 s | 707.7 MiB | 3.610 GiB |
| Both scan changes | 1061.607 s | 663.222 s | 144.425 s | 206.380 s | 708.2 MiB | 3.704 GiB |

The candidate was 7.264 s slower (0.69%) in this pair. Talus has no authored
email events, so the email filter has no work there. The observed ingestion
increase of 7.614 s exceeded the 0.845 s Plausibility saving. The extra
scratch was about 96 MiB. At this scale, prefer a port index that is built
only when the expected candidate scan work warrants it. Benchmark that
admission rule against both bundles. Ingestion consumed 62% of the Talus
control and remains the larger opportunity. Timing and report data are in
`.artifacts/performance/evaluation-optimization-2026-12-04.OaKzUz/talus-results/`.

## December 7 branch sync

Fast-forwarded `dev` and the performance branch to `31f44c91` before
committing the measured lifecycle and evaluator changes. The upstream
persona scheduling and Windows account domain changes own behavior
revision 642. The behavior-exact lifecycle entry moves to revision 643
with the combined generation surface digest. The earlier measurements
describe the benchmarked patches on their original base.

## December 7 evaluator ingestion

Repeat the evaluation benchmarks on the pushed branch at `829f7f11` with
the same frozen iteration-test and Talus bundles, Python 3.12.16, and
256 MiB workspace budget. Each variant uses a fresh process and separate
scratch. Compare the complete report except `evaluated_at` and workspace
resource counters. The profile instruments only `_parse_all_logs`.

| Profiled iteration-test operation | Calls | Inclusive time |
| --- | ---: | ---: |
| Ingestion as a whole | 1 | 77.321 s |
| Workspace record registration | 140,460 | 24.045 s |
| Validation accumulator | 140,418 | 21.898 s |
| Ingestion statistics and index updates | 140,418 | 21.001 s |
| Native format validation | 140,027 | 19.163 s |
| Finding copies | 646,770 | 3.022 s |
| Bounded sorting | 166 | 1.503 s |

These spans overlap. The profile and its uninstrumented control produced
the same report. The control took 80.416 s end to end, and cProfile raised
that to 124.045 s. Use the separate unprofiled runs for the speedup.

Ingestion now checks ordering while staging each file. Files with strictly
increasing lines can iterate the result directly. Tied or decreasing lines
still use the full `(line_number or 0, raw)` sort. Native-format validation
reuses findings with the expected format and variant and skips historical
field checks when the unavailable field set is empty. The validation change
is behavior revision 644 because format validation is part of the generation
surface. Missing or different finding metadata is still normalized.

| Iteration-test at 256 MiB | Process wall | Ingestion | Peak sampled RSS | Peak allocated scratch |
| --- | ---: | ---: | ---: | ---: |
| Control | 80.416 s | 31.905 s | 477.7 MiB | 256.8 MiB |
| Ingestion changes | 77.134 s | 29.345 s | 480.0 MiB | 256.8 MiB |

The observed savings were 3.282 s (4.08%) end to end and 2.561 s (8.03%)
during ingestion. The reports matched and passed at 98.2637/100. Both
runs spilled and cleaned up scratch. The production patch SHA-256 is
`6c026eab654916a1d38e652a98c8b88dc87e4ddc80ae8603c0325fab6fd9c259`.

The native validation group passed 3,271 tests with one skipped. The
evaluation and behavior group passed 207 tests, and the two evaluator
memory integration checks passed. Regression tests cover eCAR, Zeek,
Windows XML and Snare in input order, malformed records, and fallback
sorting when lines are tied or arrive out of order.

| Talus at 256 MiB | Process wall | Ingestion | Peak sampled RSS | Peak allocated scratch |
| --- | ---: | ---: | ---: | ---: |
| Control | 1053.200 s | 660.002 s | 711.9 MiB | 3.704 GiB |
| Ingestion changes | 972.290 s | 582.015 s | 632.7 MiB | 3.719 GiB |

Talus saved 80.910 s (7.68%) end to end and 77.987 s (11.82%) in
ingestion. The two complete reports matched and passed at 96.9479/100
on 2,221,107 records. Peak sampled RSS fell by 79.2 MiB and peak allocated
scratch rose by about 16 MiB in this pair. Both runs spilled and cleaned
up their scratch. Each bundle has one unprofiled before-and-after pair.
Raw metrics, comparisons, and the ingestion profile are under
`.artifacts/performance/ingestion-2026-12-07.664fz6/`.

## December 7 evaluation scoring scans

The scoring experiments start at `d36760b2`. The frozen iteration-test and
Talus bundles retain their previous manifests, and the research Mac runs
each variant in a fresh Python 3.12.16 process at 256 MiB. Lightweight
entry-point timers on both Talus processes measure Causal Ordering,
remote authentication, process-parent integrity, host log inventory, ground
truth, anomaly detection, and System Process Regularity. No timer is
installed in a record loop. Reports are compared after removing only
the evaluation timestamp and workspace resource diagnostics.

- Generic causal rules share one prerequisite pass and one dependent pass
  per source format. They retain bounded earliest-time indexes, release the
  indexes after each dependent source, and merge counts and bounded failure
  samples in configured rule order. The Talus source counts and rule list
  imply 8,390,079 original visits and 3,350,979 grouped visits.
- The engine collects host log volumes during schema-valid ingestion.
  Causality reuses those counts for the exact engine-owned corpus and
  retains the full-scan path for direct calls. Known host aliases and the
  macOS directory fallback use the same attribution as the full scan.
- Anomaly detection and System Process Regularity reject unrelated formats
  before iterating their records. Their two anomaly passes and one timing
  pass avoid 2,000,892 Talus visits and 185,328 iteration-test visits,
  based on source counts. These counts represent visits rather than
  distinct records or measured cache misses.

The 529-test evaluation suite passed, including in-memory and forced-spill
causal-pair parity, preserved failure order and caps, host profile parity,
source filtering, native validation, and scratch cleanup.

On iteration-test, the preceding uninstrumented `d36760b2` result took
77.134 s. The uninstrumented candidate took 69.492 s, a 7.643 s (9.91%)
reduction, with an identical report and a passing score of 98.2637/100.
Causality fell from 17.354 to 12.199 s, Plausibility from 22.768 to
20.924 s, and Timing from 2.409 to 1.539 s. Ingestion went from 29.345
to 29.577 s. Peak RSS and allocated scratch were close in this pair.
The benchmarked production patch SHA-256 is
`cdc8539d8b349191f25e9299e2b47e35e66a58149c506c56b15fcb94038dc768`.

| Talus at 256 MiB | Control | Candidate |
| --- | ---: | ---: |
| Process wall | 994.124 s | 839.054 s |
| Ingestion | 596.081 s | 587.324 s |
| Causal Ordering | 173.320 s | 96.068 s |
| Generic causal pairs and aggregation | 135.630 s | 58.771 s |
| Host log inventory at scoring | 32.206 s | <0.001 s |
| Anomaly detection | 88.335 s | 66.812 s |
| System Process Regularity | 33.314 s | 21.441 s |
| Peak sampled RSS | 703.8 MiB | 632.8 MiB |
| Peak allocated scratch | 3.719 GiB | 3.719 GiB |

The generic-pair span subtracts the unchanged remote-auth and
process-parent checks from Causal Ordering. The full Talus wall saving
was 155.071 s (15.60%) in this pair. Compared with the preceding
uninstrumented 972.290 s run on the same control commit, the difference
was 133.236 s (13.70%). The Talus reports matched and passed at
96.9479/100 on 2,221,107 records. Both runs spilled and cleaned up
scratch. Raw timings and reports are under
`.artifacts/performance/scoring-scans-2026-12-07.tRBZHu/`.

## December 7 current-engine benchmark protocol

The live remote refs for `dev` and `codex/engine-performance` both resolved
to `6738af06997cc5cb7b9b660f77b15512cb2cf6b0`. An isolated linked checkout
on the performance branch keeps the primary checkout and the earlier linked
checkout available. The benchmark host runs an archived source snapshot with
the main research checkout's Python 3.12.16 environment. The existing
research checkout remains at `89b3157a`.

Authoritative bundle verification succeeded for both retained inputs before
the new Talus run. The resolved Talus input has SHA-256
`76e2516666314c91d568af9832f00d3b6a352802fdb39bada178248ed18f53fd`.
The iteration-test input has SHA-256
`87134855ef76ad3b72b4b97e798524952387709cb4e2e206a8a9a424e730dacb`.
New run directories and instrumentation are under
`.artifacts/performance/talus-engine-2026-12-07.QHNrwN/` on the research Mac.
Generation uses the captured seed and formats, the default output target,
and a 24-hour checkpoint cadence. Timing trials run sequentially in fresh
processes. Profiled timings are reported separately from unprofiled
comparisons. External sampling measures process RSS every 50 ms and
allocated output and temporary storage every 500 ms. The monitor also
tracks checkpoint workspace and temporary-directory usage.

For generation comparison, verify both bundles and compare deterministic
file inventory and SHA-256 hashes plus the rest of the manifest. Exclude the
manifest creation time, the optional profiler artifact and runtime log, and
resume provenance when comparing a resumed run to an uninterrupted run.
Check exact policy, cursor, and fingerprint agreement in resume provenance
separately. For scoring, compare the complete JSON report with the exception
of `evaluated_at` and workspace resource diagnostics. For validation,
compare the exit status, stderr, and complete JSON diagnostics including
their ordering. Live resource snapshot counters and a written receipt's
completion timestamp are benchmark metadata. Compare forecast estimates
and any resource pressures as substantive fields.

### Candidate checks pending benchmark results

The Talus profile collects statistical stacks, phase and emitter measurements,
and timings around checkpoint retirement, participant capture and publication.
The follow-up driver waits for it to exit, then runs fresh iteration-test
controls at a four-hour cadence and the unprofiled Talus control at the
production cadence. The shorter cadence exercises both the initial checkpoint
and the next incremental checkpoint without editing the frozen input.

The first generation candidate indexes the ledger's transport DNS lookup,
which previously scanned a table that grows throughout the run. A compatible
legacy checkpoint test verifies the first inserted binding wins and the
payload matches. Its SQLite delta change streams the dirty-row query and
reuses a column list and statements per table. Focused CLI checks verified
fresh-process resume and full manifest equivalence on 18 default and 26
SOF-ELK® files, with the documented metadata exclusions. A separate experiment
suppresses SQLite tracker writes during restore and reinstalls the tracker in
the same transaction. The regression reproduces duplicate next-checkpoint
rows on the control and verifies rollback and retry.

The evaluator candidates share valid-only and full record sequences until
a format encounters an invalid row, collect System Process Regularity
streams during ingestion, and limit source-port index writes using existing
verified occurrence hints. The candidates passed focused in-memory and
forced-spill parity checks. They are staged separately for timing and
remain provisional.

Validation prototypes cover owned resolved inputs, one deployment compilation
per validation call, and source-graph reuse inside a receipt inspection.
Eleven fresh CLI parity cases matched with a fixed resource snapshot, and
receipt contents matched after excluding the completion timestamp. The
LibYAML fast-path experiment is rejected. It accepted some syntax rejected
by the current loader and produced different values on other inputs accepted
by both, so falling back only after C-parser errors could change validation.

### Fresh Talus generation profile

The current remote snapshot completed the 48 collection hours and one warm-up
hour in a fresh Python 3.12.16 process. The default target generated a
239-entry manifest, including the optional profile. Process wall time was
3,162.427 s (52m 42s), with 3,197.640 s of process CPU time, 5.580 GiB peak
sampled RSS, 6.027 GiB peak sampled allocated working disk, and 1.710 GiB
of final logical bundle bytes. The sampler retained 273,208 stacks without
drops. This profiled result is separate from the unprofiled comparison.

| Talus span | Wall time |
| --- | ---: |
| Baseline, including scheduled checkpoints | 2,995.152 s |
| System traffic within baseline | 2,451.993 s |
| SMB within baseline | 213.587 s |
| Hourly emitter barriers within baseline | 16.175 s |
| Finalization | 140.420 s |
| Windows Security seal within finalization | 62.449 s |
| Sysmon seal within finalization | 41.832 s |
| External sorted writer closes within finalization | 20.648 s |
| Ground-truth documentation | 6.422 s |
| Both manifest hash passes | 1.801 s |

| Scheduled boundary | Whole boundary | Retirement | Participant capture and acknowledgment | Store publication |
| --- | ---: | ---: | ---: | ---: |
| Hour 24 | 46.404 s | 2.395 s | 38.193 s | 5.814 s |
| Hour 48 | 73.468 s | 2.510 s | 65.211 s | 5.745 s |

Store publication consumed 11.559 s, at most 0.37% of this invocation
even if it could all overlap with generation. Participant preparation and
acknowledgment consumed 103.404 s. The second boundary brought peak RSS
from 4.43 GiB to 5.58 GiB. SQLite spool capture samples included a
per-row column metadata lookup, and packed encoding appeared among the
largest checkpoint-specific leaves.

The ledger's DNS binding method accounted for 32.05% of exclusive
samples. Of those, 76,010 were on the existing-binding probe, 6,261 on
the unused-request lookup, and 3,735 on the unindexed transport fallback.
The authored-action lookup at the ledger was another 27,645 leaf
samples. Prior iteration diagnostics found low direct elapsed cost for
the existing-binding probe, so use direct measurement to distinguish
SQLite work from sampling attribution. The dispatcher projected source
timing in 9.97% and delivered planned sources in 9.00% of inclusive
samples. Emitter workers recorded 168.0 aggregate CPU seconds for
2,219,253 rendered rows alongside generation.

### First unprofiled iteration-test comparison

| Four-hour checkpoint cadence | Process wall | Peak sampled RSS | Peak allocated scratch excluding staged output |
| --- | ---: | ---: | ---: |
| Control | 220.574 s | 891.8 MiB | 383.2 MiB |
| Transport lookup and SQLite capture candidate | 223.342 s | 877.3 MiB | 383.3 MiB |

The candidate took 2.768 s longer (1.25%) in the first pair. Both verified
bundles agreed on all 169 deterministic registered files and on the normalized
manifest. The independent candidate process suspended at hour four in 84.970 s,
passed full read-only hydration in 12.387 s, and finished an exact fresh-process
resume in 148.632 s. Its completed bundle matched all deterministic artifacts
from the uninterrupted candidate. The 223.342 s figure measures the
uninterrupted invocation.

The large comparison deliberately suspends both variants at their scheduled
hour-24 checkpoint, measures read-only hydration in a separate fresh process,
and finishes in another fresh process with exact resume. Both experiments
use the same frozen Talus document, the same cadence and low-frequency stage
timers, and no statistical sampler. Compare the sum of the two generation
processes for wall time. Keep the independent verification time separate and
compare both completed bundles to the uninterrupted Talus profile. Preserve
the stopped checkpoints for subsequent read-only comparisons.

### Focused checkpoint and DNS measurements

Each probe ran sequentially in a fresh research Mac process. The SQLite
capture fixture seals an initial prefix followed by a 204,167-change
delta containing background IDs, DNS requests, and DNS uses. The restore
fixture hydrates those same two segments into a fresh tracked database.
These timings isolate owner work and exclude CLI startup and checkpoint
store publication.

| Capture variant | Delta wall | Peak process RSS |
| --- | ---: | ---: |
| Control | 4.322 s | 463.7 MiB |
| Reused metadata and streamed SQL cursor | 1.556 s | 394.2 MiB |
| Also stream the packed list | 1.399 s | 296.4 MiB |

All three variants produced the same delta SHA-256. The combined change
saved 2.923 s (67.63%) and 167.3 MiB (36.08%) in this probe. Streaming
keeps one Python row in the encoder at a time. The final encoded segment
still resides in memory.

| Restore variant | Hydration wall | Replayed rows marked dirty afterward |
| --- | ---: | ---: |
| Control | 10.330 s | 408,334 |
| Cache insert and delete statements | 9.790 s | 408,334 |
| Packed decode with direct byte indexing | 9.524 s | 408,334 |
| Suspend tracking within the replay transaction | 6.232 s | 0 |
| Replay tracking and packed decode changes | 5.564 s | 0 |

The replay and decoder combination saved 4.765 s (46.13%). Peak RSS
through hydration was about 649 MiB in both. SQLite allocated 63.1 MiB
after control hydration and 53.1 MiB after replay suppression. Through
the follow-up seal, peak RSS fell from 786.2 to roughly 649 MiB. A
fault during replay rolls back both the data and change tracking. The
focused slow recovery suite passed cooperative suspension, SIGINT, and
interrupted publication cases.

The DNS transport query probe used 150,000 retained rows and 5,000
lookups, 90% misses. The full scan took 42.762 s. The indexed lookup
took 0.025 s and returned the same result hash with the first binding
preserved. This is a query-level result. The Talus comparison measures
what the index saves after accounting for its write cost and the actual
depth of the binding history.

The duplicate admission alternative moved the existing-binding check
to the insert. It preserved request consumption and returned the same
result digest. The direct probe measured 1.001 s versus 0.783 s across
300,000 binds, with negligible memory change. The 0.219 s saving is
too small to warrant another production change in this path. The sampled
existing-binding line overstates its direct execution cost.
The focused evidence is in `sqlite-probes/`.

The combined generation candidate passed 205 focused ledger, checkpoint,
and behavior tests and 10 selected slow CLI recovery tests, including
exact output for all supported targets. An earlier full routine run of the
transport-index and SQLite capture worktree passed 21,529 tests, skipped 156,
and reported seven failures and two setup errors. All nine reproduced on
pristine `6738af06` in the same local environment. They cover Studio helper
and cleanup operations, a parser-script diagnostic assertion, and a macOS
reference setup check. The combined candidate's benchmark patch SHA-256 is
`21e8b79cfcd03e7d59a82ae3a1bb0be21b3fa66e934ff5cc4aba97647383b105`.

### Matched Talus generation and recovery

Both trials used frozen Talus, checkpoint cadence 24, exact resume from the
scheduled hour-24 checkpoint, and low-frequency stage timers. The independent
read-only verifier ran between generation processes. The total generation
timing sums the initial process and the resumed process. The control and
candidate ran sequentially on the research Mac.

| Talus measurement | Control | Candidate |
| --- | ---: | ---: |
| Generation through hour 24 | 1,395.202 s | 1,378.822 s |
| Resume through final delivery | 1,786.489 s | 1,700.025 s |
| Total generation wall | 3,181.691 s | 3,078.847 s |
| Total generation CPU | 3,215.243 s | 3,111.315 s |
| Peak generation RSS | 6.361 GiB | 5.868 GiB |
| Peak allocated generation scratch | 6.278 GiB | 6.254 GiB |
| Peak allocated working disk | 7.293 GiB | 7.256 GiB |
| Standalone fresh-process verification | 81.670 s | 73.261 s |
| Peak verifier RSS | 3.428 GiB | 3.429 GiB |
| Peak verifier temporary scratch | 1.695 GiB | 1.674 GiB |
| Hour-24 SQLite ledger capture | 5.710 s | 2.876 s |
| Hour-24 SQLite ledger hydration in verify | 15.572 s | 10.126 s |
| Hour-48 SQLite ledger capture | 31.319 s | 4.497 s |
| Hour-48 checkpoint controller, including store | 78.682 s | 53.271 s |
| Source and engine finalization | 134.189 s | 134.102 s |

The candidate saved 102.844 s of elapsed generation time (3.23%) and
103.928 s of CPU time (3.23%). Peak RSS fell by 504.6 MiB (7.75%),
scratch fell by 24.5 MiB, and total working disk fell by 38.5 MiB.
The generation peaks exclude the independent verifier. Fresh-process
verification saved 8.409 s (10.30%). At hour 48 the SQLite ledger
sealed 581,457 dirty rows, compared with 1,176,520 in the control.
That saves 26.821 s (85.64%) in the owner capture. The hour-24
checkpoint store publication remained about 5.8 s across both runs.

Both final bundles independently passed authoritative verification
and matched the uninterrupted profile on all 238 deterministic files
and the normalized manifest. Each completed manifest reported its
expected hour-24 cursor, exact resume policy, and matching originating
and resuming fingerprints. The retained checkpoint snapshots, stage
timers, resources and equality documents are in `talus-control/`,
`talus-candidate/`, and `talus-generation-comparison.json`.

### Repeat iteration-test and delivery experiment

The final candidate's uninterrupted iteration-test run took 222.236 s
with 844.2 MiB peak RSS and 385.8 MiB scratch. It falls between the
two threaded controls at 220.574 s and 223.104 s. Those controls peaked
at 891.8 and 880.9 MiB RSS. All three bundles matched every deterministic
file and their normalized manifests. The short fixture provides a
memory signal and a timing spread. Talus establishes the generation
speedup at scale.

Disabling the emitter workers in an isolated source snapshot took
213.748 s, 6.826 s faster than the quickest threaded control (3.09%).
Combining inline delivery with the production checkpoint and ledger
changes took 212.858 s, 9.378 s faster than the threaded final candidate
(4.22%). Both inline runs matched all 169 deterministic output entries.
An independent inline run also passed exact fresh-process verification
and resume from hour four. Ten selected local CLI checkpoint and
interruption cases passed.

That factory change is rejected for the production default. Ordinary
Windows Security and Sysmon spool failures currently stop the worker,
retain later queued work, and surface at the barrier. Inline delivery
rolls back the current row and raises its failure synchronously to the
producer. The earlier unwind can skip observation recording and
delivery to later sources. Existing mode-specific source-finalization
tests pin those behaviors. Preserving the production failure and retry
contracts across all emitters would require a delivery redesign and
additional platform qualification. The measured small-fixture saving
places that work below the completed generation changes.

An authored-action point lookup also ranked high in the Talus stack sample.
The existing `occurrence_action` index bounds the query to the authored
occurrence table. In the earlier direct iteration ledger probe, 57,088
lookups returned 1,264 hits and spent 0.885 s elapsed and 0.394 s of
calling-thread CPU in SQLite execute and fetch. These are about 0.40% and
0.18% of the current small-run wall time. The earlier iteration profile
placed 7.96% of its samples on the same lookup line, about twenty times
the direct elapsed share. The Talus sampler lacks method call counts.
The direct probe is retained as
`.artifacts/performance/ledger-diagnostic-2026-12-04.6m10vz/ledger-metrics.json`
in the original local performance worktree. The direct timing puts a cache
with new insertion and restore rules below the completed changes.

### Evaluator experiments on the current base

The retained iteration-test and Talus bundles passed integrity verification
before reuse. The evaluator process validates the bundle again at each launch.
Run the 256 MiB control and candidates in separate fresh processes using
Python 3.12.16 and separate scratch directories. The complete reports agree
after the stated metadata exclusions, including the acceptance gates and
bounded finding samples. Every iteration-test process spilled and removed
its scratch files. Scratch in the table is sampled allocated disk usage.

| Iteration-test experiment at 256 MiB | Process wall | Ingestion | Peak RSS | Peak scratch |
| --- | ---: | ---: | ---: | ---: |
| Control | 67.006 s | 29.324 s | 404.9 MiB | 256.8 MiB |
| Lazily split the valid corpus | 64.916 s | 29.195 s | 470.5 MiB | 256.9 MiB |
| Collect system regularity during ingestion | 66.011 s | 29.307 s | 405.3 MiB | 256.8 MiB |
| Corpus and regularity combined | 64.159 s | 29.249 s | 470.6 MiB | 256.8 MiB |
| Accumulate native field validation directly | 65.581 s | 28.191 s | 405.0 MiB | 256.9 MiB |
| Skip nonfailure rule findings in parseability | 65.999 s | 28.253 s | 404.6 MiB | 256.8 MiB |
| Admission hints for the source-port index | 66.536 s | 29.033 s | 408.2 MiB | 256.8 MiB |
| Use zlib level zero for record spill | 59.109 s | 26.057 s | 405.1 MiB | 412.0 MiB |

At a forced 16 MiB, the control took 72.303 s, the corpus and regularity
variant took 71.103 s, and source-port admission took 71.892 s. The three
peak RSS values were around 224 MiB with around 257 MiB of scratch. All
reports match the default-budget control. A format that first fails schema
validation late can reread its valid prefix once. The corpus change avoids
a second reference list for clean formats, which can delay spill and
raise measured process RSS at the same estimated workspace threshold.

The repeated iteration-test control took 67.297 s and source-port admission
took 66.244 s. The port candidate saved 0.470 s and 1.054 s across the two
default-budget comparisons and 0.411 s at 16 MiB. Scratch stayed close to
257 MiB. Reject the admission index on these measurements. Its extra
occurrence-verification state, selection logic, and fallback would ship for
about a second of savings on the workload with a measurable need for it.

The fresh Talus evaluator control processed 2,221,107 records in 844.388 s.
Ingestion took 590.496 s, Plausibility 121.363 s, Causality 97.435 s, and
Timing 30.315 s. Bundle verification took 1.492 s. Peak sampled RSS was
632.9 MiB, and allocated scratch reached 3.719 GiB. The complete report
matched the retained qualification reference and passed at 96.9479/100.

The four-change evaluator candidate took 61.986 s on iteration-test, saving
5.020–5.312 s (7.49–7.89%) against the two controls. Ingestion fell to
27.094 s and Timing to 0.378 s. Peak RSS reached 471.7 MiB and scratch
stayed at 256.8 MiB. The candidate keeps the valid corpus shared until a
format needs it, reuses exact system-regularity streams from ingestion,
accumulates native validation in the existing result, and omits successful
rule findings when parseability only needs diagnostics. Any unavailable-field
history still follows the full finding path. Generation behavior revision 646
records the shared validator change with impact `none`.

Zlib level zero reduced iteration-test evaluation by 7.896 s (11.78%) and
raised allocated scratch by 155.2 MiB (60.5%). Keeping level one and using
an 11-bit history window took 67.034 s and 256.0 MiB of scratch. The smaller
compression table at that same window took 69.552 s and 272.1 MiB of scratch.
Fixed Huffman codes at level one took 63.856 s with 272.1 MiB of scratch and
405.1 MiB peak RSS. They saved 3.150–3.442 s (4.70–5.11%) against the two
controls and added about 15 MiB of scratch. The last comparison keeps the
fixed-code variant and the four evaluator changes together. The smaller
window and hash table showed insufficient speed gains. Level zero added
about ten times as much scratch as fixed-code compression.

The final iteration-test combination took 59.831 s against 67.006 and
67.297 s. It saved 7.175–7.466 s (10.71–11.09%). Peak RSS was 470.4 MiB
against about 405 MiB, and peak scratch was 256.1 MiB against 256.5–256.8 MiB.
The final report matches both controls. The focused integrated evaluator,
record-validation and behavior tests passed 561 cases. Fifteen slow
same-build CLI checkpoint recovery cases passed with the validator changes.

| Talus evaluation at 256 MiB | Control | Final candidate |
| --- | ---: | ---: |
| Process wall | 844.388 s | 739.085 s |
| Process CPU | 838.076 s | 732.950 s |
| Ingestion | 590.496 s | 536.006 s |
| Plausibility | 121.363 s | 109.252 s |
| Causality | 97.435 s | 82.126 s |
| Timing | 30.315 s | 7.176 s |
| Peak sampled RSS | 632.9 MiB | 672.6 MiB |
| Peak allocated scratch | 3,808.4 MiB | 3,824.4 MiB |

Talus saved 105.302 s (12.47%) in elapsed time and 105.126 s in CPU time.
Peak RSS rose by 39.7 MiB (6.28%) and scratch by 16.0 MiB (0.42%). Both runs
spill, clean up all scratch files, and agree on the full report. Talus passes
at 96.9479 across 2,221,107 records. The phase results include a 54.490 s
ingestion saving and 23.139 s reduction in the Timing scorer. The results,
resource measurements and reference reports are in `evaluation-results/`.

With a forced 16 MiB threshold on iteration-test, the final candidate took
63.830 s versus 72.303 s, saving 8.473 s (11.72%). Peak RSS fell from 224.2
to 221.4 MiB and scratch rose from 257.0 to 272.6 MiB. Both reports match
the 256 MiB reference and both scratch workspaces cleaned up completely.

An additional forced-spill fixture places one malformed Zeek row after
30,000 valid rows and uses a 32 MiB threshold. The control and candidate
produced identical full reports. The control took 8.090 s and the candidate
7.523 s, both with about 177.4 MiB peak RSS and no leftover scratch files.
This covers late prefix replay under spill. An isolated prefix edge can
still require one additional read of that format's preceding rows.

### Scenario validation and receipt timings

The validator trials used fresh CLI processes on the research Mac, alternating
control and candidate order. Both variants see the same input path, project
root, flags and source bytes. Each comparison checks the exit code, full
output and diagnostics, and any receipt created by the process. Only live
resource counters and receipt completion timestamps are normalized. Peak
RSS uses 50 ms samples. Scratch sampling found zero allocated bytes in
every case. Receipts are durable outputs measured separately from scratch.

The three minimal authored runs had a median of 2.568 s. A separate
profile of frozen Talus recorded 4.588 s inclusive in scenario graph
loading and 2.413 s inclusive in imports. On the authored iteration-test
receipt path, three calls to artifact inspection took 1.941 s in a
separate profile, and two scenario compilations took 6.540 s inclusive.
These profile spans can overlap and include instrumentation cost.

| Unprofiled validator case, five pairs | Control median | Candidate median | Peak RSS, control → candidate |
| --- | ---: | ---: | ---: |
| Talus resolved, skip copying the file-owned graph | 3.455 s | 3.441 s | 228.6 → 228.5 MiB |
| Talus resolved, reuse source deployment compilation | 3.459 s | 3.466 s | 228.6 → 232.8 MiB |
| Mixed fleet, reuse source deployment compilation | 2.572 s | 2.583 s | 166.1 → 165.5 MiB |
| Iteration-test, capture an artifact's source graph once per receipt inspection | 5.083 s | 4.695 s | 176.3 → 176.3 MiB |

The receipt change saved 0.388 s (7.64%). Control trials ranged from 5.046
to 5.100 s and candidate trials from 4.686 to 4.835 s. The path uses one
coherent source graph within an inspection and retains independent reads
before and after validation. Companion files are still captured from disk.
An unmanaged edit between the two former reads can now leave that one
inspection on the earlier coherent graph. The tests verify a changed root,
included file, or companion blocks a receipt and a clean retry records the
new digest and exact signature.

The resolved-copy saving of 0.014 s falls within the observed spread. The
deployment cache slightly regressed both fixtures. Neither ships. The
diagnostics matched for the numeric resolved envelope with and without an
explicit context, its text diagnostic, malformed YAML, and a missing path.
Malformed YAML kept its existing fatal text and exit 21 even with the JSON
flag. The harness records that output verbatim. Raw trials and profiles are
in `validation-results/`.

### Validator startup and stopping point

The frozen Talus profile recorded 1.896 s inclusive in the generation
package initializer. The ActivityGenerator path accounted for 1.569 s
inclusive, with action modules inside that path. Deferring those imports
would reach the package re-exports, checkpoint participants and verifier,
workload estimation, and validator executable diagnostics. The CLI-level
evaluator import is a narrower boundary. The first prototype moves the
bundle verifier into the authoritative `eval` route. Validation still
checks the packaged evaluation thresholds and would import the engine
through the package's public export. The final candidate defers that
export until a caller requests it. It preserves the real engine class,
`dir()` visibility and star imports. A fresh-process test verifies valid
scenario checking completes without importing the evaluator engine.

| Startup comparison against `e6ceb080` | Pairs | Control median | Final candidate median | Peak RSS, control → candidate |
| --- | ---: | ---: | ---: | ---: |
| Minimal authored, no receipt | 7 | 2.578 s | 2.492 s | 167.0 → 163.0 MiB |
| Talus resolved, show storage | 5 | 3.456 s | 3.346 s | 228.6 → 223.6 MiB |
| Iteration-test with receipt | 3 | 4.691 s | 4.626 s | 174.4 → 175.1 MiB |

The final deferral saved 0.086 s (3.34%) on minimal, 0.111 s (3.20%) on
Talus and 0.066 s (1.40%) on the receipt path after the receipt optimization
was installed. All diagnostics, forecasts, receipts and exit statuses
match. The startup-only prototype's median times were 2.536 s on minimal,
3.355 s on Talus and 4.626 s with a receipt. Its first cold minimal pair
took about 4.4 s on both variants. The second comparison repeats the case
in both orders with seven fresh pairs. Both prototypes match diagnostics
on missing files and malformed YAML, and allocate zero scratch across all
validator comparisons.

With the final startup candidate installed, 216 integrated CLI, evaluator
bundle, validation-route and checkpoint tests passed. The checkpoint smoke
tests compare uninterrupted and fresh-process resumed bundles for the
default and SOF-ELK targets. The final artifact and scenario validation
suite passed 270 tests and skipped one platform case.

Further generation delivery changes require preserving threaded error and
retry behavior, and checkpoint publication has an 11.559 s theoretical
overlap ceiling on Talus. Evaluator source-port admission saved about a
second on iteration-test, and faster uncompressed spill materially raises
scratch usage. The remaining validator prototypes had negligible or
negative wall changes, while changing the YAML parser changed acceptance
semantics. The next startup steps would refactor imports shared with
generation and checkpoints. These results put that work below the changes
qualified here.

## December 8 pre-branch to current generation comparison

The direct generation comparison uses archived source at `89b3157a`, the
engine before the performance effort began, and `578eb5df`, the verified
feature-branch tip at the start of the experiment. The source snapshots
have the same lockfile and load from their respective archive directories.
Use the benchmark Mac's existing CPython 3.12.16 environment for all four
processes. Filesystem cache state is uncontrolled.

Both workloads use the existing verified frozen resolved inputs and run
with seed 42, the default output target and a 24-hour checkpoint cadence.
The trial order is iteration-test original and current, followed by Talus
original and current. Each process runs uninterrupted in a fresh output
root with no statistical profiler. Both engines pass preflight validation
for both inputs on the host with no resource pressures.

The same external launcher samples process RSS every 50 ms and allocated
disk every 500 ms. Working disk includes the staged or published bundle
and private temporary files. Scratch subtracts the staged bundle and
includes the checkpoint workspace and platform temporary files. Talus
phase intervals are estimated from the arrival of low-rate progress
records with one-second sampling. They are separate from wall time and
do not isolate scheduled checkpoint publication.

Compare the two authoritative outputs after independent verification.
Retain added, removed and changed manifest paths. Exclude only the
manifest's wall-clock creation time and unregistered runtime logs from
the cross-build comparison. A same-engine retained resume reference also
has separate resume provenance. Fresh generation spans material TLS and
persona/account/proxy changes, so differing artifacts remain visible.
Raw output, measurements, launch and comparison scripts are on the
research Mac under `.artifacts/performance/branch-generation-2026-12-08.78AG0S/`.

### Branch-tip Talus failure and comparable build

The normal `578eb5df` CLI failed at simulated hour 34 after 2,178.334 s,
exiting 21. The deferred-session publication guard rejected the Windows
Security emitter. Failure cleanup also reported a missing canonical
renderer binding. The driver preserved the failed bundle and its durable
hour-24 checkpoint. An APFS copy passed full checkpoint verification in
72.121 s with exact behavior and matched run identity. Exact resume from
the copy reproduced the same hour-34 publication failure after 851.571 s.

The frozen Talus input retains Windows Security template SHA-256
`17c6923e90ed7e5c73633b06d88c476f7b2c4dc20a2bbf1b5d3c33b76cee35bb`.
The packaged template has SHA-256
`a36450388906e2d10eb10e2703e9fbf90e0fbe9cee6cc02a34a9a4deb8050c3b`.
The templates order the Event 4624 `LogonGuid` field differently. A bounded
normal-CLI constructor probe reproduced the failure before simulation. The
earlier CLI eagerly imported the evaluator, whose parseability variant map
cached the packaged format. Deferral leaves the cache empty until the
effective scenario scope loads the frozen format. The exact Windows
renderer then refuses the noncanonical template. Restoring the earlier
import in an isolated diagnostic reproduced the earlier constructor state.

Run the uninterrupted Talus comparison at `e6ceb080` using the normal CLI.
This is the parent of the evaluator import-deferral commit and contains all
generation optimizations. The comparison driver waits for the separate
exact recovery attempt to exit. The original input, host, flags, dependency
lock, external sampler, and output target stay matched. The `578eb5df`
failure and any recovery outcome are reported separately from this timing.

### Completed uninterrupted measurements

| Workload and metric | `89b3157a` | Later build | Relative change |
| --- | ---: | ---: | ---: |
| Iteration-test wall, `578eb5df` | 766.741 s | 212.629 s | −72.27% |
| Iteration-test CPU | 786.054 s | 212.130 s | −73.01% |
| Iteration-test peak RSS | 640.250 MiB | 627.234 MiB | −2.03% |
| Iteration-test allocated scratch | 203.719 MiB | 199.578 MiB | −2.03% |
| Iteration-test allocated working disk | 274.559 MiB | 274.473 MiB | −0.03% |
| Iteration-test final bundle, logical | 152.540 MiB | 158.937 MiB | +4.19% |
| Talus wall, `e6ceb080` | 7,354.043 s | 3,064.147 s | −58.33% |
| Talus CPU | 7,457.198 s | 3,096.319 s | −58.48% |
| Talus peak RSS | 5.545 GiB | 5.535 GiB | −0.17% |
| Talus allocated scratch | 5,131.504 MiB | 5,133.637 MiB | +0.04% |
| Talus allocated working disk | 6.031 GiB | 6.023 GiB | −0.13% |
| Talus final bundle, logical | 1.607 GiB | 1.602 GiB | −0.32% |

Iteration-test saved 554.112 s and used 13.016 MiB less peak RSS and
4.141 MiB less scratch. Talus saved 4,289.897 s (1h 11m 30s). Talus peak
RSS and allocated working disk fell by 9.813 MiB and about 8 MiB,
respectively, and scratch rose by 2.133 MiB. A single large pair gives
little evidence about repeatability of the small resource differences.

Talus baseline generation, including warm-up and scheduled checkpoints,
fell from roughly 6,762 s to 2,897 s. Finalization fell from roughly 569 s
to 142 s. These phase estimates use the same external progress observer.
Median sampled host CPU utilization during the two Talus runs was 17.3%
and 20.5%. The whole-process CPU reduction closely tracks wall time.

Every completed bundle passed authoritative verification. With the same
frozen input hashes, seed, formats and target, the historical iteration-test
pair has 166 and 169 registered artifacts. The Talus pair has 237 and 238.
Log data bytes fell by 0.30% on iteration-test and 0.09% on Talus. The
original builds match the retained original references on every registered
payload hash, with runtime metadata differences. The later builds match
all payload hashes and normalized manifest fields in the retained optimized
references. The Talus optimized reference's resume provenance is compared
separately in the earlier checkpoint work. The cross-build comparison keeps
every added, removed and changed artifact in `comparison.json`.

## December 8 frozen Windows Security renderer fix

The format loader now caches definitions within the effective configuration.
Evaluator imports do not preload the package's Windows definitions, and
evaluation resolves record variants against the definition used for validation.
Ordinary generation honors the frozen format. Deferred exact publication
authenticates the complete definition and selects a package-owned compiled
renderer with the same XML template and framing. Generation preflight rejects
unknown Windows Security definitions before simulation.

The supported definitions include the packaged current renderer and two
published historical renderers. The Talus template retains the historical
position of Event 4624 `LogonGuid`. The earlier renderer also preserves Event
5140 Version 0. All 11 shipped frozen example releases passed integrity and
renderer preflight. For the seven selecting Windows Security, the approved
renderers matched the frozen templates byte-for-byte for Events 4624 and 5140.

Generation behavior revision 647 records the format resolution change.
Checkpoints record the exact renderer identity and a different stored renderer
blocks resume. Older checkpoints lack that identity. Recovery onto a historical
renderer requires explicit compatibility acceptance because the old process
could have selected the packaged renderer for part of the run.

The permanent regression uses two Windows hosts and two RDP logons, with a
scheduled checkpoint between them. It freezes the historical definition using
the normal compiler, then verifies and resumes from fresh CLI processes.
The resumed and uninterrupted controls compare the complete artifact inventory,
bytes and manifest content hashes. The comparison excludes `generation.log`,
the manifest creation time and separately checked resume provenance. A small
unit test checks the approved Event 5140 versions and rejects a definition
whose metadata was modified. The full Talus scenario is only used for the
one-off research Mac qualification.

A separate fresh-process comparison used the same small frozen Windows and
Zeek input with the current packaged renderer, seed 42, default target and a
24-hour checkpoint cadence. The fix and `8159bec0` matched all 17 manifest
content hashes and every retained file after excluding `generation.log` and
normalizing the manifest creation time. Each evaluator scored the same bundle
with a 1 MiB memory budget and forced spill through normal budget admission.
Both reports matched after excluding `evaluated_at` and the
`supplementary.evaluation_resources` counters. Both runs cleaned their scratch
files. The local comparison and launcher are under
`/private/tmp/eforge-current-format-equivalence.PJc51E/`.

The research Mac run uses the same frozen Talus input, seed, default target,
24-hour checkpoint cadence and unprofiled sampling harness as the preceding
comparison. The timing uses source tree `d6b367995feb201be11d219294bff5e2bf2a310b`,
which contains the Talus fix. The final code adds the earlier Event 5140
renderer and checkpoint verify error translation. Its registry selects the
same audited Talus template and framing. The final code passed 352 focused
tests across format and evaluator compatibility, Windows publication and
finalization, and checkpoint compatibility and fresh-process resume.

Talus cleared the previous hour-34 failure and finished in 3,045.737 s with
exit 0. The authoritative generation verifier matched all 238 registered
artifacts. The comparison to `e6ceb080` found the same inventory and manifest
fields apart from content hashes and the creation timestamp. Only the 41
Windows Security XML files changed. Moving the `LogonGuid` line to its frozen
position in the earlier output's 15,903 Event 4624 rows accounted for every
byte difference. The evaluation bundle verifier stream-validates registered
hashes and discards that inventory from its returned summary. Use
`qualification.verified.json` for the independently checked inventory and
`qualification.windows-order.json` for the byte comparison.

| Talus measurement | Pre-branch `89b3157a` | Frozen renderer fix | Relative change |
| --- | ---: | ---: | ---: |
| Elapsed generation | 7,354.043 s | 3,045.737 s | −58.58% |
| Peak process RSS | 5.544 GiB | 5.455 GiB | −1.61% |
| Peak allocated scratch | 5.011 GiB | 5.014 GiB | +0.05% |
| Peak allocated working disk | 6.031 GiB | 6.023 GiB | −0.13% |
| Final bundle, logical | 1.607 GiB | 1.602 GiB | −0.32% |

The fix's run saved 4,308.306 s compared with the pre-branch engine. Peak
RSS fell by 91.328 MiB and scratch rose by 2.418 MiB. It was also 18.410 s
faster than the single `e6ceb080` run (0.60%). That difference is too small
to attribute to the fix from these runs alone. Raw inputs, timing and
verification records are retained on the research Mac under
`.artifacts/performance/frozen-windows-renderer-2026-12-08.FPkGRn/`.
