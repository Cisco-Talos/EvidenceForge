# Talus Enterprises example draft

The user selected a two-site industrial espionage hunt focused on the know-how
behind reliable actuator production. Over 48 hours, the instructor's chain starts
with a supplier inquiry and Day 1 phishing email, then follows the compromised HQ
workstation through misuse of a named manufacturing admin, access to HQ and factory
records, and successful Day 2 HTTPS disclosure after staffed hours. Analysts start
with the outbound observation and work backward.

The local managed Schema 3 draft is
`talus-acceptance-files` / `07a69971-9b91-4d84-8aca-e4166f932854`. It selects
official Talus Enterprises 1.0.0 with its locked Technology 1.0.0 dependency.
It inherits Talus's identities, 85 systems, routing, and sensor placements.
The draft gives one existing admin read access to the two exercise shares, adds
six seeded records including two comparison files, and adds SMB share and filename
visibility at the manufacturing file-server uplink. The pack's collection and
authorization declarations are preserved in its existing release.

CASE.md and ENVIRONMENT.md are for analysts. The synthetic portal ticket, supplier
email with an inert attachment, and identity-review export provide context from
business systems outside the generated source set. The exact four-file answer is
reserved for the instructor. The exercise requires recovering it from Zeek SMB,
Windows and endpoint evidence through the staged archive and external TLS flow.

Input validation passed with one expected encrypted HTTP visibility warning. An
independent routed placement check confirmed the HQ-side WAN TAP observes inter-site
SMB and the remote logon, the manufacturing local-services uplink observes plant SMB,
and the WAN and HQ edge TAPs observe the outbound transfer. The original pack
routing and every other sensor definition matched after composition.

Full 48-hour generation, independent evidence reconstruction, and packaged-example
checks remain before publication. No example version has been allocated.

## November 29 generation diagnosis

The imported Studio run entered abort cleanup during collection hour 34 after
about 67 minutes. The last progress message said “Finalizing generation” and
the worker remained active without printing the primary failure. Its process
sample was dominated by file-open waits. The underlying delay in that live
cleanup was not reproduced in a small isolated run.

A focused replay of the immutable run input completed the RDP session and both
SMB collections, then failed during archive creation. The deployment compiler
omitted the exact host/principal profile for adm-chloe.martin because the
organization pack declares that named administrator as a service account.
Process preflight correctly rejected publication without an exact owner.

Behavior revision 581 extends authored deployment placement to declared
service-account principals without adding baseline users or application
assignments. The captured actor model now passes a focused replay through
archive creation and the evening transfer. CLI and Studio also report the
primary error before abort cleanup. The original Studio worker and checkpoints
were left untouched. Full 48-hour generation and analyst evidence validation
remain open.

Studio now shows a generation failure on the collapsed Activity card while
the worker cleans up. The percentage is hidden, the original error is visible,
and Stop remains available. Older progress streams that enter finalization
from an explicitly incomplete collection are marked failed without inventing
an exception message. The saved progress from the original Talus run was
verified against that compatibility path.

## November 29 finalization throughput

The resumed and fresh runs both completed collection. The initial process
samples found both workers in `open()` during finalization. The user supplied
Python stacks, which matched the Windows Security publisher committing one
exact row in each run's staged `HQ-DC-01.talus.lab` XML file. The sealed journal
cursors advanced after those captures, and the XML files continued to grow.
Both runs were making slow progress.

At 11:37 p.m. ET the resumed journal had published 143,360 of 479,966 Security
rows and the fresh journal had published 138,240. Each had another 285,266 Sysmon
rows sealed and waiting. The common host writer reopens the output, writes or
verifies one row, syncs the file and syncs its parent directory for every row,
even though the source cursor advances by chunks of up to 512 rows. A fix should
reduce I/O at that chunk boundary while preserving partial-write retry and exact
recovery. Studio shows the completed collection percentage during finalization
because it has no source-publication counters.

The output checkpoints were left in place. While both runs were finalizing, the
helper's health and bundle-size requests returned in 0.15 and 3.2 seconds.
The request responsible for the earlier GUI timeout was not identified.

## Batched Windows publication

Behavior revision 582 reads sealed Security and Sysmon journal rows in ordered
ranges of up to 8,192 rows, bounded by the existing 16 MiB payload and 128-route
limits. The terminal publisher stages one contiguous block per physical
writer and retains its exact offset and digest until its source cursor advances.
Normal append uses one file open and sync per block. A retry checks the existing
prefix and writes only its missing suffix. Ordinary exact-row publication remains
available for other paths.

The Windows and Sysmon finalization suites passed 184 tests. The selected
file I/O, exact publication and Studio resume tests passed 70 tests, with nine
platform-specific skips. The per-file append tests cover an 8,192-row chunk,
partial writes, lost sync returns, and the durable cursor ordering. A local
4,096-row publication-only benchmark across 41 files took 1.315 seconds with
per-row publication and 0.019 seconds with batching. Every output file hash
matched. The P1 cross-format finalization review remains a 3.0.0 release blocker.

## November 30 Talus checkpoint recovery

The first resume attempt took about 76 minutes to reach activity checkpoint
restoration. Process samples during initialization showed CPU time in modular
exponentiation while restoring deterministic TLS material. The cryptographic
checkpoint reader rebuilds values for each live record as it replays the delta
segments. Include this restore cost in the P1 generator throughput review. The
RDP continuation reader then rejected an actor that the organization declares
only as a service account. The checkpoint remained available for retry.

Behavior revision 583 shares the engine's declared service and built-in account
resolver with RDP continuation restoration. The recovered actor must match the
authenticated session principal. The checkpoint format stays compatible. All 72
RDP production tests passed, including a service-account round trip and rejection
of an undeclared actor. Studio accepted a second resume of the same run at
1:18 a.m. ET.

The second attempt reached the engine checkpoint and exposed the same account
lookup gap in saved staged-archive metadata. Behavior revision 584 uses authored
actor lookup for staged archives and still rejects unknown principals. The
round-trip regression covers regular users, service accounts, built-ins, and
undeclared actors. An audit of checkpoint actor lookups found the RDP and staged
archive readers were the two places that looked only in the regular-user list.
The Stop request interrupted failed-worker cleanup after it had set aside the
pre-migration staging tree. The first attempt with the updated build reported
the lingering backup and restored it through the CLI's existing rollback path.
The next Studio resume used the restored staging and the same hour-48 recovery
point. The earlier stopped run was kept for fallback.

The fourth attempt restored the same run and continued collection at 4:01 a.m.
ET. Finalization ran for about 11 minutes, from 4:02:44 through the transition to
ground truth at 4:13:35. The Windows Security journal had published 401,408 of
479,966 rows by 4:12, and Sysmon had 285,266 rows sealed. The generation manifest
was published and Studio marked run `c9bbcb43` completed at 4:13 a.m. ET. The
Studio API reported a 1.60 GiB bundle, and evaluation verified its manifest and
authoritative contents before scoring.
The byte-identical tail-resume smoke test and the selected archive storyline and
checkpoint compatibility tests also passed.

Studio evaluation `2aa47d10` finished at 4:31 a.m. ET after about 18 minutes.
It scored 2,243,048 records at 93.93/100 and passed acceptance. Source schema
scored 100/100 and declared scenario completeness scored 99.44/100. The
diurnal-pattern diagnostic was flagged at 0/100 across 56 scored users.

### November 30 follow-up checks

The diurnal scorer compared the 48-hour Talus capture to a full-week reference.
The best possible divergence for any distribution confined to the captured
hours was 0.416, above the scorer's 0.4 zero-score cutoff. A control containing
only events inside the Talus personas' scheduled work hours also scored zero
for all 56 users. In a separate check of 36 Windows Security files, 112 of 133
successful interactive logons fell within their persona work hours.

Two fresh runs of `scenarios/iteration-test` compared the committed emitters at
`6b1c35e5` against the fixed working tree. Both used the same resolved input,
seed 42, and default output target. Both bundles passed manifest verification.
All 165 hashed files matched, including 115 data files with 10 Security XML
and 10 Sysmon XML files. Only the generation manifest's creation time differed.

### November 30 evaluator and ground-truth repairs

Diurnal scoring now weights the reference by the declared collection exposure in
local time and measures only in-window records. Ground-truth checks use the
sensor's visible TCP boundaries and OCSP file completeness, distinguish adjacent
Windows credential validations by native time, and verify eCAR process-access
and session-close timing with the owning process and session. Behavior revision
585 records the ground-truth changes.

The 2,243,048-record Talus bundle was re-scored from an isolated copy. Diurnal
Pattern rose from 0 to 54.91 and Ground Truth Agreement from 96.20 to 97.22.
Twelve of the original 13 failed checks cleared. The remaining check concerns
the opener proof already recorded by the old generator. A fresh end-to-end
process-access fixture verified the repaired generation path with 100% agreement.

A fresh `iteration-test` run passed acceptance with Ground Truth Agreement of
97.35, up from 96.99 on the same input before these repairs. Its 115 native log
files matched the earlier run byte for byte. The two ground-truth files changed,
and the new session-close receipts introduced no timing-proof findings. The
focused checks passed 313 unit tests and 85 integration tests.
The reviewed report fixture now excludes Diurnal Pattern from aggregation when
no users have enough events inside the collection window. Its source findings
and acceptance criteria are identical.

## Bundled example

The Acceptance Files is now an immutable EvidenceForge 1.0.0 release at
`examples/talus-enterprises-acceptance-files/1.0.0`. Its authored model matches the
Studio demo apart from normalizing the scenario identifier to lowercase for the
collection. It includes the analyst and instructor guides, three synthetic case
records, Talus Enterprises 1.0.0 and its locked Technology 1.0.0 dependency. The sole
validation warning is the intended gap in passive visibility into the HTTPS result.
An isolated Studio first run installed all 11 releases, verified Talus's receipt and
resolved its scenario with both captured pack versions. The wheel includes the
exact sealed bytes of all 11 example releases.

Rate Plausibility previously pooled like-named principals across endpoints. In the
Talus capture, scheduled processes under `sysstat` on independent hosts were counted
as one user's burst. Both in-memory and streaming evaluation now measure the same
per-endpoint principal rate. A replay of the completed demo's rate checks passed all
561,827 checks.

A focused replay of all Talus storyline and red-herring actions exposed two
additional comparisons between full SRV wire values and Zeek's target-only answer
summaries. Behavior revision 586 shares the native DNS answer projection with the
ground-truth contract. Evaluation of the replay passed acceptance with all 2,156
source checks correct, including the earlier SRV receipts. Source schema, canonical
invariants and scenario completeness each scored 100.
