# Windows baseline workflow pilot

Implement the approved [workflow experiment](https://chatgpt.com/space/page_818da4b0c6288191a5bb1bd9342d9ef7) on `codex/baseline-workflows`, cut from `dev` at `0ca839a1`.

## Pilot contract

- One stock create-and-email graph serves both routine office authors and a named shift handover.
- Definitions are portable. This pilot qualifies Excel saves and Outlook attachments on Windows.
- Pause active human effort across a modeled interruption, retaining the exact editor, session, and remaining effort. Commit the save after the user finishes. Attach only the version currently accessible at the selected path.
- A required story workflow starts within its declared start window. Completion-window validation applies to declared story milestones. Evaluation compares frozen requirements with lifecycle results and records cutoff independently of source visibility.
- Keep default activation as an explicit profile for qualification. The post-qualification draft fallback and additional platforms belong to later work.

## Implementation and qualification boundary

- The runnable fixture uses a shared template for routine office updates and
  a required shift handover. The latter saves after an interruption that spans
  an hour. Both exports attach the exact CSV bytes, and eCAR records one matching
  file object for the Excel create and Outlook read.
- The lifecycle is checkpointed and included in instructor ground truth.
  Evaluation surfaces required starts and milestones independently of sampled
  exported attachment agreement.
- The graph supports bounded success and unavailable branches. SMTP delivery
  models the sender-to-recipient handoff. The recipient does not take a new
  workflow step in this experiment.
- Keep eligibility tied to modeled Windows deployments. Native execution of
  Office applications and qualification of macOS and Linux workflow bindings
  are outside this experiment.

## Validation evidence

- The CLI fixture validated with zero issues. Evaluation passed on 1,777
  records across 11 sources, with both workflows completed, the required
  milestone met, and both exported attachment digests matched.
- The checkpoint tests compare the recovered and uninterrupted portable bundles
  byte-for-byte after suspending during edit effort and after saving before
  attachment submission.
- Project and named overlays, a locked industry and organization composition,
  required deadline validation, and attachment substitution are covered by
  targeted tests.
- CodeGuard review covered typed YAML and artifact reads. The evaluator checks
  a bounded receipt path beneath the bundle, parses a size-limited regular
  file, and compares the Message-ID, CSV filename, MIME type, and SHA-256.

## Evaluator ownership follow-up

- Built-in and YAML-authored workflows share one lifecycle evaluator. New
  templates use the checks supplied by their declared milestones and their
  steps' existing action and source contracts.
- The shared mail manifest supplies attachment positions, filenames, media
  types, and expected SHA-256 digests for materialized literal payloads. The
  existing cross-source agreement score verifies that evidence regardless of
  the message origin. Older manifests have optional digest coverage.
- A mail regression changes the MIME bytes under the same message identity
  without defining any workflow. The Windows fixture also verifies the
  manifest digest agrees with the saved revision.

## Qualification follow-up

- Scheduling and validation share persona work intervals, authored commitments,
  mailbox placement, and SMTP timing ranges. Validation rejects provably
  impossible required timings and warns on deadlines that could slip. The
  SMTP owner checks the actual planned completion before admitting a delivery.
- Saved and consumed local artifact versions and their SMTP submissions
  publish expectations through the ordinary source agreement ledger. Source
  visibility applies to these expectations. Completion still uses the same
  resolved requirements and lifecycle for every workflow.
- The stock profile chooses whole report rows from three document profiles.
  Document size influences sampled edit effort within the declared range.
  Ordinary foreground process activity reserves a sampled interval that a
  workflow yields to. The forecast accounts for the bounded document payload.
- A comparison with explicit Office installations exposed a registry ownership
  bug in ordinary cross-host browser bursts. A registry provisioned for
  workflow documents now tracks known file versions without implicitly
  claiming unrelated process binaries. Explicit artifact publication and
  existing process artifact owners retain their original authority.

### Paired Windows comparison

The comparison used operations, professional services, and people-operations
offices. Each office had eight Windows users, two persona groups, an internal
mail server, and explicit Excel and Outlook deployments. Seeds 42 and 79 each
ran nine collection hours with the stock profile off and on. Both sides used
the same organization, seed, and background mail rate of five messages per
user per day. All twelve bundles passed deterministic evaluation.

| Office | Seed | Mail with profile off | Mail with profile on | Workflow documents | Shared source checks passed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Operations | 42 | 23 | 25 | 3 | 23 |
| Operations | 79 | 15 | 18 | 3 | 21 |
| Professional services | 42 | 8 | 9 | 1 | 9 |
| Professional services | 79 | 12 | 13 | 1 | 9 |
| People operations | 42 | 9 | 10 | 1 | 9 |
| People operations | 79 | 10 | 13 | 3 | 27 |
| Total | | 77 | 88 | 12 | 98 |

Thirteen occurrences started and twelve completed. The visible documents
included four open-request reports, five stock reviews, and three coverage
notes. Accountants authored eight and HR staff authored four. Eight went to
a recipient with the same persona. Ordinary foreground work paused workflow
effort three times. Total records moved from 112,541 to 112,411. The synthetic
comparison measures added recurring work, foreground contention, and source
agreement on the pilot configurations.

The fixture also passes with endpoint and MIME export disabled, and the
source agreement scorer reports a deliberately removed Outlook read when
eCAR collection is present. Editor termination and a same-path replacement
each leave the workflow without a sent message. A run that previously missed
a deadline due to the hourly send buffer now completes before the boundary.
The original pilot bundle remains evaluable alongside this revision.

## Shared actor scheduling and multi-day qualification

Required starts and declared milestones now share the bound actor's available
foreground time. Two exact starts on one actor are invalid. Flexible starts
can interleave, and a milestone produces a warning if both occurrences fit
at minimum effort but can miss at longer effort. Once the actor finishes
preparing an email, SMTP can continue while the actor does other work. CLI
and Studio evaluation show aggregate reasons by assignment, even when a later
completion replaces an earlier abandon in the bounded occurrence sample.

The multi-day comparison used seed 42, a 57-hour Monday–Wednesday window,
six Windows users in each office, explicit Excel and Outlook installations,
and five baseline messages per user per day. Each office ran with the stock
profile off and on.

| Office | Mail off | Mail on | Completed by weekday | Authors on multiple days | Same-persona deliveries | Source checks passed |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| Operations | 81 | 84 | 3 / 2 / 1 | 3 | 3 | 48 |
| People operations | 60 | 65 | 1 / 2 / 3 | 2 | 4 | 47 |

All four bundles passed evaluation. The profile produced twelve delivered
reports across three document types, from accountants and HR staff. Five
deferral episodes covered actor availability, session availability, Excel
startup, and Outlook startup. Every selected report started and completed.

The first pass delivered two of twelve selected reports even though both
profile-on bundles passed evaluation. The aggregate reasons exposed app
readiness and stale Outlook reservations. The scheduler now waits for an
already-planned launch, and the mail client launcher can reopen after the
previous process exits. The retry retains the saved revision and rechecks it
before sending. The regression suite also covers normal interleaving, a
shared deadline with uncertain or insufficient foreground time, one exact
start across different actors, and an earlier abandoned occurrence surviving
a later successful sample.

## Cross-platform attachment handoff

The review-and-return graph creates a CSV, submits it to the selected mailbox,
hands off to the reviewer, retrieves the exact attachment, edits it, and
replies to the original sender. The reply preserves the original Message-ID in
its thread headers. The endpoint observes distinct downloaded and revised
versions. The shared source and MIME checks verify those records, and the
generic workflow evaluator verifies the declared reply deadline.

The recipient delay starts after SMTP delivery and consumes 5–120 minutes on
the recipient's work calendar. Assignment authors can specify another range
with `response_delay_seconds`. The wait persists across off-hours, absent
interactive sessions, interruptions, and checkpoints. The pilot binds
installed Excel and Outlook on Windows and modeled macOS 27 arm64, and uses an
internal IMAPS mailbox for the retrieval step. The working-time override and
the overnight example are in the scenario reference.

The rollout first tested the original 5–30 minute default with Windows on both
ends and macOS separately in each role. The broader range exposed unrelated
mixed-fleet browser attribution attempting to create a runtime executable for
an unprofiled principal. The browser owner now retains the network occurrence
without fabricating that endpoint process. The fixture also authors the
reviewer's interactive session close to the review so a random baseline logoff
does not decide the portability comparison.

With the final delay, all three platform pairings delivered the initial
message on Monday afternoon, retrieved it around 09:00 UTC Tuesday, and
delivered the reply around 09:06. Each also passed shared source agreement and
detected a changed reply thread header. The overnight checkpoint reproduced
the uninterrupted portable bundle byte for byte. Eighty-seven targeted unit
tests passed in addition to the three platform runs and the checkpoint case.

## Inert attachment storyline

The first storyline template stages a packaged plain CSV, reuses the standard
send and receive steps, and records the recipient's open through the same
tracked editor read as the benign handoff. Scenario authors select the
template through an explicit `story_workflows` assignment. The background
profile has no assignment for this template. The recipient working-time
override uses the existing `response_delay_seconds` field.

The `after_workflow` storyline entry uses the actual committed open milestone.
Its checkpointed receipt keeps the recipient, workstation, original
Message-ID, attachment version, and scheduled report. The pilot supports one
plain internal `email_message` per follow-on. The existing workflow evaluator
compares the receipt with the occurrence; CLI and Studio show the disposition.
An unavailable version leaves the open milestone unmet and the report blocked.

The overnight fixture uses a fixed 115-minute working-time override and a
75-minute report delay. The original message arrives Monday afternoon. The
model opens the exact received version Tuesday at 08:55:13 UTC and submits
one report at 10:10:13 UTC. Suspending between the open and the report, or
after the report, preserves byte-identical portable output on exact recovery.
The fixture and both mixed Windows–macOS directions pass shared source
agreement. The negative test substitutes an unavailable revision and verifies
that only the original email appears in the output.

## Conditional follow-ons and office exercise

Set `after_workflow.on_missing: skip` to accept an absent open. The follow-on
still requires a successful report whenever the open occurs, and the story
can independently declare the open as required. The existing failure policy
remains the default.

The office exercise lives in `scenarios/operations-mail-review/` with one shared
deployment and two collection windows. Both runs include ordinary email and
a completed benign review-and-return workflow. The required-open variant had
54 messages and one dependent report. The optional-open variant had 35 messages
and reached cutoff waiting for the recipient, with zero reports. Both passed
the workflow requirements. The blind panel received only the raw logs from
the required-open variant.

### Experiment acceptance

The four blind reviewers scored the required-open bundle 78 (threat hunter),
76 (detection engineer), 83 (network forensics), and 82 (host forensics), for a
mean of 79.75. The highest-weighted realism findings mostly concerned routine
baseline activity. Three reviewers found the recipient's mailbox-to-file
handoff, and one traced the same file into Excel. The panel did not establish
the original message identity or recognize the encrypted service-desk report.
Instructor ground truth recorded the report firing 12 minutes after the open.

The user accepted this phase of the experiment on December 10, 2026. Future
benign catalog work can build on the existing pilot contracts.

## Workstation background defaults

The engine selects the workstation fallback for plain replies, office report mail,
shared-file handoffs, developer builds, and analysis scripts whenever it compiles
an authored scenario without another selected profile. Resolved inputs and
published releases use their captured plan. A
pack or scenario can turn off individual assignments or patch their settings.
The shared-file fallback uses one seed marked for ordinary handover, with a
stable daily publisher selection and the existing share-permission checks.
The mail defaults require a positive background mail rate and use packaged
topic and report data. The existing email export policy controls full message
files. SMTP observations and canonical message metadata remain available when
the fixture leaves full message export at its default.

## Opt-in server operations

The server catalog adds Linux web-service checks, SMB backup and archive
verification, PostgreSQL replication diagnostics, Postfix queue and delivery
checks, and Windows AD replication diagnostics. Pack and scenario assignments
bind concrete services and their required operators, peers, or shares.
Interactive checks follow the operator's session. An SMB backup uses a
declared service identity and retains its committed archive receipt across
passes. Mail probes use the existing SMTP routing and export policy.

The server workflow fixture exercises all five bindings. It checks HTTP health
responses, process-linked SQL and RPC transport, Postfix delivery by Message-ID,
and matching SMB archive writes and verification reads. A matching background
SMTP send or generic SMB backup transport can yield to the workflow in the hour
that it emits its evidence.
