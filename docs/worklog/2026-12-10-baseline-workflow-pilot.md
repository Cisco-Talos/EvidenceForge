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
