# Workflow catalog expansion

The [catalog plan](https://chatgpt.com/space/page_6dc2f728a8c48191ac139c3f45e46729)
extends the qualified shared-folder handoff with plain mail, a local workspace loop,
and reusable role assignments. Work is staged on `codex/shared-folder-workflow`.
The [persona matrix](https://chatgpt.com/space/page_7c3f90b972e881918438d781161968e1)
contains the exact role proposals and prerequisites. Qualification uses existing
synthetic action owners, the generic workflow evaluator, and learner-visible evidence.

## Plain email

The two stock templates share one bounded conversation step. Outlook-only participants
alternate after successful delivery and mailbox access. Each turn uses the recipient's
working schedule and an overridable delay. The checkpoint keeps the committed message
IDs and next turn. The final delivery is the generic `exchange` milestone.

The dedicated Outlook-only scenario passed CLI evaluation and produced four plain EML
messages with alternating senders and a complete reply chain. The one-reply and
three-reply tests, impossible overnight deadline test, and exact resume between
replies passed. Exact recovery produced the same portable files as uninterrupted
generation.

## Local projects

The two workspace templates bind a Linux workstation, one safe project path,
a source file, and installed editor and command tools. The developer variant
uses Vim and Make. The analysis variant uses Vim and pytest. Each round commits
a source version before invoking the build or test. Recovery preserves the
round, next phase, editor identity, and remaining effort.

The dedicated scenario passed CLI evaluation for both workflows. The evidence
test confirmed one file revision per round and the expected command order. The
developer resumed from an authored interruption in the middle of the first edit.
A checkpoint taken during that interruption reproduced the full portable bundle.

## Role coverage

The catalog includes stock templates for standalone SMB updates and reads,
attachment review, prepared and downloaded CSV opens, web forms, repository and
dependency sync, HTTP health checks, SSH diagnostics, Linux package refresh and
health, and foreground commitments. The latter reserves time from other workflows
and cannot claim a learner-visible meeting milestone. Network activity binds only
to modeled internal resources. The tests run synthetic action owners and do not
execute the modeled commands.

The role fixture contains all 45 assignments for the 15 built-in personas. A
small-office Windows share host and Linux mail server keep this fixture focused
on the catalog. A first topology with Windows server roles surfaced an unrelated
baseline RDP binary-ownership failure during warm-up. The rest of the Windows SMB
qualification still runs against the dedicated server fixture.

The full role bundle completed all 45 assignments and passed every deterministic
acceptance gate with 32,490 records and zero failed workflow requirements.
Qualification exposed a shared eCAR schema mismatch: native properties encode
file content versions as decimal strings. The format catalog now validates the
native type and decimal shape. Workflow completion evaluation remains generic.
The wheel includes 19 template definitions, five selectable profiles, and the
shared authoring reference.

The closing regression checks covered 202 routine tests and 12 distinct slow
cases. Exact recovery passed for the mail conversation, paused workspace edit,
shared-folder pickup, and download-to-open handoff. A commitment placed during
an authored conflict now records its start after admission, and both the
interruption and deferred-start cases passed. Plain email passed bundle acceptance
in the Windows pair and both Windows–macOS directions.
