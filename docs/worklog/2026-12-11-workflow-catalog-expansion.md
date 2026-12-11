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
