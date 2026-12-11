# Shared-folder workflow qualification

The [approved catalog plan](https://chatgpt.com/space/page_6dc2f728a8c48191ac139c3f45e46729)
sets the first milestone on `codex/shared-folder-workflow`, branched from the accepted workflow
pilot at `9e5c38b2`. The milestone has one template, a routine assignment, and a required shift
handover. The shared authoring reference is installed with the existing skills.

## Behavior

- `builtin:publish_and_pick_up_shared_file` updates a seeded file over SMB and schedules a
  colleague's read on the colleague's work calendar. Its first binding uses Windows workstations
  and a Windows file server. The routine stock profile is `builtin:shared_folder_background`.
- The routine assignment selects the current path occupant. A published revision requirement
  retains the committed share, path, file ID, and version through a checkpoint. The SMB owner
  prepares the read against live state. A changed or missing file leaves the pickup unmet.
- The generic workflow evaluator owns started and completed milestones. The file server's eCAR
  records expose the same object ID and the already-defined content version field on writes and
  reads. Qualification uses this existing eCAR property to verify the version.
- An organization or scenario binds the stock assignment to an eligible share seed and two
  participants. A scenario with another selected profile can name the built-in template in an
  explicit assignment.

## Qualification

The dedicated scenario `tests/fixtures/scenarios/shared-folder-workflow.yaml` exercises the
routine and required assignments over an overnight wait. The CLI generated a valid bundle with
6,215 records across two log formats. Evaluation passed the required pickup. The server logs
show Alice writing and Bob reading the same shift report object at version 2.

The stock profile test binds the routine report through an assignment override. An intervening
revision is read by that assignment and leaves the exact pickup unmet. The checkpoint test
suspends between publication and pickup and compares the resumed portable bundle byte for byte
with an uninterrupted run.

The focused suite passed 289 tests. Both revision policy runs and the exact recovery test passed
in the slow tier. The wheel contains the stock template, selectable profile, and shared reference.

## Collection window acceptance

The first acceptance review found that a server eCAR window could end before publication and
still pass validation. The exact pickup on that run completed in the workflow lifecycle, while
the learner bundle contained neither version-bearing file operation.

Required exact pickups now check the publication and pickup windows separately. The validator
uses the actors' work calendars, the earliest pickup from the configured working delay, and
the successful milestone deadlines. A collection pass bounds how late a first publication can
finish after an on-time start. It reports an error for a guaranteed collection miss and a
warning for partial overlap. Adjacent collection intervals can cover a window together.

The original reproduction now fails with two errors. A partial-coverage scenario passes
validation with two warnings. Full coverage, phase-specific misses, and gaps between collection
intervals are covered by the regression tests. Workflow completion continues to use the
generic evaluator.
