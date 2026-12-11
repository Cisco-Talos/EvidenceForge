# Author a workflow

A template defines the steps. A profile selects routine assignments. An assignment binds a
template to eligible actors, assets, and timing. Reuse an existing template when the requested
activity follows the same steps.

| Scope | Where to author it |
| --- | --- |
| One exercise or required milestone | Scenario `baseline_activity.workflows` |
| Reusable industry templates or profiles | Industry pack `catalogs/workflow_catalog.yaml` |
| Reusable organization assignments | Organization pack catalog or baseline fragment |
| Project or named configuration context | Selected layer's `activity/workflow_catalog.yaml` |

Use exact template and profile references. A stock reference starts with `builtin:`.
Select one profile explicitly when industry packs disagree. Use an assignment override for
changes to an inherited assignment. A scenario can add explicit assignments alongside the
selected profile.

## Reuse the attachment review template

```yaml
baseline_activity:
  workflows:
    assignments:
      coverage_review:
        template: builtin:review_and_return_attachment
        authors: {users: [alice]}
        recipients: {users: [bob]}
        filename: coverage_review.csv
        response_delay_seconds: [600, 1800]
        required:
          start_at: "2026-11-02T13:30:00Z"
          start_by: "2026-11-02T13:40:00Z"
          milestones:
            reply: "2026-11-02T16:30:00Z"
```

Bind real users from the scenario and check their modeled workstations, installed Excel and
Outlook, and internal mail route. The response delay consumes the recipient's working seconds
after delivery. Use an explicit milestone when the story depends on a specific step. If the
exercise asks a learner to trace a message or exact file revision, select collection and
artifact exports that can show that fact.

## Select a plain email reply or conversation

Use `builtin:reply_to_email` for one reply or `builtin:email_conversation` for
three replies. An assignment can use `reply_count` to request one to five
replies. The initial email is separate from that count. Both participants
need a supported Outlook client and access to their internal IMAPS mailbox.
Use `response_delay_seconds` to override the 5–120 minute working-time
default for each turn. The `exchange` milestone marks delivery of the final
reply. To trace the thread, export email artifacts and follow Message-ID,
In-Reply-To, and References. TLS connection metadata shows mailbox access
timing.

Select `builtin:mail_background` to enable the routine reply assignment,
or add an explicit assignment alongside another selected profile. Template
authors can give a conversation one `mail_conversation` step with an
`opening` and a bounded list of `responses`.

## Bind a local workspace loop

Use `builtin:edit_build_and_test` with a modeled Linux workstation that has
Vim and Make, or `builtin:edit_and_test_script` with Vim and pytest. Bind
`workspace: {name: inventory-service, source: inventory.c}` or a Python
source file for the script variant. The project and file names select a
simulated local workspace below the actor's home directory. Both templates
repeat a bounded number of rounds and pause variable editor effort across
foreground interruptions. The `local_work` milestone completes after the
final test command. Process and file collection expose the edits and commands.

Select `builtin:developer_background` for the routine developer and data
analyst assignments, or add explicit assignments to another profile.

## Select the stock shared-folder assignment

```yaml
baseline_activity:
  workflows:
    profile: builtin:shared_folder_background
    assignment_overrides:
      builtin:shared_reports:
        authors: {groups: [report_writers]}
        recipients: {groups: [report_readers]}
        shared_file: {share: FS-01.reports, file_ref: daily-report}
```

The first shared-folder binding uses interactive Windows workstations and a Windows
SMB server. Resolve the seeded file on the named share and check write access for
the publisher and read access for a distinct colleague. The workflow updates that
file over SMB. The reader's working-time delay starts when publication completes.

Use the same stock template, `builtin:publish_and_pick_up_shared_file`, in an explicit
assignment if the scenario selects another profile. To require a particular version,
set `shared_file.revision: published` and declare the `pickup` milestone with a
deadline when the story needs one. Enable server eCAR file collection for a required
exact pickup. The matching file object and version are visible there.
Validation checks collection during both the publication and pickup windows.
It reports an error for an uncovered window or a warning for partial coverage.

## Validate the consuming scenario

Validate the edited layer with `eforge validate-config --json` or
`eforge pack validate <exact-pack-ref> --json` as applicable. Validate a consuming scenario
with `eforge validate <scenario> --json` using the same named context or project selection.
Check the resolved assignment, eligible actors and assets, and required milestone deadlines.

For exact fields and examples, see the scenario and pack references that ship with EvidenceForge.
