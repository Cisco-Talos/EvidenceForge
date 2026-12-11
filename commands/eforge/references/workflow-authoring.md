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

## Contents

- [Reuse the attachment review template](#reuse-the-attachment-review-template)
- [Select a plain email reply or conversation](#select-a-plain-email-reply-or-conversation)
- [Bind a local workspace loop](#bind-a-local-workspace-loop)
- [Select the stock shared-folder assignment](#select-the-stock-shared-folder-assignment)
- [Bind routine stock activities](#bind-routine-stock-activities)
- [Validate the consuming scenario](#validate-the-consuming-scenario)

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

## Bind routine stock activities

| Template | Required binding | Learner evidence |
| --- | --- | --- |
| `builtin:update_shared_file` | Seeded SMB share file, eligible Windows actor with write access | Server file update |
| `builtin:read_shared_file` | Seeded SMB share file, eligible Windows actor with read access | Server file read |
| `builtin:open_emailed_attachment` | Eligible Outlook and Excel participants with internal delivery and retrieval | Email artifact and endpoint file open |
| `builtin:open_prepared_file` | `resource.file` with a safe CSV name and an eligible editor | Endpoint file read |
| `builtin:download_and_open_document` | `resource.system`, `resource.path` ending with `resource.file`, eligible network client and editor | HTTP file response, local file create and read |
| `builtin:submit_web_form` | Internal web server and modeled form path | HTTP POST and response |
| `builtin:sync_local_workspace` | Linux workstation with Git and an eligible HTTP client, plus repo path, workspace name, and dependency server and path | Process and repository/dependency requests |
| `builtin:check_service_health` | Internal web server and modeled health path | HTTP response |
| `builtin:check_service_remotely` | A modeled Linux SSH recipient and named service on that host | SSH session and remote diagnostic process |
| `builtin:linux_maintenance_and_health` | Linux workstation with a modeled maintenance endpoint and health endpoint | Package command, repository request, and health response |
| `builtin:foreground_commitment` | Workstation actor and a schedule | Time reserved from other foreground workflows |

A routine web target is a modeled system with the `web_server` role. These
workflows use synthetic HTTP requests. Inspectable request and response evidence
requires appropriate collection. For a separate package or dependency endpoint,
supply `resource.dependency_system` and `resource.dependency_path`. A diagnostic
process shows that a check ran. A health response can support a specific
health outcome when collected.

Use one of the stock templates as an explicit assignment or choose
`builtin:coordination_background` for selectable foreground commitments.
Commitments can delay other workflows. The validator rejects a required
learner-visible milestone on a commitment because it represents a scheduling effect.

The catalog qualification fixture provides three example assignments for each
built-in persona. Adapt the actor, file or endpoint, timing, and collection to
the consuming scenario.

## Validate the consuming scenario

Validate the edited layer with `eforge validate-config --json` or
`eforge pack validate <exact-pack-ref> --json` as applicable. Validate a consuming scenario
with `eforge validate <scenario> --json` using the same named context or project selection.
Check the resolved assignment, eligible actors and assets, and required milestone deadlines.

For exact fields and examples, see the scenario and pack references that ship with EvidenceForge.
