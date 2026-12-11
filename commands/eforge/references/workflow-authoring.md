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

Bind real users and an internal mail route. Use Outlook and Excel on Windows or
macOS, or Thunderbird and VS Code on Linux. The Linux editor works on the same
CSV bytes as the spreadsheet clients. The response delay consumes the recipient's working seconds
after delivery. Use an explicit milestone when the story depends on a specific step. If the
exercise asks a learner to trace a message or exact file revision, select collection and
artifact exports that can show that fact.

## Select a plain email reply or conversation

Use `builtin:reply_to_email` for one reply or `builtin:email_conversation` for
three replies. An assignment can use `reply_count` to request one to five
replies. The initial email is separate from that count. Both participants
need an installed Outlook client on Windows or macOS, or Thunderbird on
Linux, plus access to their internal IMAPS mailbox.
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

Bind the `workspace` project name and source file to the actor's modeled
workstation. The local build and script variants use different installed tools
depending on the platform.

| Workstation | `builtin:edit_build_and_test` | `builtin:edit_and_test_script` |
| --- | --- | --- |
| Windows | VS Code and .NET build/test with a `.cs` source file | VS Code and Windows PowerShell with a `.ps1` script |
| Linux | Vim and Make with a `.c` source file | Vim and pytest with a `.py` script |
| macOS | VS Code and Make with a `.c` source file | VS Code and pytest with a `.py` script |

The project and file select a simulated path below the user's home directory.
The `local_work` milestone follows the last modeled test. Process and file
collection expose ordered edits and commands. The stock developer profile
supplies C and Python workspace bindings. For Windows, override the relevant
`workspace.source` or use an explicit assignment.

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

Use a seeded file on a modeled Windows SMB host or Linux Samba server. Windows
clients use native UNC access. Linux clients can use a modeled CIFS mount or
direct `smbclient`. macOS clients require an applicable modeled SMB mount.
Check share access for the effective mapping credentials, including write access
for the publisher and read access for a distinct colleague. The reader's
working-time delay starts when publication completes.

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
| `builtin:update_shared_file` | Seeded SMB share file, eligible workstation actor with write access | Server file update |
| `builtin:read_shared_file` | Seeded SMB share file, eligible workstation actor with read access | Server file read |
| `builtin:open_emailed_attachment` | Eligible mail client and CSV editor per participant, with internal delivery and retrieval | Email artifact and endpoint file open |
| `builtin:open_prepared_file` | `resource.file` with a safe CSV name and an eligible editor | Endpoint file read |
| `builtin:download_and_open_document` | `resource.system`, `resource.path` ending with `resource.file`, eligible network client and editor | HTTP file response, local file create and read |
| `builtin:submit_web_form` | Internal web server and modeled form path | HTTP POST and response |
| `builtin:sync_local_workspace` | Workstation with Git and an eligible HTTP client, plus repo path, workspace name, and dependency server and path | Process and repository/dependency requests |
| `builtin:check_service_health` | Internal web server and modeled health path | HTTP response |
| `builtin:check_service_remotely` | A modeled Linux SSH recipient and named service on that host | SSH session and remote diagnostic process |
| `builtin:linux_maintenance_and_health` | Debian-family Linux workstation with modeled APT and health endpoints | Package command, repository request, and health response |
| `builtin:foreground_commitment` | Workstation actor and a schedule | Time reserved from other foreground workflows |

A routine web target is a modeled system with the `web_server` role. These
workflows use synthetic HTTP requests. Inspectable request and response evidence
requires server web access collection or Zeek HTTP collection on the request path.
When you require a form submission or health response milestone, validation
errors if none of its possible request times can be observed. It warns when
collection only covers part of that window or coverage depends on a source with
modeled loss. For a separate package or dependency endpoint,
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
