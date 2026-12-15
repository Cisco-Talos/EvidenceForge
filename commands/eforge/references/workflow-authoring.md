# Author a workflow

A template defines the steps. A profile selects routine assignments. An assignment binds a
template to eligible actors, assets, and timing. Reuse an existing template when the requested
activity follows the same steps.

| Scope | Where to author it |
| --- | --- |
| One exercise or required milestone | Scenario `baseline_activity.workflows` |
| Inert attachment storyline | Scenario `story_workflows` |
| Reusable industry templates or profiles | Industry pack `catalogs/workflow_catalog.yaml` |
| Reusable organization assignments | Organization pack catalog or baseline fragment |
| Project or named configuration context | Selected layer's `activity/workflow_catalog.yaml` |

Use exact template and profile references. A stock reference starts with `builtin:`.
Select one profile explicitly when industry packs disagree. Use an assignment override for
changes to an inherited assignment. A scenario can add explicit assignments alongside the
selected profile.

Give an assignment either a recurring `cadence` or a `required` start window. Cadence
accepts a local time, weekdays, a seeded time spread, and an optional time zone.
`local_time: shift` follows the participant's work schedule. A required occurrence
starts between `start_at` and `start_by`. Use `milestones` to set deadlines for named
completed steps, with `null` for a deadline at the scenario collection cutoff.

## Contents

- [Select a stock profile](#select-a-stock-profile)
- [Reuse the attachment review template](#reuse-the-attachment-review-template)
- [Author an inert attachment storyline](#author-an-inert-attachment-storyline)
- [Select a plain email reply or conversation](#select-a-plain-email-reply-or-conversation)
- [Bind a local workspace loop](#bind-a-local-workspace-loop)
- [Select the stock shared-folder assignment](#select-the-stock-shared-folder-assignment)
- [Bind routine stock activities](#bind-routine-stock-activities)
- [Bind an opt-in server workflow](#bind-an-opt-in-server-workflow)
- [Validate the consuming scenario](#validate-the-consuming-scenario)

## Select a stock profile

| Profile | Assignments and templates |
| --- | --- |
| `builtin:workstation_background` | `builtin:routine_replies` (`builtin:reply_to_email`), `builtin:office_documents` (`builtin:create_and_email_document`), `builtin:shared_reports` (`builtin:publish_and_pick_up_shared_file`), `builtin:local_build` (`builtin:edit_build_and_test`), and `builtin:analysis_script` (`builtin:edit_and_test_script`). |
| `builtin:mail_background` | `builtin:routine_replies` uses `builtin:reply_to_email`. |
| `builtin:office_background` | `builtin:office_documents` uses `builtin:create_and_email_document`. |
| `builtin:shared_folder_background` | `builtin:shared_reports` uses `builtin:publish_and_pick_up_shared_file`. |
| `builtin:developer_background` | `builtin:local_build` uses `builtin:edit_build_and_test` and `builtin:analysis_script` uses `builtin:edit_and_test_script`. |
| `builtin:coordination_background` | `builtin:appointments` uses `builtin:foreground_commitment`. |

The engine applies `builtin:workstation_background` as the fallback when compiling
authored scenarios. Select `profile: none` to turn off inherited profile assignments.
Use `assignment_overrides.<id>.enabled: false` to disable one assignment, or
supply the settings to change. Overrides of a workstation default can also change
individual cadence fields and per-platform workspace filenames.

The automatic mail assignments require a positive
`environment.email.background_messages_per_user_per_day`, compatible installed
clients, and internal coworkers. Report mail requires a CSV editor and a report
that matches the author's persona. The fallback shared report requires a unique
seed file tagged `background_handoff` or an explicit `shared_file` override.
Workspace loops require the developer or analyst persona and the matching tools
on the bound workstation.

## Reuse the attachment review template

| Template | Successful steps |
| --- | --- |
| `builtin:create_and_email_document` | `edit` saves the report and `send` delivers that revision. |
| `builtin:open_emailed_attachment` | `prepare`, `send`, `receive`, and `open` follow one report from creation to recipient access. |
| `builtin:review_and_return_attachment` | `draft`, `send`, `receive`, `review`, and `reply` produce a revised attachment in the same mail thread. |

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

The packaged report profiles and mail topics supply subjects, bodies, filenames,
and CSV content deterministically. Use `documents` to supply a custom report pool,
`filename` to name the saved CSV, or `subject` to change the subject line. Set
`environment.email.artifacts.mode: all` to export full background messages and
their embedded attachments, or use the selected artifact policy for specific mail.

## Author an inert attachment storyline

Use `builtin:inert_attachment_open` with `attachment_fixture: builtin:inert_training_csv`
under `story_workflows`. Bind a sender, a recipient with an installed mail client
and CSV editor, and an internal SMTP and IMAPS route. Declare a required start
window. The `send`, `receive`, and `open` steps follow the packaged plain CSV
from delivery to the editor reading the downloaded revision.

A storyline entry can anchor one plain internal `email_message` to the `open`
milestone with `after_workflow`, a positive elapsed `delay`, and
`participant: recipient`. The follow-on uses the actual recipient and workstation.
With the default missing policy, declare `open` as a required milestone. Use
`after_workflow.on_missing: skip` when an absent open is allowed.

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

| Template | Required binding | Steps and learner evidence |
| --- | --- | --- |
| `builtin:update_shared_file` | `shared_file.share` and `shared_file.file_ref`, workstation actor with write access | `update` produces a server file update. |
| `builtin:read_shared_file` | `shared_file.share` and `shared_file.file_ref`, workstation actor with read access | `read` produces a server file read. |
| `builtin:open_prepared_file` | `resource.file` with a safe CSV name and an eligible editor | `inspect` produces an endpoint file read. |
| `builtin:download_and_open_document` | `resource.system`, `resource.path` ending with `resource.file`, eligible network client and editor | `download` and `inspect` produce an HTTP file response, local file create, and read. |
| `builtin:submit_web_form` | Internal web server in `resource.system` and form path in `resource.path` | `submit` produces an HTTP POST and response. |
| `builtin:sync_local_workspace` | Git and HTTP client, `resource.system`, repo `resource.path`, `resource.workspace`, and dependency server and path | `repository` and `dependencies` produce process and HTTP activity. |
| `builtin:check_service_health` | Internal web server in `resource.system` and a modeled health `resource.path` | `check` produces an HTTP response. |
| `builtin:check_service_remotely` | Linux SSH target in `resource.system` and named `resource.service` | `diagnose` produces an SSH session and remote diagnostic process. |
| `builtin:linux_maintenance_and_health` | Debian-family Linux workstation with modeled APT and health endpoints | `refresh` and `check` produce a package command, repository request, and health response. |
| `builtin:foreground_commitment` | Workstation actor and a schedule | Reserves the actor's foreground time for 15–45 minutes. |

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

## Bind an opt-in server workflow

Enable a server template through an explicit assignment or a selected pack profile.
Interactive steps require the operator's active workstation session and work
schedule. Backups use a declared service account and a wall-clock cadence.

| Template | Required binding | Steps and learner evidence |
| --- | --- | --- |
| `builtin:check_linux_web_service` | Set `resource.system` to a Linux web server declaring SSH and `systemd`, `resource.service` to the named installed service, and `resource.path` to its HTTP health endpoint. Bind an eligible SSH operator with an installed HTTP client. | `inspect` emits SSH client and server session evidence plus server-side `systemctl status`. `health` sends an HTTP probe from the workstation and records the response. |
| `builtin:verify_file_server_backup` | Set `resource.system` to a Windows SMB client server or a Linux server with `smbclient`. Set `resource.service_account` to a declared service identity, `resource.backup_source` to `{share, file_ref}` on a file server, and `resource.archive_share` to an SMB share on a third host. Grant the account source read access and archive write and read access. | `copy` reads the seeded file and writes the archive. `verify` reads the archived object and checks the committed identity, revision, and size. Server eCAR links the archive write and read. |
| `builtin:check_database_replication` | Set `resource.system` to the PostgreSQL primary, `resource.peer_system` to a distinct PostgreSQL replica, and `resource.service: postgresql`. Bind a sysadmin or database administrator with installed `psql`. | `primary` queries `pg_stat_replication` and `replica` queries `pg_stat_wal_receiver`. Match the process to its TCP/5432 flow on each peer. |
| `builtin:check_mail_queue_and_delivery` | Set `resource.system` to a Linux Postfix server with SSH and SMTP and a matching `environment.email` server. Bind an eligible SSH operator with a supported mail client and a mailbox on that server. Set `resource.probe_recipient` to a distinct enabled internal mailbox. | `queue` runs `postqueue -p` over SSH. `delivery` sends an internal probe. Trace the Message-ID and queue ID to Postfix delivery status. |
| `builtin:check_ad_replication` | Set `resource.system` and `resource.peer_system` to distinct Windows DCs declaring `rpc` or `drsuapi`. Set `resource.rpc_port` to the modeled DRS port from 49152 to 65535. Bind a delegated directory operator or domain or enterprise admin on a workstation with explicitly deployed `repadmin_rsat`. | `controller` and `peer` each run `repadmin /showrepl`. Link the process to TCP/135 and the configured DRS port on that controller. |

For example, bind the Linux web service check to a specific operator and schedule.

```yaml
baseline_activity:
  workflows:
    assignments:
      portal_check:
        template: builtin:check_linux_web_service
        authors: {users: [admin]}
        resource: {system: WEB-01, service: nginx, path: /health}
        cadence: {local_time: "09:15", spread_minutes: 20}
```

The PostgreSQL and AD milestones confirm diagnostic commands and completed
transport. An ineligible recurring assignment is skipped and an ineligible
required assignment fails validation. See `tests/fixtures/scenarios/server-workflows.yaml`
in a source checkout for a runnable scenario with all five bindings and milestones.

## Validate the consuming scenario

Validate the edited layer with `eforge validate-config --json` or
`eforge pack validate <exact-pack-ref> --json` as applicable. Validate a consuming scenario
with `eforge validate <scenario> --json` using the same named context or project selection.
Check the resolved assignment, eligible actors and assets, and required milestone deadlines.

For exact fields and examples, see the scenario and pack references that ship with EvidenceForge.
