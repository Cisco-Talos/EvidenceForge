# Workflow platform qualification

The branch-local [catalog worklog](2026-12-11-workflow-catalog-expansion.md)
records the first qualification of 45 role assignments. This pass exercises
the same stock template catalog on each modeled workstation platform with the
[platform fixture](../../tests/fixtures/scenarios/workflow-platform.yaml).
The tests use modeled clients and services, existing action owners, and
existing learner-visible outputs. The generic workflow evaluator is unchanged.

## Qualification matrix

| Workflow family | Windows workstation | Linux workstation | macOS 27 arm64 workstation |
| --- | --- | --- | --- |
| Plain reply, conversation, send document, review and return, open emailed document, inert attachment open | Outlook, with Excel for CSV work | Thunderbird, with VS Code for CSV work | Outlook, with Excel for CSV work |
| Local edit, build, and test | VS Code, .NET, C# | Vim, Make, C | VS Code, Make, C |
| Edit and test a script | VS Code, Windows PowerShell | Vim, pytest | VS Code, pytest |
| Prepared CSV open, download and open, web form, HTTP health check, repo and dependency sync, foreground commitment | Qualified installed applications | Qualified installed applications | Qualified installed applications |
| SMB update, read, and exact-version handoff | Native SMB | CIFS mount or direct smbclient | Modeled SMB mount |
| SSH service check | Linux SSH target | Linux SSH target | Linux SSH target |
| APT metadata refresh and health check | Linux-only action | Qualified on Ubuntu with the Debian-family APT binding | Linux-only action |

The whole-catalog scenarios passed with 18 required workflows and 10,666
records on Windows, 19 workflows and 14,729 records on Linux, and 18 workflows
and 12,161 records on macOS. Each had zero failed workflow requirements and
passed the deterministic acceptance gates. The role notes still apply to
scenario-specific application deployment, actor schedules, and collection.

The SMB engine qualifies Windows and Samba share servers. macOS clients require
an applicable mounted mapping, and macOS is unavailable as a modeled SMB
server. This remote diagnostic specifically runs a systemd check on Linux.
A Windows or macOS service target would need a different diagnostic binding.
The Windows script variant uses PowerShell. The catalog does not qualify a
Windows Python/pytest tool binding.

## Changes discovered during qualification

Workflow mail now uses the exact interactive session admitted by the scheduler.
A busy or temporarily unavailable client defers a submission only when the
existing mail owner returned before committing it. That addressed Linux
Thunderbird contention in the full catalog. Shared-file eligibility resolves the
actual mapping credential for ACL checks, and Mac commands use source-native
paths and argument rendering. The Mac workspace uses the modeled desktop
editor so subsequent Make or pytest commands can use the terminal. Routine and
required assignments use authored session events in chronological order.

The [qualification tests](../../tests/unit/test_workflow_platforms.py) also
cover all six mixed-platform mail directions, each workstation platform
against Windows Server SMB, and direct Linux `smbclient`. They check the
same published file identity and version in server eCAR records. The macOS
script check uses the native Endpoint Security exec arguments alongside the
eCAR process transition. The existing 45-assignment catalog and exact
checkpoint recovery tests also passed.

Closing checks passed 248 routine tests and 13 platform integration cases,
along with four catalog and four checkpoint regressions. The configuration
validator reported zero findings, and the wheel contains the exact updated
workflow bindings and installed authoring reference.

## Required HTTP evidence coverage

Required form and health-response milestones now check the union of collection
windows on the target web server and at Zeek sensors on the HTTP path. No possible
coverage produces an error. Timing gaps or probabilistic loss produce a warning
when some coverage is possible. Workflow evaluation still uses the shared
completion contract.

The validation matrix covers both actions, disabled and lossy sources, off-path
sensors, early and late collection windows, and adjacent windows across sources.
The CLI rejected the endpoint-only reproduction and accepted it with server web
access collection enabled. The existing shared-file window tests also passed.

The first draft-PR CI run caught compatibility gaps outside the focused workflow
suite. Config overlays now use the common validation exception handler, and mail
network requests preserve their established IDs when an attachment version is
absent. The ordering fixture isolates the authored event queue, and the typed
config census and skill reference account for the workflow catalog.

The broader slow suite caught two workflow integration issues. Continuous
workflow draws now use the shared timing sampler with the existing scoped
streams, preserving seeded schedules and later draws. The eCAR parser decodes
string wire properties into numeric content versions so frozen scenario schemas
validate new SMB records. The bundled Cedar example passed after this change,
including empty ground-truth reconciliation failures.
