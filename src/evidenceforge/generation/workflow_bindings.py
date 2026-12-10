"""Resolve portable workflow inputs against the modeled organization."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from evidenceforge.generation.actions.email import (
    internal_mailbox_ips,
    internal_smtp_delivery_bounds,
)
from evidenceforge.generation.workflow_calendar import (
    authored_commitments,
    work_interval,
    workflow_pass_start,
)
from evidenceforge.generation.workflow_contention import (
    ForegroundRequirement,
    foreground_contention_findings,
    foreground_requirements,
)
from evidenceforge.models.workflows import (
    EditDocumentStep,
    SendDocumentStep,
    WorkflowAssignment,
    WorkflowAudience,
    WorkflowPlan,
    WorkflowTemplate,
)
from evidenceforge.utils.time import ensure_utc, resolve_time_window

if TYPE_CHECKING:
    from evidenceforge.generation.deployment_registry import DeploymentContentRegistry
    from evidenceforge.models.scenario import Scenario, System, User


@dataclass(frozen=True, slots=True)
class WorkflowParticipant:
    """One qualified Windows participant and its exact installed applications."""

    user: User
    system: System
    editor: str
    mail_client: str
    recipients: tuple[User, ...]


def workflow_audience(scenario: Scenario, audience: WorkflowAudience) -> list[User]:
    """Apply user, group, and persona selectors to enabled users."""

    return [
        user
        for user in sorted(scenario.environment.users, key=lambda item: item.username)
        if user.enabled
        and (not audience.users or user.username in audience.users)
        and (not audience.groups or set(audience.groups).intersection(user.groups))
        and (not audience.personas or user.persona in audience.personas)
    ]


def workflow_participants(
    scenario: Scenario,
    assignment: WorkflowAssignment,
    registry: DeploymentContentRegistry,
    mailboxes: dict[str, str],
) -> list[WorkflowParticipant]:
    """Resolve actual installed Windows applications for the pilot operations."""

    recipients = tuple(
        user
        for user in workflow_audience(scenario, assignment.recipients)
        if user.email.lower() in mailboxes
    )
    if not recipients:
        return []
    hosts = {system.hostname: system for system in scenario.environment.systems}
    assigned = {
        system.assigned_user: system
        for system in reversed(scenario.environment.systems)
        if system.assigned_user
    }
    result: list[WorkflowParticipant] = []
    for user in workflow_audience(scenario, assignment.authors):
        system = hosts.get(user.primary_system or "") or assigned.get(user.username)
        if (
            system is None
            or user.email.lower() not in mailboxes
            or len(recipients) == 1
            and recipients[0].username == user.username
        ):
            continue
        profile = registry.user_profile_for(system.hostname, user.username, "windows")
        if profile is None:
            continue
        editor = registry.user_application_assignment_for_application(profile.profile_id, "excel")
        outlook = registry.user_application_assignment_for_application(
            profile.profile_id, "outlook"
        )
        if editor is None or outlook is None:
            continue
        editor_image = registry.application_executable_for_assignment(editor)
        outlook_image = registry.application_executable_for_assignment(outlook)
        if editor_image and outlook_image:
            result.append(
                WorkflowParticipant(user, system, editor_image, outlook_image, recipients)
            )
    return result


def _estimate_step_finish(
    scenario: Scenario,
    user: User,
    at: datetime,
    horizon: datetime,
    commitments: list[tuple[datetime, datetime]],
    effort: float,
    transport: float = 0,
) -> datetime:
    """Consume human effort and reserve one contiguous SMTP delivery interval."""

    origin, _ = resolve_time_window(scenario.time_window)
    while at < horizon:
        available, boundary = work_interval(scenario, user, at, horizon, commitments)
        if transport:
            hour_end = workflow_pass_start(origin, at) + timedelta(hours=1)
            boundary = min(boundary, hour_end)
        else:
            hour_end = horizon
        if available:
            worked = min(effort, (boundary - at).total_seconds())
            finish = at + timedelta(seconds=worked)
            candidate = finish + timedelta(seconds=transport)
            if worked == effort and finish < boundary and candidate < min(horizon, hour_end):
                return candidate
            effort -= worked
        at = boundary
    return horizon


def _milestone_times(
    scenario: Scenario,
    template: WorkflowTemplate,
    author: User,
    start: datetime,
    horizon: datetime,
    commitments: list[tuple[datetime, datetime]],
    transport: float,
    *,
    pessimistic: bool,
) -> dict[str, datetime]:
    """Estimate successful outcomes over the bounded DAG."""

    completions: dict[str, datetime] = {}

    def visit(key: str, at: datetime) -> None:
        step = template.steps[key]
        if isinstance(step, EditDocumentStep):
            effort = step.effort_seconds[pessimistic]
            finish = _estimate_step_finish(scenario, author, at, horizon, commitments, effort)
            success = step.on_saved
        else:
            assert isinstance(step, SendDocumentStep)
            finish = _estimate_step_finish(
                scenario, author, at, horizon, commitments, step.think_seconds, transport
            )
            success = step.on_delivered
        if pessimistic:
            completions[key] = max(completions.get(key, finish), finish)
        else:
            completions[key] = min(completions.get(key, finish), finish)
        if success is not None:
            visit(success, min(horizon, finish + timedelta(microseconds=1)))
        if step.on_unavailable is not None:
            visit(step.on_unavailable, finish if pessimistic else at)

    visit(template.start, start)
    return completions


def workflow_validation_findings(
    scenario: Scenario,
    plan: WorkflowPlan,
    registry: DeploymentContentRegistry,
) -> list[tuple[str, str, str]]:
    """Check required starts and declared story milestones against the shared model."""

    start, end = resolve_time_window(scenario.time_window)
    findings: list[tuple[str, str, str]] = []
    final_pass = workflow_pass_start(start, end - timedelta(microseconds=1))
    mailboxes = internal_mailbox_ips(scenario.environment)
    actors: dict[str, User] = {}
    foreground: dict[str, list[ForegroundRequirement]] = defaultdict(list)
    for key, assignment in plan.assignments.items():
        path = f"baseline_activity.workflows.assignments.{key}"
        required = assignment.required
        candidates = workflow_participants(scenario, assignment, registry, mailboxes)
        if not candidates:
            findings.append(
                (
                    "error" if required else "info",
                    path,
                    "No eligible Windows author with Excel, Outlook, and an internal mail route.",
                )
            )
        if required is None or not candidates:
            continue
        author = candidates[0].user
        commitments = authored_commitments(plan, author.username)
        earliest = _estimate_step_finish(
            scenario,
            author,
            max(start, ensure_utc(required.start_at)),
            min(end, ensure_utc(required.start_by) + timedelta(microseconds=1)),
            commitments,
            0,
        )
        if earliest >= end or earliest > ensure_utc(required.start_by):
            findings.append(
                (
                    "error",
                    f"{path}.required.start_by",
                    "Required start falls outside the author's available work in its start window.",
                )
            )
        elif earliest >= final_pass:
            findings.append(
                (
                    "warning",
                    f"{path}.required.start_by",
                    "The terminal pass can only reuse an existing interactive session. "
                    "This required start depends on an earlier Windows logon.",
                )
            )
        template = plan.definitions[assignment.template]
        actors[author.username] = author
        foreground[author.username].extend(
            foreground_requirements(key, path, earliest, end, required, template)
        )
        if not required.milestones:
            continue
        routes = [
            internal_smtp_delivery_bounds(mailboxes[author.email.lower()], mailbox_ip)
            for mailbox_ip in {
                mailboxes[recipient.email.lower()]
                for recipient in candidates[0].recipients
                if recipient.username != author.username
            }
        ]
        lower = _milestone_times(
            scenario,
            template,
            author,
            earliest,
            end,
            commitments,
            min(a for a, _ in routes),
            pessimistic=False,
        )
        upper = _milestone_times(
            scenario,
            template,
            author,
            max(earliest, ensure_utc(required.start_by)),
            end,
            commitments,
            max(b for _, b in routes),
            pessimistic=True,
        )
        for step, deadline in required.milestones.items():
            milestone_path = f"{path}.required.milestones.{step}"
            if step not in lower:
                findings.append(
                    ("error", milestone_path, "Required milestone is not a step in this workflow.")
                )
                continue
            if lower[step] >= end or (deadline is not None and lower[step] > deadline):
                findings.append(
                    (
                        "error",
                        milestone_path,
                        "Required workflow milestone cannot complete by its deadline within available work and mail time.",
                    )
                )
            elif upper[step] >= end or (deadline is not None and upper[step] > deadline):
                findings.append(
                    (
                        "warning",
                        milestone_path,
                        "Required workflow milestone is feasible but longer work or mail delivery may miss its deadline.",
                    )
                )
    for username, deadlines in sorted(foreground.items()):
        findings.extend(
            foreground_contention_findings(
                scenario, actors[username], authored_commitments(plan, username), deadlines
            )
        )
    return findings
