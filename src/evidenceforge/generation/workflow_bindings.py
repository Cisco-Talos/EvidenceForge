"""Resolve portable workflow inputs against the modeled organization."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from evidenceforge.models.workflows import (
    EditDocumentStep,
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


def workflow_recipients(
    scenario: Scenario, assignment: WorkflowAssignment, author: User
) -> list[User]:
    """Resolve internal recipients and favor stable work relationships."""

    email = scenario.environment.email
    if email is None:
        return []
    domains = set(email.accepted_domains)
    return [
        user
        for user in workflow_audience(scenario, assignment.recipients)
        if user.username != author.username and user.email.lower().rpartition("@")[2] in domains
    ]


def workflow_participants(
    scenario: Scenario,
    assignment: WorkflowAssignment,
    registry: DeploymentContentRegistry,
) -> list[WorkflowParticipant]:
    """Resolve actual installed Windows applications for the pilot operations."""

    email = scenario.environment.email
    if email is None:
        return []
    hosts = {system.hostname: system for system in scenario.environment.systems}
    assigned = {
        system.assigned_user: system
        for system in reversed(scenario.environment.systems)
        if system.assigned_user
    }
    if not any(server.system in hosts and hosts[server.system].ip for server in email.mail_servers):
        return []
    result: list[WorkflowParticipant] = []
    for user in workflow_audience(scenario, assignment.authors):
        system = hosts.get(user.primary_system or "") or assigned.get(user.username)
        if system is None or user.email.lower().rpartition("@")[2] not in email.accepted_domains:
            continue
        profile = registry.user_profile_for(system.hostname, user.username, "windows")
        if profile is None or not workflow_recipients(scenario, assignment, user):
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
            result.append(WorkflowParticipant(user, system, editor_image, outlook_image))
    return result


def workflow_minimum_duration(template: WorkflowTemplate) -> dict[str, int]:
    """Compute the optimistic lower bound to each reachable successful step."""

    elapsed: dict[str, int] = {}

    def visit(key: str, offset: int) -> None:
        step = template.steps[key]
        if isinstance(step, EditDocumentStep):
            finish = offset + step.effort_seconds[0]
            success = step.on_saved
        else:
            finish = offset + step.think_seconds
            success = step.on_delivered
        elapsed[key] = min(elapsed.get(key, finish), finish)
        if success is not None:
            visit(success, finish)
        # An unavailable predecessor may take its fallback immediately.
        if step.on_unavailable is not None:
            visit(step.on_unavailable, offset)

    visit(template.start, 0)
    return elapsed


def _work_finishes(
    start: datetime, seconds: float, interruptions: list[tuple[datetime, datetime]]
) -> datetime:
    """Apply known foreground commitments to a lower bound on active work."""

    for beginning, end in sorted(interruptions):
        if end <= start:
            continue
        available = max(0, (beginning - start).total_seconds())
        if beginning > start and seconds < available:
            break
        seconds -= min(seconds, available)
        start = end
    return start + timedelta(seconds=seconds)


def workflow_validation_findings(
    scenario: Scenario,
    plan: WorkflowPlan,
    registry: DeploymentContentRegistry,
) -> list[tuple[str, str, str]]:
    """Check feasibility for required starts and only declared story milestones."""

    start, end = resolve_time_window(scenario.time_window)
    findings: list[tuple[str, str, str]] = []
    for key, assignment in plan.assignments.items():
        path = f"baseline_activity.workflows.assignments.{key}"
        required = assignment.required
        candidates = workflow_participants(scenario, assignment, registry)
        if not candidates:
            findings.append(
                (
                    "error" if required else "info",
                    path,
                    "No eligible Windows author with Excel, Outlook, and an internal mail recipient.",
                )
            )
        if required is None:
            continue
        earliest = max(start, ensure_utc(required.start_at))
        # Required occurrences pick the first exact eligible author.
        interruptions = [
            (ensure_utc(item.start), ensure_utc(item.end))
            for item in plan.interruptions
            if candidates and item.user == candidates[0].user.username
        ]
        earliest = _work_finishes(earliest, 0, interruptions)
        if earliest >= end or earliest > ensure_utc(required.start_by):
            findings.append(
                (
                    "error",
                    f"{path}.required.start_by",
                    "Required start cannot fit in the scenario window.",
                )
            )
        bounds = workflow_minimum_duration(plan.definitions[assignment.template])
        for step, deadline in required.milestones.items():
            milestone_path = f"{path}.required.milestones.{step}"
            if step not in bounds:
                findings.append(
                    ("error", milestone_path, "Required milestone is not a step in this workflow.")
                )
                continue
            first_possible = _work_finishes(earliest, bounds[step], interruptions)
            if first_possible >= end or (
                deadline is not None and first_possible > ensure_utc(deadline)
            ):
                findings.append(
                    (
                        "error",
                        milestone_path,
                        "Required workflow milestone cannot complete by its deadline within the scenario window.",
                    )
                )
    return findings
