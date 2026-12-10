"""Resolve portable workflow inputs against the modeled organization."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from evidenceforge.generation.actions.email import (
    internal_mailbox_ips,
    internal_smtp_delivery_bounds,
    mailbox_server_for_address,
)
from evidenceforge.generation.activity.helpers import _get_os_category
from evidenceforge.generation.workflow_calendar import (
    after_working_delay,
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
    ATTACHMENT_ACCESS_SECONDS,
    DEFAULT_RESPONSE_DELAY_SECONDS,
    EditDocumentStep,
    OpenDocumentStep,
    ReceiveDocumentStep,
    SendDocumentStep,
    WorkflowAssignment,
    WorkflowAudience,
    WorkflowPlan,
    WorkflowTemplate,
)
from evidenceforge.utils.time import ensure_utc, parse_duration, resolve_time_window

if TYPE_CHECKING:
    from evidenceforge.generation.deployment_registry import DeploymentContentRegistry
    from evidenceforge.models.scenario import Scenario, System, User, WorkflowMilestoneAnchor


@dataclass(frozen=True, slots=True)
class WorkflowActor:
    """A user, workstation, and exact installed applications."""

    user: User
    system: System
    editor: str
    mail_client: str
    platform: str


@dataclass(frozen=True, slots=True)
class WorkflowParticipant(WorkflowActor):
    """An initiating actor and the available recipients."""

    recipients: tuple[User, ...]
    reviewers: tuple[WorkflowActor, ...]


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
    *,
    handoff: bool = False,
) -> list[WorkflowParticipant]:
    """Resolve installed applications for participating desktop users."""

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

    def resolve(user: User) -> WorkflowActor | None:
        system = hosts.get(user.primary_system or "") or assigned.get(user.username)
        if system is None or user.email.lower() not in mailboxes:
            return None
        platform = _get_os_category(system.os)
        if platform not in {"windows", "macos"}:
            return None
        profile = registry.user_profile_for(system.hostname, user.username, platform)
        if profile is None:
            return None
        editor = registry.user_application_assignment_for_application(profile.profile_id, "excel")
        outlook = registry.user_application_assignment_for_application(
            profile.profile_id, "outlook"
        )
        if editor is None or outlook is None:
            return None
        editor_image = registry.application_executable_for_assignment(editor)
        outlook_image = registry.application_executable_for_assignment(outlook)
        if editor_image and outlook_image:
            return WorkflowActor(user, system, editor_image, outlook_image, platform)
        return None

    email = scenario.environment.email
    imap_servers = (
        {
            server.name
            for server in email.mail_servers
            if server.system in hosts and "imaps" in (hosts[server.system].services or [])
        }
        if handoff and email is not None
        else set()
    )
    reviewers = tuple(
        actor
        for user in recipients
        if imap_servers
        and mailbox_server_for_address(scenario.environment, user.email.lower()) in imap_servers
        and (actor := resolve(user))
    )
    result: list[WorkflowParticipant] = []
    for user in workflow_audience(scenario, assignment.authors):
        actor = resolve(user)
        if actor is None:
            continue
        eligible_reviewers = tuple(row for row in reviewers if row.user.username != user.username)
        audience = tuple(row.user for row in eligible_reviewers) if handoff else recipients
        audience = tuple(recipient for recipient in audience if recipient.username != user.username)
        if audience:
            result.append(
                WorkflowParticipant(
                    user,
                    actor.system,
                    actor.editor,
                    actor.mail_client,
                    actor.platform,
                    audience,
                    eligible_reviewers,
                )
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
    reviewer: User | None = None,
    response_delay: float = 0.0,
    reviewer_commitments: list[tuple[datetime, datetime]] | None = None,
) -> dict[str, datetime]:
    """Estimate successful outcomes over the bounded DAG."""

    completions: dict[str, datetime] = {}

    def visit(
        key: str, at: datetime, actor: User, calendar: list[tuple[datetime, datetime]]
    ) -> None:
        step = template.steps[key]
        if isinstance(step, EditDocumentStep):
            effort = step.effort_seconds[pessimistic]
            finish = _estimate_step_finish(scenario, actor, at, horizon, calendar, effort)
            success = step.on_saved
        elif isinstance(step, SendDocumentStep):
            finish = _estimate_step_finish(
                scenario, actor, at, horizon, calendar, step.think_seconds, transport
            )
            success = step.on_delivered
        elif isinstance(step, OpenDocumentStep):
            finish = _estimate_step_finish(scenario, actor, at, horizon, calendar, 0)
            success = step.on_opened
        else:
            assert reviewer is not None
            actor = reviewer
            calendar = reviewer_commitments or []
            ready = after_working_delay(scenario, actor, at, horizon, calendar, response_delay)
            finish = _estimate_step_finish(
                scenario, actor, ready, horizon, calendar, ATTACHMENT_ACCESS_SECONDS
            )
            success = step.on_received
        if pessimistic:
            completions[key] = max(completions.get(key, finish), finish)
        else:
            completions[key] = min(completions.get(key, finish), finish)
        if success is not None:
            visit(success, min(horizon, finish + timedelta(microseconds=1)), actor, calendar)
        if step.on_unavailable is not None:
            unavailable = finish if pessimistic or isinstance(step, ReceiveDocumentStep) else at
            visit(step.on_unavailable, unavailable, actor, calendar)

    visit(template.start, start, author, commitments)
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
    triggers: dict[str, list[tuple[str, WorkflowMilestoneAnchor]]] = defaultdict(list)
    for index, entry in enumerate(scenario.workflow_follow_ons):
        anchor = entry.after_workflow
        path = f"workflow_follow_ons.{index}"
        assignment = plan.assignments.get(anchor.assignment)
        if anchor.assignment not in scenario.story_workflows or assignment is None:
            findings.append(
                (
                    "error",
                    f"{path}.after_workflow.assignment",
                    "Follow-on must reference an explicit story workflow assignment.",
                )
            )
            continue
        template = plan.definitions[assignment.template]
        if not isinstance(template.steps.get(anchor.milestone), OpenDocumentStep):
            findings.append(
                (
                    "error",
                    f"{path}.after_workflow.milestone",
                    "Follow-on must reference a document-open step.",
                )
            )
            continue
        if anchor.on_missing == "fail" and (
            assignment.required is None or anchor.milestone not in assignment.required.milestones
        ):
            findings.append(
                (
                    "error",
                    f"{path}.after_workflow.milestone",
                    "Declare the open as a required milestone or set on_missing to skip.",
                )
            )
            continue
        recipient = entry.events[0].to[0]
        aliases = (
            {group.address.lower() for group in scenario.environment.email.distribution_groups}
            if scenario.environment.email is not None
            else set()
        )
        if recipient not in mailboxes or recipient in aliases:
            findings.append(
                ("error", f"{path}.events.0.to", "Follow-on needs one internal recipient mailbox.")
            )
        triggers[anchor.assignment].append((path, anchor))
    for key, assignment in plan.assignments.items():
        path = (
            f"story_workflows.{key}"
            if key in scenario.story_workflows
            else f"baseline_activity.workflows.assignments.{key}"
        )
        required = assignment.required
        template = plan.definitions[assignment.template]
        candidates = workflow_participants(
            scenario, assignment, registry, mailboxes, handoff=template.hands_off()
        )
        if not candidates:
            findings.append(
                (
                    "error" if required else "info",
                    path,
                    (
                        "No eligible sender and reviewer with Excel, Outlook, and an internal "
                        "route to an IMAPS mailbox."
                        if template.hands_off()
                        else "No eligible author with Excel, Outlook, and an internal mail route."
                    ),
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
            platform_name = "Windows" if candidates[0].platform == "windows" else "macOS"
            findings.append(
                (
                    "warning",
                    f"{path}.required.start_by",
                    "The terminal pass can only reuse an existing interactive session. "
                    f"This required start depends on an earlier {platform_name} logon.",
                )
            )
        actors[author.username] = author
        foreground[author.username].extend(
            foreground_requirements(key, path, earliest, end, required, template)
        )
        if not required.milestones and key not in triggers:
            continue
        reviewers = {row.user.email.lower(): row.user for row in candidates[0].reviewers}
        bounds: list[dict[str, datetime]] = []
        delay = assignment.response_delay_seconds or DEFAULT_RESPONSE_DELAY_SECONDS
        for pessimistic in (False, True):
            by_step: dict[str, datetime] = {}
            for recipient in candidates[0].recipients:
                address = recipient.email.lower()
                transport = internal_smtp_delivery_bounds(
                    mailboxes[author.email.lower()], mailboxes[address]
                )
                reviewer = reviewers.get(address)
                estimated = _milestone_times(
                    scenario,
                    template,
                    author,
                    max(earliest, ensure_utc(required.start_by)) if pessimistic else earliest,
                    end,
                    commitments,
                    transport[pessimistic],
                    pessimistic=pessimistic,
                    reviewer=reviewer,
                    response_delay=delay[pessimistic],
                    reviewer_commitments=authored_commitments(plan, reviewer.username)
                    if reviewer is not None
                    else None,
                )
                choose = max if pessimistic else min
                for step, when in estimated.items():
                    by_step[step] = choose(by_step.get(step, when), when)
            bounds.append(by_step)
        lower, upper = bounds
        for follow_path, anchor in triggers.get(key, []):
            first_open = lower.get(anchor.milestone, end)
            conditional = anchor.on_missing == "skip"
            if conditional and first_open >= end:
                continue
            delay = parse_duration(anchor.delay)
            earliest_follow_on = first_open + delay
            latest_follow_on = upper.get(anchor.milestone, end) + delay
            if earliest_follow_on >= end:
                findings.append(
                    (
                        "warning" if conditional else "error",
                        f"{follow_path}.after_workflow.delay",
                        "The follow-on cannot start before the scenario ends if it is triggered.",
                    )
                )
            elif latest_follow_on >= end:
                findings.append(
                    (
                        "warning",
                        f"{follow_path}.after_workflow.delay",
                        "A later open can move the follow-on beyond the scenario window.",
                    )
                )
        if len(reviewers) == 1:
            reviewer = next(iter(reviewers.values()))
            released = min(
                (
                    when
                    for step, when in lower.items()
                    if isinstance(template.steps[step], ReceiveDocumentStep)
                ),
                default=end,
            )
            if released < end:
                actors[reviewer.username] = reviewer
                foreground[reviewer.username].extend(
                    foreground_requirements(
                        key, path, released, end, required, template, after_handoff=True
                    )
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
                        "Required workflow milestone is feasible but longer work, mail delivery, or recipient delay may miss its deadline.",
                    )
                )
    for username, deadlines in sorted(foreground.items()):
        findings.extend(
            foreground_contention_findings(
                scenario, actors[username], authored_commitments(plan, username), deadlines
            )
        )
    return findings
