"""Check exclusive foreground capacity for resolved required workflow deadlines."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from heapq import heappop, heappush
from typing import TYPE_CHECKING

from evidenceforge.generation.workflow_calendar import FOREGROUND_TICK, work_interval
from evidenceforge.models.workflows import (
    EditDocumentStep,
    MailConversationStep,
    OpenDocumentStep,
    PublishSharedFileStep,
    ReadSharedFileStep,
    ReceiveDocumentStep,
    RoutineActivityStep,
    WorkspaceLoopStep,
)
from evidenceforge.utils.time import ensure_utc

if TYPE_CHECKING:
    from evidenceforge.models.scenario import Scenario, User
    from evidenceforge.models.workflows import WorkflowRequirement, WorkflowTemplate


@dataclass(frozen=True, slots=True)
class ForegroundRequirement:
    """Cumulative foreground effort promised by one authored deadline."""

    assignment: str
    path: str
    release: datetime
    deadline: datetime
    minimum: timedelta
    maximum: timedelta


def foreground_requirements(
    key: str,
    path: str,
    start: datetime,
    end: datetime,
    required: WorkflowRequirement,
    template: WorkflowTemplate,
    *,
    after_handoff: bool = False,
) -> list[ForegroundRequirement]:
    """Extract bounds on actor effort. Mail transport occupies the route."""

    start = max(start, ensure_utc(required.start_at))
    start_deadline = min(end, ensure_utc(required.start_by) + FOREGROUND_TICK)
    bounds: dict[str, tuple[timedelta, timedelta]] = {}

    def visit(node: str, low: timedelta, high: timedelta, reviewing: bool = False) -> None:
        step = template.steps[node]
        if isinstance(step, MailConversationStep):
            return  # Alternating mail turns are bounded on each participant's calendar.
        if isinstance(step, ReceiveDocumentStep):
            if after_handoff:
                for next_step in (step.on_received, step.on_unavailable):
                    if next_step is not None:
                        visit(next_step, timedelta(), timedelta(), reviewing=True)
            return
        if isinstance(step, ReadSharedFileStep):
            if after_handoff or (node == template.start and len(template.steps) == 1):
                bounds[node] = FOREGROUND_TICK, FOREGROUND_TICK
            return
        if isinstance(step, WorkspaceLoopStep):
            minimum = step.iterations[0] * step.effort_seconds[0]
            maximum = step.iterations[1] * step.effort_seconds[1]
            success = None
        elif isinstance(step, RoutineActivityStep):
            minimum, maximum = step.effort_seconds
            success = step.on_completed
        elif isinstance(step, EditDocumentStep):
            minimum, maximum = step.effort_seconds
            success = step.on_saved
        elif isinstance(step, OpenDocumentStep):
            minimum = maximum = FOREGROUND_TICK.total_seconds()
            success = step.on_opened
        elif isinstance(step, PublishSharedFileStep):
            minimum = maximum = FOREGROUND_TICK.total_seconds()
            success = step.on_published
        else:
            minimum = maximum = step.think_seconds
            success = step.on_delivered
        low_end = low + timedelta(seconds=minimum)
        high_end = high + timedelta(seconds=maximum)
        if reviewing == after_handoff:
            old_low, old_high = bounds.get(node, (low_end, high_end))
            bounds[node] = min(low_end, old_low), max(high_end, old_high)
        if success is not None:
            visit(success, low_end, high_end, reviewing)
        unavailable = getattr(step, "on_unavailable", None)
        if unavailable is not None:
            visit(unavailable, low, high_end, reviewing)

    visit(template.start, timedelta(), timedelta())
    demands: list[ForegroundRequirement] = []
    if not after_handoff:
        demands.append(
            ForegroundRequirement(
                key,
                f"{path}.required.start_by",
                start,
                start_deadline,
                FOREGROUND_TICK,
                FOREGROUND_TICK,
            )
        )
    for step, bound in required.milestones.items():
        if step not in bounds:
            continue
        low, high = bounds[step]
        deadline = min(ensure_utc(bound), end) if bound is not None else end
        demands.append(
            ForegroundRequirement(
                key, f"{path}.required.milestones.{step}", start, deadline, low, high
            )
        )
    return demands


def _first_missed_deadline(
    scenario: Scenario,
    actor: User,
    commitments: list[tuple[datetime, datetime]],
    requirements: list[ForegroundRequirement],
    *,
    optimistic: bool,
) -> ForegroundRequirement | None:
    """Run earliest-deadline-first over independent preemptible demand.

    Cumulative requirements on one occurrence reuse work completed for its
    earlier deadlines. Ignoring precedence and session setup relaxes the
    lower-bound problem, so failing even that model proves contention.
    """

    by_assignment: dict[str, list[ForegroundRequirement]] = defaultdict(list)
    for requirement in requirements:
        by_assignment[requirement.assignment].append(requirement)
    jobs: list[tuple[datetime, int, ForegroundRequirement, timedelta]] = []
    for cohort in by_assignment.values():
        consumed = timedelta()
        for requirement in sorted(cohort, key=lambda item: (item.deadline, item.path)):
            total = requirement.minimum if optimistic else requirement.maximum
            if total > consumed:
                jobs.append((requirement.release, len(jobs), requirement, total - consumed))
                consumed = total
    if not jobs:
        return None
    jobs.sort()
    horizon = max(item.deadline for item in requirements)
    at = jobs[0][0]
    pending: list[tuple[datetime, int, ForegroundRequirement, timedelta]] = []
    cursor = 0
    while cursor < len(jobs) or pending:
        while cursor < len(jobs) and jobs[cursor][0] <= at:
            _, ordinal, requirement, amount = jobs[cursor]
            heappush(pending, (requirement.deadline, ordinal, requirement, amount))
            cursor += 1
        next_release = jobs[cursor][0] if cursor < len(jobs) else horizon
        if not pending:
            at = next_release
            continue
        deadline, ordinal, requirement, amount = heappop(pending)
        if at >= deadline:
            return requirement
        available, boundary = work_interval(
            scenario, actor, at, min(deadline, next_release), commitments
        )
        worked = min(amount, boundary - at) if available else timedelta()
        if worked == amount:
            at += worked
        else:
            at = boundary
            heappush(pending, (deadline, ordinal, requirement, amount - worked))
    return None


def foreground_contention_findings(
    scenario: Scenario,
    actor: User,
    commitments: list[tuple[datetime, datetime]],
    requirements: list[ForegroundRequirement],
) -> list[tuple[str, str, str]]:
    """Identify only pressure introduced by sharing foreground availability."""

    assignments = {requirement.assignment for requirement in requirements}
    if len(assignments) < 2:
        return []
    for optimistic, severity in ((True, "error"), (False, "warning")):
        feasible_alone = {
            key
            for key in sorted(assignments)
            if _first_missed_deadline(
                scenario,
                actor,
                commitments,
                [item for item in requirements if item.assignment == key],
                optimistic=optimistic,
            )
            is None
        }
        if len(feasible_alone) < 2:
            continue
        contested = [item for item in requirements if item.assignment in feasible_alone]
        missed = _first_missed_deadline(
            scenario, actor, commitments, contested, optimistic=optimistic
        )
        if missed is None:
            continue
        names = sorted(
            {
                item.assignment
                for item in contested
                if item.release < missed.deadline and item.deadline > missed.release
            }
        )
        timing = (
            "Even minimum foreground effort exceeds the available time"
            if optimistic
            else "Longer foreground effort could miss a required deadline"
        )
        return [
            (
                severity,
                missed.path,
                f"{timing} for {actor.username} across required workflows {', '.join(names)}.",
            )
        ]
    return []
