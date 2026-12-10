"""Compare authored workflow requirements with the sealed execution lifecycle."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from evidenceforge.utils.time import resolve_time_window

if TYPE_CHECKING:
    from evidenceforge.models.scenario import Scenario
    from evidenceforge.models.workflows import WorkflowLifecycle, WorkflowPlan


def evaluate_workflow_completion(
    scenario: Scenario, plan: WorkflowPlan, lifecycle: WorkflowLifecycle | None
) -> dict[str, Any]:
    """Score required starts and milestones independently of observed source records."""

    start, end = resolve_time_window(scenario.time_window)
    requirements: list[dict[str, Any]] = []
    counts = {key: dict(values) for key, values in lifecycle.counts.items()} if lifecycle else {}
    if lifecycle:
        for row in lifecycle.active.values():
            summary = counts.setdefault(row.assignment, {})
            status = "at_cutoff" if row.ready_at >= end else "incomplete"
            summary[status] = summary.get(status, 0) + 1
    for key, assignment in sorted(plan.assignments.items()):
        required = assignment.required
        if required is None:
            continue
        observed = lifecycle.required.get(key) if lifecycle else None
        missed_start = (
            observed is None
            or observed.started_at is None
            or not start <= observed.started_at < end
            or not required.start_at <= observed.started_at <= required.start_by
        )
        missing_milestones = [
            step
            for step, deadline in required.milestones.items()
            if observed is None
            or step not in observed.milestones
            or not start <= observed.milestones[step] < end
            or (deadline is not None and observed.milestones[step] > deadline)
        ]
        cutoff = observed is not None and observed.status == "pending" and observed.ready_at >= end
        outcome = "missing" if observed is None else observed.status
        if cutoff:
            outcome = "at_cutoff"
        elif outcome == "pending":
            outcome = "incomplete"
        requirements.append(
            {
                "assignment": key,
                "passed": not missed_start and not missing_milestones,
                "missed_start": missed_start,
                "missing_milestones": missing_milestones,
                "outcome": outcome,
                "reason": observed.reason if observed is not None else "no_started_occurrence",
            }
        )
    return {
        "counts": counts,
        "deferral_reasons": lifecycle.deferral_reasons if lifecycle else {},
        "abandonment_reasons": lifecycle.abandonment_reasons if lifecycle else {},
        "requirements": requirements,
        "failed_requirements": sum(not row["passed"] for row in requirements),
    }
