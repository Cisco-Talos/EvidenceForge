"""Compare authored workflow requirements with the sealed execution lifecycle."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from evidenceforge.utils.time import parse_duration, resolve_time_window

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
    follow_ons: list[dict[str, Any]] = []
    for entry in scenario.workflow_follow_ons:
        anchor = entry.after_workflow
        occurrence = lifecycle.required.get(anchor.assignment) if lifecycle is not None else None
        opened_at = occurrence.milestones.get(anchor.milestone) if occurrence is not None else None
        receipt = lifecycle.follow_ons.get(entry.id) if lifecycle is not None else None
        passed = False
        if opened_at is None:
            passed = anchor.on_missing == "skip" and receipt is None
            outcome = (
                "receipt_without_milestone"
                if receipt is not None
                else "skipped_missing_milestone"
                if passed
                else "blocked_by_missing_milestone"
            )
        elif receipt is None:
            outcome = "missing_receipt"
        elif receipt.status == "pending":
            outcome = "at_cutoff" if receipt.ready_at >= end else "incomplete"
        elif receipt.status == "failed":
            outcome = receipt.reason or "failed"
        else:
            expected_at = opened_at + parse_duration(anchor.delay)
            passed = (
                occurrence is not None
                and start <= opened_at < end
                and receipt.assignment == anchor.assignment
                and receipt.occurrence_id == occurrence.occurrence_id
                and receipt.milestone == anchor.milestone
                and receipt.trigger_at == opened_at
                and receipt.due_at == expected_at
                and receipt.actor == occurrence.username
                and receipt.system == occurrence.hostname
                and receipt.source_message_id == occurrence.original_message_id
                and bool(
                    receipt.artifact_version and receipt.attachment_sha256 and receipt.message_id
                )
                and receipt.fired_at is not None
                and receipt.delivered_at is not None
                and expected_at <= receipt.fired_at <= receipt.delivered_at < end
            )
            outcome = "fired" if passed else "receipt_mismatch"
        follow_ons.append(
            {
                "id": entry.id,
                "assignment": anchor.assignment,
                "milestone": anchor.milestone,
                "passed": passed,
                "outcome": outcome,
            }
        )

    return {
        "counts": counts,
        "deferral_reasons": lifecycle.deferral_reasons if lifecycle else {},
        "abandonment_reasons": lifecycle.abandonment_reasons if lifecycle else {},
        "requirements": requirements,
        "failed_requirements": sum(not row["passed"] for row in requirements),
        **(
            {
                "follow_ons": follow_ons,
                "failed_follow_ons": sum(not row["passed"] for row in follow_ons),
            }
            if follow_ons
            else {}
        ),
    }
