"""Compare authored workflow requirements with the sealed execution lifecycle."""

from __future__ import annotations

import hashlib
import re
from email import policy
from email.errors import MessageError
from email.parser import BytesParser
from typing import TYPE_CHECKING, Any

from evidenceforge.models.exceptions import PathSafetyError
from evidenceforge.utils.paths import open_regular_file_beneath
from evidenceforge.utils.time import resolve_time_window

if TYPE_CHECKING:
    from pathlib import Path

    from evidenceforge.models.scenario import Scenario
    from evidenceforge.models.workflows import WorkflowLifecycle, WorkflowOccurrence, WorkflowPlan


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
        "requirements": requirements,
        "failed_requirements": sum(not row["passed"] for row in requirements),
    }


def evaluate_workflow_attachments(
    bundle_root: Path, lifecycle: WorkflowLifecycle | None
) -> dict[str, Any]:
    """Check sampled materialized mail against the completed workflows' saved revisions."""

    outcomes: list[dict[str, str]] = []
    if lifecycle:
        rows = sorted(
            {
                row.occurrence_id: row
                for row in [*lifecycle.samples.values(), *lifecycle.required.values()]
                if row.message_id
            }.values(),
            key=lambda row: row.occurrence_id,
        )
        for row in rows:
            result = _attachment_agreement(bundle_root, row)
            outcomes.append(
                {"assignment": row.assignment, "message_id": row.message_id, "result": result}
            )
    return {
        "checked": sum(row["result"] != "not_materialized" for row in outcomes),
        "mismatches": sum(row["result"] == "mismatch" for row in outcomes),
        "outcomes": outcomes,
    }


def _attachment_agreement(root: Path, row: WorkflowOccurrence) -> str:
    if not row.eml_path:
        return "not_materialized"
    if not re.fullmatch(r"artifacts/email/email-[0-9a-f]{12}\.eml", row.eml_path):
        return "mismatch"
    max_bytes = 256 * 1024
    try:
        if not (root / row.eml_path).is_file():
            return "mismatch"
        with open_regular_file_beneath(
            root, row.eml_path, max_bytes=max_bytes, label="workflow email artifact"
        ) as stream:
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return "mismatch"
        message = BytesParser(policy=policy.default).parsebytes(raw)
        if message["Message-ID"] != row.message_id:
            return "mismatch"
        parts = [part for part in message.iter_attachments() if part.get_filename() == row.filename]
        if len(parts) != 1 or parts[0].get_content_type() != "text/csv":
            return "mismatch"
        data = parts[0].get_payload(decode=True)
        if isinstance(data, bytes) and hashlib.sha256(data).hexdigest() == row.attachment_sha256:
            return "matched"
    except (OSError, ValueError, MessageError, PathSafetyError, RecursionError):
        return "mismatch"
    return "mismatch"
