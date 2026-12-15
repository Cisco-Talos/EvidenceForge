"""Schedule and report bounded storyline follow-ons from committed opens."""

from __future__ import annotations

from typing import TYPE_CHECKING

from evidenceforge.generation.actions.email import internal_mailbox_ips
from evidenceforge.models.workflows import WorkflowFollowOnReceipt, WorkflowLifecycle
from evidenceforge.utils.time import ensure_utc, parse_duration

if TYPE_CHECKING:
    from datetime import datetime

    from evidenceforge.generation.engine.core import GenerationEngine
    from evidenceforge.models.scenario import Scenario
    from evidenceforge.models.workflows import WorkflowOccurrence


def schedule_workflow_follow_ons(
    scenario: Scenario,
    state: WorkflowLifecycle,
    row: WorkflowOccurrence,
    milestone: str,
    mail_client: str,
) -> None:
    """Freeze exact dependency facts at the moment the recipient opens the file."""

    for entry in scenario.workflow_follow_ons:
        anchor = entry.after_workflow
        if anchor.assignment != row.assignment or anchor.milestone != milestone:
            continue
        if entry.id in state.follow_ons:
            continue
        opened_at = ensure_utc(row.milestones[milestone])
        due_at = opened_at + parse_duration(anchor.delay)
        state.follow_ons[entry.id] = WorkflowFollowOnReceipt(
            assignment=row.assignment,
            occurrence_id=row.occurrence_id,
            milestone=milestone,
            trigger_at=opened_at,
            due_at=due_at,
            ready_at=due_at,
            actor=row.username,
            system=row.hostname,
            client_image=mail_client,
            source_message_id=row.original_message_id,
            artifact_version=row.artifact_version,
            attachment_sha256=row.attachment_sha256,
        )


def due_workflow_follow_ons(
    engine: GenerationEngine, current_hour: datetime
) -> list[tuple[datetime, int]]:
    """Expose due receipts to the ordinary hourly authored-event ordering."""

    state = WorkflowLifecycle.model_validate(getattr(engine, "_workflow_state", None) or {})
    end = engine._baseline_pass_end(current_hour)
    return [
        (max(current_hour, ensure_utc(receipt.ready_at)), index)
        for index, entry in enumerate(engine.scenario.workflow_follow_ons)
        if (receipt := state.follow_ons.get(entry.id)) is not None
        and receipt.status == "pending"
        and receipt.ready_at < end
    ]


def execute_workflow_follow_on(
    engine: GenerationEngine, index: int, at: datetime, pass_end: datetime
) -> None:
    """Submit the one typed report and commit its disposition in the workflow checkpoint."""

    state = WorkflowLifecycle.model_validate(getattr(engine, "_workflow_state", None) or {})
    entry = engine.scenario.workflow_follow_ons[index]
    receipt = state.follow_ons.get(entry.id)
    if receipt is None or receipt.status != "pending" or at < receipt.ready_at:
        return

    generator = engine.activity_generator
    assert generator is not None
    actor = engine._find_actor(receipt.actor)
    system = engine._find_system(receipt.system)
    spec = entry.events[0]
    mailbox = spec.to[0]
    if (
        actor is None
        or system is None
        or mailbox not in internal_mailbox_ips(engine.scenario.environment)
        or generator._expand_email_recipients(spec.to) != spec.to
    ):
        updated = receipt.model_copy(update={"status": "failed", "reason": "binding_unavailable"})
    else:
        generator.state_manager.set_current_time(at)
        result = generator.generate_email_message(
            spec=spec.model_copy(update={"user_agent": "Microsoft Outlook"}),
            actor=actor,
            system=system,
            time=at,
            activity=entry.activity,
            storyline_id=entry.id,
            workflow_client_image=receipt.client_image,
            deliver_before=pass_end,
            explicit_recipient_access=True,
        )
        if result.retry_at is not None or result.defer_reason == "delivery_window":
            updated = receipt.model_copy(
                update={
                    "ready_at": result.retry_at or pass_end,
                    "reason": result.defer_reason,
                }
            )
        elif result.outcome == "delivered" and result.delivered_at is not None:
            updated = receipt.model_copy(
                update={
                    "status": "fired",
                    "fired_at": at,
                    "delivered_at": result.delivered_at,
                    "message_id": result.message_id,
                    "reason": "",
                }
            )
        else:
            updated = receipt.model_copy(
                update={"status": "failed", "reason": result.defer_reason or result.outcome}
            )

    state.follow_ons[entry.id] = updated
    engine._workflow_state = state.model_dump(mode="json")
