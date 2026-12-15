"""Bounded work scheduling for experimental baseline workflows."""

from __future__ import annotations

import random
from datetime import UTC, datetime, time, timedelta
from pathlib import PurePosixPath, PureWindowsPath
from shlex import join
from subprocess import list2cmdline
from typing import TYPE_CHECKING
from zoneinfo import ZoneInfo

from evidenceforge.generation.actions.email import internal_mailbox_ips
from evidenceforge.generation.workflow_actions import (
    access_workflow_mail,
    act_on_workflow_shared_file,
    open_workflow_attachment,
    receive_workflow_document,
    save_workflow_document,
    save_workflow_source,
    send_workflow_document,
    send_workflow_mail,
    stage_workflow_fixture,
    workflow_workspace_path,
)
from evidenceforge.generation.workflow_bindings import (
    WorkflowActor,
    WorkflowParticipant,
    workflow_participants,
    workflow_shared_file,
)
from evidenceforge.generation.workflow_calendar import (
    FOREGROUND_TICK,
    after_working_delay,
    authored_commitments,
    work_interval,
    workflow_pass_start,
)
from evidenceforge.generation.workflow_documents import select_workflow_document
from evidenceforge.generation.workflow_follow_ons import schedule_workflow_follow_ons
from evidenceforge.generation.workflow_routines import execute_routine
from evidenceforge.generation.workflow_timing import sample_workflow_seconds
from evidenceforge.models.workflows import (
    DEFAULT_RESPONSE_DELAY_SECONDS,
    SERVER_DATABASE_ACTIONS,
    SERVER_DIRECTORY_ACTIONS,
    EditDocumentStep,
    MailConversationStep,
    OpenDocumentStep,
    PublishSharedFileStep,
    ReadSharedFileStep,
    ReceiveDocumentStep,
    RoutineActivityStep,
    SendDocumentStep,
    WorkflowAssignment,
    WorkflowLifecycle,
    WorkflowOccurrence,
    WorkflowPlan,
    WorkspaceLoopStep,
    WorkspaceProgress,
)
from evidenceforge.utils.rng import _stable_seed
from evidenceforge.utils.time import ensure_utc

if TYPE_CHECKING:
    from evidenceforge.generation.actions.email import EmailDeliveryResult
    from evidenceforge.generation.activity.generator import ActivityGenerator
    from evidenceforge.generation.engine.core import GenerationEngine

_MAX_ACTIVE = 256
_NEXT_TICK = FOREGROUND_TICK
_DEFERRAL_REASONS = frozenset(
    {
        "actor_unavailable",
        "waiting_for_delivery_window",
        "waiting_for_editor",
        "waiting_for_mail_client",
        "waiting_for_mailbox_window",
        "waiting_for_recipient",
        "waiting_for_required_work",
        "waiting_for_session",
        "waiting_for_shared_file_window",
        "waiting_for_workspace_command_window",
        "waiting_for_routine_window",
    }
)


def _random(seed: int, key: str) -> random.Random:
    return random.Random(_stable_seed(f"workflow:{seed}:{key}"))


def _increment(counts: dict[str, dict[str, int]], key: str, kind: str) -> None:
    row = counts.setdefault(key, {})
    row[kind] = row.get(kind, 0) + 1


def _choose_recipient(participant: WorkflowParticipant, rng: random.Random) -> str:
    candidates = [
        user for user in participant.recipients if user.username != participant.user.username
    ]
    if not candidates:
        return ""
    groups = set(participant.user.groups)
    persona = participant.user.persona
    weights = [
        4 if groups.intersection(user.groups) or (persona and user.persona == persona) else 1
        for user in candidates
    ]
    selected = rng.choices(candidates, weights=weights, k=1)[0]
    return selected.username if participant.shared_file is not None else selected.email


def _occurrence(
    engine: GenerationEngine,
    plan: WorkflowPlan,
    key: str,
    assignment: WorkflowAssignment,
    participant: WorkflowParticipant,
    start: datetime,
    work_date: str,
    occurrence_id: str,
) -> WorkflowOccurrence:
    seed = engine.scenario.generation_seed
    user = participant.user
    if participant.shared_file is not None:
        return WorkflowOccurrence(
            occurrence_id=occurrence_id,
            assignment=key,
            username=user.username,
            hostname=participant.system.hostname,
            recipient=_choose_recipient(participant, _random(seed, occurrence_id)),
            filename=participant.shared_file.path,
            work_date=work_date,
            ready_at=start,
            step=plan.definitions[assignment.template].start,
            start_by=assignment.required.start_by if assignment.required is not None else None,
        )
    template = plan.definitions[assignment.template]
    step = template.steps[template.start]
    if isinstance(step, WorkspaceLoopStep):
        assert assignment.workspace is not None
        generator = engine.activity_generator
        assert generator is not None
        workspace = workflow_workspace_path(generator, participant, assignment.workspace.name)
        source = workspace / assignment.workspace.source_for(participant.platform)
        rounds = _random(seed, f"{occurrence_id}:workspace-rounds").randint(*step.iterations)
        return WorkflowOccurrence(
            occurrence_id=occurrence_id,
            assignment=key,
            username=user.username,
            hostname=participant.system.hostname,
            recipient="",
            filename=source.name,
            work_date=work_date,
            ready_at=start,
            step=template.start,
            start_by=assignment.required.start_by if assignment.required else None,
            file_path=str(source),
            workspace_progress=WorkspaceProgress(rounds=rounds),
        )
    if template.uses_plain_mail() or template.uses_routine():
        return WorkflowOccurrence(
            occurrence_id=occurrence_id,
            assignment=key,
            username=user.username,
            hostname=participant.system.hostname,
            recipient=_choose_recipient(participant, _random(seed, occurrence_id)),
            filename="",
            work_date=work_date,
            ready_at=start,
            step=plan.definitions[assignment.template].start,
            start_by=assignment.required.start_by if assignment.required is not None else None,
        )
    document_assignment = assignment
    if assignment.attachment_fixture is not None:
        fixture = plan.document_fixtures[assignment.attachment_fixture]
        name = assignment.attachment_fixture.partition(":")[2]
        document_assignment = assignment.model_copy(update={"documents": {name: fixture}})
    document = select_workflow_document(
        document_assignment,
        user.username,
        work_date,
        _random(seed, f"{occurrence_id}:document"),
        persona=user.persona,
    )
    return WorkflowOccurrence(
        occurrence_id=occurrence_id,
        assignment=key,
        username=user.username,
        hostname=participant.system.hostname,
        recipient=_choose_recipient(participant, _random(seed, occurrence_id)),
        filename=assignment.filename.replace("{work_date}", work_date)
        .replace("{user}", user.username)
        .replace("{document}", document.name),
        work_date=work_date,
        document=document.name,
        document_title=document.title,
        document_rows=document.row_count,
        payload=document.payload,
        ready_at=start,
        step=plan.definitions[assignment.template].start,
        start_by=assignment.required.start_by if assignment.required is not None else None,
    )


def _stock_starts(
    engine: GenerationEngine,
    assignment: WorkflowAssignment,
    participant: WorkflowParticipant,
    key: str,
    hour: datetime,
    end: datetime,
    *,
    participation: float,
) -> list[tuple[datetime, str, str]]:
    cadence = assignment.cadence
    assert cadence is not None
    persona = engine._get_user_persona(participant.user)
    zone = ZoneInfo(
        cadence.timezone
        or (persona.work_timezone if persona else None)
        or engine.scenario.environment.timezone.default
    )
    local_day = hour.astimezone(zone).date()
    shift = persona.effective_work_hours if persona else None
    if cadence.local_time == "shift":
        if not shift:
            return []
        anchor = time.min
        shift_offset = timedelta(hours=shift["start"])
    else:
        anchor = time.fromisoformat(cadence.local_time)
        shift_offset = timedelta()
    result: list[tuple[datetime, str, str]] = []
    for day in (local_day - timedelta(days=1), local_day, end.astimezone(zone).date()):
        date_key = day.isoformat()
        if day.weekday() not in cadence.weekdays:
            continue
        occurrence_id = f"{key}:{participant.user.username}:{date_key}"
        rng = _random(engine.scenario.generation_seed, occurrence_id)
        when = (datetime.combine(day, anchor, tzinfo=zone) + shift_offset).astimezone(UTC)
        when += timedelta(
            seconds=sample_workflow_seconds(
                engine.timing_runtime,
                "cadence_start",
                rng,
                0,
                cadence.spread_minutes * 60,
            )
        )
        if (
            hour <= when < end
            and rng.random() < participation
            and (persona is None or persona.shift_active_at(when.astimezone(zone)))
        ):
            item = (when, date_key, occurrence_id)
            if item not in result:
                result.append(item)
    return result


def _session_id(generator: ActivityGenerator, occurrence: WorkflowOccurrence, at: datetime) -> str:
    candidates = [
        session
        for session in generator.state_manager.get_active_sessions_for_user_at(
            occurrence.username, at
        )
        if session.system == occurrence.hostname
        and session.session_kind == "interactive"
        and session.logon_type in {2, 10, 11}
    ]
    session = max(candidates, key=lambda candidate: candidate.start_time, default=None)
    return session.logon_id if session is not None else ""


def _edit_session(
    generator: ActivityGenerator,
    participant: WorkflowActor,
    occurrence: WorkflowOccurrence,
    logon_id: str,
    at: datetime,
) -> WorkflowOccurrence | None:
    manager = generator.state_manager
    if occurrence.process_id:
        identity = manager.get_process_identity_at(occurrence.hostname, occurrence.pid, at)
        if (
            identity is not None
            and identity.object_id == occurrence.process_id
            and logon_id == occurrence.logon_id
        ):
            return occurrence
        return None
    if not logon_id:
        return None
    user, system = participant.user, participant.system
    # Use the ordinary user process owner for the exact installed editor.
    candidates = [
        process
        for process in manager.get_processes_on_system(system.hostname)
        if process.image.casefold() == participant.editor.casefold()
        and process.logon_id == logon_id
        and process.username == user.username
        and process.start_time is not None
        and (process.executed_at or process.start_time) <= at
        and not generator._foreground_process_expired_for_attribution(system, process, at)
    ]
    editor = max(candidates, key=lambda process: process.start_time, default=None)
    if editor is None:
        ready_at = generator.next_application_process_start(
            user, system, participant.editor, at, logon_id=logon_id
        )
        if ready_at is not None:
            return occurrence.model_copy(
                update={"ready_at": ready_at, "reason": "waiting_for_editor"}
            )
        command = f'"{participant.editor}"'
        if occurrence.workspace_progress is not None or participant.platform == "linux":
            path = occurrence.file_path or generator._email_sender_attachment_path(
                user, system, occurrence.filename
            )
            argv = (participant.editor, path)
            command = list2cmdline(argv) if participant.platform == "windows" else join(argv)
        elif participant.platform == "windows":
            command += " /e"
        pid = generator.generate_process(
            user,
            system,
            at,
            logon_id,
            participant.editor,
            command,
            suppress_command_file_effect=True,
        )
        process = manager.get_process(system.hostname, pid)
        if process is not None and process.logon_id == logon_id:
            ready_at = process.executed_at or process.start_time
            if ready_at > at:
                return occurrence.model_copy(
                    update={"ready_at": ready_at, "reason": "waiting_for_editor"}
                )
    else:
        pid = editor.pid
    identity = manager.get_process_identity_at(system.hostname, pid, at)
    if (
        identity is None
        or identity.principal != user.username
        or identity.image.casefold() != participant.editor.casefold()
    ):
        return None
    return occurrence.model_copy(
        update={"pid": pid, "process_id": identity.object_id, "logon_id": logon_id}
    )


def _advance_shared_file_step(
    engine: GenerationEngine,
    generator: ActivityGenerator,
    plan: WorkflowPlan,
    participant: WorkflowActor,
    occurrence: WorkflowOccurrence,
    step: PublishSharedFileStep | ReadSharedFileStep,
    at: datetime,
    boundary: datetime,
    logon_id: str,
) -> tuple[WorkflowOccurrence, datetime]:
    assignment = plan.assignments[occurrence.assignment]
    binding = workflow_shared_file(assignment, engine.storage_world)
    assert binding is not None
    seed = engine.storage_world.seed_files_by_ref[
        binding.share.casefold(), binding.file_ref.casefold()
    ]
    publish = isinstance(step, PublishSharedFileStep)
    template = plan.definitions[assignment.template]
    if not publish and template.hands_off() and occurrence.shared_publication is None:
        return occurrence.model_copy(
            update={"status": "abandoned", "reason": "shared_publication_unavailable"}
        ), at
    expected = (
        occurrence.shared_publication if not publish and binding.revision == "published" else None
    )
    result = act_on_workflow_shared_file(
        generator, participant, seed, at, boundary, logon_id, publish=publish, expected=expected
    )
    if result.reason == "waiting_for_shared_file_window":
        return occurrence.model_copy(update={"ready_at": result.at, "reason": result.reason}), at
    revision = result.revision
    success = revision is not None
    next_step = (step.on_published if publish else step.on_read) if success else step.on_unavailable
    ready = result.at + _NEXT_TICK
    updates: dict[str, object] = {
        "started_at": occurrence.started_at or at,
        "ready_at": ready,
        "reason": result.reason,
        "status": "pending" if next_step else ("completed" if success else "abandoned"),
        "step": next_step or occurrence.step,
    }
    if revision is not None:
        updates["milestones"] = occurrence.milestones | {occurrence.step: result.at}
        updates["shared_publication" if publish else "shared_pickup"] = revision
    if publish and success and isinstance(template.steps.get(next_step or ""), ReadSharedFileStep):
        assert isinstance(participant, WorkflowParticipant)
        reader = next(
            row for row in participant.reviewers if row.user.username == occurrence.recipient
        )
        delay = assignment.response_delay_seconds or DEFAULT_RESPONSE_DELAY_SECONDS
        ready = after_working_delay(
            engine.scenario,
            reader.user,
            ready,
            engine.end_time,
            authored_commitments(plan, reader.user.username),
            sample_workflow_seconds(
                engine.timing_runtime,
                "shared_file_pickup",
                _random(engine.scenario.generation_seed, f"{occurrence.occurrence_id}:pickup"),
                *delay,
            ),
        )
        updates.update(
            username=reader.user.username,
            hostname=reader.system.hostname,
            ready_at=ready,
            reason="waiting_for_recipient",
        )
    return occurrence.model_copy(update=updates), result.at + _NEXT_TICK


def _advance_routine(
    engine: GenerationEngine,
    generator: ActivityGenerator,
    plan: WorkflowPlan,
    actor: WorkflowParticipant,
    row: WorkflowOccurrence,
    step: RoutineActivityStep,
    at: datetime,
    boundary: datetime,
    logon_id: str,
) -> tuple[WorkflowOccurrence, datetime]:
    """Spend foreground effort and admit one existing action inside its window."""

    if step.action == "commitment":
        available, boundary = work_interval(
            engine.scenario, actor.user, at, boundary, authored_commitments(plan, row.username)
        )
        if not available:
            return row.model_copy(update={"ready_at": boundary, "reason": "actor_unavailable"}), at
    if row.started_at is None:
        row = row.model_copy(update={"started_at": at})
    rng = _random(engine.scenario.generation_seed, f"{row.occurrence_id}:{row.step}")
    effort = row.remaining_seconds
    if effort is None:
        low, high = step.effort_seconds
        effort = sample_workflow_seconds(
            engine.timing_runtime,
            "routine_effort",
            rng,
            low,
            high,
            mode=low + (high - low) / 3,
        )
    finish = at + timedelta(seconds=effort)
    if finish >= boundary:
        elapsed = (boundary - at).total_seconds()
        return row.model_copy(
            update={
                "ready_at": boundary,
                "remaining_seconds": max(0.0, effort - elapsed),
                "reason": "pending_effort",
                "active_seconds": row.active_seconds + elapsed,
            }
        ), boundary
    if step.action in {"remote_diagnostic", "web_service_status", "mail_queue_status"}:
        action_margin = 55
    elif step.action in SERVER_DIRECTORY_ACTIONS:
        action_margin = 18
    elif step.action in SERVER_DATABASE_ACTIONS:
        action_margin = 14
    else:
        action_margin = 8
    if step.action != "commitment" and finish + timedelta(seconds=action_margin) >= boundary:
        return row.model_copy(
            update={
                "ready_at": boundary,
                "remaining_seconds": 0.0,
                "reason": "waiting_for_routine_window",
                "active_seconds": row.active_seconds + effort,
            }
        ), finish
    result = execute_routine(
        generator,
        actor,
        step.action,
        plan.assignments[row.assignment].resource,
        row,
        finish,
        boundary - timedelta(seconds=3),
        logon_id,
        rng,
        prepared_file=not any(
            isinstance(node, RoutineActivityStep) and node.action == "download"
            for node in plan.definitions[plan.assignments[row.assignment].template].steps.values()
        ),
    )
    if result.retry_at is not None:
        return row.model_copy(
            update={
                "ready_at": max(result.retry_at, result.at + _NEXT_TICK),
                "remaining_seconds": 0.0,
                "active_seconds": row.active_seconds + effort,
                "reason": "waiting_for_routine_window",
            }
        ), result.at
    next_step = step.on_completed if result.succeeded else step.on_unavailable
    ready = result.at + _NEXT_TICK
    return row.model_copy(
        update={
            **result.updates,
            "milestones": row.milestones | {row.step: result.at}
            if result.succeeded
            else row.milestones,
            "ready_at": ready,
            "remaining_seconds": None,
            "step": next_step or row.step,
            "status": "pending"
            if next_step
            else ("completed" if result.succeeded else "abandoned"),
            "reason": step.action if result.succeeded else "routine_action_unavailable",
            "active_seconds": row.active_seconds + effort,
        }
    ), ready


def _advance_workspace(
    engine: GenerationEngine,
    generator: ActivityGenerator,
    actor: WorkflowParticipant,
    row: WorkflowOccurrence,
    step: WorkspaceLoopStep,
    at: datetime,
    boundary: datetime,
    logon_id: str,
    *,
    work_paused: bool,
    foreground_paused: bool,
) -> tuple[WorkflowOccurrence, datetime]:
    """Run one workspace phase and keep completed phases committed across recovery."""

    progress = row.workspace_progress
    assert progress is not None
    rng = _random(
        engine.scenario.generation_seed,
        f"{row.occurrence_id}:{progress.round}:{progress.stage}",
    )
    if row.started_at is None:
        row = row.model_copy(update={"started_at": at})
    if progress.stage == "edit":
        opened = _edit_session(generator, actor, row, logon_id, at)
        if opened is None:
            return row.model_copy(
                update={"status": "abandoned", "reason": "editor_unavailable"}
            ), at
        if opened.ready_at > at:
            return opened, at
        row = opened
        effort = row.remaining_seconds
        if effort is None:
            low, high = step.effort_seconds
            effort = sample_workflow_seconds(
                engine.timing_runtime,
                "workspace_edit_effort",
                rng,
                low,
                high,
                mode=low + (high - low) / 3,
            )
        finish = at + timedelta(seconds=effort)
        if finish >= boundary:
            elapsed = (boundary - at).total_seconds()
            return row.model_copy(
                update={
                    "ready_at": boundary,
                    "remaining_seconds": max(0.0, effort - elapsed),
                    "active_seconds": row.active_seconds + elapsed,
                    "pauses": row.pauses + work_paused,
                    "foreground_pauses": row.foreground_pauses + foreground_paused,
                    "reason": "pending_effort",
                }
            ), boundary
        saved = save_workflow_source(generator, actor, row, finish)
        if saved is None:
            return row.model_copy(
                update={"status": "abandoned", "reason": "save_unavailable"}
            ), finish
        return row.model_copy(
            update={
                **saved,
                "workspace_progress": progress.model_copy(
                    update={"stage": "build" if step.build else "test"}
                ),
                "ready_at": finish + _NEXT_TICK,
                "remaining_seconds": None,
                "active_seconds": row.active_seconds + effort,
                "reason": "saved",
                "pid": 0,
                "process_id": "",
                "logon_id": "",
            }
        ), finish + _NEXT_TICK

    if at + timedelta(seconds=step.command_seconds[1] + 2) >= boundary:
        return row.model_copy(
            update={"ready_at": boundary, "reason": "waiting_for_workspace_command_window"}
        ), at
    if actor.platform == "macos":
        shell_pid = generator.ensure_macos_session_shell(
            actor.user, actor.system, logon_id, at, allow_deferred_start=True
        )
        if shell_pid is not None:
            shell_ready = generator.process_source_create_bound(actor.system, shell_pid)
            if shell_ready is not None and shell_ready >= at:
                return row.model_copy(
                    update={
                        "ready_at": shell_ready + _NEXT_TICK,
                        "reason": "waiting_for_workspace_command_window",
                    }
                ), at
    image = actor.build_image if progress.stage == "build" else actor.test_image
    if actor.platform == "windows":
        source = PureWindowsPath(row.file_path)
        if step.build:
            argv = (image, progress.stage, str(source.parent))
        else:
            argv = (image, "-NoProfile", "-NonInteractive", "-File", str(source))
        command = list2cmdline(argv)
    else:
        if step.build:
            argv = (image, "-C", str(PurePosixPath(row.file_path).parent))
            if progress.stage == "test":
                argv += ("test",)
        else:
            argv = (image, "-m", "pytest", row.file_path)
        command = join(argv)
    pid = generator.generate_process(
        actor.user,
        actor.system,
        at,
        logon_id,
        image,
        command,
        source_visible_by=boundary - timedelta(seconds=step.command_seconds[1] + 1),
    )
    process = generator.state_manager.get_process(actor.system.hostname, pid) if pid else None
    if process is None:
        return row.model_copy(
            update={"status": "abandoned", "reason": "workspace_command_unavailable"}
        ), at
    finish = generator._generate_bounded_foreground_process_termination(
        user=actor.user,
        system=actor.system,
        start_time=process.executed_at or process.start_time,
        pid=pid,
        process_name=image,
        logon_id=logon_id,
        lifetime=step.command_seconds,
        rng=rng,
    )
    updates: dict[str, object] = {"ready_at": finish + _NEXT_TICK, "reason": progress.stage}
    if progress.stage == "build":
        updates["workspace_progress"] = progress.model_copy(update={"stage": "test"})
    elif progress.round < progress.rounds:
        updates["workspace_progress"] = progress.model_copy(
            update={"round": progress.round + 1, "stage": "edit"}
        )
    else:
        updates.update(milestones=row.milestones | {row.step: finish}, status="completed")
    return row.model_copy(update=updates), finish + _NEXT_TICK


def _mail_delivery_deferral(
    delivery: EmailDeliveryResult | None, boundary: datetime
) -> tuple[datetime, str] | None:
    """Retry only a submission that the mail owner deferred before committing."""

    if delivery is None:
        return None
    if delivery.retry_at is not None:
        return delivery.retry_at, "waiting_for_mail_client"
    if delivery.defer_reason == "mail_client_unavailable":
        return boundary, "waiting_for_mail_client"
    if delivery.defer_reason == "delivery_window":
        return boundary, "waiting_for_delivery_window"
    return None


def _advance_mail_conversation(
    engine: GenerationEngine,
    generator: ActivityGenerator,
    plan: WorkflowPlan,
    actor: WorkflowActor,
    peer: WorkflowActor,
    row: WorkflowOccurrence,
    step: MailConversationStep,
    at: datetime,
    boundary: datetime,
    delivery_boundary: datetime,
    logon_id: str,
) -> tuple[WorkflowOccurrence, datetime]:
    """Commit one mailbox access or send and persist its turn before progressing."""

    assignment = plan.assignments[row.assignment]
    if row.started_at is None:
        row = row.model_copy(update={"started_at": at})
    if row.mail_thread and not row.mailbox_uid:
        access = access_workflow_mail(generator, actor, row.mail_thread[-1], at, boundary, logon_id)
        if access.outcome == "received":
            return row.model_copy(
                update={
                    "ready_at": access.at + _NEXT_TICK,
                    "mailbox_uid": access.updates["mailbox_uid"],
                    "reason": "received",
                }
            ), access.at + _NEXT_TICK
        return row.model_copy(
            update={
                "ready_at": access.at,
                "reason": access.outcome,
                "status": "pending" if access.outcome in _DEFERRAL_REASONS else "abandoned",
            }
        ), at

    effort = row.remaining_seconds if row.remaining_seconds is not None else step.think_seconds
    finish = at + timedelta(seconds=effort)
    if finish >= boundary:
        elapsed = (boundary - at).total_seconds()
        return row.model_copy(
            update={
                "ready_at": boundary,
                "remaining_seconds": max(0.0, effort - elapsed),
                "active_seconds": row.active_seconds + elapsed,
                "reason": "pending_effort",
            }
        ), boundary
    turn = len(row.mail_thread)
    subject, opening, responses = assignment.subject, step.opening, step.responses
    if assignment.mail_topics:
        topic_rng = _random(engine.scenario.generation_seed, f"{row.occurrence_id}:mail-topic")
        topic = assignment.mail_topics[topic_rng.choice(sorted(assignment.mail_topics))]
        if subject == "{topic_subject}":
            subject = topic.subject
        opening, responses = topic.opening, topic.responses
    body = responses[min(turn - 1, len(responses) - 1)] if turn else opening
    delivery = send_workflow_mail(
        generator, actor, row, subject, body, finish, delivery_boundary, logon_id
    )
    updates: dict[str, object] = {
        "active_seconds": row.active_seconds + effort,
        "remaining_seconds": 0.0,
    }
    if deferral := _mail_delivery_deferral(delivery, delivery_boundary):
        ready, reason = deferral
        updates.update(ready_at=ready, reason=reason)
    elif delivery is None or delivery.outcome != "delivered" or delivery.delivered_at is None:
        updates.update(status="abandoned", reason="delivery_unavailable")
    else:
        delivered = delivery.delivered_at
        thread = (*row.mail_thread, delivery.message_id)
        updates.update(
            mail_thread=thread,
            message_id=delivery.message_id,
            eml_path=delivery.artifact_path,
            mailbox_uid="",
            remaining_seconds=None,
        )
        if len(thread) > (assignment.reply_count or step.replies):
            updates.update(
                milestones=row.milestones | {row.step: delivered},
                status="completed",
                ready_at=delivered + _NEXT_TICK,
                reason="delivered",
            )
        else:
            delay = assignment.response_delay_seconds or DEFAULT_RESPONSE_DELAY_SECONDS
            ready = after_working_delay(
                engine.scenario,
                peer.user,
                delivered + _NEXT_TICK,
                engine.end_time,
                authored_commitments(plan, peer.user.username),
                sample_workflow_seconds(
                    engine.timing_runtime,
                    "mail_conversation_reply",
                    _random(
                        engine.scenario.generation_seed, f"{row.occurrence_id}:turn:{len(thread)}"
                    ),
                    *delay,
                ),
            )
            updates.update(
                username=peer.user.username,
                hostname=peer.system.hostname,
                recipient=actor.user.email,
                ready_at=ready,
                reason="waiting_for_recipient",
            )
    return row.model_copy(update=updates), finish + _NEXT_TICK


def _advance_step(
    engine: GenerationEngine,
    generator: ActivityGenerator,
    plan: WorkflowPlan,
    participant: WorkflowActor,
    occurrence: WorkflowOccurrence,
    at: datetime,
    until: datetime,
    background_work: tuple[tuple[datetime, datetime], ...] = (),
    *,
    mail_peer: WorkflowActor | None = None,
) -> tuple[WorkflowOccurrence, datetime]:
    assignment = plan.assignments[occurrence.assignment]
    template = plan.definitions[assignment.template]
    step = template.steps[occurrence.step]
    if (
        occurrence.started_at is None
        and occurrence.start_by is not None
        and at > occurrence.start_by
    ):
        return occurrence.model_copy(update={"status": "abandoned", "reason": "missed_start"}), at
    if isinstance(step, RoutineActivityStep) and (
        step.action == "commitment"
        or (isinstance(participant, WorkflowParticipant) and participant.backup_source is not None)
    ):
        assert isinstance(participant, WorkflowParticipant)
        return _advance_routine(
            engine, generator, plan, participant, occurrence, step, at, until, ""
        )
    logon_id = _session_id(generator, occurrence, at)
    if occurrence.process_id and (
        logon_id != occurrence.logon_id
        or (
            identity := generator.state_manager.get_process_identity_at(
                occurrence.hostname, occurrence.pid, at
            )
        )
        is None
        or identity.object_id != occurrence.process_id
    ):
        return occurrence.model_copy(
            update={"status": "abandoned", "reason": "editor_session_ended"}
        ), at
    if not logon_id:
        sessions = generator.state_manager.get_sessions_for_user(occurrence.username)
        next_start = min(
            (
                session.start_time
                for session in sessions
                if session.system == occurrence.hostname
                and session.session_kind == "interactive"
                and session.start_time > at
            ),
            default=until,
        )
        if (
            occurrence.started_at is None
            and occurrence.start_by is not None
            and next_start > occurrence.start_by
            and occurrence.start_by < until
        ):
            return occurrence.model_copy(
                update={"status": "abandoned", "reason": "missed_start_no_session"}
            ), at
        return occurrence.model_copy(
            update={"ready_at": next_start, "reason": "waiting_for_session"}
        ), at

    commitments = authored_commitments(plan, occurrence.username)
    commitments.extend(background_work)
    commitments.extend(
        getattr(engine, "_baseline_locked_intervals", {}).get((occurrence.hostname, logon_id), ())
    )
    available, next_busy = work_interval(engine.scenario, participant.user, at, until, commitments)
    if not available:
        return occurrence.model_copy(
            update={"ready_at": next_busy, "reason": "actor_unavailable"}
        ), at
    pass_end = min(engine.end_time, workflow_pass_start(engine.start_time, at) + timedelta(hours=1))
    session_end_plan = generator.state_manager.get_session_end_plan(logon_id)
    session_end = session_end_plan.canonical_end if session_end_plan is not None else pass_end
    if session_end <= at:
        if occurrence.process_id:
            return occurrence.model_copy(
                update={"status": "abandoned", "reason": "editor_session_ended"}
            ), at
        return occurrence.model_copy(
            update={
                "ready_at": until,
                "reason": "waiting_for_session",
            }
        ), at
    if isinstance(step, RoutineActivityStep):
        assert isinstance(participant, WorkflowParticipant)
        return _advance_routine(
            engine,
            generator,
            plan,
            participant,
            occurrence,
            step,
            at,
            min(until, next_busy, session_end, pass_end),
            logon_id,
        )
    if isinstance(step, WorkspaceLoopStep):
        assert isinstance(participant, WorkflowParticipant)
        workspace_boundary = min(until, next_busy, session_end, pass_end)
        return _advance_workspace(
            engine,
            generator,
            participant,
            occurrence,
            step,
            at,
            workspace_boundary,
            logon_id,
            work_paused=workspace_boundary == next_busy and next_busy < until,
            foreground_paused=any(
                start == workspace_boundary and start < until for start, _ in background_work
            ),
        )
    if isinstance(step, MailConversationStep):
        if mail_peer is None:
            return occurrence.model_copy(
                update={"status": "abandoned", "reason": "binding_unavailable"}
            ), at
        return _advance_mail_conversation(
            engine,
            generator,
            plan,
            participant,
            mail_peer,
            occurrence,
            step,
            at,
            min(until, next_busy, session_end),
            min(pass_end, session_end),
            logon_id,
        )
    if isinstance(step, (PublishSharedFileStep, ReadSharedFileStep)):
        return _advance_shared_file_step(
            engine,
            generator,
            plan,
            participant,
            occurrence,
            step,
            at,
            min(until, next_busy, session_end, pass_end),
            logon_id,
        )
    if isinstance(step, (EditDocumentStep, OpenDocumentStep)):
        opened = _edit_session(generator, participant, occurrence, logon_id, at)
        if opened is not None and opened.ready_at > at:
            return opened, at
        if isinstance(step, OpenDocumentStep):
            succeeded = opened is not None and open_workflow_attachment(
                generator, participant, opened, at
            )
            next_step = step.on_opened if succeeded else step.on_unavailable
            ready_at = at + _NEXT_TICK
            return occurrence.model_copy(
                update={
                    "milestones": occurrence.milestones | {occurrence.step: at}
                    if succeeded
                    else occurrence.milestones,
                    "status": "pending"
                    if next_step
                    else ("completed" if succeeded else "abandoned"),
                    "step": next_step or occurrence.step,
                    "ready_at": ready_at,
                    "reason": "opened"
                    if succeeded
                    else ("editor_unavailable" if opened is None else "attachment_unavailable"),
                }
            ), ready_at
        if opened is None:
            return occurrence.model_copy(
                update={"status": "abandoned", "reason": "editor_unavailable"}
            ), at
        if occurrence.original_message_id and not occurrence.process_id:
            open_workflow_attachment(generator, participant, opened, at)
        occurrence = opened

    if isinstance(step, ReceiveDocumentStep):
        result = receive_workflow_document(
            generator, participant, occurrence, at, min(until, next_busy, session_end), logon_id
        )
        if result.outcome in {"waiting_for_mailbox_window", "waiting_for_mail_client"}:
            return occurrence.model_copy(
                update={"ready_at": result.at, "reason": result.outcome}
            ), at
        received = result.outcome == "received"
        next_step = step.on_received if received else step.on_unavailable
        available_at = result.at + _NEXT_TICK
        ready_at = available_at
        if received and next_step:
            # Opening or reviewing a downloaded document takes a deliberate user action.
            # Leave time for the download to become visible before the next file access.
            ready_at = result.at + timedelta(
                seconds=sample_workflow_seconds(
                    engine.timing_runtime,
                    "attachment_open_delay",
                    _random(
                        engine.scenario.generation_seed,
                        f"{occurrence.occurrence_id}:{occurrence.step}:open",
                    ),
                    1,
                    4,
                )
            )
        return occurrence.model_copy(
            update={
                **result.updates,
                "milestones": occurrence.milestones | {occurrence.step: result.at}
                if received
                else occurrence.milestones,
                "status": "pending" if next_step else ("completed" if received else "abandoned"),
                "step": next_step or occurrence.step,
                "ready_at": ready_at,
                "reason": result.outcome,
            }
        ), available_at

    if occurrence.started_at is None:
        occurrence = occurrence.model_copy(update={"started_at": at})
    effort = occurrence.remaining_seconds
    if effort is None:
        if isinstance(step, EditDocumentStep):
            low, high = step.effort_seconds
            effort = sample_workflow_seconds(
                engine.timing_runtime,
                "document_edit_effort",
                _random(
                    engine.scenario.generation_seed, f"{occurrence.occurrence_id}:{occurrence.step}"
                ),
                low,
                high,
                mode=low + (high - low) * min(0.8, 1 / 3 + occurrence.document_rows / 18),
            )
        else:
            effort = step.think_seconds
    boundary = min(until, next_busy, session_end)
    finish = at + timedelta(seconds=effort)
    if finish >= boundary:
        elapsed = (boundary - at).total_seconds()
        return occurrence.model_copy(
            update={
                "ready_at": boundary,
                "remaining_seconds": max(0.0, effort - elapsed),
                "pauses": occurrence.pauses + (boundary == next_busy and next_busy < until),
                "active_seconds": occurrence.active_seconds + elapsed,
                "foreground_pauses": occurrence.foreground_pauses
                + any(start == boundary and start < until for start, _ in background_work),
                "reason": "pending_effort",
            }
        ), boundary

    milestone_at = finish
    handoff_ready: datetime | None = None
    updates: dict[str, object] = {}
    if isinstance(step, EditDocumentStep):
        document = save_workflow_document(generator, participant, occurrence, finish)
        outcome = "saved" if document is not None else "save_unavailable"
        next_step = step.on_saved if document is not None else step.on_unavailable
        if document is not None:
            updates.update(document)
    else:
        assert isinstance(step, SendDocumentStep)
        if (
            assignment.attachment_fixture
            and not occurrence.artifact_version
            and not occurrence.original_message_id
        ):
            if staged := stage_workflow_fixture(generator, participant, occurrence, finish):
                occurrence = occurrence.model_copy(update=staged)
        delivery = send_workflow_document(
            generator,
            participant,
            occurrence,
            finish,
            assignment.subject.replace("{document_title}", occurrence.document_title),
            min(pass_end, session_end),
            handoff=isinstance(template.steps.get(step.on_delivered or ""), ReceiveDocumentStep),
            logon_id=logon_id,
        )
        if deferral := _mail_delivery_deferral(delivery, min(pass_end, session_end)):
            retry_at, reason = deferral
            return occurrence.model_copy(
                update={
                    "ready_at": retry_at,
                    "remaining_seconds": 0.0,
                    "active_seconds": occurrence.active_seconds + effort,
                    "reason": reason,
                }
            ), finish
        outcome = "attachment_or_delivery_unavailable"
        next_step = step.on_unavailable
        if delivery is not None and delivery.delivered_at is not None:
            outcome = "delivered"
            next_step = step.on_delivered
            milestone_at = delivery.delivered_at
            updates.update(message_id=delivery.message_id, eml_path=delivery.artifact_path)
            if isinstance(template.steps.get(next_step or ""), ReceiveDocumentStep):
                assert isinstance(participant, WorkflowParticipant)
                reviewer = next(
                    person
                    for person in participant.reviewers
                    if person.user.email == occurrence.recipient
                )
                delay = assignment.response_delay_seconds or DEFAULT_RESPONSE_DELAY_SECONDS
                handoff_ready = after_working_delay(
                    engine.scenario,
                    reviewer.user,
                    milestone_at + _NEXT_TICK,
                    engine.end_time,
                    authored_commitments(plan, reviewer.user.username),
                    sample_workflow_seconds(
                        engine.timing_runtime,
                        "document_reply",
                        _random(
                            engine.scenario.generation_seed, f"{occurrence.occurrence_id}:reply"
                        ),
                        *delay,
                    ),
                )
                updates.update(
                    username=reviewer.user.username,
                    hostname=reviewer.system.hostname,
                    recipient=participant.user.email,
                    original_message_id=delivery.message_id,
                    original_attachment_sha256=occurrence.attachment_sha256,
                    delivery_at=milestone_at,
                    artifact_version="",
                    file_path="",
                )

    success = outcome in {"saved", "delivered"}
    if success:
        updates["milestones"] = occurrence.milestones | {occurrence.step: milestone_at}
    updates.update(
        ready_at=handoff_ready or milestone_at + _NEXT_TICK,
        remaining_seconds=None,
        active_seconds=occurrence.active_seconds + effort,
        reason="waiting_for_recipient" if handoff_ready else outcome,
        pid=0,
        process_id="",
        logon_id="",
    )
    if next_step is None:
        updates["status"] = "completed" if success else "abandoned"
    else:
        updates["step"] = next_step
    return occurrence.model_copy(update=updates), finish + _NEXT_TICK


def _is_commitment(plan: WorkflowPlan, occurrence: WorkflowOccurrence) -> bool:
    template = plan.definitions[plan.assignments[occurrence.assignment].template]
    step = template.steps[occurrence.step]
    return isinstance(step, RoutineActivityStep) and step.action == "commitment"


def _foreground_priority(
    plan: WorkflowPlan, occurrence: WorkflowOccurrence, horizon: datetime
) -> tuple[bool, bool, datetime, bool, datetime, str]:
    required = plan.assignments[occurrence.assignment].required
    starting = occurrence.started_at is None
    deadline = horizon
    if required is not None:
        if starting:
            deadline = ensure_utc(required.start_by)
        else:
            deadline = min(
                (
                    ensure_utc(due) if due is not None else horizon
                    for step, due in required.milestones.items()
                    if step not in occurrence.milestones
                ),
                default=horizon,
            )
    return (
        not _is_commitment(plan, occurrence),
        required is None,
        deadline,
        not starting,
        occurrence.ready_at,
        occurrence.occurrence_id,
    )


def generate_workflow_hour(
    engine: GenerationEngine,
    current_hour: datetime,
    end: datetime,
    foreground: dict[str, list[tuple[datetime, datetime]]] | None = None,
    *,
    interleave_authored: bool = False,
) -> tuple[set[str], set[tuple[str, str]]]:
    """Advance workflows and return the hour's mail senders and backup transport pairs."""

    plan = engine.compiled_scenario.effective_config.workflow_plan
    generator = engine.activity_generator
    if (
        plan is None
        or not plan.assignments
        or generator is None
        or engine.start_time is None
        or engine.end_time is None
        or end <= engine.start_time
    ):
        return set(), set()
    hour = max(current_hour, engine.start_time)
    if hour >= end:
        return set(), set()
    lifecycle = WorkflowLifecycle.model_validate(getattr(engine, "_workflow_state", None) or {})
    active, counts, required, samples = (
        lifecycle.active,
        lifecycle.counts,
        lifecycle.required,
        lifecycle.samples,
    )
    registry = generator.dispatcher.deployment_registry
    if registry is None:
        return set(), set()
    by_assignment: dict[tuple[str, str], WorkflowActor] = {}
    by_mailbox: dict[tuple[str, str], WorkflowActor] = {}
    mailboxes = internal_mailbox_ips(engine.scenario.environment)
    email = engine.scenario.environment.email
    handoffs = any(template.hands_off() for template in plan.definitions.values())
    for key, assignment in sorted(plan.assignments.items()):
        template = plan.definitions[assignment.template]
        participants = workflow_participants(
            engine.scenario,
            assignment,
            registry,
            mailboxes,
            template=template,
            storage_world=engine.storage_world,
            world_model=engine.world_model,
        )
        for participant in participants:
            by_assignment[key, participant.user.username] = participant
            by_mailbox[key, participant.user.email.lower()] = participant
            for reviewer in participant.reviewers:
                by_assignment.setdefault((key, reviewer.user.username), reviewer)
                by_mailbox.setdefault((key, reviewer.user.email.lower()), reviewer)
        if assignment.required is not None:
            if key in required or key in active or not participants:
                continue
            start = max(ensure_utc(assignment.required.start_at), engine.start_time)
            if hour <= start < end:
                candidate = participants[0]
                persona = engine._get_user_persona(candidate.user)
                zone = ZoneInfo(
                    (persona.work_timezone if persona else None)
                    or engine.scenario.environment.timezone.default
                )
                work_date = start.astimezone(zone).date().isoformat()
                active[key] = _occurrence(
                    engine, plan, key, assignment, candidate, start, work_date, key
                )
                _increment(counts, key, "selected")
        else:
            participation = assignment.participation
            if (
                assignment.automatic
                and email is not None
                and (
                    template.uses_plain_mail()
                    or any(isinstance(step, SendDocumentStep) for step in template.steps.values())
                )
            ):
                participation *= min(1.0, email.background_messages_per_user_per_day / 2)
            for participant in participants:
                for start, day, occurrence_id in _stock_starts(
                    engine, assignment, participant, key, hour, end, participation=participation
                ):
                    if assignment.automatic and template.uses_shared_file():
                        publisher = _random(
                            engine.scenario.generation_seed, f"{key}:{day}:publisher"
                        ).choice(participants)
                        if participant != publisher:
                            continue
                    _increment(counts, key, "selected")
                    if len(active) >= _MAX_ACTIVE:
                        _increment(counts, key, "capacity_deferred")
                        _increment(lifecycle.deferral_reasons, key, "admission_capacity")
                        continue
                    active[occurrence_id] = _occurrence(
                        engine, plan, key, assignment, participant, start, day, occurrence_id
                    )

    used_mail: set[str] = set()
    backup_transfers: set[tuple[str, str]] = set()
    by_actor: dict[str, set[str]] = {}
    for key, occurrence in active.items():
        by_actor.setdefault(occurrence.username, set()).add(key)
    available_from: dict[str, datetime] = {}
    while by_actor:
        choices: list[tuple[datetime, str, list[WorkflowOccurrence]]] = []
        for username, ids in by_actor.items():
            now = available_from.get(username, hour)
            candidates = [active[key] for key in ids if active[key].ready_at < end]
            if now < end and candidates:
                due = max(now, min(row.ready_at for row in candidates))
                choices.append((due, username, candidates))
        if not choices:
            break
        now, username, candidates = min(
            choices,
            key=lambda choice: (choice[0] if handoffs or interleave_authored else hour, choice[1]),
        )
        now = ensure_utc(now)
        ids = by_actor[username]
        background_work = tuple(foreground.get(username, ())) if foreground else ()
        ready = [row for row in candidates if row.ready_at <= now]
        row = min(ready, key=lambda item: _foreground_priority(plan, item, engine.end_time))
        participant = by_assignment.get((row.assignment, username))
        authored_times: tuple[datetime, ...] = ()
        if interleave_authored:
            engine._execute_authored_events_for_hour(
                current_hour, through=now, include_workflow_follow_ons=False
            )
            authored_times = tuple(
                when
                for when, ordinal in engine._storyline_by_hour.get(
                    engine._authored_event_hour_key(now), ()
                )
                if when > now
                and engine.scenario.storyline[ordinal].actor == row.username
                and engine.scenario.storyline[ordinal].system == row.hostname
            )
        priority = _foreground_priority(plan, row, engine.end_time)
        boundary = min(
            (
                item.ready_at
                for item in candidates
                if item.ready_at > now
                and (item.start_by is not None or _is_commitment(plan, item))
                and _foreground_priority(plan, item, engine.end_time) < priority
            ),
            default=end,
        )
        boundary = min((boundary, *authored_times))
        if (
            row.start_by is not None
            and row.started_at is None
            and any(
                item is not row
                and item.start_by is not None
                and item.started_at is None
                and item.ready_at <= now
                and now <= item.start_by
                for item in ready
            )
        ):
            # Admit one exclusive scheduling tick, then reconsider the other starts.
            boundary = min(boundary, now + FOREGROUND_TICK)
        if participant is None:
            next_row = row.model_copy(
                update={"status": "abandoned", "reason": "binding_unavailable"}
            )
        else:
            next_row, now = _advance_step(
                engine,
                generator,
                plan,
                participant,
                row,
                now,
                boundary,
                background_work,
                mail_peer=by_mailbox.get((row.assignment, row.recipient.lower())),
            )
        available_from[username] = now
        if boundary < end and next_row.ready_at == boundary and next_row.reason == "pending_effort":
            next_row = next_row.model_copy(
                update={"reason": "waiting_for_required_work", "pauses": next_row.pauses + 1}
            )
        if next_row.foreground_pauses > row.foreground_pauses:
            _increment(counts, row.assignment, "foreground_pauses")
        if row.started_at is None and next_row.started_at is not None:
            _increment(counts, row.assignment, "started")
        if row.message_id != next_row.message_id:
            used_mail.add(username)
        if (
            row.backup_receipt is None
            and next_row.backup_receipt is not None
            and isinstance(participant, WorkflowParticipant)
            and participant.backup_source is not None
        ):
            source_server = engine.storage_world.share(participant.backup_source.share).system
            backup_transfers.add((participant.system.hostname, source_server))
        if row.start_by is not None:
            required[row.assignment] = next_row
        if (
            participant is not None
            and isinstance(
                plan.definitions[plan.assignments[row.assignment].template].steps[row.step],
                OpenDocumentStep,
            )
            and row.step in next_row.milestones
            and row.step not in row.milestones
        ):
            schedule_workflow_follow_ons(
                engine.scenario, lifecycle, next_row, row.step, participant.mail_client
            )
        if next_row.status == "pending":
            if next_row.reason in _DEFERRAL_REASONS and (
                next_row.reason != row.reason
                or next_row.step != row.step
                or next_row.active_seconds > row.active_seconds
            ):
                _increment(lifecycle.deferral_reasons, row.assignment, next_row.reason)
            active[row.occurrence_id] = next_row
            if next_row.username != username:
                ids.remove(row.occurrence_id)
                by_actor.setdefault(next_row.username, set()).add(row.occurrence_id)
        else:
            _increment(counts, row.assignment, next_row.status)
            if next_row.status == "abandoned":
                _increment(lifecycle.abandonment_reasons, row.assignment, next_row.reason)
            samples[row.assignment] = next_row
            active.pop(row.occurrence_id)
            ids.remove(row.occurrence_id)

    engine._workflow_state = lifecycle.model_dump(mode="json")
    return used_mail, backup_transfers
