"""Dispatch stock routine workflows through canonical endpoint and transport owners."""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass, field
from datetime import timedelta
from shlex import join, quote, split
from subprocess import list2cmdline
from typing import TYPE_CHECKING

from evidenceforge.events.contexts import HttpContext
from evidenceforge.generation.actions.network_connection import NetworkConnectionIdentityCapture
from evidenceforge.generation.workflow_actions import (
    _publish_document,
    current_workflow_document,
    open_workflow_attachment,
    stage_workflow_fixture,
    workflow_workspace_path,
)
from evidenceforge.generation.workflow_timing import sample_workflow_seconds
from evidenceforge.models.workflows import SERVER_ACTIONS
from evidenceforge.utils.time import ensure_utc

if TYPE_CHECKING:
    from collections.abc import Mapping
    from datetime import datetime

    from evidenceforge.generation.activity.generator import ActivityGenerator
    from evidenceforge.generation.workflow_bindings import WorkflowParticipant
    from evidenceforge.models.scenario import System
    from evidenceforge.models.workflows import RoutineAction, WorkflowOccurrence, WorkflowResource


@dataclass(frozen=True, slots=True)
class RoutineResult:
    """Disposition and committed evidence context for one routine action."""

    at: datetime
    succeeded: bool
    updates: Mapping[str, object] = field(default_factory=dict)
    retry_at: datetime | None = None


def _routine_tool(
    generator: ActivityGenerator,
    actor: WorkflowParticipant,
    image: str,
    command: str,
    at: datetime,
    deadline: datetime,
    logon_id: str,
) -> tuple[int, datetime]:
    """Return the live tool's evidence time or the next scheduled launch."""
    arguments = tuple(split(command)) if actor.platform == "macos" else None
    if arguments is not None:
        command = join(arguments)
    pid = generator.generate_process(
        actor.user,
        actor.system,
        at,
        logon_id,
        image,
        command,
        source_visible_by=deadline,
        suppress_command_file_effect=True,
    )
    process = generator.state_manager.get_process(actor.system.hostname, pid) if pid else None
    if process is None:
        pending = generator.next_application_process_start(
            actor.user, actor.system, image, at, logon_id=logon_id
        )
        return 0, pending or at
    return pid, max(at, ensure_utc(process.executed_at or process.start_time)) + timedelta(
        microseconds=1
    )


def _open_file(
    generator: ActivityGenerator,
    actor: WorkflowParticipant,
    resource: WorkflowResource,
    row: WorkflowOccurrence,
    at: datetime,
    deadline: datetime,
    logon_id: str,
    *,
    prepared: bool,
) -> RoutineResult:
    assert resource.file is not None
    filename = resource.file
    path = row.file_path or generator._email_sender_attachment_path(
        actor.user, actor.system, filename
    )
    row = row.model_copy(update={"filename": filename, "file_path": path})
    if not row.artifact_version and prepared:
        payload = "Item,Status\nReference copy,Available\n"
        row = row.model_copy(update={"payload": payload})
        if staged := stage_workflow_fixture(generator, actor, row, at, image=actor.editor):
            row = row.model_copy(update=staged)
    if current_workflow_document(generator, actor, row) is None:
        return RoutineResult(at, False)
    pid, ready = _routine_tool(
        generator, actor, actor.editor, f'"{actor.editor}" "{path}"', at, deadline, logon_id
    )
    if not pid:
        return RoutineResult(at, False, retry_at=ready if ready > at else None)
    row = row.model_copy(update={"pid": pid})
    return RoutineResult(ready, open_workflow_attachment(generator, actor, row, ready))


def _remote_diagnostic(
    generator: ActivityGenerator,
    actor: WorkflowParticipant,
    resource: WorkflowResource,
    at: datetime,
    rng: random.Random,
    *,
    queue: bool = False,
) -> RoutineResult:
    target = actor.target
    assert target is not None
    _, session_id = generator._execute_ssh_session_bundle(
        actor.user,
        target,
        at,
        actor.system.ip,
        source_system=actor.system,
        duration=sample_workflow_seconds(
            generator.timing_runtime, "ssh_diagnostic_duration", rng, 24, 41
        ),
        emit_session_close=True,
        defer_session_close=True,
    )
    session = generator.state_manager.get_session(session_id) if session_id else None
    if session is None:
        return RoutineResult(at, False)
    ready = max(
        ensure_utc(session.start_time),
        ensure_utc(session.source_ready_time or session.start_time),
    ) + timedelta(seconds=3)
    close = session.network_close_time
    if close is None or close <= ready + timedelta(seconds=5):
        return RoutineResult(ready, False)
    image = "/usr/sbin/postqueue" if queue else "/usr/bin/systemctl"
    command = "postqueue -p" if queue else f"systemctl status {resource.service} --no-pager"
    pid = generator.generate_process(
        actor.user,
        target,
        ready,
        session_id,
        image,
        command,
        parent_pid=session.session_shell_pid or 4,
        source_visible_by=close - timedelta(seconds=3),
    )
    process = generator.state_manager.get_process(target.hostname, pid) if pid else None
    if process is None:
        return RoutineResult(ready, False)
    finish = generator._generate_bounded_foreground_process_termination(
        user=actor.user,
        system=target,
        start_time=process.executed_at or process.start_time,
        pid=pid,
        process_name=image,
        logon_id=session_id,
        lifetime=(1, 3),
        rng=rng,
    )
    return RoutineResult(finish, True)


def _http_request(
    generator: ActivityGenerator,
    actor: WorkflowParticipant,
    target: System,
    path: str,
    at: datetime,
    pid: int,
    rng: random.Random,
    *,
    post: bool = False,
    download: str = "",
    health_probe: bool = False,
) -> RoutineResult:
    """Return the committed response time and leave native rendering to the HTTP owner."""
    capture = NetworkConnectionIdentityCapture()
    generator.generate_connection(
        actor.system.ip,
        target.ip,
        at,
        dst_port=80,
        service="http",
        duration=sample_workflow_seconds(
            generator.timing_runtime, "http_request_duration", rng, 0.5, 2.2
        ),
        source_system=actor.system,
        pid=pid,
        hostname=target.hostname,
        preserve_dst_ip=True,
        preserve_http_outcome=True,
        http=HttpContext(
            method="POST" if post else "GET",
            host=target.hostname,
            uri=path,
            status_code=204 if health_probe else 200,
            status_msg="No Content" if health_probe else "OK",
            request_body_len=len("action=confirm&source=workspace") if post else 0,
            request_content_type="application/x-www-form-urlencoded" if post else "",
            response_body_len=len(download.encode()) if download else 0,
            response_content_identity=hashlib.sha256(download.encode()).hexdigest()
            if download
            else "",
            resp_mime_types=("text/csv",) if download else (),
        ),
        identity_capture=capture,
    )
    transaction = capture.transaction
    if transaction is None or transaction.outcome != "success" or transaction.closed_at is None:
        return RoutineResult(at, False)
    return RoutineResult(transaction.closed_at, True)


def execute_routine(
    generator: ActivityGenerator,
    actor: WorkflowParticipant,
    action: RoutineAction,
    resource: WorkflowResource | None,
    row: WorkflowOccurrence,
    at: datetime,
    deadline: datetime,
    logon_id: str,
    rng: random.Random,
    *,
    prepared_file: bool,
) -> RoutineResult:
    """Execute one bounded routine step from an eligible participant binding."""
    if action == "commitment":
        return RoutineResult(at, True)
    assert resource is not None
    if action == "open_file":
        return _open_file(
            generator, actor, resource, row, at, deadline, logon_id, prepared=prepared_file
        )
    if action in {"remote_diagnostic", "web_service_status", "mail_queue_status"}:
        return _remote_diagnostic(
            generator, actor, resource, at, rng, queue=action == "mail_queue_status"
        )

    if action in SERVER_ACTIONS and action != "web_health_probe":
        from evidenceforge.generation.workflow_server_actions import run_server_workflow_action

        return run_server_workflow_action(
            generator, actor, action, resource, row, at, deadline, logon_id, rng
        )

    target = actor.target
    path = resource.path
    image = actor.network_image
    if action == "sync_dependencies":
        target, path = actor.dependency_host, resource.dependency_path
    elif action == "package_refresh":
        target, path = actor.dependency_host or target, resource.dependency_path or path
        image = "/usr/bin/apt-get"
    elif action == "sync_repository":
        image = actor.build_image
    assert target is not None and path is not None
    locator = f"http://{target.hostname}{path}"
    if action == "sync_repository":
        assert resource.workspace is not None
        workspace = workflow_workspace_path(generator, actor, resource.workspace)
        argv = (image, "-C", str(workspace), "fetch", "origin")
        command = list2cmdline(argv) if actor.platform == "windows" else join(argv)
    elif action == "package_refresh":
        command = "apt-get update"
    elif "curl" in image:
        data = " --data 'action=confirm&source=workspace'" if action == "submit_form" else ""
        command = f"{quote(image)}{data} {quote(locator)}"
    else:
        # Browser submission itself is owned by the modeled HTTP request.
        command = f'"{image}" "{locator}"'
    pid, ready = _routine_tool(generator, actor, image, command, at, deadline, logon_id)
    if not pid:
        return RoutineResult(at, False, retry_at=ready if ready > at else None)

    payload = "Item,Status\nReference copy,Available\n" if action == "download" else ""
    response = _http_request(
        generator,
        actor,
        target,
        path,
        ready,
        pid,
        rng,
        post=action == "submit_form",
        download=payload,
        health_probe=action == "web_health_probe",
    )
    if not response.succeeded or not payload:
        return response
    assert resource.file is not None
    local = row.model_copy(
        update={
            "filename": resource.file,
            "file_path": generator._email_sender_attachment_path(
                actor.user, actor.system, resource.file
            ),
        }
    )
    updates = _publish_document(generator, actor, local, response.at, pid, payload)
    return RoutineResult(response.at, bool(updates), updates or {})
