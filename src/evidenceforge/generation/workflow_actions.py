"""Connect workflow steps to the existing process, artifact, and mail owners."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import PurePath, PurePosixPath, PureWindowsPath
from typing import TYPE_CHECKING

from evidenceforge.events.base import OccurrenceBuilder
from evidenceforge.events.contexts import AuthContext, FileContext, ProcessContext
from evidenceforge.generation.actions.network_connection import NetworkConnectionIdentityCapture
from evidenceforge.generation.workflow_documents import review_workflow_document
from evidenceforge.models.scenario import (
    EmailAttachmentSpec,
    EmailMessageEventSpec,
    SmbActivityEventSpec,
    SmbShareLocation,
)
from evidenceforge.models.workflows import ATTACHMENT_ACCESS_SECONDS, SharedFileRevision
from evidenceforge.utils.time import ensure_utc

if TYPE_CHECKING:
    from datetime import datetime

    from evidenceforge.events.content_identity import LocalArtifactVersionRecord
    from evidenceforge.generation.actions.email import EmailDeliveryResult
    from evidenceforge.generation.activity.generator import ActivityGenerator
    from evidenceforge.generation.deployment_registry import LocalArtifactPublishToken
    from evidenceforge.generation.storage_world import CompiledStorageFile
    from evidenceforge.generation.workflow_bindings import WorkflowActor
    from evidenceforge.models.workflows import WorkflowOccurrence


@dataclass(frozen=True, slots=True)
class SharedFileActionResult:
    """Result of one prepared workflow SMB action."""

    at: datetime
    reason: str
    revision: SharedFileRevision | None = None


def act_on_workflow_shared_file(
    generator: ActivityGenerator,
    actor: WorkflowActor,
    seed: CompiledStorageFile,
    at: datetime,
    deadline: datetime,
    logon_id: str,
    *,
    publish: bool,
    expected: SharedFileRevision | None,
) -> SharedFileActionResult:
    """Run an existing SMB update or read only while its file and window are valid."""
    current = generator.state_manager.smb_current_file(seed)
    if current is None:
        return SharedFileActionResult(at, "shared_file_unavailable")
    prepared = generator.prepare_smb_activity(
        spec=SmbActivityEventSpec(
            operation="update" if publish else "read",
            purpose="interactive",
            target=SmbShareLocation(share=current.share, path=current.path),
            path_style="mounted" if actor.smb_mapping else "unc",
            client_access="windows_native"
            if actor.platform == "windows"
            else ("auto" if actor.smb_mapping else "smbclient"),
            mapping=actor.smb_mapping,
        ),
        actor=actor.user,
        parent_system=actor.system,
        time=at,
        client_logon_id=logon_id,
        activity_source="baseline",
        files_override=(current,),
    )
    selected = prepared.prestates[0]
    selected_path = (selected.share.casefold(), selected.path.casefold())
    if selected.deleted or selected_path != (seed.share.casefold(), seed.path.casefold()):
        return SharedFileActionResult(at, "shared_file_unavailable")
    if expected is not None and (
        selected_path != (expected.share.casefold(), expected.path.casefold())
        or (selected.file_id, selected.version) != (expected.file_id, expected.version)
    ):
        return SharedFileActionResult(at, "published_revision_changed")
    if prepared.closed_at >= deadline:
        return SharedFileActionResult(deadline, "waiting_for_shared_file_window")
    result = generator.execute_prepared_smb_activity(prepared)
    if not result.operations or result.operations[0]["outcome"] != "success":
        return SharedFileActionResult(result.completed_at, "shared_file_action_unavailable")
    operation = result.operations[0]
    revision = SharedFileRevision(
        share=operation["share"],
        path=operation["path"],
        file_id=operation["file_id"],
        version=operation["content_version"],
    )
    return SharedFileActionResult(result.completed_at, "published" if publish else "read", revision)


def workflow_workspace_path(
    generator: ActivityGenerator,
    actor: WorkflowActor,
    name: str,
) -> PurePath:
    """Resolve a native workspace path for the simulated participant."""

    if actor.platform == "windows":
        return PureWindowsPath(
            generator._user_profile_directory(actor.user.username), "Projects", name
        )
    if actor.platform == "macos":
        return PurePosixPath("/Users", actor.user.username, "Projects", name)
    return PurePosixPath("/home", actor.user.username, "projects", name)


def current_workflow_document(
    generator: ActivityGenerator,
    participant: WorkflowActor,
    occurrence: WorkflowOccurrence,
) -> LocalArtifactVersionRecord | None:
    """Resolve the same local version that the current participant owns."""
    manager = generator._runtime_content_manager
    if manager is None or not occurrence.artifact_version:
        return None
    record = manager.resolve_record(
        participant.system.hostname,
        participant.user.username,
        occurrence.file_path,
        participant.platform,
    )
    if (
        record is None
        or record.artifact.artifact_version_id != occurrence.artifact_version
        or record.content.seed_ref != occurrence.attachment_sha256
        or hashlib.sha256(occurrence.payload.encode()).hexdigest() != occurrence.attachment_sha256
    ):
        return None
    return record


def open_workflow_attachment(
    generator: ActivityGenerator,
    participant: WorkflowActor,
    occurrence: WorkflowOccurrence,
    at: datetime,
) -> bool:
    """Record the editor opening the exact downloaded attachment, if available."""
    record = current_workflow_document(generator, participant, occurrence)
    if record is None:
        return False
    return generator._emit_email_endpoint_file_event(
        user=participant.user,
        system=participant.system,
        time=at,
        pid=occurrence.pid,
        path=occurrence.file_path,
        action="read",
        record=record,
    )


def save_workflow_document(
    generator: ActivityGenerator,
    participant: WorkflowActor,
    occurrence: WorkflowOccurrence,
    timestamp: datetime,
) -> dict[str, str] | None:
    """Commit one editor save after the sampled human work finishes."""
    if occurrence.original_message_id:
        if current_workflow_document(generator, participant, occurrence) is None:
            return None
        payload = review_workflow_document(occurrence.payload, participant.user.username)
    else:
        payload = occurrence.payload or (
            f"report,date,prepared_by\n{occurrence.assignment},{occurrence.work_date},{participant.user.username}\n"
        )
    return _publish_document(generator, participant, occurrence, timestamp, occurrence.pid, payload)


def _prepare_document_version(
    generator: ActivityGenerator,
    participant: WorkflowActor,
    occurrence: WorkflowOccurrence,
    timestamp: datetime,
    payload: str,
    image: str,
    *,
    mime_type: str = "text/csv",
) -> LocalArtifactPublishToken | None:
    user, system = participant.user, participant.system
    manager = generator._runtime_content_manager
    if manager is None:
        return None
    path = occurrence.file_path or generator._email_sender_attachment_path(
        user, system, occurrence.filename
    )
    digest = hashlib.sha256(payload.encode()).hexdigest()
    stage = occurrence.step
    if occurrence.workspace_progress is not None:
        stage = f"{stage}:{occurrence.workspace_progress.round}"
    previous = manager.resolve_record(system.hostname, user.username, path, participant.platform)
    action = "modify" if previous is not None else "create"
    version = previous.content.version + 1 if previous is not None else 1
    return manager.prepare_effect_publication(
        root_action_id=occurrence.occurrence_id,
        stable_source_id=f"{occurrence.occurrence_id}:{stage}",
        hostname=system.hostname,
        principal=user.username,
        platform=participant.platform,
        architecture=system.architecture,
        native_path=path,
        action=action,
        observed_at=timestamp,
        owner_kind="user",
        deployment_registry=generator.dispatcher.deployment_registry,
        actor_image=image,
        authored_size_bytes=len(payload.encode()),
        authored_mime_type=mime_type,
        authored_file_object_id=previous.content.file_object_id if previous is not None else "",
        authored_content_seed_ref=digest,
        content_version=version,
        artifact_version=version,
        retention=timedelta(hours=24),
    )


def _document_updates(token: LocalArtifactPublishToken, payload: str) -> dict[str, str]:
    return {
        "file_path": token.record.artifact.native_path,
        "artifact_version": token.record.artifact.artifact_version_id,
        "payload": payload,
        "attachment_sha256": token.record.content.seed_ref,
    }


def stage_workflow_fixture(
    generator: ActivityGenerator,
    participant: WorkflowActor,
    occurrence: WorkflowOccurrence,
    timestamp: datetime,
    *,
    image: str | None = None,
) -> dict[str, str] | None:
    """Provision a preexisting simulated fixture without generating a user file creation."""
    manager = generator._runtime_content_manager
    if manager is None:
        return None
    token = _prepare_document_version(
        generator,
        participant,
        occurrence,
        timestamp,
        occurrence.payload,
        image or participant.mail_client,
    )
    if token is None:
        return None
    with manager.registry.prepared_publication(token) as commit:
        commit.commit()
    return _document_updates(token, occurrence.payload)


def _publish_document(
    generator: ActivityGenerator,
    participant: WorkflowActor,
    occurrence: WorkflowOccurrence,
    timestamp: datetime,
    pid: int,
    payload: str,
    *,
    mime_type: str = "text/csv",
) -> dict[str, str] | None:
    """Publish one local artifact version with evidence owned by the live process."""
    user, system = participant.user, participant.system
    process = generator.state_manager.get_process_at(system.hostname, pid, timestamp)
    manager = generator._runtime_content_manager
    if (
        manager is None
        or process is None
        or process.username != user.username
        or (occurrence.process_id and process.ecar_object_id != occurrence.process_id)
    ):
        return None
    token = _prepare_document_version(
        generator, participant, occurrence, timestamp, payload, process.image, mime_type=mime_type
    )
    if token is None:
        return None
    record = token.record
    created = record.content.version == 1
    builder = OccurrenceBuilder(
        timestamp=timestamp,
        event_type="file_create" if created else "file_modify",
        src_host=generator._build_host_context(system),
        auth=AuthContext(username=user.username, logon_id=process.logon_id),
        process=ProcessContext(
            pid=process.pid,
            parent_pid=process.parent_pid,
            image=process.image,
            command_line=process.command_line,
            username=process.username,
            logon_id=process.logon_id,
            start_time=process.start_time,
        ),
        file=FileContext(
            path=record.artifact.native_path,
            action="create" if created else "modify",
            pid=process.pid,
            artifact_identity=record.artifact,
            content_identity=record.content,
            track_source_evidence=True,
        ),
    )
    with manager.registry.prepared_publication(token) as commit:
        prepared = generator.dispatcher.prepare_builder(builder, artifact_publications=(token,))
        commit.commit()
        generator.dispatcher.publish_prepared(prepared)
    return _document_updates(token, payload)


def save_workflow_source(
    generator: ActivityGenerator,
    actor: WorkflowActor,
    row: WorkflowOccurrence,
    at: datetime,
) -> dict[str, str] | None:
    """Publish the next synthetic source revision through the live editor."""

    assert row.workspace_progress is not None
    revision = row.workspace_progress.round
    if row.file_path.endswith(".ps1"):
        mime = "text/plain"
        payload = (
            f"$Values = 1..{revision + 2}\n"
            "$Summary = ($Values | Measure-Object -Sum).Sum\n"
            "if ($Summary -lt 6) { throw 'Unexpected summary' }\n"
            "$Summary\n"
        )
    elif row.file_path.endswith(".cs"):
        mime = "text/plain"
        payload = (
            "namespace Inventory;\n\n"
            f"internal static class Summary {{ internal const int Batch = {revision}; }}\n"
        )
    elif row.file_path.endswith(".py"):
        mime = "text/x-python"
        payload = (
            f"def summarize(values):\n    return sum(values[:{revision + 2}])\n\n"
            f"def test_summary():\n    assert summarize([1, 2, 3]) == 6\n"
        )
    else:
        mime = "text/x-c"
        payload = (
            "#include <stdio.h>\n\n"
            f'int main(void) {{ printf("Batch %d\\n", {revision}); return 0; }}\n'
        )
    return _publish_document(generator, actor, row, at, row.pid, payload, mime_type=mime)


def _mail_user_agent(actor: WorkflowActor) -> str:
    return "Thunderbird 115.0" if actor.platform == "linux" else "Microsoft Outlook"


def send_workflow_document(
    generator: ActivityGenerator,
    participant: WorkflowActor,
    occurrence: WorkflowOccurrence,
    timestamp: datetime,
    subject: str,
    deliver_before: datetime,
    *,
    handoff: bool = False,
    logon_id: str = "",
) -> EmailDeliveryResult | None:
    """Attach only the exact version still accessible through the sender's path."""

    user, system = participant.user, participant.system
    record = current_workflow_document(generator, participant, occurrence)
    if record is None:
        return None
    # A handoff or reply must target one actual mailbox, even if an address
    # also appears in the configured distribution-list vocabulary.
    if (handoff or occurrence.original_message_id) and generator._expand_email_recipients(
        [occurrence.recipient]
    ) != [occurrence.recipient.lower()]:
        return None
    if not generator._plan_email_route(user.email, [occurrence.recipient], system):
        return None
    result = generator.generate_email_message(
        spec=EmailMessageEventSpec(
            to=[occurrence.recipient],
            user_agent=_mail_user_agent(participant),
            subject=f"Re: {subject}"[:160] if occurrence.original_message_id else subject,
            body=(
                f"Attached is the {occurrence.document_title.lower()} for {occurrence.work_date}."
                if occurrence.document_title
                else "The current report is attached."
            ),
            attachments=[
                EmailAttachmentSpec(
                    filename=occurrence.filename,
                    content_type="text/csv",
                    size=len(occurrence.payload.encode()),
                    content=occurrence.payload,
                )
            ],
        ),
        actor=user,
        system=system,
        time=timestamp,
        workflow_attachment=record,
        workflow_client_image=participant.mail_client,
        workflow_client_logon_id=logon_id,
        deliver_before=deliver_before,
        in_reply_to=occurrence.original_message_id,
        explicit_recipient_access=handoff or bool(occurrence.original_message_id),
    )
    if result.defer_reason or (result.outcome == "delivered" and result.delivered_at is not None):
        return result
    return None


def send_workflow_mail(
    generator: ActivityGenerator,
    actor: WorkflowActor,
    occurrence: WorkflowOccurrence,
    subject: str,
    body: str,
    at: datetime,
    deadline: datetime,
    logon_id: str,
) -> EmailDeliveryResult | None:
    """Submit one plain message to the other participant's actual mailbox."""

    if generator._expand_email_recipients([occurrence.recipient]) != [
        occurrence.recipient.lower()
    ] or not generator._plan_email_route(actor.user.email, [occurrence.recipient], actor.system):
        return None
    thread = occurrence.mail_thread
    return generator.generate_email_message(
        spec=EmailMessageEventSpec(
            to=[occurrence.recipient],
            user_agent=_mail_user_agent(actor),
            subject=f"Re: {subject}"[:160] if thread else subject,
            body=body,
        ),
        actor=actor.user,
        system=actor.system,
        time=at,
        workflow_client_image=actor.mail_client,
        workflow_client_logon_id=logon_id,
        deliver_before=deadline,
        in_reply_to=thread[-1] if thread else "",
        references=thread,
        explicit_recipient_access=True,
    )


@dataclass(frozen=True, slots=True)
class WorkflowReceiveResult:
    """The disposition of a modeled attachment retrieval attempt."""

    outcome: str
    at: datetime
    updates: dict[str, str] = field(default_factory=dict)
    client_pid: int = 0


def receive_workflow_document(
    generator: ActivityGenerator,
    actor: WorkflowActor,
    occurrence: WorkflowOccurrence,
    at: datetime,
    boundary: datetime,
    logon_id: str,
) -> WorkflowReceiveResult:
    """Download the delivered revision through the recipient's actual mailbox."""

    if (
        not occurrence.original_message_id
        or occurrence.delivery_at is None
        or occurrence.delivery_at > at
        or hashlib.sha256(occurrence.payload.encode()).hexdigest()
        != occurrence.original_attachment_sha256
    ):
        return WorkflowReceiveResult("attachment_unavailable", at)
    result = access_workflow_mail(
        generator, actor, occurrence.original_message_id, at, boundary, logon_id
    )
    if result.outcome != "received":
        return result
    updates = _publish_document(
        generator, actor, occurrence, result.at, result.client_pid, occurrence.payload
    )
    if updates is None:
        return WorkflowReceiveResult("attachment_unavailable", result.at)
    return WorkflowReceiveResult("received", result.at, updates | result.updates)


def access_workflow_mail(
    generator: ActivityGenerator,
    actor: WorkflowActor,
    message_id: str,
    at: datetime,
    boundary: datetime,
    logon_id: str,
) -> WorkflowReceiveResult:
    """Access a delivered message with its recipient's qualified client and mailbox."""

    user, system = actor.user, actor.system
    server_name = generator._email_server_for_user_address(user.email.lower())
    server = generator._email_system_for_server_name(server_name)
    config = generator._email_servers_by_name()[server_name]
    if "imaps" not in (server.services or []):
        return WorkflowReceiveResult("mailbox_unavailable", at)
    pid, _ = generator._ensure_email_client_process(
        user=user,
        system=system,
        time=at,
        image=actor.mail_client,
        command_line=generator._email_access_process_command_line(
            actor.mail_client,
            protocol="imaps",
            server_hostname=generator._email_server_fqdn(server.hostname),
        ),
        requires_live_owner=True,
        workflow_logon_id=logon_id,
    )
    if pid <= 0:
        retry_at = generator.next_application_process_start(
            user, system, actor.mail_client, at, logon_id=logon_id
        )
        if retry_at is not None:
            return WorkflowReceiveResult("waiting_for_mail_client", retry_at)
        return WorkflowReceiveResult("waiting_for_mail_client", boundary)
    process = generator.state_manager.get_process(system.hostname, pid)
    if process is None:
        return WorkflowReceiveResult("waiting_for_mail_client", boundary)
    started = ensure_utc(
        max(at, (process.executed_at or process.start_time) + timedelta(microseconds=1))
    )
    # Complete the access within this pass and the visible session, including TLS closure.
    if started + timedelta(seconds=ATTACHMENT_ACCESS_SECONDS + 1) >= boundary:
        return WorkflowReceiveResult("waiting_for_mailbox_window", boundary)
    capture = NetworkConnectionIdentityCapture()
    uid = generator.generate_email_access(
        user=user,
        system=system,
        server=server,
        time=started,
        platform=config.platform,
        protocol="imaps",
        duration=ATTACHMENT_ACCESS_SECONDS,
        user_agent=_mail_user_agent(actor),
        message_ids=(message_id,),
        client_pid=pid,
        capture=capture,
    )
    transport = capture.transaction
    if transport is None or transport.outcome != "success" or transport.closed_at is None:
        return WorkflowReceiveResult("mailbox_unavailable", started)
    return WorkflowReceiveResult("received", transport.closed_at, {"mailbox_uid": uid}, pid)
