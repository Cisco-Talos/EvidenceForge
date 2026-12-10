"""Connect the Windows workflow to the existing process, artifact, and mail owners."""

from __future__ import annotations

import hashlib
from datetime import timedelta
from typing import TYPE_CHECKING

from evidenceforge.events.base import OccurrenceBuilder
from evidenceforge.events.contexts import AuthContext, FileContext, ProcessContext
from evidenceforge.models.scenario import EmailAttachmentSpec, EmailMessageEventSpec

if TYPE_CHECKING:
    from datetime import datetime

    from evidenceforge.generation.actions.email import EmailDeliveryResult
    from evidenceforge.generation.activity.generator import ActivityGenerator
    from evidenceforge.generation.workflow_bindings import WorkflowParticipant
    from evidenceforge.models.workflows import WorkflowOccurrence


def save_workflow_document(
    generator: ActivityGenerator,
    participant: WorkflowParticipant,
    occurrence: WorkflowOccurrence,
    timestamp: datetime,
) -> dict[str, str] | None:
    """Commit one editor save after the sampled human work finishes."""

    user, system = participant.user, participant.system
    process = generator.state_manager.get_process_at(system.hostname, occurrence.pid, timestamp)
    identity = generator.state_manager.get_process_identity_at(
        system.hostname, occurrence.pid, timestamp
    )
    if process is None or identity is None or identity.object_id != occurrence.process_id:
        return None
    manager = generator._runtime_content_manager
    if manager is None:
        return None
    path = generator._email_sender_attachment_path(user, system, occurrence.filename)
    payload = occurrence.payload or (
        f"report,date,prepared_by\n{occurrence.assignment},{occurrence.work_date},{user.username}\n"
    )
    digest = hashlib.sha256(payload.encode()).hexdigest()
    previous = manager.resolve_record(system.hostname, user.username, path, "windows")
    action = "modify" if previous is not None else "create"
    version = previous.content.version + 1 if previous is not None else 1
    token = manager.prepare_effect_publication(
        root_action_id=occurrence.occurrence_id,
        stable_source_id=f"{occurrence.occurrence_id}:{occurrence.step}",
        hostname=system.hostname,
        principal=user.username,
        platform="windows",
        architecture=system.architecture,
        native_path=path,
        action=action,
        observed_at=timestamp,
        owner_kind="user",
        deployment_registry=generator.dispatcher.deployment_registry,
        actor_image=process.image,
        authored_size_bytes=len(payload.encode()),
        authored_mime_type="text/csv",
        authored_file_object_id=previous.content.file_object_id if previous is not None else "",
        authored_content_seed_ref=digest,
        content_version=version,
        artifact_version=version,
        retention=timedelta(hours=24),
    )
    if token is None:
        return None
    record = token.record
    builder = OccurrenceBuilder(
        timestamp=timestamp,
        event_type="file_modify" if previous is not None else "file_create",
        src_host=generator._build_host_context(system),
        auth=AuthContext(username=user.username, logon_id=occurrence.logon_id),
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
            path=path,
            action=action,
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
    return {
        "file_path": path,
        "artifact_version": record.artifact.artifact_version_id,
        "payload": payload,
        "attachment_sha256": digest,
    }


def send_workflow_document(
    generator: ActivityGenerator,
    participant: WorkflowParticipant,
    occurrence: WorkflowOccurrence,
    timestamp: datetime,
    subject: str,
    deliver_before: datetime,
) -> EmailDeliveryResult | None:
    """Attach only the exact version still accessible through the sender's path."""

    manager = generator._runtime_content_manager
    user, system = participant.user, participant.system
    if manager is None or not occurrence.artifact_version:
        return None
    record = manager.resolve_record(system.hostname, user.username, occurrence.file_path, "windows")
    if (
        record is None
        or record.artifact.artifact_version_id != occurrence.artifact_version
        or record.content.seed_ref != occurrence.attachment_sha256
        or hashlib.sha256(occurrence.payload.encode()).hexdigest() != occurrence.attachment_sha256
    ):
        return None
    if not generator._plan_email_route(user.email, [occurrence.recipient], system):
        return None
    result = generator.generate_email_message(
        spec=EmailMessageEventSpec(
            to=[occurrence.recipient],
            user_agent="Microsoft Outlook",
            subject=subject,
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
        deliver_before=deliver_before,
    )
    if result.defer_reason or (result.outcome == "delivered" and result.delivered_at is not None):
        return result
    return None
