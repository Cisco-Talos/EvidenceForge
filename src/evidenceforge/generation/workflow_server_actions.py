"""Run server workflow steps through their existing process, mail, and storage owners."""

from __future__ import annotations

from datetime import timedelta
from pathlib import PureWindowsPath
from shlex import quote
from subprocess import list2cmdline
from typing import TYPE_CHECKING

from evidenceforge.generation.actions.network_connection import NetworkConnectionIdentityCapture
from evidenceforge.generation.actions.smb_activity import (
    SmbActivityActionBundle,
    SmbActivityRequest,
)
from evidenceforge.generation.storage_world import CompiledStorageFile
from evidenceforge.generation.workflow_actions import send_workflow_mail
from evidenceforge.generation.workflow_routines import RoutineResult, _routine_tool
from evidenceforge.generation.workflow_timing import sample_workflow_seconds
from evidenceforge.models.scenario import SmbActivityEventSpec, SmbShareLocation
from evidenceforge.models.workflows import (
    SERVER_BACKUP_ACTIONS,
    SERVER_DATABASE_ACTIONS,
    SERVER_DIRECTORY_ACTIONS,
    SharedFileRevision,
    WorkflowBackupReceipt,
)
from evidenceforge.utils.rng import stable_hex_digest

if TYPE_CHECKING:
    from datetime import datetime
    from random import Random

    from evidenceforge.generation.activity.generator import ActivityGenerator
    from evidenceforge.generation.workflow_bindings import WorkflowParticipant
    from evidenceforge.models.scenario import System
    from evidenceforge.models.workflows import RoutineAction, WorkflowOccurrence, WorkflowResource


def _backup_step(
    generator: ActivityGenerator,
    actor: WorkflowParticipant,
    resource: WorkflowResource,
    row: WorkflowOccurrence,
    action: RoutineAction,
    at: datetime,
    deadline: datetime,
) -> RoutineResult:
    assert actor.backup_source is not None and resource.archive_share is not None
    copying = action == "backup_copy"
    if copying:
        seed = generator.state_manager.smb_current_file(actor.backup_source)
        if seed is None:
            return RoutineResult(at, False)
        suffix = stable_hex_digest("workflow-backup", row.occurrence_id, length=12)
        filename = PureWindowsPath(seed.path).name
        destination = SmbShareLocation(
            share=resource.archive_share, path=f"{row.work_date}-{suffix}-{filename}"
        )
        spec = SmbActivityEventSpec(
            operation="copy",
            purpose="backup",
            source=SmbShareLocation(share=seed.share, path=seed.path),
            destination=destination,
        )
        files: tuple[CompiledStorageFile, ...] = ()
    else:
        receipt = row.backup_receipt
        if receipt is None:
            return RoutineResult(at, False)
        archive = receipt.archive
        seed = CompiledStorageFile(
            file_id=archive.file_id,
            share=archive.share,
            path=archive.path,
            version=archive.version,
            size_bytes=receipt.size_bytes,
            mime_type=actor.backup_source.mime_type,
        )
        current = generator.state_manager.smb_current_file(seed, allow_seed=False)
        if current is None or (current.file_id, current.version, current.size_bytes) != (
            seed.file_id,
            seed.version,
            seed.size_bytes,
        ):
            return RoutineResult(at, False)
        spec = SmbActivityEventSpec(
            operation="read",
            purpose="backup",
            target=SmbShareLocation(share=seed.share, path=seed.path),
        )
        files = (current,)

    spec = spec.model_copy(
        update={
            "client_access": "windows_native" if actor.platform == "windows" else "smbclient",
            "smb_principal": actor.user.username,
        }
    )
    session = generator.generate_logon(
        actor.user,
        actor.system,
        at,
        logon_type=4,
        allow_local_session_reuse=False,
        lifecycle_group_id=f"{row.occurrence_id}:{row.step}",
    )
    if not session:
        return RoutineResult(at, False)
    completed_at = at + timedelta(seconds=1)
    bundle = SmbActivityActionBundle(
        generator,
        SmbActivityRequest(
            spec=spec,
            actor=actor.user,
            parent_system=actor.system,
            time=completed_at,
            client_logon_id=session,
            activity_source="baseline",
            files_override=files,
        ),
    )
    try:
        if copying:
            result = bundle.execute_transfer_before(deadline)
        else:
            preparation = bundle.prepare()
            result = bundle.execute(preparation) if preparation.closed_at < deadline else None
        if result is None:
            return RoutineResult(completed_at, False, retry_at=deadline + timedelta(seconds=3))
        completed_at = result.completed_at
        if not result.operations or any(item["outcome"] != "success" for item in result.operations):
            return RoutineResult(completed_at, False)
        if not copying:
            checked = result.operations[-1]
            verified = (checked["file_id"], checked["content_version"], checked["size_bytes"]) == (
                seed.file_id,
                seed.version,
                seed.size_bytes,
            )
            return RoutineResult(completed_at, verified)
        if len(result.operations) != 2:
            return RoutineResult(completed_at, False)
        source, archived = result.operations
        if source["size_bytes"] != archived["size_bytes"]:
            return RoutineResult(completed_at, False)
        receipt = WorkflowBackupReceipt(
            archive=SharedFileRevision(
                share=archived["share"],
                path=archived["path"],
                file_id=archived["file_id"],
                version=archived["content_version"],
            ),
            size_bytes=archived["size_bytes"],
        )
        return RoutineResult(completed_at, True, {"backup_receipt": receipt})
    finally:
        generator.generate_logoff(
            actor.user,
            actor.system,
            completed_at + timedelta(microseconds=1),
            session,
            logon_type=4,
            from_storyline=True,
        )


def _diagnostic_connection(
    generator: ActivityGenerator,
    actor: WorkflowParticipant,
    target: System,
    at: datetime,
    pid: int,
    port: int,
    service: str,
    rng: Random,
) -> RoutineResult:
    capture = NetworkConnectionIdentityCapture()
    generator.generate_connection(
        actor.system.ip,
        target.ip,
        at,
        dst_port=port,
        service=service,
        duration=sample_workflow_seconds(
            generator.timing_runtime, "server_diagnostic_duration", rng, 0.6, 2.1
        ),
        conn_state="SF",
        pid=pid,
        source_system=actor.system,
        hostname=target.hostname,
        emit_dns=True,
        preserve_dst_ip=True,
        identity_capture=capture,
    )
    transaction = capture.transaction
    if transaction is None or transaction.closed_at is None:
        return RoutineResult(at, False)
    return RoutineResult(transaction.closed_at, transaction.outcome == "success")


def _replication_probe(
    generator: ActivityGenerator,
    actor: WorkflowParticipant,
    action: RoutineAction,
    resource: WorkflowResource,
    at: datetime,
    deadline: datetime,
    logon_id: str,
    rng: Random,
) -> RoutineResult:
    primary = action in {"database_primary_status", "directory_primary_status"}
    target = actor.target if primary else actor.dependency_host
    assert target is not None
    directory = action in SERVER_DIRECTORY_ACTIONS
    image = actor.network_image
    if directory:
        argv = (image, "/showrepl", target.hostname)
        port = 135
        service = "dce_rpc"
    else:
        query = (
            "SELECT state FROM pg_stat_replication"
            if primary
            else "SELECT status FROM pg_stat_wal_receiver"
        )
        argv = (image, "-h", target.hostname, "-d", "postgres", "-c", query)
        port = 5432
        service = "postgresql"
    command = list2cmdline(argv) if actor.platform == "windows" else " ".join(map(quote, argv))
    pid, ready = _routine_tool(generator, actor, image, command, at, deadline, logon_id)
    if not pid:
        return RoutineResult(at, False)
    result = _diagnostic_connection(generator, actor, target, ready, pid, port, service, rng)
    if directory and result.succeeded:
        assert resource.rpc_port is not None
        result = _diagnostic_connection(
            generator,
            actor,
            target,
            result.at + timedelta(milliseconds=100),
            pid,
            resource.rpc_port,
            "dce_rpc",
            rng,
        )
    completed_at = generator._generate_bounded_foreground_process_termination(
        user=actor.user,
        system=actor.system,
        start_time=result.at,
        pid=pid,
        process_name=image,
        logon_id=logon_id,
        lifetime=(1, 2),
        rng=rng,
    )
    return RoutineResult(completed_at, result.succeeded)


def run_server_workflow_action(
    generator: ActivityGenerator,
    actor: WorkflowParticipant,
    action: RoutineAction,
    resource: WorkflowResource,
    row: WorkflowOccurrence,
    at: datetime,
    deadline: datetime,
    logon_id: str,
    rng: Random,
) -> RoutineResult:
    """Execute one committed server-workflow step and retain any cross-step receipt."""
    if action in SERVER_BACKUP_ACTIONS:
        return _backup_step(generator, actor, resource, row, action, at, deadline)
    if action in SERVER_DATABASE_ACTIONS or action in SERVER_DIRECTORY_ACTIONS:
        return _replication_probe(generator, actor, action, resource, at, deadline, logon_id, rng)
    assert action == "mail_delivery_probe"
    assert actor.target is not None and resource.probe_recipient is not None
    recipient = resource.probe_recipient.casefold()
    route = generator._plan_email_route(actor.user.email, [recipient], actor.system)
    if not route or route[0]["dst_system"].hostname != actor.target.hostname:
        return RoutineResult(at, False)
    suffix = stable_hex_digest("workflow-mail-probe", row.occurrence_id, length=10)
    delivered = send_workflow_mail(
        generator,
        actor,
        row.model_copy(update={"recipient": recipient}),
        f"Mail delivery probe {suffix}",
        "Scheduled internal delivery check.",
        at,
        deadline,
        logon_id,
    )
    if delivered is None:
        return RoutineResult(at, False)
    if delivered.defer_reason and not delivered.message_id:
        return RoutineResult(
            at, False, retry_at=delivered.retry_at or deadline + timedelta(seconds=3)
        )
    if delivered.outcome != "delivered" or delivered.delivered_at is None:
        return RoutineResult(at, False)
    return RoutineResult(
        delivered.delivered_at,
        True,
        {
            "message_id": delivered.message_id,
            "delivery_at": delivered.delivered_at,
            "recipient": recipient,
        },
    )
