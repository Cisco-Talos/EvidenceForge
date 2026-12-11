# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# SPDX-License-Identifier: MIT

"""Emitter for EDR/XDR host telemetry in eCAR format."""

import json
from datetime import datetime
from typing import Any

from evidenceforge.events.base import CanonicalOccurrence
from evidenceforge.events.collection_policy import CollectionCapability, ProjectionRole
from evidenceforge.events.contexts import HostContext
from evidenceforge.events.evidence_source_rules import (
    ecar_file_object_id,
    ecar_flow_endpoint_fields,
    ecar_samba_session,
    ecar_samba_session_reference,
    endpoint_local_destination_ip,
)
from evidenceforge.events.identity import ProcessIdentity, ThreadIdentity
from evidenceforge.events.network import NetworkTransactionPlan
from evidenceforge.generation.emitters.host_base import HostMultiplexEmitter
from evidenceforge.generation.macos_audit_identity import MacosAuditIdentityLedger
from evidenceforge.generation.source_timing import (
    compatibility_ecar_flow_identity_deadline,
    compatibility_endpoint_event_times,
    ecar_flow_identity_key,
    ecar_flow_render_key,
    ecar_process_render_key,
    finalized_endpoint_event_times,
)
from evidenceforge.utils.rng import stable_uuid

_ECAR_SORT_PRIORITY = {
    ("USER_SESSION", "LOGIN"): 0,
    ("PROCESS", "CREATE"): 1,
    ("MODULE", "LOAD"): 2,
    ("REGISTRY", "MODIFY"): 3,
    ("FILE", "CREATE"): 4,
    ("FILE", "READ"): 5,
    ("FILE", "WRITE"): 6,
    ("FLOW", "CONNECT"): 7,
    ("PROCESS", "OPEN"): 8,
    ("THREAD", "REMOTE_CREATE"): 9,
    ("PROCESS", "TERMINATE"): 10,
    ("USER_SESSION", "LOGOUT"): 11,
}

_ECAR_FAILURE_REASON_BY_SUBSTATUS = {
    "0xc0000064": "unknown_user",
    "0xc000006a": "bad_password",
    "0xc0000072": "account_disabled",
    "0xc0000234": "account_locked",
}

_ECAR_FAILURE_REASON_BY_WINDOWS_CODE = {
    "%%2307": "account_locked",
    "%%2313": "authentication_failure",
}


def _ecar_sort_key(line: str) -> tuple[int, int, str]:
    """Extract timestamp_ms for chronological per-host eCAR output sorting."""
    try:
        record = json.loads(line)
        priority = _ECAR_SORT_PRIORITY.get((record.get("object"), record.get("action")), 50)
        properties = record.get("properties", {})
        # Native generations are resolved after immutable journal admission.
        # Tie ordering must depend on the stable occurrence, not a late-bound field.
        tie = (
            str(record.get("id", ""))
            if any(key in properties for key in ("pid_version", "previous_pid_version"))
            else line
        )
        return int(record.get("timestamp_ms", 0)), priority, tie
    except (TypeError, ValueError, json.JSONDecodeError):
        return 0, 50, line


def _ecar_failed_logon_reason(auth: Any, os_category: str) -> str:
    """Map native failed-auth codes into stable eCAR reason vocabulary."""
    if os_category != "windows":
        return "bad_password"
    substatus = str(getattr(auth, "failure_substatus", "") or "").lower()
    if substatus in _ECAR_FAILURE_REASON_BY_SUBSTATUS:
        return _ECAR_FAILURE_REASON_BY_SUBSTATUS[substatus]
    reason = str(getattr(auth, "failure_reason", "") or "")
    return _ECAR_FAILURE_REASON_BY_WINDOWS_CODE.get(reason, "authentication_failure")


def _ecar_flow_endpoint_properties(
    net: NetworkTransactionPlan,
    *,
    dst_ip: str | None = None,
    direction: str,
) -> dict[str, Any]:
    """Return source-native FLOW endpoint properties for eCAR rendering."""
    endpoints = ecar_flow_endpoint_fields(
        net.protocol, net.src_ip, net.src_port, dst_ip or net.dst_ip, net.dst_port
    )
    return {
        "src_ip": endpoints.pop("src_ip"),
        "dst_ip": endpoints.pop("dst_ip"),
        "protocol": net.protocol,
        "direction": direction,
        **endpoints,
    }


def _ecar_remote_auth_transport_properties(event: CanonicalOccurrence) -> dict[str, Any]:
    """Return the exact primary transport view for a remote authentication."""

    remote_auth = event.remote_auth
    transport = remote_auth.primary_transport if remote_auth is not None else None
    if transport is None:
        return {}
    tuple_view = transport.tuple
    return {
        "src_ip": tuple_view.src_ip,
        "src_port": tuple_view.src_port,
        "dst_ip": tuple_view.dst_ip,
        "dst_port": tuple_view.dst_port,
        "protocol": tuple_view.protocol,
    }


def _is_linux_smb_event(event: CanonicalOccurrence) -> bool:
    """Return whether eCAR is projecting a session owned by a Samba server."""
    host = event.dst_host
    auth = event.auth
    smb = event.smb
    return host is not None and ecar_samba_session(
        host.os_category,
        auth.session_kind if auth is not None else None,
        smb.provider if smb is not None else None,
        smb.server_platform if smb is not None else None,
    )


def _ecar_session_principal(event: CanonicalOccurrence) -> str:
    """Return the authenticated SMB principal without changing other sessions."""
    auth = event.auth
    if auth is None:
        return ""
    if _is_linux_smb_event(event):
        return auth.smb_principal or auth.username
    return auth.username


def _ecar_non_windows_session_type(event: CanonicalOccurrence) -> str:
    """Return an OS-native session label for non-Windows eCAR sessions."""
    if _is_linux_smb_event(event):
        return "smb"
    if event.event_type == "ssh_session" or (
        event.auth is not None
        and (event.auth.session_kind == "ssh" or event.auth.auth_protocol == "ssh")
    ):
        return "ssh"
    if event.event_type == "failed_logon":
        source_ip = _ecar_session_source_ip(event)
        if source_ip and source_ip != "-":
            return "remote"
    logon_type = getattr(event.auth, "logon_type", 0)
    if logon_type == 5:
        return "service"
    source_ip = _ecar_session_source_ip(event)
    if source_ip == "-":
        return "local"
    if logon_type == 10:
        return "ssh"
    if logon_type == 3:
        return "remote"
    if logon_type in {2, 7, 11}:
        return "local"
    return "session"


def _ecar_session_source_ip(event: CanonicalOccurrence) -> str:
    """Return a source IP suitable for endpoint USER_SESSION telemetry."""
    source_ip = str(getattr(event.auth, "source_ip", "") or "")
    if not source_ip or source_ip == "-":
        return "-"
    host = event.dst_host
    if (
        host is not None
        and source_ip == getattr(host, "ip", "")
        and not (
            event.auth is not None
            and (event.auth.session_kind == "ssh" or event.auth.auth_protocol == "ssh")
        )
    ):
        return "-"
    return source_ip


class EcarEmitter(HostMultiplexEmitter):
    """Emitter for eCAR (extended Cyber Analytics Repository) format.

    Per-host FQDN directory routing: each host gets its own ecar.json.

    Dual-host model: connection events emit OUTBOUND on src_host and
    INBOUND on dst_host.  Other events use the appropriate host per
    event type (dst_host for logon, src_host for process, etc.).
    """

    _log_filename = "ecar.json"
    _flat_filename = "ecar.json"
    _sort_flat_file = True
    _sort_key = staticmethod(_ecar_sort_key)
    _defer_sorted_flush_until_close = True
    _external_sorting = True
    supports_exact_projection_publication = True

    _supported_types: set[str] = {
        "logon",
        "machine_logon",
        "logoff",
        "failed_logon",
        "process_create",
        "process_fork",
        "process_exec",
        "process_audit_bind",
        "process_privilege_drop",
        "process_service_drop",
        "process_job_control",
        "process_terminate",
        "system_process_create",
        "ssh_session",
        "connection",
        "file_read",
        "file_create",
        "file_modify",
        "file_delete",
        "file_rename",
        "file_close",
        "file_open",
        "registry_modify",
        "image_load",
        "create_remote_thread",
        "process_access",
        "service_installed",
        "smb_file_read",
        "smb_file_write",
        "smb_file_rename",
        "smb_file_delete",
        "smb_directory_enumeration",
    }

    def can_handle(self, event: CanonicalOccurrence) -> bool:
        """eCAR handles events regardless of OS (cross-platform EDR).

        Firewall deny events are excluded — the firewall blocked the
        connection before it reached the endpoint, so the EDR wouldn't see it.
        """
        from evidenceforge.events.evidence_source_rules import (
            semantic_source_admission,
            source_admission_facts,
        )

        return event.event_type in self._supported_types and semantic_source_admission(
            "ecar", str(event.event_type), source_admission_facts(event)
        )

    def emit(self, event: CanonicalOccurrence) -> None:
        """Dispatch to per-type render method."""
        renderer = {
            "logon": self._render_logon,
            "machine_logon": self._render_logon,
            "logoff": self._render_logoff,
            "failed_logon": self._render_failed_logon,
            "process_create": self._render_process_create,
            "process_fork": self._render_process_create,
            "process_exec": self._render_process_transition,
            "process_audit_bind": self._render_process_transition,
            "process_privilege_drop": self._render_process_transition,
            "process_service_drop": self._render_process_transition,
            "process_job_control": self._render_process_transition,
            "process_terminate": self._render_process_terminate,
            "system_process_create": self._render_process_create,  # Same rendering
            "ssh_session": self._render_logon,  # SSH session = LOGIN event in EDR
            "connection": self._render_connection,
            "file_read": self._render_file_event,
            "file_create": self._render_file_event,
            "file_modify": self._render_file_event,
            "file_delete": self._render_file_event,
            "file_rename": self._render_file_event,
            "file_close": self._render_file_event,
            "file_open": self._render_file_event,
            "registry_modify": self._render_registry_event,
            "image_load": self._render_module_event,
            "create_remote_thread": self._render_create_remote_thread,
            "process_access": self._render_process_access,
            "service_installed": self._render_service_installed,
            "smb_file_read": self._render_smb_file_event,
            "smb_file_write": self._render_smb_file_event,
            "smb_file_rename": self._render_smb_file_event,
            "smb_file_delete": self._render_smb_file_event,
            "smb_directory_enumeration": self._render_smb_client_file_companion,
        }.get(event.event_type)
        if renderer is None:
            raise NotImplementedError(f"EcarEmitter: no render method for {event.event_type}")
        renderer(event)

    @staticmethod
    def _host_fqdn(host: HostContext | None) -> str:
        """Extract FQDN from a HostContext for per-host routing."""
        if host:
            return host.fqdn or host.hostname
        return ""

    @staticmethod
    def _host_name(host: HostContext | None) -> str:
        """Extract hostname from a HostContext."""
        return host.hostname if host else ""

    @staticmethod
    def _render_timestamp(
        event: CanonicalOccurrence,
        host: HostContext | None,
        phase: str = "base",
    ) -> datetime:
        """Return the frozen eCAR time, with isolated direct-emitter compatibility."""

        hostname = host.hostname if host is not None else ""
        finalized = finalized_endpoint_event_times(event, "ecar", hostname, phase)
        if finalized is None:
            finalized = compatibility_endpoint_event_times(event, "ecar", hostname, phase)
        return finalized[1]

    @staticmethod
    def _apply_edr_context(event_data: dict[str, Any], event: CanonicalOccurrence) -> None:
        """Project canonical identity roles into eCAR."""
        plan = event.identity_plan
        if plan is not None:
            if isinstance(plan.subject, ProcessIdentity) and plan.subject.job_control is not None:
                event_data["process_group_id"] = plan.subject.job_control.pgid
                event_data["posix_session_id"] = plan.subject.job_control.session.sid
            if plan.object_id:
                event_data["objectID"] = plan.object_id
            if plan.actor_id:
                event_data["actorID"] = plan.actor_id
            if (
                isinstance(plan.subject, ThreadIdentity)
                and event.event_type != "create_remote_thread"
            ):
                event_data["tid"] = plan.subject.tid
            elif (
                isinstance(plan.subject, ProcessIdentity)
                and event.event_type
                in {
                    "process_create",
                    "system_process_create",
                    "process_terminate",
                    "process_fork",
                    "process_exec",
                    "process_audit_bind",
                    "process_privilege_drop",
                    "process_service_drop",
                    "process_job_control",
                }
                and plan.subject.primary_thread is not None
            ):
                event_data["tid"] = plan.subject.primary_thread.tid
            EcarEmitter._apply_explicit_identity_roles(event_data, event)

    @staticmethod
    def _apply_explicit_identity_roles(
        event_data: dict[str, Any],
        event: CanonicalOccurrence,
    ) -> None:
        """Render optional symmetric source/target process identity fields."""

        plan = event.identity_plan
        if plan is None:
            return
        source = plan.actor if isinstance(plan.actor, ProcessIdentity) else None
        target = plan.target if isinstance(plan.target, ProcessIdentity) else None
        if source is not None:
            event_data.update(
                {
                    "source_process_uuid": source.object_id,
                    "source_pid": str(source.pid),
                    "source_image_path": source.image,
                    "source_principal": source.principal,
                    "src_pid": str(source.pid),
                }
            )
            source_tid = -1
            if event.process_access is not None:
                source_tid = event.process_access.source_thread_id
            elif event.remote_thread is not None:
                source_tid = event.remote_thread.source_thread_id
            if source_tid >= 0:
                event_data["source_tid"] = str(source_tid)
                event_data["src_tid"] = str(source_tid)
        if target is not None:
            event_data.update(
                {
                    "target_process_uuid": target.object_id,
                    "target_pid": str(target.pid),
                    "target_image_path": target.image,
                    "target_principal": target.principal,
                }
            )
        if isinstance(plan.subject, ThreadIdentity):
            if source is not None and plan.subject.process_object_id == source.object_id:
                event_data["source_tid"] = str(plan.subject.tid)
                event_data["src_tid"] = str(plan.subject.tid)
            if target is not None and plan.subject.process_object_id == target.object_id:
                event_data["target_tid"] = str(plan.subject.tid)
                event_data["tgt_tid"] = str(plan.subject.tid)

    @staticmethod
    def _apply_flow_actor(
        event_data: dict[str, Any],
        process: ProcessIdentity,
    ) -> None:
        """Project only the host-local actor onto a source-native FLOW row."""

        event_data["actorID"] = process.object_id

    @staticmethod
    def _apply_session_properties(event_data: dict[str, Any], event: CanonicalOccurrence) -> None:
        """Copy durable source-native session identifiers onto session-owned rows."""
        auth = event.auth
        process = event.process
        if auth is not None and _is_linux_smb_event(event):
            auth_session_ref = ecar_samba_session_reference(
                auth.auth_session_ref, event.smb.session_id if event.smb is not None else None
            )
            if auth_session_ref:
                event_data["auth_session_ref"] = auth_session_ref
                event_data["session_id"] = auth_session_ref
            if auth.auth_protocol:
                event_data["auth_protocol"] = auth.auth_protocol
            if auth.account_scope:
                event_data["account_scope"] = auth.account_scope
            if auth.effective_uid is not None:
                event_data["effective_uid"] = auth.effective_uid
            if auth.effective_gid is not None:
                event_data["effective_gid"] = auth.effective_gid
            if event_data.get("object") == "USER_SESSION":
                event_data["session_type"] = "smb"
            return
        if (
            event_data.get("object") == "PROCESS"
            and event.src_host is not None
            and event.src_host.os_category == "macos"
            and event.identity_plan is not None
            and isinstance(event.identity_plan.subject, ProcessIdentity)
        ):
            credentials = event.identity_plan.subject.credentials
            if (
                credentials is not None
                and credentials.audit_session_id is not None
                and credentials.has_no_authenticated_audit_origin
            ):
                # The internal reservation owns startup and cleanup. Native
                # observations acquire the user logon only at audit binding.
                return
        logon_id = ""
        if auth is not None:
            logon_id = auth.logon_id
        if not logon_id and process is not None:
            logon_id = getattr(process, "logon_id", "") or ""
        if logon_id:
            event_data["logon_id"] = logon_id
        if auth is not None and auth.session_id:
            event_data["session_id"] = auth.session_id
        if auth is not None and auth.logon_guid:
            event_data["logon_guid"] = auth.logon_guid

    @staticmethod
    def _apply_process_provenance(event_data: dict[str, Any], process: Any | None) -> None:
        """Copy known process provenance onto dependent source-native eCAR rows."""
        if process is None:
            return
        image = str(getattr(process, "image", "") or "")
        if image and not event_data.get("image_path"):
            event_data["image_path"] = image
        command_line = str(getattr(process, "command_line", "") or "")
        if command_line and not event_data.get("command_line"):
            event_data["command_line"] = command_line

    @staticmethod
    def _stable_record_uuid(
        kind: str,
        event_data: dict[str, Any],
        timestamp_ms: int,
        *extra: object,
    ) -> str:
        """Return a stable UUID for eCAR fields that are source-generated."""
        comparable = {
            key: value
            for key, value in event_data.items()
            if key not in {"id", "objectID", "actorID", "_host_fqdn", "timestamp"}
        }
        comparable["timestamp_ms"] = timestamp_ms
        payload = json.dumps(comparable, sort_keys=True, default=str, separators=(",", ":"))
        return stable_uuid(f"ecar-{kind}", payload, *extra)

    def _emit_canonical_event(
        self,
        event_data: dict[str, Any],
        event: CanonicalOccurrence,
    ) -> None:
        """Render one eCAR observation from its canonical occurrence identity."""

        if event.occurrence_id:
            event_data["_occurrence_id"] = event.occurrence_id
        self.emit_event(event_data)

    def _render_logon(self, event: CanonicalOccurrence) -> None:
        """Render eCAR USER_SESSION/LOGIN event (logged on dst_host)."""
        host = event.dst_host
        event_data = {
            "timestamp": self._session_timestamp(event, host, "login"),
            "hostname": self._host_name(host),
            "object": "USER_SESSION",
            "action": "LOGIN",
            "principal": _ecar_session_principal(event),
            "src_ip": _ecar_session_source_ip(event),
            "outcome": "success",
            "_host_fqdn": self._host_fqdn(host),
        }
        if event_data["src_ip"] != "-" and event.auth.source_port:
            event_data["src_port"] = event.auth.source_port
        event_data.update(_ecar_remote_auth_transport_properties(event))
        if getattr(host, "os_category", "") == "windows":
            event_data["logon_type"] = event.auth.logon_type
            if event.auth.logon_type == 9:
                event_data["outbound_principal"] = event.auth.outbound_username
                event_data["outbound_domain"] = event.auth.outbound_domain
                event_data["cloned_from_logon_id"] = event.auth.cloned_from_logon_id
        else:
            event_data["session_type"] = _ecar_non_windows_session_type(event)
        self._apply_session_properties(event_data, event)
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _render_smb_client_file_companion(self, event: CanonicalOccurrence) -> None:
        """Fan out source-native client FILE views from the same SMB occurrence."""

        envelope = event._projection_envelope
        if envelope is not None and envelope.role is ProjectionRole.DESTINATION_ENDPOINT:
            return

        smb = event.smb
        host = event.src_host
        if smb is None or host is None:
            return
        local_process = event.process
        local_identity = None
        state_manager = getattr(self, "_state_manager", None)
        if state_manager is not None and local_process is not None:
            local_identity = state_manager.get_process_identity(host.hostname, local_process.pid)
        if local_identity is None:
            plan = event.identity_plan
            actor = (
                plan.actor if plan is not None and isinstance(plan.actor, ProcessIdentity) else None
            )
            if (
                actor is not None
                and actor.hostname == host.hostname
                and (local_process is None or actor.pid == local_process.pid)
            ):
                local_identity = actor
        copy_or_move = smb.operation in {"copy", "move"}
        source_is_client = bool(smb.local_path) and smb.phase == "write" and copy_or_move
        destination_is_client = bool(smb.local_path) and smb.phase == "read" and copy_or_move
        mounted_action = {
            "directory_enumeration": "READ",
            "read": "READ",
            "write": "CREATE" if smb.operation == "create" else "WRITE",
            "rename": "RENAME",
            "delete": "DELETE",
        }.get(smb.phase)
        mounted_operation = bool(
            not source_is_client
            and not destination_is_client
            and (not copy_or_move or smb.phase == "rename")
            and (smb.client_access, host.os_category)
            in {("cifs_mount", "linux"), ("macos_mount", "macos")}
            and smb.client_path.startswith("/")
            and local_process is not None
            and local_process.pid > 0
            and mounted_action is not None
        )
        if not source_is_client and not destination_is_client and not mounted_operation:
            return
        if mounted_operation:
            local_timestamp = self._render_timestamp(event, host, "client_file")
            action = mounted_action
            file_path = smb.client_path
        else:
            local_timestamp = self._render_timestamp(event, host, "client_file")
            action = "READ" if source_is_client else "CREATE"
            file_path = smb.local_path
        if local_process is not None and local_process.username:
            local_principal = local_process.username
        elif local_identity is not None:
            local_principal = local_identity.principal
        else:
            local_principal = ""
        local_event = {
            "timestamp": local_timestamp,
            "hostname": self._host_name(host),
            "object": "FILE",
            "action": action,
            "pid": local_process.pid if local_process is not None else -1,
            "principal": local_principal,
            "file_path": file_path,
            "file_object_id": (
                smb.local_file_id
                or stable_uuid(
                    "smb-client-file",
                    host.hostname,
                    file_path,
                    smb.file_id,
                    smb.content_version,
                )
            ),
            "content_version": smb.local_content_version or smb.content_version,
            "_host_fqdn": self._host_fqdn(host),
        }
        if action == "RENAME" and smb.previous_client_path:
            local_event["source_file_path"] = smb.previous_client_path
        local_logon_id = (
            local_process.logon_id
            if local_process is not None and local_process.logon_id
            else local_identity.logon_id
            if local_identity is not None
            else ""
        )
        if host.os_category == "windows" and local_logon_id:
            local_event["logon_id"] = local_logon_id
        self._apply_process_provenance(local_event, local_process)
        self._apply_edr_context(local_event, event)
        for key in (
            "target_process_uuid",
            "target_pid",
            "target_image_path",
            "target_principal",
            "target_tid",
            "tgt_tid",
        ):
            local_event.pop(key, None)
        if local_identity is None:
            local_event.pop("actorID", None)
        else:
            local_event["actorID"] = local_identity.object_id
            local_event["pid"] = local_identity.pid
            self._apply_process_provenance(local_event, local_identity)
        local_event["objectID"] = local_event["file_object_id"]
        self._emit_canonical_event(local_event, event)
        if source_is_client and smb.operation == "move":
            delete_event = {
                **local_event,
                "timestamp": self._render_timestamp(event, host, "client_delete"),
                "action": "DELETE",
            }
            self._emit_canonical_event(delete_event, event)

    def _render_logoff(self, event: CanonicalOccurrence) -> None:
        """Render eCAR USER_SESSION/LOGOUT event (logged on dst_host)."""
        host = event.dst_host
        event_data = {
            "timestamp": self._session_timestamp(event, host, "logout"),
            "hostname": self._host_name(host),
            "object": "USER_SESSION",
            "action": "LOGOUT",
            "principal": _ecar_session_principal(event),
            "_host_fqdn": self._host_fqdn(host),
        }
        source_ip = _ecar_session_source_ip(event)
        if source_ip != "-":
            event_data["src_ip"] = source_ip
        if source_ip != "-" and event.auth.source_port:
            event_data["src_port"] = event.auth.source_port
        if getattr(host, "os_category", "") == "windows":
            event_data["logon_type"] = event.auth.logon_type
        else:
            event_data["session_type"] = _ecar_non_windows_session_type(event)
        self._apply_session_properties(event_data, event)
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _render_failed_logon(self, event: CanonicalOccurrence) -> None:
        """Render eCAR failed USER_SESSION/LOGIN attempt on dst_host."""
        host = event.dst_host
        event_data = {
            "timestamp": self._session_timestamp(event, host, "failed_login"),
            "hostname": self._host_name(host),
            "object": "USER_SESSION",
            "action": "LOGIN",
            "principal": event.auth.username,
            "src_ip": _ecar_session_source_ip(event),
            "outcome": "failure",
            "session_lifecycle": "attempt_failed",
            "failure_reason": _ecar_failed_logon_reason(
                event.auth, getattr(host, "os_category", "")
            ),
            "_host_fqdn": self._host_fqdn(host),
        }
        if getattr(host, "os_category", "") == "windows":
            event_data["status_code"] = event.auth.failure_status
            event_data["sub_status"] = event.auth.failure_substatus
        else:
            event_data["session_type"] = _ecar_non_windows_session_type(event)
        event_data.update(_ecar_remote_auth_transport_properties(event))
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _session_timestamp(
        self,
        event: CanonicalOccurrence,
        host: HostContext | None,
        lifecycle: str,
    ) -> datetime:
        """Return the eCAR render timestamp for a user-session observation."""
        del lifecycle
        return self._render_timestamp(event, host)

    def _render_process_create(self, event: CanonicalOccurrence) -> None:
        """Render eCAR PROCESS/CREATE event (logged on src_host)."""
        host = event.src_host
        proc = event.process
        plan = event.identity_plan
        process_identity = (
            plan.subject if plan is not None and isinstance(plan.subject, ProcessIdentity) else proc
        )
        event_ts = self._process_create_timestamp(event, process_identity)
        event_data = {
            "timestamp": event_ts,
            "hostname": self._host_name(host),
            "object": "PROCESS",
            "action": "CREATE",
            "pid": proc.pid,
            "ppid": proc.parent_pid,
            "principal": proc.username,
            "image_path": proc.image,
            "command_line": proc.command_line,
            "_host_fqdn": self._host_fqdn(host),
        }
        if event.event_type == "process_fork":
            from evidenceforge.events.process import process_fork_identities

            parent, child = process_fork_identities(event)
            event_data["operation"] = "fork"
            event_data["execution_id"] = child.execution_id
            event_data["parent_execution_id"] = parent.execution_id
        if proc.parent_image:
            event_data["parent_image_path"] = proc.parent_image
        self._apply_session_properties(event_data, event)
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _render_process_transition(self, event: CanonicalOccurrence) -> None:
        """Render bounded EvidenceForge PROCESS/MODIFY transition extensions."""
        from evidenceforge.events.process import (
            process_credential_identities,
            process_exec_identities,
            process_job_control_identities,
        )

        before, after = (
            process_exec_identities(event)
            if event.event_type == "process_exec"
            else process_job_control_identities(event)
            if event.event_type == "process_job_control"
            else process_credential_identities(event)
        )
        event_data = {
            "timestamp": self._after_process_create_timestamp(event, after),
            "hostname": self._host_name(event.src_host),
            "object": "PROCESS",
            "action": "MODIFY",
            "pid": after.pid,
            "ppid": after.parent_pid,
            "principal": event.identity_plan.actor.principal,
            "image_path": after.image,
            "command_line": after.command_line,
            "operation": event.event_type.removeprefix("process_"),
            "execution_id": after.execution_id,
            "previous_execution_id": before.execution_id,
            "previous_image_path": before.image,
            "previous_command_line": before.command_line,
            "_host_fqdn": self._host_fqdn(event.src_host),
        }
        if event.event_type != "process_exec":
            event_data["process_principal"] = after.principal
            event_data["previous_process_principal"] = before.principal
        self._apply_session_properties(event_data, event)
        for prefix, identity in (("previous_", before), ("", after)):
            if identity.job_control is not None:
                event_data[prefix + "process_group_id"] = identity.job_control.pgid
                event_data[prefix + "posix_session_id"] = identity.job_control.session.sid
            credentials = identity.credentials
            if credentials is not None:
                for field, value in (
                    ("real_uid", credentials.real_uid),
                    ("effective_uid", credentials.effective_uid),
                    ("real_gid", credentials.real_gid),
                    ("effective_gid", credentials.effective_gid),
                    ("audit_uid", credentials.audit_uid),
                    ("audit_session_id", credentials.audit_session_id),
                ):
                    if value is not None:
                        event_data[prefix + field] = value
            if identity.audit_pid_version is not None:
                event_data[prefix + "pid_version"] = identity.audit_pid_version
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _render_process_terminate(self, event: CanonicalOccurrence) -> None:
        """Render eCAR PROCESS/TERMINATE event (logged on src_host)."""
        host = event.src_host
        proc = event.process
        plan = event.identity_plan
        process_identity = (
            plan.subject if plan is not None and isinstance(plan.subject, ProcessIdentity) else proc
        )
        event_data = {
            "timestamp": self._process_terminate_timestamp(event, process_identity),
            "hostname": self._host_name(host),
            "object": "PROCESS",
            "action": "TERMINATE",
            "pid": proc.pid,
            "principal": proc.username,
            "image_path": proc.image,
            "_host_fqdn": self._host_fqdn(host),
        }
        self._apply_session_properties(event_data, event)
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _render_file_event(self, event: CanonicalOccurrence) -> None:
        """Render eCAR FILE event from canonical FileContext (logged on src_host)."""
        host = event.src_host
        proc = event.process
        plan = event.identity_plan
        process_identity = (
            plan.actor if plan is not None and isinstance(plan.actor, ProcessIdentity) else proc
        )
        action_map = {
            "file_read": "READ",
            "file_create": "CREATE",
            "file_modify": "WRITE",
            "file_delete": "DELETE",
            "file_rename": "RENAME",
            "file_close": "CLOSE",
            "file_open": "OPEN",
        }
        event_data = {
            "timestamp": self._after_process_create_timestamp(event, process_identity),
            "hostname": self._host_name(host),
            "object": "FILE",
            "action": action_map.get(event.event_type, "CREATE"),
            "pid": event.file.pid if event.file else -1,
            "principal": event.auth.username if event.auth else (proc.username if proc else ""),
            "file_path": event.file.path if event.file else "",
            "_host_fqdn": self._host_fqdn(host),
        }
        self._apply_process_provenance(event_data, proc)
        if event.file is not None and event.file.previous_path is not None:
            event_data["source_file_path"] = event.file.previous_path
        if event.event_type == "file_open" and event.file is not None:
            event_data["file_access_mode"] = event.file.open_access_mode
        self._apply_session_properties(event_data, event)
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _render_smb_file_event(self, event: CanonicalOccurrence) -> None:
        """Render the server-local EDR view of one canonical SMB operation."""

        envelope = event._projection_envelope
        if envelope is not None and envelope.role is ProjectionRole.SOURCE_ENDPOINT:
            self._render_smb_client_file_companion(event)
            return

        host = event.dst_host
        smb = event.smb
        action_map = {
            "smb_file_read": "READ",
            "smb_file_write": "WRITE",
            "smb_file_rename": "RENAME",
            "smb_file_delete": "DELETE",
        }
        event_data = {
            "timestamp": self._render_timestamp(event, host),
            "hostname": self._host_name(host),
            "object": "FILE",
            "action": action_map[event.event_type],
            "pid": event.network.responding_pid if event.network is not None else -1,
            "principal": _ecar_session_principal(event),
            "file_path": smb.server_path if smb is not None else "",
            "file_object_id": smb.file_id if smb is not None else "",
            "content_version": smb.content_version if smb is not None else 0,
            "_host_fqdn": self._host_fqdn(host),
        }
        if smb is not None and smb.previous_server_path:
            event_data["source_file_path"] = smb.previous_server_path
        self._apply_session_properties(event_data, event)
        self._apply_edr_context(event_data, event)
        # One canonical SMB occurrence also owns source-side client evidence. Its
        # actor is therefore the remote client process, not the process that a
        # target endpoint sensor could attribute to this server-local FILE row.
        # Admit only an authenticated target-local identity below.
        for key in (
            "source_process_uuid",
            "source_pid",
            "source_tid",
            "source_image_path",
            "source_principal",
            "src_pid",
            "src_tid",
            "target_process_uuid",
            "target_pid",
            "target_tid",
            "target_image_path",
            "target_principal",
            "tgt_tid",
        ):
            event_data.pop(key, None)
        state_manager = getattr(self, "_state_manager", None)
        local_identity = None
        if state_manager is not None and host is not None and event.network is not None:
            local_identity = state_manager.get_process_identity(
                host.hostname,
                event.network.responding_pid,
            )
        if local_identity is None and _is_linux_smb_event(event):
            plan = event.identity_plan
            target = (
                plan.target
                if plan is not None and isinstance(plan.target, ProcessIdentity)
                else None
            )
            if (
                target is not None
                and host is not None
                and target.hostname == host.hostname
                and (
                    event.network is None
                    or event.network.responding_pid <= 0
                    or target.pid == event.network.responding_pid
                )
            ):
                local_identity = target
        if local_identity is None:
            event_data.pop("actorID", None)
        else:
            event_data["actorID"] = local_identity.object_id
            event_data["pid"] = local_identity.pid
            self._apply_process_provenance(event_data, local_identity)
        if smb is not None and smb.file_id:
            event_data["objectID"] = smb.file_id
        self._emit_canonical_event(event_data, event)
        self._render_smb_client_file_companion(event)

    def _render_registry_event(self, event: CanonicalOccurrence) -> None:
        """Render eCAR REGISTRY event from canonical RegistryContext (logged on src_host)."""
        host = event.src_host
        proc = event.process
        plan = event.identity_plan
        process_identity = (
            plan.actor if plan is not None and isinstance(plan.actor, ProcessIdentity) else proc
        )
        event_data = {
            "timestamp": self._after_process_create_timestamp(event, process_identity),
            "hostname": self._host_name(host),
            "object": "REGISTRY",
            "action": "MODIFY",
            "pid": event.registry.pid if event.registry else -1,
            "principal": event.auth.username if event.auth else "",
            "registry_key": event.registry.key if event.registry else "",
            "registry_value": event.registry.value if event.registry else "",
            "_host_fqdn": self._host_fqdn(host),
        }
        self._apply_process_provenance(event_data, proc)
        self._apply_session_properties(event_data, event)
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _render_module_event(self, event: CanonicalOccurrence) -> None:
        """Render eCAR MODULE/LOAD event from canonical ImageLoadContext."""
        host = event.src_host
        proc = event.process
        plan = event.identity_plan
        process_identity = (
            plan.actor if plan is not None and isinstance(plan.actor, ProcessIdentity) else proc
        )
        module_path = ""
        if event.image_load is not None:
            module_path = event.image_load.image_loaded
        elif event.file is not None:
            module_path = event.file.path
        if isinstance(process_identity, ProcessIdentity):
            principal = process_identity.principal
        elif proc is not None:
            principal = proc.username
        else:
            principal = event.auth.username if event.auth else ""
        render_timestamp = self._after_process_create_timestamp(event, process_identity)
        event_data = {
            "timestamp": render_timestamp,
            "hostname": self._host_name(host),
            "object": "MODULE",
            "action": "LOAD",
            "pid": proc.pid if proc else (event.file.pid if event.file else -1),
            "principal": principal,
            "file_path": module_path,
            "_host_fqdn": self._host_fqdn(host),
        }
        if proc:
            event_data["image_path"] = proc.image
            dependent_times = getattr(self, "_process_dependent_source_times", None)
            if dependent_times is None:
                dependent_times = {}
                self._process_dependent_source_times = dependent_times
            process_key = (
                self._host_name(host),
                proc.pid,
                getattr(process_identity, "started_at", None) or proc.start_time,
            )
            previous = dependent_times.get(process_key)
            if previous is None or render_timestamp > previous:
                dependent_times[process_key] = render_timestamp
        self._apply_session_properties(event_data, event)
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _render_connection(self, event: CanonicalOccurrence) -> None:
        """Render eCAR FLOW/CONNECT events -- OUTBOUND on src_host, INBOUND on dst_host.

        For internal-to-internal connections, emits TWO records (one per host).
        For external-to-internal, emits only the INBOUND on dst_host.
        For internal-to-external, emits only the OUTBOUND on src_host.
        """
        net = event.network
        envelope = event._projection_envelope
        render_source = envelope is None or envelope.role in {
            ProjectionRole.HOST,
            ProjectionRole.SOURCE_ENDPOINT,
        }
        render_destination = envelope is None or envelope.role in {
            ProjectionRole.HOST,
            ProjectionRole.DESTINATION_ENDPOINT,
        }
        actor_enrichment = envelope is None or envelope.effective_capabilities.covers(
            CollectionCapability.COHERENT_ACTOR
        )
        plan = event.identity_plan
        source_identity = (
            plan.actor if plan is not None and isinstance(plan.actor, ProcessIdentity) else None
        )
        target_identity = (
            plan.target if plan is not None and isinstance(plan.target, ProcessIdentity) else None
        )
        source_proc = source_identity if actor_enrichment else None

        # OUTBOUND FLOW on source host (if source is internal/known)
        if event.src_host and render_source:
            outbound_key = ecar_flow_render_key("outbound", event.src_host.hostname)
            flow_finalized = bool(
                event.source_timing is not None
                and outbound_key in event.source_timing.finalized_times
            )
            not_before = (
                self._process_identity_not_before_timestamp(event, source_proc)
                if source_proc is not None and not flow_finalized
                else None
            )
            outbound_seed = (
                "outbound",
                event.src_host.hostname,
                net.initiating_pid,
                net.src_ip,
                net.src_port,
                net.dst_ip,
                net.dst_port,
                event.timestamp,
            )
            event_ts, process_identity_safe = self._flow_source_time(
                event,
                seed_parts=outbound_seed,
                not_before=not_before,
                drop_late_process_identity=(net.protocol == "tcp" and net.dst_port in {22, 3389}),
                paired_endpoint=event.dst_host is not None,
            )
            rendered_source_proc = source_proc if process_identity_safe else None
            rendered_pid = (
                int(getattr(rendered_source_proc, "pid", -1))
                if rendered_source_proc is not None
                else -1
            )
            event_data = {
                "timestamp": event_ts,
                "hostname": event.src_host.hostname,
                "object": "FLOW",
                "action": "CONNECT",
                "pid": rendered_pid,
                "_host_fqdn": self._host_fqdn(event.src_host),
                **_ecar_flow_endpoint_properties(net, direction="OUTBOUND"),
            }
            if self._flow_connection_failed(net):
                event_data["outcome"] = "failure"
                event_data["connection_state"] = net.conn_state
            principal = str(
                getattr(rendered_source_proc, "principal", "")
                or getattr(rendered_source_proc, "username", "")
            )
            if principal:
                event_data["principal"] = principal
            if process_identity_safe and rendered_source_proc is not None:
                self._apply_process_provenance(event_data, rendered_source_proc)
            if process_identity_safe and rendered_source_proc is not None:
                self._apply_flow_actor(event_data, rendered_source_proc)
            self._emit_canonical_event(event_data, event)

        # INBOUND FLOW on destination host (if destination is internal/known)
        if event.dst_host and render_destination:
            inbound_key = ecar_flow_render_key("inbound", event.dst_host.hostname)
            flow_finalized = bool(
                event.source_timing is not None
                and inbound_key in event.source_timing.finalized_times
            )
            listener_observed = self._inbound_listener_observed(event)
            inbound_proc = target_identity if listener_observed and actor_enrichment else None
            inbound_pid = target_identity.pid if inbound_proc is not None else -1
            inbound_seed = (
                "inbound",
                event.dst_host.hostname,
                net.initiating_pid,
                net.src_ip,
                net.src_port,
                net.dst_ip,
                net.dst_port,
                event.timestamp,
            )
            event_ts, _ = self._flow_source_time(
                event,
                seed_parts=inbound_seed,
                paired_endpoint=event.src_host is not None,
            )
            dst_ip = endpoint_local_destination_ip(
                net.dst_ip, event.nat.mapped_dst_ip if event.nat else None
            )
            event_data = {
                "timestamp": event_ts,
                "hostname": event.dst_host.hostname,
                "object": "FLOW",
                "action": "CONNECT",
                "pid": inbound_pid,
                "_host_fqdn": self._host_fqdn(event.dst_host),
                **_ecar_flow_endpoint_properties(net, dst_ip=dst_ip, direction="INBOUND"),
            }
            if self._flow_connection_failed(net):
                event_data["outcome"] = "failure"
                event_data["connection_state"] = net.conn_state
            if listener_observed and inbound_proc is not None:
                event_ts, process_identity_safe = self._flow_source_time(
                    event,
                    seed_parts=inbound_seed,
                    not_before=(
                        None
                        if flow_finalized
                        else self._process_identity_not_before_timestamp(
                            event,
                            inbound_proc,
                        )
                    ),
                    drop_late_process_identity=(
                        net.protocol == "tcp" and net.dst_port in {22, 3389}
                    ),
                    paired_endpoint=event.src_host is not None,
                )
                if not process_identity_safe:
                    inbound_proc = None
                    inbound_pid = -1
                    event_data["pid"] = inbound_pid
                event_data["timestamp"] = event_ts
            if inbound_proc is not None:
                principal = str(
                    getattr(inbound_proc, "principal", "") or getattr(inbound_proc, "username", "")
                )
                if principal:
                    event_data["principal"] = principal
                self._apply_process_provenance(event_data, inbound_proc)
                self._apply_flow_actor(event_data, inbound_proc)
            # INBOUND flow gets its own objectID (separate telemetry observation)
            self._emit_canonical_event(event_data, event)

    def _flow_source_time(
        self,
        event: CanonicalOccurrence,
        *,
        seed_parts: tuple[Any, ...],
        not_before: datetime | None = None,
        drop_late_process_identity: bool = False,
        paired_endpoint: bool = False,
    ) -> tuple[datetime, bool]:
        """Return the dispatcher-finalized FLOW time and identity decision."""

        del drop_late_process_identity, paired_endpoint
        direction = str(seed_parts[0]) if seed_parts else ""
        hostname = str(seed_parts[1]) if len(seed_parts) > 1 else ""
        plan = event.source_timing
        if plan is None:
            timestamp = event.network.started_at
            return timestamp, not_before is None or not_before <= timestamp
        timestamp = plan.finalized_times.get(
            ecar_flow_render_key(direction, hostname),
            event.network.started_at,
        )
        identity_safe = plan.finalized_flags.get(
            ecar_flow_identity_key(direction, hostname),
            not_before is None or not_before <= timestamp,
        )
        return timestamp, identity_safe

    @staticmethod
    def _flow_identity_deadline(event: CanonicalOccurrence) -> datetime:
        """Return the stateless legacy SSH identity bound for direct callers."""

        return compatibility_ecar_flow_identity_deadline(event)

    @staticmethod
    def _flow_connection_failed(net: NetworkTransactionPlan | None) -> bool:
        """Return whether source-native FLOW should expose a failed connection outcome."""
        if net is None:
            return False
        if net.protocol.lower() != "tcp":
            return False
        return net.conn_state in {"S0", "REJ", "RSTO", "RSTR", "SH", "SHR", "OTH"}

    @staticmethod
    def _inbound_listener_observed(event: CanonicalOccurrence) -> bool:
        """Return whether destination EDR should attribute the flow to a listener process."""
        net = event.network
        if net is None:
            return False
        if net.protocol.lower() != "tcp":
            return True
        if net.conn_state in {"REJ", "S0"}:
            return False
        history = net.history or ""
        if not net.conn_state and not history:
            return True
        # No responder handshake/data/reset marker means the connection never
        # progressed far enough for an application listener to own it.
        return any(marker in history for marker in ("h", "a", "d", "r", "f"))

    def _render_create_remote_thread(self, event: CanonicalOccurrence) -> None:
        """Render eCAR THREAD/REMOTE_CREATE event (logged on src_host).

        Maps Sysmon Event 8 (CreateRemoteThread) to eCAR format.
        Source process creates a thread in a different target process.

        OpTC field structure: objectID = new thread UUID, actorID = source
        process UUID, target_process_uuid = target process UUID in properties.
        """
        host = event.src_host
        proc = event.process
        auth = event.auth
        remote_thread = event.remote_thread
        plan = event.identity_plan
        source_identity = (
            plan.actor if plan is not None and isinstance(plan.actor, ProcessIdentity) else None
        )
        target_identity = (
            plan.target if plan is not None and isinstance(plan.target, ProcessIdentity) else None
        )
        created_thread = (
            plan.subject if plan is not None and isinstance(plan.subject, ThreadIdentity) else None
        )
        target_pid = (
            remote_thread.target_pid
            if remote_thread is not None
            else int(auth.source_port)
            if auth and auth.source_port
            else -1
        )
        event_ts = self._render_timestamp(event, host)
        event_data = {
            "timestamp": event_ts,
            "hostname": self._host_name(host),
            "object": "THREAD",
            "action": "REMOTE_CREATE",
            "pid": source_identity.pid if source_identity is not None else proc.pid,
            "ppid": source_identity.parent_pid if source_identity is not None else proc.parent_pid,
            "principal": source_identity.principal
            if source_identity is not None
            else proc.username or "NT AUTHORITY\\SYSTEM",
            "image_path": source_identity.image if source_identity is not None else proc.image,
            "target_pid": str(target_identity.pid if target_identity is not None else target_pid),
            "target_process_uuid": target_identity.object_id
            if target_identity is not None
            else remote_thread.target_process_object_id
            if remote_thread
            else "",
            "start_address": f"{remote_thread.start_address:016x}" if remote_thread else "",
            "stack_base": f"{remote_thread.stack_base:016x}" if remote_thread else "",
            "stack_limit": f"{remote_thread.stack_limit:016x}" if remote_thread else "",
            "user_stack_base": f"{remote_thread.user_stack_base:016x}" if remote_thread else "",
            "user_stack_limit": f"{remote_thread.user_stack_limit:016x}" if remote_thread else "",
            "_host_fqdn": self._host_fqdn(host),
        }
        if created_thread is not None:
            event_data["target_tid"] = str(created_thread.tid)
            event_data["tgt_tid"] = str(created_thread.tid)
        elif remote_thread is not None:
            event_data["target_tid"] = str(remote_thread.target_thread_id)
            event_data["tgt_tid"] = str(remote_thread.target_thread_id)
        self._apply_session_properties(event_data, event)
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _render_process_access(self, event: CanonicalOccurrence) -> None:
        """Render eCAR PROCESS/OPEN event (logged on src_host).

        Maps Sysmon Event 10 (ProcessAccess) to eCAR format.
        Source process opens a handle to target process with access rights.

        OpTC field structure: objectID = target process UUID,
        actorID = source process UUID, image_path = source image,
        command_line = target command line.
        """
        host = event.src_host
        proc = event.process
        access = event.process_access
        target_image = access.target_image if access else ""
        target_pid = access.target_pid if access else -1
        granted_access = access.granted_access if access else "0x0"
        plan = event.identity_plan
        source_identity = (
            plan.actor if plan is not None and isinstance(plan.actor, ProcessIdentity) else None
        )
        target_identity = (
            plan.target if plan is not None and isinstance(plan.target, ProcessIdentity) else None
        )
        event_data = {
            "timestamp": self._after_process_create_timestamp(
                event,
                source_identity if source_identity is not None else proc,
            ),
            "hostname": self._host_name(host),
            "object": "PROCESS",
            "action": "OPEN",
            "pid": source_identity.pid if source_identity is not None else proc.pid,
            "ppid": source_identity.parent_pid if source_identity is not None else proc.parent_pid,
            "principal": source_identity.principal
            if source_identity is not None
            else proc.username or "NT AUTHORITY\\SYSTEM",
            "image_path": source_identity.image if source_identity is not None else proc.image,
            "command_line": source_identity.command_line
            if source_identity is not None
            else proc.command_line,
            "parent_image_path": proc.parent_image or "",
            "target_pid": str(target_identity.pid if target_identity is not None else target_pid),
            "target_image_path": target_identity.image
            if target_identity is not None
            else target_image,
            "target_process_uuid": target_identity.object_id
            if target_identity is not None
            else access.target_process_object_id
            if access
            else "",
            "granted_access": granted_access,
            "call_trace": access.call_trace if access else "",
            "_host_fqdn": self._host_fqdn(host),
        }
        self._apply_session_properties(event_data, event)
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _process_create_timestamp(
        self,
        event: CanonicalOccurrence,
        proc: Any,
    ) -> datetime:
        """Return the eCAR render timestamp for a process-create observation."""
        if proc is None:
            return self._render_timestamp(event, event.src_host, "process_create")
        host = event.src_host
        hostname = host.hostname if host is not None else ""
        finalized_event = finalized_endpoint_event_times(
            event,
            "ecar",
            hostname,
            "process_create",
        )
        if finalized_event is not None:
            return finalized_event[1]
        finalized = self._finalized_process_timestamp(event, "create", hostname)
        if finalized is not None:
            return finalized
        return self._render_timestamp(event, host, "process_create")

    def _after_process_create_timestamp(
        self,
        event: CanonicalOccurrence,
        proc: Any,
    ) -> datetime:
        """Return the engine-finalized dependent observation timestamp."""

        del proc
        return self._render_timestamp(event, event.src_host)

    def _process_identity_not_before_timestamp(
        self,
        event: CanonicalOccurrence,
        proc: Any,
    ) -> datetime:
        """Return the earliest eCAR time that can safely claim a process identity."""
        if proc is None:
            return self._render_timestamp(event, event.src_host)
        return self._process_create_timestamp(event, proc)

    def _process_terminate_timestamp(
        self,
        event: CanonicalOccurrence,
        proc: Any,
    ) -> datetime:
        """Return an eCAR terminate timestamp preserving rendered process lifetime."""
        if proc is None:
            return self._render_timestamp(event, event.src_host, "process_terminate")
        hostname = self._host_name(event.src_host)
        finalized_event = finalized_endpoint_event_times(
            event,
            "ecar",
            hostname,
            "process_terminate",
        )
        if finalized_event is not None:
            return finalized_event[1]
        finalized = self._finalized_process_timestamp(event, "terminate", hostname)
        if finalized is not None:
            return finalized
        return event.timestamp

    @staticmethod
    def _finalized_process_timestamp(
        event: CanonicalOccurrence,
        lifecycle: str,
        hostname: str,
    ) -> datetime | None:
        """Return an engine-finalized eCAR PROCESS timestamp when available."""

        plan = event.source_timing
        if plan is None or not hostname:
            return None
        return plan.finalized_times.get(ecar_process_render_key(lifecycle, hostname))

    def _render_service_installed(self, event: CanonicalOccurrence) -> None:
        """Render eCAR SERVICE/CREATE event (logged on src_host)."""
        host = event.src_host
        service = event.service
        event_data = {
            "timestamp": self._render_timestamp(event, host),
            "hostname": self._host_name(host),
            "object": "SERVICE",
            "action": "CREATE",
            "pid": -1,
            "principal": event.auth.username if event.auth else "",
            "_host_fqdn": self._host_fqdn(host),
        }
        if service:
            event_data["service_name"] = service.service_name
            event_data["image_path"] = service.service_file_name
            event_data["service_account"] = service.service_account
        self._apply_session_properties(event_data, event)
        self._apply_edr_context(event_data, event)
        self._emit_canonical_event(event_data, event)

    def _dispatch(self, event_data: dict[str, Any]) -> None:
        """Route event to per-host writer."""
        rendered = self._render_event(event_data)
        host_fqdn = event_data.pop("_host_fqdn", "")
        self.emit_to_host(rendered, host_fqdn)

    def resolve_native_audit_identities(self, ledger: MacosAuditIdentityLedger) -> None:
        """Resolve native properties from the sealed canonical allocation owner."""
        if self.threaded:
            self.stop_thread()
        with self._writers_lock:
            for writer in self._writers.values():
                if writer._sorted_writer is None:
                    raise RuntimeError("Native audit resolution requires deferred sorted output")
                writer._sorted_writer.set_export_projection(ledger.project_ecar)

    def flush(self, force: bool = False) -> None:
        """Serialize buffered records in source-timestamp order without semantic mutation."""

        super().flush(force=force)

    # Property keys that belong in the eCAR properties map.
    _PROPERTY_KEYS = (
        "process_group_id",
        "posix_session_id",
        "previous_process_group_id",
        "previous_posix_session_id",
        "real_uid",
        "real_gid",
        "audit_uid",
        "audit_session_id",
        "pid_version",
        "previous_real_uid",
        "previous_effective_uid",
        "previous_real_gid",
        "previous_effective_gid",
        "previous_audit_uid",
        "previous_audit_session_id",
        "previous_pid_version",
        "operation",
        "execution_id",
        "parent_execution_id",
        "previous_execution_id",
        "process_principal",
        "previous_process_principal",
        "previous_image_path",
        "previous_command_line",
        "command_line",
        "image_path",
        "parent_image_path",
        "file_path",
        "file_access_mode",
        "content_version",
        "source_file_path",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "protocol",
        "icmp_type",
        "icmp_code",
        "direction",
        "md5",
        "sha256",
        "registry_key",
        "registry_value",
        "failure_reason",
        "outcome",
        "logon_id",
        "logon_type",
        "outbound_principal",
        "outbound_domain",
        "cloned_from_logon_id",
        "session_id",
        "logon_guid",
        "session_type",
        "auth_session_ref",
        "auth_protocol",
        "account_scope",
        "effective_uid",
        "effective_gid",
        "session_lifecycle",
        "status_code",
        "sub_status",
        "src_pid",
        "src_tid",
        "source_process_uuid",
        "source_pid",
        "source_tid",
        "source_image_path",
        "source_principal",
        "tgt_tid",
        "target_tid",
        "start_address",
        "stack_base",
        "stack_limit",
        "user_stack_base",
        "user_stack_limit",
        "granted_access",
        "call_trace",
        "target_pid",
        "target_image_path",
        "target_process_uuid",
        "target_principal",
        "service_name",
        "service_account",
    )

    def _render_event(self, event_data: dict[str, Any]) -> str:
        """Render eCAR event to compact NDJSON.

        Builds the record as a Python dict and serializes directly with
        json.dumps, bypassing the Jinja2 template.  This avoids the fragile
        comma-handling logic in the old template and enforces source-native
        optionality: pid/tid/ppid are emitted only when known, and all property
        values are strings.
        """
        # Convert timestamp to milliseconds since epoch
        ts = event_data["timestamp"]
        timestamp_ms = int(ts.timestamp() * 1000) if isinstance(ts, datetime) else int(ts * 1000)
        object_id = event_data.get("objectID") or self._stable_record_uuid(
            "object",
            event_data,
            timestamp_ms,
        )
        record_id = event_data.get("id") or self._stable_record_uuid(
            "event",
            event_data,
            timestamp_ms,
            object_id,
            event_data.get("actorID", ""),
        )

        record: dict[str, Any] = {
            "timestamp_ms": timestamp_ms,
            "id": record_id,
            "hostname": event_data.get("hostname", ""),
            "object": event_data["object"],
            "action": event_data["action"],
            "objectID": (
                ecar_file_object_id(object_id) if event_data["object"] == "FILE" else object_id
            ),
        }
        if event_data.get("actorID"):
            record["actorID"] = event_data["actorID"]

        # pid/tid are optional in the format definition.  Emit them only when
        # a source-native value is known; avoiding synthetic negative sentinels
        # keeps session and failed-flow rows from looking like concrete IDs.
        for key in ("pid", "tid", "ppid"):
            if key not in event_data:
                continue
            value = event_data[key]
            if value is None:
                continue
            try:
                int_value = int(value)
            except (TypeError, ValueError):
                continue
            if int_value < 0:
                continue
            record[key] = int_value

        if event_data.get("principal"):
            record["principal"] = event_data["principal"]

        # Properties: all values must be strings per eCAR spec.
        props: dict[str, str] = {}
        for key in self._PROPERTY_KEYS:
            val = event_data.get(key)
            if val is not None:
                props[key] = str(val)
        record["properties"] = props

        return json.dumps(record, separators=(",", ":"))
