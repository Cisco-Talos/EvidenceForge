# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Typed storyline process handlers."""

from __future__ import annotations

import random
import shlex
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from evidenceforge.events.command_derivation import CommandDerivation
from evidenceforge.events.content_identity import FileContentIdentity
from evidenceforge.events.identity import local_file_identity
from evidenceforge.generation.activity.direct_exec import catalog_direct_exec_arguments
from evidenceforge.generation.activity.helpers import _get_os_category
from evidenceforge.generation.activity.http_content import (
    apply_transfer_size_variance,
    is_stable_resource_path,
    normalize_mime_type_for_path,
    response_size_for_mime,
    response_size_for_status,
)
from evidenceforge.generation.activity.network import _is_private_ip
from evidenceforge.generation.activity.process_helpers import (
    _macos_foreground_lifetime,
    _macos_process_uses_shell,
)
from evidenceforge.generation.command_derivation import (
    posix_shell_argv,
    posix_shell_program,
)
from evidenceforge.generation.command_derivation import step as derivation_step
from evidenceforge.models.scenario import (
    CreateRemoteThreadEventSpec,
    ProcessAccessEventSpec,
    ProcessEventSpec,
)
from evidenceforge.utils.rng import _stable_seed, stable_uuid
from evidenceforge.utils.time import ensure_utc

from .context import TypedEventContext

if TYPE_CHECKING:
    from evidenceforge.generation.engine.storyline import StorylineMixin
    from evidenceforge.models.scenario import System, User


def handle_process(
    self: StorylineMixin, spec: ProcessEventSpec, context: TypedEventContext
) -> dict[str, Any] | None:
    """Execute the process evidence path using the existing runtime owners."""
    if getattr(spec, "outcome", "success") != "success":
        return _handle_unsuccessful_process(self, spec, context)

    from evidenceforge.generation.engine.storyline_helpers.process import (
        _estimate_process_lifetime,
        _extract_schtasks_option,
        _normalize_storyline_process_image,
    )

    actor = context.actor
    system = context.system
    time = context.time
    explicit_types = context.explicit_types
    future_specs = tuple(context.future_specs)
    rng = context.rng
    malicious_event = context.malicious_event
    os_category = _get_os_category(system.os)

    process_actor = self._linux_native_service_user_for_storyline_actor(
        actor,
        system,
        time,
    )

    if os_category == "linux":
        if not hasattr(self, "_storyline_shell_available_at"):
            self._storyline_shell_available_at: dict[tuple[str, str], datetime] = {}
        native_shell_key = (system.hostname, process_actor.username)
        available_times = [
            ts
            for key in {native_shell_key, (system.hostname, actor.username)}
            if (ts := self._storyline_shell_available_at.get(key)) is not None
        ]
        available_at = max(available_times) if available_times else None
        if available_at is not None and time < available_at:
            time = available_at + timedelta(seconds=rng.uniform(0.3, 2.0))

    logon_id = self._resolve_storyline_process_logon_id(actor, system, time, rng)
    if logon_id is None:
        return context.malicious_event
    process_actor = self._storyline_local_process_actor_for_logon(
        process_actor,
        system,
        logon_id,
    )
    process_name = _normalize_storyline_process_image(
        spec.process_name,
        os_category,
        username=process_actor.username,
    )
    command_line = spec.command_line or process_name
    command_derivation = CommandDerivation(command_line)
    image_available_at = getattr(self, "_storyline_file_available_at", {}).get(
        self._storyline_local_file_key(system, process_name)
    )
    if image_available_at is not None and time <= image_available_at:
        # A file the storyline is still creating cannot run before it exists.
        ready_rng = random.Random(
            _stable_seed(
                f"storyline-image-ready:{system.hostname}:{process_name}:"
                f"{image_available_at.isoformat()}"
            )
        )
        time = image_available_at + timedelta(milliseconds=ready_rng.randint(1_200, 2_000))
    provider = self.activity_generator.macos_execution_metadata if os_category == "macos" else None
    launch_session = self.state_manager.get_session_at(logon_id, time) if provider else None
    finder = getattr(spec, "launch_method", None) == "finder" or (
        os_category == "macos"
        and provider is not None
        and process_name in provider.profile.finder_launch_images
        and spec.parent_ref is None
        and launch_session is not None
        and launch_session.session_kind == "interactive"
        and launch_session.logon_type == 2
    )
    if finder and os_category != "macos":
        from evidenceforge.models.exceptions import StateError

        raise StateError("Finder launch_method requires a supported Mac host")
    shell_key = (system.hostname, process_actor.username)

    if "<base64_encoded_command>" in command_line:
        encoded = self._generate_encoded_powershell(
            _stable_seed(f"storyline_ps_{time.isoformat()}_{actor.username}")
        )
        substituted = command_line.replace("<base64_encoded_command>", encoded)
        command_derivation = command_derivation.then(
            command_line,
            substituted,
            derivation_step(
                "placeholder_substitution", placeholder="<base64_encoded_command>", value=encoded
            ),
        )
        command_line = substituted

    process_command_line = command_line
    if os_category == "linux":
        # The shell executes argv, not the authored text; record each rule it applies.
        exec_argv = posix_shell_argv(
            process_command_line, image=process_name, username=process_actor.username
        )
        command_derivation = command_derivation.then(
            process_command_line,
            exec_argv,
            derivation_step(
                "posix_shell_argv", image=process_name, username=process_actor.username
            ),
        )
        shell_program = posix_shell_program(exec_argv, image=process_name)
        command_derivation = command_derivation.then(
            exec_argv,
            shell_program,
            derivation_step("posix_shell_program", image=process_name),
        )
        process_command_line = shell_program

    output_file = self._extract_output_file(command_line, os_category)
    process_logon_id = logon_id
    service_lifecycle_group_id = ""
    service_process_identity = self._storyline_service_process_identity(
        system=system,
        time=time,
        process_name=process_name,
        future_specs=future_specs,
    )
    parent_ref = getattr(spec, "parent_ref", None)
    if not isinstance(parent_ref, str) or not parent_ref:
        parent_ref = None
    explicit_parent = self._storyline_process_ref_for_parent(
        actor=process_actor,
        system=system,
        parent_ref=parent_ref,
    )
    if parent_ref is not None and explicit_parent is None:
        malicious_event["process_name"] = process_name
        malicious_event["command_line"] = command_line
        malicious_event["skipped_reason"] = "no_live_parent_ref"
        return malicious_event
    requires_interactive_session = False
    if finder:
        parent_pid = 1
        requires_interactive_session = True
    elif explicit_parent is not None:
        parent_pid, _parent_image = explicit_parent
        requires_interactive_session = True
    elif (
        os_category == "macos"
        and process_actor.username == "root"
        and not process_logon_id
        and (
            foothold_pid := self.activity_generator._get_system_pid(
                system.hostname, "preexisting-root-shell", 0
            )
        )
    ):
        parent_pid = foothold_pid
    elif service_process_identity is not None:
        process_actor, _service_name, service_lifecycle_group_id = service_process_identity
        process_logon_id = {
            "SYSTEM": "0x3e7",
            "LOCAL SERVICE": "0x3e5",
            "NETWORK SERVICE": "0x3e4",
        }[process_actor.username]
        parent_pid = self.activity_generator._get_system_pid(
            system.hostname,
            "services",
            0x1F4,
        )
    else:
        process_session = self.state_manager.get_session(process_logon_id)
        service_context = (
            None
            if process_session is not None and getattr(process_session, "logon_type", None) == 9
            else self._storyline_service_context_for_process(
                actor=process_actor,
                system=system,
                time=time,
                process_name=process_name,
            )
        )
        if service_context is not None:
            (
                process_actor,
                process_logon_id,
                parent_pid,
                service_lifecycle_group_id,
            ) = service_context
        else:
            parent_pid = None
            requires_interactive_session = True
    if requires_interactive_session:
        ensure_rdp_connected = getattr(
            type(self.activity_generator),
            "ensure_storyline_rdp_session_connected",
            None,
        )
        interactive_ready_at = (
            ensure_rdp_connected(
                self.activity_generator,
                logon_id=process_logon_id,
                target_system=system,
                activity_time=time,
            )
            if callable(ensure_rdp_connected)
            else time
        )
        if interactive_ready_at is None:
            malicious_event["process_name"] = process_name
            malicious_event["command_line"] = command_line
            malicious_event["skipped_reason"] = "rdp_session_not_connected"
            return malicious_event
        time = max(time, interactive_ready_at)
        if (
            os_category == "macos"
            and parent_pid is None
            and _macos_process_uses_shell(process_name)
        ):
            parent_pid = self.activity_generator.ensure_macos_session_shell(
                process_actor, system, process_logon_id, time, allow_deferred_start=True
            )
        if parent_pid is None:
            parent_pid = self.activity_generator._resolve_parent(
                system,
                process_actor,
                time,
                process_logon_id,
                process_name,
                process_command_line,
            )
    if os_category == "linux":
        reserved_start_time: datetime | None = None
        for _attempt in range(2):
            reserved_start_time = self.activity_generator.reserve_linux_foreground_process_start(
                system=system,
                username=process_actor.username,
                logon_id=process_logon_id,
                parent_pid=parent_pid,
                requested_time=time,
                process_name=process_name,
                command_line=process_command_line,
                authoritative_time=True,
            )
            if reserved_start_time is None:
                break
            session = self.state_manager.get_session(process_logon_id)
            if (
                session is None
                or session.session_kind.casefold() not in {"ssh", "rdp"}
                or self.state_manager.get_session_at(process_logon_id, reserved_start_time)
                is not None
            ):
                break
            if explicit_parent is not None:
                reserved_start_time = None
                break
            rebound_logon_id = self._resolve_storyline_process_logon_id(
                actor,
                system,
                reserved_start_time,
                rng,
            )
            if rebound_logon_id is None or rebound_logon_id == process_logon_id:
                reserved_start_time = None
                break
            process_logon_id = rebound_logon_id
            process_actor = self._storyline_local_process_actor_for_logon(
                process_actor,
                system,
                process_logon_id,
            )
            time = reserved_start_time
            parent_pid = self.activity_generator._resolve_parent(
                system,
                process_actor,
                time,
                process_logon_id,
                process_name,
                process_command_line,
            )
        if reserved_start_time is None and explicit_parent is None:
            prepare_owner = getattr(
                type(self.activity_generator), "_prepare_linux_authored_foreground_owner", None
            )
            prepared_owner = (
                prepare_owner(
                    self.activity_generator,
                    system=system,
                    user=process_actor,
                    logon_id=process_logon_id,
                    time=time,
                    process_name=process_name,
                    command_line=process_command_line,
                )
                if callable(prepare_owner)
                else None
            )
            if prepared_owner is not None:
                parent_pid, reserved_start_time = prepared_owner
        if reserved_start_time is None:
            malicious_event["process_name"] = process_name
            malicious_event["command_line"] = command_line
            malicious_event["skipped_reason"] = "shell_foreground_occupied"
            return malicious_event
        if isinstance(reserved_start_time, datetime):
            time = reserved_start_time
        self._emit_linux_storyline_shell_friction(
            actor=process_actor,
            system=system,
            time=time,
            process_name=process_name,
            command_line=command_line,
            output_file=output_file,
            logon_id=process_logon_id,
            rng=rng,
        )
        prepared_shell_command = self.activity_generator._prepare_bash_history_command(
            system,
            command_line,
        )
        self.activity_generator._emit_bash_command_event(
            process_actor,
            system,
            time,
            prepared_shell_command,
            logon_id=process_logon_id,
        )
        malicious_event["time"] = time
    if os_category == "macos" and not finder:
        reserved_start = self.activity_generator.reserve_macos_foreground_process_start(
            system=system,
            username=process_actor.username,
            logon_id=process_logon_id,
            parent_pid=parent_pid,
            requested_time=time,
            command_line=process_command_line,
        )
        if reserved_start is None:
            malicious_event["process_name"] = process_name
            malicious_event["command_line"] = command_line
            malicious_event["skipped_reason"] = "foreground_shell_unavailable"
            return malicious_event
        time = reserved_start
        malicious_event["time"] = time
    exe_name = process_name.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
    service_backed_process = service_process_identity is not None or (
        "service_installed" in explicit_types
        and exe_name in {"psexesvc.exe", "healthmonitorsvc.exe"}
    )
    if service_backed_process and not service_lifecycle_group_id:
        matching_service_spec = next(
            (
                candidate
                for candidate in future_specs
                if getattr(candidate, "type", "") == "service_installed"
                and self._normalize_storyline_service_file_name(
                    str(getattr(candidate, "service_file_name", "") or "")
                )
                .rsplit("\\", 1)[-1]
                .casefold()
                == exe_name
            ),
            None,
        )
        if matching_service_spec is not None:
            service_name = str(getattr(matching_service_spec, "service_name", "") or exe_name)
        else:
            service_name = exe_name.removesuffix(".exe")
        service_lifecycle_group_id = self._storyline_remote_service_lifecycle_id(
            system,
            service_name,
        )
    if not service_lifecycle_group_id and exe_name in {
        "psexesvc.exe",
        "healthmonitorsvc.exe",
    }:
        recent_service = getattr(self, "_last_storyline_service_by_system", {}).get(
            system.hostname,
            {},
        )
        installed_image = self._normalize_storyline_service_file_name(
            str(recent_service.get("service_file_name") or "")
        )
        installed_at = recent_service.get("installed_at")
        if (
            installed_image.rsplit("\\", 1)[-1].casefold() == exe_name
            and isinstance(installed_at, datetime)
            and installed_at <= time
            and time - installed_at
            <= (timedelta(minutes=2) if exe_name == "psexesvc.exe" else timedelta(minutes=30))
        ):
            service_lifecycle_group_id = str(recent_service.get("lifecycle_group_id") or "")
    finder_arguments = (
        {
            "arguments": catalog_direct_exec_arguments(process_name, process_command_line),
            "macos_launch_kind": "finder",
            "allow_existing_browser_reuse": False,
            "allow_browser_launch_spacing": False,
        }
        if finder
        else {}
    )
    if finder:
        direct_exec = shlex.join(finder_arguments["arguments"])
        command_derivation = command_derivation.then(
            process_command_line,
            direct_exec,
            derivation_step("catalog_direct_exec", image=process_name),
        )
        process_command_line = direct_exec
    if not service_backed_process:
        _emit_implied_image_create(
            self,
            system=system,
            process_name=process_name,
            username=process_actor.username,
            parent_pid=parent_pid,
            launch_time=time,
            os_category=os_category,
            malicious_event=malicious_event,
        )
    pid = self.activity_generator.generate_process(
        user=process_actor,
        system=system,
        time=time,
        logon_id=process_logon_id,
        process_name=process_name,
        command_line=process_command_line,
        parent_pid=parent_pid,
        require_exact_parent=explicit_parent is not None or finder,
        ensure_file_event=not service_backed_process,
        from_storyline=True,
        suppress_command_file_effect=output_file is not None,
        lifecycle_group_id=service_lifecycle_group_id,
        command_derivation=command_derivation,
        **finder_arguments,
    )
    if pid <= 0:
        malicious_event["process_name"] = process_name
        malicious_event["command_line"] = command_line
        malicious_event["skipped_reason"] = "process_launch_unavailable"
        return malicious_event
    running_process = self.state_manager.get_process(system.hostname, pid)
    if running_process is not None:
        time = max(ensure_utc(time), ensure_utc(running_process.start_time))
        malicious_event["time"] = time
    if os_category == "macos":
        if running_process is not None:
            malicious_event["native_process_model"] = (
                "gui_exec"
                if finder and running_process.execution_ordinal > 0
                else "fork_exec"
                if running_process.execution_ordinal > 0
                else "aggregate_birth"
            )
        submission_time = (
            ensure_utc(running_process.start_time)
            if running_process is not None and running_process.execution_ordinal > 0
            else time
        )
        self.activity_generator.emit_macos_shell_history(
            process_actor,
            system,
            submission_time,
            command_line,
            logon_id=process_logon_id,
            shell_pid=parent_pid,
        )
    self.activity_generator._record_user_process(system, process_actor, pid, process_name)
    self._record_last_storyline_process(system, pid, process_name, process_command_line)
    pipeline_children = ()
    if os_category == "linux":
        from .process_pipeline import emit_storyline_linux_pipeline_children

        # Child evidence is scoped to this pipeline and must not consume the
        # storyline's shared RNG stream. In particular, the parent shell's
        # planned lifetime must remain independent of how many pipeline stages
        # are rendered.
        pipeline_rng_state = rng.getstate()
        try:
            pipeline_children = emit_storyline_linux_pipeline_children(
                self,
                user=process_actor,
                system=system,
                start_time=time,
                logon_id=process_logon_id,
                shell_pid=pid,
                shell_image=process_name,
                command_line=process_command_line,
            )
        finally:
            rng.setstate(pipeline_rng_state)
        if pipeline_children:
            effect_owner = pipeline_children[-1]
            self._record_last_storyline_process(
                system,
                effect_owner.pid,
                effect_owner.image,
                effect_owner.command_line,
            )
    process_ref = getattr(spec, "process_ref", None)
    if not isinstance(process_ref, str) or not process_ref:
        process_ref = None
    if process_ref is not None:
        self._record_storyline_process_ref(
            actor=process_actor,
            system=system,
            process_ref=process_ref,
            pid=pid,
            image=process_name,
        )
    malicious_event["process_name"] = process_name
    malicious_event["command_line"] = command_line
    malicious_event["pid"] = pid
    archive_destination = self._extract_compress_archive_destination(command_line)
    if archive_destination:
        staging_source_ip = self._last_storyline_logon_source_for_actor_system(
            actor,
            system,
            at_time=time,
        )
        if staging_source_ip and staging_source_ip != system.ip:
            self._record_storyline_staged_archive(
                actor=process_actor,
                system=system,
                archive_path=archive_destination,
                source_ip=staging_source_ip,
                staged_at=time,
            )
            malicious_event["staged_archive"] = archive_destination
    task_name = _extract_schtasks_option(command_line, "tn")
    if task_name and "/create" in command_line.lower():
        self._record_storyline_scheduled_task_command(system, task_name, command_line)
    self._record_storyline_service_create_command(system, command_line)
    self._record_storyline_account_create_command(system, command_line)

    # Companions consume this root identity in order; their RNG draws precede the
    # termination draw. Keep lifecycle admission and registration in this handler.
    _emit_process_output_file(
        self,
        system=system,
        process_actor=process_actor,
        pid=pid,
        parent_pid=parent_pid,
        process_name=process_name,
        process_command_line=process_command_line,
        process_logon_id=process_logon_id,
        output_file=output_file,
        os_category=os_category,
        time=time,
        rng=rng,
        malicious_event=malicious_event,
    )
    _emit_process_http_companion(
        self,
        system=system,
        pid=pid,
        process_name=process_name,
        command_line=command_line,
        time=time,
        rng=rng,
        malicious_event=malicious_event,
    )
    _emit_process_database_companion(
        self,
        system=system,
        pid=pid,
        process_name=process_name,
        command_line=command_line,
        time=time,
        rng=rng,
        malicious_event=malicious_event,
        os_category=os_category,
    )
    _emit_process_scp_companion(
        self,
        system=system,
        process_actor=process_actor,
        pid=pid,
        process_name=process_name,
        command_line=command_line,
        time=time,
        rng=rng,
        os_category=os_category,
    )

    _EXPLICIT_CRED_TOOLS = {"psexec", "wmic", "runas", "schtasks"}
    proc_basename = (
        process_name.rsplit("\\", 1)[-1].lower() if "\\" in process_name else process_name.lower()
    )
    command_lower = command_line.lower()
    uses_explicit_creds = proc_basename in _EXPLICIT_CRED_TOOLS or (
        proc_basename in {"net.exe", "net1.exe"}
        and any(token in command_lower for token in ("/user:", " /u:", " /user "))
    )
    if uses_explicit_creds and os_category == "windows":
        cred_time = time - timedelta(milliseconds=rng.randint(5, 50))
        self.activity_generator.generate_explicit_credentials(
            user=process_actor,
            system=system,
            time=cred_time,
            target_username=process_actor.username,
            target_server="localhost",
            process_name=process_name,
            process_pid=pid,
        )

    if os_category == "windows" and getattr(spec, "supplementary", "auto") != "none":
        self.activity_generator._expand_and_emit(
            "process_create",
            time,
            actor=process_actor,
            target_system=system,
            command_line=command_line,
            os_category=os_category,
            source_pid=pid,
            logon_id=process_logon_id,
            skip_types=explicit_types,
        )

    # Mark as story process and schedule termination
    self.state_manager.mark_story_process(system.hostname, pid)
    lifetime = (
        _macos_foreground_lifetime(process_name, process_command_line)
        if os_category == "macos"
        else _estimate_process_lifetime(process_name, process_command_line)
    )
    pipeline_parent_termination_time: datetime | None = None
    if lifetime is not None:
        term_delay = rng.uniform(lifetime[0], lifetime[1])
        term_time = time + timedelta(seconds=term_delay)
        pipeline_parent_termination_time = term_time
        shell_release_time = term_time
        terminate_immediately = False
        if os_category == "windows":
            from evidenceforge.generation.activity.generator import (
                _windows_foreground_lifetime,
            )

            terminate_immediately = (
                _windows_foreground_lifetime(process_name, process_command_line) is not None
                and process_ref is None
                and bool(future_specs)
                and getattr(future_specs[0], "type", "") == "smb_activity"
            )
            canonical_close_getter = getattr(
                self.activity_generator,
                "foreground_process_termination_time",
                None,
            )
            canonical_close = (
                canonical_close_getter(system.hostname, pid)
                if callable(canonical_close_getter)
                else None
            )
            if terminate_immediately and canonical_close is not None:
                term_time = ensure_utc(canonical_close)
                shell_release_time = term_time + timedelta(
                    milliseconds=(
                        180
                        + _stable_seed(
                            f"storyline_windows_shell_release:{system.hostname}:"
                            f"{process_logon_id}:{parent_pid}:{pid}:{term_time.isoformat()}"
                        )
                        % 721
                    )
                )
        if os_category == "linux":
            from evidenceforge.generation.activity.generator import (
                _linux_foreground_lifetime,
            )

            terminate_immediately = (
                _linux_foreground_lifetime(process_name, process_command_line) is not None
            )
            if process_ref is not None:
                terminate_immediately = False
            if terminate_immediately and self._process_has_following_same_host_connection(
                system,
                future_specs,
            ):
                terminate_immediately = False
        if os_category == "macos":
            canonical_close = self.activity_generator.foreground_process_termination_time(
                system.hostname, pid
            )
            if (
                canonical_close is None
                and process_ref is None
                and not self._process_has_following_same_host_connection(system, future_specs)
            ):
                canonical_close = (
                    self.activity_generator._process_foreground().plan_macos_command_completion(
                        system=system, pid=pid, preferred_at=term_time
                    )
                )
            terminate_immediately = (
                _macos_foreground_lifetime(process_name, process_command_line) is not None
                and canonical_close is not None
                and process_ref is None
                and not self._process_has_following_same_host_connection(system, future_specs)
            )
            if canonical_close is not None:
                term_time = ensure_utc(canonical_close)
                shell_release_time = term_time
        if pipeline_children:
            owner_pid = pipeline_children[-1].pid
            owner_close_getter = getattr(
                self.activity_generator,
                "foreground_process_termination_time",
                None,
            )
            owner_close = (
                owner_close_getter(system.hostname, owner_pid)
                if callable(owner_close_getter)
                else None
            )
            if owner_close is not None:
                parent_release_delay = 80 + (
                    _stable_seed(
                        f"storyline_linux_pipeline_parent_wait:{system.hostname}:"
                        f"{pid}:{owner_pid}:{ensure_utc(owner_close).isoformat()}"
                    )
                    % 921
                )
                pipeline_parent_termination_time = max(
                    ensure_utc(term_time),
                    ensure_utc(owner_close) + timedelta(milliseconds=parent_release_delay),
                )
                term_time = pipeline_parent_termination_time
                shell_release_time = term_time
                self.activity_generator._remember_foreground_process_finalizer(
                    system=system,
                    user=process_actor,
                    pid=pid,
                    process_name=process_name,
                    logon_id=process_logon_id,
                    termination_time=term_time,
                )
            from .process_pipeline import terminate_storyline_linux_pipeline_children

            terminate_storyline_linux_pipeline_children(
                self,
                children=pipeline_children,
                user=process_actor,
                system=system,
                logon_id=process_logon_id,
                parent_termination_time=pipeline_parent_termination_time,
                owner_pid=pipeline_children[-1].pid,
            )
        if terminate_immediately:
            self.activity_generator.generate_process_termination(
                user=process_actor,
                system=system,
                time=term_time,
                pid=pid,
                process_name=process_name,
                logon_id=process_logon_id,
                from_storyline=True,
                **({"macos_command_completed": True} if os_category == "macos" else {}),
            )
        else:
            release_storyline_index = (
                self._storyline_process_ref_release_index(
                    actor=process_actor,
                    system=system,
                    process_ref=process_ref,
                )
                if process_ref is not None
                else None
            )
            self._queue_story_process_termination(
                actor=process_actor,
                system=system,
                time=term_time,
                pid=pid,
                process_name=process_name,
                logon_id=process_logon_id,
                release_storyline_index=release_storyline_index,
            )
        if os_category == "linux":
            self.activity_generator.remember_linux_foreground_process_completion(
                system=system,
                username=process_actor.username,
                logon_id=process_logon_id,
                parent_pid=parent_pid,
                termination_time=shell_release_time,
                process_name=process_name,
                command_line=process_command_line,
            )
            self._storyline_shell_available_at[shell_key] = shell_release_time
            process_shell_key = (system.hostname, process_actor.username)
            self._storyline_shell_available_at[process_shell_key] = shell_release_time
        elif os_category == "windows" and terminate_immediately:
            if not hasattr(self, "_storyline_shell_available_at"):
                self._storyline_shell_available_at: dict[tuple[str, str], datetime] = {}
            for username in {actor.username, process_actor.username}:
                process_shell_key = (system.hostname, username)
                self._storyline_shell_available_at[process_shell_key] = max(
                    shell_release_time,
                    self._storyline_shell_available_at.get(
                        process_shell_key,
                        shell_release_time,
                    ),
                )

    return context.malicious_event


def _emit_process_output_file(
    self: StorylineMixin,
    *,
    system: System,
    process_actor: User,
    pid: int,
    parent_pid: int | None,
    process_name: str,
    process_command_line: str,
    process_logon_id: str,
    output_file: str | None,
    os_category: str,
    time: datetime,
    rng: random.Random,
    malicious_event: dict[str, Any],
) -> None:
    """Render the existing redirected-file occurrence after the root process exists."""
    if output_file:
        if os_category == "linux" and output_file.startswith("~/"):
            home = (
                "/root" if process_actor.username == "root" else f"/home/{process_actor.username}"
            )
            output_file = f"{home}/{output_file[2:]}"
        file_time = time + timedelta(seconds=rng.uniform(0.5, 3.0))
        from evidenceforge.events.base import OccurrenceBuilder
        from evidenceforge.events.contexts import (
            AuthContext,
            FileContext,
            ProcessContext,
        )

        host_ctx = self.activity_generator._build_host_context(system)
        running_proc = self.state_manager.get_process(system.hostname, pid)
        self.dispatcher.dispatch_builder(
            OccurrenceBuilder(
                timestamp=file_time,
                event_type="file_create",
                src_host=host_ctx,
                auth=AuthContext(username=process_actor.username),
                process=ProcessContext(
                    pid=pid,
                    parent_pid=parent_pid,
                    image=process_name,
                    command_line=process_command_line,
                    username=process_actor.username,
                    logon_id=process_logon_id,
                    start_time=running_proc.start_time if running_proc is not None else None,
                ),
                file=FileContext(path=output_file, action="create", pid=pid),
                storyline_origin=True,
            )
        )
        self._remember_storyline_file_available(
            system=system,
            path=output_file,
            available_at=file_time,
        )
        malicious_event["output_file"] = output_file


def _emit_implied_image_create(
    self: StorylineMixin,
    *,
    system: System,
    process_name: str,
    username: str,
    parent_pid: int | None,
    launch_time: datetime,
    os_category: str,
    malicious_event: dict[str, Any],
) -> None:
    """Create a launched image that no earlier evidence put on the host.

    An executable already installed (system path, catalogued application or binary)
    or produced earlier in the storyline (download, redirect, transfer) gets no
    creation. Any other image was necessarily written before it ran: its launching
    parent (dropper, exploited service, shell or desktop) is attributed with one
    creation shortly before the launch. Ground truth records it as implied.
    """
    from evidenceforge.generation.activity.executable_provenance import executable_preexists

    if executable_preexists(process_name, os_category, username):
        return
    file_key = self._storyline_local_file_key(system, process_name)
    if file_key in getattr(self, "_storyline_file_available_at", {}):
        return
    parent = (
        self.state_manager.get_process(system.hostname, parent_pid)
        if parent_pid is not None and parent_pid > 0
        else None
    )
    if parent is None:
        return
    launch = ensure_utc(launch_time)
    parent_start = ensure_utc(parent.start_time)
    if launch - parent_start < timedelta(milliseconds=20):
        return
    implied_rng = random.Random(
        _stable_seed(f"implied-image-create:{system.hostname}:{process_name}:{launch.isoformat()}")
    )
    file_time = launch - timedelta(milliseconds=implied_rng.randint(350, 2_500))
    floor = parent_start + timedelta(milliseconds=10)
    if file_time <= floor:
        file_time = parent_start + (launch - parent_start) / 2
    from evidenceforge.events.base import OccurrenceBuilder
    from evidenceforge.events.contexts import AuthContext, FileContext, ProcessContext

    host_ctx = self.activity_generator._build_host_context(system)
    self.dispatcher.dispatch_builder(
        OccurrenceBuilder(
            timestamp=file_time,
            event_type="file_create",
            src_host=host_ctx,
            auth=AuthContext(username=parent.username),
            process=ProcessContext(
                pid=parent.pid,
                parent_pid=parent.parent_pid,
                image=parent.image,
                command_line=parent.command_line,
                username=parent.username,
                integrity_level=parent.integrity_level,
                logon_id=parent.logon_id,
                start_time=parent.start_time,
            ),
            file=FileContext(path=process_name, action="create", pid=parent.pid),
            storyline_origin=True,
        )
    )
    self._remember_storyline_file_available(
        system=system,
        path=process_name,
        available_at=file_time,
    )
    malicious_event["implied_image_create"] = process_name


def _emit_process_http_companion(
    self: StorylineMixin,
    *,
    system: System,
    pid: int,
    process_name: str,
    command_line: str,
    time: datetime,
    rng: random.Random,
    malicious_event: dict[str, Any],
) -> None:
    """Request URL evidence through the network bundle using the resolved root process."""
    http_url = self._extract_http_url(command_line)
    if http_url is not None:
        parsed_target = self._parse_http_url_target(http_url)
        if parsed_target is not None:
            from urllib.parse import urlparse

            from evidenceforge.events.contexts import HttpContext

            hostname, dst_port = parsed_target
            parsed_url = urlparse(http_url)
            uri = parsed_url.path or "/"
            if parsed_url.query:
                uri = f"{uri}?{parsed_url.query}"
            mime_type = normalize_mime_type_for_path(uri, "text/plain")
            response_body_len = (
                apply_transfer_size_variance(
                    response_size_for_status(200, hostname, uri),
                    status_code=200,
                    host=hostname,
                    uri=uri,
                    content_type=mime_type,
                    variant_key=f"{system.ip}:{process_name}:{pid}",
                )
                if is_stable_resource_path(uri)
                else response_size_for_mime(rng, mime_type)
            )
            preserve_url_dst_ip = False
            dst_ip = self._resolve_storyline_network_target(hostname)
            if dst_ip is None:
                authored_dst_ip = self._storyline_authored_ip_for_hostname(hostname)
                if authored_dst_ip is not None:
                    dst_ip = authored_dst_ip
                    preserve_url_dst_ip = True
            if dst_ip is None:
                dst_ip = self._resolve_scenario_network_host(
                    hostname,
                    src_host=system.hostname,
                )
            service = "ssl" if dst_port == 443 else "http"
            network_time = self._clamp_after_storyline_process_source_create(
                system=system,
                pid=pid,
                network_time=time + timedelta(milliseconds=rng.randint(250, 900)),
                rng=rng,
            )
            http_user_agent, http_user_agent_known_absent = (
                self._storyline_http_user_agent_metadata_for_command(
                    system=system,
                    process_image=process_name,
                    command_line=command_line,
                    rng=rng,
                )
            )
            self.activity_generator.generate_connection(
                src_ip=system.ip,
                dst_ip=dst_ip,
                time=network_time,
                dst_port=dst_port,
                proto="tcp",
                service=service,
                duration=rng.uniform(0.8, 6.0),
                orig_bytes=rng.randint(300, 1400),
                resp_bytes=response_body_len,
                conn_state="SF",
                emit_dns=not _is_private_ip(dst_ip),
                source_system=system,
                pid=pid,
                hostname=hostname,
                process_image=process_name,
                preserve_dst_ip=preserve_url_dst_ip,
                http=HttpContext(
                    method="GET",
                    host=hostname,
                    uri=uri,
                    version="1.1",
                    user_agent=http_user_agent,
                    user_agent_known_absent=http_user_agent_known_absent,
                    request_body_len=0,
                    response_body_len=response_body_len,
                    status_code=200,
                    status_msg="OK",
                    resp_mime_types=[mime_type],
                    tags=[],
                ),
            )
            malicious_event["network_url"] = http_url


def _emit_process_database_companion(
    self: StorylineMixin,
    *,
    system: System,
    pid: int,
    process_name: str,
    command_line: str,
    time: datetime,
    rng: random.Random,
    malicious_event: dict[str, Any],
    os_category: str,
) -> None:
    """Retain database fallback and denial semantics before requesting network evidence."""
    from evidenceforge.generation.engine.storyline_helpers.process import _IPV4_LITERAL_RE

    remote_db_target = self._extract_database_client_target(command_line, os_category)
    if remote_db_target is not None:
        target_host, dst_port, service = remote_db_target
        target_ip = self._resolve_storyline_network_target(target_host)
        target_hostname = None if _IPV4_LITERAL_RE.fullmatch(target_host) else target_host
        unresolved_single_label_fallback = False
        if target_ip is None and target_hostname is not None:
            ad_domain = getattr(self, "_ad_domain", "")
            target_lower = target_hostname.rstrip(".").lower()
            unresolved_single_label = "." not in target_lower
            looks_internal = target_lower.endswith(".local") or (
                bool(ad_domain) and target_lower.endswith(f".{ad_domain.lower()}")
            )
            if unresolved_single_label:
                if self._is_local_database_instance_target(target_hostname):
                    target_hostname = None
                else:
                    target_ip = self._unresolved_database_target_ip(target_hostname)
                    unresolved_single_label_fallback = target_ip is not None
                    if ad_domain:
                        target_hostname = f"{target_hostname}.{ad_domain}"
            elif not looks_internal:
                target_ip = self._resolve_scenario_network_host(
                    target_hostname,
                    src_host=system.hostname,
                )
        if target_ip is not None:
            target_system = self._system_for_ip(target_ip)
            failed_private_attempt = unresolved_single_label_fallback or (
                target_system is None and _is_private_ip(target_ip)
            )
            firewall_ctx = None
            conn_state = "SF"
            duration = rng.uniform(0.6, 8.0)
            orig_bytes = rng.randint(180, 900)
            resp_bytes = rng.randint(800, 6000)
            rendered_service = service
            if failed_private_attempt:
                from evidenceforge.events.contexts import FirewallContext

                src_iface = self._resolve_firewall_interface(system.ip)
                dst_iface = self._resolve_firewall_interface(target_ip)
                firewall_ctx = FirewallContext(
                    action="deny",
                    msg_id=106023,
                    connection_id=0,
                    src_interface=src_iface,
                    dst_interface=dst_iface,
                    access_group=f"{src_iface}_access_in",
                )
                conn_state = self._get_firewall_deny_conn_state()
                duration = rng.uniform(0.02, 0.45)
                orig_bytes = 0
                resp_bytes = 0
                rendered_service = None
            connection_time = self._clamp_after_storyline_process_source_create(
                system=system,
                pid=pid,
                network_time=time + timedelta(milliseconds=rng.randint(250, 900)),
                rng=rng,
            )
            self.activity_generator.generate_connection(
                src_ip=system.ip,
                dst_ip=target_ip,
                time=connection_time,
                dst_port=dst_port,
                proto="tcp",
                service=rendered_service,
                duration=duration,
                orig_bytes=orig_bytes,
                resp_bytes=resp_bytes,
                conn_state=conn_state,
                emit_dns=target_hostname is not None,
                source_system=system,
                pid=pid,
                hostname=target_hostname,
                process_image=process_name,
                firewall=firewall_ctx,
            )
            malicious_event["network_target"] = target_host
            malicious_event["network_target_ip"] = target_ip
            malicious_event["network_target_port"] = dst_port


def _emit_process_scp_companion(
    self: StorylineMixin,
    *,
    system: System,
    process_actor: User,
    pid: int,
    process_name: str,
    command_line: str,
    time: datetime,
    rng: random.Random,
    os_category: str,
) -> None:
    """Delegate modeled receivers to SSH before producing transfer-specific artifacts."""
    scp_destination = self._extract_scp_destination(command_line, os_category)
    scp_target = scp_destination[0] if scp_destination is not None else None
    if scp_target is not None:
        dst_ip = self._resolve_storyline_network_target(scp_target)
        if dst_ip:
            transfer_time = self._clamp_after_storyline_process_source_create(
                system=system,
                pid=pid,
                network_time=time + timedelta(milliseconds=rng.randint(250, 900)),
                rng=rng,
            )
            target_system = self._system_for_ip(dst_ip)
            modeled_linux_receiver = bool(
                target_system is not None and _get_os_category(target_system.os) == "linux"
            )
            source_port = (
                self.activity_generator.preview_ssh_source_port(
                    system.ip,
                    dst_ip,
                    None,
                    rng,
                    _get_os_category(system.os),
                    transfer_time,
                )
                if modeled_linux_receiver
                else self.activity_generator.reserve_ssh_source_port(
                    system.ip,
                    dst_ip,
                    None,
                    rng,
                    _get_os_category(system.os),
                    time=transfer_time,
                )
            )
            transfer_duration = (
                # Leave a real authentication window before exact SCP close.
                rng.uniform(12.0, 40.0) if modeled_linux_receiver else rng.uniform(2.0, 30.0)
            )
            source_path = self._extract_scp_source_path(command_line, os_category) or ""
            source_content = None
            runtime_manager = getattr(
                self.activity_generator,
                "_runtime_content_manager",
                None,
            )
            if runtime_manager is not None and source_path:
                source_record = runtime_manager.resolve_record(
                    system.hostname,
                    process_actor.username,
                    source_path,
                    "linux",
                )
                if source_record is not None:
                    source_content = source_record.content
            if source_content is None and source_path:
                content_rng = random.Random(
                    _stable_seed(
                        "storyline_scp_source_content:"
                        f"{system.hostname}:{source_path}:{transfer_time.isoformat()}"
                    )
                )
                source_content = FileContentIdentity(
                    file_object_id=local_file_identity(
                        system.hostname, os_category, source_path
                    ).object_id,
                    version=1,
                    size_bytes=content_rng.randint(600_000, 1_800_000),
                    mime_type=(
                        "application/gzip"
                        if source_path.casefold().endswith((".gz", ".tgz"))
                        else "application/octet-stream"
                    ),
                    seed_ref=stable_uuid(
                        "storyline-scp-content",
                        system.hostname,
                        source_path,
                    ),
                )
            orig_bytes = (
                source_content.size_bytes + rng.randint(8_192, 32_768)
                if source_content is not None
                else rng.randint(20_000, 250_000)
            )
            resp_bytes = rng.randint(4_000, 40_000)
            if modeled_linux_receiver and target_system is not None and scp_destination is not None:
                target_user = self._resolve_scp_target_user(
                    extracted_username=scp_destination[2],
                    fallback_username=process_actor.username,
                )
                transport_uid = self.activity_generator.generate_ssh_session(
                    user=self.activity_generator._user_model_for_username(target_user),
                    target_system=target_system,
                    time=transfer_time,
                    source_ip=system.ip,
                    source_system=system,
                    source_port=source_port,
                    source_pid=pid,
                    source_process_image=process_name,
                    duration=transfer_duration,
                    orig_bytes=orig_bytes,
                    resp_bytes=resp_bytes,
                    auth_method="publickey",
                    emit_session_close=True,
                    defer_session_close=True,
                    source="storyline_scp",
                )
                network_plan_getter = getattr(
                    self.dispatcher,
                    "network_plan_for",
                    None,
                )
                transport_plan = (
                    network_plan_getter(transport_uid) if callable(network_plan_getter) else None
                )
                transfer_completed_at = (
                    transport_plan.closed_at
                    if transport_plan is not None
                    else transfer_time + timedelta(seconds=transfer_duration)
                )
                self._emit_scp_receiver_artifacts(
                    source_system=system,
                    target_system=target_system,
                    actor=process_actor,
                    source_pid=pid,
                    source_process=process_name,
                    source_command=command_line,
                    source_path=source_path,
                    target_user=target_user,
                    target_path=scp_destination[1],
                    transfer_time=transfer_time,
                    source_port=source_port,
                    transfer_completed_at=transfer_completed_at,
                    source_content=source_content,
                    rng=rng,
                )
            else:
                self.activity_generator.generate_connection(
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    time=transfer_time,
                    dst_port=22,
                    proto="tcp",
                    service="ssh",
                    duration=transfer_duration,
                    orig_bytes=orig_bytes,
                    resp_bytes=resp_bytes,
                    conn_state="SF",
                    emit_dns=not _is_private_ip(dst_ip),
                    source_system=system,
                    pid=pid,
                    process_image=process_name,
                    src_port=source_port,
                )


def handle_create_remote_thread(
    self: StorylineMixin, spec: CreateRemoteThreadEventSpec, context: TypedEventContext
) -> dict[str, Any] | None:
    """Execute the create_remote_thread evidence path using the existing runtime owners."""
    from evidenceforge.generation.engine.storyline_helpers.process import (
        _normalize_storyline_process_image,
    )

    actor = context.actor
    system = context.system
    time = context.time
    rng = context.rng
    malicious_event = context.malicious_event
    source_pid, source_image = self._last_storyline_process_for_system(
        system,
        actor=actor,
    )
    # Use a realistic target PID — look up the process name from
    # system PIDs or use a plausible default (not 4 = System kernel)
    target_image = _normalize_storyline_process_image(
        spec.target_process,
        _get_os_category(system.os),
        username=actor.username,
    )
    target_name = target_image.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
    if source_pid <= 0:
        # Without a live source process, there is no realistic Sysmon
        # Event 8 relationship to render. Keep the storyline record,
        # but mark it skipped instead of claiming generated evidence.
        malicious_event["target_process"] = target_image
        malicious_event["skipped_reason"] = "no_live_source_process"
    else:
        effect_time = self._clamp_after_storyline_process_source_create(
            system=system,
            pid=source_pid,
            network_time=time,
            rng=rng,
        )
        target_pid = self.activity_generator._get_system_pid(
            system.hostname,
            target_name.replace(".exe", ""),
            0x27C,  # 636 default
        )
        evidence_emitted = self.activity_generator.generate_create_remote_thread(
            user=actor,
            system=system,
            time=effect_time,
            source_pid=source_pid,
            source_image=source_image,
            target_pid=target_pid,
            target_image=target_image,
        )
        malicious_event["target_process"] = target_image
        if not evidence_emitted:
            malicious_event["skipped_reason"] = "no_live_target_process"

    return context.malicious_event


def handle_process_access(
    self: StorylineMixin, spec: ProcessAccessEventSpec, context: TypedEventContext
) -> dict[str, Any] | None:
    """Execute the process_access evidence path using the existing runtime owners."""
    from evidenceforge.generation.engine.storyline_helpers.process import (
        _normalize_storyline_process_image,
    )

    actor = context.actor
    system = context.system
    time = context.time
    rng = context.rng
    malicious_event = context.malicious_event
    source_pid, source_image = self._last_storyline_process_for_system(
        system,
        actor=actor,
    )
    os_category = _get_os_category(system.os)
    target_image = _normalize_storyline_process_image(
        spec.target_process,
        os_category,
        username=actor.username,
    )
    if source_pid <= 0:
        # Without a live source process, there is no realistic Sysmon
        # Event 10 relationship to render. Keep the storyline record,
        # but mark it skipped instead of claiming generated evidence.
        malicious_event["target_process"] = target_image
        malicious_event["skipped_reason"] = "no_live_source_process"
    else:
        target_name = target_image.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
        target_pid = self.activity_generator._get_system_pid(
            system.hostname,
            target_name.replace(".exe", ""),
            0x27C,
        )
        evidence_emitted = self.activity_generator.generate_process_access(
            user=actor,
            system=system,
            time=self._clamp_after_storyline_process_source_create(
                system=system,
                pid=source_pid,
                network_time=time,
                rng=rng,
            ),
            source_pid=source_pid,
            source_image=source_image,
            target_pid=target_pid,
            target_image=target_image,
            granted_access=spec.access_mask,
        )
        malicious_event["target_process"] = target_image
        if not evidence_emitted:
            malicious_event["skipped_reason"] = "no_live_target_process"

    return context.malicious_event


def _handle_unsuccessful_process(
    runtime: StorylineMixin, spec: ProcessEventSpec, context: TypedEventContext
) -> dict[str, Any]:
    """Record an explicit no-new-execution outcome on its exact existing caller."""
    from evidenceforge.generation.actions.process_policy import (
        generate_policy_refusal,
        record_denied_process_launch,
        record_failed_process_exec,
    )
    from evidenceforge.models.exceptions import StateError

    label = {
        "denied": "Denied launch",
        "exec_failed": "Returning exec failure",
        "policy_refused": "App-policy refusal",
    }[spec.outcome]
    if _get_os_category(context.system.os) != "macos":
        raise StateError(f"{label} currently requires a Mac workstation")
    reference = getattr(runtime, "_storyline_process_refs", {}).get(
        (context.system.hostname, context.actor.username, spec.parent_ref)
    )
    if reference is None or len(reference) != 3:
        raise StateError(f"{label} requires an earlier exact process_ref lifetime")
    pid, image, object_id = reference
    state = runtime.state_manager
    parent = state.get_process_identity(context.system.hostname, pid)
    if parent is None or parent.object_id != object_id or parent.image != image:
        raise StateError(f"{label} parent_ref no longer names its original live process")
    if spec.outcome == "policy_refused":
        refusal = generate_policy_refusal(
            runtime.activity_generator,
            system=context.system,
            actor=parent,
            attempted_at=context.time,
            image=spec.process_name,
        )
        context.malicious_event.update(
            process_name=refusal.target.image,
            command_line=spec.command_line or spec.process_name,
            outcome=spec.outcome,
            refused_target_pid=refusal.target.pid,
            refusal_cause="unclassified",
            execution_stage="unclassified",
            expected_sources=["macos_unified_log"] if refusal.native else [],
        )
        return context.malicious_event
    recorder = (
        record_denied_process_launch if spec.outcome == "denied" else record_failed_process_exec
    )
    result = recorder(
        state,
        actor=parent,
        attempted_at=context.time,
        image=spec.process_name,
        command_line=spec.command_line or spec.process_name,
    )
    context.malicious_event.update(
        process_name=result.image,
        command_line=result.command_line,
        outcome=spec.outcome,
        skipped_reason=(
            "execution_denied_before_spawn"
            if spec.outcome == "denied"
            else "exec_failed_caller_preserved"
        ),
        expected_sources=[],
    )
    return context.malicious_event
