# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Bundle-owned process creation and termination over existing runtime owners."""

from __future__ import annotations

import logging
import ntpath
import random
import shlex
from contextlib import ExitStack
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import cast

from evidenceforge.events.base import OccurrenceBuilder
from evidenceforge.events.command_derivation import CommandDerivation
from evidenceforge.events.content_identity import (
    BinaryReleaseIdentity,
    LocalArtifactBinaryIdentity,
    Platform,
    ProcessBinaryIdentity,
    UnresolvedBinaryIdentity,
    canonical_native_path,
)
from evidenceforge.events.contexts import (
    AuthContext,
    ProcessContext,
)
from evidenceforge.events.dispatcher import (
    ActionCohortEffectMemberBinding,
    EventDispatcher,
    PreparedDispatchStateIntent,
)
from evidenceforge.events.identity import (
    EventIdentityPlan,
    ProcessIdentity,
)
from evidenceforge.events.lifecycle import (
    ActionLifecycleContext,
)
from evidenceforge.events.macos_exec_script import MacosExecScript
from evidenceforge.events.macos_spawn_io import MacosSpawnIO
from evidenceforge.events.macos_terminal import MacosTerminalObservation
from evidenceforge.events.process_executable import ProcessExecutableVersion
from evidenceforge.events.process_outcome import PosixProcessExit
from evidenceforge.generation.actions import (
    EffectRequirement,
    ExecutionEffectPlanError,
    ExecutionEffectPlanErrorCode,
    ProcessExecutionRequest,
    ProcessTerminationRequest,
)
from evidenceforge.generation.actions.base import ActionAnchor
from evidenceforge.generation.actions.command_effects import (
    ExecutionEffectAuditCohortEntry,
    ExecutionEffectPlan,
    FileEffectIntent,
)
from evidenceforge.generation.actions.endpoint_effects import (
    PreparedFileEffectPayload,
    PreparedProcessEffectActor,
)
from evidenceforge.generation.actions.macos_browser_helper import MacosBrowserHelperStartup
from evidenceforge.generation.actions.macos_finder import MacosFinderStartup
from evidenceforge.generation.actions.macos_pty_command import MacosPtyCommandStartup
from evidenceforge.generation.actions.posix_process import (
    process_exec_occurrence,
    process_exit_occurrence,
    process_fork_occurrence,
)
from evidenceforge.generation.actions.posix_process_cleanup import prepare_surviving_child_adoptions
from evidenceforge.generation.actions.process_execution import ProcessExecutionReuseIntent
from evidenceforge.generation.actions.windows_process_security import (
    prepare_windows_process_creation_security,
)
from evidenceforge.generation.activity.direct_exec import literal_shell_child_arguments
from evidenceforge.generation.activity.helpers import (
    _get_os_category,
    _get_rng,
)
from evidenceforge.generation.activity.process_helpers import (
    _PROCESS_ENDPOINT_ACTION_COHORT_MEMBER_LIMIT,
    _SYSTEM_ACCOUNT_LOGON_IDS,
    _SYSTEM_ACCOUNTS,
    _is_bare_windows_explorer_launch,
    _linux_foreground_lifetime,
    _linux_shell_process_reserves_foreground,
    _process_termination_delay_after_activity_seconds,
    _windows_service_process_account,
    normalize_process_command,
)
from evidenceforge.generation.activity.service_process_profiles import (
    matching_service_worker,
)
from evidenceforge.generation.command_derivation import step as derivation_step
from evidenceforge.generation.deployment_registry import (
    LocalArtifactPublishToken,
)
from evidenceforge.generation.lifecycle_authority import (
    GeneratorLifecycleAuthority,
)
from evidenceforge.generation.runtime_content import (
    RuntimeContentIdentityManager,
)
from evidenceforge.generation.state_manager import (
    StateManager,
)
from evidenceforge.generation.timing.phase_allocation import partition_phase_interval
from evidenceforge.generation.windows_tokens import (
    windows_process_token_profile as _windows_token_profile,
)
from evidenceforge.models.exceptions import StateError
from evidenceforge.models.scenario import System
from evidenceforge.models.state import RunningProcess
from evidenceforge.utils.rng import _stable_seed
from evidenceforge.utils.time import ensure_utc

from .process_execution_stages import (
    PreparedProcessPublication,
    ProcessActorResolution,
    ProcessEvidencePlan,
    ProcessExecutionAdmission,
    ProcessLaunchPlan,
    ProcessRootPlan,
)
from .process_support import policy
from .process_support.actors import ProcessActorResolver
from .process_support.capabilities import (
    FrozenGenericLogoffProcessCloseCapability,
    ProcessActivityTiming,
    ProcessIdentityCapabilities,
)
from .process_support.effects import ProcessEvidencePreparer
from .process_support.foreground import ProcessForegroundLifecycle
from .process_support.parents import ProcessParentResolver
from .process_support.queries import ProcessStateQueries
from .process_support.reuse import ProcessReusePolicy
from .process_support.scheduling import ProcessLaunchScheduler
from .process_support.sources import ProcessSourceTiming

logger = logging.getLogger(__name__)


class ProcessReuseKind(StrEnum):
    """Existing reuse paths with distinct visibility and activity bookkeeping."""

    EXPLORER = "explorer"
    SINGLETON = "singleton"
    SERVICE = "service"
    APPLICATION = "application"
    BROWSER = "browser"
    BOUNDED = "bounded"


@dataclass(frozen=True)
class ProcessReuseCandidate:
    """Selected process and the existing bookkeeping contract for that path."""

    pid: int
    kind: ProcessReuseKind


@dataclass(frozen=True)
class RetainedFinderLaunch:
    """Current startup journal and its immutable admission intent, owned by activity."""

    request: ProcessExecutionRequest
    launch: ProcessLaunchPlan
    startup: MacosFinderStartup
    binary: BinaryReleaseIdentity


@dataclass(frozen=True)
class ProcessExecutionService:
    """Ephemeral dependency binding; all durable state remains on existing owners."""

    actors: ProcessActorResolver
    reuse: ProcessReusePolicy
    parents: ProcessParentResolver
    scheduling: ProcessLaunchScheduler
    foreground: ProcessForegroundLifecycle
    sources: ProcessSourceTiming
    effects: ProcessEvidencePreparer
    queries: ProcessStateQueries
    identity: ProcessIdentityCapabilities
    activity_timing: ProcessActivityTiming
    state_manager: StateManager
    dispatcher: EventDispatcher
    lifecycle_authority: GeneratorLifecycleAuthority
    runtime_content_manager: RuntimeContentIdentityManager | None
    finder_startups: dict[str, RetainedFinderLaunch]

    def bounded_reuse_intent(
        self,
        *,
        request: ProcessExecutionRequest,
        actor: PreparedProcessEffectActor,
    ) -> tuple[bool, ProcessExecutionReuseIntent | None]:
        """Find and authenticate an exact bounded reuse without mutating its process."""

        if request.source_visible_by is None:
            return False, None
        if request.ensure_file_event or any(
            effect.spec.requirement != EffectRequirement.OPTIONAL
            for effect in request.requested_endpoint_effects
        ):
            return False, None
        if not request.suppress_command_file_effect:
            from evidenceforge.generation.activity.edr_pools import (
                select_command_file_side_effect,
            )

            if select_command_file_side_effect(actor.image, actor.command_line) is not None:
                return False, None
        if self.runtime_content_manager is not None:
            resolved_binary = self.dispatcher.resolve_process_binary_identity(
                request.system.hostname,
                actor.username,
                actor.image,
                cast(Platform, _get_os_category(request.system.os)),
            )
            if isinstance(resolved_binary, UnresolvedBinaryIdentity):
                return False, None

        candidate = self.select_existing_process(
            request,
            process_name=actor.image,
            command_line=actor.command_line,
            username=actor.username,
            logon_id=actor.logon_id,
            time=actor.started_at,
            preflight=True,
        )
        candidate_pid = candidate.pid if candidate is not None else None
        if candidate_pid is None:
            return False, None
        if candidate_pid <= 0:
            return True, None

        running = self.state_manager.get_process(request.system.hostname, candidate_pid)
        identity = self.state_manager.get_process_identity(
            request.system.hostname,
            candidate_pid,
        )
        source_frontier = self.sources.process_source_create_bound(request.system, candidate_pid)
        if running is None or identity is None or source_frontier is None:
            return True, None
        if source_frontier > ensure_utc(request.source_visible_by):
            return True, None
        return True, ProcessExecutionReuseIntent(
            hostname=request.system.hostname,
            process_object_id=identity.object_id,
            pid=candidate_pid,
            parent_pid=running.parent_pid,
            image=running.image,
            command_line=running.command_line,
            username=running.username,
            logon_id=running.logon_id,
            started_at=running.start_time,
            source_frontier=source_frontier,
        )

    def execute_bounded_reuse(
        self,
        *,
        request: ProcessExecutionRequest,
        actor: PreparedProcessEffectActor,
    ) -> int:
        """Revalidate one immutable bounded reuse token before activity mutation."""

        intent = request.reuse_intent
        deadline = request.source_visible_by
        if intent is None or deadline is None:
            return 0
        identity = self.state_manager.get_process_identity(intent.hostname, intent.pid)
        running = self.state_manager.get_process(intent.hostname, intent.pid)
        source_frontier = self.sources.process_source_create_bound(request.system, intent.pid)
        if (
            identity is None
            or running is None
            or identity.object_id != intent.process_object_id
            or running.parent_pid != intent.parent_pid
            or running.image != intent.image
            or running.command_line != intent.command_line
            or running.username != intent.username
            or running.logon_id != intent.logon_id
            or ensure_utc(running.start_time) != intent.started_at
            or source_frontier != intent.source_frontier
            or source_frontier > ensure_utc(deadline)
            or actor.hostname != intent.hostname
            or actor.image != intent.image
            or actor.username != intent.username
            or actor.logon_id != intent.logon_id
            or not self.queries._is_pid_active_at(request.system, intent.pid, actor.started_at)
        ):
            return 0
        reuse_found, authenticated = self.bounded_reuse_intent(
            request=replace(request, reuse_intent=None),
            actor=actor,
        )
        if not reuse_found or authenticated != intent:
            return 0
        return self.complete_process_reuse(
            request,
            ProcessReuseCandidate(intent.pid, ProcessReuseKind.BOUNDED),
            time=actor.started_at,
        )

    def select_existing_process(
        self,
        request: ProcessExecutionRequest,
        *,
        process_name: str,
        command_line: str,
        username: str,
        logon_id: str,
        time: datetime,
        explicit_parent: RunningProcess | None = None,
        prepared_requires_new_root: bool = False,
        preflight: bool = False,
    ) -> ProcessReuseCandidate | None:
        """Select in the existing precedence order, keeping preflight allocation-free."""
        system = request.system
        if request.new_posix_session or (
            request.arguments is not None and request.macos_launch_kind != "finder"
        ):
            return None
        if (
            not preflight
            and not prepared_requires_new_root
            and not request.from_storyline
            and request.source_visible_by is None
            and _get_os_category(system.os) == "windows"
            and process_name.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower() == "explorer.exe"
            and _is_bare_windows_explorer_launch(process_name, command_line)
            and logon_id not in _SYSTEM_ACCOUNT_LOGON_IDS.values()
        ):
            pid = self.parents._ensure_session_explorer_pid(
                system, self.identity.user_for_username(username), time, logon_id
            )
            if pid is not None:
                return ProcessReuseCandidate(pid, ProcessReuseKind.EXPLORER)

        candidate_pid = (
            self.reuse._existing_windows_singleton_pid(system, process_name, time)
            if preflight or (not prepared_requires_new_root and not request.require_exact_parent)
            else None
        )
        if preflight:
            # Preserve the bounded path's parent lookup after singleton selection.
            explicit_parent = self.state_manager.get_process(system.hostname, request.parent_pid)
        if candidate_pid is not None:
            return ProcessReuseCandidate(candidate_pid, ProcessReuseKind.SINGLETON)
        if (
            not prepared_requires_new_root
            and _get_os_category(system.os) == "windows"
            and explicit_parent is not None
            and ntpath.basename(explicit_parent.image).lower() == "services.exe"
        ):
            candidate_pid = self.reuse._existing_windows_singleton_service_pid(
                system=system,
                process_name=process_name,
                time=time,
                username=username,
                command_line=command_line,
            )
            if candidate_pid is not None:
                return ProcessReuseCandidate(candidate_pid, ProcessReuseKind.SERVICE)
        if not prepared_requires_new_root and not request.from_storyline:
            candidate_pid = self.reuse._existing_persistent_user_app_pid(
                system=system,
                username=username,
                logon_id=logon_id,
                process_name=process_name,
                command_line=command_line,
                time=time,
                source_visible_by=request.source_visible_by,
                update_activity=not preflight,
            )
            if candidate_pid is not None:
                return ProcessReuseCandidate(candidate_pid, ProcessReuseKind.APPLICATION)
        if (
            not preflight
            and not prepared_requires_new_root
            and not request.from_storyline
            and request.allow_existing_browser_reuse
        ):
            candidate_pid = self.reuse._existing_user_browser_pid(
                system=system,
                username=username,
                logon_id=logon_id,
                process_name=process_name,
                command_line=command_line,
                time=time,
                source_visible_by=request.source_visible_by,
                allow_deferred_start=(
                    request.source_visible_by is None and not request.preserve_requested_time
                ),
            )
            if candidate_pid is not None:
                return ProcessReuseCandidate(candidate_pid, ProcessReuseKind.BROWSER)
        return None

    def complete_process_reuse(
        self,
        request: ProcessExecutionRequest,
        candidate: ProcessReuseCandidate,
        *,
        time: datetime,
    ) -> int:
        """Apply the selected path's source check, optional audit and activity update."""
        if candidate.kind not in {
            ProcessReuseKind.EXPLORER,
            ProcessReuseKind.BOUNDED,
        } and not self.sources._process_source_visible_by(
            system=request.system, pid=candidate.pid, deadline=request.source_visible_by
        ):
            return 0
        self.reuse._record_reused_process_optional_effects(request.prepared_effects)
        if candidate.kind in {
            ProcessReuseKind.EXPLORER,
            ProcessReuseKind.SINGLETON,
            ProcessReuseKind.BOUNDED,
        } or (
            candidate.kind is ProcessReuseKind.SERVICE
            and self.state_manager.get_process(request.system.hostname, candidate.pid) is not None
        ):
            self.state_manager.update_process_activity_time(
                request.system.hostname, candidate.pid, time
            )
        return candidate.pid

    def execute_existing_posix(
        self,
        *,
        system: System,
        before: ProcessIdentity,
        image: str,
        arguments: tuple[str, ...],
        at: datetime,
        source_visible_by: datetime | None = None,
    ) -> ProcessIdentity:
        """Replace a known POSIX image through the exact State/source transaction.

        This boundary owns image replacement only. The requesting action retains
        authentication, terminal allocation and lifetime close ownership.
        """
        if _get_os_category(system.os) != "linux" or before.hostname != system.hostname:
            raise StateError("Ordinary POSIX replacement currently requires a Linux process")
        if not arguments or arguments[0] != image:
            raise StateError("POSIX replacement arguments must start with the executable image")
        builder = self.state_manager.begin_action_cohort_materialization()
        after = builder.execute_process(
            before,
            image=image,
            command_line=shlex.join(arguments),
            arguments=arguments,
            executed_at=at,
        )
        state_plan = builder.seal()
        event = process_exec_occurrence(
            host=self.identity.host_context(system),
            before=before,
            after=after,
            integrity_level="System" if before.principal == "root" else "Medium",
        )
        with self.dispatcher.source_timing_planner.prepared_planning() as timing:
            carrier = self.dispatcher.prepare_action_cohort_projection(
                event,
                source_timing_preparation=timing,
            )
        facts = self.dispatcher.action_cohort_projection_facts(carrier)
        visible = tuple(
            source.projected_timestamp
            for source in facts.sources
            if source.format_name == "ecar"
            and source.status in {"visible", "delayed"}
            and source.projected_timestamp is not None
        )
        if source_visible_by is not None and visible and max(visible) >= source_visible_by:
            self.dispatcher.cancel_prepared_action_cohort_projection(carrier)
            raise StateError("POSIX execution cannot become visible before its dependent evidence")
        dispatch = self.dispatcher.bind_action_cohort_projection(carrier, state_plan=state_plan)
        stable_id = f"posix-exec:{after.execution_id}"
        effects = ExecutionEffectPlan(
            ActionAnchor("process_execution", stable_id, source="posix_image_replacement"),
            (),
        )
        batch = self.dispatcher.prepare_action_cohort_batch(
            stable_id,
            state_plan,
            (dispatch,),
            (ExecutionEffectAuditCohortEntry(effects, effects.reconcile(())),),
            (),
            (),
        )
        self.dispatcher.publish_prepared_action_cohort_batch(batch)
        return after

    def create(self, request: ProcessExecutionRequest) -> int:
        """Execute process admission, planning, preparation, publication and bookkeeping."""
        retained = self.finder_startups.get(request.stable_id)
        if retained is not None:
            if (
                retained.request != request
                or retained.request.effect_plan != request.effect_plan
                or retained.request.prepared_effects != request.prepared_effects
            ):
                raise StateError("Pending Mac startup changed its original execution request")
            return self._continue_finder(request.stable_id, retained)
        admission = self._prepare_execution(request)
        actor = self._resolve_actor(request, admission)
        if isinstance(actor, int):
            return actor
        launch = self._plan_launch(request, admission, actor)
        if isinstance(launch, int):
            return launch
        # Due closes own independent commits and must precede frozen State/timing plans.
        self.foreground._finalize_due_process_lifetimes(launch.time, exhaust=False)
        if request.macos_launch_kind == "finder":
            retained = self._prepare_finder(request, admission, launch)
            self.finder_startups[request.stable_id] = retained
            return self._continue_finder(request.stable_id, retained)
        parent = self.state_manager.get_process_identity(request.system.hostname, launch.parent_pid)
        session = self.state_manager.get_session_at(launch.actor.logon_id, launch.time)
        if (
            _get_os_category(request.system.os) == "macos"
            and session is not None
            and session.session_kind == "ssh"
            and parent is not None
            and parent.job_control is not None
            and type(
                self.state_manager.known_macos_terminal(parent.job_control.session, launch.time)
            )
            is MacosTerminalObservation
        ):
            retained = self._prepare_pty_command(request, admission, launch, parent)
            self.finder_startups[request.stable_id] = retained
            return self._continue_finder(request.stable_id, retained)
        if (
            _get_os_category(request.system.os) == "macos"
            and parent is not None
            and self.identity.macos_execution_metadata is not None
            and any(
                rule.parent_image == parent.image
                for rule in self.identity.macos_execution_metadata.profile.browser_helpers
            )
        ):
            retained = self._prepare_browser_helper(request, admission, launch, parent)
            self.finder_startups[request.stable_id] = retained
            return self._continue_finder(request.stable_id, retained)
        if (
            _get_os_category(request.system.os) == "macos"
            and request.require_exact_parent
            and request.suppress_command_file_effect
            and not request.ensure_file_event
            and request.source_visible_by is None
            and request.effect_plan is None
            and admission.endpoint is None
            and not request.requested_endpoint_effects
        ):
            request = replace(
                request,
                effect_plan=ExecutionEffectPlan(
                    ActionAnchor("process_execution", request.stable_id, source=request.source),
                    (),
                ),
            )
        root = self._prepare_root(request, admission, launch)
        if root.birth_event is not None:
            launch = replace(
                launch,
                time=root.identity.execution_started_at,
                integrity=root.process.integrity_level,
            )
        evidence = self._prepare_evidence(request, admission, launch, root)
        publication = self._prepare_publication(request, admission, root, evidence)
        running = self._publish_process(request, root, publication)
        return self._finish_execution(request, launch, root, evidence, running)

    def _prepare_finder(
        self,
        request: ProcessExecutionRequest,
        admission: ProcessExecutionAdmission,
        launch: ProcessLaunchPlan,
    ) -> RetainedFinderLaunch:
        """Validate every startup dependency before allocating a root child."""
        provider = self.identity.macos_execution_metadata
        if (
            provider is None
            or provider.profile.finder_launch_execution != "xpcproxy_app_exec"
            or admission.endpoint is not None
            or request.effect_plan is None
            or request.effect_plan.nodes
            or request.requested_endpoint_effects
            or request.new_posix_session
            or request.prepared_effects is not None
            and (
                request.prepared_effects.process_binary_publication is not None
                or request.prepared_effects.artifact_publications
                or request.prepared_effects.runtime_image_load is not None
            )
        ):
            raise StateError(
                "Finder startup requires qualified installed-app policy and empty effects"
            )
        if len(self.finder_startups) >= 128:
            raise StateError("Finish pending Finder startups before admitting another launch")
        application = next(
            (
                entry
                for entry in provider.profile.finder_applications
                if entry.image == launch.actor.image
            ),
            None,
        )
        if application is None or request.arguments is None:
            raise StateError("Finder startup requires an explicit app bundle-identifier policy")
        binary = self.dispatcher.resolve_process_binary_identity(
            request.system.hostname,
            launch.actor.username,
            launch.actor.image,
            "macos",
        )
        launcher = self.dispatcher.resolve_process_binary_identity(
            request.system.hostname,
            "root",
            "/usr/libexec/xpcproxy",
            "macos",
        )
        if type(binary) is not BinaryReleaseIdentity or type(launcher) is not BinaryReleaseIdentity:
            raise StateError("Finder startup requires exact installed launcher and app binaries")
        at = ensure_utc(launch.time)
        gap = self.activity_timing.sample_profile_gap(
            "macos.finder_preimage_before_exec",
            stable_id=request.stable_id,
            host=request.system.hostname,
            source="finder_launch",
            lifecycle_id=request.lifecycle_group_id or request.stable_id,
        )
        # Condition separately scoped transition weights on the existing readiness
        # budget. These are modeled phases, not measured native latency or source jitter.
        weights = tuple(
            self.activity_timing.sample_profile_gap(
                "macos.finder_preimage_before_exec",
                stable_id=request.stable_id,
                host=request.system.hostname,
                source="finder_launch",
                lifecycle_id=request.lifecycle_group_id or request.stable_id,
                sample_key=stage,
            )
            for stage in ("fork-to-launcher", "launcher-to-credentials", "credentials-to-app")
        )
        fork_at, launcher_at, credentials_at, app_at = partition_phase_interval(
            at, at + gap, weights
        )
        times = (fork_at, launcher_at, credentials_at, app_at)
        if request.source_visible_by is not None and times[-1] > ensure_utc(
            request.source_visible_by
        ):
            raise StateError("Finder startup cannot meet the requested source readiness deadline")
        credentials = self.identity.process_credentials(
            request.system,
            launch.actor.username,
            1,
            at,
        )
        relationship = provider.finder_launch_relationships(
            self.state_manager,
            request.system.hostname,
            launch.actor.username,
            parent_pid=launch.parent_pid,
            logon_id=launch.actor.logon_id,
            at=times[-1],
            credentials=credentials,
        )
        session = self.state_manager.get_session_identity(launch.actor.logon_id)
        if session is None:
            raise StateError("Finder startup lost its live GUI login owner")
        suffix = tuple(
            _stable_seed(f"finder-service:{request.stable_id}:{part}") % 10**9
            for part in ("first", "second")
        )
        label = f"application.{application.bundle_identifier}.{suffix[0]}.{suffix[1]}"
        startup = MacosFinderStartup(
            state=self.state_manager,
            dispatcher=self.dispatcher,
            metadata=provider,
            host=self.identity.host_context(request.system),
            parent=relationship.parent,
            session=session,
            launcher=launcher,
            app=binary,
            arguments=request.arguments,
            service_label=label,
            times=times,
            lifecycle_group_id=request.lifecycle_group_id or request.stable_id,
            concurrency_group_id=request.concurrency_group_id,
            storyline=request.from_storyline,
            command_derivation=request.command_derivation,
        )
        return RetainedFinderLaunch(request, launch, startup, binary)

    def _prepare_pty_command(
        self,
        request: ProcessExecutionRequest,
        admission: ProcessExecutionAdmission,
        launch: ProcessLaunchPlan,
        parent: ProcessIdentity,
    ) -> RetainedFinderLaunch:
        """Admit the measured literal foreground command before its first canonical fork."""
        provider = self.identity.macos_execution_metadata
        if (
            provider is None
            or provider.profile.ssh_pty_execution != "zsh_foreground_v11"
            or admission.endpoint is not None
            or request.effect_plan is None
            or request.effect_plan.nodes
            or request.requested_endpoint_effects
            or request.new_posix_session
            or request.exec_script is not None
            or request.prepared_effects is not None
            and (
                request.prepared_effects.process_binary_publication is not None
                or request.prepared_effects.artifact_publications
                or request.prepared_effects.runtime_image_load is not None
            )
            or len(self.finder_startups) >= 128
        ):
            raise StateError(
                "SSH PTY commands require the qualified literal installed-command policy without effects"
            )
        arguments = (
            request.arguments
            if request.arguments is not None
            else literal_shell_child_arguments(launch.actor.image, launch.actor.command_line)
        )
        binary = self.dispatcher.resolve_process_binary_identity(
            parent.hostname, parent.principal, launch.actor.image, "macos"
        )
        session = self.state_manager.get_session_identity(parent.logon_id)
        if not arguments or arguments[0] != launch.actor.image or session is None:
            raise StateError("SSH PTY command requires literal argv and its exact owning session")
        gap = self.activity_timing.sample_profile_gap(
            "macos.shell_fork_before_exec",
            stable_id=request.stable_id,
            host=request.system.hostname,
            source="shell_command",
            lifecycle_id=request.lifecycle_group_id or request.stable_id,
        )
        forked_at = ensure_utc(launch.time)
        times = forked_at, forked_at + gap / 2, forked_at + gap
        if request.source_visible_by is not None and times[-1] >= request.source_visible_by:
            raise StateError("SSH PTY command cannot meet its requested source readiness deadline")
        startup = MacosPtyCommandStartup(
            state=self.state_manager,
            dispatcher=self.dispatcher,
            metadata=provider,
            host=self.identity.host_context(request.system),
            parent=parent,
            session=session,
            app=binary,
            arguments=arguments,
            times=times,
            lifecycle_group_id=request.lifecycle_group_id or request.stable_id,
            concurrency_group_id=request.concurrency_group_id,
            storyline=request.from_storyline,
        )
        return RetainedFinderLaunch(request, launch, startup, binary)

    def _continue_finder(self, key: str, retained: RetainedFinderLaunch) -> int:
        """Resume committed source work before exposing a ready application."""
        startup = retained.startup
        while not startup.complete:
            startup.advance()
        process, birth = startup.process, startup.birth
        assert process is not None and birth is not None and startup.app_event is not None
        session = self.state_manager.get_session_identity(process.logon_id)
        if session is None:
            raise StateError("Completed Finder startup lost its GUI owner")
        root = ProcessRootPlan(
            birth,
            None,
            session.session_id,
            session,
            birth.parent_identity,
            retained.binary,
            process,
            startup.fork_event,
        )
        running = self.state_manager.get_process(process.hostname, process.pid)
        if running is None:
            raise StateError("Completed Finder startup lost its exact process")
        launch = replace(retained.launch, time=process.execution_started_at)
        evidence = ProcessEvidencePlan(
            startup.app_event,
            None,
            retained.request.source_visible_by,
            None,
        )
        result = self._finish_execution(retained.request, launch, root, evidence, running)
        del self.finder_startups[key]
        return result

    def _prepare_execution(self, request: ProcessExecutionRequest) -> ProcessExecutionAdmission:
        """Validate prepared effects and actor identity before launch decisions."""
        provider = self.identity.macos_execution_metadata
        registry = self.dispatcher.deployment_registry
        if (
            _get_os_category(request.system.os) == "macos"
            and provider is not None
            and provider.complete_launches
            and registry is not None
            and registry.resolve_binary(
                request.system.hostname,
                request.process_name,
                "macos",
                principal=request.user.username,
            )
            is not None
        ):
            from evidenceforge.generation.macos_launch_support import resolve_macos_launch_support

            support = resolve_macos_launch_support(
                registry,
                provider.profile,
                request.system.hostname,
                request.user.username,
                request.process_name,
            )
            if support.issues:
                raise StateError(
                    f"Unsupported native Mac launch {request.process_name}: "
                    f"{', '.join(support.issues)}. No process was admitted."
                )
        prepared_endpoint = (
            request.prepared_effects.endpoint if request.prepared_effects is not None else None
        )
        prepared_actor = (
            request.prepared_effects.actor if request.prepared_effects is not None else None
        )
        # Scanner transports still publish through the established post-process network path.
        # Keep their process/dependent rows on that same legacy boundary until one bounded
        # scanner transport collector can admit the complete probe group atomically.
        if prepared_endpoint is not None and prepared_actor is None:
            raise ExecutionEffectPlanError(
                ExecutionEffectPlanErrorCode.INVALID_PLAN,
                "prepared process endpoint effects lost their allocation-free actor",
            )
        uses_action_cohort = bool(
            prepared_endpoint is not None
            and prepared_actor is not None
            and self.actors._process_endpoint_uses_action_cohort(
                actor=prepared_actor,
                admitted_effects=prepared_endpoint.admitted_effects,
                effect_plan=request.effect_plan,
            )
        )
        if uses_action_cohort and prepared_endpoint is not None:
            admitted_occurrence_count = sum(
                len(effect.spec.occurrence_times) for effect in prepared_endpoint.admitted_effects
            )
            if 1 + admitted_occurrence_count > _PROCESS_ENDPOINT_ACTION_COHORT_MEMBER_LIMIT:
                raise ExecutionEffectPlanError(
                    ExecutionEffectPlanErrorCode.INVALID_PLAN,
                    "process endpoint action cohort exceeds its root/occurrence member limit",
                )
        if request.exec_script is not None and request.exec_script.artifact_version_id is not None:
            if prepared_endpoint is not None and not uses_action_cohort:
                raise StateError("Mac script launch requires cohort-compatible endpoint effects")
            uses_action_cohort = True
        if (
            _get_os_category(request.system.os) == "macos"
            and request.prepared_effects is not None
            and request.prepared_effects.process_binary_publication is not None
            and prepared_endpoint is None
            and prepared_actor is not None
            and request.effect_plan is not None
            and not request.effect_plan.nodes
            and self.actors._process_endpoint_uses_action_cohort(
                actor=prepared_actor, admitted_effects=(), effect_plan=request.effect_plan
            )
        ):
            # Runtime image retention is fallible. Its owner must commit before
            # State/lifecycle allocation, even when no file-effect rows exist.
            uses_action_cohort = True
        prepared_requires_new_root = bool(
            request.prepared_effects is not None
            and (
                request.prepared_effects.process_binary_publication is not None
                or request.prepared_effects.root_script_publication is not None
                or (
                    request.prepared_effects.endpoint is not None
                    and any(
                        spec.requirement != EffectRequirement.OPTIONAL
                        for spec in request.prepared_effects.endpoint.specs
                    )
                )
            )
        )
        if prepared_actor is not None:
            expected_actor = self.actors._prepare_process_effect_actor(
                replace(request, prepared_effects=None)
            )
            if expected_actor != prepared_actor:
                raise ExecutionEffectPlanError(
                    ExecutionEffectPlanErrorCode.INVALID_ACTOR,
                    "prepared process actor drifted before root allocation",
                )

        return ProcessExecutionAdmission(
            prepared_endpoint, prepared_actor, uses_action_cohort, prepared_requires_new_root
        )

    def _resolve_actor(
        self, request: ProcessExecutionRequest, admission: ProcessExecutionAdmission
    ) -> ProcessActorResolution | int:
        """Resolve actor identity and preserve the existing early reuse and service-worker paths."""
        time = admission.actor.started_at if admission.actor is not None else request.time
        logon_id = admission.actor.logon_id if admission.actor is not None else request.logon_id
        process_name = (
            admission.actor.image if admission.actor is not None else request.process_name
        )
        command_line = (
            admission.actor.command_line if admission.actor is not None else request.command_line
        )
        parent_pid = request.parent_pid

        if request.reuse_intent is not None:
            return self.execute_bounded_reuse(
                request=request,
                actor=(
                    admission.actor
                    if admission.actor is not None
                    else self.actors._prepare_process_effect_actor(request)
                ),
            )

        profiled_worker = matching_service_worker(
            os_category=_get_os_category(request.system.os),
            image=process_name,
            command_line=command_line,
            username=request.user.username,
        )
        if profiled_worker is not None and not request.require_exact_parent:
            family_name, worker_name, _family = profiled_worker
            return self.parents._ensure_profiled_service_worker(
                system=request.system,
                worker_time=time,
                activity_time=time,
                family_name=family_name,
                worker_name=worker_name,
                source_visible_by=request.source_visible_by,
            )

        session_end_plan = self.state_manager.get_session_end_plan(logon_id)
        if (
            session_end_plan is not None
            and session_end_plan.is_hard_deadline
            and ensure_utc(time) >= ensure_utc(session_end_plan.canonical_end)
        ):
            raise StateError(
                "Process activity cannot begin at or after its authoritative session end: "
                f"{request.system.hostname} logon_id={logon_id} time={ensure_utc(time).isoformat()}"
            )
        process_name, command_line, _exe_lower = normalize_process_command(
            process_name,
            command_line,
            os_category=_get_os_category(request.system.os),
            hostname=request.system.hostname,
        )

        # Determine integrity level per UAC model:
        # - SYSTEM processes: "System" (handled in generate_system_process)
        # - Explicitly elevated (admin tools, installers): "High"
        # - Everything else (including admin users under UAC): "Medium"
        _HIGH_INTEGRITY_EXES = {
            "msiexec.exe",
            "regedit.exe",
            "mmc.exe",
            "dism.exe",
            "pkgmgr.exe",
            "setup.exe",
            "install.exe",
            "procdump64.exe",
            "procdump.exe",
            "mimikatz.exe",
            "psexec.exe",
            "psexesvc.exe",
        }

        if _exe_lower in _HIGH_INTEGRITY_EXES:
            _integrity = "High"
        elif _get_os_category(request.system.os) == "windows" and any(
            marker in command_line.lower()
            for marker in ("sekurlsa::", "privilege::debug", "lsadump::", "token::elevate")
        ):
            _integrity = "High"
        else:
            _integrity = "Medium"
            # Browser child processes (renderers) run at Low integrity.
            # ~65% of browser children are sandboxed renderers (Low),
            # ~35% are GPU/utility processes (Medium).
            _BROWSER_EXES = {"chrome.exe", "msedge.exe", "firefox.exe"}
            if _exe_lower in _BROWSER_EXES:
                _parent_image = (
                    self.queries._lookup_process_name(
                        request.system.hostname, parent_pid, _get_os_category(request.system.os)
                    )
                    or ""
                )
                _parent_exe = _parent_image.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
                if _parent_exe in _BROWSER_EXES:
                    rng = _get_rng()
                    _integrity = "Low" if rng.random() < 0.65 else "Medium"

        if admission.actor is not None:
            process_username = admission.actor.username
            process_logon_id = admission.actor.logon_id
        else:
            process_username, process_logon_id = self.actors._resolve_process_identity(
                system=request.system,
                username=request.user.username,
                logon_id=logon_id,
                process_name=process_name,
                time=time,
            )
        service_process_account = _windows_service_process_account(process_name, command_line)
        if (
            admission.actor is None
            and _get_os_category(request.system.os) == "windows"
            and service_process_account is not None
        ):
            process_username = service_process_account
            process_logon_id = _SYSTEM_ACCOUNT_LOGON_IDS[service_process_account]
            _integrity = "System"
        if (
            admission.actor is not None
            and _get_os_category(request.system.os) == "linux"
            and process_logon_id == "0x3e7"
            and request.logon_id != "0x3e7"
            and policy._linux_process_is_system_background_helper(process_name, command_line)
        ):
            _integrity = "System"
            parent_pid = self.parents._linux_system_parent_fallback(request.system, time)
        linux_session_end_time = (
            self.state_manager.get_session_end_time(process_logon_id)
            if _get_os_category(request.system.os) == "linux" and process_logon_id
            else None
        )
        if (
            admission.actor is None
            and linux_session_end_time is not None
            and ensure_utc(time) >= ensure_utc(linux_session_end_time)
            and policy._linux_process_is_system_background_helper(process_name, command_line)
        ):
            process_username = policy._linux_background_helper_username(
                process_name,
                command_line,
            )
            process_logon_id = "0x3e7"
            _integrity = "System"
            parent_pid = self.parents._linux_system_parent_fallback(request.system, time)
        if admission.actor is not None and (
            process_name != admission.actor.image
            or command_line != admission.actor.command_line
            or process_username != admission.actor.username
            or process_logon_id != admission.actor.logon_id
        ):
            raise ExecutionEffectPlanError(
                ExecutionEffectPlanErrorCode.INVALID_ACTOR,
                "resolved process identity drifted from its allocation-free prepared actor",
            )

        return ProcessActorResolution(
            process_name,
            command_line,
            _exe_lower,
            process_username,
            process_logon_id,
            _integrity,
            parent_pid,
            time,
            session_end_plan,
        )

    def _plan_launch(
        self,
        request: ProcessExecutionRequest,
        admission: ProcessExecutionAdmission,
        actor: ProcessActorResolution,
    ) -> ProcessLaunchPlan | int:
        """Resolve session, reuse, parent and shell launch timing in their original order."""
        _integrity = actor.integrity
        parent_pid = actor.parent_pid
        time = actor.time
        session_end_time = self.state_manager.get_session_end_time(actor.logon_id)
        if (
            admission.actor is None
            and session_end_time is not None
            and time >= session_end_time
            and actor.logon_id not in _SYSTEM_ACCOUNT_LOGON_IDS.values()
        ):
            time = session_end_time - self.activity_timing.sample_profile_gap(
                "windows.process_create_before_logoff",
                stable_id=request.stable_id,
                host=request.system.hostname,
                source="endpoint_process",
                lifecycle_id=actor.logon_id,
                sample_key="before_logoff_gap",
            )
        session = self.state_manager.get_session(actor.logon_id)
        process_logon_type = session.logon_type if session is not None else 2
        if admission.actor is None and session is not None and time <= session.start_time:
            logon_gap = self.activity_timing.sample_gap(
                relationship_key="activity.process.start_after_logon",
                stable_id=request.stable_id,
                minimum_ms=100,
                maximum_ms=1499,
                host=request.system.hostname,
                source="endpoint_process",
                lifecycle_id=actor.logon_id,
                sample_key="after_logon_gap",
            )
            time = session.start_time + logon_gap
        explicit_parent = self.state_manager.get_process(request.system.hostname, parent_pid)
        explicit_execution = (
            self.state_manager.get_process_identity(request.system.hostname, parent_pid)
            if _get_os_category(request.system.os) == "macos"
            else None
        )
        explicit_ready_at = (
            explicit_execution.execution_started_at
            if explicit_execution is not None
            else explicit_parent.start_time
            if explicit_parent is not None
            else None
        )
        if admission.actor is None and explicit_ready_at is not None and time <= explicit_ready_at:
            parent_gap = self.activity_timing.sample_gap(
                relationship_key="activity.process.start_after_parent",
                stable_id=request.stable_id,
                minimum_ms=50,
                maximum_ms=499,
                host=request.system.hostname,
                source="endpoint_process",
                lifecycle_id=actor.logon_id,
                sample_key="after_parent_gap",
            )
            time = explicit_ready_at + parent_gap
        # A caller-supplied source deadline means this process owns an already
        # anchored causal occurrence (for example an SSH socket). Optional
        # human-spacing must not move the canonical start beyond that anchor.
        if (
            admission.actor is None
            and not request.from_storyline
            and not request.preserve_requested_time
            and request.source_visible_by is None
        ):
            spaced_time = self.scheduling._space_one_shot_cli_launch(
                system=request.system,
                username=actor.username,
                logon_id=actor.logon_id,
                process_name=actor.image,
                command_line=actor.command_line,
                time=time,
            )
            if spaced_time != time:
                time = spaced_time
            if request.allow_browser_launch_spacing:
                spaced_time = self.scheduling._space_browser_launch(
                    system=request.system,
                    username=actor.username,
                    logon_id=actor.logon_id,
                    process_name=actor.image,
                    command_line=actor.command_line,
                    time=time,
                )
                if spaced_time != time:
                    time = spaced_time
        if (
            actor.username != request.user.username
            and actor.username not in _SYSTEM_ACCOUNTS
            and not (
                _get_os_category(request.system.os) == "linux"
                and actor.logon_id == "0x3e7"
                and actor.username in {"root", "www-data", "proxy", "postfix"}
            )
        ):
            _integrity = "Medium"
        if _get_os_category(request.system.os) == "windows" and process_logon_type == 5:
            _integrity = "High" if _integrity == "Medium" else _integrity
        if _get_os_category(request.system.os) == "windows":
            _integrity, _token_elevation, _mandatory_label = _windows_token_profile(
                actor.username,
                _integrity,
            )
        else:
            _token_elevation = "%%1938"
            _mandatory_label = "S-1-16-8192"

        reused = self.select_existing_process(
            request,
            process_name=actor.image,
            command_line=actor.command_line,
            username=actor.username,
            logon_id=actor.logon_id,
            time=time,
            explicit_parent=explicit_parent,
            prepared_requires_new_root=admission.requires_new_root,
        )
        if reused is not None:
            return self.complete_process_reuse(request, reused, time=time)

        parent_pid = self._resolve_launch_parent(
            request, admission, actor, time=time, parent_pid=parent_pid
        )
        repaired_parent = self.state_manager.get_process(request.system.hostname, parent_pid)
        repaired_execution = (
            self.state_manager.get_process_identity(request.system.hostname, parent_pid)
            if _get_os_category(request.system.os) == "macos"
            else None
        )
        repaired_ready_at = (
            repaired_execution.execution_started_at
            if repaired_execution is not None
            else repaired_parent.start_time
            if repaired_parent is not None
            else None
        )
        if admission.actor is None and repaired_ready_at is not None and time <= repaired_ready_at:
            time = repaired_ready_at + timedelta(milliseconds=50)
        if (
            admission.actor is None
            and _get_os_category(request.system.os) == "linux"
            and request.source_visible_by is None
            and _linux_shell_process_reserves_foreground(actor.image, actor.command_line)
            and _linux_foreground_lifetime(actor.image, actor.command_line) is not None
        ):
            time = self.foreground._reserve_foreground_shell_time(
                system=request.system,
                username=actor.username,
                logon_id=actor.logon_id,
                parent_pid=parent_pid,
                requested_time=ensure_utc(time),
                seed_text=actor.command_line,
                concurrency_group_id=request.concurrency_group_id,
            )
            if time is None:
                return 0
            if (
                actor.session_end_plan is not None
                and actor.session_end_plan.is_hard_deadline
                and time >= ensure_utc(actor.session_end_plan.canonical_end)
            ):
                raise StateError(
                    "Foreground process cannot begin after its owning shell session ends: "
                    f"{request.system.hostname} logon_id={actor.logon_id} "
                    f"time={time.isoformat()}"
                )
        if not request.from_storyline:
            if request.source_visible_by is None:
                if admission.actor is None:
                    spaced_time = self.scheduling._space_interactive_shell_child_launch(
                        system=request.system,
                        process_name=actor.image,
                        parent_pid=parent_pid,
                        time=time,
                    )
                    if spaced_time != time:
                        time = spaced_time

        if (
            session is not None
            and session.session_kind == "interactive"
            and repaired_execution is not None
            and repaired_execution.pid == session.session_shell_pid
            and repaired_execution.image in {"/bin/zsh", "/bin/bash"}
            and not policy._session_active_for_activity(session, time)
        ):
            # Parent readiness and launch spacing may move an otherwise valid
            # request beyond the GUI session's planned close.
            return 0

        collection_end = getattr(self.dispatcher, "output_end_time", None)
        if (
            not request.from_storyline
            and not request.preserve_requested_time
            and request.source_visible_by is None
            and _get_os_category(request.system.os) == "macos"
            and collection_end is not None
            and time >= collection_end
        ):
            # Generic baseline starts can be displaced by shell/application
            # pacing. An eligible request anchor cannot authorize a new start
            # after collection; no birth/exec has been materialized here.
            return 0

        return ProcessLaunchPlan(
            actor,
            time,
            parent_pid,
            process_logon_type,
            _integrity,
            _token_elevation,
            _mandatory_label,
        )

    def _resolve_launch_parent(
        self,
        request: ProcessExecutionRequest,
        admission: ProcessExecutionAdmission,
        actor: ProcessActorResolution,
        *,
        time: datetime,
        parent_pid: int,
    ) -> int:
        """Resolve or repair the parent while preserving exact-parent and prepared-actor checks."""
        if request.require_exact_parent:
            if not self.queries._is_valid_process_parent_at(
                system=request.system,
                parent_pid=parent_pid,
                time=time,
            ) or not self.queries._parent_process_matches_logon(
                hostname=request.system.hostname,
                parent_pid=parent_pid,
                logon_id=actor.logon_id,
                os_category=_get_os_category(request.system.os),
            ):
                raise StateError(
                    "Exact authored process parent is not live in the child session: "
                    f"host={request.system.hostname} parent_pid={parent_pid} "
                    f"child={actor.image!r}"
                )
        elif admission.requires_new_root:
            parent_pid = self.parents._resolve_existing_prepared_process_parent(
                system=request.system,
                user=request.user,
                time=time,
                logon_id=actor.logon_id,
                parent_pid=parent_pid,
                process_username=actor.username,
            )
        else:
            parent_pid = self.parents._sanitize_user_parent_pid(
                system=request.system,
                user=request.user,
                time=time,
                logon_id=actor.logon_id,
                process_name=actor.image,
                command_line=actor.command_line,
                parent_pid=parent_pid,
                process_username=actor.username,
            )
            parent_pid = self.parents._materialize_visible_linux_shell_parent_for_child(
                system=request.system,
                time=time,
                logon_id=actor.logon_id,
                parent_pid=parent_pid,
                process_username=actor.username,
            )
            parent_pid = self.parents._repair_process_parent_pid(
                system=request.system,
                time=time,
                logon_id=actor.logon_id,
                process_name=actor.image,
                command_line=actor.command_line,
                parent_pid=parent_pid,
                process_username=actor.username,
            )
        if admission.actor is not None and not self.queries._is_valid_process_parent_at(
            system=request.system,
            parent_pid=parent_pid,
            time=time,
        ):
            # Legacy repair may select a future shell because non-prepared callers
            # can move the child after it. A prepared actor's start is immutable.
            parent_pid = self.parents._resolve_existing_prepared_process_parent(
                system=request.system,
                user=request.user,
                time=time,
                logon_id=actor.logon_id,
                parent_pid=parent_pid,
                process_username=actor.username,
            )

        return parent_pid

    def _prepare_root(
        self,
        request: ProcessExecutionRequest,
        admission: ProcessExecutionAdmission,
        launch: ProcessLaunchPlan,
    ) -> ProcessRootPlan:
        """Freeze exact State identities without consuming the process allocator."""
        if request.macos_launch_kind == "finder":
            raise StateError("Finder process roots require their retained startup coordinator")
        # Phase 1: Freeze the exact PID/thread identity without consuming any allocator.
        process_session_id = self.queries._session_id_for_logon(launch.actor.logon_id)
        process_session_identity = self.state_manager.get_session_identity(launch.actor.logon_id)
        credentials = self.identity.process_credentials(
            request.system, launch.actor.username, launch.parent_pid, launch.time
        )
        binary: ProcessBinaryIdentity | None = None
        executable_version: ProcessExecutableVersion | None = None
        platform = _get_os_category(request.system.os)
        if platform in {"macos", "windows"}:
            publication = (
                request.prepared_effects.process_binary_publication
                if request.prepared_effects is not None
                else None
            )
            binary = (
                publication.record.binary
                if publication is not None
                else self.dispatcher.resolve_process_binary_identity(
                    request.system.hostname,
                    launch.actor.username,
                    launch.actor.image,
                    cast(Platform, platform),
                )
            )
            if type(binary) in {BinaryReleaseIdentity, LocalArtifactBinaryIdentity}:
                executable_version = ProcessExecutableVersion.from_binary(binary)
            else:
                binary = None  # Unknown/virtual identities cannot bind a loaded file version.
        if request.exec_script is not None and request.exec_script.artifact_version_id is not None:
            retained_script = (
                request.prepared_effects.root_script_publication
                if request.prepared_effects is not None
                else None
            )
            if (
                retained_script is None
                or MacosExecScript.from_runtime_record(retained_script.record)
                != request.exec_script
            ):
                raise StateError("Mac script launch requires its exact prepared retention")
        shell_root = self._prepare_macos_shell_root(request, admission, launch, binary=binary)
        if shell_root is not None:
            return shell_root
        provider = self.identity.macos_execution_metadata
        metadata = None
        terminal = None
        standard_io = None
        if provider is not None and _get_os_category(request.system.os) == "macos":
            if request.macos_launch_kind is not None:
                metadata = provider.launch(
                    request.system.hostname,
                    launch.actor.username,
                    at=ensure_utc(launch.time),
                    requested_path=request.process_name,
                    binary=binary,
                    kind=request.macos_launch_kind,
                    script=request.exec_script,
                )
                if request.macos_launch_kind == "user":
                    credentials = provider.gui_launch_credentials(
                        self.state_manager,
                        request.system.hostname,
                        launch.actor.username,
                        logon_id=launch.actor.logon_id,
                        at=ensure_utc(launch.time),
                        credentials=credentials,
                    )
            terminal = (
                provider.profile.terminal
                if request.macos_terminal == "allocate"
                else "absent"
                if request.macos_terminal == "absent"
                else None
            )
            standard_io = request.macos_standard_io
        action_cohort_builder = (
            self.state_manager.begin_action_cohort_materialization()
            if admission.uses_action_cohort
            else None
        )
        if action_cohort_builder is not None:
            process_plan = action_cohort_builder.plan_process(
                system=request.system.hostname,
                parent_pid=launch.parent_pid,
                image=launch.actor.image,
                command_line=launch.actor.command_line,
                username=launch.actor.username,
                integrity_level=launch.integrity,
                logon_id=launch.actor.logon_id,
                lifecycle_group_id=request.lifecycle_group_id or request.stable_id,
                concurrency_group_id=request.concurrency_group_id,
                os_category=_get_os_category(request.system.os),
                start_time=ensure_utc(launch.time),
                parent_activity_time=(
                    ensure_utc(launch.time) if launch.parent_pid not in {0, 4} else None
                ),
                auth_session_id=process_session_id,
                auth_logon_type=launch.logon_type,
                credentials=credentials,
                executable_version=executable_version,
                new_posix_session=request.new_posix_session,
                arguments=request.arguments,
                exec_script=metadata.script if metadata is not None else request.exec_script,
                environment=metadata.environment if metadata is not None else None,
                execution_directory=metadata.directory if metadata is not None else None,
                exec_image=metadata.image if metadata is not None else None,
                image_security=metadata.image_security if metadata is not None else None,
                macos_terminal=terminal,
                macos_standard_io=standard_io,
                responsibility=request.macos_responsibility,
            )
            endpoint_activity_frontier = max(
                ensure_utc(launch.time),
                (admission.endpoint.latest_admitted_occurrence if admission.endpoint else None)
                or ensure_utc(launch.time),
            )
            action_cohort_builder.patch_process_activity(
                process_plan,
                endpoint_activity_frontier,
            )
            live_session = self.state_manager.get_session(launch.actor.logon_id)
            if live_session is not None and process_session_identity is not None:
                action_cohort_builder.patch_session_activity(
                    process_session_identity,
                    endpoint_activity_frontier,
                )
            action_cohort_state_plan = action_cohort_builder.seal()
        else:
            process_plan = self.state_manager.plan_process_materialization(
                system=request.system.hostname,
                parent_pid=launch.parent_pid,
                image=launch.actor.image,
                command_line=launch.actor.command_line,
                username=launch.actor.username,
                integrity_level=launch.integrity,
                logon_id=launch.actor.logon_id,
                lifecycle_group_id=request.lifecycle_group_id or request.stable_id,
                concurrency_group_id=request.concurrency_group_id,
                os_category=_get_os_category(request.system.os),
                start_time=ensure_utc(launch.time),
                parent_activity_time=ensure_utc(launch.time),
                credentials=credentials,
                executable_version=executable_version,
                new_posix_session=request.new_posix_session,
                arguments=request.arguments,
                exec_script=metadata.script if metadata is not None else request.exec_script,
                environment=metadata.environment if metadata is not None else None,
                execution_directory=metadata.directory if metadata is not None else None,
                exec_image=metadata.image if metadata is not None else None,
                image_security=metadata.image_security if metadata is not None else None,
                macos_terminal=terminal,
                macos_standard_io=standard_io,
                responsibility=request.macos_responsibility,
            )
            action_cohort_state_plan = None
        process_identity = process_plan.identity
        parent_identity = self.state_manager.get_process_identity(
            request.system.hostname,
            process_identity.parent_pid,
        )

        return ProcessRootPlan(
            process_plan,
            action_cohort_state_plan,
            process_session_id,
            process_session_identity,
            parent_identity,
            binary,
        )

    def _prepare_browser_helper(
        self,
        request: ProcessExecutionRequest,
        admission: ProcessExecutionAdmission,
        launch: ProcessLaunchPlan,
        parent: ProcessIdentity,
    ) -> RetainedFinderLaunch:
        """Prepare exact helper inputs before entering the retained fork/exec journal."""
        provider = self.identity.macos_execution_metadata
        assert provider is not None
        if len(self.finder_startups) >= 128:
            raise StateError("Finish pending Mac startups before admitting another helper")
        binary = self.dispatcher.resolve_process_binary_identity(
            parent.hostname, parent.principal, launch.actor.image, "macos"
        )
        arguments = request.arguments or literal_shell_child_arguments(
            launch.actor.image, launch.actor.command_line
        )
        rule = next(
            (
                rule
                for rule in provider.profile.browser_helpers
                if rule.parent_image == parent.image
                and rule.image == launch.actor.image
                and arguments == (rule.image, *rule.arguments)
            ),
            None,
        )
        if rule is None:
            raise StateError(
                "Mac browser child requires a qualified exact helper image and invocation"
            )
        session = self.state_manager.get_session_at(parent.logon_id, launch.time)
        parent_binary = self.dispatcher.resolve_loaded_process_binary_identity(parent)
        if (
            request.macos_launch_kind is not None
            or request.new_posix_session
            or request.exec_script is not None
            or request.requested_endpoint_effects
            or request.prepared_effects is not None
            and (
                request.prepared_effects.process_binary_publication is not None
                or request.prepared_effects.artifact_publications
                or request.prepared_effects.runtime_image_load is not None
            )
            or admission.endpoint is not None
            or request.effect_plan is None
            or request.effect_plan.nodes
            or parent.principal != launch.actor.username
            or parent.logon_id != launch.actor.logon_id
            or parent.credentials is None
            or parent.credentials.audit_uid is None
            or parent.credentials.audit_session_id is None
            or parent.responsibility is None
            or parent.job_control is None
            or parent.environment is None
            or parent.parent_pid != 1
            or parent.execution_ordinal != 2
            or parent.initial_image != "/sbin/launchd"
            or parent.image_security is None
            or parent.image_security.validation_category is None
            or session is None
            or session.session_kind != "interactive"
            or type(binary) is not BinaryReleaseIdentity
            or type(parent_binary) is not BinaryReleaseIdentity
            or binary.code_signature is None
            or binary.code_signature.entitlements is None
            or binary.mach_o_image is None
            or provider.image_security(binary) is None
            or binary.key.product_id != parent_binary.key.product_id
            or binary.key.version != parent_binary.key.version
            or binary.key.build != parent_binary.key.build
            or self.state_manager.known_macos_terminal(parent.job_control.session, launch.time)
            != "absent"
        ):
            raise StateError(
                "Mac browser helper requires its qualified GUI parent, installed release and empty effects"
            )
        forked_at = ensure_utc(launch.time)
        executed_at = forked_at + self.activity_timing.sample_profile_gap(
            "macos.browser_fork_before_exec",
            stable_id=request.stable_id,
            host=request.system.hostname,
            source="browser_helper",
            lifecycle_id=request.lifecycle_group_id or request.stable_id,
        )
        if forked_at <= parent.execution_started_at:
            raise StateError("Mac browser helper must follow its parent exec readiness")
        directory = self.state_manager.process_directory_at(parent, event_time=forked_at)
        if directory is None:
            raise StateError("Mac browser helper requires its parent's current working directory")
        command_derivation = request.command_derivation
        if rule.io_layout == "browser_sandbox":
            descriptor = f"--seatbelt-client={rule.seatbelt_fd}"
            if command_derivation is not None:
                command_derivation = command_derivation.then(
                    launch.actor.command_line,
                    shlex.join((*arguments, descriptor)),
                    derivation_step(
                        "macos_launch_descriptor", image=launch.actor.image, argument=descriptor
                    ),
                )
            arguments = (*arguments, descriptor)
        overrides = {entry.split("=", 1)[0] for entry in rule.environment}
        environment = (
            tuple(entry for entry in parent.environment if entry.split("=", 1)[0] not in overrides)
            + rule.environment
        )
        if request.source_visible_by is not None and executed_at > ensure_utc(
            request.source_visible_by
        ):
            raise StateError("Mac browser helper cannot meet its source readiness deadline")
        session_identity = self.state_manager.get_session_identity(parent.logon_id)
        if session_identity is None:
            raise StateError("Mac browser helper lost its GUI session identity")
        startup = MacosBrowserHelperStartup(
            state=self.state_manager,
            dispatcher=self.dispatcher,
            metadata=provider,
            host=self.identity.host_context(request.system),
            parent=parent,
            session=session_identity,
            app=binary,
            arguments=arguments,
            environment=environment,
            spawn_io=MacosSpawnIO(rule.io_layout, provider.profile.first_pipe_id, rule.seatbelt_fd),
            times=(forked_at, executed_at),
            lifecycle_group_id=request.lifecycle_group_id or request.stable_id,
            concurrency_group_id=request.concurrency_group_id,
            storyline=request.from_storyline,
            command_derivation=command_derivation,
        )
        return RetainedFinderLaunch(request, launch, startup, binary)

    def _prepare_macos_shell_root(
        self,
        request: ProcessExecutionRequest,
        admission: ProcessExecutionAdmission,
        launch: ProcessLaunchPlan,
        *,
        binary: ProcessBinaryIdentity | None,
    ) -> ProcessRootPlan | None:
        """Model a qualified direct shell command as an actual fork and exec.

        This bounded path shares process admission, lifetime and completion owners.
        Explicit retained shebang facts use the existing script/content authority;
        argv alone never establishes a script. Exact file-effect plans share
        this transaction; unexpanded operators and other effect families retain gates.
        """
        if _get_os_category(request.system.os) != "macos":
            return None
        file_effects = bool(
            admission.uses_action_cohort
            and admission.endpoint is not None
            and admission.endpoint.execution_plan is not None
            and admission.endpoint.execution_plan.nodes
            and (request.effect_plan is None or not request.effect_plan.nodes)
            and all(
                isinstance(node.intent, FileEffectIntent)
                for node in admission.endpoint.execution_plan.nodes
            )
            and all(
                type(effect.payload) is PreparedFileEffectPayload
                and (
                    effect.payload.artifact_publication is None
                    or canonical_native_path(
                        effect.payload.artifact_publication.record.artifact.native_path, "macos"
                    )
                    != canonical_native_path(launch.actor.image, "macos")
                )
                for effect in admission.endpoint.admitted_effects
            )
        )
        file_publications = (
            tuple(
                effect.payload.artifact_publication
                for effect in admission.endpoint.admitted_effects
                if effect.payload.artifact_publication is not None
            )
            if file_effects
            else ()
        )
        if (
            request.macos_launch_kind is not None
            or request.new_posix_session
            or (admission.endpoint is not None and not file_effects)
            or (request.effect_plan is None and not file_effects)
            or (request.effect_plan is not None and request.effect_plan.nodes and not file_effects)
            or (
                request.prepared_effects is not None
                and any(
                    all(
                        token is not candidate
                        for candidate in (
                            request.prepared_effects.process_binary_publication,
                            request.prepared_effects.root_script_publication,
                            *file_publications,
                        )
                    )
                    or self.dispatcher.local_artifact_registry is None
                    or not self.dispatcher.local_artifact_registry.authenticates_prepared_publication(
                        token
                    )
                    or (
                        all(token is not publication for publication in file_publications)
                        and not self.dispatcher.local_artifact_registry.authenticates_prepared_retention(
                            token
                        )
                    )
                    for token in request.prepared_effects.artifact_publications
                )
            )
        ):
            return None
        if (
            file_effects
            and 2
            + sum(
                len(effect.spec.occurrence_times) for effect in admission.endpoint.admitted_effects
            )
            > _PROCESS_ENDPOINT_ACTION_COHORT_MEMBER_LIMIT
        ):
            raise StateError(
                "Mac fork/exec and file effects exceed the process cohort member limit"
            )
        parent = self.state_manager.get_process_identity(request.system.hostname, launch.parent_pid)
        provider = self.identity.macos_execution_metadata
        session = self.state_manager.get_session_at(launch.actor.logon_id, launch.time)
        root_shell = (
            parent is not None
            and provider is not None
            and provider.profile.preexisting_root_shell is not None
            and parent.image == provider.profile.preexisting_root_shell.image
            and parent.arguments == provider.profile.preexisting_root_shell.arguments
            and parent.principal == launch.actor.username == "root"
            and not parent.logon_id
            and not launch.actor.logon_id
            and session is None
        )
        if (
            parent is None
            or provider is None
            or not (root_shell or parent.image in {"/bin/zsh", "/bin/bash"})
            or not (
                root_shell
                or (
                    parent.command_line in {"-zsh", "-bash"}
                    or any(
                        parent.image == rule.image and parent.arguments == rule.arguments
                        for rule in provider.profile.nested_command_shells
                    )
                )
            )
            or parent.principal != launch.actor.username
            or parent.logon_id != launch.actor.logon_id
            or parent.credentials is None
            or parent.credentials.audit_uid is None
            or parent.credentials.audit_session_id is None
            or parent.responsibility is None
            or parent.executable_version is None
            or parent.parentage is None
            or parent.job_control is None
            or parent.audit_pid_version is None
            or parent.primary_thread is None
            or parent.environment is None
            or not (
                root_shell or session is not None and session.session_kind in {"interactive", "ssh"}
            )
        ):
            return None
        if self.state_manager.known_macos_terminal(parent.job_control.session, launch.time) is None:
            return None
        arguments = (
            request.arguments
            if request.arguments is not None
            else literal_shell_child_arguments(launch.actor.image, launch.actor.command_line)
        )
        if not arguments or arguments[0] != launch.actor.image:
            return None
        gap = self.activity_timing.sample_profile_gap(
            "macos.shell_fork_before_exec",
            stable_id=request.stable_id,
            host=request.system.hostname,
            source="shell_command",
            lifecycle_id=request.lifecycle_group_id or request.stable_id,
        )
        # The admission instant is shell readiness, including the previous
        # foreground close. Fork begins there; exec follows its modeled latency.
        forked_at = ensure_utc(launch.time)
        executed_at = forked_at + gap
        if (
            admission.endpoint is not None
            and admission.endpoint.earliest_admitted_occurrence is not None
            and admission.endpoint.earliest_admitted_occurrence < executed_at
        ):
            raise StateError(
                "Mac process-owned file effects must follow the modeled exec; schedule the file occurrence after shell launch latency"
            )
        if forked_at <= parent.execution_started_at:
            return None
        directory = self.state_manager.process_directory_at(parent, event_time=forked_at)
        if directory is None:
            return None
        builder = self.state_manager.begin_action_cohort_materialization()
        birth = builder.fork_process(
            parent,
            forked_at=forked_at,
            execution_directory=provider.directory(
                parent.hostname, directory.native_path, forked_at
            ),
            lifecycle_group_id=request.lifecycle_group_id or request.stable_id,
            concurrency_group_id=request.concurrency_group_id,
        )
        after = builder.execute_process(
            birth,
            image=launch.actor.image,
            command_line=shlex.join(arguments),
            executed_at=executed_at,
            arguments=arguments,
            environment=provider.command_environment(launch.actor.image, parent.environment),
            execution_directory=provider.directory(
                parent.hostname, directory.native_path, executed_at
            ),
            exec_image=provider.launch(
                parent.hostname,
                parent.principal,
                at=executed_at,
                requested_path=launch.actor.image,
                binary=binary,
                kind="user",
            ).image,
            exec_script=request.exec_script
            if request.exec_script is not None
            else MacosExecScript(),
            executable_version=(
                ProcessExecutableVersion.from_binary(binary)
                if type(binary) in {BinaryReleaseIdentity, LocalArtifactBinaryIdentity}
                else None
            ),
            image_security=provider.image_security(binary),
            macos_ssh_standard_io=(
                provider.profile.ssh_command_descriptors == "standard_pipes"
                and session is not None
                and session.session_kind == "ssh"
                and session.ssh_command_streams is not None
                and self.state_manager.process_descriptors_at(parent, event_time=forked_at) is None
                and self.state_manager.known_macos_terminal(parent.job_control.session, forked_at)
                == "absent"
            ),
        )
        session_identity = self.state_manager.get_session_identity(parent.logon_id)
        if (
            file_effects
            and session_identity is not None
            and admission.endpoint.latest_admitted_occurrence is not None
        ):
            builder.patch_process_activity(
                after, max(executed_at, admission.endpoint.latest_admitted_occurrence)
            )
            builder.patch_session_activity(
                session_identity,
                max(executed_at, admission.endpoint.latest_admitted_occurrence or executed_at),
            )
        cohort = builder.seal()
        fork = process_fork_occurrence(
            host=self.identity.host_context(request.system),
            parent=parent,
            child=birth.identity,
            integrity_level=birth.integrity_level,
        )
        fork.storyline_origin = request.from_storyline
        return ProcessRootPlan(
            birth,
            cohort,
            session.session_id if session is not None else None,
            session_identity,
            parent,
            binary,
            after,
            fork,
        )

    @staticmethod
    def _resolved_command_derivation(
        request: ProcessExecutionRequest,
        launch: ProcessLaunchPlan,
    ) -> CommandDerivation | None:
        """Extend an authored derivation with the actor normalization this service applied."""
        derivation = request.command_derivation
        if derivation is None or _get_os_category(request.system.os) != "windows":
            return derivation
        return derivation.then(
            request.command_line,
            launch.actor.command_line,
            derivation_step("windows_process_normalization", image=request.process_name),
        )

    def _prepare_evidence(
        self,
        request: ProcessExecutionRequest,
        admission: ProcessExecutionAdmission,
        launch: ProcessLaunchPlan,
        root: ProcessRootPlan,
    ) -> ProcessEvidencePlan:
        """Build canonical process evidence with its existing lifetime and source deadlines."""
        process_identity = root.identity
        # Phase 2: Build and validate the complete root/dependent publication batch.
        provisional_process_termination = (
            request.prepared_effects.provisional_termination
            if request.prepared_effects is not None
            else None
        )
        if (
            not admission.uses_action_cohort
            and provisional_process_termination is None
            and _get_os_category(request.system.os) == "linux"
            and _linux_shell_process_reserves_foreground(
                launch.actor.image, launch.actor.command_line
            )
            and self.foreground._foreground_shell_key(
                system=request.system,
                username=process_identity.principal,
                logon_id=process_identity.logon_id,
                parent_pid=process_identity.parent_pid,
            )
            is not None
        ):
            provisional_lifetime = _linux_foreground_lifetime(
                launch.actor.image, launch.actor.command_line
            )
            if provisional_lifetime is not None:
                provisional_rng = random.Random(
                    _stable_seed(
                        "canonical-linux-foreground-lifetime:"
                        f"{request.system.hostname}:{root.process.identity.pid}:{process_identity.started_at.isoformat()}:"
                        f"{launch.actor.command_line}"
                    )
                )
                provisional_process_termination = ensure_utc(
                    process_identity.started_at
                ) + timedelta(seconds=provisional_rng.uniform(*provisional_lifetime))
                session_deadline = self.state_manager.get_session_end_time(
                    process_identity.logon_id
                )
                if session_deadline is not None:
                    provisional_process_termination = min(
                        provisional_process_termination,
                        ensure_utc(session_deadline) - timedelta(milliseconds=25),
                    )
                provisional_process_termination = max(
                    provisional_process_termination,
                    ensure_utc(process_identity.started_at) + timedelta(milliseconds=25),
                )
        if (
            admission.uses_action_cohort
            and provisional_process_termination is None
            and _get_os_category(request.system.os) == "linux"
            and _linux_shell_process_reserves_foreground(
                launch.actor.image, launch.actor.command_line
            )
            and self.foreground._foreground_shell_key(
                system=request.system,
                username=process_identity.principal,
                logon_id=process_identity.logon_id,
                parent_pid=process_identity.parent_pid,
            )
            is not None
        ):
            provisional_lifetime = _linux_foreground_lifetime(
                launch.actor.image, launch.actor.command_line
            )
            if provisional_lifetime is not None:
                raise ExecutionEffectPlanError(
                    ExecutionEffectPlanErrorCode.INVALID_PLAN,
                    "Linux foreground process reached allocation without a frozen close time",
                )
        process_binary_publication = (
            request.prepared_effects.process_binary_publication
            if request.prepared_effects is not None
            else None
        )
        event = OccurrenceBuilder(
            timestamp=launch.time,
            event_type="process_create",
            src_host=self.identity.host_context(request.system),
            auth=AuthContext(
                username=launch.actor.username,
                user_sid=self.identity.user_sid(launch.actor.username),
                logon_id=launch.actor.logon_id,
                session_id=root.session_id,
                logon_type=launch.logon_type,
                elevated=launch.integrity in {"High", "System"},
            ),
            process=ProcessContext(
                pid=root.process.identity.pid,
                parent_pid=launch.parent_pid,
                image=launch.actor.image,
                command_line=launch.actor.command_line,
                username=launch.actor.username,
                integrity_level=launch.integrity,
                logon_id=launch.actor.logon_id,
                parent_image=self.queries._lookup_process_name(
                    request.system.hostname, launch.parent_pid, _get_os_category(request.system.os)
                ),
                parent_command_line=self.queries._lookup_parent_command_line(
                    request.system.hostname, launch.parent_pid
                ),
                parent_start_time=self.queries._lookup_parent_start_time(
                    request.system.hostname, launch.parent_pid
                ),
                token_elevation=launch.token_elevation,
                mandatory_label=launch.mandatory_label,
                start_time=process_identity.started_at,
                current_directory=self.actors._derive_current_directory(
                    system=request.system,
                    username=launch.actor.username,
                    process_name=launch.actor.image,
                    command_line=launch.actor.command_line,
                    parent_pid=launch.parent_pid,
                    logon_type=launch.logon_type,
                ),
                concurrency_group_id=request.concurrency_group_id,
                binary_identity=(
                    root.binary
                    if root.binary is not None
                    else process_binary_publication.record.binary
                    if process_binary_publication is not None
                    else None
                ),
                command_derivation=self._resolved_command_derivation(request, launch),
            ),
            storyline_origin=request.from_storyline,
            identity_plan=EventIdentityPlan(
                subject=process_identity,
                actor=root.parent_identity,
                session=(root.session_identity if root.cohort is not None else None),
            ),
            lifecycle=ActionLifecycleContext(
                group_id=process_identity.lifecycle_group_id,
                canonical_start=process_identity.started_at,
                phase="start",
                parent_group_id=process_identity.parent_lifecycle_group_id or None,
            ),
        )
        prepare_windows_process_creation_security(
            event, creator=root.parent_identity, sid_for=self.identity.user_sid
        )
        if root.executed is not None:
            event = process_exec_occurrence(
                host=self.identity.host_context(request.system),
                before=root.process.identity,
                after=root.executed,
                integrity_level=launch.integrity,
                session=root.session_identity if request.macos_launch_kind == "finder" else None,
            )
            event.storyline_origin = request.from_storyline
            event.process.binary_identity = root.binary

        endpoint_source_deadline = (
            admission.endpoint.earliest_admitted_occurrence - timedelta(microseconds=1)
            if admission.endpoint is not None
            and admission.endpoint.earliest_admitted_occurrence is not None
            else None
        )
        effective_source_visible_by = (
            min(
                value
                for value in (request.source_visible_by, endpoint_source_deadline)
                if value is not None
            )
            if request.source_visible_by is not None or endpoint_source_deadline is not None
            else None
        )
        if (
            provisional_process_termination is not None
            and admission.endpoint is not None
            and admission.endpoint.latest_admitted_occurrence is not None
        ):
            provisional_process_termination = max(
                provisional_process_termination,
                admission.endpoint.latest_admitted_occurrence + timedelta(milliseconds=25),
            )

        return ProcessEvidencePlan(
            event,
            provisional_process_termination,
            effective_source_visible_by,
            process_binary_publication,
        )

    def _prepare_publication(
        self,
        request: ProcessExecutionRequest,
        admission: ProcessExecutionAdmission,
        root: ProcessRootPlan,
        evidence: ProcessEvidencePlan,
    ) -> PreparedProcessPublication:
        """Prepare and validate source, artifact and optional cohort capabilities before commit."""
        if root.birth_event is not None:
            return self._prepare_macos_process_publication(request, admission, root, evidence)
        process_plan = root.process
        process_identity = root.process.identity
        event = evidence.event

        def dependent_artifact_publications(
            publication: LocalArtifactPublishToken | None,
        ) -> tuple[LocalArtifactPublishToken, ...]:
            """Bind the root binary plus a distinct dependent file publication."""

            publications: list[LocalArtifactPublishToken] = []
            if evidence.binary_publication is not None:
                publications.append(evidence.binary_publication)
            if publication is not None and publication is not evidence.binary_publication:
                publications.append(publication)
            return tuple(publications)

        with self.dispatcher.source_timing_planner.prepared_planning() as timing_preparation:
            if (
                request.prepared_effects is not None
                and request.prepared_effects.provisional_termination is not None
                and request.prepared_effects.lifetime_plan is not None
            ):
                lifetime_distribution, lifetime_relationship, _scope, _sample_key = (
                    policy._process_provisional_termination_timing_request(
                        request,
                        request.prepared_effects.actor,
                        request.prepared_effects.lifetime_plan,
                    )
                )
                timing_preparation.planning_runtime.sampler.record_logical_sample(
                    lifetime_distribution,
                    relationship_key=lifetime_relationship,
                )
            self.sources._plan_process_source_create_times(
                event,
                not_after=evidence.source_visible_by,
            )

            endpoint_reconciliation = None
            endpoint_builders: tuple[
                tuple[OccurrenceBuilder, LocalArtifactPublishToken | None], ...
            ] = ()
            if admission.endpoint is not None:
                endpoint_reconciliation, endpoint_builders = (
                    self.effects._prepare_process_owned_endpoint_effects_for_publication(
                        system=request.system,
                        process_identity=process_identity,
                        process_closes_at=evidence.provisional_termination,
                        prepared=admission.endpoint,
                        storyline_origin=request.from_storyline,
                        action_cohort_owned=root.cohort is not None,
                    )
                )

            root_dispatch = self.dispatcher.prepare_builder(
                event,
                state_intent=(
                    PreparedDispatchStateIntent.EXTERNAL_ACTION_COHORT
                    if root.cohort is not None
                    else PreparedDispatchStateIntent.EXTERNAL_MATERIALIZED_START
                ),
                lifecycle_ticket=(root.cohort if root.cohort is not None else process_plan),
                artifact_publications=tuple(
                    token
                    for token in (
                        evidence.binary_publication,
                        request.prepared_effects.root_script_publication
                        if request.prepared_effects is not None
                        else None,
                    )
                    if token is not None
                ),
                source_timing_preparation=timing_preparation,
            )
            dependent_dispatches = tuple(
                self.dispatcher.prepare_builder(
                    builder,
                    state_intent=(
                        PreparedDispatchStateIntent.EXTERNAL_ACTION_COHORT
                        if root.cohort is not None
                        else PreparedDispatchStateIntent.EXTERNAL_DEPENDENT
                    ),
                    lifecycle_ticket=(root.cohort if root.cohort is not None else process_plan),
                    artifact_publications=dependent_artifact_publications(publication),
                    source_timing_preparation=timing_preparation,
                )
                for builder, publication in endpoint_builders
            )
        self.dispatcher.validate_prepared(root_dispatch)
        for dependent_dispatch in dependent_dispatches:
            self.dispatcher.validate_prepared(dependent_dispatch)

        artifact_publications = (
            request.prepared_effects.artifact_publications
            if request.prepared_effects is not None
            else ()
        )
        if artifact_publications and self.runtime_content_manager is None:
            raise ExecutionEffectPlanError(
                ExecutionEffectPlanErrorCode.INVALID_PLAN,
                "prepared process artifacts require the engine-owned runtime content manager",
            )
        reservation_ids = tuple(
            getattr(publication, "_reservation_id", 0) for publication in artifact_publications
        )
        if len(reservation_ids) != len(set(reservation_ids)):
            raise ExecutionEffectPlanError(
                ExecutionEffectPlanErrorCode.INVALID_PLAN,
                "prepared process artifacts contain a duplicate publication token",
            )

        if root.cohort is not None:
            from evidenceforge.generation.actions.command_effects import (
                ExecutionEffectAuditCohortEntry,
            )

            audit_entries: tuple[ExecutionEffectAuditCohortEntry, ...] = ()
            if admission.endpoint is not None:
                if endpoint_reconciliation is None or admission.endpoint.execution_plan is None:
                    raise ExecutionEffectPlanError(
                        ExecutionEffectPlanErrorCode.INVALID_PLAN,
                        "process endpoint action cohort lost its exact reconciliation or plan",
                    )
                audit_entries = (
                    ExecutionEffectAuditCohortEntry(
                        admission.endpoint.execution_plan, endpoint_reconciliation
                    ),
                )
                root_action_id = admission.endpoint.root_anchor.action_id
            elif request.prepared_effects is not None and (
                request.prepared_effects.root_script_publication is not None
                or (
                    _get_os_category(request.system.os) == "macos"
                    and request.prepared_effects.process_binary_publication is not None
                )
            ):
                root_effects = request.effect_plan
                if root_effects is None or root_effects.nodes:
                    raise StateError("Mac artifact-only cohort requires its empty root effect plan")
                audit_entries = (
                    ExecutionEffectAuditCohortEntry(root_effects, root_effects.reconcile(())),
                )
                root_action_id = request.prepared_effects.root_anchor.action_id
            else:
                raise ExecutionEffectPlanError(
                    ExecutionEffectPlanErrorCode.INVALID_PLAN,
                    "process action cohort lost its endpoint or exact Mac artifact owner",
                )
            effect_member_bindings = tuple(
                ActionCohortEffectMemberBinding(
                    entry_ordinal=0,
                    node_id=builder.effect_provenance.node_id,
                    occurrence_ordinal=builder.effect_provenance.occurrence_ordinal,
                    member=dependent_dispatch,
                )
                for (builder, _publication), dependent_dispatch in zip(
                    endpoint_builders,
                    dependent_dispatches,
                    strict=True,
                )
                if builder.effect_provenance is not None
            )
            try:
                action_cohort_batch = self.dispatcher.prepare_action_cohort_batch(
                    root_action_id,
                    root.cohort,
                    (root_dispatch, *dependent_dispatches),
                    audit_entries,
                    effect_member_bindings,
                    (),
                )
            except BaseException as primary:
                if not timing_preparation.committed:
                    policy._reconcile_generator_cleanup(
                        primary,
                        "process action-cohort source timing",
                        timing_preparation.cancel,
                    )
                raise
        else:
            action_cohort_batch = None

        return PreparedProcessPublication(
            root_dispatch,
            dependent_dispatches,
            timing_preparation,
            artifact_publications,
            endpoint_reconciliation,
            action_cohort_batch,
        )

    def _prepare_macos_process_publication(
        self,
        request: ProcessExecutionRequest,
        admission: ProcessExecutionAdmission,
        root: ProcessRootPlan,
        evidence: ProcessEvidencePlan,
    ) -> PreparedProcessPublication:
        """Publish explicit birth/exec through the shared exact native source boundary."""
        assert root.cohort is not None and root.birth_event is not None
        assert request.effect_plan is not None or admission.endpoint is not None
        reconciliation = None
        endpoint_builders = ()
        with self.dispatcher.source_timing_planner.prepared_planning() as timing:
            if admission.endpoint is not None:
                reconciliation, endpoint_builders = (
                    self.effects._prepare_process_owned_endpoint_effects_for_publication(
                        system=request.system,
                        process_identity=root.identity,
                        process_closes_at=evidence.provisional_termination,
                        prepared=admission.endpoint,
                        storyline_origin=request.from_storyline,
                        action_cohort_owned=True,
                    )
                )
                for builder, _ in endpoint_builders:
                    builder.process.binary_identity = root.binary
                    builder.identity_plan = replace(
                        builder.identity_plan, session=root.session_identity
                    )
            birth = self.dispatcher.prepare_action_cohort_projection(
                root.birth_event, source_timing_preparation=timing
            )
            execution = self.dispatcher.prepare_action_cohort_projection(
                evidence.event, source_timing_preparation=timing
            )
            file_members = tuple(
                (
                    self.dispatcher.prepare_action_cohort_projection(
                        builder,
                        source_timing_preparation=timing,
                        artifact_publications=publications,
                    ),
                    publications,
                )
                for builder, token in endpoint_builders
                for publications in ((token,) if token is not None else (),)
            )
        artifacts = (
            request.prepared_effects.artifact_publications
            if request.prepared_effects is not None
            else ()
        )
        file_publication_ids = {
            id(publication) for _, publication in endpoint_builders if publication is not None
        }
        retained_artifacts = tuple(
            token for token in artifacts if id(token) not in file_publication_ids
        )
        members = tuple(
            self.dispatcher.bind_action_cohort_projection(
                carrier,
                state_plan=root.cohort,
                artifact_publications=publications,
            )
            for carrier, publications in (
                (birth, ()),
                (execution, retained_artifacts),
                *file_members,
            )
        )
        effects = request.effect_plan
        root_action_id = f"macos-process-cohort:{root.cohort.semantic_id}"
        if admission.endpoint is not None:
            if endpoint_builders:
                root_action_id = admission.endpoint.root_anchor.action_id
            if admission.endpoint.execution_plan is None or reconciliation is None:
                raise StateError("Mac file-effect process lost its exact effect reconciliation")
            effects = admission.endpoint.execution_plan
        bindings = tuple(
            ActionCohortEffectMemberBinding(
                entry_ordinal=0,
                node_id=builder.effect_provenance.node_id,
                occurrence_ordinal=builder.effect_provenance.occurrence_ordinal,
                member=member,
            )
            for (builder, _), member in zip(endpoint_builders, members[2:], strict=True)
            if builder.effect_provenance is not None
        )
        batch = self.dispatcher.prepare_action_cohort_batch(
            root_action_id,
            root.cohort,
            members,
            (
                ExecutionEffectAuditCohortEntry(
                    effects, reconciliation if reconciliation is not None else effects.reconcile(())
                ),
            ),
            bindings,
            (),
            exact_projection=True,
        )
        return PreparedProcessPublication(
            members[0], members[1:], timing, artifacts, reconciliation, batch
        )

    def _publish_process(
        self,
        request: ProcessExecutionRequest,
        root: ProcessRootPlan,
        publication: PreparedProcessPublication,
    ) -> RunningProcess:
        """Publish only through the established cohort or materialization commit boundary."""
        process_plan = root.process
        timing_preparation = publication.timing
        if root.cohort is not None:
            self.dispatcher.publish_prepared_action_cohort_batch(publication.cohort)
            running_proc = self.state_manager.get_process(
                request.system.hostname, root.process.identity.pid
            )
            if running_proc is None:  # pragma: no cover - authenticated State result invariant
                raise StateError("Committed process action cohort did not publish its root")
        else:
            with timing_preparation.claimed_commit():
                with ExitStack() as artifact_stack:
                    artifacts = (
                        artifact_stack.enter_context(
                            self.runtime_content_manager.registry.prepared_publication_group(
                                publication.artifacts
                            )
                        )
                        if publication.artifacts
                        else None
                    )

                    running_proc, materialization_receipt = (
                        self.lifecycle_authority.materialize_process(
                            process_plan,
                            commit_external_first=artifacts.commit_no_fail
                            if artifacts is not None
                            else None,
                            finalize_external_no_fail=timing_preparation.commit_no_fail,
                        )
                    )

            self.dispatcher.publish_prepared(
                publication.root_dispatch,
                materialization_receipt=materialization_receipt,
            )
            for dependent_dispatch in publication.dependent_dispatches:
                self.dispatcher.publish_prepared(
                    dependent_dispatch,
                    materialization_receipt=materialization_receipt,
                )
            if publication.reconciliation is not None:
                self.effects._execution_effect_audit.record(publication.reconciliation)

        return running_proc

    def _finish_execution(
        self,
        request: ProcessExecutionRequest,
        launch: ProcessLaunchPlan,
        root: ProcessRootPlan,
        evidence: ProcessEvidencePlan,
        running_proc: RunningProcess,
    ) -> int:
        """Record lifecycle state and emit the established post-launch effects in order."""
        event = evidence.event
        if not request.from_storyline:
            self.scheduling._remember_one_shot_cli_launch(
                system=request.system,
                username=launch.actor.username,
                logon_id=launch.actor.logon_id,
                process_name=launch.actor.image,
                command_line=launch.actor.command_line,
                time=launch.time,
            )
        if running_proc.logon_id and (root.cohort is None or root.birth_event is not None):
            session = self.state_manager.get_session(running_proc.logon_id)
            if session is not None and (
                session.last_activity_time is None or session.last_activity_time < launch.time
            ):
                session.last_activity_time = launch.time
        self.sources._record_process_source_create_time(
            request.system.hostname,
            root.process.identity.pid,
            root.birth_event if root.birth_event is not None else event,
            not_after=evidence.source_visible_by,
        )
        if evidence.provisional_termination is not None:
            self.foreground._remember_foreground_process_finalizer(
                system=request.system,
                user=request.user,
                pid=root.process.identity.pid,
                process_name=launch.actor.image,
                logon_id=running_proc.logon_id,
                termination_time=evidence.provisional_termination,
            )
        if _get_os_category(request.system.os) == "windows":
            self.effects._emit_windows_process_startup_modules(
                user=request.user,
                system=request.system,
                time=launch.time,
                pid=root.process.identity.pid,
                process_name=launch.actor.image,
                from_storyline=request.from_storyline,
            )
        self.effects._emit_process_command_network_effects(
            user=request.user,
            system=request.system,
            time=launch.time,
            pid=root.process.identity.pid,
            process_name=launch.actor.image,
            command_line=launch.actor.command_line,
            effect_plan=request.effect_plan,
        )

        runtime_image_load = (
            request.prepared_effects.runtime_image_load
            if request.prepared_effects is not None
            else None
        )
        if runtime_image_load is not None:
            self.effects.generate_image_load(
                user=request.user,
                system=request.system,
                time=runtime_image_load.timestamp,
                pid=root.process.identity.pid,
                image=launch.actor.image,
                dll_path=runtime_image_load.path,
                signed=runtime_image_load.signed,
                signature=runtime_image_load.signature,
                signature_status=runtime_image_load.signature_status,
                load_phase="runtime",
                from_storyline=request.from_storyline,
            )
        logger.debug(
            f"Generated process: {launch.actor.image} (PID: {root.process.identity.pid}) on {request.system.hostname}"
        )
        return root.process.identity.pid


@dataclass(frozen=True)
class ProcessTerminationService:
    """Bind only the owners needed for termination, without new durable state."""

    actors: ProcessActorResolver
    foreground: ProcessForegroundLifecycle
    sources: ProcessSourceTiming
    queries: ProcessStateQueries
    identity: ProcessIdentityCapabilities
    frozen_session_close: FrozenGenericLogoffProcessCloseCapability

    state_manager: StateManager
    dispatcher: EventDispatcher

    def terminate(self, request: ProcessTerminationRequest) -> None:
        """Execute the canonical process terminate path."""

        user = request.user
        system = request.system
        time = request.time
        pid = request.pid
        process_name = request.process_name
        logon_id = request.logon_id
        from_storyline = request.from_storyline
        authoritative_end_plan = request.session_end_plan
        authoritative_latest_allowed: datetime | None = None

        running_proc = self.state_manager.get_process(system.hostname, pid)
        if request.expected_process is not None and (
            running_proc is None
            or self.state_manager.get_process_identity(system.hostname, pid)
            != request.expected_process
        ):
            raise StateError("Process completion lost its exact live execution")
        owned_end_plan = (
            self.state_manager.process_session_end_plan(system.hostname, pid)
            if running_proc is not None
            else None
        )
        if (
            owned_end_plan is not None
            and owned_end_plan.is_hard_deadline
            and not owned_end_plan.is_authoritative
        ):
            if (
                authoritative_end_plan is not None
                and authoritative_end_plan.is_hard_deadline
                and authoritative_end_plan != owned_end_plan
            ):
                raise StateError(
                    "Process termination session deadline disagrees with its live owner: "
                    f"{system.hostname} pid={pid}"
                )
            authoritative_end_plan = owned_end_plan
        frozen_generic_close = self.frozen_session_close(request, running_proc)
        frozen_generic_close_time = (
            frozen_generic_close.end_time if frozen_generic_close is not None else None
        )
        if frozen_generic_close_time is not None:
            time = frozen_generic_close_time
        if self.queries._process_termination_recorded(
            system.hostname,
            pid,
            running_proc.start_time if running_proc is not None else None,
        ):
            return

        if (
            running_proc is not None
            and frozen_generic_close_time is None
            and running_proc.last_activity_time is not None
            and time <= running_proc.last_activity_time
        ):
            if authoritative_end_plan is not None and authoritative_end_plan.is_hard_deadline:
                time = ensure_utc(running_proc.last_activity_time) + timedelta(milliseconds=25)
            else:
                time = running_proc.last_activity_time + timedelta(
                    seconds=_process_termination_delay_after_activity_seconds(
                        hostname=system.hostname,
                        pid=pid,
                        last_activity_time=running_proc.last_activity_time,
                    )
                )
        if running_proc is not None:
            process_name = running_proc.image
        process_username = running_proc.username if running_proc is not None else user.username
        process_membership_logon_id = (
            running_proc.logon_id if running_proc is not None else logon_id
        )
        process_logon_id = (
            running_proc.token_logon_id or process_membership_logon_id
            if running_proc is not None
            else logon_id
        )
        owning_session = self.state_manager.get_session(process_membership_logon_id)
        lifecycle_session = self.state_manager.get_session(logon_id)
        if (
            lifecycle_session is not None
            and lifecycle_session.system == system.hostname
            and lifecycle_session.session_winlogon_pid == pid
        ):
            # winlogon keeps its SYSTEM token/LUID while remaining a member of
            # the interactive terminal session it bootstraps.  Use that
            # explicit relationship only for terminal-session metadata and
            # teardown timing, never to rewrite the process authentication ID.
            owning_session = lifecycle_session
        token_session = self.state_manager.get_session(process_logon_id)
        session_logon_type = (
            running_proc.auth_logon_type
            if running_proc is not None and running_proc.auth_logon_type is not None
            else token_session.logon_type
            if token_session is not None
            else 0
        )
        session_end_time = (
            self.state_manager.get_session_end_time(owning_session.logon_id)
            if owning_session is not None
            else None
        )
        ssh_transport_end: datetime | None = None
        if (
            owning_session is not None
            and owning_session.session_kind == "ssh"
            and owning_session.network_close_time is not None
            and owning_session.transport_pid != pid
        ):
            ssh_transport_end = ensure_utc(owning_session.network_close_time)
            session_end_time = (
                ssh_transport_end
                if session_end_time is None
                else min(ensure_utc(session_end_time), ssh_transport_end)
            )
        if (
            frozen_generic_close_time is None
            and session_end_time is not None
            and time >= session_end_time
        ):
            end_margin_ms = 150 + (
                _stable_seed(
                    f"process_terminate_before_logoff:{system.hostname}:{pid}:{process_logon_id}"
                )
                % 850
            )
            latest_allowed = session_end_time - timedelta(milliseconds=end_margin_ms)
            if running_proc is not None and running_proc.start_time >= latest_allowed:
                latest_allowed = running_proc.start_time + timedelta(milliseconds=100)
            if latest_allowed < session_end_time:
                time = min(time, latest_allowed)
        if authoritative_end_plan is not None and authoritative_end_plan.is_hard_deadline:
            deadline = ensure_utc(authoritative_end_plan.canonical_end)
            hold_until = self.foreground._process_connection_hold_until.get(
                self.queries._process_instance_key(system.hostname, pid)
            )
            if hold_until is not None and ensure_utc(hold_until) >= deadline:
                raise StateError(
                    "Process connection hold extends beyond authoritative session end: "
                    f"{system.hostname} pid={pid} hold={ensure_utc(hold_until).isoformat()} "
                    f"end={deadline.isoformat()}"
                )
            if frozen_generic_close_time is not None:
                if frozen_generic_close_time >= deadline:
                    raise StateError(
                        "Generic logoff process close is not before its authoritative end"
                    )
            else:
                end_margin_ms = 25 + (
                    _stable_seed(
                        "process_terminate_before_authoritative_logoff:"
                        f"{system.hostname}:{pid}:{process_logon_id}:{deadline.isoformat()}"
                    )
                    % 176
                )
                authoritative_latest_allowed = deadline - timedelta(milliseconds=end_margin_ms)
                time = min(ensure_utc(time), authoritative_latest_allowed)
        else:
            time = self.foreground._held_process_termination_time(
                system=system,
                pid=pid,
                requested_time=time,
            )
        if (
            frozen_generic_close_time is None
            and ssh_transport_end is not None
            and ensure_utc(time) >= ssh_transport_end
        ):
            # The SSH continuation owns descendant teardown after transport
            # close. A foreground grace period cannot preempt that schedule.
            return
        if not process_logon_id:
            if process_username in _SYSTEM_ACCOUNTS:
                process_logon_id = "0x3e7"
            else:
                resolved_username, resolved_logon_id = self.actors._resolve_process_identity(
                    system=system,
                    username=process_username,
                    logon_id=logon_id,
                    process_name=process_name,
                    time=time,
                )
                process_username = resolved_username
                process_logon_id = resolved_logon_id or logon_id
        # A source's future create-observation bound is not process runtime.
        # The shared SourceTimingPlanner contains each native create/end pair
        # after canonical activity, transport and session constraints above.
        if authoritative_latest_allowed is not None:
            # Source-native ordering is planned below. It must not move the
            # canonical process lifecycle outside its authoritative session.
            time = min(ensure_utc(time), authoritative_latest_allowed)
        self.state_manager.get_process_object_id(system.hostname, pid)
        process_session_id = (
            running_proc.auth_session_id
            if running_proc is not None and running_proc.auth_session_id is not None
            else token_session.session_id
            if token_session is not None
            else 0
        )
        event = OccurrenceBuilder(
            timestamp=time,
            event_type="process_terminate",
            src_host=self.identity.host_context(system),
            auth=AuthContext(
                username=process_username,
                user_sid=self.identity.user_sid(process_username),
                logon_id=process_logon_id,
                session_id=process_session_id,
                logon_type=session_logon_type or 0,
            ),
            process=ProcessContext(
                pid=pid,
                parent_pid=0,
                image=process_name,
                command_line="",
                username=process_username,
                logon_id=process_logon_id,
                start_time=running_proc.start_time if running_proc is not None else None,
                concurrency_group_id=(
                    running_proc.concurrency_group_id if running_proc is not None else ""
                ),
            ),
            storyline_origin=from_storyline,
        )

        macos_exit = running_proc is not None and _get_os_category(system.os) == "macos"
        if macos_exit:
            process = self.state_manager.get_process_identity(system.hostname, pid)
            if process is None:
                raise StateError("Mac process exit lost its exact live identity")
            event = process_exit_occurrence(
                host=self.identity.host_context(system),
                process=process,
                timestamp=time,
                integrity_level=running_proc.integrity_level,
                exit_outcome=self._macos_exit_outcome(request, process, time),
            )
            event.storyline_origin = from_storyline

        self.sources._record_process_source_terminate_time(system.hostname, pid, event)
        if (
            running_proc is not None
            and _get_os_category(system.os) == "linux"
            and _linux_shell_process_reserves_foreground(
                running_proc.image,
                running_proc.command_line,
            )
            and self.foreground._foreground_shell_key(
                system=system,
                username=running_proc.username,
                logon_id=running_proc.logon_id,
                parent_pid=running_proc.parent_pid,
            )
            is not None
        ):
            self.foreground._discard_superseded_foreground_reservation(
                system=system, process=running_proc, termination_time=ensure_utc(event.timestamp)
            )
            self.foreground._remember_foreground_shell_available(
                system=system,
                username=running_proc.username,
                logon_id=running_proc.logon_id,
                parent_pid=running_proc.parent_pid,
                termination_time=ensure_utc(event.timestamp),
                seed_text=running_proc.command_line,
                concurrency_group_id=running_proc.concurrency_group_id,
            )
        if macos_exit:
            self._publish_macos_exit(event)
        else:
            self.dispatcher.dispatch_builder(event)
        termination_start_time = event.process.start_time if event.process is not None else None
        self.foreground.record_termination(
            system.hostname, pid, termination_start_time, event.timestamp
        )
        self.foreground._terminate_completed_one_shot_shell_parent(
            user=user,
            system=system,
            child=running_proc,
            child_termination_time=event.timestamp,
            from_storyline=from_storyline,
            session_end_plan=authoritative_end_plan,
        )

        logger.debug(
            f"Generated process termination: {process_name} (PID: {pid}) on {system.hostname}"
        )

    def _publish_macos_exit(self, event: OccurrenceBuilder) -> None:
        """Close State and lifecycle together, adopting surviving exact children."""
        process = event.identity_plan.subject
        authority = self.foreground._lifecycle_authority
        if self.foreground._lifecycle_compatibility_fixture_mode:
            authority.ensure_process(process.hostname, process.pid)
        builder = self.state_manager.begin_action_cohort_materialization()
        root = f"process-exit:{process.object_id}"
        prepare_surviving_child_adoptions(
            lifecycle_registry=authority.registry,
            state_manager=self.state_manager,
            builder=builder,
            members=(process,),
            closing_ids={process.object_id},
            completed_at=event.timestamp,
            action_id=root,
        )
        builder.terminate_process(
            process, end_time=event.timestamp, exit_outcome=event.process.exit_outcome
        )
        plan = builder.seal()
        with self.dispatcher.source_timing_planner.prepared_planning() as timing:
            carrier = self.dispatcher.prepare_action_cohort_projection(
                event, source_timing_preparation=timing
            )
        try:
            dispatch = self.dispatcher.bind_action_cohort_projection(carrier, state_plan=plan)
            effects = ExecutionEffectPlan(
                ActionAnchor("process_execution", root, source="process_termination"), ()
            )
            batch = self.dispatcher.prepare_action_cohort_batch(
                root,
                plan,
                (dispatch,),
                (ExecutionEffectAuditCohortEntry(effects, effects.reconcile(())),),
                (),
                (),
                exact_projection=True,
            )
        except BaseException:
            timing.cancel()
            raise
        self.dispatcher.publish_prepared_action_cohort_batch(batch)

    def _macos_exit_outcome(
        self, request: ProcessTerminationRequest, process: ProcessIdentity, at: datetime
    ) -> PosixProcessExit | None:
        """Retain explicit truth or the policy of an untruncated natural completion."""
        if request.exit_outcome is not None:
            return request.exit_outcome
        provider = self.identity.macos_execution_metadata
        if not request.macos_command_completed or provider is None:
            return None
        planned = self.foreground.foreground_process_termination_time(process.hostname, process.pid)
        session = self.state_manager.get_session(process.logon_id)
        deadlines = (
            self.state_manager.get_session_end_time(process.logon_id),
            session.network_close_time if session is not None else None,
        )
        if (
            ensure_utc(at) != ensure_utc(request.time)
            or (planned is not None and ensure_utc(at) < ensure_utc(planned))
            or any(ensure_utc(at) >= ensure_utc(end) for end in deadlines if end is not None)
        ):
            return None
        return provider.command_completion(process, at, allow_unlisted_success=True)
