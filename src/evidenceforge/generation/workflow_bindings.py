"""Resolve portable workflow inputs against the modeled organization."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Literal

from evidenceforge.events.collection_policy import CollectionCapability
from evidenceforge.events.sensor_routes import sensor_id
from evidenceforge.generation.actions.email import (
    internal_mailbox_ips,
    internal_smtp_delivery_bounds,
    mailbox_server_for_address,
)
from evidenceforge.generation.activity.bash_commands import package_manager_family_for_os
from evidenceforge.generation.activity.helpers import _get_os_category
from evidenceforge.generation.network_visibility import NetworkVisibilityEngine
from evidenceforge.generation.source_deployment_compiler import (
    SourceDeploymentCompilationError,
    compile_scenario_source_deployment,
)
from evidenceforge.generation.storage_world import StorageWorldModel
from evidenceforge.generation.workflow_calendar import (
    FOREGROUND_TICK,
    after_working_delay,
    authored_commitments,
    work_interval,
    workflow_pass_start,
)
from evidenceforge.generation.workflow_contention import (
    ForegroundRequirement,
    foreground_contention_findings,
    foreground_requirements,
)
from evidenceforge.models.workflows import (
    ATTACHMENT_ACCESS_SECONDS,
    DEFAULT_RESPONSE_DELAY_SECONDS,
    EditDocumentStep,
    MailConversationStep,
    OpenDocumentStep,
    PublishSharedFileStep,
    ReadSharedFileStep,
    ReceiveDocumentStep,
    RoutineActivityStep,
    SendDocumentStep,
    WorkflowAssignment,
    WorkflowAudience,
    WorkflowPlan,
    WorkflowSharedFile,
    WorkflowTemplate,
    WorkspaceLoopStep,
)
from evidenceforge.utils.time import ensure_utc, parse_duration, resolve_time_window

if TYPE_CHECKING:
    from collections.abc import Iterable

    from evidenceforge.events.collection_policy import CollectionWindow
    from evidenceforge.generation.collection_deployment import CompiledCollectionDeployment
    from evidenceforge.generation.deployment_registry import DeploymentContentRegistry
    from evidenceforge.generation.storage_world import CompiledStorageFile
    from evidenceforge.generation.world_model import WorldModel
    from evidenceforge.models.scenario import Scenario, System, User, WorkflowMilestoneAnchor
    from evidenceforge.models.workflows import RoutineAction, WorkflowRequirement, WorkflowResource


@dataclass(frozen=True, slots=True)
class WorkflowActor:
    """A user, workstation, and exact installed applications."""

    user: User
    system: System
    editor: str
    mail_client: str
    platform: str
    smb_mapping: str | None = field(default=None, kw_only=True)


@dataclass(frozen=True, slots=True)
class WorkflowParticipant(WorkflowActor):
    """An initiating actor and the available recipients."""

    recipients: tuple[User, ...]
    reviewers: tuple[WorkflowActor, ...]
    shared_file: CompiledStorageFile | None = None
    build_image: str = ""
    test_image: str = ""
    network_image: str = ""
    target: System | None = None
    dependency_host: System | None = None
    backup_source: CompiledStorageFile | None = None


def workflow_audience(scenario: Scenario, audience: WorkflowAudience) -> list[User]:
    """Apply user, group, and persona selectors to enabled users."""

    return [
        user
        for user in sorted(scenario.environment.users, key=lambda item: item.username)
        if user.enabled
        and (not audience.users or user.username in audience.users)
        and (not audience.groups or set(audience.groups).intersection(user.groups))
        and (not audience.personas or user.persona in audience.personas)
    ]


def _automatic_colleagues(assignment: WorkflowAssignment, actor: User, recipient: User) -> bool:
    """Use a curated recipient audience or a modeled coworker relationship."""
    audience = assignment.recipients
    return bool(
        not assignment.automatic
        or audience.users
        or audience.groups
        or audience.personas
        or set(actor.groups).intersection(recipient.groups)
        or (actor.persona and actor.persona == recipient.persona)
    )


def workflow_participants(
    scenario: Scenario,
    assignment: WorkflowAssignment,
    registry: DeploymentContentRegistry,
    mailboxes: dict[str, str],
    *,
    template: WorkflowTemplate,
    storage_world: StorageWorldModel | None = None,
    world_model: WorldModel | None = None,
) -> list[WorkflowParticipant]:
    """Resolve installed applications for participating desktop users."""

    if template.uses_shared_file():
        return _shared_file_participants(scenario, assignment, storage_world, template)
    if template.uses_routine():
        if template.uses_server_actions():
            from evidenceforge.generation.workflow_server_bindings import (
                server_workflow_participants,
            )

            return server_workflow_participants(
                scenario, assignment, registry, mailboxes, template, storage_world, world_model
            )
        return _routine_participants(scenario, assignment, registry, template)
    if template.uses_workspace():
        return _workspace_participants(scenario, assignment, registry, template)
    if assignment.shared_file is not None:
        return []
    handoff = template.hands_off()
    plain = template.uses_plain_mail()
    email = scenario.environment.email
    if assignment.automatic and (email is None or email.background_messages_per_user_per_day <= 0):
        return []
    aliases = (
        {item.address.casefold() for item in scenario.environment.email.distribution_groups}
        if plain and scenario.environment.email is not None
        else set()
    )
    recipients = tuple(
        user
        for user in workflow_audience(scenario, assignment.recipients)
        if user.email.lower() in mailboxes and user.email.casefold() not in aliases
    )
    if not recipients:
        return []
    hosts = {system.hostname: system for system in scenario.environment.systems}
    assigned = {
        system.assigned_user: system
        for system in reversed(scenario.environment.systems)
        if system.assigned_user
    }

    def resolve(user: User) -> WorkflowActor | None:
        system = hosts.get(user.primary_system or "") or assigned.get(user.username)
        if (
            system is None
            or (assignment.automatic and system.type != "workstation")
            or user.email.lower() not in mailboxes
            or user.email.casefold() in aliases
        ):
            return None
        platform = _get_os_category(system.os)
        if platform not in {"windows", "linux", "macos"}:
            return None
        profile = registry.user_profile_for(system.hostname, user.username, platform)
        if profile is None:
            return None
        editor = registry.user_application_assignment_for_application(
            profile.profile_id, "vscode" if platform == "linux" else "excel"
        )
        outlook = registry.user_application_assignment_for_application(
            profile.profile_id, "thunderbird" if platform == "linux" else "outlook"
        )
        if (not plain and editor is None) or outlook is None:
            return None
        editor_image = registry.application_executable_for_assignment(editor) if editor else ""
        outlook_image = registry.application_executable_for_assignment(outlook)
        if (plain or editor_image) and outlook_image:
            return WorkflowActor(user, system, editor_image, outlook_image, platform)
        return None

    imap_servers = (
        {
            server.name
            for server in email.mail_servers
            if server.system in hosts and "imaps" in (hosts[server.system].services or [])
        }
        if handoff and email is not None
        else set()
    )
    reviewers = tuple(
        actor
        for user in recipients
        if imap_servers
        and mailbox_server_for_address(scenario.environment, user.email.lower()) in imap_servers
        and (actor := resolve(user))
    )
    result: list[WorkflowParticipant] = []
    for user in workflow_audience(scenario, assignment.authors):
        actor = resolve(user)
        if actor is None or (
            plain
            and mailbox_server_for_address(scenario.environment, user.email.lower())
            not in imap_servers
        ):
            continue
        if assignment.documents and not any(
            not document.personas or user.persona in document.personas
            for document in assignment.documents.values()
        ):
            continue
        eligible_reviewers = tuple(
            row
            for row in reviewers
            if row.user.username != user.username
            and _automatic_colleagues(assignment, user, row.user)
        )
        audience = tuple(row.user for row in eligible_reviewers) if handoff else recipients
        audience = tuple(
            recipient
            for recipient in audience
            if recipient.username != user.username
            and _automatic_colleagues(assignment, user, recipient)
        )
        if audience:
            result.append(
                WorkflowParticipant(
                    user,
                    actor.system,
                    actor.editor,
                    actor.mail_client,
                    actor.platform,
                    audience,
                    eligible_reviewers,
                )
            )
    return result


def _routine_participants(
    scenario: Scenario,
    assignment: WorkflowAssignment,
    registry: DeploymentContentRegistry,
    template: WorkflowTemplate,
) -> list[WorkflowParticipant]:
    """Resolve only installed applications and explicitly modeled local resources."""

    actions = {
        step.action for step in template.steps.values() if isinstance(step, RoutineActivityStep)
    }
    resource = assignment.resource
    if actions != {"commitment"} and resource is None:
        return []
    targets = {host.hostname.casefold(): host for host in scenario.environment.systems}
    target = targets.get(resource.system.casefold()) if resource and resource.system else None
    dependency = (
        targets.get(resource.dependency_system.casefold())
        if resource and resource.dependency_system
        else None
    )
    if not _routine_resource_eligible(actions, resource, target, dependency):
        return []
    assigned = {host.assigned_user: host for host in reversed(scenario.environment.systems)}
    candidates: list[WorkflowParticipant] = []
    for user in workflow_audience(scenario, assignment.authors):
        host = targets.get((user.primary_system or "").casefold()) or assigned.get(user.username)
        if host is None or host.type != "workstation":
            continue
        if target is not None and host.hostname == target.hostname:
            continue
        platform = _get_os_category(host.os)
        if platform not in {"windows", "macos", "linux"}:
            continue
        if "package_refresh" in actions and package_manager_family_for_os(host.os) != "debian":
            continue
        profile = registry.user_profile_for(host.hostname, user.username, platform)

        def installed(*applications: str, profile=profile) -> str:
            if profile is not None:
                for app in applications:
                    item = registry.user_application_assignment_for_application(
                        profile.profile_id, app
                    )
                    if item is not None and (
                        image := registry.application_executable_for_assignment(item)
                    ):
                        return image
            return ""

        editor = installed("excel", "vscode", "vim", "nano") if "open_file" in actions else ""
        needs_browser = bool(
            actions & {"download", "submit_form", "service_health", "sync_dependencies"}
        )
        network = installed("curl", "firefox", "chrome", "edge") if needs_browser else ""
        git = installed("git") if "sync_repository" in actions else ""
        if (
            ("open_file" in actions and not editor)
            or (needs_browser and not network)
            or ("sync_repository" in actions and not git)
        ):
            continue
        candidates.append(
            WorkflowParticipant(
                user,
                host,
                editor,
                "",
                platform,
                (),
                (),
                build_image=git,
                network_image=network,
                target=target,
                dependency_host=dependency,
            )
        )
    return candidates


def _routine_resource_eligible(
    actions: set[RoutineAction],
    resource: WorkflowResource | None,
    target: System | None,
    dependency: System | None,
) -> bool:
    if actions == {"commitment"}:
        return resource is None
    assert resource is not None
    http_actions = {
        "download",
        "submit_form",
        "service_health",
        "sync_repository",
        "package_refresh",
    }
    if actions & http_actions:
        if target is None or "web_server" not in (target.roles or []) or not resource.path:
            return False
    if "download" in actions and (
        not resource.file
        or resource.path is None
        or not resource.path.endswith(f"/{resource.file}")
    ):
        return False
    if "open_file" in actions and not resource.file:
        return False
    if "sync_repository" in actions and not resource.workspace:
        return False
    separate_package_repo = "package_refresh" in actions and (
        resource.dependency_system is not None or resource.dependency_path is not None
    )
    if ("sync_dependencies" in actions or separate_package_repo) and (
        dependency is None
        or "web_server" not in (dependency.roles or [])
        or not resource.dependency_path
    ):
        return False
    return "remote_diagnostic" not in actions or (
        target is not None
        and _get_os_category(target.os) == "linux"
        and "ssh" in (target.services or [])
        and resource.service in (target.services or [])
    )


def _workspace_participants(
    scenario: Scenario,
    assignment: WorkflowAssignment,
    registry: DeploymentContentRegistry,
    template: WorkflowTemplate,
) -> list[WorkflowParticipant]:
    """Bind a local project to installed Linux editor, build, and test tools."""

    step = template.steps[template.start]
    assert isinstance(step, WorkspaceLoopStep)
    audience = assignment.recipients
    if assignment.workspace is None or any((audience.users, audience.groups, audience.personas)):
        return []
    hosts = {host.hostname: host for host in scenario.environment.systems}
    assigned = {host.assigned_user: host for host in reversed(scenario.environment.systems)}
    candidates: list[WorkflowParticipant] = []
    for user in workflow_audience(scenario, assignment.authors):
        host = hosts.get(user.primary_system or "") or assigned.get(user.username)
        if host is None or host.type != "workstation":
            continue
        platform = _get_os_category(host.os)
        if platform == "windows":
            suffix = ".cs" if step.build else ".ps1"
            required = ("vscode", "dotnet" if step.build else "powershell_query")
        elif platform in {"linux", "macos"}:
            suffix = ".c" if step.build else ".py"
            required = (
                "vscode" if platform == "macos" else "vim",
                "make" if step.build else "pytest",
            )
        else:
            continue
        if not assignment.workspace.source_for(platform).endswith(suffix):
            continue
        profile = registry.user_profile_for(host.hostname, user.username, platform)
        if profile is None:
            continue
        images: list[str] = []
        for app in required:
            binding = registry.user_application_assignment_for_application(profile.profile_id, app)
            if binding is not None and (
                image := registry.application_executable_for_assignment(binding)
            ):
                images.append(image)
        if len(images) == len(required):
            editor, tool = images
            candidates.append(
                WorkflowParticipant(
                    user,
                    host,
                    editor,
                    "",
                    platform,
                    (),
                    (),
                    build_image=tool if step.build else "",
                    test_image=tool,
                )
            )
    return candidates


def workflow_shared_file(
    assignment: WorkflowAssignment, world: StorageWorldModel | None
) -> WorkflowSharedFile | None:
    """Bind the explicitly assigned file or the unique seed marked for routine handovers."""
    if assignment.shared_file is not None or not assignment.automatic or world is None:
        return assignment.shared_file
    candidates = [
        seed
        for seed in world.seed_files_by_ref.values()
        if seed.seed_ref and "background_handoff" in seed.tags
    ]
    if len(candidates) != 1:
        return None
    seed = candidates[0]
    return WorkflowSharedFile(share=seed.share, file_ref=seed.seed_ref)


def _shared_file_participants(
    scenario: Scenario,
    assignment: WorkflowAssignment,
    world: StorageWorldModel | None,
    template: WorkflowTemplate,
) -> list[WorkflowParticipant]:
    """Bind a seeded share file and distinct users with the necessary permissions."""
    binding = workflow_shared_file(assignment, world)
    if world is None or binding is None:
        return []
    share = world.shares_by_ref.get(binding.share.casefold())
    if share is None:
        return []
    file = world.seed_files_by_ref.get((share.ref.casefold(), binding.file_ref.casefold()))
    if file is None:
        return []
    hosts = {system.hostname.casefold(): system for system in scenario.environment.systems}
    server = hosts.get(share.system.casefold())
    if server is None or _get_os_category(server.os) not in {"windows", "linux"}:
        return []
    assigned = {
        system.assigned_user: system
        for system in reversed(scenario.environment.systems)
        if system.assigned_user
    }

    def resolve(user: User, *, write: bool) -> WorkflowActor | None:
        host = hosts.get((user.primary_system or "").casefold()) or assigned.get(user.username)
        if host is None or host.hostname == share.system or host.type != "workstation":
            return None
        platform = _get_os_category(host.os)
        if platform not in {"windows", "linux", "macos"}:
            return None
        mapping = None
        if platform != "windows":
            mounts = [
                row
                for row in world.applicable_mappings(
                    share.ref, username=user.username, hostname=host.hostname
                )
                if row.mount
            ]
            mapping = next((row for row in mounts if row.lifecycle == "persistent"), None)
            if mapping is None and len(mounts) == 1:
                mapping = mounts[0]
            if platform == "macos" and mapping is None:
                return None
        principal = (
            mapping.principal
            if mapping is not None and mapping.credential_mode == "fixed"
            else user.username
        )
        if principal is None:
            return None
        credential = next(
            (
                row
                for row in scenario.environment.users
                if row.username.casefold() == principal.casefold()
            ),
            None,
        )
        groups = {group.casefold() for group in credential.groups} if credential else set()
        groups.update(
            group.name.casefold()
            for group in scenario.environment.groups or []
            if principal in group.members
        )
        if share.access.permits(principal, groups, write=write):
            return WorkflowActor(
                user, host, "", "", platform, smb_mapping=mapping.id if mapping else None
            )
        return None

    needs_reader = template.hands_off()
    reviewers = (
        tuple(
            actor
            for user in workflow_audience(scenario, assignment.recipients)
            if (actor := resolve(user, write=False)) is not None
        )
        if needs_reader
        else ()
    )
    result: list[WorkflowParticipant] = []
    for user in workflow_audience(scenario, assignment.authors):
        actor = resolve(
            user, write=isinstance(template.steps[template.start], PublishSharedFileStep)
        )
        eligible = tuple(
            row
            for row in reviewers
            if row.user.username != user.username
            and _automatic_colleagues(assignment, user, row.user)
        )
        if actor is not None and (eligible or not needs_reader):
            result.append(
                WorkflowParticipant(
                    user,
                    actor.system,
                    "",
                    "",
                    actor.platform,
                    tuple(row.user for row in eligible),
                    eligible,
                    file,
                    smb_mapping=actor.smb_mapping,
                )
            )
    return result


def _workflow_collection(scenario: Scenario) -> CompiledCollectionDeployment | None:
    """Resolve collection once for the workflow evidence preflight."""
    try:
        return compile_scenario_source_deployment(scenario).deployment
    except SourceDeploymentCompilationError:
        # Source deployment validation also reports malformed collection policies.
        return None


def _version_collection_windows(
    deployment: CompiledCollectionDeployment, hostname: str
) -> tuple[CollectionWindow, ...]:
    """Get the effective collection intervals for version-bearing file evidence."""
    windows = (
        window
        for source in deployment.iter_format("ecar")
        if (
            source.identity.hostname.casefold() == hostname.casefold()
            and source.policy.enabled
            and source.policy.missingness_for("ecar") < 1
            and source.policy.capabilities.covers(
                CollectionCapability.FILE | CollectionCapability.DESTINATION_ENDPOINT
            )
        )
        for window in source.policy.windows
    )
    return tuple(windows)


def _work_windows(
    scenario: Scenario,
    user: User,
    plan: WorkflowPlan,
    start: datetime,
    end: datetime,
) -> Iterable[tuple[datetime, datetime]]:
    """Yield the actor's possible work intervals inside an evidence window."""
    commitments = authored_commitments(plan, user.username)
    while start < end:
        available, boundary = work_interval(scenario, user, start, end, commitments)
        if available:
            yield start, boundary
        start = boundary


def _collection_coverage(
    windows: Iterable[CollectionWindow], work: Iterable[tuple[datetime, datetime]]
) -> Literal["none", "partial", "full"]:
    """Compare the union of collection intervals to the possible work intervals."""
    ordered = sorted(windows, key=lambda window: (window.start is not None, window.start))
    if not ordered:
        return "none"
    overlaps = False
    complete = True
    for start, end in work:
        covered_until = start
        for window in ordered:
            window_start = max(start, window.start or start)
            window_end = min(end, window.end or end)
            if window_start >= window_end:
                continue
            overlaps = True
            if window_start > covered_until:
                complete = False
            covered_until = max(covered_until, window_end)
            if covered_until == end:
                break
        if covered_until < end:
            complete = False
    if not overlaps:
        return "none"
    return "full" if complete else "partial"


def _http_evidence_coverage(
    deployment: CompiledCollectionDeployment,
    visibility: NetworkVisibilityEngine,
    actor: WorkflowParticipant,
    work: tuple[tuple[datetime, datetime], ...],
) -> Literal["none", "partial", "full"]:
    """Find collection for the request and result on the bound cleartext HTTP path."""
    assert actor.target is not None
    sensor_sources = {
        sensor_id(sensor)
        for sensor in visibility.get_observing_sensors(actor.system.ip, actor.target.ip, 80)
    }
    possible: list[CollectionWindow] = []
    lossless: list[CollectionWindow] = []
    for fmt, hosts in (
        ("web_access", {actor.target.hostname.casefold()}),
        ("zeek_http", sensor_sources),
    ):
        for source in deployment.iter_format(fmt):
            if (
                (
                    source.identity.source_instance
                    if fmt == "zeek_http"
                    else source.identity.hostname
                )
                not in hosts
                or not source.policy.enabled
                or not source.policy.capabilities.covers(CollectionCapability.HTTP)
            ):
                continue
            missingness = source.policy.missingness_for(fmt)
            if missingness < 1:
                possible.extend(source.policy.windows)
            if missingness == 0:
                lossless.extend(source.policy.windows)
    if _collection_coverage(lossless, work) == "full":
        return "full"
    return "none" if _collection_coverage(possible, work) == "none" else "partial"


def _shared_evidence_findings(
    scenario: Scenario,
    plan: WorkflowPlan,
    path: str,
    template: WorkflowTemplate,
    required: WorkflowRequirement,
    author: User,
    readers: list[tuple[User, dict[str, datetime]]],
    lower: dict[str, datetime],
    windows: tuple[CollectionWindow, ...],
    start: datetime,
    end: datetime,
) -> Iterable[tuple[str, str, str]]:
    """Check the evidence for publication and for each required exact pickup."""
    # Allow an SMB action started on time to finish in its collection pass.
    # Pickup can be deferred by runtime contention up to its required deadline.
    start_pass_end = workflow_pass_start(
        start, min(end, ensure_utc(required.start_by))
    ) + timedelta(hours=1)
    for pickup, deadline in required.milestones.items():
        if not isinstance(template.steps.get(pickup), ReadSharedFileStep):
            continue
        pickup_end = end
        if deadline is not None and (deadline := ensure_utc(deadline)) < end:
            pickup_end = deadline + FOREGROUND_TICK
        if lower.get(pickup, end) >= pickup_end:
            continue  # The ordinary milestone check reports an infeasible pickup.
        publication_work: list[tuple[datetime, datetime]] = []
        for step, definition in template.steps.items():
            if (
                not isinstance(definition, PublishSharedFileStep)
                or definition.on_published != pickup
            ):
                continue
            publication_end = (
                min(pickup_end, start_pass_end) if step == template.start else pickup_end
            )
            publish_by = required.milestones.get(step)
            if publish_by is not None and (publish_by := ensure_utc(publish_by)) < publication_end:
                publication_end = publish_by + FOREGROUND_TICK
            publication_work.extend(
                _work_windows(scenario, author, plan, lower.get(step, end), publication_end)
            )
        pickup_work = (
            window
            for reader, estimates in readers
            for window in _work_windows(
                scenario, reader, plan, estimates.get(pickup, end), pickup_end
            )
        )
        milestone_path = f"{path}.required.milestones.{pickup}"
        for stage, work in (("publication", publication_work), ("pickup", pickup_work)):
            coverage = _collection_coverage(windows, work)
            if coverage == "none":
                yield (
                    "error",
                    milestone_path,
                    f"An exact shared-file pickup milestone needs server eCAR file collection "
                    f"during its {stage} window. The configured collection cannot observe that step.",
                )
            elif coverage == "partial":
                yield (
                    "warning",
                    milestone_path,
                    f"Server eCAR file collection only partially covers the {stage} window "
                    "for this exact shared-file pickup milestone.",
                )


def _estimate_step_finish(
    scenario: Scenario,
    user: User,
    at: datetime,
    horizon: datetime,
    commitments: list[tuple[datetime, datetime]],
    effort: float,
    transport: float = 0,
) -> datetime:
    """Consume human effort and reserve one contiguous SMTP delivery interval."""

    origin, _ = resolve_time_window(scenario.time_window)
    while at < horizon:
        available, boundary = work_interval(scenario, user, at, horizon, commitments)
        if transport:
            hour_end = workflow_pass_start(origin, at) + timedelta(hours=1)
            boundary = min(boundary, hour_end)
        else:
            hour_end = horizon
        if available:
            worked = min(effort, (boundary - at).total_seconds())
            finish = at + timedelta(seconds=worked)
            candidate = finish + timedelta(seconds=transport)
            if worked == effort and finish < boundary and candidate < min(horizon, hour_end):
                return candidate
            effort -= worked
        at = boundary
    return horizon


def _estimate_conversation_finish(
    scenario: Scenario,
    step: MailConversationStep,
    replies: int,
    actors: tuple[User, User],
    calendars: tuple[list[tuple[datetime, datetime]], list[tuple[datetime, datetime]]],
    start: datetime,
    horizon: datetime,
    transport: float,
    response_delay: float,
) -> datetime:
    """Advance delivery and receipt bounds on the alternating work calendars."""

    at = start
    for position in range(replies + 1):
        actor, calendar = actors[position % 2], calendars[position % 2]
        if position:
            at = after_working_delay(scenario, actor, at, horizon, calendar, response_delay)
            at = _estimate_step_finish(
                scenario, actor, at, horizon, calendar, ATTACHMENT_ACCESS_SECONDS
            )
        at = _estimate_step_finish(
            scenario, actor, at, horizon, calendar, step.think_seconds, transport
        )
    return at


def _milestone_times(
    scenario: Scenario,
    template: WorkflowTemplate,
    author: User,
    start: datetime,
    horizon: datetime,
    commitments: list[tuple[datetime, datetime]],
    transport: float,
    *,
    pessimistic: bool,
    reply_count: int | None = None,
    reviewer: User | None = None,
    response_delay: float = 0.0,
    reviewer_commitments: list[tuple[datetime, datetime]] | None = None,
) -> dict[str, datetime]:
    """Estimate successful outcomes over the bounded DAG."""

    initial = template.steps[template.start]
    if isinstance(initial, WorkspaceLoopStep):
        at = start
        for _ in range(initial.iterations[pessimistic]):
            at = _estimate_step_finish(
                scenario, author, at, horizon, commitments, initial.effort_seconds[pessimistic]
            )
            # Local commands must begin in one contiguous collection pass.
            for _ in range(2 if initial.build else 1):
                at = _estimate_step_finish(
                    scenario,
                    author,
                    at,
                    horizon,
                    commitments,
                    0,
                    initial.command_seconds[pessimistic],
                )
        return {template.start: at}
    if isinstance(initial, MailConversationStep):
        assert reviewer is not None
        return {
            template.start: _estimate_conversation_finish(
                scenario,
                initial,
                reply_count or initial.replies,
                (author, reviewer),
                (commitments, reviewer_commitments or []),
                start,
                horizon,
                transport,
                response_delay,
            )
        }
    completions: dict[str, datetime] = {}

    def visit(
        key: str, at: datetime, actor: User, calendar: list[tuple[datetime, datetime]]
    ) -> None:
        step = template.steps[key]
        if isinstance(step, EditDocumentStep):
            effort = step.effort_seconds[pessimistic]
            finish = _estimate_step_finish(scenario, actor, at, horizon, calendar, effort)
            success = step.on_saved
        elif isinstance(step, SendDocumentStep):
            finish = _estimate_step_finish(
                scenario, actor, at, horizon, calendar, step.think_seconds, transport
            )
            success = step.on_delivered
        elif isinstance(step, OpenDocumentStep):
            finish = _estimate_step_finish(scenario, actor, at, horizon, calendar, 0)
            success = step.on_opened
        elif isinstance(step, RoutineActivityStep):
            finish = _estimate_step_finish(
                scenario, actor, at, horizon, calendar, step.effort_seconds[pessimistic]
            )
            success = step.on_completed
        elif isinstance(step, ReadSharedFileStep) and reviewer is None:
            finish = _estimate_step_finish(scenario, actor, at, horizon, calendar, 0)
            success = step.on_read
        elif isinstance(step, PublishSharedFileStep):
            finish = _estimate_step_finish(scenario, actor, at, horizon, calendar, 0)
            success = step.on_published
        else:
            assert reviewer is not None
            actor = reviewer
            calendar = reviewer_commitments or []
            ready = after_working_delay(scenario, actor, at, horizon, calendar, response_delay)
            finish = _estimate_step_finish(
                scenario,
                actor,
                ready,
                horizon,
                calendar,
                ATTACHMENT_ACCESS_SECONDS if isinstance(step, ReceiveDocumentStep) else 0,
            )
            success = step.on_received if isinstance(step, ReceiveDocumentStep) else step.on_read
        if pessimistic:
            completions[key] = max(completions.get(key, finish), finish)
        else:
            completions[key] = min(completions.get(key, finish), finish)
        if success is not None:
            visit(success, min(horizon, finish + timedelta(microseconds=1)), actor, calendar)
        if step.on_unavailable is not None:
            unavailable = (
                finish
                if pessimistic or isinstance(step, (ReceiveDocumentStep, ReadSharedFileStep))
                else at
            )
            visit(step.on_unavailable, unavailable, actor, calendar)

    visit(template.start, start, author, commitments)
    return completions


def workflow_validation_findings(
    scenario: Scenario,
    plan: WorkflowPlan,
    registry: DeploymentContentRegistry,
) -> list[tuple[str, str, str]]:
    """Check required starts and declared story milestones against the shared model."""

    start, end = resolve_time_window(scenario.time_window)
    findings: list[tuple[str, str, str]] = []
    final_pass = workflow_pass_start(start, end - timedelta(microseconds=1))
    mailboxes = internal_mailbox_ips(scenario.environment)
    deployment = (
        _workflow_collection(scenario)
        if any(
            assignment.required and assignment.required.milestones
            for assignment in plan.assignments.values()
        )
        else None
    )
    visibility: NetworkVisibilityEngine | None = None
    storage_world: StorageWorldModel | None = None
    if any(
        template.uses_shared_file() or template.uses_server_actions()
        for template in plan.definitions.values()
    ):
        try:
            storage_world = StorageWorldModel.compile(scenario)
        except (KeyError, TypeError, ValueError):
            # The storage validator reports the invalid topology.
            pass
    actors: dict[str, User] = {}
    foreground: dict[str, list[ForegroundRequirement]] = defaultdict(list)
    triggers: dict[str, list[tuple[str, WorkflowMilestoneAnchor]]] = defaultdict(list)
    for index, entry in enumerate(scenario.workflow_follow_ons):
        anchor = entry.after_workflow
        path = f"workflow_follow_ons.{index}"
        assignment = plan.assignments.get(anchor.assignment)
        if anchor.assignment not in scenario.story_workflows or assignment is None:
            findings.append(
                (
                    "error",
                    f"{path}.after_workflow.assignment",
                    "Follow-on must reference an explicit story workflow assignment.",
                )
            )
            continue
        template = plan.definitions[assignment.template]
        if not isinstance(template.steps.get(anchor.milestone), OpenDocumentStep):
            findings.append(
                (
                    "error",
                    f"{path}.after_workflow.milestone",
                    "Follow-on must reference a document-open step.",
                )
            )
            continue
        if anchor.on_missing == "fail" and (
            assignment.required is None or anchor.milestone not in assignment.required.milestones
        ):
            findings.append(
                (
                    "error",
                    f"{path}.after_workflow.milestone",
                    "Declare the open as a required milestone or set on_missing to skip.",
                )
            )
            continue
        recipient = entry.events[0].to[0]
        aliases = (
            {group.address.lower() for group in scenario.environment.email.distribution_groups}
            if scenario.environment.email is not None
            else set()
        )
        if recipient not in mailboxes or recipient in aliases:
            findings.append(
                ("error", f"{path}.events.0.to", "Follow-on needs one internal recipient mailbox.")
            )
        triggers[anchor.assignment].append((path, anchor))
    for key, assignment in plan.assignments.items():
        path = (
            f"story_workflows.{key}"
            if key in scenario.story_workflows
            else f"baseline_activity.workflows.assignments.{key}"
        )
        required = assignment.required
        template = plan.definitions[assignment.template]
        shared = template.uses_shared_file()
        candidates = workflow_participants(
            scenario,
            assignment,
            registry,
            mailboxes,
            template=template,
            storage_world=storage_world,
        )
        if not candidates:
            if assignment.automatic:
                continue
            findings.append(
                (
                    "error" if required else "info",
                    path,
                    (
                        "No eligible publisher and reader for the configured shared file. "
                        "Bind a seeded file and grant each participant the necessary share access."
                        if shared and template.hands_off()
                        else "Bind a seeded share file and an eligible user with share access."
                        if shared
                        else "Shared file bindings require shared-file workflow steps."
                        if assignment.shared_file is not None
                        else "No eligible pair with an installed mail client and access to internal IMAPS mailboxes."
                        if template.uses_plain_mail()
                        else "Bind a local workspace and a workstation with matching installed editor and build or test tools."
                        if template.uses_workspace()
                        else "Server workflow prerequisites are unavailable. Check the declared server roles, services, peer or share, installed tools, and operator or service account."
                        if template.uses_server_actions()
                        else "Bind an eligible workstation, applications, and the action's modeled resource."
                        if template.uses_routine()
                        else "No eligible sender and reviewer with installed editor, mail client, and internal "
                        "route to an IMAPS mailbox."
                        if template.hands_off()
                        else "No eligible author with installed editor, mail client, and an internal mail route."
                    ),
                )
            )
        if required is None or not candidates:
            continue
        author = candidates[0].user
        commitments = authored_commitments(plan, author.username)
        earliest = _estimate_step_finish(
            scenario,
            author,
            max(start, ensure_utc(required.start_at)),
            min(end, ensure_utc(required.start_by) + timedelta(microseconds=1)),
            commitments,
            0,
        )
        if earliest >= end or earliest > ensure_utc(required.start_by):
            findings.append(
                (
                    "error",
                    f"{path}.required.start_by",
                    "Required start falls outside the author's available work in its start window.",
                )
            )
        elif earliest >= final_pass and candidates[0].backup_source is None:
            platform_name = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}[
                candidates[0].platform
            ]
            findings.append(
                (
                    "warning",
                    f"{path}.required.start_by",
                    "The terminal pass can only reuse an existing interactive session. "
                    f"This required start depends on an earlier {platform_name} logon.",
                )
            )
        actors[author.username] = author
        foreground[author.username].extend(
            foreground_requirements(key, path, earliest, end, required, template)
        )
        if not required.milestones and key not in triggers:
            continue
        reviewers = {row.user.username: row.user for row in candidates[0].reviewers}
        reader_estimates: list[tuple[User, dict[str, datetime]]] = []
        bounds: list[dict[str, datetime]] = []
        delay = assignment.response_delay_seconds or DEFAULT_RESPONSE_DELAY_SECONDS
        for pessimistic in (False, True):
            by_step: dict[str, datetime] = {}
            for recipient in candidates[0].recipients or (None,):
                address = recipient.email.lower() if recipient else ""
                transport = (
                    (0.0, 0.0)
                    if shared or recipient is None
                    else internal_smtp_delivery_bounds(
                        mailboxes[author.email.lower()], mailboxes[address]
                    )
                )
                reviewer = reviewers.get(recipient.username) if recipient else None
                estimated = _milestone_times(
                    scenario,
                    template,
                    author,
                    max(earliest, ensure_utc(required.start_by)) if pessimistic else earliest,
                    end,
                    commitments,
                    transport[pessimistic],
                    pessimistic=pessimistic,
                    reply_count=assignment.reply_count,
                    reviewer=reviewer,
                    response_delay=delay[pessimistic],
                    reviewer_commitments=authored_commitments(plan, reviewer.username)
                    if reviewer is not None
                    else None,
                )
                if shared and not pessimistic and reviewer is not None:
                    reader_estimates.append((reviewer, estimated))
                choose = max if pessimistic else min
                for step, when in estimated.items():
                    by_step[step] = choose(by_step.get(step, when), when)
            bounds.append(by_step)
        lower, upper = bounds
        if (
            deployment is not None
            and shared
            and assignment.shared_file is not None
            and assignment.shared_file.revision == "published"
            and any(
                isinstance(template.steps.get(step), ReadSharedFileStep)
                for step in required.milestones
            )
        ):
            assert storage_world is not None
            server = storage_world.share(assignment.shared_file.share).system
            findings.extend(
                _shared_evidence_findings(
                    scenario,
                    plan,
                    path,
                    template,
                    required,
                    author,
                    reader_estimates,
                    lower,
                    _version_collection_windows(deployment, server),
                    start,
                    end,
                )
            )
        for follow_path, anchor in triggers.get(key, []):
            first_open = lower.get(anchor.milestone, end)
            conditional = anchor.on_missing == "skip"
            if conditional and first_open >= end:
                continue
            delay = parse_duration(anchor.delay)
            earliest_follow_on = first_open + delay
            latest_follow_on = upper.get(anchor.milestone, end) + delay
            if earliest_follow_on >= end:
                findings.append(
                    (
                        "warning" if conditional else "error",
                        f"{follow_path}.after_workflow.delay",
                        "The follow-on cannot start before the scenario ends if it is triggered.",
                    )
                )
            elif latest_follow_on >= end:
                findings.append(
                    (
                        "warning",
                        f"{follow_path}.after_workflow.delay",
                        "A later open can move the follow-on beyond the scenario window.",
                    )
                )
        if len(reviewers) == 1:
            reviewer = next(iter(reviewers.values()))
            released = min(
                (
                    when
                    for step, when in lower.items()
                    if isinstance(template.steps[step], (ReceiveDocumentStep, ReadSharedFileStep))
                ),
                default=end,
            )
            if released < end:
                actors[reviewer.username] = reviewer
                foreground[reviewer.username].extend(
                    foreground_requirements(
                        key, path, released, end, required, template, after_handoff=True
                    )
                )
        for step, deadline in required.milestones.items():
            definition = template.steps.get(step)
            if isinstance(definition, RoutineActivityStep) and definition.action == "commitment":
                findings.append(
                    (
                        "error",
                        f"{path}.required.milestones.{step}",
                        "A scheduling commitment cannot establish a learner-visible meeting milestone.",
                    )
                )
                continue
            milestone_path = f"{path}.required.milestones.{step}"
            if step not in lower:
                findings.append(
                    ("error", milestone_path, "Required milestone is not a step in this workflow.")
                )
                continue
            if lower[step] >= end or (deadline is not None and lower[step] > deadline):
                findings.append(
                    (
                        "error",
                        milestone_path,
                        "Required workflow milestone cannot complete by its deadline within available work and transfer time.",
                    )
                )
                continue
            if upper[step] >= end or (deadline is not None and upper[step] > deadline):
                findings.append(
                    (
                        "warning",
                        milestone_path,
                        "Required workflow milestone is feasible but longer work, transfer, or recipient delay may miss its deadline.",
                    )
                )
            if (
                deployment is not None
                and isinstance(definition, RoutineActivityStep)
                and definition.action in {"submit_form", "service_health"}
            ):
                if visibility is None:
                    visibility = NetworkVisibilityEngine(
                        scenario.environment.network, scenario.environment.systems
                    )
                # Runtime contention can defer an otherwise feasible request up to its deadline.
                evidence_end = min(end, ensure_utc(deadline) + FOREGROUND_TICK) if deadline else end
                work = tuple(_work_windows(scenario, author, plan, lower[step], evidence_end))
                coverage = _http_evidence_coverage(deployment, visibility, candidates[0], work)
                if coverage == "none":
                    findings.append(
                        (
                            "error",
                            milestone_path,
                            "Required HTTP milestone needs web access collection on the target or "
                            "Zeek HTTP collection on its network path. The configured collection "
                            "cannot observe the request and response within its evidence window.",
                        )
                    )
                elif coverage == "partial":
                    findings.append(
                        (
                            "warning",
                            milestone_path,
                            "HTTP collection only partially covers the evidence window for this "
                            "required milestone because of collection timing or modeled loss.",
                        )
                    )
    for username, deadlines in sorted(foreground.items()):
        findings.extend(
            foreground_contention_findings(
                scenario, actors[username], authored_commitments(plan, username), deadlines
            )
        )
    return findings
