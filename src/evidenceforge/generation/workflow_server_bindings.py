"""Bind opted-in server workflows to their modeled operators and resources."""

from __future__ import annotations

from typing import TYPE_CHECKING

from evidenceforge.generation.workflow_bindings import WorkflowParticipant, workflow_audience
from evidenceforge.generation.world_model import (
    HostCapability,
    WorldModel,
    resolve_declared_service_actor,
)
from evidenceforge.models.workflows import (
    SERVER_BACKUP_ACTIONS,
    SERVER_DATABASE_ACTIONS,
    SERVER_DIRECTORY_ACTIONS,
    SERVER_MAIL_ACTIONS,
    SERVER_WEB_ACTIONS,
    RoutineActivityStep,
)

if TYPE_CHECKING:
    from evidenceforge.generation.deployment_registry import DeploymentContentRegistry
    from evidenceforge.generation.storage_world import StorageWorldModel
    from evidenceforge.models.scenario import Scenario, System, User
    from evidenceforge.models.workflows import (
        WorkflowAssignment,
        WorkflowResource,
        WorkflowTemplate,
    )


def _backup_participant(
    scenario: Scenario,
    assignment: WorkflowAssignment,
    resource: WorkflowResource,
    world: WorldModel,
    storage: StorageWorldModel | None,
    runner: System,
) -> WorkflowParticipant | None:
    if (
        storage is None
        or not resource.backup_source
        or not resource.archive_share
        or resource.service_account not in scenario.environment.service_accounts
    ):
        return None
    source = storage.shares_by_ref.get(resource.backup_source.share.casefold())
    archive = storage.shares_by_ref.get(resource.archive_share.casefold())
    if (
        source is None
        or archive is None
        or len({runner.hostname.casefold(), source.system.casefold(), archive.system.casefold()})
        != 3
    ):
        return None
    source_host, archive_host = world.hosts[source.system], world.hosts[archive.system]
    runner_host = world.hosts[runner.hostname]
    if (
        not runner_host.is_server
        or runner_host.os_category not in {"windows", "linux"}
        or not runner_host.supports(HostCapability.SMB_CLIENT)
        or (runner_host.os_category == "linux" and "smbclient" not in runner_host.services)
        or not source_host.is_server
        or "file_server" not in source_host.canonical_roles
        or not archive_host.is_server
        or not source_host.supports(HostCapability.SMB_SERVER)
        or not archive_host.supports(HostCapability.SMB_SERVER)
    ):
        return None
    assert resource.service_account is not None
    user = resolve_declared_service_actor(
        resource.service_account, scenario.environment.service_accounts
    )
    assert user is not None
    groups = world.effective_user_groups(user)
    audience = assignment.authors
    if (
        audience.personas
        or (audience.users and user.username not in audience.users)
        or (
            audience.groups
            and not groups.intersection(group.casefold() for group in audience.groups)
        )
        or not source.access.permits(user.username, groups, write=False)
        or not archive.access.permits(user.username, groups, write=True)
        or not archive.access.permits(user.username, groups, write=False)
    ):
        return None
    seed = storage.seed_files_by_ref.get(
        (source.ref.casefold(), resource.backup_source.file_ref.casefold())
    )
    if seed is None:
        return None
    return WorkflowParticipant(
        user,
        runner,
        "",
        "",
        runner_host.os_category,
        (),
        (),
        backup_source=seed,
    )


def _application_image(
    registry: DeploymentContentRegistry, user: User, system: System, platform: str, *ids: str
) -> str:
    profile = registry.user_profile_for(system.hostname, user.username, platform)
    if profile is None:
        return ""
    for app_id in ids:
        assignment = registry.user_application_assignment_for_application(
            profile.profile_id, app_id
        )
        if assignment and (image := registry.application_executable_for_assignment(assignment)):
            return image
    return ""


def server_workflow_participants(
    scenario: Scenario,
    assignment: WorkflowAssignment,
    registry: DeploymentContentRegistry,
    mailboxes: dict[str, str],
    template: WorkflowTemplate,
    storage_world: StorageWorldModel | None,
    world_model: WorldModel | None,
) -> list[WorkflowParticipant]:
    """Resolve the bound server service, eligible operator, and required peer or share."""
    resource = assignment.resource
    if resource is None or resource.system is None:
        return []
    world = world_model or WorldModel(scenario, scenario.environment.domain or "corp.local")
    hosts = {host.system.hostname.casefold(): host for host in world.hosts.values()}
    target = hosts.get(resource.system.casefold())
    if target is None or not target.is_server:
        return []
    actions = {
        step.action for step in template.steps.values() if isinstance(step, RoutineActivityStep)
    }
    if actions <= SERVER_BACKUP_ACTIONS:
        participant = _backup_participant(
            scenario, assignment, resource, world, storage_world, target.system
        )
        return [participant] if participant else []

    peer = hosts.get((resource.peer_system or "").casefold())
    target_services = {service.casefold() for service in target.services}
    database = bool(actions & SERVER_DATABASE_ACTIONS)
    directory = bool(actions & SERVER_DIRECTORY_ACTIONS)
    mail = bool(actions & SERVER_MAIL_ACTIONS)
    web = bool(actions & SERVER_WEB_ACTIONS)
    if sum((database, directory, mail, web)) != 1:
        return []
    if database or directory:
        if peer is None or peer == target or not peer.is_server:
            return []
        peer_services = {service.casefold() for service in peer.services}
        if database:
            if (
                "database" not in target.canonical_roles
                or "database" not in peer.canonical_roles
                or resource.service != "postgresql"
                or not {"postgres", "postgresql"}.intersection(target_services)
                or not {"postgres", "postgresql"}.intersection(peer_services)
            ):
                return []
        elif (
            target.system.type != "domain_controller"
            or peer.system.type != "domain_controller"
            or target.os_category != "windows"
            or peer.os_category != "windows"
            or not {"rpc", "drsuapi"}.intersection(target_services)
            or not {"rpc", "drsuapi"}.intersection(peer_services)
            or resource.rpc_port is None
        ):
            return []
    elif target.os_category != "linux" or not {"ssh", "sshd", "openssh-server"}.intersection(
        target_services
    ):
        return []

    probe = (resource.probe_recipient or "").casefold()
    if mail and (
        "mail_server" not in target.canonical_roles
        or not {"postfix", "smtp"}.issubset(target_services)
        or scenario.environment.email is None
        or not any(
            server.system == target.system.hostname and server.platform == "generic_smtp"
            for server in scenario.environment.email.mail_servers
        )
        or not any(
            user.email.casefold() == probe and user.enabled for user in scenario.environment.users
        )
        or probe not in mailboxes
        or any(
            group.address.casefold() == probe
            for group in scenario.environment.email.distribution_groups
        )
    ):
        return []
    if web and (
        "web_server" not in target.canonical_roles
        or "systemd" not in target_services
        or not resource.path
        or resource.service not in target_services
        or resource.service in {"ssh", "sshd", "http", "https"}
        or ("http" not in target_services and target_services & {"https", "ssl", "tls"})
    ):
        return []

    assigned = {host.system.assigned_user: host for host in reversed(tuple(hosts.values()))}
    participants: list[WorkflowParticipant] = []
    for user in workflow_audience(scenario, assignment.authors):
        origin = hosts.get((user.primary_system or "").casefold()) or assigned.get(user.username)
        if origin is None or origin.system.type != "workstation":
            continue
        platform = origin.os_category
        groups = world.effective_user_groups(user)
        image = ""
        mail_client = ""
        if database:
            if user.persona != "sysadmin" and not groups & {"database administrators", "dba"}:
                continue
            image = _application_image(registry, user, origin.system, platform, "psql")
        elif directory:
            if platform != "windows" or not groups & {
                "domain admins",
                "enterprise admins",
                "directory replication operators",
            }:
                continue
            image = _application_image(registry, user, origin.system, platform, "repadmin_rsat")
        elif not world.can_user_ssh_admin(user, target.system):
            continue
        elif web:
            image = _application_image(
                registry, user, origin.system, platform, "curl", "firefox", "chrome", "edge"
            )
        else:
            if (
                user.email.casefold() == probe
                or mailboxes.get(user.email.casefold()) != target.system.ip
            ):
                continue
            mail_client = _application_image(
                registry,
                user,
                origin.system,
                platform,
                "thunderbird" if platform == "linux" else "outlook",
            )
        if not image and not mail_client:
            continue
        participants.append(
            WorkflowParticipant(
                user,
                origin.system,
                "",
                mail_client,
                platform,
                (),
                (),
                network_image=image,
                target=target.system,
                dependency_host=peer.system if peer is not None else None,
            )
        )
    return participants
