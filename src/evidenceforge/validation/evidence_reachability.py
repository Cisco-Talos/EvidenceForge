# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Source-instance-aware evidence reachability analysis for resolved scenarios."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from evidenceforge.events.collection_policy import CollectionCapability
from evidenceforge.events.evidence_projection import required_capabilities
from evidenceforge.events.evidence_requirements import (
    AUTHORED_EVENT_EVIDENCE_CONTRACTS,
    AUTHORED_SMB_EVIDENCE,
    MACOS_HISTORY_SPILLAGE_EVIDENCE,
    MACOS_LAUNCH_ITEM_EVIDENCE_CONTRACTS,
    MACOS_POLICY_REFUSAL_EVIDENCE,
    BehaviorEvidenceContract,
    EvidenceProjectionAlternative,
    EvidenceSourceScope,
)
from evidenceforge.events.source_catalog import DEFAULT_SOURCE_CATALOG, SourceOwnerKind
from evidenceforge.generation.collection_deployment import (
    CompiledCollectionDeployment,
    SourceInstanceDeployment,
)
from evidenceforge.generation.macos_logging import workspace_request_profile_available
from evidenceforge.generation.network_visibility import NetworkVisibilityEngine
from evidenceforge.generation.source_deployment_compiler import (
    SourceDeploymentCompilationError,
    SourceObservationOverrideError,
    compile_scenario_source_deployment,
    exact_source_instance_id,
)
from evidenceforge.generation.storage_world import CompiledStorageShare, StorageWorldModel
from evidenceforge.models import Scenario
from evidenceforge.models.scenario import (
    SmbActivityEventSpec,
    SmbClientLocation,
    SmbShareLocation,
    System,
)
from evidenceforge.utils.platforms import platform_for_os
from evidenceforge.utils.time import resolve_time_window


@dataclass(frozen=True, slots=True)
class EvidenceReachabilityFinding:
    """One behavior visibility finding or informational host coverage note."""

    behavior_id: str
    severity: str
    field_path: str
    message: str
    suggestion: str


@dataclass(frozen=True, slots=True)
class _BehaviorActivation:
    contract: BehaviorEvidenceContract
    field_path: str
    participant_hosts: frozenset[str]
    detail: str
    eligible_sources: frozenset[tuple[str, str, CollectionCapability]] | None = None


def _source_window_overlaps_scenario(source: SourceInstanceDeployment, scenario: Scenario) -> bool:
    start, end = resolve_time_window(scenario.time_window)
    return any(
        (window.end is None or start < window.end) and (window.start is None or window.start < end)
        for window in source.policy.windows
    )


def _source_can_observe(
    source: SourceInstanceDeployment, source_format: str, scenario: Scenario
) -> bool:
    return (
        source.policy.enabled
        and source.policy.missingness_for(source_format) < 1.0
        and _source_window_overlaps_scenario(source, scenario)
    )


def _source_in_scope(
    source: SourceInstanceDeployment,
    *,
    source_format: str,
    activation: _BehaviorActivation,
) -> bool:
    scope = activation.contract.source_scope
    if scope is EvidenceSourceScope.ANY:
        return True
    descriptor = DEFAULT_SOURCE_CATALOG.descriptor(source_format)
    hostname = source.identity.hostname.casefold()
    if scope is EvidenceSourceScope.TARGET_HOST:
        return descriptor.owner is SourceOwnerKind.HOST and hostname in activation.participant_hosts
    return descriptor.owner is SourceOwnerKind.SENSOR or hostname in activation.participant_hosts


def _alternative_is_reachable(
    alternative: EvidenceProjectionAlternative,
    *,
    activation: _BehaviorActivation,
    deployment: CompiledCollectionDeployment,
    scenario: Scenario,
) -> bool:
    for source_format in sorted(alternative.formats):
        descriptor = DEFAULT_SOURCE_CATALOG.descriptor(source_format)
        if not descriptor.capabilities.covers(alternative.capabilities):
            continue
        for source in deployment.iter_format(source_format):
            if not _source_can_observe(source, source_format, scenario):
                continue
            if not source.policy.capabilities.covers(alternative.capabilities):
                continue
            if _source_in_scope(
                source,
                source_format=source_format,
                activation=activation,
            ):
                return True
    return False


def _activation_is_reachable(
    activation: _BehaviorActivation,
    *,
    deployment: CompiledCollectionDeployment,
    scenario: Scenario,
) -> bool:
    if activation.eligible_sources is not None:
        return any(
            (source := deployment.source_by_instance(source_id)) is not None
            and fmt in source.formats
            and source.policy.capabilities.covers(capabilities)
            and _source_can_observe(source, fmt, scenario)
            for fmt, source_id, capabilities in activation.eligible_sources
        )
    return any(
        _alternative_is_reachable(
            alternative,
            activation=activation,
            deployment=deployment,
            scenario=scenario,
        )
        for alternative in activation.contract.alternatives
    )


def _authored_event_activations(scenario: Scenario) -> tuple[_BehaviorActivation, ...]:
    grouped: dict[tuple[str, str], list[tuple[str, str]]] = {}
    known_hosts = {system.hostname.casefold(): system for system in scenario.environment.systems}
    for section_name, events in (
        ("storyline", scenario.storyline or ()),
        ("red_herrings", scenario.red_herrings or ()),
    ):
        for event_index, event in enumerate(events):
            hostname = event.system.casefold()
            if hostname not in known_hosts:
                continue
            for spec_index, spec in enumerate(event.events):
                if spec.type == "process" and getattr(spec, "outcome", "success") != "success":
                    if spec.outcome != "policy_refused":
                        continue  # Other no-new-execution outcomes have no native source.
                contract = (
                    MACOS_LAUNCH_ITEM_EVIDENCE_CONTRACTS.get(spec.operation)
                    if spec.type == "macos_launch_item"
                    else AUTHORED_EVENT_EVIDENCE_CONTRACTS.get(spec.type)
                )
                if spec.type == "process" and spec.outcome == "policy_refused":
                    contract = MACOS_POLICY_REFUSAL_EVIDENCE
                if (
                    spec.type == "spillage"
                    and spec.surface == "shell_history"
                    and platform_for_os(known_hosts[hostname].os) == "macos"
                ):
                    contract = MACOS_HISTORY_SPILLAGE_EVIDENCE
                if contract is None:
                    continue
                field_path = f"{section_name}.{event_index}.events.{spec_index}"
                grouped.setdefault(
                    (contract.behavior_id, hostname),
                    [],
                ).append((field_path, event.id))

    activations: list[_BehaviorActivation] = []
    contracts_by_id = {
        contract.behavior_id: contract
        for contract in (
            *AUTHORED_EVENT_EVIDENCE_CONTRACTS.values(),
            *MACOS_LAUNCH_ITEM_EVIDENCE_CONTRACTS.values(),
            MACOS_HISTORY_SPILLAGE_EVIDENCE,
            MACOS_POLICY_REFUSAL_EVIDENCE,
        )
    }
    for (behavior_id, hostname), occurrences in sorted(grouped.items()):
        contract = contracts_by_id[behavior_id]
        event_ids = tuple(dict.fromkeys(event_id for _path, event_id in occurrences))
        shown_ids = ", ".join(repr(event_id) for event_id in event_ids[:3])
        if len(event_ids) > 3:
            shown_ids += f", and {len(event_ids) - 3} more"
        activations.append(
            _BehaviorActivation(
                contract=contract,
                field_path=occurrences[0][0],
                participant_hosts=frozenset({hostname}),
                detail=f"target host {hostname!r} in event(s) {shown_ids}",
            )
        )
    return tuple(activations)


def _smb_projection_routes(
    spec: SmbActivityEventSpec,
    share: CompiledStorageShare,
    client: System,
    server: System,
    visibility: NetworkVisibilityEngine,
    mounted_client: bool,
) -> Iterable[tuple[str, str, str, str]]:
    """Yield possible (format, owner, occurrence kind, role) routes for this share."""
    if spec.client is None:
        yield "ecar", client.hostname, "connection", "source_endpoint"
    yield "ecar", server.hostname, "connection", "destination_endpoint"
    native = "windows_event_security" if platform_for_os(server.os) == "windows" else "syslog"
    for fmt in ("ecar", native):
        yield fmt, server.hostname, "logon", "host"
    if native == "syslog" or share.audit != "minimal":
        yield native, server.hostname, "smb_tree_connect", "host"
    if spec.outcome in {"auto", "success"}:
        kind = "smb_directory_enumeration" if spec.operation == "browse" else "smb_file_read"
        if spec.operation != "browse":
            yield "ecar", server.hostname, kind, "destination_endpoint"
        local_copy = isinstance(spec.source, SmbClientLocation) or isinstance(
            spec.destination, SmbClientLocation
        )
        if spec.client is None and (mounted_client or local_copy):
            yield "ecar", client.hostname, kind, "source_endpoint"
    for sensor in visibility.get_observing_sensors(
        spec.client.ip if spec.client else client.ip, server.ip, 445
    ):
        yield "zeek_conn", sensor.name, "connection", "sensor"
        yield "zeek_smb_mapping", sensor.name, "smb_tree_connect", "sensor"
        if (
            share.encryption != "required"
            and spec.outcome in {"auto", "success"}
            and spec.operation != "browse"
        ):
            yield "zeek_smb_files", sensor.name, "smb_file_open", "sensor"
            if spec.operation != "delete":
                yield "zeek_files", sensor.name, "smb_file_read", "sensor"


def _required_smb_activations(scenario: Scenario) -> Iterable[_BehaviorActivation]:
    required = [
        (f"{section}.{index}.events.{offset}.require_evidence", step, spec)
        for section, steps in (
            ("storyline", scenario.storyline),
            ("red_herrings", scenario.red_herrings),
        )
        for index, step in enumerate(steps or ())
        for offset, spec in enumerate(step.events)
        if spec.type == "smb_activity" and spec.require_evidence
    ]
    if not required:
        return
    try:
        storage = StorageWorldModel.compile(scenario)
    except (KeyError, TypeError, ValueError):
        return  # Storage validation reports malformed shares.
    systems = {system.hostname.casefold(): system for system in scenario.environment.systems}
    visibility = NetworkVisibilityEngine(scenario.environment.network, scenario.environment.systems)
    for path, step, spec in required:
        client = systems.get(step.system.casefold())
        if client is None:
            continue
        eligible: set[tuple[str, str, CollectionCapability]] = set()
        for location in (spec.target, spec.source, spec.destination):
            if not isinstance(location, SmbShareLocation):
                continue
            share = storage.shares_by_ref.get(location.share.casefold())
            if share is None:
                continue
            server = systems[share.system.casefold()]
            mounted_client = (
                platform_for_os(client.os) in {"linux", "macos"}
                and spec.client_access in {"auto", "cifs_mount"}
                and spec.path_style in {"auto", "mounted"}
                and any(
                    mapping.mount
                    and (spec.mapping is None or mapping.id.casefold() == spec.mapping.casefold())
                    for mapping in storage.applicable_mappings(
                        share.ref, username=step.actor, hostname=client.hostname
                    )
                )
            )
            for fmt, owner, kind, role in _smb_projection_routes(
                spec, share, client, server, visibility, mounted_client
            ):
                family = DEFAULT_SOURCE_CATALOG.descriptor(fmt).family
                source_id = exact_source_instance_id(family, owner)
                eligible.add((fmt, source_id, required_capabilities(fmt, kind, {}, role)))
        yield _BehaviorActivation(
            contract=AUTHORED_SMB_EVIDENCE,
            field_path=path,
            participant_hosts=frozenset(),
            detail=f"SMB {spec.operation} in event {step.id!r}",
            eligible_sources=frozenset(eligible),
        )


def _observable_source_formats(
    deployment: CompiledCollectionDeployment,
    scenario: Scenario,
) -> tuple[str, ...]:
    """Return formats with at least one source that can observe part of the scenario."""

    return tuple(
        sorted(
            {
                source_format
                for source in deployment
                for source_format in source.formats
                if _source_can_observe(source, source_format, scenario)
            }
        )
    )


def analyze_host_endpoint_coverage(scenario: Scenario) -> tuple[EvidenceReachabilityFinding, ...]:
    """Describe hosts without any potentially observable endpoint collection.

    A limited source counts as endpoint collection, without implying it can
    express every behavior. Action-specific reachability checks own that decision.
    Application access logs and network sensors do not stand in for an endpoint
    source, even when they observe traffic involving the same host.
    """
    try:
        deployment = compile_scenario_source_deployment(scenario).deployment
    except SourceDeploymentCompilationError:
        # Malformed selections/policies have their own validation findings.
        return ()

    endpoint_markers = (
        CollectionCapability.PROCESS
        | CollectionCapability.SESSION
        | CollectionCapability.SOURCE_ENDPOINT
        | CollectionCapability.DESTINATION_ENDPOINT
    )
    identity_capabilities = (
        CollectionCapability.COHERENT_ACTOR
        | CollectionCapability.SOURCE_ENDPOINT
        | CollectionCapability.DESTINATION_ENDPOINT
    )
    covered_hosts: set[str] = set()
    systems = {system.hostname.casefold(): system for system in scenario.environment.systems}
    for source in deployment:
        for source_format in source.formats:
            descriptor = DEFAULT_SOURCE_CATALOG.descriptor(source_format)
            if source_format == "macos_unified_log":
                system = systems[source.identity.hostname.casefold()]
                if system.type != "workstation" or not workspace_request_profile_available(
                    system.os
                ):
                    continue
            activity_capabilities = (
                source.policy.capabilities & descriptor.capabilities & ~identity_capabilities
            )
            if (
                descriptor.owner is SourceOwnerKind.HOST
                and descriptor.capabilities & endpoint_markers
                and activity_capabilities
                and _source_can_observe(source, source_format, scenario)
            ):
                covered_hosts.add(source.identity.hostname.casefold())

    return tuple(
        EvidenceReachabilityFinding(
            behavior_id="host_endpoint_coverage",
            severity="info",
            field_path=f"environment.systems.{index}",
            message=(
                f"System '{system.hostname}' ({platform_for_os(system.os)}) has no observable "
                "host endpoint source in the effective collection deployment. "
                "Network or application sources may still provide evidence."
            ),
            suggestion=(
                "Keep this selection for a network/application-only exercise, or enable an "
                "applicable endpoint source on this host if endpoint visibility is intended."
            ),
        )
        for index, system in enumerate(scenario.environment.systems)
        if platform_for_os(system.os) != "unknown"
        and system.hostname.casefold() not in covered_hosts
    )


def analyze_evidence_reachability(
    scenario: Scenario,
    *,
    emitter_formats: Iterable[str] | None = None,
) -> tuple[EvidenceReachabilityFinding, ...]:
    """Return configured behaviors that no effective source can ever express."""

    try:
        compilation = compile_scenario_source_deployment(
            scenario,
            emitter_formats=emitter_formats,
        )
    except SourceObservationOverrideError as error:
        return (
            EvidenceReachabilityFinding(
                behavior_id="source_observation_override",
                severity="error",
                field_path="environment.observation_overrides",
                message=str(error),
                suggestion=(
                    "Check the exact source identity, host platform and roles, selected formats, "
                    "and override policy in the scenario or contributing pack."
                ),
            ),
        )
    except SourceDeploymentCompilationError:
        # Existing format, sensor, profile, and observation validation owns malformed
        # deployments. Reachability only reasons about a successfully compiled deployment.
        return ()

    activations = list(_authored_event_activations(scenario))
    activations.extend(_required_smb_activations(scenario))

    observable_formats = _observable_source_formats(compilation.deployment, scenario)
    observable_text = ", ".join(observable_formats) if observable_formats else "none"
    findings: list[EvidenceReachabilityFinding] = []
    from evidenceforge.validation.typed_visibility import analyze_typed_fact_visibility

    findings.extend(analyze_typed_fact_visibility(scenario, compilation.deployment))
    for activation in activations:
        if _activation_is_reachable(
            activation,
            deployment=compilation.deployment,
            scenario=scenario,
        ):
            continue
        contract = activation.contract
        findings.append(
            EvidenceReachabilityFinding(
                behavior_id=contract.behavior_id,
                severity=contract.unreachable_severity.value,
                field_path=activation.field_path,
                message=(
                    f"Configured {contract.label} has no possible evidence projection for "
                    f"{activation.detail}. Potentially observable source formats: "
                    f"{observable_text}."
                ),
                suggestion=contract.suggestion,
            )
        )
    return tuple(
        sorted(
            findings,
            key=lambda finding: (
                finding.severity != "error",
                finding.field_path,
                finding.behavior_id,
            ),
        )
    )


__all__ = [
    "EvidenceReachabilityFinding",
    "analyze_evidence_reachability",
    "analyze_host_endpoint_coverage",
]
