"""Project resolved environment facts into the Studio network diagram."""

from __future__ import annotations

import base64
import binascii
import ipaddress
from collections import Counter
from collections.abc import Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from evidenceforge.events.source_catalog import DEFAULT_SOURCE_CATALOG, SourceCatalogError
from evidenceforge.generation.network_visibility import NetworkVisibilityEngine
from evidenceforge.models.routing import LinkTap, RoutingTopology
from evidenceforge.models.scenario import (
    FirewallRule,
    NatRule,
    NetworkConfig,
    NetworkSegment,
    NetworkSensor,
    System,
)
from evidenceforge.source_families import FORMAT_FAMILIES
from evidenceforge.utils.platforms import platform_for_os

type DeviceKind = Literal["network", "ids", "firewall"]
type EvidenceDepth = Literal["protocol", "connection", "alert", "firewall", "other"]

# Display names for sensor source families in Studio. Unknown families keep their catalog name.
_FAMILY_LABELS = {"zeek": "Zeek", "ids": "Snort", "asa": "Cisco ASA"}
# Zeek logs that describe connections or sensor health rather than application protocols.
_ZEEK_CONNECTION_LOGS = frozenset(
    {"zeek_conn", "zeek_weird", "zeek_packet_filter", "zeek_reporter"}
)


class TopologySegment(BaseModel):
    """A configured segment with the address range and modeled exposure."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    cidr: str
    exposure: Literal["internal", "external", "both"]
    description: str
    parent_id: str | None = Field(
        default=None, description="The smallest other segment whose range contains this one."
    )


class TopologyHost(BaseModel):
    """One host and every segment that contains its configured address."""

    model_config = ConfigDict(extra="forbid")

    id: str
    hostname: str
    ip: str
    os: str
    os_family: str
    segment_ids: list[str]
    primary_users: list[str] = Field(default_factory=list)
    roles: list[str] = Field(default_factory=list)
    type: str = Field(default="", description="Declared system type, used when roles are absent.")
    primary_segment_id: str | None = Field(
        default=None, description="The most specific containing segment (longest prefix)."
    )
    public_address: str | None = Field(
        default=None, description="A static NAT address or globally routable host address."
    )
    public_address_source: Literal["static_nat", "public_ip"] | None = None


class SensorEvidence(BaseModel):
    """Logs one sensor writes for one source family, and how much traffic detail they carry."""

    model_config = ConfigDict(extra="forbid")

    family: str
    label: str
    depth: EvidenceDepth
    formats: list[str]


class TopologyNatRule(BaseModel):
    """One firewall address translation."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["dynamic_pat", "static"]
    src: list[str] = Field(default_factory=list)
    mapped_ip: str
    real_ip: str = ""


class TopologyPolicyRule(BaseModel):
    """One ordered firewall rule."""

    model_config = ConfigDict(extra="forbid")

    src: str
    dst: str
    ports: list[str] = Field(default_factory=list)
    action: Literal["permit", "deny"]


class TopologyAssociation(BaseModel):
    """A monitored segment, an explicit firewall interface mapping, or both."""

    model_config = ConfigDict(extra="forbid")

    segment_id: str
    monitored: bool
    interface_name: str | None


class TopologyDevice(BaseModel):
    """One configured observation or control point and its segment associations."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    hostname: str
    kind: DeviceKind
    placement: Literal["span", "tap"]
    direction: Literal["inbound", "outbound", "bidirectional"]
    log_formats: list[str]
    description: str
    default_interface: str | None
    associations: list[TopologyAssociation]
    evidence: list[SensorEvidence] = Field(default_factory=list)
    nat_rules: list[TopologyNatRule] = Field(default_factory=list)
    policy: list[TopologyPolicyRule] = Field(default_factory=list)
    default_action: Literal["permit", "deny"] | None = None


class TopologyFinding(BaseModel):
    """An unresolved or ambiguous declaration in the diagram's source."""

    model_config = ConfigDict(extra="forbid")

    entity_id: str
    message: str


class TopologyGraph(BaseModel):
    """Logical relationships from one environment snapshot, independent of layout."""

    model_config = ConfigDict(extra="forbid")

    segments: list[TopologySegment]
    hosts: list[TopologyHost]
    devices: list[TopologyDevice]
    findings: list[TopologyFinding]


class NetworkChatContext(BaseModel):
    """The topology and optional viewport captured when a user opens Author from Network."""

    model_config = ConfigDict(extra="forbid")
    revision: str = Field(min_length=1, max_length=128)
    topology: TopologyGraph
    selected_id: str | None = Field(default=None, max_length=512)
    selection_label: str | None = Field(default=None, max_length=512)
    visible_layers: list[Literal["sensors", "firewalls", "hosts"]] = Field(default_factory=list)
    expanded_subnet_ids: list[str] = Field(default_factory=list)
    sensor_key: dict[str, str] = Field(default_factory=dict)
    image: str | None = Field(default=None, max_length=3_000_000)

    @field_validator("image")
    @classmethod
    def validate_png(cls, value: str | None) -> str | None:
        if value is None:
            return None
        prefix = "data:image/png;base64,"
        try:
            image = base64.b64decode(value.removeprefix(prefix), validate=True)
        except (ValueError, binascii.Error) as error:
            raise ValueError("The network view must be a PNG image") from error
        if (
            not value.startswith(prefix)
            or len(image) < 24
            or not image.startswith(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
        ):
            raise ValueError("The network view must be a PNG image")
        width = int.from_bytes(image[16:20], "big")
        height = int.from_bytes(image[20:24], "big")
        if not (0 < width <= 1400 and 0 < height <= 1400):
            raise ValueError("The network view must fit within 1400 by 1400 pixels")
        return value


class CoverageHop(BaseModel):
    """One link a flow crosses, entered from a forwarding device or the source."""

    model_config = ConfigDict(extra="forbid")

    link: str
    forwarder: str | None = None


class CoveragePath(BaseModel):
    """The sensors that observe a flow from one subnet (or the Internet) to another."""

    model_config = ConfigDict(extra="forbid")

    source: str
    destination: str
    sensors: list[str] = Field(default_factory=list, description="Observing device IDs.")
    delivered: bool | None = Field(default=None, description="Routed only: whether it arrives.")
    reason: str = ""
    hops: list[CoverageHop] = Field(default_factory=list)


class TopologyCoverage(BaseModel):
    """Which sensors see traffic between every pair of subnets and the Internet.

    Computed by the generation engine's visibility rules, from one representative address per
    subnet. A source equal to its destination means traffic within that subnet.
    """

    model_config = ConfigDict(extra="forbid")

    endpoints: dict[str, str] = Field(default_factory=dict, description="Representative addresses.")
    paths: list[CoveragePath] = Field(default_factory=list)


INTERNET_ENDPOINT = "internet"
# Documentation addresses stand in for the Internet. They are used only if no segment holds them.
_INTERNET_CANDIDATES = ("198.51.100.200", "203.0.113.200", "2001:db8:ffff::200")


class RoutedTopologyGraph(TopologyGraph):
    """Topology with optional authored routing and physical TAP attachments."""

    routing: RoutingTopology | None = None
    link_taps: dict[str, LinkTap] = Field(default_factory=dict)
    public_cidrs: list[str] = Field(default_factory=list)
    coverage: TopologyCoverage | None = None


class RoutedNetworkChatContext(NetworkChatContext):
    """Capture physical topology and the visibility of the firewall policy overlay."""

    topology: RoutedTopologyGraph
    firewall_scopes_visible: bool | None = None


class PackTopology(BaseModel):
    """An exact organization pack fragment and its captured identity."""

    model_config = ConfigDict(extra="forbid")

    reference: str
    source_sha256: str
    digest: str
    topology: RoutedTopologyGraph


class _SensorDeclaration(BaseModel):
    # These fields have already been validated by the resolver. Parsing the projection
    # does not need the effective catalogs or named capture profile.
    type: DeviceKind
    name: str
    hostname: str = ""
    monitoring_segments: list[str] = Field(default_factory=list)
    link_tap: LinkTap | None = None
    placement: Literal["span", "tap"] = "span"
    direction: Literal["inbound", "outbound", "bidirectional"] = "bidirectional"
    log_formats: list[str] = Field(default_factory=lambda: ["zeek"])
    interfaces: dict[str, str] = Field(default_factory=dict)
    description: str = ""
    nat_rules: list[NatRule] = Field(default_factory=list)
    policy: list[FirewallRule] = Field(default_factory=list)
    default_action: Literal["permit", "deny"] = "deny"


class _NetworkDeclaration(BaseModel):
    routing: RoutingTopology | None = None
    segments: list[NetworkSegment]
    sensors: list[_SensorDeclaration] = Field(default_factory=list)
    public_cidrs: list[str] = Field(default_factory=list)


class _UserPlacement(BaseModel):
    username: str
    primary_system: str | None = None


class _EnvironmentDeclaration(BaseModel):
    systems: list[System] = Field(default_factory=list)
    users: list[_UserPlacement] = Field(default_factory=list)
    network: _NetworkDeclaration | None = None


def sensor_evidence(log_formats: list[str]) -> list[SensorEvidence]:
    """Describe the logs a sensor writes, one entry per source family.

    Format groups expand through the canonical source catalog. Unknown names are kept as their
    own family so a custom or misspelled format remains visible in the diagram.
    """
    by_family: dict[str, set[str]] = {}
    for selection in log_formats:
        try:
            expanded: tuple[str, ...] = DEFAULT_SOURCE_CATALOG.expand((selection,))
        except SourceCatalogError:
            expanded = (selection,)
        for name in expanded:
            by_family.setdefault(FORMAT_FAMILIES.get(name, name), set()).add(name)
    evidence: list[SensorEvidence] = []
    for family in sorted(by_family):
        formats = sorted(by_family[family])
        label = _FAMILY_LABELS.get(family, family)
        depth: EvidenceDepth
        if family == "zeek":
            # The label names the tool; `formats` says which Zeek logs this sensor writes.
            depth = "connection" if set(formats) <= _ZEEK_CONNECTION_LOGS else "protocol"
        elif family == "ids":
            depth = "alert"
        elif family == "asa":
            depth = "firewall"
        else:
            depth = "other"
        evidence.append(SensorEvidence(family=family, label=label, depth=depth, formats=formats))
    return evidence


def _segment_parents(segments: list[TopologySegment]) -> dict[str, str]:
    """Map each segment to the smallest other segment whose range strictly contains it."""
    networks: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    for segment in segments:
        try:
            networks.append((segment.id, ipaddress.ip_network(segment.cidr, strict=False)))
        except ValueError:
            continue
    parents: dict[str, str] = {}
    for child_id, child in networks:
        containing = [
            (parent.prefixlen, parent_id)
            for parent_id, parent in networks
            if parent_id != child_id
            and parent.version == child.version
            and parent.prefixlen < child.prefixlen
            and child.subnet_of(parent)  # type: ignore[arg-type]
        ]
        if containing:
            parents[child_id] = max(containing)[1]
    return parents


def _primary_segment(ip: str, segment_ids: list[str], cidrs: dict[str, str]) -> str | None:
    """Choose the most specific segment, as longest-prefix routing does."""
    best: tuple[int, str] | None = None
    for segment_id in segment_ids:
        try:
            prefix = ipaddress.ip_network(cidrs[segment_id], strict=False).prefixlen
        except (KeyError, ValueError):
            continue
        if best is None or prefix > best[0] or (prefix == best[0] and segment_id < best[1]):
            best = (prefix, segment_id)
    return best[1] if best else None


def _representative(network: ipaddress.IPv4Network | ipaddress.IPv6Network, offset: int) -> str:
    """An address inside a range, near its start, that is not the network address."""
    size = network.num_addresses
    if size <= 2:
        return str(network.network_address + (size - 1))
    return str(network.network_address + max(1, min(offset, size - 2)))


type _DeviceKey = tuple[Literal["sensor", "firewall"], str]


def _device_key(sensor: _SensorDeclaration | NetworkSensor) -> _DeviceKey:
    # Firewalls represent forwarding appliances. Each capture declaration on a shared
    # appliance has its own placement and evidence, even for two TAPs using the same tool.
    if sensor.type == "firewall":
        return ("firewall", sensor.hostname or sensor.name)
    return ("sensor", sensor.name)


def _device_ids(
    sensors: Sequence[_SensorDeclaration | NetworkSensor], findings: list[TopologyFinding]
) -> dict[_DeviceKey, str]:
    """Assign IDs only to unambiguous devices, shared by placements and coverage paths."""
    device_ids: dict[_DeviceKey, str] = {}
    counts = Counter(_device_key(sensor) for sensor in sensors)
    for key, count in sorted(counts.items()):
        kind, name = key
        # Keep historic firewall IDs even when a sensor name matches a firewall hostname.
        prefix = "sensor" if kind == "sensor" and ("firewall", name) in counts else "device"
        device_id = f"{prefix}:{name}"
        if count > 1:
            field = "firewall hostname" if kind == "firewall" else "sensor name"
            findings.append(
                TopologyFinding(
                    entity_id=device_id, message=f"Multiple entries use {field} {name}."
                )
            )
        else:
            device_ids[key] = device_id
    return device_ids


def project_coverage(
    environment: dict[str, Any],
    segments: list[TopologySegment],
    hosts: list[TopologyHost],
    device_ids: dict[_DeviceKey, str] | None = None,
) -> TopologyCoverage | None:
    """Ask the engine which sensors observe traffic between every pair of subnets.

    Returns None when the environment declares no sensors or cannot be compiled, for example
    an incomplete pack fragment.
    """
    raw = environment.get("network")
    if not isinstance(raw, dict) or not raw.get("sensors") or not segments:
        return None
    try:
        network = NetworkConfig.model_validate(raw)
        systems = [System.model_validate(entry) for entry in environment.get("systems") or []]
        engine = NetworkVisibilityEngine(network, systems)
    except (ValidationError, ValueError, TypeError):
        return None
    if device_ids is None:
        device_ids = _device_ids(network.sensors, [])
    if not device_ids:
        return None
    ranges: dict[str, ipaddress.IPv4Network | ipaddress.IPv6Network] = {}
    for segment in segments:
        try:
            ranges[segment.id] = ipaddress.ip_network(segment.cidr, strict=False)
        except ValueError:
            continue
    members: dict[str, list[str]] = {}
    for host in hosts:
        if host.primary_segment_id:
            members.setdefault(host.primary_segment_id, []).append(host.ip)
    for addresses in members.values():
        addresses.sort(key=ipaddress.ip_address)
    # Prefer real hosts; an empty subnet uses addresses near the start of its range.
    first = {
        segment_id: (members.get(segment_id) or [_representative(network_range, 10)])[0]
        for segment_id, network_range in ranges.items()
    }
    second = {
        segment_id: (members.get(segment_id, [])[1:] or [_representative(network_range, 11)])[0]
        for segment_id, network_range in ranges.items()
    }
    endpoints = dict(first)
    families = {network_range.version for network_range in ranges.values()}
    for candidate in _INTERNET_CANDIDATES:
        address = ipaddress.ip_address(candidate)
        if address.version in families and not any(
            address in network_range
            for network_range in ranges.values()
            if network_range.version == address.version
        ):
            endpoints[INTERNET_ENDPOINT] = candidate
            break
    paths: list[CoveragePath] = []
    for source, source_ip in endpoints.items():
        for destination, destination_ip in endpoints.items():
            if source == destination == INTERNET_ENDPOINT:
                continue
            if source == destination:
                destination_ip = second[destination]
            if source_ip == destination_ip:
                continue
            try:
                observed = engine.get_observing_sensors(source_ip, destination_ip)
                flow = engine.routed_connection(source_ip, destination_ip)
            except ValueError:
                continue
            paths.append(
                CoveragePath(
                    source=source,
                    destination=destination,
                    sensors=sorted(
                        device_id
                        for sensor in observed
                        if (device_id := device_ids.get(_device_key(sensor))) is not None
                    ),
                    delivered=None if flow is None else flow.forward.delivered,
                    reason="" if flow is None else flow.forward.reason,
                    hops=[]
                    if flow is None
                    else [
                        CoverageHop(link=hop.link, forwarder=hop.forwarder)
                        for hop in flow.forward.hops
                    ],
                )
            )
    return TopologyCoverage(endpoints=endpoints, paths=paths)


def project_topology(environment: dict[str, Any]) -> RoutedTopologyGraph:
    """Project an effective scenario environment or a partial organization model."""
    declaration = _EnvironmentDeclaration.model_validate(environment)
    segments = declaration.network.segments if declaration.network else []
    sensors = declaration.network.sensors if declaration.network else []
    systems = declaration.systems
    public_cidrs = declaration.network.public_cidrs if declaration.network else []
    # Resolve the same configured host memberships and public addresses as generation. Only
    # firewall NAT is passed through, so capture placement and sensor runtime state stay out.
    nat_sensors = [
        NetworkSensor(
            type="firewall",
            name=sensor.name,
            hostname=sensor.hostname,
            monitoring_segments=[],
            nat_rules=sensor.nat_rules,
        )
        for sensor in sensors
        if sensor.type == "firewall" and sensor.nat_rules
    ]
    visibility = NetworkVisibilityEngine(
        NetworkConfig(segments=segments, sensors=nat_sensors, public_cidrs=public_cidrs)
        if segments
        else None,
        systems,
    )
    segment_counts = Counter(segment.name for segment in segments)
    host_counts = Counter(host.hostname for host in systems)
    segment_ids = {name: f"segment:{name}" for name, count in segment_counts.items() if count == 1}
    findings: list[TopologyFinding] = []
    for kind, counts in (
        ("segment", segment_counts),
        ("host", host_counts),
    ):
        for name, count in sorted(counts.items()):
            if count > 1:
                findings.append(
                    TopologyFinding(
                        entity_id=f"{kind}:{name}", message=f"Multiple {kind} entries use {name}."
                    )
                )

    diagram_segments: list[TopologySegment] = []
    for segment in sorted(segments, key=lambda item: item.name):
        if segment.name not in segment_ids:
            continue
        segment_id = segment_ids[segment.name]
        diagram_segments.append(
            TopologySegment(
                id=segment_id,
                name=segment.name,
                cidr=segment.cidr,
                exposure=segment.exposure,
                description=segment.description,
            )
        )
        for hostname in sorted(set(segment.systems) - host_counts.keys()):
            findings.append(
                TopologyFinding(
                    entity_id=segment_id,
                    message=f"{segment.name} refers to host {hostname}, which is absent from this environment.",
                )
            )

    primary_users: dict[str, set[str]] = {}
    for user in declaration.users:
        if user.primary_system:
            primary_users.setdefault(user.primary_system, set()).add(user.username)
    for host in systems:
        if host.assigned_user:
            primary_users.setdefault(host.hostname, set()).add(host.assigned_user)

    parents = _segment_parents(diagram_segments)
    for segment in diagram_segments:
        segment.parent_id = parents.get(segment.id)
    cidrs = {segment.id: segment.cidr for segment in diagram_segments}
    hosts: list[TopologyHost] = []
    for host in sorted(systems, key=lambda item: item.hostname):
        if host_counts[host.hostname] != 1:
            continue
        member_ids = [
            segment_ids[name]
            for name in sorted(visibility._resolve_ip_segments(host.ip))
            if name in segment_ids
        ]
        public_address = visibility.get_public_inbound_address(host.ip)
        hosts.append(
            TopologyHost(
                id=f"host:{host.hostname}",
                hostname=host.hostname,
                ip=host.ip,
                os=host.os,
                os_family=platform_for_os(host.os),
                primary_users=sorted(primary_users.get(host.hostname, ())),
                roles=host.roles,
                type=host.type,
                segment_ids=member_ids,
                primary_segment_id=_primary_segment(host.ip, member_ids, cidrs),
                public_address=public_address,
                public_address_source=(
                    None
                    if public_address is None
                    else "static_nat"
                    if visibility.get_inbound_vip(host.ip)
                    else "public_ip"
                ),
            )
        )
    devices: list[TopologyDevice] = []
    device_ids = _device_ids(sensors, findings)
    link_taps: dict[str, LinkTap] = {}
    for sensor in sorted(sensors, key=lambda item: (item.hostname or item.name, item.name)):
        hostname = sensor.hostname or sensor.name
        device_id = device_ids.get(_device_key(sensor))
        if device_id is None:
            continue
        if sensor.link_tap is not None:
            link_taps[device_id] = sensor.link_tap
        monitored = set(sensor.monitoring_segments)
        interfaces = sensor.interfaces if sensor.type == "firewall" else {}
        associations: list[TopologyAssociation] = []
        for name in sorted(monitored | (interfaces.keys() - {"_default"})):
            if name not in segment_ids:
                reason = "is ambiguous" if name in segment_counts else "is absent"
                findings.append(
                    TopologyFinding(
                        entity_id=device_id,
                        message=f"{sensor.name} refers to segment {name}, which {reason} in this environment.",
                    )
                )
                continue
            associations.append(
                TopologyAssociation(
                    segment_id=segment_ids[name],
                    monitored=name in monitored,
                    interface_name=interfaces.get(name) if name != "_default" else None,
                )
            )
        devices.append(
            TopologyDevice(
                id=device_id,
                name=sensor.name,
                hostname=hostname,
                kind=sensor.type,
                placement=sensor.placement,
                direction=sensor.direction,
                log_formats=sensor.log_formats,
                description=sensor.description,
                default_interface=interfaces.get("_default"),
                associations=associations,
                evidence=sensor_evidence(sensor.log_formats),
                nat_rules=[
                    TopologyNatRule(
                        type="static" if rule.type == "static" else "dynamic_pat",
                        src=rule.src,
                        mapped_ip=rule.mapped_ip,
                        real_ip=rule.real_ip,
                    )
                    for rule in sensor.nat_rules
                ]
                if sensor.type == "firewall"
                else [],
                policy=[
                    TopologyPolicyRule(
                        src=rule.src,
                        dst=rule.dst,
                        ports=[str(port) for port in rule.ports],
                        action="permit" if rule.action == "permit" else "deny",
                    )
                    for rule in sensor.policy
                ]
                if sensor.type == "firewall"
                else [],
                default_action=sensor.default_action if sensor.type == "firewall" else None,
            )
        )
    coverage = project_coverage(environment, diagram_segments, hosts, device_ids)
    return RoutedTopologyGraph(
        coverage=coverage,
        segments=diagram_segments,
        hosts=hosts,
        devices=devices,
        findings=findings,
        routing=declaration.network.routing if declaration.network else None,
        public_cidrs=public_cidrs,
        link_taps=link_taps,
    )
