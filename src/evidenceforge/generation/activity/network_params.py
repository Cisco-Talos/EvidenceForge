# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Network realism parameters loaded from YAML with overlay support."""

from __future__ import annotations

import math
import random
from typing import Any

from pydantic import ValidationError

from evidenceforge.config import get_activity_directory
from evidenceforge.config.overlay import extend_list, load_with_overlay, merge_keyed_list
from evidenceforge.config.schemas import (
    DatabasePayloadProfile,
    DnsTunnelRttConfig,
    HttpRequestPhaseConfig,
    HttpTransportFloorSlackConfig,
    NmapCommandProbeConfig,
    ProtocolConfirmationConfig,
    RdpPayloadBounds,
    TlsDetectionPhaseConfig,
)
from evidenceforge.utils.rng import _stable_seed, sample_lognormal_magnitude

_CACHED_DATA: dict[str, Any] | None = None
_DEFAULT_DNS_TUNNEL_TTL_CHOICES: list[tuple[int, float]] = [
    (0, 4.0),
    (1, 11.0),
    (2, 17.0),
    (3, 7.0),
    (5, 22.0),
    (7, 5.0),
    (10, 14.0),
    (15, 8.0),
    (20, 3.0),
    (30, 5.0),
    (45, 2.0),
    (60, 2.0),
]
_DEFAULT_PROXY_CONNECT_STATUS_MESSAGES: dict[int, list[str]] = {
    200: ["Connection Established"],
    403: ["Forbidden"],
    407: ["Proxy Authentication Required"],
    502: ["Bad Gateway"],
    503: ["Service Unavailable"],
    504: ["Gateway Timeout"],
}
_DEFAULT_EXTERNAL_SCANNER_PORT_PROFILES: list[dict[str, Any]] = [
    {
        "name": "web_recon",
        "weight": 32.0,
        "ports": [(80, 34.0), (443, 38.0), (8080, 16.0), (8443, 7.0), (22, 5.0)],
    },
    {
        "name": "windows_exposure",
        "weight": 24.0,
        "ports": [(445, 36.0), (3389, 28.0), (135, 14.0), (139, 10.0), (5985, 7.0)],
    },
    {
        "name": "iot_telnet",
        "weight": 15.0,
        "ports": [(23, 48.0), (2323, 18.0), (22, 16.0), (80, 10.0), (8080, 8.0)],
    },
    {
        "name": "mail_relay_probe",
        "weight": 10.0,
        "ports": [(25, 44.0), (587, 24.0), (465, 16.0), (110, 8.0), (143, 8.0)],
    },
    {
        "name": "database_probe",
        "weight": 9.0,
        "ports": [(1433, 32.0), (3306, 24.0), (5432, 22.0), (6379, 12.0), (9200, 10.0)],
    },
    {
        "name": "broad_low_rate",
        "weight": 10.0,
        "ports": [
            (22, 12.0),
            (23, 10.0),
            (80, 18.0),
            (443, 18.0),
            (445, 12.0),
            (3389, 12.0),
            (8080, 10.0),
            (8443, 8.0),
        ],
    },
]


def merge_network_params(default: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Merge overlay network params into defaults."""
    result = dict(default)
    if "database_payload" in overlay:
        result["database_payload"] = overlay["database_payload"]
    for family in ("transport_histories", "ssl_histories"):
        if isinstance(overlay.get(family), dict):
            result[family] = {**default.get(family, {}), **overlay[family]}
    if "rdp_payload_bounds" in overlay:
        incoming = overlay["rdp_payload_bounds"]
        existing = default.get("rdp_payload_bounds", {})
        result["rdp_payload_bounds"] = (
            {**existing, **incoming}
            if isinstance(existing, dict) and isinstance(incoming, dict)
            else incoming
        )
    if "tls_detection_phase" in overlay:
        incoming = overlay["tls_detection_phase"]
        existing = default.get("tls_detection_phase", {})
        result["tls_detection_phase"] = (
            {**existing, **incoming}
            if isinstance(existing, dict) and isinstance(incoming, dict)
            else incoming
        )
    if isinstance(overlay.get("http_request_phase"), dict):
        result["http_request_phase"] = {
            **default.get("http_request_phase", {}),
            **overlay["http_request_phase"],
        }
    if isinstance(overlay.get("http_transport_floor_slack"), dict):
        result["http_transport_floor_slack"] = {
            **default.get("http_transport_floor_slack", {}),
            **overlay["http_transport_floor_slack"],
        }
    if "oui_prefixes" in overlay:
        result["oui_prefixes"] = extend_list(
            default.get("oui_prefixes", []), overlay["oui_prefixes"]
        )
    if "public_ntp_servers" in overlay:
        result["public_ntp_servers"] = extend_list(
            default.get("public_ntp_servers", []), overlay["public_ntp_servers"]
        )
    if "public_dns_resolvers" in overlay:
        result["public_dns_resolvers"] = merge_keyed_list(
            default.get("public_dns_resolvers", []),
            overlay["public_dns_resolvers"],
            "name",
        )
    if "external_client_excluded_cidrs" in overlay:
        result["external_client_excluded_cidrs"] = extend_list(
            default.get("external_client_excluded_cidrs", []),
            overlay["external_client_excluded_cidrs"],
        )
    if isinstance(overlay.get("dns_tunnel_rtt"), dict):
        result["dns_tunnel_rtt"] = dict(overlay["dns_tunnel_rtt"])
    if "dns_tunnel_response_templates" in overlay:
        result["dns_tunnel_response_templates"] = extend_list(
            default.get("dns_tunnel_response_templates", []),
            overlay["dns_tunnel_response_templates"],
        )
    if "dns_tunnel_ttl_choices" in overlay:
        result["dns_tunnel_ttl_choices"] = extend_list(
            default.get("dns_tunnel_ttl_choices", []),
            overlay["dns_tunnel_ttl_choices"],
        )
    if "external_scanner_port_profiles" in overlay:
        result["external_scanner_port_profiles"] = merge_keyed_list(
            default.get("external_scanner_port_profiles", []),
            overlay["external_scanner_port_profiles"],
            "name",
        )
    if "linux_smb_connection_owners" in overlay:
        result["linux_smb_connection_owners"] = merge_keyed_list(
            default.get("linux_smb_connection_owners", []),
            overlay["linux_smb_connection_owners"],
            "role",
        )
    if isinstance(overlay.get("nmap_command_probe"), dict):
        result["nmap_command_probe"] = {
            **default.get("nmap_command_probe", {}),
            **overlay["nmap_command_probe"],
        }
    if isinstance(overlay.get("protocol_confirmation"), dict):
        result["protocol_confirmation"] = {
            **default.get("protocol_confirmation", {}),
            **overlay["protocol_confirmation"],
        }
        directions = overlay["protocol_confirmation"].get("payload_directions")
        if isinstance(directions, dict):
            result["protocol_confirmation"]["payload_directions"] = {
                **default.get("protocol_confirmation", {}).get("payload_directions", {}),
                **directions,
            }
    if isinstance(overlay.get("dns_tunnel_rcode_weights"), dict):
        result["dns_tunnel_rcode_weights"] = dict(overlay["dns_tunnel_rcode_weights"])
    if isinstance(overlay.get("proxy_connect_status_messages"), dict):
        merged_messages = dict(default.get("proxy_connect_status_messages", {}))
        merged_messages.update(overlay["proxy_connect_status_messages"])
        result["proxy_connect_status_messages"] = merged_messages
    return result


def load_network_params() -> dict[str, Any]:
    """Load network_params.yaml with project-local overlay support."""
    global _CACHED_DATA
    if _CACHED_DATA is None:
        path = get_activity_directory() / "network_params.yaml"
        _CACHED_DATA = load_with_overlay(
            path,
            "activity/network_params.yaml",
            merge_network_params,
        )
    return _CACHED_DATA


def reset_network_params_cache() -> None:
    """Clear cached network params for tests."""
    global _CACHED_DATA
    _CACHED_DATA = None


def public_ntp_servers() -> list[dict[str, Any]]:
    """Return canonical public NTP identities through the retained helper shape."""

    from evidenceforge.generation.activity.public_identity_profiles import (
        default_public_identity_registry,
    )

    return [
        {
            "name": binding.trait("name", binding.ptr),
            "ip": binding.ip,
            "operator": binding.trait("operator", binding.provider),
            "stratum": binding.trait("stratum", 2),
            "ref_id": binding.trait("ref_id", ".GPS."),
            "weight": weight,
        }
        for binding, weight in default_public_identity_registry().fixed_binding_records("ntp")
    ]


def nmap_command_probe_config() -> NmapCommandProbeConfig:
    """Return validated bounded planning settings for nmap process effects."""

    return NmapCommandProbeConfig.model_validate(load_network_params().get("nmap_command_probe"))


def protocol_confirmation_config() -> ProtocolConfirmationConfig:
    """Return qualified source-native protocol prerequisites."""
    return ProtocolConfirmationConfig.model_validate(
        load_network_params().get("protocol_confirmation", {})
    )


def database_payload_bytes(request_draw: int, response_draw: int) -> tuple[int, int]:
    """Shape the caller's existing entropy into one paired workload observation."""
    config = load_network_params().get("database_payload")
    if config is None:
        return request_draw, response_draw
    profile = DatabasePayloadProfile.model_validate(config)
    rng = random.Random(_stable_seed(f"baseline_database_payload:{request_draw}:{response_draw}"))
    workload = rng.choices(
        profile.workloads, weights=[item.weight for item in profile.workloads], k=1
    )[0]
    request = round(sample_lognormal_magnitude(rng, workload.request_median_bytes, workload.sigma))
    response = round(
        sample_lognormal_magnitude(rng, workload.response_median_bytes, workload.sigma)
    )
    return min(profile.max_bytes, max(1, request)), min(profile.max_bytes, max(1, response))


def rdp_payload_bounds() -> RdpPayloadBounds:
    """Return shared traffic bounds, preserving the historical frozen support."""

    config = load_network_params()
    if "rdp_payload_bounds" not in config:
        # Compatibility with snapshots predating the data-driven traffic support.
        return RdpPayloadBounds(
            initiator_minimum_bytes=50_000,
            initiator_maximum_bytes=500_000,
            responder_minimum_bytes=100_000,
            responder_maximum_bytes=2_000_000,
        )
    return RdpPayloadBounds.model_validate(config["rdp_payload_bounds"])


def sample_rdp_payload_bytes(rng: random.Random) -> tuple[int, int]:
    """Sample the same two discrete draws used by every RDP transport entry."""

    profile = rdp_payload_bounds()
    return (
        rng.randint(profile.initiator_minimum_bytes, profile.initiator_maximum_bytes),
        rng.randint(profile.responder_minimum_bytes, profile.responder_maximum_bytes),
    )


def tls_detection_phase_config() -> TlsDetectionPhaseConfig | None:
    """Read typed TLS policy, preserving legacy behavior when absent in frozen config."""
    config = load_network_params()
    if "tls_detection_phase" not in config:
        return None
    return TlsDetectionPhaseConfig.model_validate(config["tls_detection_phase"])


def http_request_phase_config() -> HttpRequestPhaseConfig:
    """Read validated continuous first-request phase policy."""
    return HttpRequestPhaseConfig.model_validate(
        load_network_params().get("http_request_phase", {})
    )


def http_transport_floor_slack_config() -> HttpTransportFloorSlackConfig:
    """Read frozen HTTP timing policy, retaining exact legacy defaults when absent."""
    return HttpTransportFloorSlackConfig.model_validate(
        load_network_params().get("http_transport_floor_slack", {})
    )


def public_ntp_ips() -> list[str]:
    """Return configured public NTP server IPs."""
    return [
        str(server["ip"])
        for server in public_ntp_servers()
        if isinstance(server.get("ip"), str) and server["ip"]
    ]


def public_dns_resolvers() -> list[dict[str, Any]]:
    """Return canonical DNS identities through the retained helper shape."""

    from evidenceforge.generation.activity.public_identity_profiles import (
        default_public_identity_registry,
    )

    return [
        {
            "name": binding.trait("name", binding.ptr),
            "ip": binding.ip,
            "operator": binding.trait("operator", binding.provider),
            "weight": weight,
        }
        for binding, weight in default_public_identity_registry().fixed_binding_records("dns")
    ]


def external_client_excluded_cidrs() -> list[str]:
    """Return globally assigned CIDRs unsuitable for ordinary external clients."""
    values = load_network_params().get("external_client_excluded_cidrs", [])
    if not isinstance(values, list):
        return []
    return [str(value) for value in values if isinstance(value, str) and value]


def linux_smb_connection_owner(
    roles: set[str],
    target: str,
) -> tuple[str, str, str, str] | None:
    """Return configured role-owned Linux SMB process metadata."""

    profiles = load_network_params().get("linux_smb_connection_owners", [])
    if not isinstance(profiles, list):
        return None
    normalized_roles = {role.lower() for role in roles}
    for profile in profiles:
        if (
            not isinstance(profile, dict)
            or str(profile.get("role", "")).lower() not in normalized_roles
        ):
            continue
        values = tuple(
            str(profile.get(field, "")) for field in ("key", "image", "command_line", "username")
        )
        if not all(values):
            return None
        key, image, command_line, username = values
        # These workers expose their repository peer in the process command line.
        # Scope the durable process identity to that peer so a process created for
        # one repository can never be reused to attribute a flow to another.
        return f"{key}:{target}", image, command_line.format(target=target), username
    return None


def public_dns_resolver_ips(scope_key: str | None = None) -> list[str]:
    """Return public resolver IPs, optionally pinned to one operator per client scope."""

    resolvers = [
        resolver
        for resolver in public_dns_resolvers()
        if isinstance(resolver.get("ip"), str) and resolver["ip"]
    ]
    if scope_key is None:
        return [str(resolver["ip"]) for resolver in resolvers]

    by_operator: dict[str, list[dict[str, Any]]] = {}
    for resolver in resolvers:
        operator = str(resolver.get("operator") or resolver.get("name") or resolver["ip"])
        by_operator.setdefault(operator, []).append(resolver)
    if not by_operator:
        return []

    def _weight(resolver: dict[str, Any]) -> float:
        try:
            value = float(resolver.get("weight", 1.0))
        except (OverflowError, TypeError, ValueError):
            return 1.0
        return value if math.isfinite(value) and value > 0 else 1.0

    operators = sorted(by_operator)
    resolver_weights = [_weight(resolver) for resolver in resolvers]
    max_weight = max(resolver_weights)
    operator_weights = [
        sum(_weight(resolver) / max_weight for resolver in by_operator[operator])
        for operator in operators
    ]

    rng = random.Random(_stable_seed(f"public_dns_operator:{scope_key}"))
    threshold = rng.random() * sum(operator_weights)
    cumulative = 0.0
    selected_operator = operators[-1]
    for operator, weight in zip(operators, operator_weights, strict=True):
        cumulative += weight
        if threshold <= cumulative:
            selected_operator = operator
            break
    selected = sorted(
        by_operator[selected_operator],
        key=lambda resolver: (
            -_weight(resolver),
            str(resolver.get("name", "")),
        ),
    )
    return [str(resolver["ip"]) for resolver in selected]


def activity_dns_resolver_ips(activity_generator: Any, source_ip: str) -> list[str]:
    """Read resolver policy through the canonical generator or a thin compatibility adapter."""

    resolver = getattr(activity_generator, "_dns_resolver_ips_for_source", None)
    if callable(resolver):
        resolved = resolver(source_ip)
        if isinstance(resolved, list | tuple):
            cleaned = [value for value in resolved if isinstance(value, str) and value]
            if cleaned:
                return cleaned
    configured = getattr(activity_generator, "_dns_server_ips", None)
    if isinstance(configured, list | tuple):
        cleaned = [value for value in configured if isinstance(value, str) and value]
        if cleaned:
            return cleaned
    return public_dns_resolver_ips(source_ip)


def dns_tunnel_rtt_range() -> tuple[float, float]:
    """Return configured DNS tunnel RTT range in seconds."""
    rtt = load_network_params().get("dns_tunnel_rtt", {})
    if not isinstance(rtt, dict):
        return (0.04, 0.35)
    try:
        validated = DnsTunnelRttConfig.model_validate(rtt)
    except ValidationError:
        return (0.04, 0.35)
    if not math.isfinite(validated.min_seconds) or not math.isfinite(validated.max_seconds):
        return (0.04, 0.35)
    return (validated.min_seconds, validated.max_seconds)


def dns_tunnel_response_templates() -> list[str]:
    """Return configured DNS tunnel response token templates."""
    templates = load_network_params().get("dns_tunnel_response_templates", [])
    if not isinstance(templates, list):
        return []
    return [str(template) for template in templates if isinstance(template, str) and template]


def dns_tunnel_ttl_choices() -> list[tuple[int, float]]:
    """Return configured weighted DNS tunnel response TTL choices."""
    choices = load_network_params().get("dns_tunnel_ttl_choices", [])
    if not isinstance(choices, list):
        return list(_DEFAULT_DNS_TUNNEL_TTL_CHOICES)

    cleaned: list[tuple[int, float]] = []
    for entry in choices:
        if not isinstance(entry, dict):
            continue
        try:
            raw_value = float(entry["value"])
            weight = float(entry.get("weight", 1.0))
        except (KeyError, OverflowError, TypeError, ValueError):
            continue
        if not math.isfinite(raw_value) or not raw_value.is_integer():
            continue
        value = int(raw_value)
        if 0 <= value <= 3600 and weight > 0 and math.isfinite(weight):
            cleaned.append((value, weight))
    if not cleaned:
        return list(_DEFAULT_DNS_TUNNEL_TTL_CHOICES)

    total_weight = sum(weight for _value, weight in cleaned)
    if math.isfinite(total_weight):
        return cleaned

    max_weight = max(weight for _value, weight in cleaned)
    return [(value, weight / max_weight) for value, weight in cleaned]


def dns_tunnel_rcode_weights() -> dict[str, float]:
    """Return configured DNS tunnel response-code weights."""
    weights = load_network_params().get("dns_tunnel_rcode_weights", {})
    if not isinstance(weights, dict):
        return {"NOERROR": 1.0}
    allowed = {"NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED"}
    cleaned: dict[str, float] = {}
    for key, value in weights.items():
        name = str(key).upper()
        if name not in allowed:
            continue
        try:
            numeric = float(value)
        except (TypeError, ValueError):
            continue
        if numeric > 0 and math.isfinite(numeric):
            cleaned[name] = numeric
    if not cleaned:
        return {"NOERROR": 1.0}

    total_weight = sum(cleaned.values())
    if math.isfinite(total_weight):
        return cleaned

    max_weight = max(cleaned.values())
    return {name: weight / max_weight for name, weight in cleaned.items()}


def external_scanner_port_profiles() -> list[dict[str, Any]]:
    """Return cleaned source-sticky external scanner destination-port profiles."""
    raw_profiles = load_network_params().get("external_scanner_port_profiles", [])
    if not isinstance(raw_profiles, list):
        return list(_DEFAULT_EXTERNAL_SCANNER_PORT_PROFILES)

    profiles: list[dict[str, Any]] = []
    for raw_profile in raw_profiles:
        if not isinstance(raw_profile, dict):
            continue
        name = str(raw_profile.get("name", "")).strip()
        try:
            profile_weight = float(raw_profile.get("weight", 1.0))
        except (TypeError, ValueError):
            continue
        if not name or not math.isfinite(profile_weight) or profile_weight <= 0:
            continue
        ports: list[tuple[int, float]] = []
        for raw_port in raw_profile.get("ports", []):
            if not isinstance(raw_port, dict):
                continue
            try:
                port = int(raw_port["port"])
                weight = float(raw_port.get("weight", 1.0))
            except (KeyError, TypeError, ValueError):
                continue
            if 1 <= port <= 65535 and math.isfinite(weight) and weight > 0:
                ports.append((port, weight))
        if ports:
            profiles.append({"name": name, "weight": profile_weight, "ports": ports})
    if not profiles:
        return list(_DEFAULT_EXTERNAL_SCANNER_PORT_PROFILES)

    total_profile_weight = sum(float(profile["weight"]) for profile in profiles)
    if not math.isfinite(total_profile_weight):
        return list(_DEFAULT_EXTERNAL_SCANNER_PORT_PROFILES)

    cleaned_profiles: list[dict[str, Any]] = []
    for profile in profiles:
        ports = list(profile.get("ports", []))
        total_port_weight = sum(float(weight) for _port, weight in ports)
        if not math.isfinite(total_port_weight):
            continue
        cleaned_profiles.append(profile)

    return cleaned_profiles or list(_DEFAULT_EXTERNAL_SCANNER_PORT_PROFILES)


def external_scanner_port_profile_for_source(src_ip: str) -> dict[str, Any]:
    """Return a stable external scanner port profile for a scanner source IP."""
    profiles = external_scanner_port_profiles()
    rng = random.Random(_stable_seed(f"external_scanner_profile:{src_ip}"))
    return rng.choices(
        profiles,
        weights=[float(profile["weight"]) for profile in profiles],
        k=1,
    )[0]


def external_scanner_port_for_source(src_ip: str, rng: Any) -> int:
    """Pick a destination port from the stable scanner profile for this source."""
    profile = external_scanner_port_profile_for_source(src_ip)
    ports = list(profile.get("ports", []))
    if not ports:
        return 443
    values = [int(port) for port, _weight in ports]
    weights = [float(weight) for _port, weight in ports]
    return int(rng.choices(values, weights=weights, k=1)[0])


def proxy_connect_status_messages() -> dict[int, list[str]]:
    """Return configured proxy CONNECT status message choices by status code."""
    raw_messages = load_network_params().get("proxy_connect_status_messages", {})
    if not isinstance(raw_messages, dict):
        return dict(_DEFAULT_PROXY_CONNECT_STATUS_MESSAGES)

    cleaned: dict[int, list[str]] = {}
    for raw_code, raw_values in raw_messages.items():
        try:
            code = int(raw_code)
        except (TypeError, ValueError):
            continue
        if code < 100 or code > 599:
            continue
        if isinstance(raw_values, str):
            values = [raw_values]
        elif isinstance(raw_values, list):
            values = raw_values
        else:
            continue
        messages = [str(value).strip() for value in values if isinstance(value, str) and value]
        if messages:
            cleaned[code] = messages

    result = dict(_DEFAULT_PROXY_CONNECT_STATUS_MESSAGES)
    result.update(cleaned)
    return result


def proxy_connect_status_message(status_code: int, *seed_parts: object) -> str:
    """Return a deterministic source-native CONNECT status message."""
    try:
        code = int(status_code)
    except (TypeError, ValueError):
        return "Proxy Error"

    messages = proxy_connect_status_messages().get(code)
    if not messages:
        return "Connection Established" if code < 400 else "Proxy Error"
    if len(messages) == 1:
        return messages[0]
    seed = _stable_seed(
        "proxy_connect_status:" + "|".join(str(part) for part in (code, *seed_parts))
    )
    return messages[seed % len(messages)]
