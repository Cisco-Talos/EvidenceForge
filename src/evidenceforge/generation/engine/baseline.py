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

"""Baseline generation loop (hour-by-hour iteration).

Contains the BaselineMixin with methods for:
- Hour-by-hour baseline generation
- Event calculation and distribution
- Work-hour multiplier with sigmoid transitions
- User activity generation
- System traffic generation (DNS, NTP, SMB, Kerberos, syslog, etc.)
- Process termination and session logoff
"""

from __future__ import annotations

import logging
import math
import random
import shlex
import string
from bisect import bisect_left
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from time import perf_counter_ns
from typing import TYPE_CHECKING, Any, Literal
from zoneinfo import ZoneInfo

from evidenceforge.config import get_activity_directory
from evidenceforge.config.overlay import load_with_overlay, merge_keyed_list
from evidenceforge.config.work_schedule import WEEKDAYS
from evidenceforge.events.lifecycle import SessionEndPlan
from evidenceforge.generation.actions import (
    BrowserSessionActionBundle,
    BrowserSessionRequest,
    IdsAlertActionBundle,
    IdsAlertRequest,
    ScheduledScanOverlapActionBundle,
    ScheduledScanOverlapRequest,
    dhcp_renewal_interval_seconds,
    dns_transport_close_headroom_seconds,
    http_completed_transport_close_bound_seconds,
    http_response_parent_duration_floor,
    linux_sudo_intrinsic_close_headroom,
    network_transport_open_positive_headroom_seconds,
    ntp_transport_close_headroom_seconds,
    proxy_transaction_close_bound_seconds,
    tls_completed_extension_headroom_seconds,
    tls_generated_family_close_bound_seconds,
)
from evidenceforge.generation.actions.rdp_session import (
    rdp_action_deadline_source_tail,
    rdp_action_deadline_transport_headroom_seconds,
)
from evidenceforge.generation.actions.ssh_session import (
    ssh_action_deadline_transport_headroom_seconds,
)
from evidenceforge.generation.activity.auth_noise import (
    scheduled_stale_credentials_config,
    service_account_delegation_config,
)
from evidenceforge.generation.activity.create_remote_thread_patterns import (
    load_create_remote_thread_noise_config,
    load_create_remote_thread_patterns,
    pick_create_remote_thread_pattern,
)
from evidenceforge.generation.activity.email_background import (
    pick_email_background_domain,
    pick_email_background_local_part,
)
from evidenceforge.generation.activity.generator import (
    _dns_base_ttl,
    _dns_is_internal_name,
    _dns_rtt,
    _linux_uid_for_user,
    _nmap_probe_profile,
    _nmap_target_exposes_port,
    _ntp_association_poll_seconds,
    _service_for_port,
    _windows_foreground_lifetime,
)
from evidenceforge.generation.activity.helpers import _get_os_category
from evidenceforge.generation.activity.host_activity_profiles import (
    firewall_deny_hash_values,
    pick_firewall_deny_offset,
    resolve_host_activity_profile,
    scale_count_range,
    scale_interval_range,
)
from evidenceforge.generation.activity.ids_signatures import (
    load_ids_signatures,
    render_dns_query_template,
    signature_matches_inspection_visibility,
)
from evidenceforge.generation.activity.linux_interfaces import linux_primary_interface
from evidenceforge.generation.activity.network import _generate_random_external_ip, _is_private_ip
from evidenceforge.generation.activity.network_params import (
    activity_dns_resolver_ips,
    database_payload_bytes,
    external_scanner_port_for_source,
)
from evidenceforge.generation.activity.process_access_patterns import (
    load_process_access_patterns,
    pick_granted_access,
)
from evidenceforge.generation.activity.process_helpers import _posix_foreground_lifetime
from evidenceforge.generation.activity.process_lifetimes import requested_report_lifetime
from evidenceforge.generation.activity.proxy_uri import is_browser_like_proxy_domain
from evidenceforge.generation.activity.suspicious_benign import (
    generate_after_hours_admin,
    generate_failed_logon_burst,
    generate_scheduled_scan_overlap,
    generate_service_account_anomaly,
    generate_suspicious_cli,
    generate_suspicious_dns,
    generate_temp_dir_execution,
    generate_unusual_outbound,
    generate_unusual_powershell,
    get_suspicious_event_count,
    pick_suspicious_pattern,
)
from evidenceforge.generation.activity.timing_profiles import get_timing_window
from evidenceforge.generation.activity.windows_auth_realism import (
    anonymous_smb_baseline_config,
    group_policy_refresh_config,
    machine_account_authentication_close_bound_seconds,
    remote_auth_transport_max_duration_seconds,
)
from evidenceforge.generation.storyline_timing import STORYLINE_EVENT_JITTER_SECONDS
from evidenceforge.generation.timing import (
    TimingSampler,
    TimingScope,
    TriangularDistribution,
    uniform_distribution,
)
from evidenceforge.generation.world_model import (
    HostCapability,
    WorldModel,
    _PreparedRdpSessionBootstrap,
    host_services_support_database_service,
    normalize_database_service,
)
from evidenceforge.models.exceptions import StateError
from evidenceforge.models.scenario import (
    EmailMessageEventSpec,
    FirewallRule,
    NetworkSensor,
    Persona,
    SmbActivityEventSpec,
    SmbFileSelector,
    SmbShareLocation,
    System,
    User,
)
from evidenceforge.models.state import ActiveSession
from evidenceforge.utils.rng import _get_rng, _stable_seed
from evidenceforge.utils.time import ensure_utc, shift_weekday
from evidenceforge.utils.timing import hawkes_timestamps

if TYPE_CHECKING:
    from evidenceforge.generation.checkpoints.models import CheckpointCursor

logger = logging.getLogger(__name__)

# Some lifecycle planners author a process owner in a later traversal pass with
# a canonical start earlier in the same workday. Keep that fixed scheduling
# horizon open; elapsed scenario history behind it is still sealed every hour.
_PID_ALLOCATION_OPEN_WINDOW = timedelta(hours=24)

_LINUX_REMOTE_ADMIN_HOURLY_BASE_PROBABILITY = 0.28
_LINUX_REMOTE_ADMIN_SECOND_SESSION_PROBABILITY = 0.18
_RESOLVED_MIN_FEATURE_GRACE = timedelta(minutes=5)
_RESOLVED_MAX_FEATURE_GRACE = timedelta(hours=6)
_BASELINE_GUARDED_SUCCESS_PORTS = {445, 3389}
_BASELINE_RDP_SERVICE_ALIASES = {"rdp", "termservice", "terminal-services", "xrdp"}
_BASELINE_SMB_SERVICE_ALIASES = {
    "ad-ds",
    "lanmanserver",
    "samba",
    "smb",
    "smb-server",
    "smbd",
}
_BASELINE_EMAIL_PROFILE_PORTS = {25, 465, 587, 993, 995}
_BASELINE_BROWSER_CLOSE_HEADROOM = timedelta(seconds=23)
_BASELINE_EMAIL_DELIVERY_HEADROOM = timedelta(seconds=32)
_BASELINE_AUTHORED_ROUTE_REQUEST_GAP_SECONDS = 2.4


def _require_seeded_windows_parent(
    sys_pids: dict[str, int],
    parent_key: str,
    *,
    family: str,
) -> int:
    """Resolve a configured Windows parent symbol without fabricating ancestry."""
    parent_pid = sys_pids.get(parent_key)
    if parent_pid is None:
        available = ", ".join(sorted(sys_pids))
        raise ValueError(
            f"Unknown Windows parent symbol {parent_key!r} for {family}; "
            f"available seeded symbols: {available}"
        )
    return parent_pid


_BASELINE_WEBMAIL_PROFILE_TERMS = ("owa", "webmail", "mailbox", "mail client", "email")
_BASELINE_SUCCESS_FALLBACK_PORTS = (22, 80, 443, 8080, 3306, 5432, 53)


def _anonymous_smb_event_offsets(
    *,
    current_hour: datetime,
    generation_seed: int,
    hostname: str,
    supports_smb: bool,
) -> tuple[float, ...]:
    """Return sparse deterministic offsets for anonymous SMB enumeration."""

    if not supports_smb:
        return ()
    config = anonymous_smb_baseline_config()
    rng = random.Random(
        _stable_seed(
            f"baseline_anonymous_smb:{generation_seed}:{hostname}:{current_hour.isoformat()}"
        )
    )
    if rng.random() >= config.hourly_probability:
        return ()
    count = rng.randint(
        config.events_per_active_hour_min,
        config.events_per_active_hour_max,
    )
    return tuple(sorted(rng.uniform(0, 3599) for _ in range(count)))


@dataclass(frozen=True, slots=True)
class _BaselineSmbIntent:
    """One host-independent baseline SMB occurrence planned for an hour."""

    time: datetime
    sequence: int
    source_system: System
    target_ip: str
    target_system: System | None
    actor: User | None
    process_pid: int
    share_ref: str
    operation: Literal["browse", "read", "update"]
    duration: float
    orig_bytes: int
    resp_bytes: int
    emit_dns: bool
    selector: SmbFileSelector | None = None


@dataclass(frozen=True, slots=True)
class _BaselineRdpIntent:
    """One baseline RDP session request planned for the shared hourly timeline."""

    time: datetime
    target_system: System
    user: User
    source_system: System | None
    prepared_bootstrap: _PreparedRdpSessionBootstrap
    session_end_plan: SessionEndPlan | None = None


@dataclass(frozen=True, slots=True)
class _CanonicalSyslogRoute:
    """One sender's authoritative syslog forwarding route."""

    sender: System
    receiver: System
    protocol: Literal["tcp", "udp"]
    port: int = 514


@dataclass(frozen=True, slots=True)
class _WindowsScheduledTaskPlan:
    """One selected Windows task whose cap state has not yet been committed."""

    image: str
    command_line: str
    parent_key: str
    state_key: tuple[str, str]
    time: datetime


@dataclass(frozen=True, slots=True)
class _PolkitAuthorizationPlan:
    """Canonical subject and outcome for one polkit authorization occurrence."""

    action_id: str
    process_path: str
    subject_user: str
    authentication_user: str
    template: str


_BASELINE_INTERACTIVE_STARTUP_WINDOW_SECONDS = 300.0
_BASELINE_INTERACTIVE_STARTUP_INITIAL_DELAY_SECONDS = (35.0, 95.0)
_BASELINE_INTERACTIVE_STARTUP_GAP_SECONDS = (12.0, 45.0)
_BASELINE_SERVER_ADMIN_PERSONA_TYPES = {"server", "domain_controller"}
_BASELINE_SERVER_ADMIN_PERSONA_ROLES = {
    "app_server",
    "database",
    "dns_server",
    "domain_controller",
    "file_server",
    "forward_proxy",
    "log_server",
    "mail_server",
    "monitoring",
    "web_server",
}


def _ufw_block_syn_packet_len(src_ip: str) -> int:
    """Return a stable valid IP total length for a header-only blocked TCP SYN."""
    rng = random.Random(_stable_seed(f"ufw_syn_packet_len:{src_ip}"))
    return rng.choices((40, 44, 48, 52, 60), weights=(20, 18, 26, 24, 12), k=1)[0]


def _ufw_block_ttl(src_ip: str) -> int:
    """Return a stable plausible arrival TTL for an inbound scanner source."""
    rng = random.Random(_stable_seed(f"ufw_arrival_ttl:{src_ip}"))
    if _is_private_ip(src_ip):
        initial = rng.choices((64, 128), weights=(65, 35), k=1)[0]
        hops = rng.randint(1, 8)
    else:
        initial = rng.choices((64, 128, 255), weights=(58, 36, 6), k=1)[0]
        hops = rng.randint(7, 30) if initial == 255 else rng.randint(5, 24)
    return max(32, initial - hops)


def _baseline_inbound_ids_probe_profile(
    *,
    rng: random.Random,
    proto: str,
    dst_port: int,
    target_system: System | None,
    policy_denied: bool,
    deny_conn_state: str,
) -> tuple[str, str | None, float, int, int]:
    """Return service/connection fields for an inbound IDS companion connection."""
    if proto != "tcp":
        return "", None, rng.uniform(0.001, 5.0), rng.randint(40, 2000), rng.randint(0, 1000)

    if policy_denied or not _nmap_target_exposes_port(dst_port, target_system):
        conn_state = "REJ" if deny_conn_state == "REJ" else "S0"
        if conn_state == "REJ":
            return (
                "",
                conn_state,
                rng.uniform(0.003, 0.18),
                rng.randint(40, 120),
                rng.randint(40, 96),
            )
        return "", conn_state, rng.uniform(1.2, 7.0), rng.randint(40, 96), 0

    service = _service_for_port(dst_port) or {443: "ssl", 80: "http", 53: "dns"}.get(dst_port, "")
    return service, None, rng.uniform(0.001, 5.0), rng.randint(40, 2000), rng.randint(0, 1000)


def _baseline_inbound_ids_probe_close_contract(
    *,
    proto: str,
    dst_port: int,
    target_system: System | None,
    policy_denied: bool,
    deny_conn_state: str,
) -> tuple[str, float, str, int]:
    """Return rendered-close facts for one selected inbound IDS path."""

    if proto != "tcp":
        return "", 5.0, "", 1
    if policy_denied or not _nmap_target_exposes_port(dst_port, target_system):
        conn_state = "REJ" if deny_conn_state == "REJ" else "S0"
        return "", 0.18 if conn_state == "REJ" else 7.0, conn_state, 0
    service = _service_for_port(dst_port) or {443: "ssl", 80: "http", 53: "dns"}.get(dst_port, "")
    return service, 5.0, "", 1


def _baseline_inventory_tokens(values: list[str] | tuple[str, ...] | None) -> set[str]:
    """Normalize inventory service/role names for service-capability checks."""
    return {value.lower().replace(" ", "-").replace("_", "-") for value in (values or []) if value}


def _baseline_guarded_success_port_allowed(
    target_system: System,
    port: int,
    world_model: WorldModel | None = None,
) -> bool:
    """Return whether a generic successful baseline connection may use a guarded port."""
    host_world = world_model.hosts.get(target_system.hostname) if world_model is not None else None
    if port == 445 and host_world is not None:
        return host_world.supports(HostCapability.SMB_SERVER)
    services = _baseline_inventory_tokens(target_system.services)
    if port == 3389:
        if services & _BASELINE_RDP_SERVICE_ALIASES:
            return True
        return _get_os_category(target_system.os) == "windows" and target_system.type in {
            "server",
            "domain_controller",
        }
    if port == 445:
        if _get_os_category(target_system.os) == "windows":
            return True
        return bool(services & {"samba", "smbd", "smb-server"})
    return True


def _baseline_database_service_supported(target_system: System, service: str | None) -> bool:
    """Return whether a database host can receive the requested DB engine traffic."""
    if normalize_database_service(service) is None:
        return True
    return host_services_support_database_service(
        target_system.services,
        _get_os_category(target_system.os),
        service,
    )


def _baseline_service_for_success_port(port: int) -> str | None:
    """Return the service label for a generic successful baseline connection."""
    return _service_for_port(port) or {443: "ssl", 80: "http", 53: "dns"}.get(port)


def _profile_connection_payload_bytes(
    connection: dict[str, Any],
    rng: random.Random,
) -> tuple[int, int]:
    """Return protocol-aware application bytes for one profile connection."""

    orig_bytes = rng.randint(200, 5000)
    sampled_resp_bytes = rng.randint(500, 50000)
    if connection.get("service") == "syslog":
        return orig_bytes, 0
    if (
        connection.get("proto", "tcp") == "tcp"
        and normalize_database_service(connection.get("service")) is not None
    ):
        return database_payload_bytes(orig_bytes, sampled_resp_bytes)
    return orig_bytes, sampled_resp_bytes


def _baseline_success_port_for_target(
    target_system: System,
    requested_port: int,
    requested_service: str | None,
    rng: random.Random,
    world_model: WorldModel | None = None,
) -> tuple[int, str | None] | None:
    """Return a target-compatible port/service for generic successful baseline traffic.

    Compound protocols such as RDP and SMB need target-side service evidence. If a
    generic noise pattern selected one of those ports for an incompatible host,
    remap to an inventory-supported service so the logs do not imply a successful
    RDP/SMB session without the owning session/service bundle.
    """
    if requested_port not in _BASELINE_GUARDED_SUCCESS_PORTS:
        return requested_port, requested_service
    if _baseline_guarded_success_port_allowed(target_system, requested_port, world_model):
        return requested_port, requested_service

    candidates = [
        port
        for port in _BASELINE_SUCCESS_FALLBACK_PORTS
        if _nmap_target_exposes_port(port, target_system)
        and port not in _BASELINE_GUARDED_SUCCESS_PORTS
    ]
    if not candidates:
        return None
    fallback_port = rng.choice(candidates)
    return fallback_port, _baseline_service_for_success_port(fallback_port)


def _baseline_success_target_for_guarded_port(
    systems: list[System],
    source_system: System,
    target_system: System | None,
    requested_port: int,
    rng: random.Random,
    world_model: WorldModel | None = None,
) -> System | None:
    """Return a target that can plausibly accept a guarded successful connection."""
    if requested_port not in _BASELINE_GUARDED_SUCCESS_PORTS:
        return target_system
    if (
        target_system is not None
        and target_system.ip != source_system.ip
        and target_system.hostname.casefold() != source_system.hostname.casefold()
        and _baseline_guarded_success_port_allowed(
            target_system,
            requested_port,
            world_model,
        )
    ):
        return target_system

    candidates = [
        system
        for system in systems
        if system.ip != source_system.ip
        and system.hostname.casefold() != source_system.hostname.casefold()
        and _baseline_guarded_success_port_allowed(system, requested_port, world_model)
    ]
    if not candidates:
        return None
    return rng.choice(candidates)


def _baseline_smb_arrival_offsets(
    hostname: str,
    current_hour: datetime,
    interval_low: float,
    interval_high: float,
    generation_seed: int,
) -> tuple[float, ...]:
    """Plan bounded host-hour SMB opportunities independently of traversal."""
    from evidenceforge.generation.activity.host_activity_profiles import smb_arrival_profile

    profile = smb_arrival_profile()
    width = max(1, int(interval_high - interval_low))
    interval = max(1.0, interval_low + _stable_seed(f"smb_iv_{hostname}") % width)
    expected = 3600.0 / interval
    beta = 1.0 / profile.excitation_decay_seconds
    alpha = beta * profile.branching_ratio
    arrival_rng = random.Random(
        _stable_seed(
            f"baseline_smb_arrivals:{generation_seed}:{hostname}:{ensure_utc(current_hour).isoformat()}"
        )
    )
    offsets, _state = hawkes_timestamps(
        num_events=math.ceil(expected * profile.candidate_ceiling_multiplier)
        + profile.minimum_candidate_ceiling,
        duration=3600.0,
        mu=(1.0 - profile.branching_ratio) / interval,
        alpha=alpha,
        beta=beta,
        rng=arrival_rng,
    )
    return tuple(offsets)


def _ntp_sync_interval_seconds(
    hostname: str,
    ntp_ip: str,
    sequence: int,
    poll_seconds: int,
) -> float:
    """Return the next observed NTP sync interval for a client/server association."""
    poll = max(300, poll_seconds)
    rng = random.Random(_stable_seed(f"ntp_interval:{hostname}:{ntp_ip}:{sequence}"))
    interval = poll * rng.uniform(0.82, 1.18)
    if rng.random() < 0.10:
        interval += poll * rng.uniform(0.35, 1.25)
    if rng.random() < 0.05:
        interval = max(300.0, poll * rng.uniform(0.45, 0.80))
    return max(300.0, interval)


def _dns_query_seconds_for_hour(
    hostname: str,
    hour_start_sec: float,
    interval_seconds: int,
    rng: random.Random,
) -> list[float]:
    """Return DNS observation times inside one half-open generation hour.

    Jitter models whether a nominal periodic lookup is observed in the current
    generation pass. Candidates whose jitter crosses an hour boundary are
    omitted instead of being clamped to that boundary.
    """

    hour_end_sec = hour_start_sec + 3600
    phase = _stable_seed(f"dns_ph_{hostname}") % interval_seconds
    scheduled_second = phase
    while scheduled_second < hour_start_sec:
        scheduled_second += interval_seconds

    observed_seconds: list[float] = []
    while scheduled_second < hour_end_sec:
        observed_second = scheduled_second + rng.gauss(0, interval_seconds * 0.02)
        if hour_start_sec <= observed_second < hour_end_sec:
            observed_seconds.append(observed_second)
        scheduled_second += interval_seconds
    return observed_seconds


def _ntp_observed_second(
    hostname: str,
    ntp_ip: str,
    sequence: int,
    scheduled_second: float,
) -> float:
    """Return a small source-observation offset for an NTP sync."""
    rng = random.Random(_stable_seed(f"ntp_observed:{hostname}:{ntp_ip}:{sequence}"))
    return scheduled_second + rng.uniform(-1.5, 2.5)


def _ntp_sync_seconds_for_hour(
    hostname: str,
    ntp_ip: str,
    generation_epoch: datetime,
    current_hour: datetime,
    poll_seconds: int,
) -> list[float]:
    """Return observed NTP sync seconds from generation epoch for one hour."""
    hour_start_sec = (current_hour - generation_epoch).total_seconds()
    hour_end_sec = hour_start_sec + 3600
    phase_rng = random.Random(_stable_seed(f"ntp_phase:{hostname}:{ntp_ip}:{poll_seconds}"))
    scheduled_second = phase_rng.uniform(0, min(3600, poll_seconds))
    sequence = 0
    max_interval = poll_seconds * 2.45
    if scheduled_second < hour_start_sec:
        skip_count = max(0, int((hour_start_sec - scheduled_second) // max_interval) - 2)
        for _ in range(skip_count):
            scheduled_second += _ntp_sync_interval_seconds(
                hostname,
                ntp_ip,
                sequence,
                poll_seconds,
            )
            sequence += 1
    while scheduled_second < hour_start_sec:
        scheduled_second += _ntp_sync_interval_seconds(
            hostname,
            ntp_ip,
            sequence,
            poll_seconds,
        )
        sequence += 1

    observed_seconds: list[float] = []
    while scheduled_second < hour_end_sec:
        observed_second = _ntp_observed_second(
            hostname,
            ntp_ip,
            sequence,
            scheduled_second,
        )
        if hour_start_sec <= observed_second < hour_end_sec:
            observed_seconds.append(observed_second)
        scheduled_second += _ntp_sync_interval_seconds(
            hostname,
            ntp_ip,
            sequence,
            poll_seconds,
        )
        sequence += 1
    return observed_seconds


def _ntp_sync_seconds_for_hour_from_state(
    hostname: str,
    ntp_ip: str,
    hour_start_sec: float,
    poll_seconds: int,
    state: dict[str, float | int],
) -> list[float]:
    """Return observed NTP sync seconds for one hour using carried scheduler state."""
    hour_end_sec = hour_start_sec + 3600
    scheduled_second = float(state["scheduled_second"])
    sequence = int(state["sequence"])

    while scheduled_second < hour_start_sec:
        scheduled_second += _ntp_sync_interval_seconds(
            hostname,
            ntp_ip,
            sequence,
            poll_seconds,
        )
        sequence += 1

    observed_seconds: list[float] = []
    while scheduled_second < hour_end_sec:
        observed_second = _ntp_observed_second(
            hostname,
            ntp_ip,
            sequence,
            scheduled_second,
        )
        if hour_start_sec <= observed_second < hour_end_sec:
            observed_seconds.append(observed_second)
        scheduled_second += _ntp_sync_interval_seconds(
            hostname,
            ntp_ip,
            sequence,
            poll_seconds,
        )
        sequence += 1

    state["scheduled_second"] = scheduled_second
    state["sequence"] = sequence
    return observed_seconds


def _gpo_refresh_interval_seconds(hostname: str, sequence: int) -> float:
    """Return a stable host/sequence-specific Group Policy refresh interval."""

    config = group_policy_refresh_config()
    minimum = max(30, int(config.get("interval_minutes_min", 60))) * 60
    maximum = max(minimum, int(config.get("interval_minutes_max", 120)) * 60)
    rng = random.Random(_stable_seed(f"gpo_refresh_interval:{hostname}:{sequence}"))
    return rng.uniform(minimum, maximum)


def _gpo_refresh_occurrences_for_hour(
    hostname: str,
    hour_start_sec: float,
    state: dict[str, float | int],
) -> list[tuple[float, int]]:
    """Return scheduled GPO refreshes for one hour using durable host state."""

    hour_end_sec = hour_start_sec + 3600
    scheduled_second = float(state["scheduled_second"])
    sequence = int(state["sequence"])
    while scheduled_second < hour_start_sec:
        scheduled_second += _gpo_refresh_interval_seconds(hostname, sequence)
        sequence += 1

    occurrences: list[tuple[float, int]] = []
    while scheduled_second < hour_end_sec:
        occurrences.append((scheduled_second, sequence))
        scheduled_second += _gpo_refresh_interval_seconds(hostname, sequence)
        sequence += 1

    state["scheduled_second"] = scheduled_second
    state["sequence"] = sequence
    return occurrences


def _gpo_refresh_command_line(hostname: str, sequence: int) -> str:
    """Return a data-driven, stable command morphology for one visible refresh."""

    raw_profiles = group_policy_refresh_config().get("command_profiles", [])
    profiles = [
        profile
        for profile in raw_profiles
        if isinstance(profile, dict)
        and isinstance(profile.get("command_line"), str)
        and profile["command_line"]
        and isinstance(profile.get("weight"), int)
        and profile["weight"] > 0
    ]
    if not profiles:
        return "gpupdate.exe"
    rng = random.Random(_stable_seed(f"gpo_refresh_command:{hostname}:{sequence}"))
    return rng.choices(
        [str(profile["command_line"]) for profile in profiles],
        weights=[int(profile["weight"]) for profile in profiles],
        k=1,
    )[0]


def _dhcp_renewal_epochs_for_hour(
    *,
    last_renewal: float,
    renewal_interval: float,
    current_hour: datetime,
    next_renewal: float | None = None,
    renewal_interval_factory: Callable[[], float] | None = None,
) -> tuple[list[tuple[float, float]], float, float | None]:
    """Return renewals due in an hour from evolving client timer state."""

    renewal_interval = max(60.0, renewal_interval)
    hour_start_epoch = current_hour.timestamp()
    hour_end_epoch = (current_hour + timedelta(hours=1)).timestamp()
    due: list[tuple[float, float]] = []
    schedule_anchor = last_renewal
    previous_visible_index: int | None = None
    pending_next_renewal: float | None = None

    max_iterations = max(
        8,
        int((hour_end_epoch - last_renewal) / renewal_interval) + 4,
    )
    for _ in range(max_iterations):
        if next_renewal is None:
            candidate_renewal = schedule_anchor + renewal_interval
        else:
            candidate_renewal = next_renewal
            next_renewal = None

        if candidate_renewal >= hour_end_epoch:
            if previous_visible_index is not None:
                previous_epoch = due[previous_visible_index][0]
                due[previous_visible_index] = (
                    previous_epoch,
                    max(60.0, candidate_renewal - previous_epoch),
                )
            pending_next_renewal = candidate_renewal
            break
        next_interval = (
            max(60.0, renewal_interval_factory())
            if renewal_interval_factory is not None
            else renewal_interval
        )
        if candidate_renewal >= hour_start_epoch:
            if previous_visible_index is not None:
                previous_epoch = due[previous_visible_index][0]
                due[previous_visible_index] = (
                    previous_epoch,
                    max(60.0, candidate_renewal - previous_epoch),
                )
            due.append((candidate_renewal, next_interval))
            previous_visible_index = len(due) - 1
        schedule_anchor = candidate_renewal
        renewal_interval = next_interval
    return due, schedule_anchor, pending_next_renewal


def _linux_baseline_session_initiator(
    user: str,
    *,
    rng: random.Random,
    system_type: str = "server",
) -> tuple[str, str, str]:
    """Return a plausible PAM initiator for ambient logind session noise."""
    if system_type == "server" or user == "root":
        service = "login"
    else:
        service = "gdm-password"
    app_name = service
    opener = "LOGIN(uid=0)" if service == "login" else "gdm(uid=0)"
    message = (
        f"pam_unix({service}:session): session opened for user "
        f"{user}(uid={_linux_uid_for_user(user)}) by {opener}"
    )
    return app_name, service, message


def _linux_ambient_logind_session_budget(system_type: str, rng: random.Random) -> int:
    """Return an hourly local-session budget independent of syslog volume."""
    probability = 0.04 if system_type == "server" else 0.28
    return int(rng.random() < probability)


def _extra_syslog_service_values(
    system_services: list[str] | None, fallback: list[str]
) -> list[str]:
    """Return safe service placeholder values for extra syslog sudo commands."""
    contextual: list[str] = []
    for service in system_services or []:
        normalized = service.strip().lower()
        if not normalized or normalized in {"dns-client", "systemd"} or "{" in normalized:
            continue
        if normalized == "ssh":
            normalized = "sshd"
        contextual.append(normalized)
    return contextual or fallback


def _render_extra_sudo_command_template(
    template: str,
    rng: random.Random,
    *,
    system_services: list[str] | None,
    fallback_services: list[str],
    params: dict[str, Any] | None = None,
) -> str:
    """Resolve a sudo command template with host-aware service names."""
    if "{" not in template:
        return template
    resolved_params = params or {}
    render_values: dict[str, str] = {}
    for _literal, field_name, _format_spec, _conversion in string.Formatter().parse(template):
        if not field_name:
            continue
        field = field_name.split(".", 1)[0].split("[", 1)[0]
        if field in render_values:
            continue
        if field == "service":
            pool = _extra_syslog_service_values(system_services, fallback_services)
        else:
            values = resolved_params.get(field, [])
            if isinstance(values, list):
                pool = [str(value) for value in values if str(value).strip()]
            elif isinstance(values, str) and values.strip():
                pool = [values]
            else:
                pool = []
        if pool:
            render_values[field] = rng.choice(pool)
    try:
        return template.format(**render_values)
    except (KeyError, IndexError, ValueError):
        return template


def _linux_baseline_pam_open_lead(rng: random.Random) -> timedelta:
    """Return lead time for ambient PAM open rows before logind records."""
    return timedelta(milliseconds=rng.randint(3000, 8000))


def _linux_baseline_pam_close_lead(rng: random.Random) -> timedelta:
    """Return lead time for ambient PAM close rows before logind removal records."""
    return timedelta(milliseconds=rng.randint(1200, 4200))


def _linux_sudo_command_runtime(command: str, rng: random.Random) -> timedelta:
    """Return a source-native sudo session runtime for one COMMAND value."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    exe = tokens[0].rsplit("/", 1)[-1].lower() if tokens else ""

    report_bounds = requested_report_lifetime(exe, command, os_category="linux")

    if report_bounds is not None or exe in {"vmstat", "iostat"}:
        numeric_args: list[float] = []
        for token in tokens[1:]:
            try:
                numeric_args.append(float(token))
            except ValueError:
                continue
        if len(numeric_args) >= 2:
            delay = max(0.25, numeric_args[-2])
            count = max(1.0, numeric_args[-1])
            base = 0.0 if report_bounds is not None else delay * count
            completion_bounds = report_bounds if report_bounds is not None else (0.18, 0.95)
            return timedelta(seconds=base + rng.uniform(*completion_bounds))
        if len(numeric_args) == 1:
            return timedelta(seconds=max(0.8, numeric_args[0]) + rng.uniform(0.2, 1.4))

    normalized = " ".join(tokens).lower()
    if any(marker in normalized for marker in ("apt-get", "apt list", "needrestart")):
        return timedelta(seconds=rng.uniform(3.5, 18.0))
    if any(marker in normalized for marker in ("systemctl restart", "service ") if marker):
        return timedelta(seconds=rng.uniform(2.5, 15.0))
    if "journalctl" in normalized or "find " in f" {normalized} ":
        return timedelta(seconds=rng.uniform(1.2, 9.5))
    if any(marker in normalized for marker in ("lsof", "iptables", "systemd-analyze")):
        return timedelta(seconds=rng.uniform(1.0, 6.5))
    if any(marker in normalized for marker in ("systemctl status", "systemctl list-")):
        return timedelta(seconds=rng.uniform(0.9, 5.5))
    if exe in {"df", "free", "ss", "lsblk", "tail", "grep", "du", "apt-cache"}:
        return timedelta(seconds=rng.uniform(0.35, 3.2))
    return timedelta(seconds=rng.uniform(0.25, 2.8))


def _linux_transient_syslog_pid(
    state_manager: Any,
    system_hostname: str,
    event_time: datetime,
    rng: random.Random,
) -> int:
    """Allocate a source-native PID for one short-lived Linux syslog invocation."""
    allocator = getattr(state_manager, "allocate_transient_linux_pid", None)
    if callable(allocator):
        return allocator(system_hostname, event_time)
    return rng.randint(1200, 9500)


def _sample_lock_duration(rng: random.Random, kind: str) -> timedelta:
    """Return a human-shaped workstation lock duration with non-minute texture."""
    if kind == "lunch":
        seconds = int(rng.triangular(22 * 60, 76 * 60, 43 * 60))
        seconds += rng.randint(-95, 125)
    else:
        bucket = rng.random()
        if bucket < 0.18:
            seconds = rng.randint(65, 260)
        elif bucket < 0.82:
            seconds = int(rng.triangular(4 * 60, 24 * 60, 9 * 60))
        else:
            seconds = int(rng.triangular(18 * 60, 52 * 60, 31 * 60))
        seconds += rng.randint(-35, 85)
    seconds = max(127, seconds)
    return timedelta(seconds=seconds, milliseconds=rng.randint(17, 987))


def _extra_syslog_limit_key(system_hostname: str, entry: dict[str, Any]) -> str:
    """Return the per-host generation-limit key for an extra syslog entry."""
    messages = entry.get("messages") if isinstance(entry.get("messages"), list) else []
    marker = "|".join(str(message) for message in messages[:2])
    return f"{system_hostname}:{entry.get('app', '<unknown>')}:{marker}"


def _extra_syslog_effective_limit(
    system: System,
    entry: dict[str, Any],
    window_start: datetime,
) -> int:
    """Return a stable host-conditioned admission limit for ambient syslog.

    Most program limits are literal safety caps. Ambient sudo, rsyslog health,
    and unattended upgrades are different: if every busy host saturates the
    same cap, the cap becomes a fleet-wide count fingerprint. Sample stable
    host/day targets beneath their configured ceilings.
    """
    configured_limit = int(entry.get("max_per_host_window", 0) or 0)
    app = entry.get("app")
    if app == "systemd-resolved" and configured_limit > 0:
        budgets = entry.get("episode_pair_budgets") or []
        valid_budgets = [
            int(value)
            for value in budgets
            if type(value) is int and value > 0 and int(value) * 2 <= configured_limit
        ]
        if valid_budgets:
            budget_seed = _stable_seed(f"resolved_episode_budget:{system.hostname}")
            return valid_budgets[budget_seed % len(valid_budgets)] * 2
    if configured_limit <= 0 or app not in {"sudo", "rsyslogd", "unattended-upgr"}:
        return configured_limit

    normalized_start = ensure_utc(window_start)
    system_type = (system.type or "workstation").lower()
    roles = ",".join(sorted(str(role).lower() for role in (system.roles or [])))
    target_rng = random.Random(
        _stable_seed(
            f"extra_syslog_{app}_target:"
            f"{system.hostname}:{system_type}:{roles}:{normalized_start.date().isoformat()}"
        )
    )
    if app == "unattended-upgr":
        zero_probability = 0.12 if system_type == "server" else 0.45
        median_fraction = 0.38 if system_type == "server" else 0.20
    elif app == "rsyslogd":
        zero_probability = 0.02 if system_type == "server" else 0.08
        median_fraction = 0.72 if system_type == "server" else 0.48
    else:
        zero_probability = 0.04 if system_type == "server" else 0.14
        median_fraction = 0.52 if system_type == "server" else 0.30
    if target_rng.random() < zero_probability:
        return 0

    role_factor = min(1.22, 1.0 + (0.035 * len(system.roles or [])))
    sampled_fraction = target_rng.lognormvariate(math.log(median_fraction), 0.48)
    target = round(configured_limit * sampled_fraction * role_factor)
    return max(1, min(configured_limit, target))


def _extra_syslog_arrival_offsets(
    system: System,
    entry: dict[str, Any],
    window_start: datetime,
    window_end: datetime,
    sampler: TimingSampler,
) -> tuple[float, ...] | None:
    """Plan optional bounded-noise opportunities without consuming admission state.

    The count is a binomial target beneath the cap. Sorted timing draws make the
    next admitted ordinal eligible throughout the window rather than at its start.
    Actual selection opportunities may leave part of this target unobserved.
    """
    probability = entry.get("window_occurrence_probability")
    if probability is None:
        return None
    ceiling = int(entry.get("max_per_host_window", 0) or 0)
    span = (ensure_utc(window_end) - ensure_utc(window_start)).total_seconds()
    if ceiling <= 0 or span <= 0:
        return ()
    key = _extra_syslog_limit_key(system.hostname, entry)
    identity = f"{key}:{ensure_utc(window_start).isoformat()}:{span}"
    count_rng = random.Random(
        _stable_seed(f"syslog_window_count:{sampler.generation_seed}:{identity}")
    )
    target = sum(count_rng.random() < float(probability) for _ in range(ceiling))
    mode = float(entry.get("window_arrival_mode", 0.5))
    distribution = TriangularDistribution(minimum=0.0, mode=span * mode, maximum=span)
    return tuple(
        sorted(
            sampler.sample_value(
                distribution,
                relationship_key="baseline.syslog.bounded_window_arrival",
                scope=TimingScope(
                    stable_id=identity, host=system.hostname, source="syslog", ordinal=i
                ),
                sample_key="arrival_offset_seconds",
            )
            for i in range(target)
        )
    )


def _session_started_by(session: Any, time: datetime) -> bool:
    """Return whether a session exists at the given activity time."""
    session_start = session.start_time
    if session_start.tzinfo is None:
        session_start = session_start.replace(tzinfo=UTC)
    else:
        session_start = session_start.astimezone(UTC)
    activity_time = time.replace(tzinfo=UTC) if time.tzinfo is None else time.astimezone(UTC)
    return session_start <= activity_time


def _eligible_for_hourly_module_load(proc: Any, time: datetime) -> bool:
    """Return whether broad hourly DLL noise may attach to a process at ``time``."""
    if "\\" not in proc.image or proc.start_time > time:
        return False
    lifetime = _windows_foreground_lifetime(proc.image, proc.command_line)
    if lifetime is None:
        return True
    max_follow_on = proc.start_time + timedelta(seconds=lifetime[1] + 5.0)
    return time <= max_follow_on


def _bounded_lognormal_seconds(
    rng: random.Random,
    *,
    minimum: float,
    median: float,
    p95: float,
    maximum: float,
) -> float:
    """Return a bounded heavy-tailed duration in seconds."""
    sigma = max(0.18, math.log(max(p95, median + 1.0) / max(median, 1.0)) / 1.645)
    sample = rng.lognormvariate(math.log(max(median, 1.0)), sigma)
    if rng.random() < 0.08:
        sample *= rng.uniform(1.2, 2.6)
    return max(minimum, min(sample, maximum))


def _windows_background_process_lifetime_seconds(
    image: str,
    command_line: str,
    rng: random.Random,
) -> float | None:
    """Return a source-native background Windows process lifetime when bounded."""
    foreground_lifetime = _windows_foreground_lifetime(image, command_line)
    if foreground_lifetime is not None:
        return rng.uniform(*foreground_lifetime)

    exe_name = image.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
    command = command_line.lower()
    if exe_name == "mpcmdrun.exe":
        if "-signatureupdate" in command:
            return _bounded_lognormal_seconds(
                rng, minimum=4.0, median=28.0, p95=180.0, maximum=420.0
            )
        return _bounded_lognormal_seconds(
            rng, minimum=90.0, median=480.0, p95=1800.0, maximum=3600.0
        )
    if exe_name == "cleanmgr.exe":
        return _bounded_lognormal_seconds(
            rng, minimum=35.0, median=260.0, p95=900.0, maximum=1500.0
        )
    if exe_name == "compattelrunner.exe":
        return _bounded_lognormal_seconds(rng, minimum=12.0, median=95.0, p95=420.0, maximum=900.0)
    if exe_name in {"hpimageassistant.exe", "dcu-cli.exe"}:
        return _bounded_lognormal_seconds(
            rng, minimum=45.0, median=420.0, p95=1800.0, maximum=3600.0
        )
    if exe_name in {
        "adobearm.exe",
        "adobearmservice.exe",
        "dropboxupdate.exe",
        "googleupdate.exe",
        "zoomupdate.exe",
        "onedrivestandaloneupdater.exe",
        "usoclient.exe",
    }:
        return _bounded_lognormal_seconds(rng, minimum=4.0, median=45.0, p95=360.0, maximum=900.0)
    if exe_name == "tiworker.exe":
        return _bounded_lognormal_seconds(
            rng, minimum=90.0, median=900.0, p95=3600.0, maximum=7200.0
        )
    if exe_name == "wsqmcons.exe":
        return _bounded_lognormal_seconds(rng, minimum=2.0, median=12.0, p95=75.0, maximum=180.0)
    if exe_name == "taskhostw.exe":
        return _bounded_lognormal_seconds(rng, minimum=2.0, median=35.0, p95=300.0, maximum=900.0)
    if exe_name == "conhost.exe":
        return _bounded_lognormal_seconds(rng, minimum=1.0, median=18.0, p95=240.0, maximum=900.0)
    if exe_name == "dllhost.exe":
        return _bounded_lognormal_seconds(rng, minimum=3.0, median=75.0, p95=900.0, maximum=3600.0)
    if exe_name == "wmiprvse.exe":
        return _bounded_lognormal_seconds(
            rng, minimum=30.0, median=420.0, p95=5400.0, maximum=14400.0
        )
    return None


def _windows_stale_process_target_lifetime(
    image: str,
    command_line: str,
    rng: random.Random,
) -> float:
    """Return a broad target lifetime for stale Windows process cleanup."""
    bounded = _windows_background_process_lifetime_seconds(image, command_line, rng)
    if bounded is not None:
        return bounded

    exe_name = image.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
    if exe_name in {"chrome.exe", "firefox.exe", "msedge.exe", "outlook.exe", "teams.exe"}:
        return _bounded_lognormal_seconds(
            rng,
            minimum=20 * 60.0,
            median=3 * 3600.0,
            p95=9 * 3600.0,
            maximum=14 * 3600.0,
        )
    if exe_name in {"dropbox.exe", "onedrive.exe", "slack.exe", "zoom.exe", "code.exe"}:
        return _bounded_lognormal_seconds(
            rng,
            minimum=15 * 60.0,
            median=2.5 * 3600.0,
            p95=8 * 3600.0,
            maximum=12 * 3600.0,
        )
    return _bounded_lognormal_seconds(
        rng,
        minimum=10 * 60.0,
        median=90 * 60.0,
        p95=6 * 3600.0,
        maximum=10 * 3600.0,
    )


def _is_windows_singleton_service_image(image: str) -> bool:
    """Return whether an image is a configured singleton Windows service."""
    from evidenceforge.generation.activity.system_processes import (
        get_windows_singleton_service_paths,
    )

    normalized = image.replace("/", "\\").lower()
    exe_name = normalized.rsplit("\\", 1)[-1]
    return normalized in get_windows_singleton_service_paths().get(exe_name, set())


def _kernel_uptime_stamp(boot_uptime: float, scenario_start: datetime, timestamp: datetime) -> str:
    """Return source-native kernel monotonic uptime for a syslog timestamp."""
    event_time = timestamp if timestamp.tzinfo is not None else timestamp.replace(tzinfo=UTC)
    start_time = (
        scenario_start if scenario_start.tzinfo is not None else scenario_start.replace(tzinfo=UTC)
    )
    uptime = boot_uptime + (event_time - start_time).total_seconds()
    return f"{uptime:.6f}"


def _session_logoff_time(
    session: Any,
    current_hour: datetime,
    planned_logoffs: dict[tuple[str, str], float] | None,
) -> datetime | None:
    """Return the planned visible logoff time for a session in this hour."""
    if not planned_logoffs:
        return None
    offset = planned_logoffs.get((session.system, session.logon_id))
    if offset is None:
        return None
    return current_hour + timedelta(seconds=offset)


def _session_activity_deadline(
    session: Any,
    current_hour: datetime,
    planned_logoffs: dict[tuple[str, str], float] | None,
) -> datetime:
    """Return the latest timestamp that may own user-mode session activity."""

    deadline = current_hour + timedelta(hours=1)
    logoff_time = _session_logoff_time(session, current_hour, planned_logoffs)
    if logoff_time is not None:
        deadline = min(deadline, logoff_time)

    end_plan = getattr(session, "end_plan", None)
    if end_plan is not None:
        canonical_end = end_plan.canonical_end
        canonical_end = (
            canonical_end.replace(tzinfo=UTC)
            if canonical_end.tzinfo is None
            else canonical_end.astimezone(UTC)
        )
        deadline = min(deadline, canonical_end)

    network_close_time = getattr(session, "network_close_time", None)
    if network_close_time is not None:
        network_close_time = (
            network_close_time.replace(tzinfo=UTC)
            if network_close_time.tzinfo is None
            else network_close_time.astimezone(UTC)
        )
        deadline = min(deadline, network_close_time)

    return deadline


def _session_active_at(
    session: Any,
    time: datetime,
    current_hour: datetime,
    planned_logoffs: dict[tuple[str, str], float] | None,
) -> bool:
    """Return whether a session should be used for activity at ``time``."""
    if not _session_started_by(session, time):
        return False
    activity_time = time.replace(tzinfo=UTC) if time.tzinfo is None else time.astimezone(UTC)
    return activity_time < _session_activity_deadline(session, current_hour, planned_logoffs)


def _dns_context_for_ids_signature(
    signature: dict[str, Any],
    rng: random.Random,
    *,
    ad_domain: str,
    dns_server_ip: str,
) -> Any | None:
    """Build canonical DNS payload for DNS IDS signatures."""
    dns_query = render_dns_query_template(signature, rng)
    if not dns_query:
        token = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(8))
        dns_query = f"host-{token}.{ad_domain}"

    from evidenceforge.events.contexts import DnsContext

    response_rng = random.Random(_stable_seed(f"ids_dns_response:{dns_query}"))
    tld = dns_query.lower().rstrip(".").rsplit(".", 1)[-1]
    odd_tld_outcomes: dict[str, tuple[tuple[str, int, list[str]], ...]] = {
        "bit": (
            ("NXDOMAIN", 3, []),
            ("NXDOMAIN", 3, []),
            ("NXDOMAIN", 3, []),
            ("SERVFAIL", 2, []),
            ("REFUSED", 5, []),
        ),
        "cloud": (
            ("NOERROR", 0, ["0.0.0.0"]),
            ("NOERROR", 0, ["0.0.0.0"]),
            ("NXDOMAIN", 3, []),
            ("NXDOMAIN", 3, []),
            ("SERVFAIL", 2, []),
        ),
        "tk": (
            ("NXDOMAIN", 3, []),
            ("NXDOMAIN", 3, []),
            ("SERVFAIL", 2, []),
            ("NOERROR", 0, ["0.0.0.0"]),
        ),
        "to": (
            ("NXDOMAIN", 3, []),
            ("NXDOMAIN", 3, []),
            ("SERVFAIL", 2, []),
            ("NOERROR", 0, ["0.0.0.0"]),
        ),
        "top": (
            ("NXDOMAIN", 3, []),
            ("NXDOMAIN", 3, []),
            ("SERVFAIL", 2, []),
            ("NOERROR", 0, ["0.0.0.0"]),
        ),
    }
    response_options = odd_tld_outcomes.get(tld)
    if response_options is None:
        rcode, rcode_num, answers = "NOERROR", 0, [_generate_random_external_ip(rng)]
    else:
        rcode, rcode_num, answers = response_rng.choice(response_options)
    is_internal = _dns_is_internal_name(dns_query, ad_domain)
    return DnsContext(
        query=dns_query,
        trans_id=rng.randint(1, 65535),
        qtype=1,
        query_type="A",
        rcode=rcode,
        rcode_num=rcode_num,
        answers=list(answers),
        TTLs=[
            float(
                _dns_base_ttl(
                    dns_query,
                    is_internal,
                )
            )
        ]
        if answers
        else [],
        rtt=_dns_rtt(rng, dns_server_ip),
    )


# Day-of-week intensity multipliers (0=Monday, 6=Sunday).
# Models weekly rhythm: Monday login storms, Friday early departures,
# weekend near-zero (only sysadmin/oncall personas active).
_DAY_OF_WEEK_MULTIPLIERS = {
    0: 1.15,  # Monday: login storms, catching up
    1: 1.05,  # Tuesday: peak productivity
    2: 1.05,  # Wednesday: peak productivity
    3: 1.00,  # Thursday: normal
    4: 0.85,  # Friday: early departures, lighter load
    5: 0.08,  # Saturday: near-zero
    6: 0.05,  # Sunday: near-zero
}

# Per-persona cluster configuration (legacy — used as fallback only)
PERSONA_CLUSTER_CONFIG = {
    "developer": {"cluster_size": (5, 15), "inter_gap_mean": 600},
    "executive": {"cluster_size": (2, 6), "inter_gap_mean": 300},
    "analyst": {"cluster_size": (4, 10), "inter_gap_mean": 480},
    "sysadmin": {"cluster_size": (3, 8), "inter_gap_mean": 360},
    "default": {"cluster_size": (3, 10), "inter_gap_mean": 420},
}

# Hawkes process parameters derived from risk_profile.
# No hardcoded persona names — new personas work automatically.
# Ratios tuned to produce CV > 1.0 for users with 30+ events.
_HAWKES_RISK_PARAMS = {
    "high": {"alpha_beta_ratio": 0.60, "beta": 0.06},  # moderate bursts, ~17s decay
    "medium": {"alpha_beta_ratio": 0.50, "beta": 0.07},  # mild bursts, ~14s decay
    "low": {"alpha_beta_ratio": 0.35, "beta": 0.10},  # gentle bursts, ~10s decay
}


def _pick_non_colliding_account_name(
    rng: random.Random,
    existing_accounts: set[str],
    base_names: list[str],
    max_numeric_suffix: int = 9,
) -> str:
    """Pick a synthetic account name that does not collide with scenario-defined accounts.

    Selection is deterministic for a given RNG state and never loops forever:
    1. Choose from unsuffixed base names when available.
    2. Fall back to deterministic underscore suffixes with a bounded search.
    """
    available = [candidate for candidate in base_names if candidate not in existing_accounts]
    if available:
        return rng.choice(available)

    for suffix in range(1, max_numeric_suffix + 1):
        for base_name in base_names:
            candidate = f"{base_name}_{suffix}"
            if candidate not in existing_accounts:
                return candidate

    for suffix in range(max_numeric_suffix + 1, 10_001):
        for base_name in base_names:
            candidate = f"{base_name}_{suffix}"
            if candidate not in existing_accounts:
                return candidate

    msg = "Unable to select non-colliding synthetic account name after bounded fallback search"
    raise ValueError(msg)


def _as_int(value: Any, default: int) -> int:
    """Return an integer config value or a default."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_probability(value: Any, default: float) -> float:
    """Return a clamped probability config value."""
    try:
        probability = float(value)
    except (TypeError, ValueError):
        probability = default
    return max(0.0, min(probability, 0.95))


def _weighted_interval_minutes(
    rng: random.Random,
    interval_ranges: list[dict[str, Any]],
) -> int:
    """Pick an interval in minutes from weighted config ranges."""
    ranges = [entry for entry in interval_ranges if isinstance(entry, dict)]
    if not ranges:
        ranges = [
            {"min_minutes": 55, "max_minutes": 95, "weight": 30},
            {"min_minutes": 105, "max_minutes": 155, "weight": 45},
            {"min_minutes": 170, "max_minutes": 260, "weight": 25},
        ]
    weights = [max(1, _as_int(entry.get("weight"), 1)) for entry in ranges]
    selected = rng.choices(ranges, weights=weights, k=1)[0]
    min_minutes = max(1, _as_int(selected.get("min_minutes"), 60))
    max_minutes = max(min_minutes, _as_int(selected.get("max_minutes"), min_minutes))
    return rng.randint(min_minutes, max_minutes)


def _scheduled_stale_failure_offsets(
    *,
    scenario_name: str,
    account_name: str,
    hostname: str,
    hour_idx: int,
    config: dict[str, Any],
) -> list[int]:
    """Return stale scheduled-credential failure offsets for this generation hour."""
    if hour_idx < 0:
        return []

    profile_key = f"sched_fail_profile:{scenario_name}:{account_name}:{hostname}"
    profile_rng = random.Random(_stable_seed(profile_key))
    first_min = max(0, _as_int(config.get("first_occurrence_seconds_min"), 0))
    first_max = max(first_min, _as_int(config.get("first_occurrence_seconds_max"), 2700))
    first_offset = profile_rng.randint(first_min, first_max)

    jitter_min = _as_int(config.get("jitter_seconds_min"), -420)
    jitter_max = max(jitter_min, _as_int(config.get("jitter_seconds_max"), 780))
    skip_probability = _as_probability(config.get("skip_probability"), 0.16)
    backoff_probability = _as_probability(config.get("backoff_probability"), 0.10)
    backoff_min = max(0, _as_int(config.get("backoff_seconds_min"), 900))
    backoff_max = max(backoff_min, _as_int(config.get("backoff_seconds_max"), 3600))
    interval_ranges = config.get("interval_ranges")
    if not isinstance(interval_ranges, list):
        interval_ranges = []

    window_start = hour_idx * 3600
    window_end = window_start + 3600
    offsets: list[int] = []
    nominal_second = first_offset
    occurrence_idx = 0
    while nominal_second < window_end + max(0, -jitter_min) + backoff_max:
        occurrence_rng = random.Random(_stable_seed(f"{profile_key}:occurrence:{occurrence_idx}"))
        observed_second = nominal_second + occurrence_rng.randint(jitter_min, jitter_max)
        if occurrence_rng.random() < backoff_probability:
            observed_second += occurrence_rng.randint(backoff_min, backoff_max)
        if (
            occurrence_rng.random() >= skip_probability
            and window_start <= observed_second < window_end
        ):
            offsets.append(int(observed_second - window_start))

        interval_minutes = _weighted_interval_minutes(occurrence_rng, interval_ranges)
        nominal_second += interval_minutes * 60
        occurrence_idx += 1
        if occurrence_idx > 10_000:
            break

    return sorted(set(offsets))


def _hawkes_params_from_persona(persona: Persona | None) -> dict:
    """Derive Hawkes kernel parameters from persona risk_profile.

    Returns dict with alpha_beta_ratio and beta. Caller computes:
        alpha = alpha_beta_ratio * beta
        mu = num_events / duration * (1 - alpha/beta)
    """
    risk = persona.risk_profile if persona and persona.risk_profile else "medium"
    return _HAWKES_RISK_PARAMS.get(risk, _HAWKES_RISK_PARAMS["medium"])


def _registry_writer_candidates(
    target: str,
    sys_pids: dict[str, int],
    desktop_user: str | None,
) -> list[tuple[int, str, str]]:
    """Choose plausible registry writer processes for a full target path."""
    key_lower = target.lower()

    def _candidate(pid_key: str, image: str, user: str = "SYSTEM") -> tuple[int, str, str] | None:
        pid = sys_pids.get(pid_key)
        if pid is None:
            return None
        return pid, image, user

    candidates: list[tuple[int, str, str] | None]
    if target.startswith(("HKCU\\", "HKU\\")):
        if desktop_user is None:
            return []
        if "\\microsoft\\office\\" in key_lower:
            # Office applications are foreground processes, not durable seeded
            # system processes. Their own process-side-effect path owns these writes.
            candidates = []
        elif "\\explorer\\" in key_lower or "\\windows\\shell\\" in key_lower:
            candidates = [
                _candidate("explorer", r"C:\Windows\explorer.exe", desktop_user),
            ]
        elif "\\internet settings\\" in key_lower:
            candidates = [
                _candidate("explorer", r"C:\Windows\explorer.exe", desktop_user),
            ]
        else:
            candidates = [
                _candidate("explorer", r"C:\Windows\explorer.exe", desktop_user),
                _candidate(
                    "runtime_broker",
                    r"C:\Windows\System32\RuntimeBroker.exe",
                    desktop_user,
                ),
            ]
    elif "windows defender\\exclusions" in key_lower:
        # Exclusion changes require an explicit administrative command. Defender
        # scan processes observe the policy; they do not author ambient changes.
        candidates = []
    elif "windows defender" in key_lower:
        candidates = [
            _candidate(
                "msmpeng", r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"
            ),
            _candidate(
                "mpcmdrun",
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\MpCmdRun.exe",
            ),
        ]
    elif "component based servicing" in key_lower:
        # CBS state is emitted only with a concrete TiWorker/TrustedInstaller
        # occurrence. Never fabricate that ownership through generic services.
        candidates = []
    elif "currentversion\\run" in key_lower and "securityhealthsystray" in key_lower:
        # This value is installed/configured by a concrete maintenance action;
        # no durable seeded process in the baseline owns an ambient rewrite.
        candidates = []
    elif any(
        marker in key_lower
        for marker in (
            "\\policies\\system",
            "\\firewallpolicy\\",
            "\\memory management",
        )
    ):
        candidates = [
            _candidate("svchost_local_system", r"C:\Windows\System32\svchost.exe"),
        ]
    elif "windowsupdate" in key_lower:
        candidates = [
            _candidate("svchost_wusvcs", r"C:\Windows\System32\svchost.exe"),
        ]
    elif "wbem" in key_lower or "cimom" in key_lower:
        candidates = [
            _candidate("wmiprvse", r"C:\Windows\System32\wbem\WmiPrvSE.exe", "NETWORK SERVICE"),
            _candidate("svchost_dcom", r"C:\Windows\System32\svchost.exe"),
        ]
    elif "schedule\\taskcache" in key_lower:
        candidates = [
            _candidate("taskhostw", r"C:\Windows\System32\taskhostw.exe"),
            _candidate("svchost_local_system", r"C:\Windows\System32\svchost.exe"),
        ]
    elif "installer" in key_lower or "uninstall" in key_lower or "app paths" in key_lower:
        candidates = [
            _candidate("msiexec", r"C:\Windows\System32\msiexec.exe"),
        ]
    elif "tcpip" in key_lower or "w32time" in key_lower or "netlogon" in key_lower:
        candidates = [
            _candidate("svchost_netsvcs", r"C:\Windows\System32\svchost.exe", "NETWORK SERVICE"),
            _candidate("services", r"C:\Windows\System32\services.exe"),
        ]
    else:
        candidates = [
            _candidate("services", r"C:\Windows\System32\services.exe"),
            _candidate("svchost_netsvcs", r"C:\Windows\System32\svchost.exe", "NETWORK SERVICE"),
            _candidate("dllhost", r"C:\Windows\System32\dllhost.exe"),
        ]

    return [candidate for candidate in candidates if candidate is not None]


def _materialize_registry_value_for_time(
    target: str,
    value: str,
    event_time: datetime,
    rng: random.Random,
) -> str:
    """Adjust time-like registry values so they cannot point after the event."""
    if "\\Office\\16.0\\Word\\Reading Locations\\" not in target or not target.endswith(
        "\\Datetime"
    ):
        return value
    prior_time = event_time - timedelta(minutes=rng.randint(2, 180), seconds=rng.randint(0, 59))
    return prior_time.strftime("%Y-%m-%dT%H:%M:%S")


def _is_dhcp_managed_registry_value(
    key: str,
    value_name: str,
    policy: dict[str, Any] | None = None,
) -> bool:
    """Return whether a registry value belongs to DHCP lease state."""
    if policy is None:
        from evidenceforge.generation.activity.endpoint_noise import registry_noise_config

        policy = registry_noise_config().get("dhcp_interface_values", {})
    key_lower = key.lower()
    if r"services\tcpip\parameters" not in key_lower:
        return False
    managed_names = {str(name).lower() for name in policy.get("value_names", [])}
    return value_name.lower() in managed_names


def _is_static_inventory_registry_value(key: str, value_name: str, policy: dict[str, Any]) -> bool:
    """Return whether a registry value describes static software inventory."""
    inventory_names = {str(name).lower() for name in policy.get("value_names", [])}
    key_substrings = [str(part).lower() for part in policy.get("key_substrings", [])]
    key_lower = key.lower()
    return value_name.lower() in inventory_names and any(
        part in key_lower for part in key_substrings
    )


def _system_suppresses_dhcp_registry_noise(system: Any, policy: dict[str, Any]) -> bool:
    """Return whether DHCP registry noise should be suppressed for this static host."""
    system_type = str(getattr(system, "type", "") or "").lower()
    roles = {str(role).lower() for role in (getattr(system, "roles", []) or [])}
    suppressed_types = {str(value).lower() for value in policy.get("suppress_system_types", [])}
    suppressed_roles = {str(value).lower() for value in policy.get("suppress_roles", [])}
    return system_type in suppressed_types or bool(roles.intersection(suppressed_roles))


def _ambient_registry_entry_allowed(
    system: Any,
    key: str,
    value_name: str,
    dhcp_state: dict[str, Any] | None,
    registry_cfg: dict[str, Any] | None = None,
) -> bool:
    """Return whether an ambient registry pool entry can emit for this host."""
    if registry_cfg is None:
        from evidenceforge.generation.activity.endpoint_noise import registry_noise_config

        registry_cfg = registry_noise_config()
    inventory_policy = registry_cfg.get("static_inventory_values", {})
    if inventory_policy.get("suppress_in_ambient_noise", True) and (
        _is_static_inventory_registry_value(key, value_name, inventory_policy)
    ):
        return False
    policy = registry_cfg.get("dhcp_interface_values", {})
    if not _is_dhcp_managed_registry_value(key, value_name, policy):
        return True
    if policy.get("emit_on_lease_events", True):
        return False
    if _system_suppresses_dhcp_registry_noise(system, policy):
        return False
    return bool(dhcp_state) if policy.get("require_dhcp_state", True) else True


def _windows_scheduled_task_offsets(
    current_hour: datetime,
    system: Any,
    rng: random.Random,
    count_multiplier: float = 1.0,
) -> list[float]:
    """Return config-driven Windows scheduled/background task offsets for this hour."""
    from evidenceforge.generation.activity.endpoint_noise import windows_scheduled_process_config

    cfg = windows_scheduled_process_config()
    count_min = max(0, int(cfg.get("count_min", 2)))
    count_max = max(count_min, int(cfg.get("count_max", 5)))
    count_min, count_max = scale_count_range(count_min, count_max, count_multiplier)
    start = max(0, min(3599, int(cfg.get("trigger_window_start_seconds", 90))))
    end = max(start + 1, min(3599, int(cfg.get("trigger_window_end_seconds", 3510))))
    spacing = max(1, int(cfg.get("slot_spacing_seconds", 300)))
    phase_window = max(1, int(cfg.get("host_phase_window_seconds", 900)))
    jitter_min = float(cfg.get("jitter_seconds_min", -42))
    jitter_max = float(cfg.get("jitter_seconds_max", 73))
    if jitter_min > jitter_max:
        jitter_min, jitter_max = jitter_max, jitter_min
    skip_probability = max(0.0, min(1.0, float(cfg.get("skip_probability", 0.08))))
    window_len = max(1, end - start)
    candidate_slots = list(range(0, max(1, window_len), spacing)) or [0]
    num_tasks = rng.randint(count_min, count_max) if count_max > 0 else 0
    num_tasks = min(num_tasks, len(candidate_slots))
    if num_tasks <= 0:
        return []

    host_phase = _stable_seed(
        f"task_phase:{system.hostname}:{current_hour.date().isoformat()}"
    ) % min(phase_window, window_len)
    selected_slots = sorted(rng.sample(candidate_slots, num_tasks))
    offsets: list[float] = []
    for slot in selected_slots:
        if rng.random() < skip_probability:
            continue
        offset = start + ((slot + host_phase) % window_len) + rng.uniform(jitter_min, jitter_max)
        offsets.append(max(float(start), min(float(end), offset)))
    return sorted(offsets)


# Synthetic SYSTEM user for baseline Event 8/10 generation
_SYSTEM_USER = User(
    username="SYSTEM",
    full_name="NT AUTHORITY\\SYSTEM",
    email="system@system.local",
)


_SCHEDULES_PATH = get_activity_directory() / "systemd_schedules.yaml"
_CACHED_SCHEDULES: list[dict[str, Any]] | None = None

_DAY_NAME_TO_INT = {
    "monday": 0,
    "tuesday": 1,
    "wednesday": 2,
    "thursday": 3,
    "friday": 4,
    "saturday": 5,
    "sunday": 6,
}

_DC_KERBEROS_MEMBER_SVC_DIST = (
    ("cifs", 52),
    ("host", 16),
    ("http", 12),
    ("ldap", 8),
    ("rpcss", 5),
    ("wsman", 4),
    ("termsrv", 3),
)
_DC_KERBEROS_LOCAL_SVC_DIST = (
    ("ldap", 42),
    ("cifs", 22),
    ("host", 18),
    ("DNS", 12),
    ("rpcss", 4),
    ("http", 2),
)
_KERBEROS_MEMBER_SERVICE_MARKERS = {
    "app-server",
    "crm",
    "exchange",
    "file-server",
    "iis",
    "mssql",
    "print",
    "sharepoint",
    "smb",
    "sql-server",
    "web",
    "web-server",
    "windows-search",
}


def _merge_systemd_schedules(default: dict, overlay: dict) -> dict:
    """Merge overlay systemd schedules into defaults (keyed by service name)."""
    result = dict(default)
    if "schedules" in overlay:
        result["schedules"] = merge_keyed_list(
            default.get("schedules", []),
            overlay["schedules"],
            key_field="service",
        )
    return result


def _load_systemd_schedules() -> list[dict[str, Any]]:
    """Load systemd/cron schedule definitions from YAML. Cached after first call."""
    global _CACHED_SCHEDULES
    if _CACHED_SCHEDULES is not None:
        return _CACHED_SCHEDULES

    data = load_with_overlay(
        _SCHEDULES_PATH, "activity/systemd_schedules.yaml", _merge_systemd_schedules
    )
    _CACHED_SCHEDULES = data.get("schedules", [])
    return _CACHED_SCHEDULES


def _deterministic_probability_enabled(key: str, probability: float | None) -> bool:
    """Return whether a stable per-key probability gate is enabled."""
    if probability is None:
        return True
    clamped = max(0.0, min(1.0, float(probability)))
    if clamped <= 0.0:
        return False
    if clamped >= 1.0:
        return True
    return (_stable_seed(key) % 10_000) / 10_000.0 < clamped


def _cron_shell_command_line(command: str) -> str:
    """Return a source-native shell command line for cron-executed commands."""
    return f"/bin/sh -c {shlex.quote(command)}"


def _resolve_cron_command(
    cron_commands: Any,
    *,
    is_rhel_like: bool,
) -> str | None:
    """Return the selected cron command when it is a non-empty string."""
    if not isinstance(cron_commands, dict):
        return None

    if is_rhel_like:
        command = cron_commands.get("rhel", cron_commands.get("all", ""))
    else:
        command = cron_commands.get("debian", cron_commands.get("all", ""))

    if not isinstance(command, str):
        return None

    stripped_command = command.strip()
    if not stripped_command:
        return None

    return stripped_command


def _cron_workload_process(
    command: str,
    is_rhel_like: bool,
) -> tuple[str, str, tuple[float, float]] | None:
    """Resolve the concrete workload process normally spawned by a cron shell."""
    command_lower = command.lower()
    if "debian-sa1" in command_lower:
        return "/usr/lib/sysstat/debian-sa1", "debian-sa1 1 1", (1.05, 2.4)
    if "logrotate" in command_lower:
        return "/usr/sbin/logrotate", "/usr/sbin/logrotate /etc/logrotate.conf", (0.8, 4.5)
    if "run-parts" in command_lower:
        process_path = "/usr/bin/run-parts" if not is_rhel_like else "/bin/run-parts"
        command_line = "run-parts --report /etc/cron.daily"
        if is_rhel_like:
            command_line = "run-parts /etc/cron.daily"
        return process_path, command_line, (1.0, 6.0)
    return None


def _schedule_applies_to_system(sched: dict[str, Any], system: Any, has_web_role: bool) -> bool:
    """Return whether a Linux schedule matches host role and service/package state."""
    if sched.get("execution_scope", "system") != "system":
        return False
    roles = {str(role).lower() for role in (getattr(system, "roles", []) or [])}
    services = {str(service).lower() for service in (getattr(system, "services", []) or [])}

    legacy_role = sched.get("role")
    if legacy_role:
        role = str(legacy_role).lower()
        if role == "web_server":
            if role not in roles and not has_web_role:
                return False
        elif role not in roles:
            return False

    required_roles = {str(role).lower() for role in (sched.get("roles") or [])}
    if required_roles and not roles.intersection(required_roles):
        return False

    excluded_roles = {str(role).lower() for role in (sched.get("exclude_roles") or [])}
    if excluded_roles and roles.intersection(excluded_roles):
        return False

    required_services = {str(service).lower() for service in (sched.get("services_any") or [])}
    if required_services and not services.intersection(required_services):
        return False

    service = sched.get("service", "")
    return _deterministic_probability_enabled(
        f"sched_host_enabled:{getattr(system, 'hostname', '')}:{service}",
        sched.get("host_probability"),
    )


def _machine_account_tgs_gap_ms(rng: random.Random, *, first: bool) -> int:
    """Return a realistic gap before machine-account service-ticket requests."""
    if first:
        roll = rng.random()
        if roll < 0.55:
            return rng.randint(120, 1_200)
        if roll < 0.90:
            return rng.randint(2_000, 45_000)
        return rng.randint(60_000, 900_000)
    roll = rng.random()
    if roll < 0.70:
        return rng.randint(500, 5_000)
    if roll < 0.95:
        return rng.randint(5_000, 60_000)
    return rng.randint(60_000, 600_000)


def _machine_account_ntlm_offset_seconds(tgt_offset_seconds: float, rng: random.Random) -> float:
    """Place baseline NTLM validation away from same-second Kerberos cycles."""
    candidate = rng.uniform(0, 3599)
    if abs(candidate - tgt_offset_seconds) < 2.0:
        direction = -1 if tgt_offset_seconds > 1800 else 1
        candidate = tgt_offset_seconds + direction * rng.uniform(30, 300)
    return max(0.0, min(3599.0, candidate))


def _dc_kerberos_cycle_range(multiplier: float) -> tuple[int, int]:
    """Return per-client DC Kerberos cycle bounds without letting DC roles explode volume."""
    return scale_count_range(1, 3, min(max(multiplier, 0.25), 2.5))


def _dc_kerberos_tgs_range(multiplier: float) -> tuple[int, int]:
    """Return service-ticket burst bounds for one machine-account Kerberos cycle."""
    return scale_count_range(1, 2, min(max(multiplier, 0.25), 1.5))


def _pick_dc_kerberos_service(rng: random.Random, *, target_is_dc: bool) -> str:
    """Pick a Kerberos service class with source-native skew instead of uniform buckets."""
    dist = _DC_KERBEROS_LOCAL_SVC_DIST if target_is_dc else _DC_KERBEROS_MEMBER_SVC_DIST
    values = [entry[0] for entry in dist]
    weights = [entry[1] for entry in dist]
    return rng.choices(values, weights=weights, k=1)[0]


def _pick_dc_kerberos_target(
    rng: random.Random,
    member_servers: list[str],
    dc_hostname: str,
) -> tuple[str, bool]:
    """Pick a service-ticket target, favoring member services over the DC itself."""
    if member_servers and rng.random() < 0.82:
        return rng.choice(member_servers), False
    return dc_hostname, True


def _is_kerberos_member_server(system: Any) -> bool:
    """Return whether a Windows host should receive routine machine-account TGS traffic."""
    host_type = str(getattr(system, "type", "")).lower()
    if host_type not in {"server", "workstation"}:
        return False
    services = {str(value).lower().replace("_", "-") for value in getattr(system, "services", [])}
    roles = {
        str(value).lower().replace("_", "-") for value in (getattr(system, "roles", None) or [])
    }
    return bool((services | roles) & _KERBEROS_MEMBER_SERVICE_MARKERS)


@dataclass(frozen=True, slots=True)
class _PersonaConnectionIntent:
    """One bounded hourly persona request, planned before network publication."""

    time: datetime
    seed: int
    session: ActiveSession
    user: User | None
    connection: dict[str, Any]
    destination_ip: str
    hostname: str | None
    session_deadline: datetime
    server_admin: bool


class BaselineMixin:
    """Mixin providing baseline activity generation methods."""

    # Make PERSONA_CLUSTER_CONFIG accessible as class attribute
    PERSONA_CLUSTER_CONFIG = PERSONA_CLUSTER_CONFIG

    def _baseline_profile_span(self, name: str) -> AbstractContextManager[None]:
        """Return an optional span for engines and minimal mixin test harnesses."""

        profiler = getattr(self, "profiler", None)
        if profiler is None:
            return nullcontext()
        return profiler.span(name)

    def _linux_snapd_message(self, hostname: str, rng: random.Random) -> str:
        """Return one stateful snapd baseline message for a Linux host.

        Change and task identifiers are durable snapd object identities. A
        terminal task may therefore be emitted only once, for the snap that
        owned the task when its change started.
        """
        if not hasattr(self, "_snapd_next_change_id"):
            self._snapd_next_change_id: dict[str, int] = {}
        if not hasattr(self, "_snapd_active_tasks"):
            self._snapd_active_tasks: dict[str, list[tuple[int, int, str]]] = {}

        active_tasks = self._snapd_active_tasks.setdefault(hostname, [])
        snap_names = (
            "core20",
            "core22",
            "lxd",
            "microk8s",
            "snapd-desktop-integration",
        )
        roll = rng.random()

        if active_tasks and roll < 0.32:
            change_id, task_id, snap_name = active_tasks.pop(0)
            return f"taskrunner.go:271: change {change_id} task {task_id} done for {snap_name}"

        if roll < 0.58:
            next_change_id = self._snapd_next_change_id.get(hostname)
            if next_change_id is None:
                next_change_id = 1000 + (_stable_seed(f"snapd_change:{hostname}") % 8000)
            self._snapd_next_change_id[hostname] = next_change_id + 1
            # A daemon allocates task IDs across changes. Reserve distinct
            # blocks for each durable change, including unobserved sibling tasks.
            task_slot = _stable_seed(f"snapd_task:{hostname}:{next_change_id}") % 8
            task_id = next_change_id * 8 + task_slot
            snap_name = rng.choice(snap_names)
            active_tasks.append((next_change_id, task_id, snap_name))
            return f"stateengine.go:150: state ensure starting change {next_change_id}"

        snap_name = rng.choice(snap_names)
        return rng.choice(
            (
                f"autorefresh.go:540: auto-refresh for {snap_name}: no updates found",
                f"daemon.go:460: gracefully waiting for hook {snap_name}.configure",
                f"snapmgr.go:523: refresh candidates checked for {snap_name}",
            )
        )

    def _storyline_account_lifecycle(self) -> dict[str, tuple[datetime | None, datetime | None]]:
        """Return storyline-created/deleted account lifecycle bounds by username."""
        cached = getattr(self, "_storyline_account_lifecycle_cache", None)
        if cached is not None:
            return cached

        created: dict[str, datetime] = {}
        deleted: dict[str, datetime] = {}
        for entry in getattr(self.scenario, "storyline", []):
            event_time = self._parse_storyline_time(entry.time)
            for spec in getattr(entry, "events", []):
                event_type = getattr(spec, "type", "")
                username = getattr(spec, "target_username", "")
                if not username:
                    continue
                key = username.lower()
                if event_type == "account_created":
                    created[key] = min(created.get(key, event_time), event_time)
                elif event_type == "account_deleted":
                    deleted[key] = min(deleted.get(key, event_time), event_time)

        lifecycle = {
            key: (created.get(key), deleted.get(key)) for key in set(created) | set(deleted)
        }
        self._storyline_account_lifecycle_cache = lifecycle
        return lifecycle

    def _service_account_available_at(self, username: str, when: datetime) -> bool:
        """Return whether baseline may use a service account at a given time."""
        created, deleted = self._storyline_account_lifecycle().get(
            username.lower(),
            (None, None),
        )
        if created is not None and when < created:
            return False
        if deleted is not None and when >= deleted:
            return False
        return True

    def _service_account_eligible_for_baseline_noise(self, username: str) -> bool:
        """Return whether generic baseline noise may use a durable service account."""

        return username.lower() not in self._storyline_account_lifecycle()

    def _service_account_delegation_owner_hostnames(
        self,
        svc_name: str,
        systems: list[System],
        config: dict[str, Any],
    ) -> set[str]:
        """Return the stable Windows hosts that own one account's automation."""
        caller = self._stable_service_account_delegation_choice(svc_name)
        allowed_types = {
            str(value).lower().replace("-", "_") for value in caller.get("system_types", [])
        }
        eligible = sorted(
            (
                system
                for system in systems
                if _get_os_category(system.os) == "windows"
                and (
                    not allowed_types
                    or str(getattr(system, "type", None) or "workstation").lower().replace("-", "_")
                    in allowed_types
                )
            ),
            key=lambda system: system.hostname,
        )
        if not eligible:
            return set()

        count_min = max(1, int(config.get("owner_host_count_min", 1)))
        count_max = max(count_min, int(config.get("owner_host_count_max", 2)))
        deployment = str(getattr(self.scenario.environment, "domain", None) or self.scenario.name)
        placement_rng = random.Random(
            _stable_seed(f"service_account_owner:{deployment}:{svc_name.lower()}")
        )
        count = min(len(eligible), placement_rng.randint(count_min, count_max))
        return {system.hostname for system in placement_rng.sample(eligible, count)}

    def _stable_service_account_delegation_choice(self, svc_name: str) -> dict[str, Any]:
        """Return one deployment-stable caller identity for a service account."""
        choices = getattr(self, "_service_account_delegation_choices", None)
        if choices is None:
            choices = {}
            self._service_account_delegation_choices = choices
        account_key = svc_name.lower()
        cached = choices.get(account_key)
        if cached is not None:
            return cached

        scenario = getattr(self, "scenario", None)
        deployment = str(
            getattr(getattr(scenario, "environment", None), "domain", None)
            or getattr(scenario, "name", "default")
        )
        caller_rng = random.Random(
            _stable_seed(f"service_account_caller:{deployment}:{account_key}")
        )
        choice = self._pick_service_account_delegation_process(svc_name, caller_rng)
        choices[account_key] = choice
        return choice

    def _service_account_delegation_time_for_hour(
        self,
        *,
        current_hour: datetime,
        svc_name: str,
        hostname: str,
        config: dict[str, Any],
    ) -> datetime | None:
        """Return a stable non-hourly automation occurrence in this hour, if any."""
        start = ensure_utc(self.start_time)
        hour_start = ensure_utc(current_hour)
        hour_end = hour_start + timedelta(hours=1)
        interval_min = max(60.0, float(config.get("interval_minutes_min", 150.0)))
        interval_max = max(interval_min, float(config.get("interval_minutes_max", 330.0)))
        first_min = max(0.0, float(config.get("first_occurrence_seconds_min", 300.0)))
        first_max = max(first_min, float(config.get("first_occurrence_seconds_max", 7200.0)))
        jitter_min = float(config.get("jitter_seconds_min", -240.0))
        jitter_max = max(jitter_min, float(config.get("jitter_seconds_max", 540.0)))

        schedule_rng = random.Random(
            _stable_seed(
                f"service_account_schedule:{self.scenario.name}:{svc_name.lower()}:{hostname}"
            )
        )
        interval_seconds = schedule_rng.uniform(interval_min, interval_max) * 60.0
        first_seconds = schedule_rng.uniform(first_min, min(first_max, interval_seconds))
        elapsed_end = (hour_end - start).total_seconds()
        max_sequence = max(0, math.ceil((elapsed_end - first_seconds) / interval_seconds) + 1)
        for sequence in range(max_sequence):
            base_seconds = first_seconds + sequence * interval_seconds
            jitter_rng = random.Random(
                _stable_seed(
                    f"service_account_jitter:{self.scenario.name}:{svc_name.lower()}:"
                    f"{hostname}:{sequence}"
                )
            )
            event_time = start + timedelta(
                seconds=base_seconds + jitter_rng.uniform(jitter_min, jitter_max)
            )
            if hour_start <= event_time < hour_end:
                return event_time
        return None

    def _pick_service_account_delegation_process(
        self,
        svc_name: str,
        rng: random.Random,
        system: System | None = None,
    ) -> dict[str, Any]:
        """Return a role-specific caller process for service-account 4648 noise."""
        fallback = {
            "image": r"C:\Windows\System32\taskhostw.exe",
            "command_line": "taskhostw.exe /Run",
            "parent_key": "svchost_netsvcs",
            "weight": 1,
        }
        config = service_account_delegation_config()
        profiles = config.get("caller_profiles", [])
        if not isinstance(profiles, list) or not profiles:
            return fallback

        account = svc_name.lower()
        matching_profiles: list[dict[str, Any]] = []
        fallback_profiles: list[dict[str, Any]] = []
        for profile in profiles:
            if not isinstance(profile, dict):
                continue
            terms = [str(term).lower() for term in profile.get("account_terms", [])]
            specific_terms = [term for term in terms if term != "svc"]
            if "svc" in terms:
                fallback_profiles.append(profile)
            if any(term and term in account for term in specific_terms):
                matching_profiles.append(profile)

        candidates = (
            matching_profiles
            or fallback_profiles
            or [profile for profile in profiles if isinstance(profile, dict)]
        )
        if not candidates:
            return fallback
        profile = rng.choices(
            candidates,
            weights=[max(1, int(profile.get("weight", 1))) for profile in candidates],
            k=1,
        )[0]
        processes = [
            process for process in profile.get("processes", []) if isinstance(process, dict)
        ]
        if system is not None:
            system_type = (
                str(getattr(system, "type", "workstation") or "workstation")
                .lower()
                .replace("-", "_")
            )
            processes = [
                process
                for process in processes
                if not process.get("system_types")
                or system_type
                in {
                    str(value).lower().replace("-", "_")
                    for value in process.get("system_types", [])
                }
            ]
        grouped_options: dict[str, set[str]] = {}
        for process in processes:
            group = str(process.get("compatibility_group") or "")
            option = str(process.get("compatibility_option") or "")
            if group and option:
                grouped_options.setdefault(group, set()).add(option)
        scenario = getattr(self, "scenario", None)
        deployment_key = str(
            getattr(getattr(scenario, "environment", None), "domain", None)
            or getattr(scenario, "name", "default")
        )
        selected_options = {
            group: random.Random(
                _stable_seed(f"software_deployment:{deployment_key}:{group}")
            ).choice(sorted(options))
            for group, options in grouped_options.items()
        }
        processes = [
            process
            for process in processes
            if not process.get("compatibility_group")
            or selected_options.get(str(process["compatibility_group"]))
            == str(process.get("compatibility_option") or "")
        ]
        if not processes:
            return fallback
        choice = rng.choices(
            processes,
            weights=[max(1, int(process.get("weight", 1))) for process in processes],
            k=1,
        )[0]
        image = str(choice.get("image", "")).strip()
        if not image:
            return fallback
        command_line = str(choice.get("command_line") or image)
        parent_key = str(choice.get("parent_key") or "services")
        return {
            "image": image,
            "command_line": command_line,
            "parent_key": parent_key,
            "system_types": list(choice.get("system_types") or []),
            "weight": max(1, int(choice.get("weight", 1))),
        }

    def _ensure_service_account_delegation_process(
        self,
        system: System,
        svc_name: str,
        time: datetime,
        sys_pids: dict[str, int],
        rng: random.Random,
        *,
        exclusive_end: datetime | None = None,
    ) -> tuple[str, int] | None:
        """Return a live caller process for benign service-account delegation."""
        stable_choices = getattr(self, "_service_account_delegation_choices", {})
        choice = stable_choices.get(svc_name.lower())
        if choice is None:
            choice = self._pick_service_account_delegation_process(svc_name, rng, system)
        image = choice["image"]
        normalized_image = image.replace("/", "\\").lower()
        command_line = str(choice.get("command_line") or image)
        bounded_lifetime = _windows_foreground_lifetime(image, command_line)
        candidates = []
        for proc in (
            []
            if bounded_lifetime is not None
            else self.state_manager.get_processes_on_system(system.hostname)
        ):
            if proc.start_time > time:
                continue
            if proc.username.upper() != "SYSTEM":
                continue
            if proc.image.replace("/", "\\").lower() == normalized_image:
                candidates.append(proc)
        if candidates:
            proc = max(candidates, key=lambda candidate: candidate.start_time)
            self.state_manager.set_current_time(time)
            self.state_manager.update_process_activity_time(system.hostname, proc.pid, time)
            return image, proc.pid

        parent_key = str(choice.get("parent_key") or "services")
        parent_pid = _require_seeded_windows_parent(
            sys_pids,
            parent_key,
            family="service_account_delegation",
        )
        process_time = time - timedelta(seconds=rng.uniform(5.0, 90.0))
        scenario_start = getattr(self, "start_time", None)
        if scenario_start is not None and process_time < scenario_start:
            process_time = time - timedelta(milliseconds=500)

        def generate_process() -> int:
            self.state_manager.set_current_time(time)
            return self.activity_generator.generate_system_process(
                system=system,
                time=process_time,
                process_name=image,
                command_line=command_line,
                parent_pid=parent_pid,
                username="SYSTEM",
                source_visible_by=(
                    time - timedelta(microseconds=1) if exclusive_end is not None else None
                ),
            )

        termination_time = None
        pid = generate_process() if bounded_lifetime is not None and exclusive_end is None else None
        if bounded_lifetime is not None:
            termination_time = time + timedelta(seconds=rng.uniform(*bounded_lifetime))
            if exclusive_end is not None and termination_time > exclusive_end:
                return None
        if pid is None:
            pid = generate_process()
        if bounded_lifetime is not None:
            assert termination_time is not None
            self.activity_generator.generate_system_process_termination(
                system=system,
                time=termination_time,
                pid=pid,
                process_name=image,
                parent_pid=parent_pid,
                username="SYSTEM",
            )
        return image, pid

    def _next_rsyslog_fd(self, hostname: str, rng: random.Random) -> int:
        """Return a small process-local fd for rsyslog daemon payloads."""
        fd_state = getattr(self, "_linux_rsyslog_fds", None)
        if fd_state is None:
            fd_state = {}
            self._linux_rsyslog_fds = fd_state
        current = fd_state.get(hostname)
        if current is None:
            current = 4 + (_stable_seed(f"rsyslog_fd_base:{hostname}") % 8)
        else:
            current += rng.choice([1, 1, 2])
            if current > 64:
                current = 4 + rng.randint(0, 8)
        fd_state[hostname] = current
        return current

    def _emit_linux_ambient_logind_session(
        self,
        *,
        system: System,
        time: datetime,
        current_hour: datetime,
        rng: random.Random,
        system_type: str,
        sys_pids: dict[str, int],
    ) -> None:
        """Emit one source-local logind lifecycle, right-censored at collection end."""

        sid = self.state_manager.next_linux_logind_session_id(system.hostname, rng, time)
        if system_type == "server":
            # Headless systems only get a rare, explicit local root console.
            user = "root"
        else:
            # Desktop sessions belong to the modeled workstation owner.
            user = system.assigned_user or "root"
        pam_app, pam_service, pam_open = _linux_baseline_session_initiator(
            user,
            rng=rng,
            system_type=system_type,
        )
        pam_open_time = time - _linux_baseline_pam_open_lead(rng)
        pam_pid = _linux_transient_syslog_pid(
            self.state_manager,
            system.hostname,
            pam_open_time,
            rng,
        )
        self.activity_generator.generate_syslog_event(
            system=system,
            time=pam_open_time,
            app_name=pam_app,
            message=pam_open,
            pid=pam_pid,
            facility=10,
        )
        self.activity_generator.generate_syslog_event(
            system=system,
            time=time,
            app_name="systemd-logind",
            message=f"New session {sid} of user {user}.",
            pid=sys_pids.get("logind", rng.randint(400, 800)),
            facility=10,
        )
        if rng.random() >= 0.65:
            return

        remove_time = time + timedelta(seconds=rng.randint(120, 5400))
        if not self._baseline_pass_admits(
            current_hour,
            start=time,
            end=remove_time,
        ):
            # This family owns source-local observations, not an ActiveSession.
            # The opening pair is therefore legitimate right-censored evidence.
            return
        self.activity_generator.generate_syslog_event(
            system=system,
            time=remove_time - _linux_baseline_pam_close_lead(rng),
            app_name=pam_app,
            message=f"pam_unix({pam_service}:session): session closed for user {user}",
            pid=pam_pid,
            facility=10,
        )
        self.activity_generator.generate_syslog_event(
            system=system,
            time=remove_time,
            app_name="systemd-logind",
            message=f"Removed session {sid}.",
            pid=sys_pids.get("logind", rng.randint(400, 800)),
            facility=10,
        )

    def _render_rsyslog_health_message(
        self,
        entry: dict[str, Any],
        hostname: str,
        rng: random.Random,
        route: _CanonicalSyslogRoute,
    ) -> str:
        """Render ambient rsyslog health from durable per-host queue state.

        State-changing reload, socket, worker, and retry messages are excluded
        from this ambient path; their evidence belongs to the corresponding
        service or configuration mutation.
        """

        from evidenceforge.generation.activity.extra_syslog import render_extra_syslog_message

        states = getattr(self, "_linux_rsyslog_health", None)
        if states is None:
            states = {}
            self._linux_rsyslog_health = states
        state = states.get(hostname)
        if state is None:
            seed = _stable_seed(f"rsyslog_health:{hostname}")
            state = {
                "checkpoint": 10_000 + (seed % 90_000),
                "pending": 2 + ((seed >> 12) % 35),
                "workers": 1 + ((seed >> 20) % 3),
            }
            states[hostname] = state

        processed = rng.randint(20, 850)
        arrivals = rng.randint(10, 900)
        state["checkpoint"] += min(processed, state["pending"] + arrivals)
        state["pending"] = max(0, min(4096, state["pending"] + arrivals - processed))
        return render_extra_syslog_message(
            entry,
            rng,
            positional_value=state["checkpoint"],
            system_services=[],
            values={
                "checkpoint": state["checkpoint"],
                "pending": state["pending"],
                "relay_target": route.receiver.ip,
                "worker_count": state["workers"],
            },
        )

    def _canonical_syslog_routes(self) -> dict[str, _CanonicalSyslogRoute]:
        """Return stable sender routes to explicitly syslog-capable receivers."""

        existing = getattr(self, "_syslog_transport_routes", None)
        if existing is not None:
            return existing

        systems = list(self.scenario.environment.systems)
        receivers = sorted(
            (
                system
                for system in systems
                if {str(role).casefold() for role in (system.roles or [])}
                & {"log_server", "syslog_server"}
                or {str(service).casefold() for service in (system.services or [])}
                & {"rsyslog", "rsyslogd", "syslog", "syslog-server"}
            ),
            key=lambda system: system.hostname.casefold(),
        )
        routes: dict[str, _CanonicalSyslogRoute] = {}
        for sender in systems:
            candidates = [receiver for receiver in receivers if receiver.ip != sender.ip]
            if not candidates:
                continue
            seed = _stable_seed(f"canonical_syslog_route:{sender.hostname}")
            receiver = candidates[seed % len(candidates)]
            protocol: Literal["tcp", "udp"] = "tcp" if (seed >> 11) % 5 == 0 else "udp"
            routes[sender.hostname] = _CanonicalSyslogRoute(
                sender=sender,
                receiver=receiver,
                protocol=protocol,
            )
        self._syslog_transport_routes = routes
        return routes

    def _syslog_forwarder_identity(self, sender: System) -> tuple[int, str]:
        """Return the seeded forwarding process for a canonical syslog sender."""

        system_pids = self._system_pids.get(sender.hostname, {})
        if _get_os_category(sender.os) == "linux":
            return system_pids.get("rsyslogd", -1), "/usr/sbin/rsyslogd"
        if _get_os_category(sender.os) == "macos":
            return system_pids.get("syslogd", -1), "/usr/sbin/syslogd"
        return (
            system_pids.get("svchost_net_svc", system_pids.get("svchost_netsvcs", -1)),
            r"C:\Windows\System32\svchost.exe",
        )

    def _emit_rsyslog_health_transport(
        self,
        *,
        current_hour: datetime,
        sender: System,
        time: datetime,
        route: _CanonicalSyslogRoute,
    ) -> bool:
        """Emit the canonical transport owned by one rsyslog forwarding-health row."""

        transport_rng = random.Random(
            _stable_seed(f"rsyslog_health_transport:{sender.hostname}:{time.isoformat()}")
        )
        duration = self.activity_generator.timing_runtime.sampler.sample_value(
            uniform_distribution(0.4, 6.0),
            relationship_key="baseline.syslog.health.transport_duration",
            scope=TimingScope(
                stable_id=f"rsyslog-health:{sender.hostname}:{time.isoformat()}",
                host=sender.hostname,
                source="syslog",
                lifecycle_id=f"{route.receiver.hostname}:{route.protocol}",
            ),
            sample_key="duration_seconds",
        )
        close_bound = self._baseline_network_close_bound_seconds(
            src_ip=sender.ip,
            dst_ip=route.receiver.ip,
            proto=route.protocol,
            dst_port=route.port,
            service="syslog",
            requested_duration_max=6.0,
            current_hour=current_hour,
            start=time,
            conn_state="",
            payload_bytes=1,
        )
        if not self._baseline_pass_admits(
            current_hour,
            start=time,
            end=time + timedelta(seconds=close_bound),
        ):
            return False

        forwarder_pid, forwarder_image = self._syslog_forwarder_identity(sender)
        self.state_manager.set_current_time(time)
        self.activity_generator.generate_connection(
            src_ip=sender.ip,
            dst_ip=route.receiver.ip,
            time=time,
            dst_port=route.port,
            proto=route.protocol,
            service="syslog",
            duration=duration,
            orig_bytes=transport_rng.randint(180, 3200),
            resp_bytes=0,
            source_system=sender,
            pid=forwarder_pid,
            process_image=forwarder_image,
            suppress_source_pid_inference=forwarder_pid <= 0,
        )
        return True

    def _render_systemd_resolved_message(
        self,
        entry: dict[str, Any],
        hostname: str,
        dns_server_ips: list[str],
        rng: random.Random,
        *,
        timestamp: datetime,
    ) -> str | None:
        """Render a native transition when the resolver episode admits it."""

        from evidenceforge.generation.activity.extra_syslog import render_extra_syslog_message

        states = getattr(self, "_linux_resolved_feature_states", None)
        if states is None:
            states = {}
            self._linux_resolved_feature_states = states
        state = states.get(hostname)
        if isinstance(state, tuple):
            # Normalize checkpoints written before resolver episodes tracked their index.
            state = {
                "phase": state[0],
                "dns_server": state[1],
                "episode_index": 0,
            }
        if state is None:
            state = {"phase": "full", "dns_server": "", "episode_index": 0}
        states[hostname] = state
        grace_by_server: dict[str, timedelta] = state.setdefault("grace_by_server", {})
        if state["phase"] == "degraded":
            dns_server = state["dns_server"]
            grace = grace_by_server.get(dns_server, _RESOLVED_MIN_FEATURE_GRACE)
            recovery_after = state.get("recovery_after")
            if recovery_after is None:
                # Older checkpoints lack the start of the existing resolver episode.
                state["recovery_after"] = timestamp + grace
                return None
            if timestamp <= recovery_after:
                return None
            message_index = 1
            state["phase"] = "full"
            state["episode_index"] += 1
            state.pop("recovery_after")
            grace_by_server[dns_server] = min(grace * 2, _RESOLVED_MAX_FEATURE_GRACE)
        else:
            if not dns_server_ips:
                return None
            message_index = 0
            episode_index = state["episode_index"]
            server_seed = _stable_seed(f"resolved_episode_server:{hostname}:{episode_index}")
            dns_server = dns_server_ips[server_seed % len(dns_server_ips)]
            state["phase"] = "degraded"
            state["dns_server"] = dns_server
            grace = grace_by_server.get(dns_server, _RESOLVED_MIN_FEATURE_GRACE)
            state["recovery_after"] = timestamp + grace
        messages = entry.get("messages") or []
        selected_entry = {**entry, "messages": [messages[message_index]]}
        return render_extra_syslog_message(
            selected_entry,
            rng,
            positional_value=0,
            system_services=[],
            values={"dns_server": dns_server, "degraded_feature_set": "UDP"},
        )

    def _linux_background_host_profile(
        self,
        entry: dict[str, Any],
        hostname: str,
    ) -> dict[str, Any]:
        """Return stable data-driven parameters for one host background daemon."""

        profiles = getattr(self, "_linux_background_host_profiles", None)
        if profiles is None:
            profiles = {}
            self._linux_background_host_profiles = profiles
        app = str(entry.get("app") or "unknown")
        key = f"{hostname}:{app}"
        existing = profiles.get(key)
        if existing is not None:
            return existing

        seed = _stable_seed(f"linux_background_profile:{key}")
        values: dict[str, Any] = {}
        parameter_profiles = entry.get("parameter_profiles") or []
        if parameter_profiles:
            selected = parameter_profiles[seed % len(parameter_profiles)]
            if isinstance(selected, dict):
                values.update({str(name): value for name, value in selected.items()})
        for index, (name, candidates) in enumerate((entry.get("params") or {}).items()):
            if candidates:
                values[str(name)] = candidates[(seed >> (index * 7 + 8)) % len(candidates)]
        profiles[key] = values
        return values

    def _next_dbus_bus_id(self, hostname: str, rng: random.Random) -> int:
        """Return a plausible monotonic system bus name suffix for one host."""
        bus_state = getattr(self, "_linux_dbus_bus_ids", None)
        if bus_state is None:
            bus_state = {}
            self._linux_dbus_bus_ids = bus_state
        current = bus_state.get(hostname)
        if current is None:
            current = 12 + (_stable_seed(f"dbus_bus_id_base:{hostname}") % 80)
        else:
            current += rng.choice([1, 1, 2, 3])
            if current > 980:
                current = 12 + rng.randint(0, 80)
        bus_state[hostname] = current
        return current

    def _choose_extra_syslog_sudo_command(
        self,
        entry: dict[str, Any],
        rng: random.Random,
        system: System,
    ) -> str | None:
        """Choose sudo COMMAND= text while avoiding cross-host command-pool fingerprints."""
        params = entry.get("params") or {}
        templates = [
            str(command)
            for command in params.get("sudo_command", [])
            if isinstance(command, str) and command.strip()
        ]
        if not templates:
            return None

        global_counts = getattr(self, "_extra_syslog_sudo_command_counts", None)
        if global_counts is None:
            global_counts = {}
            self._extra_syslog_sudo_command_counts = global_counts
        host_counts = getattr(self, "_extra_syslog_sudo_command_host_counts", None)
        if host_counts is None:
            host_counts = {}
            self._extra_syslog_sudo_command_host_counts = host_counts

        fallback_services = [
            str(service)
            for service in params.get("service", [])
            if isinstance(service, str) and service.strip()
        ]
        candidates: list[str] = []
        for _ in range(72):
            command = _render_extra_sudo_command_template(
                rng.choice(templates),
                rng,
                system_services=system.services,
                fallback_services=fallback_services,
                params=params,
            )
            candidates.append(command)
            if (
                host_counts.get((system.hostname, command), 0) < 1
                and global_counts.get(command, 0) < 4
            ):
                break
        else:
            command = min(
                candidates,
                key=lambda candidate: (
                    global_counts.get(candidate, 0),
                    host_counts.get((system.hostname, candidate), 0),
                    candidate,
                ),
            )

        global_counts[command] = global_counts.get(command, 0) + 1
        host_counts[(system.hostname, command)] = host_counts.get((system.hostname, command), 0) + 1
        return command

    def _linux_baseline_sudo_user(
        self,
        system: System,
        time: datetime,
    ) -> str:
        """Return a host-eligible interactive identity for ambient sudo activity.

        Sudo command templates describe terminal activity, so their invoking identity must
        already be eligible for an interactive session on the host. Workstations use their
        assigned owner. Servers prefer a modeled administrator who already has a live session,
        then fall back to one stable administrator for the host/day rather than cycling through
        service-account names from the source-local message vocabulary.
        """
        enabled_users = {
            user.username: user
            for user in self.scenario.environment.users
            if user.enabled and user.persona
        }
        assigned_user = (system.assigned_user or "").strip()
        if system.type == "workstation" and assigned_user in enabled_users:
            return assigned_user

        live_admins: list[str] = []
        for session in self.state_manager.get_sessions_on_system_at(system.hostname, time):
            user = enabled_users.get(session.username)
            if user is None or session.session_kind not in {"interactive", "ssh"}:
                continue
            if hasattr(self, "world_model") and not self.world_model.can_user_ssh_admin(
                user, system
            ):
                continue
            live_admins.append(user.username)
        if live_admins:
            candidates = sorted(set(live_admins))
            index = _stable_seed(
                f"linux_sudo_live_actor:{system.hostname}:{ensure_utc(time).isoformat()}"
            ) % len(candidates)
            return candidates[index]

        if hasattr(self, "world_model"):
            admin_users = self.world_model.get_ssh_admin_users(system)
        else:
            admin_users = [
                user
                for user in enabled_users.values()
                if (user.persona or "").lower() in {"sysadmin", "help_desk"}
            ]
        if admin_users:
            index = _stable_seed(
                f"linux_sudo_actor:{system.hostname}:{ensure_utc(time).date().isoformat()}"
            ) % len(admin_users)
            return admin_users[index].username
        return "root"

    def _journald_housekeeping_schedule(
        self,
        system: System,
        rng: random.Random,
    ) -> list[tuple[datetime, str]]:
        """Return low-frequency journald housekeeping messages for one host/window."""
        schedules = getattr(self, "_linux_journald_housekeeping_schedules", None)
        if schedules is None:
            schedules = {}
            self._linux_journald_housekeeping_schedules = schedules
        cached = schedules.get(system.hostname)
        if cached is not None:
            return cached

        start = (
            self.start_time
            if self.start_time.tzinfo is not None
            else self.start_time.replace(tzinfo=UTC)
        )
        end = (
            self.end_time if self.end_time.tzinfo is not None else self.end_time.replace(tzinfo=UTC)
        )
        window_seconds = max(0.0, (end - start).total_seconds())
        if window_seconds < 1800:
            schedules[system.hostname] = []
            return []

        host_rng = random.Random(_stable_seed(f"journald_housekeeping:{system.hostname}"))
        max_events = min(3, max(1, int(window_seconds // 7200) + 1))
        count_weights = [1, 4, 3, 1][: max_events + 1]
        count = host_rng.choices(range(max_events + 1), weights=count_weights, k=1)[0]
        if count <= 0:
            schedules[system.hostname] = []
            return []

        machine_id = self._machine_ids.get(system.hostname, "0" * 32)
        journal_type = host_rng.choice(["Runtime", "System"])
        max_size = host_rng.choice([256, 512, 1024, 2048, 4096])
        base_size = max_size * host_rng.uniform(0.12, 0.36)
        step = max_size * host_rng.uniform(0.025, 0.095)

        entries: list[tuple[datetime, str]] = []
        kinds = ["capacity", "rotation", "vacuum"]
        host_rng.shuffle(kinds)
        segment = window_seconds / count
        for idx in range(count):
            slot_start = idx * segment
            jitter_floor = min(segment * 0.18, 900.0)
            jitter_ceiling = max(jitter_floor + 1.0, segment * 0.55)
            offset = slot_start + host_rng.uniform(jitter_floor, jitter_ceiling)
            ts = start + timedelta(seconds=min(offset, window_seconds - 1.0))
            kind = kinds[idx % len(kinds)]
            if kind == "capacity":
                size = min(max_size * 0.78, base_size + (idx * step))
                free = max_size - size
                path = (
                    f"/run/log/journal/{machine_id}"
                    if journal_type == "Runtime"
                    else f"/var/log/journal/{machine_id}"
                )
                msg = (
                    f"{journal_type} Journal ({path}) is {size:.1f}M, "
                    f"max {max_size}M, {free:.1f}M free."
                )
            elif kind == "rotation":
                msg = "Rotating system journal."
            else:
                freed = host_rng.uniform(18.0, 240.0)
                msg = f"Vacuuming done, freed {freed:.1f}M of archived journals."
            entries.append((ts, msg))

        schedules[system.hostname] = sorted(entries, key=lambda item: item[0])
        return schedules[system.hostname]

    def _emit_journald_housekeeping(
        self,
        system: System,
        current_hour: datetime,
        rng: random.Random,
        sys_pids: dict[str, int],
    ) -> None:
        """Emit sparse journald housekeeping rows whose schedule falls in this hour."""
        emitted = getattr(self, "_linux_journald_housekeeping_emitted", None)
        if emitted is None:
            emitted = set()
            self._linux_journald_housekeeping_emitted = emitted
        pass_end = self._baseline_pass_end(current_hour)
        for ts, msg in self._journald_housekeeping_schedule(system, rng):
            key = (system.hostname, ts.isoformat(), msg)
            if key in emitted or ts < current_hour or ts >= pass_end:
                continue
            self.activity_generator.generate_syslog_event(
                system=system,
                time=ts,
                app_name="systemd-journald",
                message=msg,
                pid=sys_pids.get("journald", rng.randint(200, 500)),
            )
            emitted.add(key)

    def _polkit_session_pool(self, hostname: str, rng: random.Random) -> list[int]:
        """Return low, source-native session IDs that can represent pre-existing logind sessions."""
        pool_state = getattr(self, "_linux_polkit_session_pools", None)
        if pool_state is None:
            pool_state = {}
            self._linux_polkit_session_pools = pool_state
        pool = pool_state.get(hostname)
        if pool is None:
            base = 18 + (_stable_seed(f"polkit_session_base:{hostname}") % 160)
            pool = [base]
            for _ in range(3):
                pool.append(pool[-1] + rng.randint(1, 5))
            pool_state[hostname] = pool
        return pool

    def _new_polkit_agent(
        self,
        hostname: str,
        rng: random.Random,
        entry: dict[str, Any],
    ) -> dict[str, Any]:
        """Create source-local polkit agent state for one host."""
        params = entry.get("params") or {}
        process_paths = params.get("agent_process_path") or [
            "/usr/libexec/polkit-gnome-authentication-agent-1",
            "/usr/lib/polkit-gnome/polkit-gnome-authentication-agent-1",
            "/usr/libexec/kf5/polkit-kde-authentication-agent-1",
        ]
        return {
            "session_id": rng.choice(self._polkit_session_pool(hostname, rng)),
            "bus_id": self._next_dbus_bus_id(hostname, rng),
            "process_path": rng.choice(process_paths),
        }

    @staticmethod
    def _polkit_action_process_paths() -> dict[str, tuple[str, ...]]:
        """Return source-native process candidates for common polkit action families."""
        return {
            "org.freedesktop.systemd1.manage-units": (
                "/usr/bin/systemctl",
                "/usr/bin/systemctl",
                "/usr/bin/loginctl",
            ),
            "org.freedesktop.login1.reboot": (
                "/usr/bin/systemctl",
                "/usr/bin/loginctl",
            ),
            "org.freedesktop.packagekit.system-update": (
                "/usr/lib/packagekit/packagekitd",
                "/usr/bin/pkcon",
            ),
            "org.freedesktop.NetworkManager.settings.modify.system": (
                "/usr/bin/nmcli",
                "/usr/sbin/NetworkManager",
            ),
            "org.freedesktop.timedate1.set-timezone": ("/usr/bin/timedatectl",),
        }

    def _polkit_action_profile(
        self,
        entry: dict[str, Any],
        rng: random.Random,
    ) -> tuple[str, str]:
        """Choose a coherent action/process pair for a polkit authorization message."""
        params = entry.get("params") or {}
        allowed = {str(item) for item in params.get("action_id", [])}
        profiles = [
            (action, process)
            for action, processes in self._polkit_action_process_paths().items()
            if not allowed or action in allowed
            for process in processes
        ]
        if not profiles:
            action = rng.choice(
                params.get("action_id") or ["org.freedesktop.systemd1.manage-units"]
            )
            process = rng.choice(params.get("process_path") or ["/usr/bin/systemctl"])
            return str(action), str(process)
        return rng.choice(profiles)

    def _polkit_action_profile_for_system(
        self,
        entry: dict[str, Any],
        rng: random.Random,
        system: Any,
    ) -> tuple[str, str]:
        """Choose an action that respects durable host configuration state."""
        action_id, process_path = self._polkit_action_profile(entry, rng)
        if action_id != "org.freedesktop.timedate1.set-timezone":
            return action_id, process_path

        mutated_hosts = getattr(self, "_linux_timezone_mutation_hosts", set())
        if system.type == "workstation" and system.hostname not in mutated_hosts:
            return action_id, process_path

        params = entry.get("params") or {}
        alternatives = [
            (candidate_action, candidate_process)
            for candidate_action, processes in self._polkit_action_process_paths().items()
            if candidate_action != "org.freedesktop.timedate1.set-timezone"
            and (
                not params.get("action_id")
                or candidate_action in {str(item) for item in params["action_id"]}
            )
            for candidate_process in processes
        ]
        if alternatives:
            return rng.choice(alternatives)
        return "org.freedesktop.systemd1.manage-units", "/usr/bin/systemctl"

    def _polkit_process_start_ticks(
        self,
        hostname: str,
        process_id: int,
        timestamp: datetime,
    ) -> str:
        """Return Linux clock ticks since boot for a polkit unix-process subject."""
        event_time = timestamp if timestamp.tzinfo is not None else timestamp.replace(tzinfo=UTC)
        boot_time = None
        get_boot_time = getattr(self.state_manager, "get_boot_time", None)
        if callable(get_boot_time):
            boot_time = get_boot_time(hostname)

        if boot_time is not None:
            boot = boot_time if boot_time.tzinfo is not None else boot_time.replace(tzinfo=UTC)
            uptime_seconds = max(60.0, (event_time - boot).total_seconds())
        else:
            boot_uptime = getattr(self, "_kernel_boot_uptimes", {}).get(hostname)
            uptime_seconds = (
                float(boot_uptime)
                if boot_uptime is not None
                else float(
                    3 * 86400 + (_stable_seed(f"polkit_boot_uptime:{hostname}") % (27 * 86400))
                )
            )

        rng = random.Random(
            _stable_seed(f"polkit_process_start:{hostname}:{process_id}:{event_time.isoformat()}")
        )
        max_age_seconds = max(0.05, min(900.0, uptime_seconds - 0.01))
        age_seconds = min(
            max_age_seconds,
            max(0.02, rng.lognormvariate(math.log(2.0), 0.85)),
        )
        start_ticks = int((uptime_seconds - age_seconds) * 100) + rng.randint(0, 99)
        return str(max(100, start_ticks))

    def _polkit_action_command_line(
        self,
        action_id: str,
        process_path: str,
        rng: random.Random,
        system: Any,
    ) -> str:
        """Return a plausible command line for a polkit-authorized process."""
        executable = process_path.rsplit("/", 1)[-1]
        if executable == "timedatectl":
            timezone_state = getattr(self, "_linux_effective_timezones", None)
            if timezone_state is None:
                timezone_state = {}
                self._linux_effective_timezones = timezone_state
            current_timezone = timezone_state.get(system.hostname)
            if current_timezone is None:
                scenario_timezone = getattr(getattr(self, "_scenario_tz", None), "key", "UTC")
                current_timezone = str(scenario_timezone)
            candidates = ["America/New_York", "America/Chicago", "UTC"]
            normalized_current = (
                "UTC" if current_timezone in {"UTC", "Etc/UTC"} else current_timezone
            )
            timezone = rng.choice(
                [candidate for candidate in candidates if candidate != normalized_current]
            )
            timezone_state[system.hostname] = timezone
            mutated_hosts = getattr(self, "_linux_timezone_mutation_hosts", None)
            if mutated_hosts is None:
                mutated_hosts = set()
                self._linux_timezone_mutation_hosts = mutated_hosts
            mutated_hosts.add(system.hostname)
            return f"{process_path} set-timezone {timezone}"
        if executable == "systemctl":
            if action_id == "org.freedesktop.login1.reboot":
                return f"{process_path} reboot"
            unit = rng.choice(["rsyslog", "ssh", "nginx", "systemd-resolved"])
            verb = rng.choice(["reload", "restart", "status"])
            return f"{process_path} {verb} {unit}"
        if executable == "loginctl":
            return f"{process_path} reboot" if action_id.endswith(".reboot") else process_path
        if executable == "pkcon":
            return rng.choice([f"{process_path} refresh", f"{process_path} update"])
        if executable == "nmcli":
            return rng.choice(
                [
                    f"{process_path} connection reload",
                    f"{process_path} networking connectivity check",
                ]
            )
        return process_path

    @staticmethod
    def _polkit_action_message_template(action_id: str, template: str) -> str:
        """Return a source-native authorization template for a polkit action."""
        if action_id != "org.freedesktop.login1.reboot":
            return template
        if template.startswith("Subject "):
            return "Subject unix-process:{0}:{monotonic_start} is not authorized for action {action_id}"
        return (
            "Operator of unix-process:{0}:{monotonic_start} failed to authenticate as "
            "unix-user:{auth_user} to gain TEMPORARY authorization for action {action_id} "
            "for system-bus-name::1.{bus_id} [{process_path}] (owned by unix-user:{subject_user})"
        )

    def _plan_polkit_authorization(
        self,
        entry: dict[str, Any],
        rng: random.Random,
        system: Any,
        template: str,
    ) -> _PolkitAuthorizationPlan:
        """Resolve one coherent polkit subject, authentication identity, and outcome."""
        action_id, process_path = self._polkit_action_profile_for_system(entry, rng, system)
        subject_user = str(
            rng.choice(
                (entry.get("params") or {}).get("subject_user") or ["root", "admin", "deploy"]
            )
        )
        if not self._polkit_action_process_is_user_cli(process_path):
            subject_user = "root"
        resolved_template = self._polkit_action_message_template(action_id, template)
        authentication_user = (
            "root" if "successfully authenticated" in resolved_template else subject_user
        )
        return _PolkitAuthorizationPlan(
            action_id=action_id,
            process_path=process_path,
            subject_user=subject_user,
            authentication_user=authentication_user,
            template=resolved_template,
        )

    @staticmethod
    def _polkit_action_process_is_user_cli(process_path: str) -> bool:
        """Return whether a polkit companion process is a foreground CLI client."""
        executable = process_path.rsplit("/", 1)[-1]
        return executable in {"loginctl", "nmcli", "pkcon", "systemctl", "timedatectl"}

    def _materialize_polkit_action_process(
        self,
        *,
        system: Any,
        timestamp: datetime,
        action_id: str,
        process_path: str,
        subject_user: str,
        rng: random.Random,
        sys_pids: dict[str, int] | None,
    ) -> int | None:
        """Create endpoint process evidence for a polkit action when collection can see it."""
        activity_generator = getattr(self, "activity_generator", None)
        if activity_generator is None:
            return None

        # Leave Linux CLI companions enough canonical lead for the endpoint
        # process-create envelope. A rejected child cannot be rolled back after
        # a shell parent is published.
        process_lead_ms = (
            1100
            if _get_os_category(system.os) == "linux"
            and self._polkit_action_process_is_user_cli(process_path)
            else 120
        )
        process_time = timestamp - timedelta(milliseconds=process_lead_ms + rng.randint(0, 760))
        scenario_start = getattr(self, "start_time", None)
        if scenario_start is not None:
            scenario_start = (
                scenario_start
                if scenario_start.tzinfo is not None
                else (scenario_start.replace(tzinfo=UTC))
            )
            if process_time < scenario_start:
                process_time = timestamp - timedelta(milliseconds=40)

        parent_pid = 1
        if sys_pids:
            parent_pid = sys_pids.get("systemd", sys_pids.get("dbus", 1))
        command_line = self._polkit_action_command_line(
            action_id,
            process_path,
            rng,
            system,
        )
        if _get_os_category(system.os) == "linux" and not self._polkit_action_process_is_user_cli(
            process_path
        ):
            daemon_key = {
                "/usr/sbin/NetworkManager": "networkmanager",
                "/usr/lib/packagekit/packagekitd": "packagekitd",
            }.get(process_path)
            candidate_pid = (sys_pids or {}).get(daemon_key or "")
            candidate = (
                self.state_manager.get_process(system.hostname, candidate_pid)
                if candidate_pid is not None
                else None
            )
            if (
                candidate is not None
                and candidate.image == process_path
                and candidate.username == "root"
                and candidate.start_time <= process_time
            ):
                return candidate.pid
            candidates = [
                process
                for process in self.state_manager.get_processes_on_system(system.hostname)
                if process.image == process_path
                and process.username == "root"
                and process.start_time <= process_time
            ]
            if candidates:
                return max(candidates, key=lambda process: process.start_time).pid
            return None
        username = subject_user if subject_user else "root"
        if _get_os_category(system.os) == "linux" and self._polkit_action_process_is_user_cli(
            process_path
        ):
            user_resolver = getattr(activity_generator, "_user_model_for_username", None)
            if callable(user_resolver):
                user = user_resolver(username)
            else:
                user = User(username=username, full_name=username, email=f"{username}@example.com")
            visible_parent = None
            shell_parent = getattr(activity_generator, "ensure_linux_visible_shell_parent", None)
            if callable(shell_parent):
                visible_parent = shell_parent(
                    user=user,
                    target_system=system,
                    activity_time=process_time,
                    source_visible_by=timestamp,
                    existing_only=True,
                )
                if visible_parent is None:
                    return None
                parent_pid = visible_parent
            reserve_foreground = getattr(
                activity_generator,
                "reserve_linux_foreground_process_start",
                None,
            )
            if callable(reserve_foreground):
                reserved_process_time: object = reserve_foreground(
                    system=system,
                    username=user.username,
                    logon_id="",
                    parent_pid=parent_pid,
                    requested_time=process_time,
                    process_name=process_path,
                    command_line=command_line,
                )
                # Compatibility adapters and test doubles may expose arbitrary
                # callable attributes. Only consume this optional extension when
                # it returns the concrete timestamp promised by the generator.
                if isinstance(reserved_process_time, datetime):
                    process_time = reserved_process_time
                    if process_time >= timestamp:
                        return None
            try:
                pid = activity_generator.generate_process(
                    user=user,
                    system=system,
                    time=process_time,
                    logon_id="",
                    process_name=process_path,
                    command_line=command_line,
                    parent_pid=parent_pid,
                    suppress_command_file_effect=True,
                    source_visible_by=timestamp,
                )
                if type(pid) is not int or pid <= 0:
                    return None
                self._schedule_foreground_process_termination(
                    user=user,
                    system=system,
                    start_time=process_time,
                    pid=pid,
                    process_name=process_path,
                    command_line=command_line,
                    logon_id="",
                    rng=rng,
                )
                return pid
            except AttributeError:
                return None
        try:
            return activity_generator.generate_system_process(
                system=system,
                time=process_time,
                process_name=process_path,
                command_line=command_line,
                parent_pid=parent_pid,
                username=username,
                emit_linux_syslog=False,
            )
        except AttributeError:
            return None

    def _render_polkit_syslog_message(
        self,
        entry: dict[str, Any],
        rng: random.Random,
        *,
        system: Any,
        timestamp: datetime,
        sys_pids: dict[str, int] | None = None,
    ) -> str:
        """Render polkit messages with coherent session and D-Bus state."""
        from evidenceforge.generation.activity.extra_syslog import render_extra_syslog_message

        hostname = system.hostname
        active_agents = getattr(self, "_linux_polkit_agents", None)
        if active_agents is None:
            active_agents = {}
            self._linux_polkit_agents = active_agents
        host_agents = active_agents.setdefault(hostname, [])

        template = rng.choice(entry.get("messages", [""]))
        if template.startswith("Unregistered") and host_agents:
            agent = host_agents.pop(0)
        else:
            agent = self._new_polkit_agent(hostname, rng, entry)
            if template.startswith("Registered"):
                host_agents.append(agent)

        authorization = self._plan_polkit_authorization(entry, rng, system, template)
        process_id = None
        if "action {action_id}" in authorization.template:
            process_id = self._materialize_polkit_action_process(
                system=system,
                timestamp=timestamp,
                action_id=authorization.action_id,
                process_path=authorization.process_path,
                subject_user=authorization.subject_user,
                rng=rng,
                sys_pids=sys_pids,
            )
        if process_id is None:
            process_id = self.state_manager.allocate_transient_linux_pid(
                hostname, timestamp, os_category=_get_os_category(system.os)
            )
        values = {
            "action_id": authorization.action_id,
            "auth_user": authorization.authentication_user,
            "bus_id": agent["bus_id"],
            "monotonic_start": self._polkit_process_start_ticks(hostname, process_id, timestamp),
            "process_path": authorization.process_path
            if "action {action_id}" in authorization.template
            else agent["process_path"],
            "subject_user": authorization.subject_user,
        }
        positional = (
            agent["session_id"] if "unix-session:{0}" in authorization.template else process_id
        )
        return render_extra_syslog_message(
            {**entry, "messages": [authorization.template]},
            rng,
            positional_value=positional,
            system_services=system.services,
            values=values,
        )

    def _schedule_foreground_process_termination(
        self,
        *,
        user: User,
        system: Any,
        start_time: datetime,
        pid: int,
        process_name: str,
        command_line: str,
        logon_id: str,
        rng: random.Random,
    ) -> None:
        """Terminate bounded foreground commands near their observed runtime."""
        if type(pid) is not int or pid <= 0:
            return
        running = self.state_manager.get_process(system.hostname, pid)
        if running is None:
            return
        if _get_os_category(system.os) == "windows":
            lifetime = _windows_foreground_lifetime(running.image, running.command_line)
        else:
            lifetime = _posix_foreground_lifetime(
                _get_os_category(system.os), running.image, running.command_line
            )
        if lifetime is None:
            return
        canonical_start = max(ensure_utc(start_time), ensure_utc(running.start_time))
        if _get_os_category(system.os) == "macos":
            self.activity_generator._generate_bounded_foreground_process_termination(
                user=user,
                system=system,
                start_time=canonical_start,
                pid=pid,
                process_name=running.image,
                logon_id=running.logon_id or logon_id,
                lifetime=lifetime,
                rng=rng,
            )
            return
        duration = timedelta(seconds=rng.uniform(*lifetime))
        self.activity_generator.generate_process_termination(
            user=user,
            system=system,
            time=canonical_start + duration,
            pid=pid,
            process_name=running.image,
            logon_id=running.logon_id or logon_id,
        )

    def _resolve_traffic_rate(self, traffic_type: str) -> tuple[int, int]:
        """Get (lo, hi) rate for a traffic type — scenario override > config default."""
        from evidenceforge.config.traffic_rates import get_rates_for_intensity

        overrides = self.scenario.baseline_activity.traffic_rates
        if overrides and traffic_type in overrides:
            val = overrides[traffic_type]
            if isinstance(val, int):
                return (val, val)
            if isinstance(val, list):
                return (val[0], val[1])
            if isinstance(val, str):
                return tuple(get_rates_for_intensity(val)[traffic_type])

        intensity = self.scenario.baseline_activity.intensity
        defaults = get_rates_for_intensity(intensity)
        rate = defaults[traffic_type]
        return (rate[0], rate[1])

    def _activity_roles_for_system(self, system: Any) -> list[str]:
        """Return canonical roles for host activity profile resolution."""
        if hasattr(self, "world_model") and system.hostname in self.world_model.hosts:
            roles = list(self.world_model.hosts[system.hostname].canonical_roles)
        else:
            roles = [r.lower() for r in (getattr(system, "roles", None) or [])]
        host_type = (getattr(system, "type", None) or "workstation").lower()
        if host_type == "domain_controller" and "domain_controller" not in roles:
            roles.append("domain_controller")
        return roles

    def _is_server_admin_persona_source(self, system: Any) -> bool:
        """Return whether persona traffic should avoid workstation-style process owners."""

        host_type = (getattr(system, "type", None) or "workstation").lower()
        if host_type in _BASELINE_SERVER_ADMIN_PERSONA_TYPES:
            return True
        return bool(
            set(self._activity_roles_for_system(system)) & _BASELINE_SERVER_ADMIN_PERSONA_ROLES
        )

    def _use_server_admin_persona(self, system: Any, session: Any) -> bool:
        """Return whether this session should use the server-admin traffic overlay."""

        if (
            _get_os_category(getattr(system, "os", "")) == "macos"
            and getattr(session, "session_kind", None) == "ssh"
        ):
            return True
        host_type = (getattr(system, "type", None) or "workstation").lower()
        assigned_user = getattr(system, "assigned_user", None)
        is_own_workstation = host_type == "workstation" and assigned_user == session.username
        return self._is_server_admin_persona_source(system) or (
            not is_own_workstation and session.logon_type in (10, 11)
        )

    def _resolve_activity_profile(self, system: Any, persona: str | None = None) -> Any:
        """Resolve and cache host activity profile multipliers."""
        cache = getattr(self, "_host_activity_profile_cache", None)
        if cache is None:
            cache = {}
            self._host_activity_profile_cache = cache
        key = (getattr(system, "hostname", ""), persona or "")
        if key not in cache:
            cache[key] = resolve_host_activity_profile(
                scenario_name=getattr(self.scenario, "name", "scenario"),
                system=system,
                roles=self._activity_roles_for_system(system),
                persona=persona,
            )
        return cache[key]

    def _activity_multiplier(
        self,
        system: Any | None,
        family: str,
        persona: str | None = None,
    ) -> float:
        """Return host/persona multiplier for a broad activity family."""
        if system is None:
            return 1.0
        return self._resolve_activity_profile(system, persona).multiplier(family)

    def _scaled_count_range(
        self,
        system: Any | None,
        family: str,
        lo: int,
        hi: int,
        *,
        persona: str | None = None,
    ) -> tuple[int, int]:
        """Scale a count range for the host activity profile."""
        return scale_count_range(lo, hi, self._activity_multiplier(system, family, persona))

    def _scaled_randint(
        self,
        rng: random.Random,
        system: Any | None,
        family: str,
        lo: int,
        hi: int,
        *,
        persona: str | None = None,
    ) -> int:
        """Draw from a count range after applying host activity profile scaling."""
        scaled_lo, scaled_hi = self._scaled_count_range(system, family, lo, hi, persona=persona)
        return rng.randint(scaled_lo, scaled_hi)

    @staticmethod
    def _utc(value: datetime) -> datetime:
        """Normalize datetimes for scheduler comparisons."""
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

    def _baseline_rdp_hourly_count(self, rng: random.Random, system: Any) -> int:
        """Return the number of new baseline RDP sessions to consider this hour."""
        desired = self._scaled_randint(rng, system, "windows_remote_admin", 1, 3)
        sys_type = (getattr(system, "type", None) or "workstation").lower()
        if sys_type == "domain_controller":
            return min(desired, 1)
        return min(desired, 2)

    def _baseline_rdp_cooldown_allows(
        self,
        *,
        target_hostname: str,
        source_hostname: str,
        username: str,
        planned_time: datetime,
        cooldown: timedelta = timedelta(minutes=45),
    ) -> bool:
        """Return whether baseline may emit a new RDP session for this tuple."""
        state = getattr(self, "_baseline_rdp_last_session", None)
        if state is None:
            state = {}
            self._baseline_rdp_last_session = state

        key = (target_hostname, source_hostname, username)
        last_time = state.get(key)
        if last_time is None:
            return True

        return self._utc(planned_time) - last_time >= cooldown

    def _remember_baseline_rdp_session(
        self,
        *,
        target_hostname: str,
        source_hostname: str,
        username: str,
        session_time: datetime,
    ) -> None:
        """Record the actual time a baseline RDP session was materialized."""
        state = getattr(self, "_baseline_rdp_last_session", None)
        if state is None:
            state = {}
            self._baseline_rdp_last_session = state

        key = (target_hostname, source_hostname, username)
        state[key] = self._utc(session_time)

    @staticmethod
    def _baseline_rdp_execution_anchor(request: _BaselineRdpIntent) -> datetime:
        """Return the exact lifecycle anchor used by one baseline RDP request."""

        return request.prepared_bootstrap.transport_time

    @staticmethod
    def _baseline_rdp_anchor_is_in_hour(
        prepared: _PreparedRdpSessionBootstrap,
        current_hour: datetime,
    ) -> bool:
        """Keep per-hour RDP batches inside one explicit half-open frontier window."""

        window_start = ensure_utc(current_hour)
        return window_start <= prepared.transport_time < window_start + timedelta(hours=1)

    @staticmethod
    def _baseline_rdp_anchor_is_admissible(
        prepared: _PreparedRdpSessionBootstrap,
        *,
        current_hour: datetime,
        committed_frontier: datetime,
        authored_lower_bound: datetime | None,
    ) -> bool:
        """Apply the hourly, committed, and authored RDP frontier fences."""

        if not BaselineMixin._baseline_rdp_anchor_is_in_hour(prepared, current_hour):
            return False
        if prepared.transport_time < ensure_utc(committed_frontier):
            return False
        return authored_lower_bound is None or prepared.transport_time < ensure_utc(
            authored_lower_bound
        )

    @staticmethod
    def _baseline_rdp_request_sort_key(
        request: _BaselineRdpIntent,
    ) -> tuple[datetime, str, str, str, str, str]:
        """Return one total semantic order for the shared RDP lifecycle frontier."""

        source = request.source_system
        return (
            BaselineMixin._baseline_rdp_execution_anchor(request),
            request.target_system.hostname.casefold(),
            request.target_system.ip,
            request.user.username.casefold(),
            source.hostname.casefold() if source is not None else "",
            source.ip if source is not None else "",
        )

    def _execute_baseline_rdp_requests(
        self,
        requests: tuple[_BaselineRdpIntent, ...],
        rng: random.Random,
    ) -> None:
        """Execute all planned RDP sessions on one globally ordered hourly timeline."""

        for request in sorted(requests, key=BaselineMixin._baseline_rdp_request_sort_key):
            target_system = request.target_system
            rdp_user = request.user
            source_system = request.source_system
            source_hostname = source_system.hostname if source_system is not None else "-"
            execution_anchor = BaselineMixin._baseline_rdp_execution_anchor(request)
            frontier_getter = getattr(
                getattr(self, "activity_generator", None),
                "_rdp_session_lifecycle_frontier",
                None,
            )
            if callable(frontier_getter) and execution_anchor < frontier_getter():
                continue
            if not self._baseline_rdp_cooldown_allows(
                target_hostname=target_system.hostname,
                source_hostname=source_hostname,
                username=rdp_user.username,
                planned_time=execution_anchor,
            ):
                continue

            self.state_manager.set_current_time(execution_anchor)
            if request.session_end_plan is None:
                result = self.world_planner._bootstrap_prepared_rdp_session(
                    user=rdp_user,
                    prepared=request.prepared_bootstrap,
                    rng=rng,
                    allow_existing=True,
                )
            else:
                result = self.world_planner.bootstrap_user_session(
                    user=rdp_user,
                    target_system=target_system,
                    time=request.prepared_bootstrap.requested_activity_time,
                    rng=rng,
                    session_kind="rdp",
                    source_system=source_system,
                    allow_existing=False,
                    session_end_plan=request.session_end_plan,
                    _prepared_rdp_bootstrap=request.prepared_bootstrap,
                )
            if result.session is None:
                continue
            session_time = result.session.start_time
            self._remember_baseline_rdp_session(
                target_hostname=target_system.hostname,
                source_hostname=source_hostname,
                username=rdp_user.username,
                session_time=session_time,
            )

    def _plan_windows_scheduled_task(
        self,
        *,
        system: System,
        rng: random.Random,
        time: datetime,
    ) -> _WindowsScheduledTaskPlan | None:
        """Pick a scheduled task without consuming its cap or cooldown."""
        from evidenceforge.generation.activity.system_processes import (
            get_scheduled_task_entries,
            materialize_scheduled_task_entry,
            scheduled_task_key,
        )

        entries = get_scheduled_task_entries(system)
        if not entries:
            return None

        counts = getattr(self, "_windows_scheduled_task_counts", None)
        if counts is None:
            counts = {}
        last_seen = getattr(self, "_windows_scheduled_task_last_seen", None)
        if last_seen is None:
            last_seen = {}

        candidates: list[tuple[dict[str, Any], int, str]] = []
        for entry in entries:
            key = scheduled_task_key(entry)
            state_key = (system.hostname, key)
            max_window = int(entry.get("max_per_host_window", 0) or 0)
            if max_window > 0 and counts.get(state_key, 0) >= max_window:
                continue

            cooldown_seconds = float(entry.get("cooldown_seconds", 0) or 0)
            if not cooldown_seconds and entry.get("cooldown_hours") is not None:
                cooldown_seconds = float(entry.get("cooldown_hours", 0) or 0) * 3600.0
            previous = last_seen.get(state_key)
            if previous is not None and (time - previous).total_seconds() < cooldown_seconds:
                continue

            try:
                weight = int(entry.get("weight", 1))
            except (TypeError, ValueError, OverflowError):
                weight = 1
            candidates.append((entry, max(1, weight), key))

        if not candidates:
            return None

        selected_idx = rng.choices(
            range(len(candidates)),
            weights=[weight for _entry, weight, _key in candidates],
            k=1,
        )[0]
        entry, _weight, key = candidates[selected_idx]
        image, command_line, parent_key = materialize_scheduled_task_entry(entry, rng, system)
        return _WindowsScheduledTaskPlan(
            image=image,
            command_line=command_line,
            parent_key=parent_key,
            state_key=(system.hostname, key),
            time=time,
        )

    def _commit_windows_scheduled_task(self, plan: _WindowsScheduledTaskPlan) -> None:
        """Consume the cap and cooldown for one admitted task plan."""

        counts = getattr(self, "_windows_scheduled_task_counts", None)
        if counts is None:
            counts = {}
            self._windows_scheduled_task_counts = counts
        last_seen = getattr(self, "_windows_scheduled_task_last_seen", None)
        if last_seen is None:
            last_seen = {}
            self._windows_scheduled_task_last_seen = last_seen
        counts[plan.state_key] = counts.get(plan.state_key, 0) + 1
        last_seen[plan.state_key] = plan.time

    def _select_windows_scheduled_task(
        self,
        *,
        system: System,
        rng: random.Random,
        time: datetime,
    ) -> tuple[str, str, str] | None:
        """Pick and commit a scheduled task for legacy nonterminal passes."""

        plan = self._plan_windows_scheduled_task(system=system, rng=rng, time=time)
        if plan is None:
            return None
        self._commit_windows_scheduled_task(plan)
        return plan.image, plan.command_line, plan.parent_key

    def _scaled_interval_range(
        self,
        system: Any | None,
        family: str,
        lo: int,
        hi: int,
    ) -> tuple[int, int]:
        """Scale a seconds-between-events range for a host activity profile."""
        return scale_interval_range(lo, hi, self._activity_multiplier(system, family))

    def _activity_system_for_user(self, user: User) -> Any | None:
        """Return the primary host whose profile should shape user activity."""
        systems = self.scenario.environment.systems
        if user.primary_system:
            primary = next((s for s in systems if s.hostname == user.primary_system), None)
            if primary is not None:
                return primary
        assigned = next((s for s in systems if s.assigned_user == user.username), None)
        if assigned is not None:
            return assigned
        return systems[0] if systems else None

    def _emit_dhcp_registry_side_effect(
        self,
        *,
        system: Any,
        time: datetime,
        rng: random.Random,
        sys_pids: dict[str, int],
        dhcp_state: dict[str, Any] | None,
    ) -> None:
        """Emit DHCP interface registry writes coupled to a lease/renewal event."""
        if _get_os_category(system.os) != "windows":
            return

        from evidenceforge.events.base import OccurrenceBuilder
        from evidenceforge.events.contexts import AuthContext, ProcessContext, RegistryContext
        from evidenceforge.generation.activity.edr_pools import (
            get_registry_keys_hklm,
            materialize_registry_effect,
        )
        from evidenceforge.generation.activity.endpoint_noise import registry_noise_config

        registry_cfg = registry_noise_config()
        policy = registry_cfg.get("dhcp_interface_values", {})
        if not policy.get("emit_on_lease_events", True):
            return
        if policy.get("require_dhcp_state", True) and not dhcp_state:
            return
        if _system_suppresses_dhcp_registry_noise(system, policy):
            return

        dhcp_entries = [
            (key, value_name, details)
            for key, value_name, details in get_registry_keys_hklm()
            if _is_dhcp_managed_registry_value(key, value_name, policy)
        ]
        if not dhcp_entries:
            return

        _host_ctx = self.activity_generator._build_host_context(system)
        if not dhcp_state or not dhcp_state.get("server_addr"):
            return
        dns_server_ip = str(dhcp_state["server_addr"])
        count = min(len(dhcp_entries), rng.randint(1, min(2, len(dhcp_entries))))
        for key_tmpl, value_tmpl, details_tmpl in rng.sample(dhcp_entries, count):
            reg_ts = time + timedelta(milliseconds=rng.randint(45, 900))
            key, value_name, details, value_type = materialize_registry_effect(
                (key_tmpl, value_tmpl, details_tmpl),
                rng,
                system.assigned_user or "SYSTEM",
                reg_ts,
                host_ip=system.ip,
                dns_server_ip=dns_server_ip,
                host_key=system.hostname,
                host_os=system.os,
            )
            writer_candidates = _registry_writer_candidates(
                f"{key}\\{value_name}",
                sys_pids,
                system.assigned_user,
            )
            if writer_candidates:
                reg_pid, reg_image, reg_user = rng.choice(writer_candidates)
            else:
                reg_pid = sys_pids.get("svchost_netsvcs", sys_pids.get("services", 4))
                reg_image = r"C:\Windows\System32\svchost.exe"
                reg_user = "NETWORK SERVICE"
            reg_proc = self.state_manager.get_process(system.hostname, reg_pid)
            if reg_proc is not None:
                reg_image = reg_proc.image
                if reg_proc.start_time and reg_ts <= reg_proc.start_time:
                    reg_ts = reg_proc.start_time + timedelta(milliseconds=1)
            target = f"{key}\\{value_name}"
            value = _materialize_registry_value_for_time(target, details, reg_ts, rng)
            if not BaselineMixin._ambient_registry_write_changes_state(
                self,
                system.hostname,
                target,
                value,
            ):
                continue
            self.activity_generator.dispatcher.dispatch_builder(
                OccurrenceBuilder(
                    timestamp=reg_ts,
                    event_type="registry_modify",
                    src_host=_host_ctx,
                    auth=AuthContext(
                        username=reg_user,
                        user_sid=self.activity_generator._get_sid(reg_user),
                        logon_id=reg_proc.logon_id if reg_proc is not None else "",
                    ),
                    process=ProcessContext(
                        pid=reg_pid,
                        parent_pid=reg_proc.parent_pid if reg_proc is not None else 0,
                        image=reg_image,
                        command_line=reg_proc.command_line if reg_proc is not None else "",
                        username=reg_proc.username if reg_proc is not None else reg_user,
                        logon_id=reg_proc.logon_id if reg_proc is not None else "",
                        start_time=reg_proc.start_time if reg_proc is not None else None,
                    ),
                    registry=RegistryContext(
                        key=target,
                        value=value,
                        value_type=value_type,
                        action="modify",
                        pid=reg_pid,
                    ),
                )
            )

    def _generate_scheduled_tasks(
        self,
        current_hour: datetime,
        system: Any,
        rng: Any,
        sys_pids: dict,
        is_rhel_like: bool,
        has_web_role: bool,
    ) -> None:
        """Generate cron/systemd timer events at realistic frequencies.

        Each scheduled task fires at most once per day (or once per week for
        weekly tasks) instead of appearing randomly in every hourly loop.
        Per-host jitter is deterministic so the same host always runs tasks
        at the same time.
        """

        schedules = _load_systemd_schedules()

        pending_occurrences: list[tuple[datetime, str, dict[str, Any]]] = []

        for sched in schedules:
            # Filter by distro
            distro = sched.get("distro", "all")
            if distro == "debian" and is_rhel_like:
                continue
            if distro == "rhel" and not is_rhel_like:
                continue

            # Filter by role and service/package signals
            if not _schedule_applies_to_system(sched, system, has_web_role):
                continue

            service = sched["service"]
            sched_type = sched.get("type", "systemd_timer")
            frequency = sched.get("frequency", "daily")
            typical_hour = sched.get("typical_hour", 6)
            jitter_minutes = sched.get("jitter_minutes", 30)

            # Deterministic per-host jitter offset
            jitter_seed = _stable_seed(f"sched_{system.hostname}_{service}")
            jitter_offset_min = jitter_seed % max(1, jitter_minutes)

            if frequency == "daily":
                # Compute the actual fire hour for this host
                fire_hour = (typical_hour + jitter_offset_min // 60) % 24
                if current_hour.hour != fire_hour:
                    continue
                fire_minute = jitter_offset_min % 60
            elif frequency == "weekly":
                typical_day = _DAY_NAME_TO_INT.get(sched.get("typical_day", "monday"), 0)
                # Jitter can shift across days for weekly tasks
                fire_day = (typical_day + jitter_offset_min // (24 * 60)) % 7
                remaining = jitter_offset_min % (24 * 60)
                fire_hour = (typical_hour + remaining // 60) % 24
                fire_minute = remaining % 60
                if current_hour.weekday() != fire_day:
                    continue
                if current_hour.hour != fire_hour:
                    continue
            elif frequency == "30min":
                # Fires twice per hour at fixed offsets
                fire_minute_1 = jitter_offset_min % 30
                fire_minute_2 = fire_minute_1 + 30
                fire_minutes = (fire_minute_1, fire_minute_2)
                fire_minute = fire_minute_1  # use first slot
            elif frequency == "10min":
                # Cron schedules use their configured ten-minute phase. A
                # custom schedule can model a stable per-host offset.
                phase_minute = (int(sched.get("typical_minute", 0)) + jitter_offset_min) % 10
                fire_minutes = tuple(phase_minute + 10 * slot for slot in range(6))
                fire_minute = fire_minutes[0]
            else:
                continue

            # Compute event timestamp
            if frequency in {"30min", "10min"}:
                # Generate each configured recurring slot in this hour.
                for fm in fire_minutes:
                    slot_key = (
                        f"sched_slot:{system.hostname}:{service}:{current_hour.isoformat()}:{fm}"
                    )
                    skip_probability = sched.get("slot_skip_probability")
                    if (
                        sched_type != "cron"
                        and skip_probability is not None
                        and not _deterministic_probability_enabled(
                            slot_key, 1.0 - float(skip_probability)
                        )
                    ):
                        continue
                    configured_jitter = sched.get("slot_jitter_seconds")
                    jitter_seconds = (
                        0.0 if sched_type == "cron" else max(30.0, float(configured_jitter or 30.0))
                    )
                    ts = current_hour + timedelta(
                        minutes=fm,
                        seconds=0.0 if jitter_seconds == 0.0 else rng.uniform(0, jitter_seconds),
                    )
                    pending_occurrences.append((ts, service, sched))
            else:
                ts = current_hour + timedelta(
                    minutes=fire_minute,
                    seconds=0.0 if sched_type == "cron" else rng.uniform(0, 59),
                )
                pending_occurrences.append((ts, service, sched))

        # Configuration order is not execution order. Materializing a later
        # timer before an earlier cron process can reserve a future Linux PID;
        # a cron parent/child pair then has no adjacent room below that PID and
        # produces visibly reversing process IDs. Execute the planned task
        # anchors chronologically so lifecycle state follows occurrence time.
        debian_sa1_shared_rng_uses = 0
        for ts, _service, sched in sorted(pending_occurrences, key=lambda item: item[:2]):
            pass_admission = getattr(self, "_baseline_pass_admits", None)
            if callable(pass_admission) and not pass_admission(
                current_hour, start=ts, end=ts + timedelta(seconds=15.0)
            ):
                continue
            event_rng = rng
            if sched.get("service") == "debian-sa1":
                # Preserve two legacy shared-stream invocations per hour; isolate added slots so
                # the higher-frequency job cannot perturb unrelated baseline workflows.
                if debian_sa1_shared_rng_uses >= 2:
                    event_rng = random.Random(
                        _stable_seed(
                            f"scheduled_event:{system.hostname}:{sched['service']}:{ts.isoformat()}"
                        )
                    )
                debian_sa1_shared_rng_uses += 1
            self._emit_scheduled_event(
                sched,
                system,
                ts,
                event_rng,
                sys_pids,
                is_rhel_like,
            )

    def _emit_scheduled_event(
        self,
        sched: dict,
        system: Any,
        ts: datetime,
        rng: Any,
        sys_pids: dict,
        is_rhel_like: bool,
    ) -> None:
        """Emit syslog/process events for a single scheduled task firing."""
        sched_type = sched.get("type", "systemd_timer")
        service = sched["service"]
        systemd_pid = sys_pids.get("systemd", 1)

        self.state_manager.set_current_time(ts)

        if sched_type == "systemd_timer":
            process_path = sched.get("process_path", f"/usr/lib/systemd/{service}")

            # Optional timer trigger message (from PID 1)
            timer_msg = sched.get("timer_message")
            if timer_msg:
                self.activity_generator.generate_syslog_event(
                    system=system,
                    time=ts - timedelta(seconds=rng.uniform(0.1, 1.0)),
                    app_name="systemd",
                    message=timer_msg,
                    pid=1,
                )

            # Starting message + process create
            start_msg = sched.get("start_message", f"Starting {service}.service.")
            svc_pid = self.activity_generator.generate_system_process(
                system=system,
                time=ts,
                process_name=process_path,
                command_line=process_path,
                parent_pid=systemd_pid,
                username="root",
                syslog_message=start_msg,
            )

            # Detail messages (e.g., logrotate per-file messages)
            detail_messages = sched.get("detail_messages")
            if detail_messages:
                distro_key = "rhel" if is_rhel_like else "debian"
                msgs = detail_messages.get(distro_key, [])
                detail_delay = rng.uniform(0.5, 2.0)
                for msg in msgs:
                    detail_ts = ts + timedelta(seconds=detail_delay)
                    detail_pid = (
                        svc_pid
                        if svc_pid
                        else self.state_manager.allocate_transient_linux_pid(
                            system.hostname,
                            detail_ts,
                            os_category=_get_os_category(system.os),
                        )
                    )
                    self.activity_generator.generate_syslog_event(
                        system=system,
                        time=detail_ts,
                        app_name=service,
                        message=msg,
                        pid=detail_pid,
                    )
                    detail_delay += rng.uniform(0.2, 1.0)

            # Finished message + process terminate
            finish_delay = rng.uniform(0.5, 5.0)
            finish_ts = ts + timedelta(seconds=finish_delay)
            self.state_manager.set_current_time(finish_ts)
            finish_msg = sched.get("finish_message", f"Finished {service}.service.")
            self.activity_generator.generate_system_process_termination(
                system=system,
                time=finish_ts,
                pid=svc_pid,
                process_name=process_path,
                parent_pid=systemd_pid,
                username="root",
                syslog_message=finish_msg,
            )

        elif sched_type == "cron":
            cron_user = sched.get("cron_user", "root")
            cron_commands = sched.get("cron_commands", {})
            cmd = _resolve_cron_command(cron_commands, is_rhel_like=is_rhel_like)
            if cmd is None:
                return

            cron_parent_pid = sys_pids.get("cron", 0)
            cron_group_id = (
                f"cron:{system.hostname}:{service}:{cron_user}:{int(ts.timestamp() * 1000)}"
            )
            supervisor_pid = 0
            shell_time = ts
            if cron_parent_pid and not is_rhel_like:
                supervisor_pid = self.activity_generator.generate_system_process(
                    system=system,
                    time=ts,
                    process_name="/usr/sbin/cron",
                    command_line="/usr/sbin/cron",
                    parent_pid=cron_parent_pid,
                    username="root",
                    emit_linux_syslog=False,
                    concurrency_group_id=cron_group_id,
                )
                if supervisor_pid > 0:
                    shell_time += timedelta(
                        microseconds=1_000 + _stable_seed(f"{cron_group_id}:dispatch") % 19_000
                    )
            shell_parent_pid = supervisor_pid if supervisor_pid > 0 else cron_parent_pid
            shell_pid = self.activity_generator.generate_system_process(
                system=system,
                time=shell_time,
                process_name="/bin/sh",
                command_line=_cron_shell_command_line(cmd),
                parent_pid=shell_parent_pid,
                username=cron_user,
                emit_linux_syslog=False,
                concurrency_group_id=cron_group_id,
            )
            self.activity_generator.generate_syslog_event(
                system=system,
                time=shell_time
                + timedelta(
                    milliseconds=rng.randint(10, 120),
                    microseconds=1
                    + (
                        _stable_seed(
                            f"cron_syslog_submillisecond:{system.hostname}:{service}:"
                            f"{ts.isoformat()}"
                        )
                        % 999
                    ),
                ),
                app_name="CRON",
                message=f"({cron_user}) CMD ({cmd})",
                pid=shell_pid if shell_pid > 0 else shell_parent_pid,
                facility=9,
                severity=6,
            )
            workload = _cron_workload_process(cmd, is_rhel_like)
            if shell_pid > 0 and workload:
                workload_path, workload_command, lifetime = workload
                workload_ts = shell_time + timedelta(milliseconds=rng.randint(60, 350))
                workload_pid = self.activity_generator.generate_system_process(
                    system=system,
                    time=workload_ts,
                    process_name=workload_path,
                    command_line=workload_command,
                    parent_pid=shell_pid,
                    username=cron_user,
                    emit_linux_syslog=False,
                    concurrency_group_id=cron_group_id,
                )
                workload_end = workload_ts + timedelta(seconds=rng.uniform(*lifetime))
                self.activity_generator.generate_system_process_termination(
                    system=system,
                    time=workload_end,
                    pid=workload_pid,
                    process_name=workload_path,
                    parent_pid=shell_pid,
                    username=cron_user,
                    concurrency_group_id=cron_group_id,
                )
                shell_end = workload_end + timedelta(milliseconds=rng.randint(20, 220))
            else:
                shell_end = shell_time + timedelta(seconds=rng.uniform(0.15, 1.5))
            if shell_pid > 0:
                self.activity_generator.generate_system_process_termination(
                    system=system,
                    time=shell_end,
                    pid=shell_pid,
                    process_name="/bin/sh",
                    parent_pid=shell_parent_pid,
                    username=cron_user,
                    concurrency_group_id=cron_group_id,
                )
            if supervisor_pid > 0:
                self.activity_generator.generate_system_process_termination(
                    system=system,
                    time=shell_end
                    + timedelta(
                        microseconds=2_000 + _stable_seed(f"{cron_group_id}:reap") % 20_000
                    ),
                    pid=supervisor_pid,
                    process_name="/usr/sbin/cron",
                    parent_pid=cron_parent_pid,
                    username="root",
                    concurrency_group_id=cron_group_id,
                )

    def _emit_anacron_lifecycle(
        self,
        system: Any,
        ts: datetime,
        rng: random.Random,
        sys_pids: dict,
    ) -> None:
        """Emit one coherent anacron run per host/day instead of random fragments."""
        if ts < getattr(self, "start_time", ts) or ts >= self.end_time:
            return

        local_ts = (
            ts.replace(tzinfo=UTC).astimezone(self._scenario_tz)
            if getattr(self, "_scenario_tz", None)
            else ts
        )
        run_date = local_ts.date().isoformat()
        emitted = getattr(self, "_anacron_lifecycle_days", None)
        if not isinstance(emitted, dict):
            emitted = {}
        if emitted.get(system.hostname) == run_date:
            return
        emitted[system.hostname] = run_date
        self._anacron_lifecycle_days = emitted

        parent_pid = sys_pids.get("cron", sys_pids.get("systemd", 1))
        lifecycle_group_id = f"anacron:{system.hostname}:{run_date}"
        pid = self.activity_generator.generate_system_process(
            system=system,
            time=ts,
            process_name="/usr/sbin/anacron",
            command_line="/usr/sbin/anacron -s",
            parent_pid=parent_pid,
            username="root",
            emit_linux_syslog=False,
            concurrency_group_id=lifecycle_group_id,
        )
        if not pid:
            return
        job_name = rng.choice(["cron.daily", "logrotate"])
        delay_minutes = rng.choice([2, 5, 11])
        job_start = ts + timedelta(minutes=delay_minutes, seconds=rng.uniform(0.5, 12.0))
        job_end = job_start + timedelta(seconds=rng.uniform(18.0, 180.0))
        events = [
            (ts, f"Anacron 2.3 started on {run_date}"),
            (
                ts + timedelta(seconds=rng.uniform(0.3, 2.0)),
                f"Will run job `{job_name}' in {delay_minutes} min.",
            ),
            (job_start, f"Job `{job_name}' started"),
            (job_end, f"Job `{job_name}' terminated"),
            (job_end + timedelta(seconds=rng.uniform(0.5, 3.0)), "Normal exit (1 job run)"),
        ]
        for event_time, message in events:
            if event_time >= self.end_time:
                continue
            self.activity_generator.generate_syslog_event(
                system=system,
                time=event_time,
                app_name="anacron",
                message=message,
                pid=pid,
                facility=3,
                severity=6,
            )
        terminal_time = events[-1][0] + timedelta(milliseconds=rng.randint(20, 180))
        self.activity_generator.generate_system_process_termination(
            system=system,
            time=terminal_time,
            pid=pid,
            process_name="/usr/sbin/anacron",
            parent_pid=parent_pid,
            username="root",
            concurrency_group_id=lifecycle_group_id,
        )

    def _execute_authored_events_for_hour(
        self,
        current_hour: datetime,
        *,
        through: datetime | None = None,
        include_workflow_follow_ons: bool = True,
    ) -> None:
        """Execute same-hour authored entries in nominal time order."""

        hour_key = int(current_hour.timestamp())
        scheduled: list[tuple[datetime, Literal["storyline", "red_herring", "workflow"], int]] = []
        scheduled.extend(
            (event_time, "storyline", event_idx)
            for event_time, event_idx in self._storyline_by_hour.get(hour_key, [])
        )
        scheduled.extend(
            (event_time, "red_herring", event_idx)
            for event_time, event_idx in self._red_herring_by_hour.get(hour_key, [])
        )
        if include_workflow_follow_ons and self.scenario.workflow_follow_ons:
            from evidenceforge.generation.workflow_follow_ons import due_workflow_follow_ons

            scheduled.extend(
                (event_time, "workflow", index)
                for event_time, index in due_workflow_follow_ons(self, current_hour)
            )
        scheduled.sort(key=lambda item: (item[0], item[1] != "storyline", item[1] == "workflow"))

        for event_time, event_kind, event_idx in scheduled:
            if through is not None and event_time > through:
                break
            if event_kind == "workflow":
                from evidenceforge.generation.workflow_follow_ons import execute_workflow_follow_on

                self.activity_generator.finalize_ssh_session_lifecycles(event_time)
                execute_workflow_follow_on(
                    self, event_idx, event_time, self._baseline_pass_end(current_hour)
                )
                continue
            if event_kind == "storyline":
                executed = self._storyline_executed
                execute = self._execute_single_storyline_event
            else:
                executed = self._red_herring_executed
                execute = self._execute_single_red_herring_event
            if event_idx in executed:
                continue
            self.activity_generator.finalize_ssh_session_lifecycles(event_time)
            execute(event_idx)
            executed.add(event_idx)

    def _generate_hour(
        self,
        current_hour: datetime,
        enabled_users: list,
        *,
        emit_storylines: bool = True,
        flush_emitters: bool = True,
    ) -> None:
        """Generate one hour of baseline activity.

        Used by both the warm-up loop and the real baseline loop. Explicitly
        authored warm-up entries establish state before collection; output
        admission still suppresses their pre-window evidence.
        """
        self.state_manager.set_current_time(current_hour)

        # Compute local weekday for day-of-week variation
        if hasattr(self, "_scenario_tz") and self._scenario_tz:
            local_dt = current_hour.replace(tzinfo=UTC).astimezone(self._scenario_tz)
        else:
            local_dt = current_hour

        # Pre-decide logoffs before scheduling this hour's user/system activity
        # so no dependent activity is timestamped after a visible 4634 for the
        # same session.
        planned_logoffs = self._plan_logoffs_for_hour(enabled_users, current_hour)
        self._publish_planned_session_end_plans(current_hour, planned_logoffs)
        proxy_auth_deadlines: dict[tuple[str, str], datetime] = {}
        for (system_hostname, logon_id), offset in planned_logoffs.items():
            session = self.state_manager.get_session(logon_id)
            if session is not None:
                proxy_auth_deadlines[(system_hostname, session.username)] = (
                    current_hour + timedelta(seconds=offset)
                )
        self.activity_generator.set_proxy_auth_session_deadlines(proxy_auth_deadlines)

        workflow_foreground: dict[str, list[tuple[datetime, datetime]]] | None = (
            {} if getattr(self, "_workflow_scheduling_enabled", False) else None
        )
        with BaselineMixin._baseline_profile_span(self, "baseline.user_activity"):
            self._generate_user_activity_for_hour(
                current_hour=current_hour,
                enabled_users=enabled_users,
                local_dt=local_dt,
                planned_logoffs=planned_logoffs,
                **(
                    {"workflow_foreground": workflow_foreground}
                    if workflow_foreground is not None
                    else {}
                ),
                interleave_authored=emit_storylines
                and any(
                    _get_os_category(s.os) == "macos" for s in self.scenario.environment.systems
                ),
            )

        with BaselineMixin._baseline_profile_span(self, "baseline.smb"):
            self._generate_baseline_smb_activity(current_hour)
        with BaselineMixin._baseline_profile_span(self, "baseline.system_traffic"):
            self._generate_system_traffic(current_hour, planned_logoffs=planned_logoffs)
        workflow_senders: set[str] | None = None
        workflow_backup_transfers: set[tuple[str, str]] = set()
        if workflow_foreground is not None:
            from evidenceforge.generation.workflows import generate_workflow_hour

            workflow_senders, workflow_backup_transfers = generate_workflow_hour(
                self,
                current_hour,
                self._baseline_pass_end(current_hour),
                workflow_foreground,
                interleave_authored=emit_storylines,
            )
        with BaselineMixin._baseline_profile_span(self, "baseline.email"):
            self._generate_baseline_email(
                current_hour, enabled_users, workflow_senders=workflow_senders
            )
        with BaselineMixin._baseline_profile_span(self, "baseline.traffic_affinities"):
            self._generate_traffic_affinities(current_hour, local_dt, planned_logoffs)
        with BaselineMixin._baseline_profile_span(self, "baseline.stale_accounts"):
            self._generate_stale_account_noise(current_hour)
        with BaselineMixin._baseline_profile_span(self, "baseline.failed_logons"):
            self._generate_baseline_failed_logons(current_hour)
        with BaselineMixin._baseline_profile_span(self, "baseline.lateral_movement"):
            if workflow_backup_transfers:
                self._generate_lateral_movement_noise(
                    current_hour, workflow_backup_transfers=workflow_backup_transfers
                )
            else:
                self._generate_lateral_movement_noise(current_hour)
        with BaselineMixin._baseline_profile_span(self, "baseline.suspicious_noise"):
            self._generate_suspicious_noise(current_hour, interleave_authored=emit_storylines)
        with BaselineMixin._baseline_profile_span(self, "baseline.firewall_denies"):
            self._generate_firewall_deny_baseline(current_hour)

        if emit_storylines:
            with BaselineMixin._baseline_profile_span(self, "baseline.authored_events"):
                self._execute_authored_events_for_hour(current_hour)

        with BaselineMixin._baseline_profile_span(self, "baseline.lifecycle_cleanup"):
            self._terminate_stale_processes(current_hour)
            self._generate_logoffs_for_hour(enabled_users, current_hour, planned_logoffs)

        if flush_emitters:
            with BaselineMixin._baseline_profile_span(self, "baseline.emitter_barrier"):
                self._barrier_flush_all_emitters()

    def _generate_user_activity_for_hour(
        self,
        *,
        current_hour: datetime,
        enabled_users: list,
        local_dt: datetime,
        planned_logoffs: dict[tuple[str, str], float],
        interleave_authored: bool = False,
        workflow_foreground: dict[str, list[tuple[datetime, datetime]]] | None = None,
    ) -> None:
        """Generate the per-user portion of one baseline hour."""

        scheduled: list[tuple[datetime, User]] = []
        for user in enabled_users:
            persona = self._get_user_persona(user)
            user_offsets = self._user_time_offsets.get(user.username)
            pending_unlock_emitted = self._emit_pending_workstation_unlock(
                user,
                current_hour,
                planned_logoffs,
            )

            local = local_dt
            if persona and persona.work_timezone:
                local = ensure_utc(current_hour).astimezone(ZoneInfo(persona.work_timezone))
            local_hour = local.hour
            weekday = local.weekday()
            if persona:
                weekday = shift_weekday(weekday, local_hour, persona.effective_work_hours or {})
                if not persona.allows_shift_day(weekday):
                    continue
            num_events = self._calculate_events_for_hour(
                user,
                current_hour=local_hour,
                persona=persona,
                user_offsets=user_offsets,
                weekday=weekday,
            )

            if num_events > 0:
                rng = _get_rng()
                if rng.random() < 0.20:
                    continue

                persona_name = user.persona if user.persona else None
                # Visible workstation locks must be planned before foreground
                # user activity so activity can be kept outside locked intervals.
                if not pending_unlock_emitted:
                    self._generate_lock_unlock_events(
                        user, current_hour, local_hour, persona_name, planned_logoffs
                    )
                event_times = self._distribute_events_in_hour(
                    current_hour,
                    num_events,
                    persona_name=persona_name,
                    username=user.username,
                )

                for event_time in event_times:
                    if interleave_authored:
                        scheduled.append((event_time, user))
                    else:
                        self._generate_user_activity(
                            user,
                            event_time,
                            current_hour,
                            planned_logoffs,
                            **(
                                {"workflow_foreground": workflow_foreground}
                                if workflow_foreground is not None
                                else {}
                            ),
                        )

        # A Mac's authored GUI/SSH owner must exist before background activity
        # at the same simulated time. Leave future logoffs/execs pending until
        # their own timestamp; the normal end-of-pass call drains the remainder.
        for event_time, user in sorted(scheduled, key=lambda item: item[0]):
            if event_time >= self._baseline_pass_end(current_hour):
                continue
            self._execute_authored_events_for_hour(current_hour, through=event_time)
            self._generate_user_activity(
                user,
                event_time,
                current_hour,
                planned_logoffs,
                interleave_authored=True,
                **(
                    {"workflow_foreground": workflow_foreground}
                    if workflow_foreground is not None
                    else {}
                ),
            )

    def _baseline_pass_end(self, current_hour: datetime) -> datetime:
        """Return the exclusive end of this full warm-up or bounded output pass."""

        hour_end = current_hour + timedelta(hours=1)
        start_time = getattr(self, "start_time", None)
        end_time = getattr(self, "end_time", None)
        if (
            isinstance(start_time, datetime)
            and isinstance(end_time, datetime)
            and current_hour >= start_time
        ):
            return min(hour_end, end_time)
        return hour_end

    def _baseline_pass_is_terminal(self, current_hour: datetime) -> bool:
        """Return whether this pass is the final output pass for the scenario."""

        start_time = getattr(self, "start_time", None)
        end_time = getattr(self, "end_time", None)
        return (
            isinstance(start_time, datetime)
            and isinstance(end_time, datetime)
            and current_hour >= start_time
            and current_hour + timedelta(hours=1) >= end_time
        )

    def _baseline_pass_admits(
        self,
        current_hour: datetime,
        *,
        start: datetime,
        end: datetime | None = None,
    ) -> bool:
        """Return whether a planned baseline occurrence fits this scheduling pass.

        Warm-up and nonterminal output passes retain their existing lifecycle
        spillover. The terminal output pass must own both the start and any
        known end, including when the output window ends on an hour boundary.
        """

        pass_end = self._baseline_pass_end(current_hour)
        if start < current_hour or start >= pass_end:
            return False
        return end is None or not self._baseline_pass_is_terminal(current_hour) or end <= pass_end

    def _baseline_uses_explicit_proxy(
        self,
        *,
        src_ip: str,
        dst_ip: str,
        proto: str,
        dst_port: int,
        service: str | None,
    ) -> bool:
        """Return whether this optional connection can delegate to an explicit proxy."""

        generator = getattr(self, "activity_generator", None)
        return bool(
            generator is not None
            and getattr(generator, "_proxy_mode", "transparent") == "explicit"
            and getattr(generator, "_proxy_routes", {}).get(src_ip)
            and proto == "tcp"
            and dst_port in {80, 443}
            and service != ""
            # Runtime also proxies an external hostname whose resolved address
            # is private, so a routed caller cannot decide from the IP alone.
            and bool(dst_ip)
        )

    def _baseline_network_close_bound_seconds(
        self,
        *,
        src_ip: str,
        dst_ip: str,
        proto: str,
        dst_port: int,
        service: str | None,
        requested_duration_max: float,
        direct_extension_seconds: float = 0.0,
        current_hour: datetime | None = None,
        start: datetime | None = None,
        conn_state: str = "SF",
        payload_bytes: int | None = 1,
        sensor_dst_ip: str | None = None,
    ) -> float:
        """Return a canonical or terminal rendered close bound for a connection."""

        normalized_service = service
        if proto == "tcp" and dst_port in {80, 443} and service != "":
            normalized_service = "http" if dst_port == 80 else "ssl"
        direct_bound = requested_duration_max + direct_extension_seconds
        if normalized_service == "ssl":
            direct_bound = max(
                direct_bound,
                tls_generated_family_close_bound_seconds(
                    caller_duration_maximum=requested_duration_max
                ),
            )
        elif normalized_service == "http":
            direct_bound = max(
                direct_bound,
                http_completed_transport_close_bound_seconds(
                    caller_duration_maximum=requested_duration_max
                ),
            )
        close_extension_seconds = max(
            0.0,
            direct_extension_seconds
            if normalized_service == "ssl"
            else direct_bound - requested_duration_max,
        )
        uses_explicit_proxy = self._baseline_uses_explicit_proxy(
            src_ip=src_ip,
            dst_ip=dst_ip,
            proto=proto,
            dst_port=dst_port,
            service=service,
        )
        if not uses_explicit_proxy:
            canonical_close_bound = direct_bound
        else:
            canonical_close_bound = proxy_transaction_close_bound_seconds(
                origin_duration_max_seconds=requested_duration_max,
                origin_close_extension_seconds=close_extension_seconds,
                dst_port=dst_port,
            )
        if current_hour is None and start is None:
            return canonical_close_bound
        if current_hour is None or start is None:
            raise ValueError("rendered network admission requires both current_hour and start")
        return self._baseline_rendered_network_close_bound_seconds(
            current_hour,
            start=start,
            # A generated TLS parent can spawn an OCSP HTTP transaction to an
            # issuer-selected responder, potentially through a separate proxy
            # route. Reserve the maximum across configured sensors rather than
            # claiming the parent's physical tuple for the full family.
            src_ip="" if uses_explicit_proxy or normalized_service == "ssl" else src_ip,
            dst_ip=(
                ""
                if uses_explicit_proxy or normalized_service == "ssl"
                else dst_ip
                if sensor_dst_ip is None
                else sensor_dst_ip
            ),
            proto=proto,
            # The possible child can take a failed proxy-origin branch even
            # when the TLS parent is a response-bearing SF flow. Preserve
            # partial transport facts so firewall admission retains its
            # embryonic-TCP maximum for the whole family.
            conn_state="" if normalized_service == "ssl" else conn_state,
            payload_bytes=None if normalized_service == "ssl" else payload_bytes,
            canonical_close_bound_seconds=canonical_close_bound,
        )

    def _baseline_rendered_network_close_bound_seconds(
        self,
        current_hour: datetime,
        *,
        start: datetime,
        src_ip: str,
        dst_ip: str,
        proto: str,
        conn_state: str,
        payload_bytes: int | None,
        canonical_close_bound_seconds: float,
    ) -> float:
        """Layer rendered sensor/firewall closure over one canonical close bound."""

        if not math.isfinite(canonical_close_bound_seconds) or canonical_close_bound_seconds < 0:
            raise ValueError("canonical network close bound must be finite and non-negative")
        if not self._baseline_pass_is_terminal(current_hour):
            return canonical_close_bound_seconds
        transport_open_headroom = timedelta(
            seconds=network_transport_open_positive_headroom_seconds(),
        )
        canonical_rendered_close_bound_seconds = (
            canonical_close_bound_seconds + transport_open_headroom.total_seconds()
        )
        sensor_headroom = self._baseline_network_sensor_close_positive_headroom(
            canonical_time=start + timedelta(seconds=canonical_rendered_close_bound_seconds),
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=proto,
            conn_state=conn_state,
            payload_bytes=payload_bytes,
        )
        return canonical_rendered_close_bound_seconds + sensor_headroom.total_seconds() + 0.000001

    def _baseline_dhcp_renewal_close_bound_seconds(
        self,
        current_hour: datetime,
        *,
        start: datetime,
        system: System,
        server_addr: str,
    ) -> float:
        """Return the complete DHCP renewal network/source close bound."""

        if not self._baseline_pass_is_terminal(current_hour):
            return 3.0

        canonical_network_close = 0.5
        sensor_headroom = self._baseline_network_sensor_close_positive_headroom(
            canonical_time=start + timedelta(seconds=canonical_network_close),
            src_ip=system.ip,
            dst_ip=server_addr,
            protocol="udp",
            conn_state="SF",
            payload_bytes=1,
        )
        network_close_bound = canonical_network_close + sensor_headroom.total_seconds() + 0.000001

        os_category = _get_os_category(system.os)
        source_tail_anchor = start + timedelta(seconds=3)
        endpoint_clock_headroom = (
            self._baseline_endpoint_clock_positive_headroom(
                canonical_time=source_tail_anchor,
                os_categories=(os_category,),
            )
            if os_category in {"linux", "windows"}
            else timedelta(0)
        )
        source_close_bound = 3.0 + endpoint_clock_headroom.total_seconds()
        if os_category == "linux":
            dispatcher = getattr(self, "dispatcher", None)
            observation_policy = getattr(dispatcher, "observation_policy", None)
            delay_bounds = getattr(observation_policy, "delay_bounds", None)
            if callable(delay_bounds):
                _minimum_delay, maximum_delay = delay_bounds("syslog")
                if type(maximum_delay) is not timedelta or maximum_delay < timedelta(0):
                    raise ValueError("syslog observation delay bound must be non-negative")
                source_close_bound += maximum_delay.total_seconds()
        return max(network_close_bound, source_close_bound + 0.000001)

    def _baseline_user_activity_close_bound_seconds(
        self,
        *,
        activity_type: str,
        system: System,
        current_hour: datetime,
        start: datetime,
    ) -> float | None:
        """Return a finite selected-family close bound, if an owner exposes one."""

        if activity_type == "logon" or activity_type.startswith("process_"):
            # Generic logons select their concrete subtype only during
            # realization. Generic processes can move their actual start to an
            # existing foreground-shell frontier before sampling a finite
            # lifetime. Neither path exposes a terminal owner deadline, so a
            # request-anchor duration would not be a real upper bound.
            return None
        if activity_type not in {
            "connection_web",
            "connection_saas",
            "connection_email",
            "connection_git",
            "connection_db",
        }:
            return None

        planned_destination = "baseline-user-activity"
        if activity_type in {"connection_web", "connection_saas"}:
            return max(
                self._baseline_network_close_bound_seconds(
                    src_ip=system.ip,
                    dst_ip=planned_destination,
                    proto="tcp",
                    dst_port=80,
                    service="http",
                    requested_duration_max=5.0,
                    current_hour=current_hour,
                    start=start,
                    sensor_dst_ip="",
                ),
                self._baseline_network_close_bound_seconds(
                    src_ip=system.ip,
                    dst_ip=planned_destination,
                    proto="tcp",
                    dst_port=443,
                    service="ssl",
                    requested_duration_max=5.0,
                    current_hour=current_hour,
                    start=start,
                    sensor_dst_ip="",
                ),
            )
        if activity_type == "connection_git":
            return self._baseline_network_close_bound_seconds(
                src_ip=system.ip,
                dst_ip=planned_destination,
                proto="tcp",
                dst_port=443,
                service="ssl",
                requested_duration_max=5.0,
                current_hour=current_hour,
                start=start,
                sensor_dst_ip="",
            )
        return self._baseline_rendered_network_close_bound_seconds(
            current_hour,
            start=start,
            src_ip=system.ip,
            dst_ip="",
            proto="tcp",
            conn_state="SF",
            payload_bytes=1,
            canonical_close_bound_seconds=5.0,
        )

    def _baseline_persona_connection_close_bounds_seconds(
        self,
        current_hour: datetime,
        *,
        start: datetime,
        src_ip: str,
        dst_ip: str,
        proto: str,
        dst_port: int,
        service: str | None,
        is_browser_connection: bool,
    ) -> tuple[float, float]:
        """Return complete rendered bounds for one selected persona connection."""

        planned_conn_state = "SF" if is_browser_connection else ""
        planned_payload_bytes = 1 if is_browser_connection or service is not None else None
        direct_extension_seconds = (
            tls_completed_extension_headroom_seconds() if service == "ssl" else 0.0
        )
        direct_close_bound = 90.0 if is_browser_connection else 10.0 + direct_extension_seconds
        maximum_duration = self._baseline_network_close_bound_seconds(
            src_ip=src_ip,
            dst_ip=dst_ip,
            proto=proto,
            dst_port=dst_port,
            service=service,
            requested_duration_max=max(
                0.0,
                direct_close_bound - direct_extension_seconds,
            ),
            direct_extension_seconds=direct_extension_seconds,
            current_hour=current_hour,
            start=start,
            conn_state=planned_conn_state,
            payload_bytes=planned_payload_bytes,
        )
        browser_request_close_headroom = (
            self._baseline_network_close_bound_seconds(
                src_ip=src_ip,
                dst_ip=dst_ip,
                proto=proto,
                dst_port=dst_port,
                service=service,
                requested_duration_max=max(
                    0.0,
                    _BASELINE_BROWSER_CLOSE_HEADROOM.total_seconds() - direct_extension_seconds,
                ),
                direct_extension_seconds=direct_extension_seconds,
                current_hour=current_hour,
                start=start,
                conn_state=planned_conn_state,
                payload_bytes=planned_payload_bytes,
            )
            if is_browser_connection
            else 0.0
        )
        return maximum_duration, browser_request_close_headroom

    def _baseline_ids_connection_close_bound_seconds(
        self,
        *,
        src_ip: str,
        dst_ip: str,
        proto: str,
        dst_port: int,
        service: str,
        requested_duration_max: float,
        current_hour: datetime | None = None,
        start: datetime | None = None,
        conn_state: str = "SF",
        payload_bytes: int | None = 1,
    ) -> float:
        """Return the selected IDS companion connection's complete close bound."""

        if service == "dns" and proto in {"tcp", "udp"} and dst_port == 53:
            canonical_close_bound = max(
                requested_duration_max,
                dns_transport_close_headroom_seconds(caller_rtt_maximum=requested_duration_max),
            )
        else:
            canonical_close_bound = self._baseline_network_close_bound_seconds(
                src_ip=src_ip,
                dst_ip=dst_ip,
                proto=proto,
                dst_port=dst_port,
                service=service,
                requested_duration_max=requested_duration_max,
            )
        if current_hour is None and start is None:
            return canonical_close_bound
        if current_hour is None or start is None:
            raise ValueError("rendered IDS admission requires both current_hour and start")
        return self._baseline_rendered_network_close_bound_seconds(
            current_hour,
            start=start,
            src_ip=src_ip,
            dst_ip=dst_ip,
            proto=proto,
            conn_state=conn_state,
            payload_bytes=payload_bytes,
            canonical_close_bound_seconds=canonical_close_bound,
        )

    def _baseline_machine_account_admits(
        self,
        current_hour: datetime,
        *,
        start: datetime,
        src_ip: str = "",
        dst_ip: str = "",
    ) -> bool:
        """Return whether the complete machine-auth transport/logoff family fits."""

        endpoint_clock_headroom_seconds = self._baseline_endpoint_clock_positive_headroom(
            canonical_time=start + timedelta(seconds=30),
            os_categories=("windows",),
        ).total_seconds()
        transport_close_bound_seconds = remote_auth_transport_max_duration_seconds(
            source="machine_account_logon",
            outcome="success",
        )
        network_sensor_headroom_seconds = self._baseline_network_sensor_close_positive_headroom(
            canonical_time=start + timedelta(seconds=transport_close_bound_seconds),
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol="tcp",
            conn_state="SF",
            payload_bytes=1,
        ).total_seconds()
        return self._baseline_pass_admits(
            current_hour,
            start=start,
            end=start
            + timedelta(
                seconds=machine_account_authentication_close_bound_seconds(
                    endpoint_clock_headroom_seconds=endpoint_clock_headroom_seconds,
                    network_sensor_headroom_seconds=network_sensor_headroom_seconds,
                ),
                microseconds=1,
            ),
        )

    def _baseline_ssh_terminal_end_plan(
        self,
        current_hour: datetime,
        *,
        transport_start: datetime,
        post_activity_support_seconds: float = 30.0,
    ) -> SessionEndPlan | None:
        """Plan a bounded optional SSH family or reject it before bootstrap."""

        pass_end = self._baseline_pass_end(current_hour)
        if not self._baseline_pass_admits(
            current_hour,
            start=transport_start,
            end=transport_start
            + timedelta(
                seconds=ssh_action_deadline_transport_headroom_seconds(
                    min_duration_seconds=post_activity_support_seconds,
                    source_deadline=pass_end,
                    source_timing_planner=self._baseline_source_timing_planner(),
                    network_observation_planner=(self._baseline_network_observation_planner()),
                    observation_policy=getattr(
                        getattr(self, "dispatcher", None),
                        "observation_policy",
                        None,
                    ),
                )
            ),
        ):
            return None
        return SessionEndPlan(canonical_end=pass_end, authority="action_bundle")

    def _baseline_rdp_terminal_end_plan(
        self,
        current_hour: datetime,
        *,
        transport_start: datetime,
    ) -> SessionEndPlan | None:
        """Plan a bounded optional RDP family or reject it before bootstrap."""

        pass_end = self._baseline_pass_end(current_hour)
        source_timing_planner = self._baseline_source_timing_planner()
        logical_deadline = pass_end - rdp_action_deadline_source_tail(
            source_deadline=pass_end,
            source_timing_planner=source_timing_planner,
            network_observation_planner=self._baseline_network_observation_planner(),
        )
        if (
            transport_start
            + timedelta(
                seconds=rdp_action_deadline_transport_headroom_seconds(
                    source_deadline=pass_end,
                    source_timing_planner=source_timing_planner,
                    modeled_source=True,
                )
            )
            > logical_deadline
        ):
            return None
        return SessionEndPlan(canonical_end=pass_end, authority="action_bundle")

    def _baseline_endpoint_clock_positive_headroom(
        self,
        *,
        canonical_time: datetime,
        os_categories: tuple[str, ...],
    ) -> timedelta:
        """Return the active source planner's largest positive clock projection."""

        source_timing_planner = self._baseline_source_timing_planner()
        resolve_headroom = getattr(
            source_timing_planner,
            "endpoint_clock_positive_headroom",
            None,
        )
        if not callable(resolve_headroom):
            return timedelta(0)
        headrooms = tuple(
            resolve_headroom(
                canonical_time,
                os_category,
            )
            for os_category in os_categories
        )
        if any(
            type(headroom) is not timedelta or headroom < timedelta(0) for headroom in headrooms
        ):
            raise ValueError("endpoint clock planner returned an invalid positive headroom")
        return max(headrooms, default=timedelta(0))

    def _baseline_source_timing_planner(self) -> Any | None:
        """Return the engine/activity source planner without creating one."""

        source_timing_planner = getattr(self, "__dict__", {}).get("source_timing_planner")
        if source_timing_planner is not None:
            return source_timing_planner
        return getattr(
            getattr(self, "activity_generator", None),
            "__dict__",
            {},
        ).get("_source_timing_planner")

    def _baseline_network_observation_planner(self) -> Any | None:
        """Return the shared network observation planner without creating one."""

        dispatcher = getattr(self, "__dict__", {}).get("dispatcher")
        if dispatcher is None:
            dispatcher = getattr(
                getattr(self, "activity_generator", None),
                "__dict__",
                {},
            ).get("dispatcher")
        return getattr(dispatcher, "network_observation_planner", None)

    def _baseline_network_sensor_close_positive_headroom(
        self,
        *,
        canonical_time: datetime,
        src_ip: str = "",
        dst_ip: str = "",
        protocol: str = "",
        conn_state: str = "",
        payload_bytes: int | None = None,
    ) -> timedelta:
        """Return the active network planner's positive close projection."""

        network_observation_planner = self._baseline_network_observation_planner()
        resolve_headroom = getattr(
            network_observation_planner,
            "network_sensor_close_positive_headroom",
            None,
        )
        if not callable(resolve_headroom):
            return timedelta(0)
        headroom = resolve_headroom(
            canonical_time,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            conn_state=conn_state,
            payload_bytes=payload_bytes,
        )
        if type(headroom) is not timedelta or headroom < timedelta(0):
            raise ValueError("network sensor planner returned an invalid positive headroom")
        return headroom

    def _generate_baseline_email(
        self,
        current_hour: datetime,
        enabled_users: list,
        *,
        workflow_senders: set[str] | None = None,
    ) -> None:
        """Generate low-volume deterministic background email when explicitly configured."""
        email_config = self.scenario.environment.email
        if email_config is None or email_config.background_messages_per_user_per_day <= 0:
            return
        if self.start_time is not None and current_hour < self.start_time:
            return
        recipients = [user for user in enabled_users if user.email]
        if len(recipients) < 2:
            return
        hourly_rate = email_config.background_messages_per_user_per_day / 24.0
        planned_messages: list[tuple[datetime, EmailMessageEventSpec, User, System]] = []
        for user in recipients:
            if workflow_senders is not None and user.username in workflow_senders:
                continue
            rng = random.Random(
                _stable_seed(f"baseline_email:{self.scenario.name}:{user.username}:{current_hour}")
            )
            if rng.random() >= min(1.0, hourly_rate):
                continue
            source_system = self._find_system(user.primary_system or "")
            if source_system is None:
                source_system = next(
                    (
                        system
                        for system in self.scenario.environment.systems
                        if system.assigned_user == user.username
                    ),
                    None,
                )
            if source_system is None:
                continue
            event_time = current_hour + timedelta(seconds=rng.uniform(300, 3300))
            corpus_entries = self.activity_generator._email_background_corpus_entries()
            corpus_id = None
            if corpus_entries and rng.random() < min(0.35, len(corpus_entries) / 10.0):
                corpus_id = rng.choice(corpus_entries).entry_id
            hour_slot = int(current_hour.timestamp()) // 3600
            flow = ["internal", "inbound", "outbound"][(hour_slot + recipients.index(user)) % 3]
            sender = None
            if flow == "internal":
                target = rng.choice(
                    [candidate for candidate in recipients if candidate.username != user.username]
                )
                recipients_to = [target.email]
                actor = user
                actor_system = source_system
            elif flow == "inbound":
                local = rng.choice(recipients)
                sender_name = pick_email_background_local_part(rng, "inbound_local_parts")
                sender_domain = pick_email_background_domain(rng)
                sender = f"{sender_name}@{sender_domain}"
                recipients_to = [local.email]
                actor = local
                actor_system = self._find_system(local.primary_system or "") or source_system
            else:
                target_name = pick_email_background_local_part(rng, "outbound_local_parts")
                target_domain = pick_email_background_domain(rng)
                recipients_to = [f"{target_name}@{target_domain}"]
                actor = user
                actor_system = source_system
            spec = EmailMessageEventSpec(
                sender=sender,
                to=recipients_to,
                subject=None,
                body=None,
                corpus_id=corpus_id,
                verdict="clean",
                mail_action="deliver",
                outcome="delivered",
            )
            planned_messages.append((event_time, spec, actor, actor_system))

        for event_time, spec, actor, actor_system in sorted(
            planned_messages,
            key=lambda planned: planned[0],
        ):
            # The delivery bundle can own three SMTP hops plus a source-session
            # reservation through the first hop. Admit the whole delivery
            # before its pre-route DNS mutation; optional recipient reads apply
            # their own scenario-close guard inside the email owner.
            if not self._baseline_pass_admits(
                current_hour,
                start=event_time,
                end=event_time + _BASELINE_EMAIL_DELIVERY_HEADROOM,
            ):
                continue
            self.activity_generator.generate_email_message(
                spec=spec,
                actor=actor,
                system=actor_system,
                time=event_time,
                activity="Background email",
                storyline_id="",
            )

    def _generate_traffic_affinities(
        self,
        current_hour: datetime,
        local_dt: datetime,
        planned_logoffs: dict[tuple[str, str], float] | None,
    ) -> None:
        """Generate scenario-authored benign traffic affinities for this hour."""

        affinities = getattr(self.scenario.baseline_activity, "traffic_affinities", [])
        if not affinities:
            return

        for affinity in affinities:
            if affinity.direction == "inbound":
                self._generate_inbound_traffic_affinity(affinity, current_hour, local_dt)
            else:
                self._generate_user_traffic_affinity(
                    affinity,
                    current_hour,
                    local_dt,
                    planned_logoffs,
                )

    def _generate_user_traffic_affinity(
        self,
        affinity: Any,
        current_hour: datetime,
        local_dt: datetime,
        planned_logoffs: dict[tuple[str, str], float] | None,
    ) -> None:
        """Generate outbound/internal affinity traffic from eligible interactive users."""

        endpoint = affinity.destination
        if endpoint is None:
            return
        rng = random.Random(
            _stable_seed(f"traffic_affinity:{self.scenario.name}:{affinity.name}:{current_hour}")
        )
        for user in self.scenario.environment.users:
            if not user.enabled or not self._affinity_audience_matches_user(affinity, user):
                continue
            persona = self._get_user_persona(user)
            user_local = local_dt
            if persona and persona.work_timezone:
                user_local = ensure_utc(current_hour).astimezone(ZoneInfo(persona.work_timezone))
            if (
                persona
                and persona.uses_shift_traffic_window
                and affinity.cadence in (None, "business_hours")
            ):
                if not persona.shift_active_at(user_local):
                    continue
            elif not self._affinity_cadence_allows_hour(affinity, user_local):
                continue
            system = self._affinity_user_system(user)
            if system is None:
                continue
            sessions = [
                session
                for session in self.state_manager.get_sessions_on_system(system.hostname)
                if session.username == user.username and session.logon_type in (2, 10, 11)
            ]
            if not sessions:
                continue
            participant_rng = random.Random(
                _stable_seed(
                    f"traffic_affinity_participation:{affinity.name}:{user.username}:"
                    f"{current_hour.date().isoformat()}"
                )
            )
            if participant_rng.random() > affinity.participation:
                continue
            hourly_count = self._affinity_hourly_count(affinity, user.username, current_hour)
            if hourly_count <= 0:
                continue
            session = sessions[0]
            max_offset = 3599.0
            if planned_logoffs:
                max_offset = planned_logoffs.get((system.hostname, session.logon_id), max_offset)
            for _ in range(hourly_count):
                offset = min(max_offset, rng.uniform(0, 3599))
                if offset < 0:
                    continue
                event_time = current_hour + timedelta(seconds=offset)
                adjusted_time = self._activity_time_outside_locked_session(
                    session=session,
                    candidate_time=event_time,
                    activity_key=f"traffic_affinity:{affinity.name}",
                    current_hour=current_hour,
                    planned_logoffs=planned_logoffs,
                )
                if adjusted_time is None:
                    continue
                self._emit_affinity_event(
                    affinity=affinity,
                    endpoint=endpoint,
                    current_hour=current_hour,
                    src_ip=system.ip,
                    source_system=system,
                    user_obj=user,
                    session=session,
                    event_time=adjusted_time,
                    rng=rng,
                )

    def _generate_inbound_traffic_affinity(
        self,
        affinity: Any,
        current_hour: datetime,
        local_dt: datetime,
    ) -> None:
        """Generate inbound affinity traffic to a scenario-owned target."""

        if not self._affinity_cadence_allows_hour(affinity, local_dt):
            return
        endpoint = affinity.target
        if endpoint is None:
            return
        target_system = self._affinity_target_system(endpoint)
        if target_system is None:
            return
        rng = random.Random(
            _stable_seed(
                f"traffic_affinity_inbound:{self.scenario.name}:{affinity.name}:{current_hour}"
            )
        )
        lo, hi = affinity.per_client_sessions
        count = rng.randint(lo, hi)
        for _ in range(count):
            event_time = current_hour + timedelta(seconds=rng.uniform(0, 3599))
            src_ip = self._generate_external_web_client_ip(rng)
            self._emit_affinity_event(
                affinity=affinity,
                endpoint=endpoint,
                current_hour=current_hour,
                src_ip=src_ip,
                source_system=None,
                user_obj=None,
                session=None,
                event_time=event_time,
                rng=rng,
                target_system=target_system,
            )

    def _emit_affinity_event(
        self,
        *,
        affinity: Any,
        endpoint: Any,
        current_hour: datetime,
        src_ip: str,
        source_system: Any | None,
        user_obj: Any | None,
        session: Any | None,
        event_time: datetime,
        rng: random.Random,
        target_system: Any | None = None,
    ) -> None:
        """Emit one affinity occurrence through canonical generation paths."""

        resolved = self._resolve_affinity_endpoint(endpoint, source_system, target_system)
        if resolved["ip"] is None:
            return
        port = int(endpoint.port)
        proto = endpoint.proto
        service = endpoint.service or ("ssl" if port == 443 else "http" if port == 80 else None)
        sensor_conn_state = "SF" if proto == "tcp" else ""
        sensor_payload_bytes: int | None = 1
        if affinity.kind == "web":
            direct_request_close_headroom = self._baseline_web_affinity_headroom_seconds(
                affinity.request_profile
            )
            direct_extension_seconds = (
                tls_completed_extension_headroom_seconds()
                if proto == "tcp" and port == 443 and service != ""
                else 0.0
            )
            request_close_headroom = self._baseline_network_close_bound_seconds(
                src_ip=src_ip,
                dst_ip=resolved["ip"],
                proto=proto,
                dst_port=port,
                service=service,
                requested_duration_max=max(
                    0.0,
                    direct_request_close_headroom - direct_extension_seconds,
                ),
                direct_extension_seconds=direct_extension_seconds,
            )
            maximum_duration = request_close_headroom + _BASELINE_AUTHORED_ROUTE_REQUEST_GAP_SECONDS
        else:
            profile = affinity.connection_profile
            configured_durations = getattr(profile, "durations", None)
            configured_orig = getattr(profile, "orig_bytes", None)
            configured_resp = getattr(profile, "resp_bytes", None)
            configured_conn_states = getattr(profile, "conn_states", {"SF": 1.0})
            if proto == "tcp" and any(
                state in {"S0", "S1", "SH", "SHR"} for state in configured_conn_states
            ):
                sensor_conn_state = ""
                sensor_payload_bytes = None
            maximum_duration = (
                float(configured_durations[1])
                if configured_durations and len(configured_durations) == 2
                else 10.0
            )
            if proto == "tcp" and port in {80, 443} and service != "":
                maximum_body = max(
                    int(configured_orig[1]) if configured_orig else 8000,
                    int(configured_resp[1]) if configured_resp else 80000,
                )
                normalized_service = "http" if port == 80 else "ssl"
                direct_extension_seconds = (
                    tls_completed_extension_headroom_seconds()
                    if normalized_service == "ssl"
                    else 0.0
                )
                direct_close_bound = max(
                    13.0,
                    maximum_duration + (12.0 if normalized_service == "ssl" else 4.0),
                    http_response_parent_duration_floor(maximum_body) + 12.0,
                )
                maximum_duration = self._baseline_network_close_bound_seconds(
                    src_ip=src_ip,
                    dst_ip=resolved["ip"],
                    proto=proto,
                    dst_port=port,
                    service=service,
                    requested_duration_max=max(
                        0.0,
                        direct_close_bound - direct_extension_seconds,
                    ),
                    direct_extension_seconds=direct_extension_seconds,
                )
            elif service == "dns":
                maximum_duration = max(
                    maximum_duration,
                    dns_transport_close_headroom_seconds(caller_rtt_maximum=0.35),
                )
            elif service == "ntp":
                maximum_duration = max(
                    maximum_duration,
                    ntp_transport_close_headroom_seconds(),
                )
            else:
                maximum_duration = self._baseline_network_close_bound_seconds(
                    src_ip=src_ip,
                    dst_ip=resolved["ip"],
                    proto=proto,
                    dst_port=port,
                    service=service,
                    requested_duration_max=maximum_duration,
                )
        uses_explicit_proxy = self._baseline_uses_explicit_proxy(
            src_ip=src_ip,
            dst_ip=resolved["ip"],
            proto=proto,
            dst_port=port,
            service=service,
        )
        maximum_duration = self._baseline_rendered_network_close_bound_seconds(
            current_hour,
            start=event_time,
            src_ip="" if uses_explicit_proxy else src_ip,
            dst_ip="" if uses_explicit_proxy else resolved["ip"],
            proto=proto,
            conn_state=sensor_conn_state,
            payload_bytes=sensor_payload_bytes,
            canonical_close_bound_seconds=maximum_duration,
        )
        rendered_request_close_headroom = (
            maximum_duration - _BASELINE_AUTHORED_ROUTE_REQUEST_GAP_SECONDS
            if affinity.kind == "web"
            else maximum_duration
        )
        if not self._baseline_pass_admits(
            current_hour,
            start=event_time,
            end=event_time + timedelta(seconds=maximum_duration),
        ):
            return
        self.state_manager.set_current_time(event_time)
        if affinity.kind == "web":
            os_cat = _get_os_category(source_system.os) if source_system is not None else "windows"
            pid = -1
            if user_obj is not None and source_system is not None and session is not None:
                try:
                    pid = self.world_planner.ensure_connection_process(
                        user=user_obj,
                        system=source_system,
                        session=session,
                        time=event_time,
                        service=service or "ssl",
                        rng=rng,
                        destination_hostname=resolved["host"],
                    )
                except (AttributeError, ValueError):
                    pid = -1
            BrowserSessionActionBundle(
                request=BrowserSessionRequest(
                    src_ip=src_ip,
                    dst_ip=resolved["ip"],
                    time=event_time,
                    hostname=resolved["host"] or resolved["ip"],
                    dst_port=port,
                    proto=proto,
                    service=service,
                    source_system=source_system,
                    pid=pid,
                    domain_tags=tuple(resolved["tags"]),
                    source_os=os_cat,
                    browsing_intensity="normal",
                    require_browser_like_domain=False,
                    transfer_variant_key=(
                        f"{src_ip}:{resolved['host'] or resolved['ip']}:{event_time.isoformat()}"
                    ),
                    route_profile=affinity.request_profile,
                    user_agent=self._affinity_user_agent(
                        os_cat,
                        rng,
                        source_system=source_system,
                        src_ip=src_ip,
                        hostname=resolved["host"] or resolved["ip"],
                        domain_tags=tuple(resolved["tags"]),
                    ),
                    same_host_only=True,
                    latest_request_time=(
                        self._baseline_pass_end(current_hour)
                        - timedelta(seconds=rendered_request_close_headroom)
                        if self._baseline_pass_is_terminal(current_hour)
                        else None
                    ),
                    source="baseline_traffic_affinity",
                ),
                executor=self.activity_generator,
                rng=rng,
            ).execute()
            return

        profile = affinity.connection_profile
        duration = self._affinity_range_sample(rng, getattr(profile, "durations", None), 0.1, 10.0)
        orig_bytes = int(
            self._affinity_range_sample(rng, getattr(profile, "orig_bytes", None), 200, 8000)
        )
        resp_bytes = int(
            self._affinity_range_sample(rng, getattr(profile, "resp_bytes", None), 500, 80000)
        )
        conn_states = configured_conn_states
        conn_state = rng.choices(
            list(conn_states),
            weights=[float(weight) for weight in conn_states.values()],
            k=1,
        )[0]
        self.activity_generator.generate_connection(
            src_ip=src_ip,
            dst_ip=resolved["ip"],
            time=event_time,
            dst_port=port,
            proto=proto,
            service=service,
            duration=duration,
            orig_bytes=orig_bytes,
            resp_bytes=resp_bytes,
            conn_state=conn_state,
            emit_dns=bool(resolved["host"]),
            source_system=source_system,
            hostname=resolved["host"] or "",
            preserve_dst_ip=False,
        )

    @staticmethod
    def _baseline_web_affinity_headroom_seconds(request_profile: Any | None) -> float:
        """Return a conservative close bound for an authored browser affinity."""

        maximum_body = 0
        for route in getattr(request_profile, "routes", ()) or ():
            for profile in (getattr(route, "methods", {}) or {}).values():
                for body_range in (
                    getattr(profile, "request_body_bytes", None),
                    getattr(profile, "response_body_bytes", None),
                ):
                    if body_range:
                        maximum_body = max(maximum_body, int(body_range[1]))
                for multipart in (
                    getattr(profile, "request_multipart", None),
                    getattr(profile, "response_multipart", None),
                ):
                    if multipart is not None:
                        maximum_body = max(
                            maximum_body,
                            BaselineMixin._baseline_multipart_profile_body_bound(multipart),
                        )
        return max(
            _BASELINE_BROWSER_CLOSE_HEADROOM.total_seconds(),
            math.ceil(http_response_parent_duration_floor(maximum_body) + 12.0),
        )

    @staticmethod
    def _baseline_multipart_profile_body_bound(multipart: Any) -> int:
        """Return the maximum exact serialized size for a multipart profile."""

        from evidenceforge.generation.activity.http_multipart import (
            build_http_multipart_context,
        )

        # Browser requests and generic responses are the normal route-profile
        # families. Include curl as well so an overlay/user-agent choice cannot
        # make this admission bound smaller than the canonical serializer.
        return max(
            build_http_multipart_context(
                multipart,
                stable_key="baseline-affinity-headroom",
                client_family=family,
            ).body_len
            for family in ("browser", "curl", "generic")
        )

    def _resolve_affinity_endpoint(
        self,
        endpoint: Any,
        source_system: Any | None,
        target_system: Any | None = None,
    ) -> dict[str, Any]:
        resolver = getattr(self, "network_resolver", None)
        src_host = getattr(source_system, "hostname", "") if source_system is not None else ""
        if endpoint.identity and resolver is not None:
            resolved = resolver.resolve_identity(
                endpoint.identity, src_host=src_host, host=endpoint.host
            )
            return {"host": resolved.host, "ip": resolved.ip or endpoint.ip, "tags": resolved.tags}
        if endpoint.system:
            target_system = self._find_system(endpoint.system)
        host = endpoint.host
        ip = endpoint.ip
        if target_system is not None:
            host = host or (
                target_system.public_hostnames[0]
                if getattr(target_system, "public_hostnames", None)
                else target_system.hostname
            )
            ip = ip or target_system.ip
        if host and not ip and resolver is not None:
            resolved = resolver.resolve_host(host, src_host=src_host)
            ip = resolved.ip
            tags = resolved.tags
        else:
            tags = resolver.tags_for_host(host) if resolver is not None else ()
        return {"host": host, "ip": ip, "tags": tags}

    def _affinity_target_system(self, endpoint: Any) -> Any | None:
        if getattr(endpoint, "system", None):
            return self._find_system(endpoint.system)
        if getattr(endpoint, "ip", None):
            return getattr(self.activity_generator, "_ip_to_system", {}).get(endpoint.ip)
        if getattr(endpoint, "identity", None):
            identity = self.network_resolver.identity(endpoint.identity)
            for ip in getattr(identity, "ips", []) if identity is not None else []:
                system = getattr(self.activity_generator, "_ip_to_system", {}).get(ip)
                if system is not None:
                    return system
        return None

    def _affinity_user_system(self, user: User) -> System | None:
        if user.primary_system:
            return self._find_system(user.primary_system)
        return next(
            (
                system
                for system in self.scenario.environment.systems
                if system.assigned_user == user.username
            ),
            None,
        )

    def _affinity_audience_matches_user(self, affinity: Any, user: User) -> bool:
        audience = affinity.audience
        if audience.users and user.username not in audience.users:
            return False
        if audience.personas and (user.persona or "") not in audience.personas:
            return False
        if audience.groups and not (set(user.groups) & set(audience.groups)):
            return False
        system = self._affinity_user_system(user)
        if audience.systems and (system is None or system.hostname not in audience.systems):
            return False
        return True

    def _baseline_destination_allowed_by_suppression(
        self,
        *,
        domain: str | None,
        requested_tags: tuple[str, ...],
        source_user: User | None,
        source_host: str,
        kind: str,
        direction: str,
        rng: random.Random,
    ) -> bool:
        suppressions = self.scenario.baseline_activity.traffic_suppression
        if not suppressions or not domain:
            return True

        normalized_domain = domain.lower().rstrip(".")
        domain_tags = set(requested_tags)
        identity_id = ""
        resolver = getattr(self, "network_resolver", None)
        if resolver is not None:
            identity = resolver.identity_for_host(normalized_domain)
            if identity is not None:
                identity_id = identity.id
                domain_tags.update(identity.tags)
        if not domain_tags:
            from evidenceforge.generation.activity.dns_registry import get_domain_tags

            domain_tags.update(get_domain_tags(normalized_domain))

        source_system = self._find_system(source_host) if source_host else None
        for suppression in suppressions:
            if suppression.kind is not None and suppression.kind != kind:
                continue
            if suppression.direction is not None and suppression.direction != direction:
                continue
            if not self._traffic_audience_matches(suppression.audience, source_user, source_system):
                continue
            has_selector = bool(suppression.identities or suppression.domains or suppression.tags)
            matches_selector = not has_selector
            if suppression.identities and identity_id in suppression.identities:
                matches_selector = True
            if suppression.domains and normalized_domain in {
                value.lower().rstrip(".") for value in suppression.domains
            }:
                matches_selector = True
            if suppression.tags and domain_tags.intersection(suppression.tags):
                matches_selector = True
            if not matches_selector:
                continue
            if suppression.factor <= 0:
                return False
            if suppression.factor < 1.0 and rng.random() > suppression.factor:
                return False
        return True

    def _traffic_audience_matches(
        self,
        audience: Any,
        user: User | None,
        system: System | None,
    ) -> bool:
        if audience.users:
            if user is None or user.username not in audience.users:
                return False
        if audience.personas:
            if user is None or (user.persona or "") not in audience.personas:
                return False
        if audience.groups:
            if user is None or not (set(user.groups) & set(audience.groups)):
                return False
        if audience.systems and (system is None or system.hostname not in audience.systems):
            return False
        return True

    def _affinity_cadence_allows_hour(self, affinity: Any, local_dt: datetime) -> bool:
        cadence = affinity.cadence or (
            "business_hours" if affinity.direction != "inbound" else "diffuse"
        )
        if cadence == "business_hours":
            return local_dt.weekday() <= 4 and 7 <= local_dt.hour <= 19
        if cadence == "periodic":
            return local_dt.hour % 2 == 0
        return True

    def _affinity_hourly_count(self, affinity: Any, client_key: str, current_hour: datetime) -> int:
        lo, hi = affinity.per_client_sessions
        if hi <= 0:
            return 0
        rng = random.Random(
            _stable_seed(
                f"traffic_affinity_count:{affinity.name}:{client_key}:{current_hour.isoformat()}:"
                f"{affinity.seed if affinity.seed is not None else ''}"
            )
        )
        # Convert scenario-level count intent into sparse hourly activity.
        daily_count = rng.randint(lo, hi)
        hourly_probability = min(0.85, max(0.02, daily_count / 16))
        if rng.random() > hourly_probability:
            return 0
        return 1 + (1 if rng.random() < min(0.35, affinity.weight) else 0)

    def _affinity_range_sample(
        self,
        rng: random.Random,
        value_range: Any,
        default_lo: float,
        default_hi: float,
    ) -> float:
        if value_range and len(value_range) == 2:
            return rng.uniform(float(value_range[0]), float(value_range[1]))
        return rng.uniform(default_lo, default_hi)

    def _affinity_user_agent(
        self,
        os_cat: str,
        rng: random.Random,
        *,
        source_system: Any | None = None,
        src_ip: str = "unknown",
        hostname: str | None = None,
        domain_tags: tuple[str, ...] = (),
    ) -> str:
        return self._source_sticky_browser_user_agent(
            source_system=source_system,
            src_ip=src_ip,
            os_cat=os_cat,
            rng=rng,
            hostname=hostname,
            domain_tags=domain_tags,
        )

    def _source_sticky_browser_user_agent(
        self,
        *,
        source_system: Any | None,
        src_ip: str,
        os_cat: str,
        rng: random.Random,
        profile: dict[str, Any] | None = None,
        hostname: str | None = None,
        domain_tags: tuple[str, ...] = (),
    ) -> str:
        """Return a browser UA that is stable for one source host."""

        from evidenceforge.generation.activity.web_session_profiles import pick_web_user_agent

        source_key = src_ip
        if source_system is not None:
            source_key = ":".join(
                str(part)
                for part in (
                    getattr(source_system, "hostname", ""),
                    getattr(source_system, "ip", ""),
                    getattr(source_system, "os", ""),
                    getattr(source_system, "type", ""),
                )
            )
        default_profile = {
            "user_agent_pool": "browser_any",
            "user_agent_pool_by_os": {
                "windows": "browser_windows",
                "linux": "browser_linux",
            },
        }
        selected_profile = profile or default_profile
        pool_by_os = selected_profile.get("user_agent_pool_by_os")
        if isinstance(pool_by_os, dict):
            pool_name = str(pool_by_os.get(os_cat) or "")
        else:
            pool_name = str(selected_profile.get("user_agent_pool") or "")
        stable_rng = random.Random(
            _stable_seed(f"baseline_browser_ua:{source_key}:{os_cat}:{pool_name}")
        )
        _ = rng  # Keep call sites explicit about caller RNG ownership.
        user_agent = pick_web_user_agent(stable_rng, selected_profile, source_os=os_cat)
        proxy_user_agent_for_context = getattr(
            self.activity_generator,
            "_proxy_user_agent_for_context",
            None,
        )
        if callable(proxy_user_agent_for_context):
            return proxy_user_agent_for_context(
                stable_rng,
                source_system,
                hostname=hostname,
                domain_tags=list(domain_tags),
                existing_user_agent=user_agent,
                apply_domain_override=False,
            )
        return user_agent

    def _generate_baseline(self, resume_cursor: CheckpointCursor | None = None) -> None:
        """Generate baseline activity for all enabled users.

        Iterates hour-by-hour through the time window, generating activity
        for each enabled user based on their persona, intensity, and variation.
        Optionally runs a warm-up phase first to pre-populate state.
        """
        logger.info("Starting baseline activity generation")

        enabled_users = [u for u in self.scenario.environment.users if u.enabled]
        logger.info(f"Generating baseline for {len(enabled_users)} enabled users")

        if resume_cursor is None:
            # Initialize pending unlocks for cross-hour lock/unlock persistence.
            self._pending_unlocks: dict[str, tuple] = {}

            # Emit initial DHCP leases (during warm-up they're suppressed from output
            # but establish lease state for periodic renewals).
            self._emit_dhcp_leases()

        total_hours = max(
            1,
            math.ceil((self.end_time - self.start_time).total_seconds() / 3600),
        )

        # --- Warm-up phase: pre-populate state without emitting ---
        warmup_hours = math.ceil(self.warmup_duration.total_seconds() / 3600)
        total_simulated_hours = warmup_hours + total_hours
        resume_hour: datetime | None = None
        if resume_cursor is not None:
            if resume_cursor.completed_simulated_hours > total_simulated_hours:
                raise RuntimeError("checkpoint cursor exceeds the scenario duration")
            if resume_cursor.phase == "warmup":
                if resume_cursor.next_hour is None:
                    raise RuntimeError("warm-up checkpoint cursor omitted its next hour")
                resume_hour = datetime.fromisoformat(resume_cursor.next_hour)
                if not self.warmup_start_time < resume_hour < self.start_time:
                    raise RuntimeError("warm-up checkpoint cursor is outside the warm-up window")
                expected_completed = int(
                    (resume_hour - self.warmup_start_time).total_seconds() // 3600
                )
                if resume_cursor.completed_simulated_hours != expected_completed:
                    raise RuntimeError("warm-up checkpoint cursor hour count is inconsistent")
            elif resume_cursor.phase == "collection":
                if resume_cursor.next_hour is None:
                    raise RuntimeError("collection checkpoint cursor omitted its next hour")
                resume_hour = datetime.fromisoformat(resume_cursor.next_hour)
                if not self.start_time <= resume_hour < self.end_time:
                    raise RuntimeError("collection checkpoint cursor is outside the output window")
                expected_completed = warmup_hours + int(
                    (resume_hour - self.start_time).total_seconds() // 3600
                )
                if resume_cursor.completed_simulated_hours != expected_completed:
                    raise RuntimeError("collection checkpoint cursor hour count is inconsistent")
            elif resume_cursor.phase == "tail":
                if resume_cursor.completed_simulated_hours != total_simulated_hours:
                    raise RuntimeError("tail checkpoint cursor hour count is inconsistent")
                logger.info("Resuming after the completed baseline at the tail-work cursor")
                return
            else:  # pragma: no cover - validated CheckpointCursor contract
                raise RuntimeError("checkpoint cursor phase is unsupported")

        resume_in_warmup = resume_cursor is not None and resume_cursor.phase == "warmup"
        if warmup_hours > 0 and (resume_cursor is None or resume_in_warmup):
            logger.info(f"Running {warmup_hours}-hour warm-up for state pre-population")
            profiler = getattr(self, "profiler", None)
            if profiler is not None:
                profiler.begin_phase("warmup")
            self._report_progress(
                "phase_start",
                {
                    "phase": "warmup",
                    "description": f"Warm-up: pre-populating state ({warmup_hours}h)",
                },
            )

            current_hour = self.warmup_start_time if resume_hour is None else resume_hour
            warmup_count = 0 if resume_cursor is None else resume_cursor.completed_simulated_hours

            while current_hour < self.start_time:
                warmup_count += 1
                logger.debug(f"Warm-up hour {warmup_count}/{warmup_hours}: {current_hour}")

                self._report_progress(
                    "warmup_progress",
                    {
                        "hour": warmup_count,
                        "total_hours": warmup_hours,
                        "completed_simulated_hours": warmup_count - 1,
                        "total_simulated_hours": total_simulated_hours,
                        "current_time": current_hour,
                    },
                )

                BaselineMixin._profile_begin_hour(self, "warmup", current_hour)
                self._generate_hour(current_hour, enabled_users, flush_emitters=False)
                next_hour = self._baseline_pass_end(current_hour)
                with BaselineMixin._baseline_profile_span(self, "baseline.post_hour_cleanup"):
                    self.state_manager.sweep_closed_connections(next_hour)
                    allocation_cutoff = next_hour - _PID_ALLOCATION_OPEN_WINDOW
                    self.state_manager.advance_pid_allocation_watermark(allocation_cutoff)
                    self.activity_generator.finalize_foreground_process_lifetimes(allocation_cutoff)
                    self.activity_generator.advance_process_state_watermark(allocation_cutoff)
                    self.activity_generator.advance_application_channel_watermark(allocation_cutoff)
                    # The application watermark may retire a deferred SSH channel and
                    # transfer its authenticated retirement proof to the action-owned
                    # close continuation. Consume every due continuation before a
                    # checkpoint attempts to capture transient-free owner state.
                    self.activity_generator.finalize_ssh_session_lifecycles(allocation_cutoff)
                checkpoint_after_hour = getattr(self, "_checkpoint_after_completed_hour", None)
                if next_hour < self.start_time and checkpoint_after_hour is not None:
                    with BaselineMixin._baseline_profile_span(self, "baseline.checkpoint"):
                        checkpoint_after_hour(
                            completed_simulated_hours=warmup_count,
                            next_hour=next_hour,
                        )
                BaselineMixin._profile_end_hour(self)
                current_hour += timedelta(hours=1)

            logger.info(f"Warm-up complete: processed {warmup_count} hours")
            self._report_progress("phase_end", {"phase": "warmup"})
            if profiler is not None:
                profiler.end_phase("warmup")
            from evidenceforge.generation.activity.bash_commands import reset_bash_command_memory

            # Warm-up pre-populates durable state but does not emit visible shell/syslog rows.
            # Reset visible-output texture memory so non-emitted warm-up commands do not
            # exhaust exact-repeat budgets for the actual collection window.
            reset_bash_command_memory()
            self._extra_syslog_sudo_command_counts = {}
            self._extra_syslog_sudo_command_host_counts = {}

        # --- Real baseline: emit sensor startup and begin output ---
        profiler = getattr(self, "profiler", None)
        if profiler is not None:
            profiler.begin_phase("collection")
        checkpoint_after_hour = getattr(self, "_checkpoint_after_completed_hour", None)
        if resume_cursor is None or resume_in_warmup:
            self._emit_sensor_startup()
            if warmup_hours > 0 and checkpoint_after_hour is not None:
                # A cadence point coincident with this phase boundary must contain the
                # post-transition state: warm-up-only texture is reset and sensor startup
                # has already been emitted before the collection cursor is published.
                checkpoint_after_hour(
                    completed_simulated_hours=warmup_hours,
                    next_hour=self.start_time,
                )
            current_hour = self.start_time
            hour_count = 0
        else:
            assert resume_cursor is not None and resume_cursor.phase == "collection"
            assert resume_hour is not None
            current_hour = resume_hour
            hour_count = resume_cursor.completed_simulated_hours - warmup_hours

        while current_hour < self.end_time:
            hour_count += 1
            logger.debug(f"Processing hour {hour_count}: {current_hour}")

            self._report_progress(
                "hour_progress",
                {
                    "hour": hour_count,
                    "total_hours": total_hours,
                    "completed_simulated_hours": warmup_hours + hour_count - 1,
                    "total_simulated_hours": total_simulated_hours,
                    "current_time": current_hour,
                },
            )

            BaselineMixin._profile_begin_hour(self, "collection", current_hour)
            self._generate_hour(current_hour, enabled_users)
            # Evict completed/failed connections to bound memory during long runs
            next_hour = self._baseline_pass_end(current_hour)
            with BaselineMixin._baseline_profile_span(self, "baseline.post_hour_cleanup"):
                self.state_manager.sweep_closed_connections(next_hour)
                allocation_cutoff = next_hour - _PID_ALLOCATION_OPEN_WINDOW
                self.state_manager.advance_pid_allocation_watermark(allocation_cutoff)
                self.activity_generator.finalize_foreground_process_lifetimes(allocation_cutoff)
                self.activity_generator.advance_process_state_watermark(allocation_cutoff)
                self.activity_generator.advance_application_channel_watermark(allocation_cutoff)
                self.activity_generator.finalize_ssh_session_lifecycles(allocation_cutoff)
            if checkpoint_after_hour is not None:
                with BaselineMixin._baseline_profile_span(self, "baseline.checkpoint"):
                    checkpoint_after_hour(
                        completed_simulated_hours=warmup_hours + hour_count,
                        next_hour=next_hour,
                    )
            BaselineMixin._profile_end_hour(self)
            current_hour += timedelta(hours=1)

        logger.info(f"Baseline generation complete: processed {hour_count} hours")
        if profiler is not None:
            profiler.end_phase("collection")

    def _generate_stale_account_noise(self, current_hour: datetime) -> None:
        """Generate noise events for stale/inactive accounts.

        Simulates multiple traces left by accounts that are disabled but still
        referenced by automated systems:
        - Failed network logons (~15%/hour): monitoring, backup trying cached creds
        - Kerberos pre-auth failures (~5%/hour): cached TGT renewal attempts on DC
        - Scheduled task failures (~3%/hour): lingering tasks configured with stale creds
        - Service startup failures (~2%/hour, first hour only): services using stale creds
        """
        stale_accounts = self.scenario.environment.stale_accounts
        if not stale_accounts:
            return

        rng = _get_rng()
        systems = self.scenario.environment.systems
        servers = [s for s in systems if s.type in ("server", "domain_controller")]
        dcs = [s for s in systems if s.type == "domain_controller"]
        windows_servers = [s for s in servers if "windows" in s.os.lower()]
        target_systems = servers if servers else systems

        # Check if this is the first hour of the scenario (for service startup failures)
        is_first_hour = current_hour == self.start_time

        for stale in stale_accounts:
            stale_user = User(
                username=stale.username,
                full_name=stale.username,
                email=f"{stale.username}@system.local",
                enabled=False,
            )

            # Pattern 1: Failed network logon (~15%/hour)
            if rng.random() < 0.15:
                target_system = rng.choice(target_systems)
                source_system = rng.choice(target_systems)
                event_time = current_hour + timedelta(seconds=rng.uniform(0, 3599))
                if self._baseline_pass_admits(
                    current_hour,
                    start=event_time,
                    end=event_time + timedelta(seconds=4),
                ):
                    self.state_manager.set_current_time(event_time)
                    self.activity_generator.generate_failed_logon(
                        user=stale_user,
                        system=target_system,
                        time=event_time,
                        logon_type=3,
                        source_ip=source_system.ip,
                    )

            # Pattern 2: Kerberos pre-auth failure on DC (~15%/hour)
            if rng.random() < 0.15 and dcs:
                dc = rng.choice(dcs)
                source_system = rng.choice(target_systems)
                if source_system.ip == dc.ip:
                    remote_clients = [target for target in target_systems if target.ip != dc.ip]
                    source_system = rng.choice(remote_clients) if remote_clients else None
                event_time = current_hour + timedelta(seconds=rng.uniform(0, 3599))
                if self._baseline_pass_admits(
                    current_hour,
                    start=event_time,
                    end=event_time + timedelta(seconds=0.04),
                ):
                    self.state_manager.set_current_time(event_time)
                    self.activity_generator.generate_kerberos_preauth_failed(
                        username=stale.username,
                        source_ip=source_system.ip if source_system is not None else "",
                        dc_hostname=dc.hostname,
                        time=event_time,
                        status="0x12",  # KDC_ERR_CLIENT_REVOKED (disabled account)
                        emit_connection=source_system is not None,
                    )

            # Pattern 3: Scheduled task failure (~3%/hour)
            if rng.random() < 0.03 and windows_servers:
                task_host = rng.choice(windows_servers)
                event_time = current_hour + timedelta(seconds=rng.uniform(0, 3599))
                if self._baseline_pass_admits(current_hour, start=event_time):
                    self.state_manager.set_current_time(event_time)
                    # Failed batch logon for the scheduled task
                    self.activity_generator.generate_failed_logon(
                        user=stale_user,
                        system=task_host,
                        time=event_time,
                        logon_type=4,  # Batch logon (scheduled task)
                        source_ip=task_host.ip,
                    )

            # Pattern 4: Service startup failure (first hour only, ~2%)
            if is_first_hour and rng.random() < 0.02 and windows_servers:
                svc_host = rng.choice(windows_servers)
                event_time = current_hour + timedelta(seconds=rng.randint(0, 300))
                if self._baseline_pass_admits(current_hour, start=event_time):
                    self.state_manager.set_current_time(event_time)
                    # Failed service logon
                    self.activity_generator.generate_failed_logon(
                        user=stale_user,
                        system=svc_host,
                        time=event_time,
                        logon_type=5,  # Service logon
                        source_ip=svc_host.ip,
                    )

    def _generate_baseline_failed_logons(self, current_hour: datetime) -> None:
        """Generate realistic baseline failed logon patterns.

        Three patterns:
        1. Password typo: 1-2 failed logons immediately before a successful one
        2. Scheduled task with stale creds: periodic failures on specific hosts
        3. Management sweep: burst of failures across multiple servers
        """
        rng = _get_rng()
        terminal_pass = self._baseline_pass_is_terminal(current_hour)
        pass_end = self._baseline_pass_end(current_hour)
        systems = self.scenario.environment.systems
        servers = [s for s in systems if s.type in ("server", "domain_controller")]
        if not servers:
            servers = systems
        enabled_users = [u for u in self.scenario.environment.users if u.enabled]
        if not enabled_users:
            return

        # Pattern 1: Password typo before successful logon (~3 per hour in
        # a medium environment). Pick a random user and system.
        n_typos = rng.randint(1, max(1, len(enabled_users) // 3))
        for _ in range(n_typos):
            if rng.random() > 0.15:  # ~15% chance per slot
                continue
            user = rng.choice(enabled_users)
            system = next(
                (s for s in systems if s.assigned_user == user.username),
                rng.choice(systems),
            )
            base_time = current_hour + timedelta(seconds=rng.uniform(0, 3599))
            if not terminal_pass:
                self.state_manager.set_current_time(base_time)
            # 1-2 failures then success
            n_fails = rng.randint(1, 2)
            for i in range(n_fails):
                fail_time = base_time + timedelta(seconds=i * rng.randint(2, 8))
                if terminal_pass and not self._baseline_pass_admits(current_hour, start=fail_time):
                    continue
                if terminal_pass:
                    self.state_manager.set_current_time(fail_time)
                self.activity_generator.generate_failed_logon(
                    user=user,
                    system=system,
                    time=fail_time,
                    logon_type=2,  # interactive
                    exclusive_end=pass_end if terminal_pass else None,
                )

        # Pattern 2: Scheduled task with stale creds (deterministic per scenario).
        # Pick configured hosts and a plausible service account name.
        _sched_seed = _stable_seed(self.scenario.name + "_sched_fail")
        _sched_rng = random.Random(_sched_seed)
        _sched_config = scheduled_stale_credentials_config()
        configured_names = _sched_config.get("account_base_names", [])
        _svc_names = [
            str(name).strip() for name in configured_names if isinstance(name, str) and name.strip()
        ] or [
            "svc_backup",
            "svc_monitor",
            "svc_report",
            "svc_deploy",
            "svc_scan",
            "svc_patch",
            "svc_build",
            "svc_sync",
            "svc_jobs",
            "svc_batch",
        ]
        # Ensure no collision with actual scenario accounts
        _existing = {u.username for u in self.scenario.environment.users} | set(
            self.scenario.environment.service_accounts
        )
        _sched_acct = _pick_non_colliding_account_name(
            rng=_sched_rng,
            existing_accounts=_existing,
            base_names=_svc_names,
        )
        _sched_user = User(
            username=_sched_acct,
            full_name=_sched_acct,
            email=f"{_sched_acct}@system.local",
            enabled=False,
        )
        host_min = max(1, _as_int(_sched_config.get("host_count_min"), 1))
        host_max = max(host_min, _as_int(_sched_config.get("host_count_max"), 2))
        n_sched_hosts = min(_sched_rng.randint(host_min, host_max), len(servers))
        _sched_hosts = _sched_rng.sample(servers, n_sched_hosts)
        hour_idx = int((current_hour - self.start_time).total_seconds() / 3600)
        for host in _sched_hosts:
            for sched_second in _scheduled_stale_failure_offsets(
                scenario_name=self.scenario.name,
                account_name=_sched_acct,
                hostname=host.hostname,
                hour_idx=hour_idx,
                config=_sched_config,
            ):
                sched_time = current_hour + timedelta(seconds=sched_second)
                if not self._baseline_pass_admits(current_hour, start=sched_time):
                    continue
                self.state_manager.set_current_time(sched_time)
                self.activity_generator.generate_failed_logon(
                    user=_sched_user,
                    system=host,
                    time=sched_time,
                    logon_type=4,  # batch (scheduled task)
                    source_ip=host.ip,
                )

        # Pattern 3: Management software sweep (1-2 per business day).
        # Use scenario-local time for business-hour gating.
        _local = current_hour
        if hasattr(self, "_scenario_tz") and self._scenario_tz and current_hour.tzinfo is not None:
            _local = current_hour.astimezone(self._scenario_tz)
        is_business = 0 <= _local.weekday() <= 4 and 8 <= _local.hour <= 17
        # Fire at ~10am and ~2pm (deterministic per scenario)
        if is_business and _local.hour in (10, 14) and rng.random() < 0.5:
            _mgmt_acct = _pick_non_colliding_account_name(
                rng=rng,
                existing_accounts=_existing,
                base_names=["svc_mgmt"],
            )
            _mgmt_user = User(
                username=_mgmt_acct,
                full_name=_mgmt_acct,
                email=f"{_mgmt_acct}@system.local",
                enabled=False,
            )
            n_targets = min(rng.randint(5, 15), len(servers))
            targets = rng.sample(servers, n_targets)
            sweep_start = current_hour + timedelta(seconds=rng.randint(0, 1800))
            for i, target in enumerate(targets):
                sweep_time = sweep_start + timedelta(seconds=i * rng.uniform(1.0, 3.0))
                if not self._baseline_pass_admits(
                    current_hour,
                    start=sweep_time,
                    end=sweep_time + timedelta(seconds=4),
                ):
                    continue
                self.state_manager.set_current_time(sweep_time)
                self.activity_generator.generate_failed_logon(
                    user=_mgmt_user,
                    system=target,
                    time=sweep_time,
                    logon_type=3,  # network
                    source_ip=rng.choice(servers).ip,
                )

        # Pattern 4: Active-user Kerberos pre-auth failure (password typo at lock screen).
        # ~2% chance per active user per hour → 0-2 events total in a 10-user scenario.
        dcs = [s for s in systems if s.type == "domain_controller"]
        if dcs:
            for user in enabled_users:
                if rng.random() < 0.02:
                    dc = rng.choice(dcs)
                    user_system = next(
                        (s for s in systems if s.assigned_user == user.username),
                        rng.choice(systems),
                    )
                    event_time = current_hour + timedelta(seconds=rng.uniform(0, 3599))
                    if not self._baseline_pass_admits(
                        current_hour,
                        start=event_time,
                        end=event_time + timedelta(seconds=0.04),
                    ):
                        continue
                    self.state_manager.set_current_time(event_time)
                    self.activity_generator.generate_kerberos_preauth_failed(
                        username=user.username,
                        source_ip=user_system.ip,
                        dc_hostname=dc.hostname,
                        time=event_time,
                        status="0x18",  # KDC_ERR_PREAUTH_FAILED (bad password)
                        emit_connection=True,
                    )

    def _generate_lateral_movement_noise(
        self,
        current_hour: datetime,
        *,
        workflow_backup_transfers: set[tuple[str, str]] | None = None,
    ) -> None:
        """Generate legitimate service account lateral movement between servers.

        Produces realistic inter-server traffic that analysts must distinguish
        from malicious lateral movement: backup agents, monitoring, patching,
        AD replication, application-to-database connections, etc.

        Each pattern is conditional on the environment having the required
        infrastructure (file servers, DB servers, DCs, Linux hosts, etc.).
        """
        rng = _get_rng()
        systems = self.scenario.environment.systems
        if len(systems) < 2:
            return

        # Classify systems by role and OS for pattern matching
        dcs = [s for s in systems if s.type == "domain_controller"]
        servers = [s for s in systems if s.type in ("server", "domain_controller")]
        workstations = [s for s in systems if s.type == "workstation"]
        windows_sys = [s for s in systems if "windows" in s.os.lower()]
        linux_sys = [s for s in systems if _get_os_category(s.os) == "linux"]

        # Role-based classification
        file_servers = [s for s in servers if "file_server" in s.roles]
        db_servers = [s for s in servers if "database" in s.roles or "db_server" in s.roles]
        web_servers = [s for s in servers if "web_server" in s.roles]
        mail_servers = [s for s in servers if "mail_server" in s.roles]
        print_servers = [s for s in servers if "print_server" in s.roles]
        dns_servers = [s for s in servers if "dns_server" in s.roles]
        nfs_servers = [s for s in linux_sys if "nfs_server" in s.roles]

        def _db_servers_for_service(service: str) -> list[Any]:
            return [db for db in db_servers if _baseline_database_service_supported(db, service)]

        # Compute local hour for time-of-day gating
        if hasattr(self, "_scenario_tz") and self._scenario_tz:
            local_dt = current_hour.replace(tzinfo=UTC).astimezone(self._scenario_tz)
        else:
            local_dt = current_hour
        local_hour = local_dt.hour
        is_business_hours = 8 <= local_hour <= 18

        def _emit_conn(src_sys, dst_sys, port, service=None, proto="tcp", pattern_key=""):
            """Helper: emit a connection with hash-based periodic offset."""
            if proto == "tcp":
                effective = _baseline_success_port_for_target(
                    dst_sys,
                    port,
                    service,
                    rng,
                    getattr(self, "world_model", None),
                )
                if effective is None:
                    return
                port, service = effective
            # Deterministic phase per (pattern, src, dst) triple for reproducibility
            phase_seed = f"lat_{pattern_key}_{src_sys.hostname}_{dst_sys.hostname}_{port}"
            phase = _stable_seed(phase_seed) % 3600
            jitter = rng.gauss(0, 60)  # ~1min jitter
            offset = max(0, min(3599, phase + jitter))
            ts = current_hour + timedelta(seconds=offset)
            maximum_duration = self._baseline_network_close_bound_seconds(
                src_ip=src_sys.ip,
                dst_ip=dst_sys.ip,
                proto=proto,
                dst_port=port,
                service=service,
                requested_duration_max=30.0,
                direct_extension_seconds=(
                    tls_completed_extension_headroom_seconds()
                    if proto == "tcp" and (port == 443 or service == "ssl")
                    else 0.0
                ),
                current_hour=current_hour,
                start=ts,
                conn_state="",
                payload_bytes=1 if service is not None else None,
            )
            if not self._baseline_pass_admits(
                current_hour,
                start=ts,
                end=ts + timedelta(seconds=maximum_duration),
            ):
                return
            self.state_manager.set_current_time(ts)
            duration = rng.uniform(0.1, 30.0)
            orig_bytes, resp_bytes = _profile_connection_payload_bytes(
                {"service": service, "proto": proto}, rng
            )
            self.activity_generator.generate_connection(
                src_ip=src_sys.ip,
                dst_ip=dst_sys.ip,
                time=ts,
                dst_port=port,
                proto=proto,
                service=service,
                duration=duration,
                orig_bytes=orig_bytes,
                resp_bytes=resp_bytes,
                emit_dns=True,
                source_system=src_sys,
            )

        # === Windows Server Patterns ===

        # 1. Backup agent → file servers (SMB 445)
        if file_servers and servers:
            for fs in file_servers:
                if rng.random() < 0.40:  # 1-3/hour → ~40% per check
                    src = rng.choice([s for s in servers if s != fs] or servers)
                    if (
                        workflow_backup_transfers
                        and (src.hostname, fs.hostname) in workflow_backup_transfers
                    ):
                        continue
                    _emit_conn(src, fs, 445, "smb")

        # 2. Backup agent → database servers (SQL 1433)
        mssql_db_servers = _db_servers_for_service("mssql")
        if mssql_db_servers and servers:
            for db in mssql_db_servers:
                if rng.random() < 0.30:
                    src = rng.choice([s for s in servers if s != db] or servers)
                    _emit_conn(src, db, 1433, "mssql")

        # 3. Monitoring agent → managed Windows hosts (WMI 135)
        if windows_sys and len(windows_sys) > 1:
            monitored = rng.sample(windows_sys, min(rng.randint(1, 3), len(windows_sys)))
            for target in monitored:
                if rng.random() < 0.50:
                    src = rng.choice([s for s in servers if s != target] or windows_sys)
                    _emit_conn(src, target, 135)

        # 4. Deployment/patching → app servers (WinRM 5985)
        if servers and len(servers) > 1:
            if rng.random() < 0.20:
                src = rng.choice(servers)
                dst = rng.choice([s for s in servers if s != src] or servers)
                _emit_conn(src, dst, 5985)

        # 5. Vulnerability scanner → hosts (multi-port, bursty)
        if rng.random() < 0.05 and len(systems) > 1:  # Rare — scan window
            targets = rng.sample(systems, min(rng.randint(2, 5), len(systems)))
            scanner = rng.choice(servers or systems)
            for target in targets:
                if target != scanner:
                    port = rng.choice([22, 80, 135, 443, 445, 3389, 8080])
                    _emit_conn(scanner, target, port)

        # 6. Log collector → hosts (TCP 9997)
        if servers and len(systems) > 1:
            if rng.random() < 0.30:
                collector = rng.choice(servers)
                target = rng.choice([s for s in systems if s != collector] or systems)
                _emit_conn(collector, target, 9997)

        # 7. AD replication between DCs (LDAP 389)
        if len(dcs) >= 2:
            for _ in range(rng.randint(2, 4)):
                src_dc, dst_dc = rng.sample(dcs, 2)
                _emit_conn(src_dc, dst_dc, 389, "ldap")

        # 8. Print server → workstations (SMB 445)
        if print_servers and workstations:
            if rng.random() < 0.25:
                ps = rng.choice(print_servers)
                ws = rng.choice(workstations)
                _emit_conn(ps, ws, 445, "smb")

        # 9. WSUS → Windows clients (HTTP 8530)
        if servers and workstations:
            if rng.random() < 0.10:
                wsus = rng.choice(servers)
                client = rng.choice(workstations)
                _emit_conn(wsus, client, 8530, "http")

        # 10. Certificate authority → servers (HTTPS 443)
        if servers and len(servers) > 1:
            if rng.random() < 0.05:
                ca = rng.choice(servers)
                target = rng.choice([s for s in servers if s != ca] or servers)
                _emit_conn(ca, target, 443, "ssl")

        # 11. DFS replication → file servers (RPC 135)
        if len(file_servers) >= 2:
            for _ in range(rng.randint(1, 3)):
                src_fs, dst_fs = rng.sample(file_servers, 2)
                _emit_conn(src_fs, dst_fs, 135)

        # 12. Exchange → DCs (LDAP 389)
        if mail_servers and dcs:
            for _ in range(rng.randint(3, 6)):
                ms = rng.choice(mail_servers)
                dc = rng.choice(dcs)
                _emit_conn(ms, dc, 389, "ldap")

        # === Application Patterns ===

        # 13. HR app → database (SQL 1433, business hours)
        if mssql_db_servers and servers and is_business_hours:
            if rng.random() < 0.50:
                app_srv = rng.choice([s for s in servers if s not in mssql_db_servers] or servers)
                db = rng.choice(mssql_db_servers)
                for _ in range(rng.randint(2, 5)):
                    _emit_conn(app_srv, db, 1433, "mssql")

        # 14. Web app → database (various ports)
        if web_servers and db_servers:
            db_targets = [
                (db, port, service)
                for db in db_servers
                for port, service in ((1433, "mssql"), (3306, "mysql"), (5432, "postgresql"))
                if _baseline_database_service_supported(db, service)
            ]
            if db_targets:
                for ws in web_servers:
                    num_queries = rng.randint(5, 15) if is_business_hours else rng.randint(1, 3)
                    db, port, svc = rng.choice(db_targets)
                    for _ in range(num_queries):
                        _emit_conn(ws, db, port, svc)

        # 15. CI/CD → build targets (SSH 22, business hours)
        if linux_sys and len(linux_sys) > 1 and is_business_hours:
            if rng.random() < 0.20:
                ci = rng.choice(linux_sys)
                target = rng.choice([s for s in linux_sys if s != ci] or linux_sys)
                _emit_conn(ci, target, 22, "ssh")

        # === Security Infrastructure ===

        # 16. EDR management → endpoints (HTTPS 443)
        if servers and len(systems) > 1:
            if rng.random() < 0.10:
                mgmt = rng.choice(servers)
                endpoint = rng.choice([s for s in systems if s != mgmt] or systems)
                _emit_conn(mgmt, endpoint, 443, "ssl")

        # 17. DNS zone transfers (TCP 53)
        if len(dns_servers) >= 2:
            if rng.random() < 0.30:
                primary, secondary = rng.sample(dns_servers, 2)
                _emit_conn(secondary, primary, 53, "dns")
        elif dcs and len(dcs) >= 2:
            if rng.random() < 0.30:
                primary, secondary = rng.sample(dcs, 2)
                _emit_conn(secondary, primary, 53, "dns")

        # 18. RADIUS auth (UDP 1812)
        if dcs and workstations:
            if rng.random() < 0.15:
                ws = rng.choice(workstations)
                dc = rng.choice(dcs)
                offset = rng.uniform(0, 3599)
                ts = current_hour + timedelta(seconds=offset)
                close_bound = self._baseline_network_close_bound_seconds(
                    src_ip=ws.ip,
                    dst_ip=dc.ip,
                    proto="udp",
                    dst_port=1812,
                    service=None,
                    requested_duration_max=0.1,
                    current_hour=current_hour,
                    start=ts,
                    conn_state="",
                    payload_bytes=1,
                )
                if self._baseline_pass_admits(
                    current_hour,
                    start=ts,
                    end=ts + timedelta(seconds=close_bound),
                ):
                    self.state_manager.set_current_time(ts)
                    self.activity_generator.generate_connection(
                        src_ip=ws.ip,
                        dst_ip=dc.ip,
                        time=ts,
                        dst_port=1812,
                        proto="udp",
                        duration=rng.uniform(0.01, 0.1),
                        orig_bytes=rng.randint(100, 300),
                        resp_bytes=rng.randint(100, 300),
                        source_system=ws,
                    )

        # 19. VPN concentrator → internal (matches remote user activity)
        # Modeled as external-to-internal connections through a server
        if servers and rng.random() < 0.10:
            vpn_gw = rng.choice(servers)
            internal = rng.choice([s for s in systems if s != vpn_gw] or systems)
            _emit_conn(vpn_gw, internal, rng.choice([443, 445, 3389]))

        # === Linux Patterns ===

        # 20. NFS mounts (TCP 2049)
        if nfs_servers and linux_sys:
            clients = [s for s in linux_sys if s not in nfs_servers]
            if clients:
                for client in rng.sample(clients, min(2, len(clients))):
                    if rng.random() < 0.40:
                        _emit_conn(client, rng.choice(nfs_servers), 2049, "nfs")

        # 21. Config management → Linux hosts (SSH 22)
        if linux_sys and len(linux_sys) > 1:
            if rng.random() < 0.20:
                mgmt = rng.choice(linux_sys)
                target = rng.choice([s for s in linux_sys if s != mgmt] or linux_sys)
                _emit_conn(mgmt, target, 22, "ssh")

        # 22. rsync backup between Linux servers (SSH 22)
        linux_servers = [s for s in linux_sys if s.type in ("server", "domain_controller")]
        if len(linux_servers) >= 2:
            if rng.random() < 0.20:
                src, dst = rng.sample(linux_servers, 2)
                _emit_conn(src, dst, 22, "ssh")

        # 23. Docker registry pull (HTTPS 443 or 5000)
        if linux_sys and len(linux_sys) > 1:
            if rng.random() < 0.15:
                puller = rng.choice(linux_sys)
                registry = rng.choice([s for s in linux_sys if s != puller] or linux_sys)
                _emit_conn(puller, registry, rng.choice([443, 5000]), "ssl")

        # 24. Cron SCP/SFTP transfers (SSH 22)
        if len(linux_sys) >= 2:
            if rng.random() < 0.15:
                src, dst = rng.sample(linux_sys, 2)
                _emit_conn(src, dst, 22, "ssh")

        # 25. Centralized syslog relay through each sender's canonical route.
        syslog_routes = tuple(self._canonical_syslog_routes().values())
        if syslog_routes and rng.random() < 0.30:
            route = rng.choice(syslog_routes)
            sender = route.sender
            collector = route.receiver
            offset = rng.uniform(0, 3599)
            ts = current_hour + timedelta(seconds=offset)
            close_bound = self._baseline_network_close_bound_seconds(
                src_ip=sender.ip,
                dst_ip=collector.ip,
                proto=route.protocol,
                dst_port=route.port,
                service="syslog",
                requested_duration_max=60.0,
                current_hour=current_hour,
                start=ts,
                conn_state="",
                payload_bytes=1,
            )
            if self._baseline_pass_admits(
                current_hour,
                start=ts,
                end=ts + timedelta(seconds=close_bound),
            ):
                self.state_manager.set_current_time(ts)
                forwarder_pid, forwarder_image = self._syslog_forwarder_identity(sender)
                self.activity_generator.generate_connection(
                    src_ip=sender.ip,
                    dst_ip=collector.ip,
                    time=ts,
                    dst_port=route.port,
                    proto=route.protocol,
                    service="syslog",
                    duration=rng.uniform(1.0, 60.0),
                    orig_bytes=rng.randint(500, 10000),
                    resp_bytes=0,
                    source_system=sender,
                    pid=forwarder_pid,
                    process_image=forwarder_image,
                    suppress_source_pid_inference=forwarder_pid <= 0,
                )

        # 26. LDAP client → directory server (389/636)
        if linux_sys and dcs:
            for lx in rng.sample(linux_sys, min(2, len(linux_sys))):
                if rng.random() < 0.25:
                    dc = rng.choice(dcs)
                    port = rng.choice([389, 636])
                    svc = "ldap" if port == 389 else "ssl"
                    _emit_conn(lx, dc, port, svc)

    @staticmethod
    def _baseline_generic_session_kind(system: System) -> str:
        """Resolve baseline activity sessions without creating implicit RDP."""

        if _get_os_category(system.os) == "linux" and (system.type or "workstation").lower() in {
            "server",
            "domain_controller",
        }:
            return "ssh"
        return "interactive"

    def _ensure_session_on_system(
        self,
        user: User,
        system: System,
        time: datetime,
        rng: random.Random,
        *,
        current_hour: datetime | None = None,
    ) -> str | None:
        """Ensure the user has an active session on the target system.

        Returns the logon_id for the session. If no session exists on
        this specific system, creates a logon with an appropriate type
        (interactive for workstations, network/RDP for servers).
        """
        if _get_os_category(system.os) == "windows":
            existing_interactive = self._existing_windows_interactive_session(
                user,
                system,
                time,
            )
            if existing_interactive is not None:
                existing_interactive.last_activity_time = time
                return existing_interactive.logon_id

        session_kind = self._baseline_generic_session_kind(system)
        session_end_plan = None
        active_session = None
        if current_hour is not None and session_kind == "ssh":
            active_session = next(
                (
                    session
                    for session in self.state_manager.get_active_sessions_for_user_at(
                        user.username,
                        time,
                    )
                    if session.system == system.hostname
                    and session.session_kind == session_kind
                    and _session_started_by(session, time)
                    and (
                        (
                            session_deadline := self.state_manager.get_session_end_time(
                                session.logon_id
                            )
                        )
                        is None
                        or ensure_utc(time) < ensure_utc(session_deadline)
                    )
                    and (
                        session.network_close_time is None
                        or ensure_utc(time) < ensure_utc(session.network_close_time)
                    )
                ),
                None,
            )
            if active_session is None:
                if not self._baseline_pass_is_terminal(
                    current_hour
                ) and not self._baseline_pass_admits(
                    current_hour,
                    start=time,
                    end=time + timedelta(hours=1),
                ):
                    return None

        if hasattr(self, "world_planner"):
            if session_end_plan is None:
                session = self.world_planner.ensure_user_session(
                    user,
                    system,
                    time,
                    rng,
                    session_kind=session_kind,
                    allow_existing=(session_kind != "ssh" or active_session is not None),
                    required_until=(
                        current_hour + timedelta(hours=1)
                        if session_kind == "ssh" and current_hour is not None
                        else None
                    ),
                )
            else:
                session = self.world_planner.ensure_user_session(
                    user,
                    system,
                    time,
                    rng,
                    session_kind=session_kind,
                    session_end_plan=session_end_plan,
                    allow_existing=False,
                )
            return session.logon_id if session is not None else None

        sessions = self.state_manager.get_sessions_for_user(user.username)
        session_on_system = next(
            (s for s in sessions if s.system == system.hostname and _session_started_by(s, time)),
            None,
        )
        if session_on_system:
            return session_on_system.logon_id

        logon_time = time - timedelta(seconds=rng.randint(1, 5))
        self.state_manager.set_current_time(logon_time)
        sys_type = (system.type or "workstation").lower()
        sampled_logon_type = (
            rng.choices([3, 10], weights=[70, 30], k=1)[0]
            if sys_type in {"server", "domain_controller"}
            else 2
        )
        return self.activity_generator.generate_logon(
            user=user,
            system=system,
            time=logon_time,
            logon_type=2 if sampled_logon_type == 10 else sampled_logon_type,
        )

    def _existing_windows_interactive_session(
        self,
        user: User,
        system: System,
        time: datetime,
    ) -> Any | None:
        """Return an already-started same-user Windows interactive session."""
        candidates = [
            session
            for session in self.state_manager.get_active_sessions_for_user_at(
                user.username,
                time,
            )
            if session.system == system.hostname
            and session.logon_type in {2, 10, 11}
            and session.session_kind not in {"network", "service"}
            and _session_started_by(session, time)
        ]
        if not candidates:
            return None
        return max(candidates, key=lambda session: session.start_time)

    def _generate_suspicious_noise(
        self, current_hour: datetime, *, interleave_authored: bool = False
    ) -> None:
        """Generate suspicious-but-benign ambient noise events.

        Creates events that look suspicious in isolation but have legitimate
        explanations: after-hours admin logins, PowerShell/cmd on non-admin
        workstations, failed logon bursts, service account anomalies.
        """
        noise_level = self.scenario.baseline_activity.suspicious_noise
        rng = _get_rng()
        pass_end = self._baseline_pass_end(current_hour)
        terminal_pass = self._baseline_pass_is_terminal(current_hour)

        num_events = get_suspicious_event_count(noise_level, rng)
        if num_events == 0:
            return

        enabled_users = [u for u in self.scenario.environment.users if u.enabled]
        systems = self.scenario.environment.systems
        personas = self.scenario.personas

        def before_macos_activity(result: dict[str, Any]) -> None:
            system = result.get("system")
            if (
                interleave_authored
                and system is not None
                and _get_os_category(system.os) == "macos"
                and self._baseline_pass_admits(current_hour, start=result["time"])
            ):
                self._execute_authored_events_for_hour(current_hour, through=result["time"])

        for event_ordinal in range(num_events):
            pattern_info = pick_suspicious_pattern(
                rng, enabled_users, systems, personas, current_hour
            )
            if not pattern_info:
                continue

            pattern_type = pattern_info["type"]

            if pattern_type == "after_hours_admin":
                result = generate_after_hours_admin(
                    rng,
                    enabled_users,
                    systems,
                    current_hour,
                    self.activity_generator.timing_runtime,
                    event_ordinal,
                )
                if result:
                    before_macos_activity(result)
                    event_time = result["time"]
                    if not self._baseline_pass_admits(current_hour, start=event_time):
                        continue
                    target_system = result["system"]
                    if (
                        hasattr(self, "world_planner")
                        and _get_os_category(target_system.os) == "linux"
                        and (target_system.type or "workstation").lower()
                        in {"server", "domain_controller"}
                    ):
                        self.world_planner.ensure_user_session(
                            result["user"],
                            target_system,
                            event_time,
                            rng,
                            session_kind="ssh",
                            allow_existing=True,
                            required_until=current_hour + timedelta(hours=1),
                        )
                    else:
                        self.activity_generator.generate_logon(
                            user=result["user"],
                            system=target_system,
                            time=result["time"],
                            logon_type=(2 if result["logon_type"] == 10 else result["logon_type"]),
                        )

            elif pattern_type == "suspicious_cli":
                result = generate_suspicious_cli(
                    rng,
                    enabled_users,
                    systems,
                    current_hour,
                    self.scenario.environment.domain or "corp.local",
                    self.activity_generator.timing_runtime,
                    event_ordinal,
                    world_model=getattr(self, "world_model", None),
                )
                if result:
                    if not self._baseline_pass_admits(current_hour, start=result["time"]):
                        continue
                    aligned_time = self._align_rsat_with_future_workstation_session(
                        result["user"],
                        result["system"],
                        result["time"],
                        pass_end,
                        rng,
                    )
                    if aligned_time is None or not self._baseline_pass_admits(
                        current_hour,
                        start=aligned_time,
                    ):
                        continue
                    result["time"] = aligned_time
                    before_macos_activity(result)
                    logon_id = self._ensure_session_on_system(
                        result["user"],
                        result["system"],
                        result["time"],
                        rng,
                        current_hour=current_hour,
                    )
                    if logon_id is None:
                        continue
                    pid = self.activity_generator.generate_process(
                        user=result["user"],
                        system=result["system"],
                        time=result["time"],
                        logon_id=logon_id,
                        process_name=result["process_name"],
                        command_line=result["command_line"],
                    )
                    self._schedule_foreground_process_termination(
                        user=result["user"],
                        system=result["system"],
                        start_time=result["time"],
                        pid=pid,
                        process_name=result["process_name"],
                        command_line=result["command_line"],
                        logon_id=logon_id,
                        rng=rng,
                    )

            elif pattern_type == "failed_logon_burst":
                result = generate_failed_logon_burst(
                    rng,
                    enabled_users,
                    systems,
                    current_hour,
                    self.activity_generator.timing_runtime,
                    event_ordinal,
                )
                if result:
                    before_macos_activity(result)
                    # Generate failed logons followed by a success
                    user = result["user"]
                    system = result["system"]
                    base_time = result["time"]
                    if not self._baseline_pass_admits(current_hour, start=base_time):
                        continue
                    for i in range(result["num_failures"]):
                        fail_time = base_time + timedelta(seconds=i * rng.randint(2, 8))
                        if terminal_pass and not self._baseline_pass_admits(
                            current_hour,
                            start=fail_time,
                        ):
                            continue
                        self.activity_generator.generate_failed_logon(
                            user=user,
                            system=system,
                            time=fail_time,
                            logon_type=2,  # Interactive (typing password wrong)
                            exclusive_end=pass_end if terminal_pass else None,
                        )
                    # Successful logon after the failures
                    success_time = base_time + timedelta(
                        seconds=result["num_failures"] * 5 + rng.randint(3, 15)
                    )
                    if not terminal_pass or self._baseline_pass_admits(
                        current_hour,
                        start=success_time,
                    ):
                        before_macos_activity({**result, "time": success_time})
                        self.activity_generator.generate_logon(
                            user=user,
                            system=system,
                            time=success_time,
                            logon_type=2,
                        )

            elif pattern_type == "service_account_anomaly":
                result = generate_service_account_anomaly(
                    rng,
                    enabled_users,
                    systems,
                    current_hour,
                    self.activity_generator.timing_runtime,
                    event_ordinal,
                )
                # This compatibility Type-3 occurrence has no transport or
                # bounded session-end plan. Its State session may legitimately
                # remain open at the capture cutoff, so only its point start is
                # constrained by the terminal pass.
                if result and self._baseline_pass_admits(
                    current_hour,
                    start=result["time"],
                ):
                    before_macos_activity(result)
                    self.activity_generator.generate_logon(
                        user=result["user"],
                        system=result["system"],
                        time=result["time"],
                        logon_type=result["logon_type"],
                    )

            elif pattern_type == "suspicious_dns":
                result = generate_suspicious_dns(
                    rng,
                    enabled_users,
                    systems,
                    current_hour,
                    self.activity_generator.timing_runtime,
                    event_ordinal,
                )
                if result and self._baseline_pass_admits(
                    current_hour,
                    start=result["time"],
                    end=result["time"]
                    + timedelta(
                        seconds=dns_transport_close_headroom_seconds(caller_rtt_maximum=0.35)
                    ),
                ):
                    before_macos_activity(result)
                    # Emit DNS query via a UDP/53 connection with DnsContext
                    from evidenceforge.events.contexts import DnsContext

                    dns_server_ips = activity_dns_resolver_ips(
                        self.activity_generator, result["system"].ip
                    )
                    dns_server_ip = rng.choice(dns_server_ips)
                    canonical_close_bound = dns_transport_close_headroom_seconds(
                        caller_rtt_maximum=0.35
                    )
                    rendered_close_bound = self._baseline_network_close_bound_seconds(
                        src_ip=result["system"].ip,
                        dst_ip=dns_server_ip,
                        proto="udp",
                        dst_port=53,
                        service="dns",
                        requested_duration_max=canonical_close_bound,
                        current_hour=current_hour,
                        start=result["time"],
                        conn_state="SF",
                        payload_bytes=1,
                    )
                    if not self._baseline_pass_admits(
                        current_hour,
                        start=result["time"],
                        end=result["time"] + timedelta(seconds=rendered_close_bound),
                    ):
                        continue
                    dns_ctx = DnsContext(
                        query=result["hostname"],
                        trans_id=rng.randint(1, 65535),
                        qtype=1,
                        query_type="A",
                        rcode="NOERROR",
                        rcode_num=0,
                        answers=[_generate_random_external_ip(rng)],
                        TTLs=[
                            float(
                                _dns_base_ttl(
                                    result["hostname"],
                                    _dns_is_internal_name(
                                        result["hostname"],
                                        self.scenario.environment.domain or "corp.local",
                                    ),
                                )
                            )
                        ],
                        rtt=_dns_rtt(rng, dns_server_ip),
                    )
                    self.state_manager.set_current_time(result["time"])
                    self.activity_generator.generate_connection(
                        src_ip=result["system"].ip,
                        dst_ip=dns_server_ip,
                        time=result["time"],
                        dst_port=53,
                        proto="udp",
                        service="dns",
                        duration=rng.uniform(0.001, 0.05),
                        orig_bytes=rng.randint(40, 100),
                        resp_bytes=rng.randint(80, 400),
                        dns=dns_ctx,
                    )

            elif pattern_type == "unusual_outbound":
                result = generate_unusual_outbound(
                    rng,
                    enabled_users,
                    systems,
                    current_hour,
                    self.activity_generator.timing_runtime,
                    event_ordinal,
                )
                if result:
                    before_macos_activity(result)
                    requested_duration_max = 120.0 if result.get("large_transfer") else 10.0
                    maximum_duration = self._baseline_network_close_bound_seconds(
                        src_ip=result["system"].ip,
                        dst_ip=result["dst_ip"],
                        proto="tcp",
                        dst_port=result["dst_port"],
                        service=result["service"],
                        requested_duration_max=requested_duration_max,
                        direct_extension_seconds=(
                            tls_completed_extension_headroom_seconds()
                            if result["service"] == "ssl"
                            else 0.0
                        ),
                        current_hour=current_hour,
                        start=result["time"],
                    )
                    if not self._baseline_pass_admits(
                        current_hour,
                        start=result["time"],
                        end=result["time"] + timedelta(seconds=maximum_duration),
                    ):
                        continue
                    self.state_manager.set_current_time(result["time"])
                    # Large transfers get bigger byte counts
                    if result.get("large_transfer"):
                        orig_bytes = rng.randint(500000, 5000000)
                        resp_bytes = rng.randint(1000, 50000)
                        duration = rng.uniform(10.0, 120.0)
                    else:
                        orig_bytes = rng.randint(500, 5000)
                        resp_bytes = rng.randint(1000, 50000)
                        duration = rng.uniform(0.5, 10.0)
                    self.activity_generator.generate_connection(
                        src_ip=result["system"].ip,
                        dst_ip=result["dst_ip"],
                        time=result["time"],
                        dst_port=result["dst_port"],
                        service=result["service"],
                        duration=duration,
                        orig_bytes=orig_bytes,
                        resp_bytes=resp_bytes,
                        emit_dns=True,
                        hostname=result.get("hostname"),
                    )

            elif pattern_type == "scheduled_scan_overlap":
                result = generate_scheduled_scan_overlap(
                    rng,
                    enabled_users,
                    systems,
                    current_hour,
                    self.activity_generator.timing_runtime,
                    event_ordinal,
                )
                if result and self._baseline_pass_admits(
                    current_hour,
                    start=result["time"],
                    end=result["time"] + timedelta(seconds=36),
                ):
                    ScheduledScanOverlapActionBundle(
                        executor=self,
                        request=ScheduledScanOverlapRequest(
                            scanner=result["scanner"],
                            targets=tuple(result["targets"]),
                            time=result["time"],
                            rng=rng,
                        ),
                    ).execute()

            elif pattern_type in ("temp_dir_execution", "unusual_powershell"):
                gen_fn = (
                    generate_temp_dir_execution
                    if pattern_type == "temp_dir_execution"
                    else generate_unusual_powershell
                )
                if pattern_type == "unusual_powershell":
                    result = gen_fn(
                        rng,
                        enabled_users,
                        systems,
                        current_hour,
                        self.scenario.environment.domain or "corp.local",
                        self.activity_generator.timing_runtime,
                        event_ordinal,
                        world_model=getattr(self, "world_model", None),
                    )
                else:
                    result = gen_fn(
                        rng,
                        enabled_users,
                        systems,
                        current_hour,
                        self.activity_generator.timing_runtime,
                        event_ordinal,
                        world_model=getattr(self, "world_model", None),
                    )
                if result and self._baseline_pass_admits(
                    current_hour,
                    start=result["time"],
                ):
                    before_macos_activity(result)
                    self.state_manager.set_current_time(result["time"])
                    logon_id = self._ensure_session_on_system(
                        result["user"],
                        result["system"],
                        result["time"],
                        rng,
                        current_hour=current_hour,
                    )
                    if logon_id is None:
                        continue
                    pid = self.activity_generator.generate_process(
                        user=result["user"],
                        system=result["system"],
                        time=result["time"],
                        logon_id=logon_id,
                        process_name=result["process_name"],
                        command_line=result["command_line"],
                    )
                    self._schedule_foreground_process_termination(
                        user=result["user"],
                        system=result["system"],
                        start_time=result["time"],
                        pid=pid,
                        process_name=result["process_name"],
                        command_line=result["command_line"],
                        logon_id=logon_id,
                        rng=rng,
                    )

    def _execute_scheduled_scan_overlap_bundle(self, request: ScheduledScanOverlapRequest) -> None:
        """Expand a suspicious-but-benign scheduled scanner overlap."""

        scan_ports = [22, 80, 135, 443, 445, 3389, 8080, 8443]
        rng = request.rng
        for target in request.targets:
            for port in rng.sample(scan_ports, rng.randint(2, 4)):
                scan_time = request.time + timedelta(seconds=rng.uniform(0, 30))
                conn_state, service, duration, orig_bytes, resp_bytes = _nmap_probe_profile(
                    port,
                    target,
                    rng,
                )
                current_hour = request.time.replace(minute=0, second=0, microsecond=0)
                if BaselineMixin._baseline_pass_is_terminal(self, current_hour):
                    payload_bytes = (
                        0
                        if conn_state in {"S0", "S1", "SH", "SHR", "REJ"}
                        else max(0, orig_bytes + resp_bytes)
                    )
                    close_bound = self._baseline_network_close_bound_seconds(
                        src_ip=request.scanner.ip,
                        dst_ip=target.ip,
                        proto="tcp",
                        dst_port=port,
                        service=service,
                        requested_duration_max=duration,
                        current_hour=current_hour,
                        start=scan_time,
                        conn_state=conn_state,
                        payload_bytes=payload_bytes,
                    )
                    if not self._baseline_pass_admits(
                        current_hour,
                        start=scan_time,
                        end=scan_time + timedelta(seconds=close_bound),
                    ):
                        continue
                self.state_manager.set_current_time(scan_time)
                self.activity_generator.generate_connection(
                    src_ip=request.scanner.ip,
                    dst_ip=target.ip,
                    time=scan_time,
                    dst_port=port,
                    proto="tcp",
                    service=service,
                    duration=duration,
                    orig_bytes=orig_bytes,
                    resp_bytes=resp_bytes,
                    source_system=request.scanner,
                    conn_state=conn_state,
                    emit_dns=False,
                    suppress_application_side_effects=True,
                )

    def _terminate_stale_processes(self, current_hour: datetime) -> None:
        """Terminate processes that have exceeded their expected lifetime.

        Called per-hour. Process lifetime depends on type:
        - System processes (svchost, lsass, csrss, services, explorer): never
        - Browsers/editors (chrome, firefox, outlook, code): 1-4 hours
        - Build tools (msbuild, gcc, npm): 5-30 minutes
        - Other: 30min-2 hours
        """
        system_patterns = (
            # Windows core
            "svchost",
            "lsass",
            "csrss",
            "services.exe",
            "explorer.exe",
            "smss",
            "wininit",
            "winlogon",
            "fontdrvhost",
            "dwm.exe",
            "userinit.exe",
            "runtimebroker",
            "searchindexer",
            "msmpeng",
            "sqlservr",
            # Linux core
            "systemd",
            "cron",
            "crond",
            "sshd",
            "rsyslogd",
            "journald",
            "udevd",
            "logind",
            "snapd",
            "timesyncd",
            "networkmanager",
            "dbus-daemon",
            "bash",
            "agetty",
            "mysqld",
            "postgres",
        )
        short_lived = (
            "msbuild",
            "gcc",
            "npm",
            "make",
            "dotnet",
            "cargo",
            "node.exe",
            "whoami.exe",
            "hostname.exe",
            "ipconfig.exe",
            "nltest.exe",
            "klist.exe",
            "qwinsta.exe",
            "quser.exe",
            "query.exe",
            "cmdkey.exe",
            "net.exe",
            "net1.exe",
            "dsquery.exe",
            "dsget.exe",
            "tasklist.exe",
            "sc.exe",
            "wevtutil.exe",
            "curl",
            "wget",
            "scp",
            "kubectl",
            "mysqldump",
            "sqlcmd",
        )

        # Collect all seeded system PIDs for this system as a safety net
        seeded_pids: dict[str, set[int]] = {}
        for hostname, pid_map in self._system_pids.items():
            seeded_pids[hostname] = set(pid_map.values())

        rng = _get_rng()
        for system in self.scenario.environment.systems:
            # Mac foreground plans and session/operation owners already own close.
            # Windows fallback durations must not retroactively end those lifetimes.
            if _get_os_category(system.os) == "macos":
                continue
            protected_pids = set(seeded_pids.get(system.hostname, ()))
            # Session teardown owns explicit anchors, and no generic stale close may
            # consume a process while a live child still depends on it.
            for session in self.state_manager.get_sessions_on_system(system.hostname):
                for session_anchor_pid in (
                    session.process_tree_root,
                    session.session_shell_pid,
                    session.transport_pid,
                    session.session_user_manager_pid,
                    session.session_winlogon_pid,
                    session.explorer_pid,
                    session.initial_explorer_pid,
                ):
                    if type(session_anchor_pid) is int and session_anchor_pid > 0:
                        protected_pids.add(session_anchor_pid)
            processes = self.state_manager.get_processes_on_system(system.hostname)
            protected_pids.update(
                process.parent_pid
                for process in processes
                if type(process.parent_pid) is int and process.parent_pid > 0
            )
            for proc in list(processes):
                image_lower = proc.image.lower()

                # Never terminate seeded system processes (pattern match + PID safety net)
                if any(p in image_lower for p in system_patterns):
                    continue
                if _get_os_category(system.os) == "windows" and _is_windows_singleton_service_image(
                    proc.image
                ):
                    continue
                if proc.pid in protected_pids:
                    continue
                # Story processes handle their own termination
                if proc.story_created:
                    continue

                is_short_lived = any(p in image_lower for p in short_lived)
                planned_end_fn = getattr(
                    self.activity_generator,
                    "foreground_process_termination_time",
                    None,
                )
                planned_end = (
                    planned_end_fn(system.hostname, proc.pid) if callable(planned_end_fn) else None
                )
                if not isinstance(planned_end, datetime):
                    planned_end = None
                lifetime_rng = random.Random(
                    _stable_seed(
                        "windows_stale_process_lifetime:"
                        f"{system.hostname}:{proc.pid}:{proc.image}:{proc.start_time.isoformat()}"
                    )
                )
                target_lifetime = _windows_stale_process_target_lifetime(
                    proc.image,
                    proc.command_line,
                    lifetime_rng,
                )
                target_end = planned_end or (proc.start_time + timedelta(seconds=target_lifetime))
                if current_hour < target_end:
                    continue

                bounded_lifetime = _windows_background_process_lifetime_seconds(
                    proc.image,
                    proc.command_line,
                    random.Random(
                        _stable_seed(
                            "windows_bounded_process_lifetime_probe:"
                            f"{system.hostname}:{proc.pid}:{proc.image}:{proc.start_time.isoformat()}"
                        )
                    ),
                )
                if planned_end is not None:
                    termination_probability = 1.0
                else:
                    termination_probability = 0.95 if bounded_lifetime is not None else 0.72
                if rng.random() < termination_probability:
                    actor = self._find_actor(proc.username)
                    if not actor:
                        continue

                    logon_id = proc.logon_id
                    if not logon_id:
                        sessions = self.state_manager.get_sessions_for_user(proc.username)
                        session = next(
                            (
                                candidate
                                for candidate in sessions
                                if candidate.system == system.hostname
                            ),
                            None,
                        )
                        logon_id = session.logon_id if session else "0x0"

                    term_time = (
                        target_end
                        if planned_end is not None
                        else target_end + timedelta(seconds=rng.uniform(0.2, 75.0))
                    )
                    if is_short_lived and term_time > current_hour + timedelta(hours=1):
                        continue
                    if proc.last_activity_time is not None and term_time <= proc.last_activity_time:
                        term_time = proc.last_activity_time + timedelta(seconds=rng.uniform(2, 30))
                    resolved_term_time = (
                        self.activity_generator.resolve_process_lifecycle_close_candidate(
                            system.hostname,
                            proc.pid,
                            term_time,
                        )
                    )
                    pass_end = self._baseline_pass_end(current_hour)
                    if resolved_term_time is None or resolved_term_time >= pass_end:
                        continue
                    term_time = resolved_term_time
                    if is_short_lived and term_time > current_hour + timedelta(hours=1):
                        continue
                    owning_session = self.state_manager.get_session(proc.logon_id)
                    session_deadlines = [
                        ensure_utc(deadline)
                        for deadline in (
                            (
                                owning_session.end_plan.canonical_end
                                if owning_session is not None
                                and owning_session.end_plan is not None
                                and owning_session.end_plan.is_authoritative
                                else None
                            ),
                            (
                                owning_session.network_close_time
                                if owning_session is not None
                                else None
                            ),
                        )
                        if deadline is not None
                    ]
                    if session_deadlines and term_time >= min(session_deadlines):
                        continue
                    if self._baseline_pass_is_terminal(
                        current_hour
                    ) and not self._baseline_pass_admits(current_hour, start=term_time):
                        continue
                    self._advance_rdp_before_generic_teardown(term_time)
                    live_process = self.state_manager.get_process(system.hostname, proc.pid)
                    if live_process is None:
                        if (
                            self.state_manager.get_process_object_id(system.hostname, proc.pid)
                            == proc.ecar_object_id
                        ):
                            continue
                        raise StateError(
                            "RDP-owned stale-process drain lost the frozen process identity"
                        )
                    if live_process.ecar_object_id != proc.ecar_object_id:
                        raise StateError(
                            "RDP-owned stale-process drain crossed a reused process identity"
                        )
                    self.state_manager.set_current_time(term_time)
                    self.activity_generator.generate_process_termination(
                        user=actor,
                        system=system,
                        time=term_time,
                        pid=proc.pid,
                        process_name=proc.image,
                        logon_id=logon_id,
                    )

    def _advance_rdp_before_generic_teardown(self, cutoff: datetime) -> None:
        """Drain exact RDP ownership before a generic baseline teardown.

        The retention entrypoint preserves the strict monotonic action frontier:
        a cutoff behind the committed RDP frontier is already satisfied, while a
        later cutoff drains every due exact continuation before State is consumed.
        """

        self.activity_generator.advance_rdp_session_retention_watermark(ensure_utc(cutoff))

    def _evaluate_firewall_policy(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        sensor,
        segment_cidrs: dict,
    ) -> str:
        """Return the policy action for an endpoint tuple."""
        action, _rule = self._resolve_firewall_policy(
            src_ip, dst_ip, dst_port, sensor, segment_cidrs
        )
        return action

    def _resolve_firewall_policy(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        sensor: NetworkSensor,
        segment_cidrs: dict,
    ) -> tuple[str, FirewallRule | None]:
        """Resolve both the action and any matching rule in the proper address view."""
        from evidenceforge.generation.firewall_policy import resolve_firewall_policy

        visibility = getattr(getattr(self, "dispatcher", None), "visibility_engine", None)
        if visibility is not None and visibility.routing is not None:
            segment_cidrs = visibility.routing.segments
            src_ip = visibility.resolve_endpoint_ip(src_ip)
            dst_ip = visibility.resolve_endpoint_ip(dst_ip)
        return resolve_firewall_policy(src_ip, dst_ip, dst_port, sensor, segment_cidrs)

    def _firewall_controls_connection_path(
        self,
        src_ip: str,
        dst_ip: str,
        sensor: Any,
        segment_cidrs: dict,
    ) -> bool:
        """Return whether a firewall sensor plausibly controls this connection path."""
        import ipaddress as _ipaddress

        def _resolve_segments(ip: str) -> set[str]:
            try:
                address = _ipaddress.ip_address(ip)
            except ValueError:
                return set()
            return {seg_name for seg_name, cidr in segment_cidrs.items() if address in cidr}

        visibility = getattr(getattr(self, "dispatcher", None), "visibility_engine", None)
        if visibility is not None and not visibility.firewall_traverses(sensor, src_ip, dst_ip):
            return False

        if visibility is not None and visibility.routing is not None:
            return True

        src_segments = _resolve_segments(src_ip)
        dst_segments = _resolve_segments(dst_ip)
        sensor_segments = set(getattr(sensor, "monitoring_segments", []) or [])

        if src_segments and dst_segments:
            return bool((src_segments & sensor_segments) and (dst_segments & sensor_segments))
        if src_segments:
            return bool(src_segments & sensor_segments)
        if dst_segments:
            return bool(dst_segments & sensor_segments)

        # External-to-public-edge traffic has no internal segment on either
        # endpoint but can still hit the firewall's outside interface.
        return True

    @staticmethod
    def _firewall_internal_probe_sources(
        sensor_name: str,
        systems: list[System],
    ) -> list[System]:
        """Return a small stable source set for internal denied probe noise."""
        if not systems:
            return []

        scanner_role_terms = {
            "scanner",
            "vulnerability_scanner",
            "vulnerability-scanner",
            "security_scanner",
            "security-scanner",
            "monitoring",
        }

        def _roles(system: System) -> set[str]:
            return {str(role).lower() for role in system.roles or []}

        explicit_scanners = [system for system in systems if scanner_role_terms & _roles(system)]
        workstations = [
            system for system in systems if (system.type or "workstation").lower() == "workstation"
        ]
        non_dc_servers = [
            system
            for system in systems
            if (system.type or "").lower() == "server"
            and "domain_controller" not in _roles(system)
            and "dc" not in system.hostname.lower()
        ]
        candidates = explicit_scanners or workstations or non_dc_servers or systems
        source_count = 1 if len(candidates) < 8 else 2
        ranked = sorted(
            candidates,
            key=lambda system: _stable_seed(
                f"firewall_internal_probe_source:{sensor_name}:{system.hostname}"
            ),
        )
        return ranked[:source_count]

    @staticmethod
    def _firewall_blocked_port_for_internal_source(src_ip: str, rng: random.Random) -> int:
        """Return a source-sticky denied-port preference instead of a broad shared pool."""
        profiles = [
            (44, [3389, 445, 135, 5985]),
            (24, [1433, 3306, 5432, 6379]),
            (18, [22, 3389, 5900]),
            (14, [23, 2323, 80, 8080]),
        ]
        seed = _stable_seed(f"firewall_internal_blocked_port_profile:{src_ip}")
        selector = random.Random(seed)
        profile_ports = selector.choices(
            [ports for _weight, ports in profiles],
            weights=[weight for weight, _ports in profiles],
            k=1,
        )[0]
        return rng.choice(profile_ports)

    def _generate_firewall_deny_baseline(self, current_hour: datetime) -> None:
        """Generate denied connection events for firewall sensors.

        For each firewall-type sensor, generates deny events proportional to
        the estimated allow traffic (controlled by deny_ratio). Deny targets
        are connections that violate the sensor's policy rules.
        """
        if not self.scenario.environment.network or not self.scenario.environment.network.sensors:
            return

        rng = _get_rng()

        # Pre-compute segment CIDRs for IP matching
        import ipaddress

        segments = self.scenario.environment.network.segments
        segment_cidrs: dict[str, ipaddress.IPv4Network | ipaddress.IPv6Network] = {}
        for seg in segments:
            try:
                segment_cidrs[seg.name] = ipaddress.ip_network(seg.cidr, strict=False)
            except ValueError:
                continue

        # Collect internal IPs from scenario systems
        internal_ips = [s.ip for s in self.scenario.environment.systems if s.ip]

        for sensor in self.scenario.environment.network.sensors:
            if sensor.type != "firewall" or "cisco_asa" not in sensor.log_formats:
                continue
            if sensor.deny_ratio <= 0:
                continue

            # Build public scan target pool from visibility engine
            _public_cidrs: list = []
            _vip_to_real: dict[str, str] = {}
            if hasattr(self, "dispatcher") and self.dispatcher.visibility_engine:
                _ve = self.dispatcher.visibility_engine
                _public_cidrs = _ve._public_cidrs
                _vip_to_real = _ve._vip_to_real_ip

            def _pick_public_scan_target(
                _cidrs: list = _public_cidrs,  # noqa: B006
            ) -> str:
                """Pick a random IP from the org's public address space."""
                if not _cidrs:
                    return rng.choice(internal_ips) if internal_ips else "10.0.10.1"
                # Weight by CIDR size (minimum 1 to handle /31 and /32)
                cidr = rng.choices(
                    _cidrs,
                    weights=[max(1, net.num_addresses) for net in _cidrs],
                    k=1,
                )[0]
                # Handle /32 (single host) and /31 (point-to-point)
                if cidr.num_addresses <= 2:
                    return str(cidr.network_address)
                offset = rng.randint(1, cidr.num_addresses - 2)
                return str(cidr.network_address + offset)

            sensor_systems = []
            for candidate in self.scenario.environment.systems:
                try:
                    candidate_ip = ipaddress.ip_address(candidate.ip)
                except ValueError:
                    continue
                if any(
                    seg_name in sensor.monitoring_segments and candidate_ip in cidr
                    for seg_name, cidr in segment_cidrs.items()
                ):
                    sensor_systems.append(candidate)
            sensor_systems = sensor_systems or self.scenario.environment.systems
            avg_multiplier = sum(
                self._activity_multiplier(system, "firewall_deny") for system in sensor_systems
            ) / max(1, len(sensor_systems))

            # Estimate allow traffic: ~10-20 connections per internal system per hour.
            allows_lo, allows_hi = scale_count_range(10, 20, avg_multiplier)
            estimated_allows = len(internal_ips) * rng.randint(allows_lo, allows_hi)
            deny_count = int(estimated_allows * sensor.deny_ratio)
            if deny_count <= 0:
                continue

            from evidenceforge.events.contexts import FirewallContext

            sensor_interfaces = sensor.interfaces
            deny_conn_state = "REJ" if sensor.drop_mode == "reject" else "S0"
            internal_probe_sources = self._firewall_internal_probe_sources(
                sensor.hostname or sensor.name,
                sensor_systems,
            )
            workstation_probe_sources = [
                system
                for system in internal_probe_sources
                if (system.type or "workstation").lower() == "workstation"
            ] or [
                system
                for system in sensor_systems
                if (system.type or "workstation").lower() == "workstation"
            ][:1]

            def _resolve_iface(ip: str, _ifaces: dict = sensor_interfaces) -> str:  # noqa: B006
                for seg_name, cidr in segment_cidrs.items():
                    try:
                        if ipaddress.ip_address(ip) in cidr:
                            return _ifaces.get(seg_name, seg_name)
                    except ValueError:
                        continue
                return _ifaces.get("_default", "outside")

            # Generate deny events — only emit connections the policy would deny
            generated = 0
            attempts = 0
            max_attempts = deny_count * 5
            while generated < deny_count and attempts < max_attempts:
                attempts += 1

                # Choose deny pattern candidate
                roll = rng.random()
                if roll < 0.82:
                    # External -> public address space (scanner pool + public CIDRs)
                    src_ip = rng.choices(
                        self._external_scanner_ips,
                        weights=self._external_scanner_weights,
                        k=1,
                    )[0]
                    dst_ip = _pick_public_scan_target()
                    dst_port = external_scanner_port_for_source(src_ip, rng)
                    proto = "tcp"
                elif roll < 0.86:
                    # Cross-segment blocked — source-sticky internal probe/noisy tooling.
                    if not internal_probe_sources:
                        continue
                    src_system = rng.choice(internal_probe_sources)
                    src_ip = src_system.ip
                    candidates = [ip for ip in internal_ips if ip != src_ip]
                    if not candidates:
                        continue
                    dst_ip = rng.choice(candidates)
                    dst_port = self._firewall_blocked_port_for_internal_source(src_ip, rng)
                    proto = "tcp"
                elif roll < 0.88:
                    # Outbound blocked — only workstations generate suspicious outbound;
                    # servers never initiate random connections on scanning ports
                    if not workstation_probe_sources:
                        continue
                    src_ip = rng.choice(workstation_probe_sources).ip
                    dst_ip = self._generate_external_client_ip(rng, role="c2")
                    dst_port = self._firewall_blocked_port_for_internal_source(src_ip, rng)
                    proto = "tcp"
                else:
                    # ICMP ping sweep from external (use scanner pool + public CIDRs)
                    src_ip = rng.choices(
                        self._external_scanner_ips,
                        weights=self._external_scanner_weights,
                        k=1,
                    )[0]
                    dst_ip = _pick_public_scan_target()
                    dst_port = 8  # ICMP echo request type
                    proto = "icmp"

                # Policy evaluation uses real (post-NAT) IPs for modern ASA.
                # Resolve VIP back to real_ip; non-VIP public IPs resolve to
                # "external" segment which always hits default deny.
                policy_dst_ip = _vip_to_real.get(dst_ip, dst_ip)
                if not self._firewall_controls_connection_path(
                    src_ip, policy_dst_ip, sensor, segment_cidrs
                ):
                    continue
                action, deny_rule = self._resolve_firewall_policy(
                    src_ip, policy_dst_ip, dst_port, sensor, segment_cidrs
                )
                if action != "deny":
                    continue

                offset_sec = pick_firewall_deny_offset(
                    rng=rng,
                    sensor_name=sensor.hostname or sensor.name,
                    current_hour_epoch=int(current_hour.timestamp()),
                    generated_index=generated,
                    multiplier=avg_multiplier,
                )
                if offset_sec is None:
                    continue
                ts = current_hour + timedelta(seconds=offset_sec)
                if not self._baseline_pass_admits(current_hour, start=ts):
                    continue
                close_bound = self._baseline_network_close_bound_seconds(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    proto=proto,
                    dst_port=dst_port,
                    service=None,
                    requested_duration_max=0.0,
                    current_hour=current_hour,
                    start=ts,
                    conn_state=deny_conn_state,
                    payload_bytes=0,
                )
                if not self._baseline_pass_admits(
                    current_hour,
                    start=ts,
                    end=ts + timedelta(seconds=close_bound),
                ):
                    continue
                self.state_manager.set_current_time(ts)

                src_iface = _resolve_iface(src_ip)
                dst_iface = _resolve_iface(dst_ip)
                acl_name = f"{src_iface}_access_in"
                deny_hash_a, deny_hash_b = firewall_deny_hash_values(
                    sensor.hostname or sensor.name, acl_name, deny_rule
                )

                fw_ctx = FirewallContext(
                    action="deny",
                    msg_id=106023,
                    connection_id=0,
                    src_interface=src_iface,
                    dst_interface=dst_iface,
                    access_group=acl_name,
                    deny_hash_a=deny_hash_a,
                    deny_hash_b=deny_hash_b,
                )

                self.activity_generator.generate_connection(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    time=ts,
                    dst_port=dst_port,
                    proto=proto,
                    conn_state=deny_conn_state,
                    firewall=fw_ctx,
                )
                generated += 1

    def _plan_logoffs_for_hour(
        self,
        users: list[User],
        current_hour: datetime,
    ) -> dict[tuple[str, str], float]:
        """Pre-decide which sessions log off this hour and at what offset.

        Called before system traffic so profile traffic can bound persona
        connection timestamps to before the planned logoff.

        Returns:
            Dict mapping (system_hostname, logon_id) → offset_seconds within hour.
        """
        planned: dict[tuple[str, str], float] = {}
        pass_end = self._baseline_pass_end(current_hour)
        maximum_offset = max(0.0, (pass_end - current_hour).total_seconds())
        maximum_planned_offset = (
            max(0.0, maximum_offset - 0.000001)
            if self._baseline_pass_is_terminal(current_hour)
            else 3599.0
        )
        for user in users:
            sessions = self.state_manager.get_sessions_for_user(user.username)
            if not sessions:
                continue

            persona = self._get_user_persona(user)
            is_outside_work_hours = False
            if persona and persona.effective_work_hours:
                zone = (
                    ZoneInfo(persona.work_timezone)
                    if persona.work_timezone
                    else getattr(self, "_scenario_tz", None)
                )
                local = ensure_utc(current_hour).astimezone(zone or UTC)
                is_outside_work_hours = not persona.shift_active_at(local)

            for session in list(sessions):
                # Never baseline-close a storyline-created session — the
                # storyline controls when these sessions end.
                if session.storyline_protected or session.closure_owned_by_bundle:
                    continue
                network_close_time = getattr(session, "network_close_time", None)
                if session.session_kind == "ssh" and network_close_time is not None:
                    network_close_time = (
                        network_close_time.replace(tzinfo=UTC)
                        if network_close_time.tzinfo is None
                        else network_close_time.astimezone(UTC)
                    )
                    if network_close_time < pass_end:
                        close_seed = _stable_seed(
                            "baseline_ssh_logoff_after_transport:"
                            f"{session.system}:{session.logon_id}:"
                            f"{network_close_time.isoformat()}"
                        )
                        close_offset = (
                            network_close_time
                            - current_hour
                            + timedelta(milliseconds=80 + (close_seed % 1420))
                        ).total_seconds()
                        planned[(session.system, session.logon_id)] = min(
                            max(0.0, close_offset),
                            maximum_planned_offset,
                        )
                        continue
                session_age_hours = (current_hour - session.start_time).total_seconds() / 3600
                if session_age_hours < 0.5:
                    continue

                rng = _get_rng()
                logoff_probability = (
                    0.6 if is_outside_work_hours else 0.3 if session_age_hours > 1 else 0.1
                )
                if rng.random() < logoff_probability:
                    logoff_offset = rng.uniform(0, 3599)
                    if logoff_offset < maximum_offset:
                        planned[(session.system, session.logon_id)] = logoff_offset
        return planned

    def _publish_planned_session_end_plans(
        self,
        current_hour: datetime,
        planned_logoffs: dict[tuple[str, str], float],
    ) -> None:
        """Make baseline logoff decisions visible to every session consumer."""

        for (_system_hostname, logon_id), offset in planned_logoffs.items():
            session = self.state_manager.get_session(logon_id)
            if session is None:
                continue
            existing = session.end_plan
            if existing is not None and existing.is_hard_deadline:
                continue
            self.state_manager.plan_session_end(
                logon_id,
                SessionEndPlan(
                    canonical_end=current_hour + timedelta(seconds=offset),
                    authority="generated",
                ),
            )

    def _generate_logoffs_for_hour(
        self,
        users: list[User],
        current_hour: datetime,
        planned_logoffs: dict[tuple[str, str], float],
    ) -> None:
        """Execute pre-planned logoff events for sessions ending this hour."""
        # Build user/system lookup for logoff emission
        user_map = {u.username: u for u in users}
        for (_system_hostname, logon_id), offset in planned_logoffs.items():
            # Find the session to get username and logon_type
            session = self.state_manager.get_session(logon_id)
            if not session:
                continue
            # Re-check protection — storyline may have marked this session
            # as protected after logoff was planned earlier in the hour.
            if session.storyline_protected or session.closure_owned_by_bundle:
                continue
            user = user_map.get(session.username)
            if not user:
                continue

            # Resolve system from the session's host, not the user's primary system
            system = next(
                (s for s in self.scenario.environment.systems if s.hostname == session.system),
                None,
            )
            if not system:
                continue

            logoff_time = current_hour + timedelta(seconds=offset)
            teardown_markers = [
                ensure_utc(marker)
                for marker in (session.last_activity_time, session.network_close_time)
                if marker is not None
            ]
            teardown_markers.extend(
                ensure_utc(process.last_activity_time or process.start_time)
                for process in self.state_manager.get_processes_for_session(
                    session.logon_id,
                    session.system,
                )
            )
            teardown_frontier = max([ensure_utc(logoff_time), *teardown_markers])
            self._advance_rdp_before_generic_teardown(teardown_frontier)
            live_session = self.state_manager.get_session(session.logon_id)
            if live_session is None:
                if (
                    self.state_manager.get_session_object_id(session.logon_id)
                    == session.ecar_object_id
                ):
                    continue
                raise StateError("RDP-owned logoff drain lost the frozen session identity")
            if live_session.ecar_object_id != session.ecar_object_id:
                raise StateError("RDP-owned logoff drain crossed a reused session identity")
            if live_session.storyline_protected or live_session.closure_owned_by_bundle:
                continue
            self.state_manager.set_current_time(logoff_time)
            self.activity_generator.generate_logoff(
                user=user,
                system=system,
                time=logoff_time,
                logon_id=live_session.logon_id,
                logon_type=live_session.logon_type,
            )

    def _profile_begin_hour(
        self,
        phase: Literal["warmup", "collection"],
        simulated_time: datetime,
    ) -> None:
        """Begin one optional hour-level profile without touching generation state."""

        profiler = getattr(self, "profiler", None)
        if profiler is not None:
            try:
                profiler.begin_hour(phase=phase, simulated_time=simulated_time)
            except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError) as exc:
                profiler.mark_degraded(f"Unable to begin hour profile metrics: {exc}")

    def _profile_end_hour(self) -> None:
        """Capture optional post-hour emitter and state snapshots."""

        profiler = getattr(self, "profiler", None)
        if profiler is None or not profiler.active:
            return
        try:
            emitter_snapshots = {
                str(format_name): emitter.profiling_snapshot()
                for format_name, emitter in self.emitters.items()
            }
            profiler.end_hour(
                emitter_snapshots=emitter_snapshots,
                state_metrics=self.state_manager.profiling_metrics(),
            )
        except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError) as exc:
            profiler.mark_degraded(f"Unable to complete hour profile metrics: {exc}")

    def _barrier_flush_all_emitters(self) -> None:
        """Flush all emitters and wait for completion (hour-level barrier).

        Ensures temporal consistency: all events for hour N are written
        before hour N+1 begins.
        """
        ingress = getattr(getattr(self, "dispatcher", None), "macos_es_ingress", None)
        if ingress is not None:
            ingress.barrier_flush()
        logger.debug("Barrier flush: waiting for all emitters to complete")
        profiler = getattr(self, "profiler", None)
        if profiler is None or not profiler.active:
            for emitter in self.emitters.values():
                emitter.barrier_flush()
            logger.debug("Barrier flush: all emitters complete")
            return
        for format_name, emitter in self.emitters.items():
            queue_depth = 0
            try:
                emitter.enable_profiling_metrics()
                queue_depth = int(emitter.profiling_snapshot().get("queue_depth") or 0)
            except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError) as exc:
                profiler.mark_degraded(
                    f"Unable to capture {format_name} pre-barrier profile metrics: {exc}"
                )
            started_ns = perf_counter_ns()
            emitter.barrier_flush()
            try:
                profiler.record_emitter_barrier(
                    format_name=str(format_name),
                    elapsed_seconds=max(0.0, (perf_counter_ns() - started_ns) / 1e9),
                    queue_depth_before=queue_depth,
                )
            except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError) as exc:
                profiler.mark_degraded(
                    f"Unable to capture {format_name} barrier profile metrics: {exc}"
                )
        logger.debug("Barrier flush: all emitters complete")

    def _get_user_persona(self, user: User) -> Persona | None:
        """Resolve user.persona string to Persona object."""
        if not user.persona or not self.scenario.personas:
            return None
        for persona in self.scenario.personas:
            if persona.name == user.persona:
                return persona
        return None

    @staticmethod
    def _sigmoid(x: float) -> float:
        """Sigmoid function for smooth temporal transitions."""
        return 1.0 / (1.0 + math.exp(-6.0 * x))

    def _work_hour_multiplier(
        self,
        hour: int,
        whp: dict,
        user_offsets: dict | None = None,
        weekday: int | None = None,
    ) -> float:
        """Calculate activity multiplier based on work hours with smooth transitions.

        Returns 0.0-1.5 multiplier (before day-of-week scaling). Uses sigmoid
        ramps for gradual transitions at work start/end and lunch, instead of
        binary on/off. When weekday is provided (0=Monday..6=Sunday), the result
        is further scaled by _DAY_OF_WEEK_MULTIPLIERS.
        """
        start = whp["start"]
        end = whp["end"]
        lunch = whp.get("lunch")
        peak_hours = whp.get("peak_hours") or []

        h = float(hour) + 0.5
        if end < start:
            end += 24
            # Use the copy of this clock hour nearest the middle of the shift.
            if h < (start + end) / 2 - 12:
                h += 24
            if lunch:
                lunch_start = lunch[0] + (24 if lunch[0] < start else 0)
                lunch = (lunch_start, lunch_start + (lunch[1] - lunch[0]) % 24)

        if user_offsets:
            start += user_offsets.get("start_offset", 0)
            end += user_offsets.get("end_offset", 0)
            if lunch:
                lunch_start = lunch[0] + user_offsets.get("lunch_start_offset", 0)
                lunch_dur_offset = user_offsets.get("lunch_duration_offset", 0)
                lunch_end = lunch[1] + user_offsets.get("lunch_start_offset", 0) + lunch_dur_offset
                lunch = (lunch_start, lunch_end)

        # Compute intra-day multiplier from work-hour sigmoid model
        if h < start - 1.5:
            base = 0.05
        elif h < start + 0.5:
            t = (h - (start - 1.0)) / 1.5
            base = 0.05 + 0.95 * self._sigmoid(t * 2 - 1)
        elif h > end + 1.5:
            base = 0.05
        elif h > end - 0.5:
            t = (h - (end - 0.5)) / 1.5
            base = 0.05 + 0.95 * (1.0 - self._sigmoid(t * 2 - 1))
        elif lunch:
            lunch_start, lunch_end = lunch
            lunch_mid = (lunch_start + lunch_end) / 2.0
            lunch_half = (lunch_end - lunch_start) / 2.0
            if lunch_start - 0.5 < h < lunch_end + 0.5:
                dist_from_mid = abs(h - lunch_mid)
                if dist_from_mid < lunch_half:
                    base = 0.5
                else:
                    t = (dist_from_mid - lunch_half) / 0.5
                    base = 0.5 + 0.5 * min(1.0, t)
            elif hour in peak_hours:
                base = 1.5
            else:
                base = 1.0
        elif hour in peak_hours:
            base = 1.5
        else:
            base = 1.0

        # Apply day-of-week scaling (Monday login storms, weekend near-zero)
        if weekday is not None:
            base *= _DAY_OF_WEEK_MULTIPLIERS.get(weekday, 1.0)

        return base

    def _calculate_events_for_hour(
        self,
        user: User,
        current_hour: int | None = None,
        persona: Persona | None = None,
        user_offsets: dict | None = None,
        weekday: int | None = None,
    ) -> int:
        """Calculate number of events for user this hour."""
        lo, hi = self._resolve_traffic_rate("user_activity")
        base_events = lo if lo == hi else _get_rng().randint(lo, hi)
        activity_system = self._activity_system_for_user(user)
        base_events = int(
            round(
                base_events
                * self._activity_multiplier(activity_system, "user_activity", user.persona)
            )
        )

        if persona and persona.risk_profile:
            risk_mult = {"low": 0.7, "medium": 1.0, "high": 1.3}
            base_events = int(base_events * risk_mult.get(persona.risk_profile, 1.0))

        if persona and (parsed := persona.effective_work_hours) and current_hour is not None:
            multiplier = self._work_hour_multiplier(
                current_hour,
                parsed,
                user_offsets,
                weekday=None if persona.work_days and weekday in (5, 6) else weekday,
            )
            base_events = int(base_events * multiplier)

        if user_offsets and "intensity_bias" in user_offsets:
            base_events = int(base_events * user_offsets["intensity_bias"])

        rng = _get_rng()
        variation_map = {"low": 0.10, "medium": 0.25, "high": 0.50}
        stddev = base_events * variation_map[self.scenario.baseline_activity.variation]
        num_events = max(0, int(rng.gauss(base_events, stddev)))

        return num_events

    def _distribute_events_in_hour_uniform(
        self, hour_start: datetime, num_events: int
    ) -> list[datetime]:
        """Distribute events uniformly (legacy fallback)."""
        if num_events == 0:
            return []

        rng = _get_rng()
        interval = 3600 / num_events
        times = []
        for i in range(num_events):
            offset = interval * i + rng.uniform(-interval * 0.25, interval * 0.25)
            offset = max(0, min(3599, offset))
            times.append(hour_start + timedelta(seconds=offset))
        return sorted(times)

    def _distribute_events_in_hour(
        self,
        hour_start: datetime,
        num_events: int,
        persona_name: str | None = None,
        username: str | None = None,
    ) -> list[datetime]:
        """Distribute events using a Hawkes self-exciting process.

        Replaces the Phase 5.5 cluster model with a Hawkes process that
        produces self-exciting bursts with exponential decay. Parameters
        are derived from persona risk_profile, so new personas work
        automatically without code changes.

        Cross-hour continuity: intensity state carries across hours via
        _hawkes_states dict, so a burst at 9:55 naturally continues into 10:00.
        """
        if num_events == 0:
            return []

        from evidenceforge.utils.timing import hawkes_timestamps

        # Derive Hawkes parameters from persona
        persona = None
        if persona_name:
            for p in self.scenario.personas:
                if p.name == persona_name:
                    persona = p
                    break
        params = _hawkes_params_from_persona(persona)
        alpha_beta_ratio = params["alpha_beta_ratio"]
        beta = params["beta"]

        # Apply per-user biases
        if username and hasattr(self, "_user_time_offsets"):
            user_offsets = self._user_time_offsets.get(username, {})
            size_bias = 1.0 + user_offsets.get("cluster_size_bias", 0)
            alpha_beta_ratio = min(0.75, alpha_beta_ratio * size_bias)
            gap_bias = 1.0 + user_offsets.get("inter_gap_bias", 0)
            beta = max(0.03, beta * gap_bias)

        alpha = alpha_beta_ratio * beta
        # Adaptive mu: calibrate base rate so expected count ≈ num_events
        mu = num_events / 3600.0 * (1.0 - alpha_beta_ratio)
        mu = max(0.0001, mu)

        rng = _get_rng()

        # Retrieve cross-hour state
        state = None
        elapsed = 0.0
        state_key = username or "_default"
        if hasattr(self, "_hawkes_states"):
            prev_state = self._hawkes_states.get(state_key)
            if prev_state is not None:
                state = prev_state
                elapsed = 3600.0  # one full hour since last window

        offsets, new_state = hawkes_timestamps(
            num_events=num_events,
            duration=3600.0,
            mu=mu,
            alpha=alpha,
            beta=beta,
            rng=rng,
            state=state,
            elapsed_since_last=elapsed,
        )

        # Store state for next hour
        if hasattr(self, "_hawkes_states"):
            self._hawkes_states[state_key] = new_state

        if not offsets:
            return []

        # Convert offsets to datetimes
        times = [hour_start + timedelta(seconds=t) for t in offsets]

        # Dedup: max 5 events within 5 seconds (prevent multi-format collisions)
        final: list[datetime] = [times[0]]
        for ts in times[1:]:
            recent = sum(1 for prev in final[-5:] if (ts - prev).total_seconds() <= 5.0)
            if recent < 5:
                final.append(ts)
            else:
                final.append(final[-1] + timedelta(seconds=rng.uniform(5.1, 8.0)))

        return sorted(final)

    def _pace_interactive_startup_activity(
        self,
        *,
        session: Any,
        system: Any,
        user: Any,
        candidate_time: datetime,
        activity_key: str,
        current_hour: datetime | None = None,
        planned_logoffs: dict[tuple[str, str], float] | None = None,
    ) -> datetime | None:
        """Spread baseline desktop activity away from a fresh interactive logon."""
        if getattr(session, "logon_type", None) not in {2, 10, 11}:
            return candidate_time
        if getattr(session, "session_kind", "") in {"network", "service"}:
            return candidate_time

        session_start = getattr(session, "start_time", None)
        if session_start is None:
            return candidate_time

        age_seconds = (candidate_time - session_start).total_seconds()
        if age_seconds < 0 or age_seconds >= _BASELINE_INTERACTIVE_STARTUP_WINDOW_SECONDS:
            return candidate_time

        next_age_by_session = getattr(self, "_baseline_startup_next_age_seconds", None)
        if next_age_by_session is None:
            next_age_by_session = {}
            self._baseline_startup_next_age_seconds = next_age_by_session

        key = (getattr(session, "system", ""), getattr(session, "logon_id", ""))
        next_age = next_age_by_session.get(key)
        if next_age is None:
            seed = _stable_seed(
                "baseline_startup_initial_delay:"
                f"{getattr(system, 'hostname', '')}:{getattr(user, 'username', '')}:"
                f"{getattr(session, 'logon_id', '')}:{session_start.isoformat()}"
            )
            rng = random.Random(seed)
            next_age = rng.uniform(*_BASELINE_INTERACTIVE_STARTUP_INITIAL_DELAY_SECONDS)

        target_age = max(age_seconds, next_age)
        paced_time = session_start + timedelta(seconds=target_age)

        gap_seed = _stable_seed(
            "baseline_startup_activity_gap:"
            f"{getattr(system, 'hostname', '')}:{getattr(user, 'username', '')}:"
            f"{getattr(session, 'logon_id', '')}:{activity_key}:{target_age:.3f}"
        )
        gap_rng = random.Random(gap_seed)
        next_age_by_session[key] = min(
            _BASELINE_INTERACTIVE_STARTUP_WINDOW_SECONDS,
            target_age + gap_rng.uniform(*_BASELINE_INTERACTIVE_STARTUP_GAP_SECONDS),
        )

        if current_hour is not None and paced_time >= current_hour + timedelta(hours=1):
            return None
        if planned_logoffs and current_hour is not None:
            logoff_offset = planned_logoffs.get((getattr(system, "hostname", ""), session.logon_id))
            if logoff_offset is not None and paced_time >= current_hour + timedelta(
                seconds=logoff_offset
            ):
                return None
        return paced_time

    def _remember_workstation_locked_interval(
        self,
        *,
        hostname: str,
        logon_id: str,
        lock_time: datetime,
        unlock_time: datetime,
    ) -> None:
        """Remember a visible workstation lock interval for baseline scheduling."""
        intervals_by_session = getattr(self, "_baseline_locked_intervals", None)
        if intervals_by_session is None:
            intervals_by_session = {}
            self._baseline_locked_intervals = intervals_by_session
        key = (hostname, logon_id)
        intervals = intervals_by_session.setdefault(key, [])
        intervals.append((lock_time, unlock_time))
        intervals.sort(key=lambda interval: interval[0])

    def _locked_interval_for_session(
        self,
        *,
        session: Any,
        candidate_time: datetime,
    ) -> tuple[datetime, datetime] | None:
        """Return the remembered locked interval covering ``candidate_time``, if any."""
        intervals_by_session = getattr(self, "_baseline_locked_intervals", {})
        key = (getattr(session, "system", ""), getattr(session, "logon_id", ""))
        candidate_utc = (
            candidate_time.replace(tzinfo=UTC)
            if candidate_time.tzinfo is None
            else candidate_time.astimezone(UTC)
        )
        for lock_time, unlock_time in intervals_by_session.get(key, []):
            lock_utc = (
                lock_time.replace(tzinfo=UTC)
                if lock_time.tzinfo is None
                else lock_time.astimezone(UTC)
            )
            unlock_utc = (
                unlock_time.replace(tzinfo=UTC)
                if unlock_time.tzinfo is None
                else unlock_time.astimezone(UTC)
            )
            if lock_utc <= candidate_utc < unlock_utc:
                return lock_time, unlock_time
        return None

    def _activity_time_outside_locked_session(
        self,
        *,
        session: Any,
        candidate_time: datetime,
        activity_key: str,
        current_hour: datetime | None,
        planned_logoffs: dict[tuple[str, str], float] | None,
    ) -> datetime | None:
        """Move baseline foreground activity out of visible workstation lock intervals."""
        locked_interval = self._locked_interval_for_session(
            session=session,
            candidate_time=candidate_time,
        )
        if locked_interval is None:
            return candidate_time

        _lock_time, unlock_time = locked_interval
        if current_hour is None:
            return None

        jitter_seed = _stable_seed(
            "baseline_locked_activity_defer:"
            f"{getattr(session, 'system', '')}:{getattr(session, 'logon_id', '')}:"
            f"{activity_key}:{candidate_time.isoformat()}"
        )
        jitter_rng = random.Random(jitter_seed)
        adjusted_time = unlock_time + timedelta(seconds=jitter_rng.uniform(3.0, 90.0))
        if adjusted_time >= current_hour + timedelta(hours=1):
            return None
        if not _session_active_at(session, adjusted_time, current_hour, planned_logoffs):
            return None
        return adjusted_time

    def _macos_authored_foreground_deadline(
        self, user: User, system: System, time: datetime
    ) -> datetime | None:
        """Reserve pending authored shell use before admitting optional foreground work."""
        index: dict[tuple[str, str], tuple[tuple[datetime, str, int], ...]] | None = getattr(
            self, "_authored_macos_foreground_deadlines", None
        )
        if index is None:
            pending: dict[tuple[str, str], list[tuple[datetime, str, int]]] = {}
            systems_by_ip = {host.ip: host.hostname for host in self.scenario.environment.systems}
            for section, entries in (
                ("storyline", self.scenario.storyline),
                ("red_herring", self.scenario.red_herrings),
            ):
                for ordinal, entry in enumerate(entries):
                    hosts: set[str] = set()
                    for spec in entry.events:
                        if spec.type == "smb_activity" or (
                            spec.type == "process" and spec.launch_method != "finder"
                        ):
                            hosts.add(entry.system)
                        elif spec.type == "ssh_session":
                            source = systems_by_ip.get(spec.source_ip)
                            if source is not None:
                                hosts.add(source)
                    deadline = self._parse_storyline_time(entry.time) - timedelta(
                        seconds=STORYLINE_EVENT_JITTER_SECONDS
                    )
                    for hostname in hosts:
                        key = (entry.actor.casefold(), hostname.casefold())
                        pending.setdefault(key, []).append((deadline, section, ordinal))
            index = {key: tuple(sorted(rows)) for key, rows in pending.items()}
            self._authored_macos_foreground_deadlines = index
        rows = index.get((user.username.casefold(), system.hostname.casefold()), ())
        # Nominal-time interleaving has already executed older entries. Only the
        # jitter window immediately before this timestamp can still be pending.
        start = bisect_left(
            rows,
            ensure_utc(time) - timedelta(seconds=STORYLINE_EVENT_JITTER_SECONDS),
            key=lambda row: row[0],
        )
        for position in range(start, len(rows)):
            deadline, section, ordinal = rows[position]
            executed = (
                self._storyline_executed if section == "storyline" else self._red_herring_executed
            )
            if ordinal not in executed:
                return max(ensure_utc(time), deadline)
        return None

    def _generate_user_activity(
        self,
        user: User,
        event_time: datetime,
        current_hour: datetime | None = None,
        planned_logoffs: dict[tuple[str, str], float] | None = None,
        *,
        interleave_authored: bool = False,
        workflow_foreground: dict[str, list[tuple[datetime, datetime]]] | None = None,
    ) -> None:
        """Generate activity for user at specified time."""
        terminal_pass = current_hour is not None and self._baseline_pass_is_terminal(current_hour)
        self.activity_generator.finalize_ssh_session_lifecycles(event_time)
        rng = _get_rng()
        if hasattr(self, "world_model"):
            system = self.world_model.pick_activity_system(user, rng)
        elif user.primary_system:
            systems = [
                s for s in self.scenario.environment.systems if s.hostname == user.primary_system
            ]
            system = systems[0] if systems else rng.choice(self.scenario.environment.systems)
        else:
            assigned_systems = [
                s for s in self.scenario.environment.systems if s.assigned_user == user.username
            ]
            if assigned_systems:
                system = rng.choice(assigned_systems)
            else:
                candidates = [
                    s for s in self.scenario.environment.systems if s.type != "domain_controller"
                ]
                system = (
                    rng.choice(candidates)
                    if candidates
                    else rng.choice(self.scenario.environment.systems)
                )

        persona = self._get_user_persona(user)
        persona_name = user.persona if user.persona else None
        pattern = self.activity_generator.get_baseline_pattern(persona_name, persona=persona)

        pattern = list(pattern)
        rng.shuffle(pattern)

        if rng.random() < 0.15:
            return

        activities = []
        for activity_type, probability in pattern:
            if rng.random() < probability:
                if rng.random() < 0.20:
                    activities.extend([activity_type] * rng.randint(2, 4))
                else:
                    activities.append(activity_type)

        terminal_activity_plans: list[tuple[str, timedelta]] | None = None
        if terminal_pass:
            assert current_hour is not None
            terminal_activity_plans = []
            for activity_index, activity_type in enumerate(activities):
                jitter = self.activity_generator._sample_profile_activity_gap(
                    "baseline.user_activity_dispatch",
                    stable_id=f"{system.hostname}:{user.username}:{event_time.isoformat()}",
                    host=system.hostname,
                    source="baseline",
                    lifecycle_id=activity_type,
                    ordinal=activity_index,
                )
                planned_time = event_time + jitter
                close_bound = self._baseline_user_activity_close_bound_seconds(
                    activity_type=activity_type,
                    system=system,
                    current_hour=current_hour,
                    start=planned_time,
                )
                start_only = _get_os_category(system.os) == "macos" and activity_type.startswith(
                    "process_"
                )
                if close_bound is None and not start_only:
                    continue
                if self._baseline_pass_admits(
                    current_hour,
                    start=planned_time,
                    end=None if start_only else planned_time + timedelta(seconds=close_bound),
                ):
                    terminal_activity_plans.append((activity_type, jitter))
            activities = [activity_type for activity_type, _jitter in terminal_activity_plans]

        sessions = self.state_manager.get_sessions_for_user(user.username)
        has_session_on_system = any(
            s.system == system.hostname
            and (
                _session_active_at(s, event_time, current_hour, planned_logoffs)
                if current_hour is not None
                else _session_started_by(s, event_time)
            )
            for s in sessions
        )
        if not has_session_on_system and activities:
            session_kind = self._baseline_generic_session_kind(system)
            session_end_plan = None
            if terminal_pass and session_kind != "ssh":
                assert current_hour is not None
                # Local interactive sessions have no action-owned terminal
                # logoff path. An end-plan marker alone would leave an
                # unpaired session, so terminal activity may only reuse an
                # already-active local session.
                activities = []
                terminal_activity_plans = []
            if activities and hasattr(self, "world_planner"):
                if session_end_plan is None:
                    session = self.world_planner.ensure_user_session(
                        user,
                        system,
                        event_time,
                        rng,
                        session_kind=session_kind,
                        required_until=(
                            current_hour + timedelta(hours=1)
                            if session_kind == "ssh" and current_hour is not None
                            else None
                        ),
                    )
                else:
                    session = self.world_planner.ensure_user_session(
                        user,
                        system,
                        event_time,
                        rng,
                        session_kind=session_kind,
                        session_end_plan=session_end_plan,
                        allow_existing=False,
                    )
                if session is None:
                    return
            elif activities:
                self._ensure_session_on_system(user, system, event_time, rng)

        for activity_index, activity_type in enumerate(activities):
            jitter = (
                terminal_activity_plans[activity_index][1]
                if terminal_activity_plans is not None
                else self.activity_generator._sample_profile_activity_gap(
                    "baseline.user_activity_dispatch",
                    stable_id=f"{system.hostname}:{user.username}:{event_time.isoformat()}",
                    host=system.hostname,
                    source="baseline",
                    lifecycle_id=activity_type,
                    ordinal=activity_index,
                )
            )
            t = event_time + jitter
            active_session = next(
                (
                    s
                    for s in self.state_manager.get_sessions_for_user(user.username)
                    if s.system == system.hostname
                    and (
                        _session_active_at(s, t, current_hour, planned_logoffs)
                        if current_hour is not None
                        else _session_started_by(s, t)
                    )
                ),
                None,
            )
            if active_session is None:
                continue
            paced_t = self._pace_interactive_startup_activity(
                session=active_session,
                system=system,
                user=user,
                candidate_time=t,
                activity_key=f"user_activity:{activity_type}",
                current_hour=current_hour,
                planned_logoffs=planned_logoffs,
            )
            if paced_t is None:
                continue
            unlocked_t = self._activity_time_outside_locked_session(
                session=active_session,
                candidate_time=paced_t,
                activity_key=f"user_activity:{activity_type}",
                current_hour=current_hour,
                planned_logoffs=planned_logoffs,
            )
            if unlocked_t is None:
                continue
            t = unlocked_t
            if terminal_activity_plans is not None:
                assert current_hour is not None
                close_bound = self._baseline_user_activity_close_bound_seconds(
                    activity_type=activity_type,
                    system=system,
                    current_hour=current_hour,
                    start=t,
                )
                # Mac process owners already retain natural lifetimes beyond
                # collection. Admit their start, rather than requiring a
                # fictitious completed lifetime inside the final pass.
                start_only = _get_os_category(system.os) == "macos" and activity_type.startswith(
                    "process_"
                )
                if close_bound is None and not start_only:
                    continue
            else:
                close_bound = 60.000001
                start_only = False
            if current_hour is not None and not self._baseline_pass_admits(
                current_hour,
                start=t,
                end=None if start_only else t + timedelta(seconds=close_bound),
            ):
                continue
            if interleave_authored and _get_os_category(system.os) == "macos":
                assert current_hour is not None
                # Startup pacing can advance this action past other authored
                # work. Drain that frontier before publishing future process
                # parents that an earlier authored operation could otherwise select.
                self._execute_authored_events_for_hour(current_hour, through=t)
            if (
                workflow_foreground is not None
                and current_hour is not None
                and activity_type.startswith("process_")
            ):
                dwell = self.activity_generator._sample_profile_activity_gap(
                    "baseline.workflow_foreground_dwell",
                    stable_id=f"{system.hostname}:{user.username}:{t.isoformat()}",
                    host=system.hostname,
                    source="baseline",
                    lifecycle_id=activity_type,
                    ordinal=activity_index,
                )
                close = min(t + dwell, self._baseline_pass_end(current_hour))
                if close > t:
                    workflow_foreground.setdefault(user.username, []).append((t, close))
            self.state_manager.set_current_time(t)
            self.activity_generator.execute_baseline_activity(
                user=user,
                system=system,
                time=t,
                activity_type=activity_type,
                **(
                    {
                        "foreground_deadline": self._macos_authored_foreground_deadline(
                            user, system, t
                        )
                    }
                    if _get_os_category(system.os) == "macos"
                    and activity_type.startswith("process_")
                    else {}
                ),
            )

        # Persona-driven 4648: sysadmin RunAs and helpdesk remote sessions
        os_cat = _get_os_category(system.os) if hasattr(system, "os") else "unknown"
        # The explicit-credential owner may materialize a caller process whose
        # termination lands several seconds after its request anchor. It does
        # not yet expose a reusable deadline API, so optional persona noise is
        # omitted only on the terminal pass instead of risking a partial family.
        if os_cat == "windows" and persona_name and not terminal_pass:
            _pn = persona_name.lower()
            servers = self.world_model.windows_management_targets(system, servers_only=True)
            if _pn in ("sysadmin", "security_analyst") and rng.random() < 0.15 and servers:
                target_server = rng.choice(servers)
                admin_alias = f"{user.username}-admin"
                runas_t = event_time + timedelta(seconds=rng.randint(0, 55))
                session = next(
                    (
                        s
                        for s in sessions
                        if s.system == system.hostname
                        and (
                            _session_active_at(s, runas_t, current_hour, planned_logoffs)
                            if current_hour is not None
                            else _session_started_by(s, runas_t)
                        )
                    ),
                    None,
                )
                if session is None:
                    return
                adjusted_runas_t = self._activity_time_outside_locked_session(
                    session=session,
                    candidate_time=runas_t,
                    activity_key="explicit_credentials:runas",
                    current_hour=current_hour,
                    planned_logoffs=planned_logoffs,
                )
                if adjusted_runas_t is None:
                    return
                runas_t = adjusted_runas_t
                if current_hour is not None and not self._baseline_pass_admits(
                    current_hour, start=runas_t
                ):
                    return
                self.state_manager.set_current_time(runas_t)
                self.activity_generator.generate_explicit_credentials(
                    user=user,
                    system=system,
                    time=runas_t,
                    target_username=admin_alias,
                    target_server=target_server.hostname,
                    process_name=rng.choice(
                        [
                            r"C:\Windows\System32\runas.exe",
                            r"C:\Windows\System32\mmc.exe",
                            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        ]
                    ),
                    process_pid=session.explorer_pid if session else 0,
                )
            elif _pn == "help_desk" and rng.random() < 0.08:
                management_hosts = {
                    target.hostname
                    for target in self.world_model.windows_management_targets(system)
                }
                non_admins = [
                    u
                    for u in self.scenario.environment.users
                    if u.enabled
                    and (u.persona or "").lower()
                    not in ("sysadmin", "security_analyst", "help_desk")
                    and u.username != user.username
                    and u.primary_system in management_hosts
                ]
                if non_admins:
                    target_user = rng.choice(non_admins)
                    hd_t = event_time + timedelta(seconds=rng.randint(0, 55))
                    session = next(
                        (
                            s
                            for s in sessions
                            if s.system == system.hostname
                            and (
                                _session_active_at(s, hd_t, current_hour, planned_logoffs)
                                if current_hour is not None
                                else _session_started_by(s, hd_t)
                            )
                        ),
                        None,
                    )
                    if session is None:
                        return
                    adjusted_hd_t = self._activity_time_outside_locked_session(
                        session=session,
                        candidate_time=hd_t,
                        activity_key="explicit_credentials:helpdesk",
                        current_hour=current_hour,
                        planned_logoffs=planned_logoffs,
                    )
                    if adjusted_hd_t is None:
                        return
                    hd_t = adjusted_hd_t
                    if current_hour is not None and not self._baseline_pass_admits(
                        current_hour, start=hd_t
                    ):
                        return
                    self.state_manager.set_current_time(hd_t)
                    self.activity_generator.generate_explicit_credentials(
                        user=user,
                        system=system,
                        time=hd_t,
                        target_username=target_user.username,
                        target_server=target_user.primary_system or "",
                        process_name=rng.choice(
                            [
                                r"C:\Windows\System32\mstsc.exe",
                                r"C:\Windows\System32\msra.exe",
                            ]
                        ),
                        process_pid=session.explorer_pid if session else 0,
                    )

    def _emit_unlock(self, user, system, unlock_t, logon_id, rng) -> None:
        """Emit an unlock event, optionally preceded by a failed password attempt."""
        self.state_manager.set_current_time(unlock_t)
        if rng.random() < 0.15:
            fail_t = unlock_t - timedelta(seconds=rng.randint(3, 15))
            self.state_manager.set_current_time(fail_t)
            self.activity_generator.generate_failed_logon(
                user=user,
                system=system,
                time=fail_t,
                logon_type=7,
                source_ip=system.ip,
                exclusive_end=unlock_t,
            )
            self.state_manager.set_current_time(unlock_t)
        self.activity_generator.generate_workstation_unlock(
            user=user,
            system=system,
            time=unlock_t,
            logon_id=logon_id,
        )

    def _defer_unlock(self, username, unlock_t, logon_id) -> None:
        """Store a pending unlock for emission in a future hour."""
        if not hasattr(self, "_pending_unlocks"):
            self._pending_unlocks = {}
        self._pending_unlocks[username] = (unlock_t, logon_id)

    def _emit_pending_workstation_unlock(
        self,
        user: User,
        current_hour: datetime,
        planned_logoffs: dict[tuple[str, str], float] | None = None,
    ) -> bool:
        """Emit a deferred unlock and report whether it owns this hour's lock state."""
        pending = getattr(self, "_pending_unlocks", {})
        if user.username not in pending:
            return False

        pass_end = self._baseline_pass_end(current_hour)
        unlock_t, pending_logon_id = pending[user.username]
        if unlock_t >= pass_end:
            return False

        pending.pop(user.username, None)
        pending_session = self.state_manager.get_session(pending_logon_id)
        if not pending_session or not _session_active_at(
            pending_session, unlock_t, current_hour, planned_logoffs
        ):
            return True

        system = next(
            (s for s in self.scenario.environment.systems if s.hostname == pending_session.system),
            None,
        )
        if system is None:
            return True

        rng = _get_rng()
        self._emit_unlock(user, system, unlock_t, pending_logon_id, rng)
        return True

    def _authored_workstation_transition_in_hour(
        self,
        user: User,
        system_hostname: str,
        current_hour: datetime,
    ) -> bool:
        """Return whether authored evidence owns this session's state during the hour."""
        hour_key = int(current_hour.timestamp())
        for _event_time, event_idx in getattr(self, "_storyline_by_hour", {}).get(hour_key, []):
            storyline_event = self.scenario.storyline[event_idx]
            if storyline_event.actor != user.username or storyline_event.system != system_hostname:
                continue
            if any(
                spec.type in {"workstation_lock", "workstation_unlock"}
                for spec in storyline_event.events
            ):
                return True
        return False

    def _generate_lock_unlock_events(
        self,
        user: User,
        current_hour: datetime,
        local_hour: int,
        persona_name: str | None,
        planned_logoffs: dict[tuple[str, str], float] | None = None,
    ) -> None:
        """Generate workstation lock/unlock events for Windows interactive sessions."""
        rng = _get_rng()
        pass_end = self._baseline_pass_end(current_hour)

        # Only Windows workstation users with active interactive sessions
        sessions = self.state_manager.get_sessions_for_user(user.username)
        session = next(
            (
                s
                for s in sessions
                if s.logon_type == 2
                and _session_active_at(s, current_hour, current_hour, planned_logoffs)
                and any(
                    sys.type == "workstation"
                    for sys in self.scenario.environment.systems
                    if sys.hostname == s.system
                )
            ),
            None,
        )
        if not session:
            return
        system = next(
            (s for s in self.scenario.environment.systems if s.hostname == session.system),
            None,
        )
        if not system or _get_os_category(system.os) != "windows":
            return
        if self._authored_workstation_transition_in_hour(
            user,
            system.hostname,
            current_hour,
        ):
            return

        # Per-persona lock frequency
        _pn = (persona_name or "").lower()
        if _pn in ("security_analyst", "sysadmin"):
            lock_prob = 0.40
        elif _pn in ("developer",):
            lock_prob = 0.08
        else:
            lock_prob = 0.20

        persona = self._get_user_persona(user)
        lunch_hour = 12
        if (
            persona
            and persona.uses_shift_traffic_window
            and (parsed := persona.effective_work_hours)
        ):
            lunch = parsed.get("lunch")
            lunch_hour = int(lunch[0]) if lunch else -1
            if local_hour != lunch_hour and local_hour not in parsed["hours"]:
                return
        elif not 7 <= local_hour <= 19:
            return

        if local_hour == lunch_hour and rng.random() < 0.85:
            lock_t = current_hour + timedelta(
                minutes=rng.randint(0, 15),
                seconds=rng.randint(0, 59),
                milliseconds=rng.randint(11, 973),
            )
            if not self._baseline_pass_admits(current_hour, start=lock_t):
                return
            if not _session_active_at(session, lock_t, current_hour, planned_logoffs):
                return
            self.state_manager.set_current_time(lock_t)
            self.activity_generator.generate_workstation_lock(
                user=user,
                system=system,
                time=lock_t,
                logon_id=session.logon_id,
            )
            unlock_t = lock_t + _sample_lock_duration(rng, "lunch")
            logoff_time = _session_logoff_time(session, current_hour, planned_logoffs)
            if logoff_time and unlock_t >= logoff_time:
                self._remember_workstation_locked_interval(
                    hostname=system.hostname,
                    logon_id=session.logon_id,
                    lock_time=lock_t,
                    unlock_time=logoff_time,
                )
                return
            self._remember_workstation_locked_interval(
                hostname=system.hostname,
                logon_id=session.logon_id,
                lock_time=lock_t,
                unlock_time=unlock_t,
            )
            if unlock_t < pass_end:
                self._emit_unlock(user, system, unlock_t, session.logon_id, rng)
            else:
                self._defer_unlock(user.username, unlock_t, session.logon_id)
            return

        # Random meeting-break lock/unlock
        if rng.random() < lock_prob:
            lock_t = current_hour + timedelta(
                seconds=rng.randint(60, 3500),
                milliseconds=rng.randint(11, 973),
            )
            if not self._baseline_pass_admits(current_hour, start=lock_t):
                return
            if not _session_active_at(session, lock_t, current_hour, planned_logoffs):
                return
            self.state_manager.set_current_time(lock_t)
            self.activity_generator.generate_workstation_lock(
                user=user,
                system=system,
                time=lock_t,
                logon_id=session.logon_id,
            )
            unlock_t = lock_t + _sample_lock_duration(rng, "meeting")
            logoff_time = _session_logoff_time(session, current_hour, planned_logoffs)
            if logoff_time and unlock_t >= logoff_time:
                self._remember_workstation_locked_interval(
                    hostname=system.hostname,
                    logon_id=session.logon_id,
                    lock_time=lock_t,
                    unlock_time=logoff_time,
                )
                return
            self._remember_workstation_locked_interval(
                hostname=system.hostname,
                logon_id=session.logon_id,
                lock_time=lock_t,
                unlock_time=unlock_t,
            )
            if unlock_t < pass_end:
                self._emit_unlock(user, system, unlock_t, session.logon_id, rng)
            else:
                self._defer_unlock(user.username, unlock_t, session.logon_id)

    def _get_server_ssh_users(self, system) -> list:
        """Return the subset of admin users who would SSH into this server.

        Sysadmins access all servers. Other personas are added based on
        server role (determined from services and hostname). Workstations
        return only their assigned user. Results are cached per hostname.
        """
        if hasattr(self, "world_model"):
            return self.world_model.get_remote_admin_users(system)

        if not hasattr(self, "_ssh_user_roster_cache"):
            self._ssh_user_roster_cache: dict[str, list] = {}
        if system.hostname in self._ssh_user_roster_cache:
            return self._ssh_user_roster_cache[system.hostname]

        from evidenceforge.generation.activity.bash_commands import _resolve_server_role

        enabled_users = [u for u in self.scenario.environment.users if u.enabled]

        # Workstations: only the assigned user
        if system.type == "workstation" and system.assigned_user:
            roster = [u for u in enabled_users if u.username == system.assigned_user]
            self._ssh_user_roster_cache[system.hostname] = roster
            return roster

        # Servers: sysadmins always, plus role-specific personas
        admin_personas = {"sysadmin", "help_desk"}
        sysadmins = [u for u in enabled_users if (u.persona or "").lower() in admin_personas]

        server_role = _resolve_server_role(system.hostname, system.services)
        role_personas: set[str] = set()
        if server_role == "db":
            role_personas = {"developer", "data_analyst", "analyst"}
        elif server_role == "web":
            role_personas = {"developer"}
        elif server_role == "log":
            role_personas = {"security_analyst"}

        role_users = [u for u in enabled_users if (u.persona or "").lower() in role_personas]

        # Deduplicate by username, preserving order
        seen = set()
        roster = []
        for u in sysadmins + role_users:
            if u.username not in seen:
                seen.add(u.username)
                roster.append(u)

        # Fallback: at least 2 admin users
        if len(roster) < 2:
            all_admins = [
                u
                for u in enabled_users
                if (u.persona or "").lower()
                in ("sysadmin", "help_desk", "developer", "security_analyst")
            ]
            for u in all_admins:
                if u.username not in seen:
                    seen.add(u.username)
                    roster.append(u)
                if len(roster) >= 2:
                    break

        self._ssh_user_roster_cache[system.hostname] = roster
        return roster

    def _get_baseline_ssh_users(self, system) -> list:
        """Return scenario users eligible for ordinary baseline SSH sessions."""
        if hasattr(self, "world_model") and hasattr(self.world_model, "get_ssh_admin_users"):
            return self.world_model.get_ssh_admin_users(system)
        return self._get_server_ssh_users(system)

    def _baseline_ssh_source_system_for_user(
        self,
        user: User,
        target_system: System,
        rng: random.Random,
    ) -> System | None:
        """Pick the user's own plausible SSH source instead of a random host."""
        if hasattr(self, "world_model"):
            world_user = self.world_model.user_for(user.username)
            if world_user is not None:
                candidates = [
                    system
                    for system in world_user.remote_source_systems
                    if system.hostname != target_system.hostname
                    and (system.assigned_user in (None, user.username))
                ]
                if candidates:
                    return rng.choice(candidates)

        systems = list(self.scenario.environment.systems)
        if user.primary_system:
            primary = next((s for s in systems if s.hostname == user.primary_system), None)
            if (
                primary is not None
                and primary.hostname != target_system.hostname
                and primary.type == "workstation"
                and primary.assigned_user in (None, user.username)
            ):
                return primary
        assigned = [
            system
            for system in systems
            if system.hostname != target_system.hostname
            and system.type == "workstation"
            and system.assigned_user == user.username
        ]
        return rng.choice(assigned) if assigned else None

    def _pick_baseline_ssh_identity(
        self,
        target_system: System,
        rng: random.Random,
        at_time: datetime | None = None,
    ) -> tuple[User, System] | None:
        """Pick a baseline SSH user and source host that agree with each other."""
        roster = self._get_baseline_ssh_users(target_system)
        if not roster:
            return None
        for user in rng.sample(roster, k=len(roster)):
            source_system = self._baseline_ssh_source_system_for_user(user, target_system, rng)
            if source_system is None:
                continue
            if (
                at_time is not None
                and self.state_manager.authoritative_session_end_blocks_rebootstrap(
                    user.username,
                    source_system.hostname,
                    at_time,
                )
            ):
                continue
            return user, source_system
        return None

    def _linux_remote_admin_hour_probability(self, system: Any) -> float:
        """Return the hourly probability of an organic SSH admin session on a Linux server."""
        multiplier = self._activity_multiplier(system, "linux_remote_admin")
        return min(0.72, _LINUX_REMOTE_ADMIN_HOURLY_BASE_PROBABILITY * multiplier)

    def _linux_remote_admin_session_count(self, rng: random.Random, system: Any) -> int:
        """Return a low-volume count for organic SSH admin sessions in one hour."""
        multiplier = self._activity_multiplier(system, "linux_remote_admin")
        second_session_probability = min(
            0.38,
            _LINUX_REMOTE_ADMIN_SECOND_SESSION_PROBABILITY * multiplier,
        )
        return 1 + int(rng.random() < second_session_probability)

    @staticmethod
    def _is_profile_email_connection(conn: dict[str, Any]) -> bool:
        """Return whether a generic traffic-profile entry is email-shaped."""
        service = str(conn.get("service", "")).lower()
        try:
            port = int(conn.get("port", 0))
        except (TypeError, ValueError):
            port = 0
        if service == "smtp" or port in _BASELINE_EMAIL_PROFILE_PORTS:
            return True
        if service in {"imap", "imaps", "pop3", "pop3s"}:
            return True
        if service in {"http", "ssl"} and port in {80, 443}:
            description = str(conn.get("description", "")).lower()
            return any(term in description for term in _BASELINE_WEBMAIL_PROFILE_TERMS)
        return False

    # Service→DNS tag defaults for external resolution when dns_tags is absent
    _SERVICE_DNS_DEFAULTS: dict[str, tuple[str, ...]] = {
        "smtp": ("email",),
        "dns": ("background",),
        "ntp": ("background",),
    }

    def _resolve_role(
        self,
        role: str,
        exclude_ip: str,
        rng: Any,
        os_cat: str = "windows",
        dns_tags: list[str] | None = None,
        inbound: bool = False,
        src_host: str = "",
        service: str = "",
        source_system_type: str | None = None,
        source_user: User | None = None,
    ) -> tuple[str | None, str | None]:
        """Resolve a role name to (ip, hostname), excluding a specific IP.

        Works for both outbound (exclude_ip = source) and inbound
        (exclude_ip = destination). Returns (None, None) if no suitable
        system exists in the scenario.

        Args:
            inbound: If True, _external resolves to a random client IP
                (realistic for internet clients hitting a server).
                If False, _external resolves via dns_registry
                (realistic for outbound destinations like CDNs/APIs).
            src_host: Source hostname for DNS affinity (per-host IP caching).
            service: Network service (ssl, smtp, etc.) for default tag derivation.
        """
        if role == "_external":
            if inbound:
                ip = self._generate_external_client_ip(rng)
                return ip, None
            from evidenceforge.generation.activity.dns_registry import pick_domain_and_ip

            if dns_tags:
                tags = tuple(dns_tags)
            elif service in self._SERVICE_DNS_DEFAULTS:
                tags = self._SERVICE_DNS_DEFAULTS[service]
            else:
                tags = ("background", os_cat)
            for _ in range(8):
                # Qualified pack tags identify an exact public destination
                # export. Route those through the DNS registry directly;
                # TLS profile selection is intentionally broad and would
                # otherwise replace the authored destination family.
                exact_pack_destination = bool(dns_tags) and any(":" in tag for tag in dns_tags)
                if service == "ssl" and not exact_pack_destination:
                    from evidenceforge.generation.activity.tls_realism import pick_tls_destination

                    domain, ip = pick_tls_destination(
                        rng,
                        src_host=src_host,
                        source_os=os_cat,
                        system_type=source_system_type,
                        purpose_tags=tuple(tags),
                    )
                else:
                    domain, ip = pick_domain_and_ip(
                        rng,
                        *tags,
                        src_host=src_host,
                        include_os=os_cat,
                        source_system_type=source_system_type,
                    )
                if self._baseline_destination_allowed_by_suppression(
                    domain=domain,
                    requested_tags=tuple(tags),
                    source_user=source_user,
                    source_host=src_host,
                    kind="web" if service in {"http", "ssl"} else "connection",
                    direction="outbound",
                    rng=rng,
                ):
                    return ip, domain
            return None, None

        if hasattr(self, "world_model"):
            src_system = next(
                (system for system in self.scenario.environment.systems if system.ip == exclude_ip),
                None,
            )
            if src_system is not None:
                return self.world_model.resolve_destination(
                    dest_role=role,
                    src_system=src_system,
                    rng=rng,
                    os_category=os_cat,
                    dns_tags=dns_tags,
                    service=service,
                )

        if role in ("_dc", "domain_controller"):
            dc_ips = self._infra_ips.get("dc", [])
            candidates = [ip for ip in dc_ips if ip != exclude_ip]
            return (rng.choice(candidates), None) if candidates else (None, None)
        if role == "_any_server":
            servers = [
                s.ip
                for s in self.scenario.environment.systems
                if s.ip != exclude_ip
                and s.type
                and s.type.lower() in ("server", "domain_controller")
            ]
            return (rng.choice(servers), None) if servers else (None, None)
        if role == "_any":
            others = [s.ip for s in self.scenario.environment.systems if s.ip != exclude_ip]
            return (rng.choice(others), None) if others else (None, None)
        # Named role: find a system with that role/type.
        # For database role, filter by service compatibility when a specific
        # DB service is requested (prevents MSSQL traffic to PostgreSQL hosts).
        candidates = [
            s.ip
            for s in self.scenario.environment.systems
            if s.ip != exclude_ip
            and (
                (s.type and s.type.lower() == role)
                or (s.roles and role in [r.lower() for r in s.roles])
            )
        ]
        if role == "database" and service and candidates:
            ip_to_system = {s.ip: s for s in self.scenario.environment.systems}
            candidates = [
                ip
                for ip in candidates
                if (
                    (target_system := ip_to_system.get(ip)) is not None
                    and _baseline_database_service_supported(target_system, service)
                )
            ]
        result = (rng.choice(candidates), None) if candidates else (None, None)
        if result[0]:
            self._validate_ip_in_segments(result[0], f"_resolve_role({role})")
        return result

    def _validate_ip_in_segments(self, ip: str, context: str) -> None:
        """Warn if a private IP doesn't belong to any defined network segment."""
        import ipaddress as _ipa_val

        if not self.scenario.environment.network:
            return
        try:
            addr = _ipa_val.ip_address(ip)
        except ValueError:
            return
        if not addr.is_private:
            return  # External IPs don't need segment validation
        for seg in self.scenario.environment.network.segments:
            try:
                if addr in _ipa_val.ip_network(seg.cidr, strict=False):
                    return
            except ValueError:
                continue
        logger.warning("Internal IP %s not in any defined segment (%s)", ip, context)

    def _build_smb_targets(self, system: Any, dc_ips: list[str]) -> tuple[list[str], list[Any]]:
        """Build weighted targets that own the canonical SMB server capability."""
        world_model = getattr(self, "world_model", None)
        if isinstance(world_model, WorldModel):
            smb_servers = world_model.systems_with_capability(
                HostCapability.SMB_SERVER,
                distinct_from=system,
            )
            smb_server_ips = {candidate.ip for candidate in smb_servers}
            dc_targets = [ip for ip in dc_ips if ip in smb_server_ips and ip != system.ip]
            fs_targets = [
                candidate
                for candidate in smb_servers
                if "file_server" in world_model.hosts[candidate.hostname].canonical_roles
            ]
            generic_targets = [
                candidate.ip
                for candidate in smb_servers
                if candidate.ip not in dc_targets and candidate not in fs_targets
            ]
        else:
            # Compatibility for direct helper callers that do not construct an
            # engine WorldModel. Runtime generation always uses the branch above.
            dc_targets = [ip for ip in dc_ips if ip != system.ip]
            fs_targets = [
                candidate
                for candidate in self.scenario.environment.systems
                if candidate.ip != system.ip
                and candidate.roles
                and "file_server" in [role.lower() for role in candidate.roles]
                and (
                    _get_os_category(candidate.os) == "windows"
                    or bool(
                        _baseline_inventory_tokens(candidate.services)
                        & {"samba", "smbd", "smb-server"}
                    )
                )
            ]
            generic_targets = []

        targets = [*dc_targets, *generic_targets]
        for fs in fs_targets:
            weight = 3 if fs.ip not in dc_targets else 2
            targets.extend([fs.ip] * weight)
        return targets, fs_targets

    def _eligible_baseline_smb_tasks(
        self,
        *,
        shares: list[Any],
        actor: User,
        system: System,
        time: datetime,
        operation_profile: str,
    ) -> list[tuple[Any, SmbActivityEventSpec]]:
        """Filter task/share candidates before the producer chooses its target."""

        eligible: list[tuple[Any, SmbActivityEventSpec]] = []
        for share in shares:
            profile = (
                "read"
                if share.preset == "dc_policy" and operation_profile == "write"
                else operation_profile
            )
            operation = {"read": "read", "write": "update", "metadata": "browse"}[profile]
            spec = SmbActivityEventSpec(
                type="smb_activity",
                operation=operation,
                purpose="interactive",
                target=SmbShareLocation(type="share", share=share.ref),
            )
            refined = self.activity_generator.automatic_smb_task_spec(
                spec=spec, actor=actor, parent_system=system, time=time
            )
            if refined is not None:
                eligible.append((share, refined))
        dc_tasks = [item for item in eligible if item[0].preset == "dc_policy"]
        return dc_tasks or eligible

    def _plan_baseline_smb_activity(
        self,
        current_hour: datetime,
    ) -> tuple[_BaselineSmbIntent, ...]:
        """Plan SMB occurrences independently of source-host traversal order."""

        if not self._uses_linux_smb_prepass():
            return ()

        dc_ips = self._infra_ips.get("dc", [])
        if isinstance(dc_ips, str):
            dc_ips = [dc_ips]
        systems_by_ip = {system.ip: system for system in self.scenario.environment.systems}
        storage_world = getattr(self.activity_generator, "_storage_world", None)
        storage_shares = tuple(getattr(storage_world, "shares", ()))
        intents: list[_BaselineSmbIntent] = []
        sequence = 0

        for system in self.scenario.environment.systems:
            source_world = self.world_model.hosts.get(system.hostname)
            if source_world is None or not source_world.supports(HostCapability.SMB_CLIENT):
                continue
            smb_targets, _file_servers = self._build_smb_targets(system, dc_ips)
            if not smb_targets:
                continue

            rng = random.Random(
                _stable_seed(
                    "baseline_smb:"
                    f"{getattr(self, 'generation_seed', 0)}:{system.hostname}:"
                    f"{current_hour.isoformat()}"
                )
            )
            interval_low, interval_high = self._resolve_traffic_rate("smb_interval")
            interval_low, interval_high = self._scaled_interval_range(
                system,
                "smb_interval",
                interval_low,
                interval_high,
            )
            for offset in _baseline_smb_arrival_offsets(
                system.hostname,
                current_hour,
                interval_low,
                interval_high,
                getattr(self, "generation_seed", 0),
            ):
                timestamp = current_hour + timedelta(seconds=offset)
                target_ip = rng.choice(smb_targets)
                target_system = systems_by_ip.get(target_ip)
                operation_profile = rng.choices(
                    ["read", "write", "metadata"],
                    weights=[55, 30, 15],
                    k=1,
                )[0]
                if target_system is not None and operation_profile == "read":
                    duration = rng.uniform(2.0, 90.0)
                    orig_bytes = rng.randint(1_200, 12_000)
                    resp_bytes = rng.randint(80_000, 5_000_000)
                elif target_system is not None and operation_profile == "write":
                    duration = rng.uniform(3.0, 120.0)
                    orig_bytes = rng.randint(80_000, 4_000_000)
                    resp_bytes = rng.randint(2_000, 50_000)
                elif target_system is not None:
                    duration = rng.uniform(0.2, 5.0)
                    orig_bytes = rng.randint(800, 8_000)
                    resp_bytes = rng.randint(1_000, 25_000)
                else:
                    duration = rng.uniform(0.1, 2.0)
                    orig_bytes = rng.randint(200, 2_000)
                    resp_bytes = rng.randint(500, 5_000)

                actor = None
                process_pid = -1
                if target_system is not None:
                    for session in self.state_manager.get_active_sessions_on_system_at(
                        system.hostname,
                        timestamp,
                    ):
                        if session.logon_type not in (2, 10, 11):
                            continue
                        actor = next(
                            (
                                user
                                for user in self.scenario.environment.users
                                if user.username == session.username
                            ),
                            None,
                        )
                        if actor is not None:
                            process_pid = session.explorer_pid or -1
                            break

                server_shares = (
                    [
                        share
                        for share in storage_shares
                        if target_system is not None
                        and share.system.casefold() == target_system.hostname.casefold()
                        and share.files
                    ]
                    if target_system is not None
                    else []
                )
                share_ref = ""
                operation: Literal["browse", "read", "update"] = "browse"
                if _get_os_category(system.os) == "macos":
                    # This producer models interactive mounted file access, not
                    # an implicit mount or domain-controller policy refresh.
                    server_shares = [
                        share
                        for share in server_shares
                        if actor is not None
                        and any(
                            mapping.mount
                            for mapping in storage_world.applicable_mappings(
                                share.ref, username=actor.username, hostname=system.hostname
                            )
                        )
                    ]
                    if not server_shares:
                        continue
                selector = None
                if actor is not None and server_shares:
                    tasks = self._eligible_baseline_smb_tasks(
                        shares=server_shares,
                        actor=actor,
                        system=system,
                        time=timestamp,
                        operation_profile=operation_profile,
                    )
                    if not tasks:
                        continue
                    selected_share, spec = rng.choice(tasks)
                    share_ref = selected_share.ref
                    operation = spec.operation
                    selector = spec.target.selector

                intents.append(
                    _BaselineSmbIntent(
                        time=timestamp,
                        sequence=sequence,
                        source_system=system,
                        target_ip=target_ip,
                        target_system=target_system,
                        actor=actor if share_ref else None,
                        process_pid=process_pid if share_ref else -1,
                        share_ref=share_ref,
                        operation=operation,
                        duration=duration,
                        orig_bytes=orig_bytes,
                        resp_bytes=resp_bytes,
                        emit_dns=rng.random() > 0.02,
                        selector=selector,
                    )
                )
                sequence += 1

        return tuple(
            sorted(
                intents,
                key=lambda intent: (
                    intent.time,
                    intent.target_ip,
                    intent.source_system.hostname,
                    intent.sequence,
                ),
            )
        )

    def _uses_linux_smb_prepass(self) -> bool:
        """Return whether baseline SMB can target a process-owning Samba host."""

        return any(
            _get_os_category(system.os) == "linux"
            and (host := self.world_model.hosts.get(system.hostname)) is not None
            and host.supports(HostCapability.SMB_SERVER)
            for system in self.scenario.environment.systems
        )

    def _baseline_smb_closes_within_client_session(
        self, *, hostname: str, username: str, started_at: datetime, closed_at: datetime
    ) -> bool:
        """Return whether an interactive SMB operation ends before its session's known end."""

        from evidenceforge.generation.actions.process_support.policy import (
            _LINUX_FOREGROUND_SHELL_RELEASE_MAX_MS,
        )
        from evidenceforge.generation.actions.smb_activity import (
            _SMB_OPERATION_CLIENT_CLOSE_MAX_MS,
        )

        # The client helper exits after the operation, then the shell releases it.
        margin = timedelta(
            milliseconds=_SMB_OPERATION_CLIENT_CLOSE_MAX_MS
            + _LINUX_FOREGROUND_SHELL_RELEASE_MAX_MS
            + 25
        )
        for session in self.state_manager.get_active_sessions_on_system_at(hostname, started_at):
            if session.username != username or session.logon_type not in (2, 10, 11):
                continue
            end_plan = self.state_manager.get_session_end_plan(session.logon_id)
            deadlines = [
                ensure_utc(deadline)
                for deadline in (
                    end_plan.canonical_end
                    if end_plan is not None and end_plan.is_authoritative
                    else None,
                    self.state_manager.get_session_end_time(session.logon_id),
                    session.network_close_time,
                )
                if deadline is not None
            ]
            if deadlines and ensure_utc(closed_at) + margin >= min(deadlines):
                return False
        return True

    def _generate_baseline_smb_activity(self, current_hour: datetime) -> None:
        """Execute the hour's planned SMB actions in canonical timestamp order."""

        from evidenceforge.models.scenario import (
            SmbActivityEventSpec,
            SmbShareLocation,
        )

        for intent in self._plan_baseline_smb_activity(current_hour):
            preparation = None
            canonical_duration = intent.duration
            client_session_accepts_activity = True
            if intent.process_pid > 0:
                process = self.state_manager.get_process(
                    intent.source_system.hostname,
                    intent.process_pid,
                )
                session = (
                    self.state_manager.get_session(process.logon_id)
                    if process is not None and process.logon_id
                    else None
                )
                client_session_accepts_activity = bool(
                    session is not None
                    and self.activity_generator._interactive_session_accepts_activity(
                        session,
                        intent.time,
                    )
                )
            if intent.actor is not None and intent.share_ref and client_session_accepts_activity:
                spec = SmbActivityEventSpec(
                    type="smb_activity",
                    operation=intent.operation,
                    purpose="interactive",
                    target=SmbShareLocation(
                        type="share", share=intent.share_ref, selector=intent.selector
                    ),
                )
                preparation = self.activity_generator.prepare_smb_activity(
                    spec=spec,
                    actor=intent.actor,
                    parent_system=intent.source_system,
                    time=intent.time,
                    process_pid=intent.process_pid,
                    process_image=(
                        r"C:\Windows\explorer.exe"
                        if intent.process_pid > 0
                        and _get_os_category(intent.source_system.os) == "windows"
                        else ""
                    ),
                    activity_source="baseline",
                )
                if preparation.closed_at > self.end_time:
                    continue
                if not self._baseline_smb_closes_within_client_session(
                    hostname=intent.source_system.hostname,
                    username=intent.actor.username,
                    started_at=intent.time,
                    closed_at=preparation.closed_at,
                ):
                    # The interactive owner logs off first; it cannot start an operation
                    # whose client helper would outlive the session.
                    continue
                canonical_duration = preparation.duration
            close_bound = self._baseline_network_close_bound_seconds(
                src_ip=intent.source_system.ip,
                dst_ip=intent.target_ip,
                proto="tcp",
                dst_port=445,
                service="smb",
                requested_duration_max=canonical_duration,
                current_hour=current_hour,
                start=intent.time,
                conn_state="SF",
                payload_bytes=1,
            )
            if not self._baseline_pass_admits(
                current_hour,
                start=intent.time,
                end=intent.time + timedelta(seconds=close_bound),
            ):
                continue
            if preparation is not None:
                self.state_manager.set_current_time(intent.time)
                self.activity_generator.execute_prepared_smb_activity(preparation)
                continue

            self.state_manager.set_current_time(intent.time)
            self.activity_generator.generate_connection(
                src_ip=intent.source_system.ip,
                dst_ip=intent.target_ip,
                time=intent.time,
                dst_port=445,
                proto="tcp",
                service="smb",
                duration=intent.duration,
                orig_bytes=intent.orig_bytes,
                resp_bytes=intent.resp_bytes,
                conn_state="SF",
                emit_dns=intent.emit_dns,
                source_system=intent.source_system,
                pid=-1,
            )

    def _generate_inline_windows_baseline_smb_activity(
        self,
        *,
        current_hour: datetime,
        system: System,
        rng: random.Random,
        dc_ips: list[str],
    ) -> None:
        """Execute Windows-only SMB through the shared occurrence arrival owner."""

        smb_targets, _file_servers = self._build_smb_targets(system, dc_ips)
        if not smb_targets:
            return
        interval_low, interval_high = self._resolve_traffic_rate("smb_interval")
        interval_low, interval_high = self._scaled_interval_range(
            system,
            "smb_interval",
            interval_low,
            interval_high,
        )
        for offset in _baseline_smb_arrival_offsets(
            system.hostname,
            current_hour,
            interval_low,
            interval_high,
            getattr(self, "generation_seed", 0),
        ):
            timestamp = current_hour + timedelta(seconds=offset)
            target_ip = rng.choice(smb_targets)
            target_system = next(
                (
                    candidate
                    for candidate in self.scenario.environment.systems
                    if candidate.ip == target_ip
                ),
                None,
            )
            if target_system is not None:
                operation_profile = rng.choices(
                    ["read", "write", "metadata"],
                    weights=[55, 30, 15],
                    k=1,
                )[0]
                if operation_profile == "read":
                    duration = rng.uniform(2.0, 90.0)
                    orig_bytes = rng.randint(1_200, 12_000)
                    resp_bytes = rng.randint(80_000, 5_000_000)
                elif operation_profile == "write":
                    duration = rng.uniform(3.0, 120.0)
                    orig_bytes = rng.randint(80_000, 4_000_000)
                    resp_bytes = rng.randint(2_000, 50_000)
                else:
                    duration = rng.uniform(0.2, 5.0)
                    orig_bytes = rng.randint(800, 8_000)
                    resp_bytes = rng.randint(1_000, 25_000)
            else:
                duration = rng.uniform(0.1, 2.0)
                orig_bytes = rng.randint(200, 2_000)
                resp_bytes = rng.randint(500, 5_000)

            if not self._baseline_pass_admits(
                current_hour,
                start=timestamp,
                end=timestamp + timedelta(seconds=duration),
            ):
                continue

            actor = None
            session = None
            if target_system is not None:
                for candidate_session in self.state_manager.get_sessions_on_system(system.hostname):
                    if candidate_session.logon_type not in (2, 10, 11):
                        continue
                    actor = next(
                        (
                            user
                            for user in self.scenario.environment.users
                            if user.username == candidate_session.username
                        ),
                        None,
                    )
                    if actor is not None:
                        session = candidate_session
                        break
            server_shares = (
                [
                    share
                    for share in self.activity_generator._storage_world.shares
                    if share.system.casefold() == target_system.hostname.casefold() and share.files
                ]
                if target_system is not None
                else []
            )
            preparation = None
            canonical_duration = duration
            if actor is not None and server_shares:
                tasks = self._eligible_baseline_smb_tasks(
                    shares=server_shares,
                    actor=actor,
                    system=system,
                    time=timestamp,
                    operation_profile=operation_profile,
                )
                if not tasks:
                    continue
                share, spec = rng.choice(tasks)
                preparation = self.activity_generator.prepare_smb_activity(
                    spec=spec,
                    actor=actor,
                    parent_system=system,
                    time=timestamp,
                    process_pid=(session.explorer_pid or -1) if session else -1,
                    process_image=r"C:\Windows\explorer.exe" if session else "",
                    activity_source="baseline",
                )
                if preparation.closed_at > self.end_time:
                    continue
                if not self._baseline_smb_closes_within_client_session(
                    hostname=system.hostname,
                    username=actor.username,
                    started_at=timestamp,
                    closed_at=preparation.closed_at,
                ):
                    continue
                canonical_duration = preparation.duration
            close_bound = self._baseline_network_close_bound_seconds(
                src_ip=system.ip,
                dst_ip=target_ip,
                proto="tcp",
                dst_port=445,
                service="smb",
                requested_duration_max=canonical_duration,
                current_hour=current_hour,
                start=timestamp,
                conn_state="SF",
                payload_bytes=1,
            )
            if not self._baseline_pass_admits(
                current_hour,
                start=timestamp,
                end=timestamp + timedelta(seconds=close_bound),
            ):
                continue
            self.state_manager.set_current_time(timestamp)
            if preparation is not None:
                self.activity_generator.execute_prepared_smb_activity(preparation)
            else:
                self.activity_generator.generate_connection(
                    src_ip=system.ip,
                    dst_ip=target_ip,
                    time=timestamp,
                    dst_port=445,
                    proto="tcp",
                    service="smb",
                    duration=duration,
                    orig_bytes=orig_bytes,
                    resp_bytes=resp_bytes,
                    conn_state="SF",
                    emit_dns=rng.random() > 0.02,
                    source_system=system,
                    pid=4,
                )

    def _emit_ecar_file_churn(
        self,
        system: Any,
        current_hour: datetime,
        rng: random.Random,
        os_cat: str,
        sys_pids: dict[str, int],
    ) -> None:
        """Emit ordinary endpoint FILE telemetry from running baseline processes."""
        provider = self.activity_generator.macos_execution_metadata
        if (
            os_cat == "macos"
            and provider is not None
            and provider.profile.filesystem_workload is not None
        ):
            from evidenceforge.generation.macos_filesystem_workload import (
                emit_macos_document_workload,
            )

            # File activity owns its draw stream even when no eligible editor is live.
            # Sampling it must not resample later network/application ownership.
            file_rng = random.Random(
                _stable_seed(
                    f"macos-document-workload:{system.hostname}:{current_hour.isoformat()}"
                )
            )
            emit_macos_document_workload(self, system, current_hour, file_rng)
            return
        from evidenceforge.config.schemas import MAX_ECAR_FILE_CHURN_EVENTS_PER_HOST_HOUR
        from evidenceforge.events.base import OccurrenceBuilder
        from evidenceforge.events.content_identity import FileAccessMode
        from evidenceforge.events.contexts import (
            AuthContext,
            FileContext,
            ProcessContext,
        )
        from evidenceforge.generation.activity.edr_pools import (
            get_file_paths,
            is_service_account,
            materialize_edr_template,
            select_ambient_file_churn_effect,
        )
        from evidenceforge.generation.activity.endpoint_noise import ecar_file_churn_config

        cfg = ecar_file_churn_config()
        if not cfg.get("enabled", True):
            return
        os_cfg = cfg.get(os_cat, {})
        count_min = int(os_cfg.get("count_min", 0))
        count_max = int(os_cfg.get("count_max", count_min))
        if count_max <= 0 or count_min > count_max:
            return
        count_min = min(count_min, MAX_ECAR_FILE_CHURN_EVENTS_PER_HOST_HOUR)
        count_max = min(count_max, MAX_ECAR_FILE_CHURN_EVENTS_PER_HOST_HOUR)

        processes = []
        for pid in sorted(set(sys_pids.values())):
            running = self.state_manager.get_process(system.hostname, pid)
            if running is not None:
                processes.append(running)
        if not processes:
            return

        action_weights = os_cfg.get("action_weights", {"read": 60, "modify": 30, "create": 10})
        # Published configuration can reorder mappings without changing their meaning.
        actions = [
            str(action) for action, weight in sorted(action_weights.items()) if int(weight) > 0
        ]
        weights = [int(action_weights[action]) for action in actions]
        path_templates = get_file_paths(os_cat)
        if not actions or not path_templates:
            return

        count = min(
            self._scaled_randint(
                rng,
                system,
                "ecar_file_churn",
                count_min,
                count_max,
            ),
            MAX_ECAR_FILE_CHURN_EVENTS_PER_HOST_HOUR,
        )
        host_ctx = self.activity_generator._build_host_context(system)
        assigned_user = getattr(system, "assigned_user", None) or ""
        open_targets = os_cfg.get("open_targets", {})
        open_probability = os_cfg.get("open_probability", 0)
        open_rng = random.Random(
            _stable_seed(f"file-open:{system.hostname}:{current_hour.isoformat()}")
        )
        machine_id = self._machine_ids.get(system.hostname, "")
        for _idx in range(count):
            ts = current_hour + timedelta(seconds=rng.uniform(0, 3599))
            eligible_processes = [
                process
                for process in processes
                if process.start_time <= ts
                and not self.activity_generator._foreground_process_expired_for_attribution(
                    system,
                    process,
                    ts,
                )
                and not self.activity_generator._process_termination_recorded(
                    system.hostname,
                    process.pid,
                    process.start_time,
                )
            ]
            if not eligible_processes:
                continue
            process = rng.choice(eligible_processes)
            process_username = process.username or (
                "root" if os_cat in {"linux", "macos"} else "SYSTEM"
            )
            if is_service_account(os_cat, process_username):
                username = process_username
            else:
                username = assigned_user or process_username
            if (
                process.username
                and not is_service_account(os_cat, process.username)
                and rng.random() < 0.55
            ):
                username = process.username

            file_effect = select_ambient_file_churn_effect(
                process.image,
                process.command_line,
                os_cat,
                rng,
                username,
                path_templates,
                actions,
                weights,
                host_ip=system.ip,
                host_key=system.hostname,
                host_os=system.os,
                machine_id=machine_id,
            )
            access_mode: FileAccessMode | None = None
            executable = process.image.replace("\\", "/").rsplit("/", 1)[-1].casefold()
            targets = open_targets.get(executable)
            # Windows mutations also project to Sysmon. Reserve those slots for the mutation.
            windows_mutation = (
                os_cat == "windows" and file_effect is not None and file_effect[0] != "read"
            )
            if targets and not windows_mutation and open_rng.random() < open_probability:
                target = open_rng.choice(targets)
                template = target["path"]
                if "{machine_id}" not in template or machine_id:
                    access_mode = target["access_mode"]
                    username = process_username
                    file_effect = (
                        "open",
                        materialize_edr_template(
                            template, open_rng, user=username, machine_id=machine_id
                        ),
                    )
            if file_effect is None:
                continue
            file_action, file_path = file_effect

            if process.start_time and ts <= process.start_time:
                ts = process.start_time + timedelta(milliseconds=rng.randint(5, 750))
            if not self._baseline_pass_admits(current_hour, start=ts):
                continue
            if access_mode is not None and not self.state_manager.get_process_identity_at(
                system.hostname, process.pid, ts
            ):
                continue

            event_type = f"file_{file_action}"
            self.activity_generator.dispatcher.dispatch_builder(
                OccurrenceBuilder(
                    timestamp=ts,
                    event_type=event_type,
                    src_host=host_ctx,
                    auth=AuthContext(
                        username=username,
                        user_sid=self.activity_generator._get_sid(username),
                        logon_id=process.logon_id,
                    ),
                    process=ProcessContext(
                        pid=process.pid,
                        parent_pid=process.parent_pid,
                        image=process.image,
                        command_line=process.command_line,
                        username=process.username,
                        integrity_level=process.integrity_level,
                        logon_id=process.logon_id,
                        start_time=process.start_time,
                    ),
                    file=FileContext(
                        path=file_path, action=file_action, pid=process.pid, access_mode=access_mode
                    ),
                )
            )

    def _baseline_browser_ready_time(
        self,
        *,
        system: System,
        user: User,
        session: ActiveSession,
        pid: int,
        candidate_time: datetime,
        current_hour: datetime,
        planned_logoffs: dict[tuple[str, str], float] | None,
    ) -> datetime | None:
        """Schedule flexible browsing after its already planned canonical main exec."""
        identity = self.state_manager.get_process_identity_at(system.hostname, pid, candidate_time)
        if identity is not None:
            return candidate_time
        identity = self.state_manager.get_process_identity(system.hostname, pid)
        if identity is None or identity.principal != user.username:
            return None
        ready = identity.execution_started_at
        if ready <= candidate_time:
            return None
        gap = self.activity_generator._process_activity_timing().sample_profile_gap(
            "baseline.browser_ready",
            stable_id=f"browser-ready:{identity.object_id}:{candidate_time.isoformat()}",
            host=system.hostname,
            source="baseline",
            lifecycle_id=session.logon_id,
        )
        at = ready + gap
        at = self._pace_interactive_startup_activity(
            session=session,
            system=system,
            user=user,
            candidate_time=at,
            activity_key=f"browser-ready:{identity.object_id}",
            current_hour=current_hour,
            planned_logoffs=planned_logoffs,
        )
        if at is None or not self._baseline_pass_admits(current_hour, start=at):
            return None
        if not _session_active_at(session, at, current_hour, planned_logoffs):
            return None
        return at

    def _generate_profile_traffic(
        self,
        current_hour: datetime,
        system: Any,
        rng: Any,
        os_cat: str,
        sys_pids: dict[str, int] | None = None,
        local_dt: Any = None,
        planned_logoffs: dict[tuple[str, str], float] | None = None,
    ) -> None:
        """Generate role-based and persona-based network connections from traffic profiles.

        Role traffic runs 24/7 (system-level). Persona traffic runs only during
        active user sessions on this host.
        """
        from evidenceforge.generation.activity.traffic_profiles import (
            get_pack_persona_traffic_groups,
            get_persona_connections,
            get_role_connections,
        )

        # Pre-compute burst windows for realistic traffic burstiness.
        # Real enterprise traffic is self-similar with CV > 0.5.
        # 70% of connections cluster around 3-5 peaks per hour;
        # 30% are uniform background.
        _n_bursts = rng.randint(3, 5)
        _burst_centers = sorted(rng.sample(range(300, 3300, 60), _n_bursts))
        _burst_width = 180  # seconds
        pass_end = self._baseline_pass_end(current_hour)

        def _burst_offset() -> float:
            if rng.random() < 0.70:
                center = rng.choice(_burst_centers)
                return max(0.0, min(3599.0, center + rng.gauss(0, _burst_width / 3)))
            return rng.uniform(0, 3599)

        # Use compiled world-model canonical roles (includes service/hostname-inferred
        # roles like 'database' from services=['postgresql']). Falls back to raw
        # scenario fields for engines without a world model.
        if hasattr(self, "world_model") and system.hostname in self.world_model.hosts:
            roles = list(self.world_model.hosts[system.hostname].canonical_roles)
        else:
            roles = [r.lower() for r in (system.roles or [])]
            if not roles:
                roles = [(system.type or "workstation").lower()]

        # Use scenario-local time for business-hour gating, not UTC.
        _local = local_dt if local_dt is not None else current_hour
        dow = _local.weekday()
        hour = _local.hour
        is_business = 0 <= dow <= 4 and 7 <= hour <= 19

        # --- Role traffic (system-level, 24/7) ---
        role_conns = get_role_connections(roles, os_cat)
        explicit_email_topology = getattr(self.scenario.environment, "email", None) is not None
        if role_conns:
            weights = [c.get("weight", 1) for c in role_conns]
            # Scale connection count by time-of-day (fewer at night)
            if is_business:
                base_count = self._scaled_randint(rng, system, "role_network", 8, 20)
            else:
                base_count = self._scaled_randint(rng, system, "role_network", 2, 6)

            for _ in range(base_count):
                conn = rng.choices(role_conns, weights=weights, k=1)[0]
                if explicit_email_topology and self._is_profile_email_connection(conn):
                    continue
                dst_ip, hostname = self._resolve_role(
                    conn["role"],
                    system.ip,
                    rng,
                    os_cat=os_cat,
                    dns_tags=conn.get("dns_tags"),
                    src_host=system.hostname,
                    service=conn.get("service", ""),
                    source_system_type=getattr(system, "type", None),
                )
                if not dst_ip:
                    continue
                offset = _burst_offset()
                ts = current_hour + timedelta(seconds=offset)
                conn_proto = conn.get("proto", "tcp")
                conn_service = conn.get("service")
                maximum_duration = self._baseline_network_close_bound_seconds(
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    proto=conn_proto,
                    dst_port=conn["port"],
                    service=conn_service,
                    requested_duration_max=5.0,
                    direct_extension_seconds=(
                        tls_completed_extension_headroom_seconds() if conn_service == "ssl" else 0.0
                    ),
                    current_hour=current_hour,
                    start=ts,
                    conn_state="",
                    payload_bytes=1 if conn_service is not None else None,
                )
                if not self._baseline_pass_admits(
                    current_hour,
                    start=ts,
                    end=ts + timedelta(seconds=maximum_duration),
                ):
                    continue
                if not self._package_maintenance_connection_allowed(system, hostname, ts):
                    continue
                self.state_manager.set_current_time(ts)
                # Resolve initiating PID from the system process that handles this service
                _SERVICE_TO_PID_KEY = {
                    "kerberos": "lsass",
                    "ldap": "lsass",
                    "dns": "svchost_net_svc",
                    "smb": "svchost_netsvcs",
                    "ssl": "svchost_netsvcs",
                    "http": "svchost_netsvcs",
                    "smtp": "svchost_netsvcs",
                    "ntp": "svchost_local_svc",
                    "ssh": "sshd",
                }
                _pids = sys_pids or {}
                pid_key = _SERVICE_TO_PID_KEY.get(conn.get("service", ""), "")
                conn_pid = _pids.get(pid_key, -1) if pid_key else -1

                kerberos_audit_username = ""
                kerberos_audit_service_name = ""
                if (
                    conn.get("service") == "kerberos"
                    and conn.get("port") == 88
                    and os_cat == "windows"
                ):
                    dc_ips = self._infra_ips.get("dc", [])
                    if isinstance(dc_ips, str):
                        dc_ips = [dc_ips]
                    dc_hostnames = self._infra_ips.get("dc_hostnames", [])
                    if isinstance(dc_hostnames, str):
                        dc_hostnames = [dc_hostnames]
                    dc_hostname_by_ip = {
                        dc_ip: dc_hostname
                        for dc_ip, dc_hostname in zip(dc_ips, dc_hostnames, strict=False)
                    }
                    dc_hostname = dc_hostname_by_ip.get(dst_ip)
                    if dc_hostname is None and dc_hostnames and dst_ip in dc_ips:
                        dc_hostname = rng.choice(dc_hostnames)
                    if dc_hostname:
                        machine_principal = f"{system.hostname}$"
                        kerberos_audit_username = machine_principal
                        kerberos_audit_service_name = rng.choices(
                            [
                                f"host/{dc_hostname}",
                                f"ldap/{dc_hostname}",
                                f"cifs/{dc_hostname}",
                                f"DNS/{dc_hostname}",
                            ],
                            weights=[34, 36, 20, 10],
                            k=1,
                        )[0]

                if conn.get("service") == "smb" and any(
                    share.system.casefold()
                    == str(
                        getattr(self.activity_generator._ip_to_system.get(dst_ip), "hostname", "")
                    ).casefold()
                    for share in self.activity_generator._storage_world.shares
                ):
                    # Canonical document/SYSVOL activity is owned by the bounded
                    # SMB workload below. Do not add a second opaque profile flow.
                    continue

                orig_bytes, resp_bytes = _profile_connection_payload_bytes(conn, rng)
                self.activity_generator.generate_connection(
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    time=ts,
                    dst_port=conn["port"],
                    proto=conn.get("proto", "tcp"),
                    service=conn.get("service"),
                    duration=rng.uniform(0.05, 5.0),
                    orig_bytes=orig_bytes,
                    resp_bytes=resp_bytes,
                    emit_dns=conn.get("emit_dns", False),
                    source_system=system,
                    hostname=hostname,
                    pid=conn_pid,
                    kerberos_audit_username=kerberos_audit_username,
                    kerberos_audit_service_name=kerberos_audit_service_name,
                    suppress_source_pid_inference=(
                        os_cat == "linux"
                        and conn_pid <= 0
                        and conn.get("role") == "_external"
                        and conn.get("service") in {"http", "ssl", "https"}
                    ),
                )

        # --- Inbound traffic (connections TO this host from other roles/external) ---
        # Inbound profile traffic generates permitted connections that match
        # the host's role.  Each candidate connection is checked against
        # firewall policy — denied flows are skipped here because the deny
        # baseline (_generate_firewall_deny_baseline) already generates
        # ASA Deny / REJ records independently.
        from evidenceforge.generation.activity.traffic_profiles import (
            get_role_inbound_connections,
        )

        inbound_conns = get_role_inbound_connections(roles, os_cat)
        if explicit_email_topology:
            inbound_conns = [
                conn for conn in inbound_conns if not self._is_profile_email_connection(conn)
            ]
        if "database" in roles:
            inbound_conns = [
                conn
                for conn in inbound_conns
                if _baseline_database_service_supported(system, conn.get("service"))
            ]
        if inbound_conns:
            # Gate external inbound on segment exposure — internal-only
            # hosts must not receive internet client traffic.
            exposure = self._get_system_exposure(system)
            allows_external = exposure in ("external", "both")
            if not allows_external:
                inbound_conns = [c for c in inbound_conns if c["role"] != "_external"]

            # Pre-compute firewall policy context for per-connection checks
            import ipaddress as _ipa_inbound

            _inbound_segment_cidrs: dict = {}
            _inbound_fw_sensors: list = []
            if self.scenario.environment.network:
                for seg in self.scenario.environment.network.segments:
                    try:
                        _inbound_segment_cidrs[seg.name] = _ipa_inbound.ip_network(
                            seg.cidr, strict=False
                        )
                    except ValueError:
                        continue
                _inbound_fw_sensors = [
                    s for s in self.scenario.environment.network.sensors if s.type == "firewall"
                ]

            # VIP lookup for external inbound: use public VIP as dst_ip so
            # the NAT engine fires and outside sensors see the correct address.
            _inbound_vip: dict[str, str] = {}
            if hasattr(self, "dispatcher") and self.dispatcher.visibility_engine:
                _inbound_vip = self.dispatcher.visibility_engine._real_ip_to_vip

            # Helper to resolve firewall interface names for a given sensor
            def _fw_iface_for(ip: str, fw_sensor) -> str:
                import ipaddress as _ipa_fw

                for seg_name, cidr in _inbound_segment_cidrs.items():
                    try:
                        if _ipa_fw.ip_address(ip) in cidr:
                            return fw_sensor.interfaces.get(seg_name, seg_name)
                    except ValueError:
                        continue
                return fw_sensor.interfaces.get("_default", "outside")

            def _fw_is_on_path(fw_sensor, src_ip: str, dst_ip: str) -> bool:
                """Check if a firewall controls the source/destination path."""
                return self._firewall_controls_connection_path(
                    src_ip, dst_ip, fw_sensor, _inbound_segment_cidrs
                )

            if not inbound_conns:
                pass  # All entries were external and host is internal-only
            else:
                from evidenceforge.events.contexts import FirewallContext as _InboundFwCtx

                inbound_weights = [c.get("weight", 1) for c in inbound_conns]
                if is_business:
                    num_inbound = self._scaled_randint(rng, system, "inbound_network", 4, 15)
                else:
                    num_inbound = self._scaled_randint(rng, system, "inbound_network", 1, 4)
                for _ in range(num_inbound):
                    conn = rng.choices(inbound_conns, weights=inbound_weights, k=1)[0]
                    is_external_src = conn["role"] == "_external"
                    syslog_route = None
                    if conn.get("service") == "syslog" and conn.get("port") == 514:
                        matching_routes = [
                            route
                            for route in self._canonical_syslog_routes().values()
                            if route.receiver.hostname == system.hostname
                        ]
                        if not matching_routes:
                            continue
                        syslog_route = rng.choice(matching_routes)
                        src_ip, hostname = syslog_route.sender.ip, syslog_route.sender.hostname
                    else:
                        src_ip, hostname = self._resolve_role(
                            conn["role"],
                            system.ip,
                            rng,
                            os_cat,
                            inbound=True,
                        )
                    if not src_ip:
                        continue

                    # External clients connect to the public VIP, not the
                    # internal IP. Internal clients use system.ip directly.
                    if is_external_src:
                        vip = _inbound_vip.get(system.ip)
                        if vip:
                            effective_dst_ip = vip
                        elif not _ipa_inbound.ip_address(system.ip).is_private:
                            # System has a public IP directly (cloud/flat routing)
                            effective_dst_ip = system.ip
                        else:
                            # RFC1918 host with no VIP → unreachable from outside
                            continue
                    else:
                        effective_dst_ip = system.ip

                    # Evaluate firewall policy — only on firewalls in the path.
                    # Policy uses system.ip (real IP) — correct for modern ASA.
                    fw_denied = False
                    denying_sensor = None
                    deny_rule = None
                    if _inbound_fw_sensors:
                        for fw_sensor in _inbound_fw_sensors:
                            if not _fw_is_on_path(fw_sensor, src_ip, system.ip):
                                continue
                            action, matched_rule = self._resolve_firewall_policy(
                                src_ip,
                                system.ip,
                                conn["port"],
                                fw_sensor,
                                _inbound_segment_cidrs,
                            )
                            if action == "deny":
                                fw_denied = True
                                denying_sensor = fw_sensor
                                deny_rule = matched_rule
                                break

                    offset = _burst_offset()
                    ts = current_hour + timedelta(seconds=offset)
                    conn_proto = (
                        syslog_route.protocol
                        if syslog_route is not None
                        else conn.get("proto", "tcp")
                    )
                    conn_service = conn.get("service")
                    planned_conn_state = ""
                    planned_payload_bytes = 1 if conn_service is not None else None
                    if fw_denied and denying_sensor is not None:
                        planned_conn_state = "REJ" if denying_sensor.drop_mode == "reject" else "S0"
                        planned_payload_bytes = 0
                    maximum_duration = self._baseline_network_close_bound_seconds(
                        src_ip=src_ip,
                        dst_ip=effective_dst_ip,
                        proto=conn_proto,
                        dst_port=conn["port"],
                        service=conn_service,
                        requested_duration_max=5.0,
                        direct_extension_seconds=(
                            tls_completed_extension_headroom_seconds()
                            if conn_service == "ssl"
                            else 0.0
                        ),
                        current_hour=current_hour,
                        start=ts,
                        conn_state=planned_conn_state,
                        payload_bytes=planned_payload_bytes,
                    )
                    if not self._baseline_pass_admits(
                        current_hour,
                        start=ts,
                        end=ts + timedelta(seconds=maximum_duration),
                    ):
                        continue
                    self.state_manager.set_current_time(ts)

                    # Resolve source system object (None for external IPs)
                    src_sys = None
                    if hasattr(self, "activity_generator"):
                        ip_map = getattr(self.activity_generator, "_ip_to_system", {})
                        src_sys = ip_map.get(src_ip)

                    is_internal_src = src_sys is not None
                    # External clients use the public-facing hostname;
                    # internal clients use the internal FQDN.
                    dst_hostname = None
                    if is_external_src:
                        # Use public hostname if configured, otherwise suppress
                        # REVERSE_DNS to avoid leaking internal FQDNs.
                        if system.public_hostnames:
                            dst_hostname = rng.choice(system.public_hostnames)
                        else:
                            dst_hostname = ""
                    elif is_internal_src and hasattr(self, "world_model"):
                        dst_hostname = self.world_model.fqdn_for_system(system)

                    if fw_denied and denying_sensor:
                        source_interface = _fw_iface_for(src_ip, denying_sensor)
                        access_group = f"{source_interface}_access_in"
                        deny_hash_a, deny_hash_b = firewall_deny_hash_values(
                            denying_sensor.hostname or denying_sensor.name, access_group, deny_rule
                        )
                        # Emit as a deny record from the actual in-path firewall
                        deny_state = "REJ" if denying_sensor.drop_mode == "reject" else "S0"
                        self.activity_generator.generate_connection(
                            src_ip=src_ip,
                            dst_ip=effective_dst_ip,
                            time=ts,
                            dst_port=conn["port"],
                            proto=conn.get("proto", "tcp"),
                            service=conn.get("service"),
                            conn_state=deny_state,
                            firewall=_InboundFwCtx(
                                action="deny",
                                msg_id=106023,
                                connection_id=0,
                                src_interface=source_interface,
                                dst_interface=_fw_iface_for(system.ip, denying_sensor),
                                access_group=access_group,
                                deny_hash_a=deny_hash_a,
                                deny_hash_b=deny_hash_b,
                            ),
                            emit_dns=False,
                        )
                    else:
                        if conn["port"] in _BASELINE_GUARDED_SUCCESS_PORTS and not (
                            _baseline_guarded_success_port_allowed(
                                system,
                                conn["port"],
                                getattr(self, "world_model", None),
                            )
                        ):
                            continue
                        kerberos_audit_username = ""
                        kerberos_audit_service_name = ""
                        if (
                            conn.get("service") == "kerberos"
                            and conn.get("port") == 88
                            and is_internal_src
                            and src_sys is not None
                            and os_cat == "windows"
                        ):
                            dc_hostname = system.hostname
                            machine_principal = f"{src_sys.hostname}$"
                            kerberos_audit_username = machine_principal
                            kerberos_audit_service_name = rng.choices(
                                [
                                    f"host/{dc_hostname}",
                                    f"ldap/{dc_hostname}",
                                    f"cifs/{dc_hostname}",
                                    f"DNS/{dc_hostname}",
                                ],
                                weights=[34, 36, 20, 10],
                                k=1,
                            )[0]
                        if conn.get("service") == "smb" and any(
                            share.system.casefold() == system.hostname.casefold()
                            for share in self.activity_generator._storage_world.shares
                        ):
                            continue

                        orig_bytes, resp_bytes = _profile_connection_payload_bytes(conn, rng)
                        source_pid = -1
                        source_process_image = None
                        if syslog_route is not None:
                            source_pid, source_process_image = self._syslog_forwarder_identity(
                                syslog_route.sender
                            )
                            resp_bytes = 0
                        self.activity_generator.generate_connection(
                            src_ip=src_ip,
                            dst_ip=effective_dst_ip,
                            time=ts,
                            dst_port=conn["port"],
                            proto=conn_proto,
                            service=conn.get("service"),
                            duration=rng.uniform(0.05, 5.0),
                            orig_bytes=orig_bytes,
                            resp_bytes=resp_bytes,
                            conn_state="SF" if conn.get("service") == "smb" else None,
                            source_system=src_sys,
                            emit_dns=is_internal_src and syslog_route is None,
                            hostname=dst_hostname,
                            pid=source_pid,
                            process_image=source_process_image,
                            suppress_source_pid_inference=(
                                syslog_route is not None and source_pid <= 0
                            ),
                            kerberos_audit_username=kerberos_audit_username,
                            kerberos_audit_service_name=kerberos_audit_service_name,
                        )
        # --- Persona traffic (user-level, during active sessions) ---
        # Only real interactive user sessions get persona traffic — skip
        # SYSTEM, LOCAL SERVICE, NETWORK SERVICE, machine accounts, etc.
        host_sessions = self.state_manager.get_sessions_on_system(system.hostname)
        scheduled_persona: list[_PersonaConnectionIntent] = []
        scheduled_pack: list[tuple[User, list[dict[str, Any]], tuple[int, int], bool]] = []
        for session in host_sessions:
            persona = None
            user_obj = None
            for u in self.scenario.environment.users:
                if u.username == session.username:
                    persona = u.persona
                    user_obj = u
                    break
            if persona is None:
                continue  # Not a scenario user — skip service/machine accounts
            # Only interactive sessions generate user-driven persona traffic
            if session.logon_type not in (2, 10, 11):
                continue
            # Remote admin sessions on other machines use _server_admin profile
            # instead of the user's normal persona (no Outlook/Teams on servers).
            use_server_admin_persona = self._use_server_admin_persona(system, session)
            if use_server_admin_persona:
                persona_conns = get_persona_connections("_server_admin", os_cat)
                pack_persona_groups: list[dict[str, Any]] = []
            else:
                persona_conns = get_persona_connections(persona, os_cat)
                pack_persona_groups = get_pack_persona_traffic_groups(persona, os_cat)
            # Database hosts should not inherit generic server-admin package
            # update/dashboard browsing. Keep admin sessions focused on
            # database-adjacent control-plane activity.
            if "database" in self._activity_roles_for_system(system):
                persona_conns = [
                    conn
                    for conn in persona_conns
                    if not (
                        conn.get("role") == "_external" and conn.get("service") in {"http", "ssl"}
                    )
                ]
            if not persona_conns and not pack_persona_groups:
                continue
            p_weights = [c.get("weight", 1) for c in persona_conns]
            # Fewer persona connections than role connections; scaled by intensity
            _pc_lo, _pc_hi = self._resolve_traffic_rate("persona_connections")
            _pc_lo, _pc_hi = self._scaled_count_range(
                system,
                "persona_connections",
                _pc_lo,
                _pc_hi,
                persona=persona,
            )
            persona_business = is_business
            schedule = self._get_user_persona(user_obj)
            if schedule and schedule.uses_shift_traffic_window and schedule.effective_work_hours:
                local = (
                    _local
                    if not schedule.work_timezone
                    else ensure_utc(current_hour).astimezone(ZoneInfo(schedule.work_timezone))
                )
                persona_business = schedule.shift_active_at(local)
            num_persona = rng.randint(_pc_lo, _pc_hi) if persona_business and persona_conns else 0
            # Clamp timestamps to session lifetime within this hour
            session_start_sec = max(0.0, (session.start_time - current_hour).total_seconds())
            session_deadline = _session_activity_deadline(session, current_hour, planned_logoffs)
            session_deadline_sec = min(
                3599.0,
                max(0.0, (session_deadline - current_hour).total_seconds()),
            )
            if session_deadline_sec <= session_start_sec:
                continue

            for _ in range(num_persona):
                conn = rng.choices(persona_conns, weights=p_weights, k=1)[0]
                # Skip SSH/RDP — these require compound session evidence
                # (sshd syslog, 4624 type 10, bash history) that bare
                # connections don't provide. They're handled by dedicated
                # SSH/RDP generation paths instead.
                if conn.get("service") in ("ssh", "rdp"):
                    continue
                dst_ip, hostname = self._resolve_role(
                    conn["role"],
                    system.ip,
                    rng,
                    os_cat=os_cat,
                    dns_tags=conn.get("dns_tags"),
                    src_host=system.hostname,
                    service=conn.get("service", ""),
                    source_system_type=getattr(system, "type", None),
                    source_user=user_obj,
                )
                if not dst_ip:
                    continue

                if conn["port"] in _BASELINE_GUARDED_SUCCESS_PORTS:
                    ip_map = getattr(self.activity_generator, "_ip_to_system", {})
                    target_system = ip_map.get(dst_ip)
                    guarded_target = _baseline_success_target_for_guarded_port(
                        self.scenario.environment.systems,
                        system,
                        target_system,
                        conn["port"],
                        rng,
                        getattr(self, "world_model", None),
                    )
                    if guarded_target is None:
                        continue
                    if guarded_target is not target_system:
                        dst_ip = guarded_target.ip
                        hostname = (
                            self.world_model.fqdn_for_system(guarded_target)
                            if hasattr(self, "world_model")
                            else guarded_target.hostname
                        )

                # Compute timestamp with burst clustering, clamped to session window
                raw_offset = _burst_offset()
                if raw_offset >= session_deadline_sec:
                    continue
                offset = max(session_start_sec, raw_offset)
                ts = current_hour + timedelta(seconds=offset)
                seed = _stable_seed(
                    f"persona-traffic:{system.hostname}:{session.logon_id}:{ts.isoformat()}:{len(scheduled_persona)}"
                )
                scheduled_persona.append(
                    _PersonaConnectionIntent(
                        time=ts,
                        seed=seed,
                        session=session,
                        user=user_obj,
                        connection=dict(conn),
                        destination_ip=dst_ip,
                        hostname=hostname,
                        session_deadline=session_deadline,
                        server_admin=use_server_admin_persona,
                    )
                )

            if pack_persona_groups and user_obj is not None:
                scheduled_pack.append(
                    (user_obj, pack_persona_groups, (_pc_lo, _pc_hi), use_server_admin_persona)
                )

        # Global order within this host/hour prevents a later sampled request from
        # committing a browser root before another session's earlier request.
        for intent in sorted(scheduled_persona, key=lambda item: (item.time, item.seed)):
            ts = intent.time
            rng = random.Random(intent.seed)
            session = intent.session
            user_obj = intent.user
            conn = intent.connection
            dst_ip = intent.destination_ip
            hostname = intent.hostname
            session_deadline = intent.session_deadline
            use_server_admin_persona = intent.server_admin
            svc = conn.get("service", "")
            is_server_source = self._is_server_admin_persona_source(system)
            conn_proto = conn.get("proto", "tcp")
            conn_port = conn["port"]
            is_browser_connection = svc in ("ssl", "http") and hostname and not is_server_source
            maximum_duration, browser_request_close_headroom = (
                self._baseline_persona_connection_close_bounds_seconds(
                    current_hour,
                    start=ts,
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    proto=conn_proto,
                    dst_port=conn_port,
                    service=svc,
                    is_browser_connection=bool(is_browser_connection),
                )
            )
            if not self._baseline_pass_admits(
                current_hour,
                start=ts,
                end=ts + timedelta(seconds=maximum_duration),
            ):
                continue
            if not _session_active_at(session, ts, current_hour, planned_logoffs):
                continue
            paced_ts = self._pace_interactive_startup_activity(
                session=session,
                system=system,
                user=user_obj,
                candidate_time=ts,
                activity_key=f"profile:{conn.get('service', '')}:{hostname or conn['role']}",
                current_hour=current_hour,
                planned_logoffs=planned_logoffs,
            )
            if paced_ts is None:
                continue
            ts = paced_ts
            maximum_duration, browser_request_close_headroom = (
                self._baseline_persona_connection_close_bounds_seconds(
                    current_hour,
                    start=ts,
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    proto=conn_proto,
                    dst_port=conn_port,
                    service=svc,
                    is_browser_connection=bool(is_browser_connection),
                )
            )
            if not self._baseline_pass_admits(
                current_hour,
                start=ts,
                end=ts + timedelta(seconds=maximum_duration),
            ):
                continue
            if not _session_active_at(session, ts, current_hour, planned_logoffs):
                continue
            if not self._package_maintenance_connection_allowed(system, hostname, ts):
                continue

            persona_pid = -1
            # Thread effective persona so _server_admin sessions don't
            # get browser/SaaS processes attributed on servers.
            eff_persona = "_server_admin" if use_server_admin_persona else None
            if user_obj and conn.get("service"):
                persona_pid = self.world_planner.ensure_connection_process(
                    user=user_obj,
                    system=system,
                    session=session,
                    time=ts,
                    service=conn["service"],
                    rng=rng,
                    effective_persona=eff_persona,
                    destination_hostname=hostname,
                    browser_intent=bool(
                        is_browser_connection and is_browser_like_proxy_domain(hostname)
                    ),
                )

            if is_browser_connection and persona_pid > 0 and user_obj is not None:
                ready_ts = self._baseline_browser_ready_time(
                    system=system,
                    user=user_obj,
                    session=session,
                    pid=persona_pid,
                    candidate_time=ts,
                    current_hour=current_hour,
                    planned_logoffs=planned_logoffs,
                )
                if ready_ts is None:
                    continue
                ts = ready_ts
                maximum_duration, browser_request_close_headroom = (
                    self._baseline_persona_connection_close_bounds_seconds(
                        current_hour,
                        start=ts,
                        src_ip=system.ip,
                        dst_ip=dst_ip,
                        proto=conn_proto,
                        dst_port=conn_port,
                        service=svc,
                        is_browser_connection=True,
                    )
                )
                if not self._baseline_pass_admits(
                    current_hour, start=ts, end=ts + timedelta(seconds=maximum_duration)
                ):
                    continue

            self.state_manager.set_current_time(ts)

            # For HTTP/HTTPS: generate browsing session with subresources,
            # referrer chains, and cross-domain CDN fan-out.
            if svc == "smb" and any(
                share.system.casefold()
                == str(
                    getattr(self.activity_generator._ip_to_system.get(dst_ip), "hostname", "")
                ).casefold()
                for share in self.activity_generator._storage_world.shares
            ):
                continue
            if svc in ("ssl", "http") and hostname and not is_server_source:
                self._emit_browsing_session(
                    system=system,
                    user_obj=user_obj,
                    session=session,
                    hostname=hostname,
                    dst_ip=dst_ip,
                    conn=conn,
                    base_ts=ts,
                    persona_pid=persona_pid,
                    os_cat=os_cat,
                    rng=rng,
                    latest_request_time=(
                        min(
                            session_deadline,
                            pass_end - timedelta(seconds=browser_request_close_headroom),
                        )
                        if self._baseline_pass_is_terminal(current_hour)
                        else session_deadline
                    ),
                )
            else:
                self.activity_generator.generate_connection(
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    time=ts,
                    dst_port=conn["port"],
                    proto=conn.get("proto", "tcp"),
                    service=conn.get("service"),
                    duration=rng.uniform(0.1, 10.0),
                    orig_bytes=rng.randint(200, 8000),
                    resp_bytes=rng.randint(500, 80000),
                    emit_dns=conn.get("emit_dns", False),
                    source_system=system,
                    hostname=hostname,
                    pid=persona_pid,
                )

        for user_obj, groups, count_range, use_server_admin_persona in scheduled_pack:
            self._generate_pack_persona_traffic(
                current_hour=current_hour,
                system=system,
                user_obj=user_obj,
                groups=groups,
                os_cat=os_cat,
                count_range=count_range,
                planned_logoffs=planned_logoffs,
                use_server_admin_persona=use_server_admin_persona,
            )

    def _claim_hourly_pack_traffic_groups(
        self,
        *,
        current_hour: datetime,
        system: Any,
        user_obj: Any,
        groups: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Claim each user/host/group schedule once, independent of active session count."""

        hour_key = ensure_utc(current_hour).isoformat()
        state = getattr(self, "_pack_traffic_hour_claims", None)
        if state is None or state[0] != hour_key:
            state = (hour_key, set())
            self._pack_traffic_hour_claims = state
        claims: set[tuple[str, str, str]] = state[1]
        unclaimed: list[dict[str, Any]] = []
        for group in groups:
            claim = (system.hostname, user_obj.username, str(group["id"]))
            if claim in claims:
                continue
            claims.add(claim)
            unclaimed.append(group)
        return unclaimed

    def _generate_pack_persona_traffic(
        self,
        *,
        current_hour: datetime,
        system: Any,
        user_obj: Any,
        groups: list[dict[str, Any]],
        os_cat: str,
        count_range: tuple[int, int],
        planned_logoffs: dict[tuple[str, str], float] | None,
        use_server_admin_persona: bool,
    ) -> None:
        """Generate cadence-aware, exact application/destination pack traffic."""

        from evidenceforge.generation.activity.pack_traffic import (
            cadence_allows_event_time,
            scheduled_pack_event_times,
        )

        pass_end = self._baseline_pass_end(current_hour)

        groups = self._claim_hourly_pack_traffic_groups(
            current_hour=current_hour,
            system=system,
            user_obj=user_obj,
            groups=groups,
        )
        if not groups:
            return
        persona = self._get_user_persona(user_obj)
        zone = (
            ZoneInfo(persona.work_timezone)
            if persona and persona.work_timezone
            else getattr(self, "_scenario_tz", None) or UTC
        )
        default_cadence = None
        if (
            persona
            and persona.uses_shift_traffic_window
            and (parsed := persona.effective_work_hours)
        ):

            def clock_text(hour: float) -> str:
                minutes = round(hour * 60)
                return f"{minutes // 60 % 24:02}:{minutes % 60:02}"

            default_cadence = {
                "days": [
                    day for index, day in enumerate(WEEKDAYS) if persona.allows_shift_day(index)
                ],
                "windows": [
                    {"start": clock_text(parsed["start"]), "end": clock_text(parsed["end"])}
                ],
            }
        schedule_seed = (
            f"pack_traffic:{self.scenario.name}:{system.hostname}:"
            f"{user_obj.username}:{current_hour.isoformat()}"
        )
        allocation_rng = random.Random(_stable_seed(f"{schedule_seed}:allocation"))
        weighted_groups = [
            group
            for group in groups
            if str((group.get("cadence") or {}).get("pattern", "weighted")) == "weighted"
        ]
        allocations: dict[str, int] = {str(group["id"]): 0 for group in weighted_groups}
        if weighted_groups:
            lo, hi = count_range
            weighted_count = allocation_rng.randint(lo, hi)
            group_weights = [
                max(1, sum(int(item.get("weight", 1)) for item in group["outbound"]))
                for group in weighted_groups
            ]
            for selected in allocation_rng.choices(
                weighted_groups,
                weights=group_weights,
                k=weighted_count,
            ):
                allocations[str(selected["id"])] += 1

        scheduled: list[tuple[datetime, dict[str, Any], dict[str, Any]]] = []
        for group in groups:
            group_id = str(group["id"])
            group_rng = random.Random(_stable_seed(f"{schedule_seed}:{group_id}"))
            cadence = group.get("cadence") or default_cadence
            pattern = str((cadence or {}).get("pattern", "weighted"))
            event_times = scheduled_pack_event_times(
                cadence=cadence,
                scenario_start=self.start_time or current_hour,
                current_hour=current_hour,
                zone=zone,
                schedule_key=(
                    f"{self.scenario.name}:{system.hostname}:{user_obj.username}:{group_id}"
                ),
                weighted_count=allocations.get(group_id, 0) if pattern == "weighted" else 0,
                rng=group_rng,
            )
            connections = group["outbound"]
            weights = [int(connection.get("weight", 1)) for connection in connections]
            for event_time in event_times:
                connection = group_rng.choices(connections, weights=weights, k=1)[0]
                scheduled.append((event_time, group, connection))

        # Periodic and burst groups are additive, but remain bounded by the
        # existing persona-traffic workload scale for this host and hour.
        _lo, hi = count_range
        hourly_cap = max(1, hi * 2)
        scheduled.sort(key=lambda item: (item[0], str(item[1]["id"])))
        for event_time, group, conn in scheduled[:hourly_cap]:
            service = conn.get("service", "")
            is_application_connection = bool(conn.get("pack_application"))
            is_server_source = self._is_server_admin_persona_source(system)
            conn_proto = conn.get("proto", "tcp")
            conn_port = conn["port"]
            maximum_duration = (
                90.0
                if is_application_connection and service in ("ssl", "http") and not is_server_source
                else 18.0
                if service == "ssl"
                else 10.0
            )
            if not self._baseline_pass_admits(
                current_hour,
                start=event_time,
                end=event_time + timedelta(seconds=maximum_duration),
            ):
                continue
            active_sessions = [
                candidate
                for candidate in self.state_manager.get_sessions_on_system(system.hostname)
                if candidate.username == user_obj.username
                and candidate.logon_type in (2, 10, 11)
                and _session_active_at(
                    candidate,
                    event_time,
                    current_hour,
                    planned_logoffs,
                )
            ]
            if not active_sessions:
                continue
            session = max(
                active_sessions,
                key=lambda candidate: (
                    ensure_utc(candidate.start_time),
                    str(candidate.logon_id),
                ),
            )
            dst_ip, hostname = self._resolve_role(
                conn["role"],
                system.ip,
                allocation_rng,
                os_cat=os_cat,
                dns_tags=conn.get("dns_tags"),
                src_host=system.hostname,
                service=service,
                source_system_type=getattr(system, "type", None),
                source_user=user_obj,
            )
            if not dst_ip:
                continue
            if conn["port"] in _BASELINE_GUARDED_SUCCESS_PORTS:
                target_system = getattr(self.activity_generator, "_ip_to_system", {}).get(dst_ip)
                guarded_target = _baseline_success_target_for_guarded_port(
                    self.scenario.environment.systems,
                    system,
                    target_system,
                    conn["port"],
                    allocation_rng,
                    getattr(self, "world_model", None),
                )
                if guarded_target is None:
                    continue
                if guarded_target is not target_system:
                    dst_ip = guarded_target.ip
                    hostname = self.world_model.fqdn_for_system(guarded_target)

            is_browser_connection = (
                is_application_connection and service in ("ssl", "http") and not is_server_source
            )
            maximum_duration, browser_request_close_headroom = (
                self._baseline_persona_connection_close_bounds_seconds(
                    current_hour,
                    start=event_time,
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    proto=conn_proto,
                    dst_port=conn_port,
                    service=service,
                    is_browser_connection=is_browser_connection,
                )
            )
            if not self._baseline_pass_admits(
                current_hour,
                start=event_time,
                end=event_time + timedelta(seconds=maximum_duration),
            ):
                continue

            event_time = self._pace_interactive_startup_activity(
                session=session,
                system=system,
                user=user_obj,
                candidate_time=event_time,
                activity_key=f"pack:{group['id']}:{hostname or conn['role']}",
                current_hour=current_hour,
                planned_logoffs=planned_logoffs,
            )
            if event_time is None or not _session_active_at(
                session, event_time, current_hour, planned_logoffs
            ):
                continue
            maximum_duration, browser_request_close_headroom = (
                self._baseline_persona_connection_close_bounds_seconds(
                    current_hour,
                    start=event_time,
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    proto=conn_proto,
                    dst_port=conn_port,
                    service=service,
                    is_browser_connection=is_browser_connection,
                )
            )
            if not self._baseline_pass_admits(
                current_hour,
                start=event_time,
                end=event_time + timedelta(seconds=maximum_duration),
            ):
                continue
            if not cadence_allows_event_time(
                group.get("cadence") or default_cadence,
                event_time,
                zone,
            ):
                # Startup pacing may move an otherwise valid scheduled event.
                # Never emit it after the authored local cadence window closes.
                continue
            if (
                default_cadence
                and not group.get("cadence")
                and not persona.shift_active_at(ensure_utc(event_time).astimezone(zone))
            ):
                continue
            if not self._package_maintenance_connection_allowed(system, hostname, event_time):
                continue

            process_pid = -1
            if is_application_connection:
                effective_persona = "_server_admin" if use_server_admin_persona else None
                process_pid = self.world_planner.ensure_connection_process(
                    user=user_obj,
                    system=system,
                    session=session,
                    time=event_time,
                    service=conn.get("service", ""),
                    rng=allocation_rng,
                    effective_persona=effective_persona,
                    destination_hostname=hostname,
                    application_ids=conn.get("application_ids"),
                )
                if process_pid < 0:
                    # An application binding promises process attribution from its
                    # exact public process graph. Do not let a downstream browser
                    # bundle substitute an unrelated ambient process when the
                    # bound process cannot be made active in this session.
                    continue
            self.state_manager.set_current_time(event_time)
            exact_browser_process = False
            selected_process = None
            if is_application_connection:
                from evidenceforge.generation.activity.application_catalog import (
                    is_browser_application_process,
                )

                selected_process = self.state_manager.get_process(system.hostname, process_pid)
                exact_browser_process = selected_process is not None and (
                    is_browser_application_process(
                        conn.get("application_ids") or [],
                        os_cat,
                        selected_process.image,
                    )
                )
            if (
                is_application_connection
                and service in ("ssl", "http")
                and hostname
                and not is_server_source
                and exact_browser_process
            ):
                user_agent_override: str | None = None
                if selected_process is not None:
                    user_agent_override = self.activity_generator.browser_user_agent_for_process(
                        system,
                        selected_process.pid,
                        hostname=hostname,
                        domain_tags=list(conn.get("dns_tags") or []),
                    )
                else:
                    user_agent_override = ""
                self._emit_browsing_session(
                    system=system,
                    user_obj=user_obj,
                    session=session,
                    hostname=hostname,
                    dst_ip=dst_ip,
                    conn=conn,
                    base_ts=event_time,
                    persona_pid=process_pid,
                    os_cat=os_cat,
                    rng=allocation_rng,
                    latest_request_time=(
                        min(
                            _session_activity_deadline(session, current_hour, planned_logoffs),
                            pass_end - timedelta(seconds=browser_request_close_headroom),
                        )
                        if self._baseline_pass_is_terminal(current_hour)
                        else _session_activity_deadline(session, current_hour, planned_logoffs)
                    ),
                    user_agent_override=user_agent_override,
                )
            else:
                self.activity_generator.generate_connection(
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    time=event_time,
                    dst_port=conn["port"],
                    proto=conn.get("proto", "tcp"),
                    service=conn.get("service"),
                    duration=allocation_rng.uniform(0.1, 10.0),
                    orig_bytes=allocation_rng.randint(200, 8000),
                    resp_bytes=allocation_rng.randint(500, 80000),
                    emit_dns=conn.get("emit_dns", False),
                    source_system=system,
                    hostname=hostname,
                    pid=process_pid,
                    suppress_source_pid_inference=not is_application_connection,
                )

    def _emit_browsing_session(
        self,
        system: Any,
        user_obj: Any,
        session: Any,
        hostname: str,
        dst_ip: str,
        conn: dict,
        base_ts: datetime,
        persona_pid: int,
        os_cat: str,
        rng: Any,
        latest_request_time: datetime | None = None,
        user_agent_override: str | None = None,
    ) -> None:
        """Generate a multi-request browsing session for an HTTP/HTTPS persona connection.

        Replaces the single generate_connection() call with a session model
        that produces a landing page, subresource cascade, navigation, and
        referrer chains.
        """
        from evidenceforge.generation.activity.dns_registry import get_domain_tags
        from evidenceforge.generation.activity.proxy_uri import is_browser_like_proxy_domain

        domain_tags = get_domain_tags(hostname) if hostname else []

        if not is_browser_like_proxy_domain(hostname, domain_tags=domain_tags):
            self.activity_generator.generate_connection(
                src_ip=system.ip,
                dst_ip=dst_ip,
                time=base_ts,
                dst_port=conn.get("port", 443),
                proto=conn.get("proto", "tcp"),
                service=conn.get("service"),
                duration=rng.uniform(0.1, 10.0),
                orig_bytes=rng.randint(200, 8000),
                resp_bytes=rng.randint(500, 80000),
                emit_dns=conn.get("emit_dns", False),
                source_system=system,
                hostname=hostname,
                pid=persona_pid,
            )
            return

        # Resolve browsing intensity: user override > persona > default
        intensity = "normal"
        if user_obj and getattr(user_obj, "browsing_intensity", None):
            intensity = user_obj.browsing_intensity
        elif user_obj and user_obj.persona:
            for p in self.scenario.personas:
                if p.name == user_obj.persona:
                    intensity = getattr(p, "browsing_intensity", "normal")
                    break

        session_ua = ""
        session_ua_is_generated_default = False
        selected_process = self.state_manager.get_process(system.hostname, persona_pid)
        if selected_process is not None:
            session_ua = self.activity_generator.browser_user_agent_for_process(
                system, selected_process.pid, hostname=hostname, domain_tags=list(domain_tags)
            )
        if not session_ua and user_agent_override is not None:
            session_ua = user_agent_override
        if not session_ua:
            session_ua = self._source_sticky_browser_user_agent(
                source_system=system,
                src_ip=system.ip,
                os_cat=os_cat,
                rng=rng,
                hostname=hostname,
                domain_tags=tuple(domain_tags),
            )
            session_ua_is_generated_default = bool(session_ua)

        BrowserSessionActionBundle(
            request=BrowserSessionRequest(
                src_ip=system.ip,
                dst_ip=dst_ip,
                time=base_ts,
                hostname=hostname,
                dst_port=conn.get("port", 443),
                proto=conn.get("proto", "tcp"),
                service=conn.get("service"),
                source_system=system,
                pid=persona_pid,
                domain_tags=tuple(domain_tags),
                source_os=os_cat,
                browsing_intensity=intensity,
                require_browser_like_domain=True,
                latest_request_time=latest_request_time,
                transfer_variant_key=f"{system.ip}:{hostname}:{os_cat}:{base_ts.isoformat()}",
                user_agent=session_ua,
                user_agent_is_generated_default=session_ua_is_generated_default,
                source="baseline_persona_browsing",
            ),
            executor=self.activity_generator,
            rng=rng,
        ).execute()

    def _generate_system_traffic(
        self,
        current_hour: datetime,
        planned_logoffs: dict[tuple[str, str], float] | None = None,
    ) -> None:
        """Generate system-initiated background traffic for all systems.

        Called once per hour. Generates DNS lookups, NTP syncs, SMB browsing,
        and scheduled task activity independently of user activity.

        Uses periodic-with-jitter timing to produce realistic autocorrelation
        in system event intervals.

        Per-host families run in their original order before cross-host passes.
        They share RNG and runtime owners: regrouping hosts by protocol changes
        draws, identities and admission. An authored DHCP lease skips the rest
        of that host's pass, not just renewal. RDP plans every placement before
        execution advances its global lifecycle frontier. Terminal admission
        keeps active lifecycles past the collection cutoff. See the baseline
        contracts in test_baseline_terminal_family_admission.py,
        test_dhcp_timing_runtime.py and test_rdp_baseline_noise.py.
        """
        from evidenceforge.generation.activity import _get_os_category

        rng = _get_rng()
        linux_smb_prepass = self._uses_linux_smb_prepass()
        pass_end = self._baseline_pass_end(current_hour)
        terminal_pass = self._baseline_pass_is_terminal(current_hour)

        # Compute scenario-local time for business-hour gating
        if hasattr(self, "_scenario_tz") and self._scenario_tz:
            local_dt = current_hour.replace(tzinfo=UTC).astimezone(self._scenario_tz)
        else:
            local_dt = current_hour

        dns_ips = self._infra_ips.get("dns", [])
        if isinstance(dns_ips, str):
            dns_ips = [dns_ips]
        ntp_ips = self._infra_ips.get("ntp", ["129.6.15.28"])
        if isinstance(ntp_ips, str):
            ntp_ips = [ntp_ips]
        if not hasattr(self, "_ntp_schedule_state"):
            self._ntp_schedule_state: dict[tuple[str, str, int], dict[str, float | int]] = {}

        # Reuse host-specific selections in the later syslog pass. This local map
        # lasts only for this hourly call and must be populated before host skips.
        # See test_ambient_resolver_messages_use_the_current_hosts_selected_pool.
        dns_ips_by_host: dict[str, list[str]] = {}
        for system in self.scenario.environment.systems:
            services = self._system_service_defaults.get(system.hostname, [])
            os_cat = _get_os_category(system.os)
            sys_pids = self._system_pids.get(system.hostname, {})
            is_rhel_like = any(
                d in system.os.lower() for d in ("centos", "rhel", "red hat", "rocky", "alma")
            )

            def _svc_pid(*keys: str, _pids: dict = sys_pids) -> int:  # noqa: B006
                """Resolve service PID from _system_pids, -1 if absent."""
                for k in keys:
                    if k in _pids:
                        return _pids[k]
                return -1

            hour_start_sec = (current_hour - self._generation_epoch).total_seconds()

            system_dns_ips = activity_dns_resolver_ips(self.activity_generator, system.ip)
            if os_cat == "linux":
                dns_ips_by_host[system.hostname] = system_dns_ips
            self._generate_system_dns_traffic(
                _svc_pid=_svc_pid,
                current_hour=current_hour,
                hour_start_sec=hour_start_sec,
                is_rhel_like=is_rhel_like,
                os_cat=os_cat,
                rng=rng,
                services=services,
                system=system,
                system_dns_ips=system_dns_ips,
            )

            self._generate_system_ntp_traffic(
                _svc_pid=_svc_pid,
                current_hour=current_hour,
                hour_start_sec=hour_start_sec,
                ntp_ips=ntp_ips,
                os_cat=os_cat,
                rng=rng,
                services=services,
                system=system,
            )

            # DHCP lease renewal at T/2 with RFC 2131 jitter
            dhcp_state = getattr(self, "_dhcp_lease_state", {}).get(system.hostname)
            if dhcp_state:
                storyline_dhcp_time = self._storyline_dhcp_lease_time_in_hour(
                    system.hostname,
                    current_hour,
                )
                if storyline_dhcp_time is not None:
                    dhcp_state["next_renewal"] = storyline_dhcp_time.timestamp()
                    continue
                self._generate_system_dhcp_renewal(
                    current_hour=current_hour,
                    dhcp_state=dhcp_state,
                    rng=rng,
                    sys_pids=sys_pids,
                    system=system,
                )

            # Directory-service targets used by the Windows Kerberos/LDAP blocks.
            # Baseline SMB is planned once per hour before this per-host pass so
            # target-side Samba workers are not allocated in source-host order.
            dc_ips = self._infra_ips.get("dc", [])
            if isinstance(dc_ips, str):
                dc_ips = [dc_ips]
            dc_hostnames = self._infra_ips.get("dc_hostnames", [])
            if isinstance(dc_hostnames, str):
                dc_hostnames = [dc_hostnames]
            dc_hostname_by_ip = {
                dc_ip: dc_hostname for dc_ip, dc_hostname in zip(dc_ips, dc_hostnames, strict=False)
            }
            dc_targets = [ip for ip in dc_ips if ip != system.ip]
            if not linux_smb_prepass and "smb-client" in services and os_cat == "windows":
                self._generate_inline_windows_baseline_smb_activity(
                    current_hour=current_hour,
                    system=system,
                    rng=rng,
                    dc_ips=dc_ips,
                )

            self._generate_system_kerberos_traffic(
                _svc_pid=_svc_pid,
                current_hour=current_hour,
                dc_hostname_by_ip=dc_hostname_by_ip,
                dc_hostnames=dc_hostnames,
                dc_targets=dc_targets,
                os_cat=os_cat,
                rng=rng,
                services=services,
                system=system,
            )

            self._generate_system_ldap_traffic(
                _svc_pid=_svc_pid,
                current_hour=current_hour,
                dc_targets=dc_targets,
                os_cat=os_cat,
                rng=rng,
                services=services,
                system=system,
            )

            # Profile-driven traffic: role-based system connections + persona user connections
            # Replaces former HTTPS background + database traffic blocks
            self._generate_profile_traffic(
                current_hour,
                system,
                rng,
                os_cat,
                sys_pids,
                local_dt=local_dt,
                planned_logoffs=planned_logoffs,
            )

            self._generate_system_service_processes(
                current_hour=current_hour,
                os_cat=os_cat,
                rng=rng,
                sys_pids=sys_pids,
                system=system,
                terminal_pass=terminal_pass,
            )

            self._generate_system_registry_activity(
                current_hour=current_hour,
                os_cat=os_cat,
                rng=rng,
                sys_pids=sys_pids,
                system=system,
            )

            self._generate_system_scheduled_activity(
                current_hour=current_hour,
                os_cat=os_cat,
                rng=rng,
                sys_pids=sys_pids,
                system=system,
                terminal_pass=terminal_pass,
            )

            self._generate_system_delegation_activity(
                current_hour=current_hour,
                os_cat=os_cat,
                pass_end=pass_end,
                sys_pids=sys_pids,
                system=system,
                terminal_pass=terminal_pass,
            )

            self._generate_system_group_policy_activity(
                current_hour=current_hour,
                hour_start_sec=hour_start_sec,
                os_cat=os_cat,
                sys_pids=sys_pids,
                system=system,
                terminal_pass=terminal_pass,
            )

            self._generate_system_remote_thread_activity(
                current_hour=current_hour,
                os_cat=os_cat,
                rng=rng,
                sys_pids=sys_pids,
                system=system,
            )

            self._generate_system_process_access_activity(
                current_hour=current_hour,
                os_cat=os_cat,
                rng=rng,
                sys_pids=sys_pids,
                system=system,
            )

            self._generate_system_module_activity(
                current_hour=current_hour,
                os_cat=os_cat,
                rng=rng,
                system=system,
            )

            self._generate_system_linux_shell_activity(
                current_hour=current_hour,
                os_cat=os_cat,
                rng=rng,
                system=system,
                terminal_pass=terminal_pass,
            )

        # Placement must finish before execution advances the global RDP frontier.
        rdp_requests = self._plan_system_rdp_requests(
            current_hour=current_hour,
            rng=rng,
        )

        self._execute_baseline_rdp_requests(rdp_requests, rng)

        # RSAT: admin workstation → DC management sessions (mmc.exe + LDAP/RPC)
        self._generate_rsat_sessions(current_hour, rng, local_dt)

        self._generate_system_service_logons(
            current_hour=current_hour,
            rng=rng,
        )

        # Machine account ($) authentication to DCs
        dc_ips = self._infra_ips.get("dc", [])
        dc_hostnames = self._infra_ips.get("dc_hostnames", [])
        if isinstance(dc_ips, str):
            dc_ips = [dc_ips]
        self._generate_system_machine_authentication(
            current_hour=current_hour,
            dc_hostnames=dc_hostnames,
            dc_ips=dc_ips,
            pass_end=pass_end,
            rng=rng,
            terminal_pass=terminal_pass,
        )

        self._generate_system_dc_authentication(
            current_hour=current_hour,
            dc_hostnames=dc_hostnames,
            dc_ips=dc_ips,
            rng=rng,
        )

        if self.scenario.environment.systems:
            self._generate_system_linux_syslog(
                current_hour=current_hour,
                pass_end=pass_end,
                rng=rng,
                dns_ips_by_host=dns_ips_by_host,
                terminal_pass=terminal_pass,
            )

        # ICMP ping between systems on same subnet
        systems = self.scenario.environment.systems
        self._generate_system_icmp_traffic(
            current_hour=current_hour,
            rng=rng,
            systems=systems,
        )

        self._generate_system_ids_noise(
            current_hour=current_hour,
            rng=rng,
            systems=systems,
        )

        # Web access logs
        for sys_obj in systems:
            self._emit_web_server_access(sys_obj, systems, rng, current_hour)

    def _plan_system_rdp_requests(
        self,
        *,
        current_hour: datetime,
        rng: random.Random,
    ) -> tuple[_BaselineRdpIntent, ...]:
        """Freeze all RDP placements before execution advances lifecycle state."""
        from evidenceforge.generation.activity import _get_os_category

        # RDP: IT admin connections to Windows servers/DCs. Plan every target
        # first because the exact lifecycle journal owns one global frontier.
        # Bootstrap consumes the shared deterministic RNG, so completing all
        # placement draws first also prevents one target's execution texture
        # from feeding back into later targets' request times.
        rdp_requests: list[_BaselineRdpIntent] = []
        committed_rdp_frontier = self.activity_generator._rdp_session_lifecycle_frontier()
        authored_rdp_lower_bound = self._authored_rdp_transport_lower_bound(current_hour)
        for system in self.scenario.environment.systems:
            os_cat_rdp = _get_os_category(system.os)
            sys_type_rdp = (system.type or "workstation").lower()
            if os_cat_rdp != "windows" or sys_type_rdp not in ("server", "domain_controller"):
                continue

            # 1-3 RDP admin sessions per hour to servers, shaped by host role/profile.
            rdp_multiplier = self._activity_multiplier(system, "windows_remote_admin")
            if rng.random() > min(0.95, 0.60 * rdp_multiplier):
                continue

            if not any(
                s.ip != system.ip and _get_os_category(s.os) == "windows"
                for s in self.scenario.environment.systems
            ):
                continue

            num_rdp = self._baseline_rdp_hourly_count(rng, system)
            roster = self._get_server_ssh_users(system)
            if not roster:
                continue

            for _ in range(num_rdp):
                offset = rng.uniform(0, 3599)
                ts = current_hour + timedelta(seconds=offset)
                if not self._baseline_pass_admits(current_hour, start=ts):
                    continue
                rdp_user = rng.choice(roster)
                source_system = (
                    self.world_model.pick_remote_source_system(rdp_user, system, rng)
                    if hasattr(self, "world_model")
                    else None
                )
                if source_system is not None and _get_os_category(source_system.os) != "windows":
                    continue
                if source_system is None:
                    continue
                prepared_bootstrap = self.world_planner._prepare_rdp_session_bootstrap(
                    user=rdp_user,
                    target_system=system,
                    time=ts,
                    rng=rng,
                    source_system=source_system,
                )
                # Optional baseline RDP is consumed before later system and
                # authored activity can invalidate its frozen source-session
                # snapshot. The authored fence limits scheduling distortion;
                # the live authored frontier shift remains the safety proof.
                if not self._baseline_rdp_anchor_is_admissible(
                    prepared_bootstrap,
                    current_hour=current_hour,
                    committed_frontier=committed_rdp_frontier,
                    authored_lower_bound=authored_rdp_lower_bound,
                ):
                    continue
                rdp_requests.append(
                    _BaselineRdpIntent(
                        time=ts,
                        target_system=system,
                        user=rdp_user,
                        source_system=source_system,
                        prepared_bootstrap=prepared_bootstrap,
                        session_end_plan=None,
                    )
                )
        return tuple(rdp_requests)

    def _generate_system_service_logons(
        self,
        *,
        current_hour: datetime,
        rng: random.Random,
    ) -> None:
        """Run the service logons cross-host pass in host order."""
        from evidenceforge.generation.activity import _get_os_category

        # Service logons (LogonType 5) and ANONYMOUS LOGONs on Windows systems
        for system in self.scenario.environment.systems:
            os_cat_svc = _get_os_category(system.os)
            if os_cat_svc != "windows":
                continue

            sys_type_svc = (system.type or "workstation").lower()
            if sys_type_svc != "workstation":
                num_svc = self._scaled_randint(rng, system, "windows_service_logon", 2, 5)
            else:
                num_svc = self._scaled_randint(rng, system, "windows_service_logon", 1, 2)
            for _ in range(num_svc):
                offset = rng.uniform(0, 3599)
                ts = current_hour + timedelta(seconds=offset)
                if not self._baseline_pass_admits(current_hour, start=ts):
                    continue
                svc_accounts = ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"]
                svc_user = rng.choice(svc_accounts)
                self.activity_generator.generate_service_logon(
                    system=system,
                    time=ts,
                    service_account=svc_user,
                )

            world_host = self.world_model.hosts.get(system.hostname)
            offsets = _anonymous_smb_event_offsets(
                current_hour=current_hour,
                generation_seed=getattr(self, "generation_seed", 0),
                hostname=system.hostname,
                supports_smb=(
                    world_host is not None and world_host.supports(HostCapability.SMB_SERVER)
                ),
            )
            for offset in offsets:
                ts = current_hour + timedelta(seconds=offset)
                if not self._baseline_pass_admits(
                    current_hour,
                    start=ts,
                    end=ts + timedelta(seconds=30),
                ):
                    continue
                self.state_manager.set_current_time(ts)
                self.activity_generator.generate_anonymous_logon(
                    system=system,
                    time=ts,
                )

    def _generate_system_machine_authentication(
        self,
        *,
        current_hour: datetime,
        dc_hostnames: list[str] | str,
        dc_ips: list[str],
        pass_end: datetime,
        rng: random.Random,
        terminal_pass: bool,
    ) -> None:
        """Run the machine authentication cross-host pass in host order."""
        from evidenceforge.generation.activity import _get_os_category

        if dc_ips and dc_hostnames:
            for system in self.scenario.environment.systems:
                os_cat = _get_os_category(system.os)
                if os_cat != "windows" or system.ip in dc_ips:
                    continue

                num_auth = self._scaled_randint(rng, system, "windows_machine_auth", 2, 6)
                base_interval = 3600 / (num_auth + 1)
                for i in range(num_auth):
                    offset = base_interval * (i + 1) + rng.gauss(0, base_interval * 0.1)
                    offset = max(0, min(3599, offset))
                    ts = current_hour + timedelta(seconds=offset)
                    dc_idx = rng.randint(0, len(dc_ips) - 1)
                    if not self._baseline_machine_account_admits(
                        current_hour,
                        start=ts,
                        src_ip=system.ip,
                        dst_ip=dc_ips[dc_idx],
                    ):
                        continue
                    self.state_manager.set_current_time(ts)
                    self.activity_generator.generate_machine_account_logon(
                        hostname=system.hostname,
                        machine_username=f"{system.hostname}$",
                        dc_hostname=dc_hostnames[dc_idx],
                        source_ip=system.ip,
                        dc_ip=dc_ips[dc_idx],
                        time=ts,
                        exclusive_end=pass_end if terminal_pass else None,
                    )

    def _generate_system_dc_authentication(
        self,
        *,
        current_hour: datetime,
        dc_hostnames: list[str] | str,
        dc_ips: list[str],
        rng: random.Random,
    ) -> None:
        """Run the dc authentication cross-host pass in host order."""
        from evidenceforge.generation.activity import _get_os_category

        # DC-side Kerberos event generation
        if dc_ips and dc_hostnames:
            windows_clients = [
                s
                for s in self.scenario.environment.systems
                if _get_os_category(s.os) == "windows" and s.ip not in dc_ips
            ]
            for _dc_idx, dc_hostname in enumerate(dc_hostnames):
                dc_system = next(
                    (s for s in self.scenario.environment.systems if s.hostname == dc_hostname),
                    None,
                )
                for client in windows_clients:
                    dc_kerberos_multiplier = self._activity_multiplier(dc_system, "dc_kerberos")
                    cycle_lo, cycle_hi = _dc_kerberos_cycle_range(dc_kerberos_multiplier)
                    num_cycles = rng.randint(cycle_lo, cycle_hi)
                    base_interval = 3600 / (num_cycles + 1)
                    krb_pid = self._system_pids.get(client.hostname, {}).get("lsass", -1)
                    for i in range(num_cycles):
                        offset = base_interval * (i + 1) + rng.gauss(0, base_interval * 0.15)
                        offset = max(0, min(3599, offset))
                        ts = current_hour + timedelta(seconds=offset)
                        if not self._baseline_pass_admits(
                            current_hour,
                            start=ts,
                            end=ts + timedelta(seconds=0.04),
                        ):
                            continue
                        close_bound = self._baseline_network_close_bound_seconds(
                            src_ip=client.ip,
                            dst_ip=dc_ips[_dc_idx],
                            proto="tcp",
                            dst_port=88,
                            service="kerberos",
                            requested_duration_max=0.04,
                            current_hour=current_hour,
                            start=ts,
                            conn_state="",
                            payload_bytes=1,
                        )
                        if not self._baseline_pass_admits(
                            current_hour,
                            start=ts,
                            end=ts + timedelta(seconds=close_bound),
                        ):
                            continue
                        self.state_manager.set_current_time(ts)

                        username = f"{client.hostname}$"
                        if self.activity_generator._should_emit_visible_kerberos_tgt(
                            username, client.ip, dc_hostname, ts, rng
                        ):
                            self.activity_generator.generate_connection(
                                src_ip=client.ip,
                                dst_ip=dc_ips[_dc_idx],
                                time=ts,
                                dst_port=88,
                                proto="tcp",
                                service="kerberos",
                                duration=rng.uniform(0.001, 0.04),
                                orig_bytes=rng.randint(180, 900),
                                resp_bytes=rng.randint(80, 1500),
                                source_system=client,
                                pid=krb_pid,
                                emit_dns=False,
                                kerberos_audit_mode="tgt",
                                kerberos_audit_username=username,
                            )
                        if rng.random() < 0.22:
                            num_tgs = 0
                        else:
                            tgs_lo, tgs_hi = _dc_kerberos_tgs_range(dc_kerberos_multiplier)
                            num_tgs = rng.randint(tgs_lo, tgs_hi)
                        member_servers = [
                            s.hostname
                            for s in self.scenario.environment.systems
                            if _get_os_category(s.os) == "windows"
                            and s.ip not in dc_ips
                            and _is_kerberos_member_server(s)
                        ]
                        elapsed_ms = 0
                        for tgs_i in range(num_tgs):
                            elapsed_ms += _machine_account_tgs_gap_ms(rng, first=tgs_i == 0)
                            ts2 = ts + timedelta(milliseconds=elapsed_ms)
                            if not self._baseline_pass_admits(
                                current_hour,
                                start=ts2,
                                end=ts2 + timedelta(seconds=0.05),
                            ):
                                continue
                            close_bound = self._baseline_network_close_bound_seconds(
                                src_ip=client.ip,
                                dst_ip=dc_ips[_dc_idx],
                                proto="tcp",
                                dst_port=88,
                                service="kerberos",
                                requested_duration_max=0.05,
                                current_hour=current_hour,
                                start=ts2,
                                conn_state="",
                                payload_bytes=1,
                            )
                            if not self._baseline_pass_admits(
                                current_hour,
                                start=ts2,
                                end=ts2 + timedelta(seconds=close_bound),
                            ):
                                continue
                            target, target_is_dc = _pick_dc_kerberos_target(
                                rng,
                                member_servers,
                                dc_hostname,
                            )
                            svc = _pick_dc_kerberos_service(rng, target_is_dc=target_is_dc)
                            self.activity_generator.generate_connection(
                                src_ip=client.ip,
                                dst_ip=dc_ips[_dc_idx],
                                time=ts2,
                                dst_port=88,
                                proto="tcp",
                                service="kerberos",
                                duration=rng.uniform(0.001, 0.05),
                                orig_bytes=rng.randint(180, 1100),
                                resp_bytes=rng.randint(80, 2200),
                                source_system=client,
                                pid=krb_pid,
                                emit_dns=False,
                                kerberos_audit_mode="tgs",
                                kerberos_audit_username=username,
                                kerberos_audit_service_name=f"{svc}/{target}",
                            )
                        if rng.random() < 0.10:
                            ntlm_offset = _machine_account_ntlm_offset_seconds(offset, rng)
                            ntlm_time = current_hour + timedelta(seconds=ntlm_offset)
                            if self._baseline_pass_admits(current_hour, start=ntlm_time):
                                self.activity_generator.generate_ntlm_validation(
                                    username=username,
                                    workstation=client.hostname,
                                    dc_hostname=dc_hostname,
                                    time=ntlm_time,
                                )

        # TGT Renewal
        if not hasattr(self, "_last_tgt_time"):
            self._last_tgt_time: dict[str, datetime] = {}
        if dc_ips and dc_hostnames:
            renewal_interval = timedelta(hours=rng.uniform(8.0, 12.0))
            for client in windows_clients:
                username = f"{client.hostname}$"
                last_tgt = self._last_tgt_time.get(username)
                if last_tgt and (current_hour - last_tgt) >= renewal_interval:
                    offset = rng.uniform(0, 3599)
                    ts = current_hour + timedelta(seconds=offset)
                    if not self._baseline_pass_admits(current_hour, start=ts):
                        continue
                    self.state_manager.set_current_time(ts)
                    dc_idx = rng.randint(0, len(dc_hostnames) - 1)
                    self.activity_generator.generate_kerberos_tgt_renewal(
                        username=username,
                        source_ip=client.ip,
                        dc_hostname=dc_hostnames[dc_idx],
                        time=ts,
                    )
                    self._last_tgt_time[username] = ts
                elif last_tgt is None:
                    self._last_tgt_time[username] = current_hour

    def _generate_system_linux_syslog(
        self,
        *,
        current_hour: datetime,
        pass_end: datetime,
        rng: random.Random,
        dns_ips_by_host: Mapping[str, list[str]],
        terminal_pass: bool,
    ) -> None:
        """Run the linux syslog cross-host pass in host order."""
        from evidenceforge.generation.activity import _get_os_category

        # Linux syslog diversity
        for system in self.scenario.environment.systems:
            os_cat = _get_os_category(system.os)
            if os_cat != "linux":
                continue

            sys_pids = self._system_pids.get(system.hostname, {})
            sys_type = (system.type or "workstation").lower()
            is_dmz = "dmz" in system.hostname.lower() or "web" in system.hostname.lower()
            is_rhel_like = any(
                d in system.os.lower() for d in ("centos", "rhel", "red hat", "rocky", "alma")
            )
            has_web_role = (
                any(r in (system.roles or []) for r in ("web_server", "forward_proxy"))
                or "web" in system.hostname.lower()
            )
            has_ntp_client = "ntp-client" in self._system_service_defaults.get(system.hostname, [])
            if is_dmz:
                num_events = self._scaled_randint(rng, system, "linux_syslog", 100, 300)
            else:
                num_events = self._scaled_randint(rng, system, "linux_syslog", 50, 120)

            scenario_start = self.scenario.time_window.start
            boot_uptime = self._kernel_boot_uptimes.get(system.hostname, 500000.0)
            primary_interface = linux_primary_interface(system)
            ambient_logind_budget = _linux_ambient_logind_session_budget(sys_type, rng)

            # Generate scheduled tasks (cron/systemd timers) at real frequencies
            self._generate_scheduled_tasks(
                current_hour, system, rng, sys_pids, is_rhel_like, has_web_role
            )
            self._emit_journald_housekeeping(system, current_hour, rng, sys_pids)
            if not is_rhel_like and current_hour == self.start_time:
                anacron_offset = 60 + (_stable_seed(f"anacron_lifecycle:{system.hostname}") % 1800)
                self._emit_anacron_lifecycle(
                    system,
                    current_hour + timedelta(seconds=anacron_offset),
                    rng,
                    sys_pids,
                )

            # Use Hawkes process for bursty syslog timing instead of uniform spread
            from evidenceforge.utils.timing import hawkes_timestamps

            _syslog_mu = max(0.001, num_events / 3600.0 * 0.7)
            _syslog_offsets, _ = hawkes_timestamps(
                num_events=num_events,
                duration=3600.0,
                mu=_syslog_mu,
                alpha=0.3,
                beta=0.8,
                rng=rng,
            )
            for offset in _syslog_offsets:
                ts = current_hour + timedelta(seconds=offset)
                if not self._baseline_pass_admits(current_hour, start=ts):
                    continue
                kernel_uptime = _kernel_uptime_stamp(boot_uptime, scenario_start, ts)

                source_roll = rng.random()
                if source_roll < 0.25:
                    if is_dmz and rng.random() < 0.85:
                        if not self._baseline_pass_admits(
                            current_hour,
                            start=ts,
                            end=ts + timedelta(seconds=6.0),
                        ):
                            continue
                        inbound_dst_ip = system.ip
                        if hasattr(self, "dispatcher") and self.dispatcher.visibility_engine:
                            public_target = (
                                self.dispatcher.visibility_engine.get_public_inbound_address(
                                    system.ip
                                )
                            )
                            if public_target is None:
                                continue
                            inbound_dst_ip = public_target
                        src_ip = rng.choices(
                            self._external_scanner_ips,
                            weights=self._external_scanner_weights,
                            k=1,
                        )[0]
                        close_bound = self._baseline_network_close_bound_seconds(
                            src_ip=src_ip,
                            dst_ip=inbound_dst_ip,
                            proto="tcp",
                            dst_port=0,
                            service=None,
                            requested_duration_max=6.0,
                            current_hour=current_hour,
                            start=ts,
                            conn_state="S0",
                            payload_bytes=0,
                        )
                        if not self._baseline_pass_admits(
                            current_hour,
                            start=ts,
                            end=ts + timedelta(seconds=close_bound),
                        ):
                            continue
                        spt = rng.randint(1024, 65535)
                        dpt = external_scanner_port_for_source(src_ip, rng)
                        packet_len = _ufw_block_syn_packet_len(src_ip)
                        ttl = _ufw_block_ttl(src_ip)
                        msg = (
                            f"[{kernel_uptime}] [UFW BLOCK] "
                            f"IN={primary_interface} OUT= SRC={src_ip} DST={system.ip} "
                            f"LEN={packet_len} TOS=0x00 PREC=0x00 TTL={ttl} "
                            f"ID={rng.randint(1, 65535)} PROTO=TCP SPT={spt} DPT={dpt} "
                            f"WINDOW={rng.choice([1024, 14600, 65535])} RES=0x00 SYN URGP=0"
                        )
                        # UFW block: connection (→ Zeek conn S0) + syslog (→ kernel UFW)
                        # Both on the same OccurrenceBuilder for cross-source correlation

                        self.activity_generator.generate_connection(
                            src_ip=src_ip,
                            dst_ip=inbound_dst_ip,
                            time=ts,
                            dst_port=dpt,
                            proto="tcp",
                            conn_state="S0",
                            src_port=spt,
                            packet_overhead_bytes=packet_len,
                        )
                        # Paired syslog via canonical dispatch
                        self.activity_generator.generate_syslog_event(
                            system=system,
                            time=ts,
                            app_name="kernel",
                            message=msg,
                            pid=None,
                            facility=0,
                            severity=5,
                        )
                    else:
                        # AppArmor audit: only on hosts running MySQL (DB role)
                        has_db = "db" in system.hostname.lower() or "database" in (
                            system.roles or []
                        )
                        if has_db and not is_rhel_like:
                            self._audit_serials[system.hostname] = self._audit_serials.get(
                                system.hostname, 1000
                            ) + rng.randint(1, 5)
                            audit_serial = self._audit_serials[system.hostname]
                            msg = (
                                f"[{kernel_uptime}] audit: type=1400 "
                                f"audit({int(ts.timestamp())}.{ts.microsecond // 1000:03d}:{audit_serial}): "
                                f'apparmor="ALLOWED" operation="open" profile="usr.sbin.mysqld"'
                            )
                            self.activity_generator.generate_syslog_event(
                                system=system,
                                time=ts,
                                app_name="kernel",
                                message=msg,
                                pid=None,
                                facility=0,
                                severity=5,
                            )
                elif source_roll < 0.32:
                    if ambient_logind_budget <= 0:
                        continue
                    ambient_logind_budget -= 1
                    self._emit_linux_ambient_logind_session(
                        system=system,
                        time=ts,
                        current_hour=current_hour,
                        rng=rng,
                        system_type=sys_type,
                        sys_pids=sys_pids,
                    )
                elif source_roll < 0.35:
                    if is_rhel_like:
                        continue  # RHEL doesn't have snapd
                    self.activity_generator.generate_syslog_event(
                        system=system,
                        time=ts,
                        app_name="snapd",
                        message=self._linux_snapd_message(system.hostname, rng),
                        pid=sys_pids.get("snapd", rng.randint(500, 2000)),
                    )
                elif source_roll < 0.45:
                    if not has_ntp_client:
                        continue
                    if is_rhel_like:
                        continue  # RHEL uses chronyd, not systemd-timesyncd
                    # Use the same deterministic NTP source as network-level NTP
                    ntp_candidates = [
                        ip
                        for ip in self._infra_ips.get("ntp", ["91.189.89.198"])
                        if ip != system.ip
                    ]
                    if not ntp_candidates:
                        continue  # This host IS the NTP server; skip timesyncd messages
                    ntp_ip = ntp_candidates[
                        _stable_seed(f"ntp_src_{system.hostname}") % len(ntp_candidates)
                    ]
                    if not hasattr(self, "_timesyncd_first_seen"):
                        self._timesyncd_first_seen = set()
                    if not hasattr(self, "_timesyncd_last_state"):
                        self._timesyncd_last_state = {}
                    previous_timesync_state = self._timesyncd_last_state.get(system.hostname)
                    if previous_timesync_state is not None and ts - previous_timesync_state[
                        1
                    ] < timedelta(minutes=5):
                        continue
                    if system.hostname not in self._timesyncd_first_seen:
                        msg = f"Synchronized to time server for the first time {ntp_ip}:123."
                        timesync_state = "sync"
                        self._timesyncd_first_seen.add(system.hostname)
                    else:
                        step = f"{-1 if rng.random() < 0.5 else 1}.{rng.randint(1, 999999):06d}"
                        candidates = [
                            (
                                "config",
                                f"Network configuration changed, trying to establish synchronization with {ntp_ip}:123.",
                                8,
                            ),
                            ("sync", f"System clock synchronized to {ntp_ip}:123.", 45),
                            ("step", f"Time has been changed by {step} seconds.", 8),
                            ("timeout", f"Timed out waiting for reply from {ntp_ip}:123.", 4),
                            ("selected", f"Selected time server {ntp_ip}:123.", 35),
                        ]
                        weighted: list[tuple[str, str, float]] = []
                        for candidate_state, candidate_msg, weight in candidates:
                            adjusted_weight = float(weight)
                            if previous_timesync_state is not None:
                                previous_state, previous_time = previous_timesync_state
                                recent = ts - previous_time
                                if recent < timedelta(minutes=10):
                                    if (
                                        previous_state in {"sync", "step"}
                                        and candidate_state == "timeout"
                                    ):
                                        adjusted_weight = 0.0
                                    elif previous_state == "timeout" and candidate_state in {
                                        "sync",
                                        "step",
                                    }:
                                        adjusted_weight = 0.0
                                if (
                                    recent < timedelta(minutes=2)
                                    and candidate_state == previous_state
                                ):
                                    adjusted_weight *= 0.15
                            weighted.append((candidate_state, candidate_msg, adjusted_weight))
                        if not any(weight for _state, _msg, weight in weighted):
                            weighted = [
                                ("selected", f"Selected time server {ntp_ip}:123.", 1.0),
                            ]
                        selected_idx = rng.choices(
                            range(len(weighted)),
                            weights=[weight for _state, _msg, weight in weighted],
                            k=1,
                        )[0]
                        timesync_state, msg, _weight = weighted[selected_idx]
                    self._timesyncd_last_state[system.hostname] = (timesync_state, ts)
                    self.activity_generator.generate_syslog_event(
                        system=system,
                        time=ts,
                        app_name="systemd-timesyncd",
                        message=msg,
                        pid=sys_pids.get("timesyncd", rng.randint(400, 800)),
                    )
                else:
                    # Additional diverse syslog programs — loaded from YAML with
                    # role/distro tags for data-driven filtering.
                    from evidenceforge.generation.activity.extra_syslog import (
                        filter_syslog_message_entries,
                        get_positive_syslog_weight,
                        load_extra_syslog_messages,
                        networkmanager_message_timestamp,
                        render_extra_syslog_message,
                    )

                    _all_programs = load_extra_syslog_messages()
                    filtered = filter_syslog_message_entries(
                        _all_programs,
                        is_rhel_like,
                        system.roles,
                        sys_type,
                    )
                    weighted_entries = [
                        (candidate, weight)
                        for candidate in filtered
                        if (weight := get_positive_syslog_weight(candidate)) is not None
                    ]
                    if not weighted_entries:
                        continue
                    entry = rng.choices(
                        [candidate for candidate, _weight in weighted_entries],
                        weights=[weight for _candidate, weight in weighted_entries],
                        k=1,
                    )[0]
                    app = entry["app"]
                    limit = _extra_syslog_effective_limit(system, entry, self.start_time)
                    limit_key = ""
                    if limit > 0:
                        if not hasattr(self, "_extra_syslog_entry_counts"):
                            self._extra_syslog_entry_counts = {}
                        limit_key = _extra_syslog_limit_key(system.hostname, entry)
                        if self._extra_syslog_entry_counts.get(limit_key, 0) >= limit:
                            continue
                    elif entry.get("max_per_host_window"):
                        continue
                    arrivals = (
                        _extra_syslog_arrival_offsets(
                            system,
                            entry,
                            self.start_time,
                            self.end_time,
                            self.activity_generator.timing_runtime.sampler,
                        )
                        if entry.get("window_occurrence_probability") is not None
                        else None
                    )
                    if arrivals is not None:
                        admitted = self._extra_syslog_entry_counts.get(limit_key, 0)
                        offset = (ensure_utc(ts) - ensure_utc(self.start_time)).total_seconds()
                        if admitted >= len(arrivals) or offset < arrivals[admitted]:
                            continue
                    # Format placeholders vary by daemon
                    if app == "dhclient":
                        # DHCP syslog must be tied to the canonical lease
                        # transaction; generic noise can contradict Zeek DHCP.
                        continue
                    elif app == "NetworkManager":
                        # NetworkManager logs an epoch-style timestamp in [brackets].
                        msg = render_extra_syslog_message(
                            entry,
                            rng,
                            positional_value=networkmanager_message_timestamp(ts),
                            system_services=system.services,
                            values={"interface": primary_interface},
                        )
                    elif app == "systemd-resolved":
                        msg = self._render_systemd_resolved_message(
                            entry,
                            system.hostname,
                            dns_ips_by_host[system.hostname],
                            rng,
                            timestamp=ts,
                        )
                        if msg is None:
                            continue
                    elif app == "irqbalance":
                        msg = render_extra_syslog_message(
                            entry,
                            rng,
                            positional_value=0,
                            system_services=system.services,
                            values=self._linux_background_host_profile(entry, system.hostname),
                        )
                    elif app == "anacron":
                        self._emit_anacron_lifecycle(system, ts, rng, sys_pids)
                        continue
                    elif app == "polkitd":
                        msg = self._render_polkit_syslog_message(
                            entry,
                            rng,
                            system=system,
                            timestamp=ts,
                            sys_pids=sys_pids,
                        )
                    elif app == "rsyslogd":
                        route = self._canonical_syslog_routes().get(system.hostname)
                        if route is None:
                            continue
                        if not self._emit_rsyslog_health_transport(
                            current_hour=current_hour,
                            sender=system,
                            time=ts,
                            route=route,
                        ):
                            continue
                        msg = self._render_rsyslog_health_message(
                            entry,
                            system.hostname,
                            rng,
                            route,
                        )
                    elif app == "sudo":
                        values = {"interface": primary_interface}
                        sudo_command = self._choose_extra_syslog_sudo_command(entry, rng, system)
                        if sudo_command is not None:
                            values["sudo_command"] = sudo_command
                        msg = render_extra_syslog_message(
                            entry,
                            rng,
                            positional_value=rng.randint(100000, 999999),
                            system_services=system.services,
                            values=values,
                        )
                        configured_user = msg.split(" : ", 1)[0].strip()
                        eligible_user = self._linux_baseline_sudo_user(system, ts)
                        if configured_user and eligible_user != configured_user:
                            msg = msg.replace(configured_user, eligible_user, 1)
                    elif app == "dbus-daemon":
                        msg = render_extra_syslog_message(
                            entry,
                            rng,
                            positional_value=self._next_dbus_bus_id(system.hostname, rng),
                            system_services=system.services,
                        )
                    else:
                        msg = render_extra_syslog_message(
                            entry,
                            rng,
                            positional_value=rng.randint(100000, 999999),
                            system_services=system.services,
                            values={"interface": primary_interface},
                        )
                    # Map syslog app names to sys_pids keys for persistent daemons.
                    # Only map to sys_pids entries that are the SAME daemon.
                    _APP_TO_PID_KEY = {
                        "NetworkManager": "networkmanager",
                        "dbus-daemon": "dbus",
                        "rsyslogd": "rsyslogd",
                        "systemd-logind": "logind",
                        "systemd-resolved": "systemd_resolved",
                        "cron": "cron",
                        "snapd": "snapd",
                    }
                    sudo_has_session = (
                        app == "sudo" and "COMMAND=" in msg and "command not allowed" not in msg
                    )
                    # Transient processes (forked per invocation) get random PIDs;
                    # persistent daemons get stable PIDs.
                    _TRANSIENT_APPS = {"sudo", "cron"}
                    if sudo_has_session:
                        # The sudo bundle creates and owns its canonical PID lifecycle.
                        pid = 0
                    elif app in _TRANSIENT_APPS:
                        pid = self.state_manager.allocate_transient_linux_pid(
                            system.hostname,
                            ts,
                            os_category=_get_os_category(system.os),
                        )
                    else:
                        pid_key = _APP_TO_PID_KEY.get(app)
                        if pid_key and pid_key in sys_pids:
                            pid = sys_pids[pid_key]
                        else:
                            # Derive a stable per-host PID for persistent daemons not in sys_pids.
                            import hashlib as _hl

                            _h = int(
                                _hl.md5(
                                    f"{system.hostname}:{app}".encode(),
                                    usedforsecurity=False,
                                ).hexdigest(),
                                16,
                            )
                            pid = 500 + (_h % 59500)  # range 500-59999
                    facility = 10 if app == "sudo" else 3
                    severity = 5 if app == "sudo" else 6
                    if sudo_has_session:
                        sudo_user = (msg.split(" : ", 1)[0] or "admin").strip()
                        uid = _linux_uid_for_user(sudo_user)
                        sudo_command = msg.split("COMMAND=", 1)[1].strip()
                        sudo_runtime = _linux_sudo_command_runtime(sudo_command, rng)
                        if not self._baseline_pass_admits(
                            current_hour,
                            start=ts,
                            end=ts + sudo_runtime + linux_sudo_intrinsic_close_headroom(),
                        ):
                            continue
                        self.activity_generator.generate_linux_sudo_session(
                            system=system,
                            time=ts,
                            command_message=msg,
                            sudo_user=sudo_user,
                            uid=uid,
                            runtime=sudo_runtime,
                            latest_end=pass_end if terminal_pass else None,
                        )
                    else:
                        self.activity_generator.generate_syslog_event(
                            system=system,
                            time=ts,
                            app_name=app,
                            message=msg,
                            pid=pid,
                            facility=facility,
                            severity=severity,
                        )
                    if limit_key and ts >= self.start_time:
                        self._extra_syslog_entry_counts[limit_key] = (
                            self._extra_syslog_entry_counts.get(limit_key, 0) + 1
                        )

    def _generate_system_icmp_traffic(
        self,
        *,
        current_hour: datetime,
        rng: random.Random,
        systems: list[System],
    ) -> None:
        """Run the icmp traffic cross-host pass in host order."""
        if len(systems) >= 2:
            avg_multiplier = sum(
                self._activity_multiplier(system, "icmp_monitoring") for system in systems
            ) / len(systems)
            ping_lo, ping_hi = scale_count_range(1, 3, avg_multiplier)
            num_pings = rng.randint(ping_lo, ping_hi)
            base_interval = 3600 / (num_pings + 1)
            for i in range(num_pings):
                src_sys = rng.choice(systems)
                dst_sys = rng.choice(systems)
                if src_sys.ip == dst_sys.ip:
                    continue
                if src_sys.ip.rsplit(".", 1)[0] != dst_sys.ip.rsplit(".", 1)[0]:
                    continue
                offset = base_interval * (i + 1) + rng.gauss(0, base_interval * 0.1)
                offset = max(0, min(3599, offset))
                ts = current_hour + timedelta(seconds=offset)
                close_bound = self._baseline_network_close_bound_seconds(
                    src_ip=src_sys.ip,
                    dst_ip=dst_sys.ip,
                    proto="icmp",
                    dst_port=0,
                    service=None,
                    # ICMP planning applies a long-tail RTT up to 145 ms.
                    requested_duration_max=0.146,
                    current_hour=current_hour,
                    start=ts,
                    conn_state="",
                    payload_bytes=1,
                )
                if not self._baseline_pass_admits(
                    current_hour,
                    start=ts,
                    end=ts + timedelta(seconds=close_bound),
                ):
                    continue
                self.state_manager.set_current_time(ts)
                self.activity_generator.generate_connection(
                    src_ip=src_sys.ip,
                    dst_ip=dst_sys.ip,
                    time=ts,
                    dst_port=0,
                    proto="icmp",
                    duration=rng.uniform(0.0005, 0.005),
                    orig_bytes=64,
                    resp_bytes=64,
                )

    def _generate_system_ids_noise(
        self,
        *,
        current_hour: datetime,
        rng: random.Random,
        systems: list[System],
    ) -> None:
        """Run the ids noise cross-host pass in host order."""
        from evidenceforge.generation.activity import _get_os_category

        # IDS false-positive alerts
        if self.scenario.environment.network:
            _all_sigs = load_ids_signatures().get("signatures", [])
            _FP_SIGS_BY_PROTO: dict[str, list[dict]] = {"tcp": [], "udp": [], "icmp": []}
            for sig in _all_sigs:
                proto = sig.get("proto", "tcp")
                if proto in _FP_SIGS_BY_PROTO:
                    _FP_SIGS_BY_PROTO[proto].append(sig)

            from evidenceforge.events.dispatcher import expand_formats

            segment_systems: dict[str, list] = {}
            segment_cidrs = {}
            for seg in self.scenario.environment.network.segments:
                import ipaddress

                try:
                    segment_cidrs[seg.name] = ipaddress.ip_network(seg.cidr, strict=False)
                except ValueError:
                    pass
                seg_sys = [s for s in systems if s.hostname in (seg.systems or [])]
                if not seg_sys:
                    net = ipaddress.ip_network(seg.cidr, strict=False)
                    seg_sys = [s for s in systems if ipaddress.ip_address(s.ip) in net]
                segment_systems[seg.name] = seg_sys
            fw_sensor = next(
                (
                    candidate
                    for candidate in self.scenario.environment.network.sensors
                    if candidate.type == "firewall" and "cisco_asa" in candidate.log_formats
                ),
                None,
            )
            deny_conn_state = (
                "REJ"
                if fw_sensor is not None and getattr(fw_sensor, "drop_mode", "") == "reject"
                else "S0"
            )

            for sensor in self.scenario.environment.network.sensors:
                if "snort_alert" not in expand_formats(sensor.log_formats):
                    continue
                inbound_vips = {}
                if hasattr(self, "dispatcher") and self.dispatcher.visibility_engine:
                    inbound_vips = self.dispatcher.visibility_engine._real_ip_to_vip
                monitored_systems = []
                for seg_name in sensor.monitoring_segments:
                    monitored_systems.extend(segment_systems.get(seg_name, []))
                if not monitored_systems:
                    continue
                avg_multiplier = sum(
                    self._activity_multiplier(system, "ids_alert") for system in monitored_systems
                ) / len(monitored_systems)
                alerts_lo, alerts_hi = scale_count_range(5, 15, avg_multiplier)
                num_alerts = rng.randint(alerts_lo, alerts_hi)
                # For IDS sensors (typically perimeter), generate alerts with
                # external source IPs targeting monitored systems. Outbound
                # false-positive destinations use a separate public-IP role
                # pool so scanner identities do not double as benign services.
                _EXTERNAL_SCAN_IPS = getattr(
                    self,
                    "_external_scanner_ips",
                    [
                        "45.33.32.156",
                        "185.220.101.34",
                        "91.240.118.172",
                        "194.26.192.77",
                        "162.247.74.27",
                        "198.98.51.189",
                    ],
                )
                for _ in range(num_alerts):
                    offset = rng.uniform(0, 3599)
                    ts = current_hour + timedelta(seconds=offset)
                    # Pick protocol first, then choose a matching signature
                    alert_proto = rng.choice(["tcp", "udp", "icmp"])
                    local_sys = rng.choice(monitored_systems)
                    _os_cat = (
                        _get_os_category(local_sys.os) if hasattr(local_sys, "os") else "unknown"
                    )
                    _sys_services = set(getattr(local_sys, "services", None) or [])

                    # Filter signatures by target system compatibility
                    _pool = _FP_SIGS_BY_PROTO[alert_proto]
                    _filtered = [
                        s
                        for s in _pool
                        if (not s.get("target_os") or _os_cat in s["target_os"])
                        and (
                            not s.get("target_services")
                            or _sys_services & set(s["target_services"])
                        )
                    ]
                    if not _filtered:
                        _filtered = _pool
                    _filtered = [s for s in _filtered if s.get("baseline_fp_allowed", True)]
                    _filtered = [
                        s
                        for s in _filtered
                        if signature_matches_inspection_visibility(
                            s,
                            {80: "http", 443: "ssl", 53: "dns"}.get(
                                int(s.get("dst_port", 0)),
                                "",
                            ),
                        )
                    ]
                    if not _filtered:
                        continue
                    sig = rng.choice(_filtered)
                    alert_dst_port = sig["dst_port"]
                    sig_direction = sig["direction"]
                    if sig_direction == "out":
                        src_ip = local_sys.ip
                        if alert_proto in {"udp", "tcp"} and alert_dst_port == 53:
                            dns_ips = activity_dns_resolver_ips(
                                self.activity_generator,
                                local_sys.ip,
                            )
                            dst_ip = rng.choice(dns_ips)
                        else:
                            dst_ip = self._choose_external_outbound_destination_ip(rng)
                        source_system = local_sys
                    else:
                        _weights = getattr(self, "_external_scanner_weights", None)
                        if _weights:
                            ext_ip = rng.choices(_EXTERNAL_SCAN_IPS, weights=_weights, k=1)[0]
                        else:
                            ext_ip = rng.choice(_EXTERNAL_SCAN_IPS)
                        if hasattr(self, "dispatcher") and self.dispatcher.visibility_engine:
                            public_target = (
                                self.dispatcher.visibility_engine.get_public_inbound_address(
                                    local_sys.ip
                                )
                            )
                            if public_target is None:
                                continue
                        else:
                            public_target = inbound_vips.get(local_sys.ip, local_sys.ip)
                        src_ip = ext_ip
                        dst_ip = public_target
                        source_system = None
                    policy_denied = False
                    if sig_direction == "in" and fw_sensor is not None and alert_proto == "tcp":
                        policy_denied = (
                            self._evaluate_firewall_policy(
                                src_ip,
                                local_sys.ip,
                                alert_dst_port,
                                fw_sensor,
                                segment_cidrs,
                            )
                            == "deny"
                        )
                    if sig_direction == "in":
                        (
                            planned_service,
                            requested_duration_max,
                            planned_conn_state,
                            planned_payload_bytes,
                        ) = _baseline_inbound_ids_probe_close_contract(
                            proto=alert_proto,
                            dst_port=alert_dst_port,
                            target_system=local_sys,
                            policy_denied=policy_denied,
                            deny_conn_state=deny_conn_state,
                        )
                    else:
                        planned_service = {22: "ssh", 80: "http", 443: "ssl", 53: "dns"}.get(
                            alert_dst_port, ""
                        )
                        requested_duration_max = 5.0
                        planned_conn_state = ""
                        # The sampled outbound response can be empty, so the
                        # planner must conservatively retain the embryonic-TCP
                        # firewall branch until the real payload is selected.
                        planned_payload_bytes = None
                    close_bound = self._baseline_ids_connection_close_bound_seconds(
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        proto=alert_proto,
                        dst_port=alert_dst_port,
                        service=planned_service,
                        requested_duration_max=requested_duration_max,
                        current_hour=current_hour,
                        start=ts,
                        conn_state=planned_conn_state,
                        payload_bytes=planned_payload_bytes,
                    )
                    if not self._baseline_pass_admits(
                        current_hour,
                        start=ts,
                        end=ts + timedelta(seconds=close_bound),
                    ):
                        continue
                    ids_result = IdsAlertActionBundle(
                        IdsAlertRequest(
                            signature=sig,
                            time=ts,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=alert_dst_port,
                            proto=alert_proto,
                            rng=rng,
                            source="baseline_ids_false_positive",
                            direction=sig_direction,
                            ad_domain=self.scenario.environment.domain or "corp.local",
                            dns_server_ip=dst_ip,
                            include_dns_payload=(
                                alert_proto in {"udp", "tcp"}
                                and alert_dst_port == 53
                                and sig_direction == "out"
                            ),
                            dns_context_factory=_dns_context_for_ids_signature,
                        )
                    ).execute_with_result()

                    firewall = None
                    ids_conn_state = None
                    if sig_direction == "in":
                        service, ids_conn_state, duration, orig_bytes, resp_bytes = (
                            _baseline_inbound_ids_probe_profile(
                                rng=rng,
                                proto=alert_proto,
                                dst_port=alert_dst_port,
                                target_system=local_sys,
                                policy_denied=policy_denied,
                                deny_conn_state=deny_conn_state,
                            )
                        )
                        if policy_denied:
                            from evidenceforge.events.contexts import FirewallContext

                            resolve_iface = getattr(self, "_resolve_firewall_interface", None)
                            src_interface = (
                                resolve_iface(src_ip) if callable(resolve_iface) else "outside"
                            )
                            dst_interface = (
                                resolve_iface(local_sys.ip) if callable(resolve_iface) else "dmz"
                            )
                            firewall = FirewallContext(
                                action="deny",
                                msg_id=106023,
                                connection_id=0,
                                src_interface=src_interface,
                                dst_interface=dst_interface,
                                access_group=f"{src_interface}_access_in",
                            )
                    else:
                        service = {22: "ssh", 80: "http", 443: "ssl", 53: "dns"}.get(
                            alert_dst_port, ""
                        )
                        duration = rng.uniform(0.001, 5.0)
                        orig_bytes = rng.randint(40, 2000)
                        resp_bytes = rng.randint(0, 1000)

                    ids_http = None
                    signature_predicate = sig.get("predicate") or {}
                    signature_user_agents = signature_predicate.get("http_user_agents") or []
                    if service == "http" and signature_user_agents:
                        from evidenceforge.events.contexts import HttpContext

                        ids_http = HttpContext(
                            method="GET",
                            host=dst_ip,
                            uri="/",
                            version="1.1",
                            user_agent=rng.choice(signature_user_agents),
                            response_body_len=max(0, int(resp_bytes or 0)),
                            status_code=200,
                            status_msg="OK",
                        )

                    self.activity_generator.generate_connection(
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        time=ts,
                        dst_port=alert_dst_port,
                        proto=alert_proto,
                        service=service,
                        duration=duration,
                        orig_bytes=orig_bytes,
                        resp_bytes=resp_bytes,
                        conn_state=ids_conn_state,
                        source_system=source_system,
                        dns=ids_result.dns,
                        http=ids_http,
                        ids_alerts=[ids_result.alert],
                        firewall=firewall,
                    )

    def _generate_system_dns_traffic(
        self,
        *,
        _svc_pid: Callable[..., int],
        current_hour: datetime,
        hour_start_sec: float,
        is_rhel_like: bool,
        os_cat: str,
        rng: random.Random,
        services: list[str],
        system: System,
        system_dns_ips: list[str],
    ) -> None:
        """Generate DNS lookups with the already selected host resolver pool."""
        # DNS lookups: truly periodic with small jitter, using global schedule
        if "dns-client" in services and system_dns_ips:
            _dns_lo, _dns_hi = self._resolve_traffic_rate("dns_interval")
            _dns_lo, _dns_hi = self._scaled_interval_range(system, "dns_interval", _dns_lo, _dns_hi)
            _dns_range = max(1, _dns_hi - _dns_lo)
            dns_interval = _dns_lo + (_stable_seed(f"dns_iv_{system.hostname}") % _dns_range)
            for observed_second in _dns_query_seconds_for_hour(
                system.hostname,
                hour_start_sec,
                dns_interval,
                rng,
            ):
                ts = self._generation_epoch + timedelta(seconds=observed_second)
                dst_ip = rng.choice(system_dns_ips)
                duration = rng.uniform(0.001, 0.05)
                close_bound = self._baseline_network_close_bound_seconds(
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    proto="udp",
                    dst_port=53,
                    service="dns",
                    # Context-free DNS accounting can extend the caller's
                    # canonical response interval through 80.001 ms.
                    requested_duration_max=0.081,
                    current_hour=current_hour,
                    start=ts,
                    conn_state="SF",
                    payload_bytes=1,
                )
                if not self._baseline_pass_admits(
                    current_hour,
                    start=ts,
                    end=ts + timedelta(seconds=close_bound),
                ):
                    continue
                self.state_manager.set_current_time(ts)
                dns_pid = (
                    _svc_pid("svchost_net_svc")
                    if os_cat == "windows"
                    else _svc_pid("systemd_resolved")
                    if not is_rhel_like
                    else -1
                )
                self.activity_generator.generate_connection(
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    time=ts,
                    dst_port=53,
                    proto="udp",
                    service="dns",
                    duration=duration,
                    orig_bytes=rng.randint(40, 120),
                    resp_bytes=rng.randint(80, 512),
                    source_system=system,
                    pid=dns_pid,
                )

    def _generate_system_ntp_traffic(
        self,
        *,
        _svc_pid: Callable[..., int],
        current_hour: datetime,
        hour_start_sec: float,
        ntp_ips: list[str],
        os_cat: str,
        rng: random.Random,
        services: list[str],
        system: System,
    ) -> None:
        """Generate NTP traffic while advancing the existing per-host periodic schedule."""
        # NTP syncs follow a stable per-association poll schedule rather
        # than a fixed hourly tick.
        if "ntp-client" in services:
            # Deterministic NTP source per host (stable across hours)
            # Exclude the host's own IP — DCs don't NTP-sync to themselves
            ntp_candidates = [ip for ip in ntp_ips if ip != system.ip]
            ntp_ip = (
                ntp_candidates[_stable_seed(f"ntp_src_{system.hostname}") % len(ntp_candidates)]
                if ntp_candidates
                else None  # This host IS the NTP server; skip NTP client traffic only
            )
            if ntp_ip:
                poll_seconds = _ntp_association_poll_seconds(
                    system.ip,
                    ntp_ip,
                )
                ntp_pid = (
                    _svc_pid("svchost_local_svc")
                    if os_cat == "windows"
                    else _svc_pid("chronyd", "timesyncd")
                )
                state_key = (system.hostname, ntp_ip, poll_seconds)
                schedule_state = self._ntp_schedule_state.get(state_key)
                if schedule_state is None:
                    phase_rng = random.Random(
                        _stable_seed(f"ntp_phase:{system.hostname}:{ntp_ip}:{poll_seconds}")
                    )
                    schedule_state = {
                        "scheduled_second": phase_rng.uniform(0, min(3600, poll_seconds)),
                        "sequence": 0,
                    }
                    self._ntp_schedule_state[state_key] = schedule_state
                for observed_second in _ntp_sync_seconds_for_hour_from_state(
                    system.hostname,
                    ntp_ip,
                    hour_start_sec,
                    poll_seconds,
                    schedule_state,
                ):
                    ts = self._generation_epoch + timedelta(seconds=observed_second)
                    duration = rng.uniform(0.01, 0.1)
                    close_bound = self._baseline_network_close_bound_seconds(
                        src_ip=system.ip,
                        dst_ip=ntp_ip,
                        proto="udp",
                        dst_port=123,
                        service="ntp",
                        requested_duration_max=ntp_transport_close_headroom_seconds(),
                        current_hour=current_hour,
                        start=ts,
                        conn_state="SF",
                        payload_bytes=1,
                    )
                    if not self._baseline_pass_admits(
                        current_hour,
                        start=ts,
                        end=ts + timedelta(seconds=close_bound),
                    ):
                        continue
                    self.state_manager.set_current_time(ts)
                    self.activity_generator.generate_connection(
                        src_ip=system.ip,
                        dst_ip=ntp_ip,
                        time=ts,
                        dst_port=123,
                        proto="udp",
                        service="ntp",
                        duration=duration,
                        orig_bytes=48,
                        resp_bytes=48,
                        source_system=system,
                        pid=ntp_pid,
                    )

    def _generate_system_dhcp_renewal(
        self,
        *,
        current_hour: datetime,
        dhcp_state: dict[str, Any],
        rng: random.Random,
        sys_pids: dict[str, int],
        system: System,
    ) -> None:
        """Generate an admitted DHCP renewal; authored-lease whole-host skips stay with the caller."""
        lease_time = dhcp_state["lease_time"]
        renewal_sequence = int(dhcp_state.get("renewal_sequence", 0))

        def next_renewal_interval(
            lease: float = float(lease_time),
            runtime: Any = self.timing_runtime,
            stable_id: str = f"{system.hostname}|{dhcp_state['mac']}",
            host: str = system.hostname,
            granularity: float = float(dhcp_state["timer_granularity"]),
        ) -> float:
            nonlocal renewal_sequence
            interval = dhcp_renewal_interval_seconds(
                lease,
                timing_runtime=runtime,
                stable_id=stable_id,
                host=host,
                renewal_sequence=renewal_sequence,
                timer_granularity=granularity,
            )
            renewal_sequence += 1
            return interval

        (
            renewal_epochs,
            updated_last_renewal,
            pending_next_renewal,
        ) = _dhcp_renewal_epochs_for_hour(
            last_renewal=dhcp_state["last_renewal"],
            renewal_interval=dhcp_state["renewal_interval"],
            current_hour=current_hour,
            next_renewal=dhcp_state.get("next_renewal"),
            renewal_interval_factory=next_renewal_interval,
        )
        if renewal_epochs:
            from evidenceforge.utils.ids import generate_zeek_uid

        for next_renewal, renewal_interval in renewal_epochs:
            renewal_ts = datetime.fromtimestamp(next_renewal, tz=current_hour.tzinfo)
            # Randomize fractional seconds (OS timer imprecision)
            renewal_ts = renewal_ts.replace(microsecond=rng.randint(0, 999999))
            renewal_close_bound = self._baseline_dhcp_renewal_close_bound_seconds(
                current_hour,
                start=renewal_ts,
                system=dhcp_state["system"],
                server_addr=dhcp_state["server_addr"],
            )
            if not self._baseline_pass_admits(
                current_hour,
                start=renewal_ts,
                end=renewal_ts + timedelta(seconds=renewal_close_bound),
            ):
                continue
            self.state_manager.set_current_time(renewal_ts)
            self.activity_generator.generate_dhcp_lease(
                system=dhcp_state["system"],
                time=renewal_ts,
                mac=dhcp_state["mac"],
                server_addr=dhcp_state["server_addr"],
                lease_time=lease_time,
                uid=generate_zeek_uid("C"),
                msg_types=["REQUEST", "ACK"],  # Renewal, not discovery
                renewal_interval=renewal_interval,
            )
            self._emit_dhcp_registry_side_effect(
                system=dhcp_state["system"],
                time=renewal_ts,
                rng=rng,
                sys_pids=sys_pids,
                dhcp_state=dhcp_state,
            )
        dhcp_state["last_renewal"] = updated_last_renewal
        if renewal_epochs:
            dhcp_state["renewal_interval"] = renewal_epochs[-1][1]
        dhcp_state["renewal_sequence"] = renewal_sequence
        if pending_next_renewal is None:
            dhcp_state.pop("next_renewal", None)
        else:
            dhcp_state["next_renewal"] = pending_next_renewal

    def _generate_system_kerberos_traffic(
        self,
        *,
        _svc_pid: Callable[..., int],
        current_hour: datetime,
        dc_hostname_by_ip: dict[str, str],
        dc_hostnames: list[str],
        dc_targets: list[str],
        os_cat: str,
        rng: random.Random,
        services: list[str],
        system: System,
    ) -> None:
        """Generate Kerberos evidence using the host phase's selected directory targets."""
        # Kerberos
        if "kerberos-client" in services and os_cat == "windows" and dc_targets:
            _krb_lo, _krb_hi = self._resolve_traffic_rate("kerberos")
            _krb_lo, _krb_hi = self._scaled_count_range(system, "kerberos", _krb_lo, _krb_hi)
            num_krb = rng.randint(_krb_lo, _krb_hi)
            base_interval = 3600 / (num_krb + 1)
            for i in range(num_krb):
                offset = base_interval * (i + 1) + rng.gauss(0, base_interval * 0.1)
                offset = max(0, min(3599, offset))
                ts = current_hour + timedelta(seconds=offset)
                if not self._baseline_pass_admits(
                    current_hour,
                    start=ts,
                    end=ts + timedelta(seconds=0.05),
                ):
                    continue
                krb_dst_ip = rng.choice(dc_targets)
                close_bound = self._baseline_network_close_bound_seconds(
                    src_ip=system.ip,
                    dst_ip=krb_dst_ip,
                    proto="tcp",
                    dst_port=88,
                    service="kerberos",
                    requested_duration_max=0.05,
                    current_hour=current_hour,
                    start=ts,
                    conn_state="",
                    payload_bytes=1,
                )
                if not self._baseline_pass_admits(
                    current_hour,
                    start=ts,
                    end=ts + timedelta(seconds=close_bound),
                ):
                    continue
                self.state_manager.set_current_time(ts)
                dc_hostname = dc_hostname_by_ip.get(krb_dst_ip)
                if dc_hostname is None and dc_hostnames:
                    dc_hostname = rng.choice(dc_hostnames)
                if dc_hostname:
                    machine_principal = f"{system.hostname}$"
                    service_name = rng.choices(
                        [
                            f"host/{dc_hostname}",
                            f"ldap/{dc_hostname}",
                            f"cifs/{dc_hostname}",
                            f"DNS/{dc_hostname}",
                        ],
                        weights=[34, 36, 20, 10],
                        k=1,
                    )[0]
                else:
                    machine_principal = ""
                    service_name = ""
                self.activity_generator.generate_connection(
                    src_ip=system.ip,
                    dst_ip=krb_dst_ip,
                    time=ts,
                    dst_port=88,
                    proto="tcp",
                    service="kerberos",
                    duration=rng.uniform(0.001, 0.05),
                    orig_bytes=rng.randint(200, 1500),
                    resp_bytes=rng.randint(200, 2000),
                    emit_dns=rng.random() > 0.02,
                    source_system=system,
                    pid=_svc_pid("lsass"),
                    kerberos_audit_username=machine_principal,
                    kerberos_audit_service_name=service_name,
                )

    def _generate_system_ldap_traffic(
        self,
        *,
        _svc_pid: Callable[..., int],
        current_hour: datetime,
        dc_targets: list[str],
        os_cat: str,
        rng: random.Random,
        services: list[str],
        system: System,
    ) -> None:
        """Generate LDAP traffic with the existing client process and target selection."""
        # LDAP
        if "ldap-client" in services and os_cat == "windows" and dc_targets:
            _ldap_lo, _ldap_hi = self._resolve_traffic_rate("ldap")
            _ldap_lo, _ldap_hi = self._scaled_count_range(system, "ldap", _ldap_lo, _ldap_hi)
            num_ldap = rng.randint(_ldap_lo, _ldap_hi)
            base_interval = 3600 / (num_ldap + 1)
            for i in range(num_ldap):
                offset = base_interval * (i + 1) + rng.gauss(0, base_interval * 0.1)
                offset = max(0, min(3599, offset))
                ts = current_hour + timedelta(seconds=offset)
                dst_ip = rng.choice(dc_targets)
                duration = rng.uniform(0.01, 0.5)
                close_bound = self._baseline_network_close_bound_seconds(
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    proto="tcp",
                    dst_port=389,
                    service="ldap",
                    requested_duration_max=duration,
                    current_hour=current_hour,
                    start=ts,
                    conn_state="",
                    payload_bytes=1,
                )
                if not self._baseline_pass_admits(
                    current_hour,
                    start=ts,
                    end=ts + timedelta(seconds=close_bound),
                ):
                    continue
                self.state_manager.set_current_time(ts)
                self.activity_generator.generate_connection(
                    src_ip=system.ip,
                    dst_ip=dst_ip,
                    time=ts,
                    dst_port=389,
                    proto="tcp",
                    service="ldap",
                    duration=duration,
                    orig_bytes=rng.randint(100, 2000),
                    resp_bytes=rng.randint(500, 10000),
                    emit_dns=rng.random() > 0.02,
                    source_system=system,
                    pid=_svc_pid("lsass"),
                )

    def _generate_system_service_processes(
        self,
        *,
        current_hour: datetime,
        os_cat: str,
        rng: random.Random,
        sys_pids: dict[str, int],
        system: System,
        terminal_pass: bool,
    ) -> None:
        """Generate Windows service processes with their existing cutoff admission and lifetimes."""
        # Independent system service processes (not tied to user activity)
        # Windows hosts spawn 3-8 service processes per hour
        if os_cat == "windows":
            from evidenceforge.generation.activity.system_processes import (
                pick_system_service_process as _pick_svc,
            )

            sys_type_str = (system.type or "workstation").lower()
            num_svc = self._scaled_randint(rng, system, "windows_service_process", 3, 8)
            for _si in range(num_svc):
                svc_offset = rng.uniform(0, 3599)
                svc_ts = current_hour + timedelta(seconds=svc_offset)
                if not self._baseline_pass_admits(current_hour, start=svc_ts):
                    continue
                svc_image, svc_cmd, svc_parent_key = _pick_svc(
                    rng,
                    sys_type_str,
                    system,
                    str(self.scenario.environment.domain),
                )
                svc_parent = _require_seeded_windows_parent(
                    sys_pids,
                    svc_parent_key,
                    family="system_services",
                )
                svc_lifetime = (
                    _windows_background_process_lifetime_seconds(
                        svc_image,
                        svc_cmd,
                        rng,
                    )
                    if terminal_pass
                    else None
                )
                svc_end = (
                    svc_ts + timedelta(seconds=svc_lifetime) if svc_lifetime is not None else None
                )
                if svc_end is not None and not self._baseline_pass_admits(
                    current_hour,
                    start=svc_ts,
                    end=svc_end,
                ):
                    continue
                self.state_manager.set_current_time(svc_ts)
                svc_pid = self.activity_generator.generate_system_process(
                    system=system,
                    time=svc_ts,
                    process_name=svc_image,
                    command_line=svc_cmd,
                    parent_pid=svc_parent,
                    username="SYSTEM",
                    source_visible_by=(
                        svc_end - timedelta(microseconds=1)
                        if terminal_pass and svc_end is not None
                        else None
                    ),
                )
                if not terminal_pass:
                    svc_lifetime = _windows_background_process_lifetime_seconds(
                        svc_image,
                        svc_cmd,
                        rng,
                    )
                if svc_pid and svc_lifetime is not None:
                    svc_end = svc_ts + timedelta(seconds=svc_lifetime)
                    self.state_manager.set_current_time(svc_end)
                    self.activity_generator.generate_system_process_termination(
                        system=system,
                        time=svc_end,
                        pid=svc_pid,
                        process_name=svc_image,
                        parent_pid=svc_parent,
                        username="SYSTEM",
                    )

        self._emit_ecar_file_churn(system, current_hour, rng, os_cat, sys_pids)

    def _generate_system_registry_activity(
        self,
        *,
        current_hour: datetime,
        os_cat: str,
        rng: random.Random,
        sys_pids: dict[str, int],
        system: System,
    ) -> None:
        """Generate registry mutations through the occurrence-aware canonical materializer."""
        # Baseline registry activity from running services. Real Sysmon
        # generates hundreds-thousands of Event 12/13 per hour. We emit
        # 15-40 per host per hour to provide realistic background volume.
        if os_cat == "windows":
            from evidenceforge.events.base import OccurrenceBuilder
            from evidenceforge.events.contexts import (
                AuthContext,
                ProcessContext,
                RegistryContext,
            )
            from evidenceforge.generation.activity.edr_pools import (
                get_registry_keys_hkcu,
                get_registry_keys_hklm,
                materialize_registry_effect,
            )
            from evidenceforge.generation.activity.endpoint_noise import registry_noise_config

            _REG_KEYS_HKCU = get_registry_keys_hkcu()
            _REG_KEYS_HKLM = get_registry_keys_hklm()
            _reg_count = self._scaled_randint(rng, system, "windows_registry", 18, 42)
            _svc_pid = sys_pids.get("svchost_netsvcs", sys_pids.get("services", 4))
            _host_ctx = self.activity_generator._build_host_context(system)
            _registry_cfg = registry_noise_config()
            _dhcp_state = getattr(self, "_dhcp_lease_state", {}).get(system.hostname)
            # Only emit HKCU on workstations with a logged-in user;
            # servers and DCs run services, not user desktops.
            _has_desktop = getattr(
                system, "assigned_user", None
            ) is not None and system.type not in ("server", "domain_controller")
            _hkcu_rate = 0.30 if _has_desktop else 0.0
            for _ri in range(_reg_count):
                _reg_ts = current_hour + timedelta(seconds=rng.uniform(0, 3599))
                if rng.random() < _hkcu_rate:
                    dynamic_hkcu = [entry for entry in _REG_KEYS_HKCU if "{" in entry[0]]
                    static_hkcu = [
                        entry
                        for entry in _REG_KEYS_HKCU
                        if "{" not in entry[0]
                        and "Office\\16.0\\Word\\Reading Locations\\Document 1" not in entry[0]
                    ]
                    pool = dynamic_hkcu if dynamic_hkcu and rng.random() < 0.80 else static_hkcu
                    _key, _vname, _details = rng.choice(pool or _REG_KEYS_HKCU)
                else:
                    dynamic_hklm = [
                        entry
                        for entry in _REG_KEYS_HKLM
                        if "{" in entry[0] and str(entry[1]).lower() != "driverdesc"
                    ]
                    noisy_static_hklm = [
                        entry
                        for entry in _REG_KEYS_HKLM
                        if "{" not in entry[0]
                        and "Windows NT\\CurrentVersion\\Winlogon" not in entry[0]
                        and "Services\\EventLog\\Application" not in entry[0]
                    ]
                    rare_static_hklm = [entry for entry in _REG_KEYS_HKLM if "{" not in entry[0]]
                    if dynamic_hklm and rng.random() < 0.85:
                        pool = dynamic_hklm
                    elif rng.random() < 0.95:
                        pool = noisy_static_hklm
                    else:
                        pool = rare_static_hklm
                    _key, _vname, _details = rng.choice(pool or _REG_KEYS_HKLM)
                if not _ambient_registry_entry_allowed(
                    system,
                    _key,
                    _vname,
                    _dhcp_state,
                    _registry_cfg,
                ):
                    continue
                _template_user = system.assigned_user or "SYSTEM"
                _key, _vname, _details, _value_type = materialize_registry_effect(
                    (_key, _vname, _details),
                    rng,
                    _template_user,
                    _reg_ts,
                    host_ip=system.ip,
                    dns_server_ip=str(
                        (_dhcp_state or {}).get("server_addr")
                        or activity_dns_resolver_ips(self.activity_generator, system.ip)[0]
                    ),
                    host_key=system.hostname,
                    host_os=system.os,
                )
                writer_candidates = _registry_writer_candidates(
                    f"{_key}\\{_vname}",
                    sys_pids,
                    system.assigned_user,
                )
                if writer_candidates:
                    _reg_pid, _reg_image, _reg_user = rng.choice(writer_candidates)
                else:
                    # An unavailable native owner means the ambient write did
                    # not occur in this window. Do not substitute a generic
                    # service process and manufacture false causality.
                    continue
                _reg_proc = self.state_manager.get_process(system.hostname, _reg_pid)
                if _reg_proc is not None:
                    _reg_image = _reg_proc.image
                if _reg_proc and _reg_proc.start_time and _reg_ts <= _reg_proc.start_time:
                    _reg_ts = _reg_proc.start_time + timedelta(milliseconds=1)
                if not self._baseline_pass_admits(current_hour, start=_reg_ts):
                    continue
                _target = f"{_key}\\{_vname}"
                _details = _materialize_registry_value_for_time(
                    _target,
                    _details,
                    _reg_ts,
                    rng,
                )
                if not BaselineMixin._ambient_registry_write_changes_state(
                    self,
                    system.hostname,
                    _target,
                    _details,
                ):
                    continue
                # Sysmon value writes are Event 13. Event 12 is reserved for key-only
                # create/delete contexts, not the value-name pools used here.
                _reg_action = "modify"
                self.activity_generator.dispatcher.dispatch_builder(
                    OccurrenceBuilder(
                        timestamp=_reg_ts,
                        event_type="registry_modify",
                        src_host=_host_ctx,
                        auth=AuthContext(
                            username=_reg_user,
                            user_sid=self.activity_generator._get_sid(_reg_user),
                            logon_id=_reg_proc.logon_id if _reg_proc is not None else "",
                        ),
                        process=ProcessContext(
                            pid=_reg_pid,
                            parent_pid=_reg_proc.parent_pid if _reg_proc is not None else 0,
                            image=_reg_image,
                            command_line=_reg_proc.command_line if _reg_proc is not None else "",
                            username=_reg_proc.username if _reg_proc is not None else _reg_user,
                            logon_id=_reg_proc.logon_id if _reg_proc is not None else "",
                            start_time=_reg_proc.start_time if _reg_proc is not None else None,
                        ),
                        registry=RegistryContext(
                            key=_target,
                            value=_details,
                            value_type=_value_type,
                            action=_reg_action,
                            pid=_reg_pid,
                        ),
                    )
                )

    def _generate_system_scheduled_activity(
        self,
        *,
        current_hour: datetime,
        os_cat: str,
        rng: random.Random,
        sys_pids: dict[str, int],
        system: System,
        terminal_pass: bool,
    ) -> None:
        """Generate Windows task activity without closing processes at collection cutoff."""
        # Windows scheduled tasks — diverse per-hour selection from YAML.
        # Linux scheduled tasks are handled by _generate_scheduled_tasks()
        # which uses realistic daily/weekly frequencies instead of the
        # legacy 2-5 per hour approach.
        if os_cat == "windows":
            for offset in _windows_scheduled_task_offsets(
                current_hour,
                system,
                rng,
                count_multiplier=self._activity_multiplier(
                    system,
                    "windows_scheduled_task",
                ),
            ):
                ts = current_hour + timedelta(seconds=offset)
                if not self._baseline_pass_admits(current_hour, start=ts):
                    continue
                task_plan = None
                if terminal_pass:
                    task_plan = self._plan_windows_scheduled_task(
                        system=system,
                        rng=rng,
                        time=ts,
                    )
                    selected_task = (
                        (
                            task_plan.image,
                            task_plan.command_line,
                            task_plan.parent_key,
                        )
                        if task_plan is not None
                        else None
                    )
                else:
                    self.state_manager.set_current_time(ts)
                    selected_task = self._select_windows_scheduled_task(
                        system=system,
                        rng=rng,
                        time=ts,
                    )
                if selected_task is None:
                    continue
                task_image, task_cmd, task_parent_key = selected_task
                parent_pid = _require_seeded_windows_parent(
                    sys_pids,
                    task_parent_key,
                    family="scheduled_tasks",
                )
                task_lifetime = (
                    _windows_background_process_lifetime_seconds(
                        task_image,
                        task_cmd,
                        rng,
                    )
                    if terminal_pass
                    else None
                )
                task_end = (
                    ts + timedelta(seconds=task_lifetime) if task_lifetime is not None else None
                )
                if task_end is not None and not self._baseline_pass_admits(
                    current_hour,
                    start=ts,
                    end=task_end,
                ):
                    continue
                if task_plan is not None:
                    self.state_manager.set_current_time(ts)
                    self._commit_windows_scheduled_task(task_plan)
                task_pid = self.activity_generator.generate_system_process(
                    system=system,
                    time=ts,
                    process_name=task_image,
                    command_line=task_cmd,
                    parent_pid=parent_pid,
                    username="SYSTEM",
                    source_visible_by=(
                        task_end - timedelta(microseconds=1)
                        if terminal_pass and task_end is not None
                        else None
                    ),
                )
                if not terminal_pass:
                    task_lifetime = _windows_background_process_lifetime_seconds(
                        task_image,
                        task_cmd,
                        rng,
                    )
                if task_pid and task_lifetime is not None:
                    task_end = ts + timedelta(seconds=task_lifetime)
                    self.state_manager.set_current_time(task_end)
                    self.activity_generator.generate_system_process_termination(
                        system=system,
                        time=task_end,
                        pid=task_pid,
                        process_name=task_image,
                        parent_pid=parent_pid,
                        username="SYSTEM",
                    )

    def _generate_system_delegation_activity(
        self,
        *,
        current_hour: datetime,
        os_cat: str,
        pass_end: datetime,
        sys_pids: dict[str, int],
        system: System,
        terminal_pass: bool,
    ) -> None:
        """Generate delegation activity only within the owning service and session lifetimes."""
        # Service account delegation: svc accounts auth to remote servers
        if os_cat == "windows" and self.scenario.environment.service_accounts:
            delegation_config = service_account_delegation_config()
            all_systems = self.scenario.environment.systems
            servers = [s for s in all_systems if s.type in ("server", "domain_controller")]
            for svc_name in self.scenario.environment.service_accounts:
                if not self._service_account_eligible_for_baseline_noise(svc_name):
                    continue
                owner_hostnames = self._service_account_delegation_owner_hostnames(
                    svc_name,
                    all_systems,
                    delegation_config,
                )
                if system.hostname not in owner_hostnames:
                    continue
                svc_ts = self._service_account_delegation_time_for_hour(
                    current_hour=current_hour,
                    svc_name=svc_name,
                    hostname=system.hostname,
                    config=delegation_config,
                )
                if (
                    svc_ts is None
                    or not self._baseline_pass_admits(current_hour, start=svc_ts)
                    or not self._service_account_available_at(svc_name, svc_ts)
                ):
                    continue
                occurrence_rng = random.Random(
                    _stable_seed(
                        f"service_account_occurrence:{self.scenario.name}:"
                        f"{svc_name.lower()}:{system.hostname}:{svc_ts.isoformat()}"
                    )
                )
                target_candidates = [
                    target for target in servers if target.hostname != system.hostname
                ]
                if not target_candidates:
                    continue
                target_sys = occurrence_rng.choice(target_candidates)
                caller_process = self._ensure_service_account_delegation_process(
                    system=system,
                    svc_name=svc_name,
                    time=svc_ts,
                    sys_pids=sys_pids,
                    rng=occurrence_rng,
                    exclusive_end=pass_end if terminal_pass else None,
                )
                if caller_process is None:
                    continue
                caller_image, caller_pid = caller_process
                self.activity_generator.generate_explicit_credentials(
                    user=_SYSTEM_USER,
                    system=system,
                    time=svc_ts,
                    target_username=svc_name,
                    target_server=target_sys.hostname,
                    process_name=caller_image,
                    process_pid=caller_pid,
                )

    def _generate_system_group_policy_activity(
        self,
        *,
        current_hour: datetime,
        hour_start_sec: float,
        os_cat: str,
        sys_pids: dict[str, int],
        system: System,
        terminal_pass: bool,
    ) -> None:
        """Generate GPO refreshes, scheduling termination only for an admitted process."""
        # Group Policy client refresh: host-scoped 90-minute-style schedule.
        # Automatic refreshes usually stay inside gpsvc; only a minority
        # materialize an observable gpupdate.exe invocation.
        if os_cat == "windows" and system.type == "workstation":
            dc_targets = [ip for ip in self._infra_ips.get("dc", []) if ip != system.ip]
            if dc_targets:
                if not hasattr(self, "_gpo_refresh_schedule_state"):
                    self._gpo_refresh_schedule_state = {}
                schedule_state = self._gpo_refresh_schedule_state.get(system.hostname)
                if schedule_state is None:
                    phase_rng = random.Random(_stable_seed(f"gpo_refresh_phase:{system.hostname}"))
                    first_interval = _gpo_refresh_interval_seconds(system.hostname, 0)
                    schedule_state = {
                        "scheduled_second": phase_rng.uniform(0, first_interval),
                        "sequence": 0,
                    }
                    self._gpo_refresh_schedule_state[system.hostname] = schedule_state
                for scheduled_second, sequence in _gpo_refresh_occurrences_for_hour(
                    system.hostname,
                    hour_start_sec,
                    schedule_state,
                ):
                    occurrence_rng = random.Random(
                        _stable_seed(
                            f"gpo_refresh_occurrence:{system.hostname}:{sequence}:"
                            f"{scheduled_second:.6f}"
                        )
                    )
                    emission_probability = float(
                        group_policy_refresh_config().get(
                            "process_emission_probability",
                            0.18,
                        )
                    )
                    if occurrence_rng.random() >= emission_probability:
                        continue
                    gpo_ts = self._generation_epoch + timedelta(seconds=scheduled_second)
                    if not self._baseline_pass_admits(current_hour, start=gpo_ts):
                        continue
                    gpupdate_image = r"C:\Windows\System32\gpupdate.exe"
                    gpupdate_command = _gpo_refresh_command_line(
                        system.hostname,
                        sequence,
                    )
                    parent_pid = sys_pids.get("svchost_netsvcs", sys_pids.get("services", 4))
                    lifetime = _windows_foreground_lifetime(
                        gpupdate_image,
                        gpupdate_command,
                    )
                    end_ts = (
                        gpo_ts + timedelta(seconds=occurrence_rng.uniform(*lifetime))
                        if lifetime is not None
                        else None
                    )
                    if (
                        terminal_pass
                        and end_ts is not None
                        and not self._baseline_pass_admits(
                            current_hour,
                            start=gpo_ts,
                            end=end_ts,
                        )
                    ):
                        continue
                    self.state_manager.set_current_time(gpo_ts)
                    gpupdate_pid = self.activity_generator.generate_system_process(
                        system=system,
                        time=gpo_ts,
                        process_name=gpupdate_image,
                        command_line=gpupdate_command,
                        parent_pid=parent_pid,
                        username="SYSTEM",
                        source_visible_by=(
                            end_ts - timedelta(microseconds=1)
                            if terminal_pass and end_ts is not None
                            else None
                        ),
                    )
                    if gpupdate_pid and end_ts is not None:
                        self.state_manager.set_current_time(end_ts)
                        self.activity_generator.generate_system_process_termination(
                            system=system,
                            time=end_ts,
                            pid=gpupdate_pid,
                            process_name=gpupdate_image,
                            parent_pid=parent_pid,
                            username="SYSTEM",
                        )

    def _generate_system_remote_thread_activity(
        self,
        *,
        current_hour: datetime,
        os_cat: str,
        rng: random.Random,
        sys_pids: dict[str, int],
        system: System,
    ) -> None:
        """Generate remote-thread evidence from existing host process identities."""
        # Sysmon Event 8 (CreateRemoteThread) baseline noise — Windows only
        if os_cat == "windows":
            valid_crt = [
                p
                for p in load_create_remote_thread_patterns()
                if p.get("source_pid_key") in sys_pids and p.get("target_pid_key") in sys_pids
            ]
            noise_cfg = load_create_remote_thread_noise_config()
            probability = float(noise_cfg.get("probability_per_host_hour", 0.08))
            max_events = int(noise_cfg.get("max_events_per_hour", 1))
            probability *= self._activity_multiplier(system, "windows_remote_thread")
            if valid_crt and max_events > 0 and rng.random() < min(0.95, probability):
                num_crt = rng.randint(1, max_events)
                for _ in range(num_crt):
                    pattern = pick_create_remote_thread_pattern(valid_crt, rng)
                    src_key = pattern["source_pid_key"]
                    src_image = pattern["source_image"]
                    tgt_key = pattern["target_pid_key"]
                    tgt_image = pattern["target_image"]
                    src_pid = sys_pids[src_key]
                    tgt_pid = sys_pids[tgt_key]
                    if src_pid == tgt_pid:
                        continue
                    offset = rng.uniform(0, 3599)
                    ts = current_hour + timedelta(seconds=offset)
                    if not self._baseline_pass_admits(current_hour, start=ts):
                        continue
                    self.state_manager.set_current_time(ts)
                    self.activity_generator.generate_create_remote_thread(
                        user=_SYSTEM_USER,
                        system=system,
                        time=ts,
                        source_pid=src_pid,
                        source_image=src_image,
                        target_pid=tgt_pid,
                        target_image=tgt_image,
                    )

    def _generate_system_process_access_activity(
        self,
        *,
        current_hour: datetime,
        os_cat: str,
        rng: random.Random,
        sys_pids: dict[str, int],
        system: System,
    ) -> None:
        """Generate process-access evidence using existing host actors and draw order."""
        # Sysmon Event 10 (ProcessAccess) baseline noise — Windows only
        if os_cat == "windows":
            valid_pa = [
                p
                for p in load_process_access_patterns()
                if p.get("source_pid_key") in sys_pids and p.get("target_pid_key") in sys_pids
            ]
            if valid_pa:
                num_pa = self._scaled_randint(rng, system, "windows_process_access", 3, 8)
                for _ in range(num_pa):
                    pattern = rng.choice(valid_pa)
                    src_key = pattern["source_pid_key"]
                    src_image = pattern["source_image"]
                    tgt_key = pattern["target_pid_key"]
                    tgt_image = pattern["target_image"]
                    src_pid = sys_pids[src_key]
                    tgt_pid = sys_pids[tgt_key]
                    offset = rng.uniform(0, 3599)
                    ts = current_hour + timedelta(seconds=offset)
                    if not self._baseline_pass_admits(current_hour, start=ts):
                        continue
                    self.state_manager.set_current_time(ts)
                    self.activity_generator.generate_process_access(
                        user=_SYSTEM_USER,
                        system=system,
                        time=ts,
                        source_pid=src_pid,
                        source_image=src_image,
                        target_pid=tgt_pid,
                        target_image=tgt_image,
                        granted_access=pick_granted_access(pattern, rng),
                    )

    def _generate_system_module_activity(
        self,
        *,
        current_hour: datetime,
        os_cat: str,
        rng: random.Random,
        system: System,
    ) -> None:
        """Generate module evidence without creating an independent process lifecycle."""
        # Sysmon Event 7 (ImageLoaded) baseline noise — Windows only
        # Uses data-driven DLL profiles from system_processes.yaml and
        # application_catalog.yaml. Picks from processes actually running
        # on this system (from StateManager) so PIDs are always valid.
        if os_cat == "windows":
            from evidenceforge.generation.activity.dll_load_profiles import (
                get_runtime_dlls_for_process,
            )

            running = self.state_manager.get_processes_on_system(system.hostname)
            if running:
                num_dll = self._scaled_randint(rng, system, "windows_module_load", 20, 45)
                for _ in range(num_dll):
                    offset = rng.uniform(0, 3599)
                    ts = current_hour + timedelta(seconds=offset)
                    if not self._baseline_pass_admits(current_hour, start=ts):
                        continue
                    win_procs: list[tuple[int, str]] = []
                    for proc in running:
                        if _eligible_for_hourly_module_load(proc, ts):
                            win_procs.append((proc.pid, proc.image))
                    if not win_procs:
                        continue
                    proc_pid, proc_image = rng.choice(win_procs)
                    exe_name = proc_image.rsplit("\\", 1)[-1]
                    dll_pool = get_runtime_dlls_for_process(exe_name)
                    if not dll_pool:
                        continue
                    dll = rng.choice(dll_pool)
                    self.state_manager.set_current_time(ts)
                    self.activity_generator.generate_image_load(
                        user=_SYSTEM_USER,
                        system=system,
                        time=ts,
                        pid=proc_pid,
                        image=proc_image,
                        dll_path=dll["path"],
                        signed=dll["signed"],
                        signature=dll["signature"],
                        signature_status=dll["signature_status"],
                        load_phase="runtime",
                    )

        # ICMP monitoring pings are now handled by role_traffic profiles

    def _generate_system_linux_shell_activity(
        self,
        *,
        current_hour: datetime,
        os_cat: str,
        rng: random.Random,
        system: System,
        terminal_pass: bool,
    ) -> None:
        """Generate Linux shell activity through the existing foreground and session owners."""
        # SSH: connections to Linux servers
        sys_type = (system.type or "workstation").lower()
        if os_cat == "linux" and sys_type == "server":
            roster = self._get_baseline_ssh_users(system)
            if roster and rng.random() < self._linux_remote_admin_hour_probability(system):
                from evidenceforge.generation.activity.bash_commands import (
                    pick_bash_session_commands,
                )

                num_ssh = self._linux_remote_admin_session_count(rng, system)
                for _ in range(num_ssh):
                    offset = rng.uniform(0, 3599)
                    ts = current_hour + timedelta(seconds=offset)
                    if not self._baseline_pass_admits(current_hour, start=ts):
                        continue
                    ssh_identity = self._pick_baseline_ssh_identity(system, rng, at_time=ts)
                    if ssh_identity is None:
                        continue
                    ssh_user, source_system = ssh_identity
                    self.state_manager.set_current_time(ts)
                    bootstrap = self.world_planner.bootstrap_user_session(
                        user=ssh_user,
                        target_system=system,
                        time=ts,
                        rng=rng,
                        session_kind="ssh",
                        source_system=source_system,
                        allow_existing=True,
                        required_until=current_hour + timedelta(hours=1),
                    )
                    if bootstrap.session is None:
                        continue
                    terminal_transport_close = (
                        getattr(bootstrap.session, "network_close_time", None)
                        if terminal_pass
                        else None
                    )

                    persona_lower = (ssh_user.persona or "").lower()
                    if persona_lower == "sysadmin":
                        n_cmds = self._scaled_randint(
                            rng,
                            system,
                            "linux_shell",
                            3,
                            8,
                            persona=ssh_user.persona,
                        )
                    elif persona_lower == "developer":
                        n_cmds = self._scaled_randint(
                            rng,
                            system,
                            "linux_shell",
                            2,
                            6,
                            persona=ssh_user.persona,
                        )
                    else:
                        n_cmds = self._scaled_randint(
                            rng,
                            system,
                            "linux_shell",
                            1,
                            4,
                            persona=ssh_user.persona,
                        )
                    cumulative_gap = 0
                    _SLOW_CMD_KEYWORDS = frozenset(
                        [
                            "build",
                            "make",
                            "pytest",
                            "cargo",
                            "docker",
                            "npm run",
                            "go build",
                            "gcc",
                            "compile",
                            "install",
                            "apt",
                            "yum",
                            "dnf",
                            "pip install",
                        ]
                    )
                    command_entries = pick_bash_session_commands(
                        rng,
                        ssh_user.persona or "",
                        system.hostname,
                        system.services,
                        username=ssh_user.username,
                        command_count=n_cmds,
                        system_os=system.os,
                    )
                    for cmd, _is_typo in command_entries:
                        cmd_offset = rng.randint(30, 600)
                        # Complexity-aware timing: build/install commands
                        # take longer than simple lookups (ls, cat, pwd)
                        is_slow = any(kw in cmd.lower() for kw in _SLOW_CMD_KEYWORDS)
                        if is_slow:
                            gap = rng.randint(30, 180)
                        else:
                            gap = rng.choices(
                                [
                                    rng.randint(8, 25),
                                    rng.randint(30, 90),
                                    rng.randint(120, 300),
                                ],
                                weights=[35, 40, 25],
                                k=1,
                            )[0]
                        cumulative_gap += gap
                        cmd_time = ts + timedelta(seconds=cmd_offset + cumulative_gap)
                        if terminal_pass and (
                            terminal_transport_close is None
                            or cmd_time >= ensure_utc(terminal_transport_close)
                        ):
                            break
                        if not self._baseline_pass_admits(current_hour, start=cmd_time):
                            break
                        self.activity_generator.generate_bash_command(
                            ssh_user, system, cmd_time, cmd
                        )

        # Bash: interactive shell usage on Linux workstations for assigned user
        if os_cat == "linux" and sys_type == "workstation" and system.assigned_user:
            ws_user = next(
                (
                    u
                    for u in self.scenario.environment.users
                    if u.username == system.assigned_user and u.enabled
                ),
                None,
            )
            if ws_user is not None:
                from evidenceforge.generation.activity.bash_commands import (
                    pick_bash_session_commands,
                )

                n_cmds = self._scaled_randint(
                    rng,
                    system,
                    "linux_shell",
                    1,
                    4,
                    persona=ws_user.persona,
                )
                ts0 = current_hour + timedelta(seconds=rng.uniform(0, 3599))
                cumulative = 0
                command_entries = pick_bash_session_commands(
                    rng,
                    ws_user.persona or "",
                    system.hostname,
                    system.services,
                    username=ws_user.username,
                    command_count=n_cmds,
                    system_os=system.os,
                )
                for cmd, _is_typo in command_entries:
                    gap = rng.randint(30, 300)
                    cumulative += gap
                    cmd_time = ts0 + timedelta(seconds=cumulative)
                    if not self._baseline_pass_admits(current_hour, start=cmd_time):
                        break
                    self.state_manager.set_current_time(cmd_time)
                    self.activity_generator.generate_bash_command(ws_user, system, cmd_time, cmd)

    def _emit_web_server_access(
        self,
        sys_obj: Any,
        systems: list[Any],
        rng: random.Random,
        current_hour: datetime,
    ) -> None:
        """Emit inbound web server traffic as sessions and source-native tool requests."""
        if "web_server" not in (sys_obj.roles or []):
            return

        from evidenceforge.events.contexts import HttpContext
        from evidenceforge.generation.activity.http_content import (
            apply_transfer_size_variance,
            is_stable_resource_path,
            normalize_mime_type_for_path,
            response_mime_types_for_status,
            response_size_for_mime,
            response_size_for_status,
        )
        from evidenceforge.generation.activity.web_session_profiles import (
            pick_profile_request,
            pick_web_visitor_profile,
            request_count_bounds,
        )

        web_lo, web_hi = self._resolve_traffic_rate("web")
        scale_method = getattr(self, "_scaled_count_range", None)
        if callable(scale_method):
            scaled_range: tuple[int, int] | None = None
            try:
                candidate = scale_method(sys_obj, "web", web_lo, web_hi)
            except (AttributeError, TypeError, ValueError):
                candidate = None
            if isinstance(candidate, (tuple, list)) and len(candidate) == 2:
                scaled_range = (int(candidate[0]), int(candidate[1]))
            if scaled_range is not None:
                web_lo, web_hi = scaled_range
        top_level_budget = rng.randint(web_lo, web_hi)
        if top_level_budget <= 0:
            return
        # This helper is also exercised as an unbound mixin method in focused
        # tests, where `self` can expose mocked attributes. Resolve the timing
        # contract from the concrete mixin implementation.
        pass_end = BaselineMixin._baseline_pass_end(self, current_hour)
        terminal_pass = BaselineMixin._baseline_pass_is_terminal(self, current_hour)

        internal_client_systems = [s for s in systems if s.ip != sys_obj.ip]
        internal_ips = [s.ip for s in internal_client_systems]
        segment = self._get_segment_for_system(sys_obj)
        exposure = segment.exposure if segment else self._get_system_exposure(sys_obj)
        ext_ratio = (
            segment.external_ratio
            if segment is not None and segment.external_ratio is not None
            else 0.6
        )

        ext_pool_size = min(200, max(10, top_level_budget // 10))
        ext_ip_pool = [self._generate_external_web_client_ip(rng) for _ in range(ext_pool_size)]
        ext_ip_weights = [1.0 / (i + 1) for i in range(ext_pool_size)]
        int_ip_weights = [1.0 / (i + 1) for i in range(len(internal_ips))]
        public_hosts = getattr(sys_obj, "public_hostnames", None) or []
        ip_map = getattr(self.activity_generator, "_ip_to_system", {})

        def _choose_client_ip() -> str | None:
            if exposure == "external":
                return rng.choices(ext_ip_pool, weights=ext_ip_weights, k=1)[0]
            if exposure == "both" and rng.random() < ext_ratio:
                return rng.choices(ext_ip_pool, weights=ext_ip_weights, k=1)[0]
            if internal_ips:
                return rng.choices(internal_ips, weights=int_ip_weights, k=1)[0]
            if exposure == "both":
                return rng.choices(ext_ip_pool, weights=ext_ip_weights, k=1)[0]
            return None

        def _profile_restricted_internal_pool(
            profile_name: str,
            profile: dict[str, Any],
        ) -> tuple[list[str], list[float]] | None:
            raw_types = profile.get("source_type_any")
            raw_roles = profile.get("source_role_any")
            type_filter = (
                {str(value).lower() for value in raw_types}
                if isinstance(raw_types, list)
                else set()
            )
            role_filter = (
                {str(value).lower() for value in raw_roles}
                if isinstance(raw_roles, list)
                else set()
            )
            if (
                not type_filter
                and not role_filter
                and (profile_name == "human_browser" or profile.get("kind") == "session")
            ):
                type_filter = {"workstation"}
            if not type_filter and not role_filter:
                return None

            candidates = []
            for candidate in internal_client_systems:
                candidate_type = str(getattr(candidate, "type", "")).lower()
                candidate_roles = {
                    str(role).lower() for role in (getattr(candidate, "roles", None) or [])
                }
                if candidate_type in type_filter or candidate_roles & role_filter:
                    candidates.append(candidate)
            if not candidates:
                return [], []
            ips = [candidate.ip for candidate in candidates]
            weights = [1.0 / (i + 1) for i in range(len(ips))]
            return ips, weights

        def _effective_dst_ip(is_external_client: bool) -> str:
            dispatcher = getattr(self, "dispatcher", None)
            if is_external_client and dispatcher is not None:
                visibility = getattr(dispatcher, "visibility_engine", None)
                real_to_vip = getattr(visibility, "_real_ip_to_vip", None) if visibility else None
                vip = real_to_vip.get(sys_obj.ip) if isinstance(real_to_vip, dict) else None
                if vip:
                    return vip
            return sys_obj.ip

        def _status_message(status: int) -> str:
            return {
                200: "OK",
                204: "No Content",
                206: "Partial Content",
                301: "Moved Permanently",
                302: "Found",
                304: "Not Modified",
                400: "Bad Request",
                401: "Unauthorized",
                403: "Forbidden",
                404: "Not Found",
                405: "Method Not Allowed",
                500: "Internal Server Error",
                503: "Service Unavailable",
            }.get(status, "OK")

        tool_gap = get_timing_window(
            "web.tool_request_gap",
            default_min_ms=120,
            default_max_ms=1500,
            default_position="after",
            default_class="burst_fanout",
        )

        def _tool_gap_ms() -> int:
            if tool_gap.max_ms <= tool_gap.min_ms:
                return tool_gap.min_ms
            return rng.randint(tool_gap.min_ms, tool_gap.max_ms)

        top_level_emitted = 0
        attempts = 0
        while top_level_emitted < top_level_budget and attempts < top_level_budget * 4:
            attempts += 1
            client_ip = _choose_client_ip()
            if client_ip is None:
                break
            is_external_client = not _is_private_ip(client_ip)
            profile_name, profile = self._web_visitor_profile_for_client(
                client_ip,
                is_external=is_external_client,
                rng=rng,
                pick_profile=pick_web_visitor_profile,
            )

            restricted_pool = None
            if not is_external_client:
                restricted_pool = _profile_restricted_internal_pool(profile_name, profile)
            if restricted_pool is not None:
                restricted_ips, restricted_weights = restricted_pool
                if not restricted_ips:
                    continue
                client_ip = rng.choices(restricted_ips, weights=restricted_weights, k=1)[0]
                is_external_client = False

            dst_port = 443 if is_external_client and rng.random() < 0.85 else 80
            dst_service = "ssl" if dst_port == 443 else "http"
            http_host = (
                rng.choice(public_hosts)
                if is_external_client and public_hosts
                else sys_obj.hostname
            )
            client_sys = ip_map.get(client_ip)
            source_os = _get_os_category(client_sys.os) if client_sys is not None else None
            client_os_category = source_os or ("external" if is_external_client else "windows")
            ua_rng = random.Random(
                _stable_seed(
                    f"web_client_ua:{client_ip}:{http_host}:{profile_name}:{client_os_category}"
                )
            )
            chosen_ua = self._source_sticky_browser_user_agent(
                source_system=client_sys,
                src_ip=client_ip,
                os_cat=client_os_category,
                rng=ua_rng,
                profile=profile,
                hostname=http_host,
                domain_tags=("web",),
            )
            base_ts = current_hour + timedelta(seconds=rng.uniform(0, 3599))
            if not self._baseline_pass_admits(current_hour, start=base_ts):
                continue
            effective_dst_ip = _effective_dst_ip(is_external_client)

            if profile.get("kind") == "session":
                browser_close_bound = _BASELINE_BROWSER_CLOSE_HEADROOM.total_seconds()
                if terminal_pass:
                    browser_tls_extension = (
                        tls_completed_extension_headroom_seconds() if dst_service == "ssl" else 0.0
                    )
                    browser_close_bound = self._baseline_network_close_bound_seconds(
                        src_ip=client_ip,
                        dst_ip=effective_dst_ip,
                        proto="tcp",
                        dst_port=dst_port,
                        service=dst_service,
                        requested_duration_max=max(
                            0.0,
                            _BASELINE_BROWSER_CLOSE_HEADROOM.total_seconds()
                            - browser_tls_extension,
                        ),
                        direct_extension_seconds=browser_tls_extension,
                        current_hour=current_hour,
                        # Sensor-clock drift is monotonic in runtime elapsed time.
                        # Evaluate the terminal cutoff at the pass frontier so every
                        # request admitted before it retains this conservative tail.
                        start=pass_end,
                        conn_state="SF",
                        payload_bytes=1,
                    )
                if not self._baseline_pass_admits(
                    current_hour,
                    start=base_ts,
                    end=base_ts + timedelta(seconds=browser_close_bound),
                ):
                    continue
                cache_seen = getattr(self, "_web_static_cache_seen", None)
                if not isinstance(cache_seen, dict):
                    cache_seen = self._web_static_cache_seen = {}
                result = BrowserSessionActionBundle(
                    request=BrowserSessionRequest(
                        src_ip=client_ip,
                        dst_ip=effective_dst_ip,
                        time=base_ts,
                        hostname=http_host,
                        dst_port=dst_port,
                        proto="tcp",
                        service=dst_service,
                        source_system=client_sys,
                        domain_tags=("web",),
                        source_os=client_os_category,
                        browsing_intensity=str(profile.get("browsing_intensity", "normal")),
                        require_browser_like_domain=False,
                        transfer_variant_key=f"{client_ip}:{chosen_ua}:{base_ts.isoformat()}",
                        user_agent=chosen_ua,
                        user_agent_is_generated_default=True,
                        same_host_only=True,
                        page_load_budget=top_level_budget - top_level_emitted,
                        request_body_floor=200,
                        secondary_duration_min=0.03,
                        latest_request_time=(
                            pass_end - timedelta(seconds=browser_close_bound)
                            if terminal_pass
                            else None
                        ),
                        set_current_time=False,
                        source="baseline_web_server_access",
                    ),
                    executor=self.activity_generator,
                    rng=rng,
                    static_cache_seen=cache_seen,
                ).execute_with_result()
                top_level_emitted += result.page_load_count
                continue

            lo, hi = request_count_bounds(profile)
            count = min(top_level_budget - top_level_emitted, rng.randint(lo, hi))
            elapsed_ms = 0
            for request_index in range(count):
                request = pick_profile_request(rng, profile)
                path = str(request.get("path", "/"))
                method = str(request.get("method", "GET"))
                status = int(request.get("status", 200))
                mime = normalize_mime_type_for_path(path, str(request.get("type", "text/html")))
                resp_bytes = (
                    apply_transfer_size_variance(
                        response_size_for_status(status, http_host, path),
                        status_code=status,
                        host=http_host,
                        uri=path,
                        content_type=mime,
                        variant_key=f"{client_ip}:{chosen_ua}",
                    )
                    if status != 200 or is_stable_resource_path(path)
                    else response_size_for_mime(rng, mime)
                )
                request_body_len = rng.randint(100, 5_000) if method == "POST" else 0
                referrer = ""
                if profile.get("referrer_mode") == "same_origin" and rng.random() < 0.35:
                    referrer = f"{'https' if dst_port == 443 else 'http'}://{http_host}/"
                req_ts = base_ts + timedelta(milliseconds=elapsed_ms)
                if request_index < count - 1:
                    elapsed_ms += _tool_gap_ms()
                if terminal_pass:
                    request_close_bound = self._baseline_network_close_bound_seconds(
                        src_ip=client_ip,
                        dst_ip=effective_dst_ip,
                        proto="tcp",
                        dst_port=dst_port,
                        service=dst_service,
                        requested_duration_max=1.5,
                        current_hour=current_hour,
                        start=req_ts,
                        conn_state="SF",
                        payload_bytes=1,
                    )
                    if not self._baseline_pass_admits(
                        current_hour,
                        start=req_ts,
                        end=req_ts + timedelta(seconds=request_close_bound),
                    ):
                        continue
                self.activity_generator.generate_connection(
                    src_ip=client_ip,
                    dst_ip=effective_dst_ip,
                    time=req_ts,
                    dst_port=dst_port,
                    proto="tcp",
                    service=dst_service,
                    duration=rng.uniform(0.01, 1.5),
                    orig_bytes=max(200, request_body_len),
                    resp_bytes=resp_bytes,
                    source_system=client_sys,
                    http=HttpContext(
                        method=method,
                        host=http_host,
                        uri=path,
                        version="1.1",
                        user_agent=chosen_ua,
                        request_body_len=request_body_len,
                        response_body_len=resp_bytes,
                        status_code=status,
                        status_msg=_status_message(status),
                        referrer=referrer,
                        resp_mime_types=response_mime_types_for_status(
                            status,
                            mime,
                            resp_bytes,
                            method=method,
                        ),
                        tags=[],
                    ),
                    hostname=http_host,
                )
                top_level_emitted += 1

    def _reserved_external_web_client_ips(self) -> set[str]:
        """Return external IPs already claimed by scanner or authored activity."""
        reserved: set[str] = set()
        scanner_ips = getattr(self, "_external_scanner_ips", [])
        if isinstance(scanner_ips, (list, tuple, set)):
            reserved.update(
                str(ip) for ip in scanner_ips if isinstance(ip, str) and not _is_private_ip(ip)
            )

        reserved.update(self._external_story_source_ips())
        return reserved

    def _external_story_source_ips(self) -> set[str]:
        """Return explicit external source IPs authored by the scenario."""
        reserved: set[str] = set()
        scenario = getattr(self, "scenario", None)
        for group_name in ("storyline", "red_herrings"):
            group = getattr(scenario, group_name, None)
            if not isinstance(group, list):
                continue
            for event in group:
                specs = getattr(event, "events", None)
                if not isinstance(specs, list):
                    continue
                for spec in specs:
                    source_ip = getattr(spec, "source_ip", None)
                    if isinstance(source_ip, str) and source_ip and not _is_private_ip(source_ip):
                        reserved.add(source_ip)
        return reserved

    def _generate_external_web_client_ip(self, rng: random.Random) -> str:
        """Bind a role-consistent web client without contradictory pool reuse."""

        from evidenceforge.generation.activity.public_identity_profiles import (
            PublicIdentityRegistry,
        )

        registry = getattr(self, "public_identity_registry", None)
        if not isinstance(registry, PublicIdentityRegistry):
            reserved = self._reserved_external_web_client_ips()
            fallback = ""
            for _ in range(1000):
                fallback = self._generate_external_client_ip(rng)
                if fallback not in reserved:
                    return fallback
            return fallback

        role = rng.choices(
            ["human", "crawler", "api_client", "scanner"],
            weights=[70, 8, 7, 5],
            k=1,
        )[0]
        reserved = self._reserved_external_web_client_ips()
        fallback = ""
        for _ in range(1000):
            semantic_key = f"web-client:{role}:{rng.getrandbits(128):032x}"
            binding = registry.bind(
                role,
                semantic_key,
                prefer_fixed=False,
            )
            fallback = binding.ip
            if binding.ip not in reserved:
                bindings = getattr(self, "_public_identity_bindings_by_ip", None)
                if not isinstance(bindings, dict):
                    bindings = {}
                    self._public_identity_bindings_by_ip = bindings
                bindings[binding.ip] = binding
                return binding.ip
        return fallback

    def _reserved_external_outbound_destination_ips(self) -> set[str]:
        """Return public IPs that should not be reused as benign outbound destinations."""
        reserved: set[str] = set()
        scanner_ips = getattr(self, "_external_scanner_ips", [])
        if isinstance(scanner_ips, (list, tuple, set)):
            reserved.update(
                str(ip) for ip in scanner_ips if isinstance(ip, str) and not _is_private_ip(ip)
            )
        reserved.update(self._external_story_source_ips())

        try:
            from evidenceforge.generation.activity.network_params import public_ntp_ips
        except ImportError:
            ntp_ips: list[str] = []
        else:
            ntp_ips = public_ntp_ips()
        reserved.update(str(ip) for ip in ntp_ips if ip and not _is_private_ip(str(ip)))
        return reserved

    def _external_outbound_destination_pool(self) -> tuple[list[str], list[float]]:
        """Return a stable public destination pool disjoint from scanner identities."""
        pool = getattr(self, "_external_outbound_destination_ips", None)
        weights = getattr(self, "_external_outbound_destination_weights", None)
        if isinstance(pool, list) and isinstance(weights, list) and len(pool) == len(weights) > 0:
            return pool, weights

        reserved = self._reserved_external_outbound_destination_ips()
        pool_rng = random.Random(_stable_seed("external_outbound_destination_pool"))
        generated: list[str] = []
        seen: set[str] = set()
        for _ in range(3000):
            candidate = self._generate_external_client_ip(
                pool_rng,
                role="ordinary_responder",
            )
            if candidate in reserved or candidate in seen:
                continue
            seen.add(candidate)
            generated.append(candidate)
            if len(generated) >= 96:
                break

        if not generated:
            generated = [
                ip
                for ip in (
                    "13.236.8.128",
                    "20.205.243.166",
                    "104.16.0.35",
                    "151.101.0.63",
                    "34.104.35.123",
                )
                if ip not in reserved
            ]
        if not generated:
            generated = ["13.236.8.128"]

        generated_weights = [1.0 / (index + 1) for index in range(len(generated))]
        self._external_outbound_destination_ips = generated
        self._external_outbound_destination_weights = generated_weights
        return generated, generated_weights

    def _choose_external_outbound_destination_ip(self, rng: random.Random) -> str:
        """Choose a role-safe external destination for outbound false-positive alerts."""
        ips, weights = self._external_outbound_destination_pool()
        return rng.choices(ips, weights=weights, k=1)[0]

    def _web_visitor_profile_for_client(
        self,
        client_ip: str,
        *,
        is_external: bool,
        rng: random.Random,
        pick_profile: Any,
    ) -> tuple[str, dict[str, Any]]:
        """Return a source-sticky web visitor profile for external clients."""
        if not is_external:
            return pick_profile(rng, is_external=False)

        cache = getattr(self, "_web_external_client_profiles", None)
        if not isinstance(cache, dict):
            cache = {}
            self._web_external_client_profiles = cache

        cached = cache.get(client_ip)
        if cached is None:
            bindings = getattr(self, "_public_identity_bindings_by_ip", None)
            binding = bindings.get(client_ip) if isinstance(bindings, dict) else None
            role_profile_names = {
                "human": "human_browser",
                "crawler": "crawler",
                "api_client": "api_client",
                "scanner": "opportunistic_probe",
            }
            profile_name = role_profile_names.get(getattr(binding, "role", ""))
            from evidenceforge.generation.activity.web_session_profiles import (
                load_web_session_profiles,
            )

            configured = load_web_session_profiles().get("visitor_classes", {})
            profile = configured.get(profile_name) if isinstance(configured, dict) else None
            if isinstance(profile_name, str) and isinstance(profile, dict):
                cached = (profile_name, profile)
            else:
                profile_rng = random.Random(
                    _stable_seed(f"web_external_client_profile:{client_ip}")
                )
                cached = pick_profile(profile_rng, is_external=True)
            cache[client_ip] = cached
        return cached

    def _generate_rsat_sessions(self, current_hour: datetime, rng, local_dt) -> None:
        """Generate correlated RSAT sessions from admin workstations to DCs.

        Produces a temporally-correlated multi-host event sequence for each
        session: mmc.exe + DLL loads on the workstation, type 3 logon + LDAP/RPC
        connections on the DC — all within a tight time window.
        """
        from evidenceforge.generation.activity import _get_os_category
        from evidenceforge.generation.activity.rsat_tools import load_rsat_tools, pick_rsat_tool

        systems = self.scenario.environment.systems
        dcs = [s for s in systems if s.type == "domain_controller"]
        if not dcs:
            return

        workstations = [
            s for s in systems if s.type == "workstation" and _get_os_category(s.os) == "windows"
        ]
        if not workstations:
            return

        if not load_rsat_tools():
            return

        admin_personas = {"sysadmin", "help_desk"}
        admin_users = [
            u
            for u in self.scenario.environment.users
            if u.enabled and (u.persona or "").lower() in admin_personas
        ]
        if not admin_users:
            return

        local_hour = local_dt.hour
        is_business_hours = 8 <= local_hour <= 18
        base_prob = 0.50 if is_business_hours else 0.10
        if rng.random() > base_prob:
            return

        num_sessions = rng.randint(1, 3) if is_business_hours else 1
        pass_end = self._baseline_pass_end(current_hour)

        for _ in range(num_sessions):
            admin = rng.choice(admin_users)
            dc = rng.choice(dcs)
            tool = pick_rsat_tool(rng)

            ws = self._resolve_rsat_workstation(admin, workstations, rng)
            if ws is None:
                continue

            offset = rng.uniform(0, 3599)
            base_time = current_hour + timedelta(seconds=offset)
            aligned_time = self._align_rsat_with_future_workstation_session(
                admin,
                ws,
                base_time,
                pass_end,
                rng,
            )
            if aligned_time is None:
                continue
            base_time = aligned_time
            latest_connection_time = base_time + timedelta(seconds=5)
            network_family_bound = 0.0
            for port_info in tool["target_ports"]:
                port_service = port_info.get("service")
                close_bound = self._baseline_network_close_bound_seconds(
                    src_ip=ws.ip,
                    dst_ip=dc.ip,
                    proto="tcp",
                    dst_port=port_info["port"],
                    service=port_service,
                    requested_duration_max=30.0,
                    current_hour=current_hour,
                    start=latest_connection_time,
                    conn_state="",
                    payload_bytes=1 if port_service is not None else None,
                )
                network_family_bound = max(network_family_bound, 5.0 + close_bound)
            if not self._baseline_pass_admits(
                current_hour,
                start=base_time,
                end=base_time + timedelta(seconds=max(35.0, network_family_bound)),
            ):
                continue
            self.state_manager.set_current_time(base_time)

            logon_id = self._ensure_session_on_system(admin, ws, base_time, rng)

            sessions = self.state_manager.get_sessions_for_user(admin.username)
            ws_session = next(
                (s for s in sessions if s.system == ws.hostname and s.logon_id == logon_id),
                None,
            )
            parent_pid = ws_session.explorer_pid if ws_session and ws_session.explorer_pid else 4

            mmc_time = base_time
            mmc_pid = self.activity_generator.generate_process(
                user=admin,
                system=ws,
                time=mmc_time,
                logon_id=logon_id,
                process_name=r"C:\Windows\System32\mmc.exe",
                command_line=tool["command_line"],
                parent_pid=parent_pid,
            )

            for module in tool.get("loaded_modules", []):
                dll_time = mmc_time + timedelta(seconds=rng.uniform(0.1, 1.5))
                self.state_manager.set_current_time(dll_time)
                self.activity_generator.generate_image_load(
                    user=admin,
                    system=ws,
                    time=dll_time,
                    pid=mmc_pid,
                    image=r"C:\Windows\System32\mmc.exe",
                    dll_path=module["path"],
                    signed=True,
                    signature=module.get("signature", "Microsoft Corporation"),
                    signature_status="Valid",
                )

            dc_logon_time = mmc_time + timedelta(seconds=rng.uniform(0.5, 2.0))
            self.state_manager.set_current_time(dc_logon_time)
            self.activity_generator.generate_logon(
                user=admin,
                system=dc,
                time=dc_logon_time,
                logon_type=3,
                source_ip=ws.ip,
            )

            for port_info in tool["target_ports"]:
                conn_time = mmc_time + timedelta(seconds=rng.uniform(1.0, 5.0))
                self.state_manager.set_current_time(conn_time)
                self.activity_generator.generate_connection(
                    src_ip=ws.ip,
                    dst_ip=dc.ip,
                    time=conn_time,
                    dst_port=port_info["port"],
                    proto="tcp",
                    service=port_info.get("service"),
                    duration=rng.uniform(0.5, 30.0),
                    orig_bytes=rng.randint(500, 5000),
                    resp_bytes=rng.randint(1000, 50000),
                    pid=mmc_pid,
                    source_system=ws,
                )

    def _align_rsat_with_future_workstation_session(
        self,
        user: User,
        system: System,
        base_time: datetime,
        hour_end: datetime,
        rng: random.Random,
    ) -> datetime | None:
        """Move foreground admin work after an already-planned workstation session."""
        if _get_os_category(system.os) != "windows":
            return base_time

        def _as_utc(value: datetime) -> datetime:
            return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

        base_utc = _as_utc(base_time)
        hour_end_utc = _as_utc(hour_end)
        future_sessions = [
            session
            for session in self.state_manager.get_sessions_for_user(user.username)
            if session.system == system.hostname
            and session.logon_type in {2, 10, 11}
            and session.session_kind not in {"network", "service"}
            and base_utc < _as_utc(session.start_time) < hour_end_utc
        ]
        if not future_sessions:
            return base_time

        next_session = min(future_sessions, key=lambda session: _as_utc(session.start_time))
        aligned = _as_utc(next_session.start_time) + timedelta(seconds=rng.uniform(20.0, 90.0))
        if aligned >= hour_end_utc:
            return None
        return aligned

    def _resolve_rsat_workstation(self, admin, workstations, rng):
        """Find the admin's Windows workstation for RSAT sessions."""
        if hasattr(admin, "primary_system") and admin.primary_system:
            match = [s for s in workstations if s.hostname == admin.primary_system]
            if match:
                return match[0]
        assigned = [s for s in workstations if getattr(s, "assigned_user", None) == admin.username]
        if assigned:
            return assigned[0]
        return rng.choice(workstations) if workstations else None

    def _package_maintenance_connection_allowed(
        self,
        system: System,
        hostname: str | None,
        timestamp: datetime,
    ) -> bool:
        """Admit package-repository traffic only inside one stateful refresh window."""
        from evidenceforge.generation.activity.proxy_user_agents import (
            is_package_manager_destination,
        )

        if not is_package_manager_destination(system, hostname):
            return True

        state = getattr(self, "_package_maintenance_windows", None)
        if state is None:
            state = {}
            self._package_maintenance_windows = state
        current = ensure_utc(timestamp)
        active = state.get(system.hostname)
        if active is None:
            state[system.hostname] = (current, current + timedelta(minutes=4))
            return True

        window_start, window_end = active
        if window_start - timedelta(minutes=4) <= current <= window_end:
            state[system.hostname] = (min(window_start, current), max(window_end, current))
            return True
        if current >= window_start + timedelta(hours=12):
            state[system.hostname] = (current, current + timedelta(minutes=4))
            return True
        return False

    def _ambient_registry_write_changes_state(
        self,
        system_hostname: str,
        target: str,
        value: str,
    ) -> bool:
        """Record an ambient registry value only when the modeled state changes."""
        state = getattr(self, "_ambient_registry_state", None)
        if state is None:
            state = {}
            self._ambient_registry_state = state
        key = (system_hostname, target.lower())
        if state.get(key) == value:
            return False
        state[key] = value
        return True
