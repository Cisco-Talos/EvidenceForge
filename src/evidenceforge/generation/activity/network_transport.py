# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Shared transport protocol planning helpers."""

from __future__ import annotations

import logging
import random

from evidenceforge.events.contexts import (
    NetworkTransactionDraft,
)
from evidenceforge.generation.baseline_timing import BaselineTimingPlanner
from evidenceforge.generation.source_timing import (
    SourceTimingPlanningRuntime,
)
from evidenceforge.generation.timing import (
    TimingRuntime,
)
from evidenceforge.models.exceptions import StateError
from evidenceforge.utils.rng import _stable_seed

logger = logging.getLogger(__name__)


def confirmed_service_for_payload(
    service: str,
    *,
    protocol: str,
    history: str,
    orig_bytes: int,
    resp_bytes: int,
    missed_bytes: int,
) -> str:
    """Separate requested service intent from a supported analyzer confirmation."""
    from evidenceforge.generation.activity.network_params import protocol_confirmation_config

    if not service or protocol == "icmp":
        return service
    if orig_bytes + resp_bytes == 0:
        return ""
    if protocol != "tcp" or "S" not in history or "h" not in history or missed_bytes > 0:
        return service
    requirements = protocol_confirmation_config().payload_directions.get(service, [])
    available = {"orig": orig_bytes, "resp": resp_bytes}
    return service if all(available[direction] > 0 for direction in requirements) else ""


def connection_state_distribution(protocol: str) -> list[tuple[str, int, str]]:
    """Read validated transport histories from the active configuration scope."""
    from evidenceforge.config.schemas import TransportHistoryEntry
    from evidenceforge.generation.activity.network_params import load_network_params

    rows = load_network_params()["transport_histories"][protocol]
    return [
        (entry.state, entry.weight, entry.history)
        for row in rows
        for entry in (TransportHistoryEntry.model_validate(row),)
    ]


def native_connection_history(history: str) -> str:
    """Encode each once-only directional class at its first observation."""
    seen: set[str] = set()
    result: list[str] = []
    for marker in history:
        if marker in "aAdDiIqQ":
            if marker in seen:
                continue
            seen.add(marker)
        result.append(marker)
    return "".join(result)


# Compatibility exports; production selection reads the active configuration.
TCP_CONN_STATE_DISTRIBUTION = connection_state_distribution("tcp")
UDP_CONN_STATE_DISTRIBUTION = connection_state_distribution("udp")

_TCP_CONN_ENTRIES = TCP_CONN_STATE_DISTRIBUTION

_TCP_CONN_WEIGHTS = [s[1] for s in TCP_CONN_STATE_DISTRIBUTION]

_TCP_SUCCESS_HISTORY_ENTRIES = [
    (history, weight) for conn_state, weight, history in _TCP_CONN_ENTRIES if conn_state == "SF"
]

_TCP_SUCCESS_HISTORY_WEIGHTS = [weight for _history, weight in _TCP_SUCCESS_HISTORY_ENTRIES]

_UDP_CONN_ENTRIES = UDP_CONN_STATE_DISTRIBUTION

_UDP_CONN_WEIGHTS = [s[1] for s in UDP_CONN_STATE_DISTRIBUTION]


def _tcp_success_history(rng: random.Random) -> str:
    """Choose a plausible Zeek history string for a completed TCP connection."""
    entries = [
        (history, weight)
        for state, weight, history in connection_state_distribution("tcp")
        if state == "SF"
    ]
    return rng.choices(
        [history for history, _weight in entries],
        weights=[weight for _history, weight in entries],
        k=1,
    )[0]


_UDP_OVERHEAD_VALUES = (28, 32, 52, 60, 68)

_UDP_OVERHEAD_WEIGHTS = (93, 5, 1, 0.5, 0.5)

_TCP_OVERHEAD_VALUES = (40, 52, 60, 64)

_TCP_OVERHEAD_WEIGHTS = (10, 75, 10, 5)

_TCP_MSS_BYTES = 1460

_TCP_MSS_VALUES = (1200, 1320, 1360, 1448, 1460)

_TCP_MSS_WEIGHTS = (2, 4, 10, 22, 62)

_TCP_ACK_FLOOR_PAYLOAD_BYTES = 64 * 1024

_CLIENT_FIRST_TCP_PAYLOAD_SERVICES = frozenset(
    {
        "dce_rpc",
        "dns",
        "http",
        "https",
        "kerberos",
        "ldap",
        "ldaps",
        "mssql",
        "postgresql",
        "rdp",
        "smb",
        "ssl",
        "tds",
        "winrm",
    }
)

_CLIENT_FIRST_TCP_PAYLOAD_PORTS = frozenset(
    {
        53,
        80,
        88,
        135,
        389,
        443,
        445,
        464,
        636,
        1433,
        3268,
        3269,
        3389,
        5432,
        5985,
        5986,
        8080,
        8443,
    }
)


def _tcp_service_requires_server_payload_first(service: str | None, dst_port: int) -> bool:
    """Recognize the opening greeting in classic MySQL or cleartext SMTP."""
    normalized = (service or "").strip().lower()
    if normalized == "mysql":
        return True
    if normalized in {"smtp", "ssl,smtp", "smtp,ssl"}:
        return dst_port != 465
    return normalized in {"", "tcp"} and dst_port in {25, 587, 3306}


def _ordered_tcp_greeting_history(net: NetworkTransactionDraft) -> str | None:
    """Place the initial greeting before the client's first application data."""
    history = net.history
    if (
        net.protocol != "tcp"
        or net.conn_state != "SF"
        or not history
        or "S" not in history
        or "h" not in history
        or not _tcp_service_requires_server_payload_first(net.service, net.dst_port)
    ):
        return history
    originator = history.find("D")
    responder = history.find("d")
    if originator < 0 or responder <= originator:
        return history
    return f"{history[:originator]}d{history[originator:responder]}{history[responder + 1 :]}"


def _tcp_effective_mss_bytes(rng: random.Random) -> int:
    """Return a plausible effective TCP MSS for source packet accounting."""
    return rng.choices(_TCP_MSS_VALUES, weights=_TCP_MSS_WEIGHTS, k=1)[0]


def _tcp_payload_segment_count(
    payload_bytes: int | None,
    mss_bytes: int = _TCP_MSS_BYTES,
) -> int:
    """Return the minimum TCP payload segment count for Zeek packet accounting."""
    if payload_bytes is None or payload_bytes <= 0:
        return 0
    effective_mss = max(1, mss_bytes)
    return max(1, (payload_bytes + effective_mss - 1) // effective_mss)


def _tcp_payload_packet_count(payload_bytes: int | None, rng: random.Random) -> int:
    """Return source-visible TCP data packets with MSS and segmentation texture."""
    segments = _tcp_payload_segment_count(payload_bytes, _tcp_effective_mss_bytes(rng))
    if segments <= 0:
        return 0
    if segments >= 8:
        extra_fraction = rng.choices(
            (0.0, 0.001, 0.0025, 0.005, 0.01),
            weights=(35, 20, 20, 15, 10),
            k=1,
        )[0]
        if extra_fraction > 0:
            segments += max(1, int(round(segments * extra_fraction)))
        elif rng.random() < 0.35:
            segments += 1
    return segments


def _tcp_history_packet_counts(history: str | None) -> tuple[int, int, int, int]:
    """Return total and non-data packet markers by Zeek history side."""
    text = history or ""
    orig_total = sum(1 for char in text if char.isupper())
    resp_total = sum(1 for char in text if char.islower())
    orig_control = sum(1 for char in text if char.isupper() and char != "D")
    resp_control = sum(1 for char in text if char.islower() and char != "d")
    return orig_total, resp_total, orig_control, resp_control


def _tcp_packet_counts_from_payload_and_history(
    orig_bytes: int | None,
    resp_bytes: int | None,
    history: str | None,
    rng: random.Random,
) -> tuple[int, int]:
    """Return TCP packet counts including payload segments and visible control packets."""
    orig_total, resp_total, orig_control, resp_control = _tcp_history_packet_counts(history)
    orig_data = _tcp_payload_packet_count(orig_bytes, rng)
    resp_data = _tcp_payload_packet_count(resp_bytes, rng)

    orig_pkts = max(orig_total, orig_data + orig_control) if orig_data else orig_total
    resp_pkts = max(resp_total, resp_data + resp_control) if resp_data else resp_total
    return _apply_tcp_ack_packet_floors(orig_pkts, resp_pkts, orig_bytes, resp_bytes, rng)


def _tcp_payload_bytes_consistent_with_history(
    orig_bytes: int | None,
    resp_bytes: int | None,
    history: str | None,
) -> tuple[int | None, int | None]:
    """Return TCP payload byte counts that agree with Zeek history data markers."""
    if not history or history == "-":
        return orig_bytes, resp_bytes

    normalized_orig = orig_bytes
    normalized_resp = resp_bytes
    if (orig_bytes or 0) > 0 and "D" not in history:
        normalized_orig = 0
    if (resp_bytes or 0) > 0 and "d" not in history:
        normalized_resp = 0
    return normalized_orig, normalized_resp


def _tcp_history_consistent_with_payload(
    history: str | None, orig_bytes: int | None, resp_bytes: int | None
) -> str | None:
    """Remove data observations when canonical directional payload is explicitly zero."""
    if not history or history == "-":
        return history
    absent_markers = ""
    if orig_bytes is not None and orig_bytes <= 0:
        absent_markers += "DT"
    if resp_bytes is not None and resp_bytes <= 0:
        absent_markers += "dt"
    return "".join(marker for marker in history if marker not in absent_markers)


def _tcp_state_supports_application_payload(conn_state: str | None) -> bool:
    """Return whether TCP can carry application data in the observed state."""
    return conn_state in {"SF", "S1", "S2", "S3", "RSTO", "RSTR", "OTH"}


def _tcp_application_exchange_eligible(
    proto: str,
    conn_state: str | None,
    orig_bytes: int | None,
    resp_bytes: int | None,
) -> bool:
    """Admit automatic exchanges without inventing progress for probes or fragments."""
    return proto == "tcp" and (
        conn_state == "SF"
        or (
            conn_state in {"S2", "S3", "RSTO", "RSTR"}
            and (orig_bytes or 0) > 0
            and (resp_bytes or 0) > 0
        )
    )


def _tcp_history_with_application_payload(
    history: str | None, orig_bytes: int | None, resp_bytes: int | None
) -> str | None:
    """Retain known application payload before the observed TCP terminal flags."""
    if not history or history == "-":
        return history
    terminal_index = next(
        (index for index, marker in enumerate(history) if marker in "FfRr"), len(history)
    )
    prefix, terminal = history[:terminal_index], history[terminal_index:]
    if (orig_bytes or 0) > 0 and "D" not in history:
        index = prefix.index("d") if "d" in prefix else len(prefix)
        prefix = f"{prefix[:index]}D{prefix[index:]}"
    if (resp_bytes or 0) > 0 and "d" not in history:
        prefix += "d"
    return prefix + terminal


def _tcp_service_requires_client_payload_first(service: str | None, dst_port: int) -> bool:
    """Return whether responder payload requires prior originator payload."""
    normalized_service = (service or "").strip().lower()
    return not _tcp_service_requires_server_payload_first(service, dst_port) and (
        normalized_service in _CLIENT_FIRST_TCP_PAYLOAD_SERVICES
        or dst_port in _CLIENT_FIRST_TCP_PAYLOAD_PORTS
    )


def _insert_originator_payload_before_responder_payload(history: str) -> str:
    """Add a Zeek originator data marker before the first responder data marker."""
    if "D" in history or "d" not in history:
        return history
    resp_index = history.index("d")
    if resp_index > 0 and history[resp_index - 1] == "A":
        return f"{history[:resp_index]}Da{history[resp_index:]}"
    return f"{history[:resp_index]}D{history[resp_index:]}"


def _client_first_originator_payload_floor(
    service: str | None,
    dst_port: int,
    rng: random.Random,
) -> int:
    """Return a plausible minimum request/client-hello payload for client-first TCP."""
    normalized_service = (service or "").strip().lower()
    if normalized_service in {"ssl", "https"} or dst_port in {443, 8443}:
        return rng.randint(180, 900)
    if normalized_service == "http" or dst_port in {80, 8080}:
        return rng.randint(120, 620)
    if normalized_service in {"smb", "ldap", "ldaps", "kerberos", "dce_rpc", "rdp", "winrm"}:
        return rng.randint(72, 420)
    if normalized_service in {"mssql", "postgresql", "tds"} or dst_port in {
        1433,
        5432,
    }:
        return rng.randint(64, 360)
    if normalized_service == "dns" or dst_port == 53:
        return rng.randint(40, 220)
    return rng.randint(72, 480)


def _enforce_client_first_tcp_payload_order(
    net: NetworkTransactionDraft, rng: random.Random
) -> bool:
    """Ensure client-first TCP responses have visible originator application payload."""
    if (
        net.protocol != "tcp"
        or net.conn_state in {"S0", "REJ", "S1", "SH", "SHR", "OTH"}
        or not _tcp_service_requires_client_payload_first(net.service, net.dst_port)
        or (net.resp_bytes or 0) <= 0
        or "d" not in (net.history or "")
    ):
        return False

    changed = False
    history = net.history or ""
    normalized_history = _insert_originator_payload_before_responder_payload(history)
    if normalized_history != history:
        net.history = normalized_history
        changed = True

    if (net.orig_bytes or 0) <= 0:
        net.orig_bytes = _client_first_originator_payload_floor(net.service, net.dst_port, rng)
        changed = True

    return changed


def _align_tcp_network_payload_with_history(
    net: NetworkTransactionDraft,
    rng: random.Random,
) -> bool:
    """Align TCP payload, packet, and IP-byte fields with Zeek history markers."""
    if net.protocol != "tcp":
        return False
    changed = _enforce_client_first_tcp_payload_order(net, rng)
    orig_bytes, resp_bytes = _tcp_payload_bytes_consistent_with_history(
        net.orig_bytes,
        net.resp_bytes,
        net.history,
    )
    history = _tcp_history_consistent_with_payload(net.history, orig_bytes, resp_bytes)
    history_changed = history != net.history
    if history_changed:
        net.history = history
    if not changed and orig_bytes == net.orig_bytes and resp_bytes == net.resp_bytes:
        # Collapsed native history is not an exhaustive packet list. Keep the
        # physical budget and its independent randomized ACK/options texture.
        return history_changed

    net.orig_bytes = orig_bytes
    net.resp_bytes = resp_bytes
    net.orig_pkts, net.resp_pkts = _tcp_packet_counts_from_payload_and_history(
        net.orig_bytes,
        net.resp_bytes,
        net.history,
        rng,
    )
    net.orig_ip_bytes = _tcp_ip_byte_count(
        net.orig_bytes,
        net.orig_pkts,
        rng,
        retransmitted="T" in (net.history or ""),
    )
    net.resp_ip_bytes = _tcp_ip_byte_count(
        net.resp_bytes,
        net.resp_pkts,
        rng,
        retransmitted="t" in (net.history or ""),
    )
    return True


def _apply_smtp_delivery_packet_floor(
    net: NetworkTransactionDraft, *, established_starttls: bool
) -> None:
    """Fit a modeled SMTP delivery's separated dialogue turns in its TCP ledger."""
    if net.protocol != "tcp" or net.conn_state != "SF" or not net.orig_bytes or not net.resp_bytes:
        return
    _, _, orig_control, resp_control = _tcp_history_packet_counts(net.history)
    # Allow pipelined MAIL/RCPT/DATA. Greeting, EHLO reply, DATA permission
    # and final acceptance remain distinct server turns. A completed STARTTLS
    # exchange adds the upgrade, a handshake flight and a new EHLO exchange.
    additional_turns = 3 if established_starttls else 0
    orig_floor = orig_control + 3 + additional_turns
    resp_floor = resp_control + 4 + additional_turns
    accounting_rng = random.Random(_stable_seed(f"smtp-dialogue-packet-floor:{net.zeek_uid}"))
    if net.orig_pkts < orig_floor:
        net.orig_pkts = orig_floor
        net.orig_ip_bytes = _tcp_ip_byte_count(
            net.orig_bytes, orig_floor, accounting_rng, retransmitted="T" in (net.history or "")
        )
    if net.resp_pkts < resp_floor:
        net.resp_pkts = resp_floor
        net.resp_ip_bytes = _tcp_ip_byte_count(
            net.resp_bytes, resp_floor, accounting_rng, retransmitted="t" in (net.history or "")
        )


def _preserve_explicit_tcp_payload_overrides(
    net: NetworkTransactionDraft,
    *,
    explicit_orig_bytes: int | None,
    explicit_resp_bytes: int | None,
    rng: random.Random,
) -> bool:
    """Re-apply explicit author payload intent after protocol shaping."""
    if net.protocol != "tcp" or net.conn_state != "SF":
        return False

    changed = False
    if explicit_orig_bytes is not None and explicit_orig_bytes > (net.orig_bytes or 0):
        net.orig_bytes = explicit_orig_bytes
        changed = True
    if explicit_resp_bytes is not None and explicit_resp_bytes > (net.resp_bytes or 0):
        net.resp_bytes = explicit_resp_bytes
        changed = True
    if not changed:
        return False

    net.orig_pkts, net.resp_pkts = _tcp_packet_counts_from_payload_and_history(
        net.orig_bytes,
        net.resp_bytes,
        net.history,
        rng,
    )
    net.orig_ip_bytes = _tcp_ip_byte_count(
        net.orig_bytes,
        net.orig_pkts,
        rng,
        retransmitted="T" in (net.history or ""),
    )
    net.resp_ip_bytes = _tcp_ip_byte_count(
        net.resp_bytes,
        net.resp_pkts,
        rng,
        retransmitted="t" in (net.history or ""),
    )
    return True


def _tcp_ip_byte_count(
    payload_bytes: int | None,
    packet_count: int,
    rng: random.Random,
    *,
    overhead_override: int | None = None,
    retransmitted: bool = False,
) -> int:
    """Return MTU-bounded TCP IP-byte accounting with header texture."""
    if packet_count <= 0:
        return 0
    unique_payload = payload_bytes or 0
    repeated_payload = (
        min(
            unique_payload,
            _tcp_effective_mss_bytes(
                random.Random(_stable_seed(f"tcp-retransmission-wire:{rng.getstate()}"))
            ),
        )
        if retransmitted and unique_payload > 0
        else 0
    )
    payload = unique_payload + repeated_payload
    mtu_ceiling = packet_count * 1500
    # IPv4/TCP headers occupy whole 32-bit words. Clamping the IP total
    # to the MTU ceiling independently of an odd payload invents fractional
    # header words; bound only the optional header contribution instead.
    header_capacity = ((mtu_ceiling - payload) // 4) * 4
    if header_capacity < packet_count * 40:
        raise ValueError("TCP packet count cannot contain payload and minimum IP/TCP headers")
    if overhead_override is not None:
        header_bytes = min(packet_count * overhead_override, header_capacity)
        return payload + (header_bytes // 4) * 4
    overhead = rng.choices(_TCP_OVERHEAD_VALUES, weights=_TCP_OVERHEAD_WEIGHTS, k=1)[0]
    option_extra = 0
    if packet_count > 1:
        textured_packets = min(
            packet_count,
            8192,
            max(1, int(round(packet_count * rng.uniform(0.001, 0.018)))),
        )
        max_option_extra = packet_count * (max(_TCP_OVERHEAD_VALUES) - overhead)
        option_extra = min(max_option_extra, textured_packets * rng.choice((4, 8, 12)))
    header_bytes = min(packet_count * overhead + option_extra, header_capacity)
    return payload + (header_bytes // 4) * 4


def _tcp_ack_packet_floor(peer_payload_bytes: int | None, rng: random.Random) -> int:
    """Return a plausible ACK-only packet floor for a peer's large TCP payload."""
    segments = _tcp_payload_segment_count(peer_payload_bytes)
    if segments == 0 or (peer_payload_bytes or 0) < _TCP_ACK_FLOOR_PAYLOAD_BYTES:
        return 0
    ack_every_segments = rng.choices((2, 3, 4), weights=(70, 20, 10), k=1)[0]
    return max(16, (segments + ack_every_segments - 1) // ack_every_segments)


def _apply_tcp_ack_packet_floors(
    orig_pkts: int,
    resp_pkts: int,
    orig_bytes: int | None,
    resp_bytes: int | None,
    rng: random.Random,
) -> tuple[int, int]:
    """Ensure large one-way TCP transfers include plausible reverse ACK packets."""
    orig_ack_floor = _tcp_ack_packet_floor(resp_bytes, rng)
    resp_ack_floor = _tcp_ack_packet_floor(orig_bytes, rng)
    return max(orig_pkts, orig_ack_floor), max(resp_pkts, resp_ack_floor)


_AUTO_WEIRD_ENABLED = False  # weird.log realism is deferred; explicit contexts still render.


def _ephemeral_port(rng: random.Random, os_category: str = "windows") -> int:
    """Generate a random ephemeral port appropriate for the OS.

    Linux uses 32768-60999 (net.ipv4.ip_local_port_range default).
    Windows uses 49152-65535 (IANA dynamic port range).
    """
    if os_category == "linux":
        return rng.randint(32768, 60999)
    return rng.randint(49152, 65535)


def _icmp_echo_payload_size(rng: random.Random, requested: int | None) -> int:
    """Return a varied but source-native ICMP echo payload size."""
    common_sizes = [32, 48, 56, 64, 84, 120, 256, 512, 1024, 1200, 1472]
    weights = [8, 10, 18, 18, 10, 8, 7, 7, 5, 4, 5]
    if requested is not None and 32 <= requested <= 1472:
        return requested
    return rng.choices(common_sizes, weights=weights, k=1)[0]


def _icmp_echo_duration(
    rng: random.Random,
    requested: float | None,
    *,
    timing_runtime: TimingRuntime | SourceTimingPlanningRuntime | None = None,
    stable_id: str = "",
) -> float:
    """Return one runtime-owned ICMP RTT with the legacy mixture support."""
    del rng
    if type(timing_runtime) not in {TimingRuntime, SourceTimingPlanningRuntime}:
        raise StateError("ICMP echo duration requires an injected TimingRuntime")
    if type(stable_id) is not str or not stable_id:
        raise StateError("ICMP echo duration requires a stable connection identity")

    components: tuple[tuple[float, float, float, float], ...] = (
        (0.85, 0.001, 0.012, 0.045),
        (0.15, 0.045, 0.072, 0.145),
    )
    if requested is not None and 0.001 <= requested <= 0.15:
        components = (
            (0.65, requested, requested, requested),
            (0.35 * 0.85, 0.001, 0.012, 0.045),
            (0.35 * 0.15, 0.045, 0.072, 0.145),
        )
    return BaselineTimingPlanner(timing_runtime, source="activity").mixture_seconds(
        relationship_key="activity.icmp.echo_rtt",
        stable_id=stable_id,
        components=components,
        lifecycle_id=stable_id,
        sample_key="rtt",
    )
