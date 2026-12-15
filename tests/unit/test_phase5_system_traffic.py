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

"""Unit tests for Phase 5.4: Background Traffic & System Activity."""

import random
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch
from zoneinfo import ZoneInfo

import pytest

from evidenceforge.generation.activity import ActivityGenerator
from evidenceforge.generation.activity.extra_syslog import (
    filter_syslog_message_entries,
    load_extra_syslog_messages,
    networkmanager_message_timestamp,
    render_extra_syslog_message,
)
from evidenceforge.generation.activity.linux_interfaces import linux_primary_interface
from evidenceforge.generation.activity.system_processes import load_system_processes
from evidenceforge.generation.engine.baseline import (
    BaselineMixin,
    _anonymous_smb_event_offsets,
    _cron_shell_command_line,
    _dc_kerberos_cycle_range,
    _dc_kerberos_tgs_range,
    _extra_syslog_effective_limit,
    _is_kerberos_member_server,
    _is_windows_singleton_service_image,
    _kernel_uptime_stamp,
    _machine_account_ntlm_offset_seconds,
    _machine_account_tgs_gap_ms,
    _pick_dc_kerberos_service,
    _pick_dc_kerberos_target,
    _registry_writer_candidates,
    _resolve_cron_command,
    _windows_background_process_lifetime_seconds,
)
from evidenceforge.generation.network_runtime import NetworkRuntimePointFamily
from evidenceforge.generation.state_manager import StateManager
from evidenceforge.generation.timing import TimingRuntime
from evidenceforge.models import System, User
from evidenceforge.models.exceptions import StateError


@pytest.fixture
def state_manager():
    sm = StateManager()
    sm.set_current_time(datetime(2024, 3, 15, 8, 0, 0, tzinfo=UTC))
    return sm


@pytest.fixture
def mock_emitters():
    return {
        "windows_event_security": Mock(),
        "zeek_conn": Mock(),
        "ecar": Mock(),
        "syslog": Mock(),
    }


@pytest.fixture
def activity_gen(state_manager, mock_emitters):
    return ActivityGenerator(state_manager, mock_emitters)


def test_exchange_system_process_commands_reuse_native_image_paths():
    """Exchange command templates must not retain YAML-escaped separators."""
    catalog = load_system_processes()
    exchange_entries = {
        entry["id"]: entry
        for entries in catalog["system_services"].values()
        for entry in entries
        if entry.get("id", "").startswith("microsoft-exchange-")
    }

    assert set(exchange_entries) == {
        "microsoft-exchange-edge-transport",
        "microsoft-exchange-imap4",
    }
    for entry in exchange_entries.values():
        command = entry["command_templates"][0]
        assert command.split('"', 2)[1] == entry["image"]
        assert r"\\" not in command


def test_kernel_uptime_stamp_tracks_event_timestamp_fraction():
    """Kernel bracket timestamps should be monotonic within a host boot stream."""
    scenario_start = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    first = scenario_start + timedelta(seconds=387.345076)
    second = scenario_start + timedelta(seconds=387.997014)

    first_stamp = _kernel_uptime_stamp(2332800.0, scenario_start, first)
    second_stamp = _kernel_uptime_stamp(2332800.0, scenario_start, second)

    assert first_stamp == "2333187.345076"
    assert second_stamp == "2333187.997014"
    assert float(second_stamp) > float(first_stamp)


def test_anonymous_smb_offsets_require_capability_and_use_sparse_own_cadence(monkeypatch):
    """Anonymous SMB noise is independent of service-logon scaling and target gated."""

    config = SimpleNamespace(
        hourly_probability=1.0,
        events_per_active_hour_min=1,
        events_per_active_hour_max=2,
    )
    monkeypatch.setattr(
        "evidenceforge.generation.engine.baseline.anonymous_smb_baseline_config",
        lambda: config,
    )
    current_hour = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)

    blocked = _anonymous_smb_event_offsets(
        current_hour=current_hour,
        generation_seed=42,
        hostname="MAIL-01",
        supports_smb=False,
    )
    first = _anonymous_smb_event_offsets(
        current_hour=current_hour,
        generation_seed=42,
        hostname="FILE-01",
        supports_smb=True,
    )
    second = _anonymous_smb_event_offsets(
        current_hour=current_hour,
        generation_seed=42,
        hostname="FILE-01",
        supports_smb=True,
    )

    assert blocked == ()
    assert first == second
    assert 1 <= len(first) <= 2
    assert first == tuple(sorted(first))
    assert all(0 <= offset < 3599 for offset in first)


def test_networkmanager_message_timestamp_uses_epoch_time():
    """NetworkManager bracket timestamps should be epoch-style source timestamps."""
    ts = datetime(2024, 3, 18, 12, 8, 39, 757990, tzinfo=UTC)

    assert networkmanager_message_timestamp(ts) == "1710763719.7580"


def test_systemd_resolved_messages_follow_native_feature_state_transitions():
    """Resolver health must degrade then resume the same server with native wording."""
    baseline = object.__new__(BaselineMixin)
    entry = {
        "params": {"degraded_feature_set": ["TCP"]},
        "messages": [
            "Using degraded feature set {degraded_feature_set} instead of UDP+EDNS0 "
            "for DNS server {dns_server}.",
            "Grace period over, resuming full feature set (UDP+EDNS0) for DNS server {dns_server}.",
        ],
    }
    rng = random.Random(3)
    start = datetime(2024, 3, 18, tzinfo=UTC)
    render = baseline._render_systemd_resolved_message
    server = ["10.0.0.1"]

    degraded = render(entry, "APP-01", server, rng, timestamp=start)
    assert render(entry, "APP-01", server, rng, timestamp=start + timedelta(minutes=5)) is None
    resumed = render(entry, "APP-01", server, rng, timestamp=start + timedelta(minutes=6))

    assert "Using degraded feature set UDP" in degraded
    assert "Using degraded feature set TCP" not in degraded
    assert "after transaction" not in degraded
    assert "resuming full feature set (UDP+EDNS0)" in resumed
    assert degraded.rsplit(" ", 1)[-1] == resumed.rsplit(" ", 1)[-1]

    second_start = start + timedelta(minutes=7)
    assert render(entry, "APP-01", server, rng, timestamp=second_start) == degraded
    assert (
        render(entry, "APP-01", server, rng, timestamp=second_start + timedelta(minutes=6)) is None
    )
    assert (
        render(entry, "APP-01", server, rng, timestamp=second_start + timedelta(minutes=11))
        == resumed
    )

    other_start = start + timedelta(minutes=19)
    other_server = ["10.0.0.2"]
    assert render(entry, "APP-01", other_server, rng, timestamp=other_start).endswith("10.0.0.2.")
    assert render(
        entry, "APP-01", other_server, rng, timestamp=other_start + timedelta(minutes=6)
    ).endswith("10.0.0.2.")


def test_windows_singleton_service_image_uses_system_process_catalog():
    """Endpoint service agents marked singleton in config should be recognized."""
    assert _is_windows_singleton_service_image(
        r"C:\Program Files\Palo Alto Networks\GlobalProtect\PanGPS.exe"
    )
    assert not _is_windows_singleton_service_image(
        r"C:\Program Files\Google\Update\GoogleUpdate.exe"
    )


def test_linux_primary_interface_is_stable_per_host(linux_system):
    """Linux interface naming should be host-stable instead of per-message random."""
    first = linux_primary_interface(linux_system)
    second = linux_primary_interface(linux_system)

    assert first == second
    assert first in {"ens160", "ens192", "enp0s3", "eth0", "eno1"}


def test_extra_syslog_interface_templates_use_host_primary_interface(linux_system):
    """Interface-bearing syslog templates should honor the host primary interface."""
    primary_interface = linux_primary_interface(linux_system)

    networkmanager_msg = render_extra_syslog_message(
        {
            "messages": [
                "<info>  [{}] device ({interface}): state change: disconnected -> prepare"
            ],
            "params": {"interface": ["eth0"]},
        },
        random.Random(3),
        positional_value="1710763719.7580",
        values={"interface": primary_interface},
    )
    resolved_msg = render_extra_syslog_message(
        {
            "messages": [
                "Flushed positive cache scope {scope} after DNS server {dns_server} changed features."
            ],
            "params": {"scope": ["eth0", "br0"]},
        },
        random.Random(3),
        positional_value=123456,
        values={"dns_server": "10.0.0.1", "scope": primary_interface},
    )

    assert f"({primary_interface})" in networkmanager_msg
    assert f"scope {primary_interface} " in resolved_msg


def test_multipathd_templates_distinguish_component_paths_from_map_aliases() -> None:
    entry = next(
        candidate for candidate in load_extra_syslog_messages() if candidate["app"] == "multipathd"
    )
    rng = random.Random(19)
    messages = [
        render_extra_syslog_message({**entry, "messages": [template]}, rng, positional_value=0)
        for template in entry["messages"]
    ]

    assert len(messages) == 2
    assert re.fullmatch(r"sd[a-z]+: add missing path", messages[0])
    assert re.fullmatch(r"mpath[a-z]+: remaining active paths: [12]", messages[1])


def test_rsyslog_fd_state_stays_process_local(linux_system):
    """Rsyslog file descriptors should look like small per-process integers."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    rng = random.Random(7)

    fds = [engine._next_rsyslog_fd(linux_system.hostname, rng) for _ in range(12)]

    assert min(fds) >= 4
    assert max(fds) <= 64
    assert fds == sorted(fds)


def test_rsyslog_ambient_health_uses_durable_queue_state(linux_system):
    """Ambient rsyslog rows report evolving state without inventing reloads."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    rng = random.Random(81)
    entry = {
        "app": "rsyslogd",
        "params": {
            "relay_target": ["logrelay01"],
            "queue_name": ["fwdRule1"],
            "worker_count": ["9"],
        },
        "messages": [
            "omfwd: target {relay_target} using disk-assisted queue {queue_name}, "
            "checkpoint {checkpoint}"
        ],
    }
    receiver = System(
        hostname="LOG-01",
        ip="10.0.0.40",
        os="Ubuntu 22.04",
        type="server",
        services=["rsyslog"],
        roles=["log_server"],
    )
    engine.scenario = SimpleNamespace(environment=SimpleNamespace(systems=[linux_system, receiver]))
    route = engine._canonical_syslog_routes()[linux_system.hostname]

    first = engine._render_rsyslog_health_message(entry, linux_system.hostname, rng, route)
    second = engine._render_rsyslog_health_message(entry, linux_system.hostname, rng, route)

    first_checkpoint = int(first.rsplit(" ", 1)[-1])
    second_checkpoint = int(second.rsplit(" ", 1)[-1])
    assert second_checkpoint > first_checkpoint
    assert "target 10.0.0.40" in first
    assert "reload" not in first.lower()
    assert "reload" not in second.lower()


def test_canonical_syslog_routes_use_only_declared_receivers_and_never_self_target():
    """Syslog diagnostics and flows share a stable, capability-gated receiver plan."""
    senders = [
        System(
            hostname=f"APP-{index}",
            ip=f"10.0.1.{index}",
            os="Ubuntu 22.04",
            type="server",
        )
        for index in range(1, 9)
    ]
    receivers = [
        System(
            hostname="FILE-LOG-01",
            ip="10.0.2.21",
            os="Ubuntu 22.04",
            type="server",
            services=["syslog"],
        ),
        System(
            hostname="LOG-MON-01",
            ip="10.0.2.40",
            os="Ubuntu 22.04",
            type="server",
            services=["rsyslog"],
            roles=["log_server"],
        ),
    ]
    engine = type("FakeEngine", (BaselineMixin,), {})()
    engine.scenario = SimpleNamespace(environment=SimpleNamespace(systems=[*senders, *receivers]))

    first = engine._canonical_syslog_routes()
    second = engine._canonical_syslog_routes()

    assert first == second
    assert set(first) == {system.hostname for system in [*senders, *receivers]}
    assert {route.receiver.ip for route in first.values()} == {"10.0.2.21", "10.0.2.40"}
    assert all(route.sender.ip != route.receiver.ip for route in first.values())
    assert {route.protocol for route in first.values()} == {"tcp", "udp"}


def test_syslog_forwarder_identity_uses_seeded_platform_daemon(linux_system):
    """Outbound syslog FLOW attribution uses the live platform forwarding process."""
    windows_system = System(
        hostname="WS-01",
        ip="10.0.1.20",
        os="Windows 11",
        type="workstation",
    )
    engine = type("FakeEngine", (BaselineMixin,), {})()
    engine._system_pids = {
        linux_system.hostname: {"rsyslogd": 741},
        windows_system.hostname: {"svchost_net_svc": 912},
    }

    assert engine._syslog_forwarder_identity(linux_system) == (741, "/usr/sbin/rsyslogd")
    assert engine._syslog_forwarder_identity(windows_system) == (
        912,
        r"C:\Windows\System32\svchost.exe",
    )


def test_rsyslog_health_owns_process_attributed_canonical_transport(linux_system):
    """An rsyslog forwarding-health row first emits its canonical transport."""
    receiver = System(
        hostname="LOG-01",
        ip="10.0.0.40",
        os="Ubuntu 22.04",
        type="server",
        services=["rsyslog"],
        roles=["log_server"],
    )
    engine = type("FakeEngine", (BaselineMixin,), {})()
    engine.scenario = SimpleNamespace(environment=SimpleNamespace(systems=[linux_system, receiver]))
    engine._system_pids = {linux_system.hostname: {"rsyslogd": 741}}
    engine.activity_generator = Mock()
    engine.state_manager = Mock()
    engine._baseline_network_close_bound_seconds = Mock(return_value=6.0)
    engine._baseline_pass_admits = Mock(return_value=True)
    current_hour = datetime(2024, 3, 18, 12, 0, tzinfo=UTC)
    engine.activity_generator.timing_runtime = TimingRuntime(reference_time=current_hour)
    event_time = current_hour + timedelta(minutes=4)
    route = engine._canonical_syslog_routes()[linux_system.hostname]

    emitted = engine._emit_rsyslog_health_transport(
        current_hour=current_hour,
        sender=linux_system,
        time=event_time,
        route=route,
    )

    assert emitted is True
    call = engine.activity_generator.generate_connection.call_args.kwargs
    assert call["src_ip"] == linux_system.ip
    assert call["dst_ip"] == receiver.ip
    assert call["dst_port"] == 514
    assert call["service"] == "syslog"
    assert 0.4 <= call["duration"] <= 6.0
    assert call["pid"] == 741
    assert call["process_image"] == "/usr/sbin/rsyslogd"
    engine.state_manager.set_current_time.assert_called_once_with(event_time)


def test_journald_housekeeping_is_sparse_over_visible_window(linux_system):
    """Journald capacity rows should be housekeeping, not high-frequency filler."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    engine.start_time = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    engine.end_time = engine.start_time + timedelta(hours=6)
    engine._machine_ids = {linux_system.hostname: "0123456789abcdef0123456789abcdef"}

    schedule = engine._journald_housekeeping_schedule(linux_system, random.Random(5))

    assert len(schedule) <= 3
    capacity_rows = [message for _time, message in schedule if " Journal (" in message]
    assert len(capacity_rows) <= 1
    if len(schedule) > 1:
        gaps = [
            (later[0] - earlier[0]).total_seconds()
            for earlier, later in zip(schedule, schedule[1:], strict=False)
        ]
        assert min(gaps) >= 3600


def test_emit_journald_housekeeping_emits_each_scheduled_row_once(linux_system):
    """Hourly baseline passes should not duplicate journald housekeeping rows."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    engine.start_time = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    engine.end_time = engine.start_time + timedelta(hours=6)
    engine._machine_ids = {linux_system.hostname: "0123456789abcdef0123456789abcdef"}
    engine.activity_generator = Mock()
    sys_pids = {"journald": 410}

    for hour in range(6):
        current = engine.start_time + timedelta(hours=hour)
        engine._emit_journald_housekeeping(linux_system, current, random.Random(hour), sys_pids)
        engine._emit_journald_housekeeping(linux_system, current, random.Random(hour), sys_pids)

    schedule = engine._journald_housekeeping_schedule(linux_system, random.Random(5))
    assert engine.activity_generator.generate_syslog_event.call_count == len(schedule)


def test_polkit_desktop_agent_messages_are_workstation_only(linux_system):
    """Server-role Linux hosts should not emit GNOME/KDE polkit agent churn."""
    entries = load_extra_syslog_messages()

    server_entries = filter_syslog_message_entries(
        entries,
        is_rhel_like=False,
        host_roles=["database"],
        system_type="server",
    )
    workstation_entries = filter_syslog_message_entries(
        entries,
        is_rhel_like=False,
        host_roles=["workstation"],
        system_type="workstation",
    )

    server_polkit_messages = [
        message
        for entry in server_entries
        if entry["app"] == "polkitd"
        for message in entry["messages"]
    ]
    workstation_polkit_messages = [
        message
        for entry in workstation_entries
        if entry["app"] == "polkitd"
        for message in entry["messages"]
    ]

    assert server_polkit_messages
    assert not any("Authentication Agent" in message for message in server_polkit_messages)
    assert any("Authentication Agent" in message for message in workstation_polkit_messages)


def test_polkit_messages_use_low_session_and_bus_values(linux_system, state_manager):
    """Polkit payloads should not contain random six-digit sessions or bus IDs."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    engine.state_manager = state_manager
    entry = next(item for item in load_extra_syslog_messages() if item["app"] == "polkitd")
    rng = random.Random(11)
    timestamp = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)

    messages = [
        engine._render_polkit_syslog_message(
            entry,
            rng,
            system=linux_system,
            timestamp=timestamp + timedelta(seconds=i),
        )
        for i in range(20)
    ]

    session_ids = [
        int(match.group(1))
        for message in messages
        if (match := re.search(r"unix-session:(\d+)", message))
    ]
    bus_ids = [
        int(match.group(1)) for message in messages if (match := re.search(r":1\.(\d+)", message))
    ]
    process_ids = [
        int(match.group(1))
        for message in messages
        if (match := re.search(r"unix-process:(\d+):", message))
    ]
    process_start_ticks = [
        int(match.group(1))
        for message in messages
        if (match := re.search(r"unix-process:\d+:(\d+)", message))
    ]

    assert session_ids
    assert max(session_ids) < 1000
    assert bus_ids
    assert max(bus_ids) < 1000
    assert len(set(bus_ids)) > 4
    assert process_ids
    assert min(process_ids) >= 300
    assert process_start_ticks
    assert set(process_start_ticks).isdisjoint({0, 1000, 2000})
    assert min(process_start_ticks) > 10_000
    assert len(set(process_start_ticks)) > 4


def test_polkit_action_messages_pair_action_with_source_native_program(linux_system, state_manager):
    """Polkit authorization rows should not mix unrelated actions and binaries."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    engine.state_manager = state_manager
    entry = next(item for item in load_extra_syslog_messages() if item["app"] == "polkitd")
    rng = random.Random(19)
    timestamp = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    allowed_paths = {
        "org.freedesktop.systemd1.manage-units": {
            "/usr/bin/systemctl",
            "/usr/bin/loginctl",
        },
        "org.freedesktop.login1.reboot": {
            "/usr/bin/systemctl",
            "/usr/bin/loginctl",
        },
        "org.freedesktop.packagekit.system-update": {
            "/usr/lib/packagekit/packagekitd",
            "/usr/bin/pkcon",
        },
        "org.freedesktop.NetworkManager.settings.modify.system": {
            "/usr/bin/nmcli",
            "/usr/sbin/NetworkManager",
        },
        "org.freedesktop.timedate1.set-timezone": {
            "/usr/bin/timedatectl",
        },
    }

    messages = [
        engine._render_polkit_syslog_message(
            {**entry, "messages": [message]},
            rng,
            system=linux_system,
            timestamp=timestamp + timedelta(seconds=idx),
        )
        for idx, message in enumerate(entry["messages"])
        if "action {action_id}" in message
    ]

    assert messages
    for message in messages:
        action = re.search(r"action ([^ ]+)", message).group(1)
        path = re.search(r"\[([^]]+)\]", message)
        if path is not None:
            assert path.group(1) in allowed_paths[action]


def test_polkit_timezone_mutation_is_workstation_only_and_single_use(linux_system, state_manager):
    """Baseline timezone mutation is never a recurring server-side action."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    engine.state_manager = state_manager
    engine._scenario_tz = ZoneInfo("America/New_York")
    entry = {
        "params": {"action_id": ["org.freedesktop.timedate1.set-timezone"]},
    }
    rng = random.Random(7)

    action, process = engine._polkit_action_profile_for_system(entry, rng, linux_system)

    assert action == "org.freedesktop.systemd1.manage-units"
    assert process == "/usr/bin/systemctl"

    workstation = linux_system.model_copy(update={"type": "workstation"})
    action, process = engine._polkit_action_profile_for_system(entry, rng, workstation)
    command = engine._polkit_action_command_line(action, process, rng, workstation)
    next_action, next_process = engine._polkit_action_profile_for_system(entry, rng, workstation)

    assert command.startswith("/usr/bin/timedatectl set-timezone ")
    assert not command.endswith(" America/New_York")
    assert engine._linux_effective_timezones[workstation.hostname] in command
    assert next_action == "org.freedesktop.systemd1.manage-units"
    assert next_process == "/usr/bin/systemctl"


def test_polkit_action_messages_materialize_companion_process(linux_system, state_manager):
    """Polkit action rows should reference endpoint-visible command processes."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    engine.state_manager = state_manager
    engine.start_time = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    engine.activity_generator = Mock()
    engine.activity_generator.generate_process.return_value = 4242
    engine.activity_generator.ensure_linux_visible_shell_parent.return_value = 3131
    engine.activity_generator._user_model_for_username.return_value = User(
        username="deploy",
        full_name="Deploy User",
        email="deploy@example.com",
    )
    engine._polkit_action_profile = lambda _entry, _rng: (
        "org.freedesktop.packagekit.system-update",
        "/usr/bin/pkcon",
    )
    entry = next(item for item in load_extra_syslog_messages() if item["app"] == "polkitd")
    template = next(message for message in entry["messages"] if "action {action_id}" in message)
    rng = random.Random(29)
    timestamp = datetime(2024, 3, 18, 12, 5, 0, tzinfo=UTC)

    message = engine._render_polkit_syslog_message(
        {**entry, "messages": [template]},
        rng,
        system=linux_system,
        timestamp=timestamp,
        sys_pids={"systemd": 1, "dbus": 412},
    )

    assert "unix-process:4242:" in message
    call = engine.activity_generator.generate_process.call_args.kwargs
    assert call["system"] is linux_system
    assert call["process_name"] in message
    assert call["parent_pid"] == 3131
    assert call["user"].username == "deploy"
    assert call["time"] < timestamp
    assert call["source_visible_by"] == timestamp
    assert engine.activity_generator.reserve_linux_foreground_process_start.called
    assert (
        engine.activity_generator.ensure_linux_visible_shell_parent.call_args.kwargs[
            "source_visible_by"
        ]
        == timestamp
    )
    assert (
        engine.activity_generator.ensure_linux_visible_shell_parent.call_args.kwargs[
            "existing_only"
        ]
        is True
    )


def test_polkit_cli_rejection_does_not_bootstrap_parent_or_schedule_termination(
    linux_system, state_manager, mock_emitters
):
    """A bounded polkit child rejection must leave process state and evidence unchanged."""
    from evidenceforge.generation.engine import GenerationEngine

    engine = object.__new__(GenerationEngine)
    engine.state_manager = state_manager
    engine.start_time = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    engine._system_pids = {}

    pids: dict[str, int] = {}
    engine._seed_linux_process_tree(linux_system, pids)
    engine._system_pids[linux_system.hostname] = pids
    activity_generator = ActivityGenerator(state_manager, mock_emitters)
    activity_generator._system_pids = engine._system_pids
    engine.activity_generator = activity_generator

    before_processes = tuple(
        (process.pid, process.image, process.start_time)
        for process in state_manager.get_processes_on_system(linux_system.hostname)
    )
    before_emits = {name: emitter.emit.call_count for name, emitter in mock_emitters.items()}

    pid = engine._materialize_polkit_action_process(
        system=linux_system,
        timestamp=datetime(2024, 3, 18, 12, 5, 0, tzinfo=UTC),
        action_id="org.freedesktop.packagekit.system-update",
        process_path="/usr/bin/pkcon",
        subject_user="deploy",
        rng=random.Random(31),
        sys_pids=pids,
    )

    after_processes = tuple(
        (process.pid, process.image, process.start_time)
        for process in state_manager.get_processes_on_system(linux_system.hostname)
    )
    assert pid is None
    assert after_processes == before_processes
    assert {
        name: emitter.emit.call_count for name, emitter in mock_emitters.items()
    } == before_emits


def test_polkit_cli_pid_zero_rejection_never_schedules_unowned_termination(
    linux_system, state_manager
):
    """The process reject sentinel must not cross the canonical termination boundary."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    engine.state_manager = state_manager
    engine.start_time = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    engine.activity_generator = Mock()
    engine.activity_generator.ensure_linux_visible_shell_parent.return_value = 3131
    engine.activity_generator.generate_process.return_value = 0
    engine.activity_generator._user_model_for_username.return_value = User(
        username="deploy",
        full_name="Deploy User",
        email="deploy@example.com",
    )
    engine._schedule_foreground_process_termination = Mock()

    pid = engine._materialize_polkit_action_process(
        system=linux_system,
        timestamp=datetime(2024, 3, 18, 12, 5, 0, tzinfo=UTC),
        action_id="org.freedesktop.packagekit.system-update",
        process_path="/usr/bin/pkcon",
        subject_user="deploy",
        rng=random.Random(31),
        sys_pids={"systemd": 1, "dbus": 412},
    )

    assert pid is None
    engine._schedule_foreground_process_termination.assert_not_called()


def test_polkit_authorization_plan_keeps_subject_and_authentication_coherent(
    linux_system, state_manager
):
    """Polkit owner and authentication identities come from one authorization plan."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    engine.state_manager = state_manager
    engine._polkit_action_profile_for_system = lambda _entry, _rng, _system: (
        "org.freedesktop.systemd1.manage-units",
        "/usr/bin/systemctl",
    )
    entry = {"params": {"subject_user": ["deploy"]}}

    success = engine._plan_polkit_authorization(
        entry,
        random.Random(43),
        linux_system,
        "Operator successfully authenticated for action {action_id}",
    )
    assert success.subject_user == "deploy"
    assert success.authentication_user == "root"

    engine._polkit_action_profile_for_system = lambda _entry, _rng, _system: (
        "org.freedesktop.login1.reboot",
        "/usr/bin/systemctl",
    )
    failure = engine._plan_polkit_authorization(
        entry,
        random.Random(47),
        linux_system,
        "Operator successfully authenticated for action {action_id}",
    )
    assert failure.subject_user == "deploy"
    assert failure.authentication_user == "deploy"
    assert "failed to authenticate" in failure.template


def test_polkit_resident_networkmanager_reuses_root_daemon_without_duplicate(
    linux_system, state_manager, mock_emitters
):
    """A defensive daemon subject must reuse the seeded root process, never a user duplicate."""
    from evidenceforge.generation.engine import GenerationEngine

    engine = object.__new__(GenerationEngine)
    engine.state_manager = state_manager
    engine.start_time = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    engine._system_pids = {}

    pids: dict[str, int] = {}
    engine._seed_linux_process_tree(linux_system, pids)
    engine._system_pids[linux_system.hostname] = pids
    activity_generator = ActivityGenerator(state_manager, mock_emitters)
    activity_generator._system_pids = engine._system_pids
    engine.activity_generator = activity_generator

    pid = engine._materialize_polkit_action_process(
        system=linux_system,
        timestamp=datetime(2024, 3, 18, 12, 5, 0, tzinfo=UTC),
        action_id="org.freedesktop.NetworkManager.settings.modify.system",
        process_path="/usr/sbin/NetworkManager",
        subject_user="deploy",
        rng=random.Random(37),
        sys_pids=pids,
    )

    assert pid == pids["networkmanager"]
    daemon = state_manager.get_process(linux_system.hostname, pid)
    assert daemon is not None
    assert daemon.username == "root"
    assert daemon.parent_pid == pids["systemd"]
    assert not any(
        call.args[0].process is not None
        and call.args[0].process.image == "/usr/sbin/NetworkManager"
        for call in mock_emitters["ecar"].emit.call_args_list
    )


def test_polkit_cli_companion_process_uses_visible_user_shell(
    linux_system, state_manager, mock_emitters
):
    """Foreground polkit CLI tools should not appear as direct PID 1/systemd children."""
    from evidenceforge.generation.engine import GenerationEngine

    engine = object.__new__(GenerationEngine)
    engine.state_manager = state_manager
    engine.start_time = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    engine._system_pids = {}

    pids: dict[str, int] = {}
    engine._seed_linux_process_tree(linux_system, pids)
    engine._system_pids[linux_system.hostname] = pids

    activity_generator = ActivityGenerator(state_manager, mock_emitters)
    activity_generator._system_pids = engine._system_pids
    engine.activity_generator = activity_generator

    timestamp = datetime(2024, 3, 18, 12, 5, 0, tzinfo=UTC)
    user = activity_generator._user_model_for_username("deploy")
    assert user is not None
    shell_pid = activity_generator.ensure_linux_visible_shell_parent(
        user=user,
        target_system=linux_system,
        activity_time=timestamp - timedelta(seconds=5),
    )
    assert shell_pid is not None
    pid = engine._materialize_polkit_action_process(
        system=linux_system,
        timestamp=timestamp,
        action_id="org.freedesktop.systemd1.manage-units",
        process_path="/usr/bin/systemctl",
        subject_user="deploy",
        rng=random.Random(31),
        sys_pids=pids,
    )

    emitted_events = [call.args[0] for call in mock_emitters["ecar"].emit.call_args_list]
    create_event = next(
        event
        for event in emitted_events
        if event.event_type == "process_create"
        and event.process is not None
        and event.process.image == "/usr/bin/systemctl"
    )
    terminate_event = next(
        event
        for event in emitted_events
        if event.event_type == "process_terminate"
        and event.process is not None
        and event.process.pid == pid
    )
    shell_create_event = next(
        event
        for event in emitted_events
        if event.event_type == "process_create"
        and event.process is not None
        and event.process.pid == create_event.process.parent_pid
    )

    assert pid is not None
    assert shell_create_event.source_timing is not None
    assert create_event.source_timing is not None
    shell_ecar_create_time = next(
        source_time
        for key, source_time in shell_create_event.source_timing.source_times.items()
        if key.startswith("source.ecar_process_create|")
    )
    process_ecar_create_time = next(
        source_time
        for key, source_time in create_event.source_timing.source_times.items()
        if key.startswith("source.ecar_process_create|")
    )
    assert create_event.auth.username == "deploy"
    assert create_event.process.parent_image == "/bin/bash"
    assert create_event.process.parent_pid != 1
    assert shell_create_event.auth.username == "deploy"
    assert shell_ecar_create_time < process_ecar_create_time <= timestamp
    assert terminate_event.timestamp > create_event.timestamp
    assert create_event.identity_plan is not None
    assert terminate_event.identity_plan is not None
    process_identity = state_manager.get_process_identity(linux_system.hostname, pid)
    assert process_identity is not None
    assert create_event.identity_plan.subject == process_identity
    assert terminate_event.identity_plan.subject == process_identity


def test_polkit_reboot_action_is_explicitly_unsuccessful(
    linux_system, state_manager, mock_emitters
):
    """Generic reboot attempts should not imply a successful host reboot lifecycle."""
    from evidenceforge.generation.engine import GenerationEngine

    engine = object.__new__(GenerationEngine)
    engine.state_manager = state_manager
    engine.start_time = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    engine._system_pids = {}

    pids: dict[str, int] = {}
    engine._seed_linux_process_tree(linux_system, pids)
    engine._system_pids[linux_system.hostname] = pids

    activity_generator = ActivityGenerator(state_manager, mock_emitters)
    activity_generator._system_pids = engine._system_pids
    engine.activity_generator = activity_generator
    engine._polkit_action_profile = lambda _entry, _rng: (
        "org.freedesktop.login1.reboot",
        "/usr/bin/loginctl",
    )

    entry = next(item for item in load_extra_syslog_messages() if item["app"] == "polkitd")
    templates = [message for message in entry["messages"] if "action {action_id}" in message]
    timestamp = datetime(2024, 3, 18, 12, 5, 0, tzinfo=UTC)

    messages = [
        engine._render_polkit_syslog_message(
            {**entry, "messages": [template]},
            random.Random(41 + index),
            system=linux_system,
            timestamp=timestamp + timedelta(seconds=index),
            sys_pids=pids,
        )
        for index, template in enumerate(templates)
    ]

    emitted_events = [call.args[0] for call in mock_emitters["ecar"].emit.call_args_list]
    reboot_commands = [
        event
        for event in emitted_events
        if event.event_type == "process_create"
        and event.process is not None
        and event.process.image == "/usr/bin/loginctl"
    ]

    assert messages
    assert all("org.freedesktop.login1.reboot" in message for message in messages)
    assert all("successfully authenticated" not in message for message in messages)
    assert all(" is authorized for action " not in message for message in messages)
    assert all(
        "failed to authenticate" in message or "is not authorized" in message
        for message in messages
    )
    assert reboot_commands
    assert all(
        event.process.command_line == "/usr/bin/loginctl reboot" for event in reboot_commands
    )


def test_windows_scheduled_task_selector_honors_per_host_window_caps(win_system):
    """Capped maintenance tasks should not repeat after one visible-window selection."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    entry = {
        "image": r"C:\Windows\System32\cleanmgr.exe",
        "command_templates": ["cleanmgr.exe /autoclean /d C:"],
        "parent": "svchost_local_system",
        "max_per_host_window": 1,
        "cooldown_hours": 24,
        "weight": 1,
    }
    timestamp = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)

    with patch(
        "evidenceforge.generation.activity.system_processes.get_scheduled_task_entries",
        return_value=[entry],
    ):
        first = engine._select_windows_scheduled_task(
            system=win_system,
            rng=random.Random(1),
            time=timestamp,
        )
        second = engine._select_windows_scheduled_task(
            system=win_system,
            rng=random.Random(2),
            time=timestamp + timedelta(hours=2),
        )

    assert first == (
        r"C:\Windows\System32\cleanmgr.exe",
        "cleanmgr.exe /autoclean /d C:",
        "svchost_local_system",
    )
    assert second is None


def test_windows_maintenance_lifetimes_are_executable_specific():
    """Flagged maintenance tools should have bounded source-native runtimes."""
    rng = random.Random(31)

    compat_samples = [
        _windows_background_process_lifetime_seconds(
            r"C:\Windows\System32\CompatTelRunner.exe",
            "CompatTelRunner.exe -m:appraiser.dll -f:DoScheduledTelemetryRun",
            rng,
        )
        for _ in range(40)
    ]
    cleanmgr_samples = [
        _windows_background_process_lifetime_seconds(
            r"C:\Windows\System32\cleanmgr.exe",
            "cleanmgr.exe /autoclean /d C:",
            rng,
        )
        for _ in range(40)
    ]

    assert all(sample is not None and sample <= 900 for sample in compat_samples)
    assert all(sample is not None and sample <= 1500 for sample in cleanmgr_samples)


def test_dbus_bus_state_stays_source_native(linux_system):
    """D-Bus bus suffixes should stay in a realistic low integer regime."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    rng = random.Random(13)

    bus_ids = [engine._next_dbus_bus_id(linux_system.hostname, rng) for _ in range(20)]

    assert min(bus_ids) >= 12
    assert max(bus_ids) < 1000
    assert bus_ids == sorted(bus_ids)


def test_dbus_extra_syslog_is_window_capped():
    """Generic D-Bus activation noise should stay sparse per host window."""
    dbus = next(entry for entry in load_extra_syslog_messages() if entry["app"] == "dbus-daemon")

    assert dbus["max_per_host_window"] <= 8
    assert dbus["weight"] <= 1


def test_ambient_sudo_limits_are_stable_host_conditioned_and_below_ceiling(linux_system):
    """A safety ceiling must not become an identical target across Linux hosts."""
    entry = {"app": "sudo", "messages": ["COMMAND={sudo_command}"], "max_per_host_window": 18}
    window_start = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    systems = [
        linux_system.model_copy(
            update={
                "hostname": f"LINUX-{index:02d}",
                "type": "server" if index < 9 else "workstation",
                "roles": ["web_server"] if index % 2 else ["database"],
            }
        )
        for index in range(14)
    ]

    first = [_extra_syslog_effective_limit(system, entry, window_start) for system in systems]
    second = [_extra_syslog_effective_limit(system, entry, window_start) for system in systems]

    assert first == second
    assert all(0 <= count <= 18 for count in first)
    assert len(set(first)) >= 5
    assert sum(count == 18 for count in first) <= 2


def test_non_sudo_extra_syslog_limits_remain_literal(linux_system):
    """Host-conditioned sudo admission must not change sibling program caps."""
    entry = {"app": "dbus-daemon", "messages": ["activated"], "max_per_host_window": 8}

    assert (
        _extra_syslog_effective_limit(
            linux_system,
            entry,
            datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC),
        )
        == 8
    )


def test_unattended_upgrade_limits_are_host_conditioned(linux_system):
    """Unattended-upgrade caps must not become identical fleet-wide quotas."""
    entry = {
        "app": "unattended-upgr",
        "messages": ["Checking", "No packages"],
        "max_per_host_window": 8,
    }
    window_start = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    systems = [
        linux_system.model_copy(
            update={
                "hostname": f"LINUX-UPGRADE-{index:02d}",
                "type": "server",
                "roles": ["web_server"] if index % 2 else ["mail_server"],
            }
        )
        for index in range(16)
    ]

    first = [_extra_syslog_effective_limit(system, entry, window_start) for system in systems]
    second = [_extra_syslog_effective_limit(system, entry, window_start) for system in systems]

    assert first == second
    assert all(0 <= count <= 8 for count in first)
    assert len(set(first)) >= 3
    assert sum(count == 8 for count in first) <= 2


def test_package_maintenance_uses_one_refresh_window_per_host(linux_system):
    """Successful repository traffic clusters once instead of restarting minutes later."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    first = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)

    assert engine._package_maintenance_connection_allowed(
        linux_system,
        "security.ubuntu.com",
        first,
    )
    assert engine._package_maintenance_connection_allowed(
        linux_system,
        "archive.ubuntu.com",
        first + timedelta(minutes=2),
    )
    assert not engine._package_maintenance_connection_allowed(
        linux_system,
        "security.ubuntu.com",
        first + timedelta(minutes=6),
    )
    assert engine._package_maintenance_connection_allowed(
        linux_system,
        "security.ubuntu.com",
        first + timedelta(hours=12),
    )
    assert engine._package_maintenance_connection_allowed(
        linux_system,
        "api.github.com",
        first + timedelta(minutes=7),
    )


def test_ambient_registry_noise_emits_only_state_changes():
    """Repeated writes of an unchanged ambient value are suppressed."""
    engine = type("FakeEngine", (BaselineMixin,), {})()
    target = r"HKLM\SOFTWARE\Policies\Example\Enabled"

    assert engine._ambient_registry_write_changes_state("WS-01", target, "DWORD (0x1)")
    assert not engine._ambient_registry_write_changes_state("WS-01", target, "DWORD (0x1)")
    assert engine._ambient_registry_write_changes_state("WS-01", target, "DWORD (0x0)")
    assert engine._ambient_registry_write_changes_state("WS-02", target, "DWORD (0x1)")


def test_anacron_lifecycle_emits_once_per_host_day(linux_system):
    """Anacron syslog should be a coherent daily run, not random repeated fragments."""
    engine = type("FakeEngine", (object,), {})()
    engine.activity_generator = Mock()
    engine.activity_generator.generate_system_process.return_value = 1_920_117
    engine.start_time = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    engine.end_time = datetime(2024, 3, 18, 18, 0, 0, tzinfo=UTC)
    engine._scenario_tz = None
    engine._emit_anacron_lifecycle = BaselineMixin._emit_anacron_lifecycle.__get__(
        engine,
        type(engine),
    )
    ts = datetime(2024, 3, 18, 12, 16, 58, tzinfo=UTC)

    engine._emit_anacron_lifecycle(
        linux_system,
        ts - timedelta(hours=2),
        random.Random(5),
        {"anacron": 13517},
    )
    engine._emit_anacron_lifecycle(linux_system, ts, random.Random(7), {"anacron": 13517})
    engine._emit_anacron_lifecycle(
        linux_system,
        ts + timedelta(hours=1),
        random.Random(9),
        {"anacron": 13517},
    )

    calls = engine.activity_generator.generate_syslog_event.call_args_list
    messages = [call.kwargs["message"] for call in calls]
    times = [call.kwargs["time"] for call in calls]

    assert len(messages) == 5
    assert messages[0] == "Anacron 2.3 started on 2024-03-18"
    assert all("cron.weekly" not in message for message in messages)
    assert messages[-1] == "Normal exit (1 job run)"
    assert times == sorted(times)
    assert {call.kwargs["pid"] for call in calls} == {1_920_117}
    engine.activity_generator.generate_system_process.assert_called_once_with(
        system=linux_system,
        time=ts,
        process_name="/usr/sbin/anacron",
        command_line="/usr/sbin/anacron -s",
        parent_pid=1,
        username="root",
        emit_linux_syslog=False,
        concurrency_group_id="anacron:LNX-01:2024-03-18",
    )
    termination = engine.activity_generator.generate_system_process_termination
    termination.assert_called_once()
    assert termination.call_args.kwargs["pid"] == 1_920_117
    assert termination.call_args.kwargs["time"] > times[-1]


def test_cron_schedule_emits_shell_and_workload_process_tree(linux_system):
    """Cron schedules should not render shell syntax as the cron daemon image."""
    engine = type("FakeEngine", (object,), {})()
    engine.state_manager = Mock()
    engine.activity_generator = Mock()
    engine.activity_generator.generate_system_process.side_effect = [41200, 41201, 41202]
    engine._emit_scheduled_event = BaselineMixin._emit_scheduled_event.__get__(
        engine,
        type(engine),
    )
    ts = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    sched = {
        "service": "debian-sa1",
        "type": "cron",
        "cron_user": "sysstat",
        "cron_commands": {
            "debian": "command -v debian-sa1 > /dev/null && debian-sa1 1 1",
        },
    }

    engine._emit_scheduled_event(
        sched,
        linux_system,
        ts,
        random.Random(3),
        {"cron": 1337},
        False,
    )

    process_calls = engine.activity_generator.generate_system_process.call_args_list
    supervisor, shell, workload = (call.kwargs for call in process_calls)
    assert supervisor["process_name"] == "/usr/sbin/cron"
    assert supervisor["parent_pid"] == 1337
    assert supervisor["username"] == "root"
    assert shell["process_name"] == "/bin/sh"
    assert shell["command_line"] == _cron_shell_command_line(
        "command -v debian-sa1 > /dev/null && debian-sa1 1 1"
    )
    assert shell["parent_pid"] == 41200
    assert shell["username"] == "sysstat"
    assert workload["process_name"] == "/usr/lib/sysstat/debian-sa1"
    assert workload["command_line"] == "debian-sa1 1 1"
    assert workload["parent_pid"] == 41201
    assert supervisor["time"] < shell["time"] < workload["time"]
    assert all(not call.kwargs["emit_linux_syslog"] for call in process_calls)
    assert supervisor["concurrency_group_id"].startswith("cron:")
    assert len({call.kwargs["concurrency_group_id"] for call in process_calls}) == 1
    syslog_call = engine.activity_generator.generate_syslog_event.call_args
    assert syslog_call.kwargs["app_name"] == "CRON"
    assert syslog_call.kwargs["pid"] == 41201
    assert syslog_call.kwargs["message"] == (
        "(sysstat) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)"
    )
    assert syslog_call.kwargs["time"].microsecond % 1000 != 0
    term_calls = engine.activity_generator.generate_system_process_termination.call_args_list
    assert [call.kwargs["pid"] for call in term_calls] == [41202, 41201, 41200]
    assert {call.kwargs["concurrency_group_id"] for call in term_calls} == {
        process_calls[0].kwargs["concurrency_group_id"]
    }
    assert term_calls[0].kwargs["time"] >= ts + timedelta(seconds=1)
    assert (
        term_calls[0].kwargs["time"] < term_calls[1].kwargs["time"] < term_calls[2].kwargs["time"]
    )


def test_cron_schedule_ignores_configured_slot_jitter(linux_system):
    """Cron jobs stay minute-aligned even if legacy config carries slot jitter."""
    engine = type("FakeEngine", (object,), {})()
    engine._emit_scheduled_event = Mock()
    engine._generate_scheduled_tasks = BaselineMixin._generate_scheduled_tasks.__get__(
        engine,
        type(engine),
    )
    current_hour = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    sched = {
        "service": "debian-sa1",
        "type": "cron",
        "frequency": "30min",
        "typical_hour": 0,
        "jitter_minutes": 8,
        "slot_jitter_seconds": 45,
        "slot_skip_probability": 1.0,
        "distro": "debian",
        "cron_user": "sysstat",
        "cron_commands": {"debian": "debian-sa1 1 1"},
    }

    with patch("evidenceforge.generation.engine.baseline._load_systemd_schedules") as load:
        load.return_value = [sched]
        engine._generate_scheduled_tasks(
            current_hour,
            linux_system,
            random.Random(11),
            {"cron": 1337},
            False,
            False,
        )

    fire_times = [call.args[2] for call in engine._emit_scheduled_event.call_args_list]
    assert len(fire_times) == 2
    assert all(fire_time.second == 0 for fire_time in fire_times)
    assert all(fire_time.microsecond == 0 for fire_time in fire_times)


def test_ten_minute_cron_schedule_uses_host_phased_minute_slots(linux_system):
    """Ten-minute cron work keeps one minute-aligned phase throughout each hour."""
    engine = type("FakeEngine", (object,), {})()
    engine._emit_scheduled_event = Mock()
    engine._generate_scheduled_tasks = BaselineMixin._generate_scheduled_tasks.__get__(
        engine,
        type(engine),
    )
    current_hour = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    rng = random.Random(11)
    initial_rng_state = rng.getstate()
    sched = {
        "service": "debian-sa1",
        "type": "cron",
        "frequency": "10min",
        "typical_hour": 0,
        "typical_minute": 5,
        "jitter_minutes": 2,
        "distro": "debian",
        "cron_user": "sysstat",
        "cron_commands": {"debian": "debian-sa1 1 1"},
    }

    with patch("evidenceforge.generation.engine.baseline._load_systemd_schedules") as load:
        load.return_value = [sched]
        engine._generate_scheduled_tasks(
            current_hour,
            linux_system,
            rng,
            {"cron": 1337},
            False,
            False,
        )

    fire_times = [call.args[2] for call in engine._emit_scheduled_event.call_args_list]
    assert len(fire_times) == 6
    assert [right - left for left, right in zip(fire_times, fire_times[1:], strict=False)] == [
        timedelta(minutes=10)
    ] * 5
    assert all(fire_time.minute % 10 in {5, 6} for fire_time in fire_times)
    assert all(fire_time.second == 0 and fire_time.microsecond == 0 for fire_time in fire_times)
    assert rng.getstate() == initial_rng_state


def test_systemd_timer_preserves_configured_slot_skipping(linux_system):
    """Removing cron gaps must not disable modeled skipping for systemd timers."""
    engine = type("FakeEngine", (object,), {})()
    engine._emit_scheduled_event = Mock()
    engine._generate_scheduled_tasks = BaselineMixin._generate_scheduled_tasks.__get__(
        engine,
        type(engine),
    )
    current_hour = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    sched = {
        "service": "php-sessionclean",
        "type": "systemd_timer",
        "frequency": "30min",
        "typical_hour": 0,
        "jitter_minutes": 5,
        "slot_skip_probability": 1.0,
        "distro": "debian",
    }

    with patch("evidenceforge.generation.engine.baseline._load_systemd_schedules") as load:
        load.return_value = [sched]
        engine._generate_scheduled_tasks(
            current_hour,
            linux_system,
            random.Random(11),
            {"systemd": 1},
            False,
            False,
        )

    engine._emit_scheduled_event.assert_not_called()


def test_linux_background_profiles_are_host_stable_and_fleet_diverse():
    """Persistent hardware texture should vary by host, never by message draw."""
    engine = type("FakeEngine", (object,), {})()
    engine._linux_background_host_profile = BaselineMixin._linux_background_host_profile.__get__(
        engine,
        type(engine),
    )
    entry = next(entry for entry in load_extra_syslog_messages() if entry["app"] == "irqbalance")

    first = engine._linux_background_host_profile(entry, "LNX-01")
    repeated = engine._linux_background_host_profile(entry, "LNX-01")
    fleet = {
        tuple(sorted(engine._linux_background_host_profile(entry, f"LNX-{index:02d}").items()))
        for index in range(1, 9)
    }

    assert first == repeated
    assert {"irq", "device", "cpu", "numa_node", "affinity_mask", "moved"} <= first.keys()
    assert len(fleet) > 1


def test_systemd_resolved_host_budget_and_episode_binding(linux_system):
    """Resolver degradation is budgeted per host and recovery keeps its DNS server."""
    engine = type("FakeEngine", (object,), {})()
    engine._render_systemd_resolved_message = (
        BaselineMixin._render_systemd_resolved_message.__get__(
            engine,
            type(engine),
        )
    )
    entry = next(
        entry for entry in load_extra_syslog_messages() if entry["app"] == "systemd-resolved"
    )
    systems = [
        linux_system.model_copy(update={"hostname": f"LNX-{index:02d}"}) for index in range(8)
    ]
    limits = {
        _extra_syslog_effective_limit(system, entry, datetime(2024, 3, 18, tzinfo=UTC))
        for system in systems
    }

    start = datetime(2024, 3, 18, tzinfo=UTC)
    degraded = engine._render_systemd_resolved_message(
        entry, "LNX-01", ["10.0.0.53", "10.0.0.54"], random.Random(1), timestamp=start
    )
    recovered = engine._render_systemd_resolved_message(
        entry,
        "LNX-01",
        ["10.0.0.53", "10.0.0.54"],
        random.Random(999),
        timestamp=start + timedelta(minutes=6),
    )
    degraded_server = degraded.rsplit(" ", 1)[-1].rstrip(".")
    recovered_server = recovered.rsplit(" ", 1)[-1].rstrip(".")

    assert len(limits) > 1
    assert limits <= {2, 4, 6}
    assert "degraded feature set" in degraded
    assert "resuming full feature set" in recovered
    assert degraded_server == recovered_server


def test_cron_schedule_without_slot_jitter_stays_minute_aligned(linux_system):
    """Unconfigured cron schedules still render on cron-like minute boundaries."""
    engine = type("FakeEngine", (object,), {})()
    engine._emit_scheduled_event = Mock()
    engine._generate_scheduled_tasks = BaselineMixin._generate_scheduled_tasks.__get__(
        engine,
        type(engine),
    )
    current_hour = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    sched = {
        "service": "debian-sa1",
        "type": "cron",
        "frequency": "30min",
        "typical_hour": 0,
        "jitter_minutes": 8,
        "distro": "debian",
        "cron_user": "sysstat",
        "cron_commands": {"debian": "debian-sa1 1 1"},
    }

    with patch("evidenceforge.generation.engine.baseline._load_systemd_schedules") as load:
        load.return_value = [sched]
        engine._generate_scheduled_tasks(
            current_hour,
            linux_system,
            random.Random(11),
            {"cron": 1337},
            False,
            False,
        )

    fire_times = [call.args[2] for call in engine._emit_scheduled_event.call_args_list]
    assert len(fire_times) == 2
    assert all(fire_time.second == 0 for fire_time in fire_times)
    assert all(fire_time.microsecond == 0 for fire_time in fire_times)


def test_scheduled_tasks_execute_in_timestamp_order_not_config_order(linux_system):
    """Scheduled process state should follow occurrence time across task definitions."""
    engine = type("FakeEngine", (object,), {})()
    engine._emit_scheduled_event = Mock()
    engine._generate_scheduled_tasks = BaselineMixin._generate_scheduled_tasks.__get__(
        engine,
        type(engine),
    )
    current_hour = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    later_systemd_task = {
        "service": "php-sessionclean",
        "type": "systemd_timer",
        "frequency": "daily",
        "typical_hour": 12,
        "jitter_minutes": 1,
        "distro": "debian",
    }
    earlier_cron_task = {
        "service": "debian-sa1",
        "type": "cron",
        "frequency": "daily",
        "typical_hour": 12,
        "jitter_minutes": 1,
        "distro": "debian",
        "cron_user": "sysstat",
        "cron_commands": {"debian": "debian-sa1 1 1"},
    }

    with patch("evidenceforge.generation.engine.baseline._load_systemd_schedules") as load:
        load.return_value = [later_systemd_task, earlier_cron_task]
        engine._generate_scheduled_tasks(
            current_hour,
            linux_system,
            random.Random(11),
            {"cron": 1337, "systemd": 1},
            False,
            False,
        )

    calls = engine._emit_scheduled_event.call_args_list
    assert [call.args[0]["service"] for call in calls] == [
        "debian-sa1",
        "php-sessionclean",
    ]
    assert [call.args[2] for call in calls] == sorted(call.args[2] for call in calls)


def test_resolve_cron_command_rejects_non_string_overlay_values():
    """Cron command resolution should reject malformed truthy non-string values."""
    assert _resolve_cron_command({"all": True}, is_rhel_like=False) is None
    assert _resolve_cron_command({"debian": ["sa1", "1", "1"]}, is_rhel_like=False) is None
    assert _resolve_cron_command({"rhel": {"cmd": "sa1 1 1"}}, is_rhel_like=True) is None


def test_resolve_cron_command_trims_and_selects_distro_specific_value():
    """Cron command resolution should select and trim valid string commands."""
    resolved = _resolve_cron_command(
        {"all": "  fallback  ", "debian": "  debian-sa1 1 1  "},
        is_rhel_like=False,
    )
    assert resolved == "debian-sa1 1 1"


@pytest.fixture
def win_system():
    return System(hostname="WKS-01", ip="10.0.10.1", os="Windows 10", type="workstation")


@pytest.fixture
def linux_system():
    return System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")


@pytest.fixture
def timestamp():
    return datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)


class TestWindowsProcessTreeSeeding:
    """Test that Windows system process tree is seeded correctly."""

    def test_hkcu_registry_writers_require_desktop_user(self):
        """HKCU noise should not be attributed to SYSTEM-owned background helpers."""
        sys_pids = {"explorer": 2000, "runtime_broker": 2100, "search_indexer": 2200}

        no_desktop_candidates = _registry_writer_candidates(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer",
            sys_pids,
            desktop_user=None,
        )
        desktop_candidates = _registry_writer_candidates(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer",
            sys_pids,
            desktop_user="alice",
        )

        assert no_desktop_candidates == []
        assert desktop_candidates
        assert {candidate[2] for candidate in desktop_candidates} == {"alice"}

    def test_windows_tree_has_correct_hierarchy(self, state_manager, win_system):
        """After seeding, services.exe children include svchost instances."""
        from evidenceforge.generation.engine import GenerationEngine

        # Seed the tree directly via the method
        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}

        pids: dict[str, int] = {}
        engine._seed_windows_process_tree(win_system, pids)

        # Verify key processes exist
        assert "smss" in pids
        assert "services" in pids
        assert "lsass" in pids
        assert "svchost_netsvcs" in pids
        assert "msmpeng" in pids
        assert "dwm" in pids

    def test_windows_tree_has_min_svchost_instances(self, state_manager, win_system):
        """Windows should have at least 7 svchost instances."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}

        pids: dict[str, int] = {}
        engine._seed_windows_process_tree(win_system, pids)

        svchost_count = sum(1 for k in pids if k.startswith("svchost_"))
        assert svchost_count >= 7, f"Only {svchost_count} svchost instances"

    def test_services_is_parent_of_svchost(self, state_manager, win_system):
        """svchost instances should be children of services.exe."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}

        pids: dict[str, int] = {}
        engine._seed_windows_process_tree(win_system, pids)

        # Check parent of a svchost
        svchost_pid = pids["svchost_netsvcs"]
        proc = state_manager.get_process(win_system.hostname, svchost_pid)
        assert proc is not None
        assert proc.parent_pid == pids["services"]

    def test_scheduler_children_have_native_parentage_and_host_scoped_identity(
        self, state_manager, win_system
    ):
        """Task engines share Schedule ownership but not a fleet-wide task GUID."""
        from evidenceforge.generation.engine import GenerationEngine

        first_engine = object.__new__(GenerationEngine)
        first_engine.state_manager = state_manager
        first_engine._system_pids = {}
        first_engine.scenario = SimpleNamespace(
            environment=SimpleNamespace(service_accounts=["svc_backup"])
        )
        first_pids: dict[str, int] = {}
        first_engine._seed_windows_process_tree(win_system, first_pids)

        taskeng = state_manager.get_process(win_system.hostname, first_pids["taskeng"])
        taskhostw = state_manager.get_process(win_system.hostname, first_pids["taskhostw"])
        assert taskeng is not None
        assert taskhostw is not None
        assert taskeng.parent_pid == first_pids["svchost_schedule"]
        assert taskhostw.parent_pid == first_pids["svchost_schedule"]
        assert re.fullmatch(r"taskeng\.exe \{[0-9A-F-]{36}\}", taskeng.command_line)

        other_state = StateManager()
        other_state.set_current_time(datetime(2024, 3, 15, 8, 0, tzinfo=UTC))
        other_system = win_system.model_copy(update={"hostname": "WKS-02", "ip": "10.0.10.2"})
        second_engine = object.__new__(GenerationEngine)
        second_engine.state_manager = other_state
        second_engine._system_pids = {}
        second_engine.scenario = SimpleNamespace(
            environment=SimpleNamespace(service_accounts=["svc_backup"])
        )
        second_pids: dict[str, int] = {}
        second_engine._seed_windows_process_tree(other_system, second_pids)
        other_taskeng = other_state.get_process(other_system.hostname, second_pids["taskeng"])

        assert other_taskeng is not None
        assert other_taskeng.command_line != taskeng.command_line

    def test_lsass_is_child_of_wininit(self, state_manager, win_system):
        """lsass.exe should be child of wininit.exe (not services.exe)."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}

        pids: dict[str, int] = {}
        engine._seed_windows_process_tree(win_system, pids)

        lsass_proc = state_manager.get_process(win_system.hostname, pids["lsass"])
        assert lsass_proc is not None
        assert lsass_proc.parent_pid == pids["wininit"]

    def test_no_events_emitted_during_seeding(self, state_manager, win_system, mock_emitters):
        """Seeding should not emit any log events."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}

        pids: dict[str, int] = {}
        engine._seed_windows_process_tree(win_system, pids)

        # No emitters should have been called
        for emitter in mock_emitters.values():
            assert not emitter.emit_event.called


class TestLinuxProcessTreeSeeding:
    """Test that Linux system process tree is seeded correctly."""

    def test_linux_tree_has_systemd_children(self, state_manager, linux_system):
        """After seeding, systemd children include sshd, cron, rsyslogd."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}

        pids: dict[str, int] = {}
        engine._seed_linux_process_tree(linux_system, pids)

        assert "systemd" in pids
        assert "sshd" in pids
        assert "cron" in pids
        assert "rsyslogd" in pids
        assert "dbus" in pids
        assert "journald" in pids

    def test_all_daemons_are_children_of_systemd(self, state_manager, linux_system):
        """All daemons should be direct children of PID 1 (systemd)."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}

        pids: dict[str, int] = {}
        engine._seed_linux_process_tree(linux_system, pids)

        systemd_pid = pids["systemd"]
        sshd_pid = pids["sshd"]
        for name, pid in pids.items():
            if name == "systemd":
                continue
            proc = state_manager.get_process(linux_system.hostname, pid)
            assert proc is not None
            if name == "bash":
                # bash is a child of sshd (login shell), not systemd
                assert proc.parent_pid == sshd_pid, (
                    f"bash parent is {proc.parent_pid}, expected sshd ({sshd_pid})"
                )
            else:
                assert proc.parent_pid == systemd_pid, (
                    f"{name} parent is {proc.parent_pid}, expected {systemd_pid}"
                )

    def test_rsyslogd_runs_as_syslog_user(self, state_manager, linux_system):
        """rsyslogd should run as syslog user, not root."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}

        pids: dict[str, int] = {}
        engine._seed_linux_process_tree(linux_system, pids)

        rsyslogd = state_manager.get_process(linux_system.hostname, pids["rsyslogd"])
        assert rsyslogd.username == "syslog"

    def test_samba_capability_seeds_profiled_smbd_listener(
        self, state_manager, linux_system
    ) -> None:
        """Only Linux SMB servers should receive the persistent smbd master."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}
        host_world = Mock()
        host_world.supports.return_value = True
        engine.world_model = Mock(hosts={linux_system.hostname: host_world})
        engine._system_service_defaults = {linux_system.hostname: ["samba"]}

        pids: dict[str, int] = {}
        engine._seed_linux_process_tree(linux_system, pids)

        smbd = state_manager.get_process(linux_system.hostname, pids["smbd"])
        assert smbd is not None
        assert pids["smbd_master"] == pids["smbd"]
        assert smbd.parent_pid == pids["systemd"]
        assert smbd.image == "/usr/sbin/smbd"
        assert smbd.command_line == "/usr/sbin/smbd --foreground --no-process-group"
        assert smbd.username == "root"

    def test_dbus_runs_as_messagebus(self, state_manager, linux_system):
        """dbus-daemon should run as messagebus user."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}

        pids: dict[str, int] = {}
        engine._seed_linux_process_tree(linux_system, pids)

        dbus = state_manager.get_process(linux_system.hostname, pids["dbus"])
        assert dbus.username == "messagebus"

    def test_rhel_uses_crond(self, state_manager):
        """RHEL/CentOS should use crond, not cron."""
        from evidenceforge.generation.engine import GenerationEngine

        rhel_system = System(hostname="RHEL-01", ip="10.0.10.3", os="Linux CentOS 9", type="server")
        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}

        pids: dict[str, int] = {}
        engine._seed_linux_process_tree(rhel_system, pids)

        cron_proc = state_manager.get_process(rhel_system.hostname, pids["cron"])
        assert "crond" in cron_proc.image


class TestGenerateSystemProcess:
    """Test system process generation method in ActivityGenerator."""

    def test_emits_windows_4688(
        self, activity_gen, win_system, timestamp, state_manager, mock_emitters
    ):
        state_manager.set_current_time(timestamp)
        # Create a parent first
        parent_pid = state_manager.create_process(
            win_system.hostname,
            4,
            r"C:\Windows\System32\services.exe",
            "services.exe",
            "SYSTEM",
            "System",
        )
        activity_gen.generate_system_process(
            system=win_system,
            time=timestamp,
            process_name=r"C:\Windows\System32\svchost.exe",
            command_line="svchost.exe -k netsvcs -p -s Schedule",
            parent_pid=parent_pid,
            username="SYSTEM",
        )
        assert mock_emitters["windows_event_security"].emit.called
        event = mock_emitters["windows_event_security"].emit.call_args[0][0]
        assert event.event_type == "system_process_create"
        assert event.auth.username == "SYSTEM"

    def test_emits_linux_syslog(
        self, activity_gen, linux_system, timestamp, state_manager, mock_emitters
    ):
        state_manager.set_current_time(timestamp)
        parent_pid = state_manager.create_process(
            linux_system.hostname, 0, "/usr/sbin/cron", "/usr/sbin/cron -f", "root", "System"
        )
        activity_gen.generate_system_process(
            system=linux_system,
            time=timestamp,
            process_name="/usr/sbin/logrotate",
            command_line="/usr/sbin/logrotate /etc/logrotate.conf",
            parent_pid=parent_pid,
            username="root",
        )
        assert mock_emitters["syslog"].emit.called

    def test_emits_ecar(self, activity_gen, win_system, timestamp, state_manager, mock_emitters):
        state_manager.set_current_time(timestamp)
        parent_pid = state_manager.create_process(
            win_system.hostname,
            4,
            r"C:\Windows\System32\services.exe",
            "services.exe",
            "SYSTEM",
            "System",
        )
        activity_gen.generate_system_process(
            system=win_system,
            time=timestamp,
            process_name=r"C:\Windows\System32\taskhostw.exe",
            command_line="taskhostw.exe /Run",
            parent_pid=parent_pid,
            username="SYSTEM",
        )
        ecar_calls = [
            c
            for c in mock_emitters["ecar"].emit.call_args_list
            if c[0][0].event_type == "system_process_create"
        ]
        assert len(ecar_calls) >= 1

    def test_reuses_active_singleton_windows_service_process(
        self, activity_gen, win_system, timestamp, state_manager, mock_emitters
    ):
        """Singleton Windows services should not overlap as independent processes."""
        state_manager.set_current_time(timestamp)
        parent_pid = state_manager.create_process(
            win_system.hostname,
            4,
            r"C:\Windows\System32\services.exe",
            "services.exe",
            "SYSTEM",
            "System",
        )

        first_pid = activity_gen.generate_system_process(
            system=win_system,
            time=timestamp,
            process_name=r"C:\Windows\System32\spoolsv.exe",
            command_line="spoolsv.exe",
            parent_pid=parent_pid,
            username="SYSTEM",
        )
        second_pid = activity_gen.generate_system_process(
            system=win_system,
            time=timestamp + timedelta(minutes=10),
            process_name=r"C:\Windows\System32\spoolsv.exe",
            command_line="spoolsv.exe",
            parent_pid=parent_pid,
            username="SYSTEM",
        )

        assert second_pid == first_pid
        security_creates = [
            c
            for c in mock_emitters["windows_event_security"].emit.call_args_list
            if c[0][0].event_type == "system_process_create"
            and c[0][0].process.image.endswith("spoolsv.exe")
        ]
        assert len(security_creates) == 1

    def test_reuses_cataloged_exchange_singleton_service_processes(
        self, activity_gen, win_system, timestamp, state_manager, mock_emitters
    ):
        """Exchange SCM services keep one canonical live process per host and service."""
        state_manager.set_current_time(timestamp)
        parent_pid = state_manager.create_process(
            win_system.hostname,
            4,
            r"C:\Windows\System32\services.exe",
            "services.exe",
            "SYSTEM",
            "System",
        )
        services = (
            (
                r"C:\Program Files\Microsoft\Exchange Server\V15\Bin\EdgeTransport.exe",
                r'"C:\Program Files\Microsoft\Exchange Server\V15\Bin\EdgeTransport.exe" -service',
            ),
            (
                r"C:\Program Files\Microsoft\Exchange Server\V15\Bin\Microsoft.Exchange.Imap4.exe",
                r'"C:\Program Files\Microsoft\Exchange Server\V15\Bin\Microsoft.Exchange.Imap4.exe"',
            ),
        )

        for process_name, command_line in services:
            first_pid = activity_gen.generate_system_process(
                system=win_system,
                time=timestamp,
                process_name=process_name,
                command_line=command_line,
                parent_pid=parent_pid,
                username="SYSTEM",
            )
            reused_pid = activity_gen.generate_system_process(
                system=win_system,
                time=timestamp + timedelta(minutes=10),
                process_name=process_name,
                command_line=command_line,
                parent_pid=parent_pid,
                username="SYSTEM",
            )

            assert reused_pid == first_pid

        exchange_creates = [
            call[0][0]
            for call in mock_emitters["windows_event_security"].emit.call_args_list
            if call[0][0].event_type == "system_process_create"
            and "\\Microsoft\\Exchange Server\\" in call[0][0].process.image
        ]
        assert len(exchange_creates) == 2

    def test_reuses_named_svchost_service_but_not_other_services(
        self, activity_gen, win_system, timestamp, state_manager, mock_emitters
    ):
        """Each `svchost -s` service name owns at most one active process."""
        state_manager.set_current_time(timestamp)
        parent_pid = state_manager.create_process(
            win_system.hostname,
            4,
            r"C:\Windows\System32\services.exe",
            "services.exe",
            "SYSTEM",
            "System",
        )

        schedule_pid = activity_gen.generate_system_process(
            system=win_system,
            time=timestamp,
            process_name=r"C:\Windows\System32\svchost.exe",
            command_line="svchost.exe -k netsvcs -p -s Schedule",
            parent_pid=parent_pid,
            username="SYSTEM",
        )
        reused_schedule_pid = activity_gen.generate_system_process(
            system=win_system,
            time=timestamp + timedelta(minutes=10),
            process_name=r"C:\Windows\System32\svchost.exe",
            command_line="svchost.exe -k netsvcs -p -s Schedule",
            parent_pid=parent_pid,
            username="SYSTEM",
        )
        bits_pid = activity_gen.generate_system_process(
            system=win_system,
            time=timestamp + timedelta(minutes=15),
            process_name=r"C:\Windows\System32\svchost.exe",
            command_line="svchost.exe -k netsvcs -p -s BITS",
            parent_pid=parent_pid,
            username="SYSTEM",
        )

        assert reused_schedule_pid == schedule_pid
        assert bits_pid != schedule_pid
        service_creates = [
            call[0][0]
            for call in mock_emitters["windows_event_security"].emit.call_args_list
            if call[0][0].event_type == "system_process_create"
            and call[0][0].process.image.endswith("svchost.exe")
        ]
        assert [event.process.command_line for event in service_creates] == [
            "svchost.exe -k netsvcs -p -s Schedule",
            "svchost.exe -k netsvcs -p -s BITS",
        ]

    def test_stale_cleanup_preserves_catalog_singleton_service_agents(
        self, win_system, timestamp, state_manager
    ):
        """Generic stale cleanup should not stop long-running singleton service agents."""
        engine = type(
            "FakeEngine",
            (BaselineMixin,),
            {
                "_find_actor": lambda self, actor_name: User(
                    username=actor_name,
                    full_name=actor_name,
                    email=f"{actor_name.lower()}@example.test",
                    enabled=True,
                )
            },
        )()
        engine.scenario = type(
            "Scenario",
            (),
            {"environment": type("Environment", (), {"systems": [win_system]})()},
        )()
        engine.state_manager = state_manager
        engine.activity_generator = Mock()
        engine._system_pids = {win_system.hostname: {}}

        state_manager.set_current_time(timestamp - timedelta(hours=4))
        services_pid = state_manager.create_process(
            win_system.hostname,
            4,
            r"C:\Windows\System32\services.exe",
            "services.exe",
            "SYSTEM",
            "System",
            logon_id="0x3e7",
        )
        agent_pid = state_manager.create_process(
            win_system.hostname,
            services_pid,
            r"C:\Program Files\Palo Alto Networks\GlobalProtect\PanGPS.exe",
            "PanGPS.exe",
            "SYSTEM",
            "System",
            logon_id="0x3e7",
        )

        engine._terminate_stale_processes(timestamp)

        assert state_manager.get_process(win_system.hostname, agent_pid) is not None
        engine.activity_generator.generate_process_termination.assert_not_called()

    def test_singleton_windows_service_reuse_ignores_noncanonical_future_process(
        self, activity_gen, win_system, timestamp, state_manager, mock_emitters
    ):
        """Singleton service reuse should not select attacker-like future user processes."""
        state_manager.set_current_time(timestamp)
        parent_pid = state_manager.create_process(
            win_system.hostname,
            4,
            r"C:\Windows\System32\services.exe",
            "services.exe",
            "SYSTEM",
            "System",
        )
        state_manager.set_current_time(timestamp + timedelta(hours=1))
        rogue_pid = state_manager.create_process(
            win_system.hostname,
            4,
            r"C:\Users\Public\spoolsv.exe",
            r"C:\Users\Public\spoolsv.exe",
            "bob",
            "Medium",
        )
        mock_emitters["windows_event_security"].reset_mock()

        returned_pid = activity_gen.generate_system_process(
            system=win_system,
            time=timestamp + timedelta(minutes=10),
            process_name=r"C:\Windows\System32\spoolsv.exe",
            command_line="spoolsv.exe",
            parent_pid=parent_pid,
            username="SYSTEM",
        )

        assert returned_pid != rogue_pid
        returned_proc = state_manager.get_process(win_system.hostname, returned_pid)
        assert returned_proc is not None
        assert returned_proc.image == r"C:\Windows\System32\spoolsv.exe"
        assert returned_proc.username == "SYSTEM"
        assert returned_proc.start_time == timestamp + timedelta(minutes=10)
        security_creates = [
            c[0][0]
            for c in mock_emitters["windows_event_security"].emit.call_args_list
            if c[0][0].event_type == "system_process_create"
            and c[0][0].process.image == r"C:\Windows\System32\spoolsv.exe"
        ]
        assert len(security_creates) == 1
        assert security_creates[0].process.pid == returned_pid

    def test_singleton_windows_service_reuse_accepts_canonical_future_process(
        self, activity_gen, win_system, timestamp, state_manager, mock_emitters
    ):
        """Singleton service reuse should be stable when generation visits time out of order."""
        state_manager.set_current_time(timestamp)
        parent_pid = state_manager.create_process(
            win_system.hostname,
            4,
            r"C:\Windows\System32\services.exe",
            "services.exe",
            "SYSTEM",
            "System",
        )
        state_manager.set_current_time(timestamp + timedelta(hours=1))
        future_pid = state_manager.create_process(
            win_system.hostname,
            parent_pid,
            r"C:\Windows\System32\spoolsv.exe",
            "spoolsv.exe",
            "SYSTEM",
            "System",
        )
        mock_emitters["windows_event_security"].reset_mock()

        returned_pid = activity_gen.generate_system_process(
            system=win_system,
            time=timestamp + timedelta(minutes=10),
            process_name=r"C:\Windows\System32\spoolsv.exe",
            command_line="spoolsv.exe",
            parent_pid=parent_pid,
            username="SYSTEM",
        )

        assert returned_pid == future_pid
        returned_proc = state_manager.get_process(win_system.hostname, returned_pid)
        assert returned_proc is not None
        assert returned_proc.start_time == timestamp + timedelta(hours=1)
        security_creates = [
            c[0][0]
            for c in mock_emitters["windows_event_security"].emit.call_args_list
            if c[0][0].event_type == "system_process_create"
            and c[0][0].process.image == r"C:\Windows\System32\spoolsv.exe"
        ]
        assert security_creates == []

    def test_allows_multiple_non_singleton_windows_service_processes(
        self, activity_gen, win_system, timestamp, state_manager, mock_emitters
    ):
        """Multi-instance service hosts like WmiPrvSE.exe may create separate processes."""
        state_manager.set_current_time(timestamp)
        parent_pid = state_manager.create_process(
            win_system.hostname,
            4,
            r"C:\Windows\System32\svchost.exe",
            "svchost.exe -k DcomLaunch",
            "SYSTEM",
            "System",
        )

        first_pid = activity_gen.generate_system_process(
            system=win_system,
            time=timestamp,
            process_name=r"C:\Windows\System32\wbem\WmiPrvSE.exe",
            command_line="WmiPrvSE.exe -Embedding",
            parent_pid=parent_pid,
            username="NETWORK SERVICE",
        )
        state_manager.set_current_time(timestamp + timedelta(minutes=10))
        second_pid = activity_gen.generate_system_process(
            system=win_system,
            time=timestamp + timedelta(minutes=10),
            process_name=r"C:\Windows\System32\wbem\WmiPrvSE.exe",
            command_line="WmiPrvSE.exe -secured -Embedding",
            parent_pid=parent_pid,
            username="NETWORK SERVICE",
        )

        assert second_pid != first_pid


class TestInfrastructureDetection:
    """Test infrastructure IP detection."""

    def test_detects_dc_from_hostname(self):
        from evidenceforge.generation.engine import GenerationEngine
        from evidenceforge.models.scenario import (
            BaselineActivity,
            Environment,
            OutputSpec,
            Scenario,
            TimeWindow,
        )

        scenario = Scenario(
            name="test",
            description="test",
            environment=Environment(
                description="test",
                users=[User(username="j", full_name="J", email="j@x.com")],
                systems=[
                    System(
                        hostname="DC-01",
                        ip="10.0.0.5",
                        os="Windows Server 2019",
                        type="domain_controller",
                    ),
                    System(hostname="WKS-01", ip="10.0.10.1", os="Windows 10", type="workstation"),
                ],
            ),
            time_window=TimeWindow(start=datetime(2024, 1, 1, tzinfo=UTC), duration="8h"),
            baseline_activity=BaselineActivity(
                description="Normal", intensity="low", variation="low"
            ),
            output=OutputSpec(logs=[{"format": "windows_event_security"}], destination="./out"),
        )

        engine = object.__new__(GenerationEngine)
        engine.scenario = scenario
        infra = engine._detect_infrastructure_ips()

        assert infra["dc"] == ["10.0.0.5"]
        assert infra["dns"] == ["10.0.0.5"]  # DC also serves DNS

    def test_kerberos_connection_packets_cover_nearby_dc_audits(
        self,
        activity_gen,
        mock_emitters,
    ):
        """One visible Kerberos tuple should account for all nearby KDC audit exchanges."""
        dc = System(
            hostname="DC-01",
            ip="10.10.2.10",
            os="Windows Server 2022",
            type="domain_controller",
            roles=["domain_controller"],
        )
        client = System(
            hostname="WS-01",
            ip="10.10.1.36",
            os="Windows 10",
            type="workstation",
        )
        activity_gen._ad_domain = "meridianhcs.local"
        activity_gen._ip_to_system = {dc.ip: dc, client.ip: client}
        activity_gen._dc_systems = [dc]
        ts = datetime(2024, 3, 18, 13, 18, 22, tzinfo=UTC)
        src_port = 50209

        activity_gen.generate_kerberos_tgt(
            username=f"{client.hostname}$",
            source_ip=client.ip,
            dc_hostname=dc.hostname,
            time=ts,
            source_port=src_port,
        )
        activity_gen.generate_kerberos_service_ticket(
            username=f"{client.hostname}$",
            service_name=f"cifs/{dc.hostname}",
            source_ip=client.ip,
            dc_hostname=dc.hostname,
            time=ts + timedelta(milliseconds=200),
            source_port=src_port,
        )
        activity_gen.generate_kerberos_preauth_failed(
            username="expired.user",
            source_ip=client.ip,
            dc_hostname=dc.hostname,
            time=ts + timedelta(milliseconds=230),
            source_port=src_port,
        )
        mock_emitters["zeek_conn"].reset_mock()

        activity_gen.generate_connection(
            src_ip=client.ip,
            dst_ip=dc.ip,
            time=ts + timedelta(milliseconds=250),
            dst_port=88,
            proto="udp",
            service="kerberos",
            duration=0.015,
            orig_bytes=300,
            resp_bytes=300,
            src_port=src_port,
            source_system=client,
            conn_state="SF",
            emit_dns=False,
        )

        event = mock_emitters["zeek_conn"].emit.call_args[0][0]
        assert event.network.orig_pkts >= 3
        assert event.network.resp_pkts >= 3
        assert event.network.history == "Dd"

    def test_kerberos_primary_dispatch_rejection_cancels_both_runtime_points_and_tgt_cache(
        self,
        activity_gen,
    ):
        """A rejected primary 4768 cannot leave pair, tuple, or TGT-cache claims."""

        source_ip = "10.10.1.36"
        dc_hostname = "DC-01"
        source_port = 50209
        timestamp = datetime(2024, 3, 18, 13, 18, 22, tzinfo=UTC)
        runtime = activity_gen._network_transaction_runtime
        runtime_before = (runtime.state_digest(), runtime.census())
        tgt_key = activity_gen._kerberos_tgt_cache_key(
            "WS-01$",
            source_ip,
            dc_hostname,
        )

        with (
            patch.object(
                activity_gen.dispatcher,
                "dispatch_builder",
                side_effect=StateError("reject primary Kerberos audit"),
            ),
            pytest.raises(StateError, match="reject primary Kerberos audit"),
        ):
            activity_gen.generate_kerberos_tgt(
                username="WS-01$",
                source_ip=source_ip,
                dc_hostname=dc_hostname,
                time=timestamp,
                source_port=source_port,
            )

        assert (runtime.state_digest(), runtime.census()) == runtime_before
        assert tgt_key not in activity_gen._kerberos_tgt_cache_until
        assert (
            runtime.get_point(
                NetworkRuntimePointFamily.KERBEROS_AUDIT_PAIR,
                (source_ip, dc_hostname.lower()),
            )
            is None
        )
        assert (
            runtime.get_point(
                NetworkRuntimePointFamily.KERBEROS_AUDIT_TUPLE,
                (source_ip, dc_hostname.lower(), source_port),
            )
            is None
        )

    def test_kerberos_tuple_prepare_conflict_releases_pair_without_dispatching_primary(
        self,
        activity_gen,
        mock_emitters,
    ):
        """A tuple reservation conflict cannot strand its already-staged pair sibling."""

        source_ip = "10.10.1.36"
        dc_hostname = "DC-01"
        source_port = 50209
        timestamp = datetime(2024, 3, 18, 13, 18, 22, tzinfo=UTC)
        runtime = activity_gen._network_transaction_runtime
        pair_key = (source_ip, dc_hostname.lower())
        tuple_key = (source_ip, dc_hostname.lower(), source_port)
        blocker = runtime.begin_point_batch(
            stable_id="kerberos-audit-tuple-blocker",
            linearization_time=timestamp,
        )
        blocker.stage_point(
            NetworkRuntimePointFamily.KERBEROS_AUDIT_TUPLE,
            tuple_key,
            (timestamp,),
            expires_at=timestamp + timedelta(seconds=30),
        )
        blocked_census = runtime.census()
        blocked_digest = runtime.state_digest()

        with pytest.raises(StateError, match="reserved by another preparation"):
            activity_gen.generate_kerberos_preauth_failed(
                username="expired.user",
                source_ip=source_ip,
                dc_hostname=dc_hostname,
                time=timestamp,
                source_port=source_port,
            )

        assert runtime.state_digest() == blocked_digest
        assert runtime.census() == blocked_census
        assert runtime.get_point(NetworkRuntimePointFamily.KERBEROS_AUDIT_PAIR, pair_key) is None
        assert runtime.get_point(NetworkRuntimePointFamily.KERBEROS_AUDIT_TUPLE, tuple_key) is None
        assert not mock_emitters["windows_event_security"].emit.called
        blocker.cancel()
        census = runtime.census()
        assert census.open_preparations == census.reserved_points == 0
        assert census.preparation_fences == census.reserved_deadlines == 0

    @pytest.mark.parametrize(
        ("method_name", "event_type"),
        (
            ("generate_kerberos_tgt", "kerberos_tgt"),
            ("generate_kerberos_tgt_renewal", "kerberos_tgt_renewal"),
        ),
    )
    def test_kerberos_tgt_cache_is_remembered_only_after_primary_dispatch(
        self,
        activity_gen,
        method_name,
        event_type,
    ):
        """TGT and renewal cache truth cannot precede their primary DC audit."""

        username = "WS-01$"
        source_ip = "10.10.1.36"
        dc_hostname = "DC-01"
        timestamp = datetime(2024, 3, 18, 13, 18, 22, tzinfo=UTC)
        tgt_key = activity_gen._kerberos_tgt_cache_key(username, source_ip, dc_hostname)
        observed: list[str] = []

        def observe_primary(event):
            assert tgt_key not in activity_gen._kerberos_tgt_cache_until
            observed.append(event.event_type)

        with patch.object(
            activity_gen.dispatcher,
            "dispatch_builder",
            side_effect=observe_primary,
        ):
            getattr(activity_gen, method_name)(
                username=username,
                source_ip=source_ip,
                dc_hostname=dc_hostname,
                time=timestamp,
                source_port=50209,
            )

        assert observed == [event_type]
        assert activity_gen._kerberos_tgt_cache_until[tgt_key] > timestamp
        assert activity_gen._has_recent_kerberos_audit(source_ip, dc_hostname, timestamp)

    def test_kerberos_transport_failure_prevents_unadmitted_primary_audit_points(
        self,
        activity_gen,
        mock_emitters,
    ):
        """A failed KDC transport cannot publish a 4771 or reserve its audit points."""

        dc = System(
            hostname="DC-01",
            ip="10.10.2.10",
            os="Windows Server 2022",
            type="domain_controller",
            roles=["domain_controller"],
        )
        client = System(
            hostname="WS-01",
            ip="10.10.1.36",
            os="Windows 10",
            type="workstation",
        )
        activity_gen._ip_to_system = {dc.ip: dc, client.ip: client}
        activity_gen._dc_systems = [dc]
        timestamp = datetime(2024, 3, 18, 13, 18, 22, tzinfo=UTC)
        source_port = 50209

        with (
            patch.object(
                activity_gen,
                "generate_connection",
                side_effect=RuntimeError("reject optional KDC transport"),
            ),
            pytest.raises(RuntimeError, match="reject optional KDC transport"),
        ):
            activity_gen.generate_kerberos_preauth_failed(
                username="expired.user",
                source_ip=client.ip,
                dc_hostname=dc.hostname,
                time=timestamp,
                source_port=source_port,
                emit_connection=True,
            )

        emitted = [
            call[0][0]
            for call in mock_emitters["windows_event_security"].emit.call_args_list
            if call[0][0].event_type == "kerberos_preauth_failed"
        ]
        assert emitted == []
        assert not activity_gen._has_recent_kerberos_audit(client.ip, dc.hostname, timestamp)
        assert (
            activity_gen._kerberos_audit_count_for_connection(
                client.ip,
                dc.hostname,
                source_port,
                timestamp,
            )
            == 0
        )
        census = activity_gen._network_transaction_runtime.census()
        assert census.live_points == 0
        assert census.prepared_transactions == census.claimed_transactions == 0
        assert census.reserved_points == census.preparation_fences == 0

    def test_kerberos_runtime_windows_cap_filter_expire_and_leave_no_generator_owner(
        self,
        activity_gen,
    ):
        """Pair/tuple points retain bounded ordered windows and prune via watermark."""

        source_ip = "::ffff:10.10.1.36"
        normalized_source_ip = "10.10.1.36"
        dc_hostname = "DC-01."
        source_port = 50209
        start = datetime(2024, 3, 18, 13, 18, 22, tzinfo=UTC)
        times = tuple(start + timedelta(milliseconds=100 * index) for index in range(20))
        runtime = activity_gen._network_transaction_runtime

        assert not hasattr(activity_gen, "_kerberos_connection_audit_times")
        assert not hasattr(activity_gen, "_kerberos_audit_tuple_times")
        assert NetworkRuntimePointFamily.KERBEROS_AUDIT_PAIR.value == "kerberos_audit_pair"
        assert NetworkRuntimePointFamily.KERBEROS_AUDIT_TUPLE.value == "kerberos_audit_tuple"

        for timestamp in times:
            activity_gen.generate_kerberos_preauth_failed(
                username="expired.user",
                source_ip=source_ip,
                dc_hostname=dc_hostname,
                time=timestamp,
                source_port=source_port,
            )

        pair_key = (normalized_source_ip, dc_hostname.lower())
        tuple_key = (normalized_source_ip, dc_hostname.lower().rstrip("."), source_port)
        assert (
            runtime.get_point(NetworkRuntimePointFamily.KERBEROS_AUDIT_PAIR, pair_key)
            == times[-12:]
        )
        assert (
            runtime.get_point(
                NetworkRuntimePointFamily.KERBEROS_AUDIT_TUPLE,
                tuple_key,
            )
            == times[-16:]
        )
        assert (
            activity_gen._kerberos_audit_count_for_connection(
                source_ip,
                dc_hostname,
                source_port,
                times[-1],
            )
            == 16
        )

        late = times[-1] + timedelta(seconds=31)
        activity_gen.generate_kerberos_preauth_failed(
            username="expired.user",
            source_ip=source_ip,
            dc_hostname=dc_hostname,
            time=late,
            source_port=source_port,
        )
        assert runtime.get_point(
            NetworkRuntimePointFamily.KERBEROS_AUDIT_PAIR,
            pair_key,
        ) == (late,)
        assert runtime.get_point(
            NetworkRuntimePointFamily.KERBEROS_AUDIT_TUPLE,
            tuple_key,
        ) == (late,)
        assert activity_gen._has_recent_kerberos_audit(
            source_ip,
            dc_hostname,
            late + timedelta(seconds=9),
        )
        assert not activity_gen._has_recent_kerberos_audit(
            source_ip,
            dc_hostname,
            late + timedelta(seconds=11),
        )
        assert (
            activity_gen._kerberos_audit_count_for_connection(
                source_ip,
                dc_hostname,
                source_port,
                late + timedelta(seconds=4),
            )
            == 0
        )

        expiry = late + timedelta(seconds=30)
        census = runtime.census()
        assert census.live_points == census.active_deadlines == census.expiry_backing == 2
        assert runtime.get_point(
            NetworkRuntimePointFamily.KERBEROS_AUDIT_PAIR,
            pair_key,
            at=expiry - timedelta(microseconds=1),
        ) == (late,)
        assert (
            runtime.get_point(
                NetworkRuntimePointFamily.KERBEROS_AUDIT_PAIR,
                pair_key,
                at=expiry,
            )
            is None
        )

        expired = runtime.advance_watermark_page(expiry, limit=8)
        assert expired.processed == 2
        assert not expired.has_more
        assert expired.census.live_points == 0
        assert expired.census.tombstone_points == 2
        assert expired.census.active_deadlines == expired.census.expiry_backing == 2
        pruned = runtime.advance_watermark_page(expiry + timedelta(days=1), limit=8)
        assert pruned.processed == 2
        assert not pruned.has_more
        assert pruned.census.live_points == pruned.census.tombstone_points == 0
        assert pruned.census.active_deadlines == pruned.census.expiry_backing == 0

    def test_kerberos_runtime_read_helpers_reject_legacy_or_malformed_value_shapes(
        self,
        activity_gen,
    ):
        """Planner reads require exact UTC datetime tuples, never legacy float lists."""

        source_ip = "10.10.1.36"
        dc_hostname = "DC-01"
        source_port = 50209
        timestamp = datetime(2024, 3, 18, 13, 18, 22, tzinfo=UTC)
        runtime = activity_gen._network_transaction_runtime
        runtime.set_point(
            NetworkRuntimePointFamily.KERBEROS_AUDIT_PAIR,
            (source_ip, dc_hostname.lower()),
            (timestamp.timestamp(),),
            expires_at=timestamp + timedelta(seconds=30),
        )
        runtime.set_point(
            NetworkRuntimePointFamily.KERBEROS_AUDIT_TUPLE,
            (source_ip, dc_hostname.lower(), source_port),
            [timestamp],
            expires_at=timestamp + timedelta(seconds=30),
        )

        with pytest.raises(StateError, match="malformed timestamps"):
            activity_gen._has_recent_kerberos_audit(source_ip, dc_hostname, timestamp)
        with pytest.raises(StateError, match="malformed timestamps"):
            activity_gen._kerberos_audit_count_for_connection(
                source_ip,
                dc_hostname,
                source_port,
                timestamp,
            )

    def test_connection_driven_kerberos_audits_are_counted_in_packets(
        self,
        activity_gen,
        mock_emitters,
    ):
        """Auto-generated DC audit companions should be reflected in Zeek packet counts."""
        dc = System(
            hostname="DC-01",
            ip="10.10.2.10",
            os="Windows Server 2022",
            type="domain_controller",
            roles=["domain_controller"],
        )
        client = System(
            hostname="APP-01",
            ip="10.10.2.20",
            os="Ubuntu 22.04",
            type="server",
        )
        activity_gen._ad_domain = "meridianhcs.local"
        activity_gen._ip_to_system = {dc.ip: dc, client.ip: client}
        activity_gen._dc_systems = [dc]
        ts = datetime(2024, 3, 18, 13, 18, 22, tzinfo=UTC)

        with patch.object(activity_gen, "_should_emit_visible_kerberos_tgt", return_value=True):
            activity_gen.generate_connection(
                src_ip=client.ip,
                dst_ip=dc.ip,
                time=ts,
                dst_port=88,
                proto="udp",
                service="kerberos",
                duration=0.015,
                orig_bytes=260,
                resp_bytes=260,
                src_port=49937,
                source_system=client,
                conn_state="SF",
                emit_dns=False,
            )

        audit_events = [
            call[0][0]
            for call in mock_emitters["windows_event_security"].emit.call_args_list
            if call[0][0].event_type in {"kerberos_tgt", "kerberos_service"}
        ]
        event = mock_emitters["zeek_conn"].emit.call_args[0][0]
        assert len(audit_events) == 2
        assert event.network.orig_pkts >= len(audit_events)
        assert event.network.resp_pkts >= len(audit_events)
        assert event.network.history == "Dd"

    def test_tcp_kerberos_audit_companions_force_successful_packet_shape(
        self,
        activity_gen,
        mock_emitters,
    ):
        """KDC audit companions should not pair with a reset-only TCP shape."""
        dc = System(
            hostname="DC-01",
            ip="10.10.2.10",
            os="Windows Server 2022",
            type="domain_controller",
            roles=["domain_controller"],
        )
        client = System(
            hostname="APP-01",
            ip="10.10.2.20",
            os="Ubuntu 22.04",
            type="server",
        )
        activity_gen._ad_domain = "meridianhcs.local"
        activity_gen._ip_to_system = {dc.ip: dc, client.ip: client}
        activity_gen._dc_systems = [dc]
        ts = datetime(2024, 3, 18, 13, 18, 22, tzinfo=UTC)

        with patch.object(activity_gen, "_should_emit_visible_kerberos_tgt", return_value=True):
            activity_gen.generate_connection(
                src_ip=client.ip,
                dst_ip=dc.ip,
                time=ts,
                dst_port=88,
                proto="tcp",
                service="kerberos",
                duration=0.2,
                orig_bytes=600,
                resp_bytes=1600,
                src_port=56502,
                source_system=client,
                conn_state="SF",
                emit_dns=False,
            )

        audit_events = [
            call[0][0]
            for call in mock_emitters["windows_event_security"].emit.call_args_list
            if call[0][0].event_type in {"kerberos_tgt", "kerberos_service"}
        ]
        event = mock_emitters["zeek_conn"].emit.call_args[0][0]
        assert len(audit_events) == 2
        assert event.network.conn_state == "SF"
        assert event.network.resp_pkts >= len(audit_events)
        assert event.network.history not in {"ShAR", "Sr", "S"}

    def test_standalone_kerberos_audit_avoids_recent_used_connection_port(
        self,
        activity_gen,
        mock_emitters,
    ):
        """A later standalone audit should not attach to an already rendered flow tuple."""
        dc = System(
            hostname="DC-01",
            ip="10.10.2.10",
            os="Windows Server 2022",
            type="domain_controller",
            roles=["domain_controller"],
        )
        client = System(
            hostname="WS-01",
            ip="10.10.1.32",
            os="Windows 10",
            type="workstation",
        )
        activity_gen._ad_domain = "meridianhcs.local"
        activity_gen._ip_to_system = {dc.ip: dc, client.ip: client}
        activity_gen._dc_systems = [dc]
        ts = datetime(2024, 3, 18, 13, 18, 22, tzinfo=UTC)
        src_port = 59885

        activity_gen.generate_connection(
            src_ip=client.ip,
            dst_ip=dc.ip,
            time=ts,
            dst_port=88,
            proto="udp",
            service="kerberos",
            duration=0.015,
            orig_bytes=260,
            resp_bytes=260,
            src_port=src_port,
            source_system=client,
            conn_state="SF",
            emit_dns=False,
        )
        mock_emitters["windows_event_security"].reset_mock()

        activity_gen.generate_kerberos_service_ticket(
            username=f"{client.hostname}$",
            service_name="cifs/FILE-SRV-01",
            source_ip=client.ip,
            dc_hostname=dc.hostname,
            time=ts + timedelta(seconds=1),
        )

        event = mock_emitters["windows_event_security"].emit.call_args[0][0]
        assert event.kerberos.source_port != src_port

    def test_service_defaults_windows(self):
        from evidenceforge.generation.engine import GenerationEngine
        from evidenceforge.models.scenario import (
            BaselineActivity,
            Environment,
            OutputSpec,
            Scenario,
            TimeWindow,
        )

        scenario = Scenario(
            name="test",
            description="test",
            environment=Environment(
                description="test",
                users=[User(username="j", full_name="J", email="j@x.com")],
                systems=[
                    System(hostname="WKS-01", ip="10.0.10.1", os="Windows 10", type="workstation"),
                ],
            ),
            time_window=TimeWindow(start=datetime(2024, 1, 1, tzinfo=UTC), duration="8h"),
            baseline_activity=BaselineActivity(
                description="Normal", intensity="low", variation="low"
            ),
            output=OutputSpec(logs=[{"format": "windows_event_security"}], destination="./out"),
        )

        engine = object.__new__(GenerationEngine)
        engine.scenario = scenario
        defaults = engine._build_service_defaults()

        assert "dns-client" in defaults["WKS-01"]
        assert "ntp-client" in defaults["WKS-01"]
        assert "smb-client" in defaults["WKS-01"]


class TestParentPidSelection:
    """Test that user processes get realistic parent PIDs."""

    def test_windows_process_gets_explorer_parent(self, state_manager, mock_emitters, win_system):
        """Windows user process should have explorer.exe as parent, not System (4)."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager

        pids: dict[str, int] = {}
        engine._system_pids = {}
        engine._seed_windows_process_tree(win_system, pids)
        engine._system_pids[win_system.hostname] = pids

        ag = ActivityGenerator(state_manager, mock_emitters)
        ag._system_pids = engine._system_pids
        user = User(username="test.user", full_name="Test User", email="t@t.com", enabled=True)

        logon_id = ag.generate_logon(user, win_system, datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC))
        pid = ag.generate_process(
            user,
            win_system,
            datetime(2024, 3, 15, 10, 0, 1, tzinfo=UTC),
            logon_id,
            r"C:\Windows\System32\notepad.exe",
            "notepad.exe",
            parent_pid=ag._select_parent_pid(win_system, user, r"C:\Windows\System32\notepad.exe"),
        )

        proc = state_manager.get_process(win_system.hostname, pid)
        # Parent should be an explorer.exe PID (session-specific or system-seeded)
        parent_proc = state_manager.get_process(win_system.hostname, proc.parent_pid)
        assert parent_proc is not None, f"Parent PID {proc.parent_pid} not found in state"
        assert "explorer.exe" in parent_proc.image.lower(), (
            f"User process parent should be explorer, got {parent_proc.image} (PID {proc.parent_pid})"
        )

    def test_linux_process_gets_bash_parent(self, state_manager, mock_emitters, linux_system):
        """Linux user process should have bash as parent, not systemd or PID 0."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager

        pids: dict[str, int] = {}
        engine._system_pids = {}
        engine._seed_linux_process_tree(linux_system, pids)
        engine._system_pids[linux_system.hostname] = pids

        ag = ActivityGenerator(state_manager, mock_emitters)
        ag._system_pids = engine._system_pids
        user = User(username="test.user", full_name="Test User", email="t@t.com", enabled=True)

        logon_id = ag.generate_logon(
            user, linux_system, datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        )
        pid = ag.generate_process(
            user,
            linux_system,
            datetime(2024, 3, 15, 10, 0, 1, tzinfo=UTC),
            logon_id,
            "/usr/bin/vim",
            "vim /etc/config",
            parent_pid=ag._select_parent_pid(linux_system, user, "/usr/bin/vim"),
        )

        proc = state_manager.get_process(linux_system.hostname, pid)
        bash_pid = pids["bash"]
        session = state_manager.get_session(logon_id)
        assert session is not None
        assert proc.parent_pid != bash_pid
        assert proc.parent_pid == session.session_shell_pid
        parent_proc = state_manager.get_process(linux_system.hostname, proc.parent_pid)
        assert parent_proc is not None
        assert parent_proc.image == "/bin/bash"

    def test_process_tree_depth(self, state_manager, mock_emitters, win_system):
        """After creating a shell, subsequent processes should sometimes use it as parent."""
        from evidenceforge.generation.engine import GenerationEngine

        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager

        pids: dict[str, int] = {}
        engine._system_pids = {}
        engine._seed_windows_process_tree(win_system, pids)
        engine._system_pids[win_system.hostname] = pids

        ag = ActivityGenerator(state_manager, mock_emitters)
        ag._system_pids = engine._system_pids
        user = User(username="test.user", full_name="Test User", email="t@t.com", enabled=True)

        ts = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        logon_id = ag.generate_logon(user, win_system, ts)

        # Create a cmd.exe shell first
        cmd_pid = ag.generate_process(
            user,
            win_system,
            ts,
            logon_id,
            r"C:\Windows\System32\cmd.exe",
            "cmd.exe",
            parent_pid=ag._select_parent_pid(win_system, user, r"C:\Windows\System32\cmd.exe"),
        )
        ag._record_user_process(win_system, user, cmd_pid, r"C:\Windows\System32\cmd.exe")

        # Create many processes — some should have cmd.exe as parent
        parent_pids = set()
        for _i in range(20):
            parent = ag._select_parent_pid(win_system, user, r"C:\Windows\System32\ipconfig.exe")
            parent_pids.add(parent)

        # Should see both explorer and cmd as possible parents
        assert cmd_pid in parent_pids or pids["explorer"] in parent_pids, (
            "Process tree should have depth — shells should sometimes be parents"
        )


class TestSystemProcessSessionOwnership:
    """Test source-native ownership for system-pool Windows process candidates."""

    def test_shell_uwp_processes_use_active_interactive_session(self, state_manager, mock_emitters):
        """Shell/UWP processes selected by system traffic should not run as SYSTEM/session 0."""
        from evidenceforge.generation.engine import GenerationEngine

        system = System(
            hostname="WKS-01",
            ip="10.0.10.1",
            os="Windows 10",
            type="workstation",
            assigned_user="alice",
        )
        user = User(username="alice", full_name="Alice", email="alice@example.com")
        engine = object.__new__(GenerationEngine)
        engine.state_manager = state_manager
        engine._system_pids = {}
        pids: dict[str, int] = {}
        engine._seed_windows_process_tree(system, pids)

        ag = ActivityGenerator(state_manager, mock_emitters)
        ag._system_pids = {system.hostname: pids}
        ag._users_by_username = {user.username: user}
        timestamp = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        logon_id = ag.generate_logon(user, system, timestamp, logon_type=2)
        mock_emitters["windows_event_security"].reset_mock()

        pid = ag.generate_system_process(
            system,
            timestamp + timedelta(seconds=3),
            r"C:\Windows\System32\sihost.exe",
            "sihost.exe",
            parent_pid=pids["svchost_netsvcs"],
            username="SYSTEM",
        )

        assert pid != 0
        proc = state_manager.get_process(system.hostname, pid)
        assert proc is not None
        assert proc.username == user.username
        assert proc.logon_id == logon_id
        emitted = [
            call.args[0] for call in mock_emitters["windows_event_security"].emit.call_args_list
        ]
        process_event = next(
            event
            for event in emitted
            if event.event_type == "process_create" and event.process.pid == pid
        )
        assert process_event.auth.username == user.username
        assert process_event.auth.logon_id == logon_id
        assert process_event.auth.logon_type == 2
        assert process_event.process.integrity_level == "Medium"
        assert all(
            event.event_type != "system_process_create" or event.process.pid != pid
            for event in emitted
        )

    def test_shell_uwp_processes_skip_without_interactive_session(
        self, activity_gen, state_manager, mock_emitters
    ):
        """Desktop-only shell helpers should not appear on hosts without a desktop session."""
        system = System(hostname="DC-01", ip="10.0.0.10", os="Windows Server 2022", type="server")
        state_manager.set_current_time(datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC))

        pid = activity_gen.generate_system_process(
            system,
            datetime(2024, 3, 15, 10, 0, 1, tzinfo=UTC),
            r"C:\Windows\System32\RuntimeBroker.exe",
            "RuntimeBroker.exe -Embedding",
            parent_pid=4,
            username="SYSTEM",
        )

        assert pid == 0
        emitted = [
            call.args[0] for call in mock_emitters["windows_event_security"].emit.call_args_list
        ]
        assert all(
            "runtimebroker.exe" not in (event.process.image or "").lower()
            for event in emitted
            if event.process is not None
        )

    def test_system_service_pools_exclude_desktop_shell_helpers(self):
        """System service config should not list user-session shell/UWP processes."""
        service_pools = load_system_processes()["system_services"]
        pool_images = {
            image.rsplit("\\", 1)[-1].lower()
            for pool_name in ("all", "workstation")
            for entry in service_pools[pool_name]
            for image in [entry["image"]]
        }

        assert "sihost.exe" not in pool_images
        assert "runtimebroker.exe" not in pool_images
        assert "backgroundtaskhost.exe" not in pool_images
        assert "searchhost.exe" not in pool_images


class TestInfrastructureTrafficGeneration:
    """Test Kerberos/LDAP/DB traffic detection and generation."""

    def test_machine_account_kerberos_gaps_include_non_immediate_tgs(self):
        """Machine-account TGS timing should not be locked to tiny millisecond gaps."""
        rng = random.Random(7)
        gaps = [_machine_account_tgs_gap_ms(rng, first=True) for _ in range(100)]

        assert any(gap > 2_000 for gap in gaps)
        assert any(gap > 60_000 for gap in gaps)

    def test_machine_account_ntlm_offset_avoids_same_second_kerberos(self):
        """Baseline NTLM validation should not share the Kerberos cycle timestamp."""
        rng = random.Random(11)
        tgt_offset = 512.5
        offsets = [_machine_account_ntlm_offset_seconds(tgt_offset, rng) for _ in range(100)]

        assert all(0 <= offset <= 3599 for offset in offsets)
        assert all(abs(offset - tgt_offset) >= 2.0 for offset in offsets)

    def test_dc_kerberos_counts_are_capped_for_high_activity_dcs(self):
        """DC activity multipliers should not explode machine-account TGS volume."""
        assert _dc_kerberos_cycle_range(8.0) == (2, 8)
        assert _dc_kerberos_tgs_range(8.0) == (2, 3)

    def test_dc_kerberos_service_distribution_is_skewed(self):
        """Baseline service-ticket classes should not be uniform buckets."""
        from collections import Counter

        member_rng = random.Random(21)
        dc_rng = random.Random(22)
        member_counts = Counter(
            _pick_dc_kerberos_service(member_rng, target_is_dc=False) for _ in range(500)
        )
        dc_counts = Counter(
            _pick_dc_kerberos_service(dc_rng, target_is_dc=True) for _ in range(500)
        )

        assert member_counts["cifs"] > member_counts["http"] > member_counts["termsrv"]
        assert dc_counts["ldap"] > dc_counts["cifs"] > dc_counts["http"]

    def test_dc_kerberos_targets_prefer_member_servers_when_available(self):
        rng = random.Random(23)
        picks = [_pick_dc_kerberos_target(rng, ["FILE-01", "APP-01"], "DC-01") for _ in range(200)]

        member_count = sum(1 for _target, is_dc in picks if not is_dc)
        assert member_count > 140

    def test_kerberos_member_server_detector_handles_roles_and_source_native_services(self):
        file_server = System(
            hostname="FILE-SRV-01",
            ip="10.0.0.20",
            os="Windows Server 2019",
            type="server",
            services=["SMB", "Windows Search"],
            roles=["file_server"],
        )
        ordinary_workstation = System(
            hostname="WS-01",
            ip="10.0.0.30",
            os="Windows 11",
            type="workstation",
            services=["dns-client"],
        )

        assert _is_kerberos_member_server(file_server)
        assert not _is_kerberos_member_server(ordinary_workstation)

    def test_detects_mssql_from_services(self):
        """DB servers should be detected from system services list."""
        from evidenceforge.generation.engine import GenerationEngine
        from evidenceforge.models.scenario import (
            BaselineActivity,
            Environment,
            OutputSpec,
            Scenario,
            TimeWindow,
        )

        scenario = Scenario(
            name="test",
            description="test",
            environment=Environment(
                description="test",
                users=[User(username="j", full_name="J", email="j@x.com")],
                systems=[
                    System(
                        hostname="DC-01",
                        ip="10.0.0.5",
                        os="Windows Server 2019",
                        type="domain_controller",
                    ),
                    System(
                        hostname="SRV-DB-01",
                        ip="10.0.100.14",
                        os="Windows Server 2019",
                        type="server",
                        services=["mssql", "SQL Server 2019"],
                    ),
                ],
            ),
            time_window=TimeWindow(start=datetime(2024, 1, 1, tzinfo=UTC), duration="8h"),
            baseline_activity=BaselineActivity(
                description="Normal", intensity="low", variation="low"
            ),
            output=OutputSpec(logs=[{"format": "windows_event_security"}], destination="./out"),
        )

        engine = object.__new__(GenerationEngine)
        engine.scenario = scenario
        infra = engine._detect_infrastructure_ips()

        db_servers = infra["db_servers"]
        assert len(db_servers) >= 1
        assert any(
            d["ip"] == "10.0.100.14" and d["port"] == 1433 and d["service"] == "mssql"
            for d in db_servers
        )

    def test_detects_mysql_from_services(self):
        """MySQL servers should also be detected."""
        from evidenceforge.generation.engine import GenerationEngine
        from evidenceforge.models.scenario import (
            BaselineActivity,
            Environment,
            OutputSpec,
            Scenario,
            TimeWindow,
        )

        scenario = Scenario(
            name="test",
            description="test",
            environment=Environment(
                description="test",
                users=[User(username="j", full_name="J", email="j@x.com")],
                systems=[
                    System(
                        hostname="DB-01",
                        ip="10.0.100.10",
                        os="Linux Ubuntu 22.04",
                        type="server",
                        services=["MySQL 8.0"],
                    ),
                ],
            ),
            time_window=TimeWindow(start=datetime(2024, 1, 1, tzinfo=UTC), duration="8h"),
            baseline_activity=BaselineActivity(
                description="Normal", intensity="low", variation="low"
            ),
            output=OutputSpec(logs=[{"format": "windows_event_security"}], destination="./out"),
        )

        engine = object.__new__(GenerationEngine)
        engine.scenario = scenario
        infra = engine._detect_infrastructure_ips()

        db_servers = infra["db_servers"]
        assert len(db_servers) >= 1
        assert any(d["port"] == 3306 and d["service"] == "mysql" for d in db_servers)

    def test_kerberos_ldap_in_default_windows_services(self):
        """Windows systems should have kerberos-client and ldap-client by default."""
        from evidenceforge.generation.engine import GenerationEngine
        from evidenceforge.models.scenario import (
            BaselineActivity,
            Environment,
            OutputSpec,
            Scenario,
            TimeWindow,
        )

        scenario = Scenario(
            name="test",
            description="test",
            environment=Environment(
                description="test",
                users=[User(username="j", full_name="J", email="j@x.com")],
                systems=[
                    System(hostname="WKS-01", ip="10.0.10.1", os="Windows 10", type="workstation"),
                ],
            ),
            time_window=TimeWindow(start=datetime(2024, 1, 1, tzinfo=UTC), duration="8h"),
            baseline_activity=BaselineActivity(
                description="Normal", intensity="low", variation="low"
            ),
            output=OutputSpec(logs=[{"format": "windows_event_security"}], destination="./out"),
        )

        engine = object.__new__(GenerationEngine)
        engine.scenario = scenario
        defaults = engine._build_service_defaults()

        assert "kerberos-client" in defaults["WKS-01"]
        assert "ldap-client" in defaults["WKS-01"]
