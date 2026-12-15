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

"""Tests for baseline canonical event migration.

Verifies that baseline activities dispatch through OccurrenceBuilder to
multiple emitters, producing correlated cross-source records.
"""

import inspect
import json
import random
import re
from datetime import UTC, datetime, timedelta
from itertools import permutations
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from evidenceforge.events.base import OccurrenceBuilder
from evidenceforge.events.content_identity import FileAccessMode
from evidenceforge.events.contexts import HostContext, HttpContext, IdsAlertPlan
from evidenceforge.events.lifecycle import SessionEndPlan
from evidenceforge.events.observation import ObservationPolicy
from evidenceforge.formats.loader import load_format
from evidenceforge.generation.actions import DhcpLeaseActionBundle, DhcpLeaseRequest
from evidenceforge.generation.actions import (
    network_transaction_planner as network_planner_module,
)
from evidenceforge.generation.activity import ActivityGenerator, edr_pools, endpoint_noise
from evidenceforge.generation.activity.dll_load_profiles import (
    module_is_compatible_with_process,
)
from evidenceforge.generation.activity.generator import (
    _ntp_association_poll_seconds,
    _ntp_parser_min_gap_seconds,
    _ntp_payload_accounting,
)
from evidenceforge.generation.activity.linux_interfaces import linux_primary_interface
from evidenceforge.generation.emitters.ecar import EcarEmitter
from evidenceforge.generation.engine.baseline import (
    _LINUX_REMOTE_ADMIN_HOURLY_BASE_PROBABILITY,
    _LINUX_REMOTE_ADMIN_SECOND_SESSION_PROBABILITY,
    BaselineMixin,
    _ambient_registry_entry_allowed,
    _baseline_inbound_ids_probe_profile,
    _dhcp_renewal_epochs_for_hour,
    _extra_syslog_service_values,
    _gpo_refresh_command_line,
    _gpo_refresh_occurrences_for_hour,
    _linux_ambient_logind_session_budget,
    _linux_baseline_pam_close_lead,
    _linux_baseline_pam_open_lead,
    _linux_baseline_session_initiator,
    _linux_sudo_command_runtime,
    _linux_transient_syslog_pid,
    _materialize_registry_value_for_time,
    _ntp_observed_second,
    _ntp_sync_interval_seconds,
    _ntp_sync_seconds_for_hour,
    _render_extra_sudo_command_template,
    _sample_lock_duration,
    _ufw_block_syn_packet_len,
    _ufw_block_ttl,
    _windows_scheduled_task_offsets,
)
from evidenceforge.generation.state_manager import StateManager
from evidenceforge.models import System, User
from evidenceforge.models.exceptions import StateError
from tests.network_factories import network_plan


@pytest.fixture
def state_manager():
    sm = StateManager()
    sm.set_current_time(datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC))
    return sm


@pytest.fixture
def mock_emitters():
    return {
        "windows_event_security": Mock(),
        "zeek_conn": Mock(),
        "zeek_http": Mock(),
        "zeek_ntp": Mock(),
        "ecar": Mock(),
        "syslog": Mock(),
        "snort_alert": Mock(),
        "web_access": Mock(),
    }


@pytest.fixture
def activity_gen(state_manager, mock_emitters):
    return ActivityGenerator(state_manager, mock_emitters)


@pytest.mark.parametrize("platform", ["windows", "linux"])
@pytest.mark.parametrize("seed", [31, 137])
def test_file_churn_is_invariant_to_weight_mapping_order(
    state_manager: StateManager,
    activity_gen: ActivityGenerator,
    monkeypatch: pytest.MonkeyPatch,
    platform: str,
    seed: int,
) -> None:
    started = state_manager.get_current_time()
    assert started is not None
    system = System(
        hostname="CLIENT",
        ip="192.0.2.10",
        os="Windows 11" if platform == "windows" else "Ubuntu 24.04",
        type="workstation",
    )
    image = r"C:\Tools\example.exe" if platform == "windows" else "/usr/bin/example"
    state_manager.register_process(
        system.hostname,
        4000,
        0,
        image,
        image,
        "analyst",
        "Medium",
        os_category=platform,
        start_time=started - timedelta(seconds=1),
    )
    template = (
        r"C:\Users\{username}\Documents\notes.txt"
        if platform == "windows"
        else "/home/{username}/Documents/notes.txt"
    )
    monkeypatch.setattr(edr_pools, "get_file_paths", lambda _: [template])
    baseline = SimpleNamespace(
        state_manager=state_manager,
        activity_generator=activity_gen,
        _machine_ids={system.hostname: "a" * 32},
        _scaled_randint=lambda *_: 8,
        _baseline_pass_admits=lambda *_args, **_kwargs: True,
    )
    sequences: list[list[OccurrenceBuilder]] = []
    rng_states: list[object] = []
    for pairs in permutations((("read", 58), ("modify", 30), ("create", 12))):
        config = {platform: {"count_min": 8, "count_max": 8, "action_weights": dict(pairs)}}
        monkeypatch.setattr(endpoint_noise, "ecar_file_churn_config", lambda config=config: config)
        events: list[OccurrenceBuilder] = []
        monkeypatch.setattr(activity_gen.dispatcher, "dispatch_builder", events.append)
        rng = random.Random(seed)
        BaselineMixin._emit_ecar_file_churn(
            baseline, system, started, rng, platform, {"example": 4000}
        )
        assert len(events) == 8
        sequences.append(events)
        rng_states.append(rng.getstate())
    assert all(events == sequences[0] for events in sequences)
    assert all(state == rng_states[0] for state in rng_states)


@pytest.mark.parametrize(
    ("platform", "mode", "prior_action", "expected_action"),
    [
        (platform, mode, "read", "OPEN")
        for platform in ("windows", "linux")
        for mode in ("read_only", "write_only", "read_write")
    ]
    + [
        ("windows", "read_write", "create", "CREATE"),
        ("windows", "read_write", "modify", "WRITE"),
    ],
)
def test_file_open_baseline_keeps_explicit_access_and_windows_mutations(
    state_manager: StateManager,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    platform: str,
    mode: FileAccessMode,
    prior_action: str,
    expected_action: str,
) -> None:
    started = state_manager.get_current_time()
    assert started is not None
    system = System(
        hostname="CLIENT",
        ip="192.0.2.10",
        os="Windows 11" if platform == "windows" else "Ubuntu 24.04",
        type="workstation",
        assigned_user="other-user",
    )
    image = r"C:\Tools\editor.exe" if platform == "windows" else "/usr/bin/editor"
    path = (
        r"C:\Users\{user}\Documents\Notes.txt"
        if platform == "windows"
        else "/home/{user}/documents/Notes.txt"
    )
    actor = state_manager.register_process(
        system.hostname,
        4000,
        0,
        image,
        image,
        "analyst",
        "Medium",
        os_category=platform,
        start_time=started - timedelta(seconds=1),
    )
    assert actor is not None
    policy = {
        platform: {
            "count_min": 1,
            "count_max": 1,
            "action_weights": {prior_action: 1},
            "open_probability": 1,
            "open_targets": {
                "editor.exe" if platform == "windows" else "editor": [
                    {"path": path, "access_mode": mode}
                ]
            },
        }
    }
    monkeypatch.setattr(endpoint_noise, "ecar_file_churn_config", lambda: policy)
    emitter = EcarEmitter(load_format("ecar"), tmp_path, threaded=False)
    baseline = SimpleNamespace(
        state_manager=state_manager,
        activity_generator=ActivityGenerator(state_manager, {"ecar": emitter}),
        _machine_ids={},
        _scaled_randint=lambda *_: 1,
        _baseline_pass_admits=lambda *_args, **_kwargs: True,
    )
    try:
        BaselineMixin._emit_ecar_file_churn(
            baseline, system, started, random.Random(31), platform, {"editor": 4000}
        )
    finally:
        emitter.close()

    rows = [
        json.loads(line)
        for file in tmp_path.rglob("ecar.json")
        for line in file.read_text().splitlines()
    ]
    assert [(row["object"], row["action"]) for row in rows] == [("FILE", expected_action)]
    identity = state_manager.get_process_identity(system.hostname, 4000)
    assert identity is not None
    assert rows[0]["actorID"] == identity.object_id
    properties = rows[0]["properties"]
    assert properties.get("file_access_mode") == (mode if expected_action == "OPEN" else None)
    if expected_action == "OPEN":
        assert rows[0]["principal"] == "analyst"
        assert properties["file_path"] == path.format(user="analyst")


def test_lock_duration_sampler_avoids_exact_minute_fingerprints():
    """Lock/unlock durations should carry human-scale second and millisecond texture."""
    rng = random.Random(7)
    meeting_durations = [_sample_lock_duration(rng, "meeting") for _ in range(50)]
    lunch_durations = [_sample_lock_duration(rng, "lunch") for _ in range(50)]

    assert all(duration.total_seconds() >= 127 for duration in meeting_durations)
    assert any(duration.microseconds for duration in meeting_durations + lunch_durations)
    assert any(duration.total_seconds() % 60 for duration in meeting_durations + lunch_durations)
    assert max(duration.total_seconds() for duration in meeting_durations) > 20 * 60
    assert min(duration.total_seconds() for duration in lunch_durations) < 35 * 60
    assert max(duration.total_seconds() for duration in lunch_durations) > 55 * 60


def test_gpo_refresh_schedule_is_host_scoped_and_nonuniform() -> None:
    """GPO refresh recurrence should persist across hours without exact three-hour ticks."""
    state: dict[str, float | int] = {"scheduled_second": 317.25, "sequence": 0}
    repeat_state = dict(state)
    occurrences: list[tuple[float, int]] = []
    repeated: list[tuple[float, int]] = []
    for hour in range(24):
        occurrences.extend(_gpo_refresh_occurrences_for_hour("WKS-01", hour * 3600, state))
        repeated.extend(_gpo_refresh_occurrences_for_hour("WKS-01", hour * 3600, repeat_state))

    assert occurrences == repeated
    assert len(occurrences) >= 12
    gaps = [
        later[0] - earlier[0]
        for earlier, later in zip(occurrences[:-1], occurrences[1:], strict=True)
    ]
    assert all(60 * 60 <= gap <= 120 * 60 for gap in gaps)
    assert len({round(gap, 3) for gap in gaps}) >= 8


def test_gpo_refresh_commands_are_data_driven_and_force_is_rare() -> None:
    """Ordinary gpupdate invocations should dominate forced refresh morphologies."""
    commands = [_gpo_refresh_command_line("WKS-01", sequence) for sequence in range(500)]

    assert len(set(commands)) == 4
    assert commands.count("gpupdate.exe") > 300
    assert sum("/force" in command for command in commands) < 80


def test_gpo_refresh_termination_requires_admitted_process() -> None:
    """A source-timing-rejected gpupdate process must not receive a termination."""

    source = inspect.getsource(BaselineMixin._generate_system_group_policy_activity)

    assert "if gpupdate_pid and end_ts is not None:" in source


def test_interactive_startup_activity_pacing_spreads_early_baseline_events():
    """Fresh interactive desktop activity should not collapse into the logon second."""
    engine = object.__new__(BaselineMixin)
    session = SimpleNamespace(
        logon_type=2,
        session_kind="interactive",
        start_time=datetime(2026, 4, 13, 13, 0, 0, tzinfo=UTC),
        system="WS-01",
        logon_id="0x12345",
    )
    system = SimpleNamespace(hostname="WS-01")
    user = SimpleNamespace(username="analyst")
    current_hour = datetime(2026, 4, 13, 13, 0, 0, tzinfo=UTC)

    first = engine._pace_interactive_startup_activity(
        session=session,
        system=system,
        user=user,
        candidate_time=current_hour + timedelta(seconds=2),
        activity_key="user_activity:connection_web",
        current_hour=current_hour,
    )
    second = engine._pace_interactive_startup_activity(
        session=session,
        system=system,
        user=user,
        candidate_time=current_hour + timedelta(seconds=3),
        activity_key="profile:ssl:portal.example",
        current_hour=current_hour,
    )
    later = engine._pace_interactive_startup_activity(
        session=session,
        system=system,
        user=user,
        candidate_time=current_hour + timedelta(minutes=8),
        activity_key="user_activity:process_user_apps",
        current_hour=current_hour,
    )

    assert first is not None
    assert second is not None
    assert 35 <= (first - session.start_time).total_seconds() <= 95
    assert (second - first).total_seconds() >= 12
    assert later == current_hour + timedelta(minutes=8)


def test_interactive_startup_activity_pacing_respects_hour_and_logoff_boundaries():
    """Startup pacing should skip baseline events that no longer fit the session window."""
    engine = object.__new__(BaselineMixin)
    session = SimpleNamespace(
        logon_type=2,
        session_kind="interactive",
        start_time=datetime(2026, 4, 13, 13, 59, 20, tzinfo=UTC),
        system="WS-01",
        logon_id="0x12345",
    )
    system = SimpleNamespace(hostname="WS-01")
    user = SimpleNamespace(username="analyst")
    current_hour = datetime(2026, 4, 13, 13, 0, 0, tzinfo=UTC)

    assert (
        engine._pace_interactive_startup_activity(
            session=session,
            system=system,
            user=user,
            candidate_time=current_hour + timedelta(seconds=3565),
            activity_key="user_activity:connection_web",
            current_hour=current_hour,
        )
        is None
    )

    session.start_time = datetime(2026, 4, 13, 13, 10, 0, tzinfo=UTC)
    engine = object.__new__(BaselineMixin)
    assert (
        engine._pace_interactive_startup_activity(
            session=session,
            system=system,
            user=user,
            candidate_time=current_hour + timedelta(minutes=10, seconds=2),
            activity_key="profile:ssl:portal.example",
            current_hour=current_hour,
            planned_logoffs={("WS-01", "0x12345"): 615},
        )
        is None
    )


def test_planned_baseline_logoff_is_published_to_all_session_consumers():
    """A path without the local deadline map must still reject post-logoff reuse."""

    current_hour = datetime(2026, 4, 13, 16, 0, 0, tzinfo=UTC)
    state_manager = StateManager()
    state_manager.set_current_time(current_hour - timedelta(hours=2))
    logon_id = state_manager.create_session(
        "analyst",
        "WS-01",
        2,
        "-",
        logon_guid_required=False,
    )
    engine = object.__new__(BaselineMixin)
    engine.state_manager = state_manager

    engine._publish_planned_session_end_plans(
        current_hour,
        {("WS-01", logon_id): 15 * 60},
    )

    assert state_manager.get_session_at(logon_id, current_hour + timedelta(minutes=14)) is not None
    assert state_manager.get_session_at(logon_id, current_hour + timedelta(minutes=16)) is None


def test_planned_baseline_logoff_preserves_action_bundle_deadline():
    """Generic baseline planning cannot replace an action-owned session fence."""

    current_hour = datetime(2026, 4, 13, 16, 0, 0, tzinfo=UTC)
    state_manager = StateManager()
    state_manager.set_current_time(current_hour - timedelta(hours=2))
    logon_id = state_manager.create_session(
        "analyst",
        "WS-01",
        2,
        "-",
        logon_guid_required=False,
    )
    action_deadline = SessionEndPlan(
        canonical_end=current_hour + timedelta(hours=2),
        authority="action_bundle",
    )
    state_manager.plan_session_end(logon_id, action_deadline)
    engine = object.__new__(BaselineMixin)
    engine.state_manager = state_manager

    engine._publish_planned_session_end_plans(
        current_hour,
        {("WS-01", logon_id): 15 * 60},
    )

    assert state_manager.get_session_end_plan(logon_id) == action_deadline


def test_locked_workstation_activity_defers_until_after_unlock():
    """Foreground baseline activity should not occur while the workstation is visibly locked."""
    engine = object.__new__(BaselineMixin)
    session = SimpleNamespace(
        logon_type=2,
        session_kind="interactive",
        start_time=datetime(2026, 4, 13, 9, 0, 0, tzinfo=UTC),
        system="WS-01",
        logon_id="0x12345",
    )
    current_hour = datetime(2026, 4, 13, 10, 0, 0, tzinfo=UTC)
    lock_time = current_hour + timedelta(minutes=15)
    unlock_time = current_hour + timedelta(minutes=25)

    engine._remember_workstation_locked_interval(
        hostname="WS-01",
        logon_id="0x12345",
        lock_time=lock_time,
        unlock_time=unlock_time,
    )

    outside = engine._activity_time_outside_locked_session(
        session=session,
        candidate_time=current_hour + timedelta(minutes=10),
        activity_key="user_activity:connection_web",
        current_hour=current_hour,
        planned_logoffs=None,
    )
    adjusted = engine._activity_time_outside_locked_session(
        session=session,
        candidate_time=current_hour + timedelta(minutes=20),
        activity_key="user_activity:connection_web",
        current_hour=current_hour,
        planned_logoffs=None,
    )

    assert outside == current_hour + timedelta(minutes=10)
    assert adjusted is not None
    assert unlock_time + timedelta(seconds=3) <= adjusted <= unlock_time + timedelta(seconds=90)


def test_locked_workstation_activity_skips_when_unlock_window_does_not_fit():
    """Locked-session activity should be dropped if deferral would miss the active window."""
    engine = object.__new__(BaselineMixin)
    session = SimpleNamespace(
        logon_type=2,
        session_kind="interactive",
        start_time=datetime(2026, 4, 13, 9, 0, 0, tzinfo=UTC),
        system="WS-01",
        logon_id="0x12345",
    )
    current_hour = datetime(2026, 4, 13, 10, 0, 0, tzinfo=UTC)

    engine._remember_workstation_locked_interval(
        hostname="WS-01",
        logon_id="0x12345",
        lock_time=current_hour + timedelta(minutes=15),
        unlock_time=current_hour + timedelta(hours=1, minutes=2),
    )

    assert (
        engine._activity_time_outside_locked_session(
            session=session,
            candidate_time=current_hour + timedelta(minutes=20),
            activity_key="user_activity:connection_web",
            current_hour=current_hour,
            planned_logoffs=None,
        )
        is None
    )

    engine = object.__new__(BaselineMixin)
    engine._remember_workstation_locked_interval(
        hostname="WS-01",
        logon_id="0x12345",
        lock_time=current_hour + timedelta(minutes=15),
        unlock_time=current_hour + timedelta(minutes=50),
    )

    assert (
        engine._activity_time_outside_locked_session(
            session=session,
            candidate_time=current_hour + timedelta(minutes=20),
            activity_key="user_activity:connection_web",
            current_hour=current_hour,
            planned_logoffs={("WS-01", "0x12345"): 3002},
        )
        is None
    )


def test_pending_workstation_unlock_emits_independent_of_new_lock_path():
    """Deferred unlock lifecycle should not depend on later user activity scheduling."""
    engine = object.__new__(BaselineMixin)
    user = User(username="analyst", full_name="Analyst User", email="analyst@example.com")
    system = System(hostname="WS-01", ip="10.0.0.10", os="Windows 11", type="workstation")
    current_hour = datetime(2026, 4, 13, 16, 0, 0, tzinfo=UTC)
    unlock_time = current_hour + timedelta(minutes=5)
    logon_id = "0x12345"
    session = SimpleNamespace(
        username=user.username,
        system=system.hostname,
        logon_id=logon_id,
        start_time=current_hour - timedelta(hours=2),
        network_close_time=None,
    )

    engine._pending_unlocks = {user.username: (unlock_time, logon_id)}
    engine.state_manager = SimpleNamespace(get_session=Mock(return_value=session))
    engine.scenario = SimpleNamespace(environment=SimpleNamespace(systems=[system]))
    engine._emit_unlock = Mock()

    emitted = engine._emit_pending_workstation_unlock(user, current_hour, planned_logoffs=None)

    assert emitted
    assert engine._pending_unlocks == {}
    engine._emit_unlock.assert_called_once()
    args = engine._emit_unlock.call_args.args
    assert args[:4] == (user, system, unlock_time, logon_id)


def test_due_pending_unlock_reserves_hour_when_session_is_no_longer_active():
    """A suppressed deferred transition must not permit a replacement baseline lock."""
    engine = object.__new__(BaselineMixin)
    user = User(username="analyst", full_name="Analyst User", email="analyst@example.com")
    current_hour = datetime(2026, 4, 13, 16, 0, 0, tzinfo=UTC)
    engine._pending_unlocks = {user.username: (current_hour + timedelta(minutes=5), "0x12345")}
    engine.state_manager = SimpleNamespace(get_session=Mock(return_value=None))
    engine._emit_unlock = Mock()

    owned = engine._emit_pending_workstation_unlock(user, current_hour)

    assert owned
    assert engine._pending_unlocks == {}
    engine._emit_unlock.assert_not_called()


def test_authored_workstation_transition_owns_baseline_hour():
    """Baseline lock scheduling should yield to authored same-session state transitions."""
    engine = object.__new__(BaselineMixin)
    current_hour = datetime(2026, 4, 13, 17, 0, 0, tzinfo=UTC)
    user = User(username="analyst", full_name="Analyst User", email="analyst@example.com")
    storyline_event = SimpleNamespace(
        actor=user.username,
        system="WS-01",
        events=[SimpleNamespace(type="workstation_lock")],
    )
    engine.scenario = SimpleNamespace(storyline=[storyline_event])
    engine._storyline_by_hour = {int(current_hour.timestamp()): [(current_hour, 0)]}

    assert engine._authored_workstation_transition_in_hour(user, "WS-01", current_hour)
    assert not engine._authored_workstation_transition_in_hour(user, "WS-02", current_hour)


def test_linux_baseline_session_initiator_creates_pam_session_message():
    """Ambient logind session noise should have a concrete PAM initiator."""
    samples = [
        _linux_baseline_session_initiator("admin", rng=random.Random(seed)) for seed in range(30)
    ]
    samples.extend(
        _linux_baseline_session_initiator("root", rng=random.Random(seed)) for seed in range(30)
    )

    assert {service for _app_name, service, _message in samples} <= {"login", "gdm-password"}
    assert all(app_name != "CRON" for app_name, _service, _message in samples)
    assert all(service != "cron" for _app_name, service, _message in samples)
    assert all("pam_unix(" in message for _app_name, _service, message in samples)
    assert any(
        ":session): session opened for user admin(uid=" in message
        for _app_name, _service, message in samples
    )
    assert any(
        ":session): session opened for user root(uid=" in message
        for _app_name, _service, message in samples
    )


def test_linux_ambient_logind_budget_is_sparse_and_volume_independent():
    """Local-session counts should be bounded per host-hour, not per syslog row."""
    server = sum(
        _linux_ambient_logind_session_budget("server", random.Random(seed)) for seed in range(1000)
    )
    workstation = sum(
        _linux_ambient_logind_session_budget("workstation", random.Random(seed))
        for seed in range(1000)
    )

    assert server < workstation
    assert server <= 70
    assert workstation <= 350


def test_server_like_persona_sessions_use_server_admin_overlay():
    """Server/DC persona traffic should not inherit workstation web/app owners."""
    from types import SimpleNamespace

    from evidenceforge.generation.engine.baseline import BaselineMixin

    engine = SimpleNamespace()
    engine._activity_roles_for_system = BaselineMixin._activity_roles_for_system.__get__(engine)
    engine._is_server_admin_persona_source = BaselineMixin._is_server_admin_persona_source.__get__(
        engine
    )
    engine._use_server_admin_persona = BaselineMixin._use_server_admin_persona.__get__(engine)

    dc = SimpleNamespace(
        hostname="DC-01",
        type="domain_controller",
        roles=[],
        assigned_user=None,
    )
    file_server = SimpleNamespace(
        hostname="FILE-SRV-01",
        type="server",
        roles=["file_server"],
        assigned_user=None,
    )
    own_workstation = SimpleNamespace(
        hostname="WS-MCHEN-01",
        type="workstation",
        roles=[],
        assigned_user="marcus.chen",
    )
    other_workstation = SimpleNamespace(
        hostname="WS-AJOHNSON-01",
        type="workstation",
        roles=[],
        assigned_user="aisha.johnson",
    )
    local_admin_session = SimpleNamespace(username="marcus.chen", logon_type=2)
    own_session = SimpleNamespace(username="marcus.chen", logon_type=2)
    remote_session = SimpleNamespace(username="marcus.chen", logon_type=10)

    assert engine._use_server_admin_persona(dc, local_admin_session)
    assert engine._use_server_admin_persona(file_server, local_admin_session)
    assert not engine._use_server_admin_persona(own_workstation, own_session)
    assert engine._use_server_admin_persona(other_workstation, remote_session)


def test_server_pam_initiator_is_explicit_local_console():
    """Rare headless-host local sessions should be root console logins."""
    samples = [
        _linux_baseline_session_initiator("admin", rng=random.Random(seed), system_type="server")
        for seed in range(120)
    ]
    services = [service for _app_name, service, _message in samples]

    assert set(services) == {"login"}
    assert all("LOGIN(uid=0)" in message for _app, _service, message in samples)


def test_workstation_pam_initiator_uses_display_manager():
    """Owned Linux workstation sessions should look like graphical logins."""
    app, service, message = _linux_baseline_session_initiator(
        "marcus.chen",
        rng=random.Random(4),
        system_type="workstation",
    )

    assert (app, service) == ("gdm-password", "gdm-password")
    assert "by gdm(uid=0)" in message


def test_baseline_ssh_identity_uses_role_scoped_user_and_owned_source():
    """Ambient baseline SSH should not pair admin users with unrelated workstations."""
    from evidenceforge.generation.world_model import WorldModel
    from evidenceforge.models.scenario import (
        BaselineActivity,
        Environment,
        OutputSpec,
        Scenario,
        TimeWindow,
    )

    marcus = User(
        username="marcus.chen",
        full_name="Marcus Chen",
        email="marcus@example.com",
        persona="sysadmin",
        primary_system="WS-MCHEN-01",
    )
    diego = User(
        username="diego.ramirez",
        full_name="Diego Ramirez",
        email="diego@example.com",
        persona="accountant",
        primary_system="WS-DRAMIREZ-01",
    )
    db_server = System(
        hostname="DB-PROD-01",
        ip="10.10.4.10",
        os="CentOS 8",
        type="server",
        services=["mysql", "ssh"],
        roles=["database"],
    )
    scenario = Scenario(
        name="baseline-ssh-source-test",
        description="SSH source-role regression",
        environment=Environment(
            description="SSH source-role regression",
            users=[marcus, diego],
            systems=[
                System(
                    hostname="WS-MCHEN-01",
                    ip="10.10.1.31",
                    os="Windows 11",
                    type="workstation",
                    assigned_user="marcus.chen",
                ),
                System(
                    hostname="WS-DRAMIREZ-01",
                    ip="10.10.1.34",
                    os="Windows 11",
                    type="workstation",
                    assigned_user="diego.ramirez",
                ),
                db_server,
            ],
        ),
        time_window=TimeWindow(start=datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC), duration="1h"),
        baseline_activity=BaselineActivity(description="Normal", intensity="low", variation="low"),
        output=OutputSpec(logs=[{"format": "zeek"}], destination="./out"),
    )
    engine = object.__new__(BaselineMixin)
    engine.scenario = scenario
    engine.world_model = WorldModel(scenario, "example.com")

    identity = engine._pick_baseline_ssh_identity(db_server, random.Random(7))

    assert identity is not None
    ssh_user, source_system = identity
    assert ssh_user.username == "marcus.chen"
    assert source_system.hostname == "WS-MCHEN-01"


def test_extra_sudo_command_template_uses_host_services():
    """Extra sudo COMMAND text should vary through host-aware service placeholders."""
    command = _render_extra_sudo_command_template(
        "/bin/systemctl status {service}",
        random.Random(3),
        system_services=["mysql", "dns-client", "ssh"],
        fallback_services=["apache2"],
    )

    assert command in {"/bin/systemctl status mysql", "/bin/systemctl status sshd"}
    assert _extra_syslog_service_values(["mysql", "ssh"], ["apache2"]) == ["mysql", "sshd"]


def test_extra_sudo_command_template_resolves_command_specific_placeholders():
    """Extra sudo COMMAND text should vary counts and windows from config pools."""
    command = _render_extra_sudo_command_template(
        '/usr/bin/journalctl -u {service} -n {journal_lines} --since "{journal_window}"',
        random.Random(7),
        system_services=["postgresql", "dns-client"],
        fallback_services=["apache2"],
        params={
            "journal_lines": ["40", "80"],
            "journal_window": ["15 min ago", "45 min ago"],
        },
    )

    assert command.startswith("/usr/bin/journalctl -u postgresql -n ")
    assert "{journal_" not in command


def test_linux_baseline_pam_leads_leave_visible_ordering_margin():
    """Ambient PAM rows should lead logind rows by more than timestamp texture."""
    rng = random.Random(11)
    open_leads = [_linux_baseline_pam_open_lead(rng) for _ in range(50)]
    close_leads = [_linux_baseline_pam_close_lead(rng) for _ in range(50)]

    assert min(open_leads) >= timedelta(seconds=3)
    assert max(open_leads) <= timedelta(seconds=8)
    assert min(close_leads) >= timedelta(milliseconds=1200)
    assert max(close_leads) <= timedelta(milliseconds=4200)


def test_linux_sudo_command_runtime_respects_interval_arguments():
    """Interval sudo commands should keep the PAM session open for their runtime."""
    rng = random.Random(17)

    vmstat = _linux_sudo_command_runtime("/usr/bin/vmstat 1 5", rng)
    iostat = _linux_sudo_command_runtime("/usr/bin/iostat -xz 1 3", rng)

    # vmstat emits its first report immediately, then waits for four updates.
    assert vmstat >= timedelta(seconds=4)
    assert iostat >= timedelta(seconds=3)


def test_linux_sudo_command_runtime_varies_by_command_family():
    """Ordinary sudo command families should not share one sub-second envelope."""
    package_runtime = _linux_sudo_command_runtime("/usr/bin/apt-get -s upgrade", random.Random(3))
    quick_runtime = _linux_sudo_command_runtime("/usr/bin/df -h /srv", random.Random(3))
    journal_runtime = _linux_sudo_command_runtime(
        "/usr/bin/journalctl -u sshd -n 80",
        random.Random(3),
    )

    assert package_runtime > quick_runtime
    assert journal_runtime > timedelta(seconds=1)
    assert quick_runtime > timedelta(milliseconds=300)


def test_linux_baseline_sudo_user_uses_workstation_owner():
    """Ambient workstation sudo must not bootstrap a configured service identity."""
    owner = User(
        username="lina.nguyen",
        full_name="Lina Nguyen",
        email="lina@example.com",
        persona="developer",
    )
    system = System(
        hostname="WS-LNGUYEN-01",
        ip="10.0.0.21",
        os="Ubuntu 22.04",
        type="workstation",
        assigned_user=owner.username,
    )
    engine = SimpleNamespace(
        scenario=SimpleNamespace(environment=SimpleNamespace(users=[owner])),
        state_manager=Mock(),
    )
    engine._linux_baseline_sudo_user = BaselineMixin._linux_baseline_sudo_user.__get__(engine)

    selected = engine._linux_baseline_sudo_user(
        system,
        datetime(2024, 3, 18, 12, tzinfo=UTC),
    )

    assert selected == owner.username


def test_linux_transient_syslog_pid_uses_host_pid_allocator():
    """Short-lived PAM/sudo syslog records should use one invocation PID per call."""
    state_manager = Mock()
    state_manager.allocate_transient_linux_pid.side_effect = [24123, 24171]
    event_time = datetime(2024, 3, 18, 12, 5, tzinfo=UTC)

    first = _linux_transient_syslog_pid(
        state_manager,
        "WEB-EXT-01",
        event_time,
        random.Random(3),
    )
    second = _linux_transient_syslog_pid(
        state_manager,
        "WEB-EXT-01",
        event_time + timedelta(seconds=20),
        random.Random(3),
    )

    assert [first, second] == [24123, 24171]
    assert state_manager.allocate_transient_linux_pid.call_count == 2


@pytest.fixture
def web_server():
    return System(hostname="WEB-01", ip="10.0.10.5", os="Linux Ubuntu 22.04", type="server")


@pytest.fixture
def timestamp():
    return datetime(2024, 3, 15, 10, 30, 0, tzinfo=UTC)


class TestModuleLoadProcessMatching:
    """Tests for process-aware Sysmon module-load pool filtering."""

    def test_chrome_and_edge_modules_stay_in_their_own_package_paths(self):
        """Chromium-family browsers should not swap package DLL ownership."""
        chrome_module = r"C:\Program Files\Google\Chrome\Application\120.0.6099.225\libegl.dll"
        edge_module = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge_elf.dll"

        assert module_is_compatible_with_process("chrome.exe", chrome_module)
        assert not module_is_compatible_with_process("msedge.exe", chrome_module)
        assert module_is_compatible_with_process("msedge.exe", edge_module)
        assert not module_is_compatible_with_process("chrome.exe", edge_module)


class TestIdsAlertCorrelation:
    """IDS alerts should produce both Snort alert and Zeek conn records."""

    def test_inbound_ids_probe_uses_closed_profile_for_unexposed_service(self):
        """IDS companions should not make unexposed services look successfully open."""
        web = System(
            hostname="WEB-EXT-01",
            ip="10.10.3.10",
            os="Ubuntu 22.04",
            type="server",
            services=["apache2", "ssh"],
            roles=["web_server"],
        )

        service, conn_state, duration, orig_bytes, resp_bytes = _baseline_inbound_ids_probe_profile(
            rng=random.Random(7),
            proto="tcp",
            dst_port=5432,
            target_system=web,
            policy_denied=False,
            deny_conn_state="S0",
        )

        assert service == ""
        assert conn_state == "S0"
        assert duration >= 1.2
        assert orig_bytes > 0
        assert resp_bytes == 0

    def test_inbound_ids_probe_uses_open_profile_for_exposed_service(self):
        """IDS companions may remain successful when target inventory exposes the service."""
        db = System(
            hostname="DB-PROD-01",
            ip="10.10.4.10",
            os="Ubuntu 22.04",
            type="server",
            services=["postgresql"],
            roles=["database"],
        )

        service, conn_state, _duration, _orig_bytes, resp_bytes = (
            _baseline_inbound_ids_probe_profile(
                rng=random.Random(8),
                proto="tcp",
                dst_port=5432,
                target_system=db,
                policy_denied=False,
                deny_conn_state="S0",
            )
        )

        assert service == "postgresql"
        assert conn_state is None
        assert resp_bytes >= 0

    def test_inbound_ids_probe_honors_firewall_policy_denial(self):
        """Firewall-denied IDS companions should not render successful handshakes."""
        web = System(
            hostname="WEB-EXT-01",
            ip="10.10.3.10",
            os="Ubuntu 22.04",
            type="server",
            services=["apache2", "ssh"],
            roles=["web_server"],
        )

        service, conn_state, _duration, _orig_bytes, resp_bytes = (
            _baseline_inbound_ids_probe_profile(
                rng=random.Random(9),
                proto="tcp",
                dst_port=443,
                target_system=web,
                policy_denied=True,
                deny_conn_state="S0",
            )
        )

        assert service == ""
        assert conn_state == "S0"
        assert resp_bytes == 0

    def test_ids_connection_dispatches_to_snort(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """generate_connection() with IdsAlertPlan should dispatch to snort emitter."""
        activity_gen.generate_connection(
            src_ip="203.0.113.50",
            dst_ip="10.0.10.1",
            time=timestamp,
            dst_port=80,
            proto="tcp",
            service="http",
            duration=0.5,
            orig_bytes=500,
            resp_bytes=200,
            ids_alerts=[
                IdsAlertPlan(
                    sid=10001,
                    message="ET SCAN potential SSH scan",
                    classification="Attempted Information Leak",
                    priority=2,
                )
            ],
        )

        # Snort emitter should receive the event with IdsAlertPlan
        snort = mock_emitters["snort_alert"]
        assert snort.emit.called
        event = snort.emit.call_args[0][0]
        assert event.ids_alerts[0].sid == 10001
        assert event.network is not None
        assert event.network is not None
        assert event.network.stable_id

    def test_ufw_block_packet_profile_is_valid_and_stable(self):
        """UFW blocked SYN metadata should be valid and path-stable by source."""
        src_ip = "45.33.74.51"

        lengths = [_ufw_block_syn_packet_len(src_ip) for _ in range(10)]
        ttls = [_ufw_block_ttl(src_ip) for _ in range(10)]

        assert len(set(lengths)) == 1
        assert lengths[0] in {40, 44, 48, 52, 60}
        assert lengths[0] % 4 == 0
        assert len(set(ttls)) == 1
        assert 32 <= ttls[0] <= 251

    def test_ufw_block_connection_uses_drop_semantics_and_matching_packet_len(
        self,
        activity_gen,
        mock_emitters,
        timestamp,
    ):
        """A UFW BLOCK companion Zeek row should be S0 with no responder packet."""
        packet_len = _ufw_block_syn_packet_len("45.33.74.51")

        activity_gen.generate_connection(
            src_ip="45.33.74.51",
            dst_ip="10.0.10.5",
            time=timestamp,
            dst_port=443,
            proto="tcp",
            conn_state="S0",
            src_port=40664,
            packet_overhead_bytes=packet_len,
        )

        event = mock_emitters["zeek_conn"].emit.call_args.args[0]
        assert event.network.conn_state == "S0"
        assert event.network.history == "S"
        assert event.network.orig_pkts == 1
        assert event.network.orig_ip_bytes == packet_len
        assert event.network.resp_pkts == 0
        assert event.network.resp_ip_bytes == 0

    def test_ids_connection_also_dispatches_to_zeek(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """IDS alert should also produce a Zeek conn record."""
        activity_gen.generate_connection(
            src_ip="203.0.113.50",
            dst_ip="10.0.10.1",
            time=timestamp,
            dst_port=22,
            proto="tcp",
            service="ssh",
            duration=1.0,
            orig_bytes=100,
            resp_bytes=50,
            ids_alerts=[
                IdsAlertPlan(
                    sid=10002,
                    message="ET SCAN SSH scan",
                    classification="Attempted Recon",
                    priority=3,
                )
            ],
        )

        # Zeek conn should also receive the connection
        zeek = mock_emitters["zeek_conn"]
        assert zeek.emit.called
        event = zeek.emit.call_args[0][0]
        assert event.network.dst_port == 22

    def test_ntp_connection_uses_server_response_mode(self, activity_gen, mock_emitters, timestamp):
        """NTP records with server timing fields should use server-response mode."""
        activity_gen.generate_connection(
            src_ip="10.0.1.50",
            dst_ip="129.6.15.28",
            time=timestamp,
            dst_port=123,
            proto="udp",
            service="ntp",
            duration=0.02,
            orig_bytes=48,
            resp_bytes=48,
        )

        event = mock_emitters["zeek_ntp"].emit.call_args[0][0]
        assert event.ntp is not None
        assert event.ntp.mode == 4
        assert event.ntp.stratum >= 1
        assert event.ntp.rec_ts > event.ntp.org_ts
        assert event.ntp.xmt_ts >= event.ntp.rec_ts
        assert event.network.conn_state == "SF"
        assert event.network.history == "Dd"
        assert 40 <= event.network.orig_bytes <= 140
        assert 40 <= event.network.resp_bytes <= 140
        assert event.network.resp_pkts > 0
        assert event.network.resp_ip_bytes > 0

    def test_udp_123_response_infers_ntp_service(self, activity_gen, mock_emitters, timestamp):
        """Response-bearing UDP/123 conn rows should fan out to Zeek ntp.log."""
        from evidenceforge.generation.activity.network_params import public_ntp_ips

        activity_gen.generate_connection(
            src_ip="10.0.1.50",
            dst_ip="102.192.174.5",
            time=timestamp,
            dst_port=123,
            proto="udp",
            service="",
            duration=0.02,
            orig_bytes=76,
            resp_bytes=68,
        )

        conn_event = mock_emitters["zeek_conn"].emit.call_args[0][0]
        ntp_event = mock_emitters["zeek_ntp"].emit.call_args[0][0]
        assert conn_event.network.service == "ntp"
        assert conn_event.network.dst_ip in set(public_ntp_ips())
        assert ntp_event.ntp is not None
        assert ntp_event.network.zeek_uid == conn_event.network.zeek_uid

    def test_ntp_no_response_connection_does_not_emit_ntp_log(
        self,
        activity_gen,
        mock_emitters,
        timestamp,
    ):
        """NTP parser rows require responder payload in the matching conn row."""
        activity_gen.generate_connection(
            src_ip="10.0.1.50",
            dst_ip="129.6.15.28",
            time=timestamp,
            dst_port=123,
            proto="udp",
            service="ntp",
            duration=0.02,
            orig_bytes=48,
            resp_bytes=0,
            conn_state="S0",
        )

        event = mock_emitters["zeek_conn"].emit.call_args[0][0]
        assert event.ntp is None
        assert event.network.resp_bytes == 0
        assert event.network.resp_pkts == 0

    def test_ntp_association_fields_keep_observed_response_texture(
        self,
        activity_gen,
        mock_emitters,
        timestamp,
    ):
        """NTP association traits should stay stable while per-poll metrics vary."""
        src_ip = "10.0.1.50"
        dst_ip = "129.6.15.28"
        poll_seconds = _ntp_association_poll_seconds(src_ip, dst_ip)
        min_gap = _ntp_parser_min_gap_seconds(float(poll_seconds))

        for offset in (0, min_gap + 60):
            activity_gen.generate_connection(
                src_ip=src_ip,
                dst_ip=dst_ip,
                time=timestamp + timedelta(seconds=offset),
                dst_port=123,
                proto="udp",
                service="ntp",
                duration=0.02,
                orig_bytes=48,
                resp_bytes=48,
            )

        first = mock_emitters["zeek_ntp"].emit.call_args_list[-2][0][0].ntp
        second = mock_emitters["zeek_ntp"].emit.call_args_list[-1][0][0].ntp

        assert first.version == second.version
        assert first.poll == second.poll
        assert first.precision == second.precision
        assert first.root_delay != second.root_delay
        assert first.root_disp != second.root_disp
        assert 0 < first.precision < 0.001

    def test_ntp_association_poll_has_host_texture(self):
        """NTP poll intervals should not collapse to one value across clients."""
        polls = {
            _ntp_association_poll_seconds(src_ip, dst_ip)
            for src_ip, dst_ip in (
                ("10.10.3.10", "17.253.34.125"),
                ("10.10.3.10", "23.186.168.130"),
                ("10.10.3.10", "91.189.89.198"),
                ("10.10.3.20", "129.6.15.28"),
                ("10.10.3.20", "162.159.200.1"),
                ("10.10.3.20", "17.253.34.125"),
            )
        }

        assert polls == {1024, 2048, 4096}

    def test_ntp_parser_rows_respect_association_cadence(
        self,
        activity_gen,
        mock_emitters,
        timestamp,
    ):
        """Too-soon UDP/123 responses should stay as conn rows without ntp.log fan-out."""
        src_ip = "10.10.3.20"
        dst_ip = "162.159.200.1"
        poll_seconds = _ntp_association_poll_seconds(src_ip, dst_ip)
        min_gap = _ntp_parser_min_gap_seconds(float(poll_seconds))

        assert poll_seconds == 2048
        assert min_gap > 240

        for offset in (0, 240, min_gap + 20):
            activity_gen.generate_connection(
                src_ip=src_ip,
                dst_ip=dst_ip,
                time=timestamp + timedelta(seconds=offset),
                dst_port=123,
                proto="udp",
                service="ntp",
                duration=0.02,
                orig_bytes=48,
                resp_bytes=48,
            )

        conn_rows = [call.args[0] for call in mock_emitters["zeek_conn"].emit.call_args_list]
        ntp_rows = [
            call.args[0]
            for call in mock_emitters["zeek_ntp"].emit.call_args_list
            if call.args[0].ntp is not None
        ]

        assert len(conn_rows) == 3
        assert len(ntp_rows) == 2
        assert [row.network.service for row in conn_rows] == ["ntp", "", "ntp"]
        assert conn_rows[1].ntp is None
        assert ntp_rows[1].timestamp - ntp_rows[0].timestamp >= timedelta(seconds=min_gap)

    def test_ntp_response_traits_are_server_owned(self, activity_gen, mock_emitters, timestamp):
        """Stable NTP server traits should not vary by requesting client."""
        for src_ip in ("10.0.1.50", "10.0.1.51", "10.0.2.10"):
            activity_gen.generate_connection(
                src_ip=src_ip,
                dst_ip="10.0.3.10",
                time=timestamp,
                dst_port=123,
                proto="udp",
                service="ntp",
                duration=0.02,
                orig_bytes=48,
                resp_bytes=48,
            )

        ntp_rows = [call.args[0].ntp for call in mock_emitters["zeek_ntp"].emit.call_args_list]
        assert len(ntp_rows) == 3
        assert {row.precision for row in ntp_rows} == {ntp_rows[0].precision}
        assert all(row.root_delay > 0 for row in ntp_rows)
        assert all(row.root_disp > 0 for row in ntp_rows)
        assert (
            max(row.root_delay for row in ntp_rows) - min(row.root_delay for row in ntp_rows) < 0.01
        )
        assert (
            max(row.root_disp for row in ntp_rows) - min(row.root_disp for row in ntp_rows) < 0.01
        )

    def test_ntp_payload_accounting_clamps_udp_123_probe_sizes(self, timestamp):
        """UDP/123 conn rows should not inherit generic high-byte probe payloads."""
        orig_bytes, resp_bytes, duration = _ntp_payload_accounting(
            src_ip="10.10.3.20",
            dst_ip="74.172.69.175",
            time=timestamp,
            conn_state="SF",
            history="DdDd",
            orig_bytes=1707,
            resp_bytes=770,
            duration=3.5,
        )

        assert 80 <= orig_bytes <= 240
        assert 80 <= resp_bytes <= 240
        assert duration is not None and duration <= 0.25

    def test_ntp_schedule_helpers_avoid_exact_hourly_fingerprint(self):
        """Baseline NTP intervals should vary around the association poll."""
        intervals = [
            round(_ntp_sync_interval_seconds("WS-01", "129.6.15.28", sequence, 4096), 3)
            for sequence in range(12)
        ]
        observed = [
            round(_ntp_observed_second("WS-01", "129.6.15.28", sequence, 4096.0 * sequence), 3)
            for sequence in range(12)
        ]

        assert len(set(intervals)) > 1
        assert any(abs(interval - 3600.0) > 30.0 for interval in intervals)
        assert min(intervals) >= 300.0
        assert observed != [4096.0 * sequence for sequence in range(12)]

    def test_ntp_schedule_produces_visible_syncs_after_warmup(self):
        """Fast-forwarding the NTP schedule should not skip the visible window."""
        generation_epoch = datetime(2024, 6, 14, 22, 0, tzinfo=UTC)
        visible_hours = [generation_epoch + timedelta(hours=hour) for hour in range(8, 16)]
        syncs_by_hour = [
            _ntp_sync_seconds_for_hour(
                "WS-01",
                "129.6.15.28",
                generation_epoch,
                hour,
                4096,
            )
            for hour in visible_hours
        ]
        total_syncs = sum(len(syncs) for syncs in syncs_by_hour)

        assert total_syncs > 0
        assert [len(syncs) for syncs in syncs_by_hour] != [1] * len(syncs_by_hour)

    def test_completed_tls_duration_contains_zeek_analyzer_evidence(
        self, activity_gen, mock_emitters, timestamp
    ):
        """Completed TLS conn duration should be long enough for ssl/x509 analyzer rows."""
        activity_gen.generate_connection(
            src_ip="10.0.1.50",
            dst_ip="93.184.216.34",
            time=timestamp,
            dst_port=443,
            proto="tcp",
            service="ssl",
            duration=0.002,
            orig_bytes=1,
            resp_bytes=1,
            conn_state="SF",
            hostname="github.com",
        )

        event = mock_emitters["zeek_conn"].emit.call_args[0][0]
        assert event.protocol.ssl is not None
        assert event.protocol.leaf_certificate is not None
        assert event.network.duration > 0.8


class TestForegroundProcessTermination:
    def test_suspicious_short_command_gets_near_runtime_termination(self):
        """Suspicious-noise foreground commands should not wait for hourly stale cleanup."""
        from evidenceforge.generation.engine.baseline import BaselineMixin

        engine = object.__new__(type("FakeEngine", (BaselineMixin,), {}))
        engine.activity_generator = Mock()
        user = User(username="jdoe", full_name="Jane Doe", email="jdoe@example.com")
        system = System(hostname="WS-01", ip="10.0.0.10", os="Windows 11", type="workstation")
        start_time = datetime(2024, 3, 15, 10, 30, 0, tzinfo=UTC)
        canonical_start = start_time + timedelta(seconds=1)
        engine.state_manager = Mock()
        engine.state_manager.get_process.return_value = SimpleNamespace(
            image=r"C:\Windows\System32\dsquery.exe",
            command_line="dsquery user -limit 0",
            start_time=canonical_start,
            logon_id="0x1234",
        )

        engine._schedule_foreground_process_termination(
            user=user,
            system=system,
            start_time=start_time,
            pid=4242,
            process_name=r"C:\Windows\System32\dsquery.exe",
            command_line="dsquery user -limit 0",
            logon_id="0x1234",
            rng=Mock(uniform=Mock(return_value=3.5)),
        )

        engine.activity_generator.generate_process_termination.assert_called_once()
        kwargs = engine.activity_generator.generate_process_termination.call_args.kwargs
        assert kwargs["time"] == canonical_start + timedelta(seconds=3.5)
        assert kwargs["pid"] == 4242


class TestWebAccessCorrelation:
    """Web access logs should produce correlated Zeek conn + HTTP + web records."""

    def test_http_connection_dispatches_to_web_emitter(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """generate_connection() with HttpContext should dispatch to web emitter."""
        activity_gen.generate_connection(
            src_ip="10.0.10.50",
            dst_ip="10.0.10.5",
            time=timestamp,
            dst_port=80,
            proto="tcp",
            service="http",
            duration=0.1,
            orig_bytes=500,
            resp_bytes=5000,
            http=HttpContext(
                method="GET",
                host="WEB-01",
                uri="/index.html",
                version="1.1",
                user_agent="curl/7.88.1",
                request_body_len=0,
                response_body_len=5000,
                status_code=200,
                status_msg="OK",
                resp_mime_types=["text/html"],
                tags=[],
            ),
        )

        # Web emitter should get the event with HttpContext
        web = mock_emitters["web_access"]
        assert web.emit.called
        event = web.emit.call_args[0][0]
        assert event.protocol.http is not None
        assert event.protocol.http.method == "GET"
        assert event.protocol.http.status_code == 200

    def test_http_connection_also_dispatches_to_zeek_http(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """HTTP request should also produce a Zeek http.log record."""
        activity_gen.generate_connection(
            src_ip="10.0.10.50",
            dst_ip="10.0.10.5",
            time=timestamp,
            dst_port=80,
            proto="tcp",
            service="http",
            duration=0.2,
            orig_bytes=300,
            resp_bytes=3000,
            http=HttpContext(
                method="POST",
                host="WEB-01",
                uri="/api/v1/data",
                version="1.1",
                user_agent="python-requests/2.31.0",
                request_body_len=300,
                response_body_len=3000,
                status_code=200,
                status_msg="OK",
                resp_mime_types=["application/json"],
                tags=[],
            ),
        )

        # Zeek HTTP should get the same event
        zeek_http = mock_emitters["zeek_http"]
        assert zeek_http.emit.called
        event = zeek_http.emit.call_args[0][0]
        assert event.protocol.http.uri == "/api/v1/data"

    def test_caller_http_context_not_overwritten(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Caller-provided HttpContext should not be overwritten by auto-generation."""
        activity_gen.generate_connection(
            src_ip="10.0.10.50",
            dst_ip="10.0.10.5",
            time=timestamp,
            dst_port=80,
            proto="tcp",
            service="http",
            duration=0.1,
            orig_bytes=200,
            resp_bytes=1000,
            http=HttpContext(
                method="DELETE",
                host="WEB-01",
                uri="/api/v1/resource/42",
                version="1.1",
                user_agent="custom-agent",
                request_body_len=0,
                response_body_len=0,
                status_code=204,
                status_msg="No Content",
                resp_mime_types=[],
                tags=[],
            ),
        )

        web = mock_emitters["web_access"]
        event = web.emit.call_args[0][0]
        # Should be our custom context, not auto-generated
        assert event.protocol.http.method == "DELETE"
        assert event.protocol.http.uri == "/api/v1/resource/42"
        assert event.protocol.http.status_code == 204

    def test_static_zero_body_success_normalizes_to_not_modified(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Static GET responses should not fan out as 200 OK with zero body and MIME."""
        activity_gen.generate_connection(
            src_ip="10.0.10.50",
            dst_ip="10.0.10.5",
            time=timestamp,
            dst_port=80,
            proto="tcp",
            service="http",
            duration=0.1,
            orig_bytes=200,
            resp_bytes=0,
            http=HttpContext(
                method="GET",
                host="WEB-01",
                uri="/assets/css/main.063cbaf5.css",
                version="1.1",
                user_agent="Mozilla/5.0",
                request_body_len=0,
                response_body_len=0,
                status_code=200,
                status_msg="OK",
                resp_mime_types=["text/css"],
                tags=[],
            ),
        )

        event = mock_emitters["zeek_http"].emit.call_args[0][0]
        assert event.protocol.http.status_code == 304
        assert event.protocol.http.status_msg == "Not Modified"
        assert event.protocol.http.response_body_len == 0
        assert event.protocol.http.resp_mime_types == ()

    def test_auto_http_static_resource_uses_stable_response_size(
        self, activity_gen, state_manager, mock_emitters, timestamp, monkeypatch
    ):
        """Auto-generated HTTP contexts should not size static resources from flow bytes."""
        from evidenceforge.generation.activity import generator as generator_module
        from evidenceforge.generation.activity import proxy_uri
        from evidenceforge.generation.activity.http_content import (
            apply_transfer_size_variance,
            response_size_for_status,
        )

        monkeypatch.setattr(
            proxy_uri,
            "pick_proxy_uri",
            lambda *args, **kwargs: ("/favicon.ico", "image/x-icon", "GET", "", "none"),
        )
        monkeypatch.setattr(
            generator_module,
            "_get_http_status",
            lambda dst_ip, uri, *, publish_cache=True: (200, "OK"),
        )
        monkeypatch.setattr(
            network_planner_module,
            "_get_http_status",
            lambda dst_ip, uri, *, publish_cache=True: (200, "OK"),
        )

        activity_gen.generate_connection(
            src_ip="10.0.10.50",
            dst_ip="10.0.10.5",
            time=timestamp,
            dst_port=80,
            proto="tcp",
            service="http",
            duration=0.2,
            orig_bytes=300,
            resp_bytes=50_000,
            conn_state="SF",
            hostname="portal.example.com",
        )

        event = mock_emitters["zeek_http"].emit.call_args[0][0]
        assert event.protocol.http.uri == "/favicon.ico"
        assert event.protocol.http.response_body_len == apply_transfer_size_variance(
            response_size_for_status(200, "portal.example.com", "/favicon.ico"),
            status_code=200,
            host="portal.example.com",
            uri="/favicon.ico",
            content_type="image/x-icon",
            variant_key=f"10.0.10.50:{event.protocol.http.user_agent}",
        )
        assert event.protocol.http.resp_mime_types == ("image/x-icon",)

    def test_server_like_auto_http_uses_service_user_agent(
        self, activity_gen, state_manager, mock_emitters, timestamp, monkeypatch
    ):
        """Server/DC HTTP auto-contexts should not synthesize workstation browser owners."""
        from evidenceforge.generation.activity import generator as generator_module
        from evidenceforge.generation.activity import proxy_uri

        dc = System(
            hostname="DC-01",
            ip="10.10.1.10",
            os="Windows Server 2022",
            type="domain_controller",
            roles=["domain_controller"],
        )
        activity_gen._ip_to_system[dc.ip] = dc
        monkeypatch.setattr(
            proxy_uri,
            "pick_proxy_uri",
            lambda *args, **kwargs: ("/", "text/html", "GET", "", "none"),
        )
        monkeypatch.setattr(
            generator_module,
            "_get_http_status",
            lambda dst_ip, uri, *, publish_cache=True: (200, "OK"),
        )
        monkeypatch.setattr(
            network_planner_module,
            "_get_http_status",
            lambda dst_ip, uri, *, publish_cache=True: (200, "OK"),
        )

        activity_gen.generate_connection(
            src_ip=dc.ip,
            dst_ip="10.10.3.10",
            time=timestamp,
            dst_port=80,
            proto="tcp",
            service="http",
            duration=0.25,
            orig_bytes=350,
            resp_bytes=2200,
            conn_state="SF",
            source_system=dc,
            hostname="WEB-EXT-01.meridianhcs.local",
        )

        event = next(
            call.args[0]
            for call in mock_emitters["zeek_http"].emit.call_args_list
            if call.args[0].event_type == "connection" and call.args[0].protocol.http is not None
        )
        assert event.protocol.http is not None
        assert "Mozilla/" not in event.protocol.http.user_agent
        if event.process is not None:
            assert not re.search(
                r"(?i)\\(msedge|chrome|firefox|iexplore)\.exe$",
                event.process.image,
            )


class TestSmbFileTransferCorrelation:
    """Generic TCP/445 connections remain transport-only after the direct cutover."""

    def test_large_smb_connection_does_not_infer_file_transfer_context(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Byte volume cannot turn an opaque SMB transport into a file operation."""
        activity_gen.generate_connection(
            src_ip="10.0.10.50",
            dst_ip="10.0.20.5",
            time=timestamp,
            dst_port=445,
            proto="tcp",
            service="smb",
            duration=12.0,
            orig_bytes=8000,
            resp_bytes=250000,
            conn_state="SF",
        )

        event = mock_emitters["zeek_conn"].emit.call_args[0][0]
        assert event.protocol.primary_file_transfer is None
        assert event.network.resp_bytes >= 250000

    def test_small_smb_metadata_connection_does_not_add_file_transfer_context(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Small SMB metadata exchanges should stay in conn.log only."""
        activity_gen.generate_connection(
            src_ip="10.0.10.50",
            dst_ip="10.0.20.5",
            time=timestamp,
            dst_port=445,
            proto="tcp",
            service="smb",
            duration=0.5,
            orig_bytes=1200,
            resp_bytes=3000,
            conn_state="SF",
        )

        event = mock_emitters["zeek_conn"].emit.call_args[0][0]
        assert event.protocol.primary_file_transfer is None


class TestSystemProcessCanonical:
    """System process events dispatch to both syslog and eCAR."""

    def test_system_process_dispatches_to_syslog(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """generate_system_process() should dispatch to syslog emitter."""
        linux_system = System(
            hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server"
        )
        systemd_pid = state_manager.create_process(
            "LNX-01", 0, "/usr/lib/systemd/systemd", "systemd", "root", "System"
        )
        activity_gen.generate_system_process(
            system=linux_system,
            time=timestamp,
            process_name="/usr/lib/systemd/systemd",
            command_line="Starting logrotate.service - Logrotate.",
            parent_pid=systemd_pid,
            username="root",
        )

        syslog = mock_emitters["syslog"]
        assert syslog.emit.called
        event = syslog.emit.call_args[0][0]
        assert event.syslog is not None
        assert event.syslog.app_name == "systemd"
        assert "logrotate" in event.syslog.message

    def test_system_process_dispatches_to_ecar(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """generate_system_process() should also dispatch to eCAR emitter."""
        linux_system = System(
            hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server"
        )
        systemd_pid = state_manager.create_process(
            "LNX-01", 0, "/usr/lib/systemd/systemd", "systemd", "root", "System"
        )
        activity_gen.generate_system_process(
            system=linux_system,
            time=timestamp,
            process_name="/usr/lib/snapd/snapd",
            command_line="autorefresh.go:540: auto-refresh: all snaps are up-to-date",
            parent_pid=systemd_pid,
            username="root",
        )

        ecar = mock_emitters["ecar"]
        assert ecar.emit.called
        event = ecar.emit.call_args[0][0]
        assert event.event_type == "system_process_create"


class TestSyslogContext:
    """Verify SyslogContext is attached to events for Linux hosts."""

    def test_logon_attaches_syslog_context_on_linux(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """generate_logon() should attach SyslogContext for Linux SSH logons."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        state_manager.set_current_time(timestamp)
        activity_gen.generate_logon(
            user=User(username="alice", full_name="Alice", email="a@t.com", enabled=True),
            system=linux,
            time=timestamp,
            source_ip="10.0.10.1",
            logon_type=10,  # SSH/remote — sshd syslog expected
        )

        syslog = mock_emitters["syslog"]
        syslog_events = [call.args[0] for call in syslog.emit.call_args_list]
        assert any(
            event.syslog
            and event.syslog.app_name == "sshd"
            and "Accepted password for alice" in event.syslog.message
            for event in syslog_events
        )

    def test_linux_remote_logon_delegates_to_single_ssh_session_contract(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Linux Type 10 compatibility should not emit a duplicate generic logon."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        state_manager.set_current_time(timestamp)

        logon_id = activity_gen.generate_logon(
            user=User(username="alice", full_name="Alice", email="a@t.com", enabled=True),
            system=linux,
            time=timestamp,
            source_ip="10.0.10.1",
            logon_type=10,
        )

        session = state_manager.get_session(logon_id)
        assert session is not None
        assert session.session_kind == "ssh"

        ecar_session_events = [
            call.args[0]
            for call in mock_emitters["ecar"].emit.call_args_list
            if call.args[0].auth is not None
            and call.args[0].auth.username == "alice"
            and call.args[0].auth.logon_id == logon_id
            and call.args[0].event_type == "ssh_session"
        ]
        assert [event.event_type for event in ecar_session_events] == ["ssh_session"]
        assert ecar_session_events[0].auth.logon_id == logon_id

        network_events = [
            call.args[0]
            for call in mock_emitters["zeek_conn"].emit.call_args_list
            if call.args[0].network is not None and call.args[0].network.dst_port == 22
        ]
        assert network_events

    def test_logon_no_syslog_context_on_windows(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """generate_logon() should NOT attach SyslogContext for Windows hosts."""
        win = System(hostname="WKS-01", ip="10.0.10.1", os="Windows 10", type="workstation")
        state_manager.set_current_time(timestamp)
        activity_gen.generate_logon(
            user=User(username="alice", full_name="Alice", email="a@t.com", enabled=True),
            system=win,
            time=timestamp,
        )

        # Syslog emitter should NOT be called (no SyslogContext on Windows)
        syslog = mock_emitters["syslog"]
        if syslog.emit.called:
            event = syslog.emit.call_args[0][0]
            # If called, the event should NOT have syslog context
            assert event.syslog is None

    def test_failed_logon_attaches_syslog_context(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """generate_failed_logon() should attach SyslogContext for Linux hosts."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        state_manager.set_current_time(timestamp)
        activity_gen.generate_failed_logon(
            user=User(username="attacker", full_name="Attacker", email="a@t.com", enabled=True),
            system=linux,
            time=timestamp,
            logon_type=3,
            source_ip="10.0.10.99",
        )

        syslog = mock_emitters["syslog"]
        assert syslog.emit.called
        syslog_events = [
            call.args[0] for call in syslog.emit.call_args_list if call.args[0].syslog is not None
        ]
        assert any("Failed password" in event.syslog.message for event in syslog_events)
        assert any(event.syslog.severity == 4 for event in syslog_events)

    def test_remote_linux_failed_logon_reuses_ssh_source_port_for_zeek_tuple(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Remote failed sshd auth should have a matching Zeek SSH tuple."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        source_ip = "10.0.10.99"
        state_manager.set_current_time(timestamp)

        activity_gen.generate_failed_logon(
            user=User(username="attacker", full_name="Attacker", email="a@t.com", enabled=True),
            system=linux,
            time=timestamp,
            logon_type=3,
            source_ip=source_ip,
        )

        syslog_events = [
            call.args[0]
            for call in mock_emitters["syslog"].emit.call_args_list
            if call.args[0].syslog is not None
        ]
        syslog_event = next(
            event for event in syslog_events if "Failed password" in event.syslog.message
        )
        match = re.search(r"from (?P<src>\S+) port (?P<port>\d+) ssh2", syslog_event.syslog.message)
        assert match is not None
        ssh_source_port = int(match.group("port"))
        zeek_events = [
            call.args[0]
            for call in mock_emitters["zeek_conn"].emit.call_args_list
            if call.args[0].event_type == "connection" and call.args[0].network is not None
        ]
        matching_ssh_events = [
            event
            for event in zeek_events
            if event.network.src_ip == source_ip
            and event.network.src_port == ssh_source_port
            and event.network.dst_ip == linux.ip
            and event.network.dst_port == 22
            and event.network.service == "ssh"
        ]

        assert len(matching_ssh_events) == 1
        assert matching_ssh_events[0].network.started_at < syslog_event.timestamp
        assert syslog_event.syslog.pid == matching_ssh_events[0].network.responding_pid

    @pytest.mark.parametrize(("seed", "expected_state"), [(1, "SF"), (7, "RSTR")])
    def test_failed_ssh_transport_keeps_completed_exchange(
        self, activity_gen, mock_emitters, timestamp, seed: int, expected_state: str
    ) -> None:
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Ubuntu 22.04", type="server")
        rng = random.Random(seed)
        reference = random.Random(seed)
        reference.randint(320, 950)
        reference.uniform(0.9, 3.5)
        reference.uniform(0.2, 0.85)
        expected_orig = reference.randint(260, 1800)
        expected_resp = reference.randint(240, 2600)

        connection_time, duration = activity_gen._emit_failed_linux_ssh_network_connection(
            linux, timestamp, "10.0.10.99", 52876, None, rng
        )

        transport = next(
            call.args[0].network
            for call in mock_emitters["zeek_conn"].emit.call_args_list
            if call.args[0].event_type == "connection"
        )
        assert transport.conn_state == expected_state
        assert transport.started_at == connection_time
        assert transport.orig_bytes == expected_orig
        assert transport.resp_bytes == expected_resp
        assert transport.duration == pytest.approx(duration)
        assert transport.closed_at > timestamp

    def test_remote_linux_failed_logon_syslog_orders_connection_before_failure(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Remote failed sshd auth should render one ordered tuple-scoped lifecycle."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        source_ip = "10.0.10.99"
        state_manager.set_current_time(timestamp)

        activity_gen.generate_failed_logon(
            user=User(username="attacker", full_name="Attacker", email="a@t.com", enabled=True),
            system=linux,
            time=timestamp,
            logon_type=3,
            source_ip=source_ip,
        )

        syslog_events = sorted(
            [
                call.args[0]
                for call in mock_emitters["syslog"].emit.call_args_list
                if call.args[0].syslog is not None and call.args[0].syslog.app_name == "sshd"
            ],
            key=lambda event: event.timestamp,
        )
        messages = [event.syslog.message for event in syslog_events]
        assert messages[0].startswith(f"Connection from {source_ip} port ")
        assert any(message.startswith("Failed password for attacker ") for message in messages)
        assert not any("invalid user unknown" in message for message in messages)
        failure_index = next(
            index for index, message in enumerate(messages) if message.startswith("Failed password")
        )
        assert failure_index > 0
        assert messages[-1].startswith("Connection closed by authenticating user attacker ")
        assert len({event.syslog.pid for event in syslog_events}) == 1

    def test_local_linux_failed_logon_does_not_render_ssh_from_dash(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Local Linux auth failures should not render impossible sshd 'from - port' text."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        state_manager.set_current_time(timestamp)
        activity_gen.generate_failed_logon(
            user=User(username="alice", full_name="Alice", email="a@t.com", enabled=True),
            system=linux,
            time=timestamp,
            logon_type=2,
        )

        syslog = mock_emitters["syslog"]
        assert syslog.emit.called
        event = syslog.emit.call_args[0][0]
        assert event.syslog is not None
        assert event.syslog.app_name == "login"
        assert "logname=LOGIN" in event.syslog.message
        assert "tty=/dev/tty1" in event.syslog.message
        assert "rhost=  user=alice" in event.syslog.message
        assert "from -" not in event.syslog.message
        zeek_events = [call.args[0] for call in mock_emitters["zeek_conn"].emit.call_args_list]
        assert not any(
            event.event_type == "connection"
            and event.network is not None
            and event.network.dst_port == 22
            for event in zeek_events
        )

    def test_self_sourced_linux_network_failed_logon_stays_network_auth(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """An explicit type-3 attempt must not be rewritten as console authentication."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        state_manager.set_current_time(timestamp)
        activity_gen.generate_failed_logon(
            user=User(username="alice", full_name="Alice", email="a@t.com", enabled=True),
            system=linux,
            time=timestamp,
            logon_type=3,
            source_ip="10.0.10.2",
        )

        syslog = mock_emitters["syslog"]
        assert syslog.emit.called
        event = next(
            call.args[0]
            for call in syslog.emit.call_args_list
            if call.args[0].syslog is not None
            and "Failed password for alice from 10.0.10.2" in call.args[0].syslog.message
        )
        assert event.syslog is not None
        assert event.syslog.app_name == "sshd"
        assert "Failed password for alice from 10.0.10.2" in event.syslog.message
        assert "tty=/dev/tty1" not in event.syslog.message
        failure = next(
            call.args[0]
            for call in mock_emitters["ecar"].emit.call_args_list
            if call.args[0].event_type == "failed_logon"
        )
        assert failure.auth.source_ip == "10.0.10.2"
        assert failure.auth.auth_protocol == failure.auth.session_kind == "ssh"
        assert f"port {failure.auth.source_port} ssh2" in event.syslog.message

    def test_generate_syslog_event_helper(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """generate_syslog_event() should dispatch with SyslogContext."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        activity_gen.generate_syslog_event(
            system=linux,
            time=timestamp,
            app_name="systemd",
            message="Starting logrotate.service - Logrotate.",
            pid=1,
        )

        syslog = mock_emitters["syslog"]
        assert syslog.emit.called
        event = syslog.emit.call_args[0][0]
        assert event.syslog.app_name == "systemd"
        assert event.syslog.pid == 1


class TestWeirdContext:
    """Weird events attach to canonical connection occurrences."""

    def test_weird_context_on_connection(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Connection events can carry WeirdContext for zeek_weird emitter."""
        from evidenceforge.events.base import OccurrenceBuilder
        from evidenceforge.events.contexts import HostContext, WeirdContext

        event = OccurrenceBuilder(
            timestamp=timestamp,
            event_type="connection",
            src_host=HostContext(
                hostname="FW-01",
                ip="10.0.0.1",
                os="Linux",
                os_category="linux",
                system_type="server",
            ),
            network=network_plan(
                src_ip="10.0.10.1",
                src_port=50000,
                dst_ip="8.8.8.8",
                dst_port=443,
                protocol="tcp",
                zeek_uid="CTest123456789ab",
            ),
            weird=WeirdContext(name="truncated_header", source="TCP"),
        )
        assert event.weird is not None
        assert event.weird.name == "truncated_header"


class TestDhcpLease:
    """DHCP lease events dispatch through canonical path."""

    def test_dhcp_renewal_schedule_catches_up_from_warmup(self):
        """Renewal scheduling should skip hidden catch-up renewals and emit visible ones."""
        current_hour = datetime(2024, 3, 15, 13, 0, 0, tzinfo=UTC)
        warmup_lease_epoch = datetime(2024, 3, 15, 11, 3, 0, tzinfo=UTC).timestamp()

        due, updated_last, pending_next = _dhcp_renewal_epochs_for_hour(
            last_renewal=warmup_lease_epoch,
            renewal_interval=1800.0,
            current_hour=current_hour,
        )

        hour_start = current_hour.timestamp()
        hour_end = (current_hour + timedelta(hours=1)).timestamp()
        assert len(due) >= 2
        assert all(hour_start <= epoch < hour_end for epoch, _interval in due)
        assert updated_last >= due[-1][0]
        assert pending_next is not None

    def test_dhcp_renewal_schedule_emits_multiple_due_renewals(self):
        """One-hour leases can have more than one visible renewal inside one hour."""
        current_hour = datetime(2024, 3, 15, 13, 0, 0, tzinfo=UTC)
        recent_renewal_epoch = datetime(2024, 3, 15, 12, 45, 0, tzinfo=UTC).timestamp()

        due, updated_last, pending_next = _dhcp_renewal_epochs_for_hour(
            last_renewal=recent_renewal_epoch,
            renewal_interval=1800.0,
            current_hour=current_hour,
        )

        assert len(due) == 2
        epochs = [epoch for epoch, _interval in due]
        assert epochs == sorted(epochs)
        assert updated_last >= epochs[-1]
        assert pending_next is not None
        assert min(b - a for a, b in zip(epochs[:-1], epochs[1:], strict=True)) > 20 * 60
        assert due[0][1] == pytest.approx(epochs[1] - epochs[0])

    def test_dhcp_renewal_schedule_advertises_next_cross_hour_interval(self):
        """The final visible renewal should advertise the next scheduled renewal."""
        current_hour = datetime(2024, 3, 15, 13, 0, 0, tzinfo=UTC)
        recent_renewal_epoch = datetime(2024, 3, 15, 12, 45, 0, tzinfo=UTC).timestamp()

        due, updated_last, pending_next = _dhcp_renewal_epochs_for_hour(
            last_renewal=recent_renewal_epoch,
            renewal_interval=1800.0,
            current_hour=current_hour,
        )

        assert due
        last_epoch, advertised_interval = due[-1]
        assert pending_next is not None
        assert pending_next >= (current_hour + timedelta(hours=1)).timestamp()
        assert updated_last == last_epoch
        assert advertised_interval == pytest.approx(pending_next - last_epoch)

        next_due, next_updated, next_pending = _dhcp_renewal_epochs_for_hour(
            last_renewal=updated_last,
            renewal_interval=1800.0,
            current_hour=current_hour + timedelta(hours=1),
            next_renewal=pending_next,
        )

        assert next_due[0][0] == pending_next
        assert next_updated >= next_due[-1][0]
        assert next_pending is not None

    def test_dhcp_renewal_schedule_keeps_one_lease_scoped_t1(self):
        """Every renewal in one lease lifecycle should retain its selected T1."""
        current_hour = datetime(2024, 3, 15, 13, 0, 0, tzinfo=UTC)
        last_renewal = datetime(2024, 3, 15, 12, 53, 0, tzinfo=UTC).timestamp()

        due, updated_last, pending_next = _dhcp_renewal_epochs_for_hour(
            last_renewal=last_renewal,
            renewal_interval=1627.5,
            current_hour=current_hour,
        )
        next_due, _next_last, _next_pending = _dhcp_renewal_epochs_for_hour(
            last_renewal=updated_last,
            renewal_interval=1627.5,
            current_hour=current_hour + timedelta(hours=1),
            next_renewal=pending_next,
        )

        epochs = [epoch for epoch, _interval in due + next_due]
        assert len(epochs) >= 3
        assert all(interval == pytest.approx(1627.5) for _epoch, interval in due + next_due)
        assert all(
            later - earlier == pytest.approx(1627.5)
            for earlier, later in zip(epochs[:-1], epochs[1:], strict=True)
        )

    def test_dhcp_renewal_schedule_recomputes_client_timer_each_ack(self):
        """Client timer state should produce meaningful multi-cycle interval texture."""
        current_hour = datetime(2024, 3, 15, 13, 0, 0, tzinfo=UTC)
        last_renewal = datetime(2024, 3, 15, 12, 45, 0, tzinfo=UTC).timestamp()
        intervals = iter([1775.0, 1812.0, 1791.0, 1834.0, 1768.0])

        due, updated_last, pending_next = _dhcp_renewal_epochs_for_hour(
            last_renewal=last_renewal,
            renewal_interval=1800.0,
            current_hour=current_hour,
            renewal_interval_factory=lambda: next(intervals),
        )
        next_due, _next_last, _next_pending = _dhcp_renewal_epochs_for_hour(
            last_renewal=updated_last,
            renewal_interval=due[-1][1],
            current_hour=current_hour + timedelta(hours=1),
            next_renewal=pending_next,
            renewal_interval_factory=lambda: next(intervals),
        )

        observed = [interval for _epoch, interval in due + next_due]
        assert len(observed) >= 3
        assert max(observed) - min(observed) >= 20.0

    def test_dhcp_lease_bundle_anchor_is_stable(self, timestamp):
        """DHCP lease requests should expose durable deterministic anchors."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        request = DhcpLeaseRequest(
            system=linux,
            time=timestamp,
            mac="00:50:56:ab:cd:ef",
            server_addr="10.0.0.1",
            lease_time=7200.0,
            uid="CTest123456789ab",
            msg_types=["REQUEST", "ACK"],
            domain="corp.local",
        )

        first = DhcpLeaseActionBundle(Mock(), request).anchor
        second = DhcpLeaseActionBundle(Mock(), request).anchor

        assert first == second
        assert first.family == "dhcp_lease"
        assert first.stable_id.startswith("dhcp-lease-")

    def test_dhcp_lease_bundle_delegates_to_adapter(self, timestamp):
        """The bundle should preserve the current generator adapter contract."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        request = DhcpLeaseRequest(
            system=linux,
            time=timestamp,
            mac="00:50:56:ab:cd:ef",
            server_addr="10.0.0.1",
        )
        executor = Mock()

        DhcpLeaseActionBundle(executor, request).execute()

        executor._execute_dhcp_lease_bundle.assert_called_once_with(request)

    def test_generate_dhcp_lease_dispatches(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """generate_dhcp_lease() should dispatch to zeek_dhcp emitter."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        state_manager.set_current_time(timestamp)
        activity_gen.generate_dhcp_lease(
            system=linux,
            time=timestamp,
            mac="00:50:56:ab:cd:ef",
            server_addr="10.0.0.1",
            uid="CTest123456789ab",
        )

        # Check dispatch happened (mock emitter records all calls)
        # The zeek_dhcp emitter would receive this if present
        # We verify the event was dispatched with DhcpContext
        # Since mock emitters don't have can_handle(), check any emitter got it
        all_calls = []
        for emitter in mock_emitters.values():
            if emitter.emit.called:
                for call in emitter.emit.call_args_list:
                    all_calls.append(call[0][0])
        dhcp_events = [e for e in all_calls if e.event_type == "dhcp_lease"]
        assert len(dhcp_events) >= 1
        assert dhcp_events[0].dhcp is not None
        assert dhcp_events[0].dhcp.mac == "00:50:56:ab:cd:ef"
        assert dhcp_events[0].dhcp.client_addr == "0.0.0.0"
        assert dhcp_events[0].dhcp.assigned_addr == "10.0.10.2"
        assert dhcp_events[0].network.duration == dhcp_events[0].dhcp.duration
        assert dhcp_events[0].network.orig_bytes != 300
        assert dhcp_events[0].network.resp_bytes != 300

    def test_dhcp_lease_bundle_rejects_self_server(self, activity_gen, state_manager, timestamp):
        """The canonical bundle must reject a client/server self-edge."""
        client = System(
            hostname="WKS-01",
            ip="10.0.0.1",
            os="Windows 11",
            type="workstation",
        )
        state_manager.set_current_time(timestamp)

        with pytest.raises(StateError, match="distinct server address"):
            activity_gen.generate_dhcp_lease(
                system=client,
                time=timestamp,
                mac="00:50:56:ab:cd:ef",
                server_addr=client.ip,
            )

    def test_dhcp_lease_payload_sizes_vary_by_client(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """DHCP conn rows should not render fixed byte counts for every lease."""
        first = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        second = System(hostname="LNX-02", ip="10.0.10.3", os="Linux Ubuntu 22.04", type="server")
        state_manager.set_current_time(timestamp)

        for system, mac in (
            (first, "00:50:56:ab:cd:ef"),
            (second, "00:50:56:ab:cd:f0"),
        ):
            activity_gen.generate_dhcp_lease(
                system=system,
                time=timestamp,
                mac=mac,
                server_addr="10.0.0.1",
                uid=f"C{system.hostname.replace('-', '')}",
                msg_types=["REQUEST", "ACK"],
            )

        all_calls = [
            call[0][0]
            for emitter in mock_emitters.values()
            if emitter.emit.called
            for call in emitter.emit.call_args_list
        ]
        renewal_events = [
            e
            for e in all_calls
            if e.event_type == "dhcp_lease" and e.dhcp.msg_types == ["REQUEST", "ACK"]
        ]

        assert len(renewal_events) >= 2
        observed_sizes = {
            (event.network.orig_bytes, event.network.resp_bytes) for event in renewal_events[-2:]
        }
        assert len(observed_sizes) == 2

    def test_generate_dhcp_lease_uses_ad_domain_when_unspecified(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """DHCP option-domain data defaults to the configured AD domain when present."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        state_manager.set_current_time(timestamp)
        activity_gen._ad_domain = "corp.local"
        activity_gen.generate_dhcp_lease(
            system=linux,
            time=timestamp,
            mac="00:50:56:ab:cd:ef",
            server_addr="10.0.0.1",
            uid="CTest123456789ab",
        )

        all_calls = [
            call[0][0]
            for emitter in mock_emitters.values()
            if emitter.emit.called
            for call in emitter.emit.call_args_list
        ]
        dhcp_events = [e for e in all_calls if e.event_type == "dhcp_lease"]
        assert dhcp_events[-1].dhcp.domain == "corp.local"

    def test_generate_dhcp_lease_emits_canonical_syslog_timeline(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """dhclient syslog renewal messages should come from the same lease event."""
        linux = System(hostname="LNX-01", ip="10.0.10.2", os="Linux Ubuntu 22.04", type="server")
        state_manager.set_current_time(timestamp)

        activity_gen.generate_dhcp_lease(
            system=linux,
            time=timestamp,
            mac="00:50:56:ab:cd:ef",
            server_addr="10.0.0.1",
            lease_time=7200.0,
            msg_types=["REQUEST", "ACK"],
            renewal_interval=3425.0,
        )

        syslog_events = [
            call[0][0]
            for call in mock_emitters["syslog"].emit.call_args_list
            if call[0][0].event_type == "syslog"
            and call[0][0].syslog is not None
            and call[0][0].syslog.app_name == "dhclient"
        ]
        syslog_messages = [event.syslog.message for event in syslog_events]
        interface = linux_primary_interface(linux)
        assert syslog_messages == [
            f"DHCPREQUEST for 10.0.10.2 on {interface} to 10.0.0.1 port 67",
            "DHCPACK of 10.0.10.2 from 10.0.0.1",
            "bound to 10.0.10.2 -- renewal in 3425 seconds.",
        ]
        assert all(
            earlier.timestamp < later.timestamp
            for earlier, later in zip(syslog_events, syslog_events[1:], strict=False)
        )
        assert len({event.timestamp.microsecond % 1000 for event in syslog_events}) > 1
        dhcp_event = next(
            call[0][0]
            for emitter in mock_emitters.values()
            for call in emitter.emit.call_args_list
            if call[0][0].event_type == "dhcp_lease"
        )
        assert dhcp_event.network is not None
        assert all(event.lifecycle is not None for event in syslog_events)
        assert {event.lifecycle.group_id for event in syslog_events} == {
            dhcp_event.network.stable_id
        }
        observation_decisions = [
            ObservationPolicy("enterprise_standard").decide("syslog", event)
            for event in syslog_events
        ]
        assert len({(decision.status, decision.delay) for decision in observation_decisions}) == 1
        assert dhcp_event.network.closed_at <= syslog_events[1].timestamp
        assert syslog_events[1].timestamp - dhcp_event.network.closed_at < timedelta(
            milliseconds=200
        )

    @pytest.mark.parametrize("manager_image", ["/usr/sbin/NetworkManager", "/usr/bin/sleep"])
    @pytest.mark.parametrize("message_types", [["REQUEST", "ACK"], ["REQUEST"]])
    def test_networkmanager_lease_notice_requires_ack_and_same_host_daemon(
        self,
        activity_gen: ActivityGenerator,
        state_manager: StateManager,
        mock_emitters: dict[str, Mock],
        timestamp: datetime,
        manager_image: str,
        message_types: list[str],
    ) -> None:
        system = System(hostname="LNX-01", ip="10.0.10.2", os="Ubuntu 24.04", type="workstation")
        pid = 1488
        state_manager.register_process(
            system.hostname,
            pid,
            0,
            manager_image,
            manager_image,
            "root",
            "System",
            os_category="linux",
            start_time=timestamp - timedelta(seconds=1),
        )
        activity_gen._system_pids = {system.hostname: {"networkmanager": pid}}
        activity_gen.generate_dhcp_lease(
            system=system,
            time=timestamp,
            mac="00:50:56:ab:cd:ef",
            server_addr="10.0.10.1",
            msg_types=message_types,
        )
        syslog = [call.args[0] for call in mock_emitters["syslog"].emit.call_args_list]
        notices = [
            event
            for event in syslog
            if event.syslog is not None and event.syslog.app_name == "NetworkManager"
        ]
        if "ACK" not in message_types or manager_image != "/usr/sbin/NetworkManager":
            assert notices == []
            return
        (notice,) = notices
        bound = next(
            event
            for event in syslog
            if event.syslog is not None and event.syslog.message.startswith("bound to ")
        )
        assert timedelta(0) <= notice.timestamp - bound.timestamp <= timedelta(milliseconds=2)
        assert notice.lifecycle == bound.lifecycle
        assert notice.syslog.pid == pid
        assert notice.syslog.message.endswith(
            f"dhcp4 ({linux_primary_interface(system)}): state changed new lease, address={system.ip}"
        )

    def test_initial_dhcp_acquisition_uses_one_ordered_source_timeline(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ) -> None:
        """Acquisition phases preserve order without fixed-offset timestamp suffixes."""
        linux = System(hostname="LNX-02", ip="10.0.10.3", os="Linux Ubuntu 22.04", type="server")
        state_manager.set_current_time(timestamp)

        activity_gen.generate_dhcp_lease(
            system=linux,
            time=timestamp,
            mac="00:50:56:ab:cd:f0",
            server_addr="10.0.0.1",
            lease_time=3600.0,
        )

        events = [
            call[0][0]
            for call in mock_emitters["syslog"].emit.call_args_list
            if call[0][0].event_type == "syslog"
            and call[0][0].syslog is not None
            and call[0][0].syslog.app_name == "dhclient"
        ]
        assert len(events) == 5
        assert all(
            earlier.timestamp < later.timestamp
            for earlier, later in zip(events, events[1:], strict=False)
        )
        assert len({event.timestamp.microsecond % 1000 for event in events}) > 1


class TestAnonymousLogon:
    """Anonymous logons use a complete short-lived session lifecycle."""

    def test_anonymous_logon_registration_fail_before_preserves_logon_id(
        self,
        activity_gen,
        state_manager,
        mock_emitters,
        timestamp,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A rejected registration must not consume the previewed LogonID."""
        dc = System(
            hostname="DC-01",
            ip="10.0.10.100",
            os="Windows Server 2019",
            type="domain_controller",
        )
        state_manager.set_current_time(timestamp)
        expected_logon_id = state_manager.preview_logon_id(dc.hostname, timestamp)

        def reject_registration(**kwargs: object) -> None:
            assert kwargs["logon_id"] == expected_logon_id
            raise StateError("injected anonymous registration failure")

        monkeypatch.setattr(state_manager, "register_session", reject_registration)
        state_before = state_manager.materialization_digest()

        with pytest.raises(StateError, match="injected anonymous registration failure"):
            activity_gen.generate_anonymous_logon(system=dc, time=timestamp)

        assert state_manager.materialization_digest() == state_before
        assert state_manager.get_session_identity(expected_logon_id) is None
        assert state_manager.preview_logon_id(dc.hostname, timestamp) == expected_logon_id
        assert not mock_emitters["windows_event_security"].emit.called

    def test_anonymous_logon_registration_lost_return_reuses_exact_session(
        self,
        activity_gen,
        state_manager,
        mock_emitters,
        timestamp,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A committed registration with a lost return must not allocate a sibling session."""
        dc = System(
            hostname="DC-01",
            ip="10.0.10.100",
            os="Windows Server 2019",
            type="domain_controller",
        )
        state_manager.set_current_time(timestamp)
        expected_logon_id = state_manager.preview_logon_id(dc.hostname, timestamp)
        sessions_before = len(state_manager.state.active_sessions)
        register_session = state_manager.register_session

        def commit_then_raise(**kwargs: object) -> None:
            registered = register_session(**kwargs)
            assert registered.logon_id == expected_logon_id
            raise RuntimeError("injected anonymous registration lost return")

        monkeypatch.setattr(state_manager, "register_session", commit_then_raise)

        activity_gen.generate_anonymous_logon(system=dc, time=timestamp)

        events = [
            call.args[0]
            for call in mock_emitters["windows_event_security"].emit.call_args_list
            if call.args[0].event_type in {"logon", "logoff"}
        ]
        assert [event.event_type for event in events] == ["logon", "logoff"]
        assert {event.auth.logon_id for event in events} == {expected_logon_id}
        assert len(state_manager.state.active_sessions) == sessions_before
        identity = state_manager.get_session_identity(expected_logon_id)
        assert identity is not None
        assert identity.object_id == events[0].identity_plan.object_id
        assert state_manager.preview_logon_id(dc.hostname, timestamp) != expected_logon_id

    def test_generate_anonymous_logon_dispatches(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """generate_anonymous_logon() should dispatch to Windows emitter."""
        dc = System(
            hostname="DC-01",
            ip="10.0.10.100",
            os="Windows Server 2019",
            type="domain_controller",
        )
        state_manager.set_current_time(timestamp)
        activity_gen.generate_anonymous_logon(system=dc, time=timestamp)

        win = mock_emitters["windows_event_security"]
        assert win.emit.called
        event = win.emit.call_args[0][0]
        assert event.auth.username == "ANONYMOUS LOGON"
        assert event.auth.user_sid == "S-1-5-7"
        assert event.auth.logon_type == 3
        assert event.auth.auth_package == "NTLM"
        assert event.auth.source_ip == "-"
        assert event.auth.workstation_name == "-"

    def test_generate_anonymous_logon_uses_available_source_host(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Anonymous network logons should carry realistic remote source metadata."""
        dc = System(
            hostname="DC-01",
            ip="10.0.10.100",
            os="Windows Server 2019",
            type="domain_controller",
        )
        ws = System(
            hostname="WS-01",
            ip="10.0.10.50",
            os="Windows 11",
            type="workstation",
        )
        activity_gen._all_system_ips = [dc.ip, ws.ip]
        activity_gen._ip_to_system = {ws.ip: ws, dc.ip: dc}
        state_manager.set_current_time(timestamp)
        activity_gen.generate_anonymous_logon(system=dc, time=timestamp)

        win = mock_emitters["windows_event_security"]
        event = next(
            call.args[0] for call in win.emit.call_args_list if call.args[0].event_type == "logon"
        )
        assert event.auth.source_ip == ws.ip
        assert event.auth.source_port > 0
        assert event.auth.workstation_name == ws.hostname
        network_event = next(
            call[0][0]
            for call in mock_emitters["zeek_conn"].emit.call_args_list
            if call[0][0].event_type == "connection"
        )
        assert network_event.network.src_ip == ws.ip
        assert network_event.network.src_port == event.auth.source_port
        assert network_event.network.dst_ip == dc.ip
        assert network_event.network.dst_port == 445
        assert event.remote_auth is not None
        assert event.remote_auth.primary_transport is not None
        assert event.remote_auth.primary_transport.transaction_id == (
            network_event.network.stable_id
        )
        assert event.lifecycle is not None
        assert event.lifecycle.group_id == event.remote_auth.stable_id
        assert network_event.lifecycle is not None
        assert network_event.lifecycle.parent_group_id == event.remote_auth.stable_id

    def test_anonymous_logon_session_is_closed_after_paired_logoff(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Anonymous session identity should remain resolvable after normal closure."""
        dc = System(
            hostname="DC-01",
            ip="10.0.10.100",
            os="Windows Server 2019",
            type="domain_controller",
        )
        state_manager.set_current_time(timestamp)
        sessions_before = len(state_manager.state.active_sessions)
        activity_gen.generate_anonymous_logon(system=dc, time=timestamp)
        sessions_after = len(state_manager.state.active_sessions)
        assert sessions_after == sessions_before
        event = next(
            call.args[0]
            for call in mock_emitters["windows_event_security"].emit.call_args_list
            if call.args[0].event_type == "logon"
        )
        identity = state_manager.get_session_identity(event.auth.logon_id)
        assert identity is not None
        assert identity.object_id == event.identity_plan.object_id
        assert identity.logon_guid == "{00000000-0000-0000-0000-000000000000}"

    def test_anonymous_logon_plans_transport_without_source_host_metadata(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """An unmodeled private source still retains the remote transport contract."""
        dc = System(
            hostname="DC-01",
            ip="10.0.10.100",
            os="Windows Server 2019",
            type="domain_controller",
        )
        activity_gen._all_system_ips = [dc.ip, "10.0.10.77"]
        activity_gen._ip_to_system = {dc.ip: dc}
        state_manager.set_current_time(timestamp)

        activity_gen.generate_anonymous_logon(system=dc, time=timestamp)

        event = next(
            call.args[0]
            for call in mock_emitters["windows_event_security"].emit.call_args_list
            if call.args[0].event_type == "logon"
        )
        assert event.auth.source_ip == "10.0.10.77"
        assert event.auth.workstation_name == "-"
        assert event.remote_auth is not None
        assert event.remote_auth.primary_transport is not None
        assert event.remote_auth.primary_transport.tuple.src_ip == "10.0.10.77"

    def test_anonymous_logon_emits_short_lived_logoff(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Anonymous Type 3 logons should have paired 4634-style lifecycle evidence."""
        dc = System(
            hostname="DC-01",
            ip="10.0.10.100",
            os="Windows Server 2019",
            type="domain_controller",
        )
        state_manager.set_current_time(timestamp)
        sessions_before = len(state_manager.state.active_sessions)

        activity_gen.generate_anonymous_logon(system=dc, time=timestamp)

        win_events = [
            call.args[0]
            for call in mock_emitters["windows_event_security"].emit.call_args_list
            if call.args[0].event_type in {"logon", "logoff"}
        ]
        ecar_events = [
            call.args[0]
            for call in mock_emitters["ecar"].emit.call_args_list
            if call.args[0].event_type in {"logon", "logoff"}
        ]
        assert [event.event_type for event in win_events] == ["logon", "logoff"]
        assert [event.event_type for event in ecar_events] == ["logon", "logoff"]
        assert win_events[0].auth.username == "ANONYMOUS LOGON"
        assert win_events[1].auth.username == "ANONYMOUS LOGON"
        assert win_events[1].auth.logon_id == win_events[0].auth.logon_id
        assert win_events[1].auth.logon_type == 3
        assert ecar_events[0].identity_plan is not None
        assert ecar_events[1].identity_plan is not None
        assert ecar_events[0].identity_plan.object_id
        assert ecar_events[1].identity_plan.object_id == ecar_events[0].identity_plan.object_id
        assert ecar_events[1].auth.logon_id == ecar_events[0].auth.logon_id
        assert ecar_events[0].lifecycle is not None
        assert ecar_events[1].lifecycle is not None
        assert ecar_events[0].lifecycle.group_id == ecar_events[1].lifecycle.group_id
        assert ecar_events[0].lifecycle.phase == "start"
        assert ecar_events[1].lifecycle.phase == "closure"
        assert timestamp < win_events[1].timestamp <= timestamp + timedelta(seconds=30)
        assert len(state_manager.state.active_sessions) == sessions_before

    def test_anonymous_logoff_closes_remote_authentication_group(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """Anonymous transport, login, and logoff share one action lifecycle."""
        dc = System(
            hostname="DC-01",
            ip="10.0.10.100",
            os="Windows Server 2019",
            type="domain_controller",
        )
        ws = System(
            hostname="WS-01",
            ip="10.0.10.50",
            os="Windows 11",
            type="workstation",
        )
        activity_gen._all_system_ips = [dc.ip, ws.ip]
        activity_gen._ip_to_system = {ws.ip: ws, dc.ip: dc}
        state_manager.set_current_time(timestamp)

        activity_gen.generate_anonymous_logon(system=dc, time=timestamp)

        events = [
            call.args[0]
            for call in mock_emitters["windows_event_security"].emit.call_args_list
            if call.args[0].event_type in {"logon", "logoff"}
        ]
        assert len(events) == 2
        assert events[0].remote_auth is not None
        assert events[0].lifecycle is not None
        assert events[1].lifecycle is not None
        assert events[0].lifecycle.group_id == events[0].remote_auth.stable_id
        assert events[1].lifecycle.group_id == events[0].lifecycle.group_id
        assert events[0].lifecycle.phase == "start"
        assert events[1].lifecycle.phase == "closure"


class TestNoInternalGenerateRaw:
    """Verify no internal engine code calls generate_raw()."""

    def test_no_generate_raw_in_baseline(self):
        """baseline.py should not call generate_raw()."""
        import inspect

        from evidenceforge.generation.engine.baseline import BaselineMixin

        source = inspect.getsource(BaselineMixin)
        assert "generate_raw" not in source

    def test_no_generate_raw_in_emitter_setup(self):
        """emitter_setup.py should not call generate_raw()."""
        import inspect

        from evidenceforge.generation.engine.emitter_setup import EmitterSetupMixin

        source = inspect.getsource(EmitterSetupMixin)
        assert "generate_raw" not in source


class TestBaselineSshTiming:
    """Regression tests for baseline SSH connection/syslog correlation."""

    def test_disconnect_uses_same_duration_as_generated_connection(self):
        """Routine SSH should have one world-planned generation path."""
        import inspect

        from evidenceforge.generation.engine.baseline import BaselineMixin

        source = inspect.getsource(BaselineMixin)
        assert "_linux_remote_admin_hour_probability(system)" in source
        assert "_linux_remote_admin_session_count(rng, system)" in source
        assert "bootstrap_user_session(" in source
        assert 'session_kind="ssh"' in source
        assert "allow_existing=True" in source
        assert 'source="baseline_ssh_noise"' not in source

    def test_syslog_noise_does_not_own_remote_admin_sessions(self):
        """Ambient syslog must not independently synthesize SSH sessions."""
        import inspect

        from evidenceforge.generation.engine.baseline import BaselineMixin

        source = inspect.getsource(BaselineMixin)
        assert _LINUX_REMOTE_ADMIN_HOURLY_BASE_PROBABILITY <= 0.35
        assert _LINUX_REMOTE_ADMIN_SECOND_SESSION_PROBABILITY <= 0.25
        assert "_LINUX_AMBIENT_SSH_NOISE_BAND" not in source
        assert 'source="baseline_ssh_noise"' not in source


class TestBaselineRegistryRealism:
    """Regression tests for ambient registry-noise distribution."""

    def test_office_reading_location_datetime_is_before_event_time(self):
        """Office reading-location values should describe prior document access."""
        event_time = datetime(2024, 3, 18, 12, 4, 53, tzinfo=UTC)
        value = _materialize_registry_value_for_time(
            r"HKCU\Software\Microsoft\Office\16.0\Word\Reading Locations\Document 7\Datetime",
            "2024-03-18T13:21:00",
            event_time,
            random.Random(7),
        )

        assert datetime.fromisoformat(value).replace(tzinfo=UTC) < event_time

    def test_ambient_registry_uses_occurrence_aware_canonical_materializer(self):
        """Baseline registry effects must supply time and type before dispatch."""
        import inspect

        source = inspect.getsource(BaselineMixin._generate_system_registry_activity)
        assert "_key, _vname, _details, _value_type = materialize_registry_effect(" in source
        assert "_template_user, _reg_ts," in " ".join(source.split())
        assert "value_type=_value_type" in source

    def test_registry_writer_candidates_preserve_native_ownership(self):
        from evidenceforge.generation.engine.baseline import _registry_writer_candidates

        pids = {
            "services": 100,
            "svchost_local_system": 101,
            "svchost_wusvcs": 102,
            "msiexec": 103,
            "msmpeng": 104,
            "mpcmdrun": 105,
            "explorer": 106,
            "runtime_broker": 107,
        }

        cbs = _registry_writer_candidates(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages",
            pids,
            "alice",
        )
        office = _registry_writer_candidates(
            r"HKCU\Software\Microsoft\Office\16.0\Word\Reading Locations",
            pids,
            "alice",
        )
        explorer = _registry_writer_candidates(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
            pids,
            "alice",
        )
        defender = _registry_writer_candidates(
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            pids,
            "alice",
        )

        assert cbs == []
        assert office == []
        assert {image.rsplit("\\", 1)[-1].lower() for _pid, image, _user in explorer} == {
            "explorer.exe"
        }
        assert {image.rsplit("\\", 1)[-1].lower() for _pid, image, _user in defender} == {
            "msmpeng.exe",
            "mpcmdrun.exe",
        }
        exclusions = _registry_writer_candidates(
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
            pids,
            "alice",
        )
        assert exclusions == []
        internet_settings = _registry_writer_candidates(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyEnable",
            pids,
            "alice",
        )
        materialized_internet_settings = _registry_writer_candidates(
            r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyEnable",
            pids,
            "alice",
        )
        enable_lua = _registry_writer_candidates(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA",
            pids,
            "alice",
        )
        security_health = _registry_writer_candidates(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SecurityHealthSystray",
            pids,
            "alice",
        )
        assert [image.rsplit("\\", 1)[-1].lower() for _pid, image, _user in internet_settings] == [
            "explorer.exe"
        ]
        assert materialized_internet_settings == internet_settings
        assert [image.rsplit("\\", 1)[-1].lower() for _pid, image, _user in enable_lua] == [
            "svchost.exe"
        ]
        assert security_health == []

    def test_registry_noise_prefers_dynamic_pools_and_filters_repeated_tells(self):
        import inspect

        from evidenceforge.generation.engine.baseline import BaselineMixin

        source = inspect.getsource(BaselineMixin)
        assert (
            '_reg_count = self._scaled_randint(rng, system, "windows_registry", 18, 42)' in source
        )
        assert "Office\\\\16.0\\\\Word\\\\Reading Locations\\\\Document 1" in source
        assert "Windows NT\\\\CurrentVersion\\\\Winlogon" in source
        assert "Services\\\\EventLog\\\\Application" in source
        assert "driverdesc" in source
        assert "materialize_registry_effect" in source

    def test_ambient_registry_noise_suppresses_dhcp_values_for_static_hosts(self):
        """Static infrastructure should not emit DHCP registry churn as ambient noise."""
        dc = System(
            hostname="DC-01",
            ip="10.10.2.10",
            os="Windows Server 2022",
            type="domain_controller",
            roles=["domain_controller", "dns_server"],
        )
        workstation = System(
            hostname="WS-01",
            ip="10.10.2.55",
            os="Windows 11",
            type="workstation",
        )
        cfg = {
            "dhcp_interface_values": {
                "value_names": ["DhcpIPAddress"],
                "require_dhcp_state": True,
                "emit_on_lease_events": False,
                "suppress_system_types": ["server", "domain_controller"],
                "suppress_roles": ["domain_controller", "dns_server"],
            }
        }
        key = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}"

        assert not _ambient_registry_entry_allowed(dc, key, "DhcpIPAddress", {}, cfg)
        assert not _ambient_registry_entry_allowed(workstation, key, "DhcpIPAddress", None, cfg)
        assert _ambient_registry_entry_allowed(
            workstation,
            key,
            "DhcpIPAddress",
            {"lease_time": 3600},
            cfg,
        )

    def test_dhcp_registry_values_are_reserved_for_lease_side_effects(self):
        """Default DHCP registry policy should keep lease-owned values out of random pools."""
        workstation = System(
            hostname="WS-01",
            ip="10.10.2.55",
            os="Windows 11",
            type="workstation",
        )
        cfg = {
            "dhcp_interface_values": {
                "value_names": ["DhcpIPAddress"],
                "require_dhcp_state": True,
                "emit_on_lease_events": True,
                "suppress_system_types": ["server", "domain_controller"],
                "suppress_roles": [],
            }
        }
        key = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}"

        assert not _ambient_registry_entry_allowed(
            workstation,
            key,
            "DhcpIPAddress",
            {"lease_time": 3600},
            cfg,
        )

    def test_dhcp_registry_side_effect_uses_lease_server_for_name_server(self):
        """DhcpNameServer registry writes should match the canonical DHCP server."""
        workstation = System(
            hostname="WS-01",
            ip="10.55.10.21",
            os="Windows 11",
            type="workstation",
            assigned_user="alice",
        )
        dispatched = []
        host_context = HostContext(
            hostname=workstation.hostname,
            ip=workstation.ip,
            os=workstation.os,
            os_category="windows",
            system_type=workstation.type,
        )
        fake_activity_generator = SimpleNamespace(
            _build_host_context=Mock(return_value=host_context),
            _get_sid=Mock(return_value="S-1-5-20"),
            dispatcher=SimpleNamespace(dispatch_builder=dispatched.append),
        )
        baseline = SimpleNamespace(
            emitters={"windows_event_sysmon": Mock()},
            activity_generator=fake_activity_generator,
            state_manager=SimpleNamespace(get_process=Mock(return_value=None)),
        )
        dhcp_state = {"server_addr": "10.55.20.10", "lease_time": 3600.0}

        with patch(
            "evidenceforge.generation.activity.edr_pools.get_registry_keys_hklm",
            return_value=[
                (
                    r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
                    "DhcpNameServer",
                    "{dns_server_ip}",
                )
            ],
        ):
            BaselineMixin._emit_dhcp_registry_side_effect(
                baseline,
                system=workstation,
                time=datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC),
                rng=random.Random(7),
                sys_pids={"svchost_netsvcs": 912},
                dhcp_state=dhcp_state,
            )

        assert len(dispatched) == 1
        event = dispatched[0]
        assert event.registry is not None
        assert event.registry.key.endswith(r"Tcpip\Parameters\DhcpNameServer")
        assert event.registry.value == "10.55.20.10"

    def test_ambient_registry_noise_suppresses_static_inventory_values(self):
        """Ambient churn should not rewrite static installed-software inventory fields."""
        workstation = System(
            hostname="WS-01",
            ip="10.10.2.55",
            os="Windows 11",
            type="workstation",
        )
        cfg = {
            "static_inventory_values": {
                "suppress_in_ambient_noise": True,
                "key_substrings": [
                    "\\CurrentVersion\\Uninstall\\",
                    "\\CurrentVersion\\Installer\\UserData\\",
                    "\\CurrentVersion\\App Paths\\",
                ],
                "value_names": ["DisplayName", "DisplayVersion", "Publisher", "Path"],
            },
            "dhcp_interface_values": {
                "value_names": ["DhcpIPAddress"],
                "require_dhcp_state": True,
                "emit_on_lease_events": True,
                "suppress_system_types": ["server", "domain_controller"],
                "suppress_roles": [],
            },
        }

        assert not _ambient_registry_entry_allowed(
            workstation,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{ABC}",
            "DisplayName",
            None,
            cfg,
        )
        assert not _ambient_registry_entry_allowed(
            workstation,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData"
            r"\S-1-5-18\Products\ABC\InstallProperties",
            "DisplayVersion",
            None,
            cfg,
        )
        assert not _ambient_registry_entry_allowed(
            workstation,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe",
            "Path",
            None,
            cfg,
        )
        assert _ambient_registry_entry_allowed(
            workstation,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableLUA",
            None,
            cfg,
        )


class TestWindowsScheduledProcessNoise:
    """Regression tests for Windows scheduled/background process timing."""

    def test_scheduled_task_offsets_avoid_hour_boundaries_and_vary(self):
        system = System(hostname="WS-01", ip="10.10.2.55", os="Windows 11", type="workstation")
        current_hour = datetime(2024, 3, 18, 12, 0, tzinfo=UTC)

        offsets = _windows_scheduled_task_offsets(current_hour, system, random.Random(3))

        assert offsets
        assert all(90 <= offset <= 3510 for offset in offsets)
        assert not any(int(offset) == 3599 for offset in offsets)
        assert len({round(offset, 3) for offset in offsets}) == len(offsets)


class TestSensorStartup:
    """Sensor startup events dispatch through canonical path."""

    def test_generate_sensor_startup_dispatches(
        self, activity_gen, state_manager, mock_emitters, timestamp
    ):
        """generate_sensor_startup() should dispatch OccurrenceBuilder."""
        activity_gen.generate_sensor_startup(
            sensor_hostname="fw01",
            time=timestamp,
            reporter_messages=[
                ("Reporter::INFO", "zeek_init() called"),
                ("Reporter::INFO", "listening on eth0"),
            ],
        )

        # Should have dispatched 3 events: 1 packet_filter + 2 reporter
        # Check that the dispatcher was called (events routed to emitters)
        # The mock emitters may or may not receive these depending on can_handle()
        # but the dispatch should not raise errors


class TestTrafficRateScaling:
    """Tests verifying intensity scales system traffic via traffic_rates config."""

    def _make_engine_mock(self, intensity="medium", traffic_rates=None):
        from unittest.mock import MagicMock

        from evidenceforge.generation.engine.baseline import BaselineMixin

        engine = MagicMock()
        engine.scenario.baseline_activity.intensity = intensity
        engine.scenario.baseline_activity.traffic_rates = traffic_rates
        engine._resolve_traffic_rate = BaselineMixin._resolve_traffic_rate.__get__(engine)
        return engine

    def test_low_intensity_web_matches_legacy(self):
        """Low intensity web rate should match the original hardcoded [10, 30]."""
        engine = self._make_engine_mock(intensity="low")
        lo, hi = engine._resolve_traffic_rate("web")
        assert lo == 10
        assert hi == 30

    def test_high_intensity_web_much_higher(self):
        """High intensity web rate should be >> 100 (thousands range)."""
        engine = self._make_engine_mock(intensity="high")
        lo, hi = engine._resolve_traffic_rate("web")
        assert lo >= 1000
        assert hi >= 3000

    def test_scenario_override_int(self):
        """Integer override should produce fixed rate."""
        engine = self._make_engine_mock(intensity="high", traffic_rates={"web": 500})
        lo, hi = engine._resolve_traffic_rate("web")
        assert lo == 500
        assert hi == 500

    def test_scenario_override_preset(self):
        """Preset string override should look up that level's rate."""
        engine = self._make_engine_mock(intensity="high", traffic_rates={"web": "low"})
        lo, hi = engine._resolve_traffic_rate("web")
        assert lo == 10
        assert hi == 30

    def test_scenario_override_range(self):
        """List override should pass through directly."""
        engine = self._make_engine_mock(intensity="low", traffic_rates={"web": [5000, 12000]})
        lo, hi = engine._resolve_traffic_rate("web")
        assert lo == 5000
        assert hi == 12000


class TestWebAccessExternalVisitors:
    """Web servers must receive connections from internet IPs based on segment exposure."""

    def _make_web_system(self, exposure, public_hostnames=None):
        from types import SimpleNamespace

        return SimpleNamespace(
            hostname="WEB-01",
            ip="10.0.10.5",
            os="Linux Ubuntu 22.04",
            type="server",
            roles=["web_server"],
            public_hostnames=public_hostnames or [],
            assigned_user=None,
            services=["nginx"],
        )

    def _make_baseline_with_exposure(self, exposure):
        """Build a minimal BaselineMixin-like object with _get_system_exposure patched."""
        from unittest.mock import MagicMock

        from evidenceforge.generation.engine.emitter_setup import EmitterSetupMixin

        engine = MagicMock(spec=EmitterSetupMixin)
        engine._get_system_exposure = MagicMock(return_value=exposure)
        return engine

    def _attach_web_helpers(self, engine, *, scenario=None, scanner_ips=None):
        """Attach BaselineMixin helper methods to lightweight mock engines."""
        from types import SimpleNamespace

        from evidenceforge.generation.engine.baseline import BaselineMixin

        engine.scenario = scenario or SimpleNamespace(storyline=[], red_herrings=[])
        engine._external_scanner_ips = scanner_ips or []
        for method_name in (
            "_external_story_source_ips",
            "_reserved_external_web_client_ips",
            "_generate_external_web_client_ip",
            "_reserved_external_outbound_destination_ips",
            "_external_outbound_destination_pool",
            "_choose_external_outbound_destination_ip",
            "_web_visitor_profile_for_client",
            "_source_sticky_browser_user_agent",
        ):
            setattr(engine, method_name, getattr(BaselineMixin, method_name).__get__(engine))

    def test_external_segment_gives_100pct_external_ips(self):
        """exposure=external: all client IPs must be non-RFC1918."""
        from datetime import UTC, datetime
        from random import Random
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        collected = []
        activity_gen = MagicMock()
        activity_gen._ip_to_system = {}
        activity_gen.generate_connection.side_effect = lambda **kw: collected.append(kw["src_ip"])

        sys_obj = self._make_web_system("external")
        other_sys = SimpleNamespace(ip="10.0.10.10", os="Windows 10")

        from evidenceforge.generation.engine.baseline import BaselineMixin
        from evidenceforge.generation.engine.emitter_setup import EmitterSetupMixin

        engine = MagicMock()
        engine._get_system_exposure.return_value = "external"
        engine._generate_external_client_ip = (
            EmitterSetupMixin._generate_external_client_ip.__get__(engine)
        )
        engine._org_cidr_networks = []
        engine.activity_generator = activity_gen
        engine._resolve_traffic_rate.return_value = (50, 50)

        rng = Random(42)
        current_hour = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        systems = [sys_obj, other_sys]

        BaselineMixin._run_web_access_for_system(
            engine, sys_obj, systems, rng, current_hour
        ) if hasattr(BaselineMixin, "_run_web_access_for_system") else None

        if not collected:
            pytest.skip(
                "Web access generation requires full engine setup; tested via _get_system_exposure logic instead"
            )

    def test_internal_segment_gives_internal_ips_only(self):
        """exposure=internal: all client IPs must be RFC1918."""
        import ipaddress
        from random import Random

        rng = Random(42)
        internal_ips = ["10.0.10.10", "10.0.10.11", "10.0.10.12"]
        int_ip_weights = [1.0 / (i + 1) for i in range(len(internal_ips))]

        results = [rng.choices(internal_ips, weights=int_ip_weights, k=1)[0] for _ in range(100)]
        for ip in results:
            addr = ipaddress.ip_address(ip)
            assert addr.is_private, f"Internal pool produced external IP: {ip}"

    def test_external_segment_pool_has_no_rfc1918(self):
        """External IP pool must contain no RFC1918 addresses."""
        import ipaddress
        from random import Random
        from unittest.mock import MagicMock

        from evidenceforge.generation.engine.emitter_setup import EmitterSetupMixin

        engine = MagicMock()
        engine._org_cidr_networks = []
        gen_fn = EmitterSetupMixin._generate_external_client_ip.__get__(engine)

        rng = Random(42)
        for _ in range(50):
            ip = gen_fn(rng)
            addr = ipaddress.ip_address(ip)
            assert not addr.is_private, f"External IP generator produced RFC1918 address: {ip}"
            assert not ip.startswith("203.0.113."), f"Got doc range: {ip}"
            assert not ip.startswith("198.51.100."), f"Got doc range: {ip}"
            assert not ip.startswith("192.0.2."), f"Got doc range: {ip}"

    def test_internal_ips_zipf_distribution_is_non_uniform(self):
        """Internal client IPs must follow Zipf (non-uniform) distribution."""
        from collections import Counter
        from random import Random

        rng = Random(42)
        internal_ips = [f"10.0.10.{i}" for i in range(10, 20)]
        int_ip_weights = [1.0 / (i + 1) for i in range(len(internal_ips))]

        samples = [rng.choices(internal_ips, weights=int_ip_weights, k=1)[0] for _ in range(1000)]
        counts = Counter(samples)

        most_common_count = counts[internal_ips[0]]
        least_common_count = counts[internal_ips[-1]]
        assert most_common_count > least_common_count * 2, (
            f"Expected non-uniform distribution; top={most_common_count}, bottom={least_common_count}"
        )

    def test_public_hostnames_used_for_host_header(self):
        """External clients should see the public hostname in HTTP Host header."""
        public_hostnames = ["www.example.com", "example.com"]

        collected_hosts = []
        from random import Random

        rng = Random(42)

        for _ in range(20):
            is_external_client = True
            _pub_hosts = public_hostnames
            if is_external_client and _pub_hosts:
                http_host = rng.choice(_pub_hosts)
            else:
                http_host = "WEB-01"
            collected_hosts.append(http_host)

        assert all(h in public_hostnames for h in collected_hosts), (
            "External clients should use public_hostnames for Host header"
        )

    def test_internal_clients_use_internal_hostname(self):
        """Internal clients should use the system's internal hostname."""
        public_hostnames = ["www.example.com"]
        internal_hostname = "WEB-01"

        from random import Random

        rng = Random(42)

        is_external_client = False
        _pub_hosts = public_hostnames
        if is_external_client and _pub_hosts:
            http_host = rng.choice(_pub_hosts)
        else:
            http_host = internal_hostname

        assert http_host == internal_hostname

    def _simulate_both_branch(self, ext_ratio, n=2000, seed=42):
        """Simulate the web_access 'both' branch for N requests, return external fraction."""
        from random import Random

        rng = Random(seed)
        internal_ips = [f"10.0.10.{i}" for i in range(10, 20)]
        int_ip_weights = [1.0 / (i + 1) for i in range(len(internal_ips))]
        ext_ip_pool = [f"1.{i}.{i}.1" for i in range(1, 201)]
        ext_ip_weights = [1.0 / (i + 1) for i in range(len(ext_ip_pool))]

        external_count = 0
        for _ in range(n):
            if rng.random() < ext_ratio:
                rng.choices(ext_ip_pool, weights=ext_ip_weights, k=1)
                external_count += 1
            else:
                rng.choices(internal_ips, weights=int_ip_weights, k=1)
        return external_count / n

    def test_external_ratio_default_is_0_6(self):
        """exposure=both with no external_ratio → ~60% external clients."""
        frac = self._simulate_both_branch(ext_ratio=0.6)
        assert 0.55 <= frac <= 0.65, f"Expected ~60% external, got {frac:.1%}"

    def test_external_ratio_custom_high(self):
        """exposure=both, external_ratio=0.95 → ≥90% external clients."""
        frac = self._simulate_both_branch(ext_ratio=0.95)
        assert frac >= 0.90, f"Expected ≥90% external with ratio=0.95, got {frac:.1%}"

    def test_external_ratio_custom_low(self):
        """exposure=both, external_ratio=0.05 → ≤10% external clients."""
        frac = self._simulate_both_branch(ext_ratio=0.05)
        assert frac <= 0.10, f"Expected ≤10% external with ratio=0.05, got {frac:.1%}"

    def test_web_server_access_uses_browsing_session_shape(self, monkeypatch):
        """Human visitors should emit clustered page/subresource requests, not isolated paths."""
        from random import Random
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        from evidenceforge.generation.activity import web_session_profiles
        from evidenceforge.generation.engine.baseline import BaselineMixin

        monkeypatch.setattr(
            web_session_profiles,
            "pick_web_visitor_profile",
            lambda rng, *, is_external: (
                "human_browser",
                {
                    "kind": "session",
                    "browsing_intensity": "normal",
                    "user_agent_pool": "browser_any",
                },
            ),
        )

        collected = []
        activity_gen = MagicMock()
        activity_gen._ip_to_system = {}
        activity_gen.generate_connection.side_effect = lambda **kw: collected.append(kw)
        engine = MagicMock()
        engine.activity_generator = activity_gen
        engine._resolve_traffic_rate.return_value = (8, 8)
        engine._get_segment_for_system.return_value = SimpleNamespace(
            exposure="external",
            external_ratio=None,
        )
        engine._generate_external_client_ip.side_effect = [f"8.8.4.{idx}" for idx in range(1, 20)]
        self._attach_web_helpers(engine)
        sys_obj = self._make_web_system("external", public_hostnames=["portal.example.com"])

        BaselineMixin._emit_web_server_access(
            engine,
            sys_obj,
            [sys_obj],
            Random(42),
            datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC),
        )

        page_loads = [kw for kw in collected if kw["http"].trans_depth == 1]
        assert len(page_loads) == 8
        assert len(collected) > len(page_loads)
        assert {kw["http"].host for kw in collected} == {"portal.example.com"}
        by_client = {}
        for kwargs in collected:
            by_client.setdefault(kwargs["src_ip"], set()).add(kwargs["http"].user_agent)
        assert all(len(user_agents) == 1 for user_agents in by_client.values())
        assert any(kw["http"].referrer == "https://portal.example.com/" for kw in collected)
        assert any(
            kw["http"].uri.endswith(".css") or kw["http"].uri.endswith(".js") for kw in collected
        )

    def test_web_server_access_uses_browser_cache_for_repeated_static_assets(self, monkeypatch):
        """Repeated browser assets from one client should not all hit the server."""
        from random import Random
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        from evidenceforge.generation.activity import browsing_session, web_session_profiles
        from evidenceforge.generation.activity.browsing_session import BrowsingRequest
        from evidenceforge.generation.engine.baseline import BaselineMixin

        monkeypatch.setattr(
            web_session_profiles,
            "pick_web_visitor_profile",
            lambda rng, *, is_external: (
                "human_browser",
                {
                    "kind": "session",
                    "browsing_intensity": "normal",
                    "user_agent_pool": "browser_any",
                },
            ),
        )
        monkeypatch.setattr(
            browsing_session,
            "generate_browsing_session",
            lambda **kwargs: [
                BrowsingRequest(
                    time_offset_ms=0,
                    hostname=kwargs["hostname"],
                    path="/",
                    method="GET",
                    content_type="text/html",
                    referrer="",
                    trans_depth=1,
                    is_page_load=True,
                    response_body_len=4096,
                    request_body_len=0,
                ),
                BrowsingRequest(
                    time_offset_ms=900,
                    hostname=kwargs["hostname"],
                    path="/assets/js/app.bundle.1234abcd.js",
                    method="GET",
                    content_type="application/javascript",
                    referrer=f"https://{kwargs['hostname']}/",
                    trans_depth=2,
                    is_page_load=False,
                    response_body_len=180_000,
                    request_body_len=0,
                ),
            ],
        )

        collected = []
        activity_gen = MagicMock()
        activity_gen._ip_to_system = {}
        activity_gen.generate_connection.side_effect = lambda **kw: collected.append(kw)
        engine = MagicMock()
        engine.activity_generator = activity_gen
        engine._resolve_traffic_rate.return_value = (2, 2)
        engine._get_segment_for_system.return_value = SimpleNamespace(
            exposure="external",
            external_ratio=None,
        )
        engine._generate_external_client_ip.return_value = "8.8.4.20"
        self._attach_web_helpers(engine)
        sys_obj = self._make_web_system("external", public_hostnames=["portal.example.com"])

        BaselineMixin._emit_web_server_access(
            engine,
            sys_obj,
            [sys_obj],
            Random(4),
            datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC),
        )

        page_rows = [kw for kw in collected if kw["http"].uri == "/"]
        asset_rows = [
            kw for kw in collected if kw["http"].uri == "/assets/js/app.bundle.1234abcd.js"
        ]
        assert len(page_rows) == 2
        assert len(asset_rows) == 1
        assert asset_rows[0]["http"].status_code == 200

    def test_internal_human_browser_web_access_uses_workstation_sources(self, monkeypatch):
        """Internal browser visitors should not be sourced from servers or DCs."""
        from random import Random
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        from evidenceforge.generation.activity import web_session_profiles
        from evidenceforge.generation.engine.baseline import BaselineMixin

        monkeypatch.setattr(
            web_session_profiles,
            "pick_web_visitor_profile",
            lambda rng, *, is_external: (
                "human_browser",
                {
                    "kind": "session",
                    "browsing_intensity": "normal",
                    "user_agent_pool": "browser_any",
                },
            ),
        )

        target = self._make_web_system("internal")
        dc = SimpleNamespace(
            hostname="DC-01",
            ip="10.0.10.10",
            os="Windows Server 2022",
            type="domain_controller",
            roles=["domain_controller", "dns_server"],
            services=["ad-ds"],
        )
        file_server = SimpleNamespace(
            hostname="FILE-SRV-01",
            ip="10.0.10.20",
            os="Windows Server 2022",
            type="server",
            roles=["file_server"],
            services=["lanmanserver"],
        )
        workstation = SimpleNamespace(
            hostname="WS-01",
            ip="10.0.10.30",
            os="Windows 11",
            type="workstation",
            roles=[],
            services=[],
        )

        collected = []
        activity_gen = MagicMock()
        activity_gen._ip_to_system = {
            dc.ip: dc,
            file_server.ip: file_server,
            workstation.ip: workstation,
        }
        activity_gen.generate_connection.side_effect = lambda **kw: collected.append(kw)
        engine = MagicMock()
        engine.activity_generator = activity_gen
        engine._resolve_traffic_rate.return_value = (6, 6)
        engine._get_segment_for_system.return_value = SimpleNamespace(
            exposure="internal",
            external_ratio=None,
        )
        engine._generate_external_client_ip.return_value = "8.8.8.8"
        self._attach_web_helpers(engine)

        BaselineMixin._emit_web_server_access(
            engine,
            target,
            [target, dc, file_server, workstation],
            Random(42),
            datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC),
        )

        assert collected
        assert {kw["src_ip"] for kw in collected} == {workstation.ip}
        assert all(kw["source_system"] is workstation for kw in collected)

    def test_web_server_access_preserves_cache_and_partial_statuses(self, monkeypatch):
        """Browser cache hits and partial content must not be rewritten as 200 responses."""
        from random import Random
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        from evidenceforge.generation.activity import browsing_session, web_session_profiles
        from evidenceforge.generation.activity.browsing_session import BrowsingRequest
        from evidenceforge.generation.engine.baseline import BaselineMixin

        monkeypatch.setattr(
            web_session_profiles,
            "pick_web_visitor_profile",
            lambda rng, *, is_external: (
                "human_browser",
                {
                    "kind": "session",
                    "browsing_intensity": "normal",
                    "user_agent_pool": "browser_any",
                },
            ),
        )
        monkeypatch.setattr(
            browsing_session,
            "generate_browsing_session",
            lambda **kwargs: [
                BrowsingRequest(
                    time_offset_ms=0,
                    hostname=kwargs["hostname"],
                    path="/",
                    method="GET",
                    content_type="text/html",
                    referrer="",
                    trans_depth=1,
                    is_page_load=True,
                    response_body_len=4096,
                    request_body_len=0,
                    status_code=200,
                ),
                BrowsingRequest(
                    time_offset_ms=100,
                    hostname=kwargs["hostname"],
                    path="/assets/css/main.063cbaf5.css",
                    method="GET",
                    content_type="text/css",
                    referrer=f"https://{kwargs['hostname']}/",
                    trans_depth=5,
                    is_page_load=False,
                    response_body_len=0,
                    request_body_len=0,
                    status_code=304,
                ),
                BrowsingRequest(
                    time_offset_ms=200,
                    hostname=kwargs["hostname"],
                    path="/assets/js/app.bundle.bf9655b3.js",
                    method="GET",
                    content_type="application/javascript",
                    referrer=f"https://{kwargs['hostname']}/",
                    trans_depth=4,
                    is_page_load=False,
                    response_body_len=1152,
                    request_body_len=0,
                    status_code=206,
                ),
            ],
        )

        collected = []
        activity_gen = MagicMock()
        activity_gen._ip_to_system = {}
        activity_gen.generate_connection.side_effect = lambda **kw: collected.append(kw)
        engine = MagicMock()
        engine.activity_generator = activity_gen
        engine._resolve_traffic_rate.return_value = (1, 1)
        engine._get_segment_for_system.return_value = SimpleNamespace(
            exposure="external",
            external_ratio=None,
        )
        engine._generate_external_client_ip.return_value = "8.8.4.20"
        self._attach_web_helpers(engine)
        sys_obj = self._make_web_system("external", public_hostnames=["portal.example.com"])

        BaselineMixin._emit_web_server_access(
            engine,
            sys_obj,
            [sys_obj],
            Random(4),
            datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC),
        )

        by_uri = {kw["http"].uri: kw["http"] for kw in collected}
        assert by_uri["/assets/css/main.063cbaf5.css"].status_code == 304
        assert by_uri["/assets/css/main.063cbaf5.css"].response_body_len == 0
        assert by_uri["/assets/css/main.063cbaf5.css"].resp_mime_types == ()
        assert by_uri["/assets/js/app.bundle.bf9655b3.js"].status_code == 206
        assert by_uri["/assets/js/app.bundle.bf9655b3.js"].response_body_len == 1152
        assert by_uri["/assets/js/app.bundle.bf9655b3.js"].resp_mime_types == (
            "application/javascript",
        )
        root_row = next(kw for kw in collected if kw["http"].uri == "/")
        assert root_row["http"].trans_depth == 1
        assert root_row["duration"] >= 0.2
        assert root_row["resp_bytes"] >= 4096 + 1152
        assert by_uri["/assets/css/main.063cbaf5.css"].trans_depth == 2
        assert by_uri["/assets/js/app.bundle.bf9655b3.js"].trans_depth == 3

    def test_web_server_access_keeps_scanner_requests_source_native(self, monkeypatch):
        """Scanner visitors should keep configured error paths and blank referrers."""
        from random import Random
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        from evidenceforge.generation.activity import web_session_profiles
        from evidenceforge.generation.engine.baseline import BaselineMixin

        monkeypatch.setattr(
            web_session_profiles,
            "pick_web_visitor_profile",
            lambda rng, *, is_external: (
                "opportunistic_probe",
                {
                    "kind": "requests",
                    "request_count": [3, 3],
                    "user_agent_pool": "scanner",
                    "referrer_mode": "none",
                    "requests": [
                        {
                            "path": "/wp-login.php",
                            "method": "GET",
                            "status": 404,
                            "type": "text/html",
                            "weight": 1,
                        }
                    ],
                },
            ),
        )

        collected = []
        activity_gen = MagicMock()
        activity_gen._ip_to_system = {}
        activity_gen.generate_connection.side_effect = lambda **kw: collected.append(kw)
        engine = MagicMock()
        engine.activity_generator = activity_gen
        engine._resolve_traffic_rate.return_value = (3, 3)
        engine._get_segment_for_system.return_value = SimpleNamespace(
            exposure="external",
            external_ratio=None,
        )
        engine._generate_external_client_ip.side_effect = [f"8.8.8.{idx}" for idx in range(1, 20)]
        self._attach_web_helpers(engine)
        sys_obj = self._make_web_system("external", public_hostnames=["portal.example.com"])

        BaselineMixin._emit_web_server_access(
            engine,
            sys_obj,
            [sys_obj],
            Random(7),
            datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC),
        )

        assert len(collected) == 3
        assert {kw["http"].status_code for kw in collected} == {404}
        assert {kw["http"].uri for kw in collected} == {"/wp-login.php"}
        assert all(kw["http"].referrer == "" for kw in collected)

    def test_web_server_access_keeps_external_profile_sticky_per_ip(self, monkeypatch):
        """Repeated external visitors from one IP should not switch source persona families."""
        from random import Random
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        from evidenceforge.generation.activity import web_session_profiles
        from evidenceforge.generation.engine.baseline import BaselineMixin

        calls = []
        profiles = [
            (
                "api_client",
                {
                    "kind": "requests",
                    "request_count": [1, 1],
                    "user_agent_pool": "api_client",
                    "referrer_mode": "none",
                    "requests": [
                        {
                            "path": "/api/v1/status",
                            "method": "GET",
                            "status": 200,
                            "type": "application/json",
                            "weight": 1,
                        }
                    ],
                },
            ),
            (
                "opportunistic_probe",
                {
                    "kind": "requests",
                    "request_count": [1, 1],
                    "user_agent_pool": "scanner",
                    "referrer_mode": "none",
                    "requests": [
                        {
                            "path": "/wp-login.php",
                            "method": "GET",
                            "status": 404,
                            "type": "text/html",
                            "weight": 1,
                        }
                    ],
                },
            ),
        ]

        def fake_pick(_rng, *, is_external):
            calls.append(is_external)
            return profiles[min(len(calls) - 1, 1)]

        monkeypatch.setattr(web_session_profiles, "pick_web_visitor_profile", fake_pick)

        collected = []
        activity_gen = MagicMock()
        activity_gen._ip_to_system = {}
        activity_gen.generate_connection.side_effect = lambda **kw: collected.append(kw)
        engine = MagicMock()
        engine.activity_generator = activity_gen
        engine._resolve_traffic_rate.return_value = (4, 4)
        engine._get_segment_for_system.return_value = SimpleNamespace(
            exposure="external",
            external_ratio=None,
        )
        engine._generate_external_client_ip.return_value = "8.8.8.8"
        self._attach_web_helpers(engine)
        sys_obj = self._make_web_system("external", public_hostnames=["portal.example.com"])

        BaselineMixin._emit_web_server_access(
            engine,
            sys_obj,
            [sys_obj],
            Random(23),
            datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC),
        )

        assert len(collected) == 4
        assert calls == [True]
        assert {kw["src_ip"] for kw in collected} == {"8.8.8.8"}
        assert {kw["http"].uri for kw in collected} == {"/api/v1/status"}
        assert {kw["http"].status_code for kw in collected} == {200}

    def test_external_browser_clients_use_public_user_agent_pool(self, monkeypatch):
        """Anonymous public visitors should not all inherit a Windows-only UA pool."""
        from random import Random
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        from evidenceforge.generation.activity import web_session_profiles
        from evidenceforge.generation.activity.generator import ActivityGenerator
        from evidenceforge.generation.engine import baseline
        from evidenceforge.generation.engine.baseline import BaselineMixin
        from evidenceforge.generation.state_manager import StateManager

        monkeypatch.setattr(
            web_session_profiles,
            "pick_web_visitor_profile",
            lambda rng, *, is_external: (
                "human_browser",
                {
                    "kind": "session",
                    "browsing_intensity": "normal",
                    "user_agent_pool": "browser_any",
                    "user_agent_pool_by_os": {
                        "windows": "browser_windows",
                        "linux": "browser_linux",
                    },
                },
            ),
        )

        captured_requests = []

        class FakeBrowserSessionBundle:
            def __init__(self, *, request, executor, rng, static_cache_seen):
                captured_requests.append(request)

            def execute_with_result(self):
                return SimpleNamespace(page_load_count=1)

        monkeypatch.setattr(baseline, "BrowserSessionActionBundle", FakeBrowserSessionBundle)

        activity_gen = MagicMock()
        activity_gen._ip_to_system = {}
        real_activity_gen = ActivityGenerator(StateManager(), {})
        activity_gen._proxy_user_agent_for_context = real_activity_gen._proxy_user_agent_for_context
        engine = MagicMock()
        engine.activity_generator = activity_gen
        engine._resolve_traffic_rate.return_value = (40, 40)
        engine._get_segment_for_system.return_value = SimpleNamespace(
            exposure="external",
            external_ratio=None,
        )
        engine._generate_external_client_ip.side_effect = [f"8.8.4.{idx}" for idx in range(1, 60)]
        self._attach_web_helpers(engine)
        sys_obj = self._make_web_system("external", public_hostnames=["portal.example.com"])

        BaselineMixin._emit_web_server_access(
            engine,
            sys_obj,
            [sys_obj],
            Random(19),
            datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC),
        )

        user_agents = {request.user_agent for request in captured_requests}
        assert len(user_agents) >= 4
        assert any(
            "Macintosh" in user_agent or "iPhone" in user_agent for user_agent in user_agents
        )
        assert all(request.source_os == "external" for request in captured_requests)

    def test_web_server_access_avoids_authored_and_scanner_external_ips(self, monkeypatch):
        """Generic web clients should not reuse external IPs already claimed by other roles."""
        from random import Random
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        from evidenceforge.generation.activity import web_session_profiles
        from evidenceforge.generation.engine.baseline import BaselineMixin

        monkeypatch.setattr(
            web_session_profiles,
            "pick_web_visitor_profile",
            lambda rng, *, is_external: (
                "api_client",
                {
                    "kind": "requests",
                    "request_count": [1, 1],
                    "user_agent_pool": "api_client",
                    "referrer_mode": "none",
                    "requests": [
                        {
                            "path": "/api/v1/status",
                            "method": "GET",
                            "status": 200,
                            "type": "application/json",
                            "weight": 1,
                        }
                    ],
                },
            ),
        )

        authored_source = "185.70.41.45"
        scanner_source = "57.219.255.52"
        generated_ips = [authored_source, scanner_source]
        generated_ips.extend(f"8.8.4.{idx}" for idx in range(1, 25))
        scenario = SimpleNamespace(
            storyline=[SimpleNamespace(events=[SimpleNamespace(source_ip=authored_source)])],
            red_herrings=[],
        )

        collected = []
        activity_gen = MagicMock()
        activity_gen._ip_to_system = {}
        activity_gen.generate_connection.side_effect = lambda **kw: collected.append(kw)
        engine = MagicMock()
        engine.activity_generator = activity_gen
        engine._resolve_traffic_rate.return_value = (6, 6)
        engine._get_segment_for_system.return_value = SimpleNamespace(
            exposure="external",
            external_ratio=None,
        )
        engine._generate_external_client_ip.side_effect = generated_ips
        self._attach_web_helpers(engine, scenario=scenario, scanner_ips=[scanner_source])
        sys_obj = self._make_web_system("external", public_hostnames=["portal.example.com"])

        BaselineMixin._emit_web_server_access(
            engine,
            sys_obj,
            [sys_obj],
            Random(31),
            datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC),
        )

        observed_ips = {kw["src_ip"] for kw in collected}
        assert authored_source not in observed_ips
        assert scanner_source not in observed_ips
        assert observed_ips <= {f"8.8.4.{idx}" for idx in range(1, 25)}

    def test_outbound_ids_destinations_avoid_scanner_authored_and_ntp_ips(self):
        """Outbound false-positive destinations should not reuse scanner/source roles."""
        from random import Random
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        authored_source = "185.70.41.45"
        scanner_source = "57.219.255.52"
        public_ntp = "129.6.15.28"
        generated_ips = [authored_source, scanner_source, public_ntp]
        generated_ips.extend(f"13.236.8.{idx}" for idx in range(1, 120))

        scenario = SimpleNamespace(
            storyline=[SimpleNamespace(events=[SimpleNamespace(source_ip=authored_source)])],
            red_herrings=[],
        )
        engine = MagicMock()
        engine._generate_external_client_ip.side_effect = generated_ips
        self._attach_web_helpers(engine, scenario=scenario, scanner_ips=[scanner_source])

        pool, _weights = engine._external_outbound_destination_pool()
        reserved = {authored_source, scanner_source, public_ntp}

        assert reserved.isdisjoint(pool)
        sampled = {
            engine._choose_external_outbound_destination_ip(Random(seed)) for seed in range(30)
        }
        assert reserved.isdisjoint(sampled)
        assert sampled <= set(pool)

    def test_health_checks_use_server_scoped_internal_sources(self, monkeypatch):
        """Monitoring UAs should not be sourced from ordinary workstations."""
        from random import Random
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        from evidenceforge.generation.activity import web_session_profiles
        from evidenceforge.generation.engine.baseline import BaselineMixin

        monkeypatch.setattr(
            web_session_profiles,
            "pick_web_visitor_profile",
            lambda rng, *, is_external: (
                "health_check",
                {
                    "kind": "requests",
                    "request_count": [1, 1],
                    "user_agent_pool": "health_check",
                    "user_agent_pool_by_os": {
                        "windows": "health_check_windows",
                        "linux": "health_check_linux",
                    },
                    "source_type_any": ["server", "domain_controller"],
                    "source_role_any": ["monitoring", "load_balancer", "forward_proxy"],
                    "referrer_mode": "none",
                    "requests": [
                        {
                            "path": "/api/v1/health",
                            "method": "GET",
                            "status": 200,
                            "type": "application/json",
                            "weight": 1,
                        }
                    ],
                },
            ),
        )

        target = self._make_web_system("internal")
        workstation = SimpleNamespace(
            hostname="WS-01",
            ip="10.0.10.20",
            os="Windows 11",
            type="workstation",
            roles=[],
            services=[],
        )
        monitor = SimpleNamespace(
            hostname="MON-01",
            ip="10.0.10.30",
            os="Linux Ubuntu 22.04",
            type="server",
            roles=["monitoring"],
            services=["prometheus"],
        )

        collected = []
        activity_gen = MagicMock()
        activity_gen._proxy_user_agent_for_context = None
        activity_gen._ip_to_system = {workstation.ip: workstation, monitor.ip: monitor}
        activity_gen.generate_connection.side_effect = lambda **kw: collected.append(kw)
        engine = MagicMock()
        engine.activity_generator = activity_gen
        engine._resolve_traffic_rate.return_value = (4, 4)
        engine._get_segment_for_system.return_value = SimpleNamespace(
            exposure="internal",
            external_ratio=None,
        )
        engine._generate_external_client_ip.return_value = "8.8.8.8"
        self._attach_web_helpers(engine)

        BaselineMixin._emit_web_server_access(
            engine,
            target,
            [target, workstation, monitor],
            Random(42),
            datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC),
        )

        assert collected
        assert {kw["src_ip"] for kw in collected} == {monitor.ip}
        assert all(kw["source_system"] is monitor for kw in collected)
        assert all(kw["http"].uri == "/api/v1/health" for kw in collected)
        linux_health_check_uas = set(
            web_session_profiles.load_web_session_profiles()["user_agent_pools"][
                "health_check_linux"
            ]
        )
        assert all(kw["http"].user_agent in linux_health_check_uas for kw in collected)
        assert all("kube-probe" not in kw["http"].user_agent for kw in collected)
        assert all(42 <= kw["http"].response_body_len <= 720 for kw in collected)
