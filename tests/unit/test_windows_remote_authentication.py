# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Focused tests for canonical Windows remote-authentication transport texture."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest

from evidenceforge.generation.actions import (
    WindowsRemoteAuthenticationPlanner,
    WindowsRemoteAuthenticationRequest,
)
from evidenceforge.generation.activity import ActivityGenerator
from evidenceforge.generation.state_manager import StateManager
from evidenceforge.models import System


def _request(
    *,
    source: str,
    outcome: str = "success",
    source_port: int = 51000,
    time: datetime | None = None,
) -> WindowsRemoteAuthenticationRequest:
    return WindowsRemoteAuthenticationRequest(
        target_system=System(
            hostname="FILE-01",
            ip="10.0.0.20",
            os="Windows Server 2022",
            type="server",
        ),
        time=time or datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC),
        source_ip="10.0.0.10",
        source_port=source_port,
        logon_type=3,
        auth_protocol="NTLM",
        outcome=outcome,
        destination_port=445,
        source=source,
    )


def test_planner_uses_request_source_and_outcome_for_duration(monkeypatch):
    """The canonical planner delegates duration ownership to the typed profile selector."""

    observed: list[tuple[str, str]] = []

    def sample_duration(
        *,
        source,
        outcome,
        rng,
        timing_runtime,
        stable_id,
        minimum_seconds,
    ):
        observed.append((source, outcome))
        assert rng is not None
        assert timing_runtime is not None
        assert stable_id.startswith("windows-remote-auth-")
        assert minimum_seconds > 0.25
        return 17.25

    monkeypatch.setattr(
        "evidenceforge.generation.actions.windows_remote_authentication."
        "sample_remote_auth_transport_duration",
        sample_duration,
    )
    planner = WindowsRemoteAuthenticationPlanner(Mock())

    network = planner._network_request(_request(source="anonymous_logon"))

    assert observed == [("anonymous_logon", "success")]
    assert network.duration == 17.25
    assert network.service == "smb"


def test_failed_remote_auth_attempts_remain_short_and_newly_identified():
    """Failed attempts retain a short profile and distinct transaction identity."""

    planner = WindowsRemoteAuthenticationPlanner(Mock())
    timestamp = datetime(2024, 3, 18, 12, 0, 0, tzinfo=UTC)
    first = planner._network_request(
        _request(source="activity_generator", outcome="failure", time=timestamp)
    )
    second = planner._network_request(
        _request(
            source="activity_generator",
            outcome="failure",
            source_port=51001,
            time=timestamp + timedelta(seconds=1),
        )
    )

    assert 0.02 <= first.duration <= 1.5
    assert 0.02 <= second.duration <= 1.5
    assert first.stable_id != second.stable_id
    assert first.src_port != second.src_port


@pytest.mark.parametrize(("port", "minimum_response"), [(445, 360), (3389, 1550)])
def test_failed_service_transport_contains_credential_disposition(
    port: int, minimum_response: int
) -> None:
    """Credential failures have an established exchange on the exact tuple."""
    planner = WindowsRemoteAuthenticationPlanner(Mock())
    for ordinal in range(80):
        request = replace(
            _request(source="activity_generator", outcome="failure", source_port=51000 + ordinal),
            destination_port=port,
        )
        network = planner._network_request(request)
        assert network.resp_bytes is not None and network.resp_bytes >= minimum_response
        assert network.duration is not None
        assert network.time < request.time < network.time + timedelta(seconds=network.duration)
        assert network.conn_state in {"SF", "RSTR"}


@pytest.mark.parametrize("port", [445, 3389])
def test_reset_after_credential_failure_keeps_the_committed_exchange(port: int) -> None:
    """A final reset can close a complete bidirectional credential exchange."""
    state = StateManager()
    emitter = Mock()
    emitter.can_handle.return_value = True
    planner = WindowsRemoteAuthenticationPlanner(ActivityGenerator(state, {"zeek_conn": emitter}))
    requests = (
        replace(
            _request(source="activity_generator", outcome="failure", source_port=51000 + ordinal),
            destination_port=port,
        )
        for ordinal in range(80)
    )
    request = next(item for item in requests if planner._network_request(item).conn_state == "RSTR")
    proposed = planner._network_request(request)
    assert proposed.duration is not None
    state.set_current_time(proposed.time)
    result = planner.execute(request)
    assert result.primary_transport is not None
    assert result.primary_transport.closed_at == proposed.time + timedelta(
        seconds=proposed.duration
    )
    assert result.primary_transport.closed_at > request.time
    observed = emitter.emit.call_args.args[0].network
    assert observed.conn_state == "RSTR"
    assert observed.traffic.orig.payload_bytes == proposed.orig_bytes
    assert observed.traffic.resp.payload_bytes == proposed.resp_bytes
