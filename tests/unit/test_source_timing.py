# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Tests for source-aware timing planning."""

import json
import xml.etree.ElementTree as ET
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest

from evidenceforge.events.authentication import (
    RemoteAuthenticationPlan,
    RemoteAuthenticationTransportPlan,
)
from evidenceforge.events.base import OccurrenceBuilder
from evidenceforge.events.content_identity import UnresolvedBinaryIdentity
from evidenceforge.events.contexts import (
    AuthContext,
    DnsContext,
    FileContext,
    HostContext,
    ImageLoadContext,
    KerberosContext,
    ProcessAccessContext,
    ProcessContext,
    SmbContext,
    SyslogContext,
)
from evidenceforge.events.identity import (
    EventIdentityPlan,
    ProcessIdentity,
    SessionIdentity,
    ThreadIdentity,
)
from evidenceforge.events.lifecycle import ActionLifecycleContext
from evidenceforge.events.network import NetworkTransactionPlan, NetworkTuple
from evidenceforge.formats import load_format
from evidenceforge.generation.activity.timing_profiles import EndpointClockTiming
from evidenceforge.generation.emitters.ecar import EcarEmitter
from evidenceforge.generation.emitters.sysmon import SysmonEventEmitter
from evidenceforge.generation.emitters.windows import WindowsEventEmitter
from evidenceforge.generation.emitters.zeek import ZeekEmitter
from evidenceforge.generation.emitters.zeek_dns import ZeekDnsEmitter
from evidenceforge.generation.source_timing import (
    SourceTimingPlanner,
    ecar_flow_render_key,
    ecar_session_render_key,
    endpoint_event_render_key,
)
from evidenceforge.generation.timing import TimingRuntime
from evidenceforge.models.exceptions import StateError
from tests.network_factories import network_plan


def _base_time() -> datetime:
    return datetime(2024, 1, 15, 10, 0, 0, tzinfo=UTC)


@pytest.mark.parametrize("source", ["bash_history", "zsh_history"])
def test_history_execution_timestamp_survives_out_of_order_delivery(source: str) -> None:
    planner = SourceTimingPlanner()
    at = _base_time()
    lifecycle = ActionLifecycleContext(
        group_id="interactive-session", canonical_start=at, phase="dependent"
    )
    late = OccurrenceBuilder(
        timestamp=at + timedelta(minutes=8), event_type="zsh_command", lifecycle=lifecycle
    )
    early = OccurrenceBuilder(
        timestamp=at + timedelta(minutes=2), event_type="zsh_command", lifecycle=lifecycle
    )
    planner.plan_event(late, source)
    result = planner.plan_event(early, source)
    assert result.timestamp == early.timestamp
    assert planner._latest_session_dependent_times[(source, lifecycle.group_id)] == late.timestamp


def _network_context(duration: float = 0.05) -> NetworkTransactionPlan:
    return network_plan(
        src_ip="10.0.0.20",
        src_port=49152,
        dst_ip="10.0.0.53",
        dst_port=53,
        protocol="udp",
        service="dns",
        zeek_uid="CsourceTiming01",
        duration=duration,
        conn_state="SF",
        history="Dd",
        orig_bytes=64,
        resp_bytes=128,
        orig_pkts=1,
        resp_pkts=1,
        orig_ip_bytes=92,
        resp_ip_bytes=156,
        ip_proto=17,
    )


def _host_context() -> HostContext:
    return HostContext(
        hostname="WIN-TEST-01",
        ip="10.0.0.20",
        fqdn="WIN-TEST-01.corp.local",
        os="Windows 11",
        os_category="windows",
        system_type="workstation",
        domain="corp.local",
        netbios_domain="CORP",
    )


def _linux_host_context() -> HostContext:
    return HostContext(
        hostname="LINUX-TEST-01",
        ip="10.0.1.20",
        fqdn="LINUX-TEST-01.corp.local",
        os="Ubuntu Linux",
        os_category="linux",
        system_type="server",
        domain="corp.local",
        netbios_domain="CORP",
    )


def _process_context(start_time: datetime) -> ProcessContext:
    return ProcessContext(
        pid=4242,
        parent_pid=888,
        image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        command_line="powershell.exe -NoProfile",
        username=r"CORP\alice",
        logon_id="0x12345",
        parent_image=r"C:\Windows\explorer.exe",
        start_time=start_time,
    )


def _unresolved_process_context(start_time: datetime) -> ProcessContext:
    """Return an explicit no-registry identity for direct source-timing fixtures."""

    return replace(
        _process_context(start_time),
        binary_identity=UnresolvedBinaryIdentity(
            platform="windows",
            native_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            reason="direct source-timing fixture has no compiled deployment registry",
        ),
    )


def _process_identity(
    *,
    hostname: str,
    pid: int,
    parent_pid: int,
    started_at: datetime,
    image: str,
) -> ProcessIdentity:
    object_id = f"process-{hostname}-{pid}-{started_at.isoformat()}"
    primary_thread = ThreadIdentity(
        hostname=hostname,
        process_object_id=object_id,
        pid=pid,
        tid=max(4, ((pid + 3) // 4) * 4),
        object_id=f"thread-{object_id}",
        started_at=started_at,
        kind="primary",
    )
    return ProcessIdentity(
        hostname=hostname,
        object_id=object_id,
        pid=pid,
        parent_pid=parent_pid,
        image=image,
        command_line=image,
        principal=r"CORP\alice",
        logon_id="0x12345",
        started_at=started_at,
        lifecycle_group_id=f"lifecycle-{object_id}",
        primary_thread=primary_thread,
    )


def _sysmon_process_create_identity_plan(
    host: HostContext,
    process: ProcessContext,
) -> EventIdentityPlan:
    """Return exact child/parent identities required by a planned Sysmon Event 1."""

    started_at = process.start_time or _base_time()
    parent_started_at = process.parent_start_time or started_at - timedelta(days=7)
    subject = _process_identity(
        hostname=host.hostname,
        pid=process.pid,
        parent_pid=process.parent_pid,
        started_at=started_at,
        image=process.image,
    )
    actor = _process_identity(
        hostname=host.hostname,
        pid=process.parent_pid,
        parent_pid=4,
        started_at=parent_started_at,
        image=process.parent_image or "-",
    )
    return EventIdentityPlan(subject=subject, actor=actor)


def _context_from_identity(identity: ProcessIdentity) -> ProcessContext:
    return ProcessContext(
        pid=identity.pid,
        parent_pid=identity.parent_pid,
        image=identity.image,
        command_line=identity.command_line,
        username=identity.principal,
        logon_id=identity.logon_id,
        start_time=identity.started_at,
    )


def test_source_time_is_deterministic() -> None:
    """The same event/source/seed should produce the same planned source time."""
    planner = SourceTimingPlanner()
    event = OccurrenceBuilder(
        timestamp=_base_time(), event_type="connection", network=_network_context()
    )

    first = planner.source_time(
        event,
        "source.zeek_dns_query",
        seed_parts=("uid", "query", event.timestamp),
    )
    second = planner.source_time(
        event,
        "source.zeek_dns_query",
        seed_parts=("uid", "query", event.timestamp),
    )

    assert first == second


def test_admitted_process_create_frontier_tracks_latest_rendered_endpoint_row() -> None:
    """The retained process frontier reflects admitted rows, not planning previews."""

    planner = SourceTimingPlanner()
    host = _host_context()
    process = _unresolved_process_context(_base_time())
    event = OccurrenceBuilder(
        timestamp=_base_time(),
        event_type="process_create",
        src_host=host,
        process=process,
        auth=AuthContext(username="alice", logon_id=process.logon_id),
        identity_plan=_sysmon_process_create_identity_plan(host, process),
    )
    formats = ("ecar", "windows_event_sysmon", "windows_event_security")
    for format_name in formats:
        planner.plan_event(event, format_name)

    lookup = {
        "hostname": host.hostname.swapcase(),
        "pid": process.pid,
        "started_at": process.start_time,
    }
    assert planner.admitted_process_create_frontier(**lookup) is None

    admitted_times: list[datetime] = []
    for format_name in formats:
        admitted_times.append(planner.admission_time(event, format_name))
        planner.record_admitted_source_event(event, format_name)
        assert planner.admitted_process_create_frontier(**lookup) == max(admitted_times)


def test_session_closure_follows_same_source_process_termination_with_bounded_tail() -> None:
    """Source timing—not canonical time—orders closure after rendered dependents."""
    planner = SourceTimingPlanner()
    canonical_end = _base_time() + timedelta(hours=1)
    host = _host_context()
    process_start = canonical_end - timedelta(minutes=10)
    process_event = OccurrenceBuilder(
        timestamp=canonical_end - timedelta(milliseconds=200),
        event_type="process_terminate",
        src_host=host,
        process=ProcessContext(
            pid=4242,
            parent_pid=4,
            image=r"C:\Windows\System32\cmd.exe",
            command_line="",
            username=r"CORP\alice",
            logon_id="0x12345",
            start_time=process_start,
        ),
        lifecycle=ActionLifecycleContext(
            group_id="process-group",
            canonical_start=process_start,
            phase="closure",
            parent_group_id="session-group",
        ),
    )
    planner.plan_event(process_event, "windows_event_security")
    planner.record_admitted_source_event(process_event, "windows_event_security")
    logoff_event = OccurrenceBuilder(
        timestamp=canonical_end,
        event_type="logoff",
        dst_host=host,
        auth=AuthContext(username=r"CORP\alice", logon_id="0x12345", logon_type=10),
        lifecycle=ActionLifecycleContext(
            group_id="session-group",
            canonical_start=canonical_end - timedelta(hours=1),
            phase="closure",
        ),
    )

    planned = planner.plan_event(logoff_event, "windows_event_security")
    process_source_time = process_event.source_timing.finalized_times[
        endpoint_event_render_key("windows_security", host.hostname, "process_terminate")
    ]
    closure_source_time = planned.source_timing.finalized_times[
        endpoint_event_render_key("windows_security", host.hostname)
    ]

    assert planned.source_timing.canonical_timestamp == canonical_end
    assert planned.timestamp == canonical_end
    assert closure_source_time > process_source_time
    assert closure_source_time <= canonical_end + timedelta(seconds=15)


def test_session_closure_tail_bound_is_public_and_format_aware() -> None:
    """Action bundles can reserve the same closure headroom the planner enforces."""

    assert SourceTimingPlanner.session_closure_tail("windows_security") == timedelta(seconds=15)
    assert SourceTimingPlanner.session_closure_tail("ecar") == timedelta(seconds=15)
    assert SourceTimingPlanner.session_closure_tail("syslog") == timedelta(seconds=4)
    assert SourceTimingPlanner.max_session_closure_tail(("syslog", "ecar")) == timedelta(seconds=15)
    with pytest.raises(ValueError, match="unsupported session closure format"):
        SourceTimingPlanner.session_closure_tail("zeek_conn")


def test_samba_session_and_file_follow_admitted_ecar_flow() -> None:
    """Samba auth and FILE telemetry should follow the exact endpoint FLOW pair."""
    planner = SourceTimingPlanner()
    base = _base_time()
    client = HostContext(
        hostname="LNX-CLIENT-01",
        ip="10.30.0.10",
        os="Ubuntu 24.04",
        os_category="linux",
        system_type="workstation",
    )
    server = HostContext(
        hostname="SAMBA-01",
        ip="10.30.0.20",
        os="Ubuntu Server 24.04",
        os_category="linux",
        system_type="server",
    )
    transport = network_plan(
        src_ip=client.ip,
        src_port=51515,
        dst_ip=server.ip,
        dst_port=445,
        protocol="tcp",
        service="smb",
        zeek_uid="CSambaTiming01",
        duration=5.0,
        conn_state="SF",
        source_visible_start_time=base,
    )
    flow_event = OccurrenceBuilder(
        timestamp=base,
        event_type="connection",
        src_host=client,
        dst_host=server,
        network=transport,
    )
    planner.plan_event(flow_event, "ecar")
    assert flow_event.source_timing is not None
    source_flow_time = base + timedelta(milliseconds=500)
    target_flow_time = base + timedelta(milliseconds=100)
    flow_event.source_timing.finalized_times[ecar_flow_render_key("outbound", client.hostname)] = (
        source_flow_time
    )
    flow_event.source_timing.finalized_times[ecar_flow_render_key("inbound", server.hostname)] = (
        target_flow_time
    )
    planner.record_admitted_source_event(flow_event, "ecar")

    auth = AuthContext(
        username="CORP\\finance-reader",
        source_ip=client.ip,
        source_port=51515,
        session_kind="smb",
        smb_principal="CORP\\finance-reader",
        auth_session_ref="smb-auth-1",
    )
    lifecycle = ActionLifecycleContext(
        group_id="smb-lifecycle-1",
        canonical_start=base,
        phase="start",
    )
    login_event = OccurrenceBuilder(
        timestamp=base + timedelta(milliseconds=50),
        event_type="logon",
        src_host=client,
        dst_host=server,
        auth=auth,
        lifecycle=lifecycle,
    )
    planner.plan_event(login_event, "ecar")
    planner.record_admitted_source_event(login_event, "ecar")

    file_event = OccurrenceBuilder(
        timestamp=base + timedelta(milliseconds=200),
        event_type="smb_file_read",
        src_host=client,
        dst_host=server,
        auth=auth,
        network=replace(transport, application_layer_only=True),
        smb=SmbContext(
            phase="read",
            operation="read",
            purpose="timing test",
            session_id="smb-session-1",
            tree_id="tree-1",
            share_ref="SAMBA-01.finance",
            share_name="Finance",
            result="success",
            server_path="/srv/samba/data/report.xlsx",
            filesystem="xfs",
            backing_filesystem="xfs",
            server_platform="linux",
            provider="samba",
        ),
        lifecycle=replace(lifecycle, phase="dependent"),
    )
    planned_file = planner.plan_event(file_event, "ecar")
    planner.record_admitted_source_event(planned_file, "ecar")

    logoff_event = OccurrenceBuilder(
        timestamp=base + timedelta(seconds=3),
        event_type="logoff",
        dst_host=server,
        auth=auth,
        lifecycle=replace(lifecycle, phase="closure"),
    )
    planner.plan_event(logoff_event, "ecar")

    flow_frontier = max(source_flow_time, target_flow_time)
    login_time = login_event.source_timing.finalized_times[ecar_session_render_key("login")]
    logout_time = logoff_event.source_timing.finalized_times[ecar_session_render_key("logout")]
    file_time = planned_file.source_timing.finalized_times[
        endpoint_event_render_key("ecar", server.hostname)
    ]
    assert flow_frontier < login_time < file_time < logout_time
    assert planned_file.timestamp == base + timedelta(milliseconds=200)


def test_samba_syslog_projects_through_the_receiver_clock() -> None:
    """Samba observations use the Linux receiver's clock, even with a different client."""
    base = _base_time()
    planner = SourceTimingPlanner(
        "enterprise_standard",
        timing_runtime=TimingRuntime(reference_time=base, namespace="samba-receiver-clock"),
    )
    server = HostContext(
        hostname="FILER-01",
        ip="10.30.0.20",
        os="Ubuntu Server 24.04",
        os_category="linux",
        system_type="server",
    )
    client = replace(server, hostname="CLIENT-01", ip="10.30.0.10")
    event = OccurrenceBuilder(
        timestamp=base,
        event_type="logon",
        src_host=client,
        dst_host=server,
        auth=AuthContext(username="viewer", session_kind="smb"),
        lifecycle=ActionLifecycleContext("share-access", base, "start"),
    )
    delay = timedelta(milliseconds=127)
    planned = planner.plan_event(event, "syslog", observation_delay=delay)
    server_clock = planner.endpoint_clock_adjustment_for_host(
        hostname=server.hostname, os_category=server.os_category, timestamp=base + delay
    )
    client_clock = planner.endpoint_clock_adjustment_for_host(
        hostname=client.hostname, os_category=client.os_category, timestamp=base + delay
    )
    assert server_clock not in {timedelta(0), client_clock}
    assert planned.timestamp == base + delay + server_clock
    assert planned.source_timing is not None and planned.source_timing.canonical_timestamp == base


@pytest.mark.parametrize(
    ("app", "kind", "message"),
    [
        ("sshd", "syslog", "Accepted publickey for analyst from 10.30.0.10 port 40123 ssh2"),
        ("systemd-logind", "syslog", "New session 42 of user analyst."),
        ("sshd", "logoff", "pam_unix(sshd:session): session closed for user analyst"),
    ],
)
def test_linux_ssh_syslog_projects_through_the_receiver_clock(
    app: str, kind: str, message: str
) -> None:
    base = _base_time()
    planner = SourceTimingPlanner(
        "enterprise_standard",
        timing_runtime=TimingRuntime(reference_time=base, namespace="samba-receiver-clock"),
    )
    host = HostContext(
        hostname="FILER-01",
        ip="10.30.0.20",
        os="Ubuntu Server 24.04",
        os_category="linux",
        system_type="server",
    )
    event = OccurrenceBuilder(
        timestamp=base,
        event_type=kind,
        src_host=host if kind == "syslog" else None,
        dst_host=host if kind == "logoff" else None,
        auth=AuthContext(
            username="analyst",
            logon_type=10,
            logon_id="0x1234",
            source_ip="10.30.0.10",
            source_port=40123,
            session_id=42,
        ),
        syslog=SyslogContext(app_name=app, pid=1942, message=message),
    )
    delay = timedelta(milliseconds=127)
    planned = planner.plan_event(event, "syslog", observation_delay=delay)
    adjustment = planner.endpoint_clock_adjustment_for_host(
        hostname=host.hostname, os_category=host.os_category, timestamp=base
    )
    assert adjustment != timedelta(0)
    assert planned.timestamp == base + adjustment
    assert planned.source_timing is not None and planned.source_timing.canonical_timestamp == base
    assert planned.source_timing.observation_delays["syslog"] == delay


def test_ecar_logout_finalized_time_consumes_bundle_closure_plan() -> None:
    """eCAR must clamp an unplanned closure after delayed remote authentication."""

    planner = SourceTimingPlanner()
    flow_event, login_event = _remote_auth_timing_events()
    canonical_end = login_event.timestamp + timedelta(milliseconds=25)
    lifecycle = ActionLifecycleContext(
        group_id="network-session-group",
        canonical_start=login_event.timestamp,
        phase="start",
    )
    login_event.lifecycle = lifecycle
    logoff_event = OccurrenceBuilder(
        timestamp=canonical_end,
        event_type="logoff",
        dst_host=login_event.dst_host,
        auth=login_event.auth,
        lifecycle=replace(lifecycle, phase="closure"),
    )

    planner.plan_event(flow_event, "ecar")
    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(login_event, "ecar")
    planner.record_admitted_source_event(login_event, "ecar")
    planned_logoff = planner.plan_event(logoff_event, "ecar")

    login_time = login_event.source_timing.finalized_times[ecar_session_render_key("login")]
    logout_time = planned_logoff.source_timing.finalized_times[ecar_session_render_key("logout")]
    assert planned_logoff.timestamp == canonical_end
    assert logout_time > login_time
    assert logout_time - login_time >= canonical_end - login_event.timestamp
    receipt = planned_logoff.source_timing.validation_receipts[
        f"ecar:{login_event.dst_host.hostname.casefold()}"
    ]
    assert receipt["group_id"] == lifecycle.group_id
    assert receipt["source_login"] == login_time.isoformat()
    assert receipt["native_time"] == logout_time.isoformat()
    assert receipt in planned_logoff.source_timing._clone().validation_receipts.values()


def test_machine_logon_follows_visible_kerberos_service_ticket() -> None:
    """Rendered machine authentication must follow its admitted service ticket."""

    planner = SourceTimingPlanner()
    flow_event, login_event = _remote_auth_timing_events()
    login_event.event_type = "machine_logon"
    login_event.auth.username = "WIN-TEST-01$"
    ticket_event = OccurrenceBuilder(
        timestamp=login_event.timestamp + timedelta(milliseconds=500),
        event_type="kerberos_service",
        dst_host=login_event.dst_host,
        kerberos=KerberosContext(
            target_username="WIN-TEST-01$",
            target_domain="CORP.LOCAL",
            service_name="cifs/DC-01",
            source_ip=f"::ffff:{login_event.auth.source_ip}",
            source_port=54213,
        ),
    )

    planned_ticket = planner.plan_event(ticket_event, "windows_event_security")
    planner.record_admitted_source_event(planned_ticket, "windows_event_security")
    planner.plan_event(flow_event, "windows_event_security")
    planner.record_admitted_source_event(flow_event, "windows_event_security")
    planned_login = planner.plan_event(login_event, "windows_event_security")

    ticket_time = planner.admission_time(planned_ticket, "windows_event_security")
    login_time = planned_login.source_timing.finalized_times["windows.remote_authentication"]
    assert timedelta(milliseconds=3) <= login_time - ticket_time <= timedelta(milliseconds=135)


@pytest.mark.parametrize(
    "event_type",
    ["kerberos_tgt", "kerberos_service", "kerberos_preauth_failed"],
)
def test_transport_bound_kdc_audit_follows_target_wfp(event_type: str) -> None:
    """KDC processing must render after exact target packet admission and before close."""

    planner = SourceTimingPlanner()
    start = _base_time()
    dc = HostContext(
        hostname="DC-01",
        ip="10.0.0.10",
        fqdn="DC-01.corp.local",
        os="Windows Server 2022",
        os_category="windows",
        system_type="domain_controller",
        domain="corp.local",
        netbios_domain="CORP",
    )
    transport = network_plan(
        src_ip="10.0.0.20",
        src_port=54123,
        dst_ip=dc.ip,
        dst_port=88,
        protocol="tcp",
        service="kerberos",
        duration=0.18,
        source_visible_start_time=start,
        source_visible_close_time=start + timedelta(milliseconds=180),
        conn_state="SF",
    )
    lifecycle = ActionLifecycleContext(
        group_id=transport.stable_id,
        canonical_start=transport.started_at,
        phase="dependent",
    )
    wfp_event = OccurrenceBuilder(
        timestamp=start,
        event_type="wfp_connection",
        src_host=dc,
        network=transport,
        lifecycle=lifecycle,
    )
    kdc_event = OccurrenceBuilder(
        timestamp=start - timedelta(milliseconds=120),
        event_type=event_type,
        dst_host=dc,
        network=transport,
        kerberos=KerberosContext(
            target_username="WIN-TEST-01$",
            target_domain="CORP.LOCAL",
            service_name="krbtgt" if event_type != "kerberos_service" else "host/DC-01",
            source_ip="::ffff:10.0.0.20",
            source_port=54123,
        ),
        lifecycle=lifecycle,
    )

    planner.plan_event(wfp_event, "windows_event_security")
    planner.record_admitted_source_event(wfp_event, "windows_event_security")
    planner.plan_event(kdc_event, "windows_event_security")

    wfp_time = wfp_event.source_timing.finalized_times["windows.wfp_connection"]
    kdc_time = kdc_event.source_timing.finalized_times[
        endpoint_event_render_key("windows_event_security", dc.hostname)
    ]
    projected_close = transport.closed_at + planner.endpoint_clock_adjustment_for_host(
        hostname=dc.hostname,
        os_category=dc.os_category,
        timestamp=transport.closed_at,
    )
    assert wfp_time < kdc_time < projected_close


def test_machine_logon_after_closed_transport_still_follows_late_service_ticket() -> None:
    """A completed Kerberos socket cannot pull machine auth before its ticket."""

    planner = SourceTimingPlanner()
    flow_event, login_event = _remote_auth_timing_events()
    login_event.event_type = "machine_logon"
    login_event.auth.username = "WIN-TEST-01$"
    ticket_event = OccurrenceBuilder(
        timestamp=flow_event.network.closed_at + timedelta(milliseconds=500),
        event_type="kerberos_service",
        dst_host=login_event.dst_host,
        kerberos=KerberosContext(
            target_username="WIN-TEST-01$",
            target_domain="CORP.LOCAL",
            service_name="cifs/DC-01",
            source_ip=f"::ffff:{login_event.auth.source_ip}",
            source_port=54213,
        ),
    )

    planned_ticket = planner.plan_event(ticket_event, "windows_event_security")
    planner.record_admitted_source_event(planned_ticket, "windows_event_security")
    planned_login = planner.plan_event(login_event, "windows_event_security")

    ticket_time = planner.admission_time(planned_ticket, "windows_event_security")
    login_time = planned_login.source_timing.finalized_times["windows.remote_authentication"]
    assert ticket_time > flow_event.network.closed_at
    assert timedelta(milliseconds=3) <= login_time - ticket_time <= timedelta(milliseconds=135)


def test_machine_logon_ticket_delays_have_population_variation() -> None:
    """Machine authentication timing should not expose a fixed causal epsilon."""
    base = _base_time()
    planner = SourceTimingPlanner()
    delays = {
        planner._machine_logon_after_ticket_delay(
            replace(
                _remote_auth_timing_events()[1],
                auth=replace(
                    _remote_auth_timing_events()[1].auth,
                    username=f"WIN-TEST-{index:02d}$",
                    source_port=54000 + index,
                ),
            ),
            base + timedelta(seconds=index),
        )
        for index in range(64)
    }

    assert len(delays) >= 24
    assert min(delays) >= timedelta(milliseconds=3)
    assert max(delays) <= timedelta(milliseconds=135)


def test_ecar_identity_plan_preserves_parent_create_dependent_terminate_order(
    tmp_path: Path,
) -> None:
    """Dispatcher timing owns visible process lifecycle order before serialization."""

    base = _base_time()
    host = _host_context()
    parent = _process_identity(
        hostname=host.hostname,
        pid=3000,
        parent_pid=4,
        started_at=base,
        image=r"C:\Windows\explorer.exe",
    )
    child = _process_identity(
        hostname=host.hostname,
        pid=4242,
        parent_pid=parent.pid,
        started_at=base + timedelta(milliseconds=15),
        image=r"C:\Windows\System32\cmd.exe",
    )
    parent_event = OccurrenceBuilder(
        timestamp=parent.started_at,
        event_type="process_create",
        src_host=host,
        process=_context_from_identity(parent),
        identity_plan=EventIdentityPlan(subject=parent),
    )
    child_event = OccurrenceBuilder(
        timestamp=child.started_at,
        event_type="process_create",
        src_host=host,
        process=_context_from_identity(child),
        identity_plan=EventIdentityPlan(subject=child, actor=parent),
    )
    file_event = OccurrenceBuilder(
        timestamp=child.started_at + timedelta(milliseconds=25),
        event_type="file_create",
        src_host=host,
        process=_context_from_identity(child),
        file=FileContext(
            path=r"C:\Users\alice\AppData\Local\Temp\result.txt",
            action="create",
            pid=child.pid,
        ),
        identity_plan=EventIdentityPlan(actor=child),
    )
    parent_terminate_event = OccurrenceBuilder(
        timestamp=child.started_at + timedelta(milliseconds=1),
        event_type="process_terminate",
        src_host=host,
        process=_context_from_identity(parent),
        identity_plan=EventIdentityPlan(subject=parent),
    )
    terminate_event = OccurrenceBuilder(
        timestamp=child.started_at + timedelta(seconds=2),
        event_type="process_terminate",
        src_host=host,
        process=_context_from_identity(child),
        identity_plan=EventIdentityPlan(subject=child),
    )
    planner = SourceTimingPlanner()
    for event in (
        parent_event,
        child_event,
        parent_terminate_event,
        file_event,
        terminate_event,
    ):
        planner.plan_event(event, format_name="ecar")

    emitter = EcarEmitter(load_format("ecar"), tmp_path, threaded=False)
    for event in (
        parent_event,
        child_event,
        parent_terminate_event,
        file_event,
        terminate_event,
    ):
        emitter.emit(event)
    emitter.close()

    rows = [
        json.loads(line) for line in (tmp_path / host.fqdn / "ecar.json").read_text().splitlines()
    ]
    parent_create = next(row for row in rows if row.get("objectID") == parent.object_id)
    child_create = next(
        row for row in rows if row.get("objectID") == child.object_id and row["action"] == "CREATE"
    )
    parent_terminate = next(
        row
        for row in rows
        if row.get("objectID") == parent.object_id and row["action"] == "TERMINATE"
    )
    file_create = next(row for row in rows if row["object"] == "FILE")
    child_terminate = next(
        row
        for row in rows
        if row.get("objectID") == child.object_id and row["action"] == "TERMINATE"
    )

    assert parent_create["timestamp_ms"] < child_create["timestamp_ms"]
    assert child_create["timestamp_ms"] < parent_terminate["timestamp_ms"]
    assert child_create["timestamp_ms"] < file_create["timestamp_ms"]
    assert file_create["timestamp_ms"] < child_terminate["timestamp_ms"]


def test_nested_action_children_share_host_local_source_offset() -> None:
    """Nested transport children preserve canonical order on one endpoint source."""

    planner = SourceTimingPlanner()
    parent_group_id = "proxy-transaction-1234"
    first_time = _base_time()
    second_time = first_time + timedelta(milliseconds=12)

    def child_event(timestamp: datetime, uid: str) -> OccurrenceBuilder:
        close = timestamp + timedelta(milliseconds=200)
        network = replace(
            _network_context(duration=0.2),
            stable_id=f"network-{uid}",
            started_at=timestamp,
            closed_at=close,
            zeek_uid=uid,
            phase_times=(("transport_start", timestamp), ("transport_close", close)),
        )
        return OccurrenceBuilder(
            timestamp=timestamp,
            event_type="connection",
            src_host=_linux_host_context(),
            network=network,
            lifecycle=ActionLifecycleContext(
                group_id=f"network-{uid}",
                canonical_start=timestamp,
                phase="start",
                parent_group_id=parent_group_id,
            ),
        )

    first = child_event(first_time, "CproxyIngress")
    second = child_event(second_time, "CproxyOrigin")
    first_observed = planner.lifecycle_child_source_time(
        first,
        "source.ecar_flow",
        host_key="PROXY-01",
        seed_parts=("inbound", "PROXY-01"),
        within=(first_time, first_time + timedelta(milliseconds=200)),
    )
    second_observed = planner.lifecycle_child_source_time(
        second,
        "source.ecar_flow",
        host_key="PROXY-01",
        seed_parts=("outbound", "PROXY-01"),
        within=(second_time, second_time + timedelta(milliseconds=200)),
    )

    assert first_observed is not None
    assert second_observed is not None
    assert second_observed - first_observed == second_time - first_time


def test_proxy_child_connection_keeps_paired_endpoint_flow_clocks_independent() -> None:
    """Nested proxy transport projections retain distinct endpoint observation clocks."""

    planner = SourceTimingPlanner()
    start = _base_time()
    source = _linux_host_context()
    target = _host_context()
    source_identity = _process_identity(
        hostname=source.hostname,
        pid=31337,
        parent_pid=1,
        started_at=start - timedelta(days=30),
        image="/usr/sbin/squid",
    )
    target_identity = _process_identity(
        hostname=target.hostname,
        pid=4242,
        parent_pid=888,
        started_at=start - timedelta(days=30),
        image=r"C:\Windows\System32\lsass.exe",
    )
    network = network_plan(
        src_ip=source.ip,
        src_port=49152,
        dst_ip=target.ip,
        dst_port=8080,
        protocol="tcp",
        service="http",
        zeek_uid="CproxyPairedFlow",
        duration=0.2,
        conn_state="SF",
        history="ShADadFf",
    )
    event = OccurrenceBuilder(
        timestamp=start,
        event_type="connection",
        src_host=source,
        dst_host=target,
        network=network,
        lifecycle=ActionLifecycleContext(
            group_id="network-proxy-child",
            canonical_start=start,
            phase="start",
            parent_group_id="proxy-transaction-parent",
        ),
        identity_plan=EventIdentityPlan(actor=source_identity, target=target_identity),
    )

    planner.plan_event(event, "ecar")

    outbound = event.source_timing.finalized_times[
        ecar_flow_render_key("outbound", source.hostname)
    ]
    inbound = event.source_timing.finalized_times[ecar_flow_render_key("inbound", target.hostname)]
    assert outbound != inbound
    assert network.started_at <= outbound <= network.closed_at
    assert network.started_at <= inbound <= network.closed_at


def test_endpoint_sources_share_host_clock_offset() -> None:
    """Windows Security, Sysmon, and host-resident eCAR share one host clock."""
    seed = ("WIN-TEST-01", 4242, _base_time())
    event_kwargs = {
        "timestamp": _base_time(),
        "event_type": "process_create",
        "src_host": _host_context(),
        "process": _process_context(_base_time()),
    }
    complete = SourceTimingPlanner(clock_profile_name="complete")
    enterprise = SourceTimingPlanner(clock_profile_name="enterprise_standard")

    deltas = []
    for source_key in (
        "source.sysmon_process_create",
        "source.windows_security_process_create",
        "source.ecar_process_create",
    ):
        complete_event = OccurrenceBuilder(**event_kwargs)
        enterprise_event = OccurrenceBuilder(**event_kwargs)
        complete_time = complete.source_time(complete_event, source_key, seed_parts=seed)
        enterprise_time = enterprise.source_time(enterprise_event, source_key, seed_parts=seed)
        deltas.append(enterprise_time - complete_time)

    assert len(set(deltas)) == 1
    assert deltas[0] != timedelta(0)


def test_windows_security_process_create_preserves_parent_before_child() -> None:
    """Finalized Security source timing cannot invert a visible process ancestry pair."""

    planner = SourceTimingPlanner(clock_profile_name="enterprise_standard")
    host = replace(_host_context(), hostname="FILE-SRV-01")
    base_time = _base_time()
    for ordinal in range(200):
        parent_start = base_time + timedelta(seconds=ordinal * 2)
        child_start = parent_start + timedelta(milliseconds=200)
        parent = _process_identity(
            hostname=host.hostname,
            pid=60_000 + ordinal * 2,
            parent_pid=4,
            started_at=parent_start,
            image=r"C:\Windows\System32\winlogon.exe",
        )
        child = _process_identity(
            hostname=host.hostname,
            pid=60_001 + ordinal * 2,
            parent_pid=parent.pid,
            started_at=child_start,
            image=r"C:\Windows\System32\userinit.exe",
        )
        child_event = OccurrenceBuilder(
            timestamp=child_start,
            event_type="process_create",
            src_host=host,
            process=replace(
                _process_context(child_start),
                pid=child.pid,
                parent_pid=parent.pid,
                image=child.image,
                command_line="userinit.exe",
            ),
            identity_plan=EventIdentityPlan(subject=child, actor=parent),
            lifecycle=ActionLifecycleContext(
                group_id=child.lifecycle_group_id,
                canonical_start=child_start,
                phase="start",
                parent_group_id=parent.lifecycle_group_id,
            ),
        )

        child_observed = planner.source_time(
            child_event,
            "source.windows_security_process_create",
            seed_parts=(host.hostname, child.pid, child_start),
        )
        parent_event = OccurrenceBuilder(
            timestamp=parent_start,
            event_type="process_create",
            src_host=host,
            process=replace(
                _process_context(parent_start),
                pid=parent.pid,
                parent_pid=4,
                image=parent.image,
                command_line="winlogon.exe",
            ),
            identity_plan=EventIdentityPlan(subject=parent),
            lifecycle=ActionLifecycleContext(
                group_id=parent.lifecycle_group_id,
                canonical_start=parent_start,
                phase="start",
            ),
        )
        parent_observed = planner.source_time(
            parent_event,
            "source.windows_security_process_create",
            seed_parts=(host.hostname, parent.pid, parent_start),
        )

        assert parent_observed < child_observed


def test_linux_ecar_uses_linux_host_clock_profile() -> None:
    """Linux eCAR receives host-clock adjustment from the Linux endpoint profile."""
    seed = ("LINUX-TEST-01", 4242, _base_time())
    event_kwargs = {
        "timestamp": _base_time(),
        "event_type": "process_create",
        "src_host": _linux_host_context(),
        "process": _process_context(_base_time()),
    }
    complete_event = OccurrenceBuilder(**event_kwargs)
    enterprise_event = OccurrenceBuilder(**event_kwargs)

    complete_time = SourceTimingPlanner(clock_profile_name="complete").source_time(
        complete_event,
        "source.ecar_process_create",
        seed_parts=seed,
    )
    enterprise_time = SourceTimingPlanner(clock_profile_name="enterprise_standard").source_time(
        enterprise_event,
        "source.ecar_process_create",
        seed_parts=seed,
    )

    assert enterprise_time != complete_time


def test_linux_ecar_process_create_latency_preserves_dense_host_order() -> None:
    """Host-coherent eCAR latency must not reorder tightly spaced process starts."""
    planner = SourceTimingPlanner(clock_profile_name="enterprise_standard")
    base_time = _base_time()
    observed_times = []

    for ordinal in range(400):
        event_time = base_time + timedelta(milliseconds=ordinal * 3)
        event = OccurrenceBuilder(
            timestamp=event_time,
            event_type="process_create",
            src_host=_linux_host_context(),
            process=replace(
                _process_context(event_time),
                pid=520_000 + ordinal,
                start_time=event_time,
            ),
        )
        observed_times.append(
            planner.source_time(
                event,
                "source.ecar_process_create",
                seed_parts=("LINUX-TEST-01", 520_000 + ordinal, event_time),
            )
        )

    assert observed_times == sorted(observed_times)
    assert len(set(observed_times)) == len(observed_times)


def test_linux_ecar_floor_repair_preserves_dense_host_order() -> None:
    """A negative host clock must not make floor repair resample each process delay."""
    planner = SourceTimingPlanner(clock_profile_name="enterprise_standard")
    base_time = _base_time()
    host = replace(_linux_host_context(), hostname="WEB-BO-01")
    observed_times = []

    for ordinal in range(120):
        event_time = base_time + timedelta(milliseconds=ordinal * 35)
        event = OccurrenceBuilder(
            timestamp=event_time,
            event_type="process_create",
            src_host=host,
            process=replace(
                _process_context(event_time),
                pid=320_000 + ordinal,
                start_time=event_time,
            ),
        )
        observed_times.append(
            planner.source_time(
                event,
                "source.ecar_process_create",
                seed_parts=(host.hostname, 320_000 + ordinal, event_time),
                not_before=event_time,
            )
        )

    assert observed_times == sorted(observed_times)
    assert len(set(observed_times)) == len(observed_times)


def test_ecar_flow_uses_clock_of_rendering_endpoint() -> None:
    """Inbound and outbound eCAR FLOW rows should use their local endpoint clocks."""

    source = _host_context()
    target = HostContext(
        hostname="WIN-TARGET-01",
        ip="10.0.0.53",
        fqdn="WIN-TARGET-01.corp.local",
        os="Windows Server 2022",
        os_category="windows",
        system_type="server",
        domain="corp.local",
        netbios_domain="CORP",
    )
    event_kwargs = {
        "timestamp": _base_time(),
        "event_type": "connection",
        "src_host": source,
        "dst_host": target,
        "network": _network_context(),
    }
    complete = SourceTimingPlanner(clock_profile_name="complete")
    enterprise = SourceTimingPlanner(clock_profile_name="enterprise_standard")

    for direction, expected_host in (("outbound", source), ("inbound", target)):
        seed = (direction, expected_host.hostname, 49152, _base_time())
        complete_time = complete.source_time(
            OccurrenceBuilder(**event_kwargs),
            "source.ecar_flow",
            seed_parts=seed,
        )
        enterprise_time = enterprise.source_time(
            OccurrenceBuilder(**event_kwargs),
            "source.ecar_flow",
            seed_parts=seed,
        )
        expected_adjustment = enterprise.endpoint_clock_adjustment_for_host(
            hostname=expected_host.hostname,
            os_category="windows",
            timestamp=_base_time(),
        )

        assert enterprise_time - complete_time == expected_adjustment


def test_ecar_flow_reuses_clock_parameters_for_one_endpoint_interval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = _host_context()
    start = _base_time()
    original = OccurrenceBuilder(
        timestamp=start,
        event_type="connection",
        src_host=source,
        network=network_plan(
            src_ip=source.ip,
            src_port=49152,
            dst_ip="10.0.0.53",
            dst_port=53,
            protocol="udp",
            service="dns",
            duration=0.050,
            source_visible_start_time=start,
            source_visible_close_time=start + timedelta(milliseconds=50),
        ),
    )
    clock_timing = Mock(return_value=EndpointClockTiming(0, 0, 0, 0))
    monkeypatch.setattr(
        "evidenceforge.generation.source_timing.endpoint_clock_timing", clock_timing
    )
    key = ecar_flow_render_key("outbound", source.hostname)

    reference = SourceTimingPlanner().plan_event(replace(original), "ecar")
    assert reference.source_timing is not None
    reference_time = reference.source_timing.finalized_times[key]

    runtime = TimingRuntime(reference_time=start)
    planner = SourceTimingPlanner(timing_runtime=runtime)
    for interval, offset_ms in enumerate((125, -60), start=1):
        clock_timing.reset_mock()
        clock_timing.return_value = EndpointClockTiming(offset_ms, offset_ms, 0, 0)

        planned = planner.plan_event(replace(original), "ecar")

        assert planned.source_timing is not None
        assert planned.source_timing.finalized_times[key] == reference_time + timedelta(
            milliseconds=offset_ms
        )
        assert runtime.clocks.census().lookup_count == 2 * interval
        audit = runtime.audit.snapshot()
        assert audit.sample_counts["clock.offset_microseconds"] == 2 * interval
        assert audit.sample_counts["clock.drift_ppm"] == 2 * interval
        assert audit.sample_counts["clock.wander_microseconds"] == 4 * interval
        clock_timing.assert_called_once_with("complete", "windows")


def test_short_paired_ecar_flow_bounds_remain_in_each_endpoint_clock() -> None:
    """Canonical close bounds must not collapse paired endpoint clocks together."""

    source = _host_context()
    target = HostContext(
        hostname="WIN-TARGET-01",
        ip="10.0.0.53",
        fqdn="WIN-TARGET-01.corp.local",
        os="Windows Server 2022",
        os_category="windows",
        system_type="server",
        domain="corp.local",
        netbios_domain="CORP",
    )
    start = _base_time()
    event = OccurrenceBuilder(
        timestamp=start,
        event_type="connection",
        src_host=source,
        dst_host=target,
        network=network_plan(
            src_ip=source.ip,
            src_port=49152,
            dst_ip=target.ip,
            dst_port=53,
            protocol="udp",
            service="dns",
            conn_state="SF",
            duration=0.001,
            source_visible_start_time=start,
            source_visible_close_time=start + timedelta(milliseconds=1),
        ),
    )
    planner = SourceTimingPlanner(clock_profile_name="enterprise_standard")

    planner.plan_event(event, "ecar")

    outbound = event.source_timing.finalized_times[
        ecar_flow_render_key("outbound", source.hostname)
    ]
    inbound = event.source_timing.finalized_times[ecar_flow_render_key("inbound", target.hostname)]
    assert int(outbound.timestamp() * 1000) != int(inbound.timestamp() * 1000)


def test_host_skew_paired_ecar_flow_keeps_endpoint_local_close_bounds() -> None:
    """Host skews must not collapse both FLOW views onto canonical close."""

    source = HostContext(
        hostname="DC-01",
        ip="10.0.0.10",
        fqdn="DC-01.corp.local",
        os="Windows Server 2022",
        os_category="windows",
        system_type="server",
        domain="corp.local",
        netbios_domain="CORP",
    )
    target = HostContext(
        hostname="FILE-SRV-01",
        ip="10.0.0.20",
        fqdn="FILE-SRV-01.corp.local",
        os="Windows Server 2022",
        os_category="windows",
        system_type="server",
        domain="corp.local",
        netbios_domain="CORP",
    )
    start = _base_time()
    duration = timedelta(milliseconds=200)
    event = OccurrenceBuilder(
        timestamp=start,
        event_type="connection",
        src_host=source,
        dst_host=target,
        network=network_plan(
            src_ip=source.ip,
            src_port=49152,
            dst_ip=target.ip,
            dst_port=445,
            protocol="tcp",
            service="smb",
            conn_state="SF",
            duration=duration.total_seconds(),
            source_visible_start_time=start,
            source_visible_close_time=start + duration,
        ),
    )
    planner = SourceTimingPlanner(clock_profile_name="enterprise_standard")

    planner.plan_event(event, "ecar")

    endpoint_times = {
        "outbound": (
            source,
            event.source_timing.finalized_times[ecar_flow_render_key("outbound", source.hostname)],
        ),
        "inbound": (
            target,
            event.source_timing.finalized_times[ecar_flow_render_key("inbound", target.hostname)],
        ),
    }
    for host, timestamp in endpoint_times.values():
        adjustment = planner.endpoint_clock_adjustment_for_host(
            hostname=host.hostname,
            os_category=host.os_category,
            timestamp=start,
        )
        assert adjustment != timedelta(0)
        assert start + adjustment <= timestamp <= start + duration + adjustment

    rendered_ms = {int(timestamp.timestamp() * 1000) for _, timestamp in endpoint_times.values()}
    assert len(rendered_ms) == 2


def test_network_sensor_timing_is_independent_from_endpoint_clock_profile() -> None:
    """Zeek/network sensor source times do not inherit endpoint host clock skew."""
    seed = ("uid", "query", _base_time())
    event_kwargs = {
        "timestamp": _base_time(),
        "event_type": "connection",
        "src_host": _host_context(),
        "network": _network_context(),
    }
    complete_time = SourceTimingPlanner(clock_profile_name="complete").source_time(
        OccurrenceBuilder(**event_kwargs),
        "source.zeek_dns_query",
        seed_parts=seed,
    )
    enterprise_time = SourceTimingPlanner(clock_profile_name="enterprise_standard").source_time(
        OccurrenceBuilder(**event_kwargs),
        "source.zeek_dns_query",
        seed_parts=seed,
    )

    assert enterprise_time == complete_time


def test_macos_unified_log_keeps_wall_time_on_its_native_mach_clock() -> None:
    timestamp = _base_time()
    host = replace(_host_context(), hostname="MAC-TEST-00", os="macOS 27", os_category="macos")
    event = OccurrenceBuilder(
        timestamp=timestamp,
        event_type="macos_ssh_authentication",
        src_host=host,
    )
    planner = SourceTimingPlanner(clock_profile_name="enterprise_standard")

    projected = planner.source_time(event, "source.macos_unified_log")

    assert planner.endpoint_clock_adjustment_for_host(
        hostname=host.hostname,
        os_category="macos",
        timestamp=timestamp,
    ) != timedelta(0)
    assert projected == timestamp


def test_windows_endpoint_process_sources_are_not_globally_one_directional() -> None:
    """Security and Sysmon may reorder narrowly without broad occurrence-time jitter."""
    planner = SourceTimingPlanner(clock_profile_name="enterprise_standard")
    security_before_sysmon = False
    security_after_sysmon = False
    deltas: list[float] = []
    for index in range(100):
        event = OccurrenceBuilder(
            timestamp=_base_time(),
            event_type="process_create",
            src_host=_host_context(),
            process=_process_context(_base_time()),
        )
        seed = ("WIN-TEST-01", 4242, _base_time(), index)
        sysmon_time = planner.source_time(event, "source.sysmon_process_create", seed_parts=seed)
        security_time = planner.source_time(
            event,
            "source.windows_security_process_create",
            seed_parts=seed,
        )
        security_before_sysmon = security_before_sysmon or security_time < sysmon_time
        security_after_sysmon = security_after_sysmon or security_time > sysmon_time
        deltas.append((security_time - sysmon_time).total_seconds())

    assert security_before_sysmon
    assert security_after_sysmon
    assert max(abs(delta) for delta in deltas) <= 0.021


def test_source_time_clamps_to_declared_bounds() -> None:
    """A sampled source delay should not escape an explicit causal window."""
    planner = SourceTimingPlanner()
    event = OccurrenceBuilder(
        timestamp=_base_time(), event_type="connection", network=_network_context()
    )
    latest = event.timestamp + timedelta(microseconds=1)

    planned = planner.source_time(
        event,
        "source.zeek_conn_start",
        seed_parts=("clamped", event.timestamp),
        within=(event.timestamp, latest),
    )

    assert event.timestamp <= planned <= latest


def test_process_create_sources_keep_texture_after_shared_floor() -> None:
    """A shared visibility floor must not collapse endpoint sources to one instant."""
    planner = SourceTimingPlanner(clock_profile_name="enterprise_standard")
    process_start = _base_time()
    shared_floor = process_start + timedelta(seconds=10)
    event = OccurrenceBuilder(
        timestamp=process_start,
        event_type="process_create",
        src_host=_host_context(),
        process=_process_context(process_start),
    )
    seed = ("WIN-TEST-01", 4242, process_start)

    source_times = {
        source_key: planner.source_time(
            event,
            source_key,
            seed_parts=seed,
            not_before=shared_floor,
        )
        for source_key in (
            "source.windows_security_process_create",
            "source.sysmon_process_create",
            "source.ecar_process_create",
        )
    }
    values = list(source_times.values())
    smallest_gap_ms = min(
        abs((left - right).total_seconds() * 1000)
        for index, left in enumerate(values)
        for right in values[index + 1 :]
    )

    assert all(timestamp > shared_floor for timestamp in values)
    assert len(set(values)) == len(values)
    assert smallest_gap_ms >= 1


def test_equal_canonical_timestamps_can_be_ordered_by_causal_edge() -> None:
    """Equal world times stay orderable when a source relationship requires it."""
    planner = SourceTimingPlanner()
    base = _base_time()
    before = OccurrenceBuilder(timestamp=base, event_type="kerberos_tgt")
    after = OccurrenceBuilder(timestamp=base, event_type="kerberos_service")

    before_ts, after_ts = planner.ordered_pair(
        before, after, "source.windows_security_process_create"
    )

    assert before_ts < after_ts


def test_source_time_after_source_uses_temporal_constraint_graph() -> None:
    """Cross-source dependencies should resolve through a shared graph path."""
    planner = SourceTimingPlanner()
    event = OccurrenceBuilder(
        timestamp=_base_time(),
        event_type="process",
        src_host=_host_context(),
        process=_process_context(_base_time()),
    )
    anchor_seed = ("sysmon", event.timestamp)
    dependent_seed = ("ecar", event.timestamp)

    dependent_time = planner.source_time_after_source(
        event,
        "source.ecar_process_create",
        after_source_key="source.windows_security_process_create",
        gap_key="source.ecar_after_sysmon_process_create_gap",
        seed_parts=dependent_seed,
        after_seed_parts=anchor_seed,
    )
    anchor_time = planner.source_time(
        event,
        "source.windows_security_process_create",
        seed_parts=anchor_seed,
    )
    expected_gap = planner._sample_profile_delay(
        event,
        "source.ecar_after_sysmon_process_create_gap",
        seed_parts=dependent_seed,
        sample_key="constraint_gap",
    )

    assert dependent_time >= anchor_time + expected_gap


def test_windows_security_process_create_tracks_sysmon_source_time(tmp_path: Path) -> None:
    """Security 4688 and Sysmon Event 1 for one process should stay source-native-close."""
    process_start = _base_time()
    host = _host_context()
    process = _unresolved_process_context(process_start)
    event = OccurrenceBuilder(
        timestamp=process_start,
        event_type="process_create",
        src_host=host,
        process=process,
        auth=AuthContext(
            username="alice",
            user_sid="S-1-5-21-100-200-300-1101",
            logon_id="0x12345",
        ),
        identity_plan=_sysmon_process_create_identity_plan(host, process),
    )
    windows = WindowsEventEmitter(
        load_format("windows_event_security"),
        tmp_path / "windows_event_security.xml",
        buffer_size=10,
    )
    sysmon = SysmonEventEmitter(
        load_format("windows_event_sysmon"),
        tmp_path / "windows_event_sysmon.xml",
        buffer_size=10,
    )
    planner = SourceTimingPlanner()
    planner.plan_event(
        event,
        "windows_event_security",
        source_instance="windows-security:win-test-01",
        source_hostname="win-test-01",
    )
    planner.plan_event(
        event,
        "windows_event_sysmon",
        source_instance="sysmon:win-test-01",
        source_hostname="win-test-01",
    )

    # Render Security first to prove the shared timing plan does not depend on emitter order.
    windows.emit(event)
    sysmon.emit(event)

    security_time = next(row for row in windows._event_dicts if row["EventID"] == 4688)[
        "TimeCreated"
    ]
    sysmon_time = next(row for row in sysmon._event_dicts if row["EventID"] == 1)["TimeCreated"]
    delta_ms = (security_time - sysmon_time).total_seconds() * 1000

    assert 0 < delta_ms <= 700


def test_independent_equal_canonical_timestamps_may_share_source_time() -> None:
    """Independent events are not forced into a global total order."""
    planner = SourceTimingPlanner()
    base = _base_time()
    first = OccurrenceBuilder(timestamp=base, event_type="independent_one")
    second = OccurrenceBuilder(timestamp=base, event_type="independent_two")

    first_ts = planner.source_time(first, "source.unprofiled_zero", seed_parts=("same",))
    second_ts = planner.source_time(second, "source.unprofiled_zero", seed_parts=("same",))

    assert first_ts == second_ts


def test_sensor_observation_time_is_stable_by_sensor_and_path() -> None:
    """Per-sensor Zeek timing should be stable but not mechanically identical."""
    planner = SourceTimingPlanner()
    event = OccurrenceBuilder(
        timestamp=_base_time(), event_type="connection", network=_network_context()
    )
    route_key = "10.0.0.20:49152>10.0.0.53:53"

    core_first = planner.sensor_observation_time(
        event, "zeek-core-01", route_key, "source.zeek_conn_start"
    )
    core_second = planner.sensor_observation_time(
        event, "zeek-core-01", route_key, "source.zeek_conn_start"
    )
    dmz = planner.sensor_observation_time(event, "zeek-dmz-01", route_key, "source.zeek_conn_start")

    assert core_first == core_second
    assert dmz != core_first


def test_sensor_clock_difference_evolves_with_drift_and_wander() -> None:
    """Packet sensors keep stable skew with only slow drift and coherent wander."""

    planner = SourceTimingPlanner()
    route_key = "10.0.0.20:49152>10.0.0.53:53"
    deltas = []
    for hour in range(6):
        timestamp = _base_time() + timedelta(hours=hour)
        event = OccurrenceBuilder(
            timestamp=timestamp,
            event_type="connection",
        )
        core = planner.sensor_observation_time(
            event,
            "zeek-core-01",
            route_key,
            "source.zeek_conn_start",
        )
        dmz = planner.sensor_observation_time(
            event,
            "zeek-dmz-01",
            route_key,
            "source.zeek_conn_start",
        )
        deltas.append(dmz - core)

    assert len(set(deltas)) >= 4
    assert timedelta(milliseconds=1) <= max(deltas) - min(deltas) <= timedelta(milliseconds=80)
    assert (
        max(
            abs((later - earlier).total_seconds())
            for earlier, later in zip(deltas, deltas[1:], strict=False)
        )
        <= 0.025
    )


def test_sysmon_envelope_latency_is_deterministic_and_right_skewed() -> None:
    """Sysmon native and provider times are correlated but not timestamp aliases."""

    native = _base_time()
    samples = [
        SourceTimingPlanner.sysmon_envelope_time(
            native + timedelta(seconds=index),
            hostname="WIN-TEST-01",
            event_id=3,
            identity_parts=(4242, index),
        )
        - (native + timedelta(seconds=index))
        for index in range(200)
    ]
    repeated = SourceTimingPlanner.sysmon_envelope_time(
        native,
        hostname="WIN-TEST-01",
        event_id=3,
        identity_parts=(4242, 0),
    )

    assert repeated - native == samples[0]
    assert min(samples) > timedelta(0)
    assert len(set(samples)) > 150
    assert sum(sample >= timedelta(milliseconds=1) for sample in samples) > 100
    assert max(samples) > timedelta(milliseconds=8)


def test_canonical_bound_can_be_translated_to_negative_endpoint_clock() -> None:
    """A negative host clock must not be clipped to canonical network time."""

    planner = SourceTimingPlanner(clock_profile_name="enterprise_standard")
    timestamp = _base_time()
    negative_host = next(
        hostname
        for hostname in (f"WIN-NEGATIVE-{index:02d}" for index in range(100))
        if planner.endpoint_clock_adjustment_for_host(
            hostname=hostname,
            os_category="windows",
            timestamp=timestamp,
        )
        < timedelta(milliseconds=-800)
    )
    host = replace(_host_context(), hostname=negative_host)
    event = OccurrenceBuilder(
        timestamp=timestamp,
        event_type="connection",
        src_host=host,
        network=_network_context(),
    )
    seed_parts = (negative_host, 4242, timestamp)
    source_floor = planner.canonical_time_in_source_clock(
        event,
        "source.sysmon_network_connection",
        timestamp,
        seed_parts,
    )
    rendered = planner.source_time(
        event,
        "source.sysmon_network_connection",
        seed_parts=seed_parts,
        not_before=source_floor,
    )

    assert source_floor < timestamp
    assert rendered < timestamp


def test_ecar_dependent_timestamp_follows_process_create(tmp_path: Path) -> None:
    """eCAR dependent records should render after the planned PROCESS/CREATE time."""
    emitter = EcarEmitter(load_format("ecar"), tmp_path, threaded=False)
    base = _base_time()
    host = _host_context()
    proc = _process_context(base)
    process_event = OccurrenceBuilder(
        timestamp=base,
        event_type="process_create",
        src_host=host,
        process=proc,
    )
    dependent_event = OccurrenceBuilder(
        timestamp=base,
        event_type="file_create",
        src_host=host,
        process=proc,
    )

    process_time = emitter._process_create_timestamp(process_event, proc)
    dependent_time = emitter._after_process_create_timestamp(dependent_event, proc)

    assert dependent_time > process_time


def test_process_exec_timing_scope_distinguishes_execution_epochs() -> None:
    """Repeated exec repairs for one PID use distinct, ordered visible epochs."""

    base = _base_time()
    host = _host_context()
    initial = _process_identity(
        hostname=host.hostname,
        pid=42171,
        parent_pid=1,
        started_at=base,
        image="/sbin/launchd",
    )
    first = replace(
        initial,
        execution_ordinal=1,
        executed_at=base + timedelta(milliseconds=10),
        lifetime_image=initial.image,
        image="/usr/libexec/xpcproxy",
    )
    second = replace(
        initial,
        execution_ordinal=2,
        executed_at=base + timedelta(milliseconds=20),
        lifetime_image=initial.image,
        image="/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
    )
    first_event = OccurrenceBuilder(
        timestamp=first.execution_started_at,
        event_type="process_exec",
        src_host=host,
        identity_plan=EventIdentityPlan(subject=first, actor=initial),
    )
    second_event = OccurrenceBuilder(
        timestamp=second.execution_started_at,
        event_type="process_exec",
        src_host=host,
        identity_plan=EventIdentityPlan(subject=second, actor=first),
    )

    first_scope = SourceTimingPlanner._endpoint_event_object_id(first_event, host.hostname, "base")
    second_scope = SourceTimingPlanner._endpoint_event_object_id(
        second_event, host.hostname, "base"
    )

    assert first_scope == f"{first.execution_id}:base"
    assert second_scope == f"{second.execution_id}:base"
    assert first_scope != second_scope

    planner = SourceTimingPlanner()
    source_instance = f"ecar:{host.hostname.casefold()}"
    process_floor = base + timedelta(seconds=1)
    planner._process_dependent_create_times[("ecar", source_instance, initial.object_id)] = (
        process_floor
    )
    first_time = planner._apply_process_execution_constraints(
        first_event,
        family="ecar",
        source_instance=source_instance,
        hostname=host.hostname,
        preferred=process_floor + timedelta(microseconds=100),
    )
    planner._runtime_process_execution_times[("ecar", source_instance, first.execution_id)] = (
        first_time
    )
    second_time = planner._apply_process_execution_constraints(
        second_event,
        family="ecar",
        source_instance=source_instance,
        hostname=host.hostname,
        preferred=process_floor + timedelta(microseconds=200),
    )

    assert first_time >= process_floor + timedelta(milliseconds=1)
    assert second_time >= first_time + timedelta(milliseconds=1)
    assert int(first_time.timestamp() * 1_000) > int(process_floor.timestamp() * 1_000)
    assert int(second_time.timestamp() * 1_000) > int(first_time.timestamp() * 1_000)


def test_ecar_startup_modules_preserve_loader_order_after_process_create(tmp_path: Path) -> None:
    """eCAR startup modules should follow CREATE in their canonical loader order."""
    emitter = EcarEmitter(load_format("ecar"), tmp_path, threaded=False)
    base = _base_time()
    host = _host_context()
    proc = _process_context(base)
    process_event = OccurrenceBuilder(
        timestamp=base,
        event_type="process_create",
        src_host=host,
        process=proc,
    )
    first_module = OccurrenceBuilder(
        timestamp=base + timedelta(milliseconds=2),
        event_type="image_load",
        src_host=host,
        process=proc,
        image_load=ImageLoadContext(
            image_loaded=r"C:\Windows\System32\ntdll.dll",
            load_phase="startup",
            load_order=1,
        ),
    )
    second_module = replace(
        first_module,
        timestamp=base + timedelta(milliseconds=4),
        image_load=ImageLoadContext(
            image_loaded=r"C:\Windows\System32\kernel32.dll",
            load_phase="startup",
            load_order=2,
        ),
    )

    process_time = emitter._process_create_timestamp(process_event, proc)
    first_time = emitter._after_process_create_timestamp(first_module, proc)
    second_time = emitter._after_process_create_timestamp(second_module, proc)

    assert process_time < first_time < second_time
    assert second_time - process_time < timedelta(seconds=2)


def test_startup_module_source_gaps_vary_within_one_process() -> None:
    """Startup observations should be ordered without one fixed per-process cadence."""
    planner = SourceTimingPlanner()
    base = _base_time()
    host = _host_context()
    proc = _process_context(base)
    source_times: list[datetime] = []
    for order in range(1, 10):
        event = OccurrenceBuilder(
            timestamp=base + timedelta(milliseconds=order),
            event_type="image_load",
            src_host=host,
            process=proc,
            image_load=ImageLoadContext(
                image_loaded=rf"C:\Windows\System32\module{order}.dll",
                load_phase="startup",
                load_order=order,
            ),
        )
        source_times.append(
            planner.process_module_source_time(
                event,
                "ecar",
                base + timedelta(milliseconds=1),
            )
        )

    gaps = [current - prior for prior, current in zip(source_times, source_times[1:], strict=False)]
    assert all(gap > timedelta(0) for gap in gaps)
    assert len(set(gaps)) >= 5
    assert max(gaps) > timedelta(milliseconds=2.5)
    assert max(gaps) > min(gaps) * 3


def test_sysmon_startup_module_renders_after_process_create(tmp_path: Path) -> None:
    """Sysmon Event 7 source time should not precede the same process's Event 1."""
    output_path = tmp_path / "sysmon.xml"
    emitter = SysmonEventEmitter(load_format("windows_event_sysmon"), output_path, threaded=False)
    base = _base_time()
    host = _host_context()
    proc = _unresolved_process_context(base)
    auth = AuthContext(username="alice", logon_id=proc.logon_id)
    process_event = OccurrenceBuilder(
        timestamp=base,
        event_type="process_create",
        src_host=host,
        process=proc,
        auth=auth,
        identity_plan=_sysmon_process_create_identity_plan(host, proc),
    )
    module_event = OccurrenceBuilder(
        timestamp=base + timedelta(milliseconds=2),
        event_type="image_load",
        src_host=host,
        process=proc,
        auth=auth,
        image_load=ImageLoadContext(
            image_loaded=r"C:\Program Files\Example\startup.dll",
            signed=False,
            signature="-",
            signature_status="Unavailable",
            load_phase="startup",
            load_order=1,
            binary_identity=UnresolvedBinaryIdentity(
                platform="windows",
                native_path=r"C:\Program Files\Example\startup.dll",
                reason="direct source-timing fixture has no compiled deployment registry",
            ),
        ),
    )
    planner = SourceTimingPlanner()
    planner.plan_event(
        process_event,
        "windows_event_sysmon",
        source_instance="sysmon:win-test-01",
        source_hostname="win-test-01",
    )
    planner.plan_event(
        module_event,
        "windows_event_sysmon",
        source_instance="sysmon:win-test-01",
        source_hostname="win-test-01",
    )

    emitter.emit(process_event)
    emitter.emit(module_event)
    emitter.close()

    root = ET.fromstring(output_path.read_text())
    ns = {"evt": "http://schemas.microsoft.com/win/2004/08/events/event"}
    times: dict[int, datetime] = {}
    for event_node in root.findall("evt:Event", ns):
        event_id = int(event_node.findtext("evt:System/evt:EventID", namespaces=ns) or "0")
        system_time = event_node.find("evt:System/evt:TimeCreated", ns).attrib["SystemTime"]
        times[event_id] = datetime.fromisoformat(system_time.replace("Z", "+00:00"))

    assert times[1] < times[7]
    assert times[7] - times[1] < timedelta(seconds=1)


def test_sysmon_dns_query_process_renders_after_exact_process_create() -> None:
    """Event 22 must use the query process's shared Event 1 source frontier."""
    planner = SourceTimingPlanner()
    base = _base_time()
    host = _host_context()
    query_process = replace(
        _unresolved_process_context(base),
        pid=5380,
        image=r"C:\Windows\System32\mstsc.exe",
        command_line="mstsc.exe /v:DC-02 /admin",
    )
    process_event = OccurrenceBuilder(
        timestamp=base,
        event_type="process_create",
        src_host=host,
        process=query_process,
        auth=AuthContext(username="alice", logon_id=query_process.logon_id),
        identity_plan=_sysmon_process_create_identity_plan(host, query_process),
    )
    dns_event = OccurrenceBuilder(
        timestamp=base + timedelta(milliseconds=10),
        event_type="connection",
        src_host=host,
        network=_network_context(),
        dns=DnsContext(
            query="_ldap._tcp.corp.local",
            query_type="SRV",
            response_ip="10.0.0.53",
            answers=["dc-01.corp.local"],
            TTLs=[600.0],
            rtt=0.02,
            query_process=query_process,
        ),
    )
    source_instance = "sysmon:win-test-01"
    planner.plan_event(
        process_event,
        "windows_event_sysmon",
        source_instance=source_instance,
        source_hostname=host.hostname,
    )
    planner.plan_event(
        dns_event,
        "windows_event_sysmon",
        source_instance=source_instance,
        source_hostname=host.hostname,
    )

    process_create_time = process_event.source_timing.finalized_times[
        endpoint_event_render_key("windows_event_sysmon", host.hostname, "process_create")
    ]
    dns_time = dns_event.source_timing.finalized_times[
        endpoint_event_render_key("windows_event_sysmon", host.hostname, "dns")
    ]
    assert dns_time > process_create_time


def test_ecar_type3_login_uses_upstream_canonical_transport_order(tmp_path: Path) -> None:
    """eCAR preserves bundle-owned transport-before-auth canonical ordering."""
    emitter = EcarEmitter(load_format("ecar"), tmp_path, threaded=False)
    base = _base_time()
    host = _host_context()
    flow_time = base + timedelta(milliseconds=750)
    event = OccurrenceBuilder(
        timestamp=flow_time + timedelta(milliseconds=1),
        event_type="logon",
        dst_host=host,
        auth=AuthContext(
            username="alice",
            logon_id="0xabc",
            logon_type=3,
            source_ip="10.0.0.30",
            source_port=50123,
        ),
    )

    session_time = emitter._session_timestamp(event, host, "login")

    assert session_time > flow_time
    assert session_time <= flow_time + timedelta(milliseconds=100)


def test_ecar_dependent_timestamp_for_long_running_process_uses_event_time(
    tmp_path: Path,
) -> None:
    """Later eCAR dependent rows for long-running processes should not backdate to startup."""
    emitter = EcarEmitter(load_format("ecar"), tmp_path, threaded=False)
    base = _base_time()
    event_time = base + timedelta(minutes=10)
    host = _host_context()
    proc = _process_context(base)
    dependent_event = OccurrenceBuilder(
        timestamp=event_time,
        event_type="registry_modify",
        src_host=host,
        process=proc,
    )

    dependent_time = emitter._after_process_create_timestamp(dependent_event, proc)

    assert event_time <= dependent_time < event_time + timedelta(milliseconds=40)


def test_ecar_process_terminate_preserves_rendered_lifetime(tmp_path: Path) -> None:
    """Canonical source timing preserves visible process lifetime before rendering."""
    emitter = EcarEmitter(load_format("ecar"), tmp_path, threaded=False)
    base = _base_time()
    host = _host_context()
    identity = _process_identity(
        hostname=host.hostname,
        pid=4242,
        parent_pid=888,
        started_at=base,
        image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    )
    proc = _context_from_identity(identity)
    create_event = OccurrenceBuilder(
        timestamp=base,
        event_type="process_create",
        src_host=host,
        process=proc,
        identity_plan=EventIdentityPlan(subject=identity),
    )
    terminate_event = OccurrenceBuilder(
        timestamp=base + timedelta(seconds=6),
        event_type="process_terminate",
        src_host=host,
        process=proc,
        identity_plan=EventIdentityPlan(subject=identity),
    )
    planner = SourceTimingPlanner()
    planner.plan_event(create_event, format_name="ecar")
    planner.plan_event(terminate_event, format_name="ecar")

    process_time = emitter._process_create_timestamp(create_event, identity)
    terminate_time = emitter._process_terminate_timestamp(terminate_event, identity)

    assert terminate_time >= process_time + timedelta(seconds=6)
    assert terminate_time < process_time + timedelta(seconds=12)


def test_ecar_process_terminate_follows_delayed_module_observation(tmp_path: Path) -> None:
    """A delayed module observation cannot render after its process termination."""
    emitter = EcarEmitter(load_format("ecar"), tmp_path, threaded=False)
    emitter.emit_event = Mock()
    base = _base_time()
    host = _host_context()
    identity = _process_identity(
        hostname=host.hostname,
        pid=4242,
        parent_pid=888,
        started_at=base,
        image=r"C:\Windows\System32\cmd.exe",
    )
    proc = _context_from_identity(identity)
    module_event = OccurrenceBuilder(
        timestamp=base + timedelta(seconds=4),
        event_type="image_load",
        src_host=host,
        process=proc,
        image_load=ImageLoadContext(
            image_loaded=r"C:\Windows\System32\user32.dll",
            load_phase="runtime",
        ),
        identity_plan=EventIdentityPlan(actor=identity),
    )
    terminate_event = OccurrenceBuilder(
        timestamp=base + timedelta(seconds=5),
        event_type="process_terminate",
        src_host=host,
        process=proc,
        identity_plan=EventIdentityPlan(subject=identity),
    )

    emitter._render_module_event(module_event)
    module_time = emitter.emit_event.call_args.args[0]["timestamp"]
    terminate_time = emitter._process_terminate_timestamp(terminate_event, identity)

    assert terminate_time > module_time


def test_ecar_short_process_termination_follows_complete_startup_module_sequence(
    tmp_path: Path,
) -> None:
    """A short canonical lifetime cannot overtake delayed startup modules in eCAR."""

    base = _base_time()
    host = _host_context()
    identity = _process_identity(
        hostname=host.hostname,
        pid=4242,
        parent_pid=888,
        started_at=base,
        image=r"C:\Users\alice\AppData\Local\Microsoft\Teams\current\Teams.exe",
    )
    proc = _context_from_identity(identity)
    create_event = OccurrenceBuilder(
        timestamp=base,
        event_type="process_create",
        src_host=host,
        process=proc,
        identity_plan=EventIdentityPlan(subject=identity),
    )
    module_event = OccurrenceBuilder(
        timestamp=base + timedelta(milliseconds=1),
        event_type="image_load",
        src_host=host,
        process=proc,
        image_load=ImageLoadContext(
            image_loaded=r"C:\Windows\System32\rpcrt4.dll",
            load_phase="startup",
            load_order=7,
        ),
        identity_plan=EventIdentityPlan(actor=identity),
    )
    terminate_event = OccurrenceBuilder(
        timestamp=base + timedelta(milliseconds=2),
        event_type="process_terminate",
        src_host=host,
        process=proc,
        identity_plan=EventIdentityPlan(subject=identity),
    )
    planner = SourceTimingPlanner()
    for event in (create_event, module_event, terminate_event):
        planner.plan_event(event, format_name="ecar")

    emitter = EcarEmitter(load_format("ecar"), tmp_path, threaded=False)
    for event in (create_event, module_event, terminate_event):
        emitter.emit(event)
    emitter.close()
    rows = [
        json.loads(line) for line in (tmp_path / host.fqdn / "ecar.json").read_text().splitlines()
    ]
    module_time = next(row["timestamp_ms"] for row in rows if row["object"] == "MODULE")
    terminate_time = next(
        row["timestamp_ms"]
        for row in rows
        if row["object"] == "PROCESS" and row["action"] == "TERMINATE"
    )

    assert terminate_time > module_time


def test_ecar_process_dependents_ignore_unrelated_session_frontier() -> None:
    """An established session frontier cannot move startup work past termination."""

    base = _base_time()
    host = _host_context()
    identity = _process_identity(
        hostname=host.hostname,
        pid=4242,
        parent_pid=888,
        started_at=base,
        image=r"C:\Windows\System32\runas.exe",
    )
    proc = _context_from_identity(identity)
    unrelated_identity = _process_identity(
        hostname=host.hostname,
        pid=5000,
        parent_pid=888,
        started_at=base - timedelta(hours=1),
        image=r"C:\Windows\explorer.exe",
    )
    unrelated_proc = _context_from_identity(unrelated_identity)
    session_group = "interactive-session"
    create_event = OccurrenceBuilder(
        timestamp=base,
        event_type="process_create",
        src_host=host,
        process=proc,
        identity_plan=EventIdentityPlan(subject=identity),
        lifecycle=ActionLifecycleContext(
            group_id=identity.lifecycle_group_id,
            canonical_start=base,
            phase="start",
            parent_group_id=session_group,
        ),
    )
    later_session_event = OccurrenceBuilder(
        timestamp=base + timedelta(seconds=45),
        event_type="file_create",
        src_host=host,
        process=unrelated_proc,
        file=FileContext(path=r"C:\Temp\prior.txt", action="create", pid=unrelated_identity.pid),
        identity_plan=EventIdentityPlan(actor=unrelated_identity),
        lifecycle=ActionLifecycleContext(
            group_id=session_group,
            canonical_start=base,
            phase="dependent",
        ),
    )
    module_event = OccurrenceBuilder(
        timestamp=base + timedelta(milliseconds=1),
        event_type="image_load",
        src_host=host,
        process=proc,
        image_load=ImageLoadContext(
            image_loaded=r"C:\Windows\System32\ntdll.dll",
            load_phase="startup",
            load_order=1,
        ),
        identity_plan=EventIdentityPlan(actor=identity),
        lifecycle=ActionLifecycleContext(
            group_id=session_group,
            canonical_start=base,
            phase="dependent",
        ),
    )
    terminate_event = OccurrenceBuilder(
        timestamp=base + timedelta(seconds=4),
        event_type="process_terminate",
        src_host=host,
        process=proc,
        identity_plan=EventIdentityPlan(subject=identity),
        lifecycle=ActionLifecycleContext(
            group_id=identity.lifecycle_group_id,
            canonical_start=base,
            phase="closure",
            parent_group_id=session_group,
        ),
    )

    planner = SourceTimingPlanner()
    planner.plan_event(create_event, format_name="ecar")
    planner.record_admitted_source_event(create_event, "ecar")
    planner.plan_event(later_session_event, format_name="ecar")
    planner.record_admitted_source_event(later_session_event, "ecar")
    planner.plan_event(module_event, format_name="ecar")
    planner.record_admitted_source_event(module_event, "ecar")
    planner.plan_event(terminate_event, format_name="ecar")

    module_time = module_event.source_timing.finalized_times[
        endpoint_event_render_key("ecar", host.hostname)
    ]
    later_session_time = later_session_event.source_timing.finalized_times[
        endpoint_event_render_key("ecar", host.hostname)
    ]
    terminate_time = terminate_event.source_timing.finalized_times[
        endpoint_event_render_key("ecar", host.hostname, "process_terminate")
    ]

    assert module_time < later_session_time
    assert terminate_time > module_time


def test_ecar_logon_does_not_render_self_sourced_remote_ip(tmp_path: Path) -> None:
    """Endpoint USER_SESSION rows should not publish the host IP as a remote source."""
    emitter = EcarEmitter(load_format("ecar"), tmp_path, threaded=False)
    host = _host_context()
    event = OccurrenceBuilder(
        timestamp=_base_time(),
        event_type="logon",
        dst_host=host,
        auth=AuthContext(
            username="alice",
            logon_id="0x12345",
            logon_type=3,
            source_ip=host.ip,
            source_port=445,
        ),
    )

    emitter.emit(event)
    emitter.close()

    row = json.loads((tmp_path / host.fqdn / "ecar.json").read_text().splitlines()[0])
    assert row["object"] == "USER_SESSION"
    assert row["properties"]["src_ip"] == "-"


def test_ecar_logoff_does_not_render_orphaned_self_sourced_port(tmp_path: Path) -> None:
    """Endpoint LOGOUT rows should not keep a port after suppressing local source IP."""
    emitter = EcarEmitter(load_format("ecar"), tmp_path, threaded=False)
    host = _host_context()
    event = OccurrenceBuilder(
        timestamp=_base_time(),
        event_type="logoff",
        dst_host=host,
        auth=AuthContext(
            username="alice",
            logon_id="0x12345",
            logon_type=3,
            source_ip=host.ip,
            source_port=60456,
        ),
    )

    emitter.emit(event)
    emitter.close()

    row = json.loads((tmp_path / host.fqdn / "ecar.json").read_text().splitlines()[0])
    assert row["object"] == "USER_SESSION"
    assert row["action"] == "LOGOUT"
    assert "src_ip" not in row["properties"]
    assert "src_port" not in row["properties"]


def _remote_auth_timing_events(
    *,
    outcome: str = "success",
) -> tuple[OccurrenceBuilder, OccurrenceBuilder]:
    """Return one correlated target transport and Windows authentication event."""

    start = _base_time()
    auth_time = start + timedelta(milliseconds=350)
    source = _host_context()
    target = HostContext(
        hostname="FILE-SRV-01",
        ip="10.0.0.40",
        fqdn="FILE-SRV-01.corp.local",
        os="Windows Server 2022",
        os_category="windows",
        system_type="server",
        domain="corp.local",
        netbios_domain="CORP",
    )
    transaction_id = "network-connection-remote-auth"
    action_id = "windows-remote-auth-test"
    network = network_plan(
        src_ip=source.ip,
        src_port=53123,
        dst_ip=target.ip,
        dst_port=445,
        protocol="tcp",
        service="smb",
        zeek_uid="CremoteAuthTiming",
        conn_id="conn-remote-auth",
        duration=4.0,
        source_visible_start_time=start,
        source_visible_close_time=start + timedelta(seconds=4),
        orig_bytes=1200,
        resp_bytes=2400,
        orig_pkts=4,
        resp_pkts=5,
        orig_ip_bytes=1360,
        resp_ip_bytes=2600,
        conn_state="SF",
        history="ShADadFf",
        local_orig=True,
        local_resp=True,
    )
    network = replace(network, stable_id=transaction_id)
    transport = RemoteAuthenticationTransportPlan(
        role="target_service",
        transaction_id=transaction_id,
        tuple=NetworkTuple(
            src_ip=source.ip,
            src_port=53123,
            dst_ip=target.ip,
            dst_port=445,
            protocol="tcp",
        ),
        started_at=start,
        closed_at=start + timedelta(seconds=4),
        primary=True,
    )
    remote_auth = RemoteAuthenticationPlan(
        stable_id=action_id,
        source_hostname=source.hostname,
        target_hostname=target.hostname,
        logon_type=3,
        auth_protocol="NTLM",
        outcome=outcome,
        canonical_auth_time=auth_time,
        transports=(transport,),
        session_object_id="session-remote-auth" if outcome == "success" else "",
        logon_id="0x12345" if outcome == "success" else "",
    )
    flow_event = OccurrenceBuilder(
        timestamp=start,
        event_type="connection",
        src_host=source,
        dst_host=target,
        network=network,
        lifecycle=ActionLifecycleContext(
            group_id=transaction_id,
            canonical_start=start,
            phase="start",
            parent_group_id=action_id,
        ),
    )
    auth_event = OccurrenceBuilder(
        timestamp=auth_time,
        event_type="logon" if outcome == "success" else "failed_logon",
        src_host=source,
        dst_host=target,
        auth=AuthContext(
            username="alice",
            logon_id="0x12345" if outcome == "success" else "",
            logon_type=3,
            result=outcome,
            source_ip=source.ip,
            source_port=53123,
        ),
        remote_auth=remote_auth,
    )
    return flow_event, auth_event


def _clock_skewed_remote_auth_timing_events() -> tuple[OccurrenceBuilder, OccurrenceBuilder]:
    """Return the short anonymous-SMB transport that exposed target-clock inversion."""

    started_at = datetime(2024, 3, 18, 12, 8, 46, 448104, tzinfo=UTC)
    closed_at = datetime(2024, 3, 18, 12, 8, 47, 516768, tzinfo=UTC)
    auth_time = datetime(2024, 3, 18, 12, 8, 46, 620646, tzinfo=UTC)
    source = HostContext(
        hostname="LT-MRIVERA-02",
        ip="10.10.1.99",
        fqdn="LT-MRIVERA-02.meridianhcs.com",
        os="Windows 11",
        os_category="windows",
        system_type="laptop",
        domain="meridianhcs.com",
        netbios_domain="MERIDIANHCS",
    )
    target = HostContext(
        hostname="MAIL-FIN-01",
        ip="10.10.2.27",
        fqdn="MAIL-FIN-01.meridianhcs.com",
        os="Windows Server 2022",
        os_category="windows",
        system_type="server",
        domain="meridianhcs.com",
        netbios_domain="MERIDIANHCS",
    )
    transaction_id = "network-connection-anonymous-clock-window"
    action_id = "windows-remote-auth-anonymous-clock-window"
    network = replace(
        network_plan(
            src_ip=source.ip,
            src_port=48869,
            dst_ip=target.ip,
            dst_port=445,
            protocol="tcp",
            service="smb",
            zeek_uid="CanonymousClockWindow",
            conn_id="conn-anonymous-clock-window",
            duration=(closed_at - started_at).total_seconds(),
            source_visible_start_time=started_at,
            source_visible_close_time=closed_at,
            orig_bytes=1200,
            resp_bytes=2400,
            orig_pkts=4,
            resp_pkts=5,
            orig_ip_bytes=1360,
            resp_ip_bytes=2600,
            conn_state="SF",
            history="ShADadFf",
            local_orig=True,
            local_resp=True,
        ),
        stable_id=transaction_id,
    )
    transport = RemoteAuthenticationTransportPlan(
        role="target_service",
        transaction_id=transaction_id,
        tuple=NetworkTuple(
            src_ip=source.ip,
            src_port=48869,
            dst_ip=target.ip,
            dst_port=445,
            protocol="tcp",
        ),
        started_at=started_at,
        closed_at=closed_at,
        primary=True,
    )
    remote_auth = RemoteAuthenticationPlan(
        stable_id=action_id,
        source_hostname=source.hostname,
        target_hostname=target.hostname,
        logon_type=3,
        auth_protocol="NTLM",
        outcome="success",
        canonical_auth_time=auth_time,
        transports=(transport,),
        session_object_id="session-anonymous-clock-window",
        logon_id="0x3e7",
    )
    flow_event = OccurrenceBuilder(
        timestamp=started_at,
        event_type="connection",
        src_host=source,
        dst_host=target,
        network=network,
        lifecycle=ActionLifecycleContext(
            group_id=transaction_id,
            canonical_start=started_at,
            phase="start",
            parent_group_id=action_id,
        ),
    )
    auth_event = OccurrenceBuilder(
        timestamp=auth_time,
        event_type="logon",
        src_host=source,
        dst_host=target,
        auth=AuthContext(
            username="ANONYMOUS LOGON",
            user_sid="S-1-5-7",
            logon_id="0x3e7",
            logon_type=3,
            auth_package="NTLM",
            source_ip=source.ip,
            source_port=48869,
        ),
        remote_auth=remote_auth,
    )
    return flow_event, auth_event


def _source_timing_planner(clock_profile_name: str) -> SourceTimingPlanner:
    """Return the iteration scenario's deterministic source-timing owner."""

    return SourceTimingPlanner(
        clock_profile_name=clock_profile_name,
        timing_runtime=TimingRuntime(
            reference_time=datetime(2024, 3, 18, 10, 0, tzinfo=UTC),
            namespace="shared-timing-v1",
            generation_seed=42,
        ),
    )


def _clock_skewed_source_timing_planner() -> SourceTimingPlanner:
    """Return the iteration scenario's deterministic endpoint-clock owner."""

    return _source_timing_planner("enterprise_standard")


def _remote_auth_wfp_event(
    flow_event: OccurrenceBuilder,
    login_event: OccurrenceBuilder,
) -> OccurrenceBuilder:
    """Build the target-local WFP projection for a remote-auth transport."""

    target = flow_event.dst_host
    network = flow_event.network
    remote_auth = login_event.remote_auth
    assert target is not None
    assert network is not None
    assert remote_auth is not None
    return OccurrenceBuilder(
        timestamp=network.started_at,
        event_type="wfp_connection",
        src_host=target,
        network=network_plan(
            src_ip=network.src_ip,
            src_port=network.src_port,
            dst_ip=network.dst_ip,
            dst_port=network.dst_port,
            protocol="tcp",
            initiating_pid=4,
        ),
        lifecycle=ActionLifecycleContext(
            group_id=network.stable_id,
            canonical_start=network.started_at,
            phase="dependent",
            parent_group_id=remote_auth.stable_id,
        ),
    )


def test_remote_auth_ecar_login_follows_admitted_exact_transport() -> None:
    """Dispatcher timing should place eCAR authentication after its exact FLOW."""

    planner = SourceTimingPlanner()
    flow_event, login_event = _remote_auth_timing_events()

    planner.plan_event(flow_event, "ecar")
    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(login_event, "ecar")

    target_flow_time = flow_event.source_timing.finalized_times[
        ecar_flow_render_key("inbound", "FILE-SRV-01")
    ]
    login_time = login_event.source_timing.finalized_times[ecar_session_render_key("login")]
    assert timedelta(milliseconds=8) <= login_time - target_flow_time <= timedelta(milliseconds=140)


def test_remote_auth_ecar_login_uses_target_local_transport_close() -> None:
    """Target clock skew must not compare an eCAR auth row to an unprojected close."""

    planner = _clock_skewed_source_timing_planner()
    flow_event, login_event = _clock_skewed_remote_auth_timing_events()

    planner.plan_event(flow_event, "ecar")
    assert flow_event.src_host is not None
    assert flow_event.dst_host is not None
    assert flow_event.network is not None
    assert flow_event.network.started_at == datetime(2024, 3, 18, 12, 8, 46, 448104, tzinfo=UTC)
    assert login_event.timestamp == datetime(2024, 3, 18, 12, 8, 46, 620646, tzinfo=UTC)
    outbound_flow_time = datetime(2024, 3, 18, 12, 8, 46, 905000, tzinfo=UTC)
    target_flow_time = datetime(2024, 3, 18, 12, 8, 47, 673398, tzinfo=UTC)
    flow_event.source_timing.finalized_times[
        ecar_flow_render_key("outbound", flow_event.src_host.hostname)
    ] = outbound_flow_time
    flow_event.source_timing.finalized_times[
        ecar_flow_render_key("inbound", flow_event.dst_host.hostname)
    ] = target_flow_time
    assert (
        flow_event.source_timing.finalized_times[
            ecar_flow_render_key("outbound", flow_event.src_host.hostname)
        ]
        == outbound_flow_time
    )
    assert (
        flow_event.source_timing.finalized_times[
            ecar_flow_render_key("inbound", flow_event.dst_host.hostname)
        ]
        == target_flow_time
    )
    canonical_close = flow_event.network.closed_at
    assert canonical_close == datetime(2024, 3, 18, 12, 8, 47, 516768, tzinfo=UTC)
    assert target_flow_time - canonical_close == timedelta(microseconds=156630)
    projected_close = canonical_close + planner.endpoint_clock_adjustment_for_host(
        hostname=flow_event.dst_host.hostname,
        os_category=flow_event.dst_host.os_category,
        timestamp=canonical_close,
    )
    assert canonical_close < target_flow_time < projected_close

    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(login_event, "ecar")

    login_time = login_event.source_timing.finalized_times[ecar_session_render_key("login")]
    assert login_event.timestamp == datetime(2024, 3, 18, 12, 8, 46, 620646, tzinfo=UTC)
    assert target_flow_time < login_time < projected_close


def test_remote_auth_ecar_projection_order_retains_same_target_window() -> None:
    """Source and target FLOW projection order must not change target authentication."""

    observed: list[datetime] = []
    for projection_order in (
        ("source_endpoint", "destination_endpoint"),
        ("destination_endpoint", "source_endpoint"),
    ):
        planner = _clock_skewed_source_timing_planner()
        flow_event, login_event = _clock_skewed_remote_auth_timing_events()
        for projection_role in projection_order:
            projection = replace(flow_event, source_timing=None)
            planner.plan_event(projection, "ecar", projection_role=projection_role)
            planner.record_admitted_source_event(projection, "ecar")
        planner.plan_event(login_event, "ecar")
        observed.append(login_event.source_timing.finalized_times[ecar_session_render_key("login")])

    assert observed[0] == observed[1]


def test_smb_ecar_projection_order_retains_latest_endpoint_flow_frontier() -> None:
    """SMB auth must follow the later endpoint FLOW regardless of admission order."""

    observed: list[datetime] = []
    source_flow_time = _base_time() + timedelta(milliseconds=700)
    target_flow_time = _base_time() + timedelta(milliseconds=200)
    for projection_order in (
        ("source_endpoint", "destination_endpoint"),
        ("destination_endpoint", "source_endpoint"),
    ):
        planner = SourceTimingPlanner()
        flow_event, login_event = _remote_auth_timing_events()
        assert login_event.auth is not None
        login_event = replace(
            login_event,
            auth=replace(login_event.auth, session_kind="smb"),
        )
        for projection_role in projection_order:
            projection = replace(flow_event, source_timing=None)
            planner.plan_event(projection, "ecar", projection_role=projection_role)
            assert projection.source_timing is not None
            if projection_role == "source_endpoint":
                assert projection.src_host is not None
                projection.source_timing.finalized_times[
                    ecar_flow_render_key("outbound", projection.src_host.hostname)
                ] = source_flow_time
            else:
                assert projection.dst_host is not None
                projection.source_timing.finalized_times[
                    ecar_flow_render_key("inbound", projection.dst_host.hostname)
                ] = target_flow_time
            planner.record_admitted_source_event(projection, "ecar")
        planner.plan_event(login_event, "ecar")
        assert login_event.source_timing is not None
        login_time = login_event.source_timing.finalized_times[ecar_session_render_key("login")]
        observed.append(login_time)
        assert (
            timedelta(milliseconds=8)
            <= login_time - source_flow_time
            <= timedelta(milliseconds=140)
        )

    assert observed[0] == observed[1]


def test_smb_ecar_source_only_projection_does_not_constrain_target_auth() -> None:
    """A source-only SMB FLOW cannot define a target-local authentication window."""

    planner = SourceTimingPlanner()
    reference = SourceTimingPlanner()
    flow_event, login_event = _remote_auth_timing_events()
    assert login_event.auth is not None
    login_event = replace(
        login_event,
        auth=replace(login_event.auth, session_kind="smb"),
    )
    reference_login = replace(login_event, source_timing=None)

    planner.plan_event(flow_event, "ecar", projection_role="source_endpoint")
    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(login_event, "ecar")
    reference.plan_event(reference_login, "ecar")

    assert login_event.source_timing == reference_login.source_timing


def test_remote_auth_ecar_source_only_projection_does_not_create_target_anchor() -> None:
    """A source-only connection without a modeled target cannot anchor target auth."""

    planner = _clock_skewed_source_timing_planner()
    reference = _clock_skewed_source_timing_planner()
    flow_event, login_event = _clock_skewed_remote_auth_timing_events()
    flow_event.dst_host = None
    reference_login = replace(login_event, source_timing=None)

    planner.plan_event(flow_event, "ecar", projection_role="source_endpoint")
    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(login_event, "ecar")
    reference.plan_event(reference_login, "ecar")

    assert login_event.source_timing == reference_login.source_timing


@pytest.mark.parametrize("remaining_microseconds", [0, 1, 2])
def test_remote_auth_ecar_target_window_with_at_most_two_microseconds_fails_closed(
    remaining_microseconds: int,
) -> None:
    """The target-local close guard must still reject a truly impossible window."""

    planner = _clock_skewed_source_timing_planner()
    flow_event, login_event = _clock_skewed_remote_auth_timing_events()
    planner.plan_event(flow_event, "ecar")
    assert flow_event.dst_host is not None
    assert flow_event.network is not None
    canonical_close = flow_event.network.closed_at
    assert canonical_close is not None
    target_close = canonical_close + planner.endpoint_clock_adjustment_for_host(
        hostname=flow_event.dst_host.hostname,
        os_category=flow_event.dst_host.os_category,
        timestamp=canonical_close,
    )
    flow_event.source_timing.finalized_times[
        ecar_flow_render_key("inbound", flow_event.dst_host.hostname)
    ] = target_close - timedelta(microseconds=remaining_microseconds)
    planner.record_admitted_source_event(flow_event, "ecar")

    with pytest.raises(StateError, match="cannot fit after its admitted transport"):
        planner.plan_event(login_event, "ecar")


def test_remote_auth_ecar_three_microsecond_target_window_remains_admissible() -> None:
    """The first viable target-local window must remain narrowly admissible."""

    planner = _clock_skewed_source_timing_planner()
    flow_event, login_event = _clock_skewed_remote_auth_timing_events()
    planner.plan_event(flow_event, "ecar")
    assert flow_event.dst_host is not None
    assert flow_event.network is not None
    canonical_close = flow_event.network.closed_at
    assert canonical_close is not None
    target_close = canonical_close + planner.endpoint_clock_adjustment_for_host(
        hostname=flow_event.dst_host.hostname,
        os_category=flow_event.dst_host.os_category,
        timestamp=canonical_close,
    )
    target_anchor = target_close - timedelta(microseconds=3)
    flow_event.source_timing.finalized_times[
        ecar_flow_render_key("inbound", flow_event.dst_host.hostname)
    ] = target_anchor
    planner.record_admitted_source_event(flow_event, "ecar")

    planner.plan_event(login_event, "ecar")

    login_time = login_event.source_timing.finalized_times[ecar_session_render_key("login")]
    assert target_anchor < login_time < target_close


def test_remote_auth_target_window_rejection_is_preparation_neutral_and_retryable() -> None:
    """A rejected target window must cancel cleanly and allow the exact retry."""

    planner = _clock_skewed_source_timing_planner()
    before_digest = planner.state_digest()
    before_census = planner.census(estimate_bytes=True)
    before_audit = planner.timing_runtime.audit.snapshot()
    failed_flow, failed_login = _clock_skewed_remote_auth_timing_events()

    with planner.prepared_planning() as failed_preparation:
        failed_preparation.plan_event(failed_flow, "ecar")
        assert failed_flow.dst_host is not None
        failed_flow.source_timing.finalized_times[
            ecar_flow_render_key("inbound", failed_flow.dst_host.hostname)
        ] = datetime(2024, 3, 19, tzinfo=UTC)
        failed_preparation.record_admitted_source_event(failed_flow, "ecar")
        with pytest.raises(StateError, match="cannot fit after its admitted transport"):
            failed_preparation.plan_event(failed_login, "ecar")
    failed_preparation.cancel()

    assert planner.state_digest() == before_digest
    assert planner.census(estimate_bytes=True) == before_census
    assert planner.timing_runtime.audit.snapshot() == before_audit

    retry_flow, retry_login = _clock_skewed_remote_auth_timing_events()
    with planner.prepared_planning() as retry_preparation:
        retry_preparation.plan_event(retry_flow, "ecar")
        retry_preparation.record_admitted_source_event(retry_flow, "ecar")
        retry_preparation.plan_event(retry_login, "ecar")
    with retry_preparation.claimed_commit():
        retry_preparation.commit_no_fail()

    assert retry_preparation.committed
    assert retry_flow.dst_host is not None
    target_flow_time = retry_flow.source_timing.finalized_times[
        ecar_flow_render_key("inbound", retry_flow.dst_host.hostname)
    ]
    login_time = retry_login.source_timing.finalized_times[ecar_session_render_key("login")]
    assert target_flow_time < login_time


def test_remote_auth_windows_login_uses_target_local_transport_close() -> None:
    """Target WFP and Windows authentication must share one endpoint clock window."""

    planner = _clock_skewed_source_timing_planner()
    flow_event, login_event = _clock_skewed_remote_auth_timing_events()
    target = flow_event.dst_host
    assert target is not None
    assert flow_event.network is not None
    wfp_event = _remote_auth_wfp_event(flow_event, login_event)

    planner.plan_event(wfp_event, "windows_event_security")
    wfp_time = wfp_event.source_timing.finalized_times["windows.wfp_connection"]
    canonical_close = datetime(2024, 3, 18, 12, 8, 47, tzinfo=UTC)
    assert login_event.remote_auth is not None
    primary_transport = login_event.remote_auth.primary_transport
    assert primary_transport is not None
    login_event.remote_auth = replace(
        login_event.remote_auth,
        transports=(replace(primary_transport, closed_at=canonical_close),),
    )
    planner.record_admitted_source_event(wfp_event, "windows_event_security")
    planner.plan_event(login_event, "windows_event_security")

    projected_close = canonical_close + planner.endpoint_clock_adjustment_for_host(
        hostname=target.hostname,
        os_category=target.os_category,
        timestamp=canonical_close,
    )
    login_time = login_event.source_timing.finalized_times["windows.remote_authentication"]
    assert canonical_close < wfp_time < login_time < projected_close


def test_windows_wfp_late_candidate_uses_transport_interior_without_close_atom() -> None:
    """Cross-host 5156 ordering must retain each host's transport interior."""

    planner = _source_timing_planner("enterprise_standard")
    flow_event, login_event = _remote_auth_timing_events()
    assert flow_event.network is not None
    candidate = datetime(2024, 1, 16, 11, 30, 0, 428372, tzinfo=UTC)
    canonical_close = candidate + timedelta(microseconds=28_048)
    canonical_start = canonical_close - timedelta(milliseconds=180)
    wfp_event = _remote_auth_wfp_event(flow_event, login_event)
    wfp_event.timestamp = candidate
    wfp_event.network = network_plan(
        src_ip=flow_event.network.src_ip,
        src_port=flow_event.network.src_port,
        dst_ip=flow_event.network.dst_ip,
        dst_port=flow_event.network.dst_port,
        protocol="tcp",
        service="smb",
        duration=0.18,
        source_visible_start_time=canonical_start,
        source_visible_close_time=canonical_close,
        conn_state="SF",
    )
    source_wfp = replace(
        wfp_event,
        src_host=flow_event.src_host,
        source_timing=None,
    )
    planner.plan_event(source_wfp, "windows_event_security")
    source_wfp_time = source_wfp.source_timing.finalized_times["windows.wfp_connection"]
    planner.record_admitted_source_event(source_wfp, "windows_event_security")

    planner.plan_event(wfp_event, "windows_event_security")

    host = wfp_event.src_host
    assert host is not None
    projected_close = canonical_close + planner.endpoint_clock_adjustment_for_host(
        hostname=host.hostname,
        os_category=host.os_category,
        timestamp=canonical_close,
    )
    wfp_time = wfp_event.source_timing.finalized_times["windows.wfp_connection"]
    assert source_wfp_time > projected_close
    assert candidate < wfp_time < projected_close


def test_windows_wfp_admits_submillisecond_transport_interval() -> None:
    """A packet-sized DNS interval must not inherit the 1 ms lifecycle epsilon."""

    planner = _source_timing_planner("complete")
    flow_event, login_event = _remote_auth_timing_events()
    candidate = datetime(2024, 3, 18, 12, 4, 22, 616309, tzinfo=UTC)
    canonical_close = candidate + timedelta(microseconds=463)
    wfp_event = _remote_auth_wfp_event(flow_event, login_event)
    wfp_event.timestamp = candidate
    wfp_event.network = network_plan(
        src_ip="10.0.0.10",
        src_port=53000,
        dst_ip="10.0.0.53",
        dst_port=53,
        protocol="udp",
        service="dns",
        duration=0.000463,
        source_visible_start_time=candidate,
        source_visible_close_time=canonical_close,
        conn_state="SF",
    )

    planner.plan_event(wfp_event, "windows_event_security")

    wfp_time = wfp_event.source_timing.finalized_times["windows.wfp_connection"]
    assert candidate <= wfp_time < canonical_close


def test_windows_wfp_source_clock_adjustment_is_applied_once() -> None:
    """The WFP source floor must translate clocks without adding skew twice."""

    enterprise = _clock_skewed_source_timing_planner()
    complete = _source_timing_planner("complete")
    flow_event, login_event = _clock_skewed_remote_auth_timing_events()
    enterprise_event = _remote_auth_wfp_event(flow_event, login_event)
    complete_event = replace(enterprise_event, source_timing=None)

    enterprise.plan_event(enterprise_event, "windows_event_security")
    complete.plan_event(complete_event, "windows_event_security")

    enterprise_time = enterprise_event.source_timing.finalized_times["windows.wfp_connection"]
    complete_time = complete_event.source_timing.finalized_times["windows.wfp_connection"]
    target = enterprise_event.src_host
    assert target is not None
    adjustment = enterprise.endpoint_clock_adjustment_for_host(
        hostname=target.hostname,
        os_category=target.os_category,
        timestamp=enterprise_event.timestamp,
    )
    assert enterprise_time - complete_time == adjustment


def test_windows_wfp_zero_clock_retains_previous_canonical_floor() -> None:
    """A zero-offset profile must preserve the prior WFP timestamp exactly."""

    planned = _source_timing_planner("complete")
    flow_event, login_event = _clock_skewed_remote_auth_timing_events()
    planned_event = _remote_auth_wfp_event(flow_event, login_event)
    host = planned_event.src_host
    assert host is not None
    assert planned.endpoint_clock_adjustment_for_host(
        hostname=host.hostname,
        os_category=host.os_category,
        timestamp=planned_event.timestamp,
    ) == timedelta(0)

    planned.plan_event(planned_event, "windows_event_security")

    assert planned_event.source_timing.finalized_times["windows.wfp_connection"] == datetime(
        2024,
        3,
        18,
        12,
        8,
        46,
        465139,
        tzinfo=UTC,
    )


def test_remote_auth_ecar_login_does_not_follow_other_host_flow_clock() -> None:
    """Target authentication must not consume the source host's FLOW clock."""

    planner = SourceTimingPlanner()
    flow_event, login_event = _remote_auth_timing_events()

    planner.plan_event(flow_event, "ecar")
    assert flow_event.source_timing is not None
    assert flow_event.src_host is not None
    source_flow_key = ecar_flow_render_key("outbound", flow_event.src_host.hostname)
    source_flow_time = flow_event.timestamp + timedelta(milliseconds=900)
    flow_event.source_timing.finalized_times[source_flow_key] = source_flow_time
    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(login_event, "ecar")

    target_flow_time = flow_event.source_timing.finalized_times[
        ecar_flow_render_key("inbound", "FILE-SRV-01")
    ]
    login_time = login_event.source_timing.finalized_times[ecar_session_render_key("login")]
    assert timedelta(milliseconds=8) <= login_time - target_flow_time <= timedelta(milliseconds=140)
    assert login_time < source_flow_time


def test_ecar_session_process_create_follows_admitted_session_login() -> None:
    """A process carrying a session LUID must not render before its eCAR login."""

    planner = SourceTimingPlanner()
    start = _base_time()
    host = _host_context()
    session_group = "rdp-session-group"
    login_event = OccurrenceBuilder(
        timestamp=start,
        event_type="logon",
        dst_host=host,
        auth=AuthContext(username=r"CORP\alice", logon_id="0x12345", logon_type=10),
        lifecycle=ActionLifecycleContext(
            group_id=session_group,
            canonical_start=start,
            phase="start",
        ),
    )
    process_start = start + timedelta(milliseconds=100)
    identity = replace(
        _process_identity(
            hostname=host.hostname,
            pid=4242,
            parent_pid=888,
            started_at=process_start,
            image=r"C:\Windows\System32\userinit.exe",
        ),
        parent_lifecycle_group_id=session_group,
    )
    process_event = OccurrenceBuilder(
        timestamp=process_start,
        event_type="process_create",
        src_host=host,
        auth=AuthContext(username=r"CORP\alice", logon_id="0x12345", logon_type=10),
        process=_context_from_identity(identity),
        identity_plan=EventIdentityPlan(subject=identity),
        lifecycle=ActionLifecycleContext(
            group_id=identity.lifecycle_group_id,
            canonical_start=process_start,
            phase="start",
            parent_group_id=session_group,
        ),
    )

    planner.plan_event(login_event, "ecar")
    planner.plan_event(process_event, "ecar")

    login_time = login_event.source_timing.finalized_times[ecar_session_render_key("login")]
    process_time = planner.source_time(
        process_event,
        "source.ecar_process_create",
        seed_parts=(identity.hostname, identity.pid, identity.started_at),
    )
    assert process_time > login_time


@pytest.mark.parametrize(
    "event_type", ["workstation_locked", "workstation_unlocked", "account_changed"]
)
def test_independent_session_observation_does_not_follow_unrelated_later_dependent(
    event_type: str,
) -> None:
    planner = SourceTimingPlanner()
    start = _base_time()
    host = _host_context()
    session = SessionIdentity(
        hostname=host.hostname,
        object_id="durable-session-object",
        logon_id="0x12345",
        session_id=2,
        principal="alice",
        session_kind="interactive",
        started_at=start,
        lifecycle_group_id="durable-session-group",
    )
    event_time = start + timedelta(minutes=5)
    later_dependent = start + timedelta(minutes=25)
    event = OccurrenceBuilder(
        timestamp=event_time,
        event_type=event_type,
        dst_host=host,
        auth=AuthContext(username="alice", logon_id=session.logon_id, session_id=2),
        identity_plan=EventIdentityPlan(session=session),
        lifecycle=ActionLifecycleContext(
            group_id=session.lifecycle_group_id,
            canonical_start=start,
            phase="dependent",
        ),
    )
    key = ("windows_security", session.lifecycle_group_id)
    planner._latest_session_start_times[key] = start
    planner._latest_session_dependent_times[key] = later_dependent

    planner.plan_event(event, "windows_event_security")

    assert event.source_timing is not None
    rendered = event.source_timing.finalized_times[
        endpoint_event_render_key("windows_security", host.hostname, "base")
    ]
    assert abs((rendered - event_time).total_seconds()) < 1
    assert planner._latest_session_dependent_times[key] == later_dependent


def test_process_create_does_not_follow_later_session_dependent() -> None:
    """A retained session frontier cannot move a prerequisite process start later."""

    planner = SourceTimingPlanner()
    start = _base_time()
    host = _host_context()
    session_group = "existing-session-group"
    identity = replace(
        _process_identity(
            hostname=host.hostname,
            pid=4343,
            parent_pid=888,
            started_at=start + timedelta(minutes=5),
            image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ),
        parent_lifecycle_group_id=session_group,
    )
    event = OccurrenceBuilder(
        timestamp=identity.started_at,
        event_type="process_create",
        src_host=host,
        auth=AuthContext(username=r"CORP\alice", logon_id="0x12345", logon_type=2),
        process=_context_from_identity(identity),
        identity_plan=EventIdentityPlan(subject=identity),
        lifecycle=ActionLifecycleContext(
            group_id=identity.lifecycle_group_id,
            canonical_start=identity.started_at,
            phase="start",
            parent_group_id=session_group,
        ),
    )
    planner._latest_session_start_times[("ecar", session_group)] = start
    later_dependent = start + timedelta(hours=2)
    planner._latest_session_dependent_times[("ecar", session_group)] = later_dependent

    planner.plan_event(event, "ecar")

    assert event.source_timing is not None
    rendered = event.source_timing.finalized_times[
        endpoint_event_render_key("ecar", host.hostname, "process_create")
    ]
    assert start < rendered < later_dependent


def test_process_terminate_does_not_follow_unrelated_later_session_dependent() -> None:
    """A session frontier cannot stretch a completed one-shot process lifetime."""

    planner = SourceTimingPlanner()
    start = _base_time()
    host = _linux_host_context()
    session_group = "existing-session-group"
    process_start = start + timedelta(minutes=5)
    process_end = process_start + timedelta(seconds=12)
    identity = replace(
        _process_identity(
            hostname=host.hostname,
            pid=4343,
            parent_pid=888,
            started_at=process_start,
            image="/usr/bin/smbclient",
        ),
        parent_lifecycle_group_id=session_group,
    )
    event = OccurrenceBuilder(
        timestamp=process_end,
        event_type="process_terminate",
        src_host=host,
        auth=AuthContext(username="alice", logon_id="0x12345", logon_type=2),
        process=_context_from_identity(identity),
        identity_plan=EventIdentityPlan(subject=identity),
        lifecycle=ActionLifecycleContext(
            group_id=identity.lifecycle_group_id,
            canonical_start=process_start,
            phase="end",
            parent_group_id=session_group,
        ),
    )
    planner._latest_session_start_times[("ecar", session_group)] = start
    later_dependent = start + timedelta(hours=2)
    planner._latest_session_dependent_times[("ecar", session_group)] = later_dependent

    planner.plan_event(event, "ecar")

    assert event.source_timing is not None
    rendered = event.source_timing.finalized_times[
        endpoint_event_render_key("ecar", host.hostname, "process_terminate")
    ]
    assert process_end <= rendered < later_dependent


def test_ssh_ecar_login_follows_admitted_exact_transport() -> None:
    """SSH remains ordered by its admitted target FLOW after source jitter."""

    planner = SourceTimingPlanner()
    start = _base_time()
    target = _linux_host_context()
    network = network_plan(
        src_ip="10.0.0.20",
        src_port=53124,
        dst_ip=target.ip,
        dst_port=22,
        protocol="tcp",
        service="ssh",
        zeek_uid="CsshSourceTiming",
        duration=30.0,
        conn_state="SF",
        history="ShADadFf",
    )
    flow_event = OccurrenceBuilder(
        timestamp=start,
        event_type="connection",
        dst_host=target,
        network=network,
    )
    login_event = OccurrenceBuilder(
        timestamp=start + timedelta(milliseconds=100),
        event_type="ssh_session",
        dst_host=target,
        auth=AuthContext(
            username="alice",
            source_ip=network.src_ip,
            source_port=network.src_port,
            logon_id="0x12345",
            logon_type=10,
        ),
    )

    planner.plan_event(flow_event, "ecar")
    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(login_event, "ecar")

    flow_time = flow_event.source_timing.finalized_times[
        ecar_flow_render_key("inbound", target.hostname)
    ]
    login_time = login_event.source_timing.finalized_times[ecar_session_render_key("login")]
    assert login_time > flow_time


def test_remote_auth_failed_ecar_login_follows_transport_without_session() -> None:
    """Failed authentication should order after FLOW without durable session identity."""

    planner = SourceTimingPlanner()
    flow_event, failed_event = _remote_auth_timing_events(outcome="failure")

    planner.plan_event(flow_event, "ecar")
    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(failed_event, "ecar")

    flow_time = flow_event.source_timing.finalized_times[
        ecar_flow_render_key("inbound", "FILE-SRV-01")
    ]
    failure_time = failed_event.source_timing.finalized_times[
        ecar_session_render_key("failed_login")
    ]
    assert timedelta(milliseconds=8) <= failure_time - flow_time <= timedelta(milliseconds=140)
    assert failed_event.remote_auth.session_object_id == ""
    assert failed_event.remote_auth.logon_id == ""


def test_failed_linux_ssh_ecar_auth_follows_exact_admitted_flow() -> None:
    """Failed SSH auth uses its exact tuple's inbound FLOW as the timing floor."""

    planner = SourceTimingPlanner()
    start = _base_time()
    source = _host_context()
    target = replace(
        _host_context(),
        hostname="APP-LINUX-01",
        ip="10.0.0.40",
        fqdn="APP-LINUX-01.corp.local",
        os="Ubuntu Linux",
        os_category="linux",
        system_type="server",
    )
    network = network_plan(
        src_ip=source.ip,
        src_port=53123,
        dst_ip=target.ip,
        dst_port=22,
        protocol="tcp",
        service="ssh",
        zeek_uid="CfailedSshAuthTiming",
        duration=3.0,
        source_visible_start_time=start,
        source_visible_close_time=start + timedelta(seconds=3),
        orig_bytes=700,
        resp_bytes=500,
        conn_state="SF",
    )
    flow_event = OccurrenceBuilder(
        timestamp=start,
        event_type="connection",
        src_host=source,
        dst_host=target,
        network=network,
    )
    failed_event = OccurrenceBuilder(
        timestamp=start + timedelta(milliseconds=350),
        event_type="failed_logon",
        dst_host=target,
        auth=AuthContext(
            username="svc_mgmt",
            logon_type=10,
            result="failure",
            source_ip=source.ip,
            source_port=53123,
            auth_protocol="ssh",
            session_kind="ssh",
        ),
    )

    planner.plan_event(flow_event, "ecar")
    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(failed_event, "ecar")

    flow_time = flow_event.source_timing.finalized_times[
        ecar_flow_render_key("inbound", target.hostname)
    ]
    failure_time = failed_event.source_timing.finalized_times[
        ecar_session_render_key("failed_login")
    ]
    assert timedelta(milliseconds=8) <= failure_time - flow_time <= timedelta(milliseconds=140)


def test_remote_auth_timing_does_not_correlate_wrong_transaction() -> None:
    """A different transaction in the same action cannot anchor authentication."""

    planner = SourceTimingPlanner()
    flow_event, login_event = _remote_auth_timing_events()
    flow_event.network = replace(
        flow_event.network,
        stable_id="network-connection-unrelated",
    )
    flow_event.lifecycle = replace(
        flow_event.lifecycle,
        group_id="network-connection-unrelated",
    )

    planner.plan_event(flow_event, "ecar")
    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(login_event, "ecar")

    reference = replace(login_event, source_timing=None)
    SourceTimingPlanner().plan_event(reference, "ecar")
    assert (
        login_event.source_timing.finalized_times[ecar_session_render_key("login")]
        == reference.source_timing.finalized_times[ecar_session_render_key("login")]
    )


def test_remote_auth_timing_does_not_correlate_wrong_exact_tuple() -> None:
    """A reused transaction label with a different tuple cannot anchor authentication."""

    planner = SourceTimingPlanner()
    flow_event, login_event = _remote_auth_timing_events()
    flow_event.network = replace(flow_event.network, src_port=flow_event.network.src_port + 1)

    planner.plan_event(flow_event, "ecar")
    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(login_event, "ecar")

    reference = replace(login_event, source_timing=None)
    SourceTimingPlanner().plan_event(reference, "ecar")
    assert (
        login_event.source_timing.finalized_times[ecar_session_render_key("login")]
        == reference.source_timing.finalized_times[ecar_session_render_key("login")]
    )


def test_remote_auth_windows_logon_follows_admitted_target_wfp() -> None:
    """Visible target 5156 should precede the correlated Windows authentication row."""

    planner = SourceTimingPlanner()
    flow_event, login_event = _remote_auth_timing_events()
    target = flow_event.dst_host
    assert target is not None
    transaction_id = flow_event.network.stable_id
    wfp_event = OccurrenceBuilder(
        timestamp=flow_event.timestamp,
        event_type="wfp_connection",
        src_host=target,
        network=network_plan(
            src_ip=flow_event.network.src_ip,
            src_port=flow_event.network.src_port,
            dst_ip=flow_event.network.dst_ip,
            dst_port=flow_event.network.dst_port,
            protocol="tcp",
            initiating_pid=4,
        ),
        lifecycle=ActionLifecycleContext(
            group_id=transaction_id,
            canonical_start=flow_event.timestamp,
            phase="dependent",
            parent_group_id=login_event.remote_auth.stable_id,
        ),
    )

    planned_wfp = planner.plan_event(wfp_event, "windows_event_security")
    planner.record_admitted_source_event(planned_wfp, "windows_event_security")
    planned_login = planner.plan_event(login_event, "windows_event_security")

    wfp_time = wfp_event.source_timing.finalized_times["windows.wfp_connection"]
    login_time = planned_login.source_timing.finalized_times["windows.remote_authentication"]
    assert timedelta(milliseconds=8) <= login_time - wfp_time <= timedelta(milliseconds=140)
    assert planned_login.source_timing.canonical_timestamp == login_event.timestamp


def test_remote_auth_timing_reuses_transaction_without_parent_action_metadata() -> None:
    """An already-emitted transport remains exact-correlatable by transaction and tuple."""

    planner = SourceTimingPlanner()
    flow_event, login_event = _remote_auth_timing_events()
    flow_event.lifecycle = replace(flow_event.lifecycle, parent_group_id=None)
    target = flow_event.dst_host
    assert target is not None
    transaction_id = flow_event.network.stable_id
    wfp_event = OccurrenceBuilder(
        timestamp=flow_event.timestamp,
        event_type="wfp_connection",
        src_host=target,
        network=network_plan(
            src_ip=flow_event.network.src_ip,
            src_port=flow_event.network.src_port,
            dst_ip=flow_event.network.dst_ip,
            dst_port=flow_event.network.dst_port,
            protocol="tcp",
            initiating_pid=4,
        ),
        lifecycle=ActionLifecycleContext(
            group_id=transaction_id,
            canonical_start=flow_event.timestamp,
            phase="dependent",
        ),
    )

    planner.plan_event(flow_event, "ecar")
    planner.record_admitted_source_event(flow_event, "ecar")
    planner.plan_event(login_event, "ecar")
    ecar_flow_time = flow_event.source_timing.finalized_times[
        ecar_flow_render_key("inbound", target.hostname)
    ]
    ecar_login_time = login_event.source_timing.finalized_times[ecar_session_render_key("login")]
    assert (
        timedelta(milliseconds=8) <= ecar_login_time - ecar_flow_time <= timedelta(milliseconds=140)
    )

    planner.plan_event(wfp_event, "windows_event_security")
    planner.record_admitted_source_event(wfp_event, "windows_event_security")
    planned_login = planner.plan_event(login_event, "windows_event_security")
    wfp_time = wfp_event.source_timing.finalized_times["windows.wfp_connection"]
    windows_login_time = planned_login.source_timing.finalized_times[
        "windows.remote_authentication"
    ]
    assert timedelta(milliseconds=8) <= windows_login_time - wfp_time <= timedelta(milliseconds=140)


def test_sysmon_process_access_timestamp_follows_process_create(tmp_path: Path) -> None:
    """Sysmon Event 10 should render after the source process Event 1."""
    output_path = tmp_path / "sysmon.xml"
    emitter = SysmonEventEmitter(load_format("windows_event_sysmon"), output_path, threaded=False)
    base = _base_time()
    host = _host_context()
    proc = _unresolved_process_context(base)
    auth = AuthContext(username="alice", logon_id=proc.logon_id)
    process_event = OccurrenceBuilder(
        timestamp=base,
        event_type="process_create",
        src_host=host,
        process=proc,
        auth=auth,
        identity_plan=_sysmon_process_create_identity_plan(host, proc),
    )
    access_event = OccurrenceBuilder(
        timestamp=base,
        event_type="process_access",
        src_host=host,
        process=proc,
        auth=auth,
        process_access=ProcessAccessContext(
            source_pid=proc.pid,
            source_image=proc.image,
            target_pid=640,
            target_image=r"C:\Windows\System32\lsass.exe",
            granted_access="0x1010",
            source_thread_id=9912,
        ),
    )

    SourceTimingPlanner().plan_event(process_event, "windows_event_sysmon")
    emitter.emit(process_event)
    emitter.emit(access_event)
    emitter.close()

    root = ET.fromstring(output_path.read_text())
    ns = {"evt": "http://schemas.microsoft.com/win/2004/08/events/event"}
    times: dict[int, tuple[str, str]] = {}
    for event_node in root.findall("evt:Event", ns):
        event_id = int(event_node.findtext("evt:System/evt:EventID", namespaces=ns) or "0")
        system_time = event_node.find("evt:System/evt:TimeCreated", ns).attrib["SystemTime"]
        utc_time = ""
        for data in event_node.findall("evt:EventData/evt:Data", ns):
            if data.attrib.get("Name") == "UtcTime":
                utc_time = data.text or ""
                break
        times[event_id] = (system_time, utc_time)

    process_time, process_utc = times[1]
    access_time, access_utc = times[10]
    assert access_time > process_time
    assert access_utc > process_utc


def test_zeek_dns_timestamp_stays_inside_rendered_conn_lifetime(tmp_path: Path) -> None:
    """Zeek analyzer rows should be bounded by the rendered parent conn row."""
    event = OccurrenceBuilder(
        timestamp=_base_time(),
        event_type="connection",
        network=_network_context(duration=0.05),
        dns=DnsContext(
            query="updates.example.com",
            query_type="A",
            response_ip="10.0.0.53",
            answers=["10.0.0.53"],
            TTLs=[60.0],
            rtt=0.02,
        ),
    )
    conn_path = tmp_path / "conn.json"
    dns_path = tmp_path / "dns.json"
    conn_emitter = ZeekEmitter(load_format("zeek_conn"), conn_path, threaded=False)
    dns_emitter = ZeekDnsEmitter(load_format("zeek_dns"), dns_path, threaded=False)

    conn_emitter.emit(event)
    dns_emitter.emit(event)
    conn_emitter.close()
    dns_emitter.close()

    conn_row = json.loads(conn_path.read_text().splitlines()[0])
    dns_row = json.loads(dns_path.read_text().splitlines()[0])

    assert dns_row["ts"] == pytest.approx(conn_row["ts"])
    assert dns_row["ts"] + dns_row["rtt"] == pytest.approx(conn_row["ts"] + conn_row["duration"])


def test_zeek_dns_rtt_fits_exact_rendered_conn_lifetime(tmp_path: Path) -> None:
    """DNS query time should leave room for rtt even when duration equals rtt."""
    event = OccurrenceBuilder(
        timestamp=_base_time(),
        event_type="connection",
        network=_network_context(duration=0.02),
        dns=DnsContext(
            query="updates.example.com",
            query_type="A",
            response_ip="10.0.0.53",
            answers=["10.0.0.53"],
            TTLs=[60.0],
            rtt=0.02,
        ),
    )
    conn_path = tmp_path / "conn.json"
    dns_path = tmp_path / "dns.json"
    conn_emitter = ZeekEmitter(load_format("zeek_conn"), conn_path, threaded=False)
    dns_emitter = ZeekDnsEmitter(load_format("zeek_dns"), dns_path, threaded=False)

    conn_emitter.emit(event)
    dns_emitter.emit(event)
    conn_emitter.close()
    dns_emitter.close()

    conn_row = json.loads(conn_path.read_text().splitlines()[0])
    dns_row = json.loads(dns_path.read_text().splitlines()[0])

    assert dns_row["ts"] == pytest.approx(conn_row["ts"])
    assert dns_row["ts"] + dns_row["rtt"] == pytest.approx(conn_row["ts"] + conn_row["duration"])


def test_migrated_emitters_do_not_use_local_timing_helpers() -> None:
    """Guard the first migrated timing surfaces against local jitter regressions."""
    repo_root = Path(__file__).parents[2]
    migrated_files = [
        repo_root / "src/evidenceforge/generation/emitters/ecar.py",
        repo_root / "src/evidenceforge/generation/emitters/zeek_dns.py",
        repo_root / "src/evidenceforge/generation/emitters/zeek_http.py",
        repo_root / "src/evidenceforge/generation/emitters/zeek_ssl.py",
        repo_root / "src/evidenceforge/generation/emitters/zeek_x509.py",
        repo_root / "src/evidenceforge/generation/emitters/zeek_files.py",
    ]
    forbidden = (
        "sample_timing_delta",
        "sample_packet_timing_delta",
        "ssl_analyzer_delay",
        "certificate_analyzer_delay_ms",
        "zeek-file-delay",
        "def _source_offset",
    )

    for path in migrated_files:
        text = path.read_text(encoding="utf-8")
        assert not any(marker in text for marker in forbidden), path


@pytest.mark.parametrize(
    "event_type",
    [
        "process_exec",
        "process_audit_bind",
        "process_privilege_drop",
        "process_service_drop",
        "process_job_control",
    ],
)
@pytest.mark.parametrize("canonical_gap_ms", [8, 55, 140])
def test_ecar_process_state_changes_preserve_canonical_elapsed_time(
    event_type: str, canonical_gap_ms: int
) -> None:
    planner = SourceTimingPlanner()
    host = HostContext(
        hostname="MAC-TIMING",
        ip="10.0.0.30",
        os="macOS 27",
        os_category="macos",
        system_type="workstation",
    )
    canonical_start = _base_time()
    before = _process_identity(
        hostname=host.hostname,
        pid=42171,
        parent_pid=42155,
        started_at=canonical_start,
        image="/bin/zsh",
    )
    changed_at = canonical_start + timedelta(milliseconds=canonical_gap_ms)
    after = (
        replace(
            before,
            execution_ordinal=1,
            executed_at=changed_at,
            lifetime_image=before.image,
            image="/usr/bin/id",
        )
        if event_type == "process_exec"
        else before
    )
    creation = OccurrenceBuilder(
        timestamp=canonical_start,
        event_type="process_fork",
        src_host=host,
        process=_context_from_identity(before),
        identity_plan=EventIdentityPlan(subject=before),
    )
    transition = OccurrenceBuilder(
        timestamp=changed_at,
        event_type=event_type,
        src_host=host,
        process=_context_from_identity(after),
        identity_plan=EventIdentityPlan(subject=after, actor=before),
    )

    planner.plan_event(creation, "ecar")
    planner.plan_event(transition, "ecar")
    observed_start = creation.source_timing.finalized_times[
        endpoint_event_render_key("ecar", host.hostname, "process_create")
    ]
    observed_change = transition.source_timing.finalized_times[
        endpoint_event_render_key("ecar", host.hostname, "base")
    ]

    # One coherent collector queue preserves short native intervals. Its smooth
    # source component and bounded event residual may change elapsed time by a
    # few milliseconds, rather than forcing every exec to the ordering floor.
    assert abs((observed_change - observed_start).total_seconds() * 1000 - canonical_gap_ms) < 4
    assert observed_change > observed_start
    assert creation.source_timing.canonical_timestamp == canonical_start
    assert transition.source_timing.canonical_timestamp == changed_at


def test_ecar_file_events_retain_their_independent_source_profile() -> None:
    event = OccurrenceBuilder(timestamp=_base_time(), event_type="file_read")
    assert SourceTimingPlanner._endpoint_event_source_key(event, "ecar", "base") == (
        "source.ecar_dependent_after_process_create"
    )
