# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""The reviewed receiver stages use real canonical processes and native metadata owners."""

import base64
import json
from datetime import timedelta
from pathlib import Path

import pytest

from evidenceforge.events.contexts import HostContext
from evidenceforge.generation.actions.macos_ssh_native_startup import MacosNativeSshReceiverStartup
from evidenceforge.generation.actions.macos_ssh_receiver import (
    MacosSshReceiverStartupRequest,
    resolve_macos_ssh_receiver_environment,
)
from evidenceforge.generation.engine import GenerationEngine
from tests.unit.test_macos_installed_provisioning import _scenario


def test_native_receiver_stages_publish_six_execs_and_only_real_fork_only_children(
    tmp_path: Path,
    *,
    auth_method: str = "password",
    public_key_type: str = "",
    public_key_hash: str = "",
    public_key_enabled: bool = True,
    formats: tuple[str, ...] = ("ecar", "macos_endpoint_security", "macos_unified_log"),
) -> None:
    scenario = _scenario()
    scenario.environment.systems[0].services = ["ssh"]
    scenario.macos_process_coverage = "partial"
    scenario.output.logs = [{"format": name} for name in formats]
    engine = GenerationEngine(scenario, tmp_path, generation_seed=368)
    try:
        engine._initialize()
        state, generator = engine.state_manager, engine.activity_generator
        provider = generator.macos_execution_metadata
        base = engine.start_time + timedelta(seconds=10)
        authenticated, ready = base + timedelta(seconds=1), base + timedelta(seconds=2)
        environment = resolve_macos_ssh_receiver_environment(
            hostname="MAC-01",
            username="alex",
            started_at=base,
            state=state,
            identities=generator.identity_directory,
            deployment=engine.dispatcher.deployment_registry,
        )
        builder = state.begin_materialization_batch()
        session = builder.plan_session(
            username="alex",
            system="MAC-01",
            logon_type=10,
            source_ip="192.0.2.80",
            source_port=51000,
            session_kind="ssh",
            auth_protocol="ssh",
            effective_uid=environment.account.uid,
            effective_gid=environment.account.gid,
            start_time=base,
            source_ready_time=ready,
            network_close_time=base + timedelta(minutes=2),
            closure_owned_by_bundle=True,
        )
        session = builder.enrich_macos_audit_session(
            session, audit_uid=environment.account.uid, authenticated_at=authenticated
        )
        session = builder.enrich_macos_ssh_command_streams(
            session, first_pipe_id=provider.profile.first_pipe_id
        )
        fork = builder.plan_macos_ssh_receiver_fork(
            environment.parent,
            session=session,
            forked_at=base,
            execution_directory=provider.directory("MAC-01", "/", base),
            lifecycle_group_id="invented-ssh-native-startup",
        )
        builder.bind_session_processes(session, transport_plan=fork, process_tree_root_plan=fork)
        with state.prepared_materialization_batch(builder.seal()) as claim:
            claim.commit_no_fail()
        generator._lifecycle_authority.ensure_session("MAC-01", session.identity.logon_id)
        generator._lifecycle_authority.ensure_process("MAC-01", fork.identity.pid)
        times = tuple(base + timedelta(milliseconds=10 * (index + 1)) for index in range(13))
        times += (authenticated,)
        times += tuple(
            authenticated + timedelta(milliseconds=10 * (index + 1)) for index in range(5)
        )
        request = MacosSshReceiverStartupRequest(
            receiver=fork.identity,
            service_account=environment.service_account,
            wrapper=environment.wrapper,
            daemon=environment.daemon,
            session_worker=environment.session_worker,
            authentication_worker=environment.authentication_worker,
            shell=environment.shell,
            phase_times=times,
            launcher=engine.dispatcher.deployment_registry.application_descriptor(
                "macos-xpcproxy", "macos"
            ),
            service_label="com.openssh.sshd.00000000-0000-4000-8000-000000000001",
            auth_method=auth_method,
            public_key_type=public_key_type,
            public_key_hash=public_key_hash,
        )
        startup = MacosNativeSshReceiverStartup(
            request,
            state=state,
            dispatcher=engine.dispatcher,
            metadata=provider,
            host=HostContext(
                hostname="MAC-01",
                ip="192.0.2.81",
                os="macOS 27",
                os_category="macos",
                system_type="workstation",
            ),
        )
        while startup.result is None:
            startup.advance()
        result = startup.result
        assert result.privileged_receiver.execution_ordinal == 4
        assert result.privileged_receiver.initial_image == "/sbin/launchd"
        assert result.authenticated_child.parent_pid == result.privileged_receiver.pid
        assert result.shell.parent_pid == result.authenticated_child.pid
        assert result.shell.credentials == result.authenticated_child.credentials
        assert result.shell.job_control.session.sid == result.shell.pid
        streams = state.get_session(session.identity.logon_id).ssh_command_streams
        table = state.process_descriptors_at(result.shell, event_time=times[-1])
        assert table.bindings == streams.bindings
        census = dict(state.macos_process_census_snapshot())["MAC-01"]
        assert census.forks.count == 6 and census.execs.count == 6 and census.aggregate_births == 0
    finally:
        engine._close_emitters()
    rows = [
        json.loads(line)
        for path in tmp_path.rglob("macos_endpoint_security.ndjson")
        for line in path.read_text().splitlines()
    ]
    execs = [row for row in rows if row["event_type"] == 9]
    assert len(execs) == (6 if "macos_endpoint_security" in formats else 0)
    expected_arguments = [
        "xpcproxy",
        "sshd-keygen-wrapper",
        "/usr/sbin/sshd",
        "/usr/libexec/sshd-session",
        "/usr/libexec/sshd-auth",
        "-zsh",
    ]
    if execs:
        assert [row["event"]["exec"]["args"][0] for row in execs] == expected_arguments
    # The external initial-fork publication is tested at its deferred network
    # owner separately. These retained stages contain five further real forks.
    assert sum(row["event_type"] == 11 for row in rows) == (5 if rows else 0)
    assert sum(row["event_type"] == 15 for row in rows) == (3 if rows else 0)
    if "ecar" in formats:
        processes = [
            record
            for path in tmp_path.rglob("ecar.json")
            for line in path.read_text().splitlines()
            if (record := json.loads(line)).get("object") == "PROCESS"
        ]
        unauthenticated = [
            row for row in processes if row["properties"].get("audit_uid") == str(2**32 - 1)
        ]
        assert unauthenticated
        assert all("logon_id" not in row["properties"] for row in unauthenticated)
        bind = next(row for row in processes if row["properties"].get("operation") == "audit_bind")
        assert bind["properties"]["logon_id"] == session.identity.logon_id
        assert bind["properties"]["audit_uid"] == str(environment.account.uid)
        helper_ids = {row["objectID"] for row in unauthenticated} - {bind["objectID"]}
        helper_lifecycle = [
            row
            for row in processes
            if row["objectID"] in helper_ids and row["action"] in {"CREATE", "TERMINATE"}
        ]
        assert helper_lifecycle
        assert all("logon_id" not in row["properties"] for row in helper_lifecycle)
    logs = [
        json.loads(line)
        for path in tmp_path.rglob("macos_unified_log.ndjson")
        for line in path.read_text().splitlines()
    ]
    from evidenceforge.events.macos_logging import supported_ssh_public_key

    supported = (
        auth_method == "password"
        or auth_method == "publickey"
        and supported_ssh_public_key(public_key_type, public_key_hash)
        and public_key_enabled
    )
    assert len(logs) == int(supported and "macos_unified_log" in formats)
    if not logs:
        return
    accepted = logs[0]
    expected_message = (
        f"Accepted publickey for alex from 192.0.2.80 port 51000 ssh2: {public_key_type} {public_key_hash}"
        if auth_method == "publickey"
        else "Accepted keyboard-interactive/pam for alex from 192.0.2.80 port 51000 ssh2"
    )
    assert accepted["eventMessage"] == expected_message
    assert accepted["processID"] == result.privileged_receiver.pid
    assert accepted["processImagePath"] == "/usr/libexec/sshd-session"
    assert accepted["userID"] == 0 and accepted["messageType"] == "Info"
    assert accepted["processImageUUID"] == accepted["senderImageUUID"]
    assert accepted["formatString"] == "%.500s"
    assert accepted["traceID"] & 0xFFFFFFFF == (0x0102 << 16) | (1 << 8) | 4
    assert accepted["backtrace"]["frames"][0]["imageOffset"] == accepted["senderProgramCounter"]


@pytest.mark.parametrize("key_type", ["RSA", "ED25519", "ECDSA"])
def test_public_key_authentication_preserves_its_distinct_method(
    tmp_path: Path, key_type: str
) -> None:
    test_native_receiver_stages_publish_six_execs_and_only_real_fork_only_children(
        tmp_path,
        auth_method="publickey",
        public_key_type=key_type,
        public_key_hash="SHA256:" + base64.b64encode(b"A" * 32).decode().rstrip("="),
    )


def test_frozen_pam_only_profile_cannot_invent_a_publickey_observation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidenceforge.generation import macos_logging

    profiles = macos_logging.load_macos_unified_log_profiles()
    authentication = profiles.ssh_authentication.model_copy(update={"public_key_message": None})
    frozen = profiles.model_copy(update={"ssh_authentication": authentication})
    monkeypatch.setattr(macos_logging, "load_macos_unified_log_profiles", lambda: frozen)
    test_native_receiver_stages_publish_six_execs_and_only_real_fork_only_children(
        tmp_path,
        auth_method="publickey",
        public_key_type="ED25519",
        public_key_hash="SHA256:" + base64.b64encode(b"A" * 32).decode().rstrip("="),
        public_key_enabled=False,
    )


def test_publickey_context_preserves_its_source_derived_basis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dataclasses import replace

    from evidenceforge.generation.actions import macos_ssh_native_startup as native

    prepare = native.prepare_ssh_authentication
    observed = False

    def authenticated(*args: object, **kwargs: object) -> object:
        nonlocal observed
        context = prepare(*args, **kwargs)
        assert context.method == "publickey"
        assert context.semantic_basis == "public_source_same_logger"
        with pytest.raises(ValueError, match="exact method and qualified key facts"):
            replace(context, semantic_basis="native_reference")
        with pytest.raises(ValueError, match="exact method and qualified key facts"):
            replace(context, method="keyboard-interactive/pam", semantic_basis="native_reference")
        observed = True
        return context

    monkeypatch.setattr(native, "prepare_ssh_authentication", authenticated)
    test_public_key_authentication_preserves_its_distinct_method(tmp_path, "ED25519")
    assert observed


@pytest.mark.parametrize(
    "key_type,key_hash",
    [
        ("", ""),
        ("ED25519", ""),
        ("ED25519-CERT", "SHA256:" + "A" * 43),
        ("ED25519", "SHA256:" + "B" * 43),
        ("RSA", "MD5:" + "ab:" * 16),
    ],
)
def test_unknown_or_noncanonical_key_metadata_cannot_fabricate_a_publickey_row(
    tmp_path: Path, key_type: str, key_hash: str
) -> None:
    test_native_receiver_stages_publish_six_execs_and_only_real_fork_only_children(
        tmp_path, auth_method="publickey", public_key_type=key_type, public_key_hash=key_hash
    )


@pytest.mark.parametrize("formats", [("macos_unified_log",), ("ecar", "macos_endpoint_security")])
def test_native_authentication_filtering_preserves_canonical_startup(
    tmp_path: Path, formats: tuple[str, ...]
) -> None:
    test_native_receiver_stages_publish_six_execs_and_only_real_fork_only_children(
        tmp_path, formats=formats
    )


def test_authentication_cannot_borrow_another_peer_from_a_live_receiver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dataclasses import replace

    from evidenceforge.generation.actions import macos_ssh_native_startup as native
    from evidenceforge.models.exceptions import EventContractError

    prepare = native.prepare_ssh_authentication

    def crossed_peer(*args: object, **kwargs: object) -> object:
        authentication = prepare(*args, **kwargs)
        return replace(authentication, source_port=authentication.source_port + 1)

    monkeypatch.setattr(native, "prepare_ssh_authentication", crossed_peer)
    with pytest.raises(EventContractError, match="exact receiver audit-binding cohort"):
        test_native_receiver_stages_publish_six_execs_and_only_real_fork_only_children(tmp_path)
    assert all(not path.read_bytes() for path in tmp_path.rglob("macos_unified_log.ndjson"))


def test_authentication_does_not_require_auth_collection_for_process_only_ecar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidenceforge.events.base import OccurrenceBuilder
    from evidenceforge.events.collection_policy import ProjectionRole
    from evidenceforge.events.source_catalog import CollectionCapability

    prepare = MacosNativeSshReceiverStartup._prepare_publication
    checked = False

    def publication(owner: object, plan: object, event: OccurrenceBuilder, root: str) -> object:
        nonlocal checked
        if event.macos_ssh_authentication is not None:
            checked = True
            needed = CollectionCapability.AUTHENTICATION | CollectionCapability.SESSION
            ecar, _ = owner._dispatcher._projection_capabilities(
                event, "ecar", ProjectionRole.SOURCE_ENDPOINT
            )
            ulf, _ = owner._dispatcher._projection_capabilities(
                event, "macos_unified_log", ProjectionRole.SOURCE_ENDPOINT
            )
            assert not ecar & needed and ecar & CollectionCapability.PROCESS
            assert ulf & needed == needed
        return prepare(owner, plan, event, root)

    monkeypatch.setattr(MacosNativeSshReceiverStartup, "_prepare_publication", publication)
    test_native_receiver_stages_publish_six_execs_and_only_real_fork_only_children(tmp_path)
    assert checked


@pytest.mark.parametrize(
    "failed_phase,auth_method",
    [(phase, "password") for phase in (0, 4, 8, 10, 13, 14, 18)] + [(13, "publickey")],
)
def test_native_receiver_recovers_committed_source_failure_without_repeating_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failed_phase: int, auth_method: str
) -> None:
    from evidenceforge.generation.emitters.sorted_writer import ExternalSortedLineWriter

    original_advance = MacosNativeSshReceiverStartup.advance
    original_write = ExternalSortedLineWriter._commit_exact_row
    injected = False

    def advance(coordinator: MacosNativeSshReceiverStartup) -> object:
        nonlocal injected
        if coordinator.completed_phases != failed_phase or injected:
            return original_advance(coordinator)

        def lose_return(
            writer: ExternalSortedLineWriter,
            key: tuple[str, int, int],
            digest: str,
            frozen: object,
        ) -> None:
            nonlocal injected
            original_write(writer, key, digest, frozen)
            if not injected:
                injected = True
                raise RuntimeError("injected native SSH source lost return")

        with monkeypatch.context() as patch:
            patch.setattr(ExternalSortedLineWriter, "_commit_exact_row", lose_return)
            with pytest.raises(RuntimeError, match="injected native SSH"):
                original_advance(coordinator)
            assert coordinator.completed_phases == failed_phase
            version = coordinator._state.materialization_version
        result = original_advance(coordinator)
        assert coordinator._state.materialization_version == version
        return result

    monkeypatch.setattr(MacosNativeSshReceiverStartup, "advance", advance)
    test_native_receiver_stages_publish_six_execs_and_only_real_fork_only_children(
        tmp_path,
        auth_method=auth_method,
        public_key_type="ED25519" if auth_method == "publickey" else "",
        public_key_hash=(
            "SHA256:" + base64.b64encode(b"A" * 32).decode().rstrip("=")
            if auth_method == "publickey"
            else ""
        ),
    )
    assert injected
