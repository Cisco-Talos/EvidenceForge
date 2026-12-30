"""Tests for content-addressed incremental generation checkpoints."""

from __future__ import annotations

import hashlib
import json
import os
import random
import socket
import sqlite3
import subprocess
import time
from collections import Counter, deque
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock, Thread
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

import evidenceforge.generation.checkpoints.store as checkpoint_store_module
from evidenceforge.events.application import (
    ApplicationChannelBudget,
    ApplicationChannelIdentity,
    ApplicationOperationReservation,
    ApplicationTransportBinding,
)
from evidenceforge.events.contracts import OccurrenceRole, SemanticOccurrenceKey
from evidenceforge.events.cryptography import CertificateAuthorityMaterial, CertificateIdentityPlan
from evidenceforge.events.dispatcher import EventDispatcher
from evidenceforge.events.identity import ProcessIdentity, SessionIdentity, ThreadIdentity
from evidenceforge.events.ids_evaluation import IdsDigest
from evidenceforge.events.lifecycle import (
    LifecycleCloseBarrier,
    LifecycleEntityRef,
    LifecycleForegroundLease,
    LifecycleHold,
    LifecycleMembership,
    LifecycleRetentionLease,
    LifecycleSingletonLease,
    LogicalServiceIdentity,
    ProcessLifecycleIdentity,
    ProcessTokenIdentity,
    ServiceInstanceLifecycleIdentity,
    ServiceProcessBindingIdentity,
    SessionLifecycleIdentity,
    TransportLifecycleIdentity,
    TransportSessionBindingIdentity,
)
from evidenceforge.events.network import (
    DirectionalTrafficLedger,
    NetworkSensorObservation,
    NetworkTrafficLedger,
    NetworkTransactionPlan,
    NetworkTuple,
)
from evidenceforge.events.observation import ObservationSummary
from evidenceforge.events.rdp import (
    RdpLogicalSessionIdentity,
    RdpRetentionLease,
    RdpSessionAffinity,
    RdpTransportPlan,
)
from evidenceforge.formats import load_format
from evidenceforge.generation import rsa_material
from evidenceforge.generation.activity import ActivityGenerator, bash_commands
from evidenceforge.generation.activity.public_identity_profiles import PublicIdentityBinding
from evidenceforge.generation.application_channels import ApplicationChannelRegistry
from evidenceforge.generation.checkpoints.activity_head import ActivityGeneratorStateParticipant
from evidenceforge.generation.checkpoints.application_channel_head import (
    ApplicationChannelRegistryParticipant,
)
from evidenceforge.generation.checkpoints.artifact_registry_head import (
    LocalArtifactVersionRegistryParticipant,
)
from evidenceforge.generation.checkpoints.bash_command_memory import (
    BashCommandMemoryParticipant,
)
from evidenceforge.generation.checkpoints.cadence import CheckpointCadence
from evidenceforge.generation.checkpoints.cryptographic_material_head import (
    CryptographicMaterialParticipant,
)
from evidenceforge.generation.checkpoints.deferred_source_spool import (
    DeferredSourceSpoolParticipant,
)
from evidenceforge.generation.checkpoints.dispatcher_observation_head import (
    DispatcherObservationParticipant,
)
from evidenceforge.generation.checkpoints.emitter_spools import EmitterSpoolParticipant
from evidenceforge.generation.checkpoints.errors import (
    CheckpointCompatibilityError,
    CheckpointCorruptionError,
    CheckpointError,
    CheckpointLockError,
)
from evidenceforge.generation.checkpoints.fingerprint import classify_resume_compatibility
from evidenceforge.generation.checkpoints.http_channel_head import (
    HttpApplicationChannelParticipant,
)
from evidenceforge.generation.checkpoints.intent_ledger_head import (
    IntentExecutionLedgerParticipant,
)
from evidenceforge.generation.checkpoints.lifecycle_authority_head import (
    GeneratorLifecycleAuthorityParticipant,
)
from evidenceforge.generation.checkpoints.lifecycle_head import (
    LifecycleRegistryParticipant,
    _close_parent_ordered,
    _register_parent_ordered,
)
from evidenceforge.generation.checkpoints.models import (
    CheckpointCursor,
    CheckpointManifest,
)
from evidenceforge.generation.checkpoints.network_runtime_head import (
    NetworkTransactionRuntimeParticipant,
)
from evidenceforge.generation.checkpoints.network_visibility_head import (
    NetworkVisibilityParticipant,
)
from evidenceforge.generation.checkpoints.owner_inventory import (
    APPLICATION_CHANNEL_REGISTRY_CHECKPOINT_FIELDS,
    APPLICATION_CHANNEL_SHARD_CHECKPOINT_FIELDS,
    BOUNDED_RUNTIME_CACHE_CHECKPOINT_FIELDS,
    CRYPTOGRAPHIC_MATERIAL_CHECKPOINT_FIELDS,
    EXPIRING_INDEX_CHECKPOINT_FIELDS,
    GENERATION_ENGINE_CHECKPOINT_FIELDS,
    GENERATOR_LIFECYCLE_AUTHORITY_CHECKPOINT_FIELDS,
    GENERATOR_LIFECYCLE_AUTHORITY_SHARD_CHECKPOINT_FIELDS,
    HTTP_CHANNEL_MANAGER_CHECKPOINT_FIELDS,
    HTTP_PACKED_TRANSPORT_STORE_CHECKPOINT_FIELDS,
    HTTP_TRANSPORT_SHARD_CHECKPOINT_FIELDS,
    INTENT_EXECUTION_LEDGER_CHECKPOINT_FIELDS,
    LIFECYCLE_PARTITION_CHECKPOINT_FIELDS,
    LIFECYCLE_REGISTRY_CHECKPOINT_FIELDS,
    LOCAL_ARTIFACT_DEADLINE_CHECKPOINT_FIELDS,
    LOCAL_ARTIFACT_PACKED_STORE_CHECKPOINT_FIELDS,
    LOCAL_ARTIFACT_REGISTRY_CHECKPOINT_FIELDS,
    LOCAL_ARTIFACT_ROUTE_CHECKPOINT_FIELDS,
    LOCAL_ARTIFACT_SHARD_CHECKPOINT_FIELDS,
    NETWORK_TRANSACTION_RUNTIME_CHECKPOINT_FIELDS,
    PROCESS_RUNTIME_CACHE_BUNDLE_CHECKPOINT_FIELDS,
    PROCESS_RUNTIME_REVERSE_CHECKPOINT_FIELDS,
    PROXY_CHANNEL_MANAGER_CHECKPOINT_FIELDS,
    PROXY_PACKED_TUNNEL_STORE_CHECKPOINT_FIELDS,
    PROXY_SIDECAR_SHARD_CHECKPOINT_FIELDS,
    REFERENCE_LEASE_INDEX_CHECKPOINT_FIELDS,
    SMB_CHANNEL_MANAGER_CHECKPOINT_FIELDS,
    SMB_SESSION_RECORD_CHECKPOINT_FIELDS,
    SMB_SESSION_STORE_CHECKPOINT_FIELDS,
    SMB_SIDECAR_SHARD_CHECKPOINT_FIELDS,
    SOURCE_TIMING_PLANNER_CHECKPOINT_FIELDS,
    SSH_CHANNEL_MANAGER_CHECKPOINT_FIELDS,
    SSH_OPERATION_ROUTE_CHECKPOINT_FIELDS,
    SSH_PACKED_OPERATION_STORE_CHECKPOINT_FIELDS,
    SSH_PACKED_SESSION_STORE_CHECKPOINT_FIELDS,
    SSH_SIDECAR_SHARD_CHECKPOINT_FIELDS,
    STATE_MANAGER_CHECKPOINT_FIELDS,
    assert_complete_owner_inventory,
    assert_transient_owner_state_empty,
)
from evidenceforge.generation.checkpoints.packed import (
    PACKED_DOCUMENT_MAGIC,
    dumps,
    dumps_with_streamed_list,
    loads,
)
from evidenceforge.generation.checkpoints.participant_set import (
    _email_artifact_files_participant,
)
from evidenceforge.generation.checkpoints.participants import (
    OwnerStateField,
    ParticipantSeal,
)
from evidenceforge.generation.checkpoints.process_runtime_head import (
    ProcessRuntimeCachesParticipant,
)
from evidenceforge.generation.checkpoints.proxy_channel_head import (
    ExplicitProxyChannelParticipant,
)
from evidenceforge.generation.checkpoints.proxy_emitter_head import ProxyEmitterParticipant
from evidenceforge.generation.checkpoints.rdp_head import RdpSessionManagerParticipant
from evidenceforge.generation.checkpoints.rng import (
    GenerationRngParticipant,
    decode_random_state,
    encode_random_state,
)
from evidenceforge.generation.checkpoints.runtime import IncrementalCheckpointController
from evidenceforge.generation.checkpoints.smb_channel_head import (
    SmbApplicationChannelParticipant,
)
from evidenceforge.generation.checkpoints.snort_spool import SnortSpoolParticipant
from evidenceforge.generation.checkpoints.source_timing_head import (
    SourceTimingPlannerParticipant,
)
from evidenceforge.generation.checkpoints.spools import (
    AppendOnlySpoolParticipant,
    ImmutableSpoolFilesParticipant,
)
from evidenceforge.generation.checkpoints.sqlite_spool import SQLiteSpoolParticipant
from evidenceforge.generation.checkpoints.ssh_channel_head import (
    SshApplicationChannelParticipant,
)
from evidenceforge.generation.checkpoints.state_manager_head import StateManagerParticipant
from evidenceforge.generation.checkpoints.state_values import (
    decode_state_value,
    encode_state_value,
)
from evidenceforge.generation.checkpoints.store import (
    HeadDraft,
    IncrementalCheckpointStore,
    RunLock,
    SegmentDraft,
)
from evidenceforge.generation.checkpoints.syslog_spool import SyslogSpoolParticipant
from evidenceforge.generation.checkpoints.test_sync import (
    checkpoint_publication_test_synchronizer_from_environment,
    checkpoint_test_synchronizer_from_environment,
)
from evidenceforge.generation.checkpoints.timing_runtime_head import TimingRuntimeParticipant
from evidenceforge.generation.cryptographic_material import CryptographicMaterialRegistry
from evidenceforge.generation.deployment_registry import (
    LocalArtifactPublishToken,
    LocalArtifactVersionRegistry,
)
from evidenceforge.generation.emitters.bash_history import BashHistoryEmitter
from evidenceforge.generation.emitters.proxy import ProxyEmitter, _PendingTunnelSummary
from evidenceforge.generation.emitters.snort import SnortEmitter
from evidenceforge.generation.emitters.sorted_writer import ExternalSortedLineWriter
from evidenceforge.generation.emitters.syslog import SyslogEmitter
from evidenceforge.generation.emitters.web import WebEmitter
from evidenceforge.generation.engine import GenerationEngine
from evidenceforge.generation.http_channels import (
    HttpApplicationChannelManager,
    HttpChannelAffinity,
)
from evidenceforge.generation.intent_ledger import AuthoredIntentLedger, IntentExecutionLedger
from evidenceforge.generation.lifecycle_authority import (
    DeferredLifecycleCloseIntent,
    GeneratorLifecycleAuthority,
    ProcessCloseIntent,
)
from evidenceforge.generation.lifecycle_registry import LifecycleRegistry
from evidenceforge.generation.lifecycle_shadow import LifecycleShadow
from evidenceforge.generation.network_runtime import (
    NetworkRuntimePointFamily,
    NetworkTransactionRuntime,
    NetworkTransportLease,
    _network_transport_occurrence_stable_id,
    _transport_lease_digest_value,
    _TransportLeaseRecord,
)
from evidenceforge.generation.network_visibility import NetworkVisibilityEngine
from evidenceforge.generation.process_runtime_cache import (
    ACTIVITY_GENERATOR_MUTABLE_RETENTION_POLICIES,
    PRODUCTION_PROCESS_RUNTIME_CACHE_FAMILIES,
    EmailArtifactManifestSpool,
    build_production_process_runtime_caches,
)
from evidenceforge.generation.proxy_channels import (
    ExplicitProxyChannelAffinity,
    ExplicitProxyChannelManager,
)
from evidenceforge.generation.rdp_sessions import RdpReconnectStateManager
from evidenceforge.generation.runtime_content import (
    RuntimeArtifactDescriptor,
    RuntimeContentIdentityManager,
)
from evidenceforge.generation.smb_channels import SmbApplicationChannelManager, SmbChannelAffinity
from evidenceforge.generation.source_timing import SourceTimingPlanner
from evidenceforge.generation.ssh_channels import (
    SshApplicationChannelManager,
    SshChannelAffinity,
    SshOperationKind,
    SshProcessHold,
    SshSessionBinding,
    SshTransportPlan,
)
from evidenceforge.generation.state_manager import StateManager
from evidenceforge.generation.timing import TimingRuntime
from evidenceforge.generation.timing.clocks import SourceClockKey, SourceClockSpec
from evidenceforge.models.exceptions import StateError
from evidenceforge.models.scenario import System
from evidenceforge.models.state import ActiveSession
from evidenceforge.utils.rng import _get_rng, generation_seed_scope, reset_thread_rng

_FINGERPRINT = "1" * 64


class _FakeParticipant:
    checkpoint_owner = "fake"
    checkpoint_schema_version = "1"
    checkpoint_state_fields = (
        OwnerStateField("head", "bounded-live-head"),
        OwnerStateField("delta", "immutable-incremental-segments"),
    )

    def __init__(self) -> None:
        self.committed_sequence = -1
        self.prepared_sequence: int | None = None
        self.aborted: list[int] = []
        self.restored: tuple[object, tuple[object, ...]] | None = None

    def prepare_checkpoint(self, sequence: int) -> ParticipantSeal:
        if self.prepared_sequence not in {None, sequence}:
            raise RuntimeError("fake participant already has another prepared sequence")
        self.prepared_sequence = sequence
        return ParticipantSeal(
            head=HeadDraft(
                owner=self.checkpoint_owner,
                schema_version=self.checkpoint_schema_version,
                payload=dumps({"committed": self.committed_sequence, "pending": sequence}),
            ),
            segments=(
                SegmentDraft(
                    owner=self.checkpoint_owner,
                    schema_version=self.checkpoint_schema_version,
                    payload=dumps([sequence]),
                    record_count=1,
                ),
            ),
        )

    def checkpoint_committed(self, sequence: int) -> None:
        assert self.prepared_sequence == sequence
        self.committed_sequence = sequence
        self.prepared_sequence = None

    def checkpoint_aborted(self, sequence: int) -> None:
        assert self.prepared_sequence == sequence
        self.aborted.append(sequence)
        self.prepared_sequence = None

    def restore_checkpoint(self, head: bytes, segments: tuple[bytes, ...]) -> None:
        self.restored = (loads(head), tuple(loads(segment) for segment in segments))


class _RestoreOrderParticipant(_FakeParticipant):
    def __init__(self, owner: str, priority: int, restored_order: list[str]) -> None:
        super().__init__()
        self.checkpoint_owner = owner
        self.checkpoint_restore_priority = priority
        self._restored_order = restored_order

    def restore_checkpoint(self, head: bytes, segments: tuple[bytes, ...]) -> None:
        super().restore_checkpoint(head, segments)
        self._restored_order.append(self.checkpoint_owner)


def _cursor(hour: int, *, tail: bool = False) -> CheckpointCursor:
    return CheckpointCursor(
        phase="tail" if tail else "collection",
        completed_simulated_hours=hour,
        next_hour=None if tail else f"2026-01-01T{hour:02d}:00:00+00:00",
    )


def _commit(
    store: IncrementalCheckpointStore,
    *,
    sequence: int,
    hour: int,
    inherited: tuple = (),
    payload: bytes | None = None,
    references: tuple[str, ...] = (),
) -> CheckpointManifest:
    segments = (
        ()
        if payload is None
        else (
            SegmentDraft(
                owner="lifecycle",
                schema_version="1",
                payload=payload,
                record_count=1,
                compression="zlib-1",
            ),
        )
    )
    return store.commit(
        sequence=sequence,
        run_id="run-1",
        run_fingerprint=_FINGERPRINT,
        checkpoint_hours=6,
        cursor=_cursor(hour),
        resolved_scenario=b"schema_version: '2.0'\n",
        inherited_catalogs=inherited,
        new_segments=segments,
        heads=(
            HeadDraft(
                owner="engine",
                schema_version="1",
                payload=f'{{"hour":{hour}}}'.encode(),
                referenced_segments=references,
            ),
        ),
    )


def test_cursor_requires_exact_phase_position() -> None:
    with pytest.raises(ValidationError, match="require next_hour"):
        CheckpointCursor(phase="warmup", completed_simulated_hours=6)
    with pytest.raises(ValidationError, match="cannot name a next hour"):
        CheckpointCursor(
            phase="tail",
            completed_simulated_hours=6,
            next_hour="2026-01-01T06:00:00+00:00",
        )


def test_cadence_only_selects_positive_multiples_and_post_transition_phase() -> None:
    cadence = CheckpointCadence(6)
    collection_start = datetime(2026, 1, 1, 8, tzinfo=UTC)
    collection_end = datetime(2026, 1, 3, 8, tzinfo=UTC)

    assert (
        cadence.cursor_after_hour(
            completed_simulated_hours=5,
            next_hour=collection_start,
            collection_start=collection_start,
            collection_end=collection_end,
        )
        is None
    )
    boundary = cadence.cursor_after_hour(
        completed_simulated_hours=6,
        next_hour=collection_start,
        collection_start=collection_start,
        collection_end=collection_end,
    )
    assert boundary is not None
    assert boundary.phase == "collection"
    assert boundary.next_hour == collection_start.isoformat()
    tail = cadence.cursor_after_hour(
        completed_simulated_hours=54,
        next_hour=collection_end,
        collection_start=collection_start,
        collection_end=collection_end,
    )
    assert tail is not None
    assert tail.phase == "tail"
    assert tail.next_hour is None


def test_zero_cadence_disables_every_checkpoint() -> None:
    cadence = CheckpointCadence(0)
    assert not cadence.enabled
    assert not cadence.is_due(6)


def test_packed_primitive_codec_is_deterministic_and_inert() -> None:
    value = {"z": [None, True, -2, 3.5, b"bytes"], "a": "text"}
    encoded = dumps(value)
    assert encoded == dumps({"a": "text", "z": [None, True, -2, 3.5, b"bytes"]})
    assert loads(encoded) == value
    with pytest.raises(CheckpointCorruptionError, match="trailing bytes"):
        loads(encoded + b"x")
    with pytest.raises(TypeError, match="unsupported"):
        dumps(Path("unsafe"))


@pytest.mark.parametrize("count", [0, 2])
def test_packed_streamed_list_preserves_wire_bytes(count: int) -> None:
    fields = {"kind": "delta", "schema_sha256": "digest", "schema": []}
    changes = [{"values": [None, True, 2, 3.5, "text", b"bytes"]}, {}][:count]
    encoded, actual_count = dumps_with_streamed_list(
        fields, list_key="changes", items=iter(changes)
    )
    assert actual_count == count
    assert encoded == dumps({**fields, "changes": changes})


@pytest.mark.parametrize(
    ("body", "diagnostic"),
    [
        (b"", "packed checkpoint document is truncated"),
        (b"\x04" + b"\x00" * 7, "packed checkpoint document is truncated"),
        (b"\x05\x00", "packed checkpoint document is truncated"),
        (b"\x05" + (2).to_bytes(8, "big") + b"a", "packed checkpoint document is truncated"),
        (b"\x06" + b"\xff" * 8, "packed checkpoint document length is unreasonable"),
        (b"\x03" + (1).to_bytes(8, "big") + b"x", "packed checkpoint integer is invalid"),
        (b"\x05" + (1).to_bytes(8, "big") + b"\xff", "packed checkpoint string is invalid"),
        (b"\xff", "packed checkpoint document tag is unsupported: 255"),
    ],
)
def test_packed_primitive_codec_rejects_malformed_primitives(body: bytes, diagnostic: str) -> None:
    with pytest.raises(CheckpointCorruptionError) as error:
        loads(PACKED_DOCUMENT_MAGIC + body)
    assert str(error.value) == diagnostic


def test_rng_numeric_schema_restores_exact_stream() -> None:
    with generation_seed_scope(8675309):
        reset_thread_rng()
        rng = _get_rng()
        _ = [rng.random() for _ in range(10)]
        state = rng.getstate()
        document = encode_random_state(state)
        assert decode_random_state(document) == state
        participant = GenerationRngParticipant()
        seal = participant.prepare_checkpoint(0)
        participant.checkpoint_committed(0)
        expected = [rng.getrandbits(64) for _ in range(20)]
        _ = [rng.random() for _ in range(10)]

        participant.restore_checkpoint(seal.head.payload, ())

        assert [rng.getrandbits(64) for _ in range(20)] == expected


def test_rng_numeric_schema_rejects_invalid_word() -> None:
    state = encode_random_state(random.Random(1).getstate())
    words = state["state"]
    assert isinstance(words, list)
    words[0] = -1
    with pytest.raises(CheckpointCorruptionError, match="unsupported or corrupt"):
        decode_random_state(state)


def test_bash_command_memory_restores_exact_history(monkeypatch: pytest.MonkeyPatch) -> None:
    recency = {
        ("app-01", "alice"): deque(
            ["pwd", "tar -czf /tmp/support.tar.gz /var/log"],
            maxlen=bash_commands._COMMAND_RECENCY_LIMIT,
        )
    }
    user_recency = {
        "alice": deque(
            ["pwd", "tar -czf /tmp/support.tar.gz /var/log"],
            maxlen=bash_commands._COMMAND_RECENCY_LIMIT * 2,
        )
    }
    monkeypatch.setattr(bash_commands, "_COMMAND_RECENCY", recency)
    monkeypatch.setattr(bash_commands, "_COMMAND_USER_RECENCY", user_recency)
    monkeypatch.setattr(bash_commands, "_COMMAND_GLOBAL_COUNTS", Counter({"pwd": 4}))
    monkeypatch.setattr(
        bash_commands,
        "_COMMAND_GLOBAL_LOW_REPEAT_COUNTS",
        Counter({"tar -czf /tmp/support.tar.gz /var/log": 1}),
    )
    participant = BashCommandMemoryParticipant()
    seal = participant.prepare_checkpoint(0)

    recency.clear()
    user_recency.clear()
    bash_commands._COMMAND_GLOBAL_COUNTS.clear()
    bash_commands._COMMAND_GLOBAL_LOW_REPEAT_COUNTS.clear()
    participant.restore_checkpoint(seal.head.payload, ())

    assert participant.prepare_checkpoint(1).head.payload == seal.head.payload
    assert recency[("app-01", "alice")].maxlen == bash_commands._COMMAND_RECENCY_LIMIT
    assert user_recency["alice"].maxlen == bash_commands._COMMAND_RECENCY_LIMIT * 2


def test_bash_command_memory_rejects_invalid_count(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bash_commands, "_COMMAND_RECENCY", {})
    monkeypatch.setattr(bash_commands, "_COMMAND_USER_RECENCY", {})
    monkeypatch.setattr(bash_commands, "_COMMAND_GLOBAL_COUNTS", Counter({"pwd": 1}))
    monkeypatch.setattr(bash_commands, "_COMMAND_GLOBAL_LOW_REPEAT_COUNTS", Counter())
    participant = BashCommandMemoryParticipant()
    document = loads(participant.prepare_checkpoint(0).head.payload)
    assert isinstance(document, dict)
    document["global_counts"] = [["pwd", 0]]

    with pytest.raises(CheckpointCorruptionError, match="count row is invalid"):
        participant.restore_checkpoint(dumps(document), ())


def test_network_visibility_head_restores_pat_allocator_cursors() -> None:
    source = NetworkVisibilityEngine(None, [])
    source._pat_port_counters = {("fw-a", 0): 24_681, ("fw-b", 2): 61_043}
    seal = NetworkVisibilityParticipant(source).prepare_checkpoint(1)
    restored = NetworkVisibilityEngine(None, [])
    restored._pat_port_counters = {("fw-a", 0): 1_024, ("fw-b", 2): 1_024}

    NetworkVisibilityParticipant(restored).restore_checkpoint(seal.head.payload, ())

    assert restored._pat_port_counters == source._pat_port_counters


def test_dispatcher_observation_head_restores_report_counters() -> None:
    source = EventDispatcher(StateManager(), {})
    source._source_evidence_status = {
        "evt-001": {
            "zeek": ObservationSummary(visible=5, delayed=2),
            "syslog": ObservationSummary(filtered=3),
        }
    }
    source._source_evidence_version = 10
    seal = DispatcherObservationParticipant(source).prepare_checkpoint(1)
    restored = EventDispatcher(StateManager(), {})

    DispatcherObservationParticipant(restored).restore_checkpoint(seal.head.payload, ())

    assert restored.source_evidence_status == source.source_evidence_status
    assert restored._source_evidence_version == 10


def test_proxy_emitter_head_restores_only_live_tunnel_summaries(tmp_path: Path) -> None:
    opened_at = datetime(2026, 8, 16, 12, 58, tzinfo=UTC)
    source = ProxyEmitter(load_format("proxy_access"), tmp_path / "source")
    source._pending_tunnels[("proxy.example", "PT-test")] = _PendingTunnelSummary(
        connect_data={
            "timestamp": opened_at,
            "_host_fqdn": "proxy.example",
            "method": "CONNECT",
        },
        opened_at=opened_at,
        last_activity_at=opened_at + timedelta(minutes=1),
        tunnel_cs_bytes=123,
        tunnel_sc_bytes=456,
        latest_child_end=opened_at + timedelta(minutes=1, seconds=2),
    )
    seal = ProxyEmitterParticipant(source).prepare_checkpoint(1)
    restored = ProxyEmitter(load_format("proxy_access"), tmp_path / "restored")

    ProxyEmitterParticipant(restored).restore_checkpoint(seal.head.payload, ())

    assert restored._observed_tunnel_children == []
    assert restored._pending_tunnels == source._pending_tunnels


def test_core_mutable_owners_have_complete_checkpoint_inventories() -> None:
    manager = StateManager()
    registry = LifecycleRegistry()
    lifecycle_authority = GeneratorLifecycleAuthority(
        manager,
        LifecycleShadow(manager, registry),
        shard_count=8,
    )
    source_timing = SourceTimingPlanner()
    application_channels = ApplicationChannelRegistry(
        window_start=datetime(2026, 1, 1, tzinfo=UTC),
        window_end=datetime(2026, 1, 2, tzinfo=UTC),
    )
    intent_execution = IntentExecutionLedger(AuthoredIntentLedger("checkpoint-test", ()))
    network_runtime = NetworkTransactionRuntime(
        state_manager=manager,
        cryptographic_material=CryptographicMaterialRegistry(),
        window_start=datetime(2026, 1, 1, tzinfo=UTC),
        window_end=datetime(2026, 1, 2, tzinfo=UTC),
    )
    artifacts = LocalArtifactVersionRegistry(capacity=8, shard_count=2)
    process_caches = build_production_process_runtime_caches(datetime(2026, 1, 2, tzinfo=UTC))
    visibility = NetworkVisibilityEngine(None, [])

    assert_complete_owner_inventory(
        manager,
        STATE_MANAGER_CHECKPOINT_FIELDS,
        owner_name="state-manager",
    )
    assert_complete_owner_inventory(
        registry,
        LIFECYCLE_REGISTRY_CHECKPOINT_FIELDS,
        owner_name="lifecycle-registry",
    )
    assert_complete_owner_inventory(
        lifecycle_authority,
        GENERATOR_LIFECYCLE_AUTHORITY_CHECKPOINT_FIELDS,
        owner_name="generator-lifecycle-authority",
    )
    assert_complete_owner_inventory(
        source_timing,
        SOURCE_TIMING_PLANNER_CHECKPOINT_FIELDS,
        owner_name="source-timing",
    )
    assert_complete_owner_inventory(
        application_channels,
        APPLICATION_CHANNEL_REGISTRY_CHECKPOINT_FIELDS,
        owner_name="application-channels",
    )
    assert_complete_owner_inventory(
        intent_execution,
        INTENT_EXECUTION_LEDGER_CHECKPOINT_FIELDS,
        owner_name="intent-execution-ledger",
    )
    assert_complete_owner_inventory(
        network_runtime,
        NETWORK_TRANSACTION_RUNTIME_CHECKPOINT_FIELDS,
        owner_name="network-runtime",
    )
    assert_complete_owner_inventory(
        network_runtime.cryptographic_material,
        CRYPTOGRAPHIC_MATERIAL_CHECKPOINT_FIELDS,
        owner_name="cryptographic-material",
    )
    assert_complete_owner_inventory(
        artifacts,
        LOCAL_ARTIFACT_REGISTRY_CHECKPOINT_FIELDS,
        owner_name="local-artifacts",
    )
    assert_complete_owner_inventory(
        process_caches,
        PROCESS_RUNTIME_CACHE_BUNDLE_CHECKPOINT_FIELDS,
        owner_name="process-runtime-caches",
    )
    for family_name, cache in process_caches.items():
        assert_complete_owner_inventory(
            cache,
            BOUNDED_RUNTIME_CACHE_CHECKPOINT_FIELDS,
            owner_name=f"process-runtime-cache-{family_name}",
        )
    assert_complete_owner_inventory(
        process_caches._reverse,
        PROCESS_RUNTIME_REVERSE_CHECKPOINT_FIELDS,
        owner_name="process-runtime-reverse",
    )
    assert_complete_owner_inventory(
        visibility,
        NetworkVisibilityParticipant.checkpoint_state_fields,
        owner_name="network-visibility",
    )
    for shard in artifacts._shards:
        assert_complete_owner_inventory(
            shard,
            LOCAL_ARTIFACT_SHARD_CHECKPOINT_FIELDS,
            owner_name=f"local-artifact-shard-{shard.shard_id}",
        )
        assert_complete_owner_inventory(
            shard.store,
            LOCAL_ARTIFACT_PACKED_STORE_CHECKPOINT_FIELDS,
            owner_name=f"local-artifact-store-{shard.shard_id}",
        )
        assert_complete_owner_inventory(
            shard.deadlines,
            LOCAL_ARTIFACT_DEADLINE_CHECKPOINT_FIELDS,
            owner_name=f"local-artifact-deadlines-{shard.shard_id}",
        )
        assert_complete_owner_inventory(
            shard.leases,
            REFERENCE_LEASE_INDEX_CHECKPOINT_FIELDS,
            owner_name=f"local-artifact-leases-{shard.shard_id}",
        )
    for route in artifacts._routes:
        assert_complete_owner_inventory(
            route,
            LOCAL_ARTIFACT_ROUTE_CHECKPOINT_FIELDS,
            owner_name="local-artifact-route",
        )
    http = HttpApplicationChannelManager(
        window_start=datetime(2026, 1, 1, tzinfo=UTC),
        window_end=datetime(2026, 1, 2, tzinfo=UTC),
        registry=application_channels,
    )
    assert_complete_owner_inventory(
        http,
        HTTP_CHANNEL_MANAGER_CHECKPOINT_FIELDS,
        owner_name="http-channels",
    )
    proxy = ExplicitProxyChannelManager(
        window_start=datetime(2026, 1, 1, tzinfo=UTC),
        window_end=datetime(2026, 1, 2, tzinfo=UTC),
        registry=application_channels,
        shard_count=application_channels.shard_count,
    )
    assert_complete_owner_inventory(
        proxy,
        PROXY_CHANNEL_MANAGER_CHECKPOINT_FIELDS,
        owner_name="proxy-channels",
    )
    ssh = SshApplicationChannelManager(
        application_registry=application_channels,
        window_start=datetime(2026, 1, 1, tzinfo=UTC),
        window_end=datetime(2026, 1, 2, tzinfo=UTC),
    )
    assert_complete_owner_inventory(
        ssh,
        SSH_CHANNEL_MANAGER_CHECKPOINT_FIELDS,
        owner_name="ssh-channels",
    )
    smb = SmbApplicationChannelManager(
        application_registry=application_channels,
        window_start=datetime(2026, 1, 1, tzinfo=UTC),
        window_end=datetime(2026, 1, 2, tzinfo=UTC),
    )
    assert_complete_owner_inventory(
        smb,
        SMB_CHANNEL_MANAGER_CHECKPOINT_FIELDS,
        owner_name="smb-channels",
    )
    for index, partition in enumerate(registry._partitions):
        assert_complete_owner_inventory(
            partition,
            LIFECYCLE_PARTITION_CHECKPOINT_FIELDS,
            owner_name=f"lifecycle-partition-{index}",
        )


def test_lifecycle_authority_head_round_trips_future_closes_and_strict_markers() -> None:
    """Pending close work and hard lifecycle gates should survive fresh hydration."""

    start = datetime(2026, 8, 16, 12, 0, tzinfo=UTC)
    system = System(
        hostname="LINUX-01",
        ip="10.0.0.10",
        os="Ubuntu 24.04",
        type="server",
    )
    manager = StateManager()
    registry = LifecycleRegistry()
    authority = GeneratorLifecycleAuthority(
        manager,
        LifecycleShadow(manager, registry),
        shard_count=8,
    )
    process_intent = ProcessCloseIntent(
        system=system,
        pid=4321,
        started_at=start,
        process_object_id="process-1",
        username="alice",
        process_name="sudo",
        logon_id="session-1",
        close_at=start + timedelta(hours=2),
        action_id="close-process-1",
        transition_ordinal=3,
        eligible_at=start + timedelta(hours=3),
    )
    deferred_intent = DeferredLifecycleCloseIntent(
        close_id="deferred-1",
        hostname=system.hostname,
        session_object_id="session-1",
        close_at=start + timedelta(hours=4),
        action_id="close-session-1",
        payload=("ssh", 22),
        transition_ordinal=4,
    )
    authority.schedule_process_close(process_intent)
    authority.schedule_deferred_close(deferred_intent)
    authority.mark_strict(
        LifecycleEntityRef("session", "separate-session"),
        hostname=system.hostname,
        retain_until=start + timedelta(hours=5),
    )
    authority._bootstrap_complete = True
    authority._bootstrapped_sessions = 2
    authority._bootstrapped_processes = 3
    participant = GeneratorLifecycleAuthorityParticipant(authority, systems=(system,))
    seal = participant.prepare_checkpoint(1)

    restored_manager = StateManager()
    restored_registry = LifecycleRegistry()
    restored_authority = GeneratorLifecycleAuthority(
        restored_manager,
        LifecycleShadow(restored_manager, restored_registry),
        shard_count=8,
    )
    restored = GeneratorLifecycleAuthorityParticipant(restored_authority, systems=(system,))
    restored.restore_checkpoint(seal.head.payload, ())

    assert restored.prepare_checkpoint(2).head.payload == seal.head.payload
    assert restored_authority.process_close_intent(system.hostname, 4321, start) == process_intent
    assert (
        restored_authority.deferred_close(
            hostname=system.hostname,
            close_id="deferred-1",
        )
        == deferred_intent
    )
    assert restored_authority.is_strict(
        LifecycleEntityRef("session", "separate-session"),
        system.hostname,
    )
    shard = next(shard for shard in restored_authority._shards if shard is not None)
    assert_complete_owner_inventory(
        shard,
        GENERATOR_LIFECYCLE_AUTHORITY_SHARD_CHECKPOINT_FIELDS,
        owner_name="generator-lifecycle-authority-shard",
    )


def test_checkpoint_barrier_rejects_transient_state() -> None:
    manager = StateManager()
    assert_transient_owner_state_empty(
        manager,
        STATE_MANAGER_CHECKPOINT_FIELDS,
        owner_name="state-manager",
    )

    manager._active_connection_preparations[1] = object()  # type: ignore[assignment]
    with pytest.raises(CheckpointError, match="_active_connection_preparations"):
        assert_transient_owner_state_empty(
            manager,
            STATE_MANAGER_CHECKPOINT_FIELDS,
            owner_name="state-manager",
        )

    smb_manager = StateManager()
    smb_manager._smb_connection_authority_by_conn_id["conn-1"] = object()  # type: ignore[assignment]
    with pytest.raises(CheckpointError, match="_smb_connection_authority_by_conn_id"):
        assert_transient_owner_state_empty(
            smb_manager,
            STATE_MANAGER_CHECKPOINT_FIELDS,
            owner_name="state-manager",
        )


def test_process_runtime_head_round_trips_every_cache_family_and_reverse_route() -> None:
    """Hydration should rebuild all fixed cache families from one bounded head."""

    start = datetime(2026, 8, 16, 12, 0, tzinfo=UTC)
    window_end = start + timedelta(days=30)
    caches = build_production_process_runtime_caches(window_end)
    for ordinal, family in enumerate(PRODUCTION_PROCESS_RUNTIME_CACHE_FAMILIES):
        caches.load_probe_entry(
            family.name,
            ordinal,
            start + timedelta(hours=1),
            owner=f"owner-{ordinal}",
        )
    participant = ProcessRuntimeCachesParticipant(caches)
    seal = participant.prepare_checkpoint(0)

    restored = build_production_process_runtime_caches(window_end)
    restored_participant = ProcessRuntimeCachesParticipant(restored)
    restored_participant.restore_checkpoint(seal.head.payload, ())

    assert restored_participant.prepare_checkpoint(1).head.payload == seal.head.payload
    census = restored.census(watermark=None)
    assert census.cache_count == 17
    assert census.live_entries == 17
    assert census.reverse_bindings == 3


def test_process_runtime_head_rejects_changed_family_identity() -> None:
    """A valid packed document must not remap rows to another cache family."""

    window_end = datetime(2026, 9, 15, 12, 0, tzinfo=UTC)
    caches = build_production_process_runtime_caches(window_end)
    seal = ProcessRuntimeCachesParticipant(caches).prepare_checkpoint(0)
    document = loads(seal.head.payload)
    assert isinstance(document, dict)
    families = document["families"]
    assert isinstance(families, list)
    first = families[0]
    assert isinstance(first, list)
    first[0] = "changed-family"

    restored = build_production_process_runtime_caches(window_end)
    with pytest.raises(CheckpointCorruptionError, match="head is invalid"):
        ProcessRuntimeCachesParticipant(restored).restore_checkpoint(dumps(document), ())


def _activity_generator_for_checkpoint(
    *, start: datetime, end: datetime, system: System
) -> ActivityGenerator:
    generator = ActivityGenerator(
        StateManager(),
        {},
        generation_window_start=start,
        generation_window_end=end,
    )
    generator._scenario_environment = SimpleNamespace(systems=[system])
    return generator


def test_activity_head_round_trips_direct_indexes_and_system_identity() -> None:
    """Direct activity state should hydrate without retaining scenario object graphs."""

    start = datetime(2026, 8, 16, 12, 0, tzinfo=UTC)
    end = start + timedelta(days=2)
    system = System(
        hostname="WS-01",
        ip="10.0.0.10",
        os="Windows 11",
        type="workstation",
    )
    generator = _activity_generator_for_checkpoint(start=start, end=end, system=system)
    generator._user_process_history[(system.hostname, "alice")] = [(4321, "cmd.exe")]
    generator._recent_connection_tuples.set(
        ("10.0.0.10", 49152, "203.0.113.10", 443, "tcp"),
        start.timestamp(),
        (start + timedelta(minutes=5)).timestamp(),
    )
    generator._dns_cache.set(
        ("10.0.0.10", "example.test", "A", "udp"),
        (start.timestamp(), (start + timedelta(minutes=10)).timestamp()),
        (start + timedelta(minutes=10)).timestamp(),
    )
    generator._failed_logon_attempt_times.set(
        ("ws-01", "alice", 2, "10.0.0.20"),
        (start,),
        deadline=start + timedelta(seconds=2),
    )
    generator._ssh_source_ports.set(
        ("10.0.0.10", "10.0.0.20", 49153),
        start,
        deadline=start + timedelta(hours=1),
    )
    generator._foreground_process_finalizers.set(
        (system.hostname, 4321, start),
        (system, "alice", "cmd.exe", "0x123", start + timedelta(minutes=15)),
        (start + timedelta(minutes=15)).timestamp(),
    )
    participant = ActivityGeneratorStateParticipant(generator)
    seal = participant.prepare_checkpoint(0)

    restored = _activity_generator_for_checkpoint(start=start, end=end, system=system)
    restored_participant = ActivityGeneratorStateParticipant(restored)
    restored_participant.restore_checkpoint(seal.head.payload, ())

    assert restored_participant.prepare_checkpoint(1).head.payload == seal.head.payload
    restored_finalizer = restored._foreground_process_finalizers.get((system.hostname, 4321, start))
    assert restored_finalizer is not None
    assert restored_finalizer[0] is system


def test_activity_head_rejects_deferred_close_journals() -> None:
    """Until their explicit schema is installed, deferred closures must fail the barrier."""

    start = datetime(2026, 8, 16, 12, 0, tzinfo=UTC)
    system = System(
        hostname="WS-01",
        ip="10.0.0.10",
        os="Windows 11",
        type="workstation",
    )
    generator = _activity_generator_for_checkpoint(
        start=start,
        end=start + timedelta(days=2),
        system=system,
    )
    generator._pending_ssh_session_closures.append(object())

    with pytest.raises(CheckpointError, match="_pending_ssh_session_closures"):
        ActivityGeneratorStateParticipant(generator).prepare_checkpoint(0)


def test_activity_head_classifies_every_retention_audited_mutable_field() -> None:
    """Every AST-audited mutable field must have one checkpoint strategy."""

    participant_fields = ActivityGeneratorStateParticipant.checkpoint_state_fields
    names = [field.name for field in participant_fields]

    assert len(names) == len(set(names))
    assert {policy.field_name for policy in ACTIVITY_GENERATOR_MUTABLE_RETENTION_POLICIES} <= set(
        names
    )
    assert any(
        field.name == "_email_artifact_manifest_spool"
        and field.disposition == "immutable-incremental-segments"
        for field in participant_fields
    )
    generator = _activity_generator_for_checkpoint(
        start=datetime(2026, 8, 16, 12, 0, tzinfo=UTC),
        end=datetime(2026, 8, 18, 12, 0, tzinfo=UTC),
        system=System(
            hostname="WS-01",
            ip="10.0.0.10",
            os="Windows 11",
            type="workstation",
        ),
    )
    for name in ("_dns_cache", "_recent_connection_tuples", "_foreground_process_finalizers"):
        assert_complete_owner_inventory(
            getattr(generator, name),
            EXPIRING_INDEX_CHECKPOINT_FIELDS,
            owner_name=name,
        )


def test_generation_engine_rebuilds_compiled_deployment_registry_after_restore() -> None:
    """The immutable deployment registry is recompiled before checkpoint hydration."""

    assert any(
        field.name == "deployment_registry" and field.disposition == "deterministically-rebuilt"
        for field in GENERATION_ENGINE_CHECKPOINT_FIELDS
    )


def _runtime_artifact_descriptor(ordinal: int) -> RuntimeArtifactDescriptor:
    return RuntimeArtifactDescriptor(
        hostname="WS-01",
        principal="alice",
        platform="windows",
        user_profile_id="profile:WS-01:alice",
        application_profile_id="runtime-files:WS-01:alice",
        application_id="runtime-filesystem",
        family="dropped-executable",
        source_object_id=f"storyline:payload:{ordinal}",
        native_path=rf"C:\Windows\Temp\payload-{ordinal}.exe",
        file_object_id=f"attack-payload:{ordinal}",
        content_version=1,
        artifact_version=1,
        size_bytes=1_024 + ordinal,
        mime_type="application/vnd.microsoft.portable-executable",
        seed_ref=f"attack-payload:{ordinal}:v1",
        executable=True,
        architecture="x64",
    )


def _commit_artifact_token(
    registry: LocalArtifactVersionRegistry,
    token: LocalArtifactPublishToken,
) -> None:
    with registry.prepared_publication(token) as publication:
        publication.commit()


def test_local_artifact_head_restores_live_payloads_retention_leases_and_allocators() -> None:
    """The bounded head should preserve exact future registry authority and topology."""

    start = datetime(2026, 8, 16, 12, 0, tzinfo=UTC)
    registry = LocalArtifactVersionRegistry(
        capacity=8,
        retention=timedelta(hours=1),
        shard_count=2,
    )
    manager = RuntimeContentIdentityManager(registry)
    descriptors = tuple(_runtime_artifact_descriptor(ordinal) for ordinal in range(1, 4))
    tokens = (
        manager.prepare_publication(descriptors[0], start),
        manager.prepare_publication(
            descriptors[1],
            start,
            lease_owner="process:4242",
            lease_until=start + timedelta(hours=2),
        ),
        manager.prepare_publication(descriptors[2], start + timedelta(minutes=30)),
    )
    for token in tokens:
        _commit_artifact_token(registry, token)

    assert manager.advance_watermark(start + timedelta(hours=1)) == (
        tokens[0].record.artifact.artifact_version_id,
    )
    participant = LocalArtifactVersionRegistryParticipant(registry)
    seal = participant.prepare_checkpoint(0)

    restored_registry = LocalArtifactVersionRegistry(
        capacity=8,
        retention=timedelta(hours=1),
        shard_count=2,
    )
    restored_participant = LocalArtifactVersionRegistryParticipant(restored_registry)
    restored_participant.restore_checkpoint(seal.head.payload, ())
    restored_manager = RuntimeContentIdentityManager(restored_registry)

    original_census = manager.census()
    restored_census = restored_manager.census()
    assert (
        restored_census.live_versions,
        restored_census.leased_versions,
        restored_census.active_leases,
        restored_census.pending_expiry,
        restored_census.prepared_publications,
        restored_census.claimed_publications,
        restored_census.reserved_slots,
    ) == (
        original_census.live_versions,
        original_census.leased_versions,
        original_census.active_leases,
        original_census.pending_expiry,
        original_census.prepared_publications,
        original_census.claimed_publications,
        original_census.reserved_slots,
    )
    for descriptor in descriptors[1:]:
        assert restored_manager.resolve_record(
            descriptor.hostname,
            descriptor.principal,
            descriptor.native_path,
            descriptor.platform,
        ) == manager.resolve_record(
            descriptor.hostname,
            descriptor.principal,
            descriptor.native_path,
            descriptor.platform,
        )
    assert restored_participant.prepare_checkpoint(1).head.payload == seal.head.payload
    assert restored_registry.release_lease(
        tokens[1].record.artifact.artifact_version_id,
        "process:4242",
    )
    assert (
        restored_manager.resolve_record(
            descriptors[1].hostname,
            descriptors[1].principal,
            descriptors[1].native_path,
            descriptors[1].platform,
        )
        is None
    )


def test_local_artifact_head_rejects_prepared_publication() -> None:
    """A checkpoint barrier must not capture an uncommitted artifact capability."""

    start = datetime(2026, 8, 16, 12, 0, tzinfo=UTC)
    registry = LocalArtifactVersionRegistry(capacity=4)
    token = RuntimeContentIdentityManager(registry).prepare_publication(
        _runtime_artifact_descriptor(1),
        start,
    )

    with pytest.raises(CheckpointError, match="retains transient state"):
        LocalArtifactVersionRegistryParticipant(registry).prepare_checkpoint(0)
    assert registry.cancel_prepared(token)


def test_network_runtime_head_round_trips_points_transports_and_freshness() -> None:
    """Hydration should rebuild bounded network authority without heap snapshots."""

    started = datetime(2026, 1, 1, tzinfo=UTC)
    state = StateManager()
    runtime = NetworkTransactionRuntime(
        state_manager=state,
        cryptographic_material=CryptographicMaterialRegistry(),
        window_start=started,
        window_end=started + timedelta(days=2),
    )
    runtime.set_point(
        NetworkRuntimePointFamily.DIRECT_DNS_TTL,
        ("client", "example.test"),
        {"ttl": 300, "answers": ["10.0.0.20"]},
        expires_at=started + timedelta(hours=8),
    )
    runtime.set_point(
        NetworkRuntimePointFamily.TLS_SERVER_NAME,
        "10.0.0.20",
        "example.test",
        expires_at=started + timedelta(hours=2),
    )
    runtime.delete_point(NetworkRuntimePointFamily.TLS_SERVER_NAME, "10.0.0.20")

    lease_opened_at = started + timedelta(minutes=10)
    lease_occurrence_id = _network_transport_occurrence_stable_id(
        "checkpoint-transport",
        src_ip="10.0.0.10",
        src_port=50_000,
        dst_ip="10.0.0.20",
        dst_port=443,
        protocol="tcp",
        opened_at=lease_opened_at,
    )
    lease = NetworkTransportLease(
        intent_stable_id="checkpoint-transport",
        src_ip="10.0.0.10",
        src_port=50_000,
        dst_ip="10.0.0.20",
        dst_port=443,
        protocol="tcp",
        opened_at=lease_opened_at,
        closed_at=started + timedelta(hours=3),
        occurrence_stable_id=lease_occurrence_id,
        automatic=False,
    )
    record = _TransportLeaseRecord(
        lease=lease,
        preparation_id=7,
        candidate_inspections=3,
        adaptive_reuse=True,
        committed=True,
    )
    freshness_deadline = started + timedelta(days=1, hours=3)
    with runtime._lock:
        runtime._insert_transport_record_locked(record)
        runtime._transport_lease_deadlines.replace(
            lease.occurrence_stable_id,
            (lease.closed_at, 1, lease.occurrence_stable_id),
        )
        runtime._transport_freshness[lease.tuple_key] = lease.closed_at
        runtime._transport_freshness_deadlines.replace(
            lease.tuple_key,
            (freshness_deadline, 1, lease.tuple_key),
        )
        runtime._live_transport_leases = 1
        runtime._next_preparation_id = 8
        runtime._next_transport_ordinal = 2
        runtime._transport_state_xor ^= runtime._state_component(
            "network-transport-lease-v1",
            _transport_lease_digest_value(lease),
        )
        runtime._transport_state_xor ^= runtime._state_component(
            "network-transport-freshness-v1",
            (lease.tuple_key, lease.closed_at),
        )

    seal = NetworkTransactionRuntimeParticipant(runtime).prepare_checkpoint(0)
    expected_digest = runtime.state_digest()
    restored = NetworkTransactionRuntime(
        state_manager=StateManager(),
        cryptographic_material=CryptographicMaterialRegistry(),
        window_start=started,
        window_end=started + timedelta(days=2),
    )
    NetworkTransactionRuntimeParticipant(restored).restore_checkpoint(seal.head.payload, ())

    assert restored.state_digest() == expected_digest
    assert restored.get_point(
        NetworkRuntimePointFamily.DIRECT_DNS_TTL,
        ("client", "example.test"),
    ) == {"ttl": 300, "answers": ["10.0.0.20"]}
    assert not restored.transport_tuple_interval_available(
        src_ip=lease.src_ip,
        src_port=lease.src_port,
        dst_ip=lease.dst_ip,
        dst_port=lease.dst_port,
        protocol=lease.protocol,
        opened_at=started + timedelta(minutes=30),
        closed_at=started + timedelta(hours=1),
    )
    assert restored.census().live_transport_leases == 1
    page = restored.advance_watermark_page(started + timedelta(hours=4))
    assert not page.has_more
    assert restored.census().live_transport_leases == 0
    assert restored.census().retained_transport_freshness == 1


def test_network_runtime_head_rejects_open_preparation() -> None:
    """A network preparation capability cannot cross a checkpoint barrier."""

    started = datetime(2026, 1, 1, tzinfo=UTC)
    runtime = NetworkTransactionRuntime(
        state_manager=StateManager(),
        cryptographic_material=CryptographicMaterialRegistry(),
        window_start=started,
        window_end=started + timedelta(days=1),
    )
    preparation = runtime.begin(
        owner_rng=random.Random(5),
        stable_id="checkpoint-open-preparation",
        linearization_time=started,
    )

    with pytest.raises(CheckpointError, match="_open_preparations"):
        NetworkTransactionRuntimeParticipant(runtime).prepare_checkpoint(0)

    preparation.cancel()


def test_network_runtime_head_rejects_modified_semantic_row() -> None:
    """The participant digest should reject a modified but structurally valid row."""

    started = datetime(2026, 1, 1, tzinfo=UTC)
    runtime = NetworkTransactionRuntime(
        state_manager=StateManager(),
        cryptographic_material=CryptographicMaterialRegistry(),
        window_start=started,
        window_end=started + timedelta(days=1),
    )
    runtime.set_point(
        NetworkRuntimePointFamily.DIRECT_DNS_TTL,
        "example.test",
        300,
        expires_at=started + timedelta(hours=2),
    )
    seal = NetworkTransactionRuntimeParticipant(runtime).prepare_checkpoint(0)
    modified = loads(seal.head.payload)
    assert isinstance(modified, dict)
    points = modified["points"]
    assert isinstance(points, list)
    points[0][3] = 301
    restored = NetworkTransactionRuntime(
        state_manager=StateManager(),
        cryptographic_material=CryptographicMaterialRegistry(),
        window_start=started,
        window_end=started + timedelta(days=1),
    )

    with pytest.raises(CheckpointCorruptionError, match="state digest changed"):
        NetworkTransactionRuntimeParticipant(restored).restore_checkpoint(dumps(modified), ())


def test_cryptographic_material_uses_only_new_identity_segments() -> None:
    """Material checkpoints should rebuild values while sealing only new identities."""

    registry = CryptographicMaterialRegistry()
    participant = CryptographicMaterialParticipant(registry)
    authority = registry.resolve_authority(
        subject_name="CN=Checkpoint Root",
        issuer_name="CN=Checkpoint Root",
        key_type="ecdsa",
        key_size=256,
    )
    certificate = registry.resolve_certificate(
        backend_identity="checkpoint-backend",
        subject_name="CN=checkpoint.example.test",
        issuer_name="CN=Checkpoint Root",
        not_valid_before=1_700_000_000,
        not_valid_after=1_800_000_000,
        key_type="ecdsa",
        key_size=256,
        signature_algorithm="ecdsa-with-SHA256",
        san_dns=("checkpoint.example.test",),
    )
    dkim = registry.resolve_dkim_key("example.test", "selector-a")

    first = participant.prepare_checkpoint(0)
    assert len(first.segments) == 1
    participant.checkpoint_committed(0)
    registry.public_key_spki("second-key", key_type="rsa", key_size=2048)
    second = participant.prepare_checkpoint(1)
    assert len(second.segments) == 1
    assert second.segments[0].record_count == 1
    participant.checkpoint_committed(1)

    restored = CryptographicMaterialRegistry()
    restored_participant = CryptographicMaterialParticipant(restored)
    restored_participant.restore_checkpoint(
        second.head.payload,
        (first.segments[0].payload, second.segments[0].payload),
    )

    assert restored.state_digest() == registry.state_digest()
    assert (
        restored.resolve_authority(
            subject_name="CN=Checkpoint Root",
            issuer_name="CN=Checkpoint Root",
            key_type="ecdsa",
            key_size=256,
        )
        == authority
    )
    assert (
        restored.resolve_certificate(
            backend_identity="checkpoint-backend",
            subject_name="CN=checkpoint.example.test",
            issuer_name="CN=Checkpoint Root",
            not_valid_before=1_700_000_000,
            not_valid_after=1_800_000_000,
            key_type="ecdsa",
            key_size=256,
            signature_algorithm="ecdsa-with-SHA256",
            san_dns=("checkpoint.example.test",),
        )
        == certificate
    )
    assert restored.resolve_dkim_key("example.test", "selector-a") == dkim
    unchanged = restored_participant.prepare_checkpoint(2)
    assert not unchanged.segments


def test_tls_rsa_identities_round_trip_without_prime_search(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def prohibit_prime_search(_identity: str, _bits: int) -> int:
        pytest.fail("modeled TLS should not search for RSA primes")

    def resolve_material(
        registry: CryptographicMaterialRegistry,
    ) -> tuple[CertificateAuthorityMaterial, CertificateIdentityPlan]:
        authority = registry.resolve_authority(
            subject_name="CN=Metadata Checkpoint Root",
            issuer_name="CN=Metadata Checkpoint Root",
            key_type="rsa",
            key_size=2048,
        )
        certificate = registry.resolve_certificate(
            backend_identity="metadata-checkpoint-backend",
            subject_name="CN=metadata-checkpoint.example.test",
            issuer_name=authority.subject_name,
            not_valid_before=1_700_000_000,
            not_valid_after=1_800_000_000,
            key_type="rsa",
            key_size=4096,
            signature_algorithm="sha256WithRSAEncryption",
            san_dns=("metadata-checkpoint.example.test",),
        )
        return authority, certificate

    monkeypatch.setattr(rsa_material, "_deterministic_rsa_prime", prohibit_prime_search)
    registry = CryptographicMaterialRegistry()
    participant = CryptographicMaterialParticipant(registry)
    with generation_seed_scope(3246):
        expected = resolve_material(registry)
        seal = participant.prepare_checkpoint(0)
        participant.checkpoint_committed(0)

    restored = CryptographicMaterialRegistry()
    restored_participant = CryptographicMaterialParticipant(restored)
    with generation_seed_scope(3246):
        restored_participant.restore_checkpoint(
            seal.head.payload, tuple(segment.payload for segment in seal.segments)
        )
        assert resolve_material(restored) == expected
        assert restored.state_digest() == registry.state_digest()
        assert not restored_participant.prepare_checkpoint(1).segments


def test_tls_rsa_checkpoint_without_derivation_field_continues_legacy() -> None:
    # Captured from the schema-1 writer at 89b3157a with generation seed 3247.
    old_head = dumps(
        {
            "capacity": 100_000,
            "next_preparation_id": 1,
            "schema_version": "1",
            "state_digest": "cc4bf5e2e923fa933cd5b12e7a393b0266d223b988eb31f1498a399c9c3fae74",
        }
    )
    public_key = ("certificate:old.example.test:CN=old.example.test", "rsa", 2048)
    certificate = (
        "old.example.test",
        "CN=old.example.test",
        "CN=Legacy Checkpoint Root",
        1_700_000_000,
        1_800_000_000,
        "rsa",
        2048,
        "sha256WithRSAEncryption",
        ("old.example.test",),
        False,
        True,
        False,
    )
    old_segment = dumps(
        {
            "dkim": [],
            "points": [
                [encode_state_value(("public_key", public_key)), encode_state_value((1, True))],
                [encode_state_value(("certificate", certificate)), encode_state_value((1, True))],
            ],
            "schema_version": "1",
        }
    )

    def fingerprint(registry: CryptographicMaterialRegistry, hostname: str) -> str:
        return registry.resolve_certificate(
            backend_identity=hostname,
            subject_name=f"CN={hostname}",
            issuer_name="CN=Legacy Checkpoint Root",
            not_valid_before=1_700_000_000,
            not_valid_after=1_800_000_000,
            key_type="rsa",
            key_size=2048,
            signature_algorithm="sha256WithRSAEncryption",
            san_dns=(hostname,),
        ).fingerprint

    restored = CryptographicMaterialRegistry()
    participant = CryptographicMaterialParticipant(restored)
    with generation_seed_scope(3247):
        participant.restore_checkpoint(old_head, (old_segment,))
        assert (
            fingerprint(restored, "old.example.test") == "bb754f2804ce89305c83bffd26218a9a9f5ea22a"
        )
        new_fingerprint = fingerprint(restored, "new.example.test")
        assert new_fingerprint == "cc84c84c3ca984caa0efdfcf7a47d59e62c39f7a"
        continued = participant.prepare_checkpoint(1)
        participant.checkpoint_committed(1)

    reopened = CryptographicMaterialRegistry()
    reopened_participant = CryptographicMaterialParticipant(reopened)
    with generation_seed_scope(3247):
        reopened_participant.restore_checkpoint(
            continued.head.payload,
            (old_segment, *(segment.payload for segment in continued.segments)),
        )
        assert fingerprint(reopened, "new.example.test") == new_fingerprint
        assert reopened.state_digest() == restored.state_digest()


def test_cryptographic_material_rejects_prepared_overlay() -> None:
    """A sealed TLS overlay cannot cross a checkpoint barrier."""

    registry = CryptographicMaterialRegistry()
    participant = CryptographicMaterialParticipant(registry)
    preparation = registry.begin_tls_preparation()
    preparation.public_key_spki("prepared-key", key_type="ecdsa", key_size=256)
    preparation.seal()

    with pytest.raises(CheckpointError, match="_tls_point_reservations"):
        participant.prepare_checkpoint(0)

    assert preparation.cancel()


@pytest.mark.parametrize("ordered_response", [False, True])
def test_http_channel_head_round_trips_open_transport_and_reuses_it(ordered_response: bool) -> None:
    """HTTP hydration should rebuild packed sidecar indexes against shared authority."""

    started = datetime(2026, 1, 1, tzinfo=UTC)
    ended = started + timedelta(days=1)
    registry = ApplicationChannelRegistry(window_start=started, window_end=ended)
    manager = HttpApplicationChannelManager(
        window_start=started,
        window_end=ended,
        registry=registry,
    )
    affinity = HttpChannelAffinity.from_request(
        src_ip="10.0.0.10",
        dst_ip="203.0.113.20",
        dst_port=443,
        http_host="checkpoint.example.test",
        user_agent="Mozilla/5.0",
        transport_security="tls",
    )
    initial_frontier = started + timedelta(seconds=20) if ordered_response else None
    prepared = manager.prepare_open_transport(
        affinity,
        transport_id="checkpoint-http-transport",
        zeek_uid="CHECKPOINT-UID",
        conn_id="checkpoint-conn",
        src_port=50_001,
        opened_at=started,
        closes_at=started + timedelta(minutes=30),
        initial_request_time=started + timedelta(seconds=1),
        orig_budget=1_000,
        resp_budget=10_000,
        initial_response_available_at=initial_frontier,
    )
    assert prepared is not None
    with manager.prepared_admission(prepared) as admission:
        transport = admission.commit_no_fail().result
    del admission
    application_seal = ApplicationChannelRegistryParticipant(registry).prepare_checkpoint(0)
    http_seal = HttpApplicationChannelParticipant(manager).prepare_checkpoint(0)
    assert not http_seal.segments

    restored_registry = ApplicationChannelRegistry(window_start=started, window_end=ended)
    ApplicationChannelRegistryParticipant(restored_registry).restore_checkpoint(
        application_seal.head.payload,
        (),
    )
    restored = HttpApplicationChannelManager(
        window_start=started,
        window_end=ended,
        registry=restored_registry,
    )
    HttpApplicationChannelParticipant(restored).restore_checkpoint(http_seal.head.payload, ())

    assert restored.get_transport(transport.channel_id) == transport
    reuse = restored.prepare_reuse(
        affinity,
        requested_at=started + timedelta(seconds=10),
        request_body_bytes=20,
        response_body_bytes=200,
        response_span=timedelta(milliseconds=50) if ordered_response else None,
    )
    assert reuse is not None
    with restored.prepared_admission(reuse) as admission:
        reused = admission.commit_no_fail().result
    assert reused.channel_id == transport.channel_id
    if initial_frontier is not None:
        assert reused.canonical_request_time < initial_frontier < reused.canonical_response_time
    shard = next(iter(restored._shards.values()))
    assert_complete_owner_inventory(
        shard,
        HTTP_TRANSPORT_SHARD_CHECKPOINT_FIELDS,
        owner_name="http-transport-shard",
    )
    assert_complete_owner_inventory(
        shard.transports,
        HTTP_PACKED_TRANSPORT_STORE_CHECKPOINT_FIELDS,
        owner_name="http-packed-transport-store",
    )


def test_http_channel_head_rejects_prepared_admission() -> None:
    """A coupled HTTP/application admission cannot cross the barrier."""

    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = ApplicationChannelRegistry(
        window_start=started,
        window_end=started + timedelta(days=1),
    )
    manager = HttpApplicationChannelManager(
        window_start=started,
        window_end=started + timedelta(days=1),
        registry=registry,
    )
    affinity = HttpChannelAffinity.from_request(
        src_ip="10.0.0.10",
        dst_ip="203.0.113.20",
        dst_port=80,
        http_host="checkpoint.example.test",
    )
    token = manager.prepare_open_transport(
        affinity,
        transport_id="checkpoint-http-prepared",
        zeek_uid="CHECKPOINT-PREPARED",
        conn_id="checkpoint-prepared",
        src_port=50_002,
        opened_at=started,
        closes_at=started + timedelta(minutes=5),
        initial_request_time=started + timedelta(seconds=1),
        orig_budget=1_000,
        resp_budget=10_000,
    )
    assert token is not None

    with pytest.raises(CheckpointError, match="_prepared_admissions"):
        HttpApplicationChannelParticipant(manager).prepare_checkpoint(0)

    assert manager.cancel_prepared_admission(token)


def test_proxy_channel_head_round_trips_open_tunnel_and_reuses_it() -> None:
    """Proxy hydration should rebuild channel, affinity, origin, and expiry routes."""

    started = datetime(2026, 1, 1, tzinfo=UTC)
    ended = started + timedelta(days=1)
    registry = ApplicationChannelRegistry(window_start=started, window_end=ended)
    manager = ExplicitProxyChannelManager(
        window_start=started,
        window_end=ended,
        registry=registry,
        shard_count=registry.shard_count,
    )
    affinity = ExplicitProxyChannelAffinity(
        client_ip="10.0.0.10",
        proxy_ip="10.0.3.10",
        proxy_port=8080,
        origin_host="checkpoint.example.test",
        origin_ip="203.0.113.20",
        origin_port=443,
        user_agent="Mozilla/5.0",
        auth_identity="EXAMPLE\\Alice",
        policy_id="checkpoint-policy",
    )
    opened = manager.open_tunnel(
        affinity,
        client_transport_id="checkpoint-client-transport",
        origin_transport_id="checkpoint-origin-transport",
        client_zeek_uid="CHECKPOINT-CLIENT",
        origin_zeek_uid="CHECKPOINT-ORIGIN",
        tunnel_group_id="checkpoint-tunnel-group",
        client_source_port=50_010,
        origin_source_port=40_010,
        opened_at=started,
        closes_at=started + timedelta(minutes=30),
        setup_started_at=started + timedelta(milliseconds=10),
        setup_completed_at=started + timedelta(milliseconds=30),
        setup_request_wire_bytes=120,
        setup_response_wire_bytes=240,
        planned_request_count=2,
        aggregate_request_wire_bytes=1_000,
        aggregate_response_wire_bytes=5_000,
    )
    assert opened is not None
    application_seal = ApplicationChannelRegistryParticipant(registry).prepare_checkpoint(0)
    proxy_seal = ExplicitProxyChannelParticipant(manager).prepare_checkpoint(0)

    restored_registry = ApplicationChannelRegistry(window_start=started, window_end=ended)
    ApplicationChannelRegistryParticipant(restored_registry).restore_checkpoint(
        application_seal.head.payload,
        (),
    )
    restored = ExplicitProxyChannelManager(
        window_start=started,
        window_end=ended,
        registry=restored_registry,
        shard_count=restored_registry.shard_count,
    )
    ExplicitProxyChannelParticipant(restored).restore_checkpoint(proxy_seal.head.payload, ())

    assert restored.get_tunnel(opened.tunnel.channel_id) == opened.tunnel
    reused = restored.reserve_request(
        affinity,
        requested_at=started + timedelta(seconds=1),
        completed_at=started + timedelta(seconds=2),
        request_wire_bytes=100,
        response_wire_bytes=500,
    )
    assert reused is not None
    assert reused.tunnel.channel_id == opened.tunnel.channel_id
    shard = next(iter(restored._shards.values()))
    assert_complete_owner_inventory(
        shard,
        PROXY_SIDECAR_SHARD_CHECKPOINT_FIELDS,
        owner_name="proxy-sidecar-shard",
    )
    assert_complete_owner_inventory(
        shard.tunnels,
        PROXY_PACKED_TUNNEL_STORE_CHECKPOINT_FIELDS,
        owner_name="proxy-packed-tunnel-store",
    )


def test_proxy_channel_head_rejects_prepared_admission() -> None:
    """A coupled proxy/application admission cannot cross the barrier."""

    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = ApplicationChannelRegistry(
        window_start=started,
        window_end=started + timedelta(days=1),
    )
    manager = ExplicitProxyChannelManager(
        window_start=started,
        window_end=started + timedelta(days=1),
        registry=registry,
        shard_count=registry.shard_count,
    )
    affinity = ExplicitProxyChannelAffinity(
        client_ip="10.0.0.10",
        proxy_ip="10.0.3.10",
        proxy_port=8080,
        origin_host="checkpoint.example.test",
        origin_ip="203.0.113.20",
        origin_port=443,
        user_agent="Mozilla/5.0",
        auth_identity="",
        policy_id="checkpoint-policy",
    )
    token = manager.prepare_open_tunnel(
        affinity,
        client_transport_id="checkpoint-prepared-client",
        origin_transport_id="checkpoint-prepared-origin",
        client_zeek_uid="CHECKPOINT-PREPARED-CLIENT",
        origin_zeek_uid="CHECKPOINT-PREPARED-ORIGIN",
        tunnel_group_id="checkpoint-prepared-group",
        client_source_port=50_011,
        origin_source_port=40_011,
        opened_at=started,
        closes_at=started + timedelta(minutes=5),
        setup_started_at=started + timedelta(milliseconds=10),
        setup_completed_at=started + timedelta(milliseconds=30),
        setup_request_wire_bytes=120,
        setup_response_wire_bytes=240,
        planned_request_count=1,
        aggregate_request_wire_bytes=1_000,
        aggregate_response_wire_bytes=5_000,
    )
    assert token is not None

    with pytest.raises(CheckpointError, match="_prepared_admissions"):
        ExplicitProxyChannelParticipant(manager).prepare_checkpoint(0)

    assert manager.cancel_prepared_admission(token)


def test_ssh_channel_head_round_trips_open_session_and_active_operation() -> None:
    """SSH hydration should rebuild packed sessions, children, routes, and expiry."""

    started = datetime(2026, 1, 1, tzinfo=UTC)
    ended = started + timedelta(days=1)
    registry = ApplicationChannelRegistry(window_start=started, window_end=ended)
    manager = SshApplicationChannelManager(
        application_registry=registry,
        window_start=started,
        window_end=ended,
    )
    closes_at = started + timedelta(minutes=30)
    affinity = SshChannelAffinity(
        client_identity="client.example.test",
        client_session_object_id="checkpoint-client-session",
        server_identity="server.example.test",
        server_session_object_id="checkpoint-server-session",
        principal="checkpoint-user",
        auth_method="publickey",
    )
    source_process = SshProcessHold(
        hostname=affinity.client_identity,
        pid=40_001,
        process_object_id="checkpoint-ssh-client-process",
        session_object_id=affinity.client_session_object_id,
        principal="checkpoint-local-user",
        started_at=started,
        required_until=closes_at,
    )
    receiver_process = SshProcessHold(
        hostname=affinity.server_identity,
        pid=40_002,
        process_object_id="checkpoint-sshd-process",
        session_object_id=affinity.server_session_object_id,
        principal=affinity.principal,
        started_at=started,
        required_until=closes_at,
    )
    transport = SshTransportPlan(
        transport_id="checkpoint-ssh-transport",
        zeek_uid="CHECKPOINT-SSH",
        conn_id="checkpoint-ssh-connection",
        source_ip="10.0.0.10",
        server_ip="10.0.0.20",
        source_port=50_022,
        server_port=22,
        opened_at=started + timedelta(seconds=1),
        closes_at=closes_at,
        receiver_process=receiver_process,
        source_process=source_process,
    )
    binding = SshSessionBinding(
        hostname=affinity.server_identity,
        logon_id="0x00000042",
        session_object_id=affinity.server_session_object_id,
        lifecycle_group_id="checkpoint-ssh-lifecycle",
        principal=affinity.principal,
        ready_at=started + timedelta(seconds=2),
    )
    session = manager.open_session(
        affinity,
        transport=transport,
        binding=binding,
        idle_timeout=timedelta(minutes=10),
        initiator_budget=10_000,
        responder_budget=20_000,
        operation_budget=4,
    )
    operation = manager.reserve_operation(
        session,
        kind=SshOperationKind.EXEC,
        semantic_operation_id="checkpoint-command",
        started_at=started + timedelta(seconds=3),
        ended_at=started + timedelta(seconds=4),
        initiator_bytes=100,
        responder_bytes=200,
    )
    application_seal = ApplicationChannelRegistryParticipant(registry).prepare_checkpoint(0)
    ssh_seal = SshApplicationChannelParticipant(manager).prepare_checkpoint(0)

    restored_registry = ApplicationChannelRegistry(window_start=started, window_end=ended)
    ApplicationChannelRegistryParticipant(restored_registry).restore_checkpoint(
        application_seal.head.payload,
        (),
    )
    restored = SshApplicationChannelManager(
        application_registry=restored_registry,
        window_start=started,
        window_end=ended,
    )
    SshApplicationChannelParticipant(restored).restore_checkpoint(ssh_seal.head.payload, ())

    assert restored.session_view(session.channel_id) == session
    assert restored.operation_lease(operation.operation_id) == operation
    assert restored.finalize_operation(operation.operation_id)
    assert (
        restored.close_session(
            session.channel_id,
            closed_at=started + timedelta(seconds=5),
            reason="checkpoint-test",
        )
        is not None
    )
    shard = next(iter(manager._shards.values()))
    assert_complete_owner_inventory(
        shard,
        SSH_SIDECAR_SHARD_CHECKPOINT_FIELDS,
        owner_name="ssh-sidecar-shard",
    )
    assert_complete_owner_inventory(
        shard.sessions,
        SSH_PACKED_SESSION_STORE_CHECKPOINT_FIELDS,
        owner_name="ssh-packed-session-store",
    )
    assert_complete_owner_inventory(
        shard.operations,
        SSH_PACKED_OPERATION_STORE_CHECKPOINT_FIELDS,
        owner_name="ssh-packed-operation-store",
    )
    route = next(item for item in manager._operation_routes if item is not None)
    assert_complete_owner_inventory(
        route,
        SSH_OPERATION_ROUTE_CHECKPOINT_FIELDS,
        owner_name="ssh-operation-route",
    )


def test_ssh_channel_head_rejects_prepared_admission_state() -> None:
    """Prepared SSH capability state cannot cross the checkpoint barrier."""

    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = ApplicationChannelRegistry(
        window_start=started,
        window_end=started + timedelta(days=1),
    )
    manager = SshApplicationChannelManager(
        application_registry=registry,
        window_start=started,
        window_end=started + timedelta(days=1),
    )
    manager._prepared_admissions[1] = object()  # type: ignore[assignment]

    with pytest.raises(CheckpointError, match="_prepared_admissions"):
        SshApplicationChannelParticipant(manager).prepare_checkpoint(0)


def test_smb_channel_head_round_trips_reusable_session_and_sensor_view() -> None:
    """SMB hydration should rebuild open session/tree state and exact sensor views."""

    started = datetime(2026, 1, 1, tzinfo=UTC)
    ended = started + timedelta(days=1)
    closes_at = started + timedelta(hours=1)
    registry = ApplicationChannelRegistry(window_start=started, window_end=ended)
    manager = SmbApplicationChannelManager(
        application_registry=registry,
        window_start=started,
        window_end=ended,
    )
    affinity = SmbChannelAffinity(
        client_identity="CLIENT01",
        client_ip="10.0.0.10",
        client_session="0x1001",
        server_identity="FILE01",
        server_ip="10.0.0.20",
        principal="EXAMPLE\\analyst",
        auth_protocol="Kerberos",
        account_scope="EXAMPLE",
        dialect="3.1.1",
        signing_policy="required",
        encryption_policy="off",
        server_policy="windows:file-server",
        share_policy="disk:standard",
        client_access="windows_native",
    )
    traffic = NetworkTrafficLedger(
        orig=DirectionalTrafficLedger(payload_bytes=100, packets=4, ip_bytes=260),
        resp=DirectionalTrafficLedger(payload_bytes=200, packets=4, ip_bytes=360),
    )
    plan = NetworkTransactionPlan(
        stable_id="checkpoint-smb-transport",
        hostname="file01.example.test",
        outcome="success",
        phase_times=(("attempt", started), ("close", closes_at)),
        started_at=started,
        closed_at=closes_at,
        src_ip="10.0.0.10",
        src_port=50_445,
        dst_ip="10.0.0.20",
        dst_port=445,
        protocol="tcp",
        service="smb",
        zeek_uid="CHECKPOINT-SMB",
        conn_id="checkpoint-smb-connection",
        duration=timedelta(hours=1).total_seconds(),
        conn_state="SF",
        history="ShADadfF",
        traffic=traffic,
    )
    observation = NetworkSensorObservation(
        sensor_identity="checkpoint-sensor",
        path_role="internal",
        capture_profile="full",
        tuple_view=NetworkTuple("10.0.0.10", 50_445, "10.0.0.20", 445, "tcp"),
        connection_uid="CHECKPOINT-SMB",
        connection_ids=((plan.stable_id, plan.conn_id),),
        file_ids=(),
        local_orig=True,
        local_resp=True,
        observed_start_time=started,
        observed_close_time=closes_at,
        traffic=traffic,
        visible_formats=frozenset({"zeek"}),
        history="ShADadfF",
    )
    lease = manager.open_session(
        affinity,
        transport_plan=plan,
        sensor_observations=(observation,),
        ground_truth_transport_uid=plan.zeek_uid,
        logon_id="0xA1",
        auth_session_ref="checkpoint-smb-auth",
        principal="EXAMPLE\\analyst",
        auth_protocol="kerberos",
        account_scope="EXAMPLE",
        effective_uid=None,
        effective_gid=None,
        client_access="windows_native",
        server_hostname="FILE01",
        client_ip="10.0.0.10",
        lifecycle_group_id=plan.stable_id,
        share_ref="FILE01.Documents",
        semantic_operation_id="checkpoint-operation-1",
        operation_started_at=started + timedelta(milliseconds=100),
        operation_ended_at=started + timedelta(seconds=1),
        operation_initiator_bytes=100,
        operation_responder_bytes=200,
        idle_timeout=timedelta(minutes=15),
        initiator_budget=10_000,
        responder_budget=100_000,
        operation_budget=10,
        operation_completes_immediately=True,
    )
    expected = manager.session_view(lease.channel_id)
    application_seal = ApplicationChannelRegistryParticipant(registry).prepare_checkpoint(0)
    smb_seal = SmbApplicationChannelParticipant(manager).prepare_checkpoint(0)

    restored_registry = ApplicationChannelRegistry(window_start=started, window_end=ended)
    ApplicationChannelRegistryParticipant(restored_registry).restore_checkpoint(
        application_seal.head.payload,
        (),
    )
    restored = SmbApplicationChannelManager(
        application_registry=restored_registry,
        window_start=started,
        window_end=ended,
    )
    SmbApplicationChannelParticipant(restored).restore_checkpoint(smb_seal.head.payload, ())

    assert restored.session_view(lease.channel_id) == expected
    reuse = restored.reserve_reuse(
        affinity,
        share_ref="file01.documents",
        semantic_operation_id="checkpoint-operation-2",
        requested_at=started + timedelta(seconds=2),
        required_until=started + timedelta(seconds=3),
        initiator_bytes=110,
        responder_bytes=220,
    ).lease
    assert reuse is not None
    assert reuse.reused_session
    assert restored.finalize_operation(reuse)
    shard = next(iter(restored._shards.values()))
    assert_complete_owner_inventory(
        shard,
        SMB_SIDECAR_SHARD_CHECKPOINT_FIELDS,
        owner_name="smb-sidecar-shard",
    )
    assert_complete_owner_inventory(
        shard.sessions,
        SMB_SESSION_STORE_CHECKPOINT_FIELDS,
        owner_name="smb-session-store",
    )
    record = next(iter(shard.sessions.values()))
    assert_complete_owner_inventory(
        record,
        SMB_SESSION_RECORD_CHECKPOINT_FIELDS,
        owner_name="smb-session-record",
    )


def test_smb_channel_head_rejects_prepared_admission_state() -> None:
    """Prepared SMB capability state cannot cross the checkpoint barrier."""

    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = ApplicationChannelRegistry(
        window_start=started,
        window_end=started + timedelta(days=1),
    )
    manager = SmbApplicationChannelManager(
        application_registry=registry,
        window_start=started,
        window_end=started + timedelta(days=1),
    )
    manager._prepared_admissions[1] = object()  # type: ignore[assignment]

    with pytest.raises(CheckpointError, match="_prepared_admissions"):
        SmbApplicationChannelParticipant(manager).prepare_checkpoint(0)


def test_lifecycle_head_round_trips_active_and_closed_entity_authority() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = LifecycleRegistry(shard_count=4)
    session = SessionLifecycleIdentity(
        hostname="host-1",
        object_id="session-1",
        logon_id="0x10001",
        principal="alice",
        session_kind="interactive",
        started_at=started,
    )
    process = ProcessLifecycleIdentity(
        hostname="host-1",
        object_id="process-1",
        pid=4100,
        started_at=started,
        image=r"C:\Windows\System32\cmd.exe",
    )
    registry.register_session(session, action_id="session", transition_id="session:start")
    registry.register_process(
        process,
        token=ProcessTokenIdentity(principal="alice", logon_id="0x10001"),
        membership=LifecycleMembership("session", "session-1", "session-1"),
        action_id="process",
        transition_id="process:start",
    )
    registry.record_dependent(
        process.ref,
        transition_id="process:dependent",
        canonical_time=started.replace(minute=1),
        action_id="dependent",
    )
    registry.add_hold(
        LifecycleHold(
            hold_id="process:hold",
            subject=process.ref,
            acquired_at=started.replace(minute=2),
            hold_until=started.replace(minute=5),
            action_id="hold",
            reason="child output",
        )
    )
    process_ticket = registry.request_close(
        LifecycleCloseBarrier(
            barrier_id="process:barrier",
            subject=process.ref,
            requested_at=started.replace(minute=3),
            authority="generated",
            action_id="process-close",
        ),
        ticket_id="process:ticket",
    )
    registry.close(process_ticket.ticket_id)
    session_ticket = registry.request_close(
        LifecycleCloseBarrier(
            barrier_id="session:barrier",
            subject=session.ref,
            requested_at=started.replace(minute=6),
            authority="generated",
            action_id="session-close",
        ),
        ticket_id="session:ticket",
    )
    registry.close(session_ticket.ticket_id)
    expected_process = registry.get_process("process-1")
    expected_session = registry.get_session("session-1")

    participant = LifecycleRegistryParticipant(registry)
    seal = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    restored_registry = LifecycleRegistry(shard_count=4)
    restored = LifecycleRegistryParticipant(restored_registry)
    restored.restore_checkpoint(seal.head.payload, ())

    assert restored_registry.get_process("process-1") == expected_process
    assert restored_registry.get_session("session-1") == expected_session


def test_lifecycle_head_restores_process_after_bootstrap_parent_aged_out() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = LifecycleRegistry(closed_retention=timedelta(hours=1), shard_count=1)
    session = SessionLifecycleIdentity(
        hostname="host-1",
        object_id="session-1",
        logon_id="0x10001",
        principal="alice",
        session_kind="interactive",
        started_at=started,
    )
    parent = ProcessLifecycleIdentity(
        hostname="host-1",
        object_id="bootstrap-1",
        pid=4000,
        started_at=started,
        image=r"C:\Windows\System32\userinit.exe",
        role="bootstrap_handoff",
    )
    child = ProcessLifecycleIdentity(
        hostname="host-1",
        object_id="explorer-1",
        pid=4001,
        started_at=started + timedelta(seconds=1),
        image=r"C:\Windows\explorer.exe",
        parent_object_id=parent.object_id,
    )
    membership = LifecycleMembership("session", session.object_id, session.object_id)
    registry.register_session(session, action_id="session", transition_id="session:start")
    registry.register_process(
        parent,
        token=ProcessTokenIdentity(principal="alice", logon_id=session.logon_id),
        membership=membership,
        action_id="parent",
        transition_id="parent:start",
    )
    registry.register_process(
        child,
        token=ProcessTokenIdentity(principal="alice", logon_id=session.logon_id),
        membership=membership,
        action_id="child",
        transition_id="child:start",
    )
    for identity, minute in ((parent, 1), (child, 10)):
        ticket = registry.request_close(
            LifecycleCloseBarrier(
                barrier_id=f"{identity.object_id}:barrier",
                subject=identity.ref,
                requested_at=started + timedelta(minutes=minute),
                authority="generated",
                action_id=f"{identity.object_id}:close",
            ),
            ticket_id=f"{identity.object_id}:ticket",
        )
        registry.close(ticket.ticket_id)
    session_ticket = registry.request_close(
        LifecycleCloseBarrier(
            barrier_id="session:barrier",
            subject=session.ref,
            requested_at=started + timedelta(minutes=11),
            authority="generated",
            action_id="session:close",
        ),
        ticket_id="session:ticket",
    )
    registry.close(session_ticket.ticket_id)
    registry.advance_watermark(started + timedelta(hours=1, minutes=5))
    assert registry.get_process(parent.object_id) is None
    expected_child = registry.get_process(child.object_id)

    seal = LifecycleRegistryParticipant(registry).prepare_checkpoint(0)
    restored_registry = LifecycleRegistry(shard_count=1)
    participant = LifecycleRegistryParticipant(restored_registry)
    participant.restore_checkpoint(seal.head.payload, ())

    assert restored_registry.get_process(child.object_id) == expected_child
    assert participant.last_restore_diagnostics.dangling_process_parent_count == 1
    assert participant.last_restore_diagnostics.dangling_process_parents == (
        (child.object_id, parent.object_id, child.image, child.role),
    )


def test_lifecycle_head_rejects_retained_process_parent_cycle() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = LifecycleRegistry(shard_count=1)
    for ordinal in range(2):
        identity = ProcessLifecycleIdentity(
            hostname="host-1",
            object_id=f"process-{ordinal}",
            pid=4100 + ordinal,
            started_at=started,
            image=r"C:\Windows\System32\cmd.exe",
        )
        registry.register_process(
            identity,
            token=ProcessTokenIdentity(principal="alice"),
            membership=LifecycleMembership("detached", "host-1"),
            action_id=f"process-{ordinal}",
            transition_id=f"process-{ordinal}:start",
        )
    document = loads(LifecycleRegistryParticipant(registry).prepare_checkpoint(0).head.payload)
    process_rows = document["partitions"][0][0]
    process_rows[0][0][5] = "process-1"
    process_rows[1][0][5] = "process-0"

    with pytest.raises(CheckpointCorruptionError, match="parent cycle"):
        LifecycleRegistryParticipant(LifecycleRegistry(shard_count=1)).restore_checkpoint(
            dumps(document),
            (),
        )


def test_parent_ordered_restore_scales_without_pending_list_removals() -> None:
    snapshots = [
        SimpleNamespace(
            identity=SimpleNamespace(object_id=f"process-{ordinal:05d}"),
            parent=("" if ordinal == 0 else f"process-{ordinal - 1:05d}"),
        )
        for ordinal in range(5_000)
    ]
    registered: list[str] = []

    missing = _register_parent_ordered(
        snapshots,
        parent_id=lambda item: item.parent,
        register=lambda item: registered.append(item.identity.object_id),
    )

    assert not missing
    assert registered == [item.identity.object_id for item in snapshots]


def test_closure_restore_scales_in_one_topological_pass() -> None:
    snapshots = [
        SimpleNamespace(
            identity=SimpleNamespace(
                object_id=f"process-{ordinal:05d}",
                ref=SimpleNamespace(kind="process"),
            ),
            closure_ticket=SimpleNamespace(ticket_id=f"ticket-{ordinal:05d}"),
            closed_at=ordinal,
            parent=("" if ordinal == 0 else f"process-{ordinal - 1:05d}"),
        )
        for ordinal in range(5_000)
    ]
    closed: list[str] = []
    registry = SimpleNamespace(close=closed.append)

    _close_parent_ordered(
        registry,
        snapshots,
        dependency_refs=lambda item: () if not item.parent else (("process", item.parent),),
    )

    assert closed == [f"ticket-{ordinal:05d}" for ordinal in reversed(range(5_000))]


def test_lifecycle_head_round_trips_compacted_detail_as_bounded_authority() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = LifecycleRegistry(shard_count=1, snapshot_history_limit=1)
    session = SessionLifecycleIdentity(
        hostname="host-1",
        object_id="session-1",
        logon_id="0x10001",
        principal="alice",
        session_kind="interactive",
        started_at=started,
    )
    registry.register_session(session, action_id="session", transition_id="session:start")
    registry.record_dependent(
        session.ref,
        transition_id="session:dependent",
        canonical_time=started.replace(minute=1),
        action_id="dependent",
    )

    expected = registry.get_session("session-1")
    participant = LifecycleRegistryParticipant(registry)
    seal = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    restored_registry = LifecycleRegistry(shard_count=1, snapshot_history_limit=1)

    LifecycleRegistryParticipant(restored_registry).restore_checkpoint(seal.head.payload, ())

    assert restored_registry.get_session("session-1") == expected


def test_lifecycle_head_rebuilds_service_and_cross_host_transport_bindings() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = LifecycleRegistry(shard_count=4)
    session = SessionLifecycleIdentity(
        hostname="host-2",
        object_id="session-2",
        logon_id="0x20001",
        principal="bob",
        session_kind="ssh",
        started_at=started,
    )
    service = ServiceInstanceLifecycleIdentity(
        hostname="host-1",
        object_id="service-1",
        logical_service_id="sshd",
        boot_id="boot-1",
        instance_id="instance-1",
        started_at=started,
    )
    process = ProcessLifecycleIdentity(
        hostname="host-1",
        object_id="process-1",
        pid=1000,
        started_at=started,
        image="/usr/sbin/sshd",
        role="service",
    )
    transport = TransportLifecycleIdentity(
        hostname="host-1",
        object_id="transport-1",
        transport_id="transport-id-1",
        src_hostname="host-2",
        dst_hostname="host-1",
        network_tuple=NetworkTuple("10.0.0.2", 49152, "10.0.0.1", 22, "tcp"),
        opened_at=started,
        close_deadline=started.replace(minute=30),
        zeek_uid="Cexample",
        conn_id="conn-1",
    )
    registry.register_session(session, action_id="session", transition_id="session:start")
    registry.register_service_instance(
        LogicalServiceIdentity("host-1", "sshd", "sshd", "builtin"),
        service,
        action_id="service",
        transition_id="service:start",
    )
    registry.register_process(
        process,
        token=ProcessTokenIdentity(principal="root"),
        membership=LifecycleMembership("service", "service-1"),
        action_id="process",
        transition_id="process:start",
    )
    registry.register_transport(
        transport,
        action_id="transport",
        transition_id="transport:start",
    )
    service_binding = ServiceProcessBindingIdentity(
        binding_id="service-binding-1",
        service_object_id="service-1",
        process_object_id="process-1",
        bound_at=started.replace(second=1),
        role="worker",
        action_id="service-bind",
    )
    transport_binding = TransportSessionBindingIdentity(
        binding_id="transport-binding-1",
        transport_object_id="transport-1",
        session_object_id="session-2",
        bound_at=started.replace(second=2),
        role="session",
        action_id="transport-bind",
    )
    registry.bind_service_process(service_binding)
    registry.close_service_process_binding(
        service_binding.binding_id,
        expected_identity=service_binding,
        closed_at=started.replace(minute=10),
        action_id="service-unbind",
    )
    registry.bind_transport_session(transport_binding)
    expected_service_binding = registry.service_process_binding(service_binding.binding_id)
    expected_transport_binding = registry.transport_session_binding(transport_binding.binding_id)
    expected_transport = registry.get_transport("transport-1")

    participant = LifecycleRegistryParticipant(registry)
    seal = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    restored_registry = LifecycleRegistry(shard_count=4)
    LifecycleRegistryParticipant(restored_registry).restore_checkpoint(seal.head.payload, ())

    assert restored_registry.service_process_binding(service_binding.binding_id) == (
        expected_service_binding
    )
    assert restored_registry.transport_session_binding(transport_binding.binding_id) == (
        expected_transport_binding
    )
    assert restored_registry.get_transport("transport-1") == expected_transport

    transport_close = started.replace(minute=30)
    restored_registry.close_transport_session_binding(
        transport_binding.binding_id,
        expected_identity=transport_binding,
        closed_at=started.replace(minute=10),
        action_id="transport-unbind",
    )
    ticket = restored_registry.request_close(
        LifecycleCloseBarrier(
            barrier_id="transport-close-barrier",
            subject=transport.ref,
            requested_at=transport_close,
            authority="generated",
            action_id="transport-close",
        ),
        ticket_id="transport-close-ticket",
    )
    restored_registry.close(ticket.ticket_id)
    assert restored_registry.prune_checkpoint_terminal_transports(transport_close) == (
        transport.ref,
    )
    expected_pruned_binding = restored_registry.transport_session_binding(
        transport_binding.binding_id
    )
    expected_session_deadline = restored_registry.session_transport_close_deadline(
        session.object_id
    )
    pruned_seal = LifecycleRegistryParticipant(restored_registry).prepare_checkpoint(1)
    pruned_hydration = LifecycleRegistry(shard_count=4)

    LifecycleRegistryParticipant(pruned_hydration).restore_checkpoint(
        pruned_seal.head.payload,
        (),
    )

    assert pruned_hydration.get_transport(transport.object_id) is None
    assert pruned_hydration.transport_session_binding(transport_binding.binding_id) == (
        expected_pruned_binding
    )
    assert (
        pruned_hydration.session_transport_close_deadline(session.object_id)
        == expected_session_deadline
    )


def test_lifecycle_head_restores_lease_values_indexes_and_commit_keys() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = LifecycleRegistry(shard_count=2)
    session = SessionLifecycleIdentity(
        hostname="host-1",
        object_id="session-1",
        logon_id="0x10001",
        principal="alice",
        session_kind="interactive",
        started_at=started,
    )
    shell = ProcessLifecycleIdentity(
        hostname="host-1",
        object_id="shell-1",
        pid=1001,
        started_at=started + timedelta(seconds=1),
        image="/bin/bash",
        role="shell",
    )
    singleton_process = ProcessLifecycleIdentity(
        hostname="host-1",
        object_id="singleton-process-1",
        pid=1002,
        started_at=started + timedelta(seconds=2),
        image="/usr/bin/python",
        role="application",
    )
    registry.register_session(session, action_id="session", transition_id="session:start")
    for identity in (shell, singleton_process):
        registry.register_process(
            identity,
            token=ProcessTokenIdentity(principal="alice", logon_id=session.logon_id),
            membership=LifecycleMembership(
                "session",
                session.object_id,
                session_object_id=session.object_id,
            ),
            action_id=f"{identity.object_id}:start",
            transition_id=f"{identity.object_id}:start",
        )
    registry.add_retention_lease(
        LifecycleRetentionLease(
            lease_id="retention-1",
            subject=shell.ref,
            retain_until=started + timedelta(hours=5),
            reason="checkpoint-test",
        )
    )
    foreground = registry.acquire_foreground_lease(
        LifecycleForegroundLease(
            lease_id="foreground-1",
            hostname=session.hostname,
            principal=session.principal,
            session_object_id=session.object_id,
            process_object_id=shell.object_id,
            acquired_at=started + timedelta(seconds=3),
            lease_until=started + timedelta(hours=1),
            action_id="foreground:acquire",
            concurrency_group_id="pipeline-1",
        )
    )
    foreground = registry.renew_foreground_lease(
        foreground.lease_id,
        expected_lease_until=foreground.lease_until,
        lease_until=started + timedelta(hours=2),
        canonical_time=started + timedelta(minutes=1),
        action_id="foreground:renew",
        transition_ordinal=7,
    )
    singleton = registry.acquire_singleton_lease(
        LifecycleSingletonLease(
            lease_id="singleton-1",
            hostname=session.hostname,
            principal=session.principal,
            session_object_id=session.object_id,
            logon_id=session.logon_id,
            canonical_image=singleton_process.image,
            process_object_id="",
            acquired_at=started + timedelta(seconds=4),
            lease_until=started + timedelta(hours=3),
            action_id="singleton:acquire",
        )
    )
    singleton = registry.bind_singleton_lease(
        singleton.lease_id,
        process_object_id=singleton_process.object_id,
        canonical_time=started + timedelta(minutes=2),
        action_id="singleton:bind",
        transition_ordinal=3,
    )
    singleton = registry.renew_singleton_lease(
        singleton.lease_id,
        expected_lease_until=singleton.lease_until,
        lease_until=started + timedelta(hours=4),
        canonical_time=started + timedelta(minutes=3),
        action_id="singleton:renew",
        transition_ordinal=9,
    )
    foreground_partition = registry._routes.get("foreground_lease", foreground.lease_id)
    singleton_partition = registry._routes.get("singleton_lease", singleton.lease_id)
    assert isinstance(foreground_partition, int)
    assert isinstance(singleton_partition, int)
    expected_foreground_entry = registry._partitions[foreground_partition]._foreground_leases.get(
        foreground.lease_id
    )
    expected_singleton_entry = registry._partitions[singleton_partition]._singleton_leases.get(
        singleton.lease_id
    )

    participant = LifecycleRegistryParticipant(registry)
    seal = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    restored = LifecycleRegistry(shard_count=2)
    LifecycleRegistryParticipant(restored).restore_checkpoint(seal.head.payload, ())

    assert restored.foreground_lease(foreground.lease_id) == foreground
    assert restored.singleton_lease(singleton.lease_id) == singleton
    restored_foreground_partition = restored._routes.get("foreground_lease", foreground.lease_id)
    restored_singleton_partition = restored._routes.get("singleton_lease", singleton.lease_id)
    assert isinstance(restored_foreground_partition, int)
    assert isinstance(restored_singleton_partition, int)
    assert (
        restored._partitions[restored_foreground_partition]._foreground_leases.get(
            foreground.lease_id
        )
        == expected_foreground_entry
    )
    assert (
        restored._partitions[restored_singleton_partition]._singleton_leases.get(singleton.lease_id)
        == expected_singleton_entry
    )
    census = restored.census()
    assert census.retention_leases == 1
    assert census.foreground_leases == 1
    assert census.singleton_leases == 1
    assert restored.release_retention_lease("retention-1")


def test_state_value_codec_round_trips_only_explicit_runtime_records() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    session = ActiveSession(
        logon_id="0x10001",
        username="alice",
        system="host-1",
        logon_type=2,
        start_time=started,
        source_ip="10.0.0.5",
    )
    thread_identity = ThreadIdentity(
        hostname="host-1",
        process_object_id="process-1",
        pid=100,
        tid=101,
        object_id="thread-1",
        started_at=started,
    )
    process_identity = ProcessIdentity(
        hostname="host-1",
        object_id="process-1",
        pid=100,
        parent_pid=4,
        image="/usr/bin/example",
        command_line="/usr/bin/example --serve",
        principal="alice",
        logon_id="0x10001",
        started_at=started,
        lifecycle_group_id="process-group-1",
        primary_thread=thread_identity,
    )
    session_identity = SessionIdentity(
        hostname="host-1",
        object_id="session-1",
        logon_id="0x10001",
        session_id=1,
        principal="alice",
        session_kind="ssh",
        started_at=started,
        lifecycle_group_id="session-group-1",
    )
    transaction = NetworkTransactionPlan(
        stable_id="transport-1",
        hostname="host-1",
        outcome="success",
        phase_times=(("attempt", started),),
        started_at=started,
        closed_at=started + timedelta(seconds=1),
        src_ip="10.0.0.5",
        src_port=50_000,
        dst_ip="10.0.0.10",
        dst_port=22,
        protocol="tcp",
        service="ssh",
        zeek_uid="C1",
        conn_id="conn-1",
        duration=1.0,
        conn_state="SF",
        history="ShADadfF",
        traffic=NetworkTrafficLedger(
            orig=DirectionalTrafficLedger(payload_bytes=10, packets=1, ip_bytes=50),
            resp=DirectionalTrafficLedger(payload_bytes=20, packets=1, ip_bytes=60),
        ),
    )
    public_identity = PublicIdentityBinding(
        semantic_key="web-client:human:1",
        ip="198.51.100.25",
        role="human",
        provider="example-provider",
        forward_names=("visitor.example.test",),
        ptr="visitor.example.test",
        tls_profile="public-web",
        traits=(("persona", "human_browser"),),
        authored=False,
        provenance=("packaged-default",),
        fingerprint="0" * 64,
    )

    for value in (
        session,
        thread_identity,
        process_identity,
        session_identity,
        transaction,
        public_identity,
    ):
        assert decode_state_value(encode_state_value(value)) == value
    with pytest.raises(TypeError, match="unsupported"):
        encode_state_value(StateManager())
    with pytest.raises(CheckpointCorruptionError, match="unsupported"):
        decode_state_value(["record", "unknown-runtime-class", []])


def test_state_manager_head_seals_only_new_allocator_records_and_restores() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    manager = StateManager()
    participant = StateManagerParticipant(manager)
    manager.set_current_time(started)
    manager.register_hostname("host-1", "10.0.0.5")
    session = manager.register_session(
        "0x10001",
        "alice",
        "host-1",
        2,
        "10.0.0.10",
        started,
        session_id=2,
    )
    process = manager.register_process(
        "host-1",
        4000,
        0,
        r"C:\Windows\System32\cmd.exe",
        "cmd.exe",
        "alice",
        "Medium",
        os_category="windows",
        start_time=started + timedelta(seconds=1),
        logon_id=session.logon_id,
    )
    assert manager.next_semantic_peer_ordinal("process", "peer-1") == 0
    assert (
        manager.next_linux_logind_session_id(
            "linux-1", random.Random(7), started + timedelta(seconds=2)
        )
        > 0
    )

    first = participant.prepare_checkpoint(0)
    assert len(first.segments) == 1
    first_head = first.head.payload
    first_segment = first.segments[0].payload
    first_document = loads(first_segment)
    assert isinstance(first_document, dict)
    assert len(first_document["records"]) == 3
    participant.checkpoint_committed(0)

    manager._mark_logon_id_used("0x10002")
    assert manager.next_semantic_peer_ordinal("process", "peer-1") == 1
    second = participant.prepare_checkpoint(1)
    assert second.head.payload == first_head
    assert len(second.segments) == 1
    second_document = loads(second.segments[0].payload)
    assert isinstance(second_document, dict)
    assert len(second_document["records"]) == 2
    participant.checkpoint_committed(1)

    restored = StateManager()
    restored_participant = StateManagerParticipant(restored)
    restored_participant.restore_checkpoint(
        second.head.payload,
        (first_segment, second.segments[0].payload),
    )

    assert restored.get_current_time() == manager.get_current_time()
    assert restored.list_dns_cache() == manager.list_dns_cache()
    assert restored.get_session(session.logon_id) == session
    assert restored.get_process("host-1", process.pid) == process
    assert restored._used_logon_ids == manager._used_logon_ids
    assert restored._logon_id_second_ordinals == manager._logon_id_second_ordinals
    assert restored._semantic_peer_ordinals == manager._semantic_peer_ordinals
    assert restored._linux_logind_session_used_ids == manager._linux_logind_session_used_ids
    assert restored.materialization_version == manager.materialization_version
    assert restored.next_semantic_peer_ordinal("process", "peer-1") == 2


def test_source_timing_head_round_trips_every_bounded_index_family() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    planner = SourceTimingPlanner()
    expected: dict[str, tuple[object, object]] = {}
    for ordinal, family in enumerate(planner.index_family_specs):
        loaded = planner.load_probe_entry(family.name, ordinal, started)
        cache = dict(planner._bounded_indexes())[family.name]
        value = cache.raw_get(loaded.key)
        assert value is not None
        expected[family.name] = (loaded.key, value)

    participant = SourceTimingPlannerParticipant(planner)
    first = participant.prepare_checkpoint(0)
    assert len(first.head.payload) < 1_000
    assert len(first.segments) == 1
    participant.checkpoint_committed(0)

    changed_family = planner.index_family_specs[0]
    changed = planner.load_probe_entry(changed_family.name, 100, started + timedelta(hours=1))
    changed_cache = dict(planner._bounded_indexes())[changed_family.name]
    expected[changed_family.name] = (changed.key, changed_cache.raw_get(changed.key))
    second = participant.prepare_checkpoint(1)
    assert len(second.segments) == 1
    participant.checkpoint_committed(1)

    restored = SourceTimingPlanner()
    SourceTimingPlannerParticipant(restored).restore_checkpoint(
        second.head.payload,
        (first.segments[0].payload, second.segments[0].payload),
    )

    assert restored._watermark == planner._watermark
    for family, cache in restored._bounded_indexes():
        key, value = expected[family]
        assert cache.raw_get(key) == value


def test_source_timing_delta_abort_retains_pending_mutations() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    planner = SourceTimingPlanner()
    participant = SourceTimingPlannerParticipant(planner)
    initial = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    planner.load_probe_entry(planner.index_family_specs[0].name, 1, started)

    rejected = participant.prepare_checkpoint(1)
    participant.checkpoint_aborted(1)
    retried = participant.prepare_checkpoint(2)

    assert initial.segments
    assert rejected.segments
    assert retried.segments[0].payload == rejected.segments[0].payload


def test_source_timing_delta_coalesces_repeated_key_mutations() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    planner = SourceTimingPlanner()
    participant = SourceTimingPlannerParticipant(planner)
    participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    family = planner.index_family_specs[0]
    loaded = planner.load_probe_entry(family.name, 1, started)
    cache = dict(planner._bounded_indexes())[family.name]
    cache.redeadline(loaded.key, deadline=started + timedelta(hours=2))
    cache.redeadline(loaded.key, deadline=started + timedelta(hours=3))

    delta = participant.prepare_checkpoint(1)
    assert len(delta.segments) == 1
    document = loads(delta.segments[0].payload)
    assert isinstance(document, dict)
    assert len(document["families"][family.name]) == 1


def test_source_timing_barrier_rejects_open_preparation_authority() -> None:
    planner = SourceTimingPlanner()
    planner._active_preparation_claims = 1

    with pytest.raises(CheckpointError, match="_active_preparation_claims"):
        SourceTimingPlannerParticipant(planner).prepare_checkpoint(0)


def _application_identity(
    channel_id: str,
    transport_id: str,
    started: datetime,
) -> ApplicationChannelIdentity:
    return ApplicationChannelIdentity(
        channel_id=channel_id,
        protocol="http",
        owner_id="host-1",
        affinity_digest=f"affinity-{channel_id}",
        binding=ApplicationTransportBinding(
            transport_id=transport_id,
            opened_at=started,
            closes_at=started + timedelta(hours=1),
        ),
        opened_at=started,
        idle_timeout=timedelta(minutes=10),
        hard_deadline=started + timedelta(hours=1),
        budget=ApplicationChannelBudget(
            initiator_bytes=1000,
            responder_bytes=2000,
            operations=10,
        ),
    )


def test_application_channel_head_restores_open_closed_active_and_used_state() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = ApplicationChannelRegistry(
        window_start=started,
        window_end=started + timedelta(hours=2),
        shard_count=4,
    )
    first_identity = _application_identity("channel-1", "transport-1", started)
    second_identity = _application_identity("channel-2", "transport-2", started)
    registry.open_channel(first_identity)
    registry.open_channel(second_identity)
    completed = ApplicationOperationReservation(
        operation_id="operation-completed",
        channel_id="channel-1",
        ordinal=0,
        started_at=started + timedelta(seconds=1),
        ended_at=started + timedelta(seconds=2),
        initiator_bytes=10,
        responder_bytes=20,
    )
    active = ApplicationOperationReservation(
        operation_id="operation-active",
        channel_id="channel-2",
        ordinal=0,
        started_at=started + timedelta(seconds=3),
        ended_at=started + timedelta(minutes=1),
        initiator_bytes=30,
        responder_bytes=40,
    )
    registry.reserve_completed_operation(completed)
    registry.reserve_operation(active)
    registry.close_channel(
        "channel-1",
        closed_at=started + timedelta(seconds=4),
        reason="complete",
    )
    registry.watermark(started + timedelta(seconds=5))
    expected_first = registry.get("channel-1")
    expected_second = registry.get("channel-2")

    participant = ApplicationChannelRegistryParticipant(registry)
    seal = participant.prepare_checkpoint(0)
    restored = ApplicationChannelRegistry(
        window_start=started,
        window_end=started + timedelta(hours=2),
        shard_count=2,
    )
    ApplicationChannelRegistryParticipant(restored).restore_checkpoint(seal.head.payload, ())

    assert restored.get("channel-1") == expected_first
    assert restored.get("channel-2") == expected_second
    assert restored.census().active_operations == 1
    assert restored.census().used_operation_ids == 2
    assert restored.finalize_operation("operation-active")
    with pytest.raises(StateError, match="already used"):
        restored.reserve_completed_operation(completed)
    for shard in restored._shards.values():
        assert_complete_owner_inventory(
            shard,
            APPLICATION_CHANNEL_SHARD_CHECKPOINT_FIELDS,
            owner_name="application-channel-shard",
        )


def test_application_channel_head_preserves_subsecond_idle_timeout_exactly() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = ApplicationChannelRegistry(
        window_start=started,
        window_end=started + timedelta(hours=2),
    )
    identity = _application_identity("channel-1", "transport-1", started)
    identity = replace(identity, idle_timeout=timedelta(microseconds=4_124_012))
    registry.open_channel(identity)

    participant = ApplicationChannelRegistryParticipant(registry)
    first = participant.prepare_checkpoint(0).head.payload
    restored = ApplicationChannelRegistry(
        window_start=started,
        window_end=started + timedelta(hours=2),
    )
    restored_participant = ApplicationChannelRegistryParticipant(restored)
    restored_participant.restore_checkpoint(first, ())

    assert restored.get("channel-1") == registry.get("channel-1")
    assert restored_participant.prepare_checkpoint(1).head.payload == first


def test_application_channel_barrier_rejects_retained_capabilities() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    registry = ApplicationChannelRegistry(
        window_start=started,
        window_end=started + timedelta(hours=1),
    )
    registry._recoverable_admission_slots.add(1)

    with pytest.raises(CheckpointError, match="_recoverable_admission_slots"):
        ApplicationChannelRegistryParticipant(registry).prepare_checkpoint(0)


def test_intent_execution_head_round_trips_bounded_aggregates_and_hot_identity() -> None:
    authored = AuthoredIntentLedger("checkpoint-test", ())
    ledger = IntentExecutionLedger(authored, hot_identity_capacity=16)
    timestamp = datetime(2026, 1, 1, tzinfo=UTC)
    occurrence = SemanticOccurrenceKey(
        action_id="action-1",
        role=OccurrenceRole.PRIMARY,
        instance_key="instance-1",
    )
    ledger.mark_planned("unexpected-intent")
    ledger.record_occurrence("unexpected-intent", occurrence, timestamp)
    ledger.record_occurrence("unexpected-intent", occurrence, timestamp + timedelta(seconds=1))
    ledger.record_observation(
        "unexpected-intent",
        "windows_security",
        "visible",
        timestamp + timedelta(seconds=2),
    )

    seal = IntentExecutionLedgerParticipant(ledger).prepare_checkpoint(0)
    assert not seal.segments
    restored = IntentExecutionLedger(authored, hot_identity_capacity=16)
    IntentExecutionLedgerParticipant(restored).restore_checkpoint(seal.head.payload, ())

    assert restored.snapshot() == ledger.snapshot()
    assert restored.diagnostics() == ledger.diagnostics()
    ledger.record_occurrence("unexpected-intent", occurrence, timestamp + timedelta(hours=1))
    restored.record_occurrence("unexpected-intent", occurrence, timestamp + timedelta(hours=1))
    assert restored.snapshot() == ledger.snapshot()


def test_intent_execution_barrier_rejects_prepared_batch_authority() -> None:
    ledger = IntentExecutionLedger(AuthoredIntentLedger("checkpoint-test", ()))
    ledger._batch_claimed_reservations = 1

    with pytest.raises(CheckpointError, match="_batch_claimed_reservations"):
        IntentExecutionLedgerParticipant(ledger).prepare_checkpoint(0)


def test_rdp_head_restores_sessions_operations_leases_and_application_bindings() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    ended = started + timedelta(hours=2)
    application = ApplicationChannelRegistry(window_start=started, window_end=ended)
    manager = RdpReconnectStateManager(
        application_registry=application,
        window_start=started,
        window_end=ended,
    )
    identity = RdpLogicalSessionIdentity(
        logical_session_id="rdp-logical-1",
        affinity=RdpSessionAffinity(
            source_host="client.example.test",
            source_address="10.0.0.1",
            target_host="server.example.test",
            target_address="10.0.0.2",
            principal="EXAMPLE\\user",
            logon_id="0x100",
            session_id=1,
        ),
        started_at=started,
        idle_timeout=timedelta(minutes=20),
        reconnect_timeout=timedelta(minutes=10),
        hard_deadline=ended,
        budget=ApplicationChannelBudget(10_000, 20_000, 10),
    )
    transport = RdpTransportPlan(
        channel_id="rdp-channel-1",
        binding=ApplicationTransportBinding(
            transport_id="rdp-transport-1",
            opened_at=started,
            closes_at=ended,
        ),
        connected_at=started,
        budget=ApplicationChannelBudget(5_000, 10_000, 5),
    )
    manager.open_session(identity, transport)
    operation = manager.reserve_operation(
        identity.logical_session_id,
        started_at=started + timedelta(seconds=1),
        ended_at=started + timedelta(minutes=1),
        initiator_bytes=100,
        responder_bytes=200,
    )
    lease = RdpRetentionLease(
        lease_id="lease-1",
        logical_session_id=identity.logical_session_id,
        acquired_at=started + timedelta(seconds=2),
        retain_until=started + timedelta(minutes=30),
        reason="checkpoint test",
    )
    manager.add_retention_lease(lease)
    expected = manager.get(identity.logical_session_id)

    application_seal = ApplicationChannelRegistryParticipant(application).prepare_checkpoint(0)
    rdp_seal = RdpSessionManagerParticipant(manager).prepare_checkpoint(0)
    restored_application = ApplicationChannelRegistry(window_start=started, window_end=ended)
    ApplicationChannelRegistryParticipant(restored_application).restore_checkpoint(
        application_seal.head.payload,
        (),
    )
    restored = RdpReconnectStateManager(
        application_registry=restored_application,
        window_start=started,
        window_end=ended,
    )
    RdpSessionManagerParticipant(restored).restore_checkpoint(rdp_seal.head.payload, ())

    assert restored.get(identity.logical_session_id) == expected
    assert restored.census().active_operations == 1
    assert restored.census().active_leases == 1
    assert restored.finalize_operation(
        identity.logical_session_id, operation.reservation.operation_id
    )
    assert restored.release_retention_lease(
        identity.logical_session_id,
        lease.lease_id,
        released_at=started + timedelta(minutes=2),
    )


def test_rdp_barrier_rejects_active_mutation_claim() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    application = ApplicationChannelRegistry(
        window_start=started,
        window_end=started + timedelta(hours=1),
    )
    manager = RdpReconnectStateManager(
        application_registry=application,
        window_start=started,
        window_end=started + timedelta(hours=1),
    )
    manager._mutating_logical_session_ids["rdp-logical-1"] = 1

    with pytest.raises(CheckpointError, match="_mutating_logical_session_ids"):
        RdpSessionManagerParticipant(manager).prepare_checkpoint(0)


def test_timing_runtime_head_restores_exact_audit_and_rebuilds_clock_cache() -> None:
    started = datetime(2026, 1, 1, tzinfo=UTC)
    runtime = TimingRuntime(reference_time=started, max_audit_relationship_keys=8)
    key = SourceClockKey(kind="sensor", identity="zeek-1", profile="default")
    spec = SourceClockSpec()
    expected_adjustment = runtime.clocks.adjustment(
        started + timedelta(hours=1), key=key, spec=spec
    )
    runtime.audit.record_repair("network.connection.order")
    runtime.audit.record_saturation("network.connection.window")
    runtime.audit.record_fallback("network.connection.fallback")

    seal = TimingRuntimeParticipant(runtime).prepare_checkpoint(0)
    restored = TimingRuntime(reference_time=started, max_audit_relationship_keys=8)
    TimingRuntimeParticipant(restored).restore_checkpoint(seal.head.payload, ())

    assert restored.audit.snapshot() == runtime.audit.snapshot()
    assert restored.clocks.cache_size == 0
    assert (
        restored.clocks.adjustment(started + timedelta(hours=1), key=key, spec=spec)
        == expected_adjustment
    )
    runtime.clocks.adjustment(started + timedelta(hours=1), key=key, spec=spec)
    assert restored.audit.snapshot() == runtime.audit.snapshot()


def test_timing_runtime_barrier_rejects_owner_claim() -> None:
    runtime = TimingRuntime(reference_time=datetime(2026, 1, 1, tzinfo=UTC))
    runtime._owner_lane = object()

    with pytest.raises(CheckpointError, match="_owner_lane"):
        TimingRuntimeParticipant(runtime).prepare_checkpoint(0)


def test_email_manifest_spool_restores_row_deltas_and_append_cursor(tmp_path: Path) -> None:
    """The disk-backed manifest should resume without copying or retaining prior rows."""

    original = EmailArtifactManifestSpool(tmp_path / "original" / "ARTIFACTS_MANIFEST.json")
    participant = SQLiteSpoolParticipant(
        owner="email-artifact-manifest",
        connection=original.checkpoint_connection,
        tables=("manifest_rows",),
    )
    original.append({"date": "2026-01-02", "message_id": "later", "sender": "z"})
    first = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    original.append({"date": "2026-01-01", "message_id": "earlier", "sender": "a"})
    second = participant.prepare_checkpoint(1)
    participant.checkpoint_committed(1)

    restored = EmailArtifactManifestSpool(tmp_path / "restored" / "ARTIFACTS_MANIFEST.json")
    restored_participant = SQLiteSpoolParticipant(
        owner="email-artifact-manifest",
        connection=restored.checkpoint_connection,
        tables=("manifest_rows",),
        initialize_tracking=False,
        restore_complete=restored.restore_checkpoint_state,
    )
    restored_participant.restore_checkpoint(
        second.head.payload,
        (first.segments[0].payload, second.segments[0].payload),
    )
    restored.append({"date": "2026-01-03", "message_id": "final", "sender": "m"})

    assert restored.census().logical_rows == 3
    assert restored.write_manifest(schema_version="1.0") == 3
    manifest = json.loads(
        (tmp_path / "restored" / "ARTIFACTS_MANIFEST.json").read_text(encoding="utf-8")
    )
    assert [row["message_id"] for row in manifest["email"]["messages"]] == [
        "earlier",
        "later",
        "final",
    ]


def test_sqlite_restore_delta_only_contains_new_mutations() -> None:
    with sqlite3.connect(":memory:") as source, sqlite3.connect(":memory:") as target:
        for connection in (source, target):
            connection.execute("CREATE TABLE rows (id INTEGER PRIMARY KEY, value TEXT)")
        writer = SQLiteSpoolParticipant(owner="test", tables=("rows",), connection=lambda: source)
        reader = SQLiteSpoolParticipant(owner="test", tables=("rows",), connection=lambda: target)
        source.execute("INSERT INTO rows VALUES (1, 'one'), (2, 'two'), (3, 'three')")
        source.commit()
        base = writer.prepare_checkpoint(0)
        writer.checkpoint_committed(0)
        source.execute("UPDATE rows SET value = 'changed' WHERE id = 2")
        source.commit()
        history = writer.prepare_checkpoint(1)
        writer.checkpoint_committed(1)
        segments = (base.segments[0].payload, history.segments[0].payload)

        target.execute("INSERT INTO rows VALUES (4, 'keep')")
        target.commit()
        original_dirty_rows = target.execute("SELECT * FROM _eforge_checkpoint_changes").fetchall()
        corrupt = loads(segments[0])
        assert isinstance(corrupt, dict)
        corrupt["changes"][1]["values"] = []
        with pytest.raises(CheckpointCorruptionError, match="SQLite spool row width changed"):
            reader.restore_checkpoint(history.head.payload, (dumps(corrupt), segments[1]))
        assert target.execute("SELECT * FROM rows").fetchall() == [(4, "keep")]
        assert target.execute("SELECT * FROM _eforge_checkpoint_changes").fetchall() == (
            original_dirty_rows
        )

        reader.restore_checkpoint(history.head.payload, segments)
        assert target.execute("SELECT * FROM rows ORDER BY id").fetchall() == [
            (1, "one"),
            (2, "changed"),
            (3, "three"),
        ]

        for connection in (source, target):
            connection.execute("UPDATE rows SET value = 'new' WHERE id = 3")
            connection.commit()

        uninterrupted = writer.prepare_checkpoint(2)
        resumed = reader.prepare_checkpoint(2)
        assert uninterrupted.segments == resumed.segments
        reader.checkpoint_aborted(2)
        assert reader.prepare_checkpoint(2) == resumed


def _fake_deferred_source_emitter() -> SimpleNamespace:
    emitter = SimpleNamespace(
        _source_finalization_bound=True,
        _file_lock=Lock(),
        _spool_conn=None,
        _spool_sequence=0,
        _spooled_count=0,
        _candidate_admitted_rows=0,
        _candidate_admitted_bytes=0,
        _candidate_high_water_rows=0,
        _candidate_high_water_bytes=0,
        _source_high_water_rows=0,
        _source_high_water_bytes=0,
        _source_high_water_routes=0,
        _exact_candidate_high_water_rows=0,
        _exact_candidate_high_water_bytes=0,
        _exact_candidate_high_water_participants=0,
        _checkpoint_pruned_exact_sequence=0,
    )

    def get_connection() -> sqlite3.Connection:
        if emitter._spool_conn is None:
            connection = sqlite3.connect(":memory:")
            connection.execute(
                """CREATE TABLE events (
                    sequence INTEGER PRIMARY KEY,
                    sort_key TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL,
                    ordinal INTEGER,
                    route_kind TEXT,
                    route_key TEXT,
                    payload_digest TEXT
                )"""
            )
            connection.execute(
                """CREATE TABLE finalization_state (
                    singleton INTEGER PRIMARY KEY,
                    phase TEXT NOT NULL,
                    candidate_rows INTEGER NOT NULL,
                    candidate_bytes INTEGER NOT NULL,
                    final_rows INTEGER NOT NULL,
                    final_bytes INTEGER NOT NULL,
                    routes INTEGER NOT NULL,
                    published_rows INTEGER NOT NULL,
                    epoch INTEGER NOT NULL,
                    high_water_rows INTEGER NOT NULL,
                    high_water_bytes INTEGER NOT NULL,
                    high_water_routes INTEGER NOT NULL
                )"""
            )
            connection.execute(
                "INSERT INTO finalization_state VALUES (1, 'candidate', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)"
            )
            connection.commit()
            emitter._spool_conn = connection
        return emitter._spool_conn

    emitter._get_spool_conn_unlocked = get_connection
    emitter._validate_spool_file_unlocked = lambda: None
    emitter._commit_journal_unlocked = lambda: emitter._spool_conn.commit()
    emitter.prune_checkpoint_terminal_receipts = lambda: None
    return emitter


def _append_fake_deferred_row(emitter: SimpleNamespace, payload: str) -> None:
    sequence = emitter._spool_sequence
    payload_bytes = len(payload.encode("utf-8"))
    connection = emitter._get_spool_conn_unlocked()
    connection.execute(
        "INSERT INTO events VALUES (?, ?, 'candidate', ?, ?, NULL, NULL, NULL, NULL)",
        (sequence, f"2026-01-01T{sequence:02}:00:00+00:00", payload, payload_bytes),
    )
    emitter._spool_sequence += 1
    emitter._spooled_count += 1
    emitter._candidate_admitted_rows += 1
    emitter._candidate_admitted_bytes += payload_bytes
    emitter._candidate_high_water_rows = emitter._candidate_admitted_rows
    emitter._candidate_high_water_bytes = emitter._candidate_admitted_bytes
    emitter._source_high_water_rows = emitter._candidate_admitted_rows
    emitter._source_high_water_bytes = emitter._candidate_admitted_bytes
    connection.execute(
        """UPDATE finalization_state
           SET candidate_rows = ?, candidate_bytes = ?,
               high_water_rows = ?, high_water_bytes = ? WHERE singleton = 1""",
        (
            emitter._candidate_admitted_rows,
            emitter._candidate_admitted_bytes,
            emitter._candidate_high_water_rows,
            emitter._candidate_high_water_bytes,
        ),
    )
    connection.commit()


def test_deferred_source_spool_seals_only_new_sqlite_rows_and_restores() -> None:
    source = _fake_deferred_source_emitter()
    participant = DeferredSourceSpoolParticipant(
        format_name="windows_event_security",
        emitter=source,
    )
    _append_fake_deferred_row(source, '{"event":"first"}')
    _append_fake_deferred_row(source, '{"event":"second"}')
    first = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    _append_fake_deferred_row(source, '{"event":"third"}')
    second = participant.prepare_checkpoint(1)
    participant.checkpoint_committed(1)

    assert len(first.segments) == 1
    assert len(second.segments) == 1
    assert participant.last_rows_read == 1
    assert participant.last_payload_bytes_read == len('{"event":"third"}')

    restored_emitter = _fake_deferred_source_emitter()
    restored = DeferredSourceSpoolParticipant(
        format_name="windows_event_security",
        emitter=restored_emitter,
    )
    restored.restore_checkpoint(
        second.head.payload,
        tuple(segment.payload for segment in (*first.segments, *second.segments)),
    )

    assert restored_emitter._spool_sequence == 3
    assert restored_emitter._spooled_count == 3
    assert restored_emitter._spool_conn.execute(
        "SELECT payload FROM events ORDER BY sequence"
    ).fetchall() == [
        ('{"event":"first"}',),
        ('{"event":"second"}',),
        ('{"event":"third"}',),
    ]


def test_emitter_spool_imports_each_sorted_run_once_and_resumes_final_merge(
    tmp_path: Path,
) -> None:
    def checkpoint_emitter(root: Path) -> tuple[object, object, ExternalSortedLineWriter]:
        output = root / "sensor" / "conn.json"
        sorted_writer = ExternalSortedLineWriter(
            output,
            sort_key=lambda line: line,
            checkpoint_mode=True,
        )
        route_writer = SimpleNamespace(
            _sorted_writer=sorted_writer,
            event_count=0,
            output_path=output,
        )
        emitter = SimpleNamespace(_writers={"sensor": route_writer})
        emitter._get_writer = lambda route: emitter._writers[route]
        return emitter, route_writer, sorted_writer

    source_root = tmp_path / "source"
    source_emitter, _source_route, source_writer = checkpoint_emitter(source_root)
    participant = EmitterSpoolParticipant(
        emitters={"zeek_conn": source_emitter},
        output_root=source_root,
    )
    source_writer.write("3|third")
    source_writer.flush()
    first = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    source_writer.write("1|first")
    source_writer.flush()
    second = participant.prepare_checkpoint(1)
    participant.checkpoint_committed(1)

    assert len(first.segments) == 1
    assert len(second.segments) == 1
    assert participant.last_bytes_read == len("1|first\n")
    first_head = loads(first.head.payload)
    second_head = loads(second.head.payload)
    assert type(first_head) is dict and type(second_head) is dict
    assert first_head["sorted"][0]["run_count"] == 1
    assert second_head["sorted"][0]["run_count"] == 2
    assert "runs" not in second_head["sorted"][0]
    assert len(second.head.payload) < 1_000

    restored_root = tmp_path / "restored"
    restored_emitter, _restored_route, restored_writer = checkpoint_emitter(restored_root)
    restored = EmitterSpoolParticipant(
        emitters={"zeek_conn": restored_emitter},
        output_root=restored_root,
    )
    restored.restore_checkpoint(
        second.head.payload,
        tuple(segment.payload for segment in (*first.segments, *second.segments)),
    )

    source_writer.write("2|second")
    restored_writer.write("2|second")
    source_writer.close()
    restored_writer.close()

    assert (restored_root / "sensor" / "conn.json").read_bytes() == (
        source_root / "sensor" / "conn.json"
    ).read_bytes()


def test_emitter_spool_seals_deferred_sorted_host_output_before_resume(
    tmp_path: Path,
) -> None:
    def event(timestamp: datetime, path: str) -> dict[str, object]:
        return {
            "_host_fqdn": "web.example.test",
            "bytes_sent": 128,
            "client_ip": "192.0.2.10",
            "method": "GET",
            "path": path,
            "protocol": "HTTP/1.1",
            "referer": "-",
            "status_code": 200,
            "timestamp": timestamp,
            "user_agent": "checkpoint-test",
            "username": None,
        }

    source_root = tmp_path / "source"
    source_emitter = WebEmitter(load_format("web_access"), source_root)
    source_emitter.enable_incremental_checkpointing()
    source = EmitterSpoolParticipant(
        emitters={"web_access": source_emitter},
        output_root=source_root,
    )
    source_emitter.emit_event(event(datetime(2026, 1, 1, 0, 2, tzinfo=UTC), "/before"))
    source_emitter.barrier_flush()

    seal = source.prepare_checkpoint(0)
    source.checkpoint_committed(0)
    document = loads(seal.head.payload)
    assert type(document) is dict
    assert document["append"] == []
    assert document["sorted"] == [
        {
            "event_count": 1,
            "format": "web_access",
            "route": "web.example.test",
            "run_count": 1,
            "run_sequence": 1,
        }
    ]

    restored_root = tmp_path / "restored"
    restored_emitter = WebEmitter(load_format("web_access"), restored_root)
    restored_emitter.enable_incremental_checkpointing()
    restored = EmitterSpoolParticipant(
        emitters={"web_access": restored_emitter},
        output_root=restored_root,
    )
    restored.restore_checkpoint(
        seal.head.payload,
        tuple(segment.payload for segment in seal.segments),
    )

    later = event(datetime(2026, 1, 1, 0, 1, tzinfo=UTC), "/after")
    source_emitter.emit_event(later)
    restored_emitter.emit_event(later)
    source_emitter.close()
    restored_emitter.close()

    source_path = source_root / "web.example.test" / "web_access.log"
    restored_path = restored_root / "web.example.test" / "web_access.log"
    assert restored_path.read_bytes() == source_path.read_bytes()
    assert b"/before" in restored_path.read_bytes()


def test_syslog_spool_seals_only_new_journal_bytes_and_restores_final_output(
    tmp_path: Path,
) -> None:
    def event(second: int, message: str) -> dict[str, object]:
        return {
            "_host_fqdn": "linux.example.test",
            "app_name": "sshd",
            "facility": 10,
            "hostname": "linux",
            "message": message,
            "pid": 1234,
            "severity": 6,
            "timestamp": datetime(2026, 1, 1, 0, 0, second, tzinfo=UTC),
        }

    source_root = tmp_path / "source"
    source_emitter = SyslogEmitter(load_format("syslog"), source_root)
    source_emitter.enable_incremental_checkpointing()
    source = SyslogSpoolParticipant(source_emitter)
    source_emitter.emit_event(event(2, "before"))
    source_emitter.barrier_flush()
    first = source.prepare_checkpoint(0)
    source.checkpoint_committed(0)

    source_emitter.emit_event(event(3, "middle"))
    source_emitter.barrier_flush()
    second = source.prepare_checkpoint(1)
    source.checkpoint_committed(1)
    assert source.last_bytes_read > 0
    assert len(first.segments) == 1
    assert len(second.segments) == 1

    restored_root = tmp_path / "restored"
    restored_emitter = SyslogEmitter(load_format("syslog"), restored_root)
    restored_emitter.enable_incremental_checkpointing()
    restored = SyslogSpoolParticipant(restored_emitter)
    restored.restore_checkpoint(
        second.head.payload,
        tuple(segment.payload for seal in (first, second) for segment in seal.segments),
    )

    later = event(1, "after")
    source_emitter.emit_event(later)
    restored_emitter.emit_event(later)
    source_emitter.close()
    restored_emitter.close()

    source_path = source_root / "linux.example.test" / "syslog.log"
    restored_path = restored_root / "linux.example.test" / "syslog.log"
    assert restored_path.read_bytes() == source_path.read_bytes()
    assert all(word in restored_path.read_text() for word in ("before", "middle", "after"))


def test_email_artifact_files_participant_restores_materialized_messages(
    tmp_path: Path,
) -> None:
    def participant(root: Path) -> ImmutableSpoolFilesParticipant:
        generator = SimpleNamespace(
            _email_artifact_dir=root,
            _scenario_environment=SimpleNamespace(
                email=SimpleNamespace(artifacts=SimpleNamespace(mode="all"))
            ),
        )
        created = _email_artifact_files_participant(SimpleNamespace(activity_generator=generator))
        assert created is not None
        return created

    source_root = tmp_path / "source"
    source_root.mkdir()
    (source_root / "message.eml").write_bytes(b"Message-ID: <one@example.test>\r\n\r\nbody\r\n")
    source = participant(source_root)
    seal = source.prepare_checkpoint(0)
    source.checkpoint_committed(0)

    restored_root = tmp_path / "restored"
    restored = participant(restored_root)
    restored.restore_checkpoint(
        seal.head.payload,
        tuple(segment.payload for segment in seal.segments),
    )

    assert (restored_root / "message.eml").read_bytes() == (
        source_root / "message.eml"
    ).read_bytes()


def test_emitter_spool_seals_only_new_append_bytes_and_restores_file(tmp_path: Path) -> None:
    source_root = tmp_path / "source"
    source_path = source_root / "host" / "events.log"
    source_path.parent.mkdir(parents=True)
    source_path.write_bytes(b"first\n")
    source_writer = SimpleNamespace(_sorted_writer=None, output_path=source_path)
    source_emitter = SimpleNamespace(_writers={"host": source_writer})
    participant = EmitterSpoolParticipant(
        emitters={"syslog": source_emitter},
        output_root=source_root,
    )

    first = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    with source_path.open("ab") as stream:
        stream.write(b"second\n")
    second = participant.prepare_checkpoint(1)
    participant.checkpoint_committed(1)

    assert len(first.segments) == 1
    assert len(second.segments) == 1
    assert participant.last_bytes_read == len(b"second\n")

    restored_root = tmp_path / "restored"
    restored = EmitterSpoolParticipant(
        emitters={"syslog": SimpleNamespace(_writers={})},
        output_root=restored_root,
    )
    restored.restore_checkpoint(
        second.head.payload,
        tuple(segment.payload for segment in (*first.segments, *second.segments)),
    )

    assert (restored_root / "host" / "events.log").read_bytes() == b"first\nsecond\n"


def test_emitter_spool_restores_reclaimed_bash_routes_from_suffix_and_reset_chunks(
    tmp_path: Path,
) -> None:
    def event(command: str, second: int) -> dict[str, object]:
        return {
            "command": command,
            "host_fqdn": "linux-01.example.test",
            "hostname": "linux-01",
            "timestamp": datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=second),
            "username": "alice",
        }

    source_root = tmp_path / "source"
    source = BashHistoryEmitter(load_format("bash_history"), source_root)
    source.enable_incremental_checkpointing()
    participant = EmitterSpoolParticipant(
        emitters={"bash_history": source},
        output_root=source_root,
    )
    source.emit_event(event("first", 10))
    source.barrier_flush()
    first = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    assert source._writers == {}

    source.emit_event(event("second", 20))
    source.barrier_flush()
    second = participant.prepare_checkpoint(1)
    participant.checkpoint_committed(1)
    assert participant.last_bytes_read == len(
        f"#{int(datetime(2026, 1, 1, 0, 0, 20, tzinfo=UTC).timestamp())}\nsecond\n".encode()
    )

    source.emit_event(event("history -c", 25))
    source.emit_event(event("survivor", 30))
    source.barrier_flush()
    third = participant.prepare_checkpoint(2)
    participant.checkpoint_committed(2)
    expected = (
        f"#{int(datetime(2026, 1, 1, 0, 0, 30, tzinfo=UTC).timestamp())}\nsurvivor\n"
    ).encode()
    assert participant.last_bytes_read == len(expected)

    restored_root = tmp_path / "restored"
    restored_emitter = BashHistoryEmitter(load_format("bash_history"), restored_root)
    restored_emitter.enable_incremental_checkpointing()
    restored = EmitterSpoolParticipant(
        emitters={"bash_history": restored_emitter},
        output_root=restored_root,
    )
    restored.restore_checkpoint(
        third.head.payload,
        tuple(segment.payload for seal in (first, second, third) for segment in seal.segments),
    )
    source_path = source_root / "linux-01.example.test/bash_history/alice.bash_history"
    restored_path = restored_root / "linux-01.example.test/bash_history/alice.bash_history"
    assert source_path.read_bytes() == expected
    assert restored_path.read_bytes() == expected

    source.emit_event(event("continued", 40))
    restored_emitter.emit_event(event("continued", 40))
    source.close()
    restored_emitter.close()
    assert restored_path.read_bytes() == source_path.read_bytes()


def test_checkpoint_test_synchronizer_blocks_after_durable_cursor_until_acknowledged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sync_directory = tmp_path / "sync"
    sync_directory.mkdir()
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "checkpoint synchronization")
    monkeypatch.setenv("EFORGE_TEST_CHECKPOINT_SYNC_DIR", str(sync_directory))
    hook = checkpoint_test_synchronizer_from_environment()
    assert hook is not None
    cursor = CheckpointCursor(
        phase="collection",
        completed_simulated_hours=6,
        next_hour="2026-01-01T06:00:00+00:00",
    )
    completed: list[bool] = []
    worker = Thread(target=lambda: (hook(cursor), completed.append(True)))
    worker.start()
    marker = sync_directory / "00000000000000000006.ready"
    deadline = time.monotonic() + 2
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.01)

    assert json.loads(marker.read_text(encoding="utf-8")) == {
        "completed_simulated_hours": 6,
        "next_hour": "2026-01-01T06:00:00+00:00",
        "phase": "collection",
    }
    assert completed == []
    (sync_directory / "00000000000000000006.continue").touch()
    worker.join(timeout=2)
    assert completed == [True]


def test_checkpoint_publication_synchronizer_blocks_at_selected_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sync_directory = tmp_path / "publication-sync"
    sync_directory.mkdir()
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "checkpoint publication synchronization")
    monkeypatch.setenv(
        "EFORGE_TEST_CHECKPOINT_PUBLICATION_SYNC_DIR",
        str(sync_directory),
    )
    monkeypatch.setenv("EFORGE_TEST_CHECKPOINT_PUBLICATION_SYNC_SEQUENCE", "3")
    monkeypatch.setenv("EFORGE_TEST_CHECKPOINT_PUBLICATION_SYNC_STAGE", "recovery_published")
    hook = checkpoint_publication_test_synchronizer_from_environment()
    assert hook is not None
    completed: list[bool] = []
    worker = Thread(target=lambda: (hook("recovery_published", 3), completed.append(True)))
    worker.start()
    marker = sync_directory / "00000000000000000003.recovery_published.ready"
    deadline = time.monotonic() + 2
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.01)

    assert json.loads(marker.read_text(encoding="utf-8")) == {
        "sequence": 3,
        "stage": "recovery_published",
    }
    assert completed == []
    (sync_directory / "00000000000000000003.recovery_published.continue").touch()
    worker.join(timeout=2)
    assert completed == [True]


def _checkpoint_snort_event(second: int, *, candidate: bool) -> dict[str, object]:
    event: dict[str, object] = {
        "timestamp": datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=second),
        "gid": 1,
        "sid": 1001,
        "rev": 1,
        "message": f"checkpoint row {second}",
        "classification": "misc-activity",
        "priority": 2,
        "protocol": "TCP",
        "src_ip": "10.0.0.1",
        "src_port": 50_000 + second,
        "dst_ip": "10.0.0.2",
        "dst_port": 443,
        "_cluster_id": "checkpoint-cluster",
        "_occurrence_id": f"checkpoint-occurrence-{second}",
        "_ids_origin": "built_in" if candidate else "raw",
    }
    if candidate:
        event["_ids_candidate"] = True
    return event


def _emit_checkpoint_snort_pair(emitter: SnortEmitter, first_second: int) -> None:
    emitter.emit_event(_checkpoint_snort_event(first_second, candidate=True))
    emitter.emit_raw(_checkpoint_snort_event(first_second + 1, candidate=False))
    emitter.barrier_flush()


def test_resumable_ids_digest_matches_standard_sha256_across_restore() -> None:
    """Numeric digest state remains byte-compatible with standard SHA-256."""

    payloads = (b"first", b"-second" * 20, b"-tail")
    digest = IdsDigest()
    digest.update(payloads[0])
    digest.update(payloads[1])
    restored = IdsDigest.from_checkpoint_state(digest.checkpoint_state())
    digest.update(payloads[2])
    restored.update(payloads[2])

    expected = hashlib.sha256(b"".join(payloads)).hexdigest()
    assert digest.hexdigest() == expected
    assert restored.hexdigest() == expected


def test_snort_spool_seals_only_new_candidates_and_resumes_digest_state(
    tmp_path: Path,
) -> None:
    """Candidate segments and numeric SHA state resume without replaying old alerts."""

    source_output = tmp_path / "source" / "snort.log"
    source = SnortEmitter(load_format("snort_alert"), source_output, threaded=False)
    participant = SnortSpoolParticipant(source)

    _emit_checkpoint_snort_pair(source, 0)
    first = participant.prepare_checkpoint(0)
    assert participant.last_rows_read == 1
    assert len(first.segments) == 1
    participant.checkpoint_committed(0)

    _emit_checkpoint_snort_pair(source, 2)
    second = participant.prepare_checkpoint(1)
    assert participant.last_rows_read == 1
    assert len(second.segments) == 1
    participant.checkpoint_committed(1)
    unchanged = participant.prepare_checkpoint(2)
    assert participant.last_rows_read == 0
    assert unchanged.segments == ()
    participant.checkpoint_aborted(2)

    restored_output = tmp_path / "restored" / "snort.log"
    restored_output.parent.mkdir(parents=True)
    restored_output.write_bytes(source_output.read_bytes())
    restored = SnortEmitter(load_format("snort_alert"), restored_output, threaded=False)
    restored_participant = SnortSpoolParticipant(restored)
    restored_participant.restore_checkpoint(
        second.head.payload,
        tuple(segment.payload for segment in (*first.segments, *second.segments)),
    )

    _emit_checkpoint_snort_pair(source, 4)
    _emit_checkpoint_snort_pair(restored, 4)
    source.close()
    restored.close()

    assert restored_output.read_bytes() == source_output.read_bytes()
    assert restored.ids_evaluation_summary == source.ids_evaluation_summary


def test_snort_spool_rejects_missing_candidate_segment() -> None:
    """A head cannot claim a candidate sequence absent from its immutable chain."""

    document = {
        "candidate_sequence": 1,
        "evaluation": [],
        "known_sensors": ["__direct__"],
        "next_epoch": 1,
        "schema_version": "1",
        "spool_state": [1, *([0] * 20), ""],
    }
    participant = SnortSpoolParticipant(SimpleNamespace())

    with pytest.raises(CheckpointCorruptionError, match="segments are incomplete"):
        participant.restore_checkpoint(dumps(document), ())


def test_append_spool_seals_only_new_bytes_and_restores_fresh_files(tmp_path: Path) -> None:
    first_path = tmp_path / "active" / "first.log"
    second_path = tmp_path / "active" / "second.log"
    first_path.parent.mkdir()
    first_path.write_bytes(b"abcdef")
    second_path.write_bytes(b"123")
    participant = AppendOnlySpoolParticipant(
        owner="emitter-append",
        files={"first": first_path, "second": second_path},
        chunk_size=2,
    )

    first = participant.prepare_checkpoint(0)
    assert participant.last_bytes_read == 9
    participant.checkpoint_committed(0)
    with first_path.open("ab") as stream:
        stream.write(b"ghi")
    with second_path.open("ab") as stream:
        stream.write(b"45")
    second = participant.prepare_checkpoint(1)
    assert participant.last_bytes_read == 5
    participant.checkpoint_committed(1)

    restored_first = tmp_path / "restored" / "first.log"
    restored_second = tmp_path / "restored" / "second.log"
    restored = AppendOnlySpoolParticipant(
        owner="emitter-append",
        files={"first": restored_first, "second": restored_second},
        chunk_size=2,
    )
    restored.restore_checkpoint(
        second.head.payload,
        tuple(segment.payload for segment in (*first.segments, *second.segments)),
    )
    assert restored_first.read_bytes() == b"abcdefghi"
    assert restored_second.read_bytes() == b"12345"


def test_append_spool_aborted_delta_is_resealed_without_advancing(tmp_path: Path) -> None:
    path = tmp_path / "spool.log"
    path.write_bytes(b"first")
    participant = AppendOnlySpoolParticipant(owner="append", files={"main": path})
    prepared = participant.prepare_checkpoint(0)
    participant.checkpoint_aborted(0)
    retry = participant.prepare_checkpoint(0)

    assert retry == prepared
    assert participant.last_bytes_read == len(b"first")


def test_append_spool_rejects_replacement_and_corrupt_chain(tmp_path: Path) -> None:
    path = tmp_path / "spool.log"
    path.write_bytes(b"first")
    participant = AppendOnlySpoolParticipant(owner="append", files={"main": path})
    prepared = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    replacement = tmp_path / "replacement.log"
    replacement.write_bytes(b"first-more")
    os.replace(replacement, path)

    with pytest.raises(Exception, match="identity changed"):
        participant.prepare_checkpoint(1)

    restored_path = tmp_path / "restored.log"
    restored = AppendOnlySpoolParticipant(owner="append", files={"main": restored_path})
    corrupt = bytearray(prepared.segments[0].payload)
    corrupt[-1] ^= 1
    with pytest.raises(CheckpointCorruptionError, match="metadata changed"):
        restored.restore_checkpoint(prepared.head.payload, (bytes(corrupt),))


def test_immutable_spool_files_are_imported_once_and_restored(tmp_path: Path) -> None:
    source = tmp_path / "active"
    source.mkdir()
    files = {"run-0": source / "run-0.ndjson"}
    files["run-0"].write_bytes(b"b\na\n")
    participant = ImmutableSpoolFilesParticipant(
        owner="sort-runs",
        source_files=lambda: files,
        restore_path=lambda name: tmp_path / "restored" / f"{name}.ndjson",
    )

    first = participant.prepare_checkpoint(0)
    assert participant.last_bytes_read == 4
    participant.checkpoint_committed(0)
    files["run-1"] = source / "run-1.ndjson"
    files["run-1"].write_bytes(b"d\nc\n")
    second = participant.prepare_checkpoint(1)
    assert participant.last_bytes_read == 4
    assert len(second.segments) == 1
    participant.checkpoint_committed(1)

    restored = ImmutableSpoolFilesParticipant(
        owner="sort-runs",
        source_files=lambda: {},
        restore_path=lambda name: tmp_path / "restored" / f"{name}.ndjson",
    )
    restored.restore_checkpoint(
        second.head.payload,
        tuple(segment.payload for segment in (*first.segments, *second.segments)),
    )
    assert (tmp_path / "restored" / "run-0.ndjson").read_bytes() == b"b\na\n"
    assert (tmp_path / "restored" / "run-1.ndjson").read_bytes() == b"d\nc\n"


def test_sqlite_spool_seals_only_dirty_rows_and_rebuilds_fresh_database(
    tmp_path: Path,
) -> None:
    source = sqlite3.connect(tmp_path / "source.sqlite3")
    source.execute(
        "CREATE TABLE events (sequence INTEGER PRIMARY KEY, payload TEXT NOT NULL, phase TEXT)"
    )
    source.execute("CREATE INDEX events_phase ON events (phase)")
    source.execute("CREATE TABLE state (name TEXT PRIMARY KEY, value INTEGER NOT NULL)")
    source.executemany(
        "INSERT INTO events VALUES (?, ?, ?)",
        ((1, "one", "candidate"), (2, "two", "candidate")),
    )
    source.execute("INSERT INTO state VALUES ('count', 2)")
    source.commit()
    participant = SQLiteSpoolParticipant(
        owner="sqlite-spool",
        connection=lambda: source,
        tables=("events", "state"),
    )

    first = participant.prepare_checkpoint(0)
    assert participant.last_rows_read == 3
    participant.checkpoint_committed(0)
    source.execute("UPDATE events SET phase = 'final' WHERE sequence = 1")
    source.execute("DELETE FROM events WHERE sequence = 2")
    source.execute("INSERT INTO events VALUES (3, 'three', 'candidate')")
    source.execute("UPDATE state SET value = 3 WHERE name = 'count'")
    source.commit()
    statements: list[str] = []
    source.set_trace_callback(statements.append)
    second = participant.prepare_checkpoint(1)
    source.set_trace_callback(None)
    assert participant.last_rows_read == 4
    assert [sql for sql in statements if sql.startswith("PRAGMA table_info")] == [
        'PRAGMA table_info("events")',
        'PRAGMA table_info("state")',
    ]
    event_columns = ["sequence", "payload", "phase"]
    assert second.segments[0].payload == dumps(
        {
            "changes": [
                dict(
                    table="events",
                    rowid=1,
                    columns=event_columns,
                    deleted=False,
                    values=[1, "one", "final"],
                ),
                dict(table="events", rowid=2, columns=event_columns, deleted=True, values=[]),
                dict(
                    table="events",
                    rowid=3,
                    columns=event_columns,
                    deleted=False,
                    values=[3, "three", "candidate"],
                ),
                dict(
                    table="state",
                    rowid=1,
                    columns=["name", "value"],
                    deleted=False,
                    values=["count", 3],
                ),
            ],
            "kind": "delta",
            "schema": [],
            "schema_sha256": loads(first.head.payload)["schema_sha256"],
        }
    )
    participant.checkpoint_aborted(1)
    assert participant.prepare_checkpoint(1) == second
    participant.checkpoint_committed(1)
    unchanged = participant.prepare_checkpoint(2)
    assert participant.last_rows_read == 0
    assert unchanged.segments == ()
    participant.checkpoint_committed(2)

    target = sqlite3.connect(tmp_path / "target.sqlite3")
    target.execute(
        "CREATE TABLE events (sequence INTEGER PRIMARY KEY, payload TEXT NOT NULL, phase TEXT)"
    )
    target.execute("CREATE INDEX events_phase ON events (phase)")
    target.execute("CREATE TABLE state (name TEXT PRIMARY KEY, value INTEGER NOT NULL)")
    target.execute("INSERT INTO events VALUES (99, 'discard', 'candidate')")
    target.execute("INSERT INTO state VALUES ('count', 99)")
    target.commit()
    restored = SQLiteSpoolParticipant(
        owner="sqlite-spool",
        connection=lambda: target,
        tables=("events", "state"),
        initialize_tracking=False,
    )
    restored.restore_checkpoint(
        unchanged.head.payload,
        tuple(segment.payload for segment in (*first.segments, *second.segments)),
    )
    assert target.execute("SELECT * FROM events ORDER BY sequence").fetchall() == [
        (1, "one", "final"),
        (3, "three", "candidate"),
    ]
    assert target.execute("SELECT * FROM state").fetchall() == [("count", 3)]
    assert target.execute("PRAGMA index_list(events)").fetchall()
    source.close()
    target.close()


def test_controller_commits_only_due_transactional_participants(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    controller = IncrementalCheckpointController(
        store=store,
        fingerprint=_FINGERPRINT,
        checkpoint_hours=6,
        resolved_scenario=b"schema_version: '2.0'\n",
    )
    participant = _FakeParticipant()

    with pytest.raises(ValueError, match="not scheduled"):
        controller.commit(cursor=_cursor(5), participants=(participant,))
    first = controller.commit(cursor=_cursor(6), participants=(participant,))
    second = controller.commit(cursor=_cursor(12), participants=(participant,))

    assert first.sequence == 0
    assert second.sequence == 1
    assert participant.committed_sequence == 1
    assert participant.prepared_sequence is None
    assert controller.last_committed_cursor == _cursor(12)
    first_segments = store.segment_references(first)
    second_segments = store.segment_references(second)
    assert len(second_segments) == 2
    assert second_segments[0] == first_segments[0]

    recovered = store.recover(expected_fingerprint=_FINGERPRINT)
    fresh = _FakeParticipant()
    resumed = IncrementalCheckpointController.for_recovery(
        store=store,
        recovery=recovered,
        fingerprint=_FINGERPRINT,
        resolved_scenario=store.read_resolved_scenario(recovered),
    )
    assert resumed.cadence.hours == 6
    assert resumed.last_committed_cursor == recovered.manifest.cursor
    resumed.restore_participants(recovery=recovered, participants=(fresh,))
    assert fresh.restored == (
        {"committed": 0, "pending": 1},
        ([0], [1]),
    )

    disabled = IncrementalCheckpointController.for_recovery(
        store=store,
        recovery=recovered,
        fingerprint=_FINGERPRINT,
        resolved_scenario=store.read_resolved_scenario(recovered),
        checkpoint_hours=0,
    )
    assert not disabled.cadence.enabled


def test_resume_compatibility_allows_build_and_runtime_differences() -> None:
    current = {
        "behavior_surface_sha256": "d" * 64,
        "checkpoint_schema": "2.0",
        "evidenceforge_build_sha256": "b" * 64,
        "evidenceforge_version": "2.0.0rc2",
        "python": "3.12.9",
        "resolved_sha256": "c" * 64,
    }
    stored = dict(current)
    stored["evidenceforge_build_sha256"] = "a" * 64
    stored["evidenceforge_version"] = "2.0.0rc1"

    compatible = classify_resume_compatibility(
        stored_fingerprint="1" * 64,
        current_fingerprint="2" * 64,
        stored_components=stored,
        current_components=current,
    )
    changed_runtime = {**stored, "python": "3.12.8"}
    runtime_drift = classify_resume_compatibility(
        stored_fingerprint="1" * 64,
        current_fingerprint="2" * 64,
        stored_components=changed_runtime,
        current_components=current,
    )

    assert compatible.level == "load-compatible"
    assert compatible.output_equivalence == "not-guaranteed"
    assert not compatible.hard_mismatches
    assert not compatible.confirmation_required
    assert runtime_drift.level == "load-compatible"
    assert runtime_drift.runtime_differences == {
        "python": {"stored": "3.12.8", "current": "3.12.9"}
    }
    assert not runtime_drift.hard_mismatches
    assert runtime_drift.confirmation_required


@pytest.mark.parametrize(
    "hard_field",
    (
        "checkpoint_schema",
        "formats",
        "oob_hosts",
        "output_target",
        "resolved_sha256",
    ),
)
def test_resume_compatibility_rejects_every_hard_component(hard_field: str) -> None:
    current: dict[str, object] = {
        "behavior_surface_sha256": "d" * 64,
        "checkpoint_schema": "2.0",
        "dependencies": {"pydantic": "2.13.5"},
        "evidenceforge_build_sha256": "b" * 64,
        "evidenceforge_version": "2.0.0rc2",
        "formats": ["json"],
        "interpreter_cache_tag": "cpython-312",
        "machine": "arm64",
        "oob_hosts": [],
        "output_target": "default",
        "platform": "darwin",
        "python": "3.12.9",
        "python_compiler": "Clang 16.0.0",
        "python_implementation": "CPython",
        "resolved_sha256": "c" * 64,
        "sys_byteorder": "little",
    }
    stored = dict(current)
    stored[hard_field] = "changed"

    compatibility = classify_resume_compatibility(
        stored_fingerprint="1" * 64,
        current_fingerprint="2" * 64,
        stored_components=stored,
        current_components=current,
    )

    assert compatibility.level == "incompatible"
    assert compatibility.hard_mismatches == (hard_field,)


@pytest.mark.parametrize(
    "runtime_field",
    (
        "dependencies",
        "interpreter_cache_tag",
        "machine",
        "platform",
        "python",
        "python_compiler",
        "python_implementation",
        "sys_byteorder",
    ),
)
def test_resume_compatibility_attempts_every_runtime_component(runtime_field: str) -> None:
    current: dict[str, object] = {
        "behavior_surface_sha256": "d" * 64,
        "checkpoint_schema": "2.0",
        "dependencies": {"pydantic": "2.13.5"},
        "evidenceforge_build_sha256": "b" * 64,
        "evidenceforge_version": "2.0.0rc2",
        "formats": ["json"],
        "interpreter_cache_tag": "cpython-312",
        "machine": "arm64",
        "oob_hosts": [],
        "output_target": "default",
        "platform": "darwin",
        "python": "3.12.9",
        "python_compiler": "Clang 16.0.0",
        "python_implementation": "CPython",
        "resolved_sha256": "c" * 64,
        "sys_byteorder": "little",
    }
    stored = dict(current)
    stored[runtime_field] = "changed"

    compatibility = classify_resume_compatibility(
        stored_fingerprint="1" * 64,
        current_fingerprint="2" * 64,
        stored_components=stored,
        current_components=current,
    )

    assert compatibility.level == "load-compatible"
    assert runtime_field in compatibility.runtime_differences
    assert compatibility.confirmation_required
    assert not compatibility.hard_mismatches


def test_verification_disposal_closes_sqlite_without_normal_emitter_close() -> None:
    from evidenceforge.generation.emitters.verification_resources import VerificationResources

    connection = sqlite3.connect(":memory:")

    class ScratchEmitter:
        def __init__(self) -> None:
            self._connection = connection
            self._verification_resources = VerificationResources(self)
            self._verification_resources.register("connection", "_connection")
            self._thread = None
            self._stop_event = None
            self.close_called = False

        def close(self) -> None:
            self.close_called = True

    emitter = ScratchEmitter()
    engine = object.__new__(GenerationEngine)
    engine.emitters = {"scratch": emitter}

    engine._dispose_checkpoint_verification_scratch()

    assert emitter.close_called is False
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")


@pytest.mark.parametrize("resumed_cadence", (6, 0))
def test_load_compatible_controller_publishes_same_cursor_migration(
    tmp_path: Path,
    resumed_cadence: int,
) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    original = IncrementalCheckpointController(
        store=store,
        fingerprint="1" * 64,
        checkpoint_hours=6,
        resolved_scenario=b"schema_version: '2.0'\n",
        fingerprint_components={"evidenceforge_build_sha256": "a" * 64},
    )
    original_participant = _FakeParticipant()
    first = original.commit(cursor=_cursor(6), participants=(original_participant,))
    recovery = store.recover()
    restored = _FakeParticipant()
    resumed = IncrementalCheckpointController.for_recovery(
        store=store,
        recovery=recovery,
        fingerprint="2" * 64,
        resolved_scenario=store.read_resolved_scenario(recovery),
        fingerprint_components={"evidenceforge_build_sha256": "b" * 64},
        compatibility_level="load-compatible",
        checkpoint_hours=resumed_cadence,
        resume_policy="attempt",
        behavior_change="material",
        behavior_change_ids=("changed-rendering",),
        runtime_differences={"python": {"stored": "3.12.9", "current": "3.13.0"}},
        confirmation_status="explicit-attempt",
    )
    resumed.restore_participants(recovery=recovery, participants=(restored,))

    migrated = resumed.commit_migration(participants=(restored,))

    assert migrated is not None
    assert migrated.sequence == first.sequence + 1
    assert migrated.cursor == first.cursor
    assert migrated.run_fingerprint == "2" * 64
    assert migrated.checkpoint_hours == resumed_cadence
    assert migrated.metadata["fingerprint_components"] == {"evidenceforge_build_sha256": "b" * 64}
    assert migrated.metadata["resume_provenance"] == resumed.resume_provenance
    assert resumed.resume_provenance["origin_fingerprint"] == "1" * 64
    assert resumed.resume_provenance["migration_count"] == 1
    assert resumed.resume_provenance["origin_build"] == {"evidenceforge_build_sha256": "a" * 64}
    assert resumed.resume_provenance["current_build"] == {"evidenceforge_build_sha256": "b" * 64}
    assert resumed.resume_provenance["transitions"][-1]["classification"] == "load-compatible"
    assert resumed.resume_provenance["transitions"][-1]["accepted_policy"] == "attempt"
    assert resumed.resume_provenance["transitions"][-1]["behavior_change"] == "material"
    assert resumed.resume_provenance["transitions"][-1]["behavior_change_ids"] == [
        "changed-rendering"
    ]
    assert resumed.resume_provenance["transitions"][-1]["confirmation_status"] == (
        "explicit-attempt"
    )
    assert "python" in resumed.resume_provenance["transitions"][-1]["runtime_differences"]
    assert [sequence for sequence, _digest in store.recovery_index_entries()] == [1, 0]


def test_controller_rejects_participant_schema_mismatch_before_hydration(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    controller = IncrementalCheckpointController(
        store=store,
        fingerprint=_FINGERPRINT,
        checkpoint_hours=6,
        resolved_scenario=b"schema_version: '2.0'\n",
    )
    participant = _FakeParticipant()
    controller.commit(cursor=_cursor(6), participants=(participant,))
    recovery = store.recover()
    changed = _FakeParticipant()
    changed.checkpoint_schema_version = "2"

    with pytest.raises(CheckpointError, match="runtime requires '2'"):
        controller.restore_participants(recovery=recovery, participants=(changed,))
    assert changed.restored is None


def test_controller_restores_participants_in_dependency_order(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    controller = IncrementalCheckpointController(
        store=store,
        fingerprint=_FINGERPRINT,
        checkpoint_hours=6,
        resolved_scenario=b"schema_version: '2.0'\n",
    )
    committed_order: list[str] = []
    manifest = controller.commit(
        cursor=_cursor(6),
        participants=(
            _RestoreOrderParticipant("dependent", 30, committed_order),
            _RestoreOrderParticipant("authority", 10, committed_order),
            _RestoreOrderParticipant("registry", 20, committed_order),
        ),
    )
    recovered = store.recover(expected_fingerprint=_FINGERPRINT)
    restored_order: list[str] = []

    controller.restore_participants(
        recovery=recovered,
        participants=(
            _RestoreOrderParticipant("dependent", 30, restored_order),
            _RestoreOrderParticipant("authority", 10, restored_order),
            _RestoreOrderParticipant("registry", 20, restored_order),
        ),
    )

    assert manifest.metadata["participant_owners"] == ["authority", "dependent", "registry"]
    assert restored_order == ["authority", "registry", "dependent"]


def test_controller_aborts_every_prepared_participant_on_store_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    controller = IncrementalCheckpointController(
        store=store,
        fingerprint=_FINGERPRINT,
        checkpoint_hours=6,
        resolved_scenario=b"schema_version: '2.0'\n",
    )
    participant = _FakeParticipant()

    def fail_commit(**kwargs: object) -> CheckpointManifest:
        raise OSError("injected publication failure")

    monkeypatch.setattr(store, "commit", fail_commit)
    with pytest.raises(OSError, match="injected"):
        controller.commit(cursor=_cursor(6), participants=(participant,))
    assert participant.aborted == [0]
    assert participant.committed_sequence == -1
    assert participant.prepared_sequence is None


def test_store_retries_sequence_after_failure_before_index_publication(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    original_publish = store._publish_index

    def fail_publish(_manifest: CheckpointManifest, _payload: bytes) -> None:
        raise OSError("injected index publication failure")

    monkeypatch.setattr(store, "_publish_index", fail_publish)
    with pytest.raises(OSError, match="index publication"):
        _commit(store, sequence=0, hour=6, payload=b"first attempt")
    assert (store.recovery / "00000000000000000000").exists()
    assert not store.index_path.exists()

    monkeypatch.setattr(store, "_publish_index", original_publish)
    retried = _commit(store, sequence=0, hour=6, payload=b"first attempt")

    assert store.recover(expected_fingerprint=_FINGERPRINT).manifest == retried


def test_store_treats_rotation_failure_after_index_as_committed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")

    def fail_rotation() -> None:
        raise OSError("injected recovery rotation failure")

    monkeypatch.setattr(store, "_rotate_recoveries", fail_rotation)
    with caplog.at_level("WARNING"):
        manifest = _commit(store, sequence=0, hour=6, payload=b"durable")

    assert store.recover(expected_fingerprint=_FINGERPRINT).manifest == manifest
    assert "Deferred checkpoint recovery rotation" in caplog.text


def test_store_cleans_partial_content_write_and_retries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    original_write = checkpoint_store_module._write_new_file
    failed = False

    def partial_write(path: Path, payload: bytes, *, mode: int = 0o600) -> None:
        nonlocal failed
        if not failed and ".pending-" in path.name and path.parent.parent.name == "segments":
            failed = True
            path.write_bytes(payload[: max(1, len(payload) // 2)])
            raise OSError("injected partial segment write")
        original_write(path, payload, mode=mode)

    monkeypatch.setattr(checkpoint_store_module, "_write_new_file", partial_write)
    with pytest.raises(OSError, match="partial segment"):
        _commit(store, sequence=0, hour=6, payload=b"segment payload")
    assert not store.index_path.exists()
    assert not list(store.objects.rglob("*.pending-*"))

    manifest = _commit(store, sequence=0, hour=6, payload=b"segment payload")
    assert store.recover(expected_fingerprint=_FINGERPRINT).manifest == manifest


def test_store_retries_after_interrupted_catalog_compaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    first = _commit(store, sequence=0, hour=6, payload=b"first")
    original_write = store._write_catalog_node
    calls = 0

    def fail_parent(*args: object, **kwargs: object) -> object:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("injected catalog compaction failure")
        return original_write(*args, **kwargs)

    monkeypatch.setattr(store, "_write_catalog_node", fail_parent)
    with pytest.raises(OSError, match="catalog compaction"):
        _commit(
            store,
            sequence=1,
            hour=12,
            inherited=first.segment_catalogs,
            payload=b"second",
        )

    monkeypatch.setattr(store, "_write_catalog_node", original_write)
    second = _commit(
        store,
        sequence=1,
        hour=12,
        inherited=first.segment_catalogs,
        payload=b"second",
    )
    assert store.recover(expected_fingerprint=_FINGERPRINT).manifest == second


def test_store_rejects_checkpoint_path_traversal_even_with_rehashed_manifest(
    tmp_path: Path,
) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    manifest = _commit(store, sequence=0, hour=6, payload=b"first")
    manifest_path = store.recovery / f"{manifest.sequence:020d}" / "manifest.json"
    document = json.loads(manifest_path.read_text(encoding="utf-8"))
    document["participant_heads"][0]["relative_path"] = "../outside.bin"
    payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    manifest_path.write_bytes(payload)
    index = json.loads(store.index_path.read_text(encoding="utf-8"))
    index["recoveries"][0]["manifest_sha256"] = hashlib.sha256(payload).hexdigest()
    store.index_path.write_text(
        json.dumps(index, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )

    with pytest.raises(CheckpointCorruptionError, match="unsafe checkpoint relative path"):
        store.recover(expected_fingerprint=_FINGERPRINT)


def test_store_rejects_externally_writable_segment(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    manifest = _commit(store, sequence=0, hour=6, payload=b"first")
    segment_path = store.workspace / store.segment_references(manifest)[0].relative_path
    if os.name == "nt":
        subprocess.run(
            ["icacls", str(segment_path), "/grant", "*S-1-1-0:(W)"],
            check=True,
            capture_output=True,
            timeout=10,
        )
    else:
        segment_path.chmod(0o666)

    with pytest.raises(CheckpointCorruptionError, match="externally writable"):
        store.recover(expected_fingerprint=_FINGERPRINT)


def test_store_shares_inherited_segments_without_reprocessing_them(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    first = _commit(
        store,
        sequence=0,
        hour=6,
        payload=b"first delta" * 100,
    )
    first_segments = store.segment_references(first)
    first_segment = first_segments[0]
    first_path = store.workspace / first_segment.relative_path
    first_stat = first_path.stat()

    second = _commit(
        store,
        sequence=1,
        hour=12,
        inherited=first.segment_catalogs,
        payload=b"second delta" * 100,
        references=(first_segment.sha256,),
    )

    second_segments = store.segment_references(second)
    assert len(second_segments) == 2
    assert second_segments[0] == first_segment
    assert [segment.owner_ordinal for segment in second_segments] == [0, 1]
    assert first_path.stat().st_ino == first_stat.st_ino
    assert first_path.stat().st_mtime_ns == first_stat.st_mtime_ns
    recovery = store.recover(expected_fingerprint=_FINGERPRINT)
    assert recovery.manifest.sequence == 1
    assert store.read_segment(recovery.segments[0]) == b"first delta" * 100
    assert store.read_segment(recovery.segments[1]) == b"second delta" * 100


def test_store_size_tiers_catalogs_without_flat_manifest_growth(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    catalogs = ()
    manifest = None
    for sequence in range(32):
        manifest = _commit(
            store,
            sequence=sequence,
            hour=(sequence + 1) * 6,
            inherited=catalogs,
            payload=f"delta-{sequence}".encode(),
        )
        catalogs = manifest.segment_catalogs

    assert manifest is not None
    assert [catalog.level for catalog in manifest.segment_catalogs] == [5]
    assert len(store.segment_references(manifest)) == 32
    manifest_path = store.recovery / f"{manifest.sequence:020d}" / "manifest.json"
    assert manifest_path.stat().st_size < 4_096


def test_store_falls_back_when_newest_segment_catalog_is_corrupt(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    first = _commit(store, sequence=0, hour=6, payload=b"first")
    second = _commit(
        store,
        sequence=1,
        hour=12,
        inherited=first.segment_catalogs,
        payload=b"second",
    )
    newest_catalog = store.workspace / second.segment_catalogs[0].relative_path
    newest_catalog.write_bytes(b"tampered")

    recovery = store.recover(expected_fingerprint=_FINGERPRINT)

    assert recovery.used_fallback
    assert recovery.manifest.sequence == 0
    assert recovery.warning is not None
    assert "newest generation checkpoint was corrupt" in recovery.warning


def test_store_initialization_probes_filesystem_only_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    calls = 0
    original = store._probe_filesystem

    def counted_probe() -> None:
        nonlocal calls
        calls += 1
        original()

    monkeypatch.setattr(store, "_probe_filesystem", counted_probe)
    store.initialize()
    store.initialize()
    store.persist_resolved_scenario(b"schema_version: '2.0'\n")

    assert calls == 1


def test_store_rotates_manifests_and_collects_unreferenced_segments_outside_commit(
    tmp_path: Path,
) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    first = _commit(store, sequence=0, hour=6, payload=b"retired")
    first_segment = store.segment_references(first)[0]
    retired_path = store.workspace / first_segment.relative_path
    second = _commit(
        store,
        sequence=1,
        hour=12,
        payload=b"retained",
    )
    retained = second.segment_catalogs
    _commit(store, sequence=2, hour=18, inherited=retained)
    assert retired_path.exists()
    _commit(store, sequence=3, hour=24, inherited=retained)
    assert retired_path.exists()
    assert [path.name for path in store._recovery_directories()] == [
        "00000000000000000003",
        "00000000000000000002",
    ]
    store.collect_garbage()
    assert not retired_path.exists()


def test_store_falls_back_when_newest_head_is_corrupt(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    first = _commit(store, sequence=0, hour=6, payload=b"first")
    second = _commit(
        store,
        sequence=1,
        hour=12,
        inherited=first.segment_catalogs,
        payload=b"second",
    )
    newest_head = store.workspace / second.participant_heads[0].relative_path
    newest_head.write_bytes(b"tampered")

    recovery = store.recover(expected_fingerprint=_FINGERPRINT)

    assert recovery.used_fallback
    assert recovery.manifest.sequence == 0
    assert recovery.warning is not None
    assert "newest generation checkpoint was corrupt" in recovery.warning


def test_store_authenticates_manifest_through_recovery_index(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    first = _commit(store, sequence=0, hour=6, payload=b"first")
    second = _commit(
        store,
        sequence=1,
        hour=12,
        inherited=first.segment_catalogs,
        payload=b"second",
    )
    newest_manifest = store.workspace / "recovery" / f"{second.sequence:020d}" / "manifest.json"
    document = json.loads(newest_manifest.read_text(encoding="utf-8"))
    document["metadata"] = {"tampered": True}
    newest_manifest.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")

    recovery = store.recover(expected_fingerprint=_FINGERPRINT)

    assert recovery.used_fallback
    assert recovery.manifest.sequence == 0
    assert recovery.warning is not None
    assert "manifest failed index validation" in recovery.warning


def test_store_rejects_corrupt_authoritative_recovery_index(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    _commit(store, sequence=0, hour=6, payload=b"first")
    store.index_path.write_text('{"recoveries": []}', encoding="utf-8")

    with pytest.raises(CheckpointCorruptionError, match="invalid entry set"):
        store.recover(expected_fingerprint=_FINGERPRINT)


def test_store_rejects_fingerprint_mismatch_without_falling_back(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    _commit(store, sequence=0, hour=6, payload=b"first")
    with pytest.raises(CheckpointCompatibilityError, match="fingerprint"):
        store.recover(expected_fingerprint="2" * 64)


def test_store_rejects_symlinked_content(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    manifest = _commit(store, sequence=0, hour=6, payload=b"first")
    segment_path = store.workspace / store.segment_references(manifest)[0].relative_path
    replacement = tmp_path / "replacement"
    replacement.write_bytes(segment_path.read_bytes())
    segment_path.unlink()
    segment_path.symlink_to(replacement)
    with pytest.raises(CheckpointCorruptionError, match="symlink"):
        store.recover(expected_fingerprint=_FINGERPRINT)


def test_store_deduplicates_identical_segment_content(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    first = _commit(store, sequence=0, hour=6, payload=b"same")
    second = _commit(
        store,
        sequence=1,
        hour=12,
        inherited=first.segment_catalogs,
        payload=b"same",
    )

    segments = store.segment_references(second)
    assert [segment.owner_ordinal for segment in segments] == [0, 1]
    assert segments[0].sha256 == segments[1].sha256


def test_run_lock_rejects_live_owner_and_reclaims_dead_local_owner(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    first = RunLock(workspace)
    first.acquire()
    with pytest.raises(CheckpointLockError, match="live process"):
        RunLock(workspace).acquire()
    first.release()

    workspace.mkdir(exist_ok=True)
    lock_path = workspace / "run.lock"
    lock_path.write_text(
        json.dumps({"hostname": socket.gethostname(), "pid": 2**31 - 1}),
        encoding="utf-8",
    )
    replacement = RunLock(workspace)
    replacement.acquire()
    assert json.loads(lock_path.read_text(encoding="utf-8"))["pid"] == os.getpid()
    replacement.release()


def test_store_rejects_unknown_segment_reference(tmp_path: Path) -> None:
    store = IncrementalCheckpointStore(tmp_path / "output")
    _commit(store, sequence=0, hour=6, references=("4" * 64,))

    with pytest.raises(CheckpointCorruptionError, match="unknown segments"):
        store.recover(expected_fingerprint=_FINGERPRINT)


def test_shared_ids_routes_resume_separate_candidate_streams(tmp_path: Path) -> None:
    routes = {"ids:lan": ("probe", "capture-lan"), "ids:wan": ("probe", "capture-wan")}

    def emitter(root: Path) -> SnortEmitter:
        output = SnortEmitter(load_format("snort_alert"), root, sensor_hostnames=list(routes))
        output.configure_sensor_directories(routes)
        return output

    before = emitter(tmp_path / "before")
    participant = SnortSpoolParticipant(before)
    for number, key in enumerate(routes):
        before.emit_event(
            {**_checkpoint_snort_event(number, candidate=True), "_sensor_hostnames": [key]}
        )
    before.barrier_flush()
    seal = participant.prepare_checkpoint(0)
    participant.checkpoint_committed(0)
    after = emitter(tmp_path / "after")
    SnortSpoolParticipant(after).restore_checkpoint(
        seal.head.payload, tuple(segment.payload for segment in seal.segments)
    )
    before.close()
    after.close()
    assert before.ids_evaluation_summary == after.ids_evaluation_summary
    assert set(after.ids_evaluation_summary) == set(routes)
    for number, parts in enumerate(routes.values()):
        path = Path(*parts, "snort_alert.log")
        lines = (tmp_path / "after" / path).read_text()
        assert lines == (tmp_path / "before" / path).read_text()
        assert f"checkpoint row {number}" in lines
        assert len(lines.splitlines()) == 1


def test_shared_zeek_routes_resume_separate_sorted_streams(tmp_path: Path) -> None:
    from evidenceforge.generation.emitters.zeek import ZeekEmitter

    routes = {"zeek:lan": ("probe", "capture-lan"), "zeek:wan": ("probe", "capture-wan")}

    def prepare(root: Path) -> tuple[ZeekEmitter, EmitterSpoolParticipant]:
        output = ZeekEmitter(load_format("zeek_conn"), root, sensor_hostnames=list(routes))
        output.configure_sensor_directories(routes)
        output.enable_incremental_checkpointing()
        return output, EmitterSpoolParticipant(emitters={"zeek_conn": output}, output_root=root)

    before, original = prepare(tmp_path / "before")
    for key in routes:
        before.emit_to_sensors(json.dumps({"ts": 2.0, "uid": key}), [key])
    before.barrier_flush()
    seal = original.prepare_checkpoint(0)
    original.checkpoint_committed(0)
    after, restored = prepare(tmp_path / "after")
    restored.restore_checkpoint(
        seal.head.payload, tuple(segment.payload for segment in seal.segments)
    )
    for output in (before, after):
        for key in routes:
            output.emit_to_sensors(json.dumps({"ts": 1.0, "uid": key}), [key])
        output.close()
    for key, parts in routes.items():
        path = Path(*parts, "conn.json")
        payload = (tmp_path / "after" / path).read_text()
        assert payload == (tmp_path / "before" / path).read_text()
        assert [json.loads(line) for line in payload.splitlines()] == [
            {"ts": 1.0, "uid": key},
            {"ts": 2.0, "uid": key},
        ]
