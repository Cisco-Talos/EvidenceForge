# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Tests for standards-valid canonical OCSP transaction planning."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.x509.ocsp import load_der_ocsp_request

import evidenceforge.generation.rsa_material as rsa_material
from evidenceforge.events.base import OccurrenceBuilder
from evidenceforge.events.cryptography import TlsCertificatePresentationPlan
from evidenceforge.generation.actions import ocsp_transaction as ocsp_module
from evidenceforge.generation.actions import tls_certificate as tls_certificate_module
from evidenceforge.generation.actions.ocsp_transaction import (
    OcspTransactionActionBundle,
    OcspTransactionPlanner,
    OcspTransactionRequest,
)
from evidenceforge.generation.actions.tls_certificate import TlsCertificatePlanner
from evidenceforge.generation.cryptographic_material import CryptographicMaterialRegistry
from evidenceforge.models.scenario import System
from evidenceforge.utils.rng import generation_seed_scope
from tests.network_factories import network_plan

_EVENT_TIME = datetime(2024, 10, 14, 12, 0, tzinfo=UTC)
_ISSUER_CONFIG = {
    "name": "CN=R3, O=Let's Encrypt, C=US",
    "validity_days_min": 90,
    "validity_days_max": 90,
    "not_before_max_days": 30,
}


def _presentation(
    registry: CryptographicMaterialRegistry,
    *,
    backend: str = "www.example.com",
) -> tuple[TlsCertificatePlanner, TlsCertificatePresentationPlan]:
    planner = TlsCertificatePlanner(registry)
    return planner, planner.plan(
        backend_identity=backend,
        cert_name=backend,
        issuer_config=_ISSUER_CONFIG,
        event_time=_EVENT_TIME,
        connection_identity="CTestTlsOne",
        key_type="rsa",
        key_size=2048,
        san_dns=(backend,),
    )


def _tls_event(
    presentation: TlsCertificatePresentationPlan, *, timestamp: datetime = _EVENT_TIME
) -> OccurrenceBuilder:
    return OccurrenceBuilder(
        timestamp=timestamp,
        event_type="connection",
        network=network_plan(
            src_ip="10.0.10.25",
            src_port=51000,
            dst_ip="93.184.216.34",
            dst_port=443,
            protocol="tcp",
            service="ssl",
            zeek_uid="CTestTlsOne",
        ),
        tls_presentation=presentation,
    )


def test_ocsp_request_round_trips_exact_certificate_and_issuer_identity() -> None:
    registry = CryptographicMaterialRegistry()
    tls_planner, presentation = _presentation(registry)
    planner = OcspTransactionPlanner(registry, tls_planner)
    issuer = tls_planner.authority_material(presentation.leaf.issuer_name)
    request = OcspTransactionRequest(
        tls_event=_tls_event(presentation),
        certificate=presentation.leaf,
        issuer=issuer,
        cert_name="www.example.com",
    )

    plan = planner.plan(request)
    parsed = load_der_ocsp_request(plan.request_der)
    path_der = base64.b64decode(unquote(plan.request_path.lstrip("/")), validate=True)

    assert path_der == plan.request_der
    assert parsed.serial_number == presentation.leaf.serial_number_int
    assert parsed.issuer_name_hash == plan.issuer_name_hash
    assert parsed.issuer_key_hash == plan.issuer_key_hash
    assert parsed.hash_algorithm.name == plan.hash_algorithm == "sha1"
    assert plan.certificate_status == "good"
    assert plan.revocation_time is None


@pytest.mark.parametrize("algorithm", ["sha1", "sha256"])
def test_ocsp_rsa_issuer_hash_stays_stable_across_leaves_without_prime_search(
    monkeypatch: pytest.MonkeyPatch, algorithm: str
) -> None:
    def unexpected_prime_search(_identity: str, _bits: int) -> int:
        pytest.fail("Synthetic TLS issuer material entered RSA prime search")

    monkeypatch.setattr(rsa_material, "_deterministic_rsa_prime", unexpected_prime_search)
    config = {**ocsp_module.ocsp_config(), "request_hash_algorithm": algorithm}
    monkeypatch.setattr(ocsp_module, "ocsp_config", lambda: config)
    chain_config = {
        **tls_certificate_module.certificate_chain_config(),
        "include_intermediate_probability": 1.0,
    }
    monkeypatch.setattr(tls_certificate_module, "certificate_chain_config", lambda: chain_config)

    registry = CryptographicMaterialRegistry()
    tls_planner = TlsCertificatePlanner(registry)
    with generation_seed_scope(63102):
        issuer = tls_planner.authority_material(str(_ISSUER_CONFIG["name"]))
        _, first_leaf = _presentation(registry, backend="one.ocsp.example")
        _, second_leaf = _presentation(registry, backend="two.ocsp.example")
        planner = OcspTransactionPlanner(registry, tls_planner)
        first, second = (
            planner.plan(
                OcspTransactionRequest(
                    tls_event=_tls_event(presentation),
                    certificate=presentation.leaf,
                    issuer=issuer,
                    cert_name=presentation.backend_identity,
                )
            )
            for presentation in (first_leaf, second_leaf)
        )

    first_request = load_der_ocsp_request(first.request_der)
    second_request = load_der_ocsp_request(second.request_der)
    assert issuer.key_type == "rsa"
    assert first_leaf.certificates[1] == second_leaf.certificates[1]
    assert first_leaf.certificates[1].subject_name == issuer.subject_name
    assert first_leaf.leaf.public_key_spki_der != second_leaf.leaf.public_key_spki_der
    public_key = serialization.load_der_public_key(issuer.public_key_spki_der)
    public_key_der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.PKCS1
    )
    assert issuer.public_key_bitstring == public_key_der
    expected_key_hash = hashlib.new(algorithm, public_key_der, usedforsecurity=False)
    expected_key_digest = expected_key_hash.digest()
    assert first_request.issuer_key_hash == first.issuer_key_hash == expected_key_digest
    assert second_request.issuer_key_hash == second.issuer_key_hash == expected_key_digest
    assert first_request.serial_number == first_leaf.leaf.serial_number_int
    assert second_request.serial_number == second_leaf.leaf.serial_number_int
    assert first_request.serial_number != second_request.serial_number
    assert first_request.hash_algorithm.name == second_request.hash_algorithm.name == algorithm


def test_ocsp_cache_bucket_is_stable_and_certificate_identity_changes_request() -> None:
    registry = CryptographicMaterialRegistry()
    tls_planner, presentation = _presentation(registry)
    planner = OcspTransactionPlanner(registry, tls_planner)
    issuer = tls_planner.authority_material(presentation.leaf.issuer_name)
    first = planner.plan(
        OcspTransactionRequest(
            _tls_event(presentation), presentation.leaf, issuer, "www.example.com"
        )
    )
    second = planner.plan(
        OcspTransactionRequest(
            _tls_event(presentation, timestamp=_EVENT_TIME + timedelta(minutes=5)),
            presentation.leaf,
            issuer,
            "www.example.com",
        )
    )
    _, other_presentation = _presentation(registry, backend="api.example.com")
    other = planner.plan(
        OcspTransactionRequest(
            _tls_event(other_presentation), other_presentation.leaf, issuer, "api.example.com"
        )
    )

    assert first.request_der == second.request_der
    assert (first.this_update, first.next_update) == (second.this_update, second.next_update)
    assert other.request_der != first.request_der


def test_shared_ocsp_responder_has_independent_issuer_refresh_phases(monkeypatch) -> None:
    from evidenceforge.generation.actions import ocsp_transaction

    monkeypatch.setattr(
        ocsp_transaction,
        "pick_ocsp_responder",
        lambda _issuer, _rng: "status.example.test",
    )
    monkeypatch.setattr(
        ocsp_transaction,
        "ocsp_config",
        lambda: {"cache_bucket_seconds": 14_400, "this_update_max_skew_seconds": 0},
    )
    registry = CryptographicMaterialRegistry()
    tls_planner = TlsCertificatePlanner(registry)
    planner = OcspTransactionPlanner(registry, tls_planner)
    phases: set[int] = set()
    for name in ("CN=Example Issuer One", "CN=Example Issuer Two"):
        presentation = tls_planner.plan(
            backend_identity="www.example.com",
            cert_name="www.example.com",
            issuer_config={**_ISSUER_CONFIG, "name": name},
            event_time=_EVENT_TIME,
            connection_identity="CTestTlsOne",
            key_type="rsa",
            key_size=2048,
            san_dns=("www.example.com",),
        )
        issuer = tls_planner.authority_material(name)
        request = OcspTransactionRequest(
            _tls_event(presentation), presentation.leaf, issuer, "www.example.com"
        )
        before = planner.plan(request)
        later_time = _EVENT_TIME + timedelta(hours=4)
        after = planner.plan(
            replace(request, tls_event=_tls_event(presentation, timestamp=later_time))
        )
        assert before.this_update <= _EVENT_TIME.timestamp() < before.next_update
        assert after.this_update <= later_time.timestamp() < after.next_update
        assert after.this_update - before.this_update == 14_400
        assert after.request_der == before.request_der
        phases.add(before.this_update % 14_400)
    assert len(phases) == 2


@pytest.mark.parametrize("status", ["unknown", "revoked"])
def test_non_good_ocsp_status_requires_explicit_profile(monkeypatch, status: str) -> None:
    registry = CryptographicMaterialRegistry()
    tls_planner, presentation = _presentation(registry)
    planner = OcspTransactionPlanner(registry, tls_planner)
    issuer = tls_planner.authority_material(presentation.leaf.issuer_name)
    monkeypatch.setattr(
        ocsp_module,
        "ocsp_config",
        lambda: {
            "request_hash_algorithm": "sha1",
            "cache_bucket_seconds": 14400,
            "this_update_max_skew_seconds": 3600,
            "next_update_min_seconds": 28800,
            "next_update_max_seconds": 604800,
            "certificate_status_profiles": [
                {
                    "name": f"explicit_{status}",
                    "certificate_patterns": ["www.example.com"],
                    "status_weights": {
                        "good": 0,
                        "unknown": 100 if status == "unknown" else 0,
                        "revoked": 100 if status == "revoked" else 0,
                    },
                    "revocation_reasons": ["keyCompromise"],
                }
            ],
        },
    )

    plan = planner.plan(
        OcspTransactionRequest(
            _tls_event(presentation), presentation.leaf, issuer, "www.example.com"
        )
    )

    assert plan.certificate_status == status
    assert (plan.revocation_time is not None) is (status == "revoked")
    assert (plan.revocation_reason is not None) is (status == "revoked")


def test_ocsp_action_bundle_builds_all_contexts_from_one_plan() -> None:
    registry = CryptographicMaterialRegistry()
    tls_planner, presentation = _presentation(registry)
    planner = OcspTransactionPlanner(registry, tls_planner)
    issuer = tls_planner.authority_material(presentation.leaf.issuer_name)

    class Executor:
        _ip_to_system: dict[str, object] = {
            "10.0.10.25": System(
                hostname="WS-TEST-01",
                ip="10.0.10.25",
                os="Windows 11",
                type="workstation",
            )
        }

        def __init__(self) -> None:
            self.kwargs = None

        def generate_connection(self, **kwargs):
            self.kwargs = kwargs
            return "COcsp"

    executor = Executor()
    plan = OcspTransactionActionBundle(
        executor,
        planner,
        OcspTransactionRequest(
            _tls_event(presentation), presentation.leaf, issuer, "www.example.com"
        ),
    ).execute()

    assert executor.kwargs is not None
    assert executor.kwargs["http"].uri == plan.request_path
    assert executor.kwargs["http"].resp_fuids == (plan.file_id,)
    assert executor.kwargs["file_transfer"].fuid == plan.file_id
    assert executor.kwargs["file_transfer"].duration == plan.response_file_duration
    assert executor.kwargs["ocsp"].serial_number == plan.certificate.serial_number
    assert executor.kwargs["ocsp_transaction"] is plan
    assert executor.kwargs.get("proxy_bypass") is None


def test_ocsp_action_bundle_does_not_import_external_client_validation() -> None:
    """An unmodeled TLS peer's OCSP traffic stays outside the enterprise boundary."""

    registry = CryptographicMaterialRegistry()
    tls_planner, presentation = _presentation(registry)
    planner = OcspTransactionPlanner(registry, tls_planner)
    issuer = tls_planner.authority_material(presentation.leaf.issuer_name)
    external_event = _tls_event(presentation)
    external_event.network = replace(external_event.network, src_ip="173.194.182.221")

    class Executor:
        _ip_to_system: dict[str, object] = {}

        def __init__(self) -> None:
            self.kwargs = None

        def generate_connection(self, **kwargs):
            self.kwargs = kwargs
            return "COcsp"

    executor = Executor()
    plan = OcspTransactionActionBundle(
        executor,
        planner,
        OcspTransactionRequest(
            external_event,
            presentation.leaf,
            issuer,
            "www.example.com",
        ),
    ).execute()

    assert plan is None
    assert executor.kwargs is None


def test_ocsp_response_file_duration_varies_with_planned_transaction() -> None:
    """OCSP response files should not collapse to one fixed 20 ms fingerprint."""
    registry = CryptographicMaterialRegistry()
    durations: list[float] = []
    for index in range(16):
        backend = f"api-{index}.example.com"
        tls_planner, presentation = _presentation(registry, backend=backend)
        issuer = tls_planner.authority_material(presentation.leaf.issuer_name)
        plan = OcspTransactionPlanner(registry, tls_planner).plan(
            OcspTransactionRequest(
                _tls_event(presentation),
                presentation.leaf,
                issuer,
                backend,
            )
        )
        durations.append(plan.response_file_duration)
        assert (
            plan.response_file_duration <= (plan.responded_at - plan.requested_at).total_seconds()
        )

    assert len({round(duration, 6) for duration in durations}) >= 10
    assert any(duration < 0.02 for duration in durations)
    assert any(duration > 0.02 for duration in durations)
