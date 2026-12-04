# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Standards-valid OCSP request planning and correlated HTTP action bundle."""

from __future__ import annotations

import base64
import hashlib
import math
import random
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Protocol
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.ocsp import OCSPRequestBuilder, load_der_ocsp_request

from evidenceforge.events.base import OccurrenceBuilder
from evidenceforge.events.contexts import FileTransferContext, HttpContext, OcspContext
from evidenceforge.events.cryptography import (
    CertificateAuthorityMaterial,
    CertificateIdentityPlan,
    OcspTransactionPlan,
)
from evidenceforge.generation.actions.tls_certificate import TlsCertificatePlanner
from evidenceforge.generation.activity.dns_registry import resolve_domain_ip
from evidenceforge.generation.activity.proxy_user_agents import pick_proxy_user_agent
from evidenceforge.generation.activity.tls_realism import ocsp_config, pick_ocsp_responder
from evidenceforge.generation.cryptographic_material import CryptographicMaterialRegistry
from evidenceforge.generation.source_timing import (
    SourceTimingPlanningRuntime,
    active_source_timing_planning_runtime,
)
from evidenceforge.generation.timing import (
    TimingRuntime,
    TimingScope,
)
from evidenceforge.generation.timing.distributions import (
    uniform_distribution as _uniform_distribution,
)
from evidenceforge.models.exceptions import StateError
from evidenceforge.utils.ids import generate_stable_zeek_uid
from evidenceforge.utils.rng import _stable_seed

_OCSP_REQUEST_DELAY_MIN_MS = 900
_OCSP_REQUEST_DELAY_MAX_MS = 4_500
_OCSP_THROUGHPUT_MULTIPLIER_MINIMUM = 0.78
_OCSP_THROUGHPUT_MULTIPLIER_MAXIMUM = 1.22
_OCSP_FILE_DURATION_FLOOR_MULTIPLIER_MINIMUM = 0.85
_OCSP_FILE_DURATION_FLOOR_MULTIPLIER_MAXIMUM = 1.35


def _finite_ocsp_response_float(
    response_config: dict[str, Any],
    key: str,
    default: float,
) -> float:
    """Return one finite response setting before terminal-family admission."""

    try:
        value = float(response_config.get(key, default))
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"OCSP response {key} must be a finite number") from exc
    if not math.isfinite(value):
        raise ValueError(f"OCSP response {key} must be a finite number")
    return value


def ocsp_generated_child_bound_inputs() -> tuple[float, float, float] | None:
    """Return the finite worst-case timing inputs for an automatic OCSP child.

    The tuple is ``(request_delay, direct_duration, proxy_origin_duration)`` in
    seconds. It is a pure configuration calculation: it consumes no RNG,
    timing sampler, port, identity, or state allocation. A zero query
    probability returns ``None`` because no child can be emitted.
    """

    config = ocsp_config()
    try:
        probability = float(config.get("query_probability", 0.18))
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("OCSP query_probability must be a finite number") from exc
    if not math.isfinite(probability):
        raise ValueError("OCSP query_probability must be a finite number")
    if probability <= 0.0:
        return None

    response_config = config.get("response", {})
    if not isinstance(response_config, dict):
        raise ValueError("OCSP response config must be a mapping")
    try:
        size_min = max(1, int(response_config.get("size_bytes_min", 900)))
        size_max = max(size_min, int(response_config.get("size_bytes_max", 2_500)))
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("OCSP response sizes must be finite positive integers") from exc

    throughput_min = max(
        1.0,
        _finite_ocsp_response_float(
            response_config,
            "throughput_bytes_per_second_min",
            40_000,
        ),
    )
    # The upper endpoint does not lengthen the transaction, but validating it
    # here prevents a parent from committing before the planner later takes
    # log(inf) or otherwise fails on an unsupported overlay value.
    throughput_max = _finite_ocsp_response_float(
        response_config,
        "throughput_bytes_per_second_max",
        400_000,
    )
    if throughput_max <= 0.0:
        raise ValueError("OCSP response throughput must be positive")

    duration_floor = max(
        0.0001,
        _finite_ocsp_response_float(
            response_config,
            "file_duration_floor_ms",
            3.0,
        )
        / 1_000.0,
    )
    latency_min = max(
        0.001,
        _finite_ocsp_response_float(response_config, "latency_ms_min", 18.0) / 1_000.0,
    )
    latency_max = max(
        latency_min,
        _finite_ocsp_response_float(response_config, "latency_ms_max", 240.0) / 1_000.0,
    )
    try:
        file_duration = max(
            duration_floor * _OCSP_FILE_DURATION_FLOOR_MULTIPLIER_MAXIMUM,
            size_max / (throughput_min * _OCSP_THROUGHPUT_MULTIPLIER_MINIMUM),
        )
        response_duration = latency_max + file_duration
    except OverflowError as exc:
        raise ValueError("OCSP response timing exceeds the supported finite range") from exc
    if not math.isfinite(response_duration):
        raise ValueError("OCSP response timing exceeds the supported finite range")
    try:
        response_duration = math.ceil(response_duration * 1_000_000) / 1_000_000
    except OverflowError as exc:
        raise ValueError("OCSP response timing exceeds the supported finite range") from exc

    from evidenceforge.generation.actions.file_transfer import (
        http_response_parent_duration_floor,
    )

    try:
        proxy_origin_duration = max(
            response_duration,
            http_response_parent_duration_floor(size_max),
        )
    except OverflowError as exc:
        raise ValueError("OCSP response size exceeds the supported finite range") from exc
    if not math.isfinite(proxy_origin_duration):
        raise ValueError("OCSP response size exceeds the supported finite range")
    return (
        _OCSP_REQUEST_DELAY_MAX_MS / 1_000.0,
        response_duration,
        proxy_origin_duration,
    )


@dataclass(frozen=True, slots=True)
class OcspTransactionRequest:
    """Intent to query the status of one presented certificate."""

    tls_event: OccurrenceBuilder
    certificate: CertificateIdentityPlan
    issuer: CertificateAuthorityMaterial
    cert_name: str

    @property
    def stable_id(self) -> str:
        """Return the durable OCSP action-group identity."""

        net = self.tls_event.network
        transaction_id = net.stable_id if net is not None else ""
        seed = _stable_seed(
            "action_bundle:ocsp_transaction:"
            f"{transaction_id}:{self.certificate.fingerprint}:{self.certificate.serial_number}"
        )
        return f"ocsp-{seed:016x}"


class OcspTransactionExecutor(Protocol):
    """Activity services required by the OCSP action bundle."""

    _ip_to_system: dict[str, Any]

    def generate_connection(self, **kwargs: Any) -> str:
        """Emit the canonical OCSP HTTP transaction."""


class OcspTransactionPlanner:
    """Build parseable OCSP request bytes and their response relationship."""

    def __init__(
        self,
        registry: CryptographicMaterialRegistry,
        tls_certificate_planner: TlsCertificatePlanner,
    ) -> None:
        self._registry = registry
        self._tls_certificate_planner = tls_certificate_planner
        timing_runtime = tls_certificate_planner.timing_runtime
        if type(timing_runtime) is not TimingRuntime:
            raise StateError("OCSP planner requires the exact TLS TimingRuntime owner")
        self._timing_runtime = timing_runtime

    def _planning_timing_runtime(self) -> TimingRuntime | SourceTimingPlanningRuntime:
        """Return this exact owner's active staged view or its canonical runtime."""

        return active_source_timing_planning_runtime(self._timing_runtime) or self._timing_runtime

    def plan(self, request: OcspTransactionRequest) -> OcspTransactionPlan:
        """Return a frozen request/response plan whose identifiers round-trip."""

        config = ocsp_config()
        algorithm_name = str(config.get("request_hash_algorithm", "sha1")).lower()
        if algorithm_name not in {"sha1", "sha256"}:
            raise ValueError("OCSP request_hash_algorithm must be sha1 or sha256")
        algorithm = hashes.SHA256() if algorithm_name == "sha256" else hashes.SHA1()
        issuer_name_hash = self._digest(request.issuer.subject_name_der, algorithm_name)
        issuer_key_hash = self._digest(request.issuer.public_key_bitstring, algorithm_name)
        builder = OCSPRequestBuilder().add_certificate_by_hash(
            issuer_name_hash,
            issuer_key_hash,
            request.certificate.serial_number_int,
            algorithm,
        )
        request_der = builder.build().public_bytes(serialization.Encoding.DER)
        parsed = load_der_ocsp_request(request_der)
        if (
            parsed.serial_number != request.certificate.serial_number_int
            or parsed.issuer_name_hash != issuer_name_hash
            or parsed.issuer_key_hash != issuer_key_hash
            or parsed.hash_algorithm.name != algorithm_name
        ):
            raise ValueError("Generated OCSP request failed identity round-trip validation")

        request_path = "/" + quote(base64.b64encode(request_der).decode("ascii"), safe="")
        responder = pick_ocsp_responder(
            request.certificate.issuer_name,
            random.Random(
                _stable_seed(
                    "ocsp_responder:"
                    f"{request.certificate.issuer_name}:{request.certificate.serial_number}"
                )
            ),
        )
        bucket_seconds = max(60, int(config.get("cache_bucket_seconds", 4 * 60 * 60)))
        event_epoch = int(request.tls_event.timestamp.timestamp())
        issuer_key_identity = hashlib.sha256(request.issuer.public_key_bitstring).hexdigest()
        refresh_phase = (
            _stable_seed(
                "ocsp_responder_publication_phase:"
                f"{responder.rstrip('.').lower()}:{request.issuer.subject_name}:"
                f"{issuer_key_identity}"
            )
            % bucket_seconds
        )
        cache_published_at = event_epoch - (event_epoch - refresh_phase) % bucket_seconds
        window_rng = random.Random(
            _stable_seed(
                "ocsp_window:"
                f"{request.certificate.fingerprint}:{request.certificate.serial_number}:"
                f"{cache_published_at}"
            )
        )
        max_skew = max(0, int(config.get("this_update_max_skew_seconds", 3600)))
        next_min = max(1, int(config.get("next_update_min_seconds", 8 * 3600)))
        next_max = max(next_min, int(config.get("next_update_max_seconds", 7 * 86400)))
        this_update = cache_published_at - window_rng.randint(0, max_skew)
        next_update = cache_published_at + bucket_seconds + window_rng.randint(next_min, next_max)
        profiles = [
            profile
            for profile in config.get("certificate_status_profiles", [])
            if isinstance(profile, dict)
        ]
        status, revocation_reason = self._registry.resolve_ocsp_status(
            request.certificate,
            profiles,
        )
        revocation_time = None
        if status == "revoked":
            revocation_time = this_update - window_rng.randint(86400, 90 * 86400)

        # Query transport phase and file observation identity are independent
        # from publication of the cached certificate status object.
        transport_bucket = event_epoch - event_epoch % bucket_seconds
        phase_rng = random.Random(
            _stable_seed(f"ocsp_phase:{request.stable_id}:{transport_bucket}")
        )
        requested_at = request.tls_event.timestamp + timedelta(
            milliseconds=phase_rng.randint(
                _OCSP_REQUEST_DELAY_MIN_MS,
                _OCSP_REQUEST_DELAY_MAX_MS,
            )
        )
        response_config = config.get("response", {})
        size_min = max(1, int(response_config.get("size_bytes_min", 900)))
        size_max = max(size_min, int(response_config.get("size_bytes_max", 2500)))
        response_size = phase_rng.randint(size_min, size_max)
        throughput_min = max(
            1.0,
            float(response_config.get("throughput_bytes_per_second_min", 40_000)),
        )
        throughput_max = max(
            throughput_min,
            float(response_config.get("throughput_bytes_per_second_max", 400_000)),
        )
        source_ip = request.tls_event.network.src_ip if request.tls_event.network else ""
        timing_runtime = self._planning_timing_runtime()
        responder_scope = TimingScope(
            stable_id=responder,
            host=source_ip,
            source="ocsp",
            lifecycle_id="responder_transport",
        )
        scoped_throughput = math.exp(
            timing_runtime.sampler.sample_value(
                _uniform_distribution(math.log(throughput_min), math.log(throughput_max)),
                relationship_key="ocsp.response.responder_throughput_log",
                scope=responder_scope,
                sample_key="throughput_log",
            )
        )
        transaction_scope = TimingScope(
            stable_id=request.stable_id,
            host=source_ip,
            source="ocsp",
            lifecycle_id=f"{responder}|cache_bucket:{transport_bucket}",
        )
        throughput_multiplier = timing_runtime.sampler.sample_value(
            _uniform_distribution(
                _OCSP_THROUGHPUT_MULTIPLIER_MINIMUM,
                _OCSP_THROUGHPUT_MULTIPLIER_MAXIMUM,
            ),
            relationship_key="ocsp.response.transaction_throughput_multiplier",
            scope=transaction_scope,
            sample_key="throughput_multiplier",
        )
        effective_throughput = scoped_throughput * throughput_multiplier
        duration_floor = max(
            0.0001,
            float(response_config.get("file_duration_floor_ms", 3.0)) / 1000.0,
        )
        duration_floor_multiplier = timing_runtime.sampler.sample_value(
            _uniform_distribution(
                _OCSP_FILE_DURATION_FLOOR_MULTIPLIER_MINIMUM,
                _OCSP_FILE_DURATION_FLOOR_MULTIPLIER_MAXIMUM,
            ),
            relationship_key="ocsp.response.file_duration_floor_multiplier",
            scope=transaction_scope,
            sample_key="duration_floor_multiplier",
        )
        response_file_duration = max(
            duration_floor * duration_floor_multiplier,
            response_size / effective_throughput,
        )
        latency_min = max(0.001, float(response_config.get("latency_ms_min", 18.0)) / 1000.0)
        latency_max = max(
            latency_min,
            float(response_config.get("latency_ms_max", 240.0)) / 1000.0,
        )
        response_latency = timing_runtime.sampler.sample_value(
            _uniform_distribution(latency_min, latency_max),
            relationship_key="ocsp.response.latency_seconds",
            scope=transaction_scope,
            sample_key="response_latency",
        )
        responded_at = requested_at + timedelta(seconds=response_latency + response_file_duration)
        file_id = generate_stable_zeek_uid(
            "F",
            f"ocsp_response:{request.stable_id}:{transport_bucket}:{request_der.hex()}",
        )
        return OcspTransactionPlan(
            stable_id=request.stable_id,
            certificate=request.certificate,
            issuer=request.issuer,
            responder=responder,
            request_der=request_der,
            request_path=request_path,
            hash_algorithm=algorithm_name,
            issuer_name_hash=issuer_name_hash,
            issuer_key_hash=issuer_key_hash,
            certificate_status=status,
            this_update=this_update,
            next_update=next_update,
            file_id=file_id,
            response_size=response_size,
            response_file_duration=response_file_duration,
            requested_at=requested_at,
            responded_at=responded_at,
            revocation_time=revocation_time,
            revocation_reason=revocation_reason,
        )

    @staticmethod
    def _digest(value: bytes, algorithm_name: str) -> bytes:
        algorithm = hashlib.sha256 if algorithm_name == "sha256" else hashlib.sha1
        return algorithm(value, usedforsecurity=False).digest()


class OcspTransactionActionBundle:
    """Render finalized OCSP truth through canonical DNS/network/proxy contracts."""

    def __init__(
        self,
        executor: OcspTransactionExecutor,
        planner: OcspTransactionPlanner,
        request: OcspTransactionRequest,
    ) -> None:
        self._executor = executor
        self._planner = planner
        self._request = request

    def execute(self) -> OcspTransactionPlan | None:
        """Plan and emit one in-boundary OCSP HTTP response transaction.

        OCSP validation belongs to the TLS client.  If that client is not a
        modeled system, its validation traffic occurs outside the generated
        enterprise collection boundary and must not be projected onto the TLS
        peer's public address.
        """

        plan = self._planner.plan(self._request)
        tls_network = self._request.tls_event.network
        if tls_network is None:
            raise ValueError("OCSP action bundles require an owning TLS network transaction")
        responder_ip = resolve_domain_ip(plan.responder, src_host=tls_network.src_ip)
        source_system = self._executor._ip_to_system.get(tls_network.src_ip)
        if source_system is None:
            return None
        source_os = str(getattr(source_system, "os", "") or "")
        user_agent = pick_proxy_user_agent(
            random.Random(
                _stable_seed(f"ocsp_user_agent:{plan.responder}:{tls_network.src_ip}:{source_os}")
            ),
            source_system,
            hostname=plan.responder,
        )
        duration = max(0.001, (plan.responded_at - plan.requested_at).total_seconds())
        http = HttpContext(
            method="GET",
            host=plan.responder,
            uri=plan.request_path,
            version="1.1",
            user_agent=user_agent,
            request_body_len=0,
            response_body_len=plan.response_size,
            status_code=200,
            status_msg="OK",
            resp_mime_types=["application/ocsp-response"],
            resp_fuids=[plan.file_id],
            tags=["ocsp"],
        )
        file_transfer = FileTransferContext(
            fuid=plan.file_id,
            source="HTTP",
            depth=0,
            analyzers=[],
            mime_type="application/ocsp-response",
            duration=plan.response_file_duration,
            local_orig=responder_ip.startswith(("10.", "172.", "192.168.")),
            is_orig=False,
            seen_bytes=plan.response_size,
            total_bytes=plan.response_size,
        )
        ocsp = OcspContext(
            id=plan.file_id,
            hash_algorithm=plan.hash_algorithm,
            issuer_name_hash=plan.issuer_name_hash.hex(),
            issuer_key_hash=plan.issuer_key_hash.hex(),
            serial_number=plan.certificate.serial_number,
            cert_status=plan.certificate_status,
            this_update=float(plan.this_update),
            next_update=float(plan.next_update),
            revoketime=(float(plan.revocation_time) if plan.revocation_time is not None else None),
            revokereason=plan.revocation_reason,
        )
        parent_group_id = (
            self._request.tls_event.lifecycle.group_id
            if self._request.tls_event.lifecycle is not None
            else None
        )
        self._executor.generate_connection(
            src_ip=tls_network.src_ip,
            dst_ip=responder_ip,
            time=plan.requested_at,
            dst_port=80,
            proto="tcp",
            service="http",
            duration=duration,
            orig_bytes=max(320, len(plan.request_der) + 220),
            resp_bytes=plan.response_size,
            emit_dns=True,
            pid=tls_network.initiating_pid,
            source_system=source_system,
            conn_state="SF",
            http=http,
            file_transfer=file_transfer,
            ocsp=ocsp,
            ocsp_transaction=plan,
            hostname=plan.responder,
            parent_action_group_id=parent_group_id,
        )
        return plan
