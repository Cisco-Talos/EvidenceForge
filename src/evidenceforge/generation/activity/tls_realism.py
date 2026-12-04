# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""TLS realism configuration loader."""

import base64
import fnmatch
import hashlib
import random
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from evidenceforge.config import get_activity_directory
from evidenceforge.config.overlay import deep_merge_dict, load_with_overlay
from evidenceforge.config.schemas import PublicLeafValidityConfig, TlsWireBudgetConfig
from evidenceforge.events.contexts import SslContext, X509Context
from evidenceforge.generation.activity.timing_profiles import get_timing_window
from evidenceforge.generation.source_timing import SourceTimingPlanningRuntime
from evidenceforge.generation.timing import (
    ConstantDistribution,
    TimingDistributionError,
    TimingRuntime,
    TimingScope,
    TriangularDistribution,
)
from evidenceforge.utils.rng import _stable_seed

_CONFIG_PATH = get_activity_directory() / "tls_realism.yaml"
_CACHED_DATA: dict[str, Any] | None = None
_CLEARTEXT_CERT_INFRA_DOMAIN_CLASSES = {"crl", "ocsp"}
_TLS_X509_CHAIN_GAP_MAXIMUM_US = 45_000


def _merge_tls_realism(default: dict, overlay: dict) -> dict:
    """Merge TLS realism overlay with package defaults."""
    return deep_merge_dict(default, overlay)


def load_tls_realism() -> dict[str, Any]:
    """Load TLS realism config from YAML, merged with overlay. Cached after first call."""
    global _CACHED_DATA
    if _CACHED_DATA is not None:
        return _CACHED_DATA

    _CACHED_DATA = load_with_overlay(
        _CONFIG_PATH,
        "activity/tls_realism.yaml",
        _merge_tls_realism,
    )
    return _CACHED_DATA


def reset_tls_realism_cache() -> None:
    """Clear cached TLS realism config. Intended for tests."""
    global _CACHED_DATA
    _CACHED_DATA = None


def public_leaf_validity_period(issuance_time: datetime) -> tuple[int, int]:
    """Return the effective epoch-day and recommended public leaf lifetime.

    The planner uses the epoch-day to anchor modeled issuance rotations. This
    policy does not apply to private leaves or to CA certificates.
    """
    config = PublicLeafValidityConfig.model_validate(load_tls_realism()["public_leaf_validity"])
    selected = config.periods[0]
    for period in config.periods:
        if period.effective_date > issuance_time.astimezone(UTC).date():
            break
        selected = period
    epoch = datetime.combine(selected.effective_date, datetime.min.time(), tzinfo=UTC)
    return int(epoch.timestamp()) // 86400, selected.recommended_days


def multi_label_public_suffixes() -> set[str]:
    """Return the curated multi-label public-suffix set (lowercased).

    Shared by TLS SAN / DNS realism (registrable-domain computation) and the
    ``--oob-host`` safety gate (rejecting a bare public suffix that would allowlist a whole
    namespace). A curated common subset, not the full Public Suffix List (no external
    dependency, per issue #284); overlay-extensible via tls_realism.yaml.
    """
    data = load_tls_realism()
    suffixes = data.get("san", {}).get("multi_label_public_suffixes", [])
    return {str(suffix).lower() for suffix in suffixes}


def serial_number_config() -> dict[str, Any]:
    """Return certificate serial-number behavior config."""
    return load_tls_realism().get("serial_numbers", {})


def ocsp_config() -> dict[str, Any]:
    """Return OCSP behavior config."""
    return load_tls_realism().get("ocsp", {})


def pick_ocsp_responder(issuer_name: str, rng: random.Random) -> str:
    """Pick an OCSP responder hostname for a certificate issuer."""
    responders = ocsp_config().get("responders", [])
    fallback_domains: list[str] = []
    for responder in responders:
        if not isinstance(responder, dict):
            continue
        domains = [str(domain) for domain in responder.get("domains", []) if domain]
        if not domains:
            continue
        patterns = [str(pattern) for pattern in responder.get("issuer_patterns", [])]
        if patterns == ["*"] or "*" in patterns:
            fallback_domains = domains
            continue
        if any(fnmatch.fnmatch(issuer_name, pattern) for pattern in patterns):
            return rng.choice(domains)
    if fallback_domains:
        return rng.choice(fallback_domains)
    return "ocsp.digicert.com"


def _ocsp_request_path_config() -> dict[str, Any]:
    config = ocsp_config().get("request_path", {})
    return config if isinstance(config, dict) else {}


def _bounded_int(value: Any, fallback: int, *, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        parsed = fallback
    return max(minimum, min(parsed, maximum))


def _bounded_probability(value: Any, fallback: float) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        parsed = fallback
    return max(0.0, min(parsed, 1.0))


def ocsp_request_path(
    *,
    responder: str,
    issuer_name: str,
    cert_name: str,
    serial_number: str,
    this_update: float | int,
) -> str:
    """Return a parseable OCSP GET path for the legacy helper API.

    Request-shape overlay keys remain accepted for one compatibility release,
    but cannot alter the DER payload. New generation uses OcspTransactionPlanner.
    """

    del responder, cert_name, this_update
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.ocsp import OCSPRequestBuilder, load_der_ocsp_request

    from evidenceforge.generation.cryptographic_material import (
        shared_cryptographic_material_registry,
    )

    profile = certificate_authority_profile(issuer_name)
    if profile is not None:
        issuer_parent = str(profile["issuer"])
        key_type = str(profile["key_type"])
        key_length = int(profile["key_length"])
    else:
        issuer_parent = issuer_name
        key_type, key_length = certificate_subject_key_profile(issuer_name)
    authority = shared_cryptographic_material_registry().resolve_authority(
        subject_name=issuer_name,
        issuer_name=issuer_parent,
        key_type=key_type,
        key_size=key_length,
    )
    algorithm_name = str(ocsp_config().get("request_hash_algorithm", "sha1")).lower()
    algorithm = hashes.SHA256() if algorithm_name == "sha256" else hashes.SHA1()
    digest = hashlib.sha256 if algorithm_name == "sha256" else hashlib.sha1
    name_hash = digest(authority.subject_name_der, usedforsecurity=False).digest()
    key_hash = digest(authority.public_key_bitstring, usedforsecurity=False).digest()
    request = (
        OCSPRequestBuilder()
        .add_certificate_by_hash(
            name_hash,
            key_hash,
            int(serial_number, 16),
            algorithm,
        )
        .build()
    )
    request_der = request.public_bytes(serialization.Encoding.DER)
    load_der_ocsp_request(request_der)
    return "/" + quote(base64.b64encode(request_der).decode("ascii"), safe="")


def certificate_chain_config() -> dict[str, Any]:
    """Return TLS certificate chain behavior config."""
    return load_tls_realism().get("certificate_chains", {})


def _subject_key_profile(subject_name: str) -> dict[str, Any] | None:
    """Return the configured CA key profile matching a subject/issuer name."""
    for profile in certificate_chain_config().get("subject_key_profiles", []):
        if not isinstance(profile, dict):
            continue
        patterns = [str(pattern) for pattern in profile.get("subject_patterns", [])]
        if any(fnmatch.fnmatch(subject_name, pattern) for pattern in patterns):
            return profile
    return None


def certificate_authority_profile(subject_name: str) -> dict[str, Any] | None:
    """Return stable metadata for a known CA subject, when configured."""
    for profile in certificate_chain_config().get("authority_profiles", []):
        if not isinstance(profile, dict):
            continue
        if str(profile.get("subject", "")) == subject_name:
            return profile
    return None


def certificate_subject_key_profile(
    subject_name: str,
    fallback_type: str = "rsa",
    fallback_length: int = 2048,
) -> tuple[str, int]:
    """Return the configured key profile for a CA subject or issuer name.

    X.509 ``certificate.sig_alg`` describes the issuer's signing key, not the
    child certificate's own public key. These profiles let chain construction
    choose that issuer key from source-owned CA metadata instead of inferring it
    from the child row.
    """
    key_type = fallback_type
    key_length = fallback_length
    profile = _subject_key_profile(subject_name)
    if profile is not None:
        key_type = str(profile.get("key_type", key_type))
        key_length = int(profile.get("key_length", key_length))
    return key_type, key_length


def signature_algorithm_for_issuer(
    issuer_name: str,
    fallback_type: str = "rsa",
    fallback_length: int = 2048,
) -> str:
    """Return a Zeek x509 ``certificate.sig_alg`` value for an issuer key."""
    profile = _subject_key_profile(issuer_name)
    if profile is not None:
        algorithms = [str(algorithm) for algorithm in profile.get("child_signature_algorithms", [])]
        if algorithms:
            return algorithms[0]
    issuer_key_type, _issuer_key_length = certificate_subject_key_profile(
        issuer_name,
        fallback_type=fallback_type,
        fallback_length=fallback_length,
    )
    if issuer_key_type == "ecdsa" and _issuer_key_length >= 384:
        return "ecdsa-with-SHA384"
    return "ecdsa-with-SHA256" if issuer_key_type == "ecdsa" else "sha256WithRSAEncryption"


def certificate_analyzer_delay_ms(
    *,
    zeek_uid: str,
    event_timestamp: datetime,
    fuid: str,
    position: int,
    timing_runtime: TimingRuntime | SourceTimingPlanningRuntime | None = None,
) -> int:
    """Return a typed Zeek TLS certificate analyzer offset."""

    runtime = _required_tls_timing_runtime(timing_runtime)
    scope = TimingScope(
        stable_id=f"tls-certificate:{zeek_uid}:{fuid}",
        source="zeek_tls_analyzer",
        lifecycle_id=zeek_uid,
        ordinal=position,
    )
    delay = ssl_analyzer_delay(
        zeek_uid=zeek_uid,
        event_timestamp=event_timestamp,
        timing_runtime=runtime,
    )
    delay += runtime.sampler.sample_timedelta(
        _tls_window_distribution(
            "source.zeek_x509_analyzer",
            default_min_ms=120,
            default_max_ms=650,
        ),
        relationship_key="source.zeek_x509_analyzer",
        scope=scope,
        sample_key="certificate_analyzer",
    )

    for depth in range(1, position + 1):
        delay += runtime.sampler.sample_timedelta(
            TriangularDistribution(
                minimum=3_000.0,
                mode=12_000.0,
                maximum=float(_TLS_X509_CHAIN_GAP_MAXIMUM_US),
            ),
            relationship_key="source.zeek_x509_chain_gap",
            scope=TimingScope(
                stable_id=f"tls-chain:{zeek_uid}:{fuid}",
                source="zeek_tls_analyzer",
                lifecycle_id=zeek_uid,
                ordinal=depth,
            ),
            sample_key=f"chain_gap:{depth}",
        )
    return int(delay.total_seconds() * 1000)


def ssl_analyzer_delay_ms(
    *,
    zeek_uid: str,
    event_timestamp: datetime,
    timing_runtime: TimingRuntime | SourceTimingPlanningRuntime | None = None,
) -> int:
    """Return the deterministic Zeek ssl.log analyzer offset for a flow."""
    delay = ssl_analyzer_delay(
        zeek_uid=zeek_uid,
        event_timestamp=event_timestamp,
        timing_runtime=timing_runtime,
    )
    return int(delay.total_seconds() * 1000)


def ssl_analyzer_delay(
    *,
    zeek_uid: str,
    event_timestamp: datetime,
    timing_runtime: TimingRuntime | SourceTimingPlanningRuntime | None = None,
) -> timedelta:
    """Return the runtime-owned Zeek ssl.log analyzer offset for a flow."""

    runtime = _required_tls_timing_runtime(timing_runtime)
    return runtime.sampler.sample_timedelta(
        _tls_window_distribution(
            "source.zeek_ssl_analyzer",
            default_min_ms=3,
            default_max_ms=650,
            packet_microtexture=True,
        ),
        relationship_key="source.zeek_ssl_analyzer",
        scope=TimingScope(
            stable_id=f"tls-flow:{zeek_uid}:{event_timestamp.isoformat()}",
            source="zeek_tls_analyzer",
            lifecycle_id=zeek_uid,
        ),
        sample_key="ssl_analyzer",
    )


def _required_tls_timing_runtime(
    timing_runtime: TimingRuntime | SourceTimingPlanningRuntime | None,
) -> TimingRuntime | SourceTimingPlanningRuntime:
    """Require explicit runtime ownership for analyzer timing decisions."""

    if not isinstance(timing_runtime, (TimingRuntime, SourceTimingPlanningRuntime)):
        raise TimingDistributionError(
            "TLS analyzer timing requires the engine-owned TimingRuntime; "
            "direct compatibility callers must inject an explicit compatibility runtime"
        )
    return timing_runtime


def _tls_window_distribution(
    key: str,
    *,
    default_min_ms: int,
    default_max_ms: int,
    packet_microtexture: bool = False,
) -> ConstantDistribution | TriangularDistribution:
    """Return a typed microsecond distribution for one configured analyzer window."""

    window = get_timing_window(
        key,
        default_min_ms=default_min_ms,
        default_max_ms=default_max_ms,
        default_position="after",
        default_class="same_observation",
    )
    minimum_us = window.min_ms * 1_000 + (37 if packet_microtexture else 0)
    maximum_us = window.max_ms * 1_000 + (998 if packet_microtexture else 0)
    if maximum_us <= minimum_us:
        return ConstantDistribution(float(minimum_us))
    mode_us = minimum_us + (maximum_us - minimum_us) * 0.24
    return TriangularDistribution(
        minimum=float(minimum_us),
        mode=float(mode_us),
        maximum=float(maximum_us),
    )


def certificate_analyzer_delay_bound_ms(*, maximum_position: int) -> int:
    """Return the overlay-safe analyzer delay bound through a chain position."""

    if maximum_position < 0:
        raise ValueError("maximum_position must be non-negative")
    ssl_distribution = _tls_window_distribution(
        "source.zeek_ssl_analyzer",
        default_min_ms=3,
        default_max_ms=650,
        packet_microtexture=True,
    )
    x509_distribution = _tls_window_distribution(
        "source.zeek_x509_analyzer",
        default_min_ms=120,
        default_max_ms=650,
    )
    ssl_maximum_us = (
        ssl_distribution.value
        if isinstance(ssl_distribution, ConstantDistribution)
        else ssl_distribution.maximum
    )
    x509_maximum_us = (
        x509_distribution.value
        if isinstance(x509_distribution, ConstantDistribution)
        else x509_distribution.maximum
    )
    maximum_us = (
        ssl_maximum_us + x509_maximum_us + maximum_position * _TLS_X509_CHAIN_GAP_MAXIMUM_US
    )
    # certificate_analyzer_delay_ms() truncates the sampled timedelta to a
    # whole-millisecond offset before the connection owner consumes it.
    return int(maximum_us // 1_000)


def certificate_file_size(cert: object) -> int:
    """Return a stable file-analysis byte size for a rendered certificate."""
    identity = "|".join(
        [
            str(getattr(cert, "fingerprint", "")),
            str(getattr(cert, "certificate_subject", "")),
            str(getattr(cert, "certificate_issuer", "")),
            ",".join(str(name) for name in getattr(cert, "san_dns", []) or []),
        ]
    )
    rng = hashlib.sha256(identity.encode()).digest()
    key_overhead = int(getattr(cert, "certificate_key_length", 2048)) // 8
    san_overhead = 18 * len(getattr(cert, "san_dns", []) or [])
    ca_overhead = 220 if not getattr(cert, "host_cert", False) else 0
    subject_overhead = min(180, len(str(getattr(cert, "certificate_subject", ""))) * 2)
    issuer_overhead = min(220, len(str(getattr(cert, "certificate_issuer", ""))) * 2)
    jitter = _stable_seed(f"zeek-cert-size:{identity}:{rng.hex()}") % 420
    return (
        720
        + key_overhead
        + san_overhead
        + ca_overhead
        + subject_overhead
        + issuer_overhead
        + jitter
    )


def tls_destination_config() -> dict[str, Any]:
    """Return TLS destination profile config."""
    return load_tls_realism().get("destinations", {})


def chain_template_for_issuer(issuer_name: str) -> dict[str, Any]:
    """Return the configured certificate-chain template for an issuer."""
    templates = certificate_chain_config().get("templates", [])
    fallback: dict[str, Any] = {}
    for template in templates:
        if not isinstance(template, dict):
            continue
        patterns = template.get("issuer_patterns", [])
        if "*" in patterns and not fallback:
            fallback = template
        if any(fnmatch.fnmatch(issuer_name, str(pattern)) for pattern in patterns):
            return template
    return fallback


def pick_tls_destination(
    rng: random.Random,
    *,
    src_host: str = "",
    source_os: str | None = None,
    persona: str | None = None,
    system_type: str | None = None,
    purpose_tags: tuple[str, ...] = (),
) -> tuple[str, str]:
    """Pick a TLS destination using profile-aware, host-stable preferences.

    The picker keeps enterprise heavy hitters common while avoiding global
    repetition of the same few SNI identities. Each host gets deterministic
    preferred domains per profile, with occasional full-pool selection for
    long-tail variety.
    """
    from evidenceforge.generation.activity.dns_registry import (
        generate_long_tail_domain,
        resolve_domain_ip,
    )

    cfg = tls_destination_config()
    if not cfg.get("enabled", True):
        domain = generate_long_tail_domain(rng)
        return domain, resolve_domain_ip(domain, src_host=src_host)

    source_os_norm = (source_os or "").lower()
    persona_norm = (persona or "").lower()
    system_type_norm = (system_type or "").lower()
    purpose_set = {tag for tag in purpose_tags if tag}

    profiles = [
        profile
        for profile in cfg.get("profiles", [])
        if isinstance(profile, dict)
        and _tls_profile_applies(
            profile,
            source_os=source_os_norm,
            persona=persona_norm,
            system_type=system_type_norm,
            purpose_tags=purpose_set,
        )
    ]
    if not profiles:
        domain = generate_long_tail_domain(rng)
        return domain, resolve_domain_ip(domain, src_host=src_host)

    weights = [
        max(1, int(profile.get("weight", 1)))
        * _host_profile_affinity(src_host=src_host, profile_name=str(profile.get("name", "")))
        for profile in profiles
    ]
    profile = rng.choices(profiles, weights=weights, k=1)[0]
    domains = _tls_profile_domains(
        profile,
        rng,
        source_os=source_os_norm,
        source_system_type=system_type_norm,
    )
    if not domains:
        domain = generate_long_tail_domain(rng)
        return domain, resolve_domain_ip(domain, src_host=src_host)

    preferred_count = max(1, int(cfg.get("host_preferred_domain_count", 6)))
    preferred_probability = float(cfg.get("host_preferred_probability", 0.68))
    if len(domains) > preferred_count and rng.random() < preferred_probability:
        ordered = sorted(
            domains,
            key=lambda domain: _stable_seed(
                f"tls_domain_affinity:{src_host}:{profile.get('name', '')}:{domain}"
            ),
        )
        domains = ordered[:preferred_count]

    domain = rng.choice(domains)
    return domain, resolve_domain_ip(domain, src_host=src_host)


def _tls_profile_applies(
    profile: dict[str, Any],
    *,
    source_os: str,
    persona: str,
    system_type: str,
    purpose_tags: set[str],
) -> bool:
    """Return whether a TLS destination profile applies to this source."""
    os_values = {str(value).lower() for value in profile.get("os", [])}
    persona_values = {str(value).lower() for value in profile.get("personas", [])}
    system_type_values = {str(value).lower() for value in profile.get("system_types", [])}
    purpose_values = {str(value) for value in profile.get("purpose_tags", [])}
    if os_values and source_os not in os_values:
        return False
    if persona_values and persona not in persona_values:
        return False
    if system_type_values and system_type not in system_type_values:
        return False
    if purpose_values and purpose_tags and not purpose_values.intersection(purpose_tags):
        return False
    return True


def _host_profile_affinity(*, src_host: str, profile_name: str) -> float:
    """Deterministic host/profile multiplier in the 0.75-1.25 range."""
    seed = _stable_seed(f"tls_profile_affinity:{src_host}:{profile_name}")
    return 0.75 + (seed % 51) / 100


def _tls_profile_domains(
    profile: dict[str, Any],
    rng: random.Random,
    *,
    source_os: str,
    source_system_type: str = "",
) -> list[str]:
    """Build a profile domain pool from explicit domains, OS overrides, and DNS tags."""
    from evidenceforge.generation.activity.dns_registry import (
        get_domain_tags,
        get_domains_by_tag,
        get_os_tags,
    )
    from evidenceforge.generation.activity.proxy_uri import (
        get_proxy_domain_class,
        proxy_domain_allows_source_system_type,
    )

    override: dict[str, Any] = {}
    os_overrides = profile.get("os_overrides", {})
    if isinstance(os_overrides, dict) and source_os in os_overrides:
        configured_override = os_overrides.get(source_os, {})
        if isinstance(configured_override, dict):
            override = configured_override

    if override.get("domains"):
        domains = [str(domain) for domain in override.get("domains", []) if domain]
    else:
        domains = [str(domain) for domain in profile.get("domains", []) if domain]

    override_dns_tags = False
    if override and "dns_tags" in override:
        override_dns_tags = True
        dns_tags = [str(tag) for tag in override.get("dns_tags", []) if tag]
    else:
        dns_tags = [str(tag) for tag in profile.get("dns_tags", []) if tag]
    if dns_tags:
        tag_query = tuple(dns_tags) if override_dns_tags else (rng.choice(dns_tags),)
        for entry in get_domains_by_tag(*tag_query):
            domain = entry.get("domain")
            if domain:
                domains.append(str(domain))

    platform_tags = get_os_tags()
    seen: set[str] = set()
    unique_domains: list[str] = []
    for domain in domains:
        domain_tags = set(get_domain_tags(domain))
        os_tags = domain_tags & platform_tags
        if source_os in {"windows", "linux", "macos"} and os_tags and source_os not in os_tags:
            continue
        if not proxy_domain_allows_source_system_type(domain, source_system_type):
            continue
        if get_proxy_domain_class(domain) in _CLEARTEXT_CERT_INFRA_DOMAIN_CLASSES:
            continue
        if domain not in seen:
            seen.add(domain)
            unique_domains.append(domain)
    return unique_domains


def tls13_application_payload_budget(plaintext_bytes: int, *, message_count: int = 1) -> int:
    """Budget TLS1.3 AEAD records for complete plaintext messages.

    Each record adds a five-byte header, one inner content-type byte and a
    sixteen-byte authentication tag. Aggregate reservations allow a partial
    final record per message; individual admissions consume their exact bound.
    """
    if type(plaintext_bytes) is not int or type(message_count) is not int:
        raise ValueError("TLS application budgets require exact integer sizes and counts")
    if plaintext_bytes < 0 or message_count < 0 or (plaintext_bytes and not message_count):
        raise ValueError("TLS application budgets require non-negative coherent sizes and counts")
    if not plaintext_bytes:
        return 0
    records = (plaintext_bytes + 16383) // 16384 + message_count - 1
    return plaintext_bytes + records * 22


def inspected_tls_handshake_budget(transport_identity: str) -> tuple[int, int]:
    """Plan one scoped fresh client-leg TLS1.3 handshake byte budget.

    This is canonical transport sizing, not an assertion of a recovered packet
    transcript. Opaque CONNECT and denied setup paths use their own contracts.
    """
    if not transport_identity:
        raise ValueError("Inspected TLS handshake requires a physical transport identity")
    profile = TlsWireBudgetConfig.model_validate(load_tls_realism().get("wire_budget", {}))
    rng = random.Random(_stable_seed(f"inspected-client-tls-handshake:{transport_identity}"))
    return (
        rng.randint(
            profile.inspected_client_handshake_bytes_min,
            profile.inspected_client_handshake_bytes_max,
        ),
        rng.randint(
            profile.inspected_server_handshake_bytes_min,
            profile.inspected_server_handshake_bytes_max,
        ),
    )


def tls_server_payload_budget(
    *,
    zeek_uid: str,
    ssl: SslContext,
    chain: tuple[X509Context, ...] | list[X509Context],
    service: str = "",
    application_bytes: int = 0,
    optional_ceiling: bool = False,
) -> int:
    """Compute a conservative full TLS 1.2 responder payload budget.

    Protocol sizes follow RFC 5246 and the signed ECDHE structures in RFC 4492.
    Optional extension/ticket bytes are scoped to the connection so repeat
    reconciliation returns the same budget, without sharing RNG state.
    """
    if not chain or ssl.resumed or ssl.version == "TLSv13":
        return max(0, application_bytes)
    profile = TlsWireBudgetConfig.model_validate(load_tls_realism().get("wire_budget", {}))
    rng = random.Random(_stable_seed(f"tls-server-wire:{zeek_uid}:{ssl.cipher}"))
    cert_bytes = sum(certificate_file_size(cert) for cert in chain)
    # Handshake header + vector length + each certificate's uint24 length.
    certificate_message = 4 + 3 + 3 * len(chain) + cert_bytes
    # ServerHello header, fixed fields, a full session ID and extension vector.
    extension_bytes = (
        profile.extension_bytes_max
        if optional_ceiling
        else rng.randint(profile.extension_bytes_min, profile.extension_bytes_max)
    )
    server_hello = 4 + 38 + 32 + 2 + extension_bytes
    cipher = ssl.cipher or ""
    key_exchange = 0
    if "DHE" in cipher:
        leaf = chain[0]
        key_bytes = (leaf.certificate_key_length + 7) // 8
        signature = key_bytes if "RSA" in cipher else 2 * key_bytes + 8
        # Bounded named-curve public point or finite-field prime/public values.
        parameters = 133 + 4 if "ECDHE" in cipher else 2 * 256 + 7
        key_exchange = 4 + parameters + 4 + signature
    # ServerHelloDone + CCS + Finished (verify data, nonce and AEAD tag),
    # with five record headers. This is a conservative bound, not a PCAP.
    completion = 4 + 1 + 4 + 12 + 8 + 16 + 5 * 5
    ticket_bytes = (
        profile.ticket_bytes_max
        if optional_ceiling
        else rng.randint(profile.ticket_bytes_min, profile.ticket_bytes_max)
    )
    ticket = 4 + 6 + ticket_bytes
    dialogue = (
        (
            profile.starttls_dialogue_bytes_max
            if optional_ceiling
            else rng.randint(
                profile.starttls_dialogue_bytes_min, profile.starttls_dialogue_bytes_max
            )
        )
        if service in {"smtp", "imap", "pop3", "ftp"}
        else 0
    )
    # Encrypted application data needs a record header, nonce and authentication tag.
    application = max(0, application_bytes)
    if application:
        application += ((application + 16383) // 16384) * (5 + 8 + 16)
    return (
        certificate_message
        + server_hello
        + key_exchange
        + completion
        + ticket
        + dialogue
        + application
    )
