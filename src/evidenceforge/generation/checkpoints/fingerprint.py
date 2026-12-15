"""Output-affecting compatibility fingerprints for generation recovery."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import platform
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from evidenceforge import __version__
from evidenceforge.composition.identity import semantic_resolved_payload
from evidenceforge.composition.models import CompiledScenario

from .behavior import (
    BehaviorChange,
    behavior_fingerprint_components,
    classify_behavior_change,
)
from .models import CHECKPOINT_SCHEMA_VERSION

_RUNTIME_DISTRIBUTIONS = (
    "jinja2",
    "pydantic",
    "pytz",
    "pyyaml",
    "typer",
)
_OUTPUT_RESOURCE_SUFFIXES = {".json", ".j2", ".jinja", ".py", ".yaml", ".yml"}
_BUILD_FIELDS = frozenset({"evidenceforge_build_sha256", "evidenceforge_version"})
_RUNTIME_FIELDS = frozenset(
    {
        "dependencies",
        "interpreter_cache_tag",
        "machine",
        "platform",
        "python",
        "python_compiler",
        "python_implementation",
        "sys_byteorder",
    }
)
_BEHAVIOR_FIELDS = frozenset(
    {
        "behavior_history_sha256",
        "behavior_history_start_revision",
        "behavior_manifest_schema",
        "behavior_revision",
        "behavior_surface_sha256",
    }
)
# Older manifests record these fields. The generation fingerprint now covers their output.
_RETIRED_RENDERER_FIELDS = frozenset(
    {"windows_security_renderer", "windows_smb_handle_encoding", "zeek_sensor_id_encoding"}
)
_GENERATION_FINGERPRINT = "behavior_surface_sha256"
_RUN_IDENTITY_FIELDS = frozenset(
    {
        "checkpoint_schema",
        "formats",
        "oob_hosts",
        "output_target",
        "resolved_sha256",
    }
)


@dataclass(frozen=True)
class ResumeCompatibility:
    """Classified relationship between one checkpoint and the current runtime."""

    level: Literal["exact", "load-compatible", "incompatible"]
    output_equivalence: Literal["exact", "not-guaranteed", "incompatible"]
    component_mismatches: dict[str, dict[str, object]]
    hard_mismatches: tuple[str, ...] = ()
    run_identity: Literal["matched", "mismatched", "not-checked"] = "not-checked"
    behavior_change: BehaviorChange = "unknown"
    confirmation_required: bool = False
    behavior_change_ids: tuple[str, ...] = ()
    behavior_domains: tuple[str, ...] = ()
    behavior_formats: tuple[str, ...] = ()
    behavior_summaries: tuple[str, ...] = ()
    run_differences: dict[str, dict[str, object]] = field(default_factory=dict)
    runtime_differences: dict[str, dict[str, object]] = field(default_factory=dict)
    behavior_differences: dict[str, dict[str, object]] = field(default_factory=dict)
    state_contract_differences: dict[str, dict[str, object]] = field(default_factory=dict)
    reason: str | None = None
    checkpoint_engine_version: str = "unknown"
    current_engine_version: str = "unknown"

    @property
    def engine_versions(self) -> str:
        """Identify both engines in compatibility diagnostics."""
        return (
            f"Checkpoint engine version {self.checkpoint_engine_version}. "
            f"Current engine version {self.current_engine_version}."
        )

    @property
    def can_resume(self) -> bool:
        """Return whether the current runtime may hydrate this checkpoint."""

        return self.level != "incompatible"


def classify_resume_compatibility(
    *,
    stored_fingerprint: str,
    current_fingerprint: str,
    stored_components: object,
    current_components: dict[str, object],
    authoritative_resolved_scenario: bool = False,
) -> ResumeCompatibility:
    """Require matching generation behavior and classify runtime and state differences."""

    stored = stored_components if type(stored_components) is dict else {}
    versions = {
        "checkpoint_engine_version": _engine_version(stored),
        "current_engine_version": _engine_version(current_components),
    }
    mismatches = {
        key: {"stored": stored.get(key), "current": current_components.get(key)}
        for key in sorted(set(stored) | set(current_components))
        if stored.get(key) != current_components.get(key)
    }
    run_differences = {
        key: value
        for key, value in mismatches.items()
        if key in _RUN_IDENTITY_FIELDS
        and not (authoritative_resolved_scenario and key == "resolved_sha256")
    }
    runtime_differences = {
        key: value for key, value in mismatches.items() if key in _RUNTIME_FIELDS
    }
    behavior_differences = {
        key: value for key, value in mismatches.items() if key in _BEHAVIOR_FIELDS | _BUILD_FIELDS
    }
    known = (
        _RUN_IDENTITY_FIELDS
        | _RUNTIME_FIELDS
        | _BEHAVIOR_FIELDS
        | _BUILD_FIELDS
        | _RETIRED_RENDERER_FIELDS
    )
    state_contract_differences = {
        key: value for key, value in mismatches.items() if key not in known
    }
    differences = {
        "component_mismatches": mismatches,
        "run_differences": run_differences,
        "runtime_differences": runtime_differences,
        "behavior_differences": behavior_differences,
        "state_contract_differences": state_contract_differences,
    }
    generation_fingerprint = stored.get(_GENERATION_FINGERPRINT)
    generation_error = None
    if not isinstance(generation_fingerprint, str) or not re.fullmatch(
        r"[0-9a-f]{64}", generation_fingerprint
    ):
        generation_error = "checkpoint has no valid generation fingerprint"
    elif generation_fingerprint != current_components.get(_GENERATION_FINGERPRINT):
        generation_error = "checkpoint generation fingerprint differs from the current engine"

    hard = set(run_differences) | set(state_contract_differences)
    reason = None
    if generation_error:
        hard.add(_GENERATION_FINGERPRINT)
        reason = (
            f"{generation_error}. Resume with the original engine or regenerate into a new "
            "output folder."
        )
    elif stored_fingerprint == current_fingerprint:
        if not mismatches:
            return ResumeCompatibility(
                level="exact",
                output_equivalence="exact",
                component_mismatches={},
                run_identity="matched",
                behavior_change="exact",
                **versions,
            )
        hard.update(mismatches)
        reason = "checkpoint fingerprint and component metadata disagree"
    elif hard:
        reason = "checkpoint immutable run identity or state contracts differ"
    elif not mismatches:
        reason = "checkpoint fingerprint changed without a diagnosable component difference"

    behavior = classify_behavior_change(
        same_build=(
            generation_error is None
            and stored.get("evidenceforge_build_sha256")
            == current_components.get("evidenceforge_build_sha256")
        ),
        stored_components=stored,
    )
    behavior_details = {
        "behavior_change": behavior.change,
        "behavior_change_ids": behavior.change_ids,
        "behavior_domains": behavior.domains,
        "behavior_formats": behavior.formats,
        "behavior_summaries": behavior.summaries,
    }
    if reason is not None:
        return ResumeCompatibility(
            level="incompatible",
            output_equivalence="incompatible",
            hard_mismatches=tuple(sorted(hard)),
            run_identity=(
                "not-checked" if not stored else "mismatched" if run_differences else "matched"
            ),
            reason=reason,
            **behavior_details,
            **differences,
            **versions,
        )

    return ResumeCompatibility(
        level="load-compatible",
        output_equivalence="not-guaranteed",
        run_identity="matched",
        confirmation_required=bool(runtime_differences),
        reason=behavior.reason,
        **behavior_details,
        **differences,
        **versions,
    )


def _engine_version(components: dict[str, object]) -> str:
    version = components.get("evidenceforge_version")
    return version if isinstance(version, str) and version else "unknown"


def installed_build_digest() -> str:
    """Hash installed EvidenceForge source and bundled output resources."""

    package_root = Path(__file__).resolve().parents[2]
    digest = hashlib.sha256()
    for path in sorted(package_root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in _OUTPUT_RESOURCE_SUFFIXES:
            continue
        relative = path.relative_to(package_root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        content = path.read_bytes()
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


def _dependency_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    for distribution in _RUNTIME_DISTRIBUTIONS:
        try:
            versions[distribution] = importlib.metadata.version(distribution)
        except importlib.metadata.PackageNotFoundError:
            versions[distribution] = "missing"
    return versions


def run_fingerprint(
    compiled: CompiledScenario,
    *,
    output_target: str,
    formats: list[str],
    oob_hosts: tuple[str, ...],
) -> str:
    """Return the exact compatibility identity, excluding paths and cadence."""

    payload = run_fingerprint_payload(
        compiled,
        output_target=output_target,
        formats=formats,
        oob_hosts=oob_hosts,
    )
    return _fingerprint_from_payload(payload)


def run_fingerprint_payload(
    compiled: CompiledScenario,
    *,
    output_target: str,
    formats: list[str],
    oob_hosts: tuple[str, ...],
) -> dict[str, Any]:
    """Return the canonical compatibility inputs used by ``run_fingerprint``."""

    return {
        **behavior_fingerprint_components(),
        "checkpoint_schema": CHECKPOINT_SCHEMA_VERSION,
        "dependencies": _dependency_versions(),
        "evidenceforge_build_sha256": installed_build_digest(),
        "evidenceforge_version": __version__,
        "formats": sorted(formats),
        "interpreter_cache_tag": sys.implementation.cache_tag,
        "machine": platform.machine().lower(),
        "oob_hosts": list(oob_hosts),
        "output_target": output_target,
        "platform": platform.system().lower(),
        "python": platform.python_version(),
        "python_compiler": platform.python_compiler(),
        "python_implementation": platform.python_implementation(),
        "resolved": semantic_resolved_payload(compiled),
        "sys_byteorder": sys.byteorder,
    }


def run_fingerprint_components(
    compiled: CompiledScenario,
    *,
    output_target: str,
    formats: list[str],
    oob_hosts: tuple[str, ...],
) -> dict[str, Any]:
    """Return compact, non-path compatibility diagnostics for checkpoint manifests."""

    payload = run_fingerprint_payload(
        compiled,
        output_target=output_target,
        formats=formats,
        oob_hosts=oob_hosts,
    )
    return _components_from_payload(payload)


def run_fingerprint_details(
    compiled: CompiledScenario,
    *,
    output_target: str,
    formats: list[str],
    oob_hosts: tuple[str, ...],
) -> tuple[str, dict[str, Any]]:
    """Derive exact identity and diagnostics from one operation-local snapshot.

    File/dependency discovery remains fresh for every operation. Sharing this
    payload avoids a second build scan without caching identity across edits.
    """
    payload = run_fingerprint_payload(
        compiled,
        output_target=output_target,
        formats=formats,
        oob_hosts=oob_hosts,
    )
    return _fingerprint_from_payload(payload), _components_from_payload(payload)


def _fingerprint_from_payload(payload: dict[str, Any]) -> str:
    """Hash the unchanged canonical serialization of the complete payload."""
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _components_from_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Project diagnostics without removing resolved input from the shared snapshot."""
    components = payload.copy()
    resolved = json.dumps(
        components.pop("resolved"),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    components["resolved_sha256"] = hashlib.sha256(resolved).hexdigest()
    return components
