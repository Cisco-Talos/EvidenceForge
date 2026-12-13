# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Composition, provenance and run-local resolution of authored scoring settings."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import asdict
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field

from evidenceforge.evaluation.thresholds import EvalThresholds, load_thresholds
from evidenceforge.models.evaluation_policy import (
    PROTECTED,
    REFERENCES,
    VOLUME_TARGETS,
    EffectiveCheck,
    EffectivePolicy,
    EvaluationSettings,
    Role,
    validate_reference,
)

if TYPE_CHECKING:
    from evidenceforge.composition.models import CompiledScenario


class PolicySource(BaseModel):
    """Authored declarations and their portable field-level provenance."""

    model_config = ConfigDict(extra="forbid")
    settings: EvaluationSettings = Field(default_factory=EvaluationSettings)
    origins: dict[str, str] = Field(default_factory=dict)
    source_digest: str | None = None

    @classmethod
    def from_compiled(cls, compiled: CompiledScenario) -> PolicySource:
        return cls(
            settings=compiled.scenario.evaluation or EvaluationSettings(),
            origins=compiled.provenance.get("evaluation_origins", {}),
            source_digest=compiled.digests.get("compiled_sha256"),
        )


def compose_settings(
    layers: Iterable[tuple[str, bool, EvaluationSettings]],
    scenario_origins: dict[str, str],
) -> PolicySource:
    """Merge individual settings and reject conflicting values from peer industries."""
    checks: dict[str, dict[str, Any]] = {}
    origins: dict[str, str] = {}
    peers: dict[str, tuple[set[str], object]] = {}
    for source, industry, settings in layers:
        for check_id, entry in settings.checks.items():
            fields = entry.model_dump(exclude={"reference"}, exclude_none=True)
            fields.update({f"reference.{key}": value for key, value in entry.reference.items()})
            merged = checks.setdefault(check_id, {})
            for key, value in fields.items():
                path = f"{check_id}.{key}"
                origin = (
                    scenario_origins.get(f"evaluation.checks.{path}", source)
                    if source == "scenario"
                    else source
                )
                if industry:
                    names, peer_value = peers.setdefault(path, (set(), value))
                    if peer_value != value:
                        raise ValueError(
                            f"conflicting {path} from industry packs {', '.join(sorted(names))} and {source}"
                        )
                    names.add(source)
                    origin = ", ".join(sorted(names))
                if key.startswith("reference."):
                    merged.setdefault("reference", {})[key.removeprefix("reference.")] = value
                else:
                    merged[key] = value
                origins[path] = origin
    return PolicySource(
        settings=EvaluationSettings.model_validate({"checks": checks}), origins=origins
    )


def resolve_policy(
    source: PolicySource, intensity: str, thresholds: EvalThresholds | None = None
) -> EffectivePolicy:
    """Resolve defaults against the evidence scenario, including during comparisons."""
    checks: dict[str, EffectiveCheck] = {}
    for pillar, group in (thresholds or load_thresholds()).pillars.items():
        for key, default in group.sub_scores.items():
            check_id = f"{pillar}.{key}"
            reference = {
                name: parameter.default
                for name, parameter in REFERENCES.get(check_id, {}).items()
                if parameter.default is not None
            }
            if key == "volume_adequacy":
                reference["full_credit_ratio"] = VOLUME_TARGETS.get(intensity, 5000)
            role: Role = "required" if default.hard_gate else "advisory"
            minimum, aspirational = default.minimum, default.aspirational
            if check_id in PROTECTED:
                role, minimum, aspirational = "required", 100.0, 100.0
            origins = dict.fromkeys(("role", "minimum", "aspirational"), "engine default")
            if entry := source.settings.checks.get(check_id):
                role = entry.role if entry.role is not None else role
                minimum = entry.minimum if entry.minimum is not None else minimum
                aspirational = (
                    entry.aspirational if entry.aspirational is not None else aspirational
                )
                reference.update(entry.reference)
                for name in entry.model_dump(exclude_none=True, exclude={"reference"}):
                    origins[name] = source.origins.get(f"{check_id}.{name}", "scenario")
                validate_reference(check_id, reference)
                if minimum > aspirational:
                    raise ValueError(
                        f"{check_id}.minimum exceeds its resolved aspirational score {aspirational:g}"
                    )
            for name in REFERENCES.get(check_id, {}):
                path = f"reference.{name}"
                default_origin = "engine default"
                if check_id == "plausibility.anomaly_rate":
                    default_origin = (
                        "independently calibrated control band by eligible source and noise level"
                    )
                elif check_id == "plausibility.distribution_fit":
                    default_origin = "packaged distribution profile by eligible population"
                origins[path] = (
                    source.origins.get(f"{check_id}.{path}", "scenario")
                    if entry and name in entry.reference
                    else default_origin
                )
            checks[check_id] = EffectiveCheck(
                role=role,
                minimum=minimum,
                aspirational=aspirational,
                reference=reference,
                origins=origins,
                reference_units={
                    name: spec.unit for name, spec in REFERENCES.get(check_id, {}).items()
                },
            )
    semantics = {
        key: check.model_dump(exclude={"origins", "reference_units"})
        for key, check in checks.items()
    }
    digest = hashlib.sha256(
        json.dumps(semantics, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return EffectivePolicy(checks=checks, fingerprint=digest)


def policy_catalog() -> dict[str, Any]:
    """Describe the installed check inventory, native units, and authored constraints."""
    policy = resolve_policy(PolicySource(), "low")
    return {
        key: {
            **check.model_dump(exclude={"origins", "reference", "reference_units"}),
            "protected": key in PROTECTED,
            "reference": {
                name: {**asdict(spec), "default_source": check.origins["reference." + name]}
                for name, spec in REFERENCES.get(key, {}).items()
            },
            **(
                {"full_credit_ratio_by_intensity": VOLUME_TARGETS}
                if key == "timing.volume_adequacy"
                else {}
            ),
        }
        for key, check in policy.checks.items()
    }
