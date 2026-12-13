# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Typed, data-only overrides for the existing evaluator."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Role = Literal["required", "advisory", "off"]
Number = Annotated[float, Field(strict=True, allow_inf_nan=False)]
Score = Annotated[Number, Field(ge=0, le=100)]
PROTECTED = frozenset({"parseability.spec_conformance", "parseability.format_constraints"})
VOLUME_TARGETS = {"low": 200, "medium": 2000, "high": 5000}


@dataclass(frozen=True, slots=True)
class ReferenceParameter:
    """One authorable scoring reference, expressed in the scorer's native unit."""

    unit: str
    default: float | None
    maximum: float | None = None
    positive: bool = False
    integer: bool = False

    def accepts(self, value: float) -> bool:
        return (
            value >= 0
            and (not self.positive or value > 0)
            and (self.maximum is None or value <= self.maximum)
            and (not self.integer or value.is_integer())
        )


REFERENCES: dict[str, dict[str, ReferenceParameter]] = {
    "timing.volume_adequacy": {
        "full_credit_ratio": ReferenceParameter(
            "background records per campaign record", None, positive=True
        ),
    },
    "plausibility.user_diversity": {
        "full_credit_similarity": ReferenceParameter("cosine similarity", 0.5, 1),
        "zero_credit_similarity": ReferenceParameter("cosine similarity", 0.9, 1),
    },
    "timing.burstiness": {
        "minimum_cv": ReferenceParameter("coefficient of variation", 1, positive=True),
        "maximum_cv": ReferenceParameter("coefficient of variation", 3, positive=True),
    },
    "timing.system_regularity": {
        "minimum_cv": ReferenceParameter("coefficient of variation", 0.15, positive=True),
        "maximum_cv": ReferenceParameter("coefficient of variation", 1, positive=True),
        "cron_maximum_cv": ReferenceParameter("coefficient of variation", 0.15, positive=True),
    },
    "timing.diurnal_pattern": {
        "on_shift_percent": ReferenceParameter("percent of expected activity", 85, 100),
        "zero_credit_divergence": ReferenceParameter(
            "Jensen-Shannon divergence", 0.4, 1, positive=True
        ),
    },
    "timing.rate_plausibility": {
        "window_seconds": ReferenceParameter("seconds", 5, positive=True),
        "max_actions": ReferenceParameter("actions per window", 20, positive=True, integer=True),
        "max_gbps": ReferenceParameter("gigabits per second", 10, positive=True),
    },
    "plausibility.anomaly_rate": {
        "minimum_percent": ReferenceParameter("percent anomalous", None, 100),
        "maximum_percent": ReferenceParameter("percent anomalous", None, 100),
    },
    "plausibility.distribution_fit": {
        "divergence_tolerance": ReferenceParameter(
            "Jensen-Shannon divergence", None, 1, positive=True
        ),
    },
}


class CheckSettings(BaseModel):
    """Sparse declarations. Unspecified fields inherit independently."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    role: Role | None = Field(default=None, exclude_if=lambda v: v is None)
    minimum: Score | None = Field(default=None, exclude_if=lambda v: v is None)
    aspirational: Score | None = Field(default=None, exclude_if=lambda v: v is None)
    reference: dict[str, Number] = Field(default_factory=dict, exclude_if=lambda v: not v)

    @field_validator("role", mode="before")
    @classmethod
    def yaml_off(cls, value: object) -> object:
        # YAML 1.1 readers also supply False for an unquoted 'off'.
        return "off" if value is False else value

    @model_validator(mode="after")
    def validate_scores(self) -> CheckSettings:
        if (
            self.minimum is not None
            and self.aspirational is not None
            and self.minimum > self.aspirational
        ):
            raise ValueError("minimum cannot exceed aspirational")
        return self


def validate_reference(check_id: str, values: dict[str, float]) -> None:
    """Validate individual units and relationships between declared endpoints."""
    parameters = REFERENCES.get(check_id, {})
    for name, value in values.items():
        if name not in parameters:
            raise ValueError(f"{check_id}.reference.{name} is unsupported")
        if not parameters[name].accepts(value):
            raise ValueError(
                f"{check_id}.reference.{name} is outside its allowed range ({parameters[name].unit})"
            )
    for lower, upper in (
        ("full_credit_similarity", "zero_credit_similarity"),
        ("minimum_cv", "maximum_cv"),
        ("minimum_percent", "maximum_percent"),
    ):
        if lower in values and upper in values and values[lower] >= values[upper]:
            raise ValueError(f"{check_id}.reference.{lower} must be less than {upper}")


class EffectiveCheck(BaseModel):
    """Resolved settings, with an origin for each inherited field."""

    role: Role
    minimum: float
    aspirational: float
    reference: dict[str, float]
    origins: dict[str, str]
    reference_units: dict[str, str] = Field(default_factory=dict, exclude_if=lambda v: not v)


class EffectivePolicy(BaseModel):
    """Comparable snapshot of the policy applied to a dataset."""

    checks: dict[str, EffectiveCheck]
    fingerprint: str


class RecordedPolicy(EffectivePolicy):
    """Settings and identity recorded at evaluation time."""

    evaluator_version: str
    mode: Literal["captured", "comparison"]
    source_digest: str | None = None
    evidence_digest: str | None = None


class EvaluationSettings(BaseModel):
    """Portable policy declarations in scenario YAML and pack manifests."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    checks: dict[str, CheckSettings] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_checks(self) -> EvaluationSettings:
        from evidenceforge.evaluation.thresholds import load_thresholds

        defaults = load_thresholds()
        for check_id, settings in self.checks.items():
            pillar, _, key = check_id.partition(".")
            if defaults.sub_score(pillar, key) is None:
                raise ValueError(f"unknown evaluation check {check_id!r}")
            if check_id in PROTECTED and (
                settings.role not in (None, "required")
                or settings.minimum not in (None, 100)
                or settings.aspirational not in (None, 100)
            ):
                raise ValueError(f"{check_id} is protected and requires a 100% minimum")
            validate_reference(check_id, settings.reference)
        return self
