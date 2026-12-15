"""Per-check previews from saved measurements only. No record corpus or bundle access."""

from __future__ import annotations

import logging
import math
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from evidenceforge import __version__
from evidenceforge.evaluation.curves import (
    anomaly_score,
    burstiness_score,
    distribution_score,
    similarity_score,
    volume_score,
)
from evidenceforge.evaluation.models import QualityReport, SubScore
from evidenceforge.evaluation.policy import PolicySource, resolve_policy
from evidenceforge.models.evaluation_policy import REFERENCES, EvaluationSettings

logger = logging.getLogger(__name__)


class PreviewResult(BaseModel):
    """An individual estimate deliberately carries no overall score or verdict."""

    model_config = ConfigDict(extra="forbid")
    score: float | None = None
    decision: Literal[
        "passed", "failed", "below_target", "off", "inapplicable", "missing_evidence", "unavailable"
    ]
    reason: str = ""
    aspirational_met: bool | None = None


def _number(data: dict[str, Any], field: str) -> float:
    value = data[field]
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("Invalid saved measurement")
    return value


def _score(sub: SubScore, ref: dict[str, float], old: dict[str, float]) -> float | None:
    """Reconstruct only curves whose sufficient statistics were actually saved."""
    data = sub.measurement
    if sub.key == "volume_adequacy":
        background = _number(data, "background_records")
        campaign = _number(data, "campaign_records")
        return volume_score(background / campaign, ref["full_credit_ratio"])
    if sub.key == "user_diversity":
        return similarity_score(
            _number(data, "average_cosine_similarity"),
            ref["full_credit_similarity"],
            ref["zero_credit_similarity"],
        )
    if sub.key == "burstiness" and data.get("users") == 1:
        return burstiness_score(_number(data, "mean_cv"), ref["minimum_cv"], ref["maximum_cv"])
    if sub.key == "distribution_fit":
        populations = data.get("populations")
        if not isinstance(populations, list) or not populations:
            return None
        # Once replaced, the original population-specific defaults aren't in the report.
        if "divergence_tolerance" in ref:
            tolerances = [ref["divergence_tolerance"]] * len(populations)
        elif not old:
            applied = sub.applied_reference.get("divergence_tolerances")
            if not isinstance(applied, dict) or len(applied) != len(populations):
                return None
            tolerances = [_number(applied, name) for name in applied]
        else:
            return None
        scores = [
            distribution_score(_number(population, "divergence"), tolerance)
            for population, tolerance in zip(populations, tolerances, strict=True)
        ]
        return sum(scores) / len(scores)
    if sub.key == "anomaly_rate":
        band = sub.applied_reference.get("reference_percent")
        if not isinstance(band, list) or len(band) != 2 or old.keys() - ref.keys():
            return None
        low = ref.get("minimum_percent", band[0])
        high = ref.get("maximum_percent", band[1])
        if not 0 <= low < high <= 100:
            return None
        return anomaly_score(
            _number(data, "anomalies") / _number(data, "sampled_records"),
            low / 100,
            high / 100,
        )
    return None


def preview_check(report: QualityReport, proposal: EvaluationSettings) -> PreviewResult:
    """Replay a threshold decision or verify a native curve before changing its reference."""
    if len(proposal.checks) != 1:
        raise ValueError("Select one check to preview")
    check_id, entry = next(iter(proposal.checks.items()))
    if None in (entry.minimum, entry.aspirational, entry.role):
        raise ValueError("Provide the resolved role and both score thresholds")
    if check_id == "timing.volume_adequacy" and not entry.reference and entry.role != "off":
        return PreviewResult(
            decision="unavailable", reason="The run's baseline intensity is unknown."
        )
    # All scenario-dependent references must be provided explicitly for the selected run.
    setting = resolve_policy(PolicySource(settings=proposal), "low").checks[check_id]
    if setting.role == "off":
        return PreviewResult(decision="off", reason="Excluded from scoring and acceptance.")
    policy = report.evaluation_policy
    saved = policy.checks.get(check_id) if policy else None
    criterion = next((c for c in report.acceptance_criteria if c.name == check_id), None)
    key = check_id.split(".", 1)[1]
    sub = next((s for pillar in report.pillars for s in pillar.sub_scores if s.key == key), None)
    if not sub or sub.disabled or (saved and saved.role == "off"):
        return PreviewResult(decision="unavailable", reason="This check has no saved measurement.")
    if criterion and (criterion.decision == "inapplicable" or criterion.applicable is False):
        return PreviewResult(decision="inapplicable", reason="Inapplicable to the saved evidence.")
    if not saved and check_id in REFERENCES:
        return PreviewResult(
            decision="unavailable", reason="Original scoring references were not recorded."
        )
    changed = saved is not None and saved.reference != setting.reference
    if sub.score is None or sub.skipped or sub.missing_evidence:
        if not changed and sub.missing_evidence:
            return PreviewResult(
                decision="missing_evidence",
                reason="Missing required evidence blocks acceptance."
                if setting.role == "required"
                else "The saved check was unscored.",
            )
        return PreviewResult(
            decision="unavailable", reason="Insufficient saved evidence for this reference."
        )
    score = sub.score
    if changed and saved and policy:
        if policy.evaluator_version != __version__ or sub.adjusted:
            return PreviewResult(
                decision="unavailable", reason="The saved scoring method may differ."
            )
        try:
            previous = _score(sub, saved.reference, saved.reference)
            proposed = _score(sub, setting.reference, saved.reference)
        except (KeyError, TypeError, ValueError, ArithmeticError):
            previous = proposed = None
        if previous is None or proposed is None or not math.isclose(previous, score, abs_tol=1e-9):
            return PreviewResult(
                decision="unavailable",
                reason="Saved measurements cannot reproduce this check with the new reference.",
            )
        score = proposed
    return PreviewResult(
        score=score,
        aspirational_met=score >= setting.aspirational,
        decision="passed"
        if score >= setting.minimum
        else "failed"
        if setting.role == "required"
        else "below_target",
        reason="Calculated from saved measurements." if changed else "Using the recorded score.",
    )
