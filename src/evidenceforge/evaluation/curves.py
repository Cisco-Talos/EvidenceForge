"""Pure scoring functions shared by the evaluator and saved-measurement previews."""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


def volume_score(ratio: float, target: float) -> float:
    """Score background records per distinct visible campaign record."""
    half_target = target / 2
    if ratio >= target:
        return 100.0
    if ratio <= half_target:
        return 0.0
    return 100.0 * (ratio - half_target) / (target - half_target)


def similarity_score(similarity: float, low: float, high: float) -> float:
    """Score the mean of the sampled pairwise cosine similarities."""
    if similarity <= low:
        return 100.0
    if similarity >= high:
        return 0.0
    return 100.0 * (high - similarity) / (high - low)


def distribution_score(divergence: float, tolerance: float) -> float:
    """Score one population, before averaging across measured populations."""
    if divergence <= 0:
        return 100.0
    if divergence >= tolerance * 2:
        return 0.0
    return max(0.0, 100.0 * (1.0 - divergence / (tolerance * 2)))


def anomaly_score(rate: float, low: float, high: float) -> float:
    """Score an eligible sample against a known reference band, all as fractions."""
    if rate < low:
        return 100.0 * rate / low
    if rate > high:
        return max(0.0, 100.0 * (2.0 - rate / high))
    return 100.0


def burstiness_score(cv: float, low: float, high: float) -> float:
    """Score one user's coefficient of variation, before averaging across users."""
    if low <= cv <= high:
        return 100.0
    if cv <= low / 2:
        return 0.0
    if cv < low:
        return 100.0 * (cv - low / 2) / (low / 2)
    return max(0.0, 100.0 * (1.0 - (cv - high) / high))
