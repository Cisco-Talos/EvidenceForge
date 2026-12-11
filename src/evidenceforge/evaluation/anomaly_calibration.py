"""Measured synthetic-office reference for the organic anomaly diagnostic."""

from __future__ import annotations

import json
from math import sqrt
from pathlib import Path


def _reference_counts() -> dict[str, dict[str, list[list[int]]]]:
    path = Path(__file__).with_name("anomaly_reference.json")
    return json.loads(path.read_text(encoding="utf-8"))


def _wilson_interval(positive: int, total: int) -> tuple[float, float]:
    """Return the 95% Wilson interval for one independent reference run."""
    z = 1.96
    rate = positive / total
    scale = 1 + z**2 / total
    center = (rate + z**2 / (2 * total)) / scale
    radius = z * sqrt(rate * (1 - rate) / total + z**2 / (4 * total**2)) / scale
    return max(0.0, center - radius), min(1.0, center + radius)


def anomaly_reference_band(
    noise: str, samples: dict[str, int]
) -> tuple[tuple[float, float] | None, str]:
    """Weight independently qualified source bands by the assessed sample mix."""
    reference = _reference_counts().get(noise, {})
    total = sum(samples.values())
    low = high = 0.0
    missing = []
    for source, count in sorted(samples.items()):
        runs = reference.get(source, [])
        if len(runs) != 4 or any(n == 0 for _, n in runs):
            missing.append(source)
            continue
        training, holdout = runs[:-1], runs[-1]
        # Both tails need support. An all-success reference cannot establish
        # what a credible failure rate looks like for another scenario.
        if (
            sum(a for a, _ in training) < 5
            or sum(n - a for a, n in training) < 5
            or holdout[0] in (0, holdout[1])
        ):
            missing.append(source)
            continue
        intervals = [_wilson_interval(a, n) for a, n in training]
        lower = min(a for a, _ in intervals)
        upper = max(b for _, b in intervals)
        check_low, check_high = _wilson_interval(*holdout)
        if check_high < lower or check_low > upper:
            missing.append(source)
            continue
        low += count * lower
        high += count * upper
    if missing:
        return None, f"insufficient independent reference for {', '.join(missing)}"
    if not total or low < 5 or total - high < 5:
        return None, "sample too small to distinguish the reference rates"
    return (low / total, high / total), "source-weighted office reference"
