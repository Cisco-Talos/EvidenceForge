"""Scoped timing samples for workflow schedules, effort, and evidence-producing actions."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from random import Random

    from evidenceforge.generation.timing import TimingRuntime


def sample_workflow_seconds(
    runtime: TimingRuntime | None,
    relationship: str,
    rng: Random,
    minimum: float,
    maximum: float,
    *,
    mode: float | None = None,
) -> float:
    """Sample and audit seconds using the established workflow-scoped stream."""
    assert runtime is not None
    return runtime.sampler.sample_bounded_from_stream(
        rng,
        minimum,
        maximum,
        relationship_key=f"workflow.{relationship}",
        mode=mode,
    )
