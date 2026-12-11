# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# SPDX-License-Identifier: MIT

"""Pillar scoring base class for the evaluation framework."""

from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from typing import Any

from evidenceforge.evaluation.context import EvaluationContext
from evidenceforge.evaluation.models import PillarScore, SubScore
from evidenceforge.evaluation.parsers import ParsedRecord, RecordCorpus
from evidenceforge.models.evaluation_policy import REFERENCES, EffectivePolicy
from evidenceforge.models.scenario import Scenario

# Progress callback: (event_type, data) -> None
ProgressCallback = Callable[[str, dict[str, Any]], None]


def _noop_callback(event_type: str, data: dict[str, Any]) -> None:
    pass


def aggregate_sub_scores(sub_scores: Iterable[SubScore]) -> float | None:
    """Compute a pillar score from sub-scores, excluding skipped ones.

    Skipped sub-scores (score=None or skipped=True) are dropped and the
    remaining sub-score weights are proportionally renormalized so the pillar
    score stays on a 0–100 scale regardless of how many sub-scores were skipped.
    Returns ``None`` if every sub-score is skipped or otherwise unmeasurable.
    """
    active = [s for s in sub_scores if s.score is not None and not s.skipped]
    if not active:
        return None
    total_weight = sum(s.weight for s in active)
    if total_weight <= 0:
        return None
    return sum(s.score * s.weight for s in active) / total_weight


class DimensionScorer(ABC):
    """Base class for quality pillar scorers.

    The class is named DimensionScorer for backward compatibility; new
    subclasses should treat 'dimension' as synonymous with 'pillar'.
    """

    number: int = 0
    name: str = ""
    weight: float = 0.0

    policy: EffectivePolicy | None = None
    group: str = ""

    def references(self, key: str) -> dict[str, float]:
        """Return this run's scoring parameters, or defaults for direct scorer calls."""
        check_id = f"{self.group}.{key}"
        if self.policy is not None:
            return self.policy.checks[check_id].reference
        return {
            k: v.default for k, v in REFERENCES.get(check_id, {}).items() if v.default is not None
        }

    def disabled(self, key: str) -> bool:
        return self.policy is not None and self.policy.checks[f"{self.group}.{key}"].role == "off"

    def measure(
        self,
        key: str,
        name: str,
        step: int,
        total: int,
        progress: ProgressCallback,
        function: Callable[..., SubScore],
        *args: Any,
    ) -> SubScore:
        """Execute one enabled check and record its progress."""
        progress("sub_score_start", {"name": name, "step": step, "total": total})
        if self.disabled(key):
            result = SubScore(
                name=name,
                key=key,
                weight=0,
                skipped=True,
                disabled=True,
                details="Disabled by the effective evaluation settings.",
            )
        else:
            result = function(*args)
        progress("sub_score_done", {"name": name, "score": result.score})
        return result

    @abstractmethod
    def score(
        self,
        records: RecordCorpus,
        scenario: Scenario,
        context: EvaluationContext | None = None,
        progress: ProgressCallback = _noop_callback,
    ) -> PillarScore:
        """Score a dataset on this pillar.

        Args:
            records: Parsed records grouped by format name.
            scenario: The scenario used to generate the dataset.
            context: Optional metadata sidecars discovered for the dataset.
            progress: Optional callback for reporting sub-score progress.

        Returns:
            PillarScore with sub-scores populated.
        """
        ...
