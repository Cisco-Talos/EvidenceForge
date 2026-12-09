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

"""EvidenceForge Data Quality Evaluation Framework."""

from __future__ import annotations

from typing import TYPE_CHECKING

from evidenceforge.evaluation.models import QualityReport

if TYPE_CHECKING:
    from evidenceforge.evaluation.engine import EvaluationEngine

__all__ = ["EvaluationEngine", "QualityReport"]


def __getattr__(name: str) -> type[EvaluationEngine]:
    if name != "EvaluationEngine":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from evidenceforge.evaluation.engine import EvaluationEngine

    globals()[name] = EvaluationEngine
    return EvaluationEngine


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
