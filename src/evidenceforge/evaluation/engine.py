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

"""Evaluation engine orchestrator.

Runs all available pillar scorers, computes overall score,
checks acceptance criteria, and assembles the QualityReport.
"""

import logging
import sqlite3
from collections.abc import Sequence
from copy import copy
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter

from evidenceforge import __version__
from evidenceforge.composition.models import EffectiveConfig
from evidenceforge.evaluation.context import EvaluationContext
from evidenceforge.evaluation.dimensions import DimensionScorer, ProgressCallback, _noop_callback
from evidenceforge.evaluation.ingestion import IngestionStatistics
from evidenceforge.evaluation.limits import EvaluationCapacity, EvaluationLimits
from evidenceforge.evaluation.models import (
    AcceptanceCriterion,
    EvaluationCategoryScore,
    PillarScore,
    QualityReport,
)
from evidenceforge.evaluation.parsers import (
    ParsedRecord,
    RecordCorpus,
    discover_log_files,
    get_parser,
)
from evidenceforge.evaluation.pillars import (
    CausalityScorer,
    ParseabilityScorer,
    PlausibilityScorer,
    TimingScorer,
)
from evidenceforge.evaluation.pillars.ground_truth import GroundTruthAgreementScorer
from evidenceforge.evaluation.pillars.parseability import RecordValidationAccumulator
from evidenceforge.evaluation.policy import PolicySource, resolve_policy
from evidenceforge.evaluation.storage import (
    EvaluationWorkspace,
    bounded_list,
    bounded_set,
    bounded_sorted,
    current_workspace,
    evaluation_workspace,
)
from evidenceforge.evaluation.thresholds import EvalThresholds, load_thresholds
from evidenceforge.events.ground_truth import load_ground_truth_document
from evidenceforge.events.observation_manifest import load_observation_manifest
from evidenceforge.models.evaluation_policy import (
    EffectivePolicy,
    EvaluationSettings,
    RecordedPolicy,
)
from evidenceforge.models.exceptions import (
    EvaluationError,
    EvidenceForgeError,
)
from evidenceforge.models.scenario import Scenario
from evidenceforge.output_targets import read_output_target_marker

logger = logging.getLogger(__name__)

# Registered pillar scorers.
DIMENSION_SCORERS: list[DimensionScorer] = [
    ParseabilityScorer(),
    PlausibilityScorer(),
    CausalityScorer(),
    TimingScorer(),
    GroundTruthAgreementScorer(),
]


def _build_pillar_maps(
    pillars: list[PillarScore],
) -> tuple[dict[str, PillarScore], dict[int, PillarScore]]:
    by_name: dict[str, PillarScore] = {}
    for p in pillars:
        clean = p.name.lower().replace(" ", "_").replace("-", "_")
        by_name[clean] = p
    by_number: dict[int, PillarScore] = {p.number: p for p in pillars}
    return by_name, by_number


def _find_sub_score_for_key(
    key: str,
    by_name: dict[str, PillarScore],
    by_number: dict[int, PillarScore],
):
    """Find a sub-score by key across all pillars."""
    for p in by_name.values():
        sub = next((s for s in p.sub_scores if s.key == key), None)
        if sub is not None:
            return sub
    return None


def _build_acceptance_criteria(
    thresholds: EvalThresholds,
    pillars: list[PillarScore],
    policy: EffectivePolicy | None = None,
    inapplicable: frozenset[str] = frozenset(),
) -> list[AcceptanceCriterion]:
    """Build acceptance criteria from threshold config and actual pillar scores."""
    results: list[AcceptanceCriterion] = []
    by_name, by_number = _build_pillar_maps(pillars)

    for pillar_name, pillar_thresh in thresholds.pillars.items():
        for key, ss_thresh in pillar_thresh.sub_scores.items():
            setting = policy.checks[f"{pillar_name}.{key}"] if policy else None
            if setting is None and not ss_thresh.hard_gate:
                continue
            minimum = setting.minimum if setting else ss_thresh.minimum
            aspirational = setting.aspirational if setting else ss_thresh.aspirational
            hard = setting.role == "required" if setting else ss_thresh.hard_gate
            crit = AcceptanceCriterion(
                name=f"{pillar_name}.{key}",
                pillar=pillar_name,
                sub_score_key=key,
                threshold=minimum,
                aspirational=aspirational,
                level="hard" if hard else "target",
            )

            sub = _find_sub_score_for_key(key, by_name, by_number)
            if setting and setting.role == "off":
                crit.applicable = False
                crit.decision = "off"
            elif crit.name in inapplicable or (sub and sub.skipped and not sub.missing_evidence):
                crit.applicable = False
                crit.decision = "inapplicable"
            elif sub is None or sub.missing_evidence or sub.score is None:
                crit.applicable = True
                crit.passed = False
                crit.decision = "missing_evidence"
            else:
                crit.applicable = True
                crit.actual = sub.score
                crit.passed = sub.score >= minimum
                crit.meets_aspirational = sub.score >= aspirational
                crit.decision = "passed" if crit.passed else "failed" if hard else "below_target"

            results.append(crit)

    return results


_CATEGORY_DEFINITIONS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "source_schema",
        "Parseability & Source Schema",
        ("spec_conformance", "format_constraints"),
    ),
    (
        "canonical_invariants",
        "Canonical Cross-Source Invariants",
        (
            "value_plausibility",
            "co_occurrence",
            "field_agreement",
            "ids_integrity",
            "causal_ordering",
            "rate_plausibility",
        ),
    ),
    (
        "scenario_completeness",
        "Declared Scenario Completeness",
        (
            "intent_reconciliation",
            "ground_truth_agreement",
            "effect_reconciliation",
            "event_presence",
            "indicator_accuracy",
            "pivot_linkability",
            "temporal_integrity",
            "storyline_trace_coverage",
        ),
    ),
    (
        "distribution_realism",
        "Distribution & Realism Diagnostics",
        (
            "distribution_fit",
            "user_diversity",
            "anomaly_rate",
            "attack_chain_timing",
            "burstiness",
            "system_regularity",
            "diurnal_pattern",
            "volume_adequacy",
        ),
    ),
)


def _build_category_scores(pillars: list[PillarScore]) -> list[EvaluationCategoryScore]:
    """Build concern-oriented scores while retaining the existing pillar API."""

    by_key = {sub.key: sub for pillar in pillars for sub in pillar.sub_scores}
    categories: list[EvaluationCategoryScore] = []
    for key, name, sub_score_keys in _CATEGORY_DEFINITIONS:
        active = [
            by_key[sub_key]
            for sub_key in sub_score_keys
            if sub_key in by_key
            and by_key[sub_key].score is not None
            and not by_key[sub_key].skipped
        ]
        score = sum(float(sub.score) for sub in active) / len(active) if active else None
        categories.append(
            EvaluationCategoryScore(
                key=key,
                name=name,
                score=score,
                sub_score_keys=[sub.key for sub in active],
                details=(
                    f"{len(active)}/{len(sub_score_keys)} configured measures scored"
                    if active
                    else "No applicable automated measures"
                ),
            )
        )
    categories.append(
        EvaluationCategoryScore(
            key="expert_comparison",
            name="Optional Expert Comparison",
            score=None,
            details="No expert assessment was supplied to this deterministic evaluation run",
        )
    )
    return categories


def _acceptance_verdict(criteria: list[AcceptanceCriterion]) -> bool | None:
    """Return a non-vacuous verdict across all applicable hard requirements."""

    applicable_hard = [
        criterion
        for criterion in criteria
        if criterion.level == "hard" and criterion.applicable is not False
    ]
    if any(criterion.passed is False for criterion in applicable_hard):
        return False
    if applicable_hard and all(criterion.passed is True for criterion in applicable_hard):
        return True
    return None


def _count_aspirational(
    thresholds: EvalThresholds,
    pillars: list[PillarScore],
) -> tuple[int, int]:
    """Return (met, total) aspirational targets across all sub-scores."""
    met = 0
    total = 0
    by_name, by_number = _build_pillar_maps(pillars)

    for pillar_thresh in thresholds.pillars.values():
        for key, ss_thresh in pillar_thresh.sub_scores.items():
            sub = _find_sub_score_for_key(key, by_name, by_number)
            if sub is None or sub.score is None:
                continue
            total += 1
            if sub.score >= ss_thresh.aspirational:
                met += 1

    return met, total


class EvaluationEngine:
    """Orchestrates dataset quality evaluation."""

    def __init__(
        self,
        output_dir: Path,
        scenario: Scenario,
        verbose: bool = False,
        progress_callback: ProgressCallback = _noop_callback,
        limits: EvaluationLimits | None = None,
        allow_large_evaluation: bool = False,
        effective_config: EffectiveConfig | None = None,
        memory_budget_bytes: int = 256 * 1024 * 1024,
        scratch_dir: Path | None = None,
        policy_source: PolicySource | None = None,
        policy_comparison: bool = False,
        evidence_digest: str | None = None,
    ):
        self.policy_source = policy_source or PolicySource(
            settings=scenario.evaluation or EvaluationSettings()
        )
        self.policy_comparison = policy_comparison
        self.evidence_digest = evidence_digest
        self.output_dir = output_dir.resolve()
        self.memory_budget_bytes = memory_budget_bytes
        self.scratch_dir = scratch_dir.expanduser().resolve() if scratch_dir else None
        self.scenario = scenario
        self.verbose = verbose
        self._progress = progress_callback
        self._thresholds = load_thresholds()
        self.output_target = read_output_target_marker(output_dir)
        self.limits = limits or EvaluationLimits()
        self.allow_large_evaluation = allow_large_evaluation
        self.effective_config = effective_config
        self.capacity = EvaluationCapacity(
            files=0,
            corpus_bytes=0,
            limits_overridden=allow_large_evaluation,
        )

    def _load_spillage_ground_truth(self) -> dict[str, dict]:
        """Load emitted spillage labels from GROUND_TRUTH.json, keyed by storyline id.

        Returns ``{storyline_id: {"values": [rendered, ...], "time": datetime}}``.
        Lets the causality pillar verify a spilled credential landed in the logs
        without re-running synthesis, and anchor matching/timing to the *actual*
        emitted time (bash dwell scheduling can shift it past the storyline time).
        """

        result: dict[str, dict] = {}
        document = self._ground_truth_document
        if document is None:
            return result
        for rec in document.events:
            if rec.kind != "spillage" or not rec.emitted:
                continue
            sid = rec.storyline_id
            value = rec.attributes.rendered_value or rec.attributes.value
            if not (sid and value):
                continue
            entry = result.setdefault(sid, {"values": [], "records": [], "time": None})
            entry["values"].append(value)
            entry["records"].append(
                {
                    "value": value,
                    "expected_sources": list(rec.attributes.expected_sources or ()),
                }
            )
            if rec.attributes.target_system and not entry.get("target_system"):
                entry["target_system"] = rec.attributes.target_system
            if entry["time"] is None:
                entry["time"] = rec.time.astimezone(UTC)
        return result

    def _load_adversarial_payload_ground_truth(self) -> dict[str, dict]:
        """Load emitted adversarial-payload labels from GROUND_TRUTH.json, keyed by storyline id.

        Returns ``{storyline_id: {"records": [{"value": rendered, "expected_sources":
        [...]}], "time": datetime, "target_system": fqdn}}``. The causality pillar
        verifies each labeled payload landed in an expected source's text (matched
        against the source's raw lines so a CRLF split still counts), without
        re-running synthesis.
        """

        result: dict[str, dict] = {}
        document = self._ground_truth_document
        if document is None:
            return result
        for rec in document.events:
            if rec.kind != "adversarial_payload" or not rec.emitted:
                continue
            sid = rec.storyline_id
            value = rec.attributes.rendered_value or rec.attributes.value
            if not (sid and value):
                continue
            entry = result.setdefault(sid, {"records": [], "time": None})
            entry["records"].append(
                {
                    "value": value,
                    "expected_sources": list(rec.attributes.expected_sources or ()),
                }
            )
            if rec.attributes.target_system and not entry.get("target_system"):
                entry["target_system"] = rec.attributes.target_system
            if entry["time"] is None:
                entry["time"] = rec.time.astimezone(UTC)
        return result

    def _load_email_ground_truth(self) -> dict[str, dict]:
        """Load emitted email identifiers from GROUND_TRUTH.json, keyed by storyline id."""

        result: dict[str, dict] = {}
        document = self._ground_truth_document
        if document is None:
            return result
        for rec in document.events:
            if rec.kind not in {"email_message", "email_read"} or not rec.emitted:
                continue
            sid = rec.storyline_id
            if not sid:
                continue
            if rec.kind == "email_message":
                message_id = rec.attributes.message_id
                if not message_id:
                    continue
                result[sid] = {
                    "kind": rec.kind,
                    "time": rec.time,
                    "message_id": message_id,
                    "artifact_path": rec.attributes.artifact_path,
                    "smtp_uids": list(rec.attributes.smtp_uids or ()),
                    "subject": rec.attributes.subject,
                    "sender": rec.attributes.sender,
                    "recipients": list(rec.attributes.recipients or ()),
                    "outcome": rec.attributes.outcome,
                }
            else:
                result[sid] = {
                    "kind": rec.kind,
                    "time": rec.time,
                    "uid": rec.attributes.uid,
                    "server": rec.attributes.server,
                    "protocol": rec.attributes.protocol,
                }
        return result

    def run(self) -> QualityReport:
        """Execute the full evaluation pipeline."""
        workspace = EvaluationWorkspace(self.memory_budget_bytes, self.scratch_dir)
        started = perf_counter()
        try:
            with evaluation_workspace(workspace):
                if self.effective_config is not None:
                    from evidenceforge.config.provider import effective_config_scope

                    with effective_config_scope(self.effective_config):
                        report = self._run()
                else:
                    report = self._run()
                report.supplementary["evaluation_resources"] = {
                    "working_memory_bytes": workspace.memory_bytes,
                    "peak_retained_estimate_bytes": workspace.peak_retained_bytes,
                    "spilled": workspace.spilled,
                }
                self._progress("evaluation_done", {"elapsed_seconds": perf_counter() - started})
                return report
        except sqlite3.Error as exc:
            raise EvaluationError(
                "Evaluation scratch storage failed; check free disk space and scratch-directory access"
            ) from exc
        finally:
            workspace.close()

    def _run(self) -> QualityReport:
        """Score using the active captured configuration scope."""
        self._thresholds = load_thresholds()
        policy = resolve_policy(
            self.policy_source, self.scenario.baseline_activity.intensity, self._thresholds
        )
        # Compact authored metadata is loaded once; the detailed occurrence sidecar stays streamed.
        ground_truth = load_ground_truth_document(self.output_dir, self.scenario)
        self._ground_truth_document = ground_truth
        # 1. Discover and parse all log files
        self._progress("phase_start", {"phase": "parsing"})
        parsing_started = perf_counter()
        records, source_counts = self._parse_all_logs()
        total_records = sum(source_counts.values())
        self._progress(
            "phase_done",
            {
                "phase": "parsing",
                "total_records": total_records,
                "sources": len(source_counts),
                "elapsed_seconds": perf_counter() - parsing_started,
            },
        )

        logger.info("Parsed %s records across %s sources", total_records, len(source_counts))
        observation_manifest = load_observation_manifest(
            self.output_dir,
            self.scenario,
            effective_config=self.effective_config,
        )
        context = EvaluationContext(
            observation_manifest=observation_manifest,
            ground_truth=ground_truth,
            ground_truth_root=self.output_dir
            if (self.output_dir / "GROUND_TRUTH.json").is_file()
            else self.output_dir.parent,
            spillage_ground_truth=self._load_spillage_ground_truth(),
            adversarial_payload_ground_truth=self._load_adversarial_payload_ground_truth(),
            email_ground_truth=self._load_email_ground_truth(),
            effective_config=self.effective_config,
            malformed_record_ids=current_workspace().shared["malformed_record_ids"],
        )

        from evidenceforge.evaluation.validation_routes import validate_route_inventory

        validate_route_inventory()

        # 2. Run each available pillar scorer
        inapplicable: frozenset[str] = frozenset()
        scorers = [copy(scorer) for scorer in DIMENSION_SCORERS]
        if ground_truth is None or ground_truth.schema_version < 5:
            scorers = [
                scorer for scorer in scorers if not isinstance(scorer, GroundTruthAgreementScorer)
            ]
            gt_check = self.policy_source.settings.checks.get("ground_truth.ground_truth_agreement")
            # An explicitly required ground-truth check must also be accounted for on legacy logs.
            if gt_check is None or gt_check.role is None:
                inapplicable = frozenset({"ground_truth.ground_truth_agreement"})
        total_pillars = len(scorers)
        self._progress("phase_start", {"phase": "scoring", "total_dimensions": total_pillars})
        pillars: list[PillarScore] = []
        scoring_records = records
        for i, scorer in enumerate(scorers, 1):
            scorer.policy = policy
            self._progress(
                "dimension_start",
                {
                    "number": scorer.number,
                    "name": scorer.name,
                    "step": i,
                    "total": total_pillars,
                },
            )
            logger.info("Scoring Pillar %s: %s", scorer.number, scorer.name)
            scoring_started = perf_counter()
            pillar_score: PillarScore
            try:
                pillar_score = scorer.score(
                    scoring_records,
                    self.scenario,
                    context=context,
                    progress=self._progress,
                )
                if isinstance(scorer, ParseabilityScorer) and context.malformed_record_ids:
                    scoring_records = current_workspace().shared["valid_records"]
                if ground_truth is None or ground_truth.schema_version < 5:
                    pillar_score = pillar_score.model_copy(
                        update={"weight": {1: 0.30, 2: 0.25, 3: 0.25, 4: 0.20}[pillar_score.number]}
                    )
                else:
                    pillar_score = pillar_score.model_copy(update={"weight": 0.20})
                pillars.append(pillar_score)
            except (
                OSError,
                ValueError,
                TypeError,
                KeyError,
                RuntimeError,
                EvidenceForgeError,
            ) as exc:
                raise EvaluationError(
                    f"Pillar {scorer.number} ({scorer.name}) failed: {exc}"
                ) from exc
            self._progress(
                "dimension_done",
                {
                    "number": scorer.number,
                    "name": scorer.name,
                    "score": pillar_score.score,
                    "elapsed_seconds": perf_counter() - scoring_started,
                },
            )

        # 3. Compute overall score (weighted average of available pillars)
        overall = self._compute_overall(pillars)

        # 4. Check acceptance criteria from thresholds.yaml
        acceptance_criteria = _build_acceptance_criteria(
            self._thresholds, pillars, policy, inapplicable
        )

        # 5. Count aspirational targets met
        measured = [c for c in acceptance_criteria if c.meets_aspirational is not None]
        asp_met, asp_total = sum(c.meets_aspirational is True for c in measured), len(measured)

        # 6. Merge pillar-level supplementary data into report supplementary
        supplementary: dict = {}
        supplementary["output_target"] = self.output_target.value
        supplementary["evaluation_capacity"] = self.capacity.model_dump()
        if ground_truth is None or ground_truth.schema_version < 5:
            supplementary["ground_truth_coverage"] = {
                "mode": "legacy",
                "limitation": "No complete per-source expectation contract; original four-pillar evaluation retained.",
            }
        for pillar in pillars:
            supplementary.update(pillar.supplementary)
        if observation_manifest is not None:
            supplementary["observation_profile"] = {
                "profile": observation_manifest.observation_profile,
                "manifest_present": True,
                "source_summary": observation_manifest.source_summary,
            }
        elif self.scenario.observation_profile != "complete":
            supplementary["observation_profile"] = {
                "profile": self.scenario.observation_profile,
                "manifest_present": False,
                "source_summary": {},
            }

        workflow_plan = getattr(self.effective_config, "workflow_plan", None)
        if workflow_plan is not None:
            from evidenceforge.evaluation.workflows import evaluate_workflow_completion

            lifecycle = ground_truth.workflow_lifecycle if ground_truth is not None else None
            workflow = evaluate_workflow_completion(self.scenario, workflow_plan, lifecycle)
            supplementary["workflow_completion"] = workflow
            if requirements := workflow["requirements"]:
                failed = workflow["failed_requirements"]
                acceptance_criteria.append(
                    AcceptanceCriterion(
                        name="workflow.required_occurrences",
                        pillar="workflow",
                        sub_score_key="required_occurrences",
                        threshold=100,
                        actual=100.0 * (len(requirements) - failed) / len(requirements),
                        passed=not failed,
                        decision="failed" if failed else "passed",
                        applicable=True,
                        level="hard",
                    )
                )
            if follow_ons := workflow.get("follow_ons"):
                failed = workflow["failed_follow_ons"]
                acceptance_criteria.append(
                    AcceptanceCriterion(
                        name="workflow.required_follow_ons",
                        pillar="workflow",
                        sub_score_key="required_follow_ons",
                        threshold=100,
                        actual=100.0 * (len(follow_ons) - failed) / len(follow_ons),
                        passed=not failed,
                        decision="failed" if failed else "passed",
                        applicable=True,
                        level="hard",
                    )
                )

        # Workflow requirements also determine acceptance and appear in the findings.
        all_hard_pass = _acceptance_verdict(acceptance_criteria)
        flags = self._build_flags(pillars, acceptance_criteria)
        return QualityReport(
            scenario_name=self.scenario.name,
            generated_at=ground_truth.generated_at if ground_truth is not None else None,
            evaluated_at=datetime.now(UTC),
            total_records=total_records,
            source_counts=source_counts,
            overall_score=overall,
            pillars=pillars,
            categories=_build_category_scores(pillars),
            acceptance_passed=all_hard_pass,
            evaluation_policy=RecordedPolicy(
                **policy.model_dump(),
                evaluator_version=__version__,
                mode="comparison" if self.policy_comparison else "captured",
                source_digest=self.policy_source.source_digest,
                evidence_digest=self.evidence_digest,
            ),
            acceptance_criteria=acceptance_criteria,
            aspirational_met=asp_met if asp_total > 0 else None,
            aspirational_total=asp_total if asp_total > 0 else None,
            flags=flags,
            supplementary=supplementary,
        )

    def _parse_all_logs(self) -> tuple[RecordCorpus, dict[str, int]]:
        """Discover and parse all log files in the output directory."""
        file_map = discover_log_files(self.output_dir, output_target=self.output_target)
        unique_paths = bounded_set(path for paths in file_map.values() for path in paths)
        corpus_bytes = sum(path.stat().st_size for path in unique_paths)
        self.capacity = EvaluationCapacity(
            files=len(unique_paths),
            corpus_bytes=corpus_bytes,
            limits_overridden=self.allow_large_evaluation,
        )
        workspace = current_workspace()
        malformed = bounded_set()
        validation = RecordValidationAccumulator(malformed)
        statistics = IngestionStatistics(
            self.scenario,
            available_formats=set(file_map),
            source_index=bool(
                getattr(self, "_ground_truth_document", None)
                and self._ground_truth_document.schema_version == 5
            ),
        )
        if workspace is not None:
            workspace.shared["malformed_record_ids"] = malformed
            workspace.shared["statistics"] = statistics
        records: dict[str, Sequence[ParsedRecord]] = {}
        valid_records: dict[str, Sequence[ParsedRecord]] = {}
        source_counts: dict[str, int] = {}
        total_records = 0
        from evidenceforge.events.sensor_routes import SensorRoutes
        from evidenceforge.source_families import SOURCE_FORMATS

        network = self.scenario.environment.network
        routes = SensorRoutes(network.sensors if network else [], for_evaluation=True)
        declared_hosts = {
            system.hostname.casefold(): system.hostname
            for system in self.scenario.environment.systems
        }
        if self.scenario.environment.domain:
            for system in self.scenario.environment.systems:
                if "." not in system.hostname:
                    fqdn = f"{system.hostname}.{self.scenario.environment.domain}"
                    declared_hosts[fqdn.casefold()] = system.hostname

        total_formats = len(file_map)
        for i, (format_name, paths) in enumerate(sorted(file_map.items()), 1):
            self._progress(
                "parsing_format",
                {
                    "format": format_name,
                    "step": i,
                    "total": total_formats,
                },
            )
            parser = get_parser(format_name)
            parser.scenario = self.scenario
            parser.output_target = self.output_target
            format_records = bounded_list()
            format_valid = format_records
            for path in bounded_sorted(paths, key=lambda path: path.as_posix()):
                logger.info("Parsing %s: %s", format_name, path.name)
                source_instance = self._source_instance(path)
                family, owner = SOURCE_FORMATS.get(format_name, ("", ""))
                if routes.by_source and owner == "sensor":
                    # Resolve the entire configured path. A basename or a claim in
                    # the generated contract cannot establish capture ownership.
                    parts = tuple(
                        part.casefold() for part in path.parent.relative_to(self.output_dir).parts
                    )
                    if (
                        family == "asa"
                        and len(parts) == 2
                        and parts[-1].isdigit()
                        and len(parts[-1]) == 4
                    ):
                        parts = parts[:-1]
                    source_instance = routes.paths.get((family, parts), "__unattributed_capture__")
                source_path = str(path.resolve().relative_to(self.output_dir, walk_up=True))
                if format_name in {"bash_history", "zsh_history"} and path.parent.name in {
                    "bash_history",
                    "zsh_history",
                }:
                    source_instance = path.parent.parent.name
                parsed = bounded_list()
                previous_line: int | None = None
                needs_sort = False
                for record in parser.parse_file(path):
                    if not needs_sort:
                        line = record.line_number or 0
                        needs_sort = previous_line is not None and line <= previous_line
                        previous_line = line
                    total_records += 1
                    if total_records % 10_000 == 0:
                        self._progress(
                            "parsing_progress", {"format": format_name, "records": total_records}
                        )
                    if record.source_host and declared_hosts.get(
                        record.source_host.casefold(), record.source_host.casefold()
                    ) != declared_hosts.get(source_instance.casefold(), source_instance.casefold()):
                        record.parse_errors.append("Source host contradicts the bundle file owner")
                    record.source_instance = source_instance
                    record.source_path = source_path
                    if format_name in {"macos_endpoint_security", "macos_unified_log"}:
                        # Native exports carry no hostname. Attribute them only when
                        # the bundle's source directory identifies a declared host;
                        # direct exports and unknown/sensor directories stay unattributed.
                        record.source_host = declared_hosts.get(source_instance.casefold())
                    workspace = current_workspace()
                    if workspace is not None:
                        workspace.add_record(record)
                    parsed.append(record)
                # Strictly increasing lines already have the required order and
                # need no second spill sequence or raw record sort keys.
                for record in (
                    bounded_sorted(parsed, key=lambda record: (record.line_number or 0, record.raw))
                    if needs_sort
                    else parsed
                ):
                    valid = validation.consume(format_name, record)
                    if valid:
                        statistics.consume(format_name, record)
                        if format_valid is not format_records:
                            format_valid.append(record)
                    elif format_valid is format_records:
                        # Every preceding record in this format is schema-valid.
                        format_valid = bounded_list(format_records)
                    format_records.append(record)
            records[format_name] = format_records
            valid_records[format_name] = format_valid
            source_counts[format_name] = len(format_records)

        if workspace is not None:
            workspace.shared["parseability_scores"] = validation.scores()
            workspace.shared["valid_records"] = valid_records
            scoring_records = valid_records if malformed else records
            workspace.shared["host_log_profile_counts"] = (
                scoring_records,
                statistics.host_log_profile_counts,
            )
            workspace.shared["system_regularity"] = (scoring_records, statistics.system_regularity)
        self.capacity = self.capacity.model_copy(update={"parsed_records": total_records})

        return records, source_counts

    def _source_instance(self, path: Path) -> str:
        """Return the nearest non-year directory identifying a host or sensor."""

        try:
            parts = path.resolve().relative_to(self.output_dir.resolve()).parts[:-1]
        except ValueError:
            return "__artifact__"
        for part in reversed(parts):
            if not (len(part) == 4 and part.isdigit()):
                return part
        return "__direct__"

    @staticmethod
    def _compute_overall(pillars: list[PillarScore]) -> float | None:
        """Compute weighted overall score from available pillars."""
        scored = [(p.weight, p.score) for p in pillars if p.score is not None]
        if not scored:
            return None

        total_weight = sum(w for w, _ in scored)
        if total_weight == 0:
            return None

        return sum(w * s for w, s in scored) / total_weight

    @staticmethod
    def _build_flags(
        pillars: list[PillarScore],
        criteria: list[AcceptanceCriterion],
    ) -> list[str]:
        """Build human-readable flag messages."""
        flags: list[str] = []

        for c in criteria:
            if c.passed is False:
                label = "REQUIRED" if c.level == "hard" else "ADVISORY"
                actual = f"{c.actual:g}/100" if c.actual is not None else "missing evidence"
                flags.append(f"[{label}] {c.name}: {actual} (minimum {c.threshold:g})")

        return flags
