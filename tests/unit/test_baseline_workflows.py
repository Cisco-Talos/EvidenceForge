"""Windows workflow composition, eligibility, and evidence through real entry points."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from evidenceforge.composition import compile_scenario
from evidenceforge.composition.models import CompiledScenario, PackReference
from evidenceforge.composition.packs import PackRepository
from evidenceforge.composition.workflows import compile_workflows
from evidenceforge.config.provider import effective_config_scope
from evidenceforge.evaluation.email_artifact_agreement import check_email_artifact_attachments
from evidenceforge.evaluation.engine import EvaluationEngine
from evidenceforge.evaluation.models import QualityReport
from evidenceforge.evaluation.parsers import get_parser
from evidenceforge.evaluation.workflows import evaluate_workflow_completion
from evidenceforge.events.ground_truth_occurrence import BASELINE_EVIDENCE_ID
from evidenceforge.generation import workflows as workflow_runtime
from evidenceforge.generation.activity.generator import ActivityGenerator
from evidenceforge.generation.engine.core import GenerationEngine
from evidenceforge.generation.workflow_bindings import WorkflowParticipant
from evidenceforge.models.exceptions import PackError
from evidenceforge.models.workflows import (
    WorkflowConfig,
    WorkflowLifecycle,
    WorkflowOccurrence,
    WorkflowPlan,
    WorkflowTemplate,
)
from evidenceforge.validation import ScenarioValidator

_FIXTURE = Path(__file__).parents[1] / "fixtures" / "scenarios" / "windows-workflow.yaml"


def _payload() -> Any:
    return yaml.safe_load(_FIXTURE.read_text(encoding="utf-8"))


def _write(path: Path, content: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(content), encoding="utf-8")
    return path


def test_workflow_graph_rejects_send_without_a_save() -> None:
    with pytest.raises(ValidationError, match="needs a saved document"):
        WorkflowTemplate.model_validate(
            {"start": "send", "steps": {"send": {"type": "send_document"}}}
        )


def test_workflow_profile_conflict_requires_explicit_choice() -> None:
    industries = [
        ("example/one", "one", WorkflowConfig(profile="builtin:office_background")),
        ("example/two", "two", WorkflowConfig(profile="none")),
    ]
    with pytest.raises(PackError, match=r"Conflicting industry workflow profiles.*one.*two"):
        compile_workflows(industries=industries, layers=[])
    plan = compile_workflows(
        industries=industries,
        layers=[("", "scenario", WorkflowConfig(profile="builtin:office_background"))],
    )
    assert plan is not None
    assert plan.profile_origin == "scenario"
    assert set(plan.assignments) == {"builtin:office_documents"}


def test_industry_and_organization_catalogs_compose_and_freeze(tmp_path: Path) -> None:
    repository = PackRepository(tmp_path)
    identity = {"publisher": "example", "publisher_display_name": "Example"}
    industry = repository.create_skeleton("industry", "operations", "1.0.0", **identity)
    organization = repository.create_skeleton("organization", "office", "1.0.0", **identity)
    catalog = "catalogs/workflow_catalog.yaml"
    _write(
        industry / catalog,
        {
            "workflow_catalog": {
                "definitions": {
                    "prepare": {
                        "start": "edit",
                        "steps": {"edit": {"type": "edit_document", "effort_seconds": [1, 2]}},
                    }
                },
                "profile": "builtin:office_background",
            }
        },
    )
    _write(
        organization / catalog,
        {
            "workflow_catalog": {
                "assignments": {
                    "office_draft": {
                        "template": "example/operations:prepare",
                        "authors": {"personas": ["accountant"]},
                        "cadence": {"local_time": "10:15"},
                    }
                }
            }
        },
    )
    manifest_path = organization / "pack.yaml"
    manifest = yaml.safe_load(manifest_path.read_text())
    manifest["industry_dependencies"] = [
        {
            "source": "project",
            "publisher": "example",
            "name": "operations",
            "version_constraint": "==1.0.0",
        }
    ]
    _write(manifest_path, manifest)
    reference = PackReference(source="project", publisher="example", name="office", version="1.0.0")
    pack = repository.resolve(reference, expected_type="organization")
    repository.update_lock(pack, repository.proposed_lock(pack))
    raw = _payload()
    raw["composition"] = {"organization": reference.model_dump(exclude_none=True)}
    del raw["baseline_activity"]["workflows"]["profile"]
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw), project_root=tmp_path)
    plan = compiled.effective_config.workflow_plan
    assert plan is not None
    assert plan.profile == "builtin:office_background"
    assert plan.assignments["example/office:office_draft"].template == "example/operations:prepare"
    assert plan.definitions["example/operations:prepare"].start == "edit"
    assert plan.assignments["example/office:office_draft"].authors.personas == ["accountant"]


def test_named_and_project_workflow_layers_compose_with_scenario(tmp_path: Path) -> None:
    project = tmp_path / "project"
    catalog = "activity/workflow_catalog.yaml"
    _write(
        project / ".eforge" / "config" / catalog,
        {
            "workflow_catalog": {
                "assignment_overrides": {"builtin:office_documents": {"subject": "Project report"}}
            }
        },
    )
    _write(
        tmp_path / "named" / catalog,
        {
            "workflow_catalog": {
                "assignment_overrides": {"builtin:office_documents": {"subject": "Named report"}}
            }
        },
    )
    context = _write(
        tmp_path / "context.yaml",
        {
            "context_version": "1.0",
            "project_root": "project",
            "overlays": [{"name": "office", "path": "named"}],
        },
    )
    compiled = compile_scenario(_FIXTURE, context=context)
    plan = compiled.effective_config.workflow_plan
    assert plan is not None
    assert plan.assignments["builtin:office_documents"].subject == "Named report"
    assert plan.assignments["builtin:office_documents"].authors.users == ["bob"]
    assert len(plan.definitions) == 1


def test_validator_checks_only_declared_story_milestones(tmp_path: Path) -> None:
    document = _payload()
    document["time_window"]["end"] = "2024-01-15T11:12:00Z"
    document["time_window"].pop("duration")
    required = document["baseline_activity"]["workflows"]["assignments"]["shift_handover"][
        "required"
    ]
    required["milestones"] = {}
    path = _write(tmp_path / "scenario.yaml", document)
    compiled = compile_scenario(path)
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert not any(".required.milestones" in issue.field_path for issue in issues)
    required["milestones"] = {"edit": "2024-01-15T11:03:00Z"}
    compiled = compile_scenario(_write(path, document))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert any(
        issue.severity == "error" and issue.field_path.endswith(".required.milestones.edit")
        for issue in issues
    )


def test_evaluator_distinguishes_missing_start_and_cutoff() -> None:
    compiled = compile_scenario(_FIXTURE)
    plan = compiled.effective_config.workflow_plan
    assert plan is not None
    missing = evaluate_workflow_completion(compiled.scenario, plan, WorkflowLifecycle())
    assert missing["requirements"][0]["missed_start"]
    row = WorkflowOccurrence(
        occurrence_id="shift_handover",
        assignment="shift_handover",
        username="alice",
        hostname="WS-ALICE",
        recipient="bob@example.test",
        filename="shift.csv",
        work_date="2024-01-15",
        started_at=datetime(2024, 1, 15, 10, 54, tzinfo=UTC),
        ready_at=datetime(2024, 1, 15, 13, tzinfo=UTC),
        step="send",
        reason="actor_unavailable",
        milestones={"edit": datetime(2024, 1, 15, 11, 13, tzinfo=UTC)},
    )
    report = evaluate_workflow_completion(
        compiled.scenario,
        plan,
        WorkflowLifecycle(required={"shift_handover": row}),
    )
    assert report["failed_requirements"] == 0
    assert report["requirements"][0]["outcome"] == "at_cutoff"


def _generate(compiled: CompiledScenario, output: Path) -> WorkflowLifecycle:
    GenerationEngine(
        compiled.scenario,
        compiled_scenario=compiled,
        output_dir=output / "data",
        ground_truth_dir=output,
        artifact_dir=output / "artifacts",
    ).generate()
    paper = json.loads((output / "GROUND_TRUTH.json").read_text())
    return WorkflowLifecycle.model_validate(paper["workflow_lifecycle"])


def _evaluate(compiled: CompiledScenario, output: Path) -> QualityReport:
    return EvaluationEngine(
        output / "data", compiled.scenario, effective_config=compiled.effective_config
    ).run()


def _quick_handover() -> dict[str, Any]:
    document = _payload()
    workflows = document["baseline_activity"]["workflows"]
    workflows["profile"] = "none"
    workflows.pop("assignment_overrides")
    workflows.pop("interruptions")
    workflows["definitions"] = {
        "quick": {
            "start": "edit",
            "steps": {
                "edit": {"type": "edit_document", "effort_seconds": [1, 1], "on_saved": "send"},
                "send": {"type": "send_document", "think_seconds": 1},
            },
        }
    }
    handover = workflows["assignments"]["shift_handover"]
    handover["template"] = "quick"
    handover["required"] = {
        "start_at": "2024-01-15T11:59:20Z",
        "start_by": "2024-01-15T11:59:30Z",
        "milestones": {"send": "2024-01-15T11:59:59Z"},
    }
    return document


def test_short_internal_delivery_can_finish_before_hour_and_lunch(tmp_path: Path) -> None:
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", _quick_handover()))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert not any(".required" in issue.field_path for issue in issues)
    lifecycle = _generate(compiled, tmp_path / "bundle")
    row = lifecycle.required["shift_handover"]
    assert row.status == "completed"
    assert row.milestones["send"] < datetime(2024, 1, 15, 12, tzinfo=UTC)


def test_calendar_deadline_warning_and_required_start_availability(tmp_path: Path) -> None:
    document = _quick_handover()
    required = document["baseline_activity"]["workflows"]["assignments"]["shift_handover"][
        "required"
    ]
    required["milestones"]["send"] = "2024-01-15T11:59:24Z"
    path = tmp_path / "scenario.yaml"
    compiled = compile_scenario(_write(path, document))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert any(
        issue.severity == "warning" and ".milestones.send" in issue.field_path for issue in issues
    )
    required["start_at"] = "2024-01-15T12:01:00Z"
    required["start_by"] = "2024-01-15T12:02:00Z"
    required["milestones"] = {}
    compiled = compile_scenario(_write(path, document))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert any(
        issue.severity == "error" and ".required.start_by" in issue.field_path for issue in issues
    )

    document["time_window"]["start"] = "2024-01-15T09:15:00Z"
    document["time_window"]["duration"] = "2h"
    required["start_at"] = "2024-01-15T10:30:00Z"
    required["start_by"] = "2024-01-15T10:31:00Z"
    compiled = compile_scenario(_write(path, document))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert any(
        issue.severity == "warning" and "earlier Windows logon" in issue.message for issue in issues
    )


@pytest.mark.parametrize("failure", ["editor_closed", "file_replaced"])
def test_failed_edit_or_replaced_revision_sends_no_mail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    if failure == "editor_closed":
        advance = workflow_runtime._advance_step

        def close_editor(
            engine: GenerationEngine,
            generator: ActivityGenerator,
            plan: WorkflowPlan,
            participant: WorkflowParticipant,
            occurrence: WorkflowOccurrence,
            at: datetime,
            until: datetime,
            background_work: tuple[tuple[datetime, datetime], ...],
        ) -> tuple[WorkflowOccurrence, datetime]:
            if (
                occurrence.assignment == "shift_handover"
                and occurrence.pid > 0
                and at >= datetime(2024, 1, 15, 11, 10, tzinfo=UTC)
            ):
                generator.generate_process_termination(
                    participant.user,
                    participant.system,
                    at - timedelta(microseconds=1),
                    occurrence.pid,
                    participant.editor,
                    occurrence.logon_id,
                )
            return advance(
                engine, generator, plan, participant, occurrence, at, until, background_work
            )

        monkeypatch.setattr(workflow_runtime, "_advance_step", close_editor)
    else:
        save = workflow_runtime.save_workflow_document

        def replace_file(
            generator: ActivityGenerator,
            participant: WorkflowParticipant,
            occurrence: WorkflowOccurrence,
            timestamp: datetime,
        ) -> dict[str, str] | None:
            receipt = save(generator, participant, occurrence, timestamp)
            if receipt is not None and occurrence.assignment == "shift_handover":
                newer = occurrence.model_copy(update={"payload": "item,status\nlookup,done\n"})
                replacement = save(
                    generator, participant, newer, timestamp + timedelta(microseconds=1)
                )
                assert (
                    replacement and replacement["artifact_version"] != receipt["artifact_version"]
                )
            return receipt

        monkeypatch.setattr(workflow_runtime, "save_workflow_document", replace_file)

    compiled = compile_scenario(_FIXTURE)
    output = tmp_path / "bundle"
    lifecycle = _generate(compiled, output)
    row = lifecycle.required["shift_handover"]
    assert row.status == "abandoned"
    assert not row.message_id and "send" not in row.milestones
    if failure == "editor_closed":
        assert row.reason == "editor_session_ended" and "edit" not in row.milestones
    else:
        assert row.reason == "attachment_or_delivery_unavailable" and "edit" in row.milestones
    manifest = json.loads((output / "ARTIFACTS_MANIFEST.json").read_text())
    assert len(manifest["email"]["messages"]) == 1


def test_shared_workflow_source_checks_respect_disabled_endpoint_coverage(tmp_path: Path) -> None:
    raw = _payload()
    raw["output"]["logs"] = [{"format": "zeek"}]
    raw["environment"]["email"]["artifacts"]["mode"] = "none"
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    output = tmp_path / "bundle"
    lifecycle = _generate(compiled, output)
    assert lifecycle.required["shift_handover"].status == "completed"
    report = _evaluate(compiled, output)
    agreement = report.supplementary["ground_truth_agreement"]
    action = next(row for row in agreement["actions"] if row["intent_id"] == BASELINE_EVIDENCE_ID)
    assert action["correct"] and action["incorrect"] == 0
    assert report.supplementary["workflow_completion"]["failed_requirements"] == 0
    assert not list((output / "data").rglob("ecar.json"))


def test_windows_workflow_saves_and_attaches_one_exact_revision(tmp_path: Path) -> None:
    compiled = compile_scenario(_FIXTURE)
    output = tmp_path / "bundle"
    lifecycle = _generate(compiled, output)
    assert {name: total["completed"] for name, total in lifecycle.counts.items()} == {
        "builtin:office_documents": 1,
        "shift_handover": 1,
    }
    for row in lifecycle.samples.values():
        records = [
            json.loads(line)
            for path in (output / "data").rglob("ecar.json")
            for line in path.read_text().splitlines()
            if row.filename in line
        ]
        local = [r for r in records if r["properties"]["file_path"] == row.file_path]
        assert [r["action"] for r in local] == ["CREATE", "READ"]
        assert local[0]["objectID"] == local[1]["objectID"]
        assert local[0]["properties"]["image_path"].endswith("EXCEL.EXE")
        assert local[1]["properties"]["image_path"].endswith("OUTLOOK.EXE")
        messages = [
            BytesParser(policy=policy.default).parsebytes(path.read_bytes())
            for path in (output / "artifacts").rglob("*.eml")
        ]
        message = next(m for m in messages if m["Message-ID"] == row.message_id)
        attachment = next(message.iter_attachments()).get_payload(decode=True)
        assert isinstance(attachment, bytes)
        assert hashlib.sha256(attachment).hexdigest() == row.attachment_sha256
    handover = lifecycle.required["shift_handover"]
    artifact_records = list(
        get_parser("email_artifacts").parse_file(output / "ARTIFACTS_MANIFEST.json")
    )
    assert len(artifact_records) == 2
    assert {
        record.fields["message_id"]: record.fields["attachment_digests"][0]["sha256"]
        for record in artifact_records
    } == {row.message_id: row.attachment_sha256 for row in lifecycle.samples.values()}
    assert all(
        check_email_artifact_attachments(output, record) == "matched" for record in artifact_records
    )
    assert handover.pauses == 1
    assert handover.milestones["edit"] > datetime(2024, 1, 15, 11, 10, tzinfo=UTC)

    report = _evaluate(compiled, output)
    agreement = report.supplementary["ground_truth_agreement"]
    assert report.acceptance_passed and agreement["correct"] > 0
    assert agreement["incorrect"] == 0
    ecar = next(
        path
        for path in (output / "data").rglob("ecar.json")
        if path.parent.name.startswith("WS-ALICE")
    )
    lines = ecar.read_text().splitlines()
    retained = [
        line
        for line in lines
        if not (
            handover.filename in line
            and json.loads(line).get("action") == "READ"
            and "OUTLOOK.EXE" in line
        )
    ]
    assert len(retained) == len(lines) - 1
    ecar.write_text("\n".join(retained) + "\n")
    changed = _evaluate(compiled, output)
    assert changed.supplementary["workflow_completion"]["failed_requirements"] == 0
    findings = changed.supplementary["ground_truth_agreement"]["findings"]
    assert any(
        item.get("source_format") == "ecar" or item.get("format") == "ecar" for item in findings
    )
