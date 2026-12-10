"""Windows workflow composition, eligibility, and evidence through real entry points."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from evidenceforge.composition import compile_scenario
from evidenceforge.composition.models import PackReference
from evidenceforge.composition.packs import PackRepository
from evidenceforge.composition.workflows import compile_workflows
from evidenceforge.config.provider import effective_config_scope
from evidenceforge.evaluation.email_artifact_agreement import check_email_artifact_attachments
from evidenceforge.evaluation.parsers import get_parser
from evidenceforge.evaluation.workflows import evaluate_workflow_completion
from evidenceforge.generation.engine.core import GenerationEngine
from evidenceforge.models.exceptions import PackError
from evidenceforge.models.workflows import (
    WorkflowConfig,
    WorkflowLifecycle,
    WorkflowOccurrence,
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


def test_windows_workflow_saves_and_attaches_one_exact_revision(tmp_path: Path) -> None:
    compiled = compile_scenario(_FIXTURE)
    output = tmp_path / "bundle"
    GenerationEngine(
        compiled.scenario,
        compiled_scenario=compiled,
        output_dir=output / "data",
        ground_truth_dir=output,
        artifact_dir=output / "artifacts",
    ).generate()
    paper = json.loads((output / "GROUND_TRUTH.json").read_text())
    lifecycle = WorkflowLifecycle.model_validate(paper["workflow_lifecycle"])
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
