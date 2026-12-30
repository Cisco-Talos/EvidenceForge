"""Windows workflow composition, eligibility, and evidence through real entry points."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from evidenceforge.composition import compile_scenario
from evidenceforge.composition.artifacts import minimal_compiled_scenario, write_resolved_scenario
from evidenceforge.composition.compiler import with_runtime_scenario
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
from evidenceforge.generation.workflow_bindings import WorkflowActor, WorkflowParticipant
from evidenceforge.models.exceptions import PackError
from evidenceforge.models.workflows import (
    DEFAULT_WORKFLOW_PROFILE,
    WorkflowConfig,
    WorkflowLifecycle,
    WorkflowOccurrence,
    WorkflowPlan,
    WorkflowTemplate,
)
from evidenceforge.validation import ScenarioValidator

_FIXTURE = Path(__file__).parents[1] / "fixtures" / "scenarios" / "windows-workflow.yaml"
_HANDOFF = _FIXTURE.with_name("document-handoff-workflow.yaml")
_INERT_STORY = _FIXTURE.with_name("inert-attachment-story.yaml")
_SHARED_FOLDER = _FIXTURE.with_name("shared-folder-workflow.yaml")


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


def test_workstation_defaults_compose_partial_pack_and_scenario_overrides() -> None:
    industry = WorkflowConfig.model_validate(
        {"assignment_overrides": {"builtin:routine_replies": {"participation": 0.1}}}
    )
    organization = WorkflowConfig.model_validate(
        {
            "assignment_overrides": {
                "builtin:office_documents": {"enabled": False},
                "builtin:routine_replies": {"cadence": {"spread_minutes": 40}},
            }
        }
    )
    scenario = WorkflowConfig.model_validate(
        {
            "assignment_overrides": {
                "builtin:shared_reports": {"enabled": False},
                "builtin:routine_replies": {"cadence": {"weekdays": [0, 2, 4]}},
                "builtin:local_build": {"workspace": {"source": {"windows": "Team.cs"}}},
            },
        }
    )
    plan = compile_workflows(
        industries=[("example/industry", "industry", industry)],
        layers=[("example/organization", "organization", organization), ("", "scenario", scenario)],
    )
    assert plan is not None
    assert plan.profile == DEFAULT_WORKFLOW_PROFILE
    assert set(plan.assignments) == {
        "builtin:routine_replies",
        "builtin:local_build",
        "builtin:analysis_script",
    }
    replies = plan.assignments["builtin:routine_replies"]
    assert replies.participation == 0.1
    assert replies.cadence is not None
    assert (
        replies.cadence.local_time,
        replies.cadence.spread_minutes,
        replies.cadence.weekdays,
    ) == (
        "shift",
        40,
        [0, 2, 4],
    )
    workspace = plan.assignments["builtin:local_build"].workspace
    assert workspace is not None
    assert workspace.name == "inventory-service"
    assert workspace.source_for("linux") == "inventory.c"
    assert workspace.source_for("windows") == "Team.cs"

    opt_out = compile_workflows(
        industries=[("example/industry", "industry", industry)],
        layers=[("", "scenario", scenario.model_copy(update={"profile": "none"}))],
    )
    assert opt_out is not None and not opt_out.assignments


def test_existing_authored_scenario_gets_defaults_and_preexisting_snapshot_keeps_its_plan(
    tmp_path: Path,
) -> None:
    raw = _payload()
    raw["baseline_activity"].pop("workflows")
    compiled = compile_scenario(_write(tmp_path / "existing.yaml", raw))
    for plan in (
        compiled.effective_config.workflow_plan,
        minimal_compiled_scenario(compiled.scenario).effective_config.workflow_plan,
    ):
        assert plan is not None
        assert plan.profile == DEFAULT_WORKFLOW_PROFILE
        assert set(plan.assignments) == {
            "builtin:routine_replies",
            "builtin:office_documents",
            "builtin:shared_reports",
            "builtin:local_build",
            "builtin:analysis_script",
        }

    prior_effective = compiled.effective_config.model_copy(update={"workflow_plan": None})
    prior = with_runtime_scenario(
        compiled.model_copy(update={"effective_config": prior_effective}), compiled.scenario
    )
    resolved = write_resolved_scenario(prior, tmp_path / "previous-bundle")
    assert compile_scenario(resolved).effective_config.workflow_plan is None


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


def test_default_shared_handoff_picks_up_the_tagged_report(tmp_path: Path) -> None:
    raw = yaml.safe_load(_SHARED_FOLDER.read_text(encoding="utf-8"))
    seeds = raw["environment"]["storage"]["servers"][0]["shares"][0]["seed_files"]
    seeds[0]["tags"] = ["background_handoff"]
    raw["baseline_activity"]["workflows"] = {
        "assignment_overrides": {
            "builtin:shared_reports": {
                "participation": 1,
                "cadence": {"local_time": "16:35", "spread_minutes": 0, "weekdays": [0]},
                "response_delay_seconds": [3600, 3600],
            }
        },
    }
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    output = tmp_path / "bundle"
    row = _generate(compiled, output).samples["builtin:shared_reports"]
    assert row.status == "completed"
    assert row.username == "bob"
    assert row.shared_publication is not None and row.shared_pickup is not None
    assert row.shared_publication.path.endswith("daily_report.csv")
    assert row.shared_publication.file_id == row.shared_pickup.file_id


def test_default_workspaces_bind_role_and_platform_tools(tmp_path: Path) -> None:
    raw = yaml.safe_load(_FIXTURE.with_name("workspace-workflow.yaml").read_text())
    raw["baseline_activity"].pop("workflows")
    raw["generation_seed"] = 148
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    lifecycle = _generate(compiled, tmp_path / "bundle")
    assert set(lifecycle.samples) == {"builtin:local_build", "builtin:analysis_script"}
    build = lifecycle.samples["builtin:local_build"]
    script = lifecycle.samples["builtin:analysis_script"]
    assert build.status == script.status == "completed"
    assert build.username == "devon" and build.file_path.endswith("/inventory-service/inventory.c")
    assert script.username == "riley" and script.file_path.endswith("/reporting-tools/summary.py")


@pytest.mark.slow
@pytest.mark.parametrize("intervening_update", [False, True])
def test_shared_folder_workflow_revision_policies(tmp_path: Path, intervening_update: bool) -> None:
    data = yaml.safe_load(_SHARED_FOLDER.read_text(encoding="utf-8"))
    workflows = data["baseline_activity"]["workflows"]
    routine = workflows["assignments"].pop("routine_report")
    routine.pop("template")
    routine["participation"] = 1
    workflows["profile"] = "builtin:shared_folder_background"
    workflows["assignment_overrides"] = {"builtin:shared_reports": routine}
    if intervening_update:
        data["storyline"].append(
            {
                "id": "refresh-shared-reports",
                "actor": "alice",
                "system": "WS-ALICE",
                "time": "+16h10m",
                "activity": "Alice adds late information to the reports.",
                "events": [
                    {
                        "type": "smb_activity",
                        "operation": "update",
                        "purpose": "interactive",
                        "target": {"share": "FS-01.reports", "file_ref": ref},
                    }
                    for ref in ("daily-report", "shift-handover")
                ],
            }
        )
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", data))
    output = tmp_path / "bundle"
    lifecycle = _generate(compiled, output)
    background = lifecycle.samples["builtin:shared_reports"]
    required = lifecycle.required["shift_handover"]
    assert background.shared_publication is not None and background.shared_pickup is not None
    assert background.shared_pickup.version == (
        background.shared_publication.version + int(intervening_update)
    )
    assert background.milestones["pickup"] > datetime(2024, 1, 16, 8, tzinfo=UTC)
    assert required.shared_publication is not None
    if intervening_update:
        assert required.status == "abandoned"
        assert required.reason == "published_revision_changed"
        assert required.shared_pickup is None
        assert "pickup" not in required.milestones
    else:
        assert required.shared_pickup == required.shared_publication
        assert required.milestones["pickup"] > datetime(2024, 1, 16, 8, tzinfo=UTC)
    records = [
        row
        for path in (output / "data").rglob("ecar.json")
        for line in path.read_text(encoding="utf-8").splitlines()
        if "shift_change.csv" in line and (row := json.loads(line))["hostname"] == "FS-01"
    ]
    assert [row["action"] for row in records] == (
        ["WRITE", "WRITE"] if intervening_update else ["WRITE", "READ"]
    )
    assert records[0]["principal"] == "alice"
    assert records[1]["principal"] == ("alice" if intervening_update else "bob")
    assert records[0]["objectID"] == records[1]["objectID"]
    assert int(records[1]["properties"]["content_version"]) == (
        int(records[0]["properties"]["content_version"]) + int(intervening_update)
    )
    report = _evaluate(compiled, output)
    assert report.supplementary["workflow_completion"]["failed_requirements"] == int(
        intervening_update
    )


@pytest.mark.parametrize("missing", ["reader_access", "server_file_evidence", "time_to_pick_up"])
def test_required_shared_folder_workflow_checks_eligibility(tmp_path: Path, missing: str) -> None:
    data = yaml.safe_load(_SHARED_FOLDER.read_text(encoding="utf-8"))
    if missing == "reader_access":
        data["environment"]["storage"]["servers"][0]["shares"][0]["access"]["read"] = ["alice"]
        fragment = "No eligible publisher and reader"
    elif missing == "server_file_evidence":
        data["output"]["logs"] = [{"format": "windows_event_security"}]
        fragment = "needs server eCAR file collection"
    else:
        required = data["baseline_activity"]["workflows"]["assignments"]["shift_handover"][
            "required"
        ]
        required["milestones"]["pickup"] = "2024-01-16T08:10:00Z"
        fragment = "cannot complete by its deadline"
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", data))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert any(
        issue.severity == "error"
        and "shift_handover" in issue.field_path
        and fragment in issue.message
        for issue in issues
    )


@pytest.mark.parametrize(
    ("publish_collection_end", "pickup_collection_start", "expected"),
    [
        ("17:00:00", "08:29:00", {}),
        ("16:30:00", "08:29:00", {"publication": "error"}),
        ("17:00:00", "09:10:00", {"pickup": "error"}),
        ("16:10:00", "09:10:00", {"publication": "error", "pickup": "error"}),
        ("16:32:00", "08:45:00", {"publication": "warning", "pickup": "warning"}),
    ],
)
def test_exact_shared_folder_pickup_checks_both_collection_windows(
    tmp_path: Path,
    publish_collection_end: str,
    pickup_collection_start: str,
    expected: dict[str, str],
) -> None:
    data = yaml.safe_load(_SHARED_FOLDER.read_text(encoding="utf-8"))
    data["environment"]["observation_overrides"] = [
        {
            "source_instance": "ecar:fs-01",
            "windows": [
                {"start": "2024-01-15T16:00:00Z", "end": f"2024-01-15T{publish_collection_end}Z"},
                {"start": f"2024-01-16T{pickup_collection_start}Z", "end": "2024-01-16T10:00:00Z"},
            ],
        }
    ]
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", data))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert {
        stage: issue.severity
        for issue in issues
        if issue.field_path.endswith("shift_handover.required.milestones.pickup")
        and "server ecar" in issue.message.casefold()
        for stage in ("publication", "pickup")
        if f"{stage} window" in issue.message
    } == expected


@pytest.mark.parametrize("gap_end", ["08:45:00", "08:46:00"])
def test_adjacent_collection_windows_cover_exact_pickup(tmp_path: Path, gap_end: str) -> None:
    data = yaml.safe_load(_SHARED_FOLDER.read_text(encoding="utf-8"))
    data["environment"]["observation_overrides"] = [
        {
            "source_instance": "ecar:fs-01",
            "windows": [
                {"start": "2024-01-15T16:00:00Z", "end": "2024-01-15T17:00:00Z"},
                {"start": "2024-01-16T08:20:00Z", "end": "2024-01-16T08:45:00Z"},
                {"start": f"2024-01-16T{gap_end}Z", "end": "2024-01-16T10:00:00Z"},
            ],
        }
    ]
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", data))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    coverage = [issue.severity for issue in issues if "covers the pickup window" in issue.message]
    assert coverage == (["warning"] if gap_end == "08:46:00" else [])


def test_shared_folder_template_can_run_with_another_stock_profile(tmp_path: Path) -> None:
    data = yaml.safe_load(_SHARED_FOLDER.read_text(encoding="utf-8"))
    data["baseline_activity"]["workflows"]["profile"] = "builtin:office_background"
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", data))
    plan = compiled.effective_config.workflow_plan
    assert plan is not None and plan.profile == "builtin:office_background"
    assert plan.assignments["routine_report"].template == "builtin:publish_and_pick_up_shared_file"
    assert "builtin:office_documents" in plan.assignments


def test_stock_shared_folder_profile_requires_an_eligible_file_binding(tmp_path: Path) -> None:
    data = yaml.safe_load(_SHARED_FOLDER.read_text(encoding="utf-8"))
    data["baseline_activity"]["workflows"] = {"profile": "builtin:shared_folder_background"}
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", data))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert not any(issue.severity == "error" for issue in issues)
    assert any(
        issue.severity == "info"
        and "builtin:shared_reports" in issue.field_path
        and "configured shared file" in issue.message
        for issue in issues
    )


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


def _two_required_reports() -> dict[str, Any]:
    document = _payload()
    workflows = document["baseline_activity"]["workflows"]
    workflows["profile"] = "none"
    workflows.pop("assignment_overrides")
    workflows.pop("interruptions")
    first = workflows["assignments"]["shift_handover"]
    first["required"]["start_by"] = "2024-01-15T10:54:30Z"
    first["required"]["milestones"]["edit"] = "2024-01-15T11:35:00Z"
    second = deepcopy(first)
    second["filename"] = "separate_report_{work_date}.csv"
    workflows["assignments"]["other_required_report"] = second
    return document


def test_required_reports_share_a_start_window_and_complete(tmp_path: Path) -> None:
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", _two_required_reports()))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert not any(".required" in issue.field_path for issue in issues)
    output = tmp_path / "bundle"
    lifecycle = _generate(compiled, output)
    first = lifecycle.required["other_required_report"]
    second = lifecycle.required["shift_handover"]
    assert first.started_at is not None and second.started_at is not None
    assert second.started_at == first.started_at + timedelta(microseconds=1)
    assert all(row.status == "completed" for row in (first, second))
    assert len({first.message_id, second.message_id}) == 2
    assert lifecycle.deferral_reasons[first.assignment]["waiting_for_required_work"] >= 1
    report = _evaluate(compiled, output)
    completion = report.supplementary["workflow_completion"]
    assert report.acceptance_passed and completion["failed_requirements"] == 0
    gate = next(c for c in report.acceptance_criteria if c.name == "workflow.required_occurrences")
    assert gate.decision == "passed" and gate.actual == gate.threshold == 100
    assert completion["deferral_reasons"] == lifecycle.deferral_reasons


@pytest.mark.parametrize("shared_actor", [True, False])
def test_exact_start_is_exclusive_per_actor(tmp_path: Path, shared_actor: bool) -> None:
    raw = _two_required_reports()
    assignments = raw["baseline_activity"]["workflows"]["assignments"]
    for assignment in assignments.values():
        assignment["required"]["start_by"] = assignment["required"]["start_at"]
    if not shared_actor:
        second = assignments["other_required_report"]
        second["authors"] = {"users": ["bob"]}
        second["recipients"] = {"users": ["alice"]}
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    findings = [issue for issue in issues if "across required workflows" in issue.message]
    if shared_actor:
        assert len(findings) == 1
        assert findings[0].severity == "error"
        assert findings[0].field_path.endswith(".required.start_by")
    else:
        assert findings == []


@pytest.mark.parametrize(
    ("effort", "severity"), [([10, 20], "warning"), ([20, 25], "error"), ([8, 12], None)]
)
def test_shared_deadline_uses_foreground_work_bounds(
    tmp_path: Path, effort: list[int], severity: str | None
) -> None:
    raw = _two_required_reports()
    workflows = raw["baseline_activity"]["workflows"]
    workflows["definitions"] = {
        "quick_edit": {
            "start": "edit",
            "steps": {"edit": {"type": "edit_document", "effort_seconds": effort}},
        }
    }
    for assignment in workflows["assignments"].values():
        assignment["template"] = "quick_edit"
        assignment["required"]["start_by"] = "2024-01-15T10:54:05Z"
        assignment["required"]["milestones"]["edit"] = "2024-01-15T10:54:30Z"
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    findings = [issue for issue in issues if "across required workflows" in issue.message]
    if severity is None:
        assert findings == []
    else:
        assert len(findings) == 1
        assert findings[0].severity == severity
        assert findings[0].field_path.endswith(".required.milestones.edit")


def test_later_stock_success_keeps_an_earlier_abandonment_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = _payload()
    workflows = raw["baseline_activity"]["workflows"]
    workflows["assignments"] = {}
    workflows["interruptions"] = []
    assignment = "builtin:office_documents"
    workflows["assignment_overrides"][assignment]["authors"] = {"users": ["alice", "bob"]}
    save = workflow_runtime.save_workflow_document

    def fail_alice_save(
        generator: ActivityGenerator,
        participant: WorkflowParticipant,
        occurrence: WorkflowOccurrence,
        timestamp: datetime,
    ) -> dict[str, str] | None:
        if occurrence.username == "alice":
            return None
        return save(generator, participant, occurrence, timestamp)

    monkeypatch.setattr(workflow_runtime, "save_workflow_document", fail_alice_save)
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    output = tmp_path / "bundle"
    lifecycle = _generate(compiled, output)
    assert lifecycle.samples[assignment].status == "completed"
    assert lifecycle.counts[assignment]["abandoned"] == 1
    assert lifecycle.abandonment_reasons == {assignment: {"save_unavailable": 1}}
    report = _evaluate(compiled, output)
    assert report.acceptance_passed
    assert report.supplementary["workflow_completion"]["abandonment_reasons"] == (
        lifecycle.abandonment_reasons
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
            *,
            mail_peer: WorkflowActor | None = None,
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
                engine,
                generator,
                plan,
                participant,
                occurrence,
                at,
                until,
                background_work,
                mail_peer=mail_peer,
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


@pytest.mark.parametrize("export_eml", [False, True])
def test_default_mail_workflows_emit_smtp_with_optional_eml(
    tmp_path: Path, export_eml: bool
) -> None:
    raw = _payload()
    raw["storyline"] = [
        {
            "id": "bob-workstation-login",
            "time": "2024-01-15T10:30:00Z",
            "actor": "bob",
            "system": "WS-BOB",
            "activity": "Start Bob's workstation session before the mail workflows",
            "events": [{"type": "logon", "logon_type": 2}],
        }
    ]
    email = raw["environment"]["email"]
    email["background_messages_per_user_per_day"] = 4
    email.pop("artifacts")
    if export_eml:
        email["artifacts"] = {"mode": "all"}
    workflows = raw["baseline_activity"]["workflows"] = {
        "assignment_overrides": {
            "builtin:routine_replies": {
                "authors": {"users": ["alice"]},
                "participation": 1,
                "cadence": {"local_time": "10:54", "spread_minutes": 0},
                "response_delay_seconds": [0, 0],
            },
            "builtin:office_documents": {
                "authors": {"users": ["bob"]},
                "participation": 1,
                "cadence": {"local_time": "11:25", "spread_minutes": 0},
            },
        },
    }
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    output = tmp_path / "bundle"
    lifecycle = _generate(compiled, output)
    reply = lifecycle.samples["builtin:routine_replies"]
    document = lifecycle.samples["builtin:office_documents"]
    assert reply.status == document.status == "completed"
    assert len(reply.mail_thread) == 2
    assert document.filename == "finance_review_2024-01-15.csv"
    assert document.attachment_sha256
    smtp = [
        json.loads(line)
        for path in (output / "data").rglob("smtp.json")
        for line in path.read_text().splitlines()
    ]
    tls_submissions = [row for row in smtp if row["tls"] and row["id.resp_h"] == "10.18.0.15"]
    assert len(tls_submissions) >= 3
    assert all(not row.get("subject") for row in tls_submissions)
    manifest = json.loads((output / "ARTIFACTS_MANIFEST.json").read_text())
    subjects = {row["message_id"]: row["subject"] for row in manifest["email"]["messages"]}
    assert subjects[document.message_id] == "Finance review queue"
    opening = subjects[reply.mail_thread[0]]
    assert opening in {"Handover notes", "Time for the review", "Open items for today"}
    assert subjects[reply.mail_thread[1]] == f"Re: {opening}"
    exported = [
        BytesParser(policy=policy.default).parsebytes(path.read_bytes())
        for path in (output / "artifacts").rglob("*.eml")
    ]
    if export_eml:
        message = next(item for item in exported if item["Message-ID"] == document.message_id)
        attachment = next(message.iter_attachments())
        assert attachment.get_content_type() == "text/csv"
        assert attachment.get_filename() == document.filename
    else:
        assert not any(path.is_file() for path in (output / "artifacts").rglob("*"))

    email["background_messages_per_user_per_day"] = 0
    workflows["assignment_overrides"]["builtin:shared_reports"] = {"enabled": False}
    quiet = compile_scenario(_write(tmp_path / "quiet.yaml", raw))
    quiet_output = tmp_path / "quiet"
    GenerationEngine(
        quiet.scenario,
        compiled_scenario=quiet,
        output_dir=quiet_output / "data",
        ground_truth_dir=quiet_output,
        artifact_dir=quiet_output / "artifacts",
    ).generate()
    quiet_truth = json.loads((quiet_output / "GROUND_TRUTH.json").read_text())
    assert quiet_truth.get("workflow_lifecycle") is None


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


def test_receive_requires_successful_email_delivery() -> None:
    with pytest.raises(ValidationError, match="needs a preceding delivery"):
        WorkflowTemplate.model_validate(
            {"start": "receive", "steps": {"receive": {"type": "receive_document"}}}
        )


@pytest.mark.parametrize(
    ("deadline", "delay", "severity"),
    [
        ("2026-11-02T23:00:00Z", [0, 0], "error"),
        ("2026-11-03T07:12:00Z", None, "warning"),
        ("2026-11-03T07:12:00Z", [0, 0], None),
    ],
)
def test_handoff_deadline_uses_recipient_calendar_and_delay_override(
    tmp_path: Path, deadline: str, delay: list[int] | None, severity: str | None
) -> None:
    raw = yaml.safe_load(_HANDOFF.read_text())
    assignment = raw["baseline_activity"]["workflows"]["assignments"]["coverage_review"]
    assignment["required"]["milestones"] = {"receive": deadline}
    if delay is not None:
        assignment["response_delay_seconds"] = delay
    compiled = compile_scenario(_write(tmp_path / "validation.yaml", raw))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert [row.severity for row in issues if row.field_path.endswith(".milestones.receive")] == (
        [severity] if severity is not None else []
    )


@pytest.mark.slow
@pytest.mark.parametrize("mac_user", [None, "alice", "bob"])
def test_document_handoff_after_hours(tmp_path: Path, mac_user: str | None) -> None:
    raw = yaml.safe_load(_HANDOFF.read_text())
    required = raw["baseline_activity"]["workflows"]["assignments"].pop("coverage_review")
    if mac_user is not None:
        host = f"WS-{mac_user.upper()}"
        system = next(row for row in raw["environment"]["systems"] if row["hostname"] == host)
        system.update(os="macOS 27", os_build="modeled-macos27-arm64", architecture="arm64")
        deployment = next(
            row for row in raw["environment"]["deployment_overrides"] if row["system"] == host
        )
        deployment.pop("applications")
        deployment["user_applications"][0]["applications"].append("macos-terminal")
        raw["output"]["logs"].append({"format": "macos_endpoint_security"})
        if mac_user == "bob":
            editor = "/Applications/Microsoft Excel.app/Contents/MacOS/Microsoft Excel"
            raw["storyline"].append(
                {
                    "id": "morning-review-editor",
                    "time": "2026-11-03T08:52:00Z",
                    "actor": "bob",
                    "system": host,
                    "activity": "Open the spreadsheet editor before reviewing the roster",
                    "events": [
                        {"type": "process", "process_name": editor, "command_line": f'"{editor}"'}
                    ],
                }
            )

    # The organization owns the audience. The named overlay supplies a portable graph.
    repository = PackRepository(tmp_path)
    organization = repository.create_skeleton(
        "organization", "office", "1.0.0", publisher="example", publisher_display_name="Example"
    )
    reference = PackReference(source="project", publisher="example", name="office", version="1.0.0")
    assignment_key = "example/office:coverage_review"
    raw["composition"] = {"organization": reference.model_dump(exclude_none=True)}
    raw["baseline_activity"]["workflows"]["assignment_overrides"] = {
        assignment_key: {"required": required.pop("required")}
    }
    _write(
        organization / "catalogs" / "workflow_catalog.yaml",
        {
            "workflow_catalog": {
                "assignments": {
                    "coverage_review": required
                    | {
                        "template": "office_review",
                        "cadence": {"local_time": "16:10"},
                    }
                }
            }
        },
    )
    pack = repository.resolve(reference, expected_type="organization")
    repository.update_lock(pack, repository.proposed_lock(pack))
    _write(
        tmp_path / "review" / "activity" / "workflow_catalog.yaml",
        {
            "workflow_catalog": {
                "definitions": {
                    "example/office:office_review": {
                        "start": "draft",
                        "steps": {
                            "draft": {
                                "type": "edit_document",
                                "effort_seconds": [90, 420],
                                "on_saved": "send",
                            },
                            "send": {
                                "type": "send_document",
                                "think_seconds": 15,
                                "on_delivered": "receive",
                            },
                            "receive": {"type": "receive_document", "on_received": "review"},
                            "review": {
                                "type": "edit_document",
                                "effort_seconds": [120, 600],
                                "on_saved": "reply",
                            },
                            "reply": {"type": "send_document", "think_seconds": 20},
                        },
                    }
                }
            }
        },
    )
    context = _write(
        tmp_path / "context.yaml",
        {
            "context_version": "1.0",
            "project_root": ".",
            "overlays": [{"name": "review", "path": "review"}],
        },
    )
    compiled = compile_scenario(_write(tmp_path / "handoff.yaml", raw), context=context)
    output = tmp_path / "bundle"
    lifecycle = _generate(compiled, output)
    row = lifecycle.required[assignment_key]
    assert row.status == "completed", row.model_dump()
    sent, received, reviewed, replied = (
        row.milestones[step] for step in ("send", "receive", "review", "reply")
    )
    assert sent < datetime(2026, 11, 2, 17, tzinfo=UTC)
    assert datetime(2026, 11, 3, 7, 5, tzinfo=UTC) <= received < reviewed < replied
    assert row.delivery_at == sent and row.mailbox_uid
    assert lifecycle.deferral_reasons[assignment_key]["waiting_for_recipient"] == 1

    messages = {
        message["Message-ID"]: message
        for path in (output / "artifacts").rglob("*.eml")
        if (message := BytesParser(policy=policy.default).parsebytes(path.read_bytes()))
    }
    assert len(messages) == 2
    original, reply = messages[row.original_message_id], messages[row.message_id]
    assert (
        original["To"].addresses[0].addr_spec
        == reply["From"].addresses[0].addr_spec
        == "bob@example.test"
    )
    assert (
        original["From"].addresses[0].addr_spec
        == reply["To"].addresses[0].addr_spec
        == "alice@example.test"
    )
    assert reply["In-Reply-To"] == row.original_message_id
    assert reply["References"] == row.original_message_id
    initial_bytes = next(original.iter_attachments()).get_payload(decode=True)
    returned_bytes = next(reply.iter_attachments()).get_payload(decode=True)
    assert isinstance(initial_bytes, bytes) and isinstance(returned_bytes, bytes)
    assert hashlib.sha256(initial_bytes).hexdigest() == row.original_attachment_sha256
    assert hashlib.sha256(returned_bytes).hexdigest() == row.attachment_sha256
    assert b"reviewed_by" in returned_bytes and initial_bytes != returned_bytes

    local = [
        record
        for path in (output / "data").rglob("ecar.json")
        for line in path.read_text().splitlines()
        if row.filename in line
        and (record := json.loads(line))["properties"].get("file_path") == row.file_path
    ]
    assert [record["action"] for record in local] == ["CREATE", "READ", "WRITE", "READ"]
    downloaded, opened, saved, attached = local
    assert downloaded["objectID"] == opened["objectID"]
    assert saved["objectID"] == attached["objectID"] != opened["objectID"]
    assert "outlook" in downloaded["properties"]["image_path"].lower()
    assert "excel" in opened["properties"]["image_path"].lower()
    assert "excel" in saved["properties"]["image_path"].lower()
    assert "outlook" in attached["properties"]["image_path"].lower()
    assert (row.file_path.startswith("/Users/bob/")) == (mac_user == "bob")
    report = _evaluate(compiled, output)
    assert report.supplementary["workflow_completion"]["failed_requirements"] == 0
    assert report.supplementary["ground_truth_agreement"]["incorrect"] == 0
    assert report.acceptance_passed

    artifact = next(
        record
        for record in get_parser("email_artifacts").parse_file(output / "ARTIFACTS_MANIFEST.json")
        if record.fields["message_id"] == row.message_id
    )
    assert check_email_artifact_attachments(output, artifact) == "matched"
    mime = output / row.eml_path
    mime.write_bytes(
        mime.read_bytes().replace(
            f"In-Reply-To: {row.original_message_id}".encode(),
            b"In-Reply-To: <unrelated@example.test>",
        )
    )
    assert check_email_artifact_attachments(output, artifact) == "mismatch"


@pytest.mark.parametrize(
    ("change", "field"),
    [
        ("assignment", "after_workflow.assignment"),
        ("milestone", "after_workflow.milestone"),
        ("mailbox", "events.0.to"),
        ("delay", "after_workflow.delay"),
    ],
)
def test_workflow_follow_on_rejects_invalid_dependencies(
    tmp_path: Path, change: str, field: str
) -> None:
    document = yaml.safe_load(_INERT_STORY.read_text())
    entry = document["storyline"][-1]
    anchor = entry["after_workflow"]
    if change == "assignment":
        anchor["assignment"] = "unknown"
    elif change == "milestone":
        anchor["milestone"] = "receive"
    elif change == "mailbox":
        entry["events"][0]["to"] = ["outside@example.test"]
    else:
        anchor["delay"] = "24h"
    compiled = compile_scenario(_write(tmp_path / "invalid.yaml", document))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert any(
        issue.field_path == f"workflow_follow_ons.0.{field}" and issue.severity == "error"
        for issue in issues
    )


@pytest.mark.slow
def test_unavailable_exact_attachment_blocks_follow_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compiled = compile_scenario(_INERT_STORY)
    output = tmp_path / "bundle"
    open_attachment = workflow_runtime.open_workflow_attachment

    def replaced_version(
        generator: ActivityGenerator,
        participant: WorkflowParticipant,
        occurrence: WorkflowOccurrence,
        at: datetime,
    ) -> bool:
        return open_attachment(
            generator,
            participant,
            occurrence.model_copy(update={"artifact_version": "unavailable-version"}),
            at,
        )

    monkeypatch.setattr(workflow_runtime, "open_workflow_attachment", replaced_version)
    lifecycle = _generate(compiled, output)
    row = lifecycle.required["attachment_exercise"]
    assert {"send", "receive"} <= row.milestones.keys()
    assert "open" not in row.milestones
    assert row.reason == "attachment_unavailable"
    assert lifecycle.follow_ons == {}
    artifacts = list(get_parser("email_artifacts").parse_file(output / "ARTIFACTS_MANIFEST.json"))
    assert [item.fields["message_id"] for item in artifacts] == [row.original_message_id]
    report = _evaluate(compiled, output)
    result = report.supplementary["workflow_completion"]
    assert result["failed_requirements"] == result["failed_follow_ons"] == 1
    assert result["follow_ons"][0]["outcome"] == "blocked_by_missing_milestone"
    assert not report.acceptance_passed
    gates = [c for c in report.acceptance_criteria if c.pillar == "workflow"]
    assert {c.name for c in gates} == {
        "workflow.required_occurrences",
        "workflow.required_follow_ons",
    }
    for gate in gates:
        assert gate.decision == "failed" and gate.level == "hard"
        assert any(flag.startswith(f"[REQUIRED] {gate.name}:") for flag in report.flags)


@pytest.mark.parametrize("opened", [False, True])
def test_conditional_workflow_follow_on_requires_report_only_after_an_open(
    tmp_path: Path, opened: bool
) -> None:
    document = yaml.safe_load(_INERT_STORY.read_text())
    document["story_workflows"]["attachment_exercise"]["required"]["milestones"] = {}
    document["storyline"][-1]["after_workflow"]["on_missing"] = "skip"
    if not opened:
        document["time_window"]["duration"] = "15h"
        document["storyline"] = [
            item for item in document["storyline"] if item["id"] != "morning-review-login"
        ]
    compiled = compile_scenario(_write(tmp_path / "conditional.yaml", document))
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert not any(issue.severity == "error" for issue in issues)

    plan = compiled.effective_config.workflow_plan
    assert plan is not None
    opening = datetime(2026, 11, 3, 8, 55, tzinfo=UTC)
    occurrence = WorkflowOccurrence(
        occurrence_id="attachment_exercise",
        assignment="attachment_exercise",
        username="bob",
        hostname="WS-BOB",
        recipient="alice@example.test",
        filename="training_attachment.csv",
        work_date="2026-11-02",
        ready_at=opening,
        step="open" if opened else "receive",
        status="completed" if opened else "pending",
        started_at=datetime(2026, 11, 2, 16, 12, tzinfo=UTC),
        milestones={"open": opening} if opened else {},
    )
    lifecycle = WorkflowLifecycle(
        required={occurrence.assignment: occurrence},
        active={} if opened else {occurrence.occurrence_id: occurrence},
    )
    report = evaluate_workflow_completion(compiled.scenario, plan, lifecycle)
    assert report["failed_requirements"] == 0
    assert report["failed_follow_ons"] == int(opened)
    assert report["follow_ons"][0]["outcome"] == (
        "missing_receipt" if opened else "skipped_missing_milestone"
    )


@pytest.mark.parametrize("reply_count", [1, 3])
@pytest.mark.slow
def test_plain_mail_workflow_links_attachment_free_replies(
    tmp_path: Path, reply_count: int
) -> None:
    raw = yaml.safe_load(_FIXTURE.with_name("plain-mail-workflow.yaml").read_text())
    assignment = raw["baseline_activity"]["workflows"]["assignments"]["schedule_confirmation"]
    assignment["template"] = (
        "builtin:reply_to_email" if reply_count == 1 else "builtin:email_conversation"
    )
    assignment["reply_count"] = reply_count
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    output = tmp_path / "bundle"
    row = _generate(compiled, output).required["schedule_confirmation"]
    messages = {
        message["Message-ID"]: message
        for path in (output / "artifacts" / "email").glob("*.eml")
        if (message := BytesParser(policy=policy.default).parsebytes(path.read_bytes()))
    }
    assert len(messages) == len(row.mail_thread) == reply_count + 1
    assert set(messages) == set(row.mail_thread)
    assert row.milestones["exchange"] >= datetime(2026, 11, 3, 7, 15, tzinfo=UTC)
    for ordinal, message_id in enumerate(row.mail_thread):
        message = messages[message_id]
        assert not list(message.iter_attachments())
        assert str(message["From"]).startswith("bob@" if ordinal % 2 else "alice@")
        if ordinal:
            assert message["In-Reply-To"] == row.mail_thread[ordinal - 1]
            assert str(message["References"]).split() == list(row.mail_thread[:ordinal])
    report = _evaluate(compiled, output)
    assert report.supplementary["workflow_completion"]["failed_requirements"] == 0


def test_plain_mail_end_deadline_respects_overnight_wait(tmp_path: Path) -> None:
    raw = yaml.safe_load(_FIXTURE.with_name("plain-mail-workflow.yaml").read_text())
    assignment = raw["baseline_activity"]["workflows"]["assignments"]["schedule_confirmation"]
    assignment["required"]["milestones"]["exchange"] = "2026-11-02T23:00:00Z"
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    with effective_config_scope(compiled.effective_config):
        findings = ScenarioValidator(compiled.scenario).validate()
    assert any(
        item.severity == "error" and item.field_path.endswith(".milestones.exchange")
        for item in findings
    )


@pytest.mark.slow
def test_workspace_workflows_record_one_edit_and_test_per_round(tmp_path: Path) -> None:
    compiled = compile_scenario(_FIXTURE.with_name("workspace-workflow.yaml"))
    output = tmp_path / "bundle"
    lifecycle = _generate(compiled, output)
    rows = [
        json.loads(line)
        for path in (output / "data").rglob("ecar.json")
        for line in path.read_text(encoding="utf-8").splitlines()
        if "scoped-inventory" in line or "scoped-report" in line
    ]
    for assignment, project in (
        ("inventory_build", "scoped-inventory"),
        ("report_test", "scoped-report"),
    ):
        workflow = lifecycle.required[assignment]
        assert workflow.status == "completed" and workflow.workspace_progress is not None
        rounds = workflow.workspace_progress.rounds
        assert workflow.workspace_progress.round == rounds
        writes = [
            row
            for row in rows
            if project in row["properties"].get("file_path", "")
            and row["action"] in {"CREATE", "WRITE"}
        ]
        assert len(writes) == rounds
        commands = [
            row["properties"]["command_line"]
            for row in rows
            if row["object"] == "PROCESS"
            and row["action"] == "CREATE"
            and row["principal"] == workflow.username
            and project in row["properties"].get("command_line", "")
        ]
        if assignment == "inventory_build":
            assert workflow.pauses >= 1
            assert workflow.milestones["local_work"] > datetime(2026, 11, 2, 10, 5, tzinfo=UTC)
            make = [cmd for cmd in commands if "make -C " in cmd]
            assert len(make) == 2 * rounds
            assert [row.endswith(" test") for row in make] == [False, True] * rounds
        else:
            assert sum(" -m pytest " in cmd for cmd in commands) == rounds
    assert (
        _evaluate(compiled, output).supplementary["workflow_completion"]["failed_requirements"] == 0
    )


@pytest.mark.slow
def test_all_stock_role_workflows_complete_with_existing_evidence(tmp_path: Path) -> None:
    from collections import Counter

    compiled = compile_scenario(_FIXTURE.with_name("stock-role-workflows.yaml"))
    plan = compiled.effective_config.workflow_plan
    assert plan is not None
    personas = {user.username: user.persona for user in compiled.scenario.environment.users}
    coverage = Counter(
        personas[
            (assignment.recipients if key == "emailed_briefing" else assignment.authors).users[0]
        ]
        for key, assignment in plan.assignments.items()
    )
    assert len(coverage) == 15 and set(coverage.values()) == {3}

    output = tmp_path / "bundle"
    lifecycle = _generate(compiled, output)
    assert lifecycle.required.keys() == plan.assignments.keys()
    assert all(row.status == "completed" for row in lifecycle.required.values())
    report = _evaluate(compiled, output)
    assert report.supplementary["workflow_completion"]["failed_requirements"] == 0
    assert report.acceptance_passed, report.flags

    http = [
        json.loads(line)
        for path in (output / "data").rglob("http.json")
        for line in path.read_text().splitlines()
    ]
    requests = {(row.get("method"), row.get("uri"), row.get("status_code")) for row in http}
    assert {
        ("GET", "/library/business_report.csv", 200),
        ("POST", "/forms/onboarding", 200),
        ("POST", "/forms/visitor", 200),
        ("GET", "/repos/repository_sync.git/info/refs", 200),
        ("GET", "/dependencies/repository_sync/index.json", 200),
        ("GET", "/operations/health", 200),
        ("GET", "/apt/dists/noble/InRelease", 200),
    } <= requests
    files = [
        row
        for path in (output / "data").rglob("ecar.json")
        for line in path.read_text().splitlines()
        if (row := json.loads(line))["object"] in {"FILE", "PROCESS"}
    ]
    business = [
        row
        for row in files
        if row["properties"].get("file_path", "").endswith("business_report.csv")
    ]
    assert [row["action"] for row in business] == ["CREATE", "READ"]
    assert business[0]["objectID"] == business[1]["objectID"]
    assert any(
        row["hostname"] == "PORTAL"
        and row["principal"] == "marin"
        and "systemctl status nginx" in row["properties"].get("command_line", "")
        for row in files
    )
    assert any(
        row["hostname"] == "FS-01"
        and row["action"] == "READ"
        and row["properties"].get("file_path", "").endswith("legal_review_index.csv")
        for row in files
    )
    assert any(
        row["hostname"] == "FS-01"
        and row["action"] == "WRITE"
        and row["properties"].get("file_path", "").endswith("expense_tracker.csv")
        for row in files
    )


@pytest.mark.slow
@pytest.mark.parametrize("blocked_at_start", [False, True])
def test_stock_commitment_interrupts_an_active_workspace(
    tmp_path: Path, blocked_at_start: bool
) -> None:
    raw = yaml.safe_load(_FIXTURE.with_name("workspace-workflow.yaml").read_text())
    workflows = raw["baseline_activity"]["workflows"]
    if not blocked_at_start:
        workflows.pop("interruptions")
    workflows["assignments"]["scheduled_meeting"] = {
        "template": "builtin:foreground_commitment",
        "authors": {"users": ["devon"]},
        "required": {
            "start_at": "2026-11-02T09:21:00Z",
            "start_by": "2026-11-02T10:10:00Z" if blocked_at_start else "2026-11-02T09:21:00Z",
        },
    }
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    lifecycle = _generate(compiled, tmp_path / "bundle")
    meeting = lifecycle.required["scheduled_meeting"]
    build = lifecycle.required["inventory_build"]
    hour, minute = (10, 5) if blocked_at_start else (9, 21)
    assert meeting.started_at == datetime(2026, 11, 2, hour, minute, tzinfo=UTC)
    assert build.started_at is not None and build.started_at < meeting.started_at
    assert build.pauses >= 1
    assert build.milestones["local_work"] > meeting.milestones["unavailable"]


def test_routine_resources_and_story_commitments_validate(tmp_path: Path) -> None:
    raw = yaml.safe_load(_FIXTURE.with_name("stock-role-workflows.yaml").read_text())
    workflows = raw["baseline_activity"]["workflows"]
    profile = workflows["profiles"]["catalog_qualification"]["assignments"]
    profile["onboarding_form"]["resource"]["system"] = "ABSENT"
    profile["board_meeting"]["required"]["milestones"] = {"unavailable": "2026-11-02T11:10:00Z"}
    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    with effective_config_scope(compiled.effective_config):
        findings = ScenarioValidator(compiled.scenario).validate()
    errors = [item for item in findings if item.severity == "error"]
    assert any(item.field_path.endswith(".onboarding_form") for item in errors)
    assert any(
        item.field_path.endswith(".board_meeting.required.milestones.unavailable")
        and "learner-visible" in item.message
        for item in errors
    )


@pytest.mark.parametrize(
    ("assignment", "milestone"), [("onboarding_form", "submit"), ("monitoring_health", "check")]
)
@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("endpoint_only", "error"),
        ("wrong_server", "error"),
        ("sensor_off_path", "error"),
        ("shared_disabled", "error"),
        ("before_request", "error"),
        ("after_deadline", "error"),
        ("dropped", "error"),
        ("partial_window", "warning"),
        ("probabilistic_loss", "warning"),
        ("server", None),
        ("sensor", None),
        ("adjacent_sources", None),
        ("no_required_milestone", None),
    ],
)
def test_required_http_milestone_checks_collection(
    tmp_path: Path, assignment: str, milestone: str, case: str, expected: str | None
) -> None:
    raw = yaml.safe_load(_FIXTURE.with_name("stock-role-workflows.yaml").read_text())
    workflows = raw["baseline_activity"]["workflows"]
    assignments = workflows["profiles"]["catalog_qualification"]["assignments"]
    selected = {**workflows["assignments"], **assignments}[assignment]
    raw["baseline_activity"]["workflows"] = {
        "profile": "none",
        "assignments": {assignment: selected},
    }
    env = raw["environment"]
    overrides: list[dict[str, Any]] = []
    formats = ["ecar"]
    if case in {"sensor", "sensor_off_path", "shared_disabled", "adjacent_sources"}:
        formats.append("zeek")
    if case not in {
        "endpoint_only",
        "sensor",
        "sensor_off_path",
        "shared_disabled",
        "no_required_milestone",
    }:
        formats.append("web_access")
    raw["output"]["logs"] = [{"format": fmt} for fmt in formats]

    if case in {"sensor_off_path", "shared_disabled"}:
        env["network"]["segments"].append(
            {"name": "off-path", "cidr": "10.55.1.0/24", "exposure": "internal"}
        )
        sensors = env["network"]["sensors"]
        if case == "shared_disabled":
            sensors[0]["hostname"] = "monitor"
            sensors.append(dict(sensors[0], name="other", monitoring_segments=["off-path"]))
            overrides.append({"source_instance": "zeek:office-zeek", "enabled": False})
        else:
            sensors[0]["monitoring_segments"] = ["off-path"]
    if case == "no_required_milestone":
        selected["required"].pop("milestones")
    if case == "wrong_server":
        overrides.append({"source_instance": "web:portal", "enabled": False})
    elif case in {"dropped", "probabilistic_loss"}:
        overrides.append(
            {"source_instance": "web:portal", "missingness": 1 if case == "dropped" else 0.5}
        )
    elif case in {"before_request", "after_deadline", "partial_window", "adjacent_sources"}:
        windows = {
            "before_request": ("09:00:00", "10:15:00"),
            "after_deadline": ("11:11:00", "11:30:00"),
            "partial_window": ("10:30:00", "11:00:00"),
            "adjacent_sources": ("10:15:00", "10:40:00"),
        }
        start, end = windows[case]
        overrides.append(
            {
                "source_instance": "web:portal",
                "windows": [{"start": f"2026-11-02T{start}Z", "end": f"2026-11-02T{end}Z"}],
            }
        )
        if case == "adjacent_sources":
            overrides.append(
                {
                    "source_instance": "zeek:office-zeek",
                    "windows": [{"start": "2026-11-02T10:40:00Z", "end": "2026-11-02T12:00:00Z"}],
                }
            )
    env["observation_overrides"] = overrides

    compiled = compile_scenario(_write(tmp_path / "scenario.yaml", raw))
    with effective_config_scope(compiled.effective_config):
        findings = ScenarioValidator(compiled.scenario).validate()
    assert [
        item.severity
        for item in findings
        if item.field_path.endswith(f".{assignment}.required.milestones.{milestone}")
        and ("Required HTTP milestone" in item.message or "HTTP collection" in item.message)
    ] == ([expected] if expected else [])
