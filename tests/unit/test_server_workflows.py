"""Required server operations, opt-in layering, and modeled prerequisite gates."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from evidenceforge.composition import compile_scenario
from evidenceforge.composition.workflows import compile_workflows
from evidenceforge.config.provider import effective_config_scope
from evidenceforge.evaluation.engine import EvaluationEngine
from evidenceforge.generation.engine.core import GenerationEngine
from evidenceforge.models.workflows import WorkflowConfig
from evidenceforge.validation import ScenarioValidator

_FIXTURE = Path(__file__).parents[1] / "fixtures" / "scenarios" / "server-workflows.yaml"


def _scenario() -> dict[str, Any]:
    return yaml.safe_load(_FIXTURE.read_text(encoding="utf-8"))


def _rows(output: Path, name: str) -> Iterator[dict[str, Any]]:
    for path in (output / "data").rglob(name):
        for record in path.read_text(encoding="utf-8").splitlines():
            yield json.loads(record)


def test_server_templates_resolve_from_pack_assignments_and_stay_out_of_defaults() -> None:
    raw = _scenario()["baseline_activity"]["workflows"]["assignments"]
    default = compile_workflows(industries=[], layers=[])
    names = {row["template"] for row in raw.values()}
    assert names.isdisjoint(default.definitions)
    config = WorkflowConfig.model_validate({"assignments": raw})
    plan = compile_workflows(industries=[], layers=[("example/operations", "pack", config)])
    assert {plan.assignments[f"example/operations:{key}"].template for key in raw} == names


@pytest.mark.parametrize(
    ("workflow", "override"),
    [
        ("web", {"service": "apache2"}),
        ("web", {"system": "DB-01"}),
        ("backup", {"service_account": "anonymous"}),
        ("backup", {"archive_share": "FS-01.reports"}),
        ("database", {"peer_system": "DB-01"}),
        ("database", {"peer_system": "MAIL-01"}),
        ("mail", {"probe_recipient": "offsite@example.invalid"}),
        ("mail", {"system": "WEB-01"}),
        ("directory", {"peer_system": "DB-01"}),
        ("directory", {"rpc_port": None}),
    ],
)
def test_required_server_workflow_rejects_missing_prerequisites(
    workflow: str, override: dict[str, object], tmp_path: Path
) -> None:
    raw = _scenario()
    assignment = raw["baseline_activity"]["workflows"]["assignments"][workflow]
    assignment["resource"].update(override)
    raw["baseline_activity"]["workflows"]["assignments"] = {workflow: assignment}
    path = tmp_path / "scenario.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    compiled = compile_scenario(path)
    with effective_config_scope(compiled.effective_config):
        errors = [
            issue
            for issue in ScenarioValidator(compiled.scenario).validate()
            if issue.severity == "error"
        ]
    assert any(
        issue.field_path == f"baseline_activity.workflows.assignments.{workflow}"
        and "Server workflow prerequisites are unavailable" in issue.message
        for issue in errors
    )


def test_server_operators_need_directory_membership_and_backup_access(tmp_path: Path) -> None:
    raw = _scenario()
    raw["environment"]["users"][0]["groups"] = []
    archive = raw["environment"]["storage"]["servers"][1]["shares"][0]
    archive["access"] = {"read": ["svc_backup"], "modify": []}
    path = tmp_path / "scenario.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    compiled = compile_scenario(path)
    with effective_config_scope(compiled.effective_config):
        workflow_errors = {
            issue.field_path
            for issue in ScenarioValidator(compiled.scenario).validate()
            if issue.severity == "error"
            and issue.field_path.startswith("baseline_activity.workflows")
        }
    assert workflow_errors == {
        "baseline_activity.workflows.assignments.backup",
        "baseline_activity.workflows.assignments.directory",
    }


def test_all_five_server_workflows_emit_correlated_evidence(tmp_path: Path) -> None:
    compiled = compile_scenario(_FIXTURE)
    with effective_config_scope(compiled.effective_config):
        assert not [
            issue
            for issue in ScenarioValidator(compiled.scenario).validate()
            if issue.severity == "error"
        ]
    GenerationEngine(
        compiled.scenario,
        compiled_scenario=compiled,
        output_dir=tmp_path / "data",
        ground_truth_dir=tmp_path,
        artifact_dir=tmp_path / "artifacts",
    ).generate()
    truth = json.loads((tmp_path / "GROUND_TRUTH.json").read_text(encoding="utf-8"))
    rows = truth["workflow_lifecycle"]["required"]
    assert {key: row["status"] for key, row in rows.items()} == {
        "web": "completed",
        "backup": "completed",
        "database": "completed",
        "mail": "completed",
        "directory": "completed",
    }
    assert any(
        row.get("uri") == "/health"
        and row.get("status_code") == 204
        and row["id.resp_h"] == "10.21.0.11"
        for row in _rows(tmp_path, "http.json")
    )
    endpoints = list(_rows(tmp_path, "ecar.json"))
    receipt = rows["backup"]["backup_receipt"]
    assert receipt["size_bytes"] == 32768
    archive = [
        item
        for item in endpoints
        if item["hostname"] == "ARCHIVE-01"
        and item["properties"].get("file_path", "").endswith(receipt["archive"]["path"])
    ]
    assert [item["action"] for item in archive] == ["WRITE", "READ"]
    assert archive[0]["objectID"] == archive[1]["objectID"]
    assert {item["principal"] for item in archive} == {"svc_backup"}
    assert {item["properties"]["content_version"] for item in archive} == {
        str(receipt["archive"]["version"])
    }
    assert any(
        item["hostname"] == "FS-01"
        and item["action"] == "READ"
        and item.get("principal") == "svc_backup"
        and item["properties"].get("file_path", "").endswith("monthly_report.csv")
        for item in endpoints
    )
    assert any(
        item["hostname"] == "MAIL-01" and item["properties"].get("command_line") == "postqueue -p"
        for item in endpoints
    )
    assert rows["mail"]["message_id"]
    assert rows["mail"]["recipient"] == "probe@example.test"
    assert not list((tmp_path / "artifacts").rglob("*.eml"))
    mail_log = (tmp_path / "data" / "MAIL-01.example.test" / "syslog.log").read_text()
    cleanup = next(
        line for line in mail_log.splitlines() if f"message-id={rows['mail']['message_id']}" in line
    )
    queue_id = cleanup.split(": message-id=")[0].rsplit(" ", 1)[-1]
    assert f"{queue_id}: to=<probe@example.test>" in mail_log
    for command, ip, ports in (
        ("pg_stat_replication", "10.21.0.13", {"5432"}),
        ("pg_stat_wal_receiver", "10.21.0.14", {"5432"}),
        ("/showrepl DC-01", "10.21.0.15", {"135", "53221"}),
        ("/showrepl DC-02", "10.21.0.16", {"135", "53221"}),
    ):
        process = next(
            row
            for row in endpoints
            if row["object"] == "PROCESS"
            and row["action"] == "CREATE"
            and command in row["properties"].get("command_line", "")
        )
        assert {
            flow["properties"]["dst_port"]
            for flow in endpoints
            if flow["object"] == "FLOW"
            and flow.get("actorID") == process["objectID"]
            and flow["properties"].get("dst_ip") == ip
        } == ports
    report = EvaluationEngine(
        tmp_path / "data", compiled.scenario, effective_config=compiled.effective_config
    ).run()
    assert report.supplementary["workflow_completion"]["failed_requirements"] == 0
