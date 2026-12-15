"""Deterministic stock workflow qualification on modeled workstation platforms."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Literal

import pytest
import yaml

from evidenceforge.composition import compile_scenario
from evidenceforge.config.provider import effective_config_scope
from evidenceforge.evaluation.engine import EvaluationEngine
from evidenceforge.generation.engine.core import GenerationEngine
from evidenceforge.validation import ScenarioValidator

Platform = Literal["windows", "linux", "macos"]
_FIXTURE = Path(__file__).parents[1] / "fixtures/scenarios/workflow-platform.yaml"
_APPS = {
    "windows": (
        "Windows 11",
        ["vscode", "dotnet", "powershell_query", "git", "firefox", "excel", "outlook"],
    ),
    "linux": (
        "Ubuntu 24.04",
        ["vim", "vscode", "make", "pytest", "git", "curl", "firefox", "thunderbird"],
    ),
    "macos": (
        "macOS 27",
        [
            "vscode",
            "make",
            "pytest",
            "git",
            "curl",
            "firefox",
            "excel",
            "outlook",
            "macos-terminal",
        ],
    ),
}


def _matrix(platform: Platform) -> dict[str, Any]:
    raw: dict[str, Any] = yaml.safe_load(_FIXTURE.read_text(encoding="utf-8"))
    raw["name"] = f"workflow-platform-{platform}"
    if platform == "windows":
        return raw
    raw["storyline"] = [row for row in raw["storyline"] if row["id"] != "alice-resumes-work"]
    environment = raw["environment"]
    os, apps = _APPS[platform]
    for system in environment["systems"]:
        if system["hostname"].startswith("WS-"):
            system["os"] = os
            if platform == "macos":
                system.update(architecture="arm64", os_build="modeled-macos27-arm64")
    for override in environment["deployment_overrides"]:
        override["user_applications"][0]["applications"] = apps
        if platform == "macos":
            override.pop("applications")
        else:
            override["applications"] = apps
    environment["storage"]["mappings"] = [
        {
            "id": "reports",
            "share": "FS-01.reports",
            "audience": {
                "users": [row["username"] for row in environment["users"]],
                "systems": [row["primary_system"] for row in environment["users"]],
            },
            "lifecycle": "persistent",
        }
    ]
    assignments = raw["baseline_activity"]["workflows"]["assignments"]
    assignments["edit_build_and_test"]["workspace"]["source"] = "inventory.c"
    assignments["edit_and_test_script"]["workspace"]["source"] = "summary.py"
    if platform == "macos":
        raw["output"]["logs"].append({"format": "macos_endpoint_security"})
    else:
        assignments["linux_maintenance_and_health"] = {
            "template": "builtin:linux_maintenance_and_health",
            "authors": {"users": ["devon"]},
            "resource": {
                "system": "PORTAL",
                "path": "/maintenance/health",
                "dependency_system": "PORTAL",
                "dependency_path": "/apt/dists/noble/InRelease",
            },
            "required": {
                "start_at": "2026-11-23T13:38:00Z",
                "start_by": "2026-11-23T13:48:00Z",
                "milestones": {"check": None},
            },
        }
    return raw


def _windows_share(raw: dict[str, Any]) -> None:
    environment = raw["environment"]
    target = next(row for row in environment["systems"] if row["hostname"] == "FS-01")
    target.update(os="Windows Server 2022", services=["smb"])
    environment["storage"]["servers"][0]["volumes"][0].update(mount="D:\\", filesystem="ntfs")
    # Leave the file host and its clients in this fixture. The role catalog
    # separately qualifies Linux mail and HTTP servers.
    retained = {"WS-BOB", "WS-CHRIS", "FS-01"}
    environment["systems"] = [row for row in environment["systems"] if row["hostname"] in retained]
    environment["users"] = [
        row for row in environment["users"] if row["primary_system"] in retained
    ]
    environment["deployment_overrides"] = [
        row for row in environment["deployment_overrides"] if row["system"] in retained
    ]
    environment["network"]["segments"][0]["systems"] = sorted(retained)
    environment.pop("email")
    share = environment["storage"]["servers"][0]["shares"][0]
    share["access"] = {"read": ["bob", "chris"], "modify": ["chris"]}
    for mapping in environment["storage"].get("mappings", ()):
        mapping["audience"] = {"users": ["bob", "chris"], "systems": ["WS-BOB", "WS-CHRIS"]}
    raw["storyline"] = [row for row in raw["storyline"] if row["system"] in retained]
    raw.pop("story_workflows")
    workflows = raw["baseline_activity"]["workflows"]
    workflows["assignments"] = {
        key: value for key, value in workflows["assignments"].items() if "shared_file" in value
    }
    for index, value in enumerate(workflows["assignments"].values(), 1):
        required = value["required"]
        required["start_at"] = f"2026-11-23T09:{index}0:00Z"
        required["start_by"] = f"2026-11-23T09:{index}5:00Z"
        required["milestones"] = {
            milestone: "2026-11-23T10:25:00Z" for milestone in required["milestones"]
        }
    raw["time_window"]["duration"] = "90m"
    raw["output"]["logs"] = [{"format": "ecar"}, {"format": "zeek"}]


def _records(root: Path, name: str) -> Iterable[dict[str, Any]]:
    for path in (root / "data").rglob(name):
        for line in path.read_text(encoding="utf-8").splitlines():
            yield json.loads(line)


def _run(raw: dict[str, Any], tmp_path: Path) -> tuple[dict[str, Any], Path]:
    scenario = tmp_path / "matrix.yaml"
    scenario.write_text(yaml.safe_dump(raw), encoding="utf-8")
    compiled = compile_scenario(scenario)
    with effective_config_scope(compiled.effective_config):
        errors = [
            issue
            for issue in ScenarioValidator(compiled.scenario).validate()
            if issue.severity == "error"
        ]
    assert not errors
    bundle = tmp_path / "bundle"
    GenerationEngine(
        compiled.scenario,
        compiled_scenario=compiled,
        output_dir=bundle / "data",
        ground_truth_dir=bundle,
        artifact_dir=bundle / "artifacts",
    ).generate()
    truth = json.loads((bundle / "GROUND_TRUTH.json").read_text(encoding="utf-8"))
    required = truth["workflow_lifecycle"]["required"]
    assert len(required) == (
        len(raw["baseline_activity"]["workflows"]["assignments"])
        + len(raw.get("story_workflows", {}))
    )
    assert {
        key: value["reason"] for key, value in required.items() if value["status"] != "completed"
    } == {}
    report = EvaluationEngine(
        bundle / "data", compiled.scenario, effective_config=compiled.effective_config
    ).run()
    assert report.supplementary["workflow_completion"]["failed_requirements"] == 0
    assert report.acceptance_passed, report.flags
    return required, bundle


def _prove_shared_version(required: dict[str, Any], bundle: Path) -> None:
    handoff = required["publish_and_pick_up_shared_file"]
    assert handoff["shared_publication"] == handoff["shared_pickup"]
    rows = [
        row
        for row in _records(bundle, "ecar.json")
        if row["hostname"] == "FS-01"
        and row["properties"].get("file_path", "").endswith("matrix_sheet_3.csv")
    ]
    assert len(rows) == 2
    assert [row["action"] for row in rows] == ["WRITE", "READ"]
    assert rows[0]["objectID"] == rows[1]["objectID"]
    assert rows[0]["properties"]["content_version"] == rows[1]["properties"]["content_version"]


@pytest.mark.slow
@pytest.mark.parametrize("platform", ["windows", "linux", "macos"])
def test_stock_workflows_on_simulated_workstation(platform: Platform, tmp_path: Path) -> None:
    required, bundle = _run(_matrix(platform), tmp_path)
    _prove_shared_version(required, bundle)
    assert len(required["reply_to_email"]["mail_thread"]) == 2
    assert len(required["email_conversation"]["mail_thread"]) == 4
    assert "open" in required["inert_attachment_open"]["milestones"]
    assert "open" in required["open_emailed_attachment"]["milestones"]
    assert "reply" in required["review_and_return_attachment"]["milestones"]
    rows = tuple(_records(bundle, "ecar.json"))
    script = "summary.ps1" if platform == "windows" else "summary.py"
    invocation = "-File" if platform == "windows" else "-m pytest"
    action = "MODIFY" if platform == "macos" else "CREATE"
    assert any(
        row["object"] == "PROCESS"
        and row["action"] == action
        and script in row["properties"].get("command_line", "")
        and invocation in row["properties"].get("command_line", "")
        for row in rows
    )
    if platform == "macos":
        assert any(
            "pytest" in args and any(arg.endswith("/summary.py") for arg in args)
            for row in _records(bundle, "macos_endpoint_security.ndjson")
            if (args := row["event"].get("exec", {}).get("args"))
        )
    assert any(
        row["object"] == "FILE"
        and row["action"] == "READ"
        and row["properties"].get("file_path", "").endswith("platform_download.csv")
        for row in rows
    )
    assert any(
        row["hostname"] == "PORTAL"
        and row["object"] == "PROCESS"
        and "systemctl status nginx" in row["properties"].get("command_line", "")
        for row in rows
    )
    assert any(
        row.get("method") == "POST" and row.get("uri") == "/forms/platform"
        for row in _records(bundle, "http.json")
    )


@pytest.mark.slow
@pytest.mark.parametrize("platform", ["windows", "linux", "macos"])
def test_stock_shared_file_workflows_against_windows_server(
    platform: Platform, tmp_path: Path
) -> None:
    raw = _matrix(platform)
    _windows_share(raw)
    required, bundle = _run(raw, tmp_path)
    _prove_shared_version(required, bundle)


@pytest.mark.slow
def test_linux_shared_workflows_can_use_direct_smbclient(tmp_path: Path) -> None:
    raw = _matrix("linux")
    _windows_share(raw)
    raw["environment"]["storage"].pop("mappings")
    required, bundle = _run(raw, tmp_path)
    _prove_shared_version(required, bundle)
    assert any(
        row["hostname"] == "WS-CHRIS"
        and row["object"] == "FLOW"
        and row["properties"].get("dst_port") == "445"
        and row["properties"].get("image_path") == "/usr/bin/smbclient"
        for row in _records(bundle, "ecar.json")
    )


def test_macos_shared_workflows_require_a_modeled_mount(tmp_path: Path) -> None:
    raw = _matrix("macos")
    _windows_share(raw)
    raw["environment"]["storage"].pop("mappings")
    path = tmp_path / "missing-mount.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    compiled = compile_scenario(path)
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert {
        issue.field_path.rsplit(".", 1)[-1]
        for issue in issues
        if issue.severity == "error"
        and "baseline_activity.workflows.assignments" in issue.field_path
    } == {"read_shared_file", "update_shared_file", "publish_and_pick_up_shared_file"}


@pytest.mark.slow
@pytest.mark.parametrize(
    ("sender", "recipient"),
    [
        ("windows", "linux"),
        ("windows", "macos"),
        ("linux", "windows"),
        ("linux", "macos"),
        ("macos", "windows"),
        ("macos", "linux"),
    ],
)
def test_stock_mail_handoffs_between_platforms(
    sender: Platform, recipient: Platform, tmp_path: Path
) -> None:
    raw = _matrix(sender)
    receiving = _matrix(recipient)
    environment = raw["environment"]
    retained = {"WS-ALICE", "WS-BOB", "MAIL-01"}
    environment["systems"] = [
        row
        for row in environment["systems"]
        if row["hostname"] in retained and row["hostname"] != "WS-BOB"
    ]
    environment["systems"].extend(
        row for row in receiving["environment"]["systems"] if row["hostname"] == "WS-BOB"
    )
    environment["users"] = [
        row for row in environment["users"] if row["primary_system"] in retained
    ]
    environment["deployment_overrides"] = [
        row for row in environment["deployment_overrides"] if row["system"] == "WS-ALICE"
    ] + [
        row for row in receiving["environment"]["deployment_overrides"] if row["system"] == "WS-BOB"
    ]
    environment["network"]["segments"][0]["systems"] = sorted(retained)
    environment.pop("storage")
    raw["storyline"] = [
        row
        for row in raw["storyline"]
        if row["system"] in retained and row["id"] != "alice-resumes-work"
    ]
    if sender == "macos":
        editor = "/Applications/Microsoft Excel.app/Contents/MacOS/Microsoft Excel"
        raw["storyline"].append(
            {
                "id": "alice-opens-editor",
                "time": "2026-11-23T09:06:00Z",
                "actor": "alice",
                "system": "WS-ALICE",
                "activity": "Open the spreadsheet editor before drafting the report",
                "events": [
                    {"type": "process", "process_name": editor, "command_line": f'"{editor}"'}
                ],
            }
        )
    raw["time_window"]["duration"] = "2h30m"
    raw["output"]["logs"] = [{"format": "ecar"}, {"format": "zeek"}]
    workflows = raw["baseline_activity"]["workflows"]
    workflows["assignments"] = {
        key: workflows["assignments"][key]
        for key in ("review_and_return_attachment", "email_conversation")
    }
    for minute, assignment in zip((10, 42), workflows["assignments"].values(), strict=True):
        assignment["required"]["start_at"] = f"2026-11-23T09:{minute}:00Z"
        assignment["required"]["start_by"] = f"2026-11-23T09:{minute + 9}:00Z"
    inert = raw["story_workflows"]["inert_attachment_open"]
    inert["required"]["start_at"] = "2026-11-23T10:10:00Z"
    inert["required"]["start_by"] = "2026-11-23T10:19:00Z"
    required, bundle = _run(raw, tmp_path)
    assert required["review_and_return_attachment"]["hostname"] == "WS-BOB"
    assert required["inert_attachment_open"]["hostname"] == "WS-BOB"
    assert len(required["email_conversation"]["mail_thread"]) == 4
    assert len(list((bundle / "artifacts" / "email").glob("*.eml"))) == 7


@pytest.mark.parametrize(
    ("platform", "different_distro"),
    [("windows", None), ("macos", None), ("linux", "Fedora Linux 43")],
)
def test_apt_package_refresh_requires_a_supported_distro(
    platform: Platform, different_distro: str | None, tmp_path: Path
) -> None:
    raw = _matrix(platform)
    if different_distro is not None:
        workstation = next(
            row for row in raw["environment"]["systems"] if row["hostname"] == "WS-DEVON"
        )
        workstation["os"] = different_distro
    assignments = raw["baseline_activity"]["workflows"]["assignments"]
    assignments["linux_maintenance_and_health"] = _matrix("linux")["baseline_activity"][
        "workflows"
    ]["assignments"]["linux_maintenance_and_health"]
    path = tmp_path / "unsupported-maintenance.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    compiled = compile_scenario(path)
    with effective_config_scope(compiled.effective_config):
        issues = ScenarioValidator(compiled.scenario).validate()
    assert any(
        issue.severity == "error" and issue.field_path.endswith(".linux_maintenance_and_health")
        for issue in issues
    )
