"""Local service contracts exercised without a desktop window."""

from __future__ import annotations

import asyncio
import io
import json
import subprocess
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from threading import Event
from typing import Any

import psutil
import pytest
from fastapi.testclient import TestClient

from evidenceforge.desktop.controller import _worker_tick
from evidenceforge.desktop.job_store import ControlIntent
from evidenceforge.desktop.jobs import _eforge_command, resume_generation
from evidenceforge.desktop.state import AppSettings, EvaluationJob, GenerationJob
from evidenceforge.evaluation.models import AcceptanceCriterion, QualityReport, SubScore
from evidenceforge.studio.codex import (
    CodexClient,
    CodexDisconnectedError,
    CodexThreadNotReadyError,
    CodexTimeoutError,
    CodexUnavailableError,
)
from evidenceforge.studio.jobs import (
    StudioJobStore,
    job_cannot_continue,
    job_summary,
    queue_studio_generation,
)
from evidenceforge.studio.lifecycle import clone_scenario, rename_scenario
from evidenceforge.studio.paths import StudioPaths, default_workspace, studio_paths
from evidenceforge.studio.service import (
    MAX_BUNDLE_FILE_LISTING,
    StudioService,
    _bundle_file_listing,
    _scorecard_subscore,
    create_app,
)
from evidenceforge.studio.settings import SettingsStore, StudioSettings
from evidenceforge.studio.store import Conversation, LibraryPreferences, LibraryView, StudioStore
from tests.support.studio_executable import prepare_script


def _paths(root: Path) -> StudioPaths:
    return StudioPaths(
        config=root / "config",
        data=root / "data",
        state=root / "state",
        cache=root / "cache",
        logs=root / "logs",
    )


def _scenario(workspace: Path, name: str, *, valid: bool = False) -> Path:
    path = workspace / "scenarios" / name / "scenario.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"name: {name}\nversion: '1.0'\nenvironment:\n  users: []\n  systems: []\n",
        encoding="utf-8",
    )
    if valid:
        fixture = Path(__file__).resolve().parents[1] / "fixtures/scenarios/minimal.yaml"
        path.write_text(fixture.read_text().replace("name: minimal-test", f"name: {name}"))
    return path


def _progress_line(completed: int, total: int = 4) -> str:
    return (
        json.dumps(
            {
                "schema_version": 1,
                "event": "hour_progress",
                "data": {
                    "completed_simulated_hours": completed,
                    "total_simulated_hours": total,
                    "hour": completed + 1,
                    "total_hours": total,
                },
            }
        )
        + "\n"
    )


def _external_bundle(root: Path, name: str = "external") -> Path:
    root.mkdir(parents=True)
    resolved = root / "RESOLVED_SCENARIO.yaml"
    resolved.write_text("scenario:\n  name: external\n", encoding="utf-8")
    (root / "GROUND_TRUTH.md").write_text("# Ground truth\n", encoding="utf-8")
    (root / "GENERATION_MANIFEST.json").write_text(
        json.dumps(
            {
                "kind": "evidenceforge.generation-manifest",
                "schema_version": "1.0",
                "created_at": "2026-10-01T12:00:00Z",
                "scenario": name,
                "evidenceforge_version": "2.1.2",
                "runtime": {"python": "3.12", "platform": "darwin"},
                "generation_seed": 7,
                "output_target": "default",
                "formats": ["zeek_conn"],
                "oob_hosts": [],
                "overrides": {},
                "selected_packs": [],
                "compiled_sha256": "a" * 64,
                "resolved_file_sha256": sha256(resolved.read_bytes()).hexdigest(),
                "files": {},
            }
        ),
        encoding="utf-8",
    )
    return root


@pytest.mark.parametrize("complete", [True, False])
def test_generation_bundle_properties_filter_stored_job_kind_and_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, complete: bool
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    root = _external_bundle(workspace / "runs" / "alpha" / "generation", "alpha")
    data = root / "data" / "zeek" / "conn.json"
    data.parent.mkdir(parents=True)
    data.write_bytes(b"captured log data\n")
    if not complete:
        (root / "GENERATION_MANIFEST.json").unlink()
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    paths = _paths(tmp_path / "private")
    app = create_app(paths, "secret")
    headers = {"X-EForge-Token": "secret"}
    generation = GenerationJob(
        id="generation",
        scenario=scenario,
        output_root=root,
        progress_file=paths.state / "jobs" / "generation.jsonl",
        log_file=paths.state / "jobs" / "generation.log",
        started_at=10,
        submitted_at=9,
        status="completed" if complete else "stopped",
        workspace=workspace,
        owned_output=True,
    )
    app.state.studio.jobs.save_generation(generation)
    app.state.studio.jobs.save_evaluation(
        EvaluationJob(
            id="evaluation",
            generation_id=generation.id,
            workspace=workspace,
            output_root=root,
            result_file=paths.state / "jobs" / "evaluation.json",
            log_file=paths.state / "jobs" / "evaluation.log",
            command=[],
            created_at=11,
            status="completed",
        )
    )
    with TestClient(app) as client:
        assert client.get("/v1/jobs/generation/properties").status_code == 401
        response = client.get("/v1/jobs/generation/properties", headers=headers)
        assert response.status_code == 200, response.text
        properties = response.json()
        assert properties["complete"] is complete
        assert properties["data_bytes"] == len(data.read_bytes())
        assert properties["data_files"] == 1
        assert properties["log_types"] == ["zeek_conn"]
        assert properties["unrecognized_data_files"] == 0
        assert properties["size_bytes"] > properties["data_bytes"]
        if complete:
            assert properties["scenario"] == "alpha"
            assert properties["formats"] == ["zeek_conn"]
            assert properties["evidenceforge_version"] == "2.1.2"
            assert properties["generation_seed"] == 7
        else:
            assert "partial output" in properties["findings"][0]
        for job_id in ("evaluation", "missing"):
            assert client.get(f"/v1/jobs/{job_id}/properties", headers=headers).status_code == 404
        client.post(
            "/v1/workspaces/select", headers=headers, json={"path": str(tmp_path / "other")}
        )
        assert client.get("/v1/jobs/generation/properties", headers=headers).status_code == 404


def test_external_bundle_import_is_read_only_and_workspace_scoped(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    other = tmp_path / "other"
    root = _external_bundle(tmp_path / "cli-output")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    headers = {"X-EForge-Token": "secret"}
    with TestClient(create_app(_paths(tmp_path / "private"), "secret")) as client:
        assert client.post("/v1/bundles/import", json={"path": str(root)}).status_code == 401
        response = client.post("/v1/bundles/import", headers=headers, json={"path": str(root)})
        assert response.status_code == 200, response.text
        bundle = response.json()
        assert bundle["scenario_name"] == "external"
        assert bundle["size_bytes"] > 0
        properties = client.get(f"/v1/bundles/{bundle['id']}/properties", headers=headers)
        assert properties.status_code == 200, properties.text
        assert properties.json()["formats"] == ["zeek_conn"]
        assert properties.json()["size_bytes"] == bundle["size_bytes"]
        listed = client.get("/v1/bootstrap", headers=headers).json()["imported_bundles"]
        assert len(listed) == 1
        source = listed[0].pop("scenario_source")
        assert listed == [bundle]
        assert source["name"] == "external"
        assert source["version"] is None
        files = client.get(f"/v1/bundles/{bundle['id']}/files", headers=headers).json()
        assert {entry["path"] for entry in files["files"]} == {
            "GENERATION_MANIFEST.json",
            "GROUND_TRUTH.md",
            "RESOLVED_SCENARIO.yaml",
        }
        assert (
            client.get(f"/v1/bundles/{bundle['id']}/files/GROUND_TRUTH.md", headers=headers).content
            == (root / "GROUND_TRUTH.md").read_bytes()
        )
        assert client.get(
            f"/v1/bundles/{bundle['id']}/files/../outside", headers=headers
        ).status_code in {400, 404}
        archive = client.get(f"/v1/bundles/{bundle['id']}/bundle.zip", headers=headers)
        assert archive.status_code == 200
        with zipfile.ZipFile(io.BytesIO(archive.content)) as contents:
            assert contents.read("run/GROUND_TRUTH.md") == (root / "GROUND_TRUTH.md").read_bytes()
        again = client.post("/v1/bundles/import", headers=headers, json={"path": str(root)}).json()
        assert again["id"] == bundle["id"]
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(other)})
        assert client.get("/v1/bootstrap", headers=headers).json()["imported_bundles"] == []
        assert client.get(f"/v1/bundles/{bundle['id']}/files", headers=headers).status_code == 404
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(workspace)})
        assert client.delete(f"/v1/bundles/{bundle['id']}", headers=headers).status_code == 200
        assert root.is_dir()
        assert client.get("/v1/bootstrap", headers=headers).json()["imported_bundles"] == []


def test_external_bundle_discovery_skips_owned_and_rejects_changed_manifest(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    root = _external_bundle(workspace / "runs" / "example" / "run-one")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    headers = {"X-EForge-Token": "secret"}
    with TestClient(create_app(_paths(tmp_path / "private"), "secret")) as client:
        assert client.post("/v1/bundles/discover", headers=headers).json() == {"imported": 1}
        assert client.post("/v1/bundles/discover", headers=headers).json() == {"imported": 0}
        bundle = client.get("/v1/bootstrap", headers=headers).json()["imported_bundles"][0]
        manifest = root / "GENERATION_MANIFEST.json"
        manifest.write_text(manifest.read_text() + "\n", encoding="utf-8")
        assert client.get(f"/v1/bundles/{bundle['id']}/files", headers=headers).status_code == 409
        manifest.write_text(manifest.read_text().rstrip(), encoding="utf-8")
        (root / "RESOLVED_SCENARIO.yaml").write_text("tampered", encoding="utf-8")
        assert client.get(f"/v1/bundles/{bundle['id']}/files", headers=headers).status_code == 409
        invalid = _external_bundle(tmp_path / "invalid")
        (invalid / "RESOLVED_SCENARIO.yaml").write_text("tampered", encoding="utf-8")
        assert (
            client.post(
                "/v1/bundles/import", headers=headers, json={"path": str(invalid)}
            ).status_code
            == 400
        )
        (invalid / "GENERATION_MANIFEST.json").write_text("{}", encoding="utf-8")
        assert (
            client.post(
                "/v1/bundles/import", headers=headers, json={"path": str(invalid)}
            ).status_code
            == 400
        )
        linked = tmp_path / "linked"
        linked.symlink_to(root, target_is_directory=True)
        assert (
            client.post(
                "/v1/bundles/import", headers=headers, json={"path": str(linked)}
            ).status_code
            == 400
        )


def test_export_folder_is_saved_per_workspace(tmp_path: Path, monkeypatch: object) -> None:
    first = tmp_path / "first-workspace"
    second = tmp_path / "second-workspace"
    export_dir = tmp_path / "exports"
    export_dir.mkdir()
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(first))
    paths = _paths(tmp_path / "private")
    headers = {"X-EForge-Token": "secret"}
    with TestClient(create_app(paths, "secret")) as client:
        assert client.get("/v1/export-location").status_code == 401
        assert client.get("/v1/export-location", headers=headers).json() == {"directory": None}
        invalid = client.put(
            "/v1/export-location", headers=headers, json={"directory": str(tmp_path / "absent")}
        )
        assert invalid.status_code == 400
        saved = client.put(
            "/v1/export-location", headers=headers, json={"directory": str(export_dir)}
        )
        assert saved.json() == {"directory": str(export_dir)}
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(second)})
        assert client.get("/v1/export-location", headers=headers).json() == {"directory": None}
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(first)})
        assert client.get("/v1/export-location", headers=headers).json() == {
            "directory": str(export_dir)
        }
    with TestClient(create_app(paths, "secret")) as client:
        assert client.get("/v1/export-location", headers=headers).json() == {
            "directory": str(export_dir)
        }


def test_scenario_clone_copies_authored_files_and_project_without_history(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    original = _scenario(workspace, "alpha")
    companion = original.parent / "ENVIRONMENT.md"
    companion.write_text("Original briefing\n", encoding="utf-8")
    paths = _paths(tmp_path / "private")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    headers = {"X-EForge-Token": "secret"}
    with TestClient(create_app(paths, "secret")) as client:
        item = next(
            entry
            for entry in client.get("/v1/bootstrap", headers=headers).json()["items"]
            if entry["path"] == str(original)
        )
        project = client.post(
            "/v1/projects", headers=headers, json={"name": "Alpha project"}
        ).json()
        client.patch(f"/v1/items/{item['id']}", headers=headers, json={"project_id": project["id"]})
        response = client.post(
            f"/v1/scenarios/{item['id']}/clone", headers=headers, json={"name": "alpha-copy"}
        )
        assert response.status_code == 200
        cloned = response.json()
        target = Path(cloned["path"])
        assert cloned["id"] != item["id"]
        assert cloned["name"] == "alpha-copy"
        assert cloned["project_id"] == project["id"]
        assert target.parent != original.parent
        assert (target.parent / "ENVIRONMENT.md").read_text() == "Original briefing\n"
        assert "name: alpha\n" in original.read_text()
        assert client.get("/v1/bootstrap", headers=headers).json()["conversations"] == []
        destination = client.post(
            "/v1/projects", headers=headers, json={"name": "Destination project"}
        ).json()
        for name, project_id in (("cross-project", destination["id"]), ("ungrouped-copy", None)):
            result = client.post(
                f"/v1/scenarios/{item['id']}/clone",
                headers=headers,
                json={"name": name, "project_id": project_id},
            )
            assert result.status_code == 200, result.text
            assert result.json()["project_id"] == project_id
            assert (Path(result.json()["path"]).parent / "ENVIRONMENT.md").read_bytes() == (
                companion.read_bytes()
            )
        duplicate = client.post(
            f"/v1/scenarios/{item['id']}/clone", headers=headers, json={"name": "alpha-copy"}
        )
        assert duplicate.status_code == 409
        assert (
            client.post(
                f"/v1/scenarios/{item['id']}/clone", headers=headers, json={"name": "../escape"}
            ).status_code
            == 422
        )


def test_scenario_clone_rejects_links_and_shared_source_folders(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    original = _scenario(workspace, "alpha")
    (original.parent / "outside-link").symlink_to(tmp_path)
    with pytest.raises(ValueError, match="contains a link"):
        clone_scenario(original, workspace, "alpha-copy")
    assert not (workspace / "scenarios" / "alpha-copy").exists()
    (original.parent / "outside-link").unlink()
    (original.parent / "other.yaml").write_text(
        "name: other\nversion: '1.0'\nenvironment:\n  users: []\n  systems: []\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="multiple scenarios"):
        clone_scenario(original, workspace, "alpha-copy")
    shared = workspace / "scenarios" / "shared.yaml"
    shared.write_text("name: shared\nversion: '1.0'\n", encoding="utf-8")
    copied = clone_scenario(shared, workspace, "shared-copy")
    assert copied.read_text(encoding="utf-8").startswith('name: "shared-copy"')
    assert not (copied.parent / "other.yaml").exists()
    linked_workspace = tmp_path / "linked-workspace"
    linked_workspace.mkdir()
    (linked_workspace / "scenarios").symlink_to(workspace / "scenarios")
    with pytest.raises(ValueError, match="must not be a link"):
        clone_scenario(original, linked_workspace, "linked-copy")


def test_pack_clone_creates_independent_anonymous_or_named_drafts(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    headers = {"X-EForge-Token": "secret"}
    with TestClient(create_app(_paths(tmp_path / "private"), "secret")) as client:
        item = next(
            entry
            for entry in client.get("/v1/bootstrap", headers=headers).json()["items"]
            if entry["kind"] == "industry_pack" and entry["name"] == "finance"
        )
        assert client.get("/v1/packs/publisher").status_code == 401
        assert client.get("/v1/packs/publisher", headers=headers).json()["configured"] is False
        route = f"/v1/packs/{item['id']}/clone"
        request = {"name": "finance-studio", "version": "1.0.0"}
        assert client.post(route, headers=headers, json=request).status_code == 200
        response = client.post(
            route,
            headers=headers,
            json={
                **request,
                "publisher": "studio-test",
                "publisher_display_name": "Studio Test",
            },
        )
        assert response.status_code == 200, response.text
        cloned = response.json()
        assert cloned["id"] != item["id"]
        assert cloned["kind"] == "industry_pack"
        assert cloned["name"] == "finance-studio"
        assert cloned["path"].startswith(str(workspace / ".eforge" / "artifacts" / "drafts"))
        manifest = Path(cloned["path"]).read_text(encoding="utf-8")
        assert "publisher: studio-test" in manifest
        assert "name: finance-studio" in manifest
        publisher = client.get("/v1/packs/publisher", headers=headers).json()
        assert publisher["configured"] is False
        assert client.post(route, headers=headers, json=request).status_code == 200


def test_scenario_two_draft_promotes_and_keeps_conversation(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "secret")
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        draft = client.post(
            "/v1/conversations",
            headers=headers,
            json={"draft_kind": "scenario", "name": "My-new-scenario"},
        ).json()
        assert draft["draft_name"] == "My-new-scenario"
        target = Path(draft["draft_path"])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            "scenario_version: '2.0'\nname: authored-two\nenvironment:\n  users: []\n  systems: []\n",
            encoding="utf-8",
        )
        client.post("/v1/library/refresh", headers=headers)
        snapshot = client.get("/v1/bootstrap", headers=headers).json()
        item = next(entry for entry in snapshot["items"] if entry["path"] == str(target))
        linked = next(entry for entry in snapshot["conversations"] if entry["id"] == draft["id"])
        assert item["version"] == "2.0"
        assert item["name"] == "authored-two"
        assert linked["item_id"] == item["id"]
        assert linked["draft_kind"] is None


@pytest.mark.parametrize("name", ["Scenario with spaces", "scenario.yaml", "bad/name", ""])
def test_scenario_draft_rejects_invalid_names_at_create_and_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(tmp_path / "workspace"))
    app = create_app(_paths(tmp_path / "private"), "secret")
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        invalid = client.post(
            "/v1/conversations", headers=headers, json={"draft_kind": "scenario", "name": name}
        )
        assert invalid.status_code == 422
        assert client.get("/v1/conversations", headers=headers).json() == []
        valid = client.post(
            "/v1/conversations",
            headers=headers,
            json={"draft_kind": "scenario", "name": "Valid-scenario_2"},
        ).json()
        route = f"/v1/conversations/{valid['id']}"
        assert client.patch(route, headers=headers, json={"draft_name": name}).status_code == 422
        assert app.state.studio.store.conversation(valid["id"]).draft_name == "Valid-scenario_2"


def test_checkpoint_setting_regeneration_and_incomplete_bundle_cleanup(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "short", valid=True)
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    paths = _paths(tmp_path / "private")
    app = create_app(paths, "secret")
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        settings = client.get("/v1/settings", headers=headers).json()
        assert settings["checkpoint_hours"] == 24
        settings["checkpoint_hours"] = 6
        assert client.put("/v1/settings", headers=headers, json=settings).status_code == 200
        assert SettingsStore(paths).load().checkpoint_hours == 6
        original = queue_studio_generation(
            app.state.studio.jobs, scenario, workspace, app.state.studio.settings
        )
        original.status = "stopped"
        app.state.studio.jobs.save_generation(original)
        (original.output_root / "partial.log").write_text("unfinished", encoding="utf-8")
        files = client.get(f"/v1/jobs/{original.id}/files", headers=headers)
        assert files.status_code == 200
        assert any(entry["path"] == "partial.log" for entry in files.json()["files"])
        download = client.get(f"/v1/jobs/{original.id}/files/partial.log", headers=headers)
        assert download.content == b"unfinished"
        rerun = client.post(f"/v1/jobs/{original.id}/regenerate", headers=headers)
        assert rerun.status_code == 200, rerun.text
        assert rerun.json()["id"] != original.id
        assert rerun.json()["output_root"] != str(original.output_root)
        assert rerun.json()["checkpoint_hours"] == 6
        assert scenario.is_file()
        deleted = client.delete(f"/v1/jobs/{original.id}/incomplete-bundle", headers=headers)
        assert deleted.status_code == 200, deleted.text
        assert not original.output_root.exists()
        assert scenario.is_file()
        assert original.id not in {
            job["id"] for job in client.get("/v1/jobs", headers=headers).json()
        }


def test_delete_incomplete_bundle_rejects_unowned_and_completed_outputs(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "safe", valid=True)
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "secret")
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        job = queue_studio_generation(
            app.state.studio.jobs, scenario, workspace, app.state.studio.settings
        )
        job.status = "stopped"
        app.state.studio.jobs.save_generation(job)
        marker = job.output_root / ".eforge-desktop-job.json"
        marker.unlink()
        assert (
            client.delete(f"/v1/jobs/{job.id}/incomplete-bundle", headers=headers).status_code
            == 409
        )
        assert job.output_root.exists()
        marker.write_text(json.dumps({"job_id": job.id}), encoding="utf-8")
        (job.output_root / "GENERATION_MANIFEST.json").write_text("{}", encoding="utf-8")
        assert (
            client.delete(f"/v1/jobs/{job.id}/incomplete-bundle", headers=headers).status_code
            == 409
        )
        assert job.output_root.exists()


@pytest.mark.parametrize("legacy_job", [False, True])
def test_resume_reports_only_current_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy_job: bool
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    original = tmp_path / "private" / "jobs" / "run-one.jsonl"
    original.parent.mkdir(parents=True)
    previous_attempt = _progress_line(2) + (
        '{"schema_version":1,"event":"phase_start","data":'
        '{"phase":"finalize","description":"Finalizing generation"}}\n'
    )
    original.write_text(previous_attempt, encoding="utf-8")
    job = GenerationJob(
        id="run-one",
        scenario=scenario,
        output_root=workspace / "runs" / "one",
        progress_file=original,
        log_file=tmp_path / "private" / "jobs" / "run-one.log",
        started_at=time.time(),
        status="paused",
        workspace=workspace,
    )
    (job.output_root / ".eforge-generation").mkdir(parents=True)
    monkeypatch.setattr(
        "evidenceforge.generation.checkpoints.store."
        "IncrementalCheckpointStore.recovery_index_entries",
        lambda self, read_only: ((1, "0" * 64),),
    )
    monkeypatch.setattr(
        "evidenceforge.desktop.jobs._start_process", lambda command, cwd, log_file: (99, 1.0)
    )
    monkeypatch.setattr(
        "evidenceforge.desktop.jobs._eforge_command", lambda settings: ["current-engine"]
    )
    job.command = ["previous-engine", "generate"]
    resume_generation(job, workspace, tmp_path / "private")
    assert job.command[0] == "current-engine"
    assert "--resume-policy" not in job.command
    assert job.progress_history == [original]
    if legacy_job:
        job.progress_history = []

    summary = job_summary(job.model_dump(mode="json"))
    assert summary["status"] == "running"
    assert summary["progress"]["phase"] == "Resuming"
    assert summary["progress"]["completed_hours"] == 0
    assert summary["progress"]["total_hours"] == 0
    job.progress_file.write_text('{"schema_version":1', encoding="utf-8")
    assert job_summary(job.model_dump(mode="json"))["progress"] == summary["progress"]

    initialize = '{"schema_version":1,"event":"phase_start","data":{"phase":"initialize"}}\n'
    job.progress_file.write_text(initialize, encoding="utf-8")
    progress = job_summary(job.model_dump(mode="json"))["progress"]
    assert progress["phase"] == "Initialize"
    assert progress["total_hours"] == 0

    # A tail checkpoint can finish the baseline without reporting an hour.
    baseline_end = '{"schema_version":1,"event":"phase_end","data":{"phase":"baseline"}}\n'
    job.progress_file.write_text(initialize + baseline_end, encoding="utf-8")
    progress = job_summary(job.model_dump(mode="json"))["progress"]
    assert progress["phase"] == "Baseline complete"
    assert progress["completed_hours"] == progress["total_hours"] == 4

    failure = '{"schema_version":1,"event":"phase_start","data":{"phase":"failure_cleanup"}}\n'
    job.progress_file.write_text(initialize + _progress_line(1) + failure, encoding="utf-8")
    progress = job_summary(job.model_dump(mode="json"))["progress"]
    assert progress["phase"] == "Failure Cleanup"
    assert progress["completed_hours"] == 1
    assert original.read_text(encoding="utf-8") == previous_attempt


def test_cold_snapshot_shares_compilation_and_replays_concurrent_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    headers = {"X-EForge-Token": "local-secret"}
    studio = app.state.studio
    studio.jobs.save_generation(
        GenerationJob(
            id="complete",
            scenario=scenario,
            output_root=workspace / "runs" / "complete",
            progress_file=tmp_path / "complete.jsonl",
            log_file=tmp_path / "complete.log",
            started_at=1,
            status="completed",
            workspace=workspace,
            source_sha256="different",
        )
    )
    started, release = Event(), Event()
    calls: list[Path] = []

    def compile_once(source: Path) -> tuple[str, str]:
        calls.append(source)
        started.set()
        assert release.wait(5)
        return "current", "generation"

    monkeypatch.setattr(studio, "_compile_content_identity", compile_once)
    with TestClient(app) as client, ThreadPoolExecutor(max_workers=2) as pool:
        assert "complete" in studio._progress_signatures
        first = pool.submit(client.get, "/v1/bootstrap", headers=headers)
        try:
            assert started.wait(5)
            retry = pool.submit(client.get, "/v1/bootstrap", headers=headers)
            assert client.get("/v1/health", headers=headers).json()["ready"] == "true"
            assert client.post("/v1/session/heartbeat", headers=headers).status_code == 200
            event = studio.store.publish("test", "test.updated", {})
        finally:
            release.set()
        initial = first.result(timeout=5).json()
        refreshed = retry.result(timeout=5).json()
        assert initial["seq"] < event.seq <= refreshed["seq"]
        assert initial["content_identities"] == refreshed["content_identities"]
        assert calls == [scenario]
        assert [entry["id"] for entry in initial["jobs"]] == ["complete"]
        events = client.get("/v1/events", headers=headers).json()
        assert not any(e["kind"] == "job.updated" and e["entity_id"] == "complete" for e in events)


def test_slow_background_progress_read_keeps_helper_responsive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    headers = {"X-EForge-Token": "local-secret"}
    started, release, timed_out = Event(), Event(), Event()

    def slow_read(payload: dict[str, Any]) -> dict[str, Any]:
        started.set()
        if not release.wait(5):
            timed_out.set()
        return job_summary(payload)

    monkeypatch.setattr("evidenceforge.studio.service.job_summary", slow_read)
    with TestClient(app) as client:
        app.state.studio.jobs.save_generation(
            GenerationJob(
                id="paused",
                scenario=scenario,
                output_root=workspace / "runs" / "paused",
                progress_file=tmp_path / "paused.jsonl",
                log_file=tmp_path / "paused.log",
                started_at=1,
                status="paused",
                workspace=workspace,
            )
        )
        try:
            assert started.wait(5)
            assert client.post("/v1/session/heartbeat", headers=headers).status_code == 200
            assert not timed_out.is_set()
        finally:
            release.set()


def test_progress_append_emits_job_update_without_status_change(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    headers = {"X-EForge-Token": "local-secret"}
    progress_file = tmp_path / "private" / "state" / "jobs" / "steady.jsonl"
    progress_file.parent.mkdir(parents=True)
    progress_file.write_text(_progress_line(1), encoding="utf-8")
    job = GenerationJob(
        id="steady",
        scenario=scenario,
        output_root=workspace / "runs" / "steady",
        progress_file=progress_file,
        log_file=progress_file.with_suffix(".log"),
        started_at=time.time(),
        status="paused",
        workspace=workspace,
    )
    with TestClient(app) as client:
        app.state.studio.jobs.save_generation(job)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            events = client.get("/v1/events", headers=headers).json()
            if any(
                event["kind"] == "job.updated" and event["entity_id"] == job.id for event in events
            ):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("Initial job event was not emitted")
        after = max(event["seq"] for event in events)
        progress_file.write_text(_progress_line(1) + _progress_line(2), encoding="utf-8")
        while time.monotonic() < deadline:
            updates = client.get(f"/v1/events?after={after}", headers=headers).json()
            if any(
                event["kind"] == "job.updated"
                and event["entity_id"] == job.id
                and event["payload"]["progress"]["completed_hours"] == 2
                for event in updates
            ):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("Progress append was not broadcast")
        assert app.state.studio.jobs.load_generations()[0].status == "paused"


def test_missing_checkpoint_is_stopped_and_resume_fails_once(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    headers = {"X-EForge-Token": "local-secret"}
    job = GenerationJob(
        id="no-checkpoint",
        scenario=scenario,
        output_root=workspace / "runs" / "no-checkpoint",
        progress_file=tmp_path / "private" / "state" / "jobs" / "no-checkpoint.jsonl",
        log_file=tmp_path / "private" / "state" / "jobs" / "no-checkpoint.log",
        started_at=time.time(),
        status="running",
        status_message="Pause requested",
        workspace=workspace,
    )
    (job.output_root / ".eforge-generation").mkdir(parents=True)
    with TestClient(app) as client:
        app.state.studio.jobs.save_generation(job)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            saved = app.state.studio.jobs.load_generations()[0]
            if saved.status == "stopped":
                break
            time.sleep(0.05)
        assert saved.status == "stopped"
        assert "resumable checkpoint" in saved.status_message
        response = client.post("/v1/jobs/resume", headers=headers, json={"generation_id": job.id})
        assert response.status_code == 409
        assert app.state.studio.intent.action == "open"
        assert saved.status == "stopped"
        assert "resumable checkpoint" in response.json()["detail"]
        assert not job.log_file.exists()


def test_resume_request_is_consumed_once(tmp_path: Path, monkeypatch: object) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    headers = {"X-EForge-Token": "local-secret"}
    job = GenerationJob(
        id="resumable",
        scenario=scenario,
        output_root=workspace / "runs" / "resumable",
        progress_file=tmp_path / "private" / "state" / "jobs" / "resumable.jsonl",
        log_file=tmp_path / "private" / "state" / "jobs" / "resumable.log",
        started_at=time.time(),
        status="paused",
        workspace=workspace,
    )
    (job.output_root / ".eforge-generation").mkdir(parents=True)
    monkeypatch.setattr(
        "evidenceforge.generation.checkpoints.store."
        "IncrementalCheckpointStore.recovery_index_entries",
        lambda self, read_only: ((1, "0" * 64),),
    )
    launches: list[list[str]] = []

    def fake_start(command: list[str], *, cwd: Path, log_file: Path) -> tuple[int, float]:
        launches.append(command)
        return 999999, 1.0

    monkeypatch.setattr("evidenceforge.desktop.jobs._start_process", fake_start)
    with TestClient(app) as client:
        app.state.studio.jobs.save_generation(job)
        assert (
            client.post(
                "/v1/jobs/resume", headers=headers, json={"generation_id": job.id}
            ).status_code
            == 200
        )
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and app.state.studio.intent.action != "open":
            time.sleep(0.05)
        assert app.state.studio.intent.action == "open"
        time.sleep(1)
        assert len(launches) == 1


def test_platform_paths_and_default_workspace_can_be_isolated(
    tmp_path: Path, monkeypatch: object
) -> None:
    monkeypatch.setenv("EFORGE_STUDIO_HOME", str(tmp_path / "private"))
    monkeypatch.setenv(
        "EFORGE_STUDIO_DEFAULT_WORKSPACE", str(tmp_path / "documents" / "EvidenceForge")
    )
    paths = studio_paths()
    assert paths.settings_file == tmp_path / "private" / "config" / "settings.json"
    assert paths.database_file == tmp_path / "private" / "data" / "studio.sqlite"
    assert default_workspace() == tmp_path / "documents" / "EvidenceForge"
    settings = StudioSettings()
    assert settings.workspace == default_workspace()
    SettingsStore(paths).save(settings)
    assert SettingsStore(paths).load() == settings


def test_windows_default_avoids_redirected_documents_and_preserves_saved_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", raising=False)
    monkeypatch.setattr("evidenceforge.studio.paths.sys.platform", "win32")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    synced = tmp_path / "OneDrive" / "Documents" / "EvidenceForge"
    monkeypatch.setattr("evidenceforge.studio.paths.user_documents_path", lambda: synced.parent)
    assert default_workspace() == tmp_path / "EvidenceForge"
    assert StudioSettings().workspace == tmp_path / "EvidenceForge"
    assert StudioSettings(workspace=synced).workspace == synced
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(synced))
    assert default_workspace() == synced


def test_linux_xdg_documents_and_private_directories(tmp_path: Path, monkeypatch: object) -> None:
    monkeypatch.delenv("EFORGE_STUDIO_HOME", raising=False)
    monkeypatch.delenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", raising=False)
    monkeypatch.setattr("evidenceforge.studio.paths.sys.platform", "linux")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    assert default_workspace() == Path.home() / "EvidenceForge"
    dirs = tmp_path / "config" / "user-dirs.dirs"
    dirs.parent.mkdir(parents=True)
    dirs.write_text(f'XDG_DOCUMENTS_DIR="{tmp_path}/my-documents"\n', encoding="utf-8")
    assert default_workspace() == tmp_path / "my-documents" / "EvidenceForge"
    paths = studio_paths()
    assert paths.settings_file == tmp_path / "config" / "evidenceforge" / "settings.json"
    assert paths.database_file == tmp_path / "data" / "evidenceforge" / "studio.sqlite"
    assert paths.logs == tmp_path / "state" / "evidenceforge"


def test_catalog_identity_and_organization_survive_rescan(tmp_path: Path) -> None:
    from evidenceforge.desktop.library import discover_scenarios

    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    scenario.write_text(
        scenario.read_text(encoding="utf-8") + "  hostname: SENSOR-ALPHA\n",
        encoding="utf-8",
    )
    source = discover_scenarios(workspace, [])[0]
    store = StudioStore(tmp_path / "private" / "studio.sqlite")
    try:
        first = store.upsert_item(workspace, "scenario", source)
        first.hidden = True
        first.folder = "Exercises"
        store.save_item(first)
        repeated = store.upsert_item(workspace, "scenario", source)
        assert repeated.id == first.id
        assert repeated.hidden
        assert repeated.folder == "Exercises"
        assert [item.id for item in store.search_items(workspace, "alpha")] == [first.id]
        assert [item.id for item in store.search_items(workspace, "yaml:sensor-alpha")] == [
            first.id
        ]
        assert store.search_items(workspace, "name:sensor-alpha") == []
        assert [item.id for item in store.search_items(workspace, '"SENSOR-ALPHA" alpha')] == [
            first.id
        ]
    finally:
        store.close()


def test_projects_group_scenarios_without_moving_files(tmp_path: Path, monkeypatch: object) -> None:
    workspace = tmp_path / "workspace"
    alpha = _scenario(workspace, "alpha")
    _scenario(workspace, "bravo")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    paths = _paths(tmp_path / "private")
    headers = {"X-EForge-Token": "secret"}
    app = create_app(paths, "secret")
    with TestClient(app) as client:
        items = {
            item["name"]: item
            for item in client.get("/v1/bootstrap", headers=headers).json()["items"]
        }
        created = client.post(
            "/v1/projects",
            headers=headers,
            json={"name": "  Incident response  ", "description": "Training cases"},
        )
        assert created.status_code == 200
        project_id = created.json()["id"]
        assert created.json()["name"] == "Incident response"
        draft = client.post(
            "/v1/conversations",
            headers=headers,
            json={"draft_kind": "scenario", "project_id": project_id},
        ).json()
        client.post(
            "/v1/views",
            headers=headers,
            json={"name": "Training cases", "project_id": project_id},
        )
        assert (
            client.post(
                "/v1/projects", headers=headers, json={"name": "INCIDENT RESPONSE"}
            ).status_code
            == 409
        )
        assert client.post("/v1/projects", headers=headers, json={"name": "   "}).status_code == 400
        assigned = client.patch(
            f"/v1/items/{items['alpha']['id']}", headers=headers, json={"project_id": project_id}
        )
        assert assigned.json()["project_id"] == project_id
        assert alpha.is_file()
        client.post("/v1/library/refresh", headers=headers)
        snapshot = client.get("/v1/bootstrap", headers=headers).json()
        assert {project["name"] for project in snapshot["projects"]} == {
            "Example Scenarios",
            "Incident response",
        }
        assert (
            next(
                project["id"]
                for project in snapshot["projects"]
                if project["name"] == "Incident response"
            )
            == project_id
        )
        assert (
            next(item for item in snapshot["items"] if item["name"] == "alpha")["project_id"]
            == project_id
        )
        assert (
            next(item for item in snapshot["items"] if item["name"] == "bravo")["project_id"]
            is None
        )
        renamed = client.patch(
            f"/v1/projects/{project_id}", headers=headers, json={"name": "Casework"}
        )
        assert renamed.json()["id"] == project_id
        assert renamed.json()["name"] == "Casework"
        assert (
            client.patch(
                f"/v1/items/{items['alpha']['id']}", headers=headers, json={"project_id": "missing"}
            ).status_code
            == 404
        )
        other_workspace = tmp_path / "other-workspace"
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(other_workspace)})
        assert client.get("/v1/projects", headers=headers).json() == []
        assert client.get("/v1/views", headers=headers).json() == []
        assert (
            client.patch(
                f"/v1/items/{items['alpha']['id']}",
                headers=headers,
                json={"project_id": project_id},
            ).status_code
            == 404
        )
        assert (
            client.patch(
                f"/v1/projects/{project_id}", headers=headers, json={"name": "Wrong workspace"}
            ).status_code
            == 404
        )
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(workspace)})
        removed = client.delete(f"/v1/projects/{project_id}", headers=headers)
        assert removed.json() == {"status": "deleted", "ungrouped": 2}
        saved_view = client.get("/v1/views", headers=headers).json()[0]
        assert saved_view["project_id"] is None
        assert saved_view["ungrouped"]
        assert (
            next(
                chat
                for chat in client.get("/v1/conversations", headers=headers).json()
                if chat["id"] == draft["id"]
            )["draft_project_id"]
            is None
        )
        assert [
            project["name"] for project in client.get("/v1/projects", headers=headers).json()
        ] == ["Example Scenarios"]
        assert (
            next(
                item
                for item in client.get("/v1/bootstrap", headers=headers).json()["items"]
                if item["name"] == "alpha"
            )["project_id"]
            is None
        )
        assert alpha.is_file()
    reopened = StudioStore(paths.database_file)
    try:
        assert [project.name for project in reopened.projects(workspace)] == ["Example Scenarios"]
        assert reopened.item(items["alpha"]["id"]).project_id is None
    finally:
        reopened.close()


def test_saved_views_are_scoped_to_workspace_and_can_be_recalled(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    paths = _paths(tmp_path / "private")
    headers = {"X-EForge-Token": "secret"}
    with TestClient(create_app(paths, "secret")) as client:
        project = client.post("/v1/projects", headers=headers, json={"name": "Training"}).json()
        view = {
            "name": "Active exercises",
            "expanded_groups": [project["id"], "ungrouped"],
            "kind": "scenario",
            "search": "yaml:domain-controller",
            "project_id": project["id"],
            "show_hidden": True,
        }
        assert client.post("/v1/views", json=view).status_code == 401
        created = client.post("/v1/views", headers=headers, json=view)
        assert created.status_code == 200
        assert created.json()["project_id"] == project["id"]
        assert created.json()["expanded_groups"] == [project["id"], "ungrouped"]
        assert client.get("/v1/bootstrap", headers=headers).json()["views"] == [created.json()]
        assert (
            client.post(
                "/v1/views", headers=headers, json={**view, "name": "active exercises"}
            ).status_code
            == 409
        )
        assert (
            client.post(
                "/v1/views",
                headers=headers,
                json={**view, "name": "Missing", "project_id": "missing"},
            ).status_code
            == 404
        )
        pack_view = client.post(
            "/v1/views", headers=headers, json={"name": "All environments", "kind": "packs"}
        )
        assert pack_view.status_code == 200
        assert pack_view.json()["kind"] == "packs"
        assert pack_view.json()["expanded_groups"] == []
        assert client.delete("/v1/views/All%20environments", headers=headers).status_code == 200
        other_workspace = tmp_path / "other-workspace"
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(other_workspace)})
        assert client.get("/v1/views", headers=headers).json() == []
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(workspace)})
        assert client.get("/v1/views", headers=headers).json() == [created.json()]
        assert client.delete("/v1/views/Active%20exercises", headers=headers).status_code == 200
        assert client.get("/v1/views", headers=headers).json() == []


def test_virtual_folders_organize_items_and_saved_views_without_moving_files(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    headers = {"X-EForge-Token": "secret"}
    with TestClient(create_app(_paths(tmp_path / "private"), "secret")) as client:
        item = client.get("/v1/bootstrap", headers=headers).json()["items"][0]
        assert (
            client.post("/v1/folders", headers=headers, json={"name": "../../bad"}).status_code
            == 400
        )
        assert client.post("/v1/folders", headers=headers, json={"name": " Training "}).json() == {
            "name": "Training"
        }
        assert (
            client.post("/v1/folders", headers=headers, json={"name": "training"}).status_code
            == 409
        )
        assert (
            client.patch(
                f"/v1/items/{item['id']}", headers=headers, json={"folder": "Training"}
            ).json()["folder"]
            == "Training"
        )
        assert (
            client.post(
                "/v1/views", headers=headers, json={"name": "Training work", "folder": "Training"}
            ).status_code
            == 200
        )
        renamed = client.patch("/v1/folders/Training", headers=headers, json={"name": "Active"})
        assert renamed.json() == {"name": "Active"}
        snapshot = client.get("/v1/bootstrap", headers=headers).json()
        assert snapshot["folders"] == ["Active"]
        assert snapshot["items"][0]["folder"] == "Active"
        assert snapshot["views"][0]["folder"] == "Active"
        assert scenario.is_file()
        assert client.delete("/v1/folders/Active", headers=headers).status_code == 200
        snapshot = client.get("/v1/bootstrap", headers=headers).json()
        assert snapshot["folders"] == []
        assert snapshot["items"][0]["folder"] is None
        assert snapshot["views"][0]["folder"] is None
        assert scenario.is_file()


def test_draft_conversation_links_authored_file_and_project(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    paths = _paths(tmp_path / "private")
    headers = {"X-EForge-Token": "secret"}
    app = create_app(paths, "secret")
    with TestClient(app) as client:
        project = client.post("/v1/projects", headers=headers, json={"name": "Casework"}).json()
        created = client.post(
            "/v1/conversations",
            headers=headers,
            json={"draft_kind": "scenario", "project_id": project["id"], "name": "New-case"},
        )
        assert created.status_code == 200, created.text
        draft = created.json()
        target = Path(draft["draft_path"])
        assert draft["item_id"] is not None
        assert draft["draft_project_id"] is None
        assert draft["draft_name"] == "New-case"
        assert target.is_relative_to(workspace / ".eforge/artifacts/drafts/scenario")
        assert target.is_file()
        assert (
            client.post(
                "/v1/conversations",
                headers=headers,
                json={"draft_kind": "scenario", "project_id": "missing"},
            ).status_code
            == 404
        )
        assert (
            client.post(
                "/v1/conversations",
                headers=headers,
                json={"draft_kind": "scenario", "item_id": "item"},
            ).status_code
            == 400
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            "name: new-case\nversion: '1.0'\nenvironment:\n  users: []\n  systems: []\n",
            encoding="utf-8",
        )
        active_draft = app.state.studio.store.conversation(draft["id"])
        active_draft.active = True
        app.state.studio.store.save_conversation(active_draft)
        client.post("/v1/library/refresh", headers=headers)
        assert app.state.studio.store.conversation(draft["id"]).item_id is not None
        active_draft.active = False
        app.state.studio.store.save_conversation(active_draft)
        client.post("/v1/library/refresh", headers=headers)
        snapshot = client.get("/v1/bootstrap", headers=headers).json()
        item = next(item for item in snapshot["items"] if item["path"] == str(target))
        linked = next(chat for chat in snapshot["conversations"] if chat["id"] == draft["id"])
        assert item["project_id"] == project["id"]
        assert linked["item_id"] == item["id"]
        assert linked["draft_kind"] is None
        assert linked["draft_path"] == str(target)
        client.post("/v1/library/refresh", headers=headers)
        assert client.get("/v1/conversations", headers=headers).json()[0]["item_id"] == item["id"]
        pack_draft = client.post(
            "/v1/conversations",
            headers=headers,
            json={"draft_kind": "industry_pack", "project_id": project["id"]},
        ).json()
        pack_path = Path(pack_draft["draft_path"])
        assert pack_path.is_relative_to(workspace / ".eforge" / "artifacts" / "drafts" / "industry")
        assert (pack_path.parent.parent / "draft.json").is_file()
        assert pack_draft["draft_project_id"] == project["id"]
        pack_path.write_text(
            pack_path.read_text().replace("description: ''", "description: Training")
        )
        client.post("/v1/library/refresh", headers=headers)
        pack_item = next(
            entry
            for entry in client.get("/v1/bootstrap", headers=headers).json()["items"]
            if entry["path"] == str(pack_path)
        )
        assert pack_item["kind"] == "industry_pack"
        assert pack_item["project_id"] == project["id"]
        assert (
            next(
                chat
                for chat in client.get("/v1/conversations", headers=headers).json()
                if chat["id"] == pack_draft["id"]
            )["item_id"]
            == pack_item["id"]
        )
    reopened = StudioStore(paths.database_file)
    try:
        assert reopened.conversation(draft["id"]).item_id == item["id"]
        assert reopened.item(item["id"]).project_id == project["id"]
    finally:
        reopened.close()


def test_validation_revision_is_stale_after_authored_yaml_changes(tmp_path: Path) -> None:
    from evidenceforge.desktop.library import discover_scenarios
    from evidenceforge.studio.service import ValidationResult

    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    store = StudioStore(tmp_path / "studio.sqlite")
    try:
        source = discover_scenarios(workspace, [])[0]
        original = store.upsert_item(workspace, "scenario", source)
        store.save_validation(
            original.id,
            original.source_sha256,
            ValidationResult(exit_code=0, report={"severity_counts": {"warning": 0}}),
        )
        scenario.write_text(
            scenario.read_text(encoding="utf-8") + "description: revised\n", encoding="utf-8"
        )
        updated = store.upsert_item(workspace, "scenario", discover_scenarios(workspace, [])[0])
        assert updated.id == original.id
        assert updated.source_sha256 != original.source_sha256
        assert (
            store.validations([updated.id])[updated.id]["source_sha256"] == original.source_sha256
        )
    finally:
        store.close()


def test_completed_evaluation_summary_restores_saved_scorecard(tmp_path: Path) -> None:
    result_file = tmp_path / "evaluation.json"
    result_file.write_text(
        json.dumps(
            {
                "scenario_name": "casework",
                "evaluated_at": "2026-09-30T16:00:00Z",
                "overall_score": 87.6,
                "acceptance_passed": True,
                "total_records": 12345,
            }
        ),
        encoding="utf-8",
    )
    job = EvaluationJob(
        id="evaluation-1",
        generation_id="generation-1",
        workspace=tmp_path,
        output_root=tmp_path / "run",
        result_file=result_file,
        log_file=tmp_path / "evaluation.log",
        command=[],
        created_at=1,
        status="completed",
    )
    summary = job_summary(json.loads(job.model_dump_json()))
    assert summary["scorecard"]["overall_score"] == 87.6
    assert summary["scorecard"]["acceptance_passed"] is True
    assert summary["scorecard"]["total_records"] == 12345
    result_file.write_text("not JSON", encoding="utf-8")
    assert job_summary(json.loads(job.model_dump_json()))["scorecard"]["error"]


def test_evaluation_api_rejects_duplicate_active_and_foreign_workspace_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "evaluation", valid=True)
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    monkeypatch.setattr("evidenceforge.studio.service.reconcile_jobs", lambda *_args: [])
    app = create_app(_paths(tmp_path / "private"), "secret")
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        studio = app.state.studio
        generation = queue_studio_generation(studio.jobs, scenario, workspace, studio.settings)
        generation.status = "completed"
        studio.jobs.save_generation(generation)
        first = client.post(
            "/v1/jobs/evaluations", headers=headers, json={"generation_id": generation.id}
        )
        assert first.status_code == 200
        second = client.post(
            "/v1/jobs/evaluations", headers=headers, json={"generation_id": generation.id}
        )
        assert second.status_code == 409
        assert "already queued" in second.json()["detail"]
        assert len(studio.jobs.load_evaluations()) == 1
        generation.workspace = tmp_path / "foreign"
        studio.jobs.save_generation(generation)
        foreign = client.post(
            "/v1/jobs/evaluations", headers=headers, json={"generation_id": generation.id}
        )
        assert foreign.status_code == 400


def test_scorecard_detail_reads_only_saved_workspace_evaluation(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    other_workspace = tmp_path / "other"
    paths = _paths(tmp_path / "private")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(paths, "secret")
    result_file = paths.state / "jobs" / "evaluation-1.json"
    result_file.parent.mkdir(parents=True, exist_ok=True)
    result_file.write_text(
        json.dumps(
            {
                "scenario_name": "casework",
                "evaluated_at": "2026-09-30T16:00:00Z",
                "overall_score": 87.6,
                "acceptance_passed": True,
                "total_records": 12345,
                "source_counts": {"zeek_conn": 321},
                "pillars": [
                    {
                        "number": 1,
                        "name": "Parseability",
                        "weight": 0.2,
                        "score": 92,
                        "supplementary": {
                            "macos_native_coverage": {"hosts": [{"hostname": "OLD-MAC"}]}
                        },
                        "sub_scores": [
                            {"name": "Schema", "key": "schema", "weight": 1, "score": 92}
                        ],
                    }
                ],
                "acceptance_criteria": [
                    {
                        "name": "Schema gate",
                        "pillar": "Parseability",
                        "sub_score_key": "schema",
                        "threshold": 80,
                        "actual": 92,
                        "passed": True,
                        "level": "hard",
                    }
                ],
                "flags": ["Review timestamps"],
            }
        ),
        encoding="utf-8",
    )
    job = EvaluationJob(
        id="evaluation-1",
        generation_id="generation-1",
        workspace=workspace,
        output_root=workspace / "run",
        result_file=result_file,
        log_file=paths.state / "jobs" / "evaluation-1.log",
        command=[],
        created_at=1,
        status="completed",
    )
    app.state.studio.store.save_job(job.id, workspace, "evaluation", job)
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        assert client.get("/v1/jobs/evaluation-1/scorecard").status_code == 401
        response = client.get("/v1/jobs/evaluation-1/scorecard", headers=headers)
        assert response.status_code == 200
        detail = response.json()
        assert "macos_hosts" not in detail
        assert detail["overall_score"] == 87.6
        assert detail["pillars"][0]["sub_scores"][0]["score"] == 92
        assert detail["pillars"][0]["sub_scores"][0]["rating"] == "passed"
        assert detail["acceptance_criteria"][0]["passed"] is True
        assert client.get("/v1/jobs/evaluation-1/report").status_code == 401
        raw = client.get("/v1/jobs/evaluation-1/report", headers=headers)
        assert raw.status_code == 200
        assert raw.content == result_file.read_bytes()
        assert raw.json()["pillars"][0]["supplementary"]["macos_native_coverage"] == {
            "hosts": [{"hostname": "OLD-MAC"}]
        }
        assert raw.headers["content-type"] == "application/json"
        partial = client.get(
            "/v1/jobs/evaluation-1/report", headers={**headers, "Range": "bytes=0-30"}
        )
        assert partial.status_code == 206
        assert partial.content == result_file.read_bytes()[:31]
        failed_report = json.loads(result_file.read_text(encoding="utf-8"))
        failed_report["overall_score"] = 92.3
        failed_report["acceptance_passed"] = False
        failed_report["acceptance_criteria"][0].update(
            actual=75, threshold=85, passed=False, applicable=True
        )
        result_file.write_text(json.dumps(failed_report), encoding="utf-8")
        detail = client.get("/v1/jobs/evaluation-1/scorecard", headers=headers).json()
        assert detail["overall_score"] == 92.3
        assert detail["acceptance_passed"] is False
        assert detail["acceptance_criteria"][0]["applicable"] is True
        assert detail["pillars"][0]["sub_scores"][0]["rating"] == "failed"
        failed_report["supplementary"] = {
            "ground_truth_agreement": {
                "score": 94.7,
                "correct": 10,
                "incorrect": 1,
                "expected_absences": 3,
                "coverage_gaps": 2,
                "actions": [{"correct": 10, "incorrect": 1}, {"correct": 0, "incorrect": 0}],
                "findings": [
                    {"intent_id": f"action-{index}", "rule": "missing_evidence"}
                    for index in range(25)
                ],
            }
        }
        result_file.write_text(json.dumps(failed_report), encoding="utf-8")
        agreement = client.get("/v1/jobs/evaluation-1/scorecard", headers=headers).json()[
            "ground_truth_agreement"
        ]
        assert agreement["score"] == 94.7 and agreement["actions_count"] == 2
        assert agreement["zero_check_actions"] == 1 and agreement["expected_absences"] == 3
        assert len(agreement["findings"]) == 25
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(other_workspace)})
        assert client.get("/v1/jobs/evaluation-1/report", headers=headers).status_code == 404
        assert client.get("/v1/jobs/evaluation-1/scorecard", headers=headers).status_code == 404
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(workspace)})
        result_file.write_text("invalid JSON", encoding="utf-8")
        assert client.get("/v1/jobs/evaluation-1/scorecard", headers=headers).status_code == 422
        assert client.get("/v1/jobs/evaluation-1/report", headers=headers).status_code == 422
        result_file.unlink()
        foreign = tmp_path / "foreign.json"
        foreign.write_text(json.dumps(failed_report), encoding="utf-8")
        result_file.symlink_to(foreign)
        assert client.get("/v1/jobs/evaluation-1/report", headers=headers).status_code == 404


def test_service_auth_workspace_chat_and_validation(tmp_path: Path, monkeypatch: object) -> None:
    workspace = tmp_path / "workspace"
    _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    with TestClient(app) as client:
        assert client.get("/v1/bootstrap").status_code == 401
        headers = {"X-EForge-Token": "local-secret"}
        snapshot = client.get("/v1/bootstrap", headers=headers).json()
        assert snapshot["settings"]["workspace"] == str(workspace)
        assert len([item for item in snapshot["items"] if item["kind"] == "scenario"]) == 1
        item_id = snapshot["items"][0]["id"]
        created = client.post("/v1/conversations", headers=headers, json={"item_id": item_id})
        assert created.status_code == 200
        assert created.json()["item_id"] == item_id
        assert (
            client.get("/v1/conversations", headers=headers).json()[0]["id"] == created.json()["id"]
        )
        wrong = client.post("/v1/validate", headers=headers, json={"scenario_id": "missing"})
        assert wrong.status_code == 404
        next_workspace = tmp_path / "other"
        switched = client.post(
            "/v1/workspaces/select", headers=headers, json={"path": str(next_workspace)}
        )
        assert switched.status_code == 200
        assert (next_workspace / "scenarios").is_dir()
        assert (next_workspace / "runs").is_dir()
        assert not [item for item in switched.json()["items"] if item["kind"] == "scenario"]


def test_conversation_controls_and_generation_capacity_persist(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "secret")
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        item_id = client.get("/v1/bootstrap", headers=headers).json()["items"][0]["id"]
        chat = client.post("/v1/conversations", headers=headers, json={"item_id": item_id}).json()
        renamed = client.patch(
            f"/v1/conversations/{chat['id']}", headers=headers, json={"title": "Timeline review"}
        )
        assert renamed.json()["title"] == "Timeline review"
        assert client.delete(f"/v1/conversations/{chat['id']}", headers=headers).status_code == 200
        assert client.get("/v1/conversations", headers=headers).json() == []
        settings = client.get("/v1/settings", headers=headers).json()
        settings["max_concurrent_generations"] = 1
        assert client.put("/v1/settings", headers=headers, json=settings).status_code == 200
    assert SettingsStore(_paths(tmp_path / "private")).load().max_concurrent_generations == 1


def test_answered_codex_requests_return_active_chat_to_working(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "secret")

    async def fake_respond(_request_id: str, _result: dict[str, object]) -> None:
        return None

    monkeypatch.setattr(app.state.studio.codex, "respond", fake_respond)
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        item_id = client.get("/v1/bootstrap", headers=headers).json()["items"][0]["id"]
        created = client.post(
            "/v1/conversations", headers=headers, json={"item_id": item_id}
        ).json()
        conversation = Conversation.model_validate(created)
        conversation.thread_id = "thread-alpha"
        conversation.active = True
        conversation.needs_attention = True
        app.state.studio.store.save_conversation(conversation)
        app.state.studio.pending_codex_requests = {
            "first": {
                "method": "item/tool/requestUserInput",
                "params": {"threadId": "thread-alpha"},
            },
            "second": {
                "method": "item/tool/requestUserInput",
                "params": {"threadId": "thread-alpha"},
            },
        }
        first = client.post(
            "/v1/codex/reply", headers=headers, json={"request_id": "first", "result": {}}
        )
        assert first.status_code == 200
        assert app.state.studio.store.conversation(conversation.id).needs_attention
        second = client.post(
            "/v1/codex/reply", headers=headers, json={"request_id": "second", "result": {}}
        )
        assert second.status_code == 200
        resumed = app.state.studio.store.conversation(conversation.id)
        assert resumed.active
        assert not resumed.needs_attention


def test_abandoned_chat_turns_do_not_count_after_restart_or_codex_disconnect(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "secret")
    studio = app.state.studio
    conversation = Conversation(
        workspace=workspace, thread_id="thread-alpha", active=True, needs_attention=True
    )
    studio.store.save_conversation(conversation)
    with TestClient(app) as client:
        snapshot = client.get("/v1/bootstrap", headers={"X-EForge-Token": "secret"}).json()
        assert not snapshot["conversations"][0]["active"]
        assert not snapshot["conversations"][0]["needs_attention"]

        conversation.active = True
        conversation.needs_attention = True
        studio.store.save_conversation(conversation)
        studio.pending_codex_requests["approval"] = {
            "method": "item/tool/requestUserInput",
            "params": {"threadId": "thread-alpha"},
        }
        asyncio.run(studio._codex_event("codex/disconnected", {}))
        recovered = studio.store.conversation(conversation.id)
        assert recovered is not None
        assert not recovered.active
        assert not recovered.needs_attention
        assert not studio.pending_codex_requests


def test_controller_holds_queued_generations_at_selected_capacity(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    store = StudioStore(tmp_path / "studio.sqlite")
    jobs = StudioJobStore(store, tmp_path / "state")
    starts: list[list[str]] = []

    def fake_start(command: list[str], *, cwd: Path, log_file: Path) -> tuple[int, float]:
        starts.append(command)
        return 1000 + len(starts), time.time()

    monkeypatch.setattr("evidenceforge.desktop.controller._start_process", fake_start)
    try:
        for number in range(3):
            jobs.save_generation(
                GenerationJob(
                    id=f"job-{number}",
                    scenario=scenario,
                    output_root=tmp_path / f"run-{number}",
                    progress_file=tmp_path / f"progress-{number}.jsonl",
                    log_file=tmp_path / f"job-{number}.log",
                    started_at=time.time(),
                    status="queued",
                    workspace=workspace,
                    command=["fake", str(number)],
                )
            )
        _worker_tick(
            jobs, ControlIntent(action="open", settings=AppSettings(max_concurrent_generations=1))
        )
        assert len(starts) == 1
        assert [job.status for job in jobs.load_generations()].count("queued") == 2
    finally:
        store.close()


def test_completed_bundle_export_keeps_runs_separate_and_includes_report(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    (scenario.parent / "ENVIRONMENT.md").write_text("Analyst context", encoding="utf-8")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "secret")
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        service = app.state.studio
        item_id = client.get("/v1/bootstrap", headers=headers).json()["items"][0]["id"]
        run = workspace / "runs" / "alpha" / "run-one"
        (run / "data").mkdir(parents=True)
        (run / "data" / "events.log").write_text("event\n", encoding="utf-8")
        (run / "GROUND_TRUTH.md").write_text("answer key", encoding="utf-8")
        (run / "RESOLVED_SCENARIO.yaml").write_text("name: alpha\n", encoding="utf-8")
        (run / "GENERATION_MANIFEST.json").write_text("{}", encoding="utf-8")
        generation = GenerationJob(
            id="generation-one",
            scenario=scenario,
            output_root=run,
            progress_file=tmp_path / "progress.jsonl",
            log_file=tmp_path / "generation.log",
            started_at=time.time(),
            status="completed",
            workspace=workspace,
            source_sha256=sha256(scenario.read_bytes()).hexdigest(),
        )
        service.jobs.save_generation(generation)
        report = tmp_path / "evaluation.json"
        report.write_text('{"score": 92}', encoding="utf-8")
        service.jobs.save_evaluation(
            EvaluationJob(
                id="evaluation-one",
                generation_id=generation.id,
                workspace=workspace,
                output_root=run,
                result_file=report,
                log_file=tmp_path / "evaluation.log",
                command=["fake"],
                created_at=time.time(),
                status="completed",
            )
        )
        response = client.get(f"/v1/items/{item_id}/bundles/{generation.id}.zip", headers=headers)
        assert response.status_code == 200
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            names = set(archive.namelist())
            assert "run/data/events.log" in names
            assert "run/GROUND_TRUTH.md" in names
            assert "run/RESOLVED_SCENARIO.yaml" in names
            assert "authored/scenario.yaml" in names
            assert "authored/ENVIRONMENT.md" in names
            assert "evaluations/evaluation-one.json" in names
        (run / "unsafe-link").symlink_to(scenario)
        assert (
            client.get(
                f"/v1/items/{item_id}/bundles/{generation.id}.zip", headers=headers
            ).status_code
            == 400
        )
        assert (
            client.get(f"/v1/items/{item_id}/bundles/other-run.zip", headers=headers).status_code
            == 404
        )


def test_two_generation_progress_streams_reconcile_independently(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    _scenario(workspace, "alpha", valid=True)
    _scenario(workspace, "bravo", valid=True)
    fake = tmp_path / "fake-eforge"
    fake.write_text(
        "#!" + sys.executable + "\n"
        "import json, pathlib, sys, time\n"
        "args = sys.argv\n"
        "progress = pathlib.Path(args[args.index('--progress-jsonl') + 1])\n"
        "output = pathlib.Path(args[args.index('--output') + 1])\n"
        "progress.parent.mkdir(parents=True, exist_ok=True)\n"
        "for completed in (1, 2):\n"
        "    with progress.open('a') as stream:\n"
        "        stream.write(json.dumps({'schema_version': 1, 'event': 'hour_progress', "
        "'data': {'completed_simulated_hours': completed, 'total_simulated_hours': 2, "
        "'hour': completed, 'total_hours': 2}}) + '\\n')\n"
        "    time.sleep(0.15)\n"
        "(output / 'GENERATION_MANIFEST.json').write_text('{}')\n",
        encoding="utf-8",
    )
    fake = prepare_script(fake, codex="codex" in fake.name)
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    monkeypatch.setenv("EFORGE_DESKTOP_EFORGE_BIN", str(fake))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    headers = {"X-EForge-Token": "local-secret"}
    with TestClient(app) as client:
        items = client.get("/v1/bootstrap", headers=headers).json()["items"]
        ids = [item["id"] for item in items if item["kind"] == "scenario"]
        assert len(ids) == 2
        created = [
            client.post("/v1/jobs/generations", headers=headers, json={"scenario_id": item_id})
            for item_id in ids
        ]
        assert all(response.status_code == 200 for response in created)
        assert created[0].json()["id"] != created[1].json()["id"]
        deadline = time.monotonic() + 8
        jobs: list[dict[str, object]] = []
        while time.monotonic() < deadline:
            jobs = client.get("/v1/jobs", headers=headers).json()
            if len(jobs) == 2 and all(job["status"] == "completed" for job in jobs):
                break
            time.sleep(0.1)
        assert len(jobs) == 2
        assert all(job["status"] == "completed" for job in jobs)
        assert all(job["progress"]["completed_hours"] == 2 for job in jobs)
        assert len({job["progress_file"] for job in jobs}) == 2
        assert all(
            Path(str(job["output_root"]), "GENERATION_MANIFEST.json").is_file() for job in jobs
        )
        events = client.get("/v1/events", headers=headers).json()
        assert any(event["kind"] == "job.updated" for event in events)


@pytest.mark.parametrize(
    "kind,skill",
    [
        ("scenario", "eforge-scenario"),
        ("industry_pack", "eforge-industry-pack"),
        ("organization_pack", "eforge-organization-pack"),
    ],
)
@pytest.mark.parametrize("cli_selection", ["source", "packaged", "configured", "environment"])
def test_codex_turn_uses_item_context_and_preserves_fast_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, skill: str, cli_selection: str
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    if kind != "scenario":
        scenario = workspace / ".eforge/packs/test" / kind / "pack.yaml"
        scenario.parent.mkdir(parents=True)
        scenario.write_text(f"name: alpha\ntype: {kind.removesuffix('_pack')}\nversion: 0.1.0\n")
    calls = tmp_path / "codex-calls.jsonl"
    fake = tmp_path / "fake-codex"
    fake.write_text(
        "#!" + sys.executable + "\n"
        "import json, sys\n"
        f"calls = open({str(calls)!r}, 'a', encoding='utf-8')\n"
        "for line in sys.stdin:\n"
        "    request = json.loads(line)\n"
        "    assert isinstance(request.get('params'), dict)\n"
        "    if 'id' not in request: continue\n"
        "    calls.write(json.dumps(request) + '\\n'); calls.flush()\n"
        "    method = request['method']\n"
        "    result = {}\n"
        "    if method == 'skills/list':\n"
        f"        result = {{'data': [{{'skills': [{{'name': {skill!r}, "
        f"'path': '/tmp/skills/{skill}/SKILL.md', 'enabled': True}}]}}]}}\n"
        "    elif method == 'config/read': result = {'layers': []}\n"
        "    elif method in ('thread/start', 'thread/resume'):\n"
        "        p = request['params']; ro = p['sandbox'] == 'read-only'\n"
        "        result = {'thread': {'id': 'thread-alpha'}, 'cwd': p['cwd'], "
        "'approvalPolicy': 'never', 'sandbox': {'type': 'readOnly' if ro else 'workspaceWrite', "
        "'writableRoots': [r for r in p['config']['sandbox_workspace_write']['writable_roots'] "
        "if r != p['cwd']], 'networkAccess': False, 'excludeTmpdirEnvVar': True, "
        "'excludeSlashTmp': True}}\n"
        "    elif method == 'thread/read': result = {'thread': {'turns': []}}\n"
        "    elif method == 'model/list': result = {'data': [{'id': 'test-model', 'isDefault': True}]}\n"
        "    elif method == 'account/read': result = {'account': {'type': 'chatgpt'}}\n"
        "    if method == 'turn/start':\n"
        "        print(json.dumps({'method': 'turn/completed', 'params': "
        "{'threadId': 'thread-alpha', 'turn': {'status': 'completed'}}}), flush=True)\n"
        "        result = {'turn': {'id': 'turn-alpha', 'status': 'completed'}}\n"
        "    print(json.dumps({'id': request['id'], 'result': result}), flush=True)\n",
        encoding="utf-8",
    )
    fake = prepare_script(fake, codex="codex" in fake.name)
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    monkeypatch.setenv("EFORGE_DESKTOP_CODEX_BIN", str(fake))
    monkeypatch.delenv("EFORGE_DESKTOP_EFORGE_BIN", raising=False)
    monkeypatch.delenv("EFORGE_STUDIO_RUNTIME_ROOT", raising=False)
    if cli_selection == "packaged":
        monkeypatch.setattr(
            "evidenceforge.studio.author_tools.runtime_root", lambda: tmp_path / "Private runtime ü"
        )
    elif cli_selection == "environment":
        monkeypatch.setenv("EFORGE_DESKTOP_EFORGE_BIN", str(tmp_path / "Selected CLI ü/eforge"))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    if cli_selection == "configured":
        app.state.studio.settings.eforge_path = tmp_path / "Configured CLI ü/eforge"
    selected_cli = _eforge_command(AppSettings(eforge_path=app.state.studio.settings.eforge_path))
    headers = {"X-EForge-Token": "local-secret"}
    with TestClient(app) as client:
        item_id = next(
            item["id"]
            for item in client.get("/v1/bootstrap", headers=headers).json()["items"]
            if item["path"] == str(scenario)
        )
        chat = client.post("/v1/conversations", headers=headers, json={"item_id": item_id}).json()
        response = client.post(
            f"/v1/conversations/{chat['id']}/turns",
            headers=headers,
            json={"text": "Validate this scenario"},
        )
        assert response.status_code == 200, response.text
        assert response.json()["active"] is False
        assert response.json()["turn_id"] == "turn-alpha"
        assert response.json()["delivery"] == "confirmed"
        assert (
            client.get(f"/v1/conversations/{chat['id']}/history", headers=headers).status_code
            == 200
        )
        if kind == "scenario":
            # The next turn must receive a changed selection, without adding it to
            # the user's visible message or restarting the conversation.
            configured = client.post(
                f"/v1/scenarios/{item_id}/configuration",
                headers=headers,
                json={"scenario_enabled": True},
            )
            assert configured.status_code == 200, configured.text
            selected_context = configured.json()["context_path"]
            # The same native thread must acquire the active Studio CLI on resume.
            monkeypatch.setenv(
                "EFORGE_DESKTOP_EFORGE_BIN", str(tmp_path / "replacement" / "eforge")
            )
            resumed_cli = _eforge_command()
            follow_up = client.post(
                f"/v1/conversations/{chat['id']}/turns",
                headers=headers,
                json={"text": "Check the updated configuration"},
            )
            assert follow_up.status_code == 200, follow_up.text
    records = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]
    started = next(record for record in records if record["method"] == "thread/start")
    assert str(scenario) in started["params"]["developerInstructions"]
    server = started["params"]["config"]["mcp_servers"]["eforge_studio"]
    assert server["args"][-len(selected_cli) :] == selected_cli
    assert str(scenario) in server["args"]
    if cli_selection == "packaged":
        assert server["env"]["EFORGE_STUDIO_RUNTIME_ROOT"] == str(tmp_path / "Private runtime ü")
    assert "current_cli" in started["params"]["developerInstructions"]
    assert "pack list --json --project-root" in started["params"]["developerInstructions"]
    assert "pack drafts --json --project-root" in started["params"]["developerInstructions"]
    assert str(workspace) in started["params"]["developerInstructions"]
    if kind == "scenario":
        assert "info project_root --json" in started["params"]["developerInstructions"]
        assert "info configuration_context" not in started["params"]["developerInstructions"]
    assert (
        "Do not substitute an eforge executable found on PATH"
        in started["params"]["developerInstructions"]
    )
    turn = next(record for record in records if record["method"] == "turn/start")
    if kind == "scenario":
        resumed = next(record for record in records if record["method"] == "thread/resume")
        assert resumed["params"]["threadId"] == "thread-alpha"
        assert "--context" in resumed["params"]["developerInstructions"]
        assert selected_context in resumed["params"]["developerInstructions"]
        assert (
            resumed["params"]["config"]["mcp_servers"]["eforge_studio"]["args"][-len(resumed_cli) :]
            == resumed_cli
        )
        turns = [record for record in records if record["method"] == "turn/start"]
        assert (
            "validate_active_scenario"
            in turns[-1]["params"]["additionalContext"]["eforge_studio"]["value"]
        )
        assert turns[-1]["params"]["input"] == [
            {"type": "text", "text": "Check the updated configuration"}
        ]
    else:
        assert "thread/resume" not in [record["method"] for record in records]
    assert turn["params"]["input"][0] == {"type": "text", "text": "Validate this scenario"}
    assert turn["params"]["input"][1]["name"] == skill
    assert turn["params"]["summary"] == "auto"


def test_uncertain_codex_turn_preserves_attempt_without_overwriting_fast_completion(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    studio = app.state.studio
    headers = {"X-EForge-Token": "local-secret"}

    async def fake_call(method: str, params: dict[str, object], *, timeout: float = 30) -> dict:
        if method == "model/list":
            return {"data": [{"id": "test-model", "isDefault": True}]}
        if method == "config/read":
            return {"layers": []}
        if method in {"thread/start", "thread/resume"}:
            return {
                "thread": {"id": params.get("threadId", "new")},
                "cwd": params["cwd"],
                "approvalPolicy": "never",
                "sandbox": {"type": "readOnly", "networkAccess": False},
            }
        if method == "turn/start":
            if params["threadId"] == "fast-completion":
                await studio._codex_event(
                    "turn/completed",
                    {"threadId": "fast-completion", "turn": {"status": "completed"}},
                )
            raise CodexTimeoutError("Codex did not answer turn/start")
        return {"thread": {"status": {"type": "active"}, "turns": []}}

    monkeypatch.setattr(studio.codex, "call", fake_call)
    with TestClient(app) as client:
        item_id = next(
            item["id"]
            for item in client.get("/v1/bootstrap", headers=headers).json()["items"]
            if item["kind"] == "scenario"
        )
        for thread_id, expected_active in (("uncertain", True), ("fast-completion", False)):
            created = client.post(
                "/v1/conversations", headers=headers, json={"item_id": item_id}
            ).json()
            chat = studio.store.conversation(created["id"])
            assert chat is not None
            chat.thread_id = thread_id
            studio.store.save_conversation(chat)
            response = client.post(
                f"/v1/conversations/{chat.id}/turns",
                headers=headers,
                json={"text": "Check the current scenario"},
            )
            assert response.status_code == 200, response.text
            assert response.json()["delivery"] == "uncertain"
            assert response.json()["active"] is expected_active
            assert studio.store.conversation(chat.id).active is expected_active


def test_signed_out_codex_stays_available_for_login(tmp_path: Path, monkeypatch: object) -> None:
    workspace = tmp_path / "workspace"
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    studio = app.state.studio
    calls: list[str] = []

    async def fake_call(method: str, _params: dict[str, object], *, timeout: float = 30) -> dict:
        if method == "thread/loaded/list":
            return {"data": []}
        calls.append(method)
        if method == "account/read":
            return {"account": None}
        raise AssertionError(f"Signed-out status should not call {method}")

    monkeypatch.setattr(studio.codex, "call", fake_call)
    with TestClient(app) as client:
        response = client.get("/v1/codex/status", headers={"X-EForge-Token": "local-secret"})
        assert response.status_code == 200
        assert response.json()["available"] is True
        assert response.json()["account_ready"] is False
        assert response.json()["models"] == {"data": []}
        assert calls and set(calls) == {"account/read"}
        assert studio.codex_health.availability == "unavailable"
        assert studio.codex_health.account_label == "Signed out"


@pytest.mark.parametrize("legacy_pending", [False, True])
def test_new_draft_turn_uses_its_target_path_and_authoring_skill(
    tmp_path: Path, monkeypatch: object, legacy_pending: bool
) -> None:
    workspace = tmp_path / "workspace"
    calls = tmp_path / "codex-calls.jsonl"
    fake = tmp_path / "fake-codex"
    fake.write_text(
        "#!" + sys.executable + "\n"
        "import json, sys\n"
        f"calls = open({str(calls)!r}, 'a', encoding='utf-8')\n"
        "for line in sys.stdin:\n"
        "    request = json.loads(line)\n"
        "    if 'id' not in request: continue\n"
        "    calls.write(json.dumps(request) + '\\n'); calls.flush()\n"
        "    method = request['method']\n"
        "    result = {}\n"
        "    if method == 'skills/list':\n"
        "        result = {'data': [{'skills': [{'name': 'eforge-scenario', "
        "'path': '/tmp/skills/eforge-scenario/SKILL.md', 'enabled': True}]}]}\n"
        "    elif method == 'config/read': result = {'layers': []}\n"
        "    elif method in ('thread/start', 'thread/resume'):\n"
        "        p = request['params']; ro = p['sandbox'] == 'read-only'\n"
        "        result = {'thread': {'id': 'thread-draft'}, 'cwd': p['cwd'], "
        "'approvalPolicy': 'never', 'sandbox': {'type': 'readOnly' if ro else 'workspaceWrite', "
        "'writableRoots': [r for r in p['config']['sandbox_workspace_write']['writable_roots'] "
        "if r != p['cwd']], 'networkAccess': False, 'excludeTmpdirEnvVar': True, "
        "'excludeSlashTmp': True}}\n"
        "    elif method == 'model/list': result = {'data': [{'id': 'test-model', 'isDefault': True}]}\n"
        "    elif method == 'thread/read': result = {'thread': {'turns': []}}\n"
        "    if method == 'turn/start':\n"
        "        print(json.dumps({'method': 'turn/completed', 'params': "
        "{'threadId': 'thread-draft', 'turn': {'status': 'completed'}}}), flush=True)\n"
        "    print(json.dumps({'id': request['id'], 'result': result}), flush=True)\n",
        encoding="utf-8",
    )
    fake = prepare_script(fake, codex="codex" in fake.name)
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    monkeypatch.setenv("EFORGE_DESKTOP_CODEX_BIN", str(fake))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    headers = {"X-EForge-Token": "local-secret"}
    with TestClient(app) as client:
        if legacy_pending:
            pending = Conversation(
                workspace=workspace,
                draft_kind="scenario",
                draft_name="preview-draft",
                draft_path=workspace / "scenarios/studio-preview/scenario.yaml",
            )
            app.state.studio.store.save_conversation(pending)
            draft = json.loads(pending.model_dump_json())
        else:
            draft = client.post(
                "/v1/conversations", headers=headers, json={"draft_kind": "scenario"}
            ).json()
        response = client.post(
            f"/v1/conversations/{draft['id']}/turns",
            headers=headers,
            json={"text": "Create a branch office investigation"},
        )
        assert response.status_code == 200, response.text
        assert response.json()["active"] is False
        draft = json.loads(app.state.studio.store.conversation(draft["id"]).model_dump_json())
        assert Path(draft["draft_path"]).is_file()
        assert Path(draft["draft_path"]).is_relative_to(
            workspace / ".eforge/artifacts/drafts/scenario"
        )
        resumed = client.post(
            f"/v1/conversations/{draft['id']}/turns",
            headers=headers,
            json={"text": "Review this draft"},
        )
        assert resumed.status_code == 200, resumed.text
    records = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]
    started = next(record for record in records if record["method"] == "thread/start")
    assert draft["draft_path"] in started["params"]["developerInstructions"]
    assert "Do not run new-draft again" in started["params"]["developerInstructions"]
    resumed = next(record for record in records if record["method"] == "thread/resume")
    assert draft["draft_path"] in resumed["params"]["developerInstructions"]
    assert "Do not run new-draft" in resumed["params"]["developerInstructions"]
    turn = next(record for record in records if record["method"] == "turn/start")
    assert turn["params"]["input"][1]["name"] == "eforge-scenario"
    assert turn["params"]["summary"] == "auto"


def test_close_conflict_and_paused_reopen_require_explicit_resume(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    headers = {"X-EForge-Token": "local-secret"}
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(10)"], start_new_session=True
    )
    try:
        with TestClient(app) as client:
            settings = client.get("/v1/settings", headers=headers).json()
            settings["quit"]["action"] = "pause"
            client.put("/v1/settings", headers=headers, json=settings)
            job = GenerationJob(
                id="older-no-checkpoints",
                scenario=scenario,
                output_root=workspace / "runs" / "older",
                progress_file=tmp_path / "progress.jsonl",
                log_file=tmp_path / "generation.log",
                pid=process.pid,
                process_created_at=psutil.Process(process.pid).create_time(),
                started_at=time.time(),
                status="running",
                workspace=workspace,
                checkpoint_hours=0,
            )
            app.state.studio.jobs.save_generation(job)
            conflict = client.post("/v1/session/close", headers=headers)
            assert conflict.status_code == 409
            assert conflict.json()["detail"]["job_ids"] == [job.id]
            resolved = client.post(
                "/v1/session/close",
                headers=headers,
                json={"generation_exceptions": {job.id: "continue"}},
            )
            assert resolved.status_code == 200
            assert app.state.studio.intent.generation_exceptions[job.id] == "continue"
            client.post("/v1/session/open", headers=headers)
            assert app.state.studio.intent.action == "pause"
            response = client.post(
                "/v1/jobs/resume", headers=headers, json={"generation_id": job.id}
            )
            assert response.status_code == 409
            assert app.state.studio.intent.action == "pause"
    finally:
        process.terminate()
        process.wait(timeout=5)


def test_delete_on_quit_requires_confirmation_and_cors_is_narrow(
    tmp_path: Path, monkeypatch: object
) -> None:
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(tmp_path / "workspace"))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    headers = {"X-EForge-Token": "local-secret"}
    with TestClient(app) as client:
        preflight = client.options(
            "/v1/bootstrap",
            headers={
                "Origin": "tauri://localhost",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "X-EForge-Token",
            },
        )
        assert preflight.headers["access-control-allow-origin"] == "tauri://localhost"
        settings = client.get("/v1/settings", headers=headers).json()
        settings["quit"]["action"] = "kill"
        settings["quit"]["kill_incomplete_bundles"] = "delete"
        client.put("/v1/settings", headers=headers, json=settings)
        assert client.post("/v1/session/close", headers=headers).status_code == 409
        assert (
            client.post(
                "/v1/session/close", headers=headers, json={"confirm_delete": True}
            ).status_code
            == 200
        )


def test_authoring_quit_choice_is_durable_and_stop_does_not_block_close(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "local-secret")
    studio = app.state.studio
    interrupted = Event()
    release_interrupt = Event()
    interrupt_finished = Event()
    calls: list[str] = []

    async def fake_call(
        method: str, _params: dict[str, object], *, timeout: float = 30
    ) -> dict[str, object]:
        calls.append(method)
        if method == "turn/interrupt":
            assert _params == {"threadId": "active-turn", "turnId": "turn-to-stop"}
            interrupted.set()
            # Hold the interrupt open until the test has seen close return, so the
            # assertion proves close does not await it on any runner speed.
            await asyncio.to_thread(release_interrupt.wait, 10)
            interrupt_finished.set()
        if method == "thread/read":
            return {"thread": {"status": {"type": "active"}}}
        return {"data": []}

    monkeypatch.setattr(studio.codex, "call", fake_call)
    headers = {"X-EForge-Token": "local-secret"}
    with TestClient(app) as client:
        active_chat = Conversation(workspace=workspace, thread_id="active-turn", active=True)
        studio.store.save_conversation(active_chat)
        studio.chat.bind_turn(active_chat, {"id": "turn-to-stop", "status": "inProgress"})
        response = client.post("/v1/session/close", headers=headers)
        assert response.status_code == 200
        assert not interrupt_finished.is_set()
        assert studio.store.load_control()["authoring_turns"] == "stop"
        assert interrupted.wait(timeout=2)
        release_interrupt.set()
        assert interrupt_finished.wait(timeout=5)
        client.post("/v1/session/open", headers=headers)

        calls.clear()
        settings = client.get("/v1/settings", headers=headers).json()
        settings["quit"]["authoring_turns"] = "finish"
        assert client.put("/v1/settings", headers=headers, json=settings).status_code == 200
        response = client.post("/v1/session/close", headers=headers)
        assert response.status_code == 200
        assert studio.store.load_control()["authoring_turns"] == "finish"
        time.sleep(0.1)
        assert "turn/interrupt" not in calls


def test_codex_health_reports_stall_and_recovers(tmp_path: Path, monkeypatch: object) -> None:
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(tmp_path / "workspace"))
    studio = StudioService(_paths(tmp_path / "private"), "secret")
    probes = 0

    async def probe(
        method: str, params: dict[str, object] | None = None, *, timeout: float = 30
    ) -> dict[str, object]:
        nonlocal probes
        if method == "account/read":
            return {"account": None}
        assert method == "thread/loaded/list"
        assert params == {}
        probes += 1
        if probes == 1:
            raise CodexTimeoutError("Codex did not answer the health probe")
        return {"data": []}

    monkeypatch.setattr(studio.codex, "call", probe)

    async def exercise() -> None:
        await studio.check_codex_health()
        assert studio.codex_health.state == "stalled"
        await studio.check_codex_health()
        assert studio.codex_health.state == "connected"

    try:
        asyncio.run(exercise())
    finally:
        studio.store.close()


@pytest.mark.parametrize(
    ("account", "models", "failure", "availability", "label"),
    [
        (None, [], None, "unavailable", "Signed out"),
        (
            {"type": "chatgpt", "email": "author@example.com"},
            [{}],
            None,
            "ready",
            "author@example.com",
        ),
        ({"type": "apiKey"}, [{}], None, "ready", "API key authentication"),
        ({"type": "amazonBedrock"}, [{}], None, "ready", "Amazon Bedrock"),
        ({"type": "chatgpt"}, [], None, "unavailable", "ChatGPT account"),
        ({"type": "chatgpt"}, [], "timeout", "unavailable", "ChatGPT account"),
        ({"type": "chatgpt"}, [], "rejected", "unavailable", "ChatGPT account"),
        ({"type": "chatgpt"}, [{}], "skills-rejected", "unavailable", "ChatGPT account"),
        ({"type": "chatgpt"}, [], "disconnected", "disconnected", None),
    ],
)
def test_codex_work_availability_requires_account_and_models(
    tmp_path: Path,
    monkeypatch: object,
    account: dict[str, str] | None,
    models: list[dict[str, object]],
    failure: str | None,
    availability: str,
    label: str | None,
) -> None:
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(tmp_path / "workspace"))
    studio = StudioService(_paths(tmp_path / "private"), "secret")
    calls: list[str] = []
    health_events: list[dict[str, object]] = []

    async def probe(
        method: str, params: dict[str, object] | None = None, *, timeout: float = 30
    ) -> dict[str, object]:
        assert timeout == 5
        calls.append(method)
        if method == "thread/loaded/list":
            return {"data": []}
        if method == "account/read":
            assert params == {"refreshToken": False}
            return {"account": account, "credentials": "must-not-enter-health-events"}
        if method == "skills/list":
            if failure == "skills-rejected":
                raise CodexUnavailableError("Codex could not discover tools")
            return {"data": []}
        assert method == "model/list"
        if failure == "timeout":
            raise CodexTimeoutError("Codex model discovery timed out")
        if failure == "rejected":
            raise CodexUnavailableError("Codex rejected model discovery")
        if failure == "disconnected":
            raise CodexDisconnectedError("Codex process exited")
        return {"data": models}

    async def emit(entity_id: str, kind: str, payload: dict[str, object]) -> None:
        assert entity_id == "codex" and kind == "codex.health"
        health_events.append(payload)

    monkeypatch.setattr(studio.codex, "call", probe)
    monkeypatch.setattr(studio, "emit", emit)
    try:
        assert studio.codex_health.availability == "disconnected"
        asyncio.run(studio.check_codex_health())
        assert studio.codex_health.availability == availability
        assert studio.codex_health.account_label == label
        assert "credentials" not in studio.codex_health.model_dump()
        assert "must-not-enter-health-events" not in studio.codex_health.model_dump_json()
        if availability != "ready":
            assert all(event["availability"] != "ready" for event in health_events)
        if account is None:
            assert "model/list" not in calls
        if failure == "timeout":
            assert studio.codex_health.state == "stalled"
        elif failure == "disconnected":
            assert studio.codex_health.state == "disconnected"
        else:
            assert studio.codex_health.state == "connected"
    finally:
        studio.store.close()


def test_codex_availability_tracks_login_logout_stall_and_disconnect_without_heartbeat_noise(
    tmp_path: Path, monkeypatch: object
) -> None:
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(tmp_path / "workspace"))
    studio = StudioService(_paths(tmp_path / "private"), "secret")
    signed_in = False
    failure: CodexUnavailableError | None = None
    health_events: list[dict[str, object]] = []

    async def probe(
        method: str, params: dict[str, object] | None = None, *, timeout: float = 30
    ) -> dict[str, object]:
        if failure:
            raise failure
        if method == "account/read":
            return {"account": {"type": "apiKey"} if signed_in else None}
        return {"data": [{"id": "test-model"}]}

    async def emit(entity_id: str, kind: str, payload: dict[str, object]) -> None:
        assert entity_id == "codex" and kind == "codex.health"
        health_events.append(payload)

    monkeypatch.setattr(studio.codex, "call", probe)
    monkeypatch.setattr(studio, "emit", emit)

    async def exercise() -> None:
        nonlocal signed_in, failure
        await studio.check_codex_health()
        assert studio.codex_health.availability == "unavailable"
        signed_out_events = len(health_events)
        await studio.check_codex_health()
        assert len(health_events) == signed_out_events
        signed_in = True
        await studio.check_codex_health()
        assert studio.codex_health.availability == "ready"
        ready_events = len(health_events)
        await studio.check_codex_health()
        assert len(health_events) == ready_events
        failure = CodexTimeoutError("Codex stopped responding")
        await studio.check_codex_health()
        assert studio.codex_health.availability == "unavailable"
        assert studio.codex_health.account_label == "API key authentication"
        failure = None
        await studio.check_codex_health()
        assert studio.codex_health.availability == "ready"
        signed_in = False
        await studio.check_codex_health()
        assert studio.codex_health.availability == "unavailable"
        failure = CodexDisconnectedError("Codex exited")
        await studio.check_codex_health()
        assert studio.codex_health.availability == "disconnected"
        assert studio.codex_health.account_label is None

    try:
        asyncio.run(exercise())
    finally:
        studio.store.close()


def test_codex_login_keeps_existing_flow_and_logout_updates_live_health(
    tmp_path: Path, monkeypatch: object
) -> None:
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(tmp_path / "workspace"))
    app = create_app(_paths(tmp_path / "private"), "secret")
    studio = app.state.studio
    signed_in = True
    login_params: list[dict[str, object]] = []

    async def call(
        method: str, params: dict[str, object] | None = None, *, timeout: float = 30
    ) -> dict[str, object]:
        nonlocal signed_in
        if method == "account/read":
            return {
                "account": {"type": "chatgpt", "email": "author@example.com"} if signed_in else None
            }
        if method == "account/login/start":
            assert params is not None
            login_params.append(params)
            return {"authUrl": "https://example.com/login"}
        if method == "account/logout":
            signed_in = False
            return {}
        return {"data": [{"id": "test-model"}]}

    monkeypatch.setattr(studio.codex, "call", call)
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        status = client.get("/v1/codex/status", headers=headers)
        assert status.json()["account_ready"] is True
        assert studio.codex_health.availability == "ready"
        login = client.post("/v1/codex/account/login", headers=headers)
        assert login.status_code == 200
        assert login.json()["authUrl"] == "https://example.com/login"
        assert login_params == [
            {"type": "chatgpt", "useHostedLoginSuccessPage": True, "appBrand": "codex"}
        ]
        assert client.post("/v1/codex/account/logout", headers=headers).status_code == 200
        assert studio.codex_health.availability == "unavailable"
        assert studio.codex_health.account_label == "Signed out"
        assert (
            client.get("/v1/bootstrap", headers=headers).json()["codex_health"]["availability"]
            == "unavailable"
        )


def test_codex_transport_distinguishes_rejection_timeout_and_process_exit(tmp_path: Path) -> None:
    fake = tmp_path / "fake-codex"
    fake.write_text(
        "#!" + sys.executable + "\n"
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    request = json.loads(line)\n"
        "    if 'id' not in request: continue\n"
        "    method = request.get('method')\n"
        "    if method == 'exit': sys.exit(0)\n"
        "    if method == 'hang': continue\n"
        "    reply = {'id': request['id'], 'result': {}}\n"
        "    if method == 'reject':\n"
        "        reply = {'id': request['id'], 'error': {'message': 'Request rejected'}}\n"
        "    print(json.dumps(reply), flush=True)\n",
        encoding="utf-8",
    )
    fake = prepare_script(fake, codex="codex" in fake.name)

    async def event(method: str, params: dict[str, object]) -> None:
        pass

    async def request(request_id: int | str, method: str, params: dict[str, object]) -> None:
        pass

    async def exercise() -> None:
        client = CodexClient(fake, event, request)
        try:
            with pytest.raises(CodexUnavailableError) as rejected:
                await client.call("reject")
            assert not isinstance(rejected.value, CodexDisconnectedError)
            assert client.connected
            with pytest.raises(CodexTimeoutError):
                await client.call("hang", timeout=0.05)
            assert client.connected
            with pytest.raises(CodexDisconnectedError):
                await client.call("exit")
            assert not client.connected
        finally:
            await client.stop()

    asyncio.run(exercise())


def test_completed_codex_history_clears_stale_interruption_note(
    tmp_path: Path, monkeypatch: object
) -> None:
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(tmp_path / "workspace"))
    studio = StudioService(_paths(tmp_path / "private"), "secret")
    conversation = Conversation(
        workspace=studio.settings.workspace,
        thread_id="saved-thread",
        connection_note="Studio restarted before this turn finished",
    )
    studio.store.save_conversation(conversation)
    try:
        asyncio.run(
            studio.reconcile_codex_thread(
                conversation,
                {"thread": {"status": {"type": "notLoaded"}, "turns": [{"status": "completed"}]}},
            )
        )
        saved = studio.store.conversation(conversation.id)
        assert saved is not None
        assert saved.connection_note is None
    finally:
        studio.store.close()


def test_empty_new_codex_rollout_is_pending_without_disconnect(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "secret")
    studio = app.state.studio
    history_reads = 0

    async def fake_call(
        method: str, params: dict[str, object] | None = None, *, timeout: float = 30
    ) -> dict[str, object]:
        nonlocal history_reads
        if method == "thread/read":
            if params and params.get("includeTurns"):
                history_reads += 1
                if history_reads == 1:
                    raise CodexThreadNotReadyError("Codex is still saving this conversation")
                return {"thread": {"turns": [{"id": "turn-1", "status": "completed"}]}}
            raise CodexThreadNotReadyError("Codex is still saving this conversation")
        return {"data": []}

    monkeypatch.setattr(studio.codex, "call", fake_call)
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        item_id = client.get("/v1/bootstrap", headers=headers).json()["items"][0]["id"]
        chat_id = client.post(
            "/v1/conversations", headers=headers, json={"item_id": item_id}
        ).json()["id"]
        chat = studio.store.conversation(chat_id)
        assert chat is not None
        chat.thread_id = "new-thread"
        chat.active = True
        studio.store.save_conversation(chat)
        first = client.get(f"/v1/conversations/{chat_id}/history", headers=headers)
        assert first.status_code == 200
        assert first.json() == {"thread": {"turns": []}, "history_pending": True}
        asyncio.run(studio.check_codex_health())
        assert studio.codex_health.state == "connected"
        assert studio.store.conversation(chat_id).active
        second = client.get(f"/v1/conversations/{chat_id}/history", headers=headers)
        assert second.status_code == 200
        assert second.json()["thread"]["turns"][0]["id"] == "turn-1"


def test_reconnect_requires_acknowledging_active_turns_and_keeps_thread(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    app = create_app(_paths(tmp_path / "private"), "secret")
    studio = app.state.studio
    calls: list[str] = []

    async def fake_call(
        method: str, params: dict[str, object] | None = None, *, timeout: float = 30
    ) -> dict[str, object]:
        calls.append(method)
        return {"data": []}

    async def fake_start() -> None:
        calls.append("start")

    async def fake_stop() -> None:
        calls.append("stop")

    monkeypatch.setattr(studio.codex, "call", fake_call)
    monkeypatch.setattr(studio.codex, "start", fake_start)
    monkeypatch.setattr(studio.codex, "stop", fake_stop)
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        item_id = client.get("/v1/bootstrap", headers=headers).json()["items"][0]["id"]
        chat_id = client.post(
            "/v1/conversations", headers=headers, json={"item_id": item_id}
        ).json()["id"]
        chat = studio.store.conversation(chat_id)
        assert chat is not None
        chat.thread_id = "saved-thread"
        chat.active = True
        studio.store.save_conversation(chat)
        refused = client.post("/v1/codex/reconnect", headers=headers, json={})
        assert refused.status_code == 409
        assert "stop" not in calls
        accepted = client.post(
            "/v1/codex/reconnect", headers=headers, json={"interrupt_active": True}
        )
        assert accepted.status_code == 200
        assert accepted.json()["state"] == "connected"
        saved = studio.store.conversation(chat_id)
        assert saved is not None
        assert saved.thread_id == "saved-thread"
        assert not saved.active
        assert saved.connection_note is not None
        assert calls.index("stop") < calls.index("start")


def test_codex_response_is_not_blocked_by_slow_notification_handler(tmp_path: Path) -> None:
    fake = tmp_path / "fake-codex"
    fake.write_text(
        "#!" + sys.executable + "\n"
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    request = json.loads(line)\n"
        "    method = request.get('method')\n"
        "    if method == 'thread/read':\n"
        "        print(json.dumps({'method': 'item/started', 'params': {}}), flush=True)\n"
        "    if 'id' in request:\n"
        "        result = {'ok': True, 'history': 'x' * 131072}\n"
        "        print(json.dumps({'id': request['id'], 'result': result}), flush=True)\n",
        encoding="utf-8",
    )
    fake = prepare_script(fake, codex="codex" in fake.name)

    async def exercise() -> None:
        release_event = asyncio.Event()
        event_started = asyncio.Event()

        async def on_event(method: str, params: dict[str, object]) -> None:
            if method == "item/started":
                event_started.set()
                await release_event.wait()

        async def on_request(request_id: int | str, method: str, params: dict[str, object]) -> None:
            return None

        client = CodexClient(fake, on_event, on_request)
        try:
            result = await client.call("thread/read", {"threadId": "example"}, timeout=1)
            assert result["ok"] is True
            assert len(result["history"]) == 131072
            await asyncio.wait_for(event_started.wait(), timeout=1)
        finally:
            release_event.set()
            await client.stop()

    asyncio.run(exercise())


def test_codex_notification_failure_does_not_end_event_stream() -> None:
    async def exercise() -> None:
        seen: list[str] = []

        async def on_event(method: str, _params: dict[str, object]) -> None:
            seen.append(method)
            if method == "item/started":
                raise ValueError("invalid event")

        async def on_request(
            _request_id: int | str, _method: str, _params: dict[str, object]
        ) -> None:
            return None

        client = CodexClient(None, on_event, on_request)
        queue: asyncio.Queue[tuple[str, int | str | None, str, dict[str, object]]] = asyncio.Queue()
        task = asyncio.create_task(client._dispatch_notifications(queue))
        try:
            queue.put_nowait(("event", None, "item/started", {}))
            queue.put_nowait(("event", None, "turn/completed", {}))
            await asyncio.wait_for(queue.join(), timeout=1)
            assert seen == ["item/started", "turn/completed"]
            assert not task.done()
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(exercise())


def test_bundle_exports_and_verified_complete_deletion(tmp_path: Path, monkeypatch: object) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    paths = _paths(tmp_path / "private")
    app = create_app(paths, "secret")
    headers = {"X-EForge-Token": "secret"}
    complete_root = workspace / "runs" / "alpha" / "complete"
    complete_root.mkdir(parents=True)
    (complete_root / ".eforge-desktop-job.json").write_text(
        '{"job_id":"complete"}', encoding="utf-8"
    )
    (complete_root / "GENERATION_MANIFEST.json").write_text("{}", encoding="utf-8")
    (complete_root / "GROUND_TRUTH.md").write_text("# Ground truth\n", encoding="utf-8")
    complete = GenerationJob(
        id="complete",
        scenario=scenario,
        output_root=complete_root,
        progress_file=paths.state / "jobs" / "complete.jsonl",
        log_file=paths.state / "jobs" / "complete.log",
        started_at=10,
        submitted_at=9,
        status="completed",
        workspace=workspace,
        owned_output=True,
    )
    app.state.studio.jobs.save_generation(complete)
    result = paths.state / "jobs" / "evaluation.json"
    result.parent.mkdir(parents=True, exist_ok=True)
    result.write_text("{}", encoding="utf-8")
    evaluation = EvaluationJob(
        id="evaluation",
        generation_id=complete.id,
        workspace=workspace,
        output_root=complete_root,
        result_file=result,
        log_file=paths.state / "jobs" / "evaluation.log",
        command=[],
        created_at=11,
        status="completed",
    )
    app.state.studio.jobs.save_evaluation(evaluation)

    partial_root = workspace / "runs" / "alpha" / "partial"
    partial_root.mkdir()
    (partial_root / ".eforge-desktop-job.json").write_text('{"job_id":"partial"}', encoding="utf-8")
    (partial_root / "partial.log").write_text("partial output", encoding="utf-8")
    partial = complete.model_copy(
        update={"id": "partial", "output_root": partial_root, "status": "stopped"}
    )
    app.state.studio.jobs.save_generation(partial)
    with TestClient(app) as client:
        assert client.get("/v1/jobs/bundle-sizes").status_code == 401
        sizes = client.get("/v1/jobs/bundle-sizes", headers=headers).json()
        assert sizes == {
            "complete": sum(path.stat().st_size for path in complete_root.iterdir()),
            "partial": sum(path.stat().st_size for path in partial_root.iterdir()),
        }
        assert client.get("/v1/jobs/complete/bundle.zip").status_code == 401
        assert client.post("/v1/jobs/complete/bundle.zip/ticket").status_code == 401
        ticket = client.post("/v1/jobs/complete/bundle.zip/ticket", headers=headers).json()[
            "ticket"
        ]
        streamed = client.get(f"/v1/jobs/complete/bundle.zip?ticket={ticket}")
        assert streamed.status_code == 200
        assert client.get(f"/v1/jobs/complete/bundle.zip?ticket={ticket}").status_code == 401
        saved = client.get("/v1/jobs/complete/bundle.zip", headers=headers)
        assert saved.status_code == 200
        assert 'filename="alpha-complete.zip"' in saved.headers["content-disposition"]
        with zipfile.ZipFile(io.BytesIO(saved.content)) as archive:
            assert "run/GROUND_TRUTH.md" in archive.namelist()
            assert "authored/scenario.yaml" in archive.namelist()
            assert "evaluations/evaluation.json" in archive.namelist()
        preview = client.get(
            "/v1/jobs/complete/files/GROUND_TRUTH.md",
            headers={**headers, "Range": "bytes=0-7"},
        )
        assert preview.status_code == 206
        assert preview.content == b"# Ground"
        partial_zip = client.get("/v1/jobs/partial/bundle.zip", headers=headers)
        assert partial_zip.status_code == 200
        assert 'filename="alpha-partial-partial.zip"' in partial_zip.headers["content-disposition"]
        with zipfile.ZipFile(io.BytesIO(partial_zip.content)) as archive:
            assert archive.read("run/partial.log") == b"partial output"
        assert client.delete("/v1/jobs/complete/bundle", headers=headers).status_code == 200
        assert not complete_root.exists()
        assert not result.exists()
        remaining = client.get("/v1/jobs", headers=headers).json()
        assert {entry["id"] for entry in remaining} == {"partial"}
        assert (
            client.delete("/v1/jobs/partial/incomplete-bundle", headers=headers).status_code == 200
        )
        assert not partial_root.exists()


def test_bundle_deletion_rejects_unowned_or_mismatched_output(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    paths = _paths(tmp_path / "private")
    app = create_app(paths, "secret")
    root = workspace / "runs" / "alpha" / "foreign"
    root.mkdir(parents=True)
    (root / ".eforge-desktop-job.json").write_text('{"job_id":"other"}', encoding="utf-8")
    (root / "GENERATION_MANIFEST.json").write_text("{}", encoding="utf-8")
    job = GenerationJob(
        id="foreign",
        scenario=scenario,
        output_root=root,
        progress_file=paths.state / "jobs" / "foreign.jsonl",
        log_file=paths.state / "jobs" / "foreign.log",
        started_at=10,
        status="completed",
        workspace=workspace,
        owned_output=True,
    )
    app.state.studio.jobs.save_generation(job)
    with TestClient(app) as client:
        response = client.delete("/v1/jobs/foreign/bundle", headers={"X-EForge-Token": "secret"})
        assert response.status_code == 409
        assert root.is_dir()


def test_codex_classifies_empty_rollout_as_history_pending(tmp_path: Path) -> None:
    fake = tmp_path / "fake-codex"
    fake.write_text(
        "#!" + sys.executable + "\n"
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    request = json.loads(line)\n"
        "    if 'id' not in request: continue\n"
        "    if request['method'] == 'thread/read':\n"
        "        response = {'id': request['id'], 'error': {'message': "
        "'failed to read session metadata /tmp/new.jsonl: rollout at /tmp/new.jsonl is empty'}}\n"
        "    else:\n"
        "        response = {'id': request['id'], 'result': {}}\n"
        "    print(json.dumps(response), flush=True)\n",
        encoding="utf-8",
    )
    fake = prepare_script(fake, codex="codex" in fake.name)

    async def exercise() -> None:
        async def on_event(method: str, params: dict[str, object]) -> None:
            return None

        async def on_request(request_id: int | str, method: str, params: dict[str, object]) -> None:
            return None

        client = CodexClient(fake, on_event, on_request)
        try:
            try:
                await client.call("thread/read", {"threadId": "new-thread"}, timeout=1)
            except CodexThreadNotReadyError:
                pass
            else:
                raise AssertionError("Expected the transient empty-rollout error")
        finally:
            await client.stop()

    asyncio.run(exercise())


def test_generation_uses_saved_output_parent_and_accepts_explicit_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "workspace"
    _scenario(workspace, "saved-output", valid=True)
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    monkeypatch.setattr("evidenceforge.studio.service.reconcile_jobs", lambda *_args: [])
    app = create_app(_paths(tmp_path / "private"), "secret")
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        settings = client.get("/v1/settings", headers=headers).json()
        parent = tmp_path / "saved-runs"
        settings["output_parents"] = {str(workspace): str(parent)}
        client.put("/v1/settings", headers=headers, json=settings)
        item_id = next(
            item["id"]
            for item in client.get("/v1/bootstrap", headers=headers).json()["items"]
            if item["kind"] == "scenario"
        )
        first = client.post("/v1/jobs/generations", headers=headers, json={"scenario_id": item_id})
        second = client.post("/v1/jobs/generations", headers=headers, json={"scenario_id": item_id})
        assert first.status_code == second.status_code == 200
        assert Path(first.json()["output_root"]).is_relative_to(parent)
        assert first.json()["output_root"] != second.json()["output_root"]
        override = tmp_path / "override"
        third = client.post(
            "/v1/jobs/generations",
            headers=headers,
            json={"scenario_id": item_id, "output_parent": str(override)},
        )
        assert third.status_code == 200
        assert Path(third.json()["output_root"]).is_relative_to(override)


def _history_generation(tmp_path: Path, status: str, *, pid: int = 0) -> dict[str, object]:
    output = tmp_path / f"run-{status}-{pid}"
    output.mkdir()
    job = GenerationJob(
        id=f"{status}-{pid}",
        scenario=tmp_path / "scenario.yaml",
        output_root=output,
        progress_file=output / "progress.json",
        log_file=output / "generation.log",
        pid=pid,
        started_at=1.0,
        status=status,
    )
    return json.loads(job.model_dump_json())


@pytest.mark.parametrize(
    ("status", "pid", "expected"),
    [
        ("completed", 0, True),
        ("failed", 0, True),
        ("cancelled", 0, True),
        # A stopped run that never started still has its queued input to resume from.
        ("stopped", 0, False),
        # A stopped run whose process ran but left no checkpoint is over for good.
        ("stopped", 4242, True),
        ("queued", 0, False),
        ("running", 4242, False),
        ("paused", 0, False),
        ("paused", 4242, False),
    ],
)
def test_job_cannot_continue_covers_finished_and_unresumable_stopped_generations(
    tmp_path: Path, status: str, pid: int, expected: bool
) -> None:
    payload = _history_generation(tmp_path, status, pid=pid)
    assert job_summary(payload)["can_resume"] is (status in {"stopped", "paused"} and pid == 0)
    assert job_cannot_continue(payload) is expected


@pytest.mark.parametrize(
    ("status", "expected"),
    [("completed", True), ("failed", True), ("cancelled", True), ("queued", False)]
    + [("running", False), ("paused", False)],
)
def test_job_cannot_continue_for_evaluations_follows_their_status(
    tmp_path: Path, status: str, expected: bool
) -> None:
    evaluation = EvaluationJob(
        id=f"evaluation-{status}",
        generation_id="generation",
        workspace=tmp_path,
        output_root=tmp_path,
        result_file=tmp_path / "missing-score.json",
        log_file=tmp_path / "eval.log",
        command=[],
        created_at=1.0,
        status=status,
    )
    assert job_cannot_continue(json.loads(evaluation.model_dump_json())) is expected


def test_clear_finished_history_keeps_paused_queued_running_and_resumable_stopped_jobs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "history", valid=True)
    paths = _paths(tmp_path / "private")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    monkeypatch.setattr("evidenceforge.studio.service.reconcile_jobs", lambda *_args: [])
    headers = {"X-EForge-Token": "secret"}
    app = create_app(paths, "secret")
    with TestClient(app) as client:
        store = app.state.studio.jobs
        generations: dict[str, GenerationJob] = {}
        for name, status, pid in (
            ("completed", "completed", 0),
            ("failed", "failed", 0),
            ("cancelled", "cancelled", 0),
            ("resumable", "stopped", 0),
            ("unresumable", "stopped", 4242),
            ("paused", "paused", 0),
            ("queued", "queued", 0),
            ("running", "running", 4242),
        ):
            job = queue_studio_generation(store, scenario, workspace, app.state.studio.settings)
            job.status = status
            job.pid = pid
            store.save_generation(job)
            generations[name] = job
        before = {
            job["id"]: job for job in client.get("/v1/bootstrap", headers=headers).json()["jobs"]
        }
        assert before[generations["resumable"].id]["can_resume"] is True
        assert before[generations["unresumable"].id]["can_resume"] is False
        assert (
            client.post("/v1/jobs/history/clear-finished", json={"kind": "generation"}).status_code
            == 401
        )
        cleared = client.post(
            "/v1/jobs/history/clear-finished", headers=headers, json={"kind": "generation"}
        )
        assert cleared.status_code == 200
        finished = {"completed", "failed", "cancelled", "unresumable"}
        assert set(cleared.json()["job_ids"]) == {generations[name].id for name in finished}
        assert len(cleared.json()["job_ids"]) == len(finished)
        assert client.post(
            "/v1/jobs/history/clear-finished", headers=headers, json={"kind": "generation"}
        ).json() == {"job_ids": []}
        removed = set(client.get("/v1/bootstrap", headers=headers).json()["removed_job_ids"])
        assert removed == {generations[name].id for name in finished}
        for kept in ("resumable", "paused", "queued", "running"):
            assert generations[kept].id not in removed
        assert all(job.output_root.is_dir() for job in generations.values())


def test_library_preferences_default_to_grouped_views_and_keep_saved_choices() -> None:
    defaults = LibraryPreferences()
    assert defaults.remember_view is True
    assert defaults.scenarios.sort == "project"
    assert defaults.packs.sort == "publisher"
    assert LibraryView().sort == "project"
    # Each library gets its own view instance.
    assert defaults.scenarios is not defaults.packs
    assert defaults.packs.model_dump(exclude={"sort"}) == LibraryView().model_dump(exclude={"sort"})
    saved = LibraryPreferences.model_validate(
        {"scenarios": {"sort": "name"}, "packs": {"sort": "updated"}}
    )
    assert (saved.scenarios.sort, saved.packs.sort) == ("name", "updated")
    with pytest.raises(ValueError):
        LibraryView.model_validate({"sort": "owner"})


def test_library_preferences_endpoint_reports_grouped_defaults_for_a_new_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(tmp_path / "workspace"))
    headers = {"X-EForge-Token": "secret"}
    with TestClient(create_app(_paths(tmp_path / "private"), "secret")) as client:
        prefs = client.get("/v1/library/preferences", headers=headers).json()
        assert (prefs["scenarios"]["sort"], prefs["packs"]["sort"]) == ("project", "publisher")
        assert (
            client.put(
                "/v1/library/view/packs", headers=headers, json={"sort": "publisher"}
            ).status_code
            == 200
        )
        assert client.get("/v1/library/preferences", headers=headers).json()["packs"]["sort"] == (
            "publisher"
        )


def test_bundle_file_listing_is_sorted_skips_links_and_reports_truncation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "bundle"
    for relative in ("b.log", "a.log", "zeek/z.log", "zeek/conn.log", "HOST/x.xml", "c/d/e.txt"):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(relative, encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("no", encoding="utf-8")
    (root / "linked-dir").symlink_to(outside, target_is_directory=True)
    (root / "linked.txt").symlink_to(outside / "secret.txt")
    listing = _bundle_file_listing(root)
    assert listing["root"] == str(root)
    assert listing["truncated"] is False
    assert [entry["path"] for entry in listing["files"]] == [
        "a.log",
        "b.log",
        "HOST/x.xml",
        "c/d/e.txt",
        "zeek/conn.log",
        "zeek/z.log",
    ]
    assert listing["files"][0]["size"] == len("a.log")
    assert MAX_BUNDLE_FILE_LISTING == 10_000
    monkeypatch.setattr("evidenceforge.studio.service.MAX_BUNDLE_FILE_LISTING", 3)
    bounded = _bundle_file_listing(root)
    assert bounded["truncated"] is True
    assert [entry["path"] for entry in bounded["files"]] == ["a.log", "b.log", "HOST/x.xml"]
    monkeypatch.setattr("evidenceforge.studio.service.MAX_BUNDLE_FILE_LISTING", 6)
    assert _bundle_file_listing(root)["truncated"] is False


def test_job_history_cleanup_preserves_outputs_and_links_and_is_workspace_scoped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "workspace"
    scenario = _scenario(workspace, "history", valid=True)
    paths = _paths(tmp_path / "private")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    monkeypatch.setattr("evidenceforge.studio.service.reconcile_jobs", lambda *_args: [])
    headers = {"X-EForge-Token": "secret"}
    app = create_app(paths, "secret")
    with TestClient(app) as client:
        store = app.state.studio.jobs
        generations: dict[str, GenerationJob] = {}
        for status in (
            "completed",
            "failed",
            "stopped",
            "cancelled",
            "running",
            "queued",
            "paused",
        ):
            job = queue_studio_generation(store, scenario, workspace, app.state.studio.settings)
            job.status = status
            store.save_generation(job)
            generations[status] = job
        completed = generations["completed"]
        output = completed.output_root / "evidence.xml"
        output.write_text("<Event>preserve me</Event>", encoding="utf-8")
        result = tmp_path / "score.json"
        result.write_text(
            QualityReport(
                scenario_name="history",
                evaluated_at="2026-10-05T12:00:00Z",
                total_records=1,
                overall_score=100,
                acceptance_passed=True,
            ).model_dump_json(),
            encoding="utf-8",
        )
        evaluation = EvaluationJob(
            id="evaluation",
            generation_id=completed.id,
            workspace=workspace,
            output_root=completed.output_root,
            result_file=result,
            log_file=tmp_path / "eval.log",
            command=[],
            created_at=time.time(),
            status="completed",
        )
        store.save_evaluation(evaluation)
        foreign_workspace = tmp_path / "foreign"
        foreign = queue_studio_generation(
            store,
            _scenario(foreign_workspace, "foreign", valid=True),
            foreign_workspace,
            app.state.studio.settings,
        )
        foreign.status = "completed"
        store.save_generation(foreign)
        assert client.delete(f"/v1/jobs/{completed.id}/history").status_code == 401
        assert (
            client.post("/v1/jobs/history/clear-completed", json={"kind": "generation"}).status_code
            == 401
        )
        assert client.delete(f"/v1/jobs/{foreign.id}/history", headers=headers).status_code == 404
        for status in ("running", "queued", "paused"):
            assert (
                client.delete(
                    f"/v1/jobs/{generations[status].id}/history", headers=headers
                ).status_code
                == 409
            )
        for status in ("failed", "stopped", "cancelled"):
            assert (
                client.delete(
                    f"/v1/jobs/{generations[status].id}/history", headers=headers
                ).status_code
                == 200
            )
        cleared = client.post(
            "/v1/jobs/history/clear-completed", headers=headers, json={"kind": "generation"}
        )
        assert cleared.json() == {"job_ids": [completed.id]}
        assert client.post(
            "/v1/jobs/history/clear-completed", headers=headers, json={"kind": "generation"}
        ).json() == {"job_ids": []}
        snapshot = client.get("/v1/bootstrap", headers=headers).json()
        removed = set(snapshot["removed_job_ids"])
        assert removed == {
            generations[status].id for status in ("completed", "failed", "stopped", "cancelled")
        }
        assert evaluation.id not in removed
        assert len(snapshot["jobs"]) == 8
        assert (
            client.get(f"/v1/jobs/{completed.id}/files/evidence.xml", headers=headers).content
            == output.read_bytes()
        )
        assert result.is_file() and scenario.is_file()
        assert store.load_evaluations()[0].generation_id == completed.id
        assert client.post(
            "/v1/jobs/history/clear-completed", headers=headers, json={"kind": "evaluation"}
        ).json() == {"job_ids": [evaluation.id]}
        events = client.get("/v1/events", headers=headers).json()
        assert any(
            event["kind"] == "job.history_removed" and event["payload"]["job_ids"] == [completed.id]
            for event in events
        )
    with TestClient(create_app(paths, "secret")) as client:
        snapshot = client.get("/v1/bootstrap", headers=headers).json()
        assert set(snapshot["removed_job_ids"]) == removed | {evaluation.id}
        assert len(snapshot["jobs"]) == 8
        assert output.is_file() and result.is_file()
        restarted_store = client.app.state.studio.jobs
        resumed = next(
            job for job in restarted_store.load_generations() if job.id == generations["stopped"].id
        )
        resumed.status = "queued"
        restarted_store.save_generation(resumed)
        snapshot = client.get("/v1/bootstrap", headers=headers).json()
        assert resumed.id not in snapshot["removed_job_ids"]


@pytest.mark.parametrize(
    ("value", "passed", "aspirational_met", "skipped", "expected"),
    [
        (99.0, True, True, False, "passed"),
        (80.0, True, False, False, "marginal"),
        (65.0, False, False, False, "failed"),
        (None, False, None, False, "failed"),
        (None, None, None, True, "unrated"),
        (92.0, None, None, False, "unrated"),
    ],
)
def test_subscore_icons_use_saved_thresholds_and_preserve_missing_or_skipped_results(
    value: float | None,
    passed: bool | None,
    aspirational_met: bool | None,
    skipped: bool,
    expected: str,
) -> None:
    sub = SubScore(
        name="Event Presence", key="event_presence", weight=1, score=value, skipped=skipped
    )
    criterion = AcceptanceCriterion(
        name="causality.event_presence",
        pillar="causality",
        sub_score_key="event_presence",
        threshold=70,
        aspirational=90,
        actual=value,
        passed=passed,
        level="hard",
        applicable=not skipped,
        meets_aspirational=aspirational_met,
    )
    projection = _scorecard_subscore(sub, [criterion], None)
    assert projection.rating == expected
    if expected != "unrated":
        assert "Minimum 70" in projection.rating_detail
        assert "Aspirational target 90" in projection.rating_detail
        assert "Saved required check" in projection.rating_detail


@pytest.mark.parametrize("key", ["distribution_fit", "anomaly_rate", "new_measure"])
def test_historical_diagnostic_without_saved_threshold_stays_unrated(key: str) -> None:
    sub = SubScore(name="Diagnostic", key=key, weight=1, score=44)
    projection = _scorecard_subscore(sub, [], None)
    assert projection.rating == "unrated"
    assert "Historical threshold" in projection.rating_detail


def test_source_yaml_view_is_authorized_exact_file_and_workspace_scoped(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    path = _scenario(workspace, "alpha")
    neighbor = path.parent / "private.txt"
    neighbor.write_text("Not an indexed source", encoding="utf-8")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    headers = {"X-EForge-Token": "secret"}
    with TestClient(create_app(_paths(tmp_path / "private"), "secret")) as client:
        item = client.get("/v1/bootstrap", headers=headers).json()["items"][0]
        url = f"/v1/items/{item['id']}/files"
        assert client.get(url).status_code == 401
        assert client.get(url, headers=headers).json() == {
            "root": str(path.parent),
            "files": [{"path": path.name, "size": path.stat().st_size}],
            "truncated": False,
        }
        assert client.get(f"{url}/{path.name}", headers=headers).content == path.read_bytes()
        response = client.get(f"{url}/{path.name}", headers={**headers, "Range": "bytes=0-9"})
        assert response.status_code == 206
        assert response.content == path.read_bytes()[:10]
        assert client.get(f"{url}/private.txt", headers=headers).status_code == 404
        assert client.get(f"{url}/sub/../private.txt", headers=headers).status_code == 404
        original = path.read_bytes()
        path.unlink()
        path.symlink_to(neighbor)
        assert client.get(url, headers=headers).status_code == 404
        assert client.get(f"{url}/{path.name}", headers=headers).status_code == 404
        path.unlink()
        path.write_bytes(original)
        client.post(
            "/v1/workspaces/select", headers=headers, json={"path": str(tmp_path / "other")}
        )
        assert client.get(url, headers=headers).status_code == 404


def test_scenario_name_edit_changes_source_but_keeps_identity_and_rejects_conflicts(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    path = _scenario(workspace, "alpha")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    headers = {"X-EForge-Token": "secret"}
    with TestClient(create_app(_paths(tmp_path / "private"), "secret")) as client:
        item = client.get("/v1/bootstrap", headers=headers).json()["items"][0]
        project = client.post("/v1/projects", headers=headers, json={"name": "Training"}).json()
        client.patch(f"/v1/items/{item['id']}", headers=headers, json={"project_id": project["id"]})
        chat = client.post(
            "/v1/conversations", headers=headers, json={"item_id": item["id"]}
        ).json()
        url = f"/v1/scenarios/{item['id']}/rename"
        request = {"name": "New_Name-2", "source_sha256": item["source_sha256"]}
        assert client.post(url, json=request).status_code == 401
        assert (
            client.post(url, headers=headers, json={**request, "name": "bad name"}).status_code
            == 422
        )
        service = client.app.state.studio
        conversation = service.store.conversation(chat["id"])
        conversation.active = True
        service.store.save_conversation(conversation)
        assert client.post(url, headers=headers, json=request).status_code == 409
        conversation.active = False
        service.store.save_conversation(conversation)
        response = client.post(url, headers=headers, json=request)
        assert response.status_code == 200, response.text
        updated = response.json()
        assert updated["id"] == item["id"]
        assert updated["path"] == str(path)
        assert updated["project_id"] == project["id"]
        assert updated["name"] == "New_Name-2"
        assert updated["source_sha256"] != item["source_sha256"]
        assert path.read_text().startswith('name: "New_Name-2"\n')
        assert service.store.conversation(chat["id"]).item_id == item["id"]
        assert (
            client.get("/v1/items?search=name:New_Name-2", headers=headers).json()[0]["id"]
            == item["id"]
        )
        assert (
            client.post(url, headers=headers, json={**request, "name": "stale"}).status_code == 409
        )
        client.post(
            "/v1/workspaces/select", headers=headers, json={"path": str(tmp_path / "other")}
        )
        assert client.post(url, headers=headers, json=request).status_code == 404


@pytest.mark.parametrize(
    ("contents", "expected"),
    [
        (
            '# Keep notes\nname: old  # Keep comment\nversion: "2.0"\n',
            '# Keep notes\nname: "new"  # Keep comment\nversion: "2.0"\n',
        ),
        ('"name": \'old\'\r\nversion: "2.0"\r\n', '"name": "new"\r\nversion: "2.0"\r\n'),
        ('{"name": "old", "version": "2.0"}\n', '{"name": "new", "version": "2.0"}\n'),
        ('name: |\n  old\nversion: "2.0"\n', 'name: "new"\nversion: "2.0"\n'),
    ],
)
def test_rename_scenario_retains_other_yaml_text_and_permissions(
    tmp_path: Path, contents: str, expected: str
) -> None:
    path = tmp_path / "scenario.yaml"
    path.write_bytes(contents.encode())
    path.chmod(0o640)
    original_permissions = path.stat().st_mode & 0o777
    rename_scenario(path, "new", sha256(path.read_bytes()).hexdigest())
    assert path.read_bytes() == expected.encode()
    assert path.stat().st_mode & 0o777 == original_permissions
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize(
    "contents",
    [
        "name: old\nname: duplicate\n",
        "other: &title old\nname: *title\n",
        "name: &title old\nother: *title\n",
        "name: [old]\n",
    ],
)
def test_rename_scenario_rejects_ambiguous_or_shared_name_nodes(
    tmp_path: Path, contents: str
) -> None:
    path = tmp_path / "scenario.yaml"
    path.write_text(contents, encoding="utf-8")
    with pytest.raises(ValueError):
        rename_scenario(path, "new", sha256(path.read_bytes()).hexdigest())
    assert path.read_text() == contents
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("kind", ["industry_pack", "organization_pack"])
def test_new_pack_identity_description_project_search_and_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    workspace = tmp_path / "workspace"
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    paths = _paths(tmp_path / "private")
    headers = {"X-EForge-Token": "secret"}
    payload = {"kind": kind, "name": "care-team", "description": "Clinical systems"}
    with TestClient(create_app(paths, "secret")) as client:
        assert client.post("/v1/packs", json=payload).status_code == 401
        anonymous = client.post("/v1/packs", headers=headers, json=payload)
        assert anonymous.status_code == 200
        assert anonymous.json()["item"]["version"] == ""
        for invalid in ("Uppercase", "with spaces", "../path", "bad_name"):
            assert (
                client.post(
                    "/v1/packs", headers=headers, json={**payload, "name": invalid}
                ).status_code
                == 422
            )
        assert (
            client.post(
                "/v1/packs", headers=headers, json={**payload, "description": " "}
            ).status_code
            == 400
        )
        project = client.post("/v1/projects", headers=headers, json={"name": "Exercise"}).json()
        assert (
            client.post(
                "/v1/packs", headers=headers, json={**payload, "project_id": "missing"}
            ).status_code
            == 404
        )
        response = client.post(
            "/v1/packs",
            headers=headers,
            json={
                **payload,
                "publisher": "care-lab",
                "publisher_display_name": "Care Lab",
                "project_id": project["id"],
            },
        )
        assert response.status_code == 200, response.text
        result = response.json()
        item, chat = result["item"], result["conversation"]
        assert item["name"] == "care-team"
        assert item["description"] == "Clinical systems"
        assert item["publisher_display_name"] == "Care Lab"
        assert item["publisher"] == "care-lab"
        assert item["version"] == ""
        assert item["project_id"] == project["id"]
        assert item["pack_source"] == "workspace"
        assert chat["item_id"] == item["id"]
        assert chat["thread_id"] is None
        path = Path(item["path"])
        assert path.is_relative_to(workspace / ".eforge/artifacts/drafts")
        original = path.read_bytes()
        assert client.post("/v1/packs", headers=headers, json=payload).status_code == 200
        assert path.read_bytes() == original
        for query in (
            'author:"Care Lab"',
            "publisher:care-lab",
            "location:workspace",
            "Care",
        ):
            found = client.get(
                "/v1/items", headers=headers, params={"kind": kind, "search": query}
            ).json()
            assert item["id"] in {entry["id"] for entry in found}
        view = client.post(
            "/v1/views",
            headers=headers,
            json={
                "name": "My packs",
                "kind": "packs",
                "project_id": project["id"],
                "publisher": "care-lab",
                "version": "",
                "pack_source": "workspace",
            },
        )
        assert view.status_code == 200
        client.post("/v1/library/refresh", headers=headers)
        assert (
            next(
                entry
                for entry in client.get("/v1/bootstrap", headers=headers).json()["items"]
                if entry["id"] == item["id"]
            )["project_id"]
            == project["id"]
        )
    with TestClient(create_app(paths, "secret")) as client:
        snapshot = client.get("/v1/bootstrap", headers=headers).json()
        assert (
            next(entry for entry in snapshot["items"] if entry["id"] == item["id"])["project_id"]
            == project["id"]
        )
        assert snapshot["views"][0]["publisher"] == "care-lab"
        other = tmp_path / "other-workspace"
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(other)})
        assert (
            client.post(
                "/v1/packs", headers=headers, json={**payload, "project_id": project["id"]}
            ).status_code
            == 404
        )
        assert (
            client.patch(
                f"/v1/items/{item['id']}", headers=headers, json={"project_id": None}
            ).status_code
            == 404
        )
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(workspace)})
        assert (
            client.patch(
                f"/v1/items/{item['id']}", headers=headers, json={"project_id": None}
            ).status_code
            == 200
        )
        client.patch(f"/v1/items/{item['id']}", headers=headers, json={"project_id": project["id"]})
        assert (
            client.delete(f"/v1/projects/{project['id']}", headers=headers).json()["ungrouped"] == 1
        )
        assert path.read_bytes() == original


def test_library_recall_persists_and_refuses_cross_workspace_updates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "workspace"
    other = tmp_path / "other"
    paths = _paths(tmp_path / "private")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    headers = {"X-EForge-Token": "secret"}
    view = {
        "search": "yaml:alice",
        "project_id": "ungrouped",
        "sort": "updated",
        "expanded_groups": ["ungrouped"],
    }
    with TestClient(create_app(paths, "secret")) as client:
        assert client.get("/v1/library/preferences").status_code == 401
        assert client.get("/v1/library/preferences", headers=headers).json()["remember_view"]
        assert (
            client.put("/v1/library/view/scenarios", headers=headers, json=view).status_code == 200
        )
        assert (
            client.put(
                "/v1/library/view/packs",
                headers=headers,
                json={"publisher": "talos", "expanded_groups": ["industry_pack"]},
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/v1/library/preferences", headers=headers, json={"remember_view": False}
            ).status_code
            == 200
        )
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(other)})
        prefs = client.get("/v1/library/preferences", headers=headers).json()
        assert prefs["remember_view"]
        assert prefs["scenarios"]["search"] == ""
        assert prefs["scenarios"]["expanded_groups"] == []
        assert prefs["packs"]["expanded_groups"] == []
        assert (
            client.put(
                "/v1/library/view/scenarios",
                params={"workspace": str(workspace)},
                headers=headers,
                json=view,
            ).status_code
            == 409
        )
        assert (
            client.put(
                "/v1/library/preferences",
                params={"workspace": str(workspace)},
                headers=headers,
                json={"remember_view": False},
            ).status_code
            == 409
        )
        assert (
            client.put(
                "/v1/library/view/scenarios", headers=headers, json={"project_id": "missing"}
            ).status_code
            == 404
        )
        client.post("/v1/workspaces/select", headers=headers, json={"path": str(workspace)})
    with TestClient(create_app(paths, "secret")) as client:
        prefs = client.get("/v1/library/preferences", headers=headers).json()
        assert not prefs["remember_view"]
        assert prefs["scenarios"]["search"] == "yaml:alice"
        assert prefs["scenarios"]["sort"] == "updated"
        assert prefs["packs"]["publisher"] == "talos"
        assert prefs["scenarios"]["expanded_groups"] == ["ungrouped"]
        assert prefs["packs"]["expanded_groups"] == ["industry_pack"]


def test_library_search_returns_a_bounded_yaml_excerpt_without_persisting_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "workspace"
    path = _scenario(workspace, "searchable")
    path.write_text(path.read_text() + "# Assigned user: Alice, hostname: workstation-17\n")
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    headers = {"X-EForge-Token": "secret"}
    with TestClient(create_app(_paths(tmp_path / "private"), "secret")) as client:
        result = client.get("/v1/items", params={"search": "yaml:alice"}, headers=headers).json()
        assert len(result) == 1
        assert result[0]["search_field"] == "YAML"
        assert "Alice" in result[0]["search_excerpt"]
        assert len(result[0]["search_excerpt"]) <= 162
        stored = client.get("/v1/bootstrap", headers=headers).json()["items"][0]
        assert stored["search_excerpt"] == ""


def test_large_evaluation_setting_defaults_on_and_persists_opt_out(
    tmp_path: Path, monkeypatch: object
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(workspace))
    paths = _paths(tmp_path / "private")
    app = create_app(paths, "secret")
    headers = {"X-EForge-Token": "secret"}
    with TestClient(app) as client:
        settings = client.get("/v1/settings", headers=headers).json()
        assert "allow_large_evaluation" not in settings
        settings["max_concurrent_generations"] = 4
        response = client.put("/v1/settings", headers=headers, json=settings)
        assert response.status_code == 200
        assert "allow_large_evaluation" not in response.json()
        assert SettingsStore(paths).load().max_concurrent_generations == 4
        assert "allow_large_evaluation" not in client.get("/v1/settings", headers=headers).json()
