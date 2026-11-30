"""Verify a packaged runtime from a relocated app without development PATH entries."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import psutil

from evidenceforge.examples import collection_digest, discover_examples
from evidenceforge.studio.state_io import private_directory


def run_cli(
    cli: Path,
    arguments: list[str],
    workspace: Path,
    environment: dict[str, str],
    *,
    timeout: int = 30,
    expected_exit_code: int = 0,
) -> str:
    """Run the standalone CLI without development dependencies or Studio state."""
    print(f"Packaged CLI: {arguments}", flush=True)
    result = subprocess.run(
        [str(cli), *arguments],
        cwd=workspace,
        env=environment,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != expected_exit_code:
        raise RuntimeError(f"Packaged CLI failed: {arguments}\n{result.stderr}\n{result.stdout}")
    return result.stdout


def verify_runtime(
    resources: Path, architecture: str, *, app_command: list[str] | None = None
) -> dict[str, str]:
    """Exercise the artifact's checksum-verified runtime and resources in isolation."""
    manifest = json.loads((resources / "manifest.json").read_text())
    selected = manifest["runtimes"][architecture]
    archive = resources / selected["archive"]
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != selected["sha256"]:
            raise ValueError("Packaged runtime checksum does not match its manifest")
    with tempfile.TemporaryDirectory(prefix="eforge standalone 汉 ü ") as temporary:
        root = Path(temporary).resolve()
        if os.name == "nt":
            print("Packaged runtime: install checksum-verified private copy", flush=True)
            installed = subprocess.run(
                [
                    str(resources / "bootstrap/python.exe"),
                    "-I",
                    "-B",
                    "-m",
                    "evidenceforge.studio.windows_runtime",
                    "--resources",
                    str(resources),
                    "--data",
                    str(root / "data"),
                ],
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=180,
                env={
                    key: value
                    for key, value in os.environ.items()
                    if key not in {"PYTHONHOME", "PYTHONPATH", "EFORGE_STUDIO_RUNTIME_ROOT"}
                },
            )
            runtime = Path(json.loads(installed.stdout))
            for relative in (
                "LICENSE.txt",
                "THIRD_PARTY_NOTICES.txt",
                "installer-licenses/NSIS-LICENSE.txt",
                "installer-licenses/TAURI-LICENSE-MIT.txt",
            ):
                assert (runtime / relative).is_file(), f"Missing distribution notice: {relative}"
        else:
            runtime = root / "runtime"
            runtime.mkdir()
            with tarfile.open(archive) as source:
                source.extractall(runtime, filter="data")
        workspace = root / "workspace"
        if os.name == "nt":
            # Match a real Documents/workspace/run hierarchy. The previous shallow
            # smoke missed an exact-row pending name exceeding MAX_PATH at 294 chars.
            workspace = workspace / ("nested Documents 汉 ü " + "w" * 50)
        workspace.mkdir(parents=True)
        environment = {
            **os.environ,
            "PATH": str(Path(os.environ["SystemRoot"]) / "System32")
            if os.name == "nt"
            else "/usr/bin:/bin:/usr/sbin:/sbin",
            "PYTHONHOME": "/deliberately/unavailable/python",
            "PYTHONPATH": "/deliberately/unavailable/packages",
        }
        # A packaged command must not depend on a source-run override inherited
        # from the developer's terminal or a Python installation on PATH.
        for name in list(environment):
            if name.startswith("EFORGE_"):
                del environment[name]
        home = root / "home"
        home.mkdir()
        environment.update(
            {
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / "config"),
                "XDG_DATA_HOME": str(home / "data"),
                "XDG_STATE_HOME": str(home / "state"),
                "XDG_CACHE_HOME": str(home / "cache"),
            }
        )
        if os.name == "nt":
            environment.update(
                {
                    "USERPROFILE": str(home),
                    "LOCALAPPDATA": str(home / "local"),
                    "APPDATA": str(home / "roaming"),
                    "PYTHONUTF8": "0",
                    "PYTHONIOENCODING": "ascii",
                }
            )
        cli = runtime / ("Scripts/eforge.exe" if os.name == "nt" else "bin/eforge")
        run_cli(
            runtime / ("python.exe" if os.name == "nt" else "bin/python3.12"),
            [
                "-I",
                "-B",
                "-c",
                "from evidenceforge.generation.checkpoints.behavior import "
                "validate_generation_behavior_surface; validate_generation_behavior_surface()",
            ],
            workspace,
            {
                key: value
                for key, value in environment.items()
                if key not in {"PYTHONHOME", "PYTHONPATH"}
            },
        )
        examples = json.loads(
            run_cli(
                runtime / ("python.exe" if os.name == "nt" else "bin/python3.12"),
                [
                    "-I",
                    "-B",
                    "-c",
                    "import json,sys; from pathlib import Path; "
                    "from evidenceforge.examples import discover_examples,collection_digest,examples_directory; "
                    "from evidenceforge.artifacts.portable import import_release; "
                    "items=discover_examples(); "
                    "assert (examples_directory()/'README.md').is_file(); "
                    "[import_release(item.root,project_root=Path(sys.argv[1]),allow_hardlinks=True) "
                    "for item in items[:1]]; "
                    "print(json.dumps({'digest':collection_digest(items),'count':len(items)}))",
                    str(workspace / "example-install"),
                ],
                workspace,
                {
                    key: value
                    for key, value in environment.items()
                    if key not in {"PYTHONHOME", "PYTHONPATH"}
                },
            )
        )
        if examples["digest"] != collection_digest(discover_examples()):
            raise ValueError("Packaged example inventory differs from the source collection")
        if manifest["evidenceforge_version"] not in run_cli(
            cli, ["version"], workspace, environment
        ):
            raise ValueError("Packaged CLI version disagrees with the runtime manifest")
        commands = [
            ["version"],
            ["schema", "environment", "--json"],
            ["pack", "list", "--json"],
            ["install-skills", "--agent", "chatgpt"],
        ]
        for command in commands:
            run_cli(cli, command, workspace, environment)
        assert any((workspace / ".agents/skills").rglob("SKILL.md"))
        assert any((workspace / ".agents/skills").rglob("scenario-core.md"))
        for skill in ("scenario", "pack", "industry-pack", "organization-pack"):
            installed = workspace / f".agents/skills/eforge-{skill}/SKILL.md"
            assert "display_name" in installed.read_text(encoding="utf-8")
        lifecycle_reference = next(
            (workspace / ".agents/skills").rglob("artifact-lifecycle.md")
        ).read_text(encoding="utf-8")
        assert "--display-name" in lifecycle_reference and "--clear" in lifecycle_reference
        assert (
            "--expected-digest" in lifecycle_reference and "scenario rename" in lifecycle_reference
        )
        assert "configured project-over-user publisher" in lifecycle_reference
        assert "pack inspect-artifact" in lifecycle_reference
        pack_archive = workspace / "received.efpack"
        built = json.loads(
            run_cli(
                cli,
                [
                    "pack",
                    "build",
                    "package:evidenceforge:organization:metrolink-specialty-care@1.0.0",
                    "--output",
                    str(pack_archive),
                    "--json",
                ],
                workspace,
                environment,
            )
        )
        inspected = json.loads(
            run_cli(cli, ["pack", "inspect", str(pack_archive), "--json"], workspace, environment)
        )
        assert inspected == {"valid": True, "root": built["root"], "members": built["members"]}
        invalid_archive = workspace / "invalid.efpack"
        invalid_archive.write_bytes(b"not a ZIP archive")
        invalid = json.loads(
            run_cli(
                cli,
                ["pack", "inspect", str(invalid_archive), "--json"],
                workspace,
                environment,
                expected_exit_code=2,
            )
        )
        assert set(invalid) == {"valid", "error"} and invalid["valid"] is False
        run_cli(
            cli,
            [
                "pack",
                "publisher",
                "set",
                "native-testing",
                "--display-name",
                "Native Tests",
                "--scope",
                "project",
            ],
            workspace,
            environment,
        )
        for selector in ("scenario.envelope", "pack.envelope"):
            payload = json.loads(
                run_cli(cli, ["schema", selector, "--json"], workspace, environment)
            )
            assert "display_name" in payload["fields"]
        for group, kind, name in (
            ("scenario", "scenario", "_native" + "A" * 300),
            ("pack", "industry", "native-industry-" + "a" * 300),
            ("pack", "organization", "native-organization-" + "a" * 300),
        ):
            inspect_command = "inspect-artifact" if group == "pack" else "inspect"
            draft = json.loads(
                run_cli(
                    cli,
                    [
                        group,
                        "new-draft",
                        name,
                        "--kind",
                        kind,
                        "--display-name",
                        "Friendly Native Title — Équipe",
                        "--json",
                    ],
                    workspace,
                    environment,
                )
            )["path"]
            inspected = json.loads(
                run_cli(cli, [group, inspect_command, draft, "--json"], workspace, environment)
            )
            assert inspected["name"] == name
            assert inspected["display_name"] == "Friendly Native Title — Équipe"
            assert inspected["lifecycle"]["publisher"] == "native-testing"
            assert "version" not in inspected["lifecycle"]
            edited = json.loads(
                run_cli(
                    cli,
                    [group, "display-name", draft, "--value", "Edited Native Title", "--json"],
                    workspace,
                    environment,
                )
            )
            assert edited["name"] == name and edited["display_name"] == "Edited Native Title"
            cleared = json.loads(
                run_cli(
                    cli, [group, "display-name", draft, "--clear", "--json"], workspace, environment
                )
            )
            assert cleared["name"] == name and cleared["display_name"] is None
            renamed = json.loads(
                run_cli(
                    cli,
                    [
                        group,
                        "rename",
                        draft,
                        f"renamed-{kind}",
                        "--expected-digest",
                        cleared["digest"],
                        "--json",
                    ],
                    workspace,
                    environment,
                )
            )
            assert renamed["path"] == draft
            checked = json.loads(
                run_cli(cli, [group, inspect_command, draft, "--json"], workspace, environment)
            )
            assert checked["name"] == f"renamed-{kind}" and checked["display_name"] is None
            assert checked["lifecycle"]["draft_id"] == cleared["lifecycle"]["draft_id"]
            properties = json.loads(
                run_cli(cli, [group, "properties", draft, "--json"], workspace, environment)
            )
            changes = workspace / "properties.json"
            changes.write_text(
                json.dumps(
                    {"display_name": "Native Properties Title", "release_notes": "Native notes"}
                )
            )
            run_cli(
                cli,
                [
                    group,
                    "edit-properties",
                    draft,
                    "--changes",
                    str(changes),
                    "--expected-digest",
                    properties["digest"],
                    "--json",
                ],
                workspace,
                environment,
            )
            properties = json.loads(
                run_cli(cli, [group, "properties", draft, "--json"], workspace, environment)
            )
            assert properties["display_name"] == "Native Properties Title"
            assert properties["lifecycle"]["release_notes"] == "Native notes"
        fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/scenarios/minimal.yaml"
        scenario = workspace / "scenario.yaml"
        shutil.copyfile(fixture, scenario)
        run_cli(
            cli,
            ["validate", str(scenario), "--json"],
            workspace,
            environment,
            timeout=60,
        )
        upgraded = json.loads(
            run_cli(cli, ["scenario", "upgrade", str(scenario), "--json"], workspace, environment)
        )["path"]
        assert (
            json.loads(
                run_cli(cli, ["scenario", "inspect", upgraded, "--json"], workspace, environment)
            )["lifecycle"]["publisher"]
            == "native-testing"
        )
        assert scenario.read_bytes() == fixture.read_bytes()
        run_cli(
            cli,
            ["scenario", "display-name", upgraded, "--value", "Native Generation Title", "--json"],
            workspace,
            environment,
        )
        run_cli(cli, ["scenario", "check", upgraded, "--json"], workspace, environment)
        output = workspace / "generated"
        run_cli(
            cli,
            [
                "generate",
                upgraded,
                "--output",
                str(output),
                "--seed",
                "42",
                "--checkpoint-hours",
                "1",
            ],
            workspace,
            environment,
            timeout=120,
        )
        assert (output / "RESOLVED_SCENARIO.yaml").is_file()
        assert any(
            path.is_file() and path.stat().st_size > 0 for path in (output / "data").rglob("*")
        )
        assert not (output / ".eforge-generation").exists()
        bundle = json.loads(
            run_cli(
                cli,
                ["scenario", "bundle-properties", str(output), "--json"],
                workspace,
                environment,
            )
        )
        assert bundle["complete"] and bundle["data_bytes"] > 0 and bundle["formats"]
        assert bundle["size_bytes"] >= bundle["data_bytes"]
        properties = json.loads(
            run_cli(cli, ["scenario", "properties", upgraded, "--json"], workspace, environment)
        )
        assert (
            properties["validated_with"]["evidenceforge_version"]
            == manifest["evidenceforge_version"]
        )
        verify_macos_native(cli, workspace, environment)
        if app_command is not None:
            retained_python = helper_smoke(app_command, root / "launch")
            verify_packaged_checkpoint(retained_python)
        print("Packaged runtime: remove verification workspace", flush=True)
    print("Packaged runtime: verification passed", flush=True)
    return {
        "architecture": architecture,
        "version": manifest["evidenceforge_version"],
        "runtime_checksum": "passed",
        "generation_behavior": "passed",
        "isolated_cli": "passed",
        "bundled_skills_and_references": "passed",
        "bundled_examples": "passed" if examples["count"] else "empty collection verified",
        "pack_inspection": "passed",
        "artifact_naming": "passed",
        "artifact_properties": "passed",
        "bundle_data_properties": "passed",
        "validation": "passed",
        "checkpoint_enabled_generation": "passed",
        "macos_native_generation_and_evaluation": "passed",
        **({"nested_windows_workspace": "passed"} if os.name == "nt" else {}),
        **(
            {"packaged_startup": "passed", "packaged_checkpoint_resume_equivalence": "passed"}
            if app_command is not None
            else {}
        ),
    }


def verify_macos_native(cli: Path, workspace: Path, environment: dict[str, str]) -> None:
    """Exercise native Mac sources through the selected installed CLI and resources."""
    fixture = (
        Path(__file__).resolve().parents[1] / "tests/fixtures/scenarios/macos-native-smoke.yaml"
    )
    source = workspace / "macos-native-smoke.yaml"
    shutil.copyfile(fixture, source)
    output = workspace / "macos-native-output"
    run_cli(cli, ["validate", str(source), "--json"], workspace, environment, timeout=60)
    run_cli(
        cli,
        ["generate", str(source), "--output", str(output), "--checkpoint-hours", "1"],
        workspace,
        environment,
        timeout=180,
    )
    report = json.loads(
        run_cli(cli, ["eval", str(output), "--format", "json"], workspace, environment, timeout=120)
    )
    assert report["acceptance_passed"] is True, "Mac smoke failed authoritative evaluation"
    for source_id in ("macos_endpoint_security", "macos_unified_log", "zsh_history"):
        assert report["source_counts"].get(source_id, 0) > 0, (
            f"Mac smoke has no {source_id} evidence"
        )
    truth = json.loads((output / "GROUND_TRUTH.json").read_text())
    hosts = truth["macos_native_coverage"]["hosts"]
    assert len(hosts) == 1
    census = hosts[0]["process_census"]
    assert census["complete"] and census["exit_complete"]
    assert census["expected_forks"] == census["published_forks"] > 0
    assert census["expected_execs"] == census["published_execs"] > 0
    assert census["expected_exits"] == census["published_exits"] > 0
    executions: set[str] = set()
    for path in (output / "data").rglob("macos_endpoint_security.ndjson"):
        with path.open() as stream:
            for line in stream:
                row = json.loads(line)
                assert row["version"] == 11
                if row["event_type"] == 9:
                    executions.add(row["event"]["exec"]["target"]["executable"]["path"])
    assert {"/usr/bin/id", "/usr/bin/sw_vers"} <= executions


def helper_smoke(command: list[str], directory: Path) -> Path:
    """Launch the installed shell and authenticate to its retained-runtime helper."""
    environment = {
        **{key: value for key, value in os.environ.items() if not key.startswith("EFORGE_")},
        "EFORGE_STUDIO_HOME": str(directory / "private"),
        "EFORGE_STUDIO_DEFAULT_WORKSPACE": str(directory / "workspace"),
        "PATH": str(Path(os.environ["SystemRoot"]) / "System32")
        if os.name == "nt"
        else "/usr/bin:/bin:/usr/sbin:/sbin",
    }
    working = directory / "launch-directory"
    poison = working / "evidenceforge"
    poison.mkdir(parents=True)
    if os.name != "nt":
        # The native shell installs the runtime before Python starts. Prepare the
        # caller-owned override so its umask cannot create a public Studio root.
        private_directory(directory / "private/data")
        home = directory / "home"
        home.mkdir()
        environment.update(
            HOME=str(home),
            XDG_CONFIG_HOME=str(home / "config"),
            XDG_DATA_HOME=str(home / "data"),
            XDG_CACHE_HOME=str(home / "cache"),
            XDG_STATE_HOME=str(home / "state"),
        )
    (poison / "__init__.py").write_text(
        "raise RuntimeError('Studio imported the launch directory instead of its runtime')\n",
        encoding="utf-8",
    )
    environment["PYTHONPATH"] = str(working)
    environment["PYTHONHOME"] = str(working / "unavailable-python")
    environment["PYTHONUTF8"] = "0"
    environment["PYTHONIOENCODING"] = "ascii"
    process = subprocess.Popen(
        command, env=environment, cwd=working, start_new_session=os.name != "nt"
    )
    helper: psutil.Process | None = None
    try:
        discovery = directory / "private/state/service.json"
        deadline = time.monotonic() + 180
        descriptor: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError("Installed Studio window exited before helper startup")
            try:
                descriptor = json.loads(discovery.read_bytes())
            except (FileNotFoundError, ValueError):
                time.sleep(0.1)
                continue
            break
        if descriptor is None:
            private = directory / "private"
            log = private / "logs/service.log"
            phases: list[str] = []
            if log.is_file():
                with log.open("rb") as stream:
                    stream.seek(max(0, log.stat().st_size - 8192))
                    phases = [
                        f"{role}:{phase}"
                        for role, phase in re.findall(
                            r"Studio lifecycle role=([a-z_]+) phase=([a-z_]+) elapsed_s=",
                            stream.read(8192).decode("utf-8", errors="replace"),
                        )
                    ]
            raise RuntimeError(
                "Installed Studio did not publish helper discovery; "
                f"runtime directory exists: {(private / 'data/runtimes').is_dir()}, "
                f"launch agent exists: {(private / 'state/service-agent.plist').is_file()}, "
                f"startup phases: {', '.join(phases[-10:]) or 'none'}"
            )
        candidate = psutil.Process(descriptor["pid"])
        assert abs(candidate.create_time() - descriptor["created_at"]) < 0.01
        installed_python = Path(candidate.exe()).resolve()
        assert installed_python.is_relative_to((directory / "private/data/runtimes").resolve())
        assert "evidenceforge.studio.bootstrap" in candidate.cmdline()
        helper = candidate
        request = urllib.request.Request(
            f"http://127.0.0.1:{descriptor['port']}/v1/health",
            headers={"X-EForge-Token": descriptor["token"]},
        )
        # Discovery is published before Uvicorn has finished starting. Retain
        # the exact process identity while waiting for its authenticated health.
        while time.monotonic() < deadline:
            if process.poll() is not None or not helper.is_running():
                raise RuntimeError("Installed Studio exited before authenticated readiness")
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    assert response.status == 200
                break
            except urllib.error.HTTPError:
                raise  # Authentication failures must never become readiness retries.
            except (urllib.error.URLError, TimeoutError):
                time.sleep(0.1)
        else:
            raise RuntimeError("Installed Studio helper did not reach authenticated readiness")
        return installed_python
    finally:
        # Clean only this harness's unreaped window and verified helper child.
        try:
            if os.name == "nt":
                if process.poll() is None:
                    process.terminate()
            else:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=15)
        finally:
            if helper is not None:
                try:
                    helper.terminate()
                    helper.wait(timeout=15)
                except psutil.NoSuchProcess:
                    pass


def verify_packaged_checkpoint(python: Path) -> None:
    """Run the same bounded suspension/resume and byte comparison with the packaged CLI."""
    if not python.is_file():
        raise ValueError(f"Missing packaged Python for checkpoint verification: {python}")
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--no-cov",
            "-q",
            "tests/integration/test_checkpoint_smoke.py",
            "-k",
            "default and not 2026",
        ],
        cwd=Path(__file__).resolve().parents[1],
        check=True,
        timeout=600,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("EFORGE_")},
            "EFORGE_CHECKPOINT_TEST_PYTHON": str(python),
            "PYTHONUTF8": "1",
        },
    )
