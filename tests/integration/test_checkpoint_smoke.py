"""Routine native-platform coverage for the complete checkpoint CLI lifecycle."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser
from pathlib import Path

import pytest
import yaml

from evidenceforge.utils.time import parse_duration
from tests.support.macos_smb import macos_smb_scenario
from tests.support.macos_ssh import macos_ssh_scenario
from tests.support.output_equivalence import deterministic_bundle_files


def _cli_command(*arguments: str) -> list[str]:
    return [
        os.environ.get("EFORGE_CHECKPOINT_TEST_PYTHON", sys.executable),
        "-I",
        "-B",
        *(["-X", "utf8"] if os.name == "nt" else []),
        "-m",
        "evidenceforge",
        *arguments,
    ]


def _run_cli(*arguments: str, environment: dict[str, str]) -> str:
    result = subprocess.run(
        _cli_command(*arguments),
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def _cli_environment() -> dict[str, str]:
    return {
        name: value
        for name, value in os.environ.items()
        if not name.startswith("EFORGE_TEST_CHECKPOINT_SYNC_")
    } | {"PYTHONUTF8": "1"}


def _suspend_at_checkpoint(
    scenario: Path,
    output: Path,
    *arguments: str,
    after_hour: int,
    environment: dict[str, str],
) -> dict[str, object]:
    sync = output.parent / "sync"
    sync.mkdir()
    marker = sync / f"{after_hour:020d}.ready"
    suspended_environment = environment | {
        "EFORGE_TEST_CHECKPOINT_SYNC_DIR": str(sync),
        "EFORGE_TEST_CHECKPOINT_SYNC_HOUR": str(after_hour),
        "EFORGE_TEST_CHECKPOINT_SYNC_TIMEOUT": "120",
    }
    # A file avoids pipe-buffer deadlock while the parent waits for the ready marker.
    with (
        (output.parent / "generation-output.txt").open("w+b") as log,
        subprocess.Popen(
            _cli_command(
                "generate",
                str(scenario),
                "--output",
                str(output),
                "--checkpoint-hours",
                "1",
                *arguments,
            ),
            env=suspended_environment,
            stdout=log,
            stderr=subprocess.STDOUT,
        ) as process,
    ):
        try:
            deadline = time.monotonic() + 120
            while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            log.seek(0)
            assert marker.exists(), log.read().decode("utf-8", errors="replace")
            cursor = json.loads(marker.read_bytes())
            assert cursor["completed_simulated_hours"] == after_hour
            assert cursor["phase"] == "collection"
            _run_cli("checkpoint", "suspend", str(output), environment=environment)
            marker.with_suffix(".continue").touch()
            process.wait(timeout=120)
            log.seek(0)
            assert process.returncode == 0, log.read().decode("utf-8", errors="replace")
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=30)
    return cursor


def test_historical_windows_format_survives_exact_cli_resume(
    tmp_path: Path, scenarios_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidenceforge.composition import compiler
    from evidenceforge.composition.artifacts import (
        build_resolved_document,
        serialize_resolved_document,
        verify_generation_bundle,
    )
    from evidenceforge.config import get_config_directory

    data = yaml.safe_load((scenarios_dir / "minimal.yaml").read_text(encoding="utf-8"))
    data["time_window"].update(warmup="1h", duration="3h")
    data["baseline_activity"]["intensity"] = "low"
    data["environment"]["systems"].append(
        {
            "hostname": "JUMP-01",
            "ip": "10.0.0.20",
            "os": "Windows Server 2022",
            "type": "server",
            "services": ["rdp"],
        }
    )
    data["environment"]["network"]["segments"][0]["systems"].append("JUMP-01")
    data["output"]["logs"] = [{"format": name} for name in ("windows", "zeek", "ecar")]
    data["storyline"] = [
        {
            "id": f"jump-{index}",
            "time": when,
            "actor": "test_user",
            "system": "JUMP-01",
            "activity": "Connect to the jump host over RDP",
            "events": [{"type": "rdp_session", "source_ip": "10.0.0.1"}],
        }
        for index, when in enumerate(("+10m", "+2h10m"), start=1)
    ]
    authored = tmp_path / "scenario.yaml"
    authored.write_text(yaml.safe_dump(data), encoding="utf-8")

    # Freeze this release template through the real compiler so all resolved hashes agree.
    format_path = "formats/windows_event_security.yaml"
    defaults = compiler._load_packaged_defaults()
    format_data = defaults[format_path]
    legacy_template = (
        get_config_directory() / "renderer_compat" / "windows_security_legacy_4624.j2"
    ).read_text(encoding="utf-8")
    legacy_format = {
        **format_data,
        "output": {**format_data["output"], "template": legacy_template},
    }
    with monkeypatch.context() as patch:
        patch.setattr(
            compiler, "_load_packaged_defaults", lambda: defaults | {format_path: legacy_format}
        )
        frozen = build_resolved_document(
            compiler.compile_scenario(authored, project_root=tmp_path, generation_seed=42)
        )
    scenario = tmp_path / "RESOLVED_SCENARIO.yaml"
    scenario.write_bytes(serialize_resolved_document(frozen))

    output = tmp_path / "suspended"
    control = tmp_path / "control"
    environment = _cli_environment()
    _suspend_at_checkpoint(scenario, output, after_hour=2, environment=environment)
    status = json.loads(
        _run_cli("checkpoint", "status", str(output), "--json", environment=environment)
    )
    verified = json.loads(
        _run_cli("checkpoint", "verify", str(output), "--json", environment=environment)
    )
    assert verified["compatibility_level"] == verified["output_equivalence"] == "exact", verified
    assert 2 <= verified["simulated_hour"] <= 3
    _run_cli(
        "generate",
        "--output",
        str(output),
        "--resume",
        "--resume-policy",
        "exact",
        environment=environment,
    )
    _run_cli(
        "generate",
        str(scenario),
        "--output",
        str(control),
        "--checkpoint-hours",
        "1",
        environment=environment,
    )

    security = next(output.joinpath("data").glob("JUMP-01*/windows_event_security.xml"))
    logon_times: list[datetime] = []
    for event in ET.parse(security).getroot().findall(".//{*}Event"):
        if event.findtext("./{*}System/{*}EventID") != "4624":
            continue
        fields = {
            field.attrib["Name"]: field.text for field in event.findall("./{*}EventData/{*}Data")
        }
        if fields.get("LogonType") != "10" or fields.get("TargetUserName") != "test_user":
            continue
        names = list(fields)
        assert names.index("LogonGuid") == names.index("LogonType") + 1
        assert names.index("LogonGuid") < names.index("WorkstationName")
        timestamp = event.find("./{*}System/{*}TimeCreated")
        assert timestamp is not None
        logon_times.append(datetime.fromisoformat(timestamp.attrib["SystemTime"]))
    renderer = (
        "windows-security-legacy-4624-v1:"
        "9105da9f0bac0972d9bf29c11e121097f935cfeb5149e6c962497483aba7a87d"
    )
    assert status["diagnostics"]["stored_components"]["windows_security_renderer"] == renderer
    assert status["diagnostics"]["current_components"]["windows_security_renderer"] == renderer

    # Compare the full artifact inventory and bytes apart from the runtime log and manifest.
    # Compare verified manifests separately, allowing their timestamps and tested resume history.
    assert deterministic_bundle_files(output) == deterministic_bundle_files(control)
    resumed_manifest = verify_generation_bundle(output)
    uninterrupted_manifest = verify_generation_bundle(control)
    provenance = resumed_manifest.pop("resume_provenance")
    assert uninterrupted_manifest.pop("resume_provenance") is None
    assert provenance["origin_fingerprint"] == provenance["current_fingerprint"]
    assert provenance["migration_count"] == 0
    (transition,) = provenance["transitions"]
    assert transition["classification"] == transition["accepted_policy"] == "exact"
    assert transition["cursor"]["completed_simulated_hours"] == verified["simulated_hour"]
    (before_resume, after_resume) = logon_times
    assert before_resume < datetime.fromisoformat(transition["cursor"]["next_hour"]) < after_resume
    del resumed_manifest["created_at"], uninterrupted_manifest["created_at"]
    assert resumed_manifest == uninterrupted_manifest


@pytest.mark.parametrize(
    "target,start,macos,smb_server,ssh_client,macos_receiver,authored_close",
    [
        ("default", None, False, None, False, False, False),
        ("sof-elk", None, False, None, False, False, False),
        pytest.param(
            "default",
            "2026-10-09T09:59:17.125Z",
            False,
            None,
            False,
            False,
            False,
            marks=pytest.mark.slow,
        ),
        pytest.param("default", None, True, None, False, False, False, marks=pytest.mark.slow),
        pytest.param("default", None, True, "windows", False, False, False, marks=pytest.mark.slow),
        pytest.param("default", None, True, "linux", False, False, False, marks=pytest.mark.slow),
        pytest.param(
            "default", None, True, None, True, False, False, marks=pytest.mark.slow, id="mac-ssh"
        ),
        pytest.param(
            "default",
            None,
            True,
            None,
            True,
            True,
            False,
            marks=pytest.mark.slow,
            id="mac-ssh-receiver",
        ),
        pytest.param(
            "default",
            None,
            True,
            None,
            True,
            True,
            True,
            marks=pytest.mark.slow,
            id="mac-ssh-authored-close",
        ),
    ],
)
def test_short_generation_checkpoint_suspension_and_resume(
    tmp_path: Path,
    scenarios_dir: Path,
    target: str,
    start: str | None,
    macos: bool,
    smb_server: str | None,
    ssh_client: bool,
    macos_receiver: bool,
    authored_close: bool,
    native: bool = False,
    helpers: bool = False,
    denied_launch: bool = False,
    failed_exec: bool = False,
    persistence: bool = False,
    persistence_active: bool = False,
    persistence_group: bool = False,
    history_spillage: bool = False,
    endpoint_forks: bool = False,
    finder: bool = False,
    terminal_id: str | None = None,
    complete_native_ssh: bool = False,
    ssh_pty: bool = False,
    native_system_job: bool = False,
    linux_console: bool = False,
) -> None:
    scenario_path = (
        Path("scenarios/macos-workstation-example/scenario.yaml")
        if macos
        else Path("tests/fixtures/scenarios")
        / ("checkpoint-all-formats.yaml" if target == "sof-elk" else "minimal.yaml")
    )
    scenario_data = yaml.safe_load(scenario_path.read_text(encoding="utf-8"))
    if ssh_client:
        scenario_data = macos_ssh_scenario(
            scenarios_dir, macos_receiver=macos_receiver, authored_close=authored_close
        ).model_dump(mode="json", exclude_none=True)
        if macos_receiver:
            scenario_data["storyline"][1]["time"] = "+50m"
        if macos_receiver and not authored_close:
            # The checkpoint must catch this unauthored close still pending. A command
            # 30 minutes into the session requires it to outlast the hour boundary, while
            # its end stays sampled with no authored owner.
            scenario_data["storyline"][1]["event_spacing"] = {"mode": "interval", "interval": "30m"}
            # A qualified literal query is valid under complete native coverage and PTY.
            scenario_data["storyline"][1]["events"].append(
                {
                    "type": "process",
                    "process_name": "/usr/bin/id",
                    "command_line": "/usr/bin/id",
                    "supplementary": "none",
                }
            )
        if authored_close:
            scenario_data["storyline"][1]["time"] = "+1h50m"
            scenario_data["storyline"][2]["time"] = "+2h20m"
        second_session = dict(scenario_data["storyline"][1])
        second_session.update(id="ssh-after-resume", time="+2h30m" if authored_close else "+1h30m")
        scenario_data["storyline"].append(second_session)
        if authored_close:
            second_close = dict(scenario_data["storyline"][2])
            second_close.update(id="close-after-resume", time="+2h45m")
            scenario_data["storyline"].append(second_close)
    if complete_native_ssh:
        assert ssh_client
        scenario_data["macos_process_coverage"] = "complete"
        scenario_data["output"]["logs"].append({"format": "macos_endpoint_security"})
        scenario_data["baseline_activity"]["traffic_rates"] = {
            "user_activity": 1,
            "persona_connections": 1,
        }
    if ssh_pty:
        assert ssh_client and macos_receiver and complete_native_ssh
        for entry in scenario_data["storyline"]:
            for event in entry["events"]:
                if event["type"] == "ssh_session":
                    event["pty"] = True
        scenario_data["storyline"].extend(
            [
                {
                    "id": "pty-query-before-checkpoint",
                    "time": "+55m",
                    "actor": "test_user",
                    "system": "SSH-TEST",
                    "activity": "PTY query before checkpoint",
                    "events": [
                        {
                            "type": "process",
                            "process_name": "/usr/bin/id",
                            "command_line": "/usr/bin/id",
                            "supplementary": "none",
                        }
                    ],
                },
                {
                    "id": "pty-query-after-checkpoint",
                    "time": "+2h10m",
                    "actor": "test_user",
                    "system": "SSH-TEST",
                    "activity": "PTY query after checkpoint",
                    "events": [
                        {
                            "type": "process",
                            "process_name": "/usr/bin/sw_vers",
                            "command_line": "/usr/bin/sw_vers",
                            "supplementary": "none",
                        }
                    ],
                },
            ]
        )
    if smb_server is not None:
        scenario_data = macos_smb_scenario(scenarios_dir, server_platform=smb_server).model_dump(
            mode="json", exclude_none=True
        )
        second_read = dict(scenario_data["storyline"][0])
        second_read.update(id="read-after-resume", time="+1h30m")
        scenario_data["storyline"].append(second_read)
        scenario_data["storyline"].insert(
            0,
            {
                "id": "mac-local-login",
                "time": "+1m",
                "actor": "test_user",
                "system": "TEST-01",
                "activity": "Start the Mac session owning shared-file activity",
                "events": [{"type": "logon", "logon_type": 2}],
            },
        )
    if endpoint_forks:
        scenario_data["output"]["logs"].append({"format": "macos_endpoint_security"})
        for system in scenario_data["environment"]["systems"]:
            if system["os"].startswith("macOS"):
                system["os_build"] = "26A100"
    if native:
        scenario_data["output"]["logs"].append({"format": "macos_unified_log"})
        scenario_data["storyline"] = [
            {
                "id": f"workspace-{index}",
                "time": when,
                "actor": "alex",
                "system": "MAC-01",
                "activity": "Local session transition across checkpoint recovery",
                "events": [{"type": kind, **({"logon_type": 2} if kind == "logon" else {})}],
            }
            for index, (when, kind) in enumerate(
                [
                    ("+30s", "logon"),
                    ("+1m", "logoff"),
                    ("+2m", "logon"),
                    ("+1h10m", "logoff"),
                    ("+1h11m", "logon"),
                ]
            )
        ]
    if finder:
        scenario_data["macos_process_coverage"] = "partial"
        scenario_data["output"]["logs"].append({"format": "macos_endpoint_security"})
        scenario_data["storyline"] = [
            {
                "id": f"finder-{index}",
                "time": when,
                "actor": "alex",
                "system": "MAC-01",
                "activity": "Invented Finder startup across checkpoint recovery",
                "events": [
                    {
                        "type": "process",
                        "launch_method": "finder",
                        "supplementary": "none",
                        "process_name": "/Applications/EForgeReference.app/Contents/MacOS/EForgeReference",
                    }
                ],
            }
            for index, when in enumerate(("+30m", "+2h10m"))
        ]
    if denied_launch or failed_exec:
        scenario_data["storyline"] = [
            {
                "id": "caller-before-checkpoint",
                "time": "+1m",
                "actor": "alex",
                "system": "MAC-01",
                "activity": "Retain the caller across recovery",
                "events": [
                    {"type": "process", "process_name": "/bin/zsh", "process_ref": "caller"}
                ],
            },
            {
                "id": "denied-after-checkpoint",
                "time": "+1h10m",
                "actor": "alex",
                "system": "MAC-01",
                "activity": "Reject a launch before allocating a child",
                "events": [
                    {
                        "type": "process",
                        "process_name": "/usr/local/libexec/invented-blocked-helper",
                        "parent_ref": "caller",
                        "outcome": "exec_failed" if failed_exec else "denied",
                    }
                ],
            },
        ]
    if persistence:
        scenario_data = yaml.safe_load(
            (
                Path("scenarios/macos-persistence-example")
                / ("group-cleanup.yaml" if persistence_group else "scenario.yaml")
            ).read_text()
        )
        # Suspension requested at hour 2 may seal at hour 3 (16:00). Keep the
        # loaded job through either allowed recovery cursor, then complete it.
        times = (
            ("+1m", "+2m", "+3m", "+4m", "+50m", "+2h10m", "+2h11m", "+2h12m")
            if persistence_active
            else ("+1m", "+2m", "+3m", "+2h10m", "+2h11m", "+2h12m", "+2h13m", "+2h14m")
        )
        if persistence_group:
            times = ("+1m", "+2m", "+3m", "+49m", "+50m", "+51m", "+2h10m", "+2h12m")
        for step, when in zip(scenario_data["storyline"], times, strict=True):
            step["time"] = when
    if history_spillage:
        scenario_data["storyline"] = [
            {
                "id": "history-login",
                "time": "+2m",
                "actor": "alex",
                "system": "MAC-01",
                "activity": "Open the explicit local history owner",
                "events": [{"type": "logon", "logon_type": 2}],
            },
            *[
                {
                    "id": f"history-{index}",
                    "time": when,
                    "actor": "alex",
                    "system": "MAC-01",
                    "activity": "Invented interactive submission across recovery",
                    "events": [
                        {
                            "type": "spillage",
                            "surface": "shell_history",
                            "value": f"EvidenceForgeFake_CHECKPOINT_{index}",
                        }
                    ],
                }
                for index, when in enumerate(("+50m", "+1h30m"))
            ],
        ]
    scenario_data["time_window"].update(warmup="1h", duration="3h")
    scenario_data["baseline_activity"]["intensity"] = "low"
    if terminal_id is not None:
        scenario_data["macos_process_coverage"] = "complete"
        scenario_data["output"]["logs"] = [
            {"format": "ecar"},
            {"format": "macos_endpoint_security"},
            {"format": "zsh_history"},
            {"format": "zeek"},
        ]
        scenario_data["environment"]["deployment_overrides"] = [
            {
                "system": "MAC-01",
                "user_applications": [{"user": "alex", "applications": [terminal_id]}],
            }
        ]
        scenario_data["baseline_activity"]["traffic_rates"] = {
            "user_activity": 1,
            "persona_connections": 1,
        }
        scenario_data["storyline"] = [
            {
                "id": "cleanup-owner-login",
                "time": "+0s",
                "actor": "alex",
                "system": "MAC-01",
                "activity": "Establish the explicit session owned by fixture cleanup",
                "events": [{"type": "logon", "logon_type": 2}],
            },
            {
                "id": "close-warmup",
                "time": "+30s",
                "actor": "alex",
                "system": "MAC-01",
                "activity": "Close the explicit setup desktop",
                "events": [{"type": "logoff"}],
            },
            {
                "id": "fresh-login",
                "time": "+1m",
                "actor": "alex",
                "system": "MAC-01",
                "activity": "Start the measured terminal workload",
                "events": [{"type": "logon", "logon_type": 2}],
            },
            *[
                {
                    "id": f"query-{i}",
                    "time": when,
                    "actor": "alex",
                    "system": "MAC-01",
                    "activity": "Local query across checkpoint recovery",
                    "events": [
                        {"type": "process", "process_name": "/usr/bin/id", "supplementary": "none"}
                    ],
                }
                for i, when in enumerate(("+2m", "+1h30m"))
            ],
        ]
    if helpers:
        # Cross the normal GUI session close, not only the collection cutoff.
        scenario_data["output"]["logs"].append({"format": "macos_endpoint_security"})
        scenario_data["time_window"]["duration"] = "12h"
        # Exercise helper retention with the established high-intensity seed;
        # low-intensity baseline may legitimately start no browser before recovery.
        scenario_data["baseline_activity"]["intensity"] = "high"
        scenario_data["environment"]["deployment_overrides"] = [
            {
                "system": "MAC-01",
                "user_applications": [{"user": "alex", "applications": ["chrome", "macos-zsh"]}],
            }
        ]
        from evidenceforge.generation.activity.application_catalog import application_descriptor

        chrome = application_descriptor("chrome")["platforms"]["macos"]
        child_command = chrome["children"][0]
        scenario_data.setdefault("storyline", []).extend(
            [
                {
                    "id": "helper-owner-login",
                    "time": "+48m",
                    "actor": "alex",
                    "system": "MAC-01",
                    "activity": "Own the retained browser helper fixture",
                    "events": [{"type": "logon", "logon_type": 2}],
                },
                {
                    "id": "retained-browser",
                    "time": "+49m",
                    "actor": "alex",
                    "system": "MAC-01",
                    "activity": "Start or reuse the exact browser owner",
                    "events": [
                        {
                            "type": "process",
                            "process_name": chrome["image_path"],
                            "command_line": shlex.join((chrome["image_path"],)),
                            "process_ref": "retained-browser",
                            "supplementary": "none",
                        }
                    ],
                },
                {
                    "id": "retained-helper",
                    "time": "+50m",
                    "actor": "alex",
                    "system": "MAC-01",
                    "activity": "Keep a positive helper across recovery",
                    "events": [
                        {
                            "type": "process",
                            "process_name": shlex.split(child_command)[0],
                            "command_line": child_command,
                            "parent_ref": "retained-browser",
                            "supplementary": "none",
                        }
                    ],
                },
                {
                    "id": "helper-owner-close",
                    "time": "+10h",
                    "actor": "alex",
                    "system": "MAC-01",
                    "activity": "Close the retained browser session",
                    "events": [{"type": "logoff"}],
                },
            ]
        )
    if start is not None:
        scenario_data["time_window"]["start"] = start
        scenario_data["storyline"] = [
            {
                "id": f"authored-{index}",
                "time": time,
                "actor": "test_user",
                "system": "TEST-01",
                "activity": "Authored process across checkpoint recovery",
                "events": [
                    {
                        "type": "process",
                        "process_name": r"C:\Windows\System32\cmd.exe",
                        "command_line": f"cmd.exe /c echo checkpoint-hour-{index}",
                    }
                ],
            }
            for index, time in enumerate(["+30m", "+1h30m"])
        ]
    if native_system_job:
        scenario_data = yaml.safe_load(
            Path("scenarios/macos-persistence-example/native-system-job.yaml").read_text()
        )
        scenario_data["time_window"]["duration"] = "3h"
        # Retain a running job and its post-fork process group at the checkpoint,
        # then exit, reactivate the loaded definition and unload after recovery.
        later = {"job-6": "+2h10m", "job-7": "+2h20m", "job-8": "+2h30m", "job-unload": "+2h40m"}
        for entry in scenario_data["storyline"]:
            entry["time"] = later.get(entry["id"], entry["time"])
    if linux_console:
        scenario_data["environment"]["systems"][0].update(os="Ubuntu 24.04", type="server")
        scenario_data["output"]["logs"] = [
            {"format": "ecar"},
            {"format": "syslog"},
            {"format": "zeek"},
        ]
        scenario_data["storyline"] = [
            {
                "id": name,
                "time": when,
                "actor": "test_user",
                "system": "TEST-01",
                "activity": "Console lifetime across exact checkpoint recovery",
                "events": events,
            }
            for name, when, events in [
                ("console-open", "+30m", [{"type": "logon", "logon_type": 2}]),
                (
                    "console-after-resume",
                    "+1h30m",
                    [
                        {
                            "type": "process",
                            "process_name": "/usr/bin/id",
                            "command_line": "/usr/bin/id",
                            "supplementary": "none",
                        }
                    ],
                ),
                ("console-close", "+1h40m", [{"type": "logoff"}]),
                ("console-reopen", "+2h10m", [{"type": "logon", "logon_type": 2}]),
                ("console-final-close", "+2h40m", [{"type": "logoff"}]),
            ]
        ]
    scenario = tmp_path / "scenario.yaml"
    scenario.write_text(yaml.safe_dump(scenario_data), encoding="utf-8")
    seed = "123" if macos else "42"
    output = tmp_path / "suspended"
    control = tmp_path / "control"
    environment = _cli_environment()
    cursor = _suspend_at_checkpoint(
        scenario, output, "--seed", seed, "--target", target, after_hour=2, environment=environment
    )

    status = json.loads(
        _run_cli("checkpoint", "status", str(output), "--json", environment=environment)
    )
    assert status["state"] == "resumable"
    assert status["suspended"] is True
    assert 2 <= status["simulated_hour"] < 4
    index = output / ".eforge-generation" / "CURRENT.json"
    before_verify = index.read_bytes()
    if macos_receiver:
        from evidenceforge.generation.checkpoints.packed import loads
        from evidenceforge.generation.checkpoints.store import IncrementalCheckpointStore

        store = IncrementalCheckpointStore(output)
        recovery = store.recover(read_only=True)
        head = loads(store.read_head(recovery, "activity-generator"))
        assert any(
            any(
                isinstance(member, list)
                and member
                and member[0] == ("macos-v3-pty" if ssh_pty else "macos-v2")
                for member in row
            )
            for row in head["ssh_lifecycles"]
        ), "The checkpoint must retain an active Mac receiver close continuation"
        if authored_close:
            assert any(len(row) == 32 and row[31] is not None for row in head["ssh_lifecycles"]), (
                "The active continuation must retain its authored end owner"
            )
        else:
            assert all(len(row) != 32 or row[31] is None for row in head["ssh_lifecycles"]), (
                "An unauthored continuation must not gain an authored end owner"
            )
    if linux_console:
        from evidenceforge.generation.checkpoints.packed import loads
        from evidenceforge.generation.checkpoints.state_values import decode_state_value
        from evidenceforge.generation.checkpoints.store import IncrementalCheckpointStore

        store = IncrementalCheckpointStore(output)
        recovery = store.recover(read_only=True)
        head = loads(store.read_head(recovery, "state-manager"))
        processes = decode_state_value(head["stores"]["_running_processes"])
        logins = [
            process
            for _key, process in processes
            if process.image == "/bin/login" and process.command_line == "/bin/login -- test_user"
        ]
        assert logins and all(process.execution_ordinal == 1 for process in logins)
        assert all(process.prior_executions[0].image == "/sbin/agetty" for process in logins)
    retained_helpers: set[str] = set()
    if native_system_job:
        from evidenceforge.generation.checkpoints.packed import loads
        from evidenceforge.generation.checkpoints.state_values import decode_state_value
        from evidenceforge.generation.checkpoints.store import IncrementalCheckpointStore

        store = IncrementalCheckpointStore(output)
        recovery = store.recover(read_only=True)
        head = loads(store.read_head(recovery, "state-manager"))
        processes = decode_state_value(head["stores"]["_running_processes"])
        jobs = [process for _key, process in processes if process.image == "/usr/bin/true"]
        assert len(jobs) == 1 and jobs[0].execution_ordinal == 2, (
            cursor,
            [(process.image, process.end_time) for _key, process in processes],
        )
        assert jobs[0].job_control.pgid == jobs[0].job_control.session.sid == jobs[0].pid
        assert "OSLogRateLimit=64" in jobs[0].environment
    if terminal_id is not None:
        from evidenceforge.generation.checkpoints.packed import loads
        from evidenceforge.generation.checkpoints.state_values import decode_state_value
        from evidenceforge.generation.checkpoints.store import IncrementalCheckpointStore

        store = IncrementalCheckpointStore(output)
        recovery = store.recover(read_only=True)
        head = loads(store.read_head(recovery, "state-manager"))
        processes = decode_state_value(head["stores"]["_running_processes"])
        app_suffix = "/Terminal" if terminal_id == "macos-terminal" else "/iTerm2"
        apps = [process for _key, process in processes if process.image.endswith(app_suffix)]
        assert apps and all(process.execution_ordinal == 2 for process in apps)
        assert len({process.logon_id for process in apps}) == len(apps)
        shells = [
            process
            for _key, process in processes
            if process.image == "/bin/zsh" and process.privilege_drop is not None
        ]
        assert shells and all(process.credentials.effective_uid != 0 for process in shells)
    if finder:
        from evidenceforge.generation.checkpoints.packed import loads
        from evidenceforge.generation.checkpoints.state_values import decode_state_value
        from evidenceforge.generation.checkpoints.store import IncrementalCheckpointStore

        store = IncrementalCheckpointStore(output)
        recovery = store.recover(read_only=True)
        head = loads(store.read_head(recovery, "state-manager"))
        processes = decode_state_value(head["stores"]["_running_processes"])
        apps = [
            process for _key, process in processes if process.image.endswith("/EForgeReference")
        ]
        assert len(apps) == 1 and apps[0].execution_ordinal == 2
        assert apps[0].service_drop is not None and apps[0].service_drop.gui_session is not None
    if helpers:
        from evidenceforge.generation.checkpoints.packed import loads
        from evidenceforge.generation.checkpoints.state_values import decode_state_value
        from evidenceforge.generation.checkpoints.store import IncrementalCheckpointStore

        store = IncrementalCheckpointStore(output)
        recovery = store.recover(read_only=True)
        head = loads(store.read_head(recovery, "state-manager"))
        processes = decode_state_value(head["stores"]["_running_processes"])
        retained_helpers = {
            process.ecar_object_id for _key, process in processes if "/Helpers/" in process.image
        }
        assert retained_helpers, "The checkpoint must retain live browser helpers"
    retained_group: set[str] = set()
    if persistence:
        from evidenceforge.generation.checkpoints.packed import loads
        from evidenceforge.generation.checkpoints.state_values import decode_state_value
        from evidenceforge.generation.checkpoints.store import IncrementalCheckpointStore

        store = IncrementalCheckpointStore(output)
        recovery = store.recover(read_only=True)
        head = loads(store.read_head(recovery, "state-manager"))
        processes = decode_state_value(head["stores"]["_running_processes"])
        members = [
            process
            for _key, process in processes
            if process.image
            in {
                "/usr/local/libexec/invented-worker",
                "/usr/local/libexec/invented-helper-1",
                "/usr/local/libexec/invented-helper-2",
            }
        ]
        assert len(members) == (3 if persistence_group else 1 if persistence_active else 0)
        if members:
            assert len({member.job_control for member in members}) == 1
        retained_group = {member.ecar_object_id for member in members}
    _run_cli("checkpoint", "verify", str(output), environment=environment)
    assert index.read_bytes() == before_verify
    _run_cli("generate", "--output", str(output), "--resume", environment=environment)
    assert not (output / ".eforge-generation").exists()
    _run_cli(
        "generate",
        str(scenario),
        "--output",
        str(control),
        "--seed",
        seed,
        "--checkpoint-hours",
        "0",
        "--target",
        target,
        environment=environment,
    )
    resumed_files = deterministic_bundle_files(output)
    assert resumed_files == deterministic_bundle_files(control)
    if finder:
        truth = json.loads((output / "GROUND_TRUTH.json").read_text())
        pids = {
            event["attributes"]["pid"]
            for event in truth["events"]
            if (event.get("storyline_id") or "").startswith("finder-")
        }
        assert len(pids) == 2
        for pid in pids:
            targets = [
                json.loads(line)["event"]["exec"]["target"]["executable"]["path"]
                for name, content in resumed_files.items()
                if name.endswith("macos_endpoint_security.ndjson")
                for line in content.splitlines()
                if (row := json.loads(line))["event_type"] == 9
                and row["event"]["exec"]["target"]["audit_token"]["pid"] == pid
            ]
            assert targets == [
                "/usr/libexec/xpcproxy",
                "/Applications/EForgeReference.app/Contents/MacOS/EForgeReference",
            ]
    if endpoint_forks:
        from evidenceforge.formats.macos_endpoint_security import decode_endpoint_security_record

        native_by_source = {
            name: [json.loads(line) for line in content.splitlines()]
            for name, content in resumed_files.items()
            if name.endswith("/macos_endpoint_security.ndjson")
        }
        receiver = [
            row for name, rows in native_by_source.items() if "/SSH-TEST." in name for row in rows
        ]
        from tests.support.macos_ssh import assert_native_ssh_receiver_lifecycle

        assert_native_ssh_receiver_lifecycle(receiver, closed=True, sessions=2)
        for rows in native_by_source.values():
            for row in rows:
                decode_endpoint_security_record(json.dumps(row))
                assert row["version"] == 11 and row["event_type"] in {9, 11, 15}
            global_sequences = [row["global_seq_num"] for row in rows]
            assert global_sequences == sorted(set(global_sequences))
    if denied_launch or failed_exec:
        assert b"invented-blocked-helper" not in b"".join(
            content for name, content in resumed_files.items() if name.startswith("data/")
        )
        truth = json.loads((output / "GROUND_TRUTH.json").read_text())
        denied = next(
            row for row in truth["events"] if row["storyline_id"] == "denied-after-checkpoint"
        )
        assert denied["emitted"] is False
        assert denied["attributes"]["outcome"] == ("exec_failed" if failed_exec else "denied")
        assert denied["skipped_reason"] == (
            "exec_failed_caller_preserved" if failed_exec else "execution_denied_before_spawn"
        )
    if history_spillage:
        history = b"\n".join(
            value for name, value in resumed_files.items() if name.endswith(".zsh_history")
        )
        assert history.count(b"EvidenceForgeFake_CHECKPOINT_0") == 1
        assert history.count(b"EvidenceForgeFake_CHECKPOINT_1") == 1
        truth = json.loads((output / "GROUND_TRUTH.json").read_text())
        spills = [row for row in truth["events"] if row["kind"] == "spillage"]
        assert len(spills) == 2 and all(row["emitted"] for row in spills)
        assert all(row["attributes"]["expected_sources"] == ["zsh_history"] for row in spills)
    if persistence_group:
        truth = json.loads((output / "GROUND_TRUTH.json").read_text())
        unload = next(
            event
            for event in truth["events"]
            if event.get("attributes", {}).get("launchd_operation") == "unload"
        )
        assert set(unload["attributes"]["process_object_ids"]) == retained_group
        ends = [
            json.loads(line)["objectID"]
            for name, content in resumed_files.items()
            if name.endswith("/ecar.json")
            for line in content.splitlines()
            if json.loads(line)["action"] == "TERMINATE"
        ]
        assert all(ends.count(object_id) == 1 for object_id in retained_group)
    if native:
        from evidenceforge.formats.macos_unified_log import decode_unified_log_record

        records = [
            decode_unified_log_record(line)
            for name, content in resumed_files.items()
            if name.endswith("/macos_unified_log.ndjson")
            for line in content.splitlines()
        ]
        assert len(records) >= 2
        assert len({record.boot_uuid for record in records}) == 1
        assert len({record.process_id for record in records}) == 1
        # Assert observations on both sides of the recovery cursor; session-close
        # holds and modeled source clocks need not equal authored minute anchors.
        cursor_time = datetime(2026, 10, 19, 15, tzinfo=UTC)
        timestamps = [datetime.fromisoformat(record.timestamp) for record in records]
        assert any(timestamp < cursor_time for timestamp in timestamps)
        assert any(timestamp > cursor_time for timestamp in timestamps)
    if helpers:
        rows = [
            json.loads(line)
            for name, content in resumed_files.items()
            if "/MAC-01." in name and name.endswith("/ecar.json")
            for line in content.splitlines()
        ]
        ends = {row["objectID"]: row for row in rows if row["action"] == "TERMINATE"}
        cursor_ms = int(datetime(2026, 10, 19, 15, tzinfo=UTC).timestamp() * 1000)
        assert retained_helpers <= ends.keys()
        assert all(ends[object_id]["timestamp_ms"] > cursor_ms for object_id in retained_helpers)
        native_helpers = [
            row["event"]["exec"]
            for name, content in resumed_files.items()
            if name.endswith("macos_endpoint_security.ndjson")
            for line in content.splitlines()
            if (row := json.loads(line))["event_type"] == 9
            and "/Helpers/" in row["event"]["exec"]["target"]["executable"]["path"]
        ]
        assert native_helpers
        assert all("--seatbelt-client=3" in payload["args"] for payload in native_helpers)
        assert all(
            payload["fds"][-1]["fd"] == 3 and payload["fds"][-1]["fdtype"] == 6
            for payload in native_helpers
        )
    if start is not None:
        for index in range(2):
            assert any(
                f"checkpoint-hour-{index}".encode() in content
                for name, content in resumed_files.items()
                if name.startswith("data/")
            )
    if ssh_client:
        client_ecar = next(
            content
            for name, content in resumed_files.items()
            if "/TEST-01." in name and name.endswith("/ecar.json")
        )
        rows = [json.loads(line) for line in client_ecar.splitlines()]
        clients = {
            row["objectID"]: row
            for row in rows
            if row["object"] == "PROCESS"
            and (
                row["action"] == "CREATE"
                or (row["action"] == "MODIFY" and row["properties"].get("operation") == "exec")
            )
            and row["properties"]["image_path"] == "/usr/bin/ssh"
        }
        assert len(clients) >= 2
        terminated = {row["objectID"] for row in rows if row["action"] == "TERMINATE"}
        # Baseline clients can outlive collection. Require termination only for
        # their transports that close inside the window; no retrospective or
        # post-window endpoint close is fabricated for the other clients.
        conn_closes = {}
        for name, content in resumed_files.items():
            if not name.endswith("/conn.json"):
                continue
            for line in content.splitlines():
                conn = json.loads(line)
                if conn["id.resp_p"] != 22 or conn.get("duration") is None:
                    continue
                key = tuple(
                    str(conn[field])
                    for field in ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")
                )
                ts = conn["ts"]
                opened = datetime.fromisoformat(ts).timestamp() if type(ts) is str else ts
                conn_closes[key] = max(conn_closes.get(key, 0), opened + conn["duration"])
        client_closes = {}
        for row in rows:
            if row["object"] != "FLOW" or row.get("actorID") not in clients:
                continue
            props = row["properties"]
            key = tuple(str(props[field]) for field in ("src_ip", "src_port", "dst_ip", "dst_port"))
            if key in conn_closes:
                client_closes[row["actorID"]] = conn_closes[key]
        # Zeek emits these connection rows at close. A connection still open
        # at collection end need not have a row or an endpoint termination.
        cutoff = (
            datetime.fromisoformat(scenario_data["time_window"]["start"])
            + parse_duration(scenario_data["time_window"]["duration"])
        ).timestamp()
        eligible = {oid for oid, close in client_closes.items() if close < cutoff}
        assert len(eligible) >= 2 and eligible <= terminated
    elif smb_server is not None:
        client_ecar = next(
            content
            for name, content in resumed_files.items()
            if "/TEST-01." in name and name.endswith("/ecar.json")
        )
        reads = [
            json.loads(line)
            for line in client_ecar.splitlines()
            if json.loads(line).get("properties", {}).get("file_path")
            == "/Volumes/team/Reports/plan.txt"
        ]
        assert len(reads) >= 2
    elif linux_console:
        assert any(
            row.get("properties", {}).get("operation") == "exec"
            and row["properties"].get("image_path") == "/bin/login"
            for name, content in resumed_files.items()
            if name.endswith("/ecar.json")
            for line in content.splitlines()
            if line
            for row in (json.loads(line),)
        )
    elif macos:
        if (
            not denied_launch
            and not failed_exec
            and not persistence
            and not native
            and not native_system_job
            # Finder launches are GUI activity; incidental baseline sampling
            # need not produce a shell-history file for this workload.
            and not finder
        ):
            assert any(name.endswith(".zsh_history") for name in resumed_files)
        assert not any(name.endswith(".bash_history") for name in resumed_files)
    else:
        assert any(
            (b"MSWinEventLog" if target == "sof-elk" else b"<Event ") in content
            for name, content in resumed_files.items()
            if name.startswith("data/")
        )
    assert any(
        any(line and not line.startswith(b"#") for line in content.splitlines())
        for name, content in resumed_files.items()
        if name.endswith("/conn.json")
    )


@pytest.mark.slow
def test_macos_native_workspace_checkpoint_resume(tmp_path: Path, scenarios_dir: Path) -> None:
    test_short_generation_checkpoint_suspension_and_resume(
        tmp_path, scenarios_dir, "default", None, True, None, False, False, False, native=True
    )


@pytest.mark.slow
def test_macos_browser_helper_checkpoint_resume(tmp_path: Path, scenarios_dir: Path) -> None:
    test_short_generation_checkpoint_suspension_and_resume(
        tmp_path,
        scenarios_dir,
        "default",
        None,
        True,
        None,
        False,
        False,
        False,
        helpers=True,
    )


@pytest.mark.slow
def test_macos_denied_launch_checkpoint_resume(tmp_path: Path, scenarios_dir: Path) -> None:
    test_short_generation_checkpoint_suspension_and_resume(
        tmp_path,
        scenarios_dir,
        "default",
        None,
        True,
        None,
        False,
        False,
        False,
        denied_launch=True,
    )


@pytest.mark.slow
@pytest.mark.parametrize("active", [False, True])
def test_macos_persistence_checkpoint(tmp_path: Path, scenarios_dir: Path, active: bool) -> None:
    test_short_generation_checkpoint_suspension_and_resume(
        tmp_path,
        scenarios_dir,
        "default",
        None,
        True,
        None,
        False,
        False,
        False,
        persistence=True,
        persistence_active=active,
    )


@pytest.mark.slow
def test_macos_failed_exec_checkpoint_resume(tmp_path: Path, scenarios_dir: Path) -> None:
    test_short_generation_checkpoint_suspension_and_resume(
        tmp_path,
        scenarios_dir,
        "default",
        None,
        True,
        None,
        False,
        False,
        False,
        failed_exec=True,
    )


@pytest.mark.slow
def test_macos_authored_history_checkpoint_resume(tmp_path: Path, scenarios_dir: Path) -> None:
    test_short_generation_checkpoint_suspension_and_resume(
        tmp_path,
        scenarios_dir,
        "default",
        None,
        True,
        None,
        False,
        False,
        False,
        history_spillage=True,
    )


@pytest.mark.slow
def test_macos_active_persistence_group_checkpoint(tmp_path: Path, scenarios_dir: Path) -> None:
    test_short_generation_checkpoint_suspension_and_resume(
        tmp_path,
        scenarios_dir,
        "default",
        None,
        True,
        None,
        False,
        False,
        False,
        persistence=True,
        persistence_group=True,
    )


@pytest.mark.parametrize("phase", ["during_edit", "after_save"])
def test_windows_workflow_resumes_exactly_during_edit_and_before_attachment(
    tmp_path: Path, scenarios_dir: Path, phase: str
) -> None:
    data = yaml.safe_load((scenarios_dir / "windows-workflow.yaml").read_text(encoding="utf-8"))
    scenario = tmp_path / "workflow.yaml"
    environment = _cli_environment()
    if phase == "after_save":
        workflows = data["baseline_activity"]["workflows"]
        required = workflows["assignments"]["shift_handover"]["required"]
        required["start_at"] = "2024-01-15T10:42:00Z"
        required["start_by"] = "2024-01-15T10:43:00Z"
        discovery = tmp_path / "uninterrupted"
        scenario.write_text(yaml.safe_dump(data), encoding="utf-8")
        _run_cli("generate", str(scenario), "--output", str(discovery), environment=environment)
        truth = json.loads((discovery / "GROUND_TRUTH.json").read_text(encoding="utf-8"))
        edited = datetime.fromisoformat(
            truth["workflow_lifecycle"]["required"]["shift_handover"]["milestones"]["edit"]
        )
        data["baseline_activity"]["workflows"]["interruptions"].append(
            {
                "user": "alice",
                "start": (edited + timedelta(microseconds=2)).isoformat(),
                "end": "2024-01-15T11:10:00Z",
            }
        )
    scenario.write_text(yaml.safe_dump(data), encoding="utf-8")
    output = tmp_path / "recovered"
    expected = tmp_path / "ordinary"
    _run_cli(
        "generate",
        str(scenario),
        "--output",
        str(expected),
        "--checkpoint-hours",
        "1",
        environment=environment,
    )
    _suspend_at_checkpoint(scenario, output, after_hour=3, environment=environment)
    _run_cli(
        "generate",
        "--output",
        str(output),
        "--resume",
        "--resume-policy",
        "exact",
        environment=environment,
    )
    truth = json.loads((output / "GROUND_TRUTH.json").read_text(encoding="utf-8"))
    row = truth["workflow_lifecycle"]["required"]["shift_handover"]
    assert row["status"] == "completed" and row["pauses"] >= 1
    if phase == "after_save":
        assert row["milestones"]["edit"] < "2024-01-15T11:00:00Z" < row["milestones"]["send"]
    assert deterministic_bundle_files(expected) == deterministic_bundle_files(output)


@pytest.mark.slow
def test_shared_folder_workflow_resumes_once_between_publish_and_pickup(
    tmp_path: Path, scenarios_dir: Path
) -> None:
    scenario = scenarios_dir / "shared-folder-workflow.yaml"
    environment = _cli_environment()
    expected = tmp_path / "ordinary"
    recovered = tmp_path / "recovered"
    _run_cli(
        "generate",
        str(scenario),
        "--output",
        str(expected),
        "--checkpoint-hours",
        "1",
        environment=environment,
    )
    _suspend_at_checkpoint(scenario, recovered, after_hour=2, environment=environment)
    _run_cli(
        "generate",
        "--output",
        str(recovered),
        "--resume",
        "--resume-policy",
        "exact",
        environment=environment,
    )
    truth = json.loads((recovered / "GROUND_TRUTH.json").read_text(encoding="utf-8"))
    lifecycle = truth["workflow_lifecycle"]
    row = lifecycle["required"]["shift_handover"]
    assert row["shared_publication"] == row["shared_pickup"]
    assert lifecycle["counts"]["shift_handover"]["completed"] == 1
    assert deterministic_bundle_files(expected) == deterministic_bundle_files(recovered)


@pytest.mark.slow
def test_backup_workflow_resumes_after_copy_before_verification(
    tmp_path: Path, scenarios_dir: Path
) -> None:
    raw = yaml.safe_load((scenarios_dir / "server-workflows.yaml").read_text(encoding="utf-8"))
    workflows = raw["baseline_activity"]["workflows"]
    backup = workflows["assignments"]["backup"]
    backup.pop("required")
    backup.update(
        template="staggered_backup",
        cadence={"local_time": "09:50", "weekdays": [0]},
    )
    workflows["assignments"] = {"backup": backup}
    workflows["definitions"] = {
        "staggered_backup": {
            "start": "copy",
            "steps": {
                "copy": {
                    "type": "routine_activity",
                    "action": "backup_copy",
                    "effort_seconds": [1, 1],
                    "on_completed": "verify",
                },
                "verify": {
                    "type": "routine_activity",
                    "action": "backup_verify",
                    "effort_seconds": [900, 900],
                },
            },
        }
    }
    scenario = tmp_path / "backup.yaml"
    scenario.write_text(yaml.safe_dump(raw), encoding="utf-8")
    environment = _cli_environment()
    expected, recovered = tmp_path / "ordinary", tmp_path / "recovered"
    _run_cli(
        "generate",
        str(scenario),
        "--output",
        str(expected),
        "--checkpoint-hours",
        "1",
        environment=environment,
    )
    _suspend_at_checkpoint(scenario, recovered, after_hour=2, environment=environment)
    _run_cli(
        "generate",
        "--output",
        str(recovered),
        "--resume",
        "--resume-policy",
        "exact",
        environment=environment,
    )
    truth = json.loads((recovered / "GROUND_TRUTH.json").read_text(encoding="utf-8"))
    row = truth["workflow_lifecycle"]["samples"]["backup"]
    fence = datetime(2026, 11, 23, 10, tzinfo=UTC)
    assert (
        datetime.fromisoformat(row["milestones"]["copy"])
        < fence
        < datetime.fromisoformat(row["milestones"]["verify"])
    )
    assert row["backup_receipt"]["size_bytes"] == 32768
    assert deterministic_bundle_files(expected) == deterministic_bundle_files(recovered)


@pytest.mark.slow
def test_document_handoff_resumes_while_recipient_is_off_shift(
    tmp_path: Path, scenarios_dir: Path
) -> None:
    scenario = scenarios_dir / "document-handoff-workflow.yaml"
    environment = _cli_environment()
    expected = tmp_path / "ordinary"
    output = tmp_path / "recovered"
    _run_cli(
        "generate",
        str(scenario),
        "--output",
        str(expected),
        "--checkpoint-hours",
        "1",
        environment=environment,
    )
    _suspend_at_checkpoint(scenario, output, after_hour=2, environment=environment)
    _run_cli(
        "generate",
        "--output",
        str(output),
        "--resume",
        "--resume-policy",
        "exact",
        environment=environment,
    )
    truth = json.loads((output / "GROUND_TRUTH.json").read_text(encoding="utf-8"))
    row = truth["workflow_lifecycle"]["required"]["coverage_review"]
    assert row["status"] == "completed" and row["original_message_id"] != row["message_id"]
    assert deterministic_bundle_files(expected) == deterministic_bundle_files(output)


@pytest.mark.slow
def test_inert_attachment_follow_on_fires_once_before_and_after_recovery(
    tmp_path: Path, scenarios_dir: Path
) -> None:
    scenario = scenarios_dir / "inert-attachment-story.yaml"
    environment = _cli_environment()
    expected = tmp_path / "ordinary"
    _run_cli(
        "generate",
        str(scenario),
        "--output",
        str(expected),
        "--checkpoint-hours",
        "1",
        environment=environment,
    )

    def verify(bundle: Path) -> tuple[datetime, datetime]:
        truth = json.loads((bundle / "GROUND_TRUTH.json").read_text(encoding="utf-8"))
        lifecycle = truth["workflow_lifecycle"]
        occurrence = lifecycle["required"]["attachment_exercise"]
        report = lifecycle["follow_ons"]["report_attachment"]
        assert occurrence["status"] == "completed" and report["status"] == "fired"
        sent, received, opened = (
            datetime.fromisoformat(occurrence["milestones"][step])
            for step in ("send", "receive", "open")
        )
        fired = datetime.fromisoformat(report["fired_at"])
        assert sent < datetime(2026, 11, 2, 17, tzinfo=UTC)
        assert datetime(2026, 11, 3, 8, 55, tzinfo=UTC) <= received < opened
        assert report["trigger_at"] == occurrence["milestones"]["open"]
        assert datetime.fromisoformat(report["due_at"]) == opened + timedelta(minutes=75)
        assert fired >= opened + timedelta(minutes=75)
        assert report["actor"] == occurrence["username"] == "bob"
        assert report["system"] == occurrence["hostname"] == "WS-BOB"
        assert report["artifact_version"] == occurrence["artifact_version"]
        assert report["source_message_id"] == occurrence["original_message_id"]
        assert report["attachment_sha256"] == occurrence["original_attachment_sha256"]

        manifest = json.loads((bundle / "ARTIFACTS_MANIFEST.json").read_text(encoding="utf-8"))
        messages = manifest["email"]["messages"]
        assert len(messages) == 2
        assert {row["message_id"] for row in messages} == {
            report["source_message_id"],
            report["message_id"],
        }
        original = next(row for row in messages if row["message_id"] == report["source_message_id"])
        attachment_path = bundle / "artifacts" / "email" / original["eml_path"]
        attachment_mail = BytesParser(policy=policy.default).parsebytes(
            attachment_path.read_bytes()
        )
        (attachment,) = attachment_mail.iter_attachments()
        payload = attachment.get_payload(decode=True)
        assert attachment.get_content_type() == "text/csv" and isinstance(payload, bytes)
        assert b"Plain CSV training fixture" in payload
        assert hashlib.sha256(payload).hexdigest() == report["attachment_sha256"]
        message = next(row for row in messages if row["message_id"] == report["message_id"])
        assert message["sender"] == "bob@example.test"
        eml = bundle / "artifacts" / "email" / message["eml_path"]
        mail = BytesParser(policy=policy.default).parsebytes(eml.read_bytes())
        assert mail["To"].addresses[0].addr_spec == "helpdesk@example.test"
        assert mail["Date"].datetime >= fired.replace(microsecond=0)
        endpoint = [
            record
            for source in (bundle / "data").rglob("ecar.json")
            if source.parent.name.startswith("WS-BOB")
            for line in source.read_text(encoding="utf-8").splitlines()
            if "training_attachment.csv" in line
            and (record := json.loads(line))["properties"].get("file_path")
            == occurrence["file_path"]
        ]
        assert [record["action"] for record in endpoint] == ["CREATE", "READ"]
        assert endpoint[0]["objectID"] == endpoint[1]["objectID"]
        assert "excel" in endpoint[1]["properties"]["image_path"].lower()
        return opened, fired

    opened, fired = verify(expected)
    start = datetime(2026, 11, 2, 16, tzinfo=UTC)
    before = (opened - start) // timedelta(hours=1) + 1
    after = (fired - start) // timedelta(hours=1) + 1
    assert opened < start + timedelta(hours=before) < fired
    assert fired < start + timedelta(hours=after) < start + timedelta(hours=20)

    for label, hour in (("before-report", before), ("after-report", after)):
        output = tmp_path / label / "bundle"
        output.parent.mkdir()
        _suspend_at_checkpoint(scenario, output, after_hour=hour, environment=environment)
        _run_cli(
            "generate",
            "--output",
            str(output),
            "--resume",
            "--resume-policy",
            "exact",
            environment=environment,
        )
        assert verify(output) == (opened, fired)
        assert deterministic_bundle_files(expected) == deterministic_bundle_files(output)

    score = json.loads(_run_cli("eval", str(expected), "--format", "json", environment=environment))
    assert score["acceptance_passed"]
    assert score["supplementary"]["workflow_completion"]["failed_follow_ons"] == 0
    assert score["supplementary"]["ground_truth_agreement"]["incorrect"] == 0


@pytest.mark.slow
def test_plain_mail_conversation_recovers_between_replies(
    tmp_path: Path, scenarios_dir: Path
) -> None:
    scenario = scenarios_dir / "plain-mail-workflow.yaml"
    environment = _cli_environment()
    expected = tmp_path / "ordinary"
    recovered = tmp_path / "recovered"
    _run_cli(
        "generate",
        str(scenario),
        "--output",
        str(expected),
        "--checkpoint-hours",
        "1",
        environment=environment,
    )
    _suspend_at_checkpoint(scenario, recovered, after_hour=17, environment=environment)
    _run_cli(
        "generate",
        "--output",
        str(recovered),
        "--resume",
        "--resume-policy",
        "exact",
        environment=environment,
    )
    truth = json.loads((recovered / "GROUND_TRUTH.json").read_text(encoding="utf-8"))
    row = truth["workflow_lifecycle"]["required"]["schedule_confirmation"]
    assert row["status"] == "completed"
    assert len(set(row["mail_thread"])) == 4
    assert deterministic_bundle_files(expected) == deterministic_bundle_files(recovered)


@pytest.mark.slow
def test_workspace_workflow_recovers_during_interrupted_edit(
    tmp_path: Path, scenarios_dir: Path
) -> None:
    scenario = scenarios_dir / "workspace-workflow.yaml"
    environment = _cli_environment()
    expected = tmp_path / "ordinary"
    recovered = tmp_path / "recovered"
    _run_cli(
        "generate",
        str(scenario),
        "--output",
        str(expected),
        "--checkpoint-hours",
        "1",
        environment=environment,
    )
    _suspend_at_checkpoint(scenario, recovered, after_hour=1, environment=environment)
    _run_cli(
        "generate",
        "--output",
        str(recovered),
        "--resume",
        "--resume-policy",
        "exact",
        environment=environment,
    )
    truth = json.loads((recovered / "GROUND_TRUTH.json").read_text(encoding="utf-8"))
    row = truth["workflow_lifecycle"]["required"]["inventory_build"]
    assert row["status"] == "completed" and row["pauses"] >= 1
    assert deterministic_bundle_files(expected) == deterministic_bundle_files(recovered)


@pytest.mark.slow
def test_routine_download_recovers_before_opening_the_same_file(
    tmp_path: Path, scenarios_dir: Path
) -> None:
    raw = yaml.safe_load((scenarios_dir / "stock-role-workflows.yaml").read_text())
    raw["time_window"]["duration"] = "2h"
    environment = raw["environment"]
    environment["users"] = [row for row in environment["users"] if row["username"] == "imani"]
    environment["systems"] = [
        row for row in environment["systems"] if row["hostname"] in {"WS-IMANI", "PORTAL"}
    ]
    environment["deployment_overrides"] = [
        row for row in environment["deployment_overrides"] if row["system"] == "WS-IMANI"
    ]
    environment["network"]["segments"][0]["systems"] = ["WS-IMANI", "PORTAL"]
    environment.pop("storage")
    environment.pop("email")
    raw["storyline"] = [row for row in raw["storyline"] if row["actor"] == "imani"]
    assignments = raw["baseline_activity"]["workflows"]["profiles"]["catalog_qualification"][
        "assignments"
    ]
    download = assignments["business_report"]
    download["template"] = "patient_document_review"
    download["required"] = {
        "start_at": "2026-11-02T10:58:00Z",
        "start_by": "2026-11-02T10:58:40Z",
        "milestones": {"inspect": "2026-11-02T11:30:00Z"},
    }
    raw["baseline_activity"]["workflows"] = {
        "definitions": {
            "patient_document_review": {
                "start": "download",
                "steps": {
                    "download": {
                        "type": "routine_activity",
                        "action": "download",
                        "effort_seconds": [8, 8],
                        "on_completed": "inspect",
                    },
                    "inspect": {
                        "type": "routine_activity",
                        "action": "open_file",
                        "effort_seconds": [180, 180],
                    },
                },
            },
        },
        "assignments": {"business_report": download},
    }
    scenario = tmp_path / "scenario.yaml"
    scenario.write_text(yaml.safe_dump(raw), encoding="utf-8")
    cli_environment = _cli_environment()
    uninterrupted, recovered = tmp_path / "ordinary", tmp_path / "recovered"
    _run_cli(
        "generate",
        str(scenario),
        "--output",
        str(uninterrupted),
        "--checkpoint-hours",
        "1",
        environment=cli_environment,
    )
    _suspend_at_checkpoint(scenario, recovered, after_hour=1, environment=cli_environment)
    _run_cli(
        "generate",
        "--output",
        str(recovered),
        "--resume",
        "--resume-policy",
        "exact",
        environment=cli_environment,
    )
    truth = json.loads((recovered / "GROUND_TRUTH.json").read_text())
    result = truth["workflow_lifecycle"]["required"]["business_report"]
    assert result["status"] == "completed"
    assert result["milestones"]["download"] < "2026-11-02T11:00"
    assert result["milestones"]["inspect"] > "2026-11-02T11:00"
    assert deterministic_bundle_files(uninterrupted) == deterministic_bundle_files(recovered)
