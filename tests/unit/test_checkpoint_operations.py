"""Operational checkpoint status and planned-suspension contracts."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from pytest import MonkeyPatch, mark
from typer.testing import CliRunner

from evidenceforge import __version__
from evidenceforge.cli import checkpoint_commands
from evidenceforge.cli.commands import app
from evidenceforge.composition import CompiledScenario, EffectiveConfig, compile_scenario
from evidenceforge.composition.artifacts import build_resolved_document, serialize_resolved_document
from evidenceforge.generation.checkpoints.control import (
    read_suspension_record,
    read_suspension_request,
    request_suspension,
)
from evidenceforge.generation.checkpoints.errors import CheckpointError
from evidenceforge.generation.checkpoints.fingerprint import (
    run_fingerprint,
    run_fingerprint_components,
)
from evidenceforge.generation.checkpoints.models import CheckpointCursor
from evidenceforge.generation.checkpoints.packed import dumps
from evidenceforge.generation.checkpoints.participants import OwnerStateField, ParticipantSeal
from evidenceforge.generation.checkpoints.runtime import IncrementalCheckpointController
from evidenceforge.generation.checkpoints.status import inspect_checkpoint
from evidenceforge.generation.checkpoints.store import (
    HeadDraft,
    IncrementalCheckpointStore,
    SegmentDraft,
)
from evidenceforge.generation.checkpoints.verify import CheckpointVerifyReport
from evidenceforge.generation.emitters.base import ExactPublicationError

runner = CliRunner()


class _Participant:
    checkpoint_owner = "operation-test"
    checkpoint_schema_version = "1"
    checkpoint_state_fields = (
        OwnerStateField("head", "bounded-live-head"),
        OwnerStateField("delta", "immutable-incremental-segments"),
    )

    def __init__(self) -> None:
        self.prepared: int | None = None

    def prepare_checkpoint(self, sequence: int) -> ParticipantSeal:
        self.prepared = sequence
        return ParticipantSeal(
            head=HeadDraft(
                owner=self.checkpoint_owner,
                schema_version=self.checkpoint_schema_version,
                payload=dumps({"sequence": sequence}),
            ),
            segments=(
                SegmentDraft(
                    owner=self.checkpoint_owner,
                    schema_version=self.checkpoint_schema_version,
                    payload=dumps([sequence]),
                    record_count=1,
                ),
            ),
        )

    def checkpoint_committed(self, sequence: int) -> None:
        assert self.prepared == sequence
        self.prepared = None

    def checkpoint_aborted(self, sequence: int) -> None:
        assert self.prepared == sequence
        self.prepared = None

    def restore_checkpoint(self, head: bytes, segments: tuple[bytes, ...]) -> None:
        del head, segments


def _controller(
    output: Path,
    scenario_path: Path,
    *,
    checkpoint_hours: int = 6,
    compiled: CompiledScenario | None = None,
) -> tuple[IncrementalCheckpointStore, IncrementalCheckpointController, _Participant]:
    compiled = compile_scenario(scenario_path) if compiled is None else compiled
    formats = [str(item["format"]) for item in compiled.scenario.output.logs]
    fingerprint = run_fingerprint(
        compiled,
        output_target="default",
        formats=formats,
        oob_hosts=(),
    )
    store = IncrementalCheckpointStore(output)
    controller = IncrementalCheckpointController(
        store=store,
        fingerprint=fingerprint,
        checkpoint_hours=checkpoint_hours,
        resolved_scenario=serialize_resolved_document(build_resolved_document(compiled)),
        run_options={"formats_filter": None, "oob_hosts": [], "output_target": "default"},
        fingerprint_components=run_fingerprint_components(
            compiled,
            output_target="default",
            formats=formats,
            oob_hosts=(),
        ),
    )
    return store, controller, _Participant()


def _with_legacy_behavior_metadata(compiled: CompiledScenario) -> CompiledScenario:
    """Recreate the effective-config shape retained by pre-fix checkpoints."""

    effective_payload = compiled.effective_config.model_dump(mode="json")
    effective_payload["packaged_defaults"]["generation_behavior.yaml"] = {
        "schema_version": "1.0",
        "current_revision": 6,
    }
    return compiled.model_copy(
        update={"effective_config": EffectiveConfig.model_validate(effective_payload)}
    )


def _cursor(hour: int) -> CheckpointCursor:
    return CheckpointCursor(
        phase="collection",
        completed_simulated_hours=hour,
        next_hour=f"2026-01-02T{hour:02d}:00:00+00:00",
    )


def test_status_absent_is_read_only(tmp_path: Path) -> None:
    output = tmp_path / "missing"

    report = inspect_checkpoint(output)
    result = runner.invoke(app, ["checkpoint", "status", str(output)])

    assert report.state == "absent"
    assert result.exit_code == 1
    assert "Checkpoint state: no checkpoints found" in " ".join(result.stdout.split())
    assert "Validation:" not in result.stdout
    assert "Storage:" not in result.stdout
    assert not output.exists()


def test_status_and_suspend_explain_generated_data_directory(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    data = output / "data"
    _controller(output, Path("tests/fixtures/scenarios/minimal.yaml"))
    data.mkdir()
    report = inspect_checkpoint(data)

    status = runner.invoke(
        app,
        ["checkpoint", "status", str(data)],
        terminal_width=300,
    )
    suspend = runner.invoke(
        app,
        ["checkpoint", "suspend", str(data)],
        terminal_width=300,
    )

    status_text = " ".join(status.stdout.split())
    suspend_text = " ".join(suspend.stdout.split())
    assert status.exit_code == 1
    assert "Checkpoint state: no checkpoints found" in status_text
    assert "generated data directory" in status_text
    assert report.warnings == (
        "This appears to be the generated data directory. Use the bundle root instead: "
        f"eforge checkpoint status {output}",
    )
    assert "Storage:" not in status.stdout
    assert suspend.exit_code == 1
    assert "generated data directory" in suspend_text
    assert "eforge checkpoint suspend" in suspend_text


def test_status_json_validates_recovery_and_reports_nonoverlapping_storage(
    tmp_path: Path,
) -> None:
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    controller.commit(cursor=_cursor(6), participants=(participant,))
    store.staged_bundle.mkdir()
    (store.staged_bundle / "generated.log").write_bytes(b"generated")

    result = runner.invoke(app, ["checkpoint", "status", str(output), "--json"])

    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "1.1"
    assert payload["state"] == "resumable"
    assert payload["integrity"] == "passed"
    assert payload["compatibility"] == "passed"
    assert payload["run_identity"] == "matched"
    assert payload["loadability"] == "not-verified"
    assert payload["behavior_change"] == "exact"
    assert payload["simulated_hour"] == 6
    assert payload["checkpoint_hours"] == 6
    assert payload["storage"]["generated_bytes"] == len(b"generated")
    assert payload["storage"]["checkpoint_bytes"] > 0
    assert "active_spool_bytes" not in payload["storage"]
    assert payload["storage"]["total_managed_bytes"] == (
        payload["storage"]["generated_bytes"] + payload["storage"]["recovery_overhead_bytes"]
    )
    assert payload["diagnostics"]["participant_heads"] == 1


def test_status_classifies_build_only_difference_as_load_compatible(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
) -> None:
    output = tmp_path / "bundle"
    _store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    controller.commit(cursor=_cursor(6), participants=(participant,))
    monkeypatch.setattr(
        "evidenceforge.generation.checkpoints.fingerprint.installed_build_digest",
        lambda: "f" * 64,
    )

    report = inspect_checkpoint(output)

    assert report.state == "resumable"
    assert report.compatibility == "passed"
    assert report.compatibility_level == "load-compatible"
    assert report.output_equivalence == "not-guaranteed"
    assert report.restore_verified is False
    assert "evidenceforge_build_sha256" in report.diagnostics["component_mismatches"]


def test_checkpoint_verify_cli_reports_full_hydration(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
) -> None:
    output = tmp_path / "bundle"
    report = CheckpointVerifyReport(
        output_root=str(output),
        selected_sequence=23,
        simulated_hour=557,
        phase="collection",
        compatibility_level="load-compatible",
        output_equivalence="not-guaranteed",
        participant_count=19,
        dangling_process_parent_count=47,
        dangling_process_parents=[
            {
                "object_id": "process-child",
                "parent_object_id": "process-parent",
                "image": "explorer.exe",
                "role": "interactive_shell",
            }
        ],
    )
    monkeypatch.setattr(checkpoint_commands, "verify_checkpoint_recovery", lambda _path: report)

    result = runner.invoke(app, ["checkpoint", "verify", str(output), "--json"])

    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["restore_verified"] is True
    assert payload["schema_version"] == "1.1"
    assert payload["loadability"] == "verified"
    assert payload["selected_sequence"] == 23
    assert payload["dangling_process_parent_count"] == 47


def test_status_and_verify_report_incompatible_generation_fingerprint(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output, Path("tests/fixtures/scenarios/minimal.yaml")
    )
    controller.fingerprint_components["behavior_surface_sha256"] = "0" * 64
    controller.fingerprint_components["evidenceforge_version"] = "3.0.0"
    controller.commit(cursor=_cursor(6), participants=(participant,))

    status = inspect_checkpoint(output)
    assert status.compatibility_level == "incompatible"
    assert not status.confirmation_required
    assert any(
        "Checkpoint engine version 3.0.0." in error
        and f"Current engine version {__version__}." in error
        and "regenerate" in error
        for error in status.errors
    )

    result = runner.invoke(app, ["checkpoint", "verify", str(output), "--json"])
    assert result.exit_code == 1, result.stdout
    payload = json.loads(result.stdout)
    assert "generation fingerprint differs" in payload["error"]
    assert payload["loadability"] == "failed"
    assert payload["restore_verified"] is False
    assert len(store.recovery_index_entries()) == 1


def test_verify_reports_an_unsupported_exact_renderer_as_json(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output, Path("tests/fixtures/scenarios/minimal.yaml")
    )
    controller.commit(cursor=_cursor(6), participants=(participant,))
    message = "Windows Security format has no package-owned exact renderer"
    with patch(
        "evidenceforge.generation.checkpoints.verify.GenerationEngine.verify_checkpoint_recovery",
        side_effect=ExactPublicationError(message),
    ):
        result = runner.invoke(app, ["checkpoint", "verify", str(output), "--json"])

    assert result.exit_code == 1, result.stdout
    payload = json.loads(result.stdout)
    assert payload["error"] == message
    assert payload["restore_verified"] is False
    assert len(store.recovery_index_entries()) == 1


def test_checkpoint_verify_reports_ordered_progress_and_verbose_examples(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
) -> None:
    output = tmp_path / "bundle"
    report = CheckpointVerifyReport(
        output_root=str(output),
        selected_sequence=23,
        simulated_hour=557,
        phase="collection",
        compatibility_level="load-compatible",
        output_equivalence="not-guaranteed",
        participant_count=2,
        dangling_process_parent_count=1,
        dangling_process_parents=[
            {
                "object_id": "child",
                "parent_object_id": "aged-out-parent",
                "image": "explorer.exe",
                "role": "application",
            }
        ],
    )

    def fake_verify(
        _path: Path,
        *,
        verbose: bool,
        progress: object,
    ) -> CheckpointVerifyReport:
        assert verbose is True
        assert callable(progress)
        progress("integrity", {})
        progress("initialization", {})
        progress("hydration", {"completed": 1, "total": 2, "owner": "first"})
        progress("hydration", {"completed": 2, "total": 2, "owner": "second"})
        progress("cleanup", {})
        progress("completion", {})
        return report

    monkeypatch.setattr(checkpoint_commands, "verify_checkpoint_recovery", fake_verify)

    result = runner.invoke(app, ["checkpoint", "verify", str(output), "--verbose"])

    normalized = " ".join(result.stdout.split())
    assert result.exit_code == 0, result.stdout
    assert normalized.index("1/5") < normalized.index("2/5") < normalized.index("3/5")
    assert normalized.index("3/5") < normalized.index("4/5") < normalized.index("5/5")
    assert "aged-out-parent" in normalized


def test_generate_exact_policy_rejects_build_only_checkpoint_difference(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
) -> None:
    output = tmp_path / "bundle"
    _store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    controller.commit(cursor=_cursor(6), participants=(participant,))
    monkeypatch.setattr(
        "evidenceforge.generation.checkpoints.fingerprint.installed_build_digest",
        lambda: "f" * 64,
    )

    result = runner.invoke(
        app,
        [
            "generate",
            "--output",
            str(output),
            "--resume",
            "--resume-policy",
            "exact",
        ],
    )

    assert result.exit_code == 1
    assert "--resume-policy exact requires" in result.stdout
    assert [
        sequence
        for sequence, _digest in IncrementalCheckpointStore(output).recovery_index_entries()
    ] == [0]


def test_generate_default_policy_warns_before_load_compatible_hydration(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
) -> None:
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    controller.commit(cursor=_cursor(6), participants=(participant,))
    monkeypatch.setattr(
        "evidenceforge.generation.checkpoints.fingerprint.installed_build_digest",
        lambda: "f" * 64,
    )

    with patch(
        "evidenceforge.cli.commands.GenerationEngine",
        side_effect=CheckpointError("injected stop after compatibility warning"),
    ):
        result = runner.invoke(
            app,
            ["generate", "--output", str(output), "--resume"],
        )

    normalized = " ".join(result.stdout.split())
    assert result.exit_code != 0
    assert (
        f"Checkpoint engine version {__version__}. Current engine version {__version__}."
        in normalized
    )
    assert "generation fingerprint matches" in normalized
    assert "output equivalence is not guaranteed" in normalized
    assert "injected stop" in normalized
    assert [sequence for sequence, _digest in store.recovery_index_entries()] == [0]


def test_generate_explicit_unchanged_scenario_accepts_legacy_control_metadata(
    tmp_path: Path,
) -> None:
    """An authored identity assertion may match a pre-fix retained resolved snapshot."""

    scenario_path = Path("tests/fixtures/scenarios/minimal.yaml")
    current = compile_scenario(scenario_path)
    legacy = _with_legacy_behavior_metadata(current)
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        scenario_path,
        compiled=legacy,
    )
    controller.fingerprint = "f" * 64
    controller.fingerprint_components["resolved_sha256"] = "e" * 64
    controller.commit(cursor=_cursor(6), participants=(participant,))
    captured: dict[str, object] = {}

    def stop_after_compatibility(**kwargs: object) -> None:
        captured.update(kwargs)
        raise CheckpointError("injected stop after retained scenario selection")

    with patch(
        "evidenceforge.cli.commands.GenerationEngine",
        side_effect=stop_after_compatibility,
    ):
        result = runner.invoke(
            app,
            [
                "generate",
                str(scenario_path),
                "--output",
                str(output),
                "--resume",
                "--seed",
                str(current.scenario.generation_seed),
            ],
        )

    normalized = " ".join(result.stdout.split())
    assert result.exit_code == 21
    assert "immutable run identity" not in normalized
    assert "injected stop after retained scenario selection" in normalized
    selected = captured["compiled_scenario"]
    assert isinstance(selected, CompiledScenario)
    assert "generation_behavior.yaml" in selected.effective_config.packaged_defaults
    assert captured["scenario"] is selected.scenario
    assert [sequence for sequence, _digest in store.recovery_index_entries()] == [0]


def test_generate_explicit_changed_scenario_reports_resolved_sections(
    tmp_path: Path,
) -> None:
    """An authored assertion cannot replace a checkpoint's resolved run identity."""

    scenario_path = Path("tests/fixtures/scenarios/minimal.yaml")
    output = tmp_path / "bundle"
    store, controller, participant = _controller(output, scenario_path)
    controller.commit(cursor=_cursor(6), participants=(participant,))
    changed = tmp_path / "changed.yaml"
    changed.write_text(
        scenario_path.read_text(encoding="utf-8").replace(
            "name: minimal-test",
            "name: changed-test",
        ),
        encoding="utf-8",
    )

    with patch("evidenceforge.cli.commands.GenerationEngine") as engine:
        result = runner.invoke(
            app,
            ["generate", str(changed), "--output", str(output), "--resume"],
        )

    normalized = " ".join(result.stdout.split())
    assert result.exit_code == 1
    assert "does not match the checkpoint's authoritative resolved identity" in normalized
    assert "Changed resolved sections: scenario, assets" in normalized
    engine.assert_not_called()
    assert [sequence for sequence, _digest in store.recovery_index_entries()] == [0]


def test_generate_resume_rejects_changed_seed_before_hydration(tmp_path: Path) -> None:
    """A resume seed override must repeat the checkpoint's effective seed exactly."""

    scenario_path = Path("tests/fixtures/scenarios/minimal.yaml")
    compiled = compile_scenario(scenario_path)
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        scenario_path,
        compiled=compiled,
    )
    controller.commit(cursor=_cursor(6), participants=(participant,))
    changed_seed = (compiled.scenario.generation_seed + 1) % (2**64)

    with patch("evidenceforge.cli.commands.GenerationEngine") as engine:
        result = runner.invoke(
            app,
            [
                "generate",
                "--output",
                str(output),
                "--resume",
                "--seed",
                str(changed_seed),
            ],
        )

    normalized = " ".join(result.stdout.split())
    assert result.exit_code == 1
    assert "generation seed differs from the checkpoint" in normalized
    assert "Incompatible fields: generation_seed" in normalized
    engine.assert_not_called()
    assert [sequence for sequence, _digest in store.recovery_index_entries()] == [0]


def test_generate_compatible_defaults_to_refusing_runtime_differences(
    tmp_path: Path,
) -> None:
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    controller.fingerprint = "f" * 64
    controller.fingerprint_components["python"] = "3.11.0"
    controller.fingerprint_components["evidenceforge_version"] = "3.0.0"
    controller.commit(cursor=_cursor(6), participants=(participant,))

    result = runner.invoke(
        app,
        ["generate", "--output", str(output), "--resume"],
        input="\n",
    )

    normalized = " ".join(result.stdout.split())
    assert result.exit_code == 3
    assert "Runtime differences (python)" in normalized
    assert f"Checkpoint engine version 3.0.0. Current engine version {__version__}." in normalized
    assert "[y/N]" in result.stdout
    assert [sequence for sequence, _digest in store.recovery_index_entries()] == [0]


def test_generate_noninteractive_compatible_explains_attempt_consent(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
) -> None:
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    controller.fingerprint = "f" * 64
    controller.fingerprint_components["python"] = "3.11.0"
    controller.fingerprint_components["evidenceforge_version"] = "3.0.0"
    controller.commit(cursor=_cursor(6), participants=(participant,))
    monkeypatch.setattr("evidenceforge.cli.commands._generation_prompt_available", lambda: False)

    progress = tmp_path / "progress.jsonl"
    result = runner.invoke(
        app,
        ["generate", "--output", str(output), "--resume", "--progress-jsonl", str(progress)],
    )

    normalized = " ".join(result.stdout.split())
    assert result.exit_code == 1
    assert "checkpoint verify" in normalized
    assert "--resume-policy attempt" in normalized
    event = json.loads(progress.read_text())
    assert event["event"] == "resume_blocked"
    assert "Runtime differences require CLI confirmation" in event["data"]["message"]
    assert [sequence for sequence, _digest in store.recovery_index_entries()] == [0]


def test_generate_attempt_explicitly_accepts_runtime_differences(
    tmp_path: Path,
) -> None:
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    controller.fingerprint = "f" * 64
    controller.fingerprint_components["python"] = "3.11.0"
    controller.fingerprint_components["evidenceforge_version"] = "3.0.0"
    controller.commit(cursor=_cursor(6), participants=(participant,))

    with patch(
        "evidenceforge.cli.commands.GenerationEngine",
        side_effect=CheckpointError("injected after explicit attempt consent"),
    ):
        result = runner.invoke(
            app,
            [
                "generate",
                "--output",
                str(output),
                "--resume",
                "--resume-policy",
                "attempt",
            ],
        )

    normalized = " ".join(result.stdout.split())
    assert result.exit_code == 21
    assert "Continue despite" not in normalized
    assert "injected after explicit attempt consent" in normalized
    assert [sequence for sequence, _digest in store.recovery_index_entries()] == [0]


@mark.parametrize("surface", [None, "0" * 64])
def test_generate_attempt_cannot_bypass_generation_fingerprint(
    tmp_path: Path, surface: str | None
) -> None:
    output = tmp_path / "bundle"
    store, checkpoint, participant = _controller(
        output, Path("tests/fixtures/scenarios/minimal.yaml")
    )
    if surface is None:
        checkpoint.fingerprint_components.pop("behavior_surface_sha256")
    else:
        checkpoint.fingerprint_components["behavior_surface_sha256"] = surface
    checkpoint.fingerprint_components["evidenceforge_version"] = "3.0.0"
    checkpoint.commit(cursor=_cursor(6), participants=(participant,))
    progress = tmp_path / "progress.jsonl"

    with patch("evidenceforge.cli.commands.GenerationEngine") as engine:
        result = runner.invoke(
            app,
            [
                "generate",
                "--output",
                str(output),
                "--resume",
                "--resume-policy",
                "attempt",
                "--progress-jsonl",
                str(progress),
            ],
        )

    normalized = " ".join(result.stdout.split())
    assert result.exit_code == 1
    assert "generation fingerprint" in normalized
    assert "regenerate into a new output folder" in normalized
    assert f"Checkpoint engine version 3.0.0. Current engine version {__version__}." in normalized
    engine.assert_not_called()
    event = json.loads(progress.read_text())
    assert event["event"] == "resume_blocked"
    assert "generation fingerprint" in event["data"]["message"]
    assert [sequence for sequence, _digest in store.recovery_index_entries()] == [0]


def test_resume_requires_fresh_matching_oob_authorization(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    controller.run_options["oob_hosts"] = ["authorized.example"]
    controller.commit(cursor=_cursor(6), participants=(participant,))

    result = runner.invoke(app, ["generate", "--output", str(output), "--resume"])

    assert result.exit_code == 1
    assert "never grants callback authorization" in " ".join(result.stdout.split())
    assert [sequence for sequence, _digest in store.recovery_index_entries()] == [0]


def test_status_human_output_keeps_developer_details_verbose(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    _store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    controller.commit(cursor=_cursor(6), participants=(participant,))

    ordinary = runner.invoke(app, ["checkpoint", "status", str(output)])
    verbose = runner.invoke(app, ["checkpoint", "status", str(output), "--verbose"])

    assert ordinary.exit_code == 0, ordinary.stdout
    assert "Recovery point:" in ordinary.stdout
    assert "Total known managed working footprint:" in ordinary.stdout
    assert "spool" not in ordinary.stdout.lower()
    assert "Developer diagnostics" not in ordinary.stdout
    assert verbose.exit_code == 0, verbose.stdout
    assert "Recovery generations" in verbose.stdout
    assert "Developer diagnostics" in verbose.stdout
    assert "spool" not in verbose.stdout.lower()


def test_status_reports_phase_local_collection_progress(tmp_path: Path) -> None:
    scenario_path = tmp_path / "scenario.yaml"
    scenario_text = Path("tests/fixtures/scenarios/minimal.yaml").read_text(encoding="utf-8")
    scenario_path.write_text(
        scenario_text.replace('  duration: "1h"', '  duration: "6h"\n  warmup: "2h"'),
        encoding="utf-8",
    )
    output = tmp_path / "bundle"
    _store, controller, participant = _controller(
        output,
        scenario_path,
        checkpoint_hours=1,
    )
    controller.commit(
        cursor=CheckpointCursor(
            phase="collection",
            completed_simulated_hours=3,
            next_hour="2024-01-15T11:00:00+00:00",
        ),
        participants=(participant,),
    )

    human = runner.invoke(app, ["checkpoint", "status", str(output)])
    structured = runner.invoke(app, ["checkpoint", "status", str(output), "--json"])

    assert human.exit_code == 0, human.stdout
    assert "Recovery point: collection hour 1 of 6 (3 total simulated hours completed)" in " ".join(
        human.stdout.split()
    )
    payload = json.loads(structured.stdout)
    assert payload["simulated_hour"] == 3
    assert payload["phase"] == "collection"
    assert payload["phase_completed_hours"] == 1
    assert payload["phase_total_hours"] == 6


def test_suspend_command_requires_live_owner_and_is_idempotent(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    store, _controller_value, _participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    store.lock.acquire()
    try:
        first = runner.invoke(app, ["checkpoint", "suspend", str(output)])
        second = runner.invoke(app, ["checkpoint", "suspend", str(output)])
    finally:
        store.lock.release()

    assert first.exit_code == 0, first.stdout
    normalized = " ".join(first.stdout.split())
    assert "not immediate" in normalized.lower()
    assert "end of its current simulated hour" in normalized
    assert "still running" in normalized
    assert second.exit_code == 0
    assert read_suspension_request(store) is not None
    assert first.stdout.rsplit("(", 1)[-1][:12] == second.stdout.rsplit("(", 1)[-1][:12]


def test_concurrent_suspend_callers_converge_on_one_request(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    store, _controller_value, _participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    store.lock.acquire()
    try:
        with ThreadPoolExecutor(max_workers=8) as executor:
            requests = tuple(executor.map(lambda _index: request_suspension(store), range(16)))
    finally:
        store.lock.release()

    assert len({request.request_id for request in requests}) == 1
    assert read_suspension_request(store) == requests[0]


def test_status_reports_active_controller_before_first_recovery(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    store, _controller_value, _participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    store.lock.acquire()
    try:
        report = inspect_checkpoint(output)
        result = runner.invoke(app, ["checkpoint", "status", str(output)])
    finally:
        store.lock.release()

    assert report.state == "active"
    assert report.integrity == "pending"
    assert report.checkpoint_hours == 6
    assert report.simulated_hour is None
    assert result.exit_code == 0, result.stdout
    normalized = " ".join(result.stdout.split())
    assert "Checkpoint state: active — no checkpoint yet" in normalized
    assert "Validation: waiting for the first checkpoint" in normalized


def test_status_validates_both_recoveries_and_warns_on_fallback(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    first = controller.commit(cursor=_cursor(6), participants=(participant,))
    second = controller.commit(cursor=_cursor(12), participants=(participant,))
    newest_head = store.workspace / second.participant_heads[0].relative_path
    newest_head.write_bytes(b"tampered")

    report = inspect_checkpoint(output)

    assert report.state == "resumable"
    assert report.used_fallback
    assert report.simulated_hour == first.cursor.completed_simulated_hours
    assert [point.valid for point in report.recovery_points] == [False, True]
    assert any("previous recovery" in warning for warning in report.warnings)


def test_suspend_rejects_inactive_checkpoint_workspace(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    _controller(output, Path("tests/fixtures/scenarios/minimal.yaml"))

    result = runner.invoke(app, ["checkpoint", "suspend", str(output)])

    assert result.exit_code == 1
    assert "not immediate" in " ".join(result.stdout.split()).lower()
    assert "no active generation owns this output" in result.stdout


def test_off_cadence_suspension_commits_and_preserves_cadence_anchor(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    store.lock.acquire()
    try:
        result = runner.invoke(app, ["checkpoint", "suspend", str(output)])
        assert result.exit_code == 0, result.stdout
        request = read_suspension_request(store)
        assert request is not None
        manifest = controller.commit_suspension(
            request=request,
            cursor=_cursor(5),
            participants=(participant,),
        )
    finally:
        store.lock.release()

    assert manifest.cursor.completed_simulated_hours == 5
    assert controller.cadence.is_due(6)
    assert not controller.cadence.is_due(11)
    assert read_suspension_request(store) is None
    suspended = read_suspension_record(store)
    assert suspended is not None
    assert suspended.cursor.completed_simulated_hours == 5


def test_local_interrupt_commits_off_cadence_suspension(tmp_path: Path) -> None:
    """An in-process interrupt should publish a resumable point without a control request."""

    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
        checkpoint_hours=24,
    )

    manifest = controller.commit_local_suspension(
        cursor=_cursor(3),
        participants=(participant,),
    )

    assert manifest.cursor.completed_simulated_hours == 3
    assert manifest.checkpoint_hours == 24
    assert controller.cadence.is_due(24)
    assert read_suspension_request(store) is None
    suspended = read_suspension_record(store)
    assert suspended is not None
    assert suspended.cursor == manifest.cursor


def test_suspend_rejects_request_after_suspension_was_committed(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    store, controller, participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    store.lock.acquire()
    try:
        first = runner.invoke(app, ["checkpoint", "suspend", str(output)])
        request = read_suspension_request(store)
        assert first.exit_code == 0
        assert request is not None
        controller.commit_suspension(
            request=request,
            cursor=_cursor(5),
            participants=(participant,),
        )

        second = runner.invoke(app, ["checkpoint", "suspend", str(output)])
    finally:
        store.lock.release()

    assert second.exit_code == 1
    assert "already committed its suspension" in second.stdout


def test_status_rejects_symlinked_run_lock(tmp_path: Path) -> None:
    output = tmp_path / "bundle"
    store, _controller_value, _participant = _controller(
        output,
        Path("tests/fixtures/scenarios/minimal.yaml"),
    )
    target = tmp_path / "foreign-lock.json"
    target.write_text('{"hostname":"example","pid":1}', encoding="utf-8")
    store.lock.path.symlink_to(target)

    report = inspect_checkpoint(output)

    assert report.state == "invalid"
    assert report.diagnostics["lock"]["state"] == "invalid"
    assert any("unreadable lock" in error for error in report.errors)
