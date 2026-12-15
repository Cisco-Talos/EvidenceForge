# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Historical checkpoint refusal gate using the retained baseline interpreter."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

from tests.support.output_equivalence import deterministic_bundle_files

pytestmark = pytest.mark.slow


def _snapshot(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in root.rglob("*")
        if p.is_file()
    }


def test_baseline_checkpoint_upgrade(tmp_path: Path) -> None:
    baseline = os.environ.get("EFORGE_VALIDATION_BASELINE_PYTHON")
    if not baseline:
        pytest.skip("Historical gate requires the isolated 787fd733 baseline interpreter")
    data = yaml.safe_load(Path("tests/fixtures/scenarios/checkpoint-all-formats.yaml").read_text())
    data["time_window"].update(warmup="1h", duration="3h")
    scenario = tmp_path / "scenario.yaml"
    scenario.write_text(yaml.safe_dump(data))
    output = tmp_path / "suspended"
    sync = tmp_path / "sync"
    sync.mkdir()
    environment = {
        k: v for k, v in os.environ.items() if not k.startswith("EFORGE_TEST_CHECKPOINT_SYNC_")
    }

    environment["TMPDIR"] = str(tmp_path.resolve())

    def run(exe: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [exe, "-m", "evidenceforge", *args],
            env=environment,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )

    with (tmp_path / "suspend.log").open("w") as log:
        process = subprocess.Popen(
            [
                baseline,
                "-m",
                "evidenceforge",
                "generate",
                str(scenario),
                "--output",
                str(output),
                "--seed",
                "42",
                "--checkpoint-hours",
                "1",
            ],
            env=environment
            | {
                "EFORGE_TEST_CHECKPOINT_SYNC_DIR": str(sync),
                "EFORGE_TEST_CHECKPOINT_SYNC_HOUR": "2",
                "EFORGE_TEST_CHECKPOINT_SYNC_TIMEOUT": "120",
            },
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            marker = sync / "00000000000000000002.ready"
            deadline = time.monotonic() + 120
            while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            assert marker.exists()
            suspended = run(baseline, "checkpoint", "suspend", str(output))
            assert suspended.returncode == 0, suspended.stderr
            (sync / "00000000000000000002.continue").touch()
            assert process.wait(timeout=120) == 0
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=30)
    preserved = tmp_path / "preserved"
    shutil.copytree(output, preserved)
    original = _snapshot(output)
    for policy in ("exact", "compatible", "attempt"):
        refused = run(
            sys.executable,
            "generate",
            "--output",
            str(output),
            "--resume",
            "--resume-policy",
            policy,
        )
        assert refused.returncode == 1
        normalized = " ".join(refused.stdout.split())
        assert "generation fingerprint" in normalized
        assert "regenerate into a new output folder" in normalized
        assert _snapshot(output) == original
    status = run(sys.executable, "checkpoint", "status", str(output), "--json")
    assert status.returncode == 1, status.stderr
    assert json.loads(status.stdout)["compatibility_level"] == "incompatible"
    verify = run(sys.executable, "checkpoint", "verify", str(output), "--json")
    assert verify.returncode == 1, verify.stderr
    assert "generation fingerprint" in json.loads(verify.stdout)["error"]
    assert _snapshot(output) == original

    resumed = run(baseline, "generate", "--output", str(output), "--resume")
    assert resumed.returncode == 0, resumed.stderr
    assert _snapshot(preserved) == original
    control = tmp_path / "baseline"
    generated = run(
        baseline,
        "generate",
        str(scenario),
        "--output",
        str(control),
        "--seed",
        "42",
        "--checkpoint-hours",
        "0",
    )
    assert generated.returncode == 0, generated.stderr
    assert deterministic_bundle_files(output) == deterministic_bundle_files(control)
