# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Host log profile parity across ingestion and legacy scoring."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from evidenceforge.evaluation.engine import EvaluationEngine
from evidenceforge.evaluation.parsers import ParsedRecord
from evidenceforge.evaluation.pillars import causality
from evidenceforge.evaluation.visibility import VisibilityModel
from evidenceforge.models.scenario import Scenario
from evidenceforge.utils import load_yaml
from tests.unit.test_macos_endpoint_security_contracts import _record
from tests.unit.test_macos_native_contracts import _log_record

_FORMATS = {"ecar", "zsh_history", "macos_endpoint_security", "macos_unified_log"}


def _scenario() -> Scenario:
    path = (
        Path(__file__).resolve().parents[2] / "scenarios/macos-workstation-example/mixed-fleet.yaml"
    )
    scenario = Scenario.model_validate(load_yaml(path))
    scenario.environment.domain = None
    scenario.output.logs = [{"format": name} for name in sorted(_FORMATS)]
    return scenario


def _write(path: Path, *rows: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


@pytest.mark.parametrize("budget", [1, 256 * 1024 * 1024], ids=["spill", "memory"])
def test_causality_consumes_ingested_host_counts_with_native_provenance(
    tmp_path: Path, budget: int
) -> None:
    scenario = _scenario()
    output = tmp_path / "logs"
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    unified = _log_record()
    endpoint = _record()
    _write(
        output / "mac-01.example.test/macos_unified_log.ndjson",
        unified,
        unified | {"processID": False},
    )
    _write(output / "MAC-01/macos_endpoint_security.ndjson", endpoint)
    _write(output / "unknown/macos_endpoint_security.ndjson", endpoint)
    _write(output / "macos_unified_log.ndjson", unified)

    # Only the declared host directory or its email-domain alias can own this evidence.
    expected = causality._build_host_log_profile(
        {
            "macos_endpoint_security": [
                ParsedRecord(source_format="macos_endpoint_security", raw="", source_host="MAC-01")
            ],
            "macos_unified_log": [
                ParsedRecord(
                    source_format="macos_unified_log", raw="", source_instance="mac-01.example.test"
                )
            ],
        },
        VisibilityModel(scenario, _FORMATS),
    )
    with patch.object(
        causality, "_build_host_log_profile", wraps=causality._build_host_log_profile
    ) as build_profile:
        report = EvaluationEngine(
            output, scenario, memory_budget_bytes=budget, scratch_dir=scratch
        ).run()

    profile = next(pillar for pillar in report.pillars if pillar.name == "Causality").supplementary[
        "host_log_profile"
    ]
    assert report.total_records == 5
    assert profile == expected
    assert list(profile) == sorted(profile)
    assert list(profile["mac-01"]["volume_by_format"].items()) == [
        ("macos_endpoint_security", 1),
        ("macos_unified_log", 1),
    ]
    assert profile["mac-01"]["missing_formats"] == ["ecar"]
    assert profile["mac-01"]["inactive_conditional_formats"] == ["zsh_history"]
    assert report.supplementary["evaluation_resources"]["spilled"] is (budget == 1)
    assert list(scratch.iterdir()) == []
    assert build_profile.call_args.kwargs["counts"] == {
        "mac-01": {"macos_endpoint_security": 1, "macos_unified_log": 1}
    }


@pytest.mark.parametrize(
    "selection", [["windows"], ["windows_event_security", "windows_event_sysmon"]]
)
def test_windows_profile_attributes_sysmon_to_its_native_computer(selection: list[str]) -> None:
    from evidenceforge.evaluation.ingestion import IngestionStatistics
    from evidenceforge.models.scenario import System

    scenario = _scenario()
    scenario.environment.systems = [
        System(hostname=host, os="Windows 11", ip=f"10.0.0.{i}", type="workstation")
        for i, host in enumerate(("FIRST", "SECOND"), start=1)
    ]
    scenario.output.logs = [{"format": name} for name in selection]
    records = {
        "windows_event_security": [
            ParsedRecord(source_format="windows_event_security", raw="", fields={"Computer": host})
            for host in ("FIRST", "SECOND")
        ],
        "windows_event_sysmon": [
            ParsedRecord(
                source_format="windows_event_sysmon",
                raw="",
                fields={"Computer": "first.example.test"},
            )
        ],
    }
    stats = IngestionStatistics(scenario)
    for fmt, rows in records.items():
        for record in rows:
            stats.consume(fmt, record)
    vis = VisibilityModel(scenario)
    profile = causality._build_host_log_profile(records, vis, counts=stats.host_log_profile_counts)
    assert profile == causality._build_host_log_profile(records, vis)
    assert profile["first"]["volume_by_format"] == {
        "windows_event_security": 1,
        "windows_event_sysmon": 1,
    }
    assert profile["first"]["missing_formats"] == []
    assert profile["second"]["missing_formats"] == ["windows_event_sysmon"]
