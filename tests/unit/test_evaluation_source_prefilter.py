# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Source selection for anomaly and timing scans."""

from collections.abc import Iterable, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from evidenceforge.evaluation import anomaly
from evidenceforge.evaluation.engine import EvaluationEngine
from evidenceforge.evaluation.parsers import ParsedRecord
from evidenceforge.evaluation.pillars import timing
from evidenceforge.evaluation.pillars.timing import TimingScorer
from evidenceforge.evaluation.storage import (
    EvaluationWorkspace,
    evaluation_workspace,
    record_identity,
)
from evidenceforge.models.scenario import Scenario
from evidenceforge.utils.files import load_yaml

_TIME = datetime(2026, 1, 1, 12, tzinfo=UTC)


class _CountedRows(list[ParsedRecord]):
    iterations: int = 0

    def __iter__(self) -> Iterator[ParsedRecord]:
        self.iterations += 1
        return super().__iter__()


def test_anomaly_scans_only_sources_used_by_each_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    fixtures = Path(__file__).parents[1] / "fixtures"
    scenario = Scenario(**load_yaml(fixtures / "scenarios/retail-store-ftp-attack.yaml"))
    excluded = ParsedRecord(
        source_format="windows_event_sysmon",
        raw="authored",
        source_host="workstation",
        fields={"EventID": 1, "Image": "authored.exe"},
    )
    connection = _CountedRows(
        [ParsedRecord(source_format="zeek_conn", raw="unexpected port", fields={"id.resp_p": 71})]
    )
    unrelated = _CountedRows([ParsedRecord(source_format="zeek_dns", raw="unrelated")])
    records: dict[str, Sequence[ParsedRecord]] = {
        "zeek_conn": connection,
        "zeek_dns": unrelated,
        "windows_event_sysmon": [
            excluded,
            ParsedRecord(
                source_format="windows_event_sysmon",
                raw="missing image and user",
                source_host="workstation",
                fields={"EventID": 1},
            ),
        ],
        "windows_event_security": [
            ParsedRecord(
                source_format="windows_event_security",
                representation="windows_snare",
                raw="security process",
                fields={"EventID": 4688, "Computer": "workstation", "NewProcessName": "one.exe"},
            )
        ],
        "ecar": [
            ParsedRecord(
                source_format="ecar",
                raw="shadow process",
                fields={"object": "PROCESS", "action": "CREATE", "hostname": "workstation"},
            ),
            ParsedRecord(
                source_format="ecar",
                raw="session",
                fields={"object": "USER_SESSION", "action": "LOGIN", "hostname": "workstation"},
            ),
        ],
        "web_access": [
            ParsedRecord(source_format="web_access", raw="web", fields={"status_code": 200})
        ],
        "syslog": [
            ParsedRecord(
                source_format="syslog",
                raw="service heartbeat",
                fields={"app_name": "systemd", "message": "Started periodic timer"},
            ),
            ParsedRecord(
                source_format="syslog",
                raw="failed login",
                fields={"app_name": "sshd", "message": "Failed password for operator"},
            ),
        ],
    }
    sample_records = anomaly._stable_record_sample
    observed: list[str] = []

    def observe_sample(
        candidates: Iterable[tuple[str, ParsedRecord]], max_sample: int
    ) -> list[tuple[str, ParsedRecord]]:
        rows = list(candidates)
        observed.extend(record.raw for _, record in rows)
        return sample_records(rows, max_sample)

    monkeypatch.setattr(anomaly, "_stable_record_sample", observe_sample)
    diagnostics: dict[str, int] = {}
    result = anomaly.detect_anomalies(
        records, scenario, excluded_record_ids={record_identity(excluded)}, diagnostics=diagnostics
    )
    assert result == (3, 4)
    assert observed == ["unexpected port", "security process", "web", "failed login"]
    assert diagnostics["eligible"] == 4
    assert (connection.iterations, unrelated.iterations) == (1, 0)


@pytest.mark.parametrize("representation", ["windows_xml", "windows_snare"])
def test_system_regularity_skips_unrelated_sources(representation: str) -> None:
    def starts(source: str, fields: dict[str, Any], host: str) -> list[ParsedRecord]:
        return [
            ParsedRecord(
                source_format=source,
                raw=f"{source} {i}",
                source_host=host,
                fields=fields,
                timestamp=_TIME + timedelta(minutes=i),
                representation=representation if source.startswith("windows_event_") else None,
            )
            for i in range(12)
        ]

    unrelated = _CountedRows([ParsedRecord(source_format="zeek_conn", raw="unrelated")])
    records: dict[str, Sequence[ParsedRecord]] = {
        "syslog": starts(
            "syslog", {"app_name": "cron", "message": "(root) CMD (/usr/bin/true)"}, "linux"
        ),
        "zeek_conn": unrelated,
        "ecar": starts(
            "ecar",
            {
                "principal": "SYSTEM",
                "object": "PROCESS",
                "action": "CREATE",
                "image_path": "task",
                "command_line": "task --run",
            },
            "workstation",
        ),
        "windows_event_security": starts(
            "windows_event_security",
            {
                "SubjectUserName": "SYSTEM",
                "EventID": 4688,
                "NewProcessName": "worker",
                "CommandLine": "worker --run",
            },
            "server",
        ),
        "windows_event_sysmon": starts(
            "windows_event_sysmon",
            {
                "User": "NT AUTHORITY\\SYSTEM",
                "EventID": 1,
                "Image": "task",
                "CommandLine": "task --run",
            },
            "workstation",
        ),
    }
    result = TimingScorer()._score_system_regularity(records)
    assert result.score == pytest.approx(200 / 3)
    assert (
        result.details
        == "3 independently identified service streams, 36 starts; mean interval CV 0.000"
    )
    assert unrelated.iterations == 0


@pytest.mark.parametrize("budget", [1, 10_000_000])
def test_system_regularity_reuses_valid_ingested_streams(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, budget: int
) -> None:
    fixtures = Path(__file__).parents[1] / "fixtures"
    scenario = Scenario(**load_yaml(fixtures / "scenarios/retail-store-ftp-attack.yaml"))
    output = tmp_path / "logs"
    output.mkdir()
    rows = [
        f"<86>1 {(_TIME + timedelta(minutes=i)).isoformat()} linux cron 123 - - "
        "(root) CMD (/usr/bin/true)"
        for i in range(12)
    ]
    rows.insert(5, "<999>1 2026-01-01T12:04:30+00:00 linux cron 123 - - (root) CMD (/usr/bin/true)")
    (output / "syslog.log").write_text("\n".join([*rows, ""]), encoding="utf-8")

    workspace = EvaluationWorkspace(budget, tmp_path)
    try:
        with evaluation_workspace(workspace):
            records, _ = EvaluationEngine(output, scenario)._parse_all_logs()
            valid = workspace.shared["valid_records"]
            scorer = TimingScorer()
            # Another corpus in the same workspace still uses the standalone scan.
            expected = scorer._score_system_regularity(dict(valid))
            assert expected.score == 100.0
            assert expected.details == (
                "1 independently identified service streams, 12 starts; mean interval CV 0.000"
            )
            assert scorer._score_system_regularity(records) != expected

            def reject_scan(_record: ParsedRecord) -> str | None:
                pytest.fail("System regularity rescanned the ingested corpus")

            monkeypatch.setattr(timing, "_extract_username", reject_scan)
            assert scorer._score_system_regularity(valid) == expected
            assert workspace.spilled == (budget == 1)
    finally:
        workspace.close()
    assert list(tmp_path.iterdir()) == [output]
