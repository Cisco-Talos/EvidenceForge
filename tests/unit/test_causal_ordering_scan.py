# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Exact causal-pair scoring across shared scans and spill storage."""

from collections.abc import Iterator, Sequence
from contextlib import ExitStack
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, overload

import pytest

from evidenceforge.evaluation.parsers import ParsedRecord
from evidenceforge.evaluation.pillars import causality
from evidenceforge.evaluation.storage import EvaluationWorkspace, bounded_list, evaluation_workspace
from evidenceforge.models.scenario import Scenario
from evidenceforge.utils.files import load_yaml


class CountedRecords(Sequence[ParsedRecord]):
    def __init__(self, records: Sequence[ParsedRecord]) -> None:
        self.records = records
        self.scans = 0

    def __len__(self) -> int:
        return len(self.records)

    def __iter__(self) -> Iterator[ParsedRecord]:
        self.scans += 1
        yield from self.records

    @overload
    def __getitem__(self, index: int) -> ParsedRecord: ...

    @overload
    def __getitem__(self, index: slice) -> Sequence[ParsedRecord]: ...

    def __getitem__(self, index: int | slice) -> ParsedRecord | Sequence[ParsedRecord]:
        return self.records[index]


@pytest.mark.parametrize("memory_bytes", [None, 1], ids=["in-memory", "spilled"])
def test_causal_ordering_scans_each_source_once_per_role(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, memory_bytes: int | None
) -> None:
    fixtures = Path(__file__).parents[1] / "fixtures"
    scenario = Scenario(**load_yaml(fixtures / "scenarios/retail-store-ftp-attack.yaml"))
    at = scenario.time_window.start + timedelta(hours=2)

    def rule(name: str, source: str, kind: str, **overrides: Any) -> dict[str, Any]:
        return {
            "name": name,
            "before": {"format": "zeek_dns", "condition": {"kind": "prerequisite"}},
            "after": {"format": source, "condition": {"kind": kind}},
            "match_fields": {"before": "answers", "after": "key"},
            "match_mode": "list_contains",
            "extra_match": "host",
            "exclude_ports": [53],
            "exclude_accounts": ["SYSTEM"],
            **overrides,
        }

    rules = [
        rule("Tolerated", "zeek_conn", "a", tolerance=0.5),
        rule("Syslog", "syslog", "a"),
        rule("Connection", "zeek_conn", "b"),
        rule("Weak key", "zeek_conn", "a", allow_missing_prior=True),
        rule("Absent format", "web_access", "a"),
    ]
    monkeypatch.setattr(causality, "load_rules_file", lambda _name: {"pairs": rules})

    def record(fmt: str, line: int, timestamp: datetime, **fields: Any) -> ParsedRecord:
        return ParsedRecord(
            source_format=fmt,
            raw="",
            timestamp=timestamp,
            line_number=line,
            fields={"host": "one", **fields},
        )

    with ExitStack() as stack:
        if memory_bytes is not None:
            workspace = EvaluationWorkspace(memory_bytes, tmp_path)
            stack.callback(workspace.close)
            stack.enter_context(evaluation_workspace(workspace))
        before = CountedRecords(
            bounded_list(
                [
                    record(
                        "zeek_dns",
                        1,
                        at + timedelta(minutes=1),
                        kind="prerequisite",
                        answers=["safe", "bad"],
                    ),
                    record(
                        "zeek_dns",
                        2,
                        at - timedelta(minutes=1),
                        kind="prerequisite",
                        answers=["safe"],
                    ),
                    record(
                        "zeek_dns",
                        3,
                        at - timedelta(minutes=2),
                        kind="prerequisite",
                        answers=["bad"],
                        host="other",
                    ),
                ]
            )
        )
        connections = CountedRecords(
            bounded_list(
                [
                    record("zeek_conn", 1, at, kind="a", key="bad"),
                    record("zeek_conn", 2, at, kind="a", key="safe"),
                    *(record("zeek_conn", line, at, kind="b", key="bad") for line in range(3, 6)),
                    record("zeek_conn", 6, at, kind="a", key="bad", principal="system"),
                    record("zeek_conn", 7, at, kind="a", key="bad", **{"id.resp_p": "53"}),
                ]
            )
        )
        syslog = CountedRecords(
            bounded_list(record("syslog", line, at, kind="a", key="bad") for line in range(1, 9))
        )
        score = causality.CausalityScorer()._score_causal_ordering(
            {"zeek_dns": before, "zeek_conn": connections, "syslog": syslog}, scenario
        )

        assert score.score == 100 * 3 / 14
        assert score.details == "3/14 causal pairs correctly ordered"
        expected_failures = [
            ("Tolerated", 1),
            *(("Syslog", line) for line in range(1, 9)),
            ("Connection", 3),
        ]
        assert score.sample_failures == [
            f"Rule '{name}': after event at line {line} precedes all matching before events"
            for name, line in expected_failures
        ]
        if memory_bytes is not None:
            assert workspace.spilled
        assert (before.scans, connections.scans, syslog.scans) == (1, 1, 1)
