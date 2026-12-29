# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Native evidence must belong to the capture and its collection interval."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from evidenceforge.evaluation.ground_truth_agreement import _outside_capture_windows, _RecordIndex
from evidenceforge.evaluation.parsers import ParsedRecord
from evidenceforge.evaluation.pillars.plausibility import (
    _score_cryptographic_protocol_consistency,
    _score_email_evidence_consistency,
)
from evidenceforge.evaluation.storage import EvaluationWorkspace, evaluation_workspace
from evidenceforge.events.collection_policy import (
    CollectionWindow,
    SourceCollectionPolicy,
    SourceInstanceIdentity,
)
from evidenceforge.generation.collection_deployment import SourceInstanceDeployment
from evidenceforge.models.scenario import NetworkSensor, Scenario
from evidenceforge.utils.files import load_yaml


def _record(fmt: str, capture: str, **fields: object) -> ParsedRecord:
    return ParsedRecord(source_format=fmt, source_instance=capture, raw="", fields=fields)


@pytest.mark.parametrize("budget", [1, 10_000_000])
def test_companion_joins_preserve_capture_ownership(tmp_path: Path, budget: int) -> None:
    workspace = EvaluationWorkspace(budget, tmp_path)
    try:
        with evaluation_workspace(workspace):
            records = {
                "zeek_smtp": [_record("zeek_smtp", "zeek:inside", uid="C1", fuids=["F1"])],
                "zeek_files": [_record("zeek_files", "zeek:outside", fuid="F1")],
                "zeek_conn": [_record("zeek_conn", "zeek:outside", uid="C1")],
                "zeek_ssl": [_record("zeek_ssl", "zeek:inside", cert_chain_fuids=["F2"])],
                "zeek_x509": [_record("zeek_x509", "zeek:outside", id="F2", fingerprint="a" * 40)],
            }
            assert _score_email_evidence_consistency(records)[:2] == (2, 0)
            assert _score_cryptographic_protocol_consistency(records)[:2] == (1, 0)
            for fmt in ("zeek_smtp", "zeek_ssl"):
                records[fmt][0].source_instance = "zeek:outside"
            assert _score_email_evidence_consistency(records) == (2, 2, [])
            assert _score_cryptographic_protocol_consistency(records) == (1, 1, [])
            # A genuinely incomplete sample has no evidence of misattribution.
            records["zeek_x509"] = []
            assert _score_cryptographic_protocol_consistency(records) == (0, 0, [])
    finally:
        workspace.close()


def test_other_capture_loss_cannot_excuse_missing_ocsp() -> None:
    records = {
        "zeek_http": [
            _record(
                "zeek_http",
                "zeek:inside",
                resp_fuids=["F1"],
                resp_mime_types=["application/ocsp-response"],
            )
        ],
        "zeek_files": [_record("zeek_files", "zeek:outside", fuid="F1", missing_bytes=100)],
    }
    assert _score_cryptographic_protocol_consistency(records)[:2] == (1, 0)
    records["zeek_files"][0].source_instance = "zeek:inside"
    assert _score_cryptographic_protocol_consistency(records) == (0, 0, [])


@pytest.mark.parametrize("budget", [1, 10_000_000])
@pytest.mark.parametrize(
    ("fmt", "offset", "fields", "outside"),
    [
        ("zeek_http", 10, {}, 0),
        ("zeek_http", 20, {}, 1),
        ("zeek_http", 9, {}, 1),
        ("zeek_conn", 12, {"duration": 8.0}, 1),
        ("zeek_conn", 12, {"duration": 7.999}, 0),
        ("cisco_asa", 43, {"msg_id": 302014, "duration": "0:00:30"}, 0),
        ("cisco_asa", 43, {"msg_id": 106023}, 1),
    ],
)
def test_native_capture_window_boundaries(
    tmp_path: Path, budget: int, fmt: str, offset: int, fields: dict, outside: int
) -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    scenario = Scenario(
        **load_yaml(Path(__file__).parents[1] / "fixtures/scenarios/retail-store-ftp-attack.yaml")
    )
    asa = fmt == "cisco_asa"
    family = "asa" if asa else "zeek"
    sensor = NetworkSensor(
        name="tap",
        monitoring_segments=["lan"],
        type="firewall" if asa else "network",
        log_formats=[fmt],
    )
    source = SourceInstanceDeployment(
        identity=SourceInstanceIdentity(f"{family}:tap", "tap", family),
        formats=(fmt,),
        policy=SourceCollectionPolicy(
            windows=(
                CollectionWindow(start + timedelta(seconds=10), start + timedelta(seconds=20)),
            )
        ),
    )
    record = _record(fmt, "tap", **fields)
    record.timestamp = start + timedelta(seconds=offset)
    workspace = EvaluationWorkspace(budget, tmp_path)
    try:
        with evaluation_workspace(workspace):
            index = _RecordIndex({fmt: [workspace.add_record(record)]}, scenario)
            assert (
                _outside_capture_windows(
                    index, "tap", fmt, source, sensor, start, start + timedelta(minutes=1)
                )
                == outside
            )
    finally:
        workspace.close()
