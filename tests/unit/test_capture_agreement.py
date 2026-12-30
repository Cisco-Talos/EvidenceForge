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
            records["zeek_ssl"][0].fields["uid"] = "C1"
            records["zeek_files"] = [
                _record("zeek_files", "zeek:outside", fuid=fuid, conn_uids=["C2"])
                for fuid in ("F1", "F2")
            ]
            assert _score_email_evidence_consistency(records)[:2] == (2, 1)
            assert _score_cryptographic_protocol_consistency(records)[:2] == (1, 0)
            # Spilled rows are immutable snapshots. Supply fresh companion records.
            records["zeek_files"] = [
                _record("zeek_files", "zeek:outside", fuid=fuid, conn_uids=["C2", "C1"])
                for fuid in ("F1", "F2")
            ]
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
        ("cisco_asa", 60, {"msg_id": 302014, "duration": "0:00:47"}, 1),
        ("cisco_asa", 61, {"msg_id": 302016, "duration": "0:00:48"}, 1),
        ("cisco_asa", 60, {"msg_id": 305012, "duration": "0:00:47"}, 1),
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


@pytest.mark.parametrize("budget", [1, 10_000_000])
def test_asa_icmp_window_uses_matching_build_once(
    tmp_path: Path, budget: int, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidenceforge.evaluation.parsers.cisco_asa import CiscoAsaParser
    from evidenceforge.evaluation.pillars.parseability import RecordValidationAccumulator
    from evidenceforge.formats import validator

    scenario = Scenario(
        **load_yaml(Path(__file__).parents[1] / "fixtures/scenarios/retail-store-ftp-attack.yaml")
    )
    start = datetime(2026, 1, 1, tzinfo=UTC)
    log = tmp_path / "2026" / "cisco_asa.log"
    log.parent.mkdir()
    endpoints = "for faddr 198.51.100.7/354 gaddr 10.0.3.10/0 laddr 10.0.3.10/0 type 8 code 0"
    build = "<166>Jan  1 00:00:11 tap %ASA-6-302020: Built outbound ICMP connection "
    close = "<166>Jan  1 00:00:13 tap %ASA-6-302021: Teardown ICMP connection "
    log.write_text(
        "\n".join(
            [
                build + endpoints,
                close + endpoints.replace("/354", "/355"),
                close + endpoints,
                close + endpoints,
            ]
        )
    )
    records = list(CiscoAsaParser().parse_file(log))
    assert len(records) == 4
    # A warning from another test must not mask a leak into the native schema.
    monkeypatch.setattr(validator, "_warned_unknown_fields", set())
    validation = RecordValidationAccumulator()
    for record in records:
        validation.consume("cisco_asa", record)
    assert validation.passing == {"schema": 4, "constraint": 4}
    assert "Unknown field in cisco_asa" not in caplog.text
    assert all("icmp_build_epoch" not in r.fields for r in records)
    assert "asa_icmp_build_time" not in records[2].model_dump()
    source = SourceInstanceDeployment(
        identity=SourceInstanceIdentity("asa:tap", "tap", "asa"),
        formats=("cisco_asa",),
        policy=SourceCollectionPolicy(
            windows=(CollectionWindow(end=start + timedelta(seconds=12)),)
        ),
    )
    sensor = NetworkSensor(
        name="tap", type="firewall", monitoring_segments=["lan"], log_formats=["cisco_asa"]
    )
    workspace = EvaluationWorkspace(budget, tmp_path)
    try:
        with evaluation_workspace(workspace):
            for record in records:
                record.source_instance = "tap"
            index = _RecordIndex(
                {"cisco_asa": [workspace.add_record(r) for r in records]}, scenario
            )
            assert workspace.spilled is (budget == 1)
            stored = index.buckets["cisco_asa", "tap"]
            assert [r.asa_icmp_build_time for r in stored] == [
                None,
                None,
                start + timedelta(seconds=11),
                None,
            ]
            assert (
                _outside_capture_windows(
                    index, "tap", "cisco_asa", source, sensor, start, start + timedelta(minutes=1)
                )
                == 2
            )
            assert (
                _outside_capture_windows(
                    index, "tap", "cisco_asa", source, sensor, start, start + timedelta(seconds=13)
                )
                == 3
            )
    finally:
        workspace.close()


@pytest.mark.parametrize("fmt", ["snort_alert", "cisco_asa"])
def test_yearless_timestamps_support_sparse_and_reordered_records(tmp_path: Path, fmt: str) -> None:
    from types import SimpleNamespace

    from evidenceforge.evaluation.parsers.cisco_asa import CiscoAsaParser
    from evidenceforge.evaluation.parsers.snort import SnortAlertParser
    from evidenceforge.models.scenario import TimeWindow

    log = tmp_path / (fmt + ".log")
    if fmt == "snort_alert":
        parser = SnortAlertParser()
        template = (
            "{}-00:01:02.000000 [**] [1:100:1] Fixture [**] [Classification: Test] "
            "[Priority: 3] {TCP} 10.1.1.1:443 -> 10.2.2.2:5678"
        )
        dates = ["01/01", "12/31", "02/29"]
    else:
        parser = CiscoAsaParser()
        template = (
            "<164>{} 00:01:02 tap %ASA-4-106023: Deny tcp src inside:10.1.1.1/443 "
            'dst outside:10.2.2.2/5678 by access-group "inside_in"'
        )
        dates = ["Jan  1", "Dec 31", "Feb 29"]
    log.write_text("\n".join(template.replace("{}", date) for date in dates))
    parser.scenario = SimpleNamespace(
        time_window=TimeWindow(start=datetime(2027, 12, 31, tzinfo=UTC), duration="62d")
    )
    records = list(parser.parse_file(log))
    assert [record.timestamp for record in records] == [
        datetime(2028, 1, 1, 0, 1, 2, tzinfo=UTC),
        datetime(2027, 12, 31, 0, 1, 2, tzinfo=UTC),
        datetime(2028, 2, 29, 0, 1, 2, tzinfo=UTC),
    ]


def test_smtp_companions_require_selection_and_same_capture_deployment() -> None:
    from tests.unit.test_email_evidence import _email_scenario

    scenario = _email_scenario()
    scenario.output.logs[:] = [{"format": "zeek_smtp"}]
    records = {"zeek_smtp": [_record("zeek_smtp", "zeek-core", uid="C1", fuids=["F1"])]}
    assert _score_email_evidence_consistency(records, scenario) == (0, 0, [])
    scenario.output.logs.extend([{"format": "zeek_conn"}, {"format": "zeek_files"}])
    assert _score_email_evidence_consistency(records, scenario)[:2] == (2, 0)
    sensor = scenario.environment.network.sensors[0]
    sensor.log_formats[:] = ["zeek_smtp"]
    scenario.environment.network.sensors.append(
        sensor.model_copy(update={"name": "peer", "log_formats": ["zeek_conn", "zeek_files"]})
    )
    records["zeek_smtp"][0].source_instance = "zeek:core-zeek"
    assert _score_email_evidence_consistency(records, scenario) == (0, 0, [])


@pytest.mark.parametrize("same_appliance", [True, False])
def test_icmp_build_state_crosses_only_matching_archive_boundary(
    tmp_path: Path, same_appliance: bool
) -> None:
    from evidenceforge.evaluation.parsers.cisco_asa import CiscoAsaParser
    from evidenceforge.output_targets import OutputTarget

    parser = CiscoAsaParser()
    parser.output_target = OutputTarget.SOF_ELK
    build = tmp_path / "tap/2026/cisco_asa.log"
    close = tmp_path / ("tap" if same_appliance else "peer") / "2027/cisco_asa.log"
    endpoints = "for faddr 198.51.100.7/354 gaddr 10.0.3.10/0 laddr 10.0.3.10/0 type 8 code 0"
    build.parent.mkdir(parents=True)
    close.parent.mkdir(parents=True)
    build.write_text(
        "<166>Dec 31 23:59:59 tap %ASA-6-302020: Built outbound ICMP connection " + endpoints
    )
    close.write_text(
        "<166>Jan  1 00:00:01 tap %ASA-6-302021: Teardown ICMP connection " + endpoints
    )
    (opened,) = parser.parse_file(build)
    (closed,) = parser.parse_file(close)
    assert closed.asa_icmp_build_time == (opened.timestamp if same_appliance else None)
