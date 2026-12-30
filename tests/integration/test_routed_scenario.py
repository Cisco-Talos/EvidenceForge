"""Check routed evidence in the normal generation bundle."""

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from evidenceforge.cli.commands import app
from evidenceforge.composition.artifacts import verify_generation_bundle

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures/scenarios/routed-two-site.yaml"


def _records(bundle: Path, sensor: str, family: str) -> list[dict]:
    path = bundle / "data" / sensor / f"{family}.json"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@pytest.mark.slow
def test_legacy_firewall_validation_warns_and_generation_still_emits_asa(tmp_path: Path) -> None:
    data = yaml.safe_load(FIXTURE.read_text())
    network = data["environment"]["network"]
    network.pop("routing")
    network["sensors"] = [sensor for sensor in network["sensors"] if sensor["type"] == "firewall"]
    data["output"]["logs"] = [{"format": "cisco_asa"}]
    storyline = data["storyline"][0]
    storyline["events"] = [
        event for event in storyline["events"] if event.get("uri") == "/internet"
    ]
    scenario = tmp_path / "legacy-firewall.yaml"
    scenario.write_text(yaml.safe_dump(data))
    runner = CliRunner()

    validation = runner.invoke(app, ["validate", str(scenario), "--json", "--no-record"])
    assert validation.exit_code == 0, validation.output
    report = json.loads(validation.stdout)
    assert report["valid"] is True
    assert report["status"] == "valid_with_warnings"
    routing = [
        issue for issue in report["issues"] if issue["field_path"] == "environment.network.routing"
    ]
    assert len(routing) == 1
    assert routing[0]["severity"] == "warning"
    assert "edge-asa" in routing[0]["message"]
    assert "authored routing" in routing[0]["suggestion"]

    bundle = tmp_path / "bundle"
    generation = runner.invoke(
        app, ["generate", str(scenario), "--output", str(bundle), "--seed", "17"]
    )
    assert generation.exit_code == 0, generation.output
    verify_generation_bundle(bundle)
    asa = (bundle / "data/edge/cisco_asa.log").read_text()
    assert any("%ASA-6-302013" in line and "198.51.100.30" in line for line in asa.splitlines())


@pytest.mark.slow
@pytest.mark.parametrize("intersite_kind", [None, "wan", "vpn"], ids=["network", "wan", "vpn"])
def test_routed_bundle_enforces_delivery_and_projects_native_sensor_tuples(
    tmp_path: Path, intersite_kind: str | None
) -> None:
    data = yaml.safe_load(FIXTURE.read_text())
    network = data["environment"]["network"]
    if intersite_kind is not None:
        network["routing"]["links"]["intersite"]["kind"] = intersite_kind
        network["sensors"] = [
            sensor for sensor in network["sensors"] if sensor["name"] != "zeek-wan"
        ]
    data["environment"]["systems"].append(
        {
            "hostname": "HQ-PEER",
            "ip": "10.40.10.11",
            "os": "Ubuntu 24.04",
            "type": "server",
        }
    )
    network["sensors"].extend(
        [
            {
                "type": "network",
                "name": "zeek-users-uplink",
                "placement": "tap",
                "link_tap": {"link": "users"},
            },
            {
                "type": "network",
                "name": "zeek-users-span",
                "placement": "span",
                "monitoring_segments": ["hq-clients"],
            },
            {
                "type": "network",
                "name": "zeek-edge-all",
                "placement": "tap",
                "link_tap": {"link": "edge-core"},
            },
            {
                "type": "network",
                "name": "zeek-plant",
                "placement": "span",
                "monitoring_segments": ["mfg-clients"],
            },
        ]
    )
    data["storyline"][0]["events"].append(
        {
            "type": "connection",
            "dst_ip": "10.40.10.11",
            "dst_port": 80,
            "method": "GET",
            "uri": "/lan-local",
        }
    )
    data["storyline"][0]["events"].append(
        {
            "type": "connection",
            "dst_ip": "192.0.2.2",
            "dst_port": 80,
            "method": "GET",
            "uri": "/internal-vip",
        }
    )
    scenario = tmp_path / "scenario.yaml"
    scenario.write_text(yaml.safe_dump(data))
    bundle = tmp_path / "bundle"
    result = CliRunner().invoke(
        app, ["generate", str(scenario), "--output", str(bundle), "--seed", "17"]
    )
    assert result.exit_code == 0, result.output
    verify_generation_bundle(bundle)

    inside_http = _records(bundle, "zeek-core", "http")
    outside_http = _records(bundle, "zeek-outside", "http")
    intersite_http = _records(
        bundle, "zeek-wan" if intersite_kind is None else "zeek-users-uplink", "http"
    )
    dmz_http = _records(bundle, "zeek-dmz", "http")
    before_nat = _records(bundle, "zeek-edge-all", "http")
    assert (
        next(event for event in before_nat if event["uri"] == "/internal-vip")["id.resp_h"]
        == "192.0.2.2"
    )
    assert (
        next(event for event in dmz_http if event["uri"] == "/internal-vip")["id.resp_h"]
        == "10.40.60.10"
    )
    assert all(event["uri"] != "/internal-vip" for event in inside_http + outside_http)
    uplink_http = {record["uri"] for record in _records(bundle, "zeek-users-uplink", "http")}
    span_http = {record["uri"] for record in _records(bundle, "zeek-users-span", "http")}
    assert {"/lan-local", "/intersite"} <= span_http
    assert "/intersite" in uplink_http
    assert "/lan-local" not in uplink_http
    assert [event["uri"] for event in intersite_http if event["uri"] == "/intersite"] == [
        "/intersite"
    ]
    assert [
        event["uri"]
        for event in _records(bundle, "zeek-plant", "http")
        if event["uri"] == "/intersite"
    ] == ["/intersite"]
    assert {event["uri"] for event in inside_http}.isdisjoint({"/intersite", "/dmz"})
    assert (
        next(event for event in inside_http if event["uri"] == "/internet")["id.orig_h"]
        == "10.40.10.10"
    )
    assert (
        next(event for event in outside_http if event["uri"] == "/internet")["id.orig_h"]
        == "192.0.2.1"
    )
    assert (
        next(event for event in outside_http if event["uri"] == "/dmz")["id.resp_h"] == "192.0.2.2"
    )
    assert next(event for event in dmz_http if event["uri"] == "/dmz")["id.resp_h"] == "10.40.60.10"

    inside = _records(bundle, "zeek-core", "conn")
    outside = _records(bundle, "zeek-outside", "conn")
    with (bundle / "GROUND_TRUTH_EVENTS.jsonl").open() as stream:
        internet_truth = next(
            row
            for row in map(json.loads, stream)
            if row["facts"].get("http", {}).get("uri") == "/internet"
        )
    observed_ports: dict[str, int] = {}
    for sensor, http_rows, connections in (
        ("zeek-core", inside_http, inside),
        ("zeek-outside", outside_http, outside),
    ):
        uid = next(row["uid"] for row in http_rows if row["uri"] == "/internet")
        connection = next(row for row in connections if row["uid"] == uid)
        expectation = next(
            item
            for item in internet_truth["source_expectations"]
            if item["source_host"] == sensor and item["format"] == "zeek_conn"
        )
        required = expectation["requirements"][0]["required"]
        observed_ports[sensor] = connection["id.orig_p"]
        assert (required["id.orig_p"], required["id.resp_p"]) == (
            connection["id.orig_p"],
            connection["id.resp_p"],
        )
    assert observed_ports["zeek-core"] != observed_ports["zeek-outside"]

    for source, dest, crosses, blocked_at in (
        ("10.40.10.10", "198.51.100.30", inside, outside),
        ("198.51.100.30", "10.40.10.10", outside, inside),
    ):

        def match(flow: dict, source: str = source, dest: str = dest) -> bool:
            return (flow["id.orig_h"], flow["id.resp_h"], flow["id.resp_p"]) == (source, dest, 8080)

        assert any(
            match(flow) and flow["conn_state"] == "S0" and flow["resp_pkts"] == 0
            for flow in crosses
        )
        assert not any(match(flow) for flow in blocked_at)
    assert not {"outbound-denied", "inbound-denied"} & {
        event["uri"].removeprefix("/") for event in inside_http + outside_http + dmz_http
    }
    asa = (bundle / "data/edge/cisco_asa.log").read_text()
    assert (
        sum("%ASA-4-106023" in line and "198.51.100.30" in line for line in asa.splitlines()) == 2
    )


def _shared_scenario(tmp_path: Path, *, split: bool, reverse: bool) -> Path:
    data = yaml.safe_load(FIXTURE.read_text())
    sensors = data["environment"]["network"]["sensors"]
    by_name = {sensor["name"]: sensor for sensor in sensors}
    by_name["zeek-core"]["hostname"] = "Monitor"
    by_name["ids-core"]["hostname"] = "MONITOR"
    if split:
        by_name["zeek-outside"]["hostname"] = "monitor"
        sensors.append(dict(by_name["ids-core"], name="ids-outside", link_tap={"link": "upstream"}))
    if reverse:
        sensors.reverse()
    step = data["storyline"][0]
    event = step["events"][1]
    event.update(
        ids_alerts=[{"sid": 2013504, "policy": "every"}], user_agent="Debian APT-HTTP/1.3 (2.4.10)"
    )
    step["events"] = [event]
    scenario = tmp_path / "shared.yaml"
    scenario.write_text(yaml.safe_dump(data))
    return scenario


@pytest.mark.slow
@pytest.mark.parametrize("split", [True, False])
def test_shared_capture_ownership(tmp_path: Path, split: bool) -> None:
    runner = CliRunner()
    snapshots = []
    for reverse in (False, True):
        scenario = _shared_scenario(tmp_path, split=split, reverse=reverse)
        bundle = tmp_path / f"bundle-{reverse}"
        result = runner.invoke(app, ["generate", str(scenario), "-o", str(bundle), "--seed", "17"])
        assert result.exit_code == 0, (result.output, result.exception)
        verify_generation_bundle(bundle)
        root = bundle / "data/monitor"
        inside = _records(bundle, "monitor/capture-zeek-core" if split else "monitor", "conn")
        inside = [
            row for row in inside if row["id.resp_h"] == "198.51.100.30" and row["id.resp_p"] == 80
        ]
        assert len(inside) == 1 and inside[0]["id.orig_h"] == "10.40.10.10"
        outside = _records(
            bundle, "monitor/capture-zeek-outside" if split else "zeek-outside", "conn"
        )
        outside = [
            row for row in outside if row["id.resp_h"] == "198.51.100.30" and row["id.resp_p"] == 80
        ]
        assert len(outside) == 1 and outside[0]["id.orig_h"] != inside[0]["id.orig_h"]
        assert inside[0]["uid"] != outside[0]["uid"]
        for path in ["capture-ids-core", "capture-ids-outside"] if split else ["."]:
            assert "2013504" in (root / path / "snort_alert.log").read_text()
        for directory in ["capture-zeek-core", "capture-zeek-outside"] if split else ["."]:
            startup = (root / directory / "packet_filter.json").read_text().splitlines()
            assert len(startup) == 1 and json.loads(startup[0])["node"] == "monitor"
            assert (root / directory / "reporter.json").read_text().count("zeek_init()") == 1
        snapshots.append(
            {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        )
        result = runner.invoke(app, ["eval", str(bundle), "--format", "json"])
        assert result.exit_code == 0, (result.output, result.exception)
        agreement = json.loads(result.stdout)["supplementary"]["ground_truth_agreement"]
        assert agreement["score"] == 100, agreement["failure_counts"]
    assert snapshots[0] == snapshots[1]
    if split:
        _check_shared_evidence_faults(bundle)


def _check_shared_evidence_faults(bundle: Path) -> None:
    from evidenceforge.evaluation.context import EvaluationContext
    from evidenceforge.evaluation.engine import EvaluationEngine
    from evidenceforge.evaluation.ground_truth_agreement import evaluate_ground_truth
    from evidenceforge.evaluation.pillars.plausibility import PlausibilityScorer
    from evidenceforge.events.ground_truth import GroundTruthDocument
    from evidenceforge.models.scenario import Scenario

    scenario = Scenario.model_validate(
        yaml.safe_load((bundle / "RESOLVED_SCENARIO.yaml").read_text())["scenario"]
    )
    document = GroundTruthDocument.model_validate_json((bundle / "GROUND_TRUTH.json").read_text())
    assert set(document.ids_evaluation.sensors) == {"ids:ids-core", "ids:ids-outside"}
    engine = EvaluationEngine(bundle / "data", scenario)
    records, _ = engine._parse_all_logs()
    context = EvaluationContext(ground_truth=document)
    scorer = PlausibilityScorer()
    assert scorer._score_ids_integrity(records, scenario, context).score == 100
    legacy = document.model_copy(deep=True)
    for metadata in legacy.expectation_contract.sources.values():
        metadata.pop("capture_key", None)
    result, _ = evaluate_ground_truth(bundle, legacy, scenario, records)
    assert result.failure_counts["unverifiable_legacy_capture"]
    assert any("shared-appliance" in message for message in result.verification_limitations)

    from tests.integration.test_ground_truth_reconciliation import _truth
    from tests.integration.test_ground_truth_source_agreement import _audit

    _, rows = _truth(bundle)
    views = rows[0].source_views
    original = views["zeek:zeek-outside"]
    assert original.nat is not None
    for field, value in (
        ("global_ip", "192.0.2.77"),
        ("global_port", 333),
        ("direction", "destination"),
    ):
        views["zeek:zeek-outside"] = original.model_copy(
            update={"nat": original.nat.model_copy(update={field: value})}
        )
        damaged = _audit((bundle, scenario, document, rows, records), bundle.parent / field)
        assert damaged.failure_counts["capture_nat_disagreement"]
    views["zeek:zeek-outside"] = original.model_copy(update={"visible_formats": []})
    damaged = _audit((bundle, scenario, document, rows, records), bundle.parent / "empty-formats")
    assert damaged.failure_counts["capture_format_disagreement"]
    views["zeek:zeek-outside"] = original.model_copy(
        update={"visible_formats": [*original.visible_formats, "snort_alert", "cisco_asa"]}
    )
    damaged = _audit((bundle, scenario, document, rows, records), bundle.parent / "foreign-formats")
    assert damaged.failure_counts["capture_format_disagreement"]
    views["zeek:zeek-outside"] = original
    views["zeek:ghost"] = original
    damaged = _audit((bundle, scenario, document, rows, records), bundle.parent / "ghost")
    assert damaged.failure_counts["unknown_capture_view"]
    del views["zeek:ghost"]
    del rows[0].source_views["ids:ids-outside"]
    missing = _audit((bundle, scenario, document, rows, records), bundle.parent / "missing-view")
    assert missing.failure_counts["missing_capture_view"]
    incomplete = document.model_copy(deep=True)
    incomplete.expectation_contract.sources["ids:ids-outside"].pop("capture_key")
    bad_contract, _ = evaluate_ground_truth(bundle, incomplete, scenario, records)
    assert bad_contract.failure_counts["missing_or_invalid_expectation_contract"]

    # Exercise the evaluator beneath the public bundle hash guard. Both copies
    # have valid syntax, signature and destination but belong to the inside TAP.
    root = bundle / "data/monitor"
    for tool, filename in [("ids", "snort_alert.log"), ("zeek", "conn.json")]:
        inside = root / f"capture-{tool}-core" / filename
        (root / f"capture-{tool}-outside" / filename).write_bytes(inside.read_bytes())
    damaged, _ = engine._parse_all_logs()
    result, _ = evaluate_ground_truth(bundle, document, scenario, damaged)
    assert {f["source_instance"] for f in result.findings} >= {
        "zeek:zeek-outside",
        "ids:ids-outside",
    }
    assert scorer._score_ids_integrity(damaged, scenario, context).score < 100


def test_duplicate_logical_name_rejected_by_scenario_and_pack(tmp_path: Path) -> None:
    from pydantic import ValidationError

    from evidenceforge.composition.models import EnvironmentFragment

    path = _shared_scenario(tmp_path, split=False, reverse=False)
    data = yaml.safe_load(path.read_text())
    sensors = data["environment"]["network"]["sensors"]
    sensors.append(dict(sensors[1], name=sensors[1]["name"].upper(), hostname="other"))
    path.write_text(yaml.safe_dump(data))
    result = CliRunner().invoke(app, ["validate", str(path), "--json", "--no-record"])
    assert result.exit_code != 0
    assert any("Duplicate sensor name" in i["message"] for i in json.loads(result.stdout)["issues"])
    with pytest.raises(ValidationError, match="Duplicate sensor name"):
        EnvironmentFragment(environment=data["environment"])


def test_firewall_name_precedes_passive_hostname(tmp_path: Path) -> None:
    from evidenceforge.composition.compiler import compile_scenario
    from evidenceforge.generation.network_visibility import NetworkVisibilityEngine

    path = _shared_scenario(tmp_path, split=True, reverse=True)
    env = compile_scenario(path).scenario.environment
    sensors = env.network.sensors
    next(s for s in sensors if s.name == "zeek-wan").hostname = "EDGE-ASA"
    for _ in range(2):
        visibility = NetworkVisibilityEngine(env.network, env.systems)
        assert visibility.get_sensor("monitor") is None
        assert visibility.get_sensor("edge-asa").type == "firewall"
        assert visibility.get_capture("edge-asa").name == "zeek-wan"
        assert visibility.routed_connection("10.40.10.10", "198.51.100.30", 80).reachable
        assert not visibility.routed_connection("10.40.10.10", "198.51.100.30", 8080).reachable
        sensors.reverse()


@pytest.mark.slow
def test_only_enabled_ids_capture_keeps_inventory_path(tmp_path: Path) -> None:
    path = _shared_scenario(tmp_path, split=True, reverse=False)
    data = yaml.safe_load(path.read_text())
    data["output"]["logs"] = [{"format": "snort_alert"}]
    data["environment"]["observation_overrides"] = [
        {"source_instance": "ids:ids-core", "enabled": False}
    ]
    path.write_text(yaml.safe_dump(data))
    bundle = tmp_path / "ids"
    runner = CliRunner()
    result = runner.invoke(app, ["generate", str(path), "-o", str(bundle), "--seed", "17"])
    assert result.exit_code == 0, result.output
    assert list((bundle / "data").rglob("snort_alert.log")) == [
        bundle / "data/monitor/capture-ids-outside/snort_alert.log"
    ]
    result = runner.invoke(app, ["eval", str(bundle), "--format", "json"])
    assert result.exit_code == 0, result.output
    agreement = json.loads(result.stdout)["supplementary"]["ground_truth_agreement"]
    assert agreement["score"] == 100, agreement["failure_counts"]


def test_pre_split_filtered_captures_keep_appliance_ids(tmp_path: Path) -> None:
    """Use real dev (f23af7da) receipts and the single applicable eCAR FLOW."""
    from evidenceforge.composition.compiler import compile_scenario
    from evidenceforge.evaluation.engine import EvaluationEngine
    from evidenceforge.evaluation.ground_truth_agreement import evaluate_ground_truth
    from tests.integration.test_ground_truth_reconciliation import _truth

    path = _shared_scenario(tmp_path, split=True, reverse=False)
    data = yaml.safe_load(path.read_text())
    data["output"]["logs"] = [{"format": "ecar"}]
    sensors = data["environment"]["network"]["sensors"]
    sensors[:] = [s for s in sensors if s["name"] in {"edge-asa", "zeek-core", "zeek-outside"}]
    for sensor in sensors[1:]:
        sensor["log_formats"] = ["zeek_conn", "zeek_files"]
    data["storyline"][0]["events"][0].pop("ids_alerts")
    path.write_text(yaml.safe_dump(data))
    scenario = compile_scenario(path).scenario
    scenario.generation_seed = 17
    root = FIXTURE.parents[1] / "capture_legacy"
    document, _ = _truth(root)
    records, _ = EvaluationEngine(root / "data", scenario)._parse_all_logs()
    result, _ = evaluate_ground_truth(root, document, scenario, records)
    assert result.score == 100, result.findings
    assert result.expected_absences and not result.failure_counts


def test_historical_cross_family_labels_only_allowed_for_readers(tmp_path: Path) -> None:
    from evidenceforge.composition.compiler import compile_scenario
    from evidenceforge.evaluation.ground_truth_agreement import _sensor_visible, _source_inventory
    from evidenceforge.evaluation.visibility import VisibilityModel
    from evidenceforge.generation.source_deployment_compiler import (
        SourceDeploymentCompilationError,
        compile_scenario_source_deployment,
    )

    scenario = compile_scenario(_shared_scenario(tmp_path, split=True, reverse=False)).scenario
    sensors = {s.name: s for s in scenario.environment.network.sensors}
    for name in ("zeek-dmz", "ids-core"):
        sensor = sensors[name]
        sensor.hostname = sensor.type + "-one"
        sensor.name = "probe"
    with pytest.raises(SourceDeploymentCompilationError, match="Duplicate sensor name"):
        compile_scenario_source_deployment(scenario)
    assert VisibilityModel(scenario).deployment_verified
    inventory = _source_inventory(scenario)
    assert inventory["zeek:probe"].identity.hostname == "network-one"
    assert inventory["ids:probe"].identity.hostname == "ids-one"
    facts = {"network": {"src_ip": "10.40.10.10", "dst_ip": "198.51.100.30"}}
    assert _sensor_visible(scenario, sensors["ids-core"], facts, denied=False)
    assert not _sensor_visible(scenario, sensors["zeek-dmz"], facts, denied=False)


@pytest.mark.slow
@pytest.mark.parametrize("loss", [False, True])
def test_companions_and_unexpected_capture_files(tmp_path: Path, loss: bool) -> None:
    from evidenceforge.evaluation.engine import EvaluationEngine
    from evidenceforge.evaluation.ground_truth_agreement import evaluate_ground_truth
    from evidenceforge.models.scenario import Scenario
    from tests.integration.test_ground_truth_reconciliation import _truth

    path = _shared_scenario(tmp_path, split=True, reverse=False)
    data = yaml.safe_load(path.read_text())
    env = data["environment"]
    sensors = {s["name"]: s for s in env["network"]["sensors"]}
    sensors["zeek-outside"]["link_tap"] = sensors["zeek-core"]["link_tap"]
    sensors["zeek-wan"]["hostname"] = "monitor"
    env["observation_overrides"] = [{"source_instance": "zeek:zeek-wan", "enabled": False}]
    if loss:
        env["observation_overrides"].append(
            {"source_instance": "zeek:zeek-core", "format_missingness": {"zeek_files": 1.0}}
        )
    else:
        sensors["zeek-core"]["log_formats"] = ["zeek_conn", "zeek_http"]
    path.write_text(yaml.safe_dump(data))
    bundle = tmp_path / "test"
    result = CliRunner().invoke(app, ["generate", str(path), "-o", str(bundle), "--seed", "17"])
    assert result.exit_code == 0, (result.output, result.exception)
    core, outside = [
        next(
            row
            for row in _records(bundle, f"monitor/capture-zeek-{name}", "http")
            if row.get("uri") == "/internet"
        )
        for name in ("core", "outside")
    ]
    assert "resp_fuids" not in core
    assert outside["resp_fuids"]
    scenario = Scenario.model_validate(
        yaml.safe_load((bundle / "RESOLVED_SCENARIO.yaml").read_text())["scenario"]
    )
    doc, _ = _truth(bundle)
    engine = EvaluationEngine(bundle / "data", scenario)
    records, _ = engine._parse_all_logs()
    agreement, _ = evaluate_ground_truth(bundle, doc, scenario, records)
    assert agreement.score == 100, agreement.findings
    root = bundle / "data/monitor"
    extra = (root / "capture-zeek-outside/files.json").read_bytes()
    # A collection-loss probability is not a deployment ban. For example,
    # X.509 can promote its files parent even under 100% file missingness.
    invalid = {"capture-zeek-wan": "disabled_source", "unknown": "unrecognized_capture_path"}
    if not loss:
        invalid["capture-zeek-core"] = "undeployed_format"
    for name in invalid:
        folder = root / name
        folder.mkdir(exist_ok=True)
        (folder / "files.json").write_bytes(extra)
    damaged, _ = engine._parse_all_logs()
    agreement, _ = evaluate_ground_truth(bundle, doc, scenario, damaged)
    assert agreement.score < 100
    assert agreement.failure_counts["unexpected_capture_evidence"] == len(invalid)
    # Exercise streaming ingestion and report rendering in addition to the in-memory audit.
    report = engine.run()
    assert (
        report.supplementary["ground_truth_agreement"]["failure_counts"] == agreement.failure_counts
    )
    assert {
        finding["details"]["reason"]
        for finding in agreement.findings
        if finding["rule"] == "unexpected_capture_evidence"
    } == set(invalid.values())


@pytest.mark.slow
def test_consistent_wrong_side_of_nat_does_not_self_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidenceforge.events.contexts import NatContext
    from evidenceforge.generation.network_visibility import NetworkVisibilityEngine
    from evidenceforge.models.scenario import NetworkSensor

    path = _shared_scenario(tmp_path, split=True, reverse=False)
    bundle = tmp_path / "fault"
    runner = CliRunner()
    # Inject the fault before observation planning. The native row, receipt,
    # integrity ledger and bundle hashes will all agree on the wrong address.
    original = NetworkVisibilityEngine.tap_uses_external_tuple

    def inside(
        self: NetworkVisibilityEngine,
        sensor: NetworkSensor,
        src_ip: str,
        dst_ip: str,
        nat: NatContext,
    ) -> bool:
        return (
            False if sensor.name == "ids-outside" else original(self, sensor, src_ip, dst_ip, nat)
        )

    with monkeypatch.context() as patch:
        patch.setattr(NetworkVisibilityEngine, "tap_uses_external_tuple", inside)
        result = runner.invoke(app, ["generate", str(path), "-o", str(bundle), "--seed", "17"])
        assert result.exit_code == 0, (result.output, result.exception)
    verify_generation_bundle(bundle)
    alert = (bundle / "data/monitor/capture-ids-outside/snort_alert.log").read_text()
    assert "10.40.10.10:" in alert
    result = runner.invoke(app, ["eval", str(bundle), "--format", "json"])
    assert result.exit_code == 0, result.output
    agreement = json.loads(result.stdout)["supplementary"]["ground_truth_agreement"]
    assert agreement["score"] < 100
    assert agreement["failure_counts"]["capture_tuple_disagreement"] == 1
    assert {f["source_instance"] for f in agreement["findings"]} == {"ids:ids-outside"}


@pytest.mark.slow
def test_legacy_snort_receipt_uses_native_pat_port(tmp_path: Path) -> None:
    from evidenceforge.evaluation.engine import EvaluationEngine
    from evidenceforge.models.scenario import Scenario
    from tests.integration.test_ground_truth_reconciliation import _truth
    from tests.integration.test_ground_truth_source_agreement import _audit

    path = _shared_scenario(tmp_path, split=False, reverse=False)
    data = yaml.safe_load(path.read_text())
    sensors = data["environment"]["network"]["sensors"]
    for sensor in sensors:
        if sensor["type"] != "firewall":
            sensor.pop("hostname", None)
        if sensor["name"] == "ids-core":
            sensor["link_tap"] = {"link": "upstream"}
    path.write_text(yaml.safe_dump(data))
    root = tmp_path / "individual"
    result = CliRunner().invoke(app, ["generate", str(path), "-o", str(root), "--seed", "17"])
    assert result.exit_code == 0, (result.output, result.exception)
    scenario = Scenario.model_validate(
        yaml.safe_load((root / "RESOLVED_SCENARIO.yaml").read_text())["scenario"]
    )
    doc, rows = _truth(root)
    alert = next(item for item in rows[0].source_expectations if item.format == "snort_alert")
    # Historical Snort contracts recorded only the destination requirement
    # and no translated port. Their native alert still contains both ports.
    translated = int(alert.identifiers.pop("src_port"))
    records, _ = EvaluationEngine(root / "data", scenario)._parse_all_logs()
    record = records["snort_alert"][0]
    assert record.fields["src_port"] == translated
    bundle = (root, scenario, doc, rows, records)
    agreement = _audit(bundle, tmp_path / "historical")
    assert agreement.score == 100, agreement.findings
    record.fields["src_port"] = rows[0].facts["network"]["src_port"]
    damaged = _audit(bundle, tmp_path / "wrong-port")
    assert damaged.failure_counts["factual_disagreement"]


def test_historical_route_labels_are_readable_without_new_writer_paths(tmp_path: Path) -> None:
    from evidenceforge.composition.compiler import compile_scenario
    from evidenceforge.evaluation.ground_truth_agreement import _source_inventory
    from evidenceforge.events.sensor_routes import SensorRoutes
    from evidenceforge.generation.source_deployment_compiler import (
        SourceDeploymentCompilationError,
        compile_scenario_source_deployment,
    )

    scenario = compile_scenario(_shared_scenario(tmp_path, split=True, reverse=False)).scenario
    sensors = scenario.environment.network.sensors
    sensors[1].name = "probe..01"
    sensors[1].hostname = "safe"
    sensors.append(sensors[0].model_copy(update={"name": "second-firewall"}))
    routes = SensorRoutes(sensors, for_evaluation=True)
    assert routes.errors == {}
    assert routes.paths["zeek", ("safe",)] == "safe"
    assert ("asa", ("edge",)) not in routes.paths
    assert {"asa:edge-asa", "asa:second-firewall", "zeek:probe..01"} <= _source_inventory(
        scenario
    ).keys()
    with pytest.raises(SourceDeploymentCompilationError, match="Unsafe sensor name"):
        compile_scenario_source_deployment(scenario)
    sensors[1].name = "probe01"
    with pytest.raises(SourceDeploymentCompilationError, match="Multiple firewall"):
        compile_scenario_source_deployment(scenario)


def test_capture_directory_component_limit_at_validation(tmp_path: Path) -> None:
    from evidenceforge.events.sensor_routes import SensorRoutes
    from evidenceforge.models.scenario import NetworkConfig

    path = _shared_scenario(tmp_path, split=True, reverse=False)
    data = yaml.safe_load(path.read_text())
    network = data["environment"]["network"]
    sensor = network["sensors"][1]
    sensor["name"] = "z" * 247
    routes = SensorRoutes(NetworkConfig.model_validate(network).sensors)
    assert not routes.errors
    assert len(routes.directories["zeek:" + sensor["name"]][-1]) == 255
    sensor["name"] += "z"
    path.write_text(yaml.safe_dump(data))
    result = CliRunner().invoke(app, ["validate", str(path), "--no-record", "--json"])
    assert result.exit_code != 0
    assert any(
        "247" in item["message"] and "capture-" in item["message"]
        for item in json.loads(result.stdout)["issues"]
    )
    sensor["hostname"] = "standalone"
    assert not SensorRoutes(NetworkConfig.model_validate(network).sensors).errors
    sensor["hostname"] = "h" * 255
    assert not SensorRoutes(NetworkConfig.model_validate(network).sensors).errors
    sensor["hostname"] += "h"
    routes = SensorRoutes(NetworkConfig.model_validate(network).sensors)
    assert "255" in routes.errors[1]


def _generate_capture_case(path: Path, data: dict, *, target: str = "default") -> Path:
    path.write_text(yaml.safe_dump(data))
    root = path.parent / "capture-run"
    result = CliRunner().invoke(
        app, ["generate", str(path), "-o", str(root), "--seed", "17", "--target", target]
    )
    assert result.exit_code == 0, (result.output, result.exception)
    verify_generation_bundle(root)
    return root


def _capture_agreement(root: Path) -> dict:
    result = CliRunner().invoke(app, ["eval", str(root), "--format", "json"])
    assert result.exit_code == 0, (result.output, result.exception)
    return json.loads(result.stdout)["supplementary"]["ground_truth_agreement"]


def _capture_audit_bundle(root: Path) -> tuple:
    from evidenceforge.evaluation.engine import EvaluationEngine
    from evidenceforge.models.scenario import Scenario
    from tests.integration.test_ground_truth_reconciliation import _truth

    scenario = Scenario.model_validate(
        yaml.safe_load((root / "RESOLVED_SCENARIO.yaml").read_text())["scenario"]
    )
    doc, rows = _truth(root)
    records, _ = EvaluationEngine(root / "data", scenario)._parse_all_logs()
    return root, scenario, doc, rows, records


def _two_firewalls(tmp_path: Path) -> tuple[Path, dict]:
    path = _shared_scenario(tmp_path, split=True, reverse=False)
    data = yaml.safe_load(path.read_text())
    network = data["environment"]["network"]
    network["routing"]["devices"]["HQ-CORE"] = {"kind": "firewall", "firewall": "internal-fw"}
    network["sensors"].append(
        {
            "name": "internal-fw",
            "hostname": "insidefw",
            "type": "firewall",
            "log_formats": ["cisco_asa"],
            "monitoring_segments": ["mfg-clients", "hq-clients", "hq-servers"],
            "interfaces": {"hq-clients": "users", "hq-servers": "srv", "mfg-clients": "mfg"},
            "policy": [{"action": "permit", "src": "any", "dst": "any"}],
            "nat_rules": [
                {"type": "dynamic_pat", "src": ["mfg-clients"], "mapped_ip": "192.0.2.1"}
            ],
        }
    )
    return path, data


@pytest.mark.slow
@pytest.mark.parametrize("edge_host", ["edge", "internal-fw", " edge "])
def test_later_firewall_denial_retains_permitted_prefix(tmp_path: Path, edge_host: str) -> None:
    path, data = _two_firewalls(tmp_path)
    data["environment"]["network"]["sensors"][0]["hostname"] = edge_host
    events = yaml.safe_load(FIXTURE.read_text())["storyline"][0]["events"]
    data["storyline"][0]["events"] = [next(e for e in events if e.get("uri") == "/outbound-denied")]
    root = _generate_capture_case(path, data)
    internal = (root / "data/insidefw/cisco_asa.log").read_text()
    edge = (root / "data" / edge_host.strip() / "cisco_asa.log").read_text()
    endpoint = "198.51.100.30/8080"
    assert any("302013" in line and endpoint in line for line in internal.splitlines())
    assert any("106023" in line and endpoint in line for line in edge.splitlines())
    for capture, visible in (("core", True), ("outside", False)):
        rows = _records(root, f"monitor/capture-zeek-{capture}", "conn")
        assert (
            any(row["id.resp_h"] == "198.51.100.30" and row["id.resp_p"] == 8080 for row in rows)
            is visible
        )
    agreement = _capture_agreement(root)
    assert agreement["score"] == 100, agreement["findings"]


@pytest.mark.slow
@pytest.mark.parametrize("scope", [None, "mfg-clients", "hq-clients"])
def test_pat_pool_reuse_does_not_move_the_translation_boundary(
    tmp_path: Path, scope: str | None
) -> None:
    from tests.integration.test_ground_truth_reconciliation import _truth

    path, data = _two_firewalls(tmp_path)
    first = data["environment"]["network"]["sensors"][-1]
    if scope is None:
        first.pop("nat_rules")
    else:
        first["nat_rules"][0]["src"] = [scope]
    root = _generate_capture_case(path, data)
    _, rows = _truth(root)
    first_translates = scope == "hq-clients"
    for name, host, translates in (
        ("internal-fw", "insidefw", first_translates),
        ("edge-asa", "edge", not first_translates),
    ):
        view = rows[0].source_views[f"asa:{name}"]
        assert (view.nat is not None) is translates
        lines = (root / "data" / host / "cisco_asa.log").read_text().splitlines()
        built = next(line for line in lines if "302013" in line and "198.51.100.30/80 " in line)
        if translates:
            assert "10.40.10.10/" in built and "192.0.2.1/" in built
            for code in ("305011", "305012"):
                assert any(code in line and f"/{view.nat.global_port}" in line for line in lines)
        else:
            assert ("192.0.2.1/" in built) is first_translates
            assert ("10.40.10.10/" in built) is not first_translates
            port = rows[0].facts["network"]["src_port"]
            assert not any(
                ("305011" in line or "305012" in line) and f"10.40.10.10/{port} " in line
                for line in lines
            )
    if first_translates:
        from tests.integration.test_ground_truth_source_agreement import _audit

        bundle = _capture_audit_bundle(root)
        _, _, _, occurrences, records = bundle
        mapping = occurrences[0].source_views["asa:internal-fw"].nat
        pair = [
            record
            for record in records["cisco_asa"]
            if record.fields.get("msg_id") in {305011, 305012}
            and record.fields.get("mapped_port") == mapping.global_port
        ]
        assert len(pair) == 2
        for removed in pair:
            damaged = _audit(
                bundle,
                tmp_path / f"missing-{removed.fields['msg_id']}",
                records={**records, "cisco_asa": [r for r in records["cisco_asa"] if r != removed]},
            )
            assert damaged.failure_counts["missing_or_duplicate_evidence"]
        copies = [
            record.model_copy(
                update={
                    "source_instance": "edge",
                    "source_path": "edge/cisco_asa.log",
                    "fields": {**record.fields, "hostname": "edge"},
                }
            )
            for record in pair
        ]
        damaged = _audit(
            bundle,
            tmp_path / "duplicate-pat",
            records={**records, "cisco_asa": [*records["cisco_asa"], *copies]},
        )
        assert damaged.failure_counts["missing_or_duplicate_evidence"]
        views = occurrences[0].source_views
        views["asa:internal-fw"] = views["asa:internal-fw"].model_copy(
            update={"firewall_teardown_observed": False}
        )
        assert _audit(bundle, tmp_path / "hidden-close").failure_counts[
            "capture_teardown_disagreement"
        ]
    if scope is None:
        from tests.integration.test_ground_truth_source_agreement import _audit

        _, scenario, doc, occurrences, records = _capture_audit_bundle(root)
        views = occurrences[0].source_views
        mapping = views["asa:edge-asa"].nat
        extra = [
            record.model_copy(
                update={"source_instance": "insidefw", "source_path": "insidefw/cisco_asa.log"}
            )
            for record in records["cisco_asa"]
            if record.fields.get("msg_id") in {305011, 305012}
            and record.fields.get("mapped_port") == mapping.global_port
        ]
        assert len(extra) == 2
        injected = {**records, "cisco_asa": [*records["cisco_asa"], *extra]}
        damaged = _audit((root, scenario, doc, occurrences, injected), tmp_path / "extra-pat")
        assert any(
            finding["details"] == {"reason": "unconfigured_pat", "records": 2}
            for finding in damaged.findings
        )
        views["asa:internal-fw"] = views["asa:internal-fw"].model_copy(
            update={"nat": views["asa:edge-asa"].nat}
        )
        damaged = _audit((root, scenario, doc, occurrences, records), tmp_path / "wrong-owner")
        assert damaged.failure_counts["capture_nat_disagreement"]
    expected_src = "192.0.2.1:" if first_translates else "10.40.10.10:"
    assert expected_src in (root / "data/monitor/capture-ids-core/snort_alert.log").read_text()
    assert "192.0.2.1:" in (root / "data/monitor/capture-ids-outside/snort_alert.log").read_text()
    agreement = _capture_agreement(root)
    assert agreement["score"] == 100, agreement["findings"]


@pytest.mark.slow
def test_excluded_firewall_cannot_copy_a_configured_pat_pair(tmp_path: Path) -> None:
    from tests.integration.test_ground_truth_source_agreement import _audit

    path, data = _two_firewalls(tmp_path)
    network = data["environment"]["network"]
    devices = network["routing"]["devices"]
    devices["MFG-CORE"].update(devices["HQ-CORE"])
    devices["HQ-CORE"] = {"kind": "router"}
    network["sensors"][-1]["nat_rules"][0]["src"] = ["hq-clients"]
    root = _generate_capture_case(path, data)
    bundle = _capture_audit_bundle(root)
    _, _, _, rows, records = bundle
    assert "asa:internal-fw" not in rows[0].source_views
    mapping = rows[0].source_views["asa:edge-asa"].nat
    assert _audit(bundle, tmp_path / "clean").score == 100
    copies = [
        r.model_copy(
            update={
                "source_instance": "insidefw",
                "source_path": "insidefw/cisco_asa.log",
                "fields": {**r.fields, "hostname": "insidefw"},
            }
        )
        for r in records["cisco_asa"]
        if r.fields.get("mapped_port") == mapping.global_port
    ]
    assert len(copies) == 2
    for record in copies:
        damaged = _audit(
            bundle,
            tmp_path / str(record.fields["msg_id"]),
            records={**records, "cisco_asa": [*records["cisco_asa"], record]},
        )
        assert damaged.failure_counts["unexpected_evidence"]


@pytest.mark.slow
def test_protocol_only_native_zeek_tuple_is_independently_checked(tmp_path: Path) -> None:
    from evidenceforge.evaluation.engine import EvaluationEngine
    from evidenceforge.evaluation.ground_truth_agreement import evaluate_ground_truth
    from evidenceforge.models.scenario import Scenario
    from tests.integration.test_ground_truth_reconciliation import _truth

    path = _shared_scenario(tmp_path, split=True, reverse=False)
    data = yaml.safe_load(path.read_text())
    data["output"]["logs"] = [{"format": "zeek_http"}]
    data["storyline"][0]["events"][0].pop("ids_alerts")
    root = _generate_capture_case(path, data)
    scenario = Scenario.model_validate(
        yaml.safe_load((root / "RESOLVED_SCENARIO.yaml").read_text())["scenario"]
    )
    doc, rows = _truth(root)
    records, _ = EvaluationEngine(root / "data", scenario)._parse_all_logs()
    clean, _ = evaluate_ground_truth(root, doc, scenario, records)
    assert clean.score == 100, clean.findings
    assert "zeek_conn" not in records
    outside = next(
        r
        for r in records["zeek_http"]
        if r.source_instance == "zeek:zeek-outside" and r.fields["uri"] == "/internet"
    )
    for field, canonical in (("id.orig_h", "src_ip"), ("id.orig_p", "src_port")):
        previous = outside.fields[field]
        outside.fields[field] = rows[0].facts["network"][canonical]
        damaged, _ = evaluate_ground_truth(root, doc, scenario, records)
        assert damaged.failure_counts == {"factual_disagreement": 1}
        outside.fields[field] = previous


@pytest.mark.slow
def test_collection_cutoff_between_http_and_files_omits_reference(tmp_path: Path) -> None:
    from tests.integration.test_ground_truth_reconciliation import _truth

    path = _shared_scenario(tmp_path, split=True, reverse=False)
    data = yaml.safe_load(path.read_text())
    # Seed 17 places HTTP at .225154 and its file record at .252835.
    data["environment"]["observation_overrides"] = [
        {
            "source_instance": "zeek:zeek-core",
            "windows": [{"end": "2026-01-12T12:03:11.245000Z"}],
        }
    ]
    root = _generate_capture_case(path, data)
    _, rows = _truth(root)
    core = {
        e.format: e for e in rows[0].source_expectations if e.source_instance == "zeek:zeek-core"
    }
    assert core["zeek_http"].expected == "present"
    assert core["zeek_files"].reason == "collection_window_exclusion"
    inside, outside = [
        next(
            row
            for row in _records(root, f"monitor/capture-zeek-{name}", "http")
            if row.get("uri") == "/internet"
        )
        for name in ("core", "outside")
    ]
    assert "resp_fuids" not in inside and "resp_mime_types" not in inside
    assert outside["resp_fuids"]
    agreement = _capture_agreement(root)
    assert agreement["score"] == 100, agreement["findings"]


@pytest.mark.slow
@pytest.mark.parametrize("shared", [True, False])
def test_foreign_uids_do_not_hide_ineligible_capture_output(tmp_path: Path, shared: bool) -> None:
    from evidenceforge.evaluation.engine import EvaluationEngine
    from evidenceforge.models.scenario import Scenario

    path = _shared_scenario(tmp_path, split=True, reverse=False)
    data = yaml.safe_load(path.read_text())
    env = data["environment"]
    for sensor in env["network"]["sensors"]:
        if sensor["type"] == "network":
            sensor["hostname"] = "monitor" if shared else sensor["name"]
        elif not shared and sensor["type"] == "ids":
            sensor.pop("hostname", None)
    partial = next(
        sensor for sensor in env["network"]["sensors"] if sensor["name"] == "zeek-core"
    ).copy()
    partial.update(name="zeek-partial", hostname="monitor" if shared else "zeek-partial")
    env["network"]["sensors"].append(partial)
    env["observation_overrides"] = [
        {
            "source_instance": "zeek:zeek-partial",
            "windows": [{"end": "2026-01-12T12:01:00Z"}, {"start": "2026-01-12T12:05:00Z"}],
        },
        {"source_instance": "zeek:zeek-core", "capabilities": []},
        {"source_instance": "zeek:zeek-wan", "enabled": False},
        {"source_instance": "zeek:zeek-dmz", "windows": []},
    ]
    root = _generate_capture_case(path, data)
    scenario = Scenario.model_validate(
        yaml.safe_load((root / "RESOLVED_SCENARIO.yaml").read_text())["scenario"]
    )
    base = root / "data"
    prefix = "monitor/capture-" if shared else ""
    clean = _capture_agreement(root)
    assert clean["score"] == 100, clean["findings"]
    extra = (base / f"{prefix}zeek-outside/conn.json").read_bytes()
    folder = base / (prefix + "zeek-partial")
    folder.mkdir(exist_ok=True)
    http = next(
        line
        for line in (base / f"{prefix}zeek-outside/http.json").read_text().splitlines()
        if "/internet" in line
    )
    with (folder / "http.json").open("a") as stream:
        stream.write(http + "\n")
        for offset in (-3600, 3600):
            unrelated = json.loads(http)
            unrelated["uid"] += str(abs(offset)) + ("A" if offset < 0 else "B")
            unrelated["ts"] += offset
            stream.write(json.dumps(unrelated) + "\n")
    for name in ["zeek-core", "zeek-wan", "zeek-dmz"]:
        folder = base / (prefix + name)
        folder.mkdir(exist_ok=True)
        assert not (folder / "conn.json").exists()
        (folder / "conn.json").write_bytes(extra)
    report = EvaluationEngine(base, scenario).run()
    agreement = report.supplementary["ground_truth_agreement"]
    assert agreement["score"] < 100
    partial_finding = next(
        f
        for f in agreement["findings"]
        if f.get("source_instance") == "zeek:zeek-partial"
        and f["rule"] == "unexpected_capture_evidence"
    )
    assert partial_finding["details"]["records"] == 3
    assert {
        f["source_instance"]: f["details"]["reason"]
        for f in agreement["findings"]
        if f["rule"] == "unexpected_capture_evidence"
    } == {
        "zeek:zeek-core": "missing_capability",
        "zeek:zeek-wan": "disabled_source",
        "zeek:zeek-dmz": "inactive_collection_window",
        "zeek:zeek-partial": "outside_collection_window",
    }


def test_legacy_shared_exemption_is_local_to_ambiguous_captures(tmp_path: Path) -> None:
    """Real dev (f23af7da) receipts with an unrelated pre-split shared directory."""
    from evidenceforge.composition.compiler import compile_scenario
    from evidenceforge.evaluation.engine import EvaluationEngine
    from evidenceforge.evaluation.ground_truth_agreement import evaluate_ground_truth
    from tests.integration.test_ground_truth_reconciliation import _truth

    path = _shared_scenario(tmp_path, split=False, reverse=False)
    data = yaml.safe_load(path.read_text())
    for sensor in data["environment"]["network"]["sensors"]:
        if sensor["name"] in {"zeek-wan", "zeek-dmz"}:
            sensor["hostname"] = "offpath"
        elif sensor["name"] == "zeek-core":
            sensor["hostname"] = "core"
        elif sensor["name"] == "ids-core":
            sensor["hostname"] = "idscore"
    data["output"]["logs"] = [{"format": "zeek_http"}]
    data["storyline"][0]["events"][0].pop("ids_alerts")
    path.write_text(yaml.safe_dump(data))
    scenario = compile_scenario(path).scenario
    scenario.generation_seed = 17
    root = FIXTURE.parents[1] / "capture_legacy_mixed"
    doc, _ = _truth(root)
    records, _ = EvaluationEngine(root / "data", scenario)._parse_all_logs()
    clean, _ = evaluate_ground_truth(root, doc, scenario, records)
    assert clean.score == 100, clean.findings
    outside = next(
        r
        for r in records["zeek_http"]
        if r.source_instance == "zeek-outside" and r.fields["uri"] == "/internet"
    )
    outside.fields["id.orig_p"] = 10
    damaged, _ = evaluate_ground_truth(root, doc, scenario, records)
    assert damaged.failure_counts == {"factual_disagreement": 1}
    outside.source_instance = "__unattributed_capture__"
    outside.source_path = "unconfigured/http.json"
    damaged, _ = evaluate_ground_truth(root, doc, scenario, records)
    assert damaged.failure_counts["unexpected_capture_evidence"] == 1


@pytest.mark.slow
def test_new_year_partial_sensor_windows(tmp_path: Path) -> None:
    path = _shared_scenario(tmp_path, split=True, reverse=False)
    data = yaml.safe_load(path.read_text())
    data["time_window"]["start"] = "2026-12-31T23:58:00Z"
    data["environment"]["observation_overrides"] = [
        {
            "source_instance": source,
            "windows": [{"start": "2027-01-01T00:00:01Z", "end": "2027-01-01T00:09:00Z"}],
        }
        for source in ("asa:edge-asa", "ids:ids-core")
    ]
    root = _generate_capture_case(path, data)
    assert "Jan  1" in (root / "data/edge/cisco_asa.log").read_text()
    assert "01/01-" in (root / "data/monitor/capture-ids-core/snort_alert.log").read_text()
    report = _capture_agreement(root)
    assert report["score"] == 100, report["findings"]


@pytest.mark.slow
def test_static_translation_only_on_owner_with_transit_firewall(tmp_path: Path) -> None:
    from tests.integration.test_ground_truth_reconciliation import _truth

    path, data = _two_firewalls(tmp_path)
    edge = data["environment"]["network"]["sensors"][0]
    edge["nat_rules"][1]["real_ip"] = "10.40.20.10"
    events = yaml.safe_load(FIXTURE.read_text())["storyline"][0]["events"]
    data["storyline"][0]["events"] = [next(e for e in events if e.get("uri") == "/dmz")]
    root = _generate_capture_case(path, data)
    _, rows = _truth(root)
    views = rows[0].source_views
    assert views["asa:edge-asa"].nat.direction == "destination"
    assert views["asa:internal-fw"].nat is None
    internal = (root / "data/insidefw/cisco_asa.log").read_text()
    built = next(
        line for line in internal.splitlines() if "302013" in line and "198.51.100.30/" in line
    )
    assert "10.40.20.10/80" in built and "192.0.2.2/" not in built
    agreement = _capture_agreement(root)
    assert agreement["score"] == 100, agreement["findings"]


@pytest.mark.slow
@pytest.mark.parametrize("target", ["default", "sof-elk"])
def test_asa_lifecycles_span_new_year_on_numeric_appliance(tmp_path: Path, target: str) -> None:
    from evidenceforge.evaluation.engine import EvaluationEngine
    from evidenceforge.models.scenario import Scenario

    path = _shared_scenario(tmp_path, split=True, reverse=False)
    data = yaml.safe_load(path.read_text())
    data["environment"]["network"]["sensors"][0]["hostname"] = "2024"
    data["time_window"]["start"] = "2026-12-31T23:56:45Z"
    step = data["storyline"][0]
    step["events"] = [
        {**step["events"][0], "uri": f"/{i}", "dst_ip": f"198.51.100.{30 + i}"} for i in range(15)
    ]
    root = _generate_capture_case(path, data, target=target)
    scenario = Scenario.model_validate(
        yaml.safe_load((root / "RESOLVED_SCENARIO.yaml").read_text())["scenario"]
    )
    records, _ = EvaluationEngine(root / "data", scenario)._parse_all_logs()
    asa = records["cisco_asa"]
    stamps = [r.timestamp for r in asa]
    assert {stamp.year for stamp in stamps} == {2026, 2027}
    assert stamps == sorted(stamps)
    builds = {
        r.fields["connection_id"]: r.timestamp.year
        for r in asa
        if r.fields["msg_id"] in (302013, 302015)
    }
    assert list(builds) == sorted(builds)
    crossing = [
        r
        for r in asa
        if r.fields["msg_id"] == 302014
        and r.timestamp.year == 2027
        and builds.get(r.fields["connection_id"]) == 2026
    ]
    assert crossing and all("direction" in r.fields for r in crossing)
    agreement = _capture_agreement(root)
    assert agreement["score"] == 100, agreement["findings"]
    if target == "default":
        # Month-sorted flat bundles produced before revision 703.
        from evidenceforge.evaluation.parsers.cisco_asa import CiscoAsaParser
        from evidenceforge.output_targets import OutputTarget

        path = tmp_path / "legacy/2024/cisco_asa.log"
        path.parent.mkdir(parents=True)
        lines = (root / "data/2024/cisco_asa.log").read_text().splitlines(keepends=True)
        legacy = sorted(lines, key=lambda line: "Dec 31" in line)
        assert "Jan  1" in legacy[0]
        path.write_text("".join(legacy))
        parser = CiscoAsaParser()
        parser.scenario = scenario
        parser.output_target = OutputTarget.DEFAULT
        restored = list(parser.parse_file(path))
        assert [r.timestamp for r in restored] == stamps
        assert [r.fields for r in restored] == [r.fields for r in asa]
        assert all(r.raw == legacy[r.line_number - 1].rstrip() for r in restored)


@pytest.mark.slow
@pytest.mark.parametrize("exclusion", ["disabled", "off_path", "outside_window"])
def test_excluded_standalone_capture_cannot_claim_view(tmp_path: Path, exclusion: str) -> None:
    from tests.integration.test_ground_truth_source_agreement import _audit

    path = _shared_scenario(tmp_path, split=True, reverse=False)
    data = yaml.safe_load(path.read_text())
    for sensor in data["environment"]["network"]["sensors"]:
        if sensor["type"] == "ids":
            sensor["hostname"] = sensor["name"] + "-box"
    if exclusion == "off_path":
        core = next(s for s in data["environment"]["network"]["sensors"] if s["name"] == "ids-core")
        core["link_tap"] = {"link": "intersite"}
    else:
        override = (
            {"enabled": False}
            if exclusion == "disabled"
            else {"windows": [{"start": "2030-01-01T00:00:00Z"}]}
        )
        data["environment"]["observation_overrides"] = [
            {"source_instance": "ids:ids-core", **override}
        ]
    root = _generate_capture_case(path, data)
    bundle = _capture_audit_bundle(root)
    _, _, _, rows, _ = bundle
    assert _audit(bundle, tmp_path / "clean").score == 100
    views = rows[0].source_views
    views["ids:ids-core"] = views["ids:ids-outside"].model_copy(
        update={"sensor_identity": "ids-core-box"}
    )
    assert _audit(bundle, tmp_path / exclusion).failure_counts[exclusion + "_capture_view"] == 1
