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
