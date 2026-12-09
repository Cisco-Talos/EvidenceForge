"""Preflight and native web access coverage for static NAT."""

from pathlib import Path

import pytest

from evidenceforge.evaluation.engine import EvaluationEngine
from evidenceforge.evaluation.ground_truth_agreement import evaluate_ground_truth
from evidenceforge.events.ground_truth import GroundTruthDocument
from evidenceforge.generation.engine import GenerationEngine
from evidenceforge.models import Scenario
from evidenceforge.utils import load_yaml
from evidenceforge.validation import ScenarioValidator
from evidenceforge.validation.evidence_reachability import analyze_evidence_reachability


def test_public_http_result_reaches_the_mapped_server(scenarios_dir: Path, tmp_path: Path) -> None:
    scenario = Scenario.model_validate(load_yaml(scenarios_dir / "static-nat-web-access.yaml"))
    issues = ScenarioValidator(scenario).validate()
    assert not any(
        issue.severity == "error" or "'http result'" in issue.message for issue in issues
    )
    assert not any("'transport'" in issue.message for issue in issues)

    GenerationEngine(scenario, tmp_path).generate()
    (access_log,) = tmp_path.rglob("web_access.log")
    assert access_log.parent.name.split(".")[0] == "web01"
    matches = [
        line
        for line in access_log.read_text().splitlines()
        if line.startswith("192.0.2.50 ") and '"GET /service-status HTTP/1.1" 200 ' in line
    ]
    assert len(matches) == 1

    document = GroundTruthDocument.model_validate_json(
        (tmp_path / "GROUND_TRUTH.json").read_bytes()
    )
    records, _ = EvaluationEngine(tmp_path, scenario)._parse_all_logs()
    agreement, _ = evaluate_ground_truth(tmp_path, document, scenario, records)
    assert agreement.score == 100, agreement.findings

    damaged = {**records, "web_access": [r for r in records["web_access"] if r.raw != matches[0]]}
    agreement, _ = evaluate_ground_truth(tmp_path, document, scenario, damaged)
    assert "missing_evidence" in {finding["rule"] for finding in agreement.findings}


@pytest.mark.parametrize(
    ("destination", "target_enabled", "http_visible"),
    [
        ("10.0.0.10", True, True),
        ("198.51.100.99", True, False),
        ("198.51.100.10", False, False),
    ],
)
def test_web_visibility_requires_the_destination_source(
    scenarios_dir: Path, destination: str, target_enabled: bool, http_visible: bool
) -> None:
    data = load_yaml(scenarios_dir / "static-nat-web-access.yaml")
    data["storyline"][0]["events"][0]["dst_ip"] = destination
    env = data["environment"]
    env["systems"].append(
        {
            "hostname": "other",
            "ip": "10.0.0.20",
            "type": "server",
            "os": "Ubuntu",
            "roles": ["web_server"],
        }
    )
    if not target_enabled:
        env["observation_overrides"] = [{"source_instance": "web:web01", "enabled": False}]
    findings = analyze_evidence_reachability(Scenario.model_validate(data))
    missing = {finding.behavior_id for finding in findings if finding.severity == "warning"}
    assert ("typed_fact_http_result" not in missing) == http_visible
    assert "typed_fact_transport" not in missing


def test_web_requests_competing_for_same_second(scenarios_dir: Path, tmp_path: Path) -> None:
    data = load_yaml(scenarios_dir / "static-nat-web-access.yaml")
    step = data["storyline"][0]
    request = step["events"][0]
    step["event_spacing"] = {"mode": "explicit_offsets", "offsets": ["0s", "0s"]}
    step["events"] = [dict(request, response_body_len=size) for size in (64, 166)]
    scenario = Scenario.model_validate(data)
    GenerationEngine(scenario, tmp_path).generate()
    document = GroundTruthDocument.model_validate_json(
        (tmp_path / "GROUND_TRUTH.json").read_bytes()
    )
    records, _ = EvaluationEngine(tmp_path, scenario)._parse_all_logs()
    requests = [r for r in records["web_access"] if r.fields.get("client_ip") == "192.0.2.50"]
    assert len(requests) == 2 and requests[0].timestamp == requests[1].timestamp
    assert {r.fields["bytes_sent"] for r in requests} == {64, 166}

    first, second = requests
    for rows, expected in [
        ([second, first], set()),
        ([first], {"missing_evidence", "missing_or_duplicate_evidence"}),
        (
            [first, second, first.model_copy(update={"line_number": 9999})],
            {"missing_or_duplicate_evidence"},
        ),
        (
            [first, second.model_copy(update={"fields": {**second.fields, "status_code": 403}})],
            {"factual_disagreement"},
        ),
        (
            [first, second.model_copy(update={"fields": {**second.fields, "bytes_sent": 165}})],
            {"factual_disagreement"},
        ),
    ]:
        agreement, _ = evaluate_ground_truth(tmp_path, document, scenario, {"web_access": rows})
        assert {item["rule"] for item in agreement.findings} == expected


def test_web_pivots_require_a_promised_native_field_on_both_steps(
    scenarios_dir: Path, tmp_path: Path
) -> None:
    from evidenceforge.evaluation.context import EvaluationContext
    from evidenceforge.evaluation.pillars.causality import CausalityScorer

    data = load_yaml(scenarios_dir / "static-nat-web-access.yaml")
    first = data["storyline"][0]
    request = first["events"][0]
    # All three steps use the same actor, server and public destination. Only
    # the first two share an authored value visible in an nginx access record.
    for step_id, time, ip, path in [
        ("same-path", "+3m", "192.0.2.51", request["uri"]),
        ("isolated", "+4m", "192.0.2.52", "/Service-Status"),
    ]:
        data["storyline"].append(
            dict(first, id=step_id, time=time, events=[dict(request, source_ip=ip, uri=path)])
        )
    scenario = Scenario.model_validate(data)
    GenerationEngine(scenario, tmp_path).generate()
    document = GroundTruthDocument.model_validate_json(
        (tmp_path / "GROUND_TRUTH.json").read_bytes()
    )
    records, _ = EvaluationEngine(tmp_path, scenario)._parse_all_logs()
    legacy = CausalityScorer().score(records, scenario)
    legacy_pivot = next(score for score in legacy.sub_scores if score.key == "pivot_linkability")
    assert legacy_pivot.score == 100 and "1/1" in legacy_pivot.details

    for damage in ("none", "missing_record", "missing_field"):
        rows = []
        for row in records["web_access"]:
            if row.fields.get("client_ip") == "192.0.2.51":
                if damage == "missing_record":
                    continue
                if damage == "missing_field":
                    fields = dict(row.fields)
                    fields["user_agent"] = fields.pop("path")
                    row = row.model_copy(update={"fields": fields})
            rows.append(row)
        result = CausalityScorer().score(
            {"web_access": rows},
            scenario,
            EvaluationContext(ground_truth=document, ground_truth_root=tmp_path),
        )
        pivot = next(score for score in result.sub_scores if score.key == "pivot_linkability")
        assert "1 isolated event" in pivot.details
        if damage == "none":
            assert pivot.score == 100 and "1/1" in pivot.details
        else:
            assert pivot.score == 0 and "0/1" in pivot.details
            assert "web_access.path" in pivot.sample_failures[0]
