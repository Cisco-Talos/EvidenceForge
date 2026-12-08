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
