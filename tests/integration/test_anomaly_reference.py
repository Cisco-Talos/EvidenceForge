"""Reproduce the independent controls used to score organic background anomalies."""

from pathlib import Path

import pytest

from evidenceforge.evaluation.anomaly import detect_anomalies
from evidenceforge.evaluation.anomaly_calibration import _reference_counts, anomaly_reference_band
from evidenceforge.evaluation.engine import EvaluationEngine
from evidenceforge.generation.engine import GenerationEngine
from evidenceforge.models.scenario import Scenario
from evidenceforge.utils.files import load_yaml

_SEEDS = (11, 29, 47, 71)


@pytest.mark.parametrize("noise", ["low", "medium", "high", "ludicrous"])
def test_held_out_source_populations_and_mixtures(noise: str) -> None:
    reference = _reference_counts()[noise]
    for sources in (
        ("proxy_access",),
        ("windows_event_security",),
        ("proxy_access", "windows_event_security"),
    ):
        samples = {source: reference[source][-1][1] for source in sources}
        band, _ = anomaly_reference_band(noise, samples)
        rate = sum(reference[source][-1][0] for source in sources) / sum(samples.values())
        assert band and band[0] <= rate <= band[1]

    band, reason = anomaly_reference_band(
        noise, {key: runs[-1][1] for key, runs in reference.items()}
    )
    assert band is None and "web_access" in reason


@pytest.mark.soak
@pytest.mark.parametrize("noise", ["low", "medium", "high", "ludicrous"])
@pytest.mark.parametrize("seed", _SEEDS)
def test_baseline_reference_measurements(tmp_path: Path, noise: str, seed: int) -> None:
    fixture = Path(__file__).parents[1] / "fixtures" / "eval" / "anomaly-reference-office.yaml"
    authored = load_yaml(fixture)
    authored["generation_seed"] = seed
    authored["baseline_activity"]["suspicious_noise"] = noise
    authored["output"]["destination"] = str(tmp_path)
    scenario = Scenario.model_validate(authored)
    GenerationEngine(scenario, tmp_path).generate()

    records, _ = EvaluationEngine(tmp_path, scenario)._parse_all_logs()
    expected = _reference_counts()[noise]
    assert records.keys() == expected.keys()
    for source, observations in records.items():
        assert detect_anomalies({source: observations}, scenario) == tuple(
            expected[source][_SEEDS.index(seed)]
        )
