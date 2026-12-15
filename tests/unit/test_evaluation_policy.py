"""Contracts for authorable settings, policy discovery, and captured-evidence comparisons."""

from __future__ import annotations

import hashlib
import json
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from evidenceforge.cli.commands import app
from evidenceforge.composition.artifacts import write_generation_manifest, write_resolved_scenario
from evidenceforge.composition.compiler import compile_scenario
from evidenceforge.composition.models import PackReference
from evidenceforge.composition.packs import PackRepository
from evidenceforge.composition.releases import build_efpack, hydrate_release, import_efpack
from evidenceforge.evaluation.dimensions import aggregate_sub_scores
from evidenceforge.evaluation.engine import (
    EvaluationEngine,
    _acceptance_verdict,
    _build_acceptance_criteria,
)
from evidenceforge.evaluation.models import (
    AcceptanceCriterion,
    PillarScore,
    QualityReport,
    SubScore,
)
from evidenceforge.evaluation.policy import (
    PolicySource,
    compose_settings,
    policy_catalog,
    resolve_policy,
)
from evidenceforge.evaluation.thresholds import load_thresholds
from evidenceforge.models.evaluation_policy import (
    PROTECTED,
    REFERENCES,
    EffectivePolicy,
    EvaluationSettings,
)
from evidenceforge.models.exceptions import SchemaValidationError
from evidenceforge.utils.files import load_yaml

FIXTURES = Path(__file__).parents[1] / "fixtures"
VOLUME = "timing.volume_adequacy"


def settings(key: str, **fields: object) -> EvaluationSettings:
    return EvaluationSettings.model_validate({"checks": {key: fields}})


def test_discovery_and_defaults_match_all_installed_checks() -> None:
    result = CliRunner().invoke(app, ["schema", "evaluation", "--json"])
    assert result.exit_code == 0, result.output
    catalog = json.loads(result.stdout)["checks"]
    assert catalog == policy_catalog()
    thresholds = load_thresholds()
    expected = {
        f"{group}.{key}": entry
        for group, pillar in thresholds.pillars.items()
        for key, entry in pillar.sub_scores.items()
    }
    assert catalog.keys() == expected.keys()
    for key, value in catalog.items():
        assert value["minimum"] == expected[key].minimum
        assert value["aspirational"] == expected[key].aspirational
        assert value["role"] == ("required" if expected[key].hard_gate else "advisory")
        assert value["protected"] == (key in PROTECTED)
    for intensity, ratio in [("low", 200), ("medium", 2000), ("high", 5000)]:
        assert (
            resolve_policy(PolicySource(), intensity).checks[VOLUME].reference["full_credit_ratio"]
            == ratio
        )


@pytest.mark.parametrize("key", sorted(PROTECTED))
@pytest.mark.parametrize(
    "change",
    [
        {"role": "off"},
        {"role": "advisory"},
        {"minimum": 99.99},
        {"aspirational": 99},
        {"reference": {"tolerance": 1}},
    ],
)
def test_both_record_contracts_are_protected(key: str, change: dict) -> None:
    with pytest.raises(ValidationError, match=key):
        settings(key, **change)


@pytest.mark.parametrize(
    "key,parameter", [(key, name) for key, params in REFERENCES.items() for name in params]
)
def test_each_reference_enforces_its_declared_native_range(key: str, parameter: str) -> None:
    spec = REFERENCES[key][parameter]
    for value in [-1, float("inf"), float("nan"), True, "5s"]:
        with pytest.raises(ValidationError):
            settings(key, reference={parameter: value})
    if spec.positive:
        with pytest.raises(ValidationError):
            settings(key, reference={parameter: 0})
    else:
        settings(key, reference={parameter: 0})
    if spec.maximum is not None:
        settings(key, reference={parameter: spec.maximum})
        with pytest.raises(ValidationError):
            settings(key, reference={parameter: spec.maximum + 0.01})
    if spec.integer:
        with pytest.raises(ValidationError):
            settings(key, reference={parameter: 2.5})


def test_partial_inheritance_conflicts_and_validation() -> None:
    sectors = [
        ("industry A", True, settings(VOLUME, minimum=74, reference={"full_credit_ratio": 20})),
        ("industry B", True, settings(VOLUME, aspirational=90)),
    ]
    layers = sectors + [
        ("organization", False, settings(VOLUME, role="off")),
        ("scenario", False, settings(VOLUME, role="required")),
    ]
    source = compose_settings(layers, {})
    effective = resolve_policy(source, "high").checks[VOLUME]
    assert (effective.minimum, effective.aspirational, effective.role) == (74, 90, "required")
    assert effective.reference == {"full_credit_ratio": 20}
    assert effective.origins == {
        "role": "scenario",
        "minimum": "industry A",
        "aspirational": "industry B",
        "reference.full_credit_ratio": "industry A",
    }
    assert resolve_policy(compose_settings(layers[:-1], {}), "low").checks[VOLUME].role == "off"
    with pytest.raises(ValueError, match="industry A.*industry C"):
        compose_settings([*layers, ("industry C", True, settings(VOLUME, minimum=75))], {})
    with pytest.raises(ValueError, match="resolved aspirational"):
        resolve_policy(PolicySource(settings=settings(VOLUME, minimum=99)), "low")
    for key, changes in [
        ("unknown.check", {}),
        (VOLUME, {"max": 5}),
        (VOLUME, {"reference": {"steps": 1}}),
        (VOLUME, {"minimum": 101}),
        ("timing.burstiness", {"reference": {"minimum_cv": 4, "maximum_cv": 3}}),
    ]:
        with pytest.raises(ValidationError):
            settings(key, **changes)


def test_pack_release_policy_survives_import_and_composition(tmp_path: Path) -> None:
    repository = PackRepository(tmp_path)
    root = repository.create_skeleton(
        "industry", "quiet", "1.0.0", publisher="demo", publisher_display_name="Demo"
    )
    manifest = load_yaml(root / "pack.yaml")
    manifest["evaluation"] = settings(
        VOLUME, role="off", reference={"full_credit_ratio": 10}
    ).model_dump()
    (root / "pack.yaml").write_text(yaml.safe_dump(manifest))
    identity = {"source": "project", "publisher": "demo", "name": "quiet", "version": "1.0.0"}
    release = tmp_path / "quiet.efpack"
    pack = repository.resolve(PackReference(**identity), expected_type="industry")
    build_efpack(repository, pack, release)
    project = tmp_path / "imported"
    import_efpack(release, scope="project", project_root=project, accepted_publishers={"demo"})
    hydrate_release("demo:industry:quiet@1.0.0", project, scope="project")
    authored = load_yaml(FIXTURES / "scenarios/minimal.yaml")
    authored.pop("version")
    authored.update(
        scenario_version="2.0",
        composition={"industries": [identity]},
        evaluation=settings(VOLUME, role="required").model_dump(),
    )
    scenario = project / "scenario.yaml"
    scenario.write_text(yaml.safe_dump(authored))
    compiled = compile_scenario(scenario, project_root=project)
    frozen = write_resolved_scenario(compiled, tmp_path / "bundle")
    expected = resolve_policy(PolicySource.from_compiled(compiled), "low")
    assert resolve_policy(PolicySource.from_compiled(compile_scenario(frozen)), "low") == expected
    check = expected.checks[VOLUME]
    assert check.role == "required" and check.reference == {"full_credit_ratio": 10}
    assert "demo:industry:quiet" in check.origins["reference.full_credit_ratio"]
    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "resolve",
            str(scenario),
            "--project-root",
            str(project),
            "--explain-composition",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    assert (
        json.loads(res.stdout)["composition"]["evaluation"]["checks"][VOLUME] == check.model_dump()
    )
    authored["evaluation"] = settings("timing.burstiness", reference={"minimum_cv": 4}).model_dump()
    scenario.write_text(yaml.safe_dump(authored))
    with pytest.raises(SchemaValidationError, match="maximum_cv"):
        compile_scenario(scenario, project_root=project)
    res = runner.invoke(app, ["validate", str(scenario), "--project-root", str(project), "--json"])
    assert res.exit_code != 0 and "maximum_cv" in res.stdout


def test_required_advisory_off_missing_and_inapplicable() -> None:
    thresholds = load_thresholds()
    sub = SubScore(name="Volume", key="volume_adequacy", weight=0.2, score=69.9)
    pillar = PillarScore(number=4, name="Timing", weight=0.2, sub_scores=[sub])
    for role in ("required", "advisory", "off"):
        policy = resolve_policy(
            PolicySource(settings=settings(VOLUME, role=role, minimum=70)), "low"
        )

        def decisions(
            value: SubScore, active: EffectivePolicy = policy
        ) -> list[AcceptanceCriterion]:
            return [
                c
                for c in _build_acceptance_criteria(
                    thresholds, [pillar.model_copy(update={"sub_scores": [value]})], active
                )
                if c.name == VOLUME
            ]

        measured = decisions(sub)
        if role == "off":
            assert measured[0].decision == "off" and measured[0].applicable is False
            continue
        assert measured[0].passed is False
        assert _acceptance_verdict(measured) is (False if role == "required" else None)
        assert decisions(sub.model_copy(update={"score": 70}))[0].passed is True
        skipped = sub.model_copy(update={"score": None, "skipped": True})
        assert decisions(skipped)[0].applicable is False
        missing = decisions(skipped.model_copy(update={"missing_evidence": True}))[0]
        assert missing.applicable and missing.passed is False


@pytest.mark.parametrize("budget", [1, 256 * 1024 * 1024])
def test_rescore_only_changes_policy_on_identical_evidence(
    tmp_path: Path, budget: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    source = FIXTURES / "scenarios/retail-store-ftp-attack.yaml"
    bundle = tmp_path / "original"
    shutil.copytree(FIXTURES / "eval/good", bundle / "data")
    captured = compile_scenario(source)
    write_resolved_scenario(captured, bundle)
    write_generation_manifest(captured, bundle, output_target="default", formats=["zeek_conn"])

    def hashes() -> dict:
        return {
            p.relative_to(bundle): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in bundle.rglob("*")
            if p.is_file()
        }

    before = hashes()
    original = tmp_path / "original.json"
    runner = CliRunner()

    def run(policy: Path | None, output: Path) -> dict:
        args = ["eval", str(bundle), "--format", "json", "--report-file", str(output)]
        if policy:
            args += ["--policy-from", str(policy)]
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output
        assert result.stdout_bytes == output.read_bytes()
        return json.loads(result.stdout)

    first = run(None, original)
    original_bytes = original.read_bytes()
    different = load_yaml(FIXTURES / "scenarios/minimal.yaml")
    different["name"] = "different-evidence-population"
    different["evaluation"] = settings(
        "causality.causal_ordering", role="advisory", minimum=50
    ).model_dump()
    alternative = tmp_path / "candidate.yaml"
    alternative.write_text(yaml.safe_dump(different))
    second = run(alternative, tmp_path / "comparison.json")

    if budget == 1:
        output = runner.invoke(
            app, ["eval", str(bundle), "--policy-from", str(alternative), "--format", "text"]
        )
        assert output.exit_code == 0, output.output
        (comparison,) = tmp_path.glob("original-comparison-*.json")
        saved = json.loads(comparison.read_bytes())
        assert saved["evaluation_policy"] == second["evaluation_policy"]
        verdict = "PASS" if saved["acceptance_passed"] else "FAIL"
        assert f"Acceptance: {verdict}" in output.stdout
        assert output.stdout.index("Acceptance:") < output.stdout.index("Overall Quality Score")
        assert "Below target" in output.stdout
        assert "background records per campaign record" in " ".join(output.stdout.split())

    def measurements(report: dict) -> dict:
        return {s["key"]: s.get("measurement") for p in report["pillars"] for s in p["sub_scores"]}

    assert measurements(first) == measurements(second)
    assert (
        second["scenario_name"] == captured.scenario.name
        and second["total_records"] == first["total_records"]
    )
    assert second["evaluation_policy"]["mode"] == "comparison"
    assert second["evaluation_policy"]["fingerprint"] != first["evaluation_policy"]["fingerprint"]
    inventory = json.loads((bundle / "GENERATION_MANIFEST.json").read_bytes())["files"]
    inventory_bytes = json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()
    expected_digest = hashlib.sha256(inventory_bytes).hexdigest()
    assert first["evaluation_policy"]["evidence_digest"] == expected_digest
    assert second["evaluation_policy"]["evidence_digest"] == expected_digest
    assert (
        first["evaluation_policy"]["source_digest"] != second["evaluation_policy"]["source_digest"]
    )
    policy = PolicySource.from_compiled(compile_scenario(alternative))

    def score(source: PolicySource) -> QualityReport:
        return EvaluationEngine(
            bundle / "data",
            captured.scenario,
            policy_source=source,
            memory_budget_bytes=budget,
            scratch_dir=tmp_path,
        ).run()

    with ThreadPoolExecutor(2) as pool:
        reports = list(pool.map(score, [PolicySource(), policy]))
    for expected, report in zip((first, second), reports, strict=True):
        assert report.evaluation_policy.fingerprint == expected["evaluation_policy"]["fingerprint"]
        assert measurements(report.model_dump()) == measurements(expected)
    reuse = runner.invoke(
        app,
        [
            "eval",
            str(bundle),
            "--format",
            "json",
            "--policy-from",
            str(alternative),
            "--report-file",
            str(original),
        ],
    )
    assert reuse.exit_code != 0 and original.read_bytes() == original_bytes
    assert hashes() == before
    off = score(PolicySource(settings=settings("causality.causal_ordering", role="off")))
    pillar = next(p for p in off.pillars if p.name == "Causality")
    disabled = next(s for s in pillar.sub_scores if s.key == "causal_ordering")
    assert (
        disabled.disabled and disabled.skipped and disabled.weight == 0 and disabled.score is None
    )
    assert pillar.score == aggregate_sub_scores([s for s in pillar.sub_scores if not s.disabled])


def test_queued_comparison_uses_frozen_policy_even_after_author_edit(tmp_path: Path) -> None:
    from evidenceforge.desktop.controller import _finish_evaluation
    from evidenceforge.desktop.state import EvaluationJob, GenerationJob
    from evidenceforge.studio.jobs import (
        StudioJobStore,
        queue_studio_evaluation,
        retain_latest_evaluations,
    )
    from evidenceforge.studio.settings import StudioSettings
    from evidenceforge.studio.store import StudioStore

    source = tmp_path / "candidate.yaml"
    authored = load_yaml(FIXTURES / "scenarios/minimal.yaml")
    authored["evaluation"] = settings(VOLUME, minimum=75).model_dump()
    source.write_text(yaml.safe_dump(authored))
    bundle = tmp_path / "bundle"
    captured = compile_scenario(FIXTURES / "scenarios/retail-store-ftp-attack.yaml")
    shutil.copytree(FIXTURES / "eval/good", bundle / "data")
    write_resolved_scenario(captured, bundle)
    write_generation_manifest(captured, bundle, output_target="default", formats=["zeek_conn"])
    store = StudioStore(tmp_path / "studio.db")
    try:
        jobs = StudioJobStore(store, tmp_path / "state")
        generation = GenerationJob(
            id="original",
            scenario=source,
            output_root=bundle,
            workspace=tmp_path,
            progress_file=tmp_path / "p",
            log_file=tmp_path / "log",
            command=[],
            started_at=1,
            status="completed",
        )
        conf = StudioSettings(workspace=tmp_path)
        original = queue_studio_evaluation(jobs, generation, conf)
        original.result_file.parent.mkdir(parents=True, exist_ok=True)

        def finish(job: EvaluationJob) -> None:
            args = job.command[job.command.index("eval") :]
            # Studio captures the raw CLI pipe, even on a Windows legacy code page.
            result = CliRunner(charset="cp1252").invoke(app, args)
            assert result.exit_code == 0, result.output
            job.result_file.write_bytes(result.stdout_bytes)
            _finish_evaluation(job, jobs)
            assert job.status == "completed", job.status_message
            jobs.save_evaluation(job)

        finish(original)
        cached = jobs.directory / "evaluations/original.json"
        original_bytes = cached.read_bytes()
        compare = queue_studio_evaluation(jobs, generation, conf, policy_from=source)
        assert compare.is_comparison and not original.is_comparison
        source.unlink()
        finish(compare)
        assert (
            json.loads(compare.result_file.read_bytes())["evaluation_policy"]["checks"][VOLUME][
                "minimum"
            ]
            == 75
        )
        assert retain_latest_evaluations(jobs) == []
        assert {job.id for job in jobs.load_evaluations()} == {original.id, compare.id}
        assert cached.read_bytes() == original_bytes
        assert (cached.parent / f"original-{compare.id}.json").read_bytes() != original_bytes
    finally:
        store.close()


def test_native_rate_limits_on_both_sides_of_window_and_gbps_boundary() -> None:
    from datetime import UTC, datetime, timedelta

    from evidenceforge.evaluation.parsers import ParsedRecord
    from evidenceforge.evaluation.pillars.timing import TimingScorer

    start = datetime(2025, 1, 1, tzinfo=UTC)
    records = {
        "windows_event_security": [
            ParsedRecord(
                source_format="windows_event_security",
                raw="",
                fields={"TargetUserName": "person"},
                timestamp=start + timedelta(seconds=n),
            )
            for n in (0, 1, 2)
        ],
        "zeek_conn": [
            ParsedRecord(
                source_format="zeek_conn", raw="", fields={"duration": 1, "orig_bytes": 250_000_000}
            )
        ],
    }
    scorer = TimingScorer()

    def evaluate(window: float, actions: int, speed: float) -> SubScore:
        scorer.policy = resolve_policy(
            PolicySource(
                settings=settings(
                    "timing.rate_plausibility",
                    reference={"window_seconds": window, "max_actions": actions, "max_gbps": speed},
                )
            ),
            "low",
        )
        return scorer._score_rate_plausibility(records)

    at = evaluate(2, 3, 2)
    assert at.score == 100 and at.measurement == {"actions": 3, "transfers": 1, "peak_gbps": 2.0}
    assert evaluate(2, 2, 1.99).score == 0
    split = evaluate(1.99, 2, 2)
    assert split.score == 100 and split.measurement == at.measurement


def test_similarity_and_distribution_fit_use_declared_endpoints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from evidenceforge.evaluation.parsers import ParsedRecord
    from evidenceforge.evaluation.pillars import plausibility

    records = {
        "windows_event_security": [
            ParsedRecord(
                source_format="windows_event_security",
                raw="",
                fields={"EventID": 4688, "SubjectUserName": who, "NewProcessName": "explorer.exe"},
            )
            for who in ("one", "two")
            for _ in range(5)
        ]
    }
    scorer = plausibility.PlausibilityScorer()
    scorer.policy = resolve_policy(
        PolicySource(
            settings=settings(
                "plausibility.user_diversity",
                reference={"full_credit_similarity": 0.2, "zero_credit_similarity": 0.8},
            )
        ),
        "low",
    )
    for similarity, expected in [(0.2, 100), (0.5, 50), (0.8, 0)]:
        monkeypatch.setattr(
            plausibility, "_cosine_similarity", lambda *args, value=similarity: value
        )
        result = scorer._score_user_diversity(records)
        assert result.score == pytest.approx(expected)
    rows = [
        ParsedRecord(source_format="zeek_conn", raw="", fields={"proto": "tcp"}) for _ in range(10)
    ]
    scorer.policy = resolve_policy(
        PolicySource(
            settings=settings(
                "plausibility.distribution_fit", reference={"divergence_tolerance": 0.1}
            )
        ),
        "low",
    )
    for divergence, expected in [(0, 100), (0.1, 50), (0.2, 0)]:
        monkeypatch.setattr(
            plausibility, "_jensen_shannon_divergence", lambda *args, value=divergence: value
        )
        result = scorer._score_distribution_fit({"zeek_conn": rows})
        assert result.score == pytest.approx(expected)
        assert all(
            value == 0.1 for value in result.applied_reference["divergence_tolerances"].values()
        )


def test_authored_anomaly_band_explains_origin_and_keeps_raw_observations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from evidenceforge.evaluation.pillars import plausibility

    scenario = compile_scenario(FIXTURES / "scenarios/minimal.yaml").scenario
    scorer = plausibility.PlausibilityScorer()
    scorer.policy = resolve_policy(
        PolicySource(
            settings=settings(
                "plausibility.anomaly_rate", reference={"minimum_percent": 2, "maximum_percent": 4}
            )
        ),
        "low",
    )
    for anomalous, expected in [(1, 50), (2, 100), (4, 100), (6, 50), (8, 0)]:
        monkeypatch.setattr(
            plausibility, "detect_anomalies", lambda *a, count=anomalous, **kw: (count, 100)
        )
        result = scorer._score_anomaly_rate({}, scenario)
        assert result.score == pytest.approx(expected)
        assert result.measurement["anomalies"] == anomalous
        assert result.applied_reference["reference_percent"] == [2, 4]
        assert "authored" in result.applied_reference["reference_description"]


def test_user_service_and_cron_cadence_boundaries(monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime, timedelta

    from evidenceforge.evaluation.parsers import ParsedRecord
    from evidenceforge.evaluation.pillars import timing

    scorer = timing.TimingScorer()
    scorer.policy = resolve_policy(
        PolicySource(
            settings=EvaluationSettings.model_validate(
                {
                    "checks": {
                        "timing.burstiness": {"reference": {"minimum_cv": 2, "maximum_cv": 4}},
                        "timing.system_regularity": {
                            "reference": {
                                "minimum_cv": 0.3,
                                "maximum_cv": 1.2,
                                "cron_maximum_cv": 0.1,
                            }
                        },
                    }
                }
            )
        ),
        "low",
    )
    start = datetime(2025, 1, 1, tzinfo=UTC)
    times = [start + timedelta(seconds=60 * n) for n in range(32)]
    rows = [
        ParsedRecord(
            source_format="syslog",
            raw="",
            timestamp=t,
            fields={
                "username": "root",
                "hostname": "server",
                "app_name": "cron",
                "message": "(root) CMD (/usr/bin/true)",
            },
        )
        for t in times
    ]
    for cv, expected in [(1, 0), (1.5, 50), (2, 100), (4, 100), (8, 0)]:
        monkeypatch.setattr(timing.statistics, "stdev", lambda gaps, sample_cv=cv: sample_cv * 60)
        assert scorer._score_burstiness({"person": times}).score == pytest.approx(expected)
    for cv, expected in [(0.1, 100), (0.2, 75), (0.3, 100), (1.2, 100), (2.4, 0)]:
        monkeypatch.setattr(timing.statistics, "stdev", lambda gaps, sample_cv=cv: sample_cv * 60)
        assert scorer._score_system_regularity({"syslog": rows}).score == pytest.approx(expected)


def test_peer_industry_conflict_names_both_and_survives_scenario_override(tmp_path: Path) -> None:
    repository = PackRepository(tmp_path)
    industries = []
    for name, ratio in (("finance", 20), ("research", 25)):
        root = repository.create_skeleton(
            "industry", name, "1.0.0", publisher="org", publisher_display_name="Org"
        )
        path = root / "pack.yaml"
        manifest = load_yaml(path)
        manifest["evaluation"] = settings(
            VOLUME, reference={"full_credit_ratio": ratio}
        ).model_dump()
        path.write_text(yaml.safe_dump(manifest))
        industries.append(
            {"source": "project", "publisher": "org", "name": name, "version": "1.0.0"}
        )
    authored = load_yaml(FIXTURES / "scenarios/minimal.yaml")
    authored.pop("version")
    authored.update(
        scenario_version="2.0",
        composition={"industries": industries},
        evaluation=settings(VOLUME, reference={"full_credit_ratio": 10}).model_dump(),
    )
    src = tmp_path / "scenario.yaml"
    src.write_text(yaml.safe_dump(authored))
    result = CliRunner().invoke(
        app, ["validate", str(src), "--json", "--project-root", str(tmp_path)]
    )
    assert result.exit_code != 0
    issue = json.loads(result.stdout)["issues"][0]["message"]
    assert all(
        piece in issue
        for piece in (
            "timing.volume_adequacy.reference.full_credit_ratio",
            "industry:finance@",
            "industry:research@",
        )
    )
