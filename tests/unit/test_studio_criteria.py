"""Studio edits are sparse. Previews consume the saved report alone."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from evidenceforge import __version__
from evidenceforge.artifacts.criteria import CriteriaEdit, inspect_criteria
from evidenceforge.artifacts.lifecycle import ArtifactError, create_new_draft, publish
from evidenceforge.artifacts.properties import MetadataEdit, edit_metadata
from evidenceforge.composition.artifacts import content_identities
from evidenceforge.composition.packs import PackRepository
from evidenceforge.desktop.state import EvaluationJob
from evidenceforge.evaluation.models import AcceptanceCriterion, QualityReport
from evidenceforge.evaluation.policy import PolicySource, resolve_policy
from evidenceforge.evaluation.preview import preview_check
from evidenceforge.models.evaluation_policy import EvaluationSettings
from evidenceforge.studio.service import create_app
from evidenceforge.utils import load_scenario_source_graph
from tests.unit.test_studio_content_identity import HEADERS, _captured_run, _draft
from tests.unit.test_studio_service import _paths

VOLUME = "timing.volume_adequacy"


def proposal(key: str = VOLUME, role: str = "advisory", **reference: float) -> EvaluationSettings:
    return EvaluationSettings.model_validate(
        {"checks": {key: {"role": role, "minimum": 70, "aspirational": 90, "reference": reference}}}
    )


def saved(key: str = VOLUME, score: float | None = 0, **measurement: Any) -> QualityReport:
    name = key.split(".")[1]
    return QualityReport.model_validate(
        {
            "scenario_name": "Example",
            "evaluated_at": "2026-12-12T10:00:00Z",
            "evaluation_policy": {
                **resolve_policy(PolicySource(), "low").model_dump(),
                "evaluator_version": __version__,
                "mode": "captured",
            },
            "pillars": [
                {
                    "number": 4,
                    "name": "Timing",
                    "weight": 0.2,
                    "sub_scores": [
                        {
                            "key": name,
                            "name": name,
                            "weight": 0.2,
                            "score": score,
                            "measurement": measurement,
                        }
                    ],
                }
            ],
        }
    )


@pytest.mark.parametrize("kind", ["scenario", "industry", "organization"])
def test_edit_criteria_sparse_roundtrip_and_reject_stale_review(tmp_path: Path, kind: str) -> None:
    project = tmp_path / "workspace"
    draft = _draft(project)
    if kind != "scenario":
        draft = create_new_draft(kind, "example", description="Example", project_root=project)
    review = inspect_criteria(draft, project_root=project)
    assert len(review.inherited.checks) == 24
    assert len(review.protected) == 2
    edit = CriteriaEdit(
        local=EvaluationSettings.model_validate({"checks": {VOLUME: {"role": "off"}}}),
        review_digest=review.review_digest,
    )
    edit_metadata(
        draft, MetadataEdit(), expected_digest=review.digest, project_root=project, criteria=edit
    )
    assert yaml.safe_load(draft.read_bytes())["evaluation"] == {"checks": {VOLUME: {"role": "off"}}}
    changed = inspect_criteria(draft, project_root=project)
    assert changed.inherited.checks[VOLUME].role == "advisory"
    assert changed.local.checks[VOLUME].role == "off"
    with pytest.raises(ArtifactError, match="inherited criteria changed"):
        edit_metadata(
            draft,
            MetadataEdit(),
            expected_digest=changed.digest,
            project_root=project,
            criteria=edit,
        )
    edit_metadata(
        draft,
        MetadataEdit(),
        expected_digest=changed.digest,
        project_root=project,
        criteria=CriteriaEdit(local=EvaluationSettings(), review_digest=changed.review_digest),
    )
    assert "evaluation" not in yaml.safe_load(draft.read_bytes())


@pytest.mark.parametrize("replacement", [VOLUME, "timing.burstiness"])
def test_replace_first_override_in_one_save(tmp_path: Path, replacement: str) -> None:
    draft = _draft(tmp_path)
    with draft.open("a") as stream:
        stream.write("\nevaluation:\n  checks:\n    timing.volume_adequacy:\n      minimum: 85\n")
    before = yaml.safe_load(draft.read_bytes())
    review = inspect_criteria(draft, project_root=tmp_path)
    local = EvaluationSettings.model_validate({"checks": {replacement: {"role": "off"}}})
    edit_metadata(
        draft,
        MetadataEdit(),
        project_root=tmp_path,
        expected_digest=review.digest,
        criteria=CriteriaEdit(local=local, review_digest=review.review_digest),
    )
    assert yaml.safe_load(draft.read_bytes()) == {**before, "evaluation": local.model_dump()}


def test_review_split_owners_and_reject_invalid_merged_settings(tmp_path: Path) -> None:
    draft = _draft(tmp_path)
    included = draft.parent / "rule.yaml"
    included.write_text(
        "# rule\nevaluation:\n  checks:\n    timing.volume_adequacy:\n      role: advisory  # Keep this note\n"
    )
    with draft.open("a") as f:
        f.write(
            "\nincludes: [rule.yaml]\nevaluation:\n  checks:\n    timing.volume_adequacy:\n      minimum: 70\n"
        )
    review = inspect_criteria(draft, project_root=tmp_path)
    invalid = EvaluationSettings.model_validate({"checks": {VOLUME: {"minimum": 99}}})
    with pytest.raises(ValueError, match="aspirational"):
        edit_metadata(
            draft,
            MetadataEdit(),
            expected_digest=review.digest,
            project_root=tmp_path,
            criteria=CriteriaEdit(local=invalid, review_digest=review.review_digest),
        )
    edit_metadata(
        draft,
        MetadataEdit(),
        expected_digest=review.digest,
        project_root=tmp_path,
        criteria=CriteriaEdit(
            local=proposal(role="required", full_credit_ratio=10),
            review_digest=review.review_digest,
        ),
    )
    graph = load_scenario_source_graph(draft)
    assert graph.data["evaluation"] == proposal(role="required", full_credit_ratio=10).model_dump()
    assert graph.origins[("evaluation", "checks", VOLUME, "role")] == included
    assert graph.origins[("evaluation", "checks", VOLUME, "minimum")] == draft
    assert included.read_text().startswith("# rule")
    assert "role: required  # Keep this note" in included.read_text()
    current = inspect_criteria(draft, project_root=tmp_path)
    edit_metadata(
        draft,
        MetadataEdit(),
        expected_digest=current.digest,
        project_root=tmp_path,
        criteria=CriteriaEdit(local=EvaluationSettings(), review_digest=current.review_digest),
    )
    assert "evaluation" not in load_scenario_source_graph(draft).data
    assert yaml.safe_load(included.read_text()) == {}
    assert "# Keep this note" in included.read_text()


def test_release_and_legacy_criteria_are_read_only(tmp_path: Path) -> None:
    draft = _draft(tmp_path)
    with draft.open("a") as stream:
        stream.write("\nevaluation:\n  checks:\n    timing.volume_adequacy: {role: required}\n")
    release = publish(draft, project_root=tmp_path, accept_warnings=True)
    for source in (release, tmp_path / "scenario.yaml"):
        review = inspect_criteria(source, project_root=tmp_path)
        original = source.read_bytes()
        with pytest.raises(ArtifactError):
            edit_metadata(
                source,
                MetadataEdit(),
                expected_digest=review.digest,
                project_root=tmp_path,
                criteria=CriteriaEdit(
                    local=EvaluationSettings(), review_digest=review.review_digest
                ),
            )
        assert source.read_bytes() == original
    assert inspect_criteria(release, project_root=tmp_path).local.checks[VOLUME].role == "required"


def test_review_tracks_changes_to_inherited_pack_even_when_draft_is_unchanged(
    tmp_path: Path,
) -> None:
    draft = _draft(tmp_path)
    root = PackRepository(tmp_path).create_skeleton(
        "industry", "quiet", "1.0.0", publisher="demo", publisher_display_name="Demo"
    )
    path = root / "pack.yaml"
    manifest = yaml.safe_load(path.read_text())
    manifest["evaluation"] = {"checks": {VOLUME: {"role": "off", "minimum": 55}}}
    path.write_text(yaml.safe_dump(manifest))
    data = yaml.safe_load(draft.read_bytes())
    data["composition"] = {
        "industries": [
            {"source": "project", "publisher": "demo", "name": "quiet", "version": "1.0.0"}
        ]
    }
    data["evaluation"] = {"checks": {VOLUME: {"role": "required"}}}
    draft.write_text(yaml.safe_dump(data))
    review = inspect_criteria(draft, project_root=tmp_path)
    assert review.local.checks[VOLUME].role == "required"
    assert review.inherited.checks[VOLUME].role == "off"
    assert "demo:industry:quiet" in review.inherited.checks[VOLUME].origins["minimum"]
    manifest["evaluation"]["checks"][VOLUME]["minimum"] = 65
    path.write_text(yaml.safe_dump(manifest))
    with pytest.raises(ArtifactError, match="inherited criteria changed"):
        edit_metadata(
            draft,
            MetadataEdit(description="do not write"),
            expected_digest=review.digest,
            project_root=tmp_path,
            criteria=CriteriaEdit(local=EvaluationSettings(), review_digest=review.review_digest),
        )
    assert yaml.safe_load(draft.read_text()) == data


def test_preview_preserves_input_and_reproduces_lab_measurements() -> None:
    report = saved(background_records=5285, campaign_records=560)
    before = report.model_dump_json()
    result = preview_check(report, proposal(full_credit_ratio=10))
    assert (result.score, result.decision, result.aspirational_met) == (88.75, "passed", False)
    assert (
        preview_check(report, proposal(role="required", full_credit_ratio=200)).decision == "failed"
    )
    assert report.model_dump_json() == before
    current = saved(score=67.10097719869708, background_records=5130, campaign_records=614)
    assert current.evaluation_policy
    current.evaluation_policy.checks[VOLUME].reference["full_credit_ratio"] = 10
    assert preview_check(current, proposal(full_credit_ratio=10)).decision == "below_target"
    assert preview_check(current, proposal(role="off")).decision == "off"
    assert preview_check(current, proposal(full_credit_ratio=200)).score == 0
    current.evaluation_policy.evaluator_version = "earlier"
    assert preview_check(current, proposal(full_credit_ratio=200)).decision == "unavailable"
    current.evaluation_policy = None
    assert preview_check(current, proposal(full_credit_ratio=10)).score is None


def test_unavailable_ambiguous_or_unreproducible_measurements() -> None:
    for report in [
        saved(),
        saved(campaign_records=0, background_records=14),
        saved(score=60, campaign_records=560, background_records=5285),
    ]:
        assert preview_check(report, proposal(full_credit_ratio=10)).decision == "unavailable"
    burst = "timing.burstiness"
    report = saved(burst, 100, mean_cv=1.3, users=5)
    assert preview_check(report, proposal(burst, minimum_cv=1.5)).decision == "unavailable"
    assert preview_check(report, proposal(burst, role="required")).score == 100
    sub = report.pillars[0].sub_scores[0]
    sub.missing_evidence = True
    assert preview_check(report, proposal(burst, role="required")).decision == "missing_evidence"
    sub.disabled = True
    assert preview_check(report, proposal(burst)).decision == "unavailable"


def test_saved_native_curves() -> None:
    key = "plausibility.user_diversity"
    report = saved(key, 50, average_cosine_similarity=0.7)
    assert preview_check(report, proposal(key, full_credit_similarity=0.7)).score == 100
    key = "plausibility.distribution_fit"
    report = saved(key, 80, populations=[{"divergence": 0.1}])
    report.pillars[0].sub_scores[0].applied_reference = {"divergence_tolerances": {"web": 0.25}}
    assert preview_check(report, proposal(key, divergence_tolerance=0.1)).score == 50
    key = "plausibility.anomaly_rate"
    report = saved(key, 100, anomalies=5, sampled_records=100)
    report.pillars[0].sub_scores[0].applied_reference = {"reference_percent": [1, 5]}
    assert preview_check(report, proposal(key, minimum_percent=10, maximum_percent=20)).score == 50
    key = "timing.burstiness"
    report = saved(key, 100, mean_cv=1.5, users=1)
    assert preview_check(report, proposal(key, minimum_cv=2)).score == 50


def test_legacy_and_inapplicable_previews_never_invent_observations() -> None:
    key = "causality.event_presence"
    report = saved(key, 70)
    report.evaluation_policy = None
    threshold = proposal(key, role="required")
    assert preview_check(report, threshold).decision == "passed"
    report.pillars[0].sub_scores[0].skipped = True
    report.pillars[0].sub_scores[0].score = None
    assert preview_check(report, threshold).decision == "unavailable"

    report.acceptance_criteria.append(
        AcceptanceCriterion(
            name=key,
            pillar="causality",
            sub_score_key="event_presence",
            threshold=70,
            actual=None,
            passed=None,
            level="hard",
            applicable=False,
            decision="inapplicable",
        )
    )
    assert preview_check(report, threshold).decision == "inapplicable"
    with pytest.raises(ValueError, match="one check"):
        preview_check(report, EvaluationSettings())


def test_preview_route_reads_only_saved_report_and_properties_edit_is_reviewed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "workspace"
    draft = _draft(root)
    monkeypatch.setenv("EFORGE_STUDIO_DEFAULT_WORKSPACE", str(root))
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    paths = _paths(tmp_path / "private")
    app = create_app(paths, "identity")
    with TestClient(app) as client:
        bootstrap = client.get("/v1/bootstrap", headers=HEADERS).json()
        item = next(i for i in bootstrap["items"] if i["path"] == str(draft))
        url = "/v1/items/" + item["id"]
        review = client.get(url + "/evaluation", headers=HEADERS).json()
        patch = {
            "expected_digest": review["digest"],
            "criteria": {
                "review_digest": review["review_digest"],
                "local": proposal(full_credit_ratio=10).model_dump(),
            },
        }
        assert client.patch(url + "/properties", headers=HEADERS, json=patch).status_code == 200
        assert client.patch(url + "/properties", headers=HEADERS, json=patch).status_code == 409
        path = paths.state / "jobs" / "preview.json"
        path.parent.mkdir(exist_ok=True, parents=True)
        before = saved(background_records=5285, campaign_records=560).model_dump_json()
        path.write_text(before)
        job = EvaluationJob(
            id="preview",
            generation_id="absent",
            workspace=root,
            output_root=root / "missing",
            result_file=path,
            log_file=path.with_suffix(".log"),
            command=[],
            created_at=1,
            status="completed",
        )
        app.state.studio.store.save_job(job.id, root, "evaluation", job)
        endpoint = "/v1/jobs/preview/criteria-preview"
        body = proposal(full_credit_ratio=10).model_dump()
        assert client.post(endpoint, json=body).status_code == 401
        response = client.post(endpoint, json=body, headers=HEADERS)
        assert response.json()["score"] == 88.75 and "overall_score" not in response.json()
        assert path.read_text() == before and not job.output_root.exists()
        assert len(app.state.studio.jobs.load_evaluations()) == 1


def test_generation_identity_excludes_only_criteria() -> None:
    doc = {"scenario": {"name": "Example"}, "effective_config": {}}
    identity = content_identities(doc)[1]
    assert identity
    doc["scenario"]["evaluation"] = {"checks": {}}
    assert content_identities(doc)[1] == identity
    doc["scenario"]["name"] = "Different"
    assert content_identities(doc)[1] != identity


def test_real_criteria_edit_preserves_generation_inputs_only(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    draft = _draft(root)
    before = yaml.safe_load(_captured_run(draft, root, tmp_path / "before")[0].read_bytes())
    review = inspect_criteria(draft, project_root=root)
    edit_metadata(
        draft,
        MetadataEdit(),
        expected_digest=review.digest,
        project_root=root,
        criteria=CriteriaEdit(
            local=proposal(full_credit_ratio=10), review_digest=review.review_digest
        ),
    )
    after = yaml.safe_load(_captured_run(draft, root, tmp_path / "after")[0].read_bytes())
    original, inputs = content_identities(before)
    changed, reused = content_identities(after)
    assert original and inputs and original != changed and inputs == reused
    after["assets"]["corpora/example"] = "changed"
    assert content_identities(after)[1] != inputs
