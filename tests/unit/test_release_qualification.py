"""Only complete, authenticated qualifications can supply prerelease assets."""

from __future__ import annotations

import hashlib
import io
import subprocess
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from scripts import release_qualification as qualification
from scripts.release_pipeline import INSTALLER_TARGETS, ReleasePlan

REPO = "testing/project"
RUN_ID = 123
GATE_JOB_ID = 456
WORKFLOW_SHA = "a" * 40
SOURCE_SHA = "b" * 40
RUN_API = f"repos/{REPO}/actions/runs/{RUN_ID}"
GATE_API = f"repos/{REPO}/actions/jobs/{GATE_JOB_ID}"


def archive(files: dict[str, bytes]) -> bytes:
    with io.BytesIO() as stream:
        with zipfile.ZipFile(stream, "w") as member:
            for name, contents in files.items():
                member.writestr(name, contents)
        return stream.getvalue()


def digest(contents: bytes) -> str:
    return f"sha256:{hashlib.sha256(contents).hexdigest()}"


def test_release_qualification_imports_without_pytest() -> None:
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys\nsys.modules['pytest'] = None\nimport scripts.release_qualification",
        ],
        check=True,
        timeout=15,
    )


@pytest.fixture
def qualification_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/dev")
    end = datetime.now(UTC)
    expires_at = (end + timedelta(days=14)).isoformat()
    installers = {
        target: qualification.InstallerArtifact(id=index, digest="sha256:" + "0" * 64)
        for index, target in enumerate(INSTALLER_TARGETS, 1)
    }
    receipt = qualification.Qualification(
        repository=REPO,
        run_id=RUN_ID,
        attempt=2,
        gate_job_id=GATE_JOB_ID,
        workflow_sha=WORKFLOW_SHA,
        source_sha=SOURCE_SHA,
        version="3.0.0rc4",
        installers=installers,
    )
    packed = archive({qualification.RECEIPT_FILE: receipt.model_dump_json().encode()})
    metadata = [
        {
            "name": f"release-installer-{name}",
            **artifact.model_dump(),
            "expired": False,
            "expires_at": expires_at,
        }
        for name, artifact in installers.items()
    ]
    metadata.append(
        {
            "name": "release-qualification-2",
            "id": 10,
            "digest": digest(packed),
            "expired": False,
            "expires_at": expires_at,
        }
    )
    responses: dict[str, Any] = {
        RUN_API: {
            "id": RUN_ID,
            "event": "workflow_dispatch",
            "head_branch": "dev",
            "path": f"{qualification.WORKFLOW}@refs/heads/dev",
            "status": "completed",
            "conclusion": "success",
            "repository": {"full_name": REPO},
            "head_repository": {"full_name": REPO},
            "run_attempt": 2,
            "head_sha": WORKFLOW_SHA,
            "updated_at": end.isoformat(),
        },
        GATE_API: {
            "id": GATE_JOB_ID,
            "run_id": RUN_ID,
            "run_attempt": 2,
            "name": "Release gates",
            "conclusion": "success",
            "steps": [
                {"name": step, "conclusion": "success"}
                for step in (
                    "Require every gate for the selected snapshot policy",
                    "Record qualification receipt",
                    "Upload qualification receipt",
                )
            ],
        },
        f"{RUN_API}/artifacts?per_page=100&page=1": {"artifacts": metadata},
        f"repos/{REPO}/actions/artifacts/10/zip": packed,
    }

    def api(path: str, *, binary: bool = False) -> Any:
        data = responses[path]
        assert binary == isinstance(data, bytes)
        return data

    def verify_workflow(root: Path, candidate: qualification.Qualification) -> None:
        assert root == tmp_path
        assert candidate == receipt

    monkeypatch.setattr(qualification, "api", api)
    monkeypatch.setattr(qualification, "verify_workflow", verify_workflow)
    return responses


def test_admits_exact_successful_qualification(
    qualification_run: dict[str, Any], tmp_path: Path
) -> None:
    assert qualification_run[RUN_API]["head_sha"] != SOURCE_SHA
    result = qualification.resolve(tmp_path, RUN_ID)
    assert result.source_sha == SOURCE_SHA and result.attempt == 2
    assert set(result.installers) == set(INSTALLER_TARGETS)


@pytest.mark.parametrize("damage", ["fork", "failed", "branch", "not-a-qualification"])
def test_rejects_untrusted_run(
    qualification_run: dict[str, Any], tmp_path: Path, damage: str
) -> None:
    identity = qualification_run[RUN_API]
    if damage == "fork":
        identity["head_repository"]["full_name"] = "fork/project"
    if damage == "failed":
        identity["conclusion"] = "failure"
    if damage == "branch":
        identity["head_branch"] = "unreviewed"
    if damage == "not-a-qualification":
        identity["path"] = ".github/workflows/installers.yml"
    with pytest.raises(ValueError, match="not a successful prerelease qualification"):
        qualification.resolve(tmp_path, RUN_ID)


@pytest.mark.parametrize(
    ("damage", "message"),
    [
        ("missing-platform", "every required native installer"),
        ("expired-receipt", "did not retain"),
        ("wrong-attempt", "did not retain"),
        ("swapped-bytes", "digest does not match"),
        ("swapped-installer", "does not match its run"),
        ("gate-from-another-run", "missing a successful Release gates job"),
        ("gate-from-another-attempt", "missing a successful Release gates job"),
        ("skipped-gate", "missing required execution steps"),
        ("skipped-receipt", "missing required execution steps"),
    ],
)
def test_rejects_missing_or_mismatched_qualification(
    qualification_run: dict[str, Any], tmp_path: Path, damage: str, message: str
) -> None:
    items = qualification_run[f"{RUN_API}/artifacts?per_page=100&page=1"]["artifacts"]
    if damage == "missing-platform":
        items.pop(0)
    elif damage == "expired-receipt":
        items[-1]["expired"] = True
    elif damage == "wrong-attempt":
        qualification_run[RUN_API]["run_attempt"] = 3
    elif damage == "swapped-bytes":
        qualification_run[f"repos/{REPO}/actions/artifacts/10/zip"] = b"replacement"
    elif damage == "swapped-installer":
        items[0]["id"] = 30
    elif damage == "gate-from-another-run":
        qualification_run[GATE_API]["run_id"] += 1
    elif damage == "gate-from-another-attempt":
        qualification_run[GATE_API]["run_attempt"] -= 1
    else:
        steps = qualification_run[GATE_API]["steps"]
        skipped: str = (
            "Upload qualification receipt"
            if damage == "skipped-receipt"
            else "Require every gate for the selected snapshot policy"
        )
        next(step for step in steps if step["name"] == skipped)["conclusion"] = "skipped"
    with pytest.raises(ValueError, match=message):
        qualification.resolve(tmp_path, RUN_ID)


@pytest.mark.parametrize("damage", ["none", "checksum", "extra-path"])
def test_only_verified_payload_files_are_extracted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, damage: str
) -> None:
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    plan = ReleasePlan(version="3.0.0rc4", tag="v3.0.0rc4", sha=SOURCE_SHA, prerelease=True)
    zipped: dict[int, bytes] = {}
    for index, target in enumerate(INSTALLER_TARGETS, 1):
        [image] = plan.installer_names(target)
        body = image.encode()
        checksum = hashlib.sha256(body).hexdigest()
        files = {image: body, f"{image}.sha256": f"{checksum}  {image}\n".encode()}
        if index == 1 and damage == "checksum":
            files[image] = b"modified after verification"
        if index == 1 and damage == "extra-path":
            files["../unexpected"] = b"unsafe"
        zipped[index] = archive(files)

    def download(repo: str, value: qualification.InstallerArtifact, path: Path) -> None:
        assert repo == REPO and digest(zipped[value.id]) == value.digest
        path.write_bytes(zipped[value.id])

    monkeypatch.setattr(qualification, "download_archive", download)
    receipt = qualification.Qualification(
        repository=REPO,
        run_id=RUN_ID,
        attempt=2,
        gate_job_id=GATE_JOB_ID,
        workflow_sha=WORKFLOW_SHA,
        source_sha=SOURCE_SHA,
        version=plan.version,
        installers={
            target: qualification.InstallerArtifact(id=index, digest=digest(zipped[index]))
            for index, target in enumerate(INSTALLER_TARGETS, 1)
        },
    )
    output = tmp_path / "artifacts"
    if damage == "none":
        qualification.download_installers(receipt, output)
        assert len(list(output.iterdir())) == 8
    else:
        match = "checksum" if damage == "checksum" else "Unexpected files"
        with pytest.raises(ValueError, match=match):
            qualification.download_installers(receipt, output)
    assert not (tmp_path / "unexpected").exists()
