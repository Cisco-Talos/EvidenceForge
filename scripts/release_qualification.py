"""Bind a successful prerelease qualification to its exact GitHub Actions artifacts."""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import Request, build_opener
from zipfile import BadZipFile, ZipFile

from pydantic import BaseModel, ConfigDict, Field
from scripts.ci_evidence import ArtifactRedirect, api, output, repository
from scripts.release_pipeline import INSTALLER_TARGETS, ReleasePlan, run, verify_assets

WORKFLOW = ".github/workflows/release.yml"
POLICY_PATHS = (
    WORKFLOW,
    ".github/workflows/ci.yml",
    ".github/workflows/ci-recovery.yml",
    ".github/workflows/release-slow.yml",
    ".github/workflows/evaluation-memory.yml",
    ".github/workflows/installers.yml",
    ".github/workflows/windows-preview.yml",
    "scripts/release_qualification.py",
)
RETENTION = timedelta(days=14)
MAX_INSTALLER_BYTES = 2 * 1024**3
MAX_RECEIPT_BYTES = 32 * 1024
RECEIPT_FILE = "qualification.json"


class InstallerArtifact(BaseModel):
    """API identity and archive digest for one native installer's uploaded files."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    id: int = Field(gt=0)
    digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")


class Qualification(BaseModel):
    """The exact snapshot and installer set recorded after all release gates passed."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    repository: str
    run_id: int = Field(gt=0)
    attempt: int = Field(gt=0)
    gate_job_id: int = Field(gt=0)
    workflow_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    source_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+(?:a|b|rc)\d+$")
    installers: dict[str, InstallerArtifact]


def timestamp(value: str) -> datetime:
    """Read an Actions timestamp without depending on the runner's time zone."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def run_artifacts(repo: str, run_id: int) -> dict[str, InstallerArtifact]:
    """List only live artifacts from this run, rejecting ambiguous release uploads."""
    artifacts: dict[str, InstallerArtifact] = {}
    for page in range(1, 11):
        response = api(f"repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100&page={page}")
        for item in response["artifacts"]:
            name = item["name"]
            if not name.startswith(("release-installer-", "release-qualification-")):
                continue
            if item["expired"] or timestamp(item["expires_at"]) <= datetime.now(UTC):
                continue
            if name in artifacts:
                raise ValueError(f"Qualification has multiple live artifacts named {name}.")
            artifacts[name] = InstallerArtifact(id=item["id"], digest=item["digest"])
        if len(response["artifacts"]) < 100:
            return artifacts
    raise ValueError("Qualification has too many artifacts to verify.")


def installer_set(artifacts: dict[str, InstallerArtifact]) -> dict[str, InstallerArtifact]:
    """Require one bound artifact from every supported native builder."""
    names = {f"release-installer-{target}" for target in INSTALLER_TARGETS}
    if names != {name for name in artifacts if name.startswith("release-installer-")}:
        raise ValueError("Qualification must retain every required native installer artifact.")
    return {target: artifacts[f"release-installer-{target}"] for target in INSTALLER_TARGETS}


def record(destination: Path) -> None:
    """Write a receipt from the aggregate release gate after its checks pass."""
    repo = repository()
    run_id = int(os.environ["GITHUB_RUN_ID"])
    receipt = Qualification(
        repository=repo,
        run_id=run_id,
        attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]),
        gate_job_id=int(os.environ["CI_JOB_ID"]),
        workflow_sha=os.environ["GITHUB_WORKFLOW_SHA"],
        source_sha=os.environ["RELEASE_SOURCE_SHA"],
        version=os.environ["RELEASE_VERSION"],
        installers=installer_set(run_artifacts(repo, run_id)),
    )
    destination.write_text(receipt.model_dump_json(indent=2) + "\n", encoding="utf-8")


def read_receipt(repo: str, artifact: InstallerArtifact) -> Qualification:
    """Read exactly one small JSON receipt and check its API-owned archive digest."""
    raw = api(f"repos/{repo}/actions/artifacts/{artifact.id}/zip", binary=True)
    if artifact.digest != "sha256:" + hashlib.sha256(raw).hexdigest():
        raise ValueError("Qualification receipt archive digest does not match.")
    with ZipFile(io.BytesIO(raw)) as archive:
        if archive.namelist() != [RECEIPT_FILE]:
            raise ValueError("Qualification artifact must contain a single receipt.")
        item = archive.getinfo(RECEIPT_FILE)
        if item.file_size > MAX_RECEIPT_BYTES:
            raise ValueError("Qualification receipt is too large.")
        return Qualification.model_validate_json(archive.read(item))


def verify_workflow(root: Path, receipt: Qualification) -> None:
    """Require current workflow policy and both commits to be reachable from dev."""
    run(root, ["git", "fetch", "--no-tags", "origin", "dev:refs/remotes/origin/dev"])
    for sha in (receipt.workflow_sha, receipt.source_sha):
        if subprocess.run(
            ["git", "merge-base", "--is-ancestor", sha, "origin/dev"], cwd=root, check=False
        ).returncode:
            raise ValueError("Qualification commits must still be reachable from origin/dev.")
    trusted_sha = os.environ["GITHUB_WORKFLOW_SHA"]
    for path in POLICY_PATHS:
        trusted = run(root, ["git", "rev-parse", f"{trusted_sha}:{path}"])
        producer = run(root, ["git", "rev-parse", f"{receipt.workflow_sha}:{path}"])
        if producer != trusted:
            raise ValueError(f"Qualification used a different release policy: {path}.")


def resolve(root: Path, run_id: int) -> Qualification:
    """Admit only a completed, authenticated dev qualification with all gates passed."""
    if os.environ["GITHUB_EVENT_NAME"] != "workflow_dispatch" or os.environ["GITHUB_REF"] != (
        "refs/heads/dev"
    ):
        raise ValueError("Dispatch prerelease publication from dev.")
    repo = repository()
    run_api = f"repos/{repo}/actions/runs/{run_id}"
    producer = api(run_api)
    if (
        producer["id"] != run_id
        or producer["event"] != "workflow_dispatch"
        or producer["head_branch"] != "dev"
        or producer["path"].split("@", 1)[0] != WORKFLOW
        or producer["status"] != "completed"
        or producer["conclusion"] != "success"
        or producer["repository"]["full_name"] != repo
        or producer["head_repository"]["full_name"] != repo
    ):
        raise ValueError("Run is not a successful prerelease qualification from this repository.")
    attempt: int = producer["run_attempt"]
    artifacts = run_artifacts(repo, run_id)
    receipt_artifact = artifacts.get(f"release-qualification-{attempt}")
    if receipt_artifact is None:
        raise ValueError("Qualification did not retain the receipt for its successful attempt.")
    receipt = read_receipt(repo, receipt_artifact)
    age = datetime.now(UTC) - timestamp(producer["updated_at"])
    if not timedelta(0) <= age <= RETENTION:
        raise ValueError("Qualification is outside the 14-day publication window.")
    if (
        receipt.repository != repo
        or receipt.run_id != run_id
        or receipt.attempt != attempt
        or receipt.workflow_sha != producer["head_sha"]
        or receipt.installers != installer_set(artifacts)
    ):
        raise ValueError("Qualification receipt does not match its run or installer artifacts.")
    verify_workflow(root, receipt)
    gate = api(f"repos/{repo}/actions/jobs/{receipt.gate_job_id}")
    if (
        gate["id"] != receipt.gate_job_id
        or gate["run_id"] != run_id
        or gate["run_attempt"] != attempt
        or gate["name"] != "Release gates"
        or gate["conclusion"] != "success"
    ):
        raise ValueError("Qualification is missing a successful Release gates job for its attempt.")
    successful = {step["name"] for step in gate["steps"] if step["conclusion"] == "success"}
    required = {
        "Require every gate for the selected snapshot policy",
        "Record qualification receipt",
        "Upload qualification receipt",
    }
    if not required <= successful:
        raise ValueError("Qualification is missing required execution steps in Release gates.")
    return receipt


def download_archive(repo: str, artifact: InstallerArtifact, destination: Path) -> None:
    """Stream a bounded release artifact and validate its GitHub archive digest."""
    request = Request(
        f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact.id}/zip",
        headers={
            "Authorization": "Bearer " + os.environ["GH_TOKEN"],
            "Accept": "application/vnd.github+json",
            "User-Agent": "EvidenceForge-Release",
        },
    )
    digest = hashlib.sha256()
    size = 0
    with (
        build_opener(ArtifactRedirect()).open(request, timeout=60) as response,
        destination.open("xb") as stream,
    ):
        while chunk := response.read(1024**2):
            size += len(chunk)
            if size > MAX_INSTALLER_BYTES:
                raise ValueError("Installer artifact archive exceeds its size limit.")
            digest.update(chunk)
            stream.write(chunk)
    if artifact.digest != "sha256:" + digest.hexdigest():
        raise ValueError("Installer artifact archive digest does not match.")


def download_installers(receipt: Qualification, destination: Path) -> None:
    """Extract only the expected installer and checksum and verify their exact bytes."""
    if repository() != receipt.repository or set(receipt.installers) != set(INSTALLER_TARGETS):
        raise ValueError("Qualification does not contain the required repository and platforms.")
    plan = ReleasePlan(
        version=receipt.version,
        tag=f"v{receipt.version}",
        sha=receipt.source_sha,
        prerelease=True,
    )
    destination.mkdir(parents=True, exist_ok=False)
    with TemporaryDirectory(prefix="eforge-release-download-") as temporary:
        for target, artifact in receipt.installers.items():
            [image] = plan.installer_names(target)
            expected = {image, f"{image}.sha256"}
            path = Path(temporary) / f"{target}.zip"
            download_archive(receipt.repository, artifact, path)
            with ZipFile(path) as archive:
                items = archive.infolist()
                if len(items) != 2 or {item.filename for item in items} != expected:
                    raise ValueError(f"Unexpected files in the qualified {target} artifact.")
                for item in items:
                    limit = 1024 if item.filename.endswith(".sha256") else MAX_INSTALLER_BYTES
                    if item.is_dir() or not 0 < item.file_size <= limit:
                        raise ValueError(f"Invalid file size in the qualified {target} artifact.")
                    with (
                        archive.open(item) as source,
                        (destination / item.filename).open("xb") as result,
                    ):
                        shutil.copyfileobj(source, result, length=1024**2)
            path.unlink()
    verify_assets(destination, plan)


def main() -> None:
    """Record, admit and download qualifications without writing to GitHub releases."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("record", "resolve", "download"))
    parser.add_argument("--directory", type=Path, default=Path("dist/qualified"))
    arguments = parser.parse_args()
    try:
        if arguments.command == "record":
            record(Path(RECEIPT_FILE))
        elif arguments.command == "resolve":
            requested = os.environ["QUALIFICATION_RUN"]
            if not re.fullmatch(r"[1-9][0-9]{0,18}", requested):
                raise ValueError("Supply a numeric qualification run ID.")
            receipt = resolve(Path.cwd(), int(requested))
            output("source_sha", receipt.source_sha)
            output("receipt", receipt.model_dump_json())
        else:
            receipt = Qualification.model_validate_json(os.environ["QUALIFICATION_RECEIPT"])
            download_installers(receipt, arguments.directory.resolve())
    except (BadZipFile, KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Prerelease qualification failed: {error}\n")


if __name__ == "__main__":
    main()
