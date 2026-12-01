"""Release provenance, artifact completeness, and recoverable publication contracts."""

import hashlib
import json
import os
import plistlib
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from scripts import release_pipeline as release
from scripts import verify_studio_macos
from scripts.package_studio_windows import built_nsis_installer
from scripts.sync_studio_version import synchronize
from scripts.verify_studio_runtime import helper_smoke

from evidenceforge.studio.ownership import validate_private_paths
from evidenceforge.studio.paths import studio_paths
from tests.unit.test_studio_version import release_tree


@pytest.mark.skipif(os.name == "nt", reason="POSIX Studio requires mode 700 for custom roots")
def test_packaged_startup_prepares_private_custom_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "launch"

    def stop_before_launch(
        command: list[str], *, env: dict[str, str], cwd: Path, start_new_session: bool
    ) -> None:
        assert command == ["packaged-app"] and cwd.is_dir() and start_new_session
        root = Path(env["EFORGE_STUDIO_HOME"])
        assert root == directory / "private"
        assert root.stat().st_mode & 0o777 == 0o700
        assert (root / "data").stat().st_mode & 0o777 == 0o700
        monkeypatch.setenv("EFORGE_STUDIO_HOME", str(root))
        validate_private_paths(studio_paths())
        raise OSError("stop after checking the launch environment")

    monkeypatch.setattr(subprocess, "Popen", stop_before_launch)
    with pytest.raises(OSError, match="stop after checking the launch environment"):
        helper_smoke(["packaged-app"], directory)


def test_macos_release_smoke_uses_signed_installed_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    steps: list[str] = []
    verified: list[Path] = []

    def command(arguments: list[str], *, check: bool, capture_output: bool) -> None:
        assert check and capture_output
        if arguments[0] == "/usr/bin/ditto":
            steps.append("copy")
            shutil.copytree(arguments[1], arguments[2])
        elif arguments[1] == "attach":
            steps.append("attach")
            mount = Path(arguments[arguments.index("-mountpoint") + 1])
            contents = mount / "EvidenceForge Studio.app/Contents"
            contents.mkdir(parents=True)
            (contents / "Info.plist").write_bytes(
                plistlib.dumps({"CFBundleExecutable": "evidenceforge-studio"})
            )
        else:
            assert arguments[1] == "detach"
            steps.append("detach")

    def verify_runtime(
        resources: Path, architecture: str, *, app_command: list[str]
    ) -> dict[str, str]:
        assert steps == ["attach", "copy", "detach"]
        assert architecture == "aarch64"
        assert resources == verified[1] / "Contents/Resources/runtime"
        assert app_command == [str(verified[1] / "Contents/MacOS/evidenceforge-studio")]
        assert verified[0] != verified[1]
        assert not verified[0].exists()
        return {"packaged_startup": "passed"}

    monkeypatch.setattr(subprocess, "run", command)
    monkeypatch.setattr(verify_studio_macos, "verify_signature", verified.append)
    monkeypatch.setattr(verify_studio_macos, "verify_runtime", verify_runtime)
    result = verify_studio_macos.verify_disk_image_app(
        tmp_path / "studio.dmg", "aarch64", release_checks=True
    )
    assert result == {"packaged_startup": "passed"}


def test_windows_packager_selects_the_synchronized_installer_from_a_warm_cache(
    tmp_path: Path,
) -> None:
    bundle = tmp_path / "target/x86_64-pc-windows-msvc/release/bundle/nsis"
    bundle.mkdir(parents=True)
    (bundle / "EvidenceForge Studio_3.0.0-rc.1_x64-setup.exe").touch()
    with pytest.raises(FileNotFoundError, match=r"3\.0\.0-rc\.3"):
        built_nsis_installer(tmp_path, "EvidenceForge Studio", "3.0.0-rc.3")
    current = bundle / "EvidenceForge Studio_3.0.0-rc.3_x64-setup.exe"
    current.touch()
    assert built_nsis_installer(tmp_path, "EvidenceForge Studio", "3.0.0-rc.3") == current


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    root = tmp_path / "checkout"
    root.mkdir()
    release_tree(root, "2.2.0")
    synchronize(root)
    (root / "CHANGELOG.md").write_text("## v2.2.0 (2026-10-09)\n\nChanges for testing.\n")
    for command in (
        ["git", "init", "-b", "dev"],
        ["git", "config", "user.name", "Test"],
        ["git", "config", "user.email", "test@example.invalid"],
        ["git", "add", "."],
        ["git", "commit", "-m", "test: release snapshot"],
        ["git", "init", "--bare", str(tmp_path / "origin.git")],
        ["git", "remote", "add", "origin", str(tmp_path / "origin.git")],
        ["git", "push", "origin", "dev"],
    ):
        release.run(root, command)
    return root


def commit_snapshot(root: Path, version: str, *, push_dev: bool = True) -> str:
    release_tree(root, version)
    synchronize(root)
    (root / "CHANGELOG.md").write_text(f"## v{version} (2026-10-09)\n\nChanges.\n")
    release.run(root, ["git", "add", "."])
    release.run(root, ["git", "commit", "-m", f"chore: bump version to {version}"])
    if push_dev:
        release.run(root, ["git", "push", "origin", "dev"])
    return release.run(root, ["git", "rev-parse", "HEAD"])


def tag_snapshot(root: Path, version: str, *, annotated: bool = True, push_dev: bool = True) -> str:
    commit_snapshot(root, version, push_dev=push_dev)
    tag = f"v{version}"
    command = ["git", "tag", "-a", tag, "-m", "Release"] if annotated else ["git", "tag", tag]
    release.run(root, command)
    release.run(root, ["git", "push", "origin", tag])
    return tag


@pytest.mark.parametrize("version", ["2.2.0a1", "2.2.0b2", "2.2.0rc1"])
def test_annotated_prerelease_on_dev_has_exact_identity(repository: Path, version: str) -> None:
    tag = tag_snapshot(repository, version)
    plan = release.prepare(repository, "push", f"refs/tags/{tag}")
    assert plan.version == version and plan.tag == tag and plan.prerelease
    assert plan.sha == release.run(repository, ["git", "rev-parse", "HEAD"])


@pytest.mark.parametrize("version", ["2.2.0a1", "2.2.0b2", "2.2.0rc1"])
def test_prerelease_dispatch_prepares_exact_dev_commit_without_tagging(
    repository: Path, version: str
) -> None:
    sha = commit_snapshot(repository, version)
    plan = release.prepare(repository, "workflow_dispatch", "refs/heads/dev", source_sha=sha)
    assert plan.sha == sha and plan.tag == f"v{version}"
    assert plan.prerelease and plan.create_prerelease_tag
    assert release.remote_tag(repository, plan.tag) is None
    assert release.run(repository, ["git", "tag", "--list"]) == ""


def test_prerelease_dispatch_rejects_stable_source(repository: Path) -> None:
    sha = release.run(repository, ["git", "rev-parse", "HEAD"])
    with pytest.raises(ValueError, match="alpha, beta, or release candidate"):
        release.prepare(repository, "workflow_dispatch", "refs/heads/dev", source_sha=sha)


def test_prerelease_dispatch_requires_exact_sha_on_remote_dev(repository: Path) -> None:
    sha = commit_snapshot(repository, "2.2.0rc1", push_dev=False)
    with pytest.raises(ValueError, match="full lowercase source-sha"):
        release.prepare(repository, "workflow_dispatch", "refs/heads/dev", source_sha=sha[:8])
    with pytest.raises(ValueError, match="only accepted.*from dev"):
        release.prepare(repository, "workflow_dispatch", "refs/heads/main", source_sha=sha)
    with pytest.raises(ValueError, match="does not match"):
        release.prepare(repository, "workflow_dispatch", "refs/heads/dev", source_sha="0" * 40)
    with pytest.raises(ValueError, match="reachable from origin/dev"):
        release.prepare(repository, "workflow_dispatch", "refs/heads/dev", source_sha=sha)


def test_prerelease_dispatch_rejects_reuse_but_publication_retries_the_same_tag(
    repository: Path,
) -> None:
    tag_snapshot(repository, "2.2.0rc1")
    sha = release.run(repository, ["git", "rev-parse", "HEAD"])
    with pytest.raises(ValueError, match="already exists"):
        release.prepare(repository, "workflow_dispatch", "refs/heads/dev", source_sha=sha)
    plan = release.prepare(
        repository, "workflow_dispatch", "refs/heads/dev", source_sha=sha, publishing=True
    )
    assert plan.sha == sha and plan.create_prerelease_tag
    (repository / "later.txt").write_text("Later source with the same version.\n")
    newer = commit_snapshot(repository, "2.2.0rc1")
    assert sha != newer
    with pytest.raises(ValueError, match="another commit"):
        release.prepare(
            repository, "workflow_dispatch", "refs/heads/dev", source_sha=newer, publishing=True
        )


def test_stable_main_push_and_release_pr_validate_without_writes(repository: Path) -> None:
    assert not release.prepare(repository, "push", "refs/heads/main").prerelease
    assert not release.prepare(repository, "pull_request", "refs/pull/1/merge").prerelease
    assert release.run(repository, ["git", "tag", "--list"]) == ""


def test_prerelease_requires_annotated_tag(repository: Path) -> None:
    tag = tag_snapshot(repository, "2.2.0a1", annotated=False)
    with pytest.raises(ValueError, match="must be annotated"):
        release.prepare(repository, "push", f"refs/tags/{tag}")


def test_prerelease_requires_dev_ancestry(repository: Path) -> None:
    tag = tag_snapshot(repository, "2.2.0a1", push_dev=False)
    with pytest.raises(ValueError, match="reachable from origin/dev"):
        release.prepare(repository, "push", f"refs/tags/{tag}")


@pytest.mark.parametrize("ref", ["refs/heads/main", "refs/tags/v2.2.0a2", "refs/heads/dev"])
def test_rejects_wrong_release_entry(repository: Path, ref: str) -> None:
    tag_snapshot(repository, "2.2.0a1")
    with pytest.raises(ValueError):
        release.prepare(repository, "push", ref)


def test_existing_stable_tag_retries_exact_commit_but_blocks_release_pr(repository: Path) -> None:
    release.run(repository, ["git", "tag", "-a", "v2.2.0", "-m", "Release"])
    release.run(repository, ["git", "push", "origin", "v2.2.0"])
    assert release.prepare(repository, "push", "refs/heads/main").tag == "v2.2.0"
    with pytest.raises(ValueError, match="already exists"):
        release.prepare(repository, "pull_request", "refs/pull/1/merge")
    (repository / "extra.txt").write_text("later commit")
    release.run(repository, ["git", "add", "."])
    release.run(repository, ["git", "commit", "-m", "test: later snapshot"])
    with pytest.raises(ValueError, match="another commit"):
        release.prepare(repository, "push", "refs/heads/main")


def test_requires_matching_changelog_and_studio_versions(repository: Path) -> None:
    (repository / "CHANGELOG.md").write_text("## Unreleased\n")
    with pytest.raises(ValueError, match="nonempty"):
        release.prepare(repository, "push", "refs/heads/main")
    (repository / "desktop-ui/package.json").write_text('{"version": "0.1.0"}')
    with pytest.raises(ValueError, match="Studio version metadata differs"):
        release.prepare(repository, "push", "refs/heads/main")


def test_dirty_source_never_becomes_a_release_snapshot(repository: Path) -> None:
    (repository / "CHANGELOG.md").write_text(
        "## v2.2.0 (2026-10-09)\n\nUncommitted release notes.\n"
    )
    with pytest.raises(ValueError, match="clean committed snapshot"):
        release.prepare(repository, "push", "refs/heads/main")


@pytest.fixture
def plan() -> release.ReleasePlan:
    return release.ReleasePlan(version="2.2.0a1", tag="v2.2.0a1", sha="a" * 40, prerelease=True)


@pytest.fixture
def assets(tmp_path: Path, plan: release.ReleasePlan) -> Path:
    directory = tmp_path / "artifacts"
    directory.mkdir()
    for name in plan.installer_names():
        image = directory / name
        image.write_bytes(b"verified installer fixture")
        (directory / f"{image.name}.sha256").write_text(
            f"{hashlib.sha256(image.read_bytes()).hexdigest()}  {image.name}\n"
        )
    return directory


@pytest.mark.parametrize("damage", ["missing", "corrupt", "extra", "filename", "empty"])
def test_artifacts_fail_closed(assets: Path, plan: release.ReleasePlan, damage: str) -> None:
    image = assets / plan.dmg_name
    checksum = assets / f"{plan.dmg_name}.sha256"
    if damage == "missing":
        checksum.unlink()
    elif damage == "corrupt":
        image.write_bytes(b"corrupted")
    elif damage == "extra":
        (assets / "unexpected.dmg").write_bytes(b"extra")
    elif damage == "filename":
        checksum.write_text(checksum.read_text().replace(plan.dmg_name, "other.dmg"))
    else:
        image.write_bytes(b"")
    with pytest.raises(ValueError):
        release.verify_assets(assets, plan)


@pytest.fixture
def github(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, plan: release.ReleasePlan
) -> dict[str, Any]:
    state: dict[str, Any] = {"release": None, "commands": [], "fail": None, "tag_sha": plan.sha}
    uploaded = tmp_path / "uploaded"
    uploaded.mkdir()

    def fake_run(root: Path, command: list[str]) -> str:
        state["commands"].append(command)
        if state["fail"] and state["fail"] in command:
            raise subprocess.CalledProcessError(1, command)
        if command[:2] == ["gh", "api"]:
            return json.dumps(state["release"]) if state["release"] else ""
        if command[:3] == ["gh", "release", "create"]:
            notes = Path(command[command.index("--notes-file") + 1]).read_text()
            state["release"] = {
                "body": notes,
                "draft": True,
                "prerelease": "--prerelease" in command,
            }
        elif command[:3] == ["gh", "release", "upload"]:
            shutil.copyfile(command[4], uploaded / Path(command[4]).name)
        elif command[:3] == ["gh", "release", "download"]:
            destination = Path(command[command.index("--dir") + 1])
            for path in uploaded.iterdir():
                shutil.copyfile(path, destination / path.name)
            if name := state.get("corrupt_download"):
                (destination / name).write_bytes(b"transfer corruption")
        elif command[:3] == ["gh", "release", "edit"]:
            state["release"]["draft"] = False
        elif command[:2] == ["git", "push"]:
            state["tag_sha"] = plan.sha
        return ""

    monkeypatch.setattr(release, "run", fake_run)
    monkeypatch.setattr(release, "remote_tag", lambda root, tag: state["tag_sha"])
    state["uploaded"] = uploaded
    return state


def test_publishes_only_after_upload_and_download_verification(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any]
) -> None:
    (tmp_path / "CHANGELOG.md").write_text("## v2.2.0a1 (2026-10-09)\n\nAlpha changes.\n")
    release.publish(tmp_path, assets, plan, "testing/project")
    commands = github["commands"]
    assert commands[-1][:3] == ["gh", "release", "edit"]
    assert "--latest=false" in commands[-1] and "--prerelease=true" in commands[-1]
    complete = 2 * len(release.INSTALLER_TARGETS)  # Each installer and its checksum.
    assert sum(command[:3] == ["gh", "release", "upload"] for command in commands) == complete
    assert "--draft" in next(command for command in commands if "create" in command)
    assert any(command[:3] == ["gh", "release", "download"] for command in commands)


def test_authentication_failure_never_creates_release(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any]
) -> None:
    github["fail"] = "api"
    with pytest.raises(subprocess.CalledProcessError):
        release.publish(tmp_path, assets, plan, "testing/project")
    assert not any("create" in command for command in github["commands"])


def test_upload_failure_leaves_draft_unpublished(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any]
) -> None:
    (tmp_path / "CHANGELOG.md").write_text("## v2.2.0a1 (2026-10-09)\n\nAlpha changes.\n")
    github["fail"] = "upload"
    with pytest.raises(subprocess.CalledProcessError):
        release.publish(tmp_path, assets, plan, "testing/project")
    assert github["release"]["draft"]
    assert not any("edit" in command for command in github["commands"])


@pytest.mark.parametrize("platform", list(release.INSTALLER_TARGETS))
def test_corrupt_uploaded_installer_prevents_publication(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any], platform: str
) -> None:
    (tmp_path / "CHANGELOG.md").write_text("## v2.2.0a1 (2026-10-09)\n\nAlpha changes.\n")
    github["corrupt_download"] = plan.installer_names(platform)[0]
    with pytest.raises(ValueError, match="checksum"):
        release.publish(tmp_path, assets, plan, "testing/project")
    assert github["release"]["draft"]
    assert not any("edit" in command for command in github["commands"])


def test_stable_publication_creates_tag_after_verifying_build_and_marks_latest(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any]
) -> None:
    stable = plan.model_copy(update={"version": "2.2.0", "tag": "v2.2.0", "prerelease": False})
    for path in assets.iterdir():
        path.rename(path.with_name(path.name.replace(plan.version, stable.version)))
    for checksum in assets.glob("*.sha256"):
        checksum.write_text(checksum.read_text().replace(plan.version, stable.version))
    (tmp_path / "CHANGELOG.md").write_text("## v2.2.0 (2026-10-09)\n\nStable changes.\n")
    github["tag_sha"] = None
    release.publish(tmp_path, assets, stable, "testing/project")
    commands = github["commands"]
    assert any("tag" in command and "-a" in command for command in commands)
    assert "--latest=true" in commands[-1] and "--prerelease=false" in commands[-1]


def test_new_prerelease_tags_verified_build_and_retries_without_retagging(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any]
) -> None:
    candidate = plan.model_copy(update={"create_prerelease_tag": True})
    (tmp_path / "CHANGELOG.md").write_text("## v2.2.0a1 (2026-10-09)\n\nAlpha changes.\n")
    github["tag_sha"] = None
    github["fail"] = "upload"
    with pytest.raises(subprocess.CalledProcessError):
        release.publish(tmp_path, assets, candidate, "testing/project")
    commands = github["commands"]
    assert commands[1][-6:] == ["tag", "-a", plan.tag, plan.sha, "-m", f"EvidenceForge {plan.tag}"]
    assert commands[2] == ["git", "push", "origin", f"refs/tags/{plan.tag}"]
    assert commands[3][:3] == ["gh", "release", "create"]
    assert github["tag_sha"] == plan.sha and github["release"]["draft"]

    github["commands"].clear()
    github["fail"] = None
    release.publish(tmp_path, assets, candidate, "testing/project")
    assert all(command[0] == "gh" for command in commands)
    assert commands[-1][:3] == ["gh", "release", "edit"]
    assert "--prerelease=true" in commands[-1] and "--latest=false" in commands[-1]


@pytest.mark.parametrize("create_tag", [False, True])
def test_release_never_recreates_a_missing_prerelease_tag_during_recovery(
    tmp_path: Path,
    assets: Path,
    plan: release.ReleasePlan,
    github: dict[str, Any],
    create_tag: bool,
) -> None:
    recovery = plan.model_copy(update={"create_prerelease_tag": create_tag})
    github["tag_sha"] = None
    github["release"] = {"body": plan.marker, "draft": True, "prerelease": True}
    with pytest.raises(ValueError, match="refusing to recreate"):
        release.publish(tmp_path, assets, recovery, "testing/project")
    assert [command[:2] for command in github["commands"]] == [["gh", "api"]]


def test_partial_draft_retry_uploads_only_missing_asset(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any]
) -> None:
    github["release"] = {"body": plan.marker, "draft": True, "prerelease": True, "assets": [{}]}
    shutil.copyfile(assets / plan.dmg_name, github["uploaded"] / plan.dmg_name)
    release.publish(tmp_path, assets, plan, "testing/project")
    uploads = [command for command in github["commands"] if "upload" in command]
    assert len(uploads) == 2 * len(release.INSTALLER_TARGETS) - 1
    assert plan.dmg_name not in {Path(command[4]).name for command in uploads}


def test_foreign_release_is_not_adopted(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any]
) -> None:
    github["release"] = {"body": "A manual release", "draft": True, "prerelease": True}
    with pytest.raises(ValueError, match="not an owned"):
        release.publish(tmp_path, assets, plan, "testing/project")
    assert not any("edit" in command or "upload" in command for command in github["commands"])


@pytest.mark.parametrize("published", [False, True])
def test_retry_preserves_existing_complete_assets(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any], published: bool
) -> None:
    github["release"] = {
        "body": plan.marker,
        "prerelease": True,
        "draft": not published,
        "assets": [{"name": path.name} for path in assets.iterdir()],
    }
    for path in assets.iterdir():
        shutil.copyfile(path, github["uploaded"] / path.name)
    release.publish(tmp_path, assets, plan, "testing/project")
    assert not any("upload" in command or "create" in command for command in github["commands"])
    assert any("edit" in command for command in github["commands"]) is not published


def test_draft_with_other_build_bytes_is_never_replaced(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any]
) -> None:
    github["release"] = {"body": plan.marker, "prerelease": True, "draft": True, "assets": [{}]}
    (github["uploaded"] / plan.dmg_name).write_bytes(b"older build")
    with pytest.raises(ValueError, match="Draft asset differs"):
        release.publish(tmp_path, assets, plan, "testing/project")
    assert not any("upload" in command or "edit" in command for command in github["commands"])


def test_workflow_joins_all_gates_and_pins_the_build_commit() -> None:
    root = Path(__file__).resolve().parents[2]
    workflow = yaml.safe_load((root / ".github/workflows/release.yml").read_text())
    triggers = workflow[True]  # PyYAML treats YAML 1.1 'on' as a boolean.
    assert triggers["push"] == {"branches": ["main"]}
    assert set(triggers["workflow_dispatch"]["inputs"]) == {
        "source-sha",
        "tag",
        "qualify-only",
        "qualification-run",
    }
    assert triggers["workflow_dispatch"]["inputs"]["qualify-only"]["default"] is False
    jobs = workflow["jobs"]
    assert jobs["publish-release"]["needs"] == [
        "release-scope",
        "validate-release-version",
        "release-gates",
    ]
    assert jobs["release-ci"]["with"]["release-coverage"] is True
    source = "${{ needs.validate-release-version.outputs.sha }}"
    for job in ("release-ci", "release-slow"):
        assert jobs[job]["with"]["source-ref"] == source
        assert jobs[job]["if"] == (
            "github.event_name != 'pull_request' && needs.release-scope.outputs.cleanup != 'true'"
            " && needs.validate-release-version.outputs.ci-modern == 'true'"
        )
    for job in ("release-scope", "validate-release-version"):
        checkout = next(step for step in jobs[job]["steps"] if "uses" in step)
        assert checkout["with"]["ref"] == (
            "${{ inputs.source-sha || (inputs.tag && format('refs/tags/{0}', inputs.tag))"
            " || github.sha }}"
        )
    for job in ("release-ci", "build-installers"):
        assert "force-tests" not in jobs[job]["with"]
    for path in ("ci.yml", "release-slow.yml", "ci-recovery.yml"):
        called = yaml.safe_load((root / ".github/workflows" / path).read_text())
        for job in called["jobs"].values():
            for step in job.get("steps", []):
                if step.get("uses", "").startswith("actions/checkout@"):
                    assert step["with"]["ref"] == "${{ inputs.source-ref || github.sha }}"
    for job in ("validate-release-version", "publish-release"):
        commands = "\n".join(step.get("run", "") for step in jobs[job]["steps"])
        assert 'GITHUB_EVENT_NAME="$RELEASE_EVENT" GITHUB_REF="$RELEASE_REF"' in commands
    assert jobs["publish-release"]["steps"][0]["with"]["ref"] == source
    assert jobs["build-installers"]["uses"] == "./.github/workflows/installers.yml"
    assert jobs["build-installers"]["with"]["source-ref"] == source
    assert jobs["build-installers"]["with"]["release"] is True
    assert jobs["build-installers"]["needs"] == [
        "release-scope",
        "validate-release-version",
    ]
    gates = jobs["release-gates"]
    assert gates["env"]["QUALIFY_PRERELEASE"] == (
        "${{ needs.release-scope.outputs.qualify-prerelease }}"
    )
    check, *qualification = gates["steps"]
    assert check["name"] == "Require every gate for the selected snapshot policy"
    assert all(step["if"] == "env.QUALIFY_PRERELEASE == 'true'" for step in qualification)
    record, upload = qualification[-2:]
    assert "release_qualification record" in record["run"]
    assert record["env"]["RELEASE_SOURCE_SHA"] == source
    assert record["env"]["CI_JOB_ID"] == "${{ job.check_run_id }}"
    assert upload["with"]["name"] == "release-qualification-${{ github.run_attempt }}"
    assert upload["with"]["retention-days"] == 14
    assert upload["with"]["if-no-files-found"] == "error"
    assert jobs["publish-qualified-prerelease"]["needs"] == ["verify-qualification"]
    assert "inputs.qualification-run != ''" in jobs["verify-qualification"]["if"]
    assert "(github.event_name == 'push' || inputs.tag != '')" in jobs["publish-release"]["if"]
    assert jobs["release-gates"]["env"]["INSTALLER_RESULT"] == (
        "${{ needs.build-installers.result }}"
    )
    promote_commands = "\n".join(
        step.get("run", "") for step in jobs["publish-qualified-prerelease"]["steps"]
    )
    assert promote_commands.index("release_qualification download") < promote_commands.index(
        "release_pipeline publish"
    )
    installers = yaml.safe_load((root / ".github/workflows/installers.yml").read_text())
    build = "\n".join(step.get("run", "") for step in installers["jobs"]["build"]["steps"])
    assert "--build-app" in build and "--release" in build and "--skip-dmg" not in build
    assert "hdiutil verify" in build and "verify_studio_macos.py" in build
    assert "verify_studio_linux.py" in build and "verify-installer" in build
    assert "xvfb-run" in build and "--release-checks" in build
    assert installers["permissions"] == {"contents": "read", "actions": "read"}
    assert installers["jobs"]["build"]["steps"][0]["with"]["ref"] == (
        "${{ inputs.source-ref || github.sha }}"
    )
    assert "publish" not in build and "git push" not in build
    assert installers[True]["workflow_call"]["inputs"]["release"]["default"] is False
    release_input = installers[True]["workflow_dispatch"]["inputs"]["release"]
    assert release_input["type"] == "boolean"
    assert release_input["default"] is False
    matrix = next(
        step["run"] for step in installers["jobs"]["plan"]["steps"] if step.get("id") == "matrix"
    )
    assert "ubuntu-24.04-arm" in matrix and "ubuntu-24.04" in matrix
    ci = yaml.safe_load((root / ".github/workflows/ci.yml").read_text())
    for name in ("studio", "studio-state-recovery"):
        assert ci["jobs"][name]["strategy"]["matrix"]["os"] == [
            "macos-latest",
            "ubuntu-24.04",
            "ubuntu-24.04-arm",
            "windows-2025",
        ]


@pytest.mark.parametrize("platform", list(release.INSTALLER_TARGETS))
@pytest.mark.parametrize("damage", ["missing", "corrupt", "filename", "symlink", "duplicate"])
def test_each_platform_installer_is_required_and_verified(
    assets: Path, plan: release.ReleasePlan, platform: str, damage: str
) -> None:
    name = plan.installer_names(platform)[0]
    image = assets / name
    checksum = assets / f"{name}.sha256"
    if damage == "missing":
        image.unlink()
        checksum.unlink()
    elif damage == "corrupt":
        image.write_bytes(b"corrupted")
    elif damage == "filename":
        checksum.write_text(checksum.read_text().replace(name, "other.AppImage"))
    elif damage == "symlink":
        saved = assets.parent / "saved-image"
        image.rename(saved)
        image.symlink_to(saved)
    else:
        duplicate = assets / "duplicate"
        duplicate.mkdir()
        shutil.copyfile(image, duplicate / name)
    with pytest.raises(ValueError):
        release.verify_assets(assets, plan)


@pytest.mark.parametrize("platform", list(release.INSTALLER_TARGETS))
@pytest.mark.parametrize("preview", [False, True])
def test_single_builder_verification_does_not_weaken_complete_release_contract(
    tmp_path: Path, plan: release.ReleasePlan, platform: str, preview: bool
) -> None:
    image = tmp_path / plan.installer_names(platform, preview=preview)[0]
    image.write_bytes(b"native installer")
    image.with_name(f"{image.name}.sha256").write_text(
        f"{hashlib.sha256(image.read_bytes()).hexdigest()}  {image.name}\n"
    )
    assert len(release.verify_assets(tmp_path, plan, platform, preview=preview)) == 2
    with pytest.raises(ValueError, match="exactly"):
        release.verify_assets(tmp_path, plan)


def test_linux_installer_corruption_prevents_publication(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any]
) -> None:
    image = assets / plan.installer_names("linux-x86_64")[0]
    image.write_bytes(b"broken Linux image")
    github["tag_sha"] = None
    candidate = plan.model_copy(update={"create_prerelease_tag": True})
    with pytest.raises(ValueError, match="checksum"):
        release.publish(tmp_path, assets, candidate, "testing/project")
    assert github["commands"] == []


@pytest.mark.parametrize("command", ["prepare", "verify-assets", "publish"])
@pytest.mark.parametrize("option", [["--platform", "linux-x86_64"], ["--preview"]])
def test_cli_cannot_use_builder_options_to_publish_or_verify_a_partial_release(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
    option: list[str],
) -> None:
    monkeypatch.setattr("sys.argv", ["release_pipeline", command, *option])
    with pytest.raises(SystemExit) as error:
        release.main()
    assert error.value.code == 1
    assert "only valid for verify-installer" in capsys.readouterr().err


def test_windows_installer_is_part_of_the_complete_release(plan: release.ReleasePlan) -> None:
    assert plan.installer_names("windows-x86_64") == [
        f"EvidenceForge-Studio-{plan.version}-windows-x86_64-setup.exe"
    ]
    assert plan.installer_names("windows-x86_64", preview=True) == [
        f"EvidenceForge-Studio-{plan.version}-windows-x86_64-test-setup.exe"
    ]
    assert plan.installer_names()[-1] == plan.installer_names("windows-x86_64")[0]
    assert plan.installer_names("linux-x86_64") == [
        f"EvidenceForge-Studio-{plan.version}-x86_64.AppImage"
    ]


def test_release_notes_describe_the_unsigned_windows_installer(
    tmp_path: Path, assets: Path, plan: release.ReleasePlan, github: dict[str, Any]
) -> None:
    (tmp_path / "CHANGELOG.md").write_text("## v2.2.0a1 (2026-10-09)\n\nAlpha changes.\n")
    release.publish(tmp_path, assets, plan, "testing/project")
    notes = github["release"]["body"]
    assert "### Windows installer" in notes
    assert "not code-signed" in notes and "SmartScreen" in notes
    assert sorted(path.name for path in github["uploaded"].iterdir()) == sorted(
        name for image in plan.installer_names() for name in (image, f"{image}.sha256")
    )


def test_release_builds_and_publishes_the_qualified_windows_installer() -> None:
    root = Path(__file__).resolve().parents[2]
    installers = yaml.safe_load((root / ".github/workflows/installers.yml").read_text())
    windows_job = installers["jobs"]["windows-preview"]
    assert installers[True]["workflow_call"]["inputs"]["platform"]["default"] == "all"
    assert "inputs.platform == 'all'" in windows_job["if"]
    assert "inputs.platform == 'windows-x86_64'" in windows_job["if"]
    assert "inputs.release" not in windows_job["if"]
    assert windows_job["with"]["release"] == "${{ inputs.release || false }}"
    windows = yaml.safe_load((root / ".github/workflows/windows-preview.yml").read_text())
    assert windows[True]["workflow_call"]["inputs"]["release"]["default"] is False
    assert "release" not in windows[True]["workflow_dispatch"]["inputs"]
    build = {step["name"]: step for step in windows["jobs"]["preview"]["steps"]}
    package = build["Build unsigned dual-scope NSIS installer"]["run"]
    assert "package_studio_windows.py --release" in package
    verify = build["Verify exact installer and checksum set"]["run"]
    assert "verify-installer" in verify and "--platform windows-x86_64" in verify
    qualify = {step["name"]: step for step in windows["jobs"]["qualify"]["steps"]}
    upload = qualify["Upload verified Windows release installer and checksum"]
    assert upload["if"] == "${{ inputs.release }}"
    assert upload["with"]["name"] == "release-installer-windows-x86_64"
    assert upload["with"]["path"].split() == [
        "dist/windows/*-setup.exe",
        "dist/windows/*-setup.exe.sha256",
    ]
    assert qualify["Upload verified Windows preview"]["if"] == "${{ !inputs.release }}"
    assert windows["jobs"]["qualify"]["needs"] == ["preview", "native-tests"]
