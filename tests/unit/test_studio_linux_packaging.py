"""Native Tauri bundle discovery and public Linux installer naming contracts."""

import os
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock
from urllib.error import URLError

import pytest
from scripts import package_studio_linux as packaging


@pytest.mark.parametrize(
    ("architecture", "native_filename"),
    [
        ("x86_64", "EvidenceForge Studio_2.2.0-alpha.2_amd64.AppImage"),
        ("aarch64", "EvidenceForge Studio_2.2.0-alpha.2_aarch64.AppImage"),
    ],
)
@pytest.mark.parametrize("release", [False, True])
def test_native_tauri_bundles_become_versioned_installer_checksum_pairs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    architecture: str,
    native_filename: str,
    release: bool,
) -> None:
    root = tmp_path / "checkout"
    native = root / "desktop-ui/src-tauri"
    native.mkdir(parents=True)
    (native / "Cargo.toml").write_text('[package]\nversion = "2.2.0-alpha.2"\n')
    (root / "pyproject.toml").write_text('[project]\nversion = "2.2.0a2"\n')
    build = tmp_path / "build"
    bundle = build / "target" / f"{architecture}-unknown-linux-gnu/release/bundle/appimage"
    bundle.mkdir(parents=True)
    image = bundle / native_filename
    image.write_bytes(b"native Tauri installer fixture")
    stage = Mock()
    monkeypatch.setattr(packaging, "stage_app_run", stage)
    monkeypatch.setattr(packaging, "run", Mock(return_value=None))

    installer = packaging.build_appimage(
        root, build, build / "configuration.json", architecture, release=release
    )

    suffix = "" if release else "-test"
    stage.assert_called_once_with(build / "appimage-cache", architecture)
    assert installer.name == f"EvidenceForge-Studio-2.2.0a2-{architecture}{suffix}.AppImage"
    assert installer.read_bytes() == image.read_bytes()
    if os.name != "nt":  # Windows chmod does not represent POSIX executable bits.
        assert installer.stat().st_mode & 0o111 == 0o111
    assert installer.with_suffix(".AppImage.sha256").read_text() == (
        f"{packaging.digest(image)}  {installer.name}\n"
    )


@pytest.mark.parametrize("failure", [b"<?xml version='1.0'?>", URLError("rate limit exceeded")])
def test_launcher_uses_verified_fallback_after_invalid_download(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: bytes | URLError
) -> None:
    verified = tmp_path / "verified"
    verified.write_bytes(b"native AppRun fixture")
    opener = Mock(
        side_effect=[
            BytesIO(failure) if isinstance(failure, bytes) else failure,
            BytesIO(verified.read_bytes()),
        ]
    )
    monkeypatch.setitem(packaging._APP_RUN_ASSETS, "aarch64", (1, packaging.digest(verified)))
    monkeypatch.setattr(packaging, "urlopen", opener)

    packaging.stage_app_run(tmp_path, "aarch64")

    assert opener.call_count == 2
    assert (tmp_path / "tauri/AppRun-aarch64").read_bytes() == verified.read_bytes()
