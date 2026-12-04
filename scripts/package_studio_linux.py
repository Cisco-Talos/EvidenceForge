"""Build a native Linux AppImage with Studio's retained private Python runtime."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path
from urllib.request import Request, urlopen

if __package__:
    from .package_studio_macos import assemble, digest, run
else:
    from package_studio_macos import assemble, digest, run


_APP_RUN_ASSETS: dict[str, tuple[int, str]] = {
    "aarch64": (274691716, "072f17c0895a85c490282fe5395c5007e5fc75da727e553b3b8fb680feb11578"),
    "x86_64": (274691722, "f30140a43a0a59e46db21bdefdf749b9e9f2c6946e92afabbacf98b8ae73fb4f"),
}


def stage_app_run(cache_root: Path, architecture: str) -> None:
    """Cache a verified Tauri AppRun binary for the native AppImage build."""
    asset_id, expected = _APP_RUN_ASSETS[architecture]
    launcher = cache_root / "tauri" / f"AppRun-{architecture}"
    if launcher.is_file() and digest(launcher) == expected:
        return

    # Tauri uses any existing AppRun file without checking its contents. Try both
    # upstream routes so a malformed CDN response or an API rate limit can be recovered.
    urls = (
        f"https://github.com/tauri-apps/binary-releases/releases/download/apprun-old/{launcher.name}",
        f"https://api.github.com/repos/tauri-apps/binary-releases/releases/assets/{asset_id}",
    )
    headers = {"Accept": "application/octet-stream", "User-Agent": "EvidenceForge-Studio"}
    errors: list[str] = []
    launcher.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=launcher.parent) as temporary:
        staged = Path(temporary) / launcher.name
        for url in urls:
            try:
                with urlopen(Request(url, headers=headers), timeout=60) as response:
                    data = response.read(64 * 1024)
            except OSError as error:
                errors.append(str(error))
                continue
            staged.write_bytes(data)
            if digest(staged) == expected:
                staged.chmod(0o755)
                staged.replace(launcher)
                return
            errors.append("SHA-256 mismatch")
    raise RuntimeError(
        f"Unable to download the verified Tauri {launcher.name}: {', '.join(errors)}"
    )


def build_appimage(
    root: Path, build: Path, configuration: Path, architecture: str, *, release: bool = False
) -> Path:
    """Bundle on the native architecture, keeping installer outputs out of the checkout."""
    target = f"{architecture}-unknown-linux-gnu"
    cache_root = build / "appimage-cache"
    stage_app_run(cache_root, architecture)
    environment = {
        **os.environ,
        "XDG_CACHE_HOME": str(cache_root),
        "CARGO_TARGET_DIR": str(build / "target"),
        "CARGO_BUILD_JOBS": os.environ.get("CARGO_BUILD_JOBS", "2"),
        # AppImage build tools also offer extraction when the builder has no FUSE mount.
        "APPIMAGE_EXTRACT_AND_RUN": "1",
    }
    frontend = root / "desktop-ui"
    run(
        [
            "node",
            str(frontend / "node_modules/@tauri-apps/cli/tauri.js"),
            "build",
            "--target",
            target,
            "--config",
            str(configuration),
            "--bundles",
            "appimage",
            "--",
            "--locked",
        ],
        frontend,
        environment,
    )
    native_version = tomllib.loads((root / "desktop-ui/src-tauri/Cargo.toml").read_text())[
        "package"
    ]["version"]
    # Tauri names x86_64 Linux bundles with Debian's amd64 architecture spelling.
    bundle_architecture = "amd64" if architecture == "x86_64" else architecture
    artifacts = list(
        (build / "target" / target / "release/bundle/appimage").glob(
            f"*_{native_version}_{bundle_architecture}.AppImage"
        )
    )
    if len(artifacts) != 1:
        raise RuntimeError(
            f"Expected one AppImage for {native_version}/{architecture}: {artifacts}"
        )
    version = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
    destination = root / "dist/linux"
    destination.mkdir(parents=True, exist_ok=True)
    suffix = "" if release else "-test"
    installer = destination / f"EvidenceForge-Studio-{version}-{architecture}{suffix}.AppImage"
    # A preview may still be mounted or running; preserve its inode until users close it.
    temporary = installer.with_suffix(".AppImage.part")
    shutil.copy2(artifacts[0], temporary)
    temporary.chmod(0o755)
    temporary.replace(installer)
    installer.with_suffix(".AppImage.sha256").write_text(f"{digest(installer)}  {installer.name}\n")
    print(f"AppImage: {installer}", flush=True)
    return installer


def main() -> None:
    """Assemble/build locally; never tag, upload or publish the resulting installer."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--architecture", choices=["aarch64", "x86_64"])
    parser.add_argument("--build-directory", type=Path)
    parser.add_argument("--assemble-only", action="store_true")
    parser.add_argument("--release", action="store_true", help="Use release installer filenames")
    arguments = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Build AppImages on a native Linux machine")
    host = platform.machine()
    architecture = arguments.architecture or host
    if architecture not in {"aarch64", "x86_64"} or architecture != host:
        parser.error("The AppImage architecture must match the native Linux builder")
    if not arguments.assemble_only and shutil.which("patchelf") is None:
        parser.error(
            "AppImage GStreamer bundling requires patchelf; install your distribution's "
            "patchelf package (Ubuntu: sudo apt-get install patchelf)"
        )
    root = Path(__file__).resolve().parents[1]
    build = (arguments.build_directory or root / "build/studio-linux").resolve()
    configuration = assemble(root, build, [architecture], platform="linux")
    if not arguments.assemble_only:
        build_appimage(root, build, configuration, architecture, release=arguments.release)


if __name__ == "__main__":
    main()
