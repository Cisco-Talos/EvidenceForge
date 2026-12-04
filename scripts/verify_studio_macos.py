"""Verify a packaged macOS app's private runtime and resources in isolation."""

from __future__ import annotations

import argparse
import json
import platform
import plistlib
import subprocess
import tempfile
from pathlib import Path

if __package__:
    from .verify_studio_runtime import verify_runtime
else:
    from verify_studio_runtime import verify_runtime


def verify_signature(app: Path) -> None:
    """Require the complete bundle signature Gatekeeper checks for downloaded copies."""
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(app)], check=True)


def verify_disk_image_app(
    dmg: Path, architecture: str, *, release_checks: bool
) -> dict[str, str] | None:
    """Check the signed image and launch its app the way a user installs it."""
    with tempfile.TemporaryDirectory(prefix="eforge-installed-app-") as installed:
        app = Path(installed).resolve() / "EvidenceForge Studio.app"
        with tempfile.TemporaryDirectory(prefix="eforge-dmg-") as mount:
            subprocess.run(
                [
                    "/usr/bin/hdiutil",
                    "attach",
                    "-nobrowse",
                    "-readonly",
                    "-mountpoint",
                    mount,
                    str(dmg),
                ],
                check=True,
                capture_output=True,
            )
            try:
                bundled = Path(mount) / app.name
                verify_signature(bundled)
                if release_checks:
                    subprocess.run(
                        ["/usr/bin/ditto", str(bundled), str(app)],
                        check=True,
                        capture_output=True,
                    )
            finally:
                subprocess.run(
                    ["/usr/bin/hdiutil", "detach", mount], check=True, capture_output=True
                )
        if not release_checks:
            return None
        verify_signature(app)
        location = app / "Contents"
        executable = plistlib.loads((location / "Info.plist").read_bytes())["CFBundleExecutable"]
        if not executable or Path(executable).name != executable:
            raise ValueError("Invalid macOS bundle executable name")
        return verify_runtime(
            location / "Resources/runtime",
            architecture,
            app_command=[str(location / "MacOS" / executable)],
        )


def main() -> None:
    """Verify signatures, then the relocated runtime using the common Unix checks."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("--dmg", type=Path, help="Also verify the app inside this disk image")
    parser.add_argument("--release-checks", action="store_true")
    arguments = parser.parse_args()
    if arguments.release_checks and arguments.dmg is None:
        parser.error("--release-checks requires the actual release disk image")
    verify_signature(arguments.app.resolve())
    architecture = "aarch64" if platform.machine() == "arm64" else "x86_64"
    report: dict[str, str] | None = None
    if arguments.dmg is not None:
        report = verify_disk_image_app(
            arguments.dmg.resolve(), architecture, release_checks=arguments.release_checks
        )
    if report is None:
        resources = arguments.app.resolve() / "Contents/Resources/runtime"
        report = verify_runtime(resources, architecture)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
