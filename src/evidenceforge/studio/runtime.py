"""Private standalone runtime identity and command discovery."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class RuntimeRelease(BaseModel):
    """Identity of the retained payload selected by the native launcher."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = Field(default=1, ge=1, le=1)
    runtime_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    evidenceforge_version: str
    python_version: str
    architecture: str


def runtime_root() -> Path | None:
    """Return the explicitly selected private runtime, never infer a project root."""
    value = os.environ.get("EFORGE_STUDIO_RUNTIME_ROOT")
    return Path(value).resolve() if value else None


_source_identity: str | None = None


def _source_runtime_id(package: Path) -> str:
    """Fingerprint the source backend and its selected dependency declarations."""
    digest = sha256()
    digest.update(os.fsencode(package.resolve()))
    digest.update(os.fsencode(Path(sys.executable).resolve()))
    sources = sorted(path for path in package.rglob("*.py") if "__pycache__" not in path.parts)
    project = package.parent.parent
    sources.extend(
        path for name in ("pyproject.toml", "uv.lock") if (path := project / name).is_file()
    )
    for path in sources:
        digest.update(os.fsencode(path.relative_to(project)))
        digest.update(b"\0")
        digest.update(sha256(path.read_bytes()).digest())
    return f"source-{digest.hexdigest()}"


def runtime_id() -> str:
    """Return packaged or source content identity for the current helper build."""
    global _source_identity
    root = runtime_root()
    if root is None:
        if _source_identity is None:
            _source_identity = _source_runtime_id(Path(__file__).resolve().parent.parent)
        return _source_identity
    release = RuntimeRelease.model_validate_json((root / "release.json").read_bytes())
    if not Path(sys.executable).resolve().is_relative_to(root):
        raise RuntimeError("Studio's interpreter is outside its selected private runtime")
    return release.runtime_id


def validation_engine() -> dict[str, str]:
    """Identify the CLI emitting a report, including an explicitly selected external CLI."""
    from evidenceforge import __version__

    root = runtime_root()
    identity = (
        _source_runtime_id(Path(__file__).resolve().parent.parent)
        if root is not None and not Path(sys.executable).resolve().is_relative_to(root)
        else runtime_id()
    )
    return {"version": __version__, "runtime_id": identity, "python": sys.executable}


def command_environment() -> dict[str, str]:
    """Expose the private CLI only to Studio's subprocesses."""
    environment = dict(os.environ)
    if sys.platform == "linux":
        # Desktop launchers may omit this conventional location for npm-installed Codex/node.
        user_bin = str(Path.home() / ".local/bin")
        path = environment.get("PATH", "")
        if user_bin not in path.split(os.pathsep) and Path(user_bin).is_dir():
            environment["PATH"] = user_bin + os.pathsep + path
    root = runtime_root()
    if root is not None:
        scripts = root / ("Scripts" if sys.platform == "win32" else "bin")
        environment["PATH"] = str(scripts) + os.pathsep + environment.get("PATH", "")
        environment.pop("PYTHONHOME", None)
        environment.pop("PYTHONPATH", None)
        environment["PYTHONNOUSERSITE"] = "1"
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return environment


def _windows_codex(command: str | None) -> str | None:
    """Resolve npm's script shim to its native app-server binary without a shell."""
    if command is None or sys.platform != "win32":
        return command
    path = Path(command)
    if path.suffix.lower() not in {".cmd", ".bat", ".ps1"}:
        return command
    packages = (
        "node_modules/@openai/codex",
        "node_modules/@openai/codex-win32-x64",
        "node_modules/@openai/codex/node_modules/@openai/codex-win32-x64",
    )
    candidates = (
        path.parent / package / "vendor/x86_64-pc-windows-msvc" / directory / "codex.exe"
        for package in packages
        for directory in ("bin", "codex")
    )
    return next((str(candidate) for candidate in candidates if candidate.is_file()), None)


def _windows_codex_fallback() -> str | None:
    """Find current-account CLI installs even when Explorer has an older PATH."""
    local = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
    roaming = Path(os.environ.get("APPDATA", Path.home() / "AppData/Roaming"))
    candidates = (
        local / "Programs/OpenAI/Codex/bin/codex.exe",
        Path.home() / ".local/bin/codex.exe",
        roaming / "npm/codex.cmd",
    )
    for candidate in candidates:
        if candidate.is_file() and (command := _windows_codex(str(candidate))):
            return command
    # Query this account's registered package; never enumerate protected WindowsApps
    # directories, request elevation, or start a login/profile script.
    powershell = Path(os.environ.get("SystemRoot", "C:/Windows")) / (
        "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    try:
        result = subprocess.run(
            [
                str(powershell),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
                "Get-AppxPackage -Name OpenAI.Codex | Sort-Object Version -Descending | "
                "Select-Object -First 1 -ExpandProperty InstallLocation",
            ],
            capture_output=True,
            check=False,
            timeout=10,
            creationflags=0x08000000,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode == 0:
        location = Path(result.stdout.decode("utf-8-sig", errors="replace").strip())
        if location.is_absolute():
            for relative in ("app/resources/codex.exe", "resources/codex.exe"):
                native = location / relative
                if native.is_file():
                    return str(native)
    return None


def discover_codex(explicit: Path | None = None) -> str | None:
    """Locate separately installed Codex without requiring a login shell."""
    configured = os.environ.get("EFORGE_DESKTOP_CODEX_BIN")
    if configured:
        return _windows_codex(configured)
    if explicit is not None:
        return _windows_codex(str(explicit.expanduser().resolve()))
    found = shutil.which("codex", path=command_environment().get("PATH"))
    if found and (command := _windows_codex(found)):
        return command
    if sys.platform == "win32":
        return _windows_codex_fallback()
    if sys.platform != "darwin":
        return None
    # Finder has a minimal PATH. Prefer the standalone CLI there too so a
    # separate Codex.app installation does not hide the CLI's model catalog.
    candidates = [
        Path("/opt/homebrew/bin/codex"),
        Path("/usr/local/bin/codex"),
        Path.home() / ".local/bin/codex",
        Path("/Applications/Codex.app/Contents/Resources/codex"),
        Path.home() / "Applications/Codex.app/Contents/Resources/codex",
    ]
    return next(
        (str(path) for path in candidates if path.is_file() and os.access(path, os.X_OK)), None
    )
