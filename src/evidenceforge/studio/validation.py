"""Studio validation through the CLI selected by the active instance."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from evidenceforge.studio.contexts import context_arguments
from evidenceforge.studio.processes import launch_options


class ValidationResult(BaseModel):
    """Machine-readable CLI validation with its process status."""

    model_config = ConfigDict(extra="forbid")

    exit_code: int
    report: dict[str, Any] | None = None
    error: str = ""


def validate_source(
    cli: list[str], source: Path, workspace: Path, *, record: bool
) -> ValidationResult:
    """Run the same CLI validation for the button and an Author tool call."""
    command = [*cli, "validate", str(source), *context_arguments(source, workspace), "--json"]
    if not record:
        command.append("--no-record")
    try:
        result = subprocess.run(
            command,
            cwd=workspace,
            capture_output=True,
            text=True,
            check=False,
            timeout=180,
            **(launch_options() if sys.platform == "win32" else {}),
        )
        try:
            report = json.loads(result.stdout)
        except json.JSONDecodeError:
            report = None
        if isinstance(report, dict):
            report["cli_command"] = cli
        return ValidationResult(
            exit_code=result.returncode,
            report=report if isinstance(report, dict) else None,
            error=result.stderr[-2000:],
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return ValidationResult(exit_code=-1, error=str(error))
