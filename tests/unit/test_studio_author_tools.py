"""Author tool contracts shared with Studio's validation button."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evidenceforge.studio.author_tools import _call, author_server_config
from evidenceforge.studio.validation import ValidationResult, validate_source


def test_bound_author_tool_matches_button_and_keeps_receipts_read_only(tmp_path: Path) -> None:
    source = tmp_path / "Scenario draft.yaml"
    cli_path = tmp_path / "selected installation.py"
    cli_path.write_text(
        "import json, sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "assert args[0] == 'validate' and '--json' in args\n"
        "if '--no-record' not in args: Path('receipt').touch()\n"
        "print(json.dumps({'valid': True, 'input': {'path': args[1]}, "
        "'composition': {'root': args[args.index('--project-root')+1]}, "
        "'engine': {'runtime_id': 'selected build'}, "
        "'severity_counts': {'warning': 1}, 'issues': [{'severity': 'warning'}]}))\n"
    )
    cli = [sys.executable, str(cli_path)]
    source.touch()
    button = validate_source(cli, source, tmp_path, record=True).report
    (tmp_path / "receipt").unlink()
    config = author_server_config(cli, source, tmp_path, "scenario")
    calls = [
        ("tools/list", {}),
        ("tools/call", {"name": "current_cli", "arguments": {}}),
        ("tools/call", {"name": "validate_active_scenario", "arguments": {}}),
        ("tools/call", {"name": "validate_active_scenario", "arguments": {"source": "other"}}),
    ]
    result = subprocess.run(
        [config["command"], *config["args"]],
        cwd=tmp_path,
        input="".join(
            json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n"
            for i, (method, params) in enumerate(calls)
        ),
        text=True,
        capture_output=True,
        check=True,
    )
    listing, binding, validation, foreign_source = [
        json.loads(line) for line in result.stdout.splitlines()
    ]
    assert {tool["name"] for tool in listing["result"]["tools"]} == {
        "current_cli",
        "validate_active_scenario",
    }
    assert json.loads(binding["result"]["content"][0]["text"])["argv"] == cli
    report = json.loads(validation["result"]["content"][0]["text"])
    for key, value in button.items():
        assert report[key] == value
    assert report["total_findings"] == 1
    assert foreign_source["error"]["code"] == -32602
    assert not (tmp_path / "receipt").exists()


@pytest.mark.parametrize("report", [None, {"valid": True, "issues": []}])
def test_failed_validation_cannot_return_a_clean_author_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report: dict | None
) -> None:
    result = ValidationResult(exit_code=1, report=report, error="validator failed")
    monkeypatch.setattr("evidenceforge.studio.author_tools.validate_source", lambda *a, **k: result)
    response = _call(
        {"name": "validate_active_scenario"}, ["eforge"], tmp_path / "s.yaml", tmp_path, "scenario"
    )
    assert response["isError"] is True
    assert response["content"][0]["text"] == "validator failed"
