"""Read-only Studio Author tools, scoped by the launching Studio instance."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from evidenceforge.studio.processes import isolated_python_options, shell_command
from evidenceforge.studio.runtime import runtime_root
from evidenceforge.studio.validation import validate_source


def author_server_config(cli: list[str], source: Path, workspace: Path, kind: str) -> dict:
    """Bind the server and its only validation target outside model-controlled arguments."""
    root = runtime_root()
    return {
        "command": sys.executable,
        "args": [
            *isolated_python_options(),
            "-m",
            __name__,
            kind,
            str(source),
            str(workspace),
            *cli,
        ],
        "env": {"EFORGE_STUDIO_RUNTIME_ROOT": str(root)} if root else {},
        "enabled": True,
        "tool_timeout_sec": 190,
    }


def _tools(kind: str) -> list[dict]:
    tools = [
        {
            "name": "current_cli",
            "description": "Get the active Studio instance's exact CLI command for other EvidenceForge operations in the authoring sandbox.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        }
    ]
    if kind == "scenario":
        tools.append(
            {
                "name": "validate_active_scenario",
                "description": "Run the Validate button's engine on the current scenario and pack inputs, without saving a receipt. Returns totals and a page of findings.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"offset": {"type": "integer", "minimum": 0}},
                    "additionalProperties": False,
                },
            }
        )
    for tool in tools:
        tool["annotations"] = {"readOnlyHint": True}
    return tools


def _call(params: dict, cli: list[str], source: Path, workspace: Path, kind: str) -> dict:
    name = params.get("name")
    arguments = params.get("arguments", {})
    if name == "current_cli" and arguments == {}:
        value = {
            "argv": cli,
            "shell_command": shell_command(cli),
            "source": str(source),
            "workspace": str(workspace),
        }
    elif name == "validate_active_scenario" and kind == "scenario":
        if not isinstance(arguments, dict) or arguments.keys() - {"offset"}:
            raise ValueError("Only the finding offset may be specified")
        offset = arguments.get("offset", 0)
        if type(offset) is not int or offset < 0:
            raise ValueError("Invalid finding offset")
        result = validate_source(cli, source, workspace, record=False)
        report = result.report
        if (
            report is None
            or type(report.get("valid")) is not bool
            or not isinstance(report.get("issues"), list)
            or (result.exit_code != 0 and report["valid"])
        ):
            return {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": result.error
                        or f"CLI returned no usable validation report (exit code {result.exit_code})",
                    }
                ],
            }
        issues = report["issues"]
        value = {
            key: report[key]
            for key in (
                "engine",
                "cli_command",
                "input",
                "composition",
                "status",
                "valid",
                "severity_counts",
            )
            if key in report
        }
        value.update(
            exit_code=result.exit_code,
            issues=issues[offset : offset + 20],
            total_findings=len(issues),
            offset=offset,
        )
    else:
        raise ValueError("Unknown Studio tool or invalid arguments")
    return {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}]}


def main() -> None:
    """Serve the two bounded read-only operations over newline-delimited MCP stdio."""
    kind, source, workspace, *cli = sys.argv[1:]
    for line in sys.stdin.buffer:
        message = json.loads(line)
        if "id" not in message:
            continue
        reply = {"jsonrpc": "2.0", "id": message["id"]}
        method = message.get("method")
        if method == "initialize":
            reply["result"] = {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "EvidenceForge Studio", "version": "1"},
                "capabilities": {"tools": {}},
            }
        elif method == "ping":
            reply["result"] = {}
        elif method == "tools/list":
            reply["result"] = {"tools": _tools(kind)}
        elif method == "tools/call":
            try:
                reply["result"] = _call(message["params"], cli, Path(source), Path(workspace), kind)
            except (ValueError, KeyError) as error:
                reply["error"] = {"code": -32602, "message": str(error)}
        else:
            reply["error"] = {"code": -32601, "message": "Method not found"}
        sys.stdout.buffer.write(json.dumps(reply).encode("utf-8") + b"\n")
        sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
