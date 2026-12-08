"""Async JSON-RPC transport for the local Codex app-server."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from evidenceforge.studio.linux_sandbox import linux_sandbox_notice
from evidenceforge.studio.processes import executable_command, launch_options
from evidenceforge.studio.runtime import command_environment, discover_codex, runtime_root

logger = logging.getLogger(__name__)

MAX_PROTOCOL_LINE_BYTES = 64 * 1024 * 1024

CodexEvent = Callable[[str, dict[str, Any]], Awaitable[None]]
CodexRequest = Callable[[int | str, str, dict[str, Any]], Awaitable[None]]


def _windows_probe_detail(text: str) -> str:
    """Keep a bounded cause from the version probe without exposing a traceback."""
    lines = text.replace("\\n", "\n").splitlines()
    errors = [line.strip() for line in lines if re.match(r"^\w+(?:Error|Exception):", line)]
    if errors:
        return errors[-1][:300]
    if "Traceback (most recent call last)" in text:
        return "The private CLI raised an exception during startup."
    return " ".join(text.split())[:300] or "Codex returned no diagnostic detail."


class CodexUnavailableError(RuntimeError):
    """The configured Codex process is unavailable or rejected a request."""


class CodexDisconnectedError(CodexUnavailableError):
    """The Codex transport cannot send or receive requests."""


class CodexTimeoutError(CodexUnavailableError):
    """Codex did not answer a bounded request while its process remained open."""


class CodexThreadNotReadyError(CodexUnavailableError):
    """A newly started Codex thread has not written readable session metadata yet."""


class CodexClient:
    """Keep one app-server process alive across all Studio windows and chats."""

    def __init__(
        self,
        binary: Path | None,
        on_event: CodexEvent,
        on_request: CodexRequest,
        *,
        config_overrides: tuple[str, ...] = (),
    ) -> None:
        self.binary = binary
        self.on_event = on_event
        self.on_request = on_request
        self.config_overrides = config_overrides
        self.process: asyncio.subprocess.Process | None = None
        self.reader_task: asyncio.Task[None] | None = None
        self.stderr_task: asyncio.Task[None] | None = None
        self.dispatch_task: asyncio.Task[None] | None = None
        self.notifications: (
            asyncio.Queue[tuple[str, int | str | None, str, dict[str, Any]]] | None
        ) = None
        self.pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self.next_id = 1
        self.write_lock = asyncio.Lock()
        self.start_lock = asyncio.Lock()
        self.stderr_tail = ""

    def _launch_config(self) -> tuple[str, ...]:
        """Select MXC for the packaged Windows child without changing user settings."""
        if sys.platform == "win32" and runtime_root() is not None:
            return (*self.config_overrides, 'windows.sandbox="mxc"')
        return self.config_overrides

    async def start(self) -> None:
        """Start and initialize Codex lazily, or reuse a healthy connection."""
        async with self.start_lock:
            if (
                self.process is not None
                and self.process.returncode is None
                and self.reader_task is not None
                and not self.reader_task.done()
                and self.dispatch_task is not None
                and not self.dispatch_task.done()
            ):
                return
            await self._stop_transport()
            if sys.platform == "linux":
                await self.on_event("codex/linuxSandboxReset", {})
            command = discover_codex(self.binary)
            if not command:
                raise CodexDisconnectedError(
                    "Codex CLI was not found in PATH or the supported install locations. "
                    "Install native Codex for your account, or set its full executable path "
                    "in Settings → Authoring & tools, then reconnect."
                )
            try:
                self.process = await asyncio.create_subprocess_exec(
                    *executable_command(command),
                    "app-server",
                    *(arg for override in self._launch_config() for arg in ("-c", override)),
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    limit=MAX_PROTOCOL_LINE_BYTES,
                    env=command_environment(),
                    **launch_options(),
                )
            except OSError as error:
                raise CodexDisconnectedError(f"Could not start Codex: {error}") from error
            process = self.process
            self.notifications = asyncio.Queue()
            self.dispatch_task = asyncio.create_task(
                self._dispatch_notifications(self.notifications)
            )
            self.reader_task = asyncio.create_task(self._read_stdout(process, self.notifications))
            self.stderr_task = asyncio.create_task(self._read_stderr(process))
            try:
                await self._request(
                    "initialize",
                    {
                        # turn/start.additionalContext refreshes the active tool binding
                        # even when a resumed conversation retains old instructions.
                        "capabilities": {"experimentalApi": True},
                        "clientInfo": {
                            "name": "evidenceforge_studio",
                            "title": "EvidenceForge Studio",
                            "version": "0.1.0",
                        },
                    },
                    timeout=15,
                )
                await self._write({"method": "initialized", "params": {}})
                if sys.platform == "win32":
                    readiness = await self._request("windowsSandbox/readiness", None, timeout=15)
                    if readiness.get("status") != "ready":
                        raise CodexUnavailableError(
                            "Codex's Windows sandbox is not ready. Packaged Windows authoring "
                            "requires MXC support and permitting Codex policy. Update Windows "
                            "and Codex, then reconnect Studio. No authoring message was sent."
                        )
                    await self._check_windows_runtime()
                await self.on_event("codex/connected", {})
            except (CodexUnavailableError, OSError) as error:
                await self._stop_transport()
                raise CodexDisconnectedError(str(error)) from error

    async def _check_windows_runtime(self) -> None:
        """Require the configured native sandbox to execute the private CLI read-only."""
        root = runtime_root()
        if root is None:
            return
        failure = "Studio's private CLI failed its read-only Windows startup check. "
        guidance = (
            " Install the latest Studio preview; if this persists, report this diagnostic "
            "with the build version. Windows authoring requires compatible MXC support and "
            "permitting Codex policy. Studio's deterministic tools remain available. "
            "No authoring message was sent."
        )
        try:
            result = await self._request(
                "command/exec",
                {
                    "command": [str(root / "Scripts/eforge.exe"), "version"],
                    "cwd": str(Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32"),
                    "sandboxPolicy": {"type": "readOnly", "networkAccess": False},
                },
                timeout=30,
            )
        except CodexUnavailableError as error:
            raise CodexUnavailableError(
                failure + _windows_probe_detail(str(error)) + guidance
            ) from error
        if result.get("exitCode") != 0:
            detail = _windows_probe_detail(str(result.get("stderr") or result.get("stdout") or ""))
            raise CodexUnavailableError(
                f"{failure}Exit code: {result.get('exitCode')!r}. {detail}{guidance}"
            )

    async def stop(self) -> None:
        """Close the owned transport during service shutdown."""
        async with self.start_lock:
            await self._stop_transport()

    async def _stop_transport(self) -> None:
        """Stop only the subprocess and tasks owned by this client."""
        process = self.process
        self.process = None
        if process is not None and process.stdin is not None:
            process.stdin.close()
            try:
                await asyncio.wait_for(process.stdin.wait_closed(), timeout=2)
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                pass
        if process is not None and process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=2)
            except TimeoutError:
                process.kill()
                await process.wait()
        readers = [task for task in (self.reader_task, self.stderr_task) if task is not None]
        if readers:
            # Let EOF close native pipe transports before cancellation. Windows
            # Proactor callbacks can outlive process.wait() and otherwise reach
            # their destructors after the event loop has already closed.
            await asyncio.wait(readers, timeout=2)
        for task in (self.reader_task, self.stderr_task, self.dispatch_task):
            if task is not None:
                task.cancel()
        await asyncio.gather(
            *(task for task in (self.reader_task, self.stderr_task, self.dispatch_task) if task),
            return_exceptions=True,
        )
        if process is not None and sys.platform == "win32":
            # CPython exposes no public Process API to close read pipes still
            # retained by native descendants. This transport belongs exclusively
            # to our reaped server; closing it releases pending Proactor reads.
            process._transport.close()
            await asyncio.sleep(0)
        for future in self.pending.values():
            if not future.done():
                future.set_exception(CodexDisconnectedError("Codex connection closed"))
        self.reader_task = None
        self.stderr_task = None
        self.dispatch_task = None
        self.notifications = None

    async def reconnect(self) -> None:
        """Replace an unresponsive owned process while retaining saved Codex threads."""
        await self.stop()
        await self.start()

    async def call(
        self, method: str, params: dict[str, Any] | None = None, *, timeout: float = 30
    ) -> dict[str, Any]:
        """Call one Codex RPC method and return its result object."""
        await self.start()
        return await self._request(method, params or {}, timeout=timeout)

    @property
    def connected(self) -> bool:
        """Whether the owned process still has a live response reader."""
        return (
            self.process is not None
            and self.process.returncode is None
            and self.reader_task is not None
            and not self.reader_task.done()
        )

    async def respond(self, request_id: int | str, result: dict[str, Any]) -> None:
        """Answer a server-initiated request only after user input."""
        await self._write({"id": request_id, "result": result})

    async def _request(
        self, method: str, params: dict[str, Any] | None, *, timeout: float
    ) -> dict[str, Any]:
        request_id = self.next_id
        self.next_id += 1
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self.pending[request_id] = future
        request: dict[str, Any] = {"id": request_id, "method": method}
        if params is not None:
            request["params"] = params

        async def send_and_wait() -> dict[str, Any]:
            await self._write(request)
            return await future

        try:
            message = await asyncio.wait_for(send_and_wait(), timeout=timeout)
        except TimeoutError as error:
            raise CodexTimeoutError(
                f"Codex did not answer {method} within {timeout:g} seconds"
            ) from error
        except OSError as error:
            raise CodexDisconnectedError(f"Codex {method} failed: {error}") from error
        finally:
            self.pending.pop(request_id, None)
            if not future.done():
                future.cancel()
        if "error" in message:
            detail = message["error"]
            reason = detail.get("message", str(detail)) if isinstance(detail, dict) else str(detail)
            if (
                method == "thread/read"
                and "failed to read session metadata" in reason
                and "is empty" in reason
            ):
                raise CodexThreadNotReadyError("Codex is still saving this conversation")
            raise CodexUnavailableError(f"Codex {method}: {reason}")
        result = message.get("result", {})
        return result if isinstance(result, dict) else {"value": result}

    async def _write(self, message: dict[str, Any]) -> None:
        process = self.process
        if process is None or process.stdin is None or process.returncode is not None:
            raise CodexDisconnectedError("Codex is disconnected")
        async with self.write_lock:
            process.stdin.write((json.dumps(message, separators=(",", ":")) + "\n").encode())
            await process.stdin.drain()

    async def _read_stdout(
        self,
        process: asyncio.subprocess.Process,
        notifications: asyncio.Queue[tuple[str, int | str | None, str, dict[str, Any]]],
    ) -> None:
        assert process.stdout is not None
        disconnect_reason = "Codex disconnected"
        try:
            while line := await process.stdout.readline():
                try:
                    message = json.loads(line)
                    if not isinstance(message, dict):
                        raise ValueError("Expected a JSON object")
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                    logger.warning("Codex sent an invalid protocol message")
                    continue
                if "id" in message and "method" in message:
                    params = message.get("params", {})
                    if isinstance(params, dict):
                        notifications.put_nowait(
                            ("request", message["id"], str(message["method"]), params)
                        )
                elif "id" in message:
                    future = self.pending.get(message["id"])
                    if future is not None and not future.done():
                        future.set_result(message)
                elif "method" in message:
                    params = message.get("params", {})
                    if isinstance(params, dict):
                        notifications.put_nowait(("event", None, str(message["method"]), params))
        except ValueError:
            disconnect_reason = (
                f"Codex response exceeded the {MAX_PROTOCOL_LINE_BYTES // 1024 // 1024} MiB "
                "protocol line limit"
            )
            logger.error("%s", disconnect_reason)
        finally:
            detail = self.stderr_tail[-300:]
            reason = f"{disconnect_reason}: {detail}" if detail else disconnect_reason
            for future in self.pending.values():
                if not future.done():
                    future.set_exception(CodexDisconnectedError(reason))
            if self.process is process:
                notifications.put_nowait(("event", None, "codex/disconnected", {}))

    async def _dispatch_notifications(
        self, notifications: asyncio.Queue[tuple[str, int | str | None, str, dict[str, Any]]]
    ) -> None:
        """Process notifications in order without blocking JSON-RPC responses."""
        while True:
            kind, request_id, method, params = await notifications.get()
            try:
                if kind == "request" and request_id is not None:
                    await self.on_request(request_id, method, params)
                else:
                    await self.on_event(method, params)
            except (OSError, ValueError, RuntimeError, KeyError, TypeError, sqlite3.Error) as error:
                logger.error("Codex notification %s failed (%s)", method, type(error).__name__)
                if kind == "request" and request_id is not None:
                    try:
                        await self._write(
                            {
                                "id": request_id,
                                "error": {
                                    "code": -32603,
                                    "message": "Studio could not handle this Codex request",
                                },
                            }
                        )
                    except CodexUnavailableError:
                        pass
            finally:
                notifications.task_done()

    async def _read_stderr(self, process: asyncio.subprocess.Process) -> None:
        assert process.stderr is not None
        while line := await process.stderr.readline():
            text = line.decode("utf-8", "replace")
            self.stderr_tail = (self.stderr_tail + text)[-2000:]
            if sys.platform == "linux" and self.notifications is not None:
                notice = linux_sandbox_notice(text)
                if notice is not None:
                    self.notifications.put_nowait(
                        ("event", None, "codex/linuxSandboxWarning", notice.model_dump())
                    )
