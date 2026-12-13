"""Attach to or start the one local EvidenceForge Studio service."""

from __future__ import annotations

import json
import os
import secrets
import socket
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

import psutil
from pydantic import BaseModel, ConfigDict, Field

from evidenceforge.studio.background import start_background_service
from evidenceforge.studio.ownership import (
    AccountIdentity,
    current_account,
    process_account,
    require_owned,
    secure_directory,
    validate_private_paths,
)
from evidenceforge.studio.paths import StudioPaths, studio_paths
from evidenceforge.studio.runtime import runtime_id
from evidenceforge.studio.runtime_cleanup import runtime_lease
from evidenceforge.studio.startup_diagnostics import lifecycle_log, startup_phase
from evidenceforge.studio.state_io import (
    StateLock,
    StudioStateError,
    atomic_write,
    durable_remove,
    open_regular,
)

if TYPE_CHECKING:
    from fastapi import FastAPI


def create_app(paths: StudioPaths, token: str, *, shutdown: Callable[[], None]) -> FastAPI:
    """Load the application only in the service process, not every attachment attempt."""
    from evidenceforge.studio.service import create_app as build_app

    startup_phase("application_imported")
    return build_app(paths, token, shutdown=shutdown)


def _startup_timeout(*, verified: bool = False) -> float:
    # After discovery a verified helper may still be indexing a large workspace.
    # Keep the shorter POSIX limit for a launcher that never publishes a helper.
    return 120.0 if verified or sys.platform == "win32" else 24.0


class ServiceDescriptor(BaseModel):
    """Private capability required to connect to the loopback service."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(default=0, strict=True, ge=0, le=1)
    owner: AccountIdentity | None = None
    pid: int = Field(gt=0, strict=True)
    created_at: float = Field(gt=0, allow_inf_nan=False)
    port: int = Field(ge=1, le=65535, strict=True)
    token: str = Field(min_length=1, repr=False)
    runtime_id: str = "source"
    executable: str | None = None

    @property
    def url(self) -> str:
        """Return the API origin for the desktop renderer."""
        return f"http://127.0.0.1:{self.port}"


def _read_descriptor(path: Path) -> ServiceDescriptor | None:
    """Read a bounded credential through an owned, private, no-follow handle."""
    if path.parent.exists():
        secure_directory(path.parent)
    try:
        descriptor = open_regular(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require_owned(metadata)
        if os.name == "nt":
            from evidenceforge.utils.windows_filesystem import require_private

            require_private(stream.fileno())
        elif metadata.st_mode & 0o077:
            raise StudioStateError("Studio helper credentials must be private (file mode 600)")
        content = stream.read(16385)
    try:
        if len(content) > 16384:
            raise ValueError("oversized descriptor")
        result = ServiceDescriptor.model_validate_json(content)
    except ValueError:
        # Never include Pydantic's input values: they contain the connection token.
        raise StudioStateError(
            "Studio helper discovery is malformed or from an unsupported newer build; "
            "inspect the private service.json file before reopening"
        ) from None
    if result.schema_version == 1 and result.owner is None:
        raise StudioStateError("Studio helper discovery is missing its account identity")
    if result.owner is not None and result.owner != current_account():
        raise StudioStateError("Studio helper discovery belongs to another OS account")
    return result


def _verified_process(descriptor: ServiceDescriptor) -> psutil.Process | None:
    """Verify actual ownership, creation time and command before sending any token."""
    if descriptor.owner is not None and descriptor.owner != current_account():
        raise StudioStateError("Studio helper belongs to another OS account")
    try:
        process = psutil.Process(descriptor.pid)
        if abs(process.create_time() - descriptor.created_at) >= 0.01:
            return None  # A stale PID does not authorize connecting to or stopping its new owner.
        if process_account(process) != current_account():
            raise StudioStateError("Studio helper process belongs to another OS account")
        command = process.cmdline()
        executable = descriptor.executable or sys.executable
        if (
            Path(process.exe()).resolve() != Path(executable).resolve()
            or "-m" not in command
            or command[command.index("-m") + 1 :] != ["evidenceforge.studio.bootstrap", "--serve"]
        ):
            raise StudioStateError("Studio helper process identity changed; it cannot be used")
        if abs(process.create_time() - descriptor.created_at) >= 0.01 or not process.is_running():
            return None
        return process
    except psutil.NoSuchProcess:
        return None
    except (psutil.AccessDenied, OSError) as error:
        raise StudioStateError(
            "Cannot verify the existing Studio helper's ownership. Attachment or replacement "
            "requires verifiable ownership; retry when it can be inspected"
        ) from error


def _is_live(descriptor: ServiceDescriptor) -> bool:
    if _verified_process(descriptor) is None:
        return False
    try:
        request = urllib.request.Request(
            f"{descriptor.url}/v1/health",
            headers={"X-EForge-Token": descriptor.token},
        )
        with urllib.request.urlopen(request, timeout=0.35) as response:
            return response.status == 200
    except urllib.error.HTTPError as error:
        error.close()
        return False
    except (OSError, urllib.error.URLError, TimeoutError):
        return False


def _replace_idle(descriptor: ServiceDescriptor) -> None:
    """Retire only an authenticated, idle helper with verified process identity."""
    if _verified_process(descriptor) is None:
        raise RuntimeError("Studio helper identity changed; no process was stopped")
    request = urllib.request.Request(
        f"{descriptor.url}/v1/runtime/prepare-replacement",
        method="POST",
        headers={"X-EForge-Token": descriptor.token},
        data=b"",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            result = ReplacementReady.model_validate_json(response.read())
    except urllib.error.HTTPError as error:
        error.close()
        if error.code == 409:
            raise RuntimeError(
                "Another Studio build still has active work. Finish or pause its jobs and "
                "stop active authoring before opening this build."
            ) from error
        raise RuntimeError(
            "The existing Studio helper cannot safely hand off to this build. "
            "Close its work and stop that helper before reopening Studio."
        ) from error
    if not result.ready or result.runtime_id != descriptor.runtime_id:
        raise RuntimeError("Studio's helper did not confirm an authenticated idle handoff")
    try:
        process = _verified_process(descriptor)
        if process is None:
            raise RuntimeError("Studio helper identity changed; no process was stopped")
        process.terminate()
        process.wait(timeout=8)
    except psutil.NoSuchProcess:
        return
    except (psutil.AccessDenied, psutil.TimeoutExpired) as error:
        raise RuntimeError(
            "Studio's idle helper did not exit; it was not forcibly killed"
        ) from error


class ReplacementReady(BaseModel):
    """Authenticated response required before replacing a live helper."""

    model_config = ConfigDict(extra="forbid")
    ready: bool
    runtime_id: str = Field(min_length=1)


def connect_or_start(paths: StudioPaths | None = None) -> ServiceDescriptor:
    """Return the existing service or launch a detached one and await readiness."""
    app_paths = paths or studio_paths()
    validate_private_paths(app_paths)
    selected_runtime = runtime_id()
    with lifecycle_log(app_paths, "launcher", selected_runtime):
        return _connect_or_start(app_paths, selected_runtime)


def _connect_or_start(app_paths: StudioPaths, selected_runtime: str) -> ServiceDescriptor:
    lock_path = app_paths.state / "service-start.lock"
    lock = StateLock(lock_path)
    waiting_since = time.monotonic()
    startup_phase("waiting_launch_lock")
    while True:
        try:
            lock.acquire()
            break
        except StudioStateError:
            descriptor = _read_descriptor(app_paths.service_file)
            verified_start = False
            if descriptor and descriptor.runtime_id == selected_runtime:
                if _is_live(descriptor):
                    startup_phase("ready")
                    return descriptor
                verified_start = _verified_process(descriptor) is not None
            if time.monotonic() - waiting_since >= _startup_timeout(verified=verified_start):
                raise RuntimeError(
                    "Another Studio launch is preparing the helper; retry shortly"
                ) from None
            time.sleep(0.1)
    with lock:
        descriptor = _read_descriptor(app_paths.service_file)
        if descriptor and _is_live(descriptor):
            if descriptor.runtime_id == selected_runtime:
                startup_phase("ready")
                return descriptor
            _replace_idle(descriptor)
        # An authenticated probe may fail while a verified helper is starting. Never
        # spawn a second writer merely because its HTTP listener is not ready yet.
        launched = None
        verified = _verified_process(descriptor) if descriptor is not None else None
        observed = (
            descriptor
            if descriptor is not None
            and verified is not None
            and descriptor.runtime_id == selected_runtime
            else None
        )
        if verified is None:
            startup_phase("launching_helper")
            launched = start_background_service(app_paths)
        startup_phase("waiting_readiness")
        waiting_since = time.monotonic()
        while time.monotonic() - waiting_since < _startup_timeout(verified=observed is not None):
            descriptor = _read_descriptor(app_paths.service_file)
            if descriptor and descriptor.runtime_id == selected_runtime and _is_live(descriptor):
                startup_phase("ready")
                return descriptor
            if (
                descriptor is not None
                and descriptor.runtime_id == selected_runtime
                and _verified_process(descriptor) is not None
            ):
                observed = descriptor
            if observed is not None and _verified_process(observed) is None:
                startup_phase("helper_exited")
                raise RuntimeError(
                    "Studio service exited while becoming ready; "
                    f"see {app_paths.logs / 'service.log'}"
                )
            if launched is not None and (exit_code := launched.poll()) is not None:
                if (
                    descriptor is None
                    or descriptor.runtime_id != selected_runtime
                    or _verified_process(descriptor) is None
                ):
                    startup_phase("helper_exited")
                    raise RuntimeError(
                        f"Studio service exited before becoming ready (exit code {exit_code}); "
                        f"see {app_paths.logs / 'service.log'}"
                    )
            # During indexing the listener exists but cannot accept yet. Avoid
            # filling its socket backlog with repeated short health probes.
            time.sleep(1.0 if observed and time.monotonic() - waiting_since >= 10 else 0.1)
    startup_phase("readiness_timeout")
    raise RuntimeError(f"Studio service did not become ready; see {app_paths.logs / 'service.log'}")


def serve(paths: StudioPaths | None = None) -> None:
    """Bind a private loopback socket and run the background service."""
    app_paths = paths or studio_paths()
    validate_private_paths(app_paths)
    with (
        runtime_lease(),
        lifecycle_log(app_paths, "helper", runtime_id()),
        StateLock(app_paths.state / "service-instance.lock"),
    ):
        startup_phase("instance_owned")
        _serve(app_paths)


def _serve(app_paths: StudioPaths) -> None:
    """Publish discovery while holding exclusive helper-instance ownership."""
    import uvicorn

    existing = _read_descriptor(app_paths.service_file)
    if existing and _verified_process(existing) is not None:
        return
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        process = psutil.Process()
        descriptor = ServiceDescriptor(
            schema_version=1,
            owner=current_account(),
            pid=os.getpid(),
            created_at=process.create_time(),
            port=int(listener.getsockname()[1]),
            token=secrets.token_urlsafe(32),
            runtime_id=runtime_id(),
            executable=str(Path(process.exe()).resolve()),
        )
        atomic_write(app_paths.service_file, descriptor.model_dump_json().encode())
        startup_phase("discovery_published")
        try:

            def request_shutdown() -> None:
                server.should_exit = True

            startup_phase("application_import")
            app = create_app(app_paths, descriptor.token, shutdown=request_shutdown)
            startup_phase("application_created")
            config = uvicorn.Config(
                app,
                host="127.0.0.1",
                port=descriptor.port,
                log_level="warning",
                timeout_graceful_shutdown=3,
            )
            server = uvicorn.Server(config)
            import asyncio

            asyncio.run(server.serve(sockets=[listener]))
        finally:
            startup_phase("service_stopped")
            current = _read_descriptor(app_paths.service_file)
            if current == descriptor:
                durable_remove(app_paths.service_file)


def main() -> None:
    """Print connection metadata for Tauri or run the detached service."""
    if "--serve" in sys.argv[1:]:
        serve()
        return
    try:
        descriptor = connect_or_start()
    except (OSError, RuntimeError, ValueError, StudioStateError) as error:
        raise SystemExit(str(error)) from None
    connection: dict[str, str | int | float] = {
        "url": descriptor.url,
        "token": descriptor.token,
    }
    if "--desktop" in sys.argv[1:]:
        # The native shell directly launches this short-lived bootstrap process.
        # Track that shell, not the renderer, bootstrap, or detached helper.
        try:
            parent = psutil.Process(os.getppid())
            if process_account(parent) != current_account():
                raise StudioStateError("Studio's application belongs to another OS account")
            connection["app_pid"] = parent.pid
            connection["app_created_at"] = parent.create_time()
            connection["app_session"] = (
                f"native-{parent.pid}-{int(parent.create_time() * 1_000_000)}"
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, StudioStateError):
            raise SystemExit(
                "Could not verify Studio's application process; reopen Studio"
            ) from None
        # Claim ownership immediately, before the renderer loads. Reopening a
        # shell cancels any pending idle exit on a reused helper.
        request = urllib.request.Request(
            f"{descriptor.url}/v1/session/heartbeat",
            method="POST",
            headers={
                "X-EForge-Token": descriptor.token,
                "X-EForge-Session": str(connection["app_session"]),
                "X-EForge-App-Pid": str(connection["app_pid"]),
                "X-EForge-App-Created-At": str(connection["app_created_at"]),
            },
            data=b"",
        )
        try:
            with urllib.request.urlopen(request, timeout=2):
                pass
        except (OSError, urllib.error.URLError, TimeoutError):
            raise SystemExit("Studio's helper could not attach the app; reopen Studio") from None
    print(json.dumps(connection))


if __name__ == "__main__":
    main()
