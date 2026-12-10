"""Bound transient hard-link waits for interactive reads of a managed draft."""

import stat
from asyncio import sleep, to_thread
from collections.abc import Callable
from pathlib import Path
from time import monotonic

from evidenceforge._windows_paths import filesystem_path
from evidenceforge.artifacts.lifecycle import ArtifactError, HardlinkedArtifactMemberError

DRAFT_LINK_WAIT_SECONDS = 15.0


def _linked_member(container: Path) -> Path | None:
    """Probe file metadata only. The caller must still repeat the authoritative read."""
    for tree in ("source", "configuration", "dependencies"):
        root = filesystem_path(container / tree)
        if root.is_symlink():
            continue
        for directory, _, files in root.walk():
            for name in files:
                member = directory / name
                try:
                    metadata = member.lstat()
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(metadata.st_mode) and metadata.st_nlink > 1:
                    return container / tree / member.relative_to(root)
    return None


async def read_draft_files[T](source: Path, workspace: Path, read: Callable[[], T]) -> T:
    """Retry a read-only operation after upload links clear, sharing one wait per request."""
    deadline: float | None = None
    delay = 0.25
    while True:
        try:
            return await to_thread(read)
        except HardlinkedArtifactMemberError as exc:
            drafts = workspace / ".eforge/artifacts/drafts"
            if not source.is_relative_to(drafts):
                raise
            parts = source.relative_to(drafts).parts
            if len(parts) < 5 or parts[3] != "source":
                raise
            container = drafts.joinpath(*parts[:3])
            if not exc.path.is_relative_to(container) or not (container / "draft.json").is_file():
                raise
            if deadline is None:
                deadline = monotonic() + DRAFT_LINK_WAIT_SECONDS
            blocked: Path | None = exc.path
            while blocked is not None:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise ArtifactError(
                        f"Draft file still has multiple hard links: {blocked}. "
                        "Retry after file sync finishes and the extra link is gone."
                    ) from None
                await sleep(min(delay, remaining))
                delay = min(delay * 2, 2.0)
                blocked = await to_thread(_linked_member, container)
