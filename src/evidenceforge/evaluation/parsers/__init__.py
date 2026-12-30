# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# SPDX-License-Identifier: MIT

"""Log file parsers for the evaluation framework.

Each parser reads generated log output and yields structured ParsedRecord objects.
"""

import logging
import os
from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from evidenceforge.evaluation.filesystem import directory_entries
from evidenceforge.events.artifacts_manifest import ARTIFACTS_MANIFEST_FILENAME

logger = logging.getLogger(__name__)
MAX_EVALUATION_RECORD_BYTES = 16 * 1024 * 1024


def iter_bounded_text_lines(
    path: Path,
    *,
    max_record_bytes: int = MAX_EVALUATION_RECORD_BYTES,
) -> Iterator[tuple[int, str]]:
    """Yield UTF-8 lines while rejecting an oversized record before parser work."""

    from evidenceforge.models.exceptions import EvaluationLimitError

    with path.open("rb") as handle:
        line_number = 0
        while raw := handle.readline(max_record_bytes + 1):
            line_number += 1
            if len(raw) > max_record_bytes:
                raise EvaluationLimitError(
                    f"Evaluation record exceeds {max_record_bytes} bytes: {path}:{line_number}"
                )
            try:
                if os.name == "nt" and raw.endswith(b"\r\n"):
                    raw = raw[:-2] + b"\n"
                yield line_number, raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise EvaluationLimitError(
                    f"Evaluation record is not valid UTF-8: {path}:{line_number}"
                ) from exc


class ParsedRecord(BaseModel):
    """A single parsed log record from any format."""

    evaluation_id: int | None = Field(default=None, exclude=True)
    evaluation_owner: int | None = Field(default=None, exclude=True)
    evaluation_size: int | None = Field(default=None, exclude=True)
    asa_icmp_build_time: datetime | None = Field(
        default=None,
        exclude=True,
        description="Matched ASA build time for ICMP teardown admission.",
    )
    source_format: str
    raw: str
    fields: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime | None = None
    parse_errors: list[str] = Field(default_factory=list)
    line_number: int | None = None
    source_host: str | None = None
    source_instance: str | None = None
    source_path: str | None = None
    representation: str | None = None
    source_fields: list[tuple[str, str]] = Field(default_factory=list)


type RecordCorpus = Mapping[str, Sequence[ParsedRecord]]


class LogParser(ABC):
    """Base class for format-specific log parsers."""

    format_name: str = ""
    # Optional: set by the evaluation engine before parse_file is called so
    # parsers that need scenario metadata (e.g. time_window year) can read it.
    scenario: Any = None
    output_target: Any = None

    @abstractmethod
    def parse_file(self, path: Path) -> Iterator[ParsedRecord]:
        """Yield parsed records from a log file."""
        ...

    @abstractmethod
    def can_parse(self, path: Path) -> bool:
        """Check if this parser can handle the given file/path."""
        ...


# Registry mapping format names to parser classes
_PARSER_CLASSES: dict[str, type[LogParser]] = {}


def register_parser(cls: type[LogParser]) -> type[LogParser]:
    """Decorator to register a parser class."""
    if cls.format_name in _PARSER_CLASSES:
        raise ValueError(f"Duplicate parser registration: {cls.format_name}")
    _PARSER_CLASSES[cls.format_name] = cls
    return cls


def get_parser(format_name: str) -> LogParser:
    """Get a parser instance by format name."""
    cls = _PARSER_CLASSES.get(format_name)
    if cls is None:
        raise ValueError(f"No parser registered for format: {format_name}")
    return cls()


def _is_safe_path(path: Path, root: Path) -> bool:
    """Check that path is not a symlink and resolves inside root."""
    if path.is_symlink():
        logger.warning("Skipping symlinked path during log discovery: %s", path)
        return False
    try:
        path.resolve().relative_to(root)
    except ValueError:
        logger.warning("Skipping path outside output directory: %s", path)
        return False
    return True


def _discover_bash_history_files(output_dir: Path, output_root: Path) -> list[Path]:
    """Discover bash history files across supported output layouts."""
    from evidenceforge.evaluation.storage import bounded_set, bounded_sorted

    files = bounded_set()

    def add_history_files(history_dir: Path) -> None:
        if not _is_safe_path(history_dir, output_root) or not history_dir.is_dir():
            return
        for candidate in directory_entries(history_dir):
            if not _is_safe_path(candidate, output_root) or not candidate.is_file():
                continue
            if candidate.suffix in (".history", ".bash_history"):
                files.add(candidate)

    def add_legacy_history_tree(history_root: Path) -> None:
        add_history_files(history_root)
        if not _is_safe_path(history_root, output_root) or not history_root.is_dir():
            return
        for host_dir in directory_entries(history_root):
            if not _is_safe_path(host_dir, output_root) or not host_dir.is_dir():
                continue
            add_history_files(host_dir)

    add_legacy_history_tree(output_dir / "bash_history")
    for child in directory_entries(output_dir):
        if not _is_safe_path(child, output_root) or not child.is_dir():
            continue
        if child.name == "bash_history":
            continue
        add_history_files(child / "bash_history")
        for subdir in directory_entries(child):
            if not _is_safe_path(subdir, output_root) or not subdir.is_dir():
                continue
            if subdir.name == "bash_history":
                add_legacy_history_tree(subdir)
            else:
                add_history_files(subdir / "bash_history")

    return bounded_sorted(files, key=lambda path: path.as_posix())


def discover_log_files(output_dir: Path, output_target: Any = None) -> dict[str, list[Path]]:
    """Discover log files in an output directory and map to format parsers.

    Scans both top-level files and per-sensor subdirectories (e.g., zeek-fw01/).
    Rejects symlinks and paths that resolve outside the output directory.

    Returns:
        Dict mapping format_name to list of file paths.
    """
    from evidenceforge.evaluation.storage import bounded_list, bounded_sorted

    result = {}
    output_root = output_dir.resolve()
    bash_history_files = _discover_bash_history_files(output_dir, output_root)
    if bash_history_files:
        result["bash_history"] = bash_history_files

    # Collect all candidate files: top-level + one level of subdirectories
    candidates = bounded_list()
    for child in directory_entries(output_dir):
        if not _is_safe_path(child, output_root):
            continue
        if child.is_file():
            candidates.append(child)
        elif child.is_dir():
            if child.name == "bash_history":
                continue
            # Per-host FQDN or per-sensor subdirectory
            for subfile in directory_entries(child):
                if not _is_safe_path(subfile, output_root):
                    continue
                if subfile.is_file():
                    candidates.append(subfile)
                elif subfile.is_dir():
                    if subfile.name == "bash_history":
                        continue
                    # Deeper subdirectory (e.g., per-sensor logs)
                    for deepfile in directory_entries(subfile):
                        if _is_safe_path(deepfile, output_root) and deepfile.is_file():
                            candidates.append(deepfile)

    artifact_root = output_dir.parent.resolve()
    artifacts_manifest = output_dir.parent / ARTIFACTS_MANIFEST_FILENAME
    if artifacts_manifest.exists() and _is_safe_path(artifacts_manifest, artifact_root):
        candidates.append(artifacts_manifest)

    for format_name, parser_cls in _PARSER_CLASSES.items():
        if format_name == "bash_history":
            continue  # Already handled above
        parser = parser_cls()
        parser.output_target = output_target
        for candidate in candidates:
            if parser.can_parse(candidate):
                if format_name not in result:
                    result[format_name] = bounded_list()
                result[format_name].append(candidate)

    return {
        format_name: bounded_sorted(paths, key=lambda path: path.as_posix())
        for format_name, paths in sorted(result.items())
    }


# Import parsers to trigger registration
from evidenceforge.evaluation.parsers.bash_history import BashHistoryParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.cisco_asa import CiscoAsaParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.ecar import EcarParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.email_artifacts import EmailArtifactsParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.macos_native import (  # noqa: E402
    MacosEndpointSecurityParser,  # noqa: F401
    MacosUnifiedLogParser,  # noqa: F401
)
from evidenceforge.evaluation.parsers.proxy import ProxyAccessParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.snort import SnortAlertParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.syslog import SyslogParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.web import WebAccessParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.windows import (  # noqa: E402
    SysmonEventParser,  # noqa: F401
    WindowsEventParser,  # noqa: F401
)
from evidenceforge.evaluation.parsers.zeek import ZeekConnParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_dhcp import ZeekDhcpParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_dns import ZeekDnsParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_files import ZeekFilesParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_http import ZeekHttpParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_ntp import ZeekNtpParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_ocsp import ZeekOcspParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_packet_filter import (  # noqa: E402
    ZeekPacketFilterParser,  # noqa: F401
)
from evidenceforge.evaluation.parsers.zeek_pe import ZeekPeParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_reporter import ZeekReporterParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_smb import (  # noqa: E402
    ZeekSmbFilesParser,  # noqa: F401
    ZeekSmbMappingParser,  # noqa: F401
)
from evidenceforge.evaluation.parsers.zeek_smtp import ZeekSmtpParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_ssl import ZeekSslParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_weird import ZeekWeirdParser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zeek_x509 import ZeekX509Parser  # noqa: E402,F401
from evidenceforge.evaluation.parsers.zsh_history import ZshHistoryParser  # noqa: E402,F401
