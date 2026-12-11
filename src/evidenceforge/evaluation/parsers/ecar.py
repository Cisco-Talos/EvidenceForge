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

"""Parser for eCAR (NDJSON) files."""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import LogParser, ParsedRecord, iter_bounded_text_lines, register_parser
from .json_record import decode_record


@register_parser
class EcarParser(LogParser):
    format_name = "ecar"

    def can_parse(self, path: Path) -> bool:
        return path.name == "ecar.json"

    def parse_file(self, path: Path) -> Iterator[ParsedRecord]:
        for line_num, line in iter_bounded_text_lines(path):
            line = line.strip()
            if not line:
                continue
            yield self._parse_line(line, line_num)

    def _parse_line(self, raw: str, line_num: int) -> ParsedRecord:
        fields: dict[str, Any] = {}
        errors: list[str] = []
        timestamp = None

        try:
            data = decode_record(raw)

            # Flatten properties into top-level fields
            properties = data.pop("properties", {})
            if not isinstance(properties, dict):
                raise ValueError("Expected object for eCAR properties")
            conflicts = data.keys() & properties.keys()
            if conflicts:
                raise ValueError(f"Duplicate eCAR properties: {sorted(conflicts)}")
            fields = {**data, **properties}

            # eCAR writes properties as strings, while the file version is a numeric fact.
            version = properties.get("content_version")
            if isinstance(version, str) and version.isascii() and version.isdecimal():
                fields["content_version"] = int(version)

            # Normalize "-" sentinel to absent for IP fields
            for ip_field in ("src_ip", "dst_ip"):
                if fields.get(ip_field) == "-":
                    del fields[ip_field]

            # Parse timestamp_ms (milliseconds since epoch)
            ts_ms = data.get("timestamp_ms")
            if ts_ms is not None:
                try:
                    timestamp = datetime.fromtimestamp(int(ts_ms) / 1000.0, tz=UTC)
                except (ValueError, TypeError, OSError, OverflowError):
                    errors.append(f"Invalid timestamp_ms: {ts_ms}")

        except (ValueError, TypeError) as e:
            errors.append(f"JSON parse error: {e}")

        return ParsedRecord(
            source_format=self.format_name,
            raw=raw,
            fields=fields,
            timestamp=timestamp,
            parse_errors=errors,
            line_number=line_num,
        )
