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

"""Parser for Snort/Suricata fast alert files."""

import ipaddress
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from . import LogParser, ParsedRecord, iter_bounded_text_lines, register_parser
from .sensor_time import parse_sensor_time, sensor_interval

# Snort fast alert format:
# MM/DD-HH:MM:SS.ffffff [**] [gid:sid:rev] message [**] [Classification: class] [Priority: pri] {PROTO} src:port -> dst:port
SNORT_PATTERN = re.compile(
    r"^(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+"  # timestamp
    r"\[\*\*\]\s+\[(\d+):(\d+):(\d+)\]\s+"  # [gid:sid:rev]
    r"(.*?)\s+\[\*\*\]\s+"  # message
    r"\[Classification:\s*(.*?)\]\s+"  # classification
    r"\[Priority:\s*(\d+)\]\s+"  # priority
    r"\{(\w+)\}\s+"  # {protocol}
    r"(\S+)\s+->\s+(\S+)$"  # src -> dst
)


@register_parser
class SnortAlertParser(LogParser):
    format_name = "snort_alert"

    def can_parse(self, path: Path) -> bool:
        return path.name in {"snort_alert.log", "snort_alert.alert"}

    def parse_file(self, path: Path) -> Iterator[ParsedRecord]:
        seed_year = self.scenario.time_window.start.year if self.scenario is not None else None
        if seed_year is None:
            seed_year = datetime.now(UTC).year
        interval = sensor_interval(self.scenario)
        for line_num, line in iter_bounded_text_lines(path):
            line = line.rstrip("\n")
            if not line:
                continue
            yield self._parse_line(line, line_num, seed_year, interval)

    def _parse_line(
        self,
        raw: str,
        line_num: int,
        seed_year: int,
        interval: tuple[datetime, datetime] | None = None,
    ) -> ParsedRecord:
        fields: dict = {}
        errors: list[str] = []
        timestamp = None

        match = SNORT_PATTERN.match(raw)
        if not match:
            errors.append("Line does not match Snort alert format")
            return ParsedRecord(
                source_format=self.format_name,
                raw=raw,
                fields={},
                timestamp=None,
                parse_errors=errors,
                line_number=line_num,
            )

        ts_str, gid, sid, rev, message, classification, priority, protocol, src, dst = (
            match.groups()
        )

        # Parse timestamp (MM/DD-HH:MM:SS.ffffff — no year)
        try:
            timestamp = parse_sensor_time(ts_str, "%m/%d-%H:%M:%S.%f", seed_year, interval)
        except ValueError:
            errors.append(f"Invalid timestamp: {ts_str}")

        fields["timestamp"] = ts_str
        fields["gid"] = int(gid)
        fields["sid"] = int(sid)
        fields["rev"] = int(rev)
        fields["message"] = message.strip()
        fields["classification"] = classification.strip()
        fields["priority"] = int(priority)
        fields["protocol"] = protocol

        # Parse src ip:port
        src_ip, src_port = self._parse_endpoint(src)
        fields["src_ip"] = src_ip
        if src_port is not None:
            fields["src_port"] = src_port

        # Parse dst ip:port
        dst_ip, dst_port = self._parse_endpoint(dst)
        fields["dst_ip"] = dst_ip
        if dst_port is not None:
            fields["dst_port"] = dst_port

        return ParsedRecord(
            source_format=self.format_name,
            raw=raw,
            fields=fields,
            timestamp=timestamp,
            parse_errors=errors,
            line_number=line_num,
        )

    @staticmethod
    def _parse_endpoint(endpoint: str) -> tuple[str, int | None]:
        """Parse IPv4/bracketed-IPv6 endpoints; bare IPv6 is portless."""

        bracketed = re.fullmatch(r"\[([^]]+)](?::(\d+))?", endpoint)
        if bracketed:
            address, port = bracketed.groups()
            try:
                ipaddress.ip_address(address)
            except ValueError:
                return endpoint, None
            return address, int(port) if port is not None else None

        try:
            ipaddress.ip_address(endpoint)
        except ValueError:
            pass
        else:
            return endpoint, None

        address, separator, port = endpoint.rpartition(":")
        if separator and port.isdigit():
            try:
                ipaddress.ip_address(address)
            except ValueError:
                return endpoint, None
            return address, int(port)
        return endpoint, None
