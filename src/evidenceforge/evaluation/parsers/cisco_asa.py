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

"""Parser for Cisco ASA firewall syslog files."""

import ipaddress
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from evidenceforge.output_targets import OutputTarget

from . import LogParser, ParsedRecord, iter_bounded_text_lines, register_parser
from .sensor_time import parse_sensor_time, sensor_interval

# ASA syslog header: <pri>Mon DD HH:MM:SS hostname %ASA-sev-msgid: message
ASA_HEADER = re.compile(
    r"^<(\d+)>"  # <pri>
    r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"  # timestamp
    r"(\S+)\s+"  # hostname
    r"%ASA-(\d)-(\d+):\s+"  # %ASA-severity-msgid:
    r"(.*)$"  # message body
)

# Built connection: "Built {inbound/outbound} TCP connection 12345 for outside:203.0.113.50/443 (mapped/port) to ..."
BUILT_TCP_UDP = re.compile(
    r"Built\s+(?:inbound|outbound)\s+(?:TCP|UDP)\s+connection\s+(\d+)\s+for\s+"
    r"([\w.-]+):(\S+)/(\d+)\s+"
    r"\((\S+)/(\d+)\)\s+to\s+"
    r"([\w.-]+):(\S+)/(\d+)\s+"
    r"\((\S+)/(\d+)\)"
)

# ICMP address roles and optional explicit type and code are shared by both messages.
_ICMP_ADDRESSES = (
    r"(?P<foreign>[^/\s]+)/(?P<foreign_number>\d+)"
    r"(?:\s+gaddr\s+(?P<global>[^/\s]+)/\d+\s+laddr\s+(?P<local>[^/\s]+)/\d+)?"
    r"(?:\s+type\s+(?P<type>\d+)\s+code\s+(?P<code>\d+))?"
)

BUILT_ICMP = re.compile(
    r"Built\s+(?P<direction>inbound|outbound)\s+ICMP\s+connection\s+for\s+faddr\s+"
    + _ICMP_ADDRESSES
)

# Teardown connection: "Teardown TCP connection 12345 for outside:203.0.113.50/443 to ..."
TEARDOWN_TCP_UDP = re.compile(
    r"Teardown\s+(?:TCP|UDP)\s+connection\s+(\d+)\s+for\s+"
    r"([\w.-]+):(\S+)/(\d+)\s+to\s+"
    r"([\w.-]+):(\S+)/(\d+)\s+"
    r"duration\s+(\S+)\s+bytes\s+(\d+)"
)

TEARDOWN_ICMP = re.compile(r"Teardown\s+ICMP\s+connection\s+for\s+faddr\s+" + _ICMP_ADDRESSES)

# Deny: "Deny tcp src outside:104.248.71.33/44231 dst inside:10.0.10.50/445 ..."
DENY = re.compile(
    r"Deny\s+(\w+)\s+src\s+([\w.-]+):(\S+?)(?:/(\d+))?\s+"
    r"dst\s+([\w.-]+):(\S+?)(?:/(\d+))?\s+"
    r"(?:\(type\s+(\d+),\s*code\s+(\d+)\)\s+)?"
    r'by\s+access-group\s+"([^"]+)"'
)

# NAT Built 305011: "Built dynamic TCP translation from inside:10.0.10.50/54321 to outside:45.83.220.1/12345"
NAT_BUILT = re.compile(
    r"Built\s+(dynamic|static)\s+(\w+)\s+translation\s+from\s+"
    r"([\w.-]+):(\S+)/(\d+)\s+to\s+"
    r"([\w.-]+):(\S+)/(\d+)"
)

# NAT Teardown 305012: "Teardown dynamic TCP translation from inside:10.0.10.50/54321 to ..."
NAT_TEARDOWN = re.compile(
    r"Teardown\s+(dynamic|static)\s+(\w+)\s+translation\s+from\s+"
    r"([\w.-]+):(\S+)/(\d+)\s+to\s+"
    r"([\w.-]+):(\S+)/(\d+)\s+"
    r"duration\s+(\S+)"
)

# Threat detection 733100: "[Scanning] drop rate-1 exceeded. Current burst rate is ..."
THREAT_DETECTION = re.compile(
    r"\[(\w+)\]\s+drop\s+rate-(\d+)\s+exceeded\.\s+"
    r"Current\s+burst\s+rate\s+is\s+(\d+)\s+per\s+second,\s+"
    r"max\s+configured\s+rate\s+is\s+(\d+);\s+"
    r"Current\s+average\s+rate\s+is\s+(\d+)\s+per\s+second,\s+"
    r"max\s+configured\s+rate\s+is\s+(\d+);\s+"
    r"Cumulative\s+total\s+count\s+is\s+(\d+)"
)


def _parse_asa_address_token(token: str) -> tuple[str | None, str]:
    """Split an ASA address token into optional interface and IP address.

    ASA may render address tokens either as bare IPs or as ``interface:IP``.
    Bare IPv6 addresses also contain colons, so validate the whole token before
    treating the first colon-separated component as a legacy interface prefix.
    """
    try:
        ipaddress.ip_address(token)
    except ValueError:
        pass
    else:
        return None, token

    if ":" not in token:
        return None, token

    interface, address = token.split(":", 1)
    if not re.fullmatch(r"[\w.-]+", interface):
        return None, token

    try:
        ipaddress.ip_address(address)
    except ValueError:
        return None, token

    return interface, address


@register_parser
class CiscoAsaParser(LogParser):
    format_name = "cisco_asa"

    def can_parse(self, path: Path) -> bool:
        return path.name == "cisco_asa.log"

    def _lifecycle_lines(
        self, path: Path, seed_year: int, interval: tuple[datetime, datetime] | None
    ) -> Iterator[tuple[int, str]]:
        """Read older January-first flat bundles in build order with original line numbers."""
        lines = iter_bounded_text_lines(path)
        if self.output_target is None or interval is None or interval[0].year == interval[1].year:
            yield from lines
            return
        # Revision 702 and earlier sorted flat logs by month. Only rescan if
        # the file starts in the later year. Avoid buffering the January rows.
        boundary = 0
        for number, line in lines:
            match = ASA_HEADER.match(line)
            if not match:
                continue
            try:
                stamp = parse_sensor_time(match.group(2), "%b %d %H:%M:%S", seed_year, interval)
            except ValueError:
                continue
            if stamp.year == interval[0].year:
                boundary = number
                yield number, line
                yield from lines
                if number == 1:
                    return
                break
        for number, line in iter_bounded_text_lines(path):
            if number == boundary:
                break
            yield number, line

    def parse_file(self, path: Path) -> Iterator[ParsedRecord]:
        # Only SOF-ELK puts the year below the appliance. A flat appliance
        # can itself be named "2024". Keep inference for unmarked archives.
        year = _path_year(path) if self.output_target in (None, OutputTarget.SOF_ELK) else None
        seed_year = year or _infer_seed_year(path, self.scenario)
        interval = None if year is not None else sensor_interval(self.scenario)
        # ASA teardowns omit initiation direction. Carry only bounded open
        # builds into the next year of the same appliance, never another run.
        if year is None or getattr(self, "_next_archive", None) != (path.parent.parent, year):
            self._builds: dict[tuple[str, int], dict] = {}
            self._icmp: dict[
                tuple[str, str | None, str | None, str | None, int], tuple[str, datetime | None]
            ] = {}
        self._next_archive = (path.parent.parent, year + 1) if year is not None else None
        tracked_builds, tracked_icmp = self._builds, self._icmp
        maximum_tracked_builds = 65_536
        for line_num, line in self._lifecycle_lines(path, seed_year, interval):
            line = line.rstrip("\n")
            if not line:
                continue
            record = self._parse_line(line, line_num, seed_year, interval)
            fields = record.fields
            if fields.get("msg_id") in (302020, 302021) and "local_ip" in fields:
                # Reuse the build direction only for the same native addresses and number.
                icmp_key = (
                    fields["hostname"],
                    fields.get("foreign_ip"),
                    fields.get("mapped_local_ip"),
                    fields.get("local_ip"),
                    fields["icmp_foreign_number"],
                )
                if fields["msg_id"] == 302020:
                    tracked_icmp.pop(icmp_key, None)
                    if len(tracked_icmp) >= maximum_tracked_builds:
                        tracked_icmp.pop(next(iter(tracked_icmp)))
                    tracked_icmp[icmp_key] = fields["direction"], record.timestamp
                elif built_icmp := tracked_icmp.pop(icmp_key, None):
                    direction, opened = built_icmp
                    self._normalize_icmp_endpoints(fields, direction)
                    if (
                        opened is not None
                        and record.timestamp is not None
                        and opened <= record.timestamp
                    ):
                        fields["icmp_build_epoch"] = opened.timestamp()
            connection_id = fields.get("connection_id")
            if connection_id is not None:
                key = (fields["hostname"], connection_id)
                if fields["msg_id"] in (302013, 302015):
                    if len(tracked_builds) >= maximum_tracked_builds:
                        tracked_builds.pop(next(iter(tracked_builds)))
                    tracked_builds[key] = fields.copy()
                elif fields["msg_id"] in (302014, 302016):
                    built = tracked_builds.pop(key, None)
                    native_keys = ("foreign_ip", "foreign_port", "local_ip", "local_port")
                    if (
                        built is not None
                        and built["protocol"] == fields["protocol"]
                        and all(fields.get(k) == built.get(k) for k in native_keys)
                    ):
                        fields["direction"] = built["direction"]
                        self._normalize_native_endpoints(fields, built["direction"])
            yield record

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

        header = ASA_HEADER.match(raw)
        if not header:
            errors.append("Line does not match ASA syslog format")
            return ParsedRecord(
                source_format=self.format_name,
                raw=raw,
                fields={},
                timestamp=None,
                parse_errors=errors,
                line_number=line_num,
            )

        pri_str, ts_str, hostname, severity_str, msg_id_str, message = header.groups()

        # Parse timestamp (no year — generated output stores the year in the parent dir).
        try:
            timestamp = parse_sensor_time(ts_str, "%b %d %H:%M:%S", seed_year, interval)
        except ValueError:
            errors.append(f"Invalid timestamp: {ts_str}")

        fields["timestamp"] = timestamp.isoformat() if timestamp else ts_str
        fields["pri"] = int(pri_str)
        fields["hostname"] = hostname
        fields["severity"] = int(severity_str)
        fields["msg_id"] = int(msg_id_str)
        fields["message"] = message

        # Extract src/dst IPs from message body based on msg_id
        msg_id = int(msg_id_str)
        self._extract_network_fields(msg_id, message, fields, errors)

        return ParsedRecord(
            source_format=self.format_name,
            raw=raw,
            fields=fields,
            timestamp=timestamp,
            parse_errors=errors,
            line_number=line_num,
        )

    @staticmethod
    def _extract_network_fields(msg_id: int, message: str, fields: dict, errors: list[str]) -> None:
        """Extract source/dest IPs and ports from the ASA message body."""
        if msg_id in (302013, 302015):
            match = BUILT_TCP_UDP.search(message)
            if match:
                fields["connection_id"] = int(match.group(1))
                fields["src_interface"] = match.group(2)
                fields["src_ip"] = match.group(3)
                fields["src_port"] = int(match.group(4))
                fields["mapped_src_ip"] = match.group(5)
                fields["mapped_src_port"] = int(match.group(6))
                fields["dst_interface"] = match.group(7)
                fields["dst_ip"] = match.group(8)
                fields["dst_port"] = int(match.group(9))
                fields["mapped_dst_ip"] = match.group(10)
                fields["mapped_dst_port"] = int(match.group(11))
                fields["direction"] = message.split()[1]
                fields["protocol"] = message.split()[2].lower()
                CiscoAsaParser._preserve_native_endpoints(fields, mapped=True)
                CiscoAsaParser._normalize_native_endpoints(fields, fields["direction"])
        elif msg_id in (302020,):
            match = BUILT_ICMP.search(message)
            if match:
                CiscoAsaParser._extract_icmp_endpoints(fields, match)
                CiscoAsaParser._normalize_icmp_endpoints(fields, match.group("direction"))
        elif msg_id in (302014, 302016):
            match = TEARDOWN_TCP_UDP.search(message)
            if match:
                fields["connection_id"] = int(match.group(1))
                fields["src_interface"] = match.group(2)
                fields["src_ip"] = match.group(3)
                fields["src_port"] = int(match.group(4))
                fields["dst_interface"] = match.group(5)
                fields["dst_ip"] = match.group(6)
                fields["dst_port"] = int(match.group(7))
                fields["duration"] = match.group(8)
                fields["bytes"] = int(match.group(9))
                fields["protocol"] = message.split()[1].lower()
                CiscoAsaParser._preserve_native_endpoints(fields, mapped=False)
                for role in ("src", "dst"):
                    for suffix in ("interface", "ip", "port"):
                        fields.pop(f"{role}_{suffix}")
        elif msg_id in (302021,):
            match = TEARDOWN_ICMP.search(message)
            if match:
                CiscoAsaParser._extract_icmp_endpoints(fields, match)
                if "local_ip" not in fields:
                    # Legacy single-address rows retain their historical faddr view.
                    fields["dst_ip"] = fields.pop("foreign_ip")
                    if "foreign_interface" in fields:
                        fields["dst_interface"] = fields.pop("foreign_interface")
        elif msg_id == 106023:
            match = DENY.search(message)
            if match:
                fields["protocol"] = match.group(1)
                fields["src_interface"] = match.group(2)
                fields["src_ip"] = match.group(3)
                if match.group(4):
                    fields["src_port"] = int(match.group(4))
                fields["dst_interface"] = match.group(5)
                fields["dst_ip"] = match.group(6)
                if match.group(7):
                    fields["dst_port"] = int(match.group(7))
                if match.group(8):
                    fields["icmp_type"] = int(match.group(8))
                    fields["icmp_code"] = int(match.group(9))
                fields["access_group"] = match.group(10)
        elif msg_id == 305011:
            match = NAT_BUILT.search(message)
            if match:
                fields["nat_type"] = match.group(1)
                fields["protocol"] = match.group(2)
                fields["src_interface"] = match.group(3)
                fields["real_ip"] = match.group(4)
                fields["real_port"] = int(match.group(5))
                fields["dst_interface"] = match.group(6)
                fields["mapped_ip"] = match.group(7)
                fields["mapped_port"] = int(match.group(8))
        elif msg_id == 305012:
            match = NAT_TEARDOWN.search(message)
            if match:
                fields["nat_type"] = match.group(1)
                fields["protocol"] = match.group(2)
                fields["src_interface"] = match.group(3)
                fields["real_ip"] = match.group(4)
                fields["real_port"] = int(match.group(5))
                fields["dst_interface"] = match.group(6)
                fields["mapped_ip"] = match.group(7)
                fields["mapped_port"] = int(match.group(8))
                fields["duration"] = match.group(9)
        elif msg_id == 733100:
            match = THREAT_DETECTION.search(message)
            if match:
                fields["threat_class"] = match.group(1)
                fields["rate_id"] = int(match.group(2))
                fields["burst_rate"] = int(match.group(3))
                fields["burst_max"] = int(match.group(4))
                fields["avg_rate"] = int(match.group(5))
                fields["avg_max"] = int(match.group(6))
                fields["cumulative_count"] = int(match.group(7))

    @staticmethod
    def _extract_icmp_endpoints(fields: dict, match: re.Match[str]) -> None:
        """Record the native ICMP faddr/gaddr/laddr roles without inferring initiation."""
        fields["protocol"] = "icmp"
        foreign_number = int(match.group("foreign_number"))
        fields["icmp_foreign_number"] = foreign_number
        if match.group("type") is not None:
            fields["icmp_type"] = int(match.group("type"))
            fields["icmp_code"] = int(match.group("code"))
        elif foreign_number <= 255:
            # Earlier EvidenceForge rows placed the type in the foreign slot.
            fields["icmp_type"] = foreign_number
        for native in ("foreign", "local"):
            token = match.group(native)
            if token is None:
                continue
            interface, address = _parse_asa_address_token(token)
            if interface:
                fields[f"{native}_interface"] = interface
            fields[f"{native}_ip"] = address
        global_token = match.group("global")
        if global_token is not None:
            fields["mapped_local_ip"] = _parse_asa_address_token(global_token)[1]

    @staticmethod
    def _normalize_icmp_endpoints(fields: dict, direction: str) -> None:
        """Expose ICMP orig/resp from the Built row's native direction.

        Inbound rows are initiated by the foreign address toward the local host, whose
        global address is its translated view; outbound rows are initiated locally.
        """
        if "local_ip" not in fields:
            # Legacy single-address rows retain their historical faddr view.
            fields["dst_ip"] = fields.pop("foreign_ip")
            if "foreign_interface" in fields:
                fields["dst_interface"] = fields.pop("foreign_interface")
            return
        fields["direction"] = direction
        source, destination = (
            ("foreign", "local") if direction == "inbound" else ("local", "foreign")
        )
        for role, native in (("src", source), ("dst", destination)):
            fields[f"{role}_ip"] = fields[f"{native}_ip"]
            if f"{native}_interface" in fields:
                fields[f"{role}_interface"] = fields[f"{native}_interface"]
        if "mapped_local_ip" in fields:
            mapped_role = "dst" if direction == "inbound" else "src"
            fields[f"mapped_{mapped_role}_ip"] = fields["mapped_local_ip"]

    @staticmethod
    def _preserve_native_endpoints(fields: dict, *, mapped: bool) -> None:
        """Keep the wire's foreign/local roles independent of transport initiation."""
        for native, previous in (("foreign", "src"), ("local", "dst")):
            for suffix in ("interface", "ip", "port"):
                fields[f"{native}_{suffix}"] = fields[f"{previous}_{suffix}"]
            if mapped:
                for suffix in ("ip", "port"):
                    fields[f"mapped_{native}_{suffix}"] = fields[f"mapped_{previous}_{suffix}"]

    @staticmethod
    def _normalize_native_endpoints(fields: dict, direction: str) -> None:
        """Expose orig/resp only when a native build establishes the direction."""
        source, destination = (
            ("foreign", "local") if direction == "inbound" else ("local", "foreign")
        )
        for role, native in (("src", source), ("dst", destination)):
            for suffix in ("interface", "ip", "port"):
                fields[f"{role}_{suffix}"] = fields[f"{native}_{suffix}"]
            for suffix in ("ip", "port"):
                if f"mapped_{native}_{suffix}" in fields:
                    fields[f"mapped_{role}_{suffix}"] = fields[f"mapped_{native}_{suffix}"]


def _infer_seed_year(path: Path, scenario: object | None) -> int:
    time_window = getattr(scenario, "time_window", None)
    start = getattr(time_window, "start", None)
    if isinstance(start, datetime):
        return start.year
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=UTC).year
    except OSError:
        return datetime.now(UTC).year


def _path_year(path: Path) -> int | None:
    parent = path.parent.name
    if len(parent) == 4 and parent.isdigit():
        return int(parent)
    return None
