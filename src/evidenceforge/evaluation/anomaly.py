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

"""Lightweight statistical anomaly detection for background events.

Flags events that are anomalous-but-benign (realistic noise for hunters).
The plausibility pillar compares eligible background observations with its measured reference.
"""

from collections import Counter
from collections.abc import Iterable, Iterator, Set
from datetime import UTC
from zoneinfo import ZoneInfo

from evidenceforge.evaluation._shared import (
    ScenarioPrincipals,
    _extract_username,
    human_activity_source,
)
from evidenceforge.evaluation.parsers import ParsedRecord, RecordCorpus
from evidenceforge.evaluation.storage import (
    bounded_counter,
    bounded_nsmallest,
    bounded_set,
    current_workspace,
    record_identity,
)
from evidenceforge.models.scenario import Persona, Scenario
from evidenceforge.utils.rng import _stable_seed
from evidenceforge.utils.time import get_system_timezone

# Failed operation indicators
_FAILED_EVENT_IDS = {4625}  # Failed logon (flagged only in burst context)
_FAILED_HTTP_CODES = set(range(400, 600))
# Specific failure patterns (not bare keywords — avoids false positives on benign logs)
_FAILED_SYSLOG_PATTERNS = [
    "authentication failure",
    "failed password",
    "permission denied",
    "access denied",
    "invalid user",
    "connection refused",
    "unauthorized access",
    "login failed",
]
_ANOMALY_FORMATS_WITHOUT_EVENT_FILTER = frozenset(
    {"zeek_conn", "web_access", "proxy_access", "syslog", "bash_history", "zsh_history"}
)

# Common application ports that are expected even if not in scenario services
_COMMON_APP_PORTS = {
    21,
    22,
    25,
    53,
    80,
    88,
    123,
    135,
    143,
    443,
    445,  # Standard services + Kerberos
    389,
    464,
    587,
    636,
    993,
    995,  # LDAP, kpasswd, LDAPS, mail
    1433,
    3306,
    3389,
    5432,
    5353,  # Database/RDP/mDNS
    8080,
    8443,
    3128,
    8888,
    9090,  # Proxy/dev ports
}


def _build_failed_logon_bursts(
    records: RecordCorpus,
) -> set[tuple[str, int]]:
    """Identify (user, 10min_bucket) pairs with 3+ failed logons.

    Isolated failed logons are normal; bursts suggest brute-force and are anomalous.
    """
    workspace = current_workspace()
    if workspace is not None and "statistics" in workspace.shared:
        return bounded_set(
            key for key, count in workspace.shared["statistics"].failed_logons.items() if count >= 3
        )
    bucket_counts = bounded_counter()
    win_records = records.get("windows_event_security", [])
    for rec in win_records:
        if rec.fields.get("EventID") != 4625 or rec.timestamp is None:
            continue
        user = rec.fields.get("TargetUserName", "")
        if not user or user == "-":
            continue
        bucket = int(rec.timestamp.timestamp()) // 600  # 10-minute buckets
        bucket_counts[(user.lower(), bucket)] += 1

    return bounded_set(key for key, count in bucket_counts.items() if count >= 3)


def detect_anomalies(
    records: RecordCorpus,
    scenario: Scenario,
    *,
    excluded_record_ids: Set[int] = frozenset(),
    diagnostics: dict[str, int] | None = None,
) -> tuple[int, int]:
    """Detect organic anomalous events in background noise.

    Red herring events are excluded — they are pre-declared storyline injections,
    not organic background anomalies. Organic anomaly rate should reflect whether
    the background noise naturally contains believable anomalies.

    Returns:
        (anomalous_count, total_checked) — both ints.
    """
    # Build context
    persona_hours = _build_persona_hours(scenario)
    principals = ScenarioPrincipals.from_scenario(scenario)
    service_ports = _build_service_ports(scenario)
    process_freq = bounded_counter()
    failed_counts = bounded_counter()

    # Resolve scenario timezone for off-hours comparison
    tz_name = "UTC"
    if scenario.environment.timezone and scenario.environment.timezone.default:
        tz_name = scenario.environment.timezone.default
    try:
        scenario_tz = ZoneInfo(tz_name)
    except (KeyError, ValueError):
        scenario_tz = UTC

    priorities = {"windows_event_sysmon": 3, "windows_event_security": 2, "ecar": 1}
    preferred: dict[str, int] = {}
    for fmt, rows in records.items():
        priority = priorities.get(fmt)
        if priority is None:
            continue
        for record in rows:
            if record.parse_errors or record_identity(record) in excluded_record_ids:
                continue
            if _is_process_start(record, fmt) and _anomaly_eligible(
                record, fmt, persona_hours, principals
            ):
                host = str(
                    record.source_host
                    or record.fields.get("hostname")
                    or record.fields.get("Computer")
                    or ""
                ).casefold()
                preferred[host] = max(preferred.get(host, 0), priority)

    def eligible_records() -> Iterator[tuple[str, ParsedRecord]]:
        for fmt, rows in records.items():
            if fmt not in priorities and fmt not in _ANOMALY_FORMATS_WITHOUT_EVENT_FILTER:
                continue
            for record in rows:
                if record.parse_errors or record_identity(record) in excluded_record_ids:
                    continue
                if not _anomaly_eligible(record, fmt, persona_hours, principals):
                    continue
                host = str(
                    record.source_host
                    or record.fields.get("hostname")
                    or record.fields.get("Computer")
                    or ""
                ).casefold()
                if _is_process_start(record, fmt) and priorities.get(fmt, 0) != preferred.get(
                    host, 0
                ):
                    continue
                if diagnostics is not None:
                    diagnostics["eligible"] = diagnostics.get("eligible", 0) + 1
                process = _extract_process_key(record, fmt)
                if process:
                    process_freq[process] += 1
                if (
                    fmt == "windows_event_security"
                    and record.fields.get("EventID") == 4625
                    and record.timestamp
                ):
                    failed_counts[
                        (
                            str(record.fields.get("TargetUserName", "")).lower(),
                            int(record.timestamp.timestamp()) // 600,
                        )
                    ] += 1
                yield fmt, record

    sample = _stable_record_sample(eligible_records(), 5000)
    process_freq.evaluation_total = sum(process_freq.values())
    failed_logon_bursts = bounded_set(key for key, count in failed_counts.items() if count >= 3)

    total = len(sample)
    anomalous = 0
    canonical_hosts = {
        host.hostname.casefold(): host.hostname for host in scenario.environment.systems
    }
    clients = {host.ip: host.hostname for host in scenario.environment.systems}

    for format_name, record in sample:
        hostname = record.source_host or str(
            record.fields.get("hostname") or record.fields.get("Computer") or ""
        )
        if format_name == "proxy_access":
            hostname = clients.get(record.fields.get("client_ip"), "")
        short_host = hostname.split(".")[0]
        local_zone = (
            ZoneInfo(
                get_system_timezone(
                    canonical_hosts.get(short_host.casefold(), short_host), scenario.environment
                )
            )
            if hostname
            else scenario_tz
        )
        is_anomalous = (
            (format_name != "proxy_access" or human_activity_source(record) is not None)
            and _is_off_hours(record, persona_hours, local_zone, principals)
            or _is_failed_operation(record, format_name, failed_logon_bursts)
            or _is_rare_process(record, format_name, process_freq)
            or _is_unexpected_port(record, format_name, service_ports)
        )
        if is_anomalous:
            anomalous += 1
        if diagnostics is not None:
            key = f"sample:{format_name}"
            diagnostics[key] = diagnostics.get(key, 0) + 1
            key = f"anomalous:{format_name}"
            diagnostics[key] = diagnostics.get(key, 0) + int(is_anomalous)
            if format_name == "proxy_access":
                key = f"proxy:{_proxy_outcome(record)}"
                diagnostics[key] = diagnostics.get(key, 0) + 1
                if not record.fields.get("proxy_action"):
                    diagnostics["unclassified_proxy_decision"] = (
                        diagnostics.get("unclassified_proxy_decision", 0) + 1
                    )

    return anomalous, total


def _is_process_start(record: ParsedRecord, fmt: str) -> bool:
    f = record.fields
    return (
        fmt == "windows_event_security"
        and f.get("EventID") == 4688
        or fmt == "windows_event_sysmon"
        and f.get("EventID") == 1
        or fmt == "ecar"
        and f.get("object") == "PROCESS"
        and f.get("action") == "CREATE"
    )


def _proxy_outcome(record: ParsedRecord) -> str | None:
    """Use the native decision when available. A 407 challenge is an auth exchange."""
    fields = record.fields
    status = fields.get("status_code")
    if not isinstance(status, int) or not 100 <= status < 600:
        return None
    action = fields.get("proxy_action")
    if status == 407 or action == "auth-required":
        return "challenge"
    if action == "deny":
        return "policy_denial"
    if action == "gateway-error":
        return "gateway_failure"
    if status >= 400:
        if fields.get("method") == "CONNECT":
            return "tunnel_failure"
        return "origin_failure" if action in {"forward", "ssl-inspect"} else "unattributed_failure"
    if action == "tunnel-setup":
        return None
    return "tunnel" if fields.get("method") == "CONNECT" else "served"


def _anomaly_eligible(
    record: ParsedRecord, fmt: str, personas: dict[str, Persona], principals: ScenarioPrincipals
) -> bool:
    """Require observable facts consumed by at least one anomaly detector."""
    if _is_process_start(record, fmt):
        return bool(
            _extract_process_key(record, fmt)
            or record.timestamp
            and _extract_username(record, principals) in personas
        )
    if fmt == "windows_event_security":
        if record.fields.get("EventID") == 4625:
            return bool(
                record.timestamp and record.fields.get("TargetUserName") not in ("", "-", None)
            )
        return (
            record.fields.get("EventID") == 4624
            and record.timestamp is not None
            and _extract_username(record, principals) in personas
        )
    if fmt == "ecar":
        return (
            record.fields.get("object") == "USER_SESSION"
            and record.fields.get("action") == "LOGIN"
            and record.timestamp is not None
            and _extract_username(record, principals) in personas
        )
    if fmt == "proxy_access":
        return _proxy_outcome(record) is not None
    if fmt == "web_access":
        status = record.fields.get("status_code")
        return isinstance(status, int) and 100 <= status < 600
    if fmt == "zeek_conn":
        return isinstance(record.fields.get("id.resp_p"), int)
    if fmt in {"bash_history", "zsh_history"}:
        return bool(_extract_process_key(record, fmt))
    if fmt == "syslog":
        message = str(record.fields.get("message") or "").lower()
        return bool(message) and (
            record.fields.get("app_name") in {"sshd", "login", "sudo", "su"}
            or any(pattern in message for pattern in _FAILED_SYSLOG_PATTERNS)
            or record.timestamp is not None
            and _extract_username(record, principals) in personas
        )
    return False


def _stable_record_sample(
    records: Iterable[tuple[str, ParsedRecord]],
    max_sample: int,
) -> list[tuple[str, ParsedRecord]]:
    """Return a deterministic pseudo-random sample independent of input ordering."""

    def _sample_key(item: tuple[str, ParsedRecord]) -> tuple[int, str, str, int, str]:
        format_name, record = item
        timestamp = record.timestamp.isoformat() if record.timestamp is not None else ""
        line_number = record.line_number if record.line_number is not None else -1
        host = record.source_host or str(
            record.fields.get("hostname") or record.fields.get("Computer") or ""
        )
        seed = _stable_seed(
            f"eval_anomaly_sample:{format_name}:{timestamp}:{line_number}:{host}:{record.raw}"
        )
        return (seed, format_name, timestamp, line_number, record.raw)

    return bounded_nsmallest(max_sample, records, key=_sample_key)


def _build_persona_hours(scenario: Scenario) -> dict[str, Persona]:
    """Index each user's effective schedule for off-hours scoring."""
    personas = {persona.name: persona for persona in scenario.personas or []}
    return {
        user.username.lower(): personas[user.persona]
        for user in scenario.environment.users
        if user.persona in personas
    }


def _build_service_ports(scenario: Scenario) -> set[int]:
    """Collect all declared service ports from scenario systems."""
    # Common service-to-port mappings
    service_ports: set[int] = set()
    port_map = {
        "ssh": 22,
        "http": 80,
        "https": 443,
        "ftp": 21,
        "smtp": 25,
        "dns": 53,
        "rdp": 3389,
        "smb": 445,
        "mysql": 3306,
        "postgres": 5432,
        "iis": 80,
        "nginx": 80,
        "apache": 80,
        "sql server": 1433,
    }
    for system in scenario.environment.systems:
        for svc in system.services:
            port = port_map.get(svc.lower())
            if port:
                service_ports.add(port)
    return service_ports


def _build_process_frequency(records: RecordCorpus) -> Counter:
    """Count process/command frequencies across all records."""
    workspace = current_workspace()
    if workspace is not None and "statistics" in workspace.shared:
        statistics = workspace.shared["statistics"]
        statistics.process_frequency.evaluation_total = statistics.process_total
        return statistics.process_frequency
    freq = bounded_counter()
    for fmt, record_list in records.items():
        for rec in record_list:
            proc = _extract_process_key(rec, fmt)
            if proc:
                freq[proc] += 1
    freq.evaluation_total = sum(freq.values())
    return freq


def _extract_process_key(record: ParsedRecord, fmt: str) -> str | None:
    """Extract a process/command identifier from a record."""
    f = record.fields
    if fmt == "windows_event_security" and f.get("EventID") == 4688:
        return f.get("NewProcessName", "")
    if fmt in {"bash_history", "zsh_history"}:
        cmd = f.get("command", "")
        return cmd.split()[0] if cmd else None
    if fmt == "ecar" and f.get("object") == "PROCESS":
        return f.get("image_path", "")
    if fmt == "windows_event_sysmon" and f.get("EventID") == 1:
        return f.get("Image", "")
    return None


def _is_off_hours(
    record: ParsedRecord,
    persona_hours: dict[str, Persona],
    scenario_tz=None,
    principals: ScenarioPrincipals | None = None,
) -> bool:
    """Check if event is in deep off-hours for the user.

    Only flags events during truly unusual hours (midnight-5am local) for users
    whose persona doesn't include those hours. Events just outside normal work
    hours (e.g., 6-8am, 6-10pm) are common in real environments and not anomalous.

    Converts timestamp to scenario timezone since persona work hours are in local time.
    """
    if not record.timestamp:
        return False
    user = _extract_username(record, principals)
    if not user or user not in persona_hours:
        return False
    persona = persona_hours[user]
    parsed = persona.effective_work_hours or {}
    if not parsed.get("hours"):
        return False
    ts = record.timestamp
    if scenario_tz is not None:
        ts = ts.replace(tzinfo=scenario_tz) if ts.tzinfo is None else ts.astimezone(scenario_tz)
    if persona.work_timezone:
        ts = ts.astimezone(ZoneInfo(persona.work_timezone))
    local_hour = ts.hour
    # Only flag deep off-hours (midnight-5am) not covered by work hours
    deep_off_hours = {0, 1, 2, 3, 4, 5}
    return local_hour in deep_off_hours and not persona.shift_active_at(ts)


def _is_failed_operation(
    record: ParsedRecord,
    fmt: str,
    failed_logon_bursts: set[tuple[str, int]] | None = None,
) -> bool:
    """Check if event represents a failed operation.

    For Windows 4625, only flags events that are part of a burst (3+ in 10 min).
    Isolated failed logons are normal noise, not anomalous.
    """
    f = record.fields
    if fmt == "windows_event_security":
        eid = f.get("EventID")
        if eid == 4625 and failed_logon_bursts and record.timestamp:
            user = f.get("TargetUserName", "")
            if user and user != "-":
                bucket = int(record.timestamp.timestamp()) // 600
                return (user.lower(), bucket) in failed_logon_bursts
        return False
    if fmt == "web_access":
        code = f.get("status_code")
        return isinstance(code, int) and code in _FAILED_HTTP_CODES
    if fmt == "proxy_access":
        return _proxy_outcome(record) in {
            "policy_denial",
            "gateway_failure",
            "tunnel_failure",
            "origin_failure",
            "unattributed_failure",
        }
    if fmt == "syslog":
        msg = f.get("message", "").lower()
        return any(pattern in msg for pattern in _FAILED_SYSLOG_PATTERNS)
    return False


def _is_rare_process(
    record: ParsedRecord,
    fmt: str,
    process_freq: Counter,
) -> bool:
    """Check if event involves a rarely-seen process/command."""
    proc = _extract_process_key(record, fmt)
    if not proc or not process_freq:
        return False

    # Bottom 3% by frequency = rare
    total_procs = getattr(process_freq, "evaluation_total", None)
    if total_procs is None:
        total_procs = sum(process_freq.values())
    if total_procs == 0:
        return False

    threshold = max(1, total_procs * 0.03 / len(process_freq))
    return process_freq[proc] <= threshold


def _is_unexpected_port(
    record: ParsedRecord,
    fmt: str,
    service_ports: set[int],
) -> bool:
    """Check if connection goes to a port not associated with declared services."""
    if fmt != "zeek_conn":
        return False

    resp_port = record.fields.get("id.resp_p")
    if not isinstance(resp_port, int):
        return False

    # Common always-expected ports
    if resp_port in _COMMON_APP_PORTS or resp_port in service_ports:
        return False

    # Only well-known ports (1-1023) not in known sets are suspicious.
    # Registered/high ports are common for legitimate applications.
    if resp_port <= 1023:
        return True
    return False
