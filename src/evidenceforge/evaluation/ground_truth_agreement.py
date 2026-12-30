"""Independent source expectation and native-record verification for schema-v5 truth."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import random
import re
from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict, defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from email.utils import getaddresses
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

import pytz
from pydantic import BaseModel, ConfigDict, Field

from evidenceforge.config.observation_profiles import get_observation_profile
from evidenceforge.events.evidence_projection import (
    NativeEvidenceRequirement,
    candidate_formats,
    file_analyzer_visible,
    host_routes,
    native_requirements,
    projection_phase,
    required_capabilities,
    source_event_contracts,
)
from evidenceforge.events.evidence_requirements import AUTHORED_SMB_EVIDENCE
from evidenceforge.events.evidence_source_rules import (
    ecar_file_object_id,
    endpoint_local_destination_ip,
    semantic_source_admission,
)
from evidenceforge.events.ground_truth import GroundTruthDocument
from evidenceforge.events.ground_truth_occurrence import (
    BASELINE_EVIDENCE_ID,
    GroundTruthNatView,
    GroundTruthOccurrence,
    GroundTruthSourceExpectation,
    SensorIdentifierEncoding,
    read_ground_truth_occurrences,
)
from evidenceforge.events.proxy import proxy_tunnel_id
from evidenceforge.events.sensor_routes import SensorRoutes, appliance, sensor_id
from evidenceforge.events.source_catalog import DEFAULT_SOURCE_CATALOG, SourceOwnerKind
from evidenceforge.generation.activity.timing_profiles import load_timing_profiles
from evidenceforge.generation.collection_deployment import SourceInstanceDeployment
from evidenceforge.generation.intent_ledger import AuthoredIntentLedger
from evidenceforge.generation.source_deployment_compiler import compile_scenario_source_deployment
from evidenceforge.models import Scenario
from evidenceforge.models.exceptions import EvaluationError, EvidenceForgeError
from evidenceforge.models.scenario import (
    BeaconEventSpec,
    ConnectionEventSpec,
    EmailDistributionGroup,
    EmailMessageEventSpec,
    NetworkConfig,
    NetworkSensor,
    System,
)
from evidenceforge.output_targets import read_output_target_marker
from evidenceforge.source_families import SOURCE_FORMATS
from evidenceforge.utils.rng import generation_seed_scope

from ._shared import NATIVE_HOST_FIELDS
from .dns_answers import dns_answer_values
from .finding_samples import FindingSamples
from .parsers import ParsedRecord, RecordCorpus
from .pivot_fields import PROCESS_ACCOUNT_PIVOTS, PivotFields, pivot_namespace
from .process_commands import process_commands_agree
from .record_assignment import Candidate, Claim, assign_records
from .routed_placement import RoutedPlacement, translation_candidates
from .storage import (
    SpillGroups,
    SpillSequence,
    append_group,
    bounded_groups,
    bounded_list,
    bounded_map,
    bounded_set,
    current_workspace,
    record_identity,
)

# Protocol logs that carry a native Zeek connection tuple. files.log and
# certificate analyzers have separate, non-transport identity contracts.
_ZEEK_PROTOCOL_TUPLES = frozenset(
    {
        "zeek_http",
        "zeek_ssl",
        "zeek_dns",
        "zeek_smtp",
        "zeek_ntp",
        "zeek_weird",
        "zeek_smb_mapping",
        "zeek_smb_files",
    }
)
_ZEEK_ENDPOINTS = {
    "src_ip": "id.orig_h",
    "dst_ip": "id.resp_h",
    "src_port": "id.orig_p",
    "dst_port": "id.resp_p",
}
_PORT_INDEX_FORMATS = frozenset({"cisco_asa", "ecar"})


class ActionAgreement(BaseModel):
    """One equally weighted authored action, regardless of source fan-out."""

    model_config = ConfigDict(extra="forbid")
    intent_id: str
    storyline_id: str
    correct: int = 0
    incorrect: int = 0
    expected_absences: int = 0
    coverage_gaps: int = 0
    occurrences: int = 0
    found: int = 0
    fact_checks: int = 0
    fact_errors: int = 0
    timing_checks: int = 0
    timing_errors: int = 0
    policy_checks: int = 0
    policy_only_checks: int = 0
    score: float = 100.0
    zero_check_reason: str | None = None


class GroundTruthAgreementResult(BaseModel):
    """Bounded diagnostics plus complete counts for every authored action."""

    model_config = ConfigDict(extra="forbid")
    score: float
    actions: list[ActionAgreement]
    findings: list[dict] = Field(default_factory=list)
    failure_counts: dict[str, int] = Field(default_factory=dict)
    correct: int = 0
    incorrect: int = 0
    expected_absences: int = 0
    coverage_gaps: int = 0
    total_findings: int = 0
    displayed_findings: int = 0
    findings_truncated: bool = False
    verification_limitations: list[str] = Field(default_factory=list)
    uncertain_http_intents: list[str] = Field(default_factory=list)


class _RecordIndex:
    def __init__(self, records: RecordCorpus, scenario: Scenario) -> None:
        self.aliases: dict[str, str] = {}
        domain = scenario.environment.domain or next(
            (
                user.email.split("@", 1)[1]
                for user in scenario.environment.users
                if user.email and "@" in user.email and "." in user.email.split("@", 1)[1]
            ),
            "corp.local",
        )
        original_hosts = {
            host.hostname.casefold(): host.hostname for host in scenario.environment.systems
        }
        for host in scenario.environment.systems:
            name = host.hostname.casefold()
            self.aliases[name] = name
            self.aliases[f"{name}.{domain}".casefold()] = name
        network = scenario.environment.network
        self.routes = SensorRoutes(network.sensors if network else [], for_evaluation=True)
        for key, sensor in self.routes.by_key.items():
            original_hosts[key] = sensor.hostname or sensor.name
        # Count per configured path and format, including rows outside authored
        # occurrences. The parser collapses all unknown paths to one sentinel.
        self.capture_counts: Counter[tuple[str, str]] = Counter()
        self.unconfigured_pat: Counter[str] = Counter()
        self._pat_owners: dict[tuple[str, str], set[str]] = {}
        self.times = {}
        self.timestamps = bounded_map()
        self._scenario = scenario
        self._original_hosts = original_hosts
        workspace = current_workspace()
        buckets = SpillGroups(workspace, ordered=True) if workspace else defaultdict(list)
        self.ids = bounded_groups()
        self.buckets = buckets
        for fmt, items in records.items():
            for record in items:
                self.add(fmt, record)
        if workspace is not None:
            self.buckets = buckets
            self.times = None
        else:
            self.buckets = {
                key: sorted(items, key=lambda r: self.time(r).timestamp() if self.time(r) else 0)
                for key, items in buckets.items()
            }
            self.times = {
                key: [self.time(r).timestamp() if self.time(r) else 0 for r in items]
                for key, items in self.buckets.items()
            }

    def add(self, fmt: str, record: ParsedRecord) -> None:
        """Index one independently validated source record during ingestion."""
        if record.parse_errors:
            return
        host = self.host(
            record.source_host
            or record.source_instance
            or str(record.fields.get("hostname") or record.fields.get("Computer") or "")
        )
        if SOURCE_FORMATS.get(fmt, ("", ""))[1] == "sensor" and record.source_instance:
            host = record.source_instance.casefold()
            self.capture_counts[host, fmt] += 1
            if (
                fmt == "cisco_asa"
                and record.fields.get("msg_id") in {305011, 305012}
                and record.fields.get("nat_type") == "dynamic"
            ):
                self._check_pat_owner(host, record.fields)
        sort_time = 0.0
        if record.timestamp is not None:
            timestamp = record.timestamp
            if timestamp.tzinfo is None:
                from evidenceforge.utils.time import get_system_timezone

                zone = pytz.timezone(
                    get_system_timezone(
                        self._original_hosts.get(host, host), self._scenario.environment
                    )
                )
                timestamp = zone.localize(timestamp)
            timestamp = timestamp.astimezone(UTC)
            sort_time = timestamp.timestamp()
            if current_workspace() is None:
                self.timestamps[record_identity(record)] = timestamp
        append_group(self.buckets, (fmt, host), record, sort=sort_time)
        if fmt == "proxy_access" and record.fields.get("method") == "CONNECT":
            if tunnel := record.fields.get("tunnel_id"):
                append_group(self.ids, (fmt, host, "tunnel_id", tunnel), record, sort=sort_time)
        if (port := _selector_source_port(fmt, record.fields)) is not None:
            append_group(self.buckets, (fmt, host, port), record, sort=sort_time)
        for field in ("uid", "fuid", "objectID", "execution_id", "logon_id", "ppid", "pid"):
            if record.fields.get(field):
                append_group(
                    self.ids,
                    (fmt, host, field, str(record.fields[field])),
                    record,
                    sort=sort_time,
                )

    def _check_pat_owner(self, host: str, fields: dict) -> None:
        """Check native translation rows even when no authored action selects them."""
        sensor = self.routes.by_key.get(host)
        config = self._scenario.environment.network
        if sensor is None or config is None:
            return
        real, mapped = fields.get("real_ip"), fields.get("mapped_ip")
        if not real or not mapped:
            self.unconfigured_pat[host] += 1
            return
        key = (real, mapped)
        if key not in self._pat_owners:
            if len(self._pat_owners) >= 1024:
                self._pat_owners.clear()
            try:
                source = ipaddress.ip_address(real)
            except ValueError:
                self.unconfigured_pat[host] += 1
                return
            self._pat_owners[key] = translation_candidates(
                config,
                source,
                _segments(self._scenario, real),
                mapped,
                nat_type="dynamic_pat",
            )
        if sensor.name not in self._pat_owners[key]:
            self.unconfigured_pat[host] += 1

    def host(self, value: str) -> str:
        return self.aliases.get(value.casefold(), value.casefold())

    def time(self, record: ParsedRecord) -> datetime | None:
        """Return an independently normalized source timestamp without mutating input."""
        if self.times is not None:
            return self.timestamps.get(record_identity(record))
        timestamp = record.timestamp
        if timestamp is None:
            return None
        if timestamp.tzinfo is None:
            from evidenceforge.utils.time import get_system_timezone

            host = self.host(
                record.source_host
                or record.source_instance
                or str(record.fields.get("hostname") or record.fields.get("Computer") or "")
            )
            zone = pytz.timezone(
                get_system_timezone(
                    self._original_hosts.get(host, host), self._scenario.environment
                )
            )
            timestamp = zone.localize(timestamp)
        return timestamp.astimezone(UTC)

    def identity_at(
        self, fmt: str, host: str, field: str, value: str, at: datetime
    ) -> Sequence[ParsedRecord]:
        """Find timing witnesses without scanning a process's complete lifetime."""
        records = self.ids.get((fmt, host, field, value), ())
        if isinstance(records, SpillSequence):
            return records.in_range(at.timestamp() - 0.001, at.timestamp() + 0.001)
        return records

    @staticmethod
    def anchor(
        row: GroundTruthOccurrence,
        expectation: GroundTruthSourceExpectation,
        timing: str,
        selector: dict | None = None,
    ) -> datetime:
        """Resolve source-native lifecycle timing from its frozen receipt."""
        if (
            selector
            and selector.get("EventID") == 22
            and expectation.format == "windows_event_sysmon"
            and expectation.identifiers.get("sysmon_dns_render_time")
        ):
            return datetime.fromisoformat(expectation.identifiers["sysmon_dns_render_time"])
        if (
            selector
            and selector.get("object") == "FILE"
            and expectation.format == "ecar"
            and expectation.role == "source_endpoint"
            and row.facts.get("smb")
            and (render_time := expectation.identifiers.get("ecar_smb_client_file_time"))
        ):
            return datetime.fromisoformat(render_time)
        anchor = expectation.expected_time or row.time
        proxy = row.facts.get("proxy") or {}
        if expectation.format == "proxy_access" and selector and proxy:
            if selector.get("method") == "CONNECT" and proxy.get("method") != "CONNECT":
                if setup_at := _proxy_clock(proxy.get("setup_at")):
                    return setup_at
            elif request_at := _proxy_clock(proxy.get("request_at")):
                return request_at
        view = row.source_views.get(expectation.source_instance)
        if (
            timing == "transport_close"
            and view is not None
            and view.firewall_teardown_time is not None
        ):
            return view.firewall_teardown_time + (anchor - (view.start_time or row.time))
        return anchor

    def candidates(
        self,
        row: GroundTruthOccurrence,
        expectation: GroundTruthSourceExpectation,
        selector: dict,
        timing: str,
        *,
        source_port: int | None = None,
        output_target: str = "default",
    ) -> Sequence[ParsedRecord]:
        """Return the original time window or its exact source-port subset."""
        fmt = expectation.format
        host = self.routes.keys.get(expectation.source_instance, self.host(expectation.source_host))
        for context in (row.facts.get("src_host"), row.facts.get("dst_host")):
            if (
                isinstance(context, dict)
                and self.host(str(context.get("hostname") or "")) == host
                and context.get("fqdn")
            ):
                self.aliases[str(context["fqdn"]).casefold()] = host
        for field in ("uid", "fuid"):
            if selector.get(field):
                return self.ids.get((fmt, host, field, str(selector[field])), [])
        if (
            fmt == "proxy_access"
            and selector.get("method") == "CONNECT"
            and selector.get("tunnel_id")
        ):
            return self.ids.get((fmt, host, "tunnel_id", selector["tunnel_id"]), ())
        anchor = self.anchor(row, expectation, timing, selector)
        tolerance = (
            0.001
            if fmt == "windows_event_sysmon" and selector.get("EventID") == 22
            else expectation.timing_tolerance_seconds
        )
        start = anchor.timestamp() - tolerance
        end = anchor.timestamp() + tolerance
        quantum = (
            source_event_contracts()
            .get("native_identity_clock_microseconds", {})
            .get(row.kind, {})
            .get(fmt)
        )
        if fmt in {"bash_history", "zsh_history", "web_access", "proxy_access"}:
            quantum = 1_000_000
        if (
            fmt == "proxy_access"
            and output_target == "splunk"
            and (row.facts.get("proxy") or {}).get("access_version") == 2
        ):
            quantum = 1
        security_point = (
            fmt == "windows_event_security"
            and row.kind in {"ntlm_validation", "kerberos_service"}
            and timing == "point"
        )
        ecar_client_file = bool(
            fmt == "ecar"
            and timing == "point"
            and selector.get("object") == "FILE"
            and expectation.role == "source_endpoint"
            and row.facts.get("smb")
            and expectation.identifiers.get("ecar_smb_client_file_time")
        )
        if security_point:
            # A legacy Snare row can identify only the second. Modern Snare and
            # Windows XML retain the exact native time of the authentication audit.
            start = anchor.replace(microsecond=0).timestamp()
            end = start + 1
        elif ecar_client_file:
            tick = int(anchor.timestamp() * 1000)
            start, end = tick / 1000, (tick + 1) / 1000
        elif quantum and timing == "point":
            start = (round(anchor.timestamp() * 1_000_000) // quantum) * quantum / 1_000_000
            end = ((round(anchor.timestamp() * 1_000_000) // quantum) + 1) * quantum / 1_000_000
            proxy = row.facts.get("proxy") or {}
            if (
                fmt == "proxy_access"
                and selector.get("method") == "CONNECT"
                and proxy.get("method") != "CONNECT"
                and not proxy.get("access_version")
            ):
                # Earlier ledgers stored only the request clock. The physical
                # setup must occur between transport open and the child request.
                network = row.facts.get("network") or {}
                opened = (
                    datetime.fromisoformat(network["started_at"])
                    if network.get("started_at")
                    else row.time
                )
                start = min(start, opened.replace(microsecond=0).timestamp())
        if timing == "interval":
            network = row.facts.get("network") or {}
            if network.get("closed_at"):
                end = max(end, datetime.fromisoformat(network["closed_at"]).timestamp() + 2)
            if fmt == "cisco_asa" and selector.get("msg_id") == 305012:
                # UDP idle expiry can be much later than the canonical last packet.
                for view in row.source_views.values():
                    if view.firewall_teardown_time is not None and view.firewall_teardown_observed:
                        end = max(end, view.firewall_teardown_time.timestamp() + tolerance)
        key = (fmt, host) if source_port is None else (fmt, host, source_port)
        items = self.buckets.get(key, [])
        exclusive = ecar_client_file or bool(quantum and timing == "point")
        if isinstance(items, SpillSequence):
            candidates = items.in_range(start, end, exclusive_upper=exclusive)
        elif self.times is not None:
            times = self.times.get(key, [])
            upper = bisect_left(times, end) if exclusive else bisect_right(times, end)
            candidates = items[bisect_left(times, start) : upper]
        else:
            return []
        if security_point:
            return [
                record
                for record in candidates
                if self.time(record) == anchor
                or (
                    record.fields.get("SnareTimeCreated")
                    and not record.fields.get("ProjectionVersion")
                    and self.time(record) == anchor.replace(microsecond=0)
                )
            ]
        return candidates


def _normalize_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def _short_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    workspace = current_workspace()
    limit = min(4096, workspace.memory_bytes // 4096) if workspace else 0
    if not limit:
        return _normalize_ip(value)
    cache = workspace.shared.setdefault("ip_normalization", OrderedDict())
    if value in cache:
        cache.move_to_end(value)
        return cache[value]
    result = _normalize_ip(value)
    cache[value] = result
    if len(cache) > limit:
        cache.popitem(last=False)
    return result


def _integer_field(value: object) -> int | None:
    if type(value) is int:
        return value
    if value is None:
        return None
    try:
        text = str(value)
        return int(text, 16 if text.lower().startswith("0x") else 10)
    except (TypeError, ValueError):
        return None


def _selector_source_port(fmt: str, selector: dict) -> int | None:
    if fmt not in _PORT_INDEX_FORMATS:
        return None
    # Translation messages use the real port. Index them too so an interval
    # check on a long-lived flow need not scan every row on the appliance.
    field = (
        "real_port"
        if fmt == "cisco_asa" and selector.get("msg_id") in {305011, 305012}
        else "src_port"
    )
    return _integer_field(selector.get(field))


def _equal(actual: object, expected: object, key: str) -> bool:
    if isinstance(expected, bool):
        if isinstance(actual, bool):
            return actual is expected
        if isinstance(actual, str) and actual.casefold() in {"true", "false", "t", "f"}:
            return (actual.casefold() in {"true", "t"}) is expected
        return False
    if isinstance(actual, str) and isinstance(expected, str) and actual == expected:
        return True
    if key.casefold() in {"sha256", "sha1", "md5", "fingerprint"}:
        return str(actual).casefold() == str(expected).casefold()
    if key.endswith("destination.new_path") and isinstance(actual, dict):
        actual = str(
            PurePosixPath(actual.get("dir", {}).get("path", "")) / actual.get("filename", "")
        )
    if (
        key == "TargetObject"
        and isinstance(expected, str)
        and expected.startswith("HKCU\\")
        and isinstance(actual, str)
        and actual.startswith("HKU\\")
    ):
        return actual.split("\\", 2)[-1].casefold() == expected.removeprefix("HKCU\\").casefold()
    if key == "QueryResults" and isinstance(actual, str) and isinstance(expected, list):
        actual = [item for item in actual.rstrip(";").split(";") if item and item != "-"]
    if isinstance(expected, list):
        return (
            sorted(str(x) for x in (actual or [])) == sorted(str(x) for x in expected)
            if isinstance(actual, (list, tuple)) or not actual
            else False
        )
    if isinstance(expected, int):
        return _integer_field(actual) == expected
    if any(part in key.lower() for part in ("ip", "address", "orig_h", "resp_h")):
        a_text, b_text = str(actual), str(expected)
        a = _short_ip(a_text) if len(a_text) <= 128 else _normalize_ip(a_text)
        b = _short_ip(b_text) if len(b_text) <= 128 else _normalize_ip(b_text)
        if a is not None and b is not None:
            return a == b
    if "UserName" in key or key in {"principal", "User"}:
        return (
            str(actual).rsplit("\\", 1)[-1].casefold()
            == str(expected).rsplit("\\", 1)[-1].casefold()
        )
    if key.endswith("LogonId"):
        return str(actual).lower().lstrip("0") == str(expected).lower().lstrip("0")
    return actual == expected


def _field_value(fields: dict, path: str) -> object:
    if path in fields:
        return fields[path]
    result: object = fields
    for part in path.split("."):
        if isinstance(result, dict):
            result = result.get(part)
        elif isinstance(result, (list, tuple)) and part.isdigit() and int(part) < len(result):
            result = result[int(part)]
        else:
            return None
    return result


def _fields_match(record: ParsedRecord, fields: dict, *, native_dns_answers: bool = False) -> bool:
    def matches(alias: str, expected: object) -> bool:
        actual = _field_value(record.fields, alias)
        if alias == "answers" and not native_dns_answers:
            actual = dns_answer_values(record, actual)
        if (
            alias == "objectID"
            and record.source_format == "ecar"
            and record.fields.get("object") == "FILE"
            and isinstance(actual, str)
            and isinstance(expected, str)
        ):
            # Earlier bundles published canonical file keys directly.
            return ecar_file_object_id(actual) == ecar_file_object_id(expected)
        return _equal(actual, expected, alias)

    return all(
        any(matches(alias, expected) for alias in key.split("|"))
        for key, expected in fields.items()
    )


def _collect_pivot_fields(
    pivots: PivotFields,
    step: str,
    occurrence: GroundTruthOccurrence,
    source: GroundTruthSourceExpectation,
    requirement: NativeEvidenceRequirement,
    records: Sequence[ParsedRecord],
    matched: Sequence[ParsedRecord],
    index: _RecordIndex,
) -> None:
    """Retain promised and witnessed field values, including when no evidence matched."""
    prefix = (step, source.source_host, source.format)
    host_field = NATIVE_HOST_FIELDS.get(source.format)
    if host_field:
        key = (*prefix, host_field, source.source_host)
        if not pivots.get(key):
            pivots[key] = any(
                index.host(str(record.fields.get(host_field) or ""))
                == index.host(source.source_host)
                for record in records
            )
    route = PROCESS_ACCOUNT_PIVOTS.get(source.format)
    if source.format == "proxy_access":
        proxy = occurrence.facts.get("proxy") or {}
        if not proxy.get("access_version"):
            # Older receipts omitted the principal. A bound native row can still
            # witness an authored actor, without promising an unobserved account.
            for record in matched:
                principal = record.fields.get("username")
                if principal and principal != "-":
                    pivots[(*prefix, "username", str(principal))] = True
        for field in ("client_ip", "host", "username"):
            expected = requirement.required.get(field) or proxy.get(field)
            if not expected or expected == "-":
                continue
            key = (*prefix, field, str(expected))
            if not pivots.get(key):
                pivots[key] = any(_fields_match(record, {field: expected}) for record in matched)
    if (
        route
        and occurrence.kind in {"process_create", "system_process_create"}
        and route.applies_to(requirement.selector)
    ):
        account = (occurrence.facts.get("process") or {}).get("username")
        if isinstance(account, str) and account not in {"", "-"}:
            key = (*prefix, route.field, account)
            if not pivots.get(key):
                pivots[key] = route.witnessed((record.fields for record in matched), account)
    for aliases, expected in (requirement.selector | requirement.required).items():
        if source.format == "proxy_access" and aliases in {"client_ip", "host", "username"}:
            continue
        values = expected if isinstance(expected, list) else [expected]
        for field in aliases.split("|"):
            if not pivot_namespace(source.format, field):
                continue
            for value in values:
                if not isinstance(value, str) or value in {"", "-"}:
                    continue
                key = (*prefix, field, value)
                if pivots.get(key):
                    continue
                pivots[key] = False
                for record in records:
                    native = _field_value(record.fields, field)
                    actual_values = native if isinstance(native, list) else [native]
                    if any(_equal(actual, value, field) for actual in actual_values):
                        pivots[key] = True
                        break


def _has_authored_http(spec: object) -> bool:
    return isinstance(spec, (ConnectionEventSpec, BeaconEventSpec)) and bool(
        spec.method
        or spec.uri
        or spec.status_code is not None
        or getattr(spec, "http_sequence", ())
    )


def _authored_http_error(
    spec: ConnectionEventSpec | BeaconEventSpec,
    http: dict,
    ordinal: int,
    proxied: bool,
    system: System | None,
    prevented: bool,
) -> str | None:
    """Verify the logical request on its client leg before checking native evidence."""
    sequence = spec.http_sequence if isinstance(spec, BeaconEventSpec) else ()
    entry = sequence[ordinal % len(sequence)] if sequence else None
    method = (entry.method if entry else None) or spec.method
    if proxied and http.get("method") == "CONNECT" and method != "CONNECT":
        # An opaque tunnel does not expose an application request or origin status.
        return None
    uri = (entry.uri if entry else None) or spec.uri
    if uri and "{" in uri and isinstance(spec, BeaconEventSpec) and system:
        from evidenceforge.generation.engine.storyline_helpers.periodic import (
            _render_beacon_template,
        )

        uri = _render_beacon_template(uri, spec=spec, system=system, tick_index=ordinal)
    expected_status = (
        entry.status_code if entry and entry.status_code is not None else spec.status_code
    )
    actual = http.get("url" if proxied else "uri") or ""
    if "://" in actual:
        parts = urlsplit(actual)
        actual = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    if (method and method != http.get("method")) or (uri and uri.partition("#")[0] != actual):
        return "authored_http_request_disagreement"
    if (
        proxied
        and prevented
        and http.get("cache_result") in {"DENIED", "AUTH_REQUIRED", "GATEWAY_ERROR"}
    ):
        return None
    if expected_status is not None and http.get("status_code") != expected_status:
        return "authored_http_status_disagreement"
    return None


def _proxy_time_matches(
    actual: datetime | None,
    anchor: datetime,
    facts: dict,
    selector: dict,
    output_target: str,
) -> bool:
    if actual is None:
        return False
    proxy = facts.get("proxy") or {}
    setup = selector.get("method") == "CONNECT" and proxy.get("method") != "CONNECT"
    earliest = anchor
    if setup and not proxy.get("setup_at"):
        if proxy.get("access_phase") == "reused_request":
            # The reused request carries a logical start, not the first child's
            # open time. The native tunnel ID identifies the physical setup.
            request = _proxy_clock(proxy.get("request_at")) or anchor
            return actual <= request
        network = facts.get("network") or {}
        if opened := _proxy_clock(network.get("started_at")):
            earliest = min(anchor, opened)
        if request_at := _proxy_clock(proxy.get("request_at")):
            anchor = request_at
    if output_target != "splunk":
        earliest = earliest.replace(microsecond=0)
        anchor = anchor.replace(microsecond=0)
    return earliest <= actual <= anchor


def _proxy_clock(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        clock = datetime.fromisoformat(value)
    except ValueError:
        return None
    return clock if clock.tzinfo else None


def _valid_proxy_receipt(facts: dict) -> bool:
    """Cross-check new projection facts against the captured physical transport."""
    proxy = facts.get("proxy") or {}
    if "access_version" not in proxy:
        return True
    phase = proxy.get("access_phase")
    if proxy["access_version"] != 2 or phase not in {
        "connect",
        "forward",
        "setup_and_request",
        "reused_request",
    }:
        return False
    network = facts.get("network") or {}
    inspected = proxy.get("method") != "CONNECT" and (
        str(proxy.get("url", "")).lower().startswith("https://") or network.get("dst_port") == 443
    )
    if (phase == "connect") != (proxy.get("method") == "CONNECT") or inspected != (
        phase in {"setup_and_request", "reused_request"}
    ):
        return False
    tunnel = proxy.get("tunnel_id")
    if bool(tunnel) != inspected or (
        tunnel
        and network.get("zeek_uid")
        and tunnel != proxy_tunnel_id(proxy.get("proxy_fqdn", ""), network["zeek_uid"])
    ):
        return False
    request, setup = _proxy_clock(proxy.get("request_at")), _proxy_clock(proxy.get("setup_at"))
    if ("request_at" in proxy and request is None) or ("setup_at" in proxy and setup is None):
        return False
    if setup is not None and (
        request is None or setup > request or phase not in {"connect", "setup_and_request"}
    ):
        return False
    return phase != "forward" or proxy.get("tunnel_status_code") is None


def _exclusive_web_request(
    source: GroundTruthSourceExpectation, requirement: NativeEvidenceRequirement
) -> bool:
    return (
        source.format in {"web_access", "proxy_access"}
        and not (
            source.format == "proxy_access"
            and "tunnel_id" in requirement.selector
            and requirement.selector.get("method") == "CONNECT"
        )
        and source.expected == requirement.expected == "present"
        and requirement.timing == "point"
        and requirement.minimum == requirement.maximum == 1
    )


def _proxy_setup_key(
    facts: dict, source: GroundTruthSourceExpectation, requirement: NativeEvidenceRequirement
) -> tuple[str, str] | None:
    """Identify the physical setup even when the export omits the tunnel ID."""
    proxy = facts.get("proxy") or {}
    if (
        source.format != "proxy_access"
        or source.expected != "present"
        or requirement.selector.get("method") != "CONNECT"
        or proxy.get("method") == "CONNECT"
    ):
        return None
    identifier = proxy.get("tunnel_id") or (facts.get("network") or {}).get("zeek_uid")
    return (source.source_instance, identifier) if identifier else None


def _web_fact_errors(
    record: ParsedRecord, requirement: NativeEvidenceRequirement, facts: dict
) -> int:
    errors = sum(
        not _fields_match(record, {key: value}) for key, value in requirement.required.items()
    )
    body_size = (facts.get("http") or {}).get("response_body_len")
    if (
        record.source_format == "web_access"
        and body_size is not None
        and record.fields.get("bytes_sent") is not None
    ):
        errors += not _fields_match(record, {"bytes_sent": body_size})
    if record.source_format == "proxy_access":
        proxy = facts.get("proxy") or {}
        body_size = proxy.get("response_body_bytes")
        status = proxy.get("status_code") or 0
        if body_size is not None and requirement.selector.get("method") == proxy.get("method"):
            if (
                proxy.get("method") == "HEAD"
                or status in {204, 205, 304}
                or 100 <= status < 200
                or proxy.get("method") == "CONNECT"
                and status < 400
            ):
                errors += record.fields.get("sc_bytes", 0) != 0
            elif body_size > 0:
                errors += not _fields_match(record, {"sc_bytes": body_size})
    return errors + sum(value not in record.raw for value in requirement.contains)


def _operation_selector(
    selector: dict,
    required: dict,
    fmt: str,
    facts: dict | None = None,
    seed: int = 42,
    role: str | None = None,
    *,
    legacy_windows_smb_handles: bool = False,
) -> dict:
    """Refine broad native selectors using occurrence identity fields."""
    refined = dict(selector)
    if fmt == "ecar" and selector.get("object") == "FILE" and required.get("file_path"):
        refined["file_path"] = required["file_path"]
        smb = (facts or {}).get("smb") or {}
        file_id = smb.get("local_file_id") if role == "source_endpoint" else smb.get("file_id")
        if file_id:
            refined["objectID"] = file_id
    if fmt == "windows_event_security" and selector.get("EventID") in {5145, 4656, 4663}:
        for key in ("ObjectName", "RelativeTargetName"):
            if key in required:
                refined[key] = required[key]
    if fmt == "windows_event_security" and selector.get("EventID") in {4656, 4663, 4658}:
        smb = (facts or {}).get("smb") or {}
        if smb.get("handle_id") or smb.get("tree_id"):
            from evidenceforge.events.evidence_source_rules import windows_smb_handle_id

            refined["HandleId"] = windows_smb_handle_id(
                smb, seed, legacy_unaligned=legacy_windows_smb_handles
            )
    if fmt == "windows_event_security" and selector.get("EventID") == 4769:
        kerberos = (facts or {}).get("kerberos") or {}
        if address := kerberos.get("source_ip"):
            refined["IpAddress"] = address
            refined["IpPort"] = "-" if address == "-" else kerberos.get("source_port") or 0
        if service := kerberos.get("service_account_name") or kerberos.get("service_name"):
            refined["ServiceName"] = service
    return refined


def _email_recipients_match(
    spec: EmailMessageEventSpec, email: dict, groups: list[EmailDistributionGroup]
) -> bool:
    """Check requested headers separately from independently expanded mailboxes."""
    requested: set[str] = set()
    for channel in ("to", "cc", "bcc"):
        expected = {address.casefold() for address in getattr(spec, channel)}
        actual = {address.casefold() for _, address in getaddresses(email.get(channel, []))}
        if actual != expected:
            return False
        requested.update(expected)
    memberships = {
        group.address.casefold(): {member.casefold() for member in group.members}
        for group in groups
    }
    expanded: set[str] = set()
    for address in requested:
        expanded.update(memberships.get(address, {address}))
    return expanded == {address.casefold() for address in email.get("expanded_rcptto", [])}


def _bounded_facts(fields: dict) -> dict:
    """Bound examples by field count and value length as well as example count."""
    result = {}
    for key, value in list(fields.items())[:20]:
        encoded = json.dumps(value, default=str)
        result[key] = value if len(encoded) <= 512 else encoded[:512] + "…"
    return result


def _timing_details(value: object) -> dict:
    """Keep every bounded dependency visible without retaining arbitrary payloads."""
    if not isinstance(value, dict):
        return {"invalid_value": str(value)[:512]} if value is not None else {}
    result = _bounded_facts(value)
    anchors = value.get("anchors")
    if isinstance(anchors, list):
        result["anchor_count"] = len(anchors)
        result["anchors_truncated"] = len(anchors) > 8
        result["anchors"] = [
            _bounded_facts(anchor) if isinstance(anchor, dict) else str(anchor)[:512]
            for anchor in anchors[:8]
        ]
    return result


_ROUTED_PLACEMENTS: dict[int, tuple[Scenario, RoutedPlacement]] = {}


def _routed_placement(scenario: Scenario) -> RoutedPlacement:
    """Build the independent routed placement model once per evaluated scenario."""
    cached = _ROUTED_PLACEMENTS.get(id(scenario))
    if cached is None or cached[0] is not scenario:
        assert scenario.environment.network is not None
        placement = RoutedPlacement(
            scenario.environment.network, list(scenario.environment.systems)
        )
        _ROUTED_PLACEMENTS.clear()
        _ROUTED_PLACEMENTS[id(scenario)] = (scenario, placement)
        return placement
    return cached[1]


def _segments(scenario: Scenario, ip: str) -> set[str]:
    config = scenario.environment.network
    assert config is not None
    for item in config.sensors:
        for rule in item.nat_rules:
            if rule.type == "static" and rule.mapped_ip == ip and rule.real_ip:
                ip = rule.real_ip
                break
    explicit = {
        seg.name
        for seg in config.segments
        for host in scenario.environment.systems
        if host.ip == ip and host.hostname in seg.systems
    }
    if explicit:
        return explicit
    return {
        seg.name
        for seg in config.segments
        if ipaddress.ip_address(ip) in ipaddress.ip_network(seg.cidr, strict=False)
    }


def _sensor_visible(
    scenario: Scenario, source_host: str | NetworkSensor, facts: dict, *, denied: bool
) -> bool:
    """Verify placement without invoking the generator's runtime routing.

    Authored routing uses the evaluator's own routed model; other networks use the declared
    segment rules below.
    """
    config = scenario.environment.network
    network = facts.get("network") or {}
    if config is None or not network or facts.get("local_only"):
        return False
    sensor = (
        source_host
        if isinstance(source_host, NetworkSensor)
        else next((s for s in config.sensors if s.name.casefold() == source_host.casefold()), None)
    )
    if sensor is None:
        return False
    if config.routing is not None and not (facts.get("dhcp") and network.get("link_local")):
        placement = _routed_placement(scenario)
        return sensor_id(sensor) in placement.observing(
            str(network["src_ip"]),
            str(network["dst_ip"]),
            denied=denied,
            exact=True,
            enforcing_entities=tuple((facts.get("firewall") or {}).get("enforcing_entities", ())),
        )

    src = _segments(scenario, str(network["src_ip"]))
    dst = _segments(scenario, str(network["dst_ip"]))
    if facts.get("dhcp") and network.get("link_local"):
        return (
            sensor.placement == "span"
            and sensor.type != "firewall"
            and bool(set(sensor.monitoring_segments) & src)
            and sensor.direction in {"bidirectional", "outbound"}
        )
    if denied:
        if src:
            dst = set()
        else:
            boundary = set().union(
                *(
                    set(s.monitoring_segments) & dst if dst else set(s.monitoring_segments)
                    for s in config.sensors
                    if s.type == "firewall"
                )
            )
            if sensor.type != "firewall":
                return False
            dst = boundary
    monitored = set(sensor.monitoring_segments)
    visible = (
        bool(monitored & src)
        if sensor.direction == "outbound"
        else bool(monitored & dst)
        if sensor.direction == "inbound"
        else bool(monitored & (src | dst))
    )
    if sensor.placement == "tap" and src and dst:
        visible = (
            visible
            and src != dst
            and (len(monitored) <= 1 or bool(monitored & src and monitored & dst))
        )
    if visible and sensor.type == "firewall" and not _firewall_forwards(config, sensor, network):
        return False
    return visible


def _collect_history_clear(
    row: GroundTruthOccurrence,
    clears: dict[tuple[str, str], list[tuple[datetime, str]]],
) -> None:
    """Index admitted Bash history clears by history file, independently of the ledger."""
    from evidenceforge.events.evidence_source_rules import history_entry_admitted

    if (
        row.kind != "bash_command"
        or (row.facts.get("shell") or {}).get("history_effect") != "destroy_prior"
    ):
        return
    username = str((row.facts.get("auth") or {}).get("username") or "")
    for expectation in row.source_expectations:
        excluded = [item.stage for item in expectation.conditions if item.state == "excluded"]
        if expectation.format == "bash_history" and history_entry_admitted(
            expectation.expected, excluded
        ):
            clears[(expectation.source_instance, username)].append((row.time, row.occurrence_id))


def _history_retention_errors(
    row: GroundTruthOccurrence,
    expectation: GroundTruthSourceExpectation,
    clears: dict[tuple[str, str], list[tuple[datetime, str]]],
) -> list[str]:
    """Require exactly the entries a later admitted clear destroys to be retention-excluded."""
    from evidenceforge.events.evidence_source_rules import (
        HISTORY_DESTROYED_REASON,
        destroying_history_clear,
        history_entry_admitted,
    )

    if expectation.format != "bash_history" or row.kind != "bash_command":
        return []
    retention = next((item for item in expectation.conditions if item.stage == "retention"), None)
    marked = retention is not None and retention.state == "excluded"
    excluded = [item.stage for item in expectation.conditions if item.state == "excluded"]
    username = str((row.facts.get("auth") or {}).get("username") or "")
    clear = (
        destroying_history_clear(row.time, clears.get((expectation.source_instance, username), []))
        if history_entry_admitted(expectation.expected, excluded)
        else None
    )
    recorded = (expectation.provenance.get("retention") or {}).get("destroyed_by")
    if marked != (clear is not None) or (
        marked
        and (
            recorded != clear
            or retention.reason != HISTORY_DESTROYED_REASON
            or expectation.expected != "absent"
        )
    ):
        return ["invalid_retention_decision"]
    return []


def _derived_command_agrees(authored: str, process: dict) -> bool:
    """Accept a native command only as the replay of its recorded authored derivation."""
    from evidenceforge.events.command_derivation import CommandDerivation
    from evidenceforge.generation.command_derivation import replay_command_derivation

    facts = process.get("command_derivation")
    if facts is None:
        return False
    try:
        derivation = CommandDerivation.from_facts(facts)
        return (
            derivation.authored_command_line == authored
            and bool(derivation.steps)
            and replay_command_derivation(derivation) == process.get("command_line")
        )
    except (EvidenceForgeError, ValueError):
        return False


def _firewall_forwards(config: NetworkConfig, sensor: NetworkSensor, network: dict) -> bool:
    """Verify the declared interface path: same-interface traffic bypasses the firewall."""
    vips = {
        rule.mapped_ip: rule.real_ip
        for item in config.sensors
        for rule in item.nat_rules
        if rule.type == "static" and rule.mapped_ip and rule.real_ip
    }
    src_ip, dst_ip = str(network.get("src_ip") or ""), str(network.get("dst_ip") or "")
    if not src_ip or not dst_ip or src_ip in vips or dst_ip in vips:
        return True

    def interface(ip: str) -> str:
        address = ipaddress.ip_address(ip)
        for segment in config.segments:
            if address in ipaddress.ip_network(segment.cidr, strict=False):
                return sensor.interfaces.get(segment.name, segment.name)
        return sensor.interfaces.get("_default", "outside")

    try:
        return interface(src_ip) != interface(dst_ip)
    except ValueError:
        return True


def _source_inventory(scenario: Scenario) -> dict[str, SourceInstanceDeployment]:
    formats = set(DEFAULT_SOURCE_CATALOG.expand(item["format"] for item in scenario.output.logs))
    inventory_formats = {
        fmt
        for fmt in formats
        if DEFAULT_SOURCE_CATALOG.descriptor(fmt).owner is SourceOwnerKind.HOST
    }
    if scenario.environment.network:
        for sensor in scenario.environment.network.sensors:
            inventory_formats.update(DEFAULT_SOURCE_CATALOG.expand(sensor.log_formats))
    deployment = compile_scenario_source_deployment(
        scenario, emitter_formats=inventory_formats, for_evaluation=True
    ).deployment
    return {source.identity.source_instance: source for source in deployment}


def _source_semantic_admission(format_name: str, kind: str, facts: dict, hostname: str) -> bool:
    """Verify Zeek analyzer admission independently of emitter availability."""
    return semantic_source_admission(format_name, kind, facts, hostname)


def _outside_capture_windows(
    index: _RecordIndex,
    key: str,
    fmt: str,
    source: SourceInstanceDeployment,
    sensor: NetworkSensor,
    start: datetime,
    end: datetime,
) -> int:
    """Count impossible observations even if their IDs match no authored action."""
    windows = source.policy.windows
    # Collection opens on canonical time, so a slow appliance may timestamp
    # the first packet just before the opening. The final cutoff is exclusive.
    rules = load_timing_profiles()["network_sensor_observation"]
    profile = rules["profiles"][sensor.capture_profile or rules["default_profile"]]
    skew = (
        max(
            0,
            -profile["clock_offset_us"]["min"]
            - profile["event_jitter_us"]["min"]
            - profile["clock_drift_ppm"]["min"] * (end - start).total_seconds(),
        )
        / 1e6
    )
    intervals = [
        (
            max(0.0, (window.start - start).total_seconds() - skew) if window.start else 0.0,
            (min(end, window.end or end) - start).total_seconds(),
        )
        for window in windows
        if (window.start is None or window.start < end)
        and (window.end is None or start < window.end)
    ]
    outside = 0
    for record in index.buckets.get((fmt, key), ()):
        timestamp = index.time(record)
        if timestamp is None:
            continue
        opened = admission = (timestamp - start).total_seconds()
        if fmt == "zeek_conn":
            # conn.log timestamps the first packet, but publishes on close.
            duration = record.fields.get("duration")
            if isinstance(duration, (int, float)) and duration > 0:
                admission += duration
        elif fmt == "cisco_asa":
            # A deployment may close before teardown, but publication never
            # extends beyond the exclusive end of the entire run.
            if timestamp >= end:
                outside += 1
                continue
            # ASA admits a lifecycle at build time. Both its timestamps and
            # its teardown duration are truncated to whole seconds.
            if record.fields.get("msg_id") == 302021:
                # ICMP has no duration. Only an exact, consumed native build
                # on this appliance can admit a close after the cutoff.
                built = record.fields.get("icmp_build_epoch")
                if isinstance(built, (int, float)):
                    opened = admission = built - start.timestamp()
            elif record.fields.get("msg_id") in {302014, 302016, 305012}:
                duration = str(record.fields.get("duration", ""))
                if re.fullmatch(r"[0-9]{1,9}:[0-9]{2}:[0-9]{2}", duration):
                    hours, minutes, seconds = map(int, duration.split(":"))
                    opened -= hours * 3600 + minutes * 60 + seconds
                    admission = opened - 1
            # A second-truncated build is strictly earlier than the next tick.
            if any(opened + 1 > lower and admission < upper for lower, upper in intervals):
                continue
            outside += 1
            continue
        if not any(opened >= lower and admission < upper for lower, upper in intervals):
            outside += 1
    return outside


def _pat_requirements(
    scenario: Scenario, sensor: NetworkSensor, facts: dict, view: dict
) -> list[NativeEvidenceRequirement]:
    """Audit dynamic translations independently of the stored transport contract."""
    network, nat = facts["network"], facts["nat"]
    owner = _firewall_nat_role(scenario, sensor, facts) == "translator"
    selector = {
        "nat_type": "dynamic",
        "protocol": network["protocol"].upper(),
        "real_ip": network["src_ip"],
        "real_port": network["src_port"],
        "mapped_ip": nat["mapped_src_ip"],
        "mapped_port": nat["mapped_src_port"],
    }
    close = bool(view.get("firewall_teardown_observed") and view.get("firewall_teardown_time"))
    return [
        NativeEvidenceRequirement(
            selector={**selector, "msg_id": 305011},
            expected="present" if owner else "absent",
            timing="point" if owner else "interval",
        ),
        NativeEvidenceRequirement(
            selector={**selector, "msg_id": 305012},
            expected="present" if owner and close else "absent",
            timing="transport_close" if owner and close else "interval",
        ),
    ]


def _firewall_nat_role(scenario: Scenario, sensor: NetworkSensor, facts: dict) -> str:
    network, nat = facts["network"], facts["nat"]
    config = scenario.environment.network
    assert config is not None
    src = network["src_ip"]
    dst = nat.get("pre_nat_dst_ip") or network["dst_ip"]
    inbound = nat["nat_type"] == "static" and nat["mapped_dst_ip"] != dst
    public = dst if inbound else nat["mapped_src_ip"]
    if config.routing:
        return _routed_placement(scenario).firewall_nat_role(
            sensor.name, src, dst, public, inbound=inbound, nat_type=nat["nat_type"]
        )
    segments = _segments(scenario, src)
    candidates = translation_candidates(
        config,
        ipaddress.ip_address(nat["mapped_dst_ip"] if inbound else src),
        segments,
        public,
        nat["nat_type"],
    )
    reachable = segments | _segments(scenario, dst)
    owner = next(
        (
            item.name
            for item in config.sensors
            if item.name in candidates
            and (inbound or reachable.intersection(item.monitoring_segments))
        ),
        None,
    )
    return "translator" if owner == sensor.name else "inside"


def _capture_nat_matches(facts: dict, view: GroundTruthNatView | None) -> bool:
    """Verify both sides of a receipt against the canonical transport and mapping."""
    nat = facts.get("nat")
    if not nat:
        return view is None
    network = facts["network"]
    local = (network.get("src_ip"), network.get("src_port"))
    public = (nat.get("mapped_src_ip"), nat.get("mapped_src_port"))
    direction = "source"
    if local == public:
        direction = "destination"
        public = (
            nat.get("pre_nat_dst_ip") or network.get("dst_ip"),
            nat.get("pre_nat_dst_port") or network.get("dst_port"),
        )
        local = (nat.get("mapped_dst_ip"), nat.get("mapped_dst_port"))
        if local == public:
            if not nat.get("pre_nat_dst_ip"):
                return view is None
            local = (network.get("dst_ip"), network.get("dst_port"))
    return (
        view is not None
        and view.nat_type == nat.get("nat_type")
        and view.direction == direction
        and (view.local_ip, view.local_port) == local
        and (view.global_ip, view.global_port) == public
    )


def _expected_capture_tuple(
    scenario: Scenario,
    sensor: NetworkSensor,
    facts: dict,
    format_name: str,
) -> dict[str, str | int]:
    """Rebuild the passive tuple from the canonical transport and NAT boundary."""
    network = facts["network"]
    nat = facts.get("nat") or {}
    fields = ["src_ip", "dst_ip"]
    if (
        format_name in {"zeek_conn", "cisco_asa"}
        or format_name in _ZEEK_PROTOCOL_TUPLES
        or (format_name == "snort_alert" and network.get("protocol", "").lower() in {"tcp", "udp"})
    ):
        fields.extend(("src_port", "dst_port"))
    expected = {field: network.get(field) for field in fields}
    if nat:
        inbound = nat["nat_type"] == "static" and bool(
            nat.get("pre_nat_dst_ip")
            or nat.get("mapped_dst_ip")
            and nat["mapped_dst_ip"] != network["dst_ip"]
        )
        public_dst = nat.get("pre_nat_dst_ip") or network["dst_ip"]
        local_dst = nat.get("mapped_dst_ip") or network["dst_ip"]
        if sensor.type == "firewall":
            role = _firewall_nat_role(scenario, sensor, facts)
            if role == "translator":
                return expected
            external = role == "outside"
        elif sensor.link_tap is not None:
            external = _routed_placement(scenario).external_tap(
                sensor.link_tap.link,
                network["src_ip"],
                public_dst,
                public_dst if inbound else nat["mapped_src_ip"],
                inbound=inbound,
                nat_type=nat["nat_type"],
            )
        else:
            local = local_dst if inbound else network["src_ip"]
            external = not _segments(scenario, local).intersection(sensor.monitoring_segments)
        if inbound:
            prefix = "pre_nat_" if external else "mapped_"
            for field in fields:
                if field.startswith("dst_"):
                    expected[field] = nat.get(prefix + field) or network.get(field)
        elif external:
            expected = {field: nat.get("mapped_" + field) or network.get(field) for field in fields}
    return {field: value for field, value in expected.items() if value is not None}


def _expectation_errors(
    row: GroundTruthOccurrence,
    expectation: GroundTruthSourceExpectation,
    scenario: Scenario,
    inventory: dict,
    sensor_id_encoding: SensorIdentifierEncoding,
    routes: SensorRoutes,
    *,
    ambiguous_legacy: bool,
) -> list[str]:
    errors = []
    source = inventory.get(expectation.source_instance)
    if (
        source is None
        or expectation.format not in source.formats
        or source.identity.hostname != expectation.source_host
    ):
        return ["unknown_source_identity"]
    if expectation.phase != row.kind:
        errors.append("incorrect_phase")
    if (expectation.connection_leg, expectation.transaction_phase) != projection_phase(
        expectation.format, row.kind, row.facts
    ):
        errors.append("incorrect_leg_or_transaction_phase")
    descriptor = DEFAULT_SOURCE_CATALOG.descriptor(expectation.format)
    roles = {
        (host.casefold(), role)
        for host, role in host_routes(expectation.format, row.kind, row.facts)
    }
    if (
        expectation.family != descriptor.family
        or (descriptor.owner is SourceOwnerKind.SENSOR and expectation.role != "sensor")
        or (
            descriptor.owner is SourceOwnerKind.HOST
            and (expectation.source_host.casefold(), expectation.role) not in roles
        )
    ):
        errors.append("incorrect_projection_identity")
    if expectation.timing_tolerance_seconds != 2.0:
        errors.append("invalid_timing_contract")
    if (
        expectation.format == "windows_event_sysmon"
        and row.facts.get("dns")
        and expectation.expected == "present"
        and not expectation.identifiers.get("sysmon_dns_render_time")
    ):
        errors.append("missing_native_dns_identity")
    if expectation.provenance.get("contract_version") != 1:
        errors.append("unsupported_projection_contract")
    stages = {condition.stage: condition for condition in expectation.conditions}
    selected = set(DEFAULT_SOURCE_CATALOG.expand(item["format"] for item in scenario.output.logs))
    known = {"deployment": source.policy.enabled, "export": expectation.format in selected}
    known["capability"] = source.policy.capabilities.covers(
        required_capabilities(expectation.format, row.kind, row.facts, expectation.role)
    )
    known["capability"] = known["capability"] and _source_semantic_admission(
        expectation.format, row.kind, row.facts, expectation.source_host
    )
    from evidenceforge.events.evidence_source_rules import native_projection_applicable

    if (
        expectation.format in {"zeek_smb_files", "zeek_smb_mapping"}
        or expectation.format == "windows_event_security"
        and row.kind.startswith("smb_")
    ):
        known["source_filter"] = native_projection_applicable(
            expectation.format, row.kind, row.facts, scenario.generation_seed
        )
    if expectation.format in {"ecar", "cisco_asa"} and (
        expectation.format == "ecar"
        and (row.facts.get("firewall") or {}).get("action") == "deny"
        or (
            (row.facts.get("network") or {}).get("application_layer_only")
            and (expectation.format == "cisco_asa" or row.kind == "connection")
        )
    ):
        known["capability"] = False
    if descriptor.owner is SourceOwnerKind.SENSOR:
        sensor = routes.by_source.get(expectation.source_instance)
        if sensor is None:
            return [*errors, "unknown_sensor_source"]
        known["placement"] = _sensor_visible(
            scenario,
            sensor,
            row.facts,
            denied=(row.facts.get("firewall") or {}).get("action") == "deny",
        )
        from evidenceforge.evaluation.ground_truth_policy import sensor_identifier

        # Pre-split ledgers derived both present and absent IDs from the appliance.
        identity = (
            expectation.source_host
            if ambiguous_legacy
            else routes.keys[expectation.source_instance]
        )
        network = row.facts.get("network") or {}
        if (
            network
            and expectation.expected == "present"
            and (sensor.type != "firewall" or row.facts.get("nat"))
            and not ambiguous_legacy
            and expectation.source_instance not in row.source_views
        ):
            errors.append("missing_capture_view")
        if network.get("zeek_uid") and expectation.identifiers.get("zeek_uid") != sensor_identifier(
            network["zeek_uid"], identity, sensor_id_encoding
        ):
            errors.append("source_identifier_disagreement")
        for item in [
            *row.facts.get("file_transfers", []),
            *row.facts.get("x509_chain", []),
            *row.facts.get("pe_analyses", []),
            *([row.facts["ocsp"]] if row.facts.get("ocsp") else []),
        ]:
            canonical = item.get("fuid") or item.get("id")
            if canonical and expectation.identifiers.get("file:" + canonical) != sensor_identifier(
                canonical, identity, sensor_id_encoding
            ):
                errors.append("source_identifier_disagreement")
    if (
        expectation.format == "zeek_http"
        and (row.facts.get("network") or {}).get("service") == "ssl"
    ):
        known["capability"] = False
    if expectation.format == "windows_event_sysmon":
        from evidenceforge.config.sysmon_filters import load_sysmon_filters
        from evidenceforge.events.evidence_source_rules import sysmon_event_ids

        known["source_filter"] = bool(
            sysmon_event_ids(row.kind, row.facts, load_sysmon_filters(), scenario.generation_seed)
        )
        if (
            not row.facts.get("src_host")
            or row.kind == "wfp_connection"
            and (row.facts.get("network_endpoint") or {}).get("role") != "responder"
        ):
            known["capability"] = False
    if expectation.format == "macos_unified_log" and not row.facts.get("unified_log"):
        known["capability"] = False
    if expectation.source_instance in row.source_views:
        from evidenceforge.evaluation.ground_truth_capture import capture_errors

        view = row.source_views[expectation.source_instance]
        sensor = routes.by_source.get(expectation.source_instance)
        rules = load_timing_profiles().get("network_sensor_observation", {})
        errors.extend(capture_errors(row, view, rules, scenario.generation_seed))
        if not ambiguous_legacy and row.facts.get("network"):
            if expectation.expected == "present" and expectation.format not in view.visible_formats:
                errors.append("capture_format_disagreement")
            transit = (
                sensor is not None
                and sensor.type == "firewall"
                and row.facts.get("nat")
                and _firewall_nat_role(scenario, sensor, row.facts) != "translator"
            )
            nat_matches = view.nat is None if transit else _capture_nat_matches(row.facts, view.nat)
            if not nat_matches:
                errors.append("capture_nat_disagreement")
            if expectation.format == "cisco_asa" and view.firewall_teardown_time is not None:
                from evidenceforge.utils.time import resolve_time_window

                _, run_end = resolve_time_window(scenario.time_window)
                if view.firewall_teardown_observed != (view.firewall_teardown_time < run_end):
                    errors.append("capture_teardown_disagreement")
        if (
            sensor is None
            or view.profile != (sensor.capture_profile or rules.get("default_profile"))
            or view.sensor_identity
            != (
                expectation.source_host
                if ambiguous_legacy
                else routes.keys.get(expectation.source_instance)
            )
        ):
            errors.append("capture_profile_identity_disagreement")
        # Earlier bundles recorded OCSP file-level absence under a present source envelope.
        if expectation.format in {"zeek_pe", "zeek_x509"} or (
            expectation.format == "zeek_ocsp"
            and expectation.expected == "absent"
            and expectation.reason == "incomplete_payload_visibility"
        ):
            known["capability"] = known["capability"] and file_analyzer_visible(
                expectation.format, row.facts, view.files
            )
    for stage, allowed in known.items():
        if stage not in stages or (stages[stage].state == "eligible") != allowed:
            errors.append("invalid_" + stage + "_decision")
    first = next(
        (condition.reason for condition in expectation.conditions if condition.state == "excluded"),
        None,
    )
    if (expectation.expected == "absent") != bool(first) or expectation.reason != first:
        errors.append("invalid_absence_explanation")
    if not {"deployment", "placement", "capability", "window", "export"} <= stages.keys():
        errors.append("incomplete_decision_stages")
    loss = expectation.provenance.get("loss") or {}
    if expectation.reason == "modeled_collection_loss" or (
        "loss" in stages and stages["loss"].state != "unknown"
    ):
        if not loss:
            errors.append("missing_loss_provenance")
        else:
            probability = float(loss.get("probability", -1))
            base = source.policy.missingness_for(expectation.format)
            if (
                float(loss.get("base_probability", -1)) != base
                or loss.get("seed") != scenario.generation_seed
            ):
                errors.append("loss_policy_mismatch")
            if probability < 0 or probability > 1 or base == 0 and probability != 0:
                errors.append("invalid_loss_probability")
            profile = get_observation_profile(scenario.observation_profile)
            settings = dict(profile.get("default", {}))
            settings.update(profile.get("sources", {}).get(expectation.family, {}))
            multipliers = settings.get("host_missingness_multiplier", {})
            minimum = max(0.0, min(float(multipliers.get("min", 1)), 10.0))
            maximum = max(0.0, min(float(multipliers.get("max", 1)), 10.0))
            if maximum < minimum:
                minimum = maximum = 1.0
            key = f"observation.host-mult|{scenario.observation_profile}|{expectation.family}|{expectation.source_host.casefold()}"
            if scenario.generation_seed != 42:
                key = f"seed:{scenario.generation_seed}:{key}"
            host_seed = int(hashlib.sha256(key.encode()).hexdigest(), 16) % (2**32)
            multiplier = random.Random(host_seed).uniform(minimum, maximum)
            effective = max(0.0, min(base * multiplier, 1.0))
            syslog = row.facts.get("syslog") or {}
            message = syslog.get("message", "")
            preserved = (
                expectation.family == "syslog"
                and (
                    syslog.get("app_name") == "sshd"
                    and (
                        message.startswith(
                            (
                                "Connection from ",
                                "Accepted ",
                                "Invalid user ",
                                "Failed password ",
                                "Connection closed by ",
                            )
                        )
                        or "pam_unix(sshd:session): session " in message
                    )
                    or syslog.get("app_name") == "systemd-logind"
                    and message.startswith(("New session ", "Removed session "))
                )
                or expectation.family == "ecar"
                and str(
                    (row.facts.get("process") or {}).get("concurrency_group_id", "")
                ).startswith("cron:")
            )
            if preserved:
                effective = 0.0
            if abs(probability - effective) > 1e-12:
                errors.append("loss_probability_policy_disagreement")
            identity = str(loss.get("identity") or "")
            from evidenceforge.evaluation.ground_truth_policy import expected_loss_identity

            if identity != expected_loss_identity(
                row,
                expectation,
                format_specific=expectation.format in source.policy.format_missingness,
            ):
                errors.append("loss_identity_mismatch")
            # A UID or canonical lifecycle must anchor the observation group.
            group = (row.facts.get("lifecycle") or {}).get("group_id")
            uid = (row.facts.get("network") or {}).get("zeek_uid")
            if (
                group
                and ("action-lifecycle:" + group) not in identity
                and not identity.count("remote-session:")
                and not identity.count("process-group:")
                and not (expectation.format == "zeek_http" and "uid:" + str(uid) in identity)
            ):
                errors.append("loss_identity_mismatch")
            elif not group and uid and "uid:" + str(uid) not in identity:
                errors.append("loss_identity_mismatch")
            key = f"observation.drop|{scenario.observation_profile}|{expectation.source_instance}|{identity}"
            if scenario.generation_seed != 42:
                key = f"seed:{scenario.generation_seed}:{key}"
            seed = int(hashlib.sha256(key.encode()).hexdigest(), 16) % (2**32)
            sample = random.Random(seed).random()
            dropped = sample < probability
            if (
                sample != loss.get("sample")
                or dropped != loss.get("dropped")
                or ("loss" in stages and (stages["loss"].state == "excluded") != dropped)
            ):
                errors.append("invalid_loss_decision")
    if "window" in expectation.provenance:
        from evidenceforge.utils.time import resolve_time_window

        receipt = expectation.provenance["window"]
        source_time = datetime.fromisoformat(receipt["source_time"])
        admission_time = datetime.fromisoformat(receipt["admission_time"])
        lifecycle_start = datetime.fromisoformat(receipt["lifecycle_start"])
        delay = float(receipt.get("source_delay_seconds", 0))
        view = row.source_views.get(expectation.source_instance)
        expected_admission = source_time
        if expectation.format == "zeek_conn":
            if view is not None and view.close_time is not None:
                expected_admission = view.close_time + timedelta(seconds=delay)
            elif (row.facts.get("network") or {}).get("closed_at"):
                expected_admission = datetime.fromisoformat(row.facts["network"]["closed_at"])
        elif view is not None:
            expected_admission = max(
                [
                    source_time,
                    *[
                        value + timedelta(seconds=delay)
                        for key, value in view.source_times.items()
                        if key == expectation.format or key.startswith(expectation.format + ":")
                    ],
                ]
            )
        if admission_time != expected_admission:
            errors.append("invalid_phase_window_provenance")
        start, end = resolve_time_window(scenario.time_window)
        active = [window for window in source.policy.windows if window.contains(row.time)]
        in_window = (
            bool(active) and start <= source_time and admission_time < end and lifecycle_start < end
        )
        if active and active[0].end is not None:
            in_window = (
                in_window and admission_time < active[0].end and lifecycle_start < active[0].end
            )
        if "window" not in stages or (stages["window"].state == "eligible") != in_window:
            errors.append("invalid_window_decision")
        if expectation.expected_time is not None and expectation.expected_time != source_time:
            errors.append("window_timestamp_disagreement")
        lifecycle = row.facts.get("lifecycle") or {}
        if lifecycle.get("canonical_start") and lifecycle_start != source_time + (
            datetime.fromisoformat(lifecycle["canonical_start"]) - row.time
        ):
            errors.append("lifecycle_window_disagreement")
        settings = dict(get_observation_profile(scenario.observation_profile).get("default", {}))
        settings.update(
            get_observation_profile(scenario.observation_profile)
            .get("sources", {})
            .get(expectation.family, {})
        )
        maximum_delay = max(0, float(settings.get("delay_ms", {}).get("max_ms", 0))) / 1000
        if not 0 <= delay <= maximum_delay:
            errors.append("invalid_collection_delay")
        network = row.facts.get("network") or {}
        span = (
            max(0, (datetime.fromisoformat(network["closed_at"]) - row.time).total_seconds())
            if network.get("closed_at")
            else 0
        )
        native_bound = (
            source_event_contracts()
            .get("native_source_time_bounds", {})
            .get(row.kind, {})
            .get(expectation.family, 2)
        )
        if (
            not -2
            <= (source_time - row.time).total_seconds()
            <= maximum_delay + span + native_bound
        ):
            errors.append("unjustified_source_time")
    elif expectation.reason == "collection_window_exclusion":
        timestamp = expectation.expected_time or row.time
        source_excluded = not any(
            (w.start is None or timestamp >= w.start) and (w.end is None or timestamp < w.end)
            for w in source.policy.windows
        )
        from evidenceforge.utils.time import resolve_time_window

        start, end = resolve_time_window(scenario.time_window)
        if not source_excluded and start <= timestamp < end:
            errors.append("unjustified_collection_window_exclusion")
    if (
        expectation.reason == "missing_capability"
        and source.policy.capabilities == descriptor.capabilities
        and known.get("capability", True)
    ):
        if not (
            (row.facts.get("firewall") or {}).get("action") == "deny"
            or (row.facts.get("network") or {}).get("application_layer_only")
            or row.facts.get("smb")
        ):
            errors.append("unjustified_capability_exclusion")
    return errors


def evaluate_ground_truth(
    root: Path,
    document: GroundTruthDocument,
    scenario: Scenario,
    records: RecordCorpus,
    *,
    pivot_fields: PivotFields | None = None,
) -> tuple[GroundTruthAgreementResult, RecordCorpus]:
    """Verify all three contracts and score each authored action with equal weight."""
    # Authored identities are fixed before seeded generation. Physical identities
    # in the resulting observations must be reproduced in the bundle's namespace.
    authored = AuthoredIntentLedger.from_scenario(scenario)
    with generation_seed_scope(scenario.generation_seed):
        return _verify_observations(root, document, scenario, records, authored, pivot_fields)


def _verify_observations(
    root: Path,
    document: GroundTruthDocument,
    scenario: Scenario,
    records: RecordCorpus,
    authored: AuthoredIntentLedger,
    pivot_fields: PivotFields | None,
) -> tuple[GroundTruthAgreementResult, RecordCorpus]:
    output_target = read_output_target_marker(root).value
    legacy_windows_smb_handles = (
        document.expectation_contract is None
        or document.expectation_contract.windows_smb_handle_encoding == "legacy"
    )
    actions = {
        intent.intent_id: ActionAgreement(intent_id=intent.intent_id, storyline_id=intent.step_id)
        for intent in authored.intents
    }
    samples = FindingSamples()
    limitations: set[str] = set()
    from .ids_policy import verified_filtered_signatures

    verified_ids = verified_filtered_signatures(document, records)
    counts: Counter[str] = Counter()
    bindings = bounded_groups()
    workspace = current_workspace()
    index = (
        workspace.shared["statistics"].source_index
        if workspace is not None
        and workspace.shared.get("statistics")
        and workspace.shared["statistics"].source_index is not None
        else _RecordIndex(records, scenario)
    )
    inventory = _source_inventory(scenario)
    selected_formats = set(
        DEFAULT_SOURCE_CATALOG.expand(item["format"] for item in scenario.output.logs)
    )
    routed = bool(scenario.environment.network and scenario.environment.network.routing)
    observed_smb_intents: set[str] = set()
    smb_formats = AUTHORED_SMB_EVIDENCE.format_names
    smb_results: dict[str, set[str]] = defaultdict(set)
    seen_by_intent: dict[str, set[str]] = defaultdict(set)
    specs = {}
    intent_inputs = {intent.intent_id: intent for intent in authored.intents}
    systems = {host.hostname.casefold(): host for host in scenario.environment.systems}
    root_matches: set[str] = set()
    root_connection_counts: Counter[str] = Counter()
    http_request_counts: Counter[str] = Counter()
    legacy_proxy_intents: set[str] = set()
    other_http_destinations: set[str] = set()
    prevented_transports: set[str] = set()
    process_network_matches: set[str] = set()
    seen_facts: dict[str, set[str]] = defaultdict(set)
    semantic_errors: dict[str, set[str]] = defaultdict(set)
    semantic_actual: dict[str, list[dict]] = defaultdict(list)
    from .source_timing_proof import TimingPoints

    timing_points = TimingPoints()
    owned_records = bounded_set()
    setup_owners = bounded_map()
    verified_proxy_setups = bounded_map()
    exclusive_claims = bounded_groups()
    assigned_rows = bounded_map()
    history_clears: dict[tuple[str, str], list[tuple[datetime, str]]] = defaultdict(list)
    if document.event_stream is not None:
        for point in read_ground_truth_occurrences(root, document.event_stream):
            _collect_history_clear(point, history_clears)
            for source in point.source_expectations:
                if source.expected != "present":
                    continue
                try:
                    requirements = native_requirements(
                        source.format,
                        point.kind,
                        point.facts,
                        source.identifiers,
                        source.role,
                        (
                            document.expectation_contract.source_rules.get("windows_event_sysmon")
                            if document.expectation_contract
                            else None
                        ),
                        scenario.generation_seed,
                        output_target=output_target,
                        routed_firewall=source.source_host
                        if routed and source.format == "cisco_asa"
                        else None,
                        source_view=point.source_views[source.source_instance].model_dump(
                            mode="json"
                        )
                        if source.source_instance in point.source_views
                        else None,
                    )
                except (ValueError, KeyError):
                    # The main pass reports unsupported or malformed contracts.
                    continue
                for ordinal, requirement in enumerate(requirements):
                    if requirement.expected != "present":
                        continue
                    owned_setup = _proxy_setup_key(point.facts, source, requirement)
                    if owned_setup:
                        if owned_setup in setup_owners:
                            continue
                        setup_owners[owned_setup] = point.occurrence_id
                    selected = bounded_list(
                        record
                        for record in index.candidates(
                            point,
                            source,
                            requirement.selector,
                            requirement.timing,
                            source_port=_selector_source_port(source.format, requirement.selector),
                            output_target=output_target,
                        )
                        if _fields_match(
                            record,
                            _operation_selector(
                                requirement.selector,
                                requirement.required,
                                source.format,
                                point.facts,
                                scenario.generation_seed,
                                source.role,
                                legacy_windows_smb_handles=legacy_windows_smb_handles,
                            ),
                        )
                    )
                    if _exclusive_web_request(source, requirement):
                        anchor = index.anchor(
                            point, source, requirement.timing, requirement.selector
                        )
                        bucket = (
                            source.source_instance,
                            source.format,
                            anchor.replace(microsecond=0),
                        )
                        if (
                            source.format == "proxy_access"
                            and requirement.selector.get("method") == "CONNECT"
                            and not (point.facts.get("proxy") or {}).get("access_version")
                        ):
                            # Historical control windows can overlap adjacent request seconds.
                            bucket = (
                                source.source_instance,
                                source.format,
                                requirement.selector.get("client_ip"),
                                requirement.selector.get("url|path"),
                            )
                        claim = Claim(
                            (point.occurrence_id, source.expectation_id, ordinal),
                            tuple(
                                Candidate(
                                    record_identity(record),
                                    record.source_path or "",
                                    record.line_number or 0,
                                    _web_fact_errors(record, requirement, point.facts),
                                    hashlib.sha256(record.raw.encode()).digest(),
                                )
                                for record in selected
                            ),
                        )
                        append_group(exclusive_claims, bucket, claim)
                        continue
                    if len(selected) < requirement.minimum or (
                        requirement.maximum is not None and len(selected) > requirement.maximum
                    ):
                        continue
                    for record in selected:
                        if _fields_match(record, requirement.required) and all(
                            value in record.raw for value in requirement.contains
                        ):
                            owned_records.add(record_identity(record))
            for source in point.source_expectations:
                if source.format != "ecar":
                    continue
                payload = source.provenance.get("timing")
                receipt = payload if isinstance(payload, dict) else {}
                native = receipt.get("native_time")
                if not native:
                    # Readiness anchors name the source-visible admission time the window
                    # receipt records; older bundles fall back to the delay reconstruction.
                    native = (source.provenance.get("window") or {}).get("admission_time")
                if not native and source.expected_time is not None:
                    from datetime import timedelta

                    native = (
                        source.expected_time
                        - timedelta(
                            seconds=float(
                                (source.provenance.get("window") or {}).get(
                                    "source_delay_seconds", 0
                                )
                            )
                        )
                    ).isoformat()
                if native:
                    try:
                        native_point = datetime.fromisoformat(native)
                    except (TypeError, ValueError):
                        continue
                    if native_point.tzinfo is None:
                        continue
                    identity = point.facts.get("process") or {}
                    keys = (
                        ["frontier:" + str(identity["object_id"])]
                        if identity.get("object_id")
                        else []
                    )
                    if point.kind in {
                        "process_create",
                        "system_process_create",
                        "process_fork",
                    } and identity.get("object_id"):
                        keys.append("create:" + str(identity["object_id"]))
                    if point.kind == "process_exec" and identity.get("execution_id"):
                        keys.append("exec:" + str(identity["execution_id"]))
                    actor_identity = point.facts.get("actor_process") or {}
                    if (
                        str(actor_identity.get("hostname", "")).casefold()
                        == source.source_host.casefold()
                    ):
                        if actor_identity.get("object_id"):
                            keys.append("frontier:" + str(actor_identity["object_id"]))
                    if point.kind in {"process_create", "process_fork"}:
                        parent_id = (point.facts.get("actor_process") or {}).get("object_id")
                        if parent_id:
                            keys.append("children:" + str(parent_id))
                    if point.kind in {"logon", "ssh_session"}:
                        session_id = (point.facts.get("auth") or {}).get("logon_id")
                        if session_id:
                            keys.append("session:" + str(session_id))
                    for key in filter(None, keys):
                        timing_points.add(
                            (source.source_instance, str(key)), native_point, point.occurrence_id
                        )
    for claims in exclusive_claims.values():
        for key, assigned in assign_records(claims).items():
            assigned_rows[key] = frozenset(candidate.record_id for candidate in assigned)
            for candidate in assigned:
                if not candidate.disagreements:
                    owned_records.add(candidate.record_id)
    del exclusive_claims
    for section, steps in [
        ("storyline", scenario.storyline),
        ("red_herring", scenario.red_herrings),
    ]:
        for step in steps or []:
            intents = [
                i for i in authored.intents if i.section.value == section and i.step_id == step.id
            ]
            for intent, spec in zip(intents, step.events, strict=True):
                specs[intent.intent_id] = spec

    def fail(
        action: ActionAgreement,
        code: str,
        row: GroundTruthOccurrence | None = None,
        expectation: GroundTruthSourceExpectation | None = None,
        details: object = None,
        *,
        check_id: str | None = None,
    ) -> None:
        counts[code] += 1
        if check_id is None:
            check_id = (
                f"source:{row.occurrence_id}:{expectation.expectation_id}"
                if row is not None and expectation is not None
                else f"canonical:{action.intent_id}:{row.occurrence_id if row else 'action'}:"
                f"{code}:"
                + hashlib.sha256(
                    json.dumps(details, sort_keys=True, default=str).encode()
                ).hexdigest()[:16]
            )
        samples.add(
            code,
            expectation.format if expectation else "canonical",
            {
                "check_id": check_id,
                "intent_id": action.intent_id,
                "storyline_id": action.storyline_id,
                "occurrence_id": row.occurrence_id if row else None,
                "source_instance": expectation.source_instance if expectation else None,
                "format": expectation.format if expectation else None,
                "rule": code,
                "details": details
                if details is not None
                else {
                    "expected": _bounded_facts(
                        specs[action.intent_id].model_dump(mode="json")
                        if action.intent_id in specs
                        else row.facts
                        if row is not None
                        else {}
                    ),
                    "actual_occurrence_kinds": sorted(seen_by_intent[action.intent_id]),
                    "actual": semantic_actual[action.intent_id],
                    "outcome": document.intent_outcomes.get(action.intent_id),
                },
            },
        )

    contract = document.expectation_contract
    routes = index.routes
    legacy_shared = (
        routes.shared
        and contract is not None
        and not any("capture_key" in metadata for metadata in contract.sources.values())
    )
    if legacy_shared:
        limitations.add(
            "Earlier shared-appliance bundles cannot prove individual capture ownership. Regenerate to verify sensor evidence."
        )
    data = scenario.model_dump(mode="json")
    data["output"].pop("destination", None)
    digest = hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    contract_invalid = (
        contract is None
        or contract.scenario_sha256 != digest
        or contract.profile != scenario.observation_profile
        or contract.profile_settings != get_observation_profile(scenario.observation_profile)
    )
    if contract is not None:
        from evidenceforge.config.sysmon_filters import load_sysmon_filters

        captured_rules = dict(contract.source_rules)
        timing_rules = captured_rules.pop("process_timing", None)
        if timing_rules is not None:
            contract_invalid |= timing_rules != {
                key: dict(load_timing_profiles().get("relationships", {}).get(key, {}))
                for key in (
                    "source.ecar_process_create",
                    "source.ecar_process_terminate",
                    "source.ecar_dependent_after_process_create",
                )
            }
        contract_invalid |= captured_rules != json.loads(
            json.dumps(
                {
                    "windows_event_sysmon": load_sysmon_filters(),
                    "network_sensor_observation": load_timing_profiles().get(
                        "network_sensor_observation", {}
                    ),
                }
            )
        )
        expected_sources = {
            identity: {
                "hostname": source.identity.hostname,
                "family": source.identity.family,
                **(
                    {"capture_key": routes.keys[identity]}
                    if routes.shared and not legacy_shared and identity in routes.keys
                    else {}
                ),
                "formats": list(source.formats),
                "enabled": source.policy.enabled,
                "capabilities": int(source.policy.capabilities),
                "missingness": source.policy.missingness,
                "format_missingness": dict(source.policy.format_missingness),
                "optional_fields": sorted(source.policy.optional_fields),
                "windows": [
                    {
                        "start": window.start.isoformat() if window.start else None,
                        "end": window.end.isoformat() if window.end else None,
                    }
                    for window in source.policy.windows
                ],
            }
            for identity, source in inventory.items()
        }
        contract_invalid |= contract.sources != expected_sources
    if document.event_stream is None or document.event_stream.schema_version != 2:
        contract_invalid = True
    if contract_invalid:
        if not actions:
            raise EvaluationError(
                "Missing or invalid schema-v5 expectation contract; zero actions cannot establish agreement"
            )
        for action in actions.values():
            action.incorrect += 1
            fail(action, "missing_or_invalid_expectation_contract")
    unexpected_projections: set[tuple[str, str]] = set()
    if document.event_stream is None:
        stream = ()
    else:
        stream = read_ground_truth_occurrences(root, document.event_stream)
        from evidenceforge.evaluation.ground_truth_relationships import relationship_violations

        for intent_id, violations in relationship_violations(root, document.event_stream).items():
            if intent_id in actions:
                actions[intent_id].incorrect += 1
                fail(actions[intent_id], "canonical_relationship_disagreement", details=violations)
    for row in stream:
        if row.section == "baseline" and row.intent_id == BASELINE_EVIDENCE_ID:
            if BASELINE_EVIDENCE_ID not in actions:
                actions[BASELINE_EVIDENCE_ID] = ActionAgreement(
                    intent_id=BASELINE_EVIDENCE_ID, storyline_id="Baseline evidence"
                )
        elif row.intent_id not in intent_inputs:
            for action in actions.values():
                action.incorrect += 1
                fail(action, "unknown_intent", row)
            continue
        action = actions[row.intent_id]
        action.occurrences += 1
        if row.facts.get("smb"):
            smb_results[row.intent_id].add(str(row.facts["smb"].get("result")))
        seen_facts[row.intent_id].update(row.facts)
        if not _valid_proxy_receipt(row.facts):
            semantic_errors[row.intent_id].add("invalid_proxy_transaction_receipt")
        seen_by_intent[row.intent_id].add(row.kind)
        spec = specs.get(row.intent_id)
        intent = intent_inputs.get(row.intent_id)
        spec_type = spec.type if spec is not None else None
        if spec is not None and (
            row.kind in source_event_contracts()["authored_kinds"].get(spec_type, [])
            or row.kind == "job_control"
        ):
            semantic_actual[row.intent_id].append(
                {
                    "occurrence_id": row.occurrence_id,
                    "kind": row.kind,
                    "time": row.time.isoformat(),
                    "facts": {
                        name: _bounded_facts(value)
                        for name, value in row.facts.items()
                        if name
                        in {"process", "attempt", "auth", "http", "network", "job_control", "dns"}
                        and isinstance(value, dict)
                    },
                }
            )
            semantic_actual[row.intent_id] = semantic_actual[row.intent_id][-2:]
        if spec_type == "macos_launch_item" and row.kind == "job_control":
            control = row.facts.get("job_control") or {}
            if (
                control.get("launchd_operation") != spec.operation
                or control.get("launchd_label") != spec.label
                or spec.path is not None
                and control.get("file_path") != spec.path
            ):
                semantic_errors[row.intent_id].add("authored_launch_item_facts_disagreement")
        if row.kind in source_event_contracts()["authored_kinds"].get(spec_type, []):
            for path, field in (
                source_event_contracts()["authored_bindings"].get(spec_type, {}).items()
            ):
                context, key = path.split(".", 1)
                actual = (row.facts.get(context) or {}).get(key)
                expected = getattr(spec, field)
                if field == "target_process":
                    actual = str(actual).replace("\\", "/").rsplit("/", 1)[-1].casefold()
                    expected = str(expected).replace("\\", "/").rsplit("/", 1)[-1].casefold()
                if actual != expected:
                    semantic_errors[row.intent_id].add("authored_typed_facts_disagreement")
        if spec_type == "process" and row.kind == "connection" and not row.facts.get("dns"):
            match = re.search(r"https?://[^\s'\"<>]+", spec.command_line or "")
            if match:
                try:
                    url = urlsplit(match.group(0).rstrip(").,;]"))
                    network = row.facts.get("network") or {}
                    proxy = row.facts.get("proxy") or {}
                    if (
                        str(network.get("hostname", "")).casefold() == str(url.hostname).casefold()
                        and network.get("dst_port")
                        == (url.port or (443 if url.scheme == "https" else 80))
                    ) or str(proxy.get("host", "")).casefold() == str(url.hostname).casefold():
                        process_network_matches.add(row.intent_id)
                except ValueError:
                    pass
        if spec_type == "process" and row.kind in {"process_create", "process_exec"}:
            proc = row.facts.get("process") or {}

            def basename(value: object) -> str:
                return str(value).replace("\\", "/").rsplit("/", 1)[-1].casefold()

            if (
                basename(proc.get("image")) == basename(spec.process_name)
                and int(proc.get("pid") or 0) > 0
                and (
                    not spec.command_line
                    or process_commands_agree(
                        spec.command_line,
                        str(proc.get("command_line") or ""),
                        str((row.facts.get("src_host") or {}).get("os_category", "")),
                    )
                    or _derived_command_agrees(spec.command_line, proc)
                )
                and str((row.facts.get("src_host") or {}).get("hostname", "")).casefold()
                == intent.system.casefold()
            ):
                root_matches.add(row.intent_id)
        if spec_type == "dns_query" and row.facts.get("dns"):
            dns = row.facts["dns"]
            answers = (
                spec.answer
                if isinstance(spec.answer, list)
                else [spec.answer]
                if spec.answer
                else []
            )
            if (
                dns.get("query") == spec.query
                and dns.get("query_type") == spec.qtype
                and dns.get("rcode") == spec.rcode
                and dns.get("answers", []) == answers
            ):
                root_matches.add(row.intent_id)
        if (
            spec_type in {"connection", "beacon"}
            and row.kind == "connection"
            and not row.facts.get("dns")
        ):
            network = row.facts.get("network") or {}
            proxy = row.facts.get("proxy") or {}
            nat = row.facts.get("nat") or {}
            # An authored destination may name the server itself; behind static NAT the
            # transport addresses its VIP while the destination host keeps its real address.
            addressed = (network.get("dst_ip"), network.get("dst_port"))
            served = (
                endpoint_local_destination_ip(network.get("dst_ip"), nat.get("mapped_dst_ip")),
                nat.get("mapped_dst_port") or network.get("dst_port"),
            )
            destination_matches = (spec.dst_ip, spec.dst_port) in {addressed, served}
            if proxy and not proxy.get("access_version"):
                legacy_proxy_intents.add(row.intent_id)
            if (
                (proxy or row.facts.get("http"))
                and not destination_matches
                and proxy.get("host") != (spec.hostname or spec.dst_ip)
            ):
                other_http_destinations.add(row.intent_id)
            if destination_matches and (row.facts.get("firewall") or {}).get("action") == "deny":
                prevented_transports.add(row.intent_id)
            if destination_matches and not proxy:
                root_connection_counts[row.intent_id] += 1
            if destination_matches or proxy.get("host") == (spec.hostname or spec.dst_ip):
                root_matches.add(row.intent_id)
            if _has_authored_http(spec):
                http = proxy or row.facts.get("http") or {}
                source = proxy.get("client_ip") or network.get("src_ip")
                originating_system = systems.get(intent.system.casefold())
                expected_client = spec.source_ip or (
                    originating_system.ip if originating_system else None
                )
                client_leg = not expected_client or source == expected_client
                if (
                    http
                    and client_leg
                    and (destination_matches or proxy.get("host") == (spec.hostname or spec.dst_ip))
                ):
                    ordinal = http_request_counts[row.intent_id]
                    http_request_counts[row.intent_id] += 1
                    error = _authored_http_error(
                        spec,
                        http,
                        ordinal,
                        bool(proxy),
                        originating_system,
                        row.outcome.result in {"prevented", "failed"},
                    )
                    if error:
                        semantic_errors[row.intent_id].add(error)
            if (
                getattr(spec, "action", "allow") == "deny"
                and (row.facts.get("firewall") or {}).get("action") != "deny"
            ):
                semantic_errors[row.intent_id].add("authored_enforcement_disagreement")
        if spec_type in {"logon", "failed_logon"} and row.kind == spec_type:
            auth = row.facts.get("auth") or {}
            expected_user = getattr(spec, "target_username", None) or intent.actor
            if auth.get("username", "").rsplit("\\", 1)[-1].casefold() != expected_user.casefold():
                semantic_errors[row.intent_id].add("authored_authentication_disagreement")
        if spec_type == "email_message" and row.facts.get("email"):
            email = row.facts["email"]
            if (
                email.get("mail_action") != spec.mail_action
                or email.get("outcome") != spec.outcome
                or not _email_recipients_match(
                    spec,
                    email,
                    scenario.environment.email.distribution_groups
                    if scenario.environment.email is not None
                    else [],
                )
            ):
                semantic_errors[row.intent_id].add("authored_email_outcome_disagreement")
        formats = candidate_formats(row.kind, row.facts)
        expected_pairs = set()
        for fmt in formats:
            descriptor = DEFAULT_SOURCE_CATALOG.descriptor(fmt)
            host_paths = host_routes(fmt, row.kind, row.facts)
            hosts = {host.casefold() for host, _ in host_paths}
            for source in inventory.values():
                if fmt in source.formats and (
                    descriptor.owner is SourceOwnerKind.SENSOR
                    or source.identity.hostname.casefold() in hosts
                ):
                    roles = (
                        ["sensor"]
                        if descriptor.owner is SourceOwnerKind.SENSOR
                        else [
                            role
                            for host, role in host_paths
                            if host.casefold() == source.identity.hostname.casefold()
                        ]
                    )
                    for role in roles:
                        expected_pairs.add((source.identity.source_instance, fmt, role))
        for identity, view in row.source_views.items():
            source = inventory.get(identity)
            if identity not in routes.by_source or source is None:
                action.incorrect += 1
                fail(action, "unknown_capture_view", row, details=identity)
                continue
            # A view can precede final publication filters, but it cannot
            # precede deployment, path selection or canonical window admission.
            exclusion = None
            if not source.policy.enabled:
                exclusion = "disabled_capture_view"
            elif not any(window.contains(row.time) for window in source.policy.windows):
                exclusion = "outside_window_capture_view"
            elif not _sensor_visible(
                scenario,
                routes.by_source[identity],
                row.facts,
                denied=(row.facts.get("firewall") or {}).get("action") == "deny",
            ):
                exclusion = "off_path_capture_view"
            if exclusion:
                action.incorrect += 1
                fail(action, exclusion, row, details=identity)
                continue
            visible = set(view.visible_formats)
            # A planned format can miss a later cutoff, but must still be a
            # selected candidate for this capture and occurrence.
            if (
                not visible
                or len(visible) != len(view.visible_formats)
                or not visible.issubset(source.formats)
                or not visible.issubset(selected_formats)
                or not visible.issubset(formats)
            ):
                action.incorrect += 1
                fail(action, "capture_format_disagreement", row, details=identity)
        actual_pairs = [
            (item.source_instance, item.format, item.role) for item in row.source_expectations
        ]
        for pair in sorted(expected_pairs - set(actual_pairs)):
            action.incorrect += 1
            fail(action, "missing_source_expectation", row, details=pair)
        if len(actual_pairs) != len(set(actual_pairs)):
            action.incorrect += 1
            fail(action, "duplicate_source_expectation", row)
        gap_formats = {gap.format for gap in row.coverage_gaps}
        for fmt in sorted(formats - {fmt for _, fmt, _ in expected_pairs} - gap_formats):
            action.incorrect += 1
            fail(action, "missing_coverage_gap", row, details=fmt)
        if (
            not row.source_expectations
            and not row.coverage_gaps
            and row.kind not in {"process_attempt", "job_control"}
        ):
            action.incorrect += 1
            fail(action, "unaccounted_source_coverage", row)
        for gap in row.coverage_gaps:
            action.coverage_gaps += 1
            if any(fmt == gap.format for _, fmt, _ in expected_pairs):
                action.incorrect += 1
                fail(action, "fabricated_coverage_gap", row, details=gap.model_dump())
        for expectation in row.source_expectations:
            if (
                expectation.format == "ecar"
                and expectation.role == "host"
                and row.facts.get("smb")
                and row.kind.startswith("smb_")
            ):
                limitations.add(
                    "Earlier SMB source contracts lack separate endpoint roles and admission "
                    "decisions; regenerate for complete source verification."
                )
            capture_key = routes.keys.get(expectation.source_instance, expectation.source_host)
            ambiguous = legacy_shared and capture_key != expectation.source_host
            errors = _expectation_errors(
                row,
                expectation,
                scenario,
                inventory,
                contract.sensor_id_encoding if contract is not None else "legacy",
                routes,
                ambiguous_legacy=ambiguous,
            )
            if ambiguous and expectation.expected == "present":
                errors.append("unverifiable_legacy_capture")
            errors.extend(_history_retention_errors(row, expectation, history_clears))
            if expectation.format == "ecar" and (
                row.kind.startswith("process_") or row.kind == "system_process_create"
            ):
                from evidenceforge.evaluation.source_timing_proof import verify_process_timing

                proof_errors = verify_process_timing(
                    row,
                    expectation,
                    index,
                    timing_points,
                    collection_start=scenario.time_window.start,
                )
                if (
                    contract is not None
                    and "process_timing" in contract.source_rules
                    and expectation.expected == "present"
                    and (row.facts.get("process") or {}).get("object_id")
                    and not expectation.provenance.get("timing")
                ):
                    proof_errors.append("missing_process_timing_provenance")
                if not expectation.provenance.get("timing") and "unjustified_source_time" in errors:
                    errors.append("missing_process_timing_provenance")
                    limitations.add(
                        "Earlier feature bundle lacks the timing dependencies needed to verify inherited source delays; regenerate for complete verification."
                    )
                if not proof_errors and expectation.provenance.get("timing"):
                    errors = [code for code in errors if code != "unjustified_source_time"]
                errors.extend(proof_errors)
            if (
                expectation.format == "ecar"
                and row.kind == "logoff"
                and expectation.expected == "present"
                and ("unjustified_source_time" in errors or expectation.provenance.get("timing"))
            ):
                from evidenceforge.evaluation.source_timing_proof import verify_ecar_session_closure

                closure_errors = verify_ecar_session_closure(
                    row, expectation, index, timing_points, scenario
                )
                errors = [code for code in errors if code != "unjustified_source_time"]
                errors.extend(closure_errors)
            if contract_invalid:
                errors.append("unverifiable_projection_contract")
            if (
                expectation.source_instance,
                expectation.format,
                expectation.role,
            ) not in expected_pairs:
                errors.append("unexpected_source_expectation")
            try:
                args = (
                    expectation.format,
                    row.kind,
                    row.facts,
                    expectation.identifiers,
                    expectation.role,
                    (contract.source_rules.get("windows_event_sysmon") if contract else None),
                    scenario.generation_seed,
                )
                source_view = (
                    row.source_views[expectation.source_instance].model_dump(mode="json")
                    if expectation.source_instance in row.source_views
                    else None
                )
                requirements = native_requirements(
                    *args,
                    source_view=source_view,
                    output_target=output_target,
                    routed_firewall=expectation.source_host
                    if routed and expectation.format == "cisco_asa"
                    else None,
                )
                expected_requirements = [item.model_dump(mode="json") for item in requirements]
                legacy_requirements = json.loads(json.dumps(expected_requirements))
                if expectation.format == "proxy_access" and not (row.facts.get("proxy") or {}).get(
                    "access_version"
                ):
                    legacy_requirements = [
                        item.model_dump(mode="json")
                        for item in native_requirements(*args, legacy_proxy=True)
                    ]
                    if expectation.expected == "present":
                        limitations.add(
                            "Historical proxy receipts verify available transport identities and setup intervals; exact setup clocks and authenticated principals require a new bundle."
                        )
                if expectation.requirements != expected_requirements and (
                    expectation.format == "web_access"
                    or (
                        expectation.format == "syslog"
                        and row.kind == "logoff"
                        and (row.facts.get("auth") or {}).get("session_kind") == "smb"
                    )
                ):
                    legacy_requirements = [
                        item.model_dump(mode="json")
                        for item in native_requirements(
                            *args, source_view=source_view, legacy_web_and_samba=True
                        )
                    ]
                if expectation.format in {"bash_history", "zsh_history"}:
                    for item in legacy_requirements:
                        item["selector"].pop("command", None)
                        item["selector"].pop("username", None)
                if (
                    expectation.format == "ecar"
                    and not row.facts.get("process_transition")
                    and row.kind
                    in {
                        "process_audit_bind",
                        "process_privilege_drop",
                        "process_service_drop",
                        "process_job_control",
                    }
                ):
                    for item in legacy_requirements:
                        item["selector"].pop("operation", None)
                    limitations.add(
                        "Earlier feature bundle lacks process transition identities and before/after facts; regenerate for complete verification."
                    )
                if expectation.requirements != expected_requirements and (
                    expectation.format in {"zeek_conn", "zeek_dns"}
                    or (
                        expectation.format == "windows_event_security"
                        and row.kind == "ntlm_validation"
                    )
                ):
                    legacy_requirements = [
                        item.model_dump(mode="json")
                        for item in native_requirements(
                            *args, source_view=source_view, legacy_source_values=True
                        )
                    ]
                if expectation.requirements not in (expected_requirements, legacy_requirements):
                    errors.append("invalid_required_fact_contract")
                sensor = routes.by_source.get(expectation.source_instance)
                # A configured pool on an off-path appliance cannot authorize a
                # duplicate translation. Check absent paths even without a view.
                if (
                    expectation.format == "cisco_asa"
                    and sensor is not None
                    and not ambiguous
                    and (row.facts.get("nat") or {}).get("nat_type") == "dynamic_pat"
                    and row.facts.get("network")
                    and requirements
                    and requirements[0].selector.get("msg_id") != 106023
                    and (
                        (expectation.expected == "present" and source_view)
                        or expectation.reason in {"topology_exclusion", "prevented_upstream"}
                    )
                ):
                    requirements = [
                        *requirements,
                        *_pat_requirements(scenario, sensor, row.facts, source_view or {}),
                    ]
                if (
                    sensor is not None
                    and (sensor.type != "firewall" or row.facts.get("nat"))
                    and expectation.expected == "present"
                    and not ambiguous
                    and row.facts.get("network")
                ):
                    expected_tuple = _expected_capture_tuple(
                        scenario, sensor, row.facts, expectation.format
                    )
                    # Protocol receipts and older Snort ledgers omit translated
                    # ports. Check the real native fields even for sparse receipts.
                    protocol_log = expectation.format in _ZEEK_PROTOCOL_TUPLES
                    if protocol_log or expectation.format == "snort_alert":
                        native_tuple = (
                            {_ZEEK_ENDPOINTS[key]: value for key, value in expected_tuple.items()}
                            if protocol_log
                            else expected_tuple
                        )
                        requirements = [
                            item.model_copy(update={"required": {**item.required, **native_tuple}})
                            for item in requirements
                        ]
                    sparse_ports = protocol_log or (
                        expectation.format == "snort_alert" and not capture_key.startswith("ids:")
                    )
                    if any(
                        str(expectation.identifiers.get(field, row.facts["network"].get(field)))
                        != str(value)
                        for field, value in expected_tuple.items()
                        if not sparse_ports
                        or not field.endswith("_port")
                        or field in expectation.identifiers
                    ):
                        errors.append("capture_tuple_disagreement")
            except (ValueError, KeyError) as exc:
                errors.append("unsupported_evidence_contract")
                requirements = []
                fail(action, "unsupported_evidence_contract", row, expectation, str(exc))
            if not requirements and expectation.expected == "present":
                errors.append("empty_evidence_contract")
            proxy = row.facts.get("proxy") or {}
            if (
                proxy.get("access_phase") == "reused_request"
                and expectation.format == "proxy_access"
                and expectation.expected == "present"
            ):
                setup = verified_proxy_setups.get(
                    (expectation.source_instance, proxy.get("tunnel_id"))
                )
                if setup and setup > (_proxy_clock(proxy.get("request_at")) or row.time):
                    errors.append("proxy_request_precedes_setup")
                if output_target == "sof-elk":
                    limitations.add(
                        "SOF-ELK combined proxy logs omit tunnel IDs; reused requests verify their native client, target, principal, status and request clock."
                    )
            if (
                expectation.format == "proxy_access"
                and expectation.expected == "present"
                and proxy.get("access_phase") == "reused_request"
                and output_target != "sof-elk"
                and proxy.get("tunnel_id")
                and requirements
                and (expectation.source_instance, proxy["tunnel_id"]) not in verified_proxy_setups
            ):
                # Even when a background request opened this tunnel, the native
                # setup must exist exactly once on the same proxy and transport.
                child = requirements[-1]
                requirements = [
                    *requirements,
                    NativeEvidenceRequirement(
                        selector={
                            **child.selector,
                            "method": "CONNECT",
                            "url|path": f"{proxy['host']}:443",
                        },
                        required={"status|status_code": proxy.get("tunnel_status_code") or 200},
                    ),
                ]
            found = bounded_list()
            facts_ok = True
            time_ok = True
            cardinality_ok = True
            requirement_diagnostics = []
            policy_verified = (
                expectation.format == "snort_alert"
                and expectation.expected == "present"
                and bool(row.facts.get("ids_alerts"))
                and any(
                    (capture_key, int(item.get("gid", 1)), int(item["sid"])) in verified_ids
                    for item in row.facts["ids_alerts"]
                )
            )
            if policy_verified:
                action.policy_checks += 1
                limitations.add(
                    "Policy-filtered IDS candidates are verified by exact sensor/signature "
                    "counts and alert digests, not individual candidate timestamps."
                )
            policy_only = policy_verified and all(
                (
                    capture_key,
                    int(requirement.selector.get("gid", 1)),
                    int(requirement.selector.get("sid", 0)),
                )
                in verified_ids
                for requirement in requirements
            )
            action.policy_only_checks += int(policy_only)
            for ordinal, requirement in enumerate(requirements):
                tunnel = requirement.selector.get("tunnel_id")
                setup_key = (expectation.source_instance, tunnel)
                owned_setup = _proxy_setup_key(row.facts, expectation, requirement)
                if (
                    owned_setup
                    and setup_owners.get(owned_setup, row.occurrence_id) != row.occurrence_id
                ):
                    continue
                if (
                    policy_verified
                    and (
                        capture_key,
                        int(requirement.selector.get("gid", 1)),
                        int(requirement.selector.get("sid", 0)),
                    )
                    in verified_ids
                ):
                    continue
                candidates = index.candidates(
                    row,
                    expectation,
                    requirement.selector,
                    requirement.timing,
                    output_target=output_target,
                )
                source_port = _selector_source_port(expectation.format, requirement.selector)
                # Count the original window for diagnostics. Load only records that
                # can satisfy the exact native port in the mandatory selector.
                scan = (
                    candidates
                    if source_port is None
                    else index.candidates(
                        row,
                        expectation,
                        requirement.selector,
                        requirement.timing,
                        source_port=source_port,
                        output_target=output_target,
                    )
                )
                selected = bounded_list(
                    record
                    for record in scan
                    if _fields_match(
                        record,
                        _operation_selector(
                            requirement.selector,
                            requirement.required,
                            expectation.format,
                            row.facts,
                            scenario.generation_seed,
                            expectation.role,
                            legacy_windows_smb_handles=legacy_windows_smb_handles,
                        ),
                    )
                )
                exclusive = _exclusive_web_request(expectation, requirement)
                selector_count = len(selected)
                if exclusive:
                    allocated = assigned_rows.get(
                        (row.occurrence_id, expectation.expectation_id, ordinal), ()
                    )
                    selected = bounded_list(
                        record for record in selected if record_identity(record) in allocated
                    )
                    matched = bounded_list(
                        record
                        for record in selected
                        if not _web_fact_errors(record, requirement, row.facts)
                    )
                else:
                    matched = bounded_list(
                        record
                        for record in selected
                        # Zeek requirements already carry the rendered DNS answer.
                        if _fields_match(
                            record,
                            requirement.required,
                            native_dns_answers=expectation.format == "zeek_dns",
                        )
                        and all(value in record.raw for value in requirement.contains)
                    )
                requirement_diagnostics.append(
                    {
                        "selector": _bounded_facts(requirement.selector),
                        "required": _bounded_facts(requirement.required),
                        "contains": [value[:512] for value in requirement.contains[:5]],
                        "predicate_truncated": len(requirement.contains) > 5
                        or any(len(value) > 512 for value in requirement.contains),
                        "minimum": requirement.minimum,
                        "maximum": requirement.maximum,
                        "timing": requirement.timing,
                        "anchor": index.anchor(
                            row, expectation, requirement.timing, requirement.selector
                        ).isoformat(),
                        "tolerance_seconds": expectation.timing_tolerance_seconds,
                        "candidate_count": len(candidates),
                        **(
                            {
                                "selector_count": selector_count,
                                "expected_body_bytes": (row.facts.get("http") or {}).get(
                                    "response_body_len"
                                ),
                            }
                            if exclusive
                            else {}
                        ),
                        "selected_count": len(selected),
                        "matched_count": len(matched),
                        "selected_evidence": [
                            {
                                "path": record.source_path,
                                "line": record.line_number,
                                **(
                                    {"bytes_sent": record.fields.get("bytes_sent")}
                                    if exclusive
                                    else {}
                                ),
                                "time": index.time(record).isoformat()
                                if index.time(record)
                                else None,
                                "delta_seconds": (
                                    index.time(record)
                                    - index.anchor(
                                        row, expectation, requirement.timing, requirement.selector
                                    )
                                ).total_seconds()
                                if index.time(record)
                                else None,
                            }
                            for record in selected[:2]
                        ],
                    }
                )
                # Avoid borrowing an unrelated simultaneous row when semantic identities disagree.
                if expectation.expected == "absent":
                    found.extend(
                        record
                        for record in selected
                        if all(value in record.raw for value in requirement.contains)
                        and record_identity(record) not in owned_records
                    )
                    continue
                if requirement.expected == "absent":
                    if selected:
                        found.extend(selected)
                        cardinality_ok = False
                    continue
                if pivot_fields is not None and row.section == "storyline":
                    _collect_pivot_fields(
                        pivot_fields,
                        action.storyline_id,
                        row,
                        expectation,
                        requirement,
                        matched or selected,
                        matched,
                        index,
                    )
                found.extend(matched or selected)
                if len(matched) < requirement.minimum:
                    if selected:
                        facts_ok = False
                    else:
                        cardinality_ok = False
                if requirement.maximum is not None and len(selected) > requirement.maximum:
                    cardinality_ok = False
                if (
                    matched
                    and requirement.timing in {"point", "transport_close"}
                    and expectation.expected_time
                ):
                    if expectation.format == "proxy_access":
                        anchor = index.anchor(
                            row, expectation, requirement.timing, requirement.selector
                        )
                        correct_time = all(
                            _proxy_time_matches(
                                index.time(record),
                                anchor,
                                row.facts,
                                requirement.selector,
                                output_target,
                            )
                            for record in matched
                        )
                        time_ok &= correct_time
                        if (
                            tunnel
                            and requirement.selector.get("method") == "CONNECT"
                            and correct_time
                            and len(matched) == len(selected) == 1
                        ):
                            verified_proxy_setups[setup_key] = index.time(matched[0])
                    elif any(
                        index.time(record) is None
                        or abs(
                            (
                                index.time(record)
                                - index.anchor(
                                    row, expectation, requirement.timing, requirement.selector
                                )
                            ).total_seconds()
                        )
                        > (
                            0.001
                            if expectation.format == "windows_event_sysmon"
                            and requirement.selector.get("EventID") == 22
                            else expectation.timing_tolerance_seconds
                        )
                        for record in matched
                    ):
                        time_ok = False
                elif matched and requirement.timing == "interval":
                    network = row.facts.get("network") or {}
                    lower = min(row.time, expectation.expected_time or row.time).timestamp() - 2
                    upper = (
                        max(
                            (expectation.expected_time or row.time).timestamp(),
                            datetime.fromisoformat(network["closed_at"]).timestamp()
                            if network.get("closed_at")
                            else row.time.timestamp(),
                        )
                        + 2
                    )
                    if any(
                        index.time(record) is None
                        or not lower <= index.time(record).timestamp() <= upper
                        for record in matched
                    ):
                        time_ok = False
            if expectation.expected == "absent" or (
                expectation.format == "zeek_ocsp"
                and requirements
                and all(requirement.expected == "absent" for requirement in requirements)
            ):
                action.expected_absences += 1
                if found:
                    errors.append("unexpected_evidence")
                    unexpected_projections.add((capture_key, expectation.format))
            else:
                action.fact_checks += 1
                action.timing_checks += int(not policy_only)
                if found:
                    action.found += 1
                if not facts_ok:
                    action.fact_errors += 1
                    errors.append("factual_disagreement")
                if not time_ok:
                    action.timing_errors += 1
                    errors.append("timing_disagreement")
                if not cardinality_ok:
                    errors.append("missing_or_duplicate_evidence")
                if not found and not policy_only:
                    errors.append("missing_evidence")
            if (
                spec_type == "smb_activity"
                and spec.require_evidence
                and expectation.expected == "present"
                and expectation.format in smb_formats
                and found
                and not errors
                and not policy_only
                and (
                    row.facts.get("smb")
                    or (row.facts.get("auth") or {}).get("session_kind") == "smb"
                    or (row.facts.get("network") or {}).get("dst_port") == 445
                )
            ):
                observed_smb_intents.add(row.intent_id)
            if errors:
                action.incorrect += 1
                for code in sorted(set(errors)):
                    fail(
                        action,
                        code,
                        row,
                        expectation,
                        {
                            "expected": expectation.expected,
                            "reason": expectation.reason,
                            "requirements": requirement_diagnostics[:5],
                            "canonical_time": row.time.isoformat(),
                            "expected_time": expectation.expected_time.isoformat()
                            if expectation.expected_time
                            else None,
                            "timing_provenance": _timing_details(
                                expectation.provenance.get("timing")
                            ),
                            "required_facts": [
                                _bounded_facts({**requirement.selector, **requirement.required})
                                for requirement in requirements[:5]
                            ],
                            "evidence": [
                                {
                                    "source": record.source_instance or record.source_host,
                                    "line": record.line_number,
                                    "path": record.source_path,
                                    "fields": _bounded_facts(
                                        {
                                            key: next(
                                                (
                                                    _field_value(record.fields, alias)
                                                    for alias in key.split("|")
                                                    if _field_value(record.fields, alias)
                                                    is not None
                                                ),
                                                None,
                                            )
                                            for requirement in requirements[:5]
                                            for key in {
                                                **requirement.selector,
                                                **requirement.required,
                                            }
                                        }
                                    ),
                                }
                                for record in found[:2]
                            ],
                        },
                    )
            elif expectation.expected == "present":
                action.correct += 1
            if expectation.expected == "present" and spec is not None:
                bindings[row.intent_id].extend(found)
    required_kinds = source_event_contracts()["authored_kinds"]
    for identity, action in actions.items():
        if identity == BASELINE_EVIDENCE_ID:
            total = action.correct + action.incorrect
            action.score = 100 * action.correct / total if total else 100.0
            if not total:
                action.zero_check_reason = (
                    "expected_absence" if action.expected_absences else "no_configured_source"
                )
            continue
        outcome = document.intent_outcomes.get(identity, {})
        spec = specs[identity]
        allowed_noop = (
            outcome.get("status") == "no_op"
            and outcome.get("reason") == "workstation_already_locked"
            and spec.type == "workstation_lock"
        )
        if (
            outcome.get("status") == "no_op"
            and outcome.get("reason") == "outside_collection_window"
        ):
            from evidenceforge.utils.time import parse_duration, resolve_time_window

            start, end = resolve_time_window(scenario.time_window)
            text = intent_inputs[identity].authored_time
            try:
                at = (
                    start + parse_duration(text[1:])
                    if text.startswith("+")
                    else datetime.fromisoformat(text.replace("Z", "+00:00"))
                )
                allowed_noop = not start <= at < end
            except ValueError:
                allowed_noop = False
        if spec.type == "raw" and not allowed_noop:
            from .ground_truth_raw import validate_raw_expectation

            selected_formats = set(
                DEFAULT_SOURCE_CATALOG.expand(item["format"] for item in scenario.output.logs)
            )
            if spec.target_format in selected_formats:
                receipt = outcome.get("raw_expectation", {})
                expected, errors = validate_raw_expectation(
                    receipt, scenario, spec, intent_inputs[identity].system
                )
                candidates = bounded_list(
                    record
                    for record in records.get(spec.target_format, [])
                    if str(record.source_host or record.fields.get("hostname") or "").casefold()
                    in {
                        intent_inputs[identity].system.casefold(),
                        next(
                            (
                                str(getattr(host, "fqdn", None) or host.hostname).casefold()
                                for host in scenario.environment.systems
                                if host.hostname == intent_inputs[identity].system
                            ),
                            "",
                        ),
                    }
                    and _fields_match(
                        record,
                        {key: value for key, value in spec.fields.items() if key != "timestamp"},
                    )
                    and index.time(record) is not None
                    and receipt.get("time") is not None
                    and abs(
                        (
                            index.time(record) - datetime.fromisoformat(receipt["time"])
                        ).total_seconds()
                    )
                    <= 2
                )
                if errors or (expected and len(candidates) != 1) or (not expected and candidates):
                    action.incorrect += 1
                    fail(
                        action,
                        "raw_evidence_disagreement",
                        details=errors or {"expected": expected, "actual_count": len(candidates)},
                    )
                elif expected:
                    action.correct += 1
                    bindings[identity].extend(candidates)
                else:
                    action.expected_absences += 1

        if (
            not action.occurrences
            and not allowed_noop
            and not (outcome.get("status") == "modeled_outcome" and spec.type == "raw")
        ):
            action.incorrect += 1
            fail(action, "missing_canonical_occurrence")
        needed = required_kinds.get(spec.type)
        if spec.type == "macos_launch_item":
            needed = source_event_contracts()["authored_launch_item_consequences"][spec.operation]
        if action.occurrences and needed and not seen_by_intent[identity] & set(needed):
            action.incorrect += 1
            fail(action, "missing_required_consequence")
        if needed is None and spec.type != "raw":
            semantic_errors[identity].add("unsupported_authored_contract")
        root_required = (
            spec.type in {"connection", "beacon", "dns_query"}
            or spec.type == "process"
            and spec.outcome == "success"
        )
        if root_required and action.occurrences and identity not in root_matches:
            semantic_errors[identity].add("authored_typed_facts_disagreement")
        if (
            spec.type == "beacon"
            and spec.count is not None
            and ("proxy" not in seen_facts[identity] or _has_authored_http(spec))
        ):
            from evidenceforge.utils.time import parse_duration, resolve_time_window

            start, end = resolve_time_window(scenario.time_window)
            authored_time = intent_inputs[identity].authored_time
            if authored_time.startswith("+"):
                latest = (
                    start
                    + parse_duration(authored_time[1:])
                    + parse_duration(spec.interval) * max(0, spec.count - 1) * (1 + spec.jitter)
                )
                requests = (
                    http_request_counts[identity]
                    if "proxy" in seen_facts[identity]
                    else root_connection_counts[identity]
                )
                if latest < end and requests != spec.count and identity not in prevented_transports:
                    semantic_errors[identity].add("authored_sequence_cardinality_disagreement")
        if (
            _has_authored_http(spec)
            and action.occurrences
            and not http_request_counts[identity]
            and identity not in prevented_transports
        ):
            semantic_errors[identity].add("missing_authored_http_consequence")
        if (
            spec.type == "smb_activity"
            and spec.require_evidence
            and identity not in observed_smb_intents
        ):
            semantic_errors[identity].add("missing_required_smb_evidence")
        if spec.type == "smb_activity" and not allowed_noop:
            results = smb_results[identity]
            if spec.outcome != "auto" and (
                spec.outcome not in results or spec.outcome == "success" and results != {"success"}
            ):
                semantic_errors[identity].add("authored_storage_outcome_disagreement")
            if spec.outcome == "success" or results == {"success"}:
                required = source_event_contracts()["authored_smb_consequences"][spec.operation]
                if not set(required) & seen_by_intent[identity]:
                    semantic_errors[identity].add("missing_required_storage_consequence")
        if semantic_errors[identity]:
            action.incorrect += 1
            for code in sorted(semantic_errors[identity]):
                fail(action, code, check_id=f"intent:{identity}:typed-facts")
        if (
            spec.type == "process"
            and spec.outcome == "success"
            and getattr(spec, "command_line", None)
            and re.search(r"https?://[^\s'\"<>]+", spec.command_line)
            and action.occurrences
            and identity not in process_network_matches
        ):
            action.incorrect += 1
            fail(action, "missing_process_network_consequence")
        total = action.correct + action.incorrect
        action.score = 100 * action.correct / total if total else 100.0
        if not total:
            action.zero_check_reason = outcome.get("reason") or (
                "expected_absence" if action.expected_absences else "no_configured_source"
            )
    # An extra file can contain only foreign UIDs. No per-occurrence selector
    # would see those rows, so audit deployment independently of the authored facts.
    deployment_failures = 0
    if index.capture_counts:
        from evidenceforge.utils.time import resolve_time_window

        start, end = resolve_time_window(scenario.time_window)
        for (key, fmt), count in sorted(index.capture_counts.items()):
            if (key, fmt) in unexpected_projections:
                # Already charged as an unexpected projection in its action.
                continue
            if legacy_shared and key == "__unattributed_capture__":
                # Pre-split rows in a shared directory have no logical owner.
                # Keep auditing unrelated paths, even in a mixed inventory.
                family = SOURCE_FORMATS[fmt][0]
                shared_hosts = {
                    appliance(sensor)
                    for identity, sensor in routes.by_source.items()
                    if identity.startswith(family + ":") and routes.keys[identity] == identity
                }
                count = sum(
                    1
                    for record in index.buckets.get((fmt, key), ())
                    if PurePosixPath((record.source_path or "").replace("\\", "/"))
                    .parent.as_posix()
                    .casefold()
                    not in shared_hosts
                )
                if not count:
                    continue
            sensor = routes.by_key.get(key)
            source_id = sensor_id(sensor) if sensor else None
            source = inventory.get(source_id) if source_id else None
            if source is None:
                reason = "unrecognized_capture_path"
            elif not source.policy.enabled:
                reason = "disabled_source"
            elif fmt not in source.formats or fmt not in selected_formats:
                reason = "undeployed_format"
            elif not source.policy.capabilities.covers(
                required_capabilities(fmt, "", {}, "sensor")
            ):
                reason = "missing_capability"
            elif not any(
                (window.start is None or window.start < end)
                and (window.end is None or start < window.end)
                for window in source.policy.windows
            ):
                reason = "inactive_collection_window"
            elif fmt == "cisco_asa" and index.unconfigured_pat[key]:
                reason = "unconfigured_pat"
                count = index.unconfigured_pat[key]
            elif outside := _outside_capture_windows(index, key, fmt, source, sensor, start, end):
                reason = "outside_collection_window"
                count = outside
            else:
                continue
            deployment_failures += 1
            code = "unexpected_capture_evidence"
            counts[code] += 1
            samples.add(
                code,
                fmt,
                {
                    "check_id": f"deployment:{key}:{fmt}",
                    "intent_id": "deployment",
                    "storyline_id": None,
                    "occurrence_id": None,
                    "source_instance": source_id,
                    "format": fmt,
                    "rule": code,
                    "details": {"reason": reason, "records": count},
                },
            )
    values = list(actions.values())
    findings = samples.examples()
    uncertain = sorted(legacy_proxy_intents & other_http_destinations)
    if uncertain:
        limitations.add(
            f"{len(uncertain)} historical HTTP intents contain transactions to other destinations. Their native records can be verified, but the older ledger does not establish whether those transactions were caused by the authored action."
        )
    result = GroundTruthAgreementResult(
        # Each failing deployment is a separate failed check, independent
        # of the number of authored actions (including baseline-only runs).
        score=sum(a.score for a in values) / (len(values) + deployment_failures)
        if values or deployment_failures
        else 100,
        actions=values,
        findings=findings,
        failure_counts=dict(sorted(counts.items())),
        correct=sum(a.correct for a in values),
        incorrect=sum(a.incorrect for a in values) + deployment_failures,
        expected_absences=sum(a.expected_absences for a in values),
        coverage_gaps=sum(a.coverage_gaps for a in values),
        total_findings=sum(counts.values()),
        displayed_findings=len(findings),
        findings_truncated=sum(counts.values()) > len(findings),
        verification_limitations=sorted(limitations),
        uncertain_http_intents=uncertain,
    )
    return result, bindings
