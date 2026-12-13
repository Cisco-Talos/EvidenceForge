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

"""Scenario models for EvidenceForge.

This module defines Pydantic models for scenario files. These models describe
the computing environment, users, systems, personas, and storylines for log generation.

Note: Phase 1 implementation is simplified. Many fields are stored as-is without
LLM expansion or complex parsing. Phase 2/3 will add:
- LLM expansion of personas into detailed activity plans
- Work hours parsing into time distributions
- Semantic validation and cross-reference resolution
"""

import ipaddress
import math
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

import pytz
from pydantic import (
    BaseModel,
    ConfigDict,
    Discriminator,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)

from evidenceforge.config.compatibility import warn_legacy_config
from evidenceforge.config.work_schedule import WEEKDAYS, PersonaScheduleFields
from evidenceforge.models.evaluation_policy import EvaluationSettings
from evidenceforge.models.http import HttpMultipartEntitySpec
from evidenceforge.models.ids import IdsAlertAttachmentSpec
from evidenceforge.models.routing import LinkTap, RoutingTopology
from evidenceforge.models.workflows import (
    StoryWorkflowAssignment,
    WorkflowConfig,
    WorkflowId,
    WorkflowModel,
    WorkflowRef,
)
from evidenceforge.naming import SCENARIO_NAME_PATTERN
from evidenceforge.source_families import (
    FORMAT_FAMILIES,
    HOST_SOURCE_FAMILIES,
    SOURCE_FAMILY_NAMES,
    SOURCE_FORMAT_NAMES,
)

MAX_HTTP_RESPONSE_BODY_LEN = 10_000_000_000

_HOSTNAME_RE = re.compile(
    r"^(?!-)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,62}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,62}[a-zA-Z0-9])?)*$"
)

_WINDOWS_RESERVED_PATH_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}


def _normalize_smb_relative_path(value: str, field_name: str, *, allow_empty: bool) -> str:
    """Normalize and validate a case-insensitive Windows share-relative path."""

    normalized = value.replace("/", "\\").strip("\\")
    if not normalized:
        if allow_empty:
            return ""
        raise ValueError(f"{field_name} must name a share-relative path")
    if re.match(r"^[a-zA-Z]:", value) or value.startswith(("\\", "/")):
        raise ValueError(f"{field_name} must be relative to its share")
    parts = normalized.split("\\")
    for part in parts:
        if not part or part in {".", ".."}:
            raise ValueError(f"{field_name} cannot contain empty, '.' or '..' components")
        if ":" in part:
            raise ValueError(f"{field_name} cannot contain alternate data streams")
        if part.endswith((" ", ".")):
            raise ValueError(f"{field_name} components cannot end in a space or period")
        stem = part.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_PATH_NAMES:
            raise ValueError(f"{field_name} contains reserved Windows name {part!r}")
    return "\\".join(parts)


def _validate_windows_absolute_path(value: str, field_name: str) -> str:
    """Validate an absolute Windows drive path and normalize separators."""

    normalized = value.replace("/", "\\")
    if not re.match(r"^[a-zA-Z]:\\", normalized):
        raise ValueError(f"{field_name} must be an absolute Windows drive path")
    suffix = normalized[3:]
    if suffix:
        _normalize_smb_relative_path(suffix, field_name, allow_empty=True)
    return normalized


def _validate_posix_absolute_path(value: str, field_name: str) -> str:
    """Validate an absolute POSIX path while preserving a trailing directory marker."""

    if not value.startswith("/"):
        raise ValueError(f"{field_name} must be an absolute POSIX path")
    if "\\" in value:
        raise ValueError(f"{field_name} cannot contain Windows path separators")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError(f"{field_name} cannot contain control characters")
    if value == "/":
        return value
    trailing_separator = value.endswith("/") and value != "/"
    components = value.split("/")[1:]
    if trailing_separator:
        components = components[:-1]
    if any(not component or component in {".", ".."} for component in components):
        raise ValueError(f"{field_name} cannot contain empty, '.' or '..' components")
    normalized = "/" + "/".join(components)
    if trailing_separator:
        normalized += "/"
    return normalized


def _validate_platform_absolute_path(value: str, field_name: str) -> str:
    """Validate either an absolute Windows drive path or an absolute POSIX path."""

    if re.match(r"^[a-zA-Z]:[\\/]", value):
        return _validate_windows_absolute_path(value, field_name)
    if value.startswith("/"):
        return _validate_posix_absolute_path(value, field_name)
    raise ValueError(f"{field_name} must be an absolute Windows drive or POSIX path")


def _validate_hostname(v: str, field_name: str = "hostname") -> str:
    """Validate a bare hostname/FQDN — reject schemes, ports, paths, whitespace."""
    if not v:
        return v
    if "://" in v or "/" in v or ":" in v or " " in v or "\t" in v:
        raise ValueError(
            f"{field_name} must be a bare hostname (no scheme, port, path, or whitespace): {v!r}"
        )
    if not _HOSTNAME_RE.match(v):
        raise ValueError(f"{field_name} is not a valid hostname: {v!r}")
    return v


class TimeWindow(BaseModel):
    """Time window for log generation.

    Specifies when log generation should start and end. Either 'end' or 'duration'
    must be specified (but not both).

    Attributes:
        start: Start time in ISO 8601 UTC format (e.g., "2024-01-15T10:00:00Z")
        end: End time in ISO 8601 UTC format (mutually exclusive with duration)
        duration: Duration string like "10h", "3d", "2h30m" (mutually exclusive with end)
        warmup: Warm-up duration before start for state pre-population (default "8h").
            Events generated during warm-up populate DNS cache, process trees, sessions,
            and other internal state but are NOT written to output files. Minimum 1 hour.
    """

    start: datetime = Field(..., description="Start time (ISO 8601 UTC)")
    end: datetime | None = Field(None, description="End time (ISO 8601 UTC)")
    duration: str | None = Field(None, description="Duration string (e.g., '10h', '3d')")
    warmup: str | None = Field(
        default="8h",
        description="Warm-up duration before start for state pre-population (e.g., '8h', '2h'). "
        "Minimum 1 hour.",
    )

    @field_validator("duration")
    @classmethod
    def validate_duration_format(cls, v: str | None) -> str | None:
        """Validate duration format matches pattern like '10h', '3d', '2h30m', '5m30s'.

        Phase 1 only validates format, not semantics. Parsing into timedelta
        happens in utils/time.py.
        """
        if v is None:
            return None
        # Allow multiple digit-unit pairs like "2h30m", "5m30s", "500ms"
        if not re.match(r"^(\d+(ms|[hdms]))+$", v):
            raise ValueError(
                "Duration must match pattern like '10h', '3d', '2h30m', '5m30s', '500ms' "
                "(digits followed by d/h/m/s/ms units)"
            )
        return v

    @field_validator("warmup")
    @classmethod
    def validate_warmup_format(cls, v: str | None) -> str | None:
        """Validate warmup format and enforce minimum 1 hour."""
        if v is None:
            return None
        if not re.match(r"^(\d+(ms|[hdms]))+$", v):
            raise ValueError(
                "warmup must match pattern like '8h', '2h', '1h30m' "
                "(digits followed by d/h/m/s/ms units)"
            )
        # Enforce minimum 1 hour — warm-up is essential for realistic output
        from evidenceforge.utils.time import parse_duration

        duration = parse_duration(v)
        if duration.total_seconds() < 3600:
            raise ValueError(
                f"warmup must be at least 1 hour (got '{v}'). "
                "Warm-up pre-populates DNS cache, process trees, and sessions "
                "needed for realistic output."
            )
        return v

    @model_validator(mode="after")
    def check_end_or_duration(self):
        """Ensure exactly one of end or duration is specified."""
        if self.end is None and self.duration is None:
            raise ValueError("Either 'end' or 'duration' must be specified")
        if self.end is not None and self.duration is not None:
            raise ValueError("Cannot specify both 'end' and 'duration'")
        return self


class User(BaseModel):
    """User definition (simplified for Phase 1).

    Represents a user in the simulated environment who may generate log activity.

    Attributes:
        username: Username (alphanumeric, dot, dollar sign, dash, underscore)
        full_name: User's full name
        email: Email address (basic format validation)
        groups: List of group names this user belongs to
        enabled: If False, user generates no activity
        persona: Reference to a persona name (if None, no activity generated)
        primary_system: Primary system hostname for this user (optional)
    """

    username: str = Field(..., pattern=r"^[a-zA-Z0-9._$-]+$")
    full_name: str
    email: str
    groups: list[str] = Field(default_factory=list)
    enabled: bool = Field(default=True)
    persona: str | None = Field(None, description="Reference to persona name")
    primary_system: str | None = Field(None, description="Primary system hostname")
    browsing_intensity: str | None = Field(
        None,
        pattern="^(light|normal|heavy)$",
        description="Per-user browsing intensity override (takes precedence over persona)",
    )

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        """Basic email validation (format check only)."""
        if not re.match(r"^[a-zA-Z0-9._%+$-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", v):
            raise ValueError(f"Invalid email format: {v}")
        return v


class System(BaseModel):
    """System definition (simplified for Phase 1).

    Represents a computer system (workstation, server, domain controller)
    in the simulated environment.

    Attributes:
        hostname: Hostname (RFC 1123 compliant)
        ip: IPv4 or IPv6 address
        os: Operating system name/version (e.g., "Windows 10", "Linux Ubuntu 20.04")
        type: System type (workstation|server|domain_controller)
        os_build: Optional exact OS build identity
        architecture: Optional host CPU architecture
        assigned_user: Username of assigned user (for workstations)
        services: List of running services (e.g., ["IIS", "SSH", "SQL Server"])
    """

    hostname: str = Field(..., pattern="^[a-zA-Z0-9][a-zA-Z0-9.-]*$")
    ip: str
    os: str
    os_build: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description=(
            "Optional exact OS build identity, such as '10.0.22631.3880' or '6.8.0-45-generic'."
        ),
    )
    architecture: Literal["x86", "x64", "arm64"] | None = Field(
        default=None,
        description="Optional host CPU architecture used for deployment and binary identity.",
    )
    type: str = Field(..., pattern="^(workstation|server|domain_controller)$")
    assigned_user: str | None = None
    services: list[str] = Field(default_factory=list)
    roles: list[str] = Field(
        default_factory=list,
        description="System roles: forward_proxy, web_server, dns_server, mail_server, etc.",
    )
    public_hostnames: list[str] = Field(
        default_factory=list,
        description="Public DNS names for internet-facing services (e.g., 'ehr-portal.example.com'). "
        "Used for TLS SNI / HTTP Host in external inbound traffic.",
    )

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        """Validate IPv4 or IPv6 address."""
        try:
            ipaddress.ip_address(v)
        except ValueError as e:
            raise ValueError(f"Invalid IP address: {v}") from e
        return v

    @field_validator("public_hostnames")
    @classmethod
    def validate_public_hostnames(cls, v: list[str]) -> list[str]:
        """Validate each public hostname is a bare FQDN."""
        return [_validate_hostname(h, "public_hostnames") for h in v]

    @field_validator("os_build")
    @classmethod
    def normalize_os_build(cls, value: str | None) -> str | None:
        """Normalize an optional exact build without interpreting vendor syntax."""

        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("os_build must not be empty")
        return normalized


class Group(BaseModel):
    """Group definition (simplified for Phase 1).

    Represents a user group in the simulated environment.

    Attributes:
        name: Group name
        description: Optional group description
        members: List of usernames in this group
        permissions: Optional list of permissions (Phase 1: stored as strings)
    """

    name: str
    description: str | None = None
    members: list[str] = Field(default_factory=list)
    permissions: list[str] | None = None


class WindowsIdentityOverride(BaseModel):
    """Optional per-user Windows account override."""

    scope: Literal["auto", "domain", "local", "disabled"] = Field(default="auto")
    account_name: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9._$-]+$")
    sid: str | None = Field(
        default=None,
        pattern=r"^S-1-5-(18|19|20|21-\d+-\d+-\d+-\d+)$",
        description="Optional explicit Windows SID. SID uniqueness is per Windows namespace.",
    )


class LinuxIdentityOverride(BaseModel):
    """Optional per-user Linux account override."""

    scope: Literal["auto", "directory", "local", "disabled"] = Field(default="auto")
    account_name: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9._-]+$")
    uid: int | None = Field(default=None, ge=0, le=60_000)
    gid: int | None = Field(default=None, ge=0, le=60_000)
    home: str | None = Field(default=None)
    shell: str | None = Field(default=None)


class UserIdentityOverride(BaseModel):
    """Optional platform account overrides for one logical scenario user."""

    windows: WindowsIdentityOverride | None = None
    linux: LinuxIdentityOverride | None = None


class IdentityConfig(BaseModel):
    """Optional identity-directory defaults and per-user overrides."""

    windows_default_scope: Literal["auto", "domain", "local"] = Field(default="auto")
    linux_default_scope: Literal["directory", "local"] = Field(default="directory")
    windows_account_control: dict[str, set[Literal["DONT_REQUIRE_PREAUTH"]]] = Field(
        default_factory=dict,
        description=(
            "Explicit Windows account-control flags keyed by user, machine, or service principal"
        ),
    )
    users: dict[str, UserIdentityOverride] = Field(default_factory=dict)

    @field_validator("users", "windows_account_control")
    @classmethod
    def override_account_names_are_simple(cls, v: dict[str, Any]) -> dict[str, Any]:
        """Reject identity/account-control keys that cannot be simple principals."""
        invalid = sorted(name for name in v if not re.match(r"^[a-zA-Z0-9._$-]+$", name))
        if invalid:
            raise ValueError(f"invalid identity override account names: {', '.join(invalid)}")
        return v


class Persona(PersonaScheduleFields):
    """Persona definition with optional LLM expansion fields.

    Phase 1: Basic string descriptions (typical_activities, work_hours)
    Phase 2.4: Add optional expanded_activities for future LLM population
    Phase 2.6: Persona-based activity generation uses expanded_activities
    Phase 3.1: LLM expands descriptions into expanded_activities

    Attributes:
        name: Persona name (e.g., "developer", "accountant")
        description: Natural language behavior description
        typical_activities: List of typical activities (Phase 1: stored as strings)
        work_hours: Work hours description (e.g., "9am-5pm", "8:30am-5:30pm (lunch 12pm-1pm)")
        application_usage: List of applications this persona uses
        risk_profile: Activity risk level (low|medium|high)
        expanded_activities: Optional detailed activity sequences (Phase 3.1 LLM-populated)
        work_hours_parsed: Optional parsed work hours distribution (auto-populated)
        activity_intensity: Optional per-activity-type intensity overrides (events/hour)
    """

    # Phase 1 fields (required/default)
    name: str
    description: str
    typical_activities: list[str] = Field(default_factory=list)
    work_hours: str = Field(default="9am-5pm")
    application_usage: list[str] = Field(default_factory=list)
    risk_profile: str = Field(default="medium", pattern="^(low|medium|high)$")
    browsing_intensity: str = Field(
        default="normal",
        pattern="^(light|normal|heavy)$",
        description="Browsing session depth: light (1 page), normal (1-2 pages), heavy (2-4 pages)",
    )

    # Phase 2.4 optional fields (backward compatible - prepare for future LLM expansion)
    expanded_activities: list[dict[str, Any]] | None = Field(
        None, description="Detailed activity sequences (populated by LLM in Phase 3.1)"
    )
    work_hours_parsed: dict[str, Any] | None = Field(
        None, description="Parsed work hours distribution (auto-populated from work_hours)"
    )
    activity_intensity: dict[str, int] | None = Field(
        None, description="Per-activity-type intensity overrides (events/hour)"
    )

    model_config = ConfigDict(extra="forbid")

    @property
    def effective_work_hours(self) -> dict[str, Any] | None:
        """Recover old empty overnight caches without rewriting a frozen scenario document."""
        parsed = self.work_hours_parsed
        if parsed and not parsed.get("hours") and parsed.get("start", 0) > parsed.get("end", 24):
            from evidenceforge.utils.time import work_hour_distribution

            lunch_start, lunch_end = parsed.get("lunch") or (None, None)
            return work_hour_distribution(parsed["start"], parsed["end"], lunch_start, lunch_end)
        return parsed

    def allows_shift_day(self, weekday: int) -> bool:
        """Return whether a shift may start on this local weekday."""
        if self.work_days:
            return WEEKDAYS[weekday] in self.work_days
        return weekday < 5 or self.name.lower() in {"sysadmin", "security_analyst", "help_desk"}

    def shift_active_at(self, local: datetime) -> bool:
        """Test an already localized hour using the shift's start day and lunch buckets."""
        from evidenceforge.utils.time import shift_weekday

        parsed = self.effective_work_hours or {}
        return local.hour in parsed.get("hours", ()) and self.allows_shift_day(
            shift_weekday(local.weekday(), local.hour, parsed)
        )

    @property
    def uses_shift_traffic_window(self) -> bool:
        """Apply the persona window in place of the legacy daytime traffic default."""
        hours = self.effective_work_hours or {}
        return bool(
            self.work_timezone or self.work_days or hours.get("start", 0) > hours.get("end", 24)
        )

    @model_validator(mode="after")
    def parse_work_hours_on_load(self) -> "Persona":
        """Auto-populate work_hours_parsed if not provided.

        Phase 2.4: Parse work_hours string into structured time distribution.
        """
        if self.work_hours_parsed is None and self.work_hours:
            try:
                # Import here to avoid circular dependency
                from evidenceforge.utils.time import parse_work_hours

                self.work_hours_parsed = parse_work_hours(self.work_hours)
            except ValueError:
                # If parsing fails, leave work_hours_parsed as None
                # This maintains backward compatibility with invalid work_hours strings
                pass
        return self


class NetworkIdentity(BaseModel):
    """Scenario-local network identity for authored host/IP ownership."""

    id: str = Field(..., pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    hosts: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    dns: bool = True

    @field_validator("hosts")
    @classmethod
    def validate_hosts(cls, v: list[str]) -> list[str]:
        return [_validate_hostname(host, "network_identities.hosts") for host in v]

    @field_validator("ips")
    @classmethod
    def validate_ips(cls, v: list[str]) -> list[str]:
        for value in v:
            try:
                ipaddress.ip_address(value)
            except ValueError as exc:
                raise ValueError(f"network identity IP is invalid: {value!r}") from exc
        return v

    @model_validator(mode="after")
    def require_host_or_ip(self) -> "NetworkIdentity":
        if not self.hosts and not self.ips:
            raise ValueError("network identity must define at least one host or IP")
        return self

    model_config = ConfigDict(extra="forbid")


class TrafficAudience(BaseModel):
    """Audience selector for scenario-local baseline traffic shaping."""

    users: list[str] = Field(default_factory=list)
    personas: list[str] = Field(default_factory=list)
    groups: list[str] = Field(default_factory=list)
    systems: list[str] = Field(default_factory=list)
    external_client_classes: list[str] = Field(default_factory=list)

    model_config = ConfigDict(extra="forbid")


class TrafficEndpoint(BaseModel):
    """Destination or target endpoint for a traffic affinity."""

    identity: str | None = None
    system: str | None = None
    host: str | None = None
    ip: str | None = None
    port: int = Field(default=443, ge=1, le=65535)
    proto: Literal["tcp", "udp", "icmp"] = "tcp"
    service: str | None = None

    @field_validator("host")
    @classmethod
    def validate_host(cls, v: str | None) -> str | None:
        if v is not None:
            return _validate_hostname(v, "traffic endpoint host")
        return v

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str | None) -> str | None:
        if v is not None:
            try:
                ipaddress.ip_address(v)
            except ValueError as exc:
                raise ValueError(f"traffic endpoint IP is invalid: {v!r}") from exc
        return v

    @model_validator(mode="after")
    def require_identity_host_or_ip(self) -> "TrafficEndpoint":
        if not self.identity and not self.system and not self.host and not self.ip:
            raise ValueError("traffic endpoint must define identity, system, host, or ip")
        return self

    model_config = ConfigDict(extra="forbid")


class WeightedHttpMethodProfile(BaseModel):
    """HTTP behavior owned by one route/method combination."""

    statuses: dict[str, float] = Field(default_factory=lambda: {"200": 1.0})
    request_body_bytes: list[int] | None = None
    request_content_type: str | None = None
    request_wire_filename: str | None = None
    request_multipart: HttpMultipartEntitySpec | None = None
    response_body_bytes: list[int] | None = None
    response_multipart: HttpMultipartEntitySpec | None = None
    content_type: str = "text/html"

    @field_validator("statuses")
    @classmethod
    def validate_statuses(cls, v: dict[str, float]) -> dict[str, float]:
        if not v:
            raise ValueError("statuses must not be empty")
        total = 0.0
        for status, weight in v.items():
            try:
                status_int = int(status)
            except ValueError as exc:
                raise ValueError(f"HTTP status must be numeric, got {status!r}") from exc
            if status_int < 100 or status_int > 599:
                raise ValueError(f"HTTP status must be between 100 and 599, got {status!r}")
            if weight <= 0:
                raise ValueError(f"HTTP status weight must be > 0 for {status!r}")
            total += weight
        if total <= 0:
            raise ValueError("statuses must include at least one positive weight")
        return v

    @field_validator("request_body_bytes", "response_body_bytes")
    @classmethod
    def validate_byte_range(cls, v: list[int] | None, info: ValidationInfo) -> list[int] | None:
        if v is None:
            return v
        if len(v) != 2:
            raise ValueError(f"{info.field_name} must contain exactly two integers")
        if not all(isinstance(item, int) for item in v):
            raise ValueError(f"{info.field_name} values must be integers")
        if v[0] < 0 or v[1] < 0 or v[0] > v[1]:
            raise ValueError(f"{info.field_name} must be a non-negative [lo, hi] range")
        return v

    @model_validator(mode="after")
    def multipart_owns_body_size(self) -> "WeightedHttpMethodProfile":
        """Keep profiled multipart serialization authoritative for outer body length."""

        if self.request_multipart is not None and self.request_body_bytes is not None:
            raise ValueError("request_multipart is mutually exclusive with request_body_bytes")
        if self.response_multipart is not None and self.response_body_bytes is not None:
            raise ValueError("response_multipart is mutually exclusive with response_body_bytes")
        return self

    model_config = ConfigDict(extra="forbid")


class WebRouteProfile(BaseModel):
    """Route-owned HTTP behavior for baseline web affinities."""

    path: str
    weight: float = Field(default=1.0, gt=0)
    methods: dict[str, WeightedHttpMethodProfile]

    @field_validator("path")
    @classmethod
    def validate_path(cls, v: str) -> str:
        if not v.startswith("/") or any(char.isspace() for char in v):
            raise ValueError("route path must start with '/' and contain no whitespace")
        return v

    @field_validator("methods")
    @classmethod
    def validate_methods(
        cls,
        v: dict[str, WeightedHttpMethodProfile],
    ) -> dict[str, WeightedHttpMethodProfile]:
        if not v:
            raise ValueError("route methods must not be empty")
        safe = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
        normalized: dict[str, WeightedHttpMethodProfile] = {}
        for method, profile in v.items():
            method_upper = method.upper()
            if safe.fullmatch(method_upper) is None:
                raise ValueError(f"invalid HTTP method token: {method!r}")
            normalized[method_upper] = profile
        return normalized

    model_config = ConfigDict(extra="forbid")


class WebRequestProfile(BaseModel):
    """Route-aware HTTP request profile for a baseline web affinity."""

    routes: list[WebRouteProfile] = Field(default_factory=list)

    model_config = ConfigDict(extra="forbid")


class ConnectionProfile(BaseModel):
    """Generic connection behavior for non-HTTP baseline affinities."""

    durations: list[float] | None = None
    orig_bytes: list[int] | None = None
    resp_bytes: list[int] | None = None
    conn_states: dict[str, float] = Field(default_factory=lambda: {"SF": 1.0})

    @field_validator("durations")
    @classmethod
    def validate_duration_range(cls, v: list[float] | None) -> list[float] | None:
        if v is None:
            return v
        if len(v) != 2 or v[0] < 0 or v[1] < v[0]:
            raise ValueError("durations must be a non-negative [lo, hi] range")
        return v

    @field_validator("orig_bytes", "resp_bytes")
    @classmethod
    def validate_byte_ranges(cls, v: list[int] | None, info: ValidationInfo) -> list[int] | None:
        if v is None:
            return v
        if len(v) != 2:
            raise ValueError(f"{info.field_name} must contain exactly two integers")
        if v[0] < 0 or v[1] < v[0]:
            raise ValueError(f"{info.field_name} must be a non-negative [lo, hi] range")
        return v

    @field_validator("conn_states")
    @classmethod
    def validate_conn_states(cls, v: dict[str, float]) -> dict[str, float]:
        if not v:
            raise ValueError("conn_states must not be empty")
        for state, weight in v.items():
            if not state:
                raise ValueError("conn_state keys must not be empty")
            if weight <= 0:
                raise ValueError(f"conn_state weight must be > 0 for {state!r}")
        return v

    model_config = ConfigDict(extra="forbid")


class TrafficAffinity(BaseModel):
    """Scenario-owned benign baseline traffic shape."""

    name: str = Field(..., pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    kind: Literal["web", "connection"]
    direction: Literal["outbound", "inbound", "internal"]
    destination: TrafficEndpoint | None = None
    target: TrafficEndpoint | None = None
    audience: TrafficAudience = Field(default_factory=TrafficAudience)
    weight: float = Field(default=1.0, gt=0)
    participation: float = Field(default=1.0, ge=0.0, le=1.0)
    per_client_sessions: list[int] = Field(default_factory=lambda: [1, 3])
    cadence: Literal["diffuse", "business_hours", "periodic"] | None = None
    request_profile: WebRequestProfile | None = None
    connection_profile: ConnectionProfile | None = None
    seed: int | None = None

    @field_validator("per_client_sessions")
    @classmethod
    def validate_session_range(cls, v: list[int]) -> list[int]:
        if len(v) != 2:
            raise ValueError("per_client_sessions must contain exactly two integers")
        if v[0] < 0 or v[1] < v[0]:
            raise ValueError("per_client_sessions must be a non-negative [lo, hi] range")
        return v

    @model_validator(mode="after")
    def validate_direction_endpoint(self) -> "TrafficAffinity":
        if self.direction == "inbound":
            if self.target is None:
                raise ValueError("inbound traffic affinities require target")
        elif self.destination is None:
            raise ValueError(f"{self.direction} traffic affinities require destination")
        if self.kind == "web" and self.connection_profile is not None:
            raise ValueError("web traffic affinities use request_profile, not connection_profile")
        if self.kind == "connection" and self.request_profile is not None:
            raise ValueError(
                "connection traffic affinities use connection_profile, not request_profile"
            )
        return self

    model_config = ConfigDict(extra="forbid")


class TrafficSuppression(BaseModel):
    """Scoped down-ranking/removal of default baseline traffic."""

    direction: Literal["outbound", "inbound", "internal"] | None = None
    kind: Literal["web", "connection"] | None = None
    identities: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    audience: TrafficAudience = Field(default_factory=TrafficAudience)
    factor: float = Field(ge=0.0, le=1.0)

    @field_validator("domains")
    @classmethod
    def validate_domains(cls, v: list[str]) -> list[str]:
        return [_validate_hostname(domain, "traffic_suppression.domains") for domain in v]

    model_config = ConfigDict(extra="forbid")


class BaselineActivity(BaseModel):
    """Baseline activity configuration.

    Defines the baseline ("normal") activity level and variation for the environment.
    The intensity field scales ALL background traffic types (user activity, web server
    top-level actions, DNS, SMB, Kerberos, LDAP, persona connections) via traffic_rates.yaml.

    Attributes:
        description: Natural language description of baseline activity
        intensity: Activity intensity (low|medium|high) — scales all traffic types
        variation: Timing variation (low|medium|high)
                  Mapping: low=±10%, medium=±25%, high=±50% stddev
        suspicious_noise: Level of suspicious-but-benign ambient noise
                  low=~1/hr, medium=~2/hr, high=~3/hr, ludicrous=~5/hr (default: high)
        traffic_rates: Optional per-traffic-type rate overrides. Values can be:
                  int (fixed rate), [lo, hi] range, or preset name (low|medium|high).
    """

    description: str
    intensity: str = Field(..., pattern="^(low|medium|high)$")
    variation: str = Field(..., pattern="^(low|medium|high)$")
    suspicious_noise: str = Field(
        default="high",
        pattern="^(low|medium|high|ludicrous)$",
        description="Level of suspicious-but-benign ambient noise (default: high)",
    )
    traffic_rates: dict[str, int | list[int] | str] | None = Field(
        default=None,
        description=(
            "Per-traffic-type rate overrides. Keys: user_activity, web, dns_interval, "
            "ntp, smb_interval, kerberos, ldap, persona_connections. "
            "Values: int (fixed rate), [lo, hi] range, or preset name (low|medium|high)."
        ),
    )
    traffic_affinities: list[TrafficAffinity] = Field(
        default_factory=list,
        description="Scenario-owned benign traffic shaping rules for baseline generation.",
    )
    traffic_suppression: list[TrafficSuppression] = Field(
        default_factory=list,
        description="Scoped down-ranking or removal of default baseline traffic.",
    )

    workflows: WorkflowConfig | None = Field(default=None, exclude_if=lambda value: value is None)

    @field_validator("traffic_rates")
    @classmethod
    def validate_traffic_rates(
        cls, v: dict[str, int | list[int] | str] | None
    ) -> dict[str, int | list[int] | str] | None:
        if v is None:
            return v
        from evidenceforge.config.traffic_rates import (
            MAX_TRAFFIC_RATE_OVERRIDE,
            VALID_TRAFFIC_TYPES,
        )

        valid_presets = {"low", "medium", "high"}
        for key, val in v.items():
            if key not in VALID_TRAFFIC_TYPES:
                raise ValueError(
                    f"Unknown traffic type {key!r}. Valid keys: {sorted(VALID_TRAFFIC_TYPES)}"
                )
            if isinstance(val, int):
                if val <= 0:
                    raise ValueError(
                        f"traffic_rates[{key!r}]: integer value must be > 0, got {val}"
                    )
                if val > MAX_TRAFFIC_RATE_OVERRIDE:
                    raise ValueError(
                        f"traffic_rates[{key!r}]: integer value must be <= "
                        f"{MAX_TRAFFIC_RATE_OVERRIDE}, got {val}"
                    )
            elif isinstance(val, list):
                if len(val) != 2:
                    raise ValueError(
                        f"traffic_rates[{key!r}]: list must have exactly 2 elements [lo, hi]"
                    )
                if not all(isinstance(x, int) for x in val):
                    raise ValueError(f"traffic_rates[{key!r}]: list elements must be integers")
                if val[0] <= 0 or val[1] <= 0:
                    raise ValueError(f"traffic_rates[{key!r}]: values must be > 0")
                if val[0] > MAX_TRAFFIC_RATE_OVERRIDE or val[1] > MAX_TRAFFIC_RATE_OVERRIDE:
                    raise ValueError(
                        f"traffic_rates[{key!r}]: values must be <= "
                        f"{MAX_TRAFFIC_RATE_OVERRIDE}, got {val}"
                    )
                if val[0] > val[1]:
                    raise ValueError(
                        f"traffic_rates[{key!r}]: lo ({val[0]}) must be <= hi ({val[1]})"
                    )
            elif isinstance(val, str):
                if val not in valid_presets:
                    raise ValueError(
                        f"traffic_rates[{key!r}]: preset must be one of "
                        f"{sorted(valid_presets)}, got {val!r}"
                    )
            else:
                raise ValueError(
                    f"traffic_rates[{key!r}]: value must be int, [lo, hi] list, "
                    f"or preset name (low|medium|high), got {type(val).__name__}"
                )
        return v

    model_config = ConfigDict(extra="forbid")


# --- Phase 8.4: Per-event-type Pydantic models for typed storyline declarations ---


class _EventSpecBase(BaseModel):
    """Base for all event spec models. Common optional metadata fields."""

    technique: str | None = None  # MITRE ATT&CK technique ID (for GROUND_TRUTH.md)
    description: str | None = None  # Human-readable description (for GROUND_TRUTH.md)
    model_config = ConfigDict(extra="forbid")


class _IdsAttachableEventSpec(_EventSpecBase):
    """Base for typed events that own one or more canonical network transports."""

    ids_alerts: list[IdsAlertAttachmentSpec] = Field(
        default_factory=list,
        description="IDS signatures asserted on each owned sensor-observable transport.",
    )

    @field_validator("ids_alerts")
    @classmethod
    def validate_unique_ids_alerts(
        cls, v: list[IdsAlertAttachmentSpec]
    ) -> list[IdsAlertAttachmentSpec]:
        """Reject duplicate SID attachments on one authored event."""

        sids = [attachment.sid for attachment in v]
        if len(sids) != len(set(sids)):
            raise ValueError("ids_alerts must not contain duplicate SIDs")
        return v


class ProcessEventSpec(_EventSpecBase):
    """Process execution event (generates 4688, Sysmon 1, eCAR PROCESS/CREATE)."""

    type: Literal["process"] = "process"
    process_name: str
    command_line: str | None = None  # defaults to process_name at generation time
    process_ref: str | None = None  # Optional durable ref for explicit parent/child lineage
    parent_ref: str | None = None  # Optional process_ref to use as this process parent
    supplementary: Literal["auto", "none"] = "auto"
    launch_method: Literal["finder"] | None = Field(
        default=None, description="Explicit fresh regular-app Finder launch on a supported Mac"
    )

    outcome: Literal["success", "denied", "exec_failed", "policy_refused"] = "success"

    @model_validator(mode="after")
    def bounded_unsuccessful_process(self) -> "ProcessEventSpec":
        """A no-new-execution outcome requires its existing caller, never a new child."""
        if self.launch_method is not None and (
            self.outcome != "success"
            or self.parent_ref is not None
            or not self.process_name.startswith("/")
            or ".app/Contents/MacOS/" not in self.process_name
        ):
            raise ValueError("Finder launch requires a successful fresh app and no parent_ref")
        if self.outcome != "success":
            label = {
                "denied": "Denied process launch",
                "exec_failed": "Returning exec failure",
                "policy_refused": "App-policy refusal",
            }[self.outcome]
            if not self.parent_ref or self.process_ref is not None:
                raise ValueError(f"{label} requires parent_ref and forbids process_ref")
            if (
                not self.process_name.startswith("/")
                or self.process_name == "/"
                or "\0" in self.process_name
            ):
                raise ValueError(f"{label} requires an absolute Mac executable path")
            if self.outcome == "policy_refused":
                from evidenceforge.events.macos_policy import validate_policy_refusal_image

                validate_policy_refusal_image(self.process_name)
        return self


class LogonEventSpec(_EventSpecBase):
    """Authentication event (generates 4624, 4672, eCAR USER_SESSION/LOGIN).

    A storyline Type 9 uses the host's active local desktop user as the caller/local
    token identity and the storyline actor as the outbound credential identity.
    """

    type: Literal["logon"] = "logon"
    logon_type: int = 3
    source_ip: str | None = None


class FailedLogonEventSpec(_EventSpecBase):
    """Failed authentication event (generates 4625, eCAR USER_SESSION/LOGIN failure).

    If target_username is set, the failed logon targets that user (e.g., help desk
    testing a locked-out account). Otherwise, the actor is used as the target.
    """

    type: Literal["failed_logon"] = "failed_logon"
    source_ip: str | None = None
    logon_type: int = 3
    target_username: str | None = None

    @field_validator("logon_type")
    @classmethod
    def reject_new_credentials_failure(cls, v: int) -> int:
        """Reject NewCredentials as an inbound authentication failure."""

        if v == 9:
            raise ValueError(
                "failed logon_type 9 is not a remote authentication attempt; "
                "model the outbound authentication failure instead"
            )
        return v


class LogoffEventSpec(_EventSpecBase):
    """Logoff event (generates 4634, eCAR USER_SESSION/LOGOUT)."""

    type: Literal["logoff"] = "logoff"


class ConnectionEventSpec(_IdsAttachableEventSpec):
    """Network connection event (generates Zeek conn, eCAR FLOW, optionally web_access/zeek_http)."""

    type: Literal["connection"] = "connection"
    dst_ip: str
    dst_port: int = 443
    hostname: str | None = None  # Domain name for DNS/SSL SNI (omit for raw-IP C2)
    service: str | None = None  # ssl, http, etc.
    source_ip: str | None = None
    # HTTP fields (when service=http, produces correlated web_access + zeek_http)
    method: str | None = None  # GET, POST, etc.
    uri: str | None = None  # Request URI path
    status_code: int | None = None  # HTTP response status
    user_agent: str | None = None  # Client User-Agent string
    referrer: str | None = None  # Referer header value (None = auto-generated)
    request_body_len: int | None = Field(
        default=None, ge=0, le=MAX_HTTP_RESPONSE_BODY_LEN
    )  # Exact transmitted HTTP request entity size
    request_multipart: HttpMultipartEntitySpec | None = None
    response_body_len: int | None = Field(
        default=None, ge=0, le=MAX_HTTP_RESPONSE_BODY_LEN
    )  # Override auto-sized response bytes
    response_multipart: HttpMultipartEntitySpec | None = None
    # Override auto-sized byte counts and connection outcome
    orig_bytes: int | None = None  # Originator payload bytes (large for exfil)
    resp_bytes: int | None = None  # Responder payload bytes (large for downloads)
    conn_state: str | None = None  # Connection outcome (default: SF for storyline)

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, v: str | None) -> str | None:
        """Validate hostname is a bare FQDN (no scheme/port/path)."""
        if v is not None:
            _validate_hostname(v, "connection.hostname")
        return v


class SmbFileSelector(BaseModel):
    """AND-combined selector over a compiled share catalog."""

    path_glob: str | None = None
    extensions: list[str] = Field(default_factory=list)
    tags_any: list[str] = Field(default_factory=list)
    min_size_bytes: int | None = Field(default=None, ge=0)
    max_size_bytes: int | None = Field(default=None, ge=0)

    @field_validator("extensions")
    @classmethod
    def normalize_extensions(cls, value: list[str]) -> list[str]:
        normalized = [
            item.lower() if item.startswith(".") else f".{item.lower()}" for item in value
        ]
        if len(normalized) != len(set(normalized)):
            raise ValueError("selector extensions must be unique")
        return normalized

    @model_validator(mode="after")
    def validate_selector(self) -> "SmbFileSelector":
        if not any(
            (
                self.path_glob,
                self.extensions,
                self.tags_any,
                self.min_size_bytes is not None,
                self.max_size_bytes is not None,
            )
        ):
            raise ValueError("SMB selector must define at least one criterion")
        if (
            self.min_size_bytes is not None
            and self.max_size_bytes is not None
            and self.min_size_bytes > self.max_size_bytes
        ):
            raise ValueError("selector min_size_bytes must be <= max_size_bytes")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class SmbShareLocation(BaseModel):
    """A location inside a modeled SMB disk share."""

    type: Literal["share"] = "share"
    share: str = Field(
        ...,
        description=(
            "Exact case-insensitive compiled <system>.<share-id> reference; bare share IDs "
            "and display names are not valid."
        ),
    )
    file_ref: str | None = None
    path: str | None = None
    directory: str | None = None
    selector: SmbFileSelector | None = None

    @field_validator("path", "directory")
    @classmethod
    def normalize_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _normalize_smb_relative_path(value, "SMB share path", allow_empty=False)

    @model_validator(mode="after")
    def validate_locator(self) -> "SmbShareLocation":
        locator_count = sum(
            value is not None for value in (self.file_ref, self.path, self.directory, self.selector)
        )
        if locator_count > 1:
            raise ValueError(
                "share location accepts at most one of file_ref, path, directory, or selector"
            )
        if self.file_ref == "auto" or self.path == "auto" or self.directory == "auto":
            raise ValueError("omit the SMB locator to request automatic selection")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class SmbClientLocation(BaseModel):
    """An OS-native local path on the initiating modeled client."""

    type: Literal["client"] = "client"
    path: str | None = None
    directory: str | None = None
    file_set: str | None = Field(
        default=None,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$",
        description="Exact case-insensitive environment.storage.file_sets ID.",
    )
    file_ref: str | None = None
    selector: SmbFileSelector | None = None

    @field_validator("path", "directory")
    @classmethod
    def validate_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_platform_absolute_path(value, "SMB client path")

    @model_validator(mode="after")
    def validate_locator(self) -> "SmbClientLocation":
        if self.path is not None and self.directory is not None:
            raise ValueError("client location accepts only one of path or directory")
        if self.file_ref is not None and self.selector is not None:
            raise ValueError("client file-set location accepts only one of file_ref or selector")
        if (self.file_ref is not None or self.selector is not None) and self.file_set is None:
            raise ValueError("client file_ref and selector require file_set")
        if self.file_set is not None and self.path is not None:
            raise ValueError("client file_set cannot be combined with one standalone path")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


SmbLocation = Annotated[SmbShareLocation | SmbClientLocation, Discriminator("type")]


class SmbExternalClient(BaseModel):
    """Unmodeled SMB initiator that produces no client-host telemetry."""

    type: Literal["external"] = "external"
    ip: str
    hostname: str | None = None

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(f"SMB external client IP is invalid: {value!r}") from exc
        return value

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str | None) -> str | None:
        if value is not None:
            return _validate_hostname(value, "smb_activity.client.hostname")
        return value

    model_config = ConfigDict(extra="forbid", frozen=True)


class SmbBatchSpec(BaseModel):
    """Bounded selection controls for one SMB activity burst."""

    count: int | None = Field(default=None, gt=0, le=64)
    fraction: float | None = Field(default=None, gt=0.0, le=1.0)
    all: bool | None = None
    duration: str | None = None

    @field_validator("duration")
    @classmethod
    def validate_duration(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"(\d+(?:ms|[dhms]))+", value):
            raise ValueError("SMB batch duration must be a duration like '4m' or '30s'")
        return value

    @model_validator(mode="after")
    def validate_mode(self) -> "SmbBatchSpec":
        selected = sum(
            (
                self.count is not None,
                self.fraction is not None,
                self.all is True,
            )
        )
        if selected != 1:
            raise ValueError("SMB batch requires exactly one of count, fraction, or all: true")
        if self.all is False:
            raise ValueError("omit SMB batch all instead of setting it to false")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class SmbActivityEventSpec(_IdsAttachableEventSpec):
    """Canonical SMB disk-share activity."""

    type: Literal["smb_activity"] = "smb_activity"
    require_evidence: bool = Field(
        default=False,
        exclude_if=lambda value: not value,
        description="Require at least one observable SMB session, transport, or file record.",
    )
    operation: Literal["browse", "read", "create", "update", "copy", "move", "delete"]
    purpose: Literal[
        "auto",
        "interactive",
        "administrative",
        "software",
        "backup",
        "collection",
        "ransomware",
    ] = "auto"
    target: SmbShareLocation | None = None
    source: SmbLocation | None = None
    destination: SmbLocation | None = None
    batch: SmbBatchSpec | None = None
    outcome: Literal["auto", "success", "access_denied", "not_found", "sharing_violation"] = "auto"
    path_style: Literal["auto", "unc", "mapped", "mounted"] = "auto"
    mapping: str | None = None
    client: SmbExternalClient | None = None
    client_access: Literal["auto", "windows_native", "cifs_mount", "smbclient"] = "auto"
    auth_protocol: Literal["auto", "kerberos", "ntlmssp"] = "auto"
    smb_principal: str | None = None

    @field_validator("smb_principal")
    @classmethod
    def validate_smb_principal(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("SMB principal cannot be empty")
        return normalized

    @model_validator(mode="after")
    def validate_operation_shape(self) -> "SmbActivityEventSpec":
        if self.operation in {"copy", "move"}:
            if self.target is not None or self.source is None or self.destination is None:
                raise ValueError(
                    f"SMB {self.operation} requires source and destination and forbids target"
                )
            if not isinstance(self.source, SmbShareLocation) and not isinstance(
                self.destination, SmbShareLocation
            ):
                raise ValueError(f"SMB {self.operation} requires at least one share location")
            if isinstance(self.destination, SmbShareLocation) and (
                self.destination.file_ref is not None or self.destination.selector is not None
            ):
                raise ValueError("SMB destinations cannot use file_ref or selector")
            if isinstance(self.destination, SmbClientLocation) and (
                self.destination.file_ref is not None or self.destination.selector is not None
            ):
                raise ValueError("SMB destinations cannot use file_ref or selector")
            if (
                self.batch is not None
                and isinstance(self.destination, (SmbShareLocation, SmbClientLocation))
                and self.destination.path is not None
            ):
                raise ValueError("batched SMB destinations cannot use one explicit file path")
            if self.batch is not None and isinstance(self.source, SmbClientLocation):
                if self.source.file_set is None:
                    raise ValueError(
                        "batched SMB client sources require environment.storage.file_sets"
                    )
            if isinstance(self.source, (SmbShareLocation, SmbClientLocation)) and (
                self.source.directory is not None
            ):
                raise ValueError("SMB sources cannot use destination directory")
            if isinstance(self.destination, SmbClientLocation) and (
                self.destination.file_set is not None
            ):
                raise ValueError("SMB client destinations cannot select a source file_set")
        elif self.target is None or self.source is not None or self.destination is not None:
            raise ValueError(f"SMB {self.operation} requires target and forbids source/destination")

        if self.target is not None and self.target.directory is not None:
            raise ValueError("SMB operation targets cannot use destination directory")

        if self.operation == "create" and self.target is not None:
            if self.target.file_ref is not None or self.target.selector is not None:
                raise ValueError("SMB create target must use a missing path or automatic selection")
        if self.operation == "create" and self.outcome == "sharing_violation":
            raise ValueError("SMB create cannot assert sharing_violation on a missing path")
        if self.outcome == "not_found" and (self.target is None or self.target.path is None):
            raise ValueError("SMB not_found requires an explicit target path")
        if self.path_style in {"mapped", "mounted"} and self.client is not None:
            raise ValueError("external SMB clients cannot use mapped or mounted path presentation")
        if self.client is not None and self.client_access != "auto":
            raise ValueError("external SMB clients require client_access: auto")
        if self.client is not None and self.mapping is not None:
            raise ValueError("external SMB clients cannot use storage mappings")
        if self.mapping is not None and self.path_style == "unc":
            raise ValueError("SMB mapping cannot be combined with path_style: unc")
        return self


class SshSessionEventSpec(_IdsAttachableEventSpec):
    """SSH session event (generates Zeek conn + syslog sshd + eCAR)."""

    type: Literal["ssh_session"] = "ssh_session"
    source_ip: str | None = None
    pty: bool = Field(
        default=False, strict=True, description="Request the qualified Mac SSH login PTY"
    )


class RdpSessionEventSpec(_IdsAttachableEventSpec):
    """RDP session event (generates Zeek conn + 4624 type 10 + eCAR on target)."""

    type: Literal["rdp_session"] = "rdp_session"
    source_ip: str | None = None


class AccountCreatedEventSpec(_EventSpecBase):
    """Account creation event (generates 4720 on DC)."""

    type: Literal["account_created"] = "account_created"
    target_username: str
    target_sid: str | None = None  # auto-generated from domain SID if not provided


class AccountDeletedEventSpec(_EventSpecBase):
    """Account deletion event (generates 4726 on DC)."""

    type: Literal["account_deleted"] = "account_deleted"
    target_username: str
    target_sid: str | None = None


class GroupMemberAddedEventSpec(_EventSpecBase):
    """Group membership change event (generates 4728/4732/4756 on DC)."""

    type: Literal["group_member_added"] = "group_member_added"
    group_name: str
    member_name: str
    scope: Literal["global", "local", "universal"] = "global"


class ServiceInstalledEventSpec(_EventSpecBase):
    """Service installation event (generates 4697)."""

    type: Literal["service_installed"] = "service_installed"
    service_name: str
    service_file_name: str
    service_account: str = "LocalSystem"
    source_ip: str | None = None


class ScheduledTaskCreatedEventSpec(_EventSpecBase):
    """Scheduled task creation event (generates 4698)."""

    type: Literal["scheduled_task_created"] = "scheduled_task_created"
    task_name: str
    task_content: str | None = None


class LogClearedEventSpec(_EventSpecBase):
    """Security log cleared event (generates 1102)."""

    type: Literal["log_cleared"] = "log_cleared"


class CreateRemoteThreadEventSpec(_EventSpecBase):
    """Remote thread injection event (generates Sysmon Event 8)."""

    type: Literal["create_remote_thread"] = "create_remote_thread"
    target_process: str


class ProcessAccessEventSpec(_EventSpecBase):
    """Process access event (generates Sysmon Event 10)."""

    type: Literal["process_access"] = "process_access"
    target_process: str = "lsass.exe"
    access_mask: str = "0x1010"


class DhcpLeaseEventSpec(_IdsAttachableEventSpec):
    """DHCP lease event for rogue/new devices appearing on the network."""

    type: Literal["dhcp_lease"] = "dhcp_lease"
    mac_address: str | None = None
    requested_ip: str | None = None
    model_config = ConfigDict(extra="forbid")


class PortScanEventSpec(_IdsAttachableEventSpec):
    """Port scan producing firewall deny records (ASA 106023).

    Generates many denied connection attempts from the storyline system to
    target IPs/segments. Covers external recon scans, host sweeps, lateral
    scans through internal firewalls, and worm-like propagation.
    """

    type: Literal["port_scan"] = "port_scan"
    source_ip: str = ""  # Override scan source IP (default: uses storyline system IP)
    target_ips: list[str] = Field(default_factory=list)
    target_segment: str | None = None
    target_count: int = Field(default=50, ge=1, le=5000)
    ports: list[int] = Field(default_factory=lambda: [22, 80, 443, 445, 3389])
    protocol: str = Field(default="tcp", pattern="^(tcp|udp|icmp)$")
    scan_rate: float = Field(default=100.0, gt=0.0)


_DURATION_RE = re.compile(r"^(\d+(ms|[hdms]))+$")


def _validate_duration_string(v: str, field_name: str) -> str:
    """Validate a duration string format and enforce > 0 seconds."""
    if not _DURATION_RE.match(v):
        raise ValueError(
            f"{field_name} must match pattern like '30m', '6h', or '5m30s' "
            "(digits followed by d/h/m/s/ms units)"
        )
    from evidenceforge.utils.time import parse_duration

    seconds = parse_duration(v).total_seconds()
    if seconds <= 0:
        raise ValueError(f"{field_name} must be greater than 0 seconds (got '{v}')")
    return v


def _validate_nonnegative_duration_string(v: str, field_name: str) -> str:
    """Validate a duration string format and allow zero seconds."""
    if not _DURATION_RE.match(v):
        raise ValueError(
            f"{field_name} must match pattern like '0s', '30m', '6h', or '5m30s' "
            "(digits followed by d/h/m/s/ms units)"
        )
    from evidenceforge.utils.time import parse_duration

    seconds = parse_duration(v).total_seconds()
    if seconds < 0:
        raise ValueError(f"{field_name} must be non-negative (got '{v}')")
    return v


_VALID_QTYPES = {"A", "AAAA", "TXT", "CNAME", "MX", "NULL", "SRV", "PTR"}
_VALID_RCODES = {"NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED"}
_MAX_DNS_TUNNEL_PAYLOAD_BYTES = 1024 * 1024
_HTTP_METHOD_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


class BeaconHttpSequenceEntry(BaseModel):
    """One HTTP/proxy-visible request shape for a periodic beacon tick."""

    method: str | None = None
    uri: str | None = None
    status_code: int | None = Field(default=None, ge=100, le=599)
    user_agent: str | None = None
    referrer: str | None = None
    request_body_len: int | list[int] | None = None
    request_multipart: HttpMultipartEntitySpec | None = None
    response_body_len: int | list[int] | None = None
    response_multipart: HttpMultipartEntitySpec | None = None
    orig_bytes: int | list[int] | None = None
    resp_bytes: int | list[int] | None = None

    @field_validator("method")
    @classmethod
    def validate_method(cls, v: str | None) -> str | None:
        """Normalize HTTP method tokens."""
        if v is None:
            return v
        method = v.upper()
        if _HTTP_METHOD_RE.fullmatch(method) is None:
            raise ValueError(f"invalid HTTP method token: {v!r}")
        return method

    @field_validator("uri")
    @classmethod
    def validate_uri(cls, v: str | None) -> str | None:
        """Require origin-form URI paths for sequence entries."""
        if v is not None and (not v.startswith("/") or any(char.isspace() for char in v)):
            raise ValueError(
                "beacon http_sequence uri must start with '/' and contain no whitespace"
            )
        return v

    @field_validator("request_body_len", "response_body_len", "orig_bytes", "resp_bytes")
    @classmethod
    def validate_byte_value_or_range(
        cls, v: int | list[int] | None, info: ValidationInfo
    ) -> int | list[int] | None:
        """Accept either a fixed non-negative byte count or a [lo, hi] range."""
        if v is None:
            return v
        if isinstance(v, int):
            if v < 0:
                raise ValueError(f"{info.field_name} must be non-negative")
            return v
        if len(v) != 2:
            raise ValueError(f"{info.field_name} range must contain exactly two integers")
        if not all(isinstance(item, int) for item in v):
            raise ValueError(f"{info.field_name} range values must be integers")
        if v[0] < 0 or v[1] < v[0]:
            raise ValueError(f"{info.field_name} range must be non-negative [lo, hi]")
        return v

    @model_validator(mode="after")
    def multipart_body_length_is_exact(self) -> "BeaconHttpSequenceEntry":
        """Reject ranged outer sizes for deterministically serialized multipart entities."""

        if self.request_multipart is not None and isinstance(self.request_body_len, list):
            raise ValueError("request_multipart requires an exact request_body_len assertion")
        if self.response_multipart is not None and isinstance(self.response_body_len, list):
            raise ValueError("response_multipart requires an exact response_body_len assertion")
        return self

    model_config = ConfigDict(extra="forbid")


class _PeriodicEventBase(_EventSpecBase):
    """Shared timing fields for all periodic/bulk event types.

    Provides interval-based or rate-based timing, with exactly one
    termination condition (end_time, duration, or count).
    """

    start_time: str | None = None  # ISO 8601 or relative offset; defaults to parent event time
    interval: str | None = None  # Duration between events (e.g., "5m", "30s")
    rate: float | None = None  # Events per second; mutually exclusive with interval
    end_time: str | None = None  # ISO 8601 or relative offset
    duration: str | None = None  # Total campaign length (e.g., "7d", "2h")
    count: int | None = Field(default=None, ge=1)  # Exact number of events to emit
    jitter: float = Field(default=0.2, ge=0.0, le=1.0)

    @field_validator("interval", "duration")
    @classmethod
    def validate_duration_fields(cls, v: str | None, info: ValidationInfo) -> str | None:
        """Validate interval/duration format and enforce > 0."""
        if v is not None:
            _validate_duration_string(v, info.field_name)
        return v

    @field_validator("rate")
    @classmethod
    def validate_positive_rate(cls, v: float | None) -> float | None:
        """Rate must be positive."""
        if v is not None and (not math.isfinite(v) or v <= 0):
            raise ValueError("rate must be finite and greater than 0")
        return v

    @model_validator(mode="after")
    def check_termination(self) -> "_PeriodicEventBase":
        """Exactly one of end_time, duration, or count must be specified."""
        terms = sum(x is not None for x in (self.end_time, self.duration, self.count))
        if terms != 1:
            raise ValueError("Exactly one of end_time, duration, or count must be specified")
        return self

    @model_validator(mode="after")
    def check_timing_source(self) -> "_PeriodicEventBase":
        """At least one of interval or rate must be set (subclasses enforce which)."""
        if self.interval is None and self.rate is None:
            raise ValueError("Either interval or rate must be specified")
        if self.interval is not None and self.rate is not None:
            raise ValueError("interval and rate are mutually exclusive")
        return self


class _IdsAttachablePeriodicEventSpec(_PeriodicEventBase):
    """Periodic typed event whose ticks own canonical network transports."""

    ids_alerts: list[IdsAlertAttachmentSpec] = Field(
        default_factory=list,
        description="IDS signatures asserted on each owned sensor-observable transport.",
    )

    @field_validator("ids_alerts")
    @classmethod
    def validate_unique_ids_alerts(
        cls, v: list[IdsAlertAttachmentSpec]
    ) -> list[IdsAlertAttachmentSpec]:
        """Reject duplicate SID attachments on one authored periodic event."""

        sids = [attachment.sid for attachment in v]
        if len(sids) != len(set(sids)):
            raise ValueError("ids_alerts must not contain duplicate SIDs")
        return v


class BeaconEventSpec(_IdsAttachablePeriodicEventSpec):
    """Periodic beacon — repeated connections at regular intervals.

    Produces allowed or denied connections at configurable intervals.
    Supports any protocol (HTTP/S, SSH, DNS, NTP, arbitrary).
    Replaces the former blocked_c2 event type.
    """

    type: Literal["beacon"] = "beacon"
    jitter: float = Field(default=0.15, ge=0.0, le=1.0)  # Beacons are deliberately tight
    dst_ip: str
    dst_port: int = 443
    hostname: str | None = None  # Domain name for DNS/SSL SNI
    service: str | None = None  # ssl, http, etc.
    source_ip: str | None = None
    protocol: str = Field(default="tcp", pattern="^(tcp|udp)$")
    action: Literal["allow", "deny"] = "allow"
    # HTTP fields (when service=http)
    method: str | None = None
    uri: str | None = None
    status_code: int | None = None
    user_agent: str | None = None
    referrer: str | None = None  # Referer header value (None = auto-generated)
    request_body_len: int | None = Field(default=None, ge=0, le=MAX_HTTP_RESPONSE_BODY_LEN)
    request_multipart: HttpMultipartEntitySpec | None = None
    response_body_len: int | None = Field(default=None, ge=0, le=MAX_HTTP_RESPONSE_BODY_LEN)
    response_multipart: HttpMultipartEntitySpec | None = None
    profile: str | None = Field(
        default=None,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$",
        description="Optional behavior-shaped beacon profile from beacon_profiles.yaml.",
    )
    http_sequence: list[BeaconHttpSequenceEntry] = Field(
        default_factory=list,
        description="Optional deterministic per-tick HTTP request sequence.",
    )
    # Override auto-sized byte counts and connection outcome
    orig_bytes: int | None = None
    resp_bytes: int | None = None
    conn_state: str | None = None
    dns_resolution: Literal["cached", "each_tick"] = Field(
        default="cached",
        description=(
            "DNS cadence for hostname beacons. 'cached' emits resolver evidence only "
            "on the first tick; 'each_tick' emits resolver evidence for every tick."
        ),
    )

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, v: str | None) -> str | None:
        """Validate hostname is a bare FQDN (no scheme/port/path)."""
        if v is not None:
            _validate_hostname(v, "beacon.hostname")
        return v

    @field_validator("http_sequence")
    @classmethod
    def validate_http_sequence_not_empty_entries(
        cls, v: list[BeaconHttpSequenceEntry]
    ) -> list[BeaconHttpSequenceEntry]:
        """Require each sequence entry to actually override at least one field."""
        for entry in v:
            if not any(
                value is not None
                for value in (
                    entry.method,
                    entry.uri,
                    entry.status_code,
                    entry.user_agent,
                    entry.referrer,
                    entry.request_body_len,
                    entry.request_multipart,
                    entry.response_body_len,
                    entry.response_multipart,
                    entry.orig_bytes,
                    entry.resp_bytes,
                )
            ):
                raise ValueError("beacon http_sequence entries must set at least one field")
        return v

    @model_validator(mode="after")
    def beacon_requires_interval(self) -> "BeaconEventSpec":
        """Beacon uses interval-based timing, not rate."""
        if self.interval is None:
            raise ValueError("beacon requires interval (not rate)")
        if self.rate is not None:
            raise ValueError("beacon uses interval, not rate")
        return self


class DnsQueryEventSpec(_IdsAttachableEventSpec):
    """Standalone DNS query event (generates Zeek dns.log, conn.log, Sysmon Event 22).

    Produces a single DNS query as a UDP/53 connection with DnsContext.
    Unlike connection events with causal DNS expansion, this type allows
    direct control over query parameters (qtype, rcode, ttl, answer).
    """

    type: Literal["dns_query"] = "dns_query"
    query: str  # Domain name to query
    qtype: str = "A"  # Query type: A, AAAA, TXT, CNAME, MX, NULL, SRV, PTR
    rcode: str = "NOERROR"  # Response code: NOERROR, NXDOMAIN, SERVFAIL, REFUSED
    ttl: int | None = None  # Response TTL (auto-generated if omitted)
    answer: str | list[str] | None = None  # Required when rcode=NOERROR
    source_ip: str | None = None  # Querying host IP (default: storyline system)

    @field_validator("qtype")
    @classmethod
    def validate_qtype(cls, v: str) -> str:
        """Validate query type."""
        v_upper = v.upper()
        if v_upper not in _VALID_QTYPES:
            raise ValueError(f"qtype must be one of {sorted(_VALID_QTYPES)}, got '{v}'")
        return v_upper

    @field_validator("rcode")
    @classmethod
    def validate_rcode(cls, v: str) -> str:
        """Validate response code."""
        v_upper = v.upper()
        if v_upper not in _VALID_RCODES:
            raise ValueError(f"rcode must be one of {sorted(_VALID_RCODES)}, got '{v}'")
        return v_upper

    @model_validator(mode="after")
    def answer_required_for_noerror(self) -> "DnsQueryEventSpec":
        """Require answer for successful queries."""

        if self.rcode == "NOERROR" and self.answer is None:
            raise ValueError("answer is required when rcode is NOERROR")
        if (
            self.rcode == "NOERROR"
            and self.qtype == "TXT"
            and "._domainkey." in self.query.rstrip(".").lower()
        ):
            self._validate_dkim_answers()
        return self

    def _validate_dkim_answers(self) -> None:
        """Reject typed DKIM TXT answers whose p= value is not a parseable RSA key."""

        import base64
        import binascii

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        answers = self.answer if isinstance(self.answer, list) else [self.answer]
        for answer in answers:
            value = str(answer or "")
            tags = {}
            for segment in value.split(";"):
                key, separator, tag_value = segment.strip().partition("=")
                if separator:
                    tags[key.lower()] = tag_value.strip()
            public_key_value = tags.get("p", "")
            if tags.get("v", "").upper() != "DKIM1" or not public_key_value:
                raise ValueError(
                    "DKIM TXT answers must contain 'v=DKIM1' and a non-empty Base64 p= key"
                )
            try:
                padded = public_key_value + "=" * ((4 - len(public_key_value) % 4) % 4)
                der = base64.b64decode(padded, validate=True)
                public_key = serialization.load_der_public_key(der)
            except (ValueError, TypeError, binascii.Error) as exc:
                raise ValueError(
                    "DKIM TXT p= must be Base64 DER for a parseable RSA public key"
                ) from exc
            if not isinstance(public_key, rsa.RSAPublicKey):
                raise ValueError("DKIM TXT p= must identify an RSA public key")


class WebScanEventSpec(_IdsAttachablePeriodicEventSpec):
    """Web scanning attack — repeated HTTP requests from scanner presets.

    Generates high-volume HTTP requests to a target web server using
    configurable presets (nikto, dirb, gobuster, sqlmap, nmap_http) or
    custom URI path lists. Each request produces web_access + Zeek HTTP logs.
    """

    type: Literal["web_scan"] = "web_scan"
    jitter: float = Field(default=0.4, ge=0.0, le=1.0)  # Wide variance from target latency
    dst_ip: str
    dst_port: int = 80
    hostname: str | None = None
    source_ip: str | None = None
    preset: str | None = None  # nikto, dirb, gobuster, sqlmap, nmap_http
    paths: list[dict[str, Any]] | None = None  # [{uri, method, status}]
    user_agent: str | None = None  # Override preset UA
    status_codes: dict[str, float] | None = None  # Override status distribution

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, v: str | None) -> str | None:
        """Validate hostname is a bare FQDN."""
        if v is not None:
            _validate_hostname(v, "web_scan.hostname")
        return v

    @model_validator(mode="after")
    def web_scan_requires_rate(self) -> "WebScanEventSpec":
        """Web scan uses rate-based timing, not interval."""
        if self.rate is None:
            raise ValueError("web_scan requires rate (not interval)")
        if self.interval is not None:
            raise ValueError("web_scan uses rate, not interval")
        return self

    @model_validator(mode="after")
    def web_scan_requires_paths_or_preset(self) -> "WebScanEventSpec":
        """Either preset or paths (or both) must be specified."""
        if self.preset is None and self.paths is None:
            raise ValueError("Either preset or paths must be specified")
        return self


class CredentialSprayEventSpec(_PeriodicEventBase):
    """Credential attack — bulk authentication attempts.

    Supports three attack patterns:
    - spray: one password per account, rotating through accounts
    - brute_force: many passwords against one account at a time
    - stuffing: one-to-one credential pairs

    Produces Windows 4625/4776 or Linux syslog auth failures depending
    on target OS, with optional final successful logon.
    """

    type: Literal["credential_spray"] = "credential_spray"
    jitter: float = Field(default=0.5, ge=0.0, le=1.0)  # Sprays self-pace to avoid lockout
    source_ip: str | None = None
    pattern: Literal["spray", "brute_force", "stuffing"] = "spray"
    target_accounts: list[str] = Field(..., min_length=1)
    logon_type: int = 3
    success: dict[str, Any] | None = None  # {"account": str, "after": int}

    @field_validator("logon_type")
    @classmethod
    def reject_new_credentials_spray(cls, v: int) -> int:
        """Reject NewCredentials as a credential-spray transport."""

        if v == 9:
            raise ValueError(
                "credential_spray logon_type 9 has no remote authentication target; "
                "use a network-capable logon type such as 3 or 10"
            )
        return v

    @model_validator(mode="after")
    def credential_spray_requires_interval(self) -> "CredentialSprayEventSpec":
        """Credential spray uses interval-based timing."""
        if self.interval is None:
            raise ValueError("credential_spray requires interval (not rate)")
        if self.rate is not None:
            raise ValueError("credential_spray uses interval, not rate")
        return self

    @model_validator(mode="after")
    def validate_success(self) -> "CredentialSprayEventSpec":
        """Validate success field if specified."""
        if self.success is not None:
            account = self.success.get("account")
            after = self.success.get("after")
            if not account:
                raise ValueError("success.account is required")
            if account not in self.target_accounts:
                raise ValueError(f"success.account '{account}' must be in target_accounts")
            if not isinstance(after, int) or after < 1:
                raise ValueError("success.after must be an integer >= 1")
        return self


class DgaQueriesEventSpec(_IdsAttachablePeriodicEventSpec):
    """DGA bulk DNS queries — algorithmically generated domain lookups.

    Generates many DNS queries with random domain names, mostly returning
    NXDOMAIN. Used for botnet/DGA detection training.
    """

    type: Literal["dga_queries"] = "dga_queries"
    jitter: float = Field(default=0.3, ge=0.0, le=1.0)
    source_ip: str | None = None
    length_range: tuple[int, int] = (8, 15)
    charset: str = "abcdefghijklmnopqrstuvwxyz0123456789"
    tld: str = ".com"
    seed: int | None = None  # Deterministic domain generation
    rcode_distribution: dict[str, float] | None = None  # {"NXDOMAIN": 0.95, "NOERROR": 0.05}
    answer_ip: str | None = None  # IP for NOERROR responses

    @field_validator("length_range")
    @classmethod
    def validate_length_range(cls, v: tuple[int, int]) -> tuple[int, int]:
        """Validate domain label length bounds."""
        lo, hi = v
        if lo < 1:
            raise ValueError("length_range minimum must be >= 1")
        if lo > hi:
            raise ValueError("length_range minimum must be <= maximum")
        if hi > 63:
            raise ValueError("length_range maximum must be <= 63 (DNS label limit)")
        return v

    @model_validator(mode="after")
    def dga_requires_interval(self) -> "DgaQueriesEventSpec":
        """DGA uses interval-based timing."""
        if self.interval is None:
            raise ValueError("dga_queries requires interval (not rate)")
        if self.rate is not None:
            raise ValueError("dga_queries uses interval, not rate")
        return self

    @model_validator(mode="after")
    def validate_rcode_distribution(self) -> "DgaQueriesEventSpec":
        """Validate rcode_distribution sums to ~1.0 and has valid keys."""
        if self.rcode_distribution is not None:
            for key in self.rcode_distribution:
                if key not in _VALID_RCODES:
                    raise ValueError(f"Invalid rcode in distribution: '{key}'")
            total = sum(self.rcode_distribution.values())
            if abs(total - 1.0) > 0.01:
                raise ValueError(f"rcode_distribution must sum to ~1.0, got {total:.3f}")
            # If any NOERROR probability, answer_ip is needed
            noerror_prob = self.rcode_distribution.get("NOERROR", 0)
            if noerror_prob > 0 and self.answer_ip is None:
                raise ValueError("answer_ip is required when rcode_distribution includes NOERROR")
        return self


class DnsTunnelEventSpec(_IdsAttachablePeriodicEventSpec):
    """DNS tunneling — data exfiltration via encoded DNS subdomain labels.

    Generates DNS queries with encoded payload chunks as subdomain labels
    (e.g., aGVsbG8gd29ybGQ.tunnel.evil.com). Supports TXT, NULL, and CNAME
    query types with base32/base64/hex encoding.
    """

    type: Literal["dns_tunnel"] = "dns_tunnel"
    jitter: float = Field(default=0.25, ge=0.0, le=1.0)
    source_ip: str | None = None
    base_domain: str  # Tunnel endpoint domain
    encoding: Literal["base32", "base64", "hex"] = "hex"
    qtype: str = "TXT"  # TXT, NULL, CNAME
    label_length: int = Field(default=30, ge=1, le=63)
    payload: str | None = Field(
        default=None,
        max_length=_MAX_DNS_TUNNEL_PAYLOAD_BYTES,
    )  # Fixed payload to encode
    payload_size: int = Field(
        default=256,
        ge=1,
        le=_MAX_DNS_TUNNEL_PAYLOAD_BYTES,
    )  # Random payload size if no payload

    @field_validator("qtype")
    @classmethod
    def validate_tunnel_qtype(cls, v: str) -> str:
        """DNS tunnel uses TXT, NULL, or CNAME query types."""
        v_upper = v.upper()
        valid = {"TXT", "NULL", "CNAME"}
        if v_upper not in valid:
            raise ValueError(f"dns_tunnel qtype must be one of {sorted(valid)}, got '{v}'")
        return v_upper

    @model_validator(mode="after")
    def dns_tunnel_requires_interval(self) -> "DnsTunnelEventSpec":
        """DNS tunnel uses interval-based timing."""
        if self.interval is None:
            raise ValueError("dns_tunnel requires interval (not rate)")
        if self.rate is not None:
            raise ValueError("dns_tunnel uses interval, not rate")
        return self


class ExplicitCredentialsEventSpec(_EventSpecBase):
    """Explicit credential usage event (generates Windows 4648).

    Models RunAs, pass-the-hash, service account delegation, and other
    scenarios where credentials are explicitly provided for authentication.
    A materialized ``runas.exe /netonly`` caller also owns the correlated
    NewCredentials Type 9 token-clone session.
    """

    type: Literal["explicit_credentials"] = "explicit_credentials"
    target_username: str
    target_server: str | None = None
    process_name: str | None = None
    source_ip: str | None = None


class WorkstationLockEventSpec(_EventSpecBase):
    """Workstation lock event (generates Windows 4800)."""

    type: Literal["workstation_lock"] = "workstation_lock"


class WorkstationUnlockEventSpec(_EventSpecBase):
    """Workstation unlock event (generates Windows 4801 + 4624 type 7)."""

    type: Literal["workstation_unlock"] = "workstation_unlock"


class SpillageEventSpec(_EventSpecBase):
    """Emit a synthetic credential into a log surface for scrubber/DLP testing.

    Provide exactly one of:
      - ``family``: synthesize a safe canonical fake from a data-driven family
        definition (see config/activity/secret_families.yaml), or
      - ``value``: a literal credential that must pass the spillage safety
        guardrails (poison marker or vendor allowlist, per-token marker, host
        allowlist, family-regex match, single-line).

    The single canonical value is rendered with surface-appropriate encoding.
    ``surface`` is the *semantic* exposure surface, never an emitter name.
    """

    type: Literal["spillage"] = "spillage"
    surface: Literal[
        "shell_history",
        "process_command_line",
        "syslog_message",
        "http_request_url",
        "http_referrer",
    ]
    family: str | None = None
    value: str | None = None
    scheme: Literal["http", "https"] | None = None

    @model_validator(mode="after")
    def spillage_requires_one_source(self) -> "SpillageEventSpec":
        """Require exactly one of family or value (mutually exclusive)."""
        if (self.family is None) == (self.value is None):
            raise ValueError("spillage requires exactly one of 'family' or 'value'")
        if self.scheme is not None and self.surface not in {"http_request_url", "http_referrer"}:
            raise ValueError("spillage scheme is only valid for http_request_url/http_referrer")
        return self


class AdversarialPayloadEventSpec(_EventSpecBase):
    """Inject a known log-pipeline weakness payload into a log surface for testing.

    The counterpart to ``SpillageEventSpec``: instead of a fake credential, this
    carries a deliberate injection primitive (ANSI escape, CRLF log-forging, CSV
    formula, JNDI/Log4Shell lookup, reflected-XSS markup) so defenders can verify
    their parsers / SIEMs / shippers / terminals / CSV exports handle untrusted log
    content safely. Provide exactly one of:
      - ``family``: synthesize a canonical payload from a data-driven family
        (see config/activity/payload_families.yaml), or
      - ``value``: a literal payload that must pass the payload safety guardrails
        (poison marker on every line, host allowlist).

    ``surface`` is the *semantic* exposure surface, never an emitter name. Every
    payload is rendered with surface-appropriate encoding and always carries the
    ``EFORGE_TEST`` marker so it is clearly synthetic test content.
    """

    type: Literal["adversarial_payload"] = "adversarial_payload"
    surface: Literal[
        "http_user_agent",
        "http_request_url",
        "http_referrer",
        "syslog_message",
        "process_command_line",
        "dns_qname",
        "auth_user",
    ]
    family: str | None = None
    # Bound a literal payload's length: the oversized_field family tops out ~4 KB, and
    # an unbounded author-supplied value would be a length-driven DoS footgun on the
    # safety host-extraction pass. 64 KB is generous for any realistic log-field test.
    value: str | None = Field(default=None, max_length=65536)
    scheme: Literal["http", "https"] | None = None

    @model_validator(mode="after")
    def adversarial_payload_requires_one_source(self) -> "AdversarialPayloadEventSpec":
        """Require exactly one of family or value (mutually exclusive)."""
        if (self.family is None) == (self.value is None):
            raise ValueError("adversarial_payload requires exactly one of 'family' or 'value'")
        # http_user_agent is HTTP too, so scheme is valid on all three http_* surfaces.
        if self.scheme is not None and self.surface not in {
            "http_user_agent",
            "http_request_url",
            "http_referrer",
        }:
            raise ValueError("adversarial_payload scheme is only valid for the http_* surfaces")
        return self


class EmailAttachmentSpec(BaseModel):
    """Attachment metadata for artifact-backed email messages."""

    filename: str
    content_type: str = "application/octet-stream"
    size: int = Field(default=0, ge=0)
    content: str | None = Field(
        default=None,
        description="Optional literal text content for small synthetic attachments.",
    )

    model_config = ConfigDict(extra="forbid")


class EmailMessageEventSpec(_EventSpecBase):
    """SMTP email delivery event with optional full message artifact."""

    type: Literal["email_message"] = "email_message"
    sender: str | None = Field(
        default=None,
        description="Envelope/header sender. Defaults to actor.email for internal users.",
    )
    to: list[str] = Field(default_factory=list)
    cc: list[str] = Field(default_factory=list)
    bcc: list[str] = Field(default_factory=list)
    subject: str | None = None
    body: str | None = None
    corpus_id: str | None = None
    artifact_id: str | None = None
    user_agent: str | None = None
    verdict: Literal["clean", "spam", "phishing", "malware", "suspicious"] = "clean"
    mail_action: Literal["deliver", "reject", "quarantine", "strip_attachment"] = "deliver"
    outcome: Literal["delivered", "rejected", "deferred", "bounced"] = "delivered"
    attachments: list[EmailAttachmentSpec] = Field(default_factory=list)

    @field_validator("sender")
    @classmethod
    def validate_sender(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not re.match(r"^[a-zA-Z0-9._%+$-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", v):
            raise ValueError(f"Invalid sender email address: {v}")
        return v.lower()

    @field_validator("to", "cc", "bcc")
    @classmethod
    def validate_recipients(cls, v: list[str], info: ValidationInfo) -> list[str]:
        normalized: list[str] = []
        for address in v:
            if not re.match(r"^[a-zA-Z0-9._%+$-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", address):
                raise ValueError(f"Invalid {info.field_name} email address: {address}")
            normalized.append(address.lower())
        return normalized

    @model_validator(mode="after")
    def validate_email_message(self) -> "EmailMessageEventSpec":
        if not (self.to or self.cc or self.bcc):
            raise ValueError("email_message requires at least one to, cc, or bcc recipient")
        if self.body is not None and self.corpus_id is not None:
            raise ValueError("email_message cannot specify both body and corpus_id")
        if self.attachments and self.corpus_id is not None:
            raise ValueError("email_message cannot specify both attachments and corpus_id")
        return self


class EmailReadEventSpec(_EventSpecBase):
    """Opaque TLS mailbox access/read event."""

    type: Literal["email_read"] = "email_read"
    mailbox: str | None = Field(
        default=None,
        description="Mailbox email address. Defaults to actor.email.",
    )
    server: str | None = Field(
        default=None,
        description="Optional environment.email mail server name.",
    )
    protocol: Literal["imaps", "owa"] | None = Field(
        default=None,
        description="TLS-only mailbox access protocol. Defaults from server platform.",
    )
    message_ids: list[str] = Field(
        default_factory=list,
        description="Optional message/artifact IDs documented for storyline correlation only.",
    )
    count: int = Field(default=1, ge=1, le=500)
    duration: float | None = Field(
        default=None,
        gt=0.0,
        description=(
            "Positive mailbox access duration in numeric seconds; duration strings are not valid."
        ),
    )
    user_agent: str | None = None

    @field_validator("mailbox")
    @classmethod
    def validate_mailbox(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not re.match(r"^[a-zA-Z0-9._%+$-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", v):
            raise ValueError(f"Invalid mailbox email address: {v}")
        return v.lower()


class MacosLaunchItemEventSpec(_EventSpecBase):
    """Experimental explicit system-domain job stages; no native plist is emitted."""

    type: Literal["macos_launch_item"] = "macos_launch_item"
    operation: Literal["write", "bootstrap", "activate", "exit", "unload", "remove"]
    label: str = Field(min_length=1)
    caller_ref: str = Field(min_length=1, description="Earlier exact root process reference")
    path: str | None = None
    program: str | None = None
    arguments: list[str] | None = None
    size_bytes: int | None = Field(default=None, gt=0)
    version: int = Field(default=1, ge=1)
    run_at_load: bool = False
    launch_profile: Literal["root_xpcproxy_v11"] | None = Field(
        default=None,
        description="Explicit root/cwd/null-stdio/environment preset for native activation",
    )
    process_ref: str | None = Field(default=None, min_length=1)
    exit_code: int | None = Field(default=None, ge=0, le=255)

    @model_validator(mode="after")
    def consistent_stage(self) -> "MacosLaunchItemEventSpec":
        """Require only the facts owned by this explicit stage."""
        from evidenceforge.events.macos_launchd_spec import (
            LaunchdSystemJobSpec,
            validate_launchd_label,
        )

        validate_launchd_label(self.label)
        if self.operation in {"write", "bootstrap", "remove"}:
            if self.path is None:
                raise ValueError("Launch-item file stages require an explicit plist path")
            _validate_posix_absolute_path(self.path, "path")
            if not self.path.startswith("/Library/LaunchDaemons/") or not self.path.endswith(
                ".plist"
            ):
                raise ValueError("This launch-item profile requires /Library/LaunchDaemons/*.plist")
        elif self.path is not None:
            raise ValueError("Loaded-job stages use their retained definition, not a new path")
        if self.operation == "write":
            if self.program is None or self.arguments is None or self.size_bytes is None:
                raise ValueError(
                    "Launch-item write requires program, exact arguments and size_bytes"
                )
            LaunchdSystemJobSpec(
                label=self.label,
                program=self.program,
                arguments=tuple(self.arguments),
                principal="root",
                run_at_load=self.run_at_load,
                launch_profile=self.launch_profile,
            )
        elif (
            self.program is not None
            or self.arguments is not None
            or self.size_bytes is not None
            or self.version != 1
            or self.run_at_load
            or self.launch_profile is not None
        ):
            raise ValueError("Only a write may supply new definition or file-version facts")
        if self.process_ref is not None and self.operation != "activate":
            raise ValueError("Only activation creates a process_ref")
        if self.exit_code is not None and self.operation != "exit":
            raise ValueError("Only completed leader exit may declare an exit code")
        return self


class RawEventSpec(_EventSpecBase):
    """Raw event targeting a specific emitter with arbitrary fields.

    Use for events without a dedicated typed spec (e.g., custom syslog messages,
    specific Windows events not covered by other types).
    """

    type: Literal["raw"] = "raw"
    target_format: str
    fields: dict[str, Any] = Field(default_factory=dict)
    model_config = ConfigDict(extra="forbid")


# Discriminated union of all event spec types
EventSpec = Annotated[
    ProcessEventSpec
    | LogonEventSpec
    | FailedLogonEventSpec
    | LogoffEventSpec
    | ConnectionEventSpec
    | SmbActivityEventSpec
    | SshSessionEventSpec
    | RdpSessionEventSpec
    | AccountCreatedEventSpec
    | AccountDeletedEventSpec
    | GroupMemberAddedEventSpec
    | ServiceInstalledEventSpec
    | ScheduledTaskCreatedEventSpec
    | LogClearedEventSpec
    | CreateRemoteThreadEventSpec
    | ProcessAccessEventSpec
    | DhcpLeaseEventSpec
    | PortScanEventSpec
    | BeaconEventSpec
    | DnsQueryEventSpec
    | WebScanEventSpec
    | CredentialSprayEventSpec
    | DgaQueriesEventSpec
    | DnsTunnelEventSpec
    | ExplicitCredentialsEventSpec
    | WorkstationLockEventSpec
    | WorkstationUnlockEventSpec
    | SpillageEventSpec
    | AdversarialPayloadEventSpec
    | EmailMessageEventSpec
    | EmailReadEventSpec
    | MacosLaunchItemEventSpec
    | RawEventSpec,
    Discriminator("type"),
]


class EventSpacingConfig(BaseModel):
    """Timing offsets for child events inside one storyline/red-herring step."""

    mode: Literal["human", "automated", "interval", "explicit_offsets"] = "human"
    min_delay: str | None = Field(
        default=None,
        description="Minimum inter-event delay for automated spacing.",
    )
    max_delay: str | None = Field(
        default=None,
        description="Maximum inter-event delay for automated spacing.",
    )
    interval: str | None = Field(
        default=None,
        description="Base inter-event interval for interval spacing.",
    )
    jitter: float = Field(default=0.0, ge=0.0, le=1.0)
    offsets: list[str] = Field(
        default_factory=list,
        description="Per-child event offsets for explicit_offsets mode.",
    )

    @field_validator("min_delay", "max_delay", "interval")
    @classmethod
    def validate_duration_fields(cls, v: str | None, info: ValidationInfo) -> str | None:
        """Validate optional duration strings."""
        if v is not None:
            _validate_duration_string(v, info.field_name)
        return v

    @field_validator("offsets")
    @classmethod
    def validate_offsets(cls, v: list[str]) -> list[str]:
        """Validate explicit offset duration strings."""
        for offset in v:
            _validate_nonnegative_duration_string(offset, "offsets")
        return v

    @model_validator(mode="after")
    def validate_mode_fields(self) -> "EventSpacingConfig":
        """Require the fields needed by each spacing mode."""
        if self.mode == "automated":
            min_delay = self.min_delay or "50ms"
            max_delay = self.max_delay or "2s"
            from evidenceforge.utils.time import parse_duration

            if parse_duration(min_delay) > parse_duration(max_delay):
                raise ValueError("event_spacing min_delay must be <= max_delay")
        elif self.mode == "interval":
            if self.interval is None:
                raise ValueError("event_spacing mode=interval requires interval")
        elif self.mode == "explicit_offsets":
            if not self.offsets:
                raise ValueError("event_spacing mode=explicit_offsets requires offsets")
        return self

    model_config = ConfigDict(extra="forbid")


class StorylineEvent(BaseModel):
    """Storyline event with typed event declarations.

    Each storyline entry declares what happened (activity, for GROUND_TRUTH.md)
    and what events to generate (events list with per-type validated fields).

    Attributes:
        id: Unique event identifier (generated by scenario skill, any format)
        time: Event time (ISO 8601, relative offset like "+2h30m", or seconds "+7200")
        actor: Username of the account performing the action
        system: Target system hostname
        activity: Human-readable activity description (used in GROUND_TRUTH.md only)
        event_spacing: Optional child-event timing mode/offsets
        events: List of typed event declarations — each specifies type + type-specific fields
    """

    id: str = Field(..., description="Unique event identifier")
    time: str
    actor: str
    system: str
    activity: str
    event_spacing: EventSpacingConfig | None = None
    events: list[EventSpec]


class WorkflowMilestoneAnchor(WorkflowModel):
    """Reference a committed milestone in a single authored workflow occurrence."""

    assignment: WorkflowRef
    milestone: WorkflowId
    delay: str = Field(max_length=24, pattern=r"^(\d+(ms|[hms]))+$")
    on_missing: Literal["fail", "skip"] = Field(default="fail", exclude_if=lambda v: v == "fail")

    @field_validator("delay")
    @classmethod
    def check_delay(cls, value: str) -> str:
        from evidenceforge.utils.time import parse_duration

        try:
            valid = timedelta() < parse_duration(value) <= timedelta(hours=24)
        except OverflowError:
            valid = False
        if not valid:
            raise ValueError("workflow follow-on delay must be positive and at most 24h")
        return value


class WorkflowFollowOn(WorkflowModel):
    """One typed internal report from the recipient after an attachment is opened."""

    id: WorkflowId
    after_workflow: WorkflowMilestoneAnchor
    participant: Literal["recipient"] = "recipient"
    activity: str = Field(min_length=1, max_length=512)
    events: list[EmailMessageEventSpec] = Field(min_length=1, max_length=1)

    @field_validator("events")
    @classmethod
    def check_report(cls, events: list[EmailMessageEventSpec]) -> list[EmailMessageEventSpec]:
        for spec in events:
            if (
                len(spec.to) != 1
                or spec.cc
                or spec.bcc
                or spec.sender is not None
                or spec.corpus_id is not None
                or spec.artifact_id is not None
                or spec.attachments
                or len(spec.subject or "") > 160
                or len(spec.body or "") > 2048
                or spec.outcome != "delivered"
                or spec.mail_action != "deliver"
            ):
                raise ValueError(
                    "workflow follow-ons require one plain internal report from the recipient"
                )
        return events


class RedHerringEvent(BaseModel):
    """Suspicious-but-benign event for analyst training.

    Red herrings use the same event execution path as storyline events but
    are excluded from the attack ground truth. They are documented in a
    separate "Red Herrings" section of GROUND_TRUTH.md with their explanations.

    Attributes:
        id: Unique event identifier
        time: Event time (ISO 8601, relative offset, or seconds)
        actor: Username of the account performing the action
        system: Target system hostname
        activity: Human-readable activity description (appears in Red Herrings section)
        explanation: Why this activity is benign (for instructor ground truth)
        events: List of typed event declarations
    """

    id: str = Field(..., description="Unique event identifier")
    time: str
    actor: str
    system: str
    activity: str
    explanation: str = Field(..., description="Why this is benign (for instructor ground truth)")
    event_spacing: EventSpacingConfig | None = None
    events: list[EventSpec]


class Timezone(BaseModel):
    """Timezone configuration.

    Defines default timezone and optional per-system timezone overrides.
    All internal times are stored in UTC; this configuration controls
    output timezone conversions.

    Attributes:
        default: Default timezone for all systems (e.g., "UTC", "America/New_York")
        systems: Optional pattern-based timezone overrides
                 (e.g., {"WS-NYC-*": "America/New_York"})
    """

    default: str = Field(default="UTC")
    systems: dict[str, str] | None = None

    @field_validator("default")
    @classmethod
    def validate_timezone(cls, v: str) -> str:
        """Validate timezone is a valid pytz timezone."""
        try:
            pytz.timezone(v)
        except pytz.UnknownTimeZoneError as e:
            raise ValueError(f"Unknown timezone: {v}") from e
        return v

    @field_validator("systems")
    @classmethod
    def validate_system_timezones(cls, v: dict[str, str] | None) -> dict[str, str] | None:
        """Validate per-system timezone overrides are valid pytz timezones."""
        if v is None:
            return v

        for pattern, timezone_name in v.items():
            try:
                pytz.timezone(timezone_name)
            except pytz.UnknownTimeZoneError as e:
                raise ValueError(
                    f"Unknown timezone override for pattern '{pattern}': {timezone_name}"
                ) from e
        return v


class NetworkSegment(BaseModel):
    """Network segment definition.

    Attributes:
        name: Segment identifier (e.g., "workstations", "servers", "dmz")
        cidr: CIDR notation (e.g., "10.10.10.0/24")
        description: Human-readable description
        systems: Optional list of hostnames in this segment
                 (if omitted, inferred from system IPs matching CIDR)
    """

    name: str
    cidr: str
    description: str = ""
    systems: list[str] = Field(default_factory=list)
    exposure: Literal["internal", "external", "both"]
    external_ratio: float | None = None

    @field_validator("cidr")
    @classmethod
    def validate_cidr(cls, v: str) -> str:
        """Validate CIDR notation."""
        try:
            ipaddress.ip_network(v, strict=False)
        except ValueError as e:
            raise ValueError(f"Invalid CIDR notation: {v}") from e
        return v

    @model_validator(mode="after")
    def validate_external_ratio(self) -> "NetworkSegment":
        if self.external_ratio is not None:
            if self.exposure != "both":
                raise ValueError(
                    f"external_ratio is only valid when exposure='both' "
                    f"(segment '{self.name}' has exposure='{self.exposure}')"
                )
            if not 0.0 <= self.external_ratio <= 1.0:
                raise ValueError(
                    f"external_ratio must be between 0.0 and 1.0 "
                    f"(segment '{self.name}' has external_ratio={self.external_ratio})"
                )
        return self


class FirewallRule(BaseModel):
    """Firewall rule. Evaluated in order; first match wins.

    Default action (from NetworkSensor.default_action) applies if no rule matches.

    Attributes:
        src: Source -- segment name, "external", IP, CIDR, or "any"
        dst: Destination -- segment name, "external", IP, CIDR, or "any"
        ports: Port numbers, or empty list / "any" for all ports
        action: "permit" or "deny"
    """

    src: str
    dst: str
    ports: list[int | str] = Field(default_factory=list)
    action: str = Field(default="permit", pattern="^(permit|deny)$")


class NatRule(BaseModel):
    """NAT translation rule for firewall sensors.

    Attributes:
        type: NAT type -- "dynamic_pat" (many:1 with port translation) or "static" (1:1)
        src: Source segment name(s), IP, or CIDR. Accepts string or list for multiple segments.
        mapped_ip: Post-NAT IP address
        real_ip: For static NAT, the specific internal IP being mapped
        interface_pair: Optional [inside_iface, outside_iface] for explicit interface binding
    """

    type: str = Field(..., pattern="^(dynamic_pat|static)$")
    src: list[str] = Field(default_factory=list)
    mapped_ip: str
    real_ip: str = ""
    interface_pair: list[str] = Field(default_factory=list)

    @field_validator("src", mode="before")
    @classmethod
    def normalize_src_to_list(cls, v: str | list[str]) -> list[str]:
        """Accept a single string or a list; always store as list."""
        if isinstance(v, str):
            return [v]
        return v


class NetworkSensor(BaseModel):
    """Network sensor definition.

    Attributes:
        type: Sensor type (network|ids|firewall)
        name: Sensor identifier
        hostname: Sensor hostname used as output directory name (e.g., "fw01").
                  If unset, falls back to name.
        monitoring_segments: List of segment names this sensor monitors
        direction: Traffic direction visible (inbound|outbound|bidirectional)
        placement: How the sensor is connected (span|tap).
                   span: sees all traffic including intra-segment (e.g., SPAN port on switch)
                   tap: only sees traffic crossing segment boundaries (e.g., inline TAP on uplink)
        log_formats: Which log formats this sensor generates
        interfaces: Mapping of segment names to ASA interface names (e.g., {"dmz": "dmz",
                    "workstations": "inside"}). IPs not in any mapped segment resolve to "outside".
        interface_security_levels: Optional ASA security levels keyed by interface name.
        policy: Ordered list of firewall rules (first match wins). Only used for firewall-type
                sensors. Default action applies if no rule matches.
        default_action: Default firewall action when no rule matches ("deny" or "permit").
        deny_ratio: For firewall sensors, ratio of deny events to generate per allow event
                    in the baseline. Default 5.0 (5 denies per allow).
        description: Optional description
    """

    type: str = Field(..., pattern="^(network|ids|firewall)$")
    name: str
    hostname: str = ""
    monitoring_segments: list[str] = Field(default_factory=list)
    link_tap: LinkTap | None = Field(default=None, exclude_if=lambda value: value is None)
    direction: str = Field(default="bidirectional", pattern="^(inbound|outbound|bidirectional)$")
    placement: str = Field(default="span", pattern="^(span|tap)$")
    capture_profile: str = Field(
        default="",
        description=(
            "Optional network observation profile. Blank uses the configured default profile."
        ),
    )
    log_formats: list[str] = Field(default_factory=lambda: ["zeek"])
    interfaces: dict[str, str] = Field(default_factory=dict)
    interface_security_levels: dict[str, int] = Field(default_factory=dict)
    policy: list[FirewallRule] = Field(default_factory=list)
    default_action: str = Field(default="deny", pattern="^(deny|permit)$")
    deny_ratio: float = Field(
        default=5.0,
        ge=0.0,
        le=50.0,
        description=(
            "For firewall sensors, deny events generated per estimated allow event. "
            "Capped at 50.0 to prevent runaway baseline generation."
        ),
    )
    drop_mode: str = Field(default="drop", pattern="^(drop|reject)$")
    threat_detection_rate: int = Field(
        default=10,
        ge=0,
        description=(
            "Deny rate (drops/sec) that triggers 733100 threat detection alerts. "
            "Set to 0 to disable."
        ),
    )
    nat_rules: list[NatRule] = Field(default_factory=list)
    description: str = ""

    @model_validator(mode="after")
    def require_capture_location(self) -> "NetworkSensor":
        """Require the existing segment declaration unless a physical TAP is selected."""
        if self.link_tap is None and "monitoring_segments" not in self.model_fields_set:
            raise ValueError("Sensor requires monitoring_segments or link_tap")
        return self

    @field_validator("capture_profile")
    @classmethod
    def validate_capture_profile(cls, value: str) -> str:
        """Accept blank defaults and reject unknown observation profiles."""

        profile_name = value.strip()
        if not profile_name:
            return ""
        from evidenceforge.generation.activity.timing_profiles import load_timing_profiles

        network_observation = load_timing_profiles().get("network_sensor_observation", {})
        profiles = (
            network_observation.get("profiles", {})
            if isinstance(network_observation, Mapping)
            else {}
        )
        if not isinstance(profiles, Mapping) or profile_name not in profiles:
            available = sorted(profiles) if isinstance(profiles, Mapping) else []
            raise ValueError(
                f"Unknown network sensor capture_profile {profile_name!r}. "
                f"Available profiles: {available}"
            )
        return profile_name

    @field_validator("interface_security_levels")
    @classmethod
    def validate_interface_security_levels(cls, value: dict[str, int]) -> dict[str, int]:
        """Require ASA interface security levels to use the native 0-100 range."""
        invalid = {name: level for name, level in value.items() if not 0 <= level <= 100}
        if invalid:
            raise ValueError(f"interface security levels must be between 0 and 100: {invalid}")
        return value


class NetworkConfig(BaseModel):
    """Network topology configuration.

    Attributes:
        segments: List of network segments
        sensors: Optional list of network sensors, IDS sensors, and firewall
                 observation/control points. Topology may be declared without sensors.
    """

    segments: list[NetworkSegment]
    routing: RoutingTopology | None = Field(default=None, exclude_if=lambda value: value is None)
    sensors: list[NetworkSensor] = Field(default_factory=list)
    public_cidrs: list[str] = Field(
        default_factory=list,
        description="Public address blocks allocated to the org (e.g., ['45.83.220.0/28']). "
        "External scans/probes target these ranges. When empty, auto-derived "
        "from static NAT VIPs by grouping into /24 blocks.",
    )

    @field_validator("public_cidrs")
    @classmethod
    def validate_public_cidrs(cls, v: list[str]) -> list[str]:
        """Validate each entry is a valid CIDR."""
        for cidr in v:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as e:
                raise ValueError(f"Invalid public_cidrs entry {cidr!r}: {e}") from e
        return v

    @field_validator("segments")
    @classmethod
    def validate_segments_not_empty(cls, v: list[NetworkSegment]) -> list[NetworkSegment]:
        """Ensure at least one segment is defined."""
        if not v:
            raise ValueError("Network config must have at least one segment")
        return v

    @model_validator(mode="after")
    def validate_link_sensor_placements(self) -> "NetworkConfig":
        """Require direct WAN and VPN monitoring to use a termination-side network link."""
        if self.routing is None:
            return self
        restricted = {
            name: link for name, link in self.routing.links.items() if link.kind != "network"
        }
        segments = {
            link.segment: name for name, link in restricted.items() if link.segment is not None
        }
        for sensor in self.sensors:
            link_name = sensor.link_tap.link if sensor.link_tap is not None else None
            if link_name not in restricted and sensor.type != "firewall":
                link_name = next(
                    (
                        segments[segment]
                        for segment in sensor.monitoring_segments
                        if segment in segments
                    ),
                    None,
                )
            if link_name is not None and link_name in restricted:
                kind = restricted[link_name].kind.upper()
                raise ValueError(
                    f"Sensor {sensor.name!r} cannot monitor {kind} link {link_name!r} directly. "
                    "Place it on a network link or subnet at a termination instead."
                )
        return self


class ProxyConfig(BaseModel):
    """Forward proxy deployment semantics.

    Attributes:
        mode: transparent preserves direct-looking client→origin network evidence;
              explicit emits client→proxy and proxy→origin legs.
        listener_port: Client-visible proxy listener port for explicit mode.
        auth_policy: Source-native proxy authentication behavior.
    """

    mode: Literal["transparent", "explicit"] = Field(
        default="transparent",
        description=(
            "Proxy deployment mode. transparent preserves direct client-to-origin network "
            "shape; explicit/PAC emits client-to-proxy and proxy-to-origin legs."
        ),
    )
    listener_port: int = Field(
        default=8080,
        ge=1,
        le=65535,
        description="Client-visible listener port used when mode is explicit.",
    )
    auth_policy: "ProxyAuthPolicyConfig" = Field(
        default_factory=lambda: ProxyAuthPolicyConfig(),
        description="Proxy username attribution policy for proxy_access rows.",
    )

    model_config = ConfigDict(extra="forbid")


class ProxyAuthPolicyConfig(BaseModel):
    """Proxy username attribution policy."""

    mode: Literal["realistic", "legacy"] = Field(
        default="realistic",
        description=(
            "realistic emits unauthenticated rows for allowlisted infrastructure classes; "
            "legacy preserves prior machine-context User-Agent account behavior."
        ),
    )
    allowlisted_domain_classes: list[str] = Field(
        default_factory=lambda: [
            "windows_update",
            "windows_trust_list",
            "software_update",
            "telemetry",
            "crl",
            "ocsp",
        ],
        description="Proxy URI domain_class values that bypass human proxy auth.",
    )
    non_human_principals: bool = Field(
        default=False,
        description="Opt in to rare machine/service principal proxy authentication.",
    )
    machine_account_probability: float = Field(default=0.0, ge=0.0, le=1.0)
    service_account_probability: float = Field(default=0.0, ge=0.0, le=1.0)

    @model_validator(mode="before")
    @classmethod
    def warn_legacy_mode(cls, value: Any) -> Any:
        """Keep legacy proxy attribution exact while directing authors to current policy."""

        if isinstance(value, dict) and value.get("mode") == "legacy":
            warn_legacy_config(
                "environment.proxy.auth_policy.mode=legacy",
                "auth_policy.mode: realistic (and explicit non_human_principals probabilities "
                "when required)",
                stacklevel=4,
            )
        return value

    @field_validator("allowlisted_domain_classes")
    @classmethod
    def validate_allowlisted_classes(cls, v: list[str]) -> list[str]:
        """Normalize and reject empty proxy domain classes."""
        normalized = [item.strip().lower() for item in v]
        if any(not item for item in normalized):
            raise ValueError("allowlisted_domain_classes must not contain empty values")
        return normalized

    @model_validator(mode="after")
    def probabilities_require_non_human_principals(self) -> "ProxyAuthPolicyConfig":
        """Avoid surprising non-human rates when the feature is disabled."""
        if not self.non_human_principals and (
            self.machine_account_probability > 0.0 or self.service_account_probability > 0.0
        ):
            raise ValueError(
                "machine_account_probability/service_account_probability require "
                "non_human_principals=true"
            )
        return self

    model_config = ConfigDict(extra="forbid")


# Resolve ProxyConfig.auth_policy after its forward-declared model is available.
ProxyConfig.model_rebuild()


class EmailArtifactsConfig(BaseModel):
    """Email artifact emission settings."""

    mode: Literal["none", "storyline", "selected", "all"] = Field(
        default="storyline",
        description=(
            "Which messages receive full RFC 5322 .eml artifacts. Background messages still "
            "receive metadata in ARTIFACTS_MANIFEST.json when artifacts are enabled."
        ),
    )
    selected_ids: list[str] = Field(
        default_factory=list,
        description="Optional email_message ids or artifact ids to materialize when mode=selected.",
    )

    model_config = ConfigDict(extra="forbid")


class EmailServerConfig(BaseModel):
    """On-prem mail server participating in SMTP routing."""

    name: str = Field(..., pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
    hostname: str
    system: str = Field(..., description="Scenario system hostname that hosts this mail server")
    platform: Literal["generic_smtp", "exchange"] = "generic_smtp"
    allow_inbound_starttls: bool = False
    attempt_outbound_starttls: bool = False

    @field_validator("hostname")
    @classmethod
    def validate_server_hostname(cls, v: str) -> str:
        return _validate_hostname(v, "environment.email.mail_servers.hostname")

    model_config = ConfigDict(extra="forbid")


class EmailMailboxOverride(BaseModel):
    """Mailbox server override for a user group."""

    group: str
    server: str

    model_config = ConfigDict(extra="forbid")


class EmailRouteConfig(BaseModel):
    """SMTP route policy for a sender scope."""

    name: str = Field(default="default")
    sender_groups: list[str] = Field(default_factory=list)
    servers: list[str] = Field(..., min_length=1)
    isp_relays: list[str] = Field(default_factory=list)

    model_config = ConfigDict(extra="forbid")


class EmailDistributionGroup(BaseModel):
    """One-level email distribution group."""

    address: str
    members: list[str] = Field(..., min_length=1)

    @field_validator("address")
    @classmethod
    def validate_group_address(cls, v: str) -> str:
        if not re.match(r"^[a-zA-Z0-9._%+$-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", v):
            raise ValueError(f"Invalid distribution group address: {v}")
        return v.lower()

    model_config = ConfigDict(extra="forbid")


class EmailConfig(BaseModel):
    """Explicit on-prem email topology and generation settings."""

    accepted_domains: list[str] = Field(..., min_length=1)
    mail_servers: list[EmailServerConfig] = Field(..., min_length=1)
    default_mailbox_servers: list[str] = Field(..., min_length=1)
    mailbox_overrides: list[EmailMailboxOverride] = Field(default_factory=list)
    outbound_routes: list[EmailRouteConfig] = Field(
        default_factory=lambda: [EmailRouteConfig(name="default", servers=["default"])]
    )
    inbound_route: list[str] = Field(default_factory=list)
    isp_relays: list[str] = Field(default_factory=list)
    distribution_groups: list[EmailDistributionGroup] = Field(default_factory=list)
    artifacts: EmailArtifactsConfig = Field(default_factory=EmailArtifactsConfig)
    background_messages_per_user_per_day: float = Field(default=0.0, ge=0.0, le=200.0)
    corpus: str | None = Field(
        default=None,
        description="Optional scenario-created email_corpus.yaml path, relative to scenario root.",
    )

    @field_validator("accepted_domains")
    @classmethod
    def validate_accepted_domains(cls, v: list[str]) -> list[str]:
        domains: list[str] = []
        seen: set[str] = set()
        for domain in v:
            normalized = domain.lower().rstrip(".")
            _validate_hostname(normalized, "environment.email.accepted_domains")
            if normalized in seen:
                raise ValueError(f"duplicate accepted domain: {domain}")
            seen.add(normalized)
            domains.append(normalized)
        return domains

    model_config = ConfigDict(extra="forbid")


class StorageVolumeConfig(BaseModel):
    """One OS-native storage volume or folder-mounted volume."""

    id: str = Field(..., pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    mount: str
    filesystem: Literal["ntfs", "refs", "ext4", "xfs"] = "ntfs"
    label: str | None = None

    @field_validator("mount")
    @classmethod
    def validate_mount(cls, value: str) -> str:
        return _validate_platform_absolute_path(value, "storage volume mount")

    model_config = ConfigDict(extra="forbid", frozen=True)


class StorageAccessConfig(BaseModel):
    """Effective access groups for one share."""

    read: list[str] = Field(default_factory=list)
    modify: list[str] = Field(default_factory=list)
    admin: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_unique_entries(self) -> "StorageAccessConfig":
        for field_name in ("read", "modify", "admin", "deny"):
            values = getattr(self, field_name)
            if len(values) != len({value.casefold() for value in values}):
                raise ValueError(f"storage access {field_name} entries must be unique")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class StorageSeedFileConfig(BaseModel):
    """Explicit evidence-addressable seed file in one share."""

    ref: str = Field(..., pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    path: str
    size_bytes: int = Field(..., ge=0)
    tags: list[str] = Field(default_factory=list)

    @field_validator("path")
    @classmethod
    def normalize_path(cls, value: str) -> str:
        return _normalize_smb_relative_path(value, "storage seed file path", allow_empty=False)

    model_config = ConfigDict(extra="forbid", frozen=True)


class StorageFileSetConfig(BaseModel):
    """Bounded persistent file population rooted on one modeled host."""

    id: str = Field(..., pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    system: str
    root: str
    preset: str = Field(default="homes", pattern=r"^[a-zA-Z0-9][a-zA-Z0-9:/_-]*$")
    population: Literal["auto", "small", "medium", "large"] = "auto"
    seed_files: list[StorageSeedFileConfig] = Field(default_factory=list)

    @field_validator("root")
    @classmethod
    def validate_root(cls, value: str) -> str:
        return _validate_platform_absolute_path(value, "storage file-set root")

    @model_validator(mode="after")
    def validate_seed_files(self) -> "StorageFileSetConfig":
        refs = [seed.ref.casefold() for seed in self.seed_files]
        paths = [seed.path.casefold() for seed in self.seed_files]
        if len(refs) != len(set(refs)):
            raise ValueError("storage file-set seed refs must be unique")
        if len(paths) != len(set(paths)):
            raise ValueError("storage file-set seed paths must be case-insensitively unique")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class StorageShareConfig(BaseModel):
    """Explicit SMB disk share rooted on one configured volume."""

    id: str = Field(..., pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    name: str
    volume: str
    root: str = ""
    preset: str = Field(default="collaboration", pattern=r"^[a-zA-Z0-9][a-zA-Z0-9:/_-]*$")
    backing_file_set: str | None = Field(
        default=None,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$",
    )
    population: Literal["auto", "small", "medium", "large"] | None = None
    activity: Literal["low", "normal", "high"] | None = None
    encryption: Literal["not_required", "required"] = "not_required"
    smb_native_filesystem: str | None = None
    access: StorageAccessConfig | None = None
    seed_files: list[StorageSeedFileConfig] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not value or any(character in value for character in "\\/:"):
            raise ValueError("storage share name cannot be empty or contain path separators")
        return value

    @field_validator("root")
    @classmethod
    def normalize_root(cls, value: str) -> str:
        return _normalize_smb_relative_path(value, "storage share root", allow_empty=True)

    @field_validator("smb_native_filesystem")
    @classmethod
    def validate_smb_native_filesystem(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized or re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._ -]{0,63}", normalized) is None:
            raise ValueError("SMB native filesystem must be a nonempty safe label")
        return normalized

    @model_validator(mode="after")
    def validate_seed_files(self) -> "StorageShareConfig":
        refs = [seed.ref.casefold() for seed in self.seed_files]
        paths = [seed.path.casefold() for seed in self.seed_files]
        if len(refs) != len(set(refs)):
            raise ValueError("storage seed file refs must be unique within a share")
        if len(paths) != len(set(paths)):
            raise ValueError("storage seed file paths must be case-insensitively unique")
        if self.backing_file_set is not None:
            conflicting = sorted(
                field
                for field in ("preset", "population", "seed_files")
                if field in self.model_fields_set
                and (field != "seed_files" or bool(self.seed_files))
            )
            if conflicting:
                raise ValueError(
                    "storage share backing_file_set owns its catalog; omit "
                    + ", ".join(conflicting)
                )
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class StorageShareOverrideConfig(BaseModel):
    """Partial override for a documented generated share reference."""

    share: str
    population: Literal["auto", "small", "medium", "large"] | None = None
    activity: Literal["low", "normal", "high"] | None = None
    encryption: Literal["not_required", "required"] | None = None
    smb_native_filesystem: str | None = None
    access: StorageAccessConfig | None = None
    seed_files: list[StorageSeedFileConfig] = Field(default_factory=list)

    @field_validator("smb_native_filesystem")
    @classmethod
    def validate_smb_native_filesystem(cls, value: str | None) -> str | None:
        return StorageShareConfig.validate_smb_native_filesystem(value)

    @model_validator(mode="after")
    def require_override(self) -> "StorageShareOverrideConfig":
        if not any(
            (
                self.population is not None,
                self.activity is not None,
                self.encryption is not None,
                self.smb_native_filesystem is not None,
                self.access is not None,
                bool(self.seed_files),
            )
        ):
            raise ValueError("storage share override must change at least one field")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class StorageServerConfig(BaseModel):
    """Storage configuration for one modeled Windows or Linux server."""

    system: str
    presets: list[Literal["collaboration", "homes", "software", "backup", "dc_policy"]] | None = (
        None
    )
    audit: Literal["minimal", "standard", "high"] = "standard"
    default_volume: str | None = None
    volumes: list[StorageVolumeConfig] | None = None
    shares: list[StorageShareConfig] = Field(default_factory=list)
    share_overrides: list[StorageShareOverrideConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_server_storage(self) -> "StorageServerConfig":
        if self.presets is not None and len(self.presets) != len(set(self.presets)):
            raise ValueError("storage server presets must be unique")
        if self.volumes is not None and not self.volumes:
            raise ValueError("storage server volumes cannot be an empty list")
        volumes = self.volumes or []
        volume_ids = [volume.id.casefold() for volume in volumes]
        mounts = [
            volume.mount.casefold().rstrip("\\")
            if re.match(r"^[a-zA-Z]:\\", volume.mount)
            else volume.mount.rstrip("/") or "/"
            for volume in volumes
        ]
        if len(volume_ids) != len(set(volume_ids)):
            raise ValueError("storage volume IDs must be unique per server")
        if len(mounts) != len(set(mounts)):
            raise ValueError("storage volume mounts must be unique per server")
        if len(volumes) > 1 and self.default_volume is None:
            raise ValueError("storage server with multiple volumes requires default_volume")
        if self.default_volume is not None and self.default_volume.casefold() not in set(
            volume_ids
        ):
            raise ValueError("storage server default_volume must reference a configured volume")
        share_ids = [share.id.casefold() for share in self.shares]
        share_names = [share.name.casefold() for share in self.shares]
        if len(share_ids) != len(set(share_ids)) or len(share_names) != len(set(share_names)):
            raise ValueError("storage share IDs and names must be unique per server")
        volume_id_set = set(volume_ids)
        for share in self.shares:
            if volumes is not None and share.volume.casefold() not in volume_id_set:
                raise ValueError(
                    f"storage share {share.id!r} references unknown volume {share.volume!r}"
                )
        override_refs = [override.share.casefold() for override in self.share_overrides]
        if len(override_refs) != len(set(override_refs)):
            raise ValueError("storage share override references must be unique")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class StorageMappingConfig(BaseModel):
    """OS-native share mapping available to an audience of modeled clients."""

    id: str = Field(..., pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    share: str
    audience: TrafficAudience = Field(default_factory=TrafficAudience)
    drive: str | None = None
    mount: str | None = None
    credential_mode: Literal["per_user", "fixed"] = "per_user"
    principal: str | None = None
    lifecycle: Literal["persistent", "on_demand"] = "persistent"

    @field_validator("drive")
    @classmethod
    def validate_drive(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[D-Zd-z]:", value):
            raise ValueError("storage mapping drive must be D: through Z:")
        return value.upper() if value is not None else None

    @field_validator("mount")
    @classmethod
    def validate_mount(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_posix_absolute_path(value, "storage mapping mount").rstrip("/") or "/"

    @field_validator("principal")
    @classmethod
    def validate_principal(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("storage mapping principal cannot be empty")
        return normalized

    @model_validator(mode="after")
    def validate_credentials(self) -> "StorageMappingConfig":
        if self.credential_mode == "fixed" and self.principal is None:
            raise ValueError("fixed storage mapping credentials require principal")
        if self.credential_mode == "per_user" and self.principal is not None:
            raise ValueError("per_user storage mapping credentials forbid principal")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class StorageConfig(BaseModel):
    """Scenario storage topology and workload controls."""

    population: Literal["auto", "small", "medium", "large"] = "auto"
    activity: Literal["low", "normal", "high"] = "normal"
    file_sets: list[StorageFileSetConfig] = Field(default_factory=list)
    servers: list[StorageServerConfig] = Field(default_factory=list)
    mappings: list[StorageMappingConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_unique_ids(self) -> "StorageConfig":
        file_sets = [file_set.id.casefold() for file_set in self.file_sets]
        systems = [server.system.casefold() for server in self.servers]
        mappings = [mapping.id.casefold() for mapping in self.mappings]
        if len(file_sets) != len(set(file_sets)):
            raise ValueError("environment.storage file-set IDs must be unique")
        if len(systems) != len(set(systems)):
            raise ValueError("environment.storage server systems must be unique")
        if len(mappings) != len(set(mappings)):
            raise ValueError("environment.storage mapping IDs must be unique")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class StaleAccount(BaseModel):
    """Stale/inactive account that generates background failed logon noise.

    These accounts are NOT in the active users list — they exist only to
    generate occasional failed logon events during baseline generation,
    simulating automated systems trying cached credentials that no longer work.

    Attributes:
        username: Account username (must not collide with active users or service_accounts)
        last_active: ISO date when the account was last active (for context only)
        reason: Why the account is stale (e.g., "former employee", "deprecated service")
    """

    username: str = Field(..., pattern=r"^[a-zA-Z0-9._$-]+$")
    last_active: str
    reason: str

    model_config = ConfigDict(extra="forbid")


CollectionCapabilityName = Literal[
    "process",
    "authentication",
    "session",
    "network",
    "dns",
    "tls",
    "http",
    "file",
    "registry",
    "service",
    "task",
    "account",
    "smb",
    "ssh",
    "rdp",
    "ids",
    "source_endpoint",
    "destination_endpoint",
    "coherent_actor",
    "dns_analyzer",
    "tls_analyzer",
    "http_analyzer",
    "file_analyzer",
    "smb_analyzer",
    "optional_fields",
    "collection_windows",
    "batching",
]

# The authored observation vocabulary is derived from the one shared source table.
ObservationSourceFamily = Literal[SOURCE_FAMILY_NAMES]
ObservationFormatName = Literal[SOURCE_FORMAT_NAMES]
_OBSERVATION_FORMAT_FAMILIES: Mapping[str, str] = FORMAT_FAMILIES

_EXACT_DEPLOYMENT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]*$")
_EXACT_SOURCE_INSTANCE_RE = re.compile(
    r"^[a-zA-Z0-9][a-zA-Z0-9._-]*:[a-zA-Z0-9][a-zA-Z0-9._-]*"
    r"(?::[a-zA-Z0-9][a-zA-Z0-9._-]*)*$"
)


def _normalize_exact_name_list(
    values: list[str] | None,
    field_name: str,
    *,
    simple_ids: bool,
    case_sensitive: bool = False,
) -> list[str] | None:
    """Normalize one optional replacement list and reject aliases or patterns."""

    if values is None:
        return None
    normalized: list[str] = []
    seen: set[str] = set()
    for raw_value in values:
        value = raw_value.strip()
        if not value:
            raise ValueError(f"{field_name} entries must not be empty")
        if any(ord(character) < 32 or ord(character) == 127 for character in value):
            raise ValueError(f"{field_name} entries must not contain control characters")
        if simple_ids and _EXACT_DEPLOYMENT_ID_RE.fullmatch(value) is None:
            raise ValueError(
                f"{field_name} entries must be exact IDs using letters, digits, '.', '_', ':', "
                "or '-'"
            )
        if not simple_ids and any(character in value for character in "*?[]"):
            raise ValueError(f"{field_name} entries must be exact names, not patterns")
        identity = value if case_sensitive else value.casefold()
        if identity in seen:
            raise ValueError(f"{field_name} entries must be unique")
        seen.add(identity)
        normalized.append(value)
    return normalized


class DeploymentApplicationAssignmentOverride(BaseModel):
    """Exact per-user application eligibility inside one host deployment patch."""

    user: str = Field(pattern=r"^[a-zA-Z0-9._$-]+$")
    applications: list[str] = Field(
        description=(
            "Exact replacement application IDs available to this user on the target system. "
            "An empty list explicitly removes application eligibility at this layer."
        )
    )

    @field_validator("applications")
    @classmethod
    def normalize_applications(cls, value: list[str]) -> list[str]:
        """Require unique exact application catalog IDs."""

        return (
            _normalize_exact_name_list(
                value,
                "user application assignment applications",
                simple_ids=True,
            )
            or []
        )

    model_config = ConfigDict(extra="forbid", frozen=True)


class HostDeploymentOverride(BaseModel):
    """Partial scenario-layer deployment patch for one exact system."""

    system: str = Field(
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]*$",
        description="Exact environment.systems hostname; wildcard selectors are not supported.",
    )
    applications: list[str] | None = Field(
        default=None,
        description="Optional replacement list of installed application catalog IDs.",
    )
    services: list[str] | None = Field(
        default=None,
        description="Optional replacement list of deployed service identities.",
    )
    tasks: list[str] | None = Field(
        default=None,
        description="Optional replacement list of deployed scheduled-task identities.",
    )
    modules: list[str] | None = Field(
        default=None,
        description="Optional replacement list of deployed module identities.",
    )
    cohorts: list[str] | None = Field(
        default=None,
        description="Optional replacement list of stable deployment cohort IDs.",
    )
    user_applications: list[DeploymentApplicationAssignmentOverride] | None = Field(
        default=None,
        description="Optional exact per-user application eligibility replacements.",
    )

    @field_validator("applications", "cohorts")
    @classmethod
    def normalize_catalog_ids(cls, value: list[str] | None) -> list[str] | None:
        """Require exact catalog or cohort identifiers."""

        return _normalize_exact_name_list(value, "deployment IDs", simple_ids=True)

    @field_validator("services", "tasks", "modules")
    @classmethod
    def normalize_deployment_names(cls, value: list[str] | None) -> list[str] | None:
        """Allow source-native names while forbidding wildcard selectors."""

        return _normalize_exact_name_list(value, "deployment names", simple_ids=False)

    @field_validator("user_applications")
    @classmethod
    def assignment_users_are_unique(
        cls,
        value: list[DeploymentApplicationAssignmentOverride] | None,
    ) -> list[DeploymentApplicationAssignmentOverride] | None:
        """Reject two replacement assignments for one logical user."""

        if value is None:
            return None
        users = [assignment.user.casefold() for assignment in value]
        if len(users) != len(set(users)):
            raise ValueError("deployment user_applications users must be unique")
        return value

    @model_validator(mode="after")
    def require_patch_field(self) -> "HostDeploymentOverride":
        """Reject a target-only entry that cannot affect deployment."""

        if all(
            value is None
            for value in (
                self.applications,
                self.services,
                self.tasks,
                self.modules,
                self.cohorts,
                self.user_applications,
            )
        ):
            raise ValueError("deployment override must provide at least one patch field")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class ObservationCollectionWindowOverride(BaseModel):
    """One UTC-normalized half-open source collection interval."""

    start: datetime | None = Field(default=None, description="Inclusive interval start.")
    end: datetime | None = Field(default=None, description="Exclusive interval end.")

    @field_validator("start", "end")
    @classmethod
    def normalize_utc(cls, value: datetime | None) -> datetime | None:
        """Require timezone-aware endpoints and normalize them to UTC."""

        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("collection window endpoints must be timezone-aware")
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def endpoints_are_ordered(self) -> "ObservationCollectionWindowOverride":
        """Reject empty or inverted half-open intervals."""

        if self.start is not None and self.end is not None and self.start >= self.end:
            raise ValueError("collection window start must be earlier than end")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class ObservationBatchingOverride(BaseModel):
    """Complete replacement for one source's collection batching policy."""

    enabled: bool = False
    interval_us: int = Field(default=0, ge=0)
    max_records: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def enabled_batching_has_interval(self) -> "ObservationBatchingOverride":
        """Require a positive interval for enabled batching."""

        if self.enabled and self.interval_us < 1:
            raise ValueError("enabled observation batching requires a positive interval_us")
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class SourceObservationOverride(BaseModel):
    """Partial scenario-layer observation patch for one exact source instance."""

    source_instance: str = Field(
        min_length=1,
        max_length=255,
        description=(
            "Globally exact stable source instance ID. Wildcard, family, and host selectors are "
            "not supported."
        ),
    )
    system: str | None = Field(
        default=None,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]*$",
        description="Optional exact system-identity guard; it does not select the source.",
    )
    family: ObservationSourceFamily | None = Field(
        default=None,
        description="Optional source-family guard; it does not select a family-wide group.",
    )
    enabled: bool | None = None
    capabilities: list[CollectionCapabilityName] | None = Field(
        default=None,
        description="Optional replacement capability set; an empty list removes all capabilities.",
    )
    missingness: float | None = Field(default=None, ge=0.0, le=1.0)
    format_missingness: dict[ObservationFormatName, float] | None = Field(
        default=None,
        description="Optional replacement per-format missingness probabilities.",
    )
    optional_fields: list[str] | None = Field(
        default=None,
        description="Optional replacement set of source-native optional field names.",
    )
    windows: list[ObservationCollectionWindowOverride] | None = Field(
        default=None,
        description=(
            "Optional replacement collection windows. An explicit empty list means the source "
            "has no active collection interval."
        ),
    )
    batching: ObservationBatchingOverride | None = None

    @field_validator("source_instance")
    @classmethod
    def normalize_source_instance(cls, value: str) -> str:
        """Canonicalize exact source IDs and reject selector syntax."""

        normalized = value.strip().casefold()
        if _EXACT_SOURCE_INSTANCE_RE.fullmatch(normalized) is None:
            raise ValueError(
                "source_instance must use exact <family>:<owner>[:<local-name>] identity"
            )
        return normalized

    @field_validator("capabilities")
    @classmethod
    def capabilities_are_unique(
        cls,
        value: list[CollectionCapabilityName] | None,
    ) -> list[CollectionCapabilityName] | None:
        """Reject duplicate capability words."""

        if value is not None and len(value) != len(set(value)):
            raise ValueError("observation override capabilities must be unique")
        return value

    @field_validator("format_missingness")
    @classmethod
    def format_probabilities_are_valid(
        cls,
        value: dict[ObservationFormatName, float] | None,
    ) -> dict[ObservationFormatName, float] | None:
        """Reject invalid source-format probabilities."""

        if value is None:
            return None
        invalid = sorted(name for name, probability in value.items() if not 0 <= probability <= 1)
        if invalid:
            raise ValueError(
                "format_missingness probabilities must be between 0 and 1 for: "
                + ", ".join(invalid)
            )
        return value

    @field_validator("optional_fields")
    @classmethod
    def optional_field_names_are_exact(cls, value: list[str] | None) -> list[str] | None:
        """Require unique exact source-native field names."""

        return _normalize_exact_name_list(
            value,
            "observation optional_fields",
            simple_ids=False,
            case_sensitive=True,
        )

    @field_validator("windows")
    @classmethod
    def windows_are_sorted_and_disjoint(
        cls,
        value: list[ObservationCollectionWindowOverride] | None,
    ) -> list[ObservationCollectionWindowOverride] | None:
        """Normalize collection windows and reject overlapping intervals."""

        if value is None:
            return None
        ordered = sorted(value, key=lambda window: window.start or datetime.min.replace(tzinfo=UTC))
        previous: ObservationCollectionWindowOverride | None = None
        for window in ordered:
            if previous is not None and (
                previous.end is None or window.start is None or window.start < previous.end
            ):
                raise ValueError("observation override collection windows must not overlap")
            previous = window
        return ordered

    @model_validator(mode="after")
    def validate_patch(self) -> "SourceObservationOverride":
        """Require an effective patch and align guarded format identities."""

        if all(
            value is None
            for value in (
                self.enabled,
                self.capabilities,
                self.missingness,
                self.format_missingness,
                self.optional_fields,
                self.windows,
                self.batching,
            )
        ):
            raise ValueError("observation override must provide at least one patch field")
        if self.family is not None and self.format_missingness is not None:
            wrong_family = sorted(
                format_name
                for format_name in self.format_missingness
                if _OBSERVATION_FORMAT_FAMILIES[format_name] != self.family
            )
            if wrong_family:
                raise ValueError(
                    f"format_missingness entries do not belong to {self.family}: "
                    + ", ".join(wrong_family)
                )
        return self

    model_config = ConfigDict(extra="forbid", frozen=True)


class Environment(BaseModel):
    """Environment definition.

    Describes the computing environment including users, systems, groups,
    timezone configuration, and optional network topology.

    Attributes:
        description: Natural language environment description
        timezone: Timezone configuration (default + optional overrides)
        users: List of users (at least one required)
        systems: List of systems (at least one required)
        service_accounts: Optional list of service/system account names valid as storyline actors
        stale_accounts: Optional list of inactive accounts that generate failed logon noise
        groups: Optional list of groups
        network: Optional network topology and sensor configuration
        deployment_overrides: Scenario-layer patches selected by exact system hostname
        observation_overrides: Scenario-layer patches selected by exact source instance
    """

    description: str
    timezone: Timezone = Field(default_factory=lambda: Timezone(default="UTC"))
    domain: str | None = Field(
        None,
        description="Active Directory domain FQDN (e.g., corp.meridiancapital.com). "
        "Used for Computer FQDNs in Windows events and domain name fields. "
        "Auto-inferred from user emails if not specified.",
    )
    netbios_domain: str | None = Field(
        default=None,
        min_length=1,
        max_length=15,
        pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$",
        exclude_if=lambda value: value is None,
        description="Short Windows account domain. Defaults to the first AD DNS label.",
    )

    @field_validator("netbios_domain")
    @classmethod
    def normalize_netbios_domain(cls, value: str | None) -> str | None:
        """Normalize an authored short domain and reject all-numeric labels."""
        if value is not None and value.isdecimal():
            raise ValueError("netbios_domain must not consist entirely of digits")
        return value.upper() if value else None

    users: list[User]
    systems: list[System]
    network_identities: list[NetworkIdentity] = Field(
        default_factory=list,
        description=(
            "Scenario-local host/IP identities used by DNS, HTTP, TLS, proxy, "
            "network evidence, and baseline traffic affinities."
        ),
    )
    service_accounts: list[str] = Field(
        default_factory=list,
        description="Service/system account names valid as storyline actors (e.g., svc_backup, apache)",
    )
    stale_accounts: list[StaleAccount] = Field(
        default_factory=list,
        description="Inactive accounts that generate background failed logon noise",
    )
    groups: list[Group] | None = Field(default_factory=list)
    network: NetworkConfig | None = Field(
        None, description="Optional network topology and sensor config"
    )
    storage: StorageConfig = Field(
        default_factory=StorageConfig,
        description="Deterministic Windows SMB2/3 disk-share topology and workload controls.",
    )
    proxy: ProxyConfig = Field(
        default_factory=ProxyConfig,
        description="Forward proxy deployment semantics for proxy_access generation.",
    )
    email: EmailConfig | None = Field(
        default=None,
        description="Explicit on-prem SMTP/mailbox topology. Required for email_message events.",
    )
    identity: IdentityConfig = Field(
        default_factory=IdentityConfig,
        description=(
            "Optional logical-person to platform-account overrides. Omitted fields "
            "use deterministic defaults and existing scenario users remain valid."
        ),
    )
    deployment_overrides: list[HostDeploymentOverride] = Field(
        default_factory=list,
        description=(
            "Scenario 2.0 deployment patches selected by exact system hostname. Omitted patch "
            "fields inherit from project/organization configuration, named profiles, and defaults."
        ),
    )
    observation_overrides: list[SourceObservationOverride] = Field(
        default_factory=list,
        description=(
            "Scenario 2.0 observation patches selected by globally exact source_instance. "
            "Entries never mutate canonical activity."
        ),
    )

    @field_validator("users")
    @classmethod
    def validate_users_not_empty(cls, v: list[User]) -> list[User]:
        """Ensure at least one user is defined."""
        if not v:
            raise ValueError("Environment must have at least one user")
        return v

    @field_validator("systems")
    @classmethod
    def validate_systems_not_empty(cls, v: list[System]) -> list[System]:
        """Ensure at least one system is defined."""
        if not v:
            raise ValueError("Environment must have at least one system")
        return v

    @field_validator("network_identities")
    @classmethod
    def validate_network_identities_unique(
        cls,
        v: list[NetworkIdentity],
    ) -> list[NetworkIdentity]:
        ids: set[str] = set()
        host_to_identity: dict[str, str] = {}
        for identity in v:
            if identity.id in ids:
                raise ValueError(f"duplicate network identity id: {identity.id!r}")
            ids.add(identity.id)
            for host in identity.hosts:
                normalized = host.lower().rstrip(".")
                existing = host_to_identity.get(normalized)
                if existing is not None:
                    raise ValueError(
                        f"network identity host {host!r} is used by both "
                        f"{existing!r} and {identity.id!r}"
                    )
                host_to_identity[normalized] = identity.id
        return v

    @model_validator(mode="after")
    def validate_identity_overrides(self) -> "Environment":
        """Validate exact override targets and optional identity overrides."""

        systems_by_name = {system.hostname.casefold(): system.hostname for system in self.systems}
        deployment_targets = [override.system.casefold() for override in self.deployment_overrides]
        if len(deployment_targets) != len(set(deployment_targets)):
            raise ValueError("environment.deployment_overrides systems must be unique")
        unknown_deployment_systems = sorted(
            override.system
            for override in self.deployment_overrides
            if override.system.casefold() not in systems_by_name
        )
        if unknown_deployment_systems:
            raise ValueError(
                "environment.deployment_overrides contains unknown systems: "
                + ", ".join(unknown_deployment_systems)
            )

        observation_targets = [override.source_instance for override in self.observation_overrides]
        if len(observation_targets) != len(set(observation_targets)):
            raise ValueError(
                "environment.observation_overrides source_instance values must be unique"
            )

        host_source_families = HOST_SOURCE_FAMILIES
        sensor_source_families: dict[str, set[str]] = {}
        if self.network is not None:
            for sensor in self.network.sensors:
                sensor_id = sensor.name.strip().casefold()
                formats = {source_format.casefold() for source_format in sensor.log_formats}
                families: set[str] = set()
                if "zeek" in formats or any(name.startswith("zeek_") for name in formats):
                    families.add("zeek")
                if "snort_alert" in formats:
                    families.add("ids")
                if "cisco_asa" in formats:
                    families.add("asa")
                sensor_source_families.setdefault(sensor_id, set()).update(families)

        invalid_observation_sources: list[str] = []
        mismatched_observation_guards: list[str] = []
        for override in self.observation_overrides:
            source_parts = override.source_instance.split(":")
            if len(source_parts) < 2:
                invalid_observation_sources.append(override.source_instance)
                continue
            source_family, owner_id = source_parts[:2]
            if override.family is not None and override.family != source_family:
                mismatched_observation_guards.append(override.source_instance)
                continue
            if source_family in host_source_families:
                if owner_id not in systems_by_name:
                    invalid_observation_sources.append(override.source_instance)
                    continue
                if (
                    override.system is not None
                    and override.system.casefold() in systems_by_name
                    and override.system.casefold() != owner_id
                ):
                    mismatched_observation_guards.append(override.source_instance)
            elif source_family in {"zeek", "ids", "asa"}:
                if source_family not in sensor_source_families.get(owner_id, set()):
                    invalid_observation_sources.append(override.source_instance)
            else:
                invalid_observation_sources.append(override.source_instance)
        if invalid_observation_sources:
            raise ValueError(
                "environment.observation_overrides contains unknown source instances: "
                + ", ".join(sorted(invalid_observation_sources))
            )
        if mismatched_observation_guards:
            raise ValueError(
                "environment.observation_overrides identity guards do not match source_instance: "
                + ", ".join(sorted(mismatched_observation_guards))
            )

        unknown_observation_systems = sorted(
            override.system
            for override in self.observation_overrides
            if override.system is not None and override.system.casefold() not in systems_by_name
        )
        if unknown_observation_systems:
            raise ValueError(
                "environment.observation_overrides contains unknown system guards: "
                + ", ".join(unknown_observation_systems)
            )

        user_names = {user.username for user in self.users}
        user_names_casefold = {name.casefold(): name for name in user_names}
        unknown_assignment_users = sorted(
            assignment.user
            for override in self.deployment_overrides
            for assignment in override.user_applications or []
            if assignment.user.casefold() not in user_names_casefold
        )
        if unknown_assignment_users:
            raise ValueError(
                "environment.deployment_overrides contains unknown user application assignments: "
                + ", ".join(unknown_assignment_users)
            )

        unknown = sorted(set(self.identity.users) - user_names)
        if unknown:
            raise ValueError(
                "environment.identity.users contains unknown scenario users: " + ", ".join(unknown)
            )

        known_windows_accounts = {
            *(name.casefold() for name in user_names),
            *(name.casefold() for name in self.service_accounts),
            *(f"{system.hostname}$".casefold() for system in self.systems),
        }
        unknown_account_control = sorted(
            name
            for name in self.identity.windows_account_control
            if name.casefold() not in known_windows_accounts
        )
        if unknown_account_control:
            raise ValueError(
                "environment.identity.windows_account_control contains unknown Windows accounts: "
                + ", ".join(unknown_account_control)
            )

        explicit_sids: dict[str, str] = {}
        explicit_uids: dict[int, str] = {}
        for username, override in self.identity.users.items():
            if override.windows and override.windows.scope != "disabled" and override.windows.sid:
                sid = override.windows.sid
                existing = explicit_sids.get(sid)
                if existing is not None:
                    raise ValueError(
                        "environment.identity Windows SID overrides must be unique: "
                        f"{sid} used by {existing} and {username}"
                    )
                explicit_sids[sid] = username
            if (
                override.linux
                and override.linux.scope != "disabled"
                and override.linux.uid is not None
            ):
                uid = override.linux.uid
                existing = explicit_uids.get(uid)
                if existing is not None:
                    raise ValueError(
                        "environment.identity Linux UID overrides must be unique: "
                        f"{uid} used by {existing} and {username}"
                    )
                explicit_uids[uid] = username
        return self


class OutputSpec(BaseModel):
    """Output specification.

    Defines what log formats to generate and retains the authored destination hint.

    Attributes:
        logs: List of log format specifications (format-specific dicts)
        destination: Authored output hint retained for compatibility and resolved provenance. The
            CLI writes beside the scenario unless ``--output`` selects a different bundle root.
        compression: Whether to compress output files
    """

    logs: list[dict[str, Any]]
    destination: str
    compression: bool = Field(default=False)


class Scenario(BaseModel):
    """Main scenario definition (simplified for Phase 1).

    Root model for a complete scenario file. Encompasses environment,
    personas, time window, baseline activity, and storyline.

    Phase 1 simplifications:
    - Personas stored as-is (no LLM expansion)
    - Storyline events stored as-is (no LLM expansion)
    - Work hours stored as strings (not parsed)
    - No semantic validation (only schema validation)

    Attributes:
        version: Scenario schema version (e.g., "1.0")
        name: Scenario name (alphanumeric, dash, underscore only)
        description: Multi-line natural language description
        environment: Environment definition
        personas: Optional list of persona definitions
        time_window: Time window for log generation
        baseline_activity: Baseline activity configuration
        storyline: Optional list of storyline events
        output: Output specification
    """

    version: str = Field(default="1.0")
    evaluation: EvaluationSettings | None = Field(default=None, exclude_if=lambda v: v is None)
    generation_seed: int = Field(
        default=42,
        ge=0,
        le=2**64 - 1,
        description="Public deterministic seed controlling every generation substream.",
    )
    name: str = Field(..., pattern=SCENARIO_NAME_PATTERN)
    description: str
    environment: Environment
    personas: list[Persona] | None = Field(default_factory=list)
    time_window: TimeWindow
    baseline_activity: BaselineActivity
    observation_profile: str = Field(
        default="complete",
        description=(
            "Named source-observation profile. Defaults to complete for "
            "training-friendly perfect source coverage."
        ),
    )
    macos_process_coverage: Literal["complete", "partial"] | None = Field(
        default=None,
        description=(
            "Native Mac process coverage policy. Omission requires completeness when native ES "
            "output is selected. Partial explicitly permits unresolved launches and reports the "
            "independent canonical process census without a completeness claim."
        ),
    )
    storyline: list[StorylineEvent] | None = Field(default_factory=list)
    story_workflows: dict[WorkflowId, StoryWorkflowAssignment] = Field(
        default_factory=dict, max_length=32, exclude_if=lambda v: not v
    )
    workflow_follow_ons: list[WorkflowFollowOn] = Field(
        default_factory=list, max_length=32, exclude_if=lambda v: not v
    )
    red_herrings: list[RedHerringEvent] = Field(
        default_factory=list,
        description="Suspicious-but-benign events that muddy analyst attribution",
    )
    output: OutputSpec
    logon_grace_period: str = Field(
        default="30m",
        description=(
            "Duration after time_window.start during which 'no prior logon' "
            "warnings are suppressed (users assumed already logged in)"
        ),
    )

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def split_workflow_follow_ons(cls, data: Any) -> Any:
        """Preserve absolute storyline entries and retain dependency-based entries separately."""
        if not isinstance(data, dict) or not isinstance(data.get("storyline"), list):
            return data
        fixed, follow_ons = [], []
        for step in data["storyline"]:
            target = follow_ons if isinstance(step, dict) and "after_workflow" in step else fixed
            target.append(step)
        if not follow_ons:
            return data
        if data.get("workflow_follow_ons"):
            raise ValueError("use one representation for workflow follow-ons")
        return data | {"storyline": fixed, "workflow_follow_ons": follow_ons}

    @model_validator(mode="after")
    def check_workflow_follow_on_ids(self) -> "Scenario":
        existing = {step.id for step in [*(self.storyline or []), *self.red_herrings]}
        for step in self.workflow_follow_ons:
            if step.id in existing:
                raise ValueError(f"duplicate workflow follow-on id {step.id!r}")
            existing.add(step.id)
        return self

    @field_validator("logon_grace_period")
    @classmethod
    def validate_logon_grace_period(cls, v: str) -> str:
        """Validate logon_grace_period uses a valid duration format."""
        if not re.match(r"^(\d+(ms|[hdms]))+$", v):
            raise ValueError("logon_grace_period must be a duration like '30m', '1h', '2h30m'")
        return v

    @model_validator(mode="after")
    def resolve_native_macos_coverage_policy(self) -> "Scenario":
        """Retain an implicit complete request when runtime format filters narrow output."""
        if self.macos_process_coverage is None and any(
            entry.get("format") == "macos_endpoint_security" for entry in self.output.logs
        ):
            self.macos_process_coverage = "complete"
        return self

    @field_validator("observation_profile")
    @classmethod
    def validate_observation_profile_name(cls, v: str) -> str:
        """Validate observation profile names are simple config keys."""
        if not re.match(r"^[a-zA-Z0-9_-]+$", v):
            raise ValueError("observation_profile must be a simple profile name")
        return v
