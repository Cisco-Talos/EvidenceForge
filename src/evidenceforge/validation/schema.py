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

"""Cross-reference and logical validation for scenarios.

This module provides validation beyond Pydantic's schema validation:
- Cross-references between users, systems, personas, groups
- Uniqueness constraints (usernames, hostnames, IPs)
- Logical consistency checks
- OS/format compatibility
- Storyline plausibility
"""

import ipaddress
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import Any

import yaml

from evidenceforge.events.sensor_routes import SensorRoutes
from evidenceforge.models import Scenario
from evidenceforge.models.exceptions import PathSafetyError
from evidenceforge.models.ids import policy_fingerprint
from evidenceforge.models.scenario import NetworkConfig
from evidenceforge.utils.platforms import platform_for_os
from evidenceforge.utils.rng import _stable_seed

logger = logging.getLogger(__name__)


def _is_ip_literal(value: str | None) -> bool:
    """Return whether value is an IP literal without importing generation modules."""

    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


# Well-known OS built-in accounts that are always valid as storyline actors
# without needing to be defined in the environment users list. Keep the
# platform subsets separate for contracts, such as SMB authentication, where a
# host-local account from one OS is not a valid built-in identity on another.
WINDOWS_BUILTIN_ACCOUNTS = {
    "SYSTEM",
    "NT AUTHORITY\\SYSTEM",
    "LOCAL SERVICE",
    "NETWORK SERVICE",
}
LINUX_BUILTIN_ACCOUNTS = {
    "root",
    "nobody",
    "daemon",
    "www-data",
    # Common service accounts
    "mysql",
    "postgres",
    "apache",
    "nginx",
}
BUILTIN_ACCOUNTS = WINDOWS_BUILTIN_ACCOUNTS | LINUX_BUILTIN_ACCOUNTS

# OS detection patterns (mirrors evaluation/visibility.py)
_WINDOWS_PATTERNS = ["windows"]
_LINUX_PATTERNS = ["linux", "ubuntu", "centos", "debian", "rhel"]

# Formats that are bound to a specific OS
_OS_BOUND_FORMATS: dict[str, tuple[str, ...]] = {
    "windows_event_security": ("windows",),
    "windows_event_sysmon": ("windows",),
    "syslog": ("linux",),
    "bash_history": ("linux", "macos"),
    "zsh_history": ("macos",),
}

# Event types that are Windows-specific
_WINDOWS_EVENT_TYPES = {
    "service_installed",
    "scheduled_task_created",
    "log_cleared",
    "create_remote_thread",
    "process_access",
    "explicit_credentials",
    "workstation_lock",
    "workstation_unlock",
}

# Event types that imply Linux/SSH
_LINUX_EVENT_TYPES = {"ssh_session"}

# Process command patterns indicating wrong OS
_WINDOWS_COMMAND_INDICATORS = {"powershell.exe", "cmd.exe", "reg.exe", "net.exe"}
_LINUX_PATH_PREFIXES = ("/usr/", "/bin/", "/etc/", "/opt/", "/var/")


def _get_os_category(os_string: str) -> str:
    """Return the canonical modeled platform for an OS label."""
    return platform_for_os(os_string)


def _is_full_process_path(process_name: str) -> bool:
    """Return whether process_name looks like a full OS path."""
    return "/" in process_name or "\\" in process_name


@dataclass
class ValidationIssue:
    """Represents a validation issue found in a scenario.

    Attributes:
        severity: "error" (blocks generation), "warning", or "info" (coverage note)
        field_path: Dot-separated path to the problematic field
        message: Human-readable description of the issue
        suggestion: Optional actionable suggestion to fix the issue
    """

    severity: str  # "error" | "warning" | "info"
    field_path: str
    message: str
    suggestion: str | None = None


def legacy_firewall_routing_warning(
    network: NetworkConfig | Mapping[str, Any] | None,
) -> ValidationIssue | None:
    """Recommend authored routing for effective scenarios and standalone pack fragments."""
    if network is None:
        return None
    if isinstance(network, NetworkConfig):
        if network.routing is not None:
            return None
        names = [sensor.name for sensor in network.sensors if sensor.type == "firewall"]
    else:
        if network.get("routing") is not None:
            return None
        names = [
            sensor["name"] for sensor in network.get("sensors", []) if sensor["type"] == "firewall"
        ]
    if not names:
        return None
    firewalls = ", ".join(repr(name) for name in names)
    return ValidationIssue(
        severity="warning",
        field_path="environment.network.routing",
        message=f"Firewall sources {firewalls} use legacy segment-based visibility.",
        suggestion=(
            "Use authored routing in the scenario or organization pack. Bind each firewall "
            "device to its sensor by name so coverage follows the traffic it handles."
        ),
    )


class ScenarioValidator:
    """Validates cross-references and logical consistency in scenarios."""

    def __init__(
        self,
        scenario: Scenario,
        oob_hosts: tuple[str, ...] = (),
        scenario_root: Path | None = None,
        allow_large_workload: bool = False,
    ):
        """Initialize validator with a scenario.

        Args:
            scenario: The scenario to validate
            oob_hosts: Operator-registered live-callback host(s) (from
                ``eforge generate --oob-host``) accepted by adversarial_payload literal
                value safety checks, so a fuzzer payload pointing at the operator's
                out-of-band server validates instead of being rejected as a real host.
        """
        self.scenario = scenario
        self.oob_hosts = tuple(oob_hosts)
        self.scenario_root = Path(scenario_root) if scenario_root is not None else Path.cwd()
        _ = allow_large_workload  # Compatibility-only; capacity overruns are no longer errors.
        self.issues: list[ValidationIssue] = []

        # Build lookup sets for fast reference checking
        self._build_lookups()

    def _build_lookups(self) -> None:
        """Build lookup dictionaries for users, systems, personas, groups."""
        self.usernames = {user.username for user in self.scenario.environment.users}
        self.hostnames = {system.hostname for system in self.scenario.environment.systems}
        self.ips = {system.ip for system in self.scenario.environment.systems}
        self.persona_names = {persona.name for persona in self.scenario.personas}
        self.group_names = (
            {group.name for group in self.scenario.environment.groups}
            if self.scenario.environment.groups
            else set()
        )
        self.segment_names = (
            {seg.name for seg in self.scenario.environment.network.segments}
            if self.scenario.environment.network
            else set()
        )
        self.service_accounts = set(self.scenario.environment.service_accounts)
        self.network_identity_ids = {
            identity.id for identity in self.scenario.environment.network_identities
        }
        self.network_identity_hosts = {
            host.lower().rstrip(".")
            for identity in self.scenario.environment.network_identities
            for host in identity.hosts
        }
        self.network_identity_host_ips = {
            host.lower().rstrip("."): set(identity.ips)
            for identity in self.scenario.environment.network_identities
            for host in identity.hosts
        }

    def validate(self) -> list[ValidationIssue]:
        """Run all validation checks and return issues found.

        Returns:
            List of validation issues (errors and warnings)
        """
        self._validate_user_persona_references()
        self._validate_macos_generation_targets()
        self._validate_system_user_references()
        self._validate_user_primary_system_references()
        self._validate_group_member_references()
        self._validate_storyline_references()
        self._validate_workflows()
        self._validate_action_capabilities()
        self._validate_ids_alert_attachments()
        self._validate_uniqueness()
        self._validate_expanded_activities()
        self._validate_event_sequences()
        self._validate_macos_persistence()
        self._validate_network_segments()
        self._validate_network_sensors()
        routing_valid = self._validate_routing()
        self._validate_output_formats()
        self._validate_sensor_backed_outputs()
        if routing_valid:
            self._validate_evidence_reachability()
        self._validate_proxy_output_topology()
        # Eval-informed checks
        self._validate_format_os_compatibility()
        self._validate_segment_sensor_coverage()
        self._validate_service_account_collisions()
        self._validate_stale_account_collisions()
        self._validate_red_herring_references()
        self._validate_storyline_actor_work_hours()
        self._validate_noise_feasibility()
        self._validate_storyline_os_plausibility()
        self._validate_spillage_events()
        self._validate_adversarial_payload_events()
        self._validate_email_config()
        self._validate_storyline_linkability()
        self._validate_account_creation_targets()
        self._validate_storyline_causal_order()
        self._validate_storyline_event_ids()
        self._validate_storyline_time_window()
        self._validate_expansion_redundancy()
        self._validate_implied_executable_creations()
        self._validate_process_network_pairing()
        self._validate_firewall_config()
        self._validate_observation_profile()
        self._validate_macos_process_coverage()
        self._validate_network_identities()
        self._validate_public_identity_reuse()
        self._validate_traffic_affinities()
        self._validate_storage()
        self._validate_legacy_smb_connections()
        self._sort_issues()
        return self.issues

    def _validate_macos_generation_targets(self) -> None:
        """Reject retired or unsupported Mac targets independently of output selection."""
        macs = [
            (index, system)
            for index, system in enumerate(self.scenario.environment.systems)
            if _get_os_category(system.os) == "macos"
        ]
        if not macs:
            return
        from evidenceforge.generation.activity.macos_endpoint_security_profiles import (
            load_macos_endpoint_security_profiles,
        )
        from evidenceforge.generation.macos_es_source import select_macos_es_profile

        catalog = load_macos_endpoint_security_profiles()
        supported = (
            ", ".join(
                f"macOS {profile.os_major} {profile.architecture} workstation"
                for profile in catalog.profiles
            )
            if catalog is not None
            else "no active macOS generation target in these frozen inputs"
        )
        for index, system in macs:
            if select_macos_es_profile(system) is None:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.systems.{index}.os",
                        message=f"Unsupported macOS generation target {system.os!r}",
                        suggestion=(
                            f"Supported targets: {supported}. Set the modeled OS, architecture "
                            "and system type explicitly; changing output formats does not "
                            "enable a retired generation profile."
                        ),
                    )
                )

    def _validate_public_identity_reuse(self) -> None:
        """Report authored public addresses assigned contradictory semantic roles."""

        from pydantic import ValidationError

        from evidenceforge.generation.activity.public_identity_profiles import (
            authored_public_identity_reuse,
        )

        try:
            findings = authored_public_identity_reuse(self.scenario)
        except (ValidationError, ValueError) as exc:
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path=".eforge/config/activity/public_identity_profiles.yaml",
                    message=f"Public identity registry is invalid: {exc}",
                    suggestion="Run eforge validate-config --json and repair the reported overlay.",
                )
            )
            return

        for reuse in findings:
            self.issues.append(
                ValidationIssue(
                    severity="warning",
                    field_path=reuse.field_paths[0],
                    message=(
                        f"Authored public IP {reuse.ip} is reused across disjoint public identity "
                        f"roles: {', '.join(reuse.roles)}."
                    ),
                    suggestion=(
                        "Use separate addresses, or explicitly allow the shared infrastructure "
                        "between those roles in activity/public_identity_profiles.yaml."
                    ),
                )
            )

    def evidence_reachability_issues(self) -> list[ValidationIssue]:
        """Return only source-instance-aware behavior reachability findings."""

        from evidenceforge.validation.evidence_reachability import (
            analyze_evidence_reachability,
        )

        return [
            ValidationIssue(
                severity=finding.severity,
                field_path=finding.field_path,
                message=finding.message,
                suggestion=finding.suggestion,
            )
            for finding in analyze_evidence_reachability(self.scenario)
        ]

    def _validate_evidence_reachability(self) -> None:
        """Report configured behaviors that no effective source can express."""

        self.issues.extend(self.evidence_reachability_issues())

    def _validate_storage(self) -> None:
        """Validate compiled storage references, audiences, and SMB selections."""

        from evidenceforge.generation.storage_world import StorageWorldModel, storage_preset_ids
        from evidenceforge.models.scenario import SmbClientLocation, SmbShareLocation

        systems_by_name = {
            system.hostname.casefold(): system for system in self.scenario.environment.systems
        }
        storage = self.scenario.environment.storage
        known_file_sets = {file_set.id.casefold(): file_set for file_set in storage.file_sets}
        known_presets = {preset.casefold(): preset for preset in storage_preset_ids()}
        for index, file_set in enumerate(storage.file_sets):
            path = f"environment.storage.file_sets.{index}"
            system = systems_by_name.get(file_set.system.casefold())
            if system is None:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.system",
                        message=f"Unknown storage file-set system {file_set.system!r}",
                        suggestion="Reference an existing Windows, Linux or macOS environment system.",
                    )
                )
            elif _get_os_category(system.os) not in {"windows", "linux", "macos"}:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.system",
                        message="Storage file sets require a recognized Windows, Linux or macOS system",
                        suggestion="Use a modeled Windows, Linux or macOS host.",
                    )
                )
            if file_set.preset.casefold() not in known_presets:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.preset",
                        message=f"Unknown storage preset {file_set.preset!r}",
                        suggestion=(
                            "Use one exact built-in or selected-pack storage preset: "
                            + ", ".join(repr(value) for value in known_presets.values())
                            + "."
                        ),
                    )
                )
        for index, server in enumerate(self.scenario.environment.storage.servers):
            system = systems_by_name.get(server.system.casefold())
            if system is None:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.storage.servers.{index}.system",
                        message=f"Unknown storage server system {server.system!r}",
                        suggestion="Reference an environment system running Windows or Linux.",
                    )
                )
                continue
            platform = _get_os_category(system.os)
            if platform not in {"windows", "linux"}:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.storage.servers.{index}.system",
                        message=(
                            f"Storage server {server.system!r} is not a recognized Windows or "
                            "Linux system"
                        ),
                        suggestion="Use a recognized Windows or Linux OS description.",
                    )
                )
                continue
            if platform == "linux" and server.presets and "dc_policy" in server.presets:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.storage.servers.{index}.presets",
                        message="Linux storage servers cannot use the dc_policy preset",
                        suggestion="Use a Samba data-share preset such as collaboration or homes.",
                    )
                )
            for share_index, share in enumerate(server.shares):
                if share.backing_file_set is None:
                    continue
                share_path = (
                    f"environment.storage.servers.{index}.shares.{share_index}.backing_file_set"
                )
                backing = known_file_sets.get(share.backing_file_set.casefold())
                if backing is None:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=share_path,
                            message=f"Unknown backing file set {share.backing_file_set!r}",
                            suggestion=(
                                "Use one exact environment.storage.file_sets ID: "
                                + ", ".join(repr(item.id) for item in storage.file_sets)
                                + "."
                            ),
                        )
                    )
                elif backing.system.casefold() != server.system.casefold():
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=share_path,
                            message="A share and its backing file set must use the same system",
                            suggestion=(
                                f"Use a file set rooted on {server.system!r}, or move the share to "
                                f"{backing.system!r}."
                            ),
                        )
                    )
            for volume_index, volume in enumerate(server.volumes or []):
                volume_path = f"environment.storage.servers.{index}.volumes.{volume_index}"
                path_matches = (
                    bool(re.match(r"^[a-zA-Z]:\\", volume.mount))
                    if platform == "windows"
                    else volume.mount.startswith("/")
                )
                if not path_matches:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"{volume_path}.mount",
                            message=(
                                f"Storage volume mount {volume.mount!r} does not match the "
                                f"{platform} server platform"
                            ),
                            suggestion=(
                                "Use an absolute drive path such as D:\\ for Windows."
                                if platform == "windows"
                                else "Use an absolute POSIX path such as /srv/samba/data for Linux."
                            ),
                        )
                    )
                valid_filesystems = {"ntfs", "refs"} if platform == "windows" else {"ext4", "xfs"}
                if volume.filesystem not in valid_filesystems:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"{volume_path}.filesystem",
                            message=(
                                f"Filesystem {volume.filesystem!r} is not valid for a "
                                f"{platform} storage server"
                            ),
                            suggestion=(
                                "Use ntfs or refs for Windows."
                                if platform == "windows"
                                else "Use ext4 or xfs for Linux."
                            ),
                        )
                    )
        try:
            world = StorageWorldModel.compile(self.scenario)
        except (KeyError, TypeError, ValueError) as exc:
            suggestion = "Correct the referenced volumes, generated-share overrides, or IDs."
            if "explicit storage shares collide with generated preset IDs" in str(exc):
                suggestion = (
                    "Replace each colliding explicit share with a share_overrides entry using "
                    "the exact compiled <system>.<share-id> reference named in the error."
                )
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="environment.storage",
                    message=f"Storage topology cannot be compiled: {exc}",
                    suggestion=suggestion,
                )
            )
            return

        known_principals = {
            *(username.casefold() for username in self.usernames),
            *(group.casefold() for group in self.group_names),
            *(account.casefold() for account in self.service_accounts),
            *(account.casefold() for account in BUILTIN_ACCOUNTS),
            "authenticated users",
            "domain users",
            "domain admins",
            "backup operators",
        }
        directory_smb_principals = {
            *(username.casefold() for username in self.usernames),
            *(account.casefold() for account in self.service_accounts),
        }
        known_smb_principals = {
            *directory_smb_principals,
            *(account.casefold() for account in BUILTIN_ACCOUNTS),
        }
        windows_smb_principals = {
            *directory_smb_principals,
            *(account.casefold() for account in WINDOWS_BUILTIN_ACCOUNTS),
        }
        for server_index, server in enumerate(self.scenario.environment.storage.servers):
            for share_index, share in enumerate(server.shares):
                if share.access is None:
                    continue
                for field_name in ("read", "modify", "admin", "deny"):
                    for principal in getattr(share.access, field_name):
                        if principal.casefold() not in known_principals:
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=(
                                        f"environment.storage.servers.{server_index}.shares."
                                        f"{share_index}.access.{field_name}"
                                    ),
                                    message=f"Unknown storage access principal {principal!r}",
                                    suggestion="Reference a scenario user/group or a documented built-in group.",
                                )
                            )
        for index, mapping in enumerate(self.scenario.environment.storage.mappings):
            if mapping.share.casefold() not in world.shares_by_ref:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.storage.mappings.{index}.share",
                        message=f"Unknown storage share {mapping.share!r}",
                        suggestion="Use a compiled <system>.<share-id> reference.",
                    )
                )
            self._validate_storage_audience(index, mapping)
            if (
                mapping.principal is not None
                and mapping.principal.casefold() not in known_smb_principals
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.storage.mappings.{index}.principal",
                        message=f"Unknown storage mapping principal {mapping.principal!r}",
                        suggestion="Reference a scenario user, service account, or built-in account.",
                    )
                )
            compiled_share = world.shares_by_ref.get(mapping.share.casefold())
            compiled_volume = (
                world.volumes_by_ref.get(
                    f"{compiled_share.system}.{compiled_share.volume}".casefold()
                )
                if compiled_share is not None
                else None
            )
            if (
                mapping.principal is not None
                and compiled_volume is not None
                and compiled_volume.platform == "linux"
                and mapping.principal.casefold() not in directory_smb_principals
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.storage.mappings.{index}.principal",
                        message=(
                            f"Samba mapping principal {mapping.principal!r} is not a declared "
                            "directory user or service account"
                        ),
                        suggestion=(
                            "Use a declared directory identity; Samba guest and local built-in "
                            "accounts are outside the supported domain-member model."
                        ),
                    )
                )
            if (
                mapping.principal is not None
                and compiled_volume is not None
                and compiled_volume.platform == "windows"
                and mapping.principal.casefold() in known_smb_principals
                and mapping.principal.casefold() not in windows_smb_principals
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.storage.mappings.{index}.principal",
                        message=(
                            f"Windows SMB mapping principal {mapping.principal!r} is not a "
                            "declared directory identity or Windows built-in account"
                        ),
                        suggestion=(
                            "Declare the credential as a scenario user or service account, or use "
                            "a Windows built-in identity such as SYSTEM."
                        ),
                    )
                )
            audience_systems = [
                systems_by_name[name.casefold()]
                for name in mapping.audience.systems
                if name.casefold() in systems_by_name
            ]
            if not mapping.audience.systems:
                audience_systems = list(systems_by_name.values())
            platforms = {_get_os_category(system.os) for system in audience_systems}
            if mapping.drive is not None and "windows" not in platforms:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.storage.mappings.{index}.drive",
                        message="Storage mapping drive has no applicable Windows client",
                        suggestion="Target a Windows system or use a POSIX mount for Linux clients.",
                    )
                )
            if mapping.mount is not None and not platforms.intersection({"linux", "macos"}):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.storage.mappings.{index}.mount",
                        message="Storage mapping mount has no applicable Linux/macOS client",
                        suggestion="Target a POSIX client or use a drive for Windows clients.",
                    )
                )

        for section_name, events in (
            ("storyline", self.scenario.storyline or []),
            ("red_herrings", self.scenario.red_herrings or []),
        ):
            for event_index, event in enumerate(events):
                for spec_index, spec in enumerate(event.events):
                    if spec.type != "smb_activity":
                        continue
                    path = f"{section_name}.{event_index}.events.{spec_index}"
                    named_locations = [
                        (location_name, location)
                        for location_name, location in (
                            ("target", spec.target),
                            ("source", spec.source),
                            ("destination", spec.destination),
                        )
                        if isinstance(location, SmbShareLocation)
                    ]
                    locations = [location for _location_name, location in named_locations]
                    client_locations = [
                        location
                        for location in (spec.source, spec.destination)
                        if isinstance(location, SmbClientLocation)
                    ]
                    for location_name, location in named_locations:
                        self._validate_smb_location(
                            world,
                            spec,
                            location,
                            f"{path}.{location_name}",
                        )
                    for location in client_locations:
                        if location.file_set is None:
                            continue
                        file_set = world.file_sets_by_id.get(location.file_set.casefold())
                        if file_set is None:
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.source.file_set",
                                    message=f"Unknown storage file set {location.file_set!r}",
                                    suggestion=(
                                        "Use one exact environment.storage.file_sets ID: "
                                        + ", ".join(
                                            repr(item.id)
                                            for item in self.scenario.environment.storage.file_sets
                                        )
                                        + "."
                                    ),
                                )
                            )
                            continue
                        if file_set.system.casefold() != event.system.casefold():
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.source.file_set",
                                    message=(
                                        f"Storage file set {file_set.id!r} belongs to "
                                        f"{file_set.system!r}, not SMB client {event.system!r}"
                                    ),
                                    suggestion="Use a file set owned by the initiating event system.",
                                )
                            )
                            continue
                        matches = world.select_file_set(
                            file_set.id,
                            file_ref=location.file_ref,
                            selector=location.selector,
                        )
                        if not matches:
                            field = "file_ref" if location.file_ref is not None else "selector"
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.source.{field}",
                                    message=f"SMB client file set {file_set.id!r} selected no files",
                                    suggestion="Use an existing seed ref or a selector matching its preset.",
                                )
                            )
                        if spec.batch is not None and spec.batch.all and len(matches) > 64:
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.batch.all",
                                    message="SMB batch selection exceeds the 64-operation limit",
                                    suggestion="Use batch.count with a value from 1 through 64.",
                                )
                            )
                    if (
                        spec.smb_principal is not None
                        and spec.smb_principal.casefold() not in known_smb_principals
                    ):
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=f"{path}.smb_principal",
                                message=f"Unknown SMB principal {spec.smb_principal!r}",
                                suggestion=(
                                    "Reference a scenario user, service account, or built-in account."
                                ),
                            )
                        )
                    client_system = (
                        systems_by_name.get(event.system.casefold())
                        if spec.client is None
                        else None
                    )
                    client_platform = (
                        _get_os_category(client_system.os)
                        if client_system is not None
                        else "external"
                    )
                    if spec.client is None:
                        if spec.path_style == "mapped" and client_platform != "windows":
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.path_style",
                                    message="Mapped SMB presentation is only valid on Windows clients",
                                    suggestion="Use path_style: mounted or unc for a Linux client.",
                                )
                            )
                        if spec.path_style == "mounted" and client_platform not in {
                            "linux",
                            "macos",
                        }:
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.path_style",
                                    message="Mounted SMB presentation requires a Linux/macOS client",
                                    suggestion="Use path_style: mapped or unc for a Windows client.",
                                )
                            )
                        if spec.client_access == "windows_native" and client_platform != "windows":
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.client_access",
                                    message="windows_native SMB access requires a Windows client",
                                    suggestion="Use cifs_mount, smbclient, or auto for a Linux client.",
                                )
                            )
                        if client_platform == "macos" and (
                            spec.client_access != "auto"
                            or spec.path_style not in {"auto", "mounted"}
                        ):
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.client_access",
                                    message="macOS SMB clients require automatic mounted access",
                                    suggestion="Use client_access: auto with path_style: auto/mounted and a mount mapping.",
                                )
                            )
                        if (
                            spec.client_access in {"cifs_mount", "smbclient"}
                            and client_platform != "linux"
                        ):
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.client_access",
                                    message=(
                                        f"{spec.client_access} SMB access requires a Linux client"
                                    ),
                                    suggestion="Use windows_native or auto for a Windows client.",
                                )
                            )
                        if spec.client_access == "smbclient" and spec.path_style == "mounted":
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.path_style",
                                    message=(
                                        "smbclient access cannot use a mounted SMB presentation"
                                    ),
                                    suggestion=(
                                        "Use path_style: unc/auto for smbclient, or use "
                                        "client_access: cifs_mount for a mounted path."
                                    ),
                                )
                            )
                        if spec.client_access == "cifs_mount" and spec.path_style not in {
                            "auto",
                            "mounted",
                        }:
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.path_style",
                                    message=(
                                        "cifs_mount access requires an automatic or mounted SMB "
                                        "presentation"
                                    ),
                                    suggestion=(
                                        "Use path_style: mounted/auto, or use client_access: "
                                        "smbclient for a network share presentation."
                                    ),
                                )
                            )
                        for location in client_locations:
                            local_path = location.path or location.directory
                            if local_path is None:
                                continue
                            location_is_posix = local_path.startswith("/")
                            field_name = (
                                "destination.directory"
                                if location.directory is not None
                                else "source.path"
                            )
                            if client_platform == "windows" and location_is_posix:
                                self.issues.append(
                                    ValidationIssue(
                                        severity="error",
                                        field_path=f"{path}.{field_name}",
                                        message=(
                                            f"Client path {local_path!r} is not a Windows path"
                                        ),
                                        suggestion="Use an absolute Windows drive path.",
                                    )
                                )
                            if client_platform in {"linux", "macos"} and not location_is_posix:
                                self.issues.append(
                                    ValidationIssue(
                                        severity="error",
                                        field_path=f"{path}.{field_name}",
                                        message=f"Client path {local_path!r} is not a POSIX path",
                                        suggestion="Use an absolute POSIX path.",
                                    )
                                )

                    self._validate_smb_mapping_and_access(
                        world=world,
                        spec=spec,
                        locations=locations,
                        actor=event.actor,
                        system=event.system,
                        path=path,
                        windows_smb_principals=windows_smb_principals,
                        directory_smb_principals=directory_smb_principals,
                    )
                    if spec.client is not None:
                        share_servers = {
                            world.share(location.share).system.casefold()
                            for location in locations
                            if location.share.casefold() in world.shares_by_ref
                        }
                        if event.system.casefold() not in share_servers:
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.client",
                                    message=(
                                        "External SMB mode requires the parent storyline system "
                                        "to be one of the referenced share servers"
                                    ),
                                    suggestion="Set the storyline system to the target file server.",
                                )
                            )

    def _validate_storage_audience(self, index: int, mapping: object) -> None:
        audience = mapping.audience
        for field_name, values, known in (
            ("users", audience.users, self.usernames),
            ("groups", audience.groups, self.group_names),
            ("systems", audience.systems, self.hostnames),
        ):
            unknown = sorted(set(values) - set(known))
            if unknown:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.storage.mappings.{index}.audience.{field_name}",
                        message=f"Unknown storage mapping {field_name}: {', '.join(unknown)}",
                        suggestion=f"Reference defined scenario {field_name}.",
                    )
                )

    def _storage_mapping_applies(self, mapping: object, *, actor: str, system: str) -> bool:
        user_match = not mapping.users or actor.casefold() in {
            user.casefold() for user in mapping.users
        }
        system_match = not mapping.systems or system.casefold() in {
            hostname.casefold() for hostname in mapping.systems
        }
        return user_match and system_match

    def _applicable_smb_mappings(
        self,
        world: object,
        *,
        share_ref: str,
        actor: str,
        system: str,
    ) -> list[object]:
        """Return runtime-ordered mappings for one SMB share leg."""

        return sorted(
            (
                mapping
                for mapping in world.mappings
                if mapping.share.casefold() == share_ref.casefold()
                and self._storage_mapping_applies(mapping, actor=actor, system=system)
            ),
            key=lambda mapping: mapping.id.casefold(),
        )

    @staticmethod
    def _select_smb_leg_mapping(
        spec: object,
        *,
        share_ref: str,
        authored_mapping: object | None,
        applicable: list[object],
    ) -> object | None:
        """Mirror the runtime's deterministic mapping choice for one share leg."""

        if (
            authored_mapping is not None
            and authored_mapping.share.casefold() == share_ref.casefold()
        ):
            return authored_mapping
        if spec.path_style in {"mapped", "mounted"}:
            return applicable[0] if len(applicable) == 1 else None
        if spec.path_style == "auto":
            persistent = [mapping for mapping in applicable if mapping.lifecycle == "persistent"]
            if persistent:
                return persistent[0]
            if len(applicable) == 1:
                return applicable[0]
        return None

    @staticmethod
    def _smb_leg_access_operations(
        spec: object,
        location: object,
    ) -> tuple[str, ...]:
        """Return the runtime child operations that must be authorized for one leg."""

        if spec.operation == "copy":
            return ("read",) if location is spec.source else ("update",)
        if spec.operation != "move":
            return (spec.operation,)

        source_is_share = getattr(spec.source, "type", None) == "share"
        destination_is_share = getattr(spec.destination, "type", None) == "share"
        if source_is_share and destination_is_share:
            same_share = spec.source.share.casefold() == spec.destination.share.casefold()
            if same_share:
                return ("move",)
            return ("read", "delete") if location is spec.source else ("update",)
        if source_is_share and location is spec.source:
            return ("read", "delete")
        return ("update",)

    def _validate_smb_mapping_and_access(
        self,
        *,
        world: object,
        spec: object,
        locations: list[object],
        actor: str,
        system: str,
        path: str,
        windows_smb_principals: set[str],
        directory_smb_principals: set[str],
    ) -> None:
        """Validate per-share mapping, credential, identity, and ACL feasibility."""

        macos_client = spec.client is None and any(
            host.hostname.casefold() == system.casefold() and _get_os_category(host.os) == "macos"
            for host in self.scenario.environment.systems
        )
        authored_mapping = None
        if spec.mapping is not None:
            mapping = world.mappings_by_id.get(spec.mapping.casefold())
            if mapping is None:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.mapping",
                        message=f"Unknown storage mapping {spec.mapping!r}",
                        suggestion="Use a mapping ID from environment.storage.mappings.",
                    )
                )
            elif all(
                location.share.casefold() != mapping.share.casefold() for location in locations
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.mapping",
                        message=(
                            f"Mapping {spec.mapping!r} does not target any share used "
                            "by this SMB activity"
                        ),
                        suggestion="Remove the mapping or select its mapped share.",
                    )
                )
            elif not self._storage_mapping_applies(mapping, actor=actor, system=system):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.mapping",
                        message=(
                            f"Storage mapping {mapping.id!r} does not apply to "
                            f"{actor!r} on {system!r}"
                        ),
                        suggestion="Expand its audience or use UNC presentation.",
                    )
                )
                authored_mapping = mapping
            else:
                authored_mapping = mapping

        share_locations: dict[str, list[object]] = {}
        for location in locations:
            share_locations.setdefault(location.share.casefold(), []).append(location)

        access_results: list[tuple[object, str, str, bool]] = []
        for share_key, leg_locations in share_locations.items():
            share = world.shares_by_ref.get(share_key)
            if share is None:
                continue
            applicable = self._applicable_smb_mappings(
                world,
                share_ref=share.ref,
                actor=actor,
                system=system,
            )
            selected_mapping = self._select_smb_leg_mapping(
                spec,
                share_ref=share.ref,
                authored_mapping=authored_mapping,
                applicable=applicable,
            )

            selection_error = False
            if spec.path_style in {"mapped", "mounted"} and selected_mapping is None:
                presentation = spec.path_style.capitalize()
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.path_style",
                        message=(
                            f"{presentation} SMB presentation for {share.ref} must resolve "
                            f"exactly one active mapping; found {len(applicable)}"
                        ),
                        suggestion="Set mapping explicitly or use path_style: unc/auto.",
                    )
                )
                selection_error = True

            if (spec.client_access == "cifs_mount" or macos_client) and (
                selected_mapping is None or selected_mapping.mount is None
            ):
                mounted = [mapping for mapping in applicable if mapping.mount is not None]
                if not selection_error:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"{path}.client_access",
                            message=(
                                f"{'macOS mounted' if macos_client else 'cifs_mount'} SMB access "
                                "must resolve exactly one active "
                                f"{'macOS' if macos_client else 'Linux'} mount mapping "
                                f"for {share.ref}; found {len(mounted)}"
                            ),
                            suggestion="Set mapping to one mapping with mount, or use smbclient.",
                        )
                    )

            if (
                selected_mapping is not None
                and spec.path_style == "mapped"
                and selected_mapping.drive is None
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.mapping",
                        message=f"Storage mapping {selected_mapping.id!r} has no Windows drive",
                        suggestion="Configure drive or target a Windows audience for allocation.",
                    )
                )
            if (
                selected_mapping is not None
                and (spec.path_style == "mounted" or spec.client_access == "cifs_mount")
                and selected_mapping.mount is None
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.mapping",
                        message=f"Storage mapping {selected_mapping.id!r} has no POSIX mount",
                        suggestion="Configure mount or target a Linux/macOS audience for allocation.",
                    )
                )

            fixed_principal = (
                selected_mapping.principal
                if selected_mapping is not None
                and selected_mapping.credential_mode == "fixed"
                and selected_mapping.principal is not None
                else None
            )
            if (
                fixed_principal is not None
                and spec.smb_principal is not None
                and spec.smb_principal.casefold() != fixed_principal.casefold()
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.smb_principal",
                        message=(
                            f"SMB principal {spec.smb_principal!r} conflicts with fixed "
                            f"mapping {selected_mapping.id!r} principal {fixed_principal!r} "
                            f"for {share.ref}"
                        ),
                        suggestion="Use the mapping principal or change the mapping to per_user.",
                    )
                )
            access_actor = fixed_principal or spec.smb_principal or actor

            volume = world.volumes_by_ref.get(f"{share.system}.{share.volume}".casefold())
            platform = volume.platform if volume is not None else "windows"
            platform_principals = (
                directory_smb_principals if platform == "linux" else windows_smb_principals
            )
            if access_actor.casefold() not in platform_principals:
                principal_field = "mapping" if fixed_principal is not None else "smb_principal"
                principal_message = (
                    f"Samba principal {access_actor!r} for {share.ref} is not a declared "
                    "directory user or service account"
                    if platform == "linux"
                    else (
                        f"Windows SMB principal {access_actor!r} for {share.ref} is not a "
                        "supported declared identity"
                    )
                )
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.{principal_field}",
                        message=principal_message,
                        suggestion=(
                            "Use a declared directory identity; guest and standalone/local "
                            "Samba accounts are outside V1."
                            if platform == "linux"
                            else "Use a declared user/service account or Windows built-in account."
                        ),
                    )
                )

            required_operations = dict.fromkeys(
                operation
                for location in leg_locations
                for operation in self._smb_leg_access_operations(spec, location)
            )
            for required_operation in required_operations:
                allowed = self._storage_actor_has_access(
                    share,
                    actor=access_actor,
                    operation=required_operation,
                )
                access_results.append((share, access_actor, required_operation, allowed))

        denied = [result for result in access_results if not result[3]]
        if spec.outcome == "success" and denied:
            denied_refs = ", ".join(
                f"{share.ref} ({operation} as {principal!r})"
                for share, principal, operation, _allowed in denied
            )
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path=f"{path}.outcome",
                    message=f"SMB success is impossible because access is denied on {denied_refs}",
                    suggestion="Change access, credential mapping, share, or asserted outcome.",
                )
            )
        if spec.outcome == "access_denied" and access_results and not denied:
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path=f"{path}.outcome",
                    message="SMB access_denied is not credible because every required leg is allowed",
                    suggestion="Choose an inaccessible target or use outcome: auto.",
                )
            )

    def _storage_actor_has_access(
        self,
        share: object,
        *,
        actor: str,
        operation: str,
    ) -> bool:
        actor_folded = actor.casefold()
        groups = {
            group.name.casefold()
            for group in self.scenario.environment.groups or []
            if actor in group.members
        }
        principals = {actor_folded, *groups, "authenticated users", "domain users"}
        deny = {principal.casefold() for principal in share.access.deny}
        if principals & deny:
            return False
        allowed = share.access.read if operation in {"browse", "read"} else share.access.modify
        return bool(principals & {principal.casefold() for principal in allowed})

    def _validate_smb_location(
        self, world: object, spec: object, location: object, path: str
    ) -> None:
        share = world.shares_by_ref.get(location.share.casefold())
        if share is None:
            alias_matches = sorted(
                candidate.ref
                for candidate in world.shares
                if location.share.casefold()
                in {
                    candidate.name.casefold(),
                    candidate.ref.rsplit(".", 1)[-1].casefold(),
                }
            )
            if len(alias_matches) == 1:
                suggestion = (
                    f"Use the exact compiled share reference {alias_matches[0]!r}; bare share "
                    "IDs and display names are not valid."
                )
            elif alias_matches:
                suggestion = (
                    "Use one exact compiled <system>.<share-id> reference: "
                    + ", ".join(repr(candidate) for candidate in alias_matches)
                    + "."
                )
            else:
                suggestion = "Use an exact compiled <system>.<share-id> reference."
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path=f"{path}.share",
                    message=f"Unknown SMB share {location.share!r}",
                    suggestion=suggestion,
                )
            )
            return
        matches = world.select(
            share.ref,
            file_ref=location.file_ref,
            path=location.path,
            selector=location.selector,
        )
        is_create_destination = spec.operation == "create" or (
            spec.operation in {"copy", "move"} and location is spec.destination
        )
        if is_create_destination:
            if location.path is not None and matches:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.path",
                        message=f"SMB destination path {location.path!r} already exists",
                        suggestion="Choose a missing path or omit it for automatic naming.",
                    )
                )
            return
        if spec.outcome == "not_found":
            if matches:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.path",
                        message="SMB not_found assertion resolves to an existing file",
                        suggestion="Use a missing explicit share-relative path.",
                    )
                )
            return
        if location.file_ref is not None and not matches:
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path=f"{path}.file_ref",
                    message=f"Unknown seed file ref {location.file_ref!r} in {share.ref}",
                    suggestion="Use a seed ref declared by this share.",
                )
            )
            return
        if location.path is not None and not matches:
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path=f"{path}.path",
                    message=f"SMB path {location.path!r} does not exist in {share.ref}",
                    suggestion="Use an existing path, create it first, or assert not_found.",
                )
            )
            return
        if location.selector is not None:
            if spec.batch is None and len(matches) != 1:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{path}.selector",
                        message=f"Singular SMB selector resolved to {len(matches)} files",
                        suggestion="Refine it to one match or add bounded batch controls.",
                    )
                )
            elif spec.batch is not None and spec.batch.count is not None:
                if spec.batch.count > len(matches):
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"{path.rsplit('.', 1)[0]}.batch.count",
                            message=(
                                f"SMB batch requests {spec.batch.count} files but selector "
                                f"matches {len(matches)}"
                            ),
                            suggestion="Reduce count or broaden the selector.",
                        )
                    )

    def _validate_legacy_smb_connections(self) -> None:
        """Emit one migration warning per section for likely inferred-file authoring."""

        file_server_ips = {
            system.ip
            for system in self.scenario.environment.systems
            if "file_server" in {role.casefold().replace("-", "_") for role in system.roles}
        }
        for section_name, events in (
            ("storyline", self.scenario.storyline or []),
            ("red_herrings", self.scenario.red_herrings or []),
        ):
            candidates: list[str] = []
            for event_index, event in enumerate(events):
                for spec_index, spec in enumerate(event.events):
                    if spec.type != "connection":
                        continue
                    is_smb = spec.dst_port == 445 or (spec.service or "").casefold() == "smb"
                    successful = spec.conn_state in {None, "SF"}
                    likely_semantic = (
                        spec.orig_bytes is not None
                        or spec.resp_bytes is not None
                        or spec.dst_ip in file_server_ips
                    )
                    if is_smb and successful and likely_semantic:
                        candidates.append(f"{section_name}.{event_index}.events.{spec_index}")
            if candidates:
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=section_name,
                        message=(
                            f"{len(candidates)} successful SMB connection event(s) appear to "
                            "rely on legacy inferred SMB behavior. In EvidenceForge 2.0, TCP/445 "
                            "connection events produce transport evidence only; payload size and "
                            "file-server role no longer create files, authenticated share "
                            "sessions, or file operations."
                        ),
                        suggestion=(
                            "Use type: smb_activity for share, path, or file behavior. Keep "
                            "type: connection for transport, probing, IPC/RPC, or intentionally "
                            f"opaque SMB. First legacy-looking event: {candidates[0]}."
                        ),
                    )
                )

    def _validate_ids_alert_attachments(self) -> None:
        """Resolve attached signatures and reject scenario-wide policy ambiguity."""
        from evidenceforge.generation.activity.ids_signatures import (
            effective_alert_policy,
            signature_by_sid,
        )

        effective_by_sid: dict[tuple[int, int], tuple[object, ...]] = {}
        for section_name, events in (
            ("storyline", self.scenario.storyline or []),
            ("red_herrings", self.scenario.red_herrings or []),
        ):
            for event_idx, event in enumerate(events):
                source_system = next(
                    (
                        system
                        for system in self.scenario.environment.systems
                        if system.hostname == event.system
                    ),
                    None,
                )
                source_ip = source_system.ip if source_system is not None else None
                for spec_idx, spec in enumerate(event.events):
                    attachments = getattr(spec, "ids_alerts", ())
                    for attachment_idx, attachment in enumerate(attachments):
                        path = (
                            f"{section_name}.{event_idx}.events.{spec_idx}."
                            f"ids_alerts.{attachment_idx}"
                        )
                        signature = signature_by_sid(attachment.sid)
                        if signature is None:
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.sid",
                                    message=f"Unknown IDS signature SID {attachment.sid}",
                                    suggestion=(
                                        "Add the SID to activity/ids_signatures.yaml or choose "
                                        "an existing configured signature."
                                    ),
                                )
                            )
                            continue
                        policy = effective_alert_policy(signature, attachment.policy)
                        identity = (int(signature.get("gid", 1)), attachment.sid)
                        fingerprint = policy_fingerprint(policy)
                        prior = effective_by_sid.setdefault(identity, fingerprint)
                        if prior != fingerprint:
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"{path}.policy",
                                    message=(
                                        f"SID {attachment.sid} has conflicting effective IDS "
                                        "alert policies in this scenario"
                                    ),
                                    suggestion=(
                                        "Use the same effective policy for every attachment of "
                                        "a SID, or use different SIDs."
                                    ),
                                )
                            )
                        protocol, dst_ports, observed_direction = self._ids_transport_shape(
                            spec,
                            event.system,
                            source_ip,
                        )
                        if protocol != str(signature.get("proto", "tcp")).lower():
                            self._warn_ids_mismatch(path, attachment.sid, "protocol", protocol)
                        predicate = signature.get("predicate")
                        predicate_port = (
                            predicate.get("destination_port")
                            if isinstance(predicate, dict)
                            else None
                        )
                        signature_port = int(
                            predicate_port
                            if predicate_port is not None
                            else signature.get("dst_port", 0)
                        )
                        if dst_ports and signature_port not in {0, *dst_ports}:
                            observed_ports: object = (
                                next(iter(dst_ports)) if len(dst_ports) == 1 else sorted(dst_ports)
                            )
                            self._warn_ids_mismatch(
                                path,
                                attachment.sid,
                                "destination port",
                                observed_ports,
                            )
                        if observed_direction and signature.get("direction") != observed_direction:
                            self._warn_ids_mismatch(
                                path,
                                attachment.sid,
                                "direction",
                                observed_direction,
                            )

    def _ids_transport_shape(
        self,
        spec: Any,
        event_system_name: str,
        default_source_ip: str | None,
    ) -> tuple[str, set[int], str | None]:
        """Return the protocol, destination ports, and derivable direction for an event."""

        event_type = str(getattr(spec, "type", ""))
        if event_type in {"ssh_session", "rdp_session"}:
            protocol = "tcp"
            dst_ports = {22 if event_type == "ssh_session" else 3389}
        elif event_type == "dhcp_lease":
            protocol = "udp"
            dst_ports = {67}
        elif event_type in {"dns_query", "dga_queries", "dns_tunnel"}:
            protocol = "udp"
            dst_ports = {53}
        elif event_type == "web_scan":
            protocol = "tcp"
            dst_ports = {int(spec.dst_port)}
        elif event_type == "port_scan":
            protocol = str(spec.protocol).lower()
            dst_ports = {int(port) for port in spec.ports}
        else:
            protocol = str(getattr(spec, "protocol", "tcp")).lower()
            dst_port = getattr(spec, "dst_port", None)
            dst_ports = {int(dst_port)} if dst_port is not None else set()

        source_ip = getattr(spec, "source_ip", None) or default_source_ip
        destination_ips: list[str] = []
        if event_type in {"ssh_session", "rdp_session"}:
            target_system = next(
                (
                    system
                    for system in self.scenario.environment.systems
                    if system.hostname == event_system_name
                ),
                None,
            )
            if target_system is not None and getattr(spec, "source_ip", None):
                destination_ips = [target_system.ip]
        elif event_type == "port_scan":
            destination_ips = list(spec.target_ips)
        else:
            dst_ip = getattr(spec, "dst_ip", None)
            if dst_ip:
                destination_ips = [dst_ip]

        directions = set()
        if source_ip:
            for dst_ip in destination_ips:
                src_internal = source_ip in self.ips
                dst_internal = dst_ip in self.ips
                if src_internal and not dst_internal:
                    directions.add("out")
                elif not src_internal and dst_internal:
                    directions.add("in")
        observed_direction = next(iter(directions)) if len(directions) == 1 else None
        return protocol, dst_ports, observed_direction

    def _warn_ids_mismatch(self, path: str, sid: int, field: str, value: object) -> None:
        """Record a non-blocking signature/event plausibility mismatch."""
        self.issues.append(
            ValidationIssue(
                severity="warning",
                field_path=path,
                message=f"IDS SID {sid} does not normally match event {field} {value!r}",
                suggestion=(
                    "Keep the attachment for an intentional nonstandard deployment, or choose "
                    "a signature whose configured protocol, port, and direction match."
                ),
            )
        )

    def has_errors(self) -> bool:
        """Check if any error-level issues were found.

        Returns:
            True if any errors found, False otherwise
        """
        return any(issue.severity == "error" for issue in self.issues)

    def _validate_observation_profile(self) -> None:
        """Validate that the scenario references a configured observation profile."""
        from evidenceforge.config.observation_profiles import observation_profile_names

        available = observation_profile_names()
        profile = self.scenario.observation_profile
        if profile not in available:
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="observation_profile",
                    message=f"Unknown observation_profile: {profile}",
                    suggestion=(
                        "Use one of the configured observation profiles: "
                        f"{', '.join(sorted(available))}"
                    ),
                )
            )

    def _validate_macos_process_coverage(self) -> None:
        """Use the engine's same lossless native-collection preflight."""
        if not any(
            _get_os_category(system.os) == "macos" for system in self.scenario.environment.systems
        ):
            return
        from evidenceforge.generation.macos_process_coverage import (
            requires_complete_macos_processes,
            validate_complete_collection,
        )
        from evidenceforge.generation.source_deployment_compiler import (
            SourceDeploymentCompilationError,
            compile_scenario_source_deployment,
        )
        from evidenceforge.models.exceptions import StateError
        from evidenceforge.utils.time import resolve_time_window

        formats = frozenset(str(entry.get("format", "")) for entry in self.scenario.output.logs)
        if not requires_complete_macos_processes(self.scenario, formats):
            return
        try:
            compilation = compile_scenario_source_deployment(self.scenario)
            start, end = resolve_time_window(self.scenario.time_window)
            validate_complete_collection(self.scenario, compilation.deployment, formats, start, end)
            from evidenceforge.generation.activity.macos_execution_metadata import (
                load_macos_execution_metadata_profile,
            )
            from evidenceforge.generation.deployment_compiler import (
                compile_native_deployment_registry,
            )
            from evidenceforge.generation.macos_launch_support import macos_launch_issues
            from evidenceforge.generation.world_model import WorldModel

            profile = load_macos_execution_metadata_profile()
            if profile is not None:
                registry = compile_native_deployment_registry(
                    self.scenario, WorldModel(self.scenario, "validation.invalid")
                )
                for issue in macos_launch_issues(self.scenario, registry, profile):
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path="macos_process_coverage",
                            message=(
                                f"Unsupported native Mac launch on {issue.hostname} for "
                                f"{issue.username}: {issue.image}: {', '.join(issue.issues)}"
                            ),
                            suggestion="Repair the installed executable metadata and canonical launch policy.",
                        )
                    )
        except (StateError, SourceDeploymentCompilationError, ValueError) as error:
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="macos_process_coverage",
                    message=str(error),
                    suggestion="Use full lossless ES process collection, or declare partial coverage explicitly.",
                )
            )

    def _validate_workflows(self) -> None:
        from evidenceforge.config.provider import current_effective_config

        config = current_effective_config()
        plan = getattr(config, "workflow_plan", None)
        if plan is None or not plan.assignments:
            for index, entry in enumerate(self.scenario.workflow_follow_ons):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"workflow_follow_ons.{index}.after_workflow.assignment",
                        message=f"Undefined story workflow assignment {entry.after_workflow.assignment!r}.",
                    )
                )
            return
        if not self.scenario.workflow_follow_ons and all(
            assignment.automatic for assignment in plan.assignments.values()
        ):
            return
        from evidenceforge.generation.deployment_compiler import compile_deployment_registry
        from evidenceforge.generation.workflow_bindings import workflow_validation_findings
        from evidenceforge.generation.world_model import WorldModel
        from evidenceforge.utils.rng import generation_seed_scope

        with generation_seed_scope(self.scenario.generation_seed):
            registry = compile_deployment_registry(
                self.scenario, WorldModel(self.scenario, "validation.invalid")
            )
            findings = workflow_validation_findings(self.scenario, plan, registry)
        for severity, path, message in findings:
            self.issues.append(ValidationIssue(severity=severity, field_path=path, message=message))

    def _validate_network_identities(self) -> None:
        """Validate scenario-local network identity consistency and public host coverage."""

        ip_to_ids: dict[str, list[str]] = {}
        for identity in self.scenario.environment.network_identities:
            for ip in identity.ips:
                ip_to_ids.setdefault(ip, []).append(identity.id)
        for ip, ids in ip_to_ids.items():
            if len(ids) > 1:
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path="environment.network_identities",
                        message=(
                            f"Network identity IP {ip} is shared by multiple identities: "
                            f"{', '.join(ids)}"
                        ),
                        suggestion=(
                            "Keep shared IPs only when modeling CDN, virtual hosting, or NAT."
                        ),
                    )
                )

        for idx, system in enumerate(self.scenario.environment.systems):
            for host_idx, host in enumerate(system.public_hostnames):
                normalized = host.lower().rstrip(".")
                if normalized not in self.network_identity_hosts:
                    self._warn_if_unregistered_domain(
                        host,
                        f"environment.systems.{idx}.public_hostnames.{host_idx}",
                    )

    def _validate_traffic_affinities(self) -> None:
        """Validate traffic affinity references and domain registration hints."""

        for idx, affinity in enumerate(self.scenario.baseline_activity.traffic_affinities):
            base = f"baseline_activity.traffic_affinities.{idx}"
            self._validate_affinity_audience(affinity.audience, f"{base}.audience")
            endpoint = affinity.target if affinity.direction == "inbound" else affinity.destination
            if endpoint is not None:
                self._validate_traffic_endpoint(endpoint, f"{base}.endpoint")

        for idx, suppression in enumerate(self.scenario.baseline_activity.traffic_suppression):
            base = f"baseline_activity.traffic_suppression.{idx}"
            self._validate_affinity_audience(suppression.audience, f"{base}.audience")
            for identity in suppression.identities:
                if identity not in self.network_identity_ids:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"{base}.identities",
                            message=f"Traffic suppression references unknown identity '{identity}'",
                            suggestion=(
                                "Declare the identity under environment.network_identities "
                                "or remove the reference."
                            ),
                        )
                    )

        self._validate_storyline_network_identity_usage()

    def _validate_affinity_audience(self, audience, field_path: str) -> None:
        for username in audience.users:
            if username not in self.usernames:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{field_path}.users",
                        message=f"Audience references unknown user '{username}'",
                    )
                )
        for persona in audience.personas:
            if persona not in self.persona_names:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{field_path}.personas",
                        message=f"Audience references unknown persona '{persona}'",
                    )
                )
        for group in audience.groups:
            if group not in self.group_names:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{field_path}.groups",
                        message=f"Audience references unknown group '{group}'",
                    )
                )
        for system in audience.systems:
            if system not in self.hostnames:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"{field_path}.systems",
                        message=f"Audience references unknown system '{system}'",
                    )
                )

    def _validate_traffic_endpoint(self, endpoint, field_path: str) -> None:
        if endpoint.identity and endpoint.identity not in self.network_identity_ids:
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path=f"{field_path}.identity",
                    message=f"Endpoint references unknown identity '{endpoint.identity}'",
                    suggestion="Declare it under environment.network_identities.",
                )
            )
        if endpoint.system and endpoint.system not in self.hostnames:
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path=f"{field_path}.system",
                    message=f"Endpoint references unknown system '{endpoint.system}'",
                )
            )
        if endpoint.host:
            self._warn_if_unregistered_domain(endpoint.host, f"{field_path}.host")
            self._warn_on_declared_host_ip_mismatch(endpoint.host, endpoint.ip, field_path)

    def _validate_storyline_network_identity_usage(self) -> None:
        for section_name, events in (
            ("storyline", self.scenario.storyline or []),
            ("red_herrings", self.scenario.red_herrings or []),
        ):
            for event_idx, event in enumerate(events):
                for spec_idx, spec in enumerate(event.events):
                    field_base = f"{section_name}.{event_idx}.events.{spec_idx}"
                    hostname = getattr(spec, "hostname", None)
                    dst_ip = getattr(spec, "dst_ip", None)
                    if hostname:
                        if not dst_ip:
                            self._warn_if_unregistered_domain(hostname, f"{field_base}.hostname")
                        self._warn_on_declared_host_ip_mismatch(hostname, dst_ip, field_base)
                    if getattr(spec, "type", "") == "dns_query":
                        query = getattr(spec, "query", "")
                        answer = getattr(spec, "answer", None)
                        if query and not answer and not query.endswith(".arpa"):
                            self._warn_if_unregistered_domain(query, f"{field_base}.query")
                    if getattr(spec, "type", "") == "dns_tunnel":
                        base_domain = getattr(spec, "base_domain", "")
                        if base_domain:
                            self._warn_if_unregistered_domain(
                                base_domain,
                                f"{field_base}.base_domain",
                            )

    def _warn_if_unregistered_domain(self, host: str, field_path: str) -> None:
        """Warn when host is not scenario-declared and not in package DNS."""

        if not host or _is_ip_literal(host):
            return
        normalized = host.lower().rstrip(".")
        if normalized in self.network_identity_hosts:
            return
        from evidenceforge.generation.activity.dns_registry import get_domain_ips

        if get_domain_ips(host):
            return
        self.issues.append(
            ValidationIssue(
                severity="warning",
                field_path=field_path,
                message=(
                    f"Domain '{host}' is not declared in environment.network_identities "
                    "or package DNS; generation will use a deterministic synthetic IP."
                ),
                suggestion=(
                    "Declare scenario-specific domains under environment.network_identities "
                    "to pin host/IP ownership."
                ),
            )
        )

    def _warn_on_declared_host_ip_mismatch(
        self,
        host: str | None,
        ip: str | None,
        field_path: str,
    ) -> None:
        if not host or not ip:
            return
        declared_ips = self.network_identity_host_ips.get(host.lower().rstrip("."))
        if declared_ips and ip not in declared_ips:
            self.issues.append(
                ValidationIssue(
                    severity="warning",
                    field_path=field_path,
                    message=(
                        f"Host '{host}' is declared with IP(s) {sorted(declared_ips)}, "
                        f"but this event uses {ip}."
                    ),
                    suggestion=(
                        "Use the declared IP, update environment.network_identities, "
                        "or omit the hostname for raw IP-only activity."
                    ),
                )
            )

    def _validate_user_persona_references(self) -> None:
        """Check that user persona references exist in personas list."""
        for idx, user in enumerate(self.scenario.environment.users):
            if user.persona and user.persona not in self.persona_names:
                available = (
                    ", ".join(sorted(self.persona_names)) if self.persona_names else "none defined"
                )
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.users.{idx}.persona",
                        message=f"User '{user.username}' references undefined persona '{user.persona}'",
                        suggestion=f"Available personas: {available}",
                    )
                )

    def _validate_system_user_references(self) -> None:
        """Check that system assigned_user references exist in users list."""
        for idx, system in enumerate(self.scenario.environment.systems):
            if system.assigned_user and system.assigned_user not in self.usernames:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.systems.{idx}.assigned_user",
                        message=f"System '{system.hostname}' references undefined user '{system.assigned_user}'",
                        suggestion=f"Available users: {', '.join(sorted(self.usernames))}",
                    )
                )

    def _validate_user_primary_system_references(self) -> None:
        """Check that user primary_system references exist in systems list."""
        # Build set of users who have a system assigned to them
        assigned_users = {
            s.assigned_user for s in self.scenario.environment.systems if s.assigned_user
        }

        for idx, user in enumerate(self.scenario.environment.users):
            if user.primary_system and user.primary_system not in self.hostnames:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.users.{idx}.primary_system",
                        message=f"User '{user.username}' references undefined system '{user.primary_system}'",
                        suggestion=f"Available systems: {', '.join(sorted(self.hostnames))}",
                    )
                )
            elif (
                not user.primary_system
                and user.username not in assigned_users
                and user.enabled
                and user.persona
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"environment.users.{idx}.primary_system",
                        message=f"User '{user.username}' has no primary_system and no system is assigned to them",
                        suggestion="Assign a primary_system to ensure realistic logon/process ordering",
                    )
                )

    def _validate_group_member_references(self) -> None:
        """Check that group members exist in users list."""
        if not self.scenario.environment.groups:
            return

        for idx, group in enumerate(self.scenario.environment.groups):
            for member_idx, member in enumerate(group.members):
                if member not in self.usernames:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"environment.groups.{idx}.members.{member_idx}",
                            message=f"Group '{group.name}' references undefined member '{member}'",
                            suggestion=f"Available users: {', '.join(sorted(self.usernames))}",
                        )
                    )

    def _validate_storyline_references(self) -> None:
        """Check that storyline actor/system references are valid."""
        if not self.scenario.storyline:
            return

        valid_actors = self.usernames | BUILTIN_ACCOUNTS | self.service_accounts

        for idx, event in enumerate(self.scenario.storyline):
            # Validate actor (must be a defined user, built-in account, or service account)
            if event.actor not in valid_actors:
                parts = [f"Available users: {', '.join(sorted(self.usernames))}"]
                if self.service_accounts:
                    parts.append(f"Service accounts: {', '.join(sorted(self.service_accounts))}")
                parts.append(f"Built-in accounts: {', '.join(sorted(BUILTIN_ACCOUNTS))}")
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"storyline.{idx}.actor",
                        message=f"Storyline event references undefined actor '{event.actor}'",
                        suggestion=". ".join(parts),
                    )
                )

            # Validate system
            if event.system not in self.hostnames:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"storyline.{idx}.system",
                        message=f"Storyline event references undefined system '{event.system}'",
                        suggestion=f"Available systems: {', '.join(sorted(self.hostnames))}",
                    )
                )

            spacing = getattr(event, "event_spacing", None)
            if (
                spacing is not None
                and spacing.mode == "explicit_offsets"
                and len(spacing.offsets) != len(event.events)
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"storyline.{idx}.event_spacing.offsets",
                        message=(
                            f"Storyline event '{event.id}' explicit_offsets has "
                            f"{len(spacing.offsets)} offsets for {len(event.events)} child events"
                        ),
                        suggestion="Provide exactly one offset per child event",
                    )
                )

    def _validate_action_capabilities(self) -> None:
        """Reject authored actions whose target world lacks a required capability."""

        from evidenceforge.generation.world_model import HostCapability, WorldModel

        world = WorldModel(self.scenario, self.scenario.environment.domain or "corp.local")
        requirements = {
            "ssh_session": HostCapability.SSH_RECEIVER,
            "rdp_session": HostCapability.RDP_RECEIVER,
        }
        for section_name, events in (
            ("storyline", self.scenario.storyline or []),
            ("red_herrings", self.scenario.red_herrings or []),
        ):
            for event_idx, event in enumerate(events):
                target = world.systems_by_hostname.get(event.system)
                if target is None:
                    continue
                for spec_idx, spec in enumerate(event.events):
                    field_path = f"{section_name}.{event_idx}.events.{spec_idx}"
                    if spec.type == "dhcp_lease":
                        owners = world.systems_with_capability(
                            HostCapability.DHCP_SERVER,
                            distinct_from=target,
                        )
                        if owners:
                            continue
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=field_path,
                                message=(
                                    f"[{event.id}] DHCP lease for '{target.hostname}' has no "
                                    "distinct modeled DHCP server"
                                ),
                                suggestion=(
                                    "Add a different system with role 'dhcp_server' or a DHCP "
                                    "server service such as 'dhcpd'"
                                ),
                            )
                        )
                        continue

                    required = requirements.get(spec.type)
                    if required is None or world.hosts[target.hostname].supports(required):
                        continue
                    if required == HostCapability.RDP_RECEIVER:
                        suggestion = (
                            "Use a Windows server/domain_controller target, or add one accepted "
                            "workstation service: rdp, remote-desktop, remote_desktop, or termservice."
                        )
                    else:
                        suggestion = (
                            "Use a Linux server/domain_controller target, or add one accepted "
                            "SSH service: ssh, sshd, or openssh-server."
                        )
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=field_path,
                            message=(
                                f"[{event.id}] Event type '{spec.type}' targets "
                                f"'{target.hostname}', which lacks capability '{required.value}'"
                            ),
                            suggestion=suggestion,
                        )
                    )

    def _validate_uniqueness(self) -> None:
        """Check for duplicate usernames, hostnames, and IPs."""
        # Check duplicate usernames
        seen_usernames: dict[str, str] = {}
        for idx, user in enumerate(self.scenario.environment.users):
            folded_username = user.username.casefold()
            existing_username = seen_usernames.get(folded_username)
            if existing_username is not None:
                conflict = (
                    f"Duplicate username '{user.username}' found"
                    if existing_username == user.username
                    else (
                        f"Duplicate username '{user.username}' conflicts case-insensitively "
                        f"with '{existing_username}'"
                    )
                )
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.users.{idx}.username",
                        message=conflict,
                        suggestion=(
                            "Usernames are case-insensitive and must be unique across all users; "
                            "remove or rename one entry"
                        ),
                    )
                )
            else:
                seen_usernames[folded_username] = user.username

        # Check duplicate hostnames
        seen_hostnames: dict[str, str] = {}
        for idx, system in enumerate(self.scenario.environment.systems):
            folded_hostname = system.hostname.casefold()
            existing_hostname = seen_hostnames.get(folded_hostname)
            if existing_hostname is not None:
                conflict = (
                    f"Duplicate hostname '{system.hostname}' found"
                    if existing_hostname == system.hostname
                    else (
                        f"Duplicate hostname '{system.hostname}' conflicts case-insensitively "
                        f"with '{existing_hostname}'"
                    )
                )
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.systems.{idx}.hostname",
                        message=conflict,
                        suggestion=(
                            "Hostnames are case-insensitive and must be unique across all systems; "
                            "remove or rename one entry"
                        ),
                    )
                )
            else:
                seen_hostnames[folded_hostname] = system.hostname

        # Check duplicate IPs
        seen_ips = set()
        for idx, system in enumerate(self.scenario.environment.systems):
            if system.ip in seen_ips:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.systems.{idx}.ip",
                        message=f"Duplicate IP address '{system.ip}' found",
                        suggestion="IP addresses must be unique across all systems",
                    )
                )
            seen_ips.add(system.ip)

    def _validate_expanded_activities(self) -> None:
        """Validate persona expanded_activities structure if present."""
        if not self.scenario.personas:
            return

        for idx, persona in enumerate(self.scenario.personas):
            if persona.expanded_activities is None:
                continue
            for act_idx, activity in enumerate(persona.expanded_activities):
                if "activity_type" not in activity:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"personas.{idx}.expanded_activities.{act_idx}",
                            message=f"Persona '{persona.name}': expanded_activities[{act_idx}] missing 'activity_type'",
                            suggestion="Each expanded activity must have an 'activity_type' field",
                        )
                    )
                if "sequence" in activity and not isinstance(activity["sequence"], list):
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"personas.{idx}.expanded_activities.{act_idx}.sequence",
                            message=f"Persona '{persona.name}': expanded_activities[{act_idx}].sequence must be a list",
                            suggestion="The 'sequence' field should be a list of action steps",
                        )
                    )

    def _validate_email_config(self) -> None:
        """Validate explicit email topology and email_message storyline events."""
        email_config = self.scenario.environment.email
        email_specs: list[tuple[int, int, Any]] = []
        email_read_specs: list[tuple[int, int, Any]] = []
        for idx, event in enumerate(self.scenario.storyline or []):
            for spec_idx, spec in enumerate(event.events):
                if getattr(spec, "type", "") == "email_message":
                    email_specs.append((idx, spec_idx, spec))
                elif getattr(spec, "type", "") == "email_read":
                    email_read_specs.append((idx, spec_idx, spec))

        if email_config is None:
            for idx, spec_idx, spec in [*email_specs, *email_read_specs]:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"storyline.{idx}.events.{spec_idx}",
                        message=f"{spec.type} requires environment.email to be configured",
                        suggestion=(
                            "Add environment.email with accepted_domains, mail_servers, "
                            "default_mailbox_servers, and routes."
                        ),
                    )
                )
            return

        corpus_ids = self._validate_email_corpus(email_config)

        server_names = {server.name for server in email_config.mail_servers}
        if len(server_names) != len(email_config.mail_servers):
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="environment.email.mail_servers",
                    message="Duplicate email mail_server names are not allowed",
                    suggestion="Give each mail server a unique name.",
                )
            )
        for idx, server in enumerate(email_config.mail_servers):
            if server.system not in self.hostnames:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.email.mail_servers.{idx}.system",
                        message=(
                            f"Email server '{server.name}' references unknown system "
                            f"'{server.system}'"
                        ),
                        suggestion="Set system to a hostname from environment.systems.",
                    )
                )

        for idx, server_name in enumerate(email_config.default_mailbox_servers):
            if server_name not in server_names:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.email.default_mailbox_servers.{idx}",
                        message=f"Unknown default mailbox server '{server_name}'",
                        suggestion=f"Use one of: {', '.join(sorted(server_names))}",
                    )
                )

        for idx, override in enumerate(email_config.mailbox_overrides):
            if override.group not in self.group_names:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.email.mailbox_overrides.{idx}.group",
                        message=f"Mailbox override references unknown group '{override.group}'",
                        suggestion="Use a group defined under environment.groups.",
                    )
                )
            if override.server not in server_names:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.email.mailbox_overrides.{idx}.server",
                        message=f"Mailbox override references unknown server '{override.server}'",
                        suggestion=f"Use one of: {', '.join(sorted(server_names))}",
                    )
                )

        for idx, route in enumerate(email_config.outbound_routes):
            if route.name != "default" and not route.sender_groups:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.email.outbound_routes.{idx}.sender_groups",
                        message="Non-default outbound email routes require sender_groups",
                        suggestion="Add sender_groups or name this route 'default'.",
                    )
                )
            for group_name in route.sender_groups:
                if group_name not in self.group_names:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"environment.email.outbound_routes.{idx}.sender_groups",
                            message=f"Outbound route references unknown group '{group_name}'",
                            suggestion="Use a group defined under environment.groups.",
                        )
                    )
            for server_name in route.servers:
                if server_name != "default" and server_name not in server_names:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"environment.email.outbound_routes.{idx}.servers",
                            message=f"Outbound route references unknown server '{server_name}'",
                            suggestion=f"Use one of: {', '.join(sorted(server_names))}",
                        )
                    )

        for idx, server_name in enumerate(email_config.inbound_route):
            if server_name not in server_names:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.email.inbound_route.{idx}",
                        message=f"Inbound route references unknown server '{server_name}'",
                        suggestion=f"Use one of: {', '.join(sorted(server_names))}",
                    )
                )

        group_addresses = {
            group.address.lower(): group for group in email_config.distribution_groups
        }
        if len(group_addresses) != len(email_config.distribution_groups):
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="environment.email.distribution_groups",
                    message="Duplicate email distribution group addresses are not allowed",
                    suggestion="Use one unique address per distribution group.",
                )
            )
        user_emails = {user.email.lower() for user in self.scenario.environment.users}
        for idx, group in enumerate(email_config.distribution_groups):
            for member_idx, member in enumerate(group.members):
                member_lower = member.lower()
                if member_lower in group_addresses:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=(
                                f"environment.email.distribution_groups.{idx}.members.{member_idx}"
                            ),
                            message=(
                                "Nested distribution groups are not supported in email v1 "
                                f"({member})"
                            ),
                            suggestion="Expand the nested group into direct member addresses.",
                        )
                    )
                elif member_lower not in user_emails:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=(
                                f"environment.email.distribution_groups.{idx}.members.{member_idx}"
                            ),
                            message=f"Distribution group member '{member}' is not a known user email",
                            suggestion="Use environment.users.email values as v1 group members.",
                        )
                    )

        for idx, spec_idx, spec in email_specs:
            if spec.corpus_id is not None and spec.corpus_id not in corpus_ids:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"storyline.{idx}.events.{spec_idx}.corpus_id",
                        message=f"email_message references unknown corpus_id '{spec.corpus_id}'",
                        suggestion="Use an id from environment.email.corpus or remove corpus_id.",
                    )
                )
            event = (self.scenario.storyline or [])[idx]
            users_by_name = {user.username: user for user in self.scenario.environment.users}
            actor = users_by_name.get(event.actor)
            sender = (spec.sender or (actor.email if actor is not None else "")).lower()
            accepted_domains = set(email_config.accepted_domains)
            recipients: list[str] = []
            for field_name in ("to", "cc", "bcc"):
                for address in getattr(spec, field_name, []) or []:
                    group = group_addresses.get(address.lower())
                    if group is None:
                        recipients.append(address.lower())
                    else:
                        recipients.extend(member.lower() for member in group.members)

            sender_is_internal = (
                sender.rsplit("@", 1)[-1].rstrip(".") in accepted_domains if sender else False
            )
            has_internal_recipient = any(
                recipient.rsplit("@", 1)[-1].rstrip(".") in accepted_domains
                for recipient in recipients
            )
            if not sender_is_internal and not has_internal_recipient:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"storyline.{idx}.events.{spec_idx}",
                        message=(
                            "email_message must involve at least one accepted domain; "
                            "external-to-external SMTP relay is out of scope for email v1"
                        ),
                        suggestion=(
                            "Use an internal sender or at least one recipient in "
                            "environment.email.accepted_domains."
                        ),
                    )
                )
            for field_name in ("to", "cc", "bcc"):
                for address in getattr(spec, field_name, []) or []:
                    if address.lower() in group_addresses and any(
                        member.lower() in group_addresses
                        for member in group_addresses[address.lower()].members
                    ):
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=f"storyline.{idx}.events.{spec_idx}.{field_name}",
                                message=(
                                    "email_message references a distribution group that contains "
                                    "another distribution group"
                                ),
                                suggestion="Flatten distribution groups for v1.",
                            )
                        )

        users_by_name = {user.username: user for user in self.scenario.environment.users}
        user_email_map = {user.email.lower(): user for user in self.scenario.environment.users}
        accepted_domains = set(email_config.accepted_domains)
        for idx, spec_idx, spec in email_read_specs:
            event = (self.scenario.storyline or [])[idx]
            actor = users_by_name.get(event.actor)
            mailbox = (spec.mailbox or (actor.email if actor is not None else "")).lower()
            if mailbox not in user_email_map:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"storyline.{idx}.events.{spec_idx}.mailbox",
                        message=f"email_read mailbox '{mailbox}' is not a known user email",
                        suggestion="Use environment.users.email or omit mailbox to read actor.email.",
                    )
                )
                continue
            if mailbox.rsplit("@", 1)[-1].rstrip(".") not in accepted_domains:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"storyline.{idx}.events.{spec_idx}.mailbox",
                        message="email_read only supports internal accepted-domain mailboxes",
                        suggestion="Use a mailbox in environment.email.accepted_domains.",
                    )
                )
            if spec.server is not None and spec.server not in server_names:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"storyline.{idx}.events.{spec_idx}.server",
                        message=f"email_read references unknown server '{spec.server}'",
                        suggestion=f"Use one of: {', '.join(sorted(server_names))}",
                    )
                )
            elif spec.server is not None:
                expected = self._email_mailbox_server_for_address(mailbox, email_config)
                if spec.server != expected:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"storyline.{idx}.events.{spec_idx}.server",
                            message=(
                                f"email_read server '{spec.server}' does not host mailbox "
                                f"'{mailbox}'"
                            ),
                            suggestion=f"Use server '{expected}' or omit server.",
                        )
                    )

    def _validate_email_corpus(self, email_config: Any) -> set[str]:
        """Validate optional email corpus sidecar and return known message IDs."""
        if not email_config.corpus:
            return set()
        try:
            from evidenceforge.utils.assets import load_email_corpus_yaml

            raw = load_email_corpus_yaml(self.scenario_root, email_config.corpus) or {}
        except (OSError, ValueError, yaml.YAMLError, PathSafetyError) as exc:
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="environment.email.corpus",
                    message=f"Email corpus file could not be safely loaded: {exc}",
                    suggestion=(
                        "Use a regular, non-symlink YAML file relative to the scenario directory."
                    ),
                )
            )
            return set()
        messages = raw.get("messages", raw if isinstance(raw, list) else [])
        if not isinstance(messages, list):
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="environment.email.corpus",
                    message="Email corpus must contain a top-level messages list",
                    suggestion="Use messages: [{id, subject, body, ...}].",
                )
            )
            return set()
        ids: set[str] = set()
        for idx, item in enumerate(messages):
            if not isinstance(item, dict):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.email.corpus.messages.{idx}",
                        message="Email corpus message entries must be mappings",
                        suggestion="Use id, subject, body, and optional metadata fields.",
                    )
                )
                continue
            entry_id = str(item.get("id") or "").strip()
            if not entry_id:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.email.corpus.messages.{idx}.id",
                        message="Email corpus message id is required",
                        suggestion="Add a stable id used by email_message.corpus_id.",
                    )
                )
                continue
            if entry_id in ids:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"environment.email.corpus.messages.{idx}.id",
                        message=f"Duplicate email corpus id '{entry_id}'",
                        suggestion="Use unique ids for all corpus messages.",
                    )
                )
            ids.add(entry_id)
            for required in ("subject", "body"):
                if not str(item.get(required) or ""):
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"environment.email.corpus.messages.{idx}.{required}",
                            message=f"Email corpus message '{entry_id}' requires {required}",
                            suggestion=f"Add {required} to this corpus message.",
                        )
                    )
            for attachment_idx, attachment in enumerate(item.get("attachments") or []):
                if not isinstance(attachment, dict) or not str(attachment.get("filename") or ""):
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=(
                                "environment.email.corpus.messages."
                                f"{idx}.attachments.{attachment_idx}"
                            ),
                            message="Email corpus attachments require a filename",
                            suggestion="Use filename plus optional content_type, size, and content.",
                        )
                    )
        return ids

    def _email_mailbox_server_for_address(self, address: str, email_config: Any) -> str:
        """Return the configured mailbox server for a user address."""
        user = next(
            (
                candidate
                for candidate in self.scenario.environment.users
                if candidate.email.lower() == address.lower()
            ),
            None,
        )
        if user is not None:
            user_groups = set(user.groups or [])
            for override in email_config.mailbox_overrides:
                if override.group in user_groups:
                    return override.server
        seed = _stable_seed(f"email_mailbox_server:{address}")
        return email_config.default_mailbox_servers[
            seed % len(email_config.default_mailbox_servers)
        ]

    def _validate_macos_persistence(self) -> None:
        from evidenceforge.validation.macos_persistence import persistence_problems

        for path, message in persistence_problems(self.scenario):
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path=path,
                    message=message,
                    suggestion="Use explicit write/bootstrap/activate/exit/unload/remove stages and an earlier root caller.",
                )
            )

    def _validate_event_sequences(self) -> None:
        """Validate typed event declarations (Phase 8.4).

        Per-event-type field validation is handled by Pydantic models (EventSpec).
        This method performs cross-reference checks that Pydantic can't do.
        """
        if not self.scenario.storyline:
            return

        _KNOWN_FORMATS = {
            "windows_event_security",
            "windows_event_sysmon",
            "zeek_conn",
            "zeek_dns",
            "zeek_http",
            "zeek_smtp",
            "zeek_ssl",
            "zeek_files",
            "zeek_dhcp",
            "zeek_ntp",
            "zeek_weird",
            "zeek_x509",
            "zeek_ocsp",
            "zeek_pe",
            "zeek_packet_filter",
            "zeek_reporter",
            "ecar",
            "syslog",
            "bash_history",
            "zsh_history",
            "snort_alert",
            "cisco_asa",
            "web_access",
            "proxy_access",
        }

        process_refs: set[tuple[str, str, str]] = set()
        incompatible_payload_states = {"S0", "REJ", "S1", "SH", "SHR", "RSTO", "RSTR"}

        for idx, event in enumerate(self.scenario.storyline):
            for spec_idx, spec in enumerate(event.events):
                # Validate connection dst_ip is a valid IP
                if hasattr(spec, "dst_ip") and spec.dst_ip:
                    try:
                        import ipaddress

                        ipaddress.ip_address(spec.dst_ip)
                    except ValueError:
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=f"storyline.{idx}.events.{spec_idx}.dst_ip",
                                message=f"Invalid IP address: {spec.dst_ip}",
                                suggestion="Use a valid IPv4 or IPv6 address",
                            )
                        )

                if getattr(spec, "type", "") in {"connection", "beacon"}:
                    conn_state = getattr(spec, "conn_state", None)
                    has_payload_override = (
                        getattr(spec, "orig_bytes", None) is not None
                        or getattr(spec, "resp_bytes", None) is not None
                    )
                    if has_payload_override and conn_state in incompatible_payload_states:
                        self.issues.append(
                            ValidationIssue(
                                severity="warning",
                                field_path=f"storyline.{idx}.events.{spec_idx}.conn_state",
                                message=(
                                    f"{spec.type} specifies byte overrides with conn_state "
                                    f"'{conn_state}', but that state cannot reliably carry "
                                    "application payload bytes"
                                ),
                                suggestion=(
                                    "Use conn_state: SF for explicit payload sizing, or omit "
                                    "orig_bytes/resp_bytes for failed/handshake-only flows."
                                ),
                            )
                        )

                if getattr(spec, "type", "") in {"process", "macos_launch_item"}:
                    unsuccessful = getattr(spec, "outcome", "success") != "success"
                    if unsuccessful:
                        target = next(
                            (
                                system
                                for system in self.scenario.environment.systems
                                if system.hostname == event.system
                            ),
                            None,
                        )
                        if target is None or platform_for_os(target.os) != "macos":
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"storyline.{idx}.events.{spec_idx}.outcome",
                                    message="Unsuccessful process outcome currently requires a Mac workstation",
                                    suggestion="Use a modeled Mac host and an exact existing caller for this outcome.",
                                )
                            )
                    ref_key_base = (event.system, event.actor)
                    parent_ref = getattr(spec, "parent_ref", None)
                    if parent_ref is not None and (*ref_key_base, parent_ref) not in process_refs:
                        self.issues.append(
                            ValidationIssue(
                                severity="error" if unsuccessful else "warning",
                                field_path=f"storyline.{idx}.events.{spec_idx}.parent_ref",
                                message=(
                                    f"Process parent_ref '{parent_ref}' has no earlier matching "
                                    "process_ref for the same storyline actor and system"
                                ),
                                suggestion=(
                                    "Define the caller earlier with process_ref; unsuccessful attempts "
                                    "require an exact existing caller."
                                    if unsuccessful
                                    else "Define the parent process earlier with process_ref, or omit "
                                    "parent_ref to use the default shell/service parent inference."
                                ),
                            )
                        )
                    process_ref = getattr(spec, "process_ref", None)
                    if process_ref is not None:
                        ref_key = (*ref_key_base, process_ref)
                        if ref_key in process_refs:
                            self.issues.append(
                                ValidationIssue(
                                    severity="warning",
                                    field_path=f"storyline.{idx}.events.{spec_idx}.process_ref",
                                    message=(
                                        f"Duplicate process_ref '{process_ref}' for the same "
                                        "storyline actor and system"
                                    ),
                                    suggestion=(
                                        "Use unique process_ref values when later events need "
                                        "unambiguous parentage."
                                    ),
                                )
                            )
                        process_refs.add(ref_key)

                # Validate raw event target_format
                if hasattr(spec, "target_format") and spec.target_format:
                    if spec.target_format not in _KNOWN_FORMATS:
                        self.issues.append(
                            ValidationIssue(
                                severity="warning",
                                field_path=f"storyline.{idx}.events.{spec_idx}.target_format",
                                message=f"Unknown target format: {spec.target_format}",
                                suggestion=f"Use one of: {', '.join(sorted(_KNOWN_FORMATS))}",
                            )
                        )

    def _validate_network_segments(self) -> None:
        """Validate network segment cross-references."""
        if not self.scenario.environment.network:
            return

        for idx, segment in enumerate(self.scenario.environment.network.segments):
            network = ipaddress.ip_network(segment.cidr, strict=False)

            for sys_idx, hostname in enumerate(segment.systems):
                if hostname not in self.hostnames:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"environment.network.segments.{idx}.systems.{sys_idx}",
                            message=f"Segment '{segment.name}' references undefined system '{hostname}'",
                            suggestion=f"Available systems: {', '.join(sorted(self.hostnames))}",
                        )
                    )
                else:
                    system_ip = self._get_system_ip(hostname)
                    if system_ip and ipaddress.ip_address(system_ip) not in network:
                        self.issues.append(
                            ValidationIssue(
                                severity="warning",
                                field_path=f"environment.network.segments.{idx}.systems.{sys_idx}",
                                message=f"System '{hostname}' (IP: {system_ip}) not in segment CIDR {segment.cidr}",
                                suggestion="Check IP assignment or segment CIDR",
                            )
                        )

        # Warn if externally exposed systems lack public_hostnames
        for segment in self.scenario.environment.network.segments:
            if segment.exposure not in ("external", "both"):
                continue
            for hostname in segment.systems:
                system = next(
                    (s for s in self.scenario.environment.systems if s.hostname == hostname),
                    None,
                )
                if system and not system.public_hostnames:
                    has_inbound_role = system.type in ("server", "domain_controller") or any(
                        r in (system.roles or [])
                        for r in ("web_server", "mail_server", "app_server")
                    )
                    if has_inbound_role:
                        self.issues.append(
                            ValidationIssue(
                                severity="info",
                                field_path=f"environment.systems[{hostname}].public_hostnames",
                                message=(
                                    f"Server '{hostname}' is on externally exposed segment "
                                    f"'{segment.name}' but has no public_hostnames. "
                                    f"Inbound HTTPS will have no TLS SNI or HTTP Host header."
                                ),
                                suggestion="Add public_hostnames for realistic external traffic",
                            )
                        )

    def _validate_network_sensors(self) -> None:
        """Validate network sensor cross-references."""
        if not self.scenario.environment.network:
            return

        from evidenceforge.events.dispatcher import FORMAT_GROUPS

        routes = SensorRoutes(self.scenario.environment.network.sensors)
        for index, message in routes.errors.items():
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path=f"environment.network.sensors.{index}",
                    message=message,
                    suggestion="Use unique logical names, safe path components, and one firewall per appliance.",
                )
            )

        # Valid sensor log_formats: group aliases plus concrete emitter names.
        # This preserves "zeek" as the full-group alias while allowing narrow
        # sensor scopes such as "zeek_conn" and "zeek_dns".
        known_sensor_formats = set(FORMAT_GROUPS.keys()) | {"snort_alert", "cisco_asa"}
        for members in FORMAT_GROUPS.values():
            known_sensor_formats.update(members)

        for idx, sensor in enumerate(self.scenario.environment.network.sensors):
            for seg_idx, seg_name in enumerate(sensor.monitoring_segments):
                if seg_name not in self.segment_names:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"environment.network.sensors.{idx}.monitoring_segments.{seg_idx}",
                            message=f"Sensor '{sensor.name}' references undefined segment '{seg_name}'",
                            suggestion=f"Available segments: {', '.join(sorted(self.segment_names))}",
                        )
                    )

            for fmt_idx, fmt in enumerate(sensor.log_formats):
                if fmt not in known_sensor_formats:
                    self.issues.append(
                        ValidationIssue(
                            severity="warning",
                            field_path=f"environment.network.sensors.{idx}.log_formats.{fmt_idx}",
                            message=f"Sensor '{sensor.name}' uses unknown log format '{fmt}'",
                            suggestion=f"Known formats: {', '.join(sorted(known_sensor_formats))}",
                        )
                    )

    def _validate_routing(self) -> bool:
        """Check the effective graph and warn about statically unreachable connections."""
        from evidenceforge.generation.network_visibility import NetworkVisibilityEngine

        environment = self.scenario.environment
        network = environment.network
        if network is None:
            return True
        if network.routing is None:
            if warning := legacy_firewall_routing_warning(network):
                self.issues.append(warning)
            for index, sensor in enumerate(network.sensors):
                if sensor.link_tap is not None:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"environment.network.sensors.{index}.link_tap",
                            message="Link TAPs require an authored routing topology",
                        )
                    )
            return not any(sensor.link_tap is not None for sensor in network.sensors)
        try:
            visibility = NetworkVisibilityEngine(network, environment.systems)
        except ValueError as error:
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="environment.network.routing",
                    message=str(error),
                )
            )
            return False
        for index, entry in enumerate(self.scenario.storyline or []):
            system = self._get_system(entry.system)
            if system is None:
                continue
            for event_index, event in enumerate(entry.events):
                if event.type != "connection" or not _is_ip_literal(event.dst_ip):
                    continue
                flow = visibility.routed_connection(event.source_ip or system.ip, event.dst_ip)
                if flow is not None and not flow.reachable:
                    reason = flow.forward.reason or f"return path: {flow.reverse.reason}"
                    self.issues.append(
                        ValidationIssue(
                            severity="warning",
                            field_path=f"storyline.{index}.events.{event_index}",
                            message=f"Connection is unreachable in the authored topology ({reason})",
                            suggestion="Review the intended gateway and static routes for this flow",
                        )
                    )
        return True

    def _validate_sensor_backed_outputs(self) -> None:
        """Validate sensor-backed outputs against configured sensors/firewalls."""
        network = self.scenario.environment.network

        from evidenceforge.events.dispatcher import FORMAT_GROUPS, expand_formats

        sensors = network.sensors if network else []
        expanded_output_formats = self._get_expanded_formats()
        zeek_formats = FORMAT_GROUPS["zeek"]

        if network and not sensors:
            self.issues.append(
                ValidationIssue(
                    severity="info",
                    field_path="environment.network.sensors",
                    message=(
                        "Network topology is configured without sensors; Zeek, IDS, "
                        "firewall, and Cisco ASA sensor-backed logs will not be generated"
                    ),
                    suggestion=(
                        "Add network/IDS/firewall sensors when output.logs requests Zeek, "
                        "snort_alert, or cisco_asa. Proxy-only labs do not need a "
                        "placeholder Zeek sensor."
                    ),
                )
            )

        sensor_format_sets = [(sensor, expand_formats(sensor.log_formats)) for sensor in sensors]

        for fmt in sorted(expanded_output_formats & zeek_formats):
            if not any(
                sensor.type == "network" and fmt in formats
                for sensor, formats in sensor_format_sets
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path="output.logs",
                        message=(
                            f"Output format '{fmt}' requires a network sensor whose "
                            f"log_formats include '{fmt}' or 'zeek'"
                        ),
                        suggestion=(
                            "Add an environment.network.sensors entry with type: network "
                            f"and log_formats including '{fmt}' or 'zeek'."
                        ),
                    )
                )

        if "snort_alert" in expanded_output_formats and not any(
            sensor.type == "ids" and "snort_alert" in formats
            for sensor, formats in sensor_format_sets
        ):
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="output.logs",
                    message=(
                        "Output format 'snort_alert' requires an IDS sensor whose "
                        "log_formats include 'snort_alert'"
                    ),
                    suggestion=(
                        "Add an environment.network.sensors entry with type: ids and "
                        "log_formats: [snort_alert]."
                    ),
                )
            )

        if "cisco_asa" in expanded_output_formats and not any(
            sensor.type == "firewall" and "cisco_asa" in formats
            for sensor, formats in sensor_format_sets
        ):
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="output.logs",
                    message=(
                        "Output format 'cisco_asa' requires a firewall sensor whose "
                        "log_formats include 'cisco_asa'"
                    ),
                    suggestion=(
                        "Add an environment.network.sensors entry with type: firewall "
                        "and log_formats: [cisco_asa]."
                    ),
                )
            )

    def _validate_output_formats(self) -> None:
        """Validate output.logs format names."""
        from evidenceforge.events.dispatcher import FORMAT_GROUPS
        from evidenceforge.generation.macos_es_source import select_macos_es_profile

        # Accept both group names (zeek, windows) and individual format names (zeek_conn)
        known_output_formats = set(FORMAT_GROUPS.keys()) | {
            "ecar",
            "syslog",
            "bash_history",
            "zsh_history",
            "macos_endpoint_security",
            "macos_unified_log",
            "snort_alert",
            "cisco_asa",
            "web_access",
            "proxy_access",
        }
        for members in FORMAT_GROUPS.values():
            known_output_formats.update(members)

        for idx, log_spec in enumerate(self.scenario.output.logs):
            fmt = log_spec.get("format", "")
            if fmt == "macos_endpoint_security" and not any(
                select_macos_es_profile(system) is not None
                for system in self.scenario.environment.systems
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"output.logs.{idx}.format",
                        message="Native ES requires an active macOS 27 arm64 workstation profile",
                        suggestion="Use an explicit supported workstation or omit this format.",
                    )
                )
            if fmt and fmt not in known_output_formats:
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"output.logs.{idx}.format",
                        message=f"Unknown output format '{fmt}'",
                        suggestion=f"Known formats: {', '.join(sorted(known_output_formats))}",
                    )
                )

    def _validate_proxy_output_topology(self) -> None:
        """Warn when proxy logs are requested but proxy topology/config is incomplete."""
        expanded_formats = self._get_expanded_formats()
        if "proxy_access" not in expanded_formats:
            return

        has_forward_proxy = any(
            "forward_proxy" in (system.roles or []) for system in self.scenario.environment.systems
        )
        if not has_forward_proxy:
            self.issues.append(
                ValidationIssue(
                    severity="warning",
                    field_path="output.logs",
                    message=(
                        "Format 'proxy_access' is requested but no system has "
                        "roles: [forward_proxy], so proxy access logs will not be generated"
                    ),
                    suggestion=(
                        "Add a proxy system with roles: [forward_proxy] and an appropriate "
                        "proxy service label such as forward_proxy or remove proxy_access "
                        "from output.logs"
                    ),
                )
            )
            return

        proxy_config = self.scenario.environment.proxy
        if "proxy" not in self.scenario.environment.model_fields_set:
            self.issues.append(
                ValidationIssue(
                    severity="warning",
                    field_path="environment.proxy",
                    message=(
                        "proxy_access is requested but environment.proxy is not set; "
                        "defaulting to transparent proxy mode"
                    ),
                    suggestion=(
                        "Add environment.proxy.mode: transparent or explicit. Use explicit "
                        "for PAC/browser-configured forward proxies."
                    ),
                )
            )

        if proxy_config.mode == "explicit" and "listener_port" not in proxy_config.model_fields_set:
            self.issues.append(
                ValidationIssue(
                    severity="warning",
                    field_path="environment.proxy.listener_port",
                    message=(
                        "Explicit proxy mode is configured without listener_port; "
                        "defaulting to 8080"
                    ),
                    suggestion=(
                        "Set environment.proxy.listener_port to the client-visible proxy "
                        "port, such as 8080 or a product-specific value."
                    ),
                )
            )

    def _get_system_ip(self, hostname: str) -> str | None:
        """Get IP address for a system by hostname."""
        for system in self.scenario.environment.systems:
            if system.hostname == hostname:
                return system.ip
        return None

    def _get_system(self, hostname: str):
        """Get System object by hostname."""
        for system in self.scenario.environment.systems:
            if system.hostname == hostname:
                return system
        return None

    def _get_expanded_formats(self) -> set[str]:
        """Get all expanded output format names from output.logs."""
        from evidenceforge.events.dispatcher import FORMAT_GROUPS

        formats: set[str] = set()
        for log_spec in self.scenario.output.logs:
            fmt = log_spec.get("format", "")
            if fmt in FORMAT_GROUPS:
                formats.update(FORMAT_GROUPS[fmt])
            elif fmt:
                formats.add(fmt)
        return formats

    def _validate_format_os_compatibility(self) -> None:
        """Reject selected OS-bound formats when no matching platform is present."""
        expanded_formats = self._get_expanded_formats()
        os_categories = {
            system.hostname: _get_os_category(system.os)
            for system in self.scenario.environment.systems
        }
        os_present = set(os_categories.values())

        # Error: OS-bound format requested but no matching-OS systems
        for fmt, platforms in _OS_BOUND_FORMATS.items():
            required_os = " or ".join(platforms)
            if fmt in expanded_formats and not os_present.intersection(platforms):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path="output.logs",
                        message=(
                            f"Format '{fmt}' requires {required_os} systems but none are defined"
                        ),
                        suggestion=(
                            f"Add a {required_os} system or remove '{fmt}' from output formats"
                        ),
                    )
                )

    def _validate_segment_sensor_coverage(self) -> None:
        """Check that network segments with systems have sensor coverage."""
        if not self.scenario.environment.network:
            return
        if not self.scenario.environment.network.sensors:
            return

        monitored_segments: set[str] = set()
        link_local_span_segments: set[str] = set()
        for sensor in self.scenario.environment.network.sensors:
            from evidenceforge.events.dispatcher import expand_formats

            expanded_sensor_formats = expand_formats(sensor.log_formats)
            monitored_segments.update(sensor.monitoring_segments)
            if (
                sensor.type != "firewall"
                and sensor.placement == "span"
                and sensor.direction in {"bidirectional", "outbound"}
                and "zeek_conn" in expanded_sensor_formats
            ):
                link_local_span_segments.update(sensor.monitoring_segments)

        for idx, segment in enumerate(self.scenario.environment.network.segments):
            if segment.systems and segment.name not in monitored_segments:
                self.issues.append(
                    ValidationIssue(
                        severity="info",
                        field_path=f"environment.network.segments.{idx}",
                        message=(
                            f"Segment '{segment.name}' has systems but no sensor monitoring it"
                        ),
                        suggestion="Add a sensor with this segment in monitoring_segments",
                    )
                )
            if segment.systems and segment.name not in link_local_span_segments:
                self.issues.append(
                    ValidationIssue(
                        severity="info",
                        field_path=f"environment.network.segments.{idx}",
                        message=(
                            f"Segment '{segment.name}' has no SPAN-style Zeek sensor for "
                            "link-local traffic such as DHCP broadcast"
                        ),
                        suggestion=(
                            "Use placement: span on a Zeek sensor monitoring this segment if "
                            "you expect DHCP lease evidence from hosts there"
                        ),
                    )
                )

    def _validate_service_account_collisions(self) -> None:
        """Check for collisions between service accounts and user accounts."""
        collisions = self.service_accounts & self.usernames
        for name in sorted(collisions):
            self.issues.append(
                ValidationIssue(
                    severity="warning",
                    field_path="environment.service_accounts",
                    message=(
                        f"Service account '{name}' collides with a user account of the same name"
                    ),
                    suggestion="Rename one to avoid ambiguity in log attribution",
                )
            )

    def _validate_stale_account_collisions(self) -> None:
        """Check that stale accounts don't collide with active users or service accounts."""
        stale_usernames = {sa.username for sa in self.scenario.environment.stale_accounts}
        # Collisions with active users
        for name in sorted(stale_usernames & self.usernames):
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="environment.stale_accounts",
                    message=(
                        f"Stale account '{name}' collides with an active user of the same name"
                    ),
                    suggestion="Stale accounts must have unique usernames — remove from users or stale_accounts",
                )
            )
        # Collisions with service accounts
        for name in sorted(stale_usernames & self.service_accounts):
            self.issues.append(
                ValidationIssue(
                    severity="error",
                    field_path="environment.stale_accounts",
                    message=(
                        f"Stale account '{name}' collides with a service account of the same name"
                    ),
                    suggestion="Stale accounts must not overlap with service_accounts",
                )
            )

    def _validate_red_herring_references(self) -> None:
        """Check that red herring actors and systems exist in the environment."""
        valid_actors = self.usernames | self.service_accounts | BUILTIN_ACCOUNTS
        for idx, rh in enumerate(self.scenario.red_herrings):
            if rh.actor not in valid_actors:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"red_herrings[{idx}].actor",
                        message=(
                            f"Red herring actor '{rh.actor}' is not a defined user, "
                            f"service account, or built-in account"
                        ),
                        suggestion="Add the actor to environment.users or environment.service_accounts",
                    )
                )
            if rh.system not in self.hostnames:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"red_herrings[{idx}].system",
                        message=(f"Red herring system '{rh.system}' is not a defined system"),
                        suggestion="Add the system to environment.systems",
                    )
                )
            spacing = getattr(rh, "event_spacing", None)
            if (
                spacing is not None
                and spacing.mode == "explicit_offsets"
                and len(spacing.offsets) != len(rh.events)
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"red_herrings[{idx}].event_spacing.offsets",
                        message=(
                            f"Red herring '{rh.id}' explicit_offsets has "
                            f"{len(spacing.offsets)} offsets for {len(rh.events)} child events"
                        ),
                        suggestion="Provide exactly one offset per child event",
                    )
                )
            for spec_idx, spec in enumerate(rh.events):
                if spec.type == "beacon" and getattr(spec, "profile", None):
                    from evidenceforge.config.beacon_profiles import get_profile, list_profile_names

                    if get_profile(spec.profile) is None:
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=f"red_herrings[{idx}].events.{spec_idx}.profile",
                                message=(
                                    f"Red herring '{rh.id}' beacon profile '{spec.profile}' "
                                    f"not found (available: {list_profile_names()})"
                                ),
                                suggestion=(
                                    "Check the profile name or add it to "
                                    "activity/beacon_profiles.yaml"
                                ),
                            )
                        )

    def _validate_storyline_actor_work_hours(self) -> None:
        """Check that storyline actors have personas with work_hours defined."""
        if not self.scenario.storyline:
            return

        user_persona_map: dict[str, str | None] = {
            user.username: user.persona for user in self.scenario.environment.users
        }
        persona_map = {p.name: p for p in self.scenario.personas}
        checked_actors: set[str] = set()

        for _idx, event in enumerate(self.scenario.storyline):
            actor = event.actor
            if actor in checked_actors or actor in BUILTIN_ACCOUNTS:
                continue
            if actor in self.service_accounts:
                continue
            checked_actors.add(actor)

            persona_name = user_persona_map.get(actor)
            if not persona_name:
                continue  # No persona assigned — other validators catch this
            persona = persona_map.get(persona_name)
            if persona and not persona.work_hours_parsed:
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"personas.{persona_name}.work_hours",
                        message=(
                            f"Storyline actor '{actor}' has persona "
                            f"'{persona_name}' but work_hours could not be parsed"
                        ),
                        suggestion=(
                            "Use a format like '9am-5pm' or '8:30am-5:30pm (lunch 12pm-1pm)'"
                        ),
                    )
                )

    def _validate_noise_feasibility(self) -> None:
        """Explain the effective volume reference using the evaluator's counting units."""
        if not self.scenario.storyline:
            return
        from evidenceforge.evaluation.policy import PolicySource, resolve_policy
        from evidenceforge.models.evaluation_policy import EvaluationSettings

        source = PolicySource(settings=self.scenario.evaluation or EvaluationSettings())
        try:
            policy = resolve_policy(source, self.scenario.baseline_activity.intensity)
        except ValueError as error:
            self.issues.append(ValidationIssue("error", "evaluation.checks", str(error)))
            return
        volume = policy.checks["timing.volume_adequacy"]
        if volume.role != "off":
            ratio = volume.reference["full_credit_ratio"]
            self.issues.append(
                ValidationIssue(
                    "info",
                    "evaluation.checks.timing.volume_adequacy",
                    f"Volume adequacy is {volume.role}, with a minimum score of {volume.minimum:g} "
                    f"and full credit at {ratio:g} background records per campaign record. "
                    "Feasibility depends on generated record counts in campaign source instances and formats, excluding red herrings.",
                )
            )

    def _validate_storyline_os_plausibility(self) -> None:
        """Check storyline event types are plausible for target system OS."""
        if not self.scenario.storyline:
            return

        for idx, event in enumerate(self.scenario.storyline):
            system = self._get_system(event.system)
            if not system:
                continue
            os_cat = _get_os_category(system.os)
            if os_cat == "unknown":
                continue

            for spec_idx, spec in enumerate(event.events):
                event_type = spec.type
                if (
                    event_type == "ssh_session"
                    and getattr(spec, "pty", False)
                    and os_cat != "macos"
                ):
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=f"storyline.{idx}.events.{spec_idx}.pty",
                            message=f"[{event.id}] Explicit SSH PTY generation requires a qualified Mac receiver",
                            suggestion="Use pty: true on a macOS 27 arm64 workstation SSH receiver.",
                        )
                    )
                if os_cat == "macos":
                    limitation: str | None = None
                    if event_type == "logon" and getattr(spec, "logon_type", None) == 10:
                        limitation = "Use ssh_session for Mac remote interactive activity"
                    elif event_type == "ssh_session":
                        actor = next(
                            (
                                user
                                for user in self.scenario.environment.users
                                if user.username == event.actor
                            ),
                            None,
                        )
                        if system.architecture != "arm64" or system.type != "workstation":
                            limitation = "Mac SSH receivers require an explicit arm64 workstation"
                        elif (
                            actor is None
                            or not (
                                actor.primary_system == system.hostname
                                or system.assigned_user == actor.username
                            )
                            or actor.username.casefold() in {"root", "_sshd", "sshd"}
                        ):
                            limitation = (
                                "Mac SSH receivers require an explicitly placed local user; "
                                "use primary_system or assigned_user"
                            )
                    if limitation is not None:
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=f"storyline.{idx}.events.{spec_idx}",
                                message=f"[{event.id}] {limitation}",
                                suggestion=(
                                    "Use the bounded Mac SSH workstation profile, or a Linux "
                                    "receiver for other remote-session behavior."
                                ),
                            )
                        )

                # Windows-only events on Linux
                if os_cat == "linux" and event_type in _WINDOWS_EVENT_TYPES:
                    self.issues.append(
                        ValidationIssue(
                            severity="warning",
                            field_path=(f"storyline.{idx}.events.{spec_idx}"),
                            message=(
                                f"[{event.id}] Event type '{event_type}' is Windows-specific "
                                f"but system '{event.system}' is {os_cat}"
                            ),
                            suggestion=(
                                "Change the target system to a Windows host "
                                "or use a different event type"
                            ),
                        )
                    )

                # Linux-specific events on Windows
                if os_cat == "windows" and event_type in _LINUX_EVENT_TYPES:
                    self.issues.append(
                        ValidationIssue(
                            severity="warning",
                            field_path=(f"storyline.{idx}.events.{spec_idx}"),
                            message=(
                                f"[{event.id}] Event type '{event_type}' is Linux-specific "
                                f"but system '{event.system}' is {os_cat}"
                            ),
                            suggestion=(
                                "Change the target system to a Linux host "
                                "or use a different event type"
                            ),
                        )
                    )

                # Process command OS mismatch
                if event_type == "process" and hasattr(spec, "command_line"):
                    if getattr(spec, "launch_method", None) == "finder" and os_cat != "macos":
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=f"storyline.{idx}.events.{spec_idx}.launch_method",
                                message="Finder launch_method requires a supported Mac host",
                                suggestion="Use a supported Mac host or remove launch_method.",
                            )
                        )
                    cmd = spec.command_line or spec.process_name
                    cmd_lower = cmd.lower()
                    process_name = getattr(spec, "process_name", "")

                    if process_name and not _is_full_process_path(process_name):
                        from evidenceforge.generation.activity.application_catalog import (
                            has_catalog_entry,
                        )

                        if os_cat == "macos" and not has_catalog_entry(process_name, os_cat):
                            self.issues.append(
                                ValidationIssue(
                                    severity="error",
                                    field_path=f"storyline.{idx}.events.{spec_idx}.process_name",
                                    message=(
                                        f"[{event.id}] Unknown macOS executable "
                                        f"'{process_name}' has no canonical catalog path"
                                    ),
                                    suggestion="Provide a full path or add a Mac catalog entry.",
                                )
                            )
                        self.issues.append(
                            ValidationIssue(
                                severity="info",
                                field_path=f"storyline.{idx}.events.{spec_idx}.process_name",
                                message=(
                                    f"[{event.id}] Process name '{process_name}' is bare; "
                                    "generation will normalize it to a canonical full path"
                                ),
                                suggestion=(
                                    "Use a full path when you know it; otherwise a bare executable "
                                    "name is acceptable and will be resolved from EvidenceForge config"
                                ),
                            )
                        )
                    elif process_name:
                        from evidenceforge.generation.activity.application_catalog import (
                            has_catalog_entry,
                            resolve_image_path,
                        )

                        basename = process_name.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
                        resolved = (
                            basename
                            if os_cat == "macos" and not has_catalog_entry(basename, os_cat)
                            else resolve_image_path(basename, os_cat, allow_fallback=False)
                        )
                        if resolved != basename and resolved.lower() != process_name.lower():
                            self.issues.append(
                                ValidationIssue(
                                    severity="warning",
                                    field_path=(f"storyline.{idx}.events.{spec_idx}.process_name"),
                                    message=(
                                        f"[{event.id}] Process path '{process_name}' differs "
                                        f"from configured canonical path '{resolved}'"
                                    ),
                                    suggestion=(
                                        "Prefer the configured canonical path, or add an "
                                        "application_catalog/system_processes overlay if this "
                                        "environment uses a different install path"
                                    ),
                                )
                            )

                    if os_cat == "linux":
                        for indicator in _WINDOWS_COMMAND_INDICATORS:
                            if indicator in cmd_lower:
                                self.issues.append(
                                    ValidationIssue(
                                        severity="warning",
                                        field_path=(
                                            f"storyline.{idx}.events.{spec_idx}.command_line"
                                        ),
                                        message=(
                                            f"[{event.id}] Command contains Windows "
                                            f"indicator '{indicator}' but "
                                            f"system '{event.system}' is "
                                            f"{os_cat}"
                                        ),
                                        suggestion=(
                                            "Use a Linux-compatible command "
                                            "or change the target system"
                                        ),
                                    )
                                )
                                break

                    elif os_cat == "windows":
                        for prefix in _LINUX_PATH_PREFIXES:
                            if cmd_lower.startswith(prefix):
                                self.issues.append(
                                    ValidationIssue(
                                        severity="warning",
                                        field_path=(
                                            f"storyline.{idx}.events.{spec_idx}.command_line"
                                        ),
                                        message=(
                                            f"[{event.id}] Command starts with Linux "
                                            f"path '{prefix}' but system "
                                            f"'{event.system}' is {os_cat}"
                                        ),
                                        suggestion=(
                                            "Use a Windows-compatible path "
                                            "or change the target system"
                                        ),
                                    )
                                )
                                break

                # web_scan preset name cross-reference
                if event_type == "web_scan" and hasattr(spec, "preset") and spec.preset:
                    from evidenceforge.config.web_scan_presets import get_preset, list_preset_names

                    if get_preset(spec.preset) is None:
                        available = list_preset_names()
                        has_paths = hasattr(spec, "paths") and spec.paths
                        self.issues.append(
                            ValidationIssue(
                                severity="warning" if has_paths else "error",
                                field_path=f"storyline.{idx}.events.{spec_idx}.preset",
                                message=(
                                    f"[{event.id}] web_scan preset '{spec.preset}' not found "
                                    f"(available: {available})"
                                ),
                                suggestion="Check the preset name or provide explicit paths",
                            )
                        )

                # beacon profile name cross-reference
                if event_type == "beacon" and getattr(spec, "profile", None):
                    from evidenceforge.config.beacon_profiles import get_profile, list_profile_names

                    if get_profile(spec.profile) is None:
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=f"storyline.{idx}.events.{spec_idx}.profile",
                                message=(
                                    f"[{event.id}] beacon profile '{spec.profile}' not found "
                                    f"(available: {list_profile_names()})"
                                ),
                                suggestion=(
                                    "Check the profile name or add it to "
                                    "activity/beacon_profiles.yaml"
                                ),
                            )
                        )

    def _validate_spillage_events(self) -> None:
        """Validate spillage events: surface/OS fit, family, value safety, formats."""
        if not self.scenario.storyline:
            return
        if not any(spec.type == "spillage" for ev in self.scenario.storyline for spec in ev.events):
            return  # nothing to do — avoid importing the generator below

        from evidenceforge.config.secret_families import family_names

        # Canonical non-interactive bash-user set, reused so the validator cannot
        # drift from the generator's actual bash-history suppression behaviour.
        from evidenceforge.config.shell_history_policy import is_noninteractive_bash_user
        from evidenceforge.generation.spillage import (
            HTTP_SURFACES,
            LINUX_ONLY_SURFACES,
            SpillageSafetyError,
            check_spillage_safety,
            choose_web_spillage_scheme,
            expected_sources_for_surface,
            web_server_supported_schemes,
        )

        known_families = family_names()
        expanded_formats = self._get_expanded_formats()
        # http_* surfaces leak into a web server's access log, so one must exist.
        web_servers = [
            s for s in self.scenario.environment.systems if web_server_supported_schemes(s)
        ]
        has_web_server = bool(web_servers)

        for idx, event in enumerate(self.scenario.storyline):
            system = self._get_system(event.system)
            os_cat = _get_os_category(system.os) if system else "unknown"
            for spec_idx, spec in enumerate(event.events):
                if spec.type != "spillage":
                    continue
                field_path = f"storyline.{idx}.events.{spec_idx}"

                # Native syslog remains Linux-only. Authored Mac history uses
                # the existing explicitly owned zsh submission path.
                mac_history = os_cat == "macos" and spec.surface == "shell_history"
                if os_cat != "linux" and spec.surface in LINUX_ONLY_SURFACES and not mac_history:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=field_path,
                            message=(
                                f"[{event.id}] Spillage surface '{spec.surface}' is "
                                f"Linux-modeled but system '{event.system}' is not Linux "
                                f"(detected: {os_cat}); the credential would not be emitted"
                            ),
                            suggestion="Target a Linux host for this spillage surface",
                        )
                    )

                # The credential is lost (but still ground-truthed) if the
                # surface's output format is not collected — phantom positive.
                sources = expected_sources_for_surface(spec.surface, os_category=os_cat)
                required_fmt = sources[0] if sources else None
                if required_fmt and required_fmt not in expanded_formats:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=field_path,
                            message=(
                                f"[{event.id}] Spillage surface '{spec.surface}' needs output "
                                f"format '{required_fmt}' but it is not in output.logs; the "
                                "credential would not be emitted"
                            ),
                            suggestion=f"Add '{required_fmt}' to output.logs",
                        )
                    )

                # An http_* surface needs a web_server-role host to receive the
                # request and write the access log; without one the credential is
                # lost but still ground-truthed — phantom positive.
                if spec.surface in HTTP_SURFACES and not has_web_server:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=field_path,
                            message=(
                                f"[{event.id}] Spillage surface '{spec.surface}' needs a host "
                                "with role 'web_server' to record the request, but none exists; "
                                "the credential would not be emitted"
                            ),
                            suggestion="Add a system with roles: [web_server] to the environment",
                        )
                    )
                elif spec.surface in HTTP_SURFACES:
                    compatible_targets = [
                        s for s in web_servers if choose_web_spillage_scheme(s, spec.scheme)
                    ]
                    if not compatible_targets:
                        scheme_text = spec.scheme or "auto-selected http/https"
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=field_path,
                                message=(
                                    f"[{event.id}] Spillage surface '{spec.surface}' needs a "
                                    f"web_server host compatible with scheme '{scheme_text}', "
                                    "but none exists; the credential would not be emitted"
                                ),
                                suggestion=(
                                    "Add a compatible service marker such as 'http', 'https', "
                                    "or both to a roles: [web_server] host"
                                ),
                            )
                        )

                # Non-interactive service accounts get no bash history, so a
                # shell_history spill for them would never land.
                if spec.surface == "shell_history" and (
                    is_noninteractive_bash_user(event.actor)
                    or (
                        mac_history
                        and (
                            event.actor == "root"
                            or event.actor in self.scenario.environment.service_accounts
                        )
                    )
                ):
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=field_path,
                            message=(
                                f"[{event.id}] Spillage surface 'shell_history' actor "
                                f"'{event.actor}' is a non-interactive service account with no "
                                "bash history; the credential would not be emitted"
                            ),
                            suggestion="Use an interactive user actor for shell_history spillage",
                        )
                    )

                if spec.family is not None and spec.family not in known_families:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=field_path,
                            message=(
                                f"[{event.id}] Unknown spillage family '{spec.family}' "
                                f"(known: {sorted(known_families)})"
                            ),
                            suggestion="Use a known family or add one to the secret_families overlay",
                        )
                    )

                if mac_history and spec.value is not None and not spec.value.isascii():
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=field_path,
                            message=f"[{event.id}] Mac shell_history requires the ASCII zsh_history profile",
                            suggestion="Use an ASCII invented value or another supported surface",
                        )
                    )
                if spec.value is not None:
                    try:
                        check_spillage_safety(spec.value, family=None)
                    except SpillageSafetyError as exc:
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=field_path,
                                message=f"[{event.id}] Unsafe spillage value: {exc}",
                                suggestion=(
                                    "Mark the value with a poison marker (e.g. "
                                    "EvidenceForgeFake) or use a vendor-published fake"
                                ),
                            )
                        )

    def _validate_adversarial_payload_events(self) -> None:
        """Validate adversarial_payload events: surface/OS fit, family↔surface, safety.

        Mirrors :meth:`_validate_spillage_events`, with one extra gate: a named
        family only models on the surfaces it declares, so a family/surface mismatch
        is rejected here rather than raising mid-generation.
        """
        if not self.scenario.storyline:
            return
        if not any(
            spec.type == "adversarial_payload"
            for ev in self.scenario.storyline
            for spec in ev.events
        ):
            return  # nothing to do — avoid importing the generator below

        from evidenceforge.config.payload_families import family_names, get_family
        from evidenceforge.generation.adversarial_payload import (
            HTTP_SURFACES,
            LINUX_ONLY_SURFACES,
            SURFACE_FORMATS,
            AdversarialPayloadSafetyError,
            check_payload_safety,
        )
        from evidenceforge.generation.spillage import (
            choose_web_spillage_scheme,
            web_server_supported_schemes,
        )

        known_families = family_names()
        expanded_formats = self._get_expanded_formats()
        # http_* surfaces leak into a web server's access log; one supporting a
        # compatible scheme must exist.
        web_servers = [
            s for s in self.scenario.environment.systems if web_server_supported_schemes(s)
        ]
        has_web_server = bool(web_servers)

        for idx, event in enumerate(self.scenario.storyline):
            system = self._get_system(event.system)
            os_cat = _get_os_category(system.os) if system else "unknown"
            for spec_idx, spec in enumerate(event.events):
                if spec.type != "adversarial_payload":
                    continue
                field_path = f"storyline.{idx}.events.{spec_idx}"

                # syslog_message is Linux-modeled; on any non-Linux host (Windows OR an
                # unknown OS such as macOS/BSD/Solaris) the payload would be ground-truthed
                # but never emitted — a phantom positive. The emitter only handles linux, so
                # gate on != "linux", not == "windows".
                if os_cat != "linux" and spec.surface in LINUX_ONLY_SURFACES:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=field_path,
                            message=(
                                f"[{event.id}] Adversarial payload surface '{spec.surface}' is "
                                f"Linux-modeled but system '{event.system}' is not Linux "
                                f"(detected: {os_cat}); the payload would not be emitted"
                            ),
                            suggestion="Target a Linux host for this payload surface",
                        )
                    )

                # The payload is lost (but still ground-truthed) if the surface's
                # output format is not collected — phantom positive.
                required_fmt = SURFACE_FORMATS.get(spec.surface)
                if required_fmt and required_fmt not in expanded_formats:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=field_path,
                            message=(
                                f"[{event.id}] Adversarial payload surface '{spec.surface}' needs "
                                f"output format '{required_fmt}' but it is not in output.logs; the "
                                "payload would not be emitted"
                            ),
                            suggestion=f"Add '{required_fmt}' to output.logs",
                        )
                    )

                # dns_qname renders ONLY to zeek_dns, a network-sensor log; a host keeps no
                # DNS log of its own, so without a sensor emitting Zeek nothing lands and the
                # payload would be ground-truthed but dropped — a phantom positive.
                if spec.surface == "dns_qname":
                    from evidenceforge.events.dispatcher import expand_formats

                    sensors = (
                        self.scenario.environment.network.sensors
                        if self.scenario.environment.network
                        else []
                    )
                    if not any("zeek_dns" in expand_formats(sn.log_formats) for sn in sensors):
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=field_path,
                                message=(
                                    f"[{event.id}] Adversarial payload surface 'dns_qname' needs a "
                                    "network sensor emitting Zeek (zeek_dns) to record the lookup, "
                                    "but none exists; the payload would not be emitted"
                                ),
                                suggestion=(
                                    "Add an environment.network sensor with log_formats "
                                    "including 'zeek'"
                                ),
                            )
                        )

                # An http_* surface needs a web_server-role host to record the request.
                if spec.surface in HTTP_SURFACES and not has_web_server:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=field_path,
                            message=(
                                f"[{event.id}] Adversarial payload surface '{spec.surface}' needs "
                                "a host with role 'web_server' to record the request, but none "
                                "exists; the payload would not be emitted"
                            ),
                            suggestion="Add a system with roles: [web_server] to the environment",
                        )
                    )
                elif spec.surface in HTTP_SURFACES:
                    # A web server exists, but it must serve the requested (or any
                    # auto-selectable) scheme, else the payload is labeled but never
                    # emitted — a phantom positive.
                    compatible_targets = [
                        s for s in web_servers if choose_web_spillage_scheme(s, spec.scheme)
                    ]
                    if not compatible_targets:
                        scheme_text = spec.scheme or "auto-selected http/https"
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=field_path,
                                message=(
                                    f"[{event.id}] Adversarial payload surface '{spec.surface}' "
                                    f"needs a web_server host compatible with scheme "
                                    f"'{scheme_text}', but none exists; the payload would not be "
                                    "emitted"
                                ),
                                suggestion=(
                                    "Add a compatible service marker such as 'http', 'https', "
                                    "or both to a roles: [web_server] host"
                                ),
                            )
                        )

                if spec.family is not None and spec.family not in known_families:
                    self.issues.append(
                        ValidationIssue(
                            severity="error",
                            field_path=field_path,
                            message=(
                                f"[{event.id}] Unknown adversarial payload family '{spec.family}' "
                                f"(known: {sorted(known_families)})"
                            ),
                            suggestion=(
                                "Use a known family or add one to the payload_families overlay"
                            ),
                        )
                    )
                elif spec.family is not None:
                    # A family only models on the surfaces it declares; a mismatch
                    # would raise AdversarialPayloadSafetyError mid-generation.
                    fam = get_family(spec.family) or {}
                    fam_surfaces = set(fam.get("surfaces") or ())
                    if spec.surface not in fam_surfaces:
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=field_path,
                                message=(
                                    f"[{event.id}] Adversarial payload family '{spec.family}' does "
                                    f"not model surface '{spec.surface}' "
                                    f"(declared: {sorted(fam_surfaces)})"
                                ),
                                suggestion=(
                                    "Choose a surface the family declares, or add it to the "
                                    "family's 'surfaces' in the payload_families overlay"
                                ),
                            )
                        )

                if spec.value is not None:
                    try:
                        check_payload_safety(spec.value, family=None, oob_hosts=self.oob_hosts)
                    except AdversarialPayloadSafetyError as exc:
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=field_path,
                                message=f"[{event.id}] Unsafe adversarial payload value: {exc}",
                                suggestion=(
                                    "Mark every line with a poison marker (e.g. EFORGE_TEST) and "
                                    "point any host at an RFC-reserved domain (e.g. .invalid)"
                                ),
                            )
                        )

    def _validate_storyline_linkability(self) -> None:
        """Check consecutive storyline events share a pivotable indicator.

        Suppressed when time gap > 4 hours (natural break). Remaining
        issues are info-level since the check is inherently fuzzy.
        """
        if not self.scenario.storyline or len(self.scenario.storyline) < 2:
            return

        _GAP_THRESHOLD_SECS = 4 * 3600  # 4 hours

        for idx in range(len(self.scenario.storyline) - 1):
            curr = self.scenario.storyline[idx]
            nxt = self.scenario.storyline[idx + 1]

            # Skip if large time gap (natural break)
            curr_secs = self._resolve_event_time(curr)
            nxt_secs = self._resolve_event_time(nxt)
            if (
                curr_secs is not None
                and nxt_secs is not None
                and (nxt_secs - curr_secs) > _GAP_THRESHOLD_SECS
            ):
                continue

            # Shared if same actor, same system, or overlapping IPs
            shared = False
            if curr.actor == nxt.actor:
                shared = True
            elif curr.system == nxt.system:
                shared = True
            else:
                # Check IP overlap from event specs
                curr_ips = self._extract_ips(curr)
                nxt_ips = self._extract_ips(nxt)
                curr_sys_ip = self._get_system_ip(curr.system)
                nxt_sys_ip = self._get_system_ip(nxt.system)
                all_curr = curr_ips | ({curr_sys_ip} if curr_sys_ip else set())
                all_nxt = nxt_ips | ({nxt_sys_ip} if nxt_sys_ip else set())
                if all_curr & all_nxt:
                    shared = True

            if not shared:
                self.issues.append(
                    ValidationIssue(
                        severity="info",
                        field_path=f"storyline.{idx}",
                        message=(
                            f"[{curr.id}] → [{nxt.id}] share no obvious "
                            f"pivot indicator (actor, system, or IP)"
                        ),
                        suggestion=(
                            "Ensure consecutive events share at least one "
                            "field a hunter could pivot on"
                        ),
                    )
                )

    def _extract_ips(self, event) -> set[str]:
        """Extract all IPs from a storyline event's typed event specs."""
        ips: set[str] = set()
        for spec in event.events:
            if hasattr(spec, "source_ip") and spec.source_ip:
                ips.add(spec.source_ip)
            if hasattr(spec, "dst_ip") and spec.dst_ip:
                ips.add(spec.dst_ip)
        return ips

    def _validate_account_creation_targets(self) -> None:
        """Reject account creation for identities that already exist."""
        from evidenceforge.generation.identity import IdentityDirectory

        initial_accounts = {
            name.casefold() for name in IdentityDirectory.from_scenario(self.scenario).sid_registry
        }
        initial_accounts.update(
            account.username.casefold() for account in self.scenario.environment.stale_accounts
        )
        claimed_accounts = set(initial_accounts)

        for section_name, events in (
            ("storyline", self.scenario.storyline or []),
            ("red_herrings", self.scenario.red_herrings),
        ):
            for event_index, event in enumerate(events):
                for spec_index, spec in enumerate(event.events):
                    if spec.type != "account_created":
                        continue
                    target = spec.target_username
                    target_key = target.casefold()
                    if target_key in claimed_accounts:
                        qualifier = (
                            "already exists in the effective identity directory"
                            if target_key in initial_accounts
                            else "is created more than once"
                        )
                        self.issues.append(
                            ValidationIssue(
                                severity="error",
                                field_path=(
                                    f"{section_name}.{event_index}.events."
                                    f"{spec_index}.target_username"
                                ),
                                message=f"Account creation target '{target}' {qualifier}",
                                suggestion=(
                                    "Use a new target_username for the created account. "
                                    "Delete-and-recreate identity lifecycles are not currently "
                                    "supported."
                                ),
                            )
                        )
                        continue
                    claimed_accounts.add(target_key)

    def _validate_storyline_causal_order(self) -> None:
        """Check causal ordering of storyline event types.

        Verifies that events requiring prior state (e.g., process execution
        requires a prior logon) are correctly ordered. Only checks events
        with valid actor/system references.
        """
        if not self.scenario.storyline:
            return

        valid_actors = self.usernames | BUILTIN_ACCOUNTS | self.service_accounts

        # Parse grace period
        from evidenceforge.utils.time import parse_duration

        try:
            grace_td = parse_duration(self.scenario.logon_grace_period)
            grace_seconds = grace_td.total_seconds()
        except (ValueError, TypeError):
            grace_seconds = 1800  # fallback 30 minutes

        # Track logons per (actor, system) pair
        _LOGON_TYPES = {"logon", "ssh_session", "rdp_session"}
        logons: dict[tuple[str, str], int] = {}  # (actor, system) → first idx
        created_accounts: set[str] = set()
        unowned_logoffs = self._validate_storyline_logoff_owners(valid_actors)

        for idx, event in enumerate(self.scenario.storyline):
            actor = event.actor
            system = event.system

            # Skip events with invalid references (other validators handle those)
            if actor not in valid_actors or system not in self.hostnames:
                continue

            has_logon = False
            has_process = False
            has_logoff = False

            for spec in event.events:
                event_type = spec.type

                if event_type in _LOGON_TYPES:
                    key = (actor, system)
                    if key not in logons:
                        logons[key] = idx
                    has_logon = True
                elif event_type == "process":
                    has_process = True
                elif event_type == "logoff":
                    has_logoff = True

                elif event_type == "account_created":
                    target = getattr(spec, "target_username", None)
                    if target:
                        created_accounts.add(target)

                elif event_type == "account_deleted":
                    target = getattr(spec, "target_username", None)
                    if target and target not in created_accounts:
                        self.issues.append(
                            ValidationIssue(
                                severity="warning",
                                field_path=f"storyline.{idx}",
                                message=(
                                    f"[{event.id}] Account deletion for "
                                    f"'{target}' with no prior "
                                    f"account_created event"
                                ),
                                suggestion=(
                                    "Add an account_created event before "
                                    "deleting this account, or this may be "
                                    "an existing account deletion"
                                ),
                            )
                        )

            # Check process/logoff after processing all specs in this event
            key = (actor, system)
            skip_actor = actor in BUILTIN_ACCOUNTS or actor in self.service_accounts

            # Suppress logon warnings within the grace period
            event_secs = self._resolve_event_time(event)
            in_grace = event_secs is not None and event_secs < grace_seconds

            if (
                has_process
                and not has_logon
                and key not in logons
                and not skip_actor
                and not in_grace
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"storyline.{idx}",
                        message=(
                            f"[{event.id}] Process event for '{actor}' on "
                            f"'{system}' with no prior logon"
                        ),
                        suggestion=(
                            "Add a logon/ssh_session/rdp_session event before this process event"
                        ),
                    )
                )

            if (
                has_logoff
                and idx not in unowned_logoffs
                and not has_logon
                and key not in logons
                and not skip_actor
                and not in_grace
            ):
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"storyline.{idx}",
                        message=(
                            f"[{event.id}] Logoff for '{actor}' on '{system}' with no prior logon"
                        ),
                        suggestion=("Add a logon event before this logoff event"),
                    )
                )

    def _validate_storyline_logoff_owners(self, valid_actors: set[str]) -> set[int]:
        """Reject explicit logoffs that no earlier storyline action can own.

        At generation time an explicit ``logoff`` closes only a session that an
        earlier storyline action recorded for the same actor and system: a paired
        ``logon``/``ssh_session``/``rdp_session`` or a session a storyline process
        opened. Baseline, warm-up and other pre-existing sessions are never
        closed, so a logoff with no earlier storyline action for its actor/system
        cannot execute and would abort generation. The ``logon_grace_period`` does
        not apply: it only covers processes that may run in an assumed session.

        Any earlier non-logoff action for the pair is treated as a possible owner,
        so this check reports only logoffs that are certain to fail.

        Args:
            valid_actors: Actor names whose references are otherwise valid.

        Returns:
            Storyline indexes reported here, so weaker warnings can skip them.
        """
        storyline = self.scenario.storyline or []
        hostnames = {hostname.casefold() for hostname in self.hostnames}
        actors = {actor.casefold() for actor in valid_actors}
        # (actor, system) -> ordering keys of events that can open a session.
        owners: dict[tuple[str, str], list[tuple[float | None, int]]] = {}
        for idx, event in enumerate(storyline):
            if event.actor.casefold() not in actors or event.system.casefold() not in hostnames:
                continue
            if any(spec.type != "logoff" for spec in event.events):
                key = (event.actor.casefold(), event.system.casefold())
                owners.setdefault(key, []).append((self._resolve_event_time(event), idx))

        def _precedes(
            candidate: tuple[float | None, int], logoff: tuple[float | None, int]
        ) -> bool:
            candidate_secs, candidate_idx = candidate
            logoff_secs, logoff_idx = logoff
            if candidate_secs is None or logoff_secs is None:
                return candidate_idx < logoff_idx
            return (candidate_secs, candidate_idx) < (logoff_secs, logoff_idx)

        reported: set[int] = set()
        for idx, event in enumerate(storyline):
            if event.actor.casefold() not in actors or event.system.casefold() not in hostnames:
                continue
            for spec_index, spec in enumerate(event.events):
                if spec.type != "logoff":
                    continue
                if any(prior.type != "logoff" for prior in event.events[:spec_index]):
                    continue
                key = (event.actor.casefold(), event.system.casefold())
                position = (self._resolve_event_time(event), idx)
                if any(
                    _precedes(candidate, position)
                    for candidate in owners.get(key, [])
                    if candidate[1] != idx
                ):
                    continue
                reported.add(idx)
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"storyline.{idx}.events.{spec_index}",
                        message=(
                            f"[{event.id}] Logoff for '{event.actor}' on '{event.system}' has "
                            "no earlier storyline session to close; explicit logoffs never "
                            "close baseline, warm-up or other pre-existing sessions, so "
                            "generation would fail with no_matching_session"
                        ),
                        suggestion=(
                            "Add an earlier storyline logon, ssh_session or rdp_session for "
                            "this actor and system (an absolute time inside time_window.warmup "
                            "models a pre-window session), or remove this logoff"
                        ),
                    )
                )
        return reported

    def _validate_storyline_event_ids(self) -> None:
        """Check that all storyline events have unique IDs."""
        if not self.scenario.storyline:
            return

        seen_ids: dict[str, int] = {}
        for idx, event in enumerate(self.scenario.storyline):
            if event.id in seen_ids:
                self.issues.append(
                    ValidationIssue(
                        severity="error",
                        field_path=f"storyline.{idx}.id",
                        message=(
                            f"Duplicate event ID '{event.id}' "
                            f"(first seen at storyline.{seen_ids[event.id]})"
                        ),
                        suggestion="Each storyline event must have a unique ID",
                    )
                )
            else:
                seen_ids[event.id] = idx

    def _resolve_event_time(self, event) -> float | None:
        """Resolve a storyline event time to seconds from window start.

        Returns:
            Seconds from time_window.start, or None if unparseable.
        """
        from evidenceforge.utils.time import parse_duration

        time_str = event.time
        if time_str.startswith("+"):
            try:
                td = parse_duration(time_str[1:])
                return td.total_seconds()
            except (ValueError, TypeError):
                return None
        # Absolute ISO 8601
        try:
            from datetime import datetime

            dt = datetime.fromisoformat(time_str.replace("Z", "+00:00"))
            start = self.scenario.time_window.start
            if start.tzinfo is None:
                start = start.replace(tzinfo=UTC)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return (dt - start).total_seconds()
        except (ValueError, TypeError):
            return None

    def _time_window_seconds(self) -> float | None:
        """Return configured generation window length in seconds, if resolvable."""
        from evidenceforge.utils.time import parse_duration

        if self.scenario.time_window.duration:
            try:
                return parse_duration(self.scenario.time_window.duration).total_seconds()
            except (ValueError, TypeError):
                return None
        if self.scenario.time_window.end:
            start = self.scenario.time_window.start
            end = self.scenario.time_window.end
            if start.tzinfo is None:
                start = start.replace(tzinfo=UTC)
            if end.tzinfo is None:
                end = end.replace(tzinfo=UTC)
            return (end - start).total_seconds()
        return None

    def _validate_storyline_time_window(self) -> None:
        """Warn when storyline steps are scheduled outside the generation window."""
        if not self.scenario.storyline:
            return

        window_seconds = self._time_window_seconds()
        if window_seconds is None:
            return

        for idx, event in enumerate(self.scenario.storyline):
            event_seconds = self._resolve_event_time(event)
            if event_seconds is None:
                continue
            if event_seconds < 0 or event_seconds > window_seconds:
                window_label = (
                    self.scenario.time_window.duration
                    if self.scenario.time_window.duration
                    else self.scenario.time_window.end
                )
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"storyline.{idx}.time",
                        message=(
                            f"Storyline event time '{event.time}' falls outside "
                            f"the configured time_window ({window_label})"
                        ),
                        suggestion=(
                            "Extend time_window so baseline and all storyline evidence share "
                            "the same collection horizon, or move the storyline step inside it."
                        ),
                    )
                )

    def _validate_implied_executable_creations(self) -> None:
        """Note storyline executables that will receive an implied creation.

        An executable that is not installed (system path, catalogued application or
        binary) and that no earlier step writes (download, redirect, copy, transfer)
        is created by its launching parent just before it runs. Authors who want a
        modeled delivery (dropper, download, SMB or SCP transfer) can add that step.
        """
        from evidenceforge.generation.activity.executable_provenance import (
            executable_preexists,
        )
        from evidenceforge.generation.activity.helpers import _get_os_category
        from evidenceforge.generation.engine.storyline import StorylineMixin
        from evidenceforge.generation.engine.storyline_helpers.process import (
            _normalize_storyline_process_image,
        )

        systems = {
            system.hostname.casefold(): system for system in self.scenario.environment.systems
        }
        for section_name, steps in (
            ("storyline", self.scenario.storyline or []),
            ("red_herrings", self.scenario.red_herrings or []),
        ):
            created: set[tuple[str, str]] = set()

            def key(hostname: str, path: str, os_category: str) -> tuple[str, str]:
                if os_category == "windows":
                    return hostname.casefold(), path.replace("/", "\\").casefold()
                return hostname.casefold(), path

            for step_index, step in enumerate(steps):
                system = systems.get(str(getattr(step, "system", "") or "").casefold())
                if system is None:
                    continue
                os_category = _get_os_category(system.os)
                for spec_index, spec in enumerate(step.events):
                    if spec.type != "process":
                        continue
                    command_line = spec.command_line or spec.process_name
                    try:
                        image = _normalize_storyline_process_image(
                            spec.process_name, os_category, username=str(step.actor or "")
                        )
                    except ValueError:
                        image = spec.process_name
                    image_key = key(system.hostname, image, os_category)
                    if image_key not in created and not executable_preexists(
                        image, os_category, str(step.actor or "")
                    ):
                        created.add(image_key)
                        self.issues.append(
                            ValidationIssue(
                                severity="info",
                                field_path=f"{section_name}.{step_index}.events.{spec_index}",
                                message=(
                                    f"'{image}' is not installed and no earlier step writes it; "
                                    "generation adds one implied creation by its launching "
                                    "parent just before it runs."
                                ),
                                suggestion=(
                                    "Add an earlier download, copy or transfer step if the "
                                    "delivery itself is part of the narrative."
                                ),
                            )
                        )
                    output_file = StorylineMixin._extract_output_file(command_line, os_category)
                    if output_file:
                        created.add(key(system.hostname, output_file, os_category))
                    scp = StorylineMixin._extract_scp_destination(command_line, os_category)
                    if scp is not None:
                        target_host, target_path, _user = scp
                        created.add((target_host.casefold(), target_path))

    def _validate_expansion_redundancy(self) -> None:
        """Warn when scenario manually specifies events the causal expansion engine auto-generates.

        Detects patterns where authors have manually specified prerequisite events
        (DNS queries, Kerberos TGT/TGS) that the causal expansion engine would
        auto-generate, creating potential duplicates.
        """
        if not self.scenario.storyline:
            return

        for step_idx, step in enumerate(self.scenario.storyline):
            event_types = [e.type for e in step.events]

            # Check for manual DNS + connection to same destination
            has_connection = False
            connection_dst_ips = set()
            has_dns_connection = False

            for event in step.events:
                if event.type == "connection":
                    if event.dst_port == 53:
                        has_dns_connection = True
                    else:
                        has_connection = True
                        connection_dst_ips.add(getattr(event, "dst_ip", None))

            if has_dns_connection and has_connection:
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"storyline.{step_idx}.events",
                        message=(
                            "Storyline step contains both a DNS query (port 53 connection) "
                            "and a TCP connection. The causal expansion engine auto-generates "
                            "DNS lookups before TCP connections."
                        ),
                        suggestion=(
                            "Remove the manual DNS connection unless it is part of the "
                            "attack narrative (e.g., DNS tunneling). The engine will "
                            "auto-generate DNS evidence for the TCP connection."
                        ),
                    )
                )

            # Check for manual Kerberos events alongside logon
            has_logon = "logon" in event_types
            has_kerberos = any(
                t in event_types for t in ("kerberos_tgt", "kerberos_service_ticket")
            )

            if has_logon and has_kerberos:
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"storyline.{step_idx}.events",
                        message=(
                            "Storyline step contains both a logon event and explicit "
                            "Kerberos TGT/TGS events. The causal expansion engine "
                            "auto-generates Kerberos events for domain logons."
                        ),
                        suggestion=(
                            "Remove the manual Kerberos events unless they are part of "
                            "the attack narrative (e.g., golden ticket forging). The "
                            "engine will auto-generate Kerberos evidence for the logon."
                        ),
                    )
                )

            # Check for RDP decomposition (rdp_session + separate connection/logon)
            has_rdp = "rdp_session" in event_types
            has_rdp_connection = any(
                e.type == "connection" and getattr(e, "dst_port", 0) == 3389 for e in step.events
            )
            has_rdp_logon = any(
                e.type == "logon" and getattr(e, "logon_type", 0) == 10 for e in step.events
            )

            if has_rdp and (has_rdp_connection or has_rdp_logon):
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"storyline.{step_idx}.events",
                        message=(
                            "Storyline step contains an rdp_session event alongside "
                            "a separate port 3389 connection or type 10 logon. "
                            "The rdp_session event already generates both."
                        ),
                        suggestion=(
                            "Use either rdp_session (which auto-generates connection + logon) "
                            "or manually specify the connection and logon separately, not both."
                        ),
                    )
                )

    def _validate_process_network_pairing(self) -> None:
        """Warn when process commands contain URLs without sibling connection events.

        A process event whose command line references a domain (e.g.,
        Invoke-WebRequest -Uri 'https://cdn-assets-update.com/...') should
        be accompanied by a connection event with ``hostname`` set so that
        DNS, SSL, and proxy logs are generated for that domain.
        """
        from evidenceforge.validation.url_extractor import extract_hostnames_from_command

        for step_idx, entry in enumerate(self.scenario.storyline):
            process_domains: set[str] = set()
            connection_hostnames: set[str] = set()
            for event in entry.events:
                if (
                    event.type == "process"
                    and getattr(event, "outcome", "success") == "success"
                    and getattr(event, "command_line", None)
                ):
                    process_domains |= extract_hostnames_from_command(event.command_line)
                if event.type == "connection" and getattr(event, "hostname", None):
                    connection_hostnames.add(event.hostname.lower())
            missing = process_domains - connection_hostnames
            for domain in sorted(missing):
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"storyline.{step_idx}.events",
                        message=(
                            f"Process command references '{domain}' but no sibling "
                            f"connection event has hostname: {domain}"
                        ),
                        suggestion=(
                            "Add a connection event with hostname set to ensure "
                            "the domain appears in DNS, SSL, HTTP, and proxy logs."
                        ),
                    )
                )

    def _sort_issues(self) -> None:
        """Sort issues by storyline index, with non-storyline issues first."""
        import re

        def sort_key(issue: ValidationIssue) -> tuple[int, int, str]:
            match = re.match(r"storyline\.(\d+)", issue.field_path)
            if match:
                return (1, int(match.group(1)), issue.field_path)
            return (0, 0, issue.field_path)

        self.issues.sort(key=sort_key)

    def _validate_firewall_config(self) -> None:
        """Validate firewall-specific configuration on network sensors."""
        if not self.scenario.environment.network or not self.scenario.environment.network.sensors:
            return

        import ipaddress

        segment_names = {seg.name for seg in self.scenario.environment.network.segments}
        # Special keywords accepted in policy src/dst
        _SPECIAL_KEYWORDS = {"external", "any"}

        for idx, sensor in enumerate(self.scenario.environment.network.sensors):
            prefix = f"environment.network.sensors.{idx}"

            # Firewall without cisco_asa
            if sensor.type == "firewall" and "cisco_asa" not in sensor.log_formats:
                self.issues.append(
                    ValidationIssue(
                        severity="info",
                        field_path=f"{prefix}.log_formats",
                        message=(
                            f"Firewall sensor '{sensor.name}' does not include "
                            f"'cisco_asa' in log_formats"
                        ),
                        suggestion="Add 'cisco_asa' to log_formats to generate firewall logs",
                    )
                )

            # Non-firewall with NAT rules
            if sensor.type != "firewall" and sensor.nat_rules:
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"{prefix}.nat_rules",
                        message=(
                            f"Sensor '{sensor.name}' (type={sensor.type}) has "
                            f"nat_rules but only firewall-type sensors support NAT"
                        ),
                        suggestion="Set type to 'firewall' or remove nat_rules",
                    )
                )

            # Non-firewall with policy
            if sensor.type != "firewall" and sensor.policy:
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        field_path=f"{prefix}.policy",
                        message=(
                            f"Sensor '{sensor.name}' (type={sensor.type}) has "
                            f"firewall policy rules but is not type 'firewall'"
                        ),
                        suggestion="Set type to 'firewall' or remove the policy",
                    )
                )

            # Validate interface mapping keys
            for iface_key in sensor.interfaces:
                if iface_key == "_default":
                    continue
                if iface_key not in segment_names:
                    self.issues.append(
                        ValidationIssue(
                            severity="warning",
                            field_path=f"{prefix}.interfaces.{iface_key}",
                            message=(
                                f"Interface mapping key '{iface_key}' does not "
                                f"match any defined network segment"
                            ),
                            suggestion=(f"Use one of: {', '.join(sorted(segment_names))}"),
                        )
                    )

            # Validate policy rule src/dst references
            for rule_idx, rule in enumerate(sensor.policy):
                for field_name in ("src", "dst"):
                    value = getattr(rule, field_name)
                    if value in _SPECIAL_KEYWORDS:
                        continue
                    if value in segment_names:
                        continue
                    # Check if it's a valid IP or CIDR
                    try:
                        ipaddress.ip_address(value)
                        continue
                    except ValueError:
                        pass
                    try:
                        ipaddress.ip_network(value, strict=False)
                        continue
                    except ValueError:
                        pass
                    self.issues.append(
                        ValidationIssue(
                            severity="warning",
                            field_path=(f"{prefix}.policy.{rule_idx}.{field_name}"),
                            message=(
                                f"Policy rule {field_name} '{value}' is not a "
                                f"known segment name, IP, or CIDR"
                            ),
                            suggestion=(
                                f"Use a segment name ({', '.join(sorted(segment_names))}), "
                                f"'external', 'any', an IP, or CIDR"
                            ),
                        )
                    )

            # Validate NAT rules
            for nat_idx, nat_rule in enumerate(sensor.nat_rules):
                # Warn if NAT rules on sensor without cisco_asa
                if "cisco_asa" not in sensor.log_formats:
                    self.issues.append(
                        ValidationIssue(
                            severity="warning",
                            field_path=f"{prefix}.nat_rules.{nat_idx}",
                            message=(
                                f"Sensor '{sensor.name}' has NAT rules but "
                                f"cisco_asa not in log_formats"
                            ),
                            suggestion="Add 'cisco_asa' to log_formats to emit NAT records",
                        )
                    )
                    break  # Only warn once per sensor

                # Validate src segment references
                for src_entry in nat_rule.src:
                    if src_entry in segment_names:
                        continue
                    try:
                        ipaddress.ip_address(src_entry)
                        continue
                    except ValueError:
                        pass
                    try:
                        ipaddress.ip_network(src_entry, strict=False)
                        continue
                    except ValueError:
                        pass
                    self.issues.append(
                        ValidationIssue(
                            severity="warning",
                            field_path=f"{prefix}.nat_rules.{nat_idx}.src",
                            message=(
                                f"NAT rule src '{src_entry}' references "
                                f"nonexistent segment or invalid IP/CIDR"
                            ),
                            suggestion=(
                                f"Use a segment name ({', '.join(sorted(segment_names))}), "
                                f"an IP, or CIDR"
                            ),
                        )
                    )

                # Static NAT: warn if real_ip is missing
                if nat_rule.type == "static" and not nat_rule.real_ip:
                    self.issues.append(
                        ValidationIssue(
                            severity="warning",
                            field_path=f"{prefix}.nat_rules.{nat_idx}.real_ip",
                            message=(
                                "Static NAT rule missing real_ip — "
                                "cannot determine which host to translate"
                            ),
                            suggestion="Set real_ip to the internal IP of the server",
                        )
                    )

        # Validate public_cidrs: warn if VIPs fall outside declared ranges
        network = self.scenario.environment.network
        if network and network.public_cidrs:
            public_nets = []
            for cidr_str in network.public_cidrs:
                try:
                    public_nets.append(ipaddress.ip_network(cidr_str, strict=False))
                except ValueError:
                    pass
            if public_nets:
                for sensor in network.sensors:
                    if sensor.type != "firewall":
                        continue
                    for nat_rule in sensor.nat_rules:
                        if nat_rule.type == "static" and nat_rule.mapped_ip:
                            try:
                                vip = ipaddress.ip_address(nat_rule.mapped_ip)
                                if not any(vip in net for net in public_nets):
                                    self.issues.append(
                                        ValidationIssue(
                                            severity="warning",
                                            field_path="environment.network.public_cidrs",
                                            message=(
                                                f"Static NAT VIP {nat_rule.mapped_ip} "
                                                f"falls outside declared public_cidrs"
                                            ),
                                            suggestion=(
                                                "Add the VIP's CIDR to public_cidrs or "
                                                "adjust the NAT rule's mapped_ip"
                                            ),
                                        )
                                    )
                            except ValueError:
                                pass
