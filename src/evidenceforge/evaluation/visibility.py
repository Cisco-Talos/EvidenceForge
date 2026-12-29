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

"""Visibility model for cross-source coherence evaluation.

Determines which log formats each system should produce (based on OS)
and which network sensors observe traffic between systems.
"""

from evidenceforge.events.source_catalog import DEFAULT_SOURCE_CATALOG, SourceOwnerKind
from evidenceforge.generation.network_visibility import NetworkVisibilityEngine
from evidenceforge.generation.source_deployment_compiler import (
    SourceDeploymentCompilationError,
    compile_scenario_source_deployment,
)
from evidenceforge.models.scenario import Scenario, System
from evidenceforge.utils.platforms import platform_for_os
from evidenceforge.utils.time import resolve_time_window

# Web server service patterns
_WEB_SERVICE_PATTERNS = ["http", "iis", "nginx", "apache", "web"]


def _get_os_category(os_string: str) -> str:
    """Detect OS category from OS string."""
    return platform_for_os(os_string)


def _has_web_service(system: System) -> bool:
    """Check if a system serves web_access logs.

    Requires both a web-service process (nginx/apache/iis/httpd) AND a
    web_server role.  Application servers that run nginx as an upstream
    reverse-proxy backend emit no customer-facing web_access log.
    """
    has_web_role = "web_server" in (system.roles or [])
    has_web_svc = any(
        any(p in svc.lower() for p in _WEB_SERVICE_PATTERNS) for svc in system.services
    )
    return has_web_role and has_web_svc


class VisibilityModel:
    """Maps systems to expected log formats based on OS and network topology."""

    def __init__(self, scenario: Scenario, enabled_formats: set[str] | None = None):
        selections = (
            enabled_formats
            if enabled_formats is not None
            else (item["format"] for item in scenario.output.logs)
        )
        enabled_formats = set(DEFAULT_SOURCE_CATALOG.expand(selections))
        self._enabled = enabled_formats
        self._systems = {s.hostname: s for s in scenario.environment.systems}
        self._os_map: dict[str, str] = {}
        self._host_formats: dict[str, set[str]] = {}
        # Map FQDN variants back to bare hostname for lookups
        self._fqdn_to_bare: dict[str, str] = {}
        self.deployment_verified = True
        deployed_formats: dict[str, set[str]] = {}
        try:
            deployment = compile_scenario_source_deployment(
                scenario, emitter_formats=enabled_formats, for_evaluation=True
            ).deployment
        except SourceDeploymentCompilationError:
            # Legacy evaluation inputs may omit sensor topology. Report catalog
            # eligibility explicitly as unverified rather than inventing policy.
            self.deployment_verified = False
        else:
            start, end = resolve_time_window(scenario.time_window)
            for source in deployment:
                if not source.policy.enabled:
                    continue
                if not any(
                    (window.end is None or start < window.end)
                    and (window.start is None or window.start < end)
                    for window in source.policy.windows
                ):
                    continue
                for source_format in source.formats:
                    descriptor = DEFAULT_SOURCE_CATALOG.descriptor(source_format)
                    if (
                        descriptor.owner is SourceOwnerKind.HOST
                        and source.policy.capabilities & descriptor.capabilities
                        and source.policy.missingness_for(source_format) < 1.0
                    ):
                        deployed_formats.setdefault(source.identity.hostname.casefold(), set()).add(
                            source_format
                        )

        # Detect domain from scenario (same logic as generator)
        domain = getattr(scenario.environment, "domain", None)
        if not domain and scenario.environment.users:
            email = scenario.environment.users[0].email
            if email and "@" in email:
                domain = email.split("@", 1)[1]

        # Build per-host format expectations
        for system in scenario.environment.systems:
            os_cat = _get_os_category(system.os)
            self._os_map[system.hostname] = os_cat
            # Register lowercased bare hostname for case-insensitive lookups
            bare_lower = system.hostname.lower()
            if bare_lower != system.hostname:
                self._os_map[bare_lower] = os_cat
                self._fqdn_to_bare[bare_lower] = system.hostname

            # Also register FQDN variant
            if domain:
                fqdn = f"{system.hostname}.{domain}"
                self._os_map[fqdn] = os_cat
                self._fqdn_to_bare[fqdn] = system.hostname
                self._fqdn_to_bare[fqdn.lower()] = system.hostname
                self._systems[fqdn] = system

            formats = (
                deployed_formats.get(system.hostname.casefold(), set())
                if self.deployment_verified
                else {
                    name
                    for name in enabled_formats
                    if DEFAULT_SOURCE_CATALOG.descriptor(name).applies_to_host(
                        os_cat, system.roles or ()
                    )
                }
            )
            if not _has_web_service(system):
                formats = formats - {"web_access"}

            # Only include formats that are actually enabled in the scenario
            resolved_formats = formats & enabled_formats
            self._host_formats[system.hostname] = resolved_formats
            if domain:
                self._host_formats[f"{system.hostname}.{domain}"] = resolved_formats

        # Network visibility engine
        self._network_engine = NetworkVisibilityEngine(
            network_config=scenario.environment.network,
            systems=scenario.environment.systems,
        )

    def resolve_hostname(self, hostname: str) -> str | None:
        """Resolve any hostname variant to the canonical bare hostname.

        Handles FQDN, bare hostname, and case-insensitive matching.
        Returns None if hostname is not recognized.
        """
        # Direct match (bare or FQDN)
        if hostname in self._systems:
            return self._fqdn_to_bare.get(hostname, hostname)
        # Case-insensitive / FQDN-to-bare via pre-built mappings
        lower = hostname.lower()
        if lower in self._fqdn_to_bare:
            return self._fqdn_to_bare[lower]
        return None

    def get_expected_formats(self, hostname: str) -> set[str]:
        """Get expected host-level log formats for a system."""
        result = self._host_formats.get(hostname)
        if result is not None:
            return result
        resolved = self.resolve_hostname(hostname)
        return self._host_formats.get(resolved, set()) if resolved else set()

    def get_expected_format_groups(
        self,
        hostname: str,
        event_types: list[str],
        event_details: list[dict] | None = None,
    ) -> list[tuple[str, set[str]]]:
        """Get format groups applicable to a storyline event on this host.

        Returns a list of (group_name, formats) tuples. The event should appear
        in at least one format from each applicable group.

        Groups:
          - host_local: formats installed on the host (windows_event_security,
            syslog, bash_history, ecar)
          - network: sensor-based network formats (zeek_*, snort, web_access,
            proxy_access)

        Event type determines which groups apply:
          - connection → host_local + network
          - ssh_session, rdp_session → host_local only (syslog/windows logs)
          - All other types → host_local only
        """
        host_formats = self._host_formats.get(hostname)
        if host_formats is None:
            resolved = self.resolve_hostname(hostname)
            host_formats = self._host_formats.get(resolved, set()) if resolved else set()
        if not host_formats:
            return []

        host_local_formats = {
            "windows_event_security",
            "windows_event_sysmon",
            "syslog",
            "bash_history",
            "zsh_history",
            "ecar",
        }
        host_local = host_formats & host_local_formats
        policy_refusals = [
            detail for detail in event_details or () if detail.get("outcome") == "policy_refused"
        ]
        if (
            policy_refusals
            and len(policy_refusals) == len(event_details or ())
            and event_types == ["process"]
        ):
            host_local = set()
        transport_types = {
            "connection",
            "ssh_session",
            "rdp_session",
            "dhcp_lease",
            "port_scan",
            "beacon",
            "dns_query",
            "web_scan",
            "dga_queries",
            "dns_tunnel",
        }
        protocol_groups: dict[str, tuple[set[str], set[str]]] = {
            "dns": (
                {"dns_query", "dga_queries", "dns_tunnel"},
                {"zeek_dns"},
            ),
            "dhcp": ({"dhcp_lease"}, {"zeek_dhcp"}),
            "http": (
                {"web_scan"},
                {"zeek_http", "web_access", "proxy_access"},
            ),
            "smtp": (
                {"email_message"},
                {"zeek_smtp", "email_artifacts", "zeek_conn", "zeek_ssl"},
            ),
            "mailbox": (
                {"email_read"},
                {"zeek_conn", "zeek_ssl", "proxy_access"},
            ),
        }

        groups: list[tuple[str, set[str]]] = []
        if policy_refusals and "macos_unified_log" in host_formats:
            groups.append(("app_policy_refusal", {"macos_unified_log"}))
        if host_local:
            groups.append(("host_local", host_local))
        event_type_set = set(event_types)
        if transport_types & event_type_set:
            transport = {"zeek_conn", "snort_alert", "cisco_asa"} & self._enabled
            if transport:
                groups.append(("network_transport", transport))
        for group_name, (applicable_types, formats) in protocol_groups.items():
            enabled_formats = formats & self._enabled
            if applicable_types & event_type_set and enabled_formats:
                groups.append((group_name, enabled_formats))

        details = event_details or []
        services = {str(detail.get("service") or "").lower() for detail in details}
        if services & {"http", "https"}:
            http_formats = {"zeek_http", "web_access", "proxy_access"} & self._enabled
            if http_formats:
                groups.append(("http", http_formats))
        if services & {"ssl", "https", "tls"}:
            tls_formats = {"zeek_ssl", "zeek_x509", "zeek_ocsp", "zeek_files"} & self._enabled
            if tls_formats:
                groups.append(("tls", tls_formats))
        if services & {"ntp"}:
            ntp_formats = {"zeek_ntp"} & self._enabled
            if ntp_formats:
                groups.append(("ntp", ntp_formats))

        return groups

    def resolve_endpoint_ip(self, address: str) -> str:
        """Return the modeled endpoint address behind a static translation."""
        return self._network_engine.resolve_endpoint_ip(address)

    def get_network_formats(self, src_ip: str, dst_ip: str) -> set[str]:
        """Get network log formats that should observe a connection."""
        formats = self._network_engine.get_log_formats_for_connection(src_ip, dst_ip)
        return formats & self._enabled

    def get_os_category(self, hostname: str) -> str:
        """Get OS category for a hostname (supports bare and FQDN)."""
        result = self._os_map.get(hostname)
        if result:
            return result
        # Try case-insensitive
        return self._os_map.get(hostname.lower(), "unknown")

    def get_system(self, hostname: str) -> System | None:
        """Get System object by hostname."""
        return self._systems.get(hostname)

    @property
    def hostnames(self) -> set[str]:
        """All known hostnames."""
        return set(self._systems.keys())
