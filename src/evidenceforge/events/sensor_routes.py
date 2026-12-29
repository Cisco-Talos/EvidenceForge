# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Declarative mapping between configured sensor sources and bundle directories.

This module describes identity and storage only. Generation and evaluation
independently decide which of these captures can observe an occurrence.
"""

from collections import Counter
from collections.abc import Sequence

from evidenceforge.events.collection_policy import sensor_source_hostname
from evidenceforge.models.scenario import NetworkSensor
from evidenceforge.source_families import FORMAT_FAMILIES
from evidenceforge.utils.paths import sanitize_path_component

# Safe components are ASCII, so the character and byte counts agree.
_MAX_COMPONENT_BYTES = 255
_CAPTURE_PREFIX = "capture-"
_FAMILY = {
    "network": FORMAT_FAMILIES["zeek_conn"],
    "ids": FORMAT_FAMILIES["snort_alert"],
    "firewall": FORMAT_FAMILIES["cisco_asa"],
}


def sensor_id(sensor: NetworkSensor) -> str:
    """Return the canonical deployment identity for a network declaration."""
    return f"{_FAMILY[sensor.type]}:{sensor.name.strip().casefold()}"


def appliance(sensor: NetworkSensor) -> str:
    """Return the physical host, falling back to the logical name."""
    return (
        sensor_source_hostname(sensor.hostname, sensor.name)
        if (sensor.hostname or sensor.name).strip()
        else ""
    )


class SensorRoutes:
    """Index the full inventory before output selection or policy filtering."""

    def __init__(self, sensors: Sequence[NetworkSensor], *, for_evaluation: bool = False) -> None:
        hosts = Counter(appliance(s) for s in sensors)
        families = Counter((appliance(s), s.type) for s in sensors)
        self.by_source: dict[str, NetworkSensor] = {}
        self.by_name: dict[str, NetworkSensor] = {}
        self.unique_hosts: dict[str, NetworkSensor] = {}
        self.by_key: dict[str, NetworkSensor] = {}
        self.keys: dict[str, str] = {}
        self.directories: dict[str, tuple[str, ...]] = {}
        self.paths: dict[tuple[str, tuple[str, ...]], str] = {}
        self.errors: dict[int, str] = {}
        self.shared = any(count > 1 for count in hosts.values())
        for index, sensor in enumerate(sensors):
            name = sensor.name.strip().casefold()
            host = appliance(sensor)
            source = sensor_id(sensor)
            family = _FAMILY[sensor.type]
            split = families[host, sensor.type] > 1
            directory = (host, _CAPTURE_PREFIX + name) if split else (host,)
            # Historical deployments permitted the same label in different
            # families. Readers resolve them by exact ID, never by bare label.
            if source in self.by_source or (not for_evaluation and name in self.by_name):
                self.errors[index] = f"Duplicate sensor name {sensor.name!r} (case insensitive)"
            elif not for_evaluation and (
                not sanitize_path_component(name) or not sanitize_path_component(host)
            ):
                self.errors[index] = f"Unsafe sensor name or hostname for {sensor.name!r}"
            elif not for_evaluation and len(host) > _MAX_COMPONENT_BYTES:
                self.errors[index] = f"Sensor hostname exceeds {_MAX_COMPONENT_BYTES} bytes"
            elif not for_evaluation and split and len(directory[-1]) > _MAX_COMPONENT_BYTES:
                self.errors[index] = (
                    f"Shared capture name exceeds {_MAX_COMPONENT_BYTES - len(_CAPTURE_PREFIX)} "
                    f"bytes after reserving the {_CAPTURE_PREFIX!r} directory prefix"
                )
            elif not for_evaluation and split and family == "asa":
                self.errors[index] = f"Multiple firewall definitions for appliance {host!r}"
            if index in self.errors:
                continue
            self.by_source[source] = self.by_name[name] = sensor
            # Preserve single-host identifiers and native ASA host routing.
            if hosts[host] == 1:
                self.unique_hosts[host] = sensor
            key = source if split or (hosts[host] > 1 and family != "asa") else host
            self.keys[source] = key
            self.by_key[key] = sensor
            # A reader may reconstruct legacy IDs without granting a filesystem
            # route to an unsafe component or an ambiguous firewall directory.
            if for_evaluation and (
                (split and family == "asa")
                or any(not sanitize_path_component(part) for part in directory)
            ):
                continue
            self.directories[key] = directory
            self.paths[family, directory] = key
