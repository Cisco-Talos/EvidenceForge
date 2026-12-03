# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Produce modeled installed-file facts from frozen scenario/deployment inputs.

This is synthetic provisioning, not discovery. It models single-link immutable
regular files, one host-local volume and explicit dense allocation throughout
the supplied collection/warmup window. Runtime replacements and terminal devices
remain with their separate owners. No file is read from the generator host.
"""

import math
import random
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from statistics import NormalDist

from evidenceforge.config.schemas import MacosInstalledFileProfile
from evidenceforge.events.content_identity import (
    BinaryReleaseIdentity,
    SoftwareInstallationIdentity,
)
from evidenceforge.events.macos_file import MacosFileTime
from evidenceforge.generation.activity.macos_installed_files import (
    load_macos_installed_file_profile,
)
from evidenceforge.generation.deployment_registry import DeploymentContentRegistry
from evidenceforge.generation.identity import IdentityDirectory
from evidenceforge.generation.macos_installed_filesystem import (
    MacosInstalledFileSpec,
    MacosInstalledFilesystem,
    MacosInstalledVolumeSpec,
)
from evidenceforge.models.exceptions import StateError
from evidenceforge.models.scenario import Scenario
from evidenceforge.utils.platforms import platform_for_os
from evidenceforge.utils.rng import DEFAULT_GENERATION_SEED, _stable_seed, generation_seed_scope


@dataclass(frozen=True, slots=True)
class MacosUnprovisionedInstallation:
    """A deployed file whose owner is unknown; other evidence can still proceed."""

    installation_id: str
    principal: str
    hostname: str


@dataclass(frozen=True, slots=True)
class MacosInstalledProvisioning:
    """One immutable engine-owned provider and explicit unsupported-owner findings."""

    filesystem: MacosInstalledFilesystem
    provisioned_files: int
    unavailable: tuple[MacosUnprovisionedInstallation, ...]


def _time(
    value: datetime,
    rng: random.Random,
    *,
    whole_second_probability: float = 0.0,
) -> MacosFileTime:
    """Resolve modeled fractional placement once at the installed-file owner.

    The supplied datetime gives the integer age slot, not a measured timestamp.
    Package build dates may preserve whole seconds; local install/access timestamps
    otherwise span the filesystem's full nanosecond range.
    """
    delta = value - datetime(1970, 1, 1, tzinfo=UTC)
    fraction = 0 if rng.random() < whole_second_probability else rng.randrange(1_000_000_000)
    return MacosFileTime(
        seconds=delta.days * 86400 + delta.seconds,
        nanoseconds=fraction,
    )


def _release_size(binary: BinaryReleaseIdentity, profile: MacosInstalledFileProfile) -> int:
    """Own size once per binary, independent of host, path and workload seed."""
    if profile.logical_size_bytes.min == profile.logical_size_bytes.max:
        return profile.logical_size_bytes.min
    with generation_seed_scope(DEFAULT_GENERATION_SEED):
        rng = random.Random(_stable_seed(f"macos-installed-size:{binary.content_id}"))
    distribution = NormalDist(math.log(profile.size_median_bytes), profile.size_log_sigma)
    lower = distribution.cdf(math.log(profile.logical_size_bytes.min))
    upper = distribution.cdf(math.log(profile.logical_size_bytes.max))
    # Open-interval sampling keeps inverse-CDF endpoints finite without retries.
    fraction = (rng.getrandbits(52) + 0.5) / 2**52
    quantile = lower + (upper - lower) * fraction
    quantile = min(math.nextafter(1.0, 0.0), max(math.nextafter(0.0, 1.0), quantile))
    result = int(math.exp(distribution.inv_cdf(quantile)))
    return min(profile.logical_size_bytes.max, max(profile.logical_size_bytes.min, result))


def _file_spec(
    installation: SoftwareInstallationIdentity,
    binary: BinaryReleaseIdentity,
    path: str,
    *,
    profile: MacosInstalledFileProfile,
    window_start: datetime,
    window_end: datetime,
    uid: int,
    gid: int,
    size: int,
    available_from: date | None,
    installed_before: datetime | None = None,
) -> MacosInstalledFileSpec:
    # Copy/install times belong to placement; a release's content date is shared
    # across the fleet, independent of installation ordering or local filenames.
    rng = random.Random(
        _stable_seed(f"macos-installed-placement:{installation.installation_id}:{path}")
    )
    with generation_seed_scope(DEFAULT_GENERATION_SEED):
        build_rng = random.Random(_stable_seed(f"macos-installed-build:{binary.content_id}"))
    minimum_age = profile.installation_age_seconds.min
    maximum_age = profile.installation_age_seconds.max
    release_boundary = (
        datetime(available_from.year, available_from.month, available_from.day, tzinfo=UTC)
        if available_from is not None
        else None
    )
    if installed_before is not None:
        # Condition the existing age support; do not clamp birthtime to boot or
        # create an installation older than the configured finite support.
        minimum_age = max(
            minimum_age, math.ceil((window_start - installed_before).total_seconds()) + 1
        )
        if minimum_age > maximum_age:
            raise StateError("Mac preboot installation does not fit configured age support")
    if release_boundary is not None:
        eligible_age = math.floor((window_start - release_boundary).total_seconds())
        if eligible_age >= minimum_age:
            maximum_age = min(maximum_age, eligible_age)
    age = rng.randint(minimum_age, maximum_age)
    born = _time(window_start - timedelta(seconds=age), rng)
    # The packaged file can retain its own build mtime when later deployed.
    # A release's availability gates placement and execution.
    build_anchor = release_boundary or (
        window_start - timedelta(seconds=profile.installation_age_seconds.max)
    )
    modified = _time(
        build_anchor
        - timedelta(
            seconds=build_rng.randint(
                profile.build_lead_seconds.min, profile.build_lead_seconds.max
            )
        ),
        build_rng,
        whole_second_probability=profile.package_whole_second_probability,
    )
    accessed = (
        born if age == 1 else _time(window_start - timedelta(seconds=rng.randint(1, age - 1)), rng)
    )
    valid_from = window_start
    if release_boundary is not None:
        valid_from = max(window_start, release_boundary)
        if valid_from >= window_end:
            raise StateError(
                "Mac installed provisioning requires a release available in its window"
            )
        delta = release_boundary - datetime(1970, 1, 1, tzinfo=UTC)
        floor = MacosFileTime(seconds=delta.days * 86400, nanoseconds=0)

        def time_key(value: MacosFileTime) -> tuple[int, int]:
            return value.seconds, value.nanoseconds

        if installed_before is not None:
            boot_delta = installed_before - datetime(1970, 1, 1, tzinfo=UTC)
            boot_key = (
                boot_delta.days * 86400 + boot_delta.seconds,
                boot_delta.microseconds * 1000,
            )
            if time_key(floor) >= boot_key:
                raise StateError("Mac preboot file release must precede the known host boot")
        born = max(born, floor, key=time_key)
        accessed = max(accessed, born, key=time_key)
    unit = profile.allocation_unit_bytes
    permissions = next(
        (
            rule.permissions
            for rule in profile.permission_rules
            if installation.scope == "machine"
            and rule.product_id == binary.key.product_id
            and rule.artifact_name == binary.key.artifact_name
            and rule.native_path == path
        ),
        profile.permissions,
    )
    return MacosInstalledFileSpec(
        installation_id=installation.installation_id,
        native_path=path,
        volume_id=profile.volume_id,
        valid_from=valid_from,
        valid_until=window_end,
        permissions=permissions,
        uid=uid,
        gid=gid,
        accessed=accessed,
        modified=modified,
        changed=born,
        born=born,
        size_bytes=size,
        allocated_blocks=((size + unit - 1) // unit) * (unit // 512),
        flags=profile.flags,
        generation=profile.generation,
    )


def compile_macos_installed_provisioning(
    scenario: Scenario,
    deployments: DeploymentContentRegistry,
    identities: IdentityDirectory,
    *,
    window_start: datetime,
    window_end: datetime,
    boot_times: dict[str, datetime] | None = None,
) -> MacosInstalledProvisioning | None:
    """Produce one frozen native-stat owner for explicitly modeled arm64 Mac hosts.

    Empty non-Mac fleets do not load this profile. Machine files use the host's
    resolved root account; user files require that principal's exact local
    account. Unknown ownership stays unavailable rather than borrowing root or
    another host. A later native source must require a complete observation.
    """
    if (
        type(scenario) is not Scenario
        or type(deployments) is not DeploymentContentRegistry
        or type(identities) is not IdentityDirectory
        or type(window_start) is not datetime
        or type(window_end) is not datetime
        or window_start.utcoffset() is None
        or window_end.utcoffset() is None
        or window_start >= window_end
    ):
        raise StateError(
            "Mac installed provisioning requires exact owners and an aware finite window"
        )
    if boot_times is not None and (
        type(boot_times) is not dict
        or any(
            type(host) is not str
            or not host
            or type(boot) is not datetime
            or boot.utcoffset() is None
            for host, boot in boot_times.items()
        )
    ):
        raise StateError("Mac installed provisioning requires exact aware host boot facts")
    hosts = sorted(
        system.hostname
        for system in scenario.environment.systems
        if platform_for_os(system.os) == "macos" and system.architecture == "arm64"
    )
    if not hosts:
        return None
    profile = load_macos_installed_file_profile()
    if profile is None:
        return None
    volumes: list[MacosInstalledVolumeSpec] = []
    files: list[MacosInstalledFileSpec] = []
    unavailable: list[MacosUnprovisionedInstallation] = []
    sizes: dict[str, int] = {}
    for host in hosts:
        rng = random.Random(_stable_seed(f"macos-installed-volume:{host.casefold()}"))
        volumes.append(
            MacosInstalledVolumeSpec(
                hostname=host,
                volume_id=profile.volume_id,
                device=rng.randint(profile.volume_device.min, profile.volume_device.max),
                first_inode=rng.randint(profile.first_inode.min, profile.first_inode.max),
                preferred_block_size=profile.allocation_unit_bytes,
            )
        )
        for installation in deployments.iter_installations_on_host(host):
            if installation.platform != "macos":
                continue
            owner = identities.macos_account(
                "root" if installation.scope == "machine" else installation.principal, host
            )
            if owner is None:
                unavailable.append(
                    MacosUnprovisionedInstallation(
                        installation.installation_id, installation.principal, host
                    )
                )
                continue
            for path in installation.image_paths:
                selected = deployments.installation_for_image(
                    host, path, "macos", principal=installation.principal
                )
                if selected is None:
                    raise StateError("Mac installed provisioning lost its exact path binding")
                if selected != installation:
                    # Logical module/SDK entry points can share one native image.
                    # The registry already authenticates its single path/content
                    # binding; only that physical owner receives stat/inode facts.
                    continue
                binary = deployments.resolve_binary(
                    host, path, "macos", principal=installation.principal
                )
                if binary is None or binary.key.architecture != "arm64":
                    raise StateError(
                        "Mac installed provisioning lost its exact arm64 deployed binary"
                    )
                if binary.content_id not in sizes:
                    sizes[binary.content_id] = _release_size(binary, profile)
                files.append(
                    _file_spec(
                        installation,
                        binary,
                        path,
                        profile=profile,
                        window_start=window_start,
                        window_end=window_end,
                        uid=owner.uid,
                        gid=owner.gid,
                        size=sizes[binary.content_id],
                        available_from=deployments.binary_available_from(binary.content_id),
                        installed_before=(
                            boot_times.get(host)
                            if boot_times is not None
                            and installation.scope == "machine"
                            and binary.key.product_id in profile.preboot_product_ids
                            else None
                        ),
                    )
                )
    return MacosInstalledProvisioning(
        MacosInstalledFilesystem(deployments, volumes=volumes, files=files),
        len(files),
        tuple(sorted(unavailable, key=lambda item: (item.hostname, item.installation_id))),
    )
