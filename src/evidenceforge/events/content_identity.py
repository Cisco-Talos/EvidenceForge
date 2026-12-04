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

"""Immutable deployment and content identity value objects.

These types deliberately separate content identity from placement. A binary
release is keyed by product/version/build/architecture and artifact identity,
never by the host, user, or installation path that happens to contain it.
Local artifacts make the opposite choice: their object identity includes the
host, user profile, application profile, and source object that own the local
cache or filesystem entry.

Only compact metadata and deterministic digests are retained. No file payloads
are materialized or stored by this module.
"""

from __future__ import annotations

import hashlib
import json
import ntpath
import posixpath
import re
from dataclasses import dataclass, field
from typing import Literal, cast
from uuid import UUID

from evidenceforge.events.macos_entitlements import (
    EntitlementObject,
    FrozenEntitlements,
    canonical_entitlements,
    extended_entitlements,
    freeze_entitlements,
    native_entitlements,
)
from evidenceforge.events.macos_file import MacosFileMetadata
from evidenceforge.events.macos_launchd_spec import LaunchdSystemJobSpec

type Platform = Literal["windows", "linux", "macos"]
type FileAccessMode = Literal["read_only", "write_only", "read_write"]
type Architecture = Literal["x86", "x64", "arm64", "neutral"]
type InstallationScope = Literal["machine", "user"]

type BinaryReleaseCanonicalKey = tuple[str, str, str, str, str, str, str]
type InstalledSoftwareReleaseCanonicalKey = tuple[str, str, str, str, str, str]
type FileVersionCanonicalKey = tuple[str, int]
type UserProfileCanonicalKey = tuple[str, str, str, str]
type InstallationCanonicalKey = tuple[str, str, str, str, str, str, str]
type ApplicationProfileCanonicalKey = tuple[str, str, str, str, str, str, str]
type CompiledServiceDeploymentCanonicalKey = tuple[str, str]
type CompiledTaskDeploymentCanonicalKey = tuple[str, str]
type RuntimeServiceDeploymentCanonicalKey = tuple[str, str, str]
type LocalArtifactObjectKey = tuple[str, str, str, str, str, str, str, str]
type LocalArtifactCanonicalKey = tuple[str, str, str, str, str, str, str, str, int]
type LocalArtifactBinaryCanonicalKey = tuple[str, str, str, str, str]

_HEX_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "imphash": 32}
_PLATFORMS = {"windows", "linux", "macos"}
_ARCHITECTURES = {"x86", "x64", "arm64", "neutral"}
_INSTALLATION_SCOPES = {"machine", "user"}


def _text(value: str, field_name: str, *, casefold: bool = False) -> str:
    normalized = value.strip()
    if not normalized:
        raise ValueError(f"{field_name} must not be empty")
    return normalized.casefold() if casefold else normalized


def _optional_text(value: str, *, casefold: bool = False) -> str:
    normalized = value.strip()
    return normalized.casefold() if casefold else normalized


def _platform(value: str) -> Platform:
    normalized = _text(value, "platform", casefold=True)
    if normalized not in _PLATFORMS:
        raise ValueError(f"platform must be one of {sorted(_PLATFORMS)}")
    return cast(Platform, normalized)


def _principal(value: str, platform: Platform) -> str:
    return _optional_text(value, casefold=platform == "windows")


def canonical_native_path(path: str, platform: Platform) -> str:
    """Return an exact platform-native lookup key for a path.

    Windows paths are slash- and case-insensitive. POSIX paths retain case.
    Mac paths preserve literal backslashes; Linux retains its legacy separator
    normalization for compatibility with existing authored inputs.
    This helper canonicalizes path spelling only; it never accesses the host
    filesystem and therefore cannot resolve symlinks or materialize content.
    """

    normalized = _text(path, "path")
    if platform == "windows":
        return ntpath.normpath(normalized.replace("/", "\\")).casefold()
    if platform == "macos":
        return posixpath.normpath(normalized)
    return posixpath.normpath(normalized.replace("\\", "/"))


def is_local_file_open_path(path: str, platform: str | None) -> bool:
    """Recognize absolute local file paths for the bounded ambient open model."""
    if not path or "\0" in path or path.endswith(("/", "\\")):
        return False
    if platform == "windows":
        normalized = path.replace("/", "\\")
        return (
            re.fullmatch(r"[a-zA-Z]:\\[^:]+", normalized) is not None
            and ntpath.normpath(normalized) == normalized
        )
    return (
        platform == "linux"
        and path.startswith("/")
        and not path.startswith("//")
        and posixpath.normpath(path) == path
    )


def _semantic_material(namespace: str, key: tuple[object, ...]) -> bytes:
    payload = json.dumps(
        [namespace, *key],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return payload.encode("utf-8")


def _semantic_sha256(namespace: str, key: tuple[object, ...]) -> str:
    return hashlib.sha256(_semantic_material(namespace, key)).hexdigest()


def _semantic_id(prefix: str, namespace: str, key: tuple[object, ...]) -> str:
    return f"{prefix}-{_semantic_sha256(namespace, key)[:32]}"


def _validate_digest(value: str, algorithm: str, *, optional: bool = False) -> str:
    normalized = value.strip().upper()
    if optional and not normalized:
        return ""
    expected_length = _HEX_LENGTHS[algorithm]
    if len(normalized) != expected_length or re.fullmatch(r"[0-9A-F]+", normalized) is None:
        raise ValueError(f"{algorithm} must be exactly {expected_length} hexadecimal characters")
    return normalized


@dataclass(frozen=True, slots=True)
class ContentDigests:
    """Deterministic digest projections for one canonical content identity."""

    md5: str
    sha1: str
    sha256: str
    imphash: str = ""

    def __post_init__(self) -> None:
        """Normalize and validate all configured digest values."""

        object.__setattr__(self, "md5", _validate_digest(self.md5, "md5"))
        object.__setattr__(self, "sha1", _validate_digest(self.sha1, "sha1"))
        object.__setattr__(self, "sha256", _validate_digest(self.sha256, "sha256"))
        object.__setattr__(
            self,
            "imphash",
            _validate_digest(self.imphash, "imphash", optional=True),
        )

    @classmethod
    def derive(
        cls,
        namespace: str,
        canonical_key: tuple[object, ...],
        *,
        include_imphash: bool = False,
    ) -> ContentDigests:
        """Derive digest-shaped values from one semantic content key.

        Every algorithm digests the same canonical material. ``imphash`` uses
        a distinct import-table namespace because it is not a whole-file hash.
        """

        material = _semantic_material(namespace, canonical_key)
        return cls(
            md5=hashlib.md5(material, usedforsecurity=False).hexdigest(),
            sha1=hashlib.sha1(material, usedforsecurity=False).hexdigest(),
            sha256=hashlib.sha256(material).hexdigest(),
            imphash=(
                hashlib.md5(b"imports:" + material, usedforsecurity=False).hexdigest()
                if include_imphash
                else ""
            ),
        )


@dataclass(frozen=True, slots=True)
class PeVersionInfo:
    """Source-native Windows PE version-resource identity."""

    file_version: str
    description: str
    product: str
    company: str
    original_filename: str

    def __post_init__(self) -> None:
        """Reject incomplete or path-derived PE version resources."""

        for field_name in ("file_version", "description", "product", "company"):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), field_name))
        original_filename = _text(self.original_filename, "original_filename")
        if "/" in original_filename or "\\" in original_filename:
            raise ValueError("original_filename must be a filename, not an installation path")
        object.__setattr__(self, "original_filename", original_filename)


@dataclass(frozen=True, slots=True)
class BinaryReleaseKey:
    """Path-independent semantic key for one executable or module artifact."""

    product_id: str
    version: str
    build: str
    architecture: Architecture
    platform: Platform
    artifact_name: str
    variant: str = "default"

    def __post_init__(self) -> None:
        """Canonicalize release fields and reject accidental path keys."""

        platform = _platform(self.platform)
        architecture = _text(self.architecture, "architecture", casefold=True)
        if architecture not in _ARCHITECTURES:
            raise ValueError(f"architecture must be one of {sorted(_ARCHITECTURES)}")
        artifact_name = _text(
            self.artifact_name,
            "artifact_name",
            casefold=platform == "windows",
        )
        if "/" in artifact_name or (platform != "macos" and "\\" in artifact_name):
            raise ValueError("artifact_name must not contain an installation path")

        object.__setattr__(self, "product_id", _text(self.product_id, "product_id", casefold=True))
        object.__setattr__(self, "version", _text(self.version, "version"))
        object.__setattr__(self, "build", _text(self.build, "build"))
        object.__setattr__(self, "architecture", architecture)
        object.__setattr__(self, "platform", platform)
        object.__setattr__(self, "artifact_name", artifact_name)
        object.__setattr__(self, "variant", _text(self.variant, "variant", casefold=True))

    @property
    def canonical_key(self) -> BinaryReleaseCanonicalKey:
        """Return the collision-safe, path-independent artifact key."""

        return (
            self.product_id,
            self.version,
            self.build,
            self.architecture,
            self.platform,
            self.artifact_name,
            self.variant,
        )

    @property
    def product_release_key(self) -> tuple[str, str, str, str, str, str]:
        """Return the shared release key for sibling executable/module artifacts."""

        return (
            self.product_id,
            self.version,
            self.build,
            self.architecture,
            self.platform,
            self.variant,
        )


@dataclass(frozen=True, slots=True)
class MachOCodeSignature:
    """Explicit signing identity and a separately modeled CodeDirectory digest.

    A signing identifier is not an application bundle identifier. Missing signer
    metadata is not evidence that a binary is unsigned or trusted.
    """

    signing_id: str | None
    team_id: str | None
    cdhash: str
    entitlements: Literal["absent"] | FrozenEntitlements | None = None

    def _comparison_key(self) -> tuple[object, ...]:
        return (json.dumps(self.serialized_values(), sort_keys=True, ensure_ascii=True),)

    def __eq__(self, other: object) -> bool:
        """Keep integer 1 distinct from Boolean true even in mixed entitlement objects."""
        if type(other) is not MachOCodeSignature:
            return NotImplemented
        return self._comparison_key() == other._comparison_key()

    def __hash__(self) -> int:
        """Use the same exact-type key as equality; never use this hash for derivation."""
        return hash(self._comparison_key())

    def __post_init__(self) -> None:
        """Reject malformed signing metadata without filling unknown fields."""

        for name in ("signing_id", "team_id"):
            value = getattr(self, name)
            if value is not None and (type(value) is not str or not value.strip() or "\0" in value):
                raise ValueError(f"{name} must be nonempty text or explicit absence")
        object.__setattr__(self, "cdhash", _validate_digest(self.cdhash, "sha1"))
        if self.entitlements is not None and self.entitlements != "absent":
            entries = self.entitlements
            object.__setattr__(self, "entitlements", canonical_entitlements(entries))

    def serialized_values(self) -> tuple[object, ...]:
        """Preserve old encodings and tag newly supported value families explicitly."""
        values = (self.signing_id, self.team_id, self.cdhash)
        if self.entitlements is None:
            return values
        if type(self.entitlements) is tuple and extended_entitlements(self.entitlements):
            return (*values, ("property-object-v2", native_entitlements(self.entitlements)))
        if type(self.entitlements) is tuple and any(
            type(value) is EntitlementObject for _, value in self.entitlements
        ):
            return (*values, ("property-object-v1", native_entitlements(self.entitlements)))
        encoded = (
            (
                "integer-object-v1"
                if any(type(value) is int for _, value in self.entitlements)
                else "bounded-object-v2"
                if not self.entitlements
                or any(type(value) is str for _, value in self.entitlements)
                else "boolean-string-array-v1"
                if any(type(value) is tuple for _, value in self.entitlements)
                else "boolean-v1",
                self.entitlements,
            )
            if type(self.entitlements) is tuple
            else self.entitlements
        )
        return (*values, encoded)

    @classmethod
    def from_serialized_values(cls, values: object) -> MachOCodeSignature:
        """Restore explicit versioned values without promoting legacy unknown facts."""
        if type(values) not in {list, tuple} or len(values) not in {3, 4}:
            raise ValueError("Malformed serialized Mach-O signature")
        entries = values[3] if len(values) == 4 else None
        tag: str | None = None
        if type(entries) in {list, tuple}:
            if len(entries) == 2 and entries[0] in {"property-object-v1", "property-object-v2"}:
                restored = cls(values[0], values[1], values[2], freeze_entitlements(entries[1]))
                if restored.serialized_values()[3][0] != entries[0]:
                    raise ValueError("Entitlement representation tag disagrees with its values")
                return restored
            if (
                len(entries) != 2
                or entries[0]
                not in (
                    "boolean-v1",
                    "boolean-string-array-v1",
                    "bounded-object-v2",
                    "integer-object-v1",
                )
                or type(entries[1]) not in {list, tuple}
            ):
                raise ValueError("Unknown serialized entitlement representation")
            pairs = entries[1]
            if any(type(pair) not in {list, tuple} or len(pair) != 2 for pair in pairs):
                raise ValueError("Malformed serialized entitlement entries")
            tag = entries[0]
            entries = tuple(
                (pair[0], tuple(pair[1]) if type(pair[1]) in (list, tuple) else pair[1])
                for pair in pairs
            )
        restored = cls(values[0], values[1], values[2], entries)
        if tag is not None and restored.serialized_values()[3][0] != tag:
            raise ValueError("Entitlement representation tag disagrees with its values")
        return restored

    @classmethod
    def derive(
        cls,
        key: BinaryReleaseKey,
        *,
        signing_id: str | None,
        team_id: str | None,
        entitlements: Literal["absent"] | FrozenEntitlements | None = None,
    ) -> MachOCodeSignature:
        """Derive synthetic digest-shaped metadata once from the signed release.

        The separate namespace represents a CodeDirectory, not whole-file SHA-1.
        These values are synthetic identities, not publisher binary measurements.
        """

        if key.platform != "macos":
            raise ValueError("Mach-O code signatures require a macOS binary release")
        if type(entitlements) is tuple:
            entitlements = canonical_entitlements(entitlements)
        facts = (*key.canonical_key, signing_id, team_id)
        if entitlements is not None:
            facts = (*facts, ("entitlements", entitlements))
        digest = _semantic_sha256("mach-o-code-directory", facts)[:40]
        return cls(signing_id=signing_id, team_id=team_id, cdhash=digest, entitlements=entitlements)


@dataclass(frozen=True, slots=True)
class MachOImageIdentity:
    """Explicit native image metadata, separate from content and signing identity.

    An LC_UUID names an architecture-specific build image. Merely having a Mac
    path does not establish a Mach-O image; producers must supply this fact.
    The initial generation profile supports native arm64 only.
    """

    build_uuid: str
    architecture: Literal["arm64"] = "arm64"

    def __post_init__(self) -> None:
        """Reject unknown architectures, nil UUIDs and noncanonical UUID spelling."""
        if self.architecture != "arm64":
            raise ValueError("Mach-O image metadata requires the supported arm64 profile")
        if (
            type(self.build_uuid) is not str
            or re.fullmatch(
                r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}", self.build_uuid
            )
            is None
        ):
            raise ValueError("Mach-O build UUID requires a canonical UUID string")
        parsed = UUID(self.build_uuid)
        if parsed.int == 0:
            raise ValueError("Mach-O build UUID cannot be nil")
        object.__setattr__(self, "build_uuid", str(parsed).upper())

    @classmethod
    def derive(cls, key: BinaryReleaseKey) -> MachOImageIdentity:
        """Model one release-scoped image UUID without inspecting a host binary.

        Like canonical content digests, the value is stable for the release,
        independent of host, installation path and generation seed. It is a
        synthetic UUID-shaped identity, not a measurement of publisher bytes.
        """
        if key.platform != "macos" or key.architecture != "arm64":
            raise ValueError("Mach-O image derivation requires a native macOS arm64 release")
        image_uuid = UUID(
            hex=_semantic_sha256("mach-o-build-image", key.canonical_key)[:32], version=4
        )
        return cls(build_uuid=str(image_uuid))


@dataclass(frozen=True, slots=True)
class BinaryReleaseIdentity:
    """Canonical identity and deterministic hashes for one binary release artifact."""

    key: BinaryReleaseKey
    pe_version_info: PeVersionInfo | None = None
    code_signature: MachOCodeSignature | None = None
    mach_o_image: MachOImageIdentity | None = None
    release_id: str = field(init=False)
    content_id: str = field(init=False)
    digests: ContentDigests = field(init=False)
    identity_kind: Literal["installed_release"] = field(
        init=False,
        default="installed_release",
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        """Derive immutable release and content identifiers exactly once."""

        if self.code_signature is not None and (
            self.key.platform != "macos" or type(self.code_signature) is not MachOCodeSignature
        ):
            raise ValueError("Code signature metadata requires a macOS binary and exact snapshot")
        if self.mach_o_image is not None and (
            type(self.mach_o_image) is not MachOImageIdentity
            or self.key.platform != "macos"
            or self.key.architecture != self.mach_o_image.architecture
        ):
            raise ValueError("Mach-O image metadata must match its native binary architecture")
        object.__setattr__(
            self,
            "release_id",
            _semantic_id("release", "binary-product-release", self.key.product_release_key),
        )
        object.__setattr__(
            self,
            "content_id",
            _semantic_id("binary", "binary-content", self.key.canonical_key),
        )
        object.__setattr__(
            self,
            "digests",
            ContentDigests.derive(
                "binary-content",
                self.key.canonical_key,
                include_imphash=self.key.platform == "windows",
            ),
        )

    def __deepcopy__(self, memo: dict[int, object]) -> BinaryReleaseIdentity:
        """Share this immutable interned identity across sealed occurrences."""

        memo[id(self)] = self
        return self

    @property
    def canonical_key(self) -> BinaryReleaseCanonicalKey:
        """Return the exact registry key for this binary artifact."""

        return self.key.canonical_key


@dataclass(frozen=True, slots=True)
class InstalledSoftwareReleaseIdentity:
    """Path-free release identity used by installed-software inventory evidence."""

    product_id: str
    name: str
    publisher: str
    version: str
    build: str
    architecture: Architecture
    platform: Platform
    scope: InstallationScope
    release_id: str = field(init=False)

    def __post_init__(self) -> None:
        """Normalize release dimensions without inventing an executable artifact."""

        platform = _platform(self.platform)
        architecture = _text(self.architecture, "architecture", casefold=True)
        if architecture not in _ARCHITECTURES:
            raise ValueError(f"architecture must be one of {sorted(_ARCHITECTURES)}")
        scope = _text(self.scope, "scope", casefold=True)
        if scope not in _INSTALLATION_SCOPES:
            raise ValueError(f"scope must be one of {sorted(_INSTALLATION_SCOPES)}")
        object.__setattr__(self, "product_id", _text(self.product_id, "product_id", casefold=True))
        object.__setattr__(self, "name", _text(self.name, "name"))
        object.__setattr__(self, "publisher", _text(self.publisher, "publisher"))
        object.__setattr__(self, "version", _text(self.version, "version"))
        object.__setattr__(self, "build", _text(self.build, "build"))
        object.__setattr__(self, "architecture", architecture)
        object.__setattr__(self, "platform", platform)
        object.__setattr__(self, "scope", scope)
        object.__setattr__(
            self,
            "release_id",
            _semantic_id("software-release", "installed-software-release", self.canonical_key),
        )

    @property
    def canonical_key(self) -> InstalledSoftwareReleaseCanonicalKey:
        """Return the path- and host-independent installed release key."""

        return (
            self.product_id,
            self.version,
            self.build,
            self.architecture,
            self.platform,
            self.scope,
        )

    def __deepcopy__(self, memo: dict[int, object]) -> InstalledSoftwareReleaseIdentity:
        """Share this immutable release descriptor across exact consumers."""

        memo[id(self)] = self
        return self


@dataclass(frozen=True, slots=True)
class FileContentIdentity:
    """Metadata-only identity for one version of a canonical file object."""

    file_object_id: str
    version: int
    size_bytes: int
    mime_type: str
    seed_ref: str = ""
    file_version_id: str = field(init=False)
    content_id: str = field(init=False)
    digests: ContentDigests = field(init=False)

    def __post_init__(self) -> None:
        """Derive versioned content identity without retaining a payload."""

        file_object_id = _text(self.file_object_id, "file_object_id")
        if self.version < 1:
            raise ValueError("version must be at least 1")
        if self.size_bytes < 0:
            raise ValueError("size_bytes must be non-negative")
        mime_type = _text(self.mime_type, "mime_type", casefold=True)
        seed_ref = _optional_text(self.seed_ref) or file_object_id

        object.__setattr__(self, "file_object_id", file_object_id)
        object.__setattr__(self, "mime_type", mime_type)
        object.__setattr__(self, "seed_ref", seed_ref)
        object.__setattr__(
            self,
            "file_version_id",
            _semantic_id("file-version", "file-version", self.canonical_key),
        )
        content_key = (seed_ref, self.version)
        object.__setattr__(
            self,
            "content_id",
            _semantic_id("content", "file-content", content_key),
        )
        object.__setattr__(
            self,
            "digests",
            (
                ContentDigests(
                    md5=hashlib.md5(b"", usedforsecurity=False).hexdigest(),
                    sha1=hashlib.sha1(b"").hexdigest(),
                    sha256=hashlib.sha256(b"").hexdigest(),
                )
                if self.size_bytes == 0
                else ContentDigests.derive("file-content", content_key)
            ),
        )

    @property
    def canonical_key(self) -> FileVersionCanonicalKey:
        """Return the stable file-object/version key; paths never participate."""

        return (self.file_object_id, self.version)


@dataclass(frozen=True, slots=True)
class UserProfileIdentity:
    """One host-local OS profile owned by a modeled principal."""

    hostname: str
    principal: str
    platform: Platform
    profile_name: str = "default"
    profile_root: str = ""
    profile_id: str = field(init=False)

    def __post_init__(self) -> None:
        """Canonicalize the profile owner and derive a path-independent ID."""

        platform = _platform(self.platform)
        object.__setattr__(self, "hostname", _text(self.hostname, "hostname", casefold=True))
        object.__setattr__(
            self, "principal", _text(_principal(self.principal, platform), "principal")
        )
        object.__setattr__(self, "platform", platform)
        object.__setattr__(
            self,
            "profile_name",
            _text(self.profile_name, "profile_name", casefold=platform == "windows"),
        )
        object.__setattr__(self, "profile_root", _optional_text(self.profile_root))
        object.__setattr__(
            self,
            "profile_id",
            _semantic_id("user-profile", "user-profile", self.canonical_key),
        )

    @property
    def canonical_key(self) -> UserProfileCanonicalKey:
        """Return the host/principal/platform/profile lookup key."""

        return (self.hostname, self.principal, self.platform, self.profile_name)


@dataclass(frozen=True, slots=True)
class SoftwareInstallationIdentity:
    """One host-local installation of a path-independent software release."""

    hostname: str
    application_id: str
    release_id: str
    platform: Platform
    scope: InstallationScope
    principal: str = ""
    user_profile_id: str = ""
    installation_slot: str = "default"
    install_root: str = ""
    image_paths: tuple[str, ...] = ()
    installation_id: str = field(init=False)

    def __post_init__(self) -> None:
        """Validate installation scope and derive its semantic identity."""

        platform = _platform(self.platform)
        scope = _text(self.scope, "scope", casefold=True)
        if scope not in _INSTALLATION_SCOPES:
            raise ValueError(f"scope must be one of {sorted(_INSTALLATION_SCOPES)}")
        principal = _principal(self.principal, platform)
        user_profile_id = _optional_text(self.user_profile_id)
        if scope == "user" and (not principal or not user_profile_id):
            raise ValueError("user-scoped installations require principal and user_profile_id")
        if scope == "machine" and (principal or user_profile_id):
            raise ValueError("machine-scoped installations cannot name a principal or user profile")
        if not self.image_paths:
            raise ValueError("image_paths must contain at least one exact executable path")

        normalized_paths = [canonical_native_path(path, platform) for path in self.image_paths]
        if len(normalized_paths) != len(set(normalized_paths)):
            raise ValueError("image_paths contains duplicate platform-equivalent paths")

        object.__setattr__(self, "hostname", _text(self.hostname, "hostname", casefold=True))
        object.__setattr__(
            self,
            "application_id",
            _text(self.application_id, "application_id", casefold=True),
        )
        object.__setattr__(self, "release_id", _text(self.release_id, "release_id"))
        object.__setattr__(self, "platform", platform)
        object.__setattr__(self, "scope", scope)
        object.__setattr__(self, "principal", principal)
        object.__setattr__(self, "user_profile_id", user_profile_id)
        object.__setattr__(
            self,
            "installation_slot",
            _text(self.installation_slot, "installation_slot", casefold=True),
        )
        object.__setattr__(self, "install_root", _optional_text(self.install_root))
        object.__setattr__(
            self, "image_paths", tuple(_text(path, "image_path") for path in self.image_paths)
        )
        object.__setattr__(
            self,
            "installation_id",
            _semantic_id("installation", "software-installation", self.canonical_key),
        )

    @property
    def canonical_key(self) -> InstallationCanonicalKey:
        """Return the deployment key; installation paths are intentionally absent."""

        return (
            self.hostname,
            self.application_id,
            self.release_id,
            self.scope,
            self.principal,
            self.user_profile_id,
            self.installation_slot,
        )

    @property
    def normalized_image_paths(self) -> tuple[str, ...]:
        """Return exact platform-normalized paths used only for placement lookup."""

        return tuple(canonical_native_path(path, self.platform) for path in self.image_paths)


@dataclass(frozen=True, slots=True)
class ApplicationProfileIdentity:
    """One application-owned profile inside a user's host-local OS profile."""

    hostname: str
    principal: str
    platform: Platform
    user_profile_id: str
    installation_id: str
    application_id: str
    profile_name: str = "default"
    profile_root: str = ""
    application_profile_id: str = field(init=False)
    native_profile_token: str = field(init=False)

    def __post_init__(self) -> None:
        """Derive a stable application-profile ID and native token seed."""

        platform = _platform(self.platform)
        object.__setattr__(self, "hostname", _text(self.hostname, "hostname", casefold=True))
        object.__setattr__(
            self,
            "principal",
            _text(_principal(self.principal, platform), "principal"),
        )
        object.__setattr__(self, "platform", platform)
        object.__setattr__(
            self,
            "user_profile_id",
            _text(self.user_profile_id, "user_profile_id"),
        )
        object.__setattr__(
            self,
            "installation_id",
            _text(self.installation_id, "installation_id"),
        )
        object.__setattr__(
            self,
            "application_id",
            _text(self.application_id, "application_id", casefold=True),
        )
        object.__setattr__(
            self,
            "profile_name",
            _text(self.profile_name, "profile_name", casefold=platform == "windows"),
        )
        object.__setattr__(self, "profile_root", _optional_text(self.profile_root))
        digest = _semantic_sha256("application-profile", self.canonical_key)
        object.__setattr__(self, "application_profile_id", f"application-profile-{digest[:32]}")
        object.__setattr__(self, "native_profile_token", digest[32:48])

    @property
    def canonical_key(self) -> ApplicationProfileCanonicalKey:
        """Return the host/user/installation/application profile key."""

        return (
            self.hostname,
            self.principal,
            self.platform,
            self.user_profile_id,
            self.installation_id,
            self.application_id,
            self.profile_name,
        )


@dataclass(frozen=True, slots=True)
class CompiledServiceDeploymentIdentity:
    """Exact host-local identity for one compiler-admitted service.

    ``canonical_id`` deliberately preserves the repository catalog identifier
    byte-for-byte. The discriminator keeps this identity separate from a
    runtime-created service even when an external compatibility surface still
    consumes only the canonical string projection.
    """

    hostname: str
    service_id: str
    identity_kind: Literal["compiled_service"] = field(
        init=False,
        default="compiled_service",
    )

    def __post_init__(self) -> None:
        """Normalize the host while preserving the exact compiled service ID."""

        object.__setattr__(self, "hostname", _text(self.hostname, "hostname", casefold=True))
        object.__setattr__(self, "service_id", _text(self.service_id, "service_id"))

    @property
    def canonical_id(self) -> str:
        """Return the exact compiler-owned service identifier."""

        return self.service_id

    @property
    def deployment_service_id(self) -> str:
        """Return the source-compatible string projection for lifecycle adapters."""

        return self.canonical_id

    @property
    def canonical_key(self) -> CompiledServiceDeploymentCanonicalKey:
        """Return the exact host/compiler-service lookup key."""

        return (self.hostname, self.service_id)

    @property
    def primitive(self) -> tuple[str, str, str]:
        """Return a stable discriminator/host/ID serialization primitive."""

        return (self.identity_kind, self.hostname, self.canonical_id)


@dataclass(frozen=True, slots=True)
class CompiledTaskDeploymentIdentity:
    """Exact host-local identity for one compiler-admitted scheduled task."""

    hostname: str
    task_id: str
    identity_kind: Literal["compiled_task"] = field(init=False, default="compiled_task")

    def __post_init__(self) -> None:
        """Normalize the host while preserving the exact compiled task ID."""

        object.__setattr__(self, "hostname", _text(self.hostname, "hostname", casefold=True))
        object.__setattr__(self, "task_id", _text(self.task_id, "task_id"))

    @property
    def canonical_id(self) -> str:
        """Return the exact compiler-owned task identifier."""

        return self.task_id

    @property
    def deployment_task_id(self) -> str:
        """Return the source-compatible string projection for task consumers."""

        return self.canonical_id

    @property
    def canonical_key(self) -> CompiledTaskDeploymentCanonicalKey:
        """Return the exact host/compiler-task lookup key."""

        return (self.hostname, self.task_id)

    @property
    def primitive(self) -> tuple[str, str, str]:
        """Return a stable discriminator/host/ID serialization primitive."""

        return (self.identity_kind, self.hostname, self.canonical_id)


@dataclass(frozen=True, slots=True)
class RuntimeServiceDeploymentIdentity:
    """Typed deployment identity for one dynamically created service.

    The canonical ID is derived in a runtime-only namespace from the exact
    host, canonical service name, and root action. It is never the request's
    action ID and must be collision-checked against compiler-owned IDs before
    lifecycle publication.
    """

    hostname: str
    canonical_name: str
    action_id: str
    identity_kind: Literal["runtime_created_service"] = field(
        init=False,
        default="runtime_created_service",
    )
    canonical_id: str = field(init=False)

    def __post_init__(self) -> None:
        """Normalize semantic inputs and derive the runtime-only canonical ID."""

        hostname = _text(self.hostname, "hostname", casefold=True)
        canonical_name = _text(self.canonical_name, "canonical_name", casefold=True)
        action_id = _text(self.action_id, "action_id")
        object.__setattr__(self, "hostname", hostname)
        object.__setattr__(self, "canonical_name", canonical_name)
        object.__setattr__(self, "action_id", action_id)
        object.__setattr__(
            self,
            "canonical_id",
            _semantic_id(
                "runtime-service-deployment",
                "runtime-created-service-deployment",
                self.canonical_key,
            ),
        )

    @property
    def deployment_service_id(self) -> str:
        """Return the source-compatible string projection for lifecycle adapters."""

        return self.canonical_id

    @property
    def canonical_key(self) -> RuntimeServiceDeploymentCanonicalKey:
        """Return the host/name/root-action semantic identity key."""

        return (self.hostname, self.canonical_name, self.action_id)

    @property
    def primitive(self) -> tuple[str, str, str]:
        """Return a stable discriminator/host/ID serialization primitive."""

        return (self.identity_kind, self.hostname, self.canonical_id)


type ServiceDeploymentIdentity = (
    CompiledServiceDeploymentIdentity | RuntimeServiceDeploymentIdentity
)


@dataclass(frozen=True, slots=True)
class LocalArtifactIdentity:
    """One version of an application-owned local cache or file artifact."""

    hostname: str
    principal: str
    platform: Platform
    user_profile_id: str
    application_profile_id: str
    application_id: str
    family: str
    source_object_id: str
    native_path: str
    content_id: str = ""
    slot: str = "default"
    version: int = 1
    artifact_id: str = field(init=False)
    artifact_version_id: str = field(init=False)

    def __post_init__(self) -> None:
        """Derive object and version IDs from local ownership, never just a token."""

        platform = _platform(self.platform)
        if self.version < 1:
            raise ValueError("version must be at least 1")
        object.__setattr__(self, "hostname", _text(self.hostname, "hostname", casefold=True))
        object.__setattr__(
            self, "principal", _text(_principal(self.principal, platform), "principal")
        )
        object.__setattr__(self, "platform", platform)
        object.__setattr__(
            self,
            "user_profile_id",
            _text(self.user_profile_id, "user_profile_id"),
        )
        object.__setattr__(
            self,
            "application_profile_id",
            _text(self.application_profile_id, "application_profile_id"),
        )
        object.__setattr__(
            self,
            "application_id",
            _text(self.application_id, "application_id", casefold=True),
        )
        object.__setattr__(self, "family", _text(self.family, "family", casefold=True))
        object.__setattr__(
            self,
            "source_object_id",
            _text(self.source_object_id, "source_object_id"),
        )
        object.__setattr__(self, "native_path", _text(self.native_path, "native_path"))
        object.__setattr__(self, "content_id", _optional_text(self.content_id))
        object.__setattr__(self, "slot", _text(self.slot, "slot", casefold=True))
        object.__setattr__(
            self,
            "artifact_id",
            _semantic_id("artifact", "local-artifact-object", self.object_key),
        )
        object.__setattr__(
            self,
            "artifact_version_id",
            _semantic_id(
                "artifact-version",
                "local-artifact-version",
                (self.artifact_id, self.version),
            ),
        )

    @property
    def object_key(self) -> LocalArtifactObjectKey:
        """Return the stable local object key, excluding content version and path."""

        return (
            self.hostname,
            self.principal,
            self.user_profile_id,
            self.application_profile_id,
            self.application_id,
            self.family,
            self.source_object_id,
            self.slot,
        )

    @property
    def canonical_key(self) -> LocalArtifactCanonicalKey:
        """Return the exact local artifact-version key."""

        return (*self.object_key, self.version)

    @property
    def normalized_native_path(self) -> str:
        """Return the platform-normalized placement key for this artifact."""

        return canonical_native_path(self.native_path, self.platform)


@dataclass(frozen=True, slots=True)
class LocalArtifactBinaryIdentity:
    """Executable identity backed by one exact retained local artifact version.

    Unlike :class:`BinaryReleaseIdentity`, this type does not claim that an
    ad-hoc or transferred executable belongs to an installed product release.
    Its hashes are the hashes of the linked canonical file content, while its
    placement and local lifecycle remain owned by ``artifact_version_id``.
    """

    artifact_version_id: str
    content_id: str
    digests: ContentDigests
    platform: Platform
    architecture: Architecture
    artifact_name: str
    pe_version_info: PeVersionInfo | None = None
    code_signature: MachOCodeSignature | None = None
    mach_o_image: MachOImageIdentity | None = None
    identity_kind: Literal["local_artifact"] = field(init=False, default="local_artifact")

    def __post_init__(self) -> None:
        """Validate the local artifact/content link without deriving new hashes."""

        platform = _platform(self.platform)
        architecture = _text(self.architecture, "architecture", casefold=True)
        if self.code_signature is not None and (
            platform != "macos" or type(self.code_signature) is not MachOCodeSignature
        ):
            raise ValueError("Code signature metadata requires an exact macOS binary snapshot")
        if self.mach_o_image is not None and (
            type(self.mach_o_image) is not MachOImageIdentity
            or platform != "macos"
            or architecture != self.mach_o_image.architecture
        ):
            raise ValueError("Mach-O image metadata must match its native binary architecture")
        if architecture not in _ARCHITECTURES:
            raise ValueError(f"architecture must be one of {sorted(_ARCHITECTURES)}")
        artifact_name = _text(
            self.artifact_name,
            "artifact_name",
            casefold=platform == "windows",
        )
        if "/" in artifact_name or (platform != "macos" and "\\" in artifact_name):
            raise ValueError("artifact_name must not contain an installation path")
        object.__setattr__(
            self,
            "artifact_version_id",
            _text(self.artifact_version_id, "artifact_version_id"),
        )
        object.__setattr__(self, "content_id", _text(self.content_id, "content_id"))
        object.__setattr__(self, "platform", platform)
        object.__setattr__(self, "architecture", architecture)
        object.__setattr__(self, "artifact_name", artifact_name)

    @property
    def canonical_key(self) -> LocalArtifactBinaryCanonicalKey:
        """Return the exact local executable identity key."""

        return (
            self.artifact_version_id,
            self.content_id,
            self.platform,
            self.architecture,
            self.artifact_name,
        )

    def __deepcopy__(self, memo: dict[int, object]) -> LocalArtifactBinaryIdentity:
        """Share this immutable identity across sealed occurrences."""

        memo[id(self)] = self
        return self


@dataclass(frozen=True, slots=True)
class VirtualKernelBinaryIdentity:
    """Explicit non-file process image supplied by the operating-system kernel."""

    platform: Platform
    artifact_name: str
    reason: Literal["virtual_kernel"] = "virtual_kernel"
    identity_kind: Literal["virtual_kernel"] = field(init=False, default="virtual_kernel")

    def __post_init__(self) -> None:
        """Normalize the virtual image name without fabricating file content."""

        platform = _platform(self.platform)
        object.__setattr__(self, "platform", platform)
        object.__setattr__(
            self,
            "artifact_name",
            _text(self.artifact_name, "artifact_name", casefold=platform == "windows"),
        )

    @property
    def canonical_key(self) -> tuple[str, Platform, str]:
        """Return the exact typed virtual-kernel identity key."""

        return (self.identity_kind, self.platform, self.artifact_name)

    def __deepcopy__(self, memo: dict[int, object]) -> VirtualKernelBinaryIdentity:
        """Share this immutable identity across sealed occurrences."""

        memo[id(self)] = self
        return self


@dataclass(frozen=True, slots=True)
class UnresolvedBinaryIdentity:
    """Explicit compatibility-only classification for an unresolved file image.

    Production generation audits treat every instance of this type as a
    defect. It exists so legacy/direct fixtures can remain explicit without
    allowing renderers to synthesize hashes or VERSIONINFO.
    """

    platform: Platform
    native_path: str
    reason: str
    identity_kind: Literal["unresolved"] = field(init=False, default="unresolved")

    def __post_init__(self) -> None:
        """Normalize the lookup path and require an actionable reason."""

        platform = _platform(self.platform)
        object.__setattr__(self, "platform", platform)
        object.__setattr__(
            self,
            "native_path",
            canonical_native_path(self.native_path, platform),
        )
        object.__setattr__(self, "reason", _text(self.reason, "reason"))

    @property
    def canonical_key(self) -> tuple[str, Platform, str, str]:
        """Return the exact typed unresolved identity key."""

        return (self.identity_kind, self.platform, self.native_path, self.reason)

    def __deepcopy__(self, memo: dict[int, object]) -> UnresolvedBinaryIdentity:
        """Share this immutable identity across sealed occurrences."""

        memo[id(self)] = self
        return self


type ProcessBinaryIdentity = (
    BinaryReleaseIdentity
    | LocalArtifactBinaryIdentity
    | VirtualKernelBinaryIdentity
    | UnresolvedBinaryIdentity
)


@dataclass(frozen=True, slots=True)
class LocalArtifactVersionRecord:
    """Canonical content and optional executable truth for one local version."""

    artifact: LocalArtifactIdentity
    content: FileContentIdentity
    binary: LocalArtifactBinaryIdentity | None = None
    launchd_job: LaunchdSystemJobSpec | None = None
    macos_file: MacosFileMetadata | None = None

    def __post_init__(self) -> None:
        """Reject contradictory artifact, content, or executable descriptors."""

        if self.artifact.content_id != self.content.content_id:
            raise ValueError("local artifact content_id must match its file content identity")
        if self.macos_file is not None and (
            type(self.macos_file) is not MacosFileMetadata
            or self.artifact.platform != "macos"
            or self.macos_file.file_object_id != self.content.file_object_id
            or self.macos_file.size_bytes != self.content.size_bytes
            or not self.artifact.native_path.startswith("/")
            or "\0" in self.artifact.native_path
        ):
            raise ValueError("Mac file metadata must match its exact object, platform and size")
        if self.launchd_job is not None:
            if type(self.launchd_job) is not LaunchdSystemJobSpec:
                raise ValueError("launchd file metadata requires an exact bounded spec")
            if self.artifact.platform != "macos" or self.binary is not None:
                raise ValueError("launchd metadata belongs to a non-executable Mac file")
            if self.content.seed_ref != self.launchd_job.content_seed:
                raise ValueError("launchd file content must match its exact job semantics")
        if self.binary is None:
            return
        if (
            self.binary.artifact_version_id != self.artifact.artifact_version_id
            or self.binary.content_id != self.content.content_id
            or self.binary.digests != self.content.digests
            or self.binary.platform != self.artifact.platform
        ):
            raise ValueError(
                "local executable identity must match its artifact version, content, and platform"
            )

    def __deepcopy__(self, memo: dict[int, object]) -> LocalArtifactVersionRecord:
        """Share this immutable record across prepared publication boundaries."""

        memo[id(self)] = self
        return self


__all__ = [
    "ApplicationProfileCanonicalKey",
    "ApplicationProfileIdentity",
    "Architecture",
    "BinaryReleaseCanonicalKey",
    "BinaryReleaseIdentity",
    "BinaryReleaseKey",
    "ContentDigests",
    "FileContentIdentity",
    "FileVersionCanonicalKey",
    "InstallationCanonicalKey",
    "InstallationScope",
    "LocalArtifactCanonicalKey",
    "LocalArtifactBinaryCanonicalKey",
    "LocalArtifactBinaryIdentity",
    "LocalArtifactIdentity",
    "LocalArtifactObjectKey",
    "LocalArtifactVersionRecord",
    "MachOCodeSignature",
    "MachOImageIdentity",
    "PeVersionInfo",
    "Platform",
    "ProcessBinaryIdentity",
    "SoftwareInstallationIdentity",
    "UnresolvedBinaryIdentity",
    "UserProfileCanonicalKey",
    "UserProfileIdentity",
    "VirtualKernelBinaryIdentity",
    "canonical_native_path",
]
