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

"""Format definition loader for EvidenceForge.

This module provides functions to load and cache format definitions from YAML files
in the config/formats/ directory.
"""

import logging
from pathlib import Path

from pydantic import ValidationError

from evidenceforge.config import get_formats_directory
from evidenceforge.config.provider import runtime_format_cache
from evidenceforge.models.exceptions import ConfigurationError
from evidenceforge.utils.files import load_yaml

from .format_def import FormatDefinition

logger = logging.getLogger(__name__)

# Unscoped callers share the packaged definitions. Effective scopes own separate caches.
_format_cache: dict[str, FormatDefinition] = {}


def get_definitions_directory() -> Path:
    """Get the path to the format definitions directory.

    Returns:
        Absolute path to config/formats/ directory

    Raises:
        ConfigurationError: If definitions directory does not exist
    """
    return get_formats_directory()


def load_format(name: str, force_reload: bool = False) -> FormatDefinition:
    """Load a format definition by name.

    Loads and validates the format YAML under the active configuration. Loaded
    definitions are reused within that scope.

    Args:
        name: Format name (e.g., "windows_event", "zeek")
        force_reload: If True, read and validate the active document again

    Returns:
        Validated FormatDefinition instance

    Raises:
        ConfigurationError: If format file not found or invalid

    Example:
        >>> fmt = load_format("windows_event_security")
        >>> fmt.name
        'windows_event_security'
        >>> fmt.category
        'host'
    """
    # Sanitize format name to prevent path traversal
    from evidenceforge.utils.paths import sanitize_path_component

    safe_name = sanitize_path_component(name)
    if not safe_name:
        raise ConfigurationError(
            f"Invalid format definition name (contains unsafe characters): {name!r}"
        )

    cache = runtime_format_cache(_format_cache)
    if not force_reload and cache is not None and (cached := cache.get(safe_name)) is not None:
        logger.debug("Loaded format '%s' from cache", safe_name)
        return cached

    # Load from disk
    definitions_dir = get_definitions_directory()
    format_file = definitions_dir / f"{safe_name}.yaml"

    if not format_file.exists():
        raise ConfigurationError(f"Format definition not found: {name} (expected at {format_file})")

    try:
        # Load YAML
        data = load_yaml(format_file)
        from evidenceforge.formats.snapshot_compatibility import decode_validation_snapshot

        data = decode_validation_snapshot(format_file, data)

        # Validate against Pydantic model
        format_def = FormatDefinition(**data)

        if cache is not None:
            if force_reload:
                cache[safe_name] = format_def
            else:
                format_def = cache.setdefault(safe_name, format_def)

        logger.info("Loaded format definition: %s (version %s)", name, format_def.version)
        return format_def

    except ValidationError as e:
        raise ConfigurationError(f"Invalid format definition in {format_file}: {e}") from e
    except Exception as e:
        raise ConfigurationError(f"Failed to load format definition {name}: {e}") from e


def load_all_formats() -> dict[str, FormatDefinition]:
    """Load all format definitions from the definitions directory.

    Returns:
        Dict mapping format name to FormatDefinition

    Raises:
        ConfigurationError: If any format fails to load
    """
    definitions_dir = get_definitions_directory()
    format_files = list(definitions_dir.glob("*.yaml"))

    if not format_files:
        logger.warning(f"No format definitions found in {definitions_dir}")
        return {}

    formats = {}
    for format_file in format_files:
        name = format_file.stem  # Filename without .yaml
        try:
            formats[name] = load_format(name)
        except ConfigurationError as e:
            logger.error(f"Failed to load format {name}: {e}")
            raise

    logger.info(f"Loaded {len(formats)} format definitions")
    return formats


def get_format(name: str) -> FormatDefinition | None:
    """Get a cached format definition from the active scope without loading.

    Args:
        name: Format name

    Returns:
        FormatDefinition if cached, None otherwise
    """
    cache = runtime_format_cache(_format_cache)
    return cache.get(name) if cache is not None else None


def clear_cache() -> None:
    """Clear the active format definition cache.

    Useful for testing or when format definitions are updated at runtime.
    """
    cache = runtime_format_cache(_format_cache)
    if cache is not None:
        cache.clear()
    logger.debug("Cleared format definition cache")


def validate_packaged_contracts() -> None:
    """Validate package-owned record and scoring contracts for command preflight."""
    load_all_formats()
    from evidenceforge.evaluation.thresholds import load_thresholds

    load_thresholds()
    from evidenceforge.evaluation.validation_routes import validate_route_inventory

    validate_route_inventory()
    from evidenceforge.formats.snare import load_snare_projections

    load_snare_projections()
