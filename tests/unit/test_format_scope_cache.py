# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Format definitions and event variants follow the active configuration."""

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from evidenceforge.composition.models import EffectiveConfig
from evidenceforge.config import get_config_directory, provider
from evidenceforge.config.provider import effective_config_scope
from evidenceforge.evaluation.parsers import ParsedRecord
from evidenceforge.evaluation.pillars import parseability
from evidenceforge.formats.loader import clear_cache, get_format, load_format
from evidenceforge.models.exceptions import ConfigurationError
from evidenceforge.utils.files import load_yaml

_FORMAT = "windows_event_security"
_PATH = f"formats/{_FORMAT}.yaml"


def _effective_config(root: Path, description: str) -> EffectiveConfig:
    document = load_yaml(get_config_directory() / _PATH)
    document["description"] = description
    return EffectiveConfig(project_root=str(root), packaged_defaults={_PATH: document})


def test_format_cache_reuses_same_config_within_a_nested_scope(tmp_path: Path) -> None:
    ambient = load_format(_FORMAT)
    outer = _effective_config(tmp_path, "first frozen description")
    other = outer.model_copy(deep=True)

    with effective_config_scope(outer, refresh_legacy_globals=False):
        assert get_format(_FORMAT) is None
        first = load_format(_FORMAT)
        assert first is get_format(_FORMAT)
        assert first.description == "first frozen description"
        assert first is not ambient
        first.description = "first scope mutation"
        with effective_config_scope(outer, refresh_legacy_globals=False):
            assert load_format(_FORMAT) is first
        with effective_config_scope(other, refresh_legacy_globals=False):
            assert get_format(_FORMAT) is None
            second = load_format(_FORMAT)
            assert second.description == "first frozen description"
            assert second is not first
            with effective_config_scope(outer, refresh_legacy_globals=False):
                assert load_format(_FORMAT) is first
            assert get_format(_FORMAT) is second
        assert get_format(_FORMAT) is first

    assert get_format(_FORMAT) is ambient
    with effective_config_scope(outer, refresh_legacy_globals=False):
        assert get_format(_FORMAT) is None
        reloaded = load_format(_FORMAT)
        assert reloaded.description == "first frozen description"
        assert reloaded is not first


def test_ambient_format_cache_is_independent_while_a_scope_is_active(tmp_path: Path) -> None:
    ambient = load_format(_FORMAT)
    snapshot = _effective_config(tmp_path, "captured description")
    compatibility = snapshot.model_copy(update={"ambient_overlay_compat": True})

    with effective_config_scope(compatibility, refresh_legacy_globals=False):
        loaded = load_format(_FORMAT)
        assert loaded.description == ambient.description
        assert loaded is not ambient
        with ThreadPoolExecutor(max_workers=1) as executor:
            assert executor.submit(load_format, _FORMAT).result(timeout=5) is ambient
        assert get_format(_FORMAT) is loaded


def test_format_cache_preserves_failed_reload_and_scope_retry(tmp_path: Path) -> None:
    ambient = load_format(_FORMAT)
    snapshot = _effective_config(tmp_path, "retry description")
    document = snapshot.packaged_defaults[_PATH]
    output = document["output"]

    with pytest.raises(RuntimeError, match="abort scope"):
        with effective_config_scope(snapshot, refresh_legacy_globals=False):
            first = load_format(_FORMAT)
            document["output"] = None
            with pytest.raises(ConfigurationError, match="Invalid format definition"):
                load_format(_FORMAT, force_reload=True)
            assert get_format(_FORMAT) is first
            document["output"] = output
            forced = load_format(_FORMAT, force_reload=True)
            assert forced is get_format(_FORMAT)
            assert forced is not first
            clear_cache()
            assert get_format(_FORMAT) is None
            document["output"] = None
            with pytest.raises(ConfigurationError, match="Invalid format definition"):
                load_format(_FORMAT)
            assert get_format(_FORMAT) is None
            document["output"] = output
            raise RuntimeError("abort scope")

    assert get_format(_FORMAT) is ambient
    with effective_config_scope(snapshot, refresh_legacy_globals=False):
        assert get_format(_FORMAT) is None
        assert load_format(_FORMAT).description == "retry description"


def test_temporary_configuration_cannot_read_or_publish_another_scope_cache(tmp_path: Path) -> None:
    ambient = load_format(_FORMAT)
    outer = _effective_config(tmp_path, "outer description")
    prepared = _effective_config(tmp_path, "prepared description")
    with effective_config_scope(outer, refresh_legacy_globals=False):
        outer_definition = load_format(_FORMAT)
        # Provider setup uses an effective-config token before its runtime cache is active.
        token = provider._CURRENT_EFFECTIVE_CONFIG.set(prepared)
        try:
            assert get_format(_FORMAT) is None
            assert load_format(_FORMAT).description == "prepared description"
            assert get_format(_FORMAT) is None
        finally:
            provider._CURRENT_EFFECTIVE_CONFIG.reset(token)
        assert get_format(_FORMAT) is outer_definition
    assert get_format(_FORMAT) is ambient


def test_scoped_format_finalization_waits_for_outer_lease_release(tmp_path: Path) -> None:
    cleanup_owners: list[int | None] = []

    class CleanupProbe:
        def __del__(self) -> None:
            cleanup_owners.append(provider._CONFIG_SCOPE_LEASE._owner_thread_id)

    outer = _effective_config(tmp_path, "outer description")
    inner = _effective_config(tmp_path, "inner description")
    with effective_config_scope(outer, refresh_legacy_globals=False):
        with effective_config_scope(inner, refresh_legacy_globals=False):
            object.__setattr__(load_format(_FORMAT), "description", CleanupProbe())
        assert cleanup_owners == []
    assert cleanup_owners == [None]


def test_parseability_import_leaves_packaged_compatibility_cache_empty() -> None:
    process = subprocess.run(
        [
            sys.executable,
            "-c",
            """
from evidenceforge.formats.loader import get_format
from evidenceforge.evaluation.pillars import parseability

assert get_format('windows_event_security') is None
assert get_format('windows_event_sysmon') is None
assert parseability.WINDOWS_VARIANT_MAP[4800] == 'workstation_locked'
assert parseability.SYSMON_VARIANT_MAP[3] == 'sysmon_network_connect'
""",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert process.returncode == 0, process.stderr


def test_record_validation_uses_the_scoped_definition_variant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ambient = load_format(_FORMAT)
    snapshot = _effective_config(tmp_path, "changed variant")
    variant = next(
        item
        for item in snapshot.packaged_defaults[_PATH]["variants"]
        if item.get("event_id") == "4800"
    )
    variant["name"] = "captured_workstation_lock"
    record = ParsedRecord(source_format=_FORMAT, raw="", fields={"EventID": 4800})

    with effective_config_scope(snapshot, refresh_legacy_globals=False):
        assert parseability._get_variant(_FORMAT, record) == "captured_workstation_lock"
        variant_map = parseability.WINDOWS_VARIANT_MAP
        assert variant_map[4800] == "captured_workstation_lock"
        variant_map[4800] = "local mutation"
        accumulator = parseability.RecordValidationAccumulator()
        assert not accumulator.consume(_FORMAT, record)

        def unexpected_reload(_name: str) -> None:
            pytest.fail("The accumulator reloaded a format to resolve an event ID")

        with monkeypatch.context() as patch:
            patch.setattr(parseability, "load_format", unexpected_reload)
            assert not accumulator.consume(_FORMAT, record)
        schema, _ = accumulator.scores()
        assert schema.sample_findings
        assert {item.variant for item in schema.sample_findings} == {"captured_workstation_lock"}
        assert all(item.rule_id != "_variant" for item in schema.sample_findings)

    assert load_format(_FORMAT) is ambient
    assert parseability._get_variant(_FORMAT, record) == "workstation_locked"
