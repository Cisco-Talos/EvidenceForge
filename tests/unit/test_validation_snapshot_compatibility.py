# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Only recognized immutable validation snapshots receive compatibility decoding."""

import json
import re
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from evidenceforge.config import get_config_directory, provider
from evidenceforge.examples import examples_directory
from evidenceforge.formats.snapshot_compatibility import decode_validation_snapshot
from evidenceforge.models.exceptions import ConfigurationError
from evidenceforge.utils.yaml_loader import load_yaml_text

ROOT = Path(__file__).parents[1] / "fixtures/record_validation/legacy"


@pytest.mark.parametrize("name", ["zeek_conn", "thresholds"])
def test_known_snapshot_decodes_without_mutating_input(monkeypatch, name: str) -> None:
    group = "evaluation" if name == "thresholds" else "formats"
    path = get_config_directory() / group / f"{name}.yaml"
    legacy = load_yaml_text((ROOT / path.name).read_text())
    original = deepcopy(legacy)
    runtime = load_yaml_text(path.read_text())
    effective = SimpleNamespace(
        ambient_overlay_compat=False, packaged_defaults={f"{group}/{name}.yaml": legacy}
    )
    monkeypatch.setattr(provider, "current_effective_config", lambda: effective)
    assert decode_validation_snapshot(path, legacy) == runtime
    assert legacy == original
    if name != "thresholds":
        assert runtime["output"] == legacy["output"]
    changed = deepcopy(legacy)
    changed["unexpected"] = True
    assert decode_validation_snapshot(path, changed) is changed
    monkeypatch.setattr(provider, "current_effective_config", lambda: None)
    assert decode_validation_snapshot(path, legacy) is legacy
    assert decode_validation_snapshot(path, runtime) is runtime


def test_legacy_windows_snapshot_refuses_changed_native_rdp_rendering(monkeypatch) -> None:
    """A pre-4778/4779 contract snapshot cannot silently retain non-native fields."""
    path = get_config_directory() / "formats/windows_event_security.yaml"
    legacy = load_yaml_text((ROOT / path.name).read_text())
    original = deepcopy(legacy)
    effective = SimpleNamespace(
        ambient_overlay_compat=False,
        packaged_defaults={"formats/windows_event_security.yaml": legacy},
    )
    monkeypatch.setattr(provider, "current_effective_config", lambda: effective)

    with pytest.raises(ConfigurationError, match="rendering-compatible"):
        decode_validation_snapshot(path, legacy)
    assert legacy == original


def test_decoder_refuses_changed_rendering(monkeypatch) -> None:
    import evidenceforge.formats.snapshot_compatibility as decoder

    path = get_config_directory() / "formats/zeek_conn.yaml"
    legacy = load_yaml_text((ROOT / path.name).read_text())
    monkeypatch.setattr(decoder, "packaged_default_document", lambda path: (True, legacy))
    runtime = deepcopy(legacy)
    runtime["output"]["template"] += "changed"
    monkeypatch.setattr(decoder, "load_yaml_text", lambda *args, **kwargs: runtime)
    with pytest.raises(ConfigurationError, match="rendering-compatible"):
        decoder.decode_validation_snapshot(path, legacy)


@pytest.mark.parametrize(
    ("format_name", "field_name", "short_id", "legacy_id"),
    [
        ("zeek_conn", "uid", "C42", "1234567890abcdefgh"),
        ("zeek_files", "fuid", "F42", "F1234567890abcdefgh"),
    ],
)
def test_frozen_zeek_defaults_accept_native_short_ids(
    monkeypatch: pytest.MonkeyPatch,
    format_name: str,
    field_name: str,
    short_id: str,
    legacy_id: str,
) -> None:
    frozen_path = examples_directory() / "cedar-vale-invoice-phishing" / "1.0.0" / "frozen.json"
    defaults = json.loads(frozen_path.read_text(encoding="utf-8"))["effective_config"][
        "packaged_defaults"
    ]
    path = get_config_directory() / "formats" / f"{format_name}.yaml"
    frozen = defaults[f"formats/{path.name}"]
    original = deepcopy(frozen)
    effective = SimpleNamespace(ambient_overlay_compat=False, packaged_defaults=defaults)
    monkeypatch.setattr(provider, "current_effective_config", lambda: effective)

    decoded = decode_validation_snapshot(path, frozen)
    field = next(item for item in decoded["fields"] if item["name"] == field_name)
    pattern = field["constraints"]["pattern"]
    assert re.fullmatch(pattern, short_id)
    assert re.fullmatch(pattern, legacy_id)
    assert not re.fullmatch(pattern, "X42")
    assert decoded["output"] == original["output"]
    assert frozen == original


@pytest.mark.parametrize("version", ["1.0.0", "1.1.0"])
def test_frozen_northstar_uses_exact_cisco_asa_format(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, version: str
) -> None:
    from evidenceforge.formats.loader import clear_cache, load_format
    from evidenceforge.generation.emitters.cisco_asa import (
        CiscoAsaEmitter,
        _supports_cisco_asa_exact_projection_publication,
    )

    frozen_path = examples_directory() / "northstar-stolen-credentials" / version / "frozen.json"
    packaged_defaults = json.loads(frozen_path.read_text(encoding="utf-8"))["effective_config"][
        "packaged_defaults"
    ]
    effective = SimpleNamespace(ambient_overlay_compat=False, packaged_defaults=packaged_defaults)
    monkeypatch.setattr(provider, "current_effective_config", lambda: effective)
    clear_cache()
    try:
        format_def = load_format("cisco_asa")
        owner = CiscoAsaEmitter(format_def, tmp_path, threaded=False)
        assert _supports_cisco_asa_exact_projection_publication(owner)
        legacy_output = packaged_defaults["formats/cisco_asa.yaml"]["output"]
        runtime_output = format_def.output.model_dump(exclude_unset=True)
        assert runtime_output == legacy_output
    finally:
        clear_cache()
