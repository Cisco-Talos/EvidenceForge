# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Compile authored or authoritative documents into one canonical runtime input."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from evidenceforge.config import get_config_directory
from evidenceforge.config.context import ConfigurationContextError, SelectedContext, select_context
from evidenceforge.config.overlay import overlay_project_root_scope
from evidenceforge.models.exceptions import PackError, SchemaValidationError
from evidenceforge.models.scenario import Scenario
from evidenceforge.models.workflows import WORKFLOW_CONFIG_PATH, WorkflowConfig
from evidenceforge.schema import identify_document
from evidenceforge.schema import scenario_payload as authored_payload
from evidenceforge.utils import LoadedSourceGraph, load_scenario_source_graph
from evidenceforge.utils.assets import EMAIL_CORPUS_MAX_SOURCE_BYTES
from evidenceforge.utils.host_paths import logical_path
from evidenceforge.utils.paths import read_text_file_beneath
from evidenceforge.utils.personas import merge_builtin_personas
from evidenceforge.utils.yaml_loader import load_yaml_file

from .accounts import apply_account_transitions
from .identity import is_semantic_packaged_default
from .models import (
    CompiledScenario,
    CompositionSpec,
    ConfigurationOverlayLayer,
    EffectiveConfig,
    ResolvedScenarioDocument,
    ScenarioV1Document,
    ScenarioV2Document,
    SelectedPack,
)
from .packs import LoadedPack, PackRepository, pack_namespace
from .semantic_validation import (
    packaged_builtin_application_ids,
    packaged_builtin_dns_domains,
    packaged_builtin_dns_tags,
    packaged_builtin_executable_claims,
    packaged_builtin_persona_ids,
    packaged_builtin_storage_preset_ids,
    validate_selected_pack_semantics,
)
from .workflows import compile_workflows, workflow_overlay

CONFIG_FAMILY_REGISTRY: dict[str, str] = {
    "persona_catalog": "pack-safe",
    "process_catalog": "pack-safe",
    "application_catalog": "pack-safe",
    "destination_catalog": "pack-safe",
    "traffic_catalog": "pack-safe",
    "storage_catalog": "pack-safe",
    "project_overlay": "project-only",
    "formats": "engine-owned",
    "evaluation": "engine-owned",
    "safety": "engine-owned",
    "resource_limits": "engine-owned",
    "oob_authorization": "engine-owned",
}
_PACKAGED_DEFAULTS_LOCK = threading.Lock()
_PACKAGED_DEFAULTS_SIGNATURE: tuple[tuple[str, int, int], ...] | None = None
_PACKAGED_DEFAULTS_SNAPSHOT: dict[str, Any] | None = None

_KEYED_LIST_FIELDS: dict[tuple[str, ...], str] = {
    ("environment", "users"): "username",
    ("environment", "systems"): "hostname",
    ("environment", "network_identities"): "id",
    ("environment", "stale_accounts"): "username",
    ("environment", "groups"): "name",
    ("environment", "storage", "servers"): "system",
    ("environment", "storage", "mappings"): "id",
    ("environment", "deployment_overrides"): "system",
    ("environment", "observation_overrides"): "source_instance",
    ("personas",): "name",
}


class _ScenarioSchemaValidationError(SchemaValidationError):
    """Classified schema failure with optional process-local authored origins."""

    def __init__(
        self,
        message: str,
        graph: LoadedSourceGraph | None,
        *,
        input_kind: str,
        path_prefix: str | None = None,
        editable: bool = True,
    ) -> None:
        super().__init__(message)
        self.diagnostic_field_origins = (
            {".".join(path): source for path, source in graph.origins.items()}
            if graph is not None
            else {}
        )
        self.diagnostic_input_kind = input_kind
        self.diagnostic_path_prefix = path_prefix
        self.diagnostic_editable = editable


def resolve_project_root(scenario_path: Path, explicit: Path | None = None) -> Path:
    """Resolve the deterministic project root for a scenario compilation."""

    if explicit is not None:
        return explicit.resolve()
    return Path.cwd().resolve()


def resolve_management_project_root(explicit: Path | None = None) -> Path:
    """Resolve project root for pack commands that do not have a scenario."""

    if explicit is not None:
        return explicit.resolve()
    return Path.cwd().resolve()


def _canonical_hash(value: Any) -> str:
    """Hash a JSON-compatible value with stable separators and key ordering."""

    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _source_graph_digest(graph: LoadedSourceGraph) -> str:
    """Hash the ordered source content identities without machine-specific paths."""

    return _canonical_hash([source.sha256 for source in graph.sources])


def _portable_source_assets(graph: LoadedSourceGraph) -> dict[str, str]:
    """Embed exact YAML sources under stable content-addressed names."""

    assets: dict[str, str] = {}
    for source in graph.sources:
        key = _portable_source_key(source.sha256, source.path.name)
        assets[key] = source.content.decode("utf-8")
    return assets


def _portable_source_key(sha256: str, filename: str) -> str:
    """Return a content-addressed source identity without an absolute path."""

    return f"sources/{sha256[:16]}-{filename}"


def _portable_field_origins(graph: LoadedSourceGraph) -> dict[str, str]:
    """Map every authored leaf/list item to its portable declaring source."""

    identities = {
        source.path: _portable_source_key(source.sha256, source.path.name)
        for source in graph.sources
    }
    return {".".join(path): identities[source] for path, source in sorted(graph.origins.items())}


def _embed_scenario_assets(
    scenario: Scenario,
    graph: LoadedSourceGraph,
) -> tuple[Scenario, dict[str, str]]:
    """Inline generation-relevant YAML sidecars and rewrite their canonical references."""

    email = scenario.environment.email
    if email is None or email.corpus is None:
        return scenario, {}
    if email.corpus.startswith("embedded:"):
        raise SchemaValidationError("authored scenarios cannot use reserved embedded: asset refs")
    declaring_file = _declaring_file_for(graph, ("environment", "email", "corpus"))
    content = read_text_file_beneath(
        declaring_file.parent,
        email.corpus,
        max_bytes=EMAIL_CORPUS_MAX_SOURCE_BYTES,
        label="email corpus",
    )
    content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
    asset_key = f"email-corpus/{content_hash}.yaml"
    embedded_email = email.model_copy(update={"corpus": f"embedded:{asset_key}"})
    environment = scenario.environment.model_copy(update={"email": embedded_email})
    return scenario.model_copy(update={"environment": environment}), {asset_key: content}


def _load_project_overlays(project_root: Path) -> dict[str, Any]:
    """Snapshot project overlay YAML without consulting a user-global location."""

    overlay_root = project_root / ".eforge" / "config"
    if not overlay_root.is_dir():
        return {}
    overlays: dict[str, Any] = {}
    for path in sorted(overlay_root.rglob("*.yaml")):
        if path.is_symlink():
            raise PackError(f"project configuration overlay cannot be a symlink: {path}")
        resolved = path.resolve()
        if not resolved.is_relative_to(overlay_root.resolve()):
            raise PackError(f"project configuration overlay escapes project root: {path}")
        overlays[logical_path(path.relative_to(overlay_root))] = load_yaml_file(path) or {}
    return overlays


def _context_layers(selection: SelectedContext) -> list[ConfigurationOverlayLayer]:
    """Snapshot selected patches while preserving per-family sequential merge semantics."""
    from evidenceforge.config.overlay_registry import CONFIG_OVERLAY_FAMILIES

    layers: list[ConfigurationOverlayLayer] = []
    total_bytes = 0
    for reference in selection.overlays:
        files: dict[str, Any] = {}
        for path in sorted(reference.path.rglob("*.yaml")):
            if any(part.is_symlink() for part in (path, *path.parents)) or not path.is_file():
                raise ConfigurationContextError(f"Overlay file escapes its directory: {path}")
            total_bytes += path.stat().st_size
            if total_bytes > 64 * 1024**2 or len(files) >= 500:
                raise ConfigurationContextError(
                    "Selected overlays exceed 64 MiB or 500 files per layer"
                )
            relative = logical_path(path.relative_to(reference.path))
            if relative not in CONFIG_OVERLAY_FAMILIES and not (
                Path(relative).parent == Path("personas") and Path(relative).suffix == ".yaml"
            ):
                raise ConfigurationContextError(
                    f"Unsupported overlay '{reference.name}/{relative}'; use eforge info config_families"
                )
            document = load_yaml_file(path)
            if not isinstance(document, dict):
                raise ConfigurationContextError(f"Overlay {path} must contain a YAML mapping")
            files[relative] = document
        layers.append(ConfigurationOverlayLayer(name=reference.name, files=files))
    return layers


def _context_provenance(
    selection: SelectedContext, layers: list[ConfigurationOverlayLayer]
) -> dict[str, Any]:
    """Portable layer identity; the immutable effective config owns the actual YAML."""
    return {
        "file": selection.path.name if selection.path else None,
        "layers": [
            {
                "name": layer.name,
                "files": sorted(layer.files),
                "sha256": _canonical_hash(layer.files),
            }
            for layer in layers
        ],
    }


def _project_pack_adapter_merge_decisions(
    catalogs: dict[str, dict[str, Any]],
    project_overlays: dict[str, Any],
) -> list[dict[str, str]]:
    """Describe concrete project-overlay collisions with pack-adapted runtime entries."""

    decisions: list[dict[str, str]] = []

    def record(relative_path: str, item_path: str, *, replace: bool) -> None:
        decisions.append(
            {
                "path": f"{relative_path}:{item_path}",
                "action": "replace" if replace else "merge",
                "lower_layer": "pack-adapter",
                "higher_layer": f"project-overlay:{relative_path}",
                "winner": "project-overlay" if replace else "combined",
            }
        )

    dns_overlay = project_overlays.get("activity/dns_registry.yaml")
    if isinstance(dns_overlay, dict):
        pack_domains = {
            str(endpoint.get("domain"))
            for entry in catalogs.get("destination_catalog", {}).values()
            for endpoint in entry.get("data", {}).get("endpoints", [])
            if isinstance(endpoint, dict) and endpoint.get("domain")
        }
        for entry in dns_overlay.get("domains", []):
            if not isinstance(entry, dict) or entry.get("domain") not in pack_domains:
                continue
            domain = str(entry["domain"])
            record(
                "activity/dns_registry.yaml",
                f"domains[{domain}]",
                replace=entry.get("_replace") is True,
            )

    application_overlay = project_overlays.get("activity/application_catalog.yaml")
    if isinstance(application_overlay, dict):
        pack_application_ids: set[str] = set()
        for process_name, process_entry in catalogs.get("process_catalog", {}).items():
            process_data = process_entry.get("data", {})
            pack_application_ids.update(
                f"{process_name}::{builtin_id}" for builtin_id in process_data.get("builtins", [])
            )
            namespace = process_name.split(":", 1)[0]
            pack_application_ids.update(
                custom_id if ":" in custom_id else f"{namespace}:{custom_id}"
                for custom in process_data.get("custom", [])
                if isinstance(custom, dict) and isinstance((custom_id := custom.get("id")), str)
            )
        for entry in application_overlay.get("applications", []):
            if not isinstance(entry, dict) or entry.get("id") not in pack_application_ids:
                continue
            application_id = str(entry["id"])
            record(
                "activity/application_catalog.yaml",
                f"applications[{application_id}]",
                replace=entry.get("_replace") is True,
            )

    storage_overlay = project_overlays.get("activity/storage_catalog.yaml")
    if isinstance(storage_overlay, dict):
        profiles = storage_overlay.get("profiles")
        if isinstance(profiles, dict):
            for profile_name in sorted(set(profiles) & set(catalogs.get("storage_catalog", {}))):
                record(
                    "activity/storage_catalog.yaml",
                    f"profiles.{profile_name}",
                    replace=False,
                )

    traffic_overlay = project_overlays.get("activity/traffic_profiles.yaml")
    if isinstance(traffic_overlay, dict):
        overlay_personas = traffic_overlay.get("pack_persona_traffic")
        if isinstance(overlay_personas, dict):
            pack_groups = {
                (str(persona), traffic_name)
                for traffic_name, traffic_entry in catalogs.get("traffic_catalog", {}).items()
                for persona in traffic_entry.get("data", {}).get("audience", [])
            }
            for persona, groups in overlay_personas.items():
                if not isinstance(groups, dict):
                    continue
                for traffic_name in groups:
                    if (str(persona), str(traffic_name)) in pack_groups:
                        record(
                            "activity/traffic_profiles.yaml",
                            f"pack_persona_traffic.{persona}.{traffic_name}",
                            replace=False,
                        )

    return sorted(decisions, key=lambda decision: decision["path"])


def _load_packaged_defaults() -> dict[str, Any]:
    """Snapshot all packaged semantic YAML outside the independently resolved pack repository."""

    global _PACKAGED_DEFAULTS_SIGNATURE, _PACKAGED_DEFAULTS_SNAPSHOT
    config_root = get_config_directory().resolve()
    paths = [
        path
        for path in sorted(config_root.rglob("*.yaml"))
        if path.relative_to(config_root).parts[0] != "packs"
        and is_semantic_packaged_default(path.relative_to(config_root).as_posix())
    ]
    signature = tuple(
        (
            logical_path(path.relative_to(config_root)),
            path.stat().st_mtime_ns,
            path.stat().st_size,
        )
        for path in paths
    )
    with _PACKAGED_DEFAULTS_LOCK:
        if signature == _PACKAGED_DEFAULTS_SIGNATURE and _PACKAGED_DEFAULTS_SNAPSHOT is not None:
            return copy.deepcopy(_PACKAGED_DEFAULTS_SNAPSHOT)

    defaults: dict[str, Any] = {}
    for path in paths:
        relative = path.relative_to(config_root)
        if path.is_symlink():
            raise PackError(f"packaged configuration cannot be a symlink: {path}")
        defaults[logical_path(relative)] = load_yaml_file(path)
    with _PACKAGED_DEFAULTS_LOCK:
        _PACKAGED_DEFAULTS_SIGNATURE = signature
        _PACKAGED_DEFAULTS_SNAPSHOT = copy.deepcopy(defaults)
    return defaults


def build_management_effective_config(
    project_root: Path | None = None,
    *,
    context: Path | None = None,
) -> EffectiveConfig:
    """Build an isolated configuration snapshot for project-scoped CLI inspection.

    Management commands do not compile a scenario, but their runtime-derived
    inventories must still observe exactly one explicit project overlay without
    inheriting module caches from an earlier command in the same process.
    """

    selection = select_context(project_root, context)
    resolved_project_root = selection.project_root
    return EffectiveConfig(
        project_root=".",
        packaged_defaults=_load_packaged_defaults(),
        project_overlays=_load_project_overlays(resolved_project_root),
        overlay_layers=_context_layers(selection),
        families=CONFIG_FAMILY_REGISTRY,
    )


def _merge_keyed_list(
    lower: list[Any],
    higher: list[Any],
    *,
    key_field: str,
    path: tuple[str, ...],
    replacements: list[tuple[str, ...]] | None = None,
) -> list[Any]:
    """Merge a registered keyed list while preserving deterministic lower order."""

    if not all(isinstance(entry, dict) and key_field in entry for entry in (*lower, *higher)):
        if replacements is not None and lower != higher:
            replacements.append(path)
        return copy.deepcopy(higher)
    result = copy.deepcopy(lower)
    positions = {str(entry[key_field]).casefold(): index for index, entry in enumerate(result)}
    for incoming in higher:
        key = str(incoming[key_field]).casefold()
        if key in positions:
            index = positions[key]
            if (
                path == ("personas",)
                and "work_hours" in incoming
                and incoming["work_hours"] != result[index].get("work_hours")
                and "work_hours_parsed" not in incoming
            ):
                # A pack persona already carries its parsed defaults. Re-parse an
                # authored replacement shift after merging instead of inheriting those hours.
                result[index].pop("work_hours_parsed", None)
            result[index] = _merge_registered(
                result[index],
                incoming,
                path=(*path, str(incoming[key_field])),
                replacements=replacements,
            )
        else:
            positions[key] = len(result)
            result.append(copy.deepcopy(incoming))
    return result


def _merge_registered(
    lower: Any,
    higher: Any,
    *,
    path: tuple[str, ...] = (),
    replacements: list[tuple[str, ...]] | None = None,
) -> Any:
    """Apply explicit scenario/org merge behavior; the higher-precedence value wins."""

    if isinstance(lower, dict) and isinstance(higher, dict):
        result = copy.deepcopy(lower)
        for key, incoming in higher.items():
            child_path = (*path, str(key))
            if key in result:
                result[key] = _merge_registered(
                    result[key],
                    incoming,
                    path=child_path,
                    replacements=replacements,
                )
            else:
                result[key] = copy.deepcopy(incoming)
        return result
    if isinstance(lower, list) and isinstance(higher, list):
        key_field = _KEYED_LIST_FIELDS.get(path)
        if key_field is not None:
            return _merge_keyed_list(
                lower,
                higher,
                key_field=key_field,
                path=path,
                replacements=replacements,
            )
        if replacements is not None and lower != higher:
            replacements.append(path)
        return copy.deepcopy(higher)
    if replacements is not None and lower != higher:
        replacements.append(path)
    return copy.deepcopy(higher)


def _merge_catalogs(
    selected: list[LoadedPack],
    *,
    organization_index: int | None,
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Merge fixed catalogs and reject peer-industry export collisions."""

    catalogs: dict[str, dict[str, Any]] = {
        "persona_catalog": {},
        "process_catalog": {},
        "application_catalog": {},
        "destination_catalog": {},
        "traffic_catalog": {},
        "storage_catalog": {},
    }
    origins: dict[str, str] = {}
    for index, pack in enumerate(selected):
        is_organization = organization_index == index
        for catalog_name, entries in pack.catalogs.items():
            for name, value in entries.items():
                origin_key = f"{catalog_name}.{name}"
                if name in catalogs[catalog_name] and not is_organization:
                    raise PackError(
                        f"peer industry pack collision at {origin_key}: "
                        f"{origins[origin_key]} and "
                        f"{pack.manifest.publisher}/{pack.manifest.name}@"
                        f"{pack.manifest.version}"
                    )
                catalogs[catalog_name][name] = copy.deepcopy(value)
                origins[origin_key] = (
                    f"{pack.manifest.publisher}/{pack.manifest.name}@{pack.manifest.version}"
                )
    return catalogs, origins


def _declaring_file_for(
    graph: LoadedSourceGraph,
    path: tuple[str, ...],
) -> Path:
    """Find the declaring source for a composition field or its parent."""

    current = path
    while current:
        source = graph.origins.get(current)
        if source is not None:
            return source
        current = current[:-1]
    return graph.root


def _resolve_composition(
    spec: CompositionSpec,
    graph: LoadedSourceGraph,
    project_root: Path,
) -> tuple[list[LoadedPack], int | None]:
    """Resolve direct industries or an organization and its exact dependencies."""

    if not spec.industries and spec.organization is None:
        return [], None
    repository = PackRepository(project_root)
    selected: list[LoadedPack] = []
    if spec.industries:
        for index, reference in enumerate(spec.industries):
            declaring_file = _declaring_file_for(
                graph, ("composition", "industries", str(index), "path")
            )
            selected.append(
                repository.resolve(
                    reference,
                    expected_type="industry",
                    declaring_file=declaring_file,
                )
            )
        return selected, None

    assert spec.organization is not None
    organization_declaring_file = _declaring_file_for(
        graph, ("composition", "organization", "path")
    )
    organization = repository.resolve(
        spec.organization,
        expected_type="organization",
        declaring_file=organization_declaring_file,
    )
    selected.extend(repository.validate_semantics(organization))
    selected.append(organization)
    return selected, len(selected) - 1


def _compile_resolved(
    raw: dict[str, Any],
) -> CompiledScenario:
    """Load an authoritative document without discovering packs or project config."""

    from .artifacts import verify_resolved_document

    try:
        document = ResolvedScenarioDocument.model_validate(raw)
        verify_resolved_document(document)
        scenario = Scenario.model_validate(document.scenario)
        effective = EffectiveConfig.model_validate(document.effective_config)
        selected_packs = tuple(
            SelectedPack.model_validate(pack)
            for pack in document.provenance.get("selected_packs", [])
        )
    except ValidationError as exc:
        raise _ScenarioSchemaValidationError(
            f"invalid resolved scenario document: {exc}",
            None,
            input_kind="resolved",
            editable=False,
        ) from exc
    except SchemaValidationError as exc:
        raise _ScenarioSchemaValidationError(
            f"invalid resolved scenario document: {exc}",
            None,
            input_kind="resolved",
            editable=False,
        ) from exc
    digests = dict(document.digests)
    return CompiledScenario(
        scenario=scenario,
        effective_config=effective,
        assets=document.assets,
        selected_packs=selected_packs,
        provenance=document.provenance,
        digests=digests,
        authored_kind="resolved",
    )


def compile_scenario(
    path: Path | str,
    *,
    project_root: Path | None = None,
    generation_seed: int | None = None,
    context: Path | None = None,
) -> CompiledScenario:
    """Compile Scenario 1.0, Scenario 2.0, or authoritative resolved YAML."""

    from evidenceforge.artifacts.lifecycle import frozen_scenario_input

    if ":scenario:" in str(path) and not Path(path).is_file():
        from evidenceforge.artifacts.lifecycle import resolve_reference

        path = resolve_reference(str(path), project_root or Path.cwd())

    frozen = frozen_scenario_input(Path(path))
    if frozen is not None:
        if context is not None:
            raise ConfigurationContextError(
                "Published inputs contain frozen configuration; omit --context"
            )
        compiled = _compile_resolved(frozen)
        if generation_seed is not None:
            compiled = with_runtime_scenario(
                compiled, compiled.scenario.model_copy(update={"generation_seed": generation_seed})
            )
        return compiled
    return compile_scenario_graph(
        load_scenario_source_graph(path),
        project_root=project_root,
        context=context,
        generation_seed=generation_seed,
    )


def compile_scenario_graph(
    graph: LoadedSourceGraph,
    *,
    project_root: Path | None = None,
    generation_seed: int | None = None,
    context: Path | None = None,
) -> CompiledScenario:
    """Compile captured source bytes at their original include and asset locations."""

    raw = copy.deepcopy(graph.data)
    contract = identify_document(raw)
    if contract.family == "resolved":
        if context is not None:
            raise ConfigurationContextError(
                "Resolved inputs already contain their configuration; omit --context"
            )
        compiled = _compile_resolved(raw)
        if generation_seed is not None:
            compiled = with_runtime_scenario(
                compiled, compiled.scenario.model_copy(update={"generation_seed": generation_seed})
            )
        return compiled
    if contract.family != "scenario":
        raise SchemaValidationError(
            f"scenario schema validation failed: expected an authored scenario, found {contract.family}"
        )
    if contract.lifecycle and contract.lifecycle.status == "published":
        raise SchemaValidationError(
            "published sources require a complete integrity receipt; import the portable release"
        )
    bound_context = raw.get("configuration_context") if contract.schema_version == "3.0" else None
    if bound_context is not None and context is None:
        if not isinstance(bound_context, str):
            raise ConfigurationContextError("configuration_context must name a context YAML file")
        declaring = graph.origins.get(("configuration_context",), graph.root)
        context = declaring.parent / bound_context
        selection = select_context(None, context)
    else:
        selection = select_context(project_root, context)
    resolved_project_root = selection.project_root
    layers = _context_layers(selection)

    selected: list[LoadedPack] = []
    catalogs: dict[str, dict[str, Any]] = {}
    catalog_origins: dict[str, str] = {}
    catalog_field_origins: dict[str, str] = {}
    organization_model_origins: dict[str, str] = {}
    merge_decisions: list[dict[str, str]] = []
    authored_kind: str
    organization: LoadedPack | None = None
    if contract.schema_version in {"2.0", "3.0"}:
        try:
            composition = CompositionSpec.model_validate(raw.get("composition") or {})
        except ValidationError as exc:
            raise _ScenarioSchemaValidationError(
                f"invalid Scenario 2.0 composition: {exc}",
                graph,
                input_kind="scenario-2.0",
                path_prefix="composition",
            ) from exc
        authored = authored_payload(raw, contract)
        authored.pop("composition", None)
        ScenarioV2Document(
            scenario_version="2.0",
            composition=composition,
            authored=authored,
        )
        selected, organization_index = _resolve_composition(
            composition, graph, resolved_project_root
        )
        if selected:
            validate_selected_pack_semantics(
                selected,
                builtin_application_ids=packaged_builtin_application_ids(),
                builtin_dns_tags=packaged_builtin_dns_tags(),
                builtin_executable_claims=packaged_builtin_executable_claims(),
                builtin_dns_domains=packaged_builtin_dns_domains(),
                builtin_persona_ids=packaged_builtin_persona_ids(),
                builtin_storage_preset_ids=packaged_builtin_storage_preset_ids(),
            )
        catalogs, catalog_origins = _merge_catalogs(selected, organization_index=organization_index)
        for pack in selected:
            catalog_field_origins.update(pack.catalog_field_origins)
        lower: dict[str, Any] = {}
        if organization_index is not None:
            organization = selected[organization_index]
            organization_model_origins = dict(organization.organization_model_origins)
            if organization.environment:
                lower["environment"] = organization.environment
            if organization.baseline_activity:
                lower["baseline_activity"] = organization.baseline_activity
        if catalogs.get("persona_catalog"):
            lower["personas"] = list(catalogs["persona_catalog"].values())
        replacement_paths: list[tuple[str, ...]] = []
        scenario_data = _merge_registered(lower, authored, replacements=replacement_paths)
        if organization is not None:
            organization_identity = organization.selected().location
            merge_decisions.extend(
                {
                    "path": ".".join(path),
                    "action": "replace",
                    "lower_layer": organization_identity,
                    "higher_layer": "scenario",
                    "winner": "scenario",
                }
                for path in sorted(set(replacement_paths))
                if path and path[0] in {"environment", "baseline_activity"}
            )
        scenario_data["version"] = "2.0"
        authored_kind = f"scenario-{contract.schema_version}"
    else:
        version = raw.get("version", "1.0")
        if version != "1.0":
            raise _ScenarioSchemaValidationError(
                "authored scenario must use version: '1.0' or scenario_version: '2.0'",
                graph,
                input_kind="scenario-1.0",
            )
        authored = authored_payload(raw, contract)
        scenario_data = copy.deepcopy(authored)
        scenario_data["version"] = "1.0"
        authored_kind = "scenario-1.0"

    try:
        scenario_data, account_effects = apply_account_transitions(scenario_data)
    except ValueError as exc:
        raise _ScenarioSchemaValidationError(
            f"invalid account transitions: {exc}",
            graph,
            input_kind=authored_kind,
            path_prefix="account_transitions",
        ) from exc
    merge_decisions.extend(
        {
            "path": "account_transitions",
            "action": effect,
            "lower_layer": "environment",
            "higher_layer": "scenario",
            "winner": "scenario",
        }
        for effect in account_effects
    )
    if context is not None:
        with overlay_project_root_scope(
            resolved_project_root, tuple(layer.path for layer in selection.overlays)
        ):
            scenario_data = merge_builtin_personas(scenario_data)
    else:
        scenario_data = merge_builtin_personas(scenario_data)
    try:
        scenario = Scenario.model_validate(scenario_data)
        if authored_kind == "scenario-1.0":
            ScenarioV1Document(scenario=scenario)
    except ValidationError as exc:
        raise _ScenarioSchemaValidationError(
            f"scenario schema validation failed: {exc}",
            graph,
            input_kind=authored_kind,
        ) from exc
    field_origins = _portable_field_origins(graph)
    evaluation_origins: dict[str, str] = {}
    if scenario.evaluation is not None or any(pack.manifest.evaluation for pack in selected):
        from evidenceforge.evaluation.policy import compose_settings, resolve_policy

        policy_layers = [
            (pack.selected().location, pack.manifest.type == "industry", pack.manifest.evaluation)
            for pack in selected
            if pack.manifest.evaluation is not None
        ]
        if scenario.evaluation is not None:
            policy_layers.append(("scenario", False, scenario.evaluation))
        try:
            policy_source = compose_settings(policy_layers, field_origins)
            resolve_policy(policy_source, scenario.baseline_activity.intensity)
        except ValueError as exc:
            raise _ScenarioSchemaValidationError(
                f"invalid evaluation settings: {exc}",
                graph,
                input_kind=authored_kind,
                path_prefix="evaluation.checks",
            ) from exc
        scenario = scenario.model_copy(update={"evaluation": policy_source.settings})
        evaluation_origins = policy_source.origins
    if generation_seed is not None:
        scenario = scenario.model_copy(update={"generation_seed": generation_seed})
    scenario, embedded_yaml_assets = _embed_scenario_assets(scenario, graph)

    project_overlays = _load_project_overlays(resolved_project_root)
    merge_decisions.extend(_project_pack_adapter_merge_decisions(catalogs, project_overlays))
    for layer in layers:
        merge_decisions.extend(
            {
                **decision,
                "higher_layer": layer.name,
                "winner": layer.name if decision["winner"] != "combined" else "combined",
            }
            for decision in _project_pack_adapter_merge_decisions(catalogs, layer.files)
        )
    industry_workflows: list[tuple[str, str, WorkflowConfig]] = []
    workflow_layers: list[tuple[str, str, WorkflowConfig]] = []
    try:
        for pack in selected:
            owner = pack_namespace(pack.manifest.publisher, pack.manifest.name)
            if pack.workflow_catalog is not None:
                target = workflow_layers if pack is organization else industry_workflows
                target.append((owner, pack.selected().location, pack.workflow_catalog))
            if pack is organization and (values := pack.baseline_activity.get("workflows")):
                workflow_layers.append(
                    (owner, pack.selected().location, WorkflowConfig.model_validate(values))
                )
        for origin, files in [
            ("project-overlay", project_overlays),
            *((layer.name, layer.files) for layer in layers),
        ]:
            if (overlay := workflow_overlay(files.get(WORKFLOW_CONFIG_PATH))) is not None:
                workflow_layers.append(("", origin, overlay))
        authored_baseline = authored.get("baseline_activity") or {}
        if "workflows" in authored_baseline:
            workflow_layers.append(
                ("", "scenario", WorkflowConfig.model_validate(authored_baseline["workflows"]))
            )
        workflow_plan = compile_workflows(
            industries=industry_workflows, layers=workflow_layers, stories=scenario.story_workflows
        )
    except (ValidationError, PackError) as exc:
        raise _ScenarioSchemaValidationError(
            f"invalid workflow configuration: {exc}",
            graph,
            input_kind=authored_kind,
            path_prefix="baseline_activity.workflows",
        ) from exc
    effective_config = EffectiveConfig(
        project_root=".",
        workflow_plan=workflow_plan,
        packaged_defaults=_load_packaged_defaults(),
        catalogs=catalogs,
        project_overlays=project_overlays,
        overlay_layers=layers,
        families=CONFIG_FAMILY_REGISTRY,
        embedded_yaml_assets=embedded_yaml_assets,
    )
    assets = _portable_source_assets(graph)
    for asset_key, content in embedded_yaml_assets.items():
        assets[f"corpora/{asset_key}"] = content
    for pack in selected:
        for relative_path, content in pack.assets.items():
            assets[
                f"packs/{pack.manifest.publisher}/{pack.manifest.type}/{pack.manifest.name}/"
                f"{pack.manifest.version}/{relative_path}"
            ] = content

    scenario_payload = scenario.model_dump(mode="json")
    effective_payload = effective_config.model_dump(mode="json")
    digests = {
        "source_graph_sha256": _source_graph_digest(graph),
        "scenario_sha256": _canonical_hash(scenario_payload),
        "effective_config_sha256": _canonical_hash(effective_payload),
    }
    digests["compiled_sha256"] = _canonical_hash(
        {
            "scenario": scenario_payload,
            "effective_config": effective_payload,
            "assets": assets,
            "packs": [pack.selected().model_dump(mode="json") for pack in selected],
        }
    )
    provenance = {
        "authored_kind": authored_kind,
        "scenario_source_count": len(graph.sources),
        "selected_pack_count": len(selected),
        "source_count": len(graph.sources),
        "source_count_scope": "scenario-source-graph",
        "field_origins": field_origins,
        **({"evaluation_origins": evaluation_origins} if evaluation_origins else {}),
        "organization_model_origins": organization_model_origins,
        "catalog_origins": catalog_origins,
        "catalog_field_origins": catalog_field_origins,
        "project_overlay_files": sorted(project_overlays),
        "merge_decisions": merge_decisions,
        "selected_packs": [pack.selected().model_dump(mode="json") for pack in selected],
        "composition_precedence": [
            "package-defaults",
            "industries",
            "organization",
            "project-overlay",
            "scenario",
        ],
        "merge_rules": {
            "registered_keyed_lists": {
                ".".join(path): key for path, key in sorted(_KEYED_LIST_FIELDS.items())
            },
            "unregistered_lists": "replace",
            "peer_industry_collision": "error",
            "organization_catalog_exports": "qualified-additive",
            "scenario_over_organization_model": "registered-merge",
        },
    }
    if context is not None:
        provenance["configuration_context"] = _context_provenance(selection, layers)
        provenance["composition_precedence"][4:4] = [layer.name for layer in layers]
    if contract.lifecycle is not None:
        provenance["artifact"] = {
            "kind": "scenario",
            "name": raw["name"],
            **({"display_name": raw["display_name"]} if raw.get("display_name") else {}),
            **contract.lifecycle.model_dump(mode="json", exclude_none=True),
        }
    return CompiledScenario(
        scenario=scenario,
        effective_config=effective_config,
        assets=assets,
        selected_packs=tuple(pack.selected() for pack in selected),
        provenance=provenance,
        digests=digests,
        authored_kind=authored_kind,  # type: ignore[arg-type]
        diagnostic_field_origins={".".join(path): source for path, source in graph.origins.items()},
    )


def with_runtime_scenario(compiled: CompiledScenario, scenario: Scenario) -> CompiledScenario:
    """Refresh scenario-dependent digests after permitted generation-time overrides."""

    scenario_payload = scenario.model_dump(mode="json")
    effective_payload = compiled.effective_config.model_dump(mode="json")
    digests = dict(compiled.digests)
    digests["scenario_sha256"] = _canonical_hash(scenario_payload)
    digests["compiled_sha256"] = _canonical_hash(
        {
            "scenario": scenario_payload,
            "effective_config": effective_payload,
            "assets": compiled.assets,
            "packs": [pack.model_dump(mode="json") for pack in compiled.selected_packs],
        }
    )
    return compiled.model_copy(update={"scenario": scenario, "digests": digests})
