"""Review inherited evaluation criteria and edit sparse declarations in their owning files."""

from __future__ import annotations

import logging
from dataclasses import replace
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from evidenceforge import __version__
from evidenceforge.artifacts.lifecycle import (
    ArtifactError,
    canonical_bytes,
    inspect_artifact,
    sha256,
)
from evidenceforge.composition.compiler import compile_scenario, compile_scenario_graph
from evidenceforge.composition.packs import PackRepository, parse_pack_cli_reference
from evidenceforge.evaluation.policy import PolicySource, compose_settings, resolve_policy
from evidenceforge.models.evaluation_policy import (
    PROTECTED,
    REFERENCES,
    VOLUME_TARGETS,
    EffectivePolicy,
    EvaluationSettings,
    ReferenceParameter,
)
from evidenceforge.schema import update_top_level
from evidenceforge.utils import LoadedSourceGraph, load_scenario_source_graph

logger = logging.getLogger(__name__)


class CriteriaEdit(BaseModel):
    """Only the fields declared at this scope, including explicit pins to a default."""

    model_config = ConfigDict(extra="forbid")
    local: EvaluationSettings
    review_digest: str = Field(min_length=1)


class CriteriaReview(BaseModel):
    """Installed controls and the values that would apply without this draft's overrides."""

    model_config = ConfigDict(extra="forbid")
    digest: str
    review_digest: str
    evaluator_version: str
    intensity: str | None
    local: EvaluationSettings
    inherited: EffectivePolicy
    protected: list[str]
    references: dict[str, dict[str, ReferenceParameter]]
    volume_targets: dict[str, int]


def inspect_criteria(
    source: Path,
    *,
    project_root: Path,
    context: Path | None = None,
    edit: CriteriaEdit | None = None,
) -> CriteriaReview:
    """Use the compiler's exact selection and config context, independent of generation output."""
    info = inspect_artifact(source)
    graph = load_scenario_source_graph(source)
    local = EvaluationSettings.model_validate(graph.data.get("evaluation", {}))
    intensity = None
    if info["kind"] == "scenario":
        if (info.get("lifecycle") or {}).get("status") == "published":
            # The frozen document owns all settings for a read-only published release.
            compiled = compile_scenario(source, project_root=project_root)
        else:
            raw = dict(graph.data)
            raw.pop("evaluation", None)
            compiled = compile_scenario_graph(
                replace(graph, data=raw), project_root=project_root, context=context
            )
        intensity = compiled.scenario.baseline_activity.intensity
        base = PolicySource.from_compiled(compiled)
        dependencies = compiled.digests
    else:
        repository = PackRepository(project_root)
        reference, kind = parse_pack_cli_reference(str(source))
        pack = repository.resolve(reference, expected_type=kind)
        industries = repository.validate_semantics(pack)
        base = compose_settings(
            [
                (p.selected().location, True, p.manifest.evaluation)
                for p in industries
                if p.manifest.evaluation
            ],
            {},
        )
        dependencies = {p.selected().location: p.digest for p in industries}
    inherited = resolve_policy(base, intensity or "low")
    digest = sha256(
        canonical_bytes(
            {
                "source": info["digest"],
                "dependencies": dependencies,
                "inherited": inherited.model_dump(mode="json"),
                "intensity": intensity,
            }
        )
    )
    if edit is not None:
        if digest != edit.review_digest:
            raise ArtifactError("The source or inherited criteria changed. Reopen Properties.")
        merged = compose_settings(
            [("inherited", False, base.settings), ("scenario", False, edit.local)], {}
        )
        resolve_policy(merged, intensity or "low")
    return CriteriaReview(
        digest=info["digest"],
        review_digest=digest,
        evaluator_version=__version__,
        intensity=intensity,
        local=local,
        inherited=inherited,
        protected=sorted(PROTECTED),
        references=REFERENCES,
        volume_targets=VOLUME_TARGETS,
    )


def _update_checks(content: bytes, checks: dict[str, Any]) -> bytes:
    """Patch changed YAML leaves so other checks keep their comments and layout."""
    text = content.decode("utf-8")
    edits: list[tuple[int, int, str]] = []

    def visit(node: yaml.Node, old: Any, new: Any) -> None:
        if old == new:
            return
        if not isinstance(node, yaml.MappingNode) or node.flow_style:
            start, end = node.start_mark.index, node.end_mark.index
            if "#" in text[start:end]:
                raise ArtifactError(
                    "Expand the commented inline evaluation mapping before editing."
                )
            value = yaml.safe_dump(new, default_flow_style=True, sort_keys=False, width=10000)
            edits.append((start, end, value.removesuffix("...\n").rstrip("\n")))
            return
        keys: set[str] = set()
        for key, child in node.value:
            if not isinstance(key, yaml.ScalarNode) or key.value in keys or key.value not in old:
                raise ArtifactError("Cannot safely edit duplicate or complex YAML keys.")
            name = key.value
            keys.add(name)
            if name in new:
                visit(child, old[name], new[name])
            else:
                # Leave comments intact when removing a field or a whole check.
                start = key.start_mark.index
                fragment = text[start : child.end_mark.index]
                if "#" not in fragment:
                    # Drop the whole block without leaving indented blank lines.
                    end = child.end_mark.index
                    if (
                        fragment.rstrip()
                        and "\n" in fragment
                        and not fragment.split("\n")[-1].strip()
                    ):
                        end -= child.end_mark.column
                    elif text[end : end + 1] == "\n":
                        end += 1
                    edits.append((start - key.start_mark.column, end, ""))
                else:
                    for token in yaml.scan(fragment):
                        if token.end_mark.index > token.start_mark.index:
                            edits.append(
                                (start + token.start_mark.index, start + token.end_mark.index, "")
                            )
        additions = {key: value for key, value in new.items() if key not in keys}
        if additions:
            first = node.value[0][0].start_mark
            lines = yaml.safe_dump(additions, sort_keys=False).rstrip("\n").splitlines()
            indent = " " * first.column
            # Insert before the indentation. A removal in the same edit can delete
            # that entire first line, including the indent of its old key.
            start = first.index - first.column
            edits.append((start, start, "".join(indent + line + "\n" for line in lines)))

    try:
        before = yaml.safe_load(text)
        after = dict(before)
        if checks:
            after["evaluation"] = {"checks": checks}
        else:
            after.pop("evaluation", None)
        if before == after:
            return content
        if "evaluation" not in before:
            text = update_top_level(content, {"evaluation": after["evaluation"]}).decode("utf-8")
        else:
            node = yaml.compose(text, Loader=yaml.SafeLoader)
            if not isinstance(node, yaml.MappingNode) or node.flow_style:
                raise ArtifactError("Expected a block-style YAML document.")
            visit(node, before, after)
            for start, end, replacement in sorted(edits, reverse=True):
                text = text[:start] + replacement + text[end:]
        if not after and yaml.safe_load(text) is None:
            text = text.rstrip() + "\n{}\n"
        if yaml.safe_load(text) != after:
            raise ArtifactError("Cannot safely update these YAML declarations.")
    except yaml.YAMLError as exc:
        raise ArtifactError("Cannot safely update these YAML declarations.") from exc
    return text.encode("utf-8")


def edit_criteria_sources(
    files: dict[str, bytes], graph: LoadedSourceGraph, base: Path, local: EvaluationSettings
) -> None:
    """Keep each leaf in the declaring include, even when a check spans files."""
    prefix = ("evaluation", "checks")
    owners: dict[Path, dict[str, Any]] = {
        owner: {} for path, owner in graph.origins.items() if path[:1] == ("evaluation",)
    }
    for check_id, check in local.checks.items():
        for field, value in check.model_dump().items():
            path = (*prefix, check_id, field)
            for name, setting in value.items() if field == "reference" else [(None, value)]:
                leaf = (*path, name) if name is not None else path
                owner = next(
                    (
                        graph.origins[leaf[:i]]
                        for i in range(len(leaf), 0, -1)
                        if leaf[:i] in graph.origins
                    ),
                    graph.root,
                )
                fields = owners.setdefault(owner, {}).setdefault(check_id, {})
                if name is None:
                    fields[field] = setting
                else:
                    fields.setdefault(field, {})[name] = setting
    for owner, checks in owners.items():
        name = owner.relative_to(base).as_posix()
        files[name] = _update_checks(files[name], checks)
