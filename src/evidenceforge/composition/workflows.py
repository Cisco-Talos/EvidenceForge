"""Resolve the workflow catalog and its packaged fallback profile."""

from __future__ import annotations

from typing import Any

from evidenceforge.config import get_config_directory
from evidenceforge.models.exceptions import PackError
from evidenceforge.models.workflows import (
    SERVER_BACKUP_ACTIONS,
    WORKFLOW_CONFIG_PATH,
    RoutineActivityStep,
    StoryWorkflowAssignment,
    WorkflowAssignment,
    WorkflowAssignmentPatch,
    WorkflowCatalogDocument,
    WorkflowConfig,
    WorkflowInterruption,
    WorkflowPlan,
    WorkflowProfile,
    WorkflowTemplate,
)
from evidenceforge.utils.yaml_loader import load_yaml_file


def _qualified(owner: str, name: str) -> str:
    return f"{owner}:{name}" if owner and ":" not in name and name != "none" else name


def _qualify_assignment(assignment: WorkflowAssignment, owner: str) -> WorkflowAssignment:
    return assignment.model_copy(update={"template": _qualified(owner, assignment.template)})


def compile_workflows(
    *,
    industries: list[tuple[str, str, WorkflowConfig]],
    layers: list[tuple[str, str, WorkflowConfig]],
    stories: dict[str, StoryWorkflowAssignment] | None = None,
) -> WorkflowPlan:
    """Select one profile, apply exact named overrides, and freeze referenced graphs."""

    builtin_document = WorkflowCatalogDocument.model_validate(
        load_yaml_file(get_config_directory() / WORKFLOW_CONFIG_PATH)
    )
    builtin = builtin_document.workflow_catalog
    definitions: dict[str, WorkflowTemplate] = {}
    profiles: dict[str, WorkflowProfile] = {}
    explicit_assignments: dict[str, WorkflowAssignment] = {}
    patches: list[tuple[str, WorkflowAssignmentPatch]] = []
    interruptions: list[WorkflowInterruption] = []
    choices: dict[str, list[str]] = {}
    selected: str | None = None
    selected_origin: str | None = None
    fallback: str | None = None
    fallback_origin: str | None = None

    for owner, origin, layer in [("builtin", "package-defaults", builtin), *industries, *layers]:
        definitions.update(
            {_qualified(owner, key): value for key, value in layer.definitions.items()}
        )
        profiles.update(
            {
                _qualified(owner, key): profile.model_copy(
                    update={
                        "assignments": {
                            assignment_id: _qualify_assignment(assignment, owner)
                            for assignment_id, assignment in profile.assignments.items()
                        }
                    }
                )
                for key, profile in layer.profiles.items()
            }
        )
        explicit_assignments.update(
            {
                _qualified(owner, key): _qualify_assignment(assignment, owner)
                for key, assignment in layer.assignments.items()
            }
        )
        for key, patch in layer.assignment_overrides.items():
            if patch.template is not None:
                patch = patch.model_copy(update={"template": _qualified(owner, patch.template)})
            patches.append((_qualified(owner, key), patch))
        interruptions.extend(layer.interruptions)
        if layer.fallback_profile is not None:
            fallback = _qualified(owner, layer.fallback_profile)
            fallback_origin = f"{origin}.fallback_profile"
    for owner, origin, layer in industries:
        if layer.profile is not None:
            choices.setdefault(_qualified(owner, layer.profile), []).append(origin)
    for owner, origin, layer in layers:
        if layer.profile is not None:
            selected, selected_origin = _qualified(owner, layer.profile), origin
    if selected is None:
        if len(choices) > 1:
            details = ", ".join(
                f"{profile} ({', '.join(origins)})" for profile, origins in choices.items()
            )
            raise PackError(
                f"Conflicting industry workflow profiles: {details}. Select one explicitly."
            )
        if choices:
            selected, origins = next(iter(choices.items()))
            selected_origin = ", ".join(origins)
        elif fallback is not None:
            selected, selected_origin = fallback, fallback_origin

    assignments: dict[str, WorkflowAssignment] = {}
    if selected not in {None, "none"}:
        profile = profiles.get(selected)
        if profile is None:
            raise PackError(f"Unknown workflow profile {selected!r} selected by {selected_origin}")
        namespace = selected.rpartition(":")[0]
        assignments.update({_qualified(namespace, k): v for k, v in profile.assignments.items()})
    assignments.update(explicit_assignments)
    automatic_ids = {
        _qualified(ref.rpartition(":")[0], key)
        for ref, profile in profiles.items()
        for key, assignment in profile.assignments.items()
        if assignment.automatic
    }
    automatic_selected = {key for key, assignment in assignments.items() if assignment.automatic}
    disabled: set[str] = set()
    for key, patch in patches:
        if key not in assignments:
            if key in automatic_ids:
                continue
            raise PackError(f"Workflow assignment override {key!r} has no inherited assignment")
        fields = patch.model_dump(exclude_unset=True, exclude={"enabled"})
        if fields.get("required") is not None and "cadence" not in fields:
            fields["cadence"] = None
        if fields.get("cadence") is not None and "required" not in fields:
            fields["required"] = None
        original = assignments[key].model_dump()
        if key in automatic_selected:
            structured_fields = (
                "authors",
                "recipients",
                "cadence",
                "workspace",
                "shared_file",
                "resource",
            )
            for name in structured_fields:
                patch_value = fields.get(name)
                if isinstance(patch_value, dict) and isinstance(original.get(name), dict):
                    if name == "workspace":
                        sources = original[name].get("source")
                        if isinstance(sources, dict) and isinstance(
                            patch_value.get("source"), dict
                        ):
                            patch_value["source"] = sources | patch_value["source"]
                    fields[name] = original[name] | patch_value
        if fields.get("required") is not None:
            fields["automatic"] = False
        assignments[key] = WorkflowAssignment.model_validate(original | fields)
        if "enabled" in patch.model_fields_set:
            if patch.enabled:
                disabled.discard(key)
            else:
                disabled.add(key)
    active = {key: value for key, value in assignments.items() if key not in disabled}
    stories = stories or {}
    if collisions := active.keys() & stories.keys():
        raise PackError(f"Story and baseline workflow assignments share ids: {sorted(collisions)}")
    if any(assignment.attachment_fixture is not None for assignment in active.values()):
        raise PackError(
            "Packaged attachment fixtures require an explicit story_workflows assignment"
        )
    active.update(stories)
    if len(active) > 64 or len(interruptions) > 256:
        raise PackError("Resolved workflows exceed 64 assignments or 256 interruption windows")
    required_definitions: dict[str, WorkflowTemplate] = {}
    for key, assignment in active.items():
        template = definitions.get(assignment.template)
        if template is None:
            raise PackError(
                f"Workflow assignment {key!r} references unknown template {assignment.template!r}"
            )
        if bool(template.initial_document) != bool(assignment.attachment_fixture):
            raise PackError(
                f"Workflow assignment {key!r} and its template disagree on a starting fixture"
            )
        if assignment.shared_file is not None and not template.uses_shared_file():
            raise PackError(f"Workflow assignment {key!r} binds a share to a non-SMB template")
        if template.uses_shared_file() and assignment.documents:
            raise PackError(f"Workflow assignment {key!r} must bind a seeded share file")
        if assignment.reply_count is not None and not template.uses_plain_mail():
            raise PackError(
                f"Workflow assignment {key!r} supplies reply_count without a conversation"
            )
        if assignment.mail_topics and not template.uses_plain_mail():
            raise PackError(
                f"Workflow assignment {key!r} supplies mail topics without a conversation"
            )
        if template.uses_plain_mail() and assignment.documents:
            raise PackError(f"Workflow assignment {key!r} cannot attach documents to plain mail")
        if assignment.workspace is not None and not template.uses_workspace():
            raise PackError(
                f"Workflow assignment {key!r} binds a workspace to an unrelated template"
            )
        if template.uses_workspace() and assignment.documents:
            raise PackError(f"Workflow assignment {key!r} cannot bind office document profiles")
        if (
            assignment.shared_file is not None
            and assignment.shared_file.revision == "published"
            and not template.hands_off()
        ):
            raise PackError(f"Workflow assignment {key!r} has no publication to hand off")
        if assignment.resource is not None and not template.uses_routine():
            raise PackError(
                f"Workflow assignment {key!r} binds a resource to an unrelated template"
            )
        if template.uses_routine() and assignment.documents:
            raise PackError(f"Workflow assignment {key!r} cannot bind office document profiles")
        if (
            assignment.cadence is not None
            and assignment.cadence.local_time == "shift"
            and any(
                isinstance(step, RoutineActivityStep) and step.action in SERVER_BACKUP_ACTIONS
                for step in template.steps.values()
            )
        ):
            raise PackError(f"Server backup workflow {key!r} needs a wall-clock cadence")
        required_definitions[assignment.template] = template
    fixtures = {
        assignment.attachment_fixture: builtin_document.document_fixtures[
            assignment.attachment_fixture.partition(":")[2]
        ]
        for assignment in stories.values()
    }
    return WorkflowPlan(
        profile=selected,
        profile_origin=selected_origin,
        definitions=required_definitions,
        assignments=active,
        interruptions=interruptions,
        document_fixtures=fixtures,
    )


def workflow_overlay(document: dict[str, Any] | None) -> WorkflowConfig | None:
    """Parse the supported workflow overlay file when present."""

    if document is None:
        return None
    return WorkflowCatalogDocument.model_validate(document).workflow_catalog
