"""Authored baseline workflows and frozen workflow inputs."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

WorkflowId = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]
WorkflowRef = Annotated[str, Field(pattern=r"^(?:[a-z0-9][a-z0-9_/-]*:)?[a-z][a-z0-9_-]{0,63}$")]
AwareTime = Annotated[datetime, Field()]
WORKFLOW_CONFIG_PATH = "activity/workflow_catalog.yaml"


class WorkflowModel(BaseModel):
    """Strict, immutable workflow input."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class EditDocumentStep(WorkflowModel):
    """Spend foreground effort producing a document revision."""

    type: Literal["edit_document"]
    effort_seconds: tuple[
        Annotated[int, Field(ge=1, le=43200)], Annotated[int, Field(ge=1, le=43200)]
    ]
    on_saved: WorkflowId | None = None
    on_unavailable: WorkflowId | None = None

    @field_validator("effort_seconds")
    @classmethod
    def ordered_effort(cls, value: tuple[int, int]) -> tuple[int, int]:
        if value[0] > value[1]:
            raise ValueError("effort_seconds must be an ordered [minimum, maximum] pair")
        return value


class SendDocumentStep(WorkflowModel):
    """Attach the saved document and submit it for delivery."""

    type: Literal["send_document"]
    think_seconds: Annotated[int, Field(ge=1, le=3600)] = 10
    on_delivered: WorkflowId | None = None
    on_unavailable: WorkflowId | None = None


WorkflowStep = Annotated[EditDocumentStep | SendDocumentStep, Field(discriminator="type")]


class WorkflowTemplate(WorkflowModel):
    """A bounded graph of typed steps using one actor and document."""

    start: WorkflowId
    steps: dict[WorkflowId, WorkflowStep] = Field(min_length=1, max_length=12)

    @model_validator(mode="after")
    def validate_graph(self) -> WorkflowTemplate:
        def visit(step_id: str, stack: frozenset[str], has_file: bool) -> None:
            if step_id in stack:
                raise ValueError(f"workflow step {step_id!r} forms a cycle")
            step = self.steps.get(step_id)
            if step is None:
                raise ValueError(f"unknown workflow step {step_id!r}")
            if (step_id, has_file) in checked:
                return
            if isinstance(step, SendDocumentStep) and not has_file:
                raise ValueError(f"workflow step {step_id!r} needs a saved document on every path")
            checked.add((step_id, has_file))
            visited.add(step_id)
            descendants = stack | {step_id}
            if isinstance(step, EditDocumentStep) and step.on_saved:
                visit(step.on_saved, descendants, True)
            if isinstance(step, SendDocumentStep) and step.on_delivered:
                visit(step.on_delivered, descendants, has_file)
            if step.on_unavailable:
                visit(step.on_unavailable, descendants, has_file)

        visited: set[str] = set()
        checked: set[tuple[str, bool]] = set()
        visit(self.start, frozenset(), False)
        if unused := sorted(self.steps.keys() - visited):
            raise ValueError(f"unreachable workflow steps: {', '.join(unused)}")
        return self


class WorkflowAudience(WorkflowModel):
    """Select workflow participants by user, group, or persona."""

    users: list[str] = Field(default_factory=list, max_length=256)
    groups: list[str] = Field(default_factory=list, max_length=32)
    personas: list[str] = Field(default_factory=list, max_length=32)


class WorkflowCadence(WorkflowModel):
    """Daily local scheduling with an optional deterministic spread."""

    local_time: str = Field(pattern=r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")
    timezone: str | None = None
    spread_minutes: int = Field(default=0, ge=0, le=120)
    weekdays: list[int] = Field(default_factory=lambda: [0, 1, 2, 3, 4], max_length=7)

    @field_validator("timezone")
    @classmethod
    def valid_timezone(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                ZoneInfo(value)
            except (ValueError, ZoneInfoNotFoundError) as exc:
                raise ValueError(f"unknown time zone {value!r}") from exc
        return value

    @field_validator("weekdays")
    @classmethod
    def valid_weekdays(cls, value: list[int]) -> list[int]:
        if not value or len(set(value)) != len(value) or not set(value) <= set(range(7)):
            raise ValueError("weekdays must contain distinct values in 0–6")
        return value


class WorkflowRequirement(WorkflowModel):
    """One required start with optional story-critical step deadlines."""

    start_at: AwareTime
    start_by: AwareTime
    milestones: dict[WorkflowId, AwareTime | None] = Field(default_factory=dict, max_length=12)

    @model_validator(mode="after")
    def validate_window(self) -> WorkflowRequirement:
        dates = [self.start_at, self.start_by, *self.milestones.values()]
        if any(value is not None and value.utcoffset() is None for value in dates):
            raise ValueError("workflow timestamps must include a time zone")
        if self.start_by < self.start_at:
            raise ValueError("start_by precedes start_at")
        if any(value is not None and value < self.start_at for value in self.milestones.values()):
            raise ValueError("a workflow milestone precedes start_at")
        return self


class WorkflowAssignment(WorkflowModel):
    """Bind a reusable workflow to an audience, document and cadence."""

    template: WorkflowRef
    authors: WorkflowAudience = Field(default_factory=WorkflowAudience)
    recipients: WorkflowAudience = Field(default_factory=WorkflowAudience)
    filename: str = "office_report_{work_date}.csv"
    subject: str = Field(default="Team update", min_length=1, max_length=160, pattern=r"^[^\r\n]+$")
    cadence: WorkflowCadence | None = None
    required: WorkflowRequirement | None = None
    participation: float = Field(default=1.0, gt=0, le=1)

    @field_validator("filename")
    @classmethod
    def valid_filename(cls, value: str) -> str:
        rendered = value.replace("{work_date}", "2026-12-10").replace("{user}", "employee")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_. -]{0,119}\.csv", rendered, re.IGNORECASE):
            raise ValueError(
                "pilot filenames must be CSV names with only {work_date} or {user} tokens"
            )
        return value

    @model_validator(mode="after")
    def one_schedule(self) -> WorkflowAssignment:
        if (self.cadence is None) == (self.required is None):
            raise ValueError("specify exactly one of cadence or required")
        return self


class WorkflowAssignmentPatch(WorkflowModel):
    """Replace specified assignment fields or disable an inherited assignment."""

    enabled: bool = True
    authors: WorkflowAudience | None = None
    recipients: WorkflowAudience | None = None
    filename: str | None = None
    subject: str | None = None
    cadence: WorkflowCadence | None = None
    required: WorkflowRequirement | None = None
    participation: float | None = Field(default=None, gt=0, le=1)
    template: WorkflowRef | None = None


class WorkflowInterruption(WorkflowModel):
    """An authored foreground commitment for a workflow participant."""

    user: str = Field(min_length=1, max_length=80)
    start: AwareTime
    end: AwareTime

    @model_validator(mode="after")
    def validate_interval(self) -> WorkflowInterruption:
        if self.start.utcoffset() is None or self.end.utcoffset() is None or self.end <= self.start:
            raise ValueError("workflow interruption needs an ordered time zone-aware interval")
        return self


class WorkflowProfile(WorkflowModel):
    """Named collection of ambient workflow assignments."""

    assignments: dict[WorkflowId, WorkflowAssignment] = Field(default_factory=dict, max_length=32)


class WorkflowConfig(WorkflowModel):
    """Share one authoring shape across overlays and scenario baseline inputs."""

    definitions: dict[WorkflowRef, WorkflowTemplate] = Field(default_factory=dict, max_length=32)
    profiles: dict[WorkflowRef, WorkflowProfile] = Field(default_factory=dict, max_length=16)
    profile: WorkflowRef | Literal["none"] | None = None
    fallback_profile: WorkflowRef | None = None
    assignments: dict[WorkflowRef, WorkflowAssignment] = Field(default_factory=dict, max_length=32)
    assignment_overrides: dict[WorkflowRef, WorkflowAssignmentPatch] = Field(
        default_factory=dict, max_length=32
    )
    interruptions: list[WorkflowInterruption] = Field(default_factory=list, max_length=256)


class WorkflowCatalogDocument(WorkflowModel):
    """Optional catalog file owned by a pack or the installed package."""

    workflow_catalog: WorkflowConfig


class WorkflowPlan(WorkflowModel):
    """Captured definition and assignment inputs used by generation and evaluation."""

    profile: str | None = None
    profile_origin: str | None = None
    definitions: dict[str, WorkflowTemplate]
    assignments: dict[str, WorkflowAssignment]
    interruptions: list[WorkflowInterruption] = Field(default_factory=list)


class WorkflowOccurrence(WorkflowModel):
    """Bounded checkpoint state and outcome for one selected occurrence."""

    occurrence_id: str
    assignment: str
    username: str
    hostname: str
    recipient: str
    filename: str
    work_date: str
    ready_at: datetime
    step: str
    status: Literal["pending", "completed", "abandoned"] = "pending"
    start_by: datetime | None = None
    started_at: datetime | None = None
    remaining_seconds: float | None = None
    pid: int = 0
    process_id: str = ""
    logon_id: str = ""
    file_path: str = ""
    artifact_version: str = ""
    payload: str = ""
    message_id: str = ""
    eml_path: str = ""
    attachment_sha256: str = ""
    milestones: dict[str, datetime] = Field(default_factory=dict)
    pauses: int = 0
    reason: str = ""


class WorkflowLifecycle(WorkflowModel):
    """Bounded lifecycle accounting sealed with generated evidence."""

    counts: dict[str, dict[str, int]] = Field(default_factory=dict)
    required: dict[str, WorkflowOccurrence] = Field(default_factory=dict)
    samples: dict[str, WorkflowOccurrence] = Field(default_factory=dict)
    active: dict[str, WorkflowOccurrence] = Field(default_factory=dict)
