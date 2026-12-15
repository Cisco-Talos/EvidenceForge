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
DEFAULT_WORKFLOW_PROFILE = "builtin:workstation_background"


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


class ReceiveDocumentStep(WorkflowModel):
    """Switch to the recipient and retrieve the attachment after delivery."""

    type: Literal["receive_document"]
    on_received: WorkflowId | None = None
    on_unavailable: WorkflowId | None = None


class OpenDocumentStep(WorkflowModel):
    """Open the exact downloaded revision in the installed editor."""

    type: Literal["open_document"]
    on_opened: WorkflowId | None = None
    on_unavailable: WorkflowId | None = None


class PublishSharedFileStep(WorkflowModel):
    """Update a configured file on a modeled SMB share."""

    type: Literal["publish_shared_file"]
    on_published: WorkflowId | None = None
    on_unavailable: WorkflowId | None = None


class ReadSharedFileStep(WorkflowModel):
    """Hand off to the selected colleague and read the shared file."""

    type: Literal["read_shared_file"]
    on_read: WorkflowId | None = None
    on_unavailable: WorkflowId | None = None


class MailConversationStep(WorkflowModel):
    """Deliver a plain message and a bounded number of replies."""

    type: Literal["mail_conversation"]
    replies: int = Field(default=1, ge=1, le=5)
    opening: str = Field(
        default="Could you confirm the details when you have a moment?",
        min_length=1,
        max_length=1000,
    )
    responses: tuple[Annotated[str, Field(min_length=1, max_length=1000)], ...] = Field(
        default=("That works for me. Thank you.",), min_length=1, max_length=5
    )
    think_seconds: int = Field(default=20, ge=1, le=3600)


class WorkspaceLoopStep(WorkflowModel):
    """Repeat editor work and a local build/test cycle on one workspace."""

    type: Literal["workspace_loop"]
    build: bool = True
    iterations: tuple[Annotated[int, Field(ge=1, le=6)], Annotated[int, Field(ge=1, le=6)]] = (2, 4)
    effort_seconds: tuple[
        Annotated[int, Field(ge=1, le=7200)], Annotated[int, Field(ge=1, le=7200)]
    ] = (90, 420)
    command_seconds: tuple[
        Annotated[int, Field(ge=1, le=30)], Annotated[int, Field(ge=1, le=30)]
    ] = (2, 8)

    @model_validator(mode="after")
    def ordered_ranges(self) -> WorkspaceLoopStep:
        if any(
            low > high for low, high in (self.iterations, self.effort_seconds, self.command_seconds)
        ):
            raise ValueError("workspace iteration and duration bounds must be ordered")
        return self


WorkspaceName = Annotated[
    str, Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
]
WorkspaceSource = Annotated[
    str, Field(min_length=3, max_length=80, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*\.(c|py|cs|ps1)$")
]
WorkflowPlatform = Literal["windows", "linux", "macos"]
WorkspaceSources = WorkspaceSource | dict[WorkflowPlatform, WorkspaceSource]


class WorkflowWorkspace(WorkflowModel):
    """A bounded project and source file under the participant's simulated home."""

    name: WorkspaceName
    source: WorkspaceSources

    def source_for(self, platform: str) -> str:
        """Select the filename for a modeled workstation platform."""
        if isinstance(self.source, str):
            return self.source
        return next((source for name, source in self.source.items() if name == platform), "")


RoutineAction = Literal[
    "commitment",
    "download",
    "open_file",
    "submit_form",
    "sync_repository",
    "sync_dependencies",
    "service_health",
    "remote_diagnostic",
    "package_refresh",
    "web_service_status",
    "web_health_probe",
    "backup_copy",
    "backup_verify",
    "database_primary_status",
    "database_replica_status",
    "mail_queue_status",
    "mail_delivery_probe",
    "directory_primary_status",
    "directory_peer_status",
]

SERVER_BACKUP_ACTIONS = frozenset({"backup_copy", "backup_verify"})
SERVER_DATABASE_ACTIONS = frozenset({"database_primary_status", "database_replica_status"})
SERVER_MAIL_ACTIONS = frozenset({"mail_queue_status", "mail_delivery_probe"})
SERVER_DIRECTORY_ACTIONS = frozenset({"directory_primary_status", "directory_peer_status"})
SERVER_WEB_ACTIONS = frozenset({"web_service_status", "web_health_probe"})
SERVER_FAMILIES = (
    SERVER_BACKUP_ACTIONS,
    SERVER_DATABASE_ACTIONS,
    SERVER_MAIL_ACTIONS,
    SERVER_DIRECTORY_ACTIONS,
    SERVER_WEB_ACTIONS,
)
SERVER_ACTIONS = frozenset.union(*SERVER_FAMILIES)


class RoutineActivityStep(WorkflowModel):
    """Schedule one bounded routine action through an existing evidence owner."""

    type: Literal["routine_activity"]
    action: RoutineAction
    effort_seconds: tuple[
        Annotated[int, Field(ge=1, le=14400)], Annotated[int, Field(ge=1, le=14400)]
    ] = (15, 60)
    on_completed: WorkflowId | None = None
    on_unavailable: WorkflowId | None = None

    @field_validator("effort_seconds")
    @classmethod
    def ordered_effort(cls, value: tuple[int, int]) -> tuple[int, int]:
        if value[0] > value[1]:
            raise ValueError("routine effort_seconds must use ordered bounds")
        return value


WorkflowShareRef = Annotated[
    str, Field(min_length=3, max_length=256, pattern=r"^[^\s/\\]+\.[^\s/\\]+$")
]
WorkflowSeedRef = Annotated[str, Field(max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]*$")]


class WorkflowBackupSource(WorkflowModel):
    """An exact seeded file that a backup job is allowed to copy."""

    share: WorkflowShareRef
    file_ref: WorkflowSeedRef


class WorkflowResource(WorkflowModel):
    """Bind a routine to modeled hosts, request paths, and an inert local filename."""

    system: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,127}$")
    path: str | None = Field(default=None, pattern=r"^/[a-zA-Z0-9/_.-]{1,180}$")
    dependency_system: str | None = Field(
        default=None, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,127}$"
    )
    dependency_path: str | None = Field(default=None, pattern=r"^/[a-zA-Z0-9/_.-]{1,180}$")
    workspace: WorkflowId | None = None
    file: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,96}\.csv$")
    service: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
    peer_system: str | None = Field(
        default=None, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,127}$", exclude_if=lambda v: v is None
    )
    probe_recipient: str | None = Field(
        default=None,
        min_length=3,
        max_length=254,
        pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$",
        exclude_if=lambda v: v is None,
    )
    service_account: str | None = Field(
        default=None,
        min_length=1,
        max_length=80,
        pattern=r"^[A-Za-z0-9._$-]+$",
        exclude_if=lambda v: v is None,
    )
    backup_source: WorkflowBackupSource | None = Field(default=None, exclude_if=lambda v: v is None)
    archive_share: WorkflowShareRef | None = Field(default=None, exclude_if=lambda v: v is None)
    rpc_port: int | None = Field(default=None, ge=49152, le=65535, exclude_if=lambda v: v is None)

    @model_validator(mode="after")
    def safe_paths(self) -> WorkflowResource:
        if any(
            path and any(part in {"", ".", ".."} for part in path[1:].split("/"))
            for path in (self.path, self.dependency_path)
        ):
            raise ValueError("routine request paths must have ordinary nonempty path segments")
        return self


WorkflowStep = Annotated[
    EditDocumentStep
    | SendDocumentStep
    | ReceiveDocumentStep
    | OpenDocumentStep
    | PublishSharedFileStep
    | ReadSharedFileStep
    | MailConversationStep
    | WorkspaceLoopStep
    | RoutineActivityStep,
    Field(discriminator="type"),
]
ResponseDelay = tuple[
    Annotated[int, Field(ge=0, le=86_400)], Annotated[int, Field(ge=0, le=86_400)]
]
DEFAULT_RESPONSE_DELAY_SECONDS: ResponseDelay = (300, 7200)
ATTACHMENT_ACCESS_SECONDS = 12.0


class WorkflowTemplate(WorkflowModel):
    """A bounded graph of typed steps using one document and at most one handoff."""

    start: WorkflowId
    initial_document: Literal["fixture"] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    steps: dict[WorkflowId, WorkflowStep] = Field(min_length=1, max_length=12)

    @model_validator(mode="after")
    def validate_server_actions(self) -> WorkflowTemplate:
        """Keep each server graph on one binding and guard verification prerequisites."""
        routine = {
            key: step for key, step in self.steps.items() if isinstance(step, RoutineActivityStep)
        }
        actions = {step.action for step in routine.values()}
        if not actions & SERVER_ACTIONS:
            return self
        if not any(actions <= family for family in SERVER_FAMILIES):
            raise ValueError("server workflow steps must use a single server operation family")
        for successor, prerequisite in (
            ("backup_verify", "backup_copy"),
            ("mail_delivery_probe", "mail_queue_status"),
        ):
            for key, step in routine.items():
                if step.action != successor:
                    continue
                parents = [node for node in routine.values() if node.on_completed == key]
                if (
                    key == self.start
                    or not parents
                    or any(node.action != prerequisite for node in parents)
                    or any(node.on_unavailable == key for node in routine.values())
                ):
                    raise ValueError(f"{successor} requires a successful {prerequisite} step")
        return self

    @model_validator(mode="after")
    def validate_graph(self) -> WorkflowTemplate:
        if self.uses_plain_mail() or self.uses_workspace():
            if len(self.steps) != 1 or self.start not in self.steps or self.initial_document:
                raise ValueError(
                    "a conversation or workspace loop must be the only step in its template"
                )
            return self
        if self.uses_routine() and (
            self.initial_document is not None
            or not all(isinstance(step, RoutineActivityStep) for step in self.steps.values())
        ):
            raise ValueError("routine activity steps cannot mix with document, mail, or SMB steps")
        if self.uses_shared_file() and (
            self.initial_document is not None
            or any(
                not isinstance(step, (PublishSharedFileStep, ReadSharedFileStep))
                for step in self.steps.values()
            )
        ):
            raise ValueError("shared-file workflow steps use an SMB file binding")

        node_is_singleton = len(self.steps) == 1

        def visit(
            step_id: str, stack: frozenset[str], has_file: bool, reviewer: bool, delivered: bool
        ) -> None:
            if step_id in stack:
                raise ValueError(f"workflow step {step_id!r} forms a cycle")
            step = self.steps.get(step_id)
            if step is None:
                raise ValueError(f"unknown workflow step {step_id!r}")
            standalone_read = isinstance(step, ReadSharedFileStep) and node_is_singleton
            if isinstance(step, (ReceiveDocumentStep, ReadSharedFileStep)) and not standalone_read:
                if not delivered or reviewer:
                    raise ValueError(
                        f"workflow step {step_id!r} needs a preceding delivery and only one handoff"
                    )
                reviewer = True
                has_file = False
            if isinstance(step, PublishSharedFileStep) and reviewer:
                raise ValueError("a shared-file publication must run before the handoff")
            if step_id in phases and phases[step_id] != reviewer:
                raise ValueError(f"workflow step {step_id!r} must belong to one participant")
            phases[step_id] = reviewer
            if (step_id, has_file) in checked:
                return
            if isinstance(step, SendDocumentStep) and not has_file:
                raise ValueError(f"workflow step {step_id!r} needs a saved document on every path")
            if isinstance(step, OpenDocumentStep) and not (reviewer and has_file):
                raise ValueError(
                    f"workflow step {step_id!r} needs a received document on every path"
                )
            checked.add((step_id, has_file))
            visited.add(step_id)
            descendants = stack | {step_id}
            if isinstance(step, EditDocumentStep) and step.on_saved:
                visit(step.on_saved, descendants, True, reviewer, False)
            if isinstance(step, SendDocumentStep) and step.on_delivered:
                visit(step.on_delivered, descendants, has_file, reviewer, True)
            if isinstance(step, ReceiveDocumentStep) and step.on_received:
                visit(step.on_received, descendants, True, reviewer, False)
            if isinstance(step, OpenDocumentStep) and step.on_opened:
                visit(step.on_opened, descendants, True, reviewer, False)
            if isinstance(step, PublishSharedFileStep) and step.on_published:
                visit(step.on_published, descendants, False, reviewer, True)
            if isinstance(step, ReadSharedFileStep) and step.on_read:
                visit(step.on_read, descendants, False, reviewer, False)
            if isinstance(step, RoutineActivityStep) and step.on_completed:
                visit(step.on_completed, descendants, has_file, reviewer, False)
            if step.on_unavailable:
                visit(step.on_unavailable, descendants, has_file, reviewer, False)

        visited: set[str] = set()
        checked: set[tuple[str, bool]] = set()
        phases: dict[str, bool] = {}
        visit(self.start, frozenset(), self.initial_document == "fixture", False, False)
        if unused := sorted(self.steps.keys() - visited):
            raise ValueError(f"unreachable workflow steps: {', '.join(unused)}")
        return self

    def hands_off(self) -> bool:
        """Whether a selected recipient must be able to run workflow steps."""
        return any(
            isinstance(step, (ReceiveDocumentStep, MailConversationStep))
            or (isinstance(step, ReadSharedFileStep) and key != self.start)
            for key, step in self.steps.items()
        )

    def uses_plain_mail(self) -> bool:
        """Whether the template binds mail clients without a document editor."""

        return any(isinstance(step, MailConversationStep) for step in self.steps.values())

    def uses_routine(self) -> bool:
        """Whether the template uses the routine activity bindings."""

        return any(isinstance(step, RoutineActivityStep) for step in self.steps.values())

    def uses_server_actions(self) -> bool:
        """Return whether the graph needs a modeled server binding."""
        return any(
            isinstance(step, RoutineActivityStep) and step.action in SERVER_ACTIONS
            for step in self.steps.values()
        )

    def uses_workspace(self) -> bool:
        """Whether the workflow owns one participant's local project."""

        return any(isinstance(step, WorkspaceLoopStep) for step in self.steps.values())

    def uses_shared_file(self) -> bool:
        """Whether the graph binds to a file on an SMB share."""
        return any(
            isinstance(step, (PublishSharedFileStep, ReadSharedFileStep))
            for step in self.steps.values()
        )


class WorkflowAudience(WorkflowModel):
    """Select workflow participants by user, group, or persona."""

    users: list[str] = Field(default_factory=list, max_length=256)
    groups: list[str] = Field(default_factory=list, max_length=32)
    personas: list[str] = Field(default_factory=list, max_length=32)


WorkflowLocalTime = Annotated[str, Field(pattern=r"^(?:shift|(?:[01][0-9]|2[0-3]):[0-5][0-9])$")]


class WorkflowCadence(WorkflowModel):
    """Daily local scheduling with an optional deterministic spread."""

    local_time: WorkflowLocalTime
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


class WorkflowDocumentProfile(WorkflowModel):
    """A bounded pool of coherent rows for one kind of office document."""

    title: str = Field(min_length=1, max_length=80, pattern=r"^[^\r\n]+$")
    columns: list[Annotated[str, Field(min_length=1, max_length=60)]] = Field(
        min_length=1, max_length=8
    )
    rows: list[list[Annotated[str, Field(max_length=160)]]] = Field(min_length=1, max_length=48)
    rows_per_document: tuple[int, int] = (2, 3)
    personas: list[str] = Field(default_factory=list, max_length=32, exclude_if=lambda v: not v)

    @model_validator(mode="after")
    def check_rows(self) -> WorkflowDocumentProfile:
        names = [column.casefold() for column in self.columns]
        if len(set(names)) != len(names) or set(names) & {"date", "prepared_by"}:
            raise ValueError("document columns must be distinct and exclude date and prepared_by")
        if any(len(row) != len(self.columns) for row in self.rows):
            raise ValueError("each document row must have a value for every column")
        low, high = self.rows_per_document
        if not 1 <= low <= high <= len(self.rows):
            raise ValueError("rows_per_document must be ordered and fit the available rows")
        return self


class WorkflowSharedFile(WorkflowModel):
    """Bind a seeded file on one modeled share and choose the pickup policy."""

    share: WorkflowShareRef
    file_ref: WorkflowSeedRef
    revision: Literal["current", "published"] = "current"


WorkflowSubject = Annotated[str, Field(min_length=1, max_length=160, pattern=r"^[^\r\n]+$")]


class WorkflowMailTopic(WorkflowModel):
    """A coherent opening message and its replies."""

    subject: WorkflowSubject
    opening: str = Field(min_length=1, max_length=1000)
    responses: tuple[Annotated[str, Field(min_length=1, max_length=1000)], ...] = Field(
        min_length=1, max_length=5
    )


class WorkflowAssignment(WorkflowModel):
    """Bind a reusable workflow to an audience, document and cadence."""

    template: WorkflowRef
    authors: WorkflowAudience = Field(default_factory=WorkflowAudience)
    recipients: WorkflowAudience = Field(default_factory=WorkflowAudience)
    filename: str = "office_report_{work_date}.csv"
    subject: WorkflowSubject = "Team update"
    cadence: WorkflowCadence | None = None
    required: WorkflowRequirement | None = None
    participation: float = Field(default=1.0, gt=0, le=1)
    automatic: bool = Field(default=False, exclude_if=lambda v: not v)
    mail_topics: dict[WorkflowId, WorkflowMailTopic] = Field(
        default_factory=dict, max_length=12, exclude_if=lambda v: not v
    )
    attachment_fixture: Literal["builtin:inert_training_csv"] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    response_delay_seconds: ResponseDelay | None = Field(
        default=None,
        description="Recipient working seconds after delivery or publication",
        exclude_if=lambda v: v is None,
    )
    documents: dict[WorkflowId, WorkflowDocumentProfile] = Field(
        default_factory=dict, max_length=12, exclude_if=lambda value: not value
    )
    shared_file: WorkflowSharedFile | None = Field(default=None, exclude_if=lambda v: v is None)

    reply_count: int | None = Field(default=None, ge=1, le=5, exclude_if=lambda v: v is None)

    workspace: WorkflowWorkspace | None = Field(default=None, exclude_if=lambda v: v is None)

    resource: WorkflowResource | None = Field(default=None, exclude_if=lambda v: v is None)

    @field_validator("response_delay_seconds")
    @classmethod
    def ordered_delay(cls, value: ResponseDelay | None) -> ResponseDelay | None:
        if value is not None and value[0] > value[1]:
            raise ValueError("response_delay_seconds must be an ordered [minimum, maximum] pair")
        return value

    @field_validator("filename")
    @classmethod
    def valid_filename(cls, value: str) -> str:
        rendered = (
            value.replace("{work_date}", "2026-12-10")
            .replace("{user}", "employee")
            .replace("{document}", "report")
        )
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_. -]{0,119}\.csv", rendered, re.IGNORECASE):
            raise ValueError(
                "pilot filenames use CSV names with {work_date}, {user}, or {document} tokens"
            )
        return value

    @model_validator(mode="after")
    def one_schedule(self) -> WorkflowAssignment:
        if self.subject == "{topic_subject}" and not self.mail_topics:
            raise ValueError("topic subject requires at least one mail topic")
        if self.attachment_fixture is not None and self.documents:
            raise ValueError("choose either an attachment fixture or authored documents")
        if "{document}" in self.filename or "{document_title}" in self.subject:
            if not self.documents and self.attachment_fixture is None:
                raise ValueError("document filename or subject tokens require documents")
            date = "2026-12-10"
            for name, profile in self.documents.items():
                filename = self.filename.replace("{document}", name).replace("{work_date}", date)
                subject = self.subject.replace("{document_title}", profile.title)
                if len(filename) > 124 or len(subject) > 160:
                    raise ValueError(
                        "document filename or subject exceeds its limit after substitution"
                    )
        if (self.cadence is None) == (self.required is None):
            raise ValueError("specify exactly one of cadence or required")
        if self.automatic and self.required is not None:
            raise ValueError("automatic workflow assignments require a cadence")
        return self


class StoryWorkflowAssignment(WorkflowAssignment):
    """Explicit singleton storyline occurrence using a packaged data-only attachment."""

    required: WorkflowRequirement
    attachment_fixture: Literal["builtin:inert_training_csv"]


class WorkflowCadencePatch(WorkflowCadence):
    """Replace selected fields of an inherited schedule."""

    local_time: WorkflowLocalTime | None = None


class WorkflowWorkspacePatch(WorkflowWorkspace):
    """Replace selected fields of an inherited workspace."""

    name: WorkspaceName | None = None
    source: WorkspaceSources | None = None


class WorkflowSharedFilePatch(WorkflowSharedFile):
    """Replace selected fields of an inherited share binding."""

    share: WorkflowShareRef | None = None
    file_ref: WorkflowSeedRef | None = None


class WorkflowAssignmentPatch(WorkflowModel):
    """Override named assignment settings or disable an inherited assignment."""

    enabled: bool = True
    authors: WorkflowAudience | None = None
    recipients: WorkflowAudience | None = None
    filename: str | None = None
    subject: str | None = None
    cadence: WorkflowCadencePatch | None = None
    required: WorkflowRequirement | None = None
    participation: float | None = Field(default=None, gt=0, le=1)
    response_delay_seconds: ResponseDelay | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    documents: dict[WorkflowId, WorkflowDocumentProfile] | None = Field(
        default=None, max_length=12, exclude_if=lambda value: value is None
    )
    shared_file: WorkflowSharedFilePatch | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    reply_count: int | None = Field(default=None, ge=1, le=5, exclude_if=lambda v: v is None)
    workspace: WorkflowWorkspacePatch | None = Field(default=None, exclude_if=lambda v: v is None)
    resource: WorkflowResource | None = Field(default=None, exclude_if=lambda v: v is None)
    mail_topics: dict[WorkflowId, WorkflowMailTopic] | None = Field(default=None, max_length=12)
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
    document_fixtures: dict[WorkflowId, WorkflowDocumentProfile] = Field(
        default_factory=dict, max_length=12
    )


class WorkflowPlan(WorkflowModel):
    """Captured definition and assignment inputs used by generation and evaluation."""

    profile: str | None = None
    profile_origin: str | None = None
    definitions: dict[str, WorkflowTemplate]
    assignments: dict[str, WorkflowAssignment]
    interruptions: list[WorkflowInterruption] = Field(default_factory=list)
    document_fixtures: dict[str, WorkflowDocumentProfile] = Field(
        default_factory=dict, exclude_if=lambda v: not v
    )


class SharedFileRevision(WorkflowModel):
    """Canonical SMB file identity retained between workflow steps."""

    share: str
    path: str
    file_id: str
    version: int = Field(ge=1)


class WorkflowBackupReceipt(WorkflowModel):
    """Committed archive identity and size to check on the verification pass."""

    archive: SharedFileRevision
    size_bytes: int = Field(ge=0)


class WorkspaceProgress(WorkflowModel):
    """The next uncommitted stage of a bounded workspace loop."""

    round: int = Field(default=1, ge=1, le=6)
    rounds: int = Field(ge=1, le=6)
    stage: Literal["edit", "build", "test"] = "edit"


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
    document: str = ""
    document_title: str = ""
    document_rows: int = 0
    active_seconds: float = 0
    foreground_pauses: int = 0
    message_id: str = ""
    eml_path: str = ""
    attachment_sha256: str = ""
    original_message_id: str = Field(default="", exclude_if=lambda v: not v)
    original_attachment_sha256: str = Field(default="", exclude_if=lambda v: not v)
    delivery_at: datetime | None = Field(default=None, exclude_if=lambda v: v is None)
    mailbox_uid: str = Field(default="", exclude_if=lambda v: not v)
    mail_thread: tuple[str, ...] = Field(default=(), max_length=6, exclude_if=lambda v: not v)
    shared_publication: SharedFileRevision | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    shared_pickup: SharedFileRevision | None = Field(default=None, exclude_if=lambda v: v is None)
    backup_receipt: WorkflowBackupReceipt | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    workspace_progress: WorkspaceProgress | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    milestones: dict[str, datetime] = Field(default_factory=dict)
    pauses: int = 0
    reason: str = ""


class WorkflowFollowOnReceipt(WorkflowModel):
    """Checkpointed dependency and its eventual canonical follow-on disposition."""

    assignment: WorkflowRef
    occurrence_id: str
    milestone: WorkflowId
    trigger_at: AwareTime
    due_at: AwareTime
    ready_at: AwareTime
    actor: str
    system: str
    client_image: str
    source_message_id: str
    artifact_version: str
    attachment_sha256: str
    status: Literal["pending", "fired", "failed"] = "pending"
    fired_at: AwareTime | None = None
    delivered_at: AwareTime | None = None
    message_id: str = ""
    reason: str = ""


class WorkflowLifecycle(WorkflowModel):
    """Bounded lifecycle accounting sealed with generated evidence."""

    counts: dict[str, dict[str, int]] = Field(default_factory=dict)
    deferral_reasons: dict[str, dict[str, int]] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )
    abandonment_reasons: dict[str, dict[str, int]] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )
    required: dict[str, WorkflowOccurrence] = Field(default_factory=dict)
    samples: dict[str, WorkflowOccurrence] = Field(default_factory=dict)
    active: dict[str, WorkflowOccurrence] = Field(default_factory=dict)
    follow_ons: dict[str, WorkflowFollowOnReceipt] = Field(
        default_factory=dict, exclude_if=lambda v: not v
    )
