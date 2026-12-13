"""Versioned loopback API and event stream for EvidenceForge Studio."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import zipfile
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from functools import partial
from pathlib import Path
from typing import Any, Literal

import psutil
import yaml
from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.background import BackgroundTask
from starlette.types import ASGIApp, Receive, Scope, Send

from evidenceforge._windows_cleanup import remove_owned_tree
from evidenceforge.artifacts.bundle_properties import BundleProperties, inspect_bundle_properties
from evidenceforge.artifacts.lifecycle import _safe_path
from evidenceforge.artifacts.lineage import ArtifactGroup
from evidenceforge.artifacts.removal import (
    ScenarioDeleted,
    ScenarioDeleteRequest,
    ScenarioDeleteReview,
    deletion_snapshot,
    remove_scenario,
    retired_scenario_sources,
    review_scenario_deletion,
)
from evidenceforge.artifacts.run_source import CapturedScenario, captured_scenario
from evidenceforge.artifacts.scaffolds import is_starter_draft
from evidenceforge.cli.install_skills import (
    CHATGPT_SKILL_NAMES,
    install_chatgpt_skills,
    install_skills,
)
from evidenceforge.composition.packs import PackRepository, parse_pack_cli_reference
from evidenceforge.composition.publisher import (
    PublisherIdentity,
    effective_publisher,
    scoped_publisher,
    set_publisher,
)
from evidenceforge.config.context import OverlayReference, SelectedContext
from evidenceforge.desktop.controller import _delete_owned_complete, _delete_owned_incomplete
from evidenceforge.desktop.job_store import ControlIntent
from evidenceforge.desktop.jobs import _eforge_command
from evidenceforge.desktop.library import discover_packs, discover_scenarios
from evidenceforge.desktop.progress import GenerationProgress
from evidenceforge.desktop.skill_setup import skill_targets
from evidenceforge.desktop.state import EvaluationJob, GenerationJob
from evidenceforge.evaluation.models import AcceptanceCriterion, QualityReport, SubScore
from evidenceforge.evaluation.preview import PreviewResult, preview_check
from evidenceforge.models.evaluation_policy import (
    EffectiveCheck,
    EvaluationSettings,
    RecordedPolicy,
)
from evidenceforge.models.exceptions import (
    ConfigurationError,
    EvidenceForgeError,
    PackError,
    PathSafetyError,
)
from evidenceforge.naming import PACK_NAME_PATTERN, SCENARIO_NAME_PATTERN, DisplayName, storage_name
from evidenceforge.studio.assets import (
    AssetChoices,
    AssetDetail,
    AssetEdit,
    AssetPage,
    AssetSaved,
    Inventory,
    build_inventory,
    inventory_revision,
    save_asset,
)
from evidenceforge.studio.author_tools import author_server_config
from evidenceforge.studio.chat import (
    ChatMessageRequest,
    ChatQueuedUpdate,
    ChatResultContent,
    ChatRuntime,
    ChatSnapshot,
    chat_user_input,
)
from evidenceforge.studio.chat_permissions import (
    CHAT_CONFIG,
    ChatAccess,
    chat_access,
    isolated_chat_config,
    prune_scratch,
    remove_scratch,
    verify_chat_permissions,
    with_scratch,
)
from evidenceforge.studio.codex import (
    CodexClient,
    CodexDisconnectedError,
    CodexThreadNotReadyError,
    CodexTimeoutError,
    CodexUnavailableError,
)
from evidenceforge.studio.contexts import (
    ConfigurationState,
    capture_overlays,
    configuration_state,
    configure_project_scenarios,
    configure_scenario,
    context_arguments,
    copy_scenario_configuration,
    export_configuration,
    project_overlay_root,
)
from evidenceforge.studio.draft_inspection import read_draft_files
from evidenceforge.studio.environment import EnvironmentReport, inspect_environment, overlay_files
from evidenceforge.studio.examples import (
    ExamplesInstallRequest,
    ExamplesStatus,
    enroll_examples,
    examples_status,
    install_examples,
    is_example,
    reconcile_examples,
)
from evidenceforge.studio.forecasts import PredictionRecord, prediction_key, run_prediction
from evidenceforge.studio.imports import (
    DependencyHealth,
    ImportCommitRequest,
    ImportReview,
    PackImportRequest,
    PreparedImport,
    ScenarioImportRequest,
    build_portable_archive,
    dependency_health,
    prepare_archive,
    prepare_scenario,
)
from evidenceforge.studio.job_diagnostics import JobDiagnostics, read_job_diagnostics
from evidenceforge.studio.jobs import (
    StudioJobStore,
    can_resume,
    controller_settings,
    job_cannot_continue,
    job_completed_successfully,
    job_summary,
    progress_signature,
    queue_studio_evaluation,
    queue_studio_generation,
    reconcile_jobs,
    retain_latest_evaluations,
    stop_studio_job,
    suspend_generation,
)
from evidenceforge.studio.lifecycle import clone_scenario, inspect_external_bundle, rename_scenario
from evidenceforge.studio.linux_sandbox import LinuxSandboxNotice, linux_sandbox_notice
from evidenceforge.studio.pack_lifecycle import (
    PackDeleted,
    PackDeleteRequest,
    PackDeleteReview,
    PackReview,
    inspect_pack_topology,
    remove_workspace_pack,
    retired_pack_sources,
    review_pack,
    review_pack_deletion,
)
from evidenceforge.studio.paths import StudioPaths, ensure_workspace, studio_paths
from evidenceforge.studio.processes import (
    native_shell_guidance,
    shell_argument,
)
from evidenceforge.studio.runtime import runtime_id
from evidenceforge.studio.runtime_cleanup import (
    RuntimeCleanup,
    RuntimeCleanupReport,
    RuntimeCleanupSettings,
)
from evidenceforge.studio.scenario_packs import (
    ScenarioPackEdit,
    ScenarioPackReview,
    change_scenario_packs,
    scenario_has_pack,
)
from evidenceforge.studio.sessions import WindowSessions
from evidenceforge.studio.settings import SettingsStore, StudioSettings
from evidenceforge.studio.startup_diagnostics import startup_phase
from evidenceforge.studio.state_io import StudioStateError
from evidenceforge.studio.state_records_v3 import ChatPreference
from evidenceforge.studio.state_records_v8 import ChatInput, ChatViewState
from evidenceforge.studio.state_upgrade import (
    OperationRequest,
    StateCoordinator,
    UpgradeStatus,
    check_workers,
)
from evidenceforge.studio.store import (
    CatalogItem,
    Conversation,
    ImportedBundle,
    LibraryPreferences,
    LibraryView,
    Project,
    ProjectDefaultPack,
    SavedView,
    StudioEvent,
    StudioStore,
)
from evidenceforge.studio.topology import PackTopology, RoutedNetworkChatContext
from evidenceforge.studio.validation import ValidationResult, validate_source


def _archive_stem(name: str) -> str:
    """Return a filesystem-safe scenario name for downloaded archives."""
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip(".-") or "scenario"
    return storage_name(stem) if len(stem) > 200 else stem


class ExportLocation(BaseModel):
    """Workspace-specific default folder for native Save dialogs."""

    model_config = ConfigDict(extra="forbid")

    directory: Path | None = None


class LibraryRecallRequest(BaseModel):
    """Change only the workspace's library recall preference."""

    model_config = ConfigDict(extra="forbid")

    remember_view: bool


def _bundle_contents_size(root: Path) -> int | None:
    """Sum regular file sizes in a bundle without following links."""
    if root.is_symlink() or not root.is_dir():
        return None
    total = 0
    for directory, children, names in os.walk(root, followlinks=False):
        children[:] = [name for name in children if not (Path(directory) / name).is_symlink()]
        for name in names:
            path = Path(directory) / name
            try:
                if not path.is_symlink() and path.is_file():
                    total += path.stat().st_size
            except OSError:
                continue
    return total


class WorkspaceSelection(BaseModel):
    """A requested local workspace switch."""

    model_config = ConfigDict(extra="forbid")

    path: Path


class GenerationRequest(BaseModel):
    """Inputs for one new GUI-owned generation."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    output_parent: Path | None = None
    checkpoint_hours: int | None = Field(default=None, ge=0)


class ScenarioCloneRequest(BaseModel):
    """Name for a new independent copy of one authored scenario."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, pattern=SCENARIO_NAME_PATTERN)
    project_id: str | None = None


class PackPublisherStatus(BaseModel):
    """Effective authoring identity used by the CLI for new local packs."""

    model_config = ConfigDict(extra="forbid")

    configured: bool
    publisher: str | None = None
    publisher_display_name: str | None = None
    scope: Literal["user", "project"] | None = None
    error: str | None = None


class PublisherSetupRequest(PublisherIdentity):
    """Publisher setup or an explicitly reviewed edit of one configuration scope."""

    scope: Literal["user", "project"] = "user"
    replace: bool = False
    expected_identity: PublisherIdentity | None = None
    workspace: Path | None = None


def publisher_status(
    workspace: Path, scope: Literal["user", "project"] | None = None
) -> PackPublisherStatus:
    """Read local identity files without failing Studio bootstrap on invalid setup."""
    try:
        if scope is None:
            identity, scope = effective_publisher(workspace)
        else:
            identity = scoped_publisher(workspace, scope)
    except (PackError, OSError):
        return PackPublisherStatus(
            configured=False,
            error="Publisher configuration could not be read. Repair the user or workspace "
            ".eforge/publisher.yaml file before setting up publication.",
        )
    return PackPublisherStatus(
        configured=identity is not None,
        publisher=identity.publisher if identity else None,
        publisher_display_name=identity.publisher_display_name if identity else None,
        scope=scope,
    )


class PackCloneRequest(BaseModel):
    """Requested exact identity for a new editable local pack."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, pattern=PACK_NAME_PATTERN)
    display_name: DisplayName | None = None
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    publisher: str | None = None
    publisher_display_name: str | None = None


class PackCreateRequest(PackCloneRequest):
    """Basic identity and purpose for a new editable draft pack."""

    kind: Literal["industry_pack", "organization_pack"]
    name: str = Field(min_length=1, pattern=PACK_NAME_PATTERN)
    version: str = Field(default="0.1.0", pattern=r"^\d+\.\d+\.\d+$")
    description: str = Field(min_length=1, max_length=2000)
    project_id: str | None = None


class PackCreation(BaseModel):
    """Named local scaffold and its first authoring conversation."""

    model_config = ConfigDict(extra="forbid")
    item: CatalogItem
    conversation: Conversation


class BundleImportRequest(BaseModel):
    """Local path to a complete generation created outside Studio."""

    model_config = ConfigDict(extra="forbid")

    path: Path


class EvaluationRequest(BaseModel):
    """Request an evaluation for a completed generation."""

    model_config = ConfigDict(extra="forbid")

    generation_id: str
    policy_scenario_id: str | None = None


class ClearJobHistoryRequest(BaseModel):
    """Remove matching history entries of one job type in the current workspace."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["generation", "evaluation"]


class JobHistoryChange(BaseModel):
    """Job center entries removed while preserving authoritative run records."""

    model_config = ConfigDict(extra="forbid")

    job_ids: list[str]


class ConversationRequest(BaseModel):
    """Create a conversation within a scenario, pack, or draft."""

    model_config = ConfigDict(extra="forbid")

    item_id: str | None = None
    draft_kind: Literal["scenario", "industry_pack", "organization_pack"] | None = None
    project_id: str | None = None
    name: str | None = Field(default=None, min_length=1, pattern=SCENARIO_NAME_PATTERN)

    display_name: DisplayName | None = None
    network_context: RoutedNetworkChatContext | None = None


class SourceRecoveryRequest(BaseModel):
    """Explicit source selection for a missing scenario registration."""

    model_config = ConfigDict(extra="forbid")

    path: Path


class ConversationUpdate(BaseModel):
    """Preferences and title for one persistent conversation."""

    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=80)
    model_id: str | None = None
    reasoning_effort: str | None = None
    draft_name: str | None = Field(default=None, min_length=1, pattern=SCENARIO_NAME_PATTERN)
    draft_project_id: str | None = None
    draft_display_name: DisplayName | None = None


class TurnRequest(BaseModel):
    """One user message and an optional explicit skill for this turn."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1)
    skill_name: str | None = None
    client_message_id: str | None = None
    network_context: RoutedNetworkChatContext | None = None


class TurnSubmission(Conversation):
    """Conversation state plus Codex's identity for the submitted turn."""

    turn_id: str | None = None
    delivery: Literal["confirmed", "uncertain"] = "confirmed"


class CodexReply(BaseModel):
    """A user decision for a pending Codex server request."""

    model_config = ConfigDict(extra="forbid")

    request_id: int | str
    result: dict[str, Any]


class SkillInstallRequest(BaseModel):
    """Selected installer targets from Authoring & tools Settings."""

    model_config = ConfigDict(extra="forbid")

    scope: str
    agent: str


class CloseWindowRequest(BaseModel):
    """Explicit resolutions for destructive or non-checkpointable quit cases."""

    model_config = ConfigDict(extra="forbid")

    confirm_delete: bool = False
    generation_exceptions: dict[str, str] = Field(default_factory=dict)


class ItemUpdate(BaseModel):
    """Update virtual organization without changing source YAML."""

    model_config = ConfigDict(extra="forbid")

    hidden: bool | None = None
    folder: str | None = None
    project_id: str | None = None
    confirm_configuration_change: bool = False


class ConfigurationUpdate(BaseModel):
    """Enable or disable the private scenario overlay explicitly."""

    model_config = ConfigDict(extra="forbid")
    scenario_enabled: bool


class ScenarioRenameRequest(BaseModel):
    """Rename the authored scenario at the revision displayed in Studio."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, pattern=SCENARIO_NAME_PATTERN)
    source_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class SourceFile(BaseModel):
    """Filename and byte size of an authorized catalog source."""

    model_config = ConfigDict(extra="forbid")

    path: str
    size: int


class SourceFiles(BaseModel):
    """One indexed source file available in the built-in viewer."""

    model_config = ConfigDict(extra="forbid")

    root: Path
    files: list[SourceFile]
    truncated: bool = False


class FolderRequest(BaseModel):
    """Create or rename a virtual library folder."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80)


def clean_folder_name(value: str) -> str:
    """Keep virtual folder names distinct from filesystem paths."""
    name = value.strip()
    if not name or name in {".", ".."} or any(char in name for char in "/\\\n\r\x00"):
        raise HTTPException(
            status_code=400, detail="Use a short folder name without path separators"
        )
    return name


class ProjectRequest(BaseModel):
    """Create a workspace-local group of scenarios."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=240)
    overlay_enabled: bool = False
    default_pack: ProjectDefaultPack | None = None


class ProjectUpdate(BaseModel):
    """Rename or describe an existing project; `default_pack: null` clears its default."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=240)
    overlay_enabled: bool | None = None
    default_pack: ProjectDefaultPack | None = None


class ValidationRequest(BaseModel):
    """Validate one indexed scenario through the deterministic CLI."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str


class ImportResult(BaseModel):
    """The imported scenario or number of prepared pack dependencies."""

    model_config = ConfigDict(extra="forbid")
    item: CatalogItem | None = None
    packs: int = 0


def _validate_source(settings: StudioSettings, source: Path, workspace: Path) -> ValidationResult:
    """Run advisory CLI validation against an explicit source and workspace."""
    try:
        cli = _eforge_command(controller_settings(settings))
    except OSError as error:
        return ValidationResult(exit_code=-1, error=str(error))
    return validate_source(cli, source, workspace, record=True)


class ResumeRequest(BaseModel):
    """Resume all paused jobs or one selected generation."""

    model_config = ConfigDict(extra="forbid")

    generation_id: str | None = None


class CodexHealth(BaseModel):
    """Transport health and work availability of GUI-owned Codex."""

    model_config = ConfigDict(extra="forbid")

    state: Literal["checking", "connected", "stalled", "disconnected"] = "checking"
    detail: str = "Checking Codex connection"
    availability: Literal["disconnected", "unavailable", "ready"] = "disconnected"
    account_label: str | None = None


class ValidationRecord(BaseModel):
    """The validation result for one authoritative source revision."""

    model_config = ConfigDict(extra="forbid")

    source_sha256: str
    dependency_sha256: str = ""
    completed_at: float
    result: ValidationResult


class JobScorecard(BaseModel):
    """Compact score extracted from an evaluation report on disk."""

    model_config = ConfigDict(extra="forbid")

    overall_score: float | None = None
    acceptance_passed: bool | None = None
    total_records: int | None = None
    evaluated_at: str | None = None
    error: str | None = None


class ScorecardSubscore(BaseModel):
    """One saved quality measure shown in the desktop scorecard."""

    model_config = ConfigDict(extra="forbid")

    name: str
    check_id: str | None = None
    score: float | None
    details: str
    skipped: bool
    rating: Literal["passed", "failed", "below_target", "marginal", "unrated"] = "unrated"
    rating_detail: str = ""
    settings: EffectiveCheck | None = None
    measurement: dict[str, Any] = Field(default_factory=dict)
    applied_reference: dict[str, Any] = Field(default_factory=dict)
    missing_evidence: bool = False


def _scorecard_subscore(
    sub: SubScore, criteria: list[AcceptanceCriterion], policy: RecordedPolicy | None
) -> ScorecardSubscore:
    """Project only settings and decisions saved in this report."""
    criterion = next((check for check in criteria if check.sub_score_key == sub.key), None)
    check_id = criterion.name if criterion else None
    if not check_id and policy:
        check_id = next((key for key in policy.checks if key.endswith("." + sub.key)), None)
    setting = policy.checks.get(check_id) if policy and check_id else None
    projected = ScorecardSubscore(
        name=sub.name,
        check_id=check_id,
        score=sub.score,
        details=sub.details,
        skipped=sub.skipped,
        settings=setting,
        measurement=sub.measurement,
        applied_reference=sub.applied_reference,
        missing_evidence=sub.missing_evidence,
    )
    if sub.disabled:
        projected.rating_detail = "Off" + (f" ({setting.origins['role']})" if setting else "")
    elif criterion is None:
        projected.rating_detail = "Historical threshold and verdict unavailable."
    elif criterion.applicable is False:
        projected.rating_detail = "Inapplicable to this evidence."
    else:
        if criterion.passed is False:
            projected.rating = "failed" if criterion.level == "hard" else "below_target"
        elif criterion.passed is True:
            projected.rating = "marginal" if criterion.meets_aspirational is False else "passed"
        role = "required" if criterion.level == "hard" else "advisory"
        projected.rating_detail = f"Saved {role} check. Minimum {criterion.threshold:g}."
        if criterion.aspirational is not None:
            projected.rating_detail += f" Aspirational target {criterion.aspirational:g}."
        if sub.missing_evidence:
            projected.rating_detail += " Missing evidence."
    return projected


class ScorecardPillar(BaseModel):
    """A quality pillar and its saved measures."""

    model_config = ConfigDict(extra="forbid")

    name: str
    score: float | None
    sub_scores: list[ScorecardSubscore]


class ScorecardCriterion(BaseModel):
    """One threshold decision from the saved evaluation."""

    model_config = ConfigDict(extra="forbid")

    name: str
    threshold: float
    aspirational: float | None = None
    actual: float | None
    passed: bool | None
    level: Literal["hard", "target"]
    decision: str | None = None
    applicable: bool | None = None


class ScorecardDetail(BaseModel):
    """Bounded, readable projection of an authoritative evaluation report."""

    model_config = ConfigDict(extra="forbid")

    scenario_name: str
    evaluated_at: str
    overall_score: float | None
    acceptance_passed: bool | None
    policy_mode: Literal["captured", "comparison"] | None = None
    policy_fingerprint: str | None = None
    evidence_digest: str | None = None
    source_digest: str | None = None
    evaluator_version: str | None = None
    total_records: int
    source_counts: dict[str, int]
    pillars: list[ScorecardPillar]
    acceptance_criteria: list[ScorecardCriterion]
    flags: list[str]
    ground_truth_agreement: dict[str, Any] | None = None
    ground_truth_coverage: dict[str, Any] | None = None
    workflow_completion: dict[str, Any] | None = None


class JobSummary(BaseModel):
    """Fields needed to restore a generation or evaluation card."""

    model_config = ConfigDict(extra="ignore")

    id: str
    kind: Literal["generation", "evaluation"]
    status: str
    status_message: str = ""
    scenario: Path | None = None
    scenario_source: CapturedScenario | None = None
    generation_id: str | None = None
    is_comparison: bool = False
    output_root: Path
    progress: GenerationProgress | None = None
    started_at: float | None = None
    submitted_at: float | None = None
    created_at: float | None = None
    owned_output: bool | None = Field(
        default=None, description="Whether Studio owns this generation output directory"
    )
    checkpoint_hours: int | None = None
    can_resume: bool = False
    source_sha256: str | None = None
    dependency_sha256: str | None = None
    input_snapshot: Path | None = None
    input_sha256: str | None = None
    compiled_sha256: str | None = None
    scorecard: JobScorecard | None = None


class ImportedBundleSummary(ImportedBundle):
    """Read-only bundle presentation, without changing its persisted registration."""

    scenario_source: CapturedScenario | None = None


class StudioSnapshot(BaseModel):
    """Coherent service state used on first load and after event replay gaps."""

    model_config = ConfigDict(extra="forbid")

    seq: int
    settings: StudioSettings
    paths: StudioPaths
    items: list[CatalogItem]
    artifact_groups: dict[str, ArtifactGroup] = Field(default_factory=dict)
    missing_sources: list[str] = Field(default_factory=list)
    starter_drafts: list[str] = Field(default_factory=list)
    example_sources: list[str] = Field(default_factory=list)
    source_paths: dict[str, list[Path]] = Field(default_factory=dict)
    projects: list[Project]
    folders: list[str]
    views: list[SavedView]
    validations: dict[str, ValidationRecord]
    dependencies: dict[str, DependencyHealth] = Field(default_factory=dict)
    # Current content identity for scenarios whose runs captured different files; a run whose
    # `scenario_source.content_identity` matches generated from the same content.
    content_identities: dict[str, str] = Field(default_factory=dict)
    generation_identities: dict[str, str] = Field(default_factory=dict)
    forecasts: dict[str, PredictionRecord] = Field(default_factory=dict)
    conversations: list[Conversation]
    codex_health: CodexHealth
    jobs: list[JobSummary]
    removed_job_ids: list[str] = Field(default_factory=list)
    imported_bundles: list[ImportedBundleSummary]
    runtime_cleanup: RuntimeCleanupReport | None = None
    linux_sandbox_notice: LinuxSandboxNotice | None = None
    publisher_status: PackPublisherStatus | None = None


class CodexReconnectRequest(BaseModel):
    """Explicitly acknowledge any active turns before replacing Codex."""

    model_config = ConfigDict(extra="forbid")

    interrupt_active: bool = False


class StudioService:
    """Own application state, job reconciliation, and connected clients."""

    def __init__(
        self,
        paths: StudioPaths,
        token: str,
        coordinator: StateCoordinator | None = None,
        new_install: bool = False,
    ) -> None:
        if coordinator is None:
            new_install = not (paths.database_file.exists() or paths.settings_file.exists())
            coordinator = StateCoordinator(paths)
            coordinator.initialize_if_fresh()
            if (
                coordinator.status.state == "pending"
                and not coordinator.status.incompatible
                and not coordinator.status.error
            ):
                coordinator.apply(coordinator.status.operation_id)
        if coordinator.status.state != "ready":
            raise StudioStateError("Studio state preparation is incomplete")
        coordinator.owner.acquire()
        self.coordinator = coordinator
        self.workspace_coordinator: StateCoordinator | None = None
        self.pending_workspace: Path | None = None
        self.preparing_workspace = False
        self.paths = paths
        self.token = token
        self.settings_store = SettingsStore(paths)
        self.settings = self.settings_store.load()
        initializing_default = new_install or (
            coordinator.journal.initial_layout is not None
            and not coordinator.journal.workspace_initialized
        )
        created_workspace = initializing_default and not self.settings.workspace.exists()
        startup_phase("workspace_prepare")
        if initializing_default:
            self.settings.workspace = ensure_workspace(self.settings.workspace)
        self.workspace_coordinator = StateCoordinator(paths, self.settings.workspace)
        self.workspace_coordinator.initialize_workspace_if_fresh(created_workspace)
        self.workspace_coordinator.prepare()
        if (
            self.workspace_coordinator.status.state == "pending"
            and not self.workspace_coordinator.status.error
            and not self.workspace_coordinator.status.incompatible
        ):
            self.workspace_coordinator.apply(self.workspace_coordinator.status.operation_id)
        if self.workspace_coordinator.status.state == "ready":
            self.workspace_coordinator.acquire_ready()
        self.store = StudioStore(paths.database_file)
        if initializing_default:
            enroll_examples(self.store, self.settings.workspace)
            coordinator.journal.workspace_initialized = True
            coordinator.persist()
        startup_phase("workspace_prepared")
        if self.workspace_coordinator.status.state == "ready":
            self.store.record_workspace_migrations(self.workspace_coordinator.layout)
        self.jobs = StudioJobStore(self.store, paths.state)
        saved_control = self.store.load_control()
        self.intent = (
            ControlIntent.model_validate(saved_control)
            if saved_control is not None
            else ControlIntent(action="open", settings=controller_settings(self.settings))
        )
        self.subscribers: set[asyncio.Queue[StudioEvent]] = set()
        self.job_task: asyncio.Task[None] | None = None
        self.codex_task: asyncio.Task[None] | None = None
        self.authoring_stop_task: asyncio.Task[None] | None = None
        self.authoring_stop_lock = asyncio.Lock()
        self.pending_codex_requests: dict[int | str, dict[str, Any]] = {}
        self.replacement_ready = False
        self.active_requests = 0
        self.job_cycle_lock = asyncio.Lock()
        self.codex = CodexClient(
            self.settings.codex_path,
            self._codex_event,
            self._codex_request,
            config_overrides=CHAT_CONFIG,
        )
        self.codex_health = CodexHealth()
        self.linux_sandbox_notice: LinuxSandboxNotice | None = None
        self.codex_failures = 0
        self.codex_lock = asyncio.Lock()
        self._last_scan = time.monotonic()
        self._progress_signatures: dict[str, tuple[tuple[str, int, int], ...]] = {}
        self.imports: dict[str, PreparedImport] = {}
        self.import_lock = asyncio.Lock()
        self.asset_lock = asyncio.Lock()
        self.library_lock = asyncio.Lock()
        self.artifact_groups: dict[str, ArtifactGroup] = {}
        self._snapshot_lock = threading.Lock()
        self._first_snapshot = True
        # Derived, recomputable: current-scenario content identities keyed by exact inputs.
        self._content_identities: dict[
            tuple[str, str, str | None], tuple[str | None, str | None]
        ] = {}
        self.workspace_selection_lock = asyncio.Lock()
        self.asset_inventories: dict[str, Inventory] = {}
        self.prediction_task: asyncio.Task[None] | None = None
        self.prediction_lock = asyncio.Lock()
        self.prediction_pending: dict[str, tuple[CatalogItem, str, StudioSettings]] = {}
        self.authoring_states: dict[str, bool] = {}
        self.prediction_wakeup = asyncio.Event()
        self.runtime_cleanup = RuntimeCleanup(paths.data)
        self._last_runtime_cleanup = 0.0
        self.chat = ChatRuntime(self)

    async def start(self) -> None:
        """Index the selected workspace and start durable job reconciliation."""
        if self.workspace_coordinator and self.workspace_coordinator.status.state != "ready":
            return
        if self.job_task is not None:
            return
        await self._clear_abandoned_turns(
            "Studio restarted before this Codex turn finished. Review its history before continuing."
        )
        if self.workspace_coordinator and self.workspace_coordinator.status.state == "ready":
            startup_phase("workspace_scan")
            await self.scan(resolve_drafts=False, update_examples=True)
            startup_phase("workspace_indexed")
        await asyncio.to_thread(self.runtime_cleanup.successful_launch)
        await self.clean_runtimes()
        startup_phase("runtime_retention_checked")
        # Bootstrap already includes prior runs. Only publish subsequent progress
        # changes instead of parsing all completed runs again at first poll.
        self._progress_signatures = await asyncio.to_thread(self._completed_progress)
        self.prediction_task = asyncio.create_task(self._prediction_loop())
        self.job_task = asyncio.create_task(self._job_loop())
        self.codex_task = asyncio.create_task(self._monitor_codex())
        startup_phase("application_ready")

    async def stop(self) -> None:
        """Stop service polling without touching detached CLI processes."""
        if self.prediction_task is not None:
            self.prediction_task.cancel()
            await asyncio.gather(self.prediction_task, return_exceptions=True)
        if self.authoring_stop_task is not None:
            self.authoring_stop_task.cancel()
            await asyncio.gather(self.authoring_stop_task, return_exceptions=True)
        if self.job_task is not None:
            self.job_task.cancel()
            try:
                await self.job_task
            except asyncio.CancelledError:
                pass
        if self.codex_task is not None:
            self.codex_task.cancel()
            try:
                await self.codex_task
            except asyncio.CancelledError:
                pass
        await self.chat.close()
        await self.codex.stop()
        for plan in self.imports.values():
            plan.close()
        self.store.close()
        if self.workspace_coordinator:
            self.workspace_coordinator.close()
        self.coordinator.close()

    async def _codex_event(self, method: str, params: dict[str, Any]) -> None:
        """Persist agent activity and keep conversation state current."""
        if sys.platform == "linux":
            if method == "codex/linuxSandboxReset":
                await self.set_linux_sandbox_notice(None)
                return
            if method == "codex/linuxSandboxWarning":
                await self.set_linux_sandbox_notice(LinuxSandboxNotice.model_validate(params))
                return
            if method in {"warning", "configWarning"}:
                message = " ".join(
                    value
                    for key in ("message", "summary", "details")
                    if isinstance(value := params.get(key), str)
                )
                if notice := linux_sandbox_notice(message):
                    await self.set_linux_sandbox_notice(notice)
        if method == "codex/connected":
            self.codex_failures = 0
            await self.set_codex_health("connected", "Checking Codex account and work availability")
            return
        if method == "codex/disconnected":
            await self.set_codex_health("disconnected", "The Codex process exited")
            await self._clear_abandoned_turns(
                "The Codex connection ended during this turn. Review its history before continuing."
            )
            return
        if method == "serverRequest/resolved":
            request_id = params.get("requestId")
            pending = self.pending_codex_requests.pop(request_id, None)
            if pending:
                await self.emit("codex", "codex.input_cleared", {"request_id": request_id})
                thread_id = pending.get("params", {}).get("threadId")
                waiting = (
                    self.store.conversation_for_thread(thread_id)
                    if isinstance(thread_id, str)
                    else None
                )
                if waiting and not any(
                    entry.get("params", {}).get("threadId") == thread_id
                    for entry in self.pending_codex_requests.values()
                ):
                    waiting.needs_attention = False
                    self.store.save_conversation(waiting)
                    await self.emit(
                        waiting.id, "conversation.updated", waiting.model_dump(mode="json")
                    )
            return
        thread_id = params.get("threadId")
        conversation = (
            self.store.conversation_for_thread(thread_id) if isinstance(thread_id, str) else None
        )
        if conversation is None:
            return
        self.chat.observe(conversation, method, params)
        await self.emit(conversation.id, "conversation.event", {"method": method, "params": params})
        item = params.get("item")
        if isinstance(item, dict) and item.get("type") == "userMessage":
            await self.emit(conversation.id, "chat.updated", {})
        if method == "turn/completed":
            self._last_runtime_cleanup = 0.0
            conversation.active = False
            conversation.needs_attention = False
            turn = params.get("turn", {})
            turn_status = turn.get("status") if isinstance(turn, dict) else None
            if turn_status == "failed":
                conversation.connection_note = (
                    "Codex reported that this turn failed. Review its history before continuing."
                )
            elif turn_status == "interrupted":
                conversation.connection_note = (
                    "This Codex turn was interrupted. Review its history before continuing."
                )
            else:
                conversation.connection_note = None
            conversation.updated_at = time.time()
            self.store.save_conversation(conversation)
            await self.emit(
                conversation.id,
                "conversation.updated",
                json.loads(conversation.model_dump_json()),
            )
            await self.scan()
            await self.chat.finish_results(
                conversation, turn.get("id") if isinstance(turn, dict) else None
            )
            if turn_status == "completed":
                self.chat.schedule_queue(conversation.id)
        elif method == "thread/name/updated" and isinstance(params.get("threadName"), str):
            conversation.title = params["threadName"]
            self.store.save_conversation(conversation)
            await self.emit(
                conversation.id,
                "conversation.updated",
                json.loads(conversation.model_dump_json()),
            )

    async def set_codex_health(
        self,
        state: Literal["checking", "connected", "stalled", "disconnected"],
        detail: str,
        *,
        availability: Literal["disconnected", "unavailable", "ready"] | None = None,
        account_label: str | None = None,
    ) -> None:
        """Broadcast health transitions without filling the event log with heartbeat entries."""
        if availability is None:
            connected = state == "connected" or (
                state == "stalled"
                and (self.codex.connected or self.codex_health.availability != "disconnected")
            )
            availability = "unavailable" if connected else "disconnected"
        health = CodexHealth(
            state=state,
            detail=detail,
            availability=availability,
            account_label=account_label,
        )
        if health == self.codex_health:
            return
        self.codex_health = health
        await self.emit("codex", "codex.health", health.model_dump())

    async def read_codex_account(
        self, *, timeout: float = 5
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        """Read account/tool availability and publish only the display identity."""
        account = await self.codex.call("account/read", {"refreshToken": False}, timeout=timeout)
        if self.codex_health.availability == "disconnected":
            await self.set_codex_health("connected", "Checking Codex account and work availability")
        identity = account.get("account")
        if not isinstance(identity, dict):
            await self.set_codex_health(
                "connected", "Codex is connected. Log in to start work.", account_label="Signed out"
            )
            return account, {"data": []}, {"data": []}
        account_type = str(identity.get("type", ""))
        label: str = {
            "apiKey": "API key authentication",
            "amazonBedrock": "Amazon Bedrock",
        }.get(account_type, "Signed in")
        if account_type == "chatgpt":
            email = identity.get("email")
            label = email if isinstance(email, str) and email else "ChatGPT account"
        try:
            models, skills = await asyncio.gather(
                self.codex.call("model/list", {"limit": 100}, timeout=timeout),
                self.codex.call(
                    "skills/list",
                    {"cwds": [str(self.settings.workspace)], "forceReload": False},
                    timeout=timeout,
                ),
            )
        except CodexUnavailableError as error:
            await self.report_codex_failure(error, account_label=label)
            raise
        model_data = models.get("data")
        ready = isinstance(model_data, list) and bool(model_data)
        await self.set_codex_health(
            "connected",
            "Codex is connected and logged in, ready for work."
            if ready
            else "Codex is logged in, but no models are available for work.",
            availability="ready" if ready else "unavailable",
            account_label=label,
        )
        return account, models, skills

    async def report_codex_failure(
        self, error: CodexUnavailableError, *, account_label: str | None = None
    ) -> None:
        """Keep connected RPC failures distinct from a missing transport."""
        connected = not isinstance(error, CodexDisconnectedError) and (
            self.codex.connected or self.codex_health.availability != "disconnected"
        )
        state: Literal["connected", "stalled", "disconnected"] = (
            "connected" if connected else "disconnected"
        )
        if isinstance(error, CodexTimeoutError):
            state = "stalled"
        await self.set_codex_health(
            state,
            str(error),
            availability="unavailable" if connected else "disconnected",
            account_label=(account_label or self.codex_health.account_label) if connected else None,
        )

    async def set_linux_sandbox_notice(self, notice: LinuxSandboxNotice | None) -> None:
        """Publish a deduplicated advisory from Codex's existing Linux startup check."""
        if notice == self.linux_sandbox_notice:
            return
        self.linux_sandbox_notice = notice
        await self.emit(
            "codex",
            "codex.linux_sandbox",
            {"notice": notice.model_dump() if notice is not None else None},
        )

    async def resolve_turn_skill(self, name: str, workspace: Path) -> dict[str, Any]:
        """Find an enabled skill, installing missing bundled Codex skills when needed."""

        async def discover(force_reload: bool) -> list[dict[str, Any]]:
            listing = await self.codex.call(
                "skills/list", {"cwds": [str(workspace)], "forceReload": force_reload}
            )
            return [
                skill
                for group in listing.get("data", [])
                for skill in group.get("skills", [])
                if skill.get("name") == name
            ]

        matches = await discover(False)
        skill = next(
            (entry for entry in matches if entry.get("enabled", True) and entry.get("path")),
            None,
        )
        if skill is not None:
            return skill
        if any(not entry.get("enabled", True) for entry in matches):
            raise HTTPException(status_code=409, detail=f"{name} is disabled. Enable it in Codex.")
        if name not in {f"eforge-{command}" for command in CHATGPT_SKILL_NAMES}:
            raise HTTPException(
                status_code=409, detail=f"{name} is unavailable. Install this skill before sending."
            )

        _agent, target = skill_targets(self.settings.skill_install_scope, "chatgpt", workspace)[0]
        try:
            files, _removed = await asyncio.to_thread(
                install_chatgpt_skills, target, missing_only=True
            )
        except (OSError, ValueError, PathSafetyError) as error:
            raise HTTPException(
                status_code=409,
                detail=f"Could not install {name}: {error}. Use Settings to install or repair skills.",
            ) from error
        matches = await discover(True)
        if files:
            await self.emit(
                "codex", "skills.installed", {"installed": {"chatgpt": len(files)}, "failures": {}}
            )
        skill = next(
            (entry for entry in matches if entry.get("enabled", True) and entry.get("path")),
            None,
        )
        if skill is None:
            raise HTTPException(
                status_code=409,
                detail=f"{name} is unavailable after skill discovery. Use Settings to install or repair skills.",
            )
        return skill

    async def _monitor_codex(self) -> None:
        """Check the transport and reconcile turns even when no window is open."""
        while True:
            await self.check_codex_health()
            if (
                self.intent.action in {"continue", "pause", "kill"}
                and self.intent.authoring_turns == "stop"
            ):
                await self._interrupt_active_turns()
            await asyncio.sleep(8)

    def schedule_authoring_stop(self) -> None:
        """Begin the durable quit request without delaying the window close response."""
        if self.authoring_stop_task is None or self.authoring_stop_task.done():
            self.authoring_stop_task = asyncio.create_task(self._interrupt_active_turns())

    async def _interrupt_active_turns(self) -> None:
        """Request interruption for every active Studio conversation, retrying after failures."""
        async with self.authoring_stop_lock:
            for conversation in self.store.active_conversations():
                if not conversation.thread_id:
                    continue
                try:
                    await self.chat.interrupt(conversation)
                except CodexUnavailableError as error:
                    current = self.store.conversation(conversation.id)
                    if current is not None and current.active:
                        note = f"Could not stop this turn yet: {error}"
                        if current.connection_note != note:
                            current.connection_note = note
                            self.store.save_conversation(current)
                            await self.emit(
                                current.id,
                                "conversation.updated",
                                json.loads(current.model_dump_json()),
                            )

    async def check_codex_health(self) -> None:
        """Use bounded app-server requests to distinguish a stalled process from a live turn."""
        async with self.codex_lock:
            try:
                await self.codex.call("thread/loaded/list", {}, timeout=5)
                if self.codex_health.availability == "disconnected":
                    await self.set_codex_health(
                        "connected", "Checking Codex account and work availability"
                    )
                for conversation in self.store.active_conversations():
                    if conversation.thread_id is None:
                        continue
                    try:
                        result = await self.codex.call(
                            "thread/read",
                            {"threadId": conversation.thread_id, "includeTurns": False},
                            timeout=5,
                        )
                    except CodexThreadNotReadyError:
                        continue
                    await self.reconcile_codex_thread(conversation, result)
                await self.read_codex_account()
            except CodexUnavailableError as error:
                self.codex_failures += 1
                await self.report_codex_failure(error)
            else:
                self.codex_failures = 0

    async def reconcile_codex_thread(
        self, conversation: Conversation, result: dict[str, Any]
    ) -> None:
        """Reconcile saved turn state with Codex's authoritative thread status."""
        thread = result.get("thread", {})
        status = thread.get("status", {}) if isinstance(thread, dict) else {}
        status_type = status.get("type") if isinstance(status, dict) else None
        turns = thread.get("turns", []) if isinstance(thread, dict) else []
        last_turn = turns[-1] if isinstance(turns, list) and turns else {}
        last_turn_status = last_turn.get("status") if isinstance(last_turn, dict) else None
        changed = False
        if (
            conversation.active
            and conversation.id not in self.chat.starting
            and status_type in {"idle", "notLoaded", "systemError"}
        ):
            self.chat.abandon(conversation.id)
            conversation.active = False
            conversation.needs_attention = False
            conversation.connection_note = (
                "Codex is no longer working on this turn. Review its history before continuing."
            )
            changed = True
        if conversation.connection_note and last_turn_status == "completed":
            conversation.connection_note = None
            changed = True
        elif last_turn_status == "failed":
            note = "Codex reported that this turn failed. Review its error before continuing."
            if conversation.connection_note != note:
                conversation.connection_note = note
                changed = True
        if changed:
            conversation.updated_at = time.time()
            self.store.save_conversation(conversation)
            await self.emit(
                conversation.id,
                "conversation.updated",
                json.loads(conversation.model_dump_json()),
            )

    async def _clear_abandoned_turns(
        self,
        note: str = "The Codex connection ended during this turn. Review its history before continuing.",
    ) -> None:
        """End turn flags when their owning Codex process no longer exists."""
        for request_id in self.pending_codex_requests:
            await self.emit("codex", "codex.input_cleared", {"request_id": request_id})
        self.pending_codex_requests.clear()
        for conversation in self.store.active_conversations():
            self.chat.abandon(conversation.id)
            conversation.active = False
            conversation.needs_attention = False
            conversation.connection_note = note
            conversation.updated_at = time.time()
            self.store.save_conversation(conversation)
            await self.emit(
                conversation.id,
                "conversation.updated",
                json.loads(conversation.model_dump_json()),
            )

    async def _codex_request(
        self, request_id: int | str, method: str, params: dict[str, Any]
    ) -> None:
        """Park questions for the user and refuse requests for broader capabilities."""
        thread_id = params.get("threadId")
        conversation = (
            self.store.conversation_for_thread(thread_id) if isinstance(thread_id, str) else None
        )
        # Scoped authoring never grants wider permissions. Questions remain available;
        # bypasses, external mutation approvals and client-side tool calls are refused.
        if method != "item/tool/requestUserInput":
            if method == "item/permissions/requestApproval":
                result = {"permissions": {}, "scope": "turn"}
            elif method == "mcpServer/elicitation/request":
                result = {"action": "decline", "content": None}
            elif method == "item/tool/call":
                result = {"success": False, "contentItems": []}
            else:
                result = {"decision": "decline"}
            await self.codex.respond(request_id, result)
            return
        self.pending_codex_requests[request_id] = {"method": method, "params": params}
        if conversation is not None:
            conversation.needs_attention = True
            self.store.save_conversation(conversation)
            await self.emit(
                conversation.id,
                "conversation.updated",
                json.loads(conversation.model_dump_json()),
            )
        await self.emit(
            conversation.id if conversation is not None else "codex",
            "codex.input_requested",
            {"request_id": request_id, "method": method, "params": params},
        )

    def _completed_progress(self) -> dict[str, tuple[tuple[str, int, int], ...]]:
        return {
            payload["id"]: progress_signature(GenerationJob.model_validate(payload))
            for payload in self.store.job_payloads(self.settings.workspace, kind="generation")
            if payload["status"] == "completed"
        }

    async def _job_loop(self) -> None:
        while True:
            if (
                self.preparing_workspace
                or self.coordinator.status.state != "ready"
                or self.replacement_ready
                or (
                    self.workspace_coordinator
                    and self.workspace_coordinator.status.state != "ready"
                )
            ):
                await asyncio.sleep(0.75)
                continue
            intent = self.intent
            async with self.job_cycle_lock:
                changed = await asyncio.to_thread(reconcile_jobs, self.jobs, intent)
                removed = await asyncio.to_thread(retain_latest_evaluations, self.jobs)
                for job_id in removed:
                    await self.emit(job_id, "job.deleted", {"id": job_id})
                if intent.action == "resume" and self.intent.id == intent.id:
                    self.set_intent(
                        ControlIntent(action="open", settings=controller_settings(self.settings))
                    )
                visible = self.store.job_payloads(self.settings.workspace)
                visible_ids = {payload["id"] for payload in visible}
                updates = {
                    payload["id"]: payload for payload in changed if payload["id"] in visible_ids
                }
                for payload in visible:
                    if "scenario" not in payload:
                        continue
                    job = GenerationJob.model_validate(payload)
                    signature = progress_signature(job)
                    if self._progress_signatures.get(job.id) != signature:
                        updates[job.id] = payload
                        self._progress_signatures[job.id] = signature
                for payload in updates.values():
                    # Reading a captured input or a long progress history must
                    # leave the service available for health checks and leases.
                    summary = await asyncio.to_thread(job_summary, payload)
                    await self.emit(payload["id"], "job.updated", summary)
                if time.monotonic() - self._last_scan >= 10:
                    await self.scan()
                if time.monotonic() - self._last_runtime_cleanup >= 3600 or any(
                    payload.get("status") in {"completed", "failed", "cancelled", "paused"}
                    for payload in changed
                ):
                    await self.clean_runtimes()
            await asyncio.sleep(0.75)

    async def clean_runtimes(self) -> RuntimeCleanupReport:
        """Publish persistent UI warnings after a serialized, bounded cache cleanup pass."""
        previous = self.runtime_cleanup.report.model_dump(mode="json", exclude={"checked_at"})
        report = await asyncio.to_thread(self.runtime_cleanup.clean)
        self._last_runtime_cleanup = time.monotonic()
        if report.model_dump(mode="json", exclude={"checked_at"}) != previous:
            await self.emit("runtime", "runtime.cleanup", report.model_dump(mode="json"))
        return report

    async def emit(self, entity_id: str, kind: str, payload: dict[str, Any]) -> StudioEvent:
        """Commit and broadcast a state change."""
        event = self.store.publish(entity_id, kind, payload)
        for subscriber in tuple(self.subscribers):
            subscriber.put_nowait(event)
        return event

    def set_intent(self, intent: ControlIntent) -> None:
        """Persist a controller instruction before reporting handoff success."""
        self.store.save_control(intent)
        self.intent = intent

    async def scan(
        self,
        *,
        resolve_drafts: bool = True,
        update_examples: bool = False,
        manual_examples: bool = False,
    ) -> list[CatalogItem]:
        """Discover authoritative YAML without blocking the event loop."""
        async with self.library_lock:
            if update_examples:
                await asyncio.to_thread(
                    install_examples, self.store, self.settings.workspace, manual=manual_examples
                )
            return await self._scan(resolve_drafts=resolve_drafts)

    async def ensure_scenario_draft(self, conversation: Conversation) -> CatalogItem:
        """Bind new and preview-era authoring chats to one real source before a turn."""
        from evidenceforge.artifacts.lifecycle import create_new_draft

        if conversation.workspace != self.settings.workspace:
            raise HTTPException(status_code=409, detail="Workspace changed; create the draft again")
        try:
            draft = conversation.draft_path
            if draft is None or not draft.is_file():
                draft = await asyncio.to_thread(
                    create_new_draft,
                    "scenario",
                    conversation.draft_name or "new-scenario",
                    description="",
                    display_name=conversation.draft_display_name,
                    project_root=conversation.workspace,
                )
            project = (
                self.store.project(conversation.draft_project_id)
                if conversation.draft_project_id
                else None
            )
            if conversation.draft_project_id and (
                project is None or project.workspace != conversation.workspace
            ):
                raise ValueError("Project changed; choose a project in this workspace")
            configure_scenario(draft, conversation.workspace, project)
            source = next(
                found
                for found in discover_scenarios(conversation.workspace, [draft])
                if found.path == draft
            )
            item = self.store.upsert_item(conversation.workspace, "scenario", source)
            item.project_id = conversation.draft_project_id
            self.store.save_item(item)
            conversation.item_id = item.id
            conversation.draft_path = draft
            conversation.draft_kind = None
            conversation.draft_project_id = None
            self.store.save_conversation(conversation)
            await self.emit(item.id, "item.updated", json.loads(item.model_dump_json()))
            return item
        except (EvidenceForgeError, OSError, ValueError, StopIteration) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    async def _scan(self, *, resolve_drafts: bool = True) -> list[CatalogItem]:
        workspace = self.settings.workspace
        before = self.store.items(workspace)
        retired = await asyncio.to_thread(retired_pack_sources, workspace)
        retired_scenarios = await asyncio.to_thread(retired_scenario_sources, workspace)
        for item in before:
            if item.kind != "scenario" and item.path in retired:
                self.store.remove_pack(item.id)
            elif item.kind == "scenario" and item.path in retired_scenarios:
                self.store.remove_scenario(item.id)

        def discover() -> list[CatalogItem]:
            items = [
                self.store.upsert_item(workspace, "scenario", source)
                for source in discover_scenarios(
                    workspace, [item.path for item in before if item.kind == "scenario"]
                )
            ]
            for kind, source_kind in (
                ("industry_pack", "industry"),
                ("organization_pack", "organization"),
            ):
                items.extend(
                    self.store.upsert_item(workspace, kind, source)
                    for source in discover_packs(workspace, source_kind)
                )
            return items

        items = await asyncio.to_thread(discover)
        await asyncio.to_thread(reconcile_examples, self.store, workspace)
        items = [self.store.item(item.id) or item for item in items]
        from evidenceforge.artifacts.completion import published_draft_sources

        completed = await asyncio.to_thread(
            published_draft_sources, workspace, [item.path for item in before]
        )
        for old in before:
            release = completed.get(old.path.resolve())
            if release is None:
                continue
            target = next(
                (item for item in self.store.items(workspace) if item.path == release), None
            )
            if target is not None and target.id != old.id:
                updated = await asyncio.to_thread(self.store.complete_publication, old, target)
                await self.emit(updated.id, "item.updated", json.loads(updated.model_dump_json()))
        if completed:
            items = [item for item in self.store.items(workspace) if item.path.is_file()]
        from evidenceforge.studio.source_recovery import reconcile_sources

        moved = await asyncio.to_thread(reconcile_sources, self.store, workspace)
        if moved:
            items = [item for item in self.store.items(workspace) if item.path.is_file()]
            for item in moved:
                await self.emit(item.id, "item.updated", json.loads(item.model_dump_json()))
        by_source = {(item.kind, item.path.resolve()): item for item in items}
        for conversation in self.store.conversations(workspace):
            if (
                not resolve_drafts
                or conversation.item_id
                or conversation.draft_path is None
                or conversation.draft_kind is None
            ):
                continue
            item = by_source.get((conversation.draft_kind, conversation.draft_path.resolve()))
            if item is None:
                continue
            if conversation.draft_project_id:
                project = self.store.project(conversation.draft_project_id)
                if project and project.workspace.resolve() == workspace.resolve():
                    configure_scenario(item.path, workspace, project)
                    item.project_id = project.id
                    self.store.save_item(item)
                    await self.emit(item.id, "item.updated", json.loads(item.model_dump_json()))
            conversation.item_id = item.id
            conversation.draft_kind = None
            conversation.draft_project_id = None
            self.store.save_conversation(conversation)
            await self.emit(
                conversation.id,
                "conversation.updated",
                json.loads(conversation.model_dump_json()),
            )
        from evidenceforge.studio.artifact_groups import inspect_groups

        groups = await asyncio.to_thread(inspect_groups, items)
        groups_changed = groups != self.artifact_groups
        self.artifact_groups = groups
        if groups_changed or {item.id: item for item in items} != {
            item.id: item for item in before
        }:
            await self.emit(str(workspace), "library.refreshed", {"count": len(items)})
        await self.refresh_dependencies(items)
        self._last_scan = time.monotonic()
        return items

    async def refresh_dependencies(
        self, items: list[CatalogItem] | None = None
    ) -> dict[str, DependencyHealth]:
        """Refresh actual dependency files after scans and explicit user requests."""
        workspace = self.settings.workspace
        selected = [
            item
            for item in (items if items is not None else self.store.items(workspace))
            if item.kind == "scenario"
        ]
        before = self.store.dependency_health([item.id for item in selected])
        results: dict[str, DependencyHealth] = {}
        for item in selected:
            health = await asyncio.to_thread(dependency_health, item.path, workspace)
            old = before.get(item.id)
            health.changed_at = (
                (old.get("changed_at", 0) if old else 0)
                if not old or old.get("fingerprint") == health.fingerprint
                else time.time()
            )
            results[item.id] = health
            if old != json.loads(health.model_dump_json()):
                self.store.save_dependency_health(item.id, health)
                await self.emit(
                    item.id, "scenario.dependencies", json.loads(health.model_dump_json())
                )
        cached = self.store.resource_predictions([item.id for item in selected])
        for item in selected:
            starter = is_starter_draft(item.path)
            if self.authoring_states.get(item.id) != starter:
                self.authoring_states[item.id] = starter
                await self.emit(item.id, "scenario.authoring", {"starter": starter})
            if starter:
                self.prediction_pending.pop(item.id, None)
                continue
            key = prediction_key(item, results[item.id].fingerprint, self.settings)
            if cached.get(item.id, {}).get("input_fingerprint") != key:
                self.prediction_pending[item.id] = (
                    item,
                    results[item.id].fingerprint,
                    self.settings.model_copy(deep=True),
                )
                self.prediction_wakeup.set()
        return results

    async def validate_item(self, item: CatalogItem) -> ValidationResult:
        """Check final authored inputs and retain the result for the workspace."""
        health = (await self.refresh_dependencies([item]))[item.id]
        result = await asyncio.to_thread(_validate_source, self.settings, item.path, item.workspace)
        self.store.save_validation(item.id, item.source_sha256, result, health.fingerprint)
        await self.emit(
            item.id,
            "scenario.validated",
            {
                "source_sha256": item.source_sha256,
                "dependency_sha256": health.fingerprint,
                "completed_at": time.time(),
                "result": json.loads(result.model_dump_json()),
            },
        )
        return result

    async def _prediction_loop(self) -> None:
        """Process one cheap forecast at a time without delaying jobs or chat events."""
        while True:
            await self.prediction_wakeup.wait()
            self.prediction_wakeup.clear()
            while self.prediction_pending:
                if self.replacement_ready:
                    break
                item_id = next(iter(self.prediction_pending))
                item, dependencies, settings = self.prediction_pending.pop(item_id)
                await self.predict_item(item, dependencies, settings)

    async def predict_item(
        self, item: CatalogItem, dependencies: str, settings: StudioSettings, *, force: bool = False
    ) -> PredictionRecord | None:
        """Publish only while the inspected workspace, files, and preferences remain current."""
        async with self.prediction_lock:
            if item.workspace.resolve() != self.settings.workspace.resolve() or is_starter_draft(
                item.path
            ):
                return None
            key = prediction_key(item, dependencies, settings)
            cached = self.store.resource_predictions([item.id]).get(item.id)
            if not force and cached and cached["input_fingerprint"] == key:
                return PredictionRecord.model_validate(cached)
            record = await asyncio.to_thread(run_prediction, item, dependencies, settings)
            current = self.store.item(item.id)
            health = await asyncio.to_thread(dependency_health, item.path, item.workspace)
            try:
                current_source = hashlib.sha256(item.path.read_bytes()).hexdigest()
            except OSError:
                return None
            if (
                current is None
                or item.workspace.resolve() != self.settings.workspace.resolve()
                or current_source != item.source_sha256
                or prediction_key(current, health.fingerprint, self.settings) != key
                or (record.result.available and record.result.source_sha256 != current_source)
            ):
                return None
            self.store.save_resource_prediction(item.id, record)
            await self.emit(item.id, "scenario.forecast", json.loads(record.model_dump_json()))
            return record

    def _scenario_content_identities(
        self,
        items: list[CatalogItem],
        jobs: list[dict[str, Any]],
        dependencies: dict[str, dict[str, Any]],
    ) -> tuple[dict[str, str], dict[str, str]]:
        """Identify current scenario content for scenarios whose runs captured other files.

        A run whose source or dependency digests differ may still have generated from the same
        content (for example, a draft that was then published unchanged). Only those scenarios
        are compiled, and each result is cached by the exact source digest and dependency
        fingerprint, so an unchanged library costs nothing here.
        """
        by_path: dict[str, CatalogItem] = {}
        for item in items:
            if item.kind == "scenario":
                for path in self.store.source_paths(item):
                    by_path[str(path)] = item
        needed: dict[str, tuple[CatalogItem, str | None]] = {}
        for job in jobs:
            if job.get("kind") != "generation":
                continue
            item = by_path.get(str(job.get("scenario")))
            if item is None or item.id in needed:
                continue
            fingerprint = (dependencies.get(item.id) or {}).get("fingerprint")
            if job.get("source_sha256") == item.source_sha256 and (
                job.get("dependency_sha256") == fingerprint
            ):
                continue
            needed[item.id] = (item, fingerprint)
        if len(self._content_identities) > 512:
            self._content_identities.clear()
        identities: dict[str, str] = {}
        generations: dict[str, str] = {}
        for item, fingerprint in needed.values():
            key = (item.id, item.source_sha256, fingerprint)
            if key not in self._content_identities:
                self._content_identities[key] = self._compile_content_identity(item.path)
            identity, generation = self._content_identities[key]
            if identity:
                identities[item.id] = identity
            if generation:
                generations[item.id] = generation
        return identities, generations

    def _compile_content_identity(self, source: Path) -> tuple[str | None, str | None]:
        """Compile a scenario exactly as a queued run would and digest its content."""
        from evidenceforge.composition.artifacts import compiled_content_identities
        from evidenceforge.composition.compiler import compile_scenario
        from evidenceforge.studio.contexts import context_path

        workspace = self.settings.workspace
        try:
            compiled = compile_scenario(
                source, project_root=workspace, context=context_path(source, workspace)
            )
            return compiled_content_identities(compiled)
        except (EvidenceForgeError, OSError, ValueError, yaml.YAMLError) as error:
            logging.getLogger(__name__).debug(
                "Cannot identify scenario content (%s)", type(error).__name__
            )
            return None, None

    def snapshot(self) -> dict[str, Any]:
        """Return a coherent view for first load and reconnection."""
        # Concurrent windows and retries can otherwise compile the same cold
        # inputs repeatedly. Each reader still gets fresh store data.
        with self._snapshot_lock:
            if self._first_snapshot:
                startup_phase("workspace_snapshot")
            result = self._build_snapshot()
            if self._first_snapshot:
                startup_phase("workspace_snapshot_ready")
                self._first_snapshot = False
            return result

    def _build_snapshot(self) -> dict[str, Any]:
        # Replay updates made during a cold read, including jobs that finish
        # while we compare a scenario's current inputs with its saved runs.
        seq = self.store.latest_seq()
        workspace = self.settings.workspace
        items = self.store.items(workspace)
        jobs = [job_summary(payload) for payload in self.store.job_payloads(workspace)]
        dependencies = self.store.dependency_health([item.id for item in items])
        identities, generations = self._scenario_content_identities(items, jobs, dependencies)
        starters = [
            item.id for item in items if item.kind == "scenario" and is_starter_draft(item.path)
        ]
        example_state = self.store.example_installation(workspace)
        example_paths = (
            {record.path for record in example_state.installed.values() if record.indexed}
            if example_state
            else set()
        )
        return {
            "seq": seq,
            "settings": json.loads(self.settings.model_dump_json()),
            "publisher_status": publisher_status(workspace).model_dump(mode="json"),
            "paths": json.loads(self.paths.model_dump_json()),
            "runtime_cleanup": self.runtime_cleanup.report.model_dump(mode="json"),
            "items": [json.loads(item.model_dump_json()) for item in items],
            "starter_drafts": starters,
            "example_sources": [item.id for item in items if item.path in example_paths],
            "missing_sources": [
                item.id for item in items if item.kind == "scenario" and not item.path.is_file()
            ],
            "source_paths": {
                item.id: [str(path) for path in self.store.source_paths(item)]
                for item in items
                if item.kind == "scenario"
            },
            "artifact_groups": {
                item.id: self.artifact_groups[item.id].model_dump(mode="json")
                for item in items
                if item.id in self.artifact_groups
            },
            "projects": [
                json.loads(project.model_dump_json()) for project in self.store.projects(workspace)
            ],
            "folders": self.store.folders(workspace),
            "views": [json.loads(view.model_dump_json()) for view in self.store.views(workspace)],
            "validations": self.store.validations([item.id for item in items]),
            "dependencies": dependencies,
            "content_identities": identities,
            "generation_identities": generations,
            "forecasts": self.store.resource_predictions(
                [item.id for item in items if item.id not in starters]
            ),
            "conversations": [
                json.loads(chat.model_dump_json()) for chat in self.store.conversations(workspace)
            ],
            "codex_health": self.codex_health.model_dump(),
            "linux_sandbox_notice": (
                self.linux_sandbox_notice.model_dump()
                if self.linux_sandbox_notice is not None
                else None
            ),
            "jobs": jobs,
            "removed_job_ids": self.store.removed_job_ids(workspace),
            "imported_bundles": [
                {
                    **json.loads(bundle.model_dump_json()),
                    "scenario_source": source.model_dump(mode="json")
                    if (
                        source := captured_scenario(
                            bundle.root, manifest_sha256=bundle.manifest_sha256
                        )
                    )
                    else None,
                }
                for bundle in self.store.imported_bundles(workspace)
            ],
        }


def _maintenance_path(path: str) -> bool:
    return path in {
        "/v1/health",
        "/v1/runtime/prepare-replacement",
        "/v1/session/heartbeat",
        "/v1/session/detach",
        "/v1/session/app-exit",
    } or path.startswith("/v1/state/")


class _RequestActivityMiddleware:
    """Retain helper ownership until full responses finish, including streams."""

    def __init__(self, app: ASGIApp, studio: Callable[[], StudioService | None]) -> None:
        self.app = app
        self.studio = studio

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        tracked = (
            self.studio()
            if scope["type"] == "http" and not _maintenance_path(scope["path"])
            else None
        )
        if tracked:
            tracked.active_requests += 1
        try:
            await self.app(scope, receive, send)
        finally:
            if tracked:
                tracked.active_requests -= 1


# Bundle browsers show a folder tree, so a large bundle can be listed in full up to this bound.
MAX_BUNDLE_FILE_LISTING = 10_000


def _bundle_file_listing(root: Path) -> dict[str, Any]:
    """List a bundle's regular files in sorted order without following links."""
    files: list[dict[str, Any]] = []
    for directory, children, names in os.walk(root, followlinks=False):
        children[:] = sorted(name for name in children if not (Path(directory) / name).is_symlink())
        for name in sorted(names):
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                continue
            if len(files) >= MAX_BUNDLE_FILE_LISTING:
                return {"root": str(root), "files": files, "truncated": True}
            files.append({"path": path.relative_to(root).as_posix(), "size": path.stat().st_size})
    return {"root": str(root), "files": files, "truncated": False}


def project_pack_instructions(project: Project | None, kind: str | None) -> str:
    """Tell a Studio scenario conversation about its project's default pack, if any."""
    if project is None or project.default_pack is None or kind != "scenario":
        return ""
    pack = project.default_pack
    return (
        f" This scenario belongs to the Studio project {project.name!r}, whose default "
        f"{pack.kind} pack is {pack.publisher}/{pack.name} version {pack.version}. When initially "
        "authoring a new scenario without a pack choice, use that exact release unless the user "
        "requests another composition or an inline environment. Preserve declared choices during "
        "unrelated edits and project moves, including authored inline environments. "
        "An explicit user request authorizes changing or removing declared "
        "pack choices in an editable draft. Write the exact chosen references into the scenario "
        "YAML and validate with the active configuration. Ask before overriding authored "
        "environment fields or guessing ambiguous actor, system, or other references."
    )


def create_app(
    paths: StudioPaths | None = None,
    token: str | None = None,
    *,
    schema_only: bool = False,
    shutdown: Callable[[], None] | None = None,
    sessions: WindowSessions | None = None,
) -> FastAPI:
    """Construct a local-only API with disposable dependency injection for tests."""
    app_paths = paths or studio_paths()
    secret = token or os.environ.get("EFORGE_STUDIO_TOKEN") or ""
    if not secret:
        raise ValueError("A Studio service token is required")
    new_install = not (app_paths.database_file.exists() or app_paths.settings_file.exists())
    coordinator = None if schema_only else StateCoordinator(app_paths)
    service: StudioService | None = None
    if coordinator:
        startup_phase("state_prepare")
        coordinator.initialize_if_fresh()
        coordinator.prepare()
        if (
            coordinator.status.state == "pending"
            and not coordinator.status.incompatible
            and not coordinator.status.error
        ):
            coordinator.apply(coordinator.status.operation_id)
        if coordinator.status.state == "ready":
            startup_phase("state_prepared")
            try:
                service = StudioService(app_paths, secret, coordinator, new_install)
            except (OSError, StudioStateError) as error:
                coordinator.fail_startup(error)
    operation_lock = asyncio.Lock()
    operation_task: asyncio.Task[None] | None = None
    operation_restore: bool | None = None
    initializing = False
    windows = sessions or WindowSessions()
    shutting_down = False

    def background_pending() -> bool:
        if not service:
            return False
        return bool(service.store.active_conversations()) or any(
            job.get("status") in {"running", "suspending"}
            or job.get("status") == "queued"
            and not (
                service.intent.action == "continue"
                and (
                    "scenario" in job
                    and not service.intent.settings.continue_queued_generations
                    or "scenario" not in job
                    and service.intent.settings.continue_evaluations != "continue"
                )
            )
            for job in service.store.job_payloads()
        )

    async def check_idle_shutdown() -> bool:
        """Fence new activity before asking this helper's own server to exit."""
        nonlocal shutting_down
        if shutting_down:
            return True
        if windows.has_other_windows(""):
            windows.should_exit(False)
            return False
        # Routine reconciliation runs every 750 ms. Sampling that lock must not
        # repeatedly restart the idle grace period after the last real job ends.
        # Defer the check; the final locked pass still rechecks jobs and workers.
        if service and service.job_cycle_lock.locked():
            return False
        busy = initializing or bool(operation_task and not operation_task.done())
        if service:
            busy = busy or bool(
                service.active_requests
                or service.preparing_workspace
                or service.prediction_lock.locked()
                or service.authoring_stop_task
                and not service.authoring_stop_task.done()
            )
        # Start the grace period after background work actually finishes, rather
        # than counting its running time as idle time. Reads stay behind active cycles.
        if service and not busy:
            busy = background_pending()
        if not windows.should_exit(busy):
            return False
        lock = service.job_cycle_lock if service else operation_lock
        async with lock:
            try:
                await asyncio.to_thread(check_workers, app_paths.database_file)
            except (OSError, ValueError, sqlite3.Error, StudioStateError):
                windows.should_exit(True)
                return False
            # A window or request may have arrived during the ownership check.
            busy = initializing or bool(operation_task and not operation_task.done())
            if service:
                busy = busy or bool(
                    service.active_requests
                    or service.preparing_workspace
                    or service.prediction_lock.locked()
                    or service.authoring_stop_task
                    and not service.authoring_stop_task.done()
                )
                if not busy:
                    busy = background_pending()
            if not windows.should_exit(busy):
                return False
            shutting_down = True
            if service:
                service.replacement_ready = True
            if shutdown:
                shutdown()
            return True

    async def idle_shutdown_loop() -> None:
        while not await check_idle_shutdown():
            await asyncio.sleep(1)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        nonlocal initializing, service
        if service:
            initializing = True
            try:
                await service.start()
            except (OSError, ValueError, sqlite3.Error, StudioStateError) as error:
                if coordinator:
                    coordinator.fail_startup(error)
                await service.stop()
                service = None
                app.state.studio = None
            finally:
                initializing = False
        try:
            idle_task = asyncio.create_task(idle_shutdown_loop()) if shutdown else None
            yield
        finally:
            if idle_task:
                idle_task.cancel()
                await asyncio.gather(idle_task, return_exceptions=True)
            if operation_task:
                await operation_task
            if service:
                await service.stop()
            elif coordinator:
                coordinator.close()

    app = FastAPI(title="EvidenceForge Studio API", version="1.0.0", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "tauri://localhost",
            "http://tauri.localhost",
            "http://localhost:1420",
            "http://127.0.0.1:1420",
        ],
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "X-EForge-Token",
            "X-EForge-Session",
            "X-EForge-App-Pid",
            "X-EForge-App-Created-At",
            "Content-Type",
        ],
    )
    app.state.studio = service
    app.state.sessions = windows
    app.state.check_idle_shutdown = check_idle_shutdown

    @app.middleware("http")
    async def runtime_handoff(request: Request, call_next: Any) -> Response:
        excluded = _maintenance_path(request.url.path)
        if shutting_down:
            return JSONResponse({"detail": "Studio helper is stopping; reconnect"}, status_code=503)
        if not excluded and (
            initializing or service is None or coordinator and coordinator.status.state != "ready"
        ):
            if request.headers.get("X-EForge-Token") != secret:
                return JSONResponse({"detail": "Invalid local service token"}, status_code=401)
            return JSONResponse({"detail": {"code": "studio_state_not_ready"}}, status_code=503)
        if (
            service
            and (
                service.preparing_workspace
                or service.workspace_coordinator
                and service.workspace_coordinator.status.state != "ready"
            )
            and not excluded
            and request.url.path != "/v1/workspaces/select"
        ):
            if request.headers.get("X-EForge-Token") != secret:
                return JSONResponse({"detail": "Invalid local service token"}, status_code=401)
            return JSONResponse({"detail": {"code": "workspace_state_not_ready"}}, status_code=503)
        if service and service.replacement_ready and not excluded:
            return Response(
                "Studio is handing off to a newer build. Reopen the app.", status_code=409
            )
        return await call_next(request)

    bundle_download_tickets: dict[str, tuple[str, float]] = {}

    def authorized(x_eforge_token: str | None = Header(default=None)) -> StudioService:
        if x_eforge_token != secret:
            raise HTTPException(status_code=401, detail="Invalid local service token")
        if service is None:
            raise HTTPException(status_code=503, detail="Studio state preparation is incomplete")
        return service

    def maintenance_auth(x_eforge_token: str | None = Header(default=None)) -> None:
        if x_eforge_token != secret:
            raise HTTPException(status_code=401, detail="Invalid local service token")

    @app.post("/v1/session/heartbeat", dependencies=[Depends(maintenance_auth)])
    async def heartbeat(
        x_eforge_session: str = Header(default="legacy", min_length=1, max_length=128),
        x_eforge_app_pid: int | None = Header(default=None, gt=0),
        x_eforge_app_created_at: float | None = Header(default=None, gt=0, allow_inf_nan=False),
    ) -> dict[str, str]:
        try:
            windows.bind_application(x_eforge_session, x_eforge_app_pid, x_eforge_app_created_at)
        except (OSError, psutil.Error, StudioStateError, ValueError) as error:
            raise HTTPException(
                status_code=409, detail="Studio application identity changed"
            ) from error
        windows.heartbeat(x_eforge_session)
        return {"status": "window alive"}

    @app.post("/v1/session/detach", dependencies=[Depends(maintenance_auth)])
    async def detach_window(
        x_eforge_session: str = Header(default="legacy", min_length=1, max_length=128),
    ) -> dict[str, str]:
        windows.close(x_eforge_session)
        return {"status": "window detached"}

    @app.post("/v1/session/app-exit", dependencies=[Depends(maintenance_auth)])
    async def application_exit(
        x_eforge_session: str = Header(default="legacy", min_length=1, max_length=128),
    ) -> dict[str, str]:
        """Acknowledge native exit and drain protected work before shutting down."""
        windows.close(x_eforge_session, proactive=True)
        return {"status": "application detached; exit when idle"}

    def active_coordinator() -> StateCoordinator:
        if coordinator is None:
            raise HTTPException(status_code=503, detail="Schema-only application")
        if (
            service
            and service.workspace_coordinator
            and service.workspace_coordinator.status.state != "ready"
        ):
            return service.workspace_coordinator
        return coordinator

    @app.get("/v1/state/status", dependencies=[Depends(maintenance_auth)])
    def state_status() -> UpgradeStatus:
        status = active_coordinator().status
        if (initializing or service and service.preparing_workspace) and status.state == "ready":
            return status.model_copy(
                update={
                    "state": "running",
                    "operation": "startup",
                    "phase": "Starting Studio",
                    "completed_steps": 0,
                }
            )
        return status

    async def run_operation(target: StateCoordinator, identity: str, restore: bool) -> None:
        nonlocal service, initializing
        async with operation_lock:
            initializing = True
            try:
                if target.status.operation == "startup" and not restore:
                    if service and target.scope == "workspace":
                        target.close()
                        refreshed = StateCoordinator(app_paths, target.workspace)
                        service.workspace_coordinator = refreshed
                        refreshed.prepare()
                        if (
                            refreshed.status.state == "pending"
                            and not refreshed.status.error
                            and not refreshed.status.incompatible
                        ):
                            await asyncio.to_thread(refreshed.apply, refreshed.status.operation_id)
                        refreshed.acquire_ready()
                        target = refreshed
                    else:
                        target.status.error = None
                        target.inspect()
                        target.prepare()
                        target.acquire_ready()
                else:
                    await asyncio.to_thread(target.apply, identity, restore)
                if coordinator and coordinator.status.state == "ready" and not service:
                    service = StudioService(app_paths, secret, coordinator, new_install)
                    app.state.studio = service
                    await service.start()
                elif service and target.status.state == "ready" and target.scope == "workspace":
                    service.store.record_workspace_migrations(target.layout)
                    if service.pending_workspace:
                        service.settings.workspace = service.pending_workspace
                        service.pending_workspace = None
                        service.settings_store.save(service.settings)
                    await service.scan(resolve_drafts=False)
                    if service.job_task is None:
                        await service.start()
            except (OSError, ValueError, sqlite3.Error, StudioStateError) as error:
                # Validated migration completion does not imply service initialization succeeded.
                # Keep normal endpoints gated and surface a retry, without later rollback.
                target.fail_startup(error)
                if service and target.scope == "private":
                    await service.stop()
                    service = None
                    app.state.studio = None
            finally:
                initializing = False

    async def begin_operation(request: OperationRequest, restore: bool) -> UpgradeStatus:
        nonlocal operation_task, operation_restore
        target = active_coordinator()
        if request.operation_id != target.status.operation_id:
            raise HTTPException(status_code=409, detail="Prepared operation is obsolete")
        if operation_task is not None and not operation_task.done():
            if operation_restore != restore:
                raise HTTPException(status_code=409, detail="Another recovery action is running")
            return state_status()
        if target.status.state == "ready" and not restore:
            return target.status
        if target.status.state == "restored" and restore:
            return target.status
        if restore and (not target.status.can_restore or target.status.state == "running"):
            raise HTTPException(status_code=409, detail="Restore is not available")
        if target.status.state == "blocked":
            raise HTTPException(status_code=409, detail=target.status.error)
        if operation_task is None or operation_task.done():
            operation_restore = restore
            operation_task = asyncio.create_task(
                run_operation(target, request.operation_id, restore)
            )
        return target.status

    @app.post("/v1/state/upgrade", dependencies=[Depends(maintenance_auth)])
    async def state_upgrade(request: OperationRequest) -> UpgradeStatus:
        return await begin_operation(request, False)

    @app.post("/v1/state/restore", dependencies=[Depends(maintenance_auth)])
    async def state_restore(request: OperationRequest) -> UpgradeStatus:
        return await begin_operation(request, True)

    @app.get("/v1/health")
    def health(_auth: None = Depends(maintenance_auth)) -> dict[str, str]:
        return {
            "status": "ok",
            "pid": str(os.getpid()),
            "runtime_id": runtime_id(),
            "ready": str(
                bool(
                    service
                    and not initializing
                    and not service.preparing_workspace
                    and active_coordinator().status.state == "ready"
                )
            ).lower(),
        }

    @app.post("/v1/runtime/prepare-replacement")
    async def prepare_replacement(_auth: None = Depends(maintenance_auth)) -> dict[str, Any]:
        if service is None:
            if initializing or operation_task and not operation_task.done():
                raise HTTPException(status_code=409, detail="Studio state preparation is running")
            try:
                check_workers(app_paths.database_file)
            except (OSError, ValueError, sqlite3.Error, StudioStateError) as error:
                raise HTTPException(
                    status_code=409, detail="Retained work blocks replacement"
                ) from error
            return {"ready": True, "runtime_id": runtime_id()}
        studio = service
        async with studio.job_cycle_lock:
            jobs = studio.store.job_payloads()
            if (
                studio.active_requests
                or studio.prediction_lock.locked()
                or studio.store.active_conversations()
                or any(job.get("status") in {"queued", "running", "suspending"} for job in jobs)
            ):
                raise HTTPException(status_code=409, detail="Studio still has active work")
            studio.replacement_ready = True
            return {"ready": True, "runtime_id": runtime_id()}

    @app.get("/v1/bootstrap")
    def bootstrap(studio: StudioService = Depends(authorized)) -> StudioSnapshot:
        return StudioSnapshot.model_validate(studio.snapshot())

    @app.get("/v1/events")
    def events(after: int = 0, studio: StudioService = Depends(authorized)) -> list[StudioEvent]:
        return studio.store.events_after(after)

    @app.websocket("/v1/events/ws")
    async def event_socket(websocket: WebSocket) -> None:
        if websocket.query_params.get("token") != secret:
            await websocket.close(code=1008)
            return
        queue: asyncio.Queue[StudioEvent] = asyncio.Queue()
        if service is None or (
            service.workspace_coordinator and service.workspace_coordinator.status.state != "ready"
        ):
            await websocket.close(code=1013)
            return
        service.subscribers.add(queue)
        await websocket.accept()

        async def disconnected() -> None:
            while True:
                message = await websocket.receive()
                if message["type"] == "websocket.disconnect":
                    return

        disconnect = asyncio.create_task(disconnected())
        pending: asyncio.Task[StudioEvent] | None = None
        try:
            cursor = int(websocket.query_params.get("after", "0"))
            while True:
                page = service.store.events_after(cursor)
                if not page:
                    break
                for event in page:
                    await websocket.send_text(event.model_dump_json())
                    cursor = event.seq
            while True:
                pending = asyncio.create_task(queue.get())
                completed, _ = await asyncio.wait(
                    (pending, disconnect), return_when=asyncio.FIRST_COMPLETED
                )
                if disconnect in completed:
                    disconnect.result()
                    break
                event = pending.result()
                pending = None
                if event.seq > cursor:
                    await websocket.send_text(event.model_dump_json())
                    cursor = event.seq
        except (WebSocketDisconnect, ValueError):
            pass
        finally:
            service.subscribers.discard(queue)
            tasks = [disconnect] if pending is None else [disconnect, pending]
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    @app.post("/v1/library/refresh")
    async def refresh(studio: StudioService = Depends(authorized)) -> list[CatalogItem]:
        return await studio.scan()

    def retain_import(studio: StudioService, plan: PreparedImport) -> ImportReview:
        for key, previous in list(studio.imports.items()):
            if time.monotonic() - previous.created_at > 1800:
                previous.close()
                studio.imports.pop(key)
        if len(studio.imports) >= 8:
            plan.close()
            raise HTTPException(
                status_code=409, detail="Close an earlier import review before opening another"
            )
        studio.imports[plan.review.id] = plan
        return plan.review

    def import_plan(studio: StudioService, preview_id: str) -> PreparedImport:
        plan = studio.imports.get(preview_id)
        if plan is None or plan.workspace != studio.settings.workspace.resolve():
            raise HTTPException(status_code=404, detail="Import review not found in this workspace")
        return plan

    @app.post("/v1/imports/scenario/preview")
    async def preview_scenario(
        request: ScenarioImportRequest, studio: StudioService = Depends(authorized)
    ) -> ImportReview:
        if request.project_id:
            project = studio.store.project(request.project_id)
            if (
                project is None
                or project.workspace.resolve() != studio.settings.workspace.resolve()
            ):
                raise HTTPException(status_code=404, detail="Project not found in this workspace")
        try:
            plan = await asyncio.to_thread(
                prepare_scenario, request, studio.settings.workspace, studio.paths.cache
            )
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (
            OSError,
            ValueError,
            ConfigurationError,
            PathSafetyError,
            PackError,
            ValidationError,
            yaml.YAMLError,
        ) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return retain_import(studio, plan)

    @app.post("/v1/imports/pack/preview")
    async def preview_pack(
        request: PackImportRequest, studio: StudioService = Depends(authorized)
    ) -> ImportReview:
        if request.project_id:
            project = studio.store.project(request.project_id)
            if (
                project is None
                or project.workspace.resolve() != studio.settings.workspace.resolve()
            ):
                raise HTTPException(status_code=404, detail="Project not found in this workspace")
        try:
            plan = await asyncio.to_thread(
                prepare_archive, request, studio.settings.workspace, studio.paths.cache
            )
        except (OSError, ValueError, PackError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return retain_import(studio, plan)

    @app.delete("/v1/imports/{preview_id}")
    async def discard_import(
        preview_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        async with studio.import_lock:
            plan = import_plan(studio, preview_id)
            plan.close()
            studio.imports.pop(preview_id)
        return {"status": "discarded"}

    @app.post("/v1/imports/{preview_id}/validate")
    async def validate_import(
        preview_id: str, studio: StudioService = Depends(authorized)
    ) -> ValidationResult:
        async with studio.import_lock:
            plan = import_plan(studio, preview_id)
            if plan.target is None:
                raise HTTPException(status_code=400, detail="This review is for pack import")
            plan.validation_requested = True
            # Prepare the destination's overlay context without copying it into the imported scenario.
            config = studio.settings.workspace / ".eforge/config"
            target = plan.stage / ".eforge/config"
            try:
                if target.exists():
                    remove_owned_tree(target)
                if config.is_dir():
                    total = 0
                    for path in config.rglob("*"):
                        if path.is_symlink():
                            raise ValueError("Workspace overlays contain a link")
                        if path.is_file():
                            total += path.stat().st_size
                    if config.is_symlink() or total > 16 * 1024**2:
                        raise ValueError(
                            "Workspace overlays exceed the bounded preview limit or contain links"
                        )
                    shutil.copytree(config, target)
                project = studio.store.project(plan.project_id) if plan.project_id else None
                if project is not None and project.overlay_enabled:
                    stage_project = project.model_copy(update={"workspace": plan.stage})
                    layer_root = project_overlay_root(project)
                    if not layer_root.is_dir():
                        raise ValueError(
                            "Selected project configuration is missing; restore it before validation"
                        )
                    target_root = project_overlay_root(stage_project)
                    if target_root.exists():
                        remove_owned_tree(target_root)
                    target_root.mkdir(parents=True)
                    if layer_root.exists() or layer_root.is_symlink():
                        captures = capture_overlays(
                            SelectedContext(
                                project_root=project.workspace,
                                overlays=[OverlayReference(name="Project", path=layer_root)],
                            )
                        )
                        captured = next(layer for layer in captures if layer.root == layer_root)
                        for relative, content in captured.files.items():
                            target_file = target_root / relative
                            target_file.parent.mkdir(parents=True, exist_ok=True)
                            target_file.write_bytes(content)
                    configure_scenario(plan.stage / plan.target, plan.stage, stage_project)
                return await asyncio.to_thread(
                    _validate_source, studio.settings, plan.stage / plan.target, plan.stage
                )
            except (OSError, ValueError, ConfigurationError) as exc:
                return ValidationResult(exit_code=-1, error=str(exc))

    @app.post("/v1/imports/{preview_id}/commit")
    async def commit_import(
        preview_id: str, request: ImportCommitRequest, studio: StudioService = Depends(authorized)
    ) -> ImportResult:
        async with studio.import_lock:
            plan = import_plan(studio, preview_id)
            if plan.project_id:
                project = studio.store.project(plan.project_id)
                if (
                    project is None
                    or project.workspace.resolve() != studio.settings.workspace.resolve()
                ):
                    raise HTTPException(
                        status_code=409, detail="The selected project changed. Review again"
                    )
            try:
                path = await asyncio.to_thread(
                    plan.commit,
                    studio.settings.workspace,
                    request.accepted_publishers,
                    request.selected_packs,
                )
            except FileExistsError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except (OSError, ValueError, PackError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            items = await studio.scan()
            item = next((item for item in items if item.path == path), None) if path else None
            if path and item is None:
                raise HTTPException(status_code=500, detail="Imported YAML could not be indexed")
            if item:
                if item.kind == "scenario":
                    configure_scenario(
                        item.path,
                        item.workspace,
                        studio.store.project(plan.project_id) if plan.project_id else None,
                    )
                item.project_id = plan.project_id
                item.imported = True
                studio.store.save_item(item)
                await studio.emit(item.id, "item.updated", json.loads(item.model_dump_json()))
                if item.kind == "scenario" and plan.validation_requested:
                    # Preview paths/configuration can differ from the final destination.
                    # Recheck there before publishing a current workspace result.
                    await studio.validate_item(item)
            selected_keys = (
                plan.selected_pack_keys(request.selected_packs)
                if plan.review.kind == "pack"
                else {row.key for row in plan.review.rows if row.kind == "pack"}
            )
            copied_paths = {
                str(Path(row.destination) / "pack.yaml")
                for row in plan.review.rows
                if row.key in selected_keys and row.status == "copy" and row.destination
            }
            for imported_pack in items:
                if str(imported_pack.path) in copied_paths:
                    imported_pack.imported = True
                    imported_pack.project_id = plan.project_id
                    studio.store.save_item(imported_pack)
                    await studio.emit(
                        imported_pack.id,
                        "item.updated",
                        json.loads(imported_pack.model_dump_json()),
                    )
            result = ImportResult(
                item=item,
                packs=len(copied_paths),
            )
            plan.close()
            studio.imports.pop(preview_id)
            await studio.emit(
                str(studio.settings.workspace), "library.refreshed", {"reason": "imported"}
            )
            return result

    @app.post("/v1/scenarios/{item_id}/dependencies/refresh")
    async def refresh_item_dependencies(
        item_id: str, studio: StudioService = Depends(authorized)
    ) -> DependencyHealth:
        item = catalog_source(item_id, studio)
        if item.kind != "scenario":
            raise HTTPException(status_code=400, detail="Choose a scenario")
        return (await studio.refresh_dependencies([item]))[item.id]

    @app.get("/v1/scenarios/{item_id}/environment")
    async def environment(
        item_id: str, studio: StudioService = Depends(authorized)
    ) -> EnvironmentReport:
        item = catalog_source(item_id, studio)
        if item.kind != "scenario":
            raise HTTPException(status_code=400, detail="Choose a scenario")
        try:
            return await asyncio.to_thread(
                inspect_environment,
                studio.settings,
                item.path,
                studio.settings.workspace,
                studio.store.project(item.project_id) if item.project_id else None,
            )
        except (OSError, ValueError, ConfigurationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    async def asset_inventory(item: CatalogItem, studio: StudioService) -> Inventory:
        revision = await asyncio.to_thread(
            inventory_revision, item.path, studio.settings.workspace, item.kind != "scenario"
        )
        cached = studio.asset_inventories.get(item.id)
        if cached is not None and cached.revision == revision:
            return cached
        inventory = await asyncio.to_thread(
            build_inventory, item.path, studio.settings.workspace, item.kind != "scenario"
        )
        studio.asset_inventories.pop(item.id, None)
        while len(studio.asset_inventories) >= 4:
            studio.asset_inventories.pop(next(iter(studio.asset_inventories)))
        studio.asset_inventories[item.id] = inventory
        return inventory

    @app.get("/v1/items/{item_id}/assets")
    async def assets(
        item_id: str,
        category: str = "",
        query: str = Query(default="", max_length=200),
        origin: Literal["", "scenario", "pack", "mixed", "configuration"] = "",
        source: str = Query(default="", max_length=200),
        page: int = Query(default=0, ge=0),
        page_size: int = Query(default=50, ge=25, le=100),
        account_status: Literal["", "active", "disabled", "stale"] = "",
        studio: StudioService = Depends(authorized),
    ) -> AssetPage:
        async with studio.asset_lock:
            try:
                if page_size not in {25, 50, 100}:
                    raise ValueError("Choose 25, 50 or 100 assets per page")
                inventory = await asset_inventory(catalog_source(item_id, studio), studio)
                return inventory.page(
                    category or next(iter(inventory.models)),
                    query,
                    origin,
                    source,
                    page,
                    page_size,
                    account_status,
                )
            except FileExistsError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except (EvidenceForgeError, OSError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/items/{item_id}/assets/choices")
    async def asset_choices(
        item_id: str,
        source: str,
        revision: str,
        query: str = Query(default="", max_length=200),
        page: int = Query(default=0, ge=0),
        page_size: int = Query(default=50, ge=1, le=100),
        studio: StudioService = Depends(authorized),
    ) -> AssetChoices:
        async with studio.asset_lock:
            try:
                inventory = await asset_inventory(catalog_source(item_id, studio), studio)
                if inventory.revision != revision:
                    raise FileExistsError("Inputs changed. Refresh assets before choosing values")
                return inventory.choices(source, query, page, page_size)
            except FileExistsError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except (EvidenceForgeError, OSError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/items/{item_id}/assets/detail")
    async def asset_detail(
        item_id: str,
        category: str,
        revision: str,
        asset_id: str | None = None,
        conversion: bool = False,
        studio: StudioService = Depends(authorized),
    ) -> AssetDetail:
        async with studio.asset_lock:
            try:
                inventory = await asset_inventory(catalog_source(item_id, studio), studio)
                if inventory.revision != revision:
                    raise FileExistsError(
                        "Inputs changed. Refresh the list before opening this asset"
                    )
                detail = (
                    inventory.conversion_detail(category, asset_id)
                    if conversion and asset_id
                    else inventory.detail(category, asset_id)
                )
                if inventory.pack and detail.next_version:
                    major, minor, patch = map(int, detail.next_version.split("."))
                    parent = (
                        studio.settings.workspace
                        / ".eforge/packs"
                        / inventory.pack.manifest.publisher
                        / inventory.pack.manifest.type
                        / inventory.pack.manifest.name
                    )
                    while (parent / f"{major}.{minor}.{patch}").exists():
                        patch += 1
                    detail.next_version = f"{major}.{minor}.{patch}"
                return detail
            except FileExistsError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except (EvidenceForgeError, OSError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/items/{item_id}/assets")
    async def update_asset(
        item_id: str,
        request: AssetEdit,
        studio: StudioService = Depends(authorized),
    ) -> AssetSaved:
        async with studio.asset_lock:
            try:
                item = catalog_source(item_id, studio)
                inventory = await asset_inventory(item, studio)
                saved = await asyncio.to_thread(
                    save_asset, item.path, studio.settings.workspace, inventory, request
                )
                studio.asset_inventories.clear()
            except FileExistsError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except (EvidenceForgeError, OSError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not request.preview:
            await studio.scan()
            await studio.emit(item.id, "assets.updated", saved.model_dump(mode="json"))
        return saved

    @app.post("/v1/scenarios/{item_id}/configuration")
    async def set_configuration(
        item_id: str, request: ConfigurationUpdate, studio: StudioService = Depends(authorized)
    ) -> ConfigurationState:
        item = catalog_source(item_id, studio)
        if item.kind != "scenario":
            raise HTTPException(status_code=400, detail="Choose a scenario")
        project = studio.store.project(item.project_id) if item.project_id else None
        try:
            configure_scenario(
                item.path, item.workspace, project, scenario_enabled=request.scenario_enabled
            )
            state = configuration_state(item.path, item.workspace, project)
        except (OSError, ValueError, ConfigurationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await studio.refresh_dependencies([item])
        await studio.emit(item.id, "configuration.updated", state.model_dump(mode="json"))
        return state

    @app.get("/v1/environment/{item_id}/declarations/files/{compiled_sha256}/{source_key:path}")
    async def declaration_file(
        item_id: str,
        compiled_sha256: str,
        source_key: str,
        studio: StudioService = Depends(authorized),
    ) -> Response:
        item = catalog_source(item_id, studio)
        if item.kind != "scenario":
            raise HTTPException(status_code=400, detail="Choose a scenario")
        try:
            report = await asyncio.to_thread(
                inspect_environment,
                studio.settings,
                item.path,
                item.workspace,
                studio.store.project(item.project_id) if item.project_id else None,
            )
        except (OSError, ValueError, ConfigurationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not report.valid or report.compiled_sha256 != compiled_sha256:
            raise HTTPException(
                status_code=409,
                detail="Inputs changed. Refresh Environment before viewing a declaration.",
            )
        content = report.declaration_content(source_key)
        if content is None:
            raise HTTPException(status_code=404, detail="Declaring YAML not found")
        return Response(content, media_type="text/yaml")

    @app.get("/v1/environment/{item_id}/layers/{scope_id}/files/{relative_path:path}")
    def configuration_file(
        item_id: str, scope_id: str, relative_path: str, studio: StudioService = Depends(authorized)
    ) -> FileResponse:
        item = catalog_source(item_id, studio)
        if item.kind != "scenario":
            raise HTTPException(status_code=400, detail="Choose a scenario")
        try:
            state = configuration_state(
                item.path,
                item.workspace,
                studio.store.project(item.project_id) if item.project_id else None,
            )
        except (OSError, ValueError, ConfigurationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        scope = next((scope for scope in state.scopes if scope.id == scope_id), None)
        if scope is None or relative_path not in {file.path for file in scope.files}:
            raise HTTPException(status_code=404, detail="Configuration file not found")
        return FileResponse(scope.root / relative_path, filename=Path(relative_path).name)

    @app.post("/v1/scenarios/{item_id}/resources/predict")
    async def predict_scenario_resources(
        item_id: str, studio: StudioService = Depends(authorized)
    ) -> PredictionRecord:
        item = catalog_source(item_id, studio)
        if item.kind != "scenario":
            raise HTTPException(status_code=404, detail="Scenario not found")
        await studio.scan()
        item = catalog_source(item_id, studio)
        if is_starter_draft(item.path):
            raise HTTPException(
                status_code=409,
                detail="Ready to author — continue the conversation to build this scenario.",
            )
        dependencies = studio.store.dependency_health([item.id])[item.id]["fingerprint"]
        result = await studio.predict_item(
            item, dependencies, studio.settings.model_copy(deep=True), force=True
        )
        if result is None:
            raise HTTPException(
                status_code=409, detail="Scenario inputs changed; refresh and retry"
            )
        return result

    @app.get("/v1/environment/{item_id}/files/{relative_path:path}")
    def environment_file(
        item_id: str, relative_path: str, studio: StudioService = Depends(authorized)
    ) -> FileResponse:
        item = catalog_source(item_id, studio)
        if item.kind != "scenario":
            raise HTTPException(status_code=400, detail="Choose a scenario")
        try:
            root, files, _ = overlay_files(item.workspace)
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if relative_path not in {entry.path for entry in files}:
            raise HTTPException(status_code=404, detail="Overlay file not found")
        return FileResponse(root / relative_path, filename=Path(relative_path).name)

    @app.get("/v1/packs/{item_id}/topology")
    async def pack_topology(
        item_id: str, studio: StudioService = Depends(authorized)
    ) -> PackTopology:
        item = catalog_source(item_id, studio)
        if item.kind != "organization_pack":
            raise HTTPException(status_code=400, detail="Choose an organization pack")
        try:
            async with studio.asset_lock:
                return await asyncio.to_thread(inspect_pack_topology, item.path, item.workspace)
        except (EvidenceForgeError, OSError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/packs/{item_id}/review")
    async def pack_review(item_id: str, studio: StudioService = Depends(authorized)) -> PackReview:
        item = catalog_source(item_id, studio)
        if item.kind == "scenario":
            raise HTTPException(status_code=400, detail="Choose a pack")
        async with studio.asset_lock:
            result = await asyncio.to_thread(review_pack, item.path, item.workspace)
            if result.valid:
                from evidenceforge.artifacts.properties import check_artifact

                try:
                    await asyncio.to_thread(check_artifact, item.path, project_root=item.workspace)
                except (EvidenceForgeError, OSError, ValueError) as exc:
                    logging.getLogger(__name__).debug(
                        "Pack validation record was not retained: %s", exc
                    )
            return result

    def scenario_private_removal_paths(
        item: CatalogItem,
        studio: StudioService,
        generations: list[GenerationJob],
        evaluations: list[EvaluationJob],
    ) -> set[Path]:
        """Select only the exact scenario's private inputs, configuration and job files."""
        from evidenceforge.studio.contexts import scenario_context_path, scenario_overlay_root

        paths = {
            scenario_context_path(item.path, item.workspace),
            scenario_overlay_root(item.path, item.workspace).parent,
        }
        private_jobs = studio.jobs.directory / "jobs"
        for job in [*generations, *evaluations]:
            if not re.fullmatch(r"[A-Za-z0-9_-]+", job.id):
                raise ValueError("Cannot delete files for an invalid job identity")
            if isinstance(job, GenerationJob):
                paths.add(studio.jobs.directory / "inputs" / job.id)
                files = [job.log_file, job.progress_file, *job.progress_history]
            else:
                files = [job.result_file, job.log_file]
            for path in files:
                if path.is_relative_to(private_jobs):
                    if path.parent != private_jobs or not (
                        path.name.startswith(f"{job.id}.")
                        or path.name.startswith(f"{job.id}-resume-")
                    ):
                        raise ValueError(f"Private job file does not belong to this run: {path}")
                    paths.add(path)
        for path in paths:
            _safe_path(path)
        return paths

    def scenario_removal_review(
        item: CatalogItem, studio: StudioService, include_files: bool
    ) -> ScenarioDeleteReview:
        review = review_scenario_deletion(
            item.path,
            item.workspace,
            [entry.path for entry in studio.store.items(item.workspace, "scenario")],
            include_files=include_files,
        )
        all_generations = studio.jobs.load_generations()
        generations = [
            job
            for job in all_generations
            if job.workspace == item.workspace and job.scenario == item.path
        ]
        ids = {job.id for job in generations}
        evaluations = [job for job in studio.jobs.load_evaluations() if job.generation_id in ids]
        signatures = [review.revision]
        review.run_count = len(generations)
        if studio.store.active_conversations() or any(
            job.status in {"queued", "running", "paused"} for job in [*generations, *evaluations]
        ):
            review.problems.append(
                "Finish or stop active authoring, generation and evaluation before deleting"
            )
            review.removable = False
        if include_files:
            if any(
                job.id not in ids and job.output_root.is_relative_to(review.target)
                for job in all_generations
            ):
                raise ValueError("This scenario folder contains another scenario's run")
            for job in generations:
                signatures.append(job.model_dump_json())
                root = job.output_root
                _safe_path(root)
                if root.exists():
                    if any(
                        entry.path.is_relative_to(root)
                        for entry in studio.store.items(item.workspace)
                    ):
                        raise ValueError(
                            f"This run folder contains authored scenarios or packs: {root}"
                        )
                    if any(
                        other.id != job.id
                        and (
                            other.output_root.is_relative_to(root)
                            or root.is_relative_to(other.output_root)
                        )
                        for other in all_generations
                    ):
                        raise ValueError(f"This run folder is shared by another run: {root}")
                    marker = root / ".eforge-desktop-job.json"
                    if not job.owned_output or marker.is_symlink() or not marker.is_file():
                        raise ValueError(f"This run is not verified as owned by Studio: {root}")
                    if (
                        marker.stat().st_size > 4096
                        or json.loads(marker.read_bytes()).get("job_id") != job.id
                    ):
                        raise ValueError(f"Run ownership changed: {root}")
                    signature, files, size = deletion_snapshot(root)
                    signatures.append(signature)
                    review.run_paths.append(root)
                    if not root.is_relative_to(review.target):
                        review.files += files
                        review.bytes += size
            signatures.extend(job.model_dump_json() for job in evaluations)
            for path in sorted(
                scenario_private_removal_paths(item, studio, generations, evaluations)
            ):
                if path.exists():
                    signature, files, size = deletion_snapshot(path)
                    signatures.append(signature)
                    if not path.is_relative_to(review.target) and not any(
                        path.is_relative_to(root) for root in review.run_paths
                    ):
                        review.files += files
                        review.bytes += size
        review.revision = hashlib.sha256("\n".join(signatures).encode()).hexdigest()
        return review

    def remove_scenario_runs(item: CatalogItem, studio: StudioService) -> None:
        generations = [
            job
            for job in studio.jobs.load_generations()
            if job.workspace == item.workspace and job.scenario == item.path
        ]
        ids = {job.id for job in generations}
        evaluations = [job for job in studio.jobs.load_evaluations() if job.generation_id in ids]
        private_paths = scenario_private_removal_paths(item, studio, generations, evaluations)
        for job in generations:
            if job.output_root.exists():
                remove = (
                    _delete_owned_complete
                    if (job.output_root / "GENERATION_MANIFEST.json").exists()
                    else _delete_owned_incomplete
                )
                if not remove(job):
                    raise ValueError(f"Could not safely delete this run: {job.output_root}")
        for path in sorted(private_paths):
            _safe_path(path)
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink(missing_ok=True)
        for evaluation in evaluations:
            studio.store.delete_job(evaluation.id)
        for job in generations:
            studio.store.delete_job(job.id)

    @app.get("/v1/scenarios/{item_id}/deletion")
    async def scenario_deletion_review(
        item_id: str, include_files: bool = False, studio: StudioService = Depends(authorized)
    ) -> ScenarioDeleteReview:
        item = catalog_source(item_id, studio)
        if item.kind != "scenario":
            raise HTTPException(status_code=400, detail="Choose a scenario")
        try:
            return await asyncio.to_thread(scenario_removal_review, item, studio, include_files)
        except (OSError, ValueError, KeyError, EvidenceForgeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/scenarios/{item_id}/delete")
    async def delete_scenario(
        item_id: str, request: ScenarioDeleteRequest, studio: StudioService = Depends(authorized)
    ) -> ScenarioDeleted:
        async with (
            studio.workspace_selection_lock,
            studio.asset_lock,
            studio.import_lock,
            studio.library_lock,
        ):
            item = catalog_source(item_id, studio)
            if item.kind != "scenario":
                raise HTTPException(status_code=400, detail="Choose a scenario")
            try:
                current = scenario_removal_review(item, studio, request.include_files)
                if request.revision != current.revision:
                    raise FileExistsError("Scenario files or runs changed. Review deletion again")
                if not current.removable:
                    raise ValueError(
                        "Finish or stop active work and resolve include references first"
                    )
                if request.include_files:
                    remove_scenario_runs(item, studio)
                paths = [entry.path for entry in studio.store.items(item.workspace, "scenario")]
                reviewed = review_scenario_deletion(
                    item.path, item.workspace, paths, include_files=request.include_files
                )
                result = remove_scenario(
                    item.path,
                    item.workspace,
                    reviewed.revision,
                    paths,
                    include_files=request.include_files,
                )
                if request.include_files:
                    for bundle in studio.store.imported_bundles(item.workspace):
                        if not bundle.root.exists() and any(
                            bundle.root.is_relative_to(root)
                            for root in [current.target, *current.run_paths]
                        ):
                            studio.store.remove_imported_bundle(bundle.id)
                studio.store.remove_scenario(item.id)
                studio.asset_inventories.pop(item.id, None)
            except FileExistsError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except (OSError, ValueError, KeyError, EvidenceForgeError, sqlite3.Error) as exc:
                detail = str(exc)
                if not item.path.exists():
                    detail = (
                        "Files were permanently deleted. Refresh the library to finish Studio cleanup. "
                        + detail
                    )
                raise HTTPException(status_code=409, detail=detail) from exc
        await studio.scan()
        await studio.emit(str(item.workspace), "library.refreshed", {"deleted_scenario": item.id})
        await studio.emit(item.id, "scenario.deleted", result.model_dump(mode="json"))
        return result

    def pack_has_active_work(studio: StudioService, review: PackDeleteReview) -> bool:
        paths = {entry.path for entry in review.affected if entry.kind == "scenario"}
        return bool(studio.store.active_conversations()) or any(
            job.scenario in paths and job.status in {"queued", "running", "paused"}
            for job in studio.jobs.load_generations()
        )

    @app.get("/v1/packs/{item_id}/deletion")
    async def pack_deletion_review(
        item_id: str, studio: StudioService = Depends(authorized)
    ) -> PackDeleteReview:
        item = catalog_source(item_id, studio)
        if item.kind == "scenario":
            raise HTTPException(status_code=400, detail="Choose a pack")
        try:
            review = await asyncio.to_thread(
                review_pack_deletion,
                item.path,
                item.workspace,
                [entry.path for entry in studio.store.items(item.workspace, "scenario")],
                [entry.path for entry in studio.store.items(item.workspace, "organization_pack")],
            )
        except (OSError, ValueError, EvidenceForgeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if pack_has_active_work(studio, review):
            review.removable = False
            review.problems.append(
                "Finish or stop active authoring and dependent runs before deleting packs"
            )
        return review

    @app.post("/v1/packs/{item_id}/delete")
    async def delete_pack(
        item_id: str, request: PackDeleteRequest, studio: StudioService = Depends(authorized)
    ) -> PackDeleted:
        async with (
            studio.workspace_selection_lock,
            studio.asset_lock,
            studio.import_lock,
            studio.library_lock,
        ):
            item = catalog_source(item_id, studio)
            if item.kind == "scenario":
                raise HTTPException(status_code=400, detail="Choose a pack")
            if studio.store.active_conversations():
                raise HTTPException(status_code=409, detail="Wait for active authoring turns")
            try:
                current = review_pack_deletion(
                    item.path,
                    item.workspace,
                    [entry.path for entry in studio.store.items(item.workspace, "scenario")],
                    [
                        entry.path
                        for entry in studio.store.items(item.workspace, "organization_pack")
                    ],
                )
                if pack_has_active_work(studio, current):
                    raise FileExistsError(
                        "Finish or stop dependent active runs before deleting this pack"
                    )
                # No await between the final consumer check, retirement and index removal.
                # Turn submission shares asset_lock; scans share library_lock.
                result = remove_workspace_pack(
                    item.path,
                    item.workspace,
                    request.revision,
                    [entry.path for entry in studio.store.items(item.workspace, "scenario")],
                    [
                        entry.path
                        for entry in studio.store.items(item.workspace, "organization_pack")
                    ],
                    accept_dependents=request.accept_dependents,
                )
                studio.store.remove_pack(item.id)
                studio.asset_inventories.pop(item.id, None)
            except FileExistsError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except (OSError, ValueError, EvidenceForgeError, sqlite3.Error) as exc:
                detail = str(exc)
                if not item.path.exists():
                    detail = (
                        "Files were permanently deleted. Refresh the library to finish Studio cleanup. "
                        + detail
                    )
                raise HTTPException(status_code=400, detail=detail) from exc
        await studio.scan()
        await studio.emit(str(item.workspace), "library.refreshed", {"deleted_pack": item.id})
        await studio.emit(item.id, "pack.deleted", json.loads(result.model_dump_json()))
        return result

    @app.get("/v1/packs/{item_id}/export")
    async def export_pack(
        item_id: str, studio: StudioService = Depends(authorized)
    ) -> FileResponse:
        item = catalog_source(item_id, studio)
        if item.kind == "scenario":
            raise HTTPException(status_code=400, detail="Choose a pack")
        temporary = Path(tempfile.mkdtemp(prefix="studio-pack-export-", dir=studio.paths.cache))
        target = temporary / "release.efpack"
        try:
            reference, kind = parse_pack_cli_reference(str(item.path))
            repository = PackRepository(studio.settings.workspace)
            pack = await asyncio.to_thread(repository.resolve, reference, expected_type=kind)
            if pack.manifest.status == "draft":
                raise PackError("publish the draft before exporting a release")
            if pack.manifest.status == "published":
                from evidenceforge.artifacts.portable import export_release

                await asyncio.to_thread(export_release, item.path, target)
            else:
                await asyncio.to_thread(build_portable_archive, repository, pack, target)
        except (OSError, ValueError, EvidenceForgeError) as exc:
            remove_owned_tree(temporary)
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return FileResponse(
            target,
            filename=f"{storage_name(item.name)}-{item.version}.efpack",
            background=BackgroundTask(remove_owned_tree, temporary),
        )

    @app.get("/v1/items")
    def items(
        kind: str | None = None,
        search: str = "",
        studio: StudioService = Depends(authorized),
    ) -> list[CatalogItem]:
        if len(search) > 256:
            raise HTTPException(status_code=400, detail="Search is too long")
        found = (
            studio.store.search_items(
                studio.settings.workspace, search, studio.settings.search_match_limit, kind
            )
            if search.strip()
            else studio.store.items(studio.settings.workspace, kind)
        )
        return [item for item in found if kind is None or item.kind == kind]

    @app.patch("/v1/items/{item_id}")
    async def update_item(
        item_id: str, update: ItemUpdate, studio: StudioService = Depends(authorized)
    ) -> CatalogItem:
        item = studio.store.item(item_id)
        if item is None or item.workspace.resolve() != studio.settings.workspace.resolve():
            raise HTTPException(status_code=404, detail="Item not found")
        changes = update.model_dump(exclude_unset=True, exclude={"confirm_configuration_change"})
        if "folder" in changes and changes["folder"] is not None:
            if changes["folder"] not in studio.store.folders(studio.settings.workspace):
                raise HTTPException(status_code=404, detail="Folder not found in this workspace")
        if "project_id" in changes:
            if changes["project_id"] is not None:
                project = studio.store.project(changes["project_id"])
                if project is None or project.workspace.resolve() != item.workspace.resolve():
                    raise HTTPException(
                        status_code=404, detail="Project not found in this workspace"
                    )
        if (
            item.kind == "scenario"
            and not any((parent / "release.json").is_file() for parent in item.path.parents)
            and "project_id" in changes
            and changes["project_id"] != item.project_id
        ):
            previous = studio.store.project(item.project_id) if item.project_id else None
            project = studio.store.project(changes["project_id"]) if changes["project_id"] else None
            if (
                previous and previous.overlay_enabled or project and project.overlay_enabled
            ) and not update.confirm_configuration_change:
                raise HTTPException(
                    status_code=409,
                    detail="This move changes the scenario's project configuration. Confirm the move; existing runs remain unchanged.",
                )
            try:
                configure_scenario(item.path, item.workspace, project)
            except (OSError, ValueError, ConfigurationError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        item = item.model_copy(update=changes)
        studio.store.save_item(item)
        if item.kind == "scenario":
            await studio.refresh_dependencies([item])
        await studio.emit(item.id, "item.updated", json.loads(item.model_dump_json()))
        return item

    def catalog_source(item_id: str, studio: StudioService) -> CatalogItem:
        item = studio.store.item(item_id)
        if (
            item is None
            or item.workspace.resolve() != studio.settings.workspace.resolve()
            or item.path.is_symlink()
            or not item.path.is_file()
        ):
            raise HTTPException(status_code=404, detail="Source YAML not found in this workspace")
        return item

    def scenario_pack_target(
        target_id: str, studio: StudioService
    ) -> tuple[Path, CatalogItem | None, Conversation | None]:
        workspace = studio.settings.workspace
        conversation = studio.store.conversation(target_id)
        if conversation is not None and conversation.workspace != workspace:
            raise HTTPException(
                status_code=404, detail="Scenario draft not found in this workspace"
            )
        item_id = conversation.item_id if conversation else target_id
        if item_id is not None:
            item = catalog_source(item_id, studio)
            if item.kind != "scenario":
                raise HTTPException(status_code=400, detail="Choose a scenario")
            return item.path, item, conversation
        if conversation.draft_kind == "scenario" and conversation.draft_path is not None:
            return conversation.draft_path, None, conversation
        raise HTTPException(status_code=404, detail="Scenario draft has no authored source")

    @app.get("/v1/scenario-pack-targets/{target_id}/project-default")
    async def suggested_scenario_pack(
        target_id: str, studio: StudioService = Depends(authorized)
    ) -> str | None:
        source, item, conversation = scenario_pack_target(target_id, studio)
        workspace = studio.settings.workspace
        project_id = item.project_id if item else conversation.draft_project_id
        project = studio.store.project(project_id) if project_id else None
        if project is None or project.workspace != workspace or project.default_pack is None:
            return None
        default = project.default_pack
        matches = [
            entry
            for entry in studio.store.items(workspace)
            if entry.kind == f"{default.kind}_pack"
            and (entry.publisher, entry.name, entry.version)
            == (default.publisher, default.name, default.version)
        ]
        if not matches or not source.is_file() or not source.is_relative_to(workspace):
            return None
        origin = (
            "package" if any(entry.pack_source == "bundled" for entry in matches) else "project"
        )
        reference = f"{origin}:{default.publisher}:{default.kind}:{default.name}@{default.version}"
        if await asyncio.to_thread(scenario_has_pack, source, reference):
            return None
        return reference

    @app.post("/v1/scenario-pack-targets/{target_id}/review")
    async def review_scenario_packs(
        target_id: str, edit: ScenarioPackEdit, studio: StudioService = Depends(authorized)
    ) -> ScenarioPackReview:
        async with studio.workspace_selection_lock, studio.asset_lock:
            source, item, conversation = scenario_pack_target(target_id, studio)
            workspace = studio.settings.workspace
            if edit.revision is not None and (
                (conversation is not None and conversation.active)
                or any(
                    chat.active
                    for chat in studio.store.conversations(workspace)
                    if (item and chat.item_id == item.id) or chat.draft_path == source
                )
            ):
                raise HTTPException(
                    status_code=409, detail="Finish the active chat before applying a pack change"
                )
            try:
                result = await asyncio.to_thread(change_scenario_packs, source, workspace, edit)
            except FileExistsError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except (EvidenceForgeError, OSError, ValueError, yaml.YAMLError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            if edit.revision is not None:
                studio.asset_inventories.clear()
                await studio.scan()
                await studio.emit(
                    item.id if item else target_id,
                    "scenario.packs.updated",
                    result.model_dump(mode="json"),
                )
        return result

    @app.get("/v1/items/{item_id}/files")
    def source_files(item_id: str, studio: StudioService = Depends(authorized)) -> SourceFiles:
        item = catalog_source(item_id, studio)
        return SourceFiles(
            root=item.path.parent,
            files=[SourceFile(path=item.path.name, size=item.path.stat().st_size)],
        )

    from evidenceforge.studio.artifact_api import register_artifact_routes

    register_artifact_routes(app, authorized, catalog_source)

    def missing_scenario(item_id: str, studio: StudioService) -> CatalogItem:
        item = studio.store.item(item_id)
        if (
            item is None
            or item.kind != "scenario"
            or item.workspace.resolve() != studio.settings.workspace.resolve()
        ):
            raise HTTPException(status_code=404, detail="Scenario not found in this workspace")
        if item.path.exists():
            raise HTTPException(status_code=409, detail="Source is available; refresh the library")
        return item

    @app.post("/v1/scenarios/{item_id}/source")
    async def recover_source(
        item_id: str, request: SourceRecoveryRequest, studio: StudioService = Depends(authorized)
    ) -> CatalogItem:
        from evidenceforge.desktop.library import _scenario_item
        from evidenceforge.studio.search import yaml_entries
        from evidenceforge.studio.source_recovery import compatible_registration, source_busy
        from evidenceforge.studio.store import indexed_draft_identity

        async with studio.workspace_selection_lock, studio.asset_lock, studio.library_lock:
            item = missing_scenario(item_id, studio)
            try:
                candidate = _safe_path(request.path.expanduser())
                if (
                    not candidate.is_relative_to(item.workspace.resolve())
                    or not candidate.is_file()
                ):
                    raise ValueError("Choose an authored scenario YAML inside this workspace")
                source = _scenario_item(candidate)
                if source is None:
                    raise ValueError("Selected file is not an authored scenario YAML")
                identity = studio.store.draft_identity(item)
                candidate_identity = indexed_draft_identity(
                    candidate,
                    [
                        entry.model_dump()
                        for entry in yaml_entries({candidate.name: source.search_text})
                    ],
                )
                same_draft = identity and identity == candidate_identity
                if (
                    not same_draft
                    and hashlib.sha256(candidate.read_bytes()).hexdigest() != item.source_sha256
                ):
                    raise ValueError(
                        "Selected source has a different identity or content; choose this scenario's original file"
                    )
                existing = next(
                    (
                        entry
                        for entry in studio.store.items(item.workspace, "scenario")
                        if entry.path == candidate
                    ),
                    None,
                )
                if source_busy(studio.store, [item] + ([existing] if existing else [])):
                    raise ValueError(
                        "Finish or stop active chats and jobs before locating the source"
                    )
                if existing and not compatible_registration(item, existing):
                    raise ValueError(
                        "The selected entry has a different project or folder; align its assignment first"
                    )
                target = studio.store.upsert_item(item.workspace, "scenario", source)
                if identity and studio.store.draft_identity(target) != identity:
                    raise ValueError("Source identity changed; refresh and select it again")
                updated = studio.store.relink_scenario(item, target)
            except (EvidenceForgeError, OSError, ValueError, yaml.YAMLError) as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            await studio.emit(updated.id, "item.updated", json.loads(updated.model_dump_json()))
            await studio.emit(str(item.workspace), "library.refreshed", {})
            return updated

    @app.delete("/v1/scenarios/{item_id}/registration")
    async def remove_missing_source(
        item_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, bool]:
        from evidenceforge.studio.source_recovery import source_busy

        async with studio.workspace_selection_lock, studio.asset_lock, studio.library_lock:
            item = missing_scenario(item_id, studio)
            if source_busy(studio.store, [item]):
                raise HTTPException(
                    status_code=409, detail="Finish or stop active work before removing this entry"
                )
            try:
                studio.store.remove_missing_registration(item)
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            await studio.emit(str(item.workspace), "library.refreshed", {})
            return {"removed": True}

    @app.get("/v1/items/{item_id}/files/{filename:path}")
    def source_file(
        item_id: str, filename: str, studio: StudioService = Depends(authorized)
    ) -> FileResponse:
        item = catalog_source(item_id, studio)
        if filename != item.path.name:
            raise HTTPException(status_code=404, detail="Source YAML not found")
        return FileResponse(item.path, filename=item.path.name)

    @app.post("/v1/scenarios/{item_id}/rename")
    async def rename_item(
        item_id: str, request: ScenarioRenameRequest, studio: StudioService = Depends(authorized)
    ) -> CatalogItem:
        item = catalog_source(item_id, studio)
        if item.kind != "scenario":
            raise HTTPException(status_code=400, detail="Only scenarios can be renamed here")
        if any(chat.active for chat in studio.store.conversations(item.workspace, item.id)):
            raise HTTPException(status_code=409, detail="Wait for active chats before renaming")
        try:
            await asyncio.to_thread(rename_scenario, item.path, request.name, request.source_sha256)
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (OSError, UnicodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await studio.scan()
        updated = studio.store.item(item.id)
        if updated is None:
            raise HTTPException(status_code=500, detail="Renamed scenario could not be indexed")
        return updated

    @app.post("/v1/scenarios/{item_id}/clone")
    async def clone_item(
        item_id: str, request: ScenarioCloneRequest, studio: StudioService = Depends(authorized)
    ) -> CatalogItem:
        item = studio.store.item(item_id)
        workspace = studio.settings.workspace
        if (
            item is None
            or item.kind != "scenario"
            or item.workspace.resolve() != workspace.resolve()
        ):
            raise HTTPException(status_code=404, detail="Scenario not found in this workspace")
        example = is_example(studio.store, workspace, item.path)
        project_id = (
            request.project_id
            if example or "project_id" in request.model_fields_set
            else item.project_id
        )
        project = studio.store.project(project_id) if project_id else None
        if project_id and (project is None or project.workspace != workspace):
            raise HTTPException(status_code=404, detail="Choose a project in the current workspace")
        try:
            if example:
                from evidenceforge.artifacts.lifecycle import create_draft

                cloned_path = await asyncio.to_thread(
                    create_draft,
                    item.path,
                    project_root=workspace,
                    name=request.name.strip(),
                    inherit_publisher=False,
                )
            else:
                cloned_path = await asyncio.to_thread(
                    clone_scenario, item.path, workspace, request.name.strip()
                )
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (OSError, UnicodeError, ValueError, EvidenceForgeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            copy_scenario_configuration(
                item.path,
                cloned_path,
                workspace,
                project,
            )
        except (OSError, ValueError, ConfigurationError) as exc:
            remove_owned_tree(cloned_path.parent)
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        source = next(
            (found for found in discover_scenarios(workspace, []) if found.path == cloned_path),
            None,
        )
        if source is None:
            raise HTTPException(status_code=500, detail="Cloned scenario could not be indexed")
        cloned = studio.store.upsert_item(workspace, "scenario", source)
        if project_id is not None:
            cloned.project_id = project_id
            studio.store.save_item(cloned)
        await studio.emit(cloned.id, "item.updated", json.loads(cloned.model_dump_json()))
        await studio.refresh_dependencies(studio.store.items(workspace, "scenario"))
        return cloned

    @app.get("/v1/packs/publisher")
    def pack_publisher(
        scope: Literal["user", "project"] | None = None,
        studio: StudioService = Depends(authorized),
    ) -> PackPublisherStatus:
        status = publisher_status(studio.settings.workspace, scope)
        if status.error:
            raise HTTPException(status_code=400, detail=status.error)
        return status

    @app.post("/v1/packs/publisher")
    async def setup_publisher(
        request: PublisherSetupRequest, studio: StudioService = Depends(authorized)
    ) -> PackPublisherStatus:
        workspace = studio.settings.workspace
        async with studio.asset_lock:
            if request.workspace is not None and request.workspace.resolve() != workspace.resolve():
                raise HTTPException(
                    status_code=409, detail="Workspace changed. Reopen publisher setup."
                )
            try:
                identity = PublisherIdentity(
                    publisher=request.publisher,
                    publisher_display_name=request.publisher_display_name.strip(),
                )
                if request.replace:
                    existing = scoped_publisher(workspace, request.scope)
                    if existing != request.expected_identity:
                        raise HTTPException(
                            status_code=409,
                            detail="Publisher settings changed after review. Reopen Edit to "
                            "review the current identity.",
                        )
                else:
                    existing, _scope = effective_publisher(workspace)
                if not request.replace and existing is not None:
                    if existing != identity:
                        raise HTTPException(
                            status_code=409,
                            detail="A publisher identity is already configured. Refresh setup "
                            "to use the existing identity.",
                        )
                    return publisher_status(workspace)
                await asyncio.to_thread(
                    set_publisher, workspace, identity, scope=request.scope, force=request.replace
                )
            except (PackError, OSError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            status = publisher_status(workspace)
            await studio.emit(str(workspace), "publisher.updated", status.model_dump(mode="json"))
            return status

    @app.post("/v1/packs")
    async def create_pack(
        request: PackCreateRequest, studio: StudioService = Depends(authorized)
    ) -> PackCreation:
        workspace = studio.settings.workspace
        description = request.description.strip()
        if not description:
            raise HTTPException(status_code=400, detail="Enter a description for this pack")
        if request.project_id:
            project = studio.store.project(request.project_id)
            if project is None or project.workspace.resolve() != workspace.resolve():
                raise HTTPException(status_code=404, detail="Project not found in this workspace")
        if bool(request.publisher) != bool(request.publisher_display_name):
            raise HTTPException(status_code=400, detail="Enter both publisher ID and display name")
        try:
            identity, _scope = effective_publisher(workspace)
            if identity is None and request.publisher:
                identity = PublisherIdentity(
                    publisher=request.publisher,
                    publisher_display_name=request.publisher_display_name,
                )
                set_publisher(workspace, identity, scope="project", force=False)
            elif identity and request.publisher and identity.publisher != request.publisher:
                raise HTTPException(
                    status_code=409, detail="The configured publisher identity changed"
                )
        except (PackError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        source_kind = "industry" if request.kind == "industry_pack" else "organization"
        from evidenceforge.artifacts.lifecycle import create_new_draft

        try:
            pack_path = await asyncio.to_thread(
                create_new_draft,
                source_kind,
                request.name,
                description=description,
                display_name=request.display_name,
                project_root=workspace,
                publisher=identity.publisher if identity else None,
                publisher_display_name=identity.publisher_display_name if identity else None,
            )
        except (EvidenceForgeError, OSError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        source = next(
            (found for found in discover_packs(workspace, source_kind) if found.path == pack_path),
            None,
        )
        if source is None:
            raise HTTPException(status_code=500, detail="Created pack could not be indexed")
        item = studio.store.upsert_item(workspace, request.kind, source)
        item.project_id = request.project_id
        studio.store.save_item(item)
        conversation = Conversation(workspace=workspace, item_id=item.id)
        studio.store.save_conversation(conversation)
        await studio.emit(item.id, "item.updated", json.loads(item.model_dump_json()))
        await studio.emit(
            conversation.id, "conversation.created", json.loads(conversation.model_dump_json())
        )
        return PackCreation(item=item, conversation=conversation)

    @app.post("/v1/packs/{item_id}/clone")
    async def clone_pack(
        item_id: str, request: PackCloneRequest, studio: StudioService = Depends(authorized)
    ) -> CatalogItem:
        item = studio.store.item(item_id)
        workspace = studio.settings.workspace
        if (
            item is None
            or item.kind not in {"industry_pack", "organization_pack"}
            or item.workspace.resolve() != workspace.resolve()
        ):
            raise HTTPException(status_code=404, detail="Pack not found in this workspace")
        from evidenceforge.artifacts.lifecycle import create_draft

        try:
            pack_path = await asyncio.to_thread(
                create_draft,
                item.path,
                project_root=workspace,
                name=request.name,
                display_name=request.display_name,
                publisher=request.publisher,
            )
            await studio.scan()
            cloned = next(
                found for found in studio.store.items(workspace) if found.path == pack_path
            )
            cloned.folder = item.folder
            cloned.project_id = item.project_id
            studio.store.save_item(cloned)
            await studio.emit(cloned.id, "item.updated", json.loads(cloned.model_dump_json()))
            await studio.refresh_dependencies(studio.store.items(workspace, "scenario"))
            return cloned
        except (EvidenceForgeError, OSError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/folders")
    def folders(studio: StudioService = Depends(authorized)) -> list[str]:
        return studio.store.folders(studio.settings.workspace)

    @app.post("/v1/folders")
    async def create_folder(
        request: FolderRequest, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        name = clean_folder_name(request.name)
        if any(
            folder.casefold() == name.casefold()
            for folder in studio.store.folders(studio.settings.workspace)
        ):
            raise HTTPException(status_code=409, detail="A folder with this name already exists")
        studio.store.save_folder(studio.settings.workspace, name)
        await studio.emit(
            str(studio.settings.workspace), "library.refreshed", {"reason": "folder.created"}
        )
        return {"name": name}

    @app.patch("/v1/folders/{name}")
    async def rename_folder(
        name: str, request: FolderRequest, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        existing = studio.store.folders(studio.settings.workspace)
        if name not in existing:
            raise HTTPException(status_code=404, detail="Folder not found")
        updated = clean_folder_name(request.name)
        if any(folder.casefold() == updated.casefold() and folder != name for folder in existing):
            raise HTTPException(status_code=409, detail="A folder with this name already exists")
        studio.store.rename_folder(studio.settings.workspace, name, updated)
        await studio.emit(
            str(studio.settings.workspace), "library.refreshed", {"reason": "folder.renamed"}
        )
        return {"name": updated}

    @app.delete("/v1/folders/{name}")
    async def delete_folder(
        name: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        if name not in studio.store.folders(studio.settings.workspace):
            raise HTTPException(status_code=404, detail="Folder not found")
        studio.store.delete_folder(studio.settings.workspace, name)
        await studio.emit(
            str(studio.settings.workspace), "library.refreshed", {"reason": "folder.deleted"}
        )
        return {"status": "deleted"}

    @app.get("/v1/projects")
    def projects(studio: StudioService = Depends(authorized)) -> list[Project]:
        return studio.store.projects(studio.settings.workspace)

    def require_released_pack(studio: StudioService, pack: ProjectDefaultPack | None) -> None:
        """A project default must name a released pack that this workspace can resolve."""
        if pack is None:
            return
        kind = f"{pack.kind}_pack"
        if not any(
            item.kind == kind
            and item.publisher == pack.publisher
            and item.name == pack.name
            and item.version == pack.version
            for item in studio.store.items(studio.settings.workspace)
        ):
            raise HTTPException(
                status_code=400,
                detail=f"Choose a released {pack.kind} pack that is available in this workspace",
            )

    @app.post("/v1/projects")
    async def create_project(
        request: ProjectRequest, studio: StudioService = Depends(authorized)
    ) -> Project:
        name = request.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="Project name cannot be blank")
        require_released_pack(studio, request.default_pack)
        project = Project(
            workspace=studio.settings.workspace,
            name=name,
            description=request.description.strip(),
            overlay_enabled=request.overlay_enabled,
            default_pack=request.default_pack,
        )
        try:
            studio.store.save_project(project)
        except sqlite3.IntegrityError as error:
            raise HTTPException(
                status_code=409, detail="A project with this name already exists"
            ) from error
        await studio.emit(project.id, "project.created", json.loads(project.model_dump_json()))
        return project

    @app.patch("/v1/projects/{project_id}")
    async def update_project(
        project_id: str, update: ProjectUpdate, studio: StudioService = Depends(authorized)
    ) -> Project:
        project = studio.store.project(project_id)
        if project is None or project.workspace.resolve() != studio.settings.workspace.resolve():
            raise HTTPException(status_code=404, detail="Project not found")
        changes = update.model_dump(exclude_unset=True)
        if "name" in changes:
            if changes["name"] is None or not changes["name"].strip():
                raise HTTPException(status_code=400, detail="Project name cannot be blank")
            changes["name"] = changes["name"].strip()
        if "description" in changes:
            changes["description"] = (changes["description"] or "").strip()
        if "overlay_enabled" in changes and changes["overlay_enabled"] is None:
            raise HTTPException(
                status_code=400, detail="Choose whether project configuration is enabled"
            )
        if "default_pack" in changes:
            require_released_pack(studio, update.default_pack)
            changes["default_pack"] = update.default_pack
        if any(
            other.id != project.id
            and other.name.casefold() == changes.get("name", project.name).casefold()
            for other in studio.store.projects(project.workspace)
        ):
            raise HTTPException(status_code=409, detail="A project with this name already exists")
        updated = project.model_copy(update={**changes, "updated_at": time.time()})
        affected = [
            item
            for item in studio.store.items(project.workspace, "scenario")
            if item.project_id == project.id
        ]
        try:
            configure_project_scenarios(
                [item.path for item in affected], project.workspace, updated
            )
            studio.store.save_project(updated)
        except (OSError, ValueError, ConfigurationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        project = updated
        await studio.refresh_dependencies(affected)
        await studio.emit(project.id, "project.updated", json.loads(project.model_dump_json()))
        return project

    @app.delete("/v1/projects/{project_id}")
    async def delete_project(
        project_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, int | str]:
        async with studio.library_lock:
            return await delete_project_locked(project_id, studio)

    async def delete_project_locked(project_id: str, studio: StudioService) -> dict[str, int | str]:
        project = studio.store.project(project_id)
        if project is None or project.workspace.resolve() != studio.settings.workspace.resolve():
            raise HTTPException(status_code=404, detail="Project not found")
        affected = [
            item
            for item in studio.store.items(project.workspace, "scenario")
            if item.project_id == project.id
        ]
        try:
            configure_project_scenarios([item.path for item in affected], project.workspace, None)
        except (OSError, ValueError, ConfigurationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        changed, changed_drafts, changed_views = studio.store.delete_project(project)
        await studio.refresh_dependencies(affected)
        for item in changed:
            await studio.emit(item.id, "item.updated", json.loads(item.model_dump_json()))
        for conversation in changed_drafts:
            await studio.emit(
                conversation.id,
                "conversation.updated",
                json.loads(conversation.model_dump_json()),
            )
        for view in changed_views:
            await studio.emit(view.name, "view.saved", json.loads(view.model_dump_json()))
        await studio.emit(project.id, "project.deleted", {})
        return {"status": "deleted", "ungrouped": len(changed)}

    @app.get("/v1/views")
    def saved_views(studio: StudioService = Depends(authorized)) -> list[SavedView]:
        return studio.store.views(studio.settings.workspace)

    @app.post("/v1/views")
    async def save_view(
        request: SavedView, studio: StudioService = Depends(authorized)
    ) -> SavedView:
        name = request.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="View name cannot be blank")
        if len(request.search) > 256:
            raise HTTPException(status_code=400, detail="Saved search is too long")
        if any(
            view.name.casefold() == name.casefold()
            for view in studio.store.views(studio.settings.workspace)
        ):
            raise HTTPException(status_code=409, detail="A view with this name already exists")
        if request.project_id:
            project = studio.store.project(request.project_id)
            if (
                project is None
                or project.workspace.resolve() != studio.settings.workspace.resolve()
            ):
                raise HTTPException(status_code=404, detail="Project not found in this workspace")
        if request.ungrouped and request.project_id:
            raise HTTPException(status_code=400, detail="Choose a project or Ungrouped, not both")
        if request.folder and request.folder not in studio.store.folders(studio.settings.workspace):
            raise HTTPException(status_code=404, detail="Folder not found in this workspace")
        view = request.model_copy(update={"name": name})
        studio.store.save_view(studio.settings.workspace, view)
        await studio.emit(name, "view.saved", json.loads(view.model_dump_json()))
        return view

    @app.delete("/v1/views/{name}")
    async def delete_view(name: str, studio: StudioService = Depends(authorized)) -> dict[str, str]:
        if not any(view.name == name for view in studio.store.views(studio.settings.workspace)):
            raise HTTPException(status_code=404, detail="Saved view not found")
        studio.store.delete_view(studio.settings.workspace, name)
        await studio.emit(name, "view.deleted", {"name": name})
        return {"status": "deleted"}

    @app.post("/v1/workspaces/select")
    async def select_workspace(
        selection: WorkspaceSelection, studio: StudioService = Depends(authorized)
    ) -> dict[str, Any]:
        async with studio.workspace_selection_lock:
            if operation_task and not operation_task.done():
                raise HTTPException(status_code=409, detail="Workspace preparation is running")
            async with studio.job_cycle_lock:
                studio.preparing_workspace = True
                try:
                    return await select_workspace_locked(selection, studio)
                finally:
                    studio.preparing_workspace = False

    async def select_workspace_locked(
        selection: WorkspaceSelection, studio: StudioService
    ) -> dict[str, Any]:
        if (
            selection.path.absolute() == studio.settings.workspace.absolute()
            and studio.workspace_coordinator
            and studio.workspace_coordinator.status.state == "ready"
        ):
            return await asyncio.to_thread(studio.snapshot)
        studio.chat.pause_workspace(studio.settings.workspace)
        registered = selection.path.absolute() in {
            studio.settings.workspace.absolute(),
            *(path.absolute() for path in studio.settings.recent_workspaces),
            *studio.store.registered_workspaces(),
        }
        created_workspace = not selection.path.exists() and not registered
        if created_workspace:
            ensure_workspace(selection.path)  # Explicit selection creates a new workspace only.
        candidate = StateCoordinator(studio.paths, selection.path)
        candidate.initialize_workspace_if_fresh(created_workspace)
        candidate.prepare()
        if (
            candidate.status.state == "pending"
            and not candidate.status.error
            and not candidate.status.incompatible
        ):
            await asyncio.to_thread(candidate.apply, candidate.status.operation_id)
        if candidate.status.state == "ready":
            try:
                candidate.owner.acquire()
            except StudioStateError as error:
                candidate.status.state = "failed"
                candidate.status.error = str(error)
                candidate.status.can_retry = True
        if candidate.status.state != "ready":
            if studio.workspace_coordinator:
                studio.workspace_coordinator.close()
            studio.workspace_coordinator = candidate
            studio.pending_workspace = selection.path
            await studio.emit(
                str(selection.path), "state.maintenance", candidate.status.model_dump(mode="json")
            )
            raise HTTPException(status_code=409, detail={"code": "workspace_state_not_ready"})
        studio.store.record_workspace_migrations(candidate.layout)
        previous = studio.settings.workspace
        studio.chat.pause_workspace(previous)
        if studio.workspace_coordinator:
            studio.workspace_coordinator.close()
        studio.workspace_coordinator = candidate
        studio.settings.workspace = selection.path.absolute()
        recent = [previous, *studio.settings.recent_workspaces]
        studio.settings.recent_workspaces = list(dict.fromkeys(recent))[:10]
        studio.settings_store.save(studio.settings)
        await studio.scan(resolve_drafts=False, update_examples=True)
        if studio.job_task is None:
            await studio.start()
        await studio.emit(str(studio.settings.workspace), "workspace.selected", {})
        return await asyncio.to_thread(studio.snapshot)

    @app.get("/v1/examples")
    async def get_examples(studio: StudioService = Depends(authorized)) -> ExamplesStatus:
        return await asyncio.to_thread(examples_status, studio.store, studio.settings.workspace)

    @app.post("/v1/examples/install")
    async def add_examples(
        request: ExamplesInstallRequest, studio: StudioService = Depends(authorized)
    ) -> ExamplesStatus:
        async with studio.workspace_selection_lock, studio.asset_lock:
            if request.workspace.resolve() != studio.settings.workspace.resolve():
                raise HTTPException(status_code=409, detail="Workspace changed; reopen Settings")
            await studio.scan(update_examples=True, manual_examples=True)
            status = await asyncio.to_thread(
                examples_status, studio.store, studio.settings.workspace
            )
            await studio.emit(str(studio.settings.workspace), "examples.updated", {})
            return status

    @app.get("/v1/settings")
    def settings(studio: StudioService = Depends(authorized)) -> StudioSettings:
        return studio.settings

    @app.get("/v1/library/preferences")
    def library_preferences(
        workspace: Path | None = None, studio: StudioService = Depends(authorized)
    ) -> LibraryPreferences:
        if workspace and workspace.resolve() != studio.settings.workspace.resolve():
            raise HTTPException(status_code=409, detail="The active workspace has changed")
        return studio.store.library_preferences(studio.settings.workspace)

    @app.put("/v1/library/preferences")
    def update_library_recall(
        request: LibraryRecallRequest,
        workspace: Path | None = None,
        studio: StudioService = Depends(authorized),
    ) -> LibraryPreferences:
        if workspace and workspace.resolve() != studio.settings.workspace.resolve():
            raise HTTPException(status_code=409, detail="The active workspace has changed")
        return studio.store.set_library_recall(studio.settings.workspace, request.remember_view)

    @app.put("/v1/library/view/{kind}")
    def update_library_view(
        kind: Literal["scenarios", "packs"],
        request: LibraryView,
        workspace: Path | None = None,
        studio: StudioService = Depends(authorized),
    ) -> LibraryView:
        if workspace and workspace.resolve() != studio.settings.workspace.resolve():
            raise HTTPException(status_code=409, detail="The active workspace has changed")
        if request.project_id and request.project_id != "ungrouped":
            project = studio.store.project(request.project_id)
            if (
                project is None
                or project.workspace.resolve() != studio.settings.workspace.resolve()
            ):
                raise HTTPException(status_code=404, detail="Project not found in this workspace")
        studio.store.save_library_view(studio.settings.workspace, kind, request)
        return request

    @app.get("/v1/export-location")
    def export_location(studio: StudioService = Depends(authorized)) -> ExportLocation:
        return ExportLocation(directory=studio.store.export_directory(studio.settings.workspace))

    @app.put("/v1/export-location")
    def save_export_location(
        location: ExportLocation, studio: StudioService = Depends(authorized)
    ) -> ExportLocation:
        if location.directory is None or not location.directory.is_dir():
            raise HTTPException(status_code=400, detail="Export folder does not exist")
        directory = location.directory.resolve()
        studio.store.set_export_directory(studio.settings.workspace, directory)
        return ExportLocation(directory=directory)

    @app.put("/v1/runtime/cleanup-settings")
    async def save_runtime_cleanup_settings(
        settings: RuntimeCleanupSettings, studio: StudioService = Depends(authorized)
    ) -> RuntimeCleanupReport:
        async with studio.job_cycle_lock:
            try:
                await asyncio.to_thread(studio.runtime_cleanup.save_settings, settings)
            except (OSError, ValueError, StudioStateError) as error:
                raise HTTPException(status_code=409, detail=str(error)) from error
            return await studio.clean_runtimes()

    @app.put("/v1/settings")
    async def save_settings(
        new_settings: StudioSettings, studio: StudioService = Depends(authorized)
    ) -> StudioSettings:
        if new_settings.workspace.resolve() != studio.settings.workspace.resolve():
            raise HTTPException(
                status_code=400, detail="Use workspace selection to switch workspaces"
            )
        studio.settings = new_settings
        studio.settings_store.save(new_settings)
        studio.codex.binary = new_settings.codex_path
        studio.set_intent(
            studio.intent.model_copy(update={"settings": controller_settings(new_settings)})
        )
        await studio.emit(
            "settings", "settings.updated", json.loads(new_settings.model_dump_json())
        )
        await studio.refresh_dependencies()
        return new_settings

    @app.post("/v1/validate")
    async def validate(
        request: ValidationRequest, studio: StudioService = Depends(authorized)
    ) -> ValidationResult:
        item = studio.store.item(request.scenario_id)
        if item is None or item.kind != "scenario":
            raise HTTPException(status_code=404, detail="Scenario not found")

        if item.workspace.resolve() != studio.settings.workspace.resolve():
            raise HTTPException(status_code=404, detail="Scenario not found in this workspace")
        return await studio.validate_item(item)

    @app.get("/v1/conversations")
    def conversations(
        item_id: str | None = None, studio: StudioService = Depends(authorized)
    ) -> list[Conversation]:
        return studio.store.conversations(studio.settings.workspace, item_id)

    @app.post("/v1/conversations")
    async def create_conversation(
        request: ConversationRequest, studio: StudioService = Depends(authorized)
    ) -> Conversation:
        if bool(request.item_id) == bool(request.draft_kind):
            raise HTTPException(status_code=400, detail="Choose one item or draft kind")
        item = studio.store.item(request.item_id) if request.item_id else None
        if request.item_id and (
            item is None or item.workspace.resolve() != studio.settings.workspace.resolve()
        ):
            raise HTTPException(status_code=404, detail="Scenario or pack not found")
        if request.network_context and (
            item is None or item.kind not in {"scenario", "organization_pack"}
        ):
            raise HTTPException(status_code=400, detail="Choose a scenario or organization pack")
        if request.project_id:
            if not request.draft_kind:
                raise HTTPException(
                    status_code=400,
                    detail="Use the item to assign an existing conversation's project",
                )
            project = studio.store.project(request.project_id)
            if (
                project is None
                or project.workspace.resolve() != studio.settings.workspace.resolve()
            ):
                raise HTTPException(status_code=404, detail="Project not found in this workspace")
        conversation = Conversation(
            workspace=studio.settings.workspace,
            item_id=request.item_id,
            draft_kind=request.draft_kind,
            draft_project_id=request.project_id,
            draft_name=request.name.strip() if request.name else None,
            draft_display_name=request.display_name,
        )
        if request.draft_kind == "scenario":
            async with studio.workspace_selection_lock, studio.asset_lock, studio.library_lock:
                await studio.ensure_scenario_draft(conversation)
        elif request.draft_kind:
            from evidenceforge.artifacts.lifecycle import create_new_draft

            conversation.draft_path = await asyncio.to_thread(
                create_new_draft,
                request.draft_kind.removesuffix("_pack"),
                request.name or "new-" + request.draft_kind.replace("_", "-"),
                description="",
                project_root=conversation.workspace,
            )
        studio.store.save_conversation(
            conversation,
            initial_view=ChatViewState(network_context=request.network_context)
            if request.network_context
            else None,
        )
        await studio.emit(
            conversation.id, "conversation.created", json.loads(conversation.model_dump_json())
        )
        return conversation

    @app.patch("/v1/conversations/{conversation_id}")
    async def update_conversation(
        conversation_id: str,
        update: ConversationUpdate,
        studio: StudioService = Depends(authorized),
    ) -> Conversation:
        conversation = studio.store.conversation(conversation_id)
        if conversation is None or conversation.workspace != studio.settings.workspace:
            raise HTTPException(status_code=404, detail="Conversation not found")
        changes = update.model_dump(exclude_unset=True)
        if "draft_name" in changes and conversation.draft_kind != "scenario":
            raise HTTPException(status_code=400, detail="Only scenario drafts can be renamed")
        if "draft_name" in changes and changes["draft_name"] is not None:
            changes["draft_name"] = changes["draft_name"].strip()
            if not changes["draft_name"]:
                raise HTTPException(status_code=400, detail="Scenario name cannot be blank")
        if "draft_project_id" in changes:
            if conversation.draft_kind is None:
                raise HTTPException(
                    status_code=400, detail="Assign the authored item to a project instead"
                )
            project_id = changes["draft_project_id"]
            if project_id is not None:
                project = studio.store.project(project_id)
                if (
                    project is None
                    or project.workspace.resolve() != studio.settings.workspace.resolve()
                ):
                    raise HTTPException(
                        status_code=404, detail="Project not found in this workspace"
                    )
        conversation = conversation.model_copy(update=changes)
        conversation.updated_at = time.time()
        if "title" in changes and conversation.thread_id and conversation.title:
            try:
                await studio.codex.call(
                    "thread/name/set",
                    {"threadId": conversation.thread_id, "name": conversation.title},
                )
            except CodexUnavailableError as error:
                raise HTTPException(status_code=503, detail=str(error)) from error
        studio.store.save_conversation(conversation)
        await studio.emit(
            conversation.id, "conversation.updated", json.loads(conversation.model_dump_json())
        )
        return conversation

    @app.delete("/v1/conversations/{conversation_id}")
    async def delete_conversation(
        conversation_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        conversation = studio.store.conversation(conversation_id)
        if conversation is None or conversation.workspace != studio.settings.workspace:
            raise HTTPException(status_code=404, detail="Conversation not found")
        if conversation.active:
            raise HTTPException(status_code=409, detail="Stop the active turn before deleting")
        studio.store.delete_conversation(conversation_id)
        try:
            await asyncio.to_thread(remove_scratch, conversation.workspace, conversation_id)
        except (EvidenceForgeError, OSError) as error:
            # The next turn's prune retries; a leftover scratch folder holds no authority.
            logging.getLogger(__name__).warning("Could not remove chat scratch: %s", error)
        await studio.emit(conversation_id, "conversation.deleted", {"id": conversation_id})
        return {"status": "removed from Studio"}

    @app.get("/v1/conversations/{conversation_id}/history")
    async def conversation_history(
        conversation_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, Any]:
        conversation = studio.store.conversation(conversation_id)
        if conversation is None or conversation.workspace != studio.settings.workspace:
            raise HTTPException(status_code=404, detail="Conversation not found")
        if conversation.thread_id is None:
            return {"thread": {"turns": []}}
        try:
            result = await studio.codex.call(
                "thread/read",
                {"threadId": conversation.thread_id, "includeTurns": True},
                timeout=10,
            )
            outcomes = studio.store.codex_turn_outcomes(conversation.id, conversation.thread_id)
            thread = result.get("thread", {})
            turns = thread.get("turns", []) if isinstance(thread, dict) else []
            for turn in turns if isinstance(turns, list) else []:
                if isinstance(turn, dict) and (outcome := outcomes.get(turn.get("id"))):
                    turn.update(outcome.model_dump(mode="json"))
            await studio.reconcile_codex_thread(conversation, result)
            return result
        except CodexThreadNotReadyError:
            return {"thread": {"turns": []}, "history_pending": True}
        except (OSError, ValueError, ConfigurationError) as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        except CodexTimeoutError as error:
            await studio.report_codex_failure(error)
            raise HTTPException(status_code=503, detail=str(error)) from error
        except CodexUnavailableError as error:
            raise HTTPException(status_code=503, detail=str(error)) from error

    @app.get("/v1/conversations/{conversation_id}/access")
    async def conversation_access(
        conversation_id: str, studio: StudioService = Depends(authorized)
    ) -> ChatAccess:
        conversation = studio.store.conversation(conversation_id)
        if conversation is None or conversation.workspace != studio.settings.workspace:
            raise HTTPException(status_code=404, detail="Conversation not found")
        item = studio.store.item(conversation.item_id) if conversation.item_id else None
        source = item.path if item else conversation.draft_path
        if source is None:
            raise HTTPException(status_code=409, detail="Select a scenario or pack before chatting")
        try:
            return await read_draft_files(
                source, conversation.workspace, partial(chat_access, source)
            )
        except (CodexUnavailableError, EvidenceForgeError, OSError, ValueError) as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.get("/v1/codex/status")
    async def codex_status(studio: StudioService = Depends(authorized)) -> dict[str, Any]:
        async with studio.codex_lock:
            try:
                account, models, skills = await studio.read_codex_account(timeout=10)
                if account.get("account") is None:
                    return {
                        "available": True,
                        "account_ready": False,
                        "account": account,
                        "models": {"data": []},
                        "skills": {"data": []},
                    }
                return {
                    "available": True,
                    "account_ready": True,
                    "account": account,
                    "models": models,
                    "skills": skills,
                }
            except CodexUnavailableError as error:
                await studio.report_codex_failure(error)
                return {"available": False, "error": str(error)}

    @app.post("/v1/codex/reconnect")
    async def reconnect_codex(
        request: CodexReconnectRequest, studio: StudioService = Depends(authorized)
    ) -> CodexHealth:
        async with studio.codex_lock:
            active = studio.store.active_conversations()
            if active and not request.interrupt_active:
                raise HTTPException(
                    status_code=409,
                    detail={
                        "message": "Reconnecting will interrupt active Codex turns.",
                        "active_conversations": [chat.id for chat in active],
                    },
                )
            await studio.set_codex_health("checking", "Reconnecting to Codex")
            await studio.codex.stop()
            await studio._clear_abandoned_turns(
                "Studio reconnected to Codex during this turn. Review its history before continuing."
            )
            try:
                await studio.codex.start()
                await studio.codex.call("thread/loaded/list", {}, timeout=10)
                await studio.set_codex_health(
                    "connected", "Checking Codex account and work availability"
                )
                await studio.read_codex_account(timeout=10)
            except CodexUnavailableError as error:
                await studio.report_codex_failure(error)
                raise HTTPException(status_code=503, detail=str(error)) from error
            studio.codex_failures = 0
            return studio.codex_health

    @app.post("/v1/codex/account/login")
    async def codex_login(studio: StudioService = Depends(authorized)) -> dict[str, Any]:
        async with studio.codex_lock:
            try:
                return await studio.codex.call(
                    "account/login/start",
                    {"type": "chatgpt", "useHostedLoginSuccessPage": True, "appBrand": "codex"},
                )
            except CodexUnavailableError as error:
                raise HTTPException(status_code=503, detail=str(error)) from error

    @app.post("/v1/codex/account/logout")
    async def codex_logout(studio: StudioService = Depends(authorized)) -> dict[str, Any]:
        async with studio.codex_lock:
            try:
                result = await studio.codex.call("account/logout")
                await studio.set_codex_health(
                    "connected",
                    "Codex is connected. Log in to start work.",
                    account_label="Signed out",
                )
                return result
            except CodexUnavailableError as error:
                raise HTTPException(status_code=503, detail=str(error)) from error

    @app.post("/v1/codex/skills/install")
    async def install_studio_skills(
        request: SkillInstallRequest, studio: StudioService = Depends(authorized)
    ) -> dict[str, Any]:
        if request.scope not in {"global", "workspace"} or request.agent not in {
            "all",
            "chatgpt",
            "claude",
        }:
            raise HTTPException(status_code=400, detail="Choose a valid scope and agent")

        def install() -> dict[str, Any]:
            installed: dict[str, int] = {}
            failures: dict[str, str] = {}
            for agent, target in skill_targets(
                request.scope, request.agent, studio.settings.workspace
            ):
                try:
                    files, _removed = (
                        install_skills(target)
                        if agent == "claude"
                        else install_chatgpt_skills(target)
                    )
                    installed[agent] = len(files)
                except (OSError, ValueError) as error:
                    failures[agent] = str(error)
            return {"installed": installed, "failures": failures}

        result = await asyncio.to_thread(install)
        await studio.emit("codex", "skills.installed", result)
        return result

    @app.post("/v1/conversations/{conversation_id}/turns")
    async def start_turn(
        conversation_id: str, request: TurnRequest, studio: StudioService = Depends(authorized)
    ) -> TurnSubmission:
        async with studio.asset_lock:
            return await submit_turn(conversation_id, request, studio)

    async def submit_turn(
        conversation_id: str, request: TurnRequest, studio: StudioService
    ) -> TurnSubmission:
        conversation = studio.store.conversation(conversation_id)
        if conversation is None or conversation.workspace != studio.settings.workspace:
            raise HTTPException(status_code=404, detail="Conversation not found")
        if conversation.active:
            raise HTTPException(status_code=409, detail="This conversation has an active turn")
        if conversation.item_id is None and conversation.draft_kind == "scenario":
            async with studio.library_lock:
                await studio.ensure_scenario_draft(conversation)
        item = studio.store.item(conversation.item_id) if conversation.item_id else None
        if item is not None and not item.path.is_file():
            raise HTTPException(
                status_code=409,
                detail="Source is missing; locate its YAML in the library before authoring",
            )
        if conversation.item_id and (item is None or item.workspace != conversation.workspace):
            raise HTTPException(status_code=404, detail="Conversation source is unavailable")
        first_turn = conversation.thread_id is None
        skill_name = request.skill_name
        if first_turn and skill_name is None:
            kind = item.kind if item is not None else conversation.draft_kind
            skill_name = {
                "scenario": "eforge-scenario",
                "industry_pack": "eforge-industry-pack",
                "organization_pack": "eforge-organization-pack",
            }.get(kind)
        turn_id: str | None = None
        try:
            if not conversation.model_id:
                catalog = await studio.codex.call("model/list", {"limit": 100}, timeout=10)
                models = [
                    model
                    for model in catalog.get("data", [])
                    if isinstance(model, dict) and isinstance(model.get("id"), str) and model["id"]
                ]
                selected = next((model for model in models if model.get("isDefault")), None)
                selected = selected or next(iter(models), None)
                if selected is None:
                    raise HTTPException(
                        status_code=503,
                        detail="Codex returned no models. Reconnect Codex and choose a model before sending.",
                        headers={"X-EForge-Delivery": "rejected"},
                    )
                # Match the picker's displayed default instead of inheriting a
                # potentially incompatible model from the user's Codex config.
                conversation.model_id = selected["id"]
                if conversation.reasoning_effort is None:
                    conversation.reasoning_effort = selected.get("defaultReasoningEffort")
            source = item.path if item is not None else conversation.draft_path
            if source is None:
                raise CodexUnavailableError("Select a scenario or pack before chatting")
            try:
                access = await asyncio.to_thread(chat_access, source)
                live = {chat.id for chat in studio.store.conversations_all()}
                await asyncio.to_thread(prune_scratch, conversation.workspace, live)
                access = await asyncio.to_thread(
                    with_scratch, access, conversation.workspace, conversation.id
                )
            except (EvidenceForgeError, OSError, ValueError) as error:
                raise HTTPException(status_code=409, detail=str(error)) from error
            effective = await studio.codex.call(
                "config/read", {"cwd": str(access.directory), "includeLayers": True}
            )
            protection = {
                "cwd": str(access.directory),
                "sandbox": "read-only" if access.mode == "discussion" else "workspace-write",
                "approvalPolicy": "never",
                "config": isolated_chat_config(effective, access),
            }
            inputs = chat_user_input(request.text, request.network_context)
            if skill_name:
                skill = await studio.resolve_turn_skill(skill_name, conversation.workspace)
                inputs.append({"type": "skill", "name": skill_name, "path": str(skill["path"])})
            cli = _eforge_command(controller_settings(studio.settings))
            kind = item.kind if item is not None else conversation.draft_kind
            servers = protection["config"]["mcp_servers"]
            server_name = "eforge_studio"
            while server_name in servers:
                server_name += "_local"
            servers[server_name] = author_server_config(
                cli, access.source, conversation.workspace, kind or "unknown"
            )
            tool_context = (
                f"Use the {server_name} current_cli tool for this turn's EvidenceForge CLI. "
                "Run other CLI operations with its exact command in the existing sandbox. "
                "Earlier command paths in this conversation may belong to another installation."
            )
            if kind == "scenario":
                tool_context += (
                    f" For scenario validation use the {server_name} validate_active_scenario tool."
                )

            # A project's default pack guides new authoring here; it is never inherited by the
            # scenario file itself, so CLI and skill users (who have no projects) are unaffected.
            project_id = item.project_id if item is not None else conversation.draft_project_id
            project_instructions = project_pack_instructions(
                studio.store.project(project_id) if project_id else None,
                item.kind if item is not None else conversation.draft_kind,
            )
            configuration_instructions = (
                f" {tool_context} "
                "Use the current CLI for EvidenceForge commands, "
                "including commands shown as eforge or uv run eforge in skills. "
                "It uses the same engine as Studio's Validation button and generation jobs. "
                "Do not substitute an eforge executable found on PATH or another Python environment. "
                "If this command cannot run or lacks a requested capability, report the blocker; "
                "do not fall back to another installation or claim equivalent validation."
            ) + native_shell_guidance()
            workspace_argument = shell_argument(str(conversation.workspace))
            configuration_instructions += (
                f" The workspace explicitly selected by Studio is {workspace_argument}. "
                "The conversation's working directory is only its draft/discussion folder; "
                "it is not the pack repository root. For pack discovery and management, "
                f"use --project-root {workspace_argument} on every related command. "
                f"Discover published packs with pack list --json --project-root {workspace_argument}; "
                f"discover reusable drafts with pack drafts --json --project-root {workspace_argument}. "
                "Match both name and display_name when locating a user-mentioned pack. "
                "A draft can be consumed for testing through its exact source: draft, draft_id "
                "and path; its UUID is identity, not a published name or version. "
                "Use these inventories before browsing files for packs."
            )
            context_source = (
                item.path
                if item is not None and item.kind == "scenario"
                else conversation.draft_path
                if conversation.draft_kind == "scenario"
                else None
            )
            if context_source is not None and access.version is None:
                project_id = item.project_id if item is not None else conversation.draft_project_id
                project = studio.store.project(project_id) if project_id else None
                if item is None:
                    configure_scenario(context_source, conversation.workspace, project)
                arguments = context_arguments(context_source, conversation.workspace)
                context_field = (
                    "configuration_context" if arguments[0] == "--context" else "project_root"
                )
                configuration_instructions += (
                    " For authored scenario inspection, validation, resolution, resource forecasting, and generation, "
                    f"use this explicitly selected configuration: {arguments[0]} {shell_argument(arguments[1])}. "
                    f"Use the selected CLI's info {context_field} --json with that selection "
                    "to inspect the active configuration selection. "
                    "Do not apply the context to authoritative resolved inputs; their configuration is embedded. "
                    "Config edits must target the scope requested by the user, preserving the existing family merge rules."
                )
            if first_turn:
                context_kind = item.kind if item is not None else conversation.draft_kind
                target = (
                    str(item.path)
                    if item is not None
                    else str(conversation.draft_path or "a new draft")
                )
                draft_name_context = (
                    f"The user named this draft {conversation.draft_name!r}; use that "
                    "as the authored scenario name unless the user asks to change it. "
                    if context_kind == "scenario" and conversation.draft_name
                    else ""
                )
                if conversation.draft_display_name:
                    draft_name_context += (
                        f"The optional display_name is {conversation.draft_display_name!r}; "
                        "write it in the Schema 3 YAML, separately from name. "
                    )
                parameters: dict[str, Any] = {
                    **protection,
                    "developerInstructions": (
                        f"This conversation concerns the EvidenceForge {context_kind} at {target}. "
                        f"{draft_name_context}"
                        "Follow user requests and EvidenceForge skills. Keep deterministic "
                        "generation in eforge."
                        + project_instructions
                        + configuration_instructions
                        + access.instructions
                    ),
                }
                if conversation.model_id:
                    parameters["model"] = conversation.model_id
                started = await studio.codex.call("thread/start", parameters)
                verify_chat_permissions(started, access)
                conversation.thread_id = str(started["thread"]["id"])
                conversation.title = " ".join(request.text.strip().split()[:7])[:80]
            else:
                # Codex 0.162 retains a loaded thread's old configuration on resume.
                # Unload the idle session so the requested policy is actually applied.
                await studio.codex.call("thread/unsubscribe", {"threadId": conversation.thread_id})
                resumed = await studio.codex.call(
                    "thread/resume",
                    {
                        "threadId": conversation.thread_id,
                        **protection,
                        "model": conversation.model_id,
                        "developerInstructions": f"This conversation concerns {str(item.path) if item is not None else str(conversation.draft_path)}. "
                        "Follow user requests and EvidenceForge skills. Keep deterministic "
                        "generation in eforge."
                        + project_instructions
                        + configuration_instructions
                        + access.instructions,
                    },
                )
                verify_chat_permissions(resumed, access)
            parameters = {
                "threadId": conversation.thread_id,
                "input": inputs,
                "summary": "auto",
                "additionalContext": {
                    "eforge_studio": {"kind": "application", "value": tool_context}
                },
                "cwd": str(access.directory),
                "approvalPolicy": "never",
                "sandboxPolicy": access.sandbox,
            }
            if conversation.model_id:
                parameters["model"] = conversation.model_id
            if conversation.reasoning_effort:
                parameters["effort"] = conversation.reasoning_effort
            conversation.active = True
            conversation.connection_note = None
            conversation.updated_at = time.time()
            studio.store.save_conversation(conversation)
            await studio.emit(
                conversation.id,
                "conversation.updated",
                json.loads(conversation.model_dump_json()),
            )
            if request.client_message_id:
                parameters["clientUserMessageId"] = request.client_message_id
            studio.chat.before_submit(conversation, access.source)
            try:
                started_turn = await studio.codex.call("turn/start", parameters)
            finally:
                studio.chat.starting.discard(conversation.id)
            turn = started_turn.get("turn")
            if isinstance(turn, dict) and isinstance(turn.get("id"), str):
                turn_id = turn["id"]
                current_turn = studio.store.conversation(conversation.id) or conversation
                studio.chat.bind_turn(current_turn, turn)
        except CodexTimeoutError as error:
            await studio.report_codex_failure(error)
            if conversation.active:
                current = studio.store.conversation(conversation.id) or conversation
                if current.active:
                    current.connection_note = (
                        "Codex did not confirm whether this turn started. "
                        "Studio is checking its status."
                    )
                    studio.store.save_conversation(current)
                    await studio.emit(
                        current.id,
                        "conversation.updated",
                        json.loads(current.model_dump_json()),
                    )
                return TurnSubmission.model_validate(
                    {**current.model_dump(), "delivery": "uncertain"}
                )
            raise HTTPException(
                status_code=503, detail=str(error), headers={"X-EForge-Delivery": "rejected"}
            ) from error
        except CodexUnavailableError as error:
            current = studio.store.conversation(conversation.id) or conversation
            if current.active or current.thread_id is None:
                conversation.active = False
                studio.store.save_conversation(conversation)
                await studio.emit(
                    conversation.id,
                    "conversation.updated",
                    json.loads(conversation.model_dump_json()),
                )
            raise HTTPException(
                status_code=503,
                detail=str(error),
                headers={
                    "X-EForge-Delivery": "uncertain"
                    if isinstance(error, CodexDisconnectedError) and conversation.active
                    else "rejected"
                },
            ) from error
        current = studio.store.conversation(conversation.id) or conversation
        return TurnSubmission.model_validate({**current.model_dump(), "turn_id": turn_id})

    def chat_conversation(conversation_id: str, studio: StudioService) -> Conversation:
        conversation = studio.store.conversation(conversation_id)
        if conversation is None or conversation.workspace != studio.settings.workspace:
            raise HTTPException(404, "Conversation not found")
        return conversation

    def configure_chat_submission(studio: StudioService) -> None:
        async def submit(identity: str, entry: ChatInput) -> dict[str, Any]:
            async with studio.asset_lock:
                result = await submit_turn(
                    identity,
                    TurnRequest(
                        text=entry.text,
                        skill_name=entry.skill_name,
                        client_message_id=entry.id,
                        network_context=entry.network_context,
                    ),
                    studio,
                )
                return result.model_dump(mode="json")

        studio.chat.submit = submit

    @app.get("/v1/conversations/{conversation_id}/chat")
    async def chat_snapshot(
        conversation_id: str, studio: StudioService = Depends(authorized)
    ) -> ChatSnapshot:
        conversation = chat_conversation(conversation_id, studio)
        try:
            history = await conversation_history(conversation_id, studio)
        except HTTPException as error:
            if error.status_code != 503:
                raise
            history = {"history_pending": True}
        current = studio.store.conversation(conversation_id) or conversation
        return studio.chat.snapshot(current, history)

    @app.post("/v1/conversations/{conversation_id}/messages")
    async def chat_message(
        conversation_id: str,
        request: ChatMessageRequest,
        studio: StudioService = Depends(authorized),
    ) -> ChatInput:
        conversation = chat_conversation(conversation_id, studio)
        configure_chat_submission(studio)
        return await studio.chat.send(conversation, request)

    @app.patch("/v1/conversations/{conversation_id}/messages/{message_id}")
    async def edit_chat_message(
        conversation_id: str,
        message_id: str,
        request: ChatQueuedUpdate,
        studio: StudioService = Depends(authorized),
    ) -> ChatInput:
        chat_conversation(conversation_id, studio)
        async with studio.chat.lock(conversation_id):
            entry = studio.store.chat.input(message_id)
            if entry is None or entry.conversation_id != conversation_id:
                raise HTTPException(404, "Queued message not found")
            if entry.state != "queued":
                raise HTTPException(409, "This message has already been dispatched")
            entry.text, entry.skill_name = request.text, request.skill_name
            studio.store.chat.save_input(entry)
            await studio.emit(conversation_id, "chat.updated", {})
            return entry

    @app.post("/v1/conversations/{conversation_id}/messages/{message_id}/steer")
    async def steer_queued_chat_message(
        conversation_id: str, message_id: str, studio: StudioService = Depends(authorized)
    ) -> ChatInput:
        conversation = chat_conversation(conversation_id, studio)
        configure_chat_submission(studio)
        return await studio.chat.steer_queued(conversation, message_id)

    @app.delete("/v1/conversations/{conversation_id}/messages/{message_id}")
    async def remove_chat_message(
        conversation_id: str, message_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        chat_conversation(conversation_id, studio)
        async with studio.chat.lock(conversation_id):
            entry = studio.store.chat.input(message_id)
            if entry is None or entry.conversation_id != conversation_id:
                raise HTTPException(404, "Queued message not found")
            if entry.state != "queued":
                raise HTTPException(409, "This message has already been dispatched")
            studio.store.chat.remove_input(message_id)
            await studio.emit(conversation_id, "chat.updated", {})
            return {"status": "removed"}

    @app.post("/v1/conversations/{conversation_id}/queue/resume")
    async def resume_chat_queue(
        conversation_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        chat_conversation(conversation_id, studio)
        configure_chat_submission(studio)
        async with studio.chat.lock(conversation_id):
            if any(
                entry.state in {"dispatching", "uncertain"}
                for entry in studio.store.chat.inputs(conversation_id)
            ):
                raise HTTPException(409, "An earlier message is still being reconciled")
            studio.store.chat.update_control(conversation_id, queue_paused=False)
        studio.chat.schedule_queue(conversation_id)
        await studio.emit(conversation_id, "chat.updated", {})
        return {"status": "resumed"}

    @app.put("/v1/conversations/{conversation_id}/view")
    def save_chat_view(
        conversation_id: str,
        request: ChatViewState,
        studio: StudioService = Depends(authorized),
    ) -> ChatViewState:
        conversation = chat_conversation(conversation_id, studio)
        # Secret clarification inputs are never persisted, even by an alternative client.
        secret_keys = {
            (str(identity), question["id"])
            for identity, pending in studio.pending_codex_requests.items()
            if pending.get("params", {}).get("threadId") == conversation.thread_id
            for question in pending.get("params", {}).get("questions", [])
            if question.get("isSecret") and isinstance(question.get("id"), str)
        }
        request.answers = {
            key: {
                field: value
                for field, value in values.items()
                if (key, field.removesuffix(":text").removesuffix(":choice")) not in secret_keys
            }
            for key, values in request.answers.items()
        }
        studio.store.chat.update_control(conversation_id, view=request)
        return request

    @app.get("/v1/chat/preferences")
    def chat_preferences(studio: StudioService = Depends(authorized)) -> ChatPreference:
        return studio.store.chat.preference(str(studio.settings.workspace))

    @app.put("/v1/chat/preferences")
    def save_chat_preferences(
        request: ChatPreference, studio: StudioService = Depends(authorized)
    ) -> ChatPreference:
        if Path(request.workspace).resolve() != studio.settings.workspace.resolve():
            raise HTTPException(409, "The active workspace changed")
        studio.store.chat.save_preference(request)
        return request

    @app.get("/v1/conversations/{conversation_id}/results/{turn_id}/{result_id}")
    def chat_result(
        conversation_id: str,
        turn_id: str,
        result_id: str,
        studio: StudioService = Depends(authorized),
    ) -> ChatResultContent:
        chat_conversation(conversation_id, studio)
        turn = next(
            (turn for turn in studio.store.chat.turns(conversation_id) if turn.id == turn_id), None
        )
        result = (
            next((result for result in turn.results if result.id == result_id), None)
            if turn
            else None
        )
        if result is None or turn is None or not turn.source_path:
            raise HTTPException(404, "Chat result not found")
        try:
            access = chat_access(Path(turn.source_path))
            path = Path(result.path).resolve()
            if not path.is_relative_to(access.directory.resolve()) or not path.is_file():
                raise HTTPException(404, "This source file is no longer available")
            if path.stat().st_size > 2 * 1024 * 1024:
                raise HTTPException(413, "This file is too large for the source viewer")
            return ChatResultContent(
                path=str(path),
                text=path.read_text(encoding="utf-8"),
                diff=result.diff,
                item_id=result.item_id,
            )
        except (OSError, ValueError, EvidenceForgeError) as error:
            raise HTTPException(409, str(error)) from error

    @app.post("/v1/conversations/{conversation_id}/interrupt")
    async def interrupt_turn(
        conversation_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        conversation = studio.store.conversation(conversation_id)
        if conversation is None or conversation.workspace != studio.settings.workspace:
            raise HTTPException(status_code=404, detail="Conversation not found")
        if conversation.active:
            try:
                await studio.chat.interrupt(conversation)
            except CodexUnavailableError as error:
                raise HTTPException(status_code=503, detail=str(error)) from error
        return {"status": "interrupt requested"}

    @app.get("/v1/codex/pending")
    def pending_codex(studio: StudioService = Depends(authorized)) -> list[dict[str, Any]]:
        return [
            {"request_id": request_id, **payload}
            for request_id, payload in studio.pending_codex_requests.items()
        ]

    @app.post("/v1/codex/reply")
    async def reply_codex(
        reply: CodexReply, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        pending = studio.pending_codex_requests.get(reply.request_id)
        if pending is None:
            raise HTTPException(status_code=404, detail="Codex request is no longer pending")
        if pending.get("method") != "item/tool/requestUserInput":
            raise HTTPException(
                status_code=409,
                detail="Chat permissions cannot be widened; use New draft to revise a published item",
            )
        await studio.codex.respond(reply.request_id, reply.result)
        studio.pending_codex_requests.pop(reply.request_id, None)
        params = pending.get("params", {})
        thread_id = params.get("threadId") if isinstance(params, dict) else None
        conversation = (
            studio.store.conversation_for_thread(thread_id) if isinstance(thread_id, str) else None
        )
        if conversation is not None:
            still_waiting = any(
                isinstance(request.get("params"), dict)
                and request["params"].get("threadId") == thread_id
                for request in studio.pending_codex_requests.values()
            )
            if not still_waiting:
                conversation.needs_attention = False
                studio.store.save_conversation(conversation)
                await studio.emit(
                    conversation.id,
                    "conversation.updated",
                    json.loads(conversation.model_dump_json()),
                )
        await studio.emit("codex", "codex.input_answered", {"request_id": reply.request_id})
        return {"status": "answer sent"}

    @app.get("/v1/jobs")
    def jobs(studio: StudioService = Depends(authorized)) -> list[dict[str, Any]]:
        return [
            job_summary(payload) for payload in studio.store.job_payloads(studio.settings.workspace)
        ]

    @app.get("/v1/jobs/bundle-sizes")
    async def bundle_sizes(
        studio: StudioService = Depends(authorized),
    ) -> dict[str, int | None]:
        generations = [
            job
            for job in studio.jobs.load_generations()
            if job.workspace == studio.settings.workspace
        ]
        return await asyncio.to_thread(
            lambda: {job.id: _bundle_contents_size(job.output_root) for job in generations}
        )

    @app.get("/v1/jobs/{job_id}/properties")
    async def job_properties(
        job_id: str, studio: StudioService = Depends(authorized)
    ) -> BundleProperties:
        payload = next(
            (
                job
                for job in studio.store.job_payloads(studio.settings.workspace, "generation")
                if job["id"] == job_id
            ),
            None,
        )
        if payload is None:
            raise HTTPException(status_code=404, detail="Generation not found in this workspace")
        try:
            return await asyncio.to_thread(inspect_bundle_properties, Path(payload["output_root"]))
        except (EvidenceForgeError, OSError, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.delete("/v1/jobs/{job_id}/history")
    async def remove_job_history(
        job_id: str, studio: StudioService = Depends(authorized)
    ) -> JobHistoryChange:
        payload = next(
            (
                job
                for job in studio.store.job_payloads(studio.settings.workspace)
                if job["id"] == job_id
            ),
            None,
        )
        if payload is None:
            raise HTTPException(status_code=404, detail="Job not found in this workspace")
        if payload["status"] not in {"completed", "stopped", "failed", "cancelled"}:
            raise HTTPException(
                status_code=409, detail="Finish or stop this job before deleting it"
            )
        studio.store.remove_job_history([job_id])
        await studio.emit(job_id, "job.history_removed", {"job_ids": [job_id]})
        return JobHistoryChange(job_ids=[job_id])

    async def clear_job_history(
        request: ClearJobHistoryRequest, studio: StudioService, *, finished: bool
    ) -> JobHistoryChange:
        removed = set(studio.store.removed_job_ids(studio.settings.workspace))
        job_ids = [
            payload["id"]
            for payload in studio.store.job_payloads(studio.settings.workspace, request.kind)
            if payload["id"] not in removed
            and (job_cannot_continue(payload) if finished else job_completed_successfully(payload))
        ]
        studio.store.remove_job_history(job_ids)
        await studio.emit(
            str(studio.settings.workspace), "job.history_removed", {"job_ids": job_ids}
        )
        return JobHistoryChange(job_ids=job_ids)

    @app.post("/v1/jobs/history/clear-completed")
    async def clear_completed_history(
        request: ClearJobHistoryRequest, studio: StudioService = Depends(authorized)
    ) -> JobHistoryChange:
        return await clear_job_history(request, studio, finished=False)

    @app.post("/v1/jobs/history/clear-finished")
    async def clear_finished_history(
        request: ClearJobHistoryRequest, studio: StudioService = Depends(authorized)
    ) -> JobHistoryChange:
        return await clear_job_history(request, studio, finished=True)

    @app.post("/v1/jobs/{job_id}/regenerate")
    async def regenerate(
        job_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, Any]:
        async with studio.asset_lock:
            previous = next(
                (job for job in studio.jobs.load_generations() if job.id == job_id), None
            )
            if previous is None or previous.workspace != studio.settings.workspace:
                raise HTTPException(status_code=404, detail="Generation not found")
            if previous.status not in {"stopped", "failed", "cancelled"}:
                raise HTTPException(
                    status_code=409, detail="Only stopped generations can be regenerated"
                )
            item = next(
                (
                    item
                    for item in studio.store.items(studio.settings.workspace, "scenario")
                    if item.path.resolve() == previous.scenario.resolve()
                ),
                None,
            )
            if item is None or not item.path.is_file():
                raise HTTPException(
                    status_code=409, detail="The source scenario is no longer available"
                )
            if not (await studio.refresh_dependencies([item]))[item.id].ready:
                raise HTTPException(
                    status_code=409,
                    detail="Resolve this scenario's dependency errors before regenerating",
                )
            try:
                job = await asyncio.to_thread(
                    queue_studio_generation,
                    studio.jobs,
                    item.path,
                    studio.settings.workspace,
                    studio.settings,
                    previous.output_root.parent.parent,
                    studio.settings.checkpoint_hours,
                )
            except (OSError, ValueError, EvidenceForgeError) as error:
                raise HTTPException(status_code=400, detail=str(error)) from error
            summary = job_summary(json.loads(job.model_dump_json()))
            await studio.emit(job.id, "job.created", summary)
            return summary

    @app.delete("/v1/jobs/{job_id}/incomplete-bundle")
    async def delete_incomplete_bundle(
        job_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        job = next((entry for entry in studio.jobs.load_generations() if entry.id == job_id), None)
        if job is None or job.workspace != studio.settings.workspace:
            raise HTTPException(status_code=404, detail="Generation not found")
        if job.status not in {"paused", "stopped", "failed", "cancelled"}:
            raise HTTPException(
                status_code=409, detail="Only inactive incomplete runs can be deleted"
            )
        if any(entry.generation_id == job.id for entry in studio.jobs.load_evaluations()):
            raise HTTPException(status_code=409, detail="This run has linked evaluations")
        try:
            deleted = await asyncio.to_thread(_delete_owned_incomplete, job)
        except OSError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if not deleted:
            raise HTTPException(
                status_code=409,
                detail="Bundle is missing, complete, active, or not verified as created by this app",
            )
        studio.store.delete_job(job.id)
        await studio.emit(job.id, "job.deleted", {"id": job.id})
        return {"status": "incomplete bundle deleted"}

    @app.delete("/v1/jobs/{job_id}/bundle")
    async def delete_completed_bundle(
        job_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        job = next((entry for entry in studio.jobs.load_generations() if entry.id == job_id), None)
        if job is None or job.workspace != studio.settings.workspace:
            raise HTTPException(status_code=404, detail="Generation not found")
        if job.status != "completed":
            raise HTTPException(status_code=409, detail="Only completed bundles use this action")
        evaluations = [
            entry for entry in studio.jobs.load_evaluations() if entry.generation_id == job.id
        ]
        if any(entry.status in {"queued", "running", "paused"} for entry in evaluations):
            raise HTTPException(status_code=409, detail="A linked evaluation is still active")
        try:
            deleted = await asyncio.to_thread(_delete_owned_complete, job)
        except OSError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if not deleted:
            raise HTTPException(
                status_code=409, detail="Bundle is missing or not verified as created by this app"
            )
        for evaluation in evaluations:
            for path in (evaluation.result_file, evaluation.log_file):
                if not path.is_symlink() and path.resolve().is_relative_to(
                    (studio.paths.state / "jobs").resolve()
                ):
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        pass
            studio.store.delete_job(evaluation.id)
            await studio.emit(evaluation.id, "job.deleted", {"id": evaluation.id})
        studio.store.delete_job(job.id)
        await studio.emit(job.id, "job.deleted", {"id": job.id})
        return {"status": "completed bundle deleted"}

    def saved_scorecard(job_id: str, studio: StudioService) -> tuple[Path, QualityReport]:
        """Read a verified evaluation report belonging to the active workspace."""
        payload = next(
            (
                entry
                for entry in studio.store.job_payloads(studio.settings.workspace, "evaluation")
                if entry["id"] == job_id
            ),
            None,
        )
        if payload is None:
            raise HTTPException(status_code=404, detail="Evaluation not found")
        result_file = Path(payload["result_file"])
        expected = studio.jobs.directory / "jobs" / f"{job_id}.json"
        if result_file != expected or result_file.is_symlink() or not result_file.is_file():
            raise HTTPException(status_code=404, detail="Saved evaluation report is unavailable")
        if result_file.stat().st_size > 32 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Saved evaluation report is too large")
        try:
            report = QualityReport.model_validate_json(result_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError) as exc:
            raise HTTPException(
                status_code=422, detail="Saved evaluation report is invalid"
            ) from exc
        return result_file, report

    @app.get("/v1/jobs/{job_id}/report")
    def raw_scorecard(job_id: str, studio: StudioService = Depends(authorized)) -> FileResponse:
        """Serve the original saved JSON for bounded previews and native file exports."""
        result_file, _ = saved_scorecard(job_id, studio)
        return FileResponse(
            result_file, media_type="application/json", filename=f"evaluation-{job_id}.json"
        )

    @app.post("/v1/jobs/{job_id}/criteria-preview")
    def criteria_preview(
        job_id: str, proposal: EvaluationSettings, studio: StudioService = Depends(authorized)
    ) -> PreviewResult:
        """Read the bounded report only. Never open generated logs or queue work."""
        _, report = saved_scorecard(job_id, studio)
        try:
            return preview_check(report, proposal)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/v1/jobs/{job_id}/scorecard")
    def scorecard(job_id: str, studio: StudioService = Depends(authorized)) -> ScorecardDetail:
        """Read one saved evaluation without putting the full report in every snapshot."""
        _, report = saved_scorecard(job_id, studio)
        policy = report.evaluation_policy
        return ScorecardDetail(
            policy_mode=policy.mode if policy else None,
            policy_fingerprint=policy.fingerprint if policy else None,
            evidence_digest=policy.evidence_digest if policy else None,
            source_digest=policy.source_digest if policy else None,
            evaluator_version=policy.evaluator_version if policy else None,
            scenario_name=report.scenario_name,
            evaluated_at=report.evaluated_at.isoformat(),
            overall_score=report.overall_score,
            acceptance_passed=report.acceptance_passed,
            total_records=report.total_records,
            source_counts=report.source_counts,
            pillars=[
                ScorecardPillar(
                    name=pillar.name,
                    score=pillar.score,
                    sub_scores=[
                        _scorecard_subscore(sub, report.acceptance_criteria, policy)
                        for sub in pillar.sub_scores
                    ],
                )
                for pillar in report.pillars
            ],
            acceptance_criteria=[
                ScorecardCriterion(
                    name=criterion.name,
                    threshold=criterion.threshold,
                    aspirational=criterion.aspirational,
                    actual=criterion.actual,
                    passed=criterion.passed,
                    level=criterion.level,
                    decision=criterion.decision,
                    applicable=criterion.applicable,
                )
                for criterion in report.acceptance_criteria
            ],
            flags=report.flags,
            ground_truth_agreement=(
                {
                    **{
                        key: value
                        for key, value in report.supplementary["ground_truth_agreement"].items()
                        if key not in {"actions", "findings"}
                    },
                    "actions_count": len(
                        report.supplementary["ground_truth_agreement"].get("actions", [])
                    ),
                    "zero_check_actions": sum(
                        action.get("correct", 0) + action.get("incorrect", 0) == 0
                        for action in report.supplementary["ground_truth_agreement"].get(
                            "actions", []
                        )
                    ),
                    "findings": report.supplementary["ground_truth_agreement"].get("findings", [])[
                        :100
                    ],
                }
                if "ground_truth_agreement" in report.supplementary
                else None
            ),
            ground_truth_coverage=report.supplementary.get("ground_truth_coverage"),
            workflow_completion=report.supplementary.get("workflow_completion"),
        )

    def external_bundle(studio: StudioService, bundle_id: str) -> ImportedBundle:
        bundle = studio.store.imported_bundle(bundle_id)
        if bundle is None or bundle.workspace.resolve() != studio.settings.workspace.resolve():
            raise HTTPException(status_code=404, detail="Imported bundle not found")
        manifest = bundle.root / "GENERATION_MANIFEST.json"
        resolved = bundle.root / "RESOLVED_SCENARIO.yaml"
        try:
            valid = (
                not bundle.root.is_symlink()
                and bundle.root.is_dir()
                and not manifest.is_symlink()
                and manifest.is_file()
                and manifest.stat().st_size <= 8 * 1024**2
                and not resolved.is_symlink()
                and resolved.is_file()
                and resolved.stat().st_size <= 64 * 1024**2
            )
            if valid:
                manifest_bytes = manifest.read_bytes()
                manifest_data = json.loads(manifest_bytes)
                valid = hashlib.sha256(
                    manifest_bytes
                ).hexdigest() == bundle.manifest_sha256 and hashlib.sha256(
                    resolved.read_bytes()
                ).hexdigest() == manifest_data.get("resolved_file_sha256")
        except (OSError, ValueError, AttributeError):
            valid = False
        if not valid:
            raise HTTPException(
                status_code=409, detail="Imported bundle has changed or is unavailable"
            )
        return bundle

    @app.post("/v1/bundles/import")
    async def import_bundle(
        request: BundleImportRequest, studio: StudioService = Depends(authorized)
    ) -> ImportedBundle:
        root = request.path.expanduser().resolve()
        if any(
            job.output_root.resolve() == root
            for job in studio.jobs.load_generations()
            if job.workspace == studio.settings.workspace
        ):
            raise HTTPException(status_code=409, detail="This bundle is already managed by Studio")
        try:
            bundle = await asyncio.to_thread(
                inspect_external_bundle, request.path.expanduser(), studio.settings.workspace
            )
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        saved = studio.store.save_imported_bundle(bundle)
        await studio.emit(saved.id, "bundle.imported", json.loads(saved.model_dump_json()))
        return saved

    @app.post("/v1/bundles/discover")
    async def discover_bundles(studio: StudioService = Depends(authorized)) -> dict[str, int]:
        """Index complete CLI bundles under this workspace's runs directory."""
        root = studio.settings.workspace / "runs"
        if root.is_symlink():
            raise HTTPException(status_code=409, detail="Workspace runs directory is a link")
        owned = {
            job.output_root.resolve()
            for job in studio.jobs.load_generations()
            if job.workspace == studio.settings.workspace
        }

        def find() -> list[ImportedBundle]:
            found: list[ImportedBundle] = []
            visited = 0
            for directory, children, names in os.walk(root, followlinks=False):
                visited += 1
                path = Path(directory)
                if visited > 5000:
                    break
                if len(path.relative_to(root).parts) >= 4:
                    children[:] = []
                else:
                    children[:] = [name for name in children if not (path / name).is_symlink()]
                if "GENERATION_MANIFEST.json" not in names or path.resolve() in owned:
                    continue
                try:
                    found.append(inspect_external_bundle(path, studio.settings.workspace))
                except (OSError, ValueError):
                    continue
                children[:] = []
            return found

        found = await asyncio.to_thread(find)
        existing = {
            bundle.root for bundle in studio.store.imported_bundles(studio.settings.workspace)
        }
        new_count = len([bundle for bundle in found if bundle.root not in existing])
        for bundle in found:
            studio.store.save_imported_bundle(bundle)
        if new_count:
            await studio.emit(str(root), "library.refreshed", {"imported_bundles": new_count})
        return {"imported": new_count}

    @app.delete("/v1/bundles/{bundle_id}")
    async def forget_bundle(
        bundle_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        bundle = studio.store.imported_bundle(bundle_id)
        if bundle is None or bundle.workspace.resolve() != studio.settings.workspace.resolve():
            raise HTTPException(status_code=404, detail="Imported bundle not found")
        studio.store.remove_imported_bundle(bundle_id)
        await studio.emit(bundle_id, "bundle.removed", {"id": bundle_id})
        return {"status": "removed from Studio; files unchanged"}

    @app.get("/v1/bundles/{bundle_id}/files")
    def imported_bundle_files(
        bundle_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, Any]:
        bundle = external_bundle(studio, bundle_id)
        return _bundle_file_listing(bundle.root)

    @app.get("/v1/bundles/{bundle_id}/files/{relative_path:path}")
    def imported_bundle_file(
        bundle_id: str, relative_path: str, studio: StudioService = Depends(authorized)
    ) -> FileResponse:
        bundle = external_bundle(studio, bundle_id)
        path = bundle.root / relative_path
        relative = Path(relative_path)
        if (
            relative.is_absolute()
            or ".." in relative.parts
            or not path.resolve().is_relative_to(bundle.root.resolve())
            or not path.is_file()
            or any(
                (bundle.root / Path(*relative.parts[:index])).is_symlink()
                for index in range(1, len(relative.parts) + 1)
            )
        ):
            raise HTTPException(status_code=404, detail="Bundle file not found")
        return FileResponse(path, filename=path.name)

    @app.get("/v1/bundles/{bundle_id}/properties")
    async def imported_properties(
        bundle_id: str, studio: StudioService = Depends(authorized)
    ) -> BundleProperties:
        bundle = external_bundle(studio, bundle_id)
        try:
            return await asyncio.to_thread(inspect_bundle_properties, bundle.root)
        except (EvidenceForgeError, OSError, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/v1/bundles/{bundle_id}/bundle.zip")
    async def export_imported_bundle(
        bundle_id: str, studio: StudioService = Depends(authorized)
    ) -> FileResponse:
        bundle = external_bundle(studio, bundle_id)

        def make_archive() -> Path:
            export_dir = studio.paths.cache / "exports"
            export_dir.mkdir(parents=True, exist_ok=True)
            handle, archive_name = tempfile.mkstemp(
                prefix="evidenceforge-imported-", suffix=".zip", dir=export_dir
            )
            os.close(handle)
            archive = Path(archive_name)
            try:
                with zipfile.ZipFile(
                    archive, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True
                ) as output:
                    for source in sorted(bundle.root.rglob("*")):
                        if source.is_symlink():
                            raise ValueError("Bundle contains a symlink and cannot be exported")
                        if source.is_file():
                            output.write(
                                source, "run/" + source.relative_to(bundle.root).as_posix()
                            )
                    output.writestr(
                        "EXPORT_README.txt",
                        "run/ contains an imported EvidenceForge generation bundle. "
                        "Studio does not own or delete its source files.\n",
                    )
            except (OSError, ValueError):
                archive.unlink(missing_ok=True)
                raise
            return archive

        try:
            archive = await asyncio.to_thread(make_archive)
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return FileResponse(
            archive,
            filename=f"{_archive_stem(bundle.scenario_name)}-{bundle.id[:8]}.zip",
            media_type="application/zip",
            background=BackgroundTask(archive.unlink, missing_ok=True),
        )

    @app.get("/v1/jobs/{job_id}/diagnostics", response_model=JobDiagnostics)
    def job_diagnostics(job_id: str, studio: StudioService = Depends(authorized)) -> JobDiagnostics:
        payload = next(
            (
                entry
                for entry in studio.store.job_payloads(studio.settings.workspace)
                if entry["id"] == job_id
            ),
            None,
        )
        if payload is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return read_job_diagnostics(Path(payload["log_file"]), studio.paths.state / "jobs", job_id)

    @app.get("/v1/jobs/{job_id}/files")
    def bundle_files(job_id: str, studio: StudioService = Depends(authorized)) -> dict[str, Any]:
        payload = next(
            (
                entry
                for entry in studio.store.job_payloads(studio.settings.workspace)
                if entry["id"] == job_id
            ),
            None,
        )
        if payload is None:
            raise HTTPException(status_code=404, detail="Job not found")
        root = Path(payload["output_root"])
        if root.is_symlink() or not root.is_dir():
            raise HTTPException(status_code=404, detail="Bundle directory is unavailable")
        return _bundle_file_listing(root)

    @app.get("/v1/jobs/{job_id}/files/{relative_path:path}")
    def bundle_file(
        job_id: str, relative_path: str, studio: StudioService = Depends(authorized)
    ) -> FileResponse:
        payload = next(
            (
                entry
                for entry in studio.store.job_payloads(studio.settings.workspace)
                if entry["id"] == job_id
            ),
            None,
        )
        if payload is None:
            raise HTTPException(status_code=404, detail="Job not found")
        root = Path(payload["output_root"])
        path = root / relative_path
        if (
            root.is_symlink()
            or not path.resolve().is_relative_to(root.resolve())
            or not path.is_file()
        ):
            raise HTTPException(status_code=404, detail="Bundle file not found")
        return FileResponse(path, filename=path.name)

    @app.post("/v1/jobs/generations")
    async def create_generation(
        request: GenerationRequest, studio: StudioService = Depends(authorized)
    ) -> dict[str, Any]:
        async with studio.asset_lock:
            item = studio.store.item(request.scenario_id)
            if item is None or item.kind != "scenario":
                raise HTTPException(status_code=404, detail="Scenario not found")
            if item.workspace.resolve() != studio.settings.workspace.resolve():
                raise HTTPException(status_code=404, detail="Scenario not found in this workspace")
            if is_starter_draft(item.path):
                raise HTTPException(
                    status_code=409,
                    detail="Ready to author — continue the conversation to build this scenario.",
                )
            health = (await studio.refresh_dependencies([item]))[item.id]
            if not health.ready:
                raise HTTPException(
                    status_code=409,
                    detail="Resolve the scenario's missing or conflicting dependencies before generating",
                )
            try:
                job = await asyncio.to_thread(
                    queue_studio_generation,
                    studio.jobs,
                    item.path,
                    studio.settings.workspace,
                    studio.settings,
                    request.output_parent,
                    request.checkpoint_hours
                    if request.checkpoint_hours is not None
                    else studio.settings.checkpoint_hours,
                )
            except (OSError, ValueError, EvidenceForgeError) as error:
                raise HTTPException(status_code=400, detail=str(error)) from error
            summary = job_summary(json.loads(job.model_dump_json()))
            await studio.emit(job.id, "job.created", summary)
            return summary

    @app.get("/v1/items/{item_id}/bundles/{generation_id}.zip")
    async def download_bundle(
        item_id: str, generation_id: str, studio: StudioService = Depends(authorized)
    ) -> FileResponse:
        item = studio.store.item(item_id)
        if item is None or item.workspace != studio.settings.workspace or item.kind != "scenario":
            raise HTTPException(status_code=404, detail="Scenario not found")
        generation = next(
            (job for job in studio.jobs.load_generations() if job.id == generation_id), None
        )
        if generation is None or generation.scenario.resolve() != item.path.resolve():
            raise HTTPException(status_code=404, detail="Run not found for this scenario")
        if generation.output_root.is_symlink():
            raise HTTPException(status_code=409, detail="Run directory has changed")
        root = generation.output_root.resolve()
        if generation.status != "completed" or not (root / "GENERATION_MANIFEST.json").is_file():
            raise HTTPException(status_code=409, detail="Only completed runs can be downloaded")

        def make_archive() -> Path:
            export_dir = studio.paths.cache / "exports"
            export_dir.mkdir(parents=True, exist_ok=True)
            handle, archive_name = tempfile.mkstemp(
                prefix="evidenceforge-", suffix=".zip", dir=export_dir
            )
            os.close(handle)
            archive = Path(archive_name)
            try:
                with zipfile.ZipFile(
                    archive, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True
                ) as output:
                    for source in sorted(root.rglob("*")):
                        if source.is_symlink():
                            raise ValueError("Run contains a symlink and cannot be exported safely")
                        if source.is_file():
                            output.write(source, "run/" + source.relative_to(root).as_posix())
                    if item.path.is_file():
                        output.write(item.path, "authored/" + item.path.name)
                    for name in ("ENVIRONMENT.md", "RESEARCH.md", "README.md"):
                        note = item.path.parent / name
                        if note.is_file() and not note.is_symlink():
                            output.write(note, "authored/" + name)
                    try:
                        for filename, content in export_configuration(
                            item.path, item.workspace
                        ).items():
                            output.writestr("authored/" + filename, content)
                    except (OSError, ValueError, ConfigurationError) as exc:
                        output.writestr(
                            "authored/CONFIGURATION_UNAVAILABLE.txt",
                            "Current authored configuration could not be exported: "
                            + str(exc)
                            + "\nThe run/RESOLVED_SCENARIO.yaml still contains the authoritative frozen configuration.\n",
                        )
                    for evaluation in studio.jobs.load_evaluations():
                        if (
                            evaluation.generation_id == generation.id
                            and evaluation.status == "completed"
                            and evaluation.result_file.is_file()
                        ):
                            output.write(
                                evaluation.result_file, f"evaluations/{evaluation.id}.json"
                            )
                    output.writestr(
                        "EXPORT_README.txt",
                        "run/ contains the selected completed generation. Its RESOLVED_SCENARIO.yaml "
                        "is the authoritative input for that run. authored/ contains the current "
                        "scenario file and companion notes, which may have changed since generation. "
                        "authored/configuration/context.yaml, when present, selects the copied current overlays. "
                        "Pack dependencies still require exact versions; import with a dependency review. "
                        "evaluations/ contains saved reports for this run.\n",
                    )
            except (OSError, ValueError):
                archive.unlink(missing_ok=True)
                raise
            return archive

        try:
            archive = await asyncio.to_thread(make_archive)
        except (OSError, ValueError) as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        return FileResponse(
            archive,
            filename=f"{_archive_stem(item.name)}-{generation.id[:8]}.zip",
            media_type="application/zip",
            background=BackgroundTask(archive.unlink, missing_ok=True),
        )

    @app.post("/v1/jobs/{job_id}/bundle.zip/ticket")
    def bundle_download_ticket(
        job_id: str, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        generation = next((job for job in studio.jobs.load_generations() if job.id == job_id), None)
        if generation is None or generation.workspace != studio.settings.workspace:
            raise HTTPException(status_code=404, detail="Generation not found")
        if generation.status not in {"completed", "paused", "stopped", "failed", "cancelled"}:
            raise HTTPException(status_code=409, detail="Pause or stop this run before exporting")
        now = time.time()
        for expired, (_, deadline) in list(bundle_download_tickets.items()):
            if deadline < now:
                bundle_download_tickets.pop(expired, None)
        ticket = secrets.token_urlsafe(32)
        bundle_download_tickets[ticket] = (job_id, now + 60)
        return {"ticket": ticket}

    @app.get("/v1/jobs/{job_id}/bundle.zip")
    async def download_job_bundle(
        job_id: str,
        ticket: str | None = None,
        x_eforge_token: str | None = Header(default=None),
    ) -> FileResponse:
        if x_eforge_token != service.token:
            grant = bundle_download_tickets.pop(ticket, None) if ticket else None
            if grant is None or grant[0] != job_id or grant[1] < time.time():
                raise HTTPException(status_code=401, detail="Invalid bundle download ticket")
        studio = service
        generation = next((job for job in studio.jobs.load_generations() if job.id == job_id), None)
        if generation is None or generation.workspace != studio.settings.workspace:
            raise HTTPException(status_code=404, detail="Generation not found")
        item = next(
            (
                entry
                for entry in studio.store.items(studio.settings.workspace, "scenario")
                if entry.path.resolve() == generation.scenario.resolve()
            ),
            None,
        )
        if generation.status == "completed":
            if item is None:
                raise HTTPException(status_code=409, detail="Source scenario is unavailable")
            return await download_bundle(item.id, generation.id, studio)
        if generation.status not in {"paused", "stopped", "failed", "cancelled"}:
            raise HTTPException(status_code=409, detail="Pause or stop this run before exporting")
        root = generation.output_root
        marker = root / ".eforge-desktop-job.json"
        if not generation.owned_output or root.is_symlink() or not root.is_dir():
            raise HTTPException(status_code=409, detail="Bundle is not verified as app-owned")
        if marker.is_symlink():
            raise HTTPException(status_code=409, detail="Bundle ownership marker has changed")
        try:
            marker_id = json.loads(marker.read_text(encoding="utf-8")).get("job_id")
        except (OSError, ValueError) as error:
            raise HTTPException(
                status_code=409, detail="Bundle ownership marker is invalid"
            ) from error
        if marker_id != generation.id:
            raise HTTPException(status_code=409, detail="Bundle ownership marker has changed")

        def make_partial_archive() -> Path:
            export_dir = studio.paths.cache / "exports"
            export_dir.mkdir(parents=True, exist_ok=True)
            handle, archive_name = tempfile.mkstemp(
                prefix="evidenceforge-partial-", suffix=".zip", dir=export_dir
            )
            os.close(handle)
            archive = Path(archive_name)
            try:
                with zipfile.ZipFile(
                    archive, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True
                ) as output:
                    for source in sorted(root.rglob("*")):
                        if source.is_symlink():
                            raise ValueError("Run contains a symlink and cannot be exported safely")
                        if source.is_file():
                            output.write(source, "run/" + source.relative_to(root).as_posix())
                    if generation.scenario.is_file() and not generation.scenario.is_symlink():
                        output.write(generation.scenario, "authored/" + generation.scenario.name)
                    output.writestr(
                        "EXPORT_README.txt",
                        "This is an incomplete EvidenceForge generation. Files may be partial. "
                        "authored/ contains the current scenario, which may differ from the "
                        "scenario used when this run started.\n",
                    )
            except (OSError, ValueError):
                archive.unlink(missing_ok=True)
                raise
            return archive

        try:
            archive = await asyncio.to_thread(make_partial_archive)
        except (OSError, ValueError) as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        return FileResponse(
            archive,
            filename=f"{_archive_stem(item.name if item else generation.scenario.parent.name)}-partial-{generation.id[:8]}.zip",
            media_type="application/zip",
            background=BackgroundTask(archive.unlink, missing_ok=True),
        )

    @app.post("/v1/jobs/evaluations")
    async def create_evaluation(
        request: EvaluationRequest, studio: StudioService = Depends(authorized)
    ) -> dict[str, Any]:
        async with studio.asset_lock:
            generation = next(
                (
                    entry
                    for entry in studio.jobs.load_generations()
                    if entry.id == request.generation_id
                ),
                None,
            )
            if (
                generation is None
                or generation.workspace != studio.settings.workspace
                or generation.status != "completed"
            ):
                raise HTTPException(status_code=400, detail="Choose a completed generation")
            policy_from = None
            if request.policy_scenario_id is not None:
                item = studio.store.item(request.policy_scenario_id)
                if (
                    item is None
                    or item.kind != "scenario"
                    or item.workspace != studio.settings.workspace
                ):
                    raise HTTPException(
                        status_code=400, detail="Choose a policy scenario in this workspace"
                    )
                policy_from = item.path
            try:
                job = await asyncio.to_thread(
                    queue_studio_evaluation,
                    studio.jobs,
                    generation,
                    studio.settings,
                    policy_from=policy_from,
                )
            except (EvidenceForgeError, OSError) as error:
                raise HTTPException(status_code=400, detail=str(error)) from error
            except ValueError as error:
                raise HTTPException(status_code=409, detail=str(error)) from error
            summary = job_summary(json.loads(job.model_dump_json()))
            await studio.emit(job.id, "job.created", summary)
            return summary

    @app.post("/v1/jobs/{job_id}/stop")
    async def stop_job(job_id: str, studio: StudioService = Depends(authorized)) -> dict[str, str]:
        async with studio.job_cycle_lock:
            try:
                await asyncio.to_thread(
                    stop_studio_job, studio.jobs, studio.settings.workspace, job_id
                )
            except KeyError as error:
                raise HTTPException(
                    status_code=404, detail="Job not found in this workspace"
                ) from error
            except (OSError, ValueError) as error:
                raise HTTPException(status_code=409, detail=str(error)) from error
            await studio.emit(job_id, "job.stop_requested", {"id": job_id})
        return {"status": "job stopped; files preserved"}

    @app.post("/v1/jobs/{job_id}/suspend")
    async def suspend(job_id: str, studio: StudioService = Depends(authorized)) -> dict[str, str]:
        try:
            detail = await asyncio.to_thread(suspend_generation, studio.jobs, job_id)
        except KeyError as error:
            raise HTTPException(status_code=404, detail="Generation not found") from error
        except (OSError, ValueError, RuntimeError) as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        await studio.emit(job_id, "job.pause_requested", {"detail": detail})
        return {"detail": detail}

    @app.post("/v1/jobs/resume")
    async def resume(
        request: ResumeRequest, studio: StudioService = Depends(authorized)
    ) -> dict[str, str]:
        if request.generation_id is not None:
            job = next(
                (
                    entry
                    for entry in studio.jobs.load_generations()
                    if entry.id == request.generation_id
                ),
                None,
            )
            if job is None:
                raise HTTPException(status_code=404, detail="Generation not found")
            if not can_resume(job):
                raise HTTPException(
                    status_code=409,
                    detail="No resumable checkpoint is available for this generation",
                )
        studio.set_intent(
            ControlIntent(
                action="resume",
                settings=controller_settings(studio.settings),
                resume_generation_id=request.generation_id,
            )
        )
        return {"status": "resume requested"}

    @app.post("/v1/session/close")
    async def close_window(
        request: CloseWindowRequest | None = None,
        studio: StudioService = Depends(authorized),
        x_eforge_session: str = Header(default="legacy", min_length=1, max_length=128),
    ) -> dict[str, str]:
        if windows.has_other_windows(x_eforge_session):
            windows.close(x_eforge_session)
            return {"status": "window detached"}
        choices = request or CloseWindowRequest()
        quit_settings = studio.settings.quit
        generations = studio.jobs.load_generations()
        if quit_settings.action == "pause":
            conflicts = [
                job for job in generations if job.status == "running" and job.checkpoint_hours == 0
            ]
            unresolved = [
                job.id
                for job in conflicts
                if choices.generation_exceptions.get(job.id) not in {"continue", "stop"}
            ]
            if unresolved:
                raise HTTPException(
                    status_code=409,
                    detail={"reason": "checkpoint_disabled", "job_ids": unresolved},
                )
        if quit_settings.action == "kill" and quit_settings.kill_incomplete_bundles == "delete":
            if not choices.confirm_delete:
                raise HTTPException(
                    status_code=409,
                    detail={"reason": "confirm_delete", "job_ids": [job.id for job in generations]},
                )
        studio.set_intent(
            ControlIntent(
                action=quit_settings.action,
                settings=controller_settings(studio.settings),
                authoring_turns=quit_settings.authoring_turns,
                generation_exceptions=choices.generation_exceptions,
            )
        )
        studio.chat.pause_workspace(studio.settings.workspace)
        if quit_settings.authoring_turns == "stop":
            studio.schedule_authoring_stop()
        await studio.emit("session", "session.closed", {"action": studio.intent.action})
        windows.close(x_eforge_session)
        waiting = quit_settings.action == "pause" and quit_settings.pause_close_timing == "wait"
        return {"status": "waiting" if waiting else "close action handed off"}

    @app.get("/v1/session/close-status")
    def close_status(studio: StudioService = Depends(authorized)) -> dict[str, Any]:
        running = [
            job
            for job in studio.jobs.load_generations()
            if job.status == "running"
            and studio.intent.generation_exceptions.get(job.id) != "continue"
        ]
        failures = [
            {"id": job.id, "detail": job.status_message}
            for job in running
            if job.status_message.startswith("Pause request failed")
        ]
        return {"ready": not running, "running": [job.id for job in running], "failures": failures}

    @app.post("/v1/session/cancel-close")
    async def cancel_close(
        studio: StudioService = Depends(authorized),
        x_eforge_session: str = Header(default="legacy", min_length=1, max_length=128),
    ) -> dict[str, str]:
        windows.open(x_eforge_session)
        studio.set_intent(
            ControlIntent(action="open", settings=controller_settings(studio.settings))
        )
        return {"status": "close cancelled"}

    @app.post("/v1/session/open")
    async def open_window(
        studio: StudioService = Depends(authorized),
        x_eforge_session: str = Header(default="legacy", min_length=1, max_length=128),
        x_eforge_app_pid: int | None = Header(default=None, gt=0),
        x_eforge_app_created_at: float | None = Header(default=None, gt=0, allow_inf_nan=False),
    ) -> dict[str, str]:
        try:
            windows.bind_application(x_eforge_session, x_eforge_app_pid, x_eforge_app_created_at)
        except (OSError, psutil.Error, StudioStateError, ValueError) as error:
            raise HTTPException(
                status_code=409, detail="Studio application identity changed"
            ) from error
        windows.open(x_eforge_session)
        if studio.intent.action != "pause":
            studio.set_intent(
                ControlIntent(action="open", settings=controller_settings(studio.settings))
            )
        return {"status": "window attached"}

    # Add last so ownership includes streaming through the outer HTTP middleware.
    app.add_middleware(_RequestActivityMiddleware, studio=lambda: service)
    return app
