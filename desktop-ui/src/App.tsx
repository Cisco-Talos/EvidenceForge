import { StateMaintenance } from "./StateMaintenance";
import { StartupScreen } from "./StartupScreen";
import { type DragEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Activity, ArrowLeft, ArrowUpRight, Bookmark, ChevronDown, Download, FileCode2, Folder, FolderOpen, Layers3, Plus, Search, Settings2, X } from "lucide-react";
import { DropdownMenu, Tooltip } from "radix-ui";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { CatalogItem, CodexHealth, Conversation, ItemKind, PackPublisherStatus, PackReview, Project, SavedView, StudioApiError, StudioJob, type ExportProgress, type NetworkChatContext, type PackCreation, type ValidationResult } from "./api";
import { formatBundleSize, formatTime, shortPath } from "./components";
import { BundleLibrary } from "./BundleLibrary";
import { CopyPathButton, writePathToClipboard } from "./CopyPathButton";
import { ExportStatus } from "./ExportStatus";
import { JobSections } from "./JobSections";
import { jobDisplayStatus } from "./jobOutcomes";
import { SettingsView } from "./SettingsView";
import { CodexStatusIndicator } from "./CodexStatusIndicator";
import { RuntimeCleanupNotice } from "./RuntimeCleanupNotice";
import { LinuxSandboxNotice } from "./LinuxSandboxNotice";
import { PublisherSetup } from "./PublisherSetup";
import { ChatView } from "./ChatView";
import { artifactFilename, artifactTitle, draftTitle } from "./artifactNaming";
import { packNameError } from "./packName";
import { scenarioNameError } from "./scenarioName";
import { generationIsCurrent } from "./ScenarioStates";
import { PackKindIcon, PackLibrary } from "./PackLibrary";
import { ScenarioLibrary, type ScenarioSort } from "./ScenarioLibrary";
import { defaultLibrarySort, useLibraryRecall } from "./useLibraryRecall";
import { DeletePackDialog } from "./DeletePackDialog";
import { DeleteScenarioDialog } from "./DeleteScenarioDialog";
import { NewPackDialog } from "./NewPackDialog";
import { emptyPackFilters } from "./PackFilters";
import { ArtifactPropertiesDialog, type PropertiesSection } from "./ArtifactProperties";
import { ArtifactTitle } from "./ArtifactTitle";
import { packSortOptions, scenarioSortOptions } from "./LibraryTable";
import { LibraryFilters, LibraryToolbar, ViewsMenu, type FilterFacet, type FilterToggle } from "./LibraryToolbar";
import { ScenarioWorkspace, type ValidationActivity, type WorkspaceTarget } from "./ScenarioWorkspace";
import { MissingScenarioSource } from "./MissingScenarioSource";
import { belongsToScenario } from "./scenarioSources";
import { workspaceConversations } from "./workspaceConversations";
import { ImportDialog } from "./ImportDialog";
import { BundleFileBrowser, type BundleFiles } from "./BundleFileBrowser";
import { useStudio } from "./useStudio";
import { useNotice } from "./useNotice";
import { RequestFeedback, type RequestState } from "./RequestFeedback";
import { parseProjectPackKey, ProjectPackField, projectPackKey } from "./ProjectPackField";
import { StudioBrand } from "./StudioBrand";
import { CatalogActionContext, projectAssignmentAction } from "./CatalogObjectMenu";
import { ActionShortcut, ObjectMenu, RemovalConfirmation, type ObjectAction } from "./ObjectActions";
import { ConfirmModal, Modal } from "./Modal";
import { EmptyState } from "./Feedback";
import { DraftObjectMenu } from "./DraftObjectMenu";
import { conversationActions } from "./ConversationList";
import { AssetBrowser } from "./AssetBrowser";
import { JobActionContext } from "./JobActionContext";
import { currentPrediction, ResourceForecastPanel } from "./ResourceForecastPanel";
import "./App.css";
import { revealAction, revealLabel, revealPath, canReveal } from "./RevealInFinder";
import { artifactFamilies, restoreScenarioExpansions } from "./artifactGrouping";
import { PackPicker } from "./PackPicker";

type Section = "scenarios" | "packs" | "bundles" | "jobs" | "settings";
type ActivityFilter = "all" | "running" | "queued" | "attention" | "done";
type CloseProblem = { type: "checkpoint_disabled" | "confirm_delete" | "waiting"; jobIds: string[]; failures?: { id: string; detail: string }[] };

const sectionTitles: Record<Section, string> = {
  scenarios: "Scenarios", packs: "Packs",
  bundles: "Bundles", jobs: "Activity", settings: "Settings",
};

function App() {
  const studio = useStudio();
  const { api, snapshot } = studio;
  const [propertiesTarget, setPropertiesTarget] = useState<{ id: string; section: PropertiesSection } | null>(null);
  const [section, setSection] = useState<Section>("scenarios");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [draftConversationId, setDraftConversationId] = useState<string | null>(null);
  const [workspaceTarget, setWorkspaceTarget] = useState<WorkspaceTarget>("overview");
  const [selectedConversation, setSelectedConversation] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [showHidden, setShowHidden] = useState(false);
  const [expandedGroups, setExpandedGroups] = useState<string[]>([]);
  const [scenarioSort, setScenarioSort] = useState<ScenarioSort>(defaultLibrarySort("scenarios"));
  // Collapsed library group headings are a reading choice for this session, kept across navigation.
  const [collapsedLibraryGroups, setCollapsedLibraryGroups] = useState<string[]>([]);
  const toggleLibraryGroup = (key: string, collapsed: boolean) => setCollapsedLibraryGroups((current) => collapsed ? [...new Set([...current, key])] : current.filter((entry) => entry !== key));
  const [packFilter, setPackFilter] = useState<"packs" | "industry_pack" | "organization_pack">("packs");
  const [packCriteria, setPackCriteria] = useState(emptyPackFilters);
  const [newPackKind, setNewPackKind] = useState<"industry_pack" | "organization_pack" | null>(null);
  const [showViews, setShowViews] = useState(false);
  const [viewName, setViewName] = useState("");
  const [commandOpen, setCommandOpen] = useState(false);
  const [commandQuery, setCommandQuery] = useState("");
  const [commandIndex, setCommandIndex] = useState(0);
  const [searchResult, setSearchResult] = useState<{ key: string; ids: Set<string>; hits: Map<string, CatalogItem> } | null>(null);
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);
  const [configurationMove, setConfigurationMove] = useState<{ entry: CatalogItem; projectId: string | null } | null>(null);
  // `default_pack` is a `projectPackKey`; "" means no default pack.
  const [projectForm, setProjectForm] = useState<{ id: string | null; name: string; description: string; overlay_enabled?: boolean; default_pack?: string; assignItemId: string | null } | null>(null);
  const [deletingScenario, setDeletingScenario] = useState<CatalogItem | null>(null);
  const [deletingPack, setDeletingPack] = useState<CatalogItem | null>(null);
  const [deletingProject, setDeletingProject] = useState<Project | null>(null);
  const [cloningItem, setCloningItem] = useState<CatalogItem | null>(null);
  const [cloneName, setCloneName] = useState("");
  const [cloneProjectId, setCloneProjectId] = useState("");
  const [reviewClonePack, setReviewClonePack] = useState(false);
  const [packSwitch, setPackSwitch] = useState<{ targetId: string; reference: string } | null>(null);
  const [cloneVersion, setCloneVersion] = useState("");
  const [clonePublisherStatus, setClonePublisherStatus] = useState<PackPublisherStatus | null>(null);
  const [clonePublisher, setClonePublisher] = useState("");
  const [clonePublisherDisplay, setClonePublisherDisplay] = useState("");
  const [newScenarioForm, setNewScenarioForm] = useState<{ name: string; projectId: string } | null>(null);
  const [packImportOpen, setPackImportOpen] = useState(false);
  const [renamingDraft, setRenamingDraft] = useState<Conversation | null>(null);
  const [draftName, setDraftName] = useState("");
  const [dropTargetId, setDropTargetId] = useState<string | null>(null);
  const draggedScenario = useRef<string | null>(null);
  const [sourceViewer, setSourceViewer] = useState<{ itemId: string; files: BundleFiles } | null>(null);
  const [focusJobId, setFocusJobId] = useState<string | null>(null);
  const { notice, showError: setNotice, showNotice, dismiss: dismissNotice } = useNotice();
  useEffect(() => {
    if (!snapshot || !studio.upgradeNotice) return;
    showNotice(studio.upgradeNotice);
    studio.clearUpgradeNotice();
  }, [snapshot, studio.upgradeNotice, studio.clearUpgradeNotice, showNotice]);
  const [environmentRefreshingId, setEnvironmentRefreshingId] = useState<string | null>(null);
  const [environmentVersions, setEnvironmentVersions] = useState<Record<string, number>>({});
  const [environmentFeedback, setEnvironmentFeedback] = useState<Record<string, RequestState & { source: string }>>({});
  const [packValidationFeedback, setPackValidationFeedback] = useState<Record<string, RequestState & { source: string }>>({});
  const [libraryFeedback, setLibraryFeedback] = useState<RequestState>({ pending: false });
  const lastLibraryRefresh = useRef(Date.now());
  const refreshLibraryRef = useRef<(announce?: boolean) => Promise<void>>(async () => undefined);
  const libraryWorkspace = useRef(snapshot?.settings.workspace);
  libraryWorkspace.current = snapshot?.settings.workspace;
  useEffect(() => { setLibraryFeedback({ pending: false }); }, [snapshot?.settings.workspace]);
  const [packReviews, setPackReviews] = useState<Record<string, { source: string; review: PackReview }>>({});
  const updatePackReview = useCallback((target: CatalogItem, review: PackReview) => setPackReviews((current) => ({ ...current, [target.id]: { source: target.source_sha256, review } })), []);
  const [assetTarget, setAssetTarget] = useState<{ item: CatalogItem; add: boolean } | null>(null);
  const forecastOrigin = useRef<HTMLElement | null>(null);
  const [forecastTarget, setForecastTarget] = useState<CatalogItem | null>(null);
  const [catalogSizes, setCatalogSizes] = useState<Record<string, number | null>>({});
  const [removingRegistration, setRemovingRegistration] = useState<CatalogItem | null>(null);
  const [deletingView, setDeletingView] = useState<SavedView | null>(null);
  const [busy, setBusy] = useState(false);
  const [validationActivities, setValidationActivities] = useState<Record<string, ValidationActivity>>({});
  const [closeFailed, setCloseFailed] = useState(false);
  const [closeProblem, setCloseProblem] = useState<CloseProblem | null>(null);
  const [closeChoices, setCloseChoices] = useState<Record<string, "continue" | "stop" | "">>({});
  const [editingConversation, setEditingConversation] = useState<Conversation | null>(null);
  const [editingTitle, setEditingTitle] = useState("");
  const [deletingConversation, setDeletingConversation] = useState<Conversation | null>(null);
  const [exportItem, setExportItem] = useState<CatalogItem | null>(null);
  const [exportRunId, setExportRunId] = useState("");
  const [exportProgress, setExportProgress] = useState<ExportProgress | null>(null);
  const [fixDraft, setFixDraft] = useState<{ conversationId: string; text: string } | null>(null);
  const [reconnecting, setReconnecting] = useState(false);
  const [activityFilter, setActivityFilter] = useState<ActivityFilter>("all");
  // Activity opens grouped by job type; the single dated timeline remains a view.
  const [activityView, setActivityView] = useState<"type" | "timeline">("type");

  useLibraryRecall(api, snapshot?.settings.workspace, section, {
    search, project_id: selectedProjectId, show_hidden: showHidden, sort: scenarioSort, expanded_groups: expandedGroups,
    pack_kind: packFilter, publisher: packCriteria.publisher, version: packCriteria.version,
    pack_source: packCriteria.source as "" | "bundled" | "workspace",
  }, (view) => {
    const keys = view.expanded_groups || [];
    setExpandedGroups(section === "scenarios" ? restoreScenarioExpansions(keys, snapshot?.items || [], snapshot?.artifact_groups) : keys);
    setSearch(view.search); setShowHidden(view.show_hidden); setScenarioSort(view.sort);
    setSelectedProjectId(view.project_id === "ungrouped" || snapshot?.projects.some((project) => project.id === view.project_id) ? view.project_id : null);
    setPackFilter(view.pack_kind); setPackCriteria({ publisher: view.publisher, version: view.version, source: view.pack_source });
  }, setNotice);

  const kind = section === "scenarios" ? "scenario" : section === "packs" ? packFilter : section;
  const selectedProject = snapshot?.projects.find((project) => project.id === selectedProjectId) || null;
  const projectName = selectedProjectId === "ungrouped" ? "Ungrouped" : selectedProject?.name;
  const inLibrary = (entryKind: string | null | undefined) => !!entryKind && (section === "packs" ? entryKind !== "scenario" : entryKind === "scenario");
  const allDrafts = snapshot?.conversations.filter((chat) => !chat.item_id && inLibrary(chat.draft_kind)) || [];
  // Counts match the table: one row per scenario family in each project, or per pack family.
  const familyCount = (entries: CatalogItem[]) => artifactFamilies(entries, snapshot?.artifact_groups).length;
  const scenarioCount = familyCount(snapshot?.items.filter((entry) => inLibrary(entry.kind) && !entry.hidden) || []) + allDrafts.length;
  const ungroupedCount = familyCount(snapshot?.items.filter((entry) => inLibrary(entry.kind) && !entry.hidden && !entry.project_id) || []) + allDrafts.filter((draft) => !draft.draft_project_id).length;
  const searchKey = `${kind}:${search.trim()}:${snapshot?.settings.search_match_limit || 5}:${snapshot?.items.filter((entry) => entry.kind === kind || kind === "packs" && entry.kind !== "scenario").map((entry) => `${entry.id}:${entry.search_revision || entry.source_sha256}`).join(";")}`;
  const matchingLibrary = useMemo(() => snapshot?.items.filter((entry) =>
    (entry.kind === kind || (kind === "packs" && entry.kind !== "scenario")) && (!entry.hidden || showHidden) &&
    (selectedProjectId === null || (selectedProjectId === "ungrouped" ? !entry.project_id : entry.project_id === selectedProjectId)) &&
    (kind === "scenario" || ((!packCriteria.publisher || entry.publisher === packCriteria.publisher) && (!packCriteria.version || entry.version === packCriteria.version) && (!packCriteria.source || entry.pack_source === packCriteria.source))) &&
    (!search.trim() || (searchResult?.key === searchKey
      ? searchResult.ids.has(entry.id)
      : `${artifactTitle(entry)} ${entry.name} ${entry.description} ${entry.publisher || ""} ${entry.publisher_display_name || ""} ${entry.version} ${entry.requires_evidenceforge || ""} ${entry.pack_source || ""}`.toLowerCase().includes(search.toLowerCase())))).map((entry) => search.trim() && searchResult?.key === searchKey ? searchResult.hits.get(entry.id) || entry : entry) || [],
    [snapshot, kind, search, searchKey, searchResult, selectedProjectId, packCriteria, showHidden]);
  // Every matching version is listed; the library collapses each family into one expandable row.
  const library = matchingLibrary;
  const item = snapshot?.items.find((entry) => entry.id === selectedId) || null;
  const cloningExample = !!cloningItem && !!snapshot?.example_sources?.includes(cloningItem.id);
  const draftConversation = snapshot?.conversations.find((chat) => chat.id === draftConversationId) || null;
  const drafts = snapshot?.conversations.filter((chat) =>
    !chat.item_id && (chat.draft_kind === kind || (kind === "packs" && !!chat.draft_kind && chat.draft_kind !== "scenario")) &&
    (selectedProjectId === null || (selectedProjectId === "ungrouped" ? !chat.draft_project_id : chat.draft_project_id === selectedProjectId)) &&
    (kind === "scenario" || (!packCriteria.publisher && !packCriteria.version && packCriteria.source !== "bundled")) &&
    `${chat.draft_name || chat.title} ${chat.title}`.toLowerCase().includes(search.toLowerCase())) || [];
  const savedViews = snapshot?.views.filter((view) => section === "packs" ? view.kind !== "scenario" : view.kind === kind) || [];
  const hiddenCount = snapshot?.items.filter((entry) => (entry.kind === kind || (kind === "packs" && entry.kind !== "scenario")) && entry.hidden).length || 0;
  const conversations = selectedId ? workspaceConversations(snapshot?.conversations || [], selectedId) : [];
  const itemGenerationIds = new Set(snapshot?.jobs.filter((job) => item && belongsToScenario(job, item, snapshot)).map((job) => job.id) || []);
  const itemJobs = snapshot?.jobs.filter((job) => item && (belongsToScenario(job, item, snapshot) || (job.kind === "evaluation" && !!job.generation_id && itemGenerationIds.has(job.generation_id)))) || [];
  function jobScenarioName(job: StudioJob): string | undefined {
    const generation = job.kind === "evaluation"
      ? snapshot?.jobs.find((candidate) => candidate.id === job.generation_id)
      : job;
    return snapshot?.items.find((entry) => entry.kind === "scenario" && entry.path === generation?.scenario)?.name;
  }
  const activeJobs = snapshot?.jobs.filter((job) => ["queued", "running", "paused"].includes(job.status)).length || 0;
  const hasPausedJobs = snapshot?.jobs.some((job) => job.status === "paused" && (job.kind === "evaluation" || job.can_resume)) || false;
  const codexHealth: CodexHealth = studio.liveState === "disconnected"
    ? { state: "disconnected", availability: "disconnected", detail: "Studio service connection lost; reconnecting automatically" }
    : studio.liveState === "connecting"
      ? { state: "checking", availability: "disconnected", detail: "Connecting to Studio service" }
      : snapshot?.codex_health ?? { state: "checking", detail: "Checking Codex connection" };
  const codexHealthy = codexHealth.state === "connected";
  const workingChats = snapshot?.conversations.filter((chat) => chat.active && !chat.needs_attention && codexHealthy) || [];
  const attentionChats = snapshot?.conversations.filter((chat) => chat.active && chat.needs_attention) || [];
  const uncertainChats = snapshot?.conversations.filter((chat) => chat.active && !chat.needs_attention && !codexHealthy) || [];
  // Counts follow what Activity lists: history cleared from Studio stays out unless the job is active again.
  const removedJobIds = new Set(snapshot?.removed_job_ids || []);
  const historyJobs = snapshot?.jobs.filter((job) => ["running", "queued", "paused"].includes(job.status) || !removedJobIds.has(job.id)) || [];
  const liveJobs = historyJobs.filter((job) => ["running", "paused"].includes(job.status));
  const queuedJobs = historyJobs.filter((job) => job.status === "queued");
  const failedJobs = historyJobs.filter((job) => job.status === "failed" || jobDisplayStatus(job) === "failed");
  const doneJobs = historyJobs.filter((job) => ["completed", "stopped", "cancelled"].includes(job.status) && jobDisplayStatus(job) !== "failed");
  const activityFilters: [ActivityFilter, string, number][] = [
    ["all", "All", 0], ["running", "Running", liveJobs.length + workingChats.length], ["queued", "Queued", queuedJobs.length],
    ["attention", "Needs attention", attentionChats.length + uncertainChats.length + failedJobs.length], ["done", "Done", 0],
  ];
  const activityChats = activityFilter === "all" ? [...workingChats, ...attentionChats, ...uncertainChats]
    : activityFilter === "running" ? workingChats : activityFilter === "attention" ? [...attentionChats, ...uncertainChats] : [];
  const activityJobs = activityFilter === "all" ? snapshot?.jobs || [] : activityFilter === "running" ? liveJobs
    : activityFilter === "queued" ? queuedJobs : activityFilter === "attention" ? failedJobs : doneJobs;


  const commands = [
    { id: "new:scenario", label: "New scenario", detail: "Create or import YAML", run: () => { setSection("scenarios"); setNewScenarioForm({ name: "", projectId: selectedProjectId && selectedProjectId !== "ungrouped" ? selectedProjectId : "" }); } },
    { id: "action:refresh", label: "Refresh library", detail: "Rescan workspace files", run: () => void refreshLibrary() },
    ...(item?.kind === "scenario" ? [
      { id: "action:validate", label: `Validate ${artifactTitle(item)}`, detail: "Current scenario", run: () => void validateItem() },
      { id: "action:generate", label: `Generate ${artifactTitle(item)}`, detail: "Current scenario", run: () => { setWorkspaceTarget("generation"); } },
      { id: "action:author", label: `Author ${artifactTitle(item)}`, detail: "Conversations", run: () => { if (conversations[0]) { setSelectedConversation(conversations[0].id); setWorkspaceTarget("conversations"); } else void createConversation(); } },
    ] : []),
    ...(["scenarios", "packs", "bundles", "jobs", "settings"] as Section[]).map((target) => ({
      id: `section:${target}`, label: sectionTitles[target], detail: "Navigate", run: () => {
        setSection(target); setSelectedId(null); setDraftConversationId(null);
      },
    })),
    ...(snapshot?.items || []).filter((entry) => !entry.hidden).map((entry) => ({
      id: `item:${entry.id}`, label: artifactTitle(entry),
      detail: entry.kind === "scenario" ? "Scenario" : entry.kind === "industry_pack" ? "Industry pack" : "Org pack",
      run: () => { setSection(entry.kind === "scenario" ? "scenarios" : "packs"); openItem(entry); },
    })),
    ...(snapshot?.projects || []).map((project) => ({
      id: `project:${project.id}`, label: project.name, detail: "Project", run: () => {
        setSection("scenarios"); setSelectedId(null); setDraftConversationId(null); setSelectedProjectId(project.id);
      },
    })),
  ].filter((command) => `${command.label} ${command.detail}`.toLowerCase().includes(commandQuery.trim().toLowerCase())).slice(0, 30);

  function runCommand(index: number) {
    const command = commands[index];
    if (!command) return;
    command.run();
    setCommandOpen(false);
    setCommandQuery("");
    setCommandIndex(0);
  }

  async function reconnectCodex(): Promise<boolean> {
    if (!api) return false;
    setReconnecting(true);
    try {
      await api.request("/v1/codex/reconnect", "POST", { interrupt_active: snapshot?.conversations.some((chat) => chat.active) || false }, 30000);
      await studio.reload();
      showNotice("Codex reconnected. Review interrupted conversations before continuing.");
      return true;
    } catch (error) { setNotice(String(error)); return false; }
    finally { setReconnecting(false); }
  }

  function completedRuns(target: CatalogItem): StudioJob[] {
    return (snapshot?.jobs || []).filter((job) => snapshot && belongsToScenario(job, target, snapshot) && job.status === "completed")
      .sort((a, b) => (b.started_at || 0) - (a.started_at || 0));
  }

  function openExport(target: CatalogItem) {
    const runs = completedRuns(target);
    if (!runs.length) return;
    setExportItem(target);
    setExportRunId(runs[0].id);
  }

  async function downloadBundle() {
    if (!api || !exportItem || !exportRunId) return;
    setBusy(true);
    setExportProgress(null);
    try {
      const result = await api.download(`/v1/items/${exportItem.id}/bundles/${exportRunId}.zip`, artifactFilename({ name: exportItem.name, version: exportRunId.slice(0, 8) }, "zip"), setExportProgress);
      if (result.status !== "cancelled") {
        setExportItem(null);
        if (result.status === "saved") showNotice("Bundle exported.", exportedFileAction(result.path));
        else showNotice("Bundle ZIP download started.");
      }
    } catch (error) { setNotice(String(error)); }
    finally { setBusy(false); setExportProgress(null); }
  }

  function exportedFileAction(path: string) {
    return canReveal() ? { label: revealLabel(), run: () => void revealPath(path).catch((error) => setNotice(String(error))) } : undefined;
  }

  async function renameConversation() {
    if (!api || !editingConversation || !editingTitle.trim()) return;
    try {
      await api.request(`/v1/conversations/${editingConversation.id}`, "PATCH", { title: editingTitle.trim() });
      setEditingConversation(null);
      await studio.reload();
    } catch (error) { setNotice(String(error)); }
  }

  async function deleteConversation() {
    if (!api || !deletingConversation || busy) return;
    setBusy(true);
    try {
      await api.request(`/v1/conversations/${deletingConversation.id}`, "DELETE");
      if (selectedConversation === deletingConversation.id) setSelectedConversation(conversations.find((chat) => chat.id !== deletingConversation.id)?.id || null);
      if (draftConversationId === deletingConversation.id) setDraftConversationId(null);
      setDeletingConversation(null);
      await studio.reload();
    } catch (error) { setNotice(String(error)); }
    finally { setBusy(false); }
  }

  async function saveProject() {
    if (!api || !projectForm || !projectForm.name.trim()) return;
    setBusy(true);
    try {
      const project = await api.request<Project>(
        projectForm.id ? `/v1/projects/${projectForm.id}` : "/v1/projects",
        projectForm.id ? "PATCH" : "POST",
        { name: projectForm.name.trim(), description: projectForm.description.trim(), ...(projectForm.overlay_enabled === undefined ? {} : { overlay_enabled: projectForm.overlay_enabled }),
          ...(projectForm.default_pack === undefined ? {} : { default_pack: parseProjectPackKey(projectForm.default_pack) }) },
      );
      if (projectForm.assignItemId) {
        setProjectForm((current) => current ? { ...current, id: project.id } : current);
        await api.request(`/v1/items/${projectForm.assignItemId}`, "PATCH", { project_id: project.id, confirm_configuration_change: true });
      }
      setProjectForm(null);
      setSelectedProjectId(project.id);
      setSelectedId(null);
      await studio.reload();
    } catch (error) { setNotice(String(error)); }
    finally { setBusy(false); }
  }

  async function assignProject(entry: CatalogItem, projectId: string | null, confirmed = false) {
    if (!api) return;
    const currentProject = snapshot?.projects.find((project) => project.id === entry.project_id);
    const nextProject = snapshot?.projects.find((project) => project.id === projectId);
    if (!confirmed && entry.kind === "scenario" && entry.project_id !== projectId && (currentProject?.overlay_enabled || nextProject?.overlay_enabled)) { setConfigurationMove({ entry, projectId }); return; }
    try {
      await api.request(`/v1/items/${entry.id}`, "PATCH", { project_id: projectId, ...(confirmed ? { confirm_configuration_change: true } : {}) });
      setConfigurationMove(null);
      await studio.reload();
      if (entry.kind === "scenario" && entry.project_id !== projectId && nextProject?.default_pack) {
        await offerProjectPack(entry.id, `Moved ${artifactTitle(entry)} to ${nextProject.name}.`);
      }
    } catch (error) { setNotice(String(error)); }
  }

  async function setItemHidden(entry: CatalogItem, hidden: boolean) {
    if (!api) return;
    try {
      await api.request(`/v1/items/${entry.id}`, "PATCH", { hidden });
      await studio.reload();
    } catch (error) { setNotice(String(error)); }
  }


  function applySavedView(view: SavedView) {
    if (view.kind !== "scenario") {
      setPackFilter(view.kind);
      setPackCriteria({ publisher: view.publisher || "", version: view.version || "", source: view.pack_source || "" });
    }
    const keys = view.expanded_groups || [];
    setExpandedGroups(view.kind === "scenario" ? restoreScenarioExpansions(keys, snapshot?.items || [], snapshot?.artifact_groups) : keys);
    setScenarioSort(view.sort || "name");
    setSearch(view.search);
    setShowHidden(view.show_hidden);
    const projectId = view.project_id && snapshot?.projects.some((project) => project.id === view.project_id)
      ? view.project_id : null;
    setSelectedProjectId(view.ungrouped ? "ungrouped" : projectId);
    setShowViews(false);
  }

  async function saveCurrentView() {
    if (!api || !viewName.trim()) return;
    setBusy(true);
    try {
      await api.request("/v1/views", "POST", {
        name: viewName.trim(), kind, search: search.trim(), folder: null,
        project_id: selectedProjectId !== "ungrouped" ? selectedProjectId : null,
        ungrouped: selectedProjectId === "ungrouped",
        show_hidden: showHidden, sort: scenarioSort, expanded_groups: expandedGroups,
        ...(section === "packs" ? { publisher: packCriteria.publisher, version: packCriteria.version, pack_source: packCriteria.source } : {}),
      });
      setViewName("");
      await studio.reload();
    } catch (error) { setNotice(String(error)); }
    finally { setBusy(false); }
  }

  async function deleteSavedView(view: SavedView) {
    if (!api || busy) return false;
    setBusy(true);
    try {
      await api.request(`/v1/views/${encodeURIComponent(view.name)}`, "DELETE");
      await studio.reload();
      return true;
    } catch (error) { setNotice(String(error)); return false; }
    finally { setBusy(false); }
  }

  function beginScenarioDrag(event: DragEvent<HTMLElement>, entry: CatalogItem) {
    event.dataTransfer.effectAllowed = "move";
    event.dataTransfer.setData(entry.kind === "scenario" ? "application/x-evidenceforge-scenario" : "application/x-evidenceforge-item", entry.id);
    event.dataTransfer.setData("text/plain", entry.name);
    draggedScenario.current = entry.id;
  }

  function allowProjectDrop(event: DragEvent<HTMLElement>, projectId: string | null) {
    if (!draggedScenario.current && !Array.from(event.dataTransfer.types || []).some((type) => ["application/x-evidenceforge-scenario", "application/x-evidenceforge-item", "application/x-evidenceforge-draft"].includes(type))) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "move";
    setDropTargetId(projectId || "ungrouped");
  }

  function leaveProjectDrop(event: DragEvent<HTMLElement>) {
    if (event.relatedTarget instanceof Node && event.currentTarget.contains(event.relatedTarget)) return;
    setDropTargetId(null);
  }

  function endScenarioDrag() {
    draggedScenario.current = null;
    setDropTargetId(null);
  }

  function dropIntoProject(event: DragEvent<HTMLElement>, projectId: string | null) {
    event.preventDefault();
    const itemId = event.dataTransfer.getData("application/x-evidenceforge-item") || event.dataTransfer.getData("application/x-evidenceforge-scenario") || draggedScenario.current;
    const entry = snapshot?.items.find((candidate) => candidate.id === itemId);
    const draftId = event.dataTransfer.getData("application/x-evidenceforge-draft") || draggedScenario.current;
    const draft = snapshot?.conversations.find((candidate) => candidate.id === draftId && candidate.draft_kind);
    endScenarioDrag();
    if (entry && entry.project_id !== projectId) void assignProject(entry, projectId);
    if (draft && draft.draft_project_id !== projectId) void assignDraftProject(draft, projectId);
  }

  async function deleteProject() {
    if (!api || !deletingProject) return;
    setBusy(true);
    try {
      await api.request(`/v1/projects/${deletingProject.id}`, "DELETE");
      setSelectedProjectId("ungrouped");
      setSelectedId(null);
      setDeletingProject(null);
      await studio.reload();
    } catch (error) { setNotice(String(error)); }
    finally { setBusy(false); }
  }

  function beginScenarioClone(entry: CatalogItem) {
    const stem = entry.name || "scenario";
    setCloningItem(entry);
    setCloneName(`${stem}-copy`);
    setCloneProjectId(snapshot?.example_sources?.includes(entry.id) ? "" : entry.project_id || "");
    setReviewClonePack(false);
  }

  async function beginPackClone(entry: CatalogItem) {
    if (!api) return;
    const stem = entry.name || "pack";
    setCloningItem(entry);
    setCloneName(`${stem}-copy`);
    setCloneVersion(/^\d+\.\d+\.\d+$/.test(entry.version) ? entry.version : "0.1.0");
    setClonePublisherStatus(null);
    setClonePublisher("");
    setClonePublisherDisplay("");
    try {
      setClonePublisherStatus(await api.request<PackPublisherStatus>("/v1/packs/publisher"));
    } catch (error) { setCloningItem(null); setNotice(String(error)); }
  }

  async function cloneScenario() {
    if (!api || !cloningItem || !cloneName.trim()) return;
    setBusy(true);
    try {
      const cloned = await api.request<CatalogItem>(`/v1/scenarios/${cloningItem.id}/clone`, "POST", { name: cloneName.trim(), project_id: cloneProjectId || null });
      await studio.reload();
      setCloningItem(null);
      setSection("scenarios");
      openItem(cloned);
      const message = `Created ${cloned.name} with a separate authored scenario folder.`;
      if (snapshot?.projects.some((project) => project.id === cloneProjectId && project.default_pack)) {
        await offerProjectPack(cloned.id, message, reviewClonePack);
      } else {
        showNotice(message);
      }
    } catch (error) { setNotice(String(error)); }
    finally { setBusy(false); }
  }

  async function clonePack() {
    if (!api || !cloningItem || !clonePublisherStatus) return;
    setBusy(true);
    try {
      const cloned = await api.request<CatalogItem>(`/v1/packs/${cloningItem.id}/clone`, "POST", {
        name: cloneName.trim(), version: cloneVersion.trim(),
        ...(clonePublisherStatus.configured ? {} : {
          publisher: clonePublisher.trim(), publisher_display_name: clonePublisherDisplay.trim(),
        }),
      }, 190000);
      await studio.reload();
      setCloningItem(null);
      setSection("packs");
      openItem(cloned);
      showNotice(`Created local pack ${cloned.name}@${cloned.version}.`);
    } catch (error) { setNotice(String(error)); }
    finally { setBusy(false); }
  }

  function openItem(next: CatalogItem) {
    setDraftConversationId(null);
    setSelectedId(next.id);
    setWorkspaceTarget("overview");
    setSelectedConversation(null);
    setFocusJobId(null);
  }

  function openActiveConversation(chat: Conversation) {
    if (!chat.item_id && chat.draft_kind) {
      setSection(chat.draft_kind === "scenario" ? "scenarios" : "packs");
      setSelectedId(null);
      setDraftConversationId(chat.id);
      return;
    }
    const source = snapshot?.items.find((entry) => entry.id === chat.item_id);
    if (!source) {
      setNotice("This conversation's source is not in the current workspace.");
      return;
    }
    setSection(source.kind === "scenario" ? "scenarios" : "packs");
    openItem(source);
    setSelectedConversation(chat.id);
    setWorkspaceTarget("conversations");
  }

  async function validateItem(target: CatalogItem | null = item) {
    if (!api || !target || busy) return;
    const activityKey = `${target.workspace}:${target.id}`;
    const priorActivity = validationActivities[activityKey];
    const savedResult = studio.validations[target.id] || snapshot?.validations[target.id]?.result;
    const previousResult = savedResult?.report ? savedResult : priorActivity?.status === "failed" ? priorActivity.previousResult : undefined;
    const updateActivity = (activity: ValidationActivity) => {
      if (target.kind === "scenario") setValidationActivities((current) => ({ ...current, [activityKey]: activity }));
    };
    const updatePackFeedback = (feedback: RequestState) => {
      if (target.kind !== "scenario") setPackValidationFeedback((current) => ({ ...current, [activityKey]: { ...feedback, source: target.source_sha256 } }));
    };
    openItem(target);
    setBusy(true);
    updateActivity({ status: "running" });
    updatePackFeedback({ pending: true });
    setWorkspaceTarget("validation");
    try {
      let result: ValidationResult | undefined;
      // The CLI allows 180 seconds; leave time for dependency checks and saving its result.
      if (target.kind === "scenario") result = await api.request<ValidationResult>("/v1/validate", "POST", { scenario_id: target.id }, 240000);
      else {
        try {
          const info = await api.request<{ digest: string }>(`/v1/items/${target.id}/lifecycle`);
          await api.request(`/v1/items/${target.id}/lifecycle`, "POST", { action: "validate", expected_digest: info.digest }, 180000);
        } finally {
          updatePackReview(target, await api.request<PackReview>(`/v1/packs/${target.id}/review`));
        }
      }
      await studio.reload();
      updatePackFeedback({ pending: false, completedAt: Date.now() / 1000 });
      updateActivity(result?.report
        ? { status: "completed", completedAt: Date.now() / 1000 }
        : { status: "failed", error: result?.error || `Validation could not finish (CLI exit code ${result?.exit_code}).`, previousResult });
    }
    catch (error) { updateActivity({ status: "failed", error: String(error), previousResult }); updatePackFeedback({ pending: false, error: `Validation request failed: ${String(error)}` }); setNotice(String(error)); }
    finally { setBusy(false); }
  }

  async function exportPack(source: CatalogItem) {
    try {
      const result = await api!.download(`/v1/packs/${source.id}/export`, artifactFilename(source, "efpack"), setExportProgress);
      if (result.status === "saved") showNotice("Pack exported.", exportedFileAction(result.path));
    } catch (error) { setNotice(String(error)); }
    finally { setExportProgress(null); }
  }

  /** Rescan workspace files. Automatic refreshes are quiet; the command menu announces completion. */
  async function refreshLibrary(announce = true) {
    if (!api || libraryFeedback.pending) return;
    lastLibraryRefresh.current = Date.now();
    setLibraryFeedback({ pending: true });
    const workspace = snapshot?.settings.workspace;
    try {
      await api.request("/v1/library/refresh", "POST");
      if (libraryWorkspace.current !== workspace) return;
      await studio.reload();
      if (libraryWorkspace.current !== workspace) return;
      setLibraryFeedback({ pending: false, completedAt: Date.now() / 1000 });
      if (announce) showNotice("Library refreshed.");
    } catch (error) { if (libraryWorkspace.current === workspace) setLibraryFeedback({ pending: false, error: String(error) }); }
  }

  refreshLibraryRef.current = refreshLibrary;

  async function viewYaml(target: CatalogItem | null = item) {
    if (!target || !api) return;
    try { setSourceViewer({ itemId: target.id, files: await api.request<BundleFiles>(`/v1/items/${target.id}/files`) }); }
    catch (error) { setNotice(String(error)); }
  }

  async function saveDraftDisplayName(displayName: string | null, name?: string) {
    if (!api || !draftConversation) return;
    await api.request(`/v1/conversations/${draftConversation.id}`, "PATCH", { draft_display_name: displayName, ...(name ? { draft_name: name } : {}) });
    await studio.reload();
    showNotice(name ? "Names saved." : "Display name saved.");
  }

  async function startGeneration(target: CatalogItem | null = item) {
    if (!api || !target || snapshot?.dependencies?.[target.id]?.ready === false) return;
    openItem(target);
    setBusy(true);
    try {
      await api.request("/v1/jobs/generations", "POST", { scenario_id: target.id });
      await studio.reload();
      setWorkspaceTarget("generation");
      showNotice("Generation queued. Its progress is visible here and in Activity.");
    } catch (error) { setNotice(String(error)); }
    finally { setBusy(false); }
  }

  async function createConversation(target: CatalogItem | null = item, networkContext?: NetworkChatContext) {
    if (!api || !target) return;
    if (!networkContext) openItem(target);
    try {
      const created = await api.request<Conversation>("/v1/conversations", "POST", {
        item_id: target.id,
        ...(networkContext ? { network_context: networkContext } : {}),
      });
      await studio.reload();
      if (networkContext) openItem(target);
      if (created.item_id && created.item_id !== target.id) setSelectedId(created.item_id);
      setSelectedConversation(created.id);
      setWorkspaceTarget("conversations");
    } catch (error) {
      if (networkContext) throw error;
      setNotice(String(error));
    }
  }

  async function offerProjectPack(targetId: string, message: string, openReview = false) {
    if (!api) return;
    try {
      const reference = await api.request<string | null>(`/v1/scenario-pack-targets/${targetId}/project-default`);
      if (!reference) {
        showNotice(message);
        return;
      }
      const open = () => setPackSwitch({ targetId, reference });
      if (openReview) open();
      else showNotice(message, { label: `Review switch to ${reference.slice(reference.lastIndexOf(":") + 1)}`, run: open });
    } catch (error) {
      showNotice(`${message} The project pack could not be checked. ${String(error)}`);
    }
  }

  async function prepareEnvironmentChange(text: string, target = item) {
    if (!api || !target) return;
    const created = await api.request<Conversation>("/v1/conversations", "POST", { item_id: target.id });
    await studio.reload();
    setDraftConversationId(null);
    setFixDraft({ conversationId: created.id, text });
    setSelectedId(created.item_id || target.id);
    setSection(target.kind === "scenario" ? "scenarios" : "packs");
    setSelectedConversation(created.id);
    setWorkspaceTarget("conversations");
  }

  async function prepareScenarioPackChange(targetId: string, text: string) {
    if (!api) return;
    const entries = await api.request<CatalogItem[]>("/v1/items?kind=scenario");
    const existing = snapshot?.conversations.find((entry) => entry.id === targetId);
    const target = entries.find((entry) => entry.id === (existing?.item_id || targetId));
    if (!target && existing) {
      setSelectedId(null);
      setDraftConversationId(existing.id);
      setFixDraft({ conversationId: existing.id, text });
      setSection("scenarios");
      return;
    }
    if (!target) throw new Error("Scenario source is unavailable. Refresh the library.");
    const metadata = await api.request<{ lifecycle?: { status: string }; digest: string }>(`/v1/items/${target.id}/lifecycle`);
    if (metadata.lifecycle?.status === "draft") {
      await prepareEnvironmentChange(text, target);
      return;
    }
    const draft = await api.request<{ path: string }>(`/v1/items/${target.id}/lifecycle`, "POST", {
      action: "draft", expected_digest: metadata.digest, project_id: target.project_id,
    }, 180000);
    const updated = await api.request<CatalogItem[]>("/v1/items?kind=scenario");
    const editable = updated.find((entry) => entry.path === draft.path);
    if (!editable) throw new Error("Studio created the draft. Refresh the library to open it.");
    await prepareEnvironmentChange(text, editable);
  }

  async function createDraft(name?: string, projectId?: string | null, displayName?: string, packKind?: ItemKind) {
    const draftKind = section === "scenarios" ? "scenario" : packKind;
    if (!api || !draftKind || (draftKind === "scenario" && scenarioNameError(name || ""))) return;
    setBusy(true);
    try {
      const created = await api.request<Conversation>("/v1/conversations", "POST", {
        draft_kind: draftKind,
        project_id: draftKind === "scenario" ? (projectId || null) : null,
        ...(draftKind === "scenario" ? { name: name?.trim(), ...(displayName ? { display_name: displayName } : {}) } : {}),
      });
      setNewScenarioForm(null);
      await studio.reload();
      setSelectedId(created.item_id || null);
      setDraftConversationId(created.item_id ? null : created.id);
      if (created.item_id) { setSelectedConversation(created.id); setWorkspaceTarget("conversations"); }
    } catch (error) { setNotice(String(error)); }
    finally { setBusy(false); }
  }

  async function packCreated(created: PackCreation, details: string) {
    setNewPackKind(null);
    await studio.reload();
    setSelectedId(created.item.id);
    setDraftConversationId(null);
    setSelectedConversation(created.conversation.id);
    setWorkspaceTarget("conversations");
    if (details && api) {
      try {
        await api.request(`/v1/conversations/${created.conversation.id}/turns`, "POST", { text: details }, 90000);
        await studio.reload();
      } catch (error) { setNotice(`Pack created. The first message could not be confirmed: ${String(error)}`); }
    }
  }

  async function renameDraft() {
    if (!api || !renamingDraft || scenarioNameError(draftName)) return;
    try {
      await api.request(`/v1/conversations/${renamingDraft.id}`, "PATCH", { draft_name: draftName.trim() });
      setRenamingDraft(null);
      await studio.reload();
    } catch (error) { setNotice(String(error)); }
  }

  async function assignDraftProject(draft: Conversation, projectId: string | null) {
    if (!api) return;
    try {
      await api.request(`/v1/conversations/${draft.id}`, "PATCH", { draft_project_id: projectId });
      await studio.reload();
      const project = snapshot?.projects.find((entry) => entry.id === projectId);
      if (draft.draft_kind === "scenario" && draft.draft_path && draft.draft_project_id !== projectId && project?.default_pack) {
        await offerProjectPack(draft.id, `Moved ${draftTitle(draft)} to ${project.name}.`);
      }
    } catch (error) { setNotice(String(error)); }
  }

  async function fixValidationInChat(target: CatalogItem | null = item) {
    if (!api || !target) return;
    const report = (studio.validations[target.id] || snapshot?.validations[target.id]?.result)?.report;
    const findings = Array.isArray(report?.issues) ? report.issues as Record<string, unknown>[] : [];
    const summaries = findings.slice(0, 40).map((finding) => {
      const suggestion = finding.suggestion ? ` Suggested fix: ${String(finding.suggestion)}` : "";
      return `- [${String(finding.severity || "finding").toUpperCase()}] ${String(finding.field_path || "scenario")}: ${String(finding.message || "")}${suggestion}`;
    });
    const prompt = [
      "Please review and fix this scenario's validation findings. First rerun eforge validate --no-record against the current authored files so that changes to includes, packs, or overlays are accounted for. Explain the changes you plan, then update the authored files and revalidate with --no-record. Studio retains validation provenance through its own Validate action. Do not edit generated bundles.",
      "",
      `Saved findings from the Validation panel (${findings.length}; recheck before acting):`,
      ...summaries,
      ...(findings.length > summaries.length ? [`- ${findings.length - summaries.length} more findings; rerun validation for the full list.`] : []),
    ].join("\n");
    openItem(target);
    setBusy(true);
    try {
      const created = await api.request<Conversation>("/v1/conversations", "POST", { item_id: target.id });
      setFixDraft({ conversationId: created.id, text: prompt });
      if (created.item_id && created.item_id !== target.id) setSelectedId(created.item_id);
      setSelectedConversation(created.id);
      setWorkspaceTarget("conversations");
    } catch (error) { setNotice(String(error)); }
    finally { setBusy(false); }
  }

  useEffect(() => {
    if (workspaceTarget === "conversations" && !selectedConversation && conversations.length) setSelectedConversation(conversations[0].id);
  }, [workspaceTarget, selectedConversation, conversations]);

  useEffect(() => {
    setSelectedId(null);
    setDraftConversationId(null);
    setNewPackKind(null);
  }, [snapshot?.settings.workspace]);

  // Keep the library current without a manual button: rescan on entering a library and when
  // Studio regains focus, at most every 15 seconds.
  useEffect(() => {
    if (section !== "scenarios" && section !== "packs") return;
    const refreshQuietly = () => {
      if (document.visibilityState === "hidden" || Date.now() - lastLibraryRefresh.current < 15000) return;
      void refreshLibraryRef.current(false);
    };
    refreshQuietly();
    window.addEventListener("focus", refreshQuietly);
    document.addEventListener("visibilitychange", refreshQuietly);
    return () => { window.removeEventListener("focus", refreshQuietly); document.removeEventListener("visibilitychange", refreshQuietly); };
  }, [section]);

  useEffect(() => {
    if (!api || !search.trim() || !["scenario", "packs", "industry_pack", "organization_pack"].includes(kind)) {
      setSearchResult(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      const kinds = kind === "packs" ? ["industry_pack", "organization_pack"] : [kind];
      void Promise.all(kinds.map((entryKind) => api.request<CatalogItem[]>(`/v1/items?kind=${encodeURIComponent(entryKind)}&search=${encodeURIComponent(search.trim())}`)))
        .then((results) => results.flat())
        .then((found) => { if (!cancelled) setSearchResult({ key: searchKey, ids: new Set(found.map((entry) => entry.id)), hits: new Map(found.map((entry) => [entry.id, entry])) }); })
        .catch((error) => { if (!cancelled) setNotice(`Search failed: ${String(error)}`); });
    }, 180);
    return () => { cancelled = true; window.clearTimeout(timer); };
  }, [api, kind, search, searchKey, snapshot?.settings.workspace]);

  useEffect(() => {
    if (!draftConversationId || !draftConversation?.item_id) return;
    const authored = snapshot?.items.find((entry) => entry.id === draftConversation.item_id);
    if (!authored) return;
    setSection(authored.kind === "scenario" ? "scenarios" : "packs");
    setSelectedId(authored.id);
    setSelectedConversation(draftConversation.id);
    setWorkspaceTarget("conversations");
    setDraftConversationId(null);
  }, [draftConversationId, draftConversation, snapshot?.items]);

  const submitClose = useCallback(async (options?: { confirm_delete?: boolean; generation_exceptions?: Record<string, string> }) => {
    if (!api) {
      await invoke("studio_exit");
      return;
    }
    if (!snapshot) {
      await api.request("/v1/session/detach", "POST").catch(() => undefined);
      await invoke("studio_exit");
      return;
    }
    try {
      const result = await api.request<{ status: string }>("/v1/session/close", "POST", options, 3000);
      if (result.status === "waiting") setCloseProblem({ type: "waiting", jobIds: [] });
      else await invoke("studio_exit");
    } catch (error) {
      const detail = error instanceof StudioApiError ? error.detail as { reason?: string; job_ids?: string[] } : null;
      if (detail?.reason === "checkpoint_disabled") {
        setCloseProblem({ type: "checkpoint_disabled", jobIds: detail.job_ids || [] });
      } else if (detail?.reason === "confirm_delete") {
        setCloseProblem({ type: "confirm_delete", jobIds: detail.job_ids || [] });
      } else if (snapshot.settings.quit.action === "continue") {
        // The detached controller keeps running the default pipeline even if the UI lost contact.
        await invoke("studio_exit");
      } else {
        setCloseFailed(true);
        setNotice(`Could not hand off quit actions: ${String(error)}`);
      }
    }
  }, [api, snapshot]);

  const closeHandler = useRef(submitClose);
  closeHandler.current = submitClose;

  useEffect(() => {
    if (!window.__TAURI_INTERNALS__) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void getCurrentWindow().onCloseRequested(async (event) => {
      event.preventDefault();
      await closeHandler.current();
    }).then((dispose) => { if (disposed) dispose(); else unlisten = dispose; })
      .catch((error) => setNotice(`Could not register close handling: ${String(error)}`));
    return () => { disposed = true; unlisten?.(); };
  }, []);

  useEffect(() => {
    if (!api || closeProblem?.type !== "waiting") return;
    const timer = setInterval(() => {
      void api.request<{ ready: boolean; running: string[]; failures: { id: string; detail: string }[] }>("/v1/session/close-status")
        .then((status) => {
          if (status.ready) void invoke("studio_exit");
          else setCloseProblem({ type: "waiting", jobIds: status.running, failures: status.failures });
        })
        .catch((error) => setNotice(`Could not check close progress: ${String(error)}`));
    }, 750);
    return () => clearInterval(timer);
  }, [api, closeProblem?.type]);

  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key === ",") {
        event.preventDefault(); setSelectedId(null); setDraftConversationId(null); setSection("settings");
      }
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault(); setCommandOpen(true); setCommandQuery(""); setCommandIndex(0);
      }
    };
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, []);

  const sizeJobsKey = snapshot?.jobs.filter((job) => job.kind === "generation").map((job) => `${job.id}:${job.status}`).join("|") || "";
  useEffect(() => {
    let live = true;
    setCatalogSizes({});
    if (!api || !sizeJobsKey) return;
    const refresh = () => void api.bundleSizes().then((sizes) => { if (live) setCatalogSizes(sizes); }).catch(() => undefined);
    refresh();
    const timer = snapshot?.jobs.some((job) => job.status === "running") ? setInterval(refresh, 15000) : null;
    return () => { live = false; if (timer) clearInterval(timer); };
  }, [api, snapshot?.settings.workspace, sizeJobsKey]);

  async function openArtifactPath(path: string) {
    if (!api) return;
    const items = await api.request<CatalogItem[]>("/v1/items");
    const found = items.find((entry) => entry.path === path);
    if (found) { setSection(found.kind === "scenario" ? "scenarios" : "packs"); openItem(found); }
  }

  if (studio.openingWorkspace) return <StartupScreen progress={{ title: "Opening workspace", detail: "Checking workspace storage and loading your scenario library…", percent: null }} error={null} />;
  if (studio.maintenance) return <StateMaintenance status={studio.maintenance} requestError={studio.error} onRetry={() => void studio.recoverState()} onRestore={() => void studio.recoverState(true)} onWorkspace={(path) => void studio.selectRecoveryWorkspace(path)} />;
  if (!snapshot || !api) return <StartupScreen progress={studio.startup} error={studio.error} />;

  function catalogActions(target: CatalogItem): ObjectAction[] {
    const sourceMissing = snapshot!.missing_sources?.includes(target.id);
    const chats = workspaceConversations(snapshot!.conversations, target.id);
    const starter = snapshot!.starter_drafts?.includes(target.id);
    const currentRuns = snapshot!.jobs.filter((job) => belongsToScenario(job, target, snapshot!) && job.status === "completed" && generationIsCurrent(job, target, snapshot!)).sort((a, b) => (b.submitted_at || b.created_at || 0) - (a.submitted_at || a.created_at || 0));
    const measured = currentRuns[0] ? catalogSizes[currentRuns[0].id] : null;
    const prediction = currentPrediction(target, snapshot!);
    const size = starter ? "Forecast · Awaiting authoring" : measured != null ? `Latest · ${formatBundleSize(measured)}` : prediction?.result.available && prediction.result.forecast ? `Forecast · ~${formatBundleSize(prediction.result.forecast.final_output.expected_bytes)}` : prediction?.result.error ? "Forecast · Unavailable" : "Forecast · Calculating…";
    const packReview = packReviews[target.id]?.source === target.source_sha256 ? packReviews[target.id].review : null;
    const report = snapshot!.validations[target.id]?.result.report;
    const findings = Array.isArray(report?.issues) ? report.issues : [];
    const active = snapshot!.conversations.some((chat) => chat.item_id === target.id && chat.active) || (target.kind === "scenario" && snapshot!.jobs.some((job) => belongsToScenario(job, target, snapshot!) && ["running", "queued", "paused"].includes(job.status)));
    const blocked = busy || sourceMissing;
    const reason = sourceMissing ? "Recover the missing source first" : "An operation is in progress";
    const actions: ObjectAction[] = [
      { id: "open", label: "Open", group: "inspect", run: () => openItem(target) },
      { id: "properties", label: "Properties…", group: "locate", disabled: sourceMissing, reason, run: () => setPropertiesTarget({ id: target.id, section: "general" }) },
      { id: "source", label: "View source", group: "inspect", disabled: sourceMissing, reason, run: () => viewYaml(target) },
      { id: "continue", label: "Continue", group: "work", disabled: !chats.length, reason: "Create a conversation first", description: chats[0]?.title, run: () => openActiveConversation(chats[0]) },
      { id: "conversation", label: "New conversation", group: "work", disabled: blocked, reason, run: () => createConversation(target) },
      { id: "validate", label: "Validate", group: "work", disabled: blocked, reason, run: () => validateItem(target) },
      { id: "fix", label: "Fix in chat", group: "work", disabled: blocked || (target.kind === "scenario" ? !findings.length : !packReview || packReview.valid), reason: blocked ? reason : target.kind !== "scenario" && !packReview ? "Inspect pack validation first" : "No validation findings requiring changes", run: () => target.kind === "scenario" ? fixValidationInChat(target) : preparePackRepair(target) },
      { id: "clone", label: "Duplicate…", group: "manage", disabled: blocked, reason, run: () => target.kind === "scenario" ? beginScenarioClone(target) : beginPackClone(target) },
      { id: "copy-path", label: "Copy path", group: "locate", run: () => writePathToClipboard(target.path).catch((error) => setNotice(String(error))) },
      ...revealAction(target.path, setNotice, sourceMissing ? "The source file is missing" : undefined),
      projectAssignmentAction(snapshot!.projects, (id) => void assignProject(target, id), () => setProjectForm({ id: null, name: "", description: "", assignItemId: target.id })),
      { id: "hide", label: target.hidden ? "Show in library" : "Hide from library", group: "organize", run: () => setItemHidden(target, !target.hidden) },
      ...(!sourceMissing && (target.kind === "scenario" || target.pack_source === "workspace") ? [{ id: "delete", label: target.kind === "scenario" ? "Delete scenario…" : "Delete version…", group: "remove" as const, disabled: busy || active, reason: "Finish or stop active work first", run: () => target.kind === "scenario" ? setDeletingScenario(target) : setDeletingPack(target) }] : []),
    ];
    if (target.kind !== "scenario") actions.push(
      { id: "assets", label: "View assets", group: "inspect", disabled: sourceMissing, reason, run: () => setAssetTarget({ item: target, add: false }) },
      { id: "add-asset", label: "Add asset…", group: "work", disabled: blocked || target.pack_source !== "workspace" || !!snapshot!.artifact_groups?.[target.id]?.published_version, reason: blocked ? reason : target.pack_source !== "workspace" ? "Clone into the workspace before adding assets" : "Create a new draft before adding assets", run: () => setAssetTarget({ item: target, add: true }) },
      { id: "export-release", label: "Export release…", group: "manage", disabled: blocked || !target.version || target.version === "Draft" || !packReview?.valid, reason: blocked ? reason : !target.version || target.version === "Draft" ? "Publish a release before exporting" : !packReview ? "Inspect pack validation first" : "Repair validation findings before exporting", run: () => exportPack(target) });
    if (target.kind === "scenario") actions.push(
      { id: "refresh-environment", label: "Refresh environment", group: "work", disabled: blocked || environmentRefreshingId === target.id, reason: environmentRefreshingId === target.id ? "Environment refresh is in progress" : reason, run: async () => {
        if (environmentRefreshingId === target.id) return;
        setEnvironmentRefreshingId(target.id);
        const key = `${target.workspace}:${target.id}`;
        setEnvironmentFeedback((current) => ({ ...current, [key]: { pending: true, source: target.source_sha256 } }));
        try { await api!.request(`/v1/scenarios/${target.id}/dependencies/refresh`, "POST", undefined, 180000); await studio.reload(); setEnvironmentVersions((current) => ({ ...current, [target.id]: (current[target.id] || 0) + 1 })); setEnvironmentFeedback((current) => ({ ...current, [key]: { pending: false, completedAt: Date.now() / 1000, source: target.source_sha256 } })); }
        catch (error) { setEnvironmentFeedback((current) => ({ ...current, [key]: { pending: false, error: String(error), source: target.source_sha256 } })); }
        finally { setEnvironmentRefreshingId(null); }
      } },
      { id: "forecast", label: size, group: "work", disabled: !!starter || sourceMissing, reason: starter ? "Continue authoring before forecasting" : reason, run: () => { forecastOrigin.current = document.activeElement as HTMLElement; setForecastTarget(target); } },
      { id: "generate", label: "Generate", group: "work", disabled: blocked || !!starter || snapshot!.dependencies?.[target.id]?.ready === false, reason: starter ? "Continue authoring before generation" : snapshot!.dependencies?.[target.id]?.ready === false ? "Resolve dependency errors first" : reason, run: () => startGeneration(target) },
      { id: "export-bundle", label: "Export bundle…", group: "manage", disabled: sourceMissing || !snapshot!.jobs.some((job) => belongsToScenario(job, target, snapshot!) && job.status === "completed"), reason: "Complete a generation before exporting its bundle", run: () => openExport(target) },
    );
    if (sourceMissing) actions.push(
      { id: "recover-source", label: "Recover missing source…", group: "work", run: () => openItem(target) },
      { id: "remove-registration", label: "Remove from Studio…", group: "remove", disabled: busy || active, reason: "Finish or stop active work first", description: "Keep files, conversations and generated data", run: () => setRemovingRegistration(target) },
    );
    return actions;
  }
  async function preparePackRepair(target: CatalogItem) {
    if (!api) return;
    try {
      const review = await api.request<PackReview>(`/v1/packs/${target.id}/review`);
      if (review.valid) { showNotice("This pack has no validation findings to repair."); return; }
      openItem(target);
      const created = await api.request<Conversation>("/v1/conversations", "POST", { item_id: target.id });
      setFixDraft({ conversationId: created.id, text: `Review and repair this pack. First rerun eforge pack validate against the current files. Explain proposed changes, preserve referenced versions, and revalidate. Current finding: ${review.error}` });
      if (created.item_id && created.item_id !== target.id) setSelectedId(created.item_id);
      setSelectedConversation(created.id); setWorkspaceTarget("conversations"); await studio.reload();
    } catch (error) { setNotice(String(error)); }
  }

  function cancelClose() {
    if (closeProblem?.type === "waiting") void api!.request("/v1/session/cancel-close", "POST").catch((error) => setNotice(String(error)));
    setCloseProblem(null);
  }
  const resumeHeldAction: ObjectAction = { id: "resume-held", label: "Resume paused jobs", group: "work", disabled: !hasPausedJobs, reason: "No paused jobs to resume", run: async () => { try { await api!.request("/v1/jobs/resume", "POST", {}); await studio.reload(); } catch (error) { setNotice(String(error)); } } };
  const showLibrary = ["scenarios", "packs"].includes(section);
  const packItems = snapshot.items.filter((entry) => entry.kind !== "scenario");
  const packFacets: FilterFacet[] = [
    { id: "type", label: "Pack type", allLabel: "All types", value: packFilter === "packs" ? "" : packFilter, options: [{ value: "industry_pack", label: "Industry" }, { value: "organization_pack", label: "Organization" }], onChange: (value) => setPackFilter((value || "packs") as typeof packFilter) },
    { id: "author", label: "Pack author", allLabel: "All authors", value: packCriteria.publisher, options: [...new Map(packItems.filter((entry) => entry.publisher).map((entry) => [entry.publisher!, entry.publisher_display_name || entry.publisher!])).entries()].sort((a, b) => a[1].localeCompare(b[1])).map(([value, label]) => ({ value, label })), onChange: (value) => setPackCriteria({ ...packCriteria, publisher: value }) },
    { id: "version", label: "Pack version filter", allLabel: "All versions", value: packCriteria.version, options: [...new Set(packItems.map((entry) => entry.version).filter(Boolean))].sort().map((value) => ({ value, label: value })), onChange: (value) => setPackCriteria({ ...packCriteria, version: value }) },
    { id: "location", label: "Pack location", allLabel: "All locations", value: packCriteria.source, options: [{ value: "workspace", label: "Workspace" }, { value: "bundled", label: "Bundled" }], onChange: (value) => setPackCriteria({ ...packCriteria, source: value }) },
  ];
  const libraryToggles: FilterToggle[] = [
    ...(hiddenCount > 0 || showHidden ? [{ id: "hidden", label: `Include hidden ${section === "packs" ? "packs" : "scenarios"}${hiddenCount ? ` (${hiddenCount})` : ""}`, checked: showHidden, onChange: setShowHidden }] : []),
  ];
  function resetLibraryFilters() { setPackFilter("packs"); setPackCriteria(emptyPackFilters); setShowHidden(false); }
  function toggleFamily(key: string, open: boolean) {
    setExpandedGroups((current) => current.includes(key) === open ? current : open ? [...current, key] : current.filter((entry) => entry !== key));
  }
  function savedViewDetail(view: SavedView): string {
    return [view.search ? `Search: ${view.search}` : "All items", view.ungrouped ? "Ungrouped" : snapshot!.projects.find((project) => project.id === view.project_id)?.name, view.publisher ? `Author: ${view.publisher}` : null, view.version, view.pack_source, view.show_hidden ? "Includes hidden" : null].filter(Boolean).join(" · ");
  }
  function showProject(projectId: string | null) {
    if (!showLibrary) setSection("scenarios");
    setSelectedId(null); setDraftConversationId(null); setSelectedProjectId(projectId);
  }
  const newScenario = () => setNewScenarioForm({ name: "", projectId: selectedProjectId && selectedProjectId !== "ungrouped" ? selectedProjectId : "" });
  const pageActions = showLibrary && !item && !draftConversationId
    ? section === "scenarios"
      ? <button className="button-primary" disabled={busy} onClick={newScenario}><Plus size={15} aria-hidden="true" />New scenario</button>
      : <div className="library-pack-actions"><button className="button-quiet" onClick={() => setPackImportOpen(true)}>Import packs…</button><DropdownMenu.Root><DropdownMenu.Trigger className="button-primary" disabled={busy}><Plus size={15} aria-hidden="true" />New pack<ChevronDown size={14} aria-hidden="true" /></DropdownMenu.Trigger><DropdownMenu.Portal><DropdownMenu.Content className="conversation-menu" sideOffset={5} align="end"><DropdownMenu.Item className="object-action-item" onSelect={() => setNewPackKind("industry_pack")}><PackKindIcon kind="industry_pack" size={14} />Industry pack</DropdownMenu.Item><DropdownMenu.Item className="object-action-item" onSelect={() => setNewPackKind("organization_pack")}><PackKindIcon kind="organization_pack" size={14} />Organization pack</DropdownMenu.Item></DropdownMenu.Content></DropdownMenu.Portal></DropdownMenu.Root></div>
    : section === "jobs" && hasPausedJobs ? <ActionShortcut action={resumeHeldAction} /> : null;
  const projectCount = (projectId: string | null) => familyCount(snapshot.items.filter((entry) => inLibrary(entry.kind) && !entry.hidden && (projectId === null ? !entry.project_id : entry.project_id === projectId))) + allDrafts.filter((draft) => projectId === null ? !draft.draft_project_id : draft.draft_project_id === projectId).length;
  const projectsActive = showLibrary && !item && !draftConversationId;
  const showScenarios = () => { setSection("scenarios"); setSelectedId(null); setDraftConversationId(null); };
  return <Tooltip.Provider><CatalogActionContext.Provider value={{ api, busy, onError: setNotice, environmentRefreshing: environmentRefreshingId, environmentRefreshVersion: (target) => environmentVersions[target.id] || 0, environmentFeedback: (target) => environmentFeedback[`${target.workspace}:${target.id}`]?.source === target.source_sha256 ? environmentFeedback[`${target.workspace}:${target.id}`] : undefined, packValidationFeedback: (target) => packValidationFeedback[`${target.workspace}:${target.id}`]?.source === target.source_sha256 ? packValidationFeedback[`${target.workspace}:${target.id}`] : undefined, onPackReview: updatePackReview, packReview: (target) => packReviews[target.id]?.source === target.source_sha256 ? packReviews[target.id].review : null, actions: catalogActions, onChanged: studio.reload, onOpenArtifact: openArtifactPath, onVersions: (target) => setPropertiesTarget({ id: target.id, section: "versions" }) }}><JobActionContext.Provider value={{ jobs: snapshot.jobs, removedIds: snapshot.removed_job_ids || [], showGeneration: (id) => { setSection("jobs"); setSelectedId(null); setFocusJobId(id); } }}><div className="app-shell">
    <aside className="sidebar">
      <StudioBrand compact onHome={showScenarios} />
      <nav className="primary-nav" aria-label="Main navigation">
        <button className={section === "scenarios" ? "selected" : ""} onClick={showScenarios}><FileCode2 size={18} /> Scenarios</button>
        <button className={section === "packs" ? "selected" : ""} onClick={() => { setSection("packs"); setSelectedId(null); setDraftConversationId(null); }}><Layers3 size={18} /> Packs</button>
        <button className={section === "bundles" ? "selected" : ""} onClick={() => { setSection("bundles"); setSelectedId(null); setDraftConversationId(null); }}><FolderOpen size={18} /> Bundles</button>
        <div className="nav-rule" />
        <button className={section === "jobs" ? "selected" : ""} onClick={() => { setSection("jobs"); setSelectedId(null); setDraftConversationId(null); }}><Activity size={18} /> Activity {activeJobs > 0 && <span className="nav-count">{activeJobs}</span>}</button>
      </nav>
      <section className="sidebar-projects" aria-label="Projects"><div className="sidebar-heading"><span>Projects</span><button className="icon-button" aria-label="New project" title="New project" onClick={() => setProjectForm({ id: null, name: "", description: "", assignItemId: null })}><Plus size={14} /></button></div>
        <button className={`project-nav-row ${projectsActive && selectedProjectId === null ? "active" : ""}`} aria-label={section === "packs" ? "All packs" : "All scenarios"} onClick={() => showProject(null)}><Layers3 size={15} /><span>{section === "packs" ? "All packs" : "All scenarios"}</span><small>{scenarioCount}</small></button>
        {snapshot.projects.map((project) => <div className={`project-nav-entry ${projectsActive && selectedProjectId === project.id ? "active" : ""} ${dropTargetId === project.id ? "drop-target" : ""}`} key={project.id} onDragOver={(event) => allowProjectDrop(event, project.id)} onDragLeave={leaveProjectDrop} onDrop={(event) => dropIntoProject(event, project.id)}><button className="project-nav-row" aria-label={`Open project ${project.name}`} title={project.description || project.name} onClick={() => showProject(project.id)}><Folder size={15} /><span>{project.name}</span><small>{projectCount(project.id)}</small></button><ObjectMenu label={`Options for project ${project.name}`} className="project-menu-trigger" actions={[
          { id: "open", label: "Open", group: "inspect", run: () => showProject(project.id) },
          { id: "edit", label: "Edit project…", group: "manage", run: () => setProjectForm({ id: project.id, name: project.name, description: project.description, overlay_enabled: project.overlay_enabled, default_pack: projectPackKey(project.default_pack), assignItemId: null }) },
          { id: "delete", label: "Delete project", group: "remove", disabled: busy, reason: "An operation is in progress", description: "Move its objects to Ungrouped; keep files", run: () => setDeletingProject(project) },
        ]} /></div>)}
        <button className={`project-nav-row ${projectsActive && selectedProjectId === "ungrouped" ? "active" : ""} ${dropTargetId === "ungrouped" ? "drop-target" : ""}`} aria-label="Ungrouped" onClick={() => showProject("ungrouped")} onDragOver={(event) => allowProjectDrop(event, null)} onDragLeave={leaveProjectDrop} onDrop={(event) => dropIntoProject(event, null)}><FolderOpen size={15} /><span>Ungrouped</span><small>{ungroupedCount}</small></button>
      </section>
      <div className="sidebar-bottom"><button className={section === "settings" ? "selected" : ""} onClick={() => { setSection("settings"); setSelectedId(null); setDraftConversationId(null); }}><Settings2 size={18} /> Settings</button><p className="sidebar-version" title={`EvidenceForge Studio ${__STUDIO_VERSION__} · Build ${__STUDIO_BUILD__}`}>Version {__STUDIO_VERSION__}</p></div>
    </aside>
    <main className={`main-area ${showLibrary && ((item && workspaceTarget === "conversations") || draftConversationId) ? "chat-main" : ""}`}>
      <header className="topbar"><div className="topbar-title">{item || draftConversationId ? <><button className="back-link" onClick={() => { setSelectedId(null); setDraftConversationId(null); }}><ArrowLeft size={16} /> {sectionTitles[section]}</button><span className="breadcrumb-slash">/</span>{item && workspaceTarget === "conversations"
        // In a conversation, the title is the way back to its workspace (the first link leaves it).
        ? <><button className="breadcrumb-link" title="Back to workspace" onClick={() => setWorkspaceTarget("overview")}>{artifactTitle(item)}</button><span className="breadcrumb-slash">/</span><strong>Author</strong></>
        : <strong>{item ? artifactTitle(item) : draftConversation ? draftTitle(draftConversation) : "New draft"}</strong>}</> : <><h1 className="topbar-heading">{sectionTitles[section]}</h1>{showLibrary && projectName && <><span className="breadcrumb-slash">/</span><span className="topbar-project">{projectName}</span></>}</>}</div><div className="topbar-actions"><button className="icon-button" title="Open command menu (⌘K / Ctrl+K)" aria-label="Open command menu" onClick={() => { setCommandOpen(true); setCommandQuery(""); setCommandIndex(0); }}><Search size={17} /></button>{pageActions}<CodexStatusIndicator health={codexHealth} api={api} activeTurns={snapshot.conversations.filter((chat) => chat.active).length} reconnecting={reconnecting} canReconnect={studio.liveState === "connected"} onReconnect={reconnectCodex} onError={setNotice} /></div></header>

      <RuntimeCleanupNotice report={snapshot.runtime_cleanup} />
      <LinuxSandboxNotice notice={snapshot.linux_sandbox_notice} onError={setNotice} />
      <PublisherSetup key={snapshot.settings.workspace} workspace={snapshot.settings.workspace} status={snapshot.publisher_status} api={api} onSaved={studio.reload} notice hidden={section === "settings"} />
      {showLibrary && !item && !draftConversationId && <div className="page library-page">
        {selectedProject?.description && <p className="library-context">{selectedProject.description}</p>}
        <LibraryToolbar search={search} onSearch={setSearch} searchLabel={`Search ${sectionTitles[section].toLowerCase()}`} placeholder={section === "packs" ? "Search name, author, version, or YAML…" : "Search scenarios…"}
          filters={<LibraryFilters label={section === "packs" ? "Filter packs" : "Filter scenarios"} facets={section === "packs" ? packFacets : []} toggles={libraryToggles} onReset={resetLibraryFilters} />}
          views={<ViewsMenu sort={scenarioSort} onSort={setScenarioSort} options={section === "packs" ? packSortOptions : scenarioSortOptions} views={savedViews.map((view) => ({ name: view.name, detail: savedViewDetail(view) }))} onApply={(name) => { const view = savedViews.find((entry) => entry.name === name); if (view) applySavedView(view); }} onManage={() => setShowViews(true)} />}
          count={familyCount(library) + drafts.length} noun={section === "packs" ? ["pack", "packs"] : ["scenario", "scenarios"]}>
          {libraryFeedback.error && <div className="library-refresh-feedback"><RequestFeedback {...libraryFeedback} label="Refreshing library…" previousLabel="The previous library contents remain visible." /></div>}
        </LibraryToolbar>
        {library.length + drafts.length ? section === "packs" ? <PackLibrary expandedFamilies={expandedGroups} onToggleFamily={toggleFamily} collapsedGroups={collapsedLibraryGroups} onToggleGroup={toggleLibraryGroup} onProperties={(entry) => setPropertiesTarget({ id: entry.id, section: "general" })} artifactGroups={snapshot.artifact_groups} sort={scenarioSort} onSort={setScenarioSort} dropTargetId={dropTargetId} onProjectDragOver={allowProjectDrop} onProjectDragLeave={leaveProjectDrop} onProjectDrop={dropIntoProject} items={library} drafts={drafts} projects={snapshot.projects} busy={busy} onOpen={openItem} onOpenDraft={(draft) => setDraftConversationId(draft.id)} onClone={(entry) => void beginPackClone(entry)} onExport={(entry) => void exportPack(entry)} onHide={(entry) => void setItemHidden(entry, !entry.hidden)} onMove={(entry, projectId) => void assignProject(entry, projectId)} onMoveDraft={(draft, projectId) => void assignDraftProject(draft, projectId)} onNewProject={(entry) => setProjectForm({ id: null, name: "", description: "", assignItemId: entry.id })} onDelete={setDeletingPack} onDeleteDraft={setDeletingConversation} onDragStart={beginScenarioDrag} onDraftDragStart={(event, draft) => { event.dataTransfer.effectAllowed = "move"; event.dataTransfer.setData("application/x-evidenceforge-draft", draft.id); event.dataTransfer.setData("text/plain", draftTitle(draft)); draggedScenario.current = draft.id; }} onDragEnd={endScenarioDrag} /> : <ScenarioLibrary expandedFamilies={expandedGroups} onToggleFamily={toggleFamily} collapsedGroups={collapsedLibraryGroups} onToggleGroup={toggleLibraryGroup} onProperties={(entry) => setPropertiesTarget({ id: entry.id, section: "general" })} dropTargetId={dropTargetId} onProjectDragOver={allowProjectDrop} onProjectDragLeave={leaveProjectDrop} onProjectDrop={dropIntoProject} items={library} drafts={drafts} snapshot={snapshot} api={api} sort={scenarioSort} onSort={setScenarioSort} onOpen={openItem} onOpenDraft={(draft) => setDraftConversationId(draft.id)} onClone={beginScenarioClone} onExport={openExport} onUnavailableExport={() => showNotice("Generate a run before exporting its bundle.")} onDelete={setDeletingScenario} onHide={(entry) => void setItemHidden(entry, !entry.hidden)} onMove={(entry, projectId) => void assignProject(entry, projectId)} onMoveDraft={(draft, projectId) => void assignDraftProject(draft, projectId)} onNewProject={(entry) => setProjectForm({ id: null, name: "", description: "", assignItemId: entry.id })} onRenameDraft={(draft) => { setRenamingDraft(draft); setDraftName(draftTitle(draft)); }} onDeleteDraft={setDeletingConversation} onDragStart={beginScenarioDrag} onDraftDragStart={(event, draft) => { event.dataTransfer.effectAllowed = "move"; event.dataTransfer.setData("application/x-evidenceforge-draft", draft.id); event.dataTransfer.setData("text/plain", draftTitle(draft)); draggedScenario.current = draft.id; }} onDragEnd={endScenarioDrag} />
          : <EmptyState tall icon={<FolderOpen size={30} />} title={search ? "No matches" : selectedProject ? `No ${section} in this project` : "Nothing here yet"}>{search ? "Try another search." : selectedProject ? `Drag ${section} onto ${selectedProject.name} in the sidebar, or use their project menu.` : section === "packs" ? "Import or create a pack to describe an industry or organization." : "Add or import a scenario to start building your library."}</EmptyState>}
      </div>}

      {showLibrary && !item && draftConversation && <div className="draft-page"><div className="draft-banner"><div><span className="eyebrow">AUTHORING DRAFT</span>{draftConversation.draft_kind === "scenario" ? <ArtifactTitle key={draftConversation.id} name={draftConversation.draft_name || "New scenario"} displayName={draftConversation.draft_display_name} api={api} source={{ context: { kind: "scenario", name: draftConversation.draft_name || "new-scenario" } }} onSave={saveDraftDisplayName} disabled={draftConversation.active} /> : <strong>{draftConversation.draft_kind === "industry_pack" ? "New industry pack" : "New organization pack"}</strong>}{draftConversation.draft_path ? <div className="path-with-copy draft-target"><span className="path-value" title={draftConversation.draft_path}>Target: {shortPath(draftConversation.draft_path)}</span><CopyPathButton path={draftConversation.draft_path} label="Copy draft path" onError={setNotice} /></div> : <span>The authored file will appear in this library.</span>}</div><DraftObjectMenu draft={draftConversation} projects={snapshot.projects} onOpen={() => setDraftConversationId(draftConversation.id)} onRename={draftConversation.draft_kind === "scenario" ? () => { setRenamingDraft(draftConversation); setDraftName(draftTitle(draftConversation)); } : undefined} onMove={(id) => void assignDraftProject(draftConversation, id)} onDelete={() => setDeletingConversation(draftConversation)} /></div><ChatView followupMode={snapshot.settings.chat_followup_mode || "queue"} item={{ name: draftConversation.draft_kind === "scenario" ? "New scenario" : "New pack", kind: draftConversation.draft_kind || "scenario" }} conversation={draftConversation} codexHealth={codexHealth} api={api} subscribeEvents={studio.subscribeEvents} initialDraft={fixDraft?.conversationId === draftConversation.id ? fixDraft.text : undefined} onDraftSubmitted={(id) => setFixDraft((current) => current?.conversationId === id ? null : current)} onRenamed={studio.reload} onError={setNotice} /></div>}

      {showLibrary && item && snapshot.missing_sources?.includes(item.id) && <MissingScenarioSource key={item.id} item={item} conversations={conversations} jobs={itemJobs} api={api} onRecovered={async (recovered) => { await studio.reload(); openItem(recovered); }} onRemoved={async () => { await studio.reload(); setSelectedId(null); }} onRuns={() => setSection("jobs")} />}

      {showLibrary && item && !snapshot.missing_sources?.includes(item.id) && <ScenarioWorkspace onProperties={(section = "general") => setPropertiesTarget({ id: item.id, section })} key={item.id} item={item} snapshot={snapshot} conversations={conversations} selectedConversation={selectedConversation} target={workspaceTarget} jobs={itemJobs} api={api} codexHealth={codexHealth} busy={busy} validation={studio.validations[item.id] || snapshot.validations[item.id]?.result} validationActivity={validationActivities[`${item.workspace}:${item.id}`]} focusJobId={focusJobId} initialDraft={fixDraft?.conversationId === selectedConversation ? fixDraft.text : undefined} subscribeEvents={studio.subscribeEvents}
        onNavigate={(target, jobId) => { setWorkspaceTarget(target); if (jobId !== undefined) setFocusJobId(jobId); }}
        onOpenConversation={(chat) => { setSelectedConversation(chat.id); setWorkspaceTarget("conversations"); }}
        onCreateConversation={() => void createConversation()} onAskNetwork={(context) => createConversation(item, context)} onRenameConversation={(chat) => { setEditingConversation(chat); setEditingTitle(chat.title); }} onDeleteConversation={setDeletingConversation}
        onProjectChange={(id) => void assignProject(item, id)} onClone={() => item.kind === "scenario" ? beginScenarioClone(item) : void beginPackClone(item)} onExportPack={() => void exportPack(item)} onDeleteScenario={() => setDeletingScenario(item)} onDeletePack={() => setDeletingPack(item)} onHidden={() => void setItemHidden(item, !item.hidden)} onViewYaml={() => void viewYaml()} onImportPacks={() => setPackImportOpen(true)} onOpenPack={(entry) => { setSection("packs"); openItem(entry); }} onGenerate={startGeneration} onValidate={() => void validateItem()} onFix={() => void fixValidationInChat()} onPrepare={prepareEnvironmentChange} onPreparePacks={(text) => prepareScenarioPackChange(item.id, text)} onDraftSubmitted={(conversationId) => setFixDraft((current) => current?.conversationId === conversationId ? null : current)} onChanged={studio.reload} onOpenArtifact={async (path) => { const items = await api.request<CatalogItem[]>("/v1/items"); const found = items.find((entry) => entry.path === path); if (found) { setSection(found.kind === "scenario" ? "scenarios" : "packs"); openItem(found); } }} onError={setNotice} />}

      {section === "jobs" && <div className="page activity-page">
        <div className="library-toolbar"><ViewsMenu<"type" | "timeline"> heading="Layout" sort={activityView} onSort={setActivityView} options={["type", "timeline"]} labels={{ type: "Grouped by type", timeline: "Timeline" }} /><div className="segmented" role="group" aria-label="Show activity">{activityFilters.map(([id, label, count]) => <button key={id} type="button" aria-pressed={activityFilter === id} aria-label={`${label}${count ? ` (${count})` : ""}`} onClick={() => setActivityFilter(id)}>{label}{count ? <span className="tab-count" aria-hidden="true">{count}</span> : null}</button>)}</div></div>
        {activityChats.length > 0 && <section className="chat-activity surface" aria-label="Authoring activity"><div className="surface-heading"><h2>Authoring</h2></div>{activityChats.map((chat) => <div className="chat-activity-entry" key={chat.id}><button className="chat-activity-row" onClick={() => openActiveConversation(chat)}><span className={chat.needs_attention ? "attention-dot" : "active-pulse"} /><span><strong>{chat.title}</strong><small>{snapshot.items.find((entry) => entry.id === chat.item_id)?.name || "Draft"}</small></span><em>{chat.needs_attention ? "Needs input" : !codexHealthy ? "Connection uncertain" : "Working"}</em><ArrowUpRight size={16} /></button><ObjectMenu label={`Options for ${chat.title}`} actions={conversationActions(chat, openActiveConversation, (entry) => { setEditingConversation(entry); setEditingTitle(entry.title); }, setDeletingConversation)} /></div>)}</section>}
        {activityJobs.length ? <JobSections timeline={activityView === "timeline"} jobs={activityJobs} removedJobIds={snapshot.removed_job_ids || []} manageHistory nameFor={jobScenarioName} api={api} onError={setNotice} onChanged={studio.reload} /> : !activityChats.length && <EmptyState icon={<Activity size={28} />} title={snapshot.jobs.length || activityFilter !== "all" ? "Nothing here right now" : "No activity yet"}>{activityFilter === "all" ? "Start a generation from a scenario workspace." : "Choose All to see every generation, evaluation and authoring turn."}</EmptyState>}
      </div>}
      {section === "bundles" && <BundleLibrary snapshot={snapshot} api={api} onError={setNotice} onNotice={showNotice} onChanged={studio.reload} onOpenScenario={(entry) => { setSection("scenarios"); openItem(entry); }} />}
      {propertiesTarget && snapshot.items.find((entry) => entry.id === propertiesTarget.id) && <ArtifactPropertiesDialog key={`properties-${propertiesTarget.id}`} item={snapshot.items.find((entry) => entry.id === propertiesTarget.id)!} initialSection={propertiesTarget.section} snapshot={snapshot} api={api} onClose={() => setPropertiesTarget(null)} onChanged={studio.reload} onProjectChange={(projectId) => { const entry = snapshot.items.find((entry) => entry.id === propertiesTarget.id); if (entry) void assignProject(entry, projectId); }} onOpen={async (path) => { const entries = await api.request<CatalogItem[]>("/v1/items"); const found = entries.find((entry) => entry.path === path); if (found) { setSection(found.kind === "scenario" ? "scenarios" : "packs"); openItem(found); } }} />}
      {section === "settings" && <div className="page settings-page"><SettingsView settings={snapshot.settings} paths={snapshot.paths} runtimeCleanup={snapshot.runtime_cleanup} publisherStatus={snapshot.publisher_status} api={api} onSaved={studio.reload} onError={setNotice} onNotice={showNotice} /></div>}
      {sourceViewer && <BundleFileBrowser jobId={sourceViewer.itemId} files={sourceViewer.files} api={api} kind="items" onClose={() => setSourceViewer(null)} onError={setNotice} />}
      {newScenarioForm && <ImportDialog kind="scenario" initialProjectId={newScenarioForm.projectId} projects={snapshot.projects} api={api} creating={busy} onCreate={createDraft} onClose={() => setNewScenarioForm(null)} onImported={async (imported) => { await studio.reload(); setNewScenarioForm(null); if (imported) openItem(imported); showNotice("Scenario imported."); }} />}
      {newPackKind && <NewPackDialog kind={newPackKind} initialProjectId={selectedProjectId && selectedProjectId !== "ungrouped" ? selectedProjectId : ""} projects={snapshot.projects} api={api} onClose={() => setNewPackKind(null)} onCreated={packCreated} />}
      {packImportOpen && <ImportDialog kind="pack" api={api} projects={snapshot.projects} initialProjectId={selectedProjectId && selectedProjectId !== "ungrouped" ? selectedProjectId : ""} onClose={() => setPackImportOpen(false)} onImported={async () => { await studio.reload(); setPackImportOpen(false); showNotice("Pack import complete. Dependency checks refreshed."); }} />}
      {renamingDraft && <Modal title="Rename scenario" size="sm" onClose={() => setRenamingDraft(null)} onSubmit={() => void renameDraft()} actions={<><button type="button" className="button-quiet" onClick={() => setRenamingDraft(null)}>Cancel</button><button type="submit" className="button-primary" disabled={!!scenarioNameError(draftName)}>Save name</button></>}><label className="modal-field">Scenario Name<input autoFocus aria-label="Scenario Name" name="scenario-name" autoComplete="off" aria-invalid={!!draftName && !!scenarioNameError(draftName)} aria-describedby={draftName && scenarioNameError(draftName) ? "draft-name-error" : undefined} value={draftName} onChange={(event) => setDraftName(event.target.value)} /></label>{draftName && scenarioNameError(draftName) && <p id="draft-name-error" className="field-error" role="status">{scenarioNameError(draftName)}</p>}</Modal>}
      {commandOpen && <Modal title="Command menu" hideTitle dismissOnOutside size="md" className="command-modal" onClose={() => setCommandOpen(false)}><div className="command-search"><Search size={19} /><input autoFocus aria-label="Search commands" placeholder="Go to a scenario, project, or page…" value={commandQuery} onChange={(event) => { setCommandQuery(event.target.value); setCommandIndex(0); }} onKeyDown={(event) => { if (event.key === "ArrowDown") { event.preventDefault(); setCommandIndex((current) => Math.min(commands.length - 1, current + 1)); } else if (event.key === "ArrowUp") { event.preventDefault(); setCommandIndex((current) => Math.max(0, current - 1)); } else if (event.key === "Enter") { event.preventDefault(); runCommand(commandIndex); } }} /><kbd>ESC</kbd></div><div className="command-results" role="listbox" aria-label="Commands">{commands.length ? commands.map((command, index) => <button key={command.id} role="option" aria-selected={commandIndex === index} className={commandIndex === index ? "active" : ""} onMouseEnter={() => setCommandIndex(index)} onClick={() => runCommand(index)}><span>{command.label}</span><small>{command.detail}</small></button>) : <p>No matching commands.</p>}</div><div className="command-footer">↑ ↓ to select · Enter to open · Esc to close</div></Modal>}
      {showViews && showLibrary && !item && !draftConversationId && <Modal title="Saved views" description="Return to a library search, its filters, and expanded groups." className="saved-views-modal" onClose={() => setShowViews(false)} actions={<button type="button" className="button-quiet" aria-label="Close saved views" onClick={() => setShowViews(false)}>Done</button>}><div className="saved-views-list">{savedViews.length ? savedViews.map((view) => <div className="saved-view-row" key={view.name}><button className="saved-view-open" aria-label={`Apply saved view ${view.name}`} onClick={() => applySavedView(view)}><Bookmark size={16} /><span><strong>{view.name}</strong><small>{savedViewDetail(view)}</small></span></button><ObjectMenu label={`Options for saved view ${view.name}`} actions={[
  { id: "apply", label: "Apply view", group: "inspect", run: () => applySavedView(view) },
  { id: "delete", label: "Delete saved view", group: "remove", disabled: busy, reason: "An operation is in progress", run: () => setDeletingView(view) },
]} /></div>) : <p className="muted">No saved views for this library yet.</p>}</div><form className="saved-view-create" onSubmit={(event) => { event.preventDefault(); void saveCurrentView(); }}><label className="modal-field">Name for current view<input aria-label="Saved view name" maxLength={80} value={viewName} onChange={(event) => setViewName(event.target.value)} placeholder="For example, active investigations" /></label><button className="button-primary" type="submit" disabled={busy || !viewName.trim()}>Save view</button></form></Modal>}
      {notice && <div className={`toast toast-${notice.kind}`} role={notice.kind === "error" ? "alert" : "status"}><span>{notice.message}</span>{notice.action && <button className="button-quiet" onClick={() => { notice.action?.run(); dismissNotice(); }}>{notice.action.label}</button>}{closeFailed && <button className="button-quiet" onClick={() => void invoke("studio_exit")}>Force close</button>}<button className="icon-button" aria-label="Dismiss message" onClick={() => { dismissNotice(); setCloseFailed(false); }}><X size={16} /></button></div>}
      {exportItem && <Modal title={`Export ${artifactTitle(exportItem)}`} ariaLabel={isTauri() ? "Export scenario bundle" : "Download scenario bundle"} description="The ZIP holds the run’s logs, ground truth and resolved scenario, plus the current YAML and notes." busy={busy} onClose={() => setExportItem(null)} actions={<><button type="button" className="button-quiet" onClick={() => setExportItem(null)} disabled={busy}>Cancel</button><button type="button" className="button-primary" onClick={() => void downloadBundle()} disabled={busy}><Download size={16} /> {busy ? "Preparing ZIP…" : isTauri() ? "Export ZIP" : "Download ZIP"}</button></>}><label className="modal-field">Run<select aria-label={isTauri() ? "Run to export" : "Run to download"} value={exportRunId} onChange={(event) => setExportRunId(event.target.value)}>{completedRuns(exportItem).map((run) => <option key={run.id} value={run.id}>{formatTime(run.started_at || 0)} · {run.id.slice(0, 8)}</option>)}</select></label>{busy && isTauri() && <ExportStatus progress={exportProgress} api={api!} onError={(error) => setNotice(error)} />}</Modal>}
      {packSwitch && <PackPicker key={packSwitch.targetId} api={api} targetId={packSwitch.targetId}
        suggestion={packSwitch.reference} packs={snapshot.items.filter((entry) => entry.kind !== "scenario")}
        onClose={() => setPackSwitch(null)} onPrepare={(text) => prepareScenarioPackChange(packSwitch.targetId, text)}
        onApplied={async () => { await studio.reload(); showNotice("Updated the draft’s environment packs."); }}
      />}
      {cloningItem?.kind === "scenario" && <Modal title={`Duplicate ${artifactTitle(cloningItem)}`} ariaLabel="Duplicate scenario" description={cloningExample ? "Creates your own editable copy under your publisher settings. The example stays unchanged." : "Copies the authored files to the selected project. Conversations and runs stay with the original."} busy={busy} onClose={() => setCloningItem(null)} onSubmit={() => void cloneScenario()} actions={<><button type="button" className="button-quiet" onClick={() => setCloningItem(null)} disabled={busy}>Cancel</button><button type="submit" className="button-primary" disabled={busy || !!scenarioNameError(cloneName.trim())}>{busy ? "Duplicating…" : "Duplicate scenario"}</button></>}><label className="modal-field">Project<select aria-label="Duplicate destination project" value={cloneProjectId} disabled={busy} onChange={(event) => setCloneProjectId(event.target.value)}><option value="">Ungrouped</option>{snapshot.projects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}</select></label>{snapshot.projects.some((project) => project.id === cloneProjectId && project.default_pack) && <label className="project-pack-review"><input type="checkbox" checked={reviewClonePack} disabled={busy} onChange={(event) => setReviewClonePack(event.target.checked)} /> Review the project’s default pack after duplicating</label>}<label className="modal-field">New scenario name<input autoFocus aria-label="New scenario name" name="scenario-clone-name" autoComplete="off" value={cloneName} onChange={(event) => setCloneName(event.target.value)} /></label><p className="muted small">Use letters, digits, hyphens, or underscores.</p></Modal>}
      {cloningItem && cloningItem.kind !== "scenario" && <Modal title={`Duplicate ${artifactTitle(cloningItem)}`} ariaLabel="Duplicate pack" description="Creates a validated, editable pack in this workspace under your publisher namespace." busy={busy} onClose={() => setCloningItem(null)} onSubmit={() => void clonePack()} actions={<><button type="button" className="button-quiet" onClick={() => setCloningItem(null)} disabled={busy}>Cancel</button><button type="submit" className="button-primary" disabled={busy || !clonePublisherStatus || !!packNameError(cloneName.trim()) || !/^\d+\.\d+\.\d+$/.test(cloneVersion.trim()) || (!clonePublisherStatus.configured && (!/^[a-z0-9][a-z0-9-]*$/.test(clonePublisher.trim()) || !clonePublisherDisplay.trim()))}>{busy ? "Duplicating…" : "Duplicate pack"}</button></>}><label className="modal-field">Pack name<input autoFocus aria-label="Pack name" name="pack-clone-name" autoComplete="off" value={cloneName} onChange={(event) => setCloneName(event.target.value)} /></label><label className="modal-field">Pack version<input aria-label="Pack version" name="pack-clone-version" autoComplete="off" value={cloneVersion} onChange={(event) => setCloneVersion(event.target.value)} /></label>{clonePublisherStatus === null ? <p className="muted">Checking publisher identity…</p> : clonePublisherStatus.configured ? <p className="muted">Publisher: {clonePublisherStatus.publisher_display_name} ({clonePublisherStatus.publisher}, {clonePublisherStatus.scope} scope)</p> : <><p className="muted">Pack copies need a publisher identity. This will be saved for this workspace.</p><label className="modal-field">Publisher ID<input aria-label="Publisher ID" name="pack-publisher-id" autoComplete="off" value={clonePublisher} onChange={(event) => setClonePublisher(event.target.value)} /></label><label className="modal-field">Publisher display name<input aria-label="Publisher display name" name="pack-publisher-display-name" autoComplete="off" value={clonePublisherDisplay} onChange={(event) => setClonePublisherDisplay(event.target.value)} /></label></>}</Modal>}
      {projectForm && <Modal title={projectForm.id ? "Edit project" : "New project"} description="Projects group scenarios and packs in this workspace. Their files stay where they are." busy={busy} onClose={() => setProjectForm(null)} onSubmit={() => void saveProject()} actions={<><button type="button" className="button-quiet" onClick={() => setProjectForm(null)}>Cancel</button><button type="submit" className="button-primary" disabled={busy || !projectForm.name.trim()}>{busy ? "Saving…" : projectForm.id ? "Save project" : "Create project"}</button></>}><label className="modal-field">Project Name<input autoFocus aria-label="Project Name" name="project-name" autoComplete="off" maxLength={80} value={projectForm.name} onChange={(event) => setProjectForm({ ...projectForm, name: event.target.value })} /></label><label className="modal-field">Description<textarea aria-label="Project description" maxLength={240} rows={3} value={projectForm.description} onChange={(event) => setProjectForm({ ...projectForm, description: event.target.value })} /></label><label className="modal-field configuration-toggle" title="Applies this project’s configuration directory after workspace defaults to every assigned scenario. Existing runs keep their captured inputs."><span><input type="checkbox" checked={projectForm.overlay_enabled || false} onChange={(event) => setProjectForm({ ...projectForm, overlay_enabled: event.target.checked })} /> Use project configuration</span><small>Shared by this project’s scenarios. Existing runs keep their captured inputs.</small></label><ProjectPackField value={projectForm.default_pack || ""} items={snapshot.items} onChange={(value) => setProjectForm({ ...projectForm, default_pack: value })} />{projectForm.assignItemId && <p className="muted">The selected item will be added to this project.</p>}</Modal>}
      {configurationMove && <ConfirmModal title={`Move ${configurationMove.entry.name}?`} danger={false} confirmLabel="Move scenario" description="This changes the project configuration used for validation, forecasts and future generations. Existing runs keep their captured inputs." onCancel={() => setConfigurationMove(null)} onConfirm={() => assignProject(configurationMove.entry, configurationMove.projectId, true)}><p>{snapshot?.projects.find((project) => project.id === configurationMove.entry.project_id)?.name || "Ungrouped"} → {snapshot?.projects.find((project) => project.id === configurationMove.projectId)?.name || "Ungrouped"}</p></ConfirmModal>}
      {assetTarget && <Modal title={`Assets · ${artifactTitle(assetTarget.item)}`} description="Inspect and edit this exact pack with its version and revision safeguards." size="xl" className="asset-dialog" dismissOnOutside onClose={() => setAssetTarget(null)} actions={<button type="button" className="button-quiet" onClick={() => setAssetTarget(null)}>Close assets</button>}><AssetBrowser item={assetTarget.item} api={api} initialAdding={assetTarget.add} onChanged={async () => { setPackReviews((current) => { const next = { ...current }; delete next[assetTarget.item.id]; return next; }); await studio.reload(); }} /></Modal>}
      {forecastTarget && <Modal title="Generation forecast" description="Estimates for the current scenario and generation settings." size="lg" className="run-forecast-dialog" dismissOnOutside onClose={() => setForecastTarget(null)} onCloseAutoFocus={(event) => { event.preventDefault(); forecastOrigin.current?.focus(); }} actions={<><button type="button" className="button-quiet" onClick={() => setForecastTarget(null)}>Close</button><button type="button" className="button-primary" disabled={busy || snapshot.starter_drafts?.includes(forecastTarget.id) || snapshot.dependencies?.[forecastTarget.id]?.ready === false} onClick={() => { const target = forecastTarget; setForecastTarget(null); void startGeneration(target); }}>Generate</button></>}><ResourceForecastPanel item={forecastTarget} snapshot={snapshot} api={api} onError={setNotice} onChanged={studio.reload} /></Modal>}
      {removingRegistration && <RemovalConfirmation title="Remove from Studio?" label="Remove from Studio" busy={busy} onCancel={() => setRemovingRegistration(null)} onConfirm={async () => { setBusy(true); try { await api.request(`/v1/scenarios/${removingRegistration.id}/registration`, "DELETE"); if (selectedId === removingRegistration.id) { setSelectedId(null); setSelectedConversation(null); } await studio.reload(); setRemovingRegistration(null); } catch (error) { setNotice(String(error)); } finally { setBusy(false); } }}><p>This removes the stale registration. Authored files, generated bundles and Codex threads are kept. Saved conversations will no longer appear under this entry.</p></RemovalConfirmation>}
      {deletingView && <RemovalConfirmation title="Delete saved view?" label="Delete saved view" onCancel={() => setDeletingView(null)} busy={busy} onConfirm={async () => { if (await deleteSavedView(deletingView)) setDeletingView(null); }}><p>Delete <strong>{deletingView.name}</strong>? Its saved search and filters will be removed. Scenarios, packs and files are kept.</p></RemovalConfirmation>}
      {deletingScenario && api && <DeleteScenarioDialog item={deletingScenario} api={api} onClose={() => setDeletingScenario(null)} onDeleted={async () => { if (selectedId === deletingScenario.id) { setSelectedId(null); setSelectedConversation(null); setWorkspaceTarget("overview"); } setDeletingScenario(null); await studio.reload(); showNotice("Scenario permanently deleted."); }} /> }
      {deletingPack && api && <DeletePackDialog item={deletingPack} api={api} onClose={() => setDeletingPack(null)} onDeleted={async () => { if (selectedId === deletingPack.id) { setSelectedId(null); setSelectedConversation(null); setWorkspaceTarget("overview"); } setDeletingPack(null); await studio.reload(); showNotice("Pack permanently deleted."); }} />}
      {deletingProject && <ConfirmModal title={`Delete ${deletingProject.name}?`} ariaLabel="Delete project" confirmLabel="Delete project" busy={busy} onCancel={() => setDeletingProject(null)} onConfirm={() => deleteProject()}><p>Its scenarios and packs move to Ungrouped. Their files, conversations and runs stay available.</p>{deletingProject.overlay_enabled && <p>Its shared configuration stops applying to future work. Configuration files are kept.</p>}</ConfirmModal>}
      {editingConversation && <Modal title="Rename conversation" size="sm" onClose={() => setEditingConversation(null)} onSubmit={() => void renameConversation()} actions={<><button type="button" className="button-quiet" onClick={() => setEditingConversation(null)}>Cancel</button><button type="submit" className="button-primary" disabled={!editingTitle.trim()}>Save name</button></>}><label className="modal-field">Name<input autoFocus aria-label="Conversation name" maxLength={80} value={editingTitle} onChange={(event) => setEditingTitle(event.target.value)} /></label></Modal>}
      {deletingConversation && <ConfirmModal title={deletingConversation.draft_kind ? "Remove draft from Studio?" : "Remove conversation from Studio?"} ariaLabel={deletingConversation.draft_kind ? "Remove draft" : "Remove conversation"} confirmLabel="Remove from Studio" busy={busy} confirmDisabled={deletingConversation.active} onCancel={() => setDeletingConversation(null)} onConfirm={() => deleteConversation()}><p><strong>{deletingConversation.title}</strong> will be removed from Studio. Its Codex thread and any authored files remain available.</p></ConfirmModal>}
      {closeProblem && <Modal title={closeProblem.type === "waiting" ? "Waiting for checkpoints" : closeProblem.type === "confirm_delete" ? "Delete incomplete bundles?" : "These jobs cannot checkpoint"} ariaLabel="Close EvidenceForge Studio" variant={closeProblem.type === "confirm_delete" ? "confirm" : "form"} danger={closeProblem.type === "confirm_delete"} onClose={cancelClose} actions={<><button type="button" className="button-quiet" onClick={cancelClose}>Cancel close</button>{closeProblem.type === "confirm_delete" && <button type="button" className="button-danger" onClick={() => void submitClose({ confirm_delete: true })}>Delete and close</button>}{closeProblem.type === "checkpoint_disabled" && <button type="button" className="button-primary" disabled={closeProblem.jobIds.some((id) => !closeChoices[id])} onClick={() => void submitClose({ generation_exceptions: closeChoices })}>Apply and close</button>}</>}>{closeProblem.type === "checkpoint_disabled" && <><p>Choose what happens to each checkpoint-disabled generation before closing.</p>{closeProblem.jobIds.map((id) => <label className="close-choice" key={id}><span>{snapshot.jobs.find((job) => job.id === id)?.scenario || id}</span><select aria-label={`Close action for ${id}`} value={closeChoices[id] || ""} onChange={(event) => setCloseChoices({ ...closeChoices, [id]: event.target.value as "continue" | "stop" })}><option value="">Choose an action</option><option value="continue">Continue this job</option><option value="stop">Stop and preserve files</option></select></label>)}</>}{closeProblem.type === "confirm_delete" && <p>Incomplete app-created bundles will be removed after their jobs stop. Completed and imported bundles are kept.</p>}{closeProblem.type === "waiting" && <><p>{closeProblem.jobIds.length} active generations are reaching a safe checkpoint.</p>{closeProblem.failures?.map((failure) => <p className="error-text" key={failure.id}>{failure.detail}</p>)}</>}</Modal>}
    </main>
  </div></JobActionContext.Provider></CatalogActionContext.Provider></Tooltip.Provider>;
}

declare global { interface Window { __TAURI_INTERNALS__?: object } }
export default App;
