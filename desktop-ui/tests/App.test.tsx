import { workspaceConversations } from "../src/workspaceConversations";
import "@testing-library/jest-dom/vitest";
import { act, cleanup, createEvent, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { invoke } from "@tauri-apps/api/core";
import { openPath } from "@tauri-apps/plugin-opener";
import App from "../src/App";
import { StudioApi, StudioApiError, StudioSnapshot } from "../src/api";
import type { EnvironmentReport, ValidationResult } from "../src/api";
import { ScorecardPanel } from "../src/ScorecardPanel";
import { JobCard } from "../src/components";
import { BundleFileBrowser } from "../src/BundleFileBrowser";
import { chronologicalJobs } from "../src/jobOrder";
import { scenarioStates } from "../src/ScenarioStates";
import { useStudio } from "../src/useStudio";

const workspace = "/tmp/EvidenceForge";
const upgradeNotification = vi.hoisted(() => ({ message: null as string | null, clear: vi.fn() }));
const snapshot: StudioSnapshot = {
  seq: 12,
  settings: {
    workspace,
    recent_workspaces: [],
    output_parents: {},
    max_concurrent_generations: 2,
    checkpoint_hours: 24,
    search_match_limit: 5,
    quit: {
      action: "continue", continue_queued_generations: true,
      continue_evaluations: "continue", pause_close_timing: "handoff",
      pause_evaluations: "finish", kill_incomplete_bundles: "preserve",
      authoring_turns: "stop",
    },
    skill_install_scope: "global", skill_install_agent: "all",
    codex_path: null, eforge_path: null,
  },
  paths: { config: "/tmp/config", data: "/tmp/data", state: "/tmp/state", cache: "/tmp/cache", logs: "/tmp/logs" },
  codex_health: { state: "connected", detail: "Codex is responding" },
  projects: [],
  folders: [],
  views: [],
  items: [
    { id: "alpha", workspace, kind: "scenario", path: `${workspace}/scenarios/alpha/scenario.yaml`, name: "Alpha", description: "A first scenario", version: "2.0", modified_at: 1800000000, source_sha256: "sha-alpha", users: 3, systems: 4, events: 5, folder: null, project_id: null, hidden: false, imported: false },
    { id: "bravo", workspace, kind: "scenario", path: `${workspace}/scenarios/bravo/scenario.yaml`, name: "Bravo", description: "A second scenario", version: "2.0", modified_at: 1800000000, source_sha256: "sha-bravo", users: 2, systems: 2, events: 2, folder: null, project_id: null, hidden: false, imported: false },
  ],
  validations: {},
  conversations: [
    { id: "chat-1", workspace, item_id: "alpha", draft_kind: null, draft_path: null, draft_project_id: null, thread_id: "thread-1", title: "Initial design", model_id: null, reasoning_effort: null, active: false, needs_attention: false, connection_note: null, updated_at: 1800000000 },
    { id: "chat-2", workspace, item_id: "alpha", draft_kind: null, draft_path: null, draft_project_id: null, thread_id: "thread-2", title: "Revise timeline", model_id: null, reasoning_effort: null, active: false, needs_attention: false, connection_note: null, updated_at: 1799999900 },
  ],
  jobs: [
    { id: "job-1", kind: "generation", owned_output: true, status: "running", status_message: "", scenario: `${workspace}/scenarios/alpha/scenario.yaml`, output_root: `${workspace}/runs/alpha/one`, progress: { phase: "Generating", completed_hours: 2, total_hours: 8, warmup_hours: 0, storyline_event: 0, storyline_total: 0, detail: "Hour 2" } },
    { id: "job-2", kind: "generation", owned_output: true, status: "running", status_message: "", scenario: `${workspace}/scenarios/bravo/scenario.yaml`, output_root: `${workspace}/runs/bravo/two`, progress: { phase: "Generating", completed_hours: 6, total_hours: 8, warmup_hours: 0, storyline_event: 0, storyline_total: 0, detail: "Hour 6" } },
  ],
  imported_bundles: [],
};

vi.mock("../src/ArtifactLifecycle", () => ({ ArtifactLifecycle: ({ renderActions }: { renderActions?: (actions: []) => import("react").ReactNode }) => renderActions?.([]) || null }));
vi.mock("../src/useStudio", () => ({
  useStudio: (() => {
    const api = { bundleSizes: vi.fn(async () => ({ "job-1": 1536 })), libraryPreferences: vi.fn(async () => ({ remember_view: true })), saveLibraryView: vi.fn(async (_workspace: string, _kind: string, view: unknown) => view), download: vi.fn(async () => ({ status: "browser" })), readTextPreview: vi.fn(async () => ({ text: "preview", truncated: false, binary: false })), request: vi.fn(async (path: string, method?: string, body?: unknown) => {
      if (path.endsWith("/properties")) {
        const current = snapshot.items.find((item) => path === `/v1/items/${item.id}/properties`)!;
        return { ...current, digest: "captured-properties", schema_version: "3.0", lifecycle: { status: "draft", release_notes: "" }, dependencies: [], history: [], source_files: [current.path], findings: [], comparisons: [] };
      }
      if (path.endsWith("/lifecycle")) {
        const current = snapshot.items.find((item) => path === `/v1/items/${item.id}/lifecycle`);
        if (method === "POST") return { path: current?.path };
        return { digest: "captured-title", lifecycle: { status: "draft" } };
      }
      if (path.endsWith("/history")) return { thread: { turns: [] } };
      if (path === "/v1/codex/pending") return [];
      if (path === "/v1/codex/status") return { available: true, models: { data: [] }, skills: { data: [] } };
      if (path === "/v1/packs/publisher") return { configured: false, publisher: null, publisher_display_name: null, scope: null };
      if (path === "/v1/jobs/bundle-sizes") return { "job-1": 1536, "completed-run": 2 * 1024 ** 2 };
      if (path === "/v1/jobs/evaluation-1/scorecard") return {
        scenario_name: "Alpha", evaluated_at: "2026-09-30T16:00:00Z",
        overall_score: 89.4, acceptance_passed: true, total_records: 12345,
        source_counts: { zeek_conn: 12345 },
        pillars: [{ name: "Parseability", score: 94, sub_scores: [{ name: "Schema", score: 94, details: "Valid fields", skipped: false }] }],
        acceptance_criteria: [{ name: "Schema gate", threshold: 80, actual: 94, passed: true, level: "hard" }],
        flags: [],
      };
      if (path === "/v1/jobs/history/clear-finished") return { job_ids: snapshot.jobs.filter((job) => job.kind === (body as { kind: string }).kind && (["completed", "failed", "cancelled"].includes(job.status) || job.status === "stopped" && !job.can_resume)).map((job) => job.id) };
      if (path === "/v1/jobs/history/clear-completed") return { job_ids: snapshot.jobs.filter((job) => job.kind === (body as { kind: string }).kind && job.status === "completed").map((job) => job.id) };
      if (path === "/v1/settings" && method === "PUT") return body;
      return {};
    }) };
    const reload = vi.fn(async () => undefined);
    const subscribeEvents = () => () => undefined;
    return () => ({ api, snapshot, error: null, liveState: "connected", validations: {}, subscribeEvents, reload,
      upgradeNotice: upgradeNotification.message,
      clearUpgradeNotice: () => { upgradeNotification.message = null; upgradeNotification.clear(); },
    });
  })(),
}));
vi.mock("@tauri-apps/plugin-opener", () => ({ openPath: vi.fn(async () => undefined) }));
vi.mock("@tauri-apps/api/core", () => ({
  isTauri: () => Boolean(window.__TAURI_INTERNALS__),
  invoke: vi.fn(async () => undefined),
}));
vi.mock("@tauri-apps/api/window", () => {
  const current = {
    closeHandler: null as null | ((event: { preventDefault: () => void }) => Promise<void>),
    destroy: vi.fn(async () => undefined),
    onCloseRequested: vi.fn(async (handler: (event: { preventDefault: () => void }) => Promise<void>) => {
      current.closeHandler = handler;
      return () => undefined;
    }),
  };
  return { getCurrentWindow: () => current };
});

afterEach(() => { cleanup(); vi.clearAllMocks(); vi.unstubAllGlobals(); upgradeNotification.message = null; vi.useRealTimers(); });

async function expandLibraryGroups(selector = ".scenario-group") {
  for (const group of document.querySelectorAll<HTMLDetailsElement>(selector)) {
    if (!group.open) await userEvent.setup().click(group.querySelector("summary")!);
  }
}

/** Pick a library ordering from the Views menu. */
async function chooseSort(user: ReturnType<typeof userEvent.setup>, label: "Name A–Z" | "Recently updated" | "Group by project" | "Group by publisher" | "Group by scenario" | "Newest first") {
  await user.click(screen.getByRole("button", { name: "Views" }));
  await user.click(await screen.findByRole("menuitemradio", { name: label }));
}

/** Pick an Activity layout from its Views menu. */
async function chooseActivityLayout(user: ReturnType<typeof userEvent.setup>, label: "Grouped by type" | "Timeline") {
  await user.click(screen.getByRole("button", { name: "Views" }));
  await user.click(await screen.findByRole("menuitemradio", { name: label }));
}

/** The ordering currently checked in the Views menu. */
async function currentSort(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("button", { name: "Views" }));
  const checked = screen.getAllByRole("menuitemradio").find((entry) => entry.getAttribute("aria-checked") === "true")?.textContent;
  await user.keyboard("{Escape}");
  return checked;
}

/** Open the saved-views dialog from the Views menu. */
async function manageViews(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("button", { name: "Views" }));
  await user.click(await screen.findByRole("menuitem", { name: "Save or manage views…" }));
  return screen.getByRole("dialog", { name: "Saved views" });
}

/** Toggle a checkbox inside a library Filter popover, then close it. */
async function toggleFilter(user: ReturnType<typeof userEvent.setup>, filters: string, option: RegExp) {
  await user.click(screen.getByRole("button", { name: filters }));
  await user.click(await screen.findByRole("checkbox", { name: option }));
  await user.keyboard("{Escape}");
}

/**
 * A workspace section's disclosure toggle. Section titles are verbs, so the toggle can share its
 * accessible name with the section's own action (Validate); only the toggle carries aria-expanded.
 */
function sectionToggle(name: string) {
  const toggle = screen.getByRole("region", { name, exact: true }).querySelector<HTMLButtonElement>(":scope > header > .workspace-section-toggle");
  expect(toggle).toHaveAccessibleName(name);
  return toggle!;
}

/** The one action button in a section that shares the section toggle's verb. */
function sectionAction(section: HTMLElement, name: string) {
  const actions = within(section).getAllByRole("button", { name, exact: true }).filter((button) => !button.hasAttribute("aria-expanded"));
  expect(actions).toHaveLength(1);
  return actions[0];
}

/** Validation findings start folded by severity; open one group so its findings are visible. */
async function openFindingGroup(user: ReturnType<typeof userEvent.setup>, scope: HTMLElement, severity: "error" | "warning" | "info") {
  const group = scope.querySelector<HTMLDetailsElement>(`details.finding-group-${severity}`);
  expect(group).not.toBeNull();
  expect(group).not.toHaveAttribute("open");
  await user.click(group!.querySelector("summary")!);
  expect(group).toHaveAttribute("open");
}

async function renderExpandedApp() {
  const view = render(<App />);
  await act(async () => {});
  await expandLibraryGroups();
  return view;
}

test("the library refreshes from the command menu and quietly when Studio regains focus", async () => {
  const request = vi.mocked(useStudio().api!.request);
  const original = request.getMockImplementation()!;
  let finish!: (value: object) => void;
  let fail!: (error: Error) => void;
  request.mockImplementation((...args: Parameters<StudioApi["request"]>) => args[0] === "/v1/library/refresh"
    ? new Promise((resolve, reject) => { finish = resolve; fail = reject; }) : original(...args));
  const refreshes = () => request.mock.calls.filter(([path]) => path === "/v1/library/refresh").length;
  const now = Date.now();
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    expect(screen.queryByRole("button", { name: "Refresh library" })).toBeNull();
    const fromMenu = async () => { await user.keyboard("{Meta>}k{/Meta}"); await user.click(await screen.findByRole("option", { name: /Refresh library/ })); };
    await fromMenu();
    expect(screen.getByRole("button", { name: "Open scenario Alpha" })).toBeVisible();
    await act(async () => finish({}));
    expect(screen.getByText("Library refreshed.")).toBeVisible();
    await fromMenu();
    await act(async () => fail(new Error("Cannot scan workspace")));
    expect(screen.getByText("The previous library contents remain visible.")).toBeVisible();
    expect(screen.getByRole("button", { name: "Open scenario Alpha" })).toBeVisible();
    const before = refreshes();
    act(() => { window.dispatchEvent(new Event("focus")); });
    expect(refreshes()).toBe(before);
    vi.spyOn(Date, "now").mockReturnValue(now + 60_000);
    act(() => { window.dispatchEvent(new Event("focus")); });
    expect(refreshes()).toBe(before + 1);
    await act(async () => finish({}));
  } finally { vi.mocked(Date.now).mockRestore?.(); request.mockImplementation(original); }
});

test("an artifact has the same ordered actions and availability in its library and workspace", async () => {
  await renderExpandedApp();
  const user = userEvent.setup();
  const menuState = () => screen.getAllByRole("menuitem").map((entry) => ({
    name: entry.getAttribute("aria-label"), disabled: entry.hasAttribute("data-disabled"),
  }));
  await user.click(screen.getByRole("button", { name: "Options for Alpha" }));
  const libraryActions = menuState();
  expect(screen.getByRole("menuitem", { name: "Delete scenario…" })).toHaveTextContent("Finish or stop active work first");
  await user.keyboard("{Escape}");
  await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
  await user.click(screen.getByRole("button", { name: "Options for Alpha" }));
  expect(menuState()).toEqual(libraryActions);
  expect(screen.getByRole("menuitem", { name: "Delete scenario…" }).querySelector(".lucide-trash-2")).not.toBeNull();
});

test("upgrade completion uses the existing five-second notification and is consumed", async () => {
  vi.useFakeTimers();
  upgradeNotification.message = "Studio UI state upgraded successfully. Recovery backup: /private/recovery";
  const view = render(<App />);
  expect(screen.getByText(/Studio UI state upgraded successfully/).closest(".toast-info")).not.toBeNull();
  expect(upgradeNotification.clear).toHaveBeenCalledOnce();
  expect(view.container.querySelector("main > .upgrade-warning")).toBeNull();
  await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
  expect(screen.queryByText(/Studio UI state upgraded successfully/)).toBeNull();
  view.rerender(<App />);
  expect(screen.queryByText(/Studio UI state upgraded successfully/)).toBeNull();
});


test("path controls copy the complete path even when the label is shortened", async () => {
  const writeText = vi.fn(async (_value: string) => undefined);
  const user = userEvent.setup();
  const clipboard = Object.getOwnPropertyDescriptor(navigator, "clipboard");
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  try {
    const { container } = await renderExpandedApp();
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    await user.click(screen.getByRole("button", { name: "Options for Alpha" }));
    await user.click(await screen.findByRole("menuitem", { name: "Properties…" }));
    await user.click(await screen.findByRole("button", { name: "Technical details" }));
    await user.click(await screen.findByRole("button", { name: "Copy scenario path" }));
    expect(writeText).toHaveBeenCalledWith(snapshot.items[0].path);
    expect(screen.getByRole("button", { name: "Path copied" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Close properties" }));

    await user.click(screen.getByRole("button", { name: "Generate & Evaluate", exact: true }));
    await user.click(container.querySelector("#workspace-run-job-1 .run-open")!);
    await user.click(screen.getByRole("tab", { name: "Run Details" }));
    await user.click(screen.getByText("Technical details", { selector: ".run-technical summary" }));
    await user.click(screen.getByRole("button", { name: "Copy bundle path" }));
    expect(writeText).toHaveBeenCalledWith(snapshot.jobs[0].output_root);
  } finally {
    if (clipboard) Object.defineProperty(navigator, "clipboard", clipboard);
    else Reflect.deleteProperty(navigator, "clipboard");
  }
});

test("operation icons distinguish current, warning, and stale results", () => {
  const complete = {
    ...snapshot,
    validations: {
      alpha: { source_sha256: "sha-alpha", completed_at: 1800000000,
        result: { exit_code: 0, error: "", report: { severity_counts: { error: 0, warning: 2 } } } },
    },
    jobs: [
      { id: "gen", kind: "generation" as const, status: "completed", status_message: "", scenario: snapshot.items[0].path, source_sha256: "sha-alpha", output_root: "/tmp/run", started_at: 1800000001 },
      { id: "eval", kind: "evaluation" as const, status: "completed", status_message: "", generation_id: "gen", output_root: "/tmp/run", created_at: 1800000002, scorecard: { overall_score: 92, acceptance_passed: true } },
    ],
  };
  expect(scenarioStates(snapshot.items[0], complete).map((state) => state.state)).toEqual(["warning", "success", "success"]);
  expect(scenarioStates({ ...snapshot.items[0], source_sha256: "edited" }, complete).map((state) => state.state)).toEqual(["stale", "stale", "stale"]);
});

test("a saved evaluation scorecard stays visible on the scenario and run", async () => {
  const originalJobs = snapshot.jobs;
  snapshot.jobs = [
    { ...originalJobs[0], status: "completed" },
    { id: "evaluation-1", kind: "evaluation", status: "completed", status_message: "", generation_id: "job-1", output_root: originalJobs[0].output_root, created_at: 1800000050,
      scorecard: { overall_score: 89.4, acceptance_passed: true, total_records: 12345, evaluated_at: "2026-09-30T16:00:00Z" } },
  ];
  try {
    const { container } = await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    expect(await screen.findByText(/Passed · 89\.4\/100/)).toBeTruthy();
    expect(screen.getByText(/12,345 records/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Generate & Evaluate", exact: true }));
    const row = container.querySelector("#workspace-run-job-1")!;
    await user.click(row.querySelector(".run-open")!);
    const panel = await screen.findByRole("region", { name: "Saved scorecard" });
    expect(panel).toBeVisible();
    expect(panel.querySelector("details > summary")).toHaveTextContent("Records by source");
    expect(screen.getByText("Parseability")).toBeVisible();
    await user.click(screen.getByText("Other recorded checks"));
    expect(screen.getByText("Schema gate")).toBeVisible();
    await user.click(screen.getByText("Records by source"));
    expect(screen.getByText("Zeek · conn")).toHaveAttribute("title", "zeek_conn");
    expect(screen.getByRole("button", { name: "Generate & Evaluate", exact: true })).toBeVisible();
    expect(row.querySelector(".run-open")).toHaveAttribute("aria-expanded", "true");
    await user.click(row.querySelector(".run-open")!);
    expect(screen.queryByRole("region", { name: "Saved scorecard" })).toBeNull();
    await user.click(row.querySelector(".run-open")!);
    expect(await screen.findByRole("region", { name: "Saved scorecard" })).toBeVisible();
  } finally {
    snapshot.jobs = originalJobs;
  }
});

test("library rows show one labeled status without a redundant service label", async () => {
  await renderExpandedApp();
  const card = screen.getByRole("button", { name: "Open scenario Alpha" }).closest(".scenario-row");
  expect(card).not.toBeNull();
  expect(card?.querySelectorAll(".status-pill")).toHaveLength(1);
  expect(card?.querySelector(".state-icon")).toBeNull();
  expect(card?.querySelector(".card-footer")).toBeNull();
  await userEvent.setup().click(within(card as HTMLElement).getByRole("button", { name: "Options for Alpha" }));
  expect(screen.getByRole("menuitem", { name: "Export bundle…" })).toBeVisible();
  expect(screen.queryByText("Local service")).toBeNull();
});

test("a scenario can be cloned from its library menu with a new name", async () => {
  const user = userEvent.setup();
  const request = vi.mocked(useStudio().api!.request);
  const originalItems = snapshot.items;
  try {
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Options for Alpha" }));
    await user.click(screen.getByRole("menuitem", { name: "Duplicate…" }));
    expect(screen.getByRole("dialog", { name: "Duplicate scenario" })).toBeTruthy();
    const clone = { ...snapshot.items[0], id: "alpha-copy", name: "Alpha-copy", path: `${workspace}/scenarios/Alpha-copy/scenario.yaml` };
    snapshot.items = [...originalItems, clone];
    request.mockResolvedValueOnce(clone);
    await user.clear(screen.getByRole("textbox", { name: "New scenario name" }));
    await user.type(screen.getByRole("textbox", { name: "New scenario name" }), "Alpha-copy");
    await user.click(screen.getByRole("button", { name: "Duplicate scenario" }));
    await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/scenarios/alpha/clone", "POST", { name: "Alpha-copy", project_id: null }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Duplicate scenario" })).toBeNull());
    expect(screen.getByRole("heading", { name: "Alpha-copy" })).toBeTruthy();
  } finally {
    snapshot.items = originalItems;
  }
});

test("official example duplicates default to Ungrouped and submit the chosen project", async () => {
  const user = userEvent.setup();
  const request = vi.mocked(useStudio().api!.request);
  const originalItems = snapshot.items;
  const originalSources = snapshot.example_sources;
  const originalProjects = snapshot.projects;
  try {
    snapshot.example_sources = ["alpha"];
    snapshot.projects = [{ id: "mine", workspace, name: "My exercises", description: "", updated_at: 0 }];
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Options for Alpha" }));
    await user.click(screen.getByRole("menuitem", { name: "Duplicate…" }));
    const select = screen.getByRole("combobox", { name: "Duplicate destination project" });
    expect(select).toHaveValue("");
    await user.selectOptions(select, "mine");
    const clone = { ...originalItems[0], id: "example-copy", name: "Alpha-copy", project_id: "mine" };
    snapshot.items = [...originalItems, clone];
    request.mockResolvedValueOnce(clone);
    await user.click(screen.getByRole("button", { name: "Duplicate scenario" }));
    await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/scenarios/alpha/clone", "POST", { name: "Alpha-copy", project_id: "mine" }));
  } finally {
    snapshot.items = originalItems; snapshot.example_sources = originalSources; snapshot.projects = originalProjects;
  }
});

test("a pack clone requests a workspace publisher when one is not configured", async () => {
  const user = userEvent.setup();
  const request = vi.mocked(useStudio().api!.request);
  const originalItems = snapshot.items;
  const pack = {
    ...originalItems[0], id: "pack-1", kind: "industry_pack" as const,
    name: "finance", version: "1.0.0", path: `${workspace}/packs/industry/finance/pack.yaml`,
  };
  const clone = { ...pack, id: "pack-2", name: "finance-copy", path: `${workspace}/packs/industry/finance-copy/pack.yaml` };
  snapshot.items = [...originalItems, pack];
  try {
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Packs" }));
    await expandLibraryGroups(".pack-group");
    await user.click(screen.getByRole("button", { name: "Options for finance 1.0.0" }));
    await user.click(screen.getByRole("menuitem", { name: "Duplicate…" }));
    await waitFor(() => expect(screen.getByRole("textbox", { name: "Publisher ID" })).toBeTruthy());
    expect(screen.getByRole("textbox", { name: "Pack version" })).toHaveProperty("value", "1.0.0");
    await user.type(screen.getByRole("textbox", { name: "Publisher ID" }), "local-team");
    await user.type(screen.getByRole("textbox", { name: "Publisher display name" }), "Local Team");
    snapshot.items = [...originalItems, pack, clone];
    request.mockResolvedValueOnce(clone);
    await user.click(screen.getByRole("button", { name: "Duplicate pack" }));
    await waitFor(() => expect(request).toHaveBeenCalledWith(
      "/v1/packs/pack-1/clone", "POST",
      { name: "finance-copy", version: "1.0.0", publisher: "local-team", publisher_display_name: "Local Team" },
      190000,
    ));
    await waitFor(() => expect(screen.getByRole("heading", { name: "finance-copy" })).toBeTruthy());
  } finally {
    snapshot.items = originalItems;
  }
});

test("projects filter scenarios and accept row drops, with Ungrouped as a destination", async () => {
  const originalProjects = snapshot.projects;
  const originalItems = snapshot.items;
  snapshot.projects = [{ id: "project-1", workspace, name: "Casework", description: "Training cases", updated_at: 1 }];
  snapshot.items = [{ ...originalItems[0], project_id: "project-1" }, originalItems[1]];
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Open project Casework" }));
    expect(screen.getByText("Training cases")).toBeTruthy();
    expect(screen.getByText("Alpha", { selector: ".scenario-row-title strong" })).toBeTruthy();
    expect(screen.queryByText("Bravo", { selector: ".scenario-row-title strong" })).toBeNull();

    await user.click(screen.getByRole("button", { name: "All scenarios" }));
    const bravo = screen.getByText("Bravo", { selector: ".scenario-row-title strong" }).closest(".scenario-row");
    const target = screen.getByRole("button", { name: "Open project Casework" }).closest(".project-nav-entry");
    const transfer = { effectAllowed: "", dropEffect: "", setData: vi.fn(), getData: vi.fn(() => "bravo") };
    fireEvent.dragStart(bravo?.querySelector(".scenario-drag-handle") as HTMLElement, { dataTransfer: transfer });
    expect(transfer.setData).toHaveBeenCalledWith("application/x-evidenceforge-scenario", "bravo");
    fireEvent.dragOver(target as HTMLElement, { dataTransfer: transfer });
    expect(target?.classList.contains("drop-target")).toBe(true);
    fireEvent.drop(target as HTMLElement, { dataTransfer: transfer });
    await waitFor(() => expect(useStudio().api?.request).toHaveBeenCalledWith(
      "/v1/items/bravo", "PATCH", { project_id: "project-1" },
    ));

    const alpha = screen.getByText("Alpha", { selector: ".scenario-row-title strong" }).closest(".scenario-row");
    transfer.getData = vi.fn(() => "alpha");
    fireEvent.dragStart(alpha?.querySelector(".scenario-drag-handle") as HTMLElement, { dataTransfer: transfer });
    fireEvent.dragOver(screen.getByRole("button", { name: "Ungrouped" }), { dataTransfer: transfer });
    fireEvent.drop(screen.getByRole("button", { name: "Ungrouped" }), { dataTransfer: transfer });
    await waitFor(() => expect(useStudio().api?.request).toHaveBeenCalledWith(
      "/v1/items/alpha", "PATCH", { project_id: null },
    ));
  } finally {
    snapshot.projects = originalProjects;
    snapshot.items = originalItems;
  }
});

test("project creation is available in the project rail", async () => {
  await renderExpandedApp();
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "New project" }));
  const dialog = screen.getByRole("dialog", { name: "New project" });
  await user.type(within(dialog).getByRole("textbox", { name: "Project Name" }), "FOR668");
  await user.type(within(dialog).getByRole("textbox", { name: "Project description" }), "Autumn exercise");
  vi.mocked(useStudio().api!.request).mockResolvedValueOnce({ id: "new-project", workspace, name: "FOR668", description: "Autumn exercise", updated_at: 1 });
  await user.click(within(dialog).getByRole("button", { name: "Create project" }));
  await waitFor(() => expect(useStudio().api?.request).toHaveBeenCalledWith(
    "/v1/projects", "POST", { name: "FOR668", description: "Autumn exercise" },
  ));
});

test("a new project can choose a released default pack for new scenarios", async () => {
  const originalItems = snapshot.items;
  snapshot.items = [...originalItems, { ...originalItems[0], id: "org-pack", kind: "organization_pack", name: "acme", display_name: "Acme Corp", version: "2.1.0", publisher: "talos", publisher_display_name: "Talos" }, { ...originalItems[0], id: "org-draft", kind: "organization_pack", name: "acme", display_name: "Acme Corp", version: "", publisher: "" }];
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "New project" }));
    const dialog = screen.getByRole("dialog", { name: "New project" });
    await user.type(within(dialog).getByRole("textbox", { name: "Project Name" }), "Acme");
    const field = within(dialog).getByRole("combobox", { name: "Default pack for new scenarios" });
    // Only released packs qualify; the unpublished draft is not offered.
    expect(within(field).getAllByRole("option").map((option) => option.textContent)).toEqual(["None", "Acme Corp 2.1.0 · Talos"]);
    await user.selectOptions(field, "Acme Corp 2.1.0 · Talos");
    vi.mocked(useStudio().api!.request).mockResolvedValueOnce({ id: "acme", workspace, name: "Acme", description: "", updated_at: 1 });
    await user.click(within(dialog).getByRole("button", { name: "Create project" }));
    await waitFor(() => expect(useStudio().api?.request).toHaveBeenCalledWith("/v1/projects", "POST", {
      name: "Acme", description: "", default_pack: { kind: "organization", publisher: "talos", name: "acme", version: "2.1.0" },
    }));
  } finally {
    snapshot.items = originalItems;
  }
});

test("editing a project shows its default pack and clearing it sends null", async () => {
  const originalProjects = snapshot.projects;
  snapshot.projects = [{ id: "acme", workspace, name: "Acme", description: "", updated_at: 1, overlay_enabled: false, default_pack: { kind: "industry", publisher: "talos", name: "finance", version: "1.0.0" } }];
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Options for project Acme" }));
    await user.click(await screen.findByRole("menuitem", { name: "Edit project…" }));
    const dialog = screen.getByRole("dialog", { name: "Edit project" });
    const field = within(dialog).getByRole("combobox", { name: "Default pack for new scenarios" });
    // A saved default stays visible even when that release is not in the library.
    expect(field).toHaveDisplayValue("talos/finance 1.0.0 (not in library)");
    await user.selectOptions(field, "None");
    vi.mocked(useStudio().api!.request).mockResolvedValueOnce({ id: "acme", workspace, name: "Acme", description: "", updated_at: 2 });
    await user.click(within(dialog).getByRole("button", { name: "Save project" }));
    await waitFor(() => expect(useStudio().api?.request).toHaveBeenCalledWith("/v1/projects/acme", "PATCH", {
      name: "Acme", description: "", overlay_enabled: false, default_pack: null,
    }));
  } finally {
    snapshot.projects = originalProjects;
  }
});

test("a move into configured projects waits for confirmation and supports Escape", async () => {
  const originalProjects = snapshot.projects;
  snapshot.projects = [{ id: "clinic", workspace, name: "Clinic", description: "", updated_at: 1, overlay_enabled: true }];
  try {
    const user = userEvent.setup();
    const request = vi.mocked(useStudio().api!.request);
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Options for Alpha" }));
    await user.click(screen.getByRole("menuitem", { name: "Move to project" }));
    await user.click(await screen.findByRole("menuitem", { name: "Clinic" }));
    const dialog = screen.getByRole("dialog", { name: "Move Alpha?" });
    expect(within(dialog).getByText(/Existing runs keep their captured inputs/)).toBeTruthy();
    expect(request.mock.calls.some(([path]) => path === "/v1/items/alpha")).toBe(false);
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Move Alpha?" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Options for Alpha" }));
    await user.click(screen.getByRole("menuitem", { name: "Move to project" }));
    await user.click(await screen.findByRole("menuitem", { name: "Clinic" }));
    await user.click(screen.getByRole("button", { name: "Move scenario" }));
    await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/items/alpha", "PATCH", { project_id: "clinic", confirm_configuration_change: true }));
    expect(screen.queryByRole("dialog", { name: "Move Alpha?" })).toBeNull();
  } finally { snapshot.projects = originalProjects; }
});

test("library search includes indexed scenario YAML content", async () => {
  vi.mocked(useStudio().api!.request).mockResolvedValueOnce([snapshot.items[1]]);
  await renderExpandedApp();
  await userEvent.setup().type(screen.getByRole("textbox", { name: "Search scenarios" }), "yaml:rare-host");
  await waitFor(() => expect(useStudio().api?.request).toHaveBeenCalledWith(
    "/v1/items?kind=scenario&search=yaml%3Arare-host",
  ));
  await waitFor(() => expect(screen.getByText("Bravo", { selector: ".scenario-row-title strong" })).toBeTruthy());
  expect(screen.queryByText("Alpha", { selector: ".scenario-row-title strong" })).toBeNull();
});

test("hidden items can be revealed and unhidden from the library", async () => {
  const originalItems = snapshot.items;
  snapshot.items = [originalItems[0], { ...originalItems[1], hidden: true }];
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    expect(screen.queryByText("Bravo", { selector: ".scenario-row-title strong" })).toBeNull();
    await toggleFilter(user, "Filter scenarios", /Include hidden scenarios \(1\)/);
    expect(screen.getByText("Bravo", { selector: ".scenario-row-title strong" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Options for Bravo" }));
    await user.click(screen.getByRole("menuitem", { name: "Show in library" }));
    await waitFor(() => expect(useStudio().api?.request).toHaveBeenCalledWith(
      "/v1/items/bravo", "PATCH", { hidden: false },
    ));
  } finally {
    snapshot.items = originalItems;
  }
});

test("saved views store and restore library search and filters", async () => {
  const originalViews = snapshot.views;
  const originalItems = snapshot.items;
  snapshot.items = [originalItems[0], { ...originalItems[1], hidden: true }];
  snapshot.views = [{ name: "Ungrouped review", kind: "scenario", search: "Alpha", folder: null,
    project_id: null, ungrouped: true, show_hidden: true }];
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Views" }));
    await user.click(await screen.findByRole("menuitem", { name: "Apply saved view Ungrouped review" }));
    expect((screen.getByRole("textbox", { name: "Search scenarios" }) as HTMLInputElement).value).toBe("Alpha");
    await user.click(screen.getByRole("button", { name: "Filter scenarios" }));
    expect(screen.getByRole("checkbox", { name: /Include hidden scenarios/ })).toBeChecked();
    await user.keyboard("{Escape}");
    expect(screen.getByRole("button", { name: "Ungrouped" }).className).toContain("active");
    const reopened = await manageViews(user);
    await user.type(within(reopened).getByRole("textbox", { name: "Saved view name" }), "Review set");
    await user.click(within(reopened).getByRole("button", { name: "Save view" }));
    await waitFor(() => expect(useStudio().api?.request).toHaveBeenCalledWith(
      "/v1/views", "POST", { name: "Review set", kind: "scenario", search: "Alpha", folder: null,
        project_id: null, ungrouped: true, show_hidden: true, sort: "name", expanded_groups: [] },
    ));
    await user.click(within(reopened).getByRole("button", { name: "Options for saved view Ungrouped review" }));
    await user.click(screen.getByRole("menuitem", { name: "Delete saved view" }));
    expect(useStudio().api?.request).not.toHaveBeenCalledWith("/v1/views/Ungrouped%20review", "DELETE");
    await user.click(within(screen.getByRole("dialog", { name: "Delete saved view?" })).getByRole("button", { name: "Delete saved view" }));
    await waitFor(() => expect(useStudio().api?.request).toHaveBeenCalledWith(
      "/v1/views/Ungrouped%20review", "DELETE",
    ));
  } finally {
    snapshot.views = originalViews;
    snapshot.items = originalItems;
  }
});

test("packs use shared projects, author filters, and saved views instead of folders", async () => {
  const originalItems = snapshot.items;
  const originalProjects = snapshot.projects;
  const originalViews = snapshot.views;
  snapshot.projects = [{ id: "project", workspace, name: "Training", description: "", updated_at: 1 }];
  snapshot.items = [{ ...originalItems[0], kind: "industry_pack", project_id: "project", publisher: "talos", publisher_display_name: "Talos", pack_source: "workspace" }, { ...originalItems[1], kind: "industry_pack", publisher: "official", publisher_display_name: "EvidenceForge", pack_source: "bundled" }];
  snapshot.views = [{ name: "Talos packs", kind: "packs", search: "", folder: null, project_id: "project", ungrouped: false, show_hidden: false, publisher: "talos", version: "", pack_source: "workspace", expanded_groups: ["industry_pack"] }];
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Packs" }));
    await expandLibraryGroups(".pack-group");
    expect(screen.queryByRole("button", { name: "Filter by folder" })).toBeNull();
    expect(screen.getByText("By Talos")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Views" }));
    await user.click(await screen.findByRole("menuitem", { name: "Apply saved view Talos packs" }));
    expect(screen.getByRole("button", { name: "Open Alpha 2.0" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Open Bravo 2.0" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Filter packs" }));
    expect((screen.getByRole("combobox", { name: "Pack author" }) as HTMLSelectElement).value).toBe("talos");
    expect((screen.getByRole("combobox", { name: "Pack location" }) as HTMLSelectElement).value).toBe("workspace");
    await user.click(screen.getByRole("button", { name: "Close filter packs" }));
    const dialog = await manageViews(user);
    await user.type(within(dialog).getByRole("textbox", { name: "Saved view name" }), "Training items");
    await user.click(within(dialog).getByRole("button", { name: "Save view" }));
    await waitFor(() => expect(useStudio().api?.request).toHaveBeenCalledWith(
      "/v1/views", "POST", { name: "Training items", kind: "packs", search: "", folder: null,
        project_id: "project", ungrouped: false, show_hidden: false, sort: "name", publisher: "talos", version: "", pack_source: "workspace", expanded_groups: ["industry_pack"] },
    ));
  } finally { snapshot.items = originalItems; snapshot.projects = originalProjects; snapshot.views = originalViews; }
});

test("pack rows can move through the project menu and drag into the shared rail", async () => {
  const originalItems = snapshot.items;
  const originalProjects = snapshot.projects;
  snapshot.projects = [{ id: "project", workspace, name: "Training", description: "", updated_at: 1 }];
  snapshot.items = [{ ...originalItems[0], kind: "industry_pack" }];
  try {
    const { container } = await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Packs" }));
    await expandLibraryGroups(".pack-group");
    await user.click(screen.getByRole("button", { name: "Options for Alpha 2.0" }));
    await user.click(screen.getByRole("menuitem", { name: "Move to project" }));
    await user.click(await screen.findByRole("menuitem", { name: "Training" }));
    expect(useStudio().api!.request).toHaveBeenCalledWith("/v1/items/alpha", "PATCH", { project_id: "project" });
    const data = new Map<string, string>();
    const transfer = { effectAllowed: "", dropEffect: "", types: ["application/x-evidenceforge-item"], setData: (key: string, value: string) => data.set(key, value), getData: (key: string) => data.get(key) || "" };
    fireEvent.dragStart(container.querySelector(".pack-row")!, { dataTransfer: transfer });
    const target = screen.getByRole("button", { name: "Open project Training" }).closest(".project-nav-entry")!;
    fireEvent.dragOver(target, { dataTransfer: transfer });
    expect(target.className).toContain("drop-target");
    fireEvent.drop(target, { dataTransfer: transfer });
    await waitFor(() => expect(vi.mocked(useStudio().api!.request).mock.calls.filter(([, method]) => method === "PATCH")).toHaveLength(2));
  } finally { snapshot.items = originalItems; snapshot.projects = originalProjects; }
});

test("command menu opens with the keyboard and navigates to a scenario", async () => {
  await renderExpandedApp();
  const user = userEvent.setup();
  await user.keyboard("{Control>}k{/Control}");
  const dialog = screen.getByRole("dialog", { name: "Command menu" });
  await user.type(within(dialog).getByRole("textbox", { name: "Search commands" }), "Bravo{Enter}");
  expect(screen.queryByRole("dialog", { name: "Command menu" })).toBeNull();
  expect(screen.getByRole("heading", { name: "Bravo" })).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Open command menu" }));
  expect(screen.getByRole("dialog", { name: "Command menu" })).toBeTruthy();
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("dialog", { name: "Command menu" })).toBeNull();
});

test("new scenario opens a persistent draft conversation that can be resumed", async () => {
  const originalConversations = snapshot.conversations;
  const originalItems = snapshot.items;
  const draft = {
    id: "draft-1", workspace, item_id: null, draft_kind: "scenario" as const,
    draft_path: `${workspace}/scenarios/studio-draft-1/scenario.yaml`,
    draft_project_id: null, draft_name: "Short-scenario", thread_id: null, title: "New conversation", model_id: null,
    reasoning_effort: null, active: false, needs_attention: false, connection_note: null,
    updated_at: 1800000100,
  };
  try {
    vi.mocked(useStudio().api!.request).mockImplementationOnce(async () => {
      snapshot.conversations = [draft, ...originalConversations];
      return draft;
    });
    const view = await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "New scenario" }));
    await user.type(screen.getByRole("textbox", { name: "Scenario Name" }), "Short-scenario");
    await user.click(screen.getByRole("button", { name: "Create scenario" }));
    await waitFor(() => expect(screen.getByRole("textbox", { name: "Message to Codex" })).toBeTruthy());
    expect(screen.getByText("Create a scenario")).toBeTruthy();
    expect(useStudio().api?.request).toHaveBeenCalledWith(
      "/v1/conversations", "POST", { draft_kind: "scenario", project_id: null, name: "Short-scenario" },
    );
    await user.click(within(screen.getByRole("navigation", { name: "Main navigation" })).getByRole("button", { name: "Scenarios" }));
    expect(screen.getByRole("button", { name: "Open scenario Short-scenario" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Open scenario Short-scenario" }));
    expect(screen.getByRole("textbox", { name: "Message to Codex" })).toBeTruthy();
    snapshot.items = [...originalItems, { ...originalItems[0], id: "authored-1", path: draft.draft_path, name: "New authored" }];
    snapshot.conversations = [{ ...draft, item_id: "authored-1", draft_kind: null, draft_project_id: null }, ...originalConversations];
    view.rerender(<App />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Back to workspace" })).toBeTruthy());
    // In a conversation the breadcrumb names the scenario as the way back, then the Author step.
    const topbar = document.querySelector<HTMLElement>(".topbar-title")!;
    expect(within(topbar).getByRole("button", { name: "New authored" })).toHaveAttribute("title", "Back to workspace");
    expect(within(topbar).getByText("Author", { selector: "strong" })).toBeTruthy();
  } finally {
    snapshot.conversations = originalConversations;
    snapshot.items = originalItems;
  }
});

test("scenario names show live errors and block invalid creation", async () => {
  await renderExpandedApp();
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "New scenario" }));
  const input = screen.getByRole("textbox", { name: "Scenario Name" });
  const create = screen.getByRole("button", { name: "Create scenario" });
  expect(create.hasAttribute("disabled")).toBe(true);
  await user.type(input, "A scenario!");
  expect(input.getAttribute("aria-invalid")).toBe("true");
  expect(screen.getByText("Use letters, numbers, hyphens, or underscores; no spaces.")).toBeTruthy();
  expect(create.hasAttribute("disabled")).toBe(true);
  await user.clear(input);
  await user.type(input, "A-scenario_2");
  expect(input.getAttribute("aria-invalid")).toBe("false");
  expect(screen.queryByText("Use letters, numbers, hyphens, or underscores; no spaces.")).toBeNull();
  expect(create.hasAttribute("disabled")).toBe(false);
});

test("scenario workspace combines run setup and exact-run scoring", async () => {
  const originalJobs = snapshot.jobs;
  snapshot.jobs = [{ ...originalJobs[0], status: "completed", started_at: 1800000010 }, originalJobs[1],
    { ...originalJobs[0], id: "older-alpha", status: "completed", started_at: 1800000000 }];
  try {
    const { container } = await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    await user.click(screen.getByRole("button", { name: "Generate & Evaluate", exact: true }));
    const runs = screen.getByRole("region", { name: "Generate & Evaluate", exact: true });
    expect(screen.queryByRole("textbox", { name: "Output parent folder" })).toBeNull();
    await user.click(within(runs).getByRole("button", { name: "Generate", exact: true }));
    expect(useStudio().api!.request).toHaveBeenCalledWith("/v1/jobs/generations", "POST", { scenario_id: "alpha" });
    const older = container.querySelector("#workspace-run-older-alpha") as HTMLElement;
    await user.click(older.querySelector(".run-open")!);
    await user.click(within(older).getByRole("button", { name: "Evaluate", exact: true }));
    expect(useStudio().api!.request).toHaveBeenCalledWith("/v1/jobs/evaluations", "POST", { generation_id: "older-alpha" });
    expect(screen.queryByRole("combobox", { name: "Generated run to evaluate" })).toBeNull();
    expect(screen.queryByText("Bravo")).toBeNull();
  } finally { snapshot.jobs = originalJobs; }
});


test("starter guidance disables generation and forecasts but preserves validation and the conversation", async () => {
  const previous = snapshot.starter_drafts;
  snapshot.starter_drafts = ["alpha"];
  try {
    const user = userEvent.setup();
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    expect(screen.getByRole("button", { name: "Author: Not started" })).toBeVisible();
    expect(screen.getAllByRole("button", { name: "Continue authoring" })).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Generate", exact: true })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Forecast · Awaiting authoring" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Validate scenario", exact: true })).toBeEnabled();
    await user.click(screen.getByRole("button", { name: "Continue authoring" }));
    expect(screen.getByRole("textbox", { name: "Message to Codex" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Rename conversation Initial design" })).toBeVisible();
  } finally { snapshot.starter_drafts = previous; }
});

test("the workspace forecast opens beside Generate without appearing before run rows", async () => {
  const user = userEvent.setup();
  const { container } = await renderExpandedApp();
  await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
  await user.click(screen.getByRole("button", { name: "Generate & Evaluate", exact: true }));
  expect(container.querySelector('[data-workspace-section="runs"] .workspace-section-body')?.firstElementChild).toHaveClass("scenario-runs");
  expect(screen.queryByRole("region", { name: "Generation resource forecast" })).toBeNull();
  await user.click(screen.getByRole("button", { name: /Forecast ·/ }));
  expect(screen.getByRole("dialog", { name: "Generation forecast" })).toBeVisible();
  expect(screen.getByRole("region", { name: "Generation resource forecast" })).toBeVisible();
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.getByRole("button", { name: /Forecast ·/ })).toHaveFocus();
});

test.each(["current", "older", "partial", "missing"])("Runs shows latest completed current data or a clickable forecast: %s", async (mode) => {
  const originalJobs = snapshot.jobs;
  const originalForecasts = snapshot.forecasts;
  const originalDependencies = snapshot.dependencies;
  const sizes = vi.mocked(useStudio().api!.bundleSizes);
  const originalSizes = sizes.getMockImplementation()!;
  const scenario = snapshot.items[0];
  const range = (bytes: number) => ({ lower_bytes: bytes / 2, expected_bytes: bytes, upper_bytes: bytes * 2 });
  snapshot.dependencies = { alpha: { ready: true, fingerprint: "deps", rows: [] } };
  snapshot.forecasts = { alpha: { source_sha256: scenario.source_sha256, dependency_fingerprint: "deps", input_fingerprint: "key", completed_at: 123,
    result: { available: true, destination: `${workspace}/runs`, checkpoint_hours: 24, forecast: {
      calibration_version: 5, calibration_label: "Test", memory: range(1024), final_output: range(2 * 1024 ** 2), disk: range(4 * 1024 ** 2), checkpoint_workspace: range(1024),
      snapshot: { total_memory_bytes: 1024, available_memory_bytes: 1024, free_swap_bytes: 0, free_disk_bytes: 1024 ** 3, disk_path: workspace }, pressures: [],
    } } } };
  snapshot.jobs = [{ ...originalJobs[0], id: "job-1", scenario: scenario.path, source_sha256: mode === "older" ? "older-version" : scenario.source_sha256, dependency_sha256: "deps", status: mode === "partial" ? "failed" : "completed", started_at: 100 }];
  sizes.mockImplementation(async () => ({ "job-1": mode === "missing" ? null : 3 * 1024 ** 2 }));
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    const button = await screen.findByRole("button", { name: mode === "current" ? "Latest · 3.0 MB" : "Forecast · ~2.0 MB" });
    expect(button).toHaveClass(mode === "current" ? "latest" : "forecast");
    await user.click(button);
    expect(screen.getByRole("dialog", { name: "Generation forecast" })).toBeVisible();
    expect(within(screen.getByRole("region", { name: "Generation resource forecast" })).getByText("2.0 MB")).toBeVisible();
    await user.keyboard("{Escape}");
    expect(button).toHaveFocus();
  } finally { snapshot.jobs = originalJobs; snapshot.forecasts = originalForecasts; snapshot.dependencies = originalDependencies; sizes.mockImplementation(originalSizes); }
});


test("Codex status dot explains a stalled connection and reconnects with active-turn warning", async () => {
  const user = userEvent.setup();
  const originalHealth = snapshot.codex_health;
  const originalConversations = snapshot.conversations;
  snapshot.codex_health = { state: "stalled", availability: "unavailable", detail: "Codex did not answer a health probe" };
  snapshot.conversations = [{ ...originalConversations[0], active: true }, originalConversations[1]];
  try {
    await renderExpandedApp();
    const dot = screen.getByRole("button", { name: /Codex connected, unavailable for work: Codex did not answer/ });
    expect(dot.querySelector(".codex-indicator-dot")).toBeTruthy();
    await user.hover(dot);
    expect(await screen.findByText("Codex did not answer a health probe")).toBeTruthy();
    await user.click(dot);
    const dialog = screen.getByRole("dialog", { name: "Codex status" });
    expect(within(dialog).getByText(/interrupt 1 active turn/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Reconnect" }));
    expect(useStudio().api?.request).toHaveBeenCalledWith(
      "/v1/codex/reconnect", "POST", { interrupt_active: true }, 30000,
    );
  } finally {
    snapshot.codex_health = originalHealth;
    snapshot.conversations = originalConversations;
  }
});

test("revalidation hides old findings and visibly completes even with identical results", async () => {
  const originalValidations = snapshot.validations;
  const result: ValidationResult = { exit_code: 2, error: "", report: { valid: false, issues: [
    { severity: "error", field_path: "environment.users.0", message: "Unknown host" },
  ] } };
  snapshot.validations = { alpha: { source_sha256: "sha-alpha", completed_at: 1800000000, result } };
  const request = vi.mocked(useStudio().api!.request);
  const originalRequest = request.getMockImplementation()!;
  let finish!: (result: ValidationResult) => void;
  const clock = vi.spyOn(Date, "now").mockReturnValue(1800000001000);
  request.mockImplementation((...args: Parameters<StudioApi["request"]>) => args[0] === "/v1/validate"
    ? new Promise<ValidationResult>((resolve) => { finish = resolve; }) : originalRequest(...args));
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    await user.click(sectionToggle("Validate"));
    const panel = screen.getByRole("region", { name: "Validate", exact: true });
    await openFindingGroup(user, panel, "error");
    expect(within(panel).getByText("Unknown host")).toBeVisible();
    for (const completedAt of [1800000001000, 1800000002000]) {
      clock.mockReturnValue(completedAt);
      const previousTime = panel.querySelector(".summary-context")!.textContent;
      await user.click(sectionAction(panel, "Validate scenario"));
      expect(request).toHaveBeenCalledWith("/v1/validate", "POST", { scenario_id: "alpha" }, 240000);
      expect(panel.parentElement).toHaveAttribute("aria-busy", "true");
      expect(panel.querySelector(".status")).toBeNull();
      expect(within(panel).getByText("Validating current scenario…")).toBeVisible();
      expect(within(panel).queryByText("Unknown host")).toBeNull();
      expect(within(panel).queryByRole("button", { name: "Fix in chat" })).toBeNull();
      expect(sectionAction(panel, "Validate scenario")).toBeDisabled();
      await act(async () => { finish(result); });
      expect(within(panel).queryByText("Validating current scenario…")).toBeNull();
      expect(panel.querySelector(".status")).toBeNull();
      await openFindingGroup(user, panel, "error");
      expect(within(panel).getByText("Unknown host")).toBeVisible();
      expect(within(panel).getByText("Needs changes · 1 error")).toBeVisible();
      expect(sectionAction(panel, "Validate scenario")).toBeEnabled();
      expect(panel.querySelector(".summary-context")!.textContent).not.toEqual(previousTime);
      expect(panel.parentElement).toHaveAttribute("aria-busy", "false");
    }
  } finally { request.mockImplementation(originalRequest); snapshot.validations = originalValidations; clock.mockRestore(); }
});

for (const failure of ["request", "cli"] as const) {
  test(`validation ${failure} failure shows its message and preserves previous findings`, async () => {
    const originalValidations = snapshot.validations;
    const previousResult: ValidationResult = { exit_code: 2, error: "", report: { valid: false, issues: [
      { severity: "error", field_path: "environment.systems.0.os", message: "Unsupported Mac target" },
    ] } };
    snapshot.validations = { alpha: { source_sha256: "sha-alpha", completed_at: 1800000000, result: previousResult } };
    const request = vi.mocked(useStudio().api!.request);
    const originalRequest = request.getMockImplementation()!;
    let finish!: (result: ValidationResult) => void;
    let reject!: (reason: Error) => void;
    const message = failure === "request" ? "Validation service disconnected" : "Validation timed out after 180 seconds";
    request.mockImplementation((...args: Parameters<StudioApi["request"]>) => args[0] === "/v1/validate"
      ? new Promise<ValidationResult>((resolve, fail) => { finish = resolve; reject = fail; }) : originalRequest(...args));
    try {
      await renderExpandedApp();
      const user = userEvent.setup();
      await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
      const panel = screen.getByRole("region", { name: "Validate", exact: true });
      await user.click(sectionAction(panel, "Validate scenario"));
      expect(within(panel).getByRole("status")).toHaveTextContent("Validating current scenario…");
      expect(within(panel).queryByText("Unsupported Mac target")).toBeNull();
      await act(async () => {
        if (failure === "request") reject(new Error(message));
        else {
          const failed: ValidationResult = { exit_code: -1, report: null, error: message };
          snapshot.validations = { alpha: { source_sha256: "sha-alpha", completed_at: 1800000001, result: failed } };
          finish(failed);
        }
      });
      expect(panel.parentElement).toHaveAttribute("aria-busy", "false");
      expect(within(panel).getByRole("alert")).toHaveTextContent(message);
      expect(within(panel).getByText("Previous validation results:")).toBeVisible();
      await openFindingGroup(user, panel, "error");
      expect(within(panel).getByText("Unsupported Mac target")).toBeVisible();
      expect(sectionAction(panel, "Validate scenario")).toBeEnabled();
      // A retry must immediately clear the failure display as well as the old findings.
      await user.click(sectionAction(panel, "Validate scenario"));
      expect(within(panel).queryByRole("alert")).toBeNull();
      expect(within(panel).queryByText("Unsupported Mac target")).toBeNull();
      await act(async () => { finish(previousResult); });
    } finally { request.mockImplementation(originalRequest); snapshot.validations = originalValidations; }
  });
}

test("validation findings open a new chat with a reviewable repair draft", async () => {
  const user = userEvent.setup();
  const originalValidations = snapshot.validations;
  const originalConversations = snapshot.conversations;
  const created = { ...originalConversations[0], id: "chat-fix", thread_id: null, title: "New conversation" };
  snapshot.validations = {
    alpha: { source_sha256: "sha-alpha", completed_at: 1800000000,
      result: { exit_code: 1, error: "", report: {
        valid: false, scenario: { name: "Alpha" }, issues: [
          { severity: "error", field_path: "environment.users.0", message: "Unknown host", suggestion: "Choose a declared host" },
        ],
      } } },
  };
  snapshot.conversations = [...originalConversations, created];
  const request = vi.mocked(useStudio().api!.request);
  request.mockResolvedValueOnce(created);
  try {
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    await user.click(sectionToggle("Validate"));
    await user.click(screen.getByRole("button", { name: "Fix in chat" }));
    expect(request).toHaveBeenCalledWith("/v1/conversations", "POST", { item_id: "alpha" });
    const draft = screen.getByRole("textbox", { name: "Message to Codex" }) as HTMLTextAreaElement;
    await waitFor(() => expect(draft.value).toContain("Unknown host"));
    expect(draft.value).toContain("environment.users.0");
    expect(draft.value).toContain("First rerun eforge validate --no-record");
    expect(request.mock.calls.some(([path]) => String(path).endsWith("/turns"))).toBe(false);
    await user.type(draft, "{enter}");
    await waitFor(() => expect(request).toHaveBeenCalledWith(
      "/v1/conversations/chat-fix/messages", "POST", expect.objectContaining({ text: expect.stringContaining("Unknown host") }),
    ));
    await user.click(screen.getByRole("button", { name: "Back to workspace" }));
    await user.click(screen.getByRole("button", { name: /^Author: / }));
    expect((screen.getByRole("textbox", { name: "Message to Codex" }) as HTMLTextAreaElement).value).toBe("");
  } finally {
    snapshot.validations = originalValidations;
    snapshot.conversations = originalConversations;
  }
});

test("Activity counts working chats separately from chats awaiting input", async () => {
  const user = userEvent.setup();
  const original = snapshot.conversations;
  snapshot.conversations = [
    { ...original[0], active: true, needs_attention: false },
    { ...original[1], active: true, needs_attention: true },
  ];
  try {
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: /^Activity/ }));
    const runningJobs = snapshot.jobs.filter((job) => ["running", "paused"].includes(job.status)).length;
    expect(screen.getByRole("button", { name: `Running (${runningJobs + 1})` })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Needs attention (1)" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Needs attention (1)" }));
    expect(screen.queryByRole("button", { name: /Initial design.*Alpha.*Working/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: "All" }));
    await user.click(screen.getByRole("button", { name: /Initial design.*Alpha.*Working/ }));
    expect(screen.getByRole("button", { name: "Back to workspace" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Open Initial design" })).toBeTruthy();
  } finally {
    snapshot.conversations = original;
  }
});

test("scenario workspace opens the correct persistent conversations", async () => {
  const user = userEvent.setup();
  await renderExpandedApp();
  await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
  await user.click(screen.getByRole("button", { name: "Continue", exact: true }));
  expect(screen.getAllByText("Initial design").length).toBeGreaterThan(0);
  await user.click(screen.getByRole("button", { name: "Open Revise timeline" }));
  expect(within(screen.getByRole("main")).getAllByText("Revise timeline").length).toBeGreaterThan(0);
  expect(screen.getByText("Alpha", { selector: ".chat-topline span" })).toBeTruthy();
});

test("conversation menu exposes rename and delete actions", async () => {
  const user = userEvent.setup();
  await renderExpandedApp();
  await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
  await user.click(screen.getByRole("button", { name: "Continue", exact: true }));
  await user.click(screen.getByRole("button", { name: "Options for Initial design" }));
  await user.click(screen.getByRole("menuitem", { name: "Rename…" }));
  const name = screen.getByRole("textbox", { name: "Conversation name" });
  await user.clear(name);
  await user.type(name, "Credential timeline");
  await user.click(screen.getByRole("button", { name: "Save name" }));
  expect(useStudio().api?.request).toHaveBeenCalledWith(
    "/v1/conversations/chat-1", "PATCH", { title: "Credential timeline" },
  );
  await user.click(screen.getByRole("button", { name: "Options for Initial design" }));
  await user.click(screen.getByRole("menuitem", { name: "Remove from Studio…" }));
  await user.click(screen.getByRole("button", { name: "Remove from Studio" }));
  expect(useStudio().api?.request).toHaveBeenCalledWith("/v1/conversations/chat-1", "DELETE");
});

test("bundle picker downloads the selected completed run", async () => {
  const user = userEvent.setup();
  const original = snapshot.jobs;
  snapshot.jobs = [
    ...original,
    { id: "run-1", kind: "generation", status: "completed", status_message: "", scenario: snapshot.items[0].path, source_sha256: "sha-alpha", output_root: "/tmp/run-one", started_at: 1800000001 },
    { id: "run-2", kind: "generation", status: "completed", status_message: "", scenario: snapshot.items[0].path, source_sha256: "sha-alpha", output_root: "/tmp/run-two", started_at: 1800000002 },
  ];
  try {
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Options for Alpha" }));
    await user.click(screen.getByRole("menuitem", { name: "Export bundle…" }));
    await user.selectOptions(screen.getByRole("combobox", { name: "Run to download" }), "run-1");
    await user.click(screen.getByRole("button", { name: "Download ZIP" }));
    await waitFor(() => expect(useStudio().api?.download).toHaveBeenCalledWith(
      "/v1/items/alpha/bundles/run-1.zip", "Alpha-run-1.zip", expect.any(Function),
    ));
  } finally {
    snapshot.jobs = original;
  }
});

test("generation capacity and checkpoint interval are editable in Jobs settings", async () => {
  const user = userEvent.setup();
  await renderExpandedApp();
  await user.click(screen.getByRole("button", { name: "Settings" }));
  await user.click(screen.getByRole("button", { name: "Jobs" }));
  const save = screen.getByRole("button", { name: "Save settings" }) as HTMLButtonElement;
  expect(save.disabled).toBe(true);
  const capacity = screen.getByRole("spinbutton", { name: "Concurrent generations" });
  await user.clear(capacity);
  await user.type(capacity, "3");
  const checkpoints = screen.getByRole("spinbutton", { name: "Hours between checkpoints" });
  await user.clear(checkpoints);
  await user.type(checkpoints, "6");
  expect(save.disabled).toBe(false);
  await user.click(save);
  expect(useStudio().api?.request).toHaveBeenCalledWith(
    "/v1/settings", "PUT", expect.objectContaining({ max_concurrent_generations: 3, checkpoint_hours: 6 }),
  );
  await waitFor(() => expect(save.disabled).toBe(true));
  expect(screen.getByRole("status").textContent).toBe("Settings saved");
});

test("browser preview explains native folder actions without a Tauri invoke error", async () => {
  const user = userEvent.setup();
  await renderExpandedApp();
  await user.click(screen.getByRole("button", { name: "Settings" }));
  await user.click(screen.getByRole("button", { name: "Open workspace folder" }));
  expect(screen.getByText(/Folder opening is available in the native app/)).toBeTruthy();
});

test("stopped run can regenerate, preview files, and confirm deletion", async () => {
  const user = userEvent.setup();
  const request = vi.fn(async (path: string) => path.endsWith("/files")
    ? { root: "/tmp/partial", files: [{ path: "partial.log", size: 42 }], truncated: false }
    : {});
  const download = vi.fn(async () => undefined);
  const readTextPreview = vi.fn(async () => ({ text: "partial output", truncated: false, binary: false }));
  const onChanged = vi.fn(async () => undefined);
  const job = { ...snapshot.jobs[0], status: "stopped", can_resume: false, output_root: "/tmp/partial" };
  const { container } = render(<JobCard job={job} api={{ request, download, readTextPreview } as unknown as StudioApi} onError={vi.fn()} onChanged={onChanged} />);
  await user.click(container.querySelector("summary")!);
  await user.click(screen.getByRole("button", { name: "View files" }));
  expect(screen.getByRole("dialog", { name: "Bundle files" })).toBeTruthy();
  await waitFor(() => expect(screen.getByText("partial output")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "partial.log42 B" }));
  expect(readTextPreview).toHaveBeenCalledWith(`/v1/jobs/${job.id}/files/partial.log`);
  await user.click(screen.getByRole("button", { name: "Download file" }));
  expect(download).toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Close bundle files" }));
  await user.click(screen.getByRole("button", { name: "Bundle options for job-1" }));
  await user.click(screen.getByRole("menuitem", { name: "Regenerate" }));
  expect(request).toHaveBeenCalledWith(`/v1/jobs/${job.id}/regenerate`, "POST");
  await user.click(screen.getByRole("button", { name: "Bundle options for job-1" }));
  await user.click(screen.getByRole("menuitem", { name: /Delete bundle/ }));
  const dialog = screen.getByRole("dialog", { name: "Delete this bundle?" });
  expect(dialog).toBeTruthy();
  await user.click(within(dialog).getByRole("button", { name: "Delete bundle" }));
  expect(request).toHaveBeenCalledWith(`/v1/jobs/${job.id}/incomplete-bundle`, "DELETE");
  expect(onChanged).toHaveBeenCalledTimes(2);
});

test("completed run exposes ZIP export and removes its bundle after confirmation", async () => {
  const user = userEvent.setup();
  const request = vi.fn(async () => ({}));
  const downloadBundle = vi.fn(async () => undefined);
  const onChanged = vi.fn(async () => undefined);
  const job = { ...snapshot.jobs[0], status: "completed", output_root: "/tmp/complete" };
  const { container } = render(<JobCard job={job} name="Alpha" api={{ request, downloadBundle } as unknown as StudioApi} onError={vi.fn()} onChanged={onChanged} />);
  await user.click(container.querySelector("summary")!);
  await user.click(screen.getByRole("button", { name: "Bundle options for job-1" }));
  await user.click(screen.getByRole("menuitem", { name: "Export bundle…" }));
  expect(downloadBundle).toHaveBeenCalledWith(job.id, "Alpha-job-1.zip", expect.any(Function));
  await user.click(screen.getByRole("button", { name: "Bundle options for job-1" }));
  await user.click(screen.getByRole("menuitem", { name: /Delete bundle/ }));
  await user.click(within(screen.getByRole("dialog", { name: "Delete this bundle?" })).getByRole("button", { name: "Delete bundle" }));
  expect(request).toHaveBeenCalledWith(`/v1/jobs/${job.id}/bundle`, "DELETE");
  expect(onChanged).toHaveBeenCalledTimes(1);
});

test("job center renders independent progress bars for simultaneous generations", async () => {
  const user = userEvent.setup();
  await renderExpandedApp();
  await user.click(screen.getByRole("button", { name: /^Activity/ }));
  const bars = screen.getAllByRole("progressbar");
  expect(bars).toHaveLength(2);
  expect(bars.map((bar) => bar.getAttribute("aria-valuenow"))).toEqual(["25", "75"]);
});

test("Activity lists generations and evaluations together newest-first under day headings", async () => {
  const originalJobs = snapshot.jobs;
  snapshot.jobs = [
    { ...originalJobs[1], submitted_at: 20, started_at: 20 },
    { ...originalJobs[0], submitted_at: 10, started_at: 50 },
    { id: "eval-1", kind: "evaluation", status: "completed", status_message: "", generation_id: "job-1", output_root: originalJobs[0].output_root, created_at: 30 },
  ];
  try {
    const { container } = await renderExpandedApp();
    await userEvent.setup().click(screen.getByRole("button", { name: /^Activity/ }));
    await chooseActivityLayout(userEvent.setup(), "Timeline");
    expect(container.querySelector("details.job-group")).toBeNull();
    expect(container.querySelectorAll(".job-timeline-heading").length).toBeGreaterThan(0);
    expect([...container.querySelectorAll(".job-timeline .job-row")].map((entry) => entry.id)).toEqual(["job-eval-1", `job-${originalJobs[1].id}`, "job-job-1"]);
    await userEvent.setup().click(container.querySelector("#job-eval-1 > summary")!);
    await userEvent.setup().click(screen.getByRole("button", { name: "Options for evaluation eval-1" }));
    await userEvent.setup().click(screen.getByRole("menuitem", { name: "Open generation" }));
    expect((container.querySelector("#job-job-1") as HTMLDetailsElement).open).toBe(true);
    expect(container.querySelector("#job-job-1")?.classList.contains("source-highlight")).toBe(true);
    await waitFor(() => expect(document.activeElement).toBe(container.querySelector("#job-job-1 > summary")));
  } finally {
    snapshot.jobs = originalJobs;
  }
});

test("legacy resumed jobs use their bundle creation time for stable order", () => {
  const first = { ...snapshot.jobs[0], id: "first", output_root: `${workspace}/runs/alpha/20260930-120000-1234abcd`, started_at: 1000 };
  const second = { ...snapshot.jobs[1], id: "second", output_root: `${workspace}/runs/bravo/20260930-130000-5678abcd`, started_at: 200 };
  expect(chronologicalJobs([second, first]).map((job) => job.id)).toEqual(["first", "second"]);
});

test("packs sort by name A–Z with one row per family whose versions expand newest-first", async () => {
  const original = snapshot.items;
  snapshot.items = [
    { ...original[0], id: "z", kind: "industry_pack", name: "Zebra", version: "9.0.0" },
    { ...original[0], id: "a2", kind: "industry_pack", publisher: "team", name: "Alpha", version: "1.2.0" },
    { ...original[0], id: "a10", kind: "industry_pack", publisher: "team", name: "Alpha", version: "1.10.0" },
    { ...original[0], id: "a20", kind: "industry_pack", publisher: "team", name: "Alpha", version: "2.0.0" },
  ];
  try {
    await renderExpandedApp();
    await userEvent.setup().click(screen.getByRole("button", { name: "Packs", exact: true }));
    await chooseSort(userEvent.setup(), "Name A–Z");
    expect(document.querySelectorAll(".library-group-heading")).toHaveLength(0);
    expect(screen.getAllByRole("button", { name: /^Open (Alpha|Zebra) / }).map((button) => button.getAttribute("aria-label"))).toEqual(["Open Alpha 2.0.0", "Open Zebra 9.0.0"]);
    await userEvent.setup().click(screen.getByRole("button", { name: "Show 2 other versions of Alpha" }));
    expect(screen.getAllByRole("button", { name: /^Open (Alpha|Zebra) / }).map((button) => button.getAttribute("aria-label"))).toEqual([
      "Open Alpha 2.0.0", "Open Alpha 1.10.0", "Open Alpha 1.2.0", "Open Zebra 9.0.0",
    ]);
  } finally { snapshot.items = original; }
});

test("bundle groups and their owned/imported rows are newest-first without moving resumed jobs", async () => {
  const originalJobs = snapshot.jobs;
  const originalImports = snapshot.imported_bundles;
  snapshot.jobs = [
    { ...originalJobs[0], submitted_at: 100, status: "completed" },
    { ...originalJobs[0], id: "older", submitted_at: 50, started_at: 5000, status: "completed" },
    { ...originalJobs[1], submitted_at: 200, status: "completed" },
  ];
  snapshot.imported_bundles = [{ id: "import", workspace, root: "/external/import", scenario_name: "Alpha", created_at: 150, size_bytes: 1024, manifest_sha256: "abc" }];
  try {
    const view = await renderExpandedApp();
    await userEvent.setup().click(screen.getByRole("button", { name: "Bundles", exact: true }));
    await chooseSort(userEvent.setup(), "Group by scenario");
    await expandLibraryGroups(".bundle-group");
    expect([...view.container.querySelectorAll(".bundle-group > summary strong")].map((entry) => entry.textContent)).toEqual(["Bravo", "Alpha"]);
    const alpha = view.container.querySelectorAll(".bundle-group")[1];
    expect([...alpha.querySelectorAll(".job-list > .job-row")].map((entry) => entry.id)).toEqual(["bundle-import", "job-job-1", "job-older"]);
    snapshot.jobs = snapshot.jobs.map((job) => ({ ...job, started_at: 9999 }));
    view.rerender(<App />);
    expect([...alpha.querySelectorAll(".job-list > .job-row")].map((entry) => entry.id)).toEqual(["bundle-import", "job-job-1", "job-older"]);
  } finally { snapshot.jobs = originalJobs; snapshot.imported_bundles = originalImports; }
});

for (const kind of ["industry_pack", "organization_pack"] as const) {
  test(`${kind} validation hides old findings while a new request runs`, async () => {
    const originalItems = snapshot.items;
    const originalGroups = snapshot.artifact_groups;
    const request = vi.mocked(useStudio().api!.request);
    const original = request.getMockImplementation()!;
    const pack = { ...originalItems[0], id: "refresh-pack", kind, name: "Sector", version: "Draft", pack_source: "workspace" as const };
    snapshot.items = [...originalItems, pack];
    snapshot.artifact_groups = { ...originalGroups, [pack.id]: { key: "sector-family", name: "Sector", publisher: "team", published_version: null } };
    let finish!: (value: object) => void;
    request.mockImplementation((...args: Parameters<StudioApi["request"]>) => {
      if (args[0] === `/v1/items/${pack.id}/lifecycle` && args[1] === "POST") return new Promise((resolve) => { finish = resolve; });
      if (args[0] === `/v1/packs/${pack.id}/review`) return Promise.resolve({ valid: true, reference: "team:industry:sector@draft", digest: "same-review", dependencies: [], exports: {} });
      return original(...args);
    });
    try {
      await renderExpandedApp();
      const user = userEvent.setup();
      await user.click(screen.getByRole("button", { name: "Packs", exact: true }));
      await expandLibraryGroups(".pack-group");
      await user.click(screen.getByRole("button", { name: "Open Sector Draft" }));
      const panel = screen.getByRole("region", { name: "Validate & Release" });
      await user.click(within(panel).getByRole("button", { name: "Validate & Release", exact: true }));
      await within(panel).findByText("Pack and locked dependencies passed validation.");
      await user.click(within(panel).getByRole("button", { name: "Validate pack", exact: true }));
      expect(within(panel).getByText("Validating pack and locked dependencies…")).toBeVisible();
      expect(within(panel).queryByText("Pack and locked dependencies passed validation.")).toBeNull();
      expect(within(panel).getByRole("button", { name: "Validate pack", exact: true })).toBeDisabled();
      await act(async () => finish({}));
      expect(within(panel).getByText("Pack and locked dependencies passed validation.")).toBeVisible();
      expect(within(panel).getByRole("status")).toHaveTextContent("Checked");
      expect(panel.querySelector(".status")).toBeNull();
    } finally { request.mockImplementation(original); snapshot.items = originalItems; snapshot.artifact_groups = originalGroups; }
  });

  test(`${kind} keeps validation and asset commands in their own collapsed section menus`, async () => {
    const originalItems = snapshot.items;
    const originalGroups = snapshot.artifact_groups;
    const request = vi.mocked(useStudio().api!.request);
    const originalRequest = request.getMockImplementation()!;
    const pack = { ...originalItems[0], id: "section-pack", kind, name: "Sector", version: "Draft", publisher: "team", pack_source: "workspace" as const };
    snapshot.items = [...originalItems, pack];
    snapshot.artifact_groups = { ...originalGroups, [pack.id]: { key: "sector-family", name: "Sector", publisher: "team", published_version: null } };
    request.mockImplementation(async (...args: Parameters<StudioApi["request"]>) => args[0] === `/v1/packs/${pack.id}/review`
      ? { valid: true, reference: "team:industry:sector@draft", digest: "validated-pack", dependencies: [], exports: {} }
      : originalRequest(...args));
    try {
      await renderExpandedApp();
      const user = userEvent.setup();
      await user.click(screen.getByRole("button", { name: "Packs", exact: true }));
      await expandLibraryGroups(".pack-group");
      await user.click(screen.getByRole("button", { name: "Open Sector Draft" }));
      const validation = screen.getByRole("region", { name: "Validate & Release", exact: true });
      const assets = screen.getByRole("region", { name: "Assets", exact: true });
      expect(within(validation).getByRole("button", { name: "Validate pack", exact: true })).toBeVisible();
      expect(within(validation).getByRole("button", { name: "Validate & Release", exact: true })).toHaveAttribute("aria-expanded", "false");
      await user.click(within(validation).getByRole("button", { name: "Validation and release actions" }));
      expect(screen.getAllByRole("menuitem").map((node) => node.getAttribute("aria-label"))).toEqual(["Validate", "Fix in chat", "Export release…"]);
      expect(screen.queryByRole("menuitem", { name: /Add asset|View assets|New conversation|Move to project|Clone|Delete version/ })).toBeNull();
      expect(screen.getByRole("menuitem", { name: "Export release…" })).toHaveAttribute("data-disabled");
      await user.keyboard("{Escape}");
      expect(within(assets).queryByRole("button", { name: "Assets section actions" })).toBeNull();
      expect(within(assets).getByRole("button", { name: "Add asset…" })).toBeVisible();
      await user.click(within(validation).getByRole("button", { name: "Validate pack", exact: true }));
      await waitFor(() => expect(request).toHaveBeenCalledWith(`/v1/items/${pack.id}/lifecycle`, "POST", { action: "validate", expected_digest: "captured-title" }, 180000));
      expect(within(validation).getByRole("button", { name: "Validate & Release", exact: true })).toHaveAttribute("aria-expanded", "true");
      expect(await within(validation).findByText("Pack and locked dependencies passed validation.")).toBeVisible();
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(within(validation).getAllByRole("button", { name: "Validate pack", exact: true })).toHaveLength(1);
      expect(within(validation).getAllByRole("button", { name: "Validation and release actions" })).toHaveLength(1);
    } finally { request.mockImplementation(originalRequest); snapshot.items = originalItems; snapshot.artifact_groups = originalGroups; }
  });

  test(`${kind} refreshes inline findings when validation fails`, async () => {
    const originalItems = snapshot.items;
    const originalGroups = snapshot.artifact_groups;
    const request = vi.mocked(useStudio().api!.request);
    const originalRequest = request.getMockImplementation()!;
    const pack = { ...originalItems[0], id: "invalid-pack", kind, name: "Sector", version: "Draft", pack_source: "workspace" as const };
    snapshot.items = [...originalItems, pack];
    snapshot.artifact_groups = { ...originalGroups, [pack.id]: { key: "sector-family", name: "Sector", publisher: "team", published_version: null } };
    let checked = false;
    request.mockImplementation(async (...args: Parameters<StudioApi["request"]>) => {
      if (args[0] === `/v1/items/${pack.id}/lifecycle` && args[1] === "POST") {
        checked = true;
        throw new StudioApiError(409, "Missing locked dependency");
      }
      if (args[0] === `/v1/packs/${pack.id}/review`) return checked
        ? { valid: false, error: "Missing locked dependency" }
        : { valid: true, reference: "team:industry:sector@draft", digest: "previous-review", dependencies: [], exports: {} };
      return originalRequest(...args);
    });
    try {
      await renderExpandedApp();
      const user = userEvent.setup();
      await user.click(screen.getByRole("button", { name: "Packs", exact: true }));
      await expandLibraryGroups(".pack-group");
      await user.click(screen.getByRole("button", { name: "Open Sector Draft" }));
      const validation = screen.getByRole("region", { name: "Validate & Release", exact: true });
      await user.click(within(validation).getByRole("button", { name: "Validate & Release", exact: true }));
      await within(validation).findByText("Pack and locked dependencies passed validation.");
      await user.click(within(validation).getByRole("button", { name: "Validate pack", exact: true }));
      expect(await within(validation).findByText("Missing locked dependency")).toBeVisible();
      expect(within(validation).getByRole("button", { name: "Fix in chat" })).toBeEnabled();
      expect(within(validation).queryByText("Pack and locked dependencies passed validation.")).toBeNull();
      expect(screen.queryByRole("dialog")).toBeNull();
    } finally { request.mockImplementation(originalRequest); snapshot.items = originalItems; snapshot.artifact_groups = originalGroups; }
  });
}

test("bundle library groups runs by scenario and filters their status", async () => {
  const originalJobs = snapshot.jobs;
  snapshot.jobs = [
    originalJobs[1],
    { ...originalJobs[0], id: "completed-run", status: "completed", submitted_at: 1 },
    originalJobs[0],
  ];
  try {
    const { container } = await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Bundles" }));
    await chooseSort(userEvent.setup(), "Group by scenario");
    await expandLibraryGroups(".bundle-group");
    expect(screen.getByRole("heading", { name: "Bundles" })).toBeTruthy();
    expect([...container.querySelectorAll(".bundle-group > summary strong")].map((entry) => entry.textContent)).toEqual(["Alpha", "Bravo"]);
    await user.click(screen.getByRole("button", { name: "Filter bundles" }));
    await user.selectOptions(screen.getByRole("combobox", { name: "Bundle status" }), "complete");
    await user.keyboard("{Escape}");
    expect(container.querySelectorAll(".bundle-group")).toHaveLength(1);
    expect(container.querySelector("#job-completed-run .job-row-title strong")).toHaveAttribute("title", "completed-run");
    expect(screen.getByText("2.0 MB", { selector: ".bundle-size" })).toBeTruthy();
    await user.type(screen.getByRole("textbox", { name: "Search bundles" }), "not-here");
    expect(screen.getByText("No matching bundles")).toBeTruthy();
  } finally {
    snapshot.jobs = originalJobs;
  }
});

test("imported bundles appear beside Studio runs with read-only management", async () => {
  const original = snapshot.imported_bundles;
  snapshot.imported_bundles = [{
    id: "external-1", workspace, root: "/tmp/cli-output", scenario_name: "Alpha",
    created_at: 1800000001, size_bytes: 3145728, manifest_sha256: "abc",
  }];
  try {
    const user = userEvent.setup();
    const request = vi.mocked(useStudio().api!.request);
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Bundles" }));
    await expandLibraryGroups(".bundle-group");
    expect(screen.getByText("cli-output")).toBeTruthy();
    expect(screen.getByText("3.0 MB", { selector: ".bundle-size" })).toBeTruthy();
    await user.click(screen.getByText("cli-output"));
    expect(screen.getByText(/Studio did not create this bundle/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Bundle options for external-1" }));
    await user.click(screen.getByRole("menuitem", { name: "Remove from Studio…" }));
    const dialog = screen.getByRole("dialog", { name: "Remove from Studio?" });
    await user.click(within(dialog).getByRole("button", { name: "Remove from Studio" }));
    await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/bundles/external-1", "DELETE"));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Remove from Studio?" })).toBeNull());
  } finally {
    snapshot.imported_bundles = original;
  }
});

test("bundle import accepts a folder and discovery checks workspace runs", async () => {
  const user = userEvent.setup();
  const request = vi.mocked(useStudio().api!.request);
  await renderExpandedApp();
  await user.click(screen.getByRole("button", { name: "Bundles" }));
    await expandLibraryGroups(".bundle-group");
  await user.click(screen.getByRole("button", { name: "Import bundle" }));
  await user.type(screen.getByRole("textbox", { name: "Bundle folder" }), "/tmp/cli-output");
  await user.click(within(screen.getByRole("dialog", { name: "Import bundle" })).getByRole("button", { name: "Import bundle" }));
  await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/bundles/import", "POST", { path: "/tmp/cli-output" }));
  await user.click(screen.getByRole("button", { name: "Find in workspace" }));
  await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/bundles/discover", "POST"));
});

test("bundle viewer highlights YAML and downloads only when requested", async () => {
  const readTextPreview = vi.fn(async () => ({ text: "name: example\nenabled: true\n", truncated: false, binary: false }));
  const download = vi.fn(async () => undefined);
  render(<BundleFileBrowser jobId="job-1" files={{ root: "/tmp/run", files: [{ path: "RESOLVED_SCENARIO.yaml", size: 28 }], truncated: false }} api={{ readTextPreview, download } as unknown as StudioApi} onClose={vi.fn()} onError={vi.fn()} />);
  await waitFor(() => expect(screen.getByText("name:", { selector: ".syntax-key" })).toBeTruthy());
  expect(download).not.toHaveBeenCalled();
  await userEvent.setup().click(screen.getByRole("button", { name: "Download file" }));
  expect(download).toHaveBeenCalledWith("/v1/jobs/job-1/files/RESOLVED_SCENARIO.yaml", "RESOLVED_SCENARIO.yaml", expect.any(Function));
});

test("imported bundle viewer reads and saves files through its own route", async () => {
  const readTextPreview = vi.fn(async () => ({ text: "name: external\n", truncated: false, binary: false }));
  const download = vi.fn(async () => ({ status: "browser" }));
  render(<BundleFileBrowser jobId="external-1" kind="bundles" files={{ root: "/tmp/cli-output", files: [{ path: "RESOLVED_SCENARIO.yaml", size: 15 }], truncated: false }} api={{ readTextPreview, download } as unknown as StudioApi} onClose={vi.fn()} onError={vi.fn()} />);
  await waitFor(() => expect(readTextPreview).toHaveBeenCalledWith("/v1/bundles/external-1/files/RESOLVED_SCENARIO.yaml"));
  await userEvent.setup().click(screen.getByRole("button", { name: "Download file" }));
  expect(download).toHaveBeenCalledWith("/v1/bundles/external-1/files/RESOLVED_SCENARIO.yaml", "RESOLVED_SCENARIO.yaml", expect.any(Function));
});

test("bundle viewer opens ground truth before a manifest when both exist", async () => {
  const readTextPreview = vi.fn(async () => ({ text: "# Ground truth\n", truncated: false, binary: false }));
  render(<BundleFileBrowser jobId="job-1" files={{ root: "/tmp/run", files: [
    { path: "GENERATION_MANIFEST.json", size: 40 },
    { path: "GROUND_TRUTH.md", size: 15 },
  ], truncated: false }} api={{ readTextPreview } as unknown as StudioApi} onClose={vi.fn()} onError={vi.fn()} />);
  await waitFor(() => expect(readTextPreview).toHaveBeenCalledWith("/v1/jobs/job-1/files/GROUND_TRUTH.md"));
});

test("generation and evaluation cards use the authored scenario name", async () => {
  const originalJobs = snapshot.jobs;
  const originalItems = snapshot.items;
  const authored = {
    ...originalItems[0], id: "new-scenario", name: "LumenForge beacon",
    path: `${workspace}/scenarios/studio-22910ea064fd4ae2a0991b36aca924fc/scenario.yaml`,
  };
  snapshot.items = [...originalItems, authored];
  snapshot.jobs = [
    { ...originalJobs[0], id: "new-run", scenario: authored.path },
    { id: "new-evaluation", kind: "evaluation", status: "completed", status_message: "", generation_id: "new-run", output_root: "/tmp/run", created_at: 1800000050 },
  ];
  try {
    await renderExpandedApp();
    await userEvent.setup().click(screen.getByRole("button", { name: /^Activity/ }));
    expect(screen.getAllByText("LumenForge beacon", { selector: ".job-row-name strong" })).toHaveLength(2);
    expect(screen.getByRole("progressbar", { name: "LumenForge beacon generation progress" })).toBeTruthy();
  } finally {
    snapshot.jobs = originalJobs;
    snapshot.items = originalItems;
  }
});

test("paused and queued runs keep their saved progress and show their actual state", async () => {
  const originalJobs = snapshot.jobs;
  snapshot.jobs = [
    { ...originalJobs[0], status: "paused", can_resume: true, progress: { ...originalJobs[0].progress!, completed_hours: 4, total_hours: 8 } },
    { ...originalJobs[1], status: "queued", progress: { ...originalJobs[1].progress!, completed_hours: 3, total_hours: 8 } },
  ];
  try {
    await renderExpandedApp();
    await userEvent.setup().click(screen.getByRole("button", { name: /^Activity/ }));
    expect(screen.getAllByRole("progressbar").map((bar) => bar.getAttribute("aria-valuenow"))).toEqual(["50", "38"]);
    expect(screen.getAllByText(/Paused/).length).toBeGreaterThan(0);
    expect(screen.getByText(/Queued to resume/)).toBeTruthy();
  } finally {
    snapshot.jobs = originalJobs;
  }
});

test("a stopped run without a checkpoint preserves its bar and cannot be resumed", async () => {
  const originalJobs = snapshot.jobs;
  snapshot.jobs = [{ ...originalJobs[0], status: "stopped", can_resume: false }];
  try {
    await renderExpandedApp();
    await userEvent.setup().click(screen.getByRole("button", { name: /^Activity/ }));
    expect(screen.getByRole("progressbar").getAttribute("aria-valuenow")).toBe("25");
    expect(screen.getByText("No checkpoint to resume")).toBeTruthy();
    expect(screen.getByText(/Generation stopped before completion/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Resume" })).toBeNull();
  } finally {
    snapshot.jobs = originalJobs;
  }
});

test("Enter submits a turn while Shift+Enter inserts a newline", async () => {
  const user = userEvent.setup();
  await renderExpandedApp();
  await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
  await user.click(screen.getByRole("button", { name: "Continue", exact: true }));
  const input = screen.getByRole("textbox", { name: "Message to Codex" });
  await user.type(input, "check{shift>}{enter}{/shift}this{enter}");
  const client = useStudio().api;
  await waitFor(() => expect(client?.request).toHaveBeenCalledWith(
    "/v1/conversations/chat-1/messages", "POST", expect.objectContaining({ text: "check\nthis", skill_name: null, mode: "start", message_id: expect.any(String) }),
  ));
});

test("the close button hands off quit actions and exits the native window", async () => {
  Object.assign(window, { __TAURI_INTERNALS__: {} });
  await renderExpandedApp();
  const current = getCurrentWindow() as unknown as {
    closeHandler: ((event: { preventDefault: () => void }) => Promise<void>) | null;
  };
  await waitFor(() => expect(current.closeHandler).not.toBeNull());
  const preventDefault = vi.fn();
  await current.closeHandler?.({ preventDefault });
  expect(preventDefault).toHaveBeenCalled();
  expect(useStudio().api?.request).toHaveBeenCalledWith(
    "/v1/session/close", "POST", undefined, 3000,
  );
  expect(invoke).toHaveBeenCalledWith("studio_exit");
  delete window.__TAURI_INTERNALS__;
});

test("closing with a checkpoint-disabled run requires an explicit per-job choice", async () => {
  Object.assign(window, { __TAURI_INTERNALS__: {} });
  await renderExpandedApp();
  const current = getCurrentWindow() as unknown as {
    closeHandler: ((event: { preventDefault: () => void }) => Promise<void>) | null;
  };
  await waitFor(() => expect(current.closeHandler).not.toBeNull());
  const request = vi.mocked(useStudio().api!.request);
  request.mockRejectedValueOnce(new StudioApiError(409, {
    reason: "checkpoint_disabled", job_ids: ["job-1"],
  }));
  await current.closeHandler?.({ preventDefault: vi.fn() });
  expect(await screen.findByRole("dialog", { name: "Close EvidenceForge Studio" })).toBeTruthy();
  expect(invoke).not.toHaveBeenCalledWith("studio_exit");
  await userEvent.setup().selectOptions(
    screen.getByRole("combobox", { name: "Close action for job-1" }), "stop",
  );
  await userEvent.setup().click(screen.getByRole("button", { name: "Apply and close" }));
  await waitFor(() => expect(request).toHaveBeenCalledWith(
    "/v1/session/close", "POST", { generation_exceptions: { "job-1": "stop" } }, 3000,
  ));
  await waitFor(() => expect(invoke).toHaveBeenCalledWith("studio_exit"));
  delete window.__TAURI_INTERNALS__;
});

test("canceling a checkpoint wait restores the open controller intent", async () => {
  Object.assign(window, { __TAURI_INTERNALS__: {} });
  await renderExpandedApp();
  const current = getCurrentWindow() as unknown as {
    closeHandler: ((event: { preventDefault: () => void }) => Promise<void>) | null;
  };
  await waitFor(() => expect(current.closeHandler).not.toBeNull());
  const request = vi.mocked(useStudio().api!.request);
  request.mockResolvedValueOnce({ status: "waiting" });
  await current.closeHandler?.({ preventDefault: vi.fn() });
  expect(await screen.findByText("Waiting for checkpoints")).toBeTruthy();
  expect(invoke).not.toHaveBeenCalledWith("studio_exit");
  await userEvent.setup().click(screen.getByRole("button", { name: "Cancel close" }));
  await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/session/cancel-close", "POST"));
  expect(screen.queryByText("Waiting for checkpoints")).toBeNull();
  delete window.__TAURI_INTERNALS__;
});

test("Markdown files render safely with a source toggle and XML logs highlight tags", async () => {
  const markdown = "# Investigation\n\n**Evidence** and `hostname`\n\n| Source | Records |\n| --- | --- |\n| XML | 4 |\n\n<script>bad()</script>\n";
  const xml = '<?xml version="1.0"?>\n<Event xmlns="urn:windows"><Data Name="User">alice &amp; bob</Data></Event>';
  const readTextPreview = vi.fn(async (path: string) => ({ text: path.endsWith(".md") ? markdown : xml, truncated: false, binary: false }));
  const download = vi.fn(async () => ({ status: "browser" }));
  const { container } = render(<BundleFileBrowser jobId="job-1" files={{ root: "/tmp/run", files: [{ path: "GROUND_TRUTH.md", size: 150 }, { path: "windows.log", size: 170 }], truncated: false }} api={{ readTextPreview, download } as unknown as StudioApi} onClose={vi.fn()} onError={vi.fn()} />);
  expect(await screen.findByRole("heading", { name: "Investigation" })).toBeTruthy();
  expect(screen.getByRole("table")).toBeTruthy();
  expect(document.body.querySelector("script")).toBeNull();
  const user = userEvent.setup();
  await user.click(screen.getAllByRole("button", { name: "Actions for file GROUND_TRUTH.md" }).at(-1)!);
  await user.click(screen.getByRole("menuitem", { name: "View source" }));
  expect(screen.queryByRole("heading", { name: "Investigation" })).toBeNull();
  expect(screen.getByText("# Investigation")).toBeTruthy();
  await user.click(screen.getAllByRole("button", { name: "Actions for file GROUND_TRUTH.md" }).at(-1)!);
  await user.click(screen.getByRole("menuitem", { name: "Rendered view" }));
  expect(screen.getByRole("heading", { name: "Investigation" })).toBeTruthy();
  await user.click(within(screen.getByRole("navigation", { name: "Bundle file list" })).getByRole("button", { name: /^windows.log/ }));
  await waitFor(() => expect(document.body.querySelector(".language-xml")).toBeTruthy());
  expect(screen.getByText("<Event", { selector: ".syntax-key" })).toBeTruthy();
  expect(screen.getByText('"User"', { selector: ".syntax-string" })).toBeTruthy();
  expect(document.body.querySelector("Event")).toBeNull();
  expect(download).not.toHaveBeenCalled();
});

test("Activity removes finished history entries while preserving scenario runs and bundles", async () => {
  const originalJobs = snapshot.jobs;
  const request = vi.mocked(useStudio().api!.request);
  snapshot.jobs = [{ ...originalJobs[0], status: "completed" }, { ...originalJobs[1], status: "paused" }];
  try {
    const { container } = await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /^Activity/ }));
    const finished = container.querySelector("#job-job-1")!;
    const paused = container.querySelector("#job-job-2")!;
    expect(within(paused as HTMLElement).queryByRole("button", { name: "Delete job" })).toBeNull();
    await user.click(within(finished as HTMLElement).getByRole("button", { name: "Bundle options for job-1" }));
    await user.click(screen.getByRole("menuitem", { name: "Remove from Studio…" }));
    expect(request).not.toHaveBeenCalledWith("/v1/jobs/job-1/history", "DELETE");
    await user.click(within(screen.getByRole("dialog", { name: "Remove from Studio?" })).getByRole("button", { name: "Remove from Studio" }));
    expect(request).toHaveBeenCalledWith("/v1/jobs/job-1/history", "DELETE");
    await waitFor(() => expect(container.querySelector("#job-job-1")).toBeNull());
    expect(container.querySelector("#job-job-2")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: /^Bundles/ }));
    await expandLibraryGroups(".bundle-group");
    expect(container.querySelector("#job-job-1")).toBeTruthy();
    await user.click(within(screen.getByRole("navigation", { name: "Main navigation" })).getByRole("button", { name: "Scenarios" }));
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    await user.click(screen.getByRole("button", { name: "Generate & Evaluate", exact: true }));
    expect(container.querySelector("#workspace-run-job-1")).toBeTruthy();
  } finally { snapshot.jobs = originalJobs; }
});

test("Clear finished in the Activity timeline header clears finished jobs of both kinds", async () => {
  const originalJobs = snapshot.jobs;
  snapshot.jobs = [{ ...originalJobs[0], status: "completed" }, {
    id: "evaluation-1", kind: "evaluation", generation_id: "job-1", status: "completed", output_root: "/tmp/run", scorecard: { overall_score: 98, acceptance_passed: true },
  }];
  const request = vi.mocked(useStudio().api!.request);
  try {
    const { container } = await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /^Activity/ }));
    await chooseActivityLayout(user, "Timeline");
    expect(screen.queryByRole("button", { name: "Clear completed jobs" })).toBeNull();
    // "Clear completed" remains available per job type in the History menu.
    await user.click(screen.getByRole("button", { name: "History actions" }));
    expect(screen.getAllByRole("menuitem").map((entry) => entry.getAttribute("aria-label"))).toEqual(["Clear completed generations", "Clear completed evaluations", "Clear finished generations", "Clear finished evaluations"]);
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "Clear finished jobs" }));
    await user.click(within(screen.getByRole("dialog", { name: "Clear finished jobs?" })).getByRole("button", { name: "Clear finished" }));
    await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/jobs/history/clear-finished", "POST", { kind: "evaluation" }));
    expect(request).toHaveBeenCalledWith("/v1/jobs/history/clear-finished", "POST", { kind: "generation" });
    expect(request).not.toHaveBeenCalledWith("/v1/jobs/history/clear-completed", "POST", expect.anything());
    await waitFor(() => expect(container.querySelector("#job-job-1")).toBeNull());
    expect(container.querySelector("#job-evaluation-1")).toBeNull();
  } finally { snapshot.jobs = originalJobs; }
});

test("Clear Completed targets one job type and removed source runs can still be revealed", async () => {
  const originalJobs = snapshot.jobs;
  const originalRemoved = snapshot.removed_job_ids;
  snapshot.jobs = [{ ...originalJobs[0], status: "completed" }, originalJobs[1], {
    id: "evaluation-1", kind: "evaluation", generation_id: "job-1", status: "completed", output_root: "/tmp/run", scorecard: { overall_score: 98, acceptance_passed: true },
  }];
  snapshot.removed_job_ids = ["job-1"];
  const request = vi.mocked(useStudio().api!.request);
  try {
    const { container } = await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /^Activity/ }));
    await chooseActivityLayout(user, "Timeline");
    expect(container.querySelector("#job-job-1")).toBeNull();
    await user.click(screen.getByRole("button", { name: "History actions" }));
    expect(screen.getByRole("menuitem", { name: "Clear completed generations" })).toHaveAttribute("data-disabled");
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "Options for evaluation evaluation-1" }));
    await user.click(screen.getByRole("menuitem", { name: "Open generation" }));
    await waitFor(() => expect(container.querySelector("#job-job-1")?.hasAttribute("open")).toBe(true));
    await user.click(screen.getByRole("button", { name: "History actions" }));
    await user.click(screen.getByRole("menuitem", { name: "Clear completed evaluations" }));
    await user.click(within(screen.getByRole("dialog", { name: "Clear completed evaluations?" })).getByRole("button", { name: "Clear completed" }));
    expect(request).toHaveBeenCalledWith("/v1/jobs/history/clear-completed", "POST", { kind: "evaluation" });
    await waitFor(() => expect(container.querySelector("#job-evaluation-1")).toBeNull());
    expect(container.querySelector("#job-job-2")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "History actions" }));
    await user.click(screen.getByRole("menuitem", { name: "Clear completed generations" }));
    await user.click(within(screen.getByRole("dialog", { name: "Clear completed generations?" })).getByRole("button", { name: "Clear completed" }));
    await waitFor(() => expect(container.querySelector("#job-job-1")).toBeNull());
  } finally { snapshot.jobs = originalJobs; snapshot.removed_job_ids = originalRemoved; }
});


test.each([false, true])("View YAML uses the built-in viewer in browser and native mode: %s", async (native) => {
  if (native) Object.assign(window, { __TAURI_INTERNALS__: {} });
  const request = vi.mocked(useStudio().api!.request);
  const readTextPreview = vi.mocked(useStudio().api!.readTextPreview);
  request.mockResolvedValueOnce({ root: `${workspace}/scenarios/alpha`, files: [{ path: "scenario.yaml", size: 128 }], truncated: false });
  readTextPreview.mockResolvedValueOnce({ text: "name: Alpha\nversion: 2.0", truncated: false, binary: false });
  try {
    const user = userEvent.setup();
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    expect(screen.queryByRole("button", { name: "View scenario YAML" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Options for Alpha" }));
    await user.click(await screen.findByRole("menuitem", { name: "View source" }));
    const viewer = await screen.findByRole("dialog", { name: "Source YAML" });
    await waitFor(() => expect(within(viewer).getByLabelText("Preview of scenario.yaml").textContent).toContain("name: Alpha"));
    expect(readTextPreview).toHaveBeenCalledWith("/v1/items/alpha/files/scenario.yaml");
    expect(openPath).not.toHaveBeenCalled();
    await user.click(within(viewer).getByRole("button", { name: native ? "Export file…" : "Download file" }));
    expect(useStudio().api!.download).toHaveBeenCalledWith("/v1/items/alpha/files/scenario.yaml", "scenario.yaml", expect.any(Function));
    await user.click(within(viewer).getByRole("button", { name: "Close source yaml" }));
    expect(screen.queryByRole("dialog", { name: "Source YAML" })).toBeNull();
  } finally { delete window.__TAURI_INTERNALS__; }
});

test.each([
  { scorecard: { overall_score: 92.3, acceptance_passed: false }, expected: "error", detail: "Failed acceptance · 92.3/100" },
  { scorecard: { overall_score: 61, acceptance_passed: true }, expected: "success", detail: "Passed acceptance · 61/100" },
  { scorecard: { overall_score: 99, acceptance_passed: null }, expected: "warning", detail: "indeterminate" },
  { scorecard: undefined, expected: "warning", detail: "unavailable" },
  { scorecard: { error: "Report is missing" }, expected: "error", detail: "Report is missing" },
])("evaluation icons reflect acceptance rather than completion: $detail", ({ scorecard, expected, detail }) => {
  const jobs: StudioSnapshot["jobs"] = [
    { ...snapshot.jobs[0], source_sha256: "sha-alpha", status: "completed" },
    { id: "eval", kind: "evaluation", status: "completed", generation_id: "job-1", output_root: "/tmp/run", scorecard },
  ];
  const state = scenarioStates(snapshot.items[0], { ...snapshot, jobs })[2];
  expect(state.state).toBe(expected);
  expect(state.detail).toContain(detail);
});

test("library and workspace show a failed evaluation even with a high overall score", async () => {
  const originalJobs = snapshot.jobs;
  snapshot.jobs = [
    { ...originalJobs[0], source_sha256: "sha-alpha", status: "completed" },
    { id: "evaluation-1", kind: "evaluation", status: "completed", generation_id: "job-1", output_root: "/tmp/run", scorecard: { overall_score: 92.3, acceptance_passed: false } },
  ];
  try {
    await renderExpandedApp();
    const row = screen.getByRole("button", { name: "Open scenario Alpha" }).closest(".scenario-row") as HTMLElement;
    expect(within(row).getByText("Failed acceptance").closest(".status-pill")).toHaveClass("tone-err");
    expect(within(row).getByLabelText(/Evaluation: Failed acceptance · 92\.3\/100/)).toBeTruthy();
    await userEvent.setup().click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    expect(screen.getByLabelText(/Evaluation: Failed acceptance · 92\.3\/100/).classList.contains("tone-err")).toBe(true);
    expect(scenarioStates({ ...snapshot.items[0], source_sha256: "new-revision" }, snapshot)[2].state).toBe("stale");
  } finally { snapshot.jobs = originalJobs; }
});

test("Delete menu keeps history removal and bundle deletion together with distinct effects", async () => {
  const user = userEvent.setup();
  const onDeleteHistory = vi.fn(async () => undefined);
  const request = vi.fn(async () => ({}));
  const { container } = render(<JobCard job={{ ...snapshot.jobs[0], status: "completed" }} api={{ request } as unknown as StudioApi} onDeleteHistory={onDeleteHistory} onError={vi.fn()} onChanged={vi.fn(async () => undefined)} />);
  await user.click(container.querySelector("summary")!);
  expect(screen.queryByRole("button", { name: "Delete job" })).toBeNull();
  const trigger = screen.getByRole("button", { name: "Bundle options for job-1" });
  trigger.focus();
  await user.keyboard("{Enter}");
  expect(screen.getByRole("menuitem", { name: "Remove from Studio…" })).toBeTruthy();
  expect(screen.getByRole("menuitem", { name: /Delete bundle/ })).toBeTruthy();
  await user.keyboard("{Escape}");
  expect(document.activeElement).toBe(trigger);
  expect(request.mock.calls.filter((call) => !String(call[0]).endsWith("/diagnostics"))).toHaveLength(0);
  await user.click(trigger);
  await user.click(screen.getByRole("menuitem", { name: /Delete bundle/ }));
  expect(screen.getByRole("dialog", { name: "Delete this bundle?" })).toBeTruthy();
  expect(request.mock.calls.filter((call) => !String(call[0]).endsWith("/diagnostics"))).toHaveLength(0);
  expect(onDeleteHistory).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await user.click(trigger);
  await user.click(screen.getByRole("menuitem", { name: "Remove from Studio…" }));
  expect(onDeleteHistory).not.toHaveBeenCalled();
  await user.click(within(screen.getByRole("dialog", { name: "Remove from Studio?" })).getByRole("button", { name: "Remove from Studio" }));
  expect(onDeleteHistory).toHaveBeenCalledOnce();
  expect(request.mock.calls.filter((call) => !String(call[0]).endsWith("/diagnostics"))).toHaveLength(0);
});

test("evaluations only offer history deletion and active generations offer neither delete action", async () => {
  const user = userEvent.setup();
  const api = { request: vi.fn(async () => ({ available: false })) } as unknown as StudioApi;
  const callbacks = { onError: vi.fn(), onChanged: vi.fn(async () => undefined), onDeleteHistory: vi.fn(async () => undefined) };
  const { container, unmount } = render(<JobCard job={{ id: "eval", kind: "evaluation", status: "completed", output_root: "/tmp/run" }} api={api} {...callbacks} />);
  await user.click(container.querySelector("summary")!);
  await user.click(screen.getByRole("button", { name: "Options for evaluation eval" }));
  expect(screen.getByRole("menuitem", { name: "Remove from Studio…" })).toBeTruthy();
  expect(screen.queryByRole("menuitem", { name: /Delete bundle/ })).toBeNull();
  unmount();
  render(<JobCard job={snapshot.jobs[0]} api={api} {...callbacks} />);
  await user.click(screen.getByRole("button", { name: "Bundle options for job-1" }));
  expect(screen.getByRole("menuitem", { name: "Remove from Studio…" })).toHaveAttribute("data-disabled");
  expect(screen.getByRole("menuitem", { name: "Delete bundle…" })).toHaveAttribute("data-disabled");
});

test("Packs lists both types in one table with a Type column, retains filters, and opens the exact pack", async () => {
  const originalItems = snapshot.items;
  const pack = { ...originalItems[0], id: "industry", kind: "industry_pack" as const, name: "Sector", description: "Industry defaults", version: "1.0.0" };
  const org = { ...pack, id: "org", kind: "organization_pack" as const, name: "Team", description: "Organization environment", version: "2.0.0" };
  snapshot.items = [...originalItems, org, pack];
  try {
    const { container } = await renderExpandedApp();
    const user = userEvent.setup();
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    expect(within(nav).queryByRole("button", { name: "Industry packs" })).toBeNull();
    await user.click(within(nav).getByRole("button", { name: "Packs" }));
    await expandLibraryGroups(".pack-group");
    expect(container.querySelector(".pack-group")).toBeNull();
    const typeOf = (label: string) => screen.getByRole("button", { name: label }).closest(".pack-row")!.querySelector(".col-type")!.textContent;
    expect(typeOf("Open Sector 1.0.0")).toBe("Industry");
    expect(typeOf("Open Team 2.0.0")).toBe("Organization");
    await user.click(screen.getByRole("button", { name: "Filter packs" }));
    await user.selectOptions(screen.getByRole("combobox", { name: "Pack type" }), "organization_pack");
    await user.click(screen.getByRole("button", { name: "Close filter packs" }));
    expect(screen.queryByRole("button", { name: "Open Sector 1.0.0" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Open Team 2.0.0" }));
    expect(screen.getByRole("heading", { name: "Team" })).toBeTruthy();
    expect(screen.getByRole("region", { name: "Author" })).toBeTruthy();
    await user.click(within(nav).getByRole("button", { name: "Packs" }));
    await expandLibraryGroups(".pack-group");
    await user.click(screen.getByRole("button", { name: "New pack" }));
    expect(screen.getByRole("menuitem", { name: "Industry pack" })).toBeTruthy();
    expect(screen.getByRole("menuitem", { name: "Organization pack" })).toBeTruthy();
  } finally { snapshot.items = originalItems; }
});

test("new packs require a name and description, then submit optional details exactly once", async () => {
  const originalItems = snapshot.items;
  const originalConversations = snapshot.conversations;
  const request = vi.mocked(useStudio().api!.request);
  const originalRequest = request.getMockImplementation()!;
  const pack = { ...originalItems[0], id: "new-pack", kind: "organization_pack" as const, name: "clinic", description: "Healthcare environment", path: `${workspace}/.eforge/packs/talos/organization/clinic/0.1.0/pack.yaml` };
  const conversation = { ...originalConversations[0], id: "new-chat", item_id: pack.id, thread_id: null };
  request.mockImplementation(async (path, method, body) => {
    if (path === "/v1/packs/publisher") return { configured: true, publisher: "talos", publisher_display_name: "Talos", scope: "project" };
    if (path === "/v1/packs" && method === "POST") {
      snapshot.items = [...originalItems, pack]; snapshot.conversations = [...originalConversations, conversation];
      return { item: pack, conversation };
    }
    return originalRequest(path, method, body);
  });
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Packs" }));
    await expandLibraryGroups(".pack-group");
    await user.click(screen.getByRole("button", { name: "New pack" }));
    await user.click(await screen.findByRole("menuitem", { name: "Organization pack" }));
    const dialog = screen.getByRole("dialog", { name: "New pack" });
    await user.type(within(dialog).getByRole("textbox", { name: "Pack Name" }), "Bad Name");
    expect(within(dialog).getByRole("status").textContent).toMatch(/lowercase/);
    expect(within(dialog).getByRole("button", { name: "Create pack" })).toBeDisabled();
    await user.clear(within(dialog).getByRole("textbox", { name: "Pack Name" }));
    await user.type(within(dialog).getByRole("textbox", { name: "Pack Name" }), "clinic");
    expect(within(dialog).getByRole("button", { name: "Create pack" })).toBeDisabled();
    await user.type(within(dialog).getByRole("textbox", { name: "Pack description" }), "Healthcare environment");
    await user.type(within(dialog).getByRole("textbox", { name: "Pack details" }), "Use radiology workstations");
    await user.click(within(dialog).getByRole("button", { name: "Create pack" }));
    await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/packs", "POST", { kind: "organization_pack", name: "clinic", description: "Healthcare environment", project_id: null }, 190000));
    await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/conversations/new-chat/turns", "POST", { text: "Use radiology workstations" }, 90000));
    expect(request.mock.calls.filter(([path]) => path.endsWith("/turns"))).toHaveLength(1);
    expect(screen.getByRole("heading", { name: "clinic" })).toBeTruthy();
  } finally { request.mockImplementation(originalRequest); snapshot.items = originalItems; snapshot.conversations = originalConversations; }
});

test("scorecards start with pillar scores, explain failed acceptance, and expose subscores and raw JSON on demand", async () => {
  const report = {
    scenario_name: "Alpha", evaluated_at: "2026-10-01T16:00:00Z", total_records: 100, overall_score: 92.3, acceptance_passed: false,
    source_counts: { windows: 100 }, flags: ["Required check below threshold"],
    pillars: [{ name: "Causality", score: 91, sub_scores: [{ name: "Event presence", check_id: "causality.event_presence", score: 75, skipped: false, details: "3 of 4 expected events found" }] }],
    acceptance_criteria: [
      { name: "causality.event_presence", actual: 75, threshold: 85, level: "hard", passed: false, applicable: true },
      { name: "Not applicable", actual: null, threshold: 85, level: "hard", passed: false, applicable: false },
    ],
  };
  const request = vi.fn(async () => report);
  const readTextPreview = vi.fn(async () => ({ text: JSON.stringify(report), truncated: true, binary: false }));
  const download = vi.fn(async () => ({ status: "browser" }));
  const { container } = render(<ScorecardPanel jobId="eval" api={{ request, readTextPreview, download } as unknown as StudioApi} />);
  expect(await screen.findByText("Acceptance failed")).toBeTruthy();
  expect(screen.getByText(/1 required check failed/)).toBeTruthy();
  const pillar = container.querySelector(".scorecard-pillar") as HTMLDetailsElement;
  expect(pillar.open).toBe(false);
  const user = userEvent.setup();
  await user.click(within(pillar).getByText("Causality"));
  expect(pillar.open).toBe(true);
  expect(within(pillar).getByText("Event presence")).toBeTruthy();
  expect(screen.getByText("3 of 4 expected events found")).toBeTruthy();
  expect(screen.queryByText("Acceptance checks")).toBeNull();
  expect(within(pillar).getByText("75.00/100")).toBeVisible();
  expect(within(pillar).getByText("Min 85/100")).toBeVisible();
  expect(within(pillar).getByText("Required")).toBeVisible();
  expect(within(pillar).getByText("Failed")).toBeVisible();
  expect(readTextPreview).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "View raw report" }));
  await waitFor(() => expect(container.querySelector(".language-json")).toBeTruthy());
  expect(readTextPreview).toHaveBeenCalledWith("/v1/jobs/eval/report", 64 * 1024);
  expect(screen.getByText(/Preview limited to 64 KB/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Download report" }));
  expect(download).toHaveBeenCalledWith("/v1/jobs/eval/report", "evaluation-eval.json");
});

test("Packs search includes YAML content from both pack types", async () => {
  const originalItems = snapshot.items;
  const request = vi.mocked(useStudio().api!.request);
  const industry = { ...originalItems[0], id: "sector", kind: "industry_pack" as const, name: "Sector" };
  const org = { ...originalItems[1], id: "team", kind: "organization_pack" as const, name: "Team" };
  snapshot.items = [...originalItems, industry, org];
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Packs" }));
    await expandLibraryGroups(".pack-group");
    request.mockResolvedValueOnce([industry]).mockResolvedValueOnce([org]);
    await user.type(screen.getByRole("textbox", { name: "Search packs" }), "yaml:persona");
    await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/items?kind=industry_pack&search=yaml%3Apersona"));
    expect(request).toHaveBeenCalledWith("/v1/items?kind=organization_pack&search=yaml%3Apersona");
    await waitFor(() => expect(screen.getByRole("button", { name: "Open Sector 2.0" })).toBeTruthy());
    expect(screen.getByRole("button", { name: "Open Team 2.0" })).toBeTruthy();
  } finally { snapshot.items = originalItems; }
});

test("subscore decisions encode passed, failed, marginal, and skipped states with accessible explanations", async () => {
  vi.stubGlobal("ResizeObserver", class {
    observe() {}
    unobserve() {}
    disconnect() {}
  });
  const sub_scores = [
    { name: "Good", score: 100, details: "", skipped: false, rating: "passed", rating_detail: "Minimum 95. Aspirational target 99. Saved required check." },
    { name: "Bad", score: 75, details: "", skipped: false, rating: "failed", rating_detail: "Minimum 85. Saved required check." },
    { name: "Near target", score: 90, details: "", skipped: false, rating: "marginal", rating_detail: "Minimum 85. Aspirational target 95. Current reference thresholds; this comparison does not change saved acceptance." },
    { name: "Not applicable", score: null, details: "", skipped: true, rating: "unrated", rating_detail: "Skipped; excluded from acceptance." },
  ];
  const report = { scenario_name: "Alpha", evaluated_at: "2026-10-01T16:00:00Z", total_records: 100, overall_score: 92, acceptance_passed: false, source_counts: {}, flags: [], acceptance_criteria: [], pillars: [{ name: "Causality", score: 92, sub_scores }] };
  render(<ScorecardPanel jobId="eval" api={{ request: vi.fn(async () => report) } as unknown as StudioApi} compact />);
  await screen.findByText("Causality");
  const user = userEvent.setup();
  await user.click(screen.getByText("Causality"));
  const status = (name: string) => within(screen.getByLabelText(name)).getByText(/^(Passed|Failed|Minimum met|Skipped)$/).closest<HTMLElement>(".status-pill")!;
  expect(status("Good")).toHaveClass("tone-ok");
  expect(status("Bad")).toHaveClass("tone-err");
  const marginal = status("Near target");
  expect(marginal).toHaveTextContent("Minimum met");
  expect(status("Not applicable")).toHaveClass("tone-neutral");
  marginal.focus();
  expect((await screen.findByRole("tooltip")).textContent).toContain("Minimum 85. Aspirational target 95. Current reference thresholds");
  expect(screen.queryByRole("button", { name: "View raw report" })).toBeNull();
});


test("project drop targets use drag types, ignore child transitions, and clear after leaving", async () => {
  const originalProjects = snapshot.projects;
  snapshot.projects = [{ id: "project-1", workspace, name: "Casework", description: "", updated_at: 1 }];
  try {
    await renderExpandedApp();
    const target = screen.getByRole("button", { name: "Open project Casework" }).closest(".project-nav-entry")!;
    const transfer = { types: ["application/x-evidenceforge-scenario"], dropEffect: "", getData: vi.fn(() => "alpha") };
    expect(fireEvent.dragOver(target, { dataTransfer: transfer })).toBe(false);
    expect(target.classList.contains("drop-target")).toBe(true);
    const leaveChild = createEvent.dragLeave(target);
    Object.defineProperty(leaveChild, "relatedTarget", { value: target.querySelector("span") });
    fireEvent(target, leaveChild);
    expect(target.classList.contains("drop-target")).toBe(true);
    const leaveTarget = createEvent.dragLeave(target);
    Object.defineProperty(leaveTarget, "relatedTarget", { value: document.body });
    fireEvent(target, leaveTarget);
    expect(target.classList.contains("drop-target")).toBe(false);
    expect(fireEvent.dragOver(target, { dataTransfer: { types: ["Files"] } })).toBe(true);
    expect(target.classList.contains("drop-target")).toBe(false);
    fireEvent.drop(target, { dataTransfer: transfer });
    await waitFor(() => expect(useStudio().api!.request).toHaveBeenCalledWith("/v1/items/alpha", "PATCH", { project_id: "project-1" }));
  } finally { snapshot.projects = originalProjects; }
});

test("workspace title and actions open the same Properties popup", async () => {
  await renderExpandedApp();
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
  await user.click(screen.getByRole("button", { name: "Alpha" }));
  const dialog = screen.getByRole("dialog", { name: "Alpha" });
  expect(await within(dialog).findByRole("textbox", { name: "Display name" })).toHaveValue("");
  expect(within(dialog).getByRole("navigation", { name: "Properties sections" })).toBeVisible();
  await user.click(within(dialog).getByRole("button", { name: "Close properties" }));
  await user.click(screen.getAllByRole("button", { name: "Options for Alpha" })[0]);
  await user.click(screen.getByRole("menuitem", { name: "Properties…" }));
  expect(await screen.findByRole("textbox", { name: "Display name" })).toHaveValue("");
});

test("draft scenarios can be dragged into a project and renamed from their workspace title", async () => {
  const originalProjects = snapshot.projects;
  const originalConversations = snapshot.conversations;
  const draft = { ...originalConversations[0], id: "draft-1", item_id: null, thread_id: null, title: "New conversation", draft_kind: "scenario" as const, draft_name: "Draft_name", draft_project_id: null, draft_path: `${workspace}/scenarios/studio-draft/scenario.yaml` };
  snapshot.projects = [{ id: "project-1", workspace, name: "Casework", description: "", updated_at: 1 }];
  snapshot.conversations = [...originalConversations, draft];
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    const card = screen.getByText("Draft_name", { selector: ".scenario-row-title strong" }).closest(".scenario-row")!;
    const data: Record<string, string> = {};
    const transfer = { effectAllowed: "", dropEffect: "", setData: (key: string, value: string) => { data[key] = value; }, getData: (key: string) => data[key] || "" };
    fireEvent.dragStart(card, { dataTransfer: transfer });
    const target = screen.getByRole("button", { name: "Open project Casework" });
    fireEvent.dragOver(target, { dataTransfer: transfer });
    fireEvent.drop(target, { dataTransfer: transfer });
    await waitFor(() => expect(useStudio().api!.request).toHaveBeenCalledWith("/v1/conversations/draft-1", "PATCH", { draft_project_id: "project-1" }));
    await user.click(within(card).getByRole("button", { name: "Open scenario Draft_name" }));
    await user.click(screen.getByRole("button", { name: "Edit display name Draft_name" }));
    await user.clear(screen.getByRole("textbox", { name: "Workspace display name" }));
    await user.type(screen.getByRole("textbox", { name: "Workspace display name" }), "Named draft");
    await user.click(screen.getByRole("button", { name: "Save workspace display name" }));
    await waitFor(() => expect(useStudio().api!.request).toHaveBeenCalledWith("/v1/conversations/draft-1", "PATCH", { draft_display_name: "Named draft" }));
  } finally { snapshot.projects = originalProjects; snapshot.conversations = originalConversations; }
});


test("scenario rows show their project in its own column and retain explicit sorting during progress updates", async () => {
  const originalItems = snapshot.items;
  const originalProjects = snapshot.projects;
  const originalJobs = snapshot.jobs;
  snapshot.projects = [{ id: "case", workspace, name: "Casework", description: "", updated_at: 1 }];
  snapshot.items = [{ ...originalItems[0], project_id: "case", modified_at: 2 }, { ...originalItems[1], modified_at: 3 }];
  try {
    const { container, rerender } = await renderExpandedApp();
    const user = userEvent.setup();
    const order = () => Array.from(container.querySelectorAll(".scenario-row-title strong")).map((node) => node.textContent);
    await waitFor(() => expect(useStudio().api!.libraryPreferences).toHaveBeenCalled());
    const row = screen.getByRole("button", { name: "Open scenario Alpha" }).closest(".scenario-row")!;
    expect(row.querySelector(".col-project")?.textContent).toBe("Casework");
    expect(order()).toEqual(["Alpha", "Bravo"]);
    await chooseSort(user, "Recently updated");
    expect(order()).toEqual(["Bravo", "Alpha"]);
    await waitFor(() => expect(useStudio().api!.saveLibraryView).toHaveBeenCalledWith(workspace, "scenarios", expect.objectContaining({ sort: "updated" })));
    snapshot.jobs = originalJobs.map((job) => ({ ...job, progress: { ...job.progress!, completed_hours: 7 } }));
    rerender(<App />);
    expect(order()).toEqual(["Bravo", "Alpha"]);
    await chooseSort(user, "Group by project");
    expect(order()).toEqual(["Alpha", "Bravo"]);
  } finally { snapshot.items = originalItems; snapshot.projects = originalProjects; snapshot.jobs = originalJobs; }
});

test("library restores workspace view and can disable recall in Settings", async () => {
  const preferences = vi.mocked(useStudio().api!.libraryPreferences);
  preferences.mockResolvedValueOnce({ remember_view: true, scenarios: { search: "Alpha", sort: "updated", project_id: "ungrouped", show_hidden: true } });
  await renderExpandedApp();
  const user = userEvent.setup();
  await waitFor(() => expect(screen.getByRole("textbox", { name: "Search scenarios" })).toHaveValue("Alpha"));
  expect(await currentSort(user)).toBe("Recently updated");
  expect(screen.getByRole("button", { name: "Ungrouped" }).classList.contains("active")).toBe(true);
  await user.click(screen.getByRole("button", { name: "Settings" }));
  const checkbox = screen.getByRole("checkbox", { name: "Remember library views" });
  await waitFor(() => expect(checkbox).toBeEnabled());
  expect(checkbox).toBeChecked();
  await user.click(checkbox);
  await user.click(screen.getByRole("button", { name: "Save settings" }));
  expect(useStudio().api!.request).toHaveBeenCalledWith(`/v1/library/preferences?workspace=${encodeURIComponent(workspace)}`, "PUT", { remember_view: false });
});

test("delayed library recall preserves a search typed while loading preferences", async () => {
  const preferences = vi.mocked(useStudio().api!.libraryPreferences);
  let resolve!: (value: Awaited<ReturnType<typeof preferences>>) => void;
  preferences.mockImplementationOnce(() => new Promise((done) => { resolve = done; }));
  await renderExpandedApp();
  const user = userEvent.setup();
  await user.type(screen.getByRole("textbox", { name: "Search scenarios" }), "Bravo");
  await act(async () => resolve({ remember_view: true, scenarios: { search: "Alpha", sort: "updated" } }));
  expect(screen.getByRole("textbox", { name: "Search scenarios" })).toHaveValue("Bravo");
  expect(await currentSort(user)).toBe("Recently updated");
  await waitFor(() => expect(useStudio().api!.saveLibraryView).toHaveBeenCalledWith(workspace, "scenarios", expect.objectContaining({ search: "Bravo", sort: "updated" })));
});


test("scenario rows show measured size for fresh bundles and current forecast for older runs", async () => {
  const originalJobs = snapshot.jobs;
  const originalValidations = snapshot.validations;
  snapshot.jobs = [{ ...originalJobs[0], status: "completed", source_sha256: "sha-alpha" }];
  snapshot.validations = { alpha: { source_sha256: "sha-alpha", completed_at: 1, result: {
    exit_code: 0, error: "", report: { resource_forecast: { final_output: { expected_bytes: 3 * 1024 ** 2 } } },
  } } };
  try {
    const { container, rerender } = await renderExpandedApp();
    await waitFor(() => expect(container.querySelector(".scenario-row-size")?.textContent).toBe("1.5 KB"));
    snapshot.jobs = [{ ...snapshot.jobs[0], source_sha256: "old" }];
    rerender(<App />);
    expect(container.querySelector(".scenario-row-size")?.textContent).toBe("3.0 MBEstimated");
  } finally { snapshot.jobs = originalJobs; snapshot.validations = originalValidations; }
});

test("scenario rows use automatic predictions without validation and prefer fresh measured bundles", async () => {
  const original = { jobs: snapshot.jobs, validations: snapshot.validations, dependencies: snapshot.dependencies, forecasts: snapshot.forecasts };
  snapshot.jobs = [];
  snapshot.validations = {};
  snapshot.dependencies = { alpha: { ready: true, fingerprint: "dependencies", rows: [] } };
  snapshot.forecasts = { alpha: { source_sha256: "sha-alpha", dependency_fingerprint: "dependencies", input_fingerprint: "key", completed_at: 123,
    result: { available: true, destination: `${workspace}/runs`, checkpoint_hours: 24, forecast: { final_output: { expected_bytes: 4 * 1024 ** 2 } } },
  } };
  try {
    const { container, rerender } = await renderExpandedApp();
    expect(container.querySelector(".scenario-row-size")?.textContent).toBe("4.0 MBEstimated");
    snapshot.jobs = [{ ...original.jobs[0], status: "completed", source_sha256: "sha-alpha" }];
    rerender(<App />);
    await waitFor(() => expect(container.querySelector(".scenario-row-size")?.textContent).toBe("1.5 KB"));
    snapshot.jobs = [];
    snapshot.dependencies.alpha.fingerprint = "changed-pack";
    rerender(<App />);
    expect(container.querySelector(".scenario-row-size")?.textContent).toBe("—");
  } finally { Object.assign(snapshot, original); }
});

test("queued run freshness uses captured dependency identity, not its later start time", () => {
  const item = snapshot.items[0];
  const base = {
    ...snapshot,
    dependencies: { [item.id]: { ready: true, fingerprint: "new-dependencies", rows: [], changed_at: 100 } },
    jobs: [{ id: "queued-before-edit", kind: "generation", scenario: item.path, source_sha256: item.source_sha256, dependency_sha256: "old-dependencies", input_snapshot: "/private/inputs/run.yaml", status: "completed", output_root: "/tmp/run", started_at: 200, submitted_at: 50 }],
  } as StudioSnapshot;
  expect(scenarioStates(item, base)[1].state).toBe("stale");
  base.jobs[0].dependency_sha256 = "new-dependencies";
  expect(scenarioStates(item, base)[1].state).toBe("success");
});

test("scenarios open grouped by project, every scenario shows under its heading and saved views keep the ordering", async () => {
  const originalItems = snapshot.items;
  const originalProjects = snapshot.projects;
  const originalViews = snapshot.views;
  snapshot.projects = [{ id: "case", workspace, name: "Casework", description: "", updated_at: 1 }];
  snapshot.items = [{ ...originalItems[0], project_id: "case" }, originalItems[1]];
  snapshot.views = [{ name: "By project", kind: "scenario", search: "", folder: null, project_id: null, ungrouped: false, show_hidden: false, sort: "project" }];
  try {
    const { container } = render(<App />);
    await act(async () => {});
    const user = userEvent.setup();
    expect(container.querySelector("details.scenario-group")).toBeNull();
    // With no remembered view, the library opens grouped by project with every group expanded.
    expect([...container.querySelectorAll(".library-group-heading strong")].map((node) => node.textContent)).toEqual(["Casework", "Ungrouped"]);
    expect(screen.getByRole("button", { name: "Collapse Casework" })).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("button", { name: "Collapse Ungrouped" })).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("button", { name: "Open scenario Alpha" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Open scenario Bravo" })).toBeVisible();
    expect(await currentSort(user)).toBe("Group by project");
    await chooseSort(user, "Name A–Z");
    expect(container.querySelectorAll(".library-group-heading")).toHaveLength(0);
    expect(screen.getByRole("button", { name: "Open scenario Alpha" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Open scenario Bravo" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Views" }));
    await user.click(await screen.findByRole("menuitem", { name: "Apply saved view By project" }));
    expect([...container.querySelectorAll(".library-group-heading strong")].map((node) => node.textContent)).toEqual(["Casework", "Ungrouped"]);
    expect(screen.getByRole("button", { name: "Open scenario Alpha" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Open scenario Bravo" })).toBeVisible();
    const dialog = await manageViews(user);
    await user.type(within(dialog).getByRole("textbox", { name: "Saved view name" }), "Project layout");
    await user.click(within(dialog).getByRole("button", { name: "Save view" }));
    await waitFor(() => expect(useStudio().api!.request).toHaveBeenCalledWith("/v1/views", "POST", expect.objectContaining({ sort: "project" })));
    await waitFor(() => expect(useStudio().api!.saveLibraryView).toHaveBeenCalledWith(workspace, "scenarios", expect.objectContaining({ sort: "project" })));
  } finally { snapshot.items = originalItems; snapshot.projects = originalProjects; snapshot.views = originalViews; }
});

test("a project heading in the grouped library accepts a scenario drop", async () => {
  const originalItems = snapshot.items;
  const originalProjects = snapshot.projects;
  snapshot.projects = [{ id: "case", workspace, name: "Casework", description: "", updated_at: 1 }];
  snapshot.items = [originalItems[0], { ...originalItems[1], project_id: "case" }];
  try {
    const { container } = render(<App />);
    await act(async () => {});
    const user = userEvent.setup();
    await chooseSort(user, "Group by project");
    const heading = [...container.querySelectorAll(".library-group-heading")].find((node) => node.textContent?.startsWith("Casework"))!;
    const values = new Map<string, string>();
    const transfer = { types: ["application/x-evidenceforge-item"], effectAllowed: "", dropEffect: "", setData: (key: string, value: string) => values.set(key, value), getData: (key: string) => values.get(key) || "" };
    fireEvent.dragStart(screen.getByRole("button", { name: "Open scenario Alpha" }).closest(".scenario-row")!, { dataTransfer: transfer });
    fireEvent.dragOver(heading, { dataTransfer: transfer });
    expect(heading).toHaveClass("drop-target");
    fireEvent.drop(heading, { dataTransfer: transfer });
    await waitFor(() => expect(useStudio().api!.request).toHaveBeenCalledWith("/v1/items/alpha", "PATCH", { project_id: "case" }));
  } finally { snapshot.items = originalItems; snapshot.projects = originalProjects; }
});

test("packs list in one table and bundle groups start expanded with visible counts and independent toggles", async () => {
  const originalItems = snapshot.items;
  snapshot.items = [...originalItems, { ...originalItems[0], id: "pack", kind: "industry_pack" }, { ...originalItems[1], id: "org", kind: "organization_pack" }];
  try {
    const { container } = render(<App />);
    await act(async () => {});
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Packs" }));
    expect(container.querySelector(".pack-group")).toBeNull();
    expect(screen.getByRole("button", { name: "Open Alpha 2.0" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Open Bravo 2.0" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Bundles" }));
    await chooseSort(userEvent.setup(), "Group by scenario");
    const bundles = [...container.querySelectorAll<HTMLDetailsElement>(".bundle-group")];
    expect(bundles).toHaveLength(2);
    expect(bundles.every((group) => group.open)).toBe(true);
    expect(bundles[0].querySelector("summary")).toHaveTextContent("Alpha1");
    await user.click(bundles[0].querySelector("summary")!);
    expect(bundles[0].open).toBe(false);
    expect(bundles[1].open).toBe(true);
  } finally { snapshot.items = originalItems; }
});

test("Continue and the conversation list share newest-first recency order for this scenario only", async () => {
  const original = snapshot.conversations;
  snapshot.conversations = [
    { ...original[0], item_id: "bravo", updated_at: 2000000100 },
    { ...original[0], id: "old-active", title: "Older active turn", active: true, updated_at: 100 },
    { ...original[1], title: "Newest completed turn", updated_at: 2000000000 },
    { ...original[1], id: "recent-active", title: "Latest active turn", active: true, updated_at: 200 },
  ];
  try {
    const user = userEvent.setup();
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    expect(screen.getByRole("button", { name: "Continue" }).title).toContain("Newest completed turn");
    await user.click(screen.getByRole("button", { name: "Author", exact: true }));
    const region = screen.getByRole("region", { name: "Author" });
    expect(within(region).getAllByRole("button", { name: /^Open / }).map((button) => button.getAttribute("aria-label"))).toEqual([
      "Open Newest completed turn", "Open Latest active turn", "Open Older active turn",
    ]);
    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect(screen.getByRole("button", { name: "Rename conversation Newest completed turn" })).toBeTruthy();
    expect(useStudio().api!.request).toHaveBeenCalledWith("/v1/conversations/chat-2/history");
    expect(vi.mocked(useStudio().api!.request).mock.calls.some(([path, method]) => path === "/v1/conversations" && method === "POST")).toBe(false);
  } finally { snapshot.conversations = original; }
});

test("conversation ordering uses recency then ID when no turns are active", () => {
  const chats = snapshot.conversations;
  const ordered = workspaceConversations([
    { ...chats[0], id: "z", updated_at: 5 }, { ...chats[1], id: "b", updated_at: 10 },
    { ...chats[1], id: "a", updated_at: 10 }, { ...chats[0], item_id: "bravo", updated_at: 100 },
  ], "alpha");
  expect(ordered.map((chat) => chat.id)).toEqual(["a", "b", "z"]);
});

test("workspace opens on an Overview with a readiness strip, section tabs and no inline source path", async () => {
  const user = userEvent.setup();
  const { container } = await renderExpandedApp();
  await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
  const tabs = screen.getByRole("tablist", { name: "Workspace sections" });
  expect(within(tabs).getAllByRole("tab").map((entry) => entry.getAttribute("aria-label"))).toEqual(["Overview", "Author", "Environment", "Validate", "Visualize", "Generate & Evaluate"]);
  expect(within(tabs).getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
  const readiness = screen.getByRole("region", { name: "Readiness" });
  expect(within(readiness).getAllByRole("listitem").map((entry) => entry.querySelector("strong")?.textContent)).toEqual(["Author", "Validate", "Visualize", "Generate", "Evaluate"]);
  expect(screen.queryByRole("region", { name: "Scenario YAML" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Score a run" })).toBeNull();
  for (const name of ["Author", "Environment", "Generate & Evaluate"]) {
    expect(within(screen.getByRole("region", { name, exact: true })).getByRole("button", { name, exact: true })).toHaveAttribute("aria-expanded", "false");
  }
  expect(container.querySelector(".workspace-heading .path-value")).toBeNull();
  await user.click(within(tabs).getByRole("tab", { name: "Generate & Evaluate" }));
  expect(within(tabs).getByRole("tab", { name: "Generate & Evaluate" })).toHaveAttribute("aria-selected", "true");
  expect(screen.getByRole("button", { name: "Generate & Evaluate", exact: true })).toHaveAttribute("aria-expanded", "true");
  expect(screen.queryByRole("region", { name: "Environment", exact: true })).toBeNull();
  await user.click(within(tabs).getByRole("tab", { name: "Overview" }));
  expect(screen.getByRole("region", { name: "Environment", exact: true })).toBeVisible();
});

test("validation recommends Visualize and generation is available before and after opening it", async () => {
  const { jobs, validations } = snapshot;
  snapshot.jobs = [];
  snapshot.validations = { alpha: { source_sha256: "sha-alpha", completed_at: 1800000000,
    result: { exit_code: 0, error: "", report: { valid: true, issues: [] } } } };
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    const readiness = screen.getByRole("region", { name: "Readiness" });
    expect(within(screen.getByRole("region", { name: "Generate & Evaluate" })).getByRole("button", { name: "Generate", exact: true })).toBeEnabled();
    await user.click(within(readiness).getByRole("button", { name: "Visualize network", exact: true }));
    expect(screen.getByRole("tab", { name: "Visualize" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("region", { name: "Visualize" })).toBeVisible();
    await user.click(screen.getByRole("tab", { name: "Generate & Evaluate" }));
    const returnedReadiness = within(screen.getByRole("region", { name: "Readiness" }));
    expect(returnedReadiness.getByRole("button", { name: "Generate", exact: true })).toBeEnabled();
    expect(returnedReadiness.getByRole("button", { name: "Visualize: Review diagram" })).toBeEnabled();
  } finally { snapshot.jobs = jobs; snapshot.validations = validations; }
});

test("returning from chat preserves the draft and expanded workspace sections", async () => {
  const user = userEvent.setup();
  await renderExpandedApp();
  await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
  await user.click(screen.getByRole("button", { name: "Generate & Evaluate", exact: true }));
  await user.click(screen.getByRole("button", { name: /^Author: / }));
  const draft = screen.getByRole("textbox", { name: "Message to Codex" });
  await user.type(draft, "Keep this unsent draft");
  const historyCalls = vi.mocked(useStudio().api!.request).mock.calls.filter(([path]) => path === "/v1/conversations/chat-1/history").length;
  await user.click(screen.getByRole("button", { name: "Back to workspace" }));
  expect(screen.getByRole("button", { name: "Generate & Evaluate", exact: true })).toHaveAttribute("aria-expanded", "true");
  expect(screen.queryByRole("textbox", { name: "Message to Codex" })).toBeNull();
  await user.click(screen.getByRole("button", { name: /^Author: / }));
  expect(screen.getByRole("textbox", { name: "Message to Codex" })).toHaveValue("Keep this unsent draft");
  expect(vi.mocked(useStudio().api!.request).mock.calls.filter(([path]) => path === "/v1/conversations/chat-1/history")).toHaveLength(historyCalls);
});

test("collapsed Generation shows every live progress stream and retains progress after updates", async () => {
  const original = snapshot.jobs;
  snapshot.jobs = [{ ...original[0], submitted_at: 10 }, { ...original[1], submitted_at: 20, scenario: original[0].scenario }];
  try {
    const user = userEvent.setup();
    const view = await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    const generation = screen.getByRole("region", { name: "Generate & Evaluate" });
    expect(within(generation).getAllByRole("progressbar").map((bar) => bar.getAttribute("aria-valuenow"))).toEqual(["75", "25"]);
    snapshot.jobs = [{ ...snapshot.jobs[0], progress: { ...snapshot.jobs[0].progress!, completed_hours: 3 } }, snapshot.jobs[1]];
    view.rerender(<App />);
    expect(within(generation).getAllByRole("progressbar").map((bar) => bar.getAttribute("aria-valuenow"))).toEqual(["75", "38"]);
    await user.click(within(generation).getByRole("button", { name: /Run 2/ }));
    await waitFor(() => expect(view.container.querySelector("#workspace-run-job-2 .run-inspection")).toBeVisible());
  } finally { snapshot.jobs = original; }
});

test("folded Runs summarizes the latest generation and only its evaluation", async () => {
  const original = snapshot.jobs;
  const request = vi.mocked(useStudio().api!.request);
  snapshot.jobs = [
    { ...original[0], source_sha256: "sha-alpha", status: "completed", submitted_at: 100, started_at: 900 },
    { id: "evaluation-1", kind: "evaluation", status: "completed", generation_id: "job-1", output_root: "/tmp/run", scorecard: { overall_score: 98, acceptance_passed: true }, created_at: 950 },
    { ...original[0], id: "new-run", status: "queued", submitted_at: 200, started_at: null, source_sha256: "sha-alpha", progress: null },
  ];
  try {
    const user = userEvent.setup();
    const view = await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    const runs = screen.getByRole("region", { name: "Generate & Evaluate", exact: true });
    expect(within(runs).getByRole("button", { name: "Generate & Evaluate", exact: true })).toHaveAttribute("aria-expanded", "false");
    expect(runs.querySelector("header")).toHaveTextContent("Queued");
    expect(runs.querySelector("header .summary-score")).toHaveTextContent("Score · Not evaluated");
    expect(runs.querySelector("header")).toHaveTextContent("Latest run ·");
    expect(runs.querySelector("header")).toHaveTextContent("2 runs · 1 queued");
    expect(runs.querySelector("header")).not.toHaveTextContent("98/100");
    expect(request.mock.calls.some(([path]) => path.endsWith("/scorecard"))).toBe(false);
    snapshot.jobs = [...snapshot.jobs.slice(0, 2), { ...snapshot.jobs[2], status: "completed" },
      { ...snapshot.jobs[1], id: "new-eval", generation_id: "new-run", created_at: 300, scorecard: { overall_score: 92, acceptance_passed: false, total_records: 2000 } }];
    view.rerender(<App />);
    expect(runs.querySelector("header")).toHaveTextContent("Failed · 92/100 · 2,000 records");
    expect(runs.querySelector("header .summary-score")).toHaveClass("score-error");
    expect(within(runs).getByLabelText(/Failed acceptance · 92\/100/)).toHaveClass("tone-err");
    expect(within(runs).getByLabelText(/Generation: Generation completed/)).toHaveClass("tone-ok");
  } finally { snapshot.jobs = original; }
});


test("collapsed environment and validation report dependency identities, findings and freshness", async () => {
  const originalDependencies = snapshot.dependencies;
  const originalValidations = snapshot.validations;
  snapshot.dependencies = { alpha: { ready: false, fingerprint: "packs", changed_at: 100, rows: [
    { key: "pack", kind: "pack", label: "team:industry:healthcare@2.0.0", status: "missing", detail: "Import required version" },
    { key: "include", kind: "include", label: "users.yaml", status: "available", detail: "Available" },
  ] } };
  snapshot.validations = { alpha: { source_sha256: "old", dependency_sha256: "old-packs", completed_at: 10, result: { exit_code: 1, error: "", report: { valid: false, issues: [{ severity: "error" }, { severity: "warning" }] } } } };
  try {
    await renderExpandedApp();
    await userEvent.setup().click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    const environment = screen.getByRole("region", { name: "Environment", exact: true });
    expect(environment.querySelector("header")).toHaveTextContent("1 dependency error · 1 pack · 1 include");
    expect(within(environment).getByLabelText(/Environment: team:industry:healthcare@2.0.0/)).toHaveClass("tone-err");
    const validation = screen.getByRole("region", { name: "Validate", exact: true });
    expect(validation.querySelector("header")).toHaveTextContent("Needs changes · 1 error · 1 warning");
    expect(validation.querySelector("header")).toHaveTextContent("Out of date");
    expect(sectionToggle("Validate")).toHaveAttribute("aria-expanded", "false");
    expect(within(screen.getByRole("region", { name: "Generate & Evaluate", exact: true })).getByRole("button", { name: "Generate", exact: true })).toBeDisabled();
  } finally { snapshot.dependencies = originalDependencies; snapshot.validations = originalValidations; }
});

test("workspace has one row per owned or imported run and keeps the global Bundles page", async () => {
  const originalImports = snapshot.imported_bundles;
  snapshot.imported_bundles = [{ id: "imported", workspace, root: "/external/bundle", scenario_name: "Alpha", scenario_version: "2.0", created_at: 20, size_bytes: 2048, manifest_sha256: "digest" }];
  try {
    const user = userEvent.setup();
    const { container } = await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    expect(screen.queryByRole("region", { name: "Bundles", exact: true })).toBeNull();
    expect(screen.queryByRole("region", { name: "Scoring", exact: true })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Generate & Evaluate", exact: true }));
    expect(container.querySelectorAll(".scenario-runs .library-table-body > li")).toHaveLength(2);
    expect(container.querySelector("#workspace-run-job-1")).toBeTruthy();
    expect(container.querySelector("#bundle-imported")).toBeTruthy();
    const ids = [...container.querySelectorAll("[id]")].map((element) => element.id);
    expect(new Set(ids).size).toBe(ids.length);
    await user.click(screen.getByRole("button", { name: "Bundles", exact: true }));
    expect(screen.getByRole("heading", { name: "Bundles", exact: true })).toBeTruthy();
  } finally { snapshot.imported_bundles = originalImports; }
});


test("a long workspace description expands inline without creating another section", async () => {
  const originalItems = snapshot.items;
  const scroll = Object.getOwnPropertyDescriptor(HTMLParagraphElement.prototype, "scrollHeight");
  const height = Object.getOwnPropertyDescriptor(HTMLParagraphElement.prototype, "clientHeight");
  Object.defineProperty(HTMLParagraphElement.prototype, "scrollHeight", { configurable: true, get: () => 100 });
  Object.defineProperty(HTMLParagraphElement.prototype, "clientHeight", { configurable: true, get: () => 40 });
  snapshot.items = [{ ...originalItems[0], description: "A long description. ".repeat(50) }, originalItems[1]];
  try {
    const user = userEvent.setup();
    const { container } = await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    expect(container.querySelector(".workspace-description")).not.toHaveClass("expanded");
    await user.click(screen.getByRole("button", { name: "Show full description" }));
    expect(container.querySelector(".workspace-description")).toHaveClass("expanded");
    await user.click(screen.getByRole("button", { name: "Show less" }));
    expect(container.querySelector(".workspace-description")).not.toHaveClass("expanded");
    expect(screen.queryByRole("region", { name: "Description" })).toBeNull();
  } finally {
    snapshot.items = originalItems;
    if (scroll) Object.defineProperty(HTMLParagraphElement.prototype, "scrollHeight", scroll);
    else Reflect.deleteProperty(HTMLParagraphElement.prototype, "scrollHeight");
    if (height) Object.defineProperty(HTMLParagraphElement.prototype, "clientHeight", height);
    else Reflect.deleteProperty(HTMLParagraphElement.prototype, "clientHeight");
  }
});


test("Environment is green when ready and refreshes dependencies without opening its details", async () => {
  const original = snapshot.dependencies;
  const request = vi.mocked(useStudio().api!.request);
  const implementation = request.getMockImplementation()!;
  let finish!: () => void;
  snapshot.dependencies = { alpha: { ready: true, fingerprint: "ready", rows: [
    { key: "pack", kind: "pack", label: "team:industry:healthcare@2.0.0", status: "available", detail: "Exact version verified" },
  ] } };
  request.mockImplementation((path, ...args) => path.endsWith("/dependencies/refresh") ? new Promise((resolve) => { finish = () => resolve(snapshot.dependencies!.alpha); }) : implementation(path, ...args));
  try {
    const view = await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    const environment = screen.getByRole("region", { name: "Environment", exact: true });
    const toggle = within(environment).getByRole("button", { name: "Environment", exact: true });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(within(environment).getByLabelText(/Environment: All required pack versions/)).toHaveClass("tone-ok");
    const refresh = within(environment).getByRole("button", { name: "Refresh environment" });
    await user.click(refresh);
    expect(request).toHaveBeenCalledWith("/v1/scenarios/alpha/dependencies/refresh", "POST", undefined, 180000);
    expect(refresh).toBeDisabled();
    expect(within(environment).getByLabelText(/Environment: Checking current/)).toHaveClass("tone-info");
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    snapshot.dependencies.alpha = { ready: false, fingerprint: "missing", rows: [
      { key: "pack", kind: "pack", label: "team:industry:healthcare@2.0.0", status: "missing", detail: "Import the exact version" },
    ] };
    await act(async () => finish());
    view.rerender(<App />);
    expect(useStudio().reload).toHaveBeenCalled();
    expect(refresh).toBeEnabled();
    expect(within(environment).getByLabelText(/Environment: team:industry:healthcare/)).toHaveClass("tone-err");
    expect(request.mock.calls.some(([path]) => path.endsWith("/environment"))).toBe(false);
  } finally { snapshot.dependencies = original; request.mockImplementation(implementation); }
});

for (const kind of ["industry_pack", "organization_pack"] as const) {
  test(`Environment opens the referenced ${kind} workspace and switches the library section`, async () => {
    const originalItems = snapshot.items;
    const originalDependencies = snapshot.dependencies;
    const request = vi.mocked(useStudio().api!.request);
    const implementation = request.getMockImplementation()!;
    const type = kind === "industry_pack" ? "industry" : "organization";
    const pack = { ...originalItems[0], id: "selected-pack", kind, name: "Sector", version: "1.0.0", publisher: "team", pack_source: "workspace" as const, path: `${workspace}/.eforge/packs/team/${type}/Sector/1.0.0/pack.yaml`, hidden: true };
    const reference = `team:${type}:Sector@1.0.0`;
    snapshot.items = [...originalItems, { ...pack, id: "newer-pack", version: "2.0.0", hidden: false }, pack];
    snapshot.dependencies = { alpha: { ready: true, fingerprint: "ready", rows: [
      { key: reference, kind: "pack", label: reference, status: "available", detail: "Exact version verified", digest: "pack-digest", source: pack.path },
    ] } };
    const environment: EnvironmentReport = {
      source_sha256: "sha-alpha", project_root: workspace, valid: true, error: "", compiled_sha256: "compiled", authored_kind: "scenario-2.0",
      selected_packs: [{ source: "project", publisher: "team", type, name: "Sector", version: "1.0.0", digest: "pack-digest", location: `project:${reference}` }],
      effective_scenario: { environment: {} }, field_origins: {}, organization_model_origins: {}, catalog_origins: {}, catalog_field_origins: {}, merge_decisions: [], declarations: [],
      overlay_root: `${workspace}/.eforge/config`, overlay_files: [], overlays_truncated: false,
    };
    request.mockImplementation(async (path, ...args) => {
      if (path === "/v1/scenarios/alpha/environment") return environment;
      if (path === "/v1/packs/selected-pack/topology") return {
        source_sha256: pack.source_sha256, reference: `project:${reference}`, digest: "pack-digest",
        topology: { segments: [{ id: "segment:office", name: "office", cidr: "10.0.0.0/24", exposure: "internal", description: "" }], hosts: [], devices: [], findings: [] },
      };
      if (/^\/v1\/items\/[^/]+\/assets\?/.test(path)) return { revision: "compiled", category: "users", categories: [], total: 0, matching: 0, page: 0, page_size: 50, entries: [] };
      return implementation(path, ...args);
    });
    try {
      const user = userEvent.setup();
      const { container } = await renderExpandedApp();
      await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
      const region = screen.getByRole("region", { name: "Environment", exact: true });
      await user.click(within(region).getByRole("button", { name: "Environment", exact: true }));
      await user.click(await within(region).findByRole("button", { name: `Open ${reference} pack workspace` }));
      expect(screen.getByRole("heading", { name: "Sector", exact: true })).toBeVisible();
      expect(screen.getByTitle("Version 1.0.0")).toHaveTextContent("1.0.0");
      expect(screen.getByRole("region", { name: "Validate & Release", exact: true })).toBeVisible();
      expect(screen.getByRole("region", { name: "Assets", exact: true })).toBeVisible();
      expect(within(screen.getByRole("navigation", { name: "Main navigation" })).getByRole("button", { name: "Packs" })).toHaveClass("selected");
      expect(container.querySelector(".back-link")).toHaveTextContent("Packs");
      expect(pack.hidden).toBe(true);
      const packEnvironment = screen.queryByRole("tab", { name: "Visualize", exact: true });
      if (kind === "organization_pack") {
        expect(packEnvironment).toBeVisible();
        expect(within(screen.getByRole("tablist", { name: "Workspace sections" })).getAllByRole("tab").map((entry) => entry.getAttribute("aria-label")))
          .toEqual(["Overview", "Author", "Validate & Release", "Visualize", "Assets"]);
        await user.click(packEnvironment!);
        expect(await screen.findByRole("button", { name: /Segment office/ })).toBeVisible();
      } else {
        expect(packEnvironment).toBeNull();
      }
    } finally { snapshot.items = originalItems; snapshot.dependencies = originalDependencies; request.mockImplementation(implementation); }
  });
}

test("Environment loads lazily and reuses its inspection until inputs change or refresh is requested", async () => {
  const originalItems = snapshot.items;
  const originalDependencies = snapshot.dependencies;
  snapshot.dependencies = { alpha: { ready: true, fingerprint: "initial", rows: [] } };
  const request = vi.mocked(useStudio().api!.request);
  const original = request.getMockImplementation()!;
  const report = { source_sha256: "sha-alpha", valid: false, error: "Review this scenario", selected_packs: [], overlay_files: [] } as unknown as EnvironmentReport;
  let finish!: (value: EnvironmentReport) => void;
  let inspections = 0;
  request.mockImplementation((...args: Parameters<StudioApi["request"]>) => {
    if (args[0].endsWith("/dependencies/refresh")) return Promise.resolve(snapshot.dependencies!.alpha);
    if (args[0] === "/v1/scenarios/alpha/environment") {
      inspections++;
      return new Promise((resolve) => { finish = resolve; });
    }
    return original(...args);
  });
  try {
    const view = await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    const panel = screen.getByRole("region", { name: "Environment", exact: true });
    const toggle = within(panel).getByRole("button", { name: "Environment", exact: true });
    expect(inspections).toBe(0);
    await user.click(toggle);
    expect(inspections).toBe(1);
    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(panel.parentElement).toHaveAttribute("aria-busy", "true");
    await user.click(toggle);
    expect(inspections).toBe(1);
    await act(async () => finish(report));
    const finding = within(panel).getByText(/Review this scenario/);
    expect(finding).toBeVisible();
    const checkTime = within(panel).getByText(/^Checked /);
    const checkedText = checkTime.textContent;
    expect(checkTime.closest(".workspace-section-header")).not.toBeNull();
    expect(panel.querySelector(".workspace-operation-feedback")).toBeNull();
    await user.click(toggle);
    expect(finding).not.toBeVisible();
    await user.click(toggle);
    expect(finding).toBeVisible();
    expect(checkTime).toHaveTextContent(checkedText!);
    expect(inspections).toBe(1);
    await user.click(toggle);

    // Changes invalidate the retained inspection even while the section is collapsed.
    snapshot.items = originalItems.map((item) => item.id === "alpha" ? { ...item, source_sha256: "edited" } : item);
    view.rerender(<App />);
    await waitFor(() => expect(inspections).toBe(2));
    await act(async () => finish({ ...report, source_sha256: "edited" }));
    snapshot.dependencies = { alpha: { ready: true, fingerprint: "updated-config-and-packs", rows: [] } };
    view.rerender(<App />);
    await waitFor(() => expect(inspections).toBe(3));
    await act(async () => finish({ ...report, source_sha256: "edited" }));
    await user.click(within(panel).getByRole("button", { name: "Refresh environment" }));
    await waitFor(() => expect(inspections).toBe(4));
    await act(async () => finish({ ...report, source_sha256: "edited" }));
    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(inspections).toBe(4);
  } finally { request.mockImplementation(original); snapshot.items = originalItems; snapshot.dependencies = originalDependencies; }
});

test("Visualize and Environment share one lazily resolved scenario revision", async () => {
  const apiRequest = vi.mocked(useStudio().api!.request);
  const original = apiRequest.getMockImplementation()!;
  const originalConversations = snapshot.conversations;
  const created = { ...originalConversations[0], id: "network-question", title: "New conversation", thread_id: null };
  snapshot.conversations = [...originalConversations, created];
  let captured: unknown;
  const path = "/v1/scenarios/alpha/environment";
  const report: EnvironmentReport = {
    source_sha256: "sha-alpha", project_root: workspace, valid: true, error: "", compiled_sha256: "compiled",
    authored_kind: "scenario-2.0", selected_packs: [], effective_scenario: { environment: {} }, field_origins: {},
    organization_model_origins: {}, catalog_origins: {}, catalog_field_origins: {}, merge_decisions: [], declarations: [],
    overlay_root: `${workspace}/.eforge/config`, overlay_files: [], overlays_truncated: false,
    topology: { segments: [{ id: "segment:office", name: "office", cidr: "10.0.0.0/24", exposure: "internal", description: "" }], hosts: [], devices: [], findings: [] },
  };
  apiRequest.mockImplementation(async (...args) => {
    if (args[0] === path) return report;
    if (args[0] === "/v1/conversations" && args[1] === "POST") {
      captured = (args[2] as { network_context: unknown }).network_context;
      return created;
    }
    if (args[0] === "/v1/conversations/network-question/chat") return {
      seq: 0, turns: [], queue: [], active_turn_id: null, queue_paused: false, view: { network_context: captured },
    };
    if (args[0].startsWith("/v1/items/alpha/assets?")) return { revision: "compiled", category: "users", categories: [], total: 0, matching: 0, page: 0, page_size: 50, entries: [] };
    return original(...args);
  });
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    await user.click(within(screen.getByRole("region", { name: "Readiness" })).getByRole("button", { name: "Visualize: Review diagram" }));
    expect(screen.getByRole("tab", { name: "Visualize" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByRole("button", { name: /Segment office/ })).toBeVisible();
    expect(screen.queryByRole("heading", { name: "Assets" })).toBeNull();
    await user.click(screen.getByRole("tab", { name: "Environment" }));
    expect(screen.queryByRole("heading", { name: "Network diagram" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Open network diagram" }));
    expect(screen.getByRole("button", { name: /Segment office/ })).toBeVisible();
    expect(apiRequest.mock.calls.filter(([endpoint]) => endpoint === path)).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: /Segment office/ }));
    await user.click(screen.getByRole("button", { name: "Ask about this", exact: true }));
    expect(await screen.findByRole("textbox", { name: "Message to Codex" })).toBeVisible();
    expect(captured).toMatchObject({ revision: "compiled", selected_id: "segment:office", topology: report.topology });
    expect(apiRequest.mock.calls.some(([endpoint]) => endpoint.endsWith("/messages"))).toBe(false);
  } finally {
    apiRequest.mockImplementation(original);
    snapshot.conversations = originalConversations;
  }
});

test("Environment refresh remains busy through inspection and shows inspection failures inline", async () => {
  const originalDependencies = snapshot.dependencies;
  snapshot.dependencies = { alpha: { ready: true, fingerprint: "same-dependencies", rows: [] } };
  const request = vi.mocked(useStudio().api!.request);
  const original = request.getMockImplementation()!;
  const report = { source_sha256: "sha-alpha", valid: false, error: "Scenario needs repair", selected_packs: [], overlay_files: [] } as unknown as EnvironmentReport;
  let inspections = 0;
  let finish!: (value: EnvironmentReport) => void;
  let fail!: (error: Error) => void;
  request.mockImplementation((...args: Parameters<StudioApi["request"]>) => {
    if (args[0].endsWith("/dependencies/refresh")) return Promise.resolve(snapshot.dependencies!.alpha);
    if (args[0] === "/v1/scenarios/alpha/environment") {
      if (++inspections === 1) return Promise.resolve(report);
      return new Promise((resolve, reject) => { finish = resolve; fail = reject; });
    }
    return original(...args);
  });
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    const panel = screen.getByRole("region", { name: "Environment", exact: true });
    await user.click(within(panel).getByRole("button", { name: "Environment", exact: true }));
    await within(panel).findByText(/Scenario needs repair/);
    const refresh = within(panel).getByRole("button", { name: "Refresh environment" });
    await user.click(refresh);
    await waitFor(() => expect(inspections).toBe(2));
    expect(refresh).toBeDisabled();
    expect(within(panel).getByText("Refreshing environment…")).toBeVisible();
    await act(async () => finish(report));
    await waitFor(() => expect(refresh).toBeEnabled());
    expect(within(panel).getByText(/^Checked /)).toBeVisible();
    await user.click(refresh);
    await waitFor(() => expect(inspections).toBe(3));
    await act(async () => fail(new Error("Cannot inspect scenario files")));
    expect(within(panel).getByText("Error: Cannot inspect scenario files")).toBeVisible();
    expect(refresh).toBeEnabled();
  } finally { request.mockImplementation(original); snapshot.dependencies = originalDependencies; }
});

test("Environment refresh failures recover the header action and keep existing status", async () => {
  const original = snapshot.dependencies;
  const request = vi.mocked(useStudio().api!.request);
  const implementation = request.getMockImplementation()!;
  snapshot.dependencies = { alpha: { ready: true, fingerprint: "ready", rows: [] } };
  request.mockImplementation((path, ...args) => path.endsWith("/dependencies/refresh") ? Promise.reject(new Error("Cannot inspect pack files")) : implementation(path, ...args));
  try {
    await renderExpandedApp();
    await userEvent.setup().click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    const environment = screen.getByRole("region", { name: "Environment", exact: true });
    await userEvent.setup().click(within(environment).getByRole("button", { name: "Refresh environment" }));
    await screen.findByText(/Cannot inspect pack files/);
    expect(within(environment).getByRole("button", { name: "Refresh environment" })).toBeEnabled();
    expect(within(environment).getByLabelText(/Environment: All required pack versions/)).toHaveClass("tone-ok");
  } finally { snapshot.dependencies = original; request.mockImplementation(implementation); }
});


test("workspace status marks unverified legacy inputs as a warning and keeps the scoring failure", async () => {
  const originalJobs = snapshot.jobs;
  const originalDependencies = snapshot.dependencies;
  const originalItems = snapshot.items;
  snapshot.dependencies = { alpha: { ready: true, fingerprint: "current", changed_at: 200, rows: [] } };
  snapshot.jobs = [
    { ...originalJobs[0], status: "completed", source_sha256: "sha-alpha", submitted_at: 100, dependency_sha256: undefined },
    { id: "score", kind: "evaluation", status: "completed", status_message: "", generation_id: "job-1", output_root: originalJobs[0].output_root, created_at: 150, scorecard: { overall_score: 96, acceptance_passed: false } },
  ];
  try {
    const view = await renderExpandedApp();
    const libraryRow = screen.getByRole("button", { name: "Open scenario Alpha" }).closest(".scenario-row") as HTMLElement;
    const pill = within(libraryRow).getByText("Failed acceptance").closest(".status-pill") as HTMLElement;
    expect(pill).toHaveClass("tone-err");
    expect(pill.getAttribute("aria-label")).toMatch(/Generation: Generation completed[\s\S]*Inputs unverified/);
    expect(pill.getAttribute("aria-label")).toMatch(/Evaluation: Failed acceptance · 96\/100[\s\S]*Inputs unverified/);
    await userEvent.setup().click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    const generation = screen.getByRole("region", { name: "Generate & Evaluate", exact: true });
    const scoring = generation;
    expect(within(generation).getByLabelText(/Generation: Generation completed/)).toHaveClass("tone-warn");
    expect(within(scoring).getByLabelText(/Evaluation: Failed acceptance · 96\/100/)).toHaveClass("tone-err");
    expect(generation.querySelector("header")).toHaveTextContent("Inputs unverified");
    expect(generation.querySelector("header .summary-review .summary-inputs")).toHaveTextContent("Inputs unverified");
    expect(scoring.querySelector("header")).toHaveTextContent("Failed · 96/100");
    expect(scoring.querySelector("header .summary-score")).toHaveTextContent("Score · Failed · 96/100");
    expect(scoring.querySelector("header .summary-score")).toHaveClass("score-error");
    expect(within(scoring).getByText("Inputs unverified")).toHaveAttribute("title", expect.stringContaining("no dependency fingerprint"));
    expect(within(generation).queryByText("Inputs changed")).toBeNull();
    expect(generation.querySelector(".state-stale")).toBeNull();
    expect(scoring.querySelector(".state-stale")).toBeNull();
    snapshot.items = [{ ...originalItems[0], source_sha256: "changed-source" }, originalItems[1]];
    view.rerender(<App />);
    expect(within(generation).getByText("Inputs changed")).toBeVisible();
    // After an edit, the pills match the readiness strip: both results are stale for this revision.
    expect(within(generation).getByLabelText(/Generation: Generation was completed for an older scenario revision/)).toHaveClass("tone-warn");
    expect(within(scoring).getByLabelText(/Evaluation: Evaluation was completed for an older scenario revision/)).toHaveClass("tone-warn");
    expect(scoring.querySelector("header .summary-score")).toHaveTextContent("Score · Failed · 96/100");
    await userEvent.setup().click(within(generation).getByRole("button", { name: "Generate & Evaluate", exact: true }));
    expect(generation.querySelector("header .summary-inputs")).toHaveTextContent("Inputs changed");
    const row = view.container.querySelector("#workspace-run-job-1")!;
    expect(row.querySelector(".run-score-summary")).toHaveTextContent("Failed · 96/100");
    expect(row.querySelector(".summary-inputs")).toHaveTextContent("Inputs changed");
  } finally { snapshot.jobs = originalJobs; snapshot.dependencies = originalDependencies; snapshot.items = originalItems; }
});

for (const kind of ["industry_pack", "organization_pack"] as const) {
  test(`${kind} exposes workspace version deletion while protecting bundled versions`, async () => {
    const originalItems = snapshot.items;
    const api = useStudio().api!;
    const request = vi.mocked(api.request);
    const implementation = request.getMockImplementation()!;
    const pack = { ...originalItems[0], id: "deletable", kind, name: "office", version: "1.0.0", pack_source: "workspace" as const };
    snapshot.items = [pack, { ...pack, id: "bundled", version: "2.0.0", pack_source: "bundled" }];
    request.mockImplementation(async (path, ...args) => {
      if (path === "/v1/packs/deletable/deletion") return { reference: "training:industry:office@1.0.0", revision: "review", files: 9, removable: false, consumers: ["Scenario: practice"], affected: [{ kind: "scenario", name: "practice", version: "", path: "/scenario" }], problems: [] };
      return implementation(path, ...args);
    });
    try {
      await renderExpandedApp();
      const user = userEvent.setup();
      await user.click(within(screen.getByRole("navigation", { name: "Main navigation" })).getByRole("button", { name: "Packs" }));
      await expandLibraryGroups(".pack-group");
      await user.click(screen.getByRole("button", { name: "Options for office 2.0.0" }));
      expect(screen.queryByRole("menuitem", { name: "Delete version…" })).not.toBeInTheDocument();
      await user.keyboard("{Escape}");
      await user.click(screen.getByRole("button", { name: "Options for office 1.0.0" }));
      await user.click(screen.getByRole("menuitem", { name: "Delete version…" }));
      const dialog = await screen.findByRole("dialog", { name: "Delete office 1.0.0?" });
      await user.click(within(dialog).getByText("Affected items (1)"));
      expect(within(dialog).getByText("practice")).toBeVisible();
      expect(within(dialog).getByRole("button", { name: "Delete version" })).toBeDisabled();
      await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
      expect(request.mock.calls.some(([, method]) => method === "POST")).toBe(false);
      await user.click(screen.getByRole("button", { name: "Open office 1.0.0" }));
      expect(screen.getByRole("button", { name: "Validate & Release" })).toBeVisible();
      await user.click(screen.getByRole("button", { name: "Options for office 1.0.0" }));
      expect(screen.getByRole("menuitem", { name: "Delete version…" })).toBeVisible();
    } finally { snapshot.items = originalItems; request.mockImplementation(implementation); }
  });
}

test("missing scenario opens recovery instead of artifact operations", async () => {
  const previous = snapshot.missing_sources;
  snapshot.missing_sources = ["alpha"];
  try {
    await renderExpandedApp();
    expect(screen.getAllByText("Source missing").length).toBeGreaterThan(0);
    await userEvent.setup().click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    expect(screen.getByRole("region", { name: "Missing scenario source" })).toBeVisible();
    expect(screen.getByRole("textbox", { name: "Scenario YAML path" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Validate scenario" })).toBeNull();
  } finally { snapshot.missing_sources = previous; }
});

test("scenario library shows the latest release and expands its family to previous versions and drafts", async () => {
  const originalItems = snapshot.items;
  const originalGroups = snapshot.artifact_groups;
  snapshot.items = [
    { ...originalItems[0], id: "old-release", path: `${workspace}/old.yaml`, display_name: "Previous release", version: "1.0.9" },
    { ...originalItems[0], id: "current-release", path: `${workspace}/current.yaml`, display_name: "Current release", version: "1.0.10" },
    { ...originalItems[0], id: "active-draft", path: `${workspace}/draft.yaml`, display_name: "Active draft", version: "" },
  ];
  snapshot.artifact_groups = Object.fromEntries(snapshot.items.map((entry) => [entry.id, {
    key: "release-family", name: entry.name, publisher: "testing", published_version: entry.version || null,
  }]));
  try {
    await renderExpandedApp();
    expect(screen.getByRole("button", { name: "Open scenario Current release" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Open scenario Active draft" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Open scenario Previous release" })).toBeNull();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Show 2 other versions of Current release" }));
    expect([...document.querySelectorAll(".scenario-row.family-member .scenario-row-title strong")].map((node) => node.textContent)).toEqual(["Active draft", "Previous release"]);
    await user.click(screen.getByRole("button", { name: "Hide 2 other versions of Current release" }));
    expect(screen.queryByRole("button", { name: "Open scenario Previous release" })).toBeNull();
  } finally {
    snapshot.items = originalItems;
    snapshot.artifact_groups = originalGroups;
  }
});

test("the scenario library keeps related versions and drafts in their assigned projects", async () => {
  const { items, projects, artifact_groups } = snapshot;
  const release = { ...items[0], id: "release", name: "INC001", display_name: "Original release", project_id: "talos", version: "1.0.0" };
  const prior = { ...release, id: "prior", display_name: "Prior release", version: "0.9.0" };
  const draft = { ...release, id: "draft", display_name: "Moved draft", project_id: "talus", version: "" };
  snapshot.projects = [
    { id: "talos", workspace, name: "Talos Enterprises", description: "", updated_at: 1 },
    { id: "talus", workspace, name: "Talus Enterprises", description: "", updated_at: 1 },
  ];
  snapshot.items = [release, prior, draft];
  snapshot.artifact_groups = Object.fromEntries(snapshot.items.map((item) => [item.id, {
    key: "shared-family", name: item.name, publisher: "testing", published_version: item.version || null,
  }]));
  try {
    await renderExpandedApp();
    const user = userEvent.setup();
    const library = within(screen.getByRole("list", { name: "Scenario library" }));
    const rowTitles = () => Array.from(
      library.getAllByRole("listitem"), (row) => row.querySelector("strong")?.textContent,
    );
    expect(rowTitles()).toEqual(["Talos Enterprises", "Original release", "Talus Enterprises", "Moved draft"]);
    expect(screen.getByRole("button", { name: "All scenarios" })).toHaveTextContent("2");
    expect(screen.getByRole("button", { name: "Open project Talus Enterprises" })).toHaveTextContent("1");
    await user.click(library.getByRole("button", { name: "Show 1 other version of Original release" }));
    expect(rowTitles()).toEqual(["Talos Enterprises", "Original release", "Prior release", "Talus Enterprises", "Moved draft"]);
    await user.click(screen.getByRole("button", { name: "Open project Talus Enterprises" }));
    expect(library.getByRole("button", { name: "Open scenario Moved draft" })).toBeVisible();
    expect(library.queryByRole("button", { name: "Open scenario Original release" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "All scenarios" }));
    await chooseSort(user, "Name A–Z");
    expect(library.getByRole("button", { name: "Open scenario Moved draft" })).toBeVisible();
    expect(library.queryByRole("button", { name: "Collapse Talus Enterprises" })).toBeNull();
  } finally {
    snapshot.items = items;
    snapshot.projects = projects;
    snapshot.artifact_groups = artifact_groups;
  }
});

test("the sidebar logo goes to Scenarios like the navigation button and the version shows under Settings", async () => {
  const user = userEvent.setup();
  const { container } = await renderExpandedApp();
  const sidebar = container.querySelector<HTMLElement>("aside.sidebar")!;
  const version = sidebar.querySelector(".sidebar-bottom > .sidebar-version");
  expect(version?.tagName).toBe("P");
  expect(version).toHaveTextContent(new RegExp(`^Version ${__STUDIO_VERSION__.replace(/[.]/g, "\\.")}$`));
  expect(version?.previousElementSibling).toHaveTextContent("Settings");
  const logo = () => within(sidebar).getByRole("button", { name: "Go to Scenarios" });
  const scenariosNav = () => within(screen.getByRole("navigation", { name: "Main navigation" })).getByRole("button", { name: "Scenarios" });
  await user.click(screen.getByRole("button", { name: "Packs", exact: true }));
  expect(container.querySelector(".topbar-heading")).toHaveTextContent("Packs");
  await user.click(logo());
  expect(container.querySelector(".topbar-heading")).toHaveTextContent("Scenarios");
  expect(scenariosNav()).toHaveClass("selected");
  expect(screen.getByRole("button", { name: "Open scenario Alpha" })).toBeVisible();
  // From inside a workspace the logo leaves it for the library, as the Scenarios button does.
  await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
  expect(screen.getByRole("tablist", { name: "Workspace sections" })).toBeTruthy();
  await user.click(logo());
  expect(screen.queryByRole("tablist", { name: "Workspace sections" })).toBeNull();
  expect(screen.getByRole("button", { name: "Open scenario Alpha" })).toBeVisible();
});

test("library defaults: scenarios group by project, packs group by publisher, and only packs offer publisher grouping", async () => {
  const user = userEvent.setup();
  render(<App />);
  await act(async () => {});
  const sortOptions = async () => {
    await user.click(screen.getByRole("button", { name: "Views" }));
    const menu = screen.getByRole("menu");
    const options = within(menu).getAllByRole("menuitemradio").map((entry) => [entry.textContent, entry.getAttribute("aria-checked")]);
    await user.keyboard("{Escape}");
    return options;
  };
  expect(await sortOptions()).toEqual([["Name A–Z", "false"], ["Recently updated", "false"], ["Group by project", "true"]]);
  await user.click(screen.getByRole("button", { name: "Packs", exact: true }));
  await waitFor(async () => expect(await currentSort(user)).toBe("Group by publisher"));
  expect(await sortOptions()).toEqual([["Name A–Z", "false"], ["Recently updated", "false"], ["Group by project", "false"], ["Group by publisher", "true"]]);
});

test("a collapsed project group hides its rows and nested family until expanded and stays collapsed across navigation", async () => {
  const originalItems = snapshot.items;
  const originalProjects = snapshot.projects;
  const originalGroups = snapshot.artifact_groups;
  snapshot.projects = [{ id: "case", workspace, name: "Casework", description: "", updated_at: 1 }];
  snapshot.items = [
    { ...originalItems[0], id: "current-release", project_id: "case", path: `${workspace}/current.yaml`, display_name: "Current release", version: "1.0.10" },
    { ...originalItems[0], id: "old-release", project_id: "case", path: `${workspace}/old.yaml`, display_name: "Previous release", version: "1.0.9" },
    originalItems[1],
  ];
  snapshot.artifact_groups = {
    "current-release": { key: "release-family", name: "Alpha", publisher: "testing", published_version: "1.0.10" },
    "old-release": { key: "release-family", name: "Alpha", publisher: "testing", published_version: "1.0.9" },
  };
  const rowOrder = () => [...document.querySelectorAll(".library-group-heading strong, .scenario-row .scenario-row-title strong")].map((node) => node.textContent);
  try {
    render(<App />);
    await act(async () => {});
    const user = userEvent.setup();
    const casework = screen.getByRole("button", { name: "Collapse Casework" });
    expect(casework).toHaveAttribute("aria-expanded", "true");
    expect(casework).toHaveTextContent("Casework1");
    await user.click(screen.getByRole("button", { name: "Show 1 other version of Current release" }));
    expect(rowOrder()).toEqual(["Casework", "Current release", "Previous release", "Ungrouped", "Bravo"]);

    await user.click(casework);
    const collapsed = screen.getByRole("button", { name: "Expand Casework" });
    expect(collapsed).toHaveAttribute("aria-expanded", "false");
    expect(rowOrder()).toEqual(["Casework", "Ungrouped", "Bravo"]);
    expect(screen.queryByRole("button", { name: "Open scenario Current release" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Open scenario Previous release" })).toBeNull();
    expect(screen.getByRole("button", { name: "Collapse Ungrouped" })).toHaveAttribute("aria-expanded", "true");

    await user.click(collapsed);
    expect(screen.getByRole("button", { name: "Collapse Casework" })).toHaveAttribute("aria-expanded", "true");
    // The family keeps its own expanded state inside the reopened group.
    expect(rowOrder()).toEqual(["Casework", "Current release", "Previous release", "Ungrouped", "Bravo"]);
    expect(screen.getByRole("button", { name: "Hide 1 other version of Current release" })).toBeVisible();

    // A collapsed group stays collapsed when the library is left and reopened in this session.
    await user.click(screen.getByRole("button", { name: "Collapse Casework" }));
    await user.click(screen.getByRole("button", { name: "Packs", exact: true }));
    await user.click(within(screen.getByRole("navigation", { name: "Main navigation" })).getByRole("button", { name: "Scenarios" }));
    expect(screen.getByRole("button", { name: "Expand Casework" })).toHaveAttribute("aria-expanded", "false");
    expect(rowOrder()).toEqual(["Casework", "Ungrouped", "Bravo"]);
    await user.click(screen.getByRole("button", { name: "Expand Casework" }));
    expect(screen.getByRole("button", { name: "Open scenario Current release" })).toBeVisible();
  } finally { snapshot.items = originalItems; snapshot.projects = originalProjects; snapshot.artifact_groups = originalGroups; }
});

test("packs group by publisher with nested families, collapse per publisher, and publisher headings are not drop targets", async () => {
  const originalItems = snapshot.items;
  const originalProjects = snapshot.projects;
  const originalGroups = snapshot.artifact_groups;
  snapshot.projects = [{ id: "case", workspace, name: "Casework", description: "", updated_at: 1 }];
  const pack = (id: string, overrides: Partial<StudioSnapshot["items"][number]>) => ({ ...originalItems[0], id, path: `${workspace}/.eforge/packs/${id}/pack.yaml`, ...overrides });
  snapshot.items = [
    pack("sector-2", { kind: "industry_pack", name: "Sector", version: "2.0.0", publisher: "talos", publisher_display_name: "Talos" }),
    pack("sector-1", { kind: "industry_pack", name: "Sector", version: "1.0.0", publisher: "talos", publisher_display_name: "Talos" }),
    pack("official", { kind: "organization_pack", name: "Team", version: "1.0.0", publisher: "official", publisher_display_name: "EvidenceForge" }),
    pack("anonymous", { kind: "industry_pack", name: "Loose", version: "0.1.0" }),
  ];
  snapshot.artifact_groups = {
    "sector-2": { key: "sector-family", name: "Sector", publisher: "talos", published_version: "2.0.0" },
    "sector-1": { key: "sector-family", name: "Sector", publisher: "talos", published_version: "1.0.0" },
  };
  const order = () => [...document.querySelectorAll(".library-group-heading strong, .pack-row [aria-label^='Open ']")].map((node) => node.getAttribute("aria-label") || node.textContent);
  try {
    render(<App />);
    await act(async () => {});
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Packs", exact: true }));
    expect(order()).toEqual(["EvidenceForge", "Open Team 1.0.0", "Talos", "Open Sector 2.0.0", "Unknown publisher", "Open Loose 0.1.0"]);
    await user.click(screen.getByRole("button", { name: "Show 1 other version of Sector" }));
    expect(order()).toEqual(["EvidenceForge", "Open Team 1.0.0", "Talos", "Open Sector 2.0.0", "Open Sector 1.0.0", "Unknown publisher", "Open Loose 0.1.0"]);

    await user.click(screen.getByRole("button", { name: "Collapse Talos" }));
    expect(screen.getByRole("button", { name: "Expand Talos" })).toHaveAttribute("aria-expanded", "false");
    expect(order()).toEqual(["EvidenceForge", "Open Team 1.0.0", "Talos", "Unknown publisher", "Open Loose 0.1.0"]);

    // Dragging a pack onto a publisher heading does nothing: publishers are not projects.
    const heading = screen.getByRole("button", { name: "Collapse EvidenceForge" }).closest<HTMLElement>(".library-group-heading")!;
    const values = new Map<string, string>();
    const transfer = { types: ["application/x-evidenceforge-item"], effectAllowed: "", dropEffect: "", setData: (key: string, value: string) => values.set(key, value), getData: (key: string) => values.get(key) || "" };
    fireEvent.dragStart(screen.getByRole("button", { name: "Open Loose 0.1.0" }).closest(".pack-row")!, { dataTransfer: transfer });
    fireEvent.dragOver(heading, { dataTransfer: transfer });
    expect(heading).not.toHaveClass("drop-target");
    fireEvent.drop(heading, { dataTransfer: transfer });
    expect(useStudio().api!.request).not.toHaveBeenCalledWith("/v1/items/anonymous", "PATCH", expect.anything());

    // Project grouping keeps its own collapsed state, and its headings stay drop targets.
    await chooseSort(user, "Group by project");
    expect(order()).toEqual(["Ungrouped", "Open Loose 0.1.0", "Open Sector 2.0.0", "Open Sector 1.0.0", "Open Team 1.0.0"]);
    const ungrouped = screen.getByRole("button", { name: "Collapse Ungrouped" }).closest<HTMLElement>(".library-group-heading")!;
    fireEvent.dragOver(ungrouped, { dataTransfer: transfer });
    expect(ungrouped).toHaveClass("drop-target");
    fireEvent.dragEnd(screen.getByRole("button", { name: "Open Loose 0.1.0" }).closest(".pack-row")!, { dataTransfer: transfer });
    await chooseSort(user, "Group by publisher");
    expect(screen.getByRole("button", { name: "Expand Talos" })).toHaveAttribute("aria-expanded", "false");
  } finally { snapshot.items = originalItems; snapshot.projects = originalProjects; snapshot.artifact_groups = originalGroups; }
});

test("the Author card on Overview lists recent conversations that open directly", async () => {
  const original = snapshot.conversations;
  snapshot.conversations = [
    ...original,
    { ...original[0], id: "chat-3", title: "Tune noise", updated_at: 1799999800 },
    { ...original[0], id: "chat-4", title: "Add DNS", updated_at: 1799999700, needs_attention: true, active: true },
    { ...original[0], id: "other", item_id: "bravo", title: "Bravo chat", updated_at: 1800000500 },
  ];
  try {
    const user = userEvent.setup();
    await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
    const author = screen.getByRole("region", { name: "Author", exact: true });
    const recent = within(author).getByRole("list", { name: "Recent conversations" });
    // Only this scenario's conversations, newest first, as many as fit (three without layout measurement).
    expect(within(recent).getAllByRole("button").map((entry) => entry.getAttribute("aria-label"))).toEqual(["Open Initial design", "Open Revise timeline", "Open Tune noise"]);
    await user.click(within(screen.getByRole("tablist", { name: "Workspace sections" })).getByRole("tab", { name: "Author" }));
    expect(screen.queryByRole("list", { name: "Recent conversations" })).toBeNull();
    await user.click(within(screen.getByRole("tablist", { name: "Workspace sections" })).getByRole("tab", { name: "Overview" }));
    await user.click(screen.getByRole("button", { name: "Open Revise timeline" }));
    expect(await screen.findByRole("textbox", { name: "Message to Codex" })).toBeVisible();
    await waitFor(() => expect(useStudio().api!.request).toHaveBeenCalledWith("/v1/conversations/chat-2/history"));
  } finally { snapshot.conversations = original; }
});

test("in a conversation the breadcrumb title returns to the workspace like Back to workspace", async () => {
  const user = userEvent.setup();
  const { container } = await renderExpandedApp();
  await user.click(screen.getByRole("button", { name: "Open scenario Alpha" }));
  const topbar = container.querySelector<HTMLElement>(".topbar-title")!;
  const crumbs = () => [...topbar.children].map((node) => node.textContent?.trim());
  expect(crumbs()).toEqual(["Scenarios", "/", "Alpha"]);
  expect(within(topbar).queryByRole("button", { name: "Alpha" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Open Initial design" }));
  expect(screen.getByRole("textbox", { name: "Message to Codex" })).toBeVisible();
  expect(crumbs()).toEqual(["Scenarios", "/", "Alpha", "/", "Author"]);
  const title = within(topbar).getByRole("button", { name: "Alpha" });
  expect(title).toHaveAttribute("title", "Back to workspace");
  // The toolbar's own Back to workspace button is still there.
  expect(screen.getByRole("button", { name: "Back to workspace" })).toBeVisible();
  await user.click(title);
  expect(screen.queryByRole("textbox", { name: "Message to Codex" })).toBeNull();
  const tabs = screen.getByRole("tablist", { name: "Workspace sections" });
  expect(within(tabs).getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
  expect(crumbs()).toEqual(["Scenarios", "/", "Alpha"]);

  // Like the toolbar button, the title returns to the section that was open before the chat.
  await user.click(within(tabs).getByRole("tab", { name: "Generate & Evaluate" }));
  await user.click(screen.getByRole("button", { name: /^Author: / }));
  await user.click(within(topbar).getByRole("button", { name: "Alpha" }));
  expect(screen.queryByRole("textbox", { name: "Message to Codex" })).toBeNull();
  expect(within(screen.getByRole("tablist", { name: "Workspace sections" })).getByRole("tab", { name: "Generate & Evaluate" })).toHaveAttribute("aria-selected", "true");
  // The first crumb still leaves the workspace for the library.
  await user.click(within(topbar).getByRole("button", { name: "Scenarios" }));
  expect(screen.getByRole("button", { name: "Open scenario Alpha" })).toBeVisible();
});

test("Activity opens grouped by type and the Views menu switches to the dated timeline", async () => {
  const originalJobs = snapshot.jobs;
  snapshot.jobs = [
    { ...originalJobs[0], status: "completed", submitted_at: 10 },
    { id: "eval-1", kind: "evaluation", status: "completed", status_message: "", generation_id: "job-1", output_root: originalJobs[0].output_root, created_at: 30, scorecard: { overall_score: 90, acceptance_passed: true } },
  ];
  try {
    const user = userEvent.setup();
    const { container } = await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: /^Activity/ }));
    const groups = [...container.querySelectorAll<HTMLDetailsElement>("details.job-group")];
    expect(groups.map((group) => group.querySelector("summary > strong")?.textContent)).toEqual(["Generations", "Evaluations"]);
    expect(groups.every((group) => group.open && group.querySelector("summary > .disclosure-chevron"))).toBe(true);
    expect(container.querySelector(".job-timeline")).toBeNull();
    expect(screen.getByRole("button", { name: "Clear finished generations" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Clear finished evaluations" })).toBeEnabled();
    expect(screen.queryByRole("button", { name: /^Clear completed/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: "History actions for generations" }));
    expect(screen.getAllByRole("menuitem").map((entry) => entry.getAttribute("aria-label"))).toEqual(["Clear completed", "Clear finished"]);
    await user.keyboard("{Escape}");
    await user.click(groups[0].querySelector("summary")!);
    expect(groups[0].open).toBe(false);

    await user.click(screen.getByRole("button", { name: "Views" }));
    const menu = screen.getByRole("menu");
    expect(within(menu).getByText("Layout")).toBeVisible();
    expect(within(menu).getAllByRole("menuitemradio").map((entry) => [entry.textContent, entry.getAttribute("aria-checked")])).toEqual([["Grouped by type", "true"], ["Timeline", "false"]]);
    await user.click(within(menu).getByRole("menuitemradio", { name: "Timeline" }));
    expect(container.querySelector("details.job-group")).toBeNull();
    expect(container.querySelectorAll(".job-timeline-heading").length).toBeGreaterThan(0);
    expect([...container.querySelectorAll(".job-timeline .job-row")].map((entry) => entry.id)).toEqual(["job-eval-1", "job-job-1"]);
    expect(screen.getByRole("button", { name: "Clear finished jobs" })).toHaveTextContent("Clear finished");

    await chooseActivityLayout(user, "Grouped by type");
    expect(container.querySelectorAll("details.job-group")).toHaveLength(2);
    expect(container.querySelector(".job-timeline")).toBeNull();
  } finally { snapshot.jobs = originalJobs; }
});

test("Activity tab counts leave out jobs removed from Studio unless they are active", async () => {
  const originalJobs = snapshot.jobs;
  const originalRemoved = snapshot.removed_job_ids;
  const base = snapshot.jobs[0];
  snapshot.jobs = [
    { ...base, id: "failed-cleared", status: "failed" },
    { ...base, id: "failed-kept", status: "failed" },
    { ...base, id: "running-cleared", status: "running" },
    { ...base, id: "queued-cleared", status: "queued" },
  ];
  snapshot.removed_job_ids = ["failed-cleared", "running-cleared", "queued-cleared"];
  try {
    const user = userEvent.setup();
    const view = await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: /^Activity/ }));
    const filters = screen.getByRole("group", { name: "Show activity" });
    expect(within(filters).getAllByRole("button").map((entry) => entry.getAttribute("aria-label"))).toEqual(["All", "Running (1)", "Queued (1)", "Needs attention (1)", "Done"]);
    snapshot.removed_job_ids = [...snapshot.removed_job_ids, "failed-kept"];
    view.rerender(<App />);
    expect(within(filters).getAllByRole("button").map((entry) => entry.getAttribute("aria-label"))).toEqual(["All", "Running (1)", "Queued (1)", "Needs attention", "Done"]);
  } finally { snapshot.jobs = originalJobs; snapshot.removed_job_ids = originalRemoved; }
});

test("Clear finished removes jobs that cannot continue and keeps paused and resumable stopped runs", async () => {
  const originalJobs = snapshot.jobs;
  const base = { ...snapshot.jobs[0], progress: null };
  const request = vi.mocked(useStudio().api!.request);
  snapshot.jobs = [
    { ...base, id: "resumable", status: "stopped", can_resume: true, submitted_at: 40 },
    { ...base, id: "held", status: "paused", can_resume: true, submitted_at: 30 },
  ];
  try {
    const user = userEvent.setup();
    const view = await renderExpandedApp();
    await user.click(screen.getByRole("button", { name: /^Activity/ }));
    // Nothing here is finished: both runs can still continue.
    expect(screen.getByRole("button", { name: "Clear finished generations" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Clear finished generations" })).toHaveAttribute("title", "No finished jobs to clear");
    snapshot.jobs = [
      ...snapshot.jobs,
      { ...base, id: "dead", status: "stopped", can_resume: false, submitted_at: 20 },
      { ...base, id: "done", status: "completed", submitted_at: 10 },
    ];
    view.rerender(<App />);
    await user.click(screen.getByRole("button", { name: "Clear finished generations" }));
    const dialog = screen.getByRole("dialog", { name: "Clear finished generations?" });
    expect(dialog).toHaveTextContent("stopped runs without a checkpoint");
    expect(dialog).toHaveTextContent("resumable jobs remain visible");
    await user.click(within(dialog).getByRole("button", { name: "Clear finished" }));
    expect(request).toHaveBeenCalledWith("/v1/jobs/history/clear-finished", "POST", { kind: "generation" });
    await waitFor(() => expect(view.container.querySelector("#job-done")).toBeNull());
    expect(view.container.querySelector("#job-dead")).toBeNull();
    expect(view.container.querySelector("#job-resumable")).toBeTruthy();
    expect(view.container.querySelector("#job-held")).toBeTruthy();
  } finally { snapshot.jobs = originalJobs; }
});

test("Activity surfaces a generation failure before its worker exits", async () => {
  const originalJobs = snapshot.jobs;
  const progress = { ...originalJobs[0].progress!, completed_hours: 33, total_hours: 49 };
  snapshot.jobs = [{ ...originalJobs[0], progress }];
  try {
    const { container, rerender } = await renderExpandedApp();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /^Activity/ }));
    const summary = () => within(container.querySelector("#job-job-1 summary")!);
    expect(summary().getByRole("progressbar")).toHaveAttribute("aria-valuenow", "67");

    const detail = "Generation failed: required account profile is missing";
    snapshot.jobs = [{ ...snapshot.jobs[0], progress: { ...progress, phase: "Failure Cleanup", detail } }];
    rerender(<App />);
    expect(summary().getByText("Failed", { exact: true }).closest(".status-pill")).toHaveClass("tone-err");
    expect(summary().getByText(detail)).toBeVisible();
    expect(summary().getByText("Cleaning up…")).toBeVisible();
    expect(summary().queryByRole("progressbar")).toBeNull();
    expect(summary().getByRole("button", { name: "Stop" })).toBeEnabled();
    await user.click(screen.getByRole("button", { name: "Needs attention (1)" }));
    expect(summary().getByText(detail)).toBeVisible();
  } finally {
    snapshot.jobs = originalJobs;
  }
});

test("a run copies its bundle path from the summary without toggling, and a completed run drops stale progress detail", async () => {
  const writeText = vi.fn(async (_value: string) => undefined);
  const clipboard = Object.getOwnPropertyDescriptor(navigator, "clipboard");
  const progress = { ...snapshot.jobs[0].progress!, detail: "Generating ground truth documentation", storyline_event: 3, storyline_total: 4 };
  const job = { ...snapshot.jobs[0], status: "completed", input_snapshot: "/private/inputs/run.yaml", submitted_at: 1800000000, progress };
  try {
    const user = userEvent.setup();
    // user-event installs its own clipboard; replace it after setup.
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
    const props = { name: "Alpha", api: { request: vi.fn(async () => ({})) } as unknown as StudioApi, onError: vi.fn(), onChanged: vi.fn(async () => undefined) };
    const { container, rerender } = render(<JobCard job={job} {...props} />);
    const row = container.querySelector<HTMLDetailsElement>("details.job-row")!;
    const summary = row.querySelector("summary")!;
    const copy = within(summary).getByRole("button", { name: "Copy bundle path" });
    expect(copy.closest(".job-row-title")).not.toBeNull();
    await user.click(copy);
    expect(writeText).toHaveBeenCalledWith(job.output_root);
    expect(row.open).toBe(false);
    await user.click(summary);
    expect(row.open).toBe(true);
    const details = row.querySelector(".job-row-details")!;
    expect(details.querySelector(".job-output-path")).toBeNull();
    expect(details).not.toHaveTextContent(job.output_root);
    expect(details).not.toHaveTextContent(/Inputs captured/);
    expect(details).not.toHaveTextContent("Generating ground truth documentation");
    expect(details).not.toHaveTextContent("Storyline 3 of 4");
    rerender(<JobCard job={{ ...job, status: "stopped", can_resume: true }} {...props} />);
    expect(row.querySelector(".job-row-details")).toHaveTextContent("Generating ground truth documentation");
    expect(row.querySelector(".job-row-details")).toHaveTextContent("Storyline 3 of 4");
    expect(within(row.querySelector("summary")!).getAllByRole("button", { name: /^(Copy bundle path|Path copied)$/ })).toHaveLength(1);
    expect(row.querySelector(".job-row-details .copy-path-button")).toBeNull();
  } finally {
    if (clipboard) Object.defineProperty(navigator, "clipboard", clipboard);
    else Reflect.deleteProperty(navigator, "clipboard");
  }
});

test("a project move offers an optional review of the exact destination pack", async () => {
  const originalProjects = snapshot.projects;
  const originalItems = snapshot.items;
  const reference = "package:evidenceforge:organization:talus-enterprises@1.0.0";
  snapshot.projects = [{ id: "talus", workspace, name: "Talus", description: "", updated_at: 1,
    default_pack: { kind: "organization", publisher: "evidenceforge", name: "talus-enterprises", version: "1.0.0" } }];
  snapshot.items = [...originalItems, { ...originalItems[0], id: "talus-org", kind: "organization_pack",
    name: "talus-enterprises", publisher: "evidenceforge", version: "1.0.0", pack_source: "bundled" }];
  const request = vi.mocked(useStudio().api!.request);
  try {
    await renderExpandedApp();
    request.mockResolvedValueOnce({ ...originalItems[0], project_id: "talus" }).mockResolvedValueOnce(reference);
    const row = screen.getByText("Alpha", { selector: ".scenario-row-title strong" }).closest(".scenario-row");
    const project = screen.getByRole("button", { name: "Open project Talus" }).closest(".project-nav-entry");
    const transfer = { effectAllowed: "", dropEffect: "", setData: vi.fn(), getData: vi.fn(() => "alpha") };
    fireEvent.dragStart(row?.querySelector(".scenario-drag-handle") as HTMLElement, { dataTransfer: transfer });
    fireEvent.drop(project as HTMLElement, { dataTransfer: transfer });
    const offer = await screen.findByRole("button", { name: "Review switch to talus-enterprises@1.0.0" });
    expect(request).toHaveBeenCalledWith("/v1/items/alpha", "PATCH", { project_id: "talus" });
    expect(request).toHaveBeenCalledWith("/v1/scenario-pack-targets/alpha/project-default");
    expect(request.mock.calls.some(([path]) => path.endsWith("/review"))).toBe(false);

    const user = userEvent.setup();
    await user.click(offer);
    const dialog = screen.getByRole("dialog", { name: "Choose environment packs" });
    expect(within(dialog).getByRole("radio", { name: /talus-enterprises 1.0.0/ })).toBeChecked();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(request.mock.calls.some(([path]) => path.endsWith("/review"))).toBe(false);
  } finally {
    snapshot.projects = originalProjects;
    snapshot.items = originalItems;
  }
});
