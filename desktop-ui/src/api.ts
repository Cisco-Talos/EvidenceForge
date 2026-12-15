import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { components } from "./generated/studio";

type Schema = components["schemas"];
export type UpgradeStatus = Schema["UpgradeStatus"];
export type ItemKind = Schema["CatalogItem"]["kind"];
// The service serializes every model field in snapshots, including fields with defaults.
type PackMetadata = "publisher" | "publisher_display_name" | "requires_evidenceforge" | "pack_source" | "search_excerpt" | "search_field" | "search_matches" | "search_match_count" | "search_revision";
export type CatalogItem = Omit<Required<Schema["CatalogItem"]>, PackMetadata> & Pick<Schema["CatalogItem"], PackMetadata>;
export type CapturedScenario = Schema["CapturedScenario"];
export type ImportedBundle = Omit<Required<Schema["ImportedBundleSummary"]>, "scenario_source"> & Pick<Schema["ImportedBundleSummary"], "scenario_source">;
export type Project = Omit<Required<Schema["Project"]>, "overlay_enabled" | "default_pack"> & Pick<Schema["Project"], "overlay_enabled" | "default_pack">;
type PackViewFilters = "publisher" | "version" | "pack_source" | "sort";
export type SavedView = Omit<Required<Schema["SavedView"]>, PackViewFilters> & Pick<Schema["SavedView"], PackViewFilters>;
export type Conversation = Required<Schema["Conversation"]>;
export type ChatAccess = Schema["ChatAccess"];
export type ChatSnapshot = Schema["ChatSnapshot"];
export type ChatMessageRequest = Schema["ChatMessageRequest"];
export type ChatInput = Schema["ChatInput"];
export type ChatViewState = Schema["ChatViewState"];
export type TurnSubmission = Required<Schema["TurnSubmission"]>;
export type CodexHealth = Required<Pick<Schema["CodexHealth"], "state" | "detail">> & Partial<Omit<Schema["CodexHealth"], "state" | "detail">>;
export type QuitSettings = Required<Schema["QuitSettings"]>;
export type StudioSettings = Omit<Required<Schema["StudioSettings"]>, "quit"> & { quit: QuitSettings };
export type RuntimeCleanupReport = Schema["RuntimeCleanupReport"];
export type LinuxSandboxNotice = Schema["LinuxSandboxNotice"];
export type GenerationProgress = Required<Schema["GenerationProgress"]>;
export type StudioJob = Schema["JobSummary"];
export type ScorecardDetail = Schema["ScorecardDetail"];
export type PackPublisherStatus = Schema["PackPublisherStatus"];
export type PackCreation = { item: CatalogItem; conversation: Conversation };
export type PackReview = Schema["PackReview"];
export type ScenarioPackReview = Schema["ScenarioPackReview"];
export type PackTopology = Schema["PackTopology"];
export type TopologyGraph = Schema["RoutedTopologyGraph"];
export type NetworkChatContext = Schema["RoutedNetworkChatContext"];
export type PackDeleteReview = Schema["PackDeleteReview"];
export type PackDeleted = Schema["PackDeleted"];
export type AffectedItem = Schema["AffectedItem"];
export type ScenarioDeleteReview = Schema["ScenarioDeleteReview"];
export type ScenarioDeleted = Schema["ScenarioDeleted"];
export type LibraryView = Required<Schema["LibraryView"]>;
export type LibraryPreferences = Schema["LibraryPreferences"];
export type AssetPage = Required<Schema["AssetPage"]>;
export type AssetDetail = Required<Omit<Schema["AssetDetail"], "inherited_value" | "override_fields" | "conversion_from" | "conversion_effects" | "previous_value">> & Pick<Schema["AssetDetail"], "inherited_value" | "override_fields" | "conversion_from" | "conversion_effects" | "previous_value">;
export type AssetOrigin = Schema["AssetOrigin"];
export type AssetSaved = Schema["AssetSaved"];
export type AssetChoices = Required<Schema["AssetChoices"]>;
type OptionalEnvironmentFields = "configuration" | "topology";
export type EnvironmentReport = Omit<Required<Schema["EnvironmentReport"]>, OptionalEnvironmentFields> & Pick<Schema["EnvironmentReport"], OptionalEnvironmentFields>;
export type PredictionRecord = Required<Schema["PredictionRecord"]>;
export type SelectedPack = Schema["SelectedPack"];
export type ImportReview = Omit<Schema["ImportReview"], "rows"> & { rows: DependencyRow[] };
export type DependencyRow = Schema["DependencyRow"];
export type DependencyHealth = Schema["DependencyHealth"];
export type ImportResult = Omit<Schema["ImportResult"], "item"> & { item?: CatalogItem | null };
export type StudioSnapshot = Omit<Schema["StudioSnapshot"], "settings" | "items" | "projects" | "views" | "conversations" | "jobs" | "codex_health" | "validations" | "imported_bundles"> & {
  settings: StudioSettings;
  items: CatalogItem[];
  projects: Project[];
  views: SavedView[];
  conversations: Conversation[];
  jobs: StudioJob[];
  imported_bundles: ImportedBundle[];
  codex_health: CodexHealth;
  validations: Record<string, ValidationRecord>;
};

export interface StudioEvent {
  seq: number;
  entity_id: string;
  kind: string;
  payload: Record<string, unknown>;
}

export interface TextPreview { text: string; truncated: boolean; binary: boolean }
export interface ExportProgress { id: string; bytes: number; total: number | null }
export interface StartupProgress { title: string; detail: string; percent: number | null }
export type DownloadResult = { status: "saved"; path: string } | { status: "cancelled" } | { status: "browser" };

export type ValidationResult = Required<Schema["ValidationResult"]>;
export type ValidationRecord = Schema["ValidationRecord"];

interface Connection {
  url: string;
  token: string;
  app_pid?: number;
  app_created_at?: number;
  app_session?: string;
}

// A renderer keeps its identity across reconnects; separate windows get separate IDs.
const windowSession = crypto.randomUUID();

export class StudioApiError extends Error {
  readonly status: number;
  readonly detail: unknown;

  constructor(status: number, detail: unknown) {
    super(typeof detail === "string" ? detail : detail && typeof detail === "object" && "message" in detail && typeof detail.message === "string" ? detail.message : `${status} request failed`);
    this.status = status;
    this.detail = detail;
  }
}

// Draft reads can spend up to 15 seconds waiting for upload links before verifying the files.
function requestTimeout(path: string, method: string): number {
  // The first workspace read verifies captured inputs and resolves changed drafts.
  if (method === "GET" && path === "/v1/bootstrap") return 120000;
  const draftRead = /^\/v1\/(?:items\/[^/]+\/(?:lifecycle|properties)|conversations\/[^/]+\/access)(?:\?|$)/;
  return method === "GET" && draftRead.test(path) ? 30000 : 15000;
}

export class StudioApi {
  readonly url: string;
  readonly token: string;
  private readonly appHeaders: Record<string, string>;
  private readonly session: string;

  constructor(connection: Connection) {
    this.url = connection.url;
    this.token = connection.token;
    this.session = connection.app_session ?? windowSession;
    this.appHeaders = connection.app_pid !== undefined && connection.app_created_at !== undefined
      ? { "X-EForge-App-Pid": String(connection.app_pid), "X-EForge-App-Created-At": String(connection.app_created_at) }
      : {};
  }

  async libraryPreferences(workspace: string): Promise<LibraryPreferences> {
    return this.request(`/v1/library/preferences?workspace=${encodeURIComponent(workspace)}`);
  }

  async saveLibraryView(workspace: string, kind: "scenarios" | "packs", view: LibraryView): Promise<LibraryView> {
    return this.request(`/v1/library/view/${kind}?workspace=${encodeURIComponent(workspace)}`, "PUT", view);
  }

  async bundleSizes(): Promise<Record<string, number | null>> {
    return this.request("/v1/jobs/bundle-sizes");
  }

  async request<T>(path: string, method = "GET", body?: unknown, timeoutMs = requestTimeout(path, method)): Promise<T> {
    const controller = new AbortController();
    let timedOut = false;
    const timeout = setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs);
    let response: Response;
    try {
      response = await fetch(`${this.url}${path}`, {
      method,
      signal: controller.signal,
      headers: {
        "X-EForge-Token": this.token,
        "X-EForge-Session": this.session,
        ...this.appHeaders,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch (error) {
      if (timedOut && path === "/v1/bootstrap") throw new Error(`Studio connected, but the workspace and run history took longer than ${timeoutMs / 1000} seconds to load.`);
      if (timedOut) throw new Error(`Studio did not respond within ${timeoutMs / 1000} seconds. It may still be processing this request. Check for an updated result before retrying.`);
      throw error;
    } finally {
      clearTimeout(timeout);
    }
    if (!response.ok) {
      let detail: unknown = `${response.status} ${response.statusText}`;
      try {
        const error = (await response.json()) as { detail?: unknown };
        detail = error.detail || detail;
      } catch {
        // Keep the HTTP status when no JSON error is available.
      }
      throw new StudioApiError(response.status, detail);
    }
    return (await response.json()) as T;
  }

  private async nativeDownload(path: string, filename: string, onProgress?: (progress: ExportProgress) => void): Promise<DownloadResult> {
    const id = crypto.randomUUID();
    const location = await this.request<{ directory: string | null }>("/v1/export-location").catch(() => ({ directory: null }));
    const unlisten = await listen<ExportProgress>("studio-export-progress", (event) => {
      if (event.payload.id === id) onProgress?.(event.payload);
    });
    try {
      const saved = await invoke<string | null>("save_studio_export", {
        id, baseUrl: this.url, token: this.token, path, filename,
        initialDirectory: location.directory,
      });
      if (!saved) return { status: "cancelled" };
      const separator = Math.max(saved.lastIndexOf("/"), saved.lastIndexOf("\\"));
      if (separator > 0) {
        await this.request("/v1/export-location", "PUT", { directory: saved.slice(0, separator) }).catch(() => undefined);
      }
      return { status: "saved", path: saved };
    } finally {
      unlisten();
    }
  }

  /** Save an image the page rendered: a native save dialog in Studio, a download in a browser. */
  async saveImage(image: Blob, filename: string): Promise<DownloadResult> {
    if (!isTauri()) {
      const objectUrl = URL.createObjectURL(image);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = filename;
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
      return { status: "browser" };
    }
    const location = await this.request<{ directory: string | null }>("/v1/export-location").catch(() => ({ directory: null }));
    const headers: Record<string, string> = { "x-eforge-filename": encodeURIComponent(filename) };
    if (location.directory) headers["x-eforge-directory"] = encodeURIComponent(location.directory);
    const saved = await invoke<string | null>("save_diagram_image", new Uint8Array(await image.arrayBuffer()), { headers });
    if (!saved) return { status: "cancelled" };
    const separator = Math.max(saved.lastIndexOf("/"), saved.lastIndexOf("\\"));
    if (separator > 0) {
      await this.request("/v1/export-location", "PUT", { directory: saved.slice(0, separator) }).catch(() => undefined);
    }
    return { status: "saved", path: saved };
  }

  async cancelExport(id: string): Promise<void> {
    if (isTauri()) await invoke("cancel_studio_export", { id });
  }

  async download(path: string, filename: string, onProgress?: (progress: ExportProgress) => void): Promise<DownloadResult> {
    if (isTauri()) return this.nativeDownload(path, filename, onProgress);
    const response = await fetch(`${this.url}${path}`, {
      headers: { "X-EForge-Token": this.token },
    });
    if (!response.ok) {
      const payload = await response.json().catch(() => ({})) as { detail?: string };
      throw new StudioApiError(response.status, payload.detail || response.statusText);
    }
    const objectUrl = URL.createObjectURL(await response.blob());
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
    return { status: "browser" };
  }

  async downloadBundle(jobId: string, filename = `run-${jobId.slice(0, 8)}.zip`, onProgress?: (progress: ExportProgress) => void): Promise<DownloadResult> {
    if (isTauri()) return this.nativeDownload(`/v1/jobs/${encodeURIComponent(jobId)}/bundle.zip`, filename, onProgress);
    const { ticket } = await this.request<{ ticket: string }>(
      `/v1/jobs/${encodeURIComponent(jobId)}/bundle.zip/ticket`, "POST",
    );
    const link = document.createElement("a");
    link.href = `${this.url}/v1/jobs/${encodeURIComponent(jobId)}/bundle.zip?ticket=${encodeURIComponent(ticket)}`;
    document.body.append(link);
    link.click();
    link.remove();
    return { status: "browser" };
  }

  async readTextPreview(path: string, maxBytes = 256 * 1024): Promise<TextPreview> {
    const response = await fetch(`${this.url}${path}`, {
      headers: { "X-EForge-Token": this.token, Range: `bytes=0-${maxBytes - 1}` },
    });
    if (!response.ok) {
      const payload = await response.json().catch(() => ({})) as { detail?: string };
      throw new StudioApiError(response.status, payload.detail || response.statusText);
    }
    if (!response.body) throw new Error("This browser cannot stream bundle files.");
    const reader = response.body.getReader();
    const bytes = new Uint8Array(maxBytes);
    let length = 0;
    let truncated = false;
    while (length < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      const count = Math.min(value.length, maxBytes - length);
      bytes.set(value.subarray(0, count), length);
      length += count;
      if (count < value.length) { truncated = true; break; }
    }
    if (length === maxBytes) {
      const total = response.headers.get("Content-Range")?.match(/\/(\d+)$/)?.[1];
      truncated = truncated || (total ? Number(total) > maxBytes : true);
    }
    await reader.cancel();
    const content = bytes.subarray(0, length);
    const binary = content.includes(0);
    return { text: binary ? "" : new TextDecoder().decode(content), truncated, binary };
  }

  subscribe(after: number, onEvent: (event: StudioEvent) => void, onDisconnect: () => void, onOpen: () => void): WebSocket {
    const url = new URL(this.url);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    url.pathname = "/v1/events/ws";
    url.searchParams.set("token", this.token);
    url.searchParams.set("after", String(after));
    const socket = new WebSocket(url);
    socket.onopen = onOpen;
    socket.onmessage = (message) => onEvent(JSON.parse(message.data) as StudioEvent);
    socket.onclose = onDisconnect;
    socket.onerror = () => socket.close();
    return socket;
  }
}

export async function connectStudio(onProgress?: (progress: StartupProgress) => void): Promise<StudioApi> {
  const devUrl = import.meta.env.VITE_STUDIO_URL as string | undefined;
  const devToken = import.meta.env.VITE_STUDIO_TOKEN as string | undefined;
  if (devUrl && devToken) {
    return new StudioApi({ url: devUrl, token: devToken });
  }
  const unlisten = onProgress && isTauri()
    ? await listen<StartupProgress>("studio-startup-progress", (event) => onProgress(event.payload))
    : () => {};
  try {
    const connection = await invoke<Connection>("studio_connection");
    return new StudioApi(connection);
  } finally { unlisten(); }
}
