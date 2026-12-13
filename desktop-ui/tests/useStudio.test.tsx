import { act, renderHook, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { connectStudio, StudioApi, StudioEvent, StudioSnapshot } from "../src/api";
import { useStudio } from "../src/useStudio";

vi.mock("../src/api", () => ({ connectStudio: vi.fn() }));

test("a slow first workspace load keeps the lease alive and attaches once", async () => {
  vi.useFakeTimers();
  let finish!: (snapshot: StudioSnapshot) => void;
  const request = vi.fn(async (path: string) => {
    if (path === "/v1/state/status") return { state: "ready" };
    if (path === "/v1/bootstrap") return new Promise<StudioSnapshot>(resolve => { finish = resolve; });
    return {};
  });
  const subscribe = vi.fn(() => ({ close: vi.fn() }));
  vi.mocked(connectStudio).mockResolvedValue({ request, subscribe } as unknown as StudioApi);
  const hook = renderHook(useStudio);
  try {
    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    expect(hook.result.current.startup?.title).toBe("Opening workspace");
    await act(async () => { await vi.advanceTimersByTimeAsync(40000); });
    expect(request.mock.calls.filter(([path]) => path === "/v1/session/heartbeat")).toHaveLength(3);
    expect(request.mock.calls.filter(([path]) => path === "/v1/bootstrap")).toHaveLength(1);
    expect(hook.result.current.error).toBeNull();
    expect(subscribe).not.toHaveBeenCalled();
    await act(async () => { finish({ seq: 4 } as StudioSnapshot); });
    expect(hook.result.current.snapshot?.seq).toBe(4);
    expect(subscribe).toHaveBeenCalledTimes(1);
  } finally { hook.unmount(); vi.useRealTimers(); }
});

test("example installation refreshes grouping and ignores an older overlapping refresh", async () => {
  const initial = { seq: 1, items: [{ id: "talus", project_id: null }], projects: [] } as unknown as StudioSnapshot;
  const installed = { ...initial, seq: 3, items: [{ id: "talus", project_id: "examples" }],
    projects: [{ id: "examples", name: "Example Scenarios" }] } as unknown as StudioSnapshot;
  let onEvent!: (event: StudioEvent) => void;
  const pending: ((value: StudioSnapshot) => void)[] = [];
  let attached = false;
  const client = {
    request: vi.fn(async (path: string) => {
      if (path === "/v1/state/status") return { state: "ready" };
      if (path !== "/v1/bootstrap") return {};
      if (!attached) { attached = true; return initial; }
      return new Promise<StudioSnapshot>((resolve) => pending.push(resolve));
    }),
    subscribe: vi.fn((_after: number, event: (value: StudioEvent) => void) => {
      onEvent = event;
      return { close: vi.fn() } as unknown as WebSocket;
    }),
  } as unknown as StudioApi;
  vi.mocked(connectStudio).mockResolvedValue(client);
  const { result, unmount } = renderHook(useStudio);
  try {
    await waitFor(() => expect(result.current.snapshot).toBe(initial));
    act(() => onEvent({ seq: 2, kind: "library.refreshed", entity_id: "workspace", payload: {} }));
    expect(pending).toHaveLength(1);
    // Completion must refresh every window, even if only the examples project changed.
    act(() => onEvent({ seq: 3, kind: "examples.updated", entity_id: "workspace", payload: {} }));
    expect(pending).toHaveLength(2);
    await act(async () => pending[1](installed));
    expect(result.current.snapshot?.items[0].project_id).toBe("examples");
    await act(async () => pending[0]({ ...initial, seq: 2 }));
    expect(result.current.snapshot?.items[0].project_id).toBe("examples");
    expect(result.current.snapshot?.projects).toEqual(installed.projects);
  } finally { unmount(); }
});

test("live service connection and Codex health update independently", async () => {
  const snapshot = {
    seq: 1,
    codex_health: { state: "connected", detail: "Codex is responding" },
    conversations: [],
    projects: [],
    folders: [],
    views: [],
  } as StudioSnapshot;
  let onEvent: ((event: StudioEvent) => void) | undefined;
  let onDisconnect: (() => void) | undefined;
  let onOpen: (() => void) | undefined;
  const socket = { close: vi.fn() } as unknown as WebSocket;
  const client = {
    request: vi.fn(async (path: string) => path === "/v1/state/status" ? { state: "ready" } : path === "/v1/bootstrap" ? snapshot : {}),
    subscribe: vi.fn((
      _after: number,
      event: (value: StudioEvent) => void,
      disconnect: () => void,
      open: () => void,
    ) => {
      onEvent = event;
      onDisconnect = disconnect;
      onOpen = open;
      return socket;
    }),
  } as unknown as StudioApi;
  vi.mocked(connectStudio).mockResolvedValue(client);

  const { result, unmount } = renderHook(() => useStudio());
  await waitFor(() => expect(result.current.snapshot).not.toBeNull());
  expect(result.current.liveState).toBe("connecting");
  act(() => onOpen?.());
  expect(result.current.liveState).toBe("connected");
  act(() => onEvent?.({
    seq: 2, entity_id: "codex", kind: "codex.health",
    payload: { state: "stalled", detail: "Codex timed out" },
  }));
  expect(result.current.snapshot?.codex_health.state).toBe("stalled");
  const received: string[] = [];
  const unsubscribe = result.current.subscribeEvents((event) => received.push(event.kind));
  act(() => {
    onEvent?.({ seq: 3, entity_id: "chat-1", kind: "conversation.event", payload: {
      method: "turn/completed", params: { turn: { id: "turn-1" } },
    } });
    onEvent?.({ seq: 4, entity_id: "chat-1", kind: "conversation.updated", payload: {} });
  });
  expect(received).toEqual(["conversation.event", "conversation.updated"]);
  act(() => onEvent?.({ seq: 5, entity_id: "scenario", kind: "scenario.dependencies", payload: { ready: true, fingerprint: "fresh-pack-digest", rows: [], changed_at: 123 } }));
  expect(result.current.snapshot?.dependencies?.scenario.fingerprint).toBe("fresh-pack-digest");
  expect(result.current.snapshot?.dependencies?.scenario.ready).toBe(true);
  act(() => onEvent?.({ seq: 6, entity_id: "scenario", kind: "scenario.forecast", payload: {
    source_sha256: "sha", dependency_fingerprint: "fresh-pack-digest", input_fingerprint: "key", completed_at: 124,
    result: { available: false, error: "Missing exact pack", destination: "/workspace/runs", checkpoint_hours: 24 },
  } }));
  expect(result.current.snapshot?.forecasts?.scenario.result.error).toBe("Missing exact pack");
  const warning = { path: "/private/old-runtime", message: "Cannot verify process ownership." };
  act(() => onEvent?.({ seq: 7, entity_id: "runtime", kind: "runtime.cleanup", payload: { warnings: [warning] } }));
  expect(result.current.snapshot?.runtime_cleanup?.warnings).toEqual([warning]);
  act(() => onEvent?.({ seq: 8, entity_id: "runtime", kind: "runtime.cleanup", payload: { warnings: [] } }));
  expect(result.current.snapshot?.runtime_cleanup?.warnings).toEqual([]);
  unsubscribe();
  act(() => onDisconnect?.());
  expect(result.current.liveState).toBe("disconnected");
  unmount();
  expect(socket.close).toHaveBeenCalled();
});

test("history cleanup events retain run metadata and a resumed job reappears", async () => {
  const snapshot = { seq: 1, conversations: [], jobs: [
    { id: "run", kind: "generation", status: "completed", output_root: "/tmp/run" },
  ], removed_job_ids: [] } as unknown as StudioSnapshot;
  let onEvent: ((event: StudioEvent) => void) | undefined;
  const client = {
    request: vi.fn(async (path: string) => path === "/v1/state/status" ? { state: "ready" } : snapshot),
    subscribe: vi.fn((_after: number, event: (value: StudioEvent) => void) => {
      onEvent = event;
      return { close: vi.fn() } as unknown as WebSocket;
    }),
  } as unknown as StudioApi;
  vi.mocked(connectStudio).mockResolvedValue(client);
  const { result, unmount } = renderHook(useStudio);
  await waitFor(() => expect(result.current.snapshot).not.toBeNull());
  act(() => onEvent?.({ seq: 2, entity_id: "run", kind: "job.history_removed", payload: { job_ids: ["run"] } }));
  expect(result.current.snapshot?.removed_job_ids).toEqual(["run"]);
  expect(result.current.snapshot?.jobs).toHaveLength(1);
  act(() => onEvent?.({ seq: 3, entity_id: "run", kind: "job.updated", payload: { ...snapshot.jobs[0], status: "queued" } }));
  expect(result.current.snapshot?.removed_job_ids).toEqual([]);
  expect(result.current.snapshot?.jobs[0].status).toBe("queued");
  unmount();
});

test("upgrade waits for human acceptance while normal endpoints stay gated", async () => {
  const pending = { state: "pending", operation_id: "a".repeat(32), warning: "Earlier builds will no longer open this state", error: null };
  const request = vi.fn(async (path: string) => path === "/v1/state/status" ? pending : {});
  vi.mocked(connectStudio).mockResolvedValue({ request } as unknown as StudioApi);
  const { result, unmount } = renderHook(() => useStudio());
  await waitFor(() => expect(result.current.maintenance?.warning).toBe(pending.warning));
  expect(request).not.toHaveBeenCalledWith("/v1/session/open", "POST");
  expect(request.mock.calls.filter(([path]) => path === "/v1/state/upgrade")).toHaveLength(0);
  vi.useFakeTimers();
  await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
  expect(request.mock.calls.filter(([path]) => path === "/v1/state/upgrade")).toHaveLength(0);
  expect(result.current.maintenance?.state).toBe("pending");
  await act(async () => { await result.current.recoverState(); });
  expect(request).toHaveBeenCalledWith("/v1/state/upgrade", "POST", { operation_id: pending.operation_id });
  expect(result.current.snapshot).toBeNull();
  expect(result.current.maintenance?.state).toBe("running");
  unmount(); vi.useRealTimers();
});

test("completion notice is consumed once and is not replayed on reconnect or restart", async () => {
  const operation_id = "a".repeat(32);
  let status = { state: "pending", operation_id, warning: "Studio will upgrade your saved UI state", error: null, backup_path: null as string | null };
  let disconnected: (() => void) | undefined;
  const snapshot = { seq: 1, conversations: [], projects: [], folders: [], views: [] } as unknown as StudioSnapshot;
  const client = {
    request: vi.fn(async (path: string) => {
      if (path === "/v1/state/upgrade") { status = { ...status, state: "ready", backup_path: "/private/recovery" }; return status; }
      return path === "/v1/state/status" ? status : path === "/v1/bootstrap" ? snapshot : {};
    }),
    subscribe: vi.fn((_after, _event, disconnect) => { disconnected = disconnect; return { close: vi.fn() } as unknown as WebSocket; }),
  } as unknown as StudioApi;
  vi.mocked(connectStudio).mockResolvedValue(client);
  const first = renderHook(useStudio);
  await waitFor(() => expect(first.result.current.maintenance?.state).toBe("pending"));
  await act(async () => { await first.result.current.recoverState(); });
  await waitFor(() => expect(first.result.current.snapshot).not.toBeNull());
  expect(first.result.current.upgradeNotice).toBe("Studio UI state upgraded successfully. Recovery backup: /private/recovery");
  act(() => first.result.current.clearUpgradeNotice());
  vi.useFakeTimers();
  act(() => disconnected?.());
  await act(async () => { await vi.advanceTimersByTimeAsync(1000); });
  expect(first.result.current.upgradeNotice).toBeNull();
  first.unmount(); vi.useRealTimers();
  const second = renderHook(useStudio);
  await waitFor(() => expect(second.result.current.snapshot).not.toBeNull());
  expect(second.result.current.upgradeNotice).toBeNull();
  second.unmount();
});

for (const state of ["failed", "blocked", "restored"] as const) {
  test(`${state} state does not automatically restart an upgrade or open a session`, async () => {
    const request = vi.fn(async () => ({ state, error: "Recovery required", operation_id: "a".repeat(32) }));
    vi.mocked(connectStudio).mockResolvedValue({ request } as unknown as StudioApi);
    const { result, unmount } = renderHook(() => useStudio());
    await waitFor(() => expect(result.current.maintenance?.state).toBe(state));
    expect(request).toHaveBeenCalledWith("/v1/session/heartbeat", "POST");
    expect(request).toHaveBeenCalledWith("/v1/state/status");
    expect(request).not.toHaveBeenCalledWith("/v1/session/open", "POST");
    expect(result.current.snapshot).toBeNull();
    unmount();
  });
}

test("maintenance keeps its window lease alive and stops heartbeats on unmount", async () => {
  vi.useFakeTimers();
  const request = vi.fn(async (path: string) => path === "/v1/state/status"
    ? { state: "blocked", operation_id: "op", error: "Newer saved state" } : {});
  vi.mocked(connectStudio).mockResolvedValue({ request } as unknown as StudioApi);
  const hook = renderHook(useStudio);
  await act(async () => { await vi.advanceTimersByTimeAsync(0); });
  expect(hook.result.current.maintenance?.state).toBe("blocked");
  expect(request.mock.calls.filter(([path]) => path === "/v1/session/heartbeat")).toHaveLength(1);
  await act(async () => { await vi.advanceTimersByTimeAsync(15000); });
  expect(request.mock.calls.filter(([path]) => path === "/v1/session/heartbeat")).toHaveLength(2);
  expect(request).not.toHaveBeenCalledWith("/v1/session/open", "POST");
  hook.unmount();
  await act(async () => { await vi.advanceTimersByTimeAsync(15000); });
  expect(request.mock.calls.filter(([path]) => path === "/v1/session/heartbeat")).toHaveLength(2);
  vi.useRealTimers();
});

test("opening a replacement workspace reports progress until its library is loaded and ignores duplicate submission", async () => {
  let status = { state: "blocked", operation_id: "missing", error: "Workspace is missing" };
  let finishSelection!: () => void;
  let finishBootstrap!: (value: StudioSnapshot) => void;
  const request = vi.fn(async (path: string) => {
    if (path === "/v1/state/status") return status;
    if (path === "/v1/workspaces/select") return new Promise<void>((resolve) => { finishSelection = () => { status = { ...status, state: "ready", error: "" }; resolve(); }; });
    if (path === "/v1/bootstrap") return new Promise<StudioSnapshot>((resolve) => { finishBootstrap = resolve; });
    return {};
  });
  const client = { request, subscribe: vi.fn(() => ({ close: vi.fn() })) } as unknown as StudioApi;
  vi.mocked(connectStudio).mockResolvedValue(client);
  const hook = renderHook(useStudio);
  await waitFor(() => expect(hook.result.current.maintenance?.state).toBe("blocked"));
  let selection!: Promise<void>;
  act(() => {
    selection = hook.result.current.selectRecoveryWorkspace("C:\\Users\\david\\EvidenceForge");
    void hook.result.current.selectRecoveryWorkspace("C:\\Users\\david\\EvidenceForge");
  });
  expect(hook.result.current.openingWorkspace).toBe("C:\\Users\\david\\EvidenceForge");
  expect(request.mock.calls.filter(([path]) => path === "/v1/workspaces/select")).toHaveLength(1);
  expect(request).toHaveBeenCalledWith("/v1/workspaces/select", "POST", { path: "C:\\Users\\david\\EvidenceForge" }, 180000);
  vi.useFakeTimers();
  await act(async () => { await vi.advanceTimersByTimeAsync(30000); });
  expect(hook.result.current.openingWorkspace).toBe("C:\\Users\\david\\EvidenceForge");
  expect(hook.result.current.error).toBeNull();
  vi.useRealTimers();
  await act(async () => { finishSelection(); await selection; });
  await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/bootstrap"));
  expect(hook.result.current.openingWorkspace).not.toBeNull();
  const snapshot = { seq: 1, conversations: [], projects: [], folders: [], views: [] } as unknown as StudioSnapshot;
  await act(async () => { finishBootstrap(snapshot); });
  await waitFor(() => expect(hook.result.current.snapshot).toBe(snapshot));
  expect(hook.result.current.openingWorkspace).toBeNull();
  hook.unmount();
});

test("a failed workspace selection clears opening feedback and allows retry", async () => {
  const blocked = { state: "blocked", operation_id: "missing", error: "Workspace is missing" };
  let failure = true;
  const request = vi.fn(async (path: string) => {
    if (path === "/v1/state/status") return blocked;
    if (path === "/v1/workspaces/select") {
      if (failure) throw new Error("Cannot open selected storage");
      return {};
    }
    return {};
  });
  vi.mocked(connectStudio).mockResolvedValue({ request } as unknown as StudioApi);
  const hook = renderHook(useStudio);
  await waitFor(() => expect(hook.result.current.maintenance?.state).toBe("blocked"));
  await act(async () => { await hook.result.current.selectRecoveryWorkspace("/unavailable"); });
  expect(hook.result.current.openingWorkspace).toBeNull();
  expect(hook.result.current.error).toContain("Cannot open selected storage");
  failure = false;
  await act(async () => { await hook.result.current.selectRecoveryWorkspace("/other"); });
  await waitFor(() => expect(hook.result.current.maintenance?.state).toBe("blocked"));
  expect(hook.result.current.error).toBeNull();
  expect(request.mock.calls.filter(([path]) => path === "/v1/workspaces/select")).toHaveLength(2);
  hook.unmount();
});
