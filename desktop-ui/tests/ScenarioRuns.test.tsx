import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Tooltip } from "radix-ui";
import { afterEach, expect, test, vi } from "vitest";
import type { CatalogItem, ImportedBundle, StudioApi, StudioJob, StudioSnapshot } from "../src/api";
import { ScenarioRuns } from "../src/ScenarioRuns";

const item = { id: "scenario", source_sha256: "current", name: "Example" } as CatalogItem;
const snapshot = { dependencies: {} } as StudioSnapshot;
const run: StudioJob = { id: "first", kind: "generation", owned_output: true, status: "completed", status_message: "", output_root: "/first", source_sha256: "current", submitted_at: 100, can_resume: false };
const second: StudioJob = { ...run, id: "second", submitted_at: 200 };
const evaluation: StudioJob = { ...run, id: "latest-score", kind: "evaluation", generation_id: "second", submitted_at: undefined, created_at: 300, scorecard: { overall_score: 92, acceptance_passed: false, total_records: 1000 } };
const detail = { scenario_name: "Example", evaluated_at: "2026-10-02T16:00:00Z", overall_score: 92, acceptance_passed: false, total_records: 1000, source_counts: { windows: 1000 }, pillars: [{ name: "Parseability", score: 90, sub_scores: [{ name: "Schema", score: 90, skipped: false, rating: "passed", details: "Valid records" }] }], acceptance_criteria: [], flags: [] };
function setup(jobs = [run, second, evaluation], request = vi.fn(async (_path: string) => detail), focusJobId: string | null = null, imports: ImportedBundle[] = []) {
  const api = { request, downloadBundle: vi.fn(async () => ({ status: "browser" })) } as unknown as StudioApi;
  const onChanged = vi.fn(async () => undefined);
  const onError = vi.fn();
  const props = { jobs, item, snapshot, imports, sizes: { first: 1024, second: 2097152 }, api, onChanged, onError, focusJobId, focusVersion: 0 };
  const view = render(<Tooltip.Provider><ScenarioRuns {...props} /></Tooltip.Provider>);
  return { ...view, props, request, onChanged, onError, api };
}
function row(id: string) { return document.getElementById("workspace-run-" + id)!; }
function toggle(id: string) { return within(row(id)).getByRole("button", { name: /^Run [0-9]/ }); }
async function toggleRun(id: string) { await userEvent.click(toggle(id)); }
async function menu(id: string) { await userEvent.click(within(row(id)).getByRole("button", { name: /^Bundle options for Run/ })); }
afterEach(() => cleanup());

test("runs directly list bundles and their scores in stable original submission order", async () => {
  const imported = { id: "import", root: "/external/bundle", created_at: 150, size_bytes: 1024 } as ImportedBundle;
  const { container, request, props, rerender } = setup([second, evaluation, run, { ...run, id: "unfinished", status: "running", submitted_at: 400 }], vi.fn(async () => detail), null, [imported]);
  expect([...container.querySelectorAll(".scenario-runs .library-table-body > li > div, .scenario-runs .imported-bundle-row")].map((entry) => entry.id)).toEqual(["workspace-run-unfinished", "workspace-run-second", "bundle-import", "workspace-run-first"]);
  expect(row("second").querySelector(".run-open")).toHaveTextContent("2.0 MB");
  expect(within(row("second")).getByText("Failed · 92/100").closest(".status-pill")).toHaveClass("tone-err");
  expect(row("second")).toHaveTextContent("1,000 records");
  expect(within(row("second")).queryByRole("progressbar")).toBeNull();
  expect(row("second")).not.toHaveTextContent("Completed");
  expect(request).not.toHaveBeenCalled();
  await toggleRun("unfinished");
  expect(document.querySelector("#bundle-import > summary")).toBeVisible();
  await menu("unfinished");
  expect(screen.queryByRole("menuitem", { name: "Evaluate" })).toBeNull();
  await userEvent.setup().keyboard("{Escape}");
  await toggleRun("unfinished");
  await toggleRun("first");
  await userEvent.setup().click(within(row("first")).getByRole("button", { name: "Evaluate" }));
  expect(request).toHaveBeenCalledWith("/v1/jobs/evaluations", "POST", { generation_id: "first" });
  rerender(<Tooltip.Provider><ScenarioRuns {...props} jobs={[{ ...second, started_at: 999 }, evaluation, { ...run, started_at: 1000 }]} /></Tooltip.Provider>);
  expect([...container.querySelectorAll(".workspace-run")].map((entry) => entry.id)).toEqual(["workspace-run-second", "workspace-run-first"]);
});

test("the same row opens its saved scorecard inline and collapses it without hiding other runs", async () => {
  const { request } = setup();
  const button = toggle("second");
  expect(button).toHaveAttribute("aria-expanded", "false");
  await toggleRun("second");
  const panel = document.getElementById(button.getAttribute("aria-controls")!)!;
  expect(button.closest(".run-row")?.nextElementSibling).toBe(panel);
  expect(button).toHaveAttribute("aria-expanded", "true");
  expect(await within(panel).findByRole("region", { name: "Saved scorecard" })).toBeVisible();
  expect(request).toHaveBeenCalledWith("/v1/jobs/latest-score/scorecard");
  expect(request).toHaveBeenCalledTimes(1);
  expect(within(row("second")).getByRole("button", { name: "Re-evaluate" })).toBeVisible();
  expect(row("first")).toBeVisible();
  expect(button).toHaveFocus();
  expect(screen.queryByRole("button", { name: "Back to runs" })).toBeNull();
  await menu("second");
  for (const name of ["Export bundle…", "Delete bundle…", "Remove from Studio…", "View files"]) expect(screen.getByRole("menuitem", { name })).toBeVisible();
  await userEvent.setup().keyboard("{Escape}");
  expect(screen.queryByRole("button", { name: "View scorecard", exact: true })).toBeNull();
  expect(screen.queryByRole("combobox")).toBeNull();
  expect(screen.getByText("Parseability")).toBeVisible();
  expect(screen.getByRole("button", { name: "View raw report" })).toBeVisible();
  // The scorecard carries its own evaluation time; the run no longer repeats it.
  expect(within(row("second")).queryByText(/Latest saved evaluation/)).toBeNull();
  await toggleRun("second");
  expect(button).toHaveAttribute("aria-expanded", "false");
  expect(panel).not.toBeVisible();
  expect(screen.queryByRole("region", { name: "Saved scorecard" })).toBeNull();
  expect(row("first")).toBeVisible();
  expect(button).toHaveFocus();
  expect(request).toHaveBeenCalledTimes(1);
});

test("runs expand independently and retain their own tabs and source breakdowns", async () => {
  const firstScore = { ...evaluation, id: "first-score", generation_id: "first" };
  const { request } = setup([run, firstScore, second, evaluation]);
  const user = userEvent.setup();
  await user.click(toggle("second"));
  await user.click(await within(row("second")).findByText("Records by source"));
  await user.click(toggle("first"));
  await within(row("first")).findByText("Records by source");
  expect(screen.getAllByRole("region", { name: "Saved scorecard" })).toHaveLength(2);
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/v1/jobs/latest-score/scorecard", "/v1/jobs/first-score/scorecard"]);
  await user.click(within(row("first")).getByRole("tab", { name: "Run Details" }));
  expect(within(row("second")).getByRole("tab", { name: "Evaluation" })).toHaveAttribute("aria-selected", "true");
  await user.click(toggle("first"));
  expect(toggle("first")).toHaveAttribute("aria-expanded", "false");
  expect(toggle("second")).toHaveAttribute("aria-expanded", "true");
  expect(within(row("second")).getByRole("table", { name: "Record counts by source" })).toBeVisible();
});

test("only the latest saved evaluation is shown and older links resolve to the same run", async () => {
  const older = { ...evaluation, id: "older-score", created_at: 250, scorecard: { overall_score: 99, acceptance_passed: true } };
  const { request } = setup([second, evaluation, older], vi.fn(async () => detail), "older-score");
  await screen.findByRole("region", { name: "Saved scorecard" });
  expect(request).toHaveBeenCalledWith("/v1/jobs/latest-score/scorecard");
  expect(request).not.toHaveBeenCalledWith("/v1/jobs/older-score/scorecard");
  expect(row("second")).toHaveTextContent("92.00/100");
  expect(screen.queryByText(/Earlier evaluations/)).toBeNull();
});

test.each(["queued", "running", "paused"])("an existing %s evaluation prevents a duplicate while keeping the previous saved score visible", async (status) => {
  setup([second, evaluation, { ...evaluation, id: "new-attempt", created_at: 400, status, scorecard: undefined }]);
  await toggleRun("second");
  expect(within(row("second")).getByRole("button", { name: "Re-evaluate" })).toBeDisabled();
  expect(row("second")).toHaveTextContent(status === "paused" ? "Evaluation paused" : status === "queued" ? "Evaluation queued" : "Evaluation in progress");
  expect(await screen.findByRole("region", { name: "Saved scorecard" })).toBeVisible();
  expect(screen.getByText(/Previous saved score shown/)).toBeVisible();
});

test("queuing one evaluation leaves other run actions available and recovers from a failed request", async () => {
  let reject!: (error: Error) => void;
  const request = vi.fn((_path?: string) => new Promise<typeof detail>((_resolve, fail) => { reject = fail; }));
  const { onError } = setup([run, second], request);
  const user = userEvent.setup();
  // Queue directly from the list without opening a report.
  await user.click(within(row("first")).getByRole("button", { name: "Evaluate" }));
  expect(within(row("first")).getByText("Queuing evaluation…")).toBeVisible();
  await user.click(within(row("first")).getByRole("button", { name: "Evaluate" }));
  expect(request.mock.calls.filter((call) => !String(call[0]).endsWith("/diagnostics"))).toHaveLength(1);
  expect(within(row("second")).getByRole("button", { name: "Evaluate" })).toBeEnabled();
  await act(async () => reject(new Error("Could not queue evaluation")));
  expect(onError).toHaveBeenCalledWith("Error: Could not queue evaluation");
  expect(within(row("first")).getByRole("button", { name: "Evaluate" })).toBeEnabled();
});

test("a delayed evaluation link opens its run and only explicit navigation reopens it after collapse", async () => {
  const { props, rerender, request } = setup([run, second], vi.fn(async () => detail), "latest-score");
  expect(row("second").querySelector(".run-inspection")).not.toBeVisible();
  rerender(<Tooltip.Provider><ScenarioRuns {...props} jobs={[run, second, evaluation]} /></Tooltip.Provider>);
  await screen.findByRole("region", { name: "Saved scorecard" });
  expect(request).toHaveBeenCalledWith("/v1/jobs/latest-score/scorecard");
  expect(row("first")).toBeVisible();
  expect(toggle("second")).toHaveFocus();
  await toggleRun("second");
  rerender(<Tooltip.Provider><ScenarioRuns {...props} jobs={[run, { ...second }, { ...evaluation }]} /></Tooltip.Provider>);
  expect(row("second").querySelector(".run-inspection")).not.toBeVisible();
  rerender(<Tooltip.Provider><ScenarioRuns {...props} jobs={[run, second, evaluation]} focusVersion={1} /></Tooltip.Provider>);
  await waitFor(() => expect(row("second").querySelector(".run-inspection")).toBeVisible());
  expect(toggle("second")).toHaveFocus();
});

test("a new saved report replaces the scorecard inline and a failed retry preserves its predecessor", async () => {
  const { props, rerender, request } = setup([second, evaluation]);
  await toggleRun("second");
  await screen.findByRole("region", { name: "Saved scorecard" });
  const failed = { ...evaluation, id: "retry", status: "failed", created_at: 500, scorecard: undefined, status_message: "Evaluation stopped" };
  rerender(<Tooltip.Provider><ScenarioRuns {...props} jobs={[second, evaluation, failed]} /></Tooltip.Provider>);
  expect(screen.getByRole("region", { name: "Saved scorecard" })).toBeVisible();
  expect(request).not.toHaveBeenCalledWith("/v1/jobs/retry/scorecard");
  rerender(<Tooltip.Provider><ScenarioRuns {...props} jobs={[second, { ...evaluation, id: "replacement", created_at: 600 }]} /></Tooltip.Provider>);
  await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/jobs/replacement/scorecard"));
  expect(screen.queryByText(/Earlier evaluations/)).toBeNull();
});

test("a failed score remains red while unverified inputs have a separate warning", async () => {
  const { props, rerender } = setup([second, { ...evaluation, scorecard: { overall_score: 96, acceptance_passed: false } }]);
  rerender(<Tooltip.Provider><ScenarioRuns {...props} snapshot={{ dependencies: { scenario: { ready: true, fingerprint: "checked-later", changed_at: 300, rows: [] } } } as StudioSnapshot} /></Tooltip.Provider>);
  expect(within(row("second")).getByText("Failed · 96/100").closest(".status-pill")).toHaveClass("tone-err");
  expect(within(row("second")).getByText("Inputs unverified")).toBeVisible();
  await toggleRun("second");
  expect(within(row("second")).getByText("Inputs unverified")).toBeVisible();
  expect(toggle("second")).toHaveAccessibleDescription(/a later dependency check cannot establish/);
  await userEvent.click(screen.getByRole("tab", { name: "Run Details" }));
  expect(within(row("second")).getByText(/a later dependency check cannot establish/)).toBeVisible();
  expect(within(row("second")).queryByText(/dependencies have changed/)).toBeNull();
});

test.each(["running", "paused", "queued"])("an expanded %s generation has one progress bar and shows the hour count below", async status => {
  const progress = { phase: "Generating", completed_hours: 2, total_hours: 8, warmup_hours: 0, storyline_event: 0, storyline_total: 0, detail: "Hour 2" };
  setup([{ ...run, status, progress }]);
  await toggleRun("first");
  expect(within(row("first")).getByRole("progressbar")).toHaveAttribute("value", "25");
  expect(within(row("first")).getByRole("tab", { name: "Run Details" })).toHaveAttribute("aria-selected", "true");
  expect(within(row("first")).getByText("2 of 8 simulated hours")).toBeVisible();
});

test.each([
  { status: "running", can_resume: false, action: "Pause", endpoint: "/v1/jobs/first/suspend", body: undefined },
  { status: "paused", can_resume: true, action: "Resume", endpoint: "/v1/jobs/resume", body: { generation_id: "first" } },
  { status: "stopped", can_resume: false, action: "Regenerate", endpoint: "/v1/jobs/first/regenerate", body: undefined },
])("$status runs retain their lifecycle actions", async ({ status, can_resume, action, endpoint, body }) => {
  const { request } = setup([{ ...run, status, can_resume }]);
  await toggleRun("first");
  await userEvent.setup().click(within(row("first")).getByRole("button", { name: action }));
  expect(request).toHaveBeenCalledWith(endpoint, "POST", ...(body ? [body] : []));
});

test("partial export, built-in viewing and confirmed bundle deletion operate on the selected run", async () => {
  const request = vi.fn(async (path: string) => path.endsWith("/files") ? { root: "/first", files: [], truncated: false } : detail);
  const { api } = setup([{ ...run, status: "stopped" }], request as ReturnType<typeof vi.fn<(_path: string) => Promise<typeof detail>>>);
  await toggleRun("first");
  const user = userEvent.setup();
  await menu("first");
  await user.click(screen.getByRole("menuitem", { name: "Export partial bundle…" }));
  expect(api.downloadBundle).toHaveBeenCalledWith("first", "Example-partial-first.zip", expect.any(Function));
  await user.click(screen.getByRole("tab", { name: "Files & Sources" }));
  await user.click(within(row("first")).getByRole("button", { name: "View files" }));
  expect(request).toHaveBeenCalledWith("/v1/jobs/first/files");
  await user.click(screen.getByRole("button", { name: "Close bundle files" }));
  await menu("first");
  await user.click(screen.getByRole("menuitem", { name: /Delete bundle/ }));
  expect(request).not.toHaveBeenCalledWith("/v1/jobs/first/incomplete-bundle", "DELETE");
  await user.click(screen.getByRole("button", { name: "Delete bundle", exact: true }));
  expect(request).toHaveBeenCalledWith("/v1/jobs/first/incomplete-bundle", "DELETE");
});

test("unowned runs have history removal without bundle deletion", async () => {
  setup([{ ...run, owned_output: false }]);
  await menu("first");
  expect(screen.getByRole("menuitem", { name: "Remove from Studio…" })).not.toHaveAttribute("data-disabled");
  expect(screen.queryByRole("menuitem", { name: "Delete bundle…" })).toBeNull();
  expect(row("first").querySelector(".run-inspection")).not.toBeVisible();
});

test("a linked active evaluation disables deletion of its completed source bundle", async () => {
  setup([second, { ...evaluation, status: "running", scorecard: undefined }]);
  await menu("second");
  expect(screen.getByRole("menuitem", { name: "Delete bundle…" })).toHaveAttribute("data-disabled");
  expect(screen.getByRole("menuitem", { name: "Delete bundle…" })).toHaveTextContent("Stop the linked evaluation first");
});

test("source counts lead the disclosures, keep the largest first and survive tab switches", async () => {
  const request = vi.fn(async (path: string) => path.endsWith("/properties")
    ? { data_files: 7, data_bytes: 1024, size_bytes: 2048, log_types: ["web_access", "email_artifacts"] }
    : { ...detail, total_records: 7788, source_counts: { email_artifacts: 467, web_access: 7321 } });
  setup([second, evaluation], request as ReturnType<typeof vi.fn<(_path: string) => Promise<typeof detail>>>);
  const user = userEvent.setup();
  await toggleRun("second");
  const report = await screen.findByRole("region", { name: "Saved scorecard" });
  const source = report.querySelector("details")!;
  expect(source).toHaveClass("scorecard-sources");
  expect(source.querySelector("summary")).toHaveTextContent("7,788 records · 2 sources");
  expect(request).toHaveBeenCalledTimes(1);
  await user.click(within(source).getByText("Records by source"));
  const rows = within(source).getAllByRole("row");
  expect(rows[1]).toHaveTextContent("Web access7,321");
  expect(rows[2]).toHaveTextContent("Email artifacts467");
  await user.click(screen.getByText("Parseability"));
  await user.click(screen.getByRole("tab", { name: "Files & Sources" }));
  expect(await screen.findByText(/7 data files/)).toBeVisible();
  expect(screen.getByRole("table", { name: "Record counts by source" })).toBeVisible();
  await user.click(screen.getByRole("tab", { name: "Run Details" }));
  expect(screen.getByRole("button", { name: "View log" })).toBeVisible();
  await user.click(screen.getByRole("tab", { name: "Evaluation" }));
  expect(within(source).getByText("7,321")).toBeVisible();
  expect(within(report).getByText("Valid records")).toBeVisible();
  expect(request.mock.calls.map(([path]) => path)).toEqual(["/v1/jobs/latest-score/scorecard", "/v1/jobs/second/properties"]);
});

test("a comparison link opens inline and the summary keeps the main score", async () => {
  const comparison = { ...evaluation, id: "comparison", is_comparison: true, created_at: 401, scorecard: { overall_score: 100, acceptance_passed: true } };
  const request = vi.fn(async (path: string) => path.includes("comparison") ?
    { ...detail, policy_mode: "comparison", overall_score: 100, acceptance_passed: true } : detail);
  setup([second, evaluation, comparison], request, comparison.id);
  const picker = await screen.findByRole("combobox", { name: "Saved result" });
  expect(picker).toHaveValue("comparison");
  expect(await screen.findByText("100.00/100")).toBeVisible();
  expect(toggle("second")).toHaveTextContent("Failed · 92/100");
  expect(request).toHaveBeenCalledExactlyOnceWith("/v1/jobs/comparison/scorecard");
  await userEvent.click(screen.getByRole("button", { name: "Compare results" }));
  const region = await screen.findByRole("region", { name: "Compare saved evaluations" });
  expect(within(region).getByText("92.00/100")).toBeVisible();
  expect(within(region).getByText("100.00/100")).toBeVisible();
  await userEvent.selectOptions(picker, "");
  expect(await screen.findByText("Acceptance failed")).toBeVisible();
  expect(screen.queryByRole("region", { name: "Compare saved evaluations" })).toBeNull();
  await toggleRun("second");
  expect(row("second")).toHaveTextContent("Failed · 92/100");
  expect(request.mock.calls.every(([path]) => path.endsWith("/scorecard"))).toBe(true);
});

test("a failed re-evaluation never hides a passing saved result or triggers a retry", async () => {
  const previous = { ...evaluation, scorecard: { acceptance_passed: true, overall_score: 77.63, total_records: 7788 } };
  const failed = { ...evaluation, id: "retry", status: "failed", scorecard: undefined, created_at: 400, status_message: "Read failed" };
  const { request } = setup([second, previous, failed], vi.fn(async () => ({ ...detail, ...previous.scorecard })));
  expect(row("second")).toHaveTextContent("Passed · 77.63/100");
  expect(row("second")).toHaveTextContent("Evaluation failed · Previous score shown");
  await toggleRun("second");
  expect(await screen.findByText("Acceptance passed")).toBeVisible();
  expect(toggle("second")).toHaveTextContent("Evaluation failed · Previous score shown");
  expect(screen.getByText("Read failed")).toBeVisible();
  expect(request).toHaveBeenCalledExactlyOnceWith("/v1/jobs/latest-score/scorecard");
});

test("Enter and Space toggle the row in place and removing an open run leaves its neighbor available", async () => {
  const { props, rerender, container } = setup([run, second]);
  const user = userEvent.setup();
  container.classList.add("main-area");
  container.scrollTop = 260;
  const button = toggle("first");
  button.focus();
  await user.keyboard("{Enter}");
  expect(button).toHaveAttribute("aria-expanded", "true");
  expect(screen.getByRole("tablist")).toBeVisible();
  await user.keyboard(" ");
  expect(button).toHaveAttribute("aria-expanded", "false");
  expect(button).toHaveFocus();
  expect(container.scrollTop).toBe(260);
  await user.keyboard("{Enter}");
  rerender(<Tooltip.Provider><ScenarioRuns {...props} jobs={[second]} /></Tooltip.Provider>);
  expect(row("first")).toBeNull();
  expect(toggle("second")).toBeVisible();
  expect(toggle("second")).toHaveAttribute("aria-expanded", "false");
});
