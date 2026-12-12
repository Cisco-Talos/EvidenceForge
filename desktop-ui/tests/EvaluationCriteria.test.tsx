import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Tooltip } from "radix-ui";
import { afterEach, expect, test, vi } from "vitest";
import { ArtifactPropertiesDialog } from "../src/ArtifactProperties";
import { ScenarioRuns } from "../src/ScenarioRuns";
import { generationInputs, generationIsCurrent, scenarioStates } from "../src/ScenarioStates";
import { ScorecardPanel } from "../src/ScorecardPanel";
import { comparisonDrafts } from "../src/EvaluationDialog";
import { nativeThresholds, measurementLines, volumeId, type Measure, type Setting } from "../src/evaluationCriteria";
import type { CatalogItem, StudioApi, StudioJob, StudioSnapshot } from "../src/api";

afterEach(cleanup);
const item = { id: "draft", kind: "scenario", name: "Example", path: "/draft/scenario.yaml", source_sha256: "new" } as CatalogItem;
const engine = "engine default";
const base: Setting = { role: "advisory", minimum: 70, aspirational: 90, reference: { full_credit_ratio: 200 },
  origins: { role: engine, minimum: "draft:organization:clinic@1", aspirational: engine, "reference.full_credit_ratio": engine } };
const custom = { ...base, reference: { full_credit_ratio: 10 }, origins: { ...base.origins, "reference.full_credit_ratio": "scenario" } };
const protectedId = "parseability.spec_conformance";
const review = { digest: "before", review_digest: "reviewed", local: { checks: {} }, inherited: { checks: {
  [protectedId]: { role: "required", minimum: 100, aspirational: 100, reference: {}, origins: { role: engine, minimum: engine, aspirational: engine } },
  [volumeId]: base,
} }, references: { [volumeId]: { full_credit_ratio: { positive: true, unit: "background records per campaign record" } } },
  protected: [protectedId], intensity: "low", volume_targets: { low: 200, medium: 2000, high: 5000 }, evaluator_version: "3.1" };
const generation = { id: "generation", kind: "generation", status: "completed", scenario: item.path, source_sha256: "old", output_root: "/logs", submitted_at: 200,
  scenario_source: { content_identity: "before", generation_identity: "same", baseline_intensity: "low" } } as StudioJob;
const saved = { id: "report", kind: "evaluation", generation_id: generation.id, status: "completed", created_at: 300, scorecard: { overall_score: 77.63, acceptance_passed: true } } as StudioJob;
const comparison = { ...saved, id: "comparison", created_at: 400, is_comparison: true, scorecard: { overall_score: 95.38, acceptance_passed: true } };
const snapshot = { jobs: [generation, saved, comparison], items: [item], projects: [], validations: {}, dependencies: {},
  content_identities: { draft: "after" }, generation_identities: { draft: "same" } } as unknown as StudioSnapshot;
function report(compare = false) {
  const points = compare ? 88.75 : 0;
  return { scenario_name: "Example", evaluated_at: "2026-12-12T13:00:00Z", overall_score: compare ? 95.38 : 77.63,
    acceptance_passed: true, total_records: 7788, flags: [], source_counts: {}, policy_fingerprint: compare ? "changed-hash" : "original-hash",
    evaluator_version: "3.1", policy_mode: compare ? "comparison" : "captured", evidence_digest: "same-evidence",
    acceptance_criteria: [{ name: volumeId, level: "target", threshold: 70, actual: points, passed: compare, decision: compare ? "passed" : "below_target" }],
    pillars: [{ name: "Timing", score: points, sub_scores: [{ name: "Volume adequacy", check_id: volumeId, score: points,
      skipped: false, details: "Observed requests", rating: compare ? "marginal" : "below_target", settings: compare ? custom : base,
      measurement: { background_records: 5285, campaign_records: 560, background_per_campaign: 9.4375 } }] }] };
}
function editor(overrides: object = {}, current = snapshot, status = "draft", target = item, result: object = {}) {
  const request = vi.fn(async (path: string, method?: string, body?: unknown) => {
    if (path.endsWith("/evaluation")) return { ...review, ...overrides };
    if (path.endsWith("/scorecard")) return { ...report(), ...result };
    if (path.endsWith("/criteria-preview")) {
      const ratio = (body as { checks: Record<string, Setting> }).checks[volumeId].reference.full_credit_ratio;
      if (ratio === 42) return { decision: "unavailable", reason: "Measurements incomplete." };
      return { score: ratio === 10 ? 88.75 : 0, decision: ratio === 10 ? "passed" : "below_target", reason: "Saved measurements." };
    }
    if (method === "PATCH") return {};
    return { digest: "before", name: "Example", lifecycle: status ? { status } : null, description: "" };
  });
  const api = { request } as unknown as StudioApi;
  render(<Tooltip.Provider><ArtifactPropertiesDialog api={api} snapshot={current} item={target} initialSection="evaluation"
    onChanged={vi.fn()} onClose={vi.fn()} onOpen={vi.fn()} onProjectChange={vi.fn()} /></Tooltip.Provider>);
  const user = userEvent.setup();
  const click = async (name: string | RegExp) => user.click(await screen.findByRole("button", { name }));
  return { request, click, user };
}

test("criteria editor inherits by field, validates, keeps a sparse override across tabs and saves with both digests", async () => {
  const { request, click, user } = editor();
  await click(/Record schema/);
  expect(screen.getByText(/Always required at 100/)).toBeVisible();
  expect(screen.queryByRole("button", { name: /Override/ })).toBeNull();
  await click(/Volume adequacy/);
  expect(screen.getByText(/Organization · clinic/)).toBeVisible();
  await click("Override Minimum");
  const minimum = screen.getByRole("spinbutton", { name: "Minimum" });
  await user.clear(minimum);
  await user.type(minimum, "98");
  expect(screen.getByRole("alert")).toHaveTextContent("Minimum cannot exceed");
  expect(screen.getByRole("button", { name: "Save properties" })).toBeDisabled();
  await click("Inherit Minimum");
  await click("Override Full-credit ratio");
  const ratio = screen.getByRole("spinbutton", { name: "Full-credit ratio" });
  await user.clear(ratio);
  await user.type(ratio, "10");
  expect(screen.getByText(/Minimum 70\/100 · ≥ 8.5:1/)).toBeVisible();
  await click("General");
  await click("Evaluation criteria");
  await click(/Volume adequacy/);
  expect(screen.getByRole("spinbutton", { name: "Full-credit ratio" })).toHaveValue(10);
  await click("Save properties");
  expect(request).toHaveBeenCalledWith("/v1/items/draft/properties", "PATCH", { expected_digest: "before",
    criteria: { review_digest: "reviewed", local: { checks: { [volumeId]: { reference: { full_credit_ratio: 10 } } } } } }, 120000);
  expect(request.mock.calls.every(([path]) => !path.startsWith("/v1/jobs"))).toBe(true);
});

test("pack overrides allow explicit re-enabling and restoring a check without predicting a scenario intensity", async () => {
  const { click, user } = editor({ intensity: null, inherited: { checks: { [volumeId]: { ...base, role: "off" } } } },
    snapshot, "draft", { ...item, kind: "organization_pack" });
  await click(/Volume adequacy/);
  expect(screen.getByText(/low 200:1 · medium 2000:1/)).toBeVisible();
  expect(screen.queryByText(/Preview using/)).toBeNull();
  await click("Override Role");
  await user.selectOptions(screen.getByRole("combobox", { name: "Role" }), "required");
  expect(screen.getByRole("button", { name: "Save properties" })).toBeEnabled();
  await click("Restore inherited check");
  expect(screen.getByRole("button", { name: "Save properties" })).toBeDisabled();
});

test.each(["published", ""])("immutable and legacy sources are read-only (%s)", async status => {
  const { click } = editor({}, snapshot, status);
  await click(/Volume adequacy/);
  expect(screen.getByText(/Read-only/)).toBeVisible();
  expect(screen.queryByRole("button", { name: /Override|Save properties/ })).toBeNull();
});

test("preview is opt-in, uses the main scorecard, follows unsaved edits and never queues a job", async () => {
  const { request, click, user } = editor();
  await click(/Volume adequacy/);
  await click("Override Full-credit ratio");
  expect(request.mock.calls.some(([path]) => path.startsWith("/v1/jobs"))).toBe(false);
  await click("Preview using saved measurements");
  expect(await screen.findByText("9.4375:1")).toBeVisible();
  expect(await screen.findByText("Compatible")).toBeVisible();
  expect(screen.getByText(/Other criteria may differ/)).toBeVisible();
  const ratio = screen.getByRole("spinbutton", { name: "Full-credit ratio" });
  await user.clear(ratio);
  await user.type(ratio, "10");
  expect(await screen.findByText("88.75/100")).toBeVisible();
  expect(screen.getByText("0.00/100")).toBeVisible();
  expect(screen.getByText(/different scoring reference/)).toBeVisible();
  expect(screen.getByText("5,285 background ÷ 560 campaign")).toBeVisible();
  await user.clear(ratio);
  await user.type(ratio, "42");
  expect(await screen.findByText("Re-evaluation required")).toBeVisible();
  expect(screen.queryByText("88.75/100")).toBeNull();
  expect(request.mock.calls.filter(([path]) => path.startsWith("/v1/jobs")).every(([path]) =>
    ["/v1/jobs/report/criteria-preview", "/v1/jobs/report/scorecard"].includes(path))).toBe(true);
  expect(request.mock.calls.some(([, method]) => method === "PATCH")).toBe(false);
});

test("changed inputs and legacy reports warn, using the run’s intensity when applying defaults", async () => {
  const { click, request } = editor({}, { ...snapshot, generation_identities: {}, jobs: [
    { ...generation, scenario_source: { ...generation.scenario_source!, baseline_intensity: "high" } }, saved,
  ] }, "draft", item, { policy_fingerprint: null, evaluator_version: null });
  await click(/Volume adequacy/);
  await click("Preview using saved measurements");
  expect(await screen.findByText("Potentially affected")).toBeVisible();
  expect(screen.getByText(/historical report lacks/)).toBeVisible();
  await waitFor(() => expect(request).toHaveBeenCalledWith("/v1/jobs/report/criteria-preview", "POST",
    { checks: { [volumeId]: { role: "advisory", minimum: 70, aspirational: 90, reference: { full_credit_ratio: 5000 } } } }));
});

test("a matching scenario file alone cannot verify historical pack inputs", async () => {
  const { click } = editor({}, { ...snapshot, jobs: [
    { ...generation, source_sha256: "new", scenario_source: undefined }, saved,
  ] });
  await click(/Volume adequacy/);
  await click("Preview using saved measurements");
  expect(await screen.findByText("Potentially affected")).toBeVisible();
  expect(screen.getByText(/packs and included files could not be verified/)).toBeVisible();
  expect(screen.queryByText("Compatible")).toBeNull();
});

test("a criteria-only change keeps generation current and flags evaluation separately", () => {
  expect(generationInputs(generation, item, snapshot).state).toBe("criteria");
  expect(generationIsCurrent(generation, item, snapshot)).toBe(true);
  expect(scenarioStates(item, snapshot).map(s => s.state)).toEqual(["none", "success", "stale"]);
  expect(scenarioStates(item, snapshot)[2].criteriaChanged).toBe(true);
  expect(comparisonDrafts(generation, snapshot)).toEqual([item]);
  expect(comparisonDrafts(generation, { ...snapshot, items: [{ ...item, version: "1.0.0" }] })).toEqual([]);
});

test.each([false, true])("run actions explicitly queue captured vs current draft criteria (comparison %s)", async compare => {
  const request = vi.fn(async (path: string) => report(path.includes("comparison")));
  const api = { request } as unknown as StudioApi;
  const user = userEvent.setup();
  render(<Tooltip.Provider><ScenarioRuns jobs={snapshot.jobs} item={item} api={api} snapshot={snapshot} sizes={{}} imports={[]}
    onChanged={vi.fn()} onError={vi.fn()} focusJobId={null} focusVersion={0} /></Tooltip.Provider>);
  await user.click(screen.getByRole("button", { name: "Re-evaluate" }));
  expect(request.mock.calls.some(([path]) => path === "/v1/jobs/evaluations")).toBe(false);
  await user.click(screen.getByRole("button", { name: compare ? "Compare with current draft criteria" : "Re-evaluate with captured criteria" }));
  expect(request).toHaveBeenCalledWith("/v1/jobs/evaluations", "POST",
    { generation_id: "generation", ...(compare && { policy_scenario_id: "draft" }) }, 120000);
  expect(screen.getByText("Passed · 77.63/100")).toBeVisible();
});

test("saved comparison exposes its main score, changed checks, native units and provenance", async () => {
  const api = { request: vi.fn(async (path: string) => report(path.includes("comparison"))) } as unknown as StudioApi;
  render(<ScorecardPanel api={api} jobId="comparison" originalJobId="report" />);
  await userEvent.click(await screen.findByRole("button", { name: "Compare results" }));
  const region = await screen.findByRole("region", { name: "Compare saved evaluations" });
  expect(within(region).getByText(/77.63\/100/)).toBeVisible();
  expect(within(region).getByText(/95.38\/100/)).toBeVisible();
  expect(screen.getByText("Changed checks · 1")).toBeVisible();
  expect(within(region).getByText("200:1 full credit")).toBeVisible();
  expect(within(region).getByText("Observed · 9.4375:1 · 5,285 background ÷ 560 campaign")).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "View scorecard" }));
  await userEvent.click(screen.getByText("Timing"));
  expect(screen.getByText("9.4375:1")).toBeVisible();
  expect(screen.getByText("5,285 background ÷ 560 campaign")).toBeVisible();
  expect(screen.getByText("Criteria fingerprint ·").parentElement).not.toBeVisible();
});

test("a comparison keeps different measurements beside their own scores", async () => {
  const main = report();
  main.pillars[0].sub_scores[0].measurement = { background_records: 8000, campaign_records: 1000, background_per_campaign: 8 };
  const api = { request: vi.fn(async (path: string) => path.includes("/comparison/") ? report(true) : main) } as unknown as StudioApi;
  render(<ScorecardPanel api={api} jobId="comparison" originalJobId="main" />);
  await userEvent.click(await screen.findByRole("button", { name: "Compare results" }));
  await screen.findByText("Changed checks · 1");
  const region = screen.getByRole("region", { name: "Compare saved evaluations" });
  expect(within(region).getByText("Observed · 8:1 · 8,000 background ÷ 1,000 campaign").parentElement).toHaveTextContent("Main evaluation");
  expect(within(region).getByText("Observed · 9.4375:1 · 5,285 background ÷ 560 campaign").parentElement).toHaveTextContent("Comparison");
});

test("a role-only change explains the difference and an explicit pin is distinct from inheritance", async () => {
  const { click, user, request } = editor();
  await click(/Volume adequacy/);
  await click("Override Role");
  expect(screen.getByRole("button", { name: "Save properties" })).toBeEnabled();
  await user.selectOptions(screen.getByRole("combobox", { name: "Role" }), "required");
  await click("Preview using saved measurements");
  expect(await screen.findByText(/proposed role or score thresholds differ/)).toBeVisible();
  await click("Save properties");
  expect(request).toHaveBeenCalledWith("/v1/items/draft/properties", "PATCH", {
    expected_digest: "before", criteria: { review_digest: "reviewed", local: { checks: { [volumeId]: { role: "required" } } } }
  }, 120000);
});

test("a historical verdict uses its own saved minimum even when the current default differs", async () => {
  const old = { ...report(), policy_fingerprint: null, evaluator_version: null, policy_mode: null,
    acceptance_passed: false, acceptance_criteria: [{ name: volumeId, level: "hard", actual: 74, passed: false, threshold: 80 }],
    pillars: [{ name: "Timing", score: 74, sub_scores: [{ name: "Volume", check_id: volumeId, score: 74, skipped: false,
      details: "Old measurement details", rating: "failed" }] }] };
  const request = vi.fn(async () => old);
  render(<ScorecardPanel api={{ request } as unknown as StudioApi} jobId="historical" />);
  expect(await screen.findByText("Acceptance failed")).toBeVisible();
  expect(screen.getByText(/Historical evaluation policy details unavailable/)).toBeVisible();
  await userEvent.click(screen.getByText("Timing"));
  expect(screen.getByText("Min 80/100")).toBeVisible();
  expect(screen.getByText("Old measurement details")).toBeVisible();
  expect(screen.queryByText("Min 70/100")).toBeNull();
  expect(screen.queryByText(/Engine default/)).toBeNull();
  expect(request).toHaveBeenCalledTimes(1);
});

test("required missing evidence blocks acceptance while off and inapplicable remain separate", async () => {
  const main = report();
  const rows = ["missing_evidence", "inapplicable", "off"];
  const result = { ...main, acceptance_passed: false,
    acceptance_criteria: rows.map(decision => ({ name: decision, decision, level: "hard",
      threshold: 70, passed: false, actual: null, applicable: decision === "missing_evidence" })),
    pillars: [{ name: "Timing", score: null, sub_scores: rows.map((decision, i) => ({
      name: "Check " + i, check_id: decision, score: null, skipped: true, details: "", rating: i ? "unrated" : "failed",
      missing_evidence: i === 0, settings: { ...base, role: i === 2 ? "off" : "required" },
    })) }] };
  render(<ScorecardPanel api={{ request: vi.fn(async () => result) } as unknown as StudioApi} jobId="missing" />);
  await userEvent.click(await screen.findByText("Timing"));
  expect(screen.getByText(/1 required check failed/)).toBeVisible();
  expect(screen.getByText("Blocks acceptance")).toBeVisible();
  for (const label of ["Off", "Missing evidence", "Inapplicable"]) {
    expect(screen.getAllByText(label).some(node => node.closest(".scorecard-checks"))).toBe(true);
  }
});

test("a changed evaluator version prevents attributing the difference entirely to criteria", async () => {
  const api = { request: vi.fn(async (path: string) => path.includes("/comparison/") ? report(true) :
    { ...report(), evaluator_version: "older" }) } as unknown as StudioApi;
  render(<ScorecardPanel api={api} jobId="comparison" originalJobId="main" />);
  await userEvent.click(await screen.findByRole("button", { name: "Compare results" }));
  expect(await screen.findByText(/Score differences may have other causes/)).toBeVisible();
});

test("an empty generation list explains the preview limit without any report requests", async () => {
  const { click, request } = editor({}, { ...snapshot, jobs: [] });
  await click(/Volume adequacy/);
  await click("Preview using saved measurements");
  expect(screen.getByText("No saved evaluations for this scenario yet.")).toBeVisible();
  expect(request.mock.calls.some(([path]) => path.startsWith("/v1/jobs"))).toBe(false);
});

test("native cutoffs respect curve direction and per-population interpretation", () => {
  expect(nativeThresholds({ ...base, reference: { full_credit_similarity: 0.5, zero_credit_similarity: 0.9 } })[0]).toContain("≤ 0.62 similarity");
  expect(nativeThresholds({ ...base, reference: { minimum_cv: 1, maximum_cv: 3 } })[0]).toContain("0.85–3.9 CV per user");
  expect(nativeThresholds({ ...base, reference: { divergence_tolerance: 0.25 } })[0]).toContain("0.15 divergence per population");
  expect(nativeThresholds({ ...base, reference: { minimum_percent: 1, maximum_percent: 5 } })[0]).toContain("0.7–6.5% anomalous");
  expect(measurementLines({ measurement: { mean_cv: 2, streams: 5, starts: 50 } } as Measure)).toContain("5 streams · 50 starts");
});

test("findings link directly to a check, filters retain the recorded totals and restore expansion", async () => {
  const saved = report();
  const volume = saved.pillars[0].sub_scores[0];
  const result = { ...saved, acceptance_passed: false,
    flags: ["[ADVISORY] timing.volume_adequacy: 0/100 (minimum 70)", "Earlier report note"],
    pillars: [{ name: "Timing", score: 42, sub_scores: [
      { ...volume, name: "Cadence", check_id: "cadence", score: 90, rating: "passed" }, volume,
      { ...volume, name: "Missing", check_id: "missing", missing_evidence: true, score: null, settings: { ...base, role: "required" } }
    ] }, { name: "Plausibility", score: 100, sub_scores: [] }] };
  const api = { request: vi.fn(async () => result) } as unknown as StudioApi;
  const { container } = render(<ScorecardPanel api={api} jobId="test" />);
  const user = userEvent.setup();
  await user.click(await screen.findByText("Plausibility"));
  await user.click(screen.getByRole("button", { name: "Required" }));
  expect(screen.getByText("Plausibility")).not.toBeVisible();
  expect(screen.getByText("42.00/100")).toBeVisible();
  expect(screen.getByText("Missing evidence")).toBeVisible();
  expect(screen.queryByText("Cadence")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Needs attention" }));
  expect(screen.getByText("Below target")).toBeVisible();
  expect(screen.queryByText("Cadence")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Volume adequacy" }));
  expect(screen.getByRole("button", { name: "All checks" })).toHaveAttribute("aria-pressed", "true");
  expect(container.querySelectorAll(".scorecard-pillar[open]")).toHaveLength(2);
  const checks = container.querySelectorAll(".scorecard-check");
  expect(checks[0]).toHaveTextContent("Missing evidence");
  expect(checks[1]).toHaveFocus();
  expect(checks[1]).toHaveTextContent("9.4375:1");
  expect(checks[2]).toHaveTextContent("Cadence");
  expect(screen.getByText("Additional findings · 1")).toBeVisible();
  expect(screen.getByText("Earlier report note")).toBeInTheDocument();
  expect(screen.queryByText(/\[ADVISORY\]/)).toBeNull();
  expect(api.request).toHaveBeenCalledTimes(1);
});

test("changes include measurement-only differences, with score changes first and an all-checks view", async () => {
  const make = (compare: boolean) => {
    const saved = report(compare);
    const volume = saved.pillars[0].sub_scores[0];
    const stable = { ...volume, name: "Stable", check_id: "stable", settings: base, rating: "passed", score: 100 };
    const difference = { ...stable, check_id: "measured", name: "Measured", measurement: { users: compare ? 8 : 15 } };
    return { ...saved, total_records: compare ? 90 : 100, source_counts: { web_access: compare ? 90 : 100 },
      pillars: [{ ...saved.pillars[0], sub_scores: [stable, difference, volume] }] };
  };
  const api = { request: vi.fn(async (path: string) => make(path.includes("comparison"))) } as unknown as StudioApi;
  render(<ScorecardPanel api={api} jobId="comparison" originalJobId="main" />);
  await userEvent.click(await screen.findByRole("button", { name: "Compare results" }));
  const region = await screen.findByRole("region", { name: "Compare saved evaluations" });
  expect(within(region).getByText("Changed checks · 2")).toBeVisible();
  expect(region.querySelector(".comparison-check")).toHaveTextContent("Volume adequacy");
  expect(within(region).queryByText("Stable")).toBeNull();
  expect(within(region).getByText(/Users · 8/)).toBeVisible();
  expect(within(region).getByText(/Users · 15/)).toBeVisible();
  await userEvent.click(within(region).getByText("Records by source"));
  expect(within(region).getByRole("table")).toHaveTextContent("Web access10090");
  await userEvent.click(within(region).getByRole("button", { name: "Show all checks" }));
  expect(within(region).getByText("Stable")).toBeVisible();
  expect(api.request).toHaveBeenCalledTimes(2);
});
