import { afterEach, expect, test, vi } from "vitest";
import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ScorecardPanel } from "../src/ScorecardPanel";
import { groupDiagnostics, type GroundTruthSummary } from "../src/groundTruthFindings";
import type { StudioApi } from "../src/api";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const report = { scenario_name: "Source agreement", evaluated_at: "2026-11-10T13:00:00Z", overall_score: 99, acceptance_passed: true, total_records: 100, pillars: [{ name: "Ground Truth Agreement", score: 99.29, sub_scores: [] }], flags: [], acceptance_criteria: [{ name: "ground_truth.ground_truth_agreement", threshold: 95, level: "hard", passed: true, actual: 99.29 }], source_counts: {} };
const findings = [
  { check_id: "timing-check", intent_id: "action-1", storyline_id: "discovery", occurrence_id: "process-exec", source_instance: "ecar:mac-02", format: "ecar", rule: "missing_process_timing_provenance", details: { expected: "timing proof" } },
  { check_id: "timing-check", intent_id: "action-1", storyline_id: "discovery", occurrence_id: "process-exec", source_instance: "ecar:mac-02", format: "ecar", rule: "unjustified_source_time", details: { expected: "bounded delay" } },
  { check_id: "scan-check", intent_id: "action-2", storyline_id: "scan", occurrence_id: "connection", source_instance: "asa:gateway", format: "cisco_asa", rule: "missing_evidence", details: { actual: [], path: "gateway/asa.log" } },
  { check_id: "scan-check", intent_id: "action-2", storyline_id: "scan", occurrence_id: "connection", source_instance: "asa:gateway", format: "cisco_asa", rule: "missing_or_duplicate_evidence", details: { selected_count: 0 } },
  { check_id: "dns-check", intent_id: "action-1", storyline_id: "discovery", rule: "canonical_relationship_disagreement", details: [{ rules: ["invalid_dns_cache_provenance"] }] },
];
const agreement: GroundTruthSummary = { score: 99.29, correct: 97, incorrect: 3, actions_count: 20, zero_check_actions: 2, expected_absences: 3, coverage_gaps: 4, total_findings: 5, findings };

function show(value: GroundTruthSummary = agreement, extra = {}) {
  const api = { request: vi.fn(async () => ({ ...report, pillars: [{ ...report.pillars[0], score: value.score }], acceptance_criteria: [{ ...report.acceptance_criteria[0], actual: value.score }], ground_truth_agreement: value, ...extra })) } as unknown as StudioApi;
  return render(<ScorecardPanel jobId="saved" api={api} />);
}

async function openGroundTruth() {
  await userEvent.click(await screen.findByText("Ground Truth Agreement", { selector: "summary strong" }));
}

test("workflow misses link to the recorded gates and diagnostics without duplicating the checks", async () => {
  const user = userEvent.setup();
  const { container } = show(agreement, {
    acceptance_passed: false, source_counts: { ecar: 100 },
    acceptance_criteria: [
      ...report.acceptance_criteria,
      { name: "workflow.required_occurrences", threshold: 100, level: "hard", passed: false, actual: 50 },
      { name: "workflow.required_follow_ons", threshold: 100, level: "hard", decision: "failed", passed: false, actual: 0 },
    ],
    flags: ["[REQUIRED] workflow.required_occurrences: 50/100 (minimum 100)"],
    workflow_completion: {
      counts: { handover: { completed: 1, abandoned: 1 } },
      deferral_reasons: { handover: { waiting_for_work: 3 } },
      abandonment_reasons: { handover: { editor_closed: 1 } },
      requirements: [{ assignment: "report", passed: true, missing_milestones: [] },
        { assignment: "handover", passed: false, missed_start: true, missing_milestones: ["pickup"] }],
      follow_ons: [{ id: "notify", passed: false, outcome: "blocked_by_missing_milestone" }],
      failed_requirements: 1, failed_follow_ons: 1,
    },
  });
  const heading = await screen.findByText("Workflow completion");
  const group = heading.closest("details")!;
  expect(container.querySelector("details > summary")).toHaveTextContent("Records by source");
  expect(group.querySelector("summary")).toHaveTextContent("2 unmet");
  expect(screen.queryByText("Other recorded checks")).toBeNull();
  expect(screen.queryByText(/Additional findings/)).toBeNull();
  await user.click(screen.getByRole("button", { name: "Required occurrences" }));
  expect(within(group).getByText("50.00/100")).toBeVisible();
  expect(within(group).getByText("1 of 2 met")).toBeVisible();
  expect(within(group).getByText("0 of 1 met")).toBeVisible();
  expect(group).toHaveTextContent("Missed start · Missed pickup");
  expect(group).toHaveTextContent("Blocked by missing milestone");
  expect(group).toHaveTextContent("Deferrals · Waiting for work 3");
  expect(group).toHaveTextContent("Abandonments · Editor closed 1");
});

test("one agreement pillar contains the saved score, distinct counts, decision and diagnostics", async () => {
  const { container } = show();
  const heading = await screen.findByText("Ground Truth Agreement", { selector: "summary strong" });
  expect(container.querySelector(".scorecard-pillars")).toContainElement(heading);
  expect(screen.queryByText("Ground truth")).toBeNull();
  expect(screen.getByText("99.29/100")).toBeInTheDocument();
  expect(screen.getByText("Passed").closest(".status-pill")).toHaveClass("tone-ok");
  expect(screen.getByText("3 defective checks · 5 diagnostic messages")).toBeVisible();
  await openGroundTruth();
  expect(screen.getByText(/97 correct \/ 100 checks across 20 equally weighted actions/)).toBeVisible();
  expect(screen.getByText(/3 expected absences · 4 coverage gaps · 2 legitimate zero-check actions/)).toBeVisible();
  expect(screen.getByText("Showing 3 of 3 defective checks · 5 diagnostic messages.")).toBeVisible();
});

test("categories start collapsed with visible summaries and drill down to checks and messages", async () => {
  show(); await openGroundTruth();
  const metadata = screen.getByRole("region", { name: "Missing verification metadata" });
  const evidence = screen.getByRole("region", { name: "Evidence disagreement" });
  const relationships = screen.getByRole("region", { name: "Relationship verification" });
  for (const category of [metadata, evidence, relationships]) {
    expect(category.querySelector(".ground-truth-category-disclosure")).not.toHaveAttribute("open");
  }
  expect(within(metadata).getByText("1 check · 2 messages")).toBeVisible();
  expect(within(metadata).getByText("Required proof was not captured.")).toBeVisible();
  expect(within(metadata).getByRole("button", { name: /^These checks need provenance/ })).toBeVisible();
  expect(metadata.querySelectorAll(".ground-truth-check")).toHaveLength(1);
  expect(within(metadata).getByText("discovery · action-1")).not.toBeVisible();
  await userEvent.click(within(metadata).getByText("Missing verification metadata"));
  expect(categoryDisclosure(metadata).open).toBe(true);
  expect(categoryDisclosure(evidence).open).toBe(false);
  expect(within(metadata).getByText("discovery · action-1")).toBeVisible();
  expect(within(metadata).getByText(/Action action-1 · occurrence process-exec/)).not.toBeVisible();
  await userEvent.click(within(metadata).getByText("discovery · action-1"));
  expect(within(metadata).getByText(/Action action-1 · occurrence process-exec/)).toBeVisible();
  await userEvent.click(within(metadata).getByText("Timing proof is missing"));
  expect(within(metadata).getByText(/"expected": "timing proof"/)).toBeVisible();
  expect(within(metadata).getByText("Source time could not be justified")).toBeVisible();
  expect(screen.getByRole("region", { name: "Evidence disagreement" })).toBeVisible();
  expect(screen.getByRole("region", { name: "Relationship verification" })).toBeVisible();
  await userEvent.click(within(metadata).getByText("Missing verification metadata"));
  expect(within(metadata).getByText(/"expected": "timing proof"/)).not.toBeVisible();
});

function categoryDisclosure(category: HTMLElement): HTMLDetailsElement {
  return category.querySelector(".ground-truth-category-disclosure") as HTMLDetailsElement;
}

test("search replaces dropdown filters and matches categories, actions, sources, rules and evidence", async () => {
  show(); await openGroundTruth();
  const user = userEvent.setup();
  expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  await user.type(screen.getByLabelText("Search"), "Missing verification metadata");
  expect(screen.getByText("Showing 1 of 3 defective checks · 2 diagnostic messages.")).toBeVisible();
  expect(categoryDisclosure(screen.getByRole("region", { name: "Missing verification metadata" })).open).toBe(false);
  await user.click(screen.getByRole("button", { name: "Clear search" }));
  await user.type(screen.getByLabelText("Search"), "unknown-host");
  expect(screen.getByText("No diagnostics match this search.")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Clear search" }));
  await user.type(screen.getByLabelText("Search"), "gateway/asa.log");
  expect(screen.getByText("Showing 1 of 3 defective checks · 2 diagnostic messages.")).toBeVisible();
  for (const query of ["ECAR:MAC-02", "unjustified_source_time", "Source time could not be justified", "process-exec"]) {
    await user.clear(screen.getByLabelText("Search"));
    await user.type(screen.getByLabelText("Search"), query);
    expect(screen.getByText("Showing 1 of 3 defective checks · 2 diagnostic messages.")).toBeVisible();
  }
  await user.clear(screen.getByLabelText("Search"));
  await user.type(screen.getByLabelText("Search"), "action-1");
  expect(screen.getByText("Showing 2 of 3 defective checks · 3 diagnostic messages.")).toBeVisible();
  expect(screen.queryByRole("region", { name: "Evidence disagreement" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Clear search" }));
  expect(screen.getByText("Showing 3 of 3 defective checks · 5 diagnostic messages.")).toBeVisible();
});

test("bounded examples keep full totals and disclose partial category coverage", async () => {
  show({ ...agreement, incorrect: 4, total_findings: 8, displayed_findings: 1, findings_truncated: true, verification_limitations: ["Regenerate to capture process timing dependencies."], findings: [findings[0]] });
  await openGroundTruth();
  expect(screen.getByText("4 defective checks · 8 diagnostic messages")).toBeVisible();
  expect(screen.getByText(/Showing 1 of 8 diagnostic messages. Additional findings are omitted/)).toBeVisible();
  expect(screen.getByText("Showing 1 of 1 displayed check group · 1 diagnostic message.")).toBeVisible();
  expect(screen.getByText("Regenerate to capture process timing dependencies.")).toBeVisible();
});

test("older reports group available identities and retain independent canonical checks", async () => {
  const old = findings.map(({ check_id: _checkId, ...finding }) => finding);
  expect(groupDiagnostics(old)).toHaveLength(3);
  show({ ...agreement, findings: old, total_findings: undefined });
  await openGroundTruth();
  expect(screen.getByText("Earlier report: grouped using available identities.")).toBeVisible();
  expect(groupDiagnostics([
    { intent_id: "action", rule: "missing_canonical_occurrence" },
    { intent_id: "action", rule: "canonical_relationship_disagreement" },
    { intent_id: "action", rule: "authored_typed_facts_disagreement" },
    { intent_id: "action", rule: "authored_http_status_disagreement" },
  ])).toHaveLength(3);
});

test("exact check IDs distinguish projections sharing occurrence and source", () => {
  expect(groupDiagnostics([findings[0], { ...findings[0], check_id: "different-projection" }])).toHaveLength(2);
});

test("existing help icon explains scoring on keyboard focus", async () => {
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  show(); await openGroundTruth();
  screen.getByRole("button", { name: /^Each authored action has equal weight/ }).focus();
  expect(await screen.findByRole("tooltip")).toHaveTextContent("Several diagnostic messages can describe the same defective check");
});

test("complete agreement and saved custom minimum get appropriate verdicts", async () => {
  show({ ...agreement, score: 100, incorrect: 0, findings: [], total_findings: 0 });
  await openGroundTruth();
  expect(screen.getByText("100.00/100")).toBeVisible();
  expect(screen.getByText("Passed").closest(".status-pill")).toHaveClass("tone-ok");
  expect(screen.getByText("No ground-truth disagreements were reported.")).toBeVisible();
  cleanup();
  show({ ...agreement, score: 94.99 }, { acceptance_criteria: [{ name: "ground_truth.ground_truth_agreement", threshold: 96, level: "hard", passed: false, actual: 94.99 }] });
  await openGroundTruth();
  expect(screen.getByText("94.99/100")).toBeVisible();
  expect(screen.getByText("Failed").closest(".status-pill")).toHaveClass("tone-err");
  expect(screen.getByText(/^Min 96\/100/)).toBeVisible();
});

test("legacy scorecard states missing agreement coverage", async () => {
  const api = { request: vi.fn(async () => ({ ...report, ground_truth_coverage: { schema_version: 4 } })) } as unknown as StudioApi;
  render(<ScorecardPanel jobId="legacy" api={api} />);
  expect(await screen.findByText(/Legacy ground-truth coverage: source expectations are unavailable/)).toBeVisible();
  expect(screen.queryByText("Ground truth")).not.toBeInTheDocument();
});

test("a saved pass distinguishes advisory misses, off checks and unknown historical targets", async () => {
  const settings = { role: "advisory", minimum: 70, aspirational: 85, reference: { full_credit_ratio: 200 }, origins: { role: "organization", minimum: "scenario", aspirational: "engine default", "reference.full_credit_ratio": "engine default" } };
  show(agreement, { policy_mode: "comparison", policy_fingerprint: "policy-hash", evaluator_version: "3.1.0", acceptance_criteria: [],
    pillars: [{ name: "Timing", score: 0, sub_scores: [
      { name: "Volume", score: 0, skipped: false, details: "", rating: "below_target", settings, measurement: { campaign_requests: 560 } },
      { name: "Burstiness", score: null, skipped: true, details: "", rating: "unrated", settings: { ...settings, role: "off", reference: {} } }
    ] }] });
  await screen.findByText(/Comparison criteria · Saved separately/);
  expect(screen.getByText("Acceptance passed")).toBeVisible();
  await userEvent.click(screen.getByText("Timing"));
  expect(screen.getByText("Volume", { selector: "strong" })).toBeVisible();
  expect(screen.getByText("Below target")).toBeVisible();
  expect(screen.getByText("Burstiness")).toBeVisible();
  expect(screen.getByText("Campaign requests · 560")).toBeVisible();
  expect(screen.getByText("200:1 full credit")).toBeVisible();
  expect(screen.getByText("99.29/100")).toBeVisible();
  await openGroundTruth();
  expect(screen.queryByText(/Min 95/)).toBeNull();
});
