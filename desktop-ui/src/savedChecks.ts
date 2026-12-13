import type { ScorecardDetail } from "./api";
import { outcome } from "./CheckResult";
import { checkName, type Criterion, type Measure } from "./evaluationCriteria";
import type { GroundTruthSummary } from "./groundTruthFindings";

const agreementId = "ground_truth.ground_truth_agreement";

export type SavedCheck = ReturnType<typeof savedRow>;
export interface WorkflowCompletion {
  counts: Record<string, Record<string, number>>;
  deferral_reasons?: Record<string, Record<string, number>>;
  abandonment_reasons?: Record<string, Record<string, number>>;
  requirements: { assignment: string; passed: boolean; missed_start: boolean; missing_milestones: string[] }[];
  follow_ons?: { id: string; passed: boolean; outcome: string }[];
  failed_requirements: number;
  failed_follow_ons?: number;
}

export interface CheckGroup {
  name: string;
  score?: number | null;
  checks: SavedCheck[];
  agreement?: GroundTruthSummary;
  workflow?: WorkflowCompletion;
}

function savedRow(key: string, sub?: Measure, criterion?: Criterion) {
  const id = sub?.check_id || criterion?.name;
  const decision = outcome(sub, criterion);
  const role = decision === "off" ? "off" : sub?.settings?.role ||
    (criterion && (criterion.level === "hard" ? "required" : "advisory"));
  const blocking = decision === "failed" || (decision === "missing_evidence" && role === "required");
  const attention = blocking || decision === "below_target" || decision === "missing_evidence";
  const priority = blocking ? 0 : decision === "below_target" ? 1 : attention ? 2 : decision === "passed" ? 3 : 4;
  return { key, id, sub, criterion, decision, role, blocking, attention, priority,
    name: sub?.name || checkName(id || key), points: sub?.score ?? criterion?.actual };
}

/** Join the two saved views of each check once, without consulting current defaults. */
export function scorecardGroups(report: ScorecardDetail): CheckGroup[] {
  const remaining = new Map(report.acceptance_criteria.map(c => [c.name, c]));
  const groups: CheckGroup[] = report.pillars.map((pillar, index) => ({
    name: pillar.name, score: pillar.score,
    checks: pillar.sub_scores.map((sub, i) => {
      const criterion = sub.check_id ? remaining.get(sub.check_id) : undefined;
      if (criterion) remaining.delete(criterion.name);
      return savedRow(index + "-" + i, sub, criterion);
    }),
  }));
  // Earlier reports can have a diagnostic summary without a linked subscore or pillar.
  const agreement = report.ground_truth_agreement as GroundTruthSummary | null | undefined;
  let ground = groups.find(g => g.checks.some(c => c.id === agreementId) ||
    ["ground truth", "ground truth agreement"].includes(g.name.toLowerCase()));
  if (agreement && !ground) {
    ground = { name: "Ground Truth Agreement", score: agreement.score, checks: [] };
    groups.push(ground);
  }
  if (ground) {
    if (agreement) ground.agreement = agreement;
    const criterion = remaining.get(agreementId);
    if (criterion) {
      const unlinked = ground.checks.find(c => !c.id && c.name.toLowerCase() === "ground truth agreement");
      if (unlinked) ground.checks[ground.checks.indexOf(unlinked)] = savedRow(unlinked.key, unlinked.sub, criterion);
      else ground.checks.push(savedRow("agreement", undefined, criterion));
      remaining.delete(agreementId);
    }
  }
  const workflow = report.workflow_completion as WorkflowCompletion | null | undefined;
  if (workflow) {
    const checks: SavedCheck[] = [];
    for (const id of ["workflow.required_occurrences", "workflow.required_follow_ons"]) {
      const criterion = remaining.get(id);
      if (criterion) {
        checks.push(savedRow(id, undefined, criterion));
        remaining.delete(id);
      }
    }
    groups.push({ name: "Workflow completion", workflow, checks });
  }
  if (remaining.size) groups.push({ name: "Other recorded checks",
    checks: Array.from(remaining.values(), (c, i) => savedRow("other-" + i, undefined, c)) });
  for (const group of groups) group.checks.sort((a, b) => a.priority - b.priority);
  return groups;
}
