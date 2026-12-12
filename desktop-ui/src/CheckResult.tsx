import type { ScorecardDetail } from "./api";
import { StatusPill } from "./StatusPill";
import { score, words, referenceLines, type Setting, type Criterion, type Measure } from "./evaluationCriteria";

export function savedCheck(report: ScorecardDetail, id: string) {
  const sub = report.pillars.flatMap(p => p.sub_scores).find(s => s.check_id === id);
  const criterion = report.acceptance_criteria.find(c => c.name === id);
  return { sub, criterion };
}

export function outcome(sub?: Measure, criterion?: Criterion) {
  if (criterion?.decision) return criterion.decision;
  if (sub?.settings?.role === "off") return "off";
  if (criterion?.applicable === false) return "inapplicable";
  if (sub?.missing_evidence) return "missing_evidence";
  if (criterion?.passed === false) return criterion.level === "hard" ? "failed" : "below_target";
  if (criterion?.passed === true || sub?.rating === "marginal") return "passed";
  return sub?.skipped ? "skipped" : sub?.rating || "unrated";
}

export function Decision({ decision, marginal, required, detail }: { decision: string; marginal?: boolean; required?: boolean; detail?: string }) {
  const missing = decision === "missing_evidence";
  const label = decision === "unavailable" ? "Re-evaluation required" : marginal && decision === "passed" ? "Minimum met" :
    decision === "passed" && required === false ? "Target met" : words(decision);
  return <StatusPill label={label} detail={detail} tone={decision === "failed" || (missing && required) ? "err" :
    decision === "unavailable" || decision === "below_target" || missing ? "warn" :
    decision === "passed" ? "ok" : "neutral"} />;
}

export function ResultColumn({ title, setting, criterion, sub, points, decision, marginal, observed }: {
  title: string; setting?: Setting | null; criterion?: Criterion; sub?: Measure;
  points?: number | null; decision?: string; marginal?: boolean; observed?: string[];
}) {
  const check = setting || sub?.settings;
  const result = decision || outcome(sub, criterion);
  const role = result === "off" ? "off" : check?.role || (criterion && (criterion.level === "hard" ? "required" : "advisory"));
  const minimum = check?.minimum ?? criterion?.threshold;
  const goal = check?.aspirational ?? criterion?.aspirational;
  const reference = referenceLines(check, sub?.applied_reference);
  return <div className="criteria-result">
    <strong>{title}</strong>
    {observed && <span>Observed · {observed.length ? observed.join(" · ") : "Not recorded"}</span>}
    {role !== "off" && <span>{role ? words(role) : "Role not recorded"}{minimum != null && " · Min " + minimum + "/100"}</span>}
    {goal != null && role !== "off" && <span>Aspirational {goal}/100</span>}
    {role !== "off" && reference.map((line, index) => <span key={index}>{line}</span>)}
    <strong>{score(decision ? points : sub?.score ?? criterion?.actual)}</strong>
    <Decision decision={result} required={role ? role === "required" : undefined} marginal={marginal ?? sub?.rating === "marginal"} />
  </div>;
}
