import { useState } from "react";
import type { ScorecardDetail, StudioApi } from "./api";
import { ResultColumn } from "./CheckResult";
import { measurementLines, score } from "./evaluationCriteria";
import { ErrorBanner } from "./Feedback";
import { RecordsBySource } from "./RecordsBySource";
import { scorecardGroups, type SavedCheck } from "./savedChecks";
import { StatusPill } from "./StatusPill";
import { useJobRead } from "./useJobRead";

function comparableFields(check?: SavedCheck) {
  if (!check) return null;
  const { sub, criterion, role, points, decision } = check;
  const setting = sub?.settings;
  return JSON.stringify([
    role, setting?.minimum ?? criterion?.threshold, setting?.aspirational ?? criterion?.aspirational,
    Object.entries(setting?.reference || {}).sort(), points, decision,
    Object.entries(sub?.measurement || {}).sort(), Object.entries(sub?.applied_reference || {}).sort(),
  ]);
}

function ComparedCheck({ main, comparison }: { main?: SavedCheck; comparison?: SavedCheck }) {
  const before = main?.sub ? measurementLines(main.sub) : [];
  const after = comparison?.sub ? measurementLines(comparison.sub) : [];
  const same = before.length === after.length && before.every((line, index) => line === after[index]);
  return <div className="comparison-check">
    <div className="compared-measure"><strong>{comparison?.name || main?.name}</strong>
    {same && !!before.length && <div className="criteria-observed">Observed · {before.join(" · ")}</div>}
    </div>
    <div className="compared-values">
      {main ? <ResultColumn title="Main evaluation" {...main} observed={same ? undefined : before} /> : <div>Main evaluation · Not recorded</div>}
      {comparison ? <ResultColumn title="Comparison" {...comparison} observed={same ? undefined : after} /> : <div>Comparison · Not recorded</div>}
    </div>
  </div>;
}

/** A changed requirement or score matters before an edit with no effect on the result. */
function changePriority(before?: SavedCheck, after?: SavedCheck) {
  if (before?.blocking || after?.blocking) return 0;
  if (before?.points !== after?.points) return 1;
  return before?.decision !== after?.decision ? 2 : 3;
}

function ReportHeadline({ report, title }: { report: ScorecardDetail; title: string }) {
  const passed = report.acceptance_passed;
  return <div>
    <strong>{title}</strong>
    <div className="scorecard-detail-heading">
      <StatusPill label={passed == null ? "Indeterminate" : passed ? "Passed" : "Failed"}
        tone={passed == null ? "neutral" : passed ? "ok" : "err"} />
      <strong>{score(report.overall_score)}</strong>
    </div>
    <small>{new Date(report.evaluated_at).toLocaleString()}</small>
  </div>;
}

/** Only pair checks by a recorded identifier. Older unlinked rows must remain visible. */
function byId(report: ScorecardDetail, side: string) {
  return new Map(scorecardGroups(report).flatMap(group => group.checks)
    .map(check => [check.id || side + check.key, check]));
}

export function ReportComparison({ api, originalJobId, report }: {
  api: StudioApi; originalJobId: string; report: ScorecardDetail;
}) {
  const [all, setAll] = useState(false);
  const { data: original, error, retry } = useJobRead<ScorecardDetail>(api, "/v1/jobs/" + originalJobId + "/scorecard");
  if (error) return <ErrorBanner onRetry={retry}>Main scorecard unavailable. {error}</ErrorBanner>;
  if (!original) return <p role="status">Loading the main scorecard…</p>;
  const matched = !!original.evidence_digest && original.evidence_digest === report.evidence_digest &&
    !!original.evaluator_version && original.evaluator_version === report.evaluator_version;
  const main = byId(original, "main");
  const comparison = byId(report, "comparison");
  const ids = Array.from(new Set([...main.keys(), ...comparison.keys()]));
  const changed = ids.filter(id => comparableFields(main.get(id)) !== comparableFields(comparison.get(id)))
    .sort((a, b) => changePriority(main.get(a), comparison.get(a)) - changePriority(main.get(b), comparison.get(b)));
  return <section className="report-comparison" aria-label="Compare saved evaluations">
    <div className="criteria-columns">
      <ReportHeadline title="Main evaluation" report={original} />
      <ReportHeadline title="Comparison" report={report} />
    </div>
    <div className={matched ? "muted small" : "criteria-note"}>
      {!matched && <StatusPill tone="warn" label="Check comparability" />}
      <span>{matched ?
      "Same evidence and evaluator version. " : "Evidence or evaluator versions differ or cannot be verified. Score differences may have other causes. "}
      {original.policy_fingerprint && report.policy_fingerprint ?
        original.policy_fingerprint === report.policy_fingerprint ? "Criteria match." : "Criteria differ." : "Historical criteria are incomplete."}</span>
    </div>
    <RecordsBySource report={report} original={original} />
    <div className="check-filter">
      <strong>{all ? "All checks · " + ids.length : "Changed checks · " + changed.length}</strong>
      {changed.length < ids.length && <button className="button-quiet" onClick={() => setAll(!all)}>
        {all ? "Show changes only" : "Show all checks"}
      </button>}
    </div>
    {(all ? ids : changed).map(id => <ComparedCheck key={id} main={main.get(id)} comparison={comparison.get(id)} />)}
  </section>;
}
