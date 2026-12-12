import { useEffect, useState } from "react";
import type { ScorecardDetail, StudioApi } from "./api";
import { ResultColumn, outcome, savedCheck } from "./CheckResult";
import { checkName, measurementLines, score } from "./evaluationCriteria";

function comparableFields(report: ScorecardDetail, id: string) {
  const { sub, criterion } = savedCheck(report, id);
  const setting = sub?.settings;
  return JSON.stringify([
    setting?.role ?? criterion?.level, setting?.minimum ?? criterion?.threshold,
    setting?.aspirational ?? criterion?.aspirational,
    Object.entries(setting?.reference || {}).sort(), sub?.score ?? criterion?.actual, outcome(sub, criterion),
  ]);
}

function ComparedCheck({ id, original, report }: {
  id: string; original: ScorecardDetail; report: ScorecardDetail;
}) {
  const main = savedCheck(original, id);
  const comparison = savedCheck(report, id);
  const before = main.sub ? measurementLines(main.sub) : [];
  const after = comparison.sub ? measurementLines(comparison.sub) : [];
  const same = before.length === after.length && before.every((line, index) => line === after[index]);
  return <div className="comparison-check">
    <strong>{checkName(id)}</strong>
    {same && !!before.length && <div className="criteria-observed">Observed · {before.join(" · ")}</div>}
    <div className="criteria-columns">
      <ResultColumn title="Main evaluation" {...main} observed={same ? undefined : before} />
      <ResultColumn title="Comparison" {...comparison} observed={same ? undefined : after} />
    </div>
  </div>;
}

function reportLabel(report: ScorecardDetail) {
  const verdict = report.acceptance_passed == null ? "Indeterminate" : report.acceptance_passed ? "Passed" : "Failed";
  return verdict + " · " + score(report.overall_score);
}

/** Compare the separately saved reports, without assuming identical evidence or evaluator versions. */
export function ReportComparison({ api, originalJobId, report }: {
  api: StudioApi; originalJobId: string; report: ScorecardDetail;
}) {
  const [original, setOriginal] = useState<ScorecardDetail>();
  const [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    void api.request<ScorecardDetail>("/v1/jobs/" + originalJobId + "/scorecard")
      .then(value => { if (live) setOriginal(value); })
      .catch(reason => { if (live) setError(String(reason)); });
    return () => { live = false; };
  }, [api, originalJobId]);
  if (error) return <p className="muted small">Main scorecard unavailable. {error}</p>;
  if (!original) return <p role="status">Loading the main scorecard…</p>;
  const matched = !!original.evidence_digest && original.evidence_digest === report.evidence_digest &&
    !!original.evaluator_version && original.evaluator_version === report.evaluator_version;
  const changed = Array.from(new Set([...original.acceptance_criteria, ...report.acceptance_criteria].map(c => c.name)))
    .filter(id => comparableFields(report, id) !== comparableFields(original, id));
  return <section className="report-comparison" aria-label="Compare saved evaluations">
    <div className="criteria-columns">
      <div><small>Main evaluation · {new Date(original.evaluated_at).toLocaleString()}</small><strong>{reportLabel(original)}</strong></div>
      <div><small>Comparison · {new Date(report.evaluated_at).toLocaleString()}</small><strong>{reportLabel(report)}</strong></div>
    </div>
    <p className={matched ? "muted small" : "criteria-note"}>{matched ?
      "Same evidence and evaluator version. " : "Evidence or evaluator versions differ or cannot be verified. Score differences may have other causes. "}
      {original.policy_fingerprint && report.policy_fingerprint ?
        original.policy_fingerprint === report.policy_fingerprint ? "Criteria match." : "Criteria differ." : "Historical criteria are incomplete."}</p>
    {changed.length > 0 && <details>
      <summary>Changed checks · {changed.length}</summary>
      {changed.map(id => <ComparedCheck key={id} id={id} original={original} report={report} />)}
    </details>}
  </section>;
}
