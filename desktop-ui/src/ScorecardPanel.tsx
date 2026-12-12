import { useEffect, useState } from "react";
import { CheckCircle2, ChevronDown, CircleMinus, Download, FileCode2, TriangleAlert, XCircle } from "lucide-react";
import { Tooltip } from "radix-ui";
import { isTauri } from "@tauri-apps/api/core";
import type { ScorecardDetail, StudioApi, TextPreview } from "./api";
import { ChatMarkdown } from "./ChatMarkdown";
import { GroundTruthDiagnostics } from "./GroundTruthDiagnostics";
import type { GroundTruthSummary } from "./groundTruthFindings";
import { SavedPath } from "./RevealInFinder";
import { ErrorBanner } from "./Feedback";
import { checkName, measurementLines, referenceLines, score, sourceName, words, type Measure, type Criterion } from "./evaluationCriteria";
import { Decision, outcome } from "./CheckResult";
import { ReportComparison } from "./ReportComparison";

function CheckRow({ sub, criterion }: { sub: Measure; criterion?: Criterion }) {
  const setting = sub.settings;
  const role = setting?.role || (criterion && (criterion.level === "hard" ? "required" : "advisory"));
  const observed = measurementLines(sub);
  const reference = referenceLines(setting, sub.applied_reference);
  const minimum = setting?.minimum ?? criterion?.threshold;
  const goal = setting?.aspirational ?? criterion?.aspirational;
  const origins = Object.entries(setting?.origins || {});
  const sources = Array.from(new Set(origins.filter(([key]) => key.startsWith("reference.")).map(([, from]) => sourceName(from))));
  return <div className="scorecard-check">
    <div className="scorecard-check-grid">
      <div><strong>{sub.name}</strong><small>{role ? words(role) : "Role not recorded"}{setting && " · " + sourceName(setting.origins.role)}</small></div>
      <div><small className="check-column-label">Observed</small>
        {observed.length ? observed.map((line, i) => <span key={i}>{line}</span>) : <span>{role === "off" ? "Excluded" : sub.details || "Not recorded"}</span>}
      </div>
      <div><small className="check-column-label">Reference</small>
        {reference.map((line, i) => <span key={i}>{line}</span>)}
        {sources.length ? <small>{sources.join(" · ")}</small> : !reference.length && <span>{setting ? "Score threshold" : "Not recorded"}</span>}
      </div>
      <div><ScoreResult sub={sub} />
        {role !== "off" && <small>{minimum == null ? "Minimum unknown" : "Min " + minimum + "/100"}</small>}
        {role !== "off" && goal != null && <small title="Aspirational score">Aim {goal}/100</small>}
      </div>
      <div><Decision decision={outcome(sub, criterion)} marginal={sub.rating === "marginal"} required={role === "required"} />
        {sub.missing_evidence && role === "required" && <small>Blocks acceptance</small>}
        {sub.rating === "marginal" && <small>Below aspiration</small>}
      </div>
    </div>
    {(!!origins.length || (sub.details && !!observed.length)) && <details className="check-sources">
      <summary>Details &amp; sources</summary>
      {sub.details && !!observed.length && <p>{sub.details}</p>}
      {origins.map(([key, from]) => <div key={key} title={from}>{checkName(key)} · {sourceName(from)}</div>)}
    </details>}
  </div>;
}

function CriteriaSource({ report }: { report: ScorecardDetail }) {
  if (!report.policy_fingerprint) return <p className="muted small">Historical evaluation policy details unavailable. Showing the recorded verdict and any saved thresholds.</p>;
  const authored = report.pillars.some(p => p.sub_scores.some(sub =>
    Object.values(sub.settings?.origins || {}).some(origin => origin !== "engine default" &&
      !origin.startsWith("independently calibrated") && !origin.startsWith("packaged distribution"))));
  return <div className="scorecard-policy">
    <small>{report.policy_mode === "comparison" ? "Comparison criteria · Saved separately" : "Captured criteria"} · {authored ? "Includes overrides" : "Engine defaults"} · Evaluator {report.evaluator_version || "unknown"}</small>
    <details><summary>Technical details</summary>
      <div>Criteria fingerprint · <code>{report.policy_fingerprint}</code></div>
      {report.evidence_digest && <div>Evidence digest · <code>{report.evidence_digest}</code></div>}
      {report.source_digest && <div>Criteria source digest · <code>{report.source_digest}</code></div>}
    </details>
  </div>;
}

function ScoreResult({ sub }: { sub: Measure }) {
  const rating = sub.rating || "unrated";
  const Icon = rating === "passed" ? CheckCircle2 : rating === "failed" ? XCircle : rating === "marginal" || rating === "below_target" ? TriangleAlert : CircleMinus;
  const label = sub.settings?.role === "off" ? "Off" : sub.missing_evidence ? "Missing evidence" : rating === "below_target" ? "Below target" : rating === "marginal" ? "Marginal: minimum passed, aspirational target missed" : rating === "unrated" ? sub.skipped ? "Skipped" : "Unrated" : rating === "passed" ? "Passed" : "Failed";
  const detail = `${label}. ${sub.rating_detail || "No recorded verdict or applicable reference threshold."}`;
  return <span className="subscore-result"><strong>{score(sub.score)}</strong><Tooltip.Root><Tooltip.Trigger asChild><span className={`subscore-icon subscore-${rating}`} tabIndex={0} aria-label={`${sub.name}: ${detail}`}><Icon size={15} /></span></Tooltip.Trigger><Tooltip.Portal><Tooltip.Content className="state-tooltip" sideOffset={6}>{detail}<Tooltip.Arrow className="state-tooltip-arrow" /></Tooltip.Content></Tooltip.Portal></Tooltip.Root></span>;
}

function pillarResult(pillar: ScorecardDetail["pillars"][number]): Measure {
  const measures = pillar.sub_scores.filter(sub => sub.settings?.role !== "off" && (!sub.skipped || sub.missing_evidence));
  const failed = measures.filter((sub) => sub.rating === "failed").length;
  const marginal = measures.filter((sub) => sub.rating === "marginal").length;
  const belowTarget = measures.filter(sub => sub.rating === "below_target" && !sub.missing_evidence).length;
  const missing = measures.filter(sub => sub.missing_evidence && sub.rating !== "failed").length;
  const unrated = measures.filter((sub) => !sub.rating || sub.rating === "unrated").length;
  const rating = failed ? "failed" : belowTarget ? "below_target" : marginal ? "marginal" : !measures.length || unrated || missing ? "unrated" : "passed";
  const detail = !measures.length ? "No applicable measures." : `${failed} failed, ${belowTarget} below target, ${missing} missing evidence, ${marginal} marginal, ${unrated} unrated out of ${measures.length} applicable measures. Expand for each measure’s threshold and source.`;
  return { name: pillar.name, score: pillar.score, skipped: !measures.length, missing_evidence: false, details: "", rating, rating_detail: detail };
}

export function ScorecardPanel({ jobId, api, compact = false, originalJobId }: { originalJobId?: string; jobId: string; api: StudioApi; compact?: boolean }) {
  const [report, setReport] = useState<ScorecardDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [raw, setRaw] = useState<TextPreview | null>(null);
  const [showRaw, setShowRaw] = useState(false);
  const [rawError, setRawError] = useState<string | null>(null);
  const [savedPath, setSavedPath] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setReport(null); setError(null); setRaw(null); setShowRaw(false); setRawError(null); setSavedPath(null);
    void api.request<ScorecardDetail>(`/v1/jobs/${jobId}/scorecard`)
      .then((value) => { if (!cancelled) setReport(value); })
      .catch((reason) => { if (!cancelled) setError(String(reason)); });
    return () => { cancelled = true; };
  }, [api, jobId]);

  useEffect(() => {
    if (!showRaw || raw) return;
    let cancelled = false;
    void api.readTextPreview(`/v1/jobs/${jobId}/report`, 64 * 1024)
      .then((value) => { if (!cancelled) setRaw(value); })
      .catch((reason) => { if (!cancelled) setRawError(String(reason)); });
    return () => { cancelled = true; };
  }, [api, jobId, showRaw, raw]);

  async function exportReport() {
    setExporting(true); setRawError(null);
    try {
      const result = await api.download(`/v1/jobs/${jobId}/report`, `evaluation-${jobId.slice(0, 8)}.json`);
      if (result.status === "saved") setSavedPath(result.path);
    } catch (reason) { setRawError(String(reason)); }
    finally { setExporting(false); }
  }

  if (error) return <div className="scorecard-detail"><ErrorBanner>{error}</ErrorBanner></div>;
  if (!report) return <div className="scorecard-detail muted" role="status">Loading saved scorecard…</div>;

  const failed = report.acceptance_criteria.filter((criterion) => criterion.level === "hard" && criterion.applicable !== false && criterion.passed === false);
  const below = report.acceptance_criteria.filter(c => c.decision === "below_target" ||
    (!c.decision && c.level === "target" && c.applicable !== false && c.passed === false));
  const missing = report.acceptance_criteria.filter(c => c.decision === "missing_evidence" && c.level === "target");
  const verdict = report.acceptance_passed === true ? "Acceptance passed" : report.acceptance_passed === false ? "Acceptance failed" : "Acceptance indeterminate";
  const verdictClass = report.acceptance_passed === true ? "score-pass" : report.acceptance_passed === false ? "score-fail" : "score-indeterminate";
  const groundTruthCriterion = report.acceptance_criteria.find((criterion) => criterion.name === "ground_truth.ground_truth_agreement");
  const agreement = report.ground_truth_agreement as GroundTruthSummary | null | undefined;

  return <Tooltip.Provider><section className={`scorecard-detail ${compact ? "scorecard-compact" : ""}`} aria-label="Saved scorecard">
    <div className="scorecard-detail-heading">{!compact && <div><h3>{report.scenario_name}</h3><small>Evaluated {new Date(report.evaluated_at).toLocaleString()} · {report.total_records.toLocaleString()} records</small></div>}<div className="scorecard-detail-total"><span className={verdictClass}>{verdict}</span><strong>{score(report.overall_score)}</strong></div></div>
    <p className={`scorecard-verdict ${verdictClass}`}>{!report.policy_fingerprint && !report.acceptance_criteria.length ? "This report does not record the individual acceptance checks." : report.acceptance_passed === false ? `${failed.length || "One or more"} required check${failed.length === 1 ? "" : "s"} failed. The overall score does not override required checks.` : report.acceptance_passed === true ? "All applicable required checks passed." : "There is not enough evaluated evidence to determine acceptance."}</p>
    {!!failed.length && <p className="small score-fail">Required misses · {failed.map(c => checkName(c.name) + (c.decision === "missing_evidence" ? " (missing evidence)" : "")).join(", ")}</p>}
    {!!below.length && <p className="small">Advisory checks below target · {below.map(c => checkName(c.name)).join(", ")}. Advisory misses do not block acceptance.</p>}
    {!!missing.length && <p className="muted small">Advisory checks without sufficient evidence · {missing.map(c => checkName(c.name)).join(", ")}. These checks are unscored.</p>}
    <CriteriaSource report={report} />
    {report.policy_mode === "comparison" && (originalJobId ? <ReportComparison key={originalJobId} originalJobId={originalJobId} api={api} report={report} /> :
      <p className="muted small">No main scorecard is available for comparison.</p>)}
    {compact && <small className="muted">{report.total_records.toLocaleString()} records</small>}
    {report.ground_truth_coverage && <p className="muted small">Legacy ground-truth coverage: source expectations are unavailable. This report retains the original four pillars and weights.</p>}
    <div className="scorecard-pillars">{report.pillars.map((pillar, index) => <details className="scorecard-pillar" key={`${jobId}-${pillar.name}-${index}`}>
      <summary className="scorecard-pillar-heading"><strong>{pillar.name}</strong><ScoreResult sub={pillarResult(pillar)} /><ChevronDown className="pillar-chevron" size={14} /></summary>
      {pillar.sub_scores.length ? <div className="scorecard-checks">
        <div className="scorecard-check-grid check-headings"><span>Check &amp; role</span><span>Observed</span><span>Reference</span><span>Score &amp; targets</span><span>Decision</span></div>
        {pillar.sub_scores.map((sub, i) => <CheckRow key={i} sub={sub} criterion={report.acceptance_criteria.find(c => c.name === sub.check_id)} />)}
      </div> : <p className="muted small">No subscores recorded.</p>}
    </details>)}</div>
    {agreement && <GroundTruthDiagnostics key={jobId} agreement={agreement} minimum={groundTruthCriterion?.threshold} advisory={groundTruthCriterion?.level === "target"} />}
    {!compact && <>
      {report.acceptance_criteria.length > 0 && <details className="scorecard-criteria" key={`criteria-${jobId}`}><summary>Acceptance checks <span className={failed.length ? "score-fail" : ""}>{failed.length ? `${failed.length} required checks failed` : `${report.acceptance_criteria.length} checks`}</span><ChevronDown size={14} /></summary><ul>{report.acceptance_criteria.map((criterion, index) => <li key={`${criterion.name}-${index}`}><span className={criterion.passed === true ? "score-pass" : criterion.passed === false && criterion.applicable !== false && criterion.level === "hard" ? "score-fail" : ""}>{criterion.decision === "off" ? "Off" : criterion.decision === "missing_evidence" ? "Missing evidence" : criterion.applicable === false ? "N/A" : criterion.passed === true ? "Pass" : criterion.passed === false ? criterion.level === "hard" ? "Fail" : "Below target" : "N/A"}</span><strong title={criterion.name}>{checkName(criterion.name)}</strong><small>{score(criterion.actual)} · Minimum {criterion.threshold}/100 · {criterion.decision === "off" ? "Off" : criterion.level === "hard" ? "Required" : "Advisory"}</small></li>)}</ul></details>}
      {report.flags.length > 0 && <details className="scorecard-flags"><summary>Flags <span>{report.flags.length}</span></summary><ul>{report.flags.map((flag, index) => <li key={`${flag}-${index}`}>{flag}</li>)}</ul></details>}
      {Object.keys(report.source_counts).length > 0 && <details className="scorecard-sources"><summary>Records by source</summary><ul>{Object.entries(report.source_counts).sort((a, b) => b[1] - a[1]).map(([source, count]) => <li key={source}><span>{source}</span><strong>{count.toLocaleString()}</strong></li>)}</ul></details>}
      <div className="scorecard-report-actions"><button className="button-quiet" aria-expanded={showRaw} onClick={() => setShowRaw(!showRaw)}><FileCode2 size={14} /> {showRaw ? "Hide raw report" : "View raw report"}</button><button className="button-quiet" disabled={exporting} onClick={() => void exportReport()}><Download size={14} /> {exporting ? "Saving…" : isTauri() ? "Export report…" : "Download report"}</button></div>
      {rawError && <p className="error-text" role="alert">{rawError}</p>}
      {savedPath && <SavedPath path={savedPath} onError={setRawError} />}
      {showRaw && <div className="scorecard-raw" aria-label="Raw evaluation report">{!raw && !rawError ? <p className="muted" role="status">Loading report…</p> : raw?.binary ? <p className="error-text">This report cannot be previewed as text.</p> : raw && <><ChatMarkdown text={`\`\`\`json\n${raw.text}\n\`\`\``} />{raw.truncated && <p className="muted small">Preview limited to 64 KB. Export the JSON for the full report.</p>}</>}</div>}
    </>}
  </section></Tooltip.Provider>;
}
