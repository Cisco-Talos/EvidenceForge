import { useEffect, useState } from "react";
import { Download, FileCode2 } from "lucide-react";
import { Tooltip } from "radix-ui";
import { isTauri } from "@tauri-apps/api/core";
import type { ScorecardDetail, StudioApi, TextPreview } from "./api";
import { ChatMarkdown } from "./ChatMarkdown";
import { ScorecardChecks } from "./ScorecardChecks";
import { SavedPath } from "./RevealInFinder";
import { ErrorBanner } from "./Feedback";
import { ReportComparison } from "./ReportComparison";
import { useJobRead } from "./useJobRead";

function CriteriaSource({ report }: { report: ScorecardDetail }) {
  if (!report.policy_fingerprint) return <p className="muted small">Historical evaluation policy details unavailable. Showing the recorded verdict and any saved thresholds.</p>;
  const authored = report.pillars.some(p => p.sub_scores.some(sub =>
    Object.values(sub.settings?.origins || {}).some(origin => origin !== "engine default" &&
      !origin.startsWith("independently calibrated") && !origin.startsWith("packaged distribution"))));
  return <div className="scorecard-policy">
    <small>{report.policy_mode === "comparison" ? "Comparison criteria · Saved separately" : "Captured criteria"} · {authored ? "Includes overrides" : "Engine defaults"}</small>
    <details><summary>Technical details</summary>
      <div>Evaluator · {report.evaluator_version || "Unknown"}</div>
      <div>Criteria fingerprint · <code>{report.policy_fingerprint}</code></div>
      {report.evidence_digest && <div>Evidence digest · <code>{report.evidence_digest}</code></div>}
      {report.source_digest && <div>Criteria source digest · <code>{report.source_digest}</code></div>}
    </details>
  </div>;
}

interface PanelProps {
  originalJobId?: string;
  jobId: string;
  api: StudioApi;
  compact?: boolean;
}

/** Activity and bundle dialogs use the same presentation as the scenario workspace. */
export function ScorecardPanel({ jobId, api, ...props }: PanelProps) {
  const { data, error, retry } = useJobRead<ScorecardDetail>(api, "/v1/jobs/" + jobId + "/scorecard");
  if (error) return <ErrorBanner onRetry={retry}>{error}</ErrorBanner>;
  if (!data) return <p className="muted" role="status">Loading saved scorecard…</p>;
  return <SavedScorecard key={jobId} jobId={jobId} api={api} report={data} {...props} />;
}

export function SavedScorecard({ jobId, api, report, compact, originalJobId, compare }: PanelProps & {
  report: ScorecardDetail; compare?: boolean;
}) {
  const [sideBySide, setSideBySide] = useState(false);
  const comparing = compare ?? sideBySide;
  return <Tooltip.Provider><section className={`scorecard-detail ${compact ? "scorecard-compact" : ""}`} aria-label="Saved scorecard">
    {originalJobId && compare == null && <button type="button" className="button-quiet" aria-pressed={sideBySide}
      onClick={() => setSideBySide(!sideBySide)}>{sideBySide ? "View scorecard" : "Compare results"}</button>}
    {comparing && originalJobId ?
      <ReportComparison key={originalJobId} originalJobId={originalJobId} api={api} report={report} /> :
      <>
        <ScorecardChecks report={report} />
        {report.policy_mode === "comparison" && !originalJobId && <p className="muted small">No main scorecard is available for comparison.</p>}
        <footer className="scorecard-footer">
          {!compact && <small>{report.scenario_name} · Evaluated {new Date(report.evaluated_at).toLocaleString()}</small>}
          <CriteriaSource report={report} />
          {!compact && <ReportActions jobId={jobId} api={api} />}
        </footer>
      </>}
  </section></Tooltip.Provider>;
}

function ReportActions({ jobId, api }: PanelProps) {
  const [raw, setRaw] = useState<TextPreview | null>(null);
  const [showRaw, setShowRaw] = useState(false);
  const [rawError, setRawError] = useState<string | null>(null);
  const [savedPath, setSavedPath] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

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

  return <>
      <div className="scorecard-report-actions"><button className="button-quiet" aria-expanded={showRaw} onClick={() => setShowRaw(!showRaw)}><FileCode2 size={14} /> {showRaw ? "Hide raw report" : "View raw report"}</button><button className="button-quiet" disabled={exporting} onClick={() => void exportReport()}><Download size={14} /> {exporting ? "Saving…" : isTauri() ? "Export report…" : "Download report"}</button></div>
      {rawError && <p className="error-text" role="alert">{rawError}</p>}
      {savedPath && <SavedPath path={savedPath} onError={setRawError} />}
      {showRaw && <div className="scorecard-raw" aria-label="Raw evaluation report">{!raw && !rawError ? <p className="muted" role="status">Loading report…</p> : raw?.binary ? <p className="error-text">This report cannot be previewed as text.</p> : raw && <><ChatMarkdown text={`\`\`\`json\n${raw.text}\n\`\`\``} />{raw.truncated && <p className="muted small">Preview limited to 64 KB. Export the JSON for the full report.</p>}</>}</div>}
  </>;
}
