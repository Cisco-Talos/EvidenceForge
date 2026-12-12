import { useContext, useEffect, useState } from "react";
import { TriangleAlert } from "lucide-react";
import type { CatalogItem, ImportedBundle, StudioApi, StudioJob, StudioSnapshot } from "./api";
import { JobActionContext } from "./JobActionContext";
import { ImportedBundleRow } from "./BundleLibrary";
import { JobCard } from "./components";
import { generationInputs, inputsNeedAttention, OperationStatus } from "./ScenarioStates";
import { recentJobs } from "./jobOrder";
import { JobStatusPill } from "./StatusPill";
import { score } from "./evaluationCriteria";
import { ScorecardPanel } from "./ScorecardPanel";
import { latestJob, latestRunState, latestSavedEvaluation, orderedBundles, scoringSummary } from "./workspaceSummaries";

/** A run owns its generated files and its latest saved evaluation. */
export function ScenarioRuns({ jobs, imports, sizes, item, snapshot, api, focusJobId, focusVersion, onChanged, onError }: {
  jobs: StudioJob[]; imports: ImportedBundle[]; sizes: Record<string, number | null>;
  item: CatalogItem; snapshot: StudioSnapshot; api: StudioApi; focusJobId: string | null; focusVersion: number;
  onChanged: () => Promise<void>; onError: (message: string) => void;
}) {
  const sharedContext = useContext(JobActionContext);
  const [highlighted, setHighlighted] = useState<string | null>(null);
  const generations = jobs.filter((job) => job.kind === "generation");
  const evaluations = jobs.filter((job) => job.kind === "evaluation");
  const newestRun = latestJob(generations);
  const focusedRun = generations.find((job) => job.id === focusJobId)?.id
    || evaluations.find((job) => job.id === focusJobId)?.generation_id;
  useEffect(() => {
    if (!focusedRun) return;
    const frame = requestAnimationFrame(() => {
      const row = document.getElementById(`workspace-run-${focusedRun}`);
      if (!(row instanceof HTMLDetailsElement)) return;
      row.open = true;
      row.querySelector("summary")?.focus({ preventScroll: true });
      row.scrollIntoView?.({ block: "nearest" });
      setHighlighted(focusedRun);
    });
    const timer = setTimeout(() => setHighlighted(null), 3000);
    return () => { cancelAnimationFrame(frame); clearTimeout(timer); };
  }, [focusedRun, focusJobId, focusVersion]);

  return <JobActionContext.Provider value={sharedContext || { snapshot, jobs, removedIds: snapshot.removed_job_ids || [] }}><div className="job-list scenario-runs">{orderedBundles(generations, imports).map((entry) => {
    if (entry.kind === "import") return <ImportedBundleRow key={entry.id} bundle={entry.bundle} api={api} onError={onError} onChanged={onChanged} />;
    const generation = entry.job;
    const linked = evaluations.filter((job) => !job.is_comparison && job.generation_id === generation.id);
    const comparisons = recentJobs(evaluations.filter(job => job.is_comparison && job.generation_id === generation.id));
    const newest = latestJob(linked);
    const saved = latestSavedEvaluation(linked);
    const inputs = generationInputs(generation, item, snapshot);
    // A run of another release keeps its version badge and saved score without a warning.
    const current = !inputsNeedAttention(inputs);
    const outcome = scoringSummary(generation, newest, item, snapshot);
    return <JobCard key={entry.id} idPrefix="workspace-run" job={generation} name={item.name} grouped latest={generation.id === newestRun?.id} sizeBytes={sizes[entry.id]} highlighted={highlighted === generation.id} api={api} onError={onError} onChanged={onChanged}
      summaryExtra={<span className="run-score-summary"><span><OperationStatus status={latestRunState("Evaluation", newest, current)} focusable={false} /><strong>{outcome.headline}</strong></span>{!!comparisons.length && <small>{comparisons.length} comparison{comparisons.length === 1 ? "" : "s"} · {comparisons[0].status}</small>}{!current && <small className="summary-inputs" title={inputs.detail}><TriangleAlert size={12} aria-hidden="true" />{inputs.label}</small>}</span>}
      detailsExtra={<div className="run-score-details">
        {!current && <p className="run-revision-note">{inputs.detail}</p>}
        {newest && newest.id !== saved?.id && <p className="muted small" role="status">{newest.scorecard?.error || newest.status_message || outcome.headline}{saved ? " · Previous saved score remains available until a new report completes." : ""}</p>}
        {saved ? <ScorecardPanel key={saved.id} jobId={saved.id} api={api} /> : !newest && <p className="muted small">{generation.status === "completed" ? "No evaluation yet. Use Evaluate to score this bundle." : "Complete this generation before scoring its data."}</p>}
        {comparisons.map(job => <ComparisonRow key={job.id} job={job} api={api} originalJobId={saved?.id} focus={focusJobId === job.id} />)}
      </div>} />;
  })}</div></JobActionContext.Provider>;
}

function ComparisonRow({ job, api, originalJobId, focus }: {
  job: StudioJob; api: StudioApi; originalJobId?: string; focus: boolean;
}) {
  const [open, setOpen] = useState(focus);
  useEffect(() => { if (focus) setOpen(true); }, [focus]);
  const report = job.scorecard;
  return <details className="comparison-row" open={open} onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Policy comparison · {new Date((job.created_at || 0) * 1000).toLocaleString()}{" "}
      <JobStatusPill status={job.status} />
      {report && !report.error && <strong> {report.acceptance_passed == null ? "Indeterminate" : report.acceptance_passed ? "Passed" : "Failed"} · {score(report.overall_score)}</strong>}
    </summary>
    {open && (job.status === "completed" && !report?.error ?
      <ScorecardPanel jobId={job.id} api={api} originalJobId={originalJobId} /> :
      <p className="muted small">{report?.error || job.status_message || "The original evaluation is unchanged."}</p>)}
  </details>;
}
