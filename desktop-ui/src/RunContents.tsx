import { useState } from "react";
import { Tabs } from "radix-ui";
import type { ScorecardDetail, StudioApi, StudioJob } from "./api";
import type { components } from "./generated/studio";
import { formatBundleSize, type useJobControls } from "./components";
import { CopyPathButton } from "./CopyPathButton";
import { EmptyState, ErrorBanner } from "./Feedback";
import { ActionShortcut } from "./ObjectActions";
import { JobStatusPill, StatusPill } from "./StatusPill";
import { inputsNeedAttention, type RunInputStatus } from "./ScenarioStates";
import { jobSubmittedAt } from "./jobOrder";
import { jobDisplayStatus } from "./jobOutcomes";
import { logTypeLabel } from "./logTypeLabel";
import { countLabel } from "./workspaceSummaries";
import { RecordsBySource } from "./RecordsBySource";
import { SavedScorecard } from "./ScorecardPanel";
import { useJobRead } from "./useJobRead";
import { score } from "./evaluationCriteria";

type BundleInfo = components["schemas"]["BundleProperties"];
type Controls = ReturnType<typeof useJobControls>;
export type RunTab = "evaluation" | "files" | "details";

function reportOption(job: StudioJob) {
  const result = job.scorecard;
  const submitted = jobSubmittedAt(job);
  const time = result?.evaluated_at ? new Date(result.evaluated_at).toLocaleString() :
    submitted ? new Date(submitted * 1000).toLocaleString() : "Time unknown";
  return "Comparison · " + time + " · " + (result && !result.error ? score(result.overall_score) :
    result?.error ? "Unavailable" : job.status);
}

function isReadable(job: StudioJob) {
  return job.status === "completed" && !!job.scorecard && !job.scorecard.error;
}

function RunDetails({ job, controls, info, inputs, onError }: {
  job: StudioJob; controls: Controls; info?: BundleInfo; inputs: RunInputStatus; onError: (message: string) => void;
}) {
  const { actions, percent, progress, detail, phase, failureCleanup, diagnostics, logRequested } = controls;
  const incomplete = job.status !== "completed";
  const interrupted = ["failed", "stopped"].includes(job.status);
  const started = job.started_at;
  const finished = info?.created_at && Date.parse(info.created_at) / 1000;
  const elapsed = started && finished && finished >= started ? Math.round(finished - started) : null;
  return <>
    <div className="run-stage">
      <JobStatusPill status={jobDisplayStatus(job)} />
      {failureCleanup ? <strong>Cleaning up…</strong> : incomplete && !interrupted && job.status !== "cancelled" &&
        <><strong>{job.status === "running" && phase + " · "}{percent == null ? "Preparing" : percent + "%"}</strong>
          {percent != null && <progress max={100} value={percent} aria-label="Generation progress" />}</>}
      {!!progress?.total_hours && <span>{progress.completed_hours} of {progress.total_hours} simulated hours</span>}
      {job.status === "stopped" && !job.can_resume && <span>No checkpoint to resume</span>}
    </div>
    {incomplete && <p className={failureCleanup ? "error-text" : "muted"}>{detail}</p>}
    {incomplete && !!progress?.storyline_total && <p>Storyline {progress.storyline_event} of {progress.storyline_total}</p>}
    <div className="run-actions">
      {(logRequested ? ["hide-log", "refresh-log"] : ["log"]).map(id =>
        <ActionShortcut key={id} action={actions.find(a => a.id === id)!} />)}
    </div>
    {(logRequested || interrupted) && diagnostics}
    <dl className="run-facts">
      <dt>Scenario inputs</dt><dd>{inputs.detail}</dd>
      {!!started && <><dt>Started</dt><dd>{new Date(started * 1000).toLocaleString()}</dd></>}
      {info?.created_at && <><dt>Completed</dt><dd>{new Date(info.created_at).toLocaleString()}</dd></>}
      {elapsed != null && <><dt>Elapsed from last start</dt><dd>{Math.floor(elapsed / 3600)}h {Math.floor(elapsed / 60) % 60}m {elapsed % 60}s</dd></>}
      {info?.generation_seed != null && <><dt>Seed</dt><dd>{info.generation_seed}</dd></>}
      {info?.evidenceforge_version && <><dt>Generated with</dt><dd>EvidenceForge {info.evidenceforge_version}</dd></>}
      {info?.output_target && <><dt>Output target</dt><dd>{info.output_target}</dd></>}
      {job.checkpoint_hours != null && <><dt>Checkpoint interval</dt><dd>{job.checkpoint_hours ? countLabel(job.checkpoint_hours, "hour") : "Disabled"}</dd></>}
    </dl>
    <details className="run-technical">
      <summary>Technical details</summary>
      <p>Run ID · <code>{job.id}</code></p>
      <div className="path-with-copy"><code className="path-value">{job.output_root}</code>
        <CopyPathButton path={job.output_root} label="Copy bundle path" onError={onError} /></div>
      {job.compiled_sha256 && <p>Compiled input digest · <code>{job.compiled_sha256}</code></p>}
      {info?.overrides && Object.keys(info.overrides).length > 0 && <pre>{JSON.stringify(info.overrides, null, 2)}</pre>}
    </details>
  </>;
}

/** Selecting a result only reads saved metadata. Queueing remains an explicit job action. */
export function RunContents({ job, controls, api, tab, inputs, comparisons, initialComparison, attempt, running, onError }: {
  job: StudioJob; controls: Controls; api: StudioApi; tab: RunTab; inputs: RunInputStatus;
  comparisons: StudioJob[]; initialComparison?: string; attempt?: StudioJob; running?: string; onError: (message: string) => void;
}) {
  const [choice, setChoice] = useState(initialComparison);
  const [compare, setCompare] = useState(false);
  const { savedEvaluation: main, actions } = controls;
  const selected = comparisons.find(c => c.id === choice);
  const result = selected || main;
  const reportId = result && isReadable(result) ? result.id : undefined;
  const { data: report, error, retry } = useJobRead<ScorecardDetail>(api, reportId && "/v1/jobs/" + reportId + "/scorecard");
  const inspectFiles = job.status !== "queued" &&
    (tab === "files" || (tab === "details" && job.status === "completed"));
  const info = useJobRead<BundleInfo>(api, inspectFiles ? "/v1/jobs/" + job.id + "/properties" : undefined, job.status);
  const candidate = selected || comparisons.find(isReadable);
  const canCompare = !!main && !!candidate && isReadable(candidate);
  const comparing = compare && canCompare && !!selected;
  const failure = attempt && !["queued", "running", "paused"].includes(attempt.status) ? attempt : undefined;
  const warning = inputsNeedAttention(inputs) && !(selected && inputs.state === "criteria");
  const feedback = error ? <ErrorBanner onRetry={retry}>{error}</ErrorBanner> :
    reportId && !report ? <p className="muted" role="status">Loading saved scorecard…</p> : null;
  const otherTypes = info.data?.log_types?.filter(t => report?.source_counts[t] == null);
  return <>
    <Tabs.Content value="evaluation" forceMount hidden={tab !== "evaluation"}>
      {(!!comparisons.length || warning) && <div className="run-results">
        {!!comparisons.length && <>
          <label>Viewing
            <select aria-label="Saved result" value={selected?.id || ""} onChange={event => {
              setChoice(event.target.value);
              setCompare(false);
            }}>
              <option value="">Main evaluation{!main && " · No saved report"}</option>
              {comparisons.map(c => <option key={c.id} value={c.id}>{reportOption(c)}</option>)}
            </select>
          </label>
          {canCompare && <button className="button-quiet" onClick={() => {
            setChoice(candidate.id);
            setCompare(!comparing);
          }}>{comparing ? "View scorecard" : "Compare results"}</button>}
        </>}
        {warning && <StatusPill label={inputs.label} tone="warn" detail={inputs.detail} />}
      </div>}
      {running && <p className="muted small" role="status">{running}{main && !selected && " · Previous saved score shown"}</p>}
      {!selected && failure && <p className="run-attempt" role="status">
        {failure.status === "completed" ? "Report unavailable" : "Evaluation " + failure.status}
        {main && " · Previous saved score shown"}{(failure.scorecard?.error || failure.status_message) && " · " + (failure.scorecard?.error || failure.status_message)}
      </p>}
      {feedback || (report && reportId ? <SavedScorecard key={reportId} jobId={reportId} report={report} api={api}
        originalJobId={selected ? main?.id : undefined} compare={comparing} /> :
        selected ? <p className="muted small">{selected.scorecard?.error || selected.status_message || "No saved comparison report is available."}</p> :
        !failure && !running && <EmptyState title={job.status === "completed" ? "Generation complete" : "Generation incomplete"} compact>
          {job.status === "completed" ? "Choose Evaluate to check this run’s saved logs." : "Complete generation before evaluating the data."}
        </EmptyState>)}
    </Tabs.Content>
    <Tabs.Content value="files" hidden={tab !== "files"}>
      <div className="run-heading">
        {info.data?.data_files != null && <strong>{countLabel(info.data.data_files, "data file")} · {formatBundleSize(info.data.data_bytes)} of {formatBundleSize(info.data.size_bytes)} on disk</strong>}
        <div className="run-actions">{["files", "export"].map(id => <ActionShortcut key={id} action={actions.find(a => a.id === id)!} />)}</div>
      </div>
      {feedback || (report ? <>
        {selected && <small className="muted">{reportOption(selected)}</small>}
        <RecordsBySource report={report} expanded />
      </> : <p className="muted small">A saved evaluation supplies record counts by source.</p>)}
      {!!otherTypes?.length && <p>{report ? "Other log types on disk" : "Log types present"} · {otherTypes.map(logTypeLabel).join(", ")}</p>}
      {!!info.data?.unrecognized_data_files && <p>{countLabel(info.data.unrecognized_data_files, "file")} with unrecognized log types</p>}
    </Tabs.Content>
    <Tabs.Content value="details" hidden={tab !== "details"}>
      <RunDetails job={job} controls={controls} info={info.data} inputs={inputs} onError={onError} />
    </Tabs.Content>
    {inspectFiles && !info.data && !info.error && <p className="muted small" role="status">Reading bundle properties…</p>}
    {tab !== "evaluation" && info.error && <ErrorBanner onRetry={info.retry}>{info.error}</ErrorBanner>}
    {tab !== "evaluation" && info.data?.findings?.map(message => <p className="muted small" key={message}>{message}</p>)}
  </>;
}
