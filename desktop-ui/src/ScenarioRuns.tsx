import { useContext, useEffect, useId, useRef, useState } from "react";
import { ChevronRight, TriangleAlert } from "lucide-react";
import { Tabs } from "radix-ui";
import type { CatalogItem, ImportedBundle, StudioApi, StudioJob, StudioSnapshot } from "./api";
import { JobActionContext } from "./JobActionContext";
import { ImportedBundleRow } from "./BundleLibrary";
import { capturedVersion } from "./bundleGrouping";
import { formatBundleSize, formatTime, useJobControls } from "./components";
import { generationInputs, inputsNeedAttention } from "./ScenarioStates";
import { recentJobs, runNumbers } from "./jobOrder";
import { jobDisplayStatus } from "./jobOutcomes";
import { JobStatusPill, StatusPill } from "./StatusPill";
import { LibraryTable } from "./LibraryTable";
import { ActionShortcut, ObjectMenu } from "./ObjectActions";
import { countLabel, latestJob, orderedBundles } from "./workspaceSummaries";
import { RunContents, type RunTab } from "./RunContents";

interface RunsProps {
  jobs: StudioJob[]; imports: ImportedBundle[]; sizes: Record<string, number | null>;
  item: CatalogItem; snapshot: StudioSnapshot; api: StudioApi; focusJobId: string | null; focusVersion: number;
  onChanged: () => Promise<void>; onError: (message: string) => void;
}
interface Selection { tab?: RunTab; comparison?: string; navigation?: string }

const columns = [
  { key: "run", label: "Run" }, { key: "outcome", label: "Outcome" },
  { key: "records", label: "Records" }, { key: "size", label: "Size" }, { key: "actions", label: "" },
];

// Reveal the tab strip when opening a run at the bottom edge of the workspace.
function revealTabs(tabs: HTMLDivElement | null) {
  tabs?.scrollIntoView?.({ block: "nearest" });
}

export function ScenarioRuns(props: RunsProps) {
  const { jobs, imports, snapshot, api, onError, onChanged, focusJobId } = props;
  const sharedContext = useContext(JobActionContext);
  const generations = jobs.filter(job => job.kind === "generation");
  const focused = jobs.find(job => job.id === focusJobId);
  const target = focused?.kind === "generation" ? focused.id : focused?.generation_id;
  const numbers = runNumbers(generations);
  return <JobActionContext.Provider value={sharedContext || { snapshot, jobs, removedIds: snapshot.removed_job_ids || [] }}>
    <div className="scenario-runs">
      <LibraryTable label="Scenario runs" className="run-table" columns={columns}>
        {orderedBundles(generations, imports).map(entry => <li key={entry.id}>
          {entry.kind === "import" ?
            <ImportedBundleRow bundle={entry.bundle} api={api} onError={onError} onChanged={onChanged} /> :
            <RunEntry job={entry.job} number={numbers.get(entry.id)!} props={props} focus={entry.id === target ? focused : undefined} />}
        </li>)}
      </LibraryTable>
    </div>
  </JobActionContext.Provider>;
}

function RunEntry({ job, number, props, focus }: {
  job: StudioJob; number: number; props: RunsProps; focus?: StudioJob;
}) {
  const { item, snapshot, sizes, jobs, api, onError, onChanged, focusVersion } = props;
  const [selection, setSelection] = useState<Selection>();
  const panelId = useId();
  const toggle = useRef<HTMLButtonElement>(null);
  const focusId = focus?.id;
  const comparison = focus?.is_comparison ? focusId : undefined;
  // Only an explicit link should reopen a collapsed row when job snapshots refresh.
  useEffect(() => {
    if (!focusId) return;
    setSelection({ comparison, navigation: focusId + ":" + focusVersion });
    toggle.current?.focus({ preventScroll: true });
    toggle.current?.scrollIntoView?.({ block: "nearest" });
  }, [focusId, comparison, focusVersion]);

  const open = (tab: RunTab) => setSelection(current => ({ ...current, tab }));
  const controls = useJobControls({ job, name: item.name, api, onError, onChanged,
    onInspect: view => open(view === "scorecard" ? "evaluation" : "details") });
  const { actions, submitted, savedEvaluation, activeEvaluation, requestingEvaluation } = controls;
  const linked = jobs.filter(j => j.kind === "evaluation" && j.generation_id === job.id);
  const comparisons = recentJobs(linked.filter(j => j.is_comparison));
  const newest = latestJob(linked.filter(j => !j.is_comparison));
  const attempt = newest?.id !== savedEvaluation?.id ? newest : undefined;
  const report = savedEvaluation?.scorecard;
  const complete = job.status === "completed";
  const tab = selection?.tab ?? (complete ? "evaluation" : "details");
  const inputs = generationInputs(job, item, snapshot);
  const warning = inputsNeedAttention(inputs);
  const version = capturedVersion(job.scenario_source);
  const time = submitted ? formatTime(submitted) : "Time unknown";
  const title = "Run " + number + " · " + time;
  const size = sizes[job.id];
  const verdict = report?.acceptance_passed;
  const score = report?.overall_score == null ? "" : " · " + Number(report.overall_score.toFixed(2)) + "/100";
  const short = complete ? ["evaluate"] : controls.shortcutIds.filter(id => id !== "files");
  if (["failed", "cancelled", "stopped"].includes(job.status) && !job.can_resume) short.push("regenerate");
  const hidden = new Set([...short, "open", "hide-log", "refresh-log"]);
  if (!complete) hidden.add("evaluate");
  if (!report || selection) hidden.add("scorecard");
  if (selection && tab === "files") { hidden.add("files"); hidden.add("export"); }
  if (selection && tab === "details") hidden.add("log");
  if (!["running", "queued", "paused"].includes(job.status)) hidden.add("stop");
  if (job.status !== "running") hidden.add("pause");
  if (job.status !== "paused" && !job.can_resume) hidden.add("resume");
  if (!["failed", "cancelled", "stopped"].includes(job.status)) hidden.add("regenerate");
  const commands = <div className="run-actions">
    {short.map(id => <ActionShortcut key={id} action={actions.find(a => a.id === id)!} />)}
    <ObjectMenu label={"Bundle options for " + title} actions={actions.filter(a => !hidden.has(a.id))} />
  </div>;
  const running = requestingEvaluation ? "Queuing evaluation…" : activeEvaluation && (
    (activeEvaluation.is_comparison ? "Comparison " : "Evaluation ") +
    (activeEvaluation.status === "running" ? "in progress" : activeEvaluation.status));
  return <div id={"workspace-run-" + job.id} className="workspace-run">
    <div className="library-row-grid run-row">
      <button type="button" className="run-open" ref={toggle} aria-expanded={!!selection} aria-controls={panelId}
        aria-description={warning ? inputs.detail : undefined}
        onClick={() => setSelection(selection ? undefined : {})} title={job.id}>
        <span className="run-identity"><strong><ChevronRight size={14} aria-hidden="true" />Run {number}</strong>
          <small>{time} · {version}</small>
          {warning && <small className="summary-inputs" title={inputs.detail}>
            <TriangleAlert size={12} aria-hidden="true" />{inputs.label}</small>}
        </span>
        <span className="run-score-summary">
          {!complete ? <RunProgress job={job} controls={controls} /> : report ?
            <StatusPill label={(verdict == null ? "Indeterminate" : verdict ? "Passed" : "Failed") + score}
              tone={verdict == null ? "neutral" : verdict ? "ok" : "err"} /> :
            !attempt && <StatusPill tone="neutral" label="Not evaluated" />}
          {running && <small role="status">{running}{report && !activeEvaluation?.is_comparison && " · Previous saved score shown"}</small>}
          {attempt && !running && <small className="run-attempt" role="status">{attempt.status === "completed" ?
            "Report unavailable" : "Evaluation " + attempt.status}{report && " · Previous score shown"}</small>}
          {!!comparisons.length && !activeEvaluation?.is_comparison && <small>{countLabel(comparisons.length, "comparison")}</small>}
        </span>
        <span className="col-records">{report?.total_records?.toLocaleString() ?? "—"}<small> records</small></span>
        <span className="col-size">{size == null ? "—" : formatBundleSize(size)}</span>
      </button>
      {commands}
    </div>
    <section id={panelId} aria-label={title} className="run-inspection" hidden={!selection}>
      {selection && <Tabs.Root key={selection.navigation} value={tab} onValueChange={value => open(value as RunTab)}>
        <Tabs.List ref={revealTabs} className="run-tabs" aria-label="Run sections">
          <Tabs.Trigger value="evaluation">Evaluation</Tabs.Trigger>
          <Tabs.Trigger value="files">Files &amp; Sources</Tabs.Trigger>
          <Tabs.Trigger value="details">Run Details</Tabs.Trigger>
        </Tabs.List>
        <RunContents job={job} controls={controls} api={api} inputs={inputs} tab={tab} attempt={attempt}
          comparisons={comparisons} onError={onError} initialComparison={selection.comparison} running={!!running} />
      </Tabs.Root>}
    </section>
    {controls.exportFeedback}
    {controls.dialogs}
  </div>;
}

function RunProgress({ job, controls }: { job: StudioJob; controls: ReturnType<typeof useJobControls> }) {
  const { percent, failureCleanup, phase } = controls;
  return <>
    <JobStatusPill status={jobDisplayStatus(job)} />
    {failureCleanup ? <small>Cleaning up…</small> :
      (job.status === "running" || (percent != null && ["paused", "queued"].includes(job.status))) && <>
        <small>{[job.status === "running" && phase, percent != null && percent + "%"].filter(Boolean).join(" · ")}</small>
        {percent != null && <progress max={100} value={percent} aria-label="Generation progress" />}
      </>}
  </>;
}
