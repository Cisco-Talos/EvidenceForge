import { useContext, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowLeft, ChevronRight, TriangleAlert } from "lucide-react";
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
interface Selection { id: string; tab?: RunTab; comparison?: string; version?: number }

const columns = [
  { key: "run", label: "Run" }, { key: "outcome", label: "Outcome" },
  { key: "records", label: "Records" }, { key: "size", label: "Size" }, { key: "actions", label: "" },
];

/** Keep the list mounted so pending actions, original order and keyboard focus survive inspection. */
export function ScenarioRuns(props: RunsProps) {
  const { jobs, imports, snapshot, api, onError, onChanged, focusJobId, focusVersion } = props;
  const sharedContext = useContext(JobActionContext);
  const [selection, setSelection] = useState<Selection>();
  const root = useRef<HTMLDivElement>(null);
  const returnTo = useRef<{ id: string; scroll: number } | null>(null);
  const generations = jobs.filter(job => job.kind === "generation");
  const focused = jobs.find(job => job.id === focusJobId);
  const target = focused?.kind === "generation" ? focused.id : focused?.generation_id;
  const focusRun = generations.find(job => job.id === target)?.id;
  const focusComparison = focused?.is_comparison ? focused.id : undefined;
  const inspecting = selection && generations.some(job => job.id === selection.id);

  function inspect(next: Selection) {
    if (returnTo.current?.id !== next.id) returnTo.current = { id: next.id, scroll: root.current?.closest(".main-area")?.scrollTop || 0 };
    setSelection(next);
  }
  useEffect(() => {
    if (focusRun) inspect({ id: focusRun, comparison: focusComparison, version: focusVersion });
  }, [focusRun, focusJobId, focusVersion, focusComparison]);

  useLayoutEffect(() => {
    if (inspecting) {
      const back = root.current?.querySelector<HTMLButtonElement>(".back-to-runs");
      back?.focus({ preventScroll: true });
      back?.scrollIntoView?.({ block: "nearest" });
    } else if (returnTo.current) {
      const area = root.current?.closest(".main-area");
      if (area) area.scrollTop = returnTo.current.scroll;
      document.getElementById("workspace-run-" + returnTo.current.id)?.querySelector("button")?.focus({ preventScroll: true });
      returnTo.current = null;
      setSelection(undefined);
    }
  }, [inspecting, selection?.id, selection?.version]);

  const numbers = runNumbers(generations);
  return <JobActionContext.Provider value={sharedContext || { snapshot, jobs, removedIds: snapshot.removed_job_ids || [] }}>
    <div className="scenario-runs" ref={root}>
      <LibraryTable label="Scenario runs" className={inspecting ? "run-table inspecting" : "run-table"} columns={columns}>
        {orderedBundles(generations, imports).map(entry => <li key={entry.id} hidden={!!inspecting && selection.id !== entry.id}>
          {entry.kind === "import" ?
            <ImportedBundleRow bundle={entry.bundle} api={api} onError={onError} onChanged={onChanged} /> :
            <RunEntry job={entry.job} number={numbers.get(entry.id)!} props={props} selection={selection?.id === entry.id ? selection : undefined}
              inspect={inspect} onBack={() => setSelection(undefined)} />}
        </li>)}
      </LibraryTable>
    </div>
  </JobActionContext.Provider>;
}

function RunEntry({ job, number, props, selection, inspect, onBack }: {
  job: StudioJob; number: number; props: RunsProps; selection?: Selection; inspect: (next: Selection) => void; onBack: () => void;
}) {
  const { item, snapshot, sizes, jobs, api, onError, onChanged } = props;
  const open = (tab?: RunTab) => inspect({ ...selection, id: job.id, tab });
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
    {selection ? <section aria-label={title} className="run-inspection" key={selection.version}>
      <div className="run-heading">
        <button type="button" className="button-quiet back-to-runs" onClick={onBack}><ArrowLeft size={15} />Back to runs</button>
        <strong title={job.id}>{title}</strong><span className="scenario-version">{version}</span>
        {commands}
      </div>
      <Tabs.Root value={tab} onValueChange={value => open(value as RunTab)}>
        <Tabs.List className="run-tabs" aria-label="Run sections">
          <Tabs.Trigger value="evaluation">Evaluation</Tabs.Trigger>
          <Tabs.Trigger value="files">Files &amp; Sources</Tabs.Trigger>
          <Tabs.Trigger value="details">Run Details</Tabs.Trigger>
        </Tabs.List>
        <RunContents job={job} controls={controls} api={api} inputs={inputs} tab={tab} attempt={attempt}
          comparisons={comparisons} onError={onError} initialComparison={selection.comparison} running={running} />
      </Tabs.Root>
    </section> : <div className="library-row-grid run-row">
      <button type="button" className="run-open" onClick={() => open()} title={job.id}>
        <span className="run-identity"><strong><ChevronRight size={14} aria-hidden="true" />Run {number}</strong>
          <small>{time} · {version}</small>
          {inputsNeedAttention(inputs) && <small className="summary-inputs" title={inputs.detail}>
            <TriangleAlert size={12} aria-hidden="true" />{inputs.label}</small>}
        </span>
        <span className="run-score-summary">
          {!complete ? <RunProgress job={job} controls={controls} /> : report ?
            <StatusPill label={(verdict == null ? "Indeterminate" : verdict ? "Passed" : "Failed") + score}
              tone={verdict == null ? "neutral" : verdict ? "ok" : "err"} /> :
            !attempt && <StatusPill tone="neutral" label="Not evaluated" />}
          {running && <small>{running}</small>}
          {attempt && !running && <small className="run-attempt">{attempt.status === "completed" ?
            "Report unavailable" : "Evaluation " + attempt.status}{report && " · Previous score shown"}</small>}
          {!!comparisons.length && !activeEvaluation?.is_comparison && <small>{countLabel(comparisons.length, "comparison")}</small>}
        </span>
        <span className="col-records">{report?.total_records?.toLocaleString() ?? "—"}<small> records</small></span>
        <span className="col-size">{size == null ? "—" : formatBundleSize(size)}</span>
      </button>
      {commands}
    </div>}
    {controls.exportFeedback}
    {controls.dialogs}
  </div>;
}

function RunProgress({ job, controls }: { job: StudioJob; controls: ReturnType<typeof useJobControls> }) {
  const { percent, failureCleanup, phase } = controls;
  return <>
    <JobStatusPill status={jobDisplayStatus(job)} />
    {failureCleanup ? <small>Cleaning up…</small> :
      ["running", "paused"].includes(job.status) && <>
        <small>{job.status === "running" && phase}{job.status === "running" && percent != null && " · "}{percent != null && percent + "%"}</small>
        {percent != null && <progress max={100} value={percent} aria-label="Generation progress" />}
      </>}
  </>;
}
