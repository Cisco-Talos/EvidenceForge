import { useEffect, useState } from "react";
import type { CatalogItem, StudioApi, StudioJob, StudioSnapshot, ScorecardDetail } from "./api";
import { ErrorBanner } from "./Feedback";
import { StatusPill } from "./StatusPill";
import { ResultColumn, savedCheck } from "./CheckResult";
import { generationInputs } from "./ScenarioStates";
import { belongsToScenario } from "./scenarioSources";
import { recentJobs, jobSubmittedAt } from "./jobOrder";
import { latestSavedEvaluation } from "./workspaceSummaries";
import { measurementLines, volumeId, type CriteriaReview, type Setting, type PreviewResult } from "./evaluationCriteria";

type Props = {
  item: CatalogItem; snapshot: StudioSnapshot; api: StudioApi; review: CriteriaReview;
  id: string; setting: Setting; editable: boolean; invalid: boolean; run: string; setRun: (value: string) => void;
};

export function CriteriaPreview(props: Props) {
  const { item, snapshot, run, setRun } = props;
  const [open, setOpen] = useState(false);
  const generations = open ? snapshot.jobs.filter(job => belongsToScenario(job, item, snapshot)) : [];
  const options = recentJobs(generations).flatMap(generation => {
    const saved = latestSavedEvaluation(snapshot.jobs.filter(job => job.kind === "evaluation" && job.generation_id === generation.id));
    return saved ? [{ generation, saved }] : [];
  });
  const selected = options.find(option => option.saved.id === run) || (!run ? options[0] : undefined);
  return <div className="criteria-preview">
    <button className="text-button" aria-expanded={open} onClick={() => setOpen(!open)}>
      {open ? "Hide preview" : "Preview using saved measurements"}
    </button>
    {open && <div className="criteria-preview-content">
      <small>Estimates this check only. No logs are scanned and no results are saved.</small>
      {!options.length ? <p className="muted">No saved evaluations for this scenario yet.</p> : <>
        <label>Saved generation
          <select value={selected?.saved.id || ""} onChange={event => setRun(event.target.value)}>
            {!selected && <option value="" disabled>Select an available generation</option>}
            {options.map(({ generation, saved }, index) => <option key={saved.id} value={saved.id}>
              {index === 0 ? "Latest · " : ""}{new Date(jobSubmittedAt(generation) * 1000).toLocaleString()}
              {generation.scenario_source?.version ? " · v" + generation.scenario_source.version : ""}
            </option>)}
          </select>
        </label>
        {selected && <RunPreview key={selected.saved.id} {...props} {...selected} />}
      </>}
    </div>}
  </div>;
}

function RunPreview({ api, id, item, generation, saved, snapshot, review, setting, editable, invalid }: Props & {
  generation: StudioJob; saved: StudioJob;
}) {
  const [report, setReport] = useState<ScorecardDetail>();
  const [loadError, setLoadError] = useState("");
  const [response, setResponse] = useState<{ request: string; result?: PreviewResult; error?: string }>();
  useEffect(() => {
    let live = true;
    void api.request<ScorecardDetail>("/v1/jobs/" + saved.id + "/scorecard")
      .then(value => { if (live) setReport(value); })
      .catch(error => { if (live) setLoadError(String(error)); });
    return () => { live = false; };
  }, [api, saved.id]);
  const inputs = generationInputs(generation, item, snapshot);
  const sourceOnly = inputs.state === "current" && !generation.dependency_sha256 &&
    (!generation.scenario_source?.content_identity || generation.scenario_source.content_identity !== snapshot.content_identities?.[item.id]);
  const matches = (inputs.state === "current" && !sourceOnly) || inputs.state === "criteria";
  const { sub, criterion } = report ? savedCheck(report, id) : {};
  const { role, minimum, aspirational } = setting;
  const reference = { ...setting.reference };
  // A comparison adopts settings only. Intensity, even for the default ratio, belongs to the run.
  const intensity = generation.scenario_source?.baseline_intensity;
  if (id === volumeId && setting.origins["reference.full_credit_ratio"] === "engine default") {
    const recorded = sub?.settings;
    if (intensity && review.volume_targets[intensity]) reference.full_credit_ratio = review.volume_targets[intensity];
    else if (!matches) {
      if (recorded?.origins["reference.full_credit_ratio"] === "engine default" && report?.evaluator_version === review.evaluator_version) {
        reference.full_credit_ratio = recorded.reference.full_credit_ratio;
      } else delete reference.full_credit_ratio;
    }
  }
  const request = report && !invalid ? JSON.stringify({ checks: { [id]: { role, minimum, aspirational, reference } } }) : "";
  useEffect(() => {
    if (!request) return;
    let live = true;
    const timer = setTimeout(() => {
      void api.request<PreviewResult>("/v1/jobs/" + saved.id + "/criteria-preview", "POST", JSON.parse(request))
        .then(result => { if (live) setResponse({ request, result }); })
        .catch(error => { if (live) setResponse({ request, error: String(error) }); });
    }, 200);
    return () => { live = false; clearTimeout(timer); };
  }, [api, request, saved.id]);
  if (loadError) return <ErrorBanner>{loadError}</ErrorBanner>;
  if (!report) return <span role="status">Loading saved measurements…</span>;
  const original = sub?.settings;
  const referenceChanged = original && JSON.stringify(Object.entries(original.reference).sort()) !==
    JSON.stringify(Object.entries(reference).sort());
  const thresholdsChanged = original && (original.minimum !== minimum || original.aspirational !== aspirational || original.role !== role);
  const warnings = [
    !matches && (sourceOnly ? "The scenario file matches, but the run's packs and included files could not be verified." : inputs.detail),
    !report.policy_fingerprint && "The historical report lacks the complete criteria.",
    report.evaluator_version !== review.evaluator_version && "The evaluator version differs or was not recorded.",
    referenceChanged && "This check uses a different scoring reference.",
    !referenceChanged && thresholdsChanged && "The proposed role or score thresholds differ.",
  ].filter(Boolean);
  const lines = sub ? measurementLines(sub) : [];
  const { result, error } = response?.request === request ? response : {};
  return <>
    <small title={"Generation " + generation.id}>Evaluated {new Date(report.evaluated_at).toLocaleString()} · {report.evaluator_version ? "Evaluator " + report.evaluator_version : "Version unknown"}</small>
    {!invalid && !error && (warnings.length > 0 || (result && result.decision !== "unavailable")) && <div className="criteria-note">
      <StatusPill tone={warnings.length ? "warn" : "ok"} label={warnings.length ? "Potentially affected" : "Compatible"} />
      <span>{warnings.length ? warnings.join(" ") + " This estimate may not represent a new generation." :
        inputs.state === "criteria" ? "This check matches the saved settings. Other criteria may differ. This estimate applies to the saved run only." :
        "The generation inputs match. This estimate applies to the saved run only."}</span>
    </div>}
    <div className="criteria-observed"><strong>Observed</strong>
      {lines.length ? lines.map((line, index) => <span key={index}>{line}</span>) : <span>{sub?.details || "No saved measurement"}</span>}
    </div>
    {invalid ? <p className="muted">Correct the fields above to preview.</p> : error ? <ErrorBanner>{error}</ErrorBanner> :
      !result ? <span role="status">Checking saved measurements…</span> :
      <div aria-live="polite">
        <div className="criteria-columns">
          <ResultColumn title="Recorded" sub={sub} criterion={criterion} />
          <ResultColumn title="Proposed" setting={{ ...setting, reference }} decision={result.decision}
            points={result.score} marginal={result.decision === "passed" && result.aspirational_met === false} />
        </div>
        <small>{result.reason} {editable && "For a full result, save your changes and run a comparison from Generate & Evaluate."}</small>
      </div>}
  </>;
}
