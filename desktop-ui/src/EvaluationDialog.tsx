import { useState } from "react";
import type { CatalogItem, StudioApi, StudioJob, StudioSnapshot } from "./api";
import { artifactGroup, isDraftItem } from "./artifactGrouping";
import { artifactTitle } from "./artifactNaming";
import { belongsToScenario } from "./scenarioSources";
import { generationInputs } from "./ScenarioStates";
import { Modal } from "./Modal";
import { ErrorBanner } from "./Feedback";

/** Only suggest drafts belonging to the run's family in this project. */
export function comparisonDrafts(job: StudioJob, snapshot?: StudioSnapshot) {
  if (!snapshot?.items) return [];
  const { items, artifact_groups: groups } = snapshot;
  const sources = items.filter(item => item.kind === "scenario" && belongsToScenario(job, item, snapshot));
  return items.filter(item => item.kind === "scenario" && isDraftItem(item, groups) &&
    !snapshot.starter_drafts?.includes(item.id) && sources.some(source => source.id === item.id ||
      (source.project_id === item.project_id && artifactGroup(source, groups).key === artifactGroup(item, groups).key)));
}

export function EvaluationDialog({ job, drafts, existing, snapshot, api, onClose, onChanged, onError }: {
  job: StudioJob; drafts: CatalogItem[]; existing: boolean; snapshot?: StudioSnapshot; api: StudioApi;
  onClose: () => void; onChanged: () => Promise<void>; onError: (error: string) => void;
}) {
  const [chosen, setChosen] = useState(drafts.length === 1 ? drafts[0].id : "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const draft = drafts.find(item => item.id === chosen);
  const inputs = draft && snapshot && generationInputs(job, draft, snapshot);
  const active = snapshot?.jobs.some(entry => entry.generation_id === job.id && ["queued", "running", "paused"].includes(entry.status));
  async function queue(comparison: boolean) {
    if (busy || active || (comparison && !draft)) return;
    setBusy(true);
    setError("");
    try {
      await api.request("/v1/jobs/evaluations", "POST", {
        generation_id: job.id, ...(comparison && { policy_scenario_id: draft!.id }),
      }, 120000);
    } catch (reason) {
      setBusy(false);
      setError(String(reason));
      return;
    }
    onClose();
    try { await onChanged(); } catch (reason) { onError(String(reason)); }
  }
  return <Modal title={existing ? "Re-evaluate saved logs" : "Evaluate saved logs"} size="md" onClose={onClose}
    description="A full evaluation reads this generation’s logs and may take a long time." busy={busy}
    actions={<button className="button-quiet" disabled={busy} onClick={onClose}>Cancel</button>}>
    <div className="evaluation-choices">
      {error && <ErrorBanner>{error}</ErrorBanner>}
      {active && <p role="status">This run is already being evaluated.</p>}
      <section>
        <h3>Captured criteria</h3>
        <p>Use the settings saved with this generation. Older bundles without settings use engine defaults.
          {existing && " A completed evaluation replaces the run’s main scorecard."}</p>
        <button className="button-quiet" disabled={busy || active} onClick={() => void queue(false)}>
          {existing ? "Re-evaluate with captured criteria" : "Evaluate with captured criteria"}
        </button>
      </section>
      {!!drafts.length && <section>
        <h3>Draft criteria</h3>
        {drafts.length > 1 ? <label>Criteria source
          <select value={chosen} onChange={event => setChosen(event.target.value)} disabled={busy}>
            <option value="" disabled>Choose a draft</option>
            {drafts.map(item => <option key={item.id} value={item.id}>{artifactTitle(item)} · {item.path}</option>)}
          </select>
        </label> : <strong>{artifactTitle(drafts[0])}</strong>}
        <p>Snapshot the draft’s saved criteria when queued. The logs and ground truth stay the same.
          The comparison is saved separately and keeps the original verdict intact.</p>
        {inputs && inputs.state !== "current" && <p className="criteria-note">{inputs.detail}</p>}
        <button className="button-primary" disabled={!draft || busy || active} onClick={() => void queue(true)}>
          Compare with current draft criteria
        </button>
      </section>}
    </div>
  </Modal>;
}
