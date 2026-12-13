import { useEffect, useState } from "react";
import { ChevronDown, LockKeyhole } from "lucide-react";
import type { CatalogItem, StudioApi, StudioSnapshot } from "./api";
import { CriteriaPreview } from "./CriteriaPreview";
import { ErrorBanner } from "./Feedback";
import { checkName, effectiveCheck, inputError, nativeThresholds, sourceName, volumeId, words,
  type CriteriaReview, type LocalChecks, type Setting } from "./evaluationCriteria";

function serialized(checks: LocalChecks) {
  return JSON.stringify(checks, (_, value) => value && typeof value === "object"
    ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b))) : value);
}

/** Keep the sparse edits alive while other Properties sections are open. */
export function useCriteria(api: StudioApi, itemId: string, digest: string | undefined, active: boolean) {
  const [loaded, setLoaded] = useState<CriteriaReview>();
  const [local, setLocal] = useState<LocalChecks>({});
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const review = loaded?.digest === digest ? loaded : undefined;
  useEffect(() => {
    if (!active || !digest || review) return;
    let live = true;
    setError("");
    void api.request<CriteriaReview>("/v1/items/" + itemId + "/evaluation", "GET", undefined, 60000)
      .then(value => {
        if (!live) return;
        if (value.digest !== digest) throw new Error("Source changed. Reopen Properties for the current criteria.");
        setLocal(value.local.checks || {});
        setLoaded(value);
      }).catch(failure => { if (live) setError(String(failure)); });
    return () => { live = false; };
  }, [api, itemId, digest, active, review, attempt]);

  const dirty = !!review && serialized(local) !== serialized(review.local.checks || {});
  const entries = Object.entries(review?.inherited.checks || {}).map(([id, base]) => {
    const setting = effectiveCheck(base, local[id]);
    return { id, base, setting, error: inputError(id, setting, review!) };
  });
  const invalid = dirty && entries.some(entry => entry.error);
  function change(id: string, field?: string, value?: number | string) {
    const next = { ...local };
    const check = { ...next[id] };
    if (!field) delete next[id];
    else {
      if (field.startsWith("reference.")) {
        const key = field.slice(10);
        const reference = { ...check.reference };
        if (value == null) delete reference[key];
        else reference[key] = Number(value);
        if (Object.keys(reference).length) check.reference = reference;
        else delete check.reference;
      } else if (field === "role") {
        if (value) check.role = value as Setting["role"];
        else delete check.role;
      } else if (field === "minimum" || field === "aspirational") {
        if (value == null) delete check[field];
        else check[field] = Number(value);
      }
      if (Object.keys(check).length) next[id] = check;
      else delete next[id];
    }
    setLocal(next);
  }
  const patch = dirty ? { criteria: { review_digest: review.review_digest, local: { checks: local } } } : {};
  return { review, error, entries, local, change, dirty, patch, invalid, retry: () => setAttempt(n => n + 1) };
}

type State = ReturnType<typeof useCriteria>;
type Entry = State["entries"][number];

function CheckFields({ entry, review, local, editable, scope, onChange }: {
  entry: Entry; review: CriteriaReview; local?: LocalChecks[string]; editable: boolean; scope: string;
  onChange: (field?: string, value?: string | number) => void;
}) {
  const { id, base, setting, error } = entry;
  const protectedCheck = review.protected.includes(id);
  const dynamicVolume = id === volumeId && !review.intensity && base.origins["reference.full_credit_ratio"] === "engine default";
  const volumeDefaults = Object.entries(review.volume_targets).map(([level, target]) => level + " " + target + ":1").join(" · ");
  const thresholds = dynamicVolume && local?.reference?.full_credit_ratio == null ? [] : nativeThresholds(setting);
  const custom = !!local;
  const fields = ["role", "minimum", "aspirational", ...Object.keys(review.references[id] || {}).map(key => "reference." + key)];
  return <div className="criteria-fields">
    {protectedCheck && <p className="criteria-note"><LockKeyhole size={14} /> Protected · Always required at 100/100.</p>}
    {setting.role === "off" && <p className="muted small">Excluded from acceptance and scoring. Thresholds are retained if you re-enable this check.</p>}
    {id === volumeId && review.intensity && <p className="muted small">Baseline intensity · {words(review.intensity)}. Full credit measures background records per campaign record.</p>}
    {fields.map(field => {
      const key = field.slice(10);
      const spec = review.references[id]?.[key];
      const scoreField = field === "minimum" || field === "aspirational";
      const inherited = field === "role" ? base.role : scoreField ? base[field] :
        dynamicVolume ? undefined : base.reference[key];
      const override = field === "role" ? local?.role : scoreField ? local?.[field] : local?.reference?.[key];
      const pinned = override != null;
      const source = sourceName(base.origins[field]);
      const unit = scoreField ? "score out of 100" : spec?.unit;
      const title = checkName(field);
      const suffix = scoreField ? "/100" : key === "full_credit_ratio" ? ":1" : "";
      const hint = inherited == null ? dynamicVolume ? volumeDefaults : "Set at evaluation" :
        typeof inherited === "string" ? words(inherited) : inherited + suffix;
      const label = pinned ? scope + " override" : "Inherited";
      return <div className="criteria-field" key={field}>
        <div><strong>{title}</strong>{unit && <small>{unit}</small>}</div>
        <div>{pinned && editable && !protectedCheck ?
          field === "role" ? <select aria-label={title} value={override} onChange={event => onChange(field, event.target.value)}>
            <option value="required">Required</option><option value="advisory">Advisory</option><option value="off">Off</option>
          </select> : <input type="number" aria-label={title} min={0} max={scoreField ? 100 : spec?.maximum ?? undefined} step={spec?.integer ? 1 : "any"}
            value={Number.isFinite(override) ? override : ""} onChange={event => onChange(field, event.target.valueAsNumber)} /> :
          <strong>{pinned ? (typeof override === "string" ? words(override) : override + suffix) : hint}</strong>}
          <small title={base.origins[field]}>{pinned ? label + (editable ? " · Inherited value " + hint + " (" + source + ")" : "") : source}</small>
        </div>
        {editable && !protectedCheck && <button className="text-button" aria-label={(pinned ? "Inherit " : "Override ") + title}
          onClick={() => onChange(field, pinned ? undefined : inherited ?? NaN)}>{pinned ? "Inherit" : "Override"}</button>}
      </div>;
    })}
    {error ? <p className="field-error" role="alert">{error}</p> : !!thresholds.length &&
      <div className="criteria-cutoffs"><strong>Scoring curve</strong>{thresholds.map(line => <small key={line}>{line}</small>)}</div>}
    {editable && custom && !protectedCheck && <button className="text-button" onClick={() => onChange()}>Restore inherited check</button>}
  </div>;
}

export function CriteriaEditor({ state, item, snapshot, api, editable, busy, onEdit }: {
  state: State; item: CatalogItem; snapshot: StudioSnapshot; api: StudioApi; editable: boolean; busy: boolean; onEdit: () => void;
}) {
  const [selected, setSelected] = useState("");
  const [filter, setFilter] = useState("all");
  const [run, setRun] = useState("");
  const { review, error, entries, local } = state;
  if (error) return <ErrorBanner onRetry={state.retry}>{error}</ErrorBanner>;
  if (!review) return <p role="status" className="muted">Resolving evaluation criteria…</p>;
  const scope = item.kind === "scenario" ? "Scenario" : item.kind === "organization_pack" ? "Organization pack" : "Industry pack";
  const custom = Object.keys(local).length;
  const roles = ["required", "advisory", "off"];
  const counts = roles.map(role => entries.filter(e => e.setting.role === role).length + " " + role);
  const visible = entries.filter(e => e.id === selected || e.error || filter === "all" ||
    (filter === "custom" ? local[e.id] : e.setting.role === filter));
  const pillars = Array.from(new Set(visible.map(e => e.id.split(".")[0])));
  return <section className="criteria-editor">
    <header><h2>Evaluation criteria</h2><small>{scope} · {editable ? "Draft" : "Read-only"}</small></header>
    <div className="criteria-intro">
      <p>Required checks decide acceptance. Advisory checks affect the score. Off checks contribute to neither.</p>
      <p>Each field inherits from EvidenceForge defaults → industry packs → organization pack → scenario.
        {editable ? " Override a field here or choose Inherit to follow its source." :
          " These settings describe this source with the installed evaluator. Saved reports retain their original verdicts."}</p>
    </div>
    <div className="criteria-tools"><strong>{[...counts, custom + " customized here"].join(" · ")}</strong>
      <select aria-label="Filter evaluation checks" value={filter} onChange={e => { setFilter(e.target.value); setSelected(""); }}>
        <option value="all">All checks</option><option value="custom">Customized here</option>
        {roles.map(role => <option key={role} value={role}>{words(role)}</option>)}
      </select>
    </div>
    {!visible.length && <p className="muted">No checks match this filter.</p>}
    {pillars.map(pillar => <section key={pillar} className="criteria-group">
      <h3>{words(pillar)}</h3>
      {visible.filter(e => e.id.startsWith(pillar + ".")).map(entry => {
        const { id, setting } = entry;
        const open = selected === id;
        return <div className="criteria-item" key={id}>
          <button className="criteria-trigger" aria-expanded={open} onClick={() => setSelected(open ? "" : id)}>
            <span>{checkName(id)}{review.protected.includes(id) && <LockKeyhole size={13} aria-label="Protected" />}</span>
            <small className={entry.error ? "field-error" : ""}>{entry.error ? "Check values" : local[id] ? "Customized" : "Inherited"}</small>
            <span>{words(setting.role)}</span>
            <span>{setting.role === "off" ? "Excluded" : Number.isFinite(setting.minimum) ? "Min " + setting.minimum + "/100" : "—"}</span>
            <ChevronDown size={14} />
          </button>
          {open && <div className="criteria-body">
            <fieldset disabled={busy}><CheckFields entry={entry} local={local[id]} review={review} editable={editable} scope={scope}
              onChange={(field, value) => { onEdit(); state.change(id, field, value); }} /></fieldset>
            {item.kind === "scenario" && <CriteriaPreview item={item} api={api} snapshot={snapshot} review={review}
              id={id} setting={setting} editable={editable} invalid={!!entry.error} run={run} setRun={setRun} />}
          </div>}
        </div>;
      })}
    </section>)}
  </section>;
}
