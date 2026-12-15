import { useId, useLayoutEffect, useRef, useState } from "react";
import { ChevronRight } from "lucide-react";
import type { ScorecardDetail } from "./api";
import { Decision } from "./CheckResult";
import { checkName, measurementLines, nativeThresholds, referenceLines, score, sourceName, words } from "./evaluationCriteria";
import { GroundTruthDiagnostics } from "./GroundTruthDiagnostics";
import { RecordsBySource } from "./RecordsBySource";
import { scorecardGroups, type SavedCheck, type CheckGroup, type WorkflowCompletion } from "./savedChecks";
import { StatusPill } from "./StatusPill";

const filters = ["All checks", "Required", "Needs attention"] as const;
type Filter = typeof filters[number];

function CheckSources({ check, showDetails }: { check: SavedCheck; showDetails: boolean }) {
  const { sub, criterion } = check;
  const setting = sub?.settings;
  const origins = Object.entries(setting?.origins || {});
  const aim = setting?.aspirational ?? criterion?.aspirational;
  const cutoffs = setting && nativeThresholds(setting);
  const details = showDetails && sub?.details;
  if (!origins.length && !details && !cutoffs?.length && aim == null) return null;
  return <details className="check-sources">
    <summary>Scoring details &amp; sources</summary>
    {details && <p>{details}</p>}
    {cutoffs?.length ? cutoffs.map(line => <div key={line}>{line}</div>) :
      aim != null && check.role !== "off" && <div>Aspirational {aim}/100</div>}
    {origins.map(([key, from]) => <div key={key} title={from}>{checkName(key)} · {sourceName(from)}</div>)}
  </details>;
}

function WorkflowDiagnostics({ workflow }: { workflow: WorkflowCompletion }) {
  const describe = (counts: Record<string, number>) =>
    Object.entries(counts).map(([key, count]) => words(key) + " " + count.toLocaleString()).join(" · ");
  return <div className="workflow-diagnostics">
    {workflow.requirements.filter(row => !row.passed).map(row =>
      <div key={row.assignment}><strong>{row.assignment}</strong> · {[row.missed_start && "Missed start",
        ...row.missing_milestones.map(step => "Missed " + step)].filter(Boolean).join(" · ")}</div>)}
    {workflow.follow_ons?.filter(row => !row.passed).map(row =>
      <div key={row.id}><strong>{row.id}</strong> · {words(row.outcome)}</div>)}
    {Object.entries(workflow.counts).map(([assignment, counts]) => {
      const deferrals = workflow.deferral_reasons?.[assignment];
      const abandonments = workflow.abandonment_reasons?.[assignment];
      return <div key={assignment}><strong>{assignment}</strong> · {describe(counts)}
        {deferrals && <div>Deferrals · {describe(deferrals)}</div>}
        {abandonments && <div>Abandonments · {describe(abandonments)}</div>}
      </div>;
    })}
  </div>;
}

function CheckRow({ check, id, agreement, workflow }: {
  check: SavedCheck; id: string; agreement?: boolean; workflow?: WorkflowCompletion;
}) {
  const { sub, criterion, decision, role, points } = check;
  const observed = sub ? measurementLines(sub) : [];
  const setting = sub?.settings;
  const reference = referenceLines(setting, sub?.applied_reference);
  const minimum = setting?.minimum ?? criterion?.threshold;
  if (workflow) {
    const rows = check.id === "workflow.required_occurrences" ? workflow.requirements : workflow.follow_ons;
    if (rows?.length) observed.push(rows.filter(row => row.passed).length + " of " + rows.length + " met");
    if (minimum != null) reference.push(minimum + "% required");
  }
  const label = role ? words(role) : "Role not recorded";
  const status = <Decision decision={decision} marginal={sub?.rating === "marginal"}
    required={role ? role === "required" : undefined} detail={sub?.rating_detail || undefined} />;
  const target = role !== "off" && <small>{minimum == null ? "Minimum unknown" : "Min " + minimum + "/100"}</small>;
  return <div className="scorecard-check" id={id} tabIndex={-1} aria-label={check.name}>
    {agreement ? <div className="agreement-criteria">{status}<span>{label}</span>{target}</div> :
      <div className="scorecard-check-grid">
        <div><strong>{check.name}</strong><small>{label}{role === "off" && setting && " · " + sourceName(setting.origins.role)}</small></div>
        <div>{status}{check.blocking && decision === "missing_evidence" && <small>Blocks acceptance</small>}
          {sub?.rating === "marginal" && <small>Below aspiration</small>}</div>
        <div><strong>{score(points)}</strong>{target}</div>
        <div><small className="check-column-label">Observed</small>
          {observed.length ? observed.map((line, i) => <span key={i}>{line}</span>) :
            <span>{role === "off" ? "Excluded" : sub?.details || "Not recorded"}</span>}
        </div>
        <div><small className="check-column-label">Reference</small>
          {reference.length ? reference.map((line, i) => <span key={i}>{line}</span>) :
            <span>{setting ? "Score threshold" : "Not recorded"}</span>}
        </div>
      </div>}
    <CheckSources check={check} showDetails={!!observed.length && !agreement} />
  </div>;
}

function PillarFindings({ checks }: { checks: SavedCheck[] }) {
  const failed = checks.filter(c => c.blocking).length;
  const below = checks.filter(c => c.decision === "below_target").length;
  const missing = checks.filter(c => !c.blocking && c.decision === "missing_evidence").length;
  if (failed || below || missing) return <>
    {!!failed && <StatusPill tone="err" label={failed + " failed"} />}
    {!!below && <StatusPill tone="warn" label={below + " below target"} />}
    {!!missing && <StatusPill tone="warn" label={missing + " missing evidence"} />}
  </>;
  if (checks.length && checks.every(c => c.role === "off")) return <StatusPill tone="neutral" label="Off" />;
  if (checks.length && checks.every(c => ["off", "inapplicable", "skipped"].includes(c.decision))) {
    return <StatusPill tone="neutral" label="No applicable checks" />;
  }
  return null;
}

function Pillar({ group, filter, prefix }: { group: CheckGroup; filter: Filter; prefix: string }) {
  const { checks, agreement, workflow } = group;
  const row = useRef<HTMLDetailsElement>(null);
  const previouslyOpen = useRef(false);
  useLayoutEffect(() => {
    const current = row.current;
    if (!current || filter === "All checks") return;
    previouslyOpen.current = current.open;
    current.open = !current.hidden;
    return () => { current.open = previouslyOpen.current; };
  }, [filter]);
  const visible = checks.filter(check => filter === "Required" ? check.role === "required" :
    filter === "Needs attention" ? check.attention : true);
  const defective = agreement?.incorrect || 0;
  const messages = agreement?.total_findings ?? agreement?.findings.length ?? 0;
  const unmet = workflow && workflow.failed_requirements + (workflow.failed_follow_ons ?? 0);
  const single = !!agreement && checks.length === 1 && checks[0].points === group.score &&
    checks[0].decision !== "off";
  return <details ref={row} className="scorecard-pillar" hidden={filter !== "All checks" && !visible.length}>
    <summary className="scorecard-pillar-heading">
      <ChevronRight className="disclosure-chevron" size={16} aria-hidden="true" />
      <strong>{group.name}</strong>
      <span className="pillar-findings">
        {!!(defective || messages) && <span>{defective.toLocaleString()} defective check{defective !== 1 && "s"} · {messages.toLocaleString()} diagnostic message{messages !== 1 && "s"}</span>}
        <PillarFindings checks={visible} />
      </span>
      {group.score !== undefined && <strong className="pillar-score">{score(group.score)}</strong>}
      {unmet != null && <strong className="pillar-score">{unmet} unmet</strong>}
    </summary>
    <div className="scorecard-checks">
      {!!visible.length && !single && <div className="scorecard-check-grid check-headings">
        <span>Check &amp; role</span><span>Decision</span><span>Score &amp; minimum</span><span>Observed</span><span>Reference</span>
      </div>}
      {visible.map(check => <CheckRow key={check.key} check={check} id={prefix + check.key} agreement={single} workflow={workflow} />)}
      {agreement && !checks.length && <p className="muted small">Historical minimum unavailable</p>}
      {agreement && <GroundTruthDiagnostics agreement={agreement} />}
      {workflow && <WorkflowDiagnostics workflow={workflow} />}
      {!visible.length && !agreement && !workflow && <p className="muted small">No individual checks recorded.</p>}
    </div>
  </details>;
}

/** The saved verdict owns acceptance. The linked findings only explain it. */
export function ScorecardChecks({ report }: { report: ScorecardDetail }) {
  const prefix = useId();
  const [filter, setFilter] = useState<Filter>("All checks");
  const [target, setTarget] = useState("");
  const groups = scorecardGroups(report);
  const checks = groups.flatMap(g => g.checks);
  const failed = checks.filter(c => c.blocking);
  const below = checks.filter(c => c.decision === "below_target");
  const missing = checks.filter(c => !c.blocking && c.decision === "missing_evidence");
  const passed = report.acceptance_passed;
  // Current engine flags restate the failed criteria. Keep unlinked and legacy notes intact.
  const explained = new Set(checks.filter(c => c.attention).map(c => c.id));
  const flags = report.flags.filter(flag => {
    const match = flag.match(/^\[(?:REQUIRED|ADVISORY)\] ([\w.]+): (?:missing evidence|[\d.e+-]+\/100) \(minimum [\d.e+-]+\)$/);
    return !match || !explained.has(match[1]);
  });
  const verdict = passed == null ? "Acceptance indeterminate" : passed ? "Acceptance passed" : "Acceptance failed";

  useLayoutEffect(() => {
    if (!target) return;
    const row = document.getElementById(prefix + target);
    const pillar = row?.closest("details");
    if (pillar) pillar.open = true;
    row?.focus({ preventScroll: true });
    row?.scrollIntoView?.({ block: "nearest" });
    setTarget("");
  }, [prefix, target]);

  function links(rows: SavedCheck[]) {
    return rows.map(check => <button type="button" key={check.key} aria-controls={prefix + check.key}
      onClick={() => { setFilter("All checks"); setTarget(check.key); }}>
      {check.name}{check.blocking && check.decision === "missing_evidence" && " (missing evidence)"}
    </button>);
  }
  return <>
    <div className="scorecard-detail-heading">
      <StatusPill label={verdict} tone={passed == null ? "neutral" : passed ? "ok" : "err"} />
      <strong>{score(report.overall_score)}</strong>
      <span className="scorecard-verdict">{!report.policy_fingerprint && !report.acceptance_criteria.length ?
        "Individual acceptance checks were not recorded." : passed === false ?
          (failed.length || "One or more") + " required check" + (failed.length === 1 ? "" : "s") + " failed." :
          passed ? "All applicable required checks passed." : "Insufficient evidence for a verdict."}</span>
    </div>
    {!!failed.length && <div className="scorecard-attention blocking"><strong>Required misses</strong>{links(failed)}</div>}
    {!!below.length && <div className="scorecard-attention"><strong>Advisory below target</strong>{links(below)}</div>}
    {!!missing.length && <div className="scorecard-attention"><strong>Missing advisory evidence</strong>{links(missing)}</div>}
    <RecordsBySource report={report} />
    {!!flags.length && <details className="scorecard-flags">
      <summary>Additional findings · {flags.length}</summary>
      <ul>{flags.map((flag, index) => <li key={index}>{flag}</li>)}</ul>
    </details>}
    {report.ground_truth_coverage && <p className="muted small">Legacy ground-truth coverage: source expectations are unavailable. This report retains the original four pillars and weights.</p>}
    <div className="check-filter">
      <strong>Evaluation checks</strong>
      <div className="segmented" role="group" aria-label="Filter checks">
        {filters.map(label => <button key={label} type="button" aria-pressed={label === filter} onClick={() => setFilter(label)}>{label}</button>)}
      </div>
    </div>
    <div className="scorecard-pillars">
      {groups.map((group, i) => <Pillar key={i} group={group} filter={filter} prefix={prefix} />)}
      {filter === "Required" && !checks.some(c => c.role === "required") && <p className="muted small">No required checks recorded.</p>}
      {filter === "Needs attention" && !checks.some(c => c.attention) && <p className="muted small">No recorded checks need attention.</p>}
    </div>
  </>;
}
