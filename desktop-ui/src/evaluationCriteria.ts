import type { ScorecardDetail } from "./api";
import type { components } from "./generated/studio";

type Schema = components["schemas"];
export type CriteriaReview = Schema["CriteriaReview"];
export type Setting = Schema["EffectiveCheck"];
export type LocalChecks = Record<string, Schema["CheckSettings"]>;
export type Measure = ScorecardDetail["pillars"][number]["sub_scores"][number];
export type Criterion = ScorecardDetail["acceptance_criteria"][number];
export type PreviewResult = Schema["PreviewResult"];
export function summaryScore(detail?: string): string | undefined {
  return detail?.match(/·\s*(\d+(?:\.\d+)?\/100)/)?.[1];
}

export const volumeId = "timing.volume_adequacy";
export const number = (n: number, digits = 4) => n.toLocaleString(undefined, { maximumFractionDigits: digits });
export const score = (n: number | null | undefined) => n == null ? "Unscored" : n.toFixed(2) + "/100";
export const words = (name: string) => name.replace(/_/g, " ").replace(/^./, c => c.toUpperCase());
const names: Record<string, string> = {
  spec_conformance: "Record schema conformance", value_plausibility: "Value & OS plausibility",
  ids_integrity: "IDS integrity", co_occurrence: "Co-occurrence rules", user_diversity: "User behavioral diversity",
  attack_chain_timing: "Attack chain timing", system_regularity: "System process regularity",
  burstiness: "Human burstiness", full_credit_ratio: "Full-credit ratio",
  full_credit_similarity: "Full-credit similarity", zero_credit_similarity: "Zero-credit similarity",
  minimum_cv: "Minimum CV", maximum_cv: "Maximum CV", cron_maximum_cv: "Cron maximum CV",
  window_seconds: "Window duration", max_actions: "Maximum actions", max_gbps: "Maximum transfer rate",
  minimum_percent: "Lower bound", maximum_percent: "Upper bound", on_shift_percent: "On-shift activity",
  zero_credit_divergence: "Zero-credit divergence", divergence_tolerance: "Divergence tolerance",
};
export function checkName(id: string) {
  const key = id.split(".").pop()!;
  return names[key] || words(key);
}

export function sourceName(source?: string) {
  if (!source) return "Not recorded";
  if (source.startsWith("sources/") || source === "scenario") return "Scenario";
  if (source.startsWith("packaged distribution")) return "Built-in profile";
  if (source.startsWith("independently calibrated")) return "Calibrated by source";
  return source.split(", ").map(part => {
    const pack = part.match(/:(organization|industry):([^@]+)@(.+)$/);
    return pack ? words(pack[1]) + " · " + pack[2] + (part.startsWith("draft:") ? " (draft)" : " v" + pack[3]) : words(part);
  }).join(", ");
}

export function referenceText(key: string, value: number) {
  const n = number(value, 6);
  switch (key) {
    case "full_credit_ratio": return n + ":1 full credit";
    case "window_seconds": return n + " seconds";
    case "max_actions": return n + " actions/window";
    case "max_gbps": return n + " Gbps";
    case "on_shift_percent": return n + "% on shift";
    case "minimum_percent": return n + "% minimum";
    case "maximum_percent": return n + "% maximum";
    default: return checkName(key) + " " + n;
  }
}

/** Native cutoffs are only meaningful where the curve has an unambiguous inverse. */
export function nativeThresholds(check: Setting): string[] {
  const r = check.reference;
  const cutoff = (n: number) => {
    if (n === 0) return "any measured value";
    if (r.full_credit_ratio != null) return "≥ " + number(r.full_credit_ratio * (0.5 + n / 200), 6) + ":1";
    if (r.zero_credit_similarity != null && r.full_credit_similarity != null) {
      return "≤ " + number(r.zero_credit_similarity - (r.zero_credit_similarity - r.full_credit_similarity) * n / 100, 6) + " similarity";
    }
    if (r.divergence_tolerance != null) return "≤ " + number(Math.min(1, 2 * r.divergence_tolerance * (1 - n / 100)), 6) + " divergence per population";
    if (r.minimum_percent != null && r.maximum_percent != null) {
      return number(r.minimum_percent * n / 100, 6) + "–" + number(Math.min(100, r.maximum_percent * (2 - n / 100)), 6) + "% anomalous";
    }
    if (r.minimum_cv != null && r.maximum_cv != null && r.cron_maximum_cv == null) {
      return number(r.minimum_cv * (0.5 + n / 200), 6) + "–" + number(r.maximum_cv * (2 - n / 100), 6) + " CV per user";
    }
    return "";
  };
  if (check.role === "off" || !cutoff(100)) return [];
  return [`Minimum ${check.minimum}/100 · ${cutoff(check.minimum)}`,
    `Aspirational ${check.aspirational}/100 · ${cutoff(check.aspirational)}`,
    `Full credit · ${cutoff(100)}`];
}

export function effectiveCheck(base: Setting, local: LocalChecks[string] = {}, scope = "scenario"): Setting {
  const origins = { ...base.origins };
  for (const field of ["role", "minimum", "aspirational"] as const) {
    if (local[field] != null) origins[field] = scope;
  }
  for (const k of Object.keys(local.reference || {})) origins["reference." + k] = scope;
  return { ...base, role: local.role ?? base.role, minimum: local.minimum ?? base.minimum,
    aspirational: local.aspirational ?? base.aspirational, reference: { ...base.reference, ...local.reference }, origins };
}

export function inputError(id: string, check: Setting, review: CriteriaReview) {
  if (![check.minimum, check.aspirational].every(n => n >= 0 && n <= 100)) return "Enter scores from 0 to 100.";
  if (check.minimum > check.aspirational) return "Minimum cannot exceed the aspirational score.";
  for (const [k, n] of Object.entries(check.reference)) {
    const spec = review.references[id]?.[k];
    if (!spec) continue;
    if (!Number.isFinite(n) || n < 0 || (spec.positive && !n) || (spec.maximum != null && n > spec.maximum) || (spec.integer && !Number.isInteger(n))) {
      return `${checkName(k)} must be ${spec.positive ? "greater than zero" : "at least zero"}${spec.maximum != null ? " and at most " + spec.maximum : ""}${spec.integer ? " in whole numbers" : ""}.`;
    }
  }
  for (const [a,b] of [["minimum_cv","maximum_cv"],["full_credit_similarity","zero_credit_similarity"],["minimum_percent","maximum_percent"]]) {
    if (check.reference[a] >= check.reference[b]) return `${checkName(a)} must be less than ${checkName(b).toLowerCase()}.`;
  }
  return "";
}

export function measurementLines(sub: Measure): string[] {
  const m = sub.measurement || {};
  const numeric = (key: string) => typeof m[key] === "number" ? number(m[key] as number) : "—";
  if (typeof m.background_per_campaign === "number") return [
    number(m.background_per_campaign, 4) + ":1", numeric("background_records") + " background ÷ " + numeric("campaign_records") + " campaign",
    ...(m.red_herring_records ? [numeric("red_herring_records") + " red herrings excluded"] : []),
  ];
  if (typeof m.percent === "number") return [numeric("percent") + "%", numeric("anomalies") + " of " + numeric("sampled_records") + " sampled"];
  if (Array.isArray(m.populations)) return m.populations.flatMap(p => typeof p?.divergence === "number" ?
    [number(p.divergence, 6) + " divergence · " + p.source + "." + p.field + " · " + number(p.records) + " records"] : []);
  if (typeof m.mean_cv === "number") return [numeric("mean_cv") + " mean CV", m.streams != null ? numeric("streams") + " streams · " + numeric("starts") + " starts" : numeric("users") + " users"];
  if (typeof m.average_cosine_similarity === "number") return [numeric("average_cosine_similarity") + " cosine similarity", numeric("sampled_pairs") + " pairs · " + numeric("users") + " users"];
  if (typeof m.off_shift_minutes === "number") return [numeric("off_shift_minutes") + " of " + numeric("active_minutes") + " active minutes off shift", numeric("eligible_users") + " of " + numeric("modeled_users") + " users"];
  const pairs = [["passing_records","records"],["passing_checks","checks"],["agreeing","matched_pairs"],["correct","checks"],["correct","assertions"],["correct","source_projections"],["correct","indicator_checks"],["correct","typed_relationships"],["correctly_ordered","causal_pairs"],["linkable","expected_edges"],["found","expected_events"],["correct","expected_events"],["found","expected_traces"],["found","expected_projections"],["passing","checks"]];
  const pair = pairs.find(([a,b]) => m[a] != null && m[b] != null);
  const lines: string[] = [];
  if (pair) lines.push(numeric(pair[0]) + " of " + numeric(pair[1]) + " " + pair[1].replace(/_/g, " "));
  for (const [key, value] of Object.entries(m)) {
    if (pair?.includes(key) || value == null) continue;
    if (key === "peak_gbps") lines.push(numeric(key) + " Gbps peak");
    else if (typeof value === "number" || typeof value === "string") lines.push(words(key) + " · " + (typeof value === "number" ? numeric(key) : value));
  }
  return lines;
}

export function referenceLines(setting?: Setting | null, applied: Measure["applied_reference"] = {}): string[] {
  const band = applied.reference_percent;
  if (Array.isArray(band) && band.length === 2) return [number(band[0]) + "–" + number(band[1]) + "%", String(applied.reference_description || "")];
  if (band === null) return ["Reference unavailable", String(applied.reference_description || "")];
  const tolerances = applied.divergence_tolerances;
  if (tolerances && typeof tolerances === "object" && !setting?.reference.divergence_tolerance) {
    return Object.entries(tolerances).map(([key, val]) => number(val) + " tolerance · " + key.replace(/\.\d+$/, ""));
  }
  return Object.entries(setting?.reference || {}).map(([key, value]) => referenceText(key, value));
}
