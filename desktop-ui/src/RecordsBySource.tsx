import { ChevronRight } from "lucide-react";
import type { ScorecardDetail } from "./api";
import { logTypeLabel } from "./logTypeLabel";

type Inventory = Pick<ScorecardDetail, "source_counts" | "total_records">;

/** Source counts belong to the saved report, including when two inventories disagree. */
export function RecordsBySource({ report, original, expanded = false }: {
  report: Inventory; original?: Inventory; expanded?: boolean;
}) {
  const counts = report.source_counts;
  const before = original?.source_counts;
  const sources = Array.from(new Set([...Object.keys(counts), ...Object.keys(before || {})]))
    .sort((a, b) => (counts[b] ?? before?.[b] ?? 0) - (counts[a] ?? before?.[a] ?? 0) || a.localeCompare(b));
  const different = original && before && (original.total_records !== report.total_records ||
    sources.some(source => before[source] !== counts[source]));
  const total = report.total_records.toLocaleString() + " records";
  const caption = different ? original.total_records.toLocaleString() + " → " + total : total +
    (sources.length ? " · " + sources.length + (sources.length === 1 ? " source" : " sources") : "");
  if (!sources.length) return <p className="muted small">{caption} · Records by source unavailable</p>;
  return <details className="scorecard-sources" open={expanded || undefined}>
    <summary><ChevronRight className="disclosure-chevron" size={16} aria-hidden="true" />
      <strong>Records by source</strong><span>{caption}</span>
    </summary>
    <table aria-label="Record counts by source">
      <thead><tr><th>Source</th>{different && <th>Main evaluation</th>}<th>{different ? "Comparison" : "Records"}</th></tr></thead>
      <tbody>{sources.map(source => <tr key={source}>
        <th scope="row" title={source}>{logTypeLabel(source)}</th>
        {different && <td>{before[source]?.toLocaleString() ?? "—"}</td>}
        <td>{counts[source]?.toLocaleString() ?? "—"}</td>
      </tr>)}</tbody>
    </table>
  </details>;
}
