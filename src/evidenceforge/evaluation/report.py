# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# SPDX-License-Identifier: MIT

"""Report formatting for evaluation results.

Supports Rich text (terminal) and JSON output formats.
"""

import json

from rich.console import Console

from evidenceforge.evaluation.models import AcceptanceCriterion, QualityReport, SubScore


def format_text_report(report: QualityReport, console: Console, verbose: bool = False) -> None:
    """Print a pillar-oriented quality report to the Rich console."""
    console.print()

    console.print("[bold]=== EvidenceForge Data Quality Report ===[/bold]")
    console.print(f"Scenario: {report.scenario_name}")
    console.print(f"Evaluated: {report.evaluated_at.strftime('%Y-%m-%dT%H:%M:%SZ')}")

    # Acceptance verdict
    console.print()
    if report.acceptance_passed is True:
        console.print("[bold green]Acceptance: PASS[/bold green] (all hard requirements met)")
    elif report.acceptance_passed is False:
        console.print("[bold red]Acceptance: FAIL[/bold red] (hard requirements not met)")
    else:
        console.print("[bold dim]Acceptance: INDETERMINATE[/bold dim] (not all pillars scored)")

    policy = report.evaluation_policy
    if policy:
        console.print(
            f"{policy.mode.capitalize()} policy {policy.fingerprint} · evaluator {policy.evaluator_version}",
            markup=False,
        )
    else:
        console.print("Historical policy details unavailable.")

    # Source summary
    source_parts = ", ".join(
        f"{name}: {count:,}" for name, count in sorted(report.source_counts.items())
    )
    console.print(
        f"Total records: {report.total_records:,} across {len(report.source_counts)} sources"
    )
    if verbose and source_parts:
        console.print(f"  ({source_parts})")
    observation = report.supplementary.get("observation_profile")
    if observation:
        profile = observation.get("profile", "complete")
        manifest_note = "manifest loaded" if observation.get("manifest_present") else "no manifest"
        console.print(f"Observation profile: {profile} ({manifest_note})")
    workflow = report.supplementary.get("workflow_completion")
    if workflow is not None:
        console.print(
            f"Workflow completion: {workflow['failed_requirements']} unmet requirements "
            f"across {len(workflow['requirements'])} required occurrences."
        )
        for assignment, counts in sorted(workflow["counts"].items()):
            summary = ", ".join(
                f"{label.replace('_', ' ')} {count}" for label, count in sorted(counts.items())
            )
            console.print(f"  {assignment}: {summary}", markup=False)
            for label, key in (
                ("Deferrals", "deferral_reasons"),
                ("Abandonments", "abandonment_reasons"),
            ):
                reasons = workflow.get(key, {}).get(assignment, {})
                if reasons:
                    detail = ", ".join(
                        f"{reason.replace('_', ' ')} {count}"
                        for reason, count in sorted(reasons.items())
                    )
                    console.print(f"    {label} · {detail}", markup=False)
        for requirement in workflow["requirements"]:
            if not requirement["passed"]:
                diagnostics = ["missed start"] if requirement["missed_start"] else []
                diagnostics.extend(f"missed {step}" for step in requirement["missing_milestones"])
                console.print(
                    f"  {requirement['assignment']}: {', '.join(diagnostics)}", markup=False
                )
        for follow_on in workflow.get("follow_ons", []):
            console.print(
                f"  {follow_on['id']} · {follow_on['outcome'].replace('_', ' ')}",
                markup=False,
            )
    agreement = report.supplementary.get("ground_truth_agreement")
    if agreement:
        gate = next(
            (c for c in report.acceptance_criteria if c.sub_score_key == "ground_truth_agreement"),
            None,
        )
        minimum = f"minimum {gate.threshold:g}%" if gate else "historical minimum unavailable"
        console.print(
            f"Ground truth agreement: {agreement['score']:.2f}% ({minimum}); {agreement['correct']} correct / "
            f"{agreement['correct'] + agreement['incorrect']} checks, "
            f"{len(agreement['actions'])} equally weighted action groups; "
            f"{agreement['expected_absences']} expected absences, "
            f"{agreement['coverage_gaps']} coverage gaps."
        )
        if "total_findings" in agreement:
            console.print(
                f"  {agreement['total_findings']} rule findings across {agreement['incorrect']} defective checks; "
                f"{len(agreement.get('findings', []))} representative examples retained"
                + (" (truncated)." if agreement.get("findings_truncated") else ".")
            )
        for note in agreement.get("verification_limitations", []):
            console.print("  Verification limitation: " + note, markup=False)
        displayed = agreement.get("findings", [])[: 5 if not verbose else 20]
        if displayed:
            console.print(
                f"  Showing {len(displayed)} of {len(agreement.get('findings', []))} retained examples."
            )
        for finding in displayed:
            console.print(
                f"  {finding['intent_id']} · {finding.get('source_instance') or 'canonical truth'} "
                f"· {finding['rule']}",
                markup=False,
            )
            if finding.get("details"):
                console.print(
                    "    " + json.dumps(finding["details"], ensure_ascii=False, default=str)[:1200],
                    markup=False,
                )
    limitation = report.supplementary.get("ground_truth_coverage", {}).get("limitation")
    if limitation:
        console.print(f"Ground-truth coverage limitation: {limitation}")

    console.print()

    # Overall score
    if report.overall_score is not None:
        overall = f"{report.overall_score:.2f}".rstrip("0").rstrip(".")
        score_color = "bold" if policy else _score_color(report.overall_score)
        console.print(
            f"[bold]Overall Quality Score:[/bold] [{score_color}]{overall}/100[/{score_color}]"
        )
    else:
        console.print("[bold]Overall Quality Score:[/bold] [dim]N/A (insufficient pillars)[/dim]")

    # Aspirational summary line
    if report.aspirational_total:
        asp_pct = 100.0 * (report.aspirational_met or 0) / report.aspirational_total
        asp_color = "green" if asp_pct >= 80 else "yellow" if asp_pct >= 50 else "dark_orange"
        console.print(
            f"[bold]Aspirational targets:[/bold] "
            f"[{asp_color}]{report.aspirational_met}/{report.aspirational_total} "
            f"({asp_pct:.0f}%)[/{asp_color}]"
        )

    console.print()

    if report.categories:
        console.print("[bold]Evaluation Categories:[/bold]")
        for category in report.categories:
            if category.score is None:
                rendered = "[dim]N/A[/dim]"
            else:
                color = "bold" if policy else _score_color(category.score)
                rendered = f"[{color}]{category.score:.0f}/100[/{color}]"
            console.print(f"  {category.name}:".ljust(42) + rendered)
        console.print()

    # Build sub-score key → acceptance criterion map for fast lookup
    ac_by_key: dict[str, AcceptanceCriterion] = {
        ac.sub_score_key: ac for ac in report.acceptance_criteria
    }

    # Pillar scores table
    console.print("[bold]Pillar Scores:[/bold]")
    for pillar in report.pillars:
        if pillar.score is not None:
            color = "bold" if policy else _score_color(pillar.score)
            console.print(
                f"  {pillar.number}. {pillar.name}:".ljust(42)
                + f"[{color}]{pillar.score:.0f}/100[/{color}]"
            )
        else:
            console.print(
                f"  {pillar.number}. {pillar.name}:".ljust(42)
                + ("[dim]No scored measures[/dim]" if policy else "[dim]not implemented[/dim]")
            )

        for sub in pillar.sub_scores:
            _print_sub_score(console, sub, ac_by_key, verbose, policy is not None)
            if policy and (
                setting := next(
                    (value for key, value in policy.checks.items() if key.endswith("." + sub.key)),
                    None,
                )
            ):
                settings_text = ", ".join(
                    f"{field} {value} ({setting.origins[field]})"
                    for field, value in (
                        ("role", setting.role),
                        ("minimum", setting.minimum),
                        ("aspirational", setting.aspirational),
                    )
                )
                console.print("       " + settings_text, markup=False)
                for key, value in setting.reference.items():
                    console.print(
                        f"       {key} = {value:g} {setting.reference_units.get(key, '')} ({setting.origins['reference.' + key]})",
                        markup=False,
                    )
                if sub.measurement:
                    console.print(
                        "       Measured " + json.dumps(sub.measurement, ensure_ascii=False),
                        markup=False,
                    )
                if sub.applied_reference:
                    console.print(
                        "       Reference " + json.dumps(sub.applied_reference, ensure_ascii=False),
                        markup=False,
                    )
                if sub.missing_evidence:
                    console.print("       Missing evidence", markup=False)
                elif sub.skipped and not sub.disabled:
                    console.print("       Inapplicable", markup=False)

    # Acceptance criteria detail (always show hard-failed ones; verbose shows all)
    hard_failed = [c for c in report.acceptance_criteria if c.level == "hard" and c.passed is False]
    if hard_failed:
        console.print()
        console.print("[bold yellow]Failed hard requirements:[/bold yellow]")
        for c in hard_failed:
            asp_note = ""
            if c.aspirational is not None:
                asp_note = f" (aspirational: {c.aspirational:g})"
            actual_str = f"{c.actual:.1f}" if c.actual is not None else "unmeasured"
            console.print(
                f"  [red]FAIL[/red] {c.name}: {actual_str} < {c.threshold:g} minimum{asp_note}"
            )

    if verbose and report.acceptance_criteria:
        console.print()
        console.print("[bold]All acceptance criteria:[/bold]")
        for c in report.acceptance_criteria:
            if c.passed is True:
                tag = "[green]PASS[/green]"
            elif c.passed is False:
                tag = "[red]FAIL[/red]" if c.level == "hard" else "[yellow]Below target[/yellow]"
            else:
                tag = "[dim]Off[/dim]" if c.decision == "off" else "[dim]N/A[/dim]"

            actual_str = f"{c.actual:.1f}" if c.actual is not None else "N/A"
            asp_str = f"  aspirational: {c.aspirational:g}" if c.aspirational is not None else ""
            console.print(f"  {tag} {c.name}: {actual_str} vs min {c.threshold:g}{asp_str}")

    # Flags
    if report.flags:
        console.print()
        console.print("[bold yellow]Flags:[/bold yellow]")
        for flag in report.flags:
            console.print(f"  - {flag}")

    # Supplementary: Host Log Profile
    host_profile = report.supplementary.get("host_log_profile")
    if host_profile and (verbose or any(h.get("missing_formats") for h in host_profile.values())):
        console.print()
        console.print("[bold dim]Host Log Profile (informational):[/bold dim]")
        for host, info in sorted(host_profile.items()):
            missing = info.get("missing_formats", [])
            if missing:
                console.print(f"  [yellow]{host}[/yellow]: missing formats: {', '.join(missing)}")
            elif verbose:
                console.print(f"  {host}: no missing required formats")
            if verbose:
                inactive = info.get("inactive_conditional_formats", [])
                if inactive:
                    console.print(f"    Conditional sources without rows: {', '.join(inactive)}")
                for note in info.get("coverage_notes", []):
                    console.print(f"    {note}")

    # Verbose: sample failures per sub-score
    if verbose:
        for pillar in report.pillars:
            for sub in pillar.sub_scores:
                if sub.sample_failures:
                    console.print(f"\n[bold]Sample failures ({sub.name}):[/bold]")
                    for f in sub.sample_failures[:20]:
                        escaped = f.replace("[", "\\[")
                        console.print(f"  {escaped}", style="dim")
                    remaining = len(sub.sample_failures) - 20
                    if remaining > 0:
                        console.print(f"  ... and {remaining} more", style="dim")

    console.print()


def _print_sub_score(
    console: Console,
    sub: SubScore,
    ac_by_key: dict[str, AcceptanceCriterion],
    verbose: bool,
    has_saved_policy: bool = False,
) -> None:
    if sub.score is not None:
        sub_color = "bold" if has_saved_policy else _score_color(sub.score)
        line = f"     {sub.name}:".ljust(42) + f"[{sub_color}]{sub.score:.2f}/100[/{sub_color}]"

        # Acceptance tag: show minimum gate and aspirational if present
        ac = ac_by_key.get(sub.key)
        if ac is not None and ac.passed is not None:
            gate_tag = (
                "[green]PASS[/green]"
                if ac.passed
                else "[red]FAIL[/red]"
                if ac.level == "hard"
                else "[yellow]Below target[/yellow]"
            )
            line += f"  [min:{ac.threshold:g} {gate_tag}]"
            if ac.aspirational is not None and ac.meets_aspirational is not None:
                asp_tag = "[green]met[/green]" if ac.meets_aspirational else "[dim]below[/dim]"
                line += f" [asp:{ac.aspirational:g} {asp_tag}]"
        if sub.adjusted and sub.raw_score is not None:
            line += f" [dim]raw:{sub.raw_score:.0f}[/dim]"

        console.print(line)

        if verbose and sub.details:
            console.print(f"       [dim]{sub.details}[/dim]")

        if sub.failure_summary:
            for fmt, counts in sorted(sub.failure_summary.items()):
                parts = [
                    f"{n} {cat.replace('_', ' ')}{'s' if n > 1 else ''}"
                    for cat, n in sorted(counts.items())
                ]
                console.print(f"       [yellow]{fmt}[/yellow]: {', '.join(parts)}")
    else:
        console.print(f"     {sub.name}:".ljust(42) + "[dim]N/A[/dim]")


def format_json_report(report: QualityReport) -> str:
    """Serialize the quality report to JSON."""
    return report.model_dump_json(indent=2)


def _score_color(score: float) -> str:
    """Get a Rich color name for a score value."""
    if score >= 90:
        return "green"
    if score >= 70:
        return "yellow"
    if score >= 50:
        return "dark_orange"
    return "red"
