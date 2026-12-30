# Loop 71 · Shared sensor branch assessment

[Assessment report and independent reviews](../../scenarios/iteration-test/blind-test/loop-71/REPORT.md)

The November 20 canonical benchmark passed on `4f927e8c` with 155,082 records
and 92.61 overall. An isolated `f23af7da` control also scored 92.61. The branch
removed seven stale local file references and restored thirteen startup rows.
All 86 ground-truth diagnostic keys were the same. The initial run produced one
deduplicated warning from ASA parser metadata. The standalone blind mean was
81.50. The main reviewer patterns reproduced on both builds.

This was a standalone assessment after the closed 70-loop series. The inputs
were unchanged. For shared-appliance coverage see the
[separate branch verification](2026-12-29-shared-captures.md).

## Post-assessment verification

Commit `1ad86231` keeps the matched ASA ICMP build time in evaluation metadata.
The regression reproduced the native-field warning with both memory budgets
before the fix and passed afterward. The timestamp survives disk spill and
remains available for the collection-window check.

The original bundle contained 28,864 ASA rows. All 300 ICMP teardowns retained
their matched times. The unknown ASA field warning count fell from one to zero.
Across all 155,082 records, the original and repeated JSON evaluations differed
only in evaluation time and resource measurements. Acceptance passed both times.
The 478 focused tests and three slow year-boundary integration tests passed,
as did Ruff lint and format checks.
