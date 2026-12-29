# Shared network capture identity

## Decision

Use each configured sensor's existing deployment ID as its logical identity. The
appliance hostname remains the physical clock owner and top-level output directory.
Generation behavior revision 698 separates co-located passive captures. The full
inventory determines which families need a `capture-<name>` subdirectory. Disabling
a capture or changing selected formats cannot move a sibling's files.

## Review notes

- Check the route through the dispatcher, observation planner, writer, ground-truth
  expectation and evaluator together. The private `_sensor_hostnames_by_format`
  field carries capture keys. Avoid using it as a list of physical hostnames.
- The evaluator resolves file ownership from the scenario inventory and format.
  It computes placement independently. Older shared-host receipts cannot establish
  capture ownership. Regeneration supplies the missing attribution.
- Startup messages previously bypassed the per-capture writer. Zeek packet filter
  and reporter events now select their own startup type and route, keeping the
  appliance name in the native node field.
- The routed fixture covers mixed tools, both sides of NAT, reversed declarations,
  IDS-only output, disabled sources, alias collisions and misfiled records. Legacy
  segment tests cover independent loss. Checkpoint tests compare restored Zeek
  sort streams and IDS candidate ledgers with uninterrupted output.

## Verification

The original web-only draft passed read-only validation. Studio, generation and
evaluation agreed across 477 representative paths and all 14 devices in its
composed environment. A separate temporary consumer of the copied organization
exercised all eight passive captures on three appliances using ordinary HTTP
requests. No private scenario or organization files belong in the test fixtures.

The final temporary run yielded 961 rows across five formats, 100% Ground Truth
Agreement and 23 passing IDS integrity checks. An admin-to-services request
produced one observation at each of its two Zeek and two IDS captures. A separate
pre-fix routed bundle produced explicit legacy attribution failures. The selected
routine, recovery and routed regression runs passed. The complete release gate
was outside this feature check.

## Pre-merge review follow-up

- Generation behavior revision 699 scopes Zeek companion visibility to each
  rendered capture. Checkpoint recovery rebuilds the route index from inventory.
- Evaluation accepts earlier family-qualified deployments, derives legacy file
  and connection identities from the appliance and still reports unverifiable
  present captures. New authoring retains the unique-name rule.
- Passive observations are checked against the evaluator's route trace and
  canonical NAT mapping. Historical Snort receipts can omit translated ports.
  The evaluator checks those ports directly on the native alert.
- The record index counts capture and format pairs even when no authored
  selector matches. Unexpected deployment evidence receives a separate finding
  unless the same pair already failed an authored absence check. File loss
  alone cannot establish an invalid deployment because an observed certificate
  can retain its parent file record.
- The historical regression fixture comes from dev at f23af7da with seed 17.
  The test reconstructs the public routed scenario, restricts output to eCAR
  and verifies the original event ledger against the applicable FLOW row.
  Replacing it with a current bundle would lose coverage of the old identifiers.
- Read-only verification used temporary copies. A six-minute consumer of the
  organization exercised all eight passive captures and passed with 5,063
  records, 100% Ground Truth Agreement and 23 of 23 IDS integrity checks.
  An earlier web-only Lab 1.1 bundle passed with 100% agreement. The current
  draft validated. An optional full-day replay was stopped during warm-up.
  All 62 files in the source drafts tree retained their original checksums.
