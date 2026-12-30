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

## Second review follow-up

- The routed evaluator locates the translating firewall using NAT type and
  source scope. Tests cover reused PAT addresses and segment, host and CIDR
  selectors. Native Zeek protocol fields are checked even without conn.log
  or a translated port in the historical receipt.
- Historical readers can reconstruct labels containing consecutive dots and
  distinct firewall IDs on one host without using unsafe or ambiguous paths.
  Current writers reject oversized host components and reserve eight bytes
  for the shared capture prefix before generation.
- Generation behavior revision 700 uses final projection admission for Zeek
  file and certificate references. The cutoff regression places the end of
  one capture window between the HTTP and file timestamps while a sibling
  capture retains its file reference.
- The deployment audit now covers standalone and shared paths, missing
  capabilities and collection windows with no overlap. The regression copies
  unrelated UIDs into three ineligible destinations for each layout.
- Three temporary bundles generated with dev retained their original passing
  scores. An additional legacy bundle with missing evidence also reported
  unverifiable ownership for the shared rows. Keep this distinction when
  comparing old and new evaluations.
- Both temporary Halcyon Trust runs yielded identical data across 22 files.
  The six-minute consumer covered all eight passive sources with 5,063
  records, 100% agreement and 23 passing IDS checks. Four advisory targets
  missed (user diversity, anomaly rate, burstiness and volume adequacy).
  The copied Lab 1.1 draft validated and its earlier bundle passed with 100%
  agreement across 7,687 records. All 62 source draft checksums matched.
- Selected evaluation, generation, checkpoint and routing regressions passed,
  including all 22 routed integration cases. Skill, behavior manifest and
  CLI runtime checks passed. The full release suite was outside this check.

## Third review follow-up

- Revision 701 attributes routed denials to the enforcing appliance. The new
  two-firewall regression checks the earlier Built record, the edge denial and
  the intervening TAP. Replaying this case improved agreement from 0% to 100%.
- Pre-split exceptions now apply to ambiguous captures individually. The
  `capture_legacy_mixed` fixture uses dev at f23af7da, seed 17 and the public
  HTTP-only routed scenario reconstructed in the test. Its two off-path
  captures share a directory. Changing the standalone outside PAT port must
  still fail. The original mixed bundle passes.
- The evaluator verifies sensor NAT receipts and present format membership.
  Partial deployment windows are audited against unrelated records too,
  allowing for appliance clocks, Zeek close timing and ASA lifecycle precision.
  Native SMTP, OCSP and TLS joins are capture-specific. Tests include forced
  spill and independent SMTP, certificate file and X.509 cutoffs on siblings.
- The six-minute Halcyon Trust verification used a temporary consumer with
  three ordinary HTTP requests and a copy of the organization. All eight
  passive captures appeared. Evaluation passed on 2,580 records with 100%
  agreement and 31/31 IDS checks. Advisory targets missed for user diversity,
  anomaly rate, burstiness and volume adequacy. The copied Lab 1.1 draft
  validated and its existing 7,687-record bundle passed with 100% agreement.
  All 62 original draft files retained their SHA-256 checksums.
- Selected suites passed, including all 24 routed integration cases and 156
  skill, CLI and behavior checks. The 22 Zeek sample tests skipped because
  the ignored sample data was unavailable. The release suite was out of scope.

## Fourth review follow-up

- Generation behavior revision 702 keeps enforcement tied to the physical
  appliance even when its hostname matches another sensor's name. Only the
  translating firewall owns the NAT receipt and lifecycle. Tests cover PAT on
  either hop, reused pools, a firewall with no rules, static inbound translation,
  and injected NAT receipts and native translation records.
- Evaluation uses UTC run dates for yearless Snort and ASA rows and clips
  collection windows to the run. A native ICMP build can admit one matching
  teardown beyond the cutoff. Companion tests check SMTP and TLS file ownership
  by connection on the same capture, including forced spill. Extra formats and
  undeclared source views now fail the receipt audit.
- The field-office request exposed an additional ASA parser issue. A hyphen in
  an interface name left the 106023 endpoints unparsed. Accepting the same
  interface labels as Built records raised the original temporary bundle's
  agreement from 83.33% to 100% without changing its data.
- Two six-minute runs against an isolated copy of Halcyon Trust with seed 17
  produced 22 identical data files covering all eight passive captures. Only
  the edge logged PAT (45 builds and 45 teardowns). Evaluation passed on 2,964
  records with 100% agreement and 39/39 IDS checks. Advisory targets missed
  for user diversity, anomaly rate, burstiness and volume adequacy.
- The copied Lab 1.1 draft validated without warnings. Its existing 7,687-record
  bundle passed with 100% agreement. The original 62 draft files retained their
  SHA-256 checksums. No scenario schema or input migration is required.
- Selected routing, visibility, checkpoint, parser, ground-truth, skill and CLI
  suites passed. The full release and soak suites were outside this verification.

## Revision 703 and follow-up review

- Trim physical firewall enforcement names at context creation, preserving the
  original scenario and the distinction between logical name and hostname.
  Use the UTC run calendar for flat ASA sorting, restored runs and final IDs.
  SOF-ELK® parsing carries bounded open builds across consecutive years on one
  appliance. A flat four-digit appliance name remains a hostname.
- Audit authored dynamic PAT by protocol, real and mapped address and port, and
  observed lifetime. Require the pair on the translator when the close fits.
  Reject native closes at or past the run end. Check SMTP companion rows only
  for selected formats deployed on that capture.
- The second pass extended disabled-view checks to inactive windows and off-path
  sensors. It also checks the teardown observation flag and reads older flat
  January-first files without rewriting them. The parser regression uses a
  separate copy so the original generation manifest continues to verify.
- The next review reproduced a false 100% score when copied translation records
  landed on an excluded firewall with an eligible PAT pool. The corrected
  evaluator detects either record in isolation, even without a source view.
  The clean control scored 100% and each altered control scored 90%.
- Two temporary consumers using a copied Halcyon Trust draft and seed 17
  passed with 2,964 and 2,972 records, 100% agreement, and 39/39 and 40/40 IDS
  checks. The second adds an explicit request from proxy01 and contains 46 PAT
  pairs, all on fw01. A 1 MiB working budget forced spill with the same result.
  Both short runs missed advisory user diversity, anomaly rate, burstiness and
  volume targets. A separate SMTP-only CLI run passed.
- A copied Quantum Entanglement draft validated without errors or warnings and
  its existing 7,687-record bundle passed with 100% agreement. Anomaly rate and
  volume remained advisory misses. SHA-256 checks matched all 62 original draft
  files. No scenario or pack edits, schema migration, merge or version bump.
- Review stopped after three passes with no remaining known blocker or
  high-priority finding in the reviewed paths. The final 14 routing regressions
  and 282 targeted unit tests passed. The broader ground-truth, skill,
  checkpoint, ASA publication and email selections also passed during review.
  These selections overlap. Full release and soak suites were not run.
