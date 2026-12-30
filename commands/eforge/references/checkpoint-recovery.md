---
description: "Checkpoint inspection, drift verification, and safe resume reference"
---

# Checkpoint Recovery

Read this reference for interrupted generation, resume compatibility, environment drift, recovery
wheels, OOB authorization, or a verifier that appears idle.

## Contents

- [Preserve first](#preserve-first)
- [Interpret compatibility](#interpret-compatibility)
- [Migration and provenance](#migration-and-provenance)
- [uv tool recovery builds](#uv-tool-recovery-builds)
- [Validation metadata upgrades](#validation-metadata-upgrades)

## Preserve First

Stop the generator before copying or inspecting a bundle. Preserve a filesystem snapshot or backup
before recovery, especially for a large remote run. Never delete `.eforge-generation/`, edit its
manifests, or use `--overwrite` while a valid recovery may remain.

Use the bundle root—the parent of `data/`:

```bash
eforge checkpoint status <bundle-root> --verbose
eforge checkpoint verify <bundle-root> --verbose
eforge generate --output <bundle-root> --resume
```

Status is read-only static inspection. Verify authenticates all objects and hydrates every
participant into isolated scratch storage without changing the source. Large lifecycle and spool
restores can take minutes; human output reports integrity, initialization, participant `N/M`,
cleanup, and completion. JSON output has no progress text. `--verbose` adds bounded aged-out-parent
examples and detailed drift records.

## Interpret Compatibility

Generation behavior revision 698 separates logical captures on shared appliances.
Revisions 699 and 700 limit Zeek companion references to records visible on the
same capture within its final collection and output windows. Revision 701
attributes routed denials to the enforcing appliance and retains upstream observations.
Revision 702 resolves name and hostname collisions and restricts ASA translation
records to the firewall applying the mapping. Revision 703 trims enforcement
hostnames and orders flat ASA records and connection IDs across UTC New Year,
including restored sort runs.
Preserve an older checkpoint with its original runtime for exact recovery. Use a
fresh output root to regenerate with separate capture paths and receipts.

Resume reports three independent axes:

- `run_identity`: authoritative scenario/seed/formats/target/OOB inputs match or conflict.
- `loadability`: full participant hydration has not run, succeeded, or failed.
- `behavior_change`: `exact`, `none-declared`, `localized`, `material`, or `unknown`.

The backward summary remains `exact`, `load-compatible`, or `incompatible`. Any runtime drift makes
`output_equivalence` `not-guaranteed`, even when EvidenceForge declares no behavior change.

A matching generation fingerprint is required in CLI and Studio. When the fingerprint is
missing or differs, report both engine versions and direct the user to the original engine or
regeneration into a new bundle.

`--resume-policy compatible` is the default. When Python, dependencies, OS, architecture, or other
runtime components differ, the CLI shows both engine versions and asks interactively, defaulting
to no. Noninteractive use stops with guidance. Studio requires a matching runtime. The CLI can
accept runtime drift with `--resume-policy attempt`. Do not supply `attempt` unless the user
explicitly accepts the runtime differences.

`--resume-policy exact` requires the full original fingerprint and preserves the byte-equivalence
guarantee. Every policy requires intact checkpoints, supported state schemas, matching explicit
run inputs, fresh OOB authorization where applicable, and successful hydration.

Omitted scenario and ordinary options adopt the checkpoint's authoritative resolved values. Live
callbacks are different: a checkpoint never grants authorization. For any checkpoint with OOB
hosts, obtain current authorization and repeat every matching `--oob-host` on resume. Never add or
substitute hosts.

## Migration And Provenance

After successful non-exact hydration, resume atomically publishes a migration checkpoint at the
same cursor before another simulated hour. The selected pre-migration recovery remains fallback
until normal rotation. If pre-migration hydration or publication fails, the recovery index and
staged source are restored unchanged.

Subsequent checkpoints and the final manifest record originating/resuming builds, categorized
runtime drift, behavior risk and change IDs, accepted policy, confirmation status, cursor, and
bounded migration lineage. Exact evidence bytes are guaranteed only for exact resume.

## uv Tool Recovery Builds

Find the managed environment with:

```bash
uv tool list --show-paths
```

Install a trusted local recovery wheel into that existing tool environment in place, rather than
creating an unrelated environment:

```bash
EFORGE_TOOL_ENV=/absolute/environment/path/from-the-list
uv pip install --python "$EFORGE_TOOL_ENV/bin/python" --reinstall /absolute/path/to/recovery.whl
"$EFORGE_TOOL_ENV/bin/python" -m evidenceforge checkpoint verify <bundle-root>
```

Here `uv pip` installs into the selected uv-managed tool environment, not the project `.venv` or a
new global location. The `eforge` executable is in that environment's `bin` directory. Preserve the
wheel hash and build digest supplied with the recovery
instructions. Verify first, then resume on the computer holding the original generation. The
remote resume creates its own migration checkpoint; do not copy a locally migrated multi-gigabyte
bundle back.

When a recovery wheel is only an exact-behavior backport, keep using it for that interrupted run.
Do not replace its immutable release tag or infer that a displayed package version alone identifies
the source build; compare the recorded build digest.

## Validation metadata upgrades

The validation decoder recognizes exact package-owned documents from the pre-typed-rule 2.1.0
baseline when the native rendering templates match. Checkpoint resume also requires a matching
generation fingerprint. Resume older checkpoints with the original engine if their fingerprint
differs, or regenerate into a new bundle.
