---
name: eforge-industry-pack
description: >
  Create, extend, tailor, or repair reusable EvidenceForge industry packs through chat. Use this
  skill when the user wants sector-specific personas, processes, applications, destinations,
  traffic cadence, or SMB storage vocabulary for finance, healthcare, technology, or another
  industry; wants to turn repeated scenario content into an industry pack; or wants to author or
  version an industry-pack catalog. Do not use it for a concrete organization's users, systems,
  topology, baseline model, storyline, output, or project config overlay.
---

# EvidenceForge Industry Pack Author

For new work, use Schema 3 drafts through `eforge pack new-draft --kind industry`.
Read `/eforge:references:artifact-lifecycle` before changing published files, assigning versions,
upgrading, adding notes or publishing. Legacy workspace packs remain unclassified until adopted.

Author reusable sector vocabulary that changes deterministic generation behavior. Industry packs
contain all six fixed catalogs and no concrete environment or baseline model.

Offer optional Schema 3 `display_name` during creation and edits when missing; accept refusal
without repeating the question or blocking authoring. Keep `name` unchanged. Read the naming
section in `/eforge:references:artifact-lifecycle` for rules, title operations and legacy upgrades.
If the user wants a suggestion, propose an editable title from known descriptions; apply it
only after their choice. See the lifecycle reference for optional AI naming assistance.

For modeled Mac workstations, read `/eforge:references:evidence-endpoint-macos` for current coverage, existing configuration semantics and unavailable evidence.

Record requested sector-wide requirements under top-level `evaluation.checks` in the industry manifest. Use `eforge schema evaluation --json` and read
`/eforge:references:evaluation-policy` for units, inheritance and comparison examples.

## Establish context

1. Read `/eforge:references:project-context`. Use the current working directory and omit
   `--project-root` unless the user explicitly selects another root.
2. Use `eforge` directly; in a source checkout where it is unavailable, retry with
   `uv run eforge`.
3. Read `/eforge:references:pack-reference` completely before editing a catalog. It is the
   authoritative field, reference, validation, and harness contract.
4. Before building a consumer harness, read `/eforge:references:scenario-core`,
   `/eforge:references:scenario-environment`,
   `/eforge:references:scenario-environment-identities`, and
   `/eforge:references:scenario-baseline-output`. Add
   `/eforge:references:scenario-environment-network` or `/eforge:references:scenario-smb` only
   when the harness needs network visibility or storage behavior.
5. Discover existing packs and built-in process profiles before proposing names:

```bash
eforge pack list --json
eforge info pack_builtin_application_ids
eforge info pack_builtin_dns_tags
```

Inspect any candidate base pack with `pack show --json`. Do not scan package directories to
reconstruct inventory.

Before `pack init` or `pack copy`, require an explicit effective identity from `eforge pack
publisher show --json`. If none exists, ask for the publisher ID/display name and configure the
chosen user or project scope; do not derive a fallback.

## Interview one decision at a time

Determine:

1. The industry boundary and workflows the pack should represent.
2. Whether to start from an empty skeleton or fork the closest existing pack.
3. Whether this is an unshared draft or a complete/shared version.
4. Which personas need distinct work patterns.
5. Which built-in or custom process profiles those personas use.
6. Which applications connect to which named destination services.
7. Whether traffic is weighted, periodic, burst-oriented, or a deliberate mixture.
8. Which bounded, provider-neutral SMB directory, subject, and file-type vocabulary is useful.

Ask only about choices that materially affect the model. Infer ordinary sector details, then state
those assumptions before writing.

## Initialize or fork

Create a new scaffold with `eforge pack new-draft <name> --kind industry --json`.
Fork a source with `eforge pack draft <exact-ref-or-path> --name <name> --json`.
Edit the returned draft path across sessions; preserve its draft ID. Choose X.Y.Z only at
publication. Legacy `pack init`/`copy` remain available when explicitly working in schema 2.

Never edit a packaged pack or overwrite an existing project version.

## Author the catalogs

Keep every fixed file and root key, even when empty. Work in dependency order:

1. Define personas and destinations.
2. Select stable built-in processes or define realistic custom platform processes.
3. Define applications with authoritative persona audiences, process references, and named
   destination/service connections.
4. Define traffic entries that reference applications and their named connections; use low-level
   outbound traffic only for activity without an application process.
5. Define structured weighted, periodic, or burst cadence where the default weekday behavior is
   insufficient.
6. Add bounded storage vocabulary only when the industry commonly produces host-local or
   shared-file activity.

Industry storage entries must remain portable across host file sets, Windows shares, and Samba:
use bounded relative
directory/subject/file-type vocabulary only. Do not put drive letters, POSIX mounts, backing or
advertised filesystem labels, audit policy, credentials, or internal `smb_profiles.yaml` data in an
industry catalog.

Use local IDs inside the pack; the loader qualifies them as
`<publisher>/<pack-name>:<local-id>`. Reference an
export from another pack only where the contract explicitly permits it. Industry packs cannot
declare dependencies on other industry packs.

Make process/application/traffic content a closed, generation-effective chain:

- Every custom process must be eligible on a modeled platform and have realistic executable paths
  and command templates. Windows custom processes and modules carry complete source-native PE and
  signer metadata where applicable. The pack adapter compiles these into the typed deployment
  runtime; project-config-only deployment/release-policy fields are invalid in pack YAML.
- Every application audience must resolve to a persona.
- Every application process reference must resolve to a built-in or local process profile.
- Every application connection must resolve to an exact destination and typed service.
- Every application traffic reference must name an application connection.
- Keep document terms scoped to the process templates that consume them.

Do not add concrete users, systems, groups, topology, services, storage servers/shares/mappings,
email topology, storyline events, red herrings, time windows, output targets, credentials, safety,
OOB authorization, resource policy, evaluation rules, runtime policy, or model files.

Do not put installed-software inventory pools, lifecycle/effect plans, registry handles, channel
IDs, content IDs, or source-instance overrides in an industry pack. Portable process/application
descriptors belong in its catalogs; concrete placement and collection belong downstream.

Use fictional names, `.example` or `.invalid` domains, RFC-reserved public addresses, and private
addresses where appropriate. A pack is untrusted inert YAML: add no hooks or arbitrary assets.

## Validate continuously

For workflow templates and profiles, read `/eforge:references:workflow-authoring`.

After each coherent edit:

```bash
eforge pack validate <project:evidenceforge:industry:name@version> --json
```

Repair every schema, reference, compatibility, collision, containment, or runtime-semantic error
before continuing. Do not dismiss a field because it serializes: prove it participates in the
catalog chain.

At handoff, inspect identity and exports:

```bash
eforge pack show <project:evidenceforge:industry:name@version> --json
```

## Prove composition and runtime behavior

Create a temporary Scenario 2.0 consumer outside the pack root. Select the exact project industry
reference and provide a small scenario-local environment with at least one user of a pack persona
and a compatible system. Include a fixed seed, a one-hour window with warmup, low baseline
intensity, and only the formats needed to observe the authored behavior. Choose a local date and
hour that overlap every cadence behavior the harness is intended to prove. Start narrow cadence
windows after expected interactive-session bootstrap—normally at least ten local minutes after
login—and leave enough time for startup pacing.

Then run:

```bash
eforge resolve <temporary-scenario.yaml> --output <temporary-resolved.yaml> \
  --explain-composition --json
eforge validate <temporary-scenario.yaml>
eforge generate <temporary-scenario.yaml> --output <absolute-temporary-output> \
  --seed 42 --force
```

Use a fresh temporary resolved filename for each attempt; an existing authoritative resolved
document is not overwritten when its identity differs.

Verify from the composition explanation and generated records that the qualified persona, selected
process, application, exact destination/service, and intended cadence appear. If storage was
authored, add a scenario-local storage server/share using the qualified preset and validate with
`--show-storage`. Use the Windows or Linux/Samba consumer platform the pack claims to support;
provider-neutral vocabulary should not require different catalog content.

The standard industry harness uses host and eCAR output. If the user needs Zeek, IDS, or firewall
proof, use the scenario reference to add compatible topology plus a sensor that observes the modeled
path; requesting a network format alone does not create sensor visibility. Always pass an absolute
temporary `--output` so verification never depends on scenario-relative destination behavior.

Do not leave temporary resolved or generated output in the pack. Preserve a consumer scenario only
when the user requests an example or regression fixture.

## Report

Return the exact reference, version rationale, files and exports authored, final digest, validation
result, consumer-harness result, and specific runtime evidence observed. Identify any intentionally
empty catalog and why it remains empty.

## Validation policy

Read `/eforge:references:record-validation` when explaining input checks, evidence acceptance,
structured findings, or compatibility with existing projects.
