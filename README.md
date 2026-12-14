# EvidenceForge

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logos/evidenceforge-fullcolor-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/logos/evidenceforge-fullcolor-light.png">
    <img alt="EvidenceForge logo" src="docs/logos/evidenceforge-fullcolor-light.png" width="400">
  </picture>
</p>

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/Cisco-Talos/EvidenceForge/actions/workflows/ci.yml/badge.svg)](https://github.com/Cisco-Talos/EvidenceForge/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)

Generate realistic synthetic security logs for cybersecurity threat hunting training and research.

For background on the project and why we built it, read our announcement:
[Introducing EvidenceForge: synthetic security logs that don't look (as) fake](https://blog.talosintelligence.com/introducing-evidenceforge-synthetic-security-logs-that-dont-look-as-fake).

See the [deterministic ground-truth contract](docs/reference/ground-truth.md) for authored intent,
actual occurrences, source observation, and prevention semantics.
Evaluation checks process transitions by execution identity and reports source-specific
matching details, timing provenance and explicit diagnostic limits.

## What It Does

EvidenceForge creates multi-format security log datasets from YAML scenario definitions. You
describe an environment—users, systems, network topology, and normal activity—and an optional
attack storyline. EvidenceForge then generates temporally consistent evidence across all selected
formats, complete with cross-referenced identities, sessions, processes, timestamps, and network
connections.

Every generated bundle includes a human-readable `GROUND_TRUTH.md` answer key and
machine-readable `GROUND_TRUTH.json`. New bundles also include `GROUND_TRUTH_EVENTS.jsonl`,
which records authored occurrences, their consequences and per-source evidence expectations.
Baseline-only scenarios explicitly state that no malicious events were generated.

### Key Capabilities

- **Guided scenario authoring** — Agent skills turn exercise ideas into validated scenario
  definitions, environment briefings, reusable packs, and configuration changes.
- **Multi-source evidence generation** — Produce Windows, Linux, macOS workstation,
  EDR, network, IDS, firewall, web, proxy, and email evidence from one scenario.
- **Baseline and storyline modeling** — Combine ordinary user and system activity, benign red
  herrings, and typed attack events in the same dataset.
- **Repeatable generation at scale** — Deterministic seeds, resource forecasts, progress reporting,
  and resumable checkpoints support complex simulations and huge datasets.
- **Validation and quality measurement** — Catch schema, cross-reference, topology, and capacity
  problems before generation, then evaluate schema-5 bundles across five equally weighted
  quality pillars. Legacy schema-3/4 bundles retain their four-pillar evaluation.
- **Reusable environment modeling** — Split scenarios with YAML includes, compose versioned
  industry or organization packs, and apply project-local configuration overlays.

## What Makes EvidenceForge Different

Most synthetic log generators create independent rows or replay isolated templates. EvidenceForge
models activities first, then renders the evidence those activities would leave across different
systems and sensors.

- **Correlated evidence, not independent rows.** A logon, process, file operation, or connection
  retains the same identities and relationships everywhere it is observed, enabling realistic
  pivots between endpoint, identity, network, and application sources.
- **Causal activity, not keyword matching.** DNS lookups precede connections, Kerberos tickets
  precede domain logons, and lifecycle endings follow their beginnings. Required supporting
  evidence is generated automatically instead of being hand-authored as disconnected events.
- **Behavioral and temporal realism.** Bursty user activity, periodic system traffic with jitter,
  day-of-week variation, role-aware services, and benign anomalies create the texture analysts
  expect from real environments.
- **Observation-aware output.** Sensor placement, network direction, collection profiles, source
  clocks, and coherent visibility gaps determine what each source can actually observe.
- **Source-native evidence.** Each output uses the identities, fields, ordering, and lifecycle
  conventions of the source it represents rather than projecting one generic event schema into
  every format.
- **Creative authoring, deterministic rendering.** Agent skills help research and design scenarios,
  while the generation engine makes no LLM calls. The same scenario, seed, formats, and version
  reproduce the same dataset without API costs or model variability.

## What's New in EvidenceForge 3.1.0

EvidenceForge 3.1 cuts the time it takes to generate and evaluate large security datasets.

- **Faster log generation.** In our testing, generating about **2.2 million records** for a
  **48-hour scenario with 85 simulated hosts** took **51 minutes**, down from **2 hours 3 minutes**,
  a **59% reduction**. A **six-hour mixed-OS scenario with 23 hosts** and about **140,000 records**
  went from **12 minutes 47 seconds to 3 minutes 33 seconds**, a **72% reduction**.
- **Faster evaluation.** In a separate test, `eforge eval` processed a **2.2 million-record bundle**
  in **12 minutes 19 seconds**, down from **14 minutes 4 seconds**, a **12.5% reduction** with
  matching evaluation results.

Scenario authors can now model overnight shifts and configure Windows account domains
independently of DNS domains. This release also includes bug fixes. [See the changelog](CHANGELOG.md)

## What's New in 2.0

- **Greater realism across sources**. Endpoint, identity, network, application, and IDS evidence
  now agrees more closely on actors, credentials, processes, timing, network sessions, artifacts,
  and lifecycle boundaries. Analysts can follow investigative pivots with fewer synthetic
  contradictions and more source-native behavior.

- **Full cross-platform SMB2/3 activity**. Model stateful file-share activity across Windows and
  Linux clients and Windows or Samba servers, including storage topology, authentication,
  mappings, mounts, access controls, persistent sessions, and file operations. Correlated Windows
  Security, EDR, Samba audit, network traffic, and Zeek `smb_mapping`, `smb_files`, and `files` logs
  provide complete SMB investigations instead of inferred port 445 activity.

- **Resumable large-scale generation**. Automatic incremental checkpoints, graceful suspension,
  integrity verification, and compatibility-aware recovery make long or multi-week runs easier to
  operate. Interrupted jobs can resume safely without starting over, while improved progress
  reporting, resource forecasting, and performance make large datasets more practical.

- **Reusable environment packs**. Industry packs capture sector-specific applications, roles,
  traffic, and activity patterns, while organization packs define a consistent environment,
  including its identities, assets, services, storage, and background noise. Teams can share these
  packs, and reusing an organization pack across scenarios makes the resulting datasets look like
  different incidents collected from the same real environment.

- **Composable Scenario 2.0 environments**. Scenarios can combine reusable packs with
  scenario-specific content and nested YAML includes. Users can separate stable organizational
  context from individual storylines, customize only what an exercise requires, and avoid
  rebuilding the same environment for every dataset.

- **Self-describing output bundles**. Every generated bundle includes its authoritative resolved
  scenario and generation manifest, recording the effective composition, formats, seed, digests,
  and provenance. Bundles can be evaluated without separately locating the original scenario and
  retain the information needed to understand or reproduce the run.

- **Faster, clearer scenario authoring**. Focused `eforge schema` commands provide exact
  installed-version field definitions and minimal examples, while runtime inventories expose valid
  roles, personas, formats, and IDS signatures. Grouped validation diagnostics and dedicated agent
  skills help authors find and repair the relevant object without navigating the entire scenario
  schema.

- **Earlier detection of invisible or impossible behavior**. Validation now considers deployed
  sources, host roles, sensor placement, observation settings, collection windows, and selected
  output formats before generation begins. Blocking evidence gaps fail early, while intentionally
  valid but entirely invisible activity receives an actionable warning before users commit time
  and resources to a run.

[See the complete changelog](CHANGELOG.md) for detailed release history.

## Supported Log Formats

These tables describe the **current source checkout**. Published installers contain the
capabilities of their release; consult its release notes and `eforge info formats --json`.
The OS being simulated is independent of the computer running EvidenceForge or Studio.

### Host logs by simulated operating system

| Simulated OS | Available host formats | Scope |
| --- | --- | --- |
| Windows workstations and servers | Windows Security (`windows_event_security`), Sysmon (`windows_event_sysmon`), eCAR (`ecar`) | Authentication, process and endpoint activity; Windows-specific registry, module and service evidence where modeled. |
| Linux workstations and servers | Linux syslog (`syslog`), Bash history (`bash_history`), eCAR (`ecar`) | Role-aware authentication, sessions, services, package/scheduler/maintenance activity, interactive Bash and endpoint evidence. |
| macOS 27 arm64 workstations | Endpoint Security (`macos_endpoint_security`), Unified Log (`macos_unified_log`), zsh history (`zsh_history`), explicit interactive Bash history (`bash_history`), eCAR (`ecar`) | Qualified v11 process and bounded file operations; selected workspace, policy-refusal and SSH authentication messages. See [Mac scope and limits](docs/macos.md). |

Host formats stay on their owning platform: a Mac client contacting a Windows server can leave
Windows evidence **on the server**, alongside its own Mac and network evidence. eCAR families vary
by platform; selecting eCAR on Linux or macOS does not create Windows registry/module telemetry.
History requires a modeled interactive shell. macOS 26 and other unqualified Mac targets are not
currently admitted for generation.

### Network sensors and control points

These observe eligible traffic from any simulated OS; they are not additional endpoint OSes.

| Source | Available formats | Deployment requirement |
| --- | --- | --- |
| Zeek | 16 JSON log types: conn, dhcp, dns, files, http, ntp, ocsp, packet_filter, pe, reporter, smb_files, smb_mapping, smtp, ssl, weird and x509 | A configured network sensor with appropriate visibility. Each protocol needs matching modeled activity. |
| Snort/Suricata IDS | Fast-format correlated alerts (`snort_alert`) | A configured IDS sensor and eligible signatures/network evidence. |
| Cisco ASA firewall | Connection, teardown, deny, NAT and threat-detection syslog (`cisco_asa`) | A configured firewall control point; traffic visibility and policy determine its evidence. |

### Application/server logs and artifacts

| Source | Available output | Where it is produced |
| --- | --- | --- |
| Web server | Apache/Nginx combined text or target-specific JSON (`web_access`) | A Windows/Linux host with the `web_server` role. Clients may use any supported OS. |
| Forward proxy | Extended combined text, SOF-ELK® combined text or Splunk-compatible JSON (`proxy_access`) | A Windows/Linux host with the `forward_proxy` role and configured proxy routing. |
| Email | Optional RFC 5322 `.eml` artifacts and manifest, correlated SMTP/network evidence | Configured email routes and authored/background messages; artifacts are separate from log-format selection. |

Selecting a format does not create every source or guarantee a file. Deployment, roles,
activity, collection windows and sensor placement determine what is actually emitted.

The default target uses SIEM-neutral output. `--target sof-elk` produces layouts and source-native
variants suitable for SOF-ELK, including Snare Windows events and year-partitioned RFC3164
syslog. `--target splunk` produces Splunk-friendly Windows event streams and JSON variants for web
and proxy access logs. Formats whose representation does not need to change remain identical
across targets.

See the [Evidence Formats Reference](docs/reference/EVIDENCE_FORMATS.md) for field-level details and
the [Output Target Ingest Guides](docs/output-targets/README.md) for target-specific ingestion and
parser support.

### Modeled macOS workstations

The macOS 27 arm64 model includes qualified process startup,
selected helper families, bounded native filesystem telemetry, interactive history and selected
Unified Log messages. See [Simulating macOS workstations](docs/macos.md) for available sources,
examples, coverage interpretation and explicit limits.

## Quick Start

For the packaged desktop app, follow the [Studio guide](docs/studio.md#install-and-open-studio).
Installers bundle the application and Python runtime; no uv, Node.js/npm, or Rust/Cargo is needed.
Codex is installed separately for assisted authoring, and platform runtime requirements are
covered in the Studio guide.

To run **Studio from this repository**, follow the
[source setup instructions](CONTRIBUTING.md#development-setup) first. Both
`uv run eforge-desktop` and `uv run eforge-studio` start Tauri's development build and require
Node.js/npm, Rust/Cargo, and your platform's native build tools in addition to Python and uv.
These requirements apply even if you only want to use Studio without changing its code.

The commands below cover the traditional source-checkout CLI and chat-skill workflow.
The CLI alone does not require Studio's Node.js/npm or Rust/Cargo toolchains.

> [!IMPORTANT]
> **Windows Studio:** Keep active workspaces and generated runs on local NTFS storage, such as `%USERPROFILE%\EvidenceForge`; OneDrive and other cloud-synced locations are unsupported. See [storage guidance](docs/studio.md#start-with-a-workspace).

macOS and Linux are the primary supported host platforms. Native Windows runs Python directly,
without WSL; generation output, checkpoint workspaces, and temporary storage must use local NTFS
paths without junctions or other reparse points. Windows checkpoints use native write-through
publication; CI validates simulated power-loss recovery, not physical hardware guarantees. See [Windows platform details](docs/design/native-windows-filesystem.md)
for tested runtimes and filesystem limits.

```bash
# Install EvidenceForge from the source checkout
git clone https://github.com/Cisco-Talos/EvidenceForge.git
cd EvidenceForge
uv sync

# Install skills. You can choose either project- or user-level skills, or both

# Install the project-local skills for Claude Code and ChatGPT/Codex
# (for the current directory/project only)
uv run eforge install-skills

# Install the user-level skills for Claude Code and ChatGPT/Codex
# (for all user projects)
uv run eforge install-skills --global
```

In Claude Code, create a new exercise or try the bundled branch-office scenario:

```text
/eforge scenario
/eforge generate scenarios/branch-office-example/scenario.yaml to ./output
/eforge evaluate ./output
```

In ChatGPT or Codex, use the corresponding `eforge-scenario`, `eforge-generate`, and
`eforge-evaluate` skills.

Checkpoint-enabled runs can be inspected, stopped safely after the current simulated hour, and
resumed from another terminal:

```bash
uv run eforge checkpoint status ./output
uv run eforge checkpoint verify ./output
uv run eforge checkpoint suspend ./output
uv run eforge generate --output ./output --resume
```

## Agent Skills (Recommended)

EvidenceForge provides skills for the creative and interactive parts of the workflow. They guide
scenario and pack authoring, invoke the deterministic CLI when appropriate, interpret results,
and help repair problems without adding LLM calls to generation itself.

| Workflow | Claude Code | ChatGPT/Codex | Purpose |
|----------|-------------|---------------|---------|
| Scenario authoring | `/eforge scenario` | `eforge-scenario` | Create or revise a validated exercise and its environment briefing |
| Scenario validation | `/eforge validate` | `eforge-validate` | Explain validation failures and repair authored scenarios when requested |
| Log generation | `/eforge generate` | `eforge-generate` | Generate, monitor, verify, and troubleshoot an existing scenario |
| Quality evaluation | `/eforge evaluate` | `eforge-evaluate` | Score generated evidence, interpret results, and review realism |
| Pack discovery and lifecycle | `/eforge pack` | `eforge-pack` | Find, inspect, validate, initialize, and copy reusable packs |
| Industry-pack authoring | `/eforge industry-pack` | `eforge-industry-pack` | Create reusable sector-specific personas, applications, traffic, and storage vocabulary |
| Organization-pack authoring | `/eforge organization-pack` | `eforge-organization-pack` | Create reusable users, systems, topology, services, and baseline activity |
| Pack releases | `/eforge pack-release` | `eforge-pack-release` | Build, inspect, import, hydrate, and verify portable `.efpack` releases |
| Configuration | `/eforge config` | `eforge-config` | Inspect or tailor project-local personas, applications, traffic, and other generator data |

By default, `uv run eforge install-skills` installs both integrations for the current project under
`.claude/commands/eforge/` and `.agents/skills/eforge-*`. Use `--global` for user-wide installation,
or select one integration with `--agent claude` or `--agent chatgpt`; `--agent codex` remains an
alias for `--agent chatgpt`.

## CLI Reference

For scripted or non-interactive use:

| Command | Description |
|---------|-------------|
| `eforge generate <scenario.yaml> -o <dir> [--seed N]` | Forecast resources, then generate logs with 24-hour checkpoints; `--seed` overrides the scenario seed |
| `eforge checkpoint status <bundle-root> [--verbose\|--json]` | Thoroughly inspect recovery health, compatibility, cursor, and managed storage without resuming |
| `eforge checkpoint verify <bundle-root> [--verbose\|--json]` | Read-only full hydration with phased progress and behavior/runtime drift diagnostics |
| `eforge checkpoint suspend <bundle-root>` | Ask an active checkpoint-enabled generator to stop safely after its current simulated hour |
| `eforge validate <scenario.yaml>` | Validate schema and cross-references, and always print a machine-aware memory and disk forecast |
| `eforge resources predict <scenario.yaml> [--destination <dir>] [--checkpoint-hours N] [--json]` | Predict generated-data size, peak memory, and disk requirements without generating output or running validation |
| `eforge resolve <scenario.yaml> -o <resolved.yaml> [--explain-composition]` | Compile an authoritative, self-contained scenario without generating logs |
| `eforge pack <command>` | Discover, author, lock, validate, package, inspect, import, or hydrate industry and organization packs |
| `eforge eval <output_dir> [-s <scenario.yaml>] [--policy-from <scenario.yaml>] [--memory-budget-mib 256] [--scratch-dir <directory>]` | Evaluate quality; new bundles use their adjacent resolved scenario, while legacy bundles require `--scenario` |
| `eforge info [field]` | Show installation info, config paths, and data inventories. Pass a dot-path field for a specific value (e.g., `eforge info personas`). Use `--fields` to list available fields, `--json` for machine output. |
| `eforge schema <selector> [--json]` | Show one focused installed-version authored-scenario contract, such as `evaluation`, `environment.network_identities` or `event.email_read`. |
| `eforge validate-config` | Validate config files for cross-reference integrity. Use `--json` for machine output. |
| `eforge install-skills [--agent all\|claude\|chatgpt\|codex] [--global]` | Install project-local or user-wide agent skills; defaults to all agents (`codex` aliases `chatgpt`) |
| `eforge version` | Show version |

Useful `generate` flags include `--verbose` / `--debug`, `--formats` / `-F`,
`--target default|sof-elk|splunk`, `--resume`, `--overwrite`, and `--checkpoint-hours N`. The
default checkpoint cadence is 24 simulated hours; `0` disables new checkpoints. `validate` accepts
the same checkpoint-cadence option so its resource forecast reflects the intended run.

`resources predict` uses the same calibrated forecast as validation and generation. Run from
the project root to use its packs and overlays; `--project-root` explicitly overrides that
working-directory context. Use `--destination` to check the filesystem where output will be saved. Its JSON report includes estimate ranges, resource pressure, and a
machine snapshot. Prediction availability does not certify scenario validity; validate separately.

Resume defaults to `--resume-policy compatible`. It attempts environment drift such as Python,
dependency, OS, and architecture changes, while preserving hard integrity, state-schema, immutable
run-input, and fresh OOB-authorization boundaries. Material or unknown EvidenceForge behavior
changes require interactive confirmation (default no) or explicit `--resume-policy attempt` after
read-only verification; exact policy retains the byte-equivalent fingerprint requirement.

See [Generation Checkpoints and Resume](docs/reference/GENERATION_CHECKPOINTS.md) for recovery and
filesystem-safety details, and the [Output Target Ingest Guides](docs/output-targets/README.md) for
target-specific layouts and parser support.

All commands accept `--help` and `-h` for usage information.

## Customizing Configuration

EvidenceForge uses a large data-driven configuration catalog for DNS, applications, personas,
traffic profiles, source behavior, timing, and more. Customize it through a project-local overlay
at `.eforge/config/`; project changes remain separate from the installed defaults and survive
package upgrades.

The recommended approach is the agent skill (`/eforge config` in Claude Code or `eforge-config` in
ChatGPT/Codex):

```text
/eforge config inspect my project overlay and explain which defaults it changes
```

For the overlay workflow, manual editing, and cross-file dependencies, see
[Customizing Configuration](docs/reference/CUSTOMIZING_CONFIG.md).

## Reusable Industry and Organization Packs

Scenarios can compose exact-version industry or organization packs while still supporting
monolithic authoring. Industry packs provide reusable sector-specific behavior and vocabulary;
organization packs can provide a concrete environment and baseline activity. The skills are the
recommended way to discover, select, author, and release packs.

Bundled industry packs:

- `finance` v1.0.0
- `healthcare` v1.0.0
- `technology` v1.0.0

Bundled fictional organization packs:

- `metrolink-specialty-care` v1.0.0
- `northstar-health` v1.0.0 and v1.1.0; v1.1.0 adds cross-platform SMB storage

Use `/eforge pack` or `eforge-pack` to inspect the available inventory. For the underlying
composition and lifecycle contract, see
[Reusable scenario packs](docs/reference/SCENARIO_PACKS.md).

## Workflow Catalog

EvidenceForge ships 24 deterministic activity templates. A workflow connects
modeled people, applications, files, and services so the resulting host and
network records describe the same activity.

| Workflow family | Available activities |
| --- | --- |
| Email and documents | Single replies, threaded conversations, CSV creation and delivery, attachment opening, and review-and-return. |
| Shared folders and local work | SMB reads, updates, and handoffs, plus local build/test and script-test loops. |
| Web and routine operations | Prepared-file opens, downloads, form submissions, repository and dependency sync, health checks, remote service diagnostics, Linux package maintenance, and foreground commitments. |
| Server operations | Linux web-service checks, SMB backup and archive verification, PostgreSQL replication diagnostics, Postfix queue and delivery probes, and Windows AD replication diagnostics. |
| Storyline exercise | An inert CSV attachment open that can trigger a follow-up email. |

The default workstation profile schedules eligible email replies, CSV sends,
shared-file handoffs, builds, and script tests. Packs and scenarios can select
another profile, adjust individual assignments, or opt out with `profile: none`.
Enable the server workflows explicitly through a pack or scenario assignment.
See the [workflow authoring skill reference](commands/eforge/references/workflow-authoring.md)
for the catalog, prerequisites, and milestone names.

## Data Quality Evaluation

Input validation and evidence evaluation are separate. `validate-config`, `validate`, `resolve`,
and `generate` preflight packaged contracts; `eval` checks emitted records. Acceptance requires
100% schema compliance and objective record correctness. Realism diagnostics do not relax these
gates. Existing scenario/overlay/pack interfaces remain supported; rules and thresholds are
package-owned. See [record validation](docs/reference/RECORD_VALIDATION.md).

EvidenceForge can evaluate a generated bundle across five complementary quality pillars for schema-5 bundles:

| Pillar | Weight | What it measures |
|--------|--------|-----------------|
| Parseability | 20% | Source conformance and format constraints |
| Plausibility | 20% | Values, cross-source agreement, distributions, diversity, and anomaly rates |
| Causality | 20% | Event presence, ordering, authored-intent reconciliation, and investigative pivots |
| Timing | 20% | Attack-chain timing, burstiness, regularity, diurnal patterns, and event rates |
| Ground Truth Agreement | 20% | Deterministic action/source expectations compared with actual evidence (95% minimum) |

Applicable hard gates must pass; aspirational targets show where quality can improve without
turning every shortfall into a failure. Measures that do not apply to a dataset are reported as
unavailable rather than receiving an automatic perfect score. Ground Truth Agreement explicitly
scores legitimate zero-check actions at 100%, with scope and counts. Legacy schema-3/4 bundles
retain four-pillar evaluation and original weighting. See [ground-truth contracts](docs/reference/ground-truth.md).

Volume adequacy compares distinct campaign and background records on the same sources and
reports red-herring records separately. The diurnal diagnostic uses one active minute per
modeled user and reports the contributing sources, local hours and off-shift minutes.
Anomaly rate reports detections by source and proxy outcome. A numeric anomaly score requires
an independently measured reference for the observed source mix and suspicious-noise setting.
Historical bundles with ambiguous HTTP ownership report raw counts and the attribution limit.

```bash
uv run eforge eval ./output
```

## Development

EvidenceForge Studio is the local Tauri desktop app for scenario authoring and generation jobs.
Native developer builds target Apple Silicon macOS, Ubuntu 24.04 ARM64/x86_64 and Windows 11
x86_64. Linux installers remain previews pending desktop acceptance. The Windows NSIS installer
is published unsigned, with remaining Windows 11 desktop acceptance checks tracked in `TODO.md`.
Engine and CLI platform support is described above.

See [Contributing](CONTRIBUTING.md#development-setup) for all build/test environment setup,
source launches, installer builds, test tiers, coding conventions and external-parser validation.

## Documentation

- [Studio Guide](docs/studio.md) — Installation, authoring, generation, evaluation, updates,
  and backup/restore
- [Authored Artifact Lifecycle](commands/eforge/references/artifact-lifecycle.md) — Drafts,
  immutable local releases, linked upgrades, and portable scenario/pack archives
- [Scenario Reference](docs/reference/scenario-reference.md) — Scenario fields, includes, typed
  events, and validation rules
- [Simulating macOS workstations](docs/macos.md) — Sources, examples, file telemetry and scope
- [Evidence Formats Reference](docs/reference/EVIDENCE_FORMATS.md) — Output layout, log types,
  field details, and known limitations
- [Reusable Scenario Packs](docs/reference/SCENARIO_PACKS.md) — Industry and organization pack
  composition and lifecycle
- [Customizing Configuration](docs/reference/CUSTOMIZING_CONFIG.md) — Project-local configuration
  overlays and data catalogs
- [Generation Checkpoints and Resume](docs/reference/GENERATION_CHECKPOINTS.md) — Safe suspension,
  recovery, status, storage, and filesystem behavior
- [Studio State Upgrades and Recovery](docs/studio-state-upgrades.md) — UI state contracts,
  verified backups, interrupted-upgrade recovery and native release gates
- [Output Target Ingest Guides](docs/output-targets/README.md) — Default, SOF-ELK, and Splunk
  layouts, parsing, and ingestion
- [Adversarial Payload Testing](docs/reference/adversarial_payload.md) — Safe synthetic payload and
  callback-testing workflow
- [Credential Spillage Modeling](docs/reference/spillage.md) — Synthetic credential leakage and
  evidence-surface behavior
- [Configuration Compatibility](docs/reference/config-compatibility.md) — Legacy configuration
  normalization and compatibility rules
- [External Parser Validation](docs/external-parser-validation/README.md) — SOF-ELK and Splunk
  validation harnesses
- [Architecture](docs/ARCHITECTURE.md) — Generation architecture and ownership contracts
- [Changelog](CHANGELOG.md) — Release history
- [Contributing](CONTRIBUTING.md), [Security](SECURITY.md), and
  [Code of Conduct](CODE_OF_CONDUCT.md) — Project contribution and security policies
- [Agent Development Conventions](AGENTS.md) — Repository conventions for coding agents

## Contributing

Before opening a pull request, please open an issue describing the problem or proposed change and
wait for the approach to be discussed with the maintainers. This helps avoid work on changes that
do not fit the project direction; pull requests submitted without prior agreement may be closed.
Once an approach is agreed, follow [CONTRIBUTING.md](CONTRIBUTING.md) for development, testing, and
submission requirements.

## Acknowledgements

SOF-ELK® is a registered trademark of Lewes Technology Consulting, LLC. Used with permission.

## License

[MIT License](LICENSE) - Copyright (c) 2026 Cisco Systems, Inc.
