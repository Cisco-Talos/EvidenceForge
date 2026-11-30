# AGENTS.md - EvidenceForge

This document provides AI coding agents with everything needed to write consistent, idiomatic code for the EvidenceForge project.

## Project Overview

EvidenceForge generates realistic synthetic security logs for cybersecurity threat hunting training and research. The system uses a two-phase hybrid architecture:

**Phase 1 - Scenario Creation (Skill-assisted):** AI agent skills guide users through scenario creation via structured interviews. Skills research TTPs via MITRE ATT&CK, expand high-level descriptions into detailed execution plans, and output structured YAML scenario files with companion research markdown.

**Phase 2 - Log Generation (Deterministic):** Generation engine executes the detailed scenario plan WITHOUT any LLM calls, producing large-scale, temporally consistent datasets across multiple log formats (Windows Event Logs, Zeek, Syslog, Snort/Suricata, web logs) with coordinated cross-references (matching LogonIDs, PIDs, session data).

This architecture combines LLM flexibility/realism with deterministic speed, cost-efficiency, and reproducibility.

**Key Principle:** The `eforge` CLI is a deterministic tool. Creative/interactive work happens through AI agent skills, not built-in LLM calls. Phase 2 is a deterministic renderer that executes the plan. Never call LLMs during generation. LLM integration is not built-in; scenario creation uses skills outside the generation engine.

**Storyline Events (Phase 8.4):** Storyline entries use typed `events` lists, not free-text keyword matching. Each event has a `type` field (`process`, `logon`, `connection`, `ssh_session`, etc.) with per-type validated fields. The `activity` field is documentation only (for GROUND_TRUTH.md). See `docs/reference/scenario-reference.md` for the full event type reference.

**Baseline Realism:** The baseline engine includes: Hawkes self-exciting temporal model for bursty user activity (parameters derived from persona risk_profile), periodic+jitter timing for system/service traffic, day-of-week variation (Monday login storms, weekend near-zero), 26 legitimate lateral movement patterns (backup, monitoring, AD replication, app→DB, etc.), process→network correlation (browsers→HTTPS, DB clients→SQL, etc.), enriched stale account noise (Kerberos failures, lingering tasks, service startup failures), network-level red herrings (suspicious DNS, unusual outbound, scan overlaps), Linux syslog depth (18 categories including SSH login/key exchange, apt/dnf, systemd timers, logrotate, journald), diversified command pools with per-user parameterization, and entity lifecycle validation (boot time tracking, PID existence checks). Lateral movement patterns are conditional on environment topology — assign `roles` to systems to enable specific patterns.

**Causal Expansion Engine:** The `CausalExpansionEngine` (`src/evidenceforge/generation/causal/`) auto-generates prerequisite and consequent events via composable rules. DNS lookups before TCP connections, Kerberos/DC-bundle TGT/TGS evidence before domain logons, ProcessAccess after lsass injection, and supplementary audit events from command-line patterns are all handled automatically — scenario authors should NOT manually specify these as prerequisites. Authors CAN still specify these event types when they are part of the attack narrative itself (e.g., DNS tunneling, golden ticket forging). The validator warns on potentially redundant manual specifications. See `docs/ARCHITECTURE.md` § Causal Expansion Engine for implementation details.

## MANDATORY: Project Memory Workflow

**CRITICAL: Read this section first before doing ANY work on this project.**

This project uses `TODO.md` as the durable roadmap and backlog. It also uses
tracked worklogs under `docs/worklog/` for multi-session effort memory. This is
designed to preserve agent continuity without forcing every branch to edit the
same high-conflict roadmap file.

### Required Workflow for Every Session

1. **START OF SESSION (BEFORE ANY WORK):**
   - **ALWAYS read `TODO.md` first** to understand:
     - What phase/milestone the project is in
     - What durable backlog items remain
     - Which worklogs contain active handoff context
   - If `TODO.md` references a relevant worklog, read that worklog before
     changing code.
   - If `TODO.md` doesn't exist, create it with the initial durable roadmap
     based on the PRD.

2. **DURING NORMAL TASK WORK:**
   - Do **not** edit `TODO.md` just to mark a task as started, in progress, or
     completed.
   - For one-shot fixes, use commits, PR descriptions, and final response notes
     as the task record.
   - For multi-session efforts, assessment loops, investigations, or branch-local
     progress that future agents need, create or update one focused worklog under
     `docs/worklog/`.
   - Use one worklog per effort, named `YYYY-MM-DD-<effort-slug>.md`.

3. **WHEN TO UPDATE `TODO.md`:**
   - Add, remove, or reprioritize durable backlog items.
   - Record a milestone-level completion or major roadmap pivot.
   - Reconcile roadmap state during release/integration work.
   - Replace detailed progress history with a short pointer to a worklog or
     changelog entry.

4. **WHEN ADDING NEW WORK:**
   - If it is durable product/project work, add it to `TODO.md`.
   - If it is branch-local execution detail, loop history, command output,
     review notes, or handoff context, add it to a worklog instead.

### Changelog Workflow

When a phase is fully complete, collapse its tasks in `TODO.md` to a 2-3 line
summary and move the detailed release history to `CHANGELOG.md`. Keep ongoing
handoff details in `docs/worklog/` until they are no longer useful.

## Tech Stack

**Core:**
- Python 3.12+ (required for the supported runtime and typing features)
- uv for package management, virtual environments, and script running
- Pydantic v2 for all data validation and schema management

**CLI & Output:**
- Typer for CLI framework (excellent Pydantic integration)
- Rich for progress bars, tables, and console formatting
- Jinja2 for log format templates
- PyYAML for configuration/scenario parsing
- pytz for timezone handling (UTC internal, configurable output)

**Testing:**
- pytest with pytest-cov, pytest-asyncio, pytest-mock, pytest-benchmark
- Default test runs should avoid coverage instrumentation: use `uv run pytest`
  for normal local and feature-PR validation. Coverage is a release/readiness
  gate before `dev` → `main`, run explicitly with
  `uv run pytest --cov=evidenceforge --cov-report=term-missing --cov-report=xml --cov-fail-under=70`.
- Separate test markers: `@pytest.mark.slow` for the extended release gate and
  `@pytest.mark.soak` for exceptional million-entry, multi-week, exhaustive-matrix, or full-demo
  workloads. Neither runs by default. Keep narrow correctness and lifecycle
  contracts in the routine gate; put distinct but expensive fault matrices,
  fresh-process determinism checks, and representative end-to-end generation in
  `slow`. Slow and soak are mutually exclusive tiers. Soak tests are diagnostic
  and are not routine or release gates. Run
  slow and soak tests with `--no-cov` because coverage instrumentation makes
  generator workloads much slower.
- Do not combine `-m slow` or `-m soak` with coverage during release validation. Extended
  tests are intentionally run with `--no-cov`; coverage is measured on the
  default non-slow suite.
- Run soak tests only for a relevant scalability, duration, or exhaustive-path
  change with `uv run pytest -m soak --no-cov`. Run the extended release tier
  with `uv run pytest -m slow --no-cov`.
- Enforced release coverage gate: 70% minimum. Aspirational target: 95%+ overall
  and 95%+ for the core generation engine.

**Format Support:**
- Pydantic-validated bounded record predicates for format validation
- Standard library json/csv for text formats
- XML output via string templates (no python-evtx dependency)

## Dependency Management

Use `uv` for all dependency management (never `pip`). `pyproject.toml` is the source of truth.

## Code Style & Standards

### General Principles
- **Type hints everywhere** — all functions, methods, and variables must have type hints
- **Pydantic for data** — use Pydantic models for any structured data (configs, scenarios, API responses)
- **Explicit over implicit** — prefer clarity over cleverness
- **Fail fast** — validate inputs early, fail with clear error messages
- **No magic** — avoid metaclasses, dynamic imports, or other "clever" patterns unless absolutely necessary

### Commits
- **Conventional Commits** — prefix every commit message with a type: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`. See [CONTRIBUTING.md](/CONTRIBUTING.md#commit-messages) for details and examples.

### Versioning (Semantic Versioning)

`pyproject.toml` is the authoritative EvidenceForge product version. Studio and its bundled engine
share the same release. The Python version is declared in three places that must always match:
- `pyproject.toml` → `version = "X.Y.Z"` or a canonical PEP 440 prerelease
  (`"X.Y.ZaN"`, `"X.Y.ZbN"`, or `"X.Y.ZrcN"`)
- `src/evidenceforge/__init__.py` → the same exact version
- `uv.lock` → updated automatically by `uv sync` after editing `pyproject.toml`

After updating these, run `uv run python scripts/sync_studio_version.py` to synchronize Studio's
`desktop-ui/package.json`, `package-lock.json`, `src-tauri/tauri.conf.json`, `Cargo.toml` and
`Cargo.lock`. Include these derived artifacts in the same release bump commit. Source launches
and app builds synchronize automatically; Studio CI and release publishing reject mismatches via
`uv run python scripts/sync_studio_version.py --check`. Compatible features and fixes in Studio
also count toward the product's minor/patch bump under the rules below.

For prereleases, use Python's canonical PEP 440 spelling and a tag with the same version:

| Stage | Python version / About | Git tag | Studio npm/Cargo/Tauri version |
|-------|------------------------|---------|-------------------------------|
| Alpha | `2.2.0a1` | `v2.2.0a1` | `2.2.0-alpha.1` |
| Beta | `2.2.0b1` | `v2.2.0b1` | `2.2.0-beta.1` |
| Release candidate | `2.2.0rc1` | `v2.2.0rc1` | `2.2.0-rc.1` |

Always include the prerelease number. Do not use bare `2.2.0a`, alternate Python spellings such
as `2.2.0-alpha.1` or `2.2.0-rc1`, or leading zeroes in version components or prerelease numbers;
build tooling normalizes those spellings and would make the source declarations disagree.
The synchronizer owns the SemVer conversion. Storage schema versions and private runtime
identities remain independent of the product release version.

**Bump rules (SemVer):**

| Commit type(s) on branch | Bump |
|--------------------------|------|
| Any breaking change | MAJOR (`x+1.0.0`) |
| Any non-breaking `feat:` commit | MINOR (`x.y+1.0`) |
| Only `fix:` / `docs:` / `test:` / `refactor:` / `chore:` | PATCH (`x.y.z+1`) |

A user-approved product-generation milestone may deliberately advance the major
version while preserving compatibility. Record the rationale and compatibility
scope in `CHANGELOG.md`; agents must not infer this exception from feature size.
The user selected 3.0 on November 10 for Studio and mixed-OS simulation support.

**When to bump:** For a stable release, once per PR from `dev` to `main`, on the `dev` branch,
as the last commit before opening that PR. Prereleases are an explicit exception: alpha, beta,
and RC versions may be prepared and published from `dev` without merging into `main`.
Make one version/changelog commit for each prerelease snapshot. Do not bump on feature branches
or per implementation commit. Preparing guards or packaging does not itself authorize a version
bump or publication; wait for an explicit release request.

**Prerelease flow:** Choose the upcoming stable version using the SemVer bump rules, then append
`aN`, `bN`, or `rcN`. Keep that base version through the prerelease series unless scope changes
require a different SemVer target. Increment the stage number for each new published snapshot;
never overwrite a published tag or replace its build. Synchronize all Python and Studio versions,
and commit the changelog with the version bump on `dev` (for example,
`chore: bump version to 2.2.0a1`). Push the versioned source to `dev`. Dispatch Release from
`dev` with `source-sha` set to the full candidate commit to qualify it. The workflow validates
the version and remote `dev` ancestry, runs release gates alongside native installer
builds, and records the qualified installer artifacts. Release checks reuse verified results
for matching source and execution profiles. After explicit publication authorization,
dispatch Release from `dev` with `qualification-run` set to the successful run ID. The publisher
verifies the receipt and publishes those installers as a **pre-release** with **latest** disabled.
Document supported platforms, external requirements, signing/notarization status, known
limitations, and validation evidence. Retain the applicable release and native acceptance gates;
alpha status does not close outstanding gates.
Use the workflow to create prerelease tags. A normal push to `dev` does not publish a release.
When the stable release is ready, remove the prerelease suffix (for example, `2.2.0rc1` → `2.2.0`)
on `dev` and follow the normal `dev` → `main` release path. Do not increase the base version again
solely because prereleases were published.

**How:** Before running `gh pr create` targeting `main`, inspect `git log main..dev --oneline`, determine the correct bump, update both Python version files, run `uv sync` to regenerate `uv.lock`, then run `uv run python scripts/sync_studio_version.py`. Commit the Python and derived Studio version artifacts together with CHANGELOG.md (see below) with:
```
chore: bump version to X.Y.Z
```

**Changelog update (required with every version bump):** as part of the same bump commit, prepend a new `## vX.Y.Z (YYYY-MM-DD)` section to `CHANGELOG.md` summarizing every commit since the previous version entry. Drive the summary from `git log main..dev --oneline` (or `git log vPREV..HEAD --oneline` if tagged). Group related commits into themed subsections (e.g., "Explicit proxy path modeling", "TLS & X.509 realism", "CLI & config"), cite the short SHAs inline in parentheses, and skip pure merge commits and unrelated dependabot bumps. Version-bump-only releases (no code changes) still get an entry noting that. The changelog entry and the version bump land in the same commit.

**Release automation:** `.github/workflows/release.yml` checks stable release PRs to `main`.
It rejects prerelease versions on that entry point and reused tags. On pushes to `main`, it
publishes the stable version from the exact merged commit, creating its annotated tag after the
build succeeds. A prerelease qualification dispatch from `dev` runs the same gates.
A separate authorized dispatch publishes the qualified commit and derives the annotated
`vX.Y.ZaN`, `vX.Y.ZbN`, or `vX.Y.ZrcN` tag from the canonical product version.
Both paths require synchronized Python/Studio metadata and a nonempty versioned changelog entry.

The workflow calls the existing CI and slow/portability workflows on the exact snapshot, with
70% Linux routine coverage, native macOS, both Linux architectures' and Windows Studio/state-recovery
gates, and slow tests without coverage. It builds the Apple Silicon DMG, native Ubuntu 24.04
ARM64/x86_64 AppImages and the unsigned Windows x86_64 NSIS setup, each with a checksum. It verifies
isolated packaged CLI/resources, app and helper startup and checkpoint resume on every target.
It also checks AppImage GStreamer plugins, DMG integrity and both Windows install scopes with
uninstall, then publishes only after every required job succeeds.
Publication uses the qualified installer artifacts, creates/resumes a commit-bound draft, downloads
and verifies uploaded bytes, and publishes the complete release. Only publication jobs have
repository write permission. Existing published releases are verified and left unchanged.

Remote tags are immutable release history. Never force, delete/recreate, or move a release tag,
or replace published binaries. If publication fails, rerun **failed jobs** in the original Actions
run to reuse the verified build. A partial draft is retained and matching assets are reused;
differing draft assets fail rather than being overwritten. If a published version needs a change,
use the next prerelease number or correct stable SemVer bump. Existing historical releases not
created by this pipeline are not adopted automatically. If a failure before asset upload requires
a workflow correction, the manual recovery entry point can use the corrected dev workflow against
the existing annotated prerelease tag. Every gate, build and publisher checks out its validated
original commit; tags remain immutable. See [release instructions](docs/releases.md).
Stable releases build and publish in one run. Prereleases reuse the successful qualification's
installer artifacts and receipt, retained for 14 days. Publication requires
the macOS DMG, both Linux AppImages, the Windows setup EXE and all four SHA256 files. Each release
snapshot's own `scripts/release_pipeline.py` defines its required set. Snapshots made before
Windows releases keep their three-installer contract. The read-only Installer Builds workflow
also creates preview artifacts for every platform, including Windows, without tagging or publishing. Windows 11
desktop acceptance remains a user gate before declaring Windows release testing complete.

**Manual recovery (fallback only):** inspect the failed run and draft before taking any action.
Prefer rerunning failed jobs. If Actions is unavailable, build and verify from the exact intended
release commit, retain all required gates and immutable tags, and attach every verified installer
before publishing a draft. Do not create a release containing only source archives as a shortcut.

The version on `dev` between stable releases may represent an unreleased bump or a published
prerelease of the next stable version. `main` remains at the previous stable release until the
stable release PR lands. Feature branches never touch the version.

### Linting
- **Before committing:** always run `uv run ruff check .` and `uv run ruff format --check .` and fix any errors. A `pre-commit` hook enforces this, but verify manually when in doubt.
- Ruff configuration is in `pyproject.toml` — do not add `# noqa` comments without justification.

### Formatting
- Line length: 100 characters
- Indentation: 4 spaces
- Double quotes for strings (except to avoid escaping)
- Import order: stdlib, third-party, local (enforced by ruff's `I` rules)

### Type Hints
- Use modern Python 3.12+ built-in types: `list[User]`, `dict[int, str]` — not `typing.List`, `typing.Dict`
- Use `X | None` — not `Optional[X]`
- Always include return types on function signatures
- Annotate variables when the type isn't obvious from the assignment

### Docstrings
- Google-style docstrings for public functions/classes. Test functions: name is the doc.

### Error Handling
- Define specific custom exceptions inheriting from `EvidenceForgeError` base
- Place exceptions in appropriate modules (`models/scenario.py`, `generation/engine.py`, `validation/schema.py`)
- Provide actionable error messages: say what's wrong and how to fix it
- Never catch bare `Exception` — always use specific types

### Logging
- Use `logging.getLogger(__name__)` in every module
- Use `%s` formatting, not f-strings (lazy evaluation)
- Console output: `warning` and `error` only (configurable via `logging.console_level`)
- File output: all levels based on `logging.level` config (default: `info`); file location: `{output_dir}/generation.log`
- Never log secrets, credentials, or full exception tracebacks to users
- Log retries at DEBUG, final failure at ERROR, progress milestones at INFO

### Pydantic Models
- Use `Field()` for descriptions and constraints
- Use `field_validator` for complex validation
- Set `extra="forbid"` to catch typos/unknown fields
- Use `frozen=True` for immutable configs
- Provide clear error messages in validators

### Path Handling
- Always use `pathlib.Path`, never string paths. Resolve paths early at boundaries.

## Generation Realism Patterns

These rules prevent the recurring anti-patterns that make generated data look synthetic. Apply them to ALL generation code — engine, emitters, baseline, storyline.

### 1. Compute once, use everywhere
Derived values (hostname, hash, domain) must be computed **once** and attached to the SecurityEvent. Emitters must **never** independently derive shared values via `REVERSE_DNS`, `hashlib`, or RNG. If two log formats need the same value (e.g., DNS query domain = SSL SNI = proxy hostname), it must come from a single source on the event object.

**Anti-pattern:** Each emitter does its own `REVERSE_DNS.get(dst_ip)` → produces inconsistent results.
**Correct:** Resolve hostname once in `generate_connection()`, pass to all downstream consumers.

### 1a. Fix root causes at the owning layer
When generated output is wrong, fix the root cause where that truth is owned. Do not patch symptoms in one emitter when the bad value, timing, routing, or correlation was created upstream. Prefer canonical context, state, planner, generation, routing/visibility, or data-config fixes over emitter patches when the issue involves shared event truth, actor/session/process ownership, timing, correlation IDs, source/destination semantics, or cross-source evidence. Do not force every fix into context objects: bad event ordering belongs in planner/generator timing, bad host visibility belongs in routing/visibility, bad enumerables belong in YAML config + loaders/validation, and bad source-native formatting belongs in emitters/templates.

**Anti-pattern:** A Windows emitter rewrites a bad LogonID or source IP just before rendering.
**Correct:** The planner/generator builds the right `AuthContext`/state relationship, and the emitter renders the source-native view of that already-correct event.

### 1b. Add correlated sources through canonical events
When adding a new correlated log source or expanding an existing one, target the canonical event/context/state layer first, then add the emitter as a source-native renderer. New integrations should reuse or extend `SecurityEvent` contexts, state relationships, causal/timing rules, visibility/routing rules, and data-driven config so the new source agrees with existing evidence by construction. Avoid private low-level emitter pipelines for evidence that must correlate with auth, process, network, file, registry, DNS, proxy, firewall, IDS, or other shared activity. Direct emitter-only generation is acceptable for purely source-local health/status noise, source-specific rendering details, or explicit raw escape hatches that do not need cross-source correlation.

**Anti-pattern:** A new EDR-like source independently invents process IDs, parent images, hashes, and connection tuples inside its emitter.
**Correct:** The source renders existing `ProcessContext`, `NetworkContext`, `FileContext`, state IDs, and causal relationships, adding new canonical context fields only when the source needs facts that no existing context owns.

### 2. Data-driven, not code-driven
Enumerable pools (domains, processes, user agents, file paths, OUI prefixes, TLS issuers) belong in **YAML files** under `src/evidenceforge/config/` with cached loaders, not hardcoded Python lists. Follow the existing pattern:
- `src/evidenceforge/config/activity/spawn_rules.yaml` + `generation/activity/spawn_rules.py`
- `src/evidenceforge/config/activity/bash_commands.yaml` + `generation/activity/bash_commands.py`
- `src/evidenceforge/config/activity/tls_issuers.yaml` + `generation/activity/tls_issuers.py`
- `src/evidenceforge/config/activity/network_params.yaml`

**Anti-pattern:** `_ISSUERS = ["CN=R3, O=Let's Encrypt...", ...]` hardcoded in generator.py.
**Correct:** Load from YAML at module level, cache after first call. Use `from evidenceforge.config import get_activity_directory` for paths.

### 3. OS-aware defaults
Every function returning a fallback/default value must check `os_category`. Grep for hardcoded Windows paths (`C:\\`, `explorer.exe`, `svchost.exe`) outside explicitly Windows-only code blocks — each one is a potential Linux data corruption.

**Anti-pattern:** `return r"C:\Windows\explorer.exe"` without checking OS.
**Correct:** `return "/usr/bin/bash" if os_category == "linux" else r"C:\Windows\explorer.exe"`

### 4. Lifecycle completeness
Every event type that creates state must have a corresponding termination event with realistic timing:
- `logon` → paired `logoff` (immediate for type 3, end-of-day for type 2/10)
- `process_create` → `process_terminate`
- `dhcp_lease` (DISCOVER) → periodic renewals (REQUEST/ACK at T/2)
- `connection` → duration + close

**Anti-pattern:** `generate_machine_account_logon()` creates type 3 session but never generates 4634 logoff.
**Correct:** Emit paired logoff 1-30 seconds after type 3 logon.

### 5. No uniform distributions
Any generation loop must use randomized counts, probabilistic skipping, and per-entity jitter. Fixed counts, fixed intervals, and uniform iteration are tells that reveal synthetic generation.

**Anti-pattern:** `for slot_base in [0, 900, 1800, 2700]:` → exactly 4 events/hour on every host.
**Correct:** `num_tasks = rng.randint(2, 5); slots = sorted(rng.sample(range(0, 3600, 300), num_tasks))`

### 6. Deterministic but scoped
Use `_stable_seed(f"context_{scope_key}")` for all deterministic derivation. **Never** use:
- Python's `hash()` — non-deterministic across processes (PYTHONHASHSEED)
- Globally-seeded `random.Random(42)` — produces identical sequences for different entities

**Anti-pattern:** `hash(f"mac_{system.ip}")` for MAC generation; `Random(42)` for LogonIDs.
**Correct:** `_stable_seed(f"mac_{system.ip}")` for MAC; per-host RNG `Random(_stable_seed(f"logon_ids_{hostname}"))`.

## Key Architecture Patterns

### World Model Planning

`WorldModel` / `WorldPlanner` (`src/evidenceforge/generation/world_model.py`) sit above the canonical event model and compile environment intent into operational decisions:

- `WorldModel` resolves canonical host/user capabilities once from scenario fields such as `user.primary_system`, `system.assigned_user`, `system.roles`, and `system.services`
- `WorldPlanner` owns session bootstrap semantics (interactive, network, SSH, RDP) and may allocate session state in `StateManager` before `ActivityGenerator` emits the correlated host/network evidence
- Baseline and storyline code should call this layer for persona placement, remote admin source selection, and shared session bootstrap instead of re-implementing heuristics locally

### Action Bundles, SecurityEvents, and Contexts

Action bundles represent real-world activities that can produce multiple pieces of
evidence. They sit above `SecurityEvent` and are the preferred home for
cross-event lifecycle, timing, observation, and durable identity ownership.

A `SecurityEvent` represents one logical evidence-producing occurrence. It may
carry multiple contexts when those contexts describe facets of that same
occurrence and need to share truth. Contexts are not mini-event queues. Do not
cram a multi-phase activity into one `SecurityEvent` just because a context exists.
If an activity has distinct lifecycle phases (connection, auth accepted, session
opened, process created, command executed, session closed), model those as
distinct `SecurityEvent`s coordinated by an action bundle.

Use action bundles for correlated behavior families across storyline, baseline,
red herrings, and scanners. The source of intent may differ, but evidence
construction should share the same bundle/lifecycle/timing path.

Contracts compose only through canonical semantic layers. Higher-level bundles may
request lower-level bundle contracts (for example SSH -> network connection, or
browser -> proxy/network/DNS/file transfer), but rendered source artifacts must
not become generation triggers. A Zeek `conn.log` row, eCAR FLOW row, Syslog
line, or Windows event may have validation/rendering contracts, but it must not
generate sibling evidence. Model those siblings as canonical events or contexts
owned by the appropriate bundle before rendering.

Source-observation profiles own source-level gaps and collection delay after
canonical events are built, but before rendering. Observation decisions must be
coherent for source-local lifecycle groups: process create/dependent/terminate
rows for one process, logon/logoff rows for one session, and network/protocol
companions for one UID/tuple should share the same source-local drop/delay
decision. Do not add emitter-local missingness or one-off timestamp delays that
can orphan a same-source lifecycle. Use observation profiles for coverage shape,
`SourceTimingPlanner` for source-native timestamp relationships, and bundles for
canonical lifecycle ownership.

For SSH specifically, modeled sessions from typed storyline events, baseline
remote-admin noise, and `scp` transfers to modeled Linux receivers should route
through the SSH action bundle. The SSH bundle owns SSH auth/session/PAM/logind
semantics, shell readiness, and session close intent; it delegates the TCP/22
transport occurrence to the canonical network-connection contract. Keep
transfer-specific receiver artifacts (for example, target-side file creation)
separate from the bundle only after the bundle has owned SSH auth/session timing
and the network contract has owned transport tuple, Zeek UID, packet accounting,
visibility, and transport close time. When source ports are allocated during
execution, use the resolved execution anchor rather than the pre-reservation
intent anchor for tuple-specific identity. Source-native SSH close evidence must
be lifecycle-compatible with the transport close, but should not be bit-identical
to Zeek close timing unless the source semantics require exact equality.
Compatibility paths that receive a Linux remote-interactive logon intent
(`logon_type=10` with a remote source) must delegate to the SSH bundle as the
single owner. Do not emit a generic Linux `logon` event before or after the SSH
bundle for the same session; that creates duplicate endpoint `USER_SESSION`
evidence and breaks transport-before-auth ordering. In eCAR/EDR rendering, the
matching inbound SSH `FLOW` row is the transport observation and must render
before the bundle-owned SSH `USER_SESSION/LOGIN` row for the same source tuple.
If outbound client process visibility would delay the source-host SSH `FLOW`
past remote authentication, omit that FLOW's process identity rather than moving
the transport observation later. SSH syslog auth timing must account for the
canonical event's eCAR/EDR FLOW source-latency window, not only the network
sensor's final rendered connection timestamp.
An SSH application-channel watermark may retire its sidecar only by transferring a
registry-authenticated terminal snapshot proof into the exact SSH continuation. The proof must
remain authentic after the closed-channel grace tombstone expires. Watermark advancement owns no
terminal rendering: retain and retry failed adoption before requesting another manager page, and
leave endpoint/session termination evidence to the existing lifecycle finalizer.

For RDP specifically, modeled remote interactive Windows sessions should route
through the RDP action bundle. The bundle owns the source-side RDP client process
when a modeled source host is available, the TCP/3389 transport, target Type 10
logon/session metadata, source-port reuse, and temporal ordering between
source-visible transport evidence and target authentication evidence. It also
protects the source `mstsc.exe` process and its owning interactive session
through the transport close so endpoint process telemetry cannot end before the
visible RDP flow. Successful RDP logons must consume an `SF` transport interval
from the network-connection contract, not a failed, reset, or tiny placeholder
flow. Compatibility paths must not fabricate self-sourced Type 10 logons when no
real remote source exists; use the RDP bundle with a source, or downgrade the
event to local interactive semantics. Do not emit independent port 3389
connections or Type 10 logons for the same modeled RDP session outside the
bundle.
As with SSH, endpoint `FLOW` rows for RDP transport should stay near the
transport open; if late process visibility would invert transport-before-auth
ordering, drop PID/principal from the FLOW instead of delaying it.
If RDP source publication fails after canonical network/application commit, recover the full
retained materialization graph, including the authenticated RDP application receipt, before
installing the exact lifecycle continuation. Do not redispatch source rows. Cancel the reserved
continuation only when non-commit is positively established; preserve it and surface the recovery
failure when commit state is indeterminate.

For Windows remote administration specifically, explicit credential use and
remote service installation should route through the Windows remote-admin action
bundles. The bundles own 4648 subject/caller-process alignment, source endpoint
semantics, source-visible caller timing, service-control transport, dropped
service-binary evidence, and target service-install records. Keep tool-specific
authoring (`runas`, `PsExec`, `wmic`, `schtasks`) in scenario/storyline layers;
the generated evidence semantics belong in the bundle path.

For explicit forward proxy traffic, logical client-to-origin HTTP/HTTPS requests
from hosts with explicit proxy routes should route through the proxy transaction
action bundle. The bundle owns client-to-proxy evidence, proxy access semantics,
tunnel reuse, cache/deny terminal behavior, proxy-origin DNS, proxy-to-origin
egress, and the timing relationship between source-visible proxy requests and
origin-side activity. Keep proxy format rendering in emitters and proxy route
selection in planning/config layers.

For canonical network connections, route connection orchestration through the
network-connection action bundle. The bundle owns the boundary for source and
destination semantics, source-port allocation, DNS/TLS/HTTP/file/proxy/firewall
metadata, IDS/EDR flow correlation, source endpoint process ownership, Zeek UID
and connection state identity, visibility handoff, and source-native timing.
Higher-level bundles may request connections through the public generator
entrypoint, but they should not duplicate tuple allocation, hostname resolution,
packet accounting, or endpoint-flow ownership locally. Endpoint FLOW timestamps
must remain inside the canonical source-visible connection interval recorded in
state after network observation jitter is resolved; if a very short connection
cannot also satisfy source-visible process-create ordering, omit process actor
identity for that FLOW row instead of moving endpoint telemetry after the
transport close. Higher-level auth/session bundles such as SSH and RDP should
anchor successful authentication evidence to that interval, not to their original
intent timestamp. For inbound SSH, eCAR FLOW is transport evidence and must not
be delayed behind the `USER_SESSION` login solely to wait for destination-side
`sshd` process visibility; omit the listener PID/principal when that identity
would invert transport-before-session ordering.

For NTP specifically, `ntp.log` fan-out is a parser view of a response-bearing
UDP/123 connection. The network-connection contract must own the shared UID,
`conn_state`, history, byte/packet accounting, duration, and `NtpContext`.
Do not emit Zeek NTP rows for S0/no-response connections. Baseline NTP traffic
should follow a stable per-client/server poll schedule with source-observation
texture, not one exact hourly tick per host.

For DHCP leases, route acquisition and renewal transactions through the DHCP
lease action bundle. The bundle owns lease identity, MAC/IP/server/domain
metadata, Zeek DHCP plus connection fan-out, link-local visibility semantics,
and Linux `dhclient` syslog companion ordering. Do not hand-roll separate DHCP
syslog or Zeek rows for the same lease transaction outside the bundle.

For automatic DNS lookups, route prerequisite resolver evidence through the DNS
lookup action bundle. The bundle owns resolver selection, cache behavior,
query/answer semantics, TTL observations, Zeek DNS plus UDP/53 connection
fan-out, Sysmon DNS visibility, AD SRV discovery companions, and low-volume
resolver companion questions. Storyline `dns_query`, `dga_queries`, and
`dns_tunnel` events may still model DNS as the attack narrative, but connection
prerequisite DNS should not be duplicated at call sites.

For browser-like HTTP/S sessions, page loads and their subresources should route
through the browser-session action bundle. The bundle owns request grouping,
transaction depth, referrer chains, page/subresource timing, static-asset cache
suppression, response metadata, and direct-vs-explicit-proxy handoff through
canonical connection generation. Single tool requests, raw storyline HTTP
events, and source-local web server noise may remain direct canonical events
unless they model a browser session.
Browser/proxy HTTP planning owns source-native web semantics before render:
HTTPS-first domains should redirect rather than serve plaintext HTTP success
pages, non-browser service endpoints should keep compatible User-Agents, and
installer/download paths should carry binary MIME and body-size semantics.
The first request on a persistent plaintext HTTP flow must carry flow-level
transaction count and body-byte budgets so later same-flow requests can reuse the
Zeek UID and render `trans_depth > 1`; do not disable that accounting for
browser-style page/subresource sessions.

For scanner/probe activity, typed `port_scan` and `web_scan` storyline events,
scheduled scanner-overlap suspicious noise, and nmap process side effects should
route through scanner/probe action bundles. The bundles own bulk target/request
expansion, scanner timing, per-probe connection profiles, firewall/IDS/HTTP
contexts, source process attribution when present, and ground-truth summaries.
They may still request canonical network connections through the generator; do
not duplicate scanner target fan-out, IDS scanner selection, or nmap transport
side effects at individual call sites.

For IDS alerts, build alert context through the IDS alert action bundle when a
data-driven signature or preset rule is attached to canonical network evidence.
The bundle owns `(gid, sid, rev)` identity, message/classification/priority
normalization, and signature-owned DNS payload construction for DNS alerts.
Emitters should only render `IdsContext`; they should not choose signatures or
invent alert/DNS payloads.

For modeled file transfers, use the file-transfer action bundles for transfer
identity, Zeek files.log metadata, receiver endpoint file evidence, and
source-visible timing. HTTP response bodies, substantial SMB reads/writes,
staged-archive SMB reads, and SCP receiver-side file creation should share the
bundle helpers instead of independently inventing FUIDs, hashes, filenames,
transfer direction, or target process ownership. SSH/RDP/proxy bundles still own
their transport/session semantics; file-transfer bundles own the transfer/file
evidence layered on top. Large or download-scale HTTP responses with
source-native MIME/body metadata should attach the HTTP file-transfer bundle
deterministically, even when the `HttpContext` was supplied by a browser-session,
proxy, process-command, or storyline path.

For SMB staging from modeled clients, define persistent bounded host files in
`environment.storage.file_sets`; do not turn a workstation into a file server merely to give it
source files. File sets and share catalogs use the same compiler and canonical content identities,
but a file set alone creates no SMB exposure. A share may bind a same-system file set only when its
compiled server-local root is identical; that binding is an alias, not a second file population.
The SMB action bundle remains the sole owner of authenticated transport/session/tree/file lifecycle,
destination mutation, move ordering, and retry recovery. Client/server roles are relative to each
connection. Preserve source paths under `destination.directory`, keep copied destination objects
distinct while retaining content lineage, and reuse an immediately preceding authored transfer
process when one exists.

For Linux shell command execution, route bash-history emission and correlated
foreground process telemetry through the Linux shell-command action bundle. The
bundle owns the command execution sequence: resolve activity keys to concrete
commands, align commands after SSH/session readiness, schedule per-user
bash-history timestamps, emit bash history, and then emit optional process
telemetry through shared adapter hooks. Do not hand-roll separate bash-history
and process timing paths for the same modeled command.
For foreground Linux commands, the process close plus at most 1,400 ms of shell-release jitter
must precede the owning session close; reserve a 25 ms lifecycle margin as well. Reject an
impossible action-cohort interval before mutation. Compatibility paths with no valid independent
close window leave termination to the session owner rather than emitting an invalid process close.

For process execution, route canonical process create/terminate lifecycle and
process-owned side effects through the process-execution action bundle. The
bundle owns the boundary between modeled execution intent and `SecurityEvent`
evidence: session/parent ownership, source-visible create/terminate timing,
command-owned network effects, and probabilistic file/module/registry endpoint
side effects. Other bundles may call the public process entrypoints, but they
should not duplicate process lifecycle or side-effect generation locally.
Lifetime classification for Linux and macOS foreground commands comes from the
shared data table in `config/activity/process_lifetimes.yaml`; do not add
per-platform lifetime lists. A process never writes its own image: a storyline
executable that is not installed and was not created earlier (download,
redirect, copy, transfer) receives one implied creation by its launching parent
before launch, owned by the storyline process handler as a prerequisite.

For authentication and session lifecycle, route successful logons, failed
logons, logoffs, service logons, machine-account logons, anonymous logons, NTLM
validation, and workstation lock/unlock evidence through the auth/session action
bundles. The bundles own the boundary for session allocation/reuse, logon IDs,
lock state, source endpoint semantics, transport/syslog companions, DC-side
validation evidence, failure-network companions, and session termination
ordering. Other bundles may request logon or logoff evidence, but they should
not locally invent duplicate session IDs, source ports, auth-package fields,
lock/unlock re-authentication, or validation companion traffic.

For Kerberos/DC evidence, route domain-logon TGT/TGS companions, visible KDC-flow
audit repair, TGT requests, TGT renewals, service-ticket requests, and
pre-authentication failures through the Kerberos/DC action bundles. The bundles
own DC-side Kerberos source endpoint semantics, source-port reservation, TGT
cache behavior, service-principal identity, source-native ticket timing, and
optional companion KDC network evidence. Do not independently emit 4768, 4769,
4770, or 4771 rows at call sites or patch Kerberos source ports in emitters.

For Windows audit/account-management evidence, route log-cleared,
scheduled-task, account-created/deleted/changed, password reset/change,
group-membership, create-remote-thread, and process-access evidence through the
Windows audit action bundles. The bundles own subject/session ownership, target
identity, source timing, process/thread lifecycle validation, and shared
Sysmon/eCAR context. Do not duplicate 1102, 4698, 472x/4738/475x, Sysmon Event
8, or Sysmon Event 10 construction at storyline/causal call sites or patch
these fields in emitters.

When fixing realism defects:
- Cross-event ordering, lifecycle, source timing, observation, and durable
  identities belong in bundle/lifecycle/timing/observation layers.
- Use the temporal constraint graph for relationships that span multiple
  evidence timestamps or source observations. Local timestamp clamps are still
  acceptable at narrow boundaries, but new family-level timing ownership should
  express preferred times, hard bounds, lifecycle windows, and causal edges in
  the graph so dependent evidence cannot invert.
- Shared facts for one occurrence belong on `SecurityEvent` contexts.
- Emitters render source-native views; they do not invent shared facts or repair
  upstream lifecycle contradictions.

### Canonical Event Model

The generation engine uses a canonical event model — an intermediate representation between activity generation and log rendering. ActivityGenerator builds `SecurityEvent` objects carrying composable context dataclasses (`HostContext`, `AuthContext`, `ProcessContext`, `NetworkContext`, `DnsContext`, `FileContext`, `RegistryContext`, `IdsContext`, `SyslogContext`). An `EventDispatcher` routes each event to `StateManager.apply()` and to matching emitters based on `can_handle()` and network visibility.

**Core principle: consistency by construction, not by coordination.** Two emitters cannot disagree about a port number because there is only one port number — on the event object.

**Two-phase build + dispatch:** (1) Allocate IDs from StateManager in the responsible planning/generation layer (`WorldPlanner` for planner-owned sessions, `ActivityGenerator` for processes/connections and direct logons), (2) build a complete `SecurityEvent` with those IDs, (3) dispatch to emitters. `StateManager.apply()` records state from a fully-constructed event — it does NOT allocate IDs. `RawLogEntry` exists solely for the user-facing `raw` event type in scenario YAML. All internal engine code uses canonical SecurityEvent dispatch exclusively — including baseline IDS alerts, web access, syslog daemon messages, DHCP leases, anomaly records, anonymous logons, and sensor startup.

Full design details: `docs/design/event-model-prd.md`. Key types: `src/evidenceforge/events/`.

### State Management

`StateManager` (`src/evidenceforge/generation/state_manager.py`) is the single source of truth for runtime state:
- **Planning/generation layers write state** — `WorldPlanner` may allocate/register sessions; `ActivityGenerator` allocates processes/connections and may emit against preallocated sessions
- **Emitters only read state** — to get LogonIDs, PIDs for rendered events; never mutate StateManager
- **`apply(event)`** records state from a fully-constructed SecurityEvent — handles teardown (logoff, process termination) and updates (connection bytes); does NOT allocate IDs
- Events are transient (GC'd after dispatch); StateManager owns durable state
- Thread-safe for reads, single-threaded for writes

### Log Emitters

All emitters inherit from `LogEmitter` ABC (`src/evidenceforge/generation/emitters/base.py`):
- Each emitter declares `_supported_types` and implements `can_handle(event)` for dispatcher self-selection
- `emit()` receives `SecurityEvent` objects, builds a field dict via `_render_{event_type}()`, passes to Jinja2 template
- `emit_raw()` is the escape hatch for `RawLogEntry`
- Buffer writes (10K events), use atomic flush, always flush on close
- Handle timezone conversion (UTC → system/format timezone)
- OS-specific emitters check `event.host.os_category` in `can_handle()`
- Each emitter runs in separate thread, writes to separate file

### Format Definitions

Format definitions are YAML files in `src/evidenceforge/config/formats/`, not code. Each defines fields, variants, typed record validators, and Jinja2 output templates. Loaded via `formats/loader.py`. Adding a new format requires only a new YAML file.

### YAML Data Directory Convention

All YAML lookup/reference data lives in `src/evidenceforge/config/` with subdirectories:
- `config/formats/` — format definitions (field schemas, validators, templates)
- `config/evaluation/` — evaluation rules (causal pairs, co-occurrence, distributions)
- `config/activity/` — activity generation data (DNS registry, spawn rules, TLS issuers, etc.)
- `config/personas/` — pre-built persona definitions

**Rule:** When adding new YAML data files, place them in the appropriate `config/` subdirectory. Never scatter YAML data files alongside Python code. Loader modules import path helpers from `evidenceforge.config` and handle caching/validation in their own domain.

**Pattern for new data files:**
1. Add the YAML file to the appropriate `config/` subdirectory
2. Create or update a loader in the relevant domain module
3. Use `from evidenceforge.config import get_{category}_directory` for path resolution
4. Follow the cached-loader pattern (module-level `_CACHED_DATA`, load-on-first-call)

### Timezone Handling
- Store all datetimes in UTC internally (`datetime.timezone.utc`)
- Convert to output timezone only when rendering logs
- Support per-system timezone overrides with pattern matching
- Default timezone from `environment.timezone.default`

### Event & Schema Change Checklist

When adding or significantly modifying event types, emitters, or the event schema, update ALL of the following:

1. **Documentation** — `docs/reference/EVIDENCE_FORMATS.md`, `docs/reference/scenario-reference.md`, `README.md`
2. **Architecture & design docs** — `docs/ARCHITECTURE.md` (emitter tree, event type list, causal expansion rules), `docs/design/event-model-prd.md` (supported types tables)
3. **Skills** — `commands/eforge/scenario.md` (event type list + examples), other skills as relevant
4. **Validation** — `src/evidenceforge/validation/schema.py` (event type sets, OS-gating, expansion redundancy)
5. **Evaluation** — `src/evidenceforge/evaluation/dimensions/` (signal_integrity, noise_realism), `src/evidenceforge/evaluation/rules/` (co_occurrence.yaml, causal_pairs.yaml)
6. **Causal expansion** — `src/evidenceforge/generation/causal/rules.py` (if the new event type needs auto-generated prerequisites), `src/evidenceforge/generation/causal/registry.py` (register new rules)
7. **Coverage test prompt** — `scenarios/COVERAGE-TEST-PROMPT.md` (event type count, storyline steps, format-specific verification sections)

**Evaluator independence:** Ground-truth agreement deliberately keeps its own implementation of
sensor placement (`evaluation/routed_placement.py` and the segment rules in
`evaluation/ground_truth_agreement.py`) and of source-capability decisions, so it can catch
generator defects. Do not import the generator's routing or visibility code there. When engine
routing, sensor placement, NAT, firewall forwarding or capability rules change, update the
evaluator counterpart in the same change and add a case to the hand-written fixtures in
`tests/fixtures/visibility/`. `tests/unit/test_visibility_parity.py` holds both implementations
to those expectations.

## CLI Design Patterns

- Use Typer with `Annotated` type hints for all options/arguments
- Use Rich for progress bars (SpinnerColumn, BarColumn, TimeElapsedColumn, TimeRemainingColumn)
- Handle `KeyboardInterrupt` → exit code 130

**Exit codes (per PRD spec):**

| Code | Category | Description |
|------|----------|-------------|
| 0 | Success | Operation completed successfully |
| 1 | Input Error | Malformed YAML or file I/O error |
| 2 | Schema Validation | Pydantic validation failure |
| 21 | Generation Error | Invalid state or unrecoverable generation failure |
| 22 | Format Error | Format definition loading/validation error |
| 130 | SIGINT | User interrupted (Ctrl+C) |

## Studio UI Design Patterns

Studio (`desktop-ui/`, Tauri + React) is migrating to the **"Forge" design system**: graphite
neutrals, an ember-orange accent taken from the logo, teal for success, and light and dark themes.
All new or modified Studio UI must follow these rules. When you touch a screen that still uses the
older patterns, migrate the code you change instead of extending the old pattern. Do not start a
Studio-wide rewrite unless the task asks for it.

### Visual tokens
- Every color, font size, radius, spacing value and shadow comes from CSS custom properties in the
  token block at the top of `App.css`. Never add a raw hex/rgb color, pixel font size or one-off
  radius outside that block. If a value you need does not exist, add a token; do not inline it.
- Color tokens: `--bg`, `--sidebar`, `--surface-1/2/3`, `--border`, `--border-strong`,
  `--text-1/2/3`, `--accent`, `--accent-hover`, `--accent-fg`, `--accent-soft`, plus semantic
  `--ok`, `--warn`, `--err`, `--info`, each with a `-soft` variant. Define every token for both
  themes. A component must look correct in light and dark without per-theme overrides.
- The theme follows `prefers-color-scheme` by default. `src/theme.ts` sets `data-theme` on the root
  element and will also apply a user override (System / Light / Dark). Do not branch on the theme
  in TypeScript; theme-specific artwork goes through `useResolvedTheme()` (as `BrandLogo` does).
- Type scale: 11 / 12 / 13 (base) / 15 / 20 / 26 px. Nothing smaller than 11px. Use
  `font-variant-numeric: tabular-nums` for sizes, counts, durations and times.
- Spacing (padding, margin, gap) is in multiples of 4px; only 0–2px hairline offsets are exempt. Radii: 6 (controls), 10 (cards), 14 (dialogs). Use two shadows
  (popover, dialog).
- The accent marks the single primary action on a surface and the current selection. The one other
  use is the small badge that flags unpublished drafts on a collapsed library family row. Do not use
  it for decoration. Warning and error colors are only for real warnings and errors.

### Layout and information hierarchy
- Each page has one compact title row (title, optional count, page actions). Do not add eyebrow
  labels, marketing taglines or a second page-sized `h1` that repeats the titlebar.
- Projects are navigated from the sidebar. Libraries (scenarios, packs, bundles, assets) render as a
  sortable table that shows items immediately. Scenarios open grouped by project, packs by
  publisher and bundles by scenario; flat orderings remain `Views` options. Group headings are
  collapsible but always start expanded; collapsing is a session-only reading choice.
- Libraries show one row per artifact family (`artifactFamilies` in `src/artifactGrouping.ts`):
  the newest published release, else the newest versioned file, else the latest draft, with a
  `FamilyToggle` expander for other versions. Do not list each version as its own top-level row.
  Families always nest inside whichever group holds them, so grouped views expand in two levels.
- Hide views with the `hidden` attribute; a global `[hidden] { display: none !important }` rule
  keeps component display rules from overriding it.
- Every library uses one toolbar pattern: `Search` · `Filter ▾` (a popover holding all facets,
  including hidden items and previous versions) · `Views ▾` · result count, with page-specific
  actions at the far right. Build it from `LibraryToolbar`, `LibraryFilters` and `ViewsMenu`
  (`src/LibraryToolbar.tsx`), and render rows inside `LibraryTable` (`src/LibraryTable.tsx`) with
  column widths in CSS on the table class. Do not add inline filter selects or new toggle buttons to
  the toolbar.
- Page titles live in the top bar as the page's `h1`; primary page actions (New scenario, New pack)
  sit beside it. Libraries refresh automatically on entry and focus; do not add manual refresh
  buttons.
- The scenario workspace shows readiness as a labeled pipeline (Author → Validate → Visualize →
  Generate → Evaluate) via `ReadinessPipeline` (`src/ReadinessPipeline.tsx`). Environment is a
  reference section considered by `nextStep`. Visualize is an optional review with a neutral
  status. Section headers use the same verbs as the tabs. The pipeline promotes one next
  action (`nextStep`) as the surface's only primary button, and section headers omit that action.
  Derive operation status from the existing `scenarioStates` and `environmentState` helpers.
- Workspace sections are tabs over an Overview: Overview shows each `WorkspaceSection` header as an
  equal-height card, and a tab or card shows that one section expanded. Keep hidden sections mounted
  (`hidden`) so in-progress inspection survives tab switches. Chat focus remains the dedicated
  conversation view; its top-bar breadcrumb title returns to the workspace. Job and run history
  lives in **Activity**, grouped by job type in collapsible sections by default, with the dated
  newest-first timeline as a `Views` layout, filtered by a segmented control. **Clear finished**
  removes only jobs that cannot continue (`cannotContinue`/`job_cannot_continue`); paused and
  resumable jobs stay. Activity counts exclude history removed from Studio.
- Workspace section headers show labeled `StatusPill`s built from the same readiness steps as
  the strip; never reintroduce icon-only status there.
- Appearance (System/Light/Dark) is a per-Mac view preference in `src/theme.ts` web storage, not a
  service setting; keep cosmetic preferences out of the versioned settings schema.
- **Progressive disclosure:**
  - Technical identifiers live in Properties → Technical or in a collapsed "Technical details"
    disclosure, never in headers, rows or titles. This covers file paths, digests, UUIDs, run
    hashes, schema versions, pack reference strings and raw JSON.
  - Give runs human names (for example "Run 4 · Nov 14 10:22") and keep the ID in a tooltip and in
    Properties.
  - Help text is at most one sentence, plus a "Learn more" link to `docs/studio.md` when more is
    needed. Do not add paragraphs of instructions to dialogs, tooltips or panels.
- Never show the same fact twice on one surface. If a row, header and action label would all show
  the forecast size, keep one.

### Shared components (one way to do each thing)
- **Dialogs:**
  - Use the shared Radix-based `Modal` (`src/Modal.tsx`) with the `form`, `confirm` or `review`
    variant, or `ConfirmModal` for a single decision. Do not import Radix `Dialog` elsewhere.
  - Do not add `.modal-backdrop` markup, hand-rolled overlays or `window.confirm`.
  - Destructive dialogs use the `review` layout: what is affected, then "Can't be undone", then the
    danger button.
- **Status:**
  - Use the shared `StatusPill` (`src/StatusPill.tsx`): an icon plus a 1–3 word label such as
    "Passed · 91", "2 warnings" or "Running 42%". Use `JobStatusPill` for job states, and
    `summarizeStates` to collapse validation, generation and evaluation into one row status.
  - Icon-only status is allowed only in a table cell under a labeled column header, and must still
    carry an accessible label.
  - Do not invent new badge or chip styles.
- **Feedback:**
  - Use the shared `EmptyState` and `ErrorBanner` (`src/Feedback.tsx`) and the inline
    `RequestSpinner`/`RequestFeedback`.
  - Errors offer a retry when one is possible.
  - Success goes to a toast, never through an `onError` callback.
  - "Checked at" feedback uses relative times.
- **Rows:** library-style lists use the shared table/row component. Do not create a new row layout
  for a new object type.
- If a required shared component does not exist yet, create it once in `desktop-ui/src/` with tests
  and use it, rather than writing a local one-off.

### Actions, menus and vocabulary
- Use these verbs, and only these, for these meanings:

  | Verb | Meaning | Confirmation |
  |---|---|---|
  | `Rename…` | Change a display title (inline on titles, `Rename…` in menus) | None |
  | `Duplicate…` | Independent copy with a new identity (replaces "Clone…") | Form |
  | `New draft` | Editable version of a published release (lifecycle only) | None |
  | `Export…` | Write a file outside Studio; confirm with a toast action or `SavedPath`, both offering **Reveal in Finder** | Save panel |
  | `Remove from Studio…` | Forget a registration, conversation or history entry; files are kept | Confirm |
  | `Delete…` | Permanently delete files (name the object: `Delete scenario…`, `Delete version…`) | Review dialog |

- Object menus (`ObjectMenu`/`ObjectAction`) keep one order everywhere. Assign each action the
  matching `ActionGroup`; the menu renders the groups in this order:
  - `inspect`: Open, View source, Open details.
  - `work`: task actions such as Validate, Generate or New conversation.
  - `manage`: Rename…, Duplicate…, Move to project, Export…, New draft.
  - `locate`: Properties…, Reveal in Finder (`revealAction()` in `src/RevealInFinder.tsx`), Copy path.
  - `organize`: Hide from library.
  - `remove`: Remove from Studio…, Delete….
- Use a `•••` menu only when there are at least two secondary actions. An action is either a visible
  button or a menu item, not both, and never appears twice on one screen.
- Hide actions that can never apply to an object, such as Validate or Generate on an unauthored
  draft. Disable an action only when it is temporarily blocked, and always give a `reason`.
- Icon meanings are fixed: `FolderOpen` = Reveal in Finder, `ArrowUpRight` = navigate to an object,
  `Copy` = copy, `MoreHorizontal` = menu. Do not reuse an icon for a different meaning.
- The UI wording and `docs/studio.md` must use the same verbs and labels. Update the guide in the
  same change when you rename a user-visible action.

### Studio UI change checklist
1. No raw colors or sizes outside the token block; check the result in both light and dark themes.
2. Reuse shared components (`Modal`, `StatusPill`, empty/loading/error, table rows,
   `ObjectMenu`).
3. Use the standard verbs and menu order; no single-item or duplicated menus; no permanently
   disabled actions.
4. Keep identifiers, paths and raw data behind disclosure.
5. Meet keyboard and focus behavior, WCAG AA contrast in both themes, and
   `prefers-reduced-motion`.
6. Run `npm test` and `npm run build` in `desktop-ui/`, and update tests that assert renamed labels.
7. Update `docs/studio.md` when user-visible labels or workflows change.

## Testing Requirements

**Organization:** `tests/unit/` (fast, no I/O), `tests/integration/` (file I/O OK), `tests/fixtures/` (shared data)

**Coverage targets:** the enforced release gate is 70% minimum. Aspirational
targets are 95%+ overall, 95%+ core engine, 90%+ formats, and 85%+ CLI. Exclude:
`__main__.py`, type stubs, test fixtures.

**Default validation:** run `uv run pytest` for normal development and
feature PRs. Run the explicit coverage command only for release readiness before
opening or updating a `dev` → `main` PR. Do not combine `-m slow` or `-m soak`
with coverage during release validation.

**Conventions:**
- Test naming: `test_<function>_<scenario>_<expected_result>`
- Use Arrange/Act/Assert pattern
- Use `tmp_path` for all file I/O in tests
- No LLM calls during generation — all tests are deterministic
- Write deterministic tests: seed randomness, mock time, use fixed test data
- Use Hypothesis for property-based testing where appropriate (e.g., unique PIDs)
- Never use mutable default arguments

## Skills

Agent skills handle the interactive, creative authoring and operational workflows around the
deterministic `eforge` CLI.

**Canonical location:** `commands/eforge/`. Claude Code installs these files under
`.claude/commands/eforge/`. ChatGPT and Codex install converted `SKILL.md` trees under
`.agents/skills/`. The project-local `.agents/` tree is generated, ignored by Git, and must not be
edited or committed; change only the canonical sources and installer.

**Skills:**

- `/eforge scenario` — Guided scenario creation through a structured interview, producing a validated YAML scenario file
- `/eforge pack` — Discover, inspect, validate, initialize, and copy industry or organization packs
- `/eforge industry-pack` — Author reusable industry catalogs and verify their composition behavior
- `/eforge organization-pack` — Author organization environments/baselines with exact industry dependencies
- `/eforge generate` — Generation workflow that validates a scenario and runs the deterministic engine
- `/eforge validate` — Validate a scenario file for schema correctness and cross-reference integrity
- `/eforge evaluate` — Run data quality evaluation on generated output
- `/eforge config` — Manage project configuration overlays and their cross-file dependencies

Skills are Markdown prompt files, not Python code, and run in the selected agent rather than inside
the `eforge` CLI process. Keep detailed reusable schemas under `commands/eforge/references/` and
bundle only the references each ChatGPT/Codex skill needs through
`src/evidenceforge/cli/install_skills.py`.

**Important:** When modifying the authored scenario schema, update the Pydantic model, the matching
focused schema reference under `commands/eforge/references/scenario-*.md`, and the consolidated
human manual at `docs/reference/scenario-reference.md`. Keep `commands/eforge/scenario.md` as a
compact dispatcher to those focused references; update `validate.md` when validation behavior or
error-handling guidance changes. `eforge info` is for project- and installation-dependent
inventories, not authored-schema discovery.

EvidenceForge commands use the current working directory as the implicit project root.
`--project-root` is an explicit override only; never search scenario ancestors, working-directory
ancestors, home directories, installed packages, or source trees for `.eforge`. Canonical skills
must read `project-context.md`, omit the flag in normal examples, and use focused references—not
invalid probe scenarios or `eforge info`—to discover authored schema.

### Adding a New Skill

1. Create the canonical `commands/eforge/{name}.md` prompt with valid `name` and `description`
   frontmatter.
2. Add detailed bundled material under `commands/eforge/references/` only when progressive
   disclosure is useful; reference it from the canonical prompt with `/eforge:references:<name>`.
3. Add the command, per-skill reference bundle, reference rewrites, and cross-skill command rewrites
   to `src/evidenceforge/cli/install_skills.py`.
4. Extend `tests/unit/test_install_skills.py`; its source-manifest invariant requires every
   top-level canonical command to have a ChatGPT/Codex mapping.
5. Regenerate the ignored local `.agents/skills/` copies with
   `eforge install-skills --agent chatgpt` and review the generated `SKILL.md` frontmatter and local
   reference links. Do not hand-edit or commit them.
6. Test the installed Claude and ChatGPT/Codex artifacts interactively, including routing between
   related skills and any deterministic CLI validation workflow.

## Known Design Decisions (do not flag as bugs)

- **Sysmon Event 22 shows svchost.exe, not the originating process**: Windows DNS Client service (dnscache, hosted by svchost.exe) proxies all application DNS queries via DnsQuery_A()/getaddrinfo(). Real Sysmon Event 22 attributes to svchost.exe — this is correct Windows behavior, not a data loss bug.
- **StrictUndefined removed from Jinja templates**: Intentional (commit 5a4e7db). Templates use `| default(...)` for optional fields. SandboxedEnvironment remains for SSTI protection. Template completeness tests in `test_sysmon_new_events.py` catch variable name typos for required fields.
- **Overwrite swap uses backup-restore transaction**: Staging directory protects against generation failures. The final swap backs up old output, installs new output, and restores the backup on any failure (including KeyboardInterrupt). Old GROUND_TRUTH.md + new data would be semantically invalid, so the swap is all-or-nothing — both files are always kept as a matched pair.

## Reference

**Key docs:**
- Full PRD: `docs/design/PRD.md`
- Event model design: `docs/design/event-model-prd.md`
- Scenario schema: `docs/reference/scenario-reference.md`
- Evidence formats: `docs/reference/EVIDENCE_FORMATS.md`
- Data quality: `docs/design/data-quality-prd.md`
