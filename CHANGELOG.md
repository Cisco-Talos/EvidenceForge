# EvidenceForge Development Changelog

Detailed development history for the EvidenceForge project. Transferred from TODO.md during release preparation. For active and planned work, see [TODO.md](TODO.md).

---

## v3.2.0 (2026-12-15)

### Activity workflows

- Added a catalog of **24 built-in workflows** for deterministic background activity and authored
  storylines. Workflows connect the actions of users, applications, and services across host and
  network logs. They cover email and attachments, shared-file handoffs, local build and script work,
  web activity, and routine administration (`157fb8b0`, `b3c03e0c`, `22bce26f`, `4fb5d1a5`).
- Enabled five background workflows by default on eligible workstations: email replies, CSV report
  creation and delivery, shared-file handoffs, local builds and tests, and script editing and testing.
  Packs and scenarios can disable individual workflows or override specific settings. Background mail
  produces telemetry by default. Exporting messages and attachments is opt-in (`157fb8b0`).
- Added five opt-in server workflows: Linux web-service checks, SMB backup and archive verification,
  PostgreSQL replication diagnostics, Postfix queue and delivery checks, and Active Directory
  replication diagnostics. Each requires the appropriate roles, services, tools, and accounts
  (`157fb8b0`).

### Evaluation and Studio

- Set evaluation criteria at the industry pack, organization pack, or scenario level. Authors can
  choose which checks are required or advisory and tune individual thresholds. Generated bundles
  capture the effective criteria so results can be reproduced and compared (`26cb19ad`).
- Edit criteria in Studio, preview individual checks using saved measurements, and run a separate
  comparison against current draft criteria using the same evidence. Run inspection now leads with
  the verdict, findings, and record counts by source. Studio also stays responsive while loading
  saved runs (`d6afa317`, `4ffedadf`, `f99124f3`, `0fbe8b2c`).
- Improved scoring of observable background activity and local work schedules, and tightened agreement
  checks for proxy transactions and email attachments. Windows CLI evaluation preserves UTF-8 output
  when piped or redirected (`0d78725c`, `80948247`, `80986c3f`, `69b9e04e`, `c442eb1c`, `02bdbc5c`,
  `63e1fdd7`).

### Checkpoint resume

- The CLI and Studio now require a **matching generation fingerprint**. If the fingerprint is missing
  or differs, the refusal shows both engine versions and directs users to resume with the original
  engine or regenerate into a new bundle (`6824cb5e`).
- When the fingerprint matches and the runtime differs, the CLI shows both engine versions and asks
  for confirmation, defaulting to **No**. CLI automation can explicitly accept runtime differences
  with `--resume-policy attempt`. Studio requires a matching runtime (`6824cb5e`).

### Evidence fidelity and maintenance

- Improved TCP connection outcomes, HTTP response ordering on persistent connections, and cross-source
  correlation for SSH, RDP, SMTP, DNS, and SMB. Zeek connection and file IDs use native 96-bit
  identifiers, and Windows SMB audit records carry consistent object handles across related events
  (`9a17507a`, `eed20687`, `71f82911`).
- Preserve the modeled packet interval for rejected and unanswered TCP attempts when the initiating
  process belongs to a session with a fixed end time (`59aa82a4`).
- Improved Linux service and scheduler telemetry, corrected macOS policy-refusal attribution, and
  kept authored foreground work within the scenario’s collection window (`eed20687`, `71f82911`).
- Clarified forwarding paths and VPN peers in Studio network diagrams, improved draft inspection
  during file sync, and updated Python and Studio dependencies for security advisories (`4357326d`,
  `44c55fad`, `08e70d73`).

## v3.1.0 (2026-12-09)

### Performance

- **Generation.** Speed up synthetic TLS certificate identity derivation, reuse compiled
  Windows Security templates and source clock calculations, and reduce repeated work when
  closing network connections. Index ground-truth DNS lookups so they stay fast as connection
  history grows (`5cf4a85c`, `ea91bc12`, `943cfdce`, `829f7f11`, `a57e7f10`).
- **Checkpointing.** Stream changed SQLite rows into checkpoint segments and avoid marking
  restored rows as new changes. In a focused benchmark, capturing a 204,167-change delta fell
  from **4.32 s to 1.40 s**, with identical checkpoint bytes. Loading the checkpoint data fell
  from **10.33 s to 5.56 s** (`a57e7f10`).
- **Evaluation.** Avoid repeated passes over records during Ground Truth Agreement, Causal
  Ordering, and system-process regularity checks. Reduce sorting and validation work during
  ingestion and use faster compression for temporary records written to disk. The paired
  evaluation produced matching reports across **2,221,107 records** with a **256 MiB evaluation
  memory budget** (`829f7f11`, `d36760b2`, `6738af06`, `4afa55ca`).
- **Validation.** Defer evaluator imports during scenario validation and reuse the scenario’s
  source graph when recording validation results. Median time for validation with a receipt fell
  from **5.08 s to 4.70 s** in five paired runs on a six-hour mixed-OS scenario (`e6ceb080`, `578eb5df`).

| Benchmark | Control | Optimized | Less elapsed time |
|---|---:|---:|---:|
| Generate 48 hours of activity across 85 hosts, about 2.2 million records | 2 h 2 m 34 s | 50 m 46 s | 58.6% |
| Generate 6 hours of mixed-OS activity across 23 hosts, about 140,000 records | 12 m 47 s | 3 m 33 s | 72.3% |
| Evaluate a 2.2 million-record bundle | 14 m 4 s | 12 m 19 s | 12.5% |

In our testing, the generation pairs used the same frozen inputs, seed, output target, and 24-hour
checkpoint cadence. The evaluation pair used the same retained bundle. Fresh generation can
produce different synthetic TLS fingerprints and related file IDs. Checkpoints retain the TLS
derivation used by their run (`747e303d`, `8159bec0`, `0cd245db`, `15639825`).
[Performance worklog](docs/worklog/2026-12-04-engine-performance.md)

### Scenario authoring

- Model overnight shifts with explicit workdays and local time zones. Configure Windows
  account-domain names independently of the environment’s DNS domain (`30842261`, `31f44c91`).

### Bug fixes

- **Studio and validation.** Studio Author validates with the active EvidenceForge CLI. Visibility
  advice reflects the selected evidence sources, and an SMB action can still affect the simulation
  when collection omits its records. Use `require_evidence: true` when an exercise requires an
  observable SMB trace (`53e10c70`, `16602056`, `7923c1de`, `1c3868e1`).
- **Evidence matching.** Match web access records across static NAT, improve Ground Truth
  Agreement and investigative pivot scoring, and attribute Sysmon records to the correct host
  (`684c7dbf`, `afc0639d`, `03b6a1c2`).
- **Generation and recovery.** Honor supported historical Windows Security formats in frozen
  scenarios and preserve renderer identity through exact resume. Keep workstation unlocks within
  their session deadlines, preserve seeded failed-logon choices when freezing a scenario, and
  record intentionally suppressed content without failing generation (`0cd245db`, `d4a2749b`,
  `a789b699`, `f6e73a2c`).
- **Regression coverage.** Update proxy, macOS reference, SMB, shell history, syslog, SMTP, and
  DNS fixtures to check the current source contracts (`7dbd1429`, `a5d9b353`, `a83f8278`,
  `3faa3090`, `29874a47`).

## v3.0.0 (2026-12-03)

EvidenceForge 3.0 introduces EvidenceForge Studio and simulated macOS workstations.
This major version marks the Studio and mixed-OS simulation milestone. Existing CLI,
agent-skill, and legacy-scenario workflows remain supported.

**3.0 release highlights**

The stable release includes the Studio networking tools, routed examples, and evaluation
improvements shipped in [3.0.0rc4](#v300rc4-2026-11-26) and the earlier prereleases.

- Author, validate, generate, resume, and evaluate scenarios from a desktop workspace.
  Keep drafts, immutable releases, and their resolved dependencies together. Use the
  network visualizer to inspect routes, sensors, firewall policy, and NAT in scenarios
  and organization packs (`1a0bea4e`, `8dca987b`, `70aab625`, `8b985d37`).
- Use the bundled routed examples, including the Talus Enterprises Acceptance Files
  scenario, or duplicate a scenario into a project for editing. Studio can review and
  apply exact pack changes and show their dependencies and validation findings
  (`05f28a36`, `99d1c3ee`, `a0bcc7ca`).
- Model macOS 27 arm64 workstations in mixed Windows and Linux environments. Supported
  workloads produce Endpoint Security, Unified Log, shell history, and eCAR evidence
  within the coverage described in the [macOS simulation guide](docs/macos.md).
- Schema-5 bundles record authored occurrences and source expectations. Evaluation
  adds Ground Truth Agreement and can spill intermediate data to disk under a configurable
  memory budget. Schema-3 and schema-4 bundles retain their four-pillar evaluation
  (`9d105bb5`, `8f0365cd`, `65fa5c73`, `73212f1e`, `8d412bd5`).

**Simulation and evaluation changes since 3.0.0rc4**

- Model endpoint file opens across platforms and correlate eCAR file lifetimes with stable
  object UUIDs. Preserve distinct source and destination file identities for SMB uploads
  (`800d9ad7`, `692fe014`, `25353f95`).
- Improve synthetic record consistency across endpoint, authentication, network, and mail
  sources. The assessment series covered Windows audit timing and identifier allocation,
  macOS process and filesystem telemetry, SSH and RDP lifecycles, and TLS, proxy, DNS, and
  SMTP transactions (`028f5fa1`, `51dc9b58`).
- Correct macOS file publication, Kerberos audit ordering, authored SSH lifetime, and SMTP
  readiness regressions. Preserve frozen Cisco ASA format compatibility and distinguish
  nearby valid SMB and Kerberos source records in evaluation (`0af01c11`, `9e2513b7`).
- Reduce evaluation disk usage by compressing parsed records in temporary spill storage
  and restoring their original contents before scoring (`8034f375`).

**Installers and qualification**

- Studio installers target Apple Silicon macOS, Ubuntu 24.04 ARM64 and x86_64, and
  Windows 11 x86_64. They include Python, the engine, and the bundled resources.
  Codex is a separate install for assisted authoring. The macOS DMG is ad-hoc signed
  without Developer ID signing or notarization. The Windows installer is unsigned.
- Release qualification checks the native builds and their installed applications,
  including isolated startup and checkpoint resume. Packaged verification uses private
  test state and local AppImage tooling (`789ecb75`, `75e52418`, `6b9343d4`).
- The qualification and CI evidence changes introduced in RC4 preserve exact snapshot
  identities and installer checksums (`9e03b0ef`, `ea99b23d`, `16b13103`, `71e62d1d`).
- Since RC4, runtime packaging excludes pytest. Routine CI and standalone installer
  qualification share the Windows native Studio service gate and retain independent
  recovery checks. The Linux ARM64 checkpoint test now waits for a suspension request
  before its simulated worker can complete (`fc9e129d`, `0af01c11`, `48496143`).

The candidate and alpha entries below cover the intermediate changes since 2.1.2.

## v3.0.0rc4 (2026-11-26)

Studio can now visualize networks in scenarios and organization packs. The bundled packs and
example scenarios include network configuration fixes found while using the visualizer.

**Studio**

- Inspect authored routing, network coverage, firewall policy and NAT in interactive network
  diagrams. Search and focus on devices, inspect findings, and save or copy the current view
  (`70aab625`, `e2864953`, `4b11a673`, `27425d8e`, `ed472cf7`).
- Review and apply exact scenario pack changes, including locked organization dependencies,
  authored overrides and validation findings. Duplicate scenarios across projects and review
  the destination's default pack after moving or copying a scenario. Studio chat accepts
  explicit pack changes on editable drafts (`99d1c3ee`).
- Keep chat table columns readable and correct packaged-path handling for bundled pack drafts
  on Windows (`4660db4a`, `99d1c3ee`).
- Apply the same diagram export filename rules on every host OS.
- Open **Visualize** directly on published scenarios, including the bundled examples. Studio
  verifies the installed entrypoint and the frozen scenario together before drawing the diagram.

**Bundled content**

- Ship routed 1.1.0 editions of all five bundled scenarios. Add Northstar Health 1.2.0,
  MetroLink Specialty Care 1.1.0 and Talus Enterprises 1.0.0 as official organization packs
  (`05f28a36`, `087bc7c1`, `8c33c3e4`).
- Add the Talus Enterprises Acceptance Files example and its companion case materials (`a0bcc7ca`).
- Promote official packs with their dependency identities and ancestry intact. Keep them
  draftable and remap their storage presets when copied (`74a39457`, `c3f11599`).

**Generation and evaluation**

- Evaluate authored network paths independently and retain routed visibility across checkpoint
  resume. Ground-truth Zeek expectations use the sensor's translated ports and require a
  completed TCP connection for X.509 coverage
  (`73212f1e`, `5a270787`, `039cad07`, `b28d3986`).
- Keep deferred macOS shell commands within the owning GUI session and qualify macOS SSH
  receivers before routing. Preserve observed network attempts on denied mailbox reads and
  render standard HTTP reason phrases (`039cad07`, `bcc97830`).

**Qualification and installers**

- Qualify the exact prerelease commit before tagging. Qualification reuses eligible CI results and
  records the verified installers for a separate publication dispatch after review
  (`9e03b0ef`, `ea99b23d`).
- Balance slow release tests across six runners using observed costs for the routed examples.
  Give the checkpoint test harness time to reach its existing interruption point on shared runners.
- The Apple Silicon macOS installer is ad-hoc signed and ships without Developer ID signing or
  notarization. The Windows 11 x86_64 installer is unsigned. Linux AppImages target Ubuntu
  24.04 on ARM64 and x86_64. Codex is a separate install for assisted authoring.

## v3.0.0rc3 (2026-11-21)

EvidenceForge 3.0 adds support for simulated macOS workstations and introduces EvidenceForge Studio.
This release candidate includes the work from the 2.2 alpha series. Existing CLI, agent-skill,
and legacy-scenario workflows remain supported.

**Simulated macOS workstations**

- Model macOS 27 arm64 workstations in the same scenario as Windows and Linux hosts, with
  correlated activity across endpoints, servers, and network sensors.
- Generate Endpoint Security events for modeled process starts, execution, known exits, and
  selected file operations. Mac hosts can also produce selected Unified Log messages,
  interactive shell history, and eCAR evidence.
- Model supported Terminal, iTerm2, Finder, browser, and SSH activity. The macOS simulation
  guide documents the supported workloads and coverage limits.
  [Read the macOS simulation guide](https://github.com/Cisco-Talos/EvidenceForge/blob/v3.0.0rc3/docs/macos.md).

**Introducing EvidenceForge Studio**

- Author scenarios and reusable environment packs, validate inputs, run and resume generation,
  and inspect log bundles and evaluation scorecards from a desktop workspace.
- Version and share scenarios and packs with frozen dependencies. Organize work by project,
  retain authoring conversations, and compare runs with the scenario inputs that produced them
  (`1a0bea4e`, `8dca987b`). A project can suggest an exact released pack for new scenarios
  (`1126448d`).
- Start with five bundled example scenarios. Run them as supplied or duplicate one into a
  project and make it your own. Settings can install or update the examples in any workspace
  (`86d74702`, `f50a520b`, `78db6f84`).
- Install Studio on Apple Silicon macOS, Ubuntu 24.04 ARM64 or x86_64, or Windows 11 x86_64.
  Each installer includes Python, the engine, resources, and authoring skills. Codex is a
  separate install for assisted authoring.

**Ground truth and evaluation**

- New schema-5 bundles include `GROUND_TRUTH_EVENTS.jsonl`, a deterministic record of authored
  occurrences, their consequences and what each log source is expected to show. Evaluation
  adds a fifth, equally weighted **Ground Truth Agreement** pillar with a 95% acceptance
  threshold. Studio scorecards show agreement diagnostics, and schema-3 and schema-4 bundles
  retain four-pillar evaluation (`9d105bb5`, `8f0365cd`, `394eeb80`, `447a7087`, `f4e9f812`,
  `0da82b66`).
- `eforge eval` reads complete datasets and can spill to disk to honor a configurable
  working-memory budget. Use `--memory-budget-mib` and `--scratch-dir` to control it. Matching
  improvements cover typed fields, DNS TXT, HTTP transactions, IDS thresholds and which
  observations qualify for cadence and anomaly scoring (`65fa5c73`, `e2b7593b`, `394eeb80`).
- Ground-truth checks recognize native Samba close messages and distinguish web requests
  from different clients in the same second. Windows process agreement compares the
  4688 target account with the eCAR process principal when the target account is present
  (`dc2c28ea`).

**Generation correctness**

- Linux and macOS share a foreground process lifetime model. Executable launches reuse installed
  or previously produced files. When the scenario implies a file creation, ground truth
  attributes it to the launching parent before execution, and validation reports it as
  informational (`a503e96b`).
- Authored logoffs now fail validation when no earlier storyline action can own the session.
  Deferred SSH and RDP sessions that cross the collection-window start can publish their evidence
  without aborting the run (`38337de6`, `eb3d85fc`).
- Storyline commands now run inside RDP sessions when eCAR output is disabled, and each network
  sensor uses one consistent identity regardless of hostname capitalization. Sensor UIDs,
  capture settings, ground truth and evaluation all use that identity (`7b2c539e`, `ae8bff6e`).
- Improved Windows process creator and authentication evidence, Linux console session ownership,
  macOS execution and filesystem metadata, HTTP and TLS observations, mail sessions, and SMB file
  and storage behavior. The realism assessment also prompted a broader mixed-OS benchmark
  (`c44d7a72`, `394eeb80`, `51629cd7`, `6e486fec`, `8404cfcd`, `887367c7`, `15b85996`,
  `3a01cbea`, `66e8e5f4`, `3db5af45`).

**Installers and known limits**

- The Apple Silicon DMG contains a fully ad-hoc-signed app bundle, fixing the “damaged” message
  seen after downloading and installing rc1. macOS may still require **Open Anyway** because the
  app ships without Developer ID signing or notarization (`40ec4c92`, `c0abf0f5`).
- The unsigned Windows 11 x86_64 NSIS installer offers **Just me** and **Everyone** scopes and
  uses private per-account Studio state. Uninstall preserves data by default and offers three
  opt-in cleanup choices with review and progress (`602ab2ec`, `9ccfeeb3`, `8eacd6c6`,
  `f650f283`, `12d0e75e`, `eac59e9b`, `922129e4`, `a5d5ff98`, `c6b15412`).
- Native Windows Codex authoring uses MXC and PowerShell. Improvements cover Codex discovery,
  helper startup and shutdown, long-path artifact and SQLite access, and checkpoint publication
  inside MXC (`7e3cf951`, `18fbee49`, `5eb4edd3`, `b99cb31e`, `d15127cd`, `d77aeaef`,
  `40aab0c8`, `5daed0fe`, `031c77ad`, `718af5db`, `c1186030`, `e021a95f`, `34c3b675`,
  `b1e5eea7`, `e4f23d35`, `d7e138fa`).
- Windows generation finalization can be slow. One packaged 24-hour example took about
  1 hour 40 minutes inside the Windows authoring sandbox, with roughly 88 minutes spent after
  the simulated hours completed.
- Studio uses its reviewed backup and upgrade process for existing workspaces.

**Release checks and dependencies**

- Release checks cover native Studio recovery, both Windows installation scopes, evaluator memory
  use, and draft generation of all five bundled examples. The slow suite now runs in five
  balanced shards, and reusable CI evidence is tied to the shard layout (`eb83f6b4`, `4534aba0`,
  `11a74d5e`, `c11c2176`, `eb3d85fc`, `a8344c6c`, `95982c2a`, `a130c3f8`, `5f1df2fd`).
- Updated runtime and development dependencies, including Pydantic, FastAPI and Typer. Fixed
  the CLI’s incomplete-generation choice for Typer 0.29 and streamlined checks on docs-only
  pull requests (`36bef307`, `b3708e1a`, `ec1a2f8e`, `a171976b`, `64242b4f`, `729bd3aa`,
  `3af251db`, `2433daae`).
- Restored navigation in two packaged configuration references and shortened the Studio test
  fixture's warm-up while retaining its frozen-input generation checks (`b0a9d426`).
- Release-mode installers can be built and verified before tagging. Refreshed slow-test
  shard costs and pinned the RDP boundary and macOS shell fixtures to the cases they validate
  (`dc2c28ea`).
- Windows packaging selects the setup file for the synchronized Studio version, even when
  the Rust build cache contains installers from earlier versions.

## v3.0.0rc2 (2026-11-21)

Internal-only release candidate. The tag was created for testing, and release validation
blocked publication. Superseded by `3.0.0rc3`.

## v3.0.0rc1 (2026-11-18)

Internal-only release candidate for EvidenceForge 3.0. It was never announced and was
superseded by `3.0.0rc3`.

## v2.2.0a6 (2026-11-09)

Sixth alpha of the planned 2.2.0 release and the first published snapshot with
experimental **macOS 27 workstation simulation**, alongside existing Windows and
Linux support. Scenarios can model mixed environments containing all three
operating systems. Simulated-host support is independent of the computer running
EvidenceForge. This release includes the capabilities prepared for a5, which was
not published, plus the determinism corrections and CI improvements below.
Source-launched Studio testing has been accepted; installer checks remain enforced
by the release workflow.

**Release determinism corrections**

- Preserve seeded ambient file actions across publication and import by sampling
  action/weight pairs in canonical order. Equivalent configuration mappings now
  produce identical canonical file activity and source-local metadata (`a70ca8c5`).
- Restore the complete checkpoint, including incremental allocator segments, in SSH
  compatibility resume tests. Retain exact output comparisons and explicitly verify
  the used-session-ID ledger (`a70ca8c5`).

**CI execution and release checks**

- Balance eight routine shards per OS and four Linux slow shards using retained
  timings. Verify complete, disjoint selections and combine all Linux coverage
  shards before enforcing the unchanged 70% threshold (`7b1e5421`).
- Reuse recent successful results across equivalent PR, dev and release inputs only
  after verifying source, job/artifact provenance, runtime/toolchain, runner image
  and coverage mode. Queue matching consumers and retain fresh-run controls
  (`7b1e5421`, `0470fc13`).
- Share native recovery gates, overlap read-only installer builds with release tests,
  and preserve older-tag recovery and every publication gate (`7b1e5421`).
- Verify workflow contracts through parsed YAML and command arguments (`144b4ec8`).
- Allow cold AssetBrowser category resolution time to complete in CI while retaining
  pagination, lazy-detail and search assertions (`0c4f7168`).

**Introducing simulated macOS hosts**

- Add Mac application catalogs, persona defaults, deployment rules, SSH receivers
  and network visibility (`d76c7e77`, `43d52356`, `af6a355d`, `e07bbe4a`).
- Model supported Terminal, iTerm2, Finder, browser/helper, SSH and selected system-job
  process lifecycles (`f529e12a`, `bf03e53e`, `b32fb552`, `bec1e3c9`, `28e66791`,
  `84c9864a`, `dda966ac`, `e928bf5d`, `23705907`, `56452271`).
- Preserve process ancestry, arguments, environment, credentials, terminal ownership,
  executable metadata, signing facts and known exit results across correlated evidence
  (`5f2d4c16`, `01800dd8`, `120a0231`, `913c1932`, `a3f5781f`, `9f8c619c`).
- Add native Endpoint Security observations for process fork, execution, known exit
  and selected file operations (`33372a78`, `239b0041`, `74e87fdb`, `4586fcb2`,
  `74907aa9`, `09acf964`, `1d4a0351`, `4cf5ac22`, `acbaf51f`).
- Add selected Unified Log messages for workspace entry, application-policy refusal
  and accepted SSH authentication (`a592c0cf`, `d28f1f8c`, `87f677aa`, `352bc159`).
- Add interactive zsh history and explicitly modeled interactive Bash history
  (`acbaf51f` and preceding Mac implementation commits).
- Support bounded file creation, modified-close, rename/replacement and deletion,
  including a VS Code document-save workload (`acbaf51f`).
- Add native process-coverage accounting, output filtering and checkpoint recovery.
  Distinguish complete process starts, known exits and unknown outcomes (`acbaf51f`
  and preceding Mac implementation commits).

**Generation realism and correctness**

- Improve interactive developer activity pacing and browser-instance ownership
  (`cc97f09f`, `acbaf51f`).
- Bind generated Windows browser User-Agent versions to modeled application versions
  while preserving explicitly authored headers (`cc97f09f`).
- Give Windows interactive sessions their own session-specific SMSS process ancestry
  and corresponding lifecycle handling (`cc97f09f`).
- Replace clock-derived Linux logind session numbering with modeled allocation
  ownership (`cc97f09f`).
- Correct Debian sysstat collection to its ten-minute schedule (`cc97f09f`).
- Expand typed Linux shell pipelines into their constituent processes and retain
  parent lifetimes through dependent child activity (`cc97f09f`).
- Model UDP firewall-state expiration separately from application completion
  (`cc97f09f`).
- Improve mixed-fleet identity and protocol consistency, network attribution, command
  completion and interactive-only shell-history eligibility (`42d6440a`, `e30c1875`,
  `54e5a8ab`, `7e4396e0`, `00809d33`, `cc0247f5`).

**Studio workflow improvements**

- Make authoring chat use the same selected engine and configuration as GUI
  validation, including source-launched Studio sessions (`d256ad6f`).
- Add spinners, updated check times and persistent inline failure messages across
  validation, environment inspection, library refresh, resource forecasts, import
  checks and log previews (`d256ad6f`).
- Temporarily hide superseded validation findings during a check; retain previous
  forecasts and log previews with clear labels during refreshes and failures (`d256ad6f`).
- Show **Ready to import** or **Needs attention** for import reviews. Prevent
  confirmation of an expired review after refresh failure (`d256ad6f`).
- Retain Environment inspection when its section is collapsed and reopened. Changed
  inputs and explicit refresh still trigger inspection (`d256ad6f`).
- Put Environment progress and check time in its header (`d256ad6f`).
- Expose Mac assets, native previews and process coverage in Studio; correct
  platform-specific application editing and scorecard presentation (`6b543989`, `acbaf51f`).

**Validation and recovery fixes**

- Prevent Cisco IOS XE/XR labels from being misclassified as macOS (`d256ad6f`).
- Preserve native entitlement object and array types during serialization (`acbaf51f`).
- Correct historical process/network attribution without modifying already-ended
  process state (`acbaf51f`).
- Preserve SSH lifecycle construction and publication when endpoint output is
  omitted; reject checkpoint capture when retained process authority is invalid (`acbaf51f`).
- Correct bounded command lifetimes, environment-carrier quoting and Snare calendar
  timestamp validation (`acbaf51f`).
- Improve test portability and packaged Mac generation/evaluation checks (`acbaf51f`).
- Revise platform/log-format mappings, Mac capability/limitations documentation,
  configuration references, parser quickstarts and release guidance. Preserve
  bounded acceptance evidence and private-reference collection/review workflows
  (`d0e97a8a`, `1bf7be99`, `acbaf51f`, `d256ad6f`).

**CI and dependency maintenance**

- Give Linux and Windows full test suites a 120-minute budget, including release
  coverage checks (`7186f6e9`). Run CI on dev pushes and support manual CI runs
  (`9a5f7df6`).
- Update the proxy population and Linux daemon test fixtures to reflect the supported
  User-Agent catalog and canonical pipeline timing/process ownership (`fb101f9c`).
- Integrate dependency updates, including Pydantic 2.14.1, FastAPI 0.143.0,
  Typer 0.27.3, Ruff 0.17.0, filelock 4.2.1 and the reviewed GitHub Actions pins
  (`c922fffb`, `af14962d`).

**Scope and limitations**

- Mac simulation currently targets macOS 27 workstations and the documented supported
  launch families.
- Unified Log coverage includes selected messages; general launchd logging remains
  unavailable.
- Filesystem coverage is limited to qualified operations. Complete application helper
  graphs, including Docker Desktop's full helper population, remain outside scope.
- Some desktop-application metadata remains provisional pending the broader
  installation audit.
- Mac source parsing does not establish external SIEM normalization compatibility.
- Studio installers remain available for Apple Silicon macOS and supported Ubuntu
  24.04 architectures. The macOS installer has no Developer ID signature or notarization.

## v2.2.0a5 (2026-11-09)

Prepared but not published: slow determinism checks failed before installer builds.
Its immutable source tag is retained; the fixes are included in a6.

Fifth alpha of the planned 2.2.0 release. This alpha introduces experimental
**macOS 27 workstation simulation**, alongside existing Windows and Linux support.
Scenarios can now model mixed environments containing all three operating systems.
Simulated-host support is independent of the computer running EvidenceForge.
Source-launched Studio testing has been accepted.

**Introducing simulated macOS hosts**

- Add Mac application catalogs, persona defaults, deployment rules, SSH receivers
  and network visibility (`d76c7e77`, `43d52356`, `af6a355d`, `e07bbe4a`).
- Model supported Terminal, iTerm2, Finder, browser/helper, SSH and selected system-job
  process lifecycles (`f529e12a`, `bf03e53e`, `b32fb552`, `bec1e3c9`, `28e66791`,
  `84c9864a`, `dda966ac`, `e928bf5d`, `23705907`, `56452271`).
- Preserve process ancestry, arguments, environment, credentials, terminal ownership,
  executable metadata, signing facts and known exit results across correlated evidence
  (`5f2d4c16`, `01800dd8`, `120a0231`, `913c1932`, `a3f5781f`, `9f8c619c`).
- Add native Endpoint Security observations for process fork, execution, known exit
  and selected file operations (`33372a78`, `239b0041`, `74e87fdb`, `4586fcb2`,
  `74907aa9`, `09acf964`, `1d4a0351`, `4cf5ac22`, `acbaf51f`).
- Add selected Unified Log messages for workspace entry, application-policy refusal
  and accepted SSH authentication (`a592c0cf`, `d28f1f8c`, `87f677aa`, `352bc159`).
- Add interactive zsh history and explicitly modeled interactive Bash history
  (`acbaf51f` and preceding Mac implementation commits).
- Support bounded file creation, modified-close, rename/replacement and deletion,
  including a VS Code document-save workload (`acbaf51f`).
- Add native process-coverage accounting, output filtering and checkpoint recovery.
  Distinguish complete process starts, known exits and unknown outcomes (`acbaf51f`
  and preceding Mac implementation commits).

**Generation realism and correctness**

- Improve interactive developer activity pacing and browser-instance ownership
  (`cc97f09f`, `acbaf51f`).
- Bind generated Windows browser User-Agent versions to modeled application versions
  while preserving explicitly authored headers (`cc97f09f`).
- Give Windows interactive sessions their own session-specific SMSS process ancestry
  and corresponding lifecycle handling (`cc97f09f`).
- Replace clock-derived Linux logind session numbering with modeled allocation
  ownership (`cc97f09f`).
- Correct Debian sysstat collection to its ten-minute schedule (`cc97f09f`).
- Expand typed Linux shell pipelines into their constituent processes and retain
  parent lifetimes through dependent child activity (`cc97f09f`).
- Model UDP firewall-state expiration separately from application completion
  (`cc97f09f`).
- Improve mixed-fleet identity and protocol consistency, network attribution, command
  completion and interactive-only shell-history eligibility (`42d6440a`, `e30c1875`,
  `54e5a8ab`, `7e4396e0`, `00809d33`, `cc0247f5`).

**Studio workflow improvements**

- Make authoring chat use the same selected engine and configuration as GUI
  validation, including source-launched Studio sessions (`d256ad6f`).
- Add spinners, updated check times and persistent inline failure messages across
  validation, environment inspection, library refresh, resource forecasts, import
  checks and log previews (`d256ad6f`).
- Temporarily hide superseded validation findings during a check; retain previous
  forecasts and log previews with clear labels during refreshes and failures (`d256ad6f`).
- Show **Ready to import** or **Needs attention** for import reviews. Prevent
  confirmation of an expired review after refresh failure (`d256ad6f`).
- Retain Environment inspection when its section is collapsed and reopened. Changed
  inputs and explicit refresh still trigger inspection (`d256ad6f`).
- Put Environment progress and check time in its header (`d256ad6f`).
- Expose Mac assets, native previews and process coverage in Studio; correct
  platform-specific application editing and scorecard presentation (`6b543989`, `acbaf51f`).

**Validation and recovery fixes**

- Prevent Cisco IOS XE/XR labels from being misclassified as macOS (`d256ad6f`).
- Preserve native entitlement object and array types during serialization (`acbaf51f`).
- Correct historical process/network attribution without modifying already-ended
  process state (`acbaf51f`).
- Preserve SSH lifecycle construction and publication when endpoint output is
  omitted; reject checkpoint capture when retained process authority is invalid (`acbaf51f`).
- Correct bounded command lifetimes, environment-carrier quoting and Snare calendar
  timestamp validation (`acbaf51f`).
- Improve test portability and packaged Mac generation/evaluation checks (`acbaf51f`).
- Revise platform/log-format mappings, Mac capability/limitations documentation,
  configuration references, parser quickstarts and release guidance. Preserve
  bounded acceptance evidence and private-reference collection/review workflows
  (`d0e97a8a`, `1bf7be99`, `acbaf51f`, `d256ad6f`).

**CI and dependency maintenance**

- Give Linux and Windows full test suites a 120-minute budget, including release
  coverage checks (`7186f6e9`). Run CI on dev pushes and support manual CI runs
  (`9a5f7df6`).
- Update the proxy population and Linux daemon test fixtures to reflect the supported
  User-Agent catalog and canonical pipeline timing/process ownership (`fb101f9c`).
- Integrate dependency updates, including Pydantic 2.14.1, FastAPI 0.143.0,
  Typer 0.27.3, Ruff 0.17.0, filelock 4.2.1 and the reviewed GitHub Actions pins
  (`c922fffb`, `af14962d`).

**Scope and limitations**

- Mac simulation currently targets macOS 27 workstations and the documented supported
  launch families.
- Unified Log coverage includes selected messages; general launchd logging remains
  unavailable.
- Filesystem coverage is limited to qualified operations. Complete application helper
  graphs, including Docker Desktop's full helper population, remain outside scope.
- Some desktop-application metadata remains provisional pending the broader
  installation audit.
- Mac source parsing does not establish external SIEM normalization compatibility.
- Studio installers remain available for Apple Silicon macOS and supported Ubuntu
  24.04 architectures. The macOS installer has no Developer ID signature or notarization.

## v2.2.0a4 (2026-10-14)

Fourth alpha of the planned 2.2.0 release. Includes the Studio chat, file-summary and published
pack-discovery improvements prepared for a3, plus the missing-pack diagnostic correction that
unblocks release CI. The a3 snapshot was not published.

**Studio conversations**

- Fix Stop and stop-on-quit requests by retaining the actual Codex turn ID. Add Queue and Steer
  follow-ups with a configurable default, an accessible send menu and Cmd/Ctrl+Enter for the
  opposite mode. Queues retain separate editable messages, pause after interruption, failure,
  uncertain delivery or leaving the workspace, and require explicit resumption. Stable client
  IDs and serialized dispatch prevent duplicate submissions (`bca61b03`).
- Render commentary, partial answers and tools chronologically, retaining interim text after
  the final answer. Add readable expandable tool entries, live "Working for" and completed
  "Worked for" durations, bottom following with Jump to latest, saved drafts and anchored
  reading positions, and message/code copying (`bca61b03`).
- Add structured clarification cards with independent answers, option descriptions and a
  UI-provided Other text field. Retire resolved requests and preserve secret-input masking.
  Collapse the conversation list completely and remove fixed message-width caps while keeping
  compact short messages and proportional bubble widths (`bca61b03`).
- Group affected files by created, edited, removed and renamed/moved operations. Show relative
  paths, rename origins, recorded line additions/removals and explicitly current file sizes.
  Preserve completed deletions and recorded patches without inferring changes from answer prose.
  Remove Open source, View changes and Validate shortcuts from chat; workspace actions and copy
  controls remain available (`52464e46`).
- Append database version 3 and settings version 2 through Studio's reviewed upgrade,
  verified-backup and recovery flow. Preserve released migration declarations and source files;
  chat UI state stays in Studio's private storage (`bca61b03`).

**Published pack discovery**

- Include verified Schema 3 industry and organization publications in CLI inventory, exposing
  their exact references, display names, dependencies and resolvability. Align discovery and
  dependency locking with exact-reference lookup, preserving legacy imported-release hydration.
  Deduplicate identical project identities, reject conflicting contents and report damaged
  entries individually while retaining valid peers (`bca61b03`).
- Record the composition change as generation behavior revision 164 with its matching surface
  digest, fixing the generation guard failure. Equivalent resolved-input rendering remains
  unchanged (`bca61b03`).
- Preserve the established missing-project-pack diagnostic when neither repository contains the
  requested pack, and reject dangling publication links before falling back to legacy copies.
  Record the matching behavior revision 165; equivalent resolved-input rendering remains
  unchanged (`5a4aadd7`).

**Repository and release maintenance**

- Untrack project-local EvidenceForge state and prevent state-cleanup-only changes from
  publishing a release (`d29874a6`). Make the iteration benchmark self-contained and independent
  of local project packs and configuration (`5a775300`).
- Record the verified 2.2.0a2 publication and its installer checksums (`38f49f87`).
- Record the failed a3 release checks and recovery, preserving its original tag while preparing
  the corrected source for a new alpha (`7e04752b`, `4063f496`, `2e0b2867`).

**Alpha availability**

Installers target Apple Silicon macOS and Ubuntu 24.04/glibc 2.39 on ARM64/x86_64. Intel macOS
and Windows installers are not included. The macOS app remains unsigned and not notarized;
Codex is installed separately for authoring. Other Linux distributions, clean-machine deployment
and separate OS-account acceptance remain outstanding.

## v2.2.0a3 (2026-10-14)

Prepared but not published. The tagged snapshot (`cca6c071`) contained the Studio chat and
published-pack discovery changes (`bca61b03`, `52464e46`). Release CI found a changed diagnostic
for a missing project pack and blocked installer builds and publication. The original tag is
retained; the correction (`5a4aadd7`) ships in a4. See the
[alpha release worklog](docs/worklog/2026-10-14-release-2.2.0a3.md) for the checks and recovery.

## v2.2.0a2 (2026-10-12)

Second alpha of the planned 2.2.0 release. Adds native Ubuntu ARM64/x86_64 AppImages alongside
the Apple Silicon macOS DMG, a consistent Studio action interface and Codex account readiness.
Studio usability, lifecycle, and Linux implementation changes are in `3c6ac0d7`.

**Generation scheduling**

- Fix issue #444: index storyline and red-herring events relative to the scenario's
  start, including minutes and seconds. Non-hour-aligned runs now execute authored
  activity during its generation pass before lifecycle cleanup; hour-aligned output
  remains unchanged. Cover both reported start dates and checkpoint/resume equivalence
  (`f452a4be`).

**Studio usability and recovery**

- Unify object menus across libraries, workspaces, conversations, assets, runs and bundles.
  Keep selected text shortcuts and collapsed status summaries; use stable action ordering,
  disabled reasons and explicit destructive-action confirmations. Preserve sized generation
  forecasts and live job pause/resume/stop controls (`27ccd099`).
- Scope section menus to their own objects, group runs from related scenario drafts and releases,
  and show each run's captured version. Remove duplicated expanded-run actions and improve the
  conversation creation shortcut (`bf6ae31f`). Validate packs inline without opening Properties,
  restore scenario publication after bundle-metadata inspection, and collapse individual bundle
  runs while keeping the list open (`431c9e95`, `2a29953d`).
- Show Codex as red when disconnected, yellow when connected but unavailable for work, and green
  when signed in and ready. Open connection/account details and the shared Login flow from the
  indicator; update open conversations after account changes without losing drafts (`48c564ca`).
- Keep existing and new chats on published scenarios and packs as read-only discussions.
  Require New draft and a new conversation for revisions; enforce and verify Codex sandbox
  restrictions on every turn, refuse escalation and external mutation tools, and exercise
  native permission checks on macOS and both Linux architectures (`a06d5dbc`, `fdc57c5c`).
- Complete scenario and pack drafts after successful publication, preserving their
  conversations, project assignment and run history. Revise releases through a new
  draft; show the latest published version by default with older versions available
  through Show previous versions (21014fc1, 96642857).
- Preserve managed scenario sources and conversation identities, reconnect moved drafts,
  and provide explicit recovery for missing source registrations.
- Recognize untouched starter drafts, defer forecasts and runnable actions until authoring,
  and keep readable publication errors within their review dialog.
- Show saved generation diagnostics for stopped runs; improve publisher setup/editing and
  prefill publication with the next suggested version.
- Explicitly notify the shared helper on app exit, let background jobs drain before shutdown,
  and cancel pending exit when Studio reconnects. Retain crash/heartbeat fallback protection.
- Use the branded About window across platforms and add Linux File → Quit / Ctrl+Q.
- Keep the window responsive while connecting to the helper and installing its runtime;
  show Retry only when connection fails.
- Correct runtime cleanup process inspection on Linux and macOS, retain genuine runtime users,
  and group persistent cleanup warnings with the retry schedule.

**Linux preparation**

- Improve native Linux selector readability, install missing bundled skills using the saved
  scope, and document Ubuntu sandbox prerequisites with a lightweight Linux-only advisory.
- Add repeatable source synchronization to the build VM with replacement backups.
- Prepare native Linux and AppImage builds alongside the macOS DMG. Platform build evidence
  and remaining acceptance are recorded in the installer worklog.
- Bundle GStreamer plugins in the Linux AppImage so WebKitGTK can find `appsink` at startup.
- Exclude macOS transfer metadata from Python wheels and verify packaged generation behavior
  before bundling, fixing an AppImage generation failure caused by an extra `._publisher.py` file.
- Register the Linux AppImage as EvidenceForge Studio with its logo in the application menu
  and dock, retaining a per-user launcher outside the temporary mount.

**Release automation history since the first alpha**

- Build and verify native macOS Apple Silicon and Ubuntu ARM64/x86_64 installers,
  require all three installer/checksum pairs before publication, and provide build-only
  previews (`a21b7272`). Recognize Tauri's native `amd64` bundle name while retaining
  `x86_64` in public AppImage filenames (`52918e62`).
- Recover tagged release publication after CI workflow failures (`99a0b5e1`).
- Declare the captured-source cache registration as behavior revision 163 with no rendering
  impact, keeping checkpoint fingerprints current. Preserve Unicode Windows durability failure
  reports without masking the child process's exit code (`6a43f56c`).
- Record successful first-alpha publication and installer acceptance (`3f31c0d1`, `0aa8a2ae`).

**Alpha availability and acceptance**

- Installers target Apple Silicon macOS and Ubuntu 24.04/glibc 2.39 on ARM64/x86_64. Intel macOS
  and Windows installers are not included. The macOS app remains unsigned and not notarized;
  Codex is installed separately for authoring.
- The user accepted recent smoke tests on all systems, including the most recent macOS build,
  and explicitly waived repeating interactive tests for this release. Automated release and
  packaged-installer checks remain required. Other Linux distributions, clean-machine deployment
  and separate OS-account acceptance remain outstanding.

## v2.2.0a1 (2026-10-09)

First alpha of the planned 2.2.0 release. Introduces EvidenceForge Studio,
a standalone macOS application, and portable scenario and pack releases.
Existing CLI and native chat-skill workflows remain available. Log generation
remains deterministic and makes no LLM calls.

**EvidenceForge Studio**

- Introduce a desktop workspace for authoring scenarios and packs, validating
  inputs, running generation, inspecting bundles, and reviewing evaluations.
  Studio uses a Tauri/React interface with a durable local service
  (`a271102f`, `75d09d0d`).
- Add project-aware libraries, folders, filters, saved views, contextual
  search, cloning, and remembered disclosure states. Keep authoring conversations
  attached to their scenarios (`3a76eac7`, `eaf3666b`, `f900abab`, `36b67ffc`,
  `a2586655`, `656bb749`).
- Add environment inspection, exact pack-version selection, guided asset
  editing, and optional project/scenario configuration contexts
  (`d81719fc`, `d61fb65c`, `388ac686`, `5ce4338f`).
- Import scenarios and portable packs with dependency review, and discover
  existing generation bundles produced outside Studio
  (`0d7bacc7`, `8c4e4e7d`, `46d9ab70`).
- Improve authoring controls, model selection, validation feedback, native file
  dialogs, source navigation, and visibility of chat failures
  (`e2d0b0a6`, `53c89678`, `87dd6258`, `53d0681a`, `f52d3f8f`).

**Generation and evaluation**

- Freeze generation inputs when jobs are queued and maintain durable job
  histories, keeping run outcomes separate from subsequent input changes
  (`85c25f43`, `75d09d0d`, `c33f6f93`).
- Bring runs, bundles, and evaluation results together in scenario workspaces.
  Link scores to saved evaluation details and show recent outcomes without
  requiring every run to be expanded (`1e7ececd`, `973b5996`, `b21ab793`,
  `111947dd`, `c27c5b24`).
- Predict generation resource requirements and reuse cached forecasts. Show
  recorded generation sizes and the specific log types present in bundles
  (`d5fbae3c`, `46cccbd1`).

**Portable scenario and pack releases**

- Introduce Schema 3 lifecycle metadata, editable drafts, immutable local
  releases, exact ancestry, release notes, and linked upgrades. Earlier
  scenario schemas 1/2 and pack schema 2 remain readable (`46cccbd1`).
- Freeze source files, supporting assets, pack dependencies, and effective
  configuration when publishing authored releases. Verify imported contents
  and reject conflicting or modified releases (`46cccbd1`).
- Export and import portable `.efscenario` and lifecycle `.efpack` archives.
  These archives carry authored content and dependencies; generated logs and
  checkpoints remain separate (`46cccbd1`).
- Expose lifecycle operations through the CLI, native chat skills, and Studio.
  Add optional display titles and a Properties interface for metadata, release
  history, lineage, and validation provenance (`46cccbd1`).
- Add reviewed scenario and pack deletion with dependency warnings and
  protections for active work. Preserve portable paths in deletion receipts
  (`4555ee68`, `46cccbd1`, `cf0afd1b`).

**Standalone macOS application**

- Package Studio with a private Python runtime, the EvidenceForge engine,
  supporting resources, and native authoring skills. Using the packaged app
  does not require a separate Python installation (`105f1478`).
- Add backed-up Studio state upgrades and recovery, account isolation, and
  configurable retention and cleanup of installed runtimes
  (`86d5f6f0`, `77b2d51b`).
- Preserve bundled pack identity across runtime upgrades and share the product
  version between Studio and its engine (`7a8a0fb8`, `17364e8f`).

**Release automation and fixes**

- Build and attach the macOS DMG and SHA256 checksum automatically through
  GitHub Actions. Require release checks and installer verification before
  publishing the complete GitHub Release.
- Support numbered alpha, beta, and release-candidate versions. Prereleases
  can publish from annotated tags on dev while main retains the previous
  stable release (`1b991359`).
- Fix same-host deferred SSH process endpoint resolution and restore the
  portable pack archive inspection contract (`5fc5d751`, `ab09dbcf`).
- Improve platform-specific permission and Windows path tests, desktop
  presentation, and authoring-skill guidance
  (`c0e5c5c3`, `7bc56cea`, `9072839b`, `90ccbd80`, `46849810`).

**Alpha availability and limitations**

- The standalone installer targets Apple Silicon macOS. Intel macOS, Linux,
  and Windows installers are not included in this alpha.
- The macOS application is unsigned and has not been notarized.
- Codex must be installed separately to use Codex-assisted authoring.
- Studio GUI platform support is separate from existing engine/CLI support.
- Clean-machine installation and testing under separate OS accounts remain
  outstanding acceptance checks.

## v2.1.2 (2026-09-24)

This patch release closes realism defects found in assessment loops 80 and 83–101. It improves
source-native semantics and cross-source identity, process, session, lifecycle, and timing
consistency without changing public interfaces or authored scenario schemas.

**Windows sessions, remote administration, and process lifecycles**

- Reconcile authored and baseline RDP sessions, reconnect disconnected owners before dependent
  work, pair source aliases before publication, preserve transition evidence, and enforce session
  lifecycle deadlines (`5055e714`, `dab03869`, `b1fa7b56`, `be14d325`, `846547a2`, `23a5e5cc`,
  `2f97c253`, `7b09825c`, `13eec5b4`, `e2ecb2b3`, `733b96d6`, `fc2b1b38`).
- Preserve process/session ownership through SMB and other dependent activity; serialize storyline
  commands, scope lifecycle holds correctly, retain finalized-process identity, and cluster
  provider thread identities (`fcb2b5fc`, `6d4ca336`, `cb7c756a`, `b8bdf849`, `80e09c66`,
  `0cca756a`, `c1b965ee`, `5beb3b6f`, `5e28b22b`).
- Complete RunAs explicit-credential actions and align Type 9 credential use, caller bootstrap,
  child lifetimes, source evidence, and process ownership (`b3e5eb40`, `542fdc66`, `fc1a32aa`,
  `bca46018`, `836b8364`, `d1604935`, `1c3d0c0b`, `7b09825c`).

**SMB, proxy, and browser identity**

- Bind credentialed SMB and Samba operations to exact source processes, preserve credential
  authority and ancestry, reserve source scheduling headroom, and keep target attribution local
  (`b1c8583c`, `8e32371e`, `8e92d88c`, `7e6c5c83`, `921be6e0`, `b69c835f`, `2cf462d6`,
  `a6408d25`, `4f78f242`, `c64ae348`, `54f6bc67`).
- Carry stable browser process identity through explicit-proxy planning and HTTP rendering, and
  preserve HTTP body/request timing semantics (`a26bb6ca`, `bf4a07f2`, `b8b015c7`, `7fe30e5e`,
  `edc3d50c`, `46bad9c0`, `d2089f12`, `f8374d39`).

**Linux, network, and source-native evidence**

- Preserve full native Windows file identities in Bash history export plans so SQLite's signed
  integer limit cannot interrupt journal publication; older integer rows remain readable
  (`938f7da5`).
- Keep Linux background and shell activity attached to live host/session state, rebind processes
  after SSH close, and resolve shell-session timing before process use (`81cdf1e4`, `d86edc8d`,
  `623451ca`).
- Unify Syslog forwarding with canonical transport, deterministic transport randomness, and
  runtime-owned health timing; preserve successful TCP DNS responses and TLS analyzer observations
  (`382eeaa0`, `663ed056`, `ff1ed56b`, `1253a191`, `40da26c5`, `284e01bc`).
- Align Nmap discovery with scan effects, preserve ICMP/Exchange and TCP DNS/Sysmon source
  semantics, enforce Exchange service cardinality, and stabilize PKINIT identity (`5206e4c1`,
  `e53b794b`, `66f61766`, `3992a09e`, `74f6c264`, `01167d78`).
- Bound command and process activity by hard session deadlines and preserve unobserved process-root
  identity in Sysmon; page wide-fleet boot materialization (`122288d3`, `bf9b7885`, `a0f9db26`,
  `7fc38cea`).

**Assessment records and maintenance**

- Record assessment results and close realism loops 80, 83–101 (`25741387`, `01ae6ac7`,
  `a0bf1031`, `b6acfe5c`, `141fc9d3`, `56e57e42`, `8b96a6fe`, `48d5039e`,
  `8d26ab0f`, `4eb1d810`, `28ae6ab1`, `932a203f`, `4ac73cc8`, `f7fb2ccf`, `603d6243`,
  `5dc388ef`, `a29c789b`, `71e40f9a`, `8d8dc8be`, `bf328206`).
- Refresh the generation behavior manifest and avoid duplicate development CI runs (`fee83e51`,
  `6551d116`, `f44cdd02`).

## v2.1.1 (2026-09-16)

This patch release makes record validation representation-aware, preserves complete Windows Snare
facts, corrects failed-logon requester semantics, and updates the external parser harness to the
current validated SOF-ELK rules. Existing authored schemas and public APIs remain unchanged.

**Record validation and evaluation**

- Replace the external JSON-logic dependency with package-owned typed record predicates and apply
  the same validation contracts across CLI preflight, generation, and evaluation. Cover incomplete
  Windows XML wrappers and every successful proxy CONNECT response (`0ca530b2`, `c7a7517f`,
  `3c4323fb`).
- Route artifacts to their native validators, distinguish malformed evidence from evaluator
  execution faults, and add reproducible compatibility, mutation, and readiness evidence
  (`ef7175b8`, `9c89e83d`, `54cf6ac3`).
- Parse Splunk web and proxy evidence during evaluation and normalize anonymous identities before
  applying Windows Snare projections (`68cd5dd8`, `2c899b06`).

**Windows Snare and external parser compatibility**

- Preserve canonical Windows facts through typed Snare projections for all supported event
  variants, with frozen compatibility tests and documented field dispositions (`1e91cf1b`,
  `7b2ea369`, `e9beeca2`, `39615693`, `f5847ed8`).
- Update the SOF-ELK pin and harness for the newer parser filenames and scoped generic-syslog probe
  tags while retaining fatal handling for malformed source records (`d25e71ba`).

**Checkpoint and authentication correctness**

- Decode recognized legacy validation snapshots and resolve checkpoint scratch paths before
  mixed-format hydration (`cd6463f7`, `2526cda3`).
- Preserve failed-logon requester identity independently from the authentication target and domain
  controller, including coherent optional 4771 and 4776 evidence (`2619b865`).
- Normalize ordinary host-log framing to LF so Windows checkpoint resume matches uninterrupted
  generation (`1146b5a3`).

## v2.1.0 (2026-09-14)

This release adds native Windows generation and checkpoint recovery on local NTFS, including
write-through checkpoint publication validated by native API tests and simulated power-loss
recovery. macOS and Linux remain the primary platforms; their implementations, generated evidence
semantics, public CLI, and checkpoint schemas remain unchanged.

**Native Windows filesystem and generation support**

- Add isolated, handle-relative NTFS operations with restrictive ACLs, native file identity,
  reparse-point rejection, safe ancestor pinning, atomic rename, exclusive creation, and explicit
  handle cleanup. Validate Unicode paths, owner rights, and delete-pending files (`2c333149`,
  `ed204011`, `aff4578c`, `185ab44b`, `b0ab4363`, `4fd15884`).
- Route Windows temporary streams, Windows/Sysmon source journals, Syslog, Bash history, Snort,
  and checkpoint storage through native filesystem paths. Preserve existing POSIX operations
  behind OS branches and wrappers (`ad7e0ca8`, `cfaf6134`, `709b4766`, `24ec42ab`).
- Correct Windows binary flushing, writable reconciliation handles, logical manifest/skill
  references, and native token ownership (`4b0971a3`, `7a5836bd`, `7160bfc6`).

**Checkpoint write-through publication**

- Flush complete checkpoint file contents and publish files and newly created directories through
  write-through native handles before acknowledging a recovery point. Authenticate and
  incrementally republish reused dependencies; durably publish and consume suspension control
  records (`ebdb1611`, `7ed890d6`).
- Stop further publication and reclamation after an uncertain recovery-index update, and defer
  reclamation in fresh processes until index durability is confirmed (`730ef96d`).
- Exercise actual native barriers, injected I/O failures, deliberately broken protocols, and
  real CLI recovery from simulated crash images. The fault model covers 906 interruption/profile
  combinations, including torn writes, reused objects, retention, and spool restoration
  (`70fc28ea`, `8bf08865`, `a2787369`). This validates the documented storage assumptions; it
  does not certify physical power-loss safety or final bundle publication.

**CI and validation**

- Run the routine Python 3.12 suite on Linux and native Windows, including one short unmarked
  generation/checkpoint/suspend/verify/resume comparison that also runs locally on macOS. Preserve
  the Linux slow-release and cross-Python portability gates (`ca146454`, `e012a93c`).
- Add a required Windows checkpoint durability job and raise the Windows routine timeout to
  45 minutes for hosted-runner variation; Linux routine and Windows durability timeouts remain
  25 and 20 minutes (`70fc28ea`, `59678514`).
- Document platform boundaries, native NTFS security and durability assumptions, CI failure
  inventories, and passing Windows/Linux/macOS validation (`65212a99`, `4fd15884`, `a2787369`).

## v2.0.1 (2026-09-14)

This patch corrects foreground process ownership, Linux resolver-health evidence, and short
Kerberos exchange timing, and prevents premature identity retirement from breaking checkpoints
during long periodic scenarios. It simplifies generation ownership and shared policy while preserving
public interfaces, authored schemas, output formats, checkpoint representations, and resume
compatibility policies. Behavior-preserving refactors retain byte-identical evidence; correctness
fixes intentionally change affected evidence.

**Realism fixes**

- Keep Linux foreground commands attached to their shell until modeled completion, termination,
  or session teardown; release early terminations promptly and do not manufacture a release at
  collection end (`ffdce735`).
- Bind baseline Linux resolver degradation/recovery evidence to the emitting host's selected DNS
  pool. Preserve stored recovery pairs on checkpoint resume and select the correct pool for new
  episodes (`237b72c1`).
- Reserve a joint source-local timing budget for responder WFP admission and subsequent Kerberos
  processing, preventing short exchanges from exhausting their committed transport interval.
  Preserve valid candidates and unrelated WFP timing, with bounded regressions and FOR668 scenario
  and checkpoint comparisons (`d2671021`).
- Retire process/session identities against completed simulation work instead of future event
  timestamps, preventing periodic lookahead from invalidating pending SSH checkpoints. Preserve
  the exact SSH source process through PID reuse and checkpoint hydration, with existing retention
  caps and checkpoint representations (`b2948b2f`).

**Process and storyline ownership**

- Consolidate shell-history eligibility across validation and both generation paths, dispatch
  typed events through family handlers, and share process-session resolution and independent
  storyline helper owners (`2f75a27b`, `bd20077e`, `d3dea0d3`, `233bbf7a`, `5858a0a8`).
- Extract process execution/termination ownership and staged network transactions; share process
  normalization and reuse decisions, separate preparation from publication, and bind services to
  explicit current state, timing, identity, and lifecycle owners (`2c7dee2a`, `2ebd6d09`,
  `79529f46`, `7a28bbda`, `010ae90f`).
- Separate Windows/Linux parent policies from shared ancestry coordination, remove the inventoried
  internal parent-forwarding hops, and move bounded preflight into an ephemeral owner with distinct
  planning and artifact-reservation phases (`788c3680`, `c72b3a4f`, `e65109ce`, `26a150ac`).
- Separate HTTP, database, SCP, and file companions from the process-storyline coordinator while
  preserving action-bundle routing and execution order (`7e86b07e`).

**Shared infrastructure and coordinator simplification**

- Share exact timing-distribution construction and live/prepared clock calculations, consolidate
  registry admission gates and stable-lock mechanics, and derive fingerprint identity and
  diagnostics from one payload build and installed-build scan (`7085b0b1`, `bdbc8f93`,
  `1c266cfd`, `a6b28bcf`).
- Replace checkpoint scratch object-graph inspection with explicit resource disposal and compose
  shared Windows/Sysmon spool, journal, and finalization operations (`d5414c4b`, `8275d8dc`).
- Decompose ordered per-host and cross-host baseline passes, CLI preparation/reporting/recovery,
  and configuration-validation phases and families (`8230adf6`, `211446d7`, `1cf35c5c`,
  `2fe26cb8`, `0bcb6e2f`, `4a41709a`).
- Compose network-stage inputs and extract request-resolution, transport-accounting, and protocol
  evidence decisions while retaining transaction ownership and commit boundaries (`5bcad92d`,
  `9db12667`, `6556fe20`, `6d022448`).
- Decompose persistent SMB action/root preparation, source construction/certification, and
  publication/recovery along existing authenticated continuation phases (`2b1b7e5e`, `304fc68e`,
  `e9d174a8`).

**Validation, documentation, and release tooling**

- Freeze characterization and raw-byte comparison controls, document reservation and lifecycle
  contracts, and record structural, checkpoint, retention, performance, and final acceptance
  results. The nine-item refactor passes all 250 byte-comparison cases; subsequent resolver and
  Kerberos corrections retain explicit attribution reports (`ad8a4aa5`, `fd007c7b`).
- Split the extended release test gate into four deterministic shards while retaining the
  cross-Python checkpoint-portability gate (`e4035435`).
- Make RDP ancestry checks host-specific and syslog recovery tests independent of filesystem
  inode and file-descriptor allocation choices (`8358acdb`).
- Record general entity availability across evidence families as future work and correct the
  FOR668 worklog's trademark reference (`3b3917dc`, `d8a3d252`).

## v2.0.0 (2026-09-11)

This final 2.0 release completes the post-RC3 realism gate, closes the remaining hard
cross-source contradictions, and ships the release-candidate architecture with verified
checkpoint, lifecycle, performance, and authoring behavior.

**Final realism assessment and evidence hygiene**

- Completed assessment loops 57–75 plus a targeted final blind evaluation, repairing DHCP parent
  and phase timing, DNS/RDP terminal lifecycles, proxy/token phase alignment, single-exchange DNS
  timing, submillisecond WFP admission, Windows provider identifiers, source-native identifiers,
  logind close identity, canonical binary rendering/deployment, Linux process and shell identity,
  remote-session readiness, native Windows deployment metadata, KDC transport ordering, Linux TTY
  stability, SMB packet texture, proxy authority/tunnel/byte accounting, Zeek file digests, and the
  final hard contradictions (`759a46b3`, `a8cbf1bf`, `1840f066`, `7b947962`, `b5b9617f`,
  `1cb4fbfc`, `bbd00737`, `ab6c55e0`, `f1caae5c`, `28cccc2c`, `9eb47c99`, `e13597b6`,
  `44107766`, `a9d2b7bf`, `de59b2c6`, `cdb16120`, `ec461d22`, `b7624c7c`, `72de4fb4`,
  `4347ff4e`, `85e118f9`, `dc94d15a`, `8dc3eaa2`, `8fca52b6`, `1e287427`, `f18b47dd`).
- Recorded the assessment sequence, final session summary, and refreshed 2.0 positioning in the
  maintained worklog and documentation (`5adbea2f`, `35407c20`, `12e96aab`, `31bacea2`,
  `a1156b2f`, `e04c3f0f`, `eecde20a`, `32354f2e`, `08aaf902`, `539ccd80`, `8ba1c0d6`,
  `c08c9fc4`, `d52edf54`, `bf0a7aac`, `84916060`, `8d9e8ffc`, `b3b79d62`, `1872353a`,
  `c1ca05c2`, `c475a088`).
- Stopped tracking ignored blind-assessment outputs while preserving the local artifacts and the
  curated worklog, restoring the established public-source evidence policy (`0a2b957d`).

**2.0 P1 realism and identity completion**

- Added typed Windows foreground lifetime plans so one-shot commands close promptly and
  operation/session/persistent processes retain only their actual owner (`ad2661ae`, `d8eb6364`).
- Added canonical responder endpoint observations and inbound Sysmon Event 3
  `Initiated=false` alongside responder-owned Security 5156, with shared transaction/process
  identity and deployment, denial, and observation-policy gating (`e1638663`, `7f775abd`).
- Added `public_identity_profiles.yaml` as the canonical role/provider registry for generated
  public IP, DNS/PTR, TLS, and client traits. Shipped external-actor, mail, CDN, DNS, and NTP data
  now use it; user-owned legacy identity overlays translate silently through 2.x, while only
  `eforge validate` emits one actionable migration warning per consumed file. Compatibility
  adapters are scheduled for removal in 3.0; a scenario-local schema field remains future work
  (`7fa7563f`, `234324fe`, `20e15d5d`).

**Lifecycle, checkpoint, and release contracts**

- Kept SMB clients inside their owning sessions, separated collection cutoff from modeled
  lifecycle end, preserved process lineage and sensor-route identity, and validated evidence
  reachability with retained ancestry (`4587acfe`, `85affb5c`, `9ef89297`, `000cac47`).
- Prevented resumed machine-authentication source-port collisions and preserved semantic
  checkpoint identity across recovery (`0b42e52e`, `f879c6a0`).
- Extended the required slow-release CI timeout for the measured hosted-runner runtime of the
  complete 2.0 suite and its cross-Python checkpoint-portability check (`79330ecd`, `c4a06d19`).
- Aligned iteration-pack migration expectations, adopted Python 3.12 typing syntax, refreshed
  Ruff, reconciled the 2.0 roadmap, and recorded successful scenario-authoring acceptance
  (`b877a942`, `3102b60a`, `5a157543`, `bf3e2c2a`, `12988ce7`).

**Performance**

- Added reusable opt-in generation profiling without changing deterministic output (`946a1569`).
- Reduced exact SMB connection-state validation work by collapsing redundant validation within
  locked transitions, retaining already-validated authority state, and avoiding temporary text and
  integer encodings during callback-safe key checks. In the original pre-`dev`-integration
  assessment, the representative all-source median improved by 5.64%. Post-integration correctness
  and determinism were revalidated; all 25 concrete log formats and deterministic sidecars remain
  byte-identical to the preceding build (`e0c74465`, `0efd6eac`).
- Reused the existing timing-seed byte contract more efficiently and cached pure deterministic
  source-clock wander knots in a bounded process-local store. In the original pre-`dev`-integration
  assessment, the representative all-source median improved by a further 6.66%. Post-integration
  correctness and determinism were revalidated; all 25 concrete log formats and deterministic
  sidecars remain byte-identical to the preceding build (`ffc034d2`).
- Specialized the exact packed-digest index read loop while preserving unsigned-64-bit validation,
  sentinel normalization, probing, collision behavior, and defaults. Focused hit/miss throughput
  improved by about 35%/39%, target-exclusive samples fell 77.8%, and the corrected-baseline
  all-source median improved by at least 3.59%. All 25 concrete log formats, artifacts, and
  deterministic sidecars remain byte-identical to the preceding build (`77b09990`, `595aaaba`).

**Performance and deterministic output changes**

- Made equal-second `cisco_asa` publication independent of external-sort and checkpoint run
  boundaries by preserving ASA lifecycle precedence and applying a stable source-native tie-break
  before appliance-local connection IDs are finalized. Only `cisco_asa` bytes change: tied rows
  may be ordered differently and their generated appliance-local connection IDs may change. Row
  counts, schemas, field meanings, lifecycle pairing, and the other 24 concrete formats are
  unchanged. Repeated generation and same-build checkpoint resume are byte-identical. Checkpoints
  created before this change require `--resume-policy attempt` after successful full hydration;
  the measured revision-12 all-source checkpoint completed byte-identically, but historical output
  equivalence remains conservatively unguaranteed for that compatibility transition (`f16bfd50`).

**Fixed**

- Repaired final release gates by rebuilding compiled deployment state after checkpoint restore,
  preserving DNS RTT-owned transport duration, serializing concurrent sudo TTY bootstrap,
  retaining repaired visible SSH session duration through logout, and synchronizing exact
  identity/timing inventories (`f3f7db40`).
- Kept failure cleanup usable for partially constructed generation-engine recovery and test
  harnesses that do not carry the optional process-local profiler field (`5a2a55ef`).
- Kept the opt-in generation profiler outside checkpoint payloads so checkpoint-enabled generation
  can suspend and each resumed invocation retains only its own profiling state (`bff4bf7c`).
- Prevented a later SSH transport that reuses a completed network tuple from inheriting the
  earlier session's `sshd` worker, including when resuming a legacy checkpoint with a retained
  window-long responder binding (`23b6ecad`).
- Corrected the progress average after checkpoint resume so previously completed simulated hours
  no longer make the displayed generation rate artificially fast (`56894bc9`).

## v2.0.0rc3 (2026-09-06)

This third 2.0 release candidate completes another ten-loop realism assessment cycle, hardens
cross-source lifecycle and artifact correlations, and makes checkpoint recovery portable across
attemptable runtime drift with explicit behavior-risk reporting.

**Expanded assessment coverage and source-native ordering**

- Expanded the canonical iteration-test scenario and repaired endpoint effect ownership, Sysmon
  timing and identity, process/dependent ordering, Windows service and NewCredentials identity,
  one-way UDP syslog, multipart ownership, SMB receiver ordering, Zeek hash rendering, proxy tunnel
  spans, and ASA chronology (`e9fc6d01`, `9d5171d0`, `b3dcd4d4`, `6e1c6d62`, `ffdc97fe`,
  `26c1f8ef`, `93b4f111`, `0a017f89`, `09980406`, `98a4a9a4`, `ce7f79aa`, `7f232f0b`,
  `3e620a0d`, `f3bd418c`, `7a1713d0`, `db6ff201`, `a7e16540`, `6bc3a862`).

**Lifecycle, session, and network realism**

- Closed operation-lived SMB clients, finalized bounded process state safely, preserved independent
  closure timelines, aligned ICMP packet observations with Zeek duration, and retained historical
  Explorer/desktop-shell ownership with valid SMB actors and partial SSH observation
  (`c9c01ed4`, `d615bfe8`, `c0a7cb54`, `059e971c`, `4799780b`, `65c90a01`, `17ed7570`,
  `6a3b4a7a`, `47b672a6`, `c62723e2`, `b3e221fe`, `9665c3b5`, `71352a16`).
- Repaired Windows ancestry, SMB logon identity, RDP bootstrap identity, and eCAR dependent
  lifecycles, with each blind-assessment result recorded alongside its targeted hard probe
  (`e8e4776e`, `c0423671`, `42a56402`, `0539bcd0`, `a99cd68a`, `995234ca`, `983a45cb`,
  `b6495431`).

**Payload, alert, and transfer lineage**

- Conserved explicit-proxy upload payloads, bound IDS alerts to visible triggers, and tied HTTP
  artifacts and error MIME to terminal outcomes (`58efa45c`, `013f13bf`, `55dec82c`, `d7439744`,
  `536ee7ad`, `928f2492`, `c3eb1ce4`).
- Enforced chained-transfer availability and exact SCP close, lineage, source handoff, receiver
  placement, and source retention, then bound RDP logons to their session `winlogon` bootstrap
  (`372ad0e2`, `0ee1c37d`, `9843b327`, `4acf035a`, `ac3bda9e`, `a0916908`, `75ae3eeb`,
  `1597c643`, `42d92f41`).

**Portable checkpoint recovery**

- Completed iteration-scenario checkpoint state, repaired compatible restore performance and
  aged-out-parent semantics, and added behavior-aware runtime drift, read-only hydration
  verification, same-cursor migration, provenance, skills, documentation, and portability gates
  (`ff86dde1`, `6758209b`, `e50e6cf5`, `d353e40b`, `7552fbfd`).

## v2.0.0rc2 (2026-09-04)

This second 2.0 release candidate consolidates the architecture and realism work completed after
RC1, adds portable pack releases and resumable long-running generation, and refreshes the
authoring and tester experience ahead of the final 2.0 release.

**Deterministic lifecycle and publication foundations**

- Completed the V2 family-level architecture with bounded state registries, authenticated intent
  and effect receipts, append-only lifecycle authority, atomic action cohorts, immutable
  deployment/content identity, and one shared source-timing runtime (`42c4136b`, `af0bb0b9`,
  `d90010fc`, `2678ad09`, `7d3875a2`).
- Migrated Windows Security, Sysmon, Bash history, Snort, DNS, DHCP, TLS, email, browser, file
  transfer, Linux shell, and remote-session timing/publication onto exact recoverable contracts
  (`f6e9d3f9`, `2facf92b`, `b68e53a7`, `670b3843`, `24520c45`, `5880c4de`, `1ebcb4da`).

**Remote access, network, and persistent application channels**

- Added bounded persistent HTTP/proxy, SSH, RDP, and SMB channel state with exact deferred
  publication, transport receipt binding, terminal drain coordination, and deterministic recovery
  (`4deb3097`, `af0bb0b9`, `809aa0da`, `a161db38`, `fe0ef69d`, `96e7e557`, `56550e92`,
  `e5ccb543`).
- Hardened RDP, SSH, sudo, proxy, DNS, Cisco ASA, Sysmon, and network tuple/source-port ownership
  across suppression, teardown, retry, and concurrent publication paths (`902ff73d`, `5c29e817`,
  `e963d182`, `07ebbbf5`, `b01ec93e`, `7b99b9bd`, `463a08eb`, `5912774c`).

**Realism and long-run correctness**

- Incorporated the post-RC1 assessment fixes for Windows service ancestry, authentication and
  workstation state, Linux foreground/sudo ownership, SSH timing, proxy accounting, SMB transfer
  identity, registry artifacts, scheduled automation, Kerberos policy, and CIDR-aware nmap effects
  (`120fe082`, `52346e69`, `08091e34`, `c8cb60cb`, `d7fec6d6`, `f4b549ec`, `e432bd27`,
  `6e6e03f0`, `af3edef1`, `065c608b`).
- Added duration-stable retention and admission checks for TLS, DNS, SSH ports, processes,
  lifecycle state, and evolving SMB files, including 31-day and long-generation regression gates
  (`617a9c8c`, `541ce9b4`, `3e514c67`, `6e5b98a4`, `f83d5401`).

**Pack distribution and scenario authoring**

- Added portable immutable `.efpack` release, import, hydration, validation, provenance, and
  publisher-qualified inventory workflows, with restored authoring contracts and modeled host
  resources (`9668ea07`, `e1e4054f`).
- Expanded focused schema guidance, IDS signature inventory, skill routing, and the experimental
  clean-room scenario-agent acceptance harness (`63834b1f`, `7bd36232`, `29be4518`).

**Incremental generation and operator experience**

- Added atomic incremental checkpoints and byte-identical resume for long-running generation,
  followed by checkpoint inspection, cleanup, CLI recovery guidance, and slow-suite repair
  (`c77856f3`, `a3905e69`, `2e790f92`).
- Improved generation progress reporting and narrow-terminal behavior, refreshed the EvidenceForge
  2.0 README and visual identity, corrected its trademark references, and clarified the
  release-readiness roadmap (`6631c13f`, `368bc143`, `4333f1fe`, `05914706`, `6f087045`,
  `5e6c2e5c`, `af8c01f3`).

**Runtime and dependency support**

- Raised the supported runtime to Python 3.12 and refreshed Ruff, pytest-benchmark, pre-commit,
  python-dotenv, setup-uv, and the final dependency batch (`2f408600`, `e680cab0`, `327e046c`,
  `322ff67e`, `881a0361`, `a6a1a292`, `13575583`).

## v2.0.0rc1 (2026-08-14)

This first 2.0 release candidate brings Scenario 2.0 composition, reusable pack authoring, and
cross-platform SMB2/3 support together on `dev` for release-readiness testing.

**Cross-platform SMB2/3**

- Extended the canonical SMB engine across Linux and Windows clients plus Windows and Samba
  domain-member servers, with platform-native storage, authentication, process ownership, audit,
  Zeek/eCAR correlation, manifest-v2 diagnostics, evaluation, and bounded long-run behavior
  (`cbe9bd24`, `ef99f238`).
- Added a versioned Northstar Linux/Samba organization-pack extension, mixed-OS fixtures,
  deterministic integration coverage, resource-calibration v4 artifacts, and synchronized public
  and skill contracts (`cbe9bd24`).

**Scenario 2.0 and reusable packs**

- Added exact-version industry and organization pack composition with provenance, deterministic
  catalog qualification, lifecycle tooling, packaged sample packs, and authoring contracts
  (`e4eb7d0f`, `01fd7e6d`).
- Extracted the assessment benchmark into
  `project:organization:meridian-healthcare-solutions@1.0.0`, preserved the monolithic source as
  `iteration-test-1_0`, and kept `iteration-test` as the behavior-equivalent pack consumer
  (`cbe9bd24`).

**Agent-skill reliability**

- Added focused pack-authoring workflows and compact, routed EvidenceForge skill references with
  stronger installer, context-budget, safety, and checkout-CLI contracts (`01fd7e6d`, `d6a25dbd`,
  `df1f39b6`).

**Release-candidate readiness**

- Locked the packed and inline assessment scenarios to equivalent effective semantics, documented
  byte-identical current-code generation, and repaired timestamped explicit-credential lookup so
  authoritative-ended sessions cannot own later process activity (`5e6e7c5e`, `31ac7004`).
- Added canonical PEP 440 `X.Y.ZrcN` support to the release-version guard and maintainer workflow
  (`e67f0625`).

## v1.17.0 (2026-08-13)

This minor release adds bidirectional HTTP file and multipart-body analysis, promotes the
iteration benchmark to a canonical regression scenario, and incorporates ten further blind
assessment loops of cross-source realism hardening.

**HTTP file and multipart analysis**

- Added canonical upload and download file modeling across authored, browser, beacon, and
  explicit-proxy traffic, with coherent endpoint, Zeek HTTP/files, executable-analysis, ground
  truth, configuration, and evaluation projections (`4b58bafc`).
- Added ordered, source-native multipart sections in both HTTP directions, including curl form
  parsing, endpoint reads, sparse Zeek vectors, proxy propagation, and multipart-aware
  observation and plausibility checks (`a6f6acb8`).

**Canonical benchmark and regression coverage**

- Promoted the expanded iteration-test scenario as the canonical benchmark and consolidated its
  generated assessment history into maintained scenario, report, and worklog artifacts
  (`9ad1eeb1`).
- Added a representative multipart upload to that benchmark so the new request-body path remains
  exercised by end-to-end generation and assessment (`0eba2afb`).

**Cross-source realism**

- Completed assessment loops 60–69 and fixed the resulting lifecycle and identity seams across
  Windows process/authentication telemetry, Linux sudo and PAM sessions, DNS ownership, TLS-aware
  IDS attachment, multipart process ownership, and source-native timing (`322369c4`).

## v1.16.0 (2026-08-11)

This minor release replaces static large-workload gating with host-aware resource forecasting,
makes long-duration PID allocation stable and reusable, and incorporates the latest
cross-source realism corrections from repeated assessment.

**Adaptive resource forecasting**

- Added deterministic memory, swap, and disk forecasts to validation and generation, with
  host-capacity-aware low, medium, and high advisories instead of requiring an
  `--allow-large-workload` override (`6432538d`).
- Calibrated the model across source-isolated and full-format workloads, documented its fitted
  intervals, and added CLI, schema, workload, and resource-model regression coverage
  (`6432538d`).

**Duration-stable process identity**

- Replaced all-history Linux PID uniqueness with a watermarked logical sequence and safe cyclic
  reuse, while protecting active, fixed, and transient reservations (`89976281`).
- Applied collision-safe reservation handling to the Windows PID ring, bounded dependent
  process-instance indexes, and added long-duration state, timing, lifecycle, and evaluator
  gates (`89976281`).

**Cross-source realism**

- Improved process, network, email, and source-native evidence alignment based on the latest
  assessment findings, including corrected lifecycle and pivot behavior (`0b14b16a`).

## v1.15.0 (2026-08-10)

This minor release completes the non-breaking canonical event and action-bundle
architecture, substantially strengthens cross-source lifecycle realism, and
incorporates repeated blind-assessment fixes across endpoint, network, email,
and evaluation behavior.

**Canonical architecture and safety**

- Added the canonical contract foundation and completed occurrence, dispatch,
  session/authentication, interactive-session, network-projection,
  world-capability, evaluation-validity, and workload-safety boundaries
  (`0b0ad32c`, `b89855c9`, `739dbea2`, `b2f1dd68`, `91247365`, `c139c77a`,
  `03401ad0`, `868eb35d`, `53934a16`).
- Closed the post-migration realism blockers without restoring compatibility
  layers or changing the public scenario schema (`2ab8e5e9`).

**Windows endpoint, identity, and session realism**

- Enforced module lifecycles, channel-time-derived record IDs, and more varied
  startup module profiles (`49148992`, `f4979524`, `df33ad10`).
- Modeled authentication attempts and privilege-event ownership, and kept
  desktop bootstrap and session lifecycles attached to their canonical logons
  (`cfd6e10a`, `5c7786d6`, `f5604488`, `2942320d`).
- Made enterprise software cohorts and endpoint singleton planning coherent
  and atomic across process and network ownership (`c0a01395`, `b96a96be`,
  `4a816bcc`, `b7275437`, `d5c6900a`).
- Reused resident desktop resources and named service processes, and bound
  endpoint effects and ambient Windows file activity to native process owners
  (`b3cd49a0`, `d7162d57`, `4f062448`, `90a997db`).
- Preserved host timezone state and canonical shell bootstrap timing, modeled
  complete Windows session-process lifecycles, and prevented duplicate RDP
  shell bootstrap (`bfbe3ed3`, `a1227098`, `ea914c19`, `81fc795c`, `4cc75358`).

**Remote access and Linux lifecycle ownership**

- Enforced Linux process-observation chronology and bounded SSH client
  ownership, then attached Windows SSH clients, credentials, receiver
  lifecycles, routine scheduling, and responder processes to their owning
  sessions (`8616105d`, `a8ddb632`, `2312ec24`, `eeb97e11`, `00a36029`,
  `316f0da7`, `84294984`).
- Preserved explicit-credential source semantics and modeled one-shot caller
  behavior, while assigning Linux SMB activity to native client processes
  (`f0c6117d`, `17f73d05`, `ebab5c8f`).

**Network, protocol, proxy, and source-native projection**

- Ordered HTTP activity and made persistent transactions share coherent,
  durable observation identities (`04eb354c`, `8f1593f3`, `9dc294ad`,
  `481f0ed8`).
- Ordered and retained ASA translations, modeled coherent sensor clocks and
  passive datagram accounting, and clipped perimeter teardown observations to
  visible intervals (`20f08d56`, `2ed74a5d`, `dc4d519c`, `0e75af19`,
  `e5f5aac8`).
- Defined and annotated proxy tunnel accounting, omitted unavailable totals,
  reconciled byte scopes, and attached proxy flows to native client processes
  (`76421d75`, `1f9e4f5d`, `1f854be8`, `998d9942`, `1ee7ad95`, `ea53038a`).
- Enforced half-open collection windows, gated analyzers on captured content,
  normalized Zeek histories, preserved TLS certificate observation, and
  excluded implausible external client networks (`4565b2e0`, `9e3e7c28`,
  `e3e9ed9a`, `fc51a85d`, `1f9dd5d1`).
- Rendered source-native output against explicit versioned schemas
  (`c3f17ead`).

**Long-lived services, maintenance, packages, and applications**

- Honored bounded process deadlines and completed ownership/closure for APT
  frontends, package managers, and their transport helpers (`318dfe59`,
  `490e363b`, `eba43cd9`, `ed2e4d80`).
- Modeled durable ServiceHealth agents and stateful fleet maintenance
  (`2a205e0b`, `294d2c80`).
- Reused resident mail clients, preserved durable but varied rsyslog health
  state, and aligned generated email artifacts with their owning applications
  (`07751e47`, `481a48d1`, `772ebabc`, `60ae2587`).

**Evaluation correctness and regression coverage**

- Reconciled storyline pivot identity, explicit-proxy paths, duration windows,
  account deletion, and truthful already-satisfied action no-ops, restoring
  full pivot linkability on the expanded IDS assessment (`dcb89ca6`).
- Corrected the private-IPv6 network regression expectation (`f17096f0`).

**Assessment, documentation, and CI**

- Published the complete realism review, reconciled its remediation roadmap,
  and recorded the post-Batch-2 and post-Batch-7b effectiveness gates
  (`7238ca61`, `2b473a3d`, `f2a15f6a`, `0934e808`, `ca03d731`).
- Recorded assessment loops 15-34 and their individual handoffs, then completed
  the expanded iteration-test loop documentation (`ff7928e0`, `2eb98588`,
  `53c454aa`, `6472d02a`, `45467a6b`, `161f30ff`, `6339e586`).
- Extended CI time allowance for the expanded validation suite (`40ac5f71`).
- Updated Ruff to 0.16.1 and setup-uv to 9.0.0, retaining explicit cache
  pruning for cache-enabled GitHub Actions jobs (`8c4685c7`, `93a4510e`).

## v1.14.1 (2026-08-04)

This patch release corrects source-native network and endpoint behavior found
through blind realism assessment, without adding new scenario capabilities.

**Dependency security**

- Updated `cryptography` to 50.0.0, incorporating the upstream fix for
  CVE-2026-69247 in PKCS#7 recipient-key decryption.

**Network and timing correctness**

- Kept datagram capture loss protocol-native by limiting Zeek stream-gap
  semantics to TCP while retaining UDP/ICMP packet-loss accounting
  (`d8725913`).
- Preserved Zeek ICMP echo type/code identity through multiplexed sensor
  observation and added regression coverage for the `8/0` convention
  (`70efa8bb`).
- Replaced narrow proxy timing grids and multi-minute one-shot client startup
  delays with bounded, application-native timing for proxy requests, `wget`,
  APT transport helpers, and health checks (`adb7ca0c`, `697959a5`).

**Host-role and endpoint robustness**

- Reduced domain-controller WFP baseline concentration and kept database-host
  administrative traffic focused on role-appropriate services (`5ea6098b`,
  `821efd3a`).
- Prevented eCAR RunMRU materialization from interpreting backslashes in
  domain-qualified Windows usernames as regular-expression replacement escapes
  (`7fb1d660`).

## v1.14.0 (2026-08-04)

This minor release adds canonical multi-alert IDS attachments and exact
cross-source evaluation integrity, then hardens the generator against realism
findings discovered through repeated blind assessment.

**Correlated IDS evidence**

- Added typed, transport-owned IDS alert attachments with multi-SID support,
  sensor-local routing, filtering policy, validation, configuration overlays,
  documentation, and source-native Snort rendering (`2be53773`, `96f5afe1`).
- Added exact IDS integrity evaluation across ground truth, transport evidence,
  visibility, sensors, and rendered alerts, including acceptance gates and
  regression coverage for correlation failures (`e023286b`).

**Cross-source and source-native realism**

- Corrected eCAR session timing and module principal ownership, machine-account
  application transport semantics, versioned Sysmon manifests, and
  deterministic leaf-certificate issuance (`3dfbd680`).
- Replaced exact sudo ceilings and public-client User-Agent monoculture with
  host/source-sticky distributions, and added sensor-local timing and bounded
  capture-accounting texture for distributed network observations
  (`3dfbd680`).
- Prevented impossible baseline signatures and payload-content alerts on opaque
  TLS while retaining metadata-visible TLS detections and cleartext payload
  coverage (`3dfbd680`).

## v1.13.1 (2026-07-30)

This patch release hardens agent-facing security boundaries and CI dependency
integrity while incorporating the latest pytz and Ruff maintenance updates.

**Security remediation**

- Treated scenario, log, MIME, attachment, manifest, and ground-truth content as
  untrusted evidence during agent-assisted evaluation, with installer
  regressions preserving the boundary across Claude and ChatGPT skills
  (`666ea961`).
- Replaced shell-interpolated payload encoding guidance with constant encoders
  that consume quoted here-document input, preventing payload text from being
  reparsed as shell syntax (`666ea961`).
- Pinned every external GitHub Action to a reviewed full commit SHA and added a
  repository-wide regression that rejects mutable action references
  (`666ea961`).

**Dependencies and tooling**

- Updated pytz to 2026.3.post1 and Ruff to 0.16.0 while explicitly preserving
  the existing Python-only Ruff formatting scope (`9e80adee`).

## v1.13.0 (2026-07-27)

This minor release establishes canonical lifecycle, identity, observation, and
cryptographic planning contracts while improving long-scenario generation
performance. Repeated runs of the same version remain byte-identical; the
bounded Linux PID allocator intentionally changes PID-derived output relative
to earlier development builds.

**Canonical network, proxy, and observation contracts**

- Centralized network transaction planning and added sensor observation,
  lifecycle admission, and explicit proxy phase modeling so correlated source
  evidence is constructed before rendering (`627602ed`, `6c5ee798`,
  `d36e0d04`).
- Preserved transport-before-authentication ordering, routed remote interactive
  logons through RDP bundles, bounded endpoint flows to canonical intervals,
  and aligned DNS process ownership and sensor timing (`4d441adc`, `f6c00225`,
  `6bfe4dfa`, `0b8a3875`, `6053153d`).
- Corrected TLS resumption history and connection duration, Security record-ID
  epochs, Kerberos service identity, eCAR thread identity, process target
  security context, and inferred Linux thread leaders (`72f9b86e`, `1650965c`,
  `a6bc3172`, `27ccb505`, `286cf8bb`, `42373185`, `aef80375`).

**Identity, session, and remote-auth lifecycle**

- Added canonical process/thread identity state, centralized identity lifecycle
  ownership, and made eCAR identity roles explicit (`2935410a`, `0c4cc579`,
  `c43b094f`).
- Enforced explicit session closure with authoritative lifecycle invariants and
  final acceptance fixes (`0c5ce6a7`, `d82213ea`, `2ada0f30`).
- Modeled ordered Linux sudo lifecycles, closed the ambient-session bypass, and
  grouped source-local sudo observations (`016c1984`, `281d5fe5`, `14b094e1`).
- Added canonical Windows remote-authentication planning, finalized source
  timing before rendering, and added rendered-order probes (`d5fe4f68`,
  `a66c363d`, `b9dfde31`).

**Cryptographic protocol realism**

- Added canonical cryptographic material planning, standards-valid OCSP
  transactions, valid DKIM signing, and rendered cryptographic evidence
  contracts (`221669ce`, `31e3ba38`, `f07e2c46`).

**Long-scenario performance**

- Replaced global connection-table scans with indexed tuple lookup and bounded
  closed-connection lifecycle state, preventing progressive slowdown as
  scenario history grows (`d1b988f4`).
- Replaced emitter barrier polling with FIFO flush acknowledgements, reducing a
  representative 48-hour workload by 7% while preserving byte-identical output
  (`b348fc8f`).
- Repaired stale recursive process-parent fallbacks so long-running scenarios
  choose a verified live process anchor instead of failing during later RDP
  client creation (`13146e9e`).
- Unified session, process, thread, connection, expiry, Linux PID, and logind
  history behind shared duration-stable indexes. Replaced the quadratic Linux
  PID collision walk with bounded deterministic allocation, reducing 8,000
  sequential allocations from 18.18 seconds to 0.105 seconds (`eafb0f05`).
- Prevented backdated session bootstrap from resurrecting ended sessions,
  indexed the remaining session-owned process lookups, bounded syslog retention
  with record-preserving hourly spools, and stabilized long-run ETA display
  over a 15-minute speed window (`bb6d6033`).
- Replaced the duration-growing sensor-UID correlation table with a
  constant-size completed-connection handoff and compacted stale grouped
  temporal-index records. Moved `COLLECTION_PROFILE.json` out of the ingestible
  `data/` tree and into the run metadata root (`b00bdd1f`).

**Assessment records and maintenance**

- Recorded expanded assessment loops 62 through 72 and their accepted
  source-native realism outcomes (`383e410d`, `12c85d2e`).
- Updated `actions/setup-python` from 6 to 7, pre-commit from 4.6.0 to 4.6.1,
  Ruff through 0.15.22, and Typer from 0.26.8 to 0.27.0 (`c726ff7c`,
  `c8a428a5`, `18b389df`, `74d6ff18`).

## v1.12.0 (2026-07-10)

This minor release aligns EvidenceForge skill installation with current Claude
Code and ChatGPT project-local and user-wide discovery paths.

**Agent skill installation**

- Changed `eforge install-skills` to install both Claude Code and ChatGPT skills
  by default, with explicit `all`, `claude`, and `chatgpt` agent selections and
  `codex` retained as a compatibility alias (`1c585619`).
- Added project-local and user-wide ChatGPT destinations under `.agents/skills`,
  best-effort multi-agent installation, and warnings for preserved legacy
  `.codex/skills` installations (`1c585619`).
- Updated installer documentation and regression coverage for agent selection,
  scope handling, compatibility, partial failures, and legacy detection
  (`1c585619`).

## v1.11.1 (2026-07-08)

This patch release preserves the expanded blind-review experiment results and
promotes the accepted source-native realism fixes from that loop series.

**Blind-review loop experiment**

- Documented the monotonic blind-loop experiment, expanded-scenario target
  selection, rejected attempts, accepted loop 60, combined loop 61 re-review,
  dashboard, and worklog evidence for the `iteration-test-expanded` assessment
  series (`9dd55582`, `3fd67393`, `6442a991`, `1b25ed33`, `df2c2612`,
  `847dbb09`, `dfebaf38`).
- Preserved rejected-attempt audit history, including candidate/revert cycles for
  ASA connection IDs, proxy-origin identity, and Postfix lifecycle fixes
  (`3b43c998`, `512a8304`, `5fc56088`, `315744fb`, `b89e744a`, `a966eb1e`).

**Realism fixes**

- Limited reviewer-visible collection profiles to rendered logs while leaving
  packaged email artifacts documented by the package artifact manifest
  (`8ccc066b`).
- Added hidden-volume texture to Cisco ASA connection IDs, aligned explicit
  proxy-origin traffic with scenario-owned DNS identity, and varied Postfix
  lifecycle ordering/delay/reject behavior before the combined loop 61 review
  (`00d8dd8a`, `564c4848`, `c883a30d`).

## v1.11.0 (2026-07-07)

This minor release extends the current development realism pass with expanded
scenario validation, source-native generation refinements, and loop-driven
quality fixes for the expanded iteration-test benchmark.

**Scenario validation and generation refinements**

- Added config validation and system-process data support for new process
  ownership and service-helper modeling paths (`c8575e96`).
- Improved canonical generation, source timing, state tracking, eCAR rendering,
  proxy transaction handling, baseline behavior, and storyline session
  readiness so endpoint, network, and protocol evidence remains source-native
  and lifecycle-compatible (`c8575e96`).
- Added focused regression coverage for activity generation, eCAR source-local
  process/flow visibility, explicit proxy ownership, source timing, spawn
  rules, storyline command/session behavior, email STARTTLS byte budgets, and
  config validation (`c8575e96`).
- Recorded expanded iteration-test assessment loop outcomes and next realism
  targets in the branch worklog (`c8575e96`).

## v1.10.0 (2026-07-06)

This minor release adds full email evidence generation, reusable scenario YAML
includes, and broad source-native realism improvements across endpoint, network,
proxy, DHCP, SMTP, and public identity evidence.

**Email evidence v1**

- Added actual email message artifact generation as `.eml` files under
  `artifacts/email/`, with artifact-manifest entries and email-aware ground
  truth (`6d409963`, `0d38acfa`).
- Added modeled internal, inbound, outbound, background, and read email
  workflows with SMTP/STARTTLS, Zeek SMTP, mail server syslog/session evidence,
  and parser/evaluation coverage (`6d409963`, `0d38acfa`, `85c30df9`).
- Added mail topology, relay routing, public mail identities, DNS,
  Received-header realism, corpus-backed message generation, MIME body and
  attachment support, rejected-message handling, and service-email header
  profiles (`cbbee899`, `1b2d916d`, `27143562`, `bc54a721`, `0fae1033`,
  `8a6c7652`).
- Improved email evidence realism across SMTP routing, DNS identity,
  STARTTLS/certificate, MIME/body, subject/content, delivery reply, artifact
  status, and endpoint-flow correlation (`37168702`, `a0fe58ac`, `7f6843aa`,
  `38f9992a`, `49e7acd9`, `5527bacf`, `048c0ed3`).

**Scenario YAML includes**

- Added top-level `includes:` and singular `include:` support for reusable
  scenario YAML fragments, including nested includes resolved relative to the
  declaring file (`e619bf58`).
- Added conflict diagnostics for duplicate fields, local/include overrides,
  missing files, invalid include syntax, and circular include graphs, and wired
  include expansion through `eforge validate`, `eforge generate`, and
  `eforge eval` (`e619bf58`).
- Updated scenario authoring docs and command references for
  organization-backed and scenario-local include layouts (`e619bf58`).

**Data-driven identity and activity pools**

- Added configurable identity and parameter pools for generated evidence,
  including public service identities, external actor profiles, command
  parameter pools, and suspicious-but-benign activity (`cbbee899`).
- Expanded config loading and validation for the new pools so malformed overlays
  fail clearly (`cbbee899`, `a41e8c9b`).

**Source-native realism improvements**

- Improved eCAR flow actor attribution, process lifecycle timing, delayed source
  observations, and collection-profile behavior so related endpoint, network,
  and protocol evidence stays better correlated (`37705b4f`, `8953d4be`,
  `0fb6e6bf`, `1b9509b8`, `4e5e5f4`, `ba6e7b35`).
- Tightened DHCP renewal behavior, ICMP cadence, short-flow endpoint timing,
  failed-flow texture, ASA/public VIP handling, public TLS policy, proxy
  behavior, and public client texture (`f36d3e9a`, `7bcbe469`, `7154d123`,
  `1a933b34`, `c7492ba4`, `8d12e257`, `4437eedb`).
- Improved iteration-test realism and dev CI stability after the larger feature
  integrations (`0e6350c`, `a41e8c9b`).

## v1.9.0 (2026-06-29)

This minor release adds backward-compatible realism controls for proxy
authentication, authored beacon behavior, and storyline event timing.

**Proxy authentication realism**

- Added `environment.proxy.auth_policy` with a realistic default that preserves
  human-authenticated browsing while rendering allowlisted update, telemetry,
  CRL, OCSP, and package-manager proxy rows as unauthenticated `-` traffic
  instead of routine machine/service principal proxy authentication
  (`937dd447`).
- Added `mode: legacy` for output closest to previous proxy identity behavior
  and opt-in low-volume non-human principal modeling for scenarios that
  intentionally need machine or service proxy auth evidence (`937dd447`).

**Beacon behavior profiles**

- Added synthetic behavior-shaped beacon profiles and optional
  `beacon.profile`/`http_sequence` authoring, including deterministic template
  tokens for host, campaign, tick, hex, GUID, and base64url payload variation
  while preserving existing single-URI beacon behavior when omitted
  (`937dd447`).
- Added configuration loading and validation coverage for
  `beacon_profiles.yaml`, plus CLI/config documentation for profile overlays
  and validation expectations (`937dd447`).

**Storyline event spacing**

- Added optional `event_spacing` for storyline and red-herring steps, covering
  human, automated, interval, and explicit-offset timing while leaving the
  existing human-typing cadence as the compatibility default (`937dd447`).
- Updated scenario docs, eforge command skills, mirrored references, and
  regression tests for default compatibility, proxy parser safety, beacon
  sequence/token behavior, and storyline/red-herring timing parity
  (`937dd447`).

**Validation and evaluation**

- Updated `eforge eval` to validate the current combined-format
  `proxy_access.log` output as source-native proxy evidence, including
  normalized combined-log timestamps, and to reject obsolete W3C-style proxy
  rows instead of treating them as valid current output (`790a6c12`).
- Added red-herring validation parity for beacon profile references so
  `eforge validate` catches unknown profiles in both storyline and red-herring
  event lists (`790a6c12`).

## v1.8.1 (2026-06-28)

This patch release fixes a superlinear slowdown in web/proxy-heavy generation
while preserving byte-identical output for short equivalence runs.

**Generation performance**

- Replaced count-triggered full rebuilds of the recent connection 5-tuple cache
  with event-time lazy pruning, keeping tuple reuse protection bounded to the
  existing 24-hour reuse window (`b5b10fc6`).
- Added generated-output equivalence helpers, regression coverage for stale and
  future tuple cache entries, and benchmark worklog notes for the high-volume
  SOF-ELK scenario that reproduced the slowdown (`b5b10fc6`).

## v1.8.0 (2026-06-27)

This minor release adds optional network-sensor topology support and updates
proxy access logs to align default and SOF-ELK text output with combined HTTP
access-log parsing.

**Network sensor topology**

- Made network sensors optional so scenarios can generate supported host and
  service evidence without requiring network sensor declarations for every
  topology (`ff132a9e`).

**Proxy access output**

- Changed default and SOF-ELK `proxy_access.log` text rows to Apache/Nginx
  combined access-log shape, preserving full usernames for default output while
  normalizing SOF-ELK proxy usernames around current HTTPD parser limitations
  (`90be8c8e`).
- Updated the proxy access parser, SOF-ELK validation path, docs, skill
  references, and regression coverage for combined proxy rows and legacy W3C
  fallback parsing (`90be8c8e`).

## v1.7.1 (2026-06-27)

This release adds scenario-local network identities and authored baseline
traffic affinities for volumetric and timing-focused threat-hunting labs.

**Scenario network identities**

- Added `environment.network_identities` as a scenario-local host/IP registry
  that resolves before package DNS without mutating reusable config, with
  validation for conflicts, undeclared-domain warnings, and host/IP mismatch
  guidance (`3d0765bd`).

**Baseline traffic affinities**

- Added `baseline_activity.traffic_affinities` and `traffic_suppression` so
  scenarios can generate scoped benign web or generic connection traffic to
  authored identities while keeping that activity out of storyline/red-herring
  ground truth (`3d0765bd`).

**Web route profiles and docs**

- Added route-owned web request profiles that bind paths to valid methods,
  statuses, body sizes, and content types, plus updated scenario/config/generate
  skill docs and references for identities, route profiles, suppression, and
  reusable DNS registry guidance (`3d0765bd`).

**CLI and authoring inventory**

- Fixed `eforge info system_roles` to report author-facing scenario roles from
  role-aware config and topology hints, including `forward_proxy`, `dns_server`,
  and other roles that are supported outside `traffic_profiles.yaml`
  (`9bac74a7`).

**Proxy access fidelity**

- Fixed reused explicit HTTPS proxy tunnels so each inspected logical request
  still emits a `proxy_access` row while CONNECT transport evidence remains
  deduplicated inside the tunnel idle window (`7e5b3a61`).

## v1.6.0 (2026-06-27)

This minor release adds identity-directory and host-clock modeling, improves
Host/EDR realism contracts, and folds in the latest assessment-loop
source-native realism fixes queued on `dev`.

**Identity and host-clock modeling**

- Added identity-directory and endpoint host-clock support so generated evidence
  can share more realistic account, host, and clock semantics across correlated
  sources (`05dc972d`).

**Host/EDR realism contracts**

- Improved Host/EDR realism contracts for source-native endpoint evidence,
  including reduced ambient browser App Paths inventory noise and tighter
  host-review follow-up documentation (`9a130d9f`, `c90b0aee`, `b6270bc3`,
  `fa58b8d3`, `6b05ee65`).

**Assessment-loop source-native fixes**

- Improved source-native realism contracts from the latest blind-assessment
  loops, covering DNS/proxy cache texture, Zeek TLS/X.509 companions, Windows
  Security ordering and WFP semantics, SSH session evidence, eCAR ICMP FLOW
  properties, and associated regression coverage (`79792928`).

## v1.5.1 (2026-06-25)

This patch release bounds authored HTTP response-body sizing and refreshes
recent test/build dependencies queued on `dev`.

**HTTP response-size safety**

- Bounded authored HTTP `resp_bytes` fallback sizing through a shared
  `MAX_HTTP_RESPONSE_BODY_LEN` limit and clamped storyline body sizing before
  values are stored on `HttpContext.response_body_len` (`2ed170c1`).
- Reused the shared response-body limit for authored connection and beacon
  `response_body_len` schema validation, with regression coverage for oversized
  `resp_bytes` fallback behavior (`2ed170c1`).

**Dependency maintenance**

- Updated CI workflows to `actions/checkout@v7` (`f4568bf7`).
- Updated dev/runtime dependency pins for `pytest` 9.1.1, `click` 8.4.2, and
  `ruff` 0.15.19 (`a08b23ed`, `9d1114ba`, `42ca5db5`).

## v1.5.0 (2026-06-23)

This minor release adds the LLM prompt-injection demo scenario, extends
adversarial-payload coverage to additional surfaces, and includes security and
DNS-realism fixes queued on `dev`.

**LLM prompt-injection demo**

- Added the `scenarios/llm-injection-demo` sample scenario and clean twin so
  users can generate comparable datasets with and without prompt-injection
  activity (`170ef29d`).
- Added scenario documentation and integration coverage for recoverable canary
  payloads, decoy credentials, negative controls, eval cleanliness, and
  byte-identical clean-baseline behavior (`170ef29d`, `5009700d`).

**Adversarial-payload surfaces**

- Added `dns_qname` and Linux `auth_user` adversarial-payload surfaces with
  guardrail variants and validation/generation coverage (`a038cc60`).
- Expanded prompt-injection payload families and references used by the new demo
  scenario while keeping generated callbacks canary-only (`170ef29d`).

**Security and rendering fixes**

- Escaped adversarial payload values in generated ground-truth markdown to avoid
  rendering unsafe raw payload content in documentation outputs (`170d50d6`).
- Rejected symlinked Zeek parser logs in the SOF-ELK harness path so parser
  validation cannot follow unexpected filesystem links (`985d2473`).

**DNS answer coherence**

- Ordered generated DNS address RRsets so the actual TCP destination IP appears
  first while preserving the full configured multi-answer set, reducing false
  unmatched-resolution pivots for Ubuntu/Canonical-style benign traffic
  (`9cbeb9c8`).

## v1.4.2 (2026-06-23)

This patch release fixes authored HTTP response-size realism for web access
records generated from storyline `connection` and `beacon` events.

**Authored HTTP error sizing**

- Routed authored HTTP response body sizing through status-aware logic so
  4xx/5xx responses, including download-like paths such as `.zip`, render small
  error-page bodies instead of served-file-sized payloads (`e329cb43`).
- Honored `response_body_len` and, when that dedicated HTTP override is absent,
  explicit `resp_bytes` for access-log body bytes, and documented the authoring
  contract with focused regression coverage (`e329cb43`).

## v1.4.1 (2026-06-18)

This patch release captures the accepted assessment-loop realism fixes queued on
`dev` after `v1.4.0`. The work improves blind-review realism signals while
preserving the public generation interface.

**Assessment-loop realism improvements**

- Added coherent collection-imperfection handling across Zeek sibling rows:
  source-observation format missingness now promotes required same-sensor parent
  rows and prunes HTTP/SSL reference vectors when dependent files or X.509 rows
  are absent (`14dccc2f`).
- Improved source-native web, proxy, eCAR, Linux, Zeek file-analysis, and NTP
  texture, including cache-buster entropy, host-specific root response sizing,
  actor-linked eCAR FLOW principals, realistic polkit process start ticks,
  incomplete Zeek file-analysis rows, NTP precision/poll/cadence/metric
  semantics, and Linux compound-command process rendering (`14dccc2f`).
- Added focused regression coverage for the new observation, rendering,
  lifecycle, and configuration contracts, and recorded the assessment-loop
  handoff in the tracked worklog (`14dccc2f`).

## v1.4.0 (2026-06-17)

This release integrates the accepted Codex hardening fixes queued on `dev`, the
accepted `adversarial_payload` feature, a local SOF-ELK harness fixture cleanup
found during slow-suite validation, a spillage validation fix, and dependency
maintenance. Because this release now includes the non-breaking
`adversarial_payload` feature before landing on `main`, the project moves from
`1.3.2` to `1.4.0`.

**Adversarial payload testing**

- Added the typed `adversarial_payload` storyline event for deterministic
  log-pipeline weakness testing across syslog, process command line, HTTP
  user-agent, URL, and referrer surfaces, with data-driven payload families,
  surface-aware encoding, canonical ground-truth records, evaluation support,
  and on-wire IDS alert modeling when cleartext HTTP traffic is sensor-visible
  (`fe4bc439`, `fd40a2b4`, `ca46a3e4`).
- Added supported payload families for ANSI escape, CRLF log forging, CSV
  formula injection, Log4Shell/JNDI, reflected XSS, SQL injection,
  structured-log injection, and oversized-field testing, then removed the
  temporary proposed-family mechanism so shipped families are first-class
  supported behavior (`2ea19b4e`, `86ba2e86`).
- Added explicit live-callback OOB support via `--oob-host`, removed the
  separate acknowledgement flag, added `eforge validate --oob-host` parity, and
  enforced concrete registrable-domain/IP validation at the payload safety
  boundary and carrier-rendering boundary so broad values cannot widen the host
  allowlist (`cca749e3`, `0daa726d`, `47a1fa58`).
- Tightened adversarial-payload docs, skill guidance, IDS sensor-model
  documentation, public-suffix handling, Linux-only surface validation, and
  `expected_sources` so ground truth names only sources that actually land in the
  generated dataset (`68d77afe`, `55bb3d62`, `3eede9b8`, `03e92fea`,
  `9aee3b19`, `4cd64cac`, `ef59cd9a`).

**External parser and output-target hardening**

- Hardened Splunk app archive extraction, output-target marker reads, raw
  Windows Event ID normalization, deep X.509 parser originals, SOF-ELK DNS tag
  validation, and symlink handling for external parser source logs
  (`fe267171`, `228fbaca`, `e79f2e6e`, `094afa79`, `ba34aae4`, `f64a7447`,
  `5fcb7da5`, `a96e505d`, `7d8e49c1`, `ec6f88c3`, `8d6c3c58`, `4aaf2df2`).
- Preserved accepted integration behavior by replacing unsafe tar extraction
  with safe regular-file extraction and keeping explicit eCAR pipeline group
  stage order stable after parser hardening (`c4405a8e`).
- Updated the combined SOF-ELK harness DNS fixture to include normalized
  `dns.answers.ip` for address answers, matching the stricter parser validation
  contract (`f9b5e2f2`).

**Malformed input tolerance and source-specific rendering**

- Tolerated malformed explicit proxy URIs, HTTP file URIs, and Splunk request
  URLs without crashing parser or emitter paths (`950fa2cd`, `655227de`,
  `719770f6`, `f58a9d58`, `9e4ea592`, `2478c63f`).
- Preserved IPv6 Cisco ASA ICMP `faddr` parsing and aligned web-emitter role
  matching with normalized web-server roles (`bca1481b`, `2461e744`,
  `a2d362a8`, `75a416c3`).

**eCAR, shell, and logon realism guards**

- Bounded eCAR file churn counts, required explicit eCAR shell concurrency
  groups, hardened storyline shell friction templates, and avoided orphan Linux
  logons when dropped bash commands no longer have visible session evidence
  (`2fad4a9f`, `28c12917`, `19222895`, `d261c57e`, `241d756b`, `ada23d3e`,
  `ec00e3d7`, `104c457f`).
- Added a regression guard for file side-effect event mappings so read-style
  side effects remain covered (`4cf50430`).
- Rejected Linux-only spillage surfaces such as `shell_history` and
  `syslog_message` on any non-Linux host, preventing ground-truthed credential
  labels from being created for evidence that no Linux-modeled emitter can write
  (`de6fc246`).

**Release documentation**

- Hardened the manual release fallback docs so maintainers have clearer release
  guard and tagging instructions when automation is unavailable (`f292f0ec`,
  `39c8d87a`).

**Dependency maintenance**

- Updated development dependencies to pytest 9.1.0 and Ruff 0.15.17, with
  slow-inclusive no-coverage validation passing on the upgraded toolchain
  (`f9db94b3`, `65387363`).

## v1.3.2 (2026-06-06)

This patch release fixes a long-window Windows process lifecycle regression
found after v1.3.1. The branch contains only a `fix:` commit since v1.3.1, so
the project moves from `1.3.1` to `1.3.2`.

**Windows process lifecycle stability**

- Cleared stale active-session process pointers when referenced processes end,
  repaired stale user and system parent PIDs before strict process allocation,
  and added regression coverage for multi-week Windows parent churn
  (`60594ee4`).

## v1.3.1 (2026-06-06)

This patch release fixes several generation edge cases reported from class
exercise authoring and preserves a durable service-process state regression.
The branch contains only `fix:` commits since v1.3.0, so the project moves from
`1.3.0` to `1.3.1`.

**Generation edge cases and backward-compatible controls**

- Moved Windows Security event spool SQLite state out of final output
  directories, optimized SOF-ELK syslog close-time normalization, allowed
  concrete Zeek formats in output and sensor configuration, added opt-in
  per-tick beacon DNS resolution, optimized high-volume DGA state handling,
  preserved compatible explicit TCP payload byte overrides, and added explicit
  storyline process lineage refs (`949faa26`).

**Durable service process state**

- Preserved durable service process state across activity generation paths and
  added regression coverage for service process and spawn-rule behavior
  (`7e3a3a52`).

## v1.3.0 (2026-06-05)

This minor release adds the Splunk output target, Splunk parser validation
pipeline, optional caller-supplied CIM app validation, and output-target ingest
guides. The branch contains non-breaking `feat:` commits since v1.2.1, so the
project moves from `1.2.1` to `1.3.0`.

**Splunk output target and parser validation**

- Added `--target splunk`, target marker handling, Splunk-specific Windows XML
  event streams, RFC5424 Linux syslog retention, native Cisco ASA syslog
  staging, and Splunk parser harness orchestration with generated
  EvidenceForge-owned configs and reports (`7b8aabca`, `aa53c84f`).
- Stabilized Splunk live ingest and normalized source metadata handling so the
  base parser harness can validate counts, source/sourcetype metadata, fields,
  and ingest/parser warnings without vendoring Splunk assets (`aa53c84f`,
  `5795b6dc`).

**CIM validation**

- Added optional CIM validation for caller-supplied Splunk apps/TAs, including
  dataset searches for Windows authentication, Sysmon process lifecycle, Zeek
  network/web records, Cisco ASA firewall records, web access, and proxy access
  logs (`6e886ff2`, `047da1a0`).
- Refined CIM query builders and app namespace handling so validation can
  distinguish indexed-but-unnormalized data from missing parser coverage
  (`047da1a0`).

**Output-target guidance and regression coverage**

- Added user-facing ingest guides for the default, SOF-ELK, and Splunk output
  targets, documenting format differences, validation tiers, ingest steps, and
  current compatibility expectations (`feede499`).
- Updated slow and renderer-level Zeek tests to use explicit sensor topology or
  direct-file mode, matching the no-root-Zeek-output policy when no sensors are
  configured (`2094f3f5`).

## v1.2.1 (2026-06-04)

This patch release promotes the current-dev realism assessment fixes from loops
268-277. The branch contains only fixes, documentation handoffs, and dependency
maintenance since v1.2.0, so the project moves from `1.2.0` to `1.2.1`.

**Linux session and process realism**

- Stabilized Linux shell, SSH, and package-manager evidence so workstation shell
  sessions bootstrap correctly, bash-history commands correlate to process
  telemetry, package-manager activity renders through a more coherent pipeline,
  logind session identity is preserved, and SSH auth logs no longer create
  synthetic file-write churn (`ececd460`, `e1896675`, `67470420`,
  `91893cb0`, `146e12ae`, `77a169fe`, `cd073fef`).

**Proxy, HTTP, and endpoint telemetry**

- Improved cache revalidation, static web asset sizing, proxy package-manager
  behavior, paired eCAR flow timing, and eCAR session logout identifiers so
  proxy and endpoint records stay more source-native and internally consistent
  across the final assessment loops (`3628d636`, `8e669384`, `42bb09ab`,
  `8f22356a`).

**Assessment handoff**

- Recorded loop-by-loop blind-review and automated-score handoff notes for
  loops 268-277 in the current-dev assessment worklog (`2ea6c6d6`,
  `a57f1a99`, `0920f70d`, `97c828ac`, `0074292e`, `2bbcfd27`,
  `1f1e36bf`, `0c223d24`, `3a0c3464`, `fb17b5d2`).

## v1.2.0 (2026-06-03)

This minor release promotes the new spillage feature family, the canonical
ground-truth JSON contract, and the final maintainer follow-up fixes from `dev`
 to `main`. The branch contains non-breaking `feat:` commits since v1.1.1, so
the project moves from `1.1.1` to `1.2.0`.

**Spillage modeling and ground truth**

- Added the typed `spillage` storyline event for deterministic synthetic
  credential leakage across shell history, process command line, syslog, and
  HTTP surfaces, with data-driven secret families, family/literal validation,
  carrier rendering, URL/syslog/shell-safe encoding, and safety guardrails
  against real credentials or unsafe hosts (`1a465b27`).
- Integrated `process_command_line` spillage back into canonical actor
  session/logon ownership so standalone process evidence still uses the shared
  auth/session/process architecture (`6e4090b9`).
- Added scheme-aware HTTP/HTTPS web spillage so `http_request_url` and
  `http_referrer` surfaces can model explicit cleartext or TLS-backed requests,
  with validator/runtime support and causality matching for cleartext HTTP
  observations (`d6d69f3d`).
- Added the spillage full-matrix scenario and broader coverage for supported
  surfaces, OS constraints, and source behavior (`190f16d3`).

**Canonical machine-readable ground truth**

- Replaced the spillage-only `GROUND_TRUTH.jsonl` sidecar with canonical
  `GROUND_TRUTH.json`, backed by strict Pydantic schema models, and made
  `GROUND_TRUTH.md` a renderer over that validated JSON document rather than a
  parallel generator path (`e1c9dfc7`).
- Updated `eforge eval`, CLI output staging/swap logic, docs, and regression
  tests to consume the canonical ground-truth JSON contract directly
  (`e1c9dfc7`).

**Generator realism and release automation**

- Improved iteration-test realism fidelity on `dev`, carrying forward the latest
  generator hardening before this release (`651a11a0`).
- Added GitHub release-tag automation so `main` merges verify version/tag
  consistency and publish the annotated release tag automatically (`0e97f738`).

---

## v1.1.1 (2026-05-29)

This patch release promotes the post-1.1.0 current-dev assessment fixes. The
branch contains only fixes and documentation updates since v1.1.0, so the
project moves from `1.1.0` to `1.1.1`.

**Blind realism assessment hardening**

- Tightened DNS realism, SSH/eCAR tuple ownership, proxy identity, firewall path
  ownership, paired FLOW timing, Windows Security port rendering, and related
  regression coverage from the latest blind-review loops (`d1ee3d79`,
  `3864057b`).

**Parser and workflow documentation**

- Hardened external parser output target marker reads, defaulted eforge skill
  command docs to installed command usage, and added Claude instructions as a
  reference to the existing AGENTS.md workflow (`9d59a887`, `617932f1`,
  `11dee4b3`).

---

## v1.1.0 (2026-05-28)

This minor release promotes the external-parser validation work and the latest
current-dev realism hardening from `dev` to `main`. The branch contains public
`feat:` commits since v1.0.1, so the project moves from `1.0.1` to `1.1.0`.

**External parser validation and source rendering**

- Added SOF-ELK harness support for Zeek, Cisco ASA, web access, syslog-family,
  Windows Snare sidecars, parser tag policy, target-aware output rendering, and
  coverage summaries, with runner/script documentation and parser smoke coverage
  (`3e6bccb8`, `b40c7bd5`, `a932ab56`, `544d877c`, `b1267bb6`, `c4374af6`,
  `461d8e5b`, `931cbe46`, `6ee64c21`, `fb03b056`, `5ea85fbe`, `c7235660`,
  `b46a9c5f`, `388421cb`, `fd83d83a`, `d8edbceb`, `a909693c`, `9873f0d0`,
  `37979eee`, `9507f69e`, `ad1d1b81`, `23c7ba94`, `103fb895`).
- Clarified external-parser validation workflow, parser progress phases, ignored
  parser tags, and dev-sync follow-up notes (`d90c9f67`, `2174b1c0`,
  `aa7195df`, `9af38656`).

**Current-dev realism assessment and generator hardening**

- Landed the loop 203-217 fix family for endpoint/eCAR coherence, proxy and HTTP
  file identity, Windows audit ordering, DNS hostname canonicalization, SMB
  transport binding, Linux shell/session texture, Zeek timing variation,
  explicit credential endpoints, PsExec lifecycle, Windows record IDs, source
  timing, Linux session reuse, eCAR concurrency, remote-session ordering, SSH
  source-port reuse, and the current-dev blind-review findings (`3a0647e1`,
  `8f2881c2`, `2e9462a4`, `af62abd0`, `74fd68a3`, `2e86c4aa`, `f6189674`,
  `c95bd588`, `786e7b88`, `b7a9c0fa`, `199d1f78`, `ca6ebca6`, `01f6954b`,
  `67bec768`, `d2688faf`, `f2b1c34b`, `ce79bc82`, `c2c6a344`, `1f95b0e3`,
  `0ad5983c`, `b725f912`, `e3fc1fc2`, `9ce3ad27`, `ecde3b4a`, `9895f149`,
  `607f4749`, `e8ea4deb`, `354eda17`, `fd786afc`, `70351fe7`, `057db70b`,
  `907678c1`).
- Added the final root-cause fixes for scanner probe isolation and explicit proxy
  HTTP outcome preservation, plus regression coverage for those contracts
  (`97d79a0a`).
- Recorded loop assessment handoff history and follow-up issues in the current
  dev worklog/TODO flow (`55d9afb3`, `d2688faf`, `ce79bc82`, `e3fc1fc2`,
  `607f4749`, `41b0569e`, `4f80e4a4`).

**Validation, model, and configuration fixes**

- Tightened ConnectionEventSpec response-body bounds, NTP schedule carryover,
  IDS numeric validation, SCP target username sanitization, proxy duration
  floors, SSH auth datetime normalization, bash-history and Sysmon PR review
  findings, and SOF-ELK smoke-log harvesting (`2b2bca5f`, `a1776317`,
  `43fc5454`, `cfa6b8d8`, `17a6c272`, `8e9e9cc2`, `199b6865`, `9507f69e`).
- Improved parser/runtime policy and related unit coverage so optional external
  parser failures surface as controlled validation outcomes (`103fb895`,
  `ad1d1b81`).

**Documentation, CI, and dependency maintenance**

- Updated the blog-post title and carried forward roadmap/worklog documentation
  for the assessment and parser-validation efforts (`787308aa`, `9af38656`,
  `41b0569e`, `4f80e4a4`).
- Refreshed CI and dependency pins for Python setup, uv setup, checkout,
  Ruff, pytest-asyncio, Codecov, and Typer (`4111a3dd`, `6ecd03e5`,
  `c00420e9`, `5ea0c7ac`, `b215608c`, `b9bf3ed2`, `5a46742e`).

## v1.0.1 (2026-05-27)

This patch release packages the final GitHub/source release-readiness cleanup
after v1.0.0. The branch contains only `fix:`, `docs:`, and `chore:` commits
since v1.0.0, so the project moves from `1.0.0` to `1.0.1`.

**CLI and ASA parser polish**

- Fixed Cisco ASA ICMP parsing/rendering so ICMP messages do not include
  TCP/UDP-style interface port suffixes, and added parser/emitter coverage for
  the corrected behavior (`05180a12`).
- Added `-h` as a short alias for `--help` on the root `eforge` command and all
  subcommands, with focused CLI regression coverage (`3134ed1a`).

**Documentation and onboarding**

- Added the `branch-office-example` beginner scenario, updated the README Quick
  Start to use it, fixed the public repo clone URL, and validated the scenario
  with validate/generate/eval smoke checks (`fe5d4785`).
- Aligned dev copies of the `/eforge` command docs with current CLI behavior,
  removed stale options, corrected scenario-authoring guidance, and updated
  source-checkout command examples (`73d47a39`).
- Clarified release test gates, including the no-coverage slow-suite guidance,
  refreshed the approximate test count, and added the Talos announcement link to
  the README (`0e69385d`, `a8e021d5`).

**Release metadata and public-source hygiene**

- Added project URL metadata, corrected stale repository links, refreshed
  evaluation wording, and Talos-branded the Code of Conduct report contact
  (`e31fd1ed`).
- Added MIT package license metadata, switched package author metadata to
  `Cisco Talos`, enabled Dependabot coverage for GitHub Actions, and recorded
  security/legal release checks (`f47563af`).
- Removed tracked iteration-test prompt/review artifacts while keeping the
  approved coverage prompts and public beginner scenario YAML (`fafc6f81`).
- Created and maintained the release-readiness worklog used to track the review
  decisions and handoff state (`72e210dc`).

## v1.0.0 (2026-05-26)

This major release promotes the architecture-reset work and post-reset hardening
from `dev` to `main`. The release includes public `feat:` commits for the action
bundle architecture, so the project moves from `0.9.1` to `1.0.0`.

**Action-bundle architecture reset**

- Added the action-bundle foundation and routed major correlated-evidence families
  through canonical bundle ownership: RDP, Windows remote admin, file transfer,
  Linux shell command, process execution, auth/session, network connection, DHCP,
  DNS lookup, scanner/probe, IDS alert, Kerberos/DC, Windows audit, and auxiliary
  auth/session bundles (`5d2d3245`, `edd968c4`, `89b83c81`, `afabe54c`,
  `81884ab1`, `c8364594`, `e88a33af`, `60461124`, `3b3ea66b`, `15e7f511`,
  `400de49b`, `3fc7c370`, `732f2fc4`, `96cf1d5b`, `4428ef2c`).
- Documented the reset requirements, A/B comparison, draft PR validation, blind
  review findings, contract-loop results, and final bundle audit (`417d241d`,
  `9fb11245`, `4897008b`, `eb00a7fc`, `f4766076`, `e5170757`, `2e809059`,
  `ebe41126`, `40431b39`).

**Cross-source timing, lifecycle, and source-native realism**

- Hardened SSH/RDP/remote-session ordering, endpoint flow timing, NTP scheduling,
  browser/proxy HTTP semantics, source observation groups, and eCAR/source timing
  contracts (`83037da5`, `70b40bdb`, `93d8e2df`, `7873c51b`, `0e0caf82`,
  `f3862eef`, `018440ba`, `e09d857d`, `6dceaede`, `7093eec5`, `ecb80405`,
  `7202e4b9`, `61b805f7`, `a49c0027`, `d72e3eae`, `b9d5b696`, `0d24cd8c`,
  `650d2f2f`, `3452d3d6`, `777c905d`, `644421d2`, `8c45320f`, `2603fa75`,
  `3bcdd8d4`, `13cb08ed`, `0c9f3209`, `85ea4f2f`, `30a897ef`, `df9988f1`).
- Stabilized generated-output repeatability while preserving realistic identity
  morphology, then tightened HTTP file/PE duration and analysis ordering, Zeek TCP
  byte/history semantics, TLS failure histories, HTTP transaction identity, NTP
  server-owned response fields, workstation unlock ordering, and HTTP downgrade
  behavior (`d8768a07`, `2bbe634a`, `6c526c54`, `5552af63`, `4e06e671`,
  `5f49c401`, `4d97ea66`, `5eb404c7`, `e90c5a55`, `05a77536`, `1d305a1c`,
  `7587cf57`, `3d49e31b`, `5ba27315`, `d7454333`).

**Security and robustness fix-family batch**

- Landed hardening for storyline slicing, syslog PAM backfill, Windows PID and
  Sysmon GUID normalization, eCAR timing/PID attribution, SQL target handling,
  placeholder expansion, Linux PID collision handling, Kerberos spool ordering,
  OCSP path bounds, external scanner weights, bash workflow config coercion,
  sshd PID normalization, runmru templating, TLS issuer selection, TCP packet
  accounting, Kerberos transport weights, cron/syslog config validation, transient
  PID scoping, proxy/browser URI handling, RDP source alignment, DNS TTL overrides,
  causal ordering after process visibility clamps, and warm-up quota accounting
  (`10191ec5`, `52b4037e`, `bc77f327`, `1f9ee143`, `fa15a10e`, `7cadbde8`,
  `ab6d12f6`, `0a386ae3`, `12937456`, `8334f0f4`, `a40e1fe9`, `8320f0f4`,
  `dc3e19f0`, `8546b41a`, `98de7cec`, `cad89ce8`, `544a4c0a`, `3514b968`,
  `31cf96ff`, `f3ba8e9c`, `1cfa066b`, `1bbc108e`, `74c0f081`, `0a64f8dc`,
  `f0c18942`, `7bfffac1`, `b33ca658`, `c1934477`, `0bb29e42`, `5061e57a`).
- Repaired the final dev-to-main release check failures by adding a default
  Kerberos connection audit state, preserving HTTPS semantics for malformed
  CONNECT browser hints, and restoring rich external scanner fallback profiles
  (`a7d3880d`).

**CI, roadmap, and release hygiene**

- Simplified GitHub Actions into stable required checks with release-only slow
  tests, recorded fix-family PR dispositions, and kept repeated TODO alignment
  commits out of the active roadmap surface (`ac811e4f`, `5feeeac0`, `9502eaaf`,
  `7963dac9`, `93ab3908`, `997c1768`, `9fd42caf`, `188b8126`, `f38b652a`,
  `23c18afe`, `046ca9fa`, `338b04d1`, `bf6998b1`, `f99803ab`, `81caf021`,
  `70fd5abf`, `4ed42909`, `df4784fc`, `d2cecc93`, `3501c1ed`, `b0a0d8d5`,
  `ee6046dd`, `ad9645e6`, `f23c37d5`, `6e242966`, `dfcbae68`, `416fa41a`,
  `b76841a4`).
- Reworked project memory so `TODO.md` is a durable roadmap and multi-session
  agent handoff state lives in tracked `docs/worklog/` files (`6a2ef81a`).

## v0.9.1 (2026-05-21)

This patch release packages the loop 189-199 realism follow-up work after v0.9.0.
The branch contains only `fix:`, `docs:`, and `chore:` commits since v0.9.0, so the
version moves from `0.9.0` to `0.9.1` under the pre-1.0 semver policy.

**Linux source timing and session lineage**

- Aligned Linux cron, shell, eCAR source timing, Zeek TCP packet accounting, and Windows/Linux
  session-lineage behavior across the loop 189-191 fixes (`b25412a3`, `b1fa742e`, `8477f079`,
  `ace69242`, `6e4136c5`).
- Materialized and guarded Linux shell parents for reused, local, loose, and visible session paths
  so endpoint process trees preserve source-native lineage (`b1c4ebe0`, `02b7ac1b`, `174a86fb`,
  `9c6c849e`, `21451a66`, `005766b1`).

**DNS, SSH, and explicit-credential realism**

- Rendered full Zeek SOA RDATA and carried SSH source-readiness, inbound-flow attribution,
  responder PID assignment, tuple-scoped PID reuse, syslog PID normalization, and source-tuple
  reservation through the Linux SSH family (`c6952e7e`, `2535ad69`, `252bac12`, `9b2a354c`,
  `1a5f31a5`, `473b7fba`, `3ae36035`).
- Ordered Windows explicit-credential audit events after their visible caller process evidence
  (`a1fdb87f`).

**Web, proxy, command, and eCAR timing texture**

- Varied web and auto-HTTP transfer bytes by client/profile, ordered explicit proxy tunnel legs,
  diversified Linux command/session texture, preserved Linux eCAR occurrence timing, aligned
  foreground source-visible termination timing, and preserved canonical sshd PIDs for visible
  syslog sessions (`a6a25651`, `559e7b69`, `3e208048`, `dcf26461`, `815f3827`, `226f1480`,
  `7568ba52`).

**Assessment records**

- Recorded loop 191-194 and loop 199 assessment summaries for the follow-up realism batch
  (`34f84a52`, `d96f238b`, `03e5fb7b`, `d132f43f`, `fe2bbf06`).

**Validation**

- `uv run ruff check .` passed.
- `uv run ruff format --check .` passed.
- `uv run pytest --no-cov` passed with `3592 passed`, `15 skipped`.

## v0.9.0 (2026-05-21)

This minor release packages the source-aware timing planner, expanded workstation-normal activity
defaults, and the loop-driven realism hardening work through loop 188. The branch includes `feat:`
commits since v0.8.1, so the version moves from `0.8.1` to `0.9.0` under the pre-1.0 semver
policy.

**Source-aware timing and activity expansion**

- Added the source-aware timing planner and expanded workstation-normal activity defaults, then
  carried that work through endpoint, Zeek, DNS, TLS, proxy, syslog, Kerberos, and shell-ordering
  fixes (`4accda90`, `e6aa9fd1`, `b4ee3d7`, `19b7d317`, `1bc5f0ad`, `949108ea`, `1aacf04d`,
  `7cfccdfc`, `8900bf5e`, `a4623f56`, `075a64cd`, `b7867189`, `a9d7fee5`, `249f3c09`,
  `92a0ee2b`, `0658ec96`, `e6952094`, `32d37f96`, `c578091a`, `6fb809ec`, `bd13f72c`,
  `c1330075`, `13b888b4`, `208694f9`, `d500c61a`, `b2168bc3`, `096d2141`, `d48c3877`,
  `f36f8000`, `b14cf417`, `7e4b5424`, `dd7291c9`, `cc480317`, `77adcba5`, `923aaf6f`,
  `635bdea4`, `ec3b409a`, `394f2c63`, `b286044f`, `7cb829d0`, `3aa98087`, `0f9c292f`,
  `b3ea6ab9`, `05a1205f`, `3fae9806`, `faf55ab7`).

**Loop-assessment realism fixes**

- Preserved source-native event ordering and lifetimes across browser, proxy, Linux SSH, OCSP,
  shell telemetry, eCAR, Kerberos, logind/PAM, source timing, DNS/TLS, Windows sessions, Bash
  workflow texture, web exploit provenance, Zeek sensor observations, OCSP request paths,
  infrastructure user agents, DNS tunnel morphology, scanner profiles, and proxy identities
  (`6886df61`, `49bc37bb`, `ea6133fd`, `d9ee7de7`, `d1494cec`, `9d523c3a`, `a3fa233e`,
  `84bb4126`, `73c3252c`, `6b95d76f`, `c613ac33`, `6e31ce16`, `75e4d5c5`, `b2e1e628`,
  `cb920b33`, `0eddcdd0`, `74ae3c85`, `8e65458d`, `fad4bc09`, `c1bc96be`, `3de3d26c`,
  `6a8b9b1b`, `b7b5009b`, `6e3c2241`, `0cf7f4b0`, `689e6e33`, `de0102db`, `e2ab1aa0`,
  `72b7236c`, `4a276c8e`, `87b359fc`, `165275e2`, `67144f31`, `2b72678c`, `7d405429`,
  `48d76342`, `9c3bf151`, `8a70d421`, `8f8d9987`, `3f4ced21`, `9601291f`, `898f8c68`,
  `85cc4fc0`, `3895f80f`, `3b86aa5a`, `67acff74`, `f700d3bf`, `ecd01eb6`).

**Assessment records and loop guidance**

- Recorded blind-panel and loop-assessment findings from loops 134-188, added messy-attacker and
  family-level iteration-loop guidance, strengthened the family-fix prompt, and tracked loop-178
  through loop-188 completion and blind-panel score summaries (`81522de6`, `80b274e2`,
  `edd38dec`, `1aff790a`, `4daf3e84`, `2d3fbd44`, `39f8495c`, `382cebf5`, `928643da`,
  `08843d32`, `67bebd75`, `8dfe97e0`, `b778c385`, `ed75fbdd`, `809e9160`, `07ddd477`,
  `c360e56a`, `385c500b`, `02ebb9f8`, `4ea58b96`, `6a2a620b`, `d57ce83f`, `be7d4a28`,
  `307907a1`, `9ec16b09`, `c6ed04f8`, `dbf77589`, `fe319860`, `c8a8f8de`, `1ae5a093`,
  `9cf2b14d`, `4d3fa6ef`, `0fd71ce6`, `d2b55174`, `9611bc2f`, `75447ca0`, `9dcb968d`,
  `d98dedea`, `178c1542`, `59418af1`, `95f75c7a`, `f34ec469`, `c71e0e78`, `936358be`,
  `333e31f8`, `418de425`, `905f4514`, `4c329877`).

**Validation**

- `uv run ruff check .` passed.
- `uv run ruff format --check .` passed.
- `uv run pytest --no-cov` passed with `3556 passed`, `15 skipped`.

## v0.8.1 (2026-05-19)

This patch release packages the post-v0.8.0 realism and skill-guidance fixes on `dev`.
The branch contains only `fix:` and `docs:` commits since v0.8.0, so the version moves
from `0.8.0` to `0.8.1` under the pre-1.0 semver policy.

**Source-native host and network realism**

- Improved Linux maintenance/syslog texture, RFC5424 eval compatibility, syslog kernel timing,
  anacron lifecycle behavior, Zeek HTTP accounting, Zeek sensor accounting, and SSH/Zeek
  observation timing (`8cd071b`, `74f6a29`, `db5d550`, `508cb3d`, `8a51954`, `c88a40a`,
  `72b144a`).
- Tightened Windows audit invariants, endpoint identifiers, browser launch URLs, session
  normalization, non-Windows eCAR failed-session typing, Linux SSH evidence, transient PID
  allocation, and Windows GUID rendering (`1862d37`, `15623a4`, `97969d0`, `698f921`,
  `bc43b8c`, `20e26ca`, `3322297`, `2713026`).

**Scenario and skill guidance**

- Added staged archive provenance, sensor realism, web/proxy response stability, UFW block-flow
  semantics, endpoint consistency, reduced high-signal realism fingerprints, assessment-loop
  records, and clarified the eforge scenario bundle layout for Codex/Claude skills (`5ec52ef`,
  `dc2cdc2`, `16114bc`, `56f6044`, `4064ba0`, `66e53c8`, `33c2624`).

**Validation**

- Full slow-enabled suite passed on current `dev`: `uv run pytest --include-slow --no-cov`
  completed with `3369 passed`, `2 skipped`.
- Skill installer/Codex skill validation passed for the scenario bundle layout update.
- Ruff checks and format checks passed before release preparation.

## v0.8.0 (2026-05-19)

This minor release adds target-aware output rendering so a single scenario can generate
SIEM-neutral default output or SOF-ELK-compatible file layouts without changing scenario YAML.
The branch includes `feat:` commits, so the version moves from `0.7.2` to `0.8.0` under the
pre-1.0 semver policy.

**Target-aware rendering**

- Added `eforge generate --target default|sof-elk`, `OUTPUT_TARGET.txt`, explicit per-format
  target policy, and evaluation support that reads target metadata while keeping missing markers
  compatible with legacy/default datasets (`5d5d25b`).
- Added shared syslog-family rendering helpers so default Linux syslog remains flat RFC5424,
  while the SOF-ELK target can render RFC3164 year-partitioned Linux syslog and Cisco ASA output
  through one source-native envelope path (`d6b859c`, `5d5d25b`).
- Added Windows Security and Sysmon Snare-over-RFC3164 rendering for the SOF-ELK target while
  preserving XML-only output for the default target (`69e053a`, `5d5d25b`).

**Source-native compatibility and validation**

- Tuned Linux SSH/syslog message realism for the target-aware syslog path without bringing in the
  external parser pipeline (`a6725f6`).
- Preserved additional source-native fixes from `dev` before release: ECDSA CA key metadata,
  eCAR login `LogonType`, Active Directory site SRV lookup handling, and proxy CONNECT status
  text diversification (`2c061b0`, `8d22cde`, `60cec0b`, `b04f293`).
- Documented the extraction boundary and recorded the full slow-enabled validation pass
  (`0731212`, `dadb742`).

**Validation**

- Focused target/rendering/eval checks passed: `242 passed`.
- Full normal suite passed: `uv run pytest --no-cov` completed with `3292 passed`, `37 skipped`.
- Slow release lane passed: `uv run pytest --include-slow -m slow --no-cov --durations=20`
  completed with `13 passed`, `1 skipped`, `3306 deselected`.
- Full slow-enabled suite passed: `uv run pytest --include-slow --no-cov` completed with
  `3296 passed`, `24 skipped`.
- Ruff checks passed with `uv run ruff check .` and `uv run ruff format --check .`.

## v0.7.2 (2026-05-18)

This patch release packages the final automated PR review integration batch after v0.7.1. The branch contains only `fix:`, `test:`, and `docs:` work since the prior version bump, so the version moves from `0.7.1` to `0.7.2` under the pre-1.0 semver policy.

**Automated PR review integrations**

- Hardened session offset allocation for far-future scenarios and merged the accepted Codex review fixes for bounded event handling, parser resilience, emitter accounting, and validation guards (`592d943`, `83d5e36`).
- Integrated the accepted after-rebase fixes for current `dev`, including Zeek and web/session realism hardening, safer config validation paths, and source-native rendering corrections (`944249d`).
- Reworked the real-but-not-ready PR fixes at the owning layers: sidecar-safe writes, bounded bash template expansion, Zeek OCSP optional-field defaults, and generation-safe extra syslog weights (`e707e1a`).
- Integrated the final approved PR set, covering site-map expansion bounds, observation-manifest trust binding, public DNS template validation, malformed URL handling, syslog/profile validation, non-finite Zeek timestamp guards, explicit-credential fallback validation, and PID-reuse process termination tracking (`4529265`).

**Automation records and validation**

- Recorded the full slow suite pass after final integration: `uv run pytest -v --include-slow --no-cov` completed with `3265 passed`, `24 skipped` (`c072849`).
- Preserved the PR #163 automated review notes in `TODO.md`, including the prior amended review state and remaining concerns that were later handled through the review workflow (`88af3a2`).

## v0.7.1 (2026-05-16)

This patch release packages the latest `dev` branch realism work since v0.7.0. The branch contains only `fix:` and `docs:` commits, so the version moves from `0.7.0` to `0.7.1` under the pre-1.0 semver policy.

**Source-native host and process realism**

- Improved observation coherence, TLS realism, baseline web/Kerberos texture, service-logon semantics, Linux telemetry, bash tool affinity, host-service command selection, CLI HTTP/analyzer timing, proxy-flow ownership, and session/web behavior across the early assessment loops (`7caf4b2`, `b476c16`, `7e6c7ea`, `02bd4bd`, `67ac00d`, `caf06a7`, `508501c`, `811b2f1`, `ac30094`).
- Tightened service and process lifecycle behavior by improving Loop 7 service/CLI realism, closing tracked foreground processes at finalization, correcting service-install start semantics, binding shell helpers to user sessions, repairing source-native host contradictions, preserving web response semantics, aligning command/DNS semantics, enforcing auth/network source semantics, and repairing source-native process and Zeek texture (`3f66d06`, `6374303`, `e768f4c`, `76bc107`, `b7c8a70`, `93463e4`, `7a82449`, `9c9dcef`, `21f3a79`).

**Network, web, DNS, and TLS realism**

- Reduced rare admin-tool noise, diversified web/proxy status outcomes, varied TLS duration floors, repaired network/session source semantics, fixed proxy HTTP response semantics and redirect MIME handling, modeled persistent Zeek HTTP transactions, aligned persistent HTTP parent-flow accounting, varied Zeek multi-sensor timing offsets, diversified public DNS/certificate profiles, loosened DNS tunnel/C2 cadence, and mixed eCAR FLOW principal attribution (`f0f5c3d`, `46bd9d2`, `bc738f2`, `eaf090a`, `dc4616c`, `b4c99b1`, `dd56f08`, `4f92a11`, `91546d7`, `999a20e`, `350b0f5`, `bc3772d`).

**Linux endpoint and blind-loop texture**

- Diversified Linux command texture, reduced Linux endpoint cadence fingerprints, diversified Linux syslog daemon noise, and varied Linux syslog timer texture to remove repeated blind-review fingerprints in bash histories, daemon pools, `phpsessionclean`, `irqbalance`, and related source-native messages (`e9ff69c`, `ecc45ef`, `38e431d`, `e37a5f3`).
- Recorded blind-review results and next-target decisions for loops 5 through 30, preserving automated eval scores, hard probes, reviewer synthetic-confidence scores, deliberation outcomes, and follow-up priorities in `TODO.md` (`380f38c`, `5702bbf`, `a477484`, `e21a25f`, `454edf0`, `34731ff`, `4993829`, `9ae822c`, `af301b9`, `16740cc`, `024db1a`, `aeb457b`, `4484c50`, `e98f744`, `6b207bd`, `f991a77`, `6b589ec`, `f8c19f0`, `a097f30`, `09076c1`, `ebc2d42`, `c13e429`, `3e78053`, `5994b26`, `73e123e`, `044b097`).

**Validation**

- Each fix loop was validated with focused regression tests, `uv run eforge validate-config`, Ruff checks, normal `uv run pytest --no-cov -q` runs, regenerated iteration-test data, quantitative eval, and blind expert review as recorded in `TODO.md`.
- Latest Loop 30 validation passed `uv run pytest --no-cov -q` (`3162 passed`, `37 skipped`), quantitative eval at `95.99/100` across `76,333` records, and a hard probe showing `4,579/13,240` eCAR FLOW records now carry mixed principals with zero `pid=-1` principal leaks.
- Release-prep validation passed `uv run eforge validate-config`, `uv run ruff check .`, `uv run ruff format --check .`, the explicit coverage gate (`3162 passed`, `37 skipped`, `80.58%` coverage), and the slow release lane (`13 passed`, `1 skipped`, `3185 deselected`).

## v0.7.0 (2026-05-15)

This minor release packages the latest `dev` branch realism, observation, and CI work since v0.6.3. The branch includes `feat:` commits, so the version moves from `0.6.3` to `0.7.0` under the pre-1.0 semver policy.

**Observation and evaluation realism**

- Added observation profiles and an observation-aware evaluation manifest so generated datasets can model source-specific coverage and missingness more explicitly (`0ed18df`, `599a40e`).
- Improved source identity metadata, endpoint baseline noise policy, and host activity distribution realism for more believable source-native evidence (`317decd`, `5931c8a`, `c8f6226`).
- Cleaned calibration evaluation warnings by tightening observation-aware causality matching, sensor-filtered observation-manifest accounting, OCSP optional-field rendering, and visible Windows logon-before-process ordering (`e771e77`).

**Source-native timing and log texture**

- Emitted syslog in RFC 5424 format and improved web sessions, sensor timing, auth noise, and Zeek timing realism (`0247cc7`, `90e96cf`, `30c8217`).
- Fixed generation sidecar emission so overwrite swaps preserve the expected matched output contract (`df2a446`).

**CI and developer workflow**

- Split slow comprehensive tests from coverage instrumentation, keeping normal coverage on fast/default tests while running slow workload tests separately with `--no-cov` (`a6d7583`).
- Stabilized the slow release gate by skipping the non-gating 500MB `tracemalloc` ceiling check and fixing observation manifests for scenarios that use explicit end times instead of durations (`6e6c9f3`).

**Validation**

- Release-prep validation passed `uv run ruff check .`, `uv run ruff format --check .`, `uv run pytest --cov-report=xml` (`3030 passed`, `37 skipped`, `79.82%` coverage), and `uv run pytest --include-slow -m slow --no-cov --durations=20` (`13 passed`, `1 skipped`, `1:08`).
- PR #162 cleanup validation passed `uv run eforge validate-config`, `uv run eforge validate scenarios/iteration-test/scenario.yaml`, `uv run eforge generate scenarios/iteration-test/scenario.yaml --verbose --force`, `uv run eforge eval scenarios/iteration-test/data --scenario scenarios/iteration-test/scenario.yaml --format json --verbose` (`94.64`, all hard gates passing), focused regressions (`164 passed`), and `uv run pytest -v` (`3075 passed`, `15 skipped`).

## v0.6.3 (2026-05-13)

This patch release packages the latest `dev` branch realism work since v0.6.2. The branch contains only `fix:` and `docs:` commits, so the version moves from `0.6.2` to `0.6.3` under the pre-1.0 semver policy.

**Loop 65-95 source-native realism fixes**

- Reduced recurring synthetic tells across network, proxy, TLS, ASA, DNS tunnel, shell, browser, Snort, Kerberos, Windows auth, and endpoint identity evidence (`aa82652`, `7975e3f`, `4751fc3`, `4313c6a`, `cd263e9`, `1bde596`, `a3a28af`, `84d8962`, `98a427c`, `bf36641`, `f7874a8`, `c74fae4`, `fa97120`, `a59c7b4`, `11f3e73`, `d4c0a1b`, `996f7c0`, `5a1751f`, `560c50f`, `2665cef`, `ba976a0`, `605c3aa`, `833e5eb`, `a690d9f`).
- Removed clock-derived and lifecycle-derived fingerprints by improving Windows LUID/logon ID behavior, Linux PID/session allocation, singleton Windows service lifecycle, syslog session monotonicity, and Sysmon module identity stability (`cc8d295`, `225f286`, `3dec4f6`, `9e6185f`, `9d71c0b`, `30bc103`, `6f5df29`, `96a4070`, `0454d64`, `ff5ce1c`, `6e37ef4`, `c0b08d5`, `74f33d7`, `c110e6f`, `28bbcda`, `92e99d0`).

**Post-loop 95 sprint stack**

- Addressed immediate realism defects, lifecycle/timing fingerprints, scan and DNS tunnel regularity, and Windows scheduled-task source-native XML rendering (`c568082`, `2f75757`, `5b03831`, `099665f`).
- Recorded the post-loop roadmap, Loop 95 and Loop 96 assessment results, slow-inclusive pytest verification, and follow-up TODOs for web session realism, well-synced Zeek sensor timing, endpoint/eCAR variance, and deferred observation coverage (`e7ff866`, `50204f5`, `3778e25`, `505f17a`).

**Scenario authoring guidance**

- Tightened attacker-controlled naming guidance so plausible domains, services, accounts, scheduled tasks, processes, and staging archives do not become semantic breadcrumbs that reveal the attack narrative (`505f17a`).

**Validation**

- The sprint stack was validated with focused tests, repo-wide Ruff checks, `eforge validate-config`, normal pytest runs, regenerated iteration-test data, quantitative eval, and a slow-inclusive pytest pass recorded in TODO.
- Release-prep validation ran `uv run ruff check .`, `uv run ruff format --check .`, and `uv run pytest tests/unit/test_install_skills.py -q --no-cov` before opening the dev-to-main PR.

## v0.6.2 (2026-05-12)

This patch release packages the `dev` branch hardening work since v0.6.1. The branch contains only `fix:` and `docs:` commits, so the version moves from `0.6.1` to `0.6.2` under the pre-1.0 semver policy.

**Lifecycle, identity, and endpoint realism**

- Tightened process/session lifecycle and network timing across endpoint sources, including storyline logoff ordering, singleton process reuse, eCAR listener flow correlation, endpoint/DNS tunnel tells, and renderer artifacts (`614bb75`, `843e860`, `e042dd5`, `8fa1ce5`, `0d21ea7`, `982b0ff`).
- Improved Linux process/syslog texture, dhclient ordering, workstation lock/unlock realism, web scan behavior, packet/process identity, and slow-suite proxy/logon contracts (`45e570a`, `4b23312`, `cf29343`, `68eb0de`, `fb95f13`).
- Addressed iterative endpoint and source-invariant review findings from loops 30-33, 35-40, 41-57, 61, and 63 (`bf4ff40`, `c3c8ced`, `84eec44`, `b7f3c30`, `b995e4e`, `e579236`, `9d1981e`, `804d54c`, `48fdfce`, `37e2ab9`, `254d129`, `38fc7be`, `245f55c`, `d02500a`, `7039592`, `2bdbb0e`, `24725fa`, `a79354b`, `d8d914b`, `63a26e9`, `c77bef7`, `9e87cb3`, `8f9c61a`, `25d2a20`, `2a1982f`, `52c3c0d`, `788364f`, `24cc06b`, `b3695c9`).

**Network, proxy, TLS, and analyzer correlation**

- Fixed protocol and source-native network evidence issues around loop 34 protocol correlation, proxy egress DNS, multisensor Zeek file timing, loop 62 analyzer/auth telemetry, TLS certificate chain ordering, and loop 65 parent/NAT visibility (`e5f4268`, `e8cb425`, `1f23689`, `ed5d34b`, `9aa20c9`, `6be55b3`, `762562b`).
- Closed loop 65 hard-probe gaps and recorded loop 40 and loop 65 assessment outcomes in the development history (`da81c78`, `9d6d8b2`, `495918f`).

**Security and evaluator hardening**

- Hardened Windows event spool decoding and final flush behavior with typed spool payloads and SQLite-backed streaming fixup passes that preserve process-create, process-termination, logoff, and lock/unlock ordering (`e04b49a`).
- Prevented ground truth from claiming skipped process-access/create-remote-thread evidence, hardened malformed beacon URL parsing, bounded cyclic Sysmon parent-process ordering, and preserved TCP header accounting for DNS SERVFAIL fallback rows (`13a6e19`, `bf901fb`, `791106e`, `4627326`).

**Validation**

- Focused verification during the branch included targeted unit coverage for DNS fallback accounting, Sysmon parent ordering, evaluator beacon matching, process-access/remote-thread skip propagation, and Windows emitter spool behavior.
- Release-prep validation ran `uv run ruff check .`, `uv run ruff format --check .`, and the focused tests listed in the dev-to-main PR description.

## v0.6.1 (2026-05-03)

This patch release packages the dependency refresh PRs merged into `dev` after v0.6.0. The branch contains only `chore(deps)` commits, so the version moves from `0.6.0` to `0.6.1` under the pre-1.0 semver policy.

**Dependency refresh**

- Updated Rich to 15.0.0 for the CLI rendering stack (`16901a2`).
- Updated pytest-cov to 7.1.0 for current coverage plugin behavior (`a9d7dae`).
- Updated Pydantic to 2.13.3 and pydantic-core to 2.46.3 for schema validation (`b242b2f`).
- Updated Ruff to 0.15.12 for linting and formatting (`86e6471`).
- Updated pre-commit to 4.6.0 for local hook execution (`6d87d36`).

**Validation**

- Dependency sync, linting, formatting, config validation, CLI smoke tests, scenario validation, pre-commit hooks, and the full pytest suite all passed with the refreshed dependency stack.
- Full suite with coverage passed before release prep: `uv run pytest --cov=evidenceforge --cov-report=term-missing` with 2656 passed, 37 skipped, and 78.00% coverage.

## v0.6.0 (2026-05-03)

This release packages the dev branch since `main` into a pre-MVP quality and Codex workflow release. Because the branch includes feature commits, the version moves from `0.5.0` to `0.6.0` under the pre-1.0 semver policy.

**Codex skill installation and assessment workflow**

- Added `eforge install-skills --agent codex` support alongside the existing Claude Code install path, with valid Codex `SKILL.md` frontmatter, conservative stale cleanup, and preservation of user-managed `eforge-*` skills such as `eforge-assess` (`9974b20`, `e63e6cb`).
- Imported and refined the independent `eforge-assess` Codex skill workflow for validate/generate/evaluate/blind-review loops, including bounded-window reviewer guidance, commit-before-next-loop discipline, and pytest-before-commit guidance (`aea8428`, `9df7349`).

**Evaluation and scenario guidance**

- Migrated evaluation to the four-pillar scoring model and fixed targeted evaluator issues around event presence, parseability, cross-source agreement, timing bounds, and short-scenario handling (`1a62403`, `5b138d7`, `891d9ba`).
- Tightened scenario and skill reference guidance so generated scenarios use source-native fields and current schema expectations without duplicating large reference content in command prompts (`124881c`, `f92d087`, `8a10345`).

**Endpoint, auth, and process causality**

- Fixed high-severity lifecycle and ordering defects across Windows Security, Sysmon, eCAR, Linux syslog, and storyline-derived process activity, including post-termination telemetry, process follow-on timing, singleton/system process handling, and log clear subject/token context (`cc00d6a`, `4d42461`, `3405c4d`, `b7fa175`, `5057517`, `605ebc5`, `6125e6d`, `bbb128a`, `37ffaef`, `0b5a676`, `946719c`, `101755c`).
- Improved endpoint identity realism for explicit credentials, SYSTEM/NT AUTHORITY rendering, LogonID/PID provenance, DNS Client process attribution, and cross-host eCAR actor ownership (`a1dc4e9`, `afcc63a`, `cfd16d7`, `028cca6`, `cc5eed2`).

**Network, proxy, TLS, and firewall realism**

- Preserved network timing invariants and source-native visibility across Zeek, Cisco ASA, proxy, web access, and storyline flows, including HTTP lifetime bounds, ASA connection IDs, DNS transaction accounting, denied CONNECT accounting, explicit proxy byte accounting, and NAT/source rendering (`442f41e`, `f13982d`, `7e2b829`, `3a382a0`, `5c995ba`, `fa1a7bd`, `a42ff57`, `e2714c5`).
- Improved TLS/certificate realism and scanner/DNS behavior by avoiding public-CA chains for raw IP TLS, keeping TLS success/failure state coherent across sources, reducing repeated certificate/hash artifacts, and diversifying DNS tunnel labels and web scan cadence (`36b0aa0`, `5aa3a7b`, `6b3a299`, `a5a8af2`).

**Validation**

- Fixed the CLI `eforge version` command to report the package `__version__` instead of the stale hardcoded `0.1.0`, and added unit coverage for the command.
- Full slow-inclusive suite passed before release prep: `uv run pytest -v --include-slow` with 2669 passed, 23 skipped, and 80.54% coverage.

## v0.5.3 (2026-04-30)

Five pre-existing evaluation false-positives eliminated. No generator behavior changes.

**Evaluator bug fixes**

- **Windows 4800/4801**: Added `workstation_locked` and `workstation_unlocked` entries to `WINDOWS_VARIANT_MAP` in `parseability.py`. Records for those EventIDs were evaluated against the base variant (missing required fields) rather than the correct variant, producing spurious "Unknown field" warnings and spec-conformance failures.
- **eCAR field declarations**: Declared six previously-emitted-but-undeclared optional base fields in `ecar.yaml`: `outcome`, `status_code`, `sub_status` (USER_SESSION/LOGIN) and `target_pid`, `target_process_uuid`, `target_image_path` (PROCESS/OPEN). Eliminated 6× "Unknown field in ecar" warnings per eval run.
- **eCAR rename**: THREAD/REMOTE_CREATE fields `tgt_pid` / `tgt_pid_uuid` renamed to `target_pid` / `target_process_uuid` to match the OpTC eCAR spec and the naming used by PROCESS events. Updated emitter, YAML, co_occurrence config, tests, and docs.
- **Host Log Profile deduplication**: `_build_host_log_profile` in `causality.py` now normalizes `VisibilityModel._os_map` keys via `resolve_hostname` before deduplication. Each host now appears exactly once (bare form) instead of appearing as both `WS-01` and `WS-01.corp.example.com`.
- **Diurnal pattern skip on short scenarios**: `_score_diurnal_pattern` returns a skipped `SubScore` (score=None) when the event span is <24 h or covers only one weekday — conditions under which JSD is not meaningful. The Timing pillar aggregator renormalizes weights across the remaining active sub-scores. Previously this produced a hard-zero score on typical single-day scenarios.
- **proxy_access ↔ zeek_http**: Added `condition_a/b: method_not: CONNECT` to exclude CONNECT tunnel rows from the pair. Proxy emits two rows per HTTPS request (CONNECT + inner); the pivot previously matched them against a single zeek_http row, causing status_code false-failures. Extended `_matches_condition` in `plausibility.py` to support `<field>_not` inequality checks.
- **zeek_ssl ↔ zeek_x509**: Added `condition_b: host_cert: true` to restrict the `server_name ∈ san.dns` agreement check to leaf certificates. Intermediate and root CA certs correctly have empty `san.dns` — the evaluator rule was incorrectly flagging them as failures.

**New / updated tests**

- `test_eval_record_fidelity.py`: `TestWindowsVariantMapCoverage` — all mapped variant names exist in the format YAML; 4800/4801 explicitly covered.
- `test_eval_cross_source_pairs.py`: `TestMatchesCondition` extended with three `_not` cases; `TestProxyZeekHttpConnectExclusion` (2 tests); `TestZeekSslX509IntermediateCAExclusion` (2 tests).
- `test_eval_timing_bounds.py`: `test_short_scenario_span_is_skipped` asserts `skipped=True, score=None` (was: `score=100`).
- `test_ecar_thread_process_access.py`, `test_ecar_spec_compliance.py`: updated assertions for `target_pid`/`target_process_uuid` rename.

---

## v0.5.2 (2026-04-30)

Completion of the 4-pillar evaluation restructure: rewritten field agreement scorer, strict-mode validators, two new timing sub-scores, Zeek schema fixes, and extended rule coverage.

**Signal integrity fixes (Phase A)**

- `event_presence` improved from 69.05 → 85.71 on apt-healthcare-breach dataset (acceptance_passed now True).
- Fixed FQDN hostname indexing: records with FQDN Computer fields (e.g., `WS-DEV-02.meridianhcs.com`) are now indexed under both FQDN and bare hostname keys. Eliminated the primary cause of missed storyline traces.
- Added `_DURATION_EVENT_TYPES` (beacon, dns_tunnel, dga_queries, web_scan): extended forward search window to `min(interval_seconds, 3600)` for duration-based events. Beacons with 10-minute intervals no longer require trace at exact `time:` offset.
- Added `logoff` and `raw` matchers in `_record_matches`. Both had fallthrough-to-False behavior; now logoff matches 4634/4647 on Windows, session-closed on syslog.
- Documented 6 remaining generator gaps (rogue DHCP, DC-01 C2 beacons without NAT, standalone DNS): categorized as (c) scenario topology gaps, not eval bugs.

**Cross-source field agreement (Phase C)**

- Replaced the no-op `_timestamps_agree` implementation with real pivot-key joins.
- New `src/evidenceforge/config/evaluation/cross_source_pairs.yaml` with 5 defined pairs: Windows 4688 ↔ eCAR PROCESS/CREATE (same PID+hostname+60s window), zeek_conn ↔ Cisco ASA flow (4-tuple match), web_access ↔ zeek_http and proxy_access ↔ zeek_http (client+URI+10s bucket), zeek_ssl ↔ zeek_x509 (cert_chain_fuids list → x509 id, server_name ∈ san.dns).
- Supports: multi-field pivots, `list_contains` pivot (ssl fuids), `require_hostname_match`, `time_window_seconds`, normalizers (`lower`, `path_basename_ci`, `cn_from_dn`), numeric tolerance, `b_is_list` for list-valued fields, nested properties access (`b_nested`).
- `field_agreement` score on apt-healthcare-breach: 93% (real disagreements: proxy vs Zeek HTTP status codes diverge because proxy records upstream status; these are genuine generator behavior differences).

**Parseability strict mode (Phase D)**

- New `validate_strict(format_name, raw, fields)` in `src/evidenceforge/formats/validator.py`. Dispatches to per-format checks when a format appears in `STRICT_FORMATS`.
- syslog: accepts BSD format (Mon DD HH:MM:SS HOSTNAME) and RFC 5424 with PRI (`<N>`); validates PRI ≤ 191 when present.
- zeek_*: each raw line must be valid JSON and a top-level object.
- windows_event_security / windows_event_sysmon: XML must be well-formed with root `<Event>` and `<System>` child.
- eCAR: JSON must be valid; `object` and `action` fields must be in the known enum sets.
- Strict mode runs only when `record.raw` is non-empty and the format is in `STRICT_FORMATS`; results merged into the Parsability sub-score.

**Zeek schema fixes (Phase B)**

- Fixed `zeek_files.yaml`: `tx_hosts`, `rx_hosts`, `conn_uids`, `analyzers` changed from `type: string` to `type: list`. These fields are emitted as JSON arrays; the validator was rejecting them with false positives, causing 15,395 spec_conformance failures.
- Fixed `zeek_http.yaml`: `tags` changed from `type: string` to `type: list`.
- Fixed `zeek_pe.yaml`: `section_names` changed from `type: string` to `type: list`.
- `spec_conformance` on apt-healthcare-breach: 99.22% → 100% after fixes.

**Evaluation rule extensions (Phase E)**

- `co_occurrence.yaml`: added impossible-combo rules — `zeek_conn` SF+TCP cannot have `duration=0`; `zeek_http` CONNECT must have `response_body_len=0`; `zeek_ssl` established connections must have `server_name`.
- `co_occurrence.yaml`: added new sections for `zeek_http` and `zeek_ssl`.
- `co_occurrence.yaml`: added `equals` check type (alongside existing `not_equal`, `in`, `present`, `min_length`). Fixed `min_value`/`max_value` to work as standalone checks (not just combined).
- `distributions.yaml`: added `zeek_http` (method, status_code) and `zeek_ssl` (version, established) reference distributions.

**New timing sub-scores (Phase F)**

- `diurnal_pattern` replaces `work_hours` as the active scoring sub-score (work_hours demoted to weight=0 informational). Scores 2D hour×weekday distribution via Jensen-Shannon divergence vs persona reference profile. Penalizes artificially uniform distributions (JSD < 0.01 treated as robotic). Requires ≥30 events per user.
- `attack_chain_timing`: checks elapsed time between consecutive storyline events against bounds from new `src/evidenceforge/config/evaluation/timing_bounds.yaml`. Default bounds 5s–2h; per-action-type overrides (lateral movement, exfiltration, recon, credential, persistence, C2, beacon, deploy, escalation). Activity matching: case-insensitive substring on step activity field.
- Temporal Realism sub-score weights updated: diurnal 0.20, burstiness 0.20, system_regularity 0.15, causal_ordering 0.20, timing_plausibility 0.15, attack_chain_timing 0.10 (sum=1.0).

**New tests (Phase G)**

- `tests/unit/test_eval_cross_source_pairs.py` (29 tests): pivot helpers, normalizers, values_agree, score_pair, integration with empty records.
- `tests/unit/test_eval_strict_parsers.py` (29 tests): all four format-specific strict validators, STRICT_FORMATS set.
- `tests/unit/test_eval_timing_bounds.py` (15 tests): attack_chain_timing (bounds loading, keyword matching, in/out-of-bounds), diurnal_pattern (work-hours clustering, uniform distribution penalty, insufficient-event fallback).
- Updated `test_eval_temporal.py` end-to-end test to expect 7 sub-scores.
- Total: 252 unit tests (was 173).

**Docs (Phase G.5)**

- `commands/eforge/references/config-evaluation.md`: removed "planned" markers from timing_bounds and cross_source_pairs sections; added full schema documentation for both.
- `commands/eforge/evaluate.md`: updated Cross-Source Field Agreement, Diurnal Pattern, and Attack-Chain Timing descriptions; added improvements-table rows for low field_agreement and low attack-chain timing.
- `docs/reference/CUSTOMIZING_CONFIG.md`: added eval config section documenting the six YAML files and how to tune them per-project.

**Score changes on apt-healthcare-breach (1.02M records, 14h, 17 users, 42 storyline events)**

| Sub-score | Before | After |
|-----------|--------|-------|
| event_presence | 69.05 (FAIL) | 85.71 (PASS) |
| spec_conformance | 99.22 | 100.00 |
| field_agreement | 100 (no-op) | 93.00 (real) |
| population_statistics | 78.58 | 81.14 |
| diurnal_pattern | — (new) | 100.00 |
| attack_chain_timing | — (new) | 90.24 |
| Overall | 87.63 | 94.13 |
| acceptance_passed | False | **True** |

---

## v0.5.1 (2026-04-30)

Evaluation framework restructure: 5 dimensions → 4 pillars (Parseability, Plausibility, Causality, Timing).

**Framework restructure**

- Replaced the 5-dimension / 23-sub-score model with 4 pillars (20 sub-scores). All existing sub-scores are re-homed, not dropped. Two baseline-coherence sub-scores (D2.4, D2.5) are demoted to a supplementary "Host Log Profile" diagnostic (informational, not scored). One old sub-score (`work_hours`) is replaced by the planned `diurnal_pattern`.
- Two-tier acceptance model: every sub-score now has a **minimum** (hard gate — dataset fails if missed) and an **aspirational** target (informational stretch goal). Thresholds stored in `src/evidenceforge/config/evaluation/thresholds.yaml` for tuning without code changes.
- Pillar weights: Parseability 0.30, Plausibility 0.25, Causality 0.25, Timing 0.20.
- Hard gates: `spec_conformance ≥ 95`, `value_plausibility ≥ 95`, `causal_ordering ≥ 90`, `event_presence ≥ 85`.

**Engine changes**

- `DimensionScore` renamed to `PillarScore`; `DimensionScore` kept as a backward-compat alias.
- `QualityReport.dimensions` kept as a property alias for `pillars`.
- `AcceptanceCriterion` gains `pillar` (string), `aspirational`, and `meets_aspirational` fields.
- `QualityReport` gains `aspirational_met` / `aspirational_total` counts.
- Engine reads thresholds from YAML; acceptance criteria are no longer hard-coded.
- Pillar-level `supplementary` dicts merged into `QualityReport.supplementary`.
- Transition-period machinery: `_LEGACY_SUB_SCORE_LOCATIONS` maps new sub-score keys to old dimension numbers/keys so thresholds.yaml can use new vocabulary while legacy scorers still run.

**Sub-score fixes**

- `CrossSourceScorer`: D2.4 (`baseline_sampled`) and D2.5 (`baseline_aggregate`) zeroed to `weight=0` (not scored); S1/S2/S3 re-weighted to 1/3 each. Emits `host_log_profile` diagnostic in `supplementary`.
- `NoiseRealismScorer` / `anomaly.py`: red herring events no longer inflate the organic anomaly rate. Red herrings are pre-declared storyline injections — they are not background anomalies.
- `TemporalScorer`: fixed pre-existing timezone-naive/aware comparison bug in causal ordering check.

**Report**

- Pillar-oriented text report replaces the old dimension table.
- Shows minimum (PASS/FAIL) and aspirational (met/missed) side-by-side for each gated sub-score.
- Summary line: "Aspirational targets: N/M (P%)".
- Host Log Profile supplementary section shows per-host expected vs. present formats (only when missing formats exist or `--verbose`).

**CLI**

- Added `--real-parsers` flag (no-op, reserved): prints "real parser backend not yet implemented" and exits cleanly. Reserves the interface for a future strict-parser evaluation backend.

---

## v0.5.0 (2026-04-29)

Version bump only; no code changes. Releases a known-good snapshot after the v0.4.3 correlated-timing review.

---

## v0.4.3 (2026-04-29)

Cross-source correlated timing hardening and Windows auth timing polish, driven by an adversarial timing-review cycle.

**Correlated timing** — introduced data-driven timing profiles (`src/evidenceforge/config/activity/timing_profiles.yaml`) as the source of truth for all inter-event offsets and stabilized cross-source timing correlation.

- Causal prerequisites (`network.dns_before_tcp`, `auth.kerberos_before_logon`, `process.remote_thread_lsass_access`) now consult a YAML profile instead of hard-coded constants; source-native latency, teardown margins, Zeek analyzer offsets, TLS duration floors, and Windows/Sysmon collision-spacing knobs are all configurable (47ec365, 7fb35c8).
- Stale evidence suppression: teardown events (SSH close, FLOW terminate) only emit for sessions/processes with a matching open event (f764425, 2ff89c4).
- Timing alignment across edges: EDR DNS↔SSH, SSH↔DNS↔proxy, IDS↔Zeek DNS alerts, process teardown↔Sysmon 5↔Security 4689↔eCAR PROCESS/TERMINATE (05e72a3, f831dc1, c2e7d7b, 7e1f9a1).
- Correlated lifecycle edge cases: source-offset margin before logoff, lifecycle guards for cross-source timing, cross-source network timestamp offsets (cc89170, 38266e4, e156d9b).
- Loop timing review follow-up findings resolved (ebe6bbf).
- Proxy context honors the canonical HTTP status code end-to-end rather than rewriting the origin response on the client-leg (3a887c3).

**Windows auth timing & rendering polish**

- Stabilized process parent chains during auth-adjacent activity (ac69865).
- Auth rendering/coherence fixes across 4624/4625/4634/4648 and pairing with target-host 4672 for elevated sessions (270eec3, 2467428, b467e6e).
- Timing realism for auth event sequences including DC machine-account logons (4b8779a).
- Windows logon token shape derived from auth context (d553709).

---

## v0.4.2 (2026-04-29)

Windows EDR and emitter field provenance hardening from a dedicated blind review.

- Field provenance alignment across emitters: WFP connection process image preserved, WFP/DNS provenance cleaned, emitter field consistency verified via blind review (ee32f4f, 980e500, c4203ee, 8432cc9).
- Windows process EDR cross-source realism polished across Sysmon 1/5/8/10, Security 4688/4689, and eCAR PROCESS/CREATE/TERMINATE/OPEN (d7bdf56, f794877, e4c5e5e).
- Consolidated approved open-PR updates (1b180a3).
- CI tuned: fast unit gate runs on dev; slow integration tests skipped on dev and re-enabled per PR (a976a44, b8409da).

---

## v0.4.1 (2026-04-28)

Windows authentication realism round 1.

- Data-driven Kerberos pre-auth realism: 4771/4776 validation paths, stale-account failure profiles (5fe6ca2).
- Improved Windows auth event realism across 4624/4625/4634/4648 rendering (df5a921).

---

## v0.4.0 (2026-04-28)

Web proxy path modeling and TLS/Zeek network realism — the biggest single feature release of the hardening campaign.

**Explicit proxy path modeling**

- `environment.proxy.mode` (transparent | explicit) controls whether proxy-routed HTTP/HTTPS keeps direct client→origin network evidence or splits into client→proxy and proxy→origin legs (9908cb6, 685bd81).
- DENIED proxy requests stop at the proxy leg and do not produce proxy→origin Zeek/IDS/firewall transactions (848de7d).
- Explicit proxy CONNECT tunnels reused across subsequent requests; explicit proxy DNS routed through the proxy; post-CONNECT TLS emits SSL evidence reliably (3d576db, 1e87a5b, 3e01f32, 1ddb932).
- External-hostname beacons correctly route through the proxy when explicit mode is in effect (c145b4a).
- Proxy user agents moved to data-driven YAML (`proxy_user_agents.yaml`) for diversity (c71d43e).
- Proxy/HTTP content realism: separated CONNECT timestamps, Apache-style response content, correlated web_access ↔ zeek_http ↔ zeek_conn (d6ec7cc, 8da9050, 62bb6cb, 3ac0d9c, edf7f9b).
- HTTP proxy NAT realism improved (685bd81).
- Prevent future session reuse on edge cases (bf4026f).
- Broader HTTP and proxy realism improvements (cd8f9f3).

**TLS & X.509 realism**

- Destination-aware certificate profiles (d0f433c).
- Issuer-matched validity periods and issuer overrides aligned (359ed67).
- OCSP evidence linked through zeek_files (a98f7b0, 20713f0).
- Chain-depth realism from `tls_realism.yaml` (a9fcf77, 575f3c0).

**Zeek network realism**

- Improved Zeek DNS support, SMB file observations, analyzer protocol semantics, and TLS-related conn records (6cb1f88, 00ed3c8, e0bcba3, e50d3c1, d988269, eff613f).
- Zeek outputs are sorted on close for deterministic ordering (757ddb9).
- Network blind-eval findings addressed (372c49a).

**Sysmon**

- Sysmon realism signals improved (e73cb85).

**Other**

- Warn on malformed overlay presets rather than silently ignoring (06e7839).
- Evidence formats reference inaccuracies fixed (3102cc4).

---

## v0.3.0 (2026-04-22)

The MVP-plus release. Introduced the bulk/periodic event framework, workstation lock/unlock, explicit credentials (4648), DC admin-only baseline with RSAT correlation, network segmentation hardening, CLI filtering, and broad web-log realism improvements.

**Bulk event framework**

- Phase A: shared `_PeriodicEventBase` timing engine, `beacon`, `dns_query` (59b856d).
- Phase B: `web_scan`, `credential_spray` (6696428).
- Phase C: `dga_queries`, `dns_tunnel` (eb18af4).
- `ProcessAccessEventSpec` added to the `EventSpec` discriminated union so `process_access` can be declared directly as well as auto-generated by `create_remote_thread` → lsass causal expansion (c9c6017).
- Per-event-type jitter defaults: `beacon` 0.15, `web_scan` 0.4, `credential_spray` 0.5, `dga_queries` 0.3, `dns_tunnel` 0.25.
- `credential_spray` success fires at exact attempt count (b287d62).
- `web_scan_presets` registered in `eforge info` and `validate-config` (eff2e1a).
- Multiple adversarial-review rounds for the bulk-event framework (bec232d, aa63ad9, 511b5ae, fb7faed).
- Security hardening: bounded `dns_tunnel` payload size, capped `traffic_rates` overrides, hardened `web_scan` preset overlay against malformed types, explicit credential process PID for 4648 (3323d85, 7559f8c, 65af981, b3c1e9c).

**Workstation lock/unlock & explicit credentials**

- `workstation_lock` / `workstation_unlock` (4800/4801) baseline + storyline with persona-variance lock frequency and cross-hour lock persistence (223959d, 4ca4268, e55b4c6).
- `explicit_credentials` (4648) storyline handler; broader baseline 4648 patterns for scheduled-task and RunAs activity (2ab8c9e, 1154520).
- Cluster 4 tests + docs for Windows auth enrichment (229c7fa).

**DC admin-only baseline & RSAT correlation**

- Domain controllers receive admin-only baseline activity: no user desktop artifacts, type 3 logons from RSAT sessions on admin workstations (mmc.exe runs on the workstation, not the DC), type 10 RDP for direct admin access (4382147, 9cdc464).
- Correlated RSAT sessions produce cross-host events: mmc.exe + DLL loads on the workstation, LDAP/RPC to DC, type 3 logon on DC — all within seconds (e1e08d9).
- OS-aware domain filtering prevents Linux hosts from visiting Windows-only domains (9e32911).

**Network segmentation & firewall**

- `NetworkSegment.exposure` required; `external_ratio` for segments with `exposure: both` (0e72bd7).
- Top-level `NetworkConfig.public_cidrs` for the org's own public address blocks (separate from NAT-inferred ranges).
- `NetworkSensor.drop_mode` (drop|reject) controls denied-connection conn_state (S0 vs REJ).
- `NetworkSensor.threat_detection_rate` drives ASA 733100 threat-detection alerts when deny bursts exceed the configured threshold.
- `intensity` scales all background traffic via configurable `traffic_rates.yaml` (46236c0).
- PAT port overflow, SF missing duration, and syslog None hostname fixes (75de469).

**CLI & config**

- `--formats` CLI filter for targeted log generation; individual format names accepted in `output.logs` (e71163d, c1ba151).
- EDR overlay pool validation with fallback to defaults (9535939).
- Transactional `--force` overwrite with rollback on failure; preserved rollback dir on failed restore for manual recovery (1e8647e, d96c721, 0c85126).
- Moved CallTrace patterns and EDR pools to YAML with overlay support (9396719, e835405).
- Document `sysmon_filters`, `edr_pools`, `calltrace_patterns` configs (1346563).
- Normalize naive datetimes in emitter sort and session bootstrap (2f4a856).
- Remove redundant runtime cap in `_resolve_traffic_rate` (05a8842).
- DNS multi-answer IPs use correct provider, IPv6 prefixes from YAML (980e24f).
- `dns_registry` + `proxy_uri_templates` for new curated `site_maps` domains (7f3656b).

**Web log realism improvements** — root-cause fixes for three structural realism gaps identified during adversarial evaluation of the `vdf-web-scanning` scenario (0f1e79b):

- *Referer header centralization* (root cause: 5 of 6 `HttpContext` construction sites dropped the field): extracted `pick_referrer()` and `pick_scan_referrer()` into `src/evidenceforge/generation/activity/referrer.py`. Baseline web-server traffic now generates realistic Referer distributions (~55% blank, ~20% search engine, ~20% same-origin, ~5% social/news; bot UAs always blank). Auto-generated HTTP connections and both storyline HTTP event types now populate Referer. Per-scanner Referer behavior is declarative in `web_scan_presets.yaml` via `send_referrer` field, grounded in verified upstream source behavior: Nikto sends same-origin Referer on ~30% of requests (partial-crawl mode); gobuster/sqlmap/dirb/nmap_http send none. Scenario authors can pin `referrer` on `connection` and `beacon` event specs for phishing-click and drive-by scenarios.
- *Scanner UA token substitution*: added `src/evidenceforge/utils/ua_template.py` with `render_ua()` supporting scanner-scoped tokens (`@NIKTO_TESTID@`, etc.). Nikto UA updated from static `(Test:map_codes)` to `(Test:@NIKTO_TESTID@)` — now generates a unique 6-digit test ID per request, matching real Nikto behavior.
- *Per-event-type jitter defaults*: each concrete `_PeriodicEventBase` subclass now carries an event-appropriate jitter default instead of the uniform 0.2 (see bulk event framework above). Scenario authors can still override per-event; existing YAML that omits `jitter` now gets a more realistic default.

**Data realism fixes from expert panel** (P0/P1 batches)

- P0 fixes: user-profile apps on DCs, formulaic HTTP, SF orig_bytes (727dbb8).
- P1 fixes: task XML, SSH fingerprints, IDS SIDs, journald, SSH ordering (8333dbf).
- Two additional iteration rounds (8c6bb87, 217490d).
- 6 more P0/P1 realism fixes (1486928).
- `test+docs` for realism fixes (33723dd).
- 4800/4801 and other missing EventIDs added to eval distribution allowlist (5e22243).

**Validation & security**

- JSON Logic truthiness for field constraints enforced (ddeb1ef).
- Windows eval XML parser hardened against entity expansion DoS (a92ebbe).
- Linux `process_query` placeholder expansion resolved (791c12c).
- `attacker` user renamed to a plausible contractor account (ce58db5).

**Test & CI**

- Repaired 4 broken tests (activity_gen fixture, thread safety assertions, Zeek DNS interface, inbound traffic role) (98d7813).
- Tests: `test_referrer.py`, `test_ua_template.py`, `test_scan_referrer.py` (185 new assertions) added for web log realism. Full suite at v0.3.0 release: 2083 passed.

---

## Pre-MVP Quality Fixes

### World Model Refactor (2026-04-08)

- Added a compiled `WorldModel` / `WorldPlanner` layer above the canonical event model to unify user placement, host capability inference, infrastructure discovery, proxy routing, and shared session bootstrap across baseline and storyline paths.
- Centralized interactive/network/SSH/RDP session planning so planner-owned sessions are allocated in `StateManager` before `ActivityGenerator` emits correlated host and network evidence, eliminating duplicated remote-session logic and brittle mock-only assumptions.
- Extended runtime ownership state to carry session/process/connection provenance (`logon_id`, `session_kind`, `source_port`, `transport_pid`, initiating PID, close time, source host metadata) and aligned process-first connection attribution with the new layer.
- Completed a realism cleanup sweep replacing remaining `hash()`-based derivation in critical generation paths with `_stable_seed(...)`.
- Added dedicated unit coverage in `tests/unit/test_world_model.py` and reran full verification with `uv run pytest -v --include-slow` (`1483 passed`).

---

## Phase 1: Core Generation (COMPLETE)

**Goal:** Prove the concept with basic functionality, simplified schema, 2-3 log formats, small datasets (<10K events).

### 1.1 Project Setup & Infrastructure
- [x] Initialize uv project with pyproject.toml
- [x] Set up src/evidenceforge/ package structure
- [x] Create tests/ directory structure (unit/, integration/, live/, fixtures/)
- [x] Set up pytest with coverage configuration
- [x] ~~Create .env.example with AWS_PROFILE, AWS_REGION placeholders~~ REMOVED (no Bedrock integration)
- [x] ~~Create config.example.yaml with documented parameters~~ REMOVED (no config.yaml needed)
- [x] Add LICENSE file (MIT)
- [x] Set up GitHub Actions for CI (unit + integration tests only)

### 1.2 Core Data Models (Pydantic)
- [x] ~~`models/config.py` - Config models (AWS, Bedrock, output, logging)~~ REMOVED
- [x] `models/scenario.py` - Simplified scenario schema (Phase 1 subset)
  - [x] Basic TimeWindow, Environment, User, System models
  - [x] Simple persona structure (no LLM expansion yet)
  - [x] Basic storyline structure
- [x] `models/state.py` - Runtime state dataclasses (ActiveSession, RunningProcess, OpenConnection)
- [x] Custom exception hierarchy (EvidenceForgeError, ValidationError, etc.)

### 1.3 Configuration & Utilities
- [x] ~~`utils/config.py` - Config loader with env var interpolation~~ REMOVED
- [x] `utils/logging.py` - Logging utilities (redact_secrets)
- [x] `utils/time.py` - Time parsing utilities (ISO 8601, duration strings)
- [x] `utils/files.py` - File I/O utilities, path validation

### 1.4 State Management
- [x] `generation/state_manager.py` - StateManager class
  - [x] Session creation and tracking (LogonID generation)
  - [x] Process creation and tracking (PID allocation per system)
  - [x] Connection tracking
  - [x] DNS cache
  - [x] Thread-safe reads, single-threaded writes
- [x] Test: Unique PID generation per system
- [x] Test: Session/process lifecycle

### 1.5 Format Definitions (2 formats)
- [x] `formats/format_def.py` - Pydantic models for format definitions
- [x] `formats/loader.py` - YAML format definition loader
- [x] `formats/validator.py` - JSON Logic validator integration
- [x] `formats/definitions/windows_event_security.yaml`
- [x] `formats/definitions/zeek_conn.yaml`
- [x] FLOAT field type for Zeek duration field
- [x] test_zeek_format_accuracy.py for real-world validation

### 1.6 Log Emitters (2 formats)
- [x] `generation/emitters/base.py` - LogEmitter ABC with buffering (10K events)
- [x] `generation/emitters/windows.py` - Windows Event Log emitter (XML)
- [x] `generation/emitters/zeek.py` - Zeek conn.log emitter (NDJSON)
- [x] `utils/ids.py` with generate_zeek_uid() for 18-character UIDs

### 1.7 Generation Engine
- [x] `generation/engine.py` - Main generation orchestrator
- [x] `generation/activity.py` - Activity execution logic
- [x] `generation/ground_truth.py` - Ground truth documentation generator
- [x] CLI entry point with Typer + Rich progress bars

### 1.8 Scenario Validation
- [x] `validation/schema.py` - Cross-reference validation
- [x] Pydantic model validation with clear error messages
- [x] 93 tests passing at Phase 1 completion

---

## Phase 2: Scalability (COMPLETE)

**Goal:** Handle real-world dataset sizes with parallel generation, 7 MVP formats, medium datasets (100K+ events).

### 2.1 Parallel Generation
- [x] Thread-safe StateManager with RLock
- [x] Emitter threading (one thread per log format)
- [x] Hour-level barriers for temporal consistency
- [x] Bounded queues with backpressure (50K events)

### 2.2 Additional Log Formats (5 new, 7 total)
- [x] eCAR (MITRE CAR-based EDR/XDR, NDJSON)
- [x] Syslog (Linux, RFC 5424/BSD format)
- [x] Bash history (per-user timestamped)
- [x] Snort/Suricata IDS alerts
- [x] Web access logs (Apache/Nginx combined)

### 2.3 Cross-Log Consistency
- [x] Windows Event IDs 4624, 4634, 4688, 4689
- [x] Zeek conn.log with consistent UIDs
- [x] eCAR PROCESS, FILE, FLOW, USER_SESSION
- [x] Syslog auth.info for SSH/PAM events

### 2.4 Persona-Based Temporal Distribution
- [x] Work hours parsing with ramp-up/ramp-down
- [x] Per-persona activity probability weights
- [x] Configurable work_hours string format

### 2.5 Network Visibility Modeling
- [x] NetworkSegment and NetworkSensor models
- [x] SPAN (all traffic) vs TAP (boundary only) placement
- [x] Directional sensors (inbound, outbound, bidirectional)
- [x] Format-aware emission (Zeek vs Snort per sensor)

### 2.6 Storyline Enhancements
- [x] Failed logon events (4625)
- [x] Account creation (4720)
- [x] Service installation (4697)
- [x] Log clearing (1102)
- [x] Supplementary event inference from command-line patterns

### 2.7 LLM Integration — OBSOLETE
- ~~Bedrock LLM client~~ → Replaced by Claude Code Skills architecture

### 2.8-2.9 Evaluation Framework (moved to Phase 4)

### 2.10 Multi-OS Support
- [x] OS detection from system OS string
- [x] Windows: Security Events + Sysmon + optional eCAR
- [x] Linux: syslog + bash_history + optional eCAR
- [x] OS-aware activity generation

**Phase 2 Milestone:** 7 formats in parallel, 100-user 8-hour scenarios in ~14 seconds. 526 tests passing.

---

## Phase 3: MVP Release (COMPLETE)

**Goal:** Ship skills for scenario creation, persona library, install command, and documentation.

### 3.1 Claude Code Skills + Install Command
- [x] `/eforge scenario` — Guided scenario creation with hybrid interview flow
- [x] `/eforge generate` — Generation workflow with pre-flight validation
- [x] `/eforge validate` — Schema and cross-reference validation
- [x] `eforge install-skills` CLI command (project + global scope)
- [x] Skills bundled as package data via importlib.resources + hatch force-include
- [x] 10-tactic MITRE ATT&CK kill chain template
- [x] ENVIRONMENT.md student context document generation

### 3.2 Pre-Built Persona Library
- [x] 15 personas: developer, executive, analyst, sysadmin, help_desk, hr, legal_counsel, marketing, sales, intern, receptionist, accountant, data_analyst, project_manager, security_analyst
- [x] Realistic work hours, activity patterns, risk profiles

### 3.3 Documentation
- [x] Scenario reference documentation (full YAML schema)
- [x] README with quick start and feature overview
- [x] Evidence formats reference
- [x] AGENTS.md coding conventions

---

## Phase 4: Data Quality Evaluation (COMPLETE)

**Goal:** Add `eforge eval` command scoring datasets across 5 quality dimensions with 23 sub-scores.

### 4.1 Report Framework & CLI
- [x] `evaluation/engine.py` — Orchestrator with progress callbacks
- [x] `evaluation/report.py` — Rich text + JSON report formatting
- [x] `evaluation/models.py` — QualityReport, DimensionScore, SubScore
- [x] `eforge eval` CLI command with Rich progress bars
- [x] 7 log parsers: XML, NDJSON, regex

### 4.2 Record-Level Fidelity (weight: 0.15)
- [x] Parsability, co-occurrence rules, population statistics (JSD)

### 4.3 Signal Integrity (weight: 0.20)
- [x] Event presence, indicator accuracy, pivot linkability, storyline temporal integrity

### 4.4 Cross-Source Consistency (weight: 0.20)
- [x] Source correctness, trace coverage, cross-format agreement

### 4.5 Temporal Realism (weight: 0.20)
- [x] Work-hour distribution, burstiness, causal ordering (YAML rule-based)

### 4.6 Noise Realism (weight: 0.25)
- [x] Volume adequacy, diversity, plausibility, statistical anomaly detection

---

## Phase 5: Data Realism Improvements (COMPLETE)

**Goal:** Fix generator-level tells to make data indistinguishable from real data at casual inspection.

### 5.1 Record Fidelity Quick Wins
- [x] Realistic SID generation (S-1-5-21-{domain}-{user_rid})
- [x] Logoff generation for baseline sessions
- [x] Varied Zeek conn_state/history strings
- [x] Expanded process template pools (OS-aware)

### 5.2 Failed Logons & Process Termination
- [x] Background failed logon noise (wrong password, expired account, lockout)
- [x] Process termination events (4689) matching 4688 lifecycle
- [x] eCAR PROCESS/TERMINATE events

### 5.3 Protocol & Destination Diversity
- [x] UDP traffic (DNS, NTP, SNMP, Syslog)
- [x] ICMP traffic (echo request/reply, unreachable)
- [x] 50+ destination IP pool with CDN/cloud diversity
- [x] Reverse DNS patterns per cloud provider

### 5.4 System Traffic Generation
- [x] Kerberos (port 88) to Domain Controllers
- [x] LDAP (port 389) to Domain Controllers
- [x] Database traffic (scenario-driven port/service detection)
- [x] NTP synchronization, SSH keepalive, ICMP health checks

### 5.5 Work-Hour Realism & Timing
- [x] Activity clustering (sub-second intra-cluster, non-uniform gaps)
- [x] Per-persona cluster templates
- [x] Work-hour ramp-up/ramp-down (not step function)
- [x] Human burstiness (CV > 1.0)

---

## Phase 6: Expert-Identified Realism Fixes (IN PROGRESS)

**Goal:** Address blind expert panel findings. 5 improvement loops completed, 60 resolved.

### 6.0 Pre-existing Fixes
- [x] LogonType diversity (Types 2,3,4,5,7,8,9,10,11)
- [x] PID multiples of 4 (Windows) / sequential (Linux)
- [x] UDP/TCP history separation
- [x] NXDOMAIN responses (~20% of DNS lookups)
- [x] Syslog volume and diversity (12-80 events/hr, 10 programs)
- [x] SYSTEM domain (NT AUTHORITY)
- [x] explorer.exe in process tree (winlogon → userinit → explorer)

### 6.1 P0: Critical Fixes
- [x] DNS query type semantics (AAAA→IPv6, PTR→in-addr.arpa, SRV for AD)
- [x] Realistic process trees with depth (_select_parent_pid)
- [x] Duplicate fields in 4624 XML template
- [x] Kerberos/LDAP/DB traffic in Zeek
- [x] Zeek UID correlation across all log types

### 6.2 P1: Major Fixes
- [x] Missing Windows Event IDs (4768/4769/4770/4771/4776, 4697/4698-4701, 4720-4738, 5156, 1102)
- [x] Sysmon Event 1 (process creation) and Event 8 (remote thread injection)
- [x] HTTP proxy log emitter (Squid/PAC3 format)
- [x] Zeek HTTP/SSL/files/x509 log emitters (13 log types total)

### 6.3-6.4 P2/P3: Moderate and Minor Fixes
- [x] Zeek DNS fan-out from connection events
- [x] DHCP lease events
- [x] NTP synchronization logs
- [x] Weird.log and packet_filter.log
- [x] Reporter.log and PE analysis logs

### 6.5 Improvement Loop 1 (2026-03-18)
- [x] Work-hour timezone conversion fix
- [x] Failed logon target_username fix
- [x] Proxy log emitter improvements
- [x] 16 new issues identified, multiple resolved

### 6.6 Phase 7 Eval Expert Panel (2026-03-19)
- [x] Multiple expert-identified issues resolved through canonical event model

### 6.7 Improvement Loop 2 (2026-03-20, arch-firm-ssh-bruteforce)
- [x] 11 new issues identified, evaluation score 75/100

### 6.8 Improvement Loop 3 (2026-03-20, healthcare-supply-chain)
- [x] Evaluation score improved to 78/100

### 6.9-6.10 Improvement Loops 4-5 (2026-03-23, healthcare-supply-chain)
- [x] 4-expert panel evaluations, score improved to 80/100
- ~30 remaining issues tracked in TODO.md

---

## Phase 7: Canonical Event Model (COMPLETE)

**Goal:** Replace manual per-emitter coordination with SecurityEvent intermediate representation.

### 7.1 Foundation
- [x] SecurityEvent and RawLogEntry dataclasses
- [x] 8+ composable context dataclasses (Host, Auth, Process, Network, DNS, File, Registry, IDS)
- [x] EventDispatcher with NetworkVisibilityEngine integration
- [x] StateManager.apply() for event-driven state changes
- [x] can_handle()/emit()/emit_raw() on LogEmitter base class

### 7.2 Activity Type Migration
- [x] generate_logon() — Windows + syslog + eCAR
- [x] generate_logoff() — Windows + syslog + eCAR
- [x] generate_failed_logon() — Windows + syslog + eCAR
- [x] generate_process() — Windows + eCAR
- [x] generate_process_termination() — Windows + eCAR
- [x] generate_system_process() — Windows + syslog + eCAR
- [x] generate_connection() — Zeek conn
- [x] generate_bash_command() — bash_history
- [x] generate_machine_account_logon() — Windows
- [x] generate_kerberos_tgt() — Windows (4768)
- [x] generate_kerberos_service_ticket() — Windows (4769)
- [x] generate_ntlm_validation() — Windows (4776)

### 7.3 Cleanup
- [x] Removed orphaned eCAR helpers
- [x] Converted remaining helpers to dispatch_raw()
- [x] Removed ActivityGenerator.emitters dict (all via dispatcher)

### 7.4 Remaining Emissions
- [x] Migrated DNS lookups to dispatch_raw
- [x] Migrated engine.py system traffic to dispatch_raw
- [x] Final eval: 82.3 → 83.7, expert panel 36 → 30 tells

**Phase 7 Milestone:** All event emission through EventDispatcher. 12 activity types use canonical dispatch; diversity helpers and system traffic use dispatch_raw. 761+ tests, zero regressions.

---

## Phase 8: Cross-Source Correlation (PLANNED)

Planned but not yet started. See TODO.md for details on eCAR FLOW migration, FILE/REGISTRY/MODULE migration, syslog system message migration, and typed event declarations.

### 8.4 Typed Event Declarations (COMPLETE)
- [x] Per-event-type Pydantic models for storyline events
- [x] `events` list field on storyline entries
- [x] `supplementary` field (auto/none)
- [x] Load-time validation via `eforge validate`
- [x] Existing scenarios migrated
- [x] Keyword matcher removed
