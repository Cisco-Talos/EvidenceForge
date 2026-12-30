# EvidenceForge Architecture

## Trust Boundary

EvidenceForge validates authored scenarios, composed packs, project configuration, payloads, and
other external data before those values enter generation. Once validated and converted into exact
engine-owned models, internal generation objects are trusted. The generator preserves ownership,
version, lifecycle, RNG-drift, atomic commit, rollback, and recovery checks, but it does not attempt
to defend against arbitrary Python code already executing inside the EvidenceForge process.

This is not a supported public Python API boundary. In-process code can monkeypatch validators,
invoke `object.__setattr__`, or otherwise rewrite interpreter state, so recursive graph validation
and cryptographic authentication between engine-owned objects do not provide a meaningful security
boundary. Internal plans therefore use constant-time owner and lifecycle fences; validation and
copy isolation remain at external input boundaries.

## Scenario compilation and authoritative inputs

Authored Scenario 1.0 and Scenario 2.0 documents compile into a frozen per-run input containing the
canonical `Scenario`, effective data configuration, embedded YAML assets, pack identities/digests,
and portable provenance. Scenario 2.0 may remain monolithic or explicitly compose whole industry
packs or one organization pack. Pack-safe public catalogs are adapted into internal configuration;
project-only and engine-owned families remain separate.

Generation runs inside the compiled configuration scope. Raw and derived legacy caches are cleared
and restored under a compatibility lock so sequential and concurrent runs cannot observe another
run's overlays. Successful bundles contain a generated `RESOLVED_SCENARIO.yaml` and a
`GENERATION_MANIFEST.json` written last. Resolved loading bypasses includes, repositories, project
discovery, installed YAML reads, and ambient caches. Pack/include traversal, duplicate YAML keys,
symlink following, unbounded composition, executable hooks, policy overrides, and pack-granted OOB
authorization are rejected at the compilation boundary.

See [Scenario 2.0 and composable packs](reference/SCENARIO_PACKS.md) for the public contract.

This document explains how EvidenceForge works — first at a high level for users, then in detail for contributors who want to extend it.

## Part 1: How It Works

### Two-Phase Hybrid Architecture

EvidenceForge uses a two-phase approach that combines LLM flexibility with deterministic reliability:

```
Phase 1: Scenario Creation (LLM-Assisted)
+--------------------------------------------------+
|  Claude Code Skills guide interactive authoring   |
|  - Research TTPs via MITRE ATT&CK                |
|  - Interview user about environment & attack      |
|  - Output: validated YAML scenario file           |
+--------------------------------------------------+
                     |
                     v
Phase 2: Log Generation (Deterministic)
+--------------------------------------------------+
|  eforge CLI executes the scenario plan            |
|  - No LLM calls, no API costs                    |
|  - Reproducible output (seeded RNG)              |
|  - Output: correlated multi-format log files      |
+--------------------------------------------------+
```

This separation means scenario creation benefits from LLM reasoning about attack techniques, while generation is fast, cheap, and reproducible.

### Generation Pipeline

```
┌─ Scenario YAML ──────────────────────────────────┐
│  Environment (users, systems, network topology)   │
│  Personas (behavioral patterns per user role)     │
│  Storyline (typed attack event declarations)      │
│  Output spec (which formats, where to write)      │
└──────────────────────┬────────────────────────────┘
                       │
                ┌──────▼──────────┐
                │   Validation    │
                │  Pydantic schema│
                │  Cross-refs     │
                │  Network topo   │
                └──────┬──────────┘
                       │
          ┌────────────▼────────────────┐
          │     GenerationEngine        │
          │  Hour-by-hour time loop     │
          │  Hawkes timing (user)       │
          │  Periodic timing (system)   │
          │  Day-of-week variation      │
          │  Storyline typing cadence   │
          └────────────┬────────────────┘
                       │
          ┌────────────▼────────────────┐
          │ WorldModel / WorldPlanner   │
          │  Compile host/user intent   │
          │  Resolve roles + services   │
          │  Pick session semantics     │
          │  Preallocate session state  │
          └────────────┬────────────────┘
                       │
          ┌────────────▼────────────────┐
          │     Action Bundles          │
          │  Real activities produce    │
          │  coordinated evidence       │
          │  (SSH, proxy, RDP, scans)   │
          └────────────┬────────────────┘
                       │
          ┌────────────▼────────────────┐
          │    ActivityGenerator         │
          │  Emits evidence against     │
          │  planner-owned state and    │
          │  builds canonical occurrences      │
          │  with composable contexts   │
          │                              │
          │  CausalExpansionEngine       │
          │  auto-emits prerequisites   │
          │  (DNS, Kerberos, audit, etc)│
          └────────────┬────────────────┘
                       │
          ┌────────────▼────────────────┐
          │     EventDispatcher         │
          │  1. StateManager.apply()    │
          │  2. Route to emitters       │
          │     (format + visibility)   │
          └────────┬───────┬────────────┘
                   │       │
    ┌──────────────┘       └──────────────┐
    │                                     │
┌───▼────────┐  ┌──────────┐  ┌──────────▼──┐
│  Windows   │  │   Zeek   │  │   eCAR /    │
│  Events    │  │   Logs   │  │   Syslog /  │
│  (XML)     │  │  (NDJSON)│  │   Others    │
└────────────┘  └──────────┘  └─────────────┘
```

### Consistency by Construction

The architectural principle is that **two emitters cannot disagree about shared fields because
there is only one source of truth.** Producers populate a private `OccurrenceBuilder`; the
dispatcher validates and seals it into a frozen `CanonicalOccurrence` before state, observation,
or projection can consume it.

A `CanonicalOccurrence` object carries all the data for one logical evidence-producing
occurrence. Multiple contexts on that event describe facets of the same occurrence
when those facts must agree across sources. For example, a process-created
occurrence can carry `AuthContext`, `ProcessContext`, and `EventIdentityPlan` so Windows,
Sysmon, and endpoint telemetry render the same PID, LogonID, parent, image, and
actor identity.

Multi-phase activities are modeled one level higher, as action bundles. An action
bundle represents a real-world activity that can produce several coordinated canonical
occurrences. For example, an SSH session may produce transport connection
evidence, SSH auth syslog messages, endpoint `USER_SESSION` login/logout rows,
sshd/bash process evidence, bash history commands, and close/teardown evidence.
An email delivery similarly routes through the email action bundle, which owns
message identity, SMTP hop sequence, route-aware `Received` headers, artifacts,
and TLS visibility while delegating DNS and TCP evidence to the existing DNS and
network-connection bundles. The bundle owns lifecycle, timing constraints,
observation intent, and durable anchors across those events; each
`CanonicalOccurrence` remains the canonical evidence unit dispatched to state and
emitters.

Bundle contracts compose only through canonical semantic layers. A higher-level
bundle may call a lower-level bundle or generator entrypoint when that lower
layer owns a sub-occurrence; for example, an SSH session delegates its TCP/22
transport occurrence to the network-connection contract, and browser sessions
delegate request transport to network/proxy/DNS/file-transfer contracts. Rendered
artifacts do not cascade. A Zeek `conn.log` row, eCAR FLOW row, syslog line, or
Windows XML event can be validated against sibling evidence, but it must not
trigger generation of that sibling evidence; the sibling must come from a
canonical event, context, or upstream bundle.

`CanonicalOccurrence.timestamp` is canonical world time. Source-native timestamps are
planned separately by `SourceTimingPlanner`
(`src/evidenceforge/generation/source_timing.py`) and stored on
`CanonicalOccurrence.source_timing` during dispatch. Migrated emitters ask the planner
for a source time with explicit bounds instead of adding independent jitter
locally. Causally related rows are constrained (`A < B` within one source
stream), equal canonical timestamps are ordered only when a relationship requires
it, and independent events may still share source timestamps. Across different
source families there is no global total order; each source is responsible for
preserving its own causal order with stable, explainable offsets.

Endpoint source timing includes host-clock profiles from
`config/activity/timing_profiles.yaml`. Windows Security, Sysmon, and
host-resident eCAR on a Windows host share that host's offset/drift; Linux
syslog, bash history, and host-resident eCAR on a Linux host share the Linux
host clock. eCAR does not have a separate default clock domain because the agent
is modeled as running on the endpoint. Network, proxy, firewall, and IDS sensors
remain independent appliance clocks with their own observation profiles.

`IdentityDirectory` (`src/evidenceforge/generation/identity.py`) is built during
engine setup before baseline/storyline execution. It treats scenario `users` as
logical people and resolves separate Windows and Linux platform accounts for
them. Windows accounts may be domain-backed or host-local with SIDs and SAM
names; Linux accounts may be directory-backed or host-local with UIDs, GIDs,
home directories, and shells. The legacy `sid_registry` is now a compatibility
view of this directory for older Windows callers while generation code migrates
toward directory lookups.

`ObservationPolicy` (`src/evidenceforge/events/observation.py`) is the
source-coverage contract. It applies named `observation_profile`s after
canonical state is updated and before a matching emitter renders. Profiles may
drop or delay source evidence, but decisions are coherent within source-local
lifecycle groups: endpoint process create/dependent/terminate rows for one
process, logon/logoff rows for one session, and network/protocol companions for
one Zeek UID/tuple share one source-local observation decision. This models
partial collection without leaving a single source with impossible orphaned
process, session, or flow fragments. The default `complete` profile preserves
full coverage; non-default profiles make observation status visible through
`OBSERVATION_MANIFEST.json` and the ground-truth source evidence table.

The temporal constraint graph
(`src/evidenceforge/generation/timing/constraint_graph.py`) is the internal
foundation for multi-event timing. It resolves preferred timestamps, hard
not-before/not-after bounds, lifecycle windows, and directed "after this evidence
by at least this gap" relationships deterministically. `SourceTimingPlanner`
already uses this graph for paired source rows and "source after source" timing;
future action bundles should use it when one activity produces dependent canonical
occurrences whose source-native observations must not invert.

```
          ActionBundle / ActivityGenerator
                   │
                   ▼
          private OccurrenceBuilder
                   │ validate + seal
                   ▼
        ┌─── CanonicalOccurrence ───┐
        │ timestamp: 09:15:23 │
        │ src_host: LNX-001   │
        │ auth:               │
        │   user: john.doe    │
        │   logon_id: 0x4A2B  │
        │ syslog:             │
        │   app: sshd         │
        │   msg: Accepted ... │
        └─────────┬───────────┘
                  │
      ┌───────────┼───────────┐
      ▼           ▼           ▼
  Syslog      eCAR        Zeek
  sshd msg   LOGIN       conn.log
  (from       (from       (from
  syslog)     auth)       network)
```

### Network Visibility Modeling

EvidenceForge models where network sensors and firewall observation/control
points are placed and what traffic they can observe:

- **SPAN ports** see all traffic in their monitored segments (including intra-segment)
- **TAP sensors** only see traffic crossing segment boundaries
- **Direction** controls whether a sensor sees inbound, outbound, or both

When a network connection event is dispatched, the NetworkVisibilityEngine
determines which sensors can observe it based on the source/destination IPs and
sensor placement. Only sensors with visibility produce Zeek, IDS, or firewall
log entries for that connection. A topology may omit sensors entirely; canonical
connection activity, endpoint evidence, proxy logs, and application logs still
model the activity, but no sensor-backed network logs are written.

**Network Address Translation:** When firewall sensors have `nat_rules`, the dispatcher computes
NAT translations for permitted cross-boundary connections. `NatContext` owns the translation and
the finalized network transaction owns the canonical tuple. `NetworkObservationPlanner` combines
those facts with sensor topology and freezes one `NetworkSensorObservation` tuple/locality view per
sensor. The ASA emitter renders both real and mapped addresses (305011/305012 plus parenthesized
addresses in Built messages); Zeek and IDS emitters consume the frozen sensor views, so inside
sensors see real addresses while outside sensors see translated addresses. No mutable per-emitter
NAT swap map is retained on the event.

---

## Part 2: Internals (For Contributors)

### Canonical Occurrence Model

`src/evidenceforge/events/base.py` defines a private mutable `OccurrenceBuilder` construction
surface and the frozen `CanonicalOccurrence` publication boundary:

```
CanonicalOccurrence
├── timestamp: datetime (UTC)
├── event_type: EventKind (closed internal enum)
├── src_host: HostContext (originating system — hostname, IP, OS, domain, FQDN)
├── dst_host: HostContext (target system — hostname, IP, OS, domain, FQDN)
├── auth: AuthContext (logon_id, logon_type, SID, failure codes)
├── process: ProcessContext (pid, parent_pid, image, command_line, start_time)
├── remote_thread: RemoteThreadContext (target_pid, new_thread_id, start_address)
├── network: NetworkTransactionPlan (src/dst IP/port, protocol, zeek_uid, bytes)
├── dns: DnsContext (query, type, response, TTL)
├── file: FileContext (path, hash, operation)
├── registry: RegistryContext (key, value, operation)
├── ids_alerts: tuple[IdsAlertPlan, ...] (structured, validated IDS attachments)
├── syslog: SyslogContext (app_name, message, pid, facility, severity)
├── weird: WeirdContext (name, notice, peer, source)
├── kerberos: KerberosContext (ticket_type, service, encryption)
├── shell: ShellContext (command)
├── protocol: ProtocolTransactionPlan
│   └── TLS, HTTP, X.509 chain, OCSP, proxy, PE, and file-transfer subplans
├── ... (typed semantic context fields plus immutable plans)
├── identity_plan: EventIdentityPlan (typed object/actor/session/process identity)
├── occurrence_key: SemanticOccurrenceKey (required action-relative identity)
├── contract_seal: ShadowSealResult (immutable dispatch-admission snapshot)
├── source_timing: SourceTimingPlan (planned source-native timestamps)
└── _sensor_hostnames_by_format: dict (network visibility metadata)
```

Contexts and plans use slotted dataclasses for compact storage. Published shared-truth plans are
frozen; construction-only drafts remain private to their planner or builder.

**Key design decisions:**
- Host context uses a dual `src_host`/`dst_host` model — `src_host` is the system that originates or performs the action; `dst_host` is the target or receiver. For single-host events only one is set; for network events both may be set when both endpoints are known
- Contexts are composable — a logon event has Host + Auth + Syslog contexts; a process event has Host + Process + Syslog contexts
- Contexts describe facets of one occurrence. They must not be used to pack a
  whole multi-phase activity into one event. If connection, auth, session open,
  process creation, command execution, and session close are distinct occurrences,
  coordinate them with an action bundle and emit distinct canonical occurrences.
- Only `OccurrenceBuilder` is mutable. `dispatch_builder()` completes identity/lifecycle planning,
  derives the semantic occurrence key, validates legal context combinations, seals a deep
  snapshot, and then calls the sealed-only `dispatch()` path.
- The syslog emitter renders from SyslogContext (app_name, message, pid, facility, severity). All syslog message construction is done by ActivityGenerator, not the emitter.
- `RawProjectionRequest` serves the explicit user-facing `raw` event type. It is routed directly
  to one source projector and remains outside canonical cross-source consistency guarantees.

`src/evidenceforge/events/contracts.py` defines the closed `EventKind`, `ContextKind`, and
`FormatKind` domains plus one `EventKindContract` per currently produced canonical kind. The
dispatcher captures an immutable `CanonicalOccurrenceSnapshot` during contract validation and
enforces missing/forbidden context and identity rules before deriving semantic occurrence
identity, applying state, or routing to observation and projection. `shadow_seal()` is the
table-driven validator used by inventory, tests, and the seal boundary. The user-facing `raw`
path remains outside the registry and outside
cross-source consistency guarantees. The unreachable emitter aliases `module_load` and
`special_privileges` were removed; the canonical image-load kind is `image_load`, while Windows
Event 4672 is a source-native fan-out of its owning elevated logon rather than a second canonical
occurrence.

`ActionAnchor.action_id` and `SemanticOccurrenceKey` provide stable action-relative identity.
Instance keys use domain identities such as a connection, transfer, or authentication-attempt
key; positional ordinals are reserved for otherwise indistinguishable peer repetitions and never
depend on global dispatch order.

Internal occurrence identity is deliberately namespaced away from source-native identifiers.
`occurrence_id` is for action/ground-truth/observation reconciliation; it never replaces Windows
`EventID` or `EventRecordID`, Zeek UID/FUID, eCAR record/object UUIDs, Snort GID/SID, syslog
sequence fields, or another external schema field. Projectors may use private occurrence metadata
to make source-native allocation deterministic, but they must render the source's own morphology
and must never expose the internal identifier verbatim.

Network application truth is one `ProtocolTransactionPlan` aggregate composed from focused frozen
subplans for TLS, HTTP, certificate presentation/X.509, OCSP, proxy, PE, and transferred files.
This is one aggregate per canonical network occurrence, not one plan per rendered log row: it
keeps shared references together while avoiding a universal optional-field bag.

`AuthoredIntentLedger` (`src/evidenceforge/generation/intent_ledger.py`) is captured from the
validated scenario before planning. It remains independent from generated occurrence and
observation data. `IntentExecutionLedger` records planner acknowledgement, stable action and
occurrence identities, and intent-scoped source-observation outcomes
at the dispatcher boundary. `GROUND_TRUTH.json` projects one reconciliation row for every authored
typed storyline or red-herring specification, including rows that failed to plan or produced no
event dictionary. Ground-truth schemas v4/v5 add a disk-backed canonical occurrence journal and the streamed,
manifest-bound `GROUND_TRUTH_EVENTS.jsonl`. Authored summaries, source-instance observation reasons,
DNS returned-answer/actual-use relationships, and deterministic outcomes project from committed
facts. Schema v5/stream v2 additionally records complete source expectations and independently
verifies them in the equally action-weighted Ground Truth Agreement pillar (95% minimum).
All five schema-v5 pillars have equal 20% weight. Schema-v3/v4 evaluation retains its legacy weighting. See [the ground-truth contract](reference/ground-truth.md).

Process source contracts retain immutable execution transitions and independently verifiable
readiness anchors from finalized source projections. Evaluation resolves exact host/source
ownership and source clocks before matching; mutable image/command/credential facts are
separate from occurrence identity. UDP accounting and scan enforcement belong to canonical
network planning, so renderers do not repair shared accounting or infer policy from a
closed port. Semantic verification policy remains package-owned when evaluating captured
generation configurations.

### V2 Foundation Ownership and Scale

Scenario 2.0 separates authored controls from engine-owned runtime truth. The current migration is
incremental: a path becomes strict only after its callers use the canonical owner, while shadow
diagnostics continue to expose parity defects on compatibility paths.

| Runtime truth | Current owner | Boundary |
|---|---|---|
| Required/optional/external action consequences | `ExecutionEffectPlan` on migrated bundles | Allocation-free preflight, exact occurrence/sibling reconciliation, compact intent outcome |
| Process/session holds, leases, transitions, and close barriers | `LifecycleRegistry` on migrated paths | Append-only logical lifecycle and exact indexed queries; emitters receive frozen identity |
| Materialized live compatibility state and established ID allocation | `StateManager` | Compatibility projection for unmigrated paths, not an emitter repair source or second logical registry |
| Host application/service/task/module placement and release/content identity | `HostDeployment` and `DeploymentContentRegistry` | Immutable host compilation, path-independent release identity, exact path binding, no payload bytes |
| Source deployment and capability policy | `CompiledCollectionDeployment` | Immutable exact source instances and capability bitsets; ephemeral projection envelopes |
| Persistent application transports and operations | `ApplicationChannelRegistry` plus protocol managers | Exact affinity/owner/binding indexes, immutable budgets, paged expiry |
| Source clocks and migrated duration/latency sampling | `TimingRuntime` | Canonical timestamps remain immutable; finalized source timing is frozen before rendering |

`ExecutionEffectPlan` is internal. Scenario authors continue to declare typed events; they never
author effect nodes, lifecycle handles, leases, closure tickets, channel IDs, or content IDs. For a
migrated bundle, preflight runs before PID, port, lifecycle, or StateManager allocation. Required
nodes must become exact canonical occurrences, link to an explicit sibling/lifecycle identity, or
fail with an actionable reason. Compact intent outcomes are retained instead of a duration-wide
execution DAG.

Binary release identity is independent of host, principal, and install path. A software
installation places a release on a host/principal; module release, installed-software inventory,
local artifact version, canonical file content, and source-native FUID remain separate identities.
The dispatcher attaches resolved release/hash metadata to canonical process context before sealing,
and Sysmon renders that frozen identity without a registry lookup.

Collection projection runs in a fixed order: determine canonical targets, require an exact deployed
source and capability bits, apply topology visibility, apply coherent missingness, finalize source
timing/batching, then render. Projection envelopes are occurrence-local. The observation manifest
retains aggregate diagnostics and, when applicable, the compiled source-deployment digest rather
than every projection decision.

The foundation indexes build on `CompactIndexedStore`, `SegmentedTemporalIndex`, and
`ReferenceLeaseIndex`. Exact identity is amortized O(1), equality lookup is O(1 + returned rows),
temporal lookup is O(log n + returned rows), and expiry/compaction is paged. Hot operations may not
scan `values()`, sort an entire registry, rebuild a reverse index, or materialize an unbounded
result. Lazy indexes keep small scenarios cheap; explicit retention horizons and leases make
long-running retained counts plateau. Stable partition ownership and canonical commit ordering keep
results independent of worker scheduling and hash seed.

### Action Bundles

Action bundles sit between world/storyline/baseline intent and canonical
occurrence dispatch:

```
intent -> action bundle -> lifecycle/timing/observation -> canonical occurrences -> dispatcher/state/emitters
```

The source of intent can be a storyline event, background/persona scheduler,
red-herring generator, or scanner/noise generator. The evidence construction path
should still be shared. A storyline SSH session, baseline SSH admin session, and
suspicious-but-benign SSH red herring should use the same SSH action-bundle
semantics instead of hand-rolling separate timing, session, syslog, endpoint, and
Zeek behavior.

SSH bundle callers may supply different intent sources, such as typed storyline
events, baseline remote-admin noise, or storyline `scp` transfers to modeled
Linux receivers. The bundle keeps an intent anchor for durable narrative
references and a resolved execution anchor after source-port reservation, so two
otherwise identical SSH sessions do not collapse when the network tuple differs.
The bundle owns SSH auth/session/PAM/logind ordering, shell readiness, and
session close intent, but the TCP/22 transport occurrence is delegated to the
canonical `NetworkConnectionActionBundle` through `generate_connection()`. The
network contract owns tuple allocation, Zeek UID, packet/byte accounting,
visibility, endpoint flow rendering, and transport close time; SSH constrains
its session evidence against that transport lifecycle instead of rendering Zeek
connection evidence from the `ssh_session` event. Source-native PAM close
evidence stays compatible with the transport close while retaining small
source-local timing texture, so host close rows are not bit-identical to Zeek
connection close rows unless a source contract requires exact equality.
Transfer-specific receiver artifacts, such as the target-side file create for
`scp`, are emitted after bundle-owned SSH auth/session timing rather than
duplicating SSH auth or transport timing locally.
The legacy Linux remote-interactive logon compatibility path also delegates to
the SSH bundle when the source is remote. It returns the allocated session ID,
but does not render a separate generic `logon` event; endpoint session evidence
comes from the bundle-owned `ssh_session` occurrence so eCAR/EDR cannot observe
two logins for one SSH transport. eCAR/EDR keeps a same-source ordering contract
for modeled SSH: the matching inbound `FLOW` transport row renders before the
SSH `USER_SESSION/LOGIN` row for the same source tuple. Endpoint FLOW rendering
also treats outbound SSH client-process visibility as optional when preserving
it would delay the transport observation past remote authentication. The SSH
auth graph accounts for both the resolved network-sensor transport timestamp and
the canonical connection event's eCAR/EDR source-latency window before placing
syslog authentication rows.
Application-channel watermarks may retire an SSH sidecar, but they transfer only an
authenticated terminal-channel proof into the exact SSH close continuation. The proof is
registry-keyed and remains verifiable after the compact closed-channel tombstone expires.
Watermark advancement never renders endpoint process termination, PAM/logind close, or
`USER_SESSION/LOGOUT` evidence; the installed SSH lifecycle continuation remains the sole
renderer, and failed proof adoption is retained for bounded retry before another manager page.

RDP bundle callers supply one remote interactive Windows session intent. The
`RdpSessionActionBundle` materializes source-side `mstsc.exe` when a modeled
source host is available, emits the TCP/3389 transport through canonical
connection generation, and emits the target Type 10 logon after source-visible
transport evidence. The bundle keeps source port, target session metadata,
transport PID, network close time, and source-ready timing aligned so storyline,
world-planner, and baseline RDP paths do not independently invent partial RDP
evidence. When the source host is modeled, the bundle also extends the source
`mstsc.exe` process and owning interactive session through the canonical
transport close so source endpoint telemetry cannot terminate before the visible
RDP flow. Successful RDP sessions request an `SF` transport with response-bearing
byte/packet accounting and then use the resolved network interval as the floor
and ceiling for target authentication timing. Compatibility calls that request a
Windows Type 10 logon without a real remote source are treated as local
interactive logons rather than inventing self-sourced RDP evidence.
Endpoint FLOW rendering keeps RDP transport observations near the connection
open, dropping late process identity when necessary instead of moving FLOW rows
past target authentication.
If source publication raises after the canonical RDP network/application commit, recovery uses
the retained full materialization graph: transport result, authenticated RDP application receipt,
and durable identity capture. Recovery installs the exact close continuation without
redispatching source rows. A reservation is cancelled only after non-commit is proven; an
indeterminate recovery retains the reservation and reports the recovery failure.

Windows remote-admin callers supply explicit credential use or service-install
intent. `ExplicitCredentialUseActionBundle` owns source-host 4648 evidence:
subject-session selection, caller-process materialization or validation, source
endpoint semantics, and source-visible ordering after the caller process.
`WindowsServiceInstallActionBundle` owns service-control/service-install
evidence: companion SMB/RPC transport, dropped service-binary file creation when
applicable, and the target 4697/service context. Tool-specific storyline choices
such as `runas`, `PsExec`, `wmic`, and `schtasks` remain intent inputs rather
than separate evidence-generation paths.

Explicit forward proxy callers likewise supply one logical client-to-origin HTTP
or HTTPS request, and `ProxyTransactionActionBundle` expands it into the
source-native evidence that real sensors would see: client-to-proxy connection
and proxy access rows, optional CONNECT tunnel setup/reuse, terminal deny or
cache-hit behavior, proxy-origin DNS, and proxy-to-origin egress. The bundle owns
the timing constraint that origin-side activity cannot become visible before the
client-side proxy request would be source-visible. Proxy route selection and
format-specific rendering stay outside the bundle.

Network-connection callers supply one logical connection occurrence, and
`NetworkConnectionActionBundle` owns the internal boundary around tuple identity,
source/destination host semantics, source-port allocation, hostname/DNS/TLS/HTTP
and file metadata, proxy/firewall/IDS/EDR flow correlation, packet accounting,
visibility handoff, Zeek UID/state identity, source endpoint process ownership,
and Windows WFP companions. Higher-level bundles call the internal
`generate_connection()` adapter. Connection truth is routed through this shared bundle boundary
before becoming one `CanonicalOccurrence` plus any source-native companion evidence. Endpoint FLOW
timestamps are bounded by the canonical source-visible connection interval that
is stored in state after Zeek/source observation jitter is resolved. When a very
short connection cannot also satisfy source-visible process-create ordering, the
eCAR renderer drops process actor identity for that FLOW row instead of moving
endpoint telemetry after the network close. SSH and RDP authentication bundles
anchor successful session evidence to this resolved transport interval rather
than to the original intent timestamp. SSH inbound FLOW rows are treated as
transport observations: they must remain before the corresponding endpoint
`USER_SESSION` login even when destination-side `sshd` process identity would be
visible later, so the renderer omits listener PID/principal rather than delaying
the FLOW behind the session.

NTP is a protocol parser fan-out from the same network-connection contract.
When `NtpContext` is attached, the matching UDP/123 `conn.log` row must be
response-bearing (`SF`/`Dd` with responder bytes and packets), because Zeek
`ntp.log` mode 4 rows contain server response timing fields. Baseline NTP
traffic uses a stable per-client/server poll schedule with small observation
texture rather than one exact hourly event per host; the NTP association owns
version and poll stability, while the responding server owns stratum, ref-id,
precision, root delay, and root dispersion.

DHCP callers supply one acquisition or renewal transaction, and
`DhcpLeaseActionBundle` owns lease identity, MAC/IP/server/domain metadata, Zeek
DHCP plus connection fan-out, link-local visibility semantics, and Linux
`dhclient` syslog companion ordering. Baseline warm-up leases, periodic renewal,
and typed storyline `dhcp_lease` events share this path so setup state and
visible lease evidence do not diverge.

DNS prerequisite callers supply one resolver lookup intent, and
`DnsLookupActionBundle` owns resolver selection, DNS cache behavior,
query/answer semantics, TTL observations, Zeek DNS plus UDP/53 connection
fan-out, Sysmon DNS visibility, AD SRV discovery companions, and low-volume
resolver companion questions. Storyline DNS-family events remain narrative
events, while connection prerequisites use this shared lookup path so DNS
answers, connection destinations, TLS SNI, and proxy hostnames stay aligned.

Browser-session callers supply one browser visit intent, and
`BrowserSessionActionBundle` expands it into page-load and subresource requests
with grouped TCP flow accounting, HTTP transaction depths, referrer chains,
static-asset cache suppression, response MIME/status metadata, and per-request
timing. The bundle emits each request through canonical connection generation, so
the same browser-session path works for direct network evidence and for hosts
whose traffic is handed to `ProxyTransactionActionBundle` by explicit proxy
routing. The parent plaintext HTTP transaction carries flow-level transaction
counts and aggregate body-byte budgets so same-flow subresources reuse one Zeek
UID and render later `trans_depth` values instead of being collapsed into
independent single-request flows. Tool-like HTTP requests and raw storyline HTTP
events remain single canonical events unless they are intentionally modeled as
browser sessions.

Scanner/probe callers supply one scan/probe intent, and scanner action bundles
expand it into the relevant probe requests while preserving the canonical
network-connection boundary. `PortScanActionBundle` owns typed storyline
port-scan target fan-out, scan timing, open/closed service profiles, firewall
denial contexts, and ground-truth summaries. `WebScanActionBundle` owns typed
storyline web-scanner path selection, request timing, scanner user-agent
rendering, referrer rules, HTTP status/body metadata, IDS alert selection, and
Zeek/web-access correlation. `ScheduledScanOverlapActionBundle` covers
suspicious-but-benign scanner noise, and `NmapCommandProbeActionBundle` covers
network probes caused by modeled nmap processes.

IDS alert callers may supply multiple data-driven signatures, and
`IdsAlertActionBundle` builds canonical alert contexts attached to network
evidence. The bundle owns `(gid, sid, rev)` identity,
message/classification/priority normalization, and optional signature-owned DNS
payload construction for DNS alerts. Typed transport owners (`connection`,
`beacon`, SSH/RDP sessions, authored DHCP transactions, scans, and DNS activity)
carry attachments only on their owned physical canonical connections. Automatic
DHCP renewals and DNS-tunnel cover traffic do not inherit authored assertions;
web-scan automatic alerts coexist with authored attachments, with authored
contexts winning duplicate `(gid, sid)` identities. Explicit proxy-capable
attachments follow each existing physical proxy leg. A network tuple alone is
never sufficient to create an alert, and the current IDS model performs no
decryption. The Snort emitter first consumes frozen sensor visibility, clock, and
NAT/PAT projections, then stores candidates in a bounded-memory SQLite spool.
Finalization sorts by sensor-observed time and stable identity before applying
per-sensor `(gid, sid, tracked visible IP)` detection/event filters. This avoids
storyline insertion-order effects and keeps long beacon campaigns from retaining
all candidates in memory. Invisible, dropped, warm-up, clipped, and nonexistent
proxy legs never advance policy state. Raw Snort events remain an explicit
source-local escape hatch.

File-transfer callers supply transfer intent layered on top of a transport path.
`HttpFileTransferActionBundle` builds HTTP file-analysis metadata from one transfer
description. `SmbActivityActionBundle` composes the canonical network and
provider-selected authentication contracts, then owns SMB sessions, trees, handles,
file operations, storage mutations, and directional file observations across Windows
and Linux. Generic TCP/445 connections are transport-only.

Persistent SMB publication includes the ASA participant for the physical transport when
firewall traversal and collection policy admit it. Application-channel reuse does not
publish another firewall connection. Endpoint SMB file projections use distinct source
and destination roles; their collection envelopes and actual phase clocks govern
client companions and server-local rows independently. Pure admission predicates are
shared with source-expectation capture and independently applied during evaluation.

The SMB contract preserves three identities instead of collapsing them: the local application
actor/process, the SMB credential principal, and the server-side effective identity. Per-user
mappings resolve a principal through the identity directory; fixed mappings and event-level
`smb_principal` overrides change the credential identity without rewriting the local process owner.
Samba authentication may additionally resolve an effective UID/GID without inventing a Windows
LUID or a Linux PAM login.

The storage world compiles ordinary host file sets and share catalogs through one bounded catalog
compiler. A host file set owns persistent local file/content identities without implying an SMB
listener or server role. A share may bind the exact same-system, same-root file set as an exported
alias; local and share mutations then address the same canonical objects and manifests/forecasts do
not count the alias twice. Client/server roles are connection-relative rather than permanent host
classifications.

Storage owns one canonical SMB-relative object path, then derives independent presentations: UNC,
Windows drive mapping, Linux mount path, and server-local Windows or POSIX path. The server's
backing filesystem is also independent from its advertised SMB filesystem; this is required for
Samba on ext4/XFS that advertises NTFS. `STORAGE_MANIFEST.json` schema v3 exposes those distinctions,
bounded host file sets and share bindings alongside platform-aware mappings and resolved storyline
targets.

For a client-file-set upload, the SMB action bundle reuses the owning authored process, opens one
authenticated transport/session/tree lifecycle, emits one operation per selected file, and commits
the destination objects through the existing idempotent SMB mutation journal. Relative source
paths are preserved beneath the authored destination directory. Destination file objects are
distinct from their sources but retain the same content lineage and hashes. A move commits its
destination before retiring its source; publication recovery remains the only retry owner.

Client and server lifecycle morphology is data-driven by `config/activity/smb_profiles.yaml`.
Windows native access keeps its system-owned transport. Linux mounted CIFS keeps application-owned
local file effects while marking transport as kernel-owned and unavailable for process attribution;
`mount.cifs` is not the actor for every later operation. Direct `smbclient` is operation-scoped,
while GVFS remains resident background process/transport texture and does not enter the canonical
typed SMB file/auth/session lifecycle. Samba uses one listener/service profile plus per-transport
`smbd` workers, so inbound FLOW and server FILE evidence can reference the active worker. Audit
policy stays on the server/share contract: minimal emits auth/connection
lifecycle, standard adds selected VFS operations and failures, and high projects modeled
full-audit operations through existing syslog. Windows Security output remains Windows-only.
The version-sensitive behavior follows the upstream
[`mount.cifs`](https://man7.org/linux/man-pages/man8/mount.cifs.8.html),
[`smb.conf`](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html),
[`vfs_full_audit`](https://www.samba.org/samba/docs/current/man-html/vfs_full_audit.8.html), and
[Zeek SMB](https://docs.zeek.org/en/lts/logs/smb.html) contracts.

`StagedArchiveSmbReadActionBundle` delegates the SMB
read that moves a staged archive before exfiltration to that canonical bundle, and
`ScpReceiverFileActionBundle` emits only
the receiver-side endpoint file evidence after the SSH bundle owns transport,
auth, and session timing. Every successfully transmitted, sensor-visible,
nonempty plaintext/decrypted HTTP request or response entity attaches a
directional file transfer. This includes tiny bodies, redirects, authentication
failures, and other error pages; HEAD, 1xx, 204, 205, 304, successful CONNECT,
zero-byte, failed-transport, and opaque TLS responses remain fileless. The same
canonical path owns authored, baseline, beacon, API, red-herring, browser-session,
and direct or explicit-proxy HTTP activity. Local
source identity is separate from a wire-visible filename: a local curl path does
not become an HTTP filename unless the message exposes one, such as multipart
Content-Disposition. Multipart form-data and mixed entities are serialized as
ordered entity trees without allocating their payloads: the HTTP/TCP ledger owns
boundaries, headers, separators, and encoded bytes, while each nonempty decoded
leaf owns one file transfer and optional PE analysis. Containers never become
files. Detected MIME and wire filenames project as sparse vectors, capped at 15
entries per direction even though every leaf remains in files.log. Span-aware
observation loss can truncate one leaf without truncating every sibling. Local
file-backed parts emit transmitting-process reads; literal parts do not invent
endpoint activity. Response URLs do not invent filenames. A plaintext proxy
MISS uses distinct leg-local FUIDs but one content identity across origin→proxy
and proxy→client files; a HIT or proxy-generated error has only the client-leg
file. Failure before an origin response creates no egress response file, and
TLS-protected entities remain opaque. Email delivery uses
the same canonical file-transfer
context list for plaintext SMTP MIME parts, so `smtp.log.fuids` and `files.log`
rows share the owning SMTP connection UID. STARTTLS-protected SMTP hops keep the
message content opaque and do not attach MIME file contexts. This keeps transport/session ownership
separate from file evidence while preventing each caller from inventing transfer
metadata independently.

Linux shell-command callers supply one interactive shell command intent.
`LinuxShellCommandActionBundle` owns the execution sequence around bash history:
activity-key-to-command resolution, SSH/session-readiness alignment,
per-user/per-host history scheduling, bash-history event emission, and optional
foreground process telemetry through existing process helpers. The current slice
keeps command pools, lifecycle clamps, and process side-effect builders as
adapter hooks while moving the orchestration boundary above individual canonical
occurrences.
For an exact two-token Linux `sleep <duration>` command, process planning models the bounded
numeric duration rather than the generic short-command fallback. A foreground process close is
clamped at least 1,425 ms before an owning session deadline: 1,400 ms for the maximum shell-release
jitter plus a 25 ms lifecycle margin. Impossible action-cohort intervals are rejected before
mutation; compatibility paths leave the close to the session owner instead of publishing an
independent invalid termination.

Process-execution callers supply one process create or process terminate intent.
`ProcessExecutionActionBundle` and `ProcessTerminationActionBundle` own the
internal boundary around canonical process lifecycle evidence: parent/session
ownership, source-visible create/terminate timing, command-owned network
effects, and probabilistic file/module/registry endpoint side effects.
Linux and macOS foreground lifetimes come from one ordered data table
(`config/activity/process_lifetimes.yaml`). macOS applies its qualified
spawn-profile templates, application bundles and long-lived catalogued
applications first; every other Mac command ends as it would on Linux.
Listeners, followed output and bare interactive shells stay open on every
platform until an authored close or their session ends. Executable provenance is
a storyline prerequisite rather than a process-owned effect: an image that is
neither preinstalled (`config/activity/executable_provenance.yaml`, catalogued
installs and system binaries) nor created earlier in the storyline receives one
implied creation by its launching parent before launch, recorded in ground truth
as `implied_image_create`. A launch waits until an image the storyline is still
creating exists. The current slice keeps the detailed
identity repair and side-effect builders in the activity-generator adapter so
existing callers, emitters, and public scenario behavior remain stable while
other bundles gain one shared process lifecycle path.

Canonical POSIX fork/exec state separates the process lifetime from immutable image executions. Fork inherits the current parent snapshot; exec keeps its PID, lifetime and login principal while advancing the execution identity and retaining bounded history. Optional `PosixProcessCredentials` snapshots keep real/effective UID/GID and audit origin separate. An explicit exec outcome may change effective IDs but must preserve known real and audit identities; general `setuid`/`setgid` operations remain separate from the bounded SSH transition below. Mac process launches resolve known accounts through the modeled identity directory or inherit an exact same-principal parent snapshot. They never infer audit IDs from GUI session IDs, Windows LogonIDs or the generator host. Missing credentials remain absent. Versioned process records retain these snapshots and explicitly upgrade older individual records without inventing absent facts. Mac process creation and exec reserve a distinct host-local audit PID version through the same transactional state owner; fork gets a new version, while parent and historical execution snapshots remain unchanged. Counter exhaustion fails explicitly rather than reusing a version. StateManager checkpoint head 7 persists native identity counters and explicitly reads compatible head 6; other incompatible heads use existing diagnostics. Successful Mac exec atomically retires the prior task threads and creates a fresh primary thread while keeping the process lifetime and historical execution snapshots. The exact retired set and new allocation belong to the authenticated cohort; rollback and checkpoints preserve both. Linux multi-threaded exec remains unavailable pending its separate thread semantics. Saved IDs and supplementary groups remain separate scope. Qualified Mac producers supply explicit responsible-process facts and native fork/exec projection through the source owner described below.

POSIX job control uses optional immutable `PosixGroupIdentity` / `PosixSessionIdentity` snapshots, distinct from login/audit sessions and lifecycle groups. State owns explicit privileged PID-1 bootstrap, setsid and setpgid, with exact parent authorization before child exec. Fork inherits known membership; exec retains it. Membership changes preserve execution identity and retain bounded historical snapshots. Group/session numeric IDs stay reserved after leader exit until the last member leaves; closed intervals retire at the authoritative PID watermark. Indexed membership and numeric buckets avoid process-table scans during allocation. Transitions require chronological membership deltas; late mutation fails before publication. Cohort rollback includes membership, actor activity, indices and reservations. eCAR observes an authenticated `process_job_control` occurrence with the changing process as actor, prior child/self identity as target and resulting identity as subject. Source-local timing follows the resulting membership snapshot. State head 7 explicitly accepts head 6 plus unchanged version-6 allocator segments; running-process v10 and process-identity v6 preserve unknown membership in older records. No user-facing schema field changes. Qualified boot, terminal, SSH and system-job producers compose these memberships; explicit system-job unload uses the retained group-close owner. Other service families remain separately qualified.

Optional POSIX execution environments are ordered UTF-8 string vectors on `ProcessIdentity` and `RunningProcess`. `None` means unknown and an empty tuple means known empty. Fork inherits the vector; exec replaces it or clears knowledge when omitted. Generic process creation requires explicit facts and never copies the parent's or generator host's environment. The owner preserves ordering, duplicate entries and literal values without shell expansion. History, rollback and checkpoint codecs retain the exact snapshots; running-process v11 and process-identity v7 migrate earlier records with absent environment. Mutable in-process environment updates are outside this bounded model. No authored scenario field or native ES output is introduced.

The lifecycle registry retains immutable lifetime identity/token alongside an optional `ProcessRuntimeView`. Exact dependent transitions carry before/after execution or credential views through authenticated cohorts. Canonical exec advances this view; resource leases use its current image, role and principal without changing session membership. Retained foreground/singleton leases must be released before a view change, and historical lease admission against a newer view is rejected. Lifecycle checkpoint schema 5 preserves the current view after detail compaction and validates retained history. This is lifecycle infrastructure; native source publication remains separately gated.

A bounded Mac SSH privilege-drop primitive uses the authenticated session’s existing UID/GID, principal and audit origin. It requires the exact live child of the privileged receiver after audit adoption, preserves PID, native PID version, threads and execution identity, and changes credentials/principal through a separate activity cohort. State rollback restores the same process object and username indexes; historical queries retain pre-drop attribution. Lifecycle authority publishes the matching current-token transition without rewriting the original token. StateManager checkpoint schema 5 and process record v6 preserve the bounded history. Bootstrap cannot reinterpret an already dropped process as having started under its current principal; restore both owners or publish the transition through lifecycle authority. This primitive does not enable Mac receivers, native observations, root-user SSH login, general setuid operations, saved IDs or supplementary groups.

Native Mac clock projection uses `StateManager.get_macos_boot_clock` with an explicit `MachTimebase`. It reuses the registered canonical boot time and the existing service boot identity through a shared boot-ID owner. Integer arithmetic projects canonical awake elapsed time into uint64 ticks; it rejects pre-boot observations, missing host/boot facts, invalid ratios and overflow. It never samples the generator host. Wall-clock skew, observation delay and timestamp rendering remain owned by the timing infrastructure. Sleep/wake is excluded, so this does not model the divergence between Mach absolute and continuous clocks. No universal timebase is inferred from an OS/architecture label, and this primitive alone does not enable native source emission. Existing boot state supports recomputation after checkpoint recovery without new durable fields.

Mac audit-session origin is separate session metadata (`MacosAuditSession`), not a desktop session ID, PID or effective credential. The start-batch owner can enrich an explicitly modeled Mac SSH authentication with a known account UID, authentication time and kernel-range audit ID before receiver process planning. No collector flag participates in allocation. The host-local namespace and enriched session row commit and roll back together; immutable origin remains on retained sessions after logoff without asserting kernel audit-session teardown. StateManager checkpoint schema 5 and active-session record v2 preserve these facts; older individual session records decode with absent origin, while incompatible older runtime heads fail explicitly. The authenticated action-cohort owner can bind this origin to the exact privileged SSH transport process without changing PID, audit PID version, execution, threads, or real/effective UID/GID. The existing process-activity patch owns the immutable binding and rollback; historical lookups before adoption retain the previous audit origin, including across later exec and checkpoint recovery. A subsequent fork inherits the adopted origin. Binding requires the live session's exact transport role and remains separate from dependent fork/exec/close cohorts. Replacing an already authenticated origin is unsupported. GUI audit membership, general audit-session joins and the production Mac SSH receiver are not enabled by these primitives; source projection is explicitly rejected until implemented.

Optional Mac catalog `code_signature` metadata compiles to immutable `MachOCodeSignature` on the existing binary release identity. Signing ID and optional team ID are distinct from bundle identity, publisher and runtime signing flags. Its synthetic CodeDirectory hash uses a separate release/architecture namespace from whole-file content hashes. Only the main executable receives its configured signer; helpers and unknown signatures remain absent. Packed binary registry rows preserve this metadata; rows without it retain their previous representation. Neither signing identity nor a modeled digest asserts trust or notarization. Optional `MachOImageIdentity` separately carries an explicit arm64 build UUID on the binary release. Its deterministic derivation is release-scoped and independent of host/path/seed; it is synthetic metadata, not a measured publisher binary. It is never inferred from a Mac filename, signing identifier or content digest. Deployment interning rejects conflicting UUIDs for one release, and packed rows and canonical network request identities preserve present metadata. Absent metadata retains existing encodings. Apple describes build UUIDs as architecture-specific image identifiers in [TN3178](https://developer.apple.com/documentation/technotes/tn3178-checking-for-and-resolving-build-uuid-problems). The catalog can explicitly select this native image profile with optional `executable_format: mach_o` on a typed arm64 Mac deployment. The compiler supplies the main image UUID once; helpers and unspecified formats remain absent. Signing alone is insufficient because signed scripts also exist. This does not register a native source or claim complete executable metadata.

The paired terminal startup primitives reuse these canonical owners. Installed-file observation
also resolves an exact exec input before it is loaded, allowing the qualified root-owned 04555
login file to supply its effective-UID transition without altering real/audit origin. A local
login child drops that privilege in its own authenticated cohort; it must match the live login
parent, GUI session, responsibility, group/session and inherited credentials. SSH admission
keeps its privileged receiver/audit-binding requirements. Explicit post-fork `setsid` can
allocate a new session-owned TTY through the existing device/counter owner; rollback and
checkpoints retain the association. iTerm2's independently signed helpers use the frozen
3.7.6 release and parent application placement, with a pre-existing user support cache.
The current profile consumes these through `MacosTerminalStartup`, reusing the Finder GUI
prefix and exact phase publisher. Its Apple/iTerm2 stage graphs share canonical transitions
and differ in helper/argv/descriptor policy. Descriptor file actions and native pipe allocations
belong to the exec transaction. An effective-UID-only drop advances canonical State/activity
without inventing a change to the lifecycle registry's unchanged logical principal/integrity
token. Missing local command parents route through this startup before effect actors freeze;
readiness uses the parent's current execution, including same-PID replacements. Pending
phases block checkpoints; finished startup uses the existing checkpoint owners.

Auth/session callers supply successful logon, failed logon, logoff, service
logon, machine-account logon, anonymous logon, NTLM validation, or workstation
lock/unlock intent. `LogonActionBundle`, `FailedLogonActionBundle`,
`LogoffActionBundle`, and the auxiliary auth/session bundles own the internal
boundary around session lifecycle evidence: session allocation and reuse, logon
ID and source endpoint ownership, workstation lock state, Linux SSH syslog
companions, Windows DC validation evidence, failed-auth network companions,
machine-account Kerberos/network companions, and session termination ordering
after dependent activity. The current slices keep detailed source-native field
selection in activity-generator adapters so existing storyline, baseline,
world-planner, and higher-level bundle callers share one stable auth/session
path.

Kerberos/DC callers supply domain-logon ticket companions, visible KDC-flow audit
companions, or explicit DC ticket events. The Kerberos/DC action bundles own the
internal boundary for 4768 TGTs, 4769 service tickets, 4770 renewals, and 4771
pre-authentication failures: DC host context, source endpoint semantics,
source-port reservation, TGT cache behavior, source-native ticket timing,
service-principal identity, and optional companion KDC network evidence. Causal
domain-logon expansion, baseline KDC traffic, and standalone preauth failure
paths now share the same bundle adapters instead of independently inventing
ticket source ports or service-ticket context.

Windows audit/account-management callers supply one audit intent, and Windows
audit action bundles coordinate the source-native evidence around that
occurrence. `LogClearedActionBundle`, `ScheduledTaskActionBundle`, account and
group management bundles, `CreateRemoteThreadActionBundle`, and
`ProcessAccessActionBundle` own subject/session ownership, target identity,
source-ready timing, process/thread lifecycle validation, and shared Sysmon/eCAR
context. For Sysmon Event 10/eCAR PROCESS OPEN evidence, the bundle also assigns
the source-image-aware CallTrace palette before rendering so Defender, CSRSS,
services, svchost, WMI, and suspicious tools do not collapse into one generic
stack family. Generator adapters still perform the existing source-native field
construction, but storyline and causal call sites no longer independently build
the same 1102, 4698, 472x/4738/475x, Sysmon Event 8, or Sysmon Event 10
evidence.

Action bundles own cross-event concerns:

- Deterministic action anchors for durable references.
- Lifecycle intervals and state ownership for sessions, processes, connections,
  leases, file transfers, and proxy transactions.
- Temporal constraints across dependent evidence.
- Observation intent and source-family eligibility.
- Expansion into one or more canonical occurrences.

`CanonicalOccurrence` remains the shared truth unit underneath the bundle. Emitters still
receive only canonical events and source-local render rules; they do not inspect or
execute action bundles directly.

The final bundle-boundary audit classifies the remaining direct generator helpers
as intentionally source-local or adapter-only. `generate_wfp_connection()` is the
Windows host-audit renderer used by the network-connection bundle,
`generate_image_load()` is a single module-load occurrence used by process
side-effect adapters, `generate_syslog_event()` and `generate_sensor_startup()`
emit source-local status/health evidence, and `generate_raw()` is the
user-facing raw escape hatch. `generate_system_process()` and
`generate_system_process_termination()` delegate to process lifecycle
entrypoints, while helpers such as `_emit_ocsp_http_response()`,
`_emit_ad_srv_discovery()`, and `_emit_process_network_correlation()` feed
already-bundled HTTP/DNS/network/process paths. New correlated behavior should
still start with an action bundle unless it is deliberately source-local and
does not need cross-source lifecycle, timing, state, or identity ownership.

### WorldModel and WorldPlanner

The compiled world-model layer (`src/evidenceforge/generation/world_model.py`) sits above the canonical event model and answers the realism question the event model does not: "why would this user/system do this here?"

- `WorldModel` compiles canonical host capabilities and user placement from scenario fields such as `user.primary_system`, `system.assigned_user`, `system.roles`, and `system.services`
- Capabilities are typed and compiled once for DHCP servers, DNS resolvers, domain controllers,
  forward proxies, SSH receivers, RDP receivers, SMB clients, and SMB servers; baseline and
  storyline consumers do not independently reinterpret roles or services
- Windows systems retain implicit native SMB-client capability, and Windows file servers/DCs
  retain server capability. Linux Samba service markers or explicit storage topology provide server
  capability; a generic Linux `file_server` role does not. Canonical Linux file activity requires a
  CIFS-mount or `smbclient` marker. GVFS
  markers provide opaque background transport/process texture only. Capability-driven baseline
  selection connects only an eligible SMB client to an eligible server
- Distinct-peer requests exclude the requesting host. Missing capability remains explicit:
  optional baseline families skip, authored DHCP intent fails validation, and neither path invents
  a hostname, address, or role
- Validated public DNS/NTP configuration represents explicit external infrastructure for eligible
  traffic; it does not turn into a synthetic scenario host
- `WorldPlanner` centralizes session bootstrap for interactive, network, SSH, and RDP access, including remote source-host selection and planner-owned session allocation
- Baseline and storyline call this shared layer instead of maintaining separate SSH/RDP/logon heuristics
- `ActivityGenerator` then emits host/network evidence against that precomputed state using the
  `OccurrenceBuilder` → `CanonicalOccurrence` pipeline

Distribution choices that must persist across a lifecycle live with their owner rather than being
resampled by renderers. For example, the DHCP bundle selects T1 once per lease, the OCSP bundle
plans response duration once per transaction, and observation applies one coherent decision to an
OCSP transaction's Zeek HTTP/file/OCSP companions. Stable per-name DNS capability and host-scoped
GPO/device profiles similarly prevent independently sampled source fingerprints.

### EventDispatcher

The dispatcher (`src/evidenceforge/events/dispatcher.py`) routes events through two layers:

```
OccurrenceBuilder
    │ validate + seal
    ▼
CanonicalOccurrence
    │
    ├──▶ StateManager.apply(event)    [side effects: session/process/connection state]
    │
    ├──▶ Layer 1: Format Eligibility
    │    emitter.can_handle(event)     [checks event_type + required contexts]
    │
    └──▶ Layer 2: Network Visibility   [for network events only]
         Which sensors see this traffic?
         Sets _sensor_hostnames_by_format metadata
         │
         ▼
    Matching emitters receive the event
```

**Format groups** expand shorthand names: `"zeek"` expands to 14 individual emitters (zeek_conn, zeek_dns, zeek_http, zeek_smtp, etc.).

### StateManager

`StateManager` (`src/evidenceforge/generation/state_manager.py`) is the single source of truth for runtime state:

```
StateManager
├── Active Sessions    {logon_id → ActiveSession}
│   └── username, system, logon_type, explorer_pid, process_tree_root
├── Running Processes  {(system, pid) → RunningProcess}
│   └── pid, parent_pid, image, command_line, integrity_level
├── Open Connections   {conn_id → OpenConnection}
│   └── src/dst IP/port, protocol, zeek_uid, bytes, state
├── DNS Cache          {hostname → IP}
├── Boot Times         {system → datetime} (entity lifecycle validation)
└── Current Time       datetime (advances during generation)
```

**ID allocation pattern:**
1. `WorldPlanner` or `ActivityGenerator` calls `state_manager.create_session()` / `create_process()` / `open_connection()` to allocate durable IDs and ownership metadata
2. `ActivityGenerator` builds an `OccurrenceBuilder` with those IDs
3. The dispatcher validates, seals, and publishes the `CanonicalOccurrence`
4. `StateManager.apply()` records state from the event (teardown, byte updates — never allocates IDs)

**Zeek UID correlation:** All Zeek log types for the same network connection share a `zeek_uid` stored on `OpenConnection`. This is the critical cross-log correlation key — conn.log, dns.log, http.log, ssl.log all reference the same UID.

**Thread safety:** RLock protects all public methods. Lock hold times are typically <1ms. Thread-local RNG (seeded by thread ID) ensures reproducibility across concurrent generation.

### Emitter Architecture

All emitters inherit from `LogEmitter` (`src/evidenceforge/generation/emitters/base.py`):

```
LogEmitter (ABC)
├── _supported_types: set[str]       # Which event types this emitter handles
├── can_handle(event) → bool         # Format eligibility check
├── emit(event: CanonicalOccurrence)  # Sealed, type-safe canonical projection
├── emit_event(data: dict)            # Internal source-record buffering/rendering
├── emit_raw(data: dict)              # RawProjectionRequest escape hatch only
├── _buffer: list                    # 10K event buffer before flush
└── _flush()                         # Write buffer to file
│
├── WindowsEventEmitter              # Security XML (default) or Snare syslog (sof-elk)
├── SysmonEventEmitter               # Sysmon XML (default) or Snare syslog (sof-elk)
├── ZeekEmitter                      # conn.log (base for 13 Zeek types)
│   ├── ZeekDnsEmitter               # dns.log
│   ├── ZeekHttpEmitter              # http.log
│   ├── ZeekSslEmitter               # ssl.log
│   └── ... (10 more Zeek types)
├── EcarEmitter                      # eCAR NDJSON (MITRE CAR model, objectID/actorID graph via EventIdentityPlan)
├── SyslogEmitter                    # Linux syslog (default RFC5424 or sof-elk RFC3164/year)
├── BashHistoryEmitter               # Durable per-user Bash history
│   └── ZshHistoryEmitter            # Bounded Mac extended incremental history
├── SnortEmitter                     # Snort IDS alerts
├── CiscoAsaEmitter                  # Cisco ASA firewall syslog (Built/Teardown/Deny)
├── WebEmitter                       # Apache/Nginx access logs
└── ProxyEmitter                     # HTTP forward proxy access logs (Apache/Nginx combined or Splunk JSON)
```

**Output target policy:** `eforge generate --target default|sof-elk` selects
target-specific rendering only where a consuming tool needs a different shape.
Scenario YAML and `--formats` stay canonical. `OUTPUT_TARGET.txt` records the
selected target beside `GROUND_TRUTH.md`; missing markers are treated as
legacy/default during evaluation.

**Sensor multiplexing:** Network emitters (Zeek family, Snort, Cisco ASA) use `SensorMultiplexEmitter` to route output to per-sensor directories. A single emitter instance manages output for multiple sensors. The dispatcher freezes capture keys in `_sensor_hostnames_by_format`. `SensorRoutes` maps exact deployed IDs to those keys and to validated relative paths from the entire configured inventory. Single captures retain their hostname key. Co-located passive tools use `family:name` keys and share the appliance clock for a given profile. Zeek and Snort use `<hostname>/<log_file>` or, for repeated captures of the same family, `<hostname>/capture-<name>/<log_file>`. Checkpoint writers and IDS journals retain the capture key. Evaluation reconstructs ownership from the resolved inventory and independently computes visibility. Cisco ASA is syslog-family output and writes to `<sensor_hostname>/cisco_asa.log` for the default target or `<sensor_hostname>/<year>/cisco_asa.log` for the SOF-ELK® target. Cisco ASA still uses `network.sensors[type=firewall]` for compatibility, but those entries model active firewall control points: policy, NAT, deny baseline, threat detection, and logging.

**Browser and proxy path modeling:** `BrowserSessionActionBundle` owns browser-like page sessions for outbound persona traffic and inbound human visitor traffic: request grouping, transaction depth, subresource timing, referrers, static-asset cache suppression, response MIME/status metadata, and generated HTTP contexts. Each planned request still enters `ActivityGenerator.generate_connection()`, preserving the same canonical connection, DNS, TLS, Zeek HTTP/files, web-access, and proxy behavior as a direct single request. Source-native web semantics are resolved in the browser/proxy planning layer before rendering: public browser-like domains default to plaintext HTTP redirects instead of success pages, internal and non-browser service endpoints keep compatible plaintext/User-Agent behavior, browser referrers follow no-referrer-when-downgrade semantics, and installer/download paths carry binary MIME and body-size semantics. `environment.proxy.mode` controls whether proxy-routed HTTP/HTTPS keeps transparent client→origin network evidence or is split into explicit client→proxy and proxy→origin legs. Explicit mode routes each logical client→origin request through `ProxyTransactionActionBundle`, which dispatches each concrete leg through the normal sensor visibility engine so Zeek/IDS/firewall sources only contain the side of the proxy they can observe; the original logical client→origin request is not emitted as network evidence. Denied proxy requests emit only the client→proxy/proxy access evidence and do not create downstream origin-side transactions. Cache hits likewise stop at client/proxy evidence. Allowed cache misses plan the client proxy-request visibility window and proxy→origin egress through the temporal constraint graph so origin-side evidence cannot appear before the client-side proxy request would be source-visible. Default and SOF-ELK proxy access rows use Apache/Nginx combined syntax with absolute URLs and CONNECT authorities in the request field; the Splunk target preserves proxy classification fields such as `proxy_action` in JSON.

**Threading:** Each emitter optionally runs in a background thread with a bounded queue (50K max). Hour-level flush barriers ensure temporal consistency.

**Two admission paths:**
- `emit(CanonicalOccurrence)` — canonical path for baseline, storyline, startup, red-herring, and
  causal occurrences
- `dispatch_raw(RawProjectionRequest)` → `emit_raw(dict)` — explicitly source-local raw escape
  hatch; it cannot create sibling evidence or claim cross-source consistency

### Generation Checkpoints

Fresh CLI runs checkpoint every 24 completed simulated hours by default; `--checkpoint-hours 0`
disables new recovery points. Cadence is continuous across warm-up and collection and does not add
initialization, phase-boundary, or pre-finalization checkpoints. The engine offers a post-hour
cursor only after emitter quiescence, lifecycle/network retirement, watermark advancement, and
transient-owner validation.

Checkpoint state is assembled from explicit participants. Each mutable owner classifies its fields
as a bounded live head, immutable incremental records, deterministically rebuilt state, or
transient state that must be empty. There is no generic object-graph fallback and no executable
serialization. Pydantic validates small manifests while versioned stdlib-packed binary segments
carry primitive state; RNG state uses an explicit numeric schema.

`.eforge-generation/` contains a protected staged bundle, content-addressed immutable segments,
the latest two recovery points, self-contained resolved input, and the run lock. Recovery manifests
share unchanged segments through a size-tiered catalog. A cadence commit seals only new records and
bounded heads; it never rereads, rehashes, or rewrites inherited segments. Active emitter spools
remain in their runtime locations and expose append, SQLite-row, immutable-run, or protected-file
incremental adapters.

The protected workspace also exposes a small cooperative control plane. `eforge checkpoint status`
reads and authenticates the recovery index, both retained generations, referenced content, runtime
fingerprint, lock, and non-overlapping managed storage without probing or modifying the filesystem.
`eforge checkpoint suspend` atomically publishes an idempotent request for an active controller.
At the next completed-hour barrier, the engine performs the same quiescence, retirement, transient
validation, and participant transaction as a cadence checkpoint, acknowledges the request only
after manifest publication, and exits without terminal finalization. This explicit off-cadence
commit does not alter the modulo-based cadence anchor.

The foreground generator also installs a two-stage SIGINT controller during execution. Its first
Ctrl+C latches a cooperative request instead of injecting `KeyboardInterrupt` into participant or
publication transactions. At the next completed-hour barrier, checkpoint-enabled runs publish the
same off-cadence suspension recovery; checkpoint-disabled runs enter ordinary abort cleanup without
creating recovery state. A second Ctrl+C forces immediate process exit, leaving any previously
published recovery authoritative.

New objects and heads are written and synced before the manifest is written last. Atomic rename and
directory sync publish the recovery, after which old unreferenced content may be collected. Restore
validates ownership, containment, hashes, schemas, and fingerprints, hydrates semantic owners in
dependency order, attaches immutable records, and rebuilds locks, workers, routes, and caches. A
corrupt newest recovery falls back to the previous valid point. Successful bundle publication
removes the hidden workspace and records no resume history in the final manifest. See
[Generation Checkpoints and Resume](reference/GENERATION_CHECKPOINTS.md) for the user contract.

Resume compatibility is modeled on orthogonal axes. Immutable run identity covers authoritative
resolved input, seed, formats, output target, and OOB settings; explicit conflicts are rejected.
State loadability is established only after every required participant and supported schema
hydrates. Python/compiler/implementation, dependency, OS, architecture, cache-tag, and byte-order
differences are portable restore attempts rather than static failures. They always remove the
byte-equivalence guarantee.

The packaged `config/generation_behavior.yaml` supplies a monotonic, gap-free revision history for
output-affecting changes, including stable IDs, impact, and affected domains/formats. CI hashes the
generation behavior surface and requires a manifest revision whenever that surface changes;
checkpoint-control-only blocks are explicitly excluded. Behavior risk and runtime drift are stored
with the accepted policy and confirmation state in same-cursor migration checkpoints and final
manifest provenance. Read-only verification uses a scratch-disposal lifecycle that stops workers
and closes database handles without terminal evidence, source sorting/merging, footer output, or
checkpoint publication.

### Format Definition System

Log formats are defined declaratively in YAML files (`src/evidenceforge/config/formats/`), not in code:

```yaml
# Example: zeek_conn.yaml
name: zeek_conn
description: "Zeek connection log"
output_format: ndjson
fields:
  - name: ts
    type: timestamp
    required: true
  - name: uid
    type: string
    required: true
    constraints:
      pattern: "^C[A-Za-z0-9]{17}$"
  # ...
```

Each format YAML defines fields (name, type, constraints), event variants (for multi-event formats like Windows Security), and Jinja2 output templates. Adding a new log format requires:
1. A new YAML definition in `config/formats/`
2. An emitter class in `generation/emitters/`
3. A parser class in `evaluation/parsers/` (for eval support)

Record contracts use Pydantic schemas and a bounded evaluator, with cached field plans per
format/variant. Dotted source field names are literal keys. Findings carry structured categories;
schema/correctness failures gate every record at 100%, while context-dependent realism rules stay
diagnostic. JSON Logic and the separate co-occurrence interpreter have been removed. See
[record validation](reference/RECORD_VALIDATION.md) for the developer contract.

### Evaluation Engine

The evaluation system (`src/evidenceforge/evaluation/`) scores generated data across 4 pillars:

```
EvaluationEngine
├── Parsers (generated sources and explicit native export readers)
│   ├── WindowsEventParser (XML)
│   ├── ZeekBaseParser + 13 protocol-specific
│   ├── EcarParser (NDJSON)
│   ├── SyslogParser (regex)
│   └── ... (bash history, snort, web, proxy, cisco_asa)
│
├── Pillars (4 scoring modules — currently still 5 legacy scorers during transition)
│   ├── Parseability    (30%) — spec conformance, format constraints
│   ├── Plausibility    (25%) — OS/value correctness, co-occurrence, distributions,
│   │                           user diversity, anomaly rate, zero-weight IDS integrity gate
│   ├── Causality       (25%) — causal ordering, event presence, indicator accuracy,
│   │                           pivot linkability, storyline temporal integrity
│   └── Timing          (20%) — attack-chain timing, burstiness, diurnal patterns,
│                               volume adequacy, rate plausibility
│
├── Thresholds (config/evaluation/thresholds.yaml)
│   ├── minimum: hard gate — dataset fails if missed
│   └── aspirational: informational stretch target
│
└── QualityReport
    ├── overall_score: 0-100
    ├── pillars: list[PillarScore]
    ├── categories: source schema, canonical invariants, scenario completeness,
    │               distribution realism, optional expert comparison
    ├── acceptance_criteria: pass/fail (hard gates only)
    ├── aspirational_met / aspirational_total
    ├── flags: list[str]
    └── supplementary: dict  ← includes host_log_profile diagnostic
```

Native Mac exports have explicit `native_codec` validation routes to the nested versioned wire models. Their bounded NDJSON readers preserve source-native fields and directory provenance; valid Unified Log completion markers do not become evidence records. These ingestion routes are independent of generator source admission. Unsupported native families fail structure checks; missing native correlation/diagnostic rules remain unavailable rather than being represented by a flat template schema.

`generation/macos_logging.py` prepares an immutable Unified Log writer snapshot from the exact active process execution, primary thread, deployed native image and registered boot clock. The source view keeps service credentials separate from the subject session and survives later process exit/PID reuse without another State lookup. `events/macos_logging.py` validates the bounded static main-image callsite and native tracepoint encoding; the format projector only serializes supplied facts and the source planner’s wall time. This internal boundary does not yet register generation or provide a GUI lifecycle template.

Causal ordering rules are defined in `evaluation/rules/causal_pairs.yaml`. Rules support several evaluation features:

Snort finalization incrementally builds a bounded `ids_evaluation` contract in
canonical ground truth. Evaluation preserves each parsed record's host/sensor
source instance and exactly compares the contract's sensor-local counts and
ordered normalized digests with rendered alerts. The check is a 100% hard gate
but has zero score weight. Older datasets skip it explicitly unless their
scenario authors IDS attachments. Storyline pivot linkability is inferred from
typed stable indicators; it connects consecutive events per indicator rather
than scoring unrelated globally consecutive steps.

Required acceptance measures are non-vacuous: missing or unmeasurable hard gates fail rather than
disappearing from the verdict, while explicitly inapplicable scenario-free checks render as `N/A`.
The zero-weight intent-reconciliation gate independently rebuilds authored intent from the scenario
and compares IDs and authored metadata with canonical ground truth. Observation-profile exclusions
remain valid only when the matching manifest records dropped, filtered, delayed, or out-of-window
source evidence.

- **Grace period:** Events within the scenario's `logon_grace_period` (default 30m) from scenario start are exempt from causal ordering checks, since data collection begins mid-session with pre-existing user sessions.
- **Per-rule tolerance:** Rules can specify a `tolerance` fraction (e.g., 0.03 for DNS→TCP) allowing a percentage of failures without penalty. Used for intentional direct-IP baseline connections.
- **Account exclusions:** Rules list system accounts (SYSTEM, root, www-data, etc.) exempt from logon-before-process checks, since daemons run from boot without interactive logins.
- **Format groups:** Trace coverage uses format groups (host-local vs network) instead of checking all formats. Connection events expect traces in both groups; process/logon events only expect host-local traces.
- **Typed event detection:** Signal integrity uses typed EventSpec fields to identify event types instead of keyword-matching activity descriptions, with 15 record matchers covering all event types.

### Scenario Models

The Pydantic model hierarchy (`src/evidenceforge/models/scenario.py`):

```
Scenario (root)
├── environment: Environment
│   ├── timezone: TimeZone (default + system overrides)
│   ├── users: list[User] (username, email, persona, primary_system)
│   ├── systems: list[System] (hostname, IP, OS, type, services)
│   ├── groups: list[Group] (name, members, permissions)
│   └── network: NetworkConfig (optional)
│       ├── segments: list[NetworkSegment] (name, CIDR, systems)
│       └── sensors: list[NetworkSensor] (optional; network, ids, firewall)
├── personas: list[Persona] (activities, work_hours, risk_profile)
├── time_window: TimeWindow (start, end/duration)
├── baseline_activity: BaselineActivity (intensity, variation)
├── storyline: list[StorylineEvent]
│   └── events: list[EventSpec] (discriminated union)
│       ├── ProcessEventSpec
│       ├── LogonEventSpec
│       ├── ConnectionEventSpec
│       ├── SshSessionEventSpec
│       └── ... (15+ event types)
└── output: OutputSpec (formats, destination)
```

**Storyline events** use a discriminated union — each event in the `events` list has a `type` field that selects a specific Pydantic model with validated per-type fields.

### Validation

Three layers of validation (`src/evidenceforge/validation/schema.py`):

1. **Pydantic schema validation** — types, formats, patterns, constraints
2. **Cross-reference validation** — users reference valid personas, storyline actors exist, systems have valid IPs, network segments are consistent
3. **Generation-time checks** — OS compatibility, builtin account validation

Builtin accounts (SYSTEM, root, NT AUTHORITY\SYSTEM, etc.) are always valid as storyline actors without being defined in the users list.

### Causal Expansion Engine

The `CausalExpansionEngine` (`src/evidenceforge/generation/causal/`) centralizes the logic for auto-generating prerequisite and consequent events. Instead of scattering DNS-before-connection checks, Kerberos TGT/TGS emission, and command-line pattern inference across ActivityGenerator and StorylineMixin, all causal relationships are defined as composable `ExpansionRule` dataclasses in a flat registry.

```
ActivityGenerator.generate_connection()
    │
    ├──▶ _expand_and_emit("connection", ...)
    │        │
    │        ├──▶ CausalExpansionEngine.expand()
    │        │        │
    │        │        ├── DnsBeforeConnection        (priority 10)
    │        │        ├── KerberosBeforeLogon         (priority 20)
    │        │        ├── ProcessAccessAfterRemoteThread (priority 40)
    │        │        └── SupplementaryAuditEvents    (priority 60)
    │        │
    │        └──▶ For each ExpandedEvent:
    │             compute timing offset → call generate_*()
    │             (recursion guard: _expanding flag prevents re-expansion)
    │
    └──▶ Build OccurrenceBuilder → validate/seal → dispatch CanonicalOccurrence
```

**Key components:**
- `ExpansionRule` (ABC) — `matches(event_type, ctx) → bool` + `expand(event_type, ctx) → list[ExpandedEvent]`
- `ExpansionContext` — carries event params + engine state (DNS cache, Kerberos cache, SID registry, skip_types)
- `TimingSpec` — `(min_ms, max_ms, position: "before"|"after")` sampled from
  `config/activity/timing_profiles.yaml` for realistic inter-event timing
- `CausalExpansionEngine` — evaluates all matching rules, sorts by timing (before-events first), returns ordered list

The timing profile file is overlay-aware. Causal prerequisites, source latency,
teardown margins, source-observation profiles, and Windows/Sysmon same-timestamp
collision spacing are data-driven so tuning can happen at the relationship class
without hardcoding one global delay. Source timing profiles are sampled through
`SourceTimingPlanner`, which clamps sampled source latency to relationship bounds
before emitters render. Network sensor rows add stable per-sensor clock skew,
path delay, and bounded capture noise so two Zeek sensors may see the same flow
at slightly different times while keeping each sensor stream internally causal.

**Currently registered rules:**

| Rule | Trigger | Emits | Timing |
|------|---------|-------|--------|
| `DnsBeforeConnection` | TCP connection (not port 53) | DNS query (UDP/53) | `network.dns_before_tcp` timing profile |
| `KerberosBeforeLogon` | Kerberos-auth Windows logon (not on DC) | TGT (4768) + TGS (4769) | `auth.kerberos_before_logon` timing profile; elevated-session 4672 remains tied to the target-host 4624 |
| `ProcessAccessAfterRemoteThread` | CreateRemoteThread targeting lsass | ProcessAccess (Sysmon 10) before the remote thread | `process.remote_thread_lsass_access` timing profile |
| `SupplementaryAuditEvents` | Process creation with admin commands | 4720/4726/4728/4697/4698/1102 | `windows.audit_from_admin_command` timing profile |

**Adding a new rule:** Create a new `ExpansionRule` subclass in `rules.py`, implement `matches()` and `expand()`, and add it to `default_rules()` in `registry.py`. The engine auto-creates with defaults — no wiring needed in ActivityGenerator or GenerationEngine.

**Recursion prevention:** The `_expanding` flag on ActivityGenerator prevents expansion-generated events from re-expanding (e.g., DNS query → connection → DNS query → ∞).

### Baseline Realism

The baseline generation engine includes several layers of realism beyond simple random event emission:

**Hawkes self-exciting temporal model:** User baseline events are distributed using a Hawkes process (`src/evidenceforge/utils/timing.py:hawkes_timestamps()`) — a self-exciting point process where each event temporarily increases the probability of more events nearby. Parameters are derived from persona `risk_profile` (not hardcoded per persona name), so new personas work automatically. Cross-hour state continuity prevents artificial gaps at hour boundaries. System/service traffic uses `periodic_timestamps()` with deterministic phase + jitter instead.

**Storyline typing cadence:** Multi-event storyline steps space events with human typing rhythm (`typing_cadence()`) — Gaussian inter-action delays (~1.5s mean) with 15% chance of thinking pauses (3-12s). Single-event steps are unaffected.

**Day-of-week variation:** Activity multipliers scale by weekday (Monday 1.15x login storms → Friday 0.85x early departures → Saturday/Sunday 0.05-0.08x near-zero). Non-IT personas are skipped entirely on weekends; only sysadmin, security_analyst, and help_desk remain active.

**Stale account enrichment:** Disabled accounts generate four types of evidence: failed network logons (15%/hour), Kerberos pre-auth failures on DC (5%/hour, status 0x12 KDC_ERR_CLIENT_REVOKED), scheduled task failures with batch logon (3%/hour), and service startup failures at scenario start (2%, first hour only).

**Legitimate lateral movement:** 26 patterns of inter-server traffic are auto-generated based on environment topology — backup agents, monitoring, AD replication, app-to-database connections, config management, etc. Patterns are conditional on the infrastructure (file servers, DCs, Linux hosts) and gated by time-of-day (app traffic peaks during business hours, backup traffic peaks overnight).

**Network-level red herrings:** Three suspicious-but-benign network patterns supplement the existing host-level red herrings: high-entropy DNS queries to CDNs/DoH providers, unusual outbound connections to dev tools/cloud regions/backup sync, and scheduled vulnerability scan bursts.

**Data-driven identity pools:** `public_identity_profiles.yaml` is the scenario-scoped canonical registry for generated Internet identities. Immutable bindings join semantic role, provider, IP, forward/PTR names, TLS profile, and persona/User-Agent traits once using stable semantic keys. Default scanner, authentication, C2, human, crawler, API-client, ordinary-responder, CDN, DNS, NTP, and mail pools are disjoint unless provider infrastructure is explicitly shared. Scenario-authored IPs/domains remain authoritative and contradictory cross-role reuse is diagnostic. Other overlay-aware YAML files continue to own baseline email local parts/domains, suspicious-benign targets, and command placeholders.

**Entity lifecycle validation:** StateManager tracks per-system boot times and validates that process injection events (Sysmon 8/10) target existing PIDs. Warnings are logged for impossible sequences without blocking generation.

**DNS before baseline connections:** System traffic TCP connections (SMB, Kerberos, LDAP, database) emit DNS queries via the causal expansion engine before each connection, with per-host DNS caching (TTL 60-600s) preventing duplicate queries. ~2% of connections are intentionally direct-IP to simulate hardcoded infrastructure configs. Scenario system IP→FQDN mappings are registered at setup time so DNS queries resolve to correct hostnames. Reusable domain↔IP data lives in `dns_registry.yaml`; scenario-specific host/IP ownership lives in `environment.network_identities`, an in-memory overlay that wins for that scenario without mutating config files. The DNS registry loader builds REVERSE_DNS, FORWARD_DNS, and tag-based lookups, while `ScenarioNetworkResolver` resolves authored identities/hosts before package DNS and stable fallback. External connections use domain-first selection via `pick_domain_and_ip()` or an explicit scenario identity; hostname is resolved once at the top of `generate_connection()` and shared by causal DNS expansion, SSL SNI, and proxy rendering. Background HTTPS traffic (Windows Update, Ubuntu packages, CRL checks) uses tag-based selection from the reusable registry. Storyline connections to raw C2 IPs skip DNS emission (realistic for direct-IP C2 beaconing).

**Baseline traffic affinities:** `baseline_activity.traffic_affinities` lets scenarios add benign population traffic to named network identities without turning it into storyline or red-herring ground truth. Web affinities route through browser-session generation and may use route profiles, where each route owns its valid methods, statuses, body sizes, and content type. Generic connection affinities route through canonical network-connection generation so Zeek, proxy, eCAR, DNS, TLS, firewall, and NAT evidence stay correlated by construction.

**Per-system session management:** `WorldPlanner` checks for active sessions on the specific target system before generating processes. If no session exists, it bootstraps a context-aware session (interactive for a user's primary workstation, network for remote process execution, SSH for Linux admin access, RDP for Windows remote admin). This prevents processes appearing on systems where the user has no corresponding logon/session evidence and keeps session ownership consistent across baseline and storyline paths.

**Process→network correlation:** Baseline process creation triggers correlated network connections when the executable normally generates traffic (browsers→HTTPS, Office→cloud, DB clients→SQL, dev tools→registries). 60% emission probability with process PID carried for eCAR FLOW correlation.

**Linux syslog depth:** Linux hosts generate 18 categories of syslog messages including SSH login/key exchange (70% key / 30% password), package management (apt-daily / dnf-automatic), systemd timer execution, logrotate file detail, and sparse journald housekeeping — alongside existing systemd lifecycle, cron, UFW, logind, snapd, NTP, and other daemon messages. Journald capacity/vacuum/rotation messages are scheduled as per-host housekeeping episodes instead of ambient filler, and polkit desktop authentication-agent churn is restricted to desktop-capable Linux hosts while server-side authorization messages remain rare and service-action oriented.

**Centralized image path resolution:** `resolve_image_path(exe_basename, os_category)` in `application_catalog.py` is the single source of truth for bare-name → full-path resolution. All fallback code paths (parent chain creation, connection process creation, Sysmon rendering) call this instead of hardcoding System32. The function checks the application catalog first (user apps → Program Files/AppData), then a curated set of known system binaries (→ System32), and only uses System32 as a last resort for truly unknown executables.

**Persona-aware application filtering:** The application catalog enforces role-appropriate software distribution. Each app declares which personas may use it (e.g., kubectl → `[developer, sysadmin]`). The legacy `PROCESS_TEMPLATES` fallback is restricted to `process_system` only — user app/code/build/query categories always go through the persona-filtered catalog path.

**Bidirectional traffic profiles:** Role-based traffic profiles in `traffic_profiles.yaml` define both `outbound` (connections the host initiates) and `inbound` (connections the host receives). The `role` field names the other end of the connection in both directions. Inbound traffic flows through the same visibility engine and firewall policy evaluation as outbound — DMZ hosts receive external HTTPS traffic while internal servers only receive connections from other internal roles. The unified `_resolve_role()` method handles both directions, resolving role names to concrete IPs while excluding the local host.

**Command pool diversification:** Process templates use `{placeholder}` syntax across all categories (not just queries). Parameterized values include project paths, solution names, document names, build configs, Git branches, and internal URLs. `{username}` substitution provides per-user path affinity.

Compiled application descriptors retain bounded child image/command pairs from the existing catalog `children` field. The deployment registry materializes a selected helper only for the exact eligible parent assignment and an image present in that installation. Shared scoped parameters and principal presentation remain frozen; mutable catalog lookups cannot replace them. Old packed descriptors without children remain readable. This query allocates no process: the calling action bundle must own selection, live parent binding, source timing and termination. The Mac GUI baseline consumes existing spawn-rule child names, count caps and delay ranges, checks the exact installed parent and session deadline, and calls the ordinary process-execution owner for each selected helper. The session owns termination; collection gaps do not determine whether a helper exists. Chrome provides the initial bounded profile. These modeled delays do not claim measured browser behavior or helper network attribution.

**Rule-based process trees:** Parent-child relationships are defined in `src/evidenceforge/generation/activity/spawn_rules.yaml` — a data-driven mapping of which processes can spawn which children, with command-line templates, lifetime metadata (long/short), and spawn delay ranges. The `_resolve_parent()` method on ActivityGenerator transparently finds an existing valid parent from the user's process history or auto-creates intermediate chains (e.g., explorer→powershell→dotnet.exe) with realistic backward timing. Long-lived parents created early in the scenario (first 30 minutes) have a 70% chance of being registered as pre-existing (no Sysmon Event 1 emitted). Depth is limited to 3 auto-created levels. Falls back to legacy `_select_parent_pid()` for processes not in the rules. `ProcessContext.parent_command_line` is populated from the parent process's StateManager entry.

**Windows maintenance cadence:** Baseline Windows scheduled/background utility launches are data-driven through `system_processes.yaml`. Scheduled-task entries can declare optional selection weights, host-type eligibility, per-host window caps, and cooldowns, while the generator applies executable-specific lifetime profiles for common maintenance tools such as `CompatTelRunner.exe`, `usoclient.exe`, `MpCmdRun.exe`, and `cleanmgr.exe`. Remote/admin command parents are resolved by execution family above generic process-tree selection, preferring concrete owners such as live `PSEXESVC.exe`, `WmiPrvSE.exe`, Task Scheduler, service/SCM context, or PowerShell/WinRM when the command shape indicates them.

**Duration-stable PID allocation:** `StateManager` advances Linux through an unbounded logical
position and renders that position into the exclusive `pid_max` ring `500..4,194,303`. A
high-to-low rendered transition is therefore an explicit wrap, not a chronology failure. Windows
keeps its multiples-of-four distribution and renders through the modeled `4,000..65,532` ring.
Both policies probe live reservations on every candidate, so neither can overwrite a running
process. A rendered PID is reusable only after natural wrap and after the prior canonical or
transient lifetime has ended; fixed boot processes remain reserved for the host lifetime.

The engine advances a PID-allocation watermark after each generated hour. Because baseline and
session planners can visit canonical process starts out of traversal order, a fixed 24-hour
scheduling horizon remains open. Detailed temporal allocations, same-timestamp ordinals, and
transient reservation intervals exist only in that horizon. Sealed history collapses to one
greatest logical position per host, and allocation behind the watermark is an internal ordering
error. The fixed weekly hidden-churn table, per-host policy state, active-process map, and open
window are the only allocator-retained structures; none grows with elapsed scenario duration.

Process helper state follows the same instance boundary. Source create/terminate timestamps,
connection holds, foreground finalizers, module deduplication, and termination deduplication use
`(host, PID, process start)` or object identity and are pruned at the allocation watermark. The
separate 48-hour ended-identity snapshot remains bounded and exists only for legitimate late
source references.

**Per-user bash history:** Baseline SSH sessions to Linux servers generate organic admin commands for realistic admin users, creating per-user `<username>.bash_history` files on all Linux hosts. Storyline process events inject 0-3 organic noise commands (pwd, ls, id, w, df -h, etc.) around each attack command via `generate_bash_command_with_noise()`.

### Key Patterns

**Scoped deterministic RNG:** Generation uses explicitly scoped stable seeds and deterministic substreams. Never use Python's process-randomized `hash()` or a thread scheduling identity as a reproducibility key. LogonID generation uses per-host RNG seeding (`_stable_seed(f"logon_ids_{hostname}")`) to ensure unique LogonID sequences per system.

**Discriminated unions:** Storyline event specs use Pydantic discriminated unions — `type: "process"` selects `ProcessEventSpec`, `type: "logon"` selects `LogonEventSpec`, etc. This provides compile-time-like type safety for YAML input.

**Format groups:** The scenario declares `"zeek"` → the source catalog expands it to 16 concrete formats. Sensor selections resolve through the same catalog; configured visibility determines which evidence is emitted.

**Windows EventRecordID ordering:** Events are buffered as raw dicts, sorted by timestamp on flush, then assigned sequential EventRecordIDs. This matches real Windows behavior where RecordID always increases monotonically with time.

## Modeled macOS foundation

Modeled platform classification is centralized in `utils/platforms.py`; generation, validation, source admission, deployment and evaluation share it. Mac boot applications and terminal ancestry come from the application catalog. Local accounts, session reuse, PID/thread allocation and source timing remain owned by the existing world/state/process layers. The behavior manifest includes the classifier and declares changes independently of the product version.

`zsh_command` is an internal canonical interactive-command occurrence with Auth, Shell and source Host contexts. The generator must establish a live shell in the correct session before dispatch. `ZshHistoryEmitter` reuses the durable history journal and projects the bounded extended incremental profile; it creates no process, session, timestamp or workload truth. Native ES and selected Unified Log producers share the qualified canonical process/session owners described below. The current source also adds bounded native regular-file operations; see the filesystem section and [Mac guide](macos.md) for scope.

### POSIX process source publication

An explicit State `fork_process` plan authenticates fork provenance separately from a generic process start. The internal `process_fork` occurrence carries the inherited parent execution as actor and the new child lifetime as subject. Dispatcher coverage requires exactly one matching fork observation; generic creates cannot hide a fork or be relabeled as one. The source helper allocates no identity. Exact singleton publication, filtering, source timing and lost-return recovery use the existing cohort infrastructure. eCAR renders `PROCESS/CREATE` with `operation=fork`, child `execution_id` and `parent_execution_id`. Qualified native ES and Mac SSH receiver producers consume these authenticated process facts; generic starts do not acquire fork provenance. Fork provenance is a transient authenticated plan fact; runtime identity history and checkpoint schemas remain unchanged.

`generation/actions/macos_ssh_receiver.py` coordinates the process-side Mac startup from preallocated session/receiver identities and compiled catalog descriptors. Its eleven ordered phases retain exact source receipts across failures and expose final process roles only after publication. Timing allocation, transport/session admission, durable startup continuation and receiver-close integration belong to the enclosing SSH owner. Supported receivers are authored through `ssh_session`.

A staged Mac SSH receiver keeps its occurred process activity at bootstrap while a separate lifecycle hold retains it through transport close. The authenticated start batch derives this exception from its exact transport role and Mac audit identity; ordinary SSH/RDP activity retains its existing close frontier. SSH-manager and lifecycle retention deadlines must agree independently of activity. This lets the process coordinator apply earlier exec/credential phases without weakening early-close protection.

The final Mac login-shell exec atomically installs the existing `session_shell_pid` through the authenticated live-session role patch. It requires the same-cohort execution, authenticated user credentials, receiver ancestry and session timing; it preserves the transport/process-tree owner and all other roles. Exact source recovery cannot repeat exec or reassign the shell. State checkpoints already preserve this field; unfinished startup still must drain before a checkpoint can be accepted. This is an internal binding, not an additional authored event type.

SSH descendant teardown compares the original executable with immutable lifetime identity and the active executable/ordinal/principal with the current execution view. A legitimate exec therefore preserves children-first cleanup, while a State-only execution missing its lifecycle publication is rejected. Existing descendant ownership and source recovery remain authoritative.

The shared `ssh_logout_occurrence` projection consumes exact session and source-tuple facts. Linux retains its PAM observation; Mac supplies canonical/eCAR logout with no Syslog context. Exact Mac logout admission checks the live SSH audit owner and modeled PID namespace before State closure. Source recovery uses the committed receipt after the session has ended. This does not claim a native Mac logout message or enable receiver authoring; the enclosing SSH continuation still must coordinate startup, application retirement and close.

The close plan has distinct Linux and Mac authentication facts. Mac retains common phase timestamps and compiled initial/final receiver images; it has no PAM seed or logind-removal time. The existing SSH checkpoint journal preserves historical Linux rows byte-for-byte and adds a tagged `macos-v1` authentication row; unsupported tags fail decoding. Mac continuations reject the Linux-only logind phase, including restoration. Exact Mac receiver/descendant process closure verifies the live audit origin, session and transport role before commit; receipt recovery works after process State has ended. The shared close executor consumes these facts for children-first teardown, application retirement and canonical logout; Mac paths omit SIDs and skip Linux logind. The typed close journal round-trip and receipt recovery are tested against committed transport/startup State. The existing pre-reserved SSH continuation now retains an optional Mac startup request and its one-shot coordinator. It drains startup after transport binding, before immediate close and even when deferred close is not yet due. Failed source publication reuses the exact coordinator; checkpoints reject unfinished startup and serialize no capabilities. Restored Mac journals verify canonical audit ownership, receiver execution and initial shell/parent roles. An originally absent eCAR sink is valid for this Mac owner and cannot be introduced mid-session; Linux absence rules are unchanged. Private receiver preparation now resolves the explicit local account, `_sshd` service account, live modeled launchd and effective compiled helper/shell descriptors. It enriches the same staged session with Mac audit ownership and binds startup to its reserved close continuation before transport commit. Ten variable helper delays use the existing timing relationship schema (`macos.ssh_receiver_stage`) and exact preview/replay audit, within the shared authentication/readiness budget; they are modeled, not empirical. A selected visible sink must still attest positive rows, while the authenticated Mac transport/process/session cohort permits source omission, including zero collected rows and lost-return recovery. Linux/RDP proof requirements are unchanged. Private source-client composition now preflights receiver accounts, ancestry, timing and close capacity before requesting the existing source process/session owner. As in RDP, a source prerequisite commits separately before the exact transport/receiver transaction; receiver rollback does not claim to undo that source action. Real modeled Mac boot processes carry explicit root credentials. Mixed-platform clients and missing endpoint collection are tested. Supported `ssh_session` authoring routes through that startup/closure owner with checkpoint/replay support; SCP/SFTP receiver helpers remain unavailable.


The same POSIX helper projects an existing process termination through the exact `process-exit:{object_id}` cohort. The current execution, host, integrity and close time must match authenticated State; lifecycle holds still prevent early closure. The singleton carries no unrelated mutations or effects. Omitted collection and recoverable sink delivery preserve one canonical close. It reuses eCAR termination without inferring a native ES exit status. Optional `PosixProcessExit` preserves an explicit normal exit or signal/core result in the authenticated close plan, canonical process context and retained ended-process row. Omitted results remain unknown; signal delivery is not terminal proof. The ES codec's bounded Darwin wait-status conversion does not enable native exit generation.

Optional `ProcessIdentity.arguments` retains an exact POSIX argv per execution. Known arguments must match their canonical shell-quoted display command; no owner reconstructs them from display text. Fork inherits known argv and exec replaces it, retaining prior snapshots. Loaded launchd activation checks the existing definition's vector. StateManager head schema 6 uses running-process v9 and process-identity v5 records, with explicit migration of older individual records to unknown argv/outcome rather than fabricated defaults. The 256-argument/64-KiB argv budget is a modeled admission limit. Environment, cwd/file metadata, descriptors and complete native snapshots remain separate ES integration requirements.

`generation/actions/posix_process.py` projects State-owned before/after snapshots into internal `process_exec` occurrences. `events/process.py` verifies their lifetime, execution ordinal, host, contexts and dependent lifecycle. Identity planning preserves the explicit pre-exec actor and post-exec subject. The dispatcher requires exactly one matching source member per authenticated exec transition; generic compatibility dispatch, substituted snapshots, duplicate members and unrelated source contexts are rejected. Publication uses the existing all-owner cohort, timing, observation and recovery mechanisms. eCAR renders the documented `PROCESS/MODIFY` extension; no Windows/Linux-native or ES/Unified Log rows are inferred. Credential-only transitions use their own authenticated State patches, described below.

Source-timing checkpoint schema 4 adds a bounded execution-observation index. It prevents a new image's dependent rows from rendering before its visible exec, including after checkpoint restoration, and orders repeated execs after earlier process observations. The owner uses existing configured source latency and repair semantics; these are modeled timings, not measurements. Old checkpoint heads fail through the existing schema diagnostic. Authored scenarios, configuration fields and product version remain unchanged. Singleton exec cohorts also support exact eCAR publication and zero-row collection outcomes; sink recovery reuses the committed occurrence rather than executing again.

Internal Mac `process_audit_bind`, `process_privilege_drop` and `process_service_drop` observations bind one-to-one to the existing authenticated State activity patch. The shared POSIX occurrence helper preserves before/after identity roles; compatibility dispatch and unrelated or missing source members are rejected. Exact singleton publication reuses the built-in eCAR sink, omission and recovery contracts. No native callback sequence is inferred. A bounded source-timing index keys credential visibility by source, execution identity, principal and credential snapshot, preserving historical attribution within one execution. It participates in rollback, retention and source-timing checkpoint schema 5; incompatible older heads use existing diagnostics. Mac receiver admission remains gated on receiver role materialization and full lifecycle integration.

Pre-authentication Mac service children have a separate bounded State credential transition. The canonical owner validates the current and fork-time parent identities, preserves the current execution and thread identities, and records the transition ordinal so historical executions retain their original credentials. It cannot adopt an authenticated audit origin. The source projection uses the shared eCAR credential-extension contract. StateManager checkpoint schema 6 and running-process record v7 retain the service-drop history; v6 records upgrade with no invented transition. Lifecycle bootstrapping after an unregistered exec now fails explicitly rather than resetting the execution ordinal. Register the initial process and publish later transitions through lifecycle authority.

Bounded Mac receiver authoring now routes `ssh_session` through the shared exact executor. It requires an explicit arm64 workstation and a modeled local actor; existing service-capability validation still applies. Calls lacking a close flag install the existing deferred bundle-owned continuation. Authoritative paired logout retains its existing `SessionEndPlan` in the exact SSH continuation; the authored logoff executes that continuation after verifying the session, actor, target and deadline. Automatic watermarks retain this owner without closing it early. The checkpoint journal preserves existing 31-field rows and adds the end plan only for authored Mac closure; restoration validates the same live State owner. SCP/SFTP receiver helpers remain rejected. WorldPlanner uses the completed Mac startup shell role and never invokes Linux shell bootstrap for Mac sessions. Deadline planning uses the actual receiver platform for negative clock bounds and both endpoint platforms for positive bounds; default Linux callers retain their prior inputs. No new configuration field or native SSH message is introduced. Earlier primitive-level admission limitations above describe their individual scope; this integration owns public receiver admission.

The internal `macos_workspace_request` occurrence separates session intent from native observation. The shared auth/session executor emits it after a new local interactive Mac login and reuses the existing durable login-publication flag for session reuse. `MacosWorkspaceRequest` freezes the subject session and optional exact loginwindow writer observation. The host `MacosUnifiedLogEmitter` projects these facts into the bounded UTC export without allocating identities or mutating State. SourceCatalog admits only Mac hosts; source observation and timing own missingness, delays and host clock offsets, while canonical Mach uptime remains unchanged. `macos_unified_log_profiles.yaml` uses the existing immutable overlay provider, and host emitter checkpoint/sort mechanisms own durable output. The separate bounded policy-refusal family is described below; other native event families remain unavailable.

The qualified SSH authentication source is a facet of the native receiver's existing `process_audit_bind` occurrence at successful authentication. `MacosSshAuthentication` freezes the subject SSH session, root pre-adoption writer and actual transport peer. The credential transition keeps its before/after process roles and process lifecycle, and adds the session role. Its State cohort authenticates the exact audit binding and session activity patch. ULF and eCAR use one exact publication journal, including filtering, partial sink failure and lost-return recovery. A static main-image callsite may explicitly carry the private-data flag and modeled main-image backtrace offsets; renderers do not derive frames, allocate writers or change message privacy. Both PTY modes share this producer. Password intent uses the observed keyboard-interactive/PAM payload. Plain public-key intent uses canonical key type/SHA256 fingerprint and source-derived text from the same Apple OpenSSH auth_log/%.500s logger; its semantic basis is recorded separately from the local PAM reference. Unknown or certificate keys produce no invented native row. The shared SSH client-identity owner supplies canonical Base64 fingerprints to every source. Ordinary daemon verbosity is retained; verbose session messages, other unqualified SSH messages and launchd ULF remain gated.

### Authored Mac system-job ownership
The `macos_launch_item` coordinator composes explicit root/system-domain file and lifecycle stages through existing owners. The shared runtime content registry owns definitions and placement removal; the service registry owns loaded snapshots; process/group transactions own activation, exit and unload. File stages use the finite `macos_launch_item_file` effect owner with exact occurrence cardinality and normal audit reconciliation, not an audit exemption. Registration and dormant unload create no fabricated source occurrence. An exact running caller is required even when State retains an exited identity for historical correlation.
The explicit `root_xpcproxy_v11` preset freezes its clean environment into the file and loaded
definition. `MacosSystemJobStartup` reuses the existing retained Mac phase journal for a root
launchd fork/xpcproxy exec, setsid and a selected installed true or OS-inventory exec. The service authority binds the already
published current process/group under State-to-registry lock order; it cannot redispatch a birth.
Pending phases block checkpoint capture. Hydration validates the post-fork group creation time
against the current execution, while legacy aggregate definitions retain their original contract.
Authored entries inside warm-up execute in their indexed pass before collection, with ordinary
pre-window source suppression; collection does not invent retrospective starts.
Mac-containing baseline passes merge due authored owners with user-activity
timestamps before realization. Future authored transitions remain pending until
their own time. Mac final-pass process families admit starts with existing
lifetime ownership, while other unbounded families retain their gates. The
process scheduler rejects optional starts displaced beyond the collection end.
Terminal catalog activity enters the same native startup/reuse owner as commands.
Ground truth preserves canonical timestamp precision and marks pre/post-window
occurrences unobserved; a logoff with no matching session is an explicit no-op.
ES collector connections bind exact modeled executions. The current catalog selects macOS
27 arm64 v11 process and bounded regular-file events; retired targets reject independently of
output selection. The modeled boot collector, client inventory, counters and clock share
checkpoint ownership. Exact publication freezes native facts with State/lifecycle/artifact
commit. Exec needs explicit qualified entitlements and complete descriptors; exit needs a
completed outcome. Supported local/Finder/terminal/Chrome/Code/SSH producers supply their
own facts rather than inheriting blanket qualification. Historical wire decoding is separate
from active admission; unknown facts never become fabricated source rows.

The frozen Mac execution policy can select `ssh_command_descriptors: standard_pipes`.
The authenticated SSH start batch reserves three distinct pipe identities in the existing host
namespace and commits them with the session. `MacosSshCommandStreams` owns these channel streams;
it is separate from a shell or helper's complete FD inventory. A qualified external-command exec
may consume fd 0/1/2 after an exact fork from the bound login shell with known terminal absence.
It preserves a known inherited table instead of replacing it. The shell's unknown table and the
child's pre-exec history remain unknown. Later commands reuse channel pipes, and native ES exec
renders the resulting canonical table. Allocation, validation, rollback and source publication
use the existing session/process journal. StateManager schema 9 and active-session record v3
retain streams through recovery; older no-stream records retain their v2 encoding and unknown
semantics. There is no new pipe registry or source-dependent allocation. Human-reviewed own-process
comparisons support the bounded post-exec layout, not sshd internals, PTY generation or native
export timing; see the [SSH reference worklog](worklog/2026-10-26-macos-ssh-descriptor-reference.md).

Ordinary Mac termination requests can carry an explicit `PosixProcessExit` and exact expected
live execution. The occurrence and State plan publish the same result atomically through the
existing lifecycle/native journal. A separate natural-command-completion marker permits the
frozen execution policy's exact `command_completions` argv rules. Current policy supplies nominal
zero outcomes only for `id`, `sw_vers` and `sw_vers -productVersion` at their enumerated absolute
paths. The producer validates the first exec, known argv/script absence, account, installed
content and completion window. Session teardown and timing-truncated closes remain unknown;
other invocations get no success fallback. Deferred authored completion retains exact lifetime
and execution IDs in the existing engine queue. Older policy/queue inputs keep unknown results.
Foreground close admission checks immutable birth image and current runtime image/ordinal
separately. See the [completion worklog](worklog/2026-10-26-macos-command-exit-outcomes.md).

The frozen execution policy explicitly enables one audit origin per modeled normal-user local
GUI authentication. The auth bundle allocates the origin and session atomically through the
existing host-local audit namespace; GUI and SSH origins share that allocator. A local GUI
session has no Windows desktop session ID. Explicit user launches consume the authenticated
account's origin, while ordinary children inherit their parent's credentials. A new GUI login
allocates a new origin independently of terminal POSIX sessions/groups. Known foreign audit
origins cannot be overwritten by that clean-launch producer. Older frozen policies and already-materialized unknown origins
remain unknown. Recovery validates local authentication, UID ownership, chronology and unique
audit ownership across active and retained sessions. The bounded human-reviewed macOS 27 iTerm2
experiment verifies these identity relationships, not native GUI startup records, responsible
ownership or the terminal application's complete lifecycle.

An explicit GUI exec adoption is a distinct authenticated transition. A live canonical
`/usr/libexec/xpcproxy` owned by the exact local GUI session may replace its image with a regular
app, adopt that session's audit origin, retain POSIX credentials/session, form its own process
group and become self-responsible. The State cohort binds the exact session, snapshots and group
reservation effects; rollback/checkpoint history preserve both sides. Ordinary exec cannot use
this exception without that authority. Complete facts render through existing ES publication;
unknown launcher/exec metadata stays unavailable. This internal transition does not turn generic
GUI births into native execs or add an authored launch-method field. See the
[Finder contract](design/macos-workstation-feasibility/gui-launch-reference/finder-relationship-contract.md).

The modeled local terminal chain can explicitly assign the app lifetime as the responsible
owner of its login, shell and command descendants. That fact is carried by the existing process
request/State contract, participates in stable intent identity and survives existing checkpoint
encoding. Unknown/reused unqualified app ownership is not rewritten. Literal shell children,
including a shell with a quoted command input, reuse the same canonical fork/exec and native
publication owner as non-PTY SSH commands. Parsing preserves literal argv only; it performs no
expansion or inner-command execution. Session teardown validates the lifecycle current runtime
view while preserving the immutable birth image and lifetime identity.


The internal `macos_policy_refusal` occurrence is produced only by an explicit authored `process.outcome: policy_refused`. The process-policy action bundle plans and commits an authenticated State cohort allocation, then publishes through the ordinary dispatcher. `MacosPolicyRefusalTarget` is an attempt identity, not a `ProcessIdentity`: its shared-namespace PID is reserved at the observation instant without claiming a birth or lifetime. State retains a bounded exact target/initiator/logging-TID receipt and checkpoints both it and the allocator state. `MacosKernelLogObservation` binds the host boot to its kernel writer and distinct deployment-owned AppleSystemPolicy image. Its source projector renders PID/UID zero and the absolute-style Default/log tracepoint using explicitly modeled profile offsets. Ordinary collection, timing, host sorting and checkpoint spools own export. No eCAR create or ES fork/exec/exit is requested. The pre-child `denied` and returning `exec_failed` paths remain separate; no refusal cause or target exec stage is inferred.

### macOS native process source delivery

Public generation retains immutable, unsequenced ES process and bounded filesystem facts in a private
source ingress journal committed with the canonical action cohort. After all canonical producers
and terminal recoveries finish, it streams those snapshots in occurrence order through the strict
collector registry to allocate source-local and global sequence numbers. Canonical execution order
therefore cannot move native timestamps or regress delivered source time. Unsupported/filtered
phases advance source counters without inventing native records. The internal snapshots use the
incremental emitter spool checkpoint contract and are removed before bundle completion. Legacy
checkpoints preserve their immediate-delivery mode; direct ordered collector APIs are unchanged.


### macOS bounded filesystem publication

`MacosFilesystemActionBundle` accepts explicit canonical create/close/rename/unlink facts
and uses the shared State/artifact/timing/effect/exact-source publication journal. It does
not reinterpret a final-size generic file write as a native empty create. File/content
versions, volume/device/inode, placement, caller execution and native stat phase are owned
before rendering. eCAR FILE/CLOSE is an explicit EvidenceForge extension alongside the
shared CREATE/RENAME/DELETE projections; native ES uses its qualified v11 payloads.

`generation/macos_filesystem_workload.py` is the ordinary baseline caller. It samples a
bounded configured document page for eligible live Code mains, serializes the save phases,
and checks the whole activity against process/session/window admission. In-place writes
retain file identity; atomic saves allocate a new object and rename over the prior placement;
cleanup withdraws the exact current placement. These save choices are nominal workload policy,
not a measurement of Code internals or APFS allocation.

State owns host-local monotonic runtime inode allocation and mutable directory facts (256
directories per host, 128 retained observations per directory). Fork/exec reobserves current
stat while preserving immutable directory identity and historical execution snapshots. State
head v14 checkpoints the new maps and restores v13 with empty maps while retaining its process
census. Artifact checkpoints retain current placements/leases. Version numbers elsewhere in
this document describe individual earlier migrations rather than the current global head.

Rollback restores directory/inode state with failed canonical file publication. A committed
phase retains its exact source receipt; source-tail retries neither repeat the file operation
nor resample activity. Unfinished filesystem pages block the activity checkpoint barrier.
Current-placement leases protect the latest file and retire independently of loaded-image
leases. Native file records use the same chronological ingress/counters as process records,
without becoming process-census births or a claim of complete filesystem capture. Existing
SMB/download/launch-item effects do not automatically acquire this native projection.
