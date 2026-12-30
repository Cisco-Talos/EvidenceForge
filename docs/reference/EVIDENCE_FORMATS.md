---
description: "Evidence Formats Reference"
---

# Evidence Formats Reference

Ground-truth artifacts, prevention, observation, execution identities and source-clock
reconciliation are documented in [the deterministic ground-truth contract](ground-truth.md).

This document lists every evidence type EvidenceForge can generate, where to find it in the output, and any known limitations.

## Contents

[Platform/source matrix](#platform-and-source-matrix) · [Output layout](#output-directory-structure) · [targets](#output-targets) ·
[email](#email-artifacts-and-zeek-smtp) · [Windows Security](#windows-security-events) ·
[Sysmon](#windows-sysmon-events) · [Zeek](#zeek-network-logs) ·
[eCAR](#ecar-format-simulated-edr-telemetry) · [Linux syslog](#linux-syslog) ·
[bash](#bash-history) · [zsh](#zsh-history) · [IDS](#snortsuricata-ids-alerts) ·
[Cisco ASA](#cisco-asa-firewall-syslog) · [web](#web-access-log) ·
[proxy](#http-proxy-log) · [Mac ULF](#macos-unified-log-ndjson) ·
[Mac ES](#macos-endpoint-security-ndjson)

## Platform and source matrix

This reference describes the current source checkout. Release notes define a published
installer's capabilities. The simulated platform is independent of the generation host;
macOS generation currently admits only macOS 27 arm64 workstations. See the
[Mac guide](../macos.md) for its scope.

| Canonical format ID | Windows host | Linux host | Mac host | Other source owner |
| --- | --- | --- | --- | --- |
| `windows_event_security` | Yes | — | — | — |
| `windows_event_sysmon` | Yes | — | — | — |
| `ecar` | Yes | Yes | Yes | Object families vary by platform. |
| `syslog` | — | Yes | — | Linux syslog, including eligible Samba server audit. |
| `bash_history` | — | Yes | Explicit interactive Bash | A live interactive shell owns submissions. |
| `zsh_history` | — | — | Yes | Bounded interactive zsh history. |
| `macos_endpoint_security` | — | — | Yes | Qualified v11 process and bounded regular-file observations. |
| `macos_unified_log` | — | — | Yes | Selected workspace, policy-refusal and SSH authentication messages. |
| `web_access` | `web_server` role | `web_server` role | — | Server-side HTTP evidence for clients of any supported OS. |
| `proxy_access` | `forward_proxy` role | `forward_proxy` role | — | Proxy-side evidence for configured client routing. |
| `zeek_*` (16 concrete formats) | — | — | — | Network sensor; any eligible simulated OS's visible traffic. |
| `snort_alert` | — | — | — | IDS sensor; fast-format Snort/Suricata alerts. |
| `cisco_asa` | — | — | — | Firewall sensor/control point, independent of endpoint OS. |

The `windows` group expands to its two Windows formats; `zeek` expands to the
16 concrete formats listed below. Email `.eml` artifacts and their manifest are
scenario-wide artifacts rather than another `output.logs` format.

Selection controls enabled renderers, not guaranteed presence. Source deployment,
roles, activity, collection and network visibility decide whether records exist.
For example, a Mac accessing a Windows SMB server can leave Mac endpoint records,
Windows server audit and sensor-local Zeek records, without Windows logs on the Mac.
A source's generation support is separate from external parser/normalization support.

## Output Directory Structure

One generation run emits one output target. The tree below shows default,
SOF-ELK®, and Splunk target-specific files where they differ; they are not
emitted together.

```
output/
  GROUND_TRUTH.json                        # Canonical machine-readable ground-truth document
  GROUND_TRUTH.md                          # Human-readable answer key rendered from the JSON document
  OBSERVATION_MANIFEST.json                # Source-observation manifest for eval
  ARTIFACTS_MANIFEST.json                  # Generated artifact manifest, when artifacts exist
  COLLECTION_PROFILE.json                 # Blind-safe collection/export semantics
  STORAGE_MANIFEST.json                    # Compiled host-file/SMB storage model, schema v3
  OUTPUT_TARGET.txt                        # "default", "sof-elk", or "splunk"; missing legacy marker means default
  RESOLVED_SCENARIO.yaml                   # Authoritative self-contained generation input
  GENERATION_MANIFEST.json                 # Run identity and hashes; written last
  ENVIRONMENT.md                           # Optional authored collateral; generation does not create it
  artifacts/
    email/
      <artifact-id>.eml                    # Optional RFC 5322 message artifacts
  data/                                    # Generated logs for every output target
    <hostname.domain>/                     # Per-host directories (FQDN)
      windows_event_security.xml           # Windows Security XML document, or splunk XML event stream
      windows_event_sysmon.xml             # Sysmon XML document, or splunk XML event stream
      ecar.json                            # Simulated EDR telemetry in eCAR format (NDJSON)
      macos_endpoint_security.ndjson       # v11 process and bounded file events
      macos_unified_log.ndjson             # Selected workspace/policy/SSH messages
      syslog.log                           # Linux syslog (default/splunk target; RFC5424)
      bash_history/<username>.bash_history # Per-user explicit Bash history (Linux/Mac)
      zsh_history/<username>.zsh_history   # Mac extended incremental history
      web_access.log                       # Web server access log on web_server hosts
      proxy_access.log                     # Forward proxy access log on forward_proxy hosts
      <year>/windows_event_security_snare.log # Windows Security Snare/RFC3164 (sof-elk target)
      <year>/windows_event_sysmon_snare.log   # Sysmon Snare/RFC3164 (sof-elk target)
      <year>/syslog.log                    # Linux syslog (sof-elk target; RFC3164)
    <zeek-directory>/                         # Per-sensor directories (network)
      conn.json                            # Zeek conn.log (NDJSON)
      dns.json                             # Zeek dns.log
      http.json                            # Zeek http.log
      smtp.json                            # Zeek smtp.log
      ssl.json                             # Zeek ssl.log
      files.json                           # Zeek files.log
      ...                                  # Other Zeek logs
    <ids-directory>/                     # Per-IDS-sensor directories
      snort_alert.log                      # Snort/Suricata IDS alerts
    <fw-hostname>/                         # Per-firewall-sensor directories
      cisco_asa.log                        # Cisco ASA firewall syslog (default/splunk target)
      <year>/cisco_asa.log                 # Cisco ASA firewall syslog (sof-elk target)
```

## Output Targets

`eforge generate --target default|sof-elk|splunk` selects the on-disk rendering and
layout inside the generated `data/` directory for tools that expect different
formats. Scenario YAML and `--formats` remain canonical: request
`windows_event_security`, `windows_event_sysmon`, `syslog`, `cisco_asa`, and so
on, then choose the target at generation time.
When `OUTPUT_TARGET.txt` is missing, `eforge eval` treats the dataset as
legacy/default output.
For practical ingestion and validation guidance by target, see the
[Output Target Ingest Guides](https://github.com/Cisco-Talos/EvidenceForge/blob/main/docs/output-targets/README.md).

`COLLECTION_PROFILE.json` at the output root is a blind-safe source collection
sidecar. It records the primary collection window, selected observation profile,
source-family tail policies, and export ordering semantics without storyline
identifiers, exercise labels, ground-truth events, or scenario narrative details.

`STORAGE_MANIFEST.json` is emitted when storage is configured. Schema version 3 records bounded
host file sets once, optional share bindings, and each
volume's server platform and backing filesystem from each share's `provider`, `platform`,
`network_root`, `server_native_root`, `backing_filesystem`, `advertised_filesystem`,
`case_policy`, and `audit_profile`. Mappings retain `drive` and `mount` fields and add explicit
platform/type/root `presentations`, credential mode, and non-secret principal identity. The file
also carries deterministic catalog summaries and resolved storyline targets. A share backed by a
file set is an alias and is not counted as a second population. Canonical
share-relative paths remain SMB paths; server-local and client-presented paths are OS-native. The
manifest contains metadata only—never credentials or file payloads.

For client-file-set uploads, endpoint evidence identifies each exact local source object and a
distinct server destination object while their content identity and deterministic hashes remain
equal. The existing authenticated SMB lifecycle owns one bounded batch: client reads, per-file SMB
writes and Zeek SMB/files observations, server writes, and one terminal session/tree/transport
sequence. Moves publish the destination before retiring the local source. Retried or recovered
publication cannot duplicate operations or terminal evidence.

Current target-specific behavior:

| Canonical format | `default` target | `sof-elk` target | `splunk` target |
| --- | --- | --- | --- |
| `windows_event_security` | `<host>/windows_event_security.xml` rooted XML document | `<host>/<year>/windows_event_security_snare.log` | `<host>/windows_event_security.xml` as one `<Event>` per line |
| `windows_event_sysmon` | `<host>/windows_event_sysmon.xml` rooted XML document | `<host>/<year>/windows_event_sysmon_snare.log` | `<host>/windows_event_sysmon.xml` as one `<Event>` per line |
| `syslog` | `<host>/syslog.log` as RFC5424 | `<host>/<year>/syslog.log` as RFC3164/BSD | `<host>/syslog.log` as RFC5424 |
| `cisco_asa` | `<firewall>/cisco_asa.log` | `<firewall>/<year>/cisco_asa.log` | `<firewall>/cisco_asa.log` |
| Zeek | `<sensor>/<logtype>.json` only when Zeek sensors are configured | Unchanged | Unchanged |
| `web_access` | `<host>/web_access.log` as combined text | Combined text | `<host>/web_access.log` as Apache TA-compatible JSON |
| `proxy_access` | `<host>/proxy_access.log` as extended combined text | Plain combined text | `<host>/proxy_access.log` as Apache TA-compatible proxy JSON with CIM tagging |
| IDS, eCAR, Bash/zsh history, Mac ES/ULF | Unchanged | Unchanged | Unchanged |

---

## Email Artifacts And Zeek SMTP

When `environment.email` is configured, `email_message` storyline events and
optional deterministic background email produce SMTP route evidence through the
normal DNS and network-visibility layers. Generated artifact metadata lives in
top-level `ARTIFACTS_MANIFEST.json`; materialized email messages live outside
`data/` under `artifacts/email/`.

**Files:**

- `ARTIFACTS_MANIFEST.json` — production-facing generated artifact manifest.
  Email records live under `email.messages` for materialized and metadata-only
  messages. They record message IDs, sender/recipient metadata, subject/date,
  optional `eml_path`, and blind-safe `artifact_export_status` /
  `artifact_export_reason` fields explaining whether an `.eml` was materialized
  or the row is metadata-only. Materialized messages can also carry SHA-256
  digests for MIME attachments with literal payloads. The shared source
  agreement check uses these digests, the attachment position, and its media
  type and filename. It reports oversized messages as unavailable for this
  check. The manifest excludes storyline/internal case IDs,
  exercise verdict or classification labels, local filesystem artifact paths,
  expanded delivery recipients, or SMTP transport-route internals.
- `artifacts/email/<artifact-id>.eml` — RFC 5322 message artifacts for selected
  or storyline-backed messages.
- `<sensor>/smtp.json` — Zeek `smtp.log` NDJSON for visible SMTP transactions.
- `<sensor>/files.json` — Zeek `files.log` rows for every MIME part on plaintext
  SMTP hops, including the text body and attachments.

Zeek SMTP rows share UIDs with `conn.json`, include envelope/header metadata for
plaintext transfer, and honor STARTTLS visibility. If a client-submission or
server-to-server hop uses STARTTLS before message transfer, protected fields such as `subject`,
`msg_id`, `from`, `to`, `user_agent`, and attachment `fuids` are omitted from
the `smtp.json` row. Client submission uses port 587 and may upgrade to STARTTLS;
server relay uses port 25. Every SMTP server hop contributes a `Received` header in the
materialized `.eml` artifact.

Mailbox reads from `email_read` and automatic recipient-read behavior are opaque
TLS sessions only: IMAPS uses port 993 and OWA-style access uses HTTPS on 443.
Zeek can see DNS/connection/TLS evidence, not mailbox commands or message
content.

Exchange is modeled as a behavioral flavor for SMTP and HTTPS/OWA-style mailbox
access only. Native Exchange message-tracking or IIS/Exchange logs are not
currently emitted.

## Windows Security Events

**Default target file:** `<hostname.domain>/windows_event_security.xml`
**Default target format:** XML (`<Events><Event>...</Event></Events>`)
**SOF-ELK target file:** `<hostname.domain>/<year>/windows_event_security_snare.log`
**SOF-ELK target format:** Snare-style Windows Event Log fields inside an RFC3164 syslog envelope
**Splunk target file:** `<hostname.domain>/windows_event_security.xml`
**Splunk target format:** XML event stream (one complete `<Event>...</Event>` per line)
**Provider:** Microsoft-Windows-Security-Auditing (except 1102)
**Channel:** Security

The `default` target emits one rooted XML document. The `sof-elk` target emits
Snare syslog only so SOF-ELK and other syslog/Snare-aware tools can parse the
same canonical Windows Security events without requiring binary EVTX files. The
`splunk` target reuses the same XML event content as default output but removes
the global `<Events>` wrapper so Splunk file monitoring can ingest each Windows
event as a separate record on Linux.

| Event ID | Name | Category | Notes |
|----------|------|----------|-------|
| 1102 | Security Log Cleared | Defense Evasion | Different provider (Microsoft-Windows-Eventlog). Uses `<UserData>` instead of `<EventData>`. Level=4, Keywords=0x4020. |
| 4624 | Successful Logon | Authentication | Version 2 format. Includes ImpersonationLevel, VirtualAccount, ElevatedToken, TargetLinkedLogonId. LogonTypes: 2 (interactive), 3 (network), 5 (service), 7 (unlock), 10 (RDP), 11 (cached). IPv4 rendered as `::ffff:x.x.x.x`. |
| 4625 | Failed Logon | Authentication | Version 0. Keywords=0x8010 (Audit Failure). Includes Status/SubStatus failure codes. Remote failed-auth attempts use established/reset-after-payload network evidence rather than SYN-only probes. |
| 4634 | Logoff | Authentication | Paired with 4624 via matching TargetLogonId. Generated for interactive sessions (type 2/10) at work-day end and for type 3 network logons (including machine account logons on DCs) after short delays. |
| 4648 | Explicit Credentials | Lateral Movement | Fires when RunAs, PsExec, WMIC, or scheduled tasks use alternate credentials. Emitted on the source system. |
| 4672 | Special Privileges Assigned | Privilege Use | Auto-emitted alongside the target-host 4624 for elevated accounts. Privilege lists are selected from data-driven service/admin/UAC profiles in `windows_auth_realism.yaml`. |
| 4688 | Process Created | Execution | Version 2. Includes CommandLine, ParentProcessName, MandatoryLabel. TokenElevationType indicates UAC status. |
| 4689 | Process Exited | Execution | Paired with 4688, including browser exits when admitted by collection policy. Status always 0x0. |
| 4697 | Service Installed | Persistence | ServiceFileName can contain full command lines. ServiceType 0x10=Own Process. |
| 4698 | Scheduled Task Created | Persistence | TaskContent contains HTML-escaped XML task definition. |
| 4699 | Scheduled Task Deleted | Persistence | Same field structure as 4698. |
| 4700 | Scheduled Task Enabled | Persistence | Same field structure as 4698. No sample data verification (MS docs only). |
| 4701 | Scheduled Task Disabled | Persistence | Same field structure as 4698. No sample data verification (MS docs only). |
| 4720 | User Account Created | Account Management | Full account property fields (25+). Most default to "-". |
| 4723 | Password Change Attempt | Account Management | User changing own password. Can be Audit Failure (0x8010) if policy rejects. |
| 4724 | Password Reset Attempt | Account Management | Admin resetting another user's password. Minimal fields. |
| 4726 | User Account Deleted | Account Management | Minimal fields (Subject + Target + PrivilegeList). |
| 4728 | Member Added to Global Group | Privilege Escalation | e.g., adding user to Domain Admins. |
| 4729 | Member Removed from Global Group | Privilege Escalation | No sample data verification (identical structure to 4728). |
| 4732 | Member Added to Local Group | Privilege Escalation | e.g., adding user to local Administrators. |
| 4733 | Member Removed from Local Group | Privilege Escalation | |
| 4738 | User Account Changed | Account Management | Has unique leading `Dummy` field (always "-"). Full account property fields. |
| 4756 | Member Added to Universal Group | Privilege Escalation | e.g., Enterprise Admins. |
| 4757 | Member Removed from Universal Group | Privilege Escalation | No sample data verification (identical structure to 4756). |
| 4768 | Kerberos TGT Request | Authentication | Keywords reflect success/failure based on Status field. Successful TGTs use data-driven PreAuthType/TicketOptions/encryption distributions; PKINIT (`PreAuthType=15`) populates CertIssuerName/CertSerialNumber/CertThumbprint. |
| 4769 | Kerberos Service Ticket | Authentication | TargetUserName includes @DOMAIN suffix. Keywords reflect success/failure. |
| 4770 | Kerberos TGT Renewal | Authentication | Always success. |
| 4771 | Kerberos Pre-Auth Failed | Credential Access | Keywords always 0x8010 (Audit Failure). Key indicator for password spraying. |
| 4776 | NTLM Credential Validation | Authentication | Field names: TargetUserName (not LogonAccount), Workstation (not SourceWorkstation). Status reflects validation success or failure. |
| 5156 | WFP Connection Permitted | Network | Application path uses device format (`\device\harddiskvolume1\...`). Direction: %%14592=Inbound, %%14593=Outbound. |

EventRecordIDs are assigned in one final chronological pass per host/channel. Because this format
is a selected projection rather than a complete EVTX channel, gaps model omitted same-channel
records. Hidden counts are derived from elapsed time and conservative host/channel background
rates, with a peak-rate safety bound; Security Event 1102 starts a new channel epoch at record 1.

For a domain user, Security 4624 can show `TargetDomainName=ORCHARD` and
`Computer=WS01.ad.orchard.example`. A DC ticket for the same account can show the Kerberos
realm `AD.ORCHARD.EXAMPLE`. Compare the account prefix with `environment.netbios_domain`
and the FQDN suffix and realm with `environment.domain`.

**Known Limitations:**
- Execution ProcessID for auth events uses the lsass.exe PID; for process/WFP events uses the System process (PID 4, now properly registered)
- Account management events (4720-4738) and group membership events (4728-4757) require storyline triggers; they are not generated in baseline activity
- SubjectDomainName correctly uses "NT AUTHORITY" for SYSTEM, NETWORK SERVICE, and LOCAL SERVICE accounts
- 4648 (explicit credentials) fires in baseline for scheduled task execution with randomized counts (2-5/hour) plus storyline lateral movement
- Successful logons, failed logons, logoffs, service logons, machine-account logons, anonymous logons, NTLM validation, and workstation lock/unlock evidence route through the internal auth/session bundles so Windows Security, Linux syslog, EDR/eCAR, DC validation, lock state, and companion network evidence share session IDs, source endpoints, and lifecycle ordering.
- DC-side Kerberos 4768/4769/4770/4771 evidence routes through the internal Kerberos/DC bundle so ticket timing, source IP/port, TGT cache behavior, service-principal identity, and companion KDC network evidence stay aligned.
- Windows audit/account-management events route through the internal Windows audit bundle so subject LogonID/session ownership, target account/group identity, scheduled-task XML, log-clear subject identity, and Sysmon/eCAR thread/process-access context stay aligned.
- Canonical connections route through the internal network-connection bundle so Zeek, EDR/eCAR FLOW, proxy/firewall/IDS companions, DNS/TLS/HTTP/file metadata, endpoint process ownership, and Windows WFP rows share one tuple, source port, hostname, UID/state, and visibility decision.
- Domain controllers receive admin-only baseline activity: type 3 logons from RSAT sessions (mmc.exe runs on the admin workstation, not the DC), type 10 RDP for direct admin access, and no user desktop sessions (no browsers, Office, or user profile artifacts)
- RSAT sessions produce correlated cross-host events: mmc.exe + DLL loads on the workstation, LDAP/RPC connections from workstation to DC, and a type 3 logon on the DC — all within seconds

---

## Windows Sysmon Events

**Default target file:** `<hostname.domain>/windows_event_sysmon.xml`
**Default target format:** XML (`<Events><Event>...</Event></Events>`)
**SOF-ELK target file:** `<hostname.domain>/<year>/windows_event_sysmon_snare.log`
**SOF-ELK target format:** Snare-style Windows Event Log fields inside an RFC3164 syslog envelope
**Splunk target file:** `<hostname.domain>/windows_event_sysmon.xml`
**Splunk target format:** XML event stream (one complete `<Event>...</Event>` per line)
**Provider:** Microsoft-Windows-Sysmon
**Channel:** Microsoft-Windows-Sysmon/Operational

The `default` target emits one rooted XML document. The `sof-elk` target emits
Snare syslog only and `eforge eval` maps both variants back to the canonical
`windows_event_sysmon` format bucket.

| Event ID | Name | Category | Notes |
|----------|------|----------|-------|
| 1 | ProcessCreate | Execution | Version 5. Enriches 4688 with file hashes (SHA1/MD5/SHA256/IMPHASH), FileVersion, Description, Product, Company, OriginalFileName, ParentCommandLine. Hashes are deterministic fakes seeded from image path + hostname. ParentCommandLine is populated from the parent process's actual command line in StateManager (e.g., `powershell.exe`, `cmd.exe /k`, `Code.exe --folder-uri ...`). ParentImage reflects realistic parent-child relationships driven by `spawn_rules.yaml` — CLI tools parent from shells, GUI apps from explorer.exe, system services from services.exe/svchost.exe. |
| 5 | ProcessTerminate | Execution | Version 3. Emitted alongside Security 4689 and eCAR PROCESS/TERMINATE for the same process exit. Storyline processes terminate with realistic delays based on command type (recon: 0.3-5s, attack tools: 5-30s, persistent/C2: no termination). Fields: ProcessGuid, ProcessId, Image, User. |
| 8 | CreateRemoteThread | Defense Evasion | Version 2. Detects process injection. Source and target process GUIDs, thread start address, StartModule, and StartFunction. Baseline generates benign noise (1-3/hr) from Defender, CSRSS, svchost. Correlated with eCAR THREAD/REMOTE_CREATE. |
| 10 | ProcessAccess | Credential Access | Version 3. Detects credential dumping (e.g., mimikatz accessing lsass.exe). Includes GrantedAccess mask, CallTrace. Baseline generates benign noise (3-8/hr) from Defender, CSRSS, Services.exe. Correlated with eCAR PROCESS/OPEN. |

**Known Limitations:**
- ProcessGuid is deterministic from (hostname, PID, process creation time), so Events 1/3/5/7/8/10/11/12/13/22 agree for the same known process. The rendered shape follows Sysmon-style machine/time/token morphology rather than RFC UUID version bits.
- File hashes are fake but consistent (same binary on same host always produces same hash)
- Sysmon Event 1 is emitted alongside Security 4688 for the same process creation — both emitters handle `process_create` events
- Process create/terminate lifecycle and process-owned file/module/registry/network side effects are coordinated through the internal process-execution bundle so endpoint sources share parent/session identity and source-visible ordering.
- Implemented events focus on the project evidence model: 1, 3, 5, 7, 8, 10, 11, 12, 13, and 22.

---

## Zeek Network Logs

**File:** `<zeek-directory>/<logtype>.json`

The Zeek and IDS directories are relative to `data/`. Use the lowercase appliance
hostname (defaulting to the sensor name) for one capture of a tool. Two or more
configured captures of that tool on the same appliance use
`<hostname>/capture-<name>/` apiece, even when one is disabled. Zeek and Snort
can share the host directory because their filenames differ.

HTTP and SMTP retain file references only when the same capture observes the files format.
SSL certificate references also require X.509 visibility on that capture. Each companion
must fit the collection and output windows at its own final timestamp. For example, HTTP
can appear without its file vector when collection ends just before the file observation.
A sibling's collection settings cannot supply these references. Evaluation joins
SMTP connection and file IDs, OCSP responses and certificate chains within the same
logical capture. A chain seen only by another capture cannot verify the observed TLS
session. When a file records `conn_uids`, that list must include the UID from the
referencing SMTP or TLS row. A contradictory file is a failure even when the
X.509 sample is partial. Missing certificate evidence alone leaves a chain unscored.

**Format:** NDJSON (one JSON object per line)

Zeek logs are per sensor. Which connections appear depends on sensor placement (SPAN/TAP), monitored segments, and direction. Records for the same connection share its UID within each sensor. Connection UIDs and file FUIDs use Zeek's default 96-bit encoding. If no Zeek sensors are configured, EvidenceForge does not emit Zeek logs.

| Log Type | File | Description | Notes |
|----------|------|-------------|-------|
| conn.log | `conn.json` | Connection metadata | TCP, UDP, ICMP. Includes duration, bytes, packets, conn_state, history. |
| dns.log | `dns.json` | DNS queries/responses | A, AAAA, PTR, SRV, TXT, MX, NS, and SOA query types. Automatic connection-prerequisite lookups route through the internal DNS lookup bundle so resolver choice, cache behavior, TTL observations, Zeek DNS/conn fan-out, Sysmon DNS visibility, and companion resolver questions stay consistent with connection hostnames. MX generation avoids CDN-style hostnames; TXT covers SPF/DKIM/DMARC-style background lookups. NXDOMAIN for suffix search. AA flag for internal zones. |
| http.log | `http.json` | HTTP transactions | Method, URI, status code, user-agent, request/response body lengths, and Zeek `trans_depth`. Only for plaintext/decrypted HTTP. Browser/page-load sessions can reuse one UID for multiple same-flow transactions. File-analyzed requests use `orig_fuids`/`orig_filenames`/`orig_mime_types`; responses use the corresponding `resp_*` vectors, all linked to `files.log`. Filename vectors are absent unless the message exposes a filename. |
| ssl.log | `ssl.json` | TLS handshakes | TLS version, cipher suite, SNI server_name, and `cert_chain_fuids` linking to x509 certificates. Generated for port 443 connections. Certificate-chain depth is driven by `tls_realism.yaml`. |
| files.log | `files.json` | File transfers | Extracted from visible HTTP request and response entities, OCSP responses, canonical plaintext SMB reads/writes, and plaintext SMTP MIME parts. Every successfully transmitted visible nonempty HTTP request body is represented with `is_orig: true`, and every visible nonempty response entity is represented with `is_orig: false`, including tiny, redirect, authentication-failure, and other error bodies. HEAD, 1xx, 204, 205, 304, successful CONNECT, zero-byte, failed-transport, and opaque HTTPS responses are fileless. Filename absence is normal; response URLs never invent filenames. Uses Zeek-native `tx_hosts`, `rx_hosts`, and `conn_uids` arrays plus `fuid`, optional filename, MIME type, byte counts, and hashes when analyzers ran. A plaintext proxy MISS creates origin→proxy and proxy→client files with different leg-local FUIDs but matching content metadata and hashes; HITs and proxy-generated errors create only client-leg files. Coherent observation loss can hide or truncate the file and suppress its matching HTTP vector. SMB reads are responder-to-originator and writes are originator-to-responder; each visible nonempty logical operation/content-version/direction gets a sensor-local FUID. Encrypted-share operations remain opaque. MIME is present only when leading content is observed and hashes require complete ordered analyzer observations. HTTP MIME/extension behavior is driven by `http_file_profiles.yaml`. |
| smb_mapping.log | `smb_mapping.json` | SMB tree connections | One sparse visible mapping row per successful canonical share tree. `native_file_system` is the server's wire-advertised value, not necessarily its backing filesystem; Samba commonly advertises NTFS over ext4/XFS. Mapping may remain visible when encrypted operations are opaque. |
| smb_files.log | `smb_files.json` | SMB file actions | Sparse successful OPEN/READ/WRITE/RENAME/DELETE observations. FUID is optional and appears only when the matching operation produced visible file analysis. |
| dhcp.log | `dhcp.json` | DHCP transactions | Client address, MAC (diversified OUI from network_params.yaml), hostname. Acquisition and renewal route through the internal DHCP lease bundle so Zeek DHCP/conn rows and Linux `dhclient` syslog companions share one lease identity. DHCP broadcast is treated as link-local: visible to SPAN sensors on the client segment, not routed through unrelated TAP/firewall segments. |
| ntp.log | `ntp.json` | NTP synchronization | Server-response records with version, mode 4, stratum, poll interval, and timing fields. NTP rows are emitted only when the matching UDP/123 conn row is response-bearing, so Zeek UID, conn_state/history, bytes, packets, duration, and parser timing agree. Version and poll are stable per client/server association, while stratum, ref-id, precision, root delay, and root dispersion are owned by the responding server. Scenario-defined internal/domain NTP servers are preferred; public fallback servers come from `network_params.yaml`. |
| x509.log | `x509.json` | X.509 certificates | Leaf and intermediate certificate `id`/fingerprint, subject/issuer, validity (issuer-aware from tls_issuers.yaml), key info, and CA constraints. Intermediate CA certificate profiles are reused by subject/issuer so the same CA does not appear as many different certificates in one dataset. |
| weird.log | `weird.json` | Protocol anomalies | Unusual network behavior. Automatic weird generation is currently disabled pending a data-driven Zeek weird compatibility model; explicitly supplied `WeirdContext` events still render. |
| pe.log | `pe.json` | Portable Executable | Windows binary metadata over network. |
| ocsp.log | `ocsp.json` | OCSP responses | Certificate revocation responses whose `id` joins to `files.log` `fuid`, matching Zeek file-analysis semantics. |
| packet_filter.log | `packet_filter.json` | BPF filter changes | One startup filter record per enabled capture. The node field identifies its appliance. |
| reporter.log | `reporter.json` | Zeek internal messages | Startup messages for this capture only. |

The SMB field and visibility semantics follow the upstream
[Zeek SMB log contract](https://docs.zeek.org/en/lts/logs/smb.html); exact fields remain
version-sensitive.

**Known Limitations:**
- Native Zeek `kerberos.log` and `ntlm.log` authentication projections are deferred; SMB authentication can still have platform-eligible Windows, Samba syslog, and eCAR evidence
- Encrypted SMB share operations are intentionally opaque to `smb_files.log` and `files.log`; eligible endpoint evidence is independent. A visible SMB3 transform header does not imply payload decryption, and tree details are only present when negotiation was visible before encryption took effect
- Ordinary TLS (`service: ssl`) remains opaque, so its HTTPS content does not produce `http.log`; `http.log` is not limited to port 80 and can represent cleartext or proxy-inspected HTTP on other ports
- `missed_bytes` is probabilistic (~3% of long TCP connections) rather than from actual packet capture
- All timestamps use 6-digit microsecond precision

---

## eCAR Format (Simulated EDR Telemetry)

**File:** `ecar.json`
**Format:** NDJSON

Simulated EDR telemetry rendered in MITRE CAR-based eCAR format. Represents what an EDR agent would observe.

**Record structure:** `pid`, `tid`, and `ppid` are optional top-level integers, emitted only when a source-native nonnegative value is known. The `properties` map contains event-specific key-value pairs where all values are strings (including ports).

**Entity correlation (objectID/actorID graph):** Each record carries a persistent `objectID` (UUID) that identifies the entity being acted upon. Entity lifecycle events share the same objectID — e.g., a PROCESS/CREATE and PROCESS/TERMINATE for the same process, or a USER_SESSION/LOGIN and USER_SESSION/LOGOUT for the same session. The optional `actorID` field links to the objectID of the entity that performed the action — e.g., a PROCESS/CREATE's actorID points to its parent process's objectID, and a FILE/CREATE's actorID points to the process that created it.

| Object Type | Actions | Notes |
|-------------|---------|-------|
| PROCESS | CREATE, TERMINATE, OPEN | CREATE/TERMINATE include pid, ppid, image_path, parent_image_path, command_line, user. Correlated with syslog for CRON jobs and systemd service start/stop on Linux. OPEN maps to Sysmon Event 10 (ProcessAccess) — includes granted_access, target_pid, target_image_path, and target_process_uuid in properties. |
| THREAD | REMOTE_CREATE | Maps to Sysmon Event 8 (CreateRemoteThread). Properties include src_pid, target_pid, target_process_uuid, start_address, and stack addresses matching OpTC eCAR format. Thread ID, target PID, and start address are generated once in `RemoteThreadContext` and rendered consistently across Sysmon and eCAR. |
| FILE | READ, CREATE, OPEN, WRITE, CLOSE, RENAME, DELETE | Generated alongside process activity, canonical SMB server operations and required client-local copy/move effects, and modeled transfer receiver evidence such as SCP target-side file creation. Windows server objects use Windows paths; Samba server objects use POSIX backing paths and live `smbd` worker provenance. Linux client-local effects use POSIX paths and the initiating client process when attributable. Remote share objects never fabricate a client Sysmon Event 11. |
| FLOW | CONNECT | Network connections from host perspective. Includes src/dst IP, port, protocol. |
| REGISTRY | MODIFY | Windows registry operations. |
| MODULE | LOAD | DLL loads for Windows processes using the same process-aware DLL profile data as Sysmon ImageLoaded events. |
| USER_SESSION | LOGIN, LOGOUT | Logon/logoff events. LOGIN includes outcome (`success` or `failure`); Windows successful logons include `logon_type`, while non-Windows sessions use OS-native `session_type` values such as `ssh`, `smb`, `remote`, `local`, or `service`. Samba sessions use neutral `auth_session_ref`/`session_id`, protocol/scope, and optional effective UID/GID; they do not invent Windows logon ID/type/GUID fields. Failed attempts include failure_reason/status fields and do not imply an established session. |
| SERVICE | CREATE | Service installation. Correlated with Windows 4697. Includes service_name, image_path (binary path), service_account in properties. |

Modeled successful SSH and RDP sessions have complete terminal ownership: their source client and target receiver/session processes terminate, and the target `USER_SESSION/LOGOUT` is emitted exactly once even when initial source publication loses its return or an SSH channel is retired by a long watermark. Watermark retirement transfers authenticated ownership only; it does not itself render endpoint or session close rows.

SMB server FILE rows and client-local FILE companions use separate endpoint collection
envelopes and OS-native paths. Reusing an SMB application channel can produce new FILE
evidence without another FLOW. Source timing advances process frontiers only for phases
that the particular endpoint actually renders.

For bounded Linux and macOS foreground commands, PROCESS/TERMINATE reflects the modeled command lifetime from the shared table. Exact numeric `sleep <duration>` commands use the requested seconds up to 86,400, while unsupported sleep syntax keeps the short fallback. When a session has an owning close deadline, foreground termination plus shell-release jitter remains before that owner closes.

`FILE/OPEN` reports a successful open of a modeled local file and identifies the
file and acting process. `properties.file_access_mode` records requested data access
as `read_only`, `write_only`, or `read_write`. A subsequent read, write or modified
close carries separate evidence of the outcome. The Mac document-save workload
uses `write_only`. Windows and Linux baseline file churn includes standalone opens
for selected executable/path pairs in `activity/endpoint_noise.yaml`. The configured
probability is a nominal modeling choice within the existing event budget.
`FILE/CLOSE` is an EvidenceForge extension used by the Mac document workload to
observe the resulting canonical content version.

**Known Limitations:**
- eCAR format represents an optional EDR layer — not all systems may have it enabled
- FLOW events carry endpoint process attribution only when the platform owns one. Examples include svchost for DNS/NTP, lsass for Kerberos/LDAP, System PID 4 for Windows-native SMB, mstsc.exe for RDP, a direct `smbclient` operation process, or the active Samba `smbd` worker. Mounted CIFS transport is kernel-owned and must not be attributed to `mount.cifs` for every operation. GVFS remains opaque background TCP/445/process texture and does not produce typed SMB file/auth/session semantics. Unavailable pid/tid identity is omitted rather than rendered as a placeholder
- Linux and Mac coverage focuses on PROCESS, USER_SESSION, FLOW, and FILE evidence rather than every Windows endpoint object family
- File paths come from curated, OS-aware profiles rather than a complete endpoint inventory

---

## Linux Syslog

**Default target file:** `<hostname.domain>/syslog.log`
**Default target format:** RFC5424 syslog with full timestamp year
**SOF-ELK target file:** `<hostname.domain>/<year>/syslog.log`
**SOF-ELK target format:** RFC3164/BSD syslog with PRI
**Splunk target file:** `<hostname.domain>/syslog.log`
**Splunk target format:** RFC5424 syslog with full timestamp year

Authentication and system logs from Linux hosts. The `default` target emits
flat per-host RFC5424 syslog for SIEM-neutral output. The `splunk` target keeps
that RFC5424 shape. The `sof-elk` target emits a BSD/RFC3164 envelope
(`<PRI>MMM DD HH:MM:SS HOST APP[PID]: MESSAGE`) and
partitions files by event year so SOF-ELK can recover the timestamp year from
the archive path. `eforge eval` accepts both current target variants plus older
legacy RFC5424 and flat BSD/RFC3164 files. All generated syslog entries are
rendered from `SyslogContext` on `CanonicalOccurrence` — the emitter doesn't derive
messages from other contexts. Multi-phase activities such as SSH sessions are
coordinated by action-bundle semantics above individual canonical occurrences: the
bundle owns lifecycle, ordering, source timing, and shared identities, while each
syslog row remains a distinct canonical occurrence. Remote Linux `sshd`
failed-password rows reuse the same source port as the companion Zeek SSH
connection tuple. SSH terminal syslog and endpoint evidence remains complete after application
channel tombstone eviction because the lifecycle owner retains an authenticated retirement proof;
watermark advancement does not render PAM/logind or session termination rows itself.

Samba server evidence is rendered through this existing syslog family; there is no separate
journal or audit-log output format. `smbd` records authentication and share connection lifecycle.
`smbd_audit` records modeled VFS operations using
`smbd_audit: PRINCIPAL|SOURCE|SHARE|OPERATION|RESULT|POSIX-PATH`. The result is `ok` or
`fail (...)` with the source-native error description. The storage server's `audit`
level controls eligibility: `minimal` keeps lifecycle, `standard` adds selected open/close,
directory, rename/unlink, and failure evidence, and `high` emits full-audit rows for modeled
operations. These are target-version profiles derived from Samba's
[`smb.conf`](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html) and
[`vfs_full_audit`](https://www.samba.org/samba/docs/current/man-html/vfs_full_audit.8.html)
contracts; exact upstream operation names vary by Samba release.

Routine successful Linux client operations do not produce client syslog. Kernel CIFS debug output
and optional Linux Audit policy are not implied by mounting a share and are not currently rendered
as SMB evidence. Client-side endpoint rows, when requested, come from eCAR and retain the selected
kernel-mounted or one-shot `smbclient` ownership model. GVFS remains background transport texture,
not canonical typed file activity.

| Activity/program family | Description | Notes |
|---------|-------------|-------|
| `sshd` and PAM | SSH authentication | Public-key/password authentication, accepted/failed auth, and session lifecycle. |
| `systemd`, `systemd-logind`, `systemd-journald`, `systemd-timesyncd` | Service, session, journal, and time lifecycle | Includes timer activity and sparse journald housekeeping. |
| `CRON`, `cron`, `anacron` | Scheduled work | Distro-aware scheduled jobs and coherent anacron runs. |
| Package maintenance | Package management | Distro-aware systemd lifecycle and `unattended-upgr`/PackageKit detail for apt/dnf activity. |
| `logrotate` and related service/timer rows | Log maintenance | Start/finish and per-file rotation detail. |
| `kernel` and UFW | Kernel and firewall | Boot/uptime, audit, and blocked-network evidence. |
| `sudo`, `su`, `polkitd` | Privilege and authorization | Command, user-switch, and host-appropriate policy events. |
| Host/role-specific daemons | Workstation and server background activity | Includes network, resolver, logging, snap, firmware, desktop, storage, and service-aware programs. |
| `smbd` | Samba authentication and connection lifecycle | Authentication result, effective Unix identity, share connect, and disconnect on modeled Samba servers. |
| `smbd_audit` | Samba VFS audit | Audit-level-dependent operation/result rows with the POSIX server path. |

**Known Limitations:**
- Program and message coverage is curated and role/distro-aware, not a complete operating-system journal
- Apart from modeled Samba evidence, most application-specific logs (nginx, postfix, mysql, etc.) remain separate or unavailable even when services are declared
- No SSH protocol negotiation messages (key exchange, cipher selection) before auth
- Bash history may be sparse relative to SSH session duration

---

## Bash History

**File:** `<hostname.domain>/bash_history/<username>.bash_history`
**Format:** Timestamped bash history (`#<epoch>\n<command>`)

Per-user command history for Linux systems. Baseline SSH sessions to Linux servers generate organic admin commands (ls, df, ps, systemctl, etc.) for realistic admin users (sysadmin, help_desk, developer, security_analyst personas), creating per-user history files on all Linux hosts. Storyline process events inject 0-3 organic noise commands around each attack command for realistic interleaving. Bash-history timing and optional foreground process telemetry are coordinated by the internal Linux shell-command bundle so command text, source-visible timing, and endpoint process evidence stay aligned.

An exact two-token numeric `sleep` command (for example, `sleep 30`, `sleep 30.5`, or `sleep .5`) models that process lifetime, capped at 86,400 seconds. Suffixes, signs, exponents, extra arguments, non-finite values, and malformed quoting use the existing short fallback. A bounded session clamps independent termination at least 1,425 ms before its owner closes so the full shell-release jitter fits.

**Known Limitations:**
- No command typos, tab-completion artifacts, or repeated commands
- No command output or error messages

---

## Snort/Suricata IDS Alerts

**File:** `<ids-directory>/snort_alert.log` (see the Zeek directory rules above)
**Format:** Snort fast alert format

Network intrusion detection alerts. Baseline generates false-positive alerts (e.g., ICMP PING, SSH scan, policy violations) correlated with Zeek conn records via canonical CanonicalOccurrence dispatch. Storyline generates true-positive alerts for malicious connections. IDS signature-to-context construction is owned by the internal IDS alert action bundle so Snort/Suricata rows render canonical network/DNS/HTTP evidence rather than independently inventing alert payloads.

Typed `connection`, `beacon`, `ssh_session`, `rdp_session`, `dhcp_lease`,
`port_scan`, `dns_query`, `dga_queries`, `dns_tunnel`, and `web_scan` events can
attach multiple configured SIDs with `ids_alerts`. Attachments assert that a
signature matches; the generator does not run the full Snort rule predicate or
decrypt traffic. A network tuple without an explicit or built-in IDS context
does not alert. Candidates are projected through sensor
visibility, clock, and NAT/PAT views before per-sensor `detection_filter` and
`event_filter` state is applied. Deferred candidates use a disk-backed spool and
are deterministically ordered, so long beacons stay memory-bounded and authored
storyline order cannot change filtering results. Raw Snort events retain their
existing source-local behavior.

Each attachment follows only the physical transports owned by its authored
event. SSH/RDP attach to their session transport, DHCP only to the explicitly
authored transaction, scans and web scans to each probe/request, and DNS families
to their authored queries. Automatic DHCP renewals and DNS-tunnel background
cover queries do not inherit attachments. Authored web-scan SIDs coexist with
automatic preset/path/rate alerts and take precedence on a duplicate `(gid, sid)`.
Email transport attachments remain deferred.

`GROUND_TRUTH.json` and `.md` record each attached SID, its effective policy, and
candidate/emitted/policy-filtered sensor totals. Policy suppression is also
reported as `filtered` IDS evidence in `OBSERVATION_MANIFEST.json`; collection
drops and output-window clipping are distinct and never advance filter counters.

The optional `ids_evaluation` section in ground-truth schema v2 is the
automated acceptance contract. For each sensor and `(gid, sid)` it records
candidate, emitted, policy-filtered, visible/delayed, and authorized-origin
totals plus a SHA-256 digest over normalized alerts in file order. Normalization
covers sensor identity, UTC timestamp, signature metadata, protocol, full tuple,
and the sensor-visible NAT/PAT projection. Overall observation totals reconcile
visible, delayed, dropped, filtered, and out-of-window IDS attempts. The
Markdown IDS Evaluation Summary renders the same counts with abbreviated
digests.

Web scan events (`web_scan` storyline type) generate three layers of IDS alerts:
1. **Scanner UA detection** — identifies the scanning tool by user-agent (non-TLS only)
2. **Per-path content alerts** — curated SID mappings for specific probe paths (non-TLS only)
3. **Connection-rate threshold** — generic scan-rate alerts (both TLS and non-TLS)

Alert format: `[gid:sid:rev]` where `gid` defaults to 1, `sid` identifies the rule, and `rev` reflects real ET/Community ruleset revision numbers sourced from `sample_data/snort/`. Each `(gid, sid)` pair has stable rule identity and carries a `rev` field.

**Known Limitations:**
- IDS alert variety is limited to curated SID pools (not full ruleset simulation)
- Signature attachments declare matches; they do not parse or execute Snort rules,
  `rate_filter`, CIDR suppression, or IPS actions

---

## Cisco ASA Firewall Syslog

**Default target file:** `<fw-hostname>/cisco_asa.log`
**SOF-ELK target file:** `<fw-hostname>/<year>/cisco_asa.log`
**Splunk target file:** `<fw-hostname>/cisco_asa.log`
**Format:** Cisco ASA syslog (RFC 3164 BSD syslog with ASA message IDs)

Cisco ASA firewall logs for permitted and denied connections. Produced by
`environment.network.sensors` entries with `type: firewall` and `cisco_asa` in
their `log_formats`. These entries model active firewall control points
(policy, NAT, deny baseline, threat detection, and logging), even though they
currently live in the `sensors` list for compatibility. Requesting `cisco_asa`
without a matching firewall entry is a validation error.

On a routed path through two firewalls, a denial on the second appliance produces
106023 there. The first appliance can log its own Built and Teardown records for
the attempt. Captures between the two can observe the unanswered packets.
The enforcing hostname can coincide with a different firewall's logical name.

Only the firewall applying PAT emits 305011 and 305012. A transit firewall
records the tuple visible on its own side, including the mapped source port
when it forwards traffic after translation. For static inbound translation the
public address is visible before the translating firewall and the real address after it.

The evaluator resolves yearless ASA and Snort timestamps against the UTC run
interval, including a capture that first logged in January after a December start.
Flat ASA logs and connection IDs follow UTC order across New Year. A four-digit
hostname is an appliance even when it looks like a year. In SOF-ELK, the year
directory under that appliance sets the year. Teardowns can inherit direction
from an open build in the preceding archive on the same appliance. Evaluation also
reads earlier flat bundles that sorted January ahead of December.

| Message ID | Severity | Protocol | Description |
|------------|----------|----------|-------------|
| 302013 | 6 (info) | TCP | Built inbound/outbound TCP connection |
| 302014 | 6 (info) | TCP | Teardown TCP connection (with duration, bytes, reason) |
| 302015 | 6 (info) | UDP | Built inbound/outbound UDP connection |
| 302016 | 6 (info) | UDP | Teardown UDP connection |
| 302020 | 6 (info) | ICMP | Built inbound/outbound ICMP connection |
| 302021 | 6 (info) | ICMP | Teardown ICMP connection |
| 106023 | 4 (warn) | any | Deny by access-group |
| 305011 | 6 (info) | any | Built dynamic/static NAT translation |
| 305012 | 6 (info) | any | Teardown dynamic/static NAT translation |
| 733100 | 4 (warn) | — | Threat detection scanning alert (automatic, rate-based) |

**Example records:**
```
<166>Jun 15 14:23:05 fw01 %ASA-6-302013: Built outbound TCP connection 100042 for inside:10.0.10.50/54321 (10.0.10.50/54321) to outside:45.83.221.50/443 (45.83.221.50/443)
<166>Jun 15 14:24:28 fw01 %ASA-6-302014: Teardown TCP connection 100042 for inside:10.0.10.50/54321 to outside:45.83.221.50/443 duration 0:01:23 bytes 5120 TCP FINs
<164>Jun 15 14:23:10 fw01 %ASA-4-106023: Deny tcp src outside:104.248.71.33/44231 dst inside:10.0.10.50/445 by access-group "outside_access_in" [0x0, 0x0]
<164>Jun 15 14:23:15 fw01 %ASA-4-733100: [Scanning] drop rate-1 exceeded. Current burst rate is 87 per second, max configured rate is 10; Current average rate is 45 per second, max configured rate is 5; Cumulative total count is 2340
```

**Threat detection (733100):** The ASA emitter automatically tracks per-source-IP deny rates. When both burst rate (default 10 drops/sec over 20s) and average rate (default 5 drops/sec over 60s) are exceeded, a 733100 alert fires. Can re-fire after a 20-second cooldown if rates remain elevated. Configurable via `threat_detection_rate` on the firewall sensor (set to 0 to disable).

**NAT translation (305011/305012):** When `nat_rules` are configured on the firewall sensor, permitted connections that cross the NAT boundary produce 305011 (Built) and 305012 (Teardown) translation records alongside the normal 302013/302014 connection records. Built messages show post-NAT mapped addresses in parentheses. Outside Zeek sensors see post-NAT IPs; inside Zeek sensors see real IPs.

**Baseline deny generation:** When `deny_ratio > 0` on the firewall sensor, the baseline generates denied connection attempts proportional to allowed traffic. Patterns include external scanning (60%), cross-segment blocked (20%), outbound blocked (10%), and ICMP noise (10%).

**Storyline event types:** `port_scan` generates bulk 106023 denies for reconnaissance/scanning. `beacon` with `action: deny` generates periodic 106023 denies for blocked malware beaconing. Both produce correlated Zeek conn.log entries on sensors that can see the source-side traffic. Port scans with sufficient rate automatically trigger 733100 threat detection alerts.

**Source-only visibility:** Denied connections are only visible to sensors on the source side of the firewall. Sensors on the destination side do not see blocked traffic.

**Known Limitations:**
- Simplified message format — omits IDFW user, internal port numbers, rx_ring metadata

---

## Web Access Log

**File:** `web_access.log`
**Default/SOF-ELK format:** Apache/Nginx combined log text
**Splunk format:** NDJSON records compatible with the Apache TA `apache:access:json` sourcetype

HTTP access logs for web server systems.

Default and SOF-ELK entries use Apache/Nginx combined syntax:

```text
client-ip - username [dd/Mon/yyyy:HH:MM:SS zone] "METHOD path HTTP/version" status bytes "Referer" "User-Agent"
```

**Referer field:** Browser-originated traffic carries a realistic Referer distribution — roughly 55% blank (direct/bookmark), 20% search engine (Google/Bing), 20% same-origin, 5% social/news. Bot user-agents (Googlebot, bingbot, AhrefsBot) always have blank Referer. Scanner traffic (`web_scan` events) follows per-preset rules grounded in real scanner behavior: Nikto sends same-origin Referer on ~30% of requests (partial-crawl mode); gobuster, sqlmap, dirb, and nmap_http send no Referer. This means the Referer field is useful for distinguishing human browsing from automated scans in training exercises.

**Known Limitations:**
- Only generated for systems with web server role

---

## HTTP Proxy Log

**File:** `<proxy-hostname.domain>/proxy_access.log`
**Default format:** Extended Apache/Nginx combined text with optional proxy metadata
**SOF-ELK format:** Plain Apache/Nginx combined text
**Splunk format:** Apache TA-compatible NDJSON with EvidenceForge proxy fields and CIM tagging

Forward proxy access logs for systems with the `forward_proxy` role. This is a
host/proxy log, not a network sensor log, so proxy-only labs do not need
placeholder Zeek sensors. Outbound HTTP/HTTPS traffic is routed through the
proxy system. In `environment.proxy.mode: transparent`, network sensors can
still show direct-looking client-to-origin traffic when matching sensors are
configured. In `mode: explicit`, the generator emits client-to-proxy and
proxy-to-origin network legs; each Zeek/IDS/firewall sensor sees only the leg
its topology can observe. If the proxy denies a request, the transaction stops
at the proxy and no proxy-to-origin Zeek, IDS, or firewall evidence is emitted.
HTTP/S storyline `beacon` events from proxied hosts use the same explicit proxy
routing, including proxy-side denied CONNECT/GET evidence for `action: deny`.

Default and SOF-ELK proxy logs use the same Apache/Nginx combined syntax as
`web_access.log`, with proxy request targets in the quoted request field:

```text
client-ip - username [dd/Mon/yyyy:HH:MM:SS zone] "METHOD request-target HTTP/version" status bytes "Referer" "User-Agent"
```

For forwarded HTTP/HTTPS requests, `request-target` is the absolute URL known
to the proxy, such as `https://host/path`. For CONNECT tunnel setup rows,
`request-target` is the authority form, such as `host:443`. Missing values are
`-`.

**Username field:** Default proxy auth realism attributes ordinary
browser/SaaS traffic to the interactive session that owns the initiating process. On a shared
workstation this can identify different users at the same client IP. When no client PID is
supplied, a matching active session for the assigned user can supply the identity. Allowlisted
infrastructure classes such as software updates, telemetry, CRL, and OCSP can
render unauthenticated (`-`) rows. Machine/service-account proxy usernames are
opt-in through `environment.proxy.auth_policy`; `mode: legacy` preserves the
older machine-context User-Agent behavior while emitting a migration warning.
Default combined text output
preserves the full username value when one is present. The SOF-ELK target
strips the domain prefix from identities such as `DOMAIN\user` and the trailing
`$` from machine accounts such as `DOMAIN\HOST$` so SOF-ELK's HTTPD parser can
ingest the row. Splunk JSON proxy output also preserves the full username
value.

**Referrer field:** The combined format output includes the standard quoted
`Referer` field, linking subresource requests back to the page that triggered
them.

**CONNECT tunnel behavior:** HTTPS traffic generates one CONNECT entry per unique (client_ip, host) pair per session, with a 5-minute idle timeout. Subsequent HTTPS requests to the same host within the timeout reuse the existing tunnel without emitting another CONNECT. The current proxy model assumes TLS interception, so inspected HTTPS requests can also appear as combined-format request rows such as `"GET https://host/path HTTP/1.1"`.

**Status and byte semantics:** For explicit proxy mode, client-side Zeek HTTP records describe the client-to-proxy exchange. Plain HTTP denials therefore show the proxy's status code and proxy response size, not the origin's status/body. For intercepted HTTPS, the CONNECT setup status is tracked separately from the inspected request status, so a successful tunnel setup can coexist with a denied inspected GET.

**Proxy HTTP files:** For plaintext/decrypted HTTP, a cache MISS with a transmitted
origin body creates correlated responder files on both physical legs. A cache HIT
or proxy-generated denial/error body creates only the proxy-to-client file. A
failure before the origin responds creates no egress response file. Failed CONNECT
error bodies can be analyzed; successful CONNECT and opaque tunneled HTTPS cannot.

**Multipart HTTP files:** `multipart/form-data` and `multipart/mixed` bodies use
the outer serialized size in `request_body_len` or `response_body_len`, including
boundaries, MIME headers, separators, and transfer encoding. Each nonempty decoded
leaf produces its own directional `files.log` row; multipart containers and
envelope bytes do not. Leaf `seen_bytes`, hashes, detected MIME, and PE analysis
describe decoded content. `total_bytes` is absent unless that leaf has its own
Content-Length. `orig_fuids`/`resp_fuids` preserve discovery order and are capped
at 15, while all leaf rows remain in `files.log`. Filename and MIME vectors are
sparse present-value lists and must not be indexed positionally against FUIDs.
Missing-boundary analyzer input remains one ordinary whole-body file. Ordinary
byteranges, chunked multipart, and top-level content-coded multipart are outside
this model.

**Source-native HTTP semantics:** Domain/path planning is resolved before proxy
and Zeek HTTP rows are rendered. Public browser-like domains default to
HTTPS-first behavior, so plaintext port-80 requests redirect instead of serving
login pages; internal hosts and service/update endpoints can keep plaintext
source-native behavior. Browser requests also follow no-referrer-when-downgrade
semantics, service/update endpoints keep source-compatible User-Agents, and
executable/download paths use binary content types with download-scale body
sizes.

**Session depth:** Persona HTTP traffic and inbound `web_server` human visitors generate multi-request browsing sessions with subresource cascades. Each page load triggers follow-on requests for JS, CSS, images, fonts, and same-origin API calls, producing realistic request clusters in proxy and web access logs. Persona browsing depth is controlled by `browsing_intensity`; inbound web visitor classes, tool/API requests, and User-Agent pools are controlled by `web_session_profiles.yaml`.

**Scenario traffic affinities:** `baseline_activity.traffic_affinities` can add
benign population traffic to authored network identities. Web affinities render
through the same browser/proxy/Zeek/web-access paths as ordinary browsing, and
route profiles keep methods, statuses, body sizes, and content types tied to
specific paths. Generic connection affinities render through canonical
connection generation, so Zeek conn, eCAR FLOW, firewall/NAT, DNS, and TLS
companions appear according to normal visibility rules.

**Known Limitations:**
- Only generated for systems with the `forward_proxy` role declared
- Non-intercepting tunnel-only HTTPS proxy behavior is not yet modeled
- Cache hit/miss status is probabilistic, with stable web-route status generated upstream
- Limited to HTTP and HTTPS traffic

## Record validation

See [the shared record contract](RECORD_VALIDATION.md) for typed predicates, Windows aliases,
parser failure accounting, and exact schema/correctness acceptance gates.

## Zsh history

`<host>/zsh_history/<username>.zsh_history` contains independently modeled interactive submissions in native `: epoch:0;command` form. The initial profile represents EXTENDED_HISTORY with incremental append, so zero elapsed time means persistence at submission. Canonical session/shell ownership is required; arbitrary or noninteractive process creation never implies history. Only single-line ASCII records are supported. Multiline/metafied records, history clearing, session-exit-only persistence and SIEM ingestion mappings remain unvalidated. The parser reports unsupported records explicitly. See [zsh history options](https://zsh.sourceforge.io/Doc/Release/Options.html#History).

Mac Bash uses the existing Bash format only for explicitly modeled interactive Bash sessions. Native zsh and Bash share the durable per-host/per-user journal, chronological export and checkpoint route mechanism. These evidence types are log-source exports; no native filesystem artifact or user history is copied.

### EvidenceForge eCAR process transition extensions

The internal POSIX `process_fork` occurrence uses `PROCESS/CREATE` with the EvidenceForge extension `operation=fork`. Its `objectID` identifies the new child lifetime, `actorID` the existing parent, and optional `execution_id`/`parent_execution_id` distinguish the inherited executions. It requires an explicit State fork plan; a same-image generic launch does not imply fork. This extension has internal parser and correlation tests, without an external SIEM or native Endpoint Security compatibility claim.

The internal POSIX `process_exec` occurrence renders as `PROCESS/MODIFY` with `operation=exec`. This is an EvidenceForge extension: upstream [OpTC eCAR](https://github.com/FiveDirections/OpTC-data/blob/master/ecar.md) supplies the object/action envelope, while [MITRE CAR process](https://car.mitre.org/data_model/process) documents create, terminate and access, without defining exec. No external SIEM compatibility is claimed for this extension.

The PID and `objectID` remain those of the existing lifetime; `actorID` identifies that same process before replacement. `image_path`, `command_line`, `execution_id` and optional `tid` describe the new execution. `previous_image_path`, `previous_command_line` and `previous_execution_id` preserve the old execution. Known POSIX credentials and native PID versions appear as string properties, with `previous_` counterparts; unknown facts stay absent. `principal` identifies the pre-exec actor. Source timing and collection use the existing dependent process lifecycle. Exec does not create another process or close the previous lifetime. The internal action requires an authenticated State exec cohort and is not an authored storyline type.

The internal Mac `process_audit_bind` and `process_privilege_drop` occurrences use the same `PROCESS/MODIFY` extension, with `operation=audit_bind` and `operation=privilege_drop`. Audit adoption changes audit attribution while preserving privileged POSIX credentials. A child privilege drop changes the process principal and real/effective IDs while preserving its authenticated audit origin. Both preserve PID, object identity, execution identity, image and thread identity. `principal` remains the acting pre-transition principal; `process_principal` and `previous_process_principal` expose the resulting and previous process principals. Known numeric credentials remain string properties and unknown audit facts are absent. These are aggregate canonical transitions, not a claim about individual native setuid callbacks, Endpoint Security collection, or external SIEM compatibility. Each observation must match its exact authenticated State patch; neither is an authored event type. Source timing orders activity using the resulting credential snapshot after the transition without applying that barrier to historical snapshots. The separate internal `process_service_drop` uses `operation=service_drop` for pre-authentication `_sshd` adoption; it changes the principal and real/effective IDs while keeping audit UID/session absent. It shares the exact publication, omission and recovery contract without implying user authentication.

The Mac SSH receiver projects canonical login/logout, flow and helper-process transitions through eCAR and existing network sources. It emits no Linux PAM/systemd-logind messages. Qualified native SSH authentication also has the separately described Unified Log projection. Its shared continuation executes automatic or paired authored logout, including recovery after interrupted publication and checkpoint restore. SCP/SFTP receiver helpers remain unavailable. Native-format validation remains separate from this canonical/eCAR coverage.

### macOS Unified Log NDJSON

`macos_unified_log` writes `<host>/macos_unified_log.ndjson` in UTC. The modeled macOS 27 arm64 profile renders `logEvent` records for loginwindow entering `-[Login1 launchWorkspace]` and explicit app-policy refusals. A successful local interactive login requests this separate canonical stage; service sessions, failed authentication and SSH do not request a workspace entry. Method entry is not proof of completed desktop startup. The writer is the modeled loginwindow process with its own effective UID, thread, deployed main-image UUID and boot uptime. Source collection and wall-clock adjustments use the existing observation/timing owners; absent collection does not undo the action.

The profile has independently authored static callsite offsets and a modeled awake Mach timebase, not measured Apple binary offsets or calibrated delays. Missing exact native image metadata or an unsupported OS version leaves native output unavailable. Source/backtrace fields stay absent for workspace/policy observations; the SSH profile below supplies an explicit modeled main-image backtrace. No completion object or other event kind is generated. The internal reader distinguishes completion objects from events when importing exports. Native archives, full GUI lifecycle and external SIEM normalization are not supported by this profile.

Successful password-intent SSH authentication on the qualified native receiver also
renders `Accepted keyboard-interactive/pam for ... from ... port ... ssh2`. The SSH
action owns the actual peer tuple, local user and root `sshd-session` writer at its
authenticated audit transition; this is distinct from shell readiness and session
close. Both PTY modes share this path. The record uses Info, empty subsystem/category,
static `%.500s`, the native private-data flag, zero activities and explicit synthetic
build offsets/frames. The observed reference exported unredacted authentication text;
this profile models that collection visibility, not every collector's privacy policy.
The emitter renders frozen facts without looking up a later PID or manufacturing an
auth event from ES output. Exact publication includes eCAR and ULF in the same retry
journal. Plain public-key intent uses a distinct `Accepted publickey ... ssh2: TYPE SHA256:...`
message with its canonical type and complete SHA256 fingerprint. This payload is
derived from Apple's public OpenSSH authentication function and reuses its common
Info/`%.500s` logger and the qualified native envelope; public-key text was not
separately observed locally. Missing/noncanonical fingerprints and certificates do
not produce invented key metadata or native rows. Historical frozen PAM-only profiles
remain PAM-only. The shared SSH client-identity owner supplies the same canonical
Base64 fingerprint to all sources. PAM open/close, disconnect and launchd messages
remain unqualified. Ordinary daemon verbosity is preserved; VERBOSE session-start/
close messages are outside this profile, independently of the collector's Info setting.

The import decoder also preserves optional macOS 27 `personaID`, `personaName`, `personaType`,
`launchPersonaID`, `launchPersonaName` and `launchPersonaType` metadata. Private fixed-output
shape review confirmed these spellings and primitive types: IDs use unsigned 32-bit integers,
types use signed 32-bit integers and names use strings. Present null values, coercions, overflow
and unknown extra fields fail the bounded profile. Omitted metadata stays omitted. These fields
are not normalized to `userID`, audit identities or each other, and generation does not invent
them. Apple's [kernel persona definitions](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/persona.h)
provide type context, not proof of the export fields' identity relationships. Structural decoding
does not by itself establish Gatekeeper denial meaning. Separately reviewed refusal evidence supports the bounded app-policy family below.


`process.outcome: policy_refused` is a separate macOS 27 arm64 app-policy observation. Supply an absolute `.app/Contents/MacOS/<executable>` path and `parent_ref` naming an earlier live same-host/actor initiator. Here that reference identifies the initiator, not proven target parentage. `process_ref` is forbidden. The canonical attempt reserves the reported target PID in the shared host namespace without creating a running process, successful image replacement, fork, exit, command effects or history. Optional `command_line` documents intent only. Select `macos_unified_log` on that host to observe the bounded AppleSystemPolicy kernel refusal. The record has kernel PID/UID zero, a boot-owned kernel image exported as `/kernel` (separate from its installed artifact path), a distinct policy sender, an absolute-style callsite and a separately allocated logging TID. Target PID/path come from the attempt; the native message does not include the supplied command arguments. Build UUIDs and offsets are independently modeled, not captured values. The specific cause and target allocation/exec stage stay unclassified. `denied` and `exec_failed` keep their existing meanings. Missing native metadata or source collection never becomes a fabricated record.

### macOS Endpoint Security NDJSON

The active generation target is an explicit **macOS 27 arm64 workstation**. An optional
`os_build` identifies a modeled build; other unqualified Mac targets, including macOS 26,
reject independently of selected output. Historical decoding is separate from generation.

`macos_endpoint_security` writes `<host>/macos_endpoint_security.ndjson` as strict v11
NDJSON. The current `modeled-macos27-arm64-process-files-v2` source profile subscribes to:

| Event | Native event type | Generated scope |
| --- | --- | --- |
| fork | 11 | Authenticated canonical child lifetime with inherited execution facts. |
| exec | 9 | Successful image activation, preserving the lifetime/PID across exec. |
| exit | 15 | Explicit completed status or signal/core result; unknown stays unavailable. |
| create | 13 | Empty, single-link regular file before writing. |
| close | 12 | Explicit modified/unmodified, unmapped close; modified close can publish a new content version. |
| rename | 25 | Same-directory placement change, including replacement of an existing destination. |
| unlink | 32 | Exact placement withdrawal with pre-removal file and parent stat. |

The modeled boot collector's argv is `/usr/bin/eslogger fork exec exit create close rename
unlink`. It is a simulated process, not a command EvidenceForge runs on the generating
computer. Older frozen process-only profiles retain their narrower subscription and counters.
The boot clock, client inventory and chronological source counters share checkpoint ownership.

Process records require the exact actor/subject, audit and responsibility relationships,
installed file/signature, runtime validation, thread and terminal facts. Exec additionally
requires literal argv, ordered environment, cwd, native slice and complete post-exec
file descriptors. Entitlements are explicit null or bounded property dictionaries: Boolean,
signed-64-bit integer, string, string-array and nested dictionary values, preserving distinct
empty objects/arrays. The bounds are 128 entries per object, 128 strings per array, depth 8,
4,096 nodes and 1 MiB text. Unknown, floating-point and unsupported array values do not qualify;
older frozen policies retain their previous restrictions.

Qualified startup includes Apple Terminal, iTerm2, fresh Finder app mains, Chrome's selected
renderer/GPU/network roles, Code's GPU/network/shared-Node subset, both SSH receiver modes
and the selected root system-job preset. Exact build and launch-method qualification varies;
a catalog entry does not admit every auxiliary process. See the [Mac guide](../macos.md)
and [authoring contracts](../../commands/eforge/references/evidence-endpoint-macos.md).

#### Filesystem observations

The ordinary supported workload selects a live Code main for configured nominal document
activity: empty create, modified close, optional atomic rename/replacement and cleanup.
In-place modification preserves object/inode; replacement creates a different object while
its rename preserves that new object's content. Native rename reports the old source stat
and either the pre-existing destination object or the containing directory/new name. Unlink
reports the target's pre-removal link count and parent-directory stat. The controlled
macOS 27 references qualify these pre-operation stat views.

Canonical file/content versions, volume/device/inode, caller execution and mutable directory
state belong to the shared State/artifact/action owners. eCAR FILE CREATE/OPEN/CLOSE/RENAME/DELETE
uses the same facts. Native ES covers the create, close, rename and unlink phases. Placements and
current-version leases survive checkpoint recovery, and failed publication rolls back or
resumes the authenticated exact phase without replaying a committed operation.

Counts, sizes, allocation, timings and save/cleanup probabilities in
`activity/macos_execution_metadata.yaml.filesystem_workload` are explicit nominal model
policy. They are not an empirical Code save strategy or APFS calibration. No eligible live
app means no document workload. This is not automatic native coverage of generic file effects,
SMB, downloads or launch-item writes, and adds no authored filesystem event type. No broad
reads, writable mappings, cross-volume moves, file payloads, APFS image or FSEvents artifact
are generated by this layer.

#### Coverage, ordering and interpretation

Selecting ES defaults `macos_process_coverage` to `complete`: eligible lossless collection must
reconcile every modeled in-window fork and successful exec against independent State or
generation fails. Explicit `partial` requests keep unavailable phases diagnostic. The process
census in `GROUND_TRUTH.json.macos_native_coverage` distinguishes expected/published starts,
expected/observed/known/published exits, unknown results and collection decisions. File events
do not count as process births and do not establish complete filesystem capture. Existing
processes get no retrospective birth; surviving processes have no in-window exit obligation.
The generation-time guard and its ground-truth receipt are independent of authored-action
agreement. Studio does not duplicate this source-specific census in its scorecard, and new
evaluation reports omit the supplementary copy. Historical reports remain readable.

Source policy owns missingness/windows/delay. Canonical publication retains immutable native
facts, source delivery allocates counters in occurrence order, and retries reuse retained
facts without executing another operation or allocating a new identity. Native-only filtering
and exact resume preserve the selected native bytes. A passing codec or evaluation is not a
claim of full native fidelity or external SIEM ingestion. Unqualified launch/helper families,
other ES events and detailed policy-refusal causes remain outside this profile.
