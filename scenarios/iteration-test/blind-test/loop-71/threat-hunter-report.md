# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic\
**Verdict Confidence:** 89\
**Synthetic-Confidence Score:** 76

## Executive Summary

The strongest evidence is a repeated proxy artifact around two unrelated uploads. On both Windows and Linux a second curl process requested the proxy itself, producing the only two origin-form proxy GETs in the core capture and advertising a different curl version from the upload. Repeated overlapping desktop sessions and unusually synchronized process exits reinforce that assessment, although the file transfers and several authentication chains hold up well under investigation.

## Evidence For Synthetic

- [contract_gap] In `zeek-core/http.json`, 45 of 47 GETs to port 8080 carry an absolute URI. The two exceptions both use `/` for the proxy itself despite explicit forward-proxy command lines. They come from WS-LNGUYEN-01 at 16:58:40.278 and WS-AJOHNSON-01 at 18:25:22.360, each within 12 seconds of a separate curl upload transaction on that workstation.
- [distribution_texture] Both companion requests advertise `curl/7.88.1`. The concurrent upload processes advertise `curl/7.81.0` on Linux and `curl/8.4.0` on Windows. Windows Sysmon records 31754–31755 show identical image hashes for the two Windows processes. Neither command displays a User-Agent override.
- [environment_or_collection_plausibility] Four of six Windows workstations show multiple local Type 2 logons by the same user with distinct terminal sessions, fresh Explorer shells and continued activity from earlier shells. WS-AJOHNSON-01 acquires three in just over 13 minutes. These are distinguishable from the separate RDP and unlock events on this host.
- [distribution_texture] On WS-MCHEN-01, Sysmon shows three starts at 14:45:35.733, 14:46:18.733 and 14:46:54.733, then three exits within 2 ms at 14:47:17.910–.912. The group includes a downloader, its downloaded program and a separate PowerShell child. The download connection had already closed around 14:45:46.767.
- [contract_gap] On WS-AJOHNSON-01, Security 4624 records a non-elevated Type 10 session with no linked logon ID. Security 4688 and Sysmon 1 then trace a limited, medium-integrity PowerShell process to a high-integrity child under the same logon ID. Ten MMC launches across three workstations show the same medium-to-high transition while retaining the same logon ID. This weakens confidence in the privilege attribution.

## Evidence For Real

- The server and client perspectives on a database export agree on the account, staging path, SSH tuple, downstream SMB share and plausible byte counts. The protocol and audit logs distinguish source root activity from the account that writes the remote file.
- WS-AJOHNSON-01 Security 4624 record 131087 preserves the local principal and identifies the outbound credential separately. The file server attributes the subsequent finance reads to the outbound user.
- DC-01 records the creation, group enrollment and deletion of one account with a consistent SID across a Security log clear. The event record number restarts at 1 for event 1102.
- The same research manifest changes size over two observed SMB writes. A later read has the last written size, a useful check of persistent file state.
- A comparison of visible eCAR process creations and terminations to events naming their actor IDs found no use of a process before its observed creation or after its observed termination. A corresponding Sysmon check of visible process GUID references also found no such inversion.

## Detailed Analysis

### Scope and hunting method

All times are UTC on 2026-11-02. The 40,281 eCAR rows span 13:00:02.488–18:59:54.272 across 23 hosts, including 29,000 FLOW connects and 3,061 process creates. Nine distinct personal names appear as eCAR principals alongside machine and service accounts. Outbound source addresses place workstations in 10.10.1.x, domain controllers and file, mail and application systems in 10.10.2.x, web and proxy hosts in 10.10.3.x and the database in 10.10.4.x.

The sample includes 17,603 Security and 11,782 Sysmon events from ten Windows systems, 3,704 syslog lines from eleven hosts, 319 macOS Endpoint Security rows from two Macs, shell histories, 5,634 proxy lines, 28,864 ASA lines and 143 Snort alerts. Zeek core, DMZ and DB have 12,735, 11,506 and 413 connection observations respectively. Their fields of view overlap. The core includes 3,334 DNS, 1,944 Kerberos and 1,125 LDAP connections. This provides substantial ordinary traffic against which to hunt.

I joined process events by host and process identity, scoped logon IDs to their hosts and matched flows by addresses, ports, protocol and time. Within a Zeek sensor I used the UID and file UID where present. Cross-sensor timestamps differ. For example the core and DMZ views of shared traffic often differ by roughly 114 ms. I did not infer impossible ordering from small cross-clock discrepancies or from an unseen start outside this slice.

### Two upload pivots

On WS-LNGUYEN-01, eCAR PID 3266728 submitted a support attachment via the explicit proxy at `proxy.meridianhcs.com:8080`. Client port 59148 links it to core HTTP UID `CxVY0d1fNsTnb4DuP4`, a POST with a 1,573,258-byte request body. The DMZ view includes both the absolute-URI request to the proxy and the forwarded path-only request to the origin. That distinction is technically credible.

The anomaly is PID 3266722, created 4.277 seconds earlier by the terminal server. Its command explicitly selected PROXY-01 as proxy and requested the upload's proxy hostname as the target URL. Its port 54329 maps to `Cgpg1BzXkuH3ZsAEd`, GET `/` with a 57,823-byte response on the client-to-proxy leg. Both processes use `/usr/bin/curl` and overlap until 16:59:06.747.

On WS-AJOHNSON-01, Sysmon events 1 and 3 bind PIDs 7012 and 7008 to ports 59825 and 55615 respectively. Both use System32 curl with SHA256 `D73742BAA0F17049033E5D0A14E77FDA8345E32FCB30F76A74CE93744175F086`. The first requests the address of the second command's proxy via PROXY-01. Core UID `C0MUt22r9gXKZNxC74` shows GET `/` with host 10.10.3.20 and an 11,588-byte response. The upload CONNECT appears 427 ms earlier as `Cvj85V2NYdE2saOvYc`. PROXY-01's `proxy_access.log` ties source port 55615 to tunnel `PT-0b5c2d6f4db1f473` and a POST with 18,783,258 client bytes. eCAR links the ZIP creation by PID 6984 and read by PID 7008 through file object `505e611e-c5b2-5377-95ab-b004df9e9d5e`.

A proxy test could be intentional. User-Agent strings can be overridden, and the Windows pair runs under different logon IDs. The combination carries weight because the same unusual proxy target selection, request form and version split recur on different operating systems. I count these as related observations, with no assumption that an advertised version conclusively identifies the executable.

### Desktop and privilege ownership

On WS-AJOHNSON-01, Security 4624 Type 2 records at 14:28:43.112, 14:38:24.368 and 14:41:56.543 map through logon IDs `0x26cbfa5`, `0x26dae01` and `0x26e04f8` to Sysmon Explorer PIDs 5864, 5788 and 5528 in terminal sessions 5, 4 and 2. Their subsequent children include curl at 18:25:17, cmd at 18:25:30 and PowerShell at 15:57:12 respectively. The third shell exits at 17:50:33.549. WS-SMARTINEZ-01 similarly shows local sessions 5, 2 and 6, with the earliest shell still launching applications after the third starts. WS-DRAMIREZ-01 and WS-EBROOKS-01 each exhibit two such sessions. Disconnected sessions can persist and launch background processes. Repeated creation of separate local desktops for one account across most workstations is the unusual feature.

The distinct RDP path on WS-AJOHNSON-01 starts with 10.10.1.99 port 35092 in core Zeek at 16:01:15.509, followed by Security 4624 at 16:01:22.886. Events 4779, 4778 and 4779 show disconnect, reconnect and disconnect for session 6. I did not count continued process activity after disconnection as impossible.

The Type 10 logon `0x278d1ff` has `ElevatedToken=%%1843` and `TargetLinkedLogonId=0x0`. Security 4688 records 130676 and 130810 show parent PID 6292 with `%%1938` and label S-1-16-8192, then PID 6392 with `%%1937` and label S-1-16-12288. Sysmon confirms the same logon ID and parentage and then records access to LSASS PID 4292 at 16:45:07.914. Token manipulation or brokered elevation could complicate attribution. The repeat pattern for routine MMC processes makes the identity transition worth checking even outside the suspicious activity.

By contrast, the Type 9 session at 18:00:45.574 retains aisha.johnson locally while carrying marcus.chen as the outbound user. FILE-SRV-01 eCAR shows five finance reads under marcus.chen at 18:01:16–17, logon `0xf7426f5`. The corresponding core SMB session `CpFk583BhWWd9qfzqc` uses client port 52736. This is a strong pivot across different identities.

### Process timing and network corroboration

On WS-MCHEN-01, Sysmon 1 and 5 show Explorer PID 7732 started curl 7824 and connector-check 7832. PowerShell PID 7872 separately launched whoami 7896. Core Zeek UID `CC68rq1i6Q3bmct6a8` shows 122,828,418 response bytes over 7.469 seconds on curl's port 53504. The curl exit follows the connection close by about 91 seconds. Whoami lasts about 23 seconds. All three exit within 2 ms, with eCAR independently displaying the same grouping within 4 ms. A common cleanup operation or batched endpoint reporting might explain the exits, though the repeated .733 start fraction across distinct parents also stands out. I give this moderate weight.

On WEB-EXT-01, the Apache child shell at 14:20:17.886 leads to Bash PID 3058173 connecting from 10.10.3.10 port 46869 to 45.33.32.30 port 8443. DMZ Zeek UID `Cq73wS1zEzCs5ofyQ4` spans 14:20:21.674–14:20:29.199, consistent with ASA connection 1683538 and the shell's eCAR exit at 14:20:30.106. This validates a brief outbound connection. I would not attribute later root activity to that shell on timing alone.

### Durable state and file movement

DB-PROD-01 root history and eCAR show an EHR export, compression and transfer. PID 1422623 connects from 10.10.4.10 port 50951 to 10.10.2.30 port 22. APP-INT-01 syslog shows public-key acceptance at 18:15:48.768 and session closure at 18:16:17.470 under sshd PID 3433121. The same PID creates the receiving file at 18:16:16.567. Core Zeek `CWkvXnuMfrr5ADWl2` records 91,578 origin bytes over SSH. A later SMB transfer from APP-INT-01 port 54175 uses UID `CXQVJC1rvwi55yR5V2` and FUID `Fju0P83c05b2MYiat3`. Zeek records 82,070 file bytes inside 84,372 origin bytes. FILE-LNX-01 logs the corresponding ClinicalResearch write as svc_mhsync at 18:18:58.851. The encrypted leg does not independently prove content equality.

Separately, core `smb_files.json` records an initial 73,841-byte read of pipeline-manifest.json at 15:11:24, writes of 71,993 and 68,985 bytes at 15:13:14 and 15:26:03, then a 68,985-byte read at 18:01:35. On DC-01 the account svc_dirsync has SID suffix 2342 in Security 4720 at 17:15:05.850, 4728 at 17:15:10.765 and 4726 at 18:50:30.217. The intervening log clear at 18:42:25.060 is event 1102 with record ID 1. These are credible state transitions.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
|---|---|---|---|
| contract_gap | eCAR, Sysmon, Zeek HTTP, proxy | Both origin-form requests among 47 proxy GETs | Strongest indicator. Each targets the proxy named by a separate concurrent upload. |
| distribution_texture | Process image and HTTP attribution | Two upload pairs across Windows and Linux | The same version split recurs with a shared Windows binary hash. Partly dependent on the preceding finding. |
| environment_or_collection_plausibility | Security and Sysmon | Four of six Windows workstations | Multiple same-user local desktop shells persist with later child activity. |
| distribution_texture | Sysmon, eCAR, Zeek | Three processes on WS-MCHEN-01 | Common exit instant and repeated fractional starts despite different roles and lifetimes. |
| contract_gap | Security and Sysmon | One high-impact process and ten MMC launches on three hosts | Repeated privilege transitions under unchanged logon identities weaken privilege attribution. |

## Realism Score by Category

- **Field format accuracy:** 9 — Native XML, process identifiers, proxy fields and protocol-specific file records are readily usable.
- **Temporal patterns:** 7 — Most lifecycle ordering holds. The WS-MCHEN-01 exit cluster and paired proxy requests stand out.
- **Cross-source correlation:** 8 — File and authentication pivots are strong, with specific concerns about HTTP identity and elevation.
- **Behavioral realism:** 6 — Proxy self-requests recur under different users on two operating systems around separate uploads.
- **Environmental consistency:** 6 — The network roles fit the traffic, but the repeated same-user local desktops are unusual for the apparent workstation fleet.

## Recommendations

If this were synthetic, I would prioritize three checks.

1. Trace both upload commands through proxy selection, request-target construction and User-Agent assignment. Keep the proxy address separate from the intended HTTP destination. Give any independent probe its own documented trigger and account for any version overrides.
2. Track console, disconnected and remote desktops separately. Verify the selected desktop and token for each launch, especially the ten elevated MMC instances and PID 6392. Preserve preexisting sessions when the action is a reconnect or unlock.
3. Check the timing of the WS-MCHEN-01 download, program run and identity query against their individual completion conditions. Where a common job terminates multiple processes, preserve the corresponding job or parent relationship if the source captures it.
