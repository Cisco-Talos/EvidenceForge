# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 88  
**Synthetic-Confidence Score:** 76

## Executive Summary

The six-hour capture supports credible investigations across Windows, Linux, macOS, and network telemetry, including pivots that preserve the distinction between local execution identity and remote credentials. Exact reconstruction of macOS monotonic timestamps from wall time across two different exports, unusually synchronized Windows process exits, and recurring transfer-timing anomalies lead me to assess the dataset as synthetic.

## Evidence For Synthetic

- [distribution_texture] Every `mach_time` in the two `macos_endpoint_security.ndjson` files (349 rows) and every `machTimestamp` in their `macos_unified_log.ndjson` files (five rows) is exactly 24 times its UTC timestamp in integer microseconds plus a host-specific constant. All 354 values are divisible by 24, and all 349 ES wall timestamps end in `000` at nanosecond precision. A 24 MHz counter is plausible. Exact microsecond quantization with zero residual across both sources for each host over nearly six hours suggests a reconstructed timestamp field, including the possibility of a shared export transformation.
- [distribution_texture] In `WS-AJOHNSON-01/windows_event_sysmon.xml`, EventRecordIDs `31535` through `31540` record six distinct process GUIDs exiting in 1.975 ms at 18:00:45.624–.626. The images include Excel, OneDrive, Edge, Teams, Cisco VPN, and `runas.exe`. Their launches were spread over almost an hour. Four other distinct processes exit within 2.273 ms at 18:10:27.647–.650. This was the only one of the ten Windows hosts with three or more Event 5 records in any 10 ms timestamp bucket. Event 4624 shows a Type 9 session created at 18:00:45.476, and the Type 10 session that owned the first group logs off at 18:55:02.531. Bulk termination and collection batching remain possible, but the Sysmon `UtcTime` data fields also cluster within 1 ms in each group, and the first group lacks the accompanying session teardown that would usually explain the burst.
- [contract_gap] The same pre-transport file attribution pattern occurs on all three platform-specific downloads. The `curl`-attributed output files in macOS, Windows, and Linux `ecar.json` have create times of 13:48:43.214, 14:45:37.149, and 15:12:25.938 respectively. The first proxy TCP connection observations in `zeek-dmz/conn.json` for the exact client ports `49687`, `62688`, and `48111` follow by 0.903, 2.359, and 1.164 seconds. The matching core observations and HTTP 200 proxy records also occur later. Timestamp normalization or early creation of an empty output could account for the pattern, so I treat this as a timing concern, with no claim that a complete file existed before the download.
- [contract_gap] In `DC-01/windows_event_security.xml`, Event 4697 at 17:00:13.313 links `PSEXESVC` installation to `aisha.johnson` under Logon ID `0x558f1a0`. The preceding Type 3 Event 4624 at 17:00:10.916 records source `10.10.1.35:62421`, while both sides' 5156 events and core Zeek UID `CUetFuxTkB5suiZGf1d` show the adjacent service-transfer flow on port `54607`. The Security log confirms the account and workstation. The claimed authentication port could belong to a separate exchange, but the records provide no matching flow on that port for this interval. This weakens a tuple-level pivot for this authentication.

## Evidence For Real

- Windows Security Event 4624 on `WS-AJOHNSON-01` records Type 9 with local identity `aisha.johnson`, outbound identity `marcus.chen`, and Logon ID `0x27eb7f0`. About 20 seconds later, `FILE-SRV-01` sees a network logon as `marcus.chen` from the workstation and records access checks under the server's own Logon ID `0xf8a196c`. Port `58529` provides a practical join to the workstation's outbound endpoint record.
- The inbound RDP flow from `10.10.1.99:47311` has matching eCAR rows and a Zeek `SF` connection. Windows records the Type 10 login, a subsequent disconnect, and a much later logoff using the same logon ID. The target session can continue after its transport disconnects.
- macOS Unified Log, eCAR, and Zeek preserve explicitly different authentication methods for the two SSH directions. Password-interactive/PAM from `.41` to `.42` at 14:24 and an ED25519 public-key acceptance from `.42` to `.41` at 16:02 are consistent with independent local credentials and remote key use. Both sessions have clear transport-before-auth order on the visible tuple.
- The SMB trail distinguishes operations by host, direction, UID, path, and size. The manifest is written from `.41` at 15:13, written again from `.22` at 15:26, then read from `.35` and later `.42`. Both later reads carry the revised size of 68,985 bytes. Their different UIDs prevent attributing all activity on the common path to one client.
- The surrounding baseline competes for attention. Core Zeek has 3,273 DNS connections, 2,019 Kerberos connections, 1,179 LDAP connections, 473 SMB connections, and 64 SSH connections. DHCP leases renew around half their stated lifetime with varied intervals. Linux syslog contains 55 accepted and seven failed SSH password/public-key observations under a simple message-text count. A contemporaneous `priya.patel` session in `FILE-SRV-01` Security shows ordinary share access interleaved with the notable Finance activity.

## Detailed Analysis

### Capture scope

The main visible interval is November 2, 2026, 13:00–19:00 UTC. The records contain 40,161 eCAR events over 23 hosts and 26 distinct logged session-principal labels, including ten person-shaped labels. The observed environment combines workstations and laptops, AD domain controllers, Linux application, monitoring, storage and mail services, two Mac endpoints, a web server, and an explicit proxy. DHCP and network tuples suggest client `10.10.1.0/24`, infrastructure `10.10.2.0/24`, DMZ/proxy `10.10.3.0/24`, and database `10.10.4.0/24` groupings. Core, DMZ, and DB Zeek connection files have 12,933, 11,628, and 475 rows respectively. Some tuples are seen at more than one vantage point. The source set also includes Windows Security and Sysmon XML, Linux syslog, shell histories, macOS ES and Unified Log exports, proxy access, ASA, Snort, and web access logs.

### Endpoint-to-network hunting pivots

The shared `connector-check` URL family in `PROXY-01/proxy_access.log` is a useful cross-platform entry point. The client ports map the Mac, Windows, and Linux downloads to distinct Zeek connections, and endpoint evidence distinguishes execution from acquisition. `MAC-MROSS-01/macos_endpoint_security.ndjson` has `curl` PID `33968` exiting at 13:48:51.354 and a separate `bash` execution targeting the downloaded helper at 13:49:08.207. `WS-MCHEN-01/ecar.json` shows the downloaded EXE running under PID `7520` at 14:46:18.835. `WS-LNGUYEN-01/ecar.json` shows the Linux counterpart executing as PID `3252682` at 15:13:07.057. The platform variants and their execution records support grouping these observations. Shared URL vocabulary alone cannot establish payload identity or causation across hosts.

The Apple policy record at 15:42:09.009673 on `MAC-MROSS-01` concerns the separate `MeetingAssist` image and says the policy would not allow that process. It supports a blocked attempt on that image. The successful launch and exit evidence for the earlier downloaded helper remains separate, and I found no evidence to attribute child execution to that policy-blocked image. Both Macs also have a root-owned endpoint inventory plist create/delete pair in eCAR and independently visible `launchd` → `xpcproxy` → `sw_vers` executions. The plist operations alone establish placement and removal. Registration and unloading need their own evidence, and I leave the exact trigger for the observed `sw_vers` executions unassigned.

At 15:13 on `MAC-MROSS-01`, eCAR identifies `tee` PID `43623` writing the manifest at 15:13:16.892. Core Zeek UID `CAJeDMdRFbCWMfABvM0` joins the same source host to `FILE-LNX-01` and records a 71,993-byte `SMB::FILE_WRITE` to the same relative path at 15:13:14.687. UID `CojdpkqBZpmJCnoHo3` records a 68,985-byte write to that path from `.22` around 15:26:04. Core UID `CGj5RuQsFvVpYlqnBom` then records a 68,985-byte read from `.35` at about 18:01:31.399, and UID `CJXDGDrOoGNgCG37e2` records the same size read from `.42` at 18:42:14.430. The activity supports access and modification of the shared path and subsequent reads. The records do not establish the writer's intent from those operations alone.

### Windows and Linux follow-through

The RDP connection from the DHCP-identified laptop `LT-MRIVERA-02` to the Windows workstation is visible at 16:01:17.384 in core Zeek under `CDziNrdp4jXyr6evtIU`. The Windows 4624 Type 10 login at 16:01:25.010 and 4779 disconnect at 16:53:19.303 share Logon ID `0x26fcbcb`. The Zeek flow runs until approximately 16:53:20.124, and the subsequent Windows logoff occurs at 18:55:02.531. At 16:45:01 on that workstation, Sysmon Events 10 and 8 show `ms-index-service.exe` opening and creating a thread in `lsass.exe`. This supports remote thread creation into LSASS. It does not establish what the thread extracted or connect it to the later use of somebody else's credentials.

Around 17:00, `DC-01` file, service, and process evidence shows creation of `PSEXESVC.exe`, service installation, `services.exe` spawning that image, and the service process creating `cmd.exe`, with both child processes observed as SYSTEM. The file copy flow matches the originating workstation by a direct network tuple. The associated Windows authentication-to-flow ambiguity is described above. The same workstation later initiates SSH connections recorded by Zeek to Linux hosts. For example, DB Zeek observes `10.10.1.35:51311` connecting to `10.10.4.10:22` at 17:12:35.813, and `DB-PROD-01/syslog.log` shows `Accepted publickey` at 17:12:46.056 for `aisha.johnson` and the same tuple. `LOG-MON-01` and `APP-INT-01` observe the same RSA fingerprint on successful connections on other ports. Reuse of a public-key identity supports a cross-host pivot. It does not establish how the key was made available on the client.

The 18:00:45 Type 9 login is particularly useful because it explains why local file staging remains attributed to `aisha.johnson` while remote SMB file checks are recorded as `marcus.chen`. The Finance and Clinical file checks, local file creation, and later ZIP creation show collection and staging. At 18:25:20.790, eCAR records PID `7048` reading `cache_7f3a.zip`, then connecting to the proxy from port `61811`. The same port and tunnel ID join to a POST in `proxy_access.log` line `5058` with `cs_bytes=18783258` and HTTP 200. Core Zeek UID `CFUDL8KpWEn552bCEZ` independently records 18,809,638 originator bytes on that client-proxy connection. The byte counts apply to different layers, and the file-read, upload, and response observations support likely transfer. The capture does not establish how the receiver stored the data or provide a payload hash for direct comparison.

### Checks that constrain the verdict

I checked six Zeek application-log families against their sensor-local connection records where those families were present. The DNS, HTTP, TLS, SMTP, and SMB file rows I checked all joined on UID and tuple and fell within the associated connection intervals to 1 ms tolerance. One core SMB mapping row lacked its transport record. Exact UID matching and plausible packet/byte totals support huntability and were not counted as synthetic indicators. The file-create/transfer anomaly relies on observations spanning collectors and is therefore weaker than the clock reconstruction or same-channel process exit bursts. The macOS ES records share message version 11. I made no OS point-release or unsupported schema inference from that field. I relied on visible overlaps, window-bounded relationships, and evidenced source-specific semantics.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Why it affected the score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS ES and Unified Log | All 354 rows across two hosts | Exact 24-ticks-per-microsecond wall-time reconstruction and zero submicrosecond variation provide the strongest evidence of timestamp transformation. |
| `distribution_texture` | Windows Sysmon and associated Security | Two dense exit clusters on one of ten Windows hosts | Distinct long- and short-lived processes share a millisecond-scale endpoint for two groups. The active owning session survives the first burst. |
| `contract_gap` | eCAR, Zeek, and proxy | Three linked downloads on three OSes | All three destination creates precede the exact observed proxy connection by close to a second or more. Export clock and file-open semantics reduce the weight. |
| `contract_gap` | Windows Security and Zeek | One service-install pivot on `DC-01` | The known service install joins to a logon ID with a different and uncorroborated contemporaneous source port. A separate authentication exchange is possible. |

## Realism Score by Category

- **Field format accuracy:** 8 — Source layouts and logical field values were generally plausible, with macOS clock quantization an exception.
- **Temporal patterns:** 6 — Baseline and session timing vary plausibly, while exact clock reconstruction and concentrated process exits are conspicuous.
- **Cross-source correlation:** 8 — Network and endpoint joins generally work through correct tuple, path, and logon identifiers, with transfer ordering and one authentication-port gap.
- **Behavioral realism:** 8 — The records distinguish remote credential use, session disconnection, access checks, and observable execution effects.
- **Environmental consistency:** 8 — Network segmentation and service placement fit the activity, and user traffic overlaps with directory, DHCP, SSH, and proxy background activity.

## Recommendations

- If synthetic, preserve source-native monotonic precision and wall-clock conversion separately in each Mac export. Avoid replacing raw counters with values reconstructed from microsecond wall timestamps.
- Tie process termination to each process's observed or modeled lifetime. Reserve millisecond clusters across unrelated programs for shared actions that actually stop those processes and leave evidence of the action in the owning session.
- For explicit proxy downloads, tie the destination create to the application phase that opens the file. If it opens early, distinguish that from receipt and completion, and preserve the observed clock basis for each source.
- Preserve the source port from the flow actually used by the `DC-01` authentication, or expose the separate observed authentication exchange when the file-transfer flow uses a different port.
