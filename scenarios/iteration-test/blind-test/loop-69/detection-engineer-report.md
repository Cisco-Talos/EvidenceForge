# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 71  
**Synthetic-Confidence Score:** 64

## Executive Summary

The records are more likely synthetic. Zeek represents every observed ICMP exchange as a separate one-request connection, even when the same sensor reports tightly spaced exchanges with identical flow keys, and two isolated records break otherwise usable SMB and SSH joins. Windows identity, macOS process and file lifecycles, and most transport joins are production-like and would support meaningful detection testing.

## Evidence For Synthetic

- [distribution_texture] All 736 ICMP records in the three Zeek `conn.json` files have exactly one originator packet and zero or one responder packet. There are 28 adjacent subsecond repeats of the same address and ICMP-type tuple within a sensor. In `zeek-core/conn.json` lines 6371–6372, for example, `CqSqt0wDaACOePvjFm` and `COKQjgCc2zeIqtKQl1` start 19.715 ms apart for `10.10.2.10:8 → 10.10.2.40:0`. A triple on core uses `CTwGEpord30IZqMhWh7`, `CDDYWD759Mq2EUi9Ld` and `C1BVkNjiyysZAiYVvE` over 165.451 ms on `10.10.2.11:8 → 10.10.2.27:0`. Per-probe instrumentation or rewriting can account for the distribution.
- [contract_gap] `zeek-core/smb_mapping.json` line 87 records a disk share mapping for `10.10.1.22:36630 → 10.10.2.20:445` at `17:35:24.870129Z`, UID `CyzgkV2CNRDPfdxQAyw`. None of the three supplied connection files contains the UID or that TCP tuple. This breaks the tracking of a visible share mapping back to its transport. Separately filtered exports could produce the same result.
- [environment_or_collection_plausibility] The DB host records a completed SSH session that endpoint telemetry observes at process level and loses at session level. `DB-PROD-01.meridianhcs.local/syslog.log` line 147 records accepted authentication at `17:33:34.938348Z` from `10.10.1.21:60902`. Client eCAR and two Zeek sensors record the exact tuple, and target eCAR records both the server process and the user shell. The target eCAR file has neither the corresponding inbound `FLOW` nor a `USER_SESSION` login for the tuple. Four of the DB host's five visible successful SSH authentications have both of those target eCAR records. A selective drop is plausible.
- [distribution_texture] Every one of ten Linux hosts emitting `CRON` records contributes 36 messages for the same sysstat job over six hours. All 360 messages fall between 40.270 and 351.945 ms after a matching ten-minute boundary, with hosts on one of two minute phases. This spans laptop, file service, application, logging, mail, proxy, and web roles. A shared cron configuration explains the cadence, so only the fleet-wide uniformity of the visible log stream contributes lightly.

## Evidence For Real

- Same-host Windows `TargetLogonId` joins work with SID, account and logon type preserved. DC-01 Security records 28245543 and 28245546 show a Kerberos network session for the file server machine account with `0x6d054ad`, closing about 5.287 seconds after login. Of 371 logoffs, 366 had an earlier matching login with consistent identity and type. The five unmatched logoffs can represent already-open sessions.
- Two layers of Windows file auditing agree on object and principal. FILE-SRV-01 records 271775–271778 connect a share check to handle request, use and close with `SubjectLogonId=0xf4d52b8` and handle `0xfbe86bea` for the handle events. The requested access mask `0x12019f` and exercised mask `0x2` reflect different audit semantics.
- The Mac event streams preserve actor, target and file identity. On MAC-MROSS-01, Endpoint Security global sequences 63–64 carry the same device and inode across create and modified-close, with size progressing from 0 to 947. The later replacement of a notes file distinguishes new-path versus existing-file rename destinations and preserves source inode identity across the observed temporary-file lifecycle.
- Sensor-specific loss changes the counters coherently. For TCP `10.10.4.10:48327 → 10.10.2.10:389` around `14:13:04Z`, the core sensor reports one fewer responder packet and 79 fewer response bytes than the database sensor, alongside `missed_bytes=79` and trailing gap marker `g`. The database sensor shows no loss. Certificate SHA-1 fingerprints also agree with the linked file hashes across all 1,426 X.509 rows.
- The perimeter ASA timestamps and teardown durations are consistent at second resolution. All 8,845 paired TCP and UDP builds and teardowns agree within one second, with a single additional TCP build in the final hour. DC-01's Security Event 1102 also uses a distinct Eventlog provider and `UserData` and resets `EventRecordID` to 1, providing a plausible reason for its counter discontinuity.

## Detailed Analysis

### Scope and method

The timestamped records span roughly `2026-11-02T13:00Z–19:00Z`. I parsed Security and Sysmon XML on ten Windows hosts, JSON records across three Zeek sensors, normalized eCAR on the logged endpoints, and both native Mac export families. I used host and logon ID for Windows session joins, Sysmon process GUID for process identity, and sensor-local UID plus tuple for network joins. For host and network sources without a common identifier I used address, port, protocol and a bounded time window. The Mac schema assessment uses the fields and declared message version in the supplied records. The precise installed OS builds and vendor exporter configurations remain unverified.

The samples below show the field checks used for the assessment. Times are UTC and correspond to 2026-11-02.

| Source and anchor | Fields and detection interpretation |
| --- | --- |
| DC-01 Security 5156, 28245268, `13:00:00.4578575` | Success keyword, decimal PID 2372, NT device path, protocol 17, DNS destination port 53, and outbound/authorize-connect direction and layer tokens fit a permitted UDP event. |
| DC-01 Security 4688, 28245356, `13:02:32.0709910` | Version 2 distinguishes new PID `0xd9c`, creator PID `0x8cc`, creator SID `S-1-5-18`, target SID and parent image. Hex PIDs need normalization before joining to Sysmon. |
| DC-01 Security 4624, 28245543, `13:07:47.7032926` | Version 2 network logon, machine account with dollar suffix, domain SID, source port 53555 and IPv4-mapped IPv6 address. |
| DC-01 Security 4634, 28245546, `13:07:52.9902169` | Version 0 carries the same target SID, type 3 and ID `0x6d054ad`. |
| DC-01 Security 4768, 28246249, `13:22:54.7091220` | Version 0, target machine account, `ServiceName=krbtgt`, AES enctype `0x12` and pre-auth type 2. The exact source tuple had a prior TCP/88 flow. |
| DC-01 Security 4769, 28245304, `13:01:12.9245041` | Version 0 records the service account, status and cipher. Its all-zero `LogonGuid` precludes a GUID join. The exact source tuple joins the UDP/88 flow `CDvkGmqPSR6JAAiges` at `13:01:12.725161`. |
| DC-01 Security 4624, 28247185, `13:43:33.9967717` | Type 10 source `10.10.1.31:50106` joins Zeek `Cg7YZbVl4hAPZfiMId`, an established TCP/3389 flow beginning `13:43:25.937287`. |
| FILE-SRV-01 Security 5145, 271775, `13:00:05.9658107` | Source port 52668, share-relative file name and access mask `0x12019f` are present. The port matches core SMB mapping UID `CdxqiFIDMdv3A1MakY`. |
| WS-AJOHNSON-01 Sysmon 1, 30309, `13:07:33.5098654` | Informational metadata, brace GUID, decimal PID 5220, separate parent GUID and PID 4284, and labeled SHA-1/MD5/SHA-256/IMPHASH values. |
| WS-AJOHNSON-01 Sysmon 3, 30303, `13:05:40.7997887` | Network event carries PID 4528 and the same GUID as Sysmon DNS record 30302, with destination port 53. |
| WS-AJOHNSON-01 Sysmon 10, 30362, `13:23:23.9884434` | The named fields distinguish SearchIndexer as the source process and SearchProtocolHost as the target. |
| WS-AJOHNSON-01 Sysmon 13, 30296, `13:03:52.7259576` | `SetValue` with registry path in `TargetObject`, resolver address in `Details`, and millisecond `UtcTime`. |
| `zeek-core/dns.json` line 1, `CXMg4kiJfJVgc7ftspz`, `13:00:02.423770` | Numeric transaction ID, flags and RTT, type 33/SRV and answer/TTL counts of two. The UDP tuple joins `conn.json` on the same sensor. |
| `zeek-core/http.json` line 1, `C9uVzcQG4Tsvm0s6UEj`, `13:00:47.544062` | CONNECT authority form, status 200, zero HTTP body lengths and a connection-level byte count that can include the tunneled traffic. |
| `zeek-core/ssl.json` and `files.json` lines 1, `C5FwMKeFn3HRQFOC7P`, `13:00:59.409705` | Established TLS 1.2, RSA-authenticated cipher, and leaf file ID `F1c7pCQ46b1yUzAh4v`. The first X.509 row has the same file ID and SHA-1 fingerprint. |
| MAC-MROSS-01 Endpoint Security lines 1–2, `13:07:32.842963287` and `13:07:32.847217241` | Message version 11 and notification action type 1. Launchd forks PID 29954 at PID version 2486906. The exec target retains PID 29954 and moves to PID version 2486907 with the xpcproxy executable. |
| MAC-MROSS-01 Unified Log line 3 and Endpoint Security lines 97, 106, `16:02:05.545309841–16:02:06.600497658` | Native ES records PID 49188 becoming `sshd-session`, Unified Log record reports accepted authentication under PID 49188, and a subsequent child exec targets `/bin/zsh`. |
| APP-INT-01 syslog and eCAR, `13:05:00.279496` and `13:05:01.198` | Syslog record has RFC 5424-style PRI, version and nil fields. PID 3380376 matches the normalized process creation, which records `sysstat` and the cron parent. |

### Join quality and collection effects

I found 366 valid Security logoff/login joins, no same-host SID or account drift for matched IDs, and no later-than-child observed creation when a Sysmon parent GUID resolved to an Event 1 in the collection. Process path and PID agreed for those resolved parent GUIDs. The two domain controllers recorded 46 TGT and 2,087 service-ticket events. The exact client tuple joined to a near-time Zeek core port-88 connection for all 46 TGTs and 2,084 service-ticket events. Kerberos events with zero GUID or a previously acquired TGT give a detection rule reasons to use alternate keys and windows.

The Zeek UID/tuple/interval checks covered 4,385 DNS, 5,062 HTTP and 3,408 TLS records. These all resolved to the same sensor's connection records, with application timestamps inside the recorded transport interval at a 5 ms tolerance. One HTTP response-body count exceeds the observed TCP responder payload by 596 bytes on a connection with 812 reported missing bytes, so the rows allow a packet-loss explanation.

The ICMP split is particularly visible in one active tuple. In core, `CqSqt0wDaACOePvjFm` closed about 9.376 ms after its start. Its same-key neighbor `COKQjgCc2zeIqtKQl1` starts 10.339 ms after that calculated end and has a different UID. The observed same-tuple intervals are disjoint. A connection-oriented detector would count more flows under this representation than under an inactivity-based grouping. The logs expose no ICMP echo identifier or exporter settings, so I treat this as a distribution pattern and leave room for per-exchange rendering or postprocessing.

For the DB SSH case, client eCAR line 647 shows an outbound flow at `17:33:24.880` and exact source port 60902. Core UID `CuWdHyUXuSbw9itnQ` and DB sensor UID `CTfpKIj34kUxdpbiu` show established transport beginning at `17:33:24.145125` and `17:33:24.214467`. The target records `sshd` PID 1418113 and user shell PID 1418126 in eCAR, but the tuple has no target `USER_SESSION` or `FLOW` join. Host-native auth and network detection can still recover the session.

### macOS source boundaries

The Mac files supply 347 Endpoint Security records and five Unified Log records. The native ES envelopes consistently report message version 11, per-event and global sequence counters, audit-token PID versions, signing IDs, and file-stat structures. The Unified Log records instead have producer and sender images, wall and Mach timestamps, and producer-specific message text. The sampled native SSH process sequence places `sshd-session` before the authentication message and the user shell after it. The normalized inbound eCAR flow at `16:02:02.003` is a separate observation and precedes the login at `16:02:08.165`. On the same host at `15:42:09.009673`, the kernel's AppleSystemPolicy message describes a denied PID 47104. The sampled ES and eCAR evidence gives no execution for that PID, and the policy message establishes no child effects.

## Synthetic Indicator Summary

| Category | Source family | Scope and effect on score |
| --- | --- | --- |
| `distribution_texture` | Zeek ICMP connection | 736 rows across three sensors and 28 subsecond repeat-tuple adjacencies. The uniform one-request grouping drives the score. |
| `contract_gap` | Zeek SMB and connection | One of 134 core share mappings has no matching connection UID or tuple. It causes a concrete share-to-transport join failure. |
| `environment_or_collection_plausibility` | Native Linux SSH, Zeek and eCAR | One of five DB host SSH accepts has target process evidence but lacks target flow and session records. This changes join coverage without proving the native SSH record wrong. |
| `distribution_texture` | Linux syslog cron | 360 events over ten hosts in the same narrow delay band. Common fleet scheduling makes this a weak contributor. |

## Realism Score by Category

- **Field format accuracy:** 9 — Windows event versions and payload names, Zeek protocol fields, and sampled Mac notification payloads mostly fit their source semantics.
- **Temporal patterns:** 7 — Native lifecycle timing works, with anomalous short-gap ICMP splitting and concentrated cron offsets.
- **Cross-source correlation:** 8 — The principal Windows, TLS and transport joins work, with specific SMB and SSH holes.
- **Behavioral realism:** 8 — File, session, mail and network activity have meaningful internal state and variation.
- **Environmental consistency:** 8 — Platform and service placement generally fit the logs, with the isolated DB host collection divergence.

## Recommendations

- If this were synthetic, model repeated ICMP probes using a sensor's connection lifecycle and inactivity window, then verify that burst and idle-counter behavior matches the intended Zeek export.
- If this were synthetic, make core SMB mapping and connection observation decisions consistent, or annotate the exported mapping when its transport companion falls outside the collection view.
- If this were synthetic, represent DB host SSH eCAR coverage explicitly. Apply selective loss consistently to the session and transport observations under that profile and test the specific source-port join.
- If this were synthetic, use host-specific observed cron delivery latency alongside the shared fleet schedules, and validate the distribution against existing role-specific syslog coverage.
