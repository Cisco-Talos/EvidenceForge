# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic
**Verdict Confidence:** 90
**Synthetic-Confidence Score:** 76

## Executive Summary

The Windows, Zeek, and Linux records generally have the field shapes and identifiers I would expect to use in detection rules. The macOS exports share an exact clock reconstruction across all 326 records, and several distinct shell-process forks repeat the same six-digit fractional second. That timing pattern drives the synthetic verdict, with a single unresolved Zeek SMB reference carrying much less weight.

## Evidence For Synthetic

- [distribution_texture] Every `mach_time` or `machTimestamp` in the two macOS Endpoint Security and Unified Log exports equals 24 times the elapsed number of integer wall-clock microseconds from a host-specific, round-hour UTC epoch. All 326 values are divisible by 24. A 24 MHz timebase is plausible on its own. The evidence is the absence of any sub-microsecond tick residue in both formats on either host, together with a single exact epoch per host across the full window.
- [distribution_texture] Three groups of `/bin/zsh` fork records reuse the same fractional second for distinct child PIDs across irregular gaps. On MAC-MROSS-01 the largest group is at `13:48:41.198588`, `13:49:08.198588`, `13:49:43.198588`, and `13:50:02.198588` UTC. The associated shell histories have second-level start times. The fork events appear to add a shared fractional offset to those seconds.
- [contract_gap] In `zeek-core/smb_mapping.json` line 93, UID `C4bqaKVpaYQLPkuTrz` records a share mapping at `17:35:24.871449Z` for `10.10.1.22:59392 → 10.10.2.20:445`. No supplied `conn.json` contains that UID or tuple. A connection still open when collection ended or a lost connection export could explain the gap.

## Evidence For Real

- Windows event fields support the joins that detection rules rely on. On DC-01, Security 4624 and 4634 records `28245705` and `28245724` share the same account SID, network logon type, and LUID `0x5388d09`. Security 4688 record `28245320` gives the new PID as `0xe48`, matching decimal `3656` in Sysmon 1 record `3288923`. The creator PID and both image paths agree.
- The macOS SSH evidence distinguishes transport, the authenticator message, process execution, and normalized login. For `10.10.1.42:54545 → 10.10.1.41:22`, core Zeek sees the TCP session begin at `16:02:02.087110Z`. MAC-MROSS-01 records an inbound eCAR flow at `16:02:04.360Z`, Unified Log acceptance at `16:02:08.243284Z`, and an eCAR login at `16:02:10.018Z`. ES confirms the receiving SSH process as PID `44182` and shows the subsequent shell exec under a different PID.
- APP-INT-01 shows one session already closing at `13:01:28.744915Z`, and later shows PID `3400627` accepting a key at `14:29:12.645249Z`, opening a PAM session at `14:29:12.747346Z`, and closing it at `15:01:09.325087Z`. The stable SSH PID and staggered records support a lifecycle join while allowing the first session to have started before the export.
- Zeek distinguishes established, rejected, and incomplete connections and handles TLS versions differently. TLS 1.3 rows expose SNI and handshake history without certificate file IDs. Some TLS 1.2 rows include certificate file IDs. None of the 212 distinct fingerprints in the 1,308 X.509 rows changes subject, issuer, serial, validity, algorithm or DNS SAN metadata across its occurrences.

## Detailed Analysis

All times are on November 2, 2026 UTC unless stated otherwise. I parsed Windows Security and Sysmon XML, records from three Zeek sensors, normalized eCAR JSON, both Mac endpoints' ES and Unified Log exports, and Linux syslog. Kerberos audits identify the Windows domain controllers. Local daemons and audit families support the Linux service and Windows file-server roles. ES shows arm64 executable observations and declares message version `11`. The exact macOS release is unavailable from the supplied records. An observed `sw_vers` process does not expose its output.

### Record checks

| Record | Parsed fields and detection implication |
| --- | --- |
| DC-01 Security 5156 record `28245280` | `13:00:18.3670663Z`, PID `2336`, NT device path for LSASS, direction `%%14592`, layer `%%14610`, protocol `17`, port `52587 → 88`. |
| DC-01 Sysmon 3 record `3288908` | Same UDP tuple and LSASS PID `2336`. Process GUID `{83eb9c06-a056-6ae0-9602-001009e0eb67}` and millisecond `UtcTime` support process enrichment. |
| DC-01 Security 4769 record `28245281` | `13:00:18.3707849Z`, service `DC-01$`, address `::ffff:10.10.2.21`, port `52587`, status `0x0`. IPv4-mapped address normalization recovers the WFP tuple. |
| DC-01 Security 4768 record `28245388` | `13:03:23.7991453Z`, `krbtgt` service and SID ending `-502`, preauthentication type `2`, status `0x0`. This covers a separate account from the 4769 example. |
| DC-01 Sysmon 1 record `3288923` | `13:01:36.8896748Z`, image `taskhostw.exe`, PID `3656`, parent PID `2352`, named hash algorithms and executable metadata. |
| DC-01 Security 4688 record `28245320` | `13:01:37.2023469Z`, child `0xe48`, creator `0x930`. The values match the Sysmon 1 example after decimal conversion. |
| DC-01 Security 4624 record `28245705` | `13:10:30.3364089Z`, version 2, type 3 Kerberos, `MAIL-FIN-01$`, client `::ffff:10.10.2.27`, LUID `0x5388d09`. |
| DC-01 Security 4634 record `28245724` | `13:10:49.8084721Z`, same LUID, account SID and type 3. |
| DC-01 Security 1102 record `1` | `18:42:20.0702537Z`, Eventlog provider, actor in namespaced `UserData/LogFileCleared`. An `EventData`-only parser would discard the actor. |
| Zeek core `conn.json` line 1 | UID `CmN2OeyFuu5qT4yxIk`, UDP 53, `SF`, one packet in each direction, `0.000678` second duration. |
| Zeek core `dns.json` line 1 | Same UID, tuple and timestamp, DNS transaction `21686`, A answer `10.10.2.20`, TTL `1800`, RTT `0.000678`. |
| Zeek core `conn.json` line 4793 | UID `C0gyInCD9UPMDzFCeIG`, TCP 3389, `10.10.1.31:50252 → 10.10.2.10:3389`, open `14:57:33.487662Z`. DC-01 type 10 record `28250593` follows at `14:57:42.0283529Z` on the same client tuple. |
| APP-INT-01 `syslog.log` line 83 | RFC 5424 envelope, SSH PID `3400627` accepts public-key authentication at `14:29:12.645249Z`, client port `50990`. |
| APP-INT-01 `syslog.log` line 84 | Same SSH PID and account, PAM session opens at `14:29:12.747346Z`. Zeek core UID `C22KOcQy2Md2lw8BTU` sees TCP 22 already open on the client tuple. |
| MAC-MROSS-01 ES line 1 | `13:07:32.811343Z`, launchd's audit token identifies PID `1`, the fork child is PID `25527` with PID version `2482477`. |
| MAC-MROSS-01 ES line 2 | `13:07:32.820534Z`, exec actor retains the fork child's audit identity, and the target stays PID `25527` with PID version `2482478` and image `/usr/libexec/xpcproxy`. |
| MAC-MROSS-01 ES line 65 | `14:39:30.336791Z`, close notification carries `modified:true` and `was_mapped_writable:false` for an editor-owned file created in the prior record. |
| MAC-MROSS-01 Unified Log line 3 | `16:02:08.243284Z`, `sshd-session` PID `44182` writes the acceptance message with matching client port, writer and sender identities, and boot UUID. |

### Correlation and parsing behavior

The ten Windows Security files contain 17,780 events across 29 IDs. The ten Sysmon XML files contain 11,606 events across nine IDs. Security 4624 and 4625 use distinct audit keywords for success and failure. Sysmon preserves numeric process IDs, GUIDs, millisecond payload UTC, and 100 ns header timestamp precision. File-server Security records `271777–271780` show a 5145 share access at `13:00:05.9658109Z` and a 4656/4663/4658 sequence on handle `0xb013d0ff` with an unchanged subject LUID and process ID. WS-AJOHNSON-01's lock, type 7 logon, and 4801 unlock records share LUID `0x254febf`. A process already used this LUID earlier in the window, which fits an unlock of the existing session. Five 4634 records lack an observed 4624, with pre-window sessions a plausible explanation.

I indexed 23,141 Zeek connections and checked 14,032 protocol rows with a direct `uid` against their own sensor's connection rows. One SMB mapping could not be resolved. The matched rows had no conflicting tuple fields, and the protocol timestamps tested fell within the respective observed connection intervals. For the SSH tuple `10.10.1.41:62103 → 10.10.4.10:22`, core and database sensors have separate UIDs and start times about 58 ms apart. The server accepts authentication roughly nine seconds after each sensor's start. Detection content evaluating multiple sensors can use the tuple and bounded time to correlate those views.

The Mac ES records carry `schema_version:1`, `version:11`, and `action_type:1` notifications. I matched the PID and image for all 96 eCAR process creates to ES fork children and all 94 eCAR terminations to ES exits. For PID `25527`, eCAR keeps object ID `7b7636d5-884a-4234-96a3-13fb78150978` across creation and exec modification while ES exposes the PID version transition. The separate Unified Log policy message at `15:42:09.009673Z` is a kernel-component observation concerning PID `42008`. I drew no authorization outcome from the ES notification envelope and no evidence of successful execution from that policy message.

### macOS timing calculation

I converted UTC timestamps to integer microseconds and subtracted 24 times that value from each raw Mach field. On MAC-MROSS-01, all 157 ES and four Unified Log records produce one constant, implying an epoch of October 21 at `13:00:00.000000Z`. On MAC-MROSS-02, all 163 ES and two Unified Log records yield a different, equally exact constant, implying October 6 at `13:00:00.000000Z`. Both formats agree exactly in the arithmetic. An export that rebuilt or quantized its Mach fields could also produce this relationship.

On MAC-MROSS-01, ES lines 35/38/41/44 end in `.198588`, and lines 55/58/61 end in `.487145`. On MAC-MROSS-02, lines 86/89/92 end in `.965208`. In each group, the child PIDs differ, the gaps span unequal numbers of seconds, and the matching shell history lines report the same whole seconds. Across both hosts there are 54 ES fork rows whose actor image is `/bin/zsh`, with ten rows in those three groups. A process-sequence analysis can still use the record order. The repeated fractions make the stated precision unsuitable for measuring the intervals between those forks.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS ES and Unified Log | Both hosts, all 326 records | High. Exact per-host mapping, round-hour UTC epochs and zero raw tick residue indicate reconstructed timing. |
| `distribution_texture` | macOS ES and zsh histories | Ten forks across three groups on two hosts | High. Fractional duplication across distinct children and irregular gaps reinforces the clock finding. |
| `contract_gap` | Core Zeek SMB mapping and connection telemetry | One direct UID among 14,032 protocol records | Low. A live connection or export loss remains plausible. |

## Realism Score by Category

- **Field format accuracy:** 9 — The sampled XML, Zeek JSON, syslog and Mac fields support ordinary parsing and event-type distinctions.
- **Temporal patterns:** 5 — macOS clock values and fork groups show exact quantization on both hosts, while other sources exhibit plausible timing.
- **Cross-source correlation:** 9 — Windows session/PID, macOS SSH and file-related references generally join, with one unresolved Zeek SMB mapping in the direct UID check.
- **Behavioral realism:** 8 — Long and short lifecycles, differing authentication methods, collection boundaries, and transaction variations are visible.
- **Environmental consistency:** 8 — Domain controllers, file servers, Linux services, and arm64 Mac endpoints exhibit compatible event families and traffic roles.

## Recommendations

- If this were synthetic, preserve native tick residuals and wall-clock precision when rendering macOS timestamps. If the collector rebuilds raw clock values, document that conversion for consumers comparing both fields.
- Generate distinct subsecond fork times for distinct processes. Where the source provides only shell-history timestamps, retain second-level precision or model each fork's finer timing separately.
- Preserve any available live-connection state for SMB conversations still open at capture end. For conversations closed in the window, retain the matching connection row and its sensor UID alongside the mapping.
