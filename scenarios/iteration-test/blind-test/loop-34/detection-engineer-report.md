# Detection Engineer — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 79  
**Synthetic-Confidence Score:** 64

## Executive Summary

The Windows, Linux and Zeek records support realistic SIEM parsing and correlation, including multi-source SSH, Windows process, and Windows object-access joins. The strongest evidence for synthetic origin is the exact reconstruction of raw macOS clock ticks from microsecond wall times across both native record families and both Macs. A small set of dangling Zeek file references adds a separate collection or generation defect.

## Evidence For Synthetic

- [distribution_texture] Every native Mac clock value lands on the same whole-microsecond grid. For all 157 Endpoint Security and four Unified Log rows from MAC-MROSS-01, subtracting `mach_time / 24` or `machTimestamp / 24` microseconds from wall time gives exactly `2026-10-21 13:00:00.000000Z`. All 163 Endpoint Security and two Unified Log rows from MAC-MROSS-02 give exactly `2026-10-06 13:00:00.000000Z`. Those anchors are also the two recorded launchd start times. The invariant spans different event types, two native export formats and two hosts with several hours of observations each. A common export or sanitization step could manufacture the same precision signature.
- [contract_gap] Thirteen of 908 HTTP response file IDs lack a row with that `fuid` in the same sensor's `files.json` (six of 334 on core and seven of 562 on DMZ). Eleven of the failures occur on completed `SF` connections with `missed_bytes=0`. At `13:58:00.147836Z`, core HTTP line 310 reports a 65,300-byte response and names `FcbDE1N9ivu5iMLyHD` on `CgBPYANzYH4mXpVjAO`. File metadata exists for the next two responses on that UID, so the example survives a same-connection coverage check. DMZ HTTP line 779 at `14:52:52.235691Z` names `FsRSfyFWCnOH02eLSs` for a 1,013-byte HTTP 403 response, also without a file row. A downstream file-log filter could explain the difference, so this has less weight than the clock signature.
- [weak_signal] All 95 visible Mac Endpoint Security process exit events have raw wait status `stat=0` (45 and 50 per host), across interactive shells, utilities, SSH processes and GUI applications. The two files are clearly selected views. A success-biased collection or export can produce this pattern, and the absence of failed exits carries little weight.

## Evidence For Real

- Windows Security and Sysmon use different native times and representations. Across all ten Windows hosts, each of the 383 Security 4634 rows with a matching visible 4624 had an earlier same-host record for the same SID, logon ID and type. The five without a visible match were left unscored. Comparing Security process create and terminate records with the nearest same-host, same-PID Sysmon observation within four seconds found consistent images, parent PIDs, parent images, command lines, and mapped lifetimes wherever applicable.
- FILE-SRV-01 preserves distinct SMB share and file observations. Security event records 271777–271780 link a share-access check, handle request, write and handle close at `13:00:05.9658109Z` through `13:00:09.7044244Z`. The handle is `0xb013d0ff`, the logon is `0xf62b74b` and the write access mask is `0x2`, matching access token `%%4417`. Across the checked 4656, 4663, 5140 and 5145 rows, decoded access lists agreed with masks.
- The three Zeek sensors exhibit different traffic mixes and connection outcomes. DNS, HTTP and SSL records join to an in-sensor connection with the same tuple and a compatible timestamp for all 13,600 records across those three families. HTTP bodies also fit the corresponding directional transport byte counts when summed over transactions on the same UID. TLS 1.3 rows contain no passive certificate-chain file references, while TLS 1.2 includes both observable chains and sessions that lack them.
- The Mac source families carry distinct meanings. MAC-MROSS-01 records a kernel AppleSystemPolicy denial message for PID 42008 at `15:42:09.009673Z` and shows no matching exec notification for that binary. Separately, its Endpoint Security fork and exec observations preserve the PID and start time through exec, advance PID version, and distinguish the calling process from the new image. The rows identify themselves as ES message version 11 and declare ARM64 in exec metadata. The exact OS build was unavailable from the records examined.

## Detailed Analysis

### Record-level checks

Times below are UTC on November 2, 2026 unless a date is shown. Host names are abbreviated to the corresponding directory prefix. XML references use `EventRecordID`, and text and JSON references use one-based line numbers.

| Source and record | Detection check |
| --- | --- |
| DC-01 Security 28245269, 4776 at 13:00:05.5841888 | Credential validation shows `MICROSOFT_AUTHENTICATION_PACKAGE_V1_0`, workstation `WS-MCHEN-01`, status `0x0` and success keyword `0x8020000000000000`. |
| DC-01 Security 28245280, 5156 at 13:00:18.3670663 | WFP event gives numeric protocol 17, a device path to LSASS, decimal PID 2336 and the tuple `10.10.2.21:52587 → 10.10.2.10:88`. |
| DC-01 Security 28245281, 4769 at 13:00:18.3707849 | TGS record preserves port 52587 and uses the IPv4-mapped address `::ffff:10.10.2.21`. Service and client are distinct machine accounts. A cached or pre-window TGT is compatible with this observation. |
| DC-01 Sysmon 3288908, 3 at 13:00:18.3883432 | `Initiated=false`, `Protocol=udp` and PID 2336 agree with the endpoint's role in the WFP and TGS records. |
| DC-01 Security 28245320 and Sysmon 3288923, 4688 and 1 at 13:01:37.2023469 and 13:01:36.8896748 | `NewProcessId=0xe48` equals Sysmon `ProcessId=3656`. The image is `taskhostw.exe`, the parent PID is 2352 and the session uses `0x3e7`. Sysmon preserves separate `UtcTime` precision in milliseconds. |
| DC-01 Security 28245698 and 28245699, 4624 and 4672 at 13:10:16.4138675 and 13:10:16.4406977 | Type 5 Network Service logon uses SID `S-1-5-20` and LUID `0x3e4`; the privilege assignment repeats that identity. |
| DC-01 Security 28245724, 4634 at 13:10:49.8084721 | Network logoff for `MAIL-FIN-01$`, type 3, `0x5388d09`. Logoff uses the target logon ID, with no need to infer it from a username match. |
| DC-01 Security 1, 1102 at 18:42:20.0702537 | The record-number sequence resets at the clear event, following record 28261098 less than a second before. That is consistent with an external collection holding records from both sides of the clear. |
| MAIL-FIN-01 Security 1447445, 4625 at 14:43:18.7251932 | Failure keyword `0x8010000000000000`, status `0xc000006d` and disabled-account substatus `0xc0000072` appear with a local batch logon and no remote IP/port. |
| FILE-SRV-01 Security 271777–271780, 5145, 4656, 4663 and 4658 | The relative SMB file name and full NT path resolve to the same object. The event 4663 mask narrows the requested access to a concrete write operation and the handle subsequently closes. |
| Zeek core DNS and conn line 1, `CmN2OeyFuu5qT4yxIk` at 13:00:03.868779 | Proper scalar/array typing, A answer count matches TTL count, duration matches the DNS RTT on this single request/response, and each one-packet IPv4 datagram has exactly 28 bytes beyond UDP payload. |
| Zeek DB HTTP line 1, `CejGkF1Vxdvx1XEH8` at 13:03:29.745278 | A 407 CONNECT includes a 753-byte response body and the tracked file `FQ0iz2f8E8pfvGFcC` with the same size. The successful CONNECT examples carry an empty HTTP body. |
| Zeek DMZ SSL and X.509 line 1 at 13:00:37.776295 and 13:00:37.793279 | The first TLS 1.2 chain reference resolves to X.509 `id=FRyFsEh4MAbEtjYGgt`. Certificate validity encloses the TLS event. |
| APP-INT-01 syslog lines 82–85 at 14:29:07.365583 through 14:29:13.256698 | TCP peer, public-key authentication and PAM open are ordered on sshd PID 3400627, followed by logind session 183. The normalized endpoint record at 14:29:13.539 preserves source port 50990 and session 183. |
| MAC-MROSS-01 Endpoint Security lines 1–2 at 13:07:32.811343 and 13:07:32.820534 | Fork child PID 25527/version 2482477 becomes the actor in the next exec. The exec target retains PID 25527 and advances to version 2482478 with the xpcproxy image. These notifications describe process observations. |
| MAC-MROSS-01 Endpoint Security lines 89–91 at 15:40:43.810295 through 15:40:44.057191 | A Code actor creates and closes a temporary file and renames it. The source inode remains stable across the observed operations, and the file close and rename remain distinct events. |
| MAC-MROSS-01 Unified Log line 2 at 15:42:09.009673 | `processImagePath=/kernel` and the AppleSystemPolicy extension as `senderImagePath` are distinct. The message explicitly describes a denial, with no visible matching exec for the named app. |
| Zeek core conn line 6610, MAC-MROSS-01 Unified Log line 3 and eCAR lines 334, 340 and 388 | UID `C1B9QD95DnS1WFK2XsO` opens at 16:02:02.087110, eCAR inbound FLOW is at 16:02:04.360, Unified Log authentication from port 54545 is at 16:02:08.243284, and eCAR records login at 16:02:10.018 and logout at 16:18:11.839 under object ID `6a520756-8d55-4fcc-a4a7-9066496e02b3`. Zeek closes at 16:17:58.980573 and the visible native sshd-session exit occurs at 16:17:59.997826. |

### Collection and identity checks

The window is approximately 13:00–19:00 UTC. Thirteen dangling HTTP response file IDs occur throughout the window rather than at its edges. The file family is present on every Zeek sensor. No header or manifest accompanying the supplied records describes a file-log filter, and file IDs were scoped to their own sensors. IDs from different sensors were treated as independent observations.

A coarse proxy join on host, method, URI and second selected the wrong connection in some cases. Matching the logged `client_src_port` where present removed all candidate byte or duration violations in this check. For instance, proxy line 243 uses client port 53252 while a different core HTTP transaction for the same host and domain within the same second uses 56948. A SIEM joining on time and domain alone could misclassify the larger proxy tunnel as a contradiction. Similarly, all 77 DNS-specific Snort alerts examined joined to the same tuple within two seconds and their alert TLD agreed with the visible DNS query.

The Mac clock result uses integer microseconds to avoid floating-point rounding. On MAC-MROSS-01, the first ES record's `24894067472232` ticks equal exactly `1037252811343` microseconds, which subtracts from the corresponding wall time to the launchd anchor. On MAC-MROSS-02, the first ES record's `56004668291328` ticks similarly give exactly `2333527845472` microseconds. Both exports expose their original-seeming raw clock fields and every one of those tick values is divisible by 24. A 24 MHz counter on its own is plausible. The uniform sub-microsecond phase and exact wall time relationship across every record are the observations carrying weight.

## Synthetic Indicator Summary

| Category | Source family | Scope | Effect on score |
| --- | --- | --- | --- |
| `distribution_texture` | macOS Endpoint Security and Unified Log | 326 records, two Macs, two time anchors | Major. Identical tick quantization and exact wall time mapping across separate export shapes suggest reconstructed native clocks. |
| `contract_gap` | Zeek HTTP, files and conn | 13 of 908 response FUIds on two sensors. Eleven on zero-gap completed flows. | Moderate. File-dependent detections lose a declared object, even with same-flow file coverage or healthy transport. Export filtering remains plausible. |
| `weak_signal` | macOS Endpoint Security exits | 95 exits over both Macs | Small. The sample is selected and the visible exits may all have succeeded. |

## Realism Score by Category

- **Field format accuracy:** 8 — Sampled Windows event fields, Linux syslog, and Zeek JSON conformed to the expected types and native representations. Raw Mac clock precision is suspect.
- **Temporal patterns:** 6 — Transport and session sequences have distinct source timings. The two Mac clock fields lose the same sub-microsecond variability across every event.
- **Cross-source correlation:** 8 — Windows identifiers, Zeek tuples, SSH sessions and file handles link correctly in the checked records. Some Zeek HTTP file references cannot be resolved.
- **Behavioral realism:** 8 — Visible traffic includes ordinary successes, failures and distinct process/file lifecycles. Every visible native Mac wait status records success.
- **Environmental consistency:** 9 — AD, SMB, Linux services, Mac workstations, proxy and sensor mixes are coherent in the sample.

## Recommendations

- If synthetic, preserve native tick precision and derive wall and monotonic times through the platform's clock relationship. Test exported records for exact grid alignment and for identical rounding across source families.
- If synthetic, verify every emitted HTTP response `fuid` against the file observations emitted by that sensor. Where a collection filter drops file rows, preserve the filter details so downstream size, hash and MIME joins have explicit coverage.
- If synthetic and the ES collection is intended to represent routine process exits, check the wait-status distribution against the sampled process families and preserve the statuses of visible failures.
