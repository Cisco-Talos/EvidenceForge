# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 96  
**Synthetic-Confidence Score:** 86

## Executive Summary

The dataset supports defensible pivots across Windows, Linux, macOS, and network telemetry. The strongest evidence of synthesis is a forwarded HTTP upload whose archive and response timestamps disagree within one Zeek sensor, a Samba timing offset that is effectively constant within each session but changes between nearby sessions, and three clusters of ostensibly interactive Mac commands whose forks recur at the same fractional second to within 615 nanoseconds.

## Evidence For Synthetic

- [contract_gap] Both legs of the support-case attachment POST appear in `zeek-dmz/http.json` lines 1530–1531, with matching case, request size, and HTTP 200 response size. On the same sensor, the upstream archive starts at 16:35:33.022979 and has a recorded 2.118602 s file duration. The linked upstream 200 response body appears at 16:35:33.041730, 18.751 ms after the archive starts and 80.246 ms before the client-side archive first appears. The paired flows have no reported missed bytes. See `zeek-dmz/files.json` lines 1157–1161 and `zeek-dmz/conn.json` lines 6492 and 6494.
- [distribution_texture] For Samba traffic to FILE-LNX-01, I uniquely matched 78 successful open/read/write records across 40 Zeek UIDs to the server audit log. For 33 of the 34 UIDs with multiple matched operations, the Zeek-to-server timestamp delta varies by at most 2 µs within each UID. Across the 40 UIDs it ranges from 1.488612 to 1.703717 s. The same client, server, and file show 1.663584 s at 15:11 and 1.551854 s at 15:13. The very small intra-session variance and much larger session-to-session change are stronger evidence than either delay alone. See `zeek-core/smb_files.json` lines 76–81 and `FILE-LNX-01/syslog.log` lines 199–200 and 212–213.
- [distribution_texture] On MAC-MROSS-01, four `fork` records from interactive shell PID 29956 at 13:48:41, 13:49:08, 13:49:43, and 13:50:02 have fractional seconds between .198588166 and .198588671. The next ES record for each fork identifies a different child executable, and four matching entries appear in Maya Ross’s zsh history. Two more clusters show comparable submicrosecond phase locking on different parts of the timeline and on the second Mac. See `MAC-MROSS-01/macos_endpoint_security.ndjson` lines 35–45 and 53–60, its zsh history lines 4–7 and 9–11, and `MAC-MROSS-02/macos_endpoint_security.ndjson` lines 83–90 and its zsh history lines 8–10.
- [weak_signal] On one RDP session with a confirmed reconnect, independent TCP connections from `10.10.1.99` ports 39728 and 40492 to `10.10.1.35:3389` lasted 1,644.955557 and 1,644.955296 s, a difference of 261 µs despite different byte counts and a gap exceeding 16 minutes after the first transport closed. A consistent session timer could explain a similar duration. The precision of the repeat warrants limited weight. See `zeek-core/conn.json` lines 6554 and 7844, and WS-AJOHNSON-01 Security EventRecords 130672, 130721, and 130843.

## Evidence For Real

- The two Mac-to-Mac SSH sessions have coherent direction, exact source-port joins, authentication methods and privilege transitions. For the first, `10.10.1.41:51394 → 10.10.1.42:22` opens in Zeek at 14:24:26.071832. MAC-MROSS-02 records a successful keyboard-interactive/PAM authentication at 14:24:33.754805 and native ES records the user shell exec at 14:24:33.884418 with effective UID 501. The reverse connection uses port 53482 and a successful public-key authentication.
- The Windows RDP session can be tracked separately from its two TCP connections. WS-AJOHNSON-01 Security 4624 records type 10 and logon ID `0x26fcb7c` at 16:01:23.4231216, followed by 4779, 4778 and 4779 for `RDP-Tcp#4` from the same client, then 4634 at 18:55:01.6717948. The intermediate 4778 explains the subsequent transport using a different source port.
- Shared-file history has durable, intelligible state. Zeek observed the 73,841-byte manifest read at 15:11, Maya’s 71,993-byte write at 15:13, and Omar’s 68,985-byte write at 15:26. Marcus’s 18:01 read and Maya’s 18:42 read both agree in size and SHA-256 with Omar’s write. The same server also records access denial and a sharing violation under other file activity. See `zeek-core/files.json` lines 241, 245, 265, 570 and 638, and `FILE-LNX-01/syslog.log` lines 111–112 and 247.
- The background has role-specific texture. There are 11,415 Windows Filtering Platform permits among 17,416 Security records, 2,000 Kerberos service ticket events, and 33 failed logons. Workstations include bad-password failures, while the two DCs, file server, and finance mail server record disabled-account failures. Zeek records 60 DHCP exchanges and a mixture of established, unanswered, rejected and reset connections. Linux post offices have Postfix queue and delivery messages, the DB server has multipath activity, and the file server has Samba audit activity.

## Detailed Analysis

### Scope and approach

The primary observation window is 2026-11-02, approximately 13:00–19:00 UTC. I counted 23 hosts with normalized endpoint telemetry, including 10 with Windows Security and Sysmon, 11 with Linux syslog, and two with macOS Endpoint Security, Unified Log and zsh history. There are 37,518 normalized endpoint records, 17,416 Security and 11,321 Sysmon events, 4,187 syslog lines, 330 Mac ES records and five Mac Unified Log events. Ten distinct person-like principals appear in normalized LOGIN records. Network coverage comprises 22,955 Zeek connection records over three sensor directories, 25,683 perimeter firewall lines, 173 Snort alerts, and proxy and web access logs. Zeek tuples show internal addresses in the `10.10.1` through `10.10.4` ranges with workstation, server, proxy/DMZ and DB traffic. The available records support OS-family and host-role attribution. The two Mac ES exports declare message version 11. The reviewed records leave the installed macOS release unconfirmed.

I used timestamps, source ports, logon IDs, Windows ProcessGuids, Mac audit tokens and Zeek UIDs as available, checking source-native records against normalized endpoint data. XML counts are parsed Event elements. All timestamps in this report are UTC. I use the short hostname in endpoint source references.

### Download, execution and transfer

Proxy lines 538–539, 1103–1104 and 1325–1326 record three platform-specific downloads from the same support host. The Mac download joins by client source port 62411 to Zeek and to eCAR curl PID 33968, which creates the shell-script path at 13:48:44.074. Native ES independently observes curl exec and exit, and ES line 39 records Bash PID 34002 at 13:49:08.207342 with the downloaded script path in its captured arguments. On Windows, the corresponding downloaded executable has a separate Explorer-parented process at 14:46:18.835. The adjacent PowerShell process also has Explorer as its parent. On Linux, eCAR records the downloaded executable starting at 15:13:06.381 and terminating at 15:13:14.606. These observations establish execution on their respective hosts and leave the software’s intent unresolved.

On MAC-MROSS-01, Unified Log line 2 records AppleSystemPolicy’s explicit blocking message for attempted MeetingAssist PID 47104 at 15:42:09.009673. The relevant ES and eCAR slices provide no corroborating MeetingAssist execution or resulting child behavior. The root-owned inventory plist observed on both Macs is a separate file artifact. The records establish placement and later deletion in eCAR, while registration and activation remain unconfirmed.

The material outbound transfer is the Linux support-case archive. WS-LNGUYEN-01 eCAR lines 477–487 show archive creation at 16:35:15.507 and a read by curl PID 3264128 at 16:35:33.175, with the curl endpoint flow using source port 60091. Proxy line 2262 records the matching POST and a 200 response. Zeek independently records the 1,572,864-byte gzip file on each leg. File UIDs tie each request part and response to the respective connection, making the chronology testable. The inside leg places the 96-byte response at 16:35:35.806965, after its recorded archive interval ends at 16:35:35.777385. The upstream response appears at 16:35:33.041730, while its own recorded archive interval ends at 16:35:35.141581. Buffering and sensor vantage can alter ordering between observers, and a server can sometimes issue an early response. Here both legs appear in the same DMZ sensor file, the 200 is tied to matching request and response sizes, and even the upstream leg has internal timing tension. An export that rewrites per-leg timestamps could produce the pattern. The POST demonstrates an outbound file transfer to a case endpoint. Authorization and file contents remain undetermined.

### Remote sessions, account boundaries and directory changes

Zeek UID `Cu8FSk4bDMa3407Yu4H` joins the first Mac SSH transport to both endpoints' FLOW records and target Unified Log line 2. The target eCAR login records SSH logon ID `0x138a4f5f`, and native ES lines 59–61 trace the root session process through a user child to zsh. In the reverse session, Zeek UID `CNDiBLhD3OsZHjHItfV` joins Unified Log line 3 on MAC-MROSS-01, eCAR logon ID `0x899e976`, and the shell and logout series. A separate 17:02 transport from MAC-MROSS-01 to APP-INT-01 uses source port 53827, joins Zeek UID `CnJs8oc6vDWXiEk02d`, and has an accepted-password record, PAM session open for UID 2176, logind session 268, Bash under that session and PAM close. The logs support different local and server-side identity contexts for the same account name.

On DC-01, a type 3 logon for `aisha.johnson` from `10.10.1.35` is visible in eCAR, and Windows Security 4697 records `PSEXESVC` service installation as that same logon at 17:00:12.4120318. Security 4688 joins to Sysmon ProcessGuid `{83eb9c06-c19d-6ae8-a002-000041d7c309}` via PID 4916, image and time, with `services.exe` as parent, and then to its child and termination. At 17:15, Security records creation of `svc_dirsync` and its addition to Domain Admins. At 17:19, service and scheduled-task creation have distinct records, and the new service executable is separately observed starting at 17:29. Security EventRecordID 1 records an audit clear at 18:42:22.4253834. This supports discrete directory and execution outcomes. Individual tool names and lateral traffic are insufficient to establish authorization or a single actor across all endpoints.

### Share timing and source scope

To compare Samba records I joined Zeek SMB operations directed to `10.10.2.21` to FILE-LNX-01 audit rows on exact client IP, share name, normalized relative path and operation, with a two-second tolerance and a unique match. For UID `C1asnLnEgGiOGNNoFT`, the wire open/read times are 15:11:24.751720 and 15:11:24.866229. The server audit reports 15:11:26.415304 and 15:11:26.529813, both 1.663584 s later. Zeek’s established transport ends at 15:11:25.379379, whereas native Samba reports successful NTLM at 15:11:26.119618 and eCAR reports the exact client-port login at 15:11:26.219. In total, 34 successful audit operations across 18 matched UIDs occur after the corresponding Zeek TCP end on the supplied clocks. A host-versus-sensor clock offset could explain individual inversions. It does not explain the microsecond equality of several operation intervals coupled with a different apparent offset for the same host and sensor across many adjacent sessions. A per-session timestamp transform during export is a plausible alternative to generation.

The background volume varies by role and the source mix supplies credible investigative pivots. In the native evidence, I checked the 271 core Zeek SMB file records against their connection UIDs. Their timestamps stay inside the reported transport intervals and file sizes fit the directional payload counters. I also checked Sysmon process identities through matched ProcessGuid, image and lifetime where both endpoints of a lifecycle were visible. I found no image conflict or event more than one second beyond the matched process lifetime in those checks. These checks support coherent source-local structure even where source-to-source timing is problematic.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Why it affected the score |
| --- | --- | --- | --- |
| `contract_gap` | Zeek DMZ HTTP and files | One complete, two-leg HTTP upload | The same observer timestamps the origin’s successful response before the matching client archive appears and well before the origin-side archive interval ends. |
| `distribution_texture` | Zeek SMB, Samba audit and eCAR | 78 operations across 40 UIDs and eight principals | Session-dependent timing offsets are almost perfectly preserved within operations, and many reported server successes land outside the matching TCP interval. |
| `distribution_texture` | macOS Endpoint Security and zsh history | Three clusters of shell forks across two Macs | Different commands separated by tens of seconds share a fractional phase within 615 ns, visible in full-resolution native timestamps. |
| `weak_signal` | Zeek TCP and Windows Security | Two connections for one RDP session | A precisely repeated transport duration adds modest evidence. Service timeouts and a single matched pair limit attribution. |

## Realism Score by Category

- **Field format accuracy:** 9 — Parsed Security/Sysmon payloads and Zeek connection/file references were consistent in the checks performed.
- **Temporal patterns:** 5 — Independent shell forks cluster at submicrosecond phases, and Samba timing behaves as if stamped at the session level.
- **Cross-source correlation:** 7 — Exact tuples, file UIDs and logon identities support usable pivots, with a material timing defect in the two-leg upload.
- **Behavioral realism:** 8 — Connected process, session, file and directory events preserve privilege boundaries and distinguish execution attempts from observed effects.
- **Environmental consistency:** 8 — Service, host and account roles fit the observed traffic, with plausible scheduled, administrative and authentication noise.

## Recommendations

- If this were synthetic, derive both legs of a proxied upload from a shared byte-transfer timeline. Validate archive starts, last bytes and final responses against each leg’s file records, connection bounds and observation clocks.
- If this were synthetic, retain a stable FILE-LNX-01-versus-sensor clock relationship over the observation window. Use operation-specific lag where appropriate and validate server success against the connection interval after applying that offset.
- If this were synthetic, vary the execution start within each second for interactive shell actions independently. Derive the ES fork, exec and exit timestamps from those individual process lifecycles.
