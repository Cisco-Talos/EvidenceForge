# Host/EDR Forensics Analyst — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 76

## Executive Summary

The endpoint records are likely synthetic. The strongest evidence is a uniform ordering and narrow timing band across 1,048 Windows process starts, reinforced by repetitive Linux background activity and short-lived SMB connections for routine Mac file access. The dataset preserves credible process, session, and file identities across sources, including where the Mac records distinguish a blocked execution attempt from a completed process lifecycle.

## Evidence For Synthetic

- [distribution_texture] In all 1,048 Windows joins by host, PID, and image, Security 4688 XML `TimeCreated.SystemTime` followed Sysmon 1 `TimeCreated.SystemTime` by 35–649 ms, with a median of 142 ms. In the same ten hosts, Security preceded Sysmon for 221 of 868 matched exits, which weakens a general clock-offset explanation. DC-01 Security record 28247399 at 13:46:20.0743156 and Sysmon record 3289571 at 13:46:19.4251043 illustrate the upper end of the creation band. A product-specific creation and publication pipeline could produce a directional lag. Its consistency across every measured start and all ten hosts is the diagnostic evidence.
- [distribution_texture] Ten of eleven Linux `syslog.log` files each show exactly 36 records tagged `CRON`, all for the same `sysstat` collector, on a ten-minute schedule with minute phase either 05 or 06 and every timestamp within 354 ms of the scheduled second. The same narrow profile spans the web tier, two mail servers, file server, proxy, application server, monitor and user systems. A common cron schedule can explain periodicity. The uniformity of the observed command mix and timing profile across those roles increases the weight.
- [distribution_texture] In separate Linux hosts, `irqbalance` repeats identical tuples of IRQ, hardware alias, CPU and message. APP-INT-01 at 13:06:05.255669, DB-PROD-01 at 13:05:42.568784 and PROXY-01 at 13:07:56.374271 all report IRQ 16 classified for CPU 0 on `ahci`. FILE-LNX-01 at 13:25:15.604550 and WEB-EXT-01 at 13:14:52.374753 report IRQ 86 classified for CPU 2 on `mlx5_comp1`. Shared hardware and software images can produce matching assignments. The repeated combination across several role groupings looks like a small shared background vocabulary.
- [environment_or_collection_plausibility] On both Macs, ordinary local commands using paths under `/Volumes` align with separate short, closed SMB connections. The 14 TCP/445 connections from 10.10.1.41 and 10.10.1.42 in `zeek-core/conn.json` all have state `SF` and last 0.99–3.75 s. In 13 cases Zeek records a tree mapping. The three MAC-MROSS-01 operations on the ClinicalResearch share between 15:11:00 and 15:13:18 each use a new TCP connection, even for neighboring directory and file access. Connection churn is possible. This repeated shape is unusual for accesses through a retained SMB mount.
- [weak_signal] MAC-MROSS-01 `ecar.json` line 199 reports PID 33968 creating the connector output file at 13:48:43.214, 1.018 s before the start of its matched proxy TCP tuple in `zeek-core/conn.json` (UID `C5nVJhqXA2C66WUgn5`). The eCAR FLOW appears at 13:48:45.734. Proxy lines 706–707 report the matching tunnel and a successful GET at whole-second precision within 13:48:44. A path create can describe an empty file being opened, and collection delays can differ. I gave this ordering little weight because the record does not establish when response bytes first reached the file.

## Evidence For Real

- Windows process records capture plausible lineage and consistent identity. At WS-EBROOKS-01, Security 4688 record 949137 and Sysmon 1 record 359537 describe `smss.exe` PID 4072, parent PID 3304, SYSTEM logon `0x3e7` and terminal session 2. The next `winlogon.exe` Sysmon record references the former process GUID as its parent, and eCAR lines 2–3 connect the corresponding parent and child object UUIDs. No duplicate create GUID or backwards create/exit pairing appeared in my Sysmon join. Repeated populated hash sets were consistent for a given host, full image path and file version.
- Windows session and role distinctions are present. At WS-AJOHNSON-01 the 14:05:01.6403476 lock, 14:22:05.7471231 Type 7 unlock authentication and 14:22:06.2823620 unlock event all retain `0x25d3b2c`. The domain controllers have substantial machine-account Type 3 traffic. The Windows file server has both SMB access auditing and ordinary service-account logons. Sysmon processes include Outlook under workstation Explorer and RDP and SSH clients on workstations used for administration.
- Linux SSH evidence retains both realistic stages and lifetimes. APP-INT-01 SSHD PID 3409226 accepts a key from 10.10.1.42:49188 at 15:01:40.910373, opens PAM, and closes PAM at 16:00:29.854865. Its eCAR inbound FLOW precedes its eCAR session login, then the session logs out using the same object UUID and Linux session ID 187. The matching Zeek `SF` transport closes at 16:00:27.988, consistent with the observed application teardown.
- Linux background and user records contain genuine variation alongside the repetitive families. DB-PROD-01 logs storage-multipath activity, MAIL-CLIN-01 shows Postfix queue and delivery roles, and WS-LNGUYEN-01 presents desktop networking and a 67-entry history with sustained use of development tools. The latter's first `dhclient` binding in `syslog.log` states a renewal in 1,885 seconds at 13:01:20.081809, and the same PID issues its next request about 1,885.5 seconds later. The corresponding Zeek record gives a 3,600-second lease and matching address and server.
- On macOS, a native ES notification can describe two execution images of the same PID while eCAR retains a single lifetime UUID. Local Terminal and iTerm branches differ, and incoming SSH distinguishes the privileged session process, authentication process and logged-in shell. ES also captures a credible atomic save at MAC-MROSS-01 lines 90–92. The temporary file retains inode 4398046511106 from creation and modified close to rename, then later closes of `review-notes.md` retain that inode.

## Detailed Analysis

### Scope and method

I examined the endpoint exports and joined selected runtime examples to Zeek and the proxy export. Times are UTC on November 2, 2026. Line numbers are one-based in text and NDJSON logs. Windows XML examples use EventRecordID. The host directories carry the suffix `.meridianhcs.local`. The supplied record span is approximately 13:00–19:00. Initial logouts can refer to already-active sessions, and surviving processes can extend past the window.

Windows desktop and server roles derive from the Security and Sysmon event types, process images and domain or share evidence. For instance, `FileVersion=10.0.19041.1` on WS-EBROOKS-01 `winlogon.exe` identifies the component version recorded by the exporter. The Linux classification follows native application tags, PAM and systemd, and Debian-style `debian-sa1` and snapd output on applicable hosts. The Mac native sources are the ES NDJSON and the Unified Log exports. The ES messages declare schema version 1 and message version 11. The captures do not identify an exact macOS product build, so field interpretations were limited to what the visible messages support.

### Windows process and logon lifecycles

I parsed the ten Security/Sysmon XML pairs and joined launches by host, numeric PID and case-folded full path. There were 1,054 Security 4688 records and 1,048 Sysmon 1 rows, with all 1,048 Sysmon launches joined. Among these, 1,030 also had an eCAR PROCESS/CREATE row on the same key. I checked Security's hexadecimal creator PID against Sysmon's decimal ParentProcessId and found agreement among the joins. The timing comparison uses the same XML `SystemTime` fields on both sides. The exit comparison joins 4689 and Sysmon 5 by host, PID and case-folded full path. The exit sample shows both source orderings.

The visible process hierarchy includes subsystem launches, service children under `services.exe`, WMI workers from `svchost.exe`, and Search service workers. Security shows interactive Type 2, network Type 3, service Type 5, unlock Type 7, new credentials Type 9 and remote interactive Type 10. The visible Type 4 examples are failures. At FILE-SRV-01, RDP Type 10 Security record 271954 shows Aisha Johnson from IPv4-mapped `::ffff:10.10.1.35` on source port 49430. Zeek UID `CRe1trC3XKeA7xOy76` observes TCP/3389 from the same IPv4 address and port with a start at 13:33:07.553145. Target authentication follows at 13:33:15.4721539. I treated known SYSTEM, Local Service, and Network Service LUIDs as special identities in interpreting repeated service events.

### Linux endpoint activity

APP-INT-01 supplies both public-key and password SSH examples, with connection, auth, PAM, the eCAR session and eventual teardown. For the 15:01 session, eCAR lines 213–214 give inbound FLOW at 15:01:34.143 and LOGIN at 15:01:41.975. Lines 297–298 show LOGOUT at 16:00:30.835 and the SSHD process ending at 16:00:35.207. Shell history supplies command text and time. It does not establish whether each command completed or what it returned.

For the background check I counted the full `CRON` population in each file and compared the literal message. DB-PROD-01 is the one exception with no rows bearing that tag. APP-INT-01 begins at 13:05:00.304063 and ends at 18:55:00.294806. WEB-EXT-01 begins at 13:06:00.151356 and ends at 18:56:00.316404. I also observed role-specific exceptions to the shared texture, including Samba rights and sharing outcomes. FILE-LNX-01 lines 201–208 show a successful file operation and a later rejected open marked `sharing_violation` for the same manifest, each under a different smbd PID. The repeated cron and IRQ patterns are aggregate observations, and neither rules out shared provisioning.

### macOS process, transport, file and policy evidence

MAC-MROSS-01 native ES lines 4, 6 and 8 show Terminal PID 29954, user `login` helper PID 29955 and the Zsh session PID 29956. The login helper executes at effective UID 0, Zsh at effective UID 501. The latter keeps audit session 100003 and Terminal as responsible PID, with login as the immediate parent. The eCAR `logon_id` and POSIX session identifiers are separate from the ES audit session. On MAC-MROSS-02, the corresponding terminal branch includes iTerm and its helper, with a separate terminal tree.

For remote access from 10.10.1.41:58356 to MAC-MROSS-02, Zeek UID `C7Ymi5A20VZeWAGaX` opens at 14:24:26.771185, inbound eCAR FLOW appears at 14:24:27.358, Unified Log records keyboard-interactive acceptance at 14:24:32.785824, and native ES executes the user shell at 14:24:32.952836. Its privileged SSH leader has PID 224 and its shell has PID 230. The shell runs under UID 501 and audit session 100004. MAC-MROSS-01 records a separate inbound SSH session, with a public-key acceptance from 10.10.1.42:64841. These are platform-specific process and audit relationships.

For the ClinicalResearch manifest, MAC-MROSS-01 ES line 74 records `cat` PID 43411 at 15:11:05.502334. Zeek SMB records a read at 15:11:24.822057 on UID `CWFmHHSgWS3uiqnSiI0`, FILE-LNX-01 `smbd_audit` records the matching successful read at 15:11:25.056107, and Mac eCAR line 346 attributes a FILE/READ at 15:11:26.536 to PID 43411. This demonstrates coherent effects across sources even though the TCP connection pattern looks unusually short-lived. The records do not establish SMB client mount policy.

Both Macs have eCAR file creation and deletion observations for `/Library/LaunchDaemons/com.meridianhcs.endpoint-inventory.plist`. On MAC-MROSS-01 creation is at 13:21:47.359, deletion at 18:40:53.514. ES lines 29–32 establish a separate observed activation sequence with launchd forking PID 32290, the new PID executing xpcproxy and then `sw_vers`, and `sw_vers` exiting with status 0 at 13:31:24.274718. The repeated job-label activity supplies execution evidence. Plist creation and removal establish the filesystem lifecycle. Registration and unload times remain undetermined.

MAC-MROSS-01 Unified Log line 2 reports AppleSystemPolicy's rejected attempt for MeetingAssist PID 47104 at 15:42:09.009673. I found no corresponding successful native exec or eCAR process creation for that image/PID in the supplied endpoint records. This is compatible with the message's recorded policy outcome. I did not interpret the ES notification result structure as a policy disposition or attribute any file effects to that attempt.

## Synthetic Indicator Summary

| Category | Sources | Scope and score impact |
|---|---|---|
| distribution_texture | Windows Security and Sysmon | High. All 1,048 matched starts over ten hosts share a one-sided 35–649 ms offset. Matched exits on the same clocks have both orderings. |
| distribution_texture | Linux syslog | Moderate. Identical per-host cron counts and sole command, with repeated IRQ/hardware/CPU tuples and phrasing across several role groups. |
| environment_or_collection_plausibility | Mac eCAR/ES, Samba and Zeek | Moderate. Fourteen short SF TCP/445 connections and repeated tree mapping around ordinary volume access make the transport behavior look event-scoped. Collection or mount policy could explain it. |
| weak_signal | Mac eCAR, Zeek and proxy | Low. Output file creation is early relative to the matched transport. The row does not establish content arrival, and clocks or collection stages may account for the order. |

## Realism Score by Category

- **Field format accuracy:** 9/10 — Windows records, Linux syslog and Mac-native exports carry source-appropriate field shapes and usable identifiers.
- **Temporal patterns:** 6/10 — Broad activity varies, while Windows start-pair offsets, Linux background texture and SMB lifetimes are substantially less varied.
- **Cross-source correlation:** 8/10 — Process, session and file identities generally reconcile. The connector example leaves an open question about observation timing.
- **Behavioral realism:** 8/10 — Role differences, maintenance, lock/unlock, SSH, file saves and access failures are credible, while background repetition and SMB connection reuse are less convincing.
- **Environmental consistency:** 8/10 — Windows, Linux and macOS roles are distinct, with some suspiciously similar Linux daemon patterns across otherwise different hosts.

## Recommendations

- If this were synthetic, calibrate Security and Sysmon creation timestamp relationships against observed source-specific timing from several representative Windows hosts and collection configurations. Preserve separate capture and ingest clocks when those distinctions matter.
- If this were synthetic, retain genuine fixed cron phases while varying host cron inventories and active maintenance patterns by system role. Build IRQ background evidence around individual host hardware assignments and daemon behavior.
- If this were synthetic, retain SMB session and tree identities across nearby accesses to a mounted share where the client would reuse the connection. Preserve short, independent connections for clients and policies that open them per operation.
- If this were synthetic, distinguish initial file creation from response data reaching disk in the Mac download trace. Use stable process identity and the real source-specific ordering to relate file and transport observations.
