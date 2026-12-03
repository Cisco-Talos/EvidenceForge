# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 78

## Executive Summary

The records support credible hunts across a mixed enterprise, including Windows remote service execution, a Mac-to-Linux SMB file change, and a Linux workstation sending a support archive through a proxy. The strongest synthetic indicators are conflicting attachment-transfer timings within the DMZ sensor, single-SYN accounting in every TCP attempt with no observed reply across three sensors, and two important Windows service-install logons whose source ports fail the exact network pivot.

## Evidence For Synthetic

- [contract_gap] The same `zeek-dmz` sensor shows the proxy-to-server attachment POST `CGJawblVg3Z53SzDVh` receiving its 96-byte final HTTP 200 response at 16:36:40.820191 UTC, just 17 ms after the origin archive file begins. The egress archive's `files.json` interval continues for another 11.568 seconds and ends roughly 4.064 seconds before the corresponding client-to-proxy archive interval `CURzBFHs6ZYxxBCg7` ends. Both archives have 1,572,864 observed bytes, zero missing bytes and `timedout=false`. The response appears after the archive on both client-leg sensor views. This combination is difficult to reconcile with ordinary forwarding of one successfully accepted attachment. File-analysis intervals and potential custom early-response semantics limit certainty about wire ordering.
- [distribution_texture] All 3,659 TCP `conn_state=S0` rows have `orig_pkts=1`, `resp_pkts=0`, `history=S`, and no `duration` field. The pattern spans 1,424 core, 2,229 DMZ and 6 database sensor rows. A single SYN is expected for many scan probes. The same pattern extends to recurring internal service paths, including 11 core attempts to the log collector on TCP/514 and 125 DMZ attempts to `10.10.2.30:8080`. A monitor policy that retains only the initial SYN could produce this texture, but the records provide no evidence of such a policy.
- [contract_gap] The Type 3 logon on `DC-01` at 17:00:10.916 identifies `10.10.1.35:62421` and Logon ID `0x558f1a0`, which the PSEXESVC install reuses. The contemporaneous Windows Filtering Platform and Zeek rows show source port `54607` for SMB and `54608` for RPC. The DirectoryCacheSvc sequence on `DC-02` repeats the issue at 17:25:28.255, with logon port `56965` and observed SMB/RPC ports `55059` and `55060`. I found no exact transport match for either claimed logon tuple in the supplied Zeek or endpoint flow records. An unobserved authentication connection remains possible.
- [distribution_texture] Across all 16 visible Type 10 logons, the delay from exact-tuple core Zeek TCP/3389 start to Security 4624 is 7.075–9.856 seconds. This covers five targets, several work periods, and the additional source `10.10.1.99`. Successful logons having a matching established transport is realistic. The tight delay band is a modest indicator of scripted timing across otherwise varied sessions, with saved credentials and shared client policy as plausible explanations.

## Evidence For Real

- RDP disconnect and Windows logoff are distinct. The `WS-AJOHNSON-01` RDP transport `CDziNrdp4jXyr6evtIU` opens at 16:01:17.384 and finishes around 16:53:20.124. Security 4624 records Aisha's Type 10 login at 16:01:25.010, 4779 records the same session's disconnect at 16:53:19.303, and 4634 logs off `0x26fcbcb` at 18:55:02.531. That lifecycle fits a desktop session surviving transport disconnect.
- The 14:24 Mac-to-Mac SSH connection can be followed from `zeek-core/conn.json` to endpoint flows, accepted authentication in Unified Log, normalized user session, and the native ES child shell. The receiver runs privileged SSH components and then a shell with the user's local UID 501. The 16:02 reverse-direction SSH login uses a different authentication method and leaves another matching lifecycle.
- The Samba server records both successful and failed activity at one real investigative pivot. On `FILE-LNX-01`, `smbd_audit` records Omar's successful manifest write at 15:26:04.573 and a sharing violation on a subsequent open at 15:26:10.806. The Zeek SMB records track changing observed file sizes over separate writes and stable size on later reads.
- The background contains useful confounders. Baseline Defender and Windows system processes access LSASS with varying masks, while a different workstation program produces both broad access and remote-thread creation. Linux server and workstation syslogs show different daemon mixes, and the database sensor sees successful MySQL flows alongside resets and incomplete connections.

## Detailed Analysis

### Collection and environment

The 117 supplied files cover approximately 13:00–19:00 UTC on November 2, 2026. I counted 23 hosts with eCAR records, comprising 10 Windows hosts, 11 Linux hosts, and two macOS hosts. eCAR includes 38 populated principal labels across services, machine accounts, local system identities and users. Those labels allow account pivots within a host or namespace. I infer a workstation segment `10.10.1.x`, internal infrastructure `10.10.2.x`, a DMZ `10.10.3.x` and a database segment represented by `10.10.4.10`. The three Zeek vantage points have overlapping visibility, so their 25,036 connection rows include multiple observations of the same connections.

The 40,161 eCAR records, 18,020 Windows Security records, 11,805 Sysmon records, 4,198 Linux syslog entries, 5,882 proxy rows, 29,239 ASA messages, and 176 Snort alerts provide useful search context around the notable events. The two Macs additionally have 349 ES notifications, five filtered Unified Log records, and separate shell histories. I used their message version 11 ES records for observed process, file and audit-token relationships and the Unified Log for the terms of its reported authentication and policy messages. The data supports platform attribution, while precise endpoint OS builds remain uncertain.

### Windows identity, process and transport pivots

The RDP flow from Linux workstation address `10.10.1.99:47311` to `10.10.1.35:3389` appears in both hosts' eCAR streams and on the core sensor. The Linux endpoint flow lacks a process identity. The network evidence establishes the source host address and the receiving Windows Security records establish the session identity `aisha.johnson`. The records leave the original operator's identity open.

On `WS-AJOHNSON-01`, suspicious process `ms-index-service.exe` starts at 16:44:57.939 in Sysmon Event 1. Its process GUID `{fd907e59-be09-6ae8-9902-00007d1cbb2a}` appears again in Event 10 with `GrantedAccess=0x1FFFFF` against `lsass.exe`, then in Event 8 against the same target less than 100 ms later. Windows Security 4688 associates the process with Logon ID `0x26fcbcb`. This supports a cross-process injection finding. A successful capture of credentials would require further evidence.

On `DC-01`, Sysmon reports creation of `PSEXESVC.exe` at 17:00:13.007. Security 4697 identifies the installing session at 17:00:13.313, and Sysmon reports the service process under `services.exe` at 17:00:16.072 and its child process at 17:00:18.168. This is a service execution lifecycle, with the exact initiating transport left unresolved by the port discrepancy. At 17:15, Security 4720, 4724, 4738 and 4728 show creation, password reset, modification and Domain Admins addition for the same `svc_dirsync` SID ending `-8941`. IDs 4697 and 4698 record DeviceSync service installation and task registration at 17:19. Sysmon Event 1 records the service executable under `services.exe` at 17:29:17.451, establishing service execution. Registration is the observed effect for the task. The Security log clear at 18:42:26.149 follows the audit utility process and resets the channel's record IDs from 28261221 to 1. Event 4726 deletes the same `svc_dirsync` SID at 18:50:30.135.

### Vendor transfer, macOS and SMB pivots

The proxy records successful retrievals of OS-specific artifacts from `support.valeworks-health.net` at 13:48:44 from `10.10.1.41`, 14:45:39 from `10.10.1.31` and 15:12:27 from `10.10.1.21`. The Zeek client leg shows CONNECT negotiations and the DMZ egress leg shows established TLS sessions, consistent with the proxy's full-path inspection. On `MAC-MROSS-01`, eCAR records a file create by PID 33968. ES subsequently records PID 34002 executing the Bash image with the script path in its arguments at 13:49:08.207342 and exiting with status 0 at 13:49:09.528665. The execution evidence establishes that the interpreter ran with that argument. The isolated 15:42:09.009673 Unified Log policy message names `MeetingAssist` PID 47104. Its downstream effects are unknown in this extract. I found no reliable causal link between those two Mac observations.

The Mac client reading and writing `pipeline-manifest.json` pivots from eCAR through Zeek SMB to Linux Samba audit. At 15:13, Zeek UID `CAJeDMdRFbCWMfABvM0` associates MAC-MROSS-01's TCP/445 connection to `10.10.2.21` with a 71,993-byte write. The Samba audit confirms the remote account and share, and later reads from two additional client addresses see 68,985 bytes after Omar's subsequent write. The overlap gives a hunt several candidates before attributing the change to a single person. A separate SSH pivot from this Mac into `DB-PROD-01` joins core UID `CUlkj34pZAP1fOHezMf` and database UID `Co4MTdCi7SU0XBhxKAp` on `10.10.1.41:62908`; Linux sshd accepts a public key at 17:30:43.701 and PAM opens the session with local UID 2176 at 17:30:43.826.

The Linux workstation records creation of `mhs-support-48217.tar.gz` at 16:36:00.605 and reads from it by curl PID 3264223 at 16:36:41.075. The two DMZ HTTP UIDs for the client and egress legs each report POST `trans_depth=1`, status 200, 1,573,258 bytes of request body and 96 bytes of response. The response FUIds identify the responder direction. In the same DMZ capture, the client-leg archive is first observed at 16:36:40.895943 for 15.556704 seconds and the response starts at 16:36:56.715769. The egress-leg archive is first observed at 16:36:40.803279 for 11.585364 seconds and the response starts at 16:36:40.820191. This comparison uses file records within one sensor and controls for clock offsets between sensors. The supporting ASA teardown and proxy access records establish an outbound flow and successful status. The response semantics and file-analysis timing are the remaining uncertainties for deciding exactly when the remote server accepted the archive.

### Baseline checks and interpretation

The six-hour sample contains 58 successful core SSH flows, 470 successful core SMB flows and 2,010 successful core Kerberos flows. Core Kerberos durations range from 6.359 ms to 2.345 seconds, and database MySQL has 237 successful rows, 27 originator resets and 25 responder resets. Where Zeek's TCP payload lengths appeared inconsistent with observed byte/header totals, the discrepancies in this comparison fell within the recorded `missed_bytes`. I gave those cases no weight. I also found platform-specific outbound port behavior in eCAR. Linux application server `APP-INT-01` has 89 of 140 TCP source ports below 49152 and none above 60999. Windows `DC-01` has zero of 419 below 49152 and 129 above 60999. These checks support realistic source behavior and collection assumptions. The synthetic score comes from the specific transfer timing, logon binding and failed-connection texture summarized below.

## Synthetic Indicator Summary

| Category | Source family | Scope | Score impact |
|---|---|---|---|
| `contract_gap` | Zeek HTTP and file analysis | One proxied multipart upload observed on both legs | High. Same-sensor record timing puts final success very early and shows egress file analysis completing before ingress analysis. |
| `distribution_texture` | Zeek connections | 3,659 TCP S0 rows over three sensors | High. Every visible failed attempt has a single SYN, including recurrent internal services as well as scans. |
| `contract_gap` | Windows Security, eCAR and Zeek | Two service-install logons on different domain controllers | Moderate. Source address and session joins survive. The reported network logon ports lack exact transport matches. |
| `distribution_texture` | Windows Security and Zeek | All 16 observed RDP logons across five targets | Low. A narrow transport-to-authentication delay band recurs across sources, targets and times. |

## Realism Score by Category

- **Field format accuracy:** 9 — The inspected Windows, Linux, Mac and Zeek records provide coherent field structures and usable source-specific fields.
- **Temporal patterns:** 6 — Successful transport lifecycles generally cohere, with a tight RDP authentication band and the multipart timing anomaly.
- **Cross-source correlation:** 7 — The dataset supports end-to-end identity and file pivots, while two remote-service logon ports and one forwarded response timeline remain unresolved.
- **Behavioral realism:** 8 — RDP disconnects, privileged SSH bootstrap, Samba locking and common process-access noise resemble operational behavior.
- **Environmental consistency:** 8 — Address roles, source visibility, OS port ranges and service traffic generally agree. Uniform single-SYN accounting spans otherwise distinct vantage points and client purposes.

## Recommendations

- If this were synthetic, model multipart attachment progress through the client's connection, the proxy and the upstream socket together. Derive file-analysis intervals and final response timing from that shared progress, with observable semantics for early acceptance when used.
- Vary unanswered TCP attempts by client and service behavior. Preserve single SYNs for appropriate probes and account for retransmissions and timeouts on recurring application connections.
- Bind remote service-install logon source ports to the connection that carried authentication. When authentication uses a different connection from the subsequent service traffic, render enough evidence to support the different tuple.
- Model transport-to-RDP-logon delay by the client, credential flow and target, including the faster and slower tails of interactive authentication.
