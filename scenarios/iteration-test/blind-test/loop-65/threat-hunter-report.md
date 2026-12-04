# Threat Hunter — Authenticity Assessment

## Verdict

**Assessment:** Synthetic  
**Verdict Confidence:** 94  
**Synthetic-Confidence Score:** 77

## Executive Summary

I assess the capture as synthetic because several unrelated macOS shell forks share the same fraction of a second to within a microsecond, and every short local Windows logon-failure gap falls within one millisecond of a whole number of seconds. The capture nevertheless supports credible investigation across native endpoint, network and normalized records, including clock differences that can explain an apparent authentication inversion.

## Evidence For Synthetic

- [distribution_texture] Native macOS Endpoint Security fork records hold a burst-specific subsecond phase while the user invokes different programs tens of seconds apart. In `MAC-MROSS-01/macos_endpoint_security.ndjson`, sequence numbers 34, 37, 40 and 43 span 81 seconds but their fractions range only from `.198588166` to `.198588671`. Two more bursts hold different phases to within 0.7 µs on the same Mac and on `MAC-MROSS-02`. Shell history matches the integer seconds and invoked programs.
- [distribution_texture] Across the Windows Security files, all 14 consecutive same-host, same-account Type 2 or 7 failure gaps of at most 60 seconds sit within 1 ms of an integer. They span four workstations, with intervals ranging from 2 to 11 seconds. For example, `WS-AJOHNSON-01/windows_event_security.xml` records `130131–130134` have gaps of 3.0000503, 11.0003449 and 3.9994777 seconds. The pattern also appears outside the local logon activity on that host.
- [contract_gap] Two credential-attributed service-installation pivots have a defensible source IP and logon ID but a poorly aligned visible transport. In DC-01 Security, logon `0x6f8f852` precedes the nearby SMB permit by 1.081 seconds. In DC-02 Security, logon `0xc899b23` precedes its nearby SMB permit by 3.635 seconds. Both native events have source port zero. Zeek corroborates the visible bursts but leaves the authentication transport unresolved.
- [distribution_texture] Linux `syslog.log` contains overlapping administrative actions across distinct server roles. Five hosts report the same privileged OpenSSL package-policy query under four distinct named accounts. Examples include WEB-EXT-01 at 13:01:11.706118, PROXY-01 at 13:13:27.433492 and LOG-MON-01 at 13:32:41.411120. The shared diagnostic vocabulary carries limited weight because standard operating procedures could explain it.

## Evidence For Real

- The RDP pivot from `10.10.1.99` to `10.10.1.35` binds source port `51793`, Zeek UID `Cu69esJBH4P6NkUtu0`, a Security Type 10 logon and a Sysmon process family through logon ID `0x278d221`. The disconnect and reconnect are consistent with the two distinct RDP transport intervals.
- Five exact inbound WFP-to-Zeek matches at `WS-AJOHNSON-01` give a stable host-versus-sensor lead of 0.813–0.816 seconds. It appears on independently timed SMB and RPC traffic. Using that offset places all four targeted SMB password-failure decisions after their matching Zeek connection opens.
- The two Mac-to-Mac SSH sessions show independent evidence of a client execution, an established TCP connection, accepted remote authentication and session handling. Authentication methods differ between directions. Native SSH server exits track Zeek transport close within about half a second, and normalized logouts follow later.
- Background activity distinguishes operating roles. The database Zeek view has 321 MySQL connections out of 491 connection records. The file server shows Windows share and file-access auditing, while the Linux file server has hundreds of Samba and Samba audit rows. The mail edge has Postfix and Dovecot records, and the proxy has 4,500 access rows. The Security sources contain disabled-account batch failures as well as bad-password events, and Zeek DNS shows NXDOMAIN, SERVFAIL and REFUSED responses.

## Detailed Analysis

### Collection and search space

The 116 supplied files cover approximately 13:00–19:00 UTC on November 2, 2026. I counted 23 endpoint directories with 37,840 eCAR rows. Windows Security and Sysmon XML appear on 10 hosts, Linux syslog on 11 and macOS Endpoint Security and Unified Log exports on two. The eCAR session records contain 25 distinct principal strings, including named people, service identities and computer accounts. A principal count measures visible identifiers and does not establish the number of people.

The internal address space includes workstation addresses predominantly in `10.10.1.x`, internal services in `10.10.2.x`, web and proxy services in `10.10.3.x`, and the database at `10.10.4.10`. Zeek core, DMZ and database views contain 12,359, 10,372 and 491 connections respectively. These are sensor record counts and can include observations of the same traffic. Two Snort feeds have 58 and 82 lines, and the ASA feed has 25,433. The dataset also includes terminal history files and separate web and proxy access logs.

### Windows SMB and RDP investigation

`WS-AJOHNSON-01/windows_event_security.xml` records four Type 3 failures from `10.10.1.99` targeting `aisha.johnson`, `diego.ramirez` and `sophia.martinez` at 15:58:30–16:00:39. Each contains a concrete ephemeral port. I joined records 130482, 130489, 130491 and 130494 to Security 5156 by host and tuple and then to the Zeek core connections using ports `59173`, `60497`, `34488` and `33718`. The target 5156 permit precedes each 4625 decision by 11–70 ms. Clock alignment against the target's five WFP/Zeek tuple pairs reconciles the raw timestamp differences, including `ClfTmXuWdoiJBpWIFDg` for unrelated RPC from `10.10.2.30`. SMB transport completion on three of those tuples is compatible with a failed application-level authentication.

The same source opens RDP to that workstation at 16:01:15.833631. Security 4624 record 130501 reports a successful Type 10 logon for `aisha.johnson` at 16:01:23.3838322, port `51793`, logon ID `0x278d221`. A disconnect at 16:42:17.612 falls near the end of that connection. A second Zeek RDP transport, UID `C8eo4Jd8Vm6RLJOA9v` and port `51834`, starts at 16:44:58.759657. Security 4778 reports a reconnect around 16:45:04.5. Sysmon record 31199 then ties process 6048, `ms-index-service.exe`, to the existing logon and records high integrity. Sysmon record 31201 reports access to LSASS at 16:45:07.746626 with mask `0x1FFFFF`, and record 31203 reports a remote thread in the same target process at 16:45:07.877688. This establishes a strong process-injection lead. Credential recovery and the contents of the thread remain unresolved.

The DC-01 service pivot uses the same account name, with a separate host-local logon ID. At 17:00:10.915105, DC-01 Security 4624 record 28256170 reports Type 3 Kerberos logon `0x6f8f852` from `10.10.1.35`. Zeek sees the closest SMB and RPC starts at 17:00:11.856156 and 17:00:12.623573. The target's WFP rows are approximately 0.140 seconds later than these starts, in line with the 87 inbound SMB matches on DC-01, whose median offset is +0.163 seconds. The target eCAR records creation of `PSEXESVC.exe` at 17:00:13.034 and Security 4697 links its service registration to `0x6f8f852` at 17:00:13.369. Security 4688 records the process under SYSTEM, intact across that privilege boundary.

DC-02 repeats the form with a Type 3 NTLM logon by `marcus.chen` from DC-01 at 17:25:28.255360, logon ID `0xc899b23`. The closest SMB and RPC connections start at 17:25:31.088321 and 17:25:32.313326, and Security 4697 references the same logon ID at 17:25:33.264317 for `DirectoryCacheSvc`. The service runs as SYSTEM. Both destination logons have `IpPort=0`, so an earlier authenticated connection or an unobserved leg remains possible. The records support attribution to a destination logon, service registration and execution. The nearby SMB/RPC tuples support a transport hypothesis with unresolved authentication timing.

### macOS and Linux investigation

On the Mac-to-Mac path, eCAR ties PID 38283 on `MAC-MROSS-01` to `10.10.1.41:63790 → 10.10.1.42:22`. Zeek opens that connection at 14:24:27.075931 with UID `CG5m3m4K9xbw4MnVDN`. `MAC-MROSS-02/macos_unified_log.ndjson` reports accepted keyboard-interactive/PAM authentication for `maya.ross` on source port `63790` at 14:24:34.786324. The receiver's ES stream records `sshd-session` exit at 14:34:59.997846, about 0.225 seconds after the Zeek close. The reverse session uses port `49890`, UID `CjiZl9QvfsODac8FKM` and public-key authentication at 16:02:03.861640. Separate Linux receiver evidence shows `DB-PROD-01` accepting a password for its reported account `maya.ross` from `10.10.1.42:63310` at 14:22:56.122162, inside Zeek DB connection `CbBjaq4akZEccrtGvc`. Those observations establish the identities presented to each receiver. The data does not establish a shared credential namespace.

`MAC-MROSS-01/macos_unified_log.ndjson` contains a kernel policy message at 15:42:09.009673 that says it would disallow PID 47104 for `MeetingAssist.app`. I found no confirming successful execution of that image, launch-item registration or activation in the observed ES and eCAR streams. Subsequent SSH activity has its own transport and authentication evidence and does not establish a consequence of that policy event.

I independently tested the timing texture of the ES stream by grouping fork records by parent process and comparing their nanosecond timestamp fractions with the second-resolution zsh history. The four-record burst on MAC-MROSS-01 launches four different binaries at 13:48:41, 13:49:08, 13:49:43 and 13:50:02. Another burst on that host, sequences 52, 55 and 58, holds around `.487145` over 67 seconds. On MAC-MROSS-02, sequences 94, 97 and 100 hold around `.965208` over 63 seconds and launch three different programs. The native fractions vary in other portions of both captures, including other forks by the same shell. The three phase-locked bursts are consistent with applying a per-burst anchor to whole-second timings. Timestamp rewriting during export could also yield that effect.

## Synthetic Indicator Summary

| Category | Affected source family | Scope | Why it affected the score |
|---|---|---|---|
| `distribution_texture` | macOS Endpoint Security and zsh history | Ten native forks across three bursts and two Macs | Independent shell launches over minutes retain a common sub-microsecond phase within each burst. This is the strongest indicator. |
| `distribution_texture` | Windows Security XML | All 14 short same-account Type 2/7 failure gaps, across four workstations | Independent series have varied integer gaps with less than 1 ms of residual variation. This independently supports timestamp construction. |
| `contract_gap` | Windows Security, eCAR and Zeek | Two remote service pivots on distinct DCs | Logon and service identity are internally consistent, but the nearby observed SMB/RPC tuples arrive too late to establish the matched authentication. Earlier transport is possible, so weight is moderate. |
| `distribution_texture` | Linux syslog | 110 sudo command rows and 56 distinct exact command strings | Identical administrative diagnostics recur across unrelated host roles. Shared procedures provide a plausible explanation, so weight is low. |

## Realism Score by Category

- **Field format accuracy:** 9 — Native and normalized records preserve useful IDs, state and timing semantics through the sampled pivots.
- **Temporal patterns:** 5 — Fine-grained phase locking in two operating-system families outweighs the credible pacing elsewhere.
- **Cross-source correlation:** 8 — Clock-calibrated tuple joins and process/session joins work well. Two remote-service authentication bindings remain unresolved.
- **Behavioral realism:** 8 — Management, role-specific background and suspicious process behavior have enough context for independent investigation.
- **Environmental consistency:** 8 — The source mix, service ports and observed local, remote and directory identities fit the visible mixed fleet.

## Recommendations

- If synthetic, assign genuine subsecond variation to independent shell launches and human-paced login failures. Carry precise action times into native endpoint records and quantize only sources that naturally use whole seconds, such as zsh history.
- If synthetic, make the authentication transport explicit for the two observed service-installation patterns. Preserve an earlier established tuple when credentials are reused or ensure a new TCP connection opens before the associated destination authentication.
- If synthetic, diversify interactive privileged diagnostics by server role and administrator habits while retaining expected shared maintenance procedures.
