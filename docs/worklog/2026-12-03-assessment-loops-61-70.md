# EvidenceForge realism assessment loops 61–70

This continuation uses the same frozen benchmark as loops 41–60.
Start a new loop after its predecessor's four independent reports,
any triggered deliberation, final score and audit are complete.
Generation remains deterministic. Repairs address verified evidence
and use role-blind data-only copies for each independent panel.

[Previous continuation](2026-12-02-assessment-loops-41-60.md)

## Loop 61 Database transport workload mix

Revision 626 applies a shared, configured directional workload mixture
to typical TCP database connections from the inbound, outbound and
infrastructure baseline callers. The 233 database connections include
150 responses below 5,000 bytes and 14 above 50,000 bytes. The previous
213 connections included 18 below 5,000 bytes and none above 50,000 bytes.
All 215 exact no-gap DMZ/database joins agree on bytes in each direction.
The unrelated baseline also resampled, so census populations differ.
The 168 focused tests and 105 config checks passed, with one test skip.
The evaluation passed at 98.14 over 152,247 records. The blind mean was
74.75 and the five-loop rolling mean was 73.90. Network review surfaced
an ASA ACL identity distribution finding.

[Loop 61 assessment](../../scenarios/iteration-test/blind-test/loop-61/REPORT.md)

## Loop 62 ASA policy rule metadata

Revision 627 carries the first matched policy rule from the shared
matcher to both baseline producers and the routed transaction.
Known rules can export a repeatable identity. The benchmark's
implicit denies do not publish a rule hash. Its 425 denies now have
zero metadata, compared with 81 unique nonzero pairs in the previous
445 denies. The shared RNG change also resampled baseline output.
The 255 focused tests and 105 config checks passed. Automated
evaluation passed at 98.29 across 143,625 records. Blind mean 75.25,
rolling five 74.10. The network reviewer did not repeat the ASA
hash issue. Host review surfaced shared executable timestamp
metadata across 15 third-party paths on both Macs.

[Loop 62 assessment](../../scenarios/iteration-test/blind-test/loop-62/REPORT.md)

## Loop 63 Mac installed package and placement times

Revision 628 uses the catalog date for placement eligibility, samples
installation age on its admissible support, and retains a release-owned
package mtime. The original 15 placements had one common mtime and
13 identical time triples. The revised cohort has 12 content mtimes,
15 birth times, and no identical triples. Only 62 native records in
the two Mac ES files changed. Other 115 data files are byte-identical.
There were 104 focused passes and one extended test deselection.
Automated evaluation passed at 98.29 over 143,625 records. Blind mean
74.50, rolling five 74.15. The host review surfaced preauthentication
SSH process attribution and Windows per-session CSRSS coverage.
The repeated TXT size finding again clears after native display decoding.

[Loop 63 assessment](../../scenarios/iteration-test/blind-test/loop-63/REPORT.md)

## Loop 64 Mac process audit session attribution

Revision 629 suppresses the normalized eCAR process logon ID when the
known Mac audit token still has an unset audit UID. Both native audit
bindings retain their real process and session IDs. The correction
removes 37 incorrect IDs across two eCAR files, and the corresponding
content-derived record IDs change. All other data files are identical.
The 301 focused tests passed. Automated acceptance scored 98.29 across
143,625 records. Blind mean 73.25, rolling five 74.20. The prior host
finding did not recur. The panel surfaced a shared session identifier
allocation slope and reconfirmed one-sided Windows process source timing.

[Loop 64 assessment](../../scenarios/iteration-test/blind-test/loop-64/REPORT.md)

## Loop 65 Host-specific identifier churn and SSH teardown recovery

Revision 630 replaces a fixed long-run allocation slope with
host-specific background budgets and moving hourly anchors.
Native Windows rates now span 124.46–192.44 IDs per second and
normalized Linux SSH rates span 119.07–180.97. All 348 matched
Windows logoffs follow their logons. The initial generation exposed
a TCP interval and descendant that could outlive their implicit SSH
transport lease. Revision 631 caps process-owned connections before
that lease ends and lets the exact finalizer own late exits.
The selected eCAR example retains a 229 ms observed child and shell
order inversion despite canonical child-first closure. There were
514 allocator and projection passes, 96 recovery routine passes and
52 extended exact SSH passes. Two common files retain identical bytes.
Automated evaluation passed at 98.16 across 144,364 records. Blind
mean 76.25, rolling five 74.80. No reviewer repeated the common
allocation slope. The network panel found a stronger opaque CONNECT
certificate byte-budget contradiction.

[Loop 65 assessment](../../scenarios/iteration-test/blind-test/loop-65/REPORT.md)

## Loop 66 Opaque proxy TLS certificate and relay payload

Revision 632 sizes a successful plain CONNECT relay at the client
planning boundary and reuses the directional byte ledger on the
origin leg. A cancelled certificate preview bounds optional TLS 1.2
framing. Eighteen controlled pairs agree exactly. The benchmark
reproduced eight prior downstream certificate shortfalls and found
zero across 176 complete TLS 1.2 chains after repair. Both directions
match in all 666 unique inferred pairs, including all 521 no-gap joins.
The wider baseline resampled. The 265 focused tests passed.
Automated eval passed at 98.58 across 138,944 records. Blind mean
79.50 and rolling five 75.75. Network found all inspected SMTP
and MySQL histories imply client-first payload despite server greetings.

[Loop 66 assessment](../../scenarios/iteration-test/blind-test/loop-66/REPORT.md)

## Loop 67 Server-first MySQL and SMTP histories

Revision 633 orders server greetings ahead of client payload at the
canonical TCP boundary. All 223 MySQL connections at both sensors
and all 79 SMTP flows correct their opening data direction. This
includes 195 exact no-gap MySQL joins, 56 STARTTLS mail observations
and 23 plaintext mail observations. Only 525 history fields changed
across three Zeek connection files. All 237 focused tests passed.
Automated acceptance stayed at 98.58 over 138,944 records. Blind mean
75.25, rolling five 75.75. The network reviewer found synchronized
OCSP status publication across otherwise separate issuer identities.

[Loop 67 assessment](../../scenarios/iteration-test/blind-test/loop-67/REPORT.md)

## Loop 68 Independent OCSP publication phases

Revision 634 scopes each status publication window to the issuer
key and normalized responder. The 129 observations cover six
thisUpdate hours before 16:00 and seven after it. All ten issuer
identities and all observed validity intervals remain valid. The
118 shared IDs retain issuer, serial and status. The two cache
timestamps and rendered observation time change on those records.
Eighty-six files agree byte for byte. The 70 focused tests passed.
Automated eval passed at 98.58 across 138,950 records. Blind mean
73.25, rolling five 75.50. The panel did not repeat the common OCSP
schedule. Network found an SMTP responder packet budget shortfall
and a residual MySQL greeting mismatch on abnormal closes.

[Loop 68 assessment](../../scenarios/iteration-test/blind-test/loop-68/REPORT.md)

## Loop 69 SMTP dialogue packet floors

Revision 635 reserves separate SMTP and STARTTLS data turns in
the canonical transport. All 69 no-gap core flows meet their
directional counts and IP-byte bounds. The prior fourteen
four-packet responder examples clear. One STARTTLS observation
acquires a small source capture gap. Only core Zeek conn and
perimeter ASA files change. The 231 focused tests passed.
Automated evaluation passed at 98.58 across 138,950 records.
Blind mean 74.50, rolling five 75.75. Host review found ten
Sysmon provider thread observations overlapping a separate live
Windows process ID.

[Loop 69 assessment](../../scenarios/iteration-test/blind-test/loop-69/REPORT.md)

## Loop 70 Sysmon provider identity reservations

Revision 636 shares the modeled Sysmon worker identity pool with
Windows process and thread allocation. The ten provider-thread
overlaps with a live process and eight provider-thread references
in subject thread fields clear across 11,113 Sysmon observations
and 708 complete lifetimes. The same provider ID sets appear on all
ten hosts. The 624 focused tests passed. Windows State allocation
changes resampled other baseline records. Automated evaluation
passed at 98.45 across 139,356 records. Blind mean 71.75,
rolling five 74.85. Remaining findings include Linux SSH scheduling,
Windows audit timing, and native Mac clock and thread texture.

[Loop 70 assessment](../../scenarios/iteration-test/blind-test/loop-70/REPORT.md)

## Continuation complete

All ten accepted bundles passed automated evaluation. Each numbered
loop began after the previous four reports, score and audit closed.
The archived loop 65 generation failure was excluded from scoring.

The pre-commit run covered the changed test modules. It passed 1,989
tests and skipped one before fixture corrections. All four failures
cleared on rerun. The recovery fixtures now compare against the
allocator's preview, the SMB operand fixture starts with a ready shell,
and the delayed HTTP upload fixture captures the full process and
response lifetime. These corrections affect test fixtures only.

[Series summary](../../scenarios/iteration-test/blind-test/SERIES-SUMMARY.md) ·
[Completion audit](../../scenarios/iteration-test/blind-test/series-audit-through-70.json)
