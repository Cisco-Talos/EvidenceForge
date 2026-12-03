# Realism assessment series through loop 70

Loops 61–70 completed in the frozen `2026-11-20-realism` epoch.
Each loop used a fresh deterministic bundle and four independent
reviews of a verified data-only copy. The audit checked all 40
standalone reviews, the published scores, each copied dataset,
the fixed scenario inputs and reviewer briefings, and the serial
boundary before each generation. 0 panels triggered the
prescribed additional deliberation.

Automated evaluation passed in all 10 loops and ranged from
**98.14** to **98.58**. Loop 70 passed
at **98.45** across **139,356**
records. Its initial blind mean was **71.75**
and the five-loop rolling mean was **74.85**.
The 10-loop initial blind mean was **74.83**, with
loop means from **71.75** to **79.50**.
Lower blind scores mean the output appeared less synthetic. Reviewer
variation and changes to unrelated sampled baseline records limit
how precisely score movement can be attributed to one repair.

[Final loop report](loop-70/REPORT.md) ·
[Dashboard, loops 61–70](assessment-effectiveness-dashboard-loops-61-70.svg) ·
[Verification audit](series-audit-through-70.json) ·
[Series status](SERIES.json) · [History](HISTORY.json)

## Continuation scores

| Loop | Eval | Threat Hunter | Detection Engineer | Network Forensics | Host/EDR | Blind mean | Deliberation mean | Rolling five |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| [61](loop-61/REPORT.md) | 98.14 | 77 | 63 | 70 | 89 | 74.75 | — | 73.90 |
| [62](loop-62/REPORT.md) | 98.29 | 86 | 74 | 57 | 84 | 75.25 | — | 74.10 |
| [63](loop-63/REPORT.md) | 98.29 | 72 | 69 | 78 | 79 | 74.50 | — | 74.15 |
| [64](loop-64/REPORT.md) | 98.29 | 73 | 77 | 69 | 74 | 73.25 | — | 74.20 |
| [65](loop-65/REPORT.md) | 98.16 | 77 | 69 | 86 | 73 | 76.25 | — | 74.80 |
| [66](loop-66/REPORT.md) | 98.58 | 78 | 74 | 90 | 76 | 79.50 | — | 75.75 |
| [67](loop-67/REPORT.md) | 98.58 | 75 | 65 | 83 | 78 | 75.25 | — | 75.75 |
| [68](loop-68/REPORT.md) | 98.58 | 80 | 65 | 76 | 72 | 73.25 | — | 75.50 |
| [69](loop-69/REPORT.md) | 98.58 | 77 | 64 | 73 | 84 | 74.50 | — | 75.75 |
| [70](loop-70/REPORT.md) | 98.45 | 78 | 63 | 74 | 72 | 71.75 | — | 74.85 |

## Selected verified repairs

- Mac process telemetry now separates the package modification date from installation and omits a future session ID on native unauthenticated audit tokens. The two repairs touched distinct projections on the same two Macs. [Package census](loop-63/macos-package-time-census.json) · [Session attribution census](loop-64/macos-audit-logon-census.json)
- Windows and normalized Linux session identifiers now have distinct host-specific allocation rates. The first regeneration exposed a process-owned connection outliving its SSH transport. The accepted candidate also bounded that connection and recovered exact descendant teardown. A 229 ms eCAR exit-order difference remained in the selected source observation. [Allocation and recovery report](loop-65/REPORT.md)
- All 666 uniquely inferred opaque CONNECT pairs agree on directional relay payload, with zero shortfalls across 176 complete TLS 1.2 certificate chains. [Proxy census](loop-66/opaque-tls-relay-benchmark-census.json)
- MySQL and SMTP show their server greeting first in complete TCP exchanges. The SMTP transport then gained a packet floor for its separate application turns. All 69 no-gap SMTP flows meet the revised directional budgets. [Greeting census](loop-67/tcp-greeting-census.json) · [SMTP packet census](loop-69/smtp-dialogue-packet-census.json)
- OCSP status publication advances on each responder and issuer's schedule. All 129 visible status intervals enclose the observation timestamp. [Publication census](loop-68/ocsp-publication-census.json)
- All ten observed Sysmon provider ID sets carry forward. The final census found zero provider TID overlaps across 708 complete process lifetimes, down from ten. Eight reused provider IDs in Event 10 subject fields also cleared. [Windows provider census](loop-70/sysmon-provider-reservation-census.json)

## Integration

The pre-continuation work through loop 40 is on origin/dev at
`028f5fa1cb8850a8b4be4ad4f5bf063308ec8fad`. The assessment work through
loop 70 is in the local dev workspace. Each accepted iteration used
focused tests, deterministic regeneration and evaluation, followed by
independent blind review.

![Assessment trend, loops 61–70](assessment-effectiveness-dashboard-loops-61-70.svg)

## Summary at loop 60

Loops 41–60 completed in the frozen `2026-11-20-realism` epoch.
Each loop used a fresh deterministic bundle and four independent
reviews of a verified data-only copy. The audit checked all 80
standalone reviews, the published scores, each copied dataset,
the fixed scenario inputs and reviewer briefings, and the serial
boundary before each generation. 2 panels triggered the
prescribed additional deliberation.

Automated evaluation passed in all 20 loops and ranged from
**98.20** to **98.49**. Loop 60 passed
at **98.38** across **143,870**
records. Its initial blind mean was **73.25**
and the five-loop rolling mean was **75.00**.
The 20-loop initial blind mean was **75.86**, with
loop means from **70.00** to **80.50**.
Lower blind scores mean the output appeared less synthetic. Reviewer
variation and changes to unrelated sampled baseline records limit
how precisely score movement can be attributed to one repair.

[Final loop report](loop-60/REPORT.md) ·
[Dashboard, loops 41–60](assessment-effectiveness-dashboard-loops-41-60.svg) ·
[Verification audit](series-audit-through-60.json) ·
[Series status](SERIES.json) · [History](HISTORY.json)

### Continuation scores

| Loop | Eval | Threat Hunter | Detection Engineer | Network Forensics | Host/EDR | Blind mean | Deliberation mean | Rolling five |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| [41](loop-41/REPORT.md) | 98.46 | 73 | 75 | 82 | 84 | 78.50 | — | 78.95 |
| [42](loop-42/REPORT.md) | 98.46 | 71 | 77 | 66 | 82 | 74.00 | — | 77.70 |
| [43](loop-43/REPORT.md) | 98.46 | 85 | 78 | 80 | 54 | 74.25 | 81.25 | 77.15 |
| [44](loop-44/REPORT.md) | 98.46 | 71 | 83 | 71 | 78 | 75.75 | — | 76.00 |
| [45](loop-45/REPORT.md) | 98.46 | 75 | 68 | 84 | 79 | 76.50 | — | 75.80 |
| [46](loop-46/REPORT.md) | 98.46 | 74 | 76 | 86 | 86 | 80.50 | — | 76.20 |
| [47](loop-47/REPORT.md) | 98.46 | 82 | 78 | 74 | 79 | 78.25 | — | 77.05 |
| [48](loop-48/REPORT.md) | 98.46 | 72 | 78 | 78 | 92 | 80.00 | — | 78.20 |
| [49](loop-49/REPORT.md) | 98.46 | 79 | 73 | 86 | 71 | 77.25 | — | 78.50 |
| [50](loop-50/REPORT.md) | 98.20 | 76 | 62 | 82 | 76 | 74.00 | — | 78.00 |
| [51](loop-51/REPORT.md) | 98.25 | 76 | 75 | 78 | 77 | 76.50 | — | 77.20 |
| [52](loop-52/REPORT.md) | 98.49 | 76 | 76 | 88 | 76 | 79.00 | — | 77.35 |
| [53](loop-53/REPORT.md) | 98.49 | 67 | 67 | 69 | 77 | 70.00 | — | 75.35 |
| [54](loop-54/REPORT.md) | 98.49 | 83 | 77 | 77 | 72 | 77.25 | — | 75.35 |
| [55](loop-55/REPORT.md) | 98.49 | 76 | 56 | 72 | 78 | 70.50 | 77.50 | 74.65 |
| [56](loop-56/REPORT.md) | 98.49 | 83 | 76 | 79 | 83 | 80.25 | — | 75.40 |
| [57](loop-57/REPORT.md) | 98.49 | 76 | 77 | 69 | 75 | 74.25 | — | 74.45 |
| [58](loop-58/REPORT.md) | 98.49 | 77 | 65 | 72 | 83 | 74.25 | — | 75.30 |
| [59](loop-59/REPORT.md) | 98.49 | 76 | 65 | 73 | 78 | 73.00 | — | 74.45 |
| [60](loop-60/REPORT.md) | 98.38 | 79 | 72 | 67 | 75 | 73.25 | — | 75.00 |

### Selected verified changes

- Linux SSH receiver observations share their host clock. The 20 endpoint-login inversions among 52 exact joins cleared in loop 54. [Timing census](loop-54/linux-ssh-auth-clock-census.json)
- Exact Windows DC transport ownership now orders the paired Kerberos audits. Loop 57 cleared 20 service-ticket inversions while preserving all 37 visible pairs. [Paired audit census](loop-57/kerberos-pair-census.json)
- ASA exposes distinct echo references and explicit type and code. Loop 58 preserved all 305 build and teardown pairs and isolated the changes to the ASA file. [Lifecycle census](loop-58/asa-icmp-lifecycle-census.json)
- Mac document allocation allows gaps for unobserved filesystem operations. Loop 59 uses distinct monotonic advances and retains each file's lifetime identity. [Native inode census](loop-59/macos-document-inode-census.json)
- NetworkManager lease notices now consume canonical DHCP state and the active workstation daemon identity. The final report documents the corrected coverage and any broader baseline resampling. [Loop 60 report](loop-60/REPORT.md)

### Integration

The pre-continuation work through loop 40 was pushed to `origin/dev`
as `028f5fa1cb8850a8b4be4ad4f5bf063308ec8fad`. Loops 41–60 ran
on local changes based on that commit. Full routine-suite failures on
the pushed work were reproduced on clean dev. The continuation used
focused tests plus deterministic end-to-end validation, generation,
evaluation and independent review in every loop.

![Assessment trend, loops 41–60](assessment-effectiveness-dashboard-loops-41-60.svg)

### Summary at loop 40

Ten continuation assessments, loops 31–40, are complete in the
`2026-11-20-realism` epoch. Each had a fresh generation, an accepted automated
evaluation, and four standalone reviews of a verified data-only copy. The
authored scenario, environment, baseline, and mail corpus stayed byte-identical.

Loop 40 passed automated evaluation at **98.46/100**
across **156,952** records. Its initial blind mean was
**77.50/100** with a five-loop rolling mean of
**77.90**. Lower blind synthetic confidence
indicates greater perceived realism. The initial blind mean across the ten
continuation loops was **78.17**, with individual loop means
ranging from **73.25 to 81.75**. Reviewer variation limits
attribution of score changes to a generator revision.

[Final loop report](loop-40/REPORT.md) ·
[Dashboard, loops 21–40](assessment-effectiveness-dashboard-loops-21-40.svg) ·
[Verification audit](series-audit-through-40.json) ·
[Series status](SERIES.json) · [History](HISTORY.json)

### Continuation scores

| Loop | Eval | Threat Hunter | Detection Engineer | Network Forensics | Host/EDR | Blind mean | Interpretation | Deliberation mean | Rolling five |
|---|---:|---:|---:|---:|---:|---:|---|---:|---:|
| [31](loop-31/REPORT.md) | 98.38 | 76 | 83 | 85 | 76 | 80.00 | likely synthetic | — | 50.25 |
| [32](loop-32/REPORT.md) | 98.38 | 79 | 76 | 64 | 89 | 77.00 | likely synthetic | — | 57.10 |
| [33](loop-33/REPORT.md) | 98.38 | 67 | 75 | 84 | 84 | 77.50 | likely synthetic | — | 63.50 |
| [34](loop-34/REPORT.md) | 98.38 | 82 | 64 | 72 | 86 | 76.00 | likely synthetic | — | 69.05 |
| [35](loop-35/REPORT.md) | 98.38 | 84 | 86 | 82 | 75 | 81.75 | confidently synthetic | — | 78.45 |
| [36](loop-36/REPORT.md) | 98.38 | 70 | 63 | 73 | 87 | 73.25 | likely synthetic | — | 77.10 |
| [37](loop-37/REPORT.md) | 98.45 | 75 | 87 | 83 | 76 | 80.25 | confidently synthetic | — | 77.75 |
| [38](loop-38/REPORT.md) | 98.46 | 78 | 79 | 88 | 63 | 77.00 | likely synthetic | — | 77.65 |
| [39](loop-39/REPORT.md) | 98.46 | 76 | 78 | 84 | 88 | 81.50 | confidently synthetic | — | 78.75 |
| [40](loop-40/REPORT.md) | 98.46 | 76 | 69 | 87 | 78 | 77.50 | likely synthetic | — | 77.90 |

### Repairs and outcomes

| Loop | Selected family | Verified result |
|---|---|---|
| 31 | Continuation baseline | Re-established generation and blind scores on revision 591 after the intervening engine changes. |
| 32 | Zeek STARTTLS service labels | All 56 captured upgrade flows show both SMTP and TLS analyzer labels. The 23 plaintext controls retain SMTP. |
| 33 | Windows NTLM audit outcome | All four failed validations and 160 successful validations carry their corresponding audit keyword in the initial repair bundle. |
| 34 | Zeek UDP connection state | All 6,256 observations agree with their packet directions. Three bidirectional states were corrected. |
| 35 | Postfix queue collection order | All 51 queues with matching delivery and removal have coherent order, up from 50. |
| 36 | Windows Filtering Platform identity | Zero cross-layer filter IDs in all 11,773 Event 5156 rows, down from four IDs affecting 700 rows. |
| 37 | Host boot phase | The two Macs have distinct times of day for boot and their native sources agree. The Linux sibling confirms the shared change. |
| 38 | Mac SSH preauthentication order in eCAR | Both joined receiver executables appear before the corresponding login. The two Mac eCAR files hold all native data differences. |
| 39 | Zeek TLS certificate admission | All 49 missing clean non-SF TLS 1.2 ECDHE joins are present. All 822 clean SF controls still join. |
| 40 | ASA UDP idle timer policy | All 1,026 joined teardowns age within one second of the two-minute idle interval. Two further builds expire after collection closes. |

Loops 32–35 began generation while the immediately preceding independent
review was still in progress, using earlier verified findings. The
preliminary revision 596 OCSP run was explicitly archived as unscored
after the sequencing correction. Scored loops 36–40 each started after
the preceding blind reports and score were complete. The authoritative
bundle, previous-panel timestamp and score audit verifies the serial
sequence for those five runs.
[Unscored OCSP trial](loop-36/unreviewed-ocsp-generation-behavior596/README.md).

### Remaining realism gaps

- Opaque CONNECT flows can still carry inconsistent byte budgets between
  the client and origin legs. Exact pairs in multiple panels include
  complete TLS certificates larger than the recorded downstream tunnel.
  A shared budget must precede both transport publications.
- Shared HTTP request and response phases need work where proxies forward
  upload bodies. An earlier pipelined-response inversion remained absent
  in the final bounded probe, which covered 24 multi-transaction
  conversations per applicable sensor.
- Native Mac source clocks still quantize to the same wall-clock
  microsecond grid after the per-host boot phase fix. Distinct high-resolution
  timestamps and consistent native export conversions require a deeper clock model.
- Source-timing discrepancies remain in Windows SMB handle visibility
  and some SSH connections, with related short-flow and capture alternatives
  documented in the individual reviews.

### Verification

Each loop retains its source-specific regression evidence, automated
evaluation, and original reviewer reports. The final selected gates passed
all 252 focused tests and one slow firewall timing control. All 105
configuration files passed validation. Whole-tree Ruff and format checks
passed. The additional whole-unit suite was stopped after the assessment
finished, with 9,055 passing tests and 11 skips at the point of interruption.
[Partial unit test log](loop-40/whole-unit-partial.txt).

### Summary at loop 30

Epoch: `2026-11-20-realism`. All 30 requested assessments are complete on the approved expanded canonical scenario. Four authored file hashes and reviewer briefing/persona hashes stayed fixed. Earlier scenarios and exploratory candidate scores are excluded.

Each scored loop has an actual successful generation, one JSON evaluation with text derived from it, a fresh SHA-verified data-only copy, four independent reviewers, and actual deliberation/facilitation when triggered. The successful unreviewed behavior 567 diagnostic under loop 30 is separate and contributes no score.

### Final result

Loop 30: initial scores **27 / 46 / 28 / 38**, mean **34.75/100 — mostly realistic**. Actual deliberation: **38 / 38 / 38 / 36**, mean **37.50**, all final verdicts **Inconclusive**. Five-loop rolling initial mean: **42.60**. Automated evaluation: **98.2503008207/100**, accepted, **143,704 records**.

Lower initial synthetic-confidence is more production-like; higher deterministic evaluation is better. Deliberation is kept separate from the trend. Added loops 21–30 average 44.60 and range 26.50–59.25; this is descriptive, not a controlled causal estimate. Network scores changed 57→28 between loops 29 and 30 even though every network file is byte-identical.

The final Dovecot repair removed the observed positive-body-byte/zero-mail-count defect: **8 violations among 19 visible summaries → 0 among 20**. Only two mail-server syslog files changed; **113 of 115 files are byte-identical to loop 29**. The additional visible logout belongs to an already visible login/worker; no new canonical access is claimed.

### Scores for every loop

Reviewer order is Threat Hunter, Detection Engineer, Network Forensics, Host/EDR. Scores are original and unadjusted; verdict confidence is a separate measure retained in each loop report.

| Loop | TH | Detection | Network | Host | Initial mean | Band | Eval | Actual deliberation mean | Rolling 5 |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| [1](loop-1/REPORT.md) | 43 | 38 | 78 | 64 | 55.75 | mixed/inconclusive | 98.53 | 79.0 | 55.75 |
| [2](loop-2/REPORT.md) | 45 | 33 | 29 | 63 | 42.50 | mixed/inconclusive | 98.22 | 51.0 | 49.12 |
| [3](loop-3/REPORT.md) | 45 | 18 | 47 | 54 | 41.00 | mixed/inconclusive | 98.59 | 52.5 | 46.42 |
| [4](loop-4/REPORT.md) | 44 | 40 | 44 | 62 | 47.50 | mixed/inconclusive | 98.59 | 64.5 | 46.69 |
| [5](loop-5/REPORT.md) | 65 | 46 | 38 | 66 | 53.75 | mixed/inconclusive | 98.28 | 69.25 | 48.10 |
| [6](loop-6/REPORT.md) | 67 | 28 | 44 | 43 | 45.50 | mixed/inconclusive | 98.28 | 66.25 | 46.05 |
| [7](loop-7/REPORT.md) | 62 | 35 | 30 | 66 | 48.25 | mixed/inconclusive | 98.43 | 65.75 | 47.20 |
| [8](loop-8/REPORT.md) | 62 | 28 | 29 | 70 | 47.25 | mixed/inconclusive | 98.07 | 69.5 | 48.45 |
| [9](loop-9/REPORT.md) | 29 | 42 | 44 | 49 | 41.00 | mixed/inconclusive | 98.36 | 50.25 | 47.15 |
| [10](loop-10/REPORT.md) | 40 | 40 | 36 | 69 | 46.25 | mixed/inconclusive | 98.41 | 64.25 | 45.65 |
| [11](loop-11/REPORT.md) | 40 | 63 | 62 | 31 | 49.00 | mixed/inconclusive | 98.36 | 68.75 | 46.35 |
| [12](loop-12/REPORT.md) | 47 | 34 | 24 | 48 | 38.25 | mostly realistic | 98.29 | 43.5 | 44.35 |
| [13](loop-13/REPORT.md) | 64 | 65 | 68 | 48 | 61.25 | likely synthetic | 98.29 | 72.25 | 47.15 |
| [14](loop-14/REPORT.md) | 66 | 43 | 38 | 63 | 52.50 | mixed/inconclusive | 98.29 | 66.25 | 49.45 |
| [15](loop-15/REPORT.md) | 31 | 32 | 32 | 64 | 39.75 | mostly realistic | 98.29 | 61.25 | 48.15 |
| [16](loop-16/REPORT.md) | 45 | 44 | 34 | 32 | 38.75 | mostly realistic | 98.40 | Not triggered | 46.10 |
| [17](loop-17/REPORT.md) | 36 | 32 | 18 | 66 | 38.00 | mostly realistic | 98.28 | 62.5 | 46.05 |
| [18](loop-18/REPORT.md) | 45 | 72 | 20 | 55 | 48.00 | mixed/inconclusive | 98.41 | 67.5 | 43.40 |
| [19](loop-19/REPORT.md) | 30 | 31 | 28 | 62 | 37.75 | mostly realistic | 98.41 | 57.25 | 40.45 |
| [20](loop-20/REPORT.md) | 62 | 63 | 28 | 49 | 50.50 | mixed/inconclusive | 98.41 | 69.5 | 42.60 |
| [21](loop-21/REPORT.md) | 55 | 43 | 67 | 72 | 59.25 | mixed/inconclusive | 98.30 | 70.5 | 46.70 |
| [22](loop-22/REPORT.md) | 31 | 18 | 29 | 28 | 26.50 | mostly realistic | 98.30 | 30.0 | 44.40 |
| [23](loop-23/REPORT.md) | 48 | 62 | 27 | 34 | 42.75 | mixed/inconclusive | 98.16 | 64.0 | 43.35 |
| [24](loop-24/REPORT.md) | 45 | 68 | 49 | 38 | 50.00 | mixed/inconclusive | 98.25 | 68.75 | 45.80 |
| [25](loop-25/REPORT.md) | 45 | 38 | 68 | 67 | 54.50 | mixed/inconclusive | 98.25 | 74.0 | 46.60 |
| [26](loop-26/REPORT.md) | 64 | 32 | 38 | 33 | 41.75 | mixed/inconclusive | 98.25 | 63.25 | 43.10 |
| [27](loop-27/REPORT.md) | 43 | 24 | 74 | 30 | 42.75 | mixed/inconclusive | 98.25 | 71.25 | 46.35 |
| [28](loop-28/REPORT.md) | 61 | 28 | 29 | 64 | 45.50 | mixed/inconclusive | 98.25 | 62.75 | 46.90 |
| [29](loop-29/REPORT.md) | 28 | 44 | 57 | 64 | 48.25 | mixed/inconclusive | 98.25 | 63.5 | 46.55 |
| [30](loop-30/REPORT.md) | 27 | 46 | 28 | 38 | 34.75 | mostly realistic | 98.25 | 37.5 | 42.60 |

### Repairs in the ten added loops

| Loop | Selected repair |
|---|---|
| 21 | Linux virtual-console getty/login same-PID exec and root ownership; retained RDP recovery correction. |
| 22 | Windows short-process canonical lifetimes stop consuming future source-admission headroom. |
| 23 | Bounded CUPS endpoint vocabulary uses named printer URIs. |
| 24 | Linux vmstat count/interval lifetimes and GUI-owned foreground fallback. |
| 25 | Native Windows process creator and alternate child-token context. |
| 26 | Canonical Finder launch stages use scoped weights within existing exact anchors. |
| 27 | Exact Mac SSH descendant close phases preserve lifecycle bounds without arithmetic subdivision. |
| 28 | Selected installed OS objects consume existing canonical boot facts. |
| 29 | Optional generic unknown-client browser defaults preserve explicit/absent headers and known-host/frozen policies. |
| 30 | Bounded native Dovecot fetch counter coherence; explicit source_native_single_schema fallback. |

### Remaining priorities

These are synthesis priorities. Reviewers did not assign P0–P4 severity labels.

| Priority | Finding | Category | Original reviewer severity | Disposition |
|---|---|---|---|---|
| P1 | HTTP/1.1 response body ordering | hard_contradiction | Not assigned | Verified one physical conversation in two sensors; canonical response phases plus source ordering need repair. |
| P1 | Paired opaque CONNECT stream budgets | contract_gap | Not assigned | Reconcile both legs before commit, preserving TLS floors and exact recovery. |
| P1 | Authored command timing fingerprints | distribution_texture | Not assigned | Use a separate scenario version/candidate and history; keep the completed epoch frozen. |
| P2 | Zeek confirmed-analyzer/service labels | schema_or_format / contract_gap | Not assigned | Qualify exact source/version and collector policy before changing native labels. |

The final panel did not rediscover every known defect. Earlier verified findings remain open in unchanged source bytes. Shared daemon vocabulary, agent/version mixtures and user-aggregated exit history have credible ordinary alternatives and do not justify arbitrary noise or source rewriting. Loop 29's Event 4658 Version 0 ProcessName-presence allegation was rejected against official Microsoft XML; reports/scores remain original and unadjusted, and the valid field was preserved.

### Validation and provenance

The final change passed 121 focused tests, four actual public-engine cases (Linux IMAPS, OWA bypass, filtered network visibility and NAT), the three slow timing RNG policy tests, 105-file configuration validation and whole-tree Ruff checks. No full routine, full slow, packaging or release gate is claimed. All 30 report/score/manifest links, original score means, fixed authored hashes and unchanged reviewer source hashes passed [the final audit](series-audit-through-30.json).

Final generation behavior: `568`, surface SHA256 `fc245f4f08b674ae6fdbedc49e50016fd42465ae87c50bd0495db0d6f4c2fee9`. Assessments ran against authorized, uncommitted engine changes based on `b1c78393`; subsequent integration is recorded in the worklog. Product version was not bumped or published.

[Final loop report](loop-30/REPORT.md) · [Series status](SERIES.json) · [History](HISTORY.json) · [Dashboard, loops 11–30](assessment-effectiveness-dashboard-last-20-loops.svg)

![Assessment trend, loops 11–30](assessment-effectiveness-dashboard-last-20-loops.svg)
