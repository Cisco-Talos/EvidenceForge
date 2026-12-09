# Studio validation across engine installations

Studio's scenario Validate button and Author tool now share the CLI selection,
source path and configuration context. The button records validation. The
Author tool adds `--no-record` and returns severity totals with paged findings.
The app-server receives the current tool configuration when starting or
resuming a chat. Its per-turn instructions also point at the current tools.
Storing a command in a conversation's original instructions let an old path
survive a relaunch from a different installation.

A local app-server check started a chat on the packaged engine, validated a
draft, then resumed the same chat on the source checkout and validated the
same draft again. The packaged engine returned zero findings. The checkout
returned 119 warnings and 144 informational findings. Both engines reported
product version 3.0.0. In the packaged engine, disabled overrides for absent
sources caused deployment compilation to fail. The reachability and endpoint
coverage checks both returned early. Comparing product versions alone misses
this difference.

## Static NAT and HTTP visibility

The typed visibility check used to compare the authored HTTP destination
directly with host inventory addresses. It now uses the network visibility
engine's static NAT resolution to match the server that owns the access log.
Network path checks retain the authored destination. Revalidating the same
draft cleared all 59 HTTP-result warnings and retained the 60 transport
warnings and 144 endpoint coverage findings.

Generating the original 24-hour draft with seed 42 produced 7,321 native
web access records. All 59 flagged HTTP definitions matched on client IP,
method, URI and status. The monitor produced all 1,435 requested rows. Both
walkthrough-critical HTTP 200s appeared on the mapped server. The generated
bundle's ten file digests matched its manifest.

The [five-minute fixture](../../tests/fixtures/scenarios/static-nat-web-access.yaml)
has one web server and one external request. Its regression test checks the
client IP, URI and status in the native access log. Companion cases cover
a direct address, an unmapped destination and a mapped server with collection
disabled while another server still exports access logs.

## Visibility findings follow the selected collection

Advisory checks now compare authored facts with the formats selected for the run.
An unavailable source on the target still warrants a warning when a relevant format
is selected. Explicit evidence requirements remain errors when no route can satisfy
them. Validation no longer emits an informational finding for each host without
endpoint collection. Lab 1.1 now validates with zero findings.

The small NAT fixture also checks ground-truth agreement against the generated web
log. Removing its authored HTTP 200 produces a missing-evidence finding during
evaluation.

## Web-access ground-truth agreement

The saved 24-hour run had two pairs of scanner requests with the same client,
method, URI, status and nginx timestamp. The evaluator had counted both rows
against each occurrence in a pair. Web-access point observations now share
one-to-one assignment within the native source and timestamp. The evaluator
checks the HTTP status and compares the response body size when recorded by
both sides. Ground-truth agreement on that bundle rose from 2,032 to 2,036
correct source checks out of 2,036. The separate pivot linkability gate scored
50 in both evaluations.

## Pivot linkability

For bundles with source expectations, evaluation uses the native fields promised
by each present observation to qualify shared storyline indicators. It checks
the corresponding fields on records bound to that observation and reports the
source and field for a missing pivot. Legacy inputs use a narrower set of
routes inferred from typed activities and the selected sources.

Re-evaluating the saved Lab 1.1 bundle passed acceptance with two of two
qualifying links and one isolated step. All 2,036 ground-truth checks passed.
The five-minute fixture covers unrelated clients and paths on the same web
server, a shared request path, and loss of the promised field or record.

## Process-account pivots and host inventory

The expected process account comes from the occurrence's process username.
On a matched creation record, Sysmon 1 exposes it in User and eCAR in
principal. Security 4688 exposes it in TargetUserName when a separate target
token is present and in SubjectUserName for an inherited token. The two-host
regression exercises alternate credentials, a damaged target block, and
missing account evidence.

Host inventory and pivot evaluation share the native Windows Computer field
for Security and Sysmon. Ingestion and reporting expand the selected output
groups through the same visibility model. The reviewed retail fixture now
lists the 13 Windows hosts in its expected inventory. Its single FTP connection
and Linux process steps have no supported shared pivot under its Windows and
Zeek selection. Pivot scoring is inapplicable and overall acceptance still fails.

Re-evaluating the saved Talus bundle restored the attachment-open to
directory-review pivot (12/12 links) and attributed all 282,150 Sysmon records
to 41 hosts, clearing all 41 missing-Sysmon findings. Talus passed at 96.88
with 6,700/6,700 ground-truth checks. The saved Lab 1.1 bundle passed at
99.11 with 2/2 links and 2,036/2,036 ground-truth checks. The selected
regression suite passed all 571 tests.
