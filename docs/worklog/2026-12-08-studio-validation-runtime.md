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
