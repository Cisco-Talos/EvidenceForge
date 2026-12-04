# Host-specific session identity allocation churn

The loop 64 detection review measures a near-common session identifier
growth rate across Windows Security and normalized Linux SSH logons.
The shared state allocator varies the slope inside a minute but
advances the long-run count by exactly 8,192 increments per minute.

Use per-host background allocation budgets with independently moving
hourly anchors, bounded minute adjustments and boot-relative subsecond
buckets. The pure candidate arithmetic serves direct, preview, and
deferred action cohort paths. Preserve existing occupancy and
reservation checks, reserved ranges, 32-bit format, materialization
atomicity, and checkpoint owner fields. At far-future modeled times
the current range wrap still applies. No native Linux audit or
logind identity is inferred from the normalized identifier.

The evidence is the cross-host rate agreement, and the model changes
simulated background churn without inferring real allocation rates
from the sample. Windows guarantees that an LUID is unique on the
host until restart and describes its use in token session identity.
[Microsoft LUID contract](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-allocatelocallyuniqueid) ·
[Microsoft LSA session identity](https://learn.microsoft.com/en-us/windows/win32/secauthn/lsa-logon-sessions)

## Generation recovery

The first unreviewed generation exposed a process-owned network
interval that continued past its parent SSH session's transport
close. The actor ended 23.6 seconds after its receiver's scheduled
terminal time. The state had the physical SSH close but no separate
explicit session end plan. The network planner had applied leases
only when a separate hard plan existed. The foreground completion
help could also add a grace period after its earlier clamp.

The network planner now consults the earliest immutable network
ownership boundary, with physical SSH close supplementing hard
session plans. Existing payload and explicit logoff contracts remain
in place. A foreground exit whose hold-related grace period extends
through the SSH frontier leaves completion to the exact SSH
continuation. The authored benchmark, frozen transport close and
terminal ancestry checks remain in force. The work uses synthetic
record lifetime semantics and the fixture asserts child-first closure.
[Failed attempt and bounded trace](unreviewed-r630-ssh-descendant-close/ssh-deadline-trace.jsonl)
