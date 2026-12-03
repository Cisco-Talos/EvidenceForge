# Samba syslog receiver clock

All 52 uniquely matched worker service records in the prior bundle
precede the receiver's eCAR process start. The median gap is 1.535263
seconds. The canonical worker in the panel's example starts at
18:18:56.719484, ahead of its first tree activity at 18:18:56.744773.
The receiver's shared endpoint clock is 1.457745 seconds ahead at that
time. eCAR includes that offset. Native Samba syslog bypasses it.
[Loop 45 report](../loop-45/REPORT.md) · [Baseline census](samba-receiver-clock-baseline.json)

The source timing planner projects Samba's receiver-side syslog through
the same host clock as its eCAR records. The projection follows existing
source-local lifecycle ordering and keeps canonical fact timestamps,
collector delays, and independent network sensor clocks. The source
regression uses two distinct Linux host clocks and verifies that the
server clock governs the target's native record.

The observed process-create lead is a cross-source diagnostic. Any
remaining reordering after clock alignment needs separate analysis of
provider latency and canonical process readiness.
