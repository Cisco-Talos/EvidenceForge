# macOS kernel clock origin and PID 1 startup

All 354 native macOS rows in the preceding bundle reconstruct one
clock origin per host. Each origin exactly equals the visible
`launchd` process start time. The startup owner uses the registered
kernel boot time as the Mac forest's anchor and gives PID 1 a zero
startup gap. XNU establishes kernel subsystems before it launches
the first user-space process.
[XNU kernel startup](https://github.com/apple-oss-distributions/xnu/blob/main/doc/lifecycle/startup.md) ·
[XNU launchd startup](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c) ·
[Baseline census](macos-kernel-launchd-baseline.json)

Apply the existing host- and process-scoped startup timing profile to
PID 1, as for the rest of the user-space inventory. The registered
kernel boot time, native clock timebase, boot UUID, and installed file
chronology stay anchored to the same kernel boot. Recheck both native
sources and installed executable timestamps. The remaining precision
of individual Mach samples has a separate projection contract.

## Opaque CONNECT qualification

The loop 43 panel's highest-priority candidate was checked against the
actual generator on six independent seeds, with omitted, small, and
large caller payloads. The exact two-leg comparison finds 12 mismatches
among 18 cases. All six large explicit inputs agree. The mismatch cases
include six TLS 1.2 certificate presentations and six TLS 1.3 handshakes.
The client root currently publishes before the origin settles TLS and
packet accounting. The shared budget requires an authenticated preflight
or coordinated preparation across those roots. Preserve the current
commit and retry contracts while qualifying that separate change.
[Controlled pairs](opaque-connect-owner-control.json) ·
[Earlier owner trace](../loop-23/proxy-stream-candidate-contract.md) ·
[Loop 43 panel](../loop-43/REPORT.md)
