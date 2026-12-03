# Windows session manager bootstrap handoff

The prior panel found 30 unique per-session SMSS parents for Winlogon.
All 20 with visible lifetimes outlive their respective Winlogon children.
The November session-parent repair established distinct parent identity.
It included the initializer in late session teardown because its SYSTEM
token kept it outside the ordinary desktop session membership.
[Prior host review](../loop-48/host-forensics-report.md) ·
[Previously established parent lineage](../../../../docs/worklog/2026-11-08-iteration-test-loops69-88.md#loop-71--windows-session-specific-smss-ownership)

Windows starts a distinct SMSS instance to initialize each interactive
session. Windows Internals describes the intermediate process exiting
after launching the session-specific processes. The early exit must keep
Winlogon's original parent identity available for historical evidence.
Use the existing lifecycle registry bootstrap-handoff role, qualified
by the native image and interactive SYSTEM session token. Schedule the
exit after Winlogon starts in both local and exact RDP bootstrap. Store
the exact RDP manager identity, due time, and completion proof with the
existing continuation. The system-wide SMSS owns OS startup and is
independent of individual sessions.
[Microsoft startup process documentation](https://techcommunity.microsoft.com/blog/askperf/ws2008-startup-processes-and-delayed-automatic-start/372692) ·
[Windows Internals, seventh edition, chapter 2](https://www.microsoftpressstore.com/store/windows-internals-part-1-system-architecture-processes-9780735684188)
