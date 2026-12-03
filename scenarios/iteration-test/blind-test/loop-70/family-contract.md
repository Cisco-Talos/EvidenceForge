# Reserve the Sysmon provider's Windows client IDs

Loop 69 Host/EDR Forensics found 10 generated Sysmon provider thread
observations equal to a concurrently live, separate process ID.
Security and eCAR independently bracket those process lifetimes.
The Sysmon pool was selected independently of the StateManager's
process and application thread allocator, so provider IDs remained
available to unrelated entities on the same modeled host.

Derive the modeled Sysmon PID and distinct worker IDs once from
the same host and deterministic seed. Ordinary and staged Windows
process allocation, primary and explicit thread allocation, and
fixed reservations respect that provider occupancy. The renderer
uses the same pool and retains its existing exact-batch rollback
and worker reuse. This repair covers the modeled Sysmon provider.
It leaves other provider and general Windows client-ID allocation
contracts available for separate investigation.
[Microsoft on process and thread ID allocation](https://devblogs.microsoft.com/oldnewthing/20080228-00/?p=23283%2F) ·
[Process and thread identifier lifetime](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-process_information)
