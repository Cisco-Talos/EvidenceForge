# Per-host boot phase

The engine seeds all initial kernel uptimes in whole days relative to the
scenario start. The loop 31 panel reconstructed both Mac boot timestamps at
the same wall-clock time as the collection boundary, 12 and 27 days earlier.
The existing engine loop creates this phase lock directly. Linux kernel
uptime and other boot consumers use the same initial facts.

Keep the existing host-specific coarse uptime selection, with an independently
seeded sub-day phase from the same boot planner. State bootstrap, native
Mach uptime, process and installed-file chronology, and Windows Sysmon
identity continue to consume the chosen boot facts through their existing
paths. Check exact reproducibility, valid initial ages and native timeline
joins. The wider native submicrosecond timestamp representation is a separate
contract across Endpoint Security and Unified Log.

## Selection after the completed loop 36 panel

Host and detection reviewers independently identified the exact native
clock relationship and credential-stage chronology. The full native
clock probe reproduced identical 13:00 UTC boot phases across the two
hosts using 320 Endpoint Security rows and six Unified Log rows.
The fixed boot phase is a verified, shared generator defect. The macOS
eCAR SSH discrepancy remains a high priority and needs qualification of
reserved session metadata, receiver startup and the timing constraints
on preauth versus authenticated descendants before changes.
