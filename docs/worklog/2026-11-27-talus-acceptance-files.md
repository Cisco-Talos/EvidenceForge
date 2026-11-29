# Talus Enterprises example draft

The user selected a two-site industrial espionage hunt focused on the know-how
behind reliable actuator production. Over 48 hours, the instructor's chain starts
with a supplier inquiry and Day 1 phishing email, then follows the compromised HQ
workstation through misuse of a named manufacturing admin, access to HQ and factory
records, and successful Day 2 HTTPS disclosure after staffed hours. Analysts start
with the outbound observation and work backward.

The local managed Schema 3 draft is
`talus-acceptance-files` / `07a69971-9b91-4d84-8aca-e4166f932854`. It selects
official Talus Enterprises 1.0.0 with its locked Technology 1.0.0 dependency.
It inherits Talus's identities, 85 systems, routing, and sensor placements.
The draft gives one existing admin read access to the two exercise shares, adds
six seeded records including two comparison files, and adds SMB share and filename
visibility at the manufacturing file-server uplink. The pack's collection and
authorization declarations are preserved in its existing release.

CASE.md and ENVIRONMENT.md are for analysts. The synthetic portal ticket, supplier
email with an inert attachment, and identity-review export provide context from
business systems outside the generated source set. The exact four-file answer is
reserved for the instructor. The exercise requires recovering it from Zeek SMB,
Windows and endpoint evidence through the staged archive and external TLS flow.

Input validation passed with one expected encrypted HTTP visibility warning. An
independent routed placement check confirmed the HQ-side WAN TAP observes inter-site
SMB and the remote logon, the manufacturing local-services uplink observes plant SMB,
and the WAN and HQ edge TAPs observe the outbound transfer. The original pack
routing and every other sensor definition matched after composition.

Full 48-hour generation, independent evidence reconstruction, and packaged-example
checks remain before publication. No example version has been allocated.

## November 29 generation diagnosis

The imported Studio run entered abort cleanup during collection hour 34 after
about 67 minutes. The last progress message said “Finalizing generation” and
the worker remained active without printing the primary failure. Its process
sample was dominated by file-open waits. The underlying delay in that live
cleanup was not reproduced in a small isolated run.

A focused replay of the immutable run input completed the RDP session and both
SMB collections, then failed during archive creation. The deployment compiler
omitted the exact host/principal profile for adm-chloe.martin because the
organization pack declares that named administrator as a service account.
Process preflight correctly rejected publication without an exact owner.

Behavior revision 581 extends authored deployment placement to declared
service-account principals without adding baseline users or application
assignments. The captured actor model now passes a focused replay through
archive creation and the evening transfer. CLI and Studio also report the
primary error before abort cleanup. The original Studio worker and checkpoints
were left untouched. Full 48-hour generation and analyst evidence validation
remain open.

Studio now shows a generation failure on the collapsed Activity card while
the worker cleans up. The percentage is hidden, the original error is visible,
and Stop remains available. Older progress streams that enter finalization
from an explicitly incomplete collection are marked failed without inventing
an exception message. The saved progress from the original Talus run was
verified against that compatibility path.
