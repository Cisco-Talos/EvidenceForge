# macOS native occurrence clock precision

Three independent reviewers of loop 48 reproduced the same signal
across all 349 Endpoint Security and five Unified Log records. Native
Mach ticks always fall on an exact microsecond lattice. The ES
wall-clock value carries three zero digits beyond that resolution. The
loop 44 repair already separated the kernel boot epoch from launchd
startup. This repair concerns the precision of later occurrences.
[Loop 48 reports](../loop-48/REPORT.md) · [Boot repair](../loop-44/REPORT.md)

Apple defines the ES wall and Mach fields as two measurements of the
same event. The Mach timebase converts between ticks and nanoseconds.
Retain canonical scheduling at its existing precision and model one
native instant inside its microsecond interval, deterministically
scoped by boot and event time. Both ES fields use that instant. Unified
Log uses the same native clock while its export retains microsecond
wall timestamps. Match the source profile's exact clock fields at
publication and retain process, calendar, and counter semantics.
[Apple ES wall time](https://developer.apple.com/documentation/endpointsecurity/es_message_t/time?changes=_11&language=objc) ·
[Apple ES Mach time](https://developer.apple.com/documentation/endpointsecurity/es_message_t/mach_time) ·
[Apple Mach timebase](https://developer.apple.com/documentation/driverkit/mach_timebase_info-c.func?language=objc)
