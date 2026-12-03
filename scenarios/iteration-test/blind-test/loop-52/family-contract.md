# Windows Type 3 source port ownership

Loop 51's threat hunter joined zero of 40 successful workstation Type 3
logons with a nonzero source port to Zeek, endpoint FLOW, or host-local
WFP 5156 evidence. The coordinator's independent join matches the
workstation finding and all four workstation failures. With a slightly
broader server filter it joins 340 of 350 DC and file-server successes.

The successful remote logon bundle fabricated an ephemeral port when
it had no destination service from which to model transport. A Windows
network logon now preserves the remote source address and records an
unavailable source port when both the caller and modeled transport lack
a port. A supplied port or a configured transport owner continues to
provide the exact port. The fix applies at canonical auth construction
so that native Security and eCAR can render their existing views.

The Microsoft reference describes network fields supplied to LSASS by
the authenticating service. The census normalizes mapped IPv4 and joins
the source IP and port to the destination within 120 s across all Zeek
and eCAR exports. It checks target-local WFP contact independently.

[Microsoft Event 4624 reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
