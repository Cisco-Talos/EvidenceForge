# Windows Security SMB handle audit ordering

The Windows Security timing planner sequences detailed file auditing for
a single successful SMB handle. Event 5145 checks share access. Event
4656 requests the object handle before event 4663 uses it. Event 4658
closes that handle. The existing source planner can place 4656 up to
85 ms after 5145, independently of the canonical SMB operation gap.

The exact loop 34 trace has canonical open before access by 39.470 ms.
The matching native 4663 record precedes 4656 by 8.3138 ms. The retained
loop 40 control contains 47 complete groups that already follow the
expected order. The repair uses the previously planned native time of the
same handle, session, destination, and collector. It applies a small
positive gap only when needed. The normal source-timing preparation and
checkpoint owner retain the open phase until closure or expiry. Standard
auditing and other sources keep their existing projection rules.

The focused control reproduced access before the handle request with
100 µs canonical phase gaps on the pre-fix planner. It passes with the
fix and verifies collector isolation and repeated projection stability.
All 254 focused cases and the rendered SMB integration case passed.

[Microsoft Event 4656](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4656) ·
[Microsoft Event 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663) ·
[Microsoft Event 4658](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4658)

The broader opaque CONNECT stream budget remains open. Its paired
transport and TLS material need a shared admission plan, as described
in the [exact owner probe](../loop-23/proxy-stream-candidate-contract.md).

[Earlier trace](../loop-34/windows-smb-handle-order.json) ·
[Loop 40 control](smb-audit-baseline.json)
