# Windows KDC audit order on an admitted transport

Loop 56 detection review joined successful Windows 4768 and 4769 records
on controller, principal, client address and port. A replay with observer-only
instrumentation established that some reversed rows shared one exact canonical
transport and one admitted target WFP event. For example, port 62136 on DC-01
admitted WFP at 13:34:46.680136 UTC and its 4768 at 13:34:46.688468 UTC.
The available dependent frontier still held the 4768 when the projection
admitted the 4769 at 13:34:46.681679 UTC.

The source timing planner normally excludes process-attributed endpoint rows
from session-wide dependent ordering. A DC responder process may be attached
to both Kerberos audits. Their lifecycle group identifies the transport.
For an exact admitted WFP tuple, the transport owns the dependent order
regardless of that process attribution. Keep the established processing window
and bounded jitter, leave an already ordered pair alone, and retain the legacy
timing policy when there is no exact WFP admission. Cached-ticket cases
with one audit have no paired predecessor to wait for.

The regression exercises both TCP and UDP with a modeled responder process.
It failed on revision 620 and requires strict ordering after WFP admission
and before the same controller's source-clock transport close.
