# Windows failed authentication transport accounting

The exact Windows failed-auth action for the short SMB observation
has 33 responder bytes. The canonical capture closes 43.893 ms before
the failure event. An SMB2 header and Direct TCP envelope require
more than the entire captured response. Earlier RDP cases reached
credential validation with similarly small responder counts. CredSSP
establishes TLS before that exchange. The network and endpoint clocks
explain apparent cross-source inversions separately from this
canonical interval defect.
[Loop 50 network report](../loop-50/network-forensics-report.md) ·
[SMB2 header](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fb188936-5050-48d3-b350-dc43059638a4) ·
[SMB2 transport](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/1dfacde4-b5c7-4494-8a14-a09d3ab4cc83) ·
[RDP CredSSP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/8e11581d-094f-461a-9fde-ba51af90cf8b)

The remote-authentication action owns the simulated exchange across
authored and baseline callers. Select the aggregate application
budget through the validated service profile and sample the existing
connection-duration profile conditional on its authentication anchor.
Verify exact tuple, directional payload, start and close on both SMB
and RDP. Keep account results and authenticated session admission
under their existing owners. The byte ranges describe aggregate
synthetic capture accounting rather than specific packet contents.

Revision 612 corrected admitted SMB and RDP payload and duration, but
an actual responder reset still invoked the generic partial-transfer
truncation. The rendered proof reproduced both truncations on the
same SMB tuple. Revision 613 carries an explicit completed-exchange
fact into the transport planner. A terminal reset keeps the exchange
budget and interval. Ordinary interrupted resets follow the existing
partial-transfer rule. Both services use the same transport contract.
[Unreviewed first candidate](unreviewed-reset-candidate-612/windows-failed-auth-transport-census.json)

The next candidate proved the completed SMB reset. It also changed the
request digest for connections whose new option was disabled. The
network request encoder now preserves the established digest for that
neutral default and includes the option for the completed exchange.
The existing pre-extension digest controls and the new enabled-option
identity check pass. [Unreviewed identity candidate](unreviewed-identity-churn-candidate-613/diagnostic-status.md)
