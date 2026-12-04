# Opaque CONNECT response payload conservation

The loop 52 network reviewer found 12 opaque proxy tunnel responses
whose reported forwarded bytes exceeded the strongly matched upstream
TCP payload despite zero reported capture gaps on both legs. The
coordinator reproduced all 12 using 552 pairs. A standalone exact
transport fixture reproduced one downstream overrun across 18 trials.
Its upstream connection carried 3,031 bytes against 3,532 relayed by
the client leg after subtracting the CONNECT response control bytes.

The origin network draft now obtains a floor from the exact client
transport referenced by its existing explicit proxy admission. The
floor is the committed downstream payload less the CONNECT control
response, for successful opaque tunnels with an admitted origin.
Settle the upstream payload and its packet and IP-byte accounting
before sealing the origin draft and building source observations.
Existing origin TLS certificate and framing bounds can still make the
upstream total larger. The contract tested here is downstream response
conservation. It leaves upstream request forwarding and discretionary
relay-end accounting available for separate measurement.

This case exercises the existing client receipt and origin commit
order. The planner checks the receipt before production commit. The
control collection also exercises TLS 1.2 certificate evidence, TLS 1.3,
explicit payloads, failed CONNECT, and inspected HTTPS reuse.

[HTTP CONNECT semantics, RFC 9110 §9.3.6](https://www.rfc-editor.org/rfc/rfc9110.html#name-connect)
