# Opaque CONNECT relay payload ownership

Loop 65 Network Forensics reproduced eight strongly matched successful
TLS 1.2 tunnels with too little downstream payload to contain the
upstream DER chain. Seven pairs reported no capture misses. The
client transport published its independently sampled TLS payload
before the upstream certificate analyzer reserved bytes for the same
exchange. The upstream network planner also independently sampled a
fresh directional byte floor twice. The earlier loop 53 fix ensured
that upstream could contain the downstream response.

Before successful pure TCP/443 CONNECT publication, bound the configured
full TLS 1.2 server response using the same certificate material planner
and the maximum optional configured handshake framing. The read-through
certificate preview is cancelled immediately. The origin transaction
retains certificate material ownership, actual resumption truth and
source-specific packet counts. This bounds full handshake sizes even
when resumption could later use a smaller handshake. Both transports
take the shared relayed payload. The client adds its separate CONNECT
control bytes. The ordinary network payload floors retain their RNG
consumption and defer to the modeled relay payload on this prepared leg.

The scope excludes inspected, failed, and application-level HTTP or file
transfers. The test retains explicit small and large byte intents as
lower bounds for the opaque wire budget.
[RFC 9110 CONNECT](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6) ·
[RFC 5246 server certificate](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.2)
