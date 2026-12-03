# Zeek state for UDP packet observations

Zeek's connection adapter owns the native state label for each traffic view.
The state of the modeled interaction is an input to that projection. When
packet counts are available, a UDP sensor labels both directions active as
`SF`, an active originator alone as `S0`, and an inactive originator as
`OTH`. Counts include zero-payload datagrams.

This applies in direct rendering and routed sensor projection through the
same native rule. Sensor projections pass their own post-capture packet
counts, including one-direction taps. A view with unknown packet counts
retains the available state hint. The typed transport, routing, packet ledger,
and records from other sources continue to express their own semantics.

Loop 31 contains 6,256 visible UDP connections, including three loss-free
bidirectional `OTH` observations. The controls cover both directions,
originator only, responder only, and the compatibility path with unknown
counts. The rendered probe will compare all UDP rows by measured direction.

[Zeek 6.2.1 connection state implementation](https://raw.githubusercontent.com/zeek/zeek/v6.2.1/scripts/base/protocols/conn/main.zeek)
