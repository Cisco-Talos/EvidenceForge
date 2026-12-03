# Unanswered Linux rsyslog forwarding

The loop 55 deliberation independently attributed seven DB-to-collector
TCP/514 tuples to the sender's rsyslogd process. Both Zeek sensors saw
one SYN per attempt with no responder. The entire monitored TCP S0
population had the same single-packet texture.

The network planner now accounts for repeat SYNs on a modeled Linux
rsyslog forwarder's sampled unanswered attempt when the bounded TCP
interval can contain them. The retry clock derives from a scoped
timing draw and increases the packet and IP-byte ledger together.
A repeated SYN contributes no application payload or responder
evidence. Zeek retains one S marker for repeated same-sequence SYNs.
A multipacket observation has a duration from the first to the last
packet. Brief and caller-authored single-SYN probes retain their
one-packet shape.

The prior fork finding remains a valid signature of intentional
scenario timing. All ten case records came from three explicit-offset
groups. Whole-second child offsets correctly inherit the one group
placement phase. This loop preserves those authored intervals.

[RFC 6298 initial retransmission timer](https://www.rfc-editor.org/rfc/rfc6298.html#section-2) ·
[Zeek connection history and packet counters](https://docs.zeek.org/en/v7.2.2/scripts/base/protocols/conn/main.zeek.html)
