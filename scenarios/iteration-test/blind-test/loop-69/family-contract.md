# SMTP dialogue budgets in the canonical TCP packet ledger

Loop 68 Network Forensics found seven plaintext deliveries and seven
established STARTTLS deliveries with four total server packets and no
reported capture gaps. The generic packet model accounted for payload
segment size and the reduced TCP history. It could fit the byte total
inside fewer segments than the ordered application turns require.

The shared SMTP delivery uses its existing canonical email, SMTP and
TLS contexts to reserve a packet floor after application accounting.
The model permits pipelined envelope commands. The server greeting,
EHLO reply, DATA permission, and final acceptance still require
separate data turns. Established STARTTLS adds the upgrade, handshake
and new EHLO. The direction counts retain their existing minimum
transport markers and byte-segmentation lower bounds. Recompute IP
bytes only for a direction that acquires additional packets, using
the existing packet-accounting function. Payload bytes, file and
certificate identity, flow lifetimes, and non-delivery outcomes keep
their existing contracts. The budget sets a lower bound for the observed packet totals.
[SMTP transaction and reply sequencing](https://www.rfc-editor.org/rfc/rfc5321.html#appendix-D.1) ·
[STARTTLS transition](https://www.rfc-editor.org/rfc/rfc3207.html#section-4)
