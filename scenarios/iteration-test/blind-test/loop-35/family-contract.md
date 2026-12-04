# Postfix queue lifecycle as one syslog observation group

The mail generator creates a Postfix queue and schedules its receive,
activation, local delivery, relay, and removal rows. On the native source
projection those rows currently receive independent collection delays. The
loop 31 census found one visible removal 127.243 ms before the last success
among 51 queues with both kinds of evidence.

Use the existing action lifecycle group to give the syslog rows for one
host-local queue a coherent source decision. A queue's client record starts
the group. The activation, each local and remote recipient result, and the
removal inherit that group. Hosts and queues have separate identities.
Postfix sender and receiver queues on a relay are distinct, even for one
message. Unqueued SMTP connection and rejection messages remain independent
events. The mail generator owns delivery intent and earliest queue removal.
The source observation policy owns the shared capture delay and loss.

Verify the public local-recipient and relay paths, including a queue with
both a local and a downstream recipient. Measure all visible queue removal
and delivery pairs before and after the change. The comparison treats a
missing out-of-window or unobserved queue member as a coverage limitation.
