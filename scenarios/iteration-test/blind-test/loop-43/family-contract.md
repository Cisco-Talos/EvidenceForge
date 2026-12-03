# Postfix shared queue and SMTP delivery phases

Postfix derives its four delay fields from message arrival, active queue
entry, connection setup, and transfer. The same queue activation owns
the arrival-to-active interval for local and remote recipients. One SMTP
transaction owns the connection setup for all of its recipients. Local
delivery through the local agent has no SMTP connection setup.
[Postfix documentation](https://www.postfix.org/postconf.5.html#delay_logging_resolution_limit)

The prior bundle has inconsistent phases in all six comparable queues,
three local delivery groups and two relay groups. All 29 local delivery
rows assign nonzero time to connection setup. The scoped regression
also reproduces the issue with one mixed local and remote queue.
[Loop 42 report](../loop-42/REPORT.md) · [Baseline census](postfix-phase-baseline.json)

The MTA lifecycle owner computes the fields from its retained intake and
queue activation, a shared setup boundary within one outbound hop, and
each delivery's completion. The SMTP setup boundary uses the existing
timing sampler within the hop's delivery budget. Each subsequent relay
hop has its own setup. Total delay and rendered event placement retain
the existing behavior. The targeted test verifies one scoped queue, shared
components across recipients, zero local connection setup, and component
sums at the displayed precision. Prior queue ordering remains a control.
