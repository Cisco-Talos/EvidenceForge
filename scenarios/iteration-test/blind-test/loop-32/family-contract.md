# Zeek SMTP analyzer labels

Candidate classification `source_native_single_schema`. Zeek's default
`conn.log` reports the set of confirmed analyzers. The canonical SMTP hop
records an in-band STARTTLS upgrade and its TLS context. The source-native
connection projection owns how those facts appear in its service field.

For a modeled SMTP STARTTLS transfer with an established TLS context and
captured payload in both directions, render both confirmed analyzer labels.
Plaintext SMTP, implicit TLS, and incomplete observations retain their existing
service projection. The labels describe protocols inferred from the traffic
that the sensor captured. Exporting `smtp.log` or `ssl.log` is independent of
that inference.

The SMTP owner is shared by routed message submissions, relay hops and the
baseline/background mail path. Explicit SMTP and TLS contexts reach the same
network projection and direct emitter compatibility path. Raw source rows
continue to supply their own fields. The change consumes the canonical SMTP/TLS
facts and the captured payload counters already projected into the same
`conn.log` row. It does not affect canonical service identity, routing, timing
or source admission, precise byte counts, or the SMTP and TLS log siblings.

The current-revision preliminary corpus shows 56 same-UID STARTTLS rows with
established TLS and only `smtp` in the connection row. It also shows 23
plaintext controls. The focused before test failed on the native service field
for both SMTP submission and relay. Loop 31 will provide the definitive
same-epoch baseline for this comparison.

[Zeek's native SMTP captures](https://docs.zeek.org/en/current/reference/logs/smtp.html)
and [the Zeek 6.2.1 default connection script](https://raw.githubusercontent.com/zeek/zeek/v6.2.1/scripts/base/protocols/conn/main.zeek)
define the expected field.
