# Linux SSH receiver timestamps

The loop 53 host reviewer found 20 of 52 eCAR SSH login successes
timestamped before native acceptance, with the lead as large as
754.892 ms. The inversions clustered by target host. The benchmark
joins use receiver, remote address and port, principal, and a 30 s
time bound. Zeek transport starts are a separate order control.

The target's eCAR source time was already translated through its
Linux endpoint clock. The SSH bundle's native sshd, PAM and logind
observations were on the canonical clock plus observed delay. Source
timing now applies the same receiver clock to native events carrying
the modeled Type 10 connection and session identity. The protocol
timing graph and native syslog messages keep their existing semantics.
The canonical time remains available for joins and recovery. The
existing SSH action deadline already budgets the receiver clock plus
native and observation-delay tails.

## Calibration of two prior findings

Decoding Zeek's native TXT type and length labels reconciles all 271
single-answer rows inspected in loop 53. Treating the rendered TXT
strings as raw RDATA reproduces the reported 86 apparent shortfalls.
One documented response contains 114 wire bytes, matching a 12-byte
header, 69-byte question, 12-byte compressed RR framing and 21 bytes of
TXT RDATA. The SMB example's transport record was excluded by the
frozen collection-loss policy while the separately observed mapping
was admitted. The original blind reports and scores remain available
for calibration analysis.

[Native Zeek DNS answer formatter](https://github.com/zeek/zeek/blob/master/scripts/base/protocols/dns/main.zeek) ·
[Calibration census](loop-53-finding-calibration.json)

The clock-only candidate removed the large host-dependent shifts and
left 16 sub-148 ms inversions. A second replay uses the originator's
timestamp in Linux SSH syslog headers. It retains the configured
observation delay as provenance and the existing deadline allowance.
The prior deterministic replay remains available as a diagnostic.

[Clock-only candidate](unreviewed-clock-only-candidate-617/diagnostic-status.md) ·
[RFC 5424 originator timestamp](https://www.rfc-editor.org/rfc/rfc5424.html#section-6.2.3)
