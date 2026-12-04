# Zeek certificate analyzer admission across TCP teardown states

The completed loop 38 detection report found 49 clean, established,
non-resumed TLS 1.2 ECDHE observations with complete certificate files
but no matching SSL chain references or X.509 rows. Each affected
connection had a non-SF TCP end state. All 822 clean SF observations in
the same census had complete joins. A captured certificate belongs to
the TLS exchange and its file analysis. The later transport teardown
does not determine whether a prior certificate was parseable.
[Zeek certificate-log example](https://docs.zeek.org/en/v8.0.5/logs/ssl.html)
and [Zeek X.509 reference](https://docs.zeek.org/en/v8.2.0/reference/logs/x509.html).

The source-native admission predicate and the X.509 renderer both
currently require SF. Use certificate facts for content eligibility and
the existing per-sensor analyzer observation decision for collection.
Expose X.509 across preserved reset and half-close states when the
canonical handshake already has certificate facts. Preserve the
existing TLS 1.3, incomplete file, disabled analyzer and missing
format controls. The canonical transport state and path remain separate.

Verify certification FUID chains in routed RSTO, RSTR, S2, and S3
TLS 1.2 fixtures, with SF and TLS 1.3 controls. Check both ground-truth
source eligibility and the rendered packet-clean census.
