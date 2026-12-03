# OCSP issuer and responder publication phases

Loop 67 Network Forensics found all 122 OCSP observations across
three sensors switching their thisUpdate hour in unison. The 74
distinct status objects represent ten issuer NameHash and KeyHash
pairs. The common four-hour UTC bucket was the cache owner in the
canonical OCSP transaction planner, even though the certificate and
its authority already owned the status identity.

Derive the publication phase from the normalized responder and
canonical signing authority name and public key. Co-hosted issuers
receive independent phases. Keep each configured refresh period
and per-certificate response validity intervals reproducible,
including repeated queries within the same cache epoch. Request
DER, signer identity, status, and observation-level file and
transport timing retain their prior owner. The validity timestamps
describe status publication, independently of when the client sees
the response.
[RFC 6960 field semantics and pre-production](https://www.rfc-editor.org/rfc/rfc6960.html#section-2.4)
