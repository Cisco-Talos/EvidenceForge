# Windows Filtering Platform runtime filter identity

The loop 35 Detection Engineer identified four Windows Security 5156
filter runtime IDs shared across inbound and outbound layers on the same
host. The full native census confirmed 700 matching observations across
three hosts. A WFP runtime ID resolves one filter object, and the object
has a single configured layer. [Filter object schema](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0) and [runtime filter lookup](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfiltergetbyid0).

The 5156 source-native projection owns this runtime ID and its layer.
The current projection chooses a small hashed variant for each host,
policy bucket, protocol and direction. Those variant ranges overlap
across directions. Allocate disjoint ranges for the two source-native
layers inside each policy bucket. Preserve same-layer reuse for the same
policy key and retain the modeled bucket classifications. The canonical
network tuple and the raw event API retain their existing behavior.

Prove the collision in a rendered two-layer control. Verify repeated
same-policy rows, inbound and outbound lookups, the complete native
census, and the data-file diff. This is a source-native single-schema
repair.

The preceding panel also reconfirmed opaque CONNECT byte shortfalls.
That contract needs the origin TLS and client transport to share an
exact ledger before either publishes. The WFP family has a verified,
scoped owner and protects a broad set of Windows records.
