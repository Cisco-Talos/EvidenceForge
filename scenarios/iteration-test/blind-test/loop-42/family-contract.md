# Canonical macOS document save phases

The document workload owns create, open, write metadata, close, rename,
and optional cleanup. Host forensics and detection independently found
three native save triplets with identical microsecond spans around the
close. A broader census of the same evidence finds five midpoint writes
and four visible tail gaps equal to the full create-to-close interval.
[Loop 41 report](../loop-41/REPORT.md) · [Baseline census](macos-document-baseline.json)

The same delay currently determines the open and write fractions and
every subsequent gap. Allocate stages with the existing deterministic
timing sampler and ordered phase allocator. The sampled close anchor
and admission deadline still bound each save. The filesystem action
should preserve its exact file version, placement, and retry semantics
while native Endpoint Security and eCAR project the revised phase times.

Test new-file, overwrite, atomic replacement, and optional cleanup paths
along with exact retries and source filtering. The clock quantization
and the timing of authored shell actions have separate owners.
