# Sparse observation of macOS document inode allocation

The loop 58 detection reviewer found five same-volume document
creations across nearly four hours. Every creation used the
next inode, and the first was exactly the configured 2^42 floor.
Multiple earlier panels independently found the same pattern.

Apple documents the next filesystem object identifier at volume
scope. A local APFS control created two observed files, then an
unobserved directory and a file in that directory, then another
observed file. On one device the stat inodes were 632986805,
632986806, 632986807, 632986808 and 632986809 in order. Observing
only the three selected files exposes steps of one and three.
This gives a control for sparse observation. It does not establish
a population distribution across machines.
[Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf#page=55)

The document allocator now advances by a deterministic bounded step
that represents allocations outside the document stream. The
built-in nominal profile allows steps from 1 to 256 and includes
ordinary consecutive allocation. The stable draw uses the host,
presented volume and exact save action. The counter reserves the
step atomically with the corresponding object. Modify-in-place,
rename and cleanup reuse the file's existing identity. An interrupted
commit neither consumes the step nor duplicates later observations.
The checkpoint retains the same two-value counter shape. Custom
profiles without an explicit range keep the earlier unit step.
The existing high-water namespace floor is retained for collision
isolation from provisioned directory identities.
