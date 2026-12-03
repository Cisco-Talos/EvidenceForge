# Separate binary release eligibility from installed file timestamps

The loop 62 host reviewer found 15 third-party macOS file placements
with one exact modification timestamp, and 13 with matching birth
and change times. The installed-file provisioner sampled older
times and then clamped all three to catalog availability midnight.
The catalog date determines when this release may be observed.

Condition host placement sampling on the available portion of the
existing age support. Preserve the proven boot constraint and tight
boundary behavior when no positive support exists. A content-owned
package mtime is sampled from the existing release lead-time profile
relative to the catalog date. It can predate the on-host installation
without making that release eligible earlier. All placements of the
same binary share its package mtime. Observe separately the native
time whose value belongs to the host and placement. The existing
inode allocator derives chronological order from those placements.

A local APFS archive control retained an old entry mtime and birth
time while recording current ctime at extraction. This verifies that
entry timestamps can predate the placement operation. The existing
modeled birth policy represents host placement and does not attempt
to reproduce all archive extraction behavior.
[Apple archive modification time](https://developer.apple.com/documentation/applearchive/archiveheader/entryattributes/mtm)
