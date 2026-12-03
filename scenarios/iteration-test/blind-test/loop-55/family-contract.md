# Presented APFS startup device numbers

The loop 54 detection reviewer inferred different ES st_dev values
for the sealed system and user data from their mount identities. A
read-only control on one arm64 macOS 27.2.1 host returned the same
ordinary stat st_dev for /, /sbin/launchd, /Users, and the Data mount.
The sealed snapshot and data block-device nodes had distinct rdev
values. Apple documents ES file stat as equivalent to stat(2).
The control supports the existing shared placement model and
calibrates the earlier finding.

A narrower issue is the native representation. The two generated
startup groups previously used 2876 and 692, both with major zero.
The local APFS devices use Darwin's packed disk major 1 with small
minor values. The built-in synthetic profile now samples 2–31 in
that minor range. This uses the existing host-scoped provisioning
seed and stays disjoint from the configured terminal device. The
selected range is a modeling choice based on the bounded control
and leaves frozen profile validation and explicit profile values
valid. This repair concerns device numbers. Inode allocation is a
separate family.

[Apple ES stat semantics](https://developer.apple.com/documentation/endpointsecurity/es_file_t/stat) ·
[Darwin device encoding](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/types.h) ·
[Host control](host-stat-control.txt)
