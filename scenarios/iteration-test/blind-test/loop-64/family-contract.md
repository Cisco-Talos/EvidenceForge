# eCAR session attribution for macOS process snapshots

Loop 63 found the later authenticated eCAR session ID attached to both
macOS receiving SSH helper trees while their native audit UID was
unset. Some of the helpers had already exited at the native bind.
State must reserve the future session to coordinate the transport,
startup and guaranteed cleanup. The reservation is distinct from
an observed audit origin.

The eCAR process projection should emit a user logon ID only when a
known native Mac process audit origin is compatible with that field.
An explicitly unattributed native audit token suppresses the normalized
logon properties across fork, exec, credential transition and exit.
Unknown credentials continue to use the supported compatibility view.
An authenticated audit bind and its later typed state carry the exact
session. Keep native evidence, source timing, process identifiers, and
canonical resource ownership intact. This is a source-native single
schema repair because the canonical reservation is valid.
