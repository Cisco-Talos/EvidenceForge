# NetworkManager lease evidence follows DHCP ownership

Loop 59 detection counted 40 device transitions on three workstations.
The baseline chose two partial state edges as independent daemon noise.
It also chose independently timed lease and global connectivity notices.
These did not establish an interface activation or follow the authoritative
lease. NetworkManager's device state API distinguishes the preparation,
configuration and activation phases. Its DHCP client logs a new lease
with the address supplied by the accepted lease data.

The built-in idle-message pool no longer generates NetworkManager
state changes or synthetic lease notifications. When a Linux
workstation has an acknowledged canonical IPv4 lease and its live
NetworkManager process matches the seeded identity, the DHCP action
reports the real bound address on the same interface and in the same
source lifecycle as the existing DHCP client row. The existing
managed-service rendering for explicitly configured extra syslog
messages remains available. This change does not infer device or global
activation from a DHCP ACK alone.

Changing the membership of the generic syslog pool can change the
later shared baseline sampling stream. The benchmark keeps its authored
inputs, and the file comparison measures all output drift.

[NetworkManager device states](https://networkmanager.dev/docs/api/1.56/nm-dbus-types.html) ·
[NetworkManager DHCP client source](https://github.com/NetworkManager/NetworkManager/blob/main/src/core/dhcp/nm-dhcp-client.c#L768-L781)
