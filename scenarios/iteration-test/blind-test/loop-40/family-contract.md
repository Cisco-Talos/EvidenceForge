# ASA UDP connection-table timer

The network observation planner assigns each datagram teardown a sampled 1–120
second delay. Two network reviewers independently found 102 distinct lifetimes
across 919 equivalent two-packet DNS connection-table entries on one device.
Older loop 70 separated this state lifetime from the last transport packet.
The next step is to make expiration a device timer.

Select the UDP idle timer through the existing device policy alongside the
TCP timers. Use the last observed packet as the start of inactivity, then
apply bounded processing delay at expiration. The ASA teardown and NAT
projection use the same planned time. Output-window admission applies to
the resulting deadline. Keep application-session inspection distinct from
connection-table expiration. Cisco documents the port-53 connection table
with a two-minute UDP timer, and distinguishes the inspected DNS session's
application ID from the connection idle timer.

The focused comparison covers equivalent DNS query/reply exchanges, a
one-way UDP sibling, a policy override and a close outside collection.
[ASA connection timeout example](https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-asa/222075-configure-connection-timeout-for-specifi.html)
and [DNS inspection and connection idle semantics](https://www.cisco.com/c/en/us/td/docs/security/asa/asa92/configuration/firewall/asa-firewall-cli/mpf-inspect-maps.html)

## Selection after the completed loop 39 panel

The newer panel reconfirmed opaque CONNECT stream-budget gaps and the
Mac clock conversion grid. Both need shared representation changes
with compatibility and recovery controls. The loop 37 network reviewer
independently measured the selected ASA issue in the current epoch.
The exact native ASA and Zeek join in loop 39 confirms all 1,028
comparable exchanges share the issue. This device-owned policy can be
verified against a precise invariant within the final loop.
