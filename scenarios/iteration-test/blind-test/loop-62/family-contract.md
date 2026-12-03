# ASA ACL metadata belongs to the matched policy rule

Loop 61 reported 81 unique nonzero ASA deny tuples and 364 zero
pairs. The two baseline producers sampled each value independently
of the selected rule. The benchmark firewall has permit rules and
a default deny, which does not identify an explicit denying rule.

The ordered firewall policy matcher owns rule membership. Pass the
optional matched rule through both baseline decision paths and the
routed transaction. Known denying rules may report a deterministic
firewall and ACL scoped identity according to the metadata coverage
profile. Default and forced denials without a matched denying rule
retain zero metadata. Leave the second value zero because expanded
object group identity is outside the modeled policy. Explicitly
supplied raw source hashes remain valid inputs to direct rendering.
The model simulates stable identities and does not reproduce the
vendor hash algorithm.

[Cisco ASA access-list documentation](https://www.cisco.com/c/en/us/support/docs/security/adaptive-security-appliance-asa-software/217679-asa-access-control-list-configuration-ex.html)
