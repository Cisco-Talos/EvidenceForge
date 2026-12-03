# ASA ICMP connection message fields

The loop 57 network reviewer found that the firewall used 8 as the
foreign suffix in all 610 ICMP lifecycle messages. The modeled
transactions are echo requests. Their Zeek connection fields represent
ICMP type and code. Cisco publishes an ASA example with the distinct
16-bit foreign value 15343 and both local suffixes zero. The current
message guide documents the explicit type and code after the addresses.
The sample and the current guide support separating these fields.
Neither establishes that the local suffixes are identifiers across all
ASA versions.

[Cisco incident identification example](https://sec.cloudapps.cisco.com/security/center/resources/identify_incidents_via_syslog) ·
[Cisco ASA message reference](https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/asa-syslog/syslog-messages-302003-to-342008.html)

The modeled transaction owns a reproducible 16-bit echo reference.
The ASA projection writes the same reference and public/private
address roles in both lifecycle messages and reports type and code
explicitly. Scope is the existing modeled ICMP echo lifecycle. The
packet ledger, timing, NAT address selection and other source formats
retain their existing projections. The parser separates the fields,
correlates a close only to the same native addresses and foreign
number, and still accepts earlier logs.
