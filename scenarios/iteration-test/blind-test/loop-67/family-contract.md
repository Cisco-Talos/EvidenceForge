# Make TCP greeting order follow the application protocol

Loop 66 Network Forensics found the first payload directions
reversed for 223 complete MySQL flows at both network sensors and
for all 79 decoded SMTP sessions. MySQL's classic handshake and
cleartext SMTP, including the later STARTTLS upgrade, both begin
with a server message. Zeek records uppercase originator data
and lowercase responder data in observed order.
[MySQL connection phase](https://dev.mysql.com/doc/dev/mysql-server/8.0.45/page_protocol_connection_phase.html) ·
[SMTP session initiation](https://www.rfc-editor.org/rfc/rfc5321.html#section-3.1) ·
[Zeek connection history](https://docs.zeek.org/en/v5.0.10/scripts/base/protocols/conn/main.zeek.html)

The generic TCP success histories used by both protocols encoded
client data first. MySQL was also classified as client-first at
the payload accounting layer. Resolve first payload at the shared
canonical transport boundary, after application accounting and
before the immutable transaction is published. Move the existing
responder data marker ahead of originator data on complete,
two-sided SMTP and MySQL observations with a visible handshake.
Keep the other markers, packet counts, byte totals, and close
order. A MySQL greeting with no observed client payload stays
one-sided. Implicit TLS on port 465, incomplete transport
observations, and observed client-first protocols retain their
own rules. This does not infer a total packet transcript from
the collapsed Zeek history.
