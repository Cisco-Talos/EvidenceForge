# Talus Enterprises: The Acceptance Files — modeling notes

Talus and the incident are fictional. The exercise uses synthetic endpoint, file
access and network records, plus separately authored business records.

- **Composition.** The scenario selects `evidenceforge/talus-enterprises@1.0.0`.
  That organization pack locks `evidenceforge/technology@1.0.0`. The scenario
  adds a manufacturing SMB observation point, seeded exercise files and narrow
  access for the exercise's existing administrator identity.
- **Network evidence.** The HQ WAN and edge observations support correlation
  across the routed sites and address translation. The manufacturing local
  services observation provides file-sharing context. Only configured collection
  points produce telemetry.
- **Application visibility.** The outbound transfer uses HTTPS. Validation
  reports the intentional absence of the HTTP result at passive sensors.
  Analysts can use the TLS and transport observations alongside endpoint
  records. The case handouts supply the supplier message and business context.
