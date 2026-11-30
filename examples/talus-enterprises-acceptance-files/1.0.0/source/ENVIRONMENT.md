# Talus Enterprises environment briefing

Talus Enterprises designs and manufactures robots. Its HQ handles engineering, prototype
testing, identity, and shared services. Its manufacturing site handles production, calibration,
acceptance testing, and local IT. The modeled organization has 44 staff, 12 automation
workload accounts, and 85 systems, including network infrastructure.

Collection runs from **2026-11-10 11:00 UTC to 2026-11-12 11:00 UTC**. That is 06:00 Tuesday
through 06:00 Thursday local time in America/New_York (EST, UTC−05:00). Logs use UTC. A
one-hour simulation warmup precedes collection.

HQ is staffed 09:00–17:00 local (14:00–22:00 UTC), and the represented manufacturing shift is
07:00–16:00 local (12:00–21:00 UTC). Release staging and log forwarding can continue outside
staffed hours. Manufacturing retrieves approved builds from the HQ registry and forwards logs
to the HQ collector.

## Representative staff

| Account | Job | Workstation | Site |
| --- | --- | --- | --- |
| amara.okafor | Mechanical engineer | HQ-HW-01 | HQ |
| argus.blake | IT and security manager | ARGUS-WS01 | HQ |
| cassandra.hale | Security analyst | CASSANDRA-WS01 | HQ |
| chloe.martin | OT systems administrator | MFG-IT-01 | Manufacturing |
| felix.hart | Engineering configuration specialist | HQ-HW-05 | HQ |
| keira.adams | Field service engineer | HQ-FIELD-01 | HQ |
| leo.fischer | Functional safety engineer | HQ-QA-01 | HQ |
| noah.evans | System verification engineer | MFG-QA-01 | Manufacturing |
| tara.singh | Calibration and quality engineer | MFG-QA-02 | Manufacturing |

The IT team has separate named administrative identities. For example, adm-chloe.martin is
associated with Chloe Martin's manufacturing support role. Ordinary staff use their named
departmental accounts.

## Network and services

| Segment | Purpose |
| --- | --- |
| hq-engineering | Software, hardware, and engineering configuration workstations |
| hq-prototype | Prototype lab workstations and robot systems |
| hq-shared-services | Identity, file shares, registry, and other engineering services |
| hq-dmz | Public customer-support portal |
| hq-management | HQ infrastructure administration |
| mfg-production | Manufacturing assembly and programming |
| mfg-quality | Calibration and acceptance testing |
| mfg-local-services | Manufacturing file, release staging, and production services |
| mfg-management | Plant IT workstation, jump server, and local log collector |

Each site routes its own subnets. A private WAN joins the sites through their concentrators.
Both sites use the HQ firewall for Internet egress. The HQ firewall provides NAT, including the
public HTTPS address of the customer-support portal. The manufacturing guest firewall serves the
guest subnet.

HQ-FS-01 serves Engineering, Hardware, Business, and Approved shares. MFG-FS-01 serves the
Manufacturing share, including procedures and acceptance records. MFG-JUMP-01 supports
administrative sessions, and MFG-LOG-01 forwards to HQ-LOG-01. Microsoft 365 mail is external
SaaS in the organization model.

## Collection

- Windows Security and Sysmon cover modeled Windows hosts. eCAR supplies endpoint process,
  session, flow, and file observations where those events exist.
- The HQ edge TAP sees traffic between the core and Internet firewall. The HQ WAN TAP is on
  the LAN side of its concentrator. The private circuit itself has no TAP.
- The manufacturing local-services uplink records connections and visible SMB share and file
  activity. Most other internal manufacturing uplinks record connections only. The HQ
  engineering and prototype uplinks have full Zeek sensors.
- The DMZ switch SPAN can see eligible same-subnet traffic. Routed uplink TAPs generally miss
  same-subnet traffic. The HQ and manufacturing guest firewalls emit ASA records.
- Zeek records observable TLS metadata and connection sizes. TLS conceals application
  contents. Zeek SMB file and share records depend on a visible, unencrypted SMB session.
  Connection-only sensor observations supply network metadata.
