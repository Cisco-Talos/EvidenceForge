# Instructor guide

An external actor impersonates a supplier to collect records that explain how Talus produces
consistent actuator performance. The theft succeeded. Talus's evidence establishes the entry,
identity misuse, collection, and transfer. The external actor's affiliation is an instructor
premise.

Give analysts CASE.md, ENVIRONMENT.md, the generated traces, and case/records. Reserve this guide
and the generator's ground truth until grading. The supplier message has an inert document
attachment. The support and identity records are authored case evidence from systems outside
the generated source set.

| Time (UTC) | Event | Evidence to check |
| --- | --- | --- |
| Nov 10 14:08 | Supplier inquiry | HQ DMZ and ASA traffic to the portal; support ticket SR-41028 identifies the inquiry. |
| Nov 10 14:18 | Supplier email | The message links to the ticket by sender and reference VM-204. |
| Nov 10 14:34 | First unauthorized workstation activity | The attachment name in the document application's command line and the child process on HQ-HW-05. |
| Nov 10 from 14:43 | Recurring HQ connections | The first observed contact to syncdesk.example follows the workstation activity. Use DNS, TLS, connection, and endpoint timestamps as available. |
| Nov 10 16:41 | Approved administrative support | CHG-2401 explains the presence of the named manufacturing admin on the workstation. |
| Nov 10 17:16–17:18 | Privileged identity reviewed and LSASS accessed | The identity review names the account. Sysmon ProcessAccess supports suspicion of credential access. |
| Nov 11 20:08 | Factory access | MFG-JUMP-01 records the admin session. Its source is HQ-HW-05; the WAN handoff corroborates the session's transport. |
| Nov 11 20:18–20:32 | Records collected | Join Zeek SMB file and mapping records to their connections on each sensor. Correlate the named account through Windows server auditing and the copies through host file evidence. |
| Nov 11 20:45 | Archived locally | The staging files and archive process/output connect the four records to one local path. |
| Nov 12 00:24–00:30 | Evening session and disclosure | Correlate the factory host and process with the archive path, WAN and edge connection evidence, and the HQ firewall translation. |

The exact set is:

- HQ Engineering · Actuator Prototype Validation.pdf
- HQ Engineering · Actuator Cycle Response.csv
- Manufacturing · Actuator Calibration Work Instruction.pdf
- Manufacturing · Actuator Pilot Acceptance Results.xlsx

Leo Fischer's Day 2 acceptance workbook read is expected cross-site work. Its account, host,
timing, and lack of a corresponding staging/upload chain separate it from the theft. Routine
release sync and log forwarding give additional WAN comparisons.

The investigation's required identity finding is unauthorized use of adm-chloe.martin from
Felix's workstation. LSASS ProcessAccess alone does not identify extracted credential material
or distinguish an authentication replay from other misuse. TLS leaves the upload's HTTP
response and file contents opaque to Zeek. The file list must come from SMB and host evidence,
and the archive-to-upload link must come from the originating host and the corresponding flow.

## Verification before inclusion as a bundled example

- Generate the full 48-hour draft and confirm the requested host logs and both SMB observation
  points are present.
- Recover all four and only those four files by tracing each SMB record to the factory staging
  directory and the archive used by the evening transfer. Check that Zeek and host records do
  not imply the approved quality review belongs to the package.
- Confirm the cross-site address tuples, the target Windows logon identity, and the
  authorized route through the HQ egress. Check the upload direction and magnitude against
  ordinary traffic from the transmitting host.
- Work backward from the firewall alert to the ticket and message without consulting
  authored YAML or ground truth. Qualify source coverage for the first workstation process,
  the account pivot, and the archive references.
- Rebuild these checks against the packaged example before shipping.
