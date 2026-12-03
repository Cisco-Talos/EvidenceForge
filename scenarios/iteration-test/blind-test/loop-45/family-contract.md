# Windows Security 4624 version 2 field order

The loop 44 detection reviewer and the rendered census independently
found the same field-order defect in all 878 successful logon records.
The bundled Windows Security template places `LogonGuid` immediately
after `LogonType`. Microsoft's Version 2 XML places it after
`WorkstationName` and before `TransmittedServices`.
[Microsoft Event 4624 Version 2](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) ·
[Loop 44 report](../loop-44/REPORT.md) · [Baseline census](windows-4624-field-order-baseline.json)

The template owns the ordered XML fields for all Event 4624 render
paths. Move the field in that shared template while keeping its value
and the ordered neighboring fields. The rendered regression checks the
entire affected six-field sequence and the complete bundle census will
cover the actual native records by version.
