# Windows Security 4769 native account name

All 2,001 Windows Security Event 4769 Version 0 records in the prior
bundle use bare account names. Microsoft documents the implicit UPN
form, built from the account's SAM name and its Active Directory
domain, and shows the same field on both human and machine accounts.
The July assessment selected a bare name and the current emitter
still strips realms explicitly. The native XML evidence corrects that
earlier conclusion. [Microsoft Event 4769](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769) ·
[Baseline census](windows-4769-principal-baseline.json)

Render the implicit UPN from the existing canonical account and realm
at the Windows Security source boundary. Preserve machine suffixes and
missing-value sentinels, as well as an existing qualified name when the
separate realm is unavailable. The evaluator's account grouping maps
both legacy bare names and native qualified names to the same existing
SAM pivot. The raw parsed field retains the native value. Verify both
name shapes, the affected XML field, and the independent TGT/TGS joins.
