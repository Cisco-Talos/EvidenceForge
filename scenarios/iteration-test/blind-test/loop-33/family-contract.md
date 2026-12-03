# Windows credential validation audit outcome

The NTLM validation bundle owns the result of a credential validation. It
currently sets the status code and inherits `AuthContext.result`'s success
default. The Windows Security projection also inherits the template's success
keyword. All four failed 4776 records in loop 31 carry that keyword.

The shared canonical request and occurrence builder will classify zero as
success and nonzero as failure, including equivalent padded hexadecimal
status values. The 4776 projection will consume that result for the System
keyword and retain the modeled NTSTATUS as the event's Status field.

The shared builder handles direct generation, remote logon validation and
the failure-noise bundle. The focused controls will exercise successful and
failed canonical validation and the native XML header alongside the payload.
The existing raw source-row path accepts an explicitly authored header.

[Microsoft's event 4776 specification and failure XML](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4776)
