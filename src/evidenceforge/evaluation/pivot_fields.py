"""Native fields that can establish a storyline pivot in parsed evidence."""

from collections.abc import Iterable, Mapping, MutableMapping
from dataclasses import dataclass

# A key records the storyline step, source host, format, field, and expected value.
# Its value says whether an independently parsed record for that requirement had it.
type PivotFields = MutableMapping[tuple[str, str, str, str, str], bool]

FIELD_NAMESPACES = {
    "TargetUserName": "user",
    "SubjectUserName": "user",
    "User": "user",
    "principal": "user",
    "username": "user",
    "mailfrom": "user",
    "sender": "user",
    "mailbox": "user",
    "to": "user",
    "cc": "user",
    "bcc": "user",
    "Computer": "host",
    "hostname": "host",
    "host": "host",
    "server_name": "host",
    "TargetServerName": "host",
    "TargetInfo": "host",
    "IpAddress": "ip",
    "SourceAddress": "ip",
    "SourceIp": "ip",
    "DestAddress": "ip",
    "DestinationIp": "ip",
    "id.orig_h": "ip",
    "id.resp_h": "ip",
    "src_ip": "ip",
    "dst_ip": "ip",
    "client_ip": "ip",
    "client_addr": "ip",
    "assigned_addr": "ip",
    "mapped_src_ip": "ip",
    "mapped_dst_ip": "ip",
    "query": "domain",
    "QueryName": "domain",
    "answers": "answer",
    "url": "url",
    "uri": "url",
    "artifact_id": "artifact",
    "message_id": "artifact",
    "uid": "artifact",
    "sha256": "file",
    "file_path": "file",
    "TargetFilename": "file",
    "image_path": "process",
    "NewProcessName": "process",
    "Image": "process",
    "ProcessName": "process",
}


@dataclass(frozen=True, slots=True)
class ProcessAccountPivot:
    """A process-creation record and the native account field it promises."""

    selector: Mapping[str, object]
    field: str

    def applies_to(self, fields: Mapping[str, object]) -> bool:
        return all(fields.get(name) == value for name, value in self.selector.items())

    def account(self, fields: Mapping[str, object]) -> object:
        """Read the account under which this particular new process is running."""
        if not self.applies_to(fields):
            return None
        if self.selector.get("EventID") != 4688:
            return fields.get(self.field)
        # 4688 identifies the new token in Target Subject when it differs from
        # the creator's token. A broken target block cannot prove creator reuse.
        target = fields.get("TargetUserName")
        if target not in (None, "", "-"):
            return _windows_account(fields, "Target")
        if fields.get("TargetUserSid") not in (None, "", "-", "S-1-0-0") or fields.get(
            "TargetLogonId"
        ) not in (None, "", "-", "0x0", "0", 0):
            return None
        return _windows_account(fields, "Subject")

    def witnessed(self, records: Iterable[Mapping[str, object]], expected: str) -> bool:
        """Match an account on a bound record, retaining any known domain qualifier."""
        for fields in records:
            actual = self.account(fields)
            if not isinstance(actual, str) or actual in {"", "-"}:
                continue
            if "\\" not in expected:
                actual = actual.rsplit("\\", 1)[-1]
            if actual.casefold() == expected.casefold():
                return True
        return False


def _windows_account(fields: Mapping[str, object], role: str) -> object:
    name = fields.get(role + "UserName")
    domain = fields.get(role + "DomainName")
    if (
        isinstance(name, str)
        and name not in {"", "-"}
        and domain
        and domain != "-"
        and "\\" not in name
    ):
        return f"{domain}\\{name}"
    return name


_SECURITY_PROCESS_ACCOUNT = "TargetUserName (SubjectUserName for inherited token)"
PROCESS_ACCOUNT_PIVOTS = {
    "windows_event_security": ProcessAccountPivot({"EventID": 4688}, _SECURITY_PROCESS_ACCOUNT),
    "windows_event_sysmon": ProcessAccountPivot({"EventID": 1}, "User"),
    "ecar": ProcessAccountPivot({"object": "PROCESS", "action": "CREATE"}, "principal"),
}


def pivot_namespace(fmt: str, field: str) -> str | None:
    """Resolve source-specific field meanings before considering common native names."""
    if fmt == "windows_event_security" and field == _SECURITY_PROCESS_ACCOUNT:
        return "user"
    if fmt == "web_access" and field in {"url", "path"}:
        return "url" if field == "path" else None
    if field == "msg_id" and fmt == "zeek_smtp":
        return "artifact"
    return FIELD_NAMESPACES.get(field)
