"""Compare materialized mail with its attachment manifest, regardless of mail origin."""

from __future__ import annotations

import hashlib
from email import policy
from email.errors import MessageError
from email.parser import BytesParser
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from evidenceforge.models.exceptions import PathSafetyError
from evidenceforge.utils.paths import open_regular_file_beneath, sanitize_path_component

if TYPE_CHECKING:
    from evidenceforge.evaluation.parsers import ParsedRecord

_MAX_MESSAGE_BYTES = 256 * 1024


def check_email_artifact_attachments(
    bundle_root: Path, record: ParsedRecord
) -> Literal["matched", "mismatch", "unavailable"]:
    """Verify the expected MIME parts for a parsed attachment manifest record."""

    fields = record.fields
    filename = fields.get("eml_path", "")
    if sanitize_path_component(filename) != filename or not filename.endswith(".eml"):
        return "mismatch"
    reference = Path("artifacts", "email", filename)
    try:
        if not (bundle_root / reference).is_file():
            return "mismatch"
        with open_regular_file_beneath(bundle_root, reference, label="email artifact") as stream:
            raw = stream.read(_MAX_MESSAGE_BYTES + 1)
        if len(raw) > _MAX_MESSAGE_BYTES:
            return "unavailable"
        message = BytesParser(policy=policy.default).parsebytes(raw)
        if not fields.get("message_id") or message["Message-ID"] != fields["message_id"]:
            return "mismatch"
        if parent := fields.get("in_reply_to"):
            if (
                message.get_all("In-Reply-To") != [parent]
                or parent not in str(message.get("References", "")).split()
            ):
                return "mismatch"
        parts = list(message.iter_attachments())
        for expected in fields.get("attachment_digests", []):
            index = expected["part_index"]
            if index >= len(parts):
                return "mismatch"
            part = parts[index]
            data = part.get_payload(decode=True)
            if (
                part.get_filename() != expected["filename"]
                or part.get_content_type() != expected["media_type"]
                or not isinstance(data, bytes)
                or hashlib.sha256(data).hexdigest() != expected["sha256"]
            ):
                return "mismatch"
    except (OSError, ValueError, MessageError, PathSafetyError, RecursionError):
        return "mismatch"
    return "matched"
