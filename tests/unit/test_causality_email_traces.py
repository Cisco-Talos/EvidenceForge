# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: MIT

"""Email evidence selection in the causality scorer."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest

from evidenceforge.evaluation.parsers import ParsedRecord
from evidenceforge.evaluation.pillars.causality import CausalityScorer
from evidenceforge.evaluation.storyline import ResolvedEvent

_TIME = datetime(2026, 1, 1, 12, tzinfo=UTC)
_READER_IP = "192.0.2.10"
_SERVER_IP = "192.0.2.20"


class _UnrelatedRecords(tuple[ParsedRecord, ...]):
    def __iter__(self) -> Iterator[ParsedRecord]:
        pytest.fail("The email trace search iterated an unrelated log source")


def test_email_message_skips_unrelated_sources_and_preserves_ordered_traces() -> None:
    event = ResolvedEvent(
        index=0,
        time=_TIME,
        actor="reader",
        system="workstation",
        system_ip=_READER_IP,
        activity="Send email",
        details={"sender": "reader@example.com", "to": ["target@example.com"]},
        event_types=["email_message"],
        storyline_id="message",
    )
    scorer = CausalityScorer()
    scorer._email_gt = {"message": {"message_id": "msg-1", "smtp_uids": ["exact-uid"]}}
    connection = ParsedRecord(
        source_format="zeek_conn",
        raw="connection",
        fields={"uid": "exact-uid"},
        timestamp=_TIME - timedelta(hours=1),
    )
    artifact = ParsedRecord(
        source_format="email_artifacts", raw="artifact", fields={"message_id": "msg-1"}
    )
    smtp = ParsedRecord(
        source_format="zeek_smtp",
        raw="smtp",
        fields={"mailfrom": "reader@example.com", "to": ["target@example.com"]},
        timestamp=_TIME,
    )
    tls = ParsedRecord(source_format="zeek_ssl", raw="tls", fields={"uid": "exact-uid"})
    unrelated = ParsedRecord(source_format="proxy_access", raw="proxy", timestamp=_TIME)
    records: dict[str, tuple[ParsedRecord, ...]] = {
        "zeek_conn": (connection, connection),
        "proxy_access": (unrelated,),
        "email_artifacts": (artifact,),
        "zeek_smtp": (smtp, smtp.model_copy(update={"timestamp": None})),
        "zeek_ssl": (tls,),
    }
    expected = [connection, artifact, smtp, tls]
    assert scorer._search_for_email_event(event, "email_message", records) == expected
    records["proxy_access"] = _UnrelatedRecords((unrelated,))
    assert scorer._search_for_email_event(event, "email_message", records) == expected


def test_email_read_skips_unrelated_sources_and_preserves_ordered_traces() -> None:
    event = ResolvedEvent(
        index=0,
        time=_TIME,
        actor="reader",
        system="workstation",
        system_ip=_READER_IP,
        activity="Read email",
        details={"server": "mail", "protocol": "owa"},
        event_types=["email_read"],
        storyline_id="read",
    )
    scorer = CausalityScorer()
    scorer._email_gt = {"read": {"smtp_uids": ["exact-uid"]}}
    scorer._email_server_hosts = {"mail": "mail.example.com"}
    scorer._email_server_ips = {"mail": _SERVER_IP}
    tls = ParsedRecord(
        source_format="zeek_ssl",
        raw="tls",
        fields={
            "uid": "exact-uid",
            "id.orig_h": _READER_IP,
            "id.resp_h": _SERVER_IP,
            "id.resp_p": 443,
        },
        timestamp=_TIME + timedelta(hours=1),
    )
    connection = ParsedRecord(
        source_format="zeek_conn",
        raw="connection",
        fields={
            "id.orig_h": _READER_IP,
            "id.resp_h": _SERVER_IP,
            "id.resp_p": 443,
            "service": "ssl",
        },
        timestamp=_TIME,
    )
    proxy = ParsedRecord(
        source_format="proxy_access",
        raw="proxy",
        fields={"client_ip": _READER_IP, "host": "mail.example.com"},
        timestamp=_TIME,
    )
    unrelated = ParsedRecord(source_format="zeek_smtp", raw="smtp", timestamp=_TIME)
    records: dict[str, tuple[ParsedRecord, ...]] = {
        "zeek_smtp": (unrelated,),
        "zeek_ssl": (tls,),
        "zeek_conn": (connection,),
        "proxy_access": (proxy,),
    }
    expected = [tls, connection, proxy]
    assert scorer._search_for_email_event(event, "email_read", records) == expected
    records["zeek_smtp"] = _UnrelatedRecords((unrelated,))
    assert scorer._search_for_email_event(event, "email_read", records) == expected
