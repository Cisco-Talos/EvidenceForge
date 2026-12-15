"""Journal reconciliation, DNS selection, and exact incremental recovery contracts."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from evidenceforge.events.base import OccurrenceBuilder
from evidenceforge.events.contexts import DnsContext, EmailContext, NatContext, SmtpContext
from evidenceforge.events.contracts import OccurrenceRole
from evidenceforge.events.dispatcher import EventDispatcher
from evidenceforge.events.identity import EventIdentityPlan
from evidenceforge.generation.actions.base import ActionAnchor
from evidenceforge.generation.checkpoints.sqlite_spool import SQLiteSpoolParticipant
from evidenceforge.generation.ground_truth_ledger import GroundTruthLedger
from evidenceforge.generation.intent_ledger import AuthoredIntentLedger, IntentExecutionLedger
from evidenceforge.generation.state_manager import StateManager
from evidenceforge.models.exceptions import StateError
from tests.integration.test_ground_truth_reconciliation import _download, _scenario
from tests.network_factories import network_plan
from tests.unit.test_dispatcher import _planned_process, _process_start_builder


def _journal(root: Path) -> tuple[GroundTruthLedger, EventDispatcher, str]:
    authored = AuthoredIntentLedger.from_scenario(_scenario(root, [_download()]))
    execution = IntentExecutionLedger(authored)
    journal = GroundTruthLedger(authored)
    execution.ground_truth = journal
    dispatcher = EventDispatcher(StateManager(), {}, intent_execution_ledger=execution)
    intent_id = authored.intents[0].intent_id
    dispatcher.authored_intent_id = intent_id
    return journal, dispatcher, intent_id


def test_transport_inherits_its_action_but_not_the_browsers_previous_request(
    tmp_path: Path,
) -> None:
    journal, dispatcher, intent_id = _journal(tmp_path)
    try:
        plan = _planned_process(dispatcher.state_manager)
        browser = _process_start_builder(plan)
        dispatcher.dispatch_builder(browser)
        for index, (action, explicit) in enumerate(
            [("request", True), ("request", False), ("independent", False)]
        ):
            dispatcher.authored_intent_id = intent_id if explicit else None
            transport = network_plan(
                src_ip="10.0.10.10",
                src_port=50000 + index,
                dst_ip="192.0.2.80",
                dst_port=80,
                protocol="tcp",
                service="http",
                zeek_uid=f"Crequest{index}",
                source_visible_start_time=browser.timestamp + timedelta(seconds=index + 1),
            )
            anchor = ActionAnchor(family="http", stable_id=action, source="test")
            dispatcher.dispatch_builder(
                OccurrenceBuilder(
                    timestamp=transport.started_at,
                    event_type="connection",
                    src_host=browser.src_host,
                    process=browser.process,
                    identity_plan=EventIdentityPlan(actor=plan.identity),
                    network=transport,
                    occurrence_key=anchor.occurrence_key(OccurrenceRole.PRIMARY, str(index)),
                )
            )
        assert [
            row.facts["network"]["zeek_uid"] for row in journal.rows() if row.facts.get("network")
        ] == ["Crequest0", "Crequest1"]
        assert journal.background_counts() == {"connection": 1}
    finally:
        journal.close()


def test_reused_proxy_request_keeps_one_setup_and_two_request_clocks(tmp_path: Path) -> None:
    from evidenceforge.evaluation.ground_truth_agreement import _proxy_time_matches
    from evidenceforge.events.evidence_projection import native_requirements
    from evidenceforge.generation.actions.proxy_phase_planner import ProxyPhasePlanner
    from tests.unit.test_proxy_transaction_contract import _proxy_context, _request

    journal, dispatcher, _ = _journal(tmp_path)
    try:
        request = replace(_request(), dst_port=443)
        proxy = replace(_proxy_context(), url="https://example.com/visit", tunnel_status_code=200)
        planner = ProxyPhasePlanner()
        first = planner.plan(request, proxy, request.time)
        assert first.tunnel_request_at
        later = planner.plan_reused(request, proxy, first.request_at + timedelta(seconds=17))
        transport = network_plan(
            src_ip=proxy.client_ip,
            src_port=53000,
            dst_ip="10.0.3.10",
            dst_port=8080,
            protocol="tcp",
            service="http",
            zeek_uid="Cphysical",
            source_visible_start_time=first.client_connect_at,
        )
        for phase in [first, later]:
            dispatcher.dispatch_builder(
                OccurrenceBuilder(
                    timestamp=phase.request_at,
                    event_type="connection",
                    network=transport,
                    proxy=replace(proxy, transaction=phase),
                )
            )
        initial, reused = [row for row in journal.rows() if row.facts.get("proxy")]
        opening = initial.facts["proxy"]
        child = reused.facts["proxy"]
        assert (
            opening["access_phase"] == "setup_and_request"
            and child["access_phase"] == "reused_request"
        )
        assert opening["tunnel_id"] == child["tunnel_id"] and opening["tunnel_id"]
        assert child["request_at"] == later.request_at.isoformat() and "setup_at" not in child
        targets = [
            [
                entry.selector
                for entry in native_requirements("proxy_access", row.kind, row.facts, {}, "proxy")
            ]
            for row in (initial, reused)
        ]
        assert [[entry["method"] for entry in target] for target in targets] == [
            ["CONNECT", proxy.method],
            [proxy.method],
        ]
        assert all(
            entry["tunnel_id"] == opening["tunnel_id"] for target in targets for entry in target
        )
        assert _proxy_time_matches(
            first.tunnel_request_at.replace(microsecond=0),
            later.request_at,
            reused.facts,
            targets[0][0],
            "default",
        )
    finally:
        journal.close()


@pytest.mark.parametrize("shared_action", [False, True])
@pytest.mark.parametrize("restore_ownership", [False, True])
def test_mail_ownership_retains_late_hops_without_borrowing_unrelated_messages(
    tmp_path: Path, shared_action: bool, restore_ownership: bool
) -> None:
    journal, dispatcher, intent_id = _journal(tmp_path)
    try:
        process_plan = _planned_process(dispatcher.state_manager)
        start = _process_start_builder(process_plan)
        dispatcher.dispatch_builder(start)
        message = EmailContext(
            message_id="<authored@example.net>",
            artifact_id="authored-message",
            envelope_from="sender@example.net",
            header_from="sender@example.net",
            to=["alice@example.org"],
            expanded_rcptto=["alice@example.org"],
            storyline_id="action",
        )
        for index, (context, explicit) in enumerate(
            [
                (message, True),
                (replace(message, storyline_id=""), False),
                (
                    replace(
                        message,
                        message_id="<background@example.net>",
                        artifact_id="background-message",
                        storyline_id="",
                    ),
                    False,
                ),
                (
                    replace(message, message_id="<explicit@example.net>", storyline_id=""),
                    True,
                ),
            ]
        ):
            dispatcher.authored_intent_id = intent_id if explicit else None
            transport = network_plan(
                src_ip="10.0.10.10",
                src_port=53000 + index,
                dst_ip="10.0.20.10",
                dst_port=25,
                protocol="tcp",
                service="smtp",
                zeek_uid=f"Cmessage{index}",
                source_visible_start_time=start.timestamp + timedelta(seconds=index + 1),
            )
            anchor = ActionAnchor(
                family="email", stable_id="shared" if shared_action else str(index), source="test"
            )
            dispatcher.dispatch_builder(
                OccurrenceBuilder(
                    timestamp=transport.started_at,
                    event_type="connection",
                    src_host=start.src_host,
                    process=start.process,
                    identity_plan=EventIdentityPlan(actor=process_plan.identity),
                    network=transport,
                    email=context,
                    occurrence_key=anchor.occurrence_key(OccurrenceRole.PRIMARY, str(index)),
                )
            )
            if index == 0 and restore_ownership:
                participant = SQLiteSpoolParticipant(
                    owner="ground-truth-occurrences",
                    connection=journal.checkpoint_connection,
                    tables=journal.tables,
                )
                sealed = participant.prepare_checkpoint(0)
                participant.checkpoint_committed(0)
                restored, _, _ = _journal(tmp_path / "restored")
                recovery = SQLiteSpoolParticipant(
                    owner="ground-truth-occurrences",
                    connection=restored.checkpoint_connection,
                    tables=restored.tables,
                    initialize_tracking=False,
                )
                recovery.restore_checkpoint(
                    sealed.head.payload, tuple(item.payload for item in sealed.segments)
                )
                journal.close()
                journal = restored
                dispatcher.intent_execution_ledger.ground_truth = restored
        rows = list(journal.rows())
        messages = [row.facts["email"]["message_id"] for row in rows if row.facts.get("email")]
        assert messages.count(message.message_id) == 2
        assert "<explicit@example.net>" in messages
        assert "<background@example.net>" not in messages
        assert journal.background_counts() == {"connection": 1}
        assert all(row.intent_id == intent_id for row in rows)
    finally:
        journal.close()


def test_dns_keeps_all_answers_and_marks_used_subset_with_cache_reuse(tmp_path: Path) -> None:
    journal, dispatcher, _intent_id = _journal(tmp_path)
    try:
        dns_plan = network_plan(
            src_ip="10.0.10.10",
            src_port=53000,
            protocol="udp",
            dst_ip="9.9.9.9",
            dst_port=53,
            service="dns",
            zeek_uid="CdnsProbe",
            conn_state="SF",
        )
        dispatcher.dispatch_builder(
            OccurrenceBuilder(
                timestamp=dns_plan.started_at,
                event_type="connection",
                network=dns_plan,
                dns=DnsContext(
                    query="download-regression.example.net",
                    answers=["93.184.216.34", "93.184.216.35"],
                    TTLs=[300.0, 300.0],
                ),
            )
        )
        for index in (1, 2):
            plan = network_plan(
                src_ip="10.0.10.10",
                dst_ip="93.184.216.34",
                dst_port=8080,
                src_port=53000 + index,
                protocol="tcp",
                zeek_uid=f"Cconnection{index}",
                source_visible_start_time=dns_plan.started_at + timedelta(seconds=index),
            )
            plan = replace(plan, hostname="download-regression.example.net")
            journal.note_dns_resolution(
                client=plan.src_ip,
                domain=plan.hostname,
                selected_ip=plan.dst_ip,
                at=plan.started_at,
                resolver="9.9.9.9",
                cached=index == 2,
            )
            dispatcher.dispatch_builder(
                OccurrenceBuilder(timestamp=plan.started_at, event_type="connection", network=plan)
            )
        extra = network_plan(
            src_ip="10.0.10.10",
            src_port=53003,
            protocol="tcp",
            dst_ip="93.184.216.34",
            dst_port=8080,
            zeek_uid="Cstatic",
            source_visible_start_time=dns_plan.started_at + timedelta(seconds=3),
        )
        extra = replace(extra, hostname="download-regression.example.net")
        dispatcher.dispatch_builder(
            OccurrenceBuilder(timestamp=extra.started_at, event_type="connection", network=extra)
        )
        rows = list(journal.rows())
        dns = next(row for row in rows if row.facts.get("dns"))
        answers = next(item for item in dns.relationships if item.kind == "dns_answer_set")
        assert answers.facts == {
            "answers": ["93.184.216.34", "93.184.216.35"],
            "used_answer_ips": ["93.184.216.34"],
        }
        uses = [
            relation
            for row in rows
            for relation in row.relationships
            if relation.kind == "dns_answer_use"
        ]
        assert len(uses) == 2
        assert {item.facts["resolution_mode"] for item in uses} == {"lookup", "cache_hit"}
        assert all(item.facts["occurrence_id"] == dns.occurrence_id for item in uses)
    finally:
        journal.close()


def test_dns_transport_reuse_keeps_first_binding_after_legacy_checkpoint(tmp_path: Path) -> None:
    source, dispatcher, _ = _journal(tmp_path)
    restored, restored_dispatcher, _ = _journal(tmp_path / "restored")
    try:
        connection = source.checkpoint_connection()
        # Write the actual pre-index schema and row deltas with the old checkpoint format.
        connection.execute("DROP INDEX IF EXISTS _eforge_checkpoint_resolution_transport")
        participant = SQLiteSpoolParticipant(
            owner="ground-truth-occurrences",
            connection=source.checkpoint_connection,
            tables=source.tables,
        )
        plan = replace(
            network_plan(
                src_ip="10.0.10.10",
                src_port=53001,
                dst_ip="93.184.216.34",
                dst_port=8080,
                protocol="tcp",
                zeek_uid="CretainedTransport",
            ),
            hostname="transport-reuse.example.net",
        )
        for index in range(2):
            at = plan.started_at + timedelta(seconds=index)
            dns_plan = network_plan(
                src_ip=plan.src_ip,
                src_port=53002 + index,
                dst_ip="9.9.9.9",
                dst_port=53,
                protocol="udp",
                service="dns",
                zeek_uid=f"CdnsTransport{index}",
                source_visible_start_time=at,
            )
            dispatcher.dispatch_builder(
                OccurrenceBuilder(
                    timestamp=at,
                    event_type="connection",
                    network=dns_plan,
                    dns=DnsContext(query=plan.hostname, answers=[plan.dst_ip], TTLs=[300.0]),
                )
            )
            source.note_dns_resolution(
                client=plan.src_ip,
                domain=plan.hostname,
                selected_ip=plan.dst_ip,
                at=at,
                resolver=dns_plan.dst_ip,
                cached=False,
            )
            anchor = ActionAnchor(family="http", stable_id=str(index), source="test")
            dispatcher.dispatch_builder(
                OccurrenceBuilder(
                    timestamp=at,
                    event_type="connection",
                    network=replace(plan, application_layer_only=index > 0),
                    occurrence_key=anchor.occurrence_key(OccurrenceRole.PRIMARY, str(index)),
                )
            )
        first, second = connection.execute(
            "SELECT resolution FROM resolution_uses ORDER BY rowid"
        ).fetchall()
        assert first != second

        sealed = participant.prepare_checkpoint(0)
        participant.checkpoint_committed(0)
        recovery = SQLiteSpoolParticipant(
            owner="ground-truth-occurrences",
            connection=restored.checkpoint_connection,
            tables=restored.tables,
            initialize_tracking=False,
        )
        recovery.restore_checkpoint(
            sealed.head.payload, tuple(item.payload for item in sealed.segments)
        )
        assert restored.checkpoint_connection().execute(
            "SELECT 1 FROM sqlite_schema WHERE name=? AND type='index'",
            ("_eforge_checkpoint_resolution_transport",),
        ).fetchone() == (1,)

        anchor = ActionAnchor(family="http", stable_id="later", source="test")
        for current in (dispatcher, restored_dispatcher):
            current.dispatch_builder(
                OccurrenceBuilder(
                    timestamp=plan.started_at + timedelta(seconds=2),
                    event_type="connection",
                    network=replace(plan, application_layer_only=True),
                    occurrence_key=anchor.occurrence_key(OccurrenceRole.PRIMARY, "later"),
                )
            )
        for journal in (source, restored):
            assert journal.checkpoint_connection().execute(
                "SELECT resolution FROM resolution_uses WHERE mode='existing_transport'"
            ).fetchall() == [first]
        source.export(tmp_path / "control")
        restored.export(tmp_path / "resumed")
        assert (tmp_path / "control/GROUND_TRUTH_EVENTS.jsonl").read_bytes() == (
            tmp_path / "resumed/GROUND_TRUTH_EVENTS.jsonl"
        ).read_bytes()
    finally:
        source.close()
        restored.close()


def test_nat_preserves_public_destination_and_translated_tuple(tmp_path: Path) -> None:
    journal, dispatcher, _intent_id = _journal(tmp_path)
    try:
        plan = network_plan(
            src_ip="198.51.100.10",
            src_port=53000,
            dst_ip="10.0.20.10",
            dst_port=8080,
            protocol="tcp",
            zeek_uid="Cnat",
        )
        dispatcher.dispatch_builder(
            OccurrenceBuilder(
                timestamp=plan.started_at,
                event_type="connection",
                network=plan,
                nat=NatContext(
                    nat_type="static",
                    mapped_src_ip=plan.src_ip,
                    mapped_src_port=plan.src_port,
                    mapped_dst_ip=plan.dst_ip,
                    mapped_dst_port=plan.dst_port,
                    pre_nat_dst_ip="198.51.100.20",
                    pre_nat_dst_port=80,
                ),
            )
        )
        row = next(journal.rows())
        translation = next(item for item in row.relationships if item.kind == "address_translation")
        assert translation.facts["original"]["dst_ip"] == "198.51.100.20"
        assert translation.facts["original"]["dst_port"] == 80
        assert translation.facts["translated"]["dst_ip"] == "10.0.20.10"
        assert translation.facts["translated"]["dst_port"] == 8080
    finally:
        journal.close()


@pytest.mark.parametrize(
    "action,outcome,reply,result",
    [
        ("deliver", "delivered", "250 OK", "completed"),
        ("reject", "rejected", "550 Rejected", "prevented"),
        ("strip_attachment", "delivered", "250 OK", "partial"),
        ("deliver", "bounced", "550 No such recipient", "failed"),
    ],
)
def test_recipient_candidates_remain_distinct_from_actual_delivery_attempts(
    tmp_path: Path,
    action: str,
    outcome: str,
    reply: str,
    result: str,
) -> None:
    journal, dispatcher, _intent_id = _journal(tmp_path)
    try:
        plan = network_plan(
            src_ip="10.0.10.10",
            src_port=53000,
            dst_ip="10.0.20.10",
            dst_port=25,
            protocol="tcp",
            service="smtp",
            zeek_uid="Cmail",
        )
        dispatcher.dispatch_builder(
            OccurrenceBuilder(
                timestamp=plan.started_at,
                event_type="connection",
                network=plan,
                email=EmailContext(
                    message_id="<recipient-test@example.net>",
                    artifact_id="mail-test",
                    envelope_from="sender@example.net",
                    header_from="sender@example.net",
                    to=["group@example.net"],
                    expanded_rcptto=["one@example.net", "two@example.net"],
                    mail_action=action,
                    outcome=outcome,
                ),
                smtp=SmtpContext(
                    helo="sender.example.net",
                    mailfrom="sender@example.net",
                    rcptto=["one@example.net"],
                    date="Mon, 02 Nov 2026 10:00:00 +0000",
                    from_header="sender@example.net",
                    to_header=["group@example.net"],
                    msg_id="<recipient-test@example.net>",
                    subject="Test",
                    last_reply=reply,
                ),
            )
        )
        row = next(journal.rows())
        assert row.outcome.result == result
        delivery = next(item for item in row.relationships if item.kind == "recipient_delivery")
        assert delivery.facts["requested"]["to"] == ["group@example.net"]
        assert delivery.facts["expanded_recipients"] == ["one@example.net", "two@example.net"]
        assert delivery.facts["attempted_recipients"] == ["one@example.net"]
        assert delivery.facts["smtp_reply"] == reply
        assert delivery.facts["message_outcome"] == outcome
    finally:
        journal.close()


@pytest.mark.parametrize(
    "reason", ["no_live_parent_ref", "no_live_source_process", "no_matching_session", "not_emitted"]
)
def test_unexpected_unexecuted_intent_is_retained_and_fails(tmp_path: Path, reason: str) -> None:
    journal, _dispatcher, intent_id = _journal(tmp_path)
    try:
        with pytest.raises(StateError, match="could not execute"):
            journal.finish_intent(intent_id, {"skipped_reason": reason}, "process")
        assert journal.intent_results()[intent_id]["status"] == "not_executed"
        journal.write_failure_diagnostics(tmp_path)
        diagnostic = json.loads((tmp_path / "GROUND_TRUTH_DIAGNOSTICS.json").read_text())
        assert diagnostic["status"] == "failed"
        assert diagnostic["intent_outcomes"][intent_id]["reason"] == reason
        assert not (tmp_path / "GENERATION_MANIFEST.json").exists()
    finally:
        journal.close()


@pytest.mark.parametrize("outcome, expected", [("denied", "prevented"), ("exec_failed", "failed")])
def test_modeled_launch_attempt_does_not_invent_process_creation(
    tmp_path: Path, outcome: str, expected: str
) -> None:
    journal, _dispatcher, intent_id = _journal(tmp_path)
    try:
        plan = network_plan(
            src_ip="10.0.10.10",
            src_port=53000,
            protocol="tcp",
            dst_ip="93.184.216.34",
            dst_port=8080,
            zeek_uid="Cprobe",
        )
        journal.finish_intent(
            intent_id,
            {
                "time": plan.started_at,
                "outcome": outcome,
                "process_name": "/usr/bin/tool",
                "skipped_reason": "execution_denied_before_spawn"
                if outcome == "denied"
                else "exec_failed_caller_preserved",
            },
            "process",
        )
        (row,) = journal.rows()
        assert row.kind == "process_attempt"
        assert row.outcome.result == expected
        assert not row.source_expectations  # No process creation or native notification occurred.
        assert "process" not in row.facts
    finally:
        journal.close()


@pytest.mark.parametrize(
    ("event_type", "reason"),
    [
        ("workstation_lock", "workstation_already_locked"),
        ("adversarial_payload", "not_emitted"),
        ("spillage", "not_emitted"),
    ],
)
def test_legitimate_noop_has_no_fabricated_occurrence(
    tmp_path: Path, event_type: str, reason: str
) -> None:
    journal, _dispatcher, intent_id = _journal(tmp_path)
    try:
        journal.finish_intent(intent_id, {"skipped_reason": reason}, event_type)
        journal.assert_complete()
        assert journal.intent_results()[intent_id]["status"] == "no_op"
        assert list(journal.rows()) == []
    finally:
        journal.close()


def test_source_staging_does_not_publish_canonical_ground_truth(tmp_path: Path) -> None:
    journal, dispatcher, _intent_id = _journal(tmp_path)
    try:
        plan = network_plan(
            src_ip="10.0.10.10",
            src_port=53000,
            protocol="tcp",
            dst_ip="93.184.216.34",
            dst_port=8080,
            zeek_uid="Cstage",
        )
        prepared = dispatcher.prepare_builder(
            OccurrenceBuilder(timestamp=plan.started_at, event_type="connection", network=plan)
        )
        dispatcher._publish_action_cohort_projection(prepared._projection)
        assert list(journal.rows()) == []
        dispatcher.publish_prepared(prepared)
        assert len(list(journal.rows())) == 1
    finally:
        journal.close()


def test_metadata_failure_cannot_be_hidden_by_later_source_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    journal, dispatcher, _intent_id = _journal(tmp_path)
    try:

        def unavailable(*args: object, **kwargs: object) -> None:
            raise OSError("injected journal write failure")

        monkeypatch.setattr(journal, "observe", unavailable)
        plan = network_plan(
            src_ip="10.0.10.10",
            src_port=53000,
            protocol="tcp",
            dst_ip="93.184.216.34",
            dst_port=8080,
            zeek_uid="Cfailure",
        )
        with pytest.raises(OSError, match="injected"):
            dispatcher.dispatch_builder(
                OccurrenceBuilder(timestamp=plan.started_at, event_type="connection", network=plan)
            )
        with pytest.raises(StateError, match="capture failed"):
            journal.assert_complete()
        with pytest.raises(StateError, match="Cannot checkpoint"):
            journal.checkpoint_connection()
    finally:
        journal.close()


def test_occurrence_journal_restores_and_continues_byte_identically(tmp_path: Path) -> None:
    source, dispatcher, _intent_id = _journal(tmp_path)
    restored, restored_dispatcher, _restored_id = _journal(tmp_path)
    try:
        participant = SQLiteSpoolParticipant(
            owner="ground-truth-occurrences",
            connection=source.checkpoint_connection,
            tables=source.tables,
        )
        plan = network_plan(
            src_ip="10.0.10.10",
            src_port=53000,
            protocol="tcp",
            dst_ip="93.184.216.34",
            dst_port=8080,
            zeek_uid="Cprobe",
        )
        dispatcher.dispatch_builder(
            OccurrenceBuilder(timestamp=plan.started_at, event_type="connection", network=plan)
        )
        sealed = participant.prepare_checkpoint(0)
        participant.checkpoint_committed(0)
        recovery = SQLiteSpoolParticipant(
            owner="ground-truth-occurrences",
            connection=restored.checkpoint_connection,
            tables=restored.tables,
            initialize_tracking=False,
        )
        recovery.restore_checkpoint(
            sealed.head.payload, tuple(item.payload for item in sealed.segments)
        )
        for current in (dispatcher, restored_dispatcher):
            later = replace(plan, stable_id=plan.stable_id + "-next", zeek_uid=plan.zeek_uid + "x")
            current.dispatch_builder(
                OccurrenceBuilder(
                    timestamp=later.started_at, event_type="connection", network=later
                )
            )
        source.export(tmp_path / "control")
        restored.export(tmp_path / "resumed")
        assert (tmp_path / "control/GROUND_TRUTH_EVENTS.jsonl").read_bytes() == (
            tmp_path / "resumed/GROUND_TRUTH_EVENTS.jsonl"
        ).read_bytes()
    finally:
        source.close()
        restored.close()


@pytest.mark.parametrize("inspected_https", [False, True])
def test_proxy_prevention_retains_leg_and_connect_semantics(
    tmp_path: Path, inspected_https: bool
) -> None:
    from datetime import UTC, datetime
    from unittest.mock import Mock

    from evidenceforge.events.contexts import HttpContext, ProxyContext
    from evidenceforge.models.scenario import NetworkSensor
    from tests.unit.test_explicit_proxy import _generator

    journal, dispatcher, intent_id = _journal(tmp_path)
    try:
        generator, emitters = _generator(
            [
                NetworkSensor(
                    type="network",
                    name="both-sides",
                    monitoring_segments=["workstations", "dmz"],
                    log_formats=["zeek"],
                )
            ]
        )
        generator.dispatcher.intent_execution_ledger = dispatcher.intent_execution_ledger
        generator.dispatcher.authored_intent_id = intent_id
        generator._build_proxy_context = Mock(
            return_value=ProxyContext(
                client_ip="10.0.1.10",
                method="GET",
                url=("https" if inspected_https else "http") + "://example.com/payload.exe",
                host="example.com",
                status_code=403,
                tunnel_status_code=200 if inspected_https else None,
                sc_bytes=1200,
                cs_bytes=420,
                time_taken=250,
                user_agent="Mozilla/5.0",
                content_type="text/html",
                cache_result="DENIED",
                referrer="-",
                proxy_fqdn="PROXY-01.example.org",
            )
        )
        generator.generate_connection(
            src_ip="10.0.1.10",
            dst_ip="93.184.216.34",
            time=datetime(2024, 1, 15, 10, tzinfo=UTC),
            dst_port=443 if inspected_https else 80,
            service="ssl" if inspected_https else "http",
            source_system=generator._ip_to_system["10.0.1.10"],
            hostname="example.com",
            http=HttpContext(method="GET", host="example.com", uri="/payload.exe", status_code=200),
            preserve_http_outcome=True,
        )
        rows = list(journal.rows())
        denial = next(row for row in rows if row.facts.get("proxy"))
        assert denial.outcome.result == "prevented"
        assert denial.outcome.mechanism == "proxy_policy"
        assert not any(
            row.facts.get("network", {}).get("src_ip") == "10.0.3.10"
            and row.facts.get("network", {}).get("dst_ip") == "93.184.216.34"
            for row in rows
        )
        rendered = emitters["zeek_http"].emit.call_args.args[0].protocol.http
        if inspected_https:
            assert rendered.method == "CONNECT" and rendered.status_code == 200
            assert denial.outcome.stage == "inspected_request"
        else:
            assert rendered.method == "GET" and rendered.status_code == 403
    finally:
        journal.close()
