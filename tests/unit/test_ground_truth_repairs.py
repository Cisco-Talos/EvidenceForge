"""Regression controls for source attribution, transition identity and literal commands."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from evidenceforge.evaluation.engine import EvaluationEngine
from evidenceforge.evaluation.ground_truth_agreement import (
    _email_recipients_match,
    _fields_match,
    _RecordIndex,
)
from evidenceforge.evaluation.parsers import ParsedRecord, get_parser
from evidenceforge.evaluation.process_commands import process_commands_agree
from evidenceforge.events.contexts import NetworkTransactionDraft
from evidenceforge.events.evidence_projection import candidate_formats, native_requirements
from evidenceforge.models.scenario import EmailDistributionGroup, EmailMessageEventSpec
from tests.integration.test_ground_truth_reconciliation import _scenario


@pytest.mark.parametrize("group_address", ["finance@example.org", "alice@example.org"])
def test_email_requested_headers_and_expanded_mailboxes_remain_distinct(group_address: str) -> None:
    group = EmailDistributionGroup(address=group_address, members=["alice@example.org"])
    spec = EmailMessageEventSpec(to=[group_address], bcc=["security@example.org"])
    email = {
        "to": [f"Finance <{group_address}>"],
        "cc": [],
        "bcc": ["security@example.org"],
        "expanded_rcptto": ["alice@example.org", "security@example.org"],
    }
    assert _email_recipients_match(spec, email, [group])
    assert not _email_recipients_match(
        spec, {**email, "expanded_rcptto": ["alice@example.org"]}, [group]
    )
    assert not _email_recipients_match(spec, {**email, "to": ["other@example.org"]}, [group])
    assert not _email_recipients_match(
        spec, {**email, "to": [group_address, "security@example.org"], "bcc": []}, [group]
    )
    if group_address != "alice@example.org":
        assert not _email_recipients_match(spec, email, [])
    else:
        assert _email_recipients_match(spec, email, [])


@pytest.mark.parametrize(
    "fmt,suffix,body",
    [
        ("zsh_history", "zsh_history", ": 1792501200:0;whoami\n"),
        ("bash_history", "bash_history", "#1792501200\nwhoami\n"),
    ],
)
def test_history_owners_survive_format_subdirectories(
    tmp_path: Path, fmt: str, suffix: str, body: str
) -> None:
    scenario = _scenario(tmp_path, [])
    for host in ("CLIENT-01", "OTHER"):
        path = tmp_path / host / fmt / f"alice.{suffix}"
        path.parent.mkdir(parents=True)
        path.write_text(body)
    records, _ = EvaluationEngine(tmp_path, scenario)._parse_all_logs()
    assert {r.source_instance for r in records[fmt]} == {"CLIENT-01", "OTHER"}
    assert {r.source_host for r in records[fmt]} == {"CLIENT-01", "OTHER"}
    assert not any(r.parse_errors for r in records[fmt])


@pytest.mark.parametrize(
    "authored,actual,os_category,expected",
    [
        ('find /tmp -name "*.pdf"', "find /tmp -name '*.pdf'", "macos", True),
        ('find /tmp -name "*.pdf"', "find /tmp -name '*.txt'", "macos", False),
        ('echo "$HOME"', "echo '$HOME'", "linux", False),
        ("echo a | cat", "echo a|cat", "linux", False),
        ("echo a{b,c}", "echo 'a{b,c}'", "linux", False),
        ("FOO=bar command", "'FOO=bar' command", "linux", False),
        ('echo "hello"', "echo 'hello'", "windows", False),
        ("find /tmp -name *.pdf", "find /tmp -name '*.pdf'", "linux", False),
    ],
)
def test_only_literal_posix_argument_equivalence_is_accepted(
    authored: str, actual: str, os_category: str, expected: bool
) -> None:
    assert process_commands_agree(authored, actual, os_category) is expected


@pytest.mark.parametrize("date", ["Oct 20", "Jan 20"])
def test_asa_generated_clock_is_aware_utc(tmp_path: Path, date: str) -> None:
    path = tmp_path / "2026" / "cisco_asa.log"
    path.parent.mkdir()
    path.write_text(
        f"<166>{date} 13:50:22 gateway %ASA-6-302013: Built outbound TCP connection 12 for outside:198.51.100.1/443 (198.51.100.1/443) to inside:10.0.0.1/50000 (10.0.0.1/50000)\n"
    )
    record = next(get_parser("cisco_asa").parse_file(path))
    assert record.timestamp is not None
    assert record.timestamp.hour == 13
    assert record.timestamp.utcoffset() == timedelta(0)


@pytest.mark.parametrize(
    "operation", ["exec", "audit_bind", "privilege_drop", "service_drop", "job_control"]
)
def test_process_contract_identifies_the_exact_operation_and_execution(operation: str) -> None:
    facts = {
        "process": {"pid": 42, "image": "/bin/zsh", "command_line": "zsh"},
        "subject_identity": {"object_id": "process-42"},
        "process_transition": {
            "operation": operation,
            "execution_id": "activation-2",
            "previous_execution_id": "activation-1",
        },
    }
    requirement = native_requirements("ecar", "process_" + operation, facts, {}, "host")[0]
    record = ParsedRecord(
        source_format="ecar", raw="", fields={**requirement.selector, **requirement.required}
    )
    assert requirement.selector["operation"] == operation
    assert requirement.selector["execution_id"] == "activation-2"
    assert _fields_match(record, requirement.selector)
    record.fields["execution_id"] = "activation-3"
    assert not _fields_match(record, requirement.selector)
    record.fields["execution_id"] = "activation-2"
    record.fields["image_path"] = "/wrong/image"
    assert _fields_match(record, requirement.selector)
    assert not _fields_match(record, requirement.required)


@pytest.mark.parametrize(
    "src,dst,overhead", [("10.0.0.1", "10.0.0.2", 28), ("2001:db8::1", "2001:db8::2", 48)]
)
def test_udp_accounting_is_finalized_before_capture(src: str, dst: str, overhead: int) -> None:
    at = datetime(2026, 10, 20, tzinfo=UTC)
    draft = NetworkTransactionDraft(
        src_ip=src,
        dst_ip=dst,
        src_port=50001,
        dst_port=53,
        protocol="udp",
        source_visible_start_time=at,
        orig_bytes=62,
        resp_bytes=50,
        orig_pkts=1,
        resp_pkts=1,
        orig_ip_bytes=114,
        resp_ip_bytes=102,
    )
    plan = draft.finalize_transaction("dns-transaction")
    assert plan.orig_ip_bytes == 62 + overhead
    assert plan.resp_ip_bytes == 50 + overhead
    draft.validate_finalized_transaction()


def test_ssh_logoff_contract_does_not_require_syslog_without_its_context() -> None:
    host = {"hostname": "linux", "os_category": "linux"}
    facts = {"dst_host": host, "auth": {"logon_id": "42"}}
    assert "syslog" not in candidate_formats("logoff", facts)
    assert "syslog" in candidate_formats("logoff", {**facts, "syslog": {"app_name": "sshd"}})


@pytest.mark.parametrize("observation_delay", [0.0, 0.353186])
@pytest.mark.parametrize(
    "phase,policy",
    [
        ("process_fork", "source.ecar_process_create"),
        ("process_create", "source.ecar_process_create"),
        ("process_exec", "source.ecar_dependent_after_process_create"),
        ("process_exec", "source.ecar_process_create"),
        ("process_audit_bind", "source.ecar_process_create"),
        ("process_audit_bind", "source.ecar_dependent_after_process_create"),
        ("process_privilege_drop", "source.ecar_process_create"),
        ("process_privilege_drop", "source.ecar_dependent_after_process_create"),
        ("process_service_drop", "source.ecar_process_create"),
        ("process_service_drop", "source.ecar_dependent_after_process_create"),
        ("process_job_control", "source.ecar_process_create"),
        ("process_job_control", "source.ecar_dependent_after_process_create"),
        ("process_terminate", "source.ecar_process_terminate"),
    ],
)
def test_timing_proof_requires_the_real_predecessor_and_bounded_delay(
    tmp_path: Path, phase: str, policy: str, observation_delay: float
) -> None:
    from evidenceforge.evaluation.source_timing_proof import verify_process_timing
    from evidenceforge.events.ground_truth_occurrence import (
        GroundTruthOccurrence,
        GroundTruthSourceExpectation,
    )

    at = datetime(2026, 10, 20, tzinfo=UTC)
    parent_time = at + timedelta(seconds=3)
    native = parent_time + timedelta(milliseconds=20)
    facts = {
        "process": {"object_id": "child", "execution_id": "child-exec"},
        "actor_process": {"object_id": "parent"},
    }
    row = GroundTruthOccurrence(
        occurrence_id="child-occurrence",
        action_id="action",
        intent_id="intent",
        storyline_id="story",
        section="storyline",
        kind=phase,
        time=at,
        facts=facts,
    )
    proof = {
        "version": 1,
        "phase": phase,
        "object_id": "child",
        "execution_id": "child-exec",
        "canonical_time": at.isoformat(),
        "native_time": native.isoformat(),
        "policy": policy,
        "anchors": [
            {"kind": "parent_create", "identity": "parent", "time": parent_time.isoformat()}
        ],
    }
    exp = GroundTruthSourceExpectation(
        expectation_id="expectation",
        source_instance="ecar:client-01",
        source_host="CLIENT-01",
        family="ecar",
        format="ecar",
        role="host",
        phase=phase,
        expected="present",
        expected_time=native,
        provenance={
            "timing": proof,
            "window": {"source_delay_seconds": observation_delay},
        },
    )
    parent = ParsedRecord(
        source_format="ecar",
        raw="",
        timestamp=parent_time,
        source_instance="CLIENT-01",
        fields={"objectID": "parent", "object": "PROCESS", "action": "CREATE"},
    )
    index = _RecordIndex({"ecar": [parent]}, _scenario(tmp_path, []))
    assert verify_process_timing(row, exp, index, {}) == []
    altered = exp.model_copy(update={"expected_time": native + timedelta(seconds=1)})
    assert "process_timing_identity_disagreement" in verify_process_timing(row, altered, index, {})
    proof = exp.provenance["timing"]
    original_policy = proof["policy"]
    proof["policy"] = "source.ecar_session"
    assert "process_timing_identity_disagreement" in verify_process_timing(row, exp, index, {})
    proof["policy"] = original_policy
    assert "unverifiable_timing_dependency" in verify_process_timing(
        row, exp, _RecordIndex({}, _scenario(tmp_path, [])), {}
    )
    proof["anchors"][0]["identity"] = "unrelated-process"
    assert "invalid_timing_dependency_identity" in verify_process_timing(row, exp, index, {})
    proof["anchors"][0]["identity"] = "parent"
    proof["anchors"][0]["time"] = native.isoformat()
    assert "invalid_timing_dependency_order" in verify_process_timing(row, exp, index, {})
    proof["anchors"][0]["time"] = parent_time.isoformat()
    proof["native_time"] = (at + timedelta(seconds=30)).isoformat()
    assert "unjustified_source_time" in verify_process_timing(row, exp, index, {})


def test_representative_diagnostics_include_later_failure_families() -> None:
    from evidenceforge.evaluation.finding_samples import FindingSamples

    samples = FindingSamples()
    for number in range(1000):
        samples.add("missing", "ecar", {"number": number, "family": "missing"})
    samples.add("timing", "ecar", {"family": "timing"})
    samples.add("facts", "zeek_conn", {"family": "facts"})
    examples = samples.examples()
    assert len(examples) == 100
    assert {item["family"] for item in examples} == {"missing", "timing", "facts"}
    assert examples == samples.examples()


@pytest.mark.parametrize(
    "birth_offset,anchor_delay,anchor_identity,verified",
    [
        (-300, 0.6, "process", True),
        (0, 0.6, "process", False),
        (10, 0.6, "process", False),
        (-0.2, 0.6, "process", False),
        (-300, 2.0, "process", False),
        (-300, -0.1, "process", False),
        (-300, 0.6, "other", False),
    ],
)
def test_precollection_process_birth_proof_is_bounded(
    tmp_path: Path,
    birth_offset: float,
    anchor_delay: float,
    anchor_identity: str,
    verified: bool,
) -> None:
    from evidenceforge.evaluation.source_timing_proof import verify_process_timing
    from evidenceforge.events.ground_truth_occurrence import (
        GroundTruthOccurrence,
        GroundTruthSourceExpectation,
    )

    collection_start = datetime(2026, 10, 20, tzinfo=UTC)
    birth = collection_start + timedelta(seconds=birth_offset)
    at = collection_start + timedelta(seconds=30)
    native = at + timedelta(milliseconds=600)
    row = GroundTruthOccurrence(
        occurrence_id="exit",
        action_id="action",
        intent_id="intent",
        storyline_id="story",
        section="storyline",
        kind="process_terminate",
        time=at,
        facts={
            "process": {
                "object_id": "process",
                "execution_id": "execution",
                "start_time": birth.isoformat(),
            }
        },
    )
    expectation = GroundTruthSourceExpectation(
        expectation_id="expectation",
        source_instance="ecar:client-01",
        source_host="CLIENT-01",
        family="ecar",
        format="ecar",
        role="host",
        phase="process_terminate",
        expected="present",
        expected_time=native,
        provenance={
            "timing": {
                "version": 1,
                "phase": "process_terminate",
                "object_id": "process",
                "execution_id": "execution",
                "canonical_time": at.isoformat(),
                "native_time": native.isoformat(),
                "policy": "source.ecar_process_terminate",
                "anchors": [
                    {
                        "kind": "process_create",
                        "identity": anchor_identity,
                        "time": (birth + timedelta(seconds=anchor_delay)).isoformat(),
                    }
                ],
            }
        },
    )
    index = _RecordIndex({}, _scenario(tmp_path, []))
    assert verify_process_timing(row, expectation, index, {})
    errors = verify_process_timing(row, expectation, index, {}, collection_start=collection_start)
    assert (errors == []) is verified


def test_multiple_history_commands_are_not_duplicates(tmp_path: Path) -> None:
    scenario = _scenario(tmp_path, [])
    at = datetime(2026, 10, 20, tzinfo=UTC)
    facts = {"shell": {"command": "whoami"}, "process": {"username": "alice"}}
    requirement = native_requirements("zsh_history", "shell_command", facts, {}, "host")[0]
    records = [
        ParsedRecord(
            source_format="zsh_history",
            raw=command,
            timestamp=at,
            source_instance="CLIENT-01",
            fields={"username": user, "command": command},
        )
        for user, command in [("alice", "whoami"), ("alice", "hostname"), ("bob", "whoami")]
    ]
    assert sum(_fields_match(record, requirement.selector) for record in records) == 1
    records.append(records[0].model_copy(deep=True))
    assert sum(_fields_match(record, requirement.selector) for record in records) == 2
    assert _RecordIndex({"zsh_history": records}, scenario).host("CLIENT-01") == "client-01"


def test_process_frontier_can_be_its_child_but_not_an_unrelated_process(tmp_path: Path) -> None:
    from evidenceforge.evaluation.source_timing_proof import verify_process_timing
    from evidenceforge.events.ground_truth_occurrence import (
        GroundTruthOccurrence,
        GroundTruthSourceExpectation,
    )

    at = datetime(2026, 10, 20, tzinfo=UTC)
    frontier = at + timedelta(seconds=3)
    native = frontier + timedelta(milliseconds=2)
    row = GroundTruthOccurrence(
        occurrence_id="parent-next-exec",
        action_id="action",
        intent_id="intent",
        storyline_id="story",
        section="storyline",
        kind="process_exec",
        time=at,
        facts={"process": {"pid": 42, "object_id": "parent", "execution_id": "parent-next"}},
    )
    exp = GroundTruthSourceExpectation(
        expectation_id="expectation",
        source_instance="ecar:client-01",
        source_host="CLIENT-01",
        family="ecar",
        format="ecar",
        role="host",
        phase="process_exec",
        expected="present",
        expected_time=native,
        provenance={
            "timing": {
                "version": 1,
                "phase": "process_exec",
                "object_id": "parent",
                "execution_id": "parent-next",
                "canonical_time": at.isoformat(),
                "native_time": native.isoformat(),
                "policy": "source.ecar_dependent_after_process_create",
                "anchors": [
                    {"kind": "process_frontier", "identity": "parent", "time": frontier.isoformat()}
                ],
            }
        },
    )
    child = ParsedRecord(
        source_format="ecar",
        raw="",
        timestamp=frontier,
        source_instance="CLIENT-01",
        fields={
            "object": "PROCESS",
            "action": "CREATE",
            "objectID": "child",
            "pid": 43,
            "ppid": 42,
        },
    )
    scenario = _scenario(tmp_path, [])
    assert verify_process_timing(row, exp, _RecordIndex({"ecar": [child]}, scenario), {}) == []
    child.fields["ppid"] = 999
    errors = verify_process_timing(row, exp, _RecordIndex({"ecar": [child]}, scenario), {})
    assert "unverifiable_timing_dependency" in errors
    assert "unjustified_source_time" in errors


def test_source_timing_witness_clone_is_detached() -> None:
    from evidenceforge.generation.source_timing import SourceTimingPlan

    plan = SourceTimingPlan(
        canonical_timestamp=datetime(2026, 10, 20, tzinfo=UTC),
        validation_receipts={"ecar:host": {"anchors": [{"identity": "parent"}]}},
    )
    clone = plan._clone()
    clone.validation_receipts["ecar:host"]["anchors"][0]["identity"] = "changed"
    assert plan.validation_receipts["ecar:host"]["anchors"][0]["identity"] == "parent"


@pytest.mark.parametrize(
    "phase",
    [
        "process_exec",
        "process_audit_bind",
        "process_privilege_drop",
        "process_service_drop",
        "process_job_control",
    ],
)
def test_actual_process_transition_timing_receipt_passes_independent_verification(
    tmp_path: Path, phase: str
) -> None:
    from dataclasses import replace

    from evidenceforge.evaluation.source_timing_proof import verify_process_timing
    from evidenceforge.events.base import OccurrenceBuilder
    from evidenceforge.events.contexts import HostContext
    from evidenceforge.events.ground_truth_occurrence import (
        GroundTruthOccurrence,
        GroundTruthSourceExpectation,
    )
    from evidenceforge.events.identity import EventIdentityPlan
    from evidenceforge.generation.source_timing import (
        SourceTimingPlanner,
        endpoint_event_render_key,
    )
    from tests.unit.test_source_timing import _context_from_identity, _process_identity

    at = datetime(2026, 10, 20, tzinfo=UTC)
    host = HostContext(
        hostname="CLIENT-01",
        ip="10.0.0.10",
        os="macOS 27",
        os_category="macos",
        system_type="workstation",
    )
    before = _process_identity(
        hostname=host.hostname,
        pid=420,
        parent_pid=400,
        started_at=at,
        image="/bin/zsh",
    )
    changed_at = at + timedelta(milliseconds=55)
    after = (
        replace(
            before,
            execution_ordinal=1,
            executed_at=changed_at,
            lifetime_image=before.image,
            image="/usr/bin/id",
        )
        if phase == "process_exec"
        else before
    )
    birth = OccurrenceBuilder(
        timestamp=at,
        event_type="process_fork",
        src_host=host,
        process=_context_from_identity(before),
        identity_plan=EventIdentityPlan(subject=before),
    )
    change = OccurrenceBuilder(
        timestamp=changed_at,
        event_type=phase,
        src_host=host,
        process=_context_from_identity(after),
        identity_plan=EventIdentityPlan(subject=after, actor=before),
    )
    planner = SourceTimingPlanner()
    planner.plan_event(birth, "ecar")
    planner.plan_event(change, "ecar")
    source_instance = "ecar:client-01"
    receipt = change.source_timing.validation_receipts[source_instance]
    row = GroundTruthOccurrence(
        occurrence_id="transition-occurrence",
        action_id="action",
        intent_id="intent",
        storyline_id="story",
        section="storyline",
        kind=phase,
        time=changed_at,
        facts={
            "process": {"object_id": after.object_id, "execution_id": after.execution_id},
            "actor_process": {"object_id": before.object_id},
        },
    )
    expectation = GroundTruthSourceExpectation(
        expectation_id="transition-expectation",
        source_instance=source_instance,
        source_host=host.hostname,
        family="ecar",
        format="ecar",
        role="host",
        phase=phase,
        expected="present",
        expected_time=change.source_timing.finalized_times[
            endpoint_event_render_key("ecar", host.hostname, "base")
        ],
        provenance={"timing": receipt},
    )
    birth_record = ParsedRecord(
        source_format="ecar",
        raw="",
        timestamp=birth.source_timing.finalized_times[
            endpoint_event_render_key("ecar", host.hostname, "process_create")
        ],
        source_instance=host.hostname,
        fields={"objectID": before.object_id, "object": "PROCESS", "action": "CREATE"},
    )
    index = _RecordIndex({"ecar": [birth_record]}, _scenario(tmp_path, []))

    assert receipt["policy"] == "source.ecar_process_create"
    assert verify_process_timing(row, expectation, index, {}) == []


@pytest.mark.parametrize(
    ("protocol", "history", "expected"),
    [
        ("tcp", "ShAFf", (100, 180)),
        ("tcp", "ShAFfR", (100, 180)),
        ("tcp", "ShADdR", (95, 170)),
        ("udp", "Dd", (95, 170)),
    ],
)
def test_zeek_payload_bytes_use_visible_stream_boundaries(
    protocol: str, history: str, expected: tuple[int, int]
) -> None:
    facts = {
        "network": {"protocol": protocol},
        "capture": {
            "protocol": protocol,
            "history": history,
            "traffic": {"orig": {"payload_bytes": 100}, "resp": {"payload_bytes": 180}},
        },
    }
    view = {
        "traffic": {
            "orig": {"payload_bytes": 95, "packets": 5, "ip_bytes": 295},
            "resp": {"payload_bytes": 170, "packets": 8, "ip_bytes": 490},
            "missed_orig_bytes": 5,
            "missed_resp_bytes": 10,
        }
    }
    r = native_requirements("zeek_conn", "connection", facts, {}, "sensor", source_view=view)[0]
    assert (r.required["orig_bytes"], r.required["resp_bytes"]) == expected


@pytest.mark.parametrize("kind", ["ntlm_validation", "kerberos_service"])
def test_neighboring_windows_audits_have_distinct_native_clock_identity(
    tmp_path: Path, kind: str
) -> None:
    from evidenceforge.events.ground_truth_occurrence import (
        GroundTruthOccurrence,
        GroundTruthSourceExpectation,
    )

    scenario = _scenario(tmp_path, [])
    at = scenario.time_window.start + timedelta(seconds=30, microseconds=198921)
    facts = {"auth": {"username": "alice", "source_ip": "CLIENT", "failure_status": "0x0"}}
    occurrence = GroundTruthOccurrence(
        occurrence_id=kind,
        action_id="action",
        intent_id="intent",
        storyline_id="story",
        section="storyline",
        kind=kind,
        time=at,
        facts=facts,
    )
    expected = GroundTruthSourceExpectation(
        expectation_id=kind,
        source_instance="windows_security:ws01",
        source_host="WS01",
        family="windows_security",
        format="windows_event_security",
        role="host",
        phase=kind,
        expected="present",
        expected_time=at,
    )
    req = native_requirements(expected.format, occurrence.kind, facts, {}, "host")[0]
    if kind == "ntlm_validation":
        assert req.required == {"TargetUserName": "alice", "Workstation": "CLIENT", "Status": "0x0"}
    else:
        assert req.selector == {"EventID": 4769}
    records = [
        ParsedRecord(
            source_format=expected.format,
            raw="",
            source_host="WS01",
            line_number=i,
            timestamp=at + timedelta(microseconds=offset),
            fields={**req.selector, **req.required},
        )
        for i, offset in enumerate((0, 1, 1_118_644), start=1)
    ]
    index = _RecordIndex({expected.format: records}, scenario)
    assert index.candidates(occurrence, expected, req.selector, "point") == [records[0]]

    duplicate = ParsedRecord(
        source_format=expected.format,
        raw="",
        source_host="WS01",
        line_number=4,
        timestamp=at,
        fields={**req.selector, **req.required},
    )
    index = _RecordIndex({expected.format: [*records, duplicate]}, scenario)
    assert index.candidates(occurrence, expected, req.selector, "point") == [records[0], duplicate]

    coarse = ParsedRecord(
        source_format=expected.format,
        raw="",
        source_host="WS01",
        timestamp=at.replace(microsecond=0),
        fields={**req.selector, **req.required, "SnareTimeCreated": "legacy"},
    )
    legacy_index = _RecordIndex({expected.format: [coarse]}, scenario)
    assert legacy_index.candidates(occurrence, expected, req.selector, "point") == [coarse]


def test_smb_client_file_identity_uses_render_clock_and_retains_duplicates(tmp_path: Path) -> None:
    from evidenceforge.events.ground_truth_occurrence import (
        GroundTruthOccurrence,
        GroundTruthSourceExpectation,
    )

    scenario = _scenario(tmp_path, [])
    observed = scenario.time_window.start + timedelta(seconds=30, microseconds=198921)
    at = observed + timedelta(milliseconds=10)
    occurrence = GroundTruthOccurrence(
        occurrence_id="read",
        action_id="action",
        intent_id="intent",
        storyline_id="story",
        section="storyline",
        kind="smb_file_read",
        time=at,
        facts={"smb": {"local_file_id": "file", "local_path": "C:/report.txt"}},
    )
    expected = GroundTruthSourceExpectation(
        expectation_id="read",
        source_instance="ecar:ws01",
        source_host="WS01",
        family="ecar",
        format="ecar",
        role="source_endpoint",
        phase="smb_file_read",
        expected="present",
        expected_time=at,
        identifiers={"ecar_smb_client_file_time": observed.isoformat()},
    )
    rendered = observed.replace(microsecond=198000)
    fields = {"object": "FILE", "action": "CREATE", "objectID": "file"}
    records = [
        ParsedRecord(
            source_format="ecar",
            raw="",
            source_host="WS01",
            line_number=index,
            timestamp=rendered + timedelta(milliseconds=offset),
            fields=fields,
        )
        for index, offset in enumerate((0, 1000, 0), start=1)
    ]
    index = _RecordIndex({"ecar": records}, scenario)
    assert index.candidates(occurrence, expected, fields, "point") == [records[0], records[2]]


@pytest.mark.parametrize(
    "fmt,timing", [("ecar", "point"), ("cisco_asa", "point"), ("cisco_asa", "interval")]
)
@pytest.mark.parametrize("memory_bytes", [1, 1024 * 1024])
def test_source_port_candidate_pruning_preserves_native_matches_and_counts(
    tmp_path: Path, fmt: str, timing: str, memory_bytes: int
) -> None:
    from evidenceforge.evaluation.storage import EvaluationWorkspace, evaluation_workspace
    from evidenceforge.events.ground_truth_occurrence import (
        GroundTruthOccurrence,
        GroundTruthSourceExpectation,
    )

    scenario = _scenario(tmp_path, [])
    at = scenario.time_window.start
    occurrence = GroundTruthOccurrence(
        occurrence_id="transport",
        action_id="action",
        intent_id="intent",
        storyline_id="story",
        section="storyline",
        kind="connection",
        time=at,
        facts={"network": {"closed_at": (at + timedelta(seconds=10)).isoformat()}},
    )
    expectation = GroundTruthSourceExpectation(
        expectation_id="transport",
        source_instance=fmt + ":ws01",
        source_host="WS01",
        family=fmt,
        format=fmt,
        role="source_endpoint",
        phase="connection",
        expected="absent" if timing == "interval" else "present",
        expected_time=at,
        timing_tolerance_seconds=2,
    )
    selector = {"src_port": 443}
    records = [
        ParsedRecord(
            source_format=fmt,
            raw="",
            source_host="WS01",
            line_number=line,
            timestamp=at + timedelta(seconds=seconds),
            fields={"src_port": port, "uid": "exact-id" if line == 7 else None},
        )
        for line, (port, seconds) in enumerate(
            [(8443, 0), (443, 0), ("0x1BB", 0), ("0443", 0), (None, 0), (443, 10), (443, 60)],
            1,
        )
    ]
    workspace = EvaluationWorkspace(memory_bytes, tmp_path)
    try:
        with evaluation_workspace(workspace):
            index = _RecordIndex({fmt: records}, scenario)
            all_candidates = index.candidates(occurrence, expectation, selector, timing)
            port_candidates = index.candidates(
                occurrence, expectation, selector, timing, source_port=443
            )
            matches = [record for record in all_candidates if _fields_match(record, selector)]
            exact_identity_candidates = index.candidates(
                occurrence, expectation, {**selector, "uid": "exact-id"}, timing, source_port=443
            )

            assert len(all_candidates) == (6 if timing == "interval" else 5)
            expected_lines = [2, 3, 4, 6] if timing == "interval" else [2, 3, 4]
            assert [record.line_number for record in port_candidates] == expected_lines
            assert [record.line_number for record in matches] == expected_lines
            assert [record.line_number for record in exact_identity_candidates] == [7]
            assert workspace.spilled == (memory_bytes == 1)
    finally:
        workspace.close()


def test_ecar_open_timing_witness_uses_the_opener(tmp_path: Path) -> None:
    from dataclasses import replace

    from evidenceforge.evaluation.source_timing_proof import verify_process_timing
    from evidenceforge.events.base import OccurrenceBuilder
    from evidenceforge.events.contexts import HostContext
    from evidenceforge.events.ground_truth_occurrence import (
        GroundTruthOccurrence,
        GroundTruthSourceExpectation,
    )
    from evidenceforge.events.identity import EventIdentityPlan
    from evidenceforge.events.lifecycle import ActionLifecycleContext
    from evidenceforge.generation.source_timing import (
        SourceTimingPlanner,
        endpoint_event_render_key,
    )
    from tests.unit.test_source_timing import _context_from_identity, _process_identity

    scenario = _scenario(tmp_path, [])
    at = scenario.time_window.start
    host = HostContext(
        hostname="WS01",
        ip="10.0.10.10",
        os="Windows 11",
        os_category="windows",
        system_type="workstation",
    )
    opener = replace(
        _process_identity(
            hostname=host.hostname, pid=42, parent_pid=4, started_at=at, image="opener.exe"
        ),
        logon_id="0x5",
    )
    target = _process_identity(
        hostname=host.hostname,
        pid=10,
        parent_pid=4,
        started_at=at - timedelta(days=1),
        image="target.exe",
    )
    birth = OccurrenceBuilder(
        timestamp=at,
        event_type="process_create",
        src_host=host,
        process=_context_from_identity(opener),
        identity_plan=EventIdentityPlan(subject=opener),
    )
    changed_at = at + timedelta(seconds=1)
    opened = OccurrenceBuilder(
        timestamp=changed_at,
        event_type="process_access",
        src_host=host,
        process=_context_from_identity(opener),
        identity_plan=EventIdentityPlan(subject=target, actor=opener, target=target),
        lifecycle=ActionLifecycleContext(
            group_id="process-open",
            parent_group_id="session-group",
            canonical_start=at,
            phase="dependent",
        ),
    )
    planner = SourceTimingPlanner()
    planner.plan_event(birth, "ecar")
    login = at - timedelta(milliseconds=500)
    planner._latest_session_start_times["ecar", "session-group"] = login
    planner.plan_event(opened, "ecar")
    source_instance = "ecar:ws01"
    receipt = opened.source_timing.validation_receipts[source_instance]
    assert receipt["object_id"] == opener.object_id
    assert receipt["execution_id"] == opener.execution_id
    assert any(anchor.get("logon_id") == opener.logon_id for anchor in receipt["anchors"])
    occurrence = GroundTruthOccurrence(
        occurrence_id="open",
        action_id="action",
        intent_id="intent",
        storyline_id="story",
        section="storyline",
        kind="process_access",
        time=changed_at,
        facts={
            "process": {"object_id": target.object_id, "execution_id": target.execution_id},
            "actor_process": {
                "object_id": opener.object_id,
                "execution_id": opener.execution_id,
                "logon_id": opener.logon_id,
            },
            "lifecycle": {"parent_group_id": "session-group"},
        },
    )
    expectation = GroundTruthSourceExpectation(
        expectation_id="open",
        source_instance=source_instance,
        source_host=host.hostname,
        family="ecar",
        format="ecar",
        role="host",
        phase="process_access",
        expected="present",
        expected_time=datetime.fromisoformat(receipt["native_time"]),
        provenance={"timing": receipt},
    )
    records = [
        ParsedRecord(
            source_format="ecar",
            raw="",
            timestamp=birth.source_timing.finalized_times[
                endpoint_event_render_key("ecar", host.hostname, "process_create")
            ],
            source_host=host.hostname,
            fields={"objectID": opener.object_id, "object": "PROCESS", "action": "CREATE"},
        ),
        ParsedRecord(
            source_format="ecar",
            raw="",
            timestamp=login,
            source_host=host.hostname,
            line_number=2,
            fields={"object": "USER_SESSION", "action": "LOGIN", "logon_id": "0x5"},
        ),
    ]
    assert (
        verify_process_timing(
            occurrence, expectation, _RecordIndex({"ecar": records}, scenario), {}
        )
        == []
    )


@pytest.mark.parametrize("has_receipt", [False, True])
def test_ecar_close_bound_accounts_for_observed_login_shift(
    tmp_path: Path, has_receipt: bool
) -> None:
    from evidenceforge.evaluation.source_timing_proof import verify_ecar_session_closure
    from evidenceforge.events.ground_truth_occurrence import (
        GroundTruthOccurrence,
        GroundTruthSourceExpectation,
    )

    scenario = _scenario(tmp_path, [])
    start = scenario.time_window.start + timedelta(seconds=30)
    end = start + timedelta(seconds=2)
    login = start + timedelta(milliseconds=700)
    within = end + timedelta(seconds=15.5)
    occurrence = GroundTruthOccurrence(
        occurrence_id="close",
        action_id="action",
        intent_id="intent",
        storyline_id="story",
        section="storyline",
        kind="logoff",
        time=end,
        facts={
            "lifecycle": {"group_id": "group", "canonical_start": start.isoformat()},
            "auth": {"logon_id": "0x5"},
            "subject_identity": {"object_id": "session"},
        },
    )
    witness = ParsedRecord(
        source_format="ecar",
        raw="",
        source_host="WS01",
        timestamp=login,
        fields={
            "objectID": "session",
            "object": "USER_SESSION",
            "action": "LOGIN",
            "logon_id": "0x5",
        },
    )
    index = _RecordIndex({"ecar": [witness]}, scenario)

    def verify(at: datetime, evidence: _RecordIndex = index) -> list[str]:
        proof = {"window": {"source_delay_seconds": 0.156009}}
        if has_receipt:
            proof["timing"] = {
                "version": 1,
                "phase": "session_closure",
                "group_id": "group",
                "logon_id": "0x5",
                "native_time": at.isoformat(),
                "source_login": login.isoformat(),
            }
        expected = GroundTruthSourceExpectation(
            expectation_id="close",
            source_instance="ecar:ws01",
            source_host="WS01",
            family="ecar",
            format="ecar",
            role="host",
            phase="logoff",
            expected="present",
            expected_time=at,
            provenance=proof,
        )
        return verify_ecar_session_closure(occurrence, expected, evidence, {}, scenario)

    assert verify(within) == []
    assert verify(end + timedelta(seconds=18)) == ["unjustified_source_time"]
    if has_receipt:
        missing_login = _RecordIndex({}, scenario)
        assert verify(end + timedelta(seconds=5), missing_login) == []
        assert verify(end + timedelta(seconds=18), missing_login) == ["unverifiable_session_login"]


@pytest.mark.parametrize("complete", [False, True])
def test_ocsp_source_expectation_matches_sensor_file_completeness(
    tmp_path: Path, complete: bool
) -> None:
    from types import SimpleNamespace

    from evidenceforge.events.base import CanonicalOccurrence
    from evidenceforge.events.contexts import OcspContext
    from evidenceforge.events.contracts import (
        EventKind,
        OccurrenceRole,
        SemanticOccurrenceKey,
        ShadowSealResult,
    )
    from evidenceforge.events.dispatcher import _PreparedProjection
    from evidenceforge.events.network import (
        FileSensorObservation,
        NetworkSensorObservation,
        NetworkTuple,
    )
    from evidenceforge.events.observation import ObservationPolicy
    from evidenceforge.events.protocol import ProtocolTransactionPlan
    from evidenceforge.generation.ground_truth_expectations import GroundTruthExpectationPlanner
    from evidenceforge.generation.ground_truth_ledger import _facts
    from evidenceforge.generation.network_visibility import NetworkVisibilityEngine
    from evidenceforge.generation.source_deployment_compiler import (
        compile_scenario_source_deployment,
    )

    scenario = _scenario(tmp_path, [])
    at = scenario.time_window.start + timedelta(seconds=30)
    network = NetworkTransactionDraft(
        src_ip="10.0.10.10",
        dst_ip="192.0.2.1",
        src_port=50001,
        dst_port=80,
        protocol="tcp",
        source_visible_start_time=at,
        zeek_uid="Cocsp",
    ).finalize_transaction("ocsp-network")
    view = NetworkSensorObservation(
        sensor_identity="client-tap",
        path_role="path",
        capture_profile="default",
        tuple_view=NetworkTuple(
            network.src_ip, network.src_port, network.dst_ip, network.dst_port, "tcp"
        ),
        connection_uid=network.zeek_uid,
        connection_ids=(),
        file_ids=(),
        local_orig=True,
        local_resp=False,
        observed_start_time=at,
        observed_close_time=None,
        traffic=network.traffic,
        visible_formats=frozenset({"zeek_ocsp"}),
        file_observations=(
            FileSensorObservation(
                "Focsp", 100 if complete else 99, 100, 0 if complete else 1, complete
            ),
        ),
    )
    event = CanonicalOccurrence(
        timestamp=at,
        event_type=EventKind.CONNECTION,
        network=network,
        protocol=ProtocolTransactionPlan.compose(ocsp=OcspContext(id="Focsp")),
        occurrence_key=SemanticOccurrenceKey("ocsp-action", OccurrenceRole.PRIMARY, "response"),
        contract_seal=ShadowSealResult(occurrence=None, violations=()),
        network_observations=(view,),
    )
    policy = ObservationPolicy()
    deployment = compile_scenario_source_deployment(
        scenario, emitter_formats={"zeek_ocsp"}
    ).deployment
    planner = GroundTruthExpectationPlanner(scenario, deployment, policy)
    dispatcher = SimpleNamespace(
        visibility_engine=NetworkVisibilityEngine(
            scenario.environment.network, scenario.environment.systems
        ),
        emitters={},
    )
    expectations, _, _ = planner.capture(
        event, _PreparedProjection("compiled", event), _facts(event), dispatcher
    )
    source = next(item for item in expectations if item.format == "zeek_ocsp")
    assert source.expected == ("present" if complete else "absent")
    assert source.reason == (None if complete else "incomplete_payload_visibility")
    assert source.requirements[0]["expected"] == source.expected
