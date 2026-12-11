# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# SPDX-License-Identifier: MIT

"""Tests for Timing and Causality scoring (merged from temporal)."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from evidenceforge.evaluation._shared import ScenarioPrincipals, _extract_username
from evidenceforge.evaluation.ingestion import IngestionStatistics
from evidenceforge.evaluation.parsers import ParsedRecord
from evidenceforge.evaluation.pillars.causality import CausalityScorer
from evidenceforge.evaluation.pillars.timing import TimingScorer, _group_by_user
from evidenceforge.evaluation.storage import EvaluationWorkspace, evaluation_workspace

# Alias for tests that use the old TemporalRealismScorer name
TemporalRealismScorer = TimingScorer

T0 = datetime(2024, 1, 15, 10, 0, 0, tzinfo=UTC)


def _record(fmt: str, fields: dict, ts: datetime | None = None) -> ParsedRecord:
    return ParsedRecord(source_format=fmt, raw="test", fields=fields, timestamp=ts)


def _make_scenario(
    personas=True,
    storyline=None,
    work_hours="9am-5pm",
):
    """Build a minimal Scenario with optional personas."""
    from evidenceforge.models.scenario import (
        BaselineActivity,
        Environment,
        OutputSpec,
        Persona,
        StorylineEvent,
        System,
        TimeWindow,
        User,
    )

    persona_list = []
    if personas:
        persona_list = [
            Persona(
                name="analyst",
                description="Analyst",
                typical_activities=["browsing", "email"],
                work_hours=work_hours,
            )
        ]

    return __import__("evidenceforge.models.scenario", fromlist=["Scenario"]).Scenario(
        name="test",
        description="Test",
        environment=Environment(
            description="Test",
            users=[
                User(
                    username="jsmith",
                    full_name="J Smith",
                    email="j@x.com",
                    persona="analyst" if personas else "",
                    primary_system="WS-01",
                ),
            ],
            systems=[
                System(hostname="WS-01", ip="10.0.10.50", os="Windows 10", type="workstation"),
            ],
        ),
        personas=persona_list,
        time_window=TimeWindow(start=T0, duration="8h"),
        baseline_activity=BaselineActivity(
            description="Normal",
            intensity="low",
            variation="low",
        ),
        storyline=[StorylineEvent(**e) for e in (storyline or [])],
        output=OutputSpec(logs=[{"format": "windows_event_security"}], destination="./out"),
    )


class TestUsernameExtraction:
    def test_windows(self):
        r = _record("windows_event_security", {"TargetUserName": "jsmith"})
        assert _extract_username(r) == "jsmith"

    def test_kerberos_service_ticket_uses_the_existing_account_pivot(self) -> None:
        for principal in ("JSmith", "JSmith@CORP.LOCAL"):
            record = _record(
                "windows_event_security", {"EventID": 4769, "TargetUserName": principal}
            )
            assert _extract_username(record) == "jsmith"

    def test_bash_history(self):
        r = _record("bash_history", {"username": "admin"})
        assert _extract_username(r) == "admin"

    def test_ecar(self):
        r = _record("ecar", {"principal": "jsmith"})
        assert _extract_username(r) == "jsmith"

    def test_syslog_for_pattern(self):
        r = _record("syslog", {"message": "Accepted password for jsmith from 10.0.10.50"})
        assert _extract_username(r) == "jsmith"

    def test_no_user(self):
        r = _record("zeek_conn", {"proto": "tcp"})
        assert _extract_username(r) is None


class TestRemoteAuthenticationOrderingProbe:
    """Rendered eCAR remote-authentication transaction ordering probes."""

    @staticmethod
    def _fields(object_name: str, *, src_port: int = 55222) -> dict:
        return {
            "object": object_name,
            "action": "CONNECT" if object_name == "FLOW" else "LOGIN",
            "direction": "INBOUND" if object_name == "FLOW" else "",
            "logon_type": "3" if object_name == "USER_SESSION" else "",
            "hostname": "FILE-SRV-01",
            "src_ip": "10.0.1.10",
            "src_port": str(src_port),
            "dst_ip": "10.0.2.20",
            "dst_port": "445",
            "protocol": "tcp",
        }

    def test_scores_exact_flow_before_login(self):
        flow = _record("ecar", self._fields("FLOW"), ts=T0)
        login = _record(
            "ecar",
            self._fields("USER_SESSION"),
            ts=T0 + timedelta(milliseconds=25),
        )

        assert CausalityScorer._score_ecar_remote_auth_ordering([flow, login])[:2] == (1, 1)

    def test_treats_same_millisecond_flow_and_login_as_order_ambiguous(self):
        flow = _record("ecar", self._fields("FLOW"), ts=T0)
        login = _record("ecar", self._fields("USER_SESSION"), ts=T0)

        total, correct, failures = CausalityScorer._score_ecar_remote_auth_ordering([login, flow])

        assert (total, correct) == (1, 1)
        assert not failures

    def test_reports_exact_flow_login_inversion(self):
        flow = _record(
            "ecar",
            self._fields("FLOW"),
            ts=T0 + timedelta(milliseconds=25),
        )
        login = _record("ecar", self._fields("USER_SESSION"), ts=T0)

        total, correct, failures = CausalityScorer._score_ecar_remote_auth_ordering([login, flow])

        assert (total, correct) == (1, 0)
        assert failures

    def test_skips_missing_or_wrong_tuple_companion(self):
        flow = _record("ecar", self._fields("FLOW", src_port=55223), ts=T0)
        login = _record(
            "ecar",
            self._fields("USER_SESSION"),
            ts=T0 + timedelta(milliseconds=25),
        )

        assert CausalityScorer._score_ecar_remote_auth_ordering([flow, login])[:2] == (0, 0)

    def test_distant_reused_tuple_does_not_mask_nearby_inversion(self):
        old_flow = _record("ecar", self._fields("FLOW"), ts=T0 - timedelta(minutes=10))
        inverted_flow = _record(
            "ecar",
            self._fields("FLOW"),
            ts=T0 + timedelta(milliseconds=25),
        )
        login = _record("ecar", self._fields("USER_SESSION"), ts=T0)

        total, correct, failures = CausalityScorer._score_ecar_remote_auth_ordering(
            [old_flow, login, inverted_flow]
        )

        assert (total, correct) == (1, 0)
        assert failures


class TestHumanBurstiness:
    def test_bursty_events(self):
        """Events with varied inter-event gaps should score well."""
        # Create bursts: clusters of events with long gaps between
        timestamps = (
            [T0 + timedelta(seconds=i * 20) for i in range(8)]  # burst 1
            + [T0 + timedelta(minutes=20, seconds=i * 30) for i in range(8)]  # burst 2
            + [T0 + timedelta(hours=1, seconds=i * 20) for i in range(8)]  # burst 3
            + [T0 + timedelta(hours=2, seconds=i * 10) for i in range(8)]  # burst 4
            + [T0 + timedelta(hours=3, seconds=i * 40) for i in range(8)]  # burst 5
        )
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {"TargetUserName": "jsmith", "EventID": 4624, "LogonType": 2},
                    ts=t,
                )
                for t in timestamps
            ]
        }
        scorer = TemporalRealismScorer()
        user_events, _ = _group_by_user(records, ScenarioPrincipals.from_scenario(_make_scenario()))
        result = scorer._score_burstiness(user_events)
        # CV should be high (bursty) → good score
        assert result.score > 50.0

    def test_metronomic_events(self):
        """Exactly evenly-spaced events should score poorly (CV near 0)."""
        timestamps = [T0 + timedelta(minutes=i * 5) for i in range(40)]
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {"TargetUserName": "jsmith", "EventID": 4624, "LogonType": 2},
                    ts=t,
                )
                for t in timestamps
            ]
        }
        scorer = TemporalRealismScorer()
        user_events, _ = _group_by_user(records, ScenarioPrincipals.from_scenario(_make_scenario()))
        result = scorer._score_burstiness(user_events)
        # CV near 0 → low score
        assert result.score < 20.0


class TestSystemRegularity:
    def test_periodic_system_events(self):
        """A qualified cron command retains its documented fixed schedule."""
        timestamps = [T0 + timedelta(seconds=i * 60) for i in range(30)]
        records = {
            "syslog": [
                _record(
                    "syslog",
                    {
                        "username": "root",
                        "hostname": "LNX01",
                        "app_name": "cron",
                        "message": "(root) CMD (/usr/bin/true)",
                    },
                    ts=t,
                )
                for t in timestamps
            ]
        }
        scorer = TemporalRealismScorer()
        result = scorer._score_system_regularity(records)
        assert result.score >= 80.0

    def test_too_few_events(self):
        """Unidentified activity cannot establish a measured service cadence."""
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {"TargetUserName": "SYSTEM"},
                    ts=T0 + timedelta(seconds=i),
                )
                for i in range(5)
            ]
        }
        scorer = TemporalRealismScorer()
        result = scorer._score_system_regularity(records)
        assert result.score is None and result.skipped


class TestCausalOrdering:
    # Events must be after grace period (default 30m) to be checked.
    # T0 is scenario start, so use T0+1h for test events.
    _AFTER_GRACE = timedelta(hours=1)

    def test_logon_before_process(self):
        """Logon (4624) before process creation (4688) with matching LogonId → correct."""
        base = T0 + self._AFTER_GRACE
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {
                        "EventID": 4624,
                        "TargetLogonId": "0x1a2b3c",
                    },
                    ts=base,
                ),
                _record(
                    "windows_event_security",
                    {
                        "EventID": 4688,
                        "SubjectLogonId": "0x1a2b3c",
                    },
                    ts=base + timedelta(minutes=5),
                ),
            ]
        }
        scenario = _make_scenario()
        scorer = CausalityScorer()
        result = scorer._score_causal_ordering(records, scenario)
        assert result.score == 100.0

    def test_process_before_logon(self):
        """Process creation before logon with matching LogonId → violation."""
        base = T0 + self._AFTER_GRACE
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {
                        "EventID": 4688,
                        "SubjectLogonId": "0x1a2b3c",
                    },
                    ts=base,
                ),
                _record(
                    "windows_event_security",
                    {
                        "EventID": 4624,
                        "TargetLogonId": "0x1a2b3c",
                    },
                    ts=base + timedelta(minutes=5),
                ),
            ]
        }
        scenario = _make_scenario()
        scorer = CausalityScorer()
        result = scorer._score_causal_ordering(records, scenario)
        assert result.score < 100.0

    def test_process_before_later_unlock_is_not_logon_violation(self):
        """A later 4624 type 7 unlock is not the original session-establishing logon."""
        base = T0 + self._AFTER_GRACE
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {
                        "EventID": 4688,
                        "SubjectLogonId": "0x1a2b3c",
                    },
                    ts=base,
                ),
                _record(
                    "windows_event_security",
                    {
                        "EventID": 4624,
                        "LogonType": 7,
                        "TargetLogonId": "0x1a2b3c",
                    },
                    ts=base + timedelta(minutes=5),
                ),
            ]
        }
        scenario = _make_scenario()
        scorer = CausalityScorer()
        result = scorer._score_causal_ordering(records, scenario)
        assert result.score is None
        assert result.skipped

    def test_grace_period_skips_early_events(self):
        """Events within grace period are not checked for causal ordering."""
        records = {
            "windows_event_security": [
                # Process at T0+5m with no preceding logon — within grace period
                _record(
                    "windows_event_security",
                    {
                        "EventID": 4688,
                        "SubjectLogonId": "0x1a2b3c",
                    },
                    ts=T0 + timedelta(minutes=5),
                ),
            ]
        }
        scenario = _make_scenario()
        scorer = CausalityScorer()
        result = scorer._score_causal_ordering(records, scenario)
        # Within grace period → no measurable causal pair contract.
        assert result.score is None
        assert result.skipped

    def test_dns_rule_handles_non_numeric_zeek_conn_port(self):
        """Non-numeric zeek_conn id.resp_p should not crash exclude_ports evaluation."""
        base = T0 + self._AFTER_GRACE
        records = {
            "zeek_dns": [
                _record(
                    "zeek_dns",
                    {
                        "rcode_name": "NOERROR",
                        "answers": ["93.184.216.34"],
                    },
                    ts=base,
                ),
            ],
            "zeek_conn": [
                _record(
                    "zeek_conn",
                    {
                        "proto": "tcp",
                        "id.resp_h": "93.184.216.34",
                        "id.resp_p": "not-a-port",
                    },
                    ts=base + timedelta(seconds=5),
                ),
            ],
        }
        scenario = _make_scenario()
        scorer = CausalityScorer()
        result = scorer._score_causal_ordering(records, scenario)
        assert result.score == 100.0

    def test_ecar_weak_login_rule_skips_later_matching_login(self):
        """A later weak-key login match is not enough to prove process inversion."""
        base = T0 + self._AFTER_GRACE
        records = {
            "ecar": [
                _record(
                    "ecar",
                    {
                        "object": "PROCESS",
                        "action": "CREATE",
                        "principal": "jsmith",
                        "hostname": "WS-01",
                    },
                    ts=base,
                ),
                _record(
                    "ecar",
                    {
                        "object": "USER_SESSION",
                        "action": "LOGIN",
                        "principal": "jsmith",
                        "hostname": "WS-01",
                    },
                    ts=base + timedelta(minutes=5),
                ),
            ]
        }
        scenario = _make_scenario()
        scorer = CausalityScorer()
        result = scorer._score_causal_ordering(records, scenario)
        assert result.score is None
        assert result.skipped

    def test_dns_weak_rule_skips_later_matching_answer(self):
        """A later DNS answer may be cache/static-IP behavior, not a TCP inversion."""
        base = T0 + self._AFTER_GRACE
        records = {
            "zeek_conn": [
                _record(
                    "zeek_conn",
                    {
                        "proto": "tcp",
                        "id.resp_h": "93.184.216.34",
                        "id.resp_p": 443,
                    },
                    ts=base,
                ),
            ],
            "zeek_dns": [
                _record(
                    "zeek_dns",
                    {
                        "rcode_name": "NOERROR",
                        "answers": ["93.184.216.34"],
                    },
                    ts=base + timedelta(minutes=5),
                ),
            ],
        }
        scenario = _make_scenario()
        scorer = CausalityScorer()
        result = scorer._score_causal_ordering(records, scenario)
        assert result.score is None
        assert result.skipped

    def test_kerberos_domain_logon_weak_rule_skips_later_matching_tgt(self):
        """A later user TGT on a DC is not proof a target-host 4624 is inverted."""
        base = T0 + self._AFTER_GRACE
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {
                        "EventID": 4624,
                        "Computer": "WS-01",
                        "TargetUserName": "jsmith",
                    },
                    ts=base,
                ),
                _record(
                    "windows_event_security",
                    {
                        "EventID": 4768,
                        "Computer": "DC-01",
                        "TargetUserName": "jsmith",
                    },
                    ts=base + timedelta(minutes=5),
                ),
            ]
        }
        scenario = _make_scenario()
        scorer = CausalityScorer()
        result = scorer._score_causal_ordering(records, scenario)
        assert result.score is None
        assert result.skipped

    def test_kerberos_service_ticket_weak_rule_skips_later_matching_tgt(self):
        """A cached-ticket 4769 is not inverted just because a matching 4768 appears later."""
        base = T0 + self._AFTER_GRACE
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {
                        "EventID": 4769,
                        "Computer": "DC-01",
                        "TargetUserName": "jsmith",
                    },
                    ts=base,
                ),
                _record(
                    "windows_event_security",
                    {
                        "EventID": 4768,
                        "Computer": "DC-01",
                        "TargetUserName": "jsmith",
                    },
                    ts=base + timedelta(minutes=5),
                ),
            ]
        }
        scenario = _make_scenario()
        scorer = CausalityScorer()
        result = scorer._score_causal_ordering(records, scenario)
        assert result.score is None
        assert result.skipped

    def test_causal_ordering_counts_failures_after_sample_cap(self):
        """Failures beyond the diagnostic sample cap still count against the score."""
        base = T0 + self._AFTER_GRACE
        windows_records = []
        for idx in range(20):
            logon_id = f"0xbad{idx:x}"
            windows_records.extend(
                [
                    _record(
                        "windows_event_security",
                        {"EventID": 4634, "TargetLogonId": logon_id},
                        ts=base + timedelta(minutes=idx),
                    ),
                    _record(
                        "windows_event_security",
                        {"EventID": 4624, "TargetLogonId": logon_id},
                        ts=base + timedelta(minutes=idx, seconds=30),
                    ),
                ]
            )
        for idx in range(5):
            logon_id = f"0xgood{idx:x}"
            windows_records.extend(
                [
                    _record(
                        "windows_event_security",
                        {"EventID": 4624, "TargetLogonId": logon_id},
                        ts=base + timedelta(hours=1, minutes=idx),
                    ),
                    _record(
                        "windows_event_security",
                        {"EventID": 4634, "TargetLogonId": logon_id},
                        ts=base + timedelta(hours=1, minutes=idx, seconds=30),
                    ),
                ]
            )
        records = {"windows_event_security": windows_records}
        scenario = _make_scenario()
        scorer = CausalityScorer()

        result = scorer._score_causal_ordering(records, scenario)

        assert result.score == 20.0
        assert result.details == "5/25 causal pairs correctly ordered"
        assert result.sample_failures is not None
        assert len(result.sample_failures) == 10

    def test_non_string_principal_does_not_raise(self):
        """Malformed principal values should not crash exclusion checks."""
        base = T0 + self._AFTER_GRACE
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {"EventID": 4624, "TargetLogonId": "0x1a2b3c"},
                    ts=base,
                ),
            ],
            "ecar": [
                _record(
                    "ecar",
                    {"event_type": "PROCESS", "action": "CREATE", "principal": {"name": "bad"}},
                    ts=base + timedelta(seconds=10),
                ),
            ],
        }
        scenario = _make_scenario()
        scorer = CausalityScorer()
        result = scorer._score_causal_ordering(records, scenario)
        assert result.score is None
        assert result.skipped


class TestTimingPlausibility:
    def test_reasonable_rate(self):
        """Reasonable event rate → plausible."""
        timestamps = [T0 + timedelta(seconds=i * 10) for i in range(10)]
        records = {
            "windows_event_security": [
                _record("windows_event_security", {"TargetUserName": "jsmith"}, ts=t)
                for t in timestamps
            ]
        }
        scorer = TemporalRealismScorer()
        result = scorer._score_rate_plausibility(records)
        assert result.score == 100.0

    def test_impossible_rate(self):
        """50 events in 1 second → implausible."""
        timestamps = [T0 + timedelta(milliseconds=i * 20) for i in range(50)]
        records = {
            "windows_event_security": [
                _record("windows_event_security", {"TargetUserName": "jsmith"}, ts=t)
                for t in timestamps
            ]
        }
        scorer = TemporalRealismScorer()
        result = scorer._score_rate_plausibility(records)
        assert result.score < 100.0

    def test_windows_process_projections_count_one_action_across_sources(self, tmp_path: Path):
        windows = [
            _record(
                "windows_event_security",
                {
                    "Computer": "workstation",
                    "TargetUserName": "jsmith",
                    "EventID": 4688,
                    "NewProcessId": hex(pid),
                },
                ts=T0 + timedelta(milliseconds=25),
            )
            for pid in range(100, 120)
        ]
        endpoint = [
            _record(
                "ecar",
                {
                    "hostname": "workstation",
                    "principal": "jsmith",
                    "object": "PROCESS",
                    "action": "CREATE",
                    "pid": pid,
                },
                ts=T0,
            )
            for pid in range(100, 120)
        ]
        records = {"windows_event_security": windows, "ecar": endpoint}
        scorer = TimingScorer()
        expected = scorer._score_rate_plausibility(records)
        assert expected.score == 100
        workspace = EvaluationWorkspace(1, tmp_path)
        try:
            with evaluation_workspace(workspace):
                statistics = IngestionStatistics(_make_scenario())
                for source, rows in records.items():
                    for record in rows:
                        statistics.consume(source, record)
                workspace.shared["statistics"] = statistics
                assert scorer._score_rate_plausibility(records) == expected
        finally:
            workspace.close()
        endpoint.append(endpoint[0])
        assert scorer._score_rate_plausibility(records).score == 0

    def test_shared_account_name_has_an_independent_budget_per_endpoint(
        self, tmp_path: Path
    ) -> None:
        records = {
            "ecar": [
                _record(
                    "ecar",
                    {
                        "hostname": hostname,
                        "principal": "scheduled-worker",
                        "object": "PROCESS",
                        "action": "CREATE",
                    },
                    ts=T0 + timedelta(milliseconds=i * 20),
                )
                for hostname in ("server-a.example.test", "server-b.example.test")
                for i in range(15)
            ]
        }
        scorer = TimingScorer()
        expected = scorer._score_rate_plausibility(records)
        assert expected.score == 100

        workspace = EvaluationWorkspace(1, tmp_path)
        try:
            with evaluation_workspace(workspace):
                statistics = IngestionStatistics(_make_scenario())
                for record in records["ecar"]:
                    statistics.consume("ecar", record)
                workspace.shared["statistics"] = statistics
                assert scorer._score_rate_plausibility(records) == expected
        finally:
            workspace.close()

    def test_lifecycle_teardown_fanout_not_user_action_rate(self):
        """Many teardown records in a small window should not count as user actions."""
        timestamps = [T0 + timedelta(milliseconds=i * 100) for i in range(25)]
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {"TargetUserName": "jsmith", "EventID": 4689},
                    ts=t,
                )
                for t in timestamps
            ]
            + [
                _record(
                    "windows_event_security",
                    {"TargetUserName": "jsmith", "EventID": 4634},
                    ts=T0 + timedelta(seconds=3),
                )
            ],
            "ecar": [
                _record(
                    "ecar",
                    {
                        "principal": "jsmith",
                        "object": "USER_SESSION",
                        "action": "LOGOUT",
                    },
                    ts=T0 + timedelta(seconds=3, milliseconds=200),
                )
            ],
        }
        scorer = TemporalRealismScorer()
        result = scorer._score_rate_plausibility(records)
        assert result.score is None and result.skipped


class TestEndToEnd:
    def test_returns_full_dimension_score(self):
        """Full scorer returns DimensionScore with expected sub-scores."""
        scenario = _make_scenario()
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {"TargetUserName": "jsmith", "EventID": 4624},
                    ts=T0 + timedelta(minutes=i * 10),
                )
                for i in range(10)
            ]
        }
        scorer = TemporalRealismScorer()
        result = scorer.score(records, scenario)
        assert result.number == 4
        assert result.name == "Timing"
        assert result.weight == 0.20
        assert result.score is not None
        assert len(result.sub_scores) == 6
        sub_keys = {s.key for s in result.sub_scores}
        assert "diurnal_pattern" in sub_keys
        assert "attack_chain_timing" in sub_keys
        assert "rate_plausibility" in sub_keys
