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

"""Tests for Plausibility and Timing sub-scores (merged from noise_realism)."""

from datetime import UTC, datetime, timedelta

import pytest

from evidenceforge.evaluation.parsers import ParsedRecord
from evidenceforge.evaluation.pillars.plausibility import (
    PlausibilityScorer,
    _extract_event_type,
)
from evidenceforge.evaluation.pillars.timing import TimingScorer
from evidenceforge.evaluation.visibility import VisibilityModel

# Alias for tests that use the old NoiseRealismScorer name
NoiseRealismScorer = PlausibilityScorer


T0 = datetime(2024, 1, 15, 10, 0, 0, tzinfo=UTC)


def _record(fmt: str, fields: dict, ts: datetime | None = None) -> ParsedRecord:
    return ParsedRecord(source_format=fmt, raw="test", fields=fields, timestamp=ts)


def _make_scenario(intensity="high", storyline_count=5):
    from evidenceforge.models.scenario import (
        BaselineActivity,
        Environment,
        OutputSpec,
        Scenario,
        StorylineEvent,
        System,
        TimeWindow,
        User,
    )

    storyline = [
        StorylineEvent(
            id=f"evt-test-{i + 1}",
            time=f"+{i + 1}h",
            actor="jsmith",
            system="WS-01",
            activity="Execute command",
            events=[{"type": "process", "process_name": "cmd.exe"}],
        )
        for i in range(storyline_count)
    ]

    return Scenario(
        name="test",
        description="Test",
        environment=Environment(
            description="Test",
            users=[
                User(
                    username="jsmith",
                    full_name="J",
                    email="j@x.com",
                    persona="",
                    primary_system="WS-01",
                ),
                User(
                    username="admin",
                    full_name="A",
                    email="a@x.com",
                    persona="",
                    primary_system="SRV-01",
                ),
            ],
            systems=[
                System(hostname="WS-01", ip="10.0.10.50", os="Windows 10", type="workstation"),
                System(hostname="SRV-01", ip="10.0.20.10", os="Linux Ubuntu", type="server"),
            ],
        ),
        time_window=TimeWindow(start=T0, duration="8h"),
        baseline_activity=BaselineActivity(
            description="Normal",
            intensity=intensity,
            variation="low",
        ),
        storyline=storyline if storyline_count > 0 else [],
        output=OutputSpec(
            logs=[{"format": "windows_event_security"}, {"format": "ecar"}],
            destination="./out",
        ),
    )


class TestVolumeAdequacy:
    def test_visible_records_share_source_scope_and_unit(self):
        from evidenceforge.evaluation.context import EvaluationContext
        from evidenceforge.evaluation.ground_truth_agreement import GroundTruthAgreementResult
        from evidenceforge.events.ground_truth import GroundTruthDocument
        from evidenceforge.generation.intent_ledger import AuthoredIntentLedger

        scenario = _make_scenario(intensity="low", storyline_count=2)
        scenario.red_herrings = [scenario.storyline.pop().model_copy(update={"id": "decoy"})]
        campaign, herring = AuthoredIntentLedger.from_scenario(scenario).intents
        rows = [_record("web_access", {"status_code": 200}, ts=T0) for _ in range(410)]
        other = _record("web_access", {"status_code": 200}, ts=T0)
        other.source_host = "unrelated"
        records = {
            "web_access": [*rows, other],
            "email_artifacts": [_record("email_artifacts", {})],
        }
        context = EvaluationContext(
            ground_truth=GroundTruthDocument.model_construct(schema_version=5),
            ground_truth_agreement={
                "result": GroundTruthAgreementResult(score=100, actions=[]),
                "bindings": {
                    campaign.intent_id: [rows[0], rows[0], rows[1]],
                    herring.intent_id: [rows[1], rows[2], rows[2]],
                },
            },
        )
        scorer = TimingScorer()
        result = scorer._score_volume_adequacy(records, scenario, context)
        assert result.score == 100
        assert "407 background / 2 distinct visible campaign" in result.details
        assert "1 red-herring" in result.details
        from evidenceforge.evaluation.policy import PolicySource, resolve_policy
        from evidenceforge.models.evaluation_policy import EvaluationSettings

        native = result.measurement
        ratio = native["background_per_campaign"]
        for target, expected in ((ratio, 100), (ratio / 0.75, 50), (ratio * 2, 0)):
            policy = EvaluationSettings.model_validate(
                {"checks": {"timing.volume_adequacy": {"reference": {"full_credit_ratio": target}}}}
            )
            scorer.policy = resolve_policy(PolicySource(settings=policy), "low")
            measured = scorer._score_volume_adequacy(records, scenario, context)
            assert measured.score == pytest.approx(expected)
            assert measured.measurement == native
        scorer.policy = None
        context.ground_truth_agreement["bindings"][campaign.intent_id] = rows[:200]
        result = scorer._score_volume_adequacy(records, scenario, context)
        assert result.score == 0
        assert "210 background / 200 distinct visible campaign" in result.details

        context.ground_truth_agreement["result"].uncertain_http_intents = [campaign.intent_id]
        volume = scorer._score_volume_adequacy(records, scenario, context)
        assert volume.skipped and volume.score is None
        assert "historical ledger labels" in volume.details
        anomaly = PlausibilityScorer()._score_anomaly_rate(records, scenario, context)
        assert anomaly.skipped and anomaly.score is None
        assert "0/211" in anomaly.details
        assert "uncertain HTTP intent ownership" in anomaly.details

    def test_no_observed_campaign_is_unmeasured(self):
        result = TimingScorer()._score_volume_adequacy({}, _make_scenario(storyline_count=0))
        assert result.score is None and result.skipped


class TestUserDiversity:
    def test_proxy_principals_and_human_observations(self) -> None:
        from evidenceforge.evaluation._shared import ScenarioPrincipals, _extract_username
        from evidenceforge.evaluation.pillars.timing import _group_by_user

        scenario = _make_scenario()
        scenario.environment.domain = "staff.example.org"
        scenario.environment.netbios_domain = "STAFF"
        principals = ScenarioPrincipals.from_scenario(scenario)
        navigation = {
            "username": r"STAFF\jsmith",
            "method": "GET",
            "url": "https://portal.example.org/home",
            "user_agent": "Mozilla/5.0",
            "status_code": 200,
        }
        rows = [
            _record("proxy_access", {**navigation, **overrides}, ts=T0)
            for overrides in [
                {},
                {"username": "jsmith@staff.example.org"},
                {"method": "CONNECT"},
                {"referrer": "https://portal.example.org/home"},
                {"url": "https://portal.example.org/app.js"},
                {"username": r"FOREIGN\jsmith"},
                {"username": "-"},
                {"user_agent": "sync-client"},
                {"status_code": 407},
            ]
        ]
        assert (
            _extract_username(rows[0], principals)
            == _extract_username(rows[1], principals)
            == "jsmith"
        )
        assert _extract_username(rows[5], principals) == r"foreign\jsmith"
        users, sources = _group_by_user({"proxy_access": rows}, principals)
        assert users == {"jsmith": [T0, T0]} and sources["jsmith"] == {"proxy_access": 2}
        diversity = PlausibilityScorer()._score_user_diversity({"proxy_access": rows}, principals)
        assert diversity.skipped and diversity.score is None
        burstiness = TimingScorer()._score_burstiness(users)
        assert burstiness.skipped and burstiness.score is None

    def test_diverse_users(self):
        """Users with different event-type distributions should score well."""
        records = {
            "windows_event_security": [
                # jsmith: mostly logons
                _record(
                    "windows_event_security",
                    {"TargetUserName": "jsmith", "EventID": 4624},
                    ts=T0 + timedelta(seconds=i),
                )
                for i in range(20)
            ]
            + [
                # admin: mostly processes
                _record(
                    "windows_event_security",
                    {"TargetUserName": "admin", "EventID": 4688},
                    ts=T0 + timedelta(seconds=i),
                )
                for i in range(20)
            ],
        }
        scorer = PlausibilityScorer()
        result = scorer._score_user_diversity(records)
        # Different event types → low similarity → good score
        assert result.score >= 50.0

    def test_identical_users(self):
        """Users with identical event-type distributions should score poorly."""
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {"TargetUserName": "jsmith", "EventID": 4624},
                    ts=T0 + timedelta(seconds=i),
                )
                for i in range(20)
            ]
            + [
                _record(
                    "windows_event_security",
                    {"TargetUserName": "admin", "EventID": 4624},
                    ts=T0 + timedelta(seconds=i),
                )
                for i in range(20)
            ],
        }
        scorer = PlausibilityScorer()
        result = scorer._score_user_diversity(records)
        # Same event types → high similarity → low score
        assert result.score < 50.0


class TestActivityPlausibility:
    def test_correct_os_content(self):
        """Windows paths in Windows events should be plausible."""
        scenario = _make_scenario()
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {
                        "Computer": "WS-01",
                        "EventID": 4688,
                        "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
                    },
                    ts=T0,
                ),
            ],
        }
        enabled = {"windows_event_security", "ecar"}
        vis = VisibilityModel(scenario, enabled)
        scorer = PlausibilityScorer()
        result = scorer._score_value_plausibility(records, vis)
        assert result.score == 100.0

    def test_wrong_os_paths(self):
        """Linux paths in Windows events should be implausible."""
        scenario = _make_scenario()
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {
                        "Computer": "WS-01",
                        "EventID": 4688,
                        "NewProcessName": "/usr/bin/python3",
                    },
                    ts=T0,
                ),
            ],
        }
        enabled = {"windows_event_security", "ecar"}
        vis = VisibilityModel(scenario, enabled)
        scorer = PlausibilityScorer()
        result = scorer._score_value_plausibility(records, vis)
        assert result.score < 100.0


class TestAnomalyRate:
    def test_source_decisions_and_reference_population(self) -> None:
        scenario = _make_scenario()
        scenario.baseline_activity.suspicious_noise = "low"
        records = [
            _record(
                "proxy_access", {"status_code": status, "method": "GET", "proxy_action": decision}
            )
            for status, decision, count in [
                (200, "forward", 960),
                (200, "tunnel-setup", 1000),
                (407, "auth-required", 10),
                (403, "deny", 5),
                (502, "gateway-error", 10),
                (500, "ssl-inspect", 15),
            ]
            for _ in range(count)
        ]
        scorer = PlausibilityScorer()
        result = scorer._score_anomaly_rate({"proxy_access": records}, scenario)
        assert result.score == 100
        for expected in (
            "30/1000",
            "challenge 10",
            "gateway_failure 10",
            "origin_failure 15",
            "policy_denial 5",
        ):
            assert expected in result.details
        clean = scorer._score_anomaly_rate({"proxy_access": records[:960]}, scenario)
        assert clean.score == 0

    def test_missing_reference_reports_measured_rate(self) -> None:
        scenario = _make_scenario()
        result = PlausibilityScorer()._score_anomaly_rate(
            {
                "web_access": [
                    _record("web_access", {"status_code": status})
                    for status in [200] * 97 + [403] * 3
                ]
            },
            scenario,
        )
        assert result.skipped and result.score is None
        assert "3/100" in result.details and "web_access" in result.details

    def test_noise_and_source_mix_select_independent_reference(self) -> None:
        from evidenceforge.evaluation.anomaly_calibration import anomaly_reference_band

        low, _ = anomaly_reference_band("low", {"proxy_access": 800, "windows_event_security": 200})
        medium, _ = anomaly_reference_band(
            "medium", {"proxy_access": 800, "windows_event_security": 200}
        )
        proxy_only, _ = anomaly_reference_band("low", {"proxy_access": 1000})
        assert low and medium and proxy_only
        assert low != medium and low != proxy_only
        assert anomaly_reference_band("low", {"proxy_access": 2})[0] is None

    def test_large_sample_is_deterministic_and_order_independent(self):
        """Large anomaly samples should not depend on global RNG or traversal order."""
        from evidenceforge.evaluation.anomaly import detect_anomalies

        scenario = _make_scenario()
        web_records = [
            ParsedRecord(
                source_format="web_access",
                raw=f"request-{i}",
                fields={"status_code": 500 if i % 17 == 0 else 200},
                timestamp=T0 + timedelta(seconds=i),
                line_number=i + 1,
            )
            for i in range(6000)
        ]

        first = detect_anomalies({"web_access": web_records}, scenario)
        second = detect_anomalies({"web_access": list(reversed(web_records))}, scenario)

        assert first == second
        assert first[1] == 5000


class TestEventTypeExtraction:
    def test_windows(self):
        r = _record("windows_event_security", {"EventID": 4634})
        assert _extract_event_type(r) == "win_4634"

    def test_windows_4624_by_logon_type(self):
        r = _record("windows_event_security", {"EventID": 4624, "LogonType": 3})
        assert _extract_event_type(r) == "win_4624_type3"

    def test_windows_4688_categorized(self):
        r = _record(
            "windows_event_security",
            {
                "EventID": 4688,
                "NewProcessName": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            },
        )
        assert _extract_event_type(r) == "win_4688_browser"

    def test_ecar(self):
        r = _record("ecar", {"object": "PROCESS", "action": "CREATE", "image_path": "/usr/bin/git"})
        assert _extract_event_type(r) == "ecar_PROCESS_CREATE_dev_tool"

    def test_ecar_non_process(self):
        r = _record("ecar", {"object": "FILE", "action": "CREATE"})
        assert _extract_event_type(r) == "ecar_FILE_CREATE"

    def test_bash(self):
        r = _record("bash_history", {"command": "ls -la /tmp"})
        assert _extract_event_type(r) == "bash_ls"


class TestEndToEnd:
    def test_returns_full_dimension_score(self):
        scenario = _make_scenario()
        records = {
            "windows_event_security": [
                _record(
                    "windows_event_security",
                    {
                        "Computer": "WS-01",
                        "EventID": 4624,
                        "TargetUserName": "jsmith",
                    },
                    ts=T0 + timedelta(minutes=i),
                )
                for i in range(20)
            ],
        }
        scorer = PlausibilityScorer()
        result = scorer.score(records, scenario)
        assert result.number == 2
        assert result.name == "Plausibility"
        assert result.weight == 0.2
        assert result.score is not None
        assert len(result.sub_scores) == 7
        ids = next(score for score in result.sub_scores if score.key == "ids_integrity")
        assert ids.skipped
