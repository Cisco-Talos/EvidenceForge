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

"""Tests for TemporalRealismScorer._score_attack_chain_timing and _score_diurnal_pattern."""

from datetime import UTC, datetime, timedelta

import pytest

from evidenceforge.evaluation.parsers import ParsedRecord
from evidenceforge.evaluation.pillars.timing import TimingScorer as TemporalRealismScorer
from evidenceforge.utils.time import resolve_time_window

# Monday 2024-01-15, 10:00 UTC — weekday() == 0 (Mon), hour == 10
T0 = datetime(2024, 1, 15, 10, 0, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _rec(fmt: str, fields: dict, ts: datetime | None = None) -> ParsedRecord:
    return ParsedRecord(source_format=fmt, raw="test", fields=fields, timestamp=ts)


def _make_scenario(storyline=None, personas=True, work_hours="9am-5pm"):
    """Return a minimal Scenario.  Same pattern as test_eval_temporal.py."""
    from evidenceforge.models.scenario import (
        BaselineActivity,
        Environment,
        OutputSpec,
        Persona,
        Scenario,
        StorylineEvent,
        System,
        TimeWindow,
        User,
    )

    persona_list = (
        [
            Persona(
                name="analyst",
                description="Analyst",
                typical_activities=["browsing"],
                work_hours=work_hours,
            )
        ]
        if personas
        else []
    )

    return Scenario(
        name="test",
        description="Test",
        environment=Environment(
            description="Test",
            users=[
                User(
                    username="jsmith",
                    full_name="J Smith",
                    email="j@x.com",
                    persona="analyst" if personas else None,
                    primary_system="WS-01",
                )
            ],
            systems=[
                System(hostname="WS-01", ip="10.0.10.50", os="Windows 10", type="workstation"),
            ],
        ),
        personas=persona_list,
        time_window=TimeWindow(start=T0, duration="8h"),
        baseline_activity=BaselineActivity(description="Normal", intensity="low", variation="low"),
        storyline=[StorylineEvent(**e) for e in (storyline or [])],
        output=OutputSpec(
            logs=[{"format": "windows_event_security"}],
            destination="./out",
        ),
    )


def _storyline_event(offset_seconds: int, activity: str, idx: int = 0) -> dict:
    """Build a minimal StorylineEvent dict for _make_scenario(storyline=[...])."""
    ts = T0 + timedelta(seconds=offset_seconds)
    return {
        "id": f"evt-{idx}",
        "time": ts.isoformat(),
        "actor": "jsmith",
        "system": "WS-01",
        "activity": activity,
        "events": [{"type": "process", "process_name": "cmd.exe"}],
    }


# ---------------------------------------------------------------------------
# _score_attack_chain_timing
# ---------------------------------------------------------------------------


class TestAttackChainTiming:
    def test_unrelated_steps_do_not_acquire_implicit_deadlines(self):
        for gap in (0, 2, 60, 32700):
            scenario = _make_scenario(
                storyline=[
                    _storyline_event(0, "Initial access", 0),
                    _storyline_event(gap, "exfiltration lateral_movement", 1),
                ]
            )
            result = TemporalRealismScorer()._score_attack_chain_timing(scenario)
            assert result.skipped and result.score is None

    def test_typed_parent_order_is_checked(self):
        for child_time, expected in ((2, 100.0), (-2, 0.0)):
            parent = _storyline_event(0, "Any prose", 0)
            parent["events"][0]["process_ref"] = "parent"
            child = _storyline_event(child_time, "Different prose", 1)
            child["events"][0]["parent_ref"] = "parent"
            scenario = _make_scenario(storyline=[parent, child])
            result = TemporalRealismScorer()._score_attack_chain_timing(scenario)
            assert result.score == expected and not result.skipped

    def test_empty_storyline_is_unmeasured(self):
        result = TemporalRealismScorer()._score_attack_chain_timing(_make_scenario([]))
        assert result.skipped and result.score is None
        assert result.key == "attack_chain_timing" and result.weight == 0.15


# ---------------------------------------------------------------------------
# _score_diurnal_pattern
# ---------------------------------------------------------------------------


class TestDiurnalPattern:
    @pytest.mark.parametrize("duration", ["48h", "168h"])
    @pytest.mark.parametrize(
        ("work_count", "off_count", "minimum"), [(18, 1, 95), (1, 1, 0), (1, 18, 0)]
    )
    def test_uses_collection_exposure(
        self, duration: str, work_count: int, off_count: int, minimum: int
    ) -> None:
        scenario = _make_scenario(personas=True, work_hours="9am-5pm")
        scenario.time_window.start = T0.replace(hour=6) + timedelta(days=1)
        scenario.time_window.duration = duration
        start, end = resolve_time_window(scenario.time_window)
        hours = set(scenario.personas[0].work_hours_parsed["hours"])
        events = []
        cursor = start
        while cursor < end:
            count = work_count if cursor.weekday() < 5 and cursor.hour in hours else off_count
            events.extend(cursor + timedelta(minutes=minute) for minute in range(count))
            cursor += timedelta(hours=1)

        scorer = TemporalRealismScorer()
        score = scorer._score_diurnal_pattern({"jsmith": events}, scenario)
        # Warmup or post-window records must not extend the exposure.
        outside = [start - timedelta(hours=1)] * 100 + [end] * 100
        assert scorer._score_diurnal_pattern({"jsmith": events + outside}, scenario) == score
        assert score.score is not None
        if minimum:
            assert score.score > minimum
        else:
            assert score.score < 50

    def test_partial_hours_and_dst_fold_weight_actual_exposure(self, monkeypatch) -> None:
        scenario = _make_scenario()
        from evidenceforge.models.scenario import Timezone

        scenario.environment.timezone = Timezone(default="America/New_York")
        scenario.time_window.start = datetime(2024, 11, 3, 5, 30, tzinfo=UTC)
        scenario.time_window.duration = "34h15m"
        expected = {}

        def divergence(_observed, reference):
            expected.update(reference)
            return 0.0

        monkeypatch.setattr(
            "evidenceforge.evaluation.pillars.timing._jensen_shannon_2d", divergence
        )
        events = [scenario.time_window.start + timedelta(minutes=i) for i in range(40)]
        result = TemporalRealismScorer()._score_diurnal_pattern({"jsmith": events}, scenario)
        assert result.score == 100
        assert expected[6, 1] / expected[6, 2] == pytest.approx(1.5)
        assert expected[0, 10] / expected[0, 9] == pytest.approx(0.75)

    def test_short_collection_is_skipped(self) -> None:
        scenario = _make_scenario()
        events = [T0 + timedelta(hours=i) for i in range(36)]
        result = TemporalRealismScorer()._score_diurnal_pattern({"jsmith": events}, scenario)
        assert result.skipped is True
        assert result.score is None

    def test_diurnal_diagnostics_count_human_minutes_in_client_local_time(self) -> None:
        from evidenceforge.models.scenario import Timezone

        scenario = _make_scenario()
        scenario.time_window.duration = "24h"
        scenario.environment.timezone = Timezone(
            default="UTC", systems={"WS-*": "America/Los_Angeles"}
        )
        navigation = {
            "username": "jsmith",
            "method": "GET",
            "url": "https://portal.example/home",
            "status_code": 200,
            "user_agent": "Mozilla/5.0",
            "client_ip": "10.0.10.50",
        }
        proxy = [
            _rec("proxy_access", navigation, T0 + timedelta(minutes=minute, seconds=second))
            for minute in range(15)
            for second in (0, 7)
        ]
        login = [
            _rec(
                "windows_event_security",
                {"EventID": 4624, "LogonType": 2, "TargetUserName": "jsmith"},
                T0 + timedelta(hours=7, minutes=minute),
            )
            for minute in range(20)
        ]
        audit = _rec("windows_event_security", {"EventID": 4634, "TargetUserName": "jsmith"}, T0)
        records = {"proxy_access": proxy, "windows_event_security": [*login, audit]}
        result = TemporalRealismScorer().score(records, scenario)
        detail = next(sub.details for sub in result.sub_scores if sub.key == "diurnal_pattern")
        assert "jsmith scored" in detail and "15/35 active minutes off shift" in detail
        assert "Mon 09:00 America/Los_Angeles" in detail
        assert "proxy_access (30), windows_event_security (20)" in detail
        report = result.supplementary["diurnal_pattern"]
        assert report["modeled_users"] == 1 and report["below_minimum"] == 0
        (actor,) = report["lowest_scoring_users"]
        assert (actor["user"], actor["timezone"]) == ("jsmith", "America/Los_Angeles")
        assert (actor["active_minutes"], actor["off_shift_minutes"]) == (35, 15)
        assert actor["source_observations"] == {"proxy_access": 30, "windows_event_security": 20}
        assert actor["busiest_local_hours"] == [
            {"weekday": "Mon", "hour": 9, "active_minutes": 20, "on_shift": True},
            {"weekday": "Mon", "hour": 2, "active_minutes": 15, "on_shift": False},
        ]
        from evidenceforge.evaluation.anomaly import detect_anomalies

        assert detect_anomalies({"proxy_access": proxy}, scenario) == (30, 30)

    @pytest.mark.parametrize("has_personas", [True, False])
    def test_missing_population_is_unmeasured(self, has_personas: bool) -> None:
        scenario = _make_scenario(personas=has_personas)
        scenario.time_window.duration = "72h"
        result = TemporalRealismScorer()._score_diurnal_pattern({}, scenario)
        assert result.key == "diurnal_pattern"
        assert result.skipped
        assert result.score is None


def test_process_reference_timing_is_scoped_to_actor_and_system() -> None:
    first = _storyline_event(0, "First parent", 0)
    first["events"][0]["process_ref"] = "worker"
    child = _storyline_event(2, "First child", 1)
    child["events"][0]["parent_ref"] = "worker"
    unrelated = _storyline_event(3600, "Another actor's parent", 2)
    unrelated["actor"] = "someone_else"
    unrelated["events"][0]["process_ref"] = "worker"
    scenario = _make_scenario(storyline=[first, child, unrelated])
    assert TemporalRealismScorer()._score_attack_chain_timing(scenario).score == 100


def test_diurnal_reference_uses_local_shift_start_day(monkeypatch: pytest.MonkeyPatch) -> None:
    scenario = _make_scenario(work_hours="22:00-06:00")
    scenario.personas[0].work_timezone = "Asia/Tokyo"
    scenario.personas[0].work_days = ["fri"]
    start = datetime(2026, 8, 7, 12, tzinfo=UTC)
    scenario.time_window.start = start
    scenario.time_window.duration = "48h"
    probabilities = {}

    def capture(observed: dict, reference: dict) -> float:
        probabilities.update(reference)
        assert (5, 2) in observed
        return 0.0

    monkeypatch.setattr("evidenceforge.evaluation.pillars.timing._jensen_shannon_2d", capture)
    events = [start + timedelta(hours=5, minutes=index) for index in range(40)]
    score = TemporalRealismScorer()._score_diurnal_pattern({"jsmith": events}, scenario)
    assert score.score == 100
    assert probabilities[5, 2] == probabilities[4, 23]
    assert probabilities[5, 2] > probabilities[6, 2]


def test_policy_shift_reference_and_divergence_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    from evidenceforge.evaluation.policy import PolicySource, resolve_policy
    from evidenceforge.models.evaluation_policy import EvaluationSettings

    scenario = _make_scenario(personas=True, work_hours="9am-5pm")
    scenario.time_window.start = T0.replace(hour=0)
    scenario.time_window.duration = "168h"
    start, _ = resolve_time_window(scenario.time_window)
    work = set(scenario.personas[0].work_hours_parsed["hours"])
    events = [start + timedelta(minutes=minute) for minute in range(40)]
    observed = {}

    def divergence(observation: dict, reference: dict) -> float:
        observed.update(reference)
        return 0.125

    monkeypatch.setattr("evidenceforge.evaluation.pillars.timing._jensen_shannon_2d", divergence)
    scorer = TemporalRealismScorer()
    for percent, tolerance, expected in ((0, 0.125, 0), (50, 0.25, 50), (100, 1, 87.5)):
        scorer.policy = resolve_policy(
            PolicySource(
                settings=EvaluationSettings.model_validate(
                    {
                        "checks": {
                            "timing.diurnal_pattern": {
                                "reference": {
                                    "on_shift_percent": percent,
                                    "zero_credit_divergence": tolerance,
                                }
                            }
                        }
                    }
                )
            ),
            "low",
        )
        actual = scorer._score_diurnal_pattern({"jsmith": events}, scenario)
        assert actual.score == pytest.approx(expected)
        assert sum(
            weight for (day, hour), weight in observed.items() if day < 5 and hour in work
        ) == pytest.approx(percent / 100)
