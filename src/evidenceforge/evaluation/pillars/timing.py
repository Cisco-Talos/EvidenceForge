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

"""Pillar 4: Timing scoring.

Sub-scores (weights sum to 1.0):
  attack_chain_timing (0.15): Consecutive storyline transitions within plausible bounds.
  burstiness          (0.20): User inter-event times are bursty (CV 1-3), not metronomic.
  system_regularity   (0.15): System processes show appropriate inter-event regularity.
  diurnal_pattern     (0.20): User events cluster within persona work hours/days (2D JSD).
  volume_adequacy     (0.20): Sufficient background noise relative to attack signal.
  rate_plausibility   (0.10): No impossible event rates.
"""

import logging
import statistics
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from typing import Any
from zoneinfo import ZoneInfo

from evidenceforge.evaluation._shared import (
    ScenarioPrincipals,
    _extract_hostname,
    _extract_username,
    _jensen_shannon_2d,
    human_activity_source,
)
from evidenceforge.evaluation.context import EvaluationContext
from evidenceforge.evaluation.dimensions import (
    DimensionScorer,
    ProgressCallback,
    _noop_callback,
    aggregate_sub_scores,
)
from evidenceforge.evaluation.models import PillarScore, SubScore
from evidenceforge.evaluation.parsers import ParsedRecord, RecordCorpus
from evidenceforge.evaluation.storage import (
    append_group,
    bounded_counter_groups,
    bounded_groups,
    bounded_list,
    bounded_set,
    bounded_sorted,
    current_workspace,
    record_identity,
)
from evidenceforge.evaluation.storyline import resolve_storyline
from evidenceforge.models.evaluation_policy import VOLUME_TARGETS
from evidenceforge.models.scenario import Scenario
from evidenceforge.utils.time import get_system_timezone, resolve_time_window, shift_weekday
from evidenceforge.validation.schema import BUILTIN_ACCOUNTS

logger = logging.getLogger(__name__)


_SYSTEM_REGULARITY_SOURCE_RANK = {
    "windows_event_sysmon": 3,
    "windows_event_security": 2,
    "ecar": 1,
    "syslog": 0,
}
_RATE_PLAUSIBILITY_WINDOWS_EVENT_IDS = frozenset(
    {
        4624,  # successful logon
        4625,  # failed logon
        4648,  # explicit credentials
        4688,  # process creation
        4720,  # account created
        4723,  # password change
        4724,  # password reset
        4726,  # account deleted
        4728,  # group membership added
        4729,  # group membership removed
        4732,  # local group membership added
        4733,  # local group membership removed
        4738,  # account changed
        4756,  # universal group membership added
        4757,  # universal group membership removed
        4800,  # workstation locked
        4801,  # workstation unlocked
    }
)


class TimingScorer(DimensionScorer):
    group = "timing"
    number = 4
    name = "Timing"
    weight = 0.20

    def score(
        self,
        records: RecordCorpus,
        scenario: Scenario,
        context: EvaluationContext | None = None,
        progress: ProgressCallback = _noop_callback,
    ) -> PillarScore:
        principals = ScenarioPrincipals.from_scenario(scenario)
        user_events, sources = _group_by_user(records, principals)

        s1 = self.measure(
            "attack_chain_timing",
            "Attack Chain Timing",
            1,
            6,
            progress,
            self._score_attack_chain_timing,
            scenario,
        )

        s2 = self.measure(
            "burstiness", "Human Burstiness", 2, 6, progress, self._score_burstiness, user_events
        )

        s3 = self.measure(
            "system_regularity",
            "System Process Regularity",
            3,
            6,
            progress,
            self._score_system_regularity,
            records,
        )

        diurnal_details: dict = {}
        s4 = self.measure(
            "diurnal_pattern",
            "Diurnal Pattern",
            4,
            6,
            progress,
            self._score_diurnal_pattern,
            user_events,
            scenario,
            sources,
            diurnal_details,
        )

        s5 = self.measure(
            "volume_adequacy",
            "Volume Adequacy",
            5,
            6,
            progress,
            self._score_volume_adequacy,
            records,
            scenario,
            context,
        )

        s6 = self.measure(
            "rate_plausibility",
            "Rate Plausibility",
            6,
            6,
            progress,
            self._score_rate_plausibility,
            records,
            principals,
        )

        sub_scores = [s1, s2, s3, s4, s5, s6]
        dim_score = aggregate_sub_scores(sub_scores)

        return PillarScore(
            number=self.number,
            name=self.name,
            weight=self.weight,
            score=dim_score,
            sub_scores=sub_scores,
            supplementary={"diurnal_pattern": diurnal_details},
        )

    # --- Sub-score 1: Attack Chain Timing ---

    def _score_attack_chain_timing(self, scenario: Scenario) -> SubScore:
        """Check declared causal references, never documentation or list adjacency."""
        resolved = resolve_storyline(scenario.storyline or [], scenario)
        references: dict[tuple[str, str, str], Any] = {}
        for event in resolved:
            for detail in event.sub_details or [event.details]:
                if detail.get("process_ref"):
                    references[(event.actor, event.system, detail["process_ref"])] = event
        pairs: set[tuple[int, int]] = set()
        failures: list[str] = []
        for child in resolved:
            for detail in child.sub_details or [child.details]:
                for field in ("parent_ref", "caller_ref"):
                    reference = detail.get(field)
                    if not reference:
                        continue
                    parent = references.get((child.actor, child.system, reference))
                    if parent is None:
                        failures.append(f"Event {child.index}: unresolved {field} {reference!r}")
                        continue
                    pair = (parent.index, child.index)
                    if pair in pairs:
                        continue
                    pairs.add(pair)
                    if child.time < parent.time:
                        failures.append(
                            f"Events {parent.index}→{child.index}: child precedes its declared {field}"
                        )
        checks = len(pairs) + sum("unresolved" in failure for failure in failures)
        return SubScore(
            name="Attack Chain Timing",
            key="attack_chain_timing",
            weight=0.15,
            score=100.0 * (checks - len(failures)) / checks if checks else None,
            skipped=checks == 0,
            measurement={"correct": checks - len(failures), "typed_relationships": checks},
            details=(
                f"{checks - len(failures)}/{checks} typed causal timing relationships agree; "
                "unrelated adjacent steps impose no implicit deadline"
            ),
            sample_failures=failures[:10],
        )

    # --- Sub-score 2: Human Burstiness ---

    def _score_burstiness(self, user_events: dict[str, list[datetime]]) -> SubScore:
        system_accounts_lower = {a.lower() for a in BUILTIN_ACCOUNTS}
        cv_scores = bounded_list()
        cvs = bounded_list()
        ref = self.references("burstiness")
        low, high = ref["minimum_cv"], ref["maximum_cv"]

        for username, timestamps in user_events.items():
            if username in system_accounts_lower:
                continue
            if len(timestamps) < 30:
                continue

            sorted_ts = bounded_sorted(timestamps)
            deduped = bounded_list((sorted_ts[0],))
            for ts in sorted_ts[1:]:
                if (ts - deduped[-1]).total_seconds() > 5.0:
                    deduped.append(ts)

            if len(deduped) < 20:
                continue

            gaps = bounded_list((right - left).total_seconds() for left, right in pairwise(deduped))
            if len(gaps) < 5:
                continue

            mean_gap = statistics.mean(gaps)
            if mean_gap == 0:
                continue
            cv = statistics.stdev(gaps) / mean_gap

            cvs.append(cv)
            if low <= cv <= high:
                cv_scores.append(100.0)
            elif cv <= low / 2:
                cv_scores.append(0.0)
            elif cv < low:
                cv_scores.append(100.0 * (cv - low / 2) / (low / 2))
            else:
                cv_scores.append(max(0.0, 100.0 * (1.0 - (cv - high) / high)))

        score = statistics.mean(cv_scores) if cv_scores else None
        return SubScore(
            name="Human Burstiness",
            key="burstiness",
            weight=0.20,
            score=score,
            skipped=score is None,
            measurement={"mean_cv": statistics.mean(cvs) if cvs else None, "users": len(cvs)},
            missing_evidence=not cvs,
            details=f"CV scores for {len(cv_scores)} users (target CV {low:g}-{high:g})",
        )

    # --- Sub-score 3: System Process Regularity ---

    def _score_system_regularity(self, records: RecordCorpus) -> SubScore:
        """Measure separate service starts, not pooled multi-source lifecycle rows."""
        workspace = current_workspace()
        ingested = workspace.shared.get("system_regularity") if workspace else None
        if ingested is not None and records is ingested[0]:
            accumulation = ingested[1]
        else:
            accumulation = SystemRegularityAccumulator()
            accounts = {account.lower() for account in BUILTIN_ACCOUNTS}
            for fmt, rows in records.items():
                if fmt not in _SYSTEM_REGULARITY_SOURCE_RANK:
                    continue
                for record in rows:
                    if record.timestamp is not None and _extract_username(record) in accounts:
                        accumulation.consume(
                            fmt, record, _extract_hostname(record), record.timestamp
                        )
        ref = self.references("system_regularity")
        low, high = ref["minimum_cv"], ref["maximum_cv"]
        knee = low / 3
        cvs: list[float] = []
        scores: list[float] = []
        starts = 0
        for (host, rank, key), timestamps in accumulation.streams.items():
            if rank != accumulation.preferred[host]:
                continue
            ordered = bounded_sorted(timestamps)
            starts += len(ordered)
            intervals = [
                (right - left).total_seconds() for left, right in pairwise(ordered) if right > left
            ]
            if len(intervals) < 10:
                continue
            mean = statistics.mean(intervals)
            if mean <= 0:
                continue
            cv = statistics.stdev(intervals) / mean
            cvs.append(cv)
            scores.append(
                100.0
                if (key.startswith("cron:") and cv <= ref["cron_maximum_cv"]) or low <= cv <= high
                else 50.0
                if cv < knee
                else 50 + 50 * (cv - knee) / (low - knee)
                if cv < low
                else max(0.0, 100 * (2 - cv / high))
            )
        return SubScore(
            name="System Process Regularity",
            key="system_regularity",
            weight=0.15,
            score=statistics.mean(scores) if scores else None,
            skipped=not scores,
            missing_evidence=bool(starts) and not scores,
            measurement={
                "mean_cv": statistics.mean(cvs) if cvs else None,
                "streams": len(cvs),
                "starts": starts,
            },
            details=(
                f"{len(cvs)} independently identified service streams, {starts} starts; "
                f"mean interval CV {statistics.mean(cvs):.3f}"
                if cvs
                else f"Insufficient repeated starts per identified service ({starts} observed); "
                "unrelated tasks and lifecycle formats are not pooled"
            ),
        )

    # --- Sub-score 4: Diurnal Pattern ---

    def _score_diurnal_pattern(
        self,
        user_events: dict[str, list[datetime]],
        scenario: Scenario,
        sources: dict | None = None,
        report: dict | None = None,
    ) -> SubScore:
        persona_map = {}
        if scenario.personas:
            persona_map = {p.name: p for p in scenario.personas}

        users = [
            user
            for user in scenario.environment.users
            if user.enabled and user.persona in persona_map
        ]
        if report is not None:
            report.update(
                modeled_users=len(users),
                below_minimum=0,
                without_shift_contrast=0,
                lowest_scoring_users=[],
            )

        start, end = resolve_time_window(scenario.time_window)
        span_hours = (end - start).total_seconds() / 3600
        if span_hours < 24:
            return SubScore(
                name="Diurnal Pattern",
                key="diurnal_pattern",
                weight=0.20,
                score=None,
                skipped=True,
                measurement={"collection_hours": span_hours},
                details=f"Collection spans {span_hours:.1f}h",
            )

        ref = self.references("diurnal_pattern")
        shift_percent = ref["on_shift_percent"]
        exposures = {}
        counted_minutes = off_minutes = 0
        insufficient_users = 0
        user_scores = bounded_list()
        diagnostics: list[dict] = []
        for user in users:
            username = user.username.casefold()
            persona = persona_map[user.persona]
            zone = ZoneInfo(
                persona.work_timezone
                or get_system_timezone(user.primary_system or "", scenario.environment)
            )
            if zone not in exposures:
                exposure: dict[tuple[int, int], float] = defaultdict(float)
                cursor = start
                while cursor < end:
                    local = cursor.astimezone(zone)
                    boundary = min(
                        end, cursor.replace(second=0, microsecond=0) + timedelta(minutes=1)
                    )
                    exposure[local.weekday(), local.hour] += (boundary - cursor).total_seconds()
                    cursor = boundary
                exposures[zone] = exposure
            exposure = exposures[zone]
            observed: dict[tuple[int, int], int] = defaultdict(int)
            last_minute: datetime | None = None
            for ts in bounded_sorted(user_events.get(username, ())):
                if start <= ts < end:
                    minute = ts.replace(second=0, microsecond=0)
                    if minute == last_minute:
                        continue
                    last_minute = minute
                    local_ts = ts.astimezone(zone)
                    observed[local_ts.weekday(), local_ts.hour] += 1
            total = sum(observed.values())
            parsed = persona.effective_work_hours or {}
            hours = parsed.get("hours") or range(8, 18)
            work = {
                (day, hour)
                for day in range(7)
                for hour in hours
                if persona.allows_shift_day(shift_weekday(day, hour, parsed))
            }
            if not (work & exposure.keys()) or not (exposure.keys() - work):
                if report is not None:
                    report["without_shift_contrast"] += 1
                continue
            if total < 30:
                insufficient_users += 1
                if report is not None:
                    report["below_minimum"] += 1
                continue
            work_rate = shift_percent / 100 / len(work)
            off_rate = (100 - shift_percent) / 100 / (168 - len(work))
            weights = {
                bucket: seconds * (work_rate if bucket in work else off_rate)
                for bucket, seconds in exposure.items()
            }
            mass = sum(weights.values())
            reference = {bucket: weight / mass for bucket, weight in weights.items()}
            observed_probabilities = {bucket: count / total for bucket, count in observed.items()}
            jsd = _jensen_shannon_2d(observed_probabilities, reference)
            user_score = max(0.0, 100 * (1 - jsd / ref["zero_credit_divergence"]))
            user_scores.append(user_score)
            counted_minutes += total
            off_minutes += sum(count for bucket, count in observed.items() if bucket not in work)
            if report is not None:
                busiest = sorted(observed, key=lambda bucket: (-observed[bucket], bucket))
                diagnostics.append(
                    {
                        "user": username,
                        "persona": persona.name,
                        "timezone": str(zone),
                        "score": user_score,
                        "active_minutes": total,
                        "off_shift_minutes": sum(
                            count for bucket, count in observed.items() if bucket not in work
                        ),
                        "source_observations": dict((sources or {}).get(username, {}).items()),
                        "busiest_local_hours": [
                            {
                                "weekday": ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")[day],
                                "hour": hour,
                                "active_minutes": observed[day, hour],
                                "on_shift": (day, hour) in work,
                            }
                            for day, hour in busiest[:5]
                        ],
                    }
                )

        details = f"Scored {len(user_scores)} of {len(users)} modeled users with at least 30 active minutes and observable on- and off-shift hours (window-adjusted hour×weekday JSD). Interactive starts, shell commands and unreferred browser navigation count once per user-minute."
        if report is not None:
            lowest = sorted(diagnostics, key=lambda row: (row["score"], row["user"]))[:10]
            report["lowest_scoring_users"] = lowest
            for entry in lowest[:3]:
                peak = entry["busiest_local_hours"][0]
                source_counts = ", ".join(
                    f"{source} ({count})"
                    for source, count in sorted(entry["source_observations"].items())
                )
                details += (
                    f" {entry['user']} scored {entry['score']:.1f} with "
                    f"{entry['off_shift_minutes']}/{entry['active_minutes']} active minutes off shift. "
                    f"The busiest hour was {peak['weekday']} {peak['hour']:02d}:00 {entry['timezone']}."
                )
                if source_counts:
                    details += f" Observations came from {source_counts}."
        score = statistics.mean(user_scores) if user_scores else None
        return SubScore(
            name="Diurnal Pattern",
            key="diurnal_pattern",
            weight=0.20,
            score=score,
            skipped=not user_scores,
            missing_evidence=bool(insufficient_users) and not user_scores,
            measurement={
                "eligible_users": len(user_scores),
                "modeled_users": len(users),
                "active_minutes": counted_minutes,
                "off_shift_minutes": off_minutes,
            },
            details=details,
        )

    # --- Sub-score 5: Volume Adequacy ---

    def _score_volume_adequacy(
        self,
        records: RecordCorpus,
        scenario: Scenario,
        context: EvaluationContext | None = None,
    ) -> SubScore:
        from evidenceforge.evaluation.pillars.ground_truth import prepare_ground_truth_agreement
        from evidenceforge.generation.intent_ledger import AuthoredIntentLedger

        campaign = bounded_set()
        herrings = bounded_set()
        scopes: set[tuple[str, str]] = set()
        uncertain = False
        if context and context.ground_truth and context.ground_truth.schema_version == 5:
            result = prepare_ground_truth_agreement(context, records, scenario)
            uncertain = bool(result.uncertain_http_intents)
            bindings = context.ground_truth_agreement["bindings"]
            intents = AuthoredIntentLedger.from_scenario(scenario).intents
            for intent in intents:
                if intent.section.value != "storyline":
                    continue
                for record in bindings.get(intent.intent_id, ()):
                    campaign.add(record_identity(record))
                    scopes.add(_volume_scope(record))
            for intent in intents:
                if intent.section.value != "red_herring":
                    continue
                for record in bindings.get(intent.intent_id, ()):
                    key = record_identity(record)
                    if _volume_scope(record) in scopes and key not in campaign:
                        herrings.add(key)
        if not campaign:
            return SubScore(
                name="Volume Adequacy",
                key="volume_adequacy",
                weight=0.20,
                score=None,
                skipped=True,
                missing_evidence=bool(scenario.storyline),
                details="No distinct verified campaign records to compare with background",
            )

        workspace = current_workspace()
        statistics = workspace.shared.get("statistics") if workspace else None
        if statistics:
            total_records = sum(statistics.scope_counts.get(scope, 0) for scope in scopes)
        else:
            total_records = sum(
                not record.parse_errors and _volume_scope(record) in scopes
                for fmt in {scope[0] for scope in scopes}
                for record in records.get(fmt, ())
            )
        signal_count = len(campaign)
        noise_count = total_records - signal_count - len(herrings)
        ratio = noise_count / signal_count

        target = self.references("volume_adequacy").get(
            "full_credit_ratio", VOLUME_TARGETS.get(scenario.baseline_activity.intensity, 5000)
        )
        half_target = target / 2

        if ratio >= target:
            score = 100.0
        elif ratio <= half_target:
            score = 0.0
        else:
            score = 100.0 * (ratio - half_target) / (target - half_target)

        return SubScore(
            name="Volume Adequacy",
            key="volume_adequacy",
            weight=0.20,
            score=None if uncertain else score,
            skipped=uncertain,
            missing_evidence=uncertain,
            measurement={
                "background_records": noise_count,
                "campaign_records": signal_count,
                "red_herring_records": len(herrings),
                "background_per_campaign": ratio,
            },
            details=(
                f"{noise_count} background / {signal_count} distinct visible campaign records = {ratio:.2f}:1 (target {target:g}:1 for {scenario.baseline_activity.intensity}). {len(herrings)} red-herring records excluded across {len(scopes)} campaign source/format pairs."
                + (
                    " Counts follow historical ledger labels. Uncertain HTTP intent ownership prevents a volume score."
                    if uncertain
                    else ""
                )
            ),
        )

    # --- Sub-score 6: Rate Plausibility ---

    def _score_rate_plausibility(
        self, records: RecordCorpus, principals: ScenarioPrincipals | None = None
    ) -> SubScore:
        user_events = _group_rate_plausibility_user_events(records, principals)
        ref = self.references("rate_plausibility")
        window_sec, max_per_window = ref["window_seconds"], ref["max_actions"]
        max_gbps = ref["max_gbps"]
        total_checks = 0
        action_count = 0
        transfer_count = 0
        peak_gbps = None
        plausible = 0
        failures: list[str] = []
        system_accounts_lower = {a.lower() for a in BUILTIN_ACCOUNTS}

        for (hostname, username), observations in user_events.items():
            if username in system_accounts_lower:
                continue
            if len(observations) < 2:
                continue

            sorted_ts = _rate_action_timestamps(bounded_sorted(observations))
            window_start = None
            count = 0
            principal = f"'{username}' on {hostname}" if hostname else f"'{username}'"

            def finish_window(
                count: int,
                window_start: datetime,
                principal: str = principal,
                max_per_window: float = max_per_window,
            ) -> None:
                nonlocal total_checks, plausible
                total_checks += 1
                if count <= max_per_window:
                    plausible += 1
                elif len(failures) < 10:
                    failures.append(
                        f"User {principal}: {count} events in {window_sec:g}s window at {window_start}"
                    )

            for timestamp in sorted_ts:
                action_count += 1
                if window_start is None:
                    window_start = timestamp
                elif (timestamp - window_start).total_seconds() > window_sec:
                    finish_window(count, window_start)
                    window_start = timestamp
                    count = 0
                count += 1
            if count:
                finish_window(count, window_start)

        zeek_records = records.get("zeek_conn", []) if records else []
        for record in zeek_records:
            duration = record.fields.get("duration")
            orig_bytes = record.fields.get("orig_bytes")
            if duration and orig_bytes and isinstance(duration, (int, float)) and duration > 0:
                try:
                    speed_gbps = (float(orig_bytes) * 8) / (float(duration) * 1e9)
                    total_checks += 1
                    transfer_count += 1
                    peak_gbps = speed_gbps if peak_gbps is None else max(peak_gbps, speed_gbps)
                    if speed_gbps <= max_gbps:
                        plausible += 1
                    elif len(failures) < 10:
                        failures.append(
                            f"Zeek conn: {speed_gbps:.1f} Gbps transfer (line {record.line_number})"
                        )
                except (ValueError, TypeError):
                    pass

        score = (100.0 * plausible / total_checks) if total_checks > 0 else None
        return SubScore(
            name="Rate Plausibility",
            key="rate_plausibility",
            weight=0.10,
            score=score,
            skipped=score is None,
            measurement={
                "actions": action_count,
                "transfers": transfer_count,
                "peak_gbps": peak_gbps,
            },
            missing_evidence=total_checks == 0,
            details=f"{plausible}/{total_checks} timing checks plausible",
            sample_failures=failures,
        )


# --- Module-level helpers ---


def _volume_scope(record: ParsedRecord) -> tuple[str, str]:
    """A sensor/host's native format, stable across file rotation."""
    return (
        record.source_format,
        record.source_instance or record.source_host or record.source_path or "",
    )


def _group_by_user(records: RecordCorpus, principals: ScenarioPrincipals) -> tuple[dict, dict]:
    workspace = current_workspace()
    if workspace is not None and "statistics" in workspace.shared:
        facts = workspace.shared["statistics"]
        return facts.users, facts.human_sources
    user_events = bounded_groups(ordered=True)
    sources = bounded_counter_groups()
    for _fmt, record_list in records.items():
        for record in record_list:
            if record.timestamp is None:
                continue
            user = _extract_username(record, principals)
            source = human_activity_source(record)
            if source and user in principals.users:
                ts = record.timestamp
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=UTC)
                append_group(user_events, user, ts, sort=ts)
                sources[user][source] += 1
    return user_events, sources


def _rate_plausibility_principal(record: ParsedRecord, username: str) -> tuple[str | None, str]:
    """Scope one endpoint's action budget to its observed principal."""
    hostname = (
        record.fields.get("client_ip")
        if record.source_format == "proxy_access"
        else _extract_hostname(record)
    )
    return (hostname.casefold() if hostname else None, username)


_RateIdentity = tuple[str, ...]
_RateObservation = tuple[datetime, str, _RateIdentity]
_RATE_CORRELATION_WINDOW = timedelta(milliseconds=500)


def _rate_record_identity(record: ParsedRecord) -> _RateIdentity:
    """Extract only identities that can pair a Windows Security and eCAR observation."""
    fields = record.fields
    fmt = record.source_format
    event_id = fields.get("EventID")
    obj = str(fields.get("object", "")).upper()
    action = str(fields.get("action", "")).upper()
    if (fmt == "windows_event_security" and event_id == 4688) or (
        fmt == "ecar" and (obj, action) == ("PROCESS", "CREATE")
    ):
        pid = fields.get("NewProcessId") if fmt == "windows_event_security" else fields.get("pid")
        try:
            text = str(pid).lower()
            number = int(text, 16 if text.startswith("0x") else 10)
        except ValueError:
            return ()
        return ("create", str(number)) if number > 0 else ()
    if (fmt == "windows_event_security" and event_id == 4625) or (
        fmt == "ecar"
        and obj == "USER_SESSION"
        and (action == "FAILED_LOGIN" or fields.get("outcome") == "failure")
    ):
        keys = (
            ("IpAddress", "Status", "SubStatus")
            if fmt == "windows_event_security"
            else ("src_ip", "status_code", "sub_status")
        )
        address, status, substatus = (str(fields.get(key) or "").lower() for key in keys)
        # Endpoint parsing omits the wire placeholder for a host-local attempt.
        return ("failed_login", address or "-", status, substatus) if status and substatus else ()
    if (fmt == "windows_event_security" and event_id == 4624) or (
        fmt == "ecar" and (obj, action) == ("USER_SESSION", "LOGIN")
    ):
        key = "TargetLogonId" if fmt == "windows_event_security" else "logon_id"
        logon_id = str(fields.get(key) or "").lower()
        return ("login", logon_id) if logon_id.startswith("0x") and logon_id != "0x0" else ()
    return ()


def _rate_observation(record: ParsedRecord, timestamp: datetime) -> _RateObservation:
    return timestamp, record.source_format, _rate_record_identity(record)


def _rate_action_timestamps(observations: Iterable[_RateObservation]) -> Iterator[datetime]:
    """Keep one timestamp per one-to-one cross-source match and all unpaired records."""
    pending: dict[tuple[str, _RateIdentity], deque[int]] = defaultdict(deque)
    expires: deque[tuple[datetime, tuple[str, _RateIdentity], int]] = deque()
    for index, (timestamp, source, identity) in enumerate(observations):
        while expires and expires[0][0] < timestamp:
            _, key, previous = expires.popleft()
            bucket = pending.get(key)
            if bucket and bucket[0] == previous:
                bucket.popleft()
                if not bucket:
                    del pending[key]
        if identity:
            other = "ecar" if source == "windows_event_security" else "windows_event_security"
            match = other, identity
            if match in pending:
                pending[match].popleft()
                if not pending[match]:
                    del pending[match]
                continue
            key = source, identity
            pending[key].append(index)
            expires.append((timestamp + _RATE_CORRELATION_WINDOW, key, index))
        yield timestamp


def _group_rate_plausibility_user_events(
    records: RecordCorpus,
    principals: ScenarioPrincipals | None = None,
) -> dict[tuple[str | None, str], list[_RateObservation]]:
    workspace = current_workspace()
    if workspace is not None and "statistics" in workspace.shared:
        return workspace.shared["statistics"].rate_users
    user_events = bounded_groups(ordered=True)
    for _fmt, record_list in records.items():
        for record in record_list:
            if record.timestamp is None or not _is_rate_plausibility_user_event(record):
                continue
            user = _extract_username(record, principals)
            if user and (
                record.source_format != "proxy_access"
                or principals is None
                or user in principals.users
            ):
                ts = record.timestamp
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=UTC)
                append_group(
                    user_events,
                    _rate_plausibility_principal(record, user),
                    _rate_observation(record, ts),
                    sort=ts,
                )
    return user_events


def _is_rate_plausibility_user_event(record: ParsedRecord) -> bool:
    fmt = record.source_format
    fields = record.fields

    if fmt == "windows_event_security":
        event_id = fields.get("EventID")
        if event_id is None:
            return True
        return event_id in _RATE_PLAUSIBILITY_WINDOWS_EVENT_IDS

    if fmt == "ecar":
        obj = str(fields.get("object") or "").upper()
        action = str(fields.get("action") or "").upper()
        if obj == "USER_SESSION":
            return action in {"LOGIN", "FAILED_LOGIN"}
        if obj == "PROCESS":
            return action not in {"TERMINATE", "EXIT"}
        return False

    if fmt == "syslog":
        message = str(fields.get("message") or "").lower()
        lifecycle_fragments = (
            "session closed",
            "session close",
            "logged out",
            "connection closed",
        )
        return not any(fragment in message for fragment in lifecycle_fragments)

    if fmt == "proxy_access":
        return human_activity_source(record) is not None
    return fmt in {"bash_history", "zsh_history", "web_access"}


class SystemRegularityAccumulator:
    """Retain ordered timestamps per service and the preferred source rank per host."""

    def __init__(self) -> None:
        self.streams = bounded_groups(ordered=True)
        self.preferred: dict[str, int] = {}

    def consume(
        self, fmt: str, record: ParsedRecord, host: str | None, timestamp: datetime
    ) -> None:
        """Collect an identifiable service start observed under a system account."""
        rank = _SYSTEM_REGULARITY_SOURCE_RANK.get(fmt)
        if rank is None or not host:
            return
        key = _service_stream_key(record)
        if key is None:
            return
        self.preferred[host] = max(self.preferred.get(host, -1), rank)
        timestamp = timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=UTC)
        append_group(self.streams, (host, rank, key), timestamp, sort=timestamp)


def _service_stream_key(record: ParsedRecord) -> str | None:
    """Identify one actual task invocation with a complete command identity."""
    f = record.fields
    fmt = record.source_format
    if fmt == "syslog":
        message = str(f.get("message", ""))
        return (
            "cron:" + message.split("CMD", 1)[1].strip()
            if f.get("app_name") in {"cron", "anacron"} and "CMD" in message
            else None
        )
    starts = (
        fmt == "windows_event_security"
        and f.get("EventID") == 4688
        or fmt == "windows_event_sysmon"
        and f.get("EventID") == 1
        or fmt == "ecar"
        and f.get("object") == "PROCESS"
        and f.get("action") == "CREATE"
    )
    if not starts:
        return None
    image = str(f.get("NewProcessName") or f.get("Image") or f.get("image_path") or "")
    command = str(f.get("CommandLine") or f.get("command_line") or "")
    if not image or not command:
        return None
    return image + "|" + command
