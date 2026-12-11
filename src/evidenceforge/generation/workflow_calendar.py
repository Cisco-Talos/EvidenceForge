"""Shared work calendar for workflow feasibility and runtime admission."""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta
from typing import TYPE_CHECKING
from zoneinfo import ZoneInfo

from evidenceforge.utils.time import ensure_utc

if TYPE_CHECKING:
    from evidenceforge.models.scenario import Scenario, User
    from evidenceforge.models.workflows import WorkflowPlan


FOREGROUND_TICK = timedelta(microseconds=1)


def workflow_pass_start(origin: datetime, at: datetime) -> datetime:
    """Return the collection pass containing this time, anchored to scenario start."""

    hour = timedelta(hours=1)
    return origin + max(0, (at - origin) // hour) * hour


def authored_commitments(plan: WorkflowPlan, username: str) -> list[tuple[datetime, datetime]]:
    """Resolve authored foreground commitments into the canonical time zone."""

    return [
        (ensure_utc(item.start), ensure_utc(item.end))
        for item in plan.interruptions
        if item.user == username
    ]


def work_interval(
    scenario: Scenario,
    user: User,
    at: datetime,
    horizon: datetime,
    commitments: list[tuple[datetime, datetime]],
) -> tuple[bool, datetime]:
    """Return availability now and its next possible change.

    Persona shifts are anchored on their start weekday. A previous local day
    can own the overnight portion of the current day.
    """

    boundaries = [horizon]
    blocked = False
    for start, end in commitments:
        if start <= at < end:
            blocked = True
            boundaries.append(end)
        elif at < start:
            boundaries.append(start)

    persona = next((item for item in scenario.personas if item.name == user.persona), None)
    hours = persona.effective_work_hours if persona else None
    if not hours or persona is None:
        return not blocked, min(boundaries)

    zone = ZoneInfo(persona.work_timezone or scenario.environment.timezone.default)
    local_day = at.astimezone(zone).date()
    shift_start, shift_end = hours["start"], hours["end"]
    if shift_end < shift_start:
        shift_end += 24
    active = False
    for offset in (-1, 0, 1):
        day = local_day + timedelta(days=offset)
        if not persona.allows_shift_day(day.weekday()):
            continue
        midnight = datetime.combine(day, time.min, tzinfo=zone)
        start = (midnight + timedelta(hours=shift_start)).astimezone(UTC)
        end = (midnight + timedelta(hours=shift_end)).astimezone(UTC)
        if start <= at < end:
            active = True
            boundaries.append(end)
            if lunch := hours.get("lunch"):
                lunch_start, lunch_end = lunch
                if shift_end > 24 and lunch_start < shift_start:
                    lunch_start += 24
                if lunch_end < lunch_start:
                    lunch_end += 24
                pause = (midnight + timedelta(hours=lunch_start)).astimezone(UTC)
                resume = (midnight + timedelta(hours=lunch_end)).astimezone(UTC)
                if pause <= at < resume:
                    blocked = True
                    boundaries.append(resume)
                elif at < pause:
                    boundaries.append(pause)
        elif at < start:
            boundaries.append(start)
    if not active:
        tomorrow = datetime.combine(local_day + timedelta(days=1), time.min, tzinfo=zone)
        boundaries.append(tomorrow.astimezone(UTC))
    return active and not blocked, min(boundaries)


def after_working_delay(
    scenario: Scenario,
    user: User,
    at: datetime,
    horizon: datetime,
    commitments: list[tuple[datetime, datetime]],
    seconds: float,
) -> datetime:
    """Wait passively for working time, clipping unfinished waits at the horizon."""

    while at < horizon:
        available, boundary = work_interval(scenario, user, at, horizon, commitments)
        if available:
            span = (boundary - at).total_seconds()
            if seconds < span:
                return at + timedelta(seconds=seconds)
            seconds -= span
        at = boundary
    return horizon
