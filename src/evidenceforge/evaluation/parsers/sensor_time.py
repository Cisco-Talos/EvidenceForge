# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Resolve yearless UTC sensor timestamps without relying on a December record."""

from datetime import UTC, datetime

from evidenceforge.utils.time import resolve_time_window


def sensor_interval(scenario: object | None) -> tuple[datetime, datetime] | None:
    """Return the UTC run interval when the parser has a complete scenario."""
    window = getattr(scenario, "time_window", None)
    if getattr(window, "duration", None) or getattr(window, "end", None):
        return resolve_time_window(window)
    return None


def parse_sensor_time(
    value: str, pattern: str, seed_year: int, interval: tuple[datetime, datetime] | None
) -> datetime:
    """Choose the year nearest the run for flat logs. Explicit year directories win."""

    def parse(year: int) -> datetime:
        return datetime.strptime(f"{year:04d} {value}", "%Y " + pattern).replace(tzinfo=UTC)

    if interval is None:
        return parse(seed_year)
    start, end = interval
    if start.year == end.year:
        return parse(start.year)
    # A capture may start only after midnight. Check dates independently so
    # interleaved sensor streams and out-of-order teardown lines are harmless.
    candidates: list[datetime] = []
    for year in range(start.year, end.year + 1):
        try:
            stamp = parse(year)
        except ValueError:
            continue  # February 29 may exist in just one of the candidate years.
        if start <= stamp < end:
            return stamp
        candidates.append(stamp)
    if not candidates:
        raise ValueError("Invalid sensor timestamp")
    return min(candidates, key=lambda stamp: min(abs(stamp - start), abs(stamp - end)))
