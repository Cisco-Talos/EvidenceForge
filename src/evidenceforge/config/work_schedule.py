# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Shared authoring fields for scenario, pack and configuration persona schedules."""

from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, Field, field_validator

Weekday = Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
WEEKDAYS: tuple[Weekday, ...] = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


class PersonaScheduleFields(BaseModel):
    """Local time zone and start days for a persona's working shift."""

    work_timezone: str | None = Field(default=None, exclude_if=lambda value: value is None)
    work_days: list[Weekday] | None = Field(
        default=None, min_length=1, exclude_if=lambda value: value is None
    )

    @field_validator("work_timezone")
    @classmethod
    def valid_work_timezone(cls, value: str | None) -> str | None:
        """Require a usable IANA timezone."""
        if value is not None:
            try:
                ZoneInfo(value)
            except (ZoneInfoNotFoundError, ValueError) as exc:
                raise ValueError(f"Unknown work timezone: {value}") from exc
        return value

    @field_validator("work_days")
    @classmethod
    def distinct_days(cls, value: list[Weekday] | None) -> list[Weekday] | None:
        """Require unambiguous shift start days."""
        if value and len(set(value)) != len(value):
            raise ValueError("work_days must contain unique weekdays")
        return value
