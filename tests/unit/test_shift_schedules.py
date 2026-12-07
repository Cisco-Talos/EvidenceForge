# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock
from zoneinfo import ZoneInfo

import pytest
import yaml
from pydantic import ValidationError

from evidenceforge.composition.compiler import compile_scenario
from evidenceforge.composition.models import PersonaCatalogDocument
from evidenceforge.config.schemas import PersonaEntry
from evidenceforge.evaluation.anomaly import _is_off_hours
from evidenceforge.evaluation.parsers import ParsedRecord
from evidenceforge.generation.activity.generator import ActivityGenerator
from evidenceforge.generation.engine.baseline import BaselineMixin
from evidenceforge.generation.state_manager import StateManager
from evidenceforge.models.scenario import Environment, Persona, System
from evidenceforge.utils.time import parse_work_hours, shift_weekday


def test_overnight_hours_lunch_offsets_and_frozen_cache() -> None:
    parsed = parse_work_hours("22:30-06:30 (lunch 23:30-00:30)")
    assert parsed["hours"] == [22, 1, 2, 3, 4, 5, 6]
    assert parsed["peak_hours"] == [3, 4]
    legacy = dict(parsed, hours=[], peak_hours=[])
    persona = Persona(name="night", description="Night shift", work_hours_parsed=legacy)
    assert persona.effective_work_hours == parsed
    assert persona.model_dump()["work_hours_parsed"] == legacy
    weight = BaselineMixin()._work_hour_multiplier
    offsets = {"start_offset": 0.25, "end_offset": 0.25}
    assert weight(2, parsed, offsets) == 1
    assert weight(3, parsed, offsets) == 1.5
    assert weight(0, parsed, offsets) < weight(2, parsed, offsets)
    assert weight(12, parsed, offsets) == 0.05


def test_pack_and_config_personas_use_same_shift_schema() -> None:
    fields = {
        "name": "night",
        "description": "Night shift",
        "work_hours": "11pm-7am",
        "work_timezone": "America/Chicago",
        "work_days": ["fri"],
        "typical_activities": [],
        "application_usage": [],
        "risk_profile": "medium",
        "browsing_intensity": "normal",
    }
    catalog = PersonaCatalogDocument(persona_catalog={"night": fields})
    assert catalog.persona_catalog["night"].effective_work_hours["hours"] == [23, *range(7)]
    assert PersonaEntry.model_validate(fields).work_days == ["fri"]
    for model in (PersonaEntry, Persona):
        with pytest.raises(ValidationError):
            model.model_validate({**fields, "work_timezone": "Orchard/HQ"})
        with pytest.raises(ValidationError):
            model.model_validate({**fields, "work_days": ["fri", "fri"]})


def test_scenario_override_replaces_pack_shift_and_selects_local_start_day(tmp_path: Path) -> None:
    source = Path("tests/fixtures/scenarios/finance-industry-pack.yaml")
    document = yaml.safe_load(source.read_text())
    name = document["environment"]["users"][0]["persona"]
    document["personas"] = [
        {
            "name": name,
            "work_hours": "23:00-07:00",
            "work_timezone": "Asia/Tokyo",
            "work_days": ["fri"],
        }
    ]
    document["environment"].update(domain="ad.orchard.example", netbios_domain="orchard")
    path = tmp_path / "night.yaml"
    path.write_text(yaml.safe_dump(document))
    scenario = compile_scenario(path).scenario
    assert scenario.environment.netbios_domain == "ORCHARD"
    persona = next(persona for persona in scenario.personas if persona.name == name)
    assert persona.work_hours_parsed["hours"] == [23, *range(7)]
    engine = BaselineMixin()
    engine.scenario = scenario
    engine._user_time_offsets = {}
    engine._emit_pending_workstation_unlock = Mock(return_value=False)
    engine._calculate_events_for_hour = Mock(return_value=0)
    for date in (7, 8):  # 02:00 Saturday, then 02:00 Sunday in Tokyo.
        at = datetime(2026, 8, date, 17, tzinfo=UTC)
        engine._generate_user_activity_for_hour(
            current_hour=at,
            enabled_users=scenario.environment.users,
            local_dt=at.astimezone(ZoneInfo("America/New_York")),
            planned_logoffs={},
        )
        record = ParsedRecord(
            source_format="windows_event_sysmon",
            raw="",
            timestamp=at,
            fields={"User": r"ORCHARD\jordan.lee"},
        )
        assert _is_off_hours(record, {"jordan.lee": persona}, UTC) == (date == 8)
    engine._calculate_events_for_hour.assert_called_once_with(
        scenario.environment.users[0], current_hour=2, persona=persona, user_offsets=None, weekday=4
    )


@pytest.mark.parametrize("zone", ["Europe/Paris", "America/New_York"])
def test_repeated_autumn_hour_belongs_to_saturday_shift(zone: str) -> None:
    parsed = parse_work_hours("10pm-6am")
    at = datetime(2026, 10, 25, 2) if zone == "Europe/Paris" else datetime(2026, 11, 1, 1)
    instants = [at.replace(tzinfo=ZoneInfo(zone), fold=fold).astimezone(UTC) for fold in (0, 1)]
    assert instants[1] - instants[0] == timedelta(hours=1)
    for instant in instants:
        local = instant.astimezone(ZoneInfo(zone))
        assert local.hour in parsed["hours"]
        assert shift_weekday(local.weekday(), local.hour, parsed) == 5


def test_off_hours_evaluation_across_spring_clock_change() -> None:
    persona = Persona(
        name="night",
        description="Saturday night shift",
        work_hours="23:00-04:00",
        work_days=["sat"],
        work_timezone="America/New_York",
    )
    # On March 8 the next hour after 01:00 is 03:00. The shift ends at 08:00 UTC.
    for utc_hour, off_hours in [(6, False), (7, False), (8, True)]:
        record = ParsedRecord(
            source_format="windows_event_sysmon",
            raw="",
            fields={"User": r"ORCHARD\lee"},
            timestamp=datetime(2026, 3, 8, utc_hour, tzinfo=UTC),
        )
        assert _is_off_hours(record, {"lee": persona}, UTC) == off_hours


@pytest.mark.parametrize("value", ["", "sixteencharacters", "a.b", "12345", "domain\\user"])
def test_invalid_netbios_names(value: str) -> None:
    with pytest.raises(ValidationError, match="netbios_domain"):
        Environment(description="Lab", users=[], systems=[], netbios_domain=value)


def test_proxy_uses_live_process_session_on_shared_workstation() -> None:
    system = System(
        hostname="LAB-1",
        ip="10.0.1.4",
        os="Windows 11",
        type="workstation",
        assigned_user="morning",
    )
    state = StateManager()
    generator = ActivityGenerator(state, {})
    generator._ad_domain = "ad.orchard.example"
    generator._netbios_domain = "ORCHARD"
    at = datetime(2026, 8, 8, 1, tzinfo=UTC)
    state.set_current_time(at)
    for user in ("morning", "evening"):
        session = state.create_session(user, system.hostname, 2, "-")
        pid = state.create_process(
            system.hostname, 0, "browser.exe", "browser.exe", user, "Medium", logon_id=session
        )
        assert (
            generator._proxy_username_for_source(
                source_system=system,
                user_agent="Mozilla/5.0",
                cache_result="MISS",
                time=at,
                client_pid=pid,
            )
            == f"ORCHARD\\{user}"
        )
    assert (
        generator._proxy_username_for_source(
            source_system=system,
            user_agent="Mozilla/5.0",
            cache_result="MISS",
            time=at,
            client_pid=999999,
        )
        == ""
    )
    for host in (generator._build_host_context(system), generator._build_dc_host_context("DC01")):
        assert host.netbios_domain == "ORCHARD"
        assert host.fqdn == f"{host.hostname}.ad.orchard.example"
