# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

from pathlib import Path

import pytest
import yaml

from evidenceforge.composition.compiler import compile_scenario
from evidenceforge.evaluation.parsers.windows import SysmonEventParser, WindowsEventParser
from evidenceforge.generation.engine import GenerationEngine


@pytest.mark.slow
@pytest.mark.parametrize(("short_name", "prefix"), [(None, "AD"), ("orchard", "ORCHARD")])
def test_domain_account_host_and_ticket_names_in_generated_evidence(
    tmp_path: Path, short_name: str | None, prefix: str
) -> None:
    source = Path("tests/fixtures/scenarios/finance-industry-pack.yaml")
    document = yaml.safe_load(source.read_text())
    environment = document["environment"]
    environment["domain"] = "ad.orchard.example"
    if short_name is not None:
        environment["netbios_domain"] = short_name
    environment["systems"].append(
        {
            "hostname": "DC-01",
            "ip": "10.60.10.11",
            "os": "Windows Server 2022",
            "type": "domain_controller",
            "roles": ["domain_controller", "dns_server"],
        }
    )
    user = environment["users"][0]
    document["storyline"] = [
        {
            "id": "shift-notes",
            "time": "2026-08-14T19:20:00Z",
            "actor": user["username"],
            "system": user["primary_system"],
            "activity": "Operator signs in and opens the shift notes",
            "events": [
                {"type": "logon", "logon_type": 2},
                {
                    "type": "process",
                    "process_name": r"C:\Windows\System32\notepad.exe",
                    "command_line": "notepad.exe notes.txt",
                },
            ],
        }
    ]
    scenario_path = tmp_path / "scenario.yaml"
    scenario_path.write_text(yaml.safe_dump(document))
    compiled = compile_scenario(scenario_path)
    data = tmp_path / "data"
    GenerationEngine(
        compiled.scenario,
        data,
        ground_truth_dir=tmp_path,
        compiled_scenario=compiled,
        generation_seed=37,
    ).generate()

    host = f"{user['primary_system']}.ad.orchard.example"
    logons = WindowsEventParser().parse_file(data / host / "windows_event_security.xml")
    assert {
        row.fields["TargetDomainName"]
        for row in logons
        if row.fields.get("EventID") == 4624
        and row.fields.get("TargetUserName") == user["username"]
    } == {prefix}
    processes = SysmonEventParser().parse_file(data / host / "windows_event_sysmon.xml")
    assert any(
        row.fields.get("Computer") == host
        and row.fields.get("CommandLine") == "notepad.exe notes.txt"
        and row.fields.get("User") == f"{prefix}\\{user['username']}"
        for row in processes
    )
    dc = "DC-01.ad.orchard.example"
    tickets = WindowsEventParser().parse_file(data / dc / "windows_event_security.xml")
    assert any(
        row.fields.get("EventID") == 4769
        and row.fields.get("Computer") == dc
        and row.fields.get("TargetDomainName") == "AD.ORCHARD.EXAMPLE"
        and row.fields.get("TargetUserName") == f"{user['primary_system']}$@AD.ORCHARD.EXAMPLE"
        for row in tickets
    )
