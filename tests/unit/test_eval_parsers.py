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

"""Tests for evaluation log parsers."""

import json
from datetime import UTC
from pathlib import Path

import pytest

from evidenceforge.evaluation.parsers import iter_bounded_text_lines
from evidenceforge.models.exceptions import EvaluationLimitError

GOOD_FIXTURES = Path(__file__).parent.parent / "fixtures" / "eval" / "good"


def test_bounded_text_reader_rejects_oversized_record(tmp_path: Path) -> None:
    """One attacker-controlled line cannot bypass the per-record parser budget."""
    path = tmp_path / "ecar.json"
    path.write_bytes(b"x" * 17 + b"\n")

    with pytest.raises(EvaluationLimitError, match="exceeds 16 bytes"):
        list(iter_bounded_text_lines(path, max_record_bytes=16))


def test_snare_expanded_field_parser_scales_across_many_fields() -> None:
    """Expanded Snare payloads are parsed with one linear tokenization pass."""
    from evidenceforge.evaluation.parsers.windows import _parse_expanded_snare_fields

    payload = "Message:  " + "  ".join(f"Field{index}: value{index}" for index in range(10_000))

    fields = _parse_expanded_snare_fields(payload)

    assert len(fields) == 10_000
    assert fields["Field0"] == "value0"
    assert fields["Field9999"] == "value9999"


class TestWindowsEventParser:
    def test_parses_all_events(self):
        from evidenceforge.evaluation.parsers.windows import WindowsEventParser

        parser = WindowsEventParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "windows_event_security.xml"))
        assert len(records) == 3

    def test_extracts_event_ids(self):
        from evidenceforge.evaluation.parsers.windows import WindowsEventParser

        parser = WindowsEventParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "windows_event_security.xml"))
        event_ids = [r.fields["EventID"] for r in records]
        assert event_ids == [4624, 4688, 4634]

    def test_extracts_timestamps(self):
        from evidenceforge.evaluation.parsers.windows import WindowsEventParser

        parser = WindowsEventParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "windows_event_security.xml"))
        assert all(r.timestamp is not None for r in records)
        assert records[0].timestamp.hour == 10
        assert records[0].timestamp.minute == 15

    def test_extracts_computer_name(self):
        from evidenceforge.evaluation.parsers.windows import WindowsEventParser

        parser = WindowsEventParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "windows_event_security.xml"))
        assert all(r.fields["Computer"] == "WS-ANALYST-01" for r in records)

    def test_extracts_eventdata_fields(self):
        from evidenceforge.evaluation.parsers.windows import WindowsEventParser

        parser = WindowsEventParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "windows_event_security.xml"))
        logon = records[0]
        assert logon.fields["TargetUserName"] == "jsmith"
        assert logon.fields["IpAddress"] == "10.0.10.50"
        assert logon.fields["LogonType"] == 3

    def test_no_parse_errors(self):
        from evidenceforge.evaluation.parsers.windows import WindowsEventParser

        parser = WindowsEventParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "windows_event_security.xml"))
        assert all(len(r.parse_errors) == 0 for r in records)

    def test_rejects_doctype_and_entity_declarations(self, tmp_path):
        from evidenceforge.evaluation.parsers.windows import WindowsEventParser

        parser = WindowsEventParser()
        payload = """<Events>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<!DOCTYPE foo [<!ENTITY xxe "boom">]>
<System><EventID>4624</EventID></System>
<EventData><Data Name="TargetUserName">&xxe;</Data></EventData>
</Event>
</Events>
"""
        path = tmp_path / "windows_event_security.xml"
        path.write_text(payload, encoding="utf-8")

        records = list(parser.parse_file(path))

        assert len(records) == 1
        assert records[0].fields == {}
        assert records[0].parse_errors
        assert "DOCTYPE and ENTITY declarations are not allowed" in records[0].parse_errors[0]

    def test_parse_file_streams_without_reading_full_content(self, monkeypatch):
        from evidenceforge.evaluation.parsers.windows import WindowsEventParser

        parser = WindowsEventParser()

        def _fail_read_text(*_args, **_kwargs):
            raise AssertionError("parse_file should not call Path.read_text()")

        monkeypatch.setattr(Path, "read_text", _fail_read_text)

        records = list(parser.parse_file(GOOD_FIXTURES / "windows_event_security.xml"))

        assert len(records) == 3

    def test_can_parse_correct_file(self):
        from evidenceforge.evaluation.parsers.windows import WindowsEventParser

        parser = WindowsEventParser()
        assert parser.can_parse(Path("windows_event_security.xml"))
        assert parser.can_parse(Path("windows_event_security_snare.log"))
        assert not parser.can_parse(Path("zeek_conn.json"))

    def test_parses_snare_security_as_canonical_windows(self, tmp_path):
        from evidenceforge.evaluation.parsers.windows import WindowsEventParser

        log_dir = tmp_path / "win-01.example.test" / "2026"
        log_dir.mkdir(parents=True)
        log = log_dir / "windows_event_security_snare.log"
        log.write_text(
            "<86>Jun 15 14:23:05 win-01.example.test "
            "win-01.example.test\tMSWinEventLog\t0\tSecurity\t101\t"
            "Mon Jun 15 14:23:05 2026\t4624\t"
            "Microsoft-Windows-Security-Auditing\talice\tN/A\tSuccess Audit\t"
            "win-01.example.test\tLogon\tAn account was successfully logged on.:  "
            "Account Name: alice  Logon ID: 0x46a3f  \n",
            encoding="utf-8",
        )

        records = list(WindowsEventParser().parse_file(log))

        assert len(records) == 1
        assert records[0].source_format == "windows_event_security"
        assert records[0].fields["EventID"] == 4624
        assert records[0].fields["Channel"] == "Security"
        assert records[0].timestamp.year == 2026
        assert records[0].parse_errors == []


class TestSysmonEventParser:
    def test_can_parse_xml_and_snare_files(self):
        from evidenceforge.evaluation.parsers.windows import SysmonEventParser

        parser = SysmonEventParser()
        assert parser.can_parse(Path("windows_event_sysmon.xml"))
        assert parser.can_parse(Path("windows_event_sysmon_snare.log"))
        assert not parser.can_parse(Path("windows_event_security.xml"))

    def test_parses_snare_sysmon_as_canonical_sysmon(self, tmp_path):
        from evidenceforge.evaluation.parsers.windows import SysmonEventParser

        log_dir = tmp_path / "win-01.example.test" / "2026"
        log_dir.mkdir(parents=True)
        log = log_dir / "windows_event_sysmon_snare.log"
        log.write_text(
            "<14>Jun 15 14:23:06 win-01.example.test "
            "win-01.example.test\tMSWinEventLog\t0\t"
            "Microsoft-Windows-Sysmon/Operational\t101\t"
            "Mon Jun 15 14:23:06 2026\t1\tMicrosoft-Windows-Sysmon\talice\tN/A\t"
            "Information\twin-01.example.test\tProcess Create\tProcess Create:  "
            "Image: C:\\Windows\\System32\\cmd.exe  ProcessId: 4321  \n",
            encoding="utf-8",
        )

        records = list(SysmonEventParser().parse_file(log))

        assert len(records) == 1
        assert records[0].source_format == "windows_event_sysmon"
        assert records[0].fields["EventID"] == 1
        assert records[0].fields["Image"] == "C:\\Windows\\System32\\cmd.exe"
        assert records[0].fields["ProcessId"] == 4321
        assert records[0].timestamp.year == 2026
        assert records[0].parse_errors == []

    def test_parses_sysmon_xml_numeric_event_data(self, tmp_path):
        from evidenceforge.evaluation.parsers.windows import SysmonEventParser

        log = tmp_path / "windows_event_sysmon.xml"
        log.write_text(
            """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>3</EventID>
    <TimeCreated SystemTime="2024-06-15T14:23:06.1234567Z" />
    <Computer>win-01.example.test</Computer>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Level>4</Level>
    <EventRecordID>101</EventRecordID>
    <Execution ProcessID="2524" ThreadID="6700" />
  </System>
  <EventData>
    <Data Name="ProcessId">4321</Data>
    <Data Name="SourcePort">51544</Data>
    <Data Name="DestinationPort">443</Data>
    <Data Name="Image">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
  </EventData>
</Event>
""",
            encoding="utf-8",
        )

        records = list(SysmonEventParser().parse_file(log))

        assert len(records) == 1
        assert records[0].fields["ProcessId"] == 4321
        assert records[0].fields["SourcePort"] == 51544
        assert records[0].fields["DestinationPort"] == 443
        assert records[0].parse_errors == []


class TestZeekConnParser:
    def test_parses_all_records(self):
        from evidenceforge.evaluation.parsers.zeek import ZeekConnParser

        parser = ZeekConnParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "zeek_conn.json"))
        assert len(records) == 3

    def test_extracts_fields(self):
        from evidenceforge.evaluation.parsers.zeek import ZeekConnParser

        parser = ZeekConnParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "zeek_conn.json"))
        first = records[0]
        assert first.fields["id.orig_h"] == "10.0.10.50"
        assert first.fields["id.resp_p"] == 443
        assert first.fields["proto"] == "tcp"
        assert first.fields["conn_state"] == "SF"

    def test_extracts_timestamps(self):
        from evidenceforge.evaluation.parsers.zeek import ZeekConnParser

        parser = ZeekConnParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "zeek_conn.json"))
        assert all(r.timestamp is not None for r in records)

    def test_no_parse_errors(self):
        from evidenceforge.evaluation.parsers.zeek import ZeekConnParser

        parser = ZeekConnParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "zeek_conn.json"))
        assert all(len(r.parse_errors) == 0 for r in records)


class TestEcarParser:
    def test_parses_all_records(self):
        from evidenceforge.evaluation.parsers.ecar import EcarParser

        parser = EcarParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "ecar.json"))
        assert len(records) == 3

    def test_flattens_properties(self):
        from evidenceforge.evaluation.parsers.ecar import EcarParser

        parser = EcarParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "ecar.json"))
        process = records[0]
        assert process.fields["object"] == "PROCESS"
        assert process.fields["command_line"] == "cmd.exe /c ipconfig"
        assert process.fields["image_path"] == "C:\\Windows\\System32\\cmd.exe"

    def test_normalizes_native_file_content_version(self, tmp_path: Path) -> None:
        from evidenceforge.evaluation.parsers.ecar import EcarParser

        path = tmp_path / "ecar.json"
        path.write_text(
            json.dumps(
                {"object": "FILE", "action": "READ", "properties": {"content_version": "2"}}
            ),
            encoding="utf-8",
        )
        record = next(EcarParser().parse_file(path))

        assert record.parse_errors == []
        assert record.fields["content_version"] == 2

    def test_extracts_timestamps(self):
        from evidenceforge.evaluation.parsers.ecar import EcarParser

        parser = EcarParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "ecar.json"))
        assert all(r.timestamp is not None for r in records)


class TestSyslogParser:
    def test_parses_all_lines(self):
        from evidenceforge.evaluation.parsers.syslog import SyslogParser

        parser = SyslogParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "syslog.log"))
        assert len(records) == 3

    def test_extracts_fields(self):
        from evidenceforge.evaluation.parsers.syslog import SyslogParser

        parser = SyslogParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "syslog.log"))
        first = records[0]
        assert first.fields["hostname"] == "SRV-WEB-01"
        assert first.fields["app_name"] == "sshd"
        assert first.fields["pid"] == 12345
        assert first.fields["facility"] == 10
        assert first.fields["severity"] == 6
        assert first.fields["syslog_protocol"] == "rfc5424_legacy"
        assert "Accepted publickey" in first.fields["message"]

    def test_extracts_timestamps(self):
        from evidenceforge.evaluation.parsers.syslog import SyslogParser

        parser = SyslogParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "syslog.log"))
        assert all(r.timestamp is not None for r in records)

    def test_parses_samba_full_audit_record(self, tmp_path):
        """Samba VFS audit lines retain routing, program, PID, and native path fields."""

        from evidenceforge.evaluation.parsers.syslog import SyslogParser

        log_dir = tmp_path / "SAMBA-01" / "2024"
        log_dir.mkdir(parents=True)
        log = log_dir / "syslog.log"
        log.write_text(
            "<86>Jan 15 10:15:00 SAMBA-01 smbd_audit[4242]: "
            "smbd_audit: linux_user|10.30.0.10|Finance|read|success|"
            "/srv/samba/data/Departments/Finance/Reports/FY26/linux-plan.xlsx\n",
            encoding="utf-8",
        )

        records = list(SyslogParser().parse_file(log))

        assert len(records) == 1
        assert records[0].parse_errors == []
        assert records[0].fields["hostname"] == "SAMBA-01"
        assert records[0].fields["app_name"] == "smbd_audit"
        assert records[0].fields["pid"] == 4242
        assert records[0].fields["syslog_protocol"] == "rfc3164"
        assert (
            records[0]
            .fields["message"]
            .endswith("/srv/samba/data/Departments/Finance/Reports/FY26/linux-plan.xlsx")
        )

    def test_long_rfc5424_version_is_parse_error_not_crash(self, tmp_path):
        from evidenceforge.evaluation.parsers.syslog import SyslogParser

        log = tmp_path / "syslog.log"
        long_version = "1" * 5000
        log.write_text(
            f"<34>{long_version} 2026-03-18T12:00:00Z host app 123 ID47 - message\n",
            encoding="utf-8",
        )

        parser = SyslogParser()
        records = list(parser.parse_file(log))

        assert len(records) == 1
        assert records[0].fields == {}
        assert records[0].parse_errors == ["Line does not match RFC 5424 or legacy syslog format"]

    def test_scenario_year_overrides_mtime(self, tmp_path):
        """Scenario time_window.start year wins over file mtime year."""
        from types import SimpleNamespace

        from evidenceforge.evaluation.parsers.syslog import SyslogParser

        log = tmp_path / "syslog.log"
        log.write_text(
            "Mar 18 12:00:00 host sshd[1]: Connected from 10.0.0.1\n",
            encoding="utf-8",
        )
        # Force mtime to 2026
        import os

        mtime_2026 = 1746057600  # approximately 2026-01-01
        os.utime(log, (mtime_2026, mtime_2026))

        scenario = SimpleNamespace(
            time_window=SimpleNamespace(
                start=__import__("datetime").datetime(2024, 3, 1, 0, 0, 0, tzinfo=UTC)
            )
        )
        parser = SyslogParser()
        parser.scenario = scenario
        records = list(parser.parse_file(log))

        assert len(records) == 1
        assert records[0].timestamp is not None
        assert records[0].timestamp.year == 2024
        assert records[0].fields["syslog_protocol"] == "rfc3164_legacy"

    def test_parent_year_overrides_scenario_for_generated_rfc3164(self, tmp_path):
        """Generated syslog uses the parent YYYY directory for BSD timestamps."""
        from types import SimpleNamespace

        from evidenceforge.evaluation.parsers.syslog import SyslogParser

        log_dir = tmp_path / "host" / "2026"
        log_dir.mkdir(parents=True)
        log = log_dir / "syslog.log"
        log.write_text(
            "<86>Mar 18 12:00:00 host sshd[1]: Connected from 10.0.0.1\n",
            encoding="utf-8",
        )
        scenario = SimpleNamespace(
            time_window=SimpleNamespace(
                start=__import__("datetime").datetime(2024, 3, 1, 0, 0, 0, tzinfo=UTC)
            )
        )
        parser = SyslogParser()
        parser.scenario = scenario
        records = list(parser.parse_file(log))

        assert records[0].timestamp is not None
        assert records[0].timestamp.year == 2026
        assert records[0].fields["syslog_protocol"] == "rfc3164"

    def test_mtime_fallback_when_no_scenario(self, tmp_path):
        """Without a scenario, year falls back to mtime."""
        from evidenceforge.evaluation.parsers.syslog import _infer_seed_year

        log = tmp_path / "syslog.log"
        log.write_text("placeholder\n", encoding="utf-8")
        import os

        # Set mtime to 2023
        mtime_2023 = 1672531200  # 2023-01-01 00:00:00 UTC
        os.utime(log, (mtime_2023, mtime_2023))

        year = _infer_seed_year(log, scenario=None)
        assert year == 2023

    def test_year_boundary_wrap(self, tmp_path):
        """Dec→Jan year wrap is applied when scenario seeds year=2025."""
        from types import SimpleNamespace

        from evidenceforge.evaluation.parsers.syslog import SyslogParser

        log = tmp_path / "syslog.log"
        # Dec 31 then Jan 1 — second line should be bumped to 2026
        log.write_text(
            "Dec 31 23:59:00 host cron[1]: job start\nJan  1 00:01:00 host cron[1]: job end\n",
            encoding="utf-8",
        )
        scenario = SimpleNamespace(
            time_window=SimpleNamespace(
                start=__import__("datetime").datetime(2025, 12, 31, 0, 0, 0)
            )
        )
        parser = SyslogParser()
        parser.scenario = scenario
        records = list(parser.parse_file(log))

        assert len(records) == 2
        assert records[0].timestamp.year == 2025
        assert records[1].timestamp.year == 2026


class TestSnortAlertParser:
    def test_can_parse_generated_log_name(self):
        from evidenceforge.evaluation.parsers.snort import SnortAlertParser

        parser = SnortAlertParser()
        assert parser.can_parse(Path("snort_alert.log"))
        assert parser.can_parse(Path("snort_alert.alert"))

    def test_parses_all_alerts(self):
        from evidenceforge.evaluation.parsers.snort import SnortAlertParser

        parser = SnortAlertParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "snort_alert.alert"))
        assert len(records) == 2

    def test_extracts_fields(self):
        from evidenceforge.evaluation.parsers.snort import SnortAlertParser

        parser = SnortAlertParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "snort_alert.alert"))
        first = records[0]
        assert first.fields["gid"] == 1
        assert first.fields["sid"] == 2013382
        assert first.fields["rev"] == 1
        assert first.fields["priority"] == 1
        assert first.fields["protocol"] == "TCP"
        assert first.fields["src_ip"] == "203.0.113.50"
        assert first.fields["src_port"] == 443
        assert first.fields["dst_ip"] == "10.0.10.50"
        assert first.fields["dst_port"] == 54321

    def test_uses_scenario_year_and_utc(self, tmp_path):
        from datetime import datetime
        from types import SimpleNamespace

        from evidenceforge.evaluation.parsers.snort import SnortAlertParser

        path = tmp_path / "snort_alert.log"
        path.write_text(
            "02/03-12:34:56.123456 [**] [1:99:1] test [**] "
            "[Classification: Misc activity] [Priority: 3] {UDP} "
            "192.0.2.1:53 -> 198.51.100.2:5353\n",
            encoding="utf-8",
        )
        parser = SnortAlertParser()
        parser.scenario = SimpleNamespace(
            time_window=SimpleNamespace(start=datetime(2031, 2, 1, tzinfo=UTC))
        )

        record = next(parser.parse_file(path))

        assert record.timestamp == datetime(2031, 2, 3, 12, 34, 56, 123456, tzinfo=UTC)

    def test_parses_bracketed_and_portless_ipv6(self):
        from evidenceforge.evaluation.parsers.snort import SnortAlertParser

        parser = SnortAlertParser()

        assert parser._parse_endpoint("[2001:db8::1]:49152") == ("2001:db8::1", 49152)
        assert parser._parse_endpoint("[2001:db8::2]") == ("2001:db8::2", None)
        assert parser._parse_endpoint("2001:db8::3") == ("2001:db8::3", None)


class TestWebAccessParser:
    def test_parses_all_lines(self):
        from evidenceforge.evaluation.parsers.web import WebAccessParser

        parser = WebAccessParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "web_access.log"))
        assert len(records) == 3

    def test_extracts_fields(self):
        from evidenceforge.evaluation.parsers.web import WebAccessParser

        parser = WebAccessParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "web_access.log"))
        first = records[0]
        assert first.fields["client_ip"] == "10.0.10.50"
        assert first.fields["username"] == "jsmith"
        assert first.fields["method"] == "GET"
        assert first.fields["path"] == "/dashboard"
        assert first.fields["status_code"] == 200

    def test_handles_missing_username(self):
        from evidenceforge.evaluation.parsers.web import WebAccessParser

        parser = WebAccessParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "web_access.log"))
        second = records[1]
        assert "username" not in second.fields  # "-" is excluded

    def test_extracts_timestamps(self):
        from evidenceforge.evaluation.parsers.web import WebAccessParser

        parser = WebAccessParser()
        records = list(parser.parse_file(GOOD_FIXTURES / "web_access.log"))
        assert all(r.timestamp is not None for r in records)


class TestBashHistoryParser:
    def test_parses_all_commands(self):
        from evidenceforge.evaluation.parsers.bash_history import BashHistoryParser

        parser = BashHistoryParser()
        history_file = GOOD_FIXTURES / "bash_history" / "SRV-WEB-01" / "admin.history"
        records = list(parser.parse_file(history_file))
        assert len(records) == 3

    def test_extracts_metadata_from_path(self):
        from evidenceforge.evaluation.parsers.bash_history import BashHistoryParser

        parser = BashHistoryParser()
        history_file = GOOD_FIXTURES / "bash_history" / "SRV-WEB-01" / "admin.history"
        records = list(parser.parse_file(history_file))
        assert all(r.fields["hostname"] == "SRV-WEB-01" for r in records)
        assert all(r.fields["username"] == "admin" for r in records)

    def test_extracts_commands(self):
        from evidenceforge.evaluation.parsers.bash_history import BashHistoryParser

        parser = BashHistoryParser()
        history_file = GOOD_FIXTURES / "bash_history" / "SRV-WEB-01" / "admin.history"
        records = list(parser.parse_file(history_file))
        commands = [r.fields["command"] for r in records]
        assert "whoami" in commands
        assert "ls -la /var/log" in commands

    def test_extracts_timestamps(self):
        from evidenceforge.evaluation.parsers.bash_history import BashHistoryParser

        parser = BashHistoryParser()
        history_file = GOOD_FIXTURES / "bash_history" / "SRV-WEB-01" / "admin.history"
        records = list(parser.parse_file(history_file))
        assert all(r.timestamp is not None for r in records)


class TestParserDiscovery:
    def test_discovers_top_level_artifacts_manifest_as_email_artifacts(self, tmp_path):
        from evidenceforge.evaluation.parsers import discover_log_files, get_parser
        from evidenceforge.events.artifacts_manifest import ARTIFACTS_MANIFEST_FILENAME

        data_dir = tmp_path / "data"
        data_dir.mkdir()
        manifest = tmp_path / ARTIFACTS_MANIFEST_FILENAME
        manifest.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "email": {
                        "messages": [
                            {
                                "message_id": "<m1@corp.example>",
                                "sender": "alice@corp.example",
                                "to": ["bob@corp.example"],
                                "cc": [],
                                "bcc": [],
                                "subject": "Quarterly plan",
                                "date": "Mon, 05 Jan 2026 10:00:00 +0000",
                                "eml_path": "m1.eml",
                            }
                        ]
                    },
                }
            ),
            encoding="utf-8",
        )

        files = discover_log_files(data_dir)
        records = list(get_parser("email_artifacts").parse_file(manifest))

        assert files["email_artifacts"] == [manifest]
        assert records[0].source_format == "email_artifacts"
        assert records[0].fields["message_id"] == "<m1@corp.example>"

    def test_legacy_email_artifacts_manifest_is_not_discovered(self, tmp_path):
        from evidenceforge.evaluation.parsers import discover_log_files
        from evidenceforge.evaluation.parsers.email_artifacts import EmailArtifactsParser

        data_dir = tmp_path / "data"
        data_dir.mkdir()
        legacy_manifest = tmp_path / "artifacts" / "email" / "EMAIL_ARTIFACTS.json"
        legacy_manifest.parent.mkdir(parents=True)
        legacy_manifest.write_text(
            json.dumps({"schema_version": "1.0", "messages": []}),
            encoding="utf-8",
        )

        files = discover_log_files(data_dir)

        assert "email_artifacts" not in files
        assert not EmailArtifactsParser().can_parse(legacy_manifest)

    def test_discovers_all_formats_in_good_fixtures(self):
        from evidenceforge.evaluation.parsers import discover_log_files

        files = discover_log_files(GOOD_FIXTURES)
        assert "windows_event_security" in files
        assert "zeek_conn" in files
        assert "ecar" in files
        assert "syslog" in files
        assert "snort_alert" in files
        assert "web_access" in files
        assert "bash_history" in files

    def test_discovers_bash_history_under_standard_output_bundle_root(self, tmp_path):
        from evidenceforge.evaluation.parsers import discover_log_files

        history_file = (
            tmp_path / "data" / "SRV-LIN-01.corp.com" / "bash_history" / "dev01.bash_history"
        )
        history_file.parent.mkdir(parents=True)
        history_file.write_text("#1718431208\nwhoami\n", encoding="utf-8")

        files = discover_log_files(tmp_path)

        assert files["bash_history"] == [history_file]

    def test_discovers_bash_history_without_recursive_rglob(self, tmp_path, monkeypatch):
        from evidenceforge.evaluation.parsers import discover_log_files

        legacy_file = tmp_path / "bash_history" / "SRV-WEB-01" / "admin.history"
        legacy_file.parent.mkdir(parents=True)
        legacy_file.write_text("#1718431208\nwhoami\n", encoding="utf-8")
        bundle_file = (
            tmp_path / "data" / "SRV-LIN-01.corp.com" / "bash_history" / "dev01.bash_history"
        )
        bundle_file.parent.mkdir(parents=True)
        bundle_file.write_text("#1718431210\nid\n", encoding="utf-8")

        def fail_rglob(self, pattern):
            raise AssertionError(f"unexpected recursive glob for {pattern} below {self}")

        monkeypatch.setattr(Path, "rglob", fail_rglob)

        files = discover_log_files(tmp_path)

        assert files["bash_history"] == sorted(
            [legacy_file, bundle_file], key=lambda path: path.as_posix()
        )

    def test_skips_symlinked_sensor_directories(self, tmp_path):
        """Symlinked subdirectories should be skipped during discovery."""
        from evidenceforge.evaluation.parsers import discover_log_files

        # Create a real file inside the output dir
        safe_conn = tmp_path / "zeek_conn.json"
        safe_conn.write_text('{"ts": 1.0}\n', encoding="utf-8")

        # Create an outside directory and symlink it in
        outside_dir = tmp_path.parent / "outside_sensor"
        outside_dir.mkdir(exist_ok=True)
        (outside_dir / "conn.json").write_text('{"ts": 2.0}\n', encoding="utf-8")

        sensor_link = tmp_path / "zeek-fw01"
        try:
            sensor_link.symlink_to(outside_dir, target_is_directory=True)
        except OSError:
            return  # symlinks not supported on this platform

        files = discover_log_files(tmp_path)
        all_paths = [p for paths in files.values() for p in paths]
        assert all(p.resolve().is_relative_to(tmp_path.resolve()) for p in all_paths)

    def test_skips_symlinked_top_level_files(self, tmp_path):
        """Symlinked files at the top level should be skipped."""
        from evidenceforge.evaluation.parsers import discover_log_files

        outside_file = tmp_path.parent / "outside_conn.json"
        outside_file.write_text('{"ts": 3.0}\n', encoding="utf-8")

        linked_file = tmp_path / "zeek_conn.json"
        try:
            linked_file.symlink_to(outside_file)
        except OSError:
            return  # symlinks not supported on this platform

        files = discover_log_files(tmp_path)
        assert "zeek_conn" not in files

    def test_all_parsers_registered(self):
        from evidenceforge.evaluation.parsers import _PARSER_CLASSES

        # Original parsers + Sysmon + 13 Zeek parsers + cisco_asa + proxy_access + email artifacts + zsh history
        # Two bounded macOS native export ingestion profiles are separate from emitters.
        assert len(_PARSER_CLASSES) == 29
