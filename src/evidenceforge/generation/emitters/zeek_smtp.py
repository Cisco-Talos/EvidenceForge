# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: MIT

"""Zeek smtp.log emitter."""

import json
from datetime import datetime, timedelta
from typing import Any

from evidenceforge.events.base import CanonicalOccurrence
from evidenceforge.generation.emitters.zeek_base import (
    SensorMultiplexEmitter,
    planned_zeek_connection_interval,
    zeek_format_observed,
)
from evidenceforge.generation.source_timing import SourceTimingPlanner

_SOURCE_TIMING = SourceTimingPlanner()


class ZeekSmtpEmitter(SensorMultiplexEmitter):
    """Emitter for Zeek smtp.log format (NDJSON)."""

    _log_filename = "smtp.json"
    _flat_filename = "zeek_smtp.json"
    _supported_types: set[str] = {"connection"}

    def can_handle(self, event: CanonicalOccurrence) -> bool:
        return (
            event.event_type in self._supported_types
            and event.network is not None
            and event.smtp is not None
            and event.network.service == "smtp"
        )

    def emit(self, event: CanonicalOccurrence) -> None:
        net = event.network
        smtp = event.smtp
        planned_interval = planned_zeek_connection_interval(event)
        if planned_interval is not None:
            conn_ts, planned_close = planned_interval
        else:
            planned_close = None
            conn_ts = _SOURCE_TIMING.source_time(
                event,
                "source.zeek_conn_start",
                seed_parts=(
                    net.zeek_uid,
                    net.src_ip,
                    net.src_port,
                    net.dst_ip,
                    net.dst_port,
                    event.timestamp,
                ),
                not_before=event.timestamp,
            )
        within = None
        if planned_close is not None:
            within = (conn_ts, max(conn_ts, planned_close - timedelta(microseconds=1)))
        elif net.duration is not None and net.duration > 0:
            latest = conn_ts + timedelta(seconds=max(0.0, net.duration)) - timedelta(microseconds=1)
            within = (conn_ts, max(conn_ts, latest))
        smtp_ts = _SOURCE_TIMING.packet_child_time(
            event,
            "source.zeek_smtp_transaction",
            seed_parts=(
                net.zeek_uid,
                net.src_ip,
                net.src_port,
                net.dst_ip,
                net.dst_port,
                event.timestamp,
            ),
            not_before=conn_ts,
            within=within,
        )
        protected = smtp.encrypted_message
        fuids = smtp.fuids if smtp.fuids and zeek_format_observed(event, "zeek_files") else []
        event_data: dict[str, Any] = {
            "ts": smtp_ts,
            "uid": net.zeek_uid,
            "id.orig_h": net.src_ip,
            "id.orig_p": net.src_port,
            "id.resp_h": net.dst_ip,
            "id.resp_p": net.dst_port,
            "trans_depth": smtp.trans_depth,
            "helo": smtp.helo,
            "mailfrom": "" if protected else smtp.mailfrom,
            "rcptto": [] if protected else smtp.rcptto,
            "last_reply": smtp.last_reply,
            "path": [] if protected else smtp.path or [],
            "_include_connection_path": True,
            "tls": smtp.tls,
            "date": "" if protected else smtp.date,
            "from": "" if protected else smtp.from_header,
            "to": [] if protected else smtp.to_header,
            "cc": [] if protected else smtp.cc_header,
            "msg_id": "" if protected else smtp.msg_id,
            "subject": "" if protected else smtp.subject,
            "user_agent": "" if protected else smtp.user_agent,
            "fuids": [] if protected or not fuids else fuids,
            **self._sensor_metadata(event, self.format_def.name),
        }
        self.emit_event(event_data)

    def _render_event(self, event_data: dict[str, Any]) -> str:
        if event_data.pop("_include_connection_path", False):
            path = [event_data["id.resp_h"], event_data["id.orig_h"]]
            for relay in event_data["path"]:
                if relay != path[-1]:
                    path.append(relay)
            event_data["path"] = path
        for field in (
            "mailfrom",
            "rcptto",
            "last_reply",
            "path",
            "date",
            "from",
            "to",
            "cc",
            "msg_id",
            "subject",
            "user_agent",
            "fuids",
        ):
            event_data.setdefault(field, None)
        rendered: dict[str, Any] = {}
        for key, value in event_data.items():
            if key.startswith("_"):
                continue
            if key == "ts" and isinstance(value, datetime):
                rendered[key] = round(value.timestamp(), 6)
            else:
                rendered[key] = value
        return json.dumps(rendered, separators=(",", ":"))
