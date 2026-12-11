# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: MIT

"""Email action bundles."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Protocol

from evidenceforge.events.content_identity import LocalArtifactVersionRecord
from evidenceforge.models.scenario import (
    EmailConfig,
    EmailMessageEventSpec,
    Environment,
    System,
    User,
)
from evidenceforge.utils.rng import _stable_seed

if TYPE_CHECKING:
    from evidenceforge.generation.actions.network_connection import NetworkConnectionIdentityCapture

SMTP_SCHEDULE_START = (1.05, 1.75)
SMTP_HOP_GAP = (0.65, 4.8)
SMTP_SUBMISSION_DURATION = (0.45, 4.2)
SMTP_INTERNAL_RELAY_DURATION = (1.2, 5.5)
SMTP_EXTERNAL_RELAY_DURATION = (1.2, 8.5)


def mailbox_server_for_address(environment: Environment, address: str) -> str:
    """Resolve mailbox overrides and seeded default placement for SMTP planning."""

    config = environment.email
    if config is None:
        raise ValueError("environment.email is not configured")
    user = next(
        (user for user in environment.users if user.email.casefold() == address.casefold()), None
    )
    return _mailbox_server(config, address, user.groups if user is not None else [])


def _mailbox_server(config: EmailConfig, address: str, groups: list[str]) -> str:
    for override in config.mailbox_overrides:
        if override.group in groups:
            return override.server
    seed = _stable_seed(f"email_mailbox_server:{address}")
    return config.default_mailbox_servers[seed % len(config.default_mailbox_servers)]


def internal_mailbox_ips(environment: Environment) -> dict[str, str]:
    """Resolve internal mailbox host bindings once before population selection."""

    config = environment.email
    if config is None:
        return {}
    domains = set(config.accepted_domains)
    host_ips = {system.hostname: system.ip for system in environment.systems}
    server_ips = {server.name: host_ips.get(server.system) for server in config.mail_servers}
    mailboxes: dict[str, str] = {}
    for user in environment.users:
        address = user.email.lower()
        if address.rpartition("@")[2] in domains:
            server = _mailbox_server(config, address, user.groups)
            if ip := server_ips.get(server):
                mailboxes.setdefault(address, ip)
    return mailboxes


def internal_smtp_delivery_bounds(sender_ip: str, recipient_ip: str) -> tuple[float, float]:
    """Bound SMTP transport for an internal submission to one mailbox."""

    durations = (SMTP_SCHEDULE_START, SMTP_SUBMISSION_DURATION)
    if sender_ip != recipient_ip:
        durations += (SMTP_HOP_GAP, SMTP_INTERNAL_RELAY_DURATION)
    lower, upper = zip(*durations, strict=True)
    return sum(lower), sum(upper)


@dataclass(frozen=True, slots=True)
class EmailDeliveryRequest:
    """Intent for one SMTP email delivery activity."""

    spec: EmailMessageEventSpec
    actor: User
    system: System
    time: datetime
    activity: str = ""
    storyline_id: str = ""
    workflow_attachment: LocalArtifactVersionRecord | None = None
    workflow_client_image: str = ""
    workflow_client_logon_id: str = ""
    deliver_before: datetime | None = None
    in_reply_to: str = ""
    references: tuple[str, ...] = ()
    explicit_recipient_access: bool = False


@dataclass(frozen=True, slots=True)
class EmailDeliveryResult:
    """Generated email delivery summary for ground truth and artifacts."""

    artifact_id: str
    message_id: str
    sender: str
    recipients: list[str]
    subject: str
    outcome: str
    artifact_path: str = ""
    smtp_uids: list[str] = field(default_factory=list)
    route: list[dict[str, str]] = field(default_factory=list)
    delivered_at: datetime | None = None
    defer_reason: str = ""
    retry_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class EmailAccessRequest:
    """Intent for one lightweight mailbox access session."""

    user: User
    system: System
    server: System
    time: datetime
    platform: str = "generic_smtp"
    protocol: str = ""
    duration: float | None = None
    user_agent: str = ""
    message_ids: tuple[str, ...] = ()
    client_pid: int | None = None
    capture: NetworkConnectionIdentityCapture | None = None


class EmailDeliveryExecutor(Protocol):
    """Adapter implemented by ActivityGenerator."""

    def _execute_email_delivery_bundle(self, request: EmailDeliveryRequest) -> EmailDeliveryResult:
        """Expand one email message into SMTP delivery evidence."""
        ...


class EmailAccessExecutor(Protocol):
    """Adapter implemented by ActivityGenerator."""

    def _execute_email_access_bundle(self, request: EmailAccessRequest) -> str:
        """Expand one email read/access session into opaque TLS network evidence."""
        ...


class EmailDeliveryActionBundle:
    """Coordinate SMTP delivery evidence for one message."""

    def __init__(self, executor: EmailDeliveryExecutor, request: EmailDeliveryRequest) -> None:
        self._executor = executor
        self._request = request

    def execute(self) -> EmailDeliveryResult:
        return self._executor._execute_email_delivery_bundle(self._request)


class EmailAccessActionBundle:
    """Coordinate opaque mailbox read/access evidence."""

    def __init__(self, executor: EmailAccessExecutor, request: EmailAccessRequest) -> None:
        self._executor = executor
        self._request = request

    def execute(self) -> str:
        return self._executor._execute_email_access_bundle(self._request)
