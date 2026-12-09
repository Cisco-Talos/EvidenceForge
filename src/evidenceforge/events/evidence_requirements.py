# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Canonical behavior-to-evidence reachability contracts.

Behavior producers own what counts as an acceptable evidence projection. Validators and runtime
guards consume these immutable contracts so neither layer invents a private format allowlist.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType

from evidenceforge.events.collection_policy import CollectionCapability
from evidenceforge.events.contracts import EVENT_KIND_CONTRACTS, EventKind, FormatKind


class EvidenceReachabilitySeverity(StrEnum):
    """Consequence when no configured source can satisfy a behavior contract."""

    ERROR = "error"
    WARNING = "warning"


class EvidenceSourceScope(StrEnum):
    """Source owners eligible to satisfy one behavior projection."""

    ANY = "any"
    TARGET_HOST = "target_host"
    PARTICIPANT_OR_SENSOR = "participant_or_sensor"


@dataclass(frozen=True, slots=True)
class EvidenceProjectionAlternative:
    """One acceptable source-format and capability alternative."""

    formats: frozenset[str]
    capabilities: CollectionCapability = CollectionCapability.NONE

    def __post_init__(self) -> None:
        """Normalize format names and reject an empty alternative."""

        formats = frozenset(format_name.strip().casefold() for format_name in self.formats)
        if not formats or "" in formats:
            raise ValueError("evidence projection alternatives require concrete source formats")
        object.__setattr__(self, "formats", formats)
        object.__setattr__(self, "capabilities", CollectionCapability(self.capabilities))


@dataclass(frozen=True, slots=True)
class BehaviorEvidenceContract:
    """Minimum source evidence required for one configured behavior family."""

    behavior_id: str
    label: str
    alternatives: tuple[EvidenceProjectionAlternative, ...]
    source_scope: EvidenceSourceScope
    unreachable_severity: EvidenceReachabilitySeverity
    suggestion: str

    def __post_init__(self) -> None:
        """Normalize identity and reject incomplete contracts."""

        behavior_id = self.behavior_id.strip().casefold()
        label = self.label.strip()
        suggestion = self.suggestion.strip()
        alternatives = tuple(self.alternatives)
        if not behavior_id or not label or not suggestion or not alternatives:
            raise ValueError("behavior evidence contracts require identity, guidance, and routes")
        object.__setattr__(self, "behavior_id", behavior_id)
        object.__setattr__(self, "label", label)
        object.__setattr__(self, "alternatives", alternatives)
        object.__setattr__(self, "source_scope", EvidenceSourceScope(self.source_scope))
        object.__setattr__(
            self,
            "unreachable_severity",
            EvidenceReachabilitySeverity(self.unreachable_severity),
        )
        object.__setattr__(self, "suggestion", suggestion)

    @property
    def format_names(self) -> tuple[str, ...]:
        """Return every acceptable concrete format in deterministic order."""

        return tuple(
            sorted({name for alternative in self.alternatives for name in alternative.formats})
        )


def _event_contract(
    *,
    behavior_id: str,
    label: str,
    event_kind: EventKind,
    capabilities: CollectionCapability,
    suggestion: str,
    source_scope: EvidenceSourceScope = EvidenceSourceScope.TARGET_HOST,
    companion_kinds: tuple[EventKind, ...] = (),
) -> BehaviorEvidenceContract:
    consumers = EVENT_KIND_CONTRACTS[event_kind].emitter_consumers
    for companion_kind in companion_kinds:
        consumers |= EVENT_KIND_CONTRACTS[companion_kind].emitter_consumers
    return BehaviorEvidenceContract(
        behavior_id=behavior_id,
        label=label,
        alternatives=(
            EvidenceProjectionAlternative(
                formats=frozenset(format_kind.value for format_kind in consumers),
                capabilities=capabilities,
            ),
        ),
        source_scope=source_scope,
        unreachable_severity=EvidenceReachabilitySeverity.WARNING,
        suggestion=suggestion,
    )


MACOS_POLICY_REFUSAL_EVIDENCE = _event_contract(
    behavior_id="macos_authored_policy_refusal",
    label="Mac app-policy refusal",
    event_kind=EventKind.MACOS_POLICY_REFUSAL,
    capabilities=CollectionCapability.PROCESS,
    suggestion="Enable macos_unified_log collection on the authored Mac host for this explicit refusal.",
)


MACOS_HISTORY_SPILLAGE_EVIDENCE = BehaviorEvidenceContract(
    behavior_id="macos_authored_history_spillage",
    label="Mac zsh_history exposure",
    alternatives=(
        EvidenceProjectionAlternative(
            formats=frozenset({"zsh_history"}), capabilities=CollectionCapability.PROCESS
        ),
    ),
    source_scope=EvidenceSourceScope.TARGET_HOST,
    unreachable_severity=EvidenceReachabilitySeverity.ERROR,
    suggestion="Enable zsh_history collection on the authored Mac host; another host or Bash source cannot carry this exposure.",
)


PERSISTENT_WINDOWS_SMB_EVIDENCE = BehaviorEvidenceContract(
    behavior_id="persistent_windows_smb",
    label="persistent Windows SMB activity",
    alternatives=(
        EvidenceProjectionAlternative(
            formats=frozenset({FormatKind.ZEEK_CONN.value}),
            capabilities=CollectionCapability.NETWORK,
        ),
        EvidenceProjectionAlternative(
            formats=frozenset({FormatKind.ZEEK_SMB_MAPPING.value}),
            capabilities=CollectionCapability.SMB,
        ),
        EvidenceProjectionAlternative(
            formats=frozenset({FormatKind.ZEEK_SMB_FILES.value}),
            capabilities=CollectionCapability.SMB,
        ),
        EvidenceProjectionAlternative(
            formats=frozenset({FormatKind.ZEEK_FILES.value}),
            capabilities=CollectionCapability.FILE,
        ),
        EvidenceProjectionAlternative(
            formats=frozenset({FormatKind.ECAR.value}),
            capabilities=CollectionCapability.SMB,
        ),
        EvidenceProjectionAlternative(
            formats=frozenset({FormatKind.WINDOWS_EVENT_SECURITY.value}),
            capabilities=CollectionCapability.SMB,
        ),
    ),
    source_scope=EvidenceSourceScope.PARTICIPANT_OR_SENSOR,
    unreachable_severity=EvidenceReachabilitySeverity.ERROR,
    suggestion=(
        "Enable the windows, ecar, or applicable Zeek output sources, or remove the Windows SMB "
        "behavior from the environment/storyline."
    ),
)

# ASA observes the physical transport. It is an exact publication participant,
# but cannot by itself satisfy the SMB application-evidence requirement above.
PERSISTENT_WINDOWS_SMB_TARGET_FORMATS = tuple(
    next(iter(alternative.formats)) for alternative in PERSISTENT_WINDOWS_SMB_EVIDENCE.alternatives
) + (FormatKind.CISCO_ASA.value,)


# Samba also exposes its server-side session through syslog.
AUTHORED_SMB_EVIDENCE = BehaviorEvidenceContract(
    behavior_id="authored_smb_evidence",
    label="required SMB evidence",
    alternatives=(
        EvidenceProjectionAlternative(
            formats=frozenset((*PERSISTENT_WINDOWS_SMB_EVIDENCE.format_names, "syslog"))
        ),
    ),
    source_scope=EvidenceSourceScope.PARTICIPANT_OR_SENSOR,
    unreachable_severity=EvidenceReachabilitySeverity.ERROR,
    suggestion=(
        "Enable an applicable endpoint or Zeek source for this SMB action, "
        "or omit require_evidence if the action can be unobserved."
    ),
)


def _host_event_contracts() -> dict[str, BehaviorEvidenceContract]:
    process_guidance = "Enable ecar or the applicable Windows endpoint format."
    security_guidance = "Enable windows_event_security (or the windows output group)."
    return {
        "process": _event_contract(
            behavior_id="authored_process",
            label="authored process execution",
            event_kind=EventKind.PROCESS_CREATE,
            capabilities=CollectionCapability.PROCESS,
            suggestion=process_guidance,
        ),
        "ssh_session": _event_contract(
            behavior_id="authored_ssh_session",
            label="authored SSH authentication/session evidence",
            event_kind=EventKind.SSH_SESSION,
            companion_kinds=(EventKind.SYSLOG,),
            capabilities=CollectionCapability.SESSION,
            suggestion="Enable ecar on the receiver, or syslog for a Linux SSH receiver.",
        ),
        "create_remote_thread": _event_contract(
            behavior_id="authored_remote_thread",
            label="authored remote-thread creation",
            event_kind=EventKind.CREATE_REMOTE_THREAD,
            capabilities=CollectionCapability.PROCESS,
            suggestion="Enable ecar or windows_event_sysmon.",
        ),
        "process_access": _event_contract(
            behavior_id="authored_process_access",
            label="authored process access",
            event_kind=EventKind.PROCESS_ACCESS,
            capabilities=CollectionCapability.PROCESS,
            suggestion="Enable ecar or windows_event_sysmon.",
        ),
        "account_created": _event_contract(
            behavior_id="authored_account_creation",
            label="authored account creation",
            event_kind=EventKind.ACCOUNT_CREATED,
            capabilities=CollectionCapability.ACCOUNT,
            suggestion=security_guidance,
        ),
        "account_deleted": _event_contract(
            behavior_id="authored_account_deletion",
            label="authored account deletion",
            event_kind=EventKind.ACCOUNT_DELETED,
            capabilities=CollectionCapability.ACCOUNT,
            suggestion=security_guidance,
        ),
        "group_member_added": _event_contract(
            behavior_id="authored_group_membership",
            label="authored group membership change",
            event_kind=EventKind.GROUP_MEMBER_ADDED_GLOBAL,
            capabilities=CollectionCapability.ACCOUNT,
            suggestion=security_guidance,
        ),
        "service_installed": _event_contract(
            behavior_id="authored_service_install",
            label="authored service installation",
            event_kind=EventKind.SERVICE_INSTALLED,
            capabilities=CollectionCapability.SERVICE,
            suggestion="Enable ecar or windows_event_security.",
        ),
        "scheduled_task_created": _event_contract(
            behavior_id="authored_scheduled_task",
            label="authored scheduled-task creation",
            event_kind=EventKind.SCHEDULED_TASK_CREATED,
            capabilities=CollectionCapability.TASK,
            suggestion=security_guidance,
        ),
        "log_cleared": _event_contract(
            behavior_id="authored_log_clear",
            label="authored Windows log clear",
            event_kind=EventKind.LOG_CLEARED,
            capabilities=CollectionCapability.AUTHENTICATION,
            suggestion=security_guidance,
        ),
        "explicit_credentials": _event_contract(
            behavior_id="authored_explicit_credentials",
            label="authored explicit credential use",
            event_kind=EventKind.EXPLICIT_CREDENTIALS,
            capabilities=CollectionCapability.AUTHENTICATION,
            suggestion=security_guidance,
        ),
        "workstation_lock": _event_contract(
            behavior_id="authored_workstation_lock",
            label="authored workstation lock",
            event_kind=EventKind.WORKSTATION_LOCKED,
            capabilities=CollectionCapability.SESSION,
            suggestion=security_guidance,
        ),
        "workstation_unlock": _event_contract(
            behavior_id="authored_workstation_unlock",
            label="authored workstation unlock",
            event_kind=EventKind.WORKSTATION_UNLOCKED,
            capabilities=CollectionCapability.SESSION,
            suggestion=security_guidance,
        ),
        "dhcp_lease": _event_contract(
            behavior_id="authored_dhcp_lease",
            label="authored DHCP lease",
            event_kind=EventKind.DHCP_LEASE,
            capabilities=CollectionCapability.NETWORK,
            suggestion="Enable applicable zeek_conn or zeek_dhcp sensor output.",
            source_scope=EvidenceSourceScope.ANY,
        ),
    }


MACOS_LAUNCH_ITEM_EVIDENCE_CONTRACTS: Mapping[str, BehaviorEvidenceContract] = MappingProxyType(
    {
        operation: _event_contract(
            behavior_id=f"authored_macos_job_{operation}",
            label=f"authored Mac job {operation}",
            event_kind=event_kind,
            capabilities=capability,
            suggestion="Enable ecar endpoint collection on the modeled Mac.",
        )
        for operation, event_kind, capability in (
            ("write", EventKind.FILE_CREATE, CollectionCapability.FILE),
            ("remove", EventKind.FILE_DELETE, CollectionCapability.FILE),
            ("activate", EventKind.PROCESS_CREATE, CollectionCapability.PROCESS),
            ("exit", EventKind.PROCESS_TERMINATE, CollectionCapability.PROCESS),
        )
    }
)


AUTHORED_EVENT_EVIDENCE_CONTRACTS: Mapping[str, BehaviorEvidenceContract] = MappingProxyType(
    _host_event_contracts()
)

BEHAVIOR_EVIDENCE_CONTRACTS: Mapping[str, BehaviorEvidenceContract] = MappingProxyType(
    {
        PERSISTENT_WINDOWS_SMB_EVIDENCE.behavior_id: PERSISTENT_WINDOWS_SMB_EVIDENCE,
        AUTHORED_SMB_EVIDENCE.behavior_id: AUTHORED_SMB_EVIDENCE,
        MACOS_POLICY_REFUSAL_EVIDENCE.behavior_id: MACOS_POLICY_REFUSAL_EVIDENCE,
        **{
            contract.behavior_id: contract
            for contract in MACOS_LAUNCH_ITEM_EVIDENCE_CONTRACTS.values()
        },
        **{
            contract.behavior_id: contract
            for contract in AUTHORED_EVENT_EVIDENCE_CONTRACTS.values()
        },
    }
)


__all__ = [
    "AUTHORED_EVENT_EVIDENCE_CONTRACTS",
    "AUTHORED_SMB_EVIDENCE",
    "MACOS_LAUNCH_ITEM_EVIDENCE_CONTRACTS",
    "MACOS_POLICY_REFUSAL_EVIDENCE",
    "BEHAVIOR_EVIDENCE_CONTRACTS",
    "PERSISTENT_WINDOWS_SMB_EVIDENCE",
    "PERSISTENT_WINDOWS_SMB_TARGET_FORMATS",
    "BehaviorEvidenceContract",
    "EvidenceProjectionAlternative",
    "EvidenceReachabilitySeverity",
    "EvidenceSourceScope",
]
