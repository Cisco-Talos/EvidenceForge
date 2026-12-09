"""Assign distinct parsed records to competing single-record expectations."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass

type ClaimKey = tuple[str, str, int]


@dataclass(frozen=True, slots=True)
class Candidate:
    """One parsed native record, with stable source coordinates and verified fact disagreements."""

    record_id: int
    path: str
    line: int
    disagreements: int
    fingerprint: bytes


@dataclass(frozen=True, slots=True)
class Claim:
    """One observation that expects exactly one native record."""

    key: ClaimKey
    candidates: tuple[Candidate, ...]


def assign_records(claims: Iterable[Claim]) -> dict[ClaimKey, list[Candidate]]:
    """Maximize exact matches in one source/time partition, then diagnose remaining rows."""
    ordered = sorted(claims, key=lambda c: (len(c.candidates), c.key))
    choices = {
        c.key: sorted(c.candidates, key=lambda r: (r.disagreements, r.path, r.line, r.record_id))
        for c in ordered
    }
    owners: dict[int, ClaimKey] = {}
    assigned: dict[ClaimKey, Candidate] = {}
    for claim in ordered:
        # Augment an existing assignment if a more constrained claim needs its row.
        pending = deque([claim.key])
        predecessors: dict[ClaimKey, tuple[ClaimKey, Candidate] | None] = {claim.key: None}
        while pending:
            key = pending.popleft()
            for candidate in choices[key]:
                if candidate.disagreements:
                    break
                owner = owners.get(candidate.record_id)
                if owner is None:
                    while True:
                        owners[candidate.record_id] = key
                        assigned[key] = candidate
                        step = predecessors[key]
                        if step is None:
                            break
                        key, candidate = step
                    pending.clear()
                    break
                if owner not in predecessors:
                    predecessors[owner] = (key, candidate)
                    pending.append(owner)

    for claim in ordered:
        if claim.key not in assigned:
            for candidate in choices[claim.key]:
                if candidate.record_id not in owners:
                    owners[candidate.record_id] = claim.key
                    assigned[claim.key] = candidate
                    break

    result: dict[ClaimKey, list[Candidate]] = defaultdict(list)
    for key, primary in assigned.items():
        result[key].append(primary)
        for other in choices[key]:
            # A background request can share the selector and native clock tick.
            # Charge a surplus identical rendering once, after satisfying all claims.
            if other.record_id not in owners and other.fingerprint == primary.fingerprint:
                owners[other.record_id] = key
                result[key].append(other)
    return result
