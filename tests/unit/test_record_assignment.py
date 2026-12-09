"""Assignment of distinct rows to overlapping single-row expectations."""

from evidenceforge.evaluation.record_assignment import Candidate, Claim, assign_records


def test_overlapping_claims_can_reassign_previously_allocated_rows() -> None:
    a, b, c = (Candidate(i, "access.log", i, 0, bytes([i])) for i in range(1, 4))
    claims = [
        Claim(("a", "web", 0), (a, b)),
        Claim(("b", "web", 0), (a, c)),
        Claim(("c", "web", 0), (a, c)),
    ]
    assigned = assign_records(claims)
    assert assigned[claims[0].key] == [b]
    assert {row.record_id for rows in assigned.values() for row in rows} == {1, 2, 3}
    assert assign_records(reversed(claims)) == assigned
