"""Select and render the office document carried by a workflow occurrence."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import random

    from evidenceforge.models.workflows import WorkflowAssignment


@dataclass(frozen=True, slots=True)
class SelectedWorkflowDocument:
    """Frozen document content used by effort, save, and attachment."""

    name: str = ""
    title: str = ""
    payload: str = ""
    row_count: int = 0


def _literal_csv_cell(value: str) -> str:
    """Keep these authored report values as text when opened in a spreadsheet."""

    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value


def select_workflow_document(
    assignment: WorkflowAssignment,
    username: str,
    work_date: str,
    rng: random.Random,
    *,
    persona: str | None = None,
) -> SelectedWorkflowDocument:
    """Draw whole report rows so related fields stay together."""

    eligible = sorted(
        name
        for name, document in assignment.documents.items()
        if not document.personas or persona in document.personas
    )
    if not eligible:
        return SelectedWorkflowDocument()
    name = rng.choice(eligible)
    profile = assignment.documents[name]
    count = rng.randint(*profile.rows_per_document)
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow([*map(_literal_csv_cell, profile.columns), "date", "prepared_by"])
    for row in rng.sample(profile.rows, count):
        writer.writerow([*map(_literal_csv_cell, row), work_date, _literal_csv_cell(username)])
    return SelectedWorkflowDocument(name, profile.title, buffer.getvalue(), count)


def review_workflow_document(payload: str, reviewer: str) -> str:
    """Preserve the delivered rows and add the reviewer's sign-off."""

    source = csv.reader(io.StringIO(payload, newline=""))
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow([*next(source), "reviewed_by"])
    writer.writerows([*row, _literal_csv_cell(reviewer)] for row in source)
    return buffer.getvalue()
