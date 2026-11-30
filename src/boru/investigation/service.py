"""Investigation workflow service.

All changes go through this service so that the rules are enforced in one place:
- only allowed status transitions,
- closing (resolved / false positive) requires a written justification,
- every change appends an entry to the audit history (never edited or deleted).

The clock is injectable so tests are deterministic.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from boru.core.exceptions import InvestigationError, NotFoundError
from boru.models.investigation import (
    ALLOWED_TRANSITIONS,
    HistoryEntry,
    InvestigationStatus,
    InvestigationView,
    Note,
)
from boru.storage.models import HistoryRow, InvestigationRow, NoteRow

MAX_NOTE_LENGTH = 10_000
MAX_NAME_LENGTH = 255

Clock = Callable[[], datetime]


def _require_text(value: str | None, what: str, max_length: int) -> str:
    text = (value or "").strip()
    if not text:
        raise InvestigationError(f"{what} is required")
    if len(text) > max_length:
        raise InvestigationError(f"{what} exceeds {max_length} characters")
    return text


class InvestigationService:
    def __init__(self, session: Session, clock: Clock | None = None) -> None:
        self.session = session
        self.clock = clock or (lambda: datetime.now(UTC))

    # ---- reads -----------------------------------------------------------------

    def _row(self, incident_id: str) -> InvestigationRow:
        row = self.session.scalar(
            select(InvestigationRow).where(InvestigationRow.incident_id == incident_id)
        )
        if row is None:
            raise NotFoundError(f"no investigation for incident {incident_id}")
        return row

    def get(self, incident_id: str) -> InvestigationView:
        return self._view(self._row(incident_id))

    # ---- writes ----------------------------------------------------------------

    def change_status(
        self,
        incident_id: str,
        new_status: InvestigationStatus | str,
        *,
        actor: str,
        comment: str | None = None,
    ) -> InvestigationView:
        actor = _require_text(actor, "actor", MAX_NAME_LENGTH)
        try:
            target = InvestigationStatus(new_status)
        except ValueError:
            valid = ", ".join(s.value for s in InvestigationStatus)
            raise InvestigationError(f"unknown status '{new_status}' (valid: {valid})") from None

        row = self._row(incident_id)
        current = InvestigationStatus(row.status)
        if target is current:
            raise InvestigationError(f"investigation is already '{current}'")
        if target not in ALLOWED_TRANSITIONS[current]:
            allowed = ", ".join(sorted(ALLOWED_TRANSITIONS[current]))
            raise InvestigationError(
                f"cannot move from '{current}' to '{target}' (allowed: {allowed})"
            )
        if target.is_closed:
            comment = _require_text(comment, "a justification comment to close", MAX_NOTE_LENGTH)

        now = self.clock()
        row.status = target.value
        row.updated_at = now
        if target.is_closed:
            row.closed_at = now
            row.resolution = comment
        elif current.is_closed:  # reopened
            row.closed_at = None
            row.resolution = None
        row.history.append(
            HistoryRow(
                changed_at=now,
                actor=actor,
                action="status_changed",
                old_value=current.value,
                new_value=target.value,
                comment=(comment or "").strip() or None,
            )
        )
        self.session.flush()
        return self._view(row)

    def add_note(self, incident_id: str, *, author: str, body: str) -> Note:
        author = _require_text(author, "author", MAX_NAME_LENGTH)
        body = _require_text(body, "note body", MAX_NOTE_LENGTH)
        row = self._row(incident_id)
        now = self.clock()
        note = NoteRow(author=author, body=body, created_at=now)
        row.notes.append(note)
        row.updated_at = now
        row.history.append(
            HistoryRow(changed_at=now, actor=author, action="note_added", comment=body[:200])
        )
        self.session.flush()
        return Note(id=note.id, author=note.author, body=note.body, created_at=note.created_at)

    def assign(self, incident_id: str, assignee: str | None, *, actor: str) -> InvestigationView:
        actor = _require_text(actor, "actor", MAX_NAME_LENGTH)
        new = (assignee or "").strip() or None
        if new is not None and len(new) > MAX_NAME_LENGTH:
            raise InvestigationError(f"assignee exceeds {MAX_NAME_LENGTH} characters")
        row = self._row(incident_id)
        if row.assignee == new:
            raise InvestigationError(f"investigation is already assigned to {new or 'nobody'}")
        now = self.clock()
        row.history.append(
            HistoryRow(
                changed_at=now,
                actor=actor,
                action="assigned",
                old_value=row.assignee,
                new_value=new,
            )
        )
        row.assignee = new
        row.updated_at = now
        self.session.flush()
        return self._view(row)

    # ---- helpers ---------------------------------------------------------------

    @staticmethod
    def _view(row: InvestigationRow) -> InvestigationView:
        return InvestigationView(
            incident_id=row.incident_id,
            status=InvestigationStatus(row.status),
            assignee=row.assignee,
            resolution=row.resolution,
            opened_at=row.opened_at,
            updated_at=row.updated_at,
            closed_at=row.closed_at,
            notes=[
                Note(id=n.id, author=n.author, body=n.body, created_at=n.created_at)
                for n in row.notes
            ],
            history=[
                HistoryEntry(
                    id=h.id,
                    changed_at=h.changed_at,
                    actor=h.actor,
                    action=h.action,
                    old_value=h.old_value,
                    new_value=h.new_value,
                    comment=h.comment,
                )
                for h in row.history
            ],
        )
