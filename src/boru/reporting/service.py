"""Generate, store and retrieve reports."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from boru.core.exceptions import BoruError, NotFoundError
from boru.reporting.builder import build_incident_report, build_summary_report
from boru.reporting.render import RENDERERS
from boru.storage.models import ReportRow

ReportFormat = Literal["md", "html", "json"]
ReportKind = Literal["incident", "summary"]


@dataclass(frozen=True)
class StoredReport:
    id: int
    title: str
    kind: str
    format: str
    incident_id: str | None
    created_by: str
    created_at: datetime
    content: str

    @property
    def filename(self) -> str:
        stamp = self.created_at.strftime("%Y%m%dT%H%M%SZ")
        subject = (self.incident_id or "summary")[:16]
        safe = re.sub(r"[^A-Za-z0-9_-]", "", subject)
        return f"boru-{self.kind}-{safe}-{stamp}.{self.format}"


def _to_stored(row: ReportRow) -> StoredReport:
    return StoredReport(
        id=row.id,
        title=row.title,
        kind=row.kind,
        format=row.format,
        incident_id=row.incident_id,
        created_by=row.created_by,
        created_at=row.created_at,
        content=row.content,
    )


def generate_report(
    session: Session,
    kind: ReportKind,
    fmt: ReportFormat,
    *,
    created_by: str,
    incident_id: str | None = None,
    now: datetime | None = None,
) -> StoredReport:
    if fmt not in RENDERERS:
        raise BoruError(f"unknown report format '{fmt}' (use: {', '.join(RENDERERS)})")
    created_by = (created_by or "").strip()
    if not created_by:
        raise BoruError("created_by is required")
    now = now or datetime.now(UTC)

    if kind == "incident":
        if not incident_id:
            raise BoruError("an incident report needs an incident ID")
        report = build_incident_report(session, incident_id, generated_by=created_by, now=now)
        title = f"Incident report: {report.incident.title}"
    elif kind == "summary":
        report = build_summary_report(session, generated_by=created_by, now=now)
        title = "Detection summary"
        incident_id = None
    else:
        raise BoruError(f"unknown report kind '{kind}'")

    row = ReportRow(
        kind=kind,
        incident_id=incident_id,
        title=title[:512],
        format=fmt,
        content=RENDERERS[fmt](report),
        created_by=created_by,
        created_at=now,
    )
    session.add(row)
    session.flush()
    return _to_stored(row)


def list_reports(session: Session, limit: int = 50) -> list[StoredReport]:
    rows = session.scalars(select(ReportRow).order_by(ReportRow.id.desc()).limit(limit))
    return [_to_stored(r) for r in rows]


def get_report(session: Session, report_id: int) -> StoredReport:
    row = session.get(ReportRow, report_id)
    if row is None:
        raise NotFoundError(f"report not found: {report_id}")
    return _to_stored(row)
