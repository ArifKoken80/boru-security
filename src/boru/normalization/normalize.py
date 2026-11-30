"""Apply mappers to an ``IngestionResult``. Failures become issues, never silent drops."""

from __future__ import annotations

from dataclasses import dataclass, field

from pydantic import ValidationError as PydanticValidationError

from boru.core.exceptions import ConfigurationError
from boru.models.event import NormalizedEvent
from boru.models.ingestion import IngestionIssue, IngestionResult, IssueKind, RawRecord
from boru.normalization.mappers import MAPPERS, MappingError


@dataclass
class NormalizationResult:
    source: str
    source_file: str
    events: list[NormalizedEvent] = field(default_factory=list)
    issues: list[IngestionIssue] = field(default_factory=list)


def normalize_record(record: RawRecord) -> NormalizedEvent:
    """Map one record. Raises ``MappingError`` with a readable message on failure."""
    try:
        mapper = MAPPERS[record.source]
    except KeyError:
        raise ConfigurationError(f"no mapper registered for source '{record.source}'") from None
    try:
        return mapper(record)
    except PydanticValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(p) for p in first["loc"]) or "event"
        raise MappingError(f"{location}: {first['msg']}") from None


def normalize(result: IngestionResult) -> NormalizationResult:
    out = NormalizationResult(source=result.source, source_file=result.source_file)
    for record in result.records:
        try:
            out.events.append(normalize_record(record))
        except MappingError as exc:
            out.issues.append(
                IngestionIssue(
                    source_file=record.source_file,
                    location=record.location,
                    kind=IssueKind.INVALID_FIELD_VALUE,
                    message=str(exc),
                    raw=str(record.data)[:500],
                )
            )
    return out
