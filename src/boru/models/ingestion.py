"""Data models produced by the ingestion layer.

- ``RawRecord``: a record that passed structural validation. Its fields are still
  source-specific; normalization (Phase 3) maps them to the common event model.
- ``IngestionIssue``: a record that was rejected, with location and reason.
- ``IngestionResult``: everything that happened while reading one file.

Invariant: every non-blank item in a file ends up as exactly one record OR one issue.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class IssueKind(StrEnum):
    INVALID_ENCODING = "invalid_encoding"
    PARSE_ERROR = "parse_error"
    NOT_AN_OBJECT = "not_an_object"
    MALFORMED_ROW = "malformed_row"
    MISSING_FIELD = "missing_field"
    INVALID_TIMESTAMP = "invalid_timestamp"
    DUPLICATE = "duplicate"
    INVALID_FIELD_VALUE = "invalid_field_value"


class IngestionIssue(BaseModel):
    model_config = ConfigDict(frozen=True)

    source_file: str
    location: int = Field(description="1-based line number (JSONL/CSV) or item index (JSON).")
    kind: IssueKind
    message: str
    raw: str = Field(description="Offending input, truncated for safe display.")


class RawRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    source: str
    source_file: str
    location: int
    timestamp: datetime = Field(description="Parsed event time, always UTC.")
    timezone_assumed: bool = False
    data: dict[str, Any]
    fingerprint: str = Field(description="SHA-256 of the canonicalised record content.")


class IngestionResult(BaseModel):
    source: str
    source_file: str
    location_unit: Literal["line", "item"]
    records: list[RawRecord] = Field(default_factory=list)
    issues: list[IngestionIssue] = Field(default_factory=list)
    skipped_blank: int = 0

    @property
    def accepted(self) -> int:
        return len(self.records)

    @property
    def rejected(self) -> int:
        return len(self.issues)

    @property
    def total(self) -> int:
        return self.accepted + self.rejected

    @property
    def timezone_assumed_count(self) -> int:
        return sum(r.timezone_assumed for r in self.records)

    def issue_counts(self) -> dict[str, int]:
        return dict(Counter(i.kind.value for i in self.issues))
