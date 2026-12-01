"""Ingestion entry point: file validation + record validation.

``ingest_file`` turns one log file into an ``IngestionResult``. Validation steps,
applied identically to every format:

1. File-level: exists, is a regular file, extension matches format, non-empty,
   within the configured size limit.
2. Record-level: decoded successfully, is a JSON object, has all required fields,
   has a parseable timestamp, is not an exact duplicate of an earlier record.

Rejected records become ``IngestionIssue`` objects. Nothing is silently dropped;
the only items not reported as issues are blank lines, which are counted.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from boru.core.config import get_settings
from boru.core.exceptions import IngestionError
from boru.core.logging import get_logger
from boru.core.timeutils import parse_timestamp
from boru.ingestion.readers import ReadItem, read_csv, read_json, read_jsonl, read_syslog
from boru.ingestion.sources import FORMAT_EXTENSIONS, LogFormat, SourceSpec
from boru.models.ingestion import IngestionIssue, IngestionResult, IssueKind, RawRecord

log = get_logger(__name__)

MAX_RAW_DISPLAY = 500


def ingest_file(
    path: Path | str, spec: SourceSpec, *, max_file_size_mb: int | None = None
) -> IngestionResult:
    path = Path(path)
    limit_mb = max_file_size_mb if max_file_size_mb is not None else get_settings().max_file_size_mb
    _validate_file(path, spec, limit_mb)

    result = IngestionResult(
        source=spec.name,
        source_file=path.name,
        location_unit="item" if spec.format is LogFormat.JSON else "line",
    )
    seen: dict[str, int] = {}

    for item in _read(path, spec):
        if item.blank:
            result.skipped_blank += 1
            continue
        outcome = _validate_item(item, spec, path.name, seen, result.location_unit)
        if isinstance(outcome, IngestionIssue):
            result.issues.append(outcome)
        else:
            result.records.append(outcome)

    log.info(
        "ingested %s as '%s': %d accepted, %d rejected, %d blank",
        path.name,
        spec.name,
        result.accepted,
        result.rejected,
        result.skipped_blank,
    )
    return result


def fingerprint(data: dict[str, Any]) -> str:
    """Stable content hash: key order and whitespace do not affect it."""
    canonical = json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_file(path: Path, spec: SourceSpec, limit_mb: int) -> None:
    if not path.exists():
        raise IngestionError(f"file not found: {path}")
    if not path.is_file():
        raise IngestionError(f"not a regular file: {path}")
    allowed = FORMAT_EXTENSIONS[spec.format]
    if path.suffix.lower() not in allowed:
        raise IngestionError(
            f"{path.name}: extension '{path.suffix}' does not match format '{spec.format}' "
            f"(expected one of: {', '.join(sorted(allowed))})"
        )
    size = path.stat().st_size
    if size == 0:
        raise IngestionError(f"{path.name}: file is empty")
    if size > limit_mb * 1024 * 1024:
        raise IngestionError(f"{path.name}: file size {size} bytes exceeds limit of {limit_mb} MB")


def _read(path: Path, spec: SourceSpec) -> Iterator[ReadItem]:
    match spec.format:
        case LogFormat.JSONL:
            return read_jsonl(path)
        case LogFormat.JSON:
            return read_json(path)
        case LogFormat.CSV:
            return read_csv(path, spec.required_fields)
        case LogFormat.SYSLOG:
            return read_syslog(path)


def _is_blank(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _validate_item(
    item: ReadItem, spec: SourceSpec, file_name: str, seen: dict[str, int], unit: str
) -> RawRecord | IngestionIssue:
    def issue(kind: IssueKind, message: str) -> IngestionIssue:
        raw = item.raw if len(item.raw) <= MAX_RAW_DISPLAY else item.raw[:MAX_RAW_DISPLAY] + "…"
        return IngestionIssue(
            source_file=file_name, location=item.location, kind=kind, message=message, raw=raw
        )

    if item.error is not None:
        return issue(item.error, item.message)

    data = item.value
    if not isinstance(data, dict):
        return issue(IssueKind.NOT_AN_OBJECT, f"expected an object, got {type(data).__name__}")

    missing = [f for f in spec.required_fields if _is_blank(data.get(f))]
    if missing:
        return issue(IssueKind.MISSING_FIELD, f"missing required field(s): {', '.join(missing)}")

    try:
        timestamp, assumed = parse_timestamp(data[spec.timestamp_field])
    except ValueError as exc:
        return issue(IssueKind.INVALID_TIMESTAMP, str(exc))

    digest = fingerprint(data)
    if digest in seen:
        return issue(IssueKind.DUPLICATE, f"identical to record at {unit} {seen[digest]}")
    seen[digest] = item.location

    return RawRecord(
        source=spec.name,
        source_file=file_name,
        location=item.location,
        timestamp=timestamp,
        timezone_assumed=assumed,
        data=data,
        fingerprint=digest,
    )
