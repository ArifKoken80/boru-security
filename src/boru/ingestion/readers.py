"""Format readers.

Readers only *decode* a file into items. They do not apply business validation;
that happens in ``ingest.py`` so that the rules are identical for every format.

Error policy:
- A problem confined to one item (bad JSON line, short CSV row) -> yielded as an
  item with ``error`` set, so ingestion can report it and continue.
- A problem that makes the whole file unreadable (invalid JSON document, missing
  CSV header columns) -> ``IngestionError``.
"""

from __future__ import annotations

import codecs
import csv
import json
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from boru.core.exceptions import IngestionError
from boru.models.ingestion import IssueKind

_CSV_EXTRA = "__extra_columns__"


@dataclass(frozen=True, slots=True)
class ReadItem:
    location: int
    raw: str
    value: Any = None
    error: IssueKind | None = None
    message: str = ""
    blank: bool = False


def read_jsonl(path: Path) -> Iterator[ReadItem]:
    """One JSON value per line. Read as bytes so a single badly encoded line is isolated."""
    with path.open("rb") as fh:
        for number, line in enumerate(fh, start=1):
            if number == 1 and line.startswith(codecs.BOM_UTF8):
                line = line[len(codecs.BOM_UTF8) :]
            try:
                text = line.decode("utf-8").strip()
            except UnicodeDecodeError as exc:
                yield ReadItem(
                    number,
                    repr(line[:200]),
                    error=IssueKind.INVALID_ENCODING,
                    message=f"line is not valid UTF-8: {exc.reason}",
                )
                continue
            if not text:
                yield ReadItem(number, "", blank=True)
                continue
            try:
                yield ReadItem(number, text, value=json.loads(text))
            except json.JSONDecodeError as exc:
                yield ReadItem(
                    number,
                    text,
                    error=IssueKind.PARSE_ERROR,
                    message=f"invalid JSON: {exc.msg} (column {exc.colno})",
                )


def read_json(path: Path) -> Iterator[ReadItem]:
    """A JSON array of events, or an object wrapping them under ``"events"``."""
    try:
        document = json.loads(path.read_text(encoding="utf-8-sig"))
    except UnicodeDecodeError as exc:
        raise IngestionError(f"{path.name}: file is not valid UTF-8 ({exc.reason})") from None
    except json.JSONDecodeError as exc:
        raise IngestionError(
            f"{path.name}: not a valid JSON document "
            f"(line {exc.lineno}, column {exc.colno}: {exc.msg})"
        ) from None

    if isinstance(document, list):
        items = document
    elif isinstance(document, dict) and isinstance(document.get("events"), list):
        items = document["events"]
    else:
        raise IngestionError(
            f"{path.name}: expected a JSON array or an object with an 'events' array"
        )

    for index, item in enumerate(items, start=1):
        yield ReadItem(index, json.dumps(item, ensure_ascii=False), value=item)


def read_csv(path: Path, required_fields: Sequence[str]) -> Iterator[ReadItem]:
    """CSV with a header row. Fully blank rows are skipped by the csv module."""
    try:
        with path.open(newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh, restkey=_CSV_EXTRA)
            if not reader.fieldnames:
                raise IngestionError(f"{path.name}: CSV file has no header row")
            header = [name.strip() for name in reader.fieldnames]
            if len(set(header)) != len(header):
                raise IngestionError(f"{path.name}: CSV header contains duplicate columns")
            missing = [f for f in required_fields if f not in header]
            if missing:
                raise IngestionError(
                    f"{path.name}: CSV header is missing required column(s): {', '.join(missing)}"
                )
            reader.fieldnames = header

            for row in reader:
                location = reader.line_num
                raw = json.dumps(row, ensure_ascii=False)
                if _CSV_EXTRA in row:
                    found = len(header) + len(row[_CSV_EXTRA])
                    yield ReadItem(
                        location,
                        raw,
                        error=IssueKind.MALFORMED_ROW,
                        message=f"row has {found} columns, header has {len(header)}",
                    )
                elif any(value is None for value in row.values()):
                    yield ReadItem(
                        location,
                        raw,
                        error=IssueKind.MALFORMED_ROW,
                        message=f"row has fewer columns than the header ({len(header)})",
                    )
                else:
                    yield ReadItem(location, raw, value={k: v.strip() for k, v in row.items()})
    except UnicodeDecodeError as exc:
        raise IngestionError(f"{path.name}: file is not valid UTF-8 ({exc.reason})") from None
    except csv.Error as exc:
        raise IngestionError(f"{path.name}: CSV parsing failed: {exc}") from None


# rsyslog "high precision" file format (RSYSLOG_FileFormat), the default on modern
# Linux distributions:  2026-11-28T23:10:41.123456+00:00 host program[pid]: message
# Unlike the classic "Nov 28 23:10:41" format it carries the year and the UTC offset,
# so timestamps are unambiguous.
SYSLOG_LINE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2}))"
    r"\s+(?P<host>\S+)"
    r"\s+(?P<program>[A-Za-z0-9_.()/-]+?)(?:\[(?P<pid>\d+)\])?:"
    r"\s?(?P<message>.*)$"
)


def read_syslog(path: Path) -> Iterator[ReadItem]:
    """One syslog line per event. Lines in another format are reported, not dropped."""
    with path.open("rb") as fh:
        for number, line in enumerate(fh, start=1):
            if number == 1 and line.startswith(codecs.BOM_UTF8):
                line = line[len(codecs.BOM_UTF8) :]
            try:
                text = line.decode("utf-8").rstrip("\r\n")
            except UnicodeDecodeError as exc:
                yield ReadItem(
                    number,
                    repr(line[:200]),
                    error=IssueKind.INVALID_ENCODING,
                    message=f"line is not valid UTF-8: {exc.reason}",
                )
                continue
            if not text.strip():
                yield ReadItem(number, "", blank=True)
                continue
            match = SYSLOG_LINE.match(text)
            if match is None:
                yield ReadItem(
                    number,
                    text,
                    error=IssueKind.PARSE_ERROR,
                    message="not a high-precision syslog line "
                    "(expected 'ISO-8601-timestamp host program[pid]: message')",
                )
                continue
            fields = match.groupdict()
            fields["pid"] = int(fields["pid"]) if fields["pid"] else None
            yield ReadItem(number, text, value=fields)
