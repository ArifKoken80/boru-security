"""Processing pipeline: files -> ingestion -> normalization -> sorted event stream.

Later phases extend this (detection, correlation, scoring, storage). The pipeline
is deliberately a plain function over plain data so each stage can be tested in
isolation and the whole flow can be tested end-to-end.

Failure isolation:
- A file that cannot be read is reported in its ``FileReport`` and the other files
  are still processed.
- The same event arriving twice from *different* files (e.g. a log re-exported)
  is reported as a duplicate; the first occurrence is kept.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from boru.core.exceptions import IngestionError
from boru.core.logging import get_logger
from boru.ingestion import get_source, ingest_file
from boru.ingestion.sources import SourceSpec
from boru.models.event import NormalizedEvent
from boru.models.ingestion import IngestionIssue, IssueKind
from boru.normalization import normalize

log = get_logger(__name__)

SAMPLE_INPUTS: tuple[tuple[str, str], ...] = (
    ("auth.jsonl", "auth"),
    ("firewall.csv", "firewall"),
    ("web_access.json", "web"),
    ("windows_security.jsonl", "windows"),
    ("linux_auth.log", "syslog"),
)


@dataclass
class FileReport:
    path: Path
    source: str
    accepted: int = 0
    blank: int = 0
    events: int = 0
    issues: list[IngestionIssue] = field(default_factory=list)
    error: str | None = None

    @property
    def rejected(self) -> int:
        return len(self.issues)


@dataclass
class PipelineResult:
    events: list[NormalizedEvent] = field(default_factory=list)
    files: list[FileReport] = field(default_factory=list)

    @property
    def issues(self) -> list[IngestionIssue]:
        return [issue for report in self.files for issue in report.issues]

    @property
    def failed_files(self) -> list[FileReport]:
        return [report for report in self.files if report.error]

    def event_type_counts(self) -> dict[str, int]:
        return dict(Counter(e.event_type.value for e in self.events).most_common())


def sample_inputs(samples_dir: Path) -> list[tuple[Path, SourceSpec]]:
    return [(samples_dir / name, get_source(source)) for name, source in SAMPLE_INPUTS]


def process_files(inputs: Iterable[tuple[Path | str, SourceSpec]]) -> PipelineResult:
    result = PipelineResult()
    seen: dict[str, str] = {}  # event_id -> file it first came from

    for raw_path, spec in inputs:
        path = Path(raw_path)
        report = FileReport(path=path, source=spec.name)
        result.files.append(report)
        try:
            ingested = ingest_file(path, spec)
        except IngestionError as exc:
            report.error = str(exc)
            log.error("skipping %s: %s", path.name, exc)
            continue

        normalized = normalize(ingested)
        report.accepted = ingested.accepted
        report.blank = ingested.skipped_blank
        report.issues = [*ingested.issues, *normalized.issues]

        for event in normalized.events:
            first_file = seen.get(event.event_id)
            if first_file is not None:
                report.issues.append(
                    IngestionIssue(
                        source_file=path.name,
                        location=event.provenance.location,
                        kind=IssueKind.DUPLICATE,
                        message=f"event {event.event_id} already ingested from {first_file}",
                        raw=event.description,
                    )
                )
                continue
            seen[event.event_id] = path.name
            result.events.append(event)
            report.events += 1

    result.events.sort(key=lambda e: (e.timestamp, e.event_id))
    return result
