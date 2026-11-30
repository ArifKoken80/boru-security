"""BÖRÜ ingestion: read JSONL / JSON / CSV log files with structured error reporting."""

from boru.ingestion.ingest import fingerprint, ingest_file
from boru.ingestion.sources import KNOWN_SOURCES, LogFormat, SourceSpec, get_source

__all__ = ["KNOWN_SOURCES", "LogFormat", "SourceSpec", "fingerprint", "get_source", "ingest_file"]
