"""Logging setup.

Uses only the standard library. Two output modes:
- human-readable text for local development,
- JSON lines for machine consumption (CI, containers, log shippers).

Note: this is BÖRÜ's *own* operational logging, not the security events it analyses.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime

_TEXT_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON objects with UTC timestamps."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


class _CurrentStderrHandler(logging.StreamHandler):
    """Writes to whatever ``sys.stderr`` is *now*, not the object seen at creation.

    ``sys.stderr`` can be replaced after logging is configured (the CLI re-wraps it as
    UTF-8; test runners swap it per test). A handler holding the old object would write
    to a closed stream.
    """

    @property
    def stream(self):  # type: ignore[override]
        return sys.stderr

    @stream.setter
    def stream(self, _value) -> None:
        pass


def configure_logging(level: str = "INFO", json_output: bool = False) -> None:
    """Configure the ``boru`` logger hierarchy. Safe to call more than once."""
    handler = _CurrentStderrHandler()
    handler.setFormatter(JsonFormatter() if json_output else logging.Formatter(_TEXT_FORMAT))

    logger = logging.getLogger("boru")
    logger.handlers.clear()
    logger.addHandler(handler)
    logger.setLevel(level.upper())
    logger.propagate = False


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under the ``boru`` namespace."""
    return logging.getLogger(name if name.startswith("boru") else f"boru.{name}")
