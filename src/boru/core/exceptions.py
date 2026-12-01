"""Exception hierarchy for BÖRÜ.

Every error raised by BÖRÜ derives from ``BoruError`` so callers (CLI, dashboard)
can catch project errors without swallowing unrelated bugs.
"""

from __future__ import annotations


class BoruError(Exception):
    """Base class for all BÖRÜ errors."""


class ConfigurationError(BoruError):
    """Invalid or missing configuration (settings file, rule config)."""


class IngestionError(BoruError):
    """A log source could not be read at all (missing file, unsupported format)."""


class ValidationError(BoruError):
    """A single record failed schema validation.

    Record-level problems are normally *collected and reported*, not raised,
    so one bad line never aborts a whole file. This exception exists for
    call sites that validate exactly one record.
    """


class DetectionError(BoruError):
    """A detection rule is misconfigured or failed while evaluating."""


class StorageError(BoruError):
    """A database operation failed."""


class NotFoundError(BoruError):
    """A requested record (incident, investigation, …) does not exist."""


class InvestigationError(BoruError):
    """An investigation change violates the workflow rules."""


class SchemaMissingError(StorageError):
    """The database has no BÖRÜ schema yet (never migrated)."""


class SchemaOutdatedError(StorageError):
    """The database schema is older than the code expects."""


class AuthError(BoruError):
    """A user-account operation was rejected (invalid username, weak password, …)."""
