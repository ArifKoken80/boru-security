import json
import logging

import pytest
from pydantic import ValidationError as PydanticValidationError

from boru import __version__
from boru.cli import main
from boru.core.config import Settings
from boru.core.exceptions import BoruError, IngestionError, StorageError
from boru.core.logging import JsonFormatter, configure_logging, get_logger


def test_settings_defaults():
    s = Settings()
    assert s.log_level == "INFO"
    assert s.database_url.startswith("sqlite:///")
    assert s.samples_dir == s.data_dir / "samples"


def test_settings_env_override(monkeypatch):
    monkeypatch.setenv("BORU_LOG_LEVEL", "DEBUG")
    assert Settings().log_level == "DEBUG"


def test_settings_rejects_invalid_log_level(monkeypatch):
    monkeypatch.setenv("BORU_LOG_LEVEL", "LOUD")
    with pytest.raises(PydanticValidationError):
        Settings()


def test_exception_hierarchy():
    assert issubclass(IngestionError, BoruError)
    assert issubclass(StorageError, BoruError)


def test_json_formatter_outputs_valid_json():
    record = logging.LogRecord("boru.test", logging.INFO, __file__, 1, "hello %s", ("x",), None)
    data = json.loads(JsonFormatter().format(record))
    assert data["message"] == "hello x"
    assert data["level"] == "INFO"
    assert data["timestamp"].endswith("+00:00")


def test_get_logger_namespacing():
    configure_logging("WARNING")
    assert get_logger("ingestion").name == "boru.ingestion"
    assert get_logger("boru.detect").name == "boru.detect"


def test_cli_version(capsys):
    assert main(["version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_cli_info(capsys):
    assert main(["info"]) == 0
    assert "database_url" in capsys.readouterr().out


def test_database_password_never_printed(monkeypatch, capsys):
    from boru.core.config import get_settings

    monkeypatch.setenv("BORU_DATABASE_URL", "postgresql+psycopg://boru:s3cret-pass@db:5432/boru")
    get_settings.cache_clear()
    try:
        assert "s3cret-pass" not in get_settings().database_url_safe
        assert main(["info"]) == 0
        out = capsys.readouterr().out
        assert "s3cret-pass" not in out
        assert "db:5432/boru" in out
    finally:
        get_settings.cache_clear()


def test_unparsable_url_is_not_echoed(monkeypatch):
    from boru.core.config import Settings

    monkeypatch.setenv("BORU_DATABASE_URL", "::not a url with secret::")
    assert "secret" not in Settings().database_url_safe
