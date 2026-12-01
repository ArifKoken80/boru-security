"""Application settings.

Settings are resolved in this order (highest priority first):
1. Environment variables prefixed with ``BORU_`` (e.g. ``BORU_LOG_LEVEL=DEBUG``).
2. A ``.env`` file in the working directory.
3. The defaults declared below.

Keeping configuration in one typed object means invalid values (e.g. a typo in
the log level) fail fast at startup instead of deep inside the pipeline.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="BORU_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: LogLevel = "INFO"
    log_json: bool = Field(
        default=False, description="Emit logs as JSON lines (useful in containers/CI)."
    )

    dashboard_auth: Literal["auto", "required"] = Field(
        default="auto",
        description="auto: login is required once any user exists (local single-user mode "
        "until then); required: always require login.",
    )
    ui_language: Literal["tr", "en"] = Field(
        default="tr", description="Default dashboard language (viewers can switch)."
    )
    max_file_size_mb: int = Field(default=100, gt=0, description="Per-file ingestion limit.")

    data_dir: Path = PROJECT_ROOT / "data"
    rules_file: Path = PROJECT_ROOT / "config" / "rules.yaml"
    database_url: str = Field(
        default=f"sqlite:///{(PROJECT_ROOT / 'data' / 'boru.db').as_posix()}",
        description="SQLAlchemy URL. SQLite by default; PostgreSQL-compatible design.",
    )

    @property
    def database_url_safe(self) -> str:
        """The database URL with any password masked, for logs and terminal output."""
        from sqlalchemy.engine import make_url

        try:
            return make_url(self.database_url).render_as_string(hide_password=True)
        except Exception:  # unparsable URL: never echo it, it may contain a secret
            return "<unparsable database URL>"

    @property
    def samples_dir(self) -> Path:
        return self.data_dir / "samples"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance (cached)."""
    return Settings()
