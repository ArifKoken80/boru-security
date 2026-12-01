"""Dashboard user accounts: creation, authentication, lockout.

Rules:
- usernames: lower-case letters, digits, dot, dash, underscore (2-64 chars)
- passwords: at least 12 characters, not containing the username
- roles: ``viewer`` (read only) and ``analyst`` (can change investigations and create reports)
- after MAX_FAILURES consecutive failures an account is locked for LOCKOUT
- one generic failure result for every reason, so the caller cannot reveal whether a
  username exists or an account is locked
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from boru.auth.passwords import burn_time, hash_password, needs_rehash, verify_password
from boru.core.exceptions import AuthError, NotFoundError
from boru.core.logging import get_logger
from boru.storage.models import UserRow

log = get_logger(__name__)

Role = Literal["viewer", "analyst"]
ROLES: tuple[Role, ...] = ("viewer", "analyst")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 1024
MAX_FAILURES = 5
LOCKOUT = timedelta(minutes=15)

Clock = Callable[[], datetime]


@dataclass(frozen=True)
class AuthUser:
    username: str
    role: Role

    @property
    def can_write(self) -> bool:
        return self.role == "analyst"


def validate_password(username: str, password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AuthError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise AuthError(f"password must be at most {MAX_PASSWORD_LENGTH} characters")
    if username.lower() in password.lower():
        raise AuthError("password must not contain the username")


class UserService:
    def __init__(self, session: Session, clock: Clock | None = None) -> None:
        self.session = session
        self.clock = clock or (lambda: datetime.now(UTC))

    # ---- management --------------------------------------------------------------------

    def count(self) -> int:
        return self.session.scalar(select(func.count()).select_from(UserRow)) or 0

    def _get(self, username: str) -> UserRow | None:
        return self.session.scalar(select(UserRow).where(UserRow.username == username.lower()))

    def _require(self, username: str) -> UserRow:
        row = self._get(username)
        if row is None:
            raise NotFoundError(f"no such user: {username}")
        return row

    def create(self, username: str, password: str, role: str = "analyst") -> AuthUser:
        username = username.strip().lower()
        if not USERNAME_RE.match(username):
            raise AuthError(
                "username must be 2-64 characters: lower-case letters, digits, '.', '-' or '_'"
            )
        if role not in ROLES:
            raise AuthError(f"role must be one of: {', '.join(ROLES)}")
        validate_password(username, password)
        if self._get(username) is not None:
            raise AuthError(f"user already exists: {username}")
        self.session.add(
            UserRow(
                username=username,
                password_hash=hash_password(password),
                role=role,
                created_at=self.clock(),
            )
        )
        self.session.flush()
        log.info("user created: %s (%s)", username, role)
        return AuthUser(username, role)  # type: ignore[arg-type]

    def set_password(self, username: str, password: str) -> None:
        row = self._require(username)
        validate_password(row.username, password)
        row.password_hash = hash_password(password)
        row.failed_attempts = 0
        row.locked_until = None
        self.session.flush()

    def set_active(self, username: str, active: bool) -> None:
        self._require(username).is_active = active
        self.session.flush()

    def set_role(self, username: str, role: str) -> None:
        if role not in ROLES:
            raise AuthError(f"role must be one of: {', '.join(ROLES)}")
        self._require(username).role = role
        self.session.flush()

    def list(self) -> list[UserRow]:
        return list(self.session.scalars(select(UserRow).order_by(UserRow.username)))

    def get_active(self, username: str) -> AuthUser | None:
        """The user if they still exist and are active (used to re-check live sessions)."""
        row = self._get(username)
        if row is None or not row.is_active:
            return None
        return AuthUser(row.username, row.role)  # type: ignore[arg-type]

    # ---- authentication ----------------------------------------------------------------

    def authenticate(self, username: str, password: str) -> AuthUser | None:
        """Return the user on success, None on any failure (reason is logged, not returned)."""
        now = self.clock()
        row = self._get(username.strip()) if username else None
        if row is None:
            burn_time()
            log.warning("login failed: unknown user")
            return None

        locked = row.locked_until is not None and row.locked_until > now
        if locked or not row.is_active:
            burn_time()
            log.warning(
                "login refused for %s: %s", row.username, "locked" if locked else "disabled"
            )
            return None

        if not verify_password(password[:MAX_PASSWORD_LENGTH], row.password_hash):
            row.failed_attempts += 1
            if row.failed_attempts >= MAX_FAILURES:
                row.locked_until = now + LOCKOUT
                row.failed_attempts = 0
                log.warning("account %s locked for %s", row.username, LOCKOUT)
            self.session.flush()
            log.warning("login failed for %s", row.username)
            return None

        row.failed_attempts = 0
        row.locked_until = None
        row.last_login_at = now
        if needs_rehash(row.password_hash):
            row.password_hash = hash_password(password)
        self.session.flush()
        log.info("login succeeded for %s", row.username)
        return AuthUser(row.username, row.role)  # type: ignore[arg-type]
