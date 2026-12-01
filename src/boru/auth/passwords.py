"""Password hashing with scrypt (Python standard library, no extra dependency).

Stored format::

    scrypt$<n>$<r>$<p>$<salt, base64>$<hash, base64>

The cost parameters are stored with each hash, so they can be raised later without
invalidating existing passwords (``needs_rehash`` tells the caller when to upgrade).

scrypt is memory-hard: n=2**15, r=8 needs 32 MiB per guess, which makes GPU and ASIC
brute force expensive. Hashes are compared in constant time.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from functools import lru_cache

SCHEME = "scrypt"
N, R, P = 2**15, 8, 1
SALT_BYTES = 16
KEY_BYTES = 32
_MAXMEM = 128 * 1024 * 1024


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _derive(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=KEY_BYTES, maxmem=_MAXMEM
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(SALT_BYTES)
    key = _derive(password, salt, N, R, P)
    return f"{SCHEME}${N}${R}${P}${_b64(salt)}${_b64(key)}"


def _parse(stored: str) -> tuple[int, int, int, bytes, bytes] | None:
    """Parse a stored hash, rejecting anything outside sane bounds.

    A corrupted or tampered row must make verification fail, never crash it or make it
    allocate unbounded memory (scrypt memory grows with n * r).
    """
    try:
        scheme, n_s, r_s, p_s, salt_s, key_s = stored.split("$")
        if scheme != SCHEME:
            return None
        n, r, p = int(n_s), int(r_s), int(p_s)
        salt = base64.b64decode(salt_s, validate=True)
        key = base64.b64decode(key_s, validate=True)
    except ValueError:  # wrong field count, non-integers, invalid base64
        return None
    power_of_two = n > 1 and n & (n - 1) == 0
    if not (power_of_two and 2**10 <= n <= 2**20 and 1 <= r <= 32 and 1 <= p <= 16):
        return None
    if len(salt) < 8 or len(key) != KEY_BYTES:
        return None
    return n, r, p, salt, key


def verify_password(password: str, stored: str) -> bool:
    parsed = _parse(stored)
    if parsed is None:
        return False
    n, r, p, salt, expected = parsed
    try:
        derived = _derive(password, salt, n, r, p)
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(derived, expected)


def needs_rehash(stored: str) -> bool:
    parsed = _parse(stored)
    return parsed is None or parsed[:3] != (N, R, P)


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return hash_password(secrets.token_urlsafe(16))


def burn_time() -> None:
    """Spend the same work as a real check, for logins with an unknown username.

    Without this, "no such user" would answer much faster than "wrong password",
    letting an attacker discover which usernames exist.
    """
    verify_password("not-the-password", _dummy_hash())
