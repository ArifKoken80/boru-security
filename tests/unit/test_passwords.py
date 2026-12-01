import pytest

from boru.auth.passwords import (
    N,
    burn_time,
    hash_password,
    needs_rehash,
    verify_password,
)


def test_hash_and_verify():
    stored = hash_password("correct horse battery staple")
    assert verify_password("correct horse battery staple", stored)
    assert not verify_password("correct horse battery stapl", stored)
    assert not verify_password("", stored)


def test_format_and_salt():
    a, b = hash_password("same password!!"), hash_password("same password!!")
    assert a != b  # random salt per hash
    scheme, n, r, p, _salt, _key = a.split("$")
    assert (scheme, int(n), int(r), int(p)) == ("scrypt", N, 8, 1)
    assert "same password" not in a  # the password itself is never stored


@pytest.mark.parametrize(
    "stored",
    [
        "",
        "plaintext",
        "bcrypt$x",
        "scrypt$1$2$3$!!!$!!!",  # n not a power of two, invalid base64
        "scrypt$1048576000$8$1$c2FsdHNhbHQ=$a2V5",  # absurd memory cost
        "scrypt$32768$8$1$c2FsdHNhbHQ=$dG9vc2hvcnQ=",  # wrong key length
    ],
)
def test_malformed_hash_never_verifies(stored):
    assert not verify_password("anything", stored)


def test_needs_rehash_when_parameters_change():
    stored = hash_password("rotate me please")
    assert not needs_rehash(stored)
    weaker = stored.replace(f"scrypt${N}$", "scrypt$1024$", 1)
    assert needs_rehash(weaker)
    assert needs_rehash("garbage")


def test_burn_time_runs():
    burn_time()  # must not raise; it only spends time
