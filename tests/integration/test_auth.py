"""User accounts, lockout, CLI and the dashboard sign-in gate."""

import io
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from boru.auth import UserService
from boru.auth.service import LOCKOUT, MAX_FAILURES
from boru.cli import main
from boru.core.exceptions import AuthError, NotFoundError
from boru.storage.models import UserRow

GOOD = "a-long-enough-password"


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def users(session, clock):
    return UserService(session, clock=clock)


# ---- accounts -------------------------------------------------------------------------


def test_create_and_authenticate(users, session):
    users.create("Ayse.Yilmaz", GOOD, "analyst")
    user = users.authenticate("ayse.yilmaz", GOOD)
    assert (user.username, user.role, user.can_write) == ("ayse.yilmaz", "analyst", True)
    row = session.query(UserRow).one()
    assert GOOD not in row.password_hash
    assert row.last_login_at is not None


@pytest.mark.parametrize(
    ("username", "password", "role", "message"),
    [
        ("x", GOOD, "analyst", "username"),
        ("Bad Name", GOOD, "analyst", "username"),
        ("ok.user", "short", "analyst", "at least 12"),
        ("ok.user", "my-ok.user-password", "analyst", "must not contain the username"),
        ("ok.user", GOOD, "admin", "role"),
    ],
)
def test_create_validation(users, username, password, role, message):
    with pytest.raises(AuthError, match=message):
        users.create(username, password, role)


def test_duplicate_user(users):
    users.create("bob", GOOD)
    with pytest.raises(AuthError, match="already exists"):
        users.create("BOB", GOOD)


def test_viewer_cannot_write(users):
    users.create("viewer1", GOOD, "viewer")
    assert users.authenticate("viewer1", GOOD).can_write is False


def test_wrong_password_and_unknown_user_look_the_same(users, caplog):
    users.create("bob", GOOD)
    assert users.authenticate("bob", "wrong-password-123") is None
    assert users.authenticate("nobody", "wrong-password-123") is None
    assert users.authenticate("", "") is None
    # Passwords never reach the logs.
    assert "wrong-password-123" not in caplog.text


def test_lockout_after_repeated_failures(users, clock):
    users.create("bob", GOOD)
    for _ in range(MAX_FAILURES):
        assert users.authenticate("bob", "wrong-password-123") is None
    # Locked: even the correct password is refused, with the same generic result.
    assert users.authenticate("bob", GOOD) is None
    clock.now += LOCKOUT + timedelta(seconds=1)
    assert users.authenticate("bob", GOOD) is not None


def test_successful_login_resets_failure_count(users):
    users.create("bob", GOOD)
    for _ in range(MAX_FAILURES - 1):
        users.authenticate("bob", "wrong-password-123")
    assert users.authenticate("bob", GOOD) is not None
    for _ in range(MAX_FAILURES - 1):
        users.authenticate("bob", "wrong-password-123")
    assert users.authenticate("bob", GOOD) is not None  # counter was reset


def test_disable_password_change_role(users):
    users.create("bob", GOOD)
    users.set_active("bob", False)
    assert users.authenticate("bob", GOOD) is None
    assert users.get_active("bob") is None
    users.set_active("bob", True)
    users.set_password("bob", "another-long-password")
    assert users.authenticate("bob", GOOD) is None
    assert users.authenticate("bob", "another-long-password") is not None
    users.set_role("bob", "viewer")
    assert users.get_active("bob").role == "viewer"
    with pytest.raises(NotFoundError):
        users.set_active("ghost", False)


# ---- CLI --------------------------------------------------------------------------------


def test_cli_user_lifecycle(cli_db, monkeypatch, capsys):
    assert main(["db", "upgrade"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO(GOOD + "\n"))
    assert main(["user", "add", "analyst.a", "--password-stdin"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO(GOOD + "\n"))
    assert main(["user", "add", "viewer.b", "--role", "viewer", "--password-stdin"]) == 0
    assert main(["user", "role", "viewer.b", "analyst"]) == 0
    assert main(["user", "disable", "viewer.b"]) == 0
    capsys.readouterr()
    assert main(["user", "list"]) == 0
    out = capsys.readouterr().out
    assert "analyst.a" in out and "viewer.b" in out and "2 user(s)." in out
    assert GOOD not in out
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert main(["user", "passwd", "analyst.a", "--password-stdin"]) == 1  # policy enforced


def test_cli_prompts_twice_and_rejects_mismatch(cli_db, monkeypatch):
    assert main(["db", "upgrade"]) == 0
    answers = iter([GOOD, GOOD + "x"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    assert main(["user", "add", "bob"]) == 1


# ---- dashboard gate -------------------------------------------------------------------

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

VIEWS = Path(__file__).parents[2] / "src" / "boru" / "dashboard" / "views"


@pytest.fixture
def dashboard_db(cli_db, monkeypatch):
    from streamlit import cache_data, cache_resource

    assert main(["load"]) == 0
    for name, role in (("analyst.a", "analyst"), ("viewer.b", "viewer")):
        monkeypatch.setattr("sys.stdin", io.StringIO(GOOD + "\n"))
        assert main(["user", "add", name, "--role", role, "--password-stdin"]) == 0
    cache_data.clear()
    cache_resource.clear()
    return cli_db


def _sign_in(view: str, username: str, password: str) -> AppTest:
    at = AppTest.from_file(str(VIEWS / f"{view}.py"), default_timeout=60).run()
    assert not at.exception, at.exception
    at.text_input[0].set_value(username)
    at.text_input[1].set_value(password)
    at.button[0].click().run()
    assert not at.exception, at.exception
    return at


def test_dashboard_requires_sign_in_once_accounts_exist(dashboard_db):
    at = AppTest.from_file(str(VIEWS / "overview.py"), default_timeout=60).run()
    assert [ti.label for ti in at.text_input] == ["Kullanıcı adı", "Parola"]
    assert not any("2.258" in m.value for m in at.markdown)  # no data before sign-in


def test_wrong_password_shows_generic_error(dashboard_db):
    at = _sign_in("overview", "analyst.a", "wrong-password-123")
    assert [e.value for e in at.error] == ["Kullanıcı adı veya parola hatalı."]


def test_unknown_user_gets_the_same_error(dashboard_db):
    at = _sign_in("overview", "nobody", "wrong-password-123")
    assert [e.value for e in at.error] == ["Kullanıcı adı veya parola hatalı."]


def test_sign_in_shows_data(dashboard_db):
    at = _sign_in("overview", "analyst.a", GOOD)
    assert any("2.258" in m.value for m in at.markdown)


def test_viewer_is_read_only(dashboard_db):
    at = _sign_in("investigations", "viewer.b", GOOD)
    assert any("Görüntüleyici" in i.value for i in at.info)
    assert "Durumu güncelle" not in [b.label for b in at.button]


def test_analyst_actions_are_attributed_to_the_account(dashboard_db):
    from boru.investigation import InvestigationService
    from boru.storage.db import create_db_engine, make_session_factory

    at = _sign_in("investigations", "analyst.a", GOOD)
    incident_id = at.selectbox[0].value
    assert not any(ti.label == "Adınız" for ti in at.text_input)  # no free-text identity
    at.selectbox[1].set_value("investigating")
    next(b for b in at.button if b.label == "Durumu güncelle").click().run()
    assert not at.exception, at.exception

    engine = create_db_engine(dashboard_db)
    with make_session_factory(engine)() as s:
        history = InvestigationService(s).get(incident_id).history
    engine.dispose()
    assert history[-1].actor == "analyst.a"


def test_disabled_account_is_signed_out(dashboard_db):
    at = _sign_in("overview", "analyst.a", GOOD)
    assert main(["user", "disable", "analyst.a"]) == 0
    at.run()
    assert [ti.label for ti in at.text_input] == ["Kullanıcı adı", "Parola"]


def test_required_mode_without_accounts(cli_db, monkeypatch):
    from streamlit import cache_data, cache_resource

    from boru.core.config import get_settings

    assert main(["load"]) == 0
    monkeypatch.setenv("BORU_DASHBOARD_AUTH", "required")
    get_settings.cache_clear()
    cache_data.clear()
    cache_resource.clear()
    at = AppTest.from_file(str(VIEWS / "overview.py"), default_timeout=60).run()
    assert any("boru user add" in e.value for e in at.error)


def test_logging_never_contains_passwords(users, caplog):
    caplog.set_level(logging.INFO, logger="boru")
    users.create("bob", GOOD)
    users.authenticate("bob", GOOD)
    users.authenticate("bob", "wrong-password-123")
    assert GOOD not in caplog.text and "wrong-password-123" not in caplog.text
