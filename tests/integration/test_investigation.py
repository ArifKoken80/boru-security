from datetime import UTC, datetime, timedelta

import pytest

from boru.cli import main
from boru.core.exceptions import InvestigationError, NotFoundError
from boru.investigation import InvestigationService
from boru.models.investigation import InvestigationStatus as S
from boru.storage.repository import save_analysis


class FakeClock:
    def __init__(self):
        self.now = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)

    def __call__(self):
        self.now += timedelta(minutes=1)
        return self.now


@pytest.fixture
def incident_id(session, sample_analysis):
    save_analysis(session, sample_analysis)
    session.commit()
    return sample_analysis.incidents[0].incident_id


@pytest.fixture
def svc(session):
    return InvestigationService(session, clock=FakeClock())


def test_full_lifecycle_with_audit_trail(svc, incident_id):
    svc.assign(incident_id, "ayse", actor="lead")
    svc.change_status(incident_id, S.INVESTIGATING, actor="ayse")
    svc.add_note(incident_id, author="ayse", body="Login confirmed by user via phone.")
    view = svc.change_status(incident_id, "resolved", actor="ayse", comment="Legitimate travel.")

    assert view.status is S.RESOLVED
    assert view.resolution == "Legitimate travel."
    assert view.closed_at is not None
    assert [n.body for n in view.notes] == ["Login confirmed by user via phone."]
    assert [(h.action, h.old_value, h.new_value) for h in view.history] == [
        ("created", None, "new"),
        ("assigned", None, "ayse"),
        ("status_changed", "new", "investigating"),
        ("note_added", None, None),
        ("status_changed", "investigating", "resolved"),
    ]
    times = [h.changed_at for h in view.history[1:]]
    assert times == sorted(times)


def test_reopen_clears_closure(svc, incident_id):
    svc.change_status(incident_id, S.FALSE_POSITIVE, actor="a", comment="Known scanner.")
    view = svc.change_status(incident_id, S.INVESTIGATING, actor="b", comment="New evidence.")
    assert view.closed_at is None
    assert view.resolution is None
    assert view.history[-1].comment == "New evidence."


@pytest.mark.parametrize(
    ("path", "target"),
    [
        ([], S.RESOLVED),  # cannot resolve without investigating first
        ([], S.NEW),  # already new
        ([S.INVESTIGATING], S.NEW),  # no going back to new
        ([S.FALSE_POSITIVE], S.RESOLVED),  # closed -> closed not allowed
    ],
)
def test_invalid_transitions(svc, incident_id, path, target):
    for step in path:
        svc.change_status(incident_id, step, actor="a", comment="c")
    with pytest.raises(InvestigationError):
        svc.change_status(incident_id, target, actor="a", comment="c")


@pytest.mark.parametrize("comment", [None, "", "   "])
def test_closing_requires_justification(svc, incident_id, comment):
    with pytest.raises(InvestigationError, match="justification"):
        svc.change_status(incident_id, S.FALSE_POSITIVE, actor="a", comment=comment)


def test_unknown_status_and_missing_actor(svc, incident_id):
    with pytest.raises(InvestigationError, match="unknown status"):
        svc.change_status(incident_id, "done", actor="a")
    with pytest.raises(InvestigationError, match="actor"):
        svc.change_status(incident_id, S.INVESTIGATING, actor=" ")


def test_note_validation(svc, incident_id):
    with pytest.raises(InvestigationError, match="note body"):
        svc.add_note(incident_id, author="a", body="  ")
    with pytest.raises(InvestigationError, match="exceeds"):
        svc.add_note(incident_id, author="a", body="x" * 10_001)


def test_assign_and_unassign(svc, incident_id):
    svc.assign(incident_id, "ayse", actor="lead")
    with pytest.raises(InvestigationError, match="already assigned"):
        svc.assign(incident_id, "ayse", actor="lead")
    view = svc.assign(incident_id, None, actor="lead")
    assert view.assignee is None
    assert view.history[-1].old_value == "ayse"


def test_unknown_incident(svc):
    with pytest.raises(NotFoundError):
        svc.get("inc_missing")


def test_allowed_transitions_exposed(svc, incident_id):
    assert svc.get(incident_id).allowed_transitions == [S.FALSE_POSITIVE, S.INVESTIGATING]


# ---- CLI end-to-end ----------------------------------------------------------------


def test_cli_db_load_and_investigate(cli_db, capsys):
    assert main(["db", "upgrade"]) == 0
    assert main(["load"]) == 0
    assert "7 new" in capsys.readouterr().out
    assert main(["load"]) == 0  # idempotent
    assert "0 new, 2076 already stored" in capsys.readouterr().out

    assert main(["incident", "list"]) == 0
    first_id = capsys.readouterr().out.splitlines()[1].split()[0]

    assert main(["incident", "status", first_id, "investigating", "--actor", "ayse"]) == 0
    assert main(["incident", "note", first_id, "Checked VPN logs", "--author", "ayse"]) == 0
    assert main(["incident", "status", first_id, "resolved"]) == 1  # no comment -> error
    assert main(["incident", "show", first_id]) == 0
    out = capsys.readouterr().out
    assert "status investigating" in out
    assert "note_added" in out
    assert main(["incident", "list", "--status", "investigating"]) == 0
    assert "1 incident(s)." in capsys.readouterr().out
