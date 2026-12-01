import json
from datetime import UTC, datetime

import pytest

from boru.cli import main
from boru.core.exceptions import BoruError, NotFoundError
from boru.investigation import InvestigationService
from boru.reporting import generate_report, get_report, list_reports
from boru.reporting.builder import build_incident_report, build_summary_report
from boru.reporting.render import md, render_html, render_json, render_markdown
from boru.storage.repository import save_analysis

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
PAYLOAD = '<script>alert("x")</script> | evil'


@pytest.fixture
def loaded(session, sample_analysis):
    save_analysis(session, sample_analysis)
    session.commit()
    return sample_analysis


@pytest.fixture
def top_incident(loaded):
    # S3: denied probes then login (the assertions below are specific to it)
    return next(i.incident_id for i in loaded.incidents if i.primary_entity_value == "192.0.2.77")


# ---- content -------------------------------------------------------------------------


def test_incident_report_content(session, top_incident):
    svc = InvestigationService(session)
    svc.change_status(top_incident, "investigating", actor="ayse")
    svc.add_note(top_incident, author="ayse", body="User confirmed travel; VPN log matches.")
    svc.change_status(top_incident, "resolved", actor="ayse", comment="Legitimate login.")

    report = build_incident_report(session, top_incident, generated_by="ayse", now=NOW)
    assert report.total_events == len(report.events) == 9
    text = render_markdown(report)
    for expected in [
        "BÖRÜ Incident Report",
        "54.1/100 (high priority)",
        "BORU-CORR-001",
        "T1046",
        "## Risk assessment",
        "sequence\\_evidence",  # markdown-escaped factor name
        "## Timeline of related events",
        "firewall.csv:",  # provenance of each event
        "User confirmed travel",
        "Legitimate login.",
        "not a probability",
        "not confirmed incidents",
    ]:
        assert expected in text, expected


def test_summary_report_numbers(session, loaded):
    report = build_summary_report(session, generated_by="t", now=NOW)
    assert report.total_events == 2335
    assert report.total_alerts == 15
    assert len(report.incidents) == 9
    assert sum(r.alerts for r in report.rules) == 15
    assert report.period_start.tzinfo is not None
    assert "Detection Summary" in render_markdown(report)
    assert "Detection Summary" in render_html(report)


def test_json_report_round_trips(session, top_incident):
    report = build_incident_report(session, top_incident, generated_by="t", now=NOW)
    data = json.loads(render_json(report))
    assert data["incident"]["incident_id"] == top_incident
    assert data["risk"]["score"] == 54.1
    assert len(data["alerts"]) == 2


def test_event_list_is_capped(session, loaded):
    # S5 (web scan) has 61 events; cap at 200 not reached, so check the flag logic directly.
    scan = next(i for i in loaded.incidents if i.primary_entity_value == "203.0.113.99")
    report = build_incident_report(session, scan.incident_id, generated_by="t", now=NOW)
    assert not report.events_truncated
    capped = report.model_copy(update={"events": report.events[:5]})
    assert capped.events_truncated
    assert "Showing the first 5 of 61" in render_markdown(capped)


# ---- security: untrusted log text ------------------------------------------------------


def _poisoned(session, incident_id):
    report = build_incident_report(session, incident_id, generated_by=PAYLOAD, now=NOW)
    incident = report.incident.model_copy(update={"title": PAYLOAD, "usernames": [PAYLOAD]})
    events = [report.events[0].model_copy(update={"description": PAYLOAD}), *report.events[1:]]
    return report.model_copy(update={"incident": incident, "events": events})


def test_html_escapes_untrusted_text(session, top_incident):
    html = render_html(_poisoned(session, top_incident))
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "default-src 'none'" in html  # CSP: no scripts, no external requests
    # The only URL allowed is the SVG XML namespace identifier, which is never fetched.
    without_ns = html.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert "http://" not in without_ns
    assert "https://" not in without_ns


def test_markdown_escapes_untrusted_text(session, top_incident):
    text = render_markdown(_poisoned(session, top_incident))
    assert "<script>" not in text
    assert "\\<script\\>" in text
    # A raw pipe would break the table structure; it must be escaped everywhere.
    for line in text.splitlines():
        if "evil" in line and line.startswith("|"):
            assert "\\| evil" in line


@pytest.mark.parametrize(
    ("raw", "escaped"),
    [("a|b", "a\\|b"), ("*x*", "\\*x\\*"), ("line1\nline2", "line1 line2"), (None, "—")],
)
def test_md_escape(raw, escaped):
    assert md(raw) == escaped


# ---- storage & service -----------------------------------------------------------------


@pytest.mark.parametrize("fmt", ["md", "html", "json"])
def test_generate_and_store(session, top_incident, fmt):
    stored = generate_report(
        session, "incident", fmt, created_by="ayse", incident_id=top_incident, now=NOW
    )
    assert stored.kind == "incident"
    assert stored.filename.endswith(f".{fmt}")
    assert stored.filename.startswith("boru-incident-inc_")
    assert get_report(session, stored.id).content == stored.content
    assert list_reports(session)[0].id == stored.id


def test_summary_report_stored_kind(session, loaded):
    stored = generate_report(session, "summary", "md", created_by="t", now=NOW)
    assert stored.kind == "summary"
    assert stored.incident_id is None


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"kind": "incident", "fmt": "md", "created_by": "a"}, "needs an incident"),
        ({"kind": "summary", "fmt": "pdf", "created_by": "a"}, "unknown report format"),
        ({"kind": "summary", "fmt": "md", "created_by": " "}, "created_by"),
        ({"kind": "weekly", "fmt": "md", "created_by": "a"}, "unknown report kind"),
    ],
)
def test_generate_validation(session, loaded, kwargs, message):
    with pytest.raises(BoruError, match=message):
        generate_report(session, **kwargs)


def test_missing_report(session):
    with pytest.raises(NotFoundError):
        get_report(session, 999)


# ---- CLI -------------------------------------------------------------------------------


def test_cli_report(cli_db, tmp_path, capsys):
    assert main(["load"]) == 0
    out = tmp_path / "summary.html"
    assert main(["report", "summary", "--format", "html", "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert main(["incident", "list"]) == 0
    first_id = next(
        line.split()[0] for line in capsys.readouterr().out.splitlines() if line.startswith("inc_")
    )
    incident_md = tmp_path / "incident.md"
    assert main(["report", "incident", first_id, "--out", str(incident_md)]) == 0
    assert "BÖRÜ Incident Report" in incident_md.read_text(encoding="utf-8")
    assert main(["report", "list"]) == 0
    assert "summary" in capsys.readouterr().out
    again = tmp_path / "again.html"
    assert main(["report", "get", "1", "--out", str(again)]) == 0
    assert again.read_text(encoding="utf-8") == out.read_text(encoding="utf-8")
