"""CLI commands not covered elsewhere: sample generation, ingest report, dashboard launch."""

import subprocess
import sys

import pytest

from boru.cli import main
from boru.core.config import get_settings


def test_generate_samples_into_custom_dir(tmp_path, capsys):
    assert main(["generate-samples", "--seed", "7", "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "seed=7" in out
    assert {p.name for p in tmp_path.iterdir()} >= {
        "auth.jsonl",
        "firewall.csv",
        "web_access.json",
        "auth_invalid.jsonl",
        "scenarios.json",
    }


def test_ingest_reports_issues(capsys):
    path = get_settings().samples_dir / "auth_invalid.jsonl"
    assert main(["ingest", str(path), "--source", "auth", "--show-issues", "2"]) == 0
    out = capsys.readouterr().out
    assert "2 accepted, 5 rejected" in out
    assert "UTC assumed" in out
    assert "… 3 more" in out


def test_ingest_unknown_source_is_a_clean_error(capsys):
    assert main(["ingest", "x.jsonl", "--source", "nope"]) == 1
    assert "unknown source" in capsys.readouterr().err


def test_ingest_missing_file_is_a_clean_error(tmp_path, capsys):
    assert main(["ingest", str(tmp_path / "missing.jsonl"), "--source", "auth"]) == 1
    assert "file not found" in capsys.readouterr().err


def test_process_reports_failed_file(tmp_path, capsys):
    assert main(["process", f"{tmp_path / 'missing.csv'}:firewall"]) == 1
    assert "FAILED" in capsys.readouterr().out


@pytest.fixture
def fake_streamlit(monkeypatch):
    calls = []

    def fake_call(cmd, cwd=None):
        calls.append((cmd, cwd))
        return 0

    monkeypatch.setattr(subprocess, "call", fake_call)
    return calls


def test_dashboard_launches_streamlit(fake_streamlit, capsys):
    assert main(["dashboard", "--port", "8765", "--address", "127.0.0.1"]) == 0
    ((cmd, cwd),) = fake_streamlit
    assert cmd[:3] == [sys.executable, "-m", "streamlit"]
    assert cmd[cmd.index("--server.port") + 1] == "8765"
    assert cmd[cmd.index("--server.address") + 1] == "127.0.0.1"
    assert cmd[3] == "run" and cmd[4].endswith("app.py")
    assert (cwd / ".streamlit" / "config.toml").exists()  # theme is picked up from cwd
    assert "127.0.0.1:8765" in capsys.readouterr().out


def test_demo_loads_then_launches(cli_db, fake_streamlit, capsys):
    assert main(["demo"]) == 0
    assert "8 new" in capsys.readouterr().out
    assert len(fake_streamlit) == 1


def test_demo_no_dashboard(cli_db, fake_streamlit):
    assert main(["demo", "--no-dashboard"]) == 0
    assert fake_streamlit == []


def test_db_current_reports_state(cli_db, capsys):
    assert main(["db", "upgrade"]) == 0
    capsys.readouterr()
    assert main(["db", "current"]) == 0
    assert "up to date" in capsys.readouterr().out
