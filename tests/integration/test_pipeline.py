import json
import shutil

import pytest

from boru.cli import main
from boru.core.config import get_settings
from boru.core.pipeline import process_files, sample_inputs
from boru.ingestion import get_source
from boru.models.event import EventType
from boru.models.ingestion import IssueKind


@pytest.fixture(scope="module")
def result():
    return process_files(sample_inputs(get_settings().samples_dir))


def test_samples_normalize_without_issues(result):
    assert result.issues == []
    assert result.failed_files == []
    assert len(result.events) == sum(r.accepted for r in result.files)


def test_events_sorted_and_unique(result):
    times = [e.timestamp for e in result.events]
    assert times == sorted(times)
    assert len({e.event_id for e in result.events}) == len(result.events)


def test_unknown_events_are_only_the_expected_syslog_lines(result):
    # Structured sources map completely. In syslog, "Invalid user ..." notices and routine
    # sudo commands are deliberately kept as UNKNOWN (stored, not dropped, not misclassified).
    unknown = [e for e in result.events if e.event_type is EventType.UNKNOWN]
    assert unknown
    assert {e.source for e in unknown} == {"syslog"}
    for e in unknown:
        message = e.raw_event["message"]
        assert message.startswith("Invalid user") or "COMMAND=" in message, message


def test_all_timestamps_utc(result):
    assert all(e.timestamp.utcoffset().total_seconds() == 0 for e in result.events)


def test_web_local_time_converted_to_utc(result):
    # Scenario S5 starts at 11:20 UTC; the web log records it as 14:2x +03:00.
    scan = [e for e in result.events if e.source_ip == "203.0.113.99" and e.source == "web"]
    assert scan and all(e.timestamp.hour == 11 for e in scan)


def test_cross_file_duplicates_reported(tmp_path):
    samples = get_settings().samples_dir
    copy = tmp_path / "auth_copy.jsonl"
    shutil.copy(samples / "auth.jsonl", copy)
    spec = get_source("auth")
    result = process_files([(samples / "auth.jsonl", spec), (copy, spec)])
    second = result.files[1]
    assert second.events == 0
    assert second.rejected == result.files[0].events
    assert {i.kind for i in second.issues} == {IssueKind.DUPLICATE}


def test_unreadable_file_does_not_stop_pipeline(tmp_path):
    samples = get_settings().samples_dir
    result = process_files(
        [
            (tmp_path / "missing.jsonl", get_source("auth")),
            (samples / "firewall.csv", get_source("firewall")),
        ]
    )
    assert result.files[0].error
    assert result.files[1].events > 0


def test_cli_process_exports_jsonl(tmp_path, capsys):
    out = tmp_path / "events.jsonl"
    assert main(["process", "--export", str(out)]) == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    assert {"event_id", "event_type", "category", "provenance"} <= first.keys()
    assert "Total normalized events" in capsys.readouterr().out


def test_cli_process_bad_input_spec():
    assert main(["process", "no-source-given"]) == 1


def test_cli_detect(tmp_path, capsys):
    out = tmp_path / "alerts.jsonl"
    assert main(["detect", "-v", "--export", str(out)]) == 0
    assert len(out.read_text(encoding="utf-8").splitlines()) >= 7
    assert "BORU-AUTH-001" in capsys.readouterr().out


def test_cli_analyze(tmp_path, capsys):
    out = tmp_path / "analysis.json"
    assert main(["analyze", "-v", "--export", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert len(data["incidents"]) == 9
    assert "link:" in capsys.readouterr().out
