import json

import pytest

from boru.core.exceptions import ConfigurationError, IngestionError
from boru.ingestion import fingerprint, get_source, ingest_file
from boru.ingestion.sources import LogFormat, SourceSpec
from boru.models.ingestion import IssueKind

AUTH = get_source("auth")
FIREWALL = get_source("firewall")
WEB = get_source("web")


def auth_line(**overrides) -> str:
    record = {"ts": "2026-11-24T09:00:00Z", "action": "login", "src_ip": "10.20.1.10"}
    record.update(overrides)
    return json.dumps(record)


def write(tmp_path, name, content, mode="w"):
    path = tmp_path / name
    if mode == "wb":
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


# ---- JSONL ---------------------------------------------------------------------


def test_jsonl_valid(tmp_path):
    path = write(tmp_path, "a.jsonl", auth_line() + "\n" + auth_line(user="x") + "\n")
    result = ingest_file(path, AUTH)
    assert result.accepted == 2
    assert result.rejected == 0
    assert result.records[0].location == 1
    assert result.records[0].timestamp.isoformat() == "2026-11-24T09:00:00+00:00"


@pytest.mark.parametrize(
    ("line", "kind"),
    [
        ('{"ts": "2026-11-24T09:00:00Z", "action": "login"', IssueKind.PARSE_ERROR),
        ('["array"]', IssueKind.NOT_AN_OBJECT),
        ("42", IssueKind.NOT_AN_OBJECT),
        (auth_line(src_ip=None), IssueKind.MISSING_FIELD),
        (auth_line(action="  "), IssueKind.MISSING_FIELD),
        (auth_line(ts="not-a-date"), IssueKind.INVALID_TIMESTAMP),
    ],
)
def test_jsonl_invalid_record_is_reported_not_dropped(tmp_path, line, kind):
    path = write(tmp_path, "a.jsonl", auth_line() + "\n" + line + "\n")
    result = ingest_file(path, AUTH)
    assert result.accepted == 1
    assert len(result.issues) == 1
    issue = result.issues[0]
    assert issue.kind is kind
    assert issue.location == 2
    assert issue.message


def test_jsonl_duplicate_detected_regardless_of_key_order(tmp_path):
    first = auth_line()
    reordered = json.dumps(dict(reversed(list(json.loads(first).items()))))
    path = write(tmp_path, "a.jsonl", f"{first}\n{reordered}\n")
    result = ingest_file(path, AUTH)
    assert result.accepted == 1
    assert result.issues[0].kind is IssueKind.DUPLICATE
    assert "line 1" in result.issues[0].message


def test_jsonl_blank_lines_counted(tmp_path):
    path = write(tmp_path, "a.jsonl", "\n" + auth_line() + "\n   \n")
    result = ingest_file(path, AUTH)
    assert (result.accepted, result.rejected, result.skipped_blank) == (1, 0, 2)


def test_jsonl_invalid_utf8_line_isolated(tmp_path):
    content = auth_line().encode() + b"\n" + b'{"ts": "\xff\xfe"}\n'
    path = write(tmp_path, "a.jsonl", content, mode="wb")
    result = ingest_file(path, AUTH)
    assert result.accepted == 1
    assert result.issues[0].kind is IssueKind.INVALID_ENCODING


def test_jsonl_bom_is_tolerated(tmp_path):
    path = write(tmp_path, "a.jsonl", b"\xef\xbb\xbf" + auth_line().encode() + b"\n", mode="wb")
    assert ingest_file(path, AUTH).accepted == 1


def test_naive_timestamp_is_flagged(tmp_path):
    path = write(tmp_path, "a.jsonl", auth_line(ts="2026-11-24 09:00:00") + "\n")
    result = ingest_file(path, AUTH)
    assert result.records[0].timezone_assumed
    assert result.timezone_assumed_count == 1


def test_long_raw_is_truncated(tmp_path):
    path = write(tmp_path, "a.jsonl", '{"broken": "' + "x" * 2000 + "\n")
    issue = ingest_file(path, AUTH).issues[0]
    assert len(issue.raw) <= 501


# ---- JSON ----------------------------------------------------------------------

WEB_EVENT = {
    "time": "2026-11-24T12:00:00+03:00",
    "client_ip": "10.20.1.10",
    "method": "GET",
    "path": "/",
    "status": 200,
}


@pytest.mark.parametrize("wrap", [True, False])
def test_json_array_and_wrapper(tmp_path, wrap):
    events = [WEB_EVENT, {**WEB_EVENT, "path": "/x"}, "bad"]
    doc = {"events": events} if wrap else events
    path = write(tmp_path, "w.json", json.dumps(doc))
    result = ingest_file(path, WEB)
    assert result.location_unit == "item"
    assert result.accepted == 2
    assert result.issues[0].kind is IssueKind.NOT_AN_OBJECT
    assert result.issues[0].location == 3
    assert result.records[0].timestamp.hour == 9  # +03:00 converted to UTC


def test_json_invalid_document_is_file_level_error(tmp_path):
    path = write(tmp_path, "w.json", '{"events": [')
    with pytest.raises(IngestionError, match="not a valid JSON document"):
        ingest_file(path, WEB)


def test_json_wrong_shape(tmp_path):
    path = write(tmp_path, "w.json", '{"items": []}')
    with pytest.raises(IngestionError, match="'events' array"):
        ingest_file(path, WEB)


# ---- CSV -----------------------------------------------------------------------

CSV_HEADER = "timestamp,action,src_ip,dst_ip,dst_port\n"


def test_csv_valid_and_malformed_rows(tmp_path):
    content = (
        CSV_HEADER
        + "2026-11-24 09:00:00,ALLOW,10.20.1.10,10.20.0.20,443\n"
        + "2026-11-24 09:00:01,DENY,10.20.1.10,10.20.0.20\n"  # short row
        + "2026-11-24 09:00:02,DENY,10.20.1.10,10.20.0.20,22,extra\n"  # long row
        + ",,,,\n"  # empty values
    )
    result = ingest_file(write(tmp_path, "f.csv", content), FIREWALL)
    assert result.accepted == 1
    assert [i.kind for i in result.issues] == [
        IssueKind.MALFORMED_ROW,
        IssueKind.MALFORMED_ROW,
        IssueKind.MISSING_FIELD,
    ]
    assert [i.location for i in result.issues] == [3, 4, 5]
    assert result.records[0].data["dst_port"] == "443"


def test_csv_missing_required_column(tmp_path):
    path = write(tmp_path, "f.csv", "timestamp,action\n2026-11-24 09:00:00,ALLOW\n")
    with pytest.raises(IngestionError, match="missing required column"):
        ingest_file(path, FIREWALL)


def test_csv_duplicate_header(tmp_path):
    path = write(tmp_path, "f.csv", "timestamp,action,src_ip,dst_ip,dst_port,action\n")
    with pytest.raises(IngestionError, match="duplicate columns"):
        ingest_file(path, FIREWALL)


# ---- file-level validation -----------------------------------------------------


def test_missing_file(tmp_path):
    with pytest.raises(IngestionError, match="not found"):
        ingest_file(tmp_path / "nope.jsonl", AUTH)


def test_directory_rejected(tmp_path):
    (tmp_path / "d.jsonl").mkdir()
    with pytest.raises(IngestionError, match="not a regular file"):
        ingest_file(tmp_path / "d.jsonl", AUTH)


def test_extension_mismatch(tmp_path):
    with pytest.raises(IngestionError, match="does not match format"):
        ingest_file(write(tmp_path, "a.csv", auth_line()), AUTH)


def test_empty_file(tmp_path):
    with pytest.raises(IngestionError, match="empty"):
        ingest_file(write(tmp_path, "a.jsonl", ""), AUTH)


def test_size_limit(tmp_path):
    path = write(tmp_path, "a.jsonl", (auth_line() + "\n") * 20_000)
    with pytest.raises(IngestionError, match="exceeds limit"):
        ingest_file(path, AUTH, max_file_size_mb=1)


# ---- sources & helpers ---------------------------------------------------------


def test_unknown_source():
    with pytest.raises(ConfigurationError, match="unknown source"):
        get_source("nope")


def test_spec_requires_timestamp_in_required_fields():
    with pytest.raises(ConfigurationError):
        SourceSpec("x", LogFormat.JSONL, timestamp_field="ts", required_fields=("a",))


def test_fingerprint_is_order_independent():
    assert fingerprint({"a": 1, "b": 2}) == fingerprint({"b": 2, "a": 1})
    assert fingerprint({"a": 1}) != fingerprint({"a": 2})
