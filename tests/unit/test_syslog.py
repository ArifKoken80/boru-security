"""Syslog reader and sshd / sudo mapper."""

from datetime import UTC, datetime

import pytest

from boru.ingestion import get_source, ingest_file
from boru.models.event import EventOutcome
from boru.models.event import EventType as T
from boru.models.ingestion import IssueKind, RawRecord
from boru.normalization import MappingError, normalize_record

TS = "2026-11-28T23:10:41.000000+00:00"


def line(program: str, message: str, pid: str | None = "4121") -> str:
    tag = f"{program}[{pid}]" if pid else program
    return f"{TS} bastion-01 {tag}: {message}"


# ---- reader ------------------------------------------------------------------------------


def test_reader_parses_and_reports(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(
        "\n".join(
            [
                line("sshd", "Accepted publickey for admin.ops from 10.20.5.9 port 50111 ssh2"),
                "Nov 28 23:10:41 bastion-01 sshd[1]: classic format without year",
                "",
                line("sudo", "deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", pid=None),
                "2026-11-28T23:10:41Z host-only-no-program",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    result = ingest_file(path, get_source("syslog"))
    assert result.accepted == 2
    assert result.skipped_blank == 1
    assert [(i.location, i.kind) for i in result.issues] == [
        (2, IssueKind.PARSE_ERROR),
        (5, IssueKind.PARSE_ERROR),
    ]
    first = result.records[0]
    assert first.data["program"] == "sshd" and first.data["pid"] == 4121
    assert first.timestamp == datetime(2026, 11, 28, 23, 10, 41, tzinfo=UTC)
    assert result.records[1].data["pid"] is None


def test_reader_converts_offsets_to_utc(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(
        "2026-11-29T02:10:41+03:00 bastion-01 sshd[1]: Accepted password for x from 10.0.0.1 "
        "port 1 ssh2\n",
        encoding="utf-8",
    )
    (record,) = ingest_file(path, get_source("syslog")).records
    assert record.timestamp == datetime(2026, 11, 28, 23, 10, 41, tzinfo=UTC)


def test_reader_isolates_bad_encoding(tmp_path):
    path = tmp_path / "auth.log"
    good = line("sshd", "Accepted password for x from 10.0.0.1 port 1 ssh2").encode()
    path.write_bytes(good + b"\n" + b"\xff\xfe broken\n")
    result = ingest_file(path, get_source("syslog"))
    assert result.accepted == 1
    assert result.issues[0].kind is IssueKind.INVALID_ENCODING


# ---- mapper -------------------------------------------------------------------------------


def rec(program: str, message: str) -> RawRecord:
    return RawRecord(
        source="syslog",
        source_file="auth.log",
        location=1,
        timestamp=datetime(2026, 11, 28, 23, 10, 41, tzinfo=UTC),
        data={
            "timestamp": TS,
            "host": "bastion-01",
            "program": program,
            "pid": 1,
            "message": message,
        },
        fingerprint=f"fp-{program}-{message}",
    )


@pytest.mark.parametrize(
    ("program", "message", "event_type", "user", "ip"),
    [
        (
            "sshd",
            "Accepted publickey for Admin.Ops from 10.20.5.9 port 50111 ssh2",
            T.AUTH_LOGIN_SUCCESS,
            "admin.ops",
            "10.20.5.9",
        ),
        (
            "sshd",
            "Accepted password for deploy from 198.51.100.200 port 4022 ssh2",
            T.AUTH_LOGIN_SUCCESS,
            "deploy",
            "198.51.100.200",
        ),
        (
            "sshd",
            "Failed password for deploy from 198.51.100.200 port 4022 ssh2",
            T.AUTH_LOGIN_FAILURE,
            "deploy",
            "198.51.100.200",
        ),
        (
            "sshd",
            "Failed password for invalid user oracle from 203.0.113.160 port 1 ssh2",
            T.AUTH_LOGIN_FAILURE,
            "oracle",
            "203.0.113.160",
        ),
        (
            "sshd",
            "pam_unix(sshd:session): session closed for user deploy",
            T.AUTH_LOGOUT,
            "deploy",
            None,
        ),
        (
            "sshd",
            "Disconnected from user deploy 198.51.100.200 port 4022",
            T.AUTH_LOGOUT,
            "deploy",
            "198.51.100.200",
        ),
        ("sshd", "Invalid user oracle from 203.0.113.160 port 1", T.UNKNOWN, None, None),
        ("cron", "(root) CMD (run-parts /etc/cron.hourly)", T.UNKNOWN, None, None),
    ],
)
def test_sshd_messages(program, message, event_type, user, ip):
    event = normalize_record(rec(program, message))
    assert event.event_type is event_type
    assert event.username == user
    assert event.source_ip == ip
    assert event.hostname == "bastion-01"
    if event_type is T.UNKNOWN:
        assert message in event.description  # kept verbatim, not dropped


def test_failure_reasons_and_methods():
    unknown = normalize_record(
        rec("sshd", "Failed password for invalid user pi from 10.0.0.1 port 1 ssh2")
    )
    known = normalize_record(rec("sshd", "Failed password for deploy from 10.0.0.1 port 1 ssh2"))
    assert unknown.metadata["reason"] == "unknown user"
    assert known.metadata["reason"] == "invalid password"
    assert known.outcome is EventOutcome.FAILURE
    assert known.metadata["auth_method"] == "password"
    assert known.source_port == 1


SUDO = "deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND="


@pytest.mark.parametrize(
    ("command", "event_type", "target", "reason"),
    [
        (
            "/usr/sbin/usermod -aG sudo deploy",
            T.ADMIN_PRIVILEGE_CHANGE,
            "deploy",
            "added to group: sudo",
        ),
        (
            "/usr/sbin/usermod -a -G wheel,docker tmp",
            T.ADMIN_PRIVILEGE_CHANGE,
            "tmp",
            "added to group: wheel,docker",
        ),
        ("/usr/bin/gpasswd -a tmp sudo", T.ADMIN_PRIVILEGE_CHANGE, "tmp", "added to group: sudo"),
        ("/usr/sbin/useradd -m -s /bin/bash sysupdate", T.ADMIN_USER_CREATED, "sysupdate", None),
        ("/usr/sbin/adduser backdoor", T.ADMIN_USER_CREATED, "backdoor", None),
        ("/usr/bin/passwd ece.demir", T.ADMIN_PASSWORD_RESET, "ece.demir", None),
        ("/usr/bin/systemctl restart nginx", T.UNKNOWN, None, None),
    ],
)
def test_sudo_commands(command, event_type, target, reason):
    event = normalize_record(rec("sudo", SUDO + command))
    assert event.event_type is event_type
    assert event.username == "deploy"
    assert event.target_username == target
    assert event.metadata.get("reason") == reason
    assert event.metadata["command"] == command
    assert event.metadata["run_as"] == "root"


def test_invalid_ip_in_message_is_reported():
    with pytest.raises(MappingError, match="ip"):
        normalize_record(rec("sshd", "Accepted password for x from 999.1.1.1 port 1 ssh2"))
