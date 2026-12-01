"""Source-specific mappers: ``RawRecord`` -> ``NormalizedEvent``.

Each mapper knows exactly one source format. Adding a new log source means adding
one mapper function and one ``SourceSpec``; nothing downstream changes.

Mappers raise ``MappingError`` for values that are present but semantically
invalid (e.g. port "abc"). Unknown-but-well-formed values (e.g. a new auth action)
are *not* errors: they map to ``EventType.UNKNOWN`` and are kept, so new log
content is never lost just because BÖRÜ has no rule for it yet.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Callable
from typing import Any

from boru.models.event import (
    DEFAULT_EVENT_SEVERITY,
    EventOutcome,
    EventType,
    NormalizedEvent,
    Provenance,
)
from boru.models.ingestion import RawRecord


class MappingError(ValueError):
    """A field value cannot be converted to the normalized model."""


Mapper = Callable[[RawRecord], NormalizedEvent]

# ---- shared helpers -------------------------------------------------------------

_EMPTY_MARKERS = {"", "-", "n/a", "null", "none"}


def clean_str(value: Any) -> str | None:
    """Trim strings; map conventional 'no value' markers (e.g. '-' in web logs) to None."""
    if value is None:
        return None
    text = str(value).strip()
    return None if text.lower() in _EMPTY_MARKERS else text


def clean_username(value: Any) -> str | None:
    """Usernames are compared case-insensitively, so store them lowercased."""
    text = clean_str(value)
    return text.lower() if text else None


def clean_ip(value: Any, field: str) -> str | None:
    text = clean_str(value)
    if text is None:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise MappingError(f"{field}: invalid IP address {text!r}") from None


def to_int(value: Any, field: str, low: int, high: int) -> int | None:
    if value is None or isinstance(value, bool):
        if isinstance(value, bool):
            raise MappingError(f"{field}: expected an integer, got a boolean")
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        number = int(text)
    except ValueError:
        raise MappingError(f"{field}: expected an integer, got {text!r}") from None
    if not low <= number <= high:
        raise MappingError(f"{field}: {number} is outside {low}-{high}")
    return number


def make_event_id(record: RawRecord) -> str:
    """Deterministic: re-ingesting the same log line yields the same ID (idempotent)."""
    digest = hashlib.sha256(f"{record.source}:{record.fingerprint}".encode()).hexdigest()
    return f"evt_{digest[:24]}"


def build_event(record: RawRecord, event_type: EventType, **fields: Any) -> NormalizedEvent:
    fields.setdefault("severity", DEFAULT_EVENT_SEVERITY[event_type])
    return NormalizedEvent(
        event_id=make_event_id(record),
        timestamp=record.timestamp,
        source=record.source,
        event_type=event_type,
        raw_event=record.data,
        provenance=Provenance(
            source_file=record.source_file,
            location=record.location,
            fingerprint=record.fingerprint,
            timezone_assumed=record.timezone_assumed,
        ),
        **fields,
    )


# ---- auth -----------------------------------------------------------------------

_AUTH_ADMIN_ACTIONS = {
    "user_created": EventType.ADMIN_USER_CREATED,
    "user_modified": EventType.ADMIN_USER_MODIFIED,
    "privilege_change": EventType.ADMIN_PRIVILEGE_CHANGE,
    "password_reset": EventType.ADMIN_PASSWORD_RESET,
}


def _outcome(value: Any) -> EventOutcome:
    text = (clean_str(value) or "").lower()
    return {"success": EventOutcome.SUCCESS, "failure": EventOutcome.FAILURE}.get(
        text, EventOutcome.UNKNOWN
    )


def map_auth(record: RawRecord) -> NormalizedEvent:
    d = record.data
    action = (clean_str(d.get("action")) or "").lower()
    outcome = _outcome(d.get("outcome"))
    user = clean_username(d.get("user"))
    target = clean_username(d.get("target_user"))
    ip = clean_ip(d.get("src_ip"), "src_ip")
    host = clean_str(d.get("host"))
    reason = clean_str(d.get("detail"))
    who = user or "unknown user"

    metadata: dict[str, Any] = {}
    if reason:
        metadata["reason"] = reason

    if action == "login" and outcome is EventOutcome.SUCCESS:
        event_type, text = EventType.AUTH_LOGIN_SUCCESS, f"Successful login by {who} from {ip}"
    elif action == "login" and outcome is EventOutcome.FAILURE:
        event_type, text = EventType.AUTH_LOGIN_FAILURE, f"Failed login for {who} from {ip}"
    elif action == "logout":
        event_type, text = EventType.AUTH_LOGOUT, f"Logout by {who}"
    elif action == "account_lockout":
        event_type, text = EventType.AUTH_ACCOUNT_LOCKOUT, f"Account {who} locked out"
    elif action in _AUTH_ADMIN_ACTIONS:
        event_type = _AUTH_ADMIN_ACTIONS[action]
        text = f"{who} performed {action.replace('_', ' ')} on {target or 'unknown account'}"
    else:
        event_type, text = EventType.UNKNOWN, f"Unrecognised auth action {action!r} by {who}"
        metadata["unmapped_action"] = action
        metadata["unmapped_outcome"] = clean_str(d.get("outcome"))

    if reason:
        text += f" ({reason})"

    return build_event(
        record,
        event_type,
        outcome=outcome,
        source_ip=ip,
        username=user,
        target_username=target,
        hostname=host,
        resource=host,
        description=text,
        metadata=metadata,
    )


# ---- firewall -------------------------------------------------------------------

_FIREWALL_ACTIONS = {
    "allow": EventType.NETWORK_CONNECTION_ALLOWED,
    "accept": EventType.NETWORK_CONNECTION_ALLOWED,
    "permit": EventType.NETWORK_CONNECTION_ALLOWED,
    "deny": EventType.NETWORK_CONNECTION_DENIED,
    "drop": EventType.NETWORK_CONNECTION_DENIED,
    "reject": EventType.NETWORK_CONNECTION_DENIED,
    "block": EventType.NETWORK_CONNECTION_DENIED,
}


def map_firewall(record: RawRecord) -> NormalizedEvent:
    d = record.data
    action = (clean_str(d.get("action")) or "").lower()
    src = clean_ip(d.get("src_ip"), "src_ip")
    dst = clean_ip(d.get("dst_ip"), "dst_ip")
    sport = to_int(d.get("src_port"), "src_port", 0, 65535)
    dport = to_int(d.get("dst_port"), "dst_port", 0, 65535)
    proto = (clean_str(d.get("protocol")) or "").upper() or None

    event_type = _FIREWALL_ACTIONS.get(action, EventType.UNKNOWN)
    metadata: dict[str, Any] = {"rule_id": clean_str(d.get("rule_id"))}
    if event_type is EventType.UNKNOWN:
        metadata["unmapped_action"] = action
    verb = {
        EventType.NETWORK_CONNECTION_ALLOWED: "allowed",
        EventType.NETWORK_CONNECTION_DENIED: "denied",
    }.get(event_type, f"unrecognised action {action!r}")
    target = f"{dst}:{dport}/{proto or '?'}"

    return build_event(
        record,
        event_type,
        outcome=EventOutcome.SUCCESS
        if event_type is EventType.NETWORK_CONNECTION_ALLOWED
        else EventOutcome.FAILURE
        if event_type is EventType.NETWORK_CONNECTION_DENIED
        else EventOutcome.UNKNOWN,
        source_ip=src,
        source_port=sport,
        destination_ip=dst,
        destination_port=dport,
        protocol=proto,
        resource=target,
        description=f"Connection {verb}: {src} -> {target}",
        metadata=metadata,
    )


# ---- web ------------------------------------------------------------------------


def _web_event_type(status: int) -> EventType:
    if status < 400:
        return EventType.WEB_REQUEST_SUCCESS
    if status in (401, 403):
        return EventType.WEB_REQUEST_FORBIDDEN
    if status == 404:
        return EventType.WEB_REQUEST_NOT_FOUND
    return EventType.WEB_REQUEST_ERROR


def map_web(record: RawRecord) -> NormalizedEvent:
    d = record.data
    status = to_int(d.get("status"), "status", 100, 599)
    if status is None:  # required field, already checked non-blank by ingestion
        raise MappingError("status: missing")
    method = (clean_str(d.get("method")) or "").upper()
    full_path = clean_str(d.get("path")) or "/"
    path = full_path.split("?", 1)[0]
    ip = clean_ip(d.get("client_ip"), "client_ip")
    user = clean_username(d.get("user"))
    event_type = _web_event_type(status)

    metadata: dict[str, Any] = {
        "http_method": method,
        "http_status": status,
        "url": full_path,
        "user_agent": clean_str(d.get("user_agent")),
        "bytes": to_int(d.get("bytes"), "bytes", 0, 2**63 - 1),
    }
    return build_event(
        record,
        event_type,
        outcome=EventOutcome.SUCCESS if status < 400 else EventOutcome.FAILURE,
        source_ip=ip,
        username=user,
        resource=path,
        description=f"{method} {path} -> {status} from {ip}" + (f" ({user})" if user else ""),
        metadata=metadata,
    )


# ---- windows security log ------------------------------------------------------------

# NTSTATUS codes in 4625 events -> human-readable failure reason.
_WIN_FAILURE_REASONS = {
    "0xc000006a": "invalid password",
    "0xc0000064": "unknown user",
    "0xc0000234": "account locked",
    "0xc0000072": "account disabled",
    "0xc000006f": "outside allowed logon hours",
    "0xc0000071": "password expired",
}
_WIN_LOGON_TYPES = {
    2: "interactive",
    3: "network",
    4: "batch",
    5: "service",
    7: "unlock",
    8: "network_cleartext",
    9: "new_credentials",
    10: "remote_interactive",
    11: "cached",
}
_WIN_GROUP_ADD = {4728: "global", 4732: "local", 4756: "universal"}
_WIN_SIMPLE = {
    4624: (EventType.AUTH_LOGIN_SUCCESS, EventOutcome.SUCCESS),
    4625: (EventType.AUTH_LOGIN_FAILURE, EventOutcome.FAILURE),
    4634: (EventType.AUTH_LOGOUT, EventOutcome.SUCCESS),
    4647: (EventType.AUTH_LOGOUT, EventOutcome.SUCCESS),
    4740: (EventType.AUTH_ACCOUNT_LOCKOUT, EventOutcome.UNKNOWN),
    4720: (EventType.ADMIN_USER_CREATED, EventOutcome.SUCCESS),
    4724: (EventType.ADMIN_PASSWORD_RESET, EventOutcome.SUCCESS),
    4738: (EventType.ADMIN_USER_MODIFIED, EventOutcome.SUCCESS),
}


def _member_name(value: Any) -> str | None:
    """'CN=tmp.support,OU=Users,DC=corp' -> 'tmp.support'; plain names pass through."""
    text = clean_str(value)
    if text and text.upper().startswith("CN="):
        text = text[3:].split(",", 1)[0]
    return clean_username(text)


def map_windows(record: RawRecord) -> NormalizedEvent:
    d = record.data
    event_id = to_int(d.get("EventID"), "EventID", 0, 65535)
    data = d.get("EventData") or {}
    if not isinstance(data, dict):
        raise MappingError("EventData: expected an object")
    host = clean_str(d.get("Computer"))
    ip = clean_ip(data.get("IpAddress"), "EventData.IpAddress")
    subject = clean_username(data.get("SubjectUserName"))
    target = clean_username(data.get("TargetUserName"))
    logon_type = to_int(data.get("LogonType"), "EventData.LogonType", 0, 99)
    metadata: dict[str, Any] = {"event_id": event_id, "channel": clean_str(d.get("Channel"))}
    if logon_type is not None:
        metadata["logon_type"] = _WIN_LOGON_TYPES.get(logon_type, str(logon_type))
    if clean_str(data.get("TargetDomainName")):
        metadata["domain"] = clean_str(data.get("TargetDomainName"))

    actor, acted_on = target, None
    if event_id in _WIN_SIMPLE:
        event_type, outcome = _WIN_SIMPLE[event_id]
        if event_type.category.value == "administration":
            actor, acted_on = subject, target
    elif event_id in _WIN_GROUP_ADD:
        event_type, outcome = EventType.ADMIN_PRIVILEGE_CHANGE, EventOutcome.SUCCESS
        actor, acted_on = subject, _member_name(data.get("MemberName"))
        group = clean_str(data.get("TargetUserName")) or "unknown group"
        metadata["reason"] = f"added to group: {group}"
        metadata["group_scope"] = _WIN_GROUP_ADD[event_id]
    else:
        event_type, outcome = EventType.UNKNOWN, EventOutcome.UNKNOWN
        metadata["unmapped_event_id"] = event_id

    if event_id == 4625:
        code = (clean_str(data.get("SubStatus")) or clean_str(data.get("Status")) or "").lower()
        metadata["reason"] = _WIN_FAILURE_REASONS.get(code, f"status {code or 'unknown'}")

    who = actor or "unknown account"
    via = f" via {metadata['logon_type']}" if "logon_type" in metadata else ""
    descriptions = {
        EventType.AUTH_LOGIN_SUCCESS: f"Windows logon by {who} from {ip or 'local'}{via}",
        EventType.AUTH_LOGIN_FAILURE: f"Windows logon failure for {who} from {ip or 'local'}{via}",
        EventType.AUTH_LOGOUT: f"Windows logoff by {who}",
        EventType.AUTH_ACCOUNT_LOCKOUT: f"Windows account {who} locked out",
    }
    text = descriptions.get(
        event_type,
        f"Windows event {event_id}: {who} -> {acted_on or '—'}"
        if event_type is not EventType.UNKNOWN
        else f"Unmapped Windows event {event_id} on {host}",
    )
    if event_type.category.value == "administration":
        verb = event_type.value.split(".", 1)[1].replace(".", " ")
        text = f"{who} performed {verb} on {acted_on or 'unknown account'} (event {event_id})"
    if metadata.get("reason"):
        text += f" ({metadata['reason']})"

    return build_event(
        record,
        event_type,
        outcome=outcome,
        source_ip=ip,
        username=actor,
        target_username=acted_on,
        hostname=host,
        resource=host,
        description=text,
        metadata=metadata,
    )


# ---- linux syslog (sshd, sudo) -----------------------------------------------------------

_SSH_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_CLOSED = re.compile(r"session closed for user (?P<user>\S+)")
_SSH_DISCONNECTED = re.compile(
    r"^Disconnected from user (?P<user>\S+) (?P<ip>\S+) port (?P<port>\d+)"
)
_SUDO = re.compile(r"^\s*(?P<actor>\S+) : .*?USER=(?P<as_user>\S+) ; COMMAND=(?P<command>.+)$")
_SUDO_GROUP_ADD = re.compile(
    r"usermod\s+(?:-\w+\s+)*-\w*G\w*\s+(?P<groups>\S+)\s+(?P<user>[\w.-]+)"
    r"|gpasswd\s+-a\s+(?P<user2>[\w.-]+)\s+(?P<group2>\S+)"
)
# The account name is the last argument; options may take values (useradd -s /bin/bash x).
_SUDO_USERADD = re.compile(r"(?:^|/)(?:useradd|adduser)\b.*?\s(?P<user>[\w.-]+)\s*$")
_SUDO_PASSWD = re.compile(r"(?:^|/)passwd\s+(?P<user>[\w.-]+)\s*$")


def _sudo_event(command: str) -> tuple[EventType, str | None, str | None]:
    """(event type, target account, reason) for a sudo command line."""
    if m := _SUDO_GROUP_ADD.search(command):
        target = m.group("user") or m.group("user2")
        groups = m.group("groups") or m.group("group2")
        return EventType.ADMIN_PRIVILEGE_CHANGE, target, f"added to group: {groups}"
    if m := _SUDO_USERADD.search(command):
        return EventType.ADMIN_USER_CREATED, m.group("user"), None
    if m := _SUDO_PASSWD.search(command):
        return EventType.ADMIN_PASSWORD_RESET, m.group("user"), None
    return EventType.UNKNOWN, None, None


def _ssh_fields(m: re.Match[str]) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "username": clean_username(m["user"]),
        "source_ip": clean_ip(m["ip"], "ip"),
    }
    if "port" in m.groupdict():
        fields["source_port"] = to_int(m["port"], "port", 0, 65535)
    return fields


def map_syslog(record: RawRecord) -> NormalizedEvent:
    d = record.data
    program = (clean_str(d.get("program")) or "").lower()
    message = clean_str(d.get("message")) or ""
    host = clean_str(d.get("host"))
    metadata: dict[str, Any] = {"program": program, "pid": d.get("pid")}
    fields: dict[str, Any] = {}
    event_type, outcome = EventType.UNKNOWN, EventOutcome.UNKNOWN

    if program == "sshd":
        if m := _SSH_ACCEPTED.match(message):
            event_type, outcome = EventType.AUTH_LOGIN_SUCCESS, EventOutcome.SUCCESS
            metadata["auth_method"] = m["method"]
            fields = _ssh_fields(m)
        elif m := _SSH_FAILED.match(message):
            event_type, outcome = EventType.AUTH_LOGIN_FAILURE, EventOutcome.FAILURE
            metadata["auth_method"] = m["method"]
            metadata["reason"] = "unknown user" if m["invalid"] else "invalid password"
            fields = _ssh_fields(m)
        elif m := _SSH_DISCONNECTED.match(message):
            event_type, outcome = EventType.AUTH_LOGOUT, EventOutcome.SUCCESS
            fields = _ssh_fields(m)
        elif m := _SSH_CLOSED.search(message):
            event_type, outcome = EventType.AUTH_LOGOUT, EventOutcome.SUCCESS
            fields = {"username": clean_username(m["user"])}
    elif program == "sudo" and (m := _SUDO.match(message)):
        command = m["command"].strip()
        metadata.update(command=command, run_as=m["as_user"])
        event_type, target, reason = _sudo_event(command)
        if event_type is not EventType.UNKNOWN:
            outcome = EventOutcome.SUCCESS
        if reason:
            metadata["reason"] = reason
        fields = {"username": clean_username(m["actor"]), "target_username": clean_username(target)}

    who = fields.get("username") or "unknown account"
    if event_type is EventType.UNKNOWN:
        # Kept, not dropped: e.g. "Invalid user x from ..." or routine sudo commands.
        text = f"{program or 'syslog'} on {host}: {message}"[:500]
    elif event_type.category.value == "administration":
        verb = event_type.value.split(".", 1)[1].replace(".", " ")
        text = f"{who} performed {verb} on {fields.get('target_username') or '-'} via sudo"
    else:
        verb = {
            EventType.AUTH_LOGIN_SUCCESS: "SSH login by",
            EventType.AUTH_LOGIN_FAILURE: "SSH login failure for",
            EventType.AUTH_LOGOUT: "SSH logout by",
        }[event_type]
        text = f"{verb} {who}" + (f" from {fields['source_ip']}" if fields.get("source_ip") else "")
    if metadata.get("reason"):
        text += f" ({metadata['reason']})"

    return build_event(
        record,
        event_type,
        outcome=outcome,
        hostname=host,
        resource=host,
        description=text,
        metadata=metadata,
        **fields,
    )


MAPPERS: dict[str, Mapper] = {
    "auth": map_auth,
    "firewall": map_firewall,
    "web": map_web,
    "windows": map_windows,
    "syslog": map_syslog,
}
