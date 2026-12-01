"""Sigma field matching against BÖRÜ events.

Each event is flattened into a case-insensitive *document*:

1. normalized fields (``username``, ``source_ip``, ``event_type``, ``hostname`` …),
2. source-specific ``metadata`` (``program``, ``logon_type``, ``http_status`` …),
3. the original raw record, with nested objects flattened, so Windows rules can use
   ``EventID``, ``TargetUserName`` and ``IpAddress`` directly, and syslog rules can use
   ``message``.

Values are compared as strings, case-insensitively, as the Sigma specification defines.
"""

from __future__ import annotations

import base64
import ipaddress
import operator
import re
from collections.abc import Callable
from typing import Any

from boru.models.event import NormalizedEvent

Document = dict[str, Any]
FieldMatcher = Callable[[Document], bool]

SUPPORTED_MODIFIERS = frozenset(
    {
        "contains",
        "startswith",
        "endswith",
        "all",
        "re",
        "cidr",
        "gt",
        "gte",
        "lt",
        "lte",
        "base64",
        "base64offset",
        "windash",
        "cased",
        "exists",
    }
)
_DASHES = ("-", "/", chr(0x2013), chr(0x2014), chr(0x2015))  # hyphen, slash, en/em/horizontal dash
_NORMALIZED_FIELDS = (
    "event_type",
    "outcome",
    "severity",
    "source",
    "source_ip",
    "source_port",
    "destination_ip",
    "destination_port",
    "protocol",
    "username",
    "target_username",
    "hostname",
    "resource",
    "description",
)


FIELD_ALIASES = {
    "cs-uri-stem": "path",
    "cs-uri-query": "url",
    "cs-method": "method",
    "sc-status": "status",
    "c-ip": "client_ip",
    "cs-user-agent": "user_agent",
    "cs-username": "user",
}


class MatchError(ValueError):
    """A detection field uses syntax this implementation does not support."""


def event_document(event: NormalizedEvent) -> Document:
    doc: Document = {}

    def put(key: str, value: Any) -> None:
        doc.setdefault(key.lower(), value)

    for name in _NORMALIZED_FIELDS:
        value = getattr(event, name)
        put(name, value.value if hasattr(value, "value") else value)
    put("category", event.category.value)

    def flatten(prefix: str, value: Any) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                full = f"{prefix}.{k}" if prefix else str(k)
                flatten(full, v)
                if prefix:
                    put(str(k), v)  # EventData.TargetUserName is also reachable as TargetUserName
        else:
            put(prefix, value)

    flatten("", event.metadata)
    flatten("", event.raw_event)
    # Sigma's standard taxonomy for web server logs (W3C field names used by SigmaHQ rules).
    for alias, target in FIELD_ALIASES.items():
        if target in doc:
            put(alias, doc[target])
    return doc


def _wildcard_regex(pattern: str) -> str:
    """Sigma wildcards: * any sequence, ? one character, backslash escapes."""
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return "".join(out)


def _base64_offsets(text: str) -> list[str]:
    """The three encodings of ``text`` at byte offsets 0, 1 and 2 inside a longer string.

    Bytes at the edges depend on unknown neighbours, so they are trimmed, exactly as the
    Sigma reference implementation does.
    """
    data = text.encode("utf-8")
    out = []
    for i in range(3):
        encoded = base64.b64encode(b"\0" * i + data).decode("ascii")
        start = (0, 2, 3)[i]
        end = -(0, 3, 2)[(len(data) + i) % 3] or None
        out.append(encoded[start:end])
    return out


def _transform(values: list[Any], modifiers: list[str]) -> list[Any]:
    """Apply the value-transforming modifiers; each value may expand into alternatives."""
    if "windash" in modifiers:
        values = [v.replace("-", d) if isinstance(v, str) else v for v in values for d in _DASHES]
        values = list(dict.fromkeys(values))
    if "base64offset" in modifiers:
        values = [enc for v in values for enc in _base64_offsets(str(v))]
    elif "base64" in modifiers:
        values = [base64.b64encode(str(v).encode("utf-8")).decode("ascii") for v in values]
    return values


def _string_test(value: Any, modifiers: list[str]) -> Callable[[Any], bool]:
    if value is None:
        return lambda actual: actual is None or actual == ""
    text = str(value)
    if "re" in modifiers:
        try:
            rx = re.compile(text)
        except re.error as exc:
            raise MatchError(f"invalid regular expression {text!r}: {exc}") from None
        return lambda actual: actual is not None and rx.search(str(actual)) is not None
    if "cidr" in modifiers:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise MatchError(f"invalid CIDR {text!r}") from None

        def in_net(actual: Any) -> bool:
            try:
                return ipaddress.ip_address(str(actual)) in net
            except ValueError:
                return False

        return in_net
    numeric_op = next((op for op in ("gt", "gte", "lt", "lte") if op in modifiers), None)
    if numeric_op is not None:
        try:
            limit = float(text)
        except ValueError:
            raise MatchError(f"'{numeric_op}' needs a number, got {text!r}") from None
        compare = {
            "gt": operator.gt,
            "gte": operator.ge,
            "lt": operator.lt,
            "lte": operator.le,
        }[numeric_op]

        def numeric(actual: Any) -> bool:
            try:
                return compare(float(actual), limit)
            except (TypeError, ValueError):
                return False

        return numeric

    body = _wildcard_regex(text)
    if "contains" in modifiers:
        body = f".*{body}.*"
    elif "startswith" in modifiers:
        body = f"{body}.*"
    elif "endswith" in modifiers:
        body = f".*{body}"
    # base64 output is case-sensitive by nature.
    case_sensitive = {"cased", "base64", "base64offset"} & set(modifiers)
    flags = re.DOTALL if case_sensitive else re.IGNORECASE | re.DOTALL
    rx = re.compile(f"^{body}$", flags)
    return lambda actual: actual is not None and rx.match(str(actual)) is not None


def compile_field(spec: str, expected: Any) -> FieldMatcher:
    """Compile ``"Field|mod1|mod2": value-or-list`` into a document predicate."""
    name, *modifiers = [part.strip() for part in spec.split("|")]
    modifiers = [m.lower() for m in modifiers]
    unknown = [m for m in modifiers if m not in SUPPORTED_MODIFIERS]
    if unknown:
        raise MatchError(f"unsupported modifier(s) {unknown} on field '{name}'")
    key = name.lower()
    if "exists" in modifiers:
        if modifiers != ["exists"] or not isinstance(expected, bool):
            raise MatchError(
                f"'exists' on field '{name}' takes true or false and no other modifier"
            )

        def present(doc: Document) -> bool:
            return (doc.get(key) not in (None, "")) is expected

        return present
    values = expected if isinstance(expected, list) else [expected]
    if not values:
        raise MatchError(f"field '{name}' has an empty value list")
    if "base64offset" in modifiers and "contains" not in modifiers:
        raise MatchError(f"'base64offset' on field '{name}' requires 'contains'")
    if "all" in modifiers and {"windash", "base64offset"} & set(modifiers):
        raise MatchError(f"'all' cannot be combined with expanding modifiers on '{name}'")
    values = _transform(values, modifiers)
    tests = [_string_test(v, modifiers) for v in values]
    combine = all if "all" in modifiers else any

    def match(doc: Document) -> bool:
        actual = doc.get(key)
        return combine(test(actual) for test in tests)

    return match


def compile_selection(selection: Any) -> FieldMatcher:
    """A map is AND over its fields; a list of maps is OR over the maps."""
    if isinstance(selection, dict):
        if not selection:
            raise MatchError("empty selection")
        fields = [compile_field(str(k), v) for k, v in selection.items()]
        return lambda doc: all(f(doc) for f in fields)
    if isinstance(selection, list) and selection and all(isinstance(s, dict) for s in selection):
        alternatives = [compile_selection(s) for s in selection]
        return lambda doc: any(f(doc) for f in alternatives)
    raise MatchError("keyword lists and plain-value selections are not supported")
