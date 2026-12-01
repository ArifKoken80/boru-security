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

import ipaddress
import operator
import re
from collections.abc import Callable
from typing import Any

from boru.models.event import NormalizedEvent

Document = dict[str, Any]
FieldMatcher = Callable[[Document], bool]

SUPPORTED_MODIFIERS = frozenset(
    {"contains", "startswith", "endswith", "all", "re", "cidr", "gt", "gte", "lt", "lte"}
)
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
    rx = re.compile(f"^{body}$", re.IGNORECASE | re.DOTALL)
    return lambda actual: actual is not None and rx.match(str(actual)) is not None


def compile_field(spec: str, expected: Any) -> FieldMatcher:
    """Compile ``"Field|mod1|mod2": value-or-list`` into a document predicate."""
    name, *modifiers = [part.strip() for part in spec.split("|")]
    modifiers = [m.lower() for m in modifiers]
    unknown = [m for m in modifiers if m not in SUPPORTED_MODIFIERS]
    if unknown:
        raise MatchError(f"unsupported modifier(s) {unknown} on field '{name}'")
    values = expected if isinstance(expected, list) else [expected]
    if not values:
        raise MatchError(f"field '{name}' has an empty value list")
    tests = [_string_test(v, modifiers) for v in values]
    key = name.lower()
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
