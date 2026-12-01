"""Sigma condition expressions.

Grammar (lower-case keywords, as in the Sigma specification)::

    condition   := expression [ "|" aggregation ]
    expression  := and_expr ( "or" and_expr )*
    and_expr    := not_expr ( "and" not_expr )*
    not_expr    := "not" not_expr | atom
    atom        := "(" expression ")"
                 | ( "1" | "any" | "all" ) "of" ( "them" | <name or name*> )
                 | <selection name>
    aggregation := "count(" [field] ")" [ "by" field ] ( ">" | ">=" ) <integer>

The expression compiles to a function ``(matches: dict[name, bool]) -> bool``.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

Evaluator = Callable[[dict[str, bool]], bool]

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")
_AGGREGATION = re.compile(
    r"^\s*count\(\s*(?P<field>[\w.]*)\s*\)\s*(?:by\s+(?P<by>[\w.]+)\s*)?"
    r"(?P<op>>=|>)\s*(?P<value>\d+)\s*$",
    re.IGNORECASE,
)


class ConditionError(ValueError):
    """The condition uses syntax this implementation does not support."""


@dataclass(frozen=True)
class Aggregation:
    field: str | None  # count(field) counts distinct values; count() counts events
    by: str | None
    threshold: int  # events needed, already adjusted for ">" vs ">="


def _tokenize(text: str) -> list[str]:
    tokens, pos = [], 0
    while pos < len(text):
        if text[pos:].strip() == "":
            break
        m = _TOKEN.match(text, pos)
        if m is None:
            raise ConditionError(f"unexpected text in condition: {text[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], names: Sequence[str]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.names = list(names)

    def peek(self) -> str | None:
        return self.tokens[self.pos].lower() if self.pos < len(self.tokens) else None

    def take(self, expected: str | None = None) -> str:
        if self.pos >= len(self.tokens):
            raise ConditionError("condition ended unexpectedly")
        token = self.tokens[self.pos]
        if expected is not None and token.lower() != expected:
            raise ConditionError(f"expected '{expected}', found '{token}'")
        self.pos += 1
        return token

    def parse(self) -> Evaluator:
        result = self.expression()
        if self.pos != len(self.tokens):
            raise ConditionError(f"unexpected token '{self.tokens[self.pos]}'")
        return result

    def expression(self) -> Evaluator:
        parts = [self.and_expr()]
        while self.peek() == "or":
            self.take()
            parts.append(self.and_expr())
        return parts[0] if len(parts) == 1 else (lambda m, p=parts: any(f(m) for f in p))

    def and_expr(self) -> Evaluator:
        parts = [self.not_expr()]
        while self.peek() == "and":
            self.take()
            parts.append(self.not_expr())
        return parts[0] if len(parts) == 1 else (lambda m, p=parts: all(f(m) for f in p))

    def not_expr(self) -> Evaluator:
        if self.peek() == "not":
            self.take()
            inner = self.not_expr()
            return lambda m: not inner(m)
        return self.atom()

    def atom(self) -> Evaluator:
        token = self.peek()
        if token is None:
            raise ConditionError("condition ended unexpectedly")
        if token == "(":
            self.take()
            inner = self.expression()
            self.take(")")
            return inner
        if (
            token in ("1", "any", "all")
            and self.pos + 1 < len(self.tokens)
            and self.tokens[self.pos + 1].lower() == "of"
        ):
            quantifier = self.take().lower()
            self.take("of")
            pattern = self.take()
            group = self._expand(pattern)
            if quantifier == "all":
                return lambda m, g=group: all(m[n] for n in g)
            return lambda m, g=group: any(m[n] for n in g)
        if token in ("and", "or", ")", "of", "them"):
            raise ConditionError(f"unexpected '{token}'")
        name = self.take()
        if name not in self.names:
            raise ConditionError(f"condition refers to unknown selection '{name}'")
        return lambda m, n=name: m[n]

    def _expand(self, pattern: str) -> list[str]:
        if pattern.lower() == "them":
            # By convention, names starting with "_" are excluded from "them".
            group = [n for n in self.names if not n.startswith("_")]
        else:
            group = [n for n in self.names if fnmatch.fnmatchcase(n, pattern)]
        if not group:
            raise ConditionError(f"'{pattern}' matches no selection")
        return group


def compile_condition(condition: str, names: Sequence[str]) -> tuple[Evaluator, Aggregation | None]:
    """Compile a condition string. Raises ConditionError for unsupported syntax."""
    if not isinstance(condition, str) or not condition.strip():
        raise ConditionError("condition must be a non-empty string")
    expression, _, aggregation_text = condition.partition("|")
    if "|" in aggregation_text:
        raise ConditionError("only one aggregation pipe is supported")
    evaluator = _Parser(_tokenize(expression), names).parse()

    aggregation = None
    if aggregation_text.strip():
        m = _AGGREGATION.match(aggregation_text)
        if m is None:
            raise ConditionError(
                f"unsupported aggregation '{aggregation_text.strip()}' "
                "(supported: count([field]) [by field] > N or >= N)"
            )
        value = int(m["value"])
        threshold = value + 1 if m["op"] == ">" else value
        aggregation = Aggregation(field=m["field"] or None, by=m["by"], threshold=max(threshold, 1))
    return evaluator, aggregation
