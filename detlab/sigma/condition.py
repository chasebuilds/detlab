"""Sigma condition expressions: tokenizer, recursive-descent parser, compiler.

Grammar (lowest to highest precedence)::

    expr     := and_expr ("or" and_expr)*
    and_expr := not_expr ("and" not_expr)*
    not_expr := "not" not_expr | primary
    primary  := "(" expr ")" | quant | IDENT
    quant    := ("1" | "any" | "all" | INT) "of" (PATTERN | "them")

Keywords are case-insensitive. PATTERN may use ``*`` as a wildcard over
search identifiers; ``them`` means every identifier that does not start with
an underscore. A ``|`` aggregation (the deprecated count() syntax) is rejected
with a clear error instead of being ignored.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable
from dataclasses import dataclass

Matcher = Callable[[dict], bool]


class ConditionError(ValueError):
    """A condition that does not parse or names unknown identifiers."""


# --- AST ------------------------------------------------------------------


@dataclass(frozen=True)
class Ident:
    name: str


@dataclass(frozen=True)
class Not:
    operand: object


@dataclass(frozen=True)
class And:
    operands: tuple


@dataclass(frozen=True)
class Or:
    operands: tuple


@dataclass(frozen=True)
class Quant:
    """``N of pattern``; count is None for "all"."""

    count: int | None
    pattern: str


Node = Ident | Not | And | Or | Quant

# --- tokenizer ------------------------------------------------------------

TOKEN_RE = re.compile(r"\s*(?:(\()|(\))|(\|)|([A-Za-z0-9_*.\-]+))")


def tokenize(text: str) -> list[str]:
    tokens = []
    pos = 0
    text = text.rstrip()
    while pos < len(text):
        m = TOKEN_RE.match(text, pos)
        if not m or m.end() == pos:
            raise ConditionError(f"unexpected character at {pos}: {text[pos:pos + 10]!r}")
        tokens.append(next(g for g in m.groups() if g is not None))
        pos = m.end()
    return tokens


# --- parser ---------------------------------------------------------------


class _Parser:
    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.i = 0

    def peek(self) -> str | None:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def peek_kw(self) -> str | None:
        tok = self.peek()
        return tok.lower() if tok else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise ConditionError("unexpected end of condition")
        self.i += 1
        return tok

    def parse(self) -> Node:
        node = self.expr()
        tok = self.peek()
        if tok == "|":
            raise ConditionError("aggregation expressions ('| count() ...') are not supported")
        if tok is not None:
            raise ConditionError(f"unexpected token {tok!r}")
        return node

    def expr(self) -> Node:
        parts = [self.and_expr()]
        while self.peek_kw() == "or":
            self.take()
            parts.append(self.and_expr())
        return parts[0] if len(parts) == 1 else Or(tuple(parts))

    def and_expr(self) -> Node:
        parts = [self.not_expr()]
        while self.peek_kw() == "and":
            self.take()
            parts.append(self.not_expr())
        return parts[0] if len(parts) == 1 else And(tuple(parts))

    def not_expr(self) -> Node:
        if self.peek_kw() == "not":
            self.take()
            return Not(self.not_expr())
        return self.primary()

    def primary(self) -> Node:
        tok = self.take()
        if tok == "(":
            node = self.expr()
            if self.take() != ")":
                raise ConditionError("missing closing parenthesis")
            return node
        if tok in (")", "|"):
            raise ConditionError(f"unexpected token {tok!r}")
        low = tok.lower()
        if low in ("and", "or", "not", "of"):
            raise ConditionError(f"keyword {tok!r} where an identifier was expected")
        if self.peek_kw() == "of" and (low in ("all", "any") or tok.isdigit()):
            self.take()
            target = self.take()
            if target in ("(", ")", "|"):
                raise ConditionError("'of' needs an identifier pattern or 'them'")
            count = None if low == "all" else (1 if low == "any" else int(tok))
            if count == 0:
                raise ConditionError("'0 of' is not meaningful")
            return Quant(count, target)
        return Ident(tok)


def parse_condition(text: str) -> Node:
    if "|" in text:  # checked first so "| count() > 5" gets the clear message
        raise ConditionError("aggregation expressions ('| count() ...') are not supported")
    tokens = tokenize(text)
    if not tokens:
        raise ConditionError("empty condition")
    return _Parser(tokens).parse()


# --- compiler -------------------------------------------------------------


def resolve_pattern(pattern: str, names: list[str]) -> list[str]:
    if pattern.lower() == "them":
        return [n for n in names if not n.startswith("_")]
    return [n for n in names if fnmatch.fnmatchcase(n, pattern)]


def compile_condition(node: Node, searches: dict[str, Matcher]) -> Matcher:
    """Turn an AST into one closure over the compiled search identifiers."""
    names = list(searches)

    def build(n: Node) -> Matcher:
        if isinstance(n, Ident):
            if n.name not in searches:
                raise ConditionError(f"unknown search identifier {n.name!r}")
            return searches[n.name]
        if isinstance(n, Not):
            inner = build(n.operand)
            return lambda e: not inner(e)
        if isinstance(n, And):
            parts = [build(p) for p in n.operands]
            return lambda e: all(p(e) for p in parts)
        if isinstance(n, Or):
            parts = [build(p) for p in n.operands]
            return lambda e: any(p(e) for p in parts)
        if isinstance(n, Quant):
            matched = resolve_pattern(n.pattern, names)
            if not matched:
                raise ConditionError(f"pattern {n.pattern!r} matches no search identifier")
            parts = [searches[m] for m in matched]
            if n.count is None:
                return lambda e: all(p(e) for p in parts)
            need = n.count
            return lambda e: sum(1 for p in parts if p(e)) >= need
        raise ConditionError(f"bad node {n!r}")

    return build(node)


def identifiers(node: Node, names: list[str]) -> set[str]:
    """Every search identifier a condition can reach (for unused-search lint)."""
    if isinstance(node, Ident):
        return {node.name}
    if isinstance(node, Not):
        return identifiers(node.operand, names)
    if isinstance(node, (And, Or)):
        return set().union(*(identifiers(p, names) for p in node.operands))
    if isinstance(node, Quant):
        return set(resolve_pattern(node.pattern, names))
    return set()
