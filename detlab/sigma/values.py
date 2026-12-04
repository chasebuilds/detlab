"""Sigma value matching: wildcards, escapes and the value modifiers.

Every detection value is compiled into a predicate ``f(event_value) -> bool``.
String values become one regular expression so wildcards, windash character
classes and base64 variants all share the same matching path.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

Predicate = Callable[[object], bool]

# Characters `windash` accepts in place of a leading "-" or "/". Escapes keep
# the source free of the literal dash characters.
WINDASH_CHARS = "-/\u2013\u2014\u2015"

STRING_MODIFIERS = {"contains", "startswith", "endswith"}
TRANSFORM_MODIFIERS = {"wide", "utf16le", "utf16be", "utf16", "base64", "base64offset", "windash"}
REGEX_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}
NUMERIC_MODIFIERS = {"lt": "__lt__", "lte": "__le__", "gt": "__gt__", "gte": "__ge__"}
# Time modifiers read the field as a timestamp and compare one part of it.
TIME_MODIFIERS = {
    "minute": lambda d: d.minute,
    "hour": lambda d: d.hour,
    "day": lambda d: d.day,
    "week": lambda d: d.isocalendar()[1],
    "month": lambda d: d.month,
    "year": lambda d: d.year,
}
# Applied to the whole field item in rule.py, never to a single value.
FIELD_MODIFIERS = {"all", "exists", "neq", "expand", "fieldref"}
KNOWN_MODIFIERS = (
    STRING_MODIFIERS
    | TRANSFORM_MODIFIERS
    | set(REGEX_FLAGS)
    | set(NUMERIC_MODIFIERS)
    | set(TIME_MODIFIERS)
    | FIELD_MODIFIERS
    | {"re", "cidr", "cased"}
)


class SigmaValueError(ValueError):
    """A detection value or modifier chain the engine cannot compile."""


# --- pattern tokens -------------------------------------------------------
# A string value is parsed into tokens first. Transform modifiers then work on
# the tokens, and the final token list is rendered to a regex.


@dataclass(frozen=True)
class Star:
    pass


@dataclass(frozen=True)
class Qmark:
    pass


@dataclass(frozen=True)
class Dash:
    """A position where any windash character is accepted."""


Token = str | Star | Qmark | Dash


def parse_wildcards(value: str) -> list[Token]:
    """Split a Sigma string into literal text and wildcard tokens.

    Spec: ``*`` and ``?`` are wildcards, ``\\*`` ``\\?`` ``\\\\`` are escapes for
    the literal character, and any other backslash is a literal backslash
    (so ``C:\\Windows\\`` needs no escaping).
    """
    tokens: list[Token] = []
    buf: list[str] = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            buf.append(value[i + 1])
            i += 2
            continue
        if ch in "*?":
            if buf:
                tokens.append("".join(buf))
                buf = []
            tokens.append(Star() if ch == "*" else Qmark())
        else:
            buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def has_wildcards(tokens: list[Token]) -> bool:
    return any(not isinstance(t, str) for t in tokens)


def literal_text(tokens: list[Token]) -> str:
    if has_wildcards(tokens):
        raise SigmaValueError("encoding modifiers cannot be combined with wildcards")
    return "".join(tokens)  # type: ignore[arg-type]


def apply_windash(tokens: list[Token]) -> list[Token]:
    """Replace a "-" or "/" that starts a word with a windash class."""
    out: list[Token] = []
    prev_char = " "  # start of value counts as a word boundary
    for tok in tokens:
        if not isinstance(tok, str):
            out.append(tok)
            prev_char = "*"  # a wildcard before the dash also counts as a boundary
            continue
        buf: list[str] = []
        for ch in tok:
            if ch in "-/" and (prev_char.isspace() or prev_char in "*\"'"):
                if buf:
                    out.append("".join(buf))
                    buf = []
                out.append(Dash())
            else:
                buf.append(ch)
            prev_char = ch
        if buf:
            out.append("".join(buf))
    return out


def encode_utf16(text: str, mode: str) -> bytes:
    if mode in ("wide", "utf16le"):
        return text.encode("utf-16-le")
    if mode == "utf16be":
        return text.encode("utf-16-be")
    return b"\xff\xfe" + text.encode("utf-16-le")  # "utf16": little endian with BOM


def base64_offsets(data: bytes) -> list[str]:
    """The three base64 forms of ``data`` when it sits at offset 0, 1 or 2.

    Leading characters that depend on unknown preceding bytes and trailing
    characters that depend on unknown following bytes are trimmed, the same
    approach SigmaHQ's base64offset modifier uses.
    """
    start_trim = (0, 2, 3)
    end_trim = (None, -3, -2)
    out = []
    for offset in range(3):
        enc = base64.b64encode(b"\x00" * offset + data).decode()
        trailing = (offset + len(data)) % 3
        enc = enc[start_trim[offset] :]
        if trailing:
            enc = enc[: end_trim[trailing]]
        out.append(enc)
    return out


def tokens_to_regex(tokens: list[Token]) -> str:
    parts = []
    for tok in tokens:
        if isinstance(tok, Star):
            parts.append(".*")
        elif isinstance(tok, Qmark):
            parts.append(".")
        elif isinstance(tok, Dash):
            parts.append("[" + re.escape(WINDASH_CHARS) + "]")
        else:
            parts.append(re.escape(tok))
    return "".join(parts)


def to_text(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


# --- compiling one value --------------------------------------------------


def _check_combination(mods: set[str]) -> None:
    """Refuse modifier chains the engine would otherwise apply only in part."""
    position = mods & STRING_MODIFIERS
    if len(position) > 1:
        raise SigmaValueError(f"conflicting modifiers: {', '.join(sorted(position))}")
    flags = mods & set(REGEX_FLAGS)
    if flags and "re" not in mods:
        raise SigmaValueError(f"regex flags {', '.join(sorted(flags))} need the re modifier")
    exclusive = {
        "re": set(REGEX_FLAGS) | {"cased"},
        "cidr": set(),
        "exists": set(),
        **{m: set() for m in NUMERIC_MODIFIERS},
        **{m: set() for m in TIME_MODIFIERS},
    }
    for mod, allowed in exclusive.items():
        if mod in mods:
            extra = mods - allowed - {mod, "all"}
            if extra:
                raise SigmaValueError(f"{mod} cannot be combined with {', '.join(sorted(extra))}")


def parse_timestamp(v: object) -> datetime | None:
    """Sysmon UtcTime ("2026-12-04 15:28:18.123"), ISO 8601, or a datetime."""
    if isinstance(v, datetime):
        return v
    if not isinstance(v, str) or not v:
        return None
    text = v.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Python before 3.11 only takes 3 or 6 fraction digits; Windows writes 7.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def compile_value(value: object, modifiers: list[str]) -> Predicate:
    """Compile one detection value with its modifier chain to a predicate."""
    unknown = [m for m in modifiers if m not in KNOWN_MODIFIERS]
    if unknown:
        raise SigmaValueError(f"unsupported modifier(s): {', '.join(unknown)}")

    mods = set(modifiers)
    _check_combination(mods)

    field_level = mods & (FIELD_MODIFIERS - {"all"})
    if field_level:
        raise SigmaValueError(f"{', '.join(sorted(field_level))} is handled at field level")

    if value is None:
        return lambda v: v is None or v == ""

    time_part = [m for m in modifiers if m in TIME_MODIFIERS]
    if time_part:
        if len(time_part) > 1:
            raise SigmaValueError("only one time modifier per value")
        if isinstance(value, bool) or not isinstance(value, int):
            raise SigmaValueError(f"{time_part[0]} takes a whole number, got {value!r}")
        part = TIME_MODIFIERS[time_part[0]]

        def time_match(v: object) -> bool:
            d = parse_timestamp(v)
            return d is not None and part(d) == value

        return time_match

    if "cidr" in mods:
        network = ipaddress.ip_network(str(value), strict=False)

        def cidr_match(v: object) -> bool:
            try:
                return ipaddress.ip_address(str(v)) in network
            except ValueError:
                return False

        return cidr_match

    numeric = [m for m in modifiers if m in NUMERIC_MODIFIERS]
    if numeric:
        if len(numeric) > 1:
            raise SigmaValueError("only one comparison modifier per value")
        op = NUMERIC_MODIFIERS[numeric[0]]
        bound = float(value)  # type: ignore[arg-type]

        def compare(v: object) -> bool:
            if isinstance(v, bool):
                return False
            try:
                return getattr(float(v), op)(bound)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return False

        return compare

    if "re" in mods:
        flags = 0
        for m in modifiers:
            flags |= REGEX_FLAGS.get(m, 0)
        rx = re.compile(str(value), flags)
        return lambda v: (t := to_text(v)) is not None and rx.search(t) is not None

    if isinstance(value, (int, float)) and not isinstance(value, bool) and not mods - {"all"}:
        # Plain numbers compare numerically when the event value is numeric,
        # and as text otherwise ("4688" == 4688).
        def num_eq(v: object) -> bool:
            if v is None or isinstance(v, bool):
                return False
            try:
                return float(v) == float(value)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return str(v) == str(value)

        return num_eq

    pattern = _string_pattern(to_text(value) or "", modifiers)
    flags = 0 if "cased" in mods else re.IGNORECASE
    rx = re.compile(pattern, flags | re.DOTALL)
    return lambda v: (t := to_text(v)) is not None and rx.fullmatch(t) is not None


def _string_pattern(text: str, modifiers: list[str]) -> str:
    """Apply transform modifiers in order, then the position modifier."""
    variants: list[list[Token]] = [parse_wildcards(text)]
    # After a utf16 step the "text" holds raw bytes (one char per byte), so the
    # base64 step must encode it as latin-1 rather than utf-8.
    raw_bytes = False

    def as_bytes(v: list[Token]) -> bytes:
        return literal_text(v).encode("latin-1" if raw_bytes else "utf-8")

    for m in modifiers:
        if m in ("wide", "utf16le", "utf16be", "utf16"):
            variants = [[encode_utf16(literal_text(v), m).decode("latin-1")] for v in variants]
            raw_bytes = True
        elif m == "base64":
            variants = [[base64.b64encode(as_bytes(v)).decode()] for v in variants]
            raw_bytes = False
        elif m == "base64offset":
            if "contains" not in modifiers:
                raise SigmaValueError("base64offset needs the contains modifier")
            variants = [[enc] for v in variants for enc in base64_offsets(as_bytes(v))]
            raw_bytes = False
        elif m == "windash":
            variants = [apply_windash(v) for v in variants]

    body = "|".join(f"(?:{tokens_to_regex(v)})" for v in variants)
    if len(variants) > 1:
        body = f"(?:{body})"
    if "contains" in modifiers:
        return f".*{body}.*"
    if "startswith" in modifiers:
        return f"{body}.*"
    if "endswith" in modifiers:
        return f".*{body}"
    return body
