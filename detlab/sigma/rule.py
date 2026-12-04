"""Load and compile Sigma rules (YAML) into fast event matchers."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .condition import ConditionError, compile_condition, identifiers, parse_condition
from .values import SigmaValueError, compile_value, parse_wildcards, tokens_to_regex, to_text

Matcher = Callable[[dict], bool]

LEVELS = ("informational", "low", "medium", "high", "critical")
TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)

# Sigma's taxonomy treats registry_event as the parent of the finer categories.
CATEGORY_PARENTS = {
    "registry_add": "registry_event",
    "registry_delete": "registry_event",
    "registry_set": "registry_event",
    "registry_rename": "registry_event",
}


class SigmaRuleError(ValueError):
    """A rule that cannot be loaded or compiled; carries the rule path."""


@dataclass(frozen=True)
class LogSource:
    product: str | None = None
    category: str | None = None
    service: str | None = None

    def covers(self, other: LogSource) -> bool:
        """Does a rule with this logsource apply to events from ``other``?"""
        for attr in ("product", "service"):
            want = getattr(self, attr)
            if want and want.lower() != (getattr(other, attr) or "").lower():
                return False
        if self.category:
            have = (other.category or "").lower()
            want = self.category.lower()
            if want != have and CATEGORY_PARENTS.get(have) != want:
                return False
        return True


@dataclass
class SigmaRule:
    title: str
    id: str | None
    level: str
    status: str | None
    description: str
    tags: list[str]
    logsource: LogSource
    falsepositives: list[str]
    matcher: Matcher
    path: str = ""
    warnings: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        """Stable identity for scoring: the rule id, else its path, else its title."""
        return str(self.id or self.path or self.title)

    @property
    def techniques(self) -> list[str]:
        return sorted({m.group(1).upper() for t in self.tags if (m := TECHNIQUE_TAG.match(t))})

    def matches(self, event: dict, logsource: LogSource | None = None) -> bool:
        if logsource is not None and not self.logsource.covers(logsource):
            return False
        return self.matcher(event)


# --- field lookup ---------------------------------------------------------

_MISSING = object()


def lookup(event: dict, name: str) -> object:
    """Exact field name first, then a case-insensitive match."""
    if name in event:
        return event[name]
    low = name.lower()
    for key, value in event.items():
        if key.lower() == low:
            return value
    return _MISSING


# --- compiling a search identifier ---------------------------------------


def _compile_field(key: str, raw: object) -> Matcher:
    name, *mods = key.split("|")
    values = raw if isinstance(raw, list) else [raw]
    if not values:
        raise SigmaValueError(f"{key}: empty value list")

    if "exists" in mods:
        if len(values) != 1 or not isinstance(values[0], bool):
            raise SigmaValueError(f"{key}: exists takes true or false")
        want = values[0]
        return lambda e: (lookup(e, name) is not _MISSING) == want

    use_all = "all" in mods
    mods = [m for m in mods if m != "all"]

    if "fieldref" in mods:
        position = [m for m in mods if m in ("contains", "startswith", "endswith")]
        extra = [m for m in mods if m not in ("fieldref", "contains", "startswith", "endswith", "cased")]
        if extra:
            raise SigmaValueError(f"{key}: fieldref only combines with contains/startswith/endswith")
        cased = "cased" in mods

        def ref_pred(other: str) -> Matcher:
            def check(e: dict) -> bool:
                a, b = lookup(e, name), lookup(e, other)
                if a is _MISSING or b is _MISSING or a is None or b is None:
                    return False
                a, b = str(a), str(b)
                if not cased:
                    a, b = a.lower(), b.lower()
                if "contains" in position:
                    return b in a
                if "startswith" in position:
                    return a.startswith(b)
                if "endswith" in position:
                    return a.endswith(b)
                return a == b

            return check

        preds = [ref_pred(str(v)) for v in values]
        return (lambda e: all(p(e) for p in preds)) if use_all else (lambda e: any(p(e) for p in preds))

    value_preds = [compile_value(v, mods) for v in values]

    if name == "":  # "|mod" key: keyword search with modifiers
        def kw(e: dict, p) -> bool:
            return any(p(v) for v in e.values() if not isinstance(v, (dict, list)))

        if use_all:
            return lambda e: all(kw(e, p) for p in value_preds)
        return lambda e: any(kw(e, p) for p in value_preds)

    def field_match(e: dict) -> bool:
        v = lookup(e, name)
        if v is _MISSING:
            v = None
        if use_all:
            return all(p(v) for p in value_preds)
        return any(p(v) for p in value_preds)

    return field_match


def _compile_map(mapping: dict) -> Matcher:
    parts = [_compile_field(str(k), v) for k, v in mapping.items()]
    return lambda e: all(p(e) for p in parts)


def _compile_keywords(words: list) -> Matcher:
    patterns = []
    for w in words:
        if w is None or w == "":
            # An empty keyword would compile to ".*.*" and match every event.
            raise SigmaValueError("null or empty keyword")
        text = to_text(w)
        patterns.append(re.compile(".*" + tokens_to_regex(parse_wildcards(text)) + ".*", re.I | re.S))

    def kw(e: dict) -> bool:
        texts = [to_text(v) for v in e.values() if not isinstance(v, (dict, list))]
        return any(p.fullmatch(t) for p in patterns for t in texts if t is not None)

    return kw


def compile_search(body: object) -> Matcher:
    if isinstance(body, dict):
        return _compile_map(body)
    if isinstance(body, list):
        if not body:
            raise SigmaValueError("empty search list")
        if all(isinstance(x, dict) for x in body):
            maps = [_compile_map(x) for x in body]
            return lambda e: any(m(e) for m in maps)
        if any(isinstance(x, (dict, list)) for x in body):
            raise SigmaValueError("search list mixes maps and keywords")
        return _compile_keywords(body)
    if isinstance(body, (str, int, float)):
        return _compile_keywords([body])
    raise SigmaValueError(f"unsupported search body type {type(body).__name__}")


# --- rules ----------------------------------------------------------------


def compile_rule(doc: dict, path: str = "") -> SigmaRule:
    where = path or doc.get("title", "<rule>")
    try:
        detection = doc["detection"]
        cond = detection.get("condition")
        if cond is None:
            raise SigmaRuleError("detection has no condition")
        searches = {
            name: compile_search(body)
            for name, body in detection.items()
            if name not in ("condition", "timeframe")
        }
        conds = cond if isinstance(cond, list) else [cond]
        asts = [parse_condition(str(c)) for c in conds]
        compiled = [compile_condition(a, searches) for a in asts]
    except (SigmaValueError, ConditionError, KeyError, TypeError, re.error, ValueError) as exc:
        raise SigmaRuleError(f"{where}: {exc}") from exc

    matcher = compiled[0] if len(compiled) == 1 else (lambda e: any(c(e) for c in compiled))

    warnings = []
    used = set().union(*(identifiers(a, list(searches)) for a in asts))
    unused = sorted(set(searches) - used)
    if unused:
        warnings.append(f"search identifiers never used by the condition: {', '.join(unused)}")
    if "timeframe" in detection:
        warnings.append("timeframe is ignored (no aggregation support)")
    if not doc.get("id"):
        warnings.append("rule has no id")
    level = str(doc.get("level", "medium")).lower()
    if level not in LEVELS:
        warnings.append(f"unknown level {level!r}")

    ls = doc.get("logsource") or {}
    return SigmaRule(
        title=str(doc.get("title", "")),
        id=doc.get("id"),
        level=level,
        status=doc.get("status"),
        description=str(doc.get("description", "")).strip(),
        tags=[str(t) for t in doc.get("tags") or []],
        logsource=LogSource(ls.get("product"), ls.get("category"), ls.get("service")),
        falsepositives=[str(f) for f in doc.get("falsepositives") or []],
        matcher=matcher,
        path=path,
        warnings=warnings,
    )


def load_rule(path: str | Path) -> SigmaRule:
    path = Path(path)
    docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
    if len(docs) != 1:
        raise SigmaRuleError(f"{path}: expected one YAML document, found {len(docs)}")
    return compile_rule(docs[0], str(path))


def load_rules(paths: Iterable[str | Path]) -> list[SigmaRule]:
    rules: list[SigmaRule] = []
    for p in paths:
        p = Path(p)
        files = sorted([*p.rglob("*.yml"), *p.rglob("*.yaml")]) if p.is_dir() else [p]
        rules.extend(load_rule(f) for f in files)
    seen: dict[str, str] = {}
    for r in rules:
        if r.key in seen:
            raise SigmaRuleError(f"{r.path}: duplicate rule id {r.key} (also in {seen[r.key]})")
        seen[r.key] = r.path
    return rules
