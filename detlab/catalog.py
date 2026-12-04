"""Simulation catalog: load, validate and render the YAML into concrete steps."""

from __future__ import annotations

import base64
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
KINDS = ("attack", "benign")
ACTIONS = ("write_file", "copy", "delete", "reg_delete_value", "reg_delete_key")
PLACEHOLDER = re.compile(r"\{(lab|sys32|python|psenc:[^}]*)\}")


class CatalogError(ValueError):
    pass


@dataclass
class Variant:
    id: str
    steps: list[str]
    prepare: list[dict] = field(default_factory=list)
    cleanup: list[dict] = field(default_factory=list)


@dataclass
class Simulation:
    id: str
    technique: str
    name: str
    kind: str
    variants: list[Variant]
    prepare: list[dict] = field(default_factory=list)
    cleanup: list[dict] = field(default_factory=list)


def _actions(raw, where: str) -> list[dict]:
    raw = raw or []
    for a in raw:
        if not isinstance(a, dict) or len(a) != 1 or next(iter(a)) not in ACTIONS:
            raise CatalogError(f"{where}: bad action {a!r} (allowed: {', '.join(ACTIONS)})")
    return raw


def load_catalog(path: str | Path) -> list[Simulation]:
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    sims = []
    seen = set()
    for s in doc.get("simulations") or []:
        sid = s.get("id")
        if not sid or sid in seen:
            raise CatalogError(f"missing or duplicate simulation id {sid!r}")
        seen.add(sid)
        kind = s.get("kind")
        if kind not in KINDS:
            raise CatalogError(f"{sid}: kind must be one of {KINDS}")
        tech = str(s.get("technique", ""))
        if kind == "attack" and not TECHNIQUE_ID.match(tech):
            raise CatalogError(f"{sid}: attack simulations need an ATT&CK id, got {tech!r}")
        variants = []
        vids = set()
        for v in s.get("variants") or []:
            vid = v.get("id")
            if not vid or vid in vids:
                raise CatalogError(f"{sid}: missing or duplicate variant id {vid!r}")
            vids.add(vid)
            steps = v.get("steps") or []
            if not steps or not all(isinstance(x, str) for x in steps):
                raise CatalogError(f"{sid}/{vid}: steps must be a non-empty list of command lines")
            variants.append(Variant(vid, steps, _actions(v.get("prepare"), f"{sid}/{vid}"),
                                    _actions(v.get("cleanup"), f"{sid}/{vid}")))
        if not variants:
            raise CatalogError(f"{sid}: no variants")
        sims.append(Simulation(sid, tech, str(s.get("name", sid)), kind, variants,
                               _actions(s.get("prepare"), sid), _actions(s.get("cleanup"), sid)))
    return sims


@dataclass(frozen=True)
class Context:
    lab: str
    sys32: str = field(default_factory=lambda: os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32"))
    python: str = sys.executable


def render(text: str, ctx: Context) -> str:
    def sub(m: re.Match) -> str:
        key = m.group(1)
        if key.startswith("psenc:"):
            return base64.b64encode(key[6:].encode("utf-16-le")).decode()
        return getattr(ctx, key)

    return PLACEHOLDER.sub(sub, text)


def render_action(action: dict, ctx: Context) -> dict:
    (name, arg), = action.items()
    if isinstance(arg, dict):
        return {name: {k: render(str(v), ctx) for k, v in arg.items()}}
    return {name: render(str(arg), ctx)}
