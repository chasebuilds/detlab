"""Self-contained HTML coverage report."""

from __future__ import annotations

import json
from pathlib import Path

from .. import attack
from ..scoring import Scorecard

TEMPLATE = Path(__file__).with_name("template.html")


def rule_code_order(card: Scorecard) -> list:
    def key(r):
        t = r.techniques[0] if r.techniques else "T9999"
        tac = attack.tactic(t)
        return (attack.TACTIC_ORDER.index(tac) if tac in attack.TACTIC_ORDER else 99, t, r.title)

    return sorted(card.rules, key=key)


def report_data(card: Scorecard, manifest: dict, base: Path | None = None) -> dict:
    rules = rule_code_order(card)
    code = {r.id: f"R{i + 1:02d}" for i, r in enumerate(rules)}
    mv = {(v["sim_id"], v["variant"]): v for v in manifest.get("variants", [])}

    def rel(p: str) -> str:
        if base:
            try:
                return Path(p).resolve().relative_to(base.resolve()).as_posix()
            except ValueError:
                pass
        return Path(p).as_posix()

    return {
        "meta": {k: manifest.get(k) for k in ("run_id", "started", "duration_s", "detlab_version", "host")},
        "summary": card.summary,
        "techniques": [
            {"id": t.id, "name": t.name, "tactic": t.tactic, "variants": t.variants,
             "detected": t.detected, "status": t.status, "rules": t.rules}
            for t in card.techniques
        ],
        "rules": [
            {"code": code[r.id], "id": r.id, "title": r.title, "level": r.level, "path": rel(r.path),
             "techniques": r.techniques, "tp": r.tp_variants, "fp": r.fp_variants,
             "own_variants": r.own_variants, "own_detected": r.own_detected,
             "recall": r.variant_recall, "precision": r.precision}
            for r in rules
        ],
        "variants": [
            {"key": v.key, "sim": v.sim_id, "variant": v.variant, "technique": v.technique, "kind": v.kind,
             "status": v.status, "events": v.events,
             "hits": {code[k]: n for k, n in v.rule_hits.items()},
             "examples": {code[k]: s for k, s in v.hit_examples.items()},
             "roots": v.roots,
             "processes": mv.get((v.sim_id, v.variant), {}).get("processes", 0),
             "duration_s": mv.get((v.sim_id, v.variant), {}).get("duration_s", 0.0),
             "error": mv.get((v.sim_id, v.variant), {}).get("error")}
            for v in card.variants
        ],
    }


def render_html(data: dict) -> str:
    # Every "<" becomes \u003c so no event text can close the <script> element
    # or open an HTML comment inside it. The JSON still parses to the same data.
    payload = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    return TEMPLATE.read_text(encoding="utf-8").replace("/*__DATA__*/null", payload, 1)
