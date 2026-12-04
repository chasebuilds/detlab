"""Score Sigma rules against a labelled dataset.

Ground truth comes from the collector: every event carries the simulation and
variant that produced it. A simulation variant counts as *detected* when at
least one rule fires on at least one of its events. A rule firing on an event
from a ``benign`` simulation is a false positive.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from . import attack
from .events import Record
from .sigma import SigmaRule


@dataclass
class VariantScore:
    sim_id: str
    variant: str
    technique: str
    kind: str
    status: str
    events: int = 0
    rule_hits: dict[str, int] = field(default_factory=dict)  # rule id -> matching events
    hit_examples: dict[str, str] = field(default_factory=dict)  # rule id -> first matching event, as text
    roots: list[str] = field(default_factory=list)  # command lines the simulation started

    @property
    def key(self) -> str:
        return f"{self.sim_id}/{self.variant}"

    @property
    def detected(self) -> bool:
        return bool(self.rule_hits)


@dataclass
class RuleScore:
    id: str
    title: str
    level: str
    path: str
    techniques: list[str]
    tp_variants: list[str] = field(default_factory=list)
    fp_variants: list[str] = field(default_factory=list)
    tp_events: int = 0
    fp_events: int = 0
    own_variants: int = 0          # attack variants of the techniques the rule is tagged with
    own_detected: int = 0          # ...that this rule fires on

    @property
    def precision(self) -> float | None:
        n = len(self.tp_variants) + len(self.fp_variants)
        return len(self.tp_variants) / n if n else None

    @property
    def variant_recall(self) -> float | None:
        return self.own_detected / self.own_variants if self.own_variants else None

    @property
    def tested(self) -> bool:
        return self.own_variants > 0


@dataclass
class TechniqueScore:
    id: str
    name: str
    tactic: str
    variants: int
    detected: int
    rules: list[str]

    @property
    def status(self) -> str:
        if self.variants == 0:
            return "not-run"
        if self.detected == self.variants:
            return "covered"
        return "partial" if self.detected else "gap"


@dataclass
class Scorecard:
    variants: list[VariantScore]
    rules: list[RuleScore]
    techniques: list[TechniqueScore]
    summary: dict


def event_text(e: dict) -> str:
    """One line that identifies an event in the report."""
    if e.get("EventID") == 1:
        return e.get("CommandLine") or e.get("Image") or "?"
    return " = ".join(str(x) for x in (e.get("TargetObject") or e.get("TargetFilename"), e.get("Details")) if x)


def score(records: list[Record], rules: list[SigmaRule], manifest: dict | None = None) -> Scorecard:
    status_of = {}
    if manifest:
        for v in manifest.get("variants", []):
            status_of[(v["sim_id"], v["variant"])] = v["status"]

    variants: dict[tuple[str, str], VariantScore] = {}
    for r in records:
        if r.label is None:
            continue
        k = (r.label.sim_id, r.label.variant)
        if k not in variants:
            variants[k] = VariantScore(r.label.sim_id, r.label.variant, r.label.technique,
                                       r.label.kind, status_of.get(k, "ok"))
        vs = variants[k]
        vs.events += 1
        if r.event.get("EventID") == 1 and r.event.get("detlab_root"):
            vs.roots.append(r.event.get("CommandLine") or "")
        if vs.status != "ok":
            continue
        for rule in rules:
            if rule.matches(r.event, r.logsource):
                vs.rule_hits[rule.key] = vs.rule_hits.get(rule.key, 0) + 1
                vs.hit_examples.setdefault(rule.key, event_text(r.event))
    # Variants that ran but produced no events still count (as undetected).
    for (sim_id, var), st in status_of.items():
        if (sim_id, var) not in variants:
            mv = next(v for v in manifest["variants"] if (v["sim_id"], v["variant"]) == (sim_id, var))
            variants[(sim_id, var)] = VariantScore(sim_id, var, mv["technique"], mv["kind"], st)

    vlist = sorted(variants.values(), key=lambda v: (v.kind != "attack", v.technique, v.sim_id, v.variant))
    scored = [v for v in vlist if v.status == "ok"]
    attacks = [v for v in scored if v.kind == "attack"]
    benign = [v for v in scored if v.kind == "benign"]

    rscores = []
    for rule in rules:
        rs = RuleScore(rule.key, rule.title, rule.level, rule.path, rule.techniques)
        for v in attacks:
            n = v.rule_hits.get(rule.key, 0)
            if n:
                rs.tp_variants.append(v.key)
                rs.tp_events += n
            if v.technique in rule.techniques:
                rs.own_variants += 1
                rs.own_detected += bool(n)
        for v in benign:
            n = v.rule_hits.get(rule.key, 0)
            if n:
                rs.fp_variants.append(v.key)
                rs.fp_events += n
        rscores.append(rs)

    by_tech: dict[str, list[VariantScore]] = defaultdict(list)
    for v in attacks:
        by_tech[v.technique].append(v)
    tagged = defaultdict(list)
    for rule in rules:
        for t in rule.techniques:
            tagged[t].append(rule.key)
    tscores = []
    for tid in sorted(set(by_tech) | set(tagged), key=lambda t: (attack.TACTIC_ORDER.index(attack.tactic(t))
                                                                 if attack.tactic(t) in attack.TACTIC_ORDER else 99, t)):
        vs = by_tech.get(tid, [])
        tscores.append(TechniqueScore(tid, attack.name(tid), attack.tactic(tid), len(vs),
                                      sum(v.detected for v in vs), sorted(tagged.get(tid, []))))

    simulated = [t for t in tscores if t.variants]
    total_procs = sum(v.get("processes", 0) for v in (manifest or {}).get("variants", []))
    partial = sum(v.get("partial", 0) for v in (manifest or {}).get("variants", []))
    summary = {
        "rules": len(rules),
        "rules_untested": sum(not r.tested for r in rscores),
        "rules_with_fp": sum(bool(r.fp_variants) for r in rscores),
        "techniques_simulated": len(simulated),
        "techniques_covered": sum(t.status == "covered" for t in simulated),
        "techniques_partial": sum(t.status == "partial" for t in simulated),
        "techniques_gap": sum(t.status == "gap" for t in simulated),
        "attack_variants": len(attacks),
        "attack_variants_detected": sum(v.detected for v in attacks),
        "benign_variants": len(benign),
        "benign_variants_alerting": sum(v.detected for v in benign),
        "variants_not_scored": sum(v.status != "ok" for v in vlist),
        "events": sum(v.events for v in vlist),
        "processes_traced": total_procs,
        "partial_captures": partial,
    }
    return Scorecard(vlist, rscores, tscores, summary)


def navigator_layer(card: Scorecard, name: str = "detlab coverage") -> dict:
    """An ATT&CK Navigator layer: score = percent of simulated variants detected."""
    techs = []
    for t in card.techniques:
        if not t.variants:
            continue
        pct = round(100 * t.detected / t.variants)
        techs.append({
            "techniqueID": t.id,
            "tactic": t.tactic,
            "score": pct,
            "comment": f"{t.detected}/{t.variants} variants detected; rules: {', '.join(t.rules) or 'none'}",
            "enabled": True,
        })
    return {
        "name": name,
        "versions": {"layer": "4.5", "navigator": "5.1.0", "attack": "16"},
        "domain": "enterprise-attack",
        "description": "Generated by detlab from a live simulation run.",
        "gradient": {"colors": ["#e8614d", "#f2b84b", "#4caf7a"], "minValue": 0, "maxValue": 100},
        "techniques": techs,
    }
