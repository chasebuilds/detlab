"""Command line: detlab run | score | lint | ingest-sysmon | cleanup."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .catalog import load_catalog
from .events import read_jsonl, write_jsonl
from .report import render_html, report_data
from .scoring import navigator_layer, score
from .sigma import SigmaRuleError, load_rules

ROOT = Path(__file__).resolve().parents[1]


def load_placeholders(path: str | None) -> dict[str, list[str]]:
    """YAML mapping of placeholder name to value list, for rules that use |expand."""
    if not path:
        return {}
    import yaml
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(doc, dict):
        raise SystemExit(f"{path}: expected a mapping of placeholder name to values")
    return {str(k): [str(x) for x in (v if isinstance(v, list) else [v])] for k, v in doc.items()}


def _score_and_report(run_dir: Path, rule_paths: list[str], placeholders: str | None = None) -> dict:
    rules = load_rules(rule_paths, load_placeholders(placeholders))
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    card = score(list(read_jsonl(run_dir / "events.jsonl")), rules, manifest)
    data = report_data(card, manifest, base=ROOT)
    (run_dir / "scorecard.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    (run_dir / "navigator_layer.json").write_text(json.dumps(navigator_layer(card), indent=2), encoding="utf-8")
    (run_dir / "report.html").write_text(render_html(data), encoding="utf-8")
    return card.summary


def _print_summary(s: dict) -> None:
    print(f"techniques: {s['techniques_covered']} covered, {s['techniques_partial']} partial, "
          f"{s['techniques_gap']} gap (of {s['techniques_simulated']} simulated)")
    print(f"attack variants detected: {s['attack_variants_detected']}/{s['attack_variants']}")
    print(f"benign variants alerting: {s['benign_variants_alerting']}/{s['benign_variants']} "
          f"({s['rules_with_fp']} rules with false positives)")
    print(f"processes traced: {s['processes_traced']}, partial captures: {s['partial_captures']}")


def cmd_run(a) -> int:
    if sys.platform != "win32":
        print("detlab run needs Windows (the collector uses Win32 job objects). Use 'detlab score' to replay.")
        return 2
    from .runner import LabRunner
    sims = load_catalog(a.catalog)
    only = set(a.only.split(",")) if a.only else None
    out = Path(a.out)
    print(f"running {sum(len(s.variants) for s in sims if not only or s.id in only)} variants -> {out}")
    LabRunner(sims, timeout=a.timeout).run(out, only=only, redact=not a.no_redact)
    _print_summary(_score_and_report(out, a.rules, a.placeholders))
    print(f"report: {out / 'report.html'}")
    return 0


def cmd_score(a) -> int:
    run_dir = Path(a.run_dir)
    s = _score_and_report(run_dir, a.rules, a.placeholders)
    _print_summary(s)
    print(f"report: {run_dir / 'report.html'}")
    if a.min_variant_recall is not None:
        got = s["attack_variants_detected"] / max(1, s["attack_variants"])
        if got < a.min_variant_recall:
            print(f"FAIL: variant recall {got:.2f} below {a.min_variant_recall:.2f}")
            return 1
    return 0


def cmd_lint(a) -> int:
    bad = 0
    try:
        rules = load_rules(a.rules, load_placeholders(a.placeholders))
    except SigmaRuleError as e:
        print(f"ERROR {e}")
        return 1
    for r in rules:
        for w in r.warnings:
            print(f"WARN  {r.path}: {w}")
            bad += 1
        if not r.techniques:
            print(f"WARN  {r.path}: no attack.tNNNN tag")
            bad += 1
    print(f"{len(rules)} rules, {bad} warnings")
    return 1 if bad and a.strict else 0


def cmd_ingest(a) -> int:
    from .collector.sysmon_xml import parse_events
    text = Path(a.xml).read_text(encoding="utf-8-sig")
    n = write_jsonl(a.out, parse_events(text))
    print(f"{n} Sysmon events -> {a.out}")
    return 0


def cmd_cleanup(a) -> int:
    from .actions import cleanup_all
    from .runner import DEFAULT_LAB
    removed = cleanup_all(DEFAULT_LAB)
    for item in removed:
        print(f"removed leftover {item}")
    print(f"{len(removed)} leftovers removed" if removed else "nothing left behind")
    return 1 if removed and a.strict else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="detlab", description="Windows detection-engineering lab")
    sub = p.add_subparsers(dest="cmd", required=True)
    rules_default = [str(ROOT / "rules")]

    r = sub.add_parser("run", help="run simulations live, then score and report")
    r.add_argument("--catalog", default=str(ROOT / "simulations" / "catalog.yml"))
    r.add_argument("--rules", nargs="+", default=rules_default)
    r.add_argument("--out", default="runs/latest")
    r.add_argument("--only", help="comma-separated simulation ids")
    r.add_argument("--timeout", type=float, default=60.0)
    r.add_argument("--placeholders", help="YAML file of values for %%name%% placeholders (|expand)")
    r.add_argument("--no-redact", action="store_true", help="keep user/host/SID in the dataset")
    r.set_defaults(fn=cmd_run)

    s = sub.add_parser("score", help="score a recorded run (any OS)")
    s.add_argument("run_dir")
    s.add_argument("--rules", nargs="+", default=rules_default)
    s.add_argument("--placeholders", help="YAML file of values for %%name%% placeholders (|expand)")
    s.add_argument("--min-variant-recall", type=float, help="exit 1 if detection rate drops below this")
    s.set_defaults(fn=cmd_score)

    l = sub.add_parser("lint", help="compile every rule and report warnings")
    l.add_argument("rules", nargs="*", default=rules_default)
    l.add_argument("--strict", action="store_true")
    l.add_argument("--placeholders", help="YAML file of values for %%name%% placeholders (|expand)")
    l.set_defaults(fn=cmd_lint)

    i = sub.add_parser("ingest-sysmon", help="convert a wevtutil XML export to detlab JSONL")
    i.add_argument("xml")
    i.add_argument("out")
    i.set_defaults(fn=cmd_ingest)

    c = sub.add_parser("cleanup", help="remove every artifact a simulation can leave")
    c.add_argument("--strict", action="store_true", help="exit 1 if anything was left behind")
    c.set_defaults(fn=cmd_cleanup)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
