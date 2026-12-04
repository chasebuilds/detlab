import json
import unittest

from detlab.events import Label, Record
from detlab.redact import PLACEHOLDER_SID, Redactor
from detlab.report import render_html, report_data
from detlab.scoring import navigator_layer, score
from detlab.sigma import LogSource, compile_rule

PROC = LogSource("windows", "process_creation", "sysmon")
REG = LogSource("windows", "registry_set", "sysmon")


def rule(rid, tech, image_suffix):
    return compile_rule({
        "title": rid, "id": rid, "tags": [f"attack.{tech.lower()}"],
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"sel": {"Image|endswith": image_suffix}, "condition": "sel"},
    })


def rec(sim, var, tech, kind, event, ls=PROC):
    return Record(ls, {"EventID": 1, **event}, Label("run", sim, var, tech, kind))


class ScoringTests(unittest.TestCase):
    def setUp(self):
        self.rules = [
            rule("whoami", "T1033", "\\whoami.exe"),
            rule("tasklist", "T1057", "\\tasklist.exe"),
            rule("vss", "T1490", "\\vssadmin.exe"),
        ]
        self.records = [
            rec("who", "a", "T1033", "attack", {"Image": "C:\\w\\whoami.exe", "detlab_root": True, "CommandLine": "whoami"}),
            rec("who", "a", "T1033", "attack", {"Image": "C:\\w\\conhost.exe"}),
            rec("who", "b", "T1033", "attack", {"Image": "C:\\lab\\x.exe", "detlab_root": True, "CommandLine": "x"}),
            rec("ps", "a", "T1057", "attack", {"Image": "C:\\w\\tasklist.exe"}),
            rec("base", "tl", "-", "benign", {"Image": "C:\\w\\tasklist.exe", "CommandLine": "tasklist /fi x"}),
            rec("base", "echo", "-", "benign", {"Image": "C:\\w\\cmd.exe"}),
            rec("bad", "x", "T1082", "attack", {"Image": "C:\\w\\whoami.exe"}),
        ]
        self.manifest = {"variants": [
            {"sim_id": "who", "variant": "a", "technique": "T1033", "kind": "attack", "status": "ok", "processes": 2, "partial": 0},
            {"sim_id": "who", "variant": "b", "technique": "T1033", "kind": "attack", "status": "ok", "processes": 1, "partial": 1},
            {"sim_id": "ps", "variant": "a", "technique": "T1057", "kind": "attack", "status": "ok", "processes": 1, "partial": 0},
            {"sim_id": "base", "variant": "tl", "technique": "-", "kind": "benign", "status": "ok", "processes": 1, "partial": 0},
            {"sim_id": "base", "variant": "echo", "technique": "-", "kind": "benign", "status": "ok", "processes": 1, "partial": 0},
            {"sim_id": "bad", "variant": "x", "technique": "T1082", "kind": "attack", "status": "failed", "processes": 1, "partial": 0},
            {"sim_id": "quiet", "variant": "q", "technique": "T1083", "kind": "attack", "status": "ok", "processes": 0, "partial": 0},
        ]}
        self.card = score(self.records, self.rules, self.manifest)

    def test_summary(self):
        s = self.card.summary
        self.assertEqual(s["attack_variants"], 4)           # failed variant excluded, silent one included
        self.assertEqual(s["attack_variants_detected"], 2)  # who/a, ps/a
        self.assertEqual(s["benign_variants"], 2)
        self.assertEqual(s["benign_variants_alerting"], 1)
        self.assertEqual(s["variants_not_scored"], 1)
        self.assertEqual(s["rules_untested"], 1)            # vss
        self.assertEqual(s["rules_with_fp"], 1)             # tasklist
        self.assertEqual(s["partial_captures"], 1)

    def test_technique_status(self):
        t = {x.id: x for x in self.card.techniques}
        self.assertEqual(t["T1033"].status, "partial")
        self.assertEqual(t["T1057"].status, "covered")
        self.assertEqual(t["T1083"].status, "gap")
        self.assertEqual(t["T1490"].status, "not-run")
        self.assertNotIn("T1082", [x.id for x in self.card.techniques if x.variants])

    def test_rule_metrics(self):
        r = {x.id: x for x in self.card.rules}
        self.assertEqual(r["whoami"].variant_recall, 0.5)
        self.assertEqual(r["whoami"].precision, 1.0)
        self.assertEqual(r["tasklist"].precision, 0.5)
        self.assertIsNone(r["vss"].variant_recall)
        self.assertFalse(r["vss"].tested)

    def test_failed_variant_is_not_scored(self):
        v = {x.key: x for x in self.card.variants}
        self.assertEqual(v["bad/x"].rule_hits, {})
        self.assertEqual(v["who/a"].roots, ["whoami"])
        self.assertEqual(v["base/tl"].hit_examples["tasklist"], "tasklist /fi x")

    def test_navigator_layer(self):
        layer = navigator_layer(self.card)
        scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
        self.assertEqual(scores, {"T1033": 50, "T1057": 100, "T1083": 0})
        self.assertEqual(layer["domain"], "enterprise-attack")

    def test_report_embeds_data_safely(self):
        hostile = "</script><b>x <!--<script> -->"
        self.records[4].event["CommandLine"] = hostile  # base/tl is the tasklist rule's first example
        card = score(self.records, self.rules, self.manifest)
        html = render_html(report_data(card, {"run_id": "r", "host": {}, "variants": self.manifest["variants"]}))
        self.assertNotIn("/*__DATA__*/null", html)
        payload = html.split("const DATA = ", 1)[1].split(";\n</script>", 1)[0]
        self.assertNotIn("<", payload)
        data = json.loads(payload)
        self.assertIn(hostile, json.dumps(data, ensure_ascii=False))
        self.assertEqual(data["summary"]["attack_variants"], 4)
        self.assertEqual([r["code"] for r in data["rules"]], ["R01", "R02", "R03"])


class RedactionTests(unittest.TestCase):
    def test_identity_is_removed_everywhere(self):
        red = Redactor(user="jdoe", host="PC-JD", domain="PC-JD", sid="S-1-5-21-111-222-333-1001",
                       profile="C:\\Users\\jdoe")
        r = Record(REG, {
            "User": "PC-JD\\jdoe",
            "TargetObject": "HKU\\S-1-5-21-111-222-333-1001\\Software\\x",
            "CommandLine": "type C:\\Users\\jdoe\\AppData\\Local\\Temp\\a & dir C:\\Users\\JDOE~1\\x",
            "ProcessId": 42,
        }, None)
        out = red.record(r).event
        blob = json.dumps(out).lower()
        for secret in ("jdoe", "pc-jd", "111-222-333"):
            self.assertNotIn(secret, blob)
        self.assertEqual(out["User"], "DETLAB-HOST\\analyst")
        self.assertIn(PLACEHOLDER_SID, out["TargetObject"])
        self.assertEqual(out["ProcessId"], 42)

    def test_short_names_inside_words_are_kept(self):
        red = Redactor(user="ana", host="PC1")
        self.assertEqual(red.text("banana ana"), "banana analyst")


if __name__ == "__main__":
    unittest.main()
