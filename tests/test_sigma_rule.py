import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml

from detlab.sigma import LogSource, SigmaRuleError, compile_rule, load_rule, load_rules

RULES_DIR = Path(__file__).resolve().parents[1] / "rules"


def rule(text: str):
    return compile_rule(yaml.safe_load(textwrap.dedent(text)))


PROC = LogSource("windows", "process_creation")


class RuleTests(unittest.TestCase):
    def test_map_is_and_list_is_or(self):
        r = rule("""
            title: t
            logsource: {product: windows, category: process_creation}
            detection:
              sel:
                Image|endswith: ['\\\\whoami.exe', '\\\\hostname.exe']
                CommandLine|contains: '/all'
              condition: sel
        """)
        self.assertTrue(r.matches({"Image": "C:\\W\\whoami.exe", "CommandLine": "whoami /all"}, PROC))
        self.assertTrue(r.matches({"Image": "C:\\W\\HOSTNAME.EXE", "CommandLine": "hostname /all"}, PROC))
        self.assertFalse(r.matches({"Image": "C:\\W\\whoami.exe", "CommandLine": "whoami"}, PROC))

    def test_list_of_maps_is_or(self):
        r = rule("""
            title: t
            logsource: {category: process_creation}
            detection:
              sel:
                - Image|endswith: '\\\\a.exe'
                - OriginalFileName: 'b.exe'
              condition: sel
        """)
        self.assertTrue(r.matches({"Image": "x\\a.exe"}))
        self.assertTrue(r.matches({"OriginalFileName": "B.EXE"}))
        self.assertFalse(r.matches({"Image": "x\\c.exe"}))

    def test_all_modifier(self):
        r = rule("""
            title: t
            logsource: {category: process_creation}
            detection:
              sel:
                CommandLine|contains|all: ['net', 'localgroup', 'administrators']
              condition: sel
        """)
        self.assertTrue(r.matches({"CommandLine": "net localgroup administrators"}))
        self.assertFalse(r.matches({"CommandLine": "net localgroup"}))

    def test_exists_and_null(self):
        r = rule("""
            title: t
            logsource: {category: process_creation}
            detection:
              sel: {ParentImage|exists: true}
              nul: {User: null}
              condition: sel and nul
        """)
        self.assertTrue(r.matches({"ParentImage": "x"}))
        self.assertTrue(r.matches({"ParentImage": "x", "User": ""}))
        self.assertFalse(r.matches({"ParentImage": "x", "User": "bob"}))
        self.assertFalse(r.matches({"User": None}))

    def test_fieldref(self):
        r = rule("""
            title: t
            logsource: {category: process_creation}
            detection:
              sel: {Image|fieldref|endswith: OriginalFileName}
              condition: not sel
        """)
        self.assertFalse(r.matches({"Image": "C:\\x\\whoami.exe", "OriginalFileName": "whoami.exe"}))
        self.assertTrue(r.matches({"Image": "C:\\x\\svchost.exe", "OriginalFileName": "whoami.exe"}))

    def test_keywords(self):
        r = rule("""
            title: t
            logsource: {category: process_creation}
            detection:
              keywords: ['*mimi*', 'sekurlsa']
              condition: keywords
        """)
        self.assertTrue(r.matches({"CommandLine": "run SEKURLSA::x"}))
        self.assertFalse(r.matches({"CommandLine": "notepad"}))

    def test_field_name_case_fallback(self):
        r = rule("""
            title: t
            logsource: {category: process_creation}
            detection:
              sel: {commandline|contains: 'abc'}
              condition: sel
        """)
        self.assertTrue(r.matches({"CommandLine": "xABCx"}))

    def test_condition_list_is_or(self):
        r = rule("""
            title: t
            logsource: {category: process_creation}
            detection:
              a: {X: 1}
              b: {X: 2}
              condition: [a, b]
        """)
        self.assertTrue(r.matches({"X": 2}))

    def test_logsource_scoping(self):
        r = rule("""
            title: t
            logsource: {product: windows, category: registry_event}
            detection:
              sel: {TargetObject|contains: '\\\\Run\\\\'}
              condition: sel
        """)
        ev = {"TargetObject": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x"}
        self.assertTrue(r.matches(ev, LogSource("windows", "registry_set")))
        self.assertFalse(r.matches(ev, LogSource("windows", "process_creation")))
        self.assertFalse(r.matches(ev, LogSource("linux", "registry_set")))

    def test_techniques_from_tags(self):
        r = rule("""
            title: t
            tags: [attack.execution, attack.t1059.001, attack.T1027]
            logsource: {category: process_creation}
            detection: {sel: {X: 1}, condition: sel}
        """)
        self.assertEqual(r.techniques, ["T1027", "T1059.001"])

    def test_lint_warnings(self):
        r = rule("""
            title: t
            level: severe
            logsource: {category: process_creation}
            detection: {sel: {X: 1}, unused: {Y: 2}, condition: sel}
        """)
        self.assertTrue(any("unused" in w for w in r.warnings))
        self.assertTrue(any("level" in w for w in r.warnings))

    def test_errors_carry_context(self):
        bad = [
            "detection: {sel: {X: 1}}",
            "detection: {sel: {X|bogus: 1}, condition: sel}",
            "detection: {sel: {X: 1}, condition: sel and}",
            "detection: {sel: {X: 1}, condition: nope}",
            "detection: {sel: {X|re: '('}, condition: sel}",
        ]
        for body in bad:
            with self.subTest(body=body), self.assertRaises(SigmaRuleError):
                compile_rule(yaml.safe_load("title: broken\n" + body))

    def test_null_or_empty_keyword_is_an_error(self):
        """Found in review: a null keyword compiled to '.*.*' and matched everything."""
        for body in ([None], [""], ["ok", None]):
            with self.subTest(body=body), self.assertRaises(SigmaRuleError):
                compile_rule({"title": "t", "detection": {"k": body, "condition": "k"}})
        r = compile_rule({"title": "t", "id": "x", "detection": {"k": 1.5, "condition": "k"}})
        self.assertTrue(r.matches({"A": "v1.5"}))

    def test_aggregation_message(self):
        with self.assertRaisesRegex(SigmaRuleError, "aggregation"):
            compile_rule({"title": "t", "detection": {"sel": {"A": 1}, "condition": "sel | count() > 5"}})

    def test_missing_and_duplicate_ids(self):
        r = compile_rule({"title": "t", "detection": {"sel": {"A": 1}, "condition": "sel"}})
        self.assertIn("rule has no id", r.warnings)
        self.assertEqual(r.key, "t")
        with tempfile.TemporaryDirectory() as d:
            for name in ("a.yml", "b.yml"):
                Path(d, name).write_text("title: x\nid: same\ndetection: {s: {A: 1}, condition: s}\n", encoding="utf-8")
            with self.assertRaisesRegex(SigmaRuleError, "duplicate rule id"):
                load_rules([d])

    def test_load_rule_rejects_multi_document(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.yml"
            p.write_text("title: a\n---\ntitle: b\n", encoding="utf-8")
            with self.assertRaises(SigmaRuleError):
                load_rule(p)


class ShippedRulesTests(unittest.TestCase):
    def test_every_shipped_rule_compiles_cleanly(self):
        rules = load_rules([RULES_DIR])
        self.assertGreaterEqual(len(rules), 10)
        ids = [r.id for r in rules]
        self.assertEqual(len(ids), len(set(ids)), "rule ids must be unique")
        for r in rules:
            with self.subTest(rule=r.path):
                self.assertEqual(r.warnings, [])
                self.assertTrue(r.id)
                self.assertTrue(r.techniques, "every rule maps to an ATT&CK technique")


if __name__ == "__main__":
    unittest.main()
