"""Replay the committed sample run (any OS). These tests back the README's numbers."""

import json
import unittest
from pathlib import Path

from detlab.events import read_jsonl
from detlab.scoring import score
from detlab.sigma import load_rules

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "examples" / "sample-run"


class SampleRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((RUN / "manifest.json").read_text(encoding="utf-8"))
        cls.records = list(read_jsonl(RUN / "events.jsonl"))
        cls.rules = load_rules([ROOT / "rules"])
        cls.card = score(cls.records, cls.rules, cls.manifest)
        cls.by_title = {r.title: r for r in cls.card.rules}
        cls.variants = {v.key: v for v in cls.card.variants}

    def test_replay_matches_committed_scorecard(self):
        committed = json.loads((RUN / "scorecard.json").read_text(encoding="utf-8"))
        self.assertEqual(self.card.summary, committed["summary"])

    def test_headline_numbers(self):
        s = self.card.summary
        self.assertEqual((s["techniques_simulated"], s["techniques_covered"], s["techniques_partial"], s["techniques_gap"]),
                         (23, 17, 4, 2))
        self.assertEqual((s["attack_variants_detected"], s["attack_variants"]), (48, 54))
        self.assertEqual((s["benign_variants_alerting"], s["benign_variants"]), (3, 17))
        self.assertEqual(s["partial_captures"], 0)
        self.assertEqual(s["variants_not_scored"], 0)
        self.assertFalse(self.manifest["host"]["admin"])
        self.assertTrue(self.manifest["host"]["redacted"])

    def test_no_detection_rests_only_on_another_techniques_rule(self):
        """README: coverage counts any rule, but no sample variant depends on an off-technique rule."""
        by_key = {r.key: r for r in self.rules}
        checked = 0
        for v in self.card.variants:
            if v.kind != "attack" or not v.rule_hits:
                continue
            own = [k for k in v.rule_hits if any(v.technique.split(".")[0] == t.split(".")[0]
                                                  for t in by_key[k].techniques)]
            with self.subTest(variant=v.key):
                self.assertTrue(own, f"only off-technique rules: {list(v.rule_hits)}")
            checked += 1
        self.assertEqual(checked, 48)

    def test_powershell_rule_progression(self):
        """Naive misses abbreviations; broad catches all but fires on -Encoding; precise does both."""
        naive = self.by_title["PowerShell EncodedCommand (naive, full flag only)"]
        broad = self.by_title["PowerShell encoded command (broad prefix match)"]
        precise = self.by_title["PowerShell encoded command (abbreviation-aware)"]
        ps = [k for k in self.variants if k.startswith("ps-encoded/")]
        self.assertEqual(len(ps), 5)
        self.assertEqual([k for k in ps if k in naive.tp_variants], ["ps-encoded/encodedcommand"])
        self.assertTrue(all(k in broad.tp_variants for k in ps))
        self.assertTrue(all(k in precise.tp_variants for k in ps))
        self.assertEqual(broad.fp_variants, ["baseline-admin/ps-encoding-param"])
        self.assertEqual(precise.fp_variants, [])

    def test_layered_telemetry_catches_powershell_run_key(self):
        """The reg.exe command-line rule misses a PowerShell Run-key write; the registry rule sees it."""
        cli = self.by_title["Run key written with reg.exe"]
        reg = self.by_title["Value written under a Run or RunOnce key"]
        self.assertNotIn("run-key/powershell", cli.tp_variants)
        self.assertIn("run-key/powershell", reg.tp_variants)

    def test_renamed_binary_needs_original_file_name(self):
        name_rule = self.by_title["svchost.exe running outside System32 (name-based)"]
        pe_rule = self.by_title["Renamed Windows utility (OriginalFileName does not match the image name)"]
        self.assertEqual(name_rule.tp_variants, ["renamed-utility/as-svchost"])
        self.assertEqual(sorted(pe_rule.tp_variants), ["renamed-utility/as-random-name", "renamed-utility/as-svchost"])
        self.assertEqual(pe_rule.fp_variants, [])

    def test_known_gaps(self):
        missed = sorted(k for k, v in self.variants.items() if v.kind == "attack" and not v.detected)
        self.assertEqual(missed, [
            "dir-discovery/dir-recursive", "file-deletion/del", "language-discovery/chcp",
            "local-groups/net1", "netconfig/route-print", "systeminfo/ver-via-cmd",
        ])

    def test_new_baseline_commands_stay_quiet(self):
        """A one-service sc query and net use look like discovery but must not alert."""
        for key in ("baseline-admin/sc-query-one", "baseline-admin/net-use"):
            self.assertEqual(self.variants[key].rule_hits, {}, key)

    def test_neq_rule_in_the_wild(self):
        """The tzutil item uses |neq; it must still fire on /g."""
        rule = self.by_title["Time zone discovery with w32tm or tzutil"]
        self.assertIn("time-discovery/tzutil-get", rule.tp_variants)
        self.assertEqual(rule.fp_variants, [])

    def test_cmdlet_rule_closes_the_powershell_blind_spot(self):
        """Binary-focused rules miss every cmdlet variant; the cmdlet rule written after the first score catches them."""
        cmdlet_variants = ["local-groups/powershell", "net-connections/powershell", "services/powershell",
                           "share-discovery/cim", "time-discovery/powershell"]
        rule = self.by_title["PowerShell discovery cmdlets on the command line"]
        self.assertEqual(sorted(rule.tp_variants), cmdlet_variants)
        self.assertEqual(rule.fp_variants, [])
        others = [r for r in self.card.rules if r.title != rule.title]
        for key in cmdlet_variants:
            with self.subTest(variant=key):
                self.assertFalse(any(key in r.tp_variants for r in others))


if __name__ == "__main__":
    unittest.main()
