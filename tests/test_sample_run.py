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
                         (27, 21, 4, 2))
        self.assertEqual((s["attack_variants_detected"], s["attack_variants"]), (58, 64))
        self.assertEqual((s["benign_variants_alerting"], s["benign_variants"]), (3, 18))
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
        self.assertEqual(checked, 58)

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
        """A one-service sc query, net config and a Mark of the Web stream look suspicious but must not alert."""
        for key in ("baseline-admin/sc-query-one", "baseline-admin/net-config", "baseline-admin/mark-of-the-web"):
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

    def test_stream_events_see_ads_whichever_tool_wrote_it(self):
        """Event 15 from the stream snapshot catches cmd and PowerShell alike; Zone.Identifier is filtered."""
        rule = self.by_title["Named data stream written to a file"]
        self.assertEqual(sorted(rule.tp_variants), ["ads/cmd-echo", "ads/powershell-stream"])
        self.assertEqual(rule.fp_variants, [])
        motw = [r for r in self.records if r.label and r.label.variant == "mark-of-the-web" and r.event["EventID"] == 15]
        self.assertEqual(len(motw), 1)
        self.assertTrue(motw[0].event["TargetFilename"].endswith(":Zone.Identifier"))

    def test_obfuscated_cmd_still_starts_plain_whoami(self):
        """cmd strips the tricks: the image rule sees whoami, the obfuscation rule sees the cmd line."""
        who = self.by_title["Whoami execution"]
        obf = self.by_title["Obfuscated command in cmd.exe"]
        keys = ["cmd-obfuscation/caret", "cmd-obfuscation/env-substring", "cmd-obfuscation/quote-split"]
        self.assertTrue(all(k in who.tp_variants for k in keys))
        self.assertEqual(sorted(obf.tp_variants), keys)
        self.assertEqual(obf.fp_variants, [])

    def test_extension_rule_misses_forced_engine(self):
        naive = self.by_title["Script host runs a .vbs file (naive, extension only)"]
        path = self.by_title["Script host runs a script from a user-writable folder"]
        self.assertEqual(sorted(naive.tp_variants), ["vbscript/cscript", "vbscript/wscript-batch"])
        self.assertEqual(sorted(path.tp_variants), ["vbscript/cscript", "vbscript/forced-engine", "vbscript/wscript-batch"])

    def test_icacls_rule_reads_the_sid_spelling(self):
        rule = self.by_title["icacls grants access to Everyone or Authenticated Users"]
        self.assertEqual(sorted(rule.tp_variants), ["permissions/everyone-name", "permissions/everyone-sid"])


if __name__ == "__main__":
    unittest.main()
