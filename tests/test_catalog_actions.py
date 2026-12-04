import base64
import os
import re
import tempfile
import textwrap
import unittest
from pathlib import Path

from detlab.actions import UnsafeAction, run_action
from detlab.catalog import CatalogError, Context, load_catalog, render, render_action

ROOT = Path(__file__).resolve().parents[1]


def catalog_from(text: str):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "c.yml"
        p.write_text(textwrap.dedent(text), encoding="utf-8")
        return load_catalog(p)


class CatalogTests(unittest.TestCase):
    def test_shipped_catalog_loads(self):
        sims = load_catalog(ROOT / "simulations" / "catalog.yml")
        kinds = {s.kind for s in sims}
        self.assertEqual(kinds, {"attack", "benign"})
        self.assertGreaterEqual(sum(len(s.variants) for s in sims if s.kind == "attack"), 30)

    def test_shipped_catalog_stays_local(self):
        """No simulation may reach beyond the loopback address."""
        ctx = Context(lab=r"C:\lab")
        for sim in load_catalog(ROOT / "simulations" / "catalog.yml"):
            for var in sim.variants:
                for step in var.steps:
                    # Drop ".exe" so "net.exe use" cannot slip past the "net use" check.
                    cmd = render(step, ctx).lower().replace(".exe", "")
                    with self.subTest(sim=sim.id, variant=var.id):
                        for banned in ("http://", "https://", "ftp://", "urlcache", "downloadstring",
                                       "downloadfile", "invoke-webrequest", "start-bitstransfer",
                                       "bitsadmin", "\\\\"):
                            self.assertNotIn(banned, cmd)
                        self.assertIsNone(re.search(r"\bnet1? use\b", cmd), "net use maps network drives")
                        ips = [t for t in cmd.split() if t.count(".") == 3 and t.replace(".", "").isdigit()]
                        self.assertTrue(all(ip == "127.0.0.1" for ip in ips), ips)

    def test_psenc_placeholder_is_powershell_format(self):
        out = render("-enc {psenc:Write-Output hi}", Context(lab="L"))
        blob = out.split()[-1]
        self.assertEqual(base64.b64decode(blob).decode("utf-16-le"), "Write-Output hi")

    def test_render_paths(self):
        ctx = Context(lab=r"C:\lab", sys32=r"C:\W\S32", python=r"C:\py.exe")
        self.assertEqual(render(r'"{lab}\x" {sys32} {python}', ctx), r'"C:\lab\x" C:\W\S32 C:\py.exe')
        self.assertEqual(render_action({"copy": {"src": "{sys32}\\a", "dst": "{lab}\\b"}}, ctx),
                         {"copy": {"src": r"C:\W\S32\a", "dst": r"C:\lab\b"}})

    def test_validation(self):
        bad = [
            "simulations: [{id: a, kind: attack, technique: T1, variants: [{id: v, steps: [x]}]}]",
            "simulations: [{id: a, kind: evil, technique: T1059, variants: [{id: v, steps: [x]}]}]",
            "simulations: [{id: a, kind: attack, technique: T1059, variants: []}]",
            "simulations: [{id: a, kind: attack, technique: T1059, variants: [{id: v, steps: []}]}]",
            "simulations: [{id: a, kind: attack, technique: T1059, variants: [{id: v, steps: [x]}, {id: v, steps: [y]}]}]",
            "simulations: [{id: a, kind: attack, technique: T1059, prepare: [{rm_rf: /}], variants: [{id: v, steps: [x]}]}]",
        ]
        for text in bad:
            with self.subTest(text=text), self.assertRaises(CatalogError):
                catalog_from(text)


class ActionSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lab = os.path.join(self.tmp.name, "lab")
        os.makedirs(self.lab)

    def tearDown(self):
        self.tmp.cleanup()

    def test_write_and_delete_inside_lab(self):
        p = os.path.join(self.lab, "a.txt")
        run_action({"write_file": {"path": p, "text": "x"}}, self.lab)
        self.assertTrue(os.path.exists(p))
        run_action({"delete": p}, self.lab)
        self.assertFalse(os.path.exists(p))

    def test_paths_outside_lab_are_refused(self):
        outside = os.path.join(self.tmp.name, "outside.txt")
        for action in ({"write_file": {"path": outside, "text": "x"}},
                       {"delete": outside},
                       {"delete": os.path.join(self.lab, "..", "outside.txt")},
                       {"copy": {"src": __file__, "dst": outside}}):
            with self.subTest(action=action), self.assertRaises(UnsafeAction):
                run_action(action, self.lab)

    def test_registry_allowlist(self):
        with self.assertRaises(UnsafeAction):
            run_action({"reg_delete_value": {"key": r"Software\Microsoft\Windows\CurrentVersion\Run", "value": "OneDrive"}}, self.lab)
        with self.assertRaises(UnsafeAction):
            run_action({"reg_delete_key": r"Software\Microsoft"}, self.lab)
        with self.assertRaises(UnsafeAction):
            run_action({"reg_delete_key": r"Software\detlabX"}, self.lab)


if __name__ == "__main__":
    unittest.main()
