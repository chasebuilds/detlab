import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from detlab.cli import main
from detlab.collector.sysmon_xml import parse_events
from detlab.events import read_jsonl
from detlab.sigma import load_rules

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def run_cli(*args) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main(list(args))
    return code, buf.getvalue()


class SysmonXmlTests(unittest.TestCase):
    def setUp(self):
        text = (HERE / "fixtures" / "sysmon_handwritten.xml").read_text(encoding="utf-8")
        text = text.split("-->", 1)[1]  # drop the fixture's comment header
        self.records = list(parse_events(text))

    def test_categories(self):
        cats = [r.logsource.category for r in self.records]
        self.assertEqual(cats, ["process_creation", "registry_set", "registry_delete"])  # EID 4 skipped
        self.assertTrue(all(r.logsource.service == "sysmon" for r in self.records))

    def test_fields_and_empty_values(self):
        e = self.records[0].event
        self.assertEqual(e["EventID"], 1)
        self.assertEqual(e["OriginalFileName"], "CertUtil.exe")
        self.assertEqual(e["CurrentDirectory"], "")
        self.assertEqual(self.records[0].meta["computer"], "LAB-01")

    def test_shipped_rules_fire_on_real_sysmon_shape(self):
        rules = {r.title: r for r in load_rules([ROOT / "rules"])}
        certutil = rules["Certutil decode (any dash style)"]
        run_key = rules["Value written under a Run or RunOnce key"]
        self.assertTrue(certutil.matches(self.records[0].event, self.records[0].logsource))
        self.assertTrue(run_key.matches(self.records[1].event, self.records[1].logsource))
        self.assertFalse(run_key.matches(self.records[2].event, self.records[2].logsource))


class CliTests(unittest.TestCase):
    def test_lint_shipped_rules_strict(self):
        code, out = run_cli("lint", "--strict")
        self.assertEqual(code, 0, out)
        self.assertIn("0 warnings", out)

    def test_ingest(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "s.xml"
            src.write_text((HERE / "fixtures" / "sysmon_handwritten.xml").read_text(encoding="utf-8").split("-->", 1)[1],
                           encoding="utf-8")
            out = Path(d) / "s.jsonl"
            code, _ = run_cli("ingest-sysmon", str(src), str(out))
            self.assertEqual(code, 0)
            self.assertEqual(len(list(read_jsonl(out))), 3)


if __name__ == "__main__":
    unittest.main()
