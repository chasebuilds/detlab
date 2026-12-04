"""Live tests of the Windows collector. They start real (harmless) processes."""

import os
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

if sys.platform != "win32":
    raise unittest.SkipTest("Windows-only collector tests")

import winreg  # noqa: E402

from detlab.catalog import load_catalog  # noqa: E402
from detlab.collector import win32  # noqa: E402
from detlab.collector.jobtrace import JobTracer  # noqa: E402
from detlab.collector.snapshots import diff_files, diff_registry, snapshot_files, snapshot_registry  # noqa: E402
from detlab.events import read_jsonl  # noqa: E402
from detlab.runner import LabRunner  # noqa: E402

SYS32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


class VersionInfoTests(unittest.TestCase):
    """Regression: under memory pressure GetFileVersionInfo* failed once, the empty result was cached
    per path, and every later whoami.exe in the process came back with no version data."""

    WHOAMI = os.path.join(SYS32, "whoami.exe")

    def setUp(self):
        self._real = win32._read_version_resource
        win32._version_cache.pop(self.WHOAMI, None)

    def tearDown(self):
        win32._read_version_resource = self._real
        win32._version_cache.pop(self.WHOAMI, None)

    def _flaky(self, failures, errno=8):
        calls = []

        def fake(path):
            calls.append(path)
            if len(calls) <= failures:
                raise win32.VersionInfoError(errno, "injected")
            return self._real(path)

        win32._read_version_resource = fake
        return calls

    def test_transient_failure_is_retried(self):
        calls = self._flaky(2)
        self.assertEqual(win32.version_info(self.WHOAMI).get("OriginalFileName"), "whoami.exe")
        self.assertEqual(len(calls), 3)

    def test_failure_is_raised_and_never_cached(self):
        calls = self._flaky(99)
        with self.assertRaises(win32.VersionInfoError):
            win32.version_info(self.WHOAMI)
        self.assertEqual(len(calls), 1 + len(win32.VERSION_RETRY_DELAYS))
        self.assertNotIn(self.WHOAMI, win32._version_cache)
        win32._read_version_resource = self._real
        self.assertEqual(win32.version_info(self.WHOAMI).get("OriginalFileName"), "whoami.exe")

    def test_permanent_error_fails_fast(self):
        calls = self._flaky(99, errno=2)
        with self.assertRaises(win32.VersionInfoError):
            win32.version_info(self.WHOAMI)
        self.assertEqual(len(calls), 1)

    def test_file_without_resource_is_empty_not_error(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "plain.exe")
            Path(f).write_text("not a PE file", encoding="ascii")
            self.assertEqual(win32.version_info(f), {})
            self.assertIn(f, win32._version_cache)
            win32._version_cache.pop(f, None)

    def test_procinfo_records_the_reason(self):
        from detlab.collector.jobtrace import ProcInfo

        self._flaky(99)
        p = ProcInfo(pid=1, seen_at=0.0, image=self.WHOAMI)
        p.read_version()
        self.assertEqual(p.version, {})
        self.assertEqual(p.version_error, "winerror 8")


class JobTracerTests(unittest.TestCase):
    def test_process_tree_with_parent_links(self):
        r = JobTracer(30).run(r"cmd.exe /c whoami & hostname")
        self.assertFalse(r.timed_out)
        self.assertEqual(r.exit_code, 0)
        by_name = {Path(p.image).name.lower(): p for p in r.processes if p.image}
        self.assertIn("whoami.exe", by_name)
        self.assertIn("hostname.exe", by_name)
        root = by_name["cmd.exe"]
        self.assertEqual(root.pid, r.root_pid)
        self.assertEqual(root.ppid, os.getpid())
        self.assertEqual(by_name["whoami.exe"].ppid, root.pid)
        self.assertEqual(root.cmdline, r"cmd.exe /c whoami & hostname")
        who = by_name["whoami.exe"]
        self.assertEqual(who.version.get("OriginalFileName"), "whoami.exe", f"version_error={who.version_error}")
        self.assertIn(root.integrity, ("Medium", "High", "System"))
        self.assertTrue(root.user and "\\" in root.user)

    def test_bare_tool_names_resolve_to_system32(self):
        """Regression: under Git Bash, PATH put MSYS whoami.exe first, so the lab traced the wrong binary."""
        import shutil

        with tempfile.TemporaryDirectory() as d:
            shutil.copy(os.path.join(SYS32, "hostname.exe"), os.path.join(d, "whoami.exe"))
            env = dict(os.environ, PATH=d + ";" + os.environ.get("PATH", ""))
            r = JobTracer(30, env=env).run(r"cmd.exe /c whoami")
        who = [p for p in r.processes if p.image and Path(p.image).name.lower() == "whoami.exe"]
        self.assertEqual(len(who), 1)
        self.assertEqual(os.path.normcase(os.path.dirname(who[0].image)), os.path.normcase(SYS32))
        self.assertEqual(who[0].version.get("OriginalFileName"), "whoami.exe")

    def test_system_first_environment_keeps_the_rest_of_path(self):
        from detlab.collector.jobtrace import system_first_environment

        env = system_first_environment({"Path": r"C:\tools;" + SYS32 + r"\;C:\other", "SystemRoot": os.path.dirname(SYS32)})
        dirs = env["Path"].split(";")
        self.assertEqual(dirs[0], SYS32)
        self.assertEqual(dirs[-2:], [r"C:\tools", r"C:\other"])
        self.assertNotIn("PATH", env)

    def test_no_phantom_process_on_slow_commands(self):
        """Regression: a 250 ms listener timeout once produced a fake PID 0 entry."""
        r = JobTracer(30).run(r"ping.exe -n 2 127.0.0.1")
        self.assertTrue(all(p.pid > 0 for p in r.processes))
        self.assertEqual(r.partial_count, 0)

    def test_capture_rate_for_short_lived_children(self):
        """30 whoami children that each live a few milliseconds."""
        cmd = "cmd.exe /c " + " & ".join(["whoami"] * 30)
        r = JobTracer(60).run(cmd)
        who = [p for p in r.processes if p.image and p.image.lower().endswith("whoami.exe")]
        self.assertEqual(len(who), 30)
        full = sum(1 for p in who if p.cmdline and not p.partial)
        # Recorded, not assumed: the README quotes the rate measured by this test.
        self.assertGreaterEqual(full / len(who), 0.9, f"only {full}/30 full captures")

    def test_timeout_kills_the_whole_tree(self):
        t0 = time.perf_counter()
        r = JobTracer(1.5).run(r"cmd.exe /c ping.exe -n 30 127.0.0.1")
        self.assertTrue(r.timed_out)
        self.assertLess(time.perf_counter() - t0, 15)
        for p in r.processes:
            self.assertIsNotNone(p.exit_code)
            self.assertNotEqual(p.exit_code, 259)  # 259 = STILL_ACTIVE

    def test_failed_launch_leaves_no_listener_thread(self):
        """Found in review: a failed CreateProcess left the listener spinning at full CPU."""
        import threading
        before = threading.active_count()
        with self.assertRaises(OSError):
            JobTracer(5).run(r"C:\detlab-does-not-exist\nope.exe")
        self.assertEqual(threading.active_count(), before)

    def test_works_from_a_parent_without_a_console(self):
        """Found in review: with no console, children got invalid std handles and exited 1."""
        import subprocess
        root = Path(__file__).resolve().parents[1]
        code = ("import sys; sys.path.insert(0, sys.argv[1]);"
                "from detlab.collector.jobtrace import JobTracer;"
                "r = JobTracer(30).run('cmd.exe /c whoami & hostname');"
                "open(sys.argv[2], 'w').write(repr([p.exit_code for p in r.processes]))")
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "codes.txt")
            DETACHED_PROCESS = 0x00000008
            p = subprocess.Popen([sys.executable, "-c", code, str(root), out], creationflags=DETACHED_PROCESS,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            p.wait(60)
            codes = eval(Path(out).read_text())  # noqa: S307 (repr of a list of ints we wrote)
            self.assertTrue(codes)
            self.assertTrue(all(c == 0 for c in codes), codes)

    def test_version_info_matches_sysmon_values(self):
        self.assertEqual(win32.version_info(os.path.join(SYS32, "cmd.exe")).get("OriginalFileName"), "Cmd.Exe")
        self.assertEqual(win32.version_info(os.path.join(SYS32, "systeminfo.exe")).get("OriginalFileName"), "sysinfo.exe")


class SnapshotTests(unittest.TestCase):
    KEY = r"Software\detlab\UnitTest"

    def tearDown(self):
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, self.KEY)
        except FileNotFoundError:
            pass

    def test_registry_diff(self):
        before = snapshot_registry()
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.KEY) as h:
            winreg.SetValueEx(h, "Mode", 0, winreg.REG_DWORD, 7)
        ev = diff_registry(before, snapshot_registry(), "S-1-5-21-9")
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["TargetObject"], "HKU\\S-1-5-21-9\\" + self.KEY + "\\Mode")
        self.assertEqual(ev[0]["Details"], "DWORD (0x00000007)")
        mid = snapshot_registry()
        winreg.DeleteValue(winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.KEY, 0, winreg.KEY_SET_VALUE), "Mode")
        ev = diff_registry(mid, snapshot_registry(), None)
        self.assertEqual([e["EventType"] for e in ev], ["DeleteValue"])

    def test_stream_diff(self):
        from detlab.collector.snapshots import diff_streams, list_streams, snapshot_streams
        with tempfile.TemporaryDirectory() as d:
            host = Path(d, "host.txt")
            host.write_text("main")
            self.assertEqual(list_streams(str(host)), {})
            before = snapshot_streams(d)
            with open(str(host) + ":hidden", "w") as f:
                f.write("abc")
            ev = diff_streams(before, snapshot_streams(d))
            self.assertEqual([(e["EventID"], e["TargetFilename"], e["detlab_change"]) for e in ev],
                             [(15, str(host) + ":hidden", "created")])
            self.assertEqual(list_streams(str(host)), {"hidden": 3})

    def test_file_diff(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "old.txt").write_text("a")
            before = snapshot_files(d)
            Path(d, "new.txt").write_text("b")
            ev = diff_files(before, snapshot_files(d))
            self.assertEqual([Path(e["TargetFilename"]).name for e in ev], ["new.txt"])


class CleanupTests(unittest.TestCase):
    def test_cleanup_reports_only_real_leftovers(self):
        from detlab.actions import cleanup_all
        run_key = r"Software\Microsoft\Windows\CurrentVersion\Run"
        with tempfile.TemporaryDirectory() as lab:
            cleanup_all(lab)  # start clean
            Path(lab, "left.txt").write_text("x")
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, run_key) as h:
                winreg.SetValueEx(h, "DetlabCanary", 0, winreg.REG_SZ, "cmd /c exit")
            removed = cleanup_all(lab)
            self.assertIn("HKCU\\" + run_key + "\\DetlabCanary", removed)
            self.assertTrue(any(r.endswith("left.txt") for r in removed))
            self.assertEqual(len(removed), 2)
            self.assertEqual(cleanup_all(lab), [])


class RunnerTests(unittest.TestCase):
    def test_mini_run_labels_events_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as d:
            cat = Path(d) / "c.yml"
            cat.write_text(textwrap.dedent(r"""
                simulations:
                  - id: unit
                    technique: T1033
                    name: unit
                    kind: attack
                    prepare: [{write_file: {path: "{lab}\\seed.txt", text: x}}]
                    variants:
                      - {id: one, steps: ["whoami.exe", "reg.exe add HKCU\\Software\\detlab\\Unit /v A /d 1 /f"]}
                    cleanup: [{delete: "{lab}\\seed.txt"}, {reg_delete_key: "Software\\detlab\\Unit"}]
            """), encoding="utf-8")
            lab = os.path.join(d, "lab")
            out = Path(d) / "out"
            m = LabRunner(load_catalog(cat), lab=lab).run(out, log=lambda *_: None)
            self.assertEqual(m["variants"][0]["status"], "ok")
            recs = list(read_jsonl(out / "events.jsonl"))
            self.assertTrue(all(r.label.sim_id == "unit" and r.label.variant == "one" for r in recs))
            images = [Path(r.event.get("Image") or "").name.lower() for r in recs if r.event["EventID"] == 1]
            self.assertIn("whoami.exe", images)
            self.assertIn("reg.exe", images)
            reg = [r for r in recs if r.event["EventID"] == 13]
            self.assertEqual(len(reg), 1)
            self.assertTrue(reg[0].event["TargetObject"].endswith(r"Software\detlab\Unit\A"))
            # Redaction is on by default.
            self.assertNotIn(os.environ.get("USERNAME", "zzz").lower(), (out / "events.jsonl").read_text().lower())
            # Cleanup ran: no key, empty lab.
            with self.assertRaises(FileNotFoundError):
                winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\detlab\Unit")
            self.assertEqual(os.listdir(lab), [])


if __name__ == "__main__":
    unittest.main()
