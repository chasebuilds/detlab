"""Run the simulation catalog under the job tracer and write a labelled dataset."""

from __future__ import annotations

import ctypes
import datetime as dt
import hashlib
import json
import os
import platform
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import __version__
from .actions import cleanup_all, run_action
from .catalog import Context, Simulation, render, render_action
from .events import Label, Record, write_jsonl
from .redact import Redactor
from .sigma import LogSource

DEFAULT_LAB = os.path.join(tempfile.gettempdir(), "detlab-lab")
GUID_NS = uuid.UUID("7d1c6c56-4c8f-4bde-9c3e-1d2e7a0b9f11")
FILETIME_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)

_hash_cache: dict[str, str] = {}


def sha256_of(path: str | None) -> str | None:
    if not path:
        return None
    if path not in _hash_cache:
        try:
            with open(path, "rb") as fh:
                _hash_cache[path] = hashlib.sha256(fh.read()).hexdigest().upper()
        except OSError:
            return None
    return _hash_cache[path]


def filetime_to_iso(ft: int | None) -> str | None:
    if not ft:
        return None
    t = FILETIME_EPOCH + dt.timedelta(microseconds=ft // 10)
    return t.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def process_guid(pid: int, create_time: int | None) -> str:
    return "{" + str(uuid.uuid5(GUID_NS, f"{pid}:{create_time}")) + "}"


@dataclass
class VariantResult:
    sim_id: str
    variant: str
    technique: str
    kind: str
    status: str  # ok, failed, error
    exit_codes: list[int | None] = field(default_factory=list)
    processes: int = 0
    partial: int = 0
    events: int = 0
    duration_s: float = 0.0
    error: str | None = None


def process_events(trace, cwd: str, me: dict) -> list[dict]:
    """Turn one TraceResult into Sysmon event ID 1 dictionaries."""
    by_pid = {p.pid: p for p in trace.processes}
    events = []
    for p in trace.processes:
        parent = by_pid.get(p.ppid)
        if parent is not None:
            pimg, pcmd, puser, pct = parent.image, parent.cmdline, parent.user, parent.create_time
        elif p.ppid == me["pid"]:
            pimg, pcmd, puser, pct = me["image"], me["cmdline"], me.get("user"), me.get("create_time")
        else:
            pimg = pcmd = puser = pct = None
        v = p.version
        sha = sha256_of(p.image)
        events.append({
            "EventID": 1,
            "UtcTime": filetime_to_iso(p.create_time),
            "ProcessGuid": process_guid(p.pid, p.create_time),
            "ProcessId": p.pid,
            "Image": p.image,
            "FileVersion": v.get("FileVersion"),
            "Description": v.get("Description"),
            "Product": v.get("Product"),
            "Company": v.get("Company"),
            "OriginalFileName": v.get("OriginalFileName"),
            "CommandLine": p.cmdline,
            "CurrentDirectory": cwd if p.pid == trace.root_pid else None,
            "User": p.user,
            "IntegrityLevel": p.integrity,
            "Hashes": f"SHA256={sha}" if sha else None,
            "ParentProcessGuid": process_guid(p.ppid, pct) if p.ppid else None,
            "ParentProcessId": p.ppid,
            "ParentImage": pimg,
            "ParentCommandLine": pcmd,
            "ParentUser": puser,
            "detlab_root": p.pid == trace.root_pid,
            "detlab_capture": "partial" if p.partial else "full",
            "detlab_version_error": p.version_error,
            "detlab_exit_code": p.exit_code,
        })
    return events


class LabRunner:
    def __init__(self, sims: list[Simulation], lab: str = DEFAULT_LAB, timeout: float = 60.0):
        self.sims = sims
        self.lab = lab
        self.timeout = timeout

    def run(self, out_dir: str | Path, only: set[str] | None = None, log=print, redact: bool = True) -> dict:
        from .collector import win32
        from .collector.jobtrace import JobTracer
        from .collector.snapshots import (diff_files, diff_registry, diff_streams, snapshot_files,
                                          snapshot_registry, snapshot_streams)

        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        os.makedirs(self.lab, exist_ok=True)
        ctx = Context(lab=self.lab)
        tracer = JobTracer(self.timeout)
        me = win32.current_process_info()
        h = win32.open_process(me["pid"])
        me["user"], sid, _ = win32.token_user_and_integrity(h)
        me["create_time"] = win32.creation_time(h)
        win32.kernel32.CloseHandle(h)

        run_id = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        records: list[Record] = []
        results: list[VariantResult] = []
        started = time.time()
        cleanup_all(self.lab)  # start from a known-clean state

        for sim in self.sims:
            if only and sim.id not in only:
                continue
            for var in sim.variants:
                res = VariantResult(sim.id, var.id, sim.technique, sim.kind, "ok")
                label = Label(run_id, sim.id, var.id, sim.technique, sim.kind)
                t0 = time.perf_counter()
                try:
                    for a in sim.prepare + var.prepare:
                        run_action(render_action(a, ctx), self.lab)
                    files0, streams0, reg0 = snapshot_files(self.lab), snapshot_streams(self.lab), snapshot_registry()
                    for step in var.steps:
                        cmd = render(step, ctx)
                        trace = tracer.run(cmd, cwd=self.lab)
                        res.exit_codes.append(trace.exit_code)
                        res.processes += len(trace.processes)
                        res.partial += trace.partial_count
                        for ev in process_events(trace, self.lab, me):
                            records.append(Record(LogSource("windows", "process_creation", "sysmon"), ev, label))
                            res.events += 1
                        if trace.timed_out:
                            res.status, res.error = "failed", "timed out"
                    for ev in diff_files(files0, snapshot_files(self.lab)):
                        records.append(Record(LogSource("windows", "file_event", "sysmon"), ev, label))
                        res.events += 1
                    for ev in diff_streams(streams0, snapshot_streams(self.lab)):
                        records.append(Record(LogSource("windows", "create_stream_hash", "sysmon"), ev, label))
                        res.events += 1
                    for ev in diff_registry(reg0, snapshot_registry(), sid):
                        cat = "registry_set" if ev["EventID"] == 13 else "registry_delete"
                        records.append(Record(LogSource("windows", cat, "sysmon"), ev, label))
                        res.events += 1
                    if res.status == "ok" and any(c != 0 for c in res.exit_codes):
                        res.status, res.error = "failed", f"exit codes {res.exit_codes}"
                except Exception as exc:  # keep going; the report shows the error
                    res.status, res.error = "error", f"{type(exc).__name__}: {exc}"
                finally:
                    for a in var.cleanup + sim.cleanup:
                        try:
                            run_action(render_action(a, ctx), self.lab)
                        except Exception as exc:
                            res.error = (res.error or "") + f" cleanup: {exc}"
                res.duration_s = round(time.perf_counter() - t0, 3)
                results.append(res)
                log(f"  {res.status:6} {sim.id}/{var.id}: {res.processes} procs, "
                    f"{res.partial} partial, {res.events} events")

        cleanup_all(self.lab)
        if redact:
            red = Redactor.for_this_machine(sid)
            records = [red.record(r) for r in records]
            for res in results:
                if res.error:
                    res.error = red.text(res.error)
        n = write_jsonl(out / "events.jsonl", records)
        manifest = {
            "run_id": run_id,
            "detlab_version": __version__,
            "started": dt.datetime.fromtimestamp(started).isoformat(timespec="seconds"),
            "duration_s": round(time.time() - started, 2),
            "host": {
                "os": platform.platform(),
                "python": platform.python_version(),
                "admin": bool(ctypes.windll.shell32.IsUserAnAdmin()),
                "collector": "job-object tracer + file/registry snapshots",
                "redacted": redact,
            },
            "events": n,
            "variants": [asdict(r) for r in results],
        }
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return manifest
