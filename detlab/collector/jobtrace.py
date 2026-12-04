"""Job Object process tracer: process-creation telemetry without admin or Sysmon.

How it works:

1. Create a Job Object with KILL_ON_JOB_CLOSE (nothing a simulation starts can
   outlive the run) and bind it to an I/O completion port.
2. Start the simulation's root process *suspended*, put it in the job, then
   resume it. Every process it spawns, at any depth, inherits the job.
3. The kernel posts JOB_OBJECT_MSG_NEW_PROCESS to the port for each new
   process. A listener thread opens the process at once and reads its image,
   command line, parent PID, user, integrity level and version resource.

Because only the simulation's own process tree is in the job, every captured
event carries a ground-truth label for free. The one weakness is a race: a
child that exits before the listener opens it loses its command line (the PEB
is gone). Those captures are kept and marked ``partial`` so the lab can report
its own capture rate instead of hiding it.
"""

from __future__ import annotations

import ctypes
import msvcrt
import os
import threading
import time
from ctypes import wintypes as wt
from dataclasses import dataclass, field

from . import win32 as w

STOP_KEY = 0xDE7AB  # completion key used to wake the listener for shutdown


@dataclass
class ProcInfo:
    pid: int
    seen_at: float
    image: str | None = None
    cmdline: str | None = None
    ppid: int | None = None
    create_time: int | None = None
    user: str | None = None
    sid: str | None = None
    integrity: str | None = None
    version: dict = field(default_factory=dict)
    version_error: str | None = None
    exit_code: int | None = None
    partial: bool = False
    handle: int | None = None

    def capture(self) -> None:
        h = w.open_process(self.pid)
        if not h:
            self.partial = True
            return
        self.handle = h
        self.image = w.image_path(h)
        self.cmdline = w.command_line(h)
        self.ppid = w.parent_pid(h)
        self.create_time = w.creation_time(h)
        self.user, self.sid, self.integrity = w.token_user_and_integrity(h)
        # The PE version resource is read later, from the file, in read_version():
        # it does not need the live process and must not slow this listener down.
        self.partial = self.cmdline is None or self.image is None


    def read_version(self) -> None:
        """Fill ``version`` from the image file; on failure keep the reason instead of a silent blank."""
        if not self.image:
            return
        try:
            self.version = w.version_info(self.image)
        except OSError as exc:
            self.version, self.version_error = {}, f"winerror {exc.errno}"


@dataclass
class TraceResult:
    command_line: str
    root_pid: int
    exit_code: int | None
    timed_out: bool
    duration_s: float
    processes: list[ProcInfo]

    @property
    def partial_count(self) -> int:
        return sum(p.partial for p in self.processes)


def system_first_environment(env: dict[str, str] | None = None) -> dict[str, str]:
    """Copy of ``env`` with the Windows tool folders moved to the front of PATH.

    A bare name such as ``whoami`` inside ``cmd /c`` is found through PATH, and Git for Windows,
    MSYS or Cygwin put their own whoami.exe, find.exe and sort.exe there. Under Git Bash the lab
    then ran the MSYS binary, which has a different image path and no Windows version resource.
    """
    env = dict(os.environ if env is None else env)
    key = next((k for k in env if k.upper() == "PATH"), "PATH")
    root = env.get("SystemRoot") or os.environ.get("SystemRoot", r"C:\Windows")
    sys32 = os.path.join(root, "System32")
    first = [sys32, root, os.path.join(sys32, "Wbem"), os.path.join(sys32, "WindowsPowerShell", "v1.0")]
    seen = {os.path.normcase(d) for d in first}
    rest = [d for d in env.get(key, "").split(";") if d and os.path.normcase(d.rstrip("\\")) not in seen]
    env[key] = ";".join(first + rest)
    return env


def _environment_block(env: dict[str, str]) -> ctypes.Array:
    text = "".join(f"{k}={v}\0" for k, v in sorted(env.items(), key=lambda kv: kv[0].upper())) + "\0"
    return ctypes.create_unicode_buffer(text, len(text))


class JobTracer:
    """Run one command line inside a fresh traced job."""

    def __init__(self, timeout: float = 30.0, env: dict[str, str] | None = None):
        self.timeout = timeout
        self.env = system_first_environment(env)

    def run(self, command_line: str, cwd: str | None = None, output_path: str | None = None) -> TraceResult:
        job = w.kernel32.CreateJobObjectW(None, None)
        w._check(job, "CreateJobObjectW")
        port = w.kernel32.CreateIoCompletionPort(w.INVALID_HANDLE_VALUE, None, None, 1)
        if not port:
            w.kernel32.CloseHandle(job)
            w._check(port, "CreateIoCompletionPort")
        procs: dict[int, ProcInfo] = {}
        order: list[ProcInfo] = []
        done = threading.Event()
        listener: threading.Thread | None = None
        stdio = []
        pi = w.PROCESS_INFORMATION()
        started = time.perf_counter()
        try:
            limits = w.JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            limits.BasicLimitInformation.LimitFlags = w.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            w._check(w.kernel32.SetInformationJobObject(
                job, w.JobObjectExtendedLimitInformation, ctypes.byref(limits), ctypes.sizeof(limits)),
                "SetInformationJobObject(limits)")
            assoc = w.JOBOBJECT_ASSOCIATE_COMPLETION_PORT(1, port)
            w._check(w.kernel32.SetInformationJobObject(
                job, w.JobObjectAssociateCompletionPortInformation, ctypes.byref(assoc), ctypes.sizeof(assoc)),
                "SetInformationJobObject(port)")

            listener = threading.Thread(target=self._listen, args=(port, procs, order, done), daemon=True)
            listener.start()

            # Always hand the child valid std handles. Without them, a parent
            # with no console (scheduler, agent shell, IDE) leaves the child's
            # handles invalid and console tools exit 1.
            stdin = open(os.devnull, "rb")
            out = open(output_path or os.devnull, "wb")
            stdio = [stdin, out]
            si = w.STARTUPINFOW()
            si.cb = ctypes.sizeof(si)
            si.dwFlags = w.STARTF_USESTDHANDLES
            si.hStdInput = msvcrt.get_osfhandle(stdin.fileno())
            si.hStdOutput = si.hStdError = msvcrt.get_osfhandle(out.fileno())
            for h in (si.hStdInput, si.hStdOutput):
                os.set_handle_inheritable(h, True)
            cmd_buf = ctypes.create_unicode_buffer(command_line)
            env_block = _environment_block(self.env)
            flags = w.CREATE_SUSPENDED | w.CREATE_NO_WINDOW | w.CREATE_UNICODE_ENVIRONMENT
            w._check(w.kernel32.CreateProcessW(
                None, cmd_buf, None, None, True, flags, env_block, cwd, ctypes.byref(si), ctypes.byref(pi)),
                f"CreateProcessW({command_line!r})")
            try:
                w._check(w.kernel32.AssignProcessToJobObject(job, pi.hProcess), "AssignProcessToJobObject")
            except OSError:
                w.kernel32.TerminateProcess(pi.hProcess, 1)
                raise
            w.kernel32.ResumeThread(pi.hThread)

            timed_out = not done.wait(self.timeout)
            if timed_out:
                w.kernel32.TerminateJobObject(job, 1)
                done.wait(5)
            # Let in-flight NEW_PROCESS captures finish before stopping.
            w.kernel32.WaitForSingleObject(pi.hProcess, 5000)
            self._stop(port, listener)
            listener = None
            root_exit = w.exit_code(pi.hProcess)
            for p in order:
                if p.handle:
                    p.exit_code = w.exit_code(p.handle)
                p.read_version()
            return TraceResult(
                command_line=command_line,
                root_pid=pi.dwProcessId,
                exit_code=root_exit,
                timed_out=timed_out,
                duration_s=time.perf_counter() - started,
                processes=list(order),
            )
        finally:
            if listener is not None:  # an error path: never leave the thread behind
                self._stop(port, listener)
            for p in order:
                if p.handle:
                    w.kernel32.CloseHandle(p.handle)
                    p.handle = None
            for h in (pi.hThread, pi.hProcess, port, job):
                if h:
                    w.kernel32.CloseHandle(h)
            for fh in stdio:
                fh.close()

    @staticmethod
    def _stop(port, listener: threading.Thread) -> None:
        w.kernel32.PostQueuedCompletionStatus(port, 0, STOP_KEY, None)
        listener.join(10)
        if listener.is_alive():
            raise RuntimeError("job listener did not stop; refusing to close its port under it")

    @staticmethod
    def _listen(port, procs: dict, order: list, done: threading.Event) -> None:
        msg = wt.DWORD()
        key = ctypes.c_void_p()
        ov = ctypes.c_void_p()
        while True:
            msg.value, key.value, ov.value = 0, None, None
            ok = w.kernel32.GetQueuedCompletionStatus(port, ctypes.byref(msg), ctypes.byref(key), ctypes.byref(ov), 250)
            if not ok and not ov.value:
                # Out-parameters are not written on failure, so never read them
                # (stale values once looked like a PID 0 process). A timeout tick
                # loops; any other error (a closed port) ends the thread.
                if ctypes.get_last_error() == w.WAIT_TIMEOUT:
                    continue
                return
            if key.value == STOP_KEY:
                return
            pid = ov.value or 0
            if msg.value == w.JOB_OBJECT_MSG_NEW_PROCESS and pid not in procs:
                info = ProcInfo(pid=pid, seen_at=time.time())
                try:
                    info.capture()
                except OSError:
                    info.partial = True  # kept and counted, never dropped
                procs[pid] = info
                order.append(info)
            elif msg.value == w.JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO:
                done.set()
