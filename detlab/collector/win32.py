"""ctypes bindings for the Win32 calls the job tracer needs.

Only documented, user-mode APIs (plus NtQueryInformationProcess, which is
documented in winternl.h). Nothing here needs administrator rights.
"""

from __future__ import annotations

import ctypes
import os
import sys
import time
from ctypes import wintypes as wt

if sys.platform != "win32":  # pragma: no cover - imported only on Windows
    raise ImportError("detlab.collector.win32 is Windows-only")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
version = ctypes.WinDLL("version", use_last_error=True)

INVALID_HANDLE_VALUE = wt.HANDLE(-1).value
INFINITE = 0xFFFFFFFF

CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
STARTF_USESTDHANDLES = 0x00000100

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
TOKEN_QUERY = 0x0008

JobObjectAssociateCompletionPortInformation = 7
JobObjectExtendedLimitInformation = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO = 4
JOB_OBJECT_MSG_NEW_PROCESS = 6
JOB_OBJECT_MSG_EXIT_PROCESS = 7
JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS = 8

ProcessBasicInformation = 0
ProcessCommandLineInformation = 60

TokenUser = 1
TokenIntegrityLevel = 25

WAIT_TIMEOUT = 258


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("lpReserved", wt.LPWSTR),
        ("lpDesktop", wt.LPWSTR),
        ("lpTitle", wt.LPWSTR),
        ("dwX", wt.DWORD),
        ("dwY", wt.DWORD),
        ("dwXSize", wt.DWORD),
        ("dwYSize", wt.DWORD),
        ("dwXCountChars", wt.DWORD),
        ("dwYCountChars", wt.DWORD),
        ("dwFillAttribute", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("wShowWindow", wt.WORD),
        ("cbReserved2", wt.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wt.HANDLE),
        ("hStdOutput", wt.HANDLE),
        ("hStdError", wt.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wt.HANDLE),
        ("hThread", wt.HANDLE),
        ("dwProcessId", wt.DWORD),
        ("dwThreadId", wt.DWORD),
    ]


class JOBOBJECT_ASSOCIATE_COMPLETION_PORT(ctypes.Structure):
    _fields_ = [("CompletionKey", ctypes.c_void_p), ("CompletionPort", wt.HANDLE)]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wt.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wt.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wt.DWORD),
        ("SchedulingClass", wt.DWORD),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("ExitStatus", ctypes.c_long),
        ("PebBaseAddress", ctypes.c_void_p),
        ("AffinityMask", ctypes.c_size_t),
        ("BasePriority", ctypes.c_long),
        ("UniqueProcessId", ctypes.c_size_t),
        ("InheritedFromUniqueProcessId", ctypes.c_size_t),
    ]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wt.USHORT), ("MaximumLength", wt.USHORT), ("Buffer", ctypes.c_void_p)]


class FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wt.DWORD), ("dwHighDateTime", wt.DWORD)]

    def to_int(self) -> int:
        return (self.dwHighDateTime << 32) | self.dwLowDateTime


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wt.DWORD)]


def _check(ok, what: str):
    if not ok:
        err = ctypes.get_last_error()
        raise OSError(err, f"{what} failed: {ctypes.FormatError(err)}")
    return ok


kernel32.CreateJobObjectW.restype = wt.HANDLE
kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wt.LPCWSTR]
kernel32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
kernel32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
kernel32.TerminateJobObject.argtypes = [wt.HANDLE, wt.UINT]
kernel32.CreateIoCompletionPort.restype = wt.HANDLE
kernel32.CreateIoCompletionPort.argtypes = [wt.HANDLE, wt.HANDLE, ctypes.c_void_p, wt.DWORD]
kernel32.GetQueuedCompletionStatus.argtypes = [
    wt.HANDLE, ctypes.POINTER(wt.DWORD), ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_void_p), wt.DWORD]
kernel32.PostQueuedCompletionStatus.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p]
kernel32.CreateProcessW.argtypes = [
    wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL, wt.DWORD,
    ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION)]
kernel32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
kernel32.ResumeThread.argtypes = [wt.HANDLE]
kernel32.ResumeThread.restype = wt.DWORD
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
kernel32.GetProcessTimes.argtypes = [wt.HANDLE] + [ctypes.POINTER(FILETIME)] * 4
kernel32.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
kernel32.WaitForSingleObject.restype = wt.DWORD
ntdll.NtQueryInformationProcess.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG)]
ntdll.NtQueryInformationProcess.restype = ctypes.c_long
advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
advapi32.GetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
advapi32.LookupAccountSidW.argtypes = [
    wt.LPCWSTR, ctypes.c_void_p, wt.LPWSTR, ctypes.POINTER(wt.DWORD), wt.LPWSTR,
    ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD)]
advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
advapi32.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
advapi32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
advapi32.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wt.DWORD]
advapi32.GetSidSubAuthority.restype = ctypes.POINTER(wt.DWORD)
kernel32.LocalFree.argtypes = [ctypes.c_void_p]
version.GetFileVersionInfoSizeExW.argtypes = [wt.DWORD, wt.LPCWSTR, ctypes.POINTER(wt.DWORD)]
version.GetFileVersionInfoExW.argtypes = [wt.DWORD, wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p]
FILE_VER_GET_NEUTRAL = 0x002  # read the language-neutral resource, not the .mui one
version.VerQueryValueW.argtypes = [ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.UINT)]


# --- process queries ------------------------------------------------------


def open_process(pid: int) -> int | None:
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, pid)
    return h or None


def image_path(h: int) -> str | None:
    size = wt.DWORD(32768)
    buf = ctypes.create_unicode_buffer(size.value)
    if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
        return buf.value
    return None


def command_line(h: int) -> str | None:
    """ProcessCommandLineInformation (Windows 8.1+). Fails once the process exits."""
    needed = wt.ULONG(0)
    ntdll.NtQueryInformationProcess(h, ProcessCommandLineInformation, None, 0, ctypes.byref(needed))
    if not needed.value:
        return None
    buf = ctypes.create_string_buffer(needed.value)
    status = ntdll.NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, needed, ctypes.byref(needed))
    if status < 0:
        return None
    us = UNICODE_STRING.from_buffer(buf)
    if not us.Buffer:
        return None
    return ctypes.wstring_at(us.Buffer, us.Length // 2)


def parent_pid(h: int) -> int | None:
    pbi = PROCESS_BASIC_INFORMATION()
    status = ntdll.NtQueryInformationProcess(
        h, ProcessBasicInformation, ctypes.byref(pbi), ctypes.sizeof(pbi), None)
    return int(pbi.InheritedFromUniqueProcessId) if status >= 0 else None


def creation_time(h: int) -> int | None:
    """FILETIME ticks (100 ns since 1601) of process creation."""
    times = [FILETIME() for _ in range(4)]
    if kernel32.GetProcessTimes(h, *[ctypes.byref(t) for t in times]):
        return times[0].to_int()
    return None


def exit_code(h: int) -> int | None:
    code = wt.DWORD()
    return code.value if kernel32.GetExitCodeProcess(h, ctypes.byref(code)) else None


INTEGRITY_NAMES = {0x0000: "Untrusted", 0x1000: "Low", 0x2000: "Medium", 0x2100: "Medium",
                   0x3000: "High", 0x4000: "System", 0x5000: "Protected"}


def _token_info(token: int, cls: int) -> ctypes.Array | None:
    needed = wt.DWORD()
    advapi32.GetTokenInformation(token, cls, None, 0, ctypes.byref(needed))
    if not needed.value:
        return None
    buf = ctypes.create_string_buffer(needed.value)
    if not advapi32.GetTokenInformation(token, cls, buf, needed, ctypes.byref(needed)):
        return None
    return buf


def token_user_and_integrity(h: int) -> tuple[str | None, str | None, str | None]:
    """(DOMAIN\\user, SID string, integrity level name) for a process handle."""
    token = wt.HANDLE()
    if not advapi32.OpenProcessToken(h, TOKEN_QUERY, ctypes.byref(token)):
        return None, None, None
    try:
        user = sid_str = integrity = None
        buf = _token_info(token, TokenUser)
        if buf is not None:
            sid = SID_AND_ATTRIBUTES.from_buffer(buf).Sid
            name = ctypes.create_unicode_buffer(256)
            dom = ctypes.create_unicode_buffer(256)
            n, d, use = wt.DWORD(256), wt.DWORD(256), wt.DWORD()
            if advapi32.LookupAccountSidW(None, sid, name, ctypes.byref(n), dom, ctypes.byref(d), ctypes.byref(use)):
                user = f"{dom.value}\\{name.value}"
            s = wt.LPWSTR()
            if advapi32.ConvertSidToStringSidW(sid, ctypes.byref(s)):
                sid_str = s.value
                kernel32.LocalFree(s)
        buf = _token_info(token, TokenIntegrityLevel)
        if buf is not None:
            sid = SID_AND_ATTRIBUTES.from_buffer(buf).Sid
            count = advapi32.GetSidSubAuthorityCount(sid)[0]
            rid = advapi32.GetSidSubAuthority(sid, count - 1)[0]
            integrity = INTEGRITY_NAMES.get(rid, hex(rid))
        return user, sid_str, integrity
    finally:
        kernel32.CloseHandle(token)


_version_cache: dict[str, dict] = {}

# The file has no version resource at all: a real, final answer, safe to cache.
NO_VERSION_RESOURCE = {1812, 1813}  # ERROR_RESOURCE_DATA_NOT_FOUND, ERROR_RESOURCE_TYPE_NOT_FOUND
# Failures that another attempt cannot fix: file or path gone, access denied, not a PE image.
PERMANENT_VERSION_ERRORS = {2, 3, 5, 193}
VERSION_RETRY_DELAYS = (0.02, 0.05, 0.1, 0.25)


class VersionInfoError(OSError):
    """Reading the version resource failed for a reason other than "there is none"."""


def _read_version_resource(path: str) -> dict | None:
    """The resource strings, ``None`` if the file has none; raises VersionInfoError otherwise."""
    size = version.GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, path, None)
    if not size:
        err = ctypes.get_last_error()
        if err in NO_VERSION_RESOURCE:
            return None
        raise VersionInfoError(err, f"GetFileVersionInfoSizeExW failed for {path}")
    buf = ctypes.create_string_buffer(size)
    if not version.GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL, path, 0, size, buf):
        raise VersionInfoError(ctypes.get_last_error(), f"GetFileVersionInfoExW failed for {path}")
    out: dict = {}
    ptr, length = ctypes.c_void_p(), wt.UINT()
    langs = []
    if version.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(ptr), ctypes.byref(length)):
        arr = (wt.WORD * (length.value // 2)).from_address(ptr.value)
        langs = [(arr[i], arr[i + 1]) for i in range(0, len(arr), 2)]
    langs += [(0x0409, 0x04B0), (0x0409, 0x04E4)]
    fields = {"OriginalFileName": "OriginalFilename", "Description": "FileDescription",
              "Product": "ProductName", "Company": "CompanyName", "FileVersion": "FileVersion"}
    for key, res in fields.items():
        for lang, cp in langs:
            q = f"\\StringFileInfo\\{lang:04x}{cp:04x}\\{res}"
            if version.VerQueryValueW(buf, q, ctypes.byref(ptr), ctypes.byref(length)) and length.value:
                out[key] = ctypes.wstring_at(ptr.value, length.value).rstrip("\x00")
                break
    return out


def version_info(path: str) -> dict:
    """OriginalFileName, Description, Product, Company, FileVersion from the PE resource.

    The resource is read from the file on disk, so a process that has already
    exited does not matter. Under memory pressure the read itself can fail;
    that is retried, and a failure is never cached (an earlier version cached
    the empty result, so one transient failure blanked every later lookup of
    the same binary). Raises VersionInfoError when every attempt fails.
    """
    if path in _version_cache:
        return _version_cache[path]
    last: VersionInfoError | None = None
    for delay in (0.0, *VERSION_RETRY_DELAYS):
        if delay:
            time.sleep(delay)
        try:
            out = _read_version_resource(path)
        except VersionInfoError as exc:
            last = exc
            if exc.errno in PERMANENT_VERSION_ERRORS:
                break
            continue
        _version_cache[path] = out or {}
        return _version_cache[path]
    raise last  # type: ignore[misc]


kernel32.GetCommandLineW.restype = wt.LPCWSTR


def current_process_info() -> dict:
    """Image and command line of this Python process (the parent of every simulation)."""
    return {"pid": os.getpid(), "image": sys.executable, "cmdline": kernel32.GetCommandLineW()}
