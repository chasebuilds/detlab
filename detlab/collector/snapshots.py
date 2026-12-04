"""Before/after snapshots of the lab folder and a few HKCU keys.

A diff becomes Sysmon-shaped FileCreate (11), FileCreateStreamHash (15),
RegistryValueSet (13) and registry delete (12) events. Snapshots cannot say which process made a change,
so these events carry ``Image: null`` and ``detlab_attribution: snapshot``
rather than a guessed process.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

# Keys watched during a run. Paths are relative to HKEY_CURRENT_USER.
WATCHED_KEYS = (
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\detlab",
)

REG_TYPE_NAMES = {1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD", 7: "REG_MULTI_SZ", 11: "REG_QWORD"}


@dataclass(frozen=True)
class FileState:
    size: int
    mtime_ns: int


def snapshot_files(root: str | Path) -> dict[str, FileState]:
    out = {}
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            p = os.path.join(dirpath, name)
            try:
                st = os.stat(p)
            except OSError:
                continue
            out[p] = FileState(st.st_size, st.st_mtime_ns)
    return out


def diff_files(before: dict[str, FileState], after: dict[str, FileState]) -> list[dict]:
    """FileCreate events for new files and files rewritten during the run."""
    events = []
    for path, state in sorted(after.items()):
        old = before.get(path)
        if old is None or old != state:
            events.append({
                "EventID": 11,
                "TargetFilename": path,
                "Image": None,
                "detlab_attribution": "snapshot",
                "detlab_change": "created" if old is None else "modified",
            })
    return events


def list_streams(path: str) -> dict[str, int]:
    """Named NTFS data streams of one file: {"name": size}. The unnamed main stream is left out."""
    if sys.platform != "win32":
        return {}
    import ctypes
    from ctypes import wintypes

    class WIN32_FIND_STREAM_DATA(ctypes.Structure):
        _fields_ = [("StreamSize", ctypes.c_longlong), ("cStreamName", ctypes.c_wchar * (260 + 36))]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.FindFirstStreamW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k32.FindFirstStreamW.restype = wintypes.HANDLE
    k32.FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    k32.FindNextStreamW.restype = wintypes.BOOL
    k32.FindClose.argtypes = [wintypes.HANDLE]

    data = WIN32_FIND_STREAM_DATA()
    h = k32.FindFirstStreamW(path, 0, ctypes.byref(data), 0)  # 0 = FindStreamInfoStandard
    if h in (None, wintypes.HANDLE(-1).value):
        return {}
    out = {}
    try:
        while True:
            name = data.cStreamName  # ":name:$DATA", or "::$DATA" for the main stream
            if name != "::$DATA":
                out[name.rsplit(":", 1)[0].lstrip(":")] = data.StreamSize
            if not k32.FindNextStreamW(h, ctypes.byref(data)):
                break
    finally:
        k32.FindClose(h)
    return out


def snapshot_streams(root: str | Path) -> dict[str, int]:
    """Every named stream under ``root`` as {"path:stream": size}."""
    out = {}
    for path in snapshot_files(root):
        for name, size in list_streams(path).items():
            out[f"{path}:{name}"] = size
    return out


def diff_streams(before: dict[str, int], after: dict[str, int]) -> list[dict]:
    """FileCreateStreamHash (15) events for named streams created or rewritten during the run."""
    return [
        {
            "EventID": 15,
            "TargetFilename": target,
            "Image": None,
            "detlab_attribution": "snapshot",
            "detlab_change": "created" if target not in before else "modified",
            "detlab_stream_size": size,
        }
        for target, size in sorted(after.items())
        if before.get(target) != size
    ]


def snapshot_registry(keys: tuple[str, ...] = WATCHED_KEYS) -> dict[tuple[str, str], tuple[int, object]]:
    out: dict[tuple[str, str], tuple[int, object]] = {}
    if winreg is None:
        return out
    for key in keys:
        _walk_key(key, out, depth=0)
    return out


def _walk_key(key: str, out: dict, depth: int) -> None:
    """Values of ``key`` and (for the lab's own key) its subkeys."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as h:
            i = 0
            while True:
                try:
                    name, value, vtype = winreg.EnumValue(h, i)
                except OSError:
                    break
                out[(key, name)] = (vtype, value)
                i += 1
            if not key.startswith("Software\\detlab") or depth > 4:
                return
            subs, j = [], 0
            while True:
                try:
                    subs.append(winreg.EnumKey(h, j))
                except OSError:
                    break
                j += 1
    except FileNotFoundError:
        return
    for sub in subs:
        _walk_key(f"{key}\\{sub}", out, depth + 1)


def _details(vtype: int, value: object) -> str:
    if vtype == 4:
        return f"DWORD (0x{int(value):08x})"
    if vtype == 11:
        return f"QWORD (0x{int(value):016x})"
    if isinstance(value, bytes):
        return "Binary Data"
    if isinstance(value, list):
        return " ".join(value)
    return str(value)


def diff_registry(before: dict, after: dict, user_sid: str | None) -> list[dict]:
    """Sysmon writes HKCU as HKU\\<SID>; keep that shape so public rules match."""
    hive = f"HKU\\{user_sid}" if user_sid else "HKCU"
    events = []
    for (key, name), (vtype, value) in sorted(after.items()):
        if before.get((key, name)) != (vtype, value):
            events.append({
                "EventID": 13,
                "EventType": "SetValue",
                "TargetObject": f"{hive}\\{key}\\{name}",
                "Details": _details(vtype, value),
                "Image": None,
                "detlab_attribution": "snapshot",
                "detlab_regtype": REG_TYPE_NAMES.get(vtype, str(vtype)),
            })
    for (key, name) in sorted(set(before) - set(after)):
        events.append({
            "EventID": 12,
            "EventType": "DeleteValue",
            "TargetObject": f"{hive}\\{key}\\{name}",
            "Image": None,
            "detlab_attribution": "snapshot",
        })
    return events
