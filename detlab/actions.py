"""Prepare and cleanup actions. They run in Python, outside the traced job, so
they never show up as telemetry. Every path must stay inside the lab folder and
every registry change inside HKCU keys the lab owns."""

from __future__ import annotations

import ctypes
import os
import shutil
import sys
from pathlib import Path

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

FILE_ATTRIBUTE_NORMAL = 0x80

# The only registry locations cleanup may touch.
ALLOWED_REG_VALUES = {
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "DetlabCanary"),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "DetlabCanary"),
}
ALLOWED_REG_KEY_PREFIX = "Software\\detlab"


class UnsafeAction(ValueError):
    pass


def _inside(path: str, lab: str) -> Path:
    p = Path(path).resolve()
    root = Path(lab).resolve()
    if root != p and root not in p.parents:
        raise UnsafeAction(f"{path} is outside the lab folder {lab}")
    return p


def run_action(action: dict, lab: str) -> None:
    (name, arg), = action.items()
    if name == "write_file":
        p = _inside(arg["path"], lab)
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists():
            _delete(p)
        p.write_text(arg["text"], encoding="utf-8")
    elif name == "copy":
        dst = _inside(arg["dst"], lab)
        shutil.copyfile(arg["src"], dst)
    elif name == "delete":
        p = _inside(arg, lab)
        if p.exists():
            _delete(p)
    elif name == "reg_delete_value":
        key, value = arg["key"], arg["value"]
        if (key, value) not in ALLOWED_REG_VALUES:
            raise UnsafeAction(f"refusing to delete HKCU\\{key}\\{value}")
        _reg_delete_value(key, value)
    elif name == "reg_delete_key":
        if not (arg == ALLOWED_REG_KEY_PREFIX or arg.startswith(ALLOWED_REG_KEY_PREFIX + "\\")):
            raise UnsafeAction(f"refusing to delete HKCU\\{arg}")
        _reg_delete_tree(arg)
    else:
        raise UnsafeAction(f"unknown action {name}")


def _delete(p: Path) -> None:
    if sys.platform == "win32":
        ctypes.windll.kernel32.SetFileAttributesW(str(p), FILE_ATTRIBUTE_NORMAL)
    if p.is_dir():
        shutil.rmtree(p)
    else:
        os.remove(p)


def _reg_delete_value(key: str, value: str) -> bool:
    """True if the value existed and is now gone."""
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as h:
            winreg.DeleteValue(h, value)
        return True
    except FileNotFoundError:
        return False


def _reg_delete_tree(key: str) -> bool:
    """True if the key existed and is now gone."""
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_ALL_ACCESS) as h:
            while True:
                try:
                    sub = winreg.EnumKey(h, 0)
                except OSError:
                    break
                _reg_delete_tree(f"{key}\\{sub}")
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
        return True
    except FileNotFoundError:
        return False


def cleanup_all(lab: str) -> list[str]:
    """Remove every artifact any simulation can leave. Safe to run any time.

    Returns only what was actually there, so an empty list means a clean machine.
    """
    done = []
    for key, value in sorted(ALLOWED_REG_VALUES):
        if _reg_delete_value(key, value):
            done.append(f"HKCU\\{key}\\{value}")
    if _reg_delete_tree(ALLOWED_REG_KEY_PREFIX):
        done.append(f"HKCU\\{ALLOWED_REG_KEY_PREFIX}")
    if os.path.isdir(lab):
        for p in Path(lab).iterdir():
            _delete(p)
            done.append(str(p))
    return done
