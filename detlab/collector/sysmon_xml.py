"""Ingest real Sysmon events exported as XML (``wevtutil qe ... /f:xml``).

For machines that do run Sysmon, this turns its events into the same Record
shape the job tracer produces, so the rules and scoring work unchanged.
"""

from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Iterator

from ..events import SYSMON_CATEGORIES, Record
from ..sigma import LogSource

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def _category(event_id: int, data: dict) -> str | None:
    if event_id == 12:
        return "registry_delete" if "Delete" in (data.get("EventType") or "") else "registry_add"
    if event_id == 14:
        return "registry_rename"
    return SYSMON_CATEGORIES.get(event_id)


def parse_events(xml_text: str) -> Iterator[Record]:
    """Parse one or many <Event> elements. wevtutil prints them without a root."""
    text = xml_text.strip()
    if text.startswith("<?xml"):
        text = text.split("?>", 1)[1]
    root = ET.fromstring(f"<Events>{text}</Events>" if not text.startswith("<Events") else text)
    for ev in root.iter(f"{NS}Event"):
        system = ev.find(f"{NS}System")
        if system is None:
            continue
        eid_el = system.find(f"{NS}EventID")
        if eid_el is None or not (eid_el.text or "").strip().isdigit():
            continue
        event_id = int(eid_el.text.strip())
        data = {"EventID": event_id}
        ed = ev.find(f"{NS}EventData")
        if ed is not None:
            for d in ed.findall(f"{NS}Data"):
                name = d.get("Name")
                if name:
                    data[name] = d.text if d.text is not None else ""
        category = _category(event_id, data)
        if category is None:
            continue
        computer = system.find(f"{NS}Computer")
        meta = {"source": "sysmon", "computer": computer.text if computer is not None else None}
        yield Record(LogSource("windows", category, "sysmon"), data, None, meta)


def query_live(max_events: int = 5000, since_ms: int | None = None) -> str:
    """Read recent Sysmon events with wevtutil (needs Sysmon installed; reading
    the channel normally needs admin or Event Log Readers membership)."""
    cmd = ["wevtutil", "qe", SYSMON_CHANNEL, "/f:xml", "/rd:true", f"/c:{max_events}"]
    if since_ms:
        cmd.append(f"/q:*[System[TimeCreated[timediff(@SystemTime) <= {since_ms}]]]")
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
