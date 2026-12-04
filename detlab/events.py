"""Telemetry records: a Sysmon-shaped event plus its ground-truth label."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .sigma import LogSource

# Sysmon event IDs this lab emits or ingests, mapped to Sigma logsource categories.
SYSMON_CATEGORIES = {
    1: "process_creation",
    3: "network_connection",
    5: "process_termination",
    7: "image_load",
    11: "file_event",
    13: "registry_set",
    15: "create_stream_hash",
    22: "dns_query",
}


@dataclass
class Label:
    """Which simulation produced an event. ``kind`` is attack, benign or noise."""

    run_id: str
    sim_id: str
    variant: str
    technique: str
    kind: str


@dataclass
class Record:
    logsource: LogSource
    event: dict
    label: Label | None = None
    meta: dict = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(
            {
                "logsource": asdict(self.logsource),
                "event": self.event,
                "label": asdict(self.label) if self.label else None,
                "meta": self.meta,
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, line: str) -> Record:
        d = json.loads(line)
        return cls(
            logsource=LogSource(**d["logsource"]),
            event=d["event"],
            label=Label(**d["label"]) if d.get("label") else None,
            meta=d.get("meta") or {},
        )


def write_jsonl(path: str | Path, records: Iterable[Record]) -> int:
    n = 0
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for r in records:
            fh.write(r.to_json() + "\n")
            n += 1
    return n


def read_jsonl(path: str | Path) -> Iterator[Record]:
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield Record.from_json(line)
