"""Strip machine identity from a dataset before it is shared.

Replaces the user name, computer and domain names, the user's SID, and the
profile path with fixed placeholders. Applied to every string field in an
event, so command lines and registry paths are covered too.
"""

from __future__ import annotations

import getpass
import os
import re
from dataclasses import dataclass

from .events import Record

PLACEHOLDER_USER = "analyst"
PLACEHOLDER_HOST = "DETLAB-HOST"
PLACEHOLDER_SID = "S-1-5-21-0000000000-0000000000-0000000000-1001"


@dataclass
class Redactor:
    user: str
    host: str
    domain: str | None = None
    sid: str | None = None
    profile: str | None = None

    @classmethod
    def for_this_machine(cls, sid: str | None = None) -> Redactor:
        return cls(
            user=getpass.getuser(),
            host=os.environ.get("COMPUTERNAME", ""),
            domain=os.environ.get("USERDOMAIN"),
            sid=sid,
            profile=os.environ.get("USERPROFILE"),
        )

    def _patterns(self) -> list[tuple[re.Pattern, str]]:
        pats = []
        if self.sid:
            pats.append((re.compile(re.escape(self.sid), re.I), PLACEHOLDER_SID))
        if self.profile:
            pats.append((re.compile(re.escape(self.profile), re.I), f"C:\\Users\\{PLACEHOLDER_USER}"))
        # Short 8.3 profile names (JDOE~1) show up in TEMP paths.
        if self.user:
            pats.append((re.compile(r"\\" + re.escape(self.user[:6]) + r"~\d", re.I), f"\\{PLACEHOLDER_USER}"))
        for name, repl in ((self.domain, PLACEHOLDER_HOST), (self.host, PLACEHOLDER_HOST), (self.user, PLACEHOLDER_USER)):
            if name and len(name) >= 3:
                pats.append((re.compile(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", re.I), repl))
        return pats

    def text(self, s: str) -> str:
        for pat, repl in self._patterns():
            s = pat.sub(lambda _m, r=repl: r, s)
        return s

    def record(self, r: Record) -> Record:
        pats = self._patterns()

        def clean(v):
            if isinstance(v, str):
                for pat, repl in pats:
                    v = pat.sub(lambda _m, r=repl: r, v)
            return v

        return Record(r.logsource, {k: clean(v) for k, v in r.event.items()}, r.label,
                      {k: clean(v) for k, v in r.meta.items()})
