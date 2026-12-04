"""Measure the job tracer's capture rate on short-lived processes.

Starts ROUNDS cmd.exe roots, each spawning CHILDREN copies of a fast utility
back to back, and counts how many children were captured with a full command
line. Prints one JSON line so the README number can be reproduced.

    py -3.14 scripts/measure_capture.py [rounds] [children]
"""

import json
import platform
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from detlab.collector.jobtrace import JobTracer  # noqa: E402

# The last entry launches children without waiting, so they overlap (a burst).
# It uses hostname, not whoami: on the dev machine Microsoft Defender blocked a
# 30-way "start /b whoami" burst command line before it ran
# (Trojan:Win32/Commando.C!ml), which stops the measurement rather than testing it.
TOOLS = ("whoami.exe", "hostname.exe", "cmd.exe /c ver", 'start "" /b hostname.exe')


def main() -> None:
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    children = int(sys.argv[2]) if len(sys.argv) > 2 else 30
    tracer = JobTracer(120)
    result = {}
    for tool in TOOLS:
        seen = full = 0
        errors = []
        t0 = time.perf_counter()
        exe = tool.split()[-1].lower() if tool.startswith("start") else tool.split()[0].lower()
        for _ in range(rounds):
            try:
                r = tracer.run("cmd.exe /c " + " & ".join([tool] * children))
            except OSError as exc:  # recorded, not hidden: see README "Limits"
                errors.append(str(exc).split(" failed: ")[-1])
                continue
            kids = [p for p in r.processes if p.pid != r.root_pid and p.image and p.image.lower().endswith(exe)]
            # A process we never opened has no image; count those as misses too.
            kids += [p for p in r.processes if p.image is None]
            seen += len(kids)
            full += sum(1 for p in kids if not p.partial)
        ran = rounds - len(errors)
        result[tool] = {"rounds_ran": ran, "expected": ran * children, "seen": seen, "full": full,
                        "launch_errors": errors, "seconds": round(time.perf_counter() - t0, 1)}
    print(json.dumps({"os": platform.platform(), "rounds": rounds, "children": children, "results": result}))


if __name__ == "__main__":
    main()
