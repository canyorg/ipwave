"""A harmless rehearsal of a break-in on a real system, for CI: python tests/attack.py SECONDS EXPECTED_KIND...
Watches while something else plays the intruder, and fails if one of the expected signs was not noticed."""
import json
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sysnet import conns, ioc, risk

sys.stdout.reconfigure(encoding="utf-8")          # Windows would stumble over the arrows
folder = Path(tempfile.mkdtemp())
lists = risk.Lists(folder)
lists.refresh(wait=True)
w, c = ioc.Watchman(folder, lists=lists), conns.Connections()
w.look()
Path("watching").touch()
found, slow, end, turn = {}, 0.0, time.monotonic() + float(sys.argv[1]), 0
while time.monotonic() < end:
    time.sleep(0.5)
    if turn % 4 == 0:
        w.snapshot = c.sample()
    turn += 1
    if turn % 6 == 0:                       # does not wait for its turn
        w._due.clear()
    began = time.perf_counter()
    for s in w.look():
        found.setdefault(s.kind, []).append([s.level, s.who, s.what[:90], s.more[:90], s.attack])
        w.alarms.add(s)
    slow = max(slow, time.perf_counter() - began)
print("::notice::service", w.sees_commands, "files", w.sees_files, "control servers", len(lists._c2), "slowest look", round(slow, 2), "s, alarms", len(w.alarms.rows))
for kind, some in found.items():
    print("::notice::" + kind, json.dumps(some[:3], ensure_ascii=False))
print("::notice::opened", [(e["app"], e["path"], e["count"], e["odd"]) for e in w.access.listed()][:12])
missing = [k for k in sys.argv[2:] if k not in found]
if missing:
    print(f"::error::not noticed: {missing}")
    sys.exit(1)
assert lists._c2, "no list of control servers"
