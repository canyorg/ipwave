"""Rehearsal in the CI, on a real system: python tests/virus.py ENGINE

The harmless test file EICAR comes as a download, a user and a log entry appear, and a program that raised an alarm is
stopped. Everything goes through the real scanners and the real system. Not collected by pytest.
"""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from sysnet import engines, eventlog, ioc, respond, rules, scan, shield
from sysnet.probe import WIN

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    base = Path(tempfile.mkdtemp())
    downloads = base / "Downloads"
    downloads.mkdir()
    news = []
    s = shield.Shield(base / "data", str(downloads), tell=lambda k, r: k != "step" and news.append((k, r.get("name"), r.get("engine"), r.get("why"))))
    s.options.update(active=False, usb=False, trap=False)
    print("::notice::scanner", s.engine.name, "ready", s.engine.ready(), "signatures", round((time.time() - s.engine.signatures()) / 3600) if s.engine.signatures() else None, "hours old", "list", s.known.refresh(), len(s.known.names))
    assert len(s.known.names) > 1000
    if WIN:
        print("::notice::defender", s.engine.status())
    s.look()
    (downloads / "notes.txt").write_text("nothing special")
    (downloads / "test-virus.com").write_bytes(scan.EICAR.encode())
    began = time.time()
    while time.time() - began < 180 and not {"bad", "fine"} <= {k for k, *_ in news}:
        s.look()
        s.work()
        time.sleep(0.5)
        if not (downloads / "test-virus.com").exists() and not any(r["name"] == "test-virus.com" for r in s.cases.rows) and time.time() - began > 20:
            print("::notice::the system's own antivirus was quicker")
            break
    print("::notice::downloads", round(time.time() - began), "s", news, sorted(p.name for p in downloads.iterdir()))
    assert (downloads / "notes.txt").exists() and not (downloads / "test-virus.com").exists()
    if "ClamAV" in sys.argv:
        assert any(k == "bad" and "eicar" in str(e).lower() for k, _, e, _ in news), news      # found by the scanner itself, not only by us
    if s.vault.listed():
        e = s.vault.listed()[0]
        assert scan.EICAR.encode() not in s.vault.file(e["id"]).read_bytes()
        s.vault.delete(e["id"])

    r = rules.Rules(base / "data")
    r.put({"source": "log", "name": "log", "text": "*sysnet-rule-proof*"})
    r.put({"source": "command", "name": "command", "text": "*sysnet-command-proof*", "act": "stop"})
    f = rules.Follower(base / "data", r)
    f.look()
    if WIN:
        subprocess.run(["net", "user", "sysnetproof", "Xy7!kdk29dkQ", "/add"], check=True)
        subprocess.run(["net", "localgroup", "Administrators", "sysnetproof", "/add"], check=True)
        subprocess.run(["eventcreate", "/T", "INFORMATION", "/ID", "100", "/L", "APPLICATION", "/SO", "SysNetProof", "/D", "sysnet-rule-proof"], check=True)
    else:
        subprocess.run(["sudo", "useradd", "-G", "sudo", "sysnetproof"], check=True)
        subprocess.run(["logger", "-t", "proof", "sysnet-rule-proof"], check=True)
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(90)", "sysnet-command-proof"])
    time.sleep(2)
    f._due.clear()
    me, os.getpid = os.getpid, lambda: 1                                      # else its own children are left out
    try:
        found = f.look()
    finally:
        os.getpid = me
    print("::notice::rules", [(x.who, x.what[:80]) for x in found])
    kinds = {x.values["source"] for x in found}
    assert {"user", "admin", "log", "command"} <= kinds, kinds
    hit = next(x for x in found if x.values["source"] == "command")
    done = respond.intervene(hit, s)
    print("::notice::intervention", done, p.wait(10))
    assert done == [("stop", "")] and isinstance(hit, ioc.Sign)
    for name in eventlog.PARTS:
        print("::notice::log", name, len(eventlog.part(name, 86400, most=300)))
    job = s.start_scan("paths", [str(base)])
    began = time.time()
    job.run()
    print("::notice::scan", round(time.time() - began), "s", job.looked, job.total, job.worked, job.found)
    assert job.worked or engines.local().name != "ClamAV"
