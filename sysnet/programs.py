"""Remembers which programs have been online, and answers "what is this program?". No Qt.

Everything stays on this computer. The first day only learns; after that a program
that goes online for the first time is worth a word.
"""
from __future__ import annotations

import re
import shutil
import threading
import time
from pathlib import Path

import psutil

from . import block, forensics
from .conns import Flow, Snapshot, unit_name
from .probe import LINUX, run
from .store import _JsonFile, is_number, texts

LEARN = 86400            # seconds at the beginning without notifications
LIMIT = 1000


def pattern(exe: str) -> str:
    """The same for every version of a program: '/opt/x-1.2/x' and '/opt/x-1.3/x'"""
    return re.sub(r"\d+([._-]\d+)*", "#", exe.removesuffix(" (deleted)"))


class Programs(_JsonFile):
    def __init__(self, folder: Path, clock=time.time):
        super().__init__(Path(folder) / "programs.json", {})
        self._clock, self._dirty = clock, False
        if not isinstance(self.data.get("seen"), dict) or not isinstance(self.data.get("since"), (int, float)):
            self.data = {"since": clock(), "seen": {}}
        self.data["seen"] = {k: e for k, e in self.data["seen"].items() if isinstance(e, dict) and isinstance(e.get("name"), str)
                             and is_number(e.get("first")) and is_number(e.get("last", 0)) and is_number(e.get("port", 0))
                             and texts(e, "ip", "exe", "unit", "package") and all(isinstance(v, (str, int, float)) for v in e.values())}

    @property
    def learning(self) -> bool:
        return self._clock() - self.data["since"] < LEARN

    def add(self, snap: Snapshot | None) -> list[dict]:
        """Books the programs of one look and returns those never seen before."""
        fresh, now = [], self._clock()
        for f in (snap.flows + snap.beside if snap else []):
            if not f.app:
                continue
            key = f"{f.app[:15]}|{pattern(f.exe)}"
            entry = self.data["seen"].get(key)
            if not entry:                  # with and without root the same program is known differently
                same = [k for k in self.data["seen"] if k.split("|")[0] == f.app[:15]
                        and (not f.exe or k.endswith("|"))]
                if same:
                    entry = self.data["seen"].pop(same[0])
                    key = key if f.exe else same[0]
                else:
                    entry = {"name": f.app, "first": now, "ip": f.ip, "port": f.port}
                    fresh.append(entry)
                self.data["seen"][key] = entry
                self._dirty = True
            if f.exe:
                entry["exe"] = f.exe
            if f.unit:
                entry["unit"] = f.unit
            if now - entry.get("last", 0) > 60:
                entry["last"], self._dirty = now, True
        if len(self.data["seen"]) > LIMIT:
            for k in sorted(self.data["seen"], key=lambda k: self.data["seen"][k].get("last", 0))[:-LIMIT]:
                del self.data["seen"][k]
        return fresh

    def entries(self) -> list[dict]:
        """Newest first"""
        return sorted(self.data["seen"].values(), key=lambda e: -e["first"])

    def find_packages(self):
        """Slow, so not on the window's own thread"""
        waiting = [e for e in self.data["seen"].copy().values() if "package" not in e and e.get("exe")]
        found = forensics.owners_of({e["exe"] for e in waiting}) if LINUX and waiting else {}
        for e in waiting:
            if e["exe"] in found:
                e["package"], self._dirty = forensics.source_of(e["exe"], found), True

    def save_if(self, keep: bool):
        if keep and self._dirty:
            self._dirty = False
            self.save()

    def clear(self):
        self.data = {"since": self.data["since"], "seen": {}} if not self.learning else {"since": self._clock(), "seen": {}}
        self.save()


# ----------------------------------------------------------- one program in detail

def service_facts(unit: str) -> dict:
    """What systemd says about a service; everybody may ask that."""
    name = next((p for p in reversed(unit.split("/")) if p.endswith(".service")), "")
    if not name or not shutil.which("systemctl"):
        return {}
    cmd = ["systemctl"] + (["--user"] if "/user@" in unit else []) + \
        ["show", "-p", "Description,MainPID,ExecStart,FragmentPath", "--no-pager", "--", name]
    facts = dict(line.split("=", 1) for line in run(*cmd).splitlines() if "=" in line)
    path = re.search(r"path=(\S+)", facts.get("ExecStart", ""))
    return {"service": name, "description": facts.get("Description", "") if facts.get("Description") != name else "",
            "exe": path[1] if path else "", "pid": int(facts["MainPID"]) if facts.get("MainPID", "").isdigit() else 0}


def package_facts(exe: str) -> dict:
    """The installed package with its maker and its own one-line description"""
    if not exe.startswith("/"):
        return {}
    source = forensics.source_of(exe, forensics.owners_of({exe}))
    out = {"package": source}
    if source and source not in ("flatpak", "snap") and shutil.which("rpm"):
        text = run("rpm", "-q", "--qf", "%{VERSION}\\t%{VENDOR}\\t%{SUMMARY}\\n", source).split("\n")[0].split("\t")
        if len(text) == 3:
            out.update(version=text[0], maker=text[1] if text[1] != "(none)" else "", summary=text[2])
    elif source and shutil.which("dpkg-query"):
        text = run("dpkg-query", "-W", "-f", "${Version}\\t${Maintainer}\\t${binary:Summary}\\n", source).split("\n")[0].split("\t")
        if len(text) == 3:
            out.update(version=text[0], maker=re.sub(r"\s*<.*?>", "", text[1]), summary=text[2])
    return out


def identify(app: str, exe: str = "", unit: str = "", pid: int = 0, user: str = "") -> dict:
    """Everything that can be found out about a program, for a person who wonders what it is"""
    facts = {"app": app, "user": user, "unit": unit_name(unit), **service_facts(unit)}
    facts["exe"] = exe or facts.get("exe", "")
    try:
        p = psutil.Process(pid or facts.get("pid") or -1)
        with p.oneshot():
            facts["pid"], facts["started"] = p.pid, p.create_time()
            facts["user"] = user if user and not user.isdigit() else p.username()
            parent = p.parent()
            facts["parent"] = parent.name() if parent else ""
    except (psutil.Error, OSError, ValueError):
        pass
    if LINUX and facts["exe"]:
        facts.update(package_facts(facts["exe"].removesuffix(" (deleted)")))
        facts["deleted"], facts["other"] = facts["exe"].endswith(" (deleted)"), facts["exe"].endswith(block.OTHER)
    return facts


class Identifier:
    """Looks things up on a second thread and remembers the answers."""

    def __init__(self, work=identify):
        self._work, self._known, self._lock = work, {}, threading.Lock()

    def ask(self, flow: Flow) -> dict | None:
        """None while the answer is on its way"""
        key = (flow.app, flow.exe, flow.unit, flow.pid)
        with self._lock:
            if key in self._known:
                return self._known[key]
            self._known[key] = None
        threading.Thread(target=self._run, args=(key, flow.user), daemon=True).start()
        return None

    def _run(self, key, user):
        try:
            facts = self._work(*key, user)
        except Exception as e:                    # a lookup must never leave the window waiting
            facts = {"app": key[0], "exe": key[1], "error": str(e)}
        with self._lock:
            self._known[key] = facts
