"""Keeps an eye on what starts by itself, on USB, camera, microphone and logins, and writes down what happens. No Qt.

The first look only learns; after that, what was not there before is worth a word. Everything stays on this computer.
"""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from . import block, eyes, forensics, logins, persist, usb
from .probe import LINUX, WIN
from .store import _JsonFile, is_number, texts

LIMIT, KEEP = 5000, 400 * 86400
LOOK_BACK = 30 * 86400             # logins are read this far back at the first look


class Events(_JsonFile):
    """[{"at", "kind": "start|usb|camera|mic|login", "what", "name", "more", "new", "end"}], oldest first"""

    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "events.json", [])

    def fits(self, _, e):
        return is_number(e.get("at")) and is_number(e.get("end") or 0) and texts(e, "kind", "what", "name", "more") and \
            all(isinstance(e.get(k), str) for k in ("kind", "what", "name"))


class Known(_JsonFile):
    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "known.json", {})
        d = self.data
        for name in ("start", "usb"):
            part = d.get(name)
            d[name] = {k: e for k, e in part.items() if isinstance(e, dict) and texts(e, "kind", "name", "does", "file", "mark", "package", "id", "serial")
                       and is_number(e.get("first") or 0) and is_number(e.get("new") or 0) and is_number(e.get("last") or 0)
                       and isinstance(e.get("name"), str)} if isinstance(part, dict) else None
        for name in ("seers", "hosts"):
            d[name] = [x for x in d[name] if isinstance(x, str)] if isinstance(d.get(name), list) else []
        for name in ("logins", "suid"):
            d[name] = d[name] if is_number(d.get(name)) else 0


def ours(e: dict, command: str = "") -> bool:
    """SysNet's own services and its own start with the login, and only if they do exactly what SysNet wrote"""
    path = Path(e.get("file", ""))
    if path.name.startswith("sysnet-") and path.suffix in (".service", ".timer"):
        return persist.read(path) in (block.SERVICE, block.TIMER, block.VIEW_SERVICE, block.POWER_SERVICE)
    return bool(command) and e.get("does") == persist.words(command) and not persist.odd(e) and \
        ((e.get("kind") == "autostart" and path.name == "sysnet.desktop") or (e.get("kind") == "run" and e.get("name") == "SysNet"))


class Watch:
    def __init__(self, folder: Path, clock=time.time):
        self.events, self.known, self._clock = Events(folder), Known(folder), clock
        self.lock = threading.RLock()
        self._eyes, self._told, self.keep, self._dirty, self.command = eyes.Eyes(), 0.0, True, False, ""
        self.using: set[tuple[str, str]] = set()
        for e in self.events.data:                       # was running when SysNet ended
            if e["kind"] in ("camera", "mic") and not e.get("end"):
                e["end"] = e["at"]

    # -- store

    def _write(self, kind, what, name, more="", **rest) -> dict:
        e = {"at": round(rest.pop("at", self._clock()), 1), "kind": kind, "what": what, "name": name, "more": more, **rest}
        self.events.data.append(e)
        self._dirty = True
        return e

    def save(self):
        with self.lock:
            if not self._dirty or not self.keep:
                return
            self._dirty = False
            first = self._clock() - KEEP
            self.events.data = [e for e in self.events.data if e["at"] > first][-LIMIT:]
            self.events.save()
            self.known.save()

    def listed(self, *kinds: str) -> list[dict]:
        with self.lock:
            return sorted((dict(e) for e in reversed(self.events.data) if e["kind"] in kinds), key=lambda e: -e["at"])

    def clear(self, *kinds: str):
        """Forgets what happened, but not what is known; otherwise everything would be new again."""
        with self.lock:
            self.events.data = [e for e in self.events.data if e["kind"] not in kinds]
            self._dirty = True
            self.events.save()

    # -- what starts by itself

    def look_at_starts(self, deep=False) -> list[dict]:
        """Returns the new and changed entries worth telling"""
        found = persist.look()
        part = self.known.data["start"] if self.known.data["start"] is not None else {}
        if deep:
            found |= persist.suid() if LINUX else {}
        else:                                            # the slow part was not looked at
            found |= {k: e for k, e in part.items() if e["kind"] == "suid"}
        return self.take_starts(found, deep)

    def take_starts(self, found: dict[str, dict], deep=False) -> list[dict]:
        now, before = self._clock(), self.known.data["start"]
        learned_suid = bool(self.known.data["suid"])
        with self.lock:
            old = before or {}
            fresh, changed, gone = persist.compare(old, found)
            paths = {os.path.realpath(e["file"]) for e in fresh + changed if LINUX and str(e.get("file", "")).startswith(("/etc/", "/usr/", "/opt/"))}
        packages, altered = {}, set()
        if before is not None:
            for path in sorted(paths):                   # asks the package manager, so without the lock
                packages |= forensics.owners_of({path})
                kinds = {e["kind"] for e in fresh + changed if os.path.realpath(e["file"]) == path}
                if packages.get(path) and not all(persist.untouched(path, k) for k in kinds):
                    altered.add(path)
        out = []
        with self.lock:
            for e, what in [(e, "new") for e in fresh] + [(e, "changed") for e in changed]:
                key = e.pop("key")
                last = old.get(key, {})
                if what == "changed" and e["kind"] == "shell":
                    e["does"] = persist.added_lines(e, last, persist.read(Path(e["file"])))
                e["first"] = last.get("first", now)
                e["package"] = packages.get(os.path.realpath(e["file"]), last.get("package", "")) if e.get("file") else ""
                learning = before is None or (e["kind"] == "suid" and not learned_suid)
                if not learning:
                    known = e["package"] and os.path.realpath(e["file"]) not in altered
                    e["new"] = 0 if known or ours(e, self.command) else now
                    self._write("start", what, e["name"], e["does"] or e["file"], new=bool(e["new"]), sort=e["kind"])
                    if e["new"]:
                        out.append(dict(e, what=what))
                found[key] = e
            for key in gone:
                if before is not None:
                    self._write("start", "gone", old[key]["name"], old[key].get("does") or old[key].get("file", ""), new=False, sort=old[key]["kind"])
            for key, e in found.items():
                if key in old and "first" not in e:
                    found[key] = {**e, **{k: old[key][k] for k in ("first", "new", "package") if k in old[key]}}
                else:
                    e.setdefault("first", now)
            if found != old or before is None:
                self._dirty = True
            self.known.data["start"] = found
            if deep:
                self.known.data["suid"] = now
        return out

    def starts(self) -> list[tuple[str, dict]]:
        """New ones first, then the odd ones"""
        with self.lock:
            items = [(k, dict(e)) for k, e in (self.known.data["start"] or {}).items()]
        return sorted(items, key=lambda x: (-(x[1].get("new") or 0), not persist.odd(x[1]), x[1]["kind"], x[1]["name"].lower()))

    def accept(self, keys):
        """The user knows them"""
        with self.lock:
            for k in keys:
                if k in (self.known.data["start"] or {}):
                    self.known.data["start"][k]["new"] = 0
            self._dirty = True

    # -- USB

    def look_at_usb(self) -> list[dict]:
        return self.take_usb(usb.devices())

    def take_usb(self, found: dict[str, dict]) -> list[dict]:
        now, out = self._clock(), []
        with self.lock:
            learning, known = self.known.data["usb"] is None, self.known.data["usb"] or {}
            last = getattr(self, "_plugged", None)
            for key, d in found.items():
                fresh = key not in known
                if fresh:
                    known[key] = {"name": d["name"], "id": d["id"], "serial": d["serial"], "first": now}
                if last is not None and key not in last or (fresh and not learning):
                    self._write("usb", "in", d["name"], ", ".join(d["kinds"]), new=fresh, id=d["id"])
                    if fresh and not learning:
                        out.append(d)
                known[key]["last"] = now
            for key in (last or {}).keys() - found.keys():
                self._write("usb", "out", last[key]["name"], "", new=False, id=last[key]["id"])
            self._plugged, self.known.data["usb"] = dict(found), known
            self._dirty |= learning
        return out

    def plugged(self) -> dict[str, dict]:
        return dict(getattr(self, "_plugged", None) or {})

    # -- camera and microphone

    def look_at_eyes(self) -> list[tuple[str, str]]:
        return self.take_eyes(self._eyes.look())

    def take_eyes(self, found: set[tuple[str, str]]) -> list[tuple[str, str]]:
        """Returns programs that use one of them for the first time"""
        now, out = self._clock(), []
        with self.lock:
            for kind, name in sorted(found - self.using):
                fresh = f"{kind}|{name}" not in self.known.data["seers"]
                if fresh:
                    self.known.data["seers"] = [*self.known.data["seers"], f"{kind}|{name}"][-500:]
                    out.append((kind, name))
                self._write(kind, "used", name, new=fresh)
            for kind, name in self.using - found:
                e = next((e for e in reversed(self.events.data) if e["kind"] == kind and e["name"] == name and not e.get("end")), None)
                if e:
                    e["end"], self._dirty = round(now, 1), True
            self.using = set(found)
        return out

    # -- logins

    def look_at_logins(self) -> dict | None:
        """{"wrong": [Login]} or {"entered": Login} when it is worth a message"""
        if not logins.supported() or not logins.allowed():
            return None
        return self.take_logins(logins.read(self.known.data["logins"] or self._clock() - LOOK_BACK))

    def take_logins(self, found: list[logins.Login]) -> dict | None:
        now = self._clock()
        with self.lock:
            last, out = self.known.data["logins"], None
            found = sorted((x for x in found if x.time > last), key=lambda x: x.time)
            for x in found:
                fresh = x.ok and x.address not in self.known.data["hosts"]
                if fresh:
                    self.known.data["hosts"] = [*self.known.data["hosts"], x.address][-500:]
                    out = {"entered": x} if last else out
                self._write("login", "ok" if x.ok else "wrong", x.user, x.address, new=fresh and bool(last), at=x.time, way=x.way)
            self.known.data["logins"] = max([last or now - 1, *(x.time for x in found)])
            self._dirty |= bool(found) or not last
            if last and found and now - self._told > 1800:
                recent = [logins.Login(e["at"], False, e.get("way", ""), e["name"], e.get("more", "")) for e in self.events.data
                          if e["kind"] == "login" and e["what"] == "wrong" and e["at"] > now - 1200]
                if heap := logins.burst(recent):
                    self._told, out = now, out or {"wrong": heap}
        return out


SUPPORTED = LINUX or WIN
