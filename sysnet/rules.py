"""Rules of the user: "raise the alarm when this happens", and what happens then. No Qt.

A rule looks at one kind of event. Its text may hold * for anything and | for "or"; upper and lower case are the same.
There are no regular expressions on purpose: a slip in one could make the panel hang.
"""
from __future__ import annotations

import ctypes
import os
import re
import secrets
import stat
import threading
import time
from collections import deque
from pathlib import Path

from . import block
from .ioc import DANGER, NOTE, WARN, Sign
from .probe import LINUX, WIN, clean
from .store import _JsonFile, is_number

# What a rule can look at; the first group is compared with the text, the second with a number, the third is a folder or file
WORDS = ("user", "admin", "login", "log", "command", "connection", "door", "file", "start", "usb", "program")
NUMBERS = ("cpu", "memory", "temperature", "disk")
PLACES = ("folder",)
SOURCES = (*WORDS, *NUMBERS, *PLACES)
TELL, STOP, LOCK, BLOCK = "tell", "stop", "lock", "block"                       # also: end the program, put its file into quarantine, block the address
ACTIONS = {"command": (TELL, STOP, LOCK), "program": (TELL, STOP, LOCK), "connection": (TELL, STOP, LOCK, BLOCK), "door": (TELL, STOP, LOCK), "file": (TELL, STOP), "login": (TELL, BLOCK), "log": (TELL, BLOCK)}
MOST, LONG = 200, 300
LOUD = 20                                                                       # alarms of one rule in an hour; after that it is only counted

TEMPLATES = (                                                                   # texts: r_t_<key>
    ("user", {"source": "user", "level": DANGER}),
    ("admin", {"source": "admin", "level": DANGER}),
    ("login3", {"source": "login", "count": 3, "minutes": 5, "level": WARN}),
    ("rdp", {"source": "log", "text": "sshd*Accepted*|*TerminalServices*logon succeeded*", "level": WARN}),
    ("firewall", {"source": "log", "text": "*Stopped*firewall*|*Stopped*ufw*|*firewall*disabled*|*DisableFirewall*", "level": DANGER}),
    ("service", {"source": "log", "text": "systemd*Failed with result*|Service Control Manager*terminated unexpectedly*", "level": NOTE}),
    ("password", {"source": "log", "text": "*password changed*|*attempt was made to reset*password*", "level": WARN}),
    ("newservice", {"source": "log", "text": "Service Control Manager*service was installed*", "level": WARN}),
    ("usb", {"source": "usb", "level": WARN}),
    ("tool", {"source": "command", "text": "nmap *|hydra *|sqlmap *|*mimikatz*", "level": WARN}),
    ("country", {"source": "connection", "text": "* RU|* CN|* KP|* IR", "level": WARN}),
    ("port", {"source": "door", "text": "", "level": WARN}),
    ("folder", {"source": "folder", "text": "", "level": WARN}),
    ("cpu", {"source": "cpu", "limit": 95, "minutes": 10, "level": WARN}),
    ("disk", {"source": "disk", "limit": 90, "level": WARN}),
)
FROM_START = ("user", "admin")


def matches(pattern: str, text: str) -> bool:
    """"" fits everything; without a * the words only have to be in it somewhere. Takes time in proportion to the text, whatever the pattern."""
    text = text.lower()
    for one in pattern.lower().split("|"):
        one = one.strip()
        if not one:
            if not pattern.strip(" |"):
                return True
            continue
        if "*" not in one:
            if one in text:
                return True
            continue
        parts, at = one.split("*"), 0
        if not text.startswith(parts[0]):
            continue
        at = len(parts[0])
        for part in parts[1:-1]:
            found = text.find(part, at)
            if found < 0:
                at = -1
                break
            at = found + len(part)
        if at >= 0 and len(text) - at >= len(parts[-1]) and text.endswith(parts[-1]):
            return True
    return False


def tidy(r: dict) -> dict | None:
    """A rule with every field checked, or None"""
    if not isinstance(r, dict) or r.get("source") not in SOURCES:
        return None

    def number(key, low, high, otherwise):
        x = r.get(key)
        return int(x) if is_number(x) and low <= x <= high else otherwise

    def words(key, most=LONG):
        return clean(r[key], most) if isinstance(r.get(key), str) else ""
    source = r["source"]
    return {"id": r["id"] if isinstance(r.get("id"), str) and re.fullmatch(r"[0-9a-f]{12}", r["id"]) else secrets.token_hex(6), "name": words("name", 80) or source, "on": r.get("on") is not False, "source": source,
            "text": words("text"), "not": words("not"), "count": number("count", 1, 1000, 1), "minutes": number("minutes", 1, 1440, 5), "limit": number("limit", 1, 120, 90), "level": r.get("level") if r.get("level") in (NOTE, WARN, DANGER) else WARN,
            "act": r["act"] if r.get("act") in ACTIONS.get(source, (TELL,)) else TELL, "hits": number("hits", 0, 10**9, 0), "last": r["last"] if is_number(r.get("last")) else 0}


class Rules(_JsonFile):
    def __init__(self, folder: Path, clock=time.time, name=lambda key: key):
        """name: the text for a template"""
        path = Path(folder) / "rules.json"
        fresh = not path.exists()
        super().__init__(path, [])
        self._clock, self._lock, self._times, self._loud, self._since = clock, threading.RLock(), {}, {}, {}
        self._dirty = False
        self.data = [t for r in self.data[:MOST] if (t := tidy(r))]
        if fresh:
            self.data = [tidy({**values, "name": name(key)}) for key, values in TEMPLATES if key in FROM_START]

    def listed(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.data]

    def put(self, r: dict) -> dict | None:
        """Adds a rule, or replaces the one with the same id"""
        r = tidy(r)
        if not r:
            return None
        with self._lock:
            old = next((i for i, x in enumerate(self.data) if x["id"] == r["id"]), None)
            if old is not None:
                self.data[old] = r
            elif len(self.data) < MOST:
                self.data.append(r)
            self._times.pop(r["id"], None)
            self.save()
        return r

    def remove(self, id: str):
        with self._lock:
            self.data = [r for r in self.data if r["id"] != id]
            self.save()

    def wants(self, *sources: str) -> bool:
        with self._lock:
            return any(r["on"] and r["source"] in sources for r in self.data)

    def feed(self, source: str, text: str, who="", pid=0, exe="", ip="", number: float | None = None) -> list[Sign]:
        """One event. Returns an alarm for each rule that it completes."""
        out, now = [], self._clock()
        with self._lock:
            for r in self.data:
                if not r["on"] or r["source"] != source:
                    continue
                if number is not None:
                    if number < r["limit"]:
                        self._since.pop(r["id"], None)
                        continue
                    began = self._since.setdefault(r["id"], now)
                    if source != "disk" and now - began < 60 * r["minutes"]:
                        continue
                elif not matches(r["text"], text[:2000]) or (r["not"] and matches(r["not"], text[:2000])):
                    continue
                elif r["count"] > 1:
                    times = self._times.setdefault(r["id"], deque(maxlen=r["count"]))
                    times.append(now)
                    if len(times) < r["count"] or now - times[0] > 60 * r["minutes"]:
                        continue
                    times.clear()
                r["hits"], r["last"], self._dirty = r["hits"] + 1, round(now), True
                loud = self._loud.setdefault(r["id"], deque(maxlen=LOUD))
                quiet = len(loud) == LOUD and now - loud[0] < 3600
                if not quiet:
                    loud.append(now)
                # the same event within five minutes is one alarm that counts on
                every = 6 * 3600 if number is not None else 300
                out.append(Sign("rule", NOTE if quiet else r["level"], r["name"], text, "", who, f"rule|{r['id']}|{text[:80]}|{int(now // every)}", values={"rule": r["id"], "source": source},
                                pid=pid, exe=exe, ip=ip, act=r["act"]))
        return out

    def save_if(self):
        with self._lock:
            if self._dirty:
                self._dirty = False
                self.save()


# ------------------------------------------------------------ users and groups

LEADERS = ("wheel", "sudo", "admin", "root", "docker", "libvirt", "shadow", "disk")       # who is in one of these can become root


def linux_accounts(passwd=Path("/etc/passwd"), group=Path("/etc/group")) -> tuple[dict, set]:
    """({name: number}, {"name → group"}); a second account with the number 0 is a second root"""
    users, leaders = {}, set()
    for line in passwd.read_text(encoding="utf-8", errors="replace").splitlines():
        f = line.split(":")
        if len(f) == 7:
            users[clean(f[0], 60)] = f[2]
            if f[2] == "0":
                leaders.add(f"{clean(f[0], 60)} → root")
    for line in group.read_text(encoding="utf-8", errors="replace").splitlines():
        f = line.split(":")
        if len(f) == 4 and f[0] in LEADERS:
            leaders |= {f"{clean(u, 60)} → {f[0]}" for u in f[3].split(",") if u}
    return users, leaders


def windows_accounts() -> tuple[dict, set]:
    net, adv, local = ctypes.WinDLL("netapi32", winmode=0x800), ctypes.WinDLL("advapi32", winmode=0x800), ctypes.WinDLL("kernel32", winmode=0x800)

    class Member(ctypes.Structure):
        _fields_ = [("sid", ctypes.c_void_p), ("use", ctypes.c_int), ("name", ctypes.c_wchar_p)]

    def rows(call, kind, *args):
        data, read, total = ctypes.POINTER(kind)(), ctypes.c_ulong(), ctypes.c_ulong()
        if call(None, *args, ctypes.byref(data), 0xFFFFFFFF, ctypes.byref(read), ctypes.byref(total), None):
            raise OSError("no answer")
        try:
            return [data[i] if kind is ctypes.c_wchar_p else data[i].name for i in range(read.value)]
        finally:
            net.NetApiBufferFree(data)
    users = {clean(n, 60): "" for n in rows(net.NetUserEnum, ctypes.c_wchar_p, 0, 0) if n}
    # the group of the administrators has another name in every language, but always this number
    sid, name, place, n, m, use = ctypes.c_void_p(), ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256), ctypes.c_ulong(256), ctypes.c_ulong(256), ctypes.c_int()
    leaders = set()
    if adv.ConvertStringSidToSidW("S-1-5-32-544", ctypes.byref(sid)):
        try:
            if adv.LookupAccountSidW(None, sid, name, ctypes.byref(n), place, ctypes.byref(m), ctypes.byref(use)):
                leaders = {f"{clean(x, 60)} → {name.value}" for x in rows(net.NetLocalGroupGetMembers, Member, ctypes.c_wchar_p(name.value), 1) if x}
        finally:
            local.LocalFree.argtypes = [ctypes.c_void_p]
            local.LocalFree(sid)
    return users, leaders


class Accounts:
    """New users and new administrators, also those that came while the panel was closed"""

    def __init__(self, folder: Path, read=None):
        self.file, self.read = _JsonFile(Path(folder) / "accounts.json", {}), read or (windows_accounts if WIN else linux_accounts)

    def look(self) -> list[tuple[str, str]]:
        try:
            users, leaders = self.read()
        except (OSError, ValueError, AttributeError):
            return []
        old = self.file.data
        known = (set(old["users"]), set(old["leaders"])) if all(isinstance(old.get(k), list) and all(isinstance(x, str) for x in old[k]) for k in ("users", "leaders")) else None
        now = (set(users), leaders)
        if known == now or not users:
            return []
        self.file.data = {"users": sorted(now[0]), "leaders": sorted(now[1])}
        self.file.save()
        return [] if known is None else [*(("user", f"{u} ({users[u]})" if users[u] else u) for u in sorted(now[0] - known[0])), *(("admin", x) for x in sorted(now[1] - known[1]))]


# ------------------------------------------------------------- watched folders

class Places:
    """Files below a folder that were changed, came or went. Only names, times and sizes are compared."""
    MOST = 5000

    def __init__(self):
        self.seen: dict[str, dict] = {}

    def state(self, place: str) -> dict:
        out = {}

        def add(path):
            try:
                s = os.lstat(path)
                out[path] = (s.st_size, s.st_mtime_ns, s.st_ino, stat.S_IMODE(s.st_mode))
            except OSError:
                pass
        if not os.path.isdir(place):
            add(place)
            return out
        for root, folders, files in os.walk(place):
            folders[:] = sorted(folders)[:500]
            for f in sorted(files):
                add(os.path.join(root, f))
                if len(out) >= self.MOST:
                    return out
        return out

    def look(self, places: list[str]) -> list[tuple[str, str, str]]:
        """[(place, what happened: new, gone, changed; file)]"""
        out = []
        self.seen = {p: s for p, s in self.seen.items() if p in places}
        for place in places:
            path = os.path.expanduser(place)
            if not os.path.isabs(path):
                continue
            now, old = self.state(path), self.seen.get(place)
            self.seen[place] = now
            if old is None:
                continue
            out += [(place, "new" if p not in old else "changed", p) for p in now if old.get(p) != now[p]][:50]
            out += [(place, "gone", p) for p in old if p not in now][:50]
        return out


# --------------------------------------------------------------- the follower

class Follower:
    """Brings the events that nobody else looks at: accounts, folders, the log and full disks. Called from the watch's thread."""

    def __init__(self, folder: Path, rules: Rules, clock=time.time):
        self.rules, self._clock = rules, clock
        self.accounts, self.places = Accounts(folder), Places()
        self._due: dict[str, float] = {}
        self._began = self._log = clock()
        self._read: deque = deque(maxlen=4000)                  # entries of the log that were compared already
        self._doors: set | None = None
        self._flows: dict[tuple, float] = {}
        self._pids: set[int] | None = None

    def due(self, name: str, every: float) -> bool:
        now = time.monotonic()
        if now < self._due.get(name, 0):
            return False
        self._due[name] = now + every
        return True

    def look(self) -> list[Sign]:
        out, r = [], self.rules
        if self.due("accounts", 15):
            for kind, text in self.accounts.look():
                out += r.feed(kind, text)
        if r.wants("command", "program"):
            out += self.programs()
        else:
            self._pids = None
        if r.wants("folder") and self.due("folder", 10):
            out += self.folders()
        if r.wants("log") and self.due("log", 30 if LINUX else 60):
            out += self.log()
        if r.wants("disk") and self.due("disk", 300):
            out += self.disks()
        return out

    def programs(self) -> list[Sign]:
        """Every program that was started since the last look. Very short ones are missed, unless the root service saw them."""
        import psutil
        now, me, out = set(psutil.pids()), os.getpid(), []
        fresh, self._pids = (now - self._pids if self._pids is not None else set()), now
        for pid in sorted(fresh)[:300]:
            try:
                p = psutil.Process(pid)
                if pid == me or me in [q.pid for q in p.parents()[:6]]:
                    continue
                args = block.arguments(pid) if LINUX else p.cmdline()
                try:
                    exe = os.readlink(f"/proc/{pid}/exe") if LINUX else p.exe()
                except (OSError, psutil.Error):
                    exe = ""
                out += self.event(block.mask(" ".join(args))[:1000] or p.name(), p.name(), pid, exe)
            except (psutil.Error, OSError, ValueError):
                continue
        return out

    def event(self, line: str, name: str, pid: int, exe: str) -> list[Sign]:
        return [*self.rules.feed("command", line, name, pid, exe), *self.rules.feed("program", f"{name} {exe}".strip(), exe, pid, exe)]

    def told(self, e: dict) -> list[Sign]:
        """A command from the root service; only if the look above missed it"""
        if not self.rules.wants("command") or e.get("pid") in (self._pids or ()):
            return []
        return self.rules.feed("command", str(e.get("cmd", "")), str(e.get("exe", "")), int(e.get("pid") or 0), str(e.get("exe", "")))

    def folders(self) -> list[Sign]:
        out = []
        rows = [x for x in self.rules.listed() if x["on"] and x["source"] == "folder" and x["text"]]
        for place, what, path in self.places.look(sorted({x["text"] for x in rows})):
            for x in rows:
                if x["text"] == place and not (x["not"] and matches(x["not"], path)):
                    out += self.hit(x, path, what)
        return out

    def hit(self, x: dict, path: str, what: str) -> list[Sign]:
        with self.rules._lock:
            for r in self.rules.data:
                if r["id"] == x["id"]:
                    r["hits"], r["last"], self.rules._dirty = r["hits"] + 1, round(self._clock()), True
        sign = {"new": "+", "gone": "−", "changed": "≠"}[what]
        return [Sign("rule", x["level"], x["name"], f"{sign} {path}", "", "", f"rule|{x['id']}|{path[-80:]}|{int(self._clock() // 300)}", values={"rule": x["id"], "source": "folder"}, act=TELL)]

    def log(self) -> list[Sign]:
        from . import eventlog
        out, since, self._log = [], self._log, self._clock()
        known = set(self._read)
        for e in eventlog.since(since - 5):                     # some entries arrive late, so the looks overlap
            key = (e.time, e.source, e.id, e.text[:200])
            if e.time > self._began and key not in known:
                known.add(key)
                self._read.append(key)
                found = re.search(r"\b(?:from |address:?\s*)([0-9a-fA-F.:]{7,45})\b", e.text)
                ip = found[1] if found and e.trusted else ""
                out += self.rules.feed("log", f"{e.source}{f' {e.id}' if e.id else ''}: {e.text}", e.source, ip=ip)
        return out

    def disks(self) -> list[Sign]:
        import psutil
        out = []
        for p in psutil.disk_partitions(all=False):
            try:
                if p.fstype not in ("squashfs", "iso9660", "udf", "erofs") and "cdrom" not in p.opts and not p.mountpoint.startswith(("/boot", "/snap", "/var/lib/snapd")):
                    used = psutil.disk_usage(p.mountpoint).percent
                    out += self.rules.feed("disk", f"{p.mountpoint} {used:.0f}%", number=used) if used >= 1 else []
            except OSError:
                continue
        return out

    def flows(self, flows: list, country) -> list[Sign]:
        """Each partner of a program once in ten minutes"""
        if not self.rules.wants("connection"):
            return []
        out, now = [], time.monotonic()
        for f in flows:
            key = (f.app, f.ip, f.port)
            if now - self._flows.get(key, -1e9) > 600:
                self._flows[key] = now
                out += self.rules.feed("connection", f"{f.app or '?'} {f.ip}:{f.port} {f.proto} {country(f.ip) or ''}".strip(), f.exe or "", f.pid, f.exe or "", f.ip)
        if len(self._flows) > 3000:
            self._flows = {k: t for k, t in self._flows.items() if now - t < 600}
        return out

    def doors(self, found: list) -> list[Sign]:
        """Ports that were not open at the last look"""
        now = {(d.app, d.port, d.proto): d for d in found if d.reach == "network"}
        old, self._doors = self._doors, set(now)
        return [s for k, d in now.items() if old is not None and k not in old for s in self.rules.feed("door", f"{d.app or '?'} {d.port}/{d.proto}", d.exe or "", d.pid or 0, d.exe or "")]


def from_entry(source: str, id: int, text: str, name: str) -> dict:
    """A rule made from a line of the log: numbers, addresses and the like become *"""
    short = re.sub(r"0x[0-9a-fA-F]+|[0-9a-fA-F]{8,}|\b\d[\d.:,/-]*", "*", text)[:120].replace("|", "*")
    short = re.sub(r"(\*\W?)+\*", "*", short).strip()
    start = f"{source} {id}: " if id else f"{source}: "
    return {"source": "log", "name": name, "text": f"{start}*" if id else f"{start}{short}*", "level": WARN, "on": True}
