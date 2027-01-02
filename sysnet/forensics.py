"""Facts for a deeper look at connections: which program, from where, started by whom.

Reads only what the user may read without root. Paths are shortened so that no
user name leaves this module, and command lines are not read: they can hold passwords.
"""
from __future__ import annotations

import os
import re
import shutil
import threading
import time
from pathlib import Path

import psutil

from . import block
from .conns import Flow, Snapshot, split_address
from .probe import LINUX, WIN, run


class Journal:
    """Every connection seen in the last day, in memory only."""
    KEEP, LIMIT = 86400, 3000

    def __init__(self, clock=time.time):
        self._clock, self.rows = clock, {}
        self._lock = threading.Lock()

    def add(self, snap: Snapshot | None, count=True):
        """count=False: only that they exist, their bytes are counted by somebody else"""
        if snap:
            with self._lock:
                self._add(snap, snap.seconds if count else 0)

    def _add(self, snap: Snapshot, gap: float):
        now = self._clock()
        for f in snap.flows:
            row = self.rows.setdefault((f.app, f.proto, f.ip, f.port),
                                       {"first": now, "seen": 0, "down": 0.0, "up": 0.0, "rated": False})
            row["last"], row["seen"] = now, row["seen"] + 1
            row["who"] = (f.pid, f.exe, f.user, f.unit)
            if f.down is not None:
                row["rated"] = True
                row["down"] += f.down * gap
                row["up"] += (f.up or 0) * gap
        old = [k for k, r in self.rows.items() if now - r["last"] > self.KEEP]
        if len(self.rows) - len(old) > self.LIMIT:
            old = sorted(self.rows, key=lambda k: self.rows[k]["last"])[:len(self.rows) - self.LIMIT]
        for k in old:
            del self.rows[k]

    def flows(self) -> list[tuple[Flow, dict]]:
        with self._lock:
            return [(Flow(*key, None, None, *row.get("who", ())), dict(row)) for key, row in self.rows.items()]


def tidy(path: str) -> str:
    """'/home/anna/.cache/x' -> '~/.cache/x'"""
    home = str(Path.home())
    if len(home) > 1 and (path == home or path.startswith(home + os.sep)):
        path = "~" + path[len(home):]
    path = re.sub(r"^(/home/|/Users/|[A-Za-z]:\\Users\\)[^/\\]+", r"\1(other user)", path)
    return path[:160]


def tidy_all(text: str) -> str:
    """The same inside a longer text"""
    home = str(Path.home())
    if len(home) > 1:
        text = text.replace(home, "~")
    return re.sub(r"(/home/|/Users/|[A-Za-z]:\\Users\\)[^/\\\s\"']+", r"\1(user)", text)


def owners_of(paths: set[str]) -> dict[str, str]:
    """Which installed package a program file came with"""
    out = {}
    rpm, dpkg = shutil.which("rpm"), shutil.which("dpkg-query")
    for path in sorted(paths)[:40]:
        if not path.startswith("/") or path.startswith(("/home/", "/tmp/", "/var/tmp/", "/dev/shm/")):
            out[path] = ""
        elif rpm and "not owned" not in (text := run(rpm, "-qf", "--qf", "%{NAME}\\n", path)):
            out[path] = text.split("\n")[0][:60]
        elif dpkg:
            text = run(dpkg, "-S", path) or run(dpkg, "-S", path.removeprefix("/usr"))
            out[path] = text.split(":")[0][:60]
        else:
            out[path] = ""
    return out


def source_of(exe: str, packages: dict[str, str]) -> str:
    """The package, "flatpak" or "snap"; "" if the program came some other way"""
    return ("flatpak" if exe.endswith(block.FLATPAK) or exe.startswith("/var/lib/flatpak/") else
            "snap" if exe.startswith("/snap/") else packages.get(exe, ""))


def _script(p: psutil.Process) -> str:
    """The file an interpreter runs, without its other arguments"""
    try:
        for word in p.cmdline()[1:]:
            if word in ("-c", "-e", "-"):
                return "(code given on the command line)"
            if not word.startswith("-"):
                path = os.path.join(p.cwd(), word)
                return tidy(path) if os.path.isfile(path) else ""
    except (psutil.Error, OSError):
        pass
    return ""


def programs(flows: list[Flow]) -> dict[str, list[dict]]:
    """app name -> its processes that have a connection right now"""
    try:
        table = psutil.net_connections("inet")
    except (psutil.Error, OSError):
        return {}
    wanted = {(f.ip, f.port) for f in flows}
    pids = set()
    for c in table:
        if c.pid and c.raddr and split_address(f"[{c.raddr.ip}]:{c.raddr.port}") in wanted:
            pids.add(c.pid)
    found, paths = [], set()
    for pid in sorted(pids)[:60]:
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                name = p.name()
                try:
                    exe = p.exe()
                except psutil.Error:
                    exe = ""
                parent = p.parent()
                card = {"program": exe, "parent": parent.name() if parent else None,
                        "running_hours": round((time.time() - p.create_time()) / 3600, 1)}
        except (psutil.Error, OSError):
            continue
        if exe.endswith(" (deleted)") or (LINUX and exe and not os.path.exists(exe)
                                          and not exe.startswith("/app/")):       # /app: inside a Flatpak
            card["file_no_longer_exists"] = True
        if re.match(r"(python|node|perl|ruby|php|java|bash|sh|dash|zsh)[\d.]*$", Path(exe).name) and \
                (script := _script(p)):
            card["script"] = script
        found.append((name.removesuffix(".exe") if WIN else name, card))
        paths.add(exe)
    others = {}                          # programs of the system, known from the full view or their service
    for f in flows:
        if f.system and f.app and f.app not in others and f.app[:15] not in {n[:15] for n, _ in found}:
            others[f.app] = f
    for f in list(others.values())[:40]:
        found.append((f.app, {"program": f.exe, "service": f.unit.rsplit("/", 1)[-1],
                              "runs_as": "root" if f.user in ("root", "0") else "system account"}))
        paths.add(f.exe)
    packages = owners_of(paths - {""}) if LINUX else {}
    out: dict[str, list[dict]] = {}
    for name, card in found:
        exe = card["program"]
        if LINUX:
            card["installed_by"] = source_of(exe, packages) or "no package"
        card["program"] = tidy(exe) or "not readable"
        if not exe:
            card.pop("installed_by", None)
        same = out.setdefault(name[:15] if LINUX and "service" not in card else name, [])       # ss shows at most 15 letters
        if not any({**c, "running_hours": 0} == {**card, "running_hours": 0} for c in same) and len(same) < 4:
            same.append(card)
    return out


def _first_words(command: str) -> str:
    """The program and the first file it gets; anything else may be a secret."""
    words = [w.strip("\"'") for w in command.split()]
    files = [w for w in words[1:] if w.startswith(("/", "~/")) and "=" not in w]
    return " ".join(tidy(w) for w in words[:1] + files[:1])


def autostarts(home: Path | None = None) -> list[str]:
    """What starts by itself for this user, a usual place for unwanted software to hide"""
    home, out = home or Path.home(), []
    for file in sorted((home / ".config/autostart").glob("*.desktop"))[:30]:
        try:
            m = re.search(r"^Exec=(.*)$", file.read_text(encoding="utf-8", errors="replace"), re.M)
        except OSError:
            continue
        out.append(f"autostart: {file.stem} → {_first_words(m[1]) if m else '?'}")
    for line in run("systemctl", "--user", "list-unit-files", "--state=enabled", "--no-legend", "--no-pager").splitlines():
        if line.split() and (home / ".config/systemd/user" / line.split()[0]).exists():
            out.append(f"user service: {line.split()[0]}")
    for line in run("crontab", "-l").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and not re.match(r"^\w+\s*=", line):
            words = line.split(None, 1 if line.startswith("@") else 5)
            out.append(f"cron: {_first_words(words[-1])}")
    return out[:50]


def tampering(root: Path = Path("/"), home: Path | None = None) -> dict:
    """A few places that attackers like to change"""
    home, out = home or Path.home(), {}

    def lines(path: Path) -> list[str]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        return [x.strip() for x in text.splitlines() if x.strip() and not x.strip().startswith("#")]
    text = re.sub(r"(?ms)^# SysNet blocks: begin$.*?^# SysNet blocks: end$", "",
                  "\n".join(_raw(root / "etc/hosts")))
    names = [w for x in text.splitlines() if x.split("#")[0].split() for w in x.split("#")[0].split()[1:]]
    out["extra_names_in_hosts_file"] = sorted({n for n in names if "localhost" not in n and "." in n})[:15]
    out["ld_so_preload"] = [tidy(x) for x in lines(root / "etc/ld.so.preload")][:5]
    out["ssh_keys_that_may_log_in"] = len(lines(home / ".ssh/authorized_keys"))
    out["proxy_set"] = any(os.environ.get(k) for k in ("http_proxy", "https_proxy", "HTTPS_PROXY", "ALL_PROXY"))
    return out


def _raw(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
