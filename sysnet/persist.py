"""What starts by itself on this computer? Unwanted software has to leave something there to survive a restart. No Qt.

Nothing is opened, started or changed, and everything stays on this computer.
"""
from __future__ import annotations

import csv
import hashlib
import io
import os
import re
import shutil
import stat
import time
from pathlib import Path

from . import forensics
from .probe import LINUX, WIN, clean, run

# technique in MITRE ATT&CK, for those who want to look it up
ATTACK = {"autostart": "T1547.013", "service": "T1543.002", "timer": "T1053.006", "cron": "T1053.003", "shell": "T1546.004", "key": "T1098.004",
          "preload": "T1574.006", "suid": "T1548.001", "module": "T1547.006", "udev": "T1546.017", "pam": "T1556.003",
          "run": "T1547.001", "winservice": "T1543.003", "task": "T1053.005", "logon": "T1547.004"}
BIG, MANY, MOST = 256_000, 400, 3000           # bytes per file, files per folder, entries
ODD = re.compile(r"/(tmp|var/tmp|dev/shm|\.cache)/|\b(curl|wget)\b.*\|\s*(ba|z|da)?sh\b|/dev/(tcp|udp)/|\b(nc|ncat|socat)\b.*\s-\w*[elc]|\bmkfifo\b|base64\s+(-d|--decode)|"
                 r"\b(python\d?|perl|ruby)\b\s+-(c|e)\b|powershell.*\s-e(nc|ncodedcommand)?\s|\bmshta\b|\\AppData\\Local\\Temp\\|\\Users\\Public\\", re.I)
SECRET = re.compile(r"((?:key|token|secret|pass|pwd)\w{0,40}\s{0,3}[=:]\s{0,3}|-{1,2}[\w-]{0,20}(?:key|token|secret|pass|pwd)\w{0,20}\s)\S+", re.I)


UNITS = (".service", ".timer", ".socket", ".path")


def mark(text: str | bytes) -> str:
    return hashlib.sha256(text if isinstance(text, bytes) else text.encode("utf-8", "surrogateescape")).hexdigest()[:20]


def read(path: Path) -> str:
    try:                                                   # a pipe would otherwise make us wait for ever
        with open(os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)), encoding="utf-8", errors="replace") as f:
            return f.read(BIG) if stat.S_ISREG(os.fstat(f.fileno()).st_mode) else ""
    except OSError:
        return ""


def section(text: str, name: str) -> str:
    """One part of a desktop file. The same word in another part means nothing to the desktop, but could fool us."""
    m = re.search(rf"^\[{name}\][ \t]*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    return m[1] if m else ""


def words(text: str) -> str:
    """One line to show, without passwords in it"""
    return SECRET.sub(r"\1…", clean(text, 1000))[:240]


def entry(kind: str, name: str, does: str, file="", what: str | None = None, lines: list[str] | None = None) -> dict:
    out = {"kind": kind, "name": clean(name, 120), "does": words(does), "file": str(file), "mark": mark(what if what is not None else does)}
    if lines is not None:
        out["lines"] = [mark(x) for x in lines][:2000]
    return out


def files(folder: Path, pattern="*") -> list[Path]:
    try:
        return sorted(p for p in folder.glob(pattern) if not p.is_dir())[:MANY]
    except OSError:
        return []


def unit(path: Path) -> dict:
    text = read(path)
    if path.suffix == ".timer":
        when = re.findall(r"^[ \t]*(On\w+=.*)$", text, re.M)
        return entry("timer", path.name, "; ".join(when), path, text)
    return entry("service", path.name, "; ".join(re.findall(r"^[ \t]*(?:Exec(?:Start|StartPre|StartPost|Stop|StopPost|Condition|Reload)|Listen\w+|Path\w+)[ \t]*=[ \t]*(.+)$", text, re.M)), path, text)


def look(root: Path = Path("/"), home: Path | None = None) -> dict[str, dict]:
    """{key: entry}; the key stays the same when the content changes"""
    if WIN:
        return windows()
    home, out = home or Path.home(), {}

    def add(e: dict, key=""):
        if len(out) < MOST:
            out[f"{e['kind']}|{key or e['file']}"] = e
    for folder in (home / ".config/autostart", root / "etc/xdg/autostart"):
        for p in files(folder, "*.desktop"):
            text = section(read(p), "Desktop Entry")
            if not re.search(r"^Hidden[ \t]*=[ \t]*true[ \t]*$", text, re.M | re.I):
                m = re.search(r"^Exec[ \t]*=[ \t]*(.*)$", text, re.M)
                add(entry("autostart", p.stem, m[1] if m else "", p, text))
    for folder in (home / ".config/systemd/user", root / "etc/systemd/user", root / "etc/systemd/system", home / ".local/share/systemd/user"):
        for p in [*(p for kind in UNITS for p in files(folder, "*" + kind)), *files(folder, "*.wants/*"), *files(folder, "*.requires/*"), *files(folder, "*.d/*.conf")]:
            if p.suffix == ".conf":                      # adds to another unit
                add(entry("service", f"{p.parent.name}/{p.name}", "; ".join(re.findall(r"^[ \t]*Exec\w+[ \t]*=[ \t]*(.+)$", read(p), re.M)), p, read(p)))
            elif p.suffix in UNITS:
                add(unit(p))
    for p in [root / "etc/crontab", *files(root / "etc/cron.d")]:
        for line in read(p).splitlines():
            line = line.strip()
            if line and not line.startswith("#") and not re.match(r"^\w+\s*=", line):
                add(entry("cron", p.name, line, p), f"{p}|{mark(line)}")
    for when in ("hourly", "daily", "weekly", "monthly"):
        for p in files(root / f"etc/cron.{when}"):
            text = read(p)
            add(entry("cron", f"{when}: {p.name}", next((x for x in text.splitlines() if x.strip() and not x.startswith("#")), ""), p, text))
    if LINUX and root == Path("/"):
        for line in run("crontab", "-l").splitlines():
            if line.strip() and not line.strip().startswith("#") and not re.match(r"^\s*\w+\s*=", line):
                add(entry("cron", "crontab -l", line), f"own|{mark(line.strip())}")
    for p in [*(home / n for n in (".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".zshrc", ".zshenv", ".zprofile", ".zlogin",
                                   ".config/fish/config.fish", ".xprofile", ".xsessionrc", ".xinitrc", ".pam_environment")), *files(home / ".bashrc.d"),
              *files(home / ".config/environment.d"), *files(home / ".config/plasma-workspace/env"), *files(home / ".config/fish/conf.d"),
              *(root / f"etc/{n}" for n in ("profile", "bashrc", "bash.bashrc", "environment", "zshrc", "zshenv")), *files(root / "etc/profile.d")]:
        text = read(p)
        if text:
            lines = [x.strip() for x in text.splitlines() if x.strip() and not x.strip().startswith("#")]
            add(entry("shell", p.name, "", p, "\n".join(lines), lines))
    for line in read(home / ".ssh/authorized_keys").splitlines():
        m = re.search(r"(?<![\w-])((?:ssh|ecdsa|sk)-[\w@.-]{1,60})\s+(\S+)\s*(.*)$", line)
        if m and not line.lstrip().startswith("#"):
            add(entry("key", m[3] or m[1], f"{m[1]} …{m[2][-12:]}", home / ".ssh/authorized_keys", m[2]), mark(m[2]))
    for line in read(root / "etc/ld.so.preload").split():
        add(entry("preload", Path(line).name, line, root / "etc/ld.so.preload"), line)
    for folder, kind in (("etc/modules-load.d", "module"), ("etc/udev/rules.d", "udev"), ("etc/pam.d", "pam"), ("etc/NetworkManager/dispatcher.d", "service")):
        for p in files(root / folder):
            text = read(p)
            runs = re.findall(r'(?:\bRUN\S{0,20}=[ \t]*"([^"\n]+)"|pam_exec\.so[ \t]+(.*))', text)
            add(entry(kind, p.name, "; ".join(a or b for a, b in runs) if kind in ("udev", "pam") else " ".join(
                x for x in text.split("\n") if x.strip() and not x.startswith("#"))[:200] if kind == "module" else "", p, text))
    return out


def suid(root: Path = Path("/"), home: Path | None = None) -> dict[str, dict]:
    """Programs that run as root no matter who starts them. Slower, so once a day."""
    out, seen = {}, 0
    for top in ("usr/bin", "usr/sbin", "usr/local", "usr/libexec", "opt", "tmp", "var/tmp", "dev/shm"):
        start = root / top
        if start.is_symlink():
            continue
        for folder, names, found in os.walk(start):
            for n in found:
                seen += 1
                if seen % 400 == 0:
                    time.sleep(0.01)                     # in the background, so nobody has to notice it
                try:
                    s = os.lstat(os.path.join(folder, n))
                except OSError:
                    continue
                if stat.S_ISREG(s.st_mode) and s.st_mode & 0o6000 and s.st_mode & 0o111:
                    path = os.path.join(folder, n)
                    bits = " ".join(w for bit, w in ((0o4000, "SUID"), (0o2000, "SGID")) if s.st_mode & bit)
                    out[f"suid|{path}"] = entry("suid", n, f"{bits} uid {s.st_uid} gid {s.st_gid}", path)
            if seen > 200_000:
                return out
    return out


def windows() -> dict[str, dict]:
    import winreg

    import psutil
    out = {}

    def add(e, key):
        out[f"{e['kind']}|{key}"] = e

    def values(hive, path):
        try:
            with winreg.OpenKey(hive, path) as k:
                for i in range(winreg.QueryInfoKey(k)[1]):
                    yield winreg.EnumValue(k, i)[:2]
        except OSError:
            return
    base = r"Software\Microsoft\Windows\CurrentVersion"
    for hive, short in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for path in (base + r"\Run", base + r"\RunOnce", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"):
            for name, value in values(hive, path):
                add(entry("run", str(name), str(value), f"{short}\\{path}"), f"{short}|{path}|{name}")
        for name, value in values(hive, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"):
            if str(name).lower() in ("shell", "userinit"):
                add(entry("logon", str(name), str(value), f"{short}\\…\\Winlogon"), f"{short}|{name}")
    for folder in (os.environ.get("APPDATA", ""), os.environ.get("PROGRAMDATA", "")):
        for p in files(Path(folder) / r"Microsoft\Windows\Start Menu\Programs\Startup") if folder else []:
            if p.name.lower() != "desktop.ini":
                try:
                    data = p.read_bytes()[:BIG]
                except OSError:
                    data = b""
                add({**entry("autostart", p.name, "", p), "mark": mark(data)}, str(p))
    try:
        for s in psutil.win_service_iter():
            try:
                if s.start_type() == "automatic":
                    add(entry("winservice", s.display_name() or s.name(), s.binpath(), s.name()), s.name())
            except (psutil.Error, OSError):
                continue
    except (psutil.Error, OSError):
        pass
    for row in csv.reader(io.StringIO(run("schtasks", "/query", "/fo", "csv", "/nh", timeout=20))):
        if row and row[0].startswith("\\") and not row[0].startswith("\\Microsoft\\"):
            # a few end in a number that is new every time
            add(entry("task", row[0][1:], "", "", ""), re.sub(r"[-_{]?[0-9A-Fa-f-]{8,}\}?$", "#", row[0]))
    return out


def untouched(path: str, kind: str) -> bool:
    """Is this file of an installed package still as it was delivered? Attackers like to change exactly those:
    a line in /etc/profile, or "chmod u+s /usr/bin/bash"."""
    if shutil.which("rpm"):
        # one line per changed file, like "S.5....T.  c /etc/profile"
        lines = run("rpm", "-Vf", "--nodeps", "--noscripts", path, timeout=30).splitlines()
        flags = next((x.split()[0] for x in lines if x.split() and x.split()[-1] == path), "")
        return not set(flags) & set("SM5LUG?")
    if kind == "suid" or not shutil.which("dpkg"):
        return False                                       # dpkg does not know the rights of its files
    package = forensics.owners_of({path}).get(path, "")
    lines = run("dpkg", "-V", package, timeout=30).splitlines() if package else []
    return bool(package) and not any(x.split() and x.split()[-1] == path for x in lines)


def compare(old: dict[str, dict], new: dict[str, dict]) -> tuple[list[dict], list[dict], list[str]]:
    """(new ones, changed ones, keys of those that are gone)"""
    fresh = [dict(e, key=k) for k, e in new.items() if k not in old]
    changed = []
    for k, e in new.items():
        if k in old and old[k].get("mark") != e["mark"]:
            changed.append(dict(e, key=k))
    return fresh, changed, [k for k in old if k not in new]


def added_lines(e: dict, before: dict, text: str) -> str:
    """Which lines of a shell file were not there before"""
    known = set(before.get("lines") or [])
    lines = [x.strip() for x in text.splitlines() if x.strip() and not x.strip().startswith("#")]
    return words(" ⏎ ".join(x for x in lines if mark(x) not in known))


def odd(e: dict) -> bool:
    """Looks like something an attacker would write. A hint, not a proof."""
    return bool(ODD.search(e.get("does", "") + (e.get("file", "") if e.get("kind") == "suid" else ""))) or e.get("kind") == "preload"
