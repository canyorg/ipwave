"""Which updates are waiting, and installing them. Looks without the password; only installing on Linux needs it. No Qt."""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__, block
from .probe import LINUX, NO_WINDOW, WIN, clean, run
from .risk import download

RELEASES = "https://github.com/canyorg/sysnet-monitoring/releases/latest"
MOST = 800
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{1,120}")            # of a program at winget


@dataclass
class Update:
    name: str
    new: str
    old: str = ""
    security: bool = False
    where: str = ""                # "system", "flatpak", "winget", "windows"
    id: str = ""


@dataclass
class Waiting:
    items: list[Update] = field(default_factory=list)
    newer: str = ""                # version of SysNet, if there is a newer one
    tool: str = ""                 # what would install them: dnf, apt-get, winget, or "" when only a command can be shown
    command: str = ""
    asked: bool = False            # did the package manager answer?

    @property
    def security(self) -> int:
        return sum(u.security for u in self.items)


# ------------------------------------------------------------------ Linux

def tell(*cmd: str, timeout=180) -> tuple[int, str]:
    """(exit code, text); dnf says with its code whether updates are there"""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL,
                           env={**os.environ, "LC_ALL": "C.UTF-8"}, **NO_WINDOW)
        return p.returncode, p.stdout
    except (OSError, subprocess.SubprocessError):
        return -1, ""


def parse_dnf(text: str, safety: str = "") -> list[Update]:
    """dnf check-update: name.arch  version  repository. safety: dnf updateinfo list --security"""
    careful = set()
    for line in safety.splitlines():
        for word in line.split():
            if m := re.fullmatch(r"(.+)-([^-]+-[^-]+)\.(\w+)", word):
                careful.add(m[1])
    out = []
    for line in text.splitlines():
        if line.lower().startswith("obsoleting"):
            break
        f = line.split()
        if len(f) == 3 and re.fullmatch(r"\S+\.(noarch|x86_64|i686|aarch64|armv7hl|ppc64le|s390x|riscv64)", f[0]):
            name = f[0].rsplit(".", 1)[0]
            out.append(Update(name[:100], f[1].split(":")[-1][:60], "", name in careful, "system"))
    return out


def parse_apt(text: str) -> list[Update]:
    """apt list --upgradable: name/places version arch [upgradable from: old]"""
    out = []
    for line in text.splitlines():
        if m := re.match(r"([\w.+-]+)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: ([^\]]+)\]", line):
            out.append(Update(m[1][:100], m[3][:60], m[4][:60], "-security" in m[2], "system"))
    return out


def parse_flatpak(text: str) -> list[Update]:
    out = []
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) >= 2 and re.fullmatch(r"[\w.-]{3,200}", f[1]):
            out.append(Update(clean(f[0], 80) or f[1], clean(f[2], 40) if len(f) > 2 else "", "", False, "flatpak", f[1]))
    return out


def old_versions(items: list[Update]):
    """What is installed now"""
    names = [u.name for u in items if not u.old and u.where == "system"][:400]
    if names and shutil.which("rpm"):
        lines = run("rpm", "-q", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n", *names, timeout=30).splitlines()
        have = dict(x.split("\t", 1) for x in lines if x.count("\t") == 1)
        for u in items:
            u.old = u.old or have.get(u.name, "")[:60]


def linux() -> Waiting:
    w = Waiting(tool=block.updater())
    if shutil.which("dnf") and not Path("/run/ostree-booted").exists():
        code, text = tell("dnf", "-q", "check-update")
        w.asked, w.command = code in (0, 100), "sudo dnf upgrade --refresh"
        w.items = parse_dnf(text, tell("dnf", "-q", "updateinfo", "list", "--security")[1] if code == 100 else "")
        old_versions(w.items)
    elif shutil.which("apt"):
        code, text = tell("apt", "list", "--upgradable")
        w.asked, w.items, w.command = code == 0, parse_apt(text), "sudo apt update && sudo apt upgrade"
    elif shutil.which("checkupdates"):
        code, text = tell("checkupdates")
        w.asked, w.command = code in (0, 2), "sudo pacman -Syu"
        w.items = [Update(m[1], m[3], m[2], False, "system") for m in re.finditer(r"(?m)^(\S+) (\S+) -> (\S+)$", text)]
    elif shutil.which("rpm-ostree"):
        code, text = tell("rpm-ostree", "upgrade", "--check")
        w.asked, w.command = code in (0, 77), "rpm-ostree upgrade"
        if m := re.search(r"Version:\s*(\S+)", text):
            w.items = [Update("system", m[1], "", "SecAdvisories" in text, "system")]
    elif shutil.which("pacman"):
        w.command = "sudo pacman -Syu"
    if shutil.which("flatpak"):
        code, text = tell("flatpak", "remote-ls", "--updates", "--columns=name,application,version", timeout=60)
        w.items += parse_flatpak(text) if code == 0 else []
    return w


# ---------------------------------------------------------------- Windows

def winget() -> str:
    """It comes with Windows, as an alias in the user's own folder"""
    path = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft/WindowsApps/winget.exe"
    return str(path) if os.path.lexists(path) else ""


def parse_winget(text: str) -> list[Update]:
    """A table in the language of Windows. The places of the columns come from its head."""
    lines = [x.rsplit("\r", 1)[-1] for x in text.replace("\r\n", "\n").split("\n")]
    out = []
    for i, line in enumerate(lines[1:], 1):
        if not re.fullmatch(r"-{20,}\s*", line):
            continue
        starts = [m.start() for m in re.finditer(r"(?<!\S)\S", lines[i - 1])]
        if len(starts) < 4:
            continue
        for row in lines[i + 1:]:
            if not row.strip():
                break
            cell = [row[a:b].strip() for a, b in zip(starts, [*starts[1:], None])]
            if len(cell) >= 4 and ID.fullmatch(cell[1]) and re.search(r"\d", cell[3]):
                out.append(Update(clean(cell[0], 80), clean(cell[3], 40), clean(cell[2], 40), False, "winget", cell[1]))
    return out


SEARCH = """[Console]::OutputEncoding=[Text.Encoding]::UTF8
$s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$r=$s.Search('IsInstalled=0 and IsHidden=0')
ConvertTo-Json -Compress @($r.Updates | ForEach-Object { [pscustomobject]@{t=$_.Title;k=($_.KBArticleIDs -join ' ');c=(($_.Categories | ForEach-Object {$_.CategoryID}) -join ' ');s="$($_.MsrcSeverity)"} })"""
SECURITY_IDS = ("0fa1201d-4330-4fa8-8ae9-b877473b6441", "e0789628-ce08-4437-be74-2495b842f43b")        # security updates, virus definitions


def parse_windows(text: str) -> list[Update]:
    try:
        rows = json.loads(text)
    except (ValueError, RecursionError):
        return []
    out = []
    for r in rows if isinstance(rows, list) else [rows]:
        if isinstance(r, dict) and r.get("t"):
            kb = clean(str(r.get("k") or ""), 20)
            out.append(Update(clean(str(r["t"]), 140), f"KB{kb}" if kb else "", "", bool(r.get("s")) or any(x in str(r.get("c")) for x in SECURITY_IDS), "windows"))
    return out


def windows() -> Waiting:
    w = Waiting()
    text = run("WindowsPowerShell\\v1.0\\powershell", "-NoProfile", "-NonInteractive", "-Command", SEARCH, timeout=180)
    w.items, w.asked = parse_windows(text), text.strip().startswith(("[", "{"))
    if tool := winget():
        code, text = tell(tool, "upgrade", "--source", "winget", "--disable-interactivity", timeout=120)
        w.tool = "winget"
        w.items += parse_winget(text)
        w.asked = w.asked or code == 0
    return w


def install_winget(ids: list[str], what="upgrade") -> tuple[bool, str]:
    tool, bad = winget(), []
    for x in ids:
        if tool and ID.fullmatch(x):
            code, text = tell(tool, what, "--id", x, "--exact", "--source", "winget", "--silent", "--disable-interactivity", "--accept-package-agreements", "--accept-source-agreements", timeout=1800)
            if code:
                bad.append(x)
    return not bad, ", ".join(bad)


def install_flatpak() -> tuple[bool, str]:
    code, _ = tell("flatpak", "update", "-y", "--noninteractive", timeout=3600)
    return code == 0, "" if code == 0 else "flatpak"


# ------------------------------------------------------------------- SysNet

def number(text: str) -> tuple[int, ...]:
    m = re.fullmatch(r"v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})", text.strip())
    return tuple(map(int, m.groups())) if m else ()


def newer(get=download) -> str:
    """Number of a newer SysNet, or "". Only asks; nothing is loaded or installed."""
    try:
        tag = json.loads(get("api.github.com", "/repos/canyorg/sysnet-monitoring/releases/latest")).get("tag_name", "")
    except (OSError, ValueError, AttributeError, http.client.HTTPException):
        return ""
    found = number(str(tag))
    return ".".join(map(str, found)) if found > number(__version__) else ""


def look() -> Waiting:
    w = linux() if LINUX else windows() if WIN else Waiting()
    w.items = sorted(w.items, key=lambda u: (not u.security, u.where != "system", u.name.lower()))[:MOST]
    w.newer = newer()
    return w
