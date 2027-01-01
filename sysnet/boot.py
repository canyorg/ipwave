"""How long did the start of the computer take, and what held it up? No Qt."""
from __future__ import annotations

import os
import re
import shutil
import time
from pathlib import Path

from . import persist
from .block import OPTIONAL
from .probe import LINUX, WIN, clean, run
from .store import _JsonFile, is_number

PARTS = ("firmware", "loader", "kernel", "initrd", "userspace")


def seconds(text: str) -> float | None:
    """'1min 2.345s' -> 62.345"""
    found = re.findall(r"(?<![\d.])(\d{1,9}(?:\.\d{1,9})?)\s?(h|min|ms|us|s)\b", text[:200])
    return sum(float(n) * {"h": 3600, "min": 60, "s": 1, "ms": 1e-3, "us": 1e-6}[u] for n, u in found) if found else None


def parse_time(text: str) -> dict[str, float]:
    """{"firmware": 6.2, ..., "total": 27.4} from systemd-analyze"""
    out = {}
    for part in PARTS:
        m = re.search(rf"(?:^|[=+] |in )([\d.hmins ]{{1,40}}) \({part}\)", text[:2000])
        if m and (s := seconds(m[1])) is not None:
            out[part] = s
    if out:
        out["total"] = sum(out.values())
    return out


def parse_blame(text: str) -> list[tuple[str, float]]:
    out = []
    for line in text.splitlines():
        m = re.match(r"\s*((?:[\d.]{1,12}(?:h|min|ms|us|s)\s+){1,4})(\S.*)$", line[:400])
        if m and (s := seconds(m[1])) is not None:
            out.append((m[2].strip()[:120], s))
    return out


def look() -> dict:
    """{"times", "blame": [(unit, seconds)], "units": {optional unit: starts by itself?}}"""
    if not LINUX or not shutil.which("systemd-analyze"):
        return {"times": {}, "blame": [], "units": {}}
    units = {}
    for line in run("systemctl", "list-unit-files", "--no-legend", "--no-pager", *OPTIONAL, timeout=15).splitlines():
        f = line.split()
        if len(f) >= 2 and f[0] in OPTIONAL and f[1] in ("enabled", "disabled"):
            units[f[0]] = f[1] == "enabled"
    return {"times": parse_time(run("systemd-analyze", "time", timeout=15)), "units": units,
            "blame": parse_blame(run("systemd-analyze", "blame", "--no-pager", timeout=15))[:200]}


class BootLog(_JsonFile):
    """[{"id": of this start, "at": time, "total": seconds}]"""

    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "starts.json", [])

    def fits(self, _, e):
        return isinstance(e.get("id"), str) and is_number(e.get("at")) and is_number(e.get("total"))

    def add(self, total: float | None, ident: str, keep=True):
        if total and ident and all(e["id"] != ident for e in self.data):
            self.data = [*self.data, {"id": ident, "at": time.time(), "total": round(total, 1)}][-50:]
            if keep:
                self.save()


def boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""


# ------------------------------------------------------- programs that start with the login

def programs(home: Path | None = None) -> list[dict]:
    """[{"id", "name", "does", "on"}]: what this user's desktop starts"""
    if WIN:
        return [{"id": "", "name": e["name"], "does": e["does"], "on": True} for e in persist.look().values() if e["kind"] in ("run", "autostart")]
    out = []
    for p in sorted(((home or Path.home()) / ".config/autostart").glob("*.desktop"))[:100]:
        text = _text(p)
        if text is not None:
            text = persist.section(text, "Desktop Entry")
            name, does = (clean(m[1]) if (m := re.search(rf"^{k}[ \t]*=(.*)$", text, re.M)) else "" for k in ("Name", "Exec"))
            out.append({"id": p.name, "name": name or clean(p.stem), "does": does, "on": not re.search(r"^Hidden[ \t]*=[ \t]*true[ \t]*$", text, re.M | re.I)})
    return out


def _text(p: Path) -> str | None:
    try:
        return p.read_text(encoding="utf-8") if p.is_file() and p.stat().st_size < 256_000 else None
    except (OSError, UnicodeDecodeError):
        return None


def set_program(ident: str, on: bool, home: Path | None = None) -> bool:
    """Switches one off without deleting it: the desktop itself uses this line."""
    p = (home or Path.home()) / ".config/autostart" / ident
    text = _text(p) if ident == os.path.basename(ident) and ident.endswith(".desktop") else None
    if text is None or "[Desktop Entry]" not in text:
        return False
    text = re.sub(r"^Hidden\s*=.*\n?", "", text, flags=re.M | re.I)
    if not on:
        text = text.replace("[Desktop Entry]", "[Desktop Entry]\nHidden=true", 1)
    tmp = p.with_name(p.name + ".sysnet-tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, p.resolve())
        return True
    except OSError:
        return False
