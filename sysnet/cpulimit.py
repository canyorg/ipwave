"""How fast may the processor get? Linux: through the root part (block.py). Windows: its energy plan. No Qt."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from . import block
from .probe import NO_WINDOW, WIN, tool_path

STEP = 5
WINDOWS = ("SCHEME_CURRENT", "SUB_PROCESSOR", "PROCTHROTTLEMAX")


def powercfg(*args: str) -> tuple[bool, str]:
    try:
        p = subprocess.run([tool_path("powercfg"), *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15, **NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    return p.returncode == 0, (p.stdout if p.returncode == 0 else p.stderr or p.stdout).strip()


def parse_powercfg(text: str) -> int | None:
    """The last two numbers are plugged in and on battery, in every language. The lower one counts."""
    found = [int(x, 16) for x in re.findall(r"\b0x([0-9a-fA-F]{8})\b", text)][-2:]
    return min(found) if len(found) == 2 and all(0 < x <= 100 for x in found) else None


def now() -> int | None:
    """The limit at work right now in percent; 100: none; None: cannot be set on this computer"""
    if WIN:
        ok, text = powercfg("/qh", *WINDOWS)
        return parse_powercfg(text) if ok else None
    return block.cpu_now()


def kept() -> int | None:
    """The limit that SysNet sets again after every start"""
    if WIN:                                   # Windows keeps it by itself
        value = now()
        return value if value and value < 100 else None
    return block.read_options()["cpu"]


def set_windows(percent: int) -> tuple[bool, str]:
    if not block.SLOWEST <= percent <= 100:
        return False, str(percent)
    for args in (("/setacvalueindex", *WINDOWS, str(percent)), ("/setdcvalueindex", *WINDOWS, str(percent)), ("/setactive", "SCHEME_CURRENT")):
        ok, text = powercfg(*args)
        if not ok:
            return False, text or "powercfg"
    return True, ""


def top_ghz() -> float | None:
    """What the processor reaches without a limit. None where that is not certain."""
    base = Path(block.ROOT) / "sys/devices/system/cpu"
    try:
        if (base / "intel_pstate/no_turbo").read_text().strip() == "1":
            return None
    except OSError:
        pass
    tops = []
    for p in base.glob("cpufreq/policy*/cpuinfo_max_freq"):
        try:
            tops.append(int(p.read_text()))
        except (OSError, ValueError):
            pass
    return max(tops) / 1e6 if tops else None
