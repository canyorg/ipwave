"""How fast may the processor get? Linux: through the root part (block.py). Windows: its energy plan. No Qt."""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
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


@dataclass
class State:
    now: int | None = None               # the limit at work in percent; 100: none; None: cannot be set on this computer
    kept: int | None = None              # one limit that stays
    auto: dict | None = None             # or {"battery", "plugged", "hot"}; Windows has no "hot"


def parse_powercfg(text: str) -> tuple[int, int] | None:
    """(plugged in, on battery): the last two numbers, in every language"""
    found = [int(x, 16) for x in re.findall(r"\b0x([0-9a-fA-F]{8})\b", text)][-2:]
    return (found[0], found[1]) if len(found) == 2 and all(0 < x <= 100 for x in found) else None


def state() -> State:
    if WIN:                                   # Windows keeps it by itself
        ok, text = powercfg("/qh", *WINDOWS)
        both = parse_powercfg(text) if ok else None
        if not both:
            return State()
        if both[0] != both[1]:
            return State(min(both), None, {"plugged": both[0], "battery": both[1]})
        return State(both[0], both[0] if both[0] < 100 else None)
    options = block.read_options()
    return State(block.cpu_now(), options["cpu"], options["auto"])


def now() -> int | None:
    return state().now if WIN else block.cpu_now()


def set_windows(plugged: int, battery: int | None = None) -> tuple[bool, str]:
    battery = plugged if battery is None else battery
    if not all(block.SLOWEST <= x <= 100 for x in (plugged, battery)):
        return False, f"{plugged}, {battery}"
    for args in (("/setacvalueindex", *WINDOWS, str(plugged)), ("/setdcvalueindex", *WINDOWS, str(battery)), ("/setactive", "SCHEME_CURRENT")):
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
