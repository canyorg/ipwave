"""Processor, temperature, battery, memory, disks and processes. Only reads. No Qt."""
from __future__ import annotations

import os
import platform
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from .live import Live, Meter
from .probe import LINUX, WIN
from .store import _JsonFile, is_number

CPU_SENSORS = ("coretemp", "k10temp", "zenpower", "cpu_thermal", "soc_thermal", "thinkpad", "acpitz")
LIMITS = (0, 75, 80, 85, 90, 95)          # °C for the alarm, 0 = off
LIMIT = 90
# Ending one of these closes the whole session.
SESSION = re.compile(r"gnome-shell|gnome-session.*|kwin.*|plasmashell|ksmserver|Xwayland|Xorg|systemd|dbus-(broker.*|daemon)|"
                     r"cinnamon|xfce4-session|mutter.*|sway|Hyprland|gdm.*|sddm.*|explorer\.exe|csrss\.exe|winlogon\.exe", re.I)


# ------------------------------------------------------------- processor

def cpu_name() -> str:
    """'i7-10510U', short like people say it"""
    text = ""
    if LINUX:
        try:
            m = re.search(r"model name\s*:\s*(.+)", Path("/proc/cpuinfo").read_text(errors="replace"))
            text = m[1] if m else ""
        except OSError:
            pass
    return short_cpu(text or platform.processor() or platform.machine())


def short_cpu(text: str) -> str:
    text = re.sub(r"\((R|TM)\)|\bCPU\b|@.*$|\b\d+-Core\b|\bProcessor\b|\bwith .*$|\b\d+th Gen\b", " ", text)
    m = re.search(r"\b(i[3579]-\w+|Ultra \d \w+|N\d{3}|Ryzen.*)", text)
    return re.sub(r"\s+", " ", m[1] if m else text).strip()[:32]


def core_ids(root=Path("/sys/devices/system/cpu")) -> list[int]:
    """The physical core behind each logical one: two threads share one sensor."""
    out = []
    for i in range(psutil.cpu_count() or 1):
        try:
            out.append(int((root / f"cpu{i}/topology/core_id").read_text()))
        except (OSError, ValueError):
            out.append(i)
    return out


def temperatures(sensors: dict, ids: list[int]) -> tuple[float | None, list[float | None]]:
    """(whole processor, one per logical core) from psutil.sensors_temperatures()"""
    for name in CPU_SENSORS:
        found = [s for s in sensors.get(name, []) if s.current and 0 < s.current < 150]
        if not found:
            continue
        cores = {int(m[1]): s.current for s in found if (m := re.fullmatch(r"Core (\d+)", s.label))}
        main = next((s.current for s in found if s.label.startswith(("Package", "Tctl", "Tdie", "CPU"))),
                    max(cores.values()) if cores else found[0].current)
        return main, [cores.get(i, main) for i in ids]
    return None, [None] * len(ids)


def fan_speed() -> float | None:
    """Only looked at, never changed. Many laptops and Windows do not reveal it."""
    try:
        found = [f.current for fans in psutil.sensors_fans().values() for f in fans if 0 <= f.current < 20000]
    except (AttributeError, OSError, ValueError):
        return None
    return max(found, default=None)


# --------------------------------------------------------------- battery

@dataclass
class Battery:
    percent: float
    state: str = ""                 # "charging", "discharging" or "full" (on power, not charging)
    hours: float | None = None      # until empty or full
    watts: float | None = None
    health: float | None = None     # what is left of the capacity it had when new, in percent
    full_wh: float | None = None
    new_wh: float | None = None
    cycles: int | None = None
    drain: float | None = None      # watts right now, not smoothed
    measured: float | None = None   # Wh it really delivers, from BatteryTest

    @property
    def believable(self) -> bool:
        """Many batteries keep claiming their full capacity because their meter never learned better."""
        return self.health is None or not self.cycles or not (
            (self.cycles >= 300 and self.health >= 95) or (self.cycles >= 800 and self.health >= 88))

    @property
    def real_health(self) -> float | None:
        """Measured, or else what the battery says if that can be true"""
        if self.measured and self.new_wh:
            return min(100.0, 100 * self.measured / self.new_wh)
        return self.health if self.believable else None


def read_battery(root=Path("/sys/class/power_supply")) -> Battery | None:
    """All batteries of the laptop together"""
    now = full = new = watts = 0.0
    states, cycles, shares = [], [], []
    try:
        folders = sorted(root.glob("*"))
    except OSError:
        return None
    for f in folders:
        def text(name):
            try:
                return (f / name).read_text().strip()
            except OSError:
                return ""

        def number(name):
            try:
                return abs(float(text(name)))
            except ValueError:
                return 0.0
        if text("type") != "Battery" or text("scope") == "Device" or text("present") == "0":     # Device: a mouse or headset
            continue
        states.append(text("status").lower())
        shares.append(number("capacity"))
        if number("cycle_count"):
            cycles.append(int(number("cycle_count")))
        if number("energy_full"):
            part = [number(n) / 1e6 for n in ("energy_now", "energy_full", "energy_full_design", "power_now")]
        else:                                          # some drivers count charge instead of energy
            volt = (number("voltage_min_design") or number("voltage_now")) / 1e6
            part = [number(n) / 1e6 * volt for n in ("charge_now", "charge_full", "charge_full_design", "current_now")]
        now, full, new, watts = (a + b for a, b in zip((now, full, new, watts), part))
    if not states:
        return None
    state = "discharging" if "discharging" in states else "charging" if "charging" in states else "full"
    b = Battery(min(100.0, 100 * now / full) if full else sum(shares) / len(shares), state, watts=watts or None,
                full_wh=full or None, new_wh=new or None, cycles=max(cycles) if cycles else None)
    if full and new:
        b.health = min(100.0, 100 * full / new)
    b.hours = time_left(b, now)
    return b


def time_left(b: Battery, now_wh: float) -> float | None:
    if not b.watts or b.watts < 0.3 or not b.full_wh or b.state == "full":
        return None
    hours = (now_wh if b.state == "discharging" else b.full_wh - now_wh) / b.watts
    return hours if 0 <= hours < 48 else None


class BatteryWatch:
    """Smooths the power, otherwise the time left jumps with every click."""

    def __init__(self, read=None):
        self._read, self._watts, self._state = read or (read_battery if LINUX else other_battery), None, ""

    def look(self) -> Battery | None:
        b = self._read()
        if not b or not b.watts:
            return b
        b.drain = b.watts
        if b.state != self._state:
            self._state, self._watts = b.state, None
        self._watts = b.watts if self._watts is None else self._watts + 0.12 * (b.watts - self._watts)
        b.watts = self._watts
        if b.full_wh:
            b.hours = time_left(b, b.full_wh * b.percent / 100)
        return b


class BatteryTest(_JsonFile):
    """Measures what the battery really delivers: energy taken out, compared with the percentage it lost.

    A wrong meter gives itself away near the end, where the percentage suddenly falls faster than
    energy is used. So a run counts only if it was long and went low.
    """
    POINTS, LOW = 50, 20                       # percent lost while measuring, and how far down
    LIMIT = 20

    def __init__(self, folder: Path, clock=time.time):
        super().__init__(Path(folder) / "battery.json", {})
        self._clock, self._last, self._dirty = clock, None, False
        self.runs = [r for r in self.data.get("runs", []) if isinstance(r, dict) and is_number(r.get("wh"), 0.1) and is_number(r.get("points"), 1)] \
            if isinstance(self.data.get("runs"), list) else []
        run = self.data.get("run")
        self.run = run if isinstance(run, dict) and set(run) == {"wh", "points", "low"} and all(map(is_number, run.values())) else self._new()

    @staticmethod
    def _new() -> dict:
        return {"wh": 0.0, "points": 0.0, "low": 100.0}

    def add(self, b: Battery | None):
        now = self._clock()
        last, self._last = self._last, None
        if not b:
            return
        if b.state != "discharging":
            self._finish()
            return
        if not b.drain:
            return
        self._last = (now, b.percent, b.drain)
        if last and 0 < now - last[0] <= 30:   # nobody knows what was used during sleep
            self.run["wh"] += (b.drain + last[2]) / 2 * (now - last[0]) / 3600
            self.run["points"] += max(0.0, last[1] - b.percent)
            self.run["low"] = min(self.run["low"], b.percent)
            self._dirty = True

    def _finish(self):
        if not self.run["wh"]:
            return
        if self.run["points"] >= self.POINTS and self.run["low"] <= self.LOW:
            self.runs = [*self.runs, {"time": round(self._clock()), **{k: round(v, 2) for k, v in self.run.items()}}][-self.LIMIT:]
        self.run, self._dirty = self._new(), True

    @property
    def capacity(self) -> float | None:
        """Wh, from the last three runs"""
        last = self.runs[-3:]
        return 100 * sum(r["wh"] for r in last) / sum(r["points"] for r in last) if last else None

    def save_if(self, keep: bool):
        if keep and self._dirty:
            self._dirty, self.data = False, {"run": self.run, "runs": self.runs}
            self.save()


def other_battery() -> Battery | None:
    s = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
    if not s:
        return None
    known = isinstance(s.secsleft, (int, float)) and 0 < s.secsleft < 48 * 3600
    return Battery(s.percent, "discharging" if not s.power_plugged else "full" if s.percent >= 99 else "charging",
                   s.secsleft / 3600 if known and not s.power_plugged else None)


# ---------------------------------------------------------------- memory

@dataclass
class Disk:
    path: str
    total: int
    used: int
    free: int

    @property
    def percent(self) -> float:
        return 100 * self.used / (self.used + self.free) if self.used + self.free else 0.0


def disks() -> list[Disk]:
    """One entry per real disk area; Btrfs shows the same one at several places."""
    out, seen = [], set()
    for p in sorted(psutil.disk_partitions(), key=lambda p: (p.mountpoint != "/", len(p.mountpoint))):
        if p.device in seen or p.fstype in ("squashfs", "iso9660", "") or p.mountpoint.startswith(("/boot", "/snap", "/var/lib/snapd")):
            continue
        try:
            u = psutil.disk_usage(p.mountpoint)
        except OSError:
            continue
        seen.add(p.device)
        if u.total > 500e6:
            out.append(Disk(p.mountpoint, u.total, u.used, u.free))
    if not out and not WIN:
        u = psutil.disk_usage("/")
        out.append(Disk("/", u.total, u.used, u.free))
    return out


# ------------------------------------------------------------- processes

@dataclass
class Process:
    pid: int
    name: str
    user: str = ""
    cpu: float = 0.0           # percent of the whole processor
    memory: int = 0
    threads: int = 0
    state: str = ""
    start: float = 0.0
    parent: int = 0
    mine: bool = False
    read: float | None = None  # bytes per second from and to the disk; None: not told, as with programs of others on Linux
    write: float | None = None


@dataclass
class Group:
    """All processes of one name, as programs like browsers have dozens"""
    name: str
    members: list[Process]

    @property
    def cpu(self):
        return sum(p.cpu for p in self.members)

    @property
    def memory(self):
        return sum(p.memory for p in self.members)

    @property
    def read(self):
        return total(p.read for p in self.members)

    @property
    def write(self):
        return total(p.write for p in self.members)


def total(values) -> float | None:
    """Sum of what is known, None if nothing is"""
    known = [v for v in values if v is not None]
    return sum(known) if known else None


def group(processes: list[Process]) -> list[Group]:
    out: dict[str, Group] = {}
    for p in processes:
        out.setdefault(p.name, Group(p.name, [])).members.append(p)
    return list(out.values())


class ProcessWatch:
    ATTRS = ["pid", "ppid", "name", "username", "cpu_times", "memory_info", "num_threads", "status", "create_time"]

    def __init__(self, disk=False):
        """disk: also what each one reads and writes"""
        self.attrs = [*self.ATTRS, "io_counters"] if disk and hasattr(psutil.Process, "io_counters") else self.ATTRS
        self._last, self._moved, self._at = {}, {}, 0.0
        try:
            self._me = psutil.Process().username()
        except psutil.Error:
            self._me = ""

    def look(self) -> list[Process]:
        now, times, moved, out = time.monotonic(), {}, {}, []
        gap = now - self._at if self._at else 0
        span = gap * (psutil.cpu_count() or 1)
        for p in psutil.process_iter(self.attrs):
            i = p.info
            if WIN and not i["pid"]:
                continue                                  # "System Idle Process"
            t = i["cpu_times"]
            busy = t.user + t.system if t else 0.0
            key = (i["pid"], i["create_time"])
            times[key] = busy
            used = max(0.0, busy - self._last.get(key, busy))
            io, rates = i.get("io_counters"), (None, None)
            if io:
                moved[key] = (io.read_bytes, io.write_bytes)
                if gap:
                    rates = [max(0, a - b) / gap for a, b in zip(moved[key], self._moved.get(key, moved[key]))]
            out.append(Process(i["pid"], i["name"] or "?", i["username"] or "", min(100.0, 100 * used / span) if span else 0.0,
                               i["memory_info"].rss if i["memory_info"] else 0, i["num_threads"] or 0, i["status"] or "",
                               i["create_time"] or 0.0, i["ppid"] or 0, bool(self._me) and i["username"] == self._me, *rates))
        self._last, self._moved, self._at = times, moved, now
        return out


def start_ticks(pid: int) -> str:
    """Tells a process from a later one with the same number"""
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return ""


def end(p: Process, force=False) -> str:
    """"" when the signal was sent (or the process is already gone), "denied", or an error text"""
    try:
        q = psutil.Process(p.pid)
        if abs(q.create_time() - p.start) > 1:
            return ""                                 # that one is gone, the number belongs to another now
        q.kill() if force else q.terminate()
        return ""
    except psutil.NoSuchProcess:
        return ""
    except psutil.AccessDenied:
        return "denied"
    except OSError as e:
        return str(e)


# ------------------------------------------------------------- all together

@dataclass
class Look:
    cpu: float = 0.0
    cores: list[float] = field(default_factory=list)
    temp: float | None = None
    core_temps: list[float | None] = field(default_factory=list)
    ghz: float | None = None
    load: tuple | None = None
    memory: object = None                 # psutil's own tuples
    swap: object = None
    disks: list[Disk] = field(default_factory=list)
    battery: Battery | None = None
    processes: list[Process] | None = None       # only while somebody looks at them
    fan: float | None = None             # turns per minute of the fastest one
    live: Live = field(default_factory=Live)


class Reader:
    def __init__(self, top: float | None = None):
        """top: highest speed of the processor in GHz"""
        self.name, self._ids, self._battery = cpu_name(), core_ids() if LINUX else [], BatteryWatch()
        self._processes, self._last = ProcessWatch(disk=True), psutil.cpu_times(percpu=True)
        self._meter, self._top = Meter(), top
        self._cores: list[float] = [0.0] * len(self._last)

    def look(self, processes=False) -> Look:
        out = Look()
        now = psutil.cpu_times(percpu=True)
        if len(now) == len(self._last):
            self._cores = [busy(a, b, old) for a, b, old in zip(self._last, now, self._cores)]
        else:                                        # a core was switched off or on
            self._cores = [0.0] * len(now)
        self._last = now
        out.cores = list(self._cores)
        out.cpu = sum(out.cores) / len(out.cores) if out.cores else 0.0
        try:
            sensors = psutil.sensors_temperatures()
        except (AttributeError, OSError):
            sensors = {}
        out.fan = fan_speed()
        out.temp, out.core_temps = temperatures(sensors, self._ids or list(range(len(now))))
        try:
            f = psutil.cpu_freq()
            out.ghz = f.current / 1000 if f and f.current else None
        except (OSError, NotImplementedError, AttributeError):
            pass
        out.load = os.getloadavg() if hasattr(os, "getloadavg") else None
        out.memory, out.swap = psutil.virtual_memory(), psutil.swap_memory()
        out.battery = self._battery.look()
        out.disks = disks()
        out.live = self._meter.look(out.ghz, self._top)
        if processes:
            out.processes = self._processes.look()
        return out


def busy(a, b, old: float) -> float:
    """Percent between two readings of one core's times; too close together says nothing"""
    def split(t):
        idle = t.idle + getattr(t, "iowait", 0.0)
        total = t.user + t.system + idle + sum(getattr(t, n, 0.0) for n in ("nice", "irq", "softirq", "steal", "interrupt", "dpc"))
        return idle, total
    (i0, t0), (i1, t1) = split(a), split(b)
    return min(100.0, max(0.0, 100 * (1 - (i1 - i0) / (t1 - t0)))) if t1 - t0 > 0.05 else old


class HeatGuard:
    """Hot for a while, not only for a moment? Tells once, and again only after it was cool in between."""
    NEEDED, COOLER, PAUSE = 15, 8, 900           # seconds above the limit, degrees below it, seconds between two alarms

    def __init__(self, limit=LIMIT, clock=time.monotonic, needed=NEEDED, pause=PAUSE):
        self.limit, self._clock, self.needed, self.pause = limit, clock, needed, pause
        self._since, self._told, self._armed = None, None, True

    def update(self, temp: float | None) -> bool:
        now = self._clock()
        if not self.limit or temp is None or temp < self.limit:
            self._since = None
            if not self.limit or (temp is not None and temp <= self.limit - self.COOLER):
                self._armed = True
            return False
        self._since = now if self._since is None else self._since
        if not self._armed or now - self._since < self.needed or (self._told is not None and now - self._told < self.pause):
            return False
        self._armed, self._told = False, now
        return True


class LongHeat:
    """Warm for many minutes, although never at the limit? Judged by a slow average, so short dips do not matter."""
    MINUTES, BELOW, SLOW = 10, 10, 120            # degrees below the limit, seconds for the average

    def __init__(self, limit=LIMIT, clock=time.monotonic):
        self.limit, self._clock, self._at, self.mean = max(limit - self.BELOW, 70) if limit else 0, clock, None, None
        self._guard = HeatGuard(self.limit, clock, self.MINUTES * 60, 3600)

    def update(self, temp: float | None) -> bool:
        now = self._clock()
        gap, self._at = now - self._at if self._at is not None else 0, now
        if temp is None:
            return False
        if self.mean is None or gap > 60:             # just started, or the computer was asleep
            self.mean, self._guard._since = temp, None
        else:
            self.mean += (temp - self.mean) * min(1.0, gap / self.SLOW)
        return self._guard.update(self.mean)


def busiest(processes: list[Process]) -> tuple[str, float]:
    """(program, percent of the whole processor)"""
    top = max(group(processes), key=lambda g: g.cpu, default=None)
    return (Counter(p.name for p in top.members).most_common(1)[0][0], top.cpu) if top else ("", 0.0)
