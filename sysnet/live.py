"""How busy are the disks right now, is the memory too small, how fast is the processor allowed to run? Only reads. No Qt.

Linux tells all of it in /proc. Windows has counters for it (PDH), asked for by their English names,
because their names are translated.
"""
from __future__ import annotations

import ctypes
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from .probe import LINUX, WIN

SECTOR = 512                            # /proc/diskstats counts in these, whatever the disk uses itself


@dataclass
class DiskNow:
    name: str
    read: float = 0.0                   # bytes per second
    write: float = 0.0
    busy: float | None = None           # percent of the time with work to do


@dataclass
class Live:
    disks: list[DiskNow] = field(default_factory=list)
    faults: float | None = None         # pages per second that had to come from the disk, because they were not in the memory
    clock: float | None = None          # percent of the highest speed of the processor

    @property
    def read(self) -> float:
        return sum(d.read for d in self.disks)

    @property
    def write(self) -> float:
        return sum(d.write for d in self.disks)

    @property
    def busy(self) -> float | None:
        """The busiest disk; an idle second one helps nobody"""
        return max((d.busy for d in self.disks if d.busy is not None), default=None)


# ------------------------------------------------------------------- Linux

def parse_diskstats(text: str, real) -> dict[str, tuple[int, int, int]]:
    """{disk: (bytes read, bytes written, milliseconds with work)}. real: is this a whole disk and not a part or a virtual one?"""
    out = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 13 and re.fullmatch(r"[\w!.-]{1,64}", f[2]) and all(x.isdecimal() for x in f[3:13]) and real(f[2]):
            out[f[2]] = int(f[5]) * SECTOR, int(f[9]) * SECTOR, int(f[12])
    return out


def real_disk(name: str, root=Path("/sys/block")) -> bool:
    return (root / name / "device").exists()


def parse_faults(text: str) -> int | None:
    m = re.search(r"^pgmajfault (\d{1,20})$", text, re.M)
    return int(m[1]) if m else None


# ----------------------------------------------------------------- Windows

class Counters:
    """The performance counters of Windows. What is missing stays None."""
    DOUBLE, MORE = 0x200, 0x800007D2
    PATHS = {"read": r"\PhysicalDisk(*)\Disk Read Bytes/sec", "write": r"\PhysicalDisk(*)\Disk Write Bytes/sec",
             "idle": r"\PhysicalDisk(*)\% Idle Time", "faults": r"\Memory\Page Reads/sec",
             "clock": r"\Processor Information(_Total)\% of Maximum Frequency"}

    class Value(ctypes.Structure):
        _fields_ = [("status", ctypes.c_uint32), ("number", ctypes.c_double)]

    class Item(ctypes.Structure):
        pass

    def __init__(self):
        self.api, self.query, self.handles = ctypes.WinDLL("pdh"), ctypes.c_void_p(), {}
        if self.api.PdhOpenQueryW(None, None, ctypes.byref(self.query)):
            raise OSError("no performance counters")
        for name, path in self.PATHS.items():
            handle = ctypes.c_void_p()
            if not self.api.PdhAddEnglishCounterW(self.query, ctypes.c_wchar_p(path), None, ctypes.byref(handle)):
                self.handles[name] = handle
        self.api.PdhCollectQueryData(self.query)

    def look(self):
        self.api.PdhCollectQueryData(self.query)

    def one(self, name: str) -> float | None:
        value = self.Value()
        if name not in self.handles or self.api.PdhGetFormattedCounterValue(self.handles[name], self.DOUBLE, None, ctypes.byref(value)) or value.status > 1:
            return None
        return value.number

    def each(self, name: str) -> dict[str, float]:
        """{"0 C:": value}, one for each disk"""
        if name not in self.handles:
            return {}
        size, count = ctypes.c_uint32(0), ctypes.c_uint32(0)
        ask = self.api.PdhGetFormattedCounterArrayW
        if ask(self.handles[name], self.DOUBLE, ctypes.byref(size), ctypes.byref(count), None) & 0xFFFFFFFF != self.MORE or not size.value:
            return {}
        room = ctypes.create_string_buffer(size.value)
        if ask(self.handles[name], self.DOUBLE, ctypes.byref(size), ctypes.byref(count), room):
            return {}
        items = ctypes.cast(room, ctypes.POINTER(self.Item))
        return {items[i].name: items[i].value.number for i in range(count.value) if items[i].value.status <= 1 and items[i].name != "_Total"}


Counters.Item._fields_ = [("name", ctypes.c_wchar_p), ("value", Counters.Value)]


# -------------------------------------------------------------------- both

class Meter:
    """Compares each look with the one before"""

    def __init__(self, clock=time.monotonic, proc=Path("/proc"), real=real_disk):
        self._clock, self._proc, self._real, self._last, self._counters = clock, proc, real, None, None
        if WIN:
            try:
                self._counters = Counters()
            except (OSError, AttributeError):
                pass
        elif LINUX:
            self._last = self._read()

    def _read(self):
        def text(name):
            try:
                return (self._proc / name).read_text(errors="replace")
            except OSError:
                return ""
        return self._clock(), parse_diskstats(text("diskstats"), self._real), parse_faults(text("vmstat"))

    def look(self, ghz: float | None = None, top: float | None = None) -> Live:
        """ghz, top: speed of the processor now and at most, where known"""
        out = Live(clock=min(100.0, 100 * ghz / top) if ghz and top else None)
        if self._counters:
            c = self._counters
            c.look()
            read, write, idle = c.each("read"), c.each("write"), c.each("idle")
            out.disks = [DiskNow(n, max(0.0, read[n]), max(0.0, write.get(n, 0.0)), min(100.0, max(0.0, 100 - idle[n])) if n in idle else None) for n in sorted(read)]
            out.faults, out.clock = c.one("faults"), c.one("clock")
        elif LINUX:
            now = self._read()
            (t0, disks, faults), self._last = self._last, now
            dt = now[0] - t0
            if dt <= 0:
                return out
            for name, new in now[1].items():
                old = disks.get(name, new)            # just plugged in
                d = [max(0, a - b) for a, b in zip(new, old)]
                out.disks.append(DiskNow(name, d[0] / dt, d[1] / dt, min(100.0, d[2] / dt / 10)))
            if faults is not None and now[2] is not None:
                out.faults = max(0, now[2] - faults) / dt
        else:
            c = psutil.disk_io_counters()
            now = (self._clock(), c.read_bytes, c.write_bytes) if c else None
            if now and self._last and now[0] > self._last[0]:
                out.disks = [DiskNow("", *(max(0, a - b) / (now[0] - self._last[0]) for a, b in zip(now[1:], self._last[1:])))]
            self._last = now
        return out


CPU, DISK, NET, MEMORY = "cpu", "disk", "net", "memory"


def tight(cpu: float, busy: float | None, net: float | None, memory: float, faults: float | None) -> str:
    """What holds the computer back at the moment, or "". All are averages of some seconds, in percent."""
    if memory >= 92 or (memory >= 80 and (faults or 0) >= 300):
        return MEMORY                                 # first, because it also keeps the disk busy
    if cpu >= 90:
        return CPU
    if (busy or 0) >= 90:
        return DISK
    return NET if (net or 0) >= 90 else ""
