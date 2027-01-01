"""How warm and how busy was the processor, over days and months? Kept on this computer only. No Qt."""
from __future__ import annotations

import csv
import io
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

SLOT = 600                              # seconds per entry
EDGES = (50, 60, 70, 80, 90)            # °C; the time spent between them
LOAD_EDGES = (10, 25, 50, 75, 90)       # percent of the whole processor
MEMORY_EDGES = (25, 50, 70, 80, 90)     # percent of the whole memory
FAN_EDGES = (1, 2000, 3000, 4000, 5000) # turns per minute
KEEP = 13                               # months


@dataclass
class Part:
    """Some stretch of time put together"""
    start: float = 0.0
    seconds: float = 0.0
    degrees: float = 0.0                # degree seconds, or percent seconds
    low: float = float("inf")
    high: float = 0.0
    spent: list = field(default_factory=lambda: [0.0] * (len(EDGES) + 1))

    @property
    def mean(self) -> float:
        return self.degrees / self.seconds if self.seconds else 0.0

    def add(self, seconds, degrees, low, high, spent):
        self.seconds += seconds
        self.degrees += degrees
        self.low, self.high = min(self.low, low), max(self.high, high)
        self.spent = [a + b for a, b in zip(self.spent, spent)]


def band(temp: float, edges=EDGES) -> int:
    return sum(temp >= e for e in edges)


class HeatLog:
    def __init__(self, folder: Path, clock=time.time, name="heat", edges=EDGES):
        self.folder, self.edges, self._clock, self._lock = Path(folder) / name, edges, clock, threading.Lock()
        self._last, self._dirty = None, False
        self.month = self._month(clock())
        self.data = self._read(self.month)

    @staticmethod
    def _month(moment: float) -> str:
        return datetime.fromtimestamp(moment).strftime("%Y-%m")

    def _read(self, month: str) -> dict[int, list]:
        try:
            raw = json.loads((self.folder / f"{month}.json").read_text(encoding="utf-8"))
            out = {int(k): [float(x) for x in v] for k, v in raw.items()}
            return {k: v for k, v in out.items() if len(v) == 4 + len(EDGES) + 1}
        except (OSError, ValueError, TypeError, AttributeError):
            return {}

    def add(self, temp: float | None):
        """One reading. It counts for the time since the last one, but not for a sleep in between."""
        now = self._clock()
        gap = now - self._last if self._last else 0
        self._last = now
        if temp is None or not 0 < gap <= 30:
            return
        with self._lock:
            if self._month(now) != self.month:
                self._write()
                self.month = self._month(now)
                self.data = self._read(self.month)
            v = self.data.setdefault(int(now // SLOT), [0.0, 0.0, temp, temp] + [0.0] * (len(EDGES) + 1))
            v[0] += gap
            v[1] += gap * temp
            v[2], v[3] = min(v[2], temp), max(v[3], temp)
            v[4 + band(temp, self.edges)] += gap
            self._dirty = True

    def save(self):
        with self._lock:
            self._write()

    def _write(self):
        if not self._dirty:
            return
        try:
            self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = self.folder / f"{self.month}.json"
            tmp = path.with_suffix(".tmp")
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
                json.dump({k: [round(x, 1) for x in v] for k, v in self.data.items()}, f, separators=(",", ":"))
            os.replace(tmp, path)
            self._dirty = False
            for old in self._months()[:-KEEP]:
                (self.folder / f"{old}.json").unlink(missing_ok=True)
        except OSError:
            pass

    def _months(self) -> list[str]:
        try:
            return sorted(p.stem for p in self.folder.glob("*.json") if re.fullmatch(r"\d{4}-\d\d", p.stem))
        except OSError:
            return []

    def clear(self):
        with self._lock:
            for month in self._months():
                (self.folder / f"{month}.json").unlink(missing_ok=True)
            self.data, self._dirty = {}, False

    def report(self, days: int, step: int) -> tuple[Part, list[Part]]:
        """(everything together, one part per step seconds) for the last days; times with the computer off are missing"""
        now = self._clock()
        first = now - days * 86400
        slots: dict[int, list] = {}
        for month in self._months():
            if self._month(first) <= month != self.month:
                slots.update(self._read(month))
        with self._lock:
            slots.update({k: list(v) for k, v in self.data.items()})
        away = -datetime.fromtimestamp(now).astimezone().utcoffset().total_seconds()      # days begin at local midnight
        total, parts = Part(start=first), {}
        for k in sorted(slots):
            start = k * SLOT
            if start + SLOT <= first or start > now:
                continue
            seconds, degrees, low, high, *spent = slots[k]
            key = int((start - away) // step)
            for part in (total, parts.setdefault(key, Part(start=key * step + away))):
                part.add(seconds, degrees, low, high, spent)
        return total, list(parts.values())


def load_log(folder: Path, clock=time.time) -> HeatLog:
    """The same record for the use of the processor in percent"""
    return HeatLog(folder, clock, "load", LOAD_EDGES)


def memory_log(folder: Path, clock=time.time) -> HeatLog:
    return HeatLog(folder, clock, "memory", MEMORY_EDGES)


def fan_log(folder: Path, clock=time.time) -> HeatLog:
    return HeatLog(folder, clock, "fan", FAN_EDGES)


# ------------------------------------------------------------- the report as a file

def _stamp(moment: float) -> str:
    return datetime.fromtimestamp(moment).strftime("%Y-%m-%d %H:%M")


FIELDS = (("cpu", "percent", LOAD_EDGES), ("temperature", "c", EDGES), ("memory", "percent", MEMORY_EDGES), ("fan", "rpm", FAN_EDGES))


def joined(records: list[list[Part]]) -> list[tuple[float, list[Part | None]]]:
    """(start, one part per record or None), oldest first"""
    by_start = [{p.start: p for p in parts} for parts in records]
    return [(start, [d.get(start) for d in by_start]) for start in sorted(set().union(*by_start))]


def to_csv(records: list[list[Part]]) -> str:
    """records in the order of FIELDS"""
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["time", "minutes_measured"] + [f"{name}_{what}_{unit}" for name, unit, _ in FIELDS for what in ("average", "highest", "lowest")])
    for start, row in joined(records):
        cells = [x for p in row for x in ((round(p.mean, 1), round(p.high, 1), round(p.low, 1)) if p else ("", "", ""))]
        w.writerow([_stamp(start), round(max(p.seconds for p in row if p) / 60, 1), *cells])
    return out.getvalue()


def to_json(reports: list[tuple[Part, list[Part]]], days: int, **facts) -> str:
    """reports in the order of FIELDS; facts: what else belongs into the file, like the name of the processor"""
    def card(p: Part | None, edges=()) -> dict | None:
        if not p or not p.seconds:
            return None
        out = {"average": round(p.mean, 1), "highest": round(p.high, 1), "lowest": round(p.low, 1)}
        if edges:
            names = [f"below {edges[0]}", *(f"{a} to {b}" for a, b in zip(edges, edges[1:])), f"{edges[-1]} or more"]
            out |= {"hours_measured": round(p.seconds / 3600, 2), "hours_in_range": {n: round(s / 3600, 2) for n, s in zip(names, p.spent)}}
        return out
    names = [f"{name}_{unit}" for name, unit, _ in FIELDS]
    return json.dumps({"made_by": "SysNet Monitoring", **facts, "days": days,
                       **{n: card(total, f[2]) for n, f, (total, _) in zip(names, FIELDS, reports)},
                       "points": [{"time": _stamp(start), **{n: card(p) for n, p in zip(names, row)}}
                                  for start, row in joined([parts for _, parts in reports])]}, indent=2, ensure_ascii=False)
