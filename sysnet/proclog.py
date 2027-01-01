"""Which program kept the computer busy, and when? Ten minutes per entry, on this computer only. No Qt."""
from __future__ import annotations

import json
import os
import re
import threading
import time
from datetime import date, datetime, timedelta
from pathlib import Path

from .sysinfo import Process, group

SLOT, KEEP_DAYS = 600, 92
MOST = 12                       # programs per entry and order; the rest is small


class ProgramLog:
    """{slot: [seconds watched, {program: [processor share x seconds, bytes x seconds]}]} in one file per day"""

    def __init__(self, folder: Path, clock=time.time):
        self.folder, self._clock, self._lock = Path(folder) / "busy", clock, threading.Lock()
        self._last, self._dirty = None, False
        self.day = self._day(clock())
        self.data = self._read(self.day)

    @staticmethod
    def _day(moment: float) -> str:
        return datetime.fromtimestamp(moment).strftime("%Y-%m-%d")

    def _read(self, day: str) -> dict[int, list]:
        try:
            raw = json.loads((self.folder / f"{day}.json").read_text(encoding="utf-8"))
            return {int(k): [float(v[0]), {str(n)[:60]: [float(x[0]), float(x[1])] for n, x in v[1].items()}] for k, v in raw.items()}
        except (OSError, ValueError, TypeError, AttributeError, IndexError, KeyError, RecursionError):
            return {}

    def add(self, processes: list[Process]):
        now = self._clock()
        gap, self._last = now - self._last if self._last else 0, now
        if not 0 < gap <= 120:                       # the first look, or a sleep in between
            return
        with self._lock:
            if self._day(now) != self.day:
                self._write()
                self.day = self._day(now)
                self.data = self._read(self.day)
            entry = self.data.setdefault(int(now // SLOT), [0.0, {}])
            entry[0] += gap
            for g in group(processes):
                v = entry[1].setdefault(g.name[:60], [0.0, 0.0])
                v[0] += g.cpu * gap
                v[1] += g.memory * gap
            self._dirty = True

    def save(self):
        with self._lock:
            self._write()

    def _write(self):
        if not self._dirty:
            return
        slot = int(self._clock() // SLOT)
        for k, (seconds, programs) in self.data.items():
            if k < slot and len(programs) > 2 * MOST:       # finished: only the big ones stay
                big = {n for i in (0, 1) for n in sorted(programs, key=lambda n: -programs[n][i])[:MOST]}
                self.data[k] = [seconds, {n: v for n, v in programs.items() if n in big}]
        try:
            self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = self.folder / f"{self.day}.json"
            tmp = path.with_suffix(".tmp")
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
                json.dump({k: [round(s), {n: [round(a, 1), round(b)] for n, (a, b) in p.items()}] for k, (s, p) in self.data.items()},
                          f, ensure_ascii=False, separators=(",", ":"))
            os.replace(tmp, path)
            self._dirty = False
            first = (date.fromisoformat(self.day) - timedelta(days=KEEP_DAYS)).isoformat()
            for day in self._days():
                if day < first:
                    (self.folder / f"{day}.json").unlink(missing_ok=True)
        except OSError:
            pass

    def _days(self) -> list[str]:
        try:
            return sorted(p.stem for p in self.folder.glob("*.json") if re.fullmatch(r"\d{4}-\d\d-\d\d", p.stem))
        except OSError:
            return []

    def clear(self):
        with self._lock:
            for day in self._days():
                (self.folder / f"{day}.json").unlink(missing_ok=True)
            self.data, self._dirty = {}, False

    def report(self, start: float, end: float) -> list[tuple[str, float, float]]:
        """[(program, average share of the processor in percent, average memory in bytes)], busiest first"""
        seconds, sums = 0.0, {}
        days = [(d, None) for d in self._days() if self._day(start) <= d <= self._day(end) and d != self.day]
        with self._lock:
            now = {k: [s, {n: list(v) for n, v in p.items()}] for k, (s, p) in self.data.items()}
        for day, data in [*days, (self.day, now)]:
            for k, (s, programs) in (self._read(day) if data is None else data).items():
                if start - 1 <= k * SLOT < end:
                    seconds += s
                    for n, (a, b) in programs.items():
                        v = sums.setdefault(n, [0.0, 0.0])
                        v[0] += a
                        v[1] += b
        return sorted(((n, a / seconds, b / seconds) for n, (a, b) in sums.items()), key=lambda r: -r[1]) if seconds else []
