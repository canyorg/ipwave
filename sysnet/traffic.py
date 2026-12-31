"""How much each app sent to and received from each address, kept per day on this computer.

Linux counts bytes per TCP connection, so those amounts are close to exact. Missing are
connections that open and close between two looks, and the last seconds of others.
UDP (QUIC) has no counters without root. What the adapter carried beyond the counted
connections is known in total only, so it gets a line of its own instead of a guess.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

from .conns import Snapshot

OTHER = "udp"                # in place of an address: UDP and whatever else cannot be divided
REST = "rest"                # many small addresses together
KEEP_DAYS, MOST = 90, 400    # files, addresses per day
HEADERS, REPLIES = 0.06, 0.04


@dataclass
class Row:
    """One line of the report; several addresses, apps or countries may stand in it."""
    down: float = 0
    up: float = 0
    sites: dict = field(default_factory=lambda: defaultdict(float))      # name -> bytes
    ips: dict = field(default_factory=lambda: defaultdict(float))
    apps: dict = field(default_factory=lambda: defaultdict(float))
    countries: dict = field(default_factory=lambda: defaultdict(float))

    @property
    def total(self) -> float:
        return self.down + self.up


class TrafficLog:
    def __init__(self, folder: Path, today=date.today):
        self.folder, self._today = Path(folder) / "traffic", today
        self._lock, self._dirty = threading.Lock(), False
        self.day, self.data, self.names = "", {}, {}
        self._open()

    # -- writing

    def _open(self):
        self.day = self._today().isoformat()
        self.data, self.names = self._read(self.day)

    def _read(self, day: str) -> tuple[dict, dict]:
        """({address: {app: [down, up]}}, {address: site})"""
        try:
            raw = json.loads((self.folder / f"{day}.json").read_text(encoding="utf-8"))
            data = {str(ip): {str(a): [int(v[0]), int(v[1])] for a, v in apps.items()}
                    for ip, apps in raw["bytes"].items()}
            return data, {str(k): str(v) for k, v in raw["names"].items()}
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
            return {}, {}

    def add(self, snap: Snapshot | None):
        """Books what one look at the connections found."""
        if not snap or not snap.rated or not snap.seconds:
            return
        with self._lock:
            if self._today().isoformat() != self.day:
                self._write()
                self._open()
            for f in snap.flows:
                if f.down is not None:
                    self._book(f.ip, f.app, f.down * snap.seconds, (f.up or 0) * snap.seconds)
            seen = [sum(getattr(f, side) or 0 for f in snap.flows) for side in ("down", "up")]
            # The adapter also counts packet headers and confirmations, which belong to nobody.
            extra = (seen[0] * HEADERS + seen[1] * REPLIES, seen[1] * HEADERS + seen[0] * REPLIES)
            hidden = [max(0, snap.unseen.get(side, 0) - e) * snap.seconds for side, e in zip(("down", "up"), extra)]
            if sum(hidden) > 5000:                     # below that it is only the ping and DNS
                apps = {f.app for f in snap.udp() if f.app}
                self._book(OTHER, apps.pop() if len(apps) == 1 else "", *hidden)

    def _book(self, ip: str, app: str, down: float, up: float):
        if down + up >= 1:
            old = self.data.setdefault(ip, {}).setdefault(app, [0, 0])
            old[0] += round(down)
            old[1] += round(up)
            self._dirty = True

    def nameless(self, least=10_000) -> list[str]:
        """Addresses worth a name that have none yet"""
        with self._lock:
            return [ip for ip, apps in self.data.items() if ip not in self.names and ip not in (OTHER, REST)
                    and sum(map(sum, apps.values())) >= least]

    def name(self, ip: str, site: str):
        with self._lock:
            if site and self.names.get(ip) != site:
                self.names[ip], self._dirty = site, True

    def save(self):
        with self._lock:
            self._write()

    def _write(self):
        if not self._dirty:
            return
        if len(self.data) > 2 * MOST:                  # keep the file small: join the smallest ones
            order = sorted(self.data, key=lambda ip: -sum(map(sum, self.data[ip].values())))
            for ip in order[MOST:]:
                if ip not in (OTHER, REST):
                    for app, (down, up) in self.data.pop(ip).items():
                        self._book(REST, app, down, up)
        names = {ip: n for ip, n in self.names.items() if ip in self.data}
        try:
            self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = self.folder / f"{self.day}.json"
            tmp = path.with_suffix(".tmp")
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
                json.dump({"bytes": self.data, "names": names}, f, ensure_ascii=False)
            os.replace(tmp, path)
            self._dirty = False
            for old in self._days()[:-KEEP_DAYS]:
                (self.folder / f"{old}.json").unlink(missing_ok=True)
        except OSError:
            pass

    def clear(self):
        with self._lock:
            for day in self._days():
                try:
                    (self.folder / f"{day}.json").unlink(missing_ok=True)
                except OSError:
                    pass
            self.data, self.names, self._dirty = {}, {}, False

    # -- reading

    def _days(self) -> list[str]:
        try:
            return sorted(p.stem for p in self.folder.glob("*.json") if re.fullmatch(r"\d{4}-\d\d-\d\d", p.stem))
        except OSError:
            return []

    def report(self, days: int = 1, by: str = "site", country=lambda ip: "") -> list[tuple[str, Row]]:
        """Most traffic first. days: 1 is today only, 0 everything. by: site, ip, app or country"""
        first = (self._today() - timedelta(days=days - 1)).isoformat() if days else ""
        parts = [self._read(d) for d in self._days() if d >= first and d != self.day]
        with self._lock:
            if self.day >= first:
                parts.append(({ip: {a: list(v) for a, v in apps.items()} for ip, apps in self.data.items()},
                              dict(self.names)))
        rows: dict[str, Row] = defaultdict(Row)
        names: dict[str, str] = {}
        for _, some in parts:                          # a later day knows better
            names.update(some)
        for data, own in parts:
            for ip, apps in data.items():
                site = own.get(ip) or names.get(ip, "")
                place = country(ip) if ip not in (OTHER, REST) else ""
                for app, (down, up) in apps.items():
                    key = {"site": site or ip, "ip": ip, "app": app,
                           "country": place or (ip if ip in (OTHER, REST) else "")}[by]
                    row, n = rows[key], down + up
                    row.down += down
                    row.up += up
                    row.sites[site or (ip if ip in (OTHER, REST) else "")] += n
                    row.ips["" if ip in (OTHER, REST) else ip] += n
                    row.apps[app] += n
                    row.countries[place] += n
        return sorted(rows.items(), key=lambda r: -r[1].total)

    def since(self) -> datetime | None:
        """The first day on record"""
        days = self._days()
        return datetime.fromisoformat(days[0]) if days else None


def largest(values: dict) -> tuple[str, int]:
    """(name with the most bytes, how many others there are)"""
    named = {k: v for k, v in values.items() if k}
    return (max(named, key=named.get), len(named) - 1) if named else ("", 0)


def to_csv(rows: list[tuple[str, Row]]) -> str:
    def safe(names) -> str:
        text = " ".join(sorted(n for n in names if n))
        return "'" + text if text[:1] in tuple("=+-@") else text       # not a spreadsheet formula
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["sites", "ips", "apps", "countries", "download_bytes", "upload_bytes", "total_bytes"])
    for _, r in rows:
        w.writerow([safe(r.sites), safe(r.ips), safe(r.apps), safe(r.countries), round(r.down), round(r.up),
                    round(r.total)])
    return out.getvalue()
