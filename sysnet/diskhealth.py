"""How are the disks, and when will they be full? No Qt, no root: the disk service of the desktop knows it."""
from __future__ import annotations

import json
import shutil
import time
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from .probe import WIN, clean, run
from .store import _JsonFile, is_number

SERVICE = "org.freedesktop.UDisks2"
GOOD, WEAR, BAD, UNKNOWN = "good", "wear", "bad", "unknown"


@dataclass
class Drive:
    name: str
    size: int = 0
    kind: str = ""                       # "nvme", "ssd", "hdd"
    state: str = UNKNOWN
    temp: float | None = None
    hours: float | None = None
    used: int | None = None              # percent of the life the maker expects
    spare: int | None = None             # percent of the reserve that is left
    bad: int | None = None               # damaged sectors, or errors an NVMe disk could not repair


def value(props: dict, name: str, default=None):
    v = props.get(name)
    return v.get("data", default) if isinstance(v, dict) else default


def judge(d: Drive, failing: bool | None):
    if failing or 0 < (d.spare or 0) < 10:           # some tell 0 because they do not know; a real 0 also sets the warning
        d.state = BAD
    elif (d.used or 0) >= 90 or (d.bad or 0) > 0:
        d.state = WEAR
    elif failing is False:
        d.state = GOOD


def parse_udisks(text: str, attributes=lambda path: {}) -> list[Drive]:
    try:
        objects = json.loads(text)["data"][0]
        items = sorted(objects.items())
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError):
        return []
    out = []
    for path, faces in items:
        try:
            drive = faces.get(SERVICE + ".Drive")
            if not drive or value(drive, "Optical") or value(drive, "Removable") or not value(drive, "Size"):
                continue
            ata, nvme = faces.get(SERVICE + ".Drive.Ata"), faces.get(SERVICE + ".NVMe.Controller")
            d = Drive(clean(str(value(drive, "Model") or path.rsplit("/", 1)[-1]), 60), int(value(drive, "Size")),
                      "nvme" if nvme else "hdd" if value(drive, "RotationRate") not in (0, None) else "ssd")
            face, failing = nvme or ata or {}, None
            kelvin = float(value(face, "SmartTemperature") or 0)
            d.temp = kelvin - 273.15 if 250 < kelvin < 400 else None
            if nvme and value(nvme, "SmartUpdated"):
                failing = bool(value(nvme, "SmartCriticalWarning"))
                d.hours = float(value(nvme, "SmartPowerOnHours") or 0) or None
                more = attributes(path)
                for field, name in (("used", "percent_used"), ("spare", "avail_spare"), ("bad", "media_errors")):
                    x = value(more, name)
                    setattr(d, field, int(x) if is_number(x) else None)
            elif ata and value(ata, "SmartEnabled") and value(ata, "SmartUpdated"):
                failing = bool(value(ata, "SmartFailing"))
                d.hours = float(value(ata, "SmartPowerOnSeconds") or 0) / 3600 or None
                sectors = value(ata, "SmartNumBadSectors")
                d.bad = int(sectors) if is_number(sectors) else None
            judge(d, failing)
            out.append(d)
        except (ValueError, TypeError, AttributeError, OverflowError):
            continue
    return out


def parse_windows(text: str) -> list[Drive]:
    try:
        found = json.loads(text)
        found = found if isinstance(found, list) else [found]
        return [Drive(clean(str(e["n"]), 60), int(e["s"] or 0), {3: "hdd", 4: "ssd"}.get(e["m"], ""), {0: GOOD, 1: WEAR, 2: BAD}.get(e["h"], UNKNOWN)) for e in found]
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
        return []


def drives() -> list[Drive]:
    if WIN:
        return parse_windows(run("WindowsPowerShell\\v1.0\\powershell", "-NoProfile", "-NonInteractive", "-Command",
                                 "Get-PhysicalDisk | ForEach-Object { $p = $_.CimInstanceProperties; [pscustomobject]@{ n = $_.FriendlyName; s = [int64]$_.Size; "
                                 "m = [int]$p['MediaType'].Value; h = [int]$p['HealthStatus'].Value } } | ConvertTo-Json -Compress", timeout=40))
    if not shutil.which("busctl"):
        return []

    def attributes(path: str) -> dict:
        try:
            return json.loads(run("busctl", "--json=short", "--system", "call", SERVICE, path, SERVICE + ".NVMe.Controller", "SmartGetAttributes", "a{sv}", "0", timeout=15))["data"][0]
        except (ValueError, KeyError, IndexError, TypeError):
            return {}
    return parse_udisks(run("busctl", "--json=short", "--system", "call", SERVICE, "/org/freedesktop/UDisks2",
                            "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", timeout=20), attributes)


class DiskLog(_JsonFile):
    """Once a day how full each disk was: {mount: [[day number, used, free]]}"""
    KEEP, SPAN, LEAST = 400, 30, 5

    def __init__(self, folder: Path, clock=time.time):
        super().__init__(Path(folder) / "disks.json", {})
        self._clock = clock

    def fits(self, key, e):
        return isinstance(e, list) and all(isinstance(x, list) and len(x) == 3 and all(is_number(v) for v in x) for x in e)

    def today(self) -> int:
        return date.fromtimestamp(self._clock()).toordinal()

    def add(self, disks, keep=True) -> bool:
        """True when this was the first look of the day"""
        day, new = self.today(), False
        for d in disks:
            rows = self.data.setdefault(d.path, [])
            if not rows or rows[-1][0] != day:
                rows.append([day, d.used, d.free])
                new = True
                del rows[:-self.KEEP]
        if new and keep:
            self.save()
        return new

    def rate(self, mount: str) -> tuple[float, float | None] | None:
        """(bytes more per day, days until full or None) over the last month; None: not known long enough"""
        rows = [r for r in self.data.get(mount, []) if r[0] > self.today() - self.SPAN]
        if len(rows) < 3 or rows[-1][0] - rows[0][0] < self.LEAST:
            return None
        mean_x, mean_y = sum(r[0] for r in rows) / len(rows), sum(r[1] for r in rows) / len(rows)
        slope = sum((r[0] - mean_x) * (r[1] - mean_y) for r in rows) / sum((r[0] - mean_x) ** 2 for r in rows)
        total = rows[-1][1] + rows[-1][2]
        return slope, rows[-1][2] / slope if slope > total / 20000 else None       # slower than that is as good as standing still
