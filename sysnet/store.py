"""IP history, speed tests and data totals, kept in small files on this computer only."""
from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path


class _JsonFile:
    def __init__(self, path: Path, empty):
        self.path = Path(path)
        try:
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.data = empty
        if type(self.data) is not type(empty):
            self.data = empty

    def save(self):
        """Write to a side file first, so a crash cannot leave half a file."""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600),
                           "w", encoding="utf-8") as f:
                json.dump(self.data, f, ensure_ascii=False)
            os.replace(tmp, self.path)
        except OSError:
            pass


class History(_JsonFile):
    LIMIT = 1000

    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "history.json", [])

    def record(self, ip: str, geo, vpn: bool | None, now: datetime | None = None) -> bool:
        """Add an entry when the address changed, or complete the last one."""
        last = self.data[-1] if self.data else {}
        new = last.get("ip") != ip
        if not new and (last.get("country") or not geo):
            return False
        entry = {"time": (now or datetime.now()).isoformat(timespec="seconds") if new else last["time"],
                 "ip": ip, "country": geo.country if geo else "", "city": geo.city if geo else "",
                 "isp": geo.isp if geo else "", "vpn": bool(vpn)}
        if new:
            self.data.append(entry)
            del self.data[:-self.LIMIT]
        else:
            self.data[-1] = entry
        self.save()
        return True

    def clear(self):
        self.data = []
        self.save()


class Usage(_JsonFile):
    DAYS = 400

    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "usage.json", {})

    def add(self, received: int, sent: int, now: datetime | None = None):
        if received or sent:
            day = (now or datetime.now()).strftime("%Y-%m-%d")
            old = self.data.get(day, [0, 0])
            self.data[day] = [old[0] + received, old[1] + sent]
            for k in sorted(self.data)[:-self.DAYS]:
                del self.data[k]

    def totals(self, now: datetime | None = None) -> tuple[int, int]:
        """(today, this month), received and sent together"""
        now = now or datetime.now()
        month = now.strftime("%Y-%m-")
        return (sum(self.data.get(now.strftime("%Y-%m-%d"), [0, 0])),
                sum(sum(v) for k, v in self.data.items() if k.startswith(month)))


class Reports(_JsonFile):
    """What the AI found, newest last"""
    LIMIT = 60

    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "reports.json", [])

    def add(self, report: dict, provider: str, model: str, now: datetime | None = None, keep: bool = True):
        self.data.append({"time": (now or datetime.now()).isoformat(timespec="seconds"),
                          "provider": provider, "model": model, **report})
        del self.data[:-self.LIMIT]
        self.save_if(keep)

    def save_if(self, keep: bool):
        if keep:
            self.save()

    def clear(self):
        self.data = []
        self.save()


class BrowserLog(_JsonFile):
    """Summary of the last network log of the browser: host names and amounts"""

    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "browser.json", {})

    def set(self, log: dict | None, keep: bool = True):
        self.data = log or {}
        if keep or not log:
            self.save()


class Reasons(_JsonFile):
    """Why the AI proposed a block that the user approved"""

    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "reasons.json", {})

    def get(self, target: str) -> str:
        return str(self.data.get(target, ""))

    def set(self, target: str, why: str):
        self.data[target] = why
        self.save()

    def tidy(self, targets: set[str]):
        """Forgets the reasons of blocks that are gone."""
        gone = set(self.data) - targets
        if gone:
            for t in gone:
                del self.data[t]
            self.save()


class SpeedLog(_JsonFile):
    LIMIT = 4000              # more than a year at one test every three hours

    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "speed.json", [])
        self.last: dict | None = self.data[-1] if self.data else None

    def record(self, result: dict, isp: str, vpn: bool | None, now: datetime | None = None,
               keep: bool = True):
        self.last = {"time": (now or datetime.now()).isoformat(timespec="seconds"),
                     **result, "isp": isp, "vpn": bool(vpn)}
        if not keep:          # shown on the panel, but not written down
            return
        self.data.append(self.last)
        del self.data[:-self.LIMIT]
        self.save()

    def average(self, n: int = 10) -> tuple[int, float, float]:
        """(how many tests, download, upload) over the last n"""
        last = self.data[-n:]
        if not last:
            return 0, 0.0, 0.0
        return (len(last), sum(e["down"] for e in last) / len(last),
                sum(e["up"] for e in last) / len(last))

    def clear(self):
        self.data, self.last = [], None
        self.save()
