"""IP history, speed tests and data totals, kept in small files on this computer only."""
from __future__ import annotations

import json
import math
import os
from datetime import datetime
from pathlib import Path


def is_time(x) -> bool:
    try:
        return isinstance(x, str) and datetime.fromisoformat(x).tzinfo is None
    except ValueError:
        return False


def is_number(x, least=0.0) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) and least <= x < 1e18


def texts(entry: dict, *names: str) -> bool:
    """Are these fields texts, where they exist?"""
    return all(isinstance(entry.get(n, ""), str) for n in names)


class _JsonFile:
    """A damaged file, or one that somebody has changed, must not stop the program: what does not fit is left out."""

    def __init__(self, path: Path, empty):
        self.path = Path(path)
        try:
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            self.data = empty
        if type(self.data) is not type(empty):
            self.data = empty
        if isinstance(self.data, list):
            self.data = [e for e in self.data if isinstance(e, dict) and self.fits("", e)]
        else:
            self.data = {k: e for k, e in self.data.items() if self.fits(k, e)}

    def fits(self, key: str, entry) -> bool:
        return True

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


class Boosts(_JsonFile):
    """Settings for a faster internet that need no root: what was there before, and when something was last changed"""

    def fits(self, key, e) -> bool:
        return isinstance(e, dict) if key == "before" else key == "changed" and is_time(e)

    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "boost.json", {})
        self.before: dict = self.data.setdefault("before", {})

    @property
    def changed(self) -> datetime | None:
        return datetime.fromisoformat(self.data["changed"]) if "changed" in self.data else None

    def note(self, now: datetime | None = None):
        self.data["changed"] = (now or datetime.now()).isoformat(timespec="seconds")
        self.save()


class History(_JsonFile):
    LIMIT = 1000

    def fits(self, key, e) -> bool:
        return is_time(e.get("time")) and isinstance(e.get("ip"), str) and texts(e, "country", "city", "isp")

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

    def fits(self, key, e) -> bool:
        return isinstance(e, list) and len(e) == 2 and all(map(is_number, e))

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

    def fits(self, key, e) -> bool:
        def rows(name, *names):
            part = e.get(name, [])
            return isinstance(part, list) and all(isinstance(p, dict) and texts(p, *names) and all(n in p for n in names) for p in part)
        return (is_time(e.get("time")) and texts(e, "summary", "history", "model", "provider") and {"summary", "problems", "model"} <= set(e)
                and rows("problems", "title") and all(is_number(p.get("severity")) and texts(p, "why", "evidence", "technique", "confidence")
                                                      and all(isinstance(x, str) for n in ("fix", "verify") for x in (p.get(n) or [])) for p in e["problems"])
                and rows("reviewed", "app", "destination", "verdict", "note") and rows("actions", "kind", "target", "reason", "confidence", "done")
                and rows("improvements", "title", "why") and all(isinstance(x, str) for p in e.get("improvements", []) for x in (p.get("how") or []))
                and (e.get("grade") is None or is_number(e["grade"])) and texts(e, "grade_why")
                and isinstance(e.get("attack", {}), dict) and texts(e.get("attack", {}), "verdict", "text")
                and all(is_number(a.get("hours")) and is_number(a.get("risk")) for a in e.get("actions", []))
                and all(map(is_number, e.get("tokens") or [])) and len(e.get("tokens") or [0, 0]) == 2)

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
        if self.data and not self.whole():             # one summary: all of it or nothing
            self.data = {}

    def whole(self) -> bool:
        d = self.data
        try:
            return (isinstance(d["browser"], str) and isinstance(d["extensions"], dict) and isinstance(d.get("secure_dns") or "", str)
                    and all(d[k] is None or is_number(d[k]) for k in ("start", "end"))
                    and all(all(is_number(h[k]) for k in ("requests", "down", "up")) and isinstance(h["errors"], dict)
                            and all(isinstance(x, str) for k in ("ips", "pages", "extensions") for x in h[k]) for h in d["hosts"].values()))
        except (KeyError, TypeError, AttributeError):
            return False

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

    def fits(self, key, e) -> bool:
        link = e.get("link") or {}
        return (is_time(e.get("time")) and is_number(e.get("down")) and is_number(e.get("up")) and texts(e, "isp") and isinstance(link, dict)
                and all(e.get(n) is None or is_number(e[n]) for n in ("ping", "loaded", "loss"))
                and (not link or link.get("kind") in ("wifi", "cable") and texts(link, "signal")
                     and all(link.get(n) is None or is_number(link[n]) for n in ("ghz", "mbps"))))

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
