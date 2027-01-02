"""How risky is an address? 1 (nothing known against it) to 10 (known as dangerous).

The lists are downloaded once a day and compared on this computer, so nobody
learns which addresses it talks to.

- IPsum counts on how many of 30+ public blacklists an address is.
- Spamhaus DROP names whole networks that criminals run or have hijacked.
- C2IntelFeeds names servers of the last 30 days that answered like the control server of an attack tool.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import ssl
import threading
import time
from array import array
from bisect import bisect_left, bisect_right
from pathlib import Path

from . import net

SOURCES = {"ipsum.txt": ("raw.githubusercontent.com", "/stamparm/ipsum/master/ipsum.txt"),
           "drop4.txt": ("www.spamhaus.org", "/drop/drop_v4.json"),
           "drop6.txt": ("www.spamhaus.org", "/drop/drop_v6.json"),
           "c2.txt": ("raw.githubusercontent.com", "/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv")}
MAX_AGE = 20 * 3600
MAX_SIZE = 12_000_000
BY_COUNT = {1: 4, 2: 5, 3: 7, 4: 8, 5: 9}          # 6 lists and more: 10
DANGER = 7                                         # red, and worth a notification
PLAIN = {21, 23, 25, 80, 110, 143, 8080}           # normally without encryption
USUAL = PLAIN | {22, 53, 123, 443, 465, 587, 853, 993, 995, 5222, 5223, 5228, 8443}


def download(host: str, path: str) -> str:
    conn = http.client.HTTPSConnection(host, timeout=20, context=ssl.create_default_context())
    try:
        net.connect(conn)
        conn.request("GET", path, headers=net.UA)
        res = conn.getresponse()
        body = res.read(MAX_SIZE + 1)
    finally:
        conn.close()
    if res.status != 200 or len(body) > MAX_SIZE:
        raise OSError(f"{host}: HTTP {res.status}, {len(body)} bytes")
    return body.decode("ascii", "replace")


def parse_ipsum(text: str) -> tuple[array, bytes]:
    """Sorted addresses as numbers, and the number of lists for each"""
    rows = []
    for line in text.splitlines():
        m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)\.(\d+)\s+(\d+)\s*", line)
        if m:
            a, b, c, d, n = map(int, m.groups())
            if max(a, b, c, d) < 256:
                rows.append(((a << 24 | b << 16 | c << 8 | d), min(n, 255)))
    rows.sort()
    return array("L", (r[0] for r in rows)), bytes(r[1] for r in rows)


def parse_drop(text: str) -> list[tuple[int, int]]:
    """Sorted (first, last) address of each network"""
    out = []
    for line in text.splitlines():
        try:
            area = ipaddress.ip_network(json.loads(line)["cidr"])
        except (ValueError, KeyError, TypeError):
            continue
        out.append((int(area.network_address), int(area.broadcast_address)))
    return sorted(out)


def parse_c2(text: str) -> frozenset[int]:
    """Lines like '203.0.113.7,Possible Cobaltstrike C2 IP'"""
    out = set()
    for line in text.splitlines()[:200_000]:
        m = re.match(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(,|\s*$)", line)
        if m and max(parts := [int(x) for x in m.groups()[:4]]) < 256:
            number = parts[0] << 24 | parts[1] << 16 | parts[2] << 8 | parts[3]
            if ipaddress.ip_address(number).is_global:
                out.add(number)
    return frozenset(out)


PARSERS = {"ipsum.txt": lambda text: parse_ipsum(text)[0], "drop4.txt": parse_drop, "drop6.txt": parse_drop, "c2.txt": parse_c2}


class Lists:
    def __init__(self, folder: Path, get=download, clock=time.time):
        self.folder, self._get, self._clock = Path(folder) / "lists", get, clock
        self._ips, self._counts = array("L"), b""
        self._drop: dict[int, list] = {4: [], 6: []}
        self._c2: frozenset[int] = frozenset()
        self._busy, self._next, self._loaded = False, 0.0, False

    @property
    def ready(self) -> bool:
        return len(self._ips) > 0

    def refresh(self, wait=False):
        """Loads the lists, and downloads new ones once a day, in the background."""
        if self._busy or self._clock() < self._next:
            return
        self._busy = True
        work = threading.Thread(target=self._work, daemon=True)
        work.start()
        if wait:
            work.join()

    def _work(self):
        failed = False
        try:
            if not self._loaded:
                self._load()
            self.folder.mkdir(parents=True, exist_ok=True)
            fresh = False
            for name, source in SOURCES.items():
                path = self.folder / name
                try:
                    if 0 <= self._clock() - path.stat().st_mtime < MAX_AGE:
                        continue
                except OSError:
                    pass
                try:
                    text = self._get(*source)
                    if not PARSERS[name](text):
                        raise ValueError("not a list")      # an error page must not replace it
                    tmp = path.with_suffix(".new")
                    tmp.write_text(text, encoding="utf-8")
                    os.replace(tmp, path)
                    os.utime(path, (self._clock(),) * 2)
                    fresh = True
                except (OSError, ValueError, http.client.HTTPException):
                    failed = True
            if fresh:
                self._load()
        except OSError:
            failed = True
        finally:
            self._next = self._clock() + (900 if failed else 3600)
            self._busy = False

    def _load(self):
        def read(name):
            try:
                return (self.folder / name).read_text(encoding="utf-8")
            except (OSError, ValueError):
                return ""
        self._ips, self._counts = parse_ipsum(read("ipsum.txt"))
        self._drop = {4: parse_drop(read("drop4.txt")), 6: parse_drop(read("drop6.txt"))}
        self._c2 = parse_c2(read("c2.txt"))
        self._loaded = True

    def look_up(self, ip: str) -> tuple[int, bool]:
        """(on how many blacklists, in a network from Spamhaus DROP)"""
        a = ipaddress.ip_address(ip)
        number, count = int(a), 0
        ips, counts = self._ips, self._counts
        if a.version == 4:
            i = bisect_left(ips, number)
            if i < len(ips) and i < len(counts) and ips[i] == number:
                count = counts[i]
        areas = self._drop[a.version]
        i = bisect_right(areas, (number, 1 << 129)) - 1
        return count, i >= 0 and areas[i][0] <= number <= areas[i][1]

    def control(self, ip: str) -> bool:
        """Seen lately as the control server of an attack tool?"""
        a = ipaddress.ip_address(ip)
        return a.version == 4 and int(a) in self._c2

    def score(self, ip: str, port: int, known: bool = True) -> tuple[int | None, list[tuple]]:
        """(1 to 10, reasons); None for the home network and while there are no lists.

        known: somebody could be named as the owner.
        """
        if not ipaddress.ip_address(ip).is_global or not self.ready:
            return None, []
        count, drop = self.look_up(ip)
        reasons, value = [], 1
        if drop:
            reasons.append(("r_drop", 0))
            value = 10
        if self.control(ip):
            reasons.append(("r_c2", 0))
            value = 10
        if count:
            reasons.append(("r_lists", count))
            value = max(value, BY_COUNT.get(count, 10))
        extra = [("r_owner", 0)] * (not known) + [("r_plain", port)] * (port in PLAIN) \
            + [("r_port", port)] * (port not in USUAL)
        return min(10, value + len(extra)) if value < 4 else value, reasons + extra


def color(value: int) -> str:
    """Green over yellow to red"""
    stops = ((1, (74, 222, 128)), (5, (250, 204, 21)), (DANGER, (251, 113, 90)), (10, (239, 68, 68)))
    value = min(max(value, 1), 10)
    for (a, low), (b, high) in zip(stops, stops[1:]):
        if value <= b:
            part = (value - a) / (b - a)
            return "#" + "".join(f"{round(x + (y - x) * part):02x}" for x, y in zip(low, high))
    return "#ef4444"
