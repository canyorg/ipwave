"""Sums up earlier speed tests for the speed report. No Qt and no network."""
from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta

from . import advice

PARTS = (("night", 0, 6), ("morning", 6, 12), ("afternoon", 12, 18), ("evening", 18, 24))


def when(e: dict) -> datetime:
    return datetime.fromisoformat(e["time"])


def select(entries: list[dict], days: int = 0, vpn: bool | None = None,
           now: datetime | None = None) -> list[dict]:
    """days 0: all of them; vpn None: with and without"""
    start = (now or datetime.now()) - timedelta(days=days)
    return [e for e in entries if (not days or when(e) >= start)
            and (vpn is None or bool(e.get("vpn")) == vpn)]


def summary(entries: list[dict]) -> dict:
    def mean(key):
        values = [e[key] for e in entries if e.get(key) is not None]
        return sum(values) / len(values) if values else None

    down = [e["down"] for e in entries]
    return {"n": len(entries), "down": mean("down"), "low": min(down, default=None),
            "high": max(down, default=None), "up": mean("up"), "ping": mean("ping"),
            "loaded": mean("loaded")}


def groups(entries: list[dict]) -> list[tuple[str, dict]]:
    """(text key, summary): everything, VPN on and off, then the parts of the day"""
    out = [("all_tests", entries)]
    on, off = select(entries, vpn=True), select(entries, vpn=False)
    if on and off:
        out += [("vpn_on", on), ("vpn_off", off)]
    out += [(name, [e for e in entries if a <= when(e).hour < b]) for name, a, b in PARTS]
    return [(key, summary(es)) for key, es in out if es]


def slow_count(entries: list[dict], expected: int = 0) -> int:
    """Tests below half of the contract speed, or of the usual speed with the same VPN state"""
    count = 0
    for vpn in (True, False):
        same = select(entries, vpn=vpn)
        want = expected or advice.usual(same, "down") or 0
        count += sum(e["down"] < want * advice.LOW for e in same)
    return count


def to_csv(entries: list[dict]) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["time", "download_mbps", "upload_mbps", "ping_ms", "ping_under_load_ms",
                "packet_loss_percent", "isp", "vpn", "automatic"])
    for e in entries:
        isp = e.get("isp", "")
        isp = "'" + isp if isp[:1] in tuple("=+-@") else isp      # not a spreadsheet formula
        w.writerow([e["time"], e["down"], e["up"], e.get("ping"), e.get("loaded"), e.get("loss"),
                    isp, int(bool(e.get("vpn"))), int(bool(e.get("auto")))])
    return out.getvalue()
