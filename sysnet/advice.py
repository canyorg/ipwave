"""Is this speed test low, and what could help? Plain rules, no Qt and no network."""
from __future__ import annotations

from dataclasses import dataclass, field

LOW = 0.5            # below half of the usual speed
MIN_PAST = 3         # tests needed before "usual" means anything
SLOW_DOWN, SLOW_UP = 5.0, 1.0      # Mbps; slow for everybody
BLOAT_MS, HIGH_PING_MS, LOSS = 200, 150, 3

POWERSAVE_FIX = ("printf '[connection]\\nwifi.powersave = 2\\n' | sudo tee "
                 "/etc/NetworkManager/conf.d/wifi-powersave-off.conf && "
                 "sudo systemctl restart NetworkManager")


@dataclass
class Report:
    problems: list[str] = field(default_factory=list)    # keys of i18n texts
    tips: list[str] = field(default_factory=list)
    usual_down: float | None = None
    usual_up: float | None = None

    @property
    def slow(self) -> bool:
        return "p_down" in self.problems or "p_up" in self.problems


def usual(past: list[dict], key: str) -> float | None:
    """Upper quartile, so a few bad days do not become the new normal."""
    values = sorted(e[key] for e in past[-100:])
    return values[(len(values) * 3) // 4] if len(values) >= MIN_PAST else None


def assess(entry: dict, past: list[dict], expected: int = 0) -> Report:
    """Compares a test with earlier ones made in the same way (VPN on or off).

    expected: download speed in the user's contract, 0 if not given.
    """
    same = [e for e in past if bool(e.get("vpn")) == bool(entry.get("vpn"))]
    r = Report(usual_down=usual(same, "down"), usual_up=usual(same, "up"))
    want = expected or r.usual_down
    down_low = entry["down"] < want * LOW if want else False
    if down_low or (not expected and entry["down"] < SLOW_DOWN):
        r.problems.append("p_down")
    if (r.usual_up and entry["up"] < r.usual_up * LOW) or entry["up"] < SLOW_UP:
        r.problems.append("p_up")
    ping, loaded = entry.get("ping"), entry.get("loaded")
    if ping is not None and ping >= HIGH_PING_MS:
        r.problems.append("p_ping")
    if ping is not None and loaded is not None and loaded - ping >= BLOAT_MS:
        r.problems.append("p_bloat")
    if (entry.get("loss") or 0) >= LOSS:
        r.problems.append("p_loss")
    if r.problems:
        r.tips = tips(entry, r)
    return r


def tips(entry: dict, r: Report) -> list[str]:
    """Most likely and cheapest first."""
    link, out = entry.get("link") or {}, []
    wifi = link.get("kind") == "wifi"
    if wifi and link.get("powersave"):
        out.append("t_powersave")
    if wifi and link.get("weak"):
        out.append("t_signal")
    if wifi and link.get("ghz") == 2.4:
        out += ["t_usb", "t_band"]
    if link.get("kind") == "cable" and 0 < link.get("mbps", 0) <= 100 and "p_down" in r.problems \
            and (r.usual_down or 0) > 100:
        out.append("t_port")
    if entry.get("vpn"):
        out.append("t_vpn")
    if "p_bloat" in r.problems:
        out.append("t_bloat")
    out.append("t_other")
    if wifi:
        out.append("t_cable")
    out.append("t_router")
    if not wifi:
        out.append("t_provider")
    return out
