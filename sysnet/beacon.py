"""Does a program call home like a clock? Malware asks its server for orders at fixed intervals,
but so do mail, chat and update programs. So this finds the rhythm and says what else speaks
for or against the program; it never proves anything. No Qt.
"""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field
from statistics import median

from .flowlog import OWN, Entry
from .risk import DANGER, USUAL

LOOK = 10                    # seconds between two looks, so times are only this exact
BURST = 5                    # connections closer than this belong together
SHORTEST, SHORTEST_BEAT = 25, 40         # shorter intervals cannot be told from steady traffic
ENOUGH, ENOUGH_LOOSE = 10, 30            # intervals
BAD, ODD, FINE = "bad", "odd", "fine"
CLOCKS = {53, 123, 853, 5353}            # names and time of day: regular by nature


@dataclass
class Rhythm:
    app: str
    host: str                            # site, or address where no site is known
    port: int
    proto: str
    interval: float                      # seconds, the middle one
    spread: float                        # half of the intervals differ less than this
    steady: float                        # share of the intervals close to the middle one
    open: bool                           # signals inside connections that stay open
    times: list[float]
    entry: Entry                         # one example
    ips: set = field(default_factory=set)
    verdict: str = ""
    why: list = field(default_factory=list)

    @property
    def tight(self) -> bool:
        return self.steady >= 0.8


def rhythm(times: list[float], shortest: float) -> tuple[float, float, float] | None:
    """(interval, spread, steady share) or None if there is no rhythm"""
    starts: list[float] = []
    for t in sorted(times):
        if not starts or t - starts[-1] > BURST:
            starts.append(t)
    gaps = sorted(b - a for a, b in zip(starts, starts[1:]))
    if len(gaps) < ENOUGH:
        return None
    middle = median(gaps)
    if middle < shortest:
        return None
    spread = median(abs(g - middle) for g in gaps)
    near = max(0.12 * middle, LOOK)
    steady = sum(abs(g - middle) <= near for g in gaps) / len(gaps)
    if steady >= 0.8:
        return middle, spread, steady
    # Some malware varies its interval on purpose, but it still keeps away from very short and very long ones.
    low, high = gaps[len(gaps) // 10], gaps[-1 - len(gaps) // 10]
    loose = len(gaps) >= ENOUGH_LOOSE and middle >= 1.5 * shortest and spread <= 0.3 * middle and high <= 3 * low
    return (middle, spread, steady) if loose else None


def find(entries: list[Entry]) -> list[Rhythm]:
    """Every program and place with a rhythm. entries in any order"""
    begun, beats, apps = defaultdict(list), defaultdict(list), defaultdict(set)
    for e in entries:
        place = (e.site if "." in e.site and " " not in e.site else e.ip, e.port, e.proto)
        apps[place].add(e.app)
        if e.sure:
            begun[e.app, place].append(e)
        if e.beats:
            beats[e.app, place].append(e)
    out = []
    for table, is_open in ((begun, False), (beats, True)):
        for (app, place) in list(table):
            named = apps[place] - {""}
            if not app and len(named) == 1:            # nobody else goes there
                table[named.copy().pop(), place].extend(table.pop((app, place)))
        for (app, place), some in table.items():
            times = [e.start + b for e in some for b in e.beats] if is_open else [e.start for e in some]
            if found := rhythm(times, SHORTEST_BEAT if is_open else SHORTEST):
                example = max(some, key=lambda e: (not e.guess, bool(e.exe), e.start))
                out.append(Rhythm(app, *place, *found, is_open, sorted(times), example, {e.ip for e in some}))
    return out


def judge(r: Rhythm, value: int | None, package: str | None, site: bool) -> Rhythm:
    """value: risk of the address, 1 to 10. package: "" if the program belongs to none, None if unknown.
    site: does the address have a name?"""
    e, points = r.entry, 0
    if r.app == OWN:
        r.verdict, r.why = FINE, ["b_self"]
        return r
    if value and value >= DANGER:
        points += 3
        r.why.append("b_listed")
    if (e.way in ("lan", "tunnel") or not ipaddress.ip_address(e.ip).is_global) and not points:
        r.verdict, r.why = FINE, ["b_" + (e.way if e.way == "tunnel" else "lan")]
        return r
    if r.port in CLOCKS and not points:
        r.verdict, r.why = FINE, ["b_clock"]
        return r
    for holds, n, word in ((package == "", 2, "b_loose"), (not r.app, 1, "b_noapp"), (not site, 1, "b_nosite"),
                           (r.port not in USUAL, 1, "b_port")):
        if holds:
            points += n
            r.why.append(word)
    r.verdict = BAD if points >= 3 else ODD if points else FINE
    r.why = r.why or ["b_usual"]
    return r


def order(r: Rhythm) -> tuple:
    return (BAD, ODD, FINE).index(r.verdict), not r.tight, -len(r.times)

