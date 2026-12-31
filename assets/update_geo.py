"""Rebuilds sysnet/geo.xz and sysnet/countries.json.

Usage: pip install babel, then python assets/update_geo.py
Country data: https://github.com/sapics/ip-location-db (geo-whois-asn-country, CC0).
Country names: Unicode CLDR, through Babel.
"""
import io
import json
import lzma
import struct
import tarfile
import urllib.request
from pathlib import Path

from babel import Locale

NAME = "geo-whois-asn-country"
OUT = Path(__file__).resolve().parent.parent / "sysnet"


def get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()


def compact(text: str, shift: int) -> list[tuple[int, str]]:
    """(first address, country) wherever the country changes; "--" for gaps"""
    out, end = [], -1
    for line in text.splitlines():
        first, last, code = line.split(",")
        first, last = int(first), int(last)
        if first != end + 1:
            out.append(((end + 1) >> shift, "--"))
        out.append((first >> shift, code))
        end = last
    if end >> shift < (1 << (32 if not shift else 64)) - 1:
        out.append(((end + 1) >> shift, "--"))
    merged = []
    for start, code in out:
        if merged and merged[-1][0] == start:       # smaller than a /64
            merged[-1] = (start, code)
        elif not merged or merged[-1][1] != code:
            merged.append((start, code))
    return merged


info = json.loads(get(f"https://registry.npmjs.org/@ip-location-db/{NAME}/latest"))
with tarfile.open(fileobj=io.BytesIO(get(info["dist"]["tarball"]))) as tar:
    parts = [compact(tar.extractfile(f"package/{NAME}-ipv{v}-num.csv").read().decode(), shift)
             for v, shift in ((4, 0), (6, 64))]
raw = struct.pack("<2I", *map(len, parts))
for rows, kind in zip(parts, "IQ"):
    raw += struct.pack(f"<{len(rows)}{kind}", *(a for a, _ in rows)) + "".join(c for _, c in rows).encode()
(OUT / "geo.xz").write_bytes(lzma.compress(raw, preset=9 | lzma.PRESET_EXTREME))
codes = sorted({c for rows in parts for _, c in rows} - {"--"})
names = {c: [Locale(lang).territories.get(c, c) for lang in ("en", "tr", "de", "ru")] for c in codes}
names["US"] = ["USA", "ABD", "USA", "США"]          # the long forms do not fit the list
(OUT / "countries.json").write_text(json.dumps(names, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
print(info["version"], *map(len, parts), len(codes), "countries")
