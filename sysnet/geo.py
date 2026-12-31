"""Country of an address, from a table inside the app. Nothing is looked up on the internet.

It is the country where the address is registered or announced for. Large networks
use one address all over the world, so the nearest server can stand elsewhere.
"""
from __future__ import annotations

import ipaddress
import json
import lzma
import struct
import sys
import threading
from array import array
from bisect import bisect_right
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANGS = ("en", "tr", "de", "ru")


class Countries:
    def __init__(self, folder: Path = HERE):
        self.folder, self._tables, self._names = folder, {}, {}
        self._lock, self._started = threading.Lock(), False

    def load(self):
        """Takes a moment, so it happens in the background when first needed."""
        with self._lock:
            if self._tables:
                return
            try:
                self._names = json.loads((self.folder / "countries.json").read_text(encoding="utf-8"))
                raw = lzma.decompress((self.folder / "geo.xz").read_bytes())
                tables, at = {}, 8
                for version, count, kind in zip((4, 6), struct.unpack("<2I", raw[:8]), ("I", "Q")):
                    starts = array(kind)
                    size = starts.itemsize * count
                    starts.frombytes(raw[at:at + size])
                    if sys.byteorder == "big":
                        starts.byteswap()
                    tables[version] = (starts, raw[at + size:at + size + 2 * count])
                    at += size + 2 * count
                self._tables = tables
            except (OSError, ValueError, struct.error, lzma.LZMAError):
                pass

    def code(self, ip: str) -> str:
        """'DE', or "" while loading, for the home network and when unknown"""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return ""
        if not a.is_global:
            return ""
        if not self._tables:
            if not self._started:
                self._started = True
                threading.Thread(target=self.load, daemon=True).start()
            return ""
        starts, codes = self._tables[a.version]
        i = bisect_right(starts, int(a) >> (0 if a.version == 4 else 64)) - 1
        found = codes[2 * i:2 * i + 2].decode("ascii") if i >= 0 else ""
        return "" if found == "--" else found

    def name(self, code: str, lang: str = "en") -> str:
        names = self._names.get(code)
        return names[LANGS.index(lang) if lang in LANGS else 0] if names else code
