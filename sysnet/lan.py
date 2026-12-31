"""Which devices are in the home network? Only on request, only the own network. No Qt, no root.

One empty packet goes to every address, so that the kernel asks who has it. The answers
(hardware addresses) are then in its neighbour table. No port is scanned. Whoever answered
is asked for its name and what it is, see devices.py.
"""
from __future__ import annotations

import ipaddress
import json
import random
import re
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from . import devices
from .net import os_label
from .probe import LINUX, WIN, _skip_name, run
from .store import _JsonFile, is_number, texts

MOST = 1024                 # addresses that one look may ask
VENDORS = ("/usr/share/hwdata/oui.txt", "/usr/share/misc/oui.txt", "/usr/share/ieee-data/oui.txt")


@dataclass
class Device:
    mac: str
    ip: str
    name: str = ""
    vendor: str = ""
    kind: str = ""          # "self" or "router"
    private: bool = False   # made-up hardware address, usual on phones
    system: str = ""        # operating system, or a key of i18n ("os_…") for a kind of device
    certain: bool = False   # did the device say so itself?
    signs: list = field(default_factory=list)       # what the system was told by


def network(nic: str, ip: str):
    """The own network, at most MOST addresses around this computer; None if it is not private"""
    try:
        address = ipaddress.ip_address(ip)
        mask = next((a.netmask for a in psutil.net_if_addrs().get(nic, []) if a.address == ip), None)
        net = ipaddress.ip_network(f"{ip}/{mask or 24}", strict=False)
        if address.version != 4 or not address.is_private:
            return None
        return net if net.num_addresses <= MOST else ipaddress.ip_network(f"{ip}/24", strict=False)
    except ValueError:
        return None


def knock(net, own: str):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((own, 0))
        for i, host in enumerate(net.hosts()):
            try:
                s.sendto(b"", (str(host), 9))           # port 9 is "discard"
            except OSError:
                pass
            if i % 64 == 63:
                time.sleep(0.15)                        # the kernel asks only so many at once


def neighbours(nic: str) -> dict[str, str]:
    """{ip: mac} of everybody who answered"""
    if WIN:
        return parse_arp(run("arp", "-a"))
    try:
        rows = json.loads(run("ip", "-j", "-4", "neigh", "show", "dev", nic) or "[]")
        return {r["dst"]: r["lladdr"].lower() for r in rows
                if r.get("lladdr") and not {"FAILED", "INCOMPLETE"} & set(r.get("state", []))}
    except (ValueError, KeyError, TypeError):
        return {}


def parse_arp(text: str) -> dict[str, str]:
    found = re.findall(r"\b((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.|\b(?!\.))){4})[ \t]+((?:[0-9a-f]{2}-){5}[0-9a-f]{2})\b", text, re.I)
    return {ip: mac.lower().replace("-", ":") for ip, mac in found
            if mac.lower() != "ff-ff-ff-ff-ff-ff" and not ipaddress.ip_address(ip).is_multicast}


def gateway(nic: str = "") -> str:
    if LINUX:
        try:
            return next((r["gateway"] for r in json.loads(run("ip", "-j", "-4", "route", "show", "default", *(("dev", nic) if nic else ())) or "[]")
                         if "gateway" in r and ipaddress.ip_address(r["gateway"]).is_private), "")
        except (ValueError, TypeError):
            return ""
    m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", run("route", "print", "-4"))
    return m[1] if m else ""


def reverse_name(ip: str, server: str, port: int) -> str:
    """Asks the router (port 53) or the device itself (port 5353) for its name."""
    question = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    qid = random.randrange(65536)
    head = struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in question.split(".")) + b"\0" + struct.pack("!2H", 12, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1.2)
            s.connect((server, port))
            s.send(head + q)
            return parse_ptr(s.recv(2048), qid)
    except OSError:
        return ""


def parse_ptr(data: bytes, qid: int) -> str:
    def name(i, depth=0):
        parts = []
        while data[i] and depth < 10:
            if data[i] >= 0xC0:
                return parts + name((data[i] & 0x3F) << 8 | data[i + 1], depth + 1)
            parts.append(data[i + 1:i + 1 + data[i]].decode("utf-8", "replace"))
            i += data[i] + 1
        return parts
    try:
        rid, flags, qd, an, _, _ = struct.unpack("!6H", data[:12])
        if rid not in (qid, 0) or not flags & 0x8000 or not an:
            return ""
        i = 12
        for _ in range(qd):
            i = _skip_name(data, i) + 4
        i = _skip_name(data, i)
        if struct.unpack("!H", data[i:i + 2])[0] != 12:
            return ""
        text = name(i + 10)[0]
        return "".join(c for c in text if c.isprintable())[:60]
    except (IndexError, struct.error, RecursionError):
        return ""


def vendors(macs: set[str], files=VENDORS) -> dict[str, str]:
    wanted = {m.replace(":", "")[:6].upper(): "" for m in macs}
    for file in files:
        try:
            with open(file, encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = re.match(r"([0-9A-F]{6})\s+\(base 16\)\s+(.+)", line)
                    if m and m[1] in wanted:
                        wanted[m[1]] = m[2].strip()[:50]
            break
        except OSError:
            continue
    return {m: wanted[m.replace(":", "")[:6].upper()] for m in macs}


def is_private(mac: str) -> bool:
    return bool(int(mac[:2], 16) & 2)


def scan(nic: str, own: str) -> list[Device] | None:
    """None: this is not a private network. An empty list: nobody can be reached."""
    net = network(nic, own)
    if not net:
        return None
    try:
        knock(net, own)
    except OSError:
        return []
    time.sleep(2)
    found, router = neighbours(nic), gateway(nic)
    found = {ip: mac for ip, mac in found.items() if ipaddress.ip_address(ip) in net}
    makers = vendors(set(found.values()))
    with ThreadPoolExecutor(16) as pool:
        said = dict(zip(found, pool.map(devices.ask, found)))
        names = dict(zip(found, pool.map(
            lambda ip: (reverse_name(ip, router, 53) if router else "") or reverse_name(ip, ip, 5353), found)))
    out = []
    for ip, mac in found.items():
        name = names[ip] or said[ip].name
        system = devices.judge(said[ip], name, makers[mac], is_private(mac), ip == router)
        out.append(Device(mac, ip, name, makers[mac], "router" if ip == router else "", is_private(mac), *system))
    mine = next((a.address for a in psutil.net_if_addrs().get(nic, []) if a.family == psutil.AF_LINK), "")
    if found and mine:
        out.append(Device(mine.lower().replace("-", ":"), own, socket.gethostname(), "", "self", is_private(mine), os_label(), True))
    return sorted(out, key=lambda d: ipaddress.ip_address(d.ip))


class Devices(_JsonFile):
    """Devices already seen, per network. A network is recognised by its router."""

    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "devices.json", {})
        for place in self.data.values():
            place["known"] = {k: e for k, e in place["known"].items() if isinstance(e, dict) and is_number(e.get("first")) and texts(e, "ip", "name", "vendor")}

    def fits(self, key, e) -> bool:
        return isinstance(e, dict) and isinstance(e.setdefault("known", {}), dict)

    def network(self, devices: list[Device]) -> str:
        return next((d.mac for d in devices if d.kind == "router"), "")

    def add(self, devices: list[Device], now=None) -> list[Device]:
        """Books a look; returns the devices that are new in a network that was looked at before."""
        key, now = self.network(devices), now or time.time()
        if not key:
            return []
        place = self.data.setdefault(key, {"watch": True, "known": {}})
        first, fresh = not place["known"], []
        for d in devices:
            entry = place["known"].get(d.mac)
            if not entry:
                entry = place["known"][d.mac] = {"first": now, "ok": first or d.kind == "self"}
                if not first and d.kind != "self":
                    fresh.append(d)
            entry.update(last=now, ip=d.ip, name=d.name or entry.get("name", ""), vendor=d.vendor)
        self.save()
        return fresh

    def known(self, key: str) -> dict:
        return self.data.get(key, {}).get("known", {})

    def trust(self, key: str, mac: str):
        if entry := self.known(key).get(mac):
            entry["ok"] = True
            self.save()

    def decided(self, key: str) -> bool:
        return key in self.data

    def decide(self, key: str, own: bool):
        """The user's answer to: is this your network?"""
        self.data.setdefault(key, {"known": {}})["watch"] = own
        self.save()

    def watched(self, key: str) -> bool:
        return bool(self.data.get(key, {}).get("watch"))

    def watch(self, key: str, on: bool):
        if key in self.data:
            self.data[key]["watch"] = on
            self.save()

    def any_watched(self) -> bool:
        return any(p.get("watch") for p in self.data.values() if isinstance(p, dict))

    def clear(self):
        self.data = {}
        self.save()
