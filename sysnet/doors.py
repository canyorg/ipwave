"""Programs that wait for others to connect: open ports, and who can reach them. Only reads. No Qt."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

import psutil

from . import block, conns
from .probe import LINUX, run

NAMES = {**conns.SERVICES, 23: "Telnet", 67: "DHCP", 68: "DHCP", 111: "rpcbind", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 445: "SMB", 546: "DHCPv6",
         631: "IPP", 1716: "KDE Connect", 1900: "SSDP", 2049: "NFS", 2375: "Docker API", 3306: "MySQL", 3702: "WS-Discovery", 5353: "mDNS", 5355: "LLMNR",
         5357: "WSD", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 7680: "Windows Update", 9200: "Elasticsearch", 11211: "memcached", 27017: "MongoDB"}
NAKED = {23, 2375, 5900, 6379, 9200, 11211, 27017}      # often open without a password, or the password travels in the clear
SELF, NETWORK = "self", "network"
MOST = 2000


@dataclass
class Door:
    proto: str
    port: int
    app: str = ""
    pid: int = 0
    user: str = ""
    exe: str = ""
    unit: str = ""
    addresses: list[str] = field(default_factory=list)
    reach: str = SELF                    # only this computer, or also others in the network

    @property
    def service(self) -> str:
        return NAMES.get(self.port, "")

    @property
    def naked(self) -> bool:
        return self.reach == NETWORK and self.proto == "TCP" and self.port in NAKED

    @property
    def flow(self) -> conns.Flow:
        """For the window with the details of a program"""
        return conns.Flow(self.app, "", "", 0, pid=self.pid, exe=self.exe, user=self.user, unit=self.unit)


def split(text: str) -> tuple[str, int]:
    """'*:22', '[::]:80', '127.0.0.53%lo:53' -> (address, port); port 0 when it is none"""
    host, _, port = text.rpartition(":")
    host = host.strip("[]").split("%")[0]
    if not re.fullmatch(r"[0-9]{1,5}", port):
        return "", 0
    try:
        return "*" if host == "*" else str(ipaddress.ip_address(host)), int(port)
    except ValueError:
        return "", 0


def reach(host: str) -> str:
    if host == "*":
        return NETWORK
    ip = ipaddress.ip_address(host)
    return SELF if (getattr(ip, "ipv4_mapped", None) or ip).is_loopback else NETWORK


def put(found: dict, proto: str, host: str, port: int, app: str, pid: int, **more):
    d = found.setdefault((proto, port, app, pid), Door(proto, port, app, pid, **more))
    if host not in d.addresses:
        d.addresses.append(host)
    if reach(host) == NETWORK:
        d.reach = NETWORK


def parse(text: str, cards: dict | None = None) -> list[Door]:
    """ss -tulnpeHO. cards: program, user and service of each process, from the full view"""
    found: dict = {}
    for line in block.tidy_ss(text).splitlines()[:MOST]:
        proto, _, rest = line.partition(" ")
        m = conns._LINE.match(rest.strip())
        host, port = split(m[1]) if m else ("", 0)
        if proto not in ("tcp", "udp") or not port:
            continue
        before, _, after = m[5].partition(" cgroup:")
        unit = after.split(" ")[0] if after.startswith("/") else ""
        uid = re.findall(r"(?<!\S)uid:(\d+)", before)
        pid = int(m[4] or 0)
        card = (cards or {}).get(str(pid)) or {}
        put(found, proto.upper(), host, port, m[3] or conns.unit_name(unit), pid, user=card.get("user") or (uid[-1] if uid else "0"),
            exe=card.get("exe") or conns.Connections._exe(pid), unit=card.get("unit") or unit)
    return list(found.values())


def from_psutil() -> list[Door]:
    found, names = {}, {}
    for c in psutil.net_connections("inet")[:20 * MOST]:
        udp = c.type == 2
        if c.raddr or not c.laddr or (c.status != psutil.CONN_LISTEN and not udp):
            continue
        if c.pid not in names:
            name = exe = user = ""
            try:
                p = psutil.Process(c.pid) if c.pid else None
                name = p.name().removesuffix(".exe") if p else ""
                exe, user = p.exe() if p else "", (p.username() if p else "").rsplit("\\", 1)[-1]
            except (psutil.Error, OSError):
                pass
            names[c.pid] = name, exe, user
        name, exe, user = names[c.pid]
        put(found, "UDP" if udp else "TCP", split(f"[{c.laddr.ip}]:{c.laddr.port}")[0] or "*", c.laddr.port, name, c.pid or 0, exe=exe, user=user)
    return list(found.values())


def brief(d: Door) -> bool:
    """A program that only waits for the answer to its own question, for example of a DNS server"""
    return d.proto == "UDP" and d.port >= 32768


def look() -> tuple[list[Door], int]:
    """(open ports, those that anybody can reach first; number of ports left out because they exist only for a moment)"""
    if LINUX:
        view = conns.ask_full_view()
        found = parse(view["listening"], view.get("processes")) if view and isinstance(view.get("listening"), str) else parse(run("ss", "-tulnpeHO"))
    else:
        found = from_psutil()
    stay = [d for d in found if not brief(d)]
    stay.sort(key=lambda d: (not d.naked, d.reach != NETWORK, d.proto, d.port, d.app.lower()))
    return stay, len(found) - len(stay)
