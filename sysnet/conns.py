"""Which app talks to which server, address and port. No Qt in here.

Linux: the kernel's own counters (ss). Without root the kernel names your own apps and,
for everything else, the system service. The full view (see block.py) names the rest.
Windows: the counters need administrator rights, so connections have no speed there.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from queue import SimpleQueue

import psutil

from . import block
from .probe import LINUX, network_owner, run
from .sites import SiteMap

SERVICES = {20: "FTP", 21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 123: "NTP", 143: "IMAP",
            443: "HTTPS", 465: "SMTP", 587: "SMTP", 853: "DNS", 993: "IMAP", 995: "POP3", 1194: "OpenVPN",
            1935: "RTMP", 3389: "RDP", 5222: "XMPP", 5228: "Google Push", 8080: "HTTP", 8443: "HTTPS",
            51820: "WireGuard"}

# Reverse DNS names say little to most people, so well-known owners get their name.
OWNERS = {"1e100.net": "Google", "googleusercontent.com": "Google Cloud", "google.com": "Google",
          "googlebot.com": "Google", "amazonaws.com": "Amazon AWS", "cloudfront.net": "Amazon CloudFront",
          "akamaitechnologies.com": "Akamai", "akamai.net": "Akamai", "fbcdn.net": "Meta",
          "facebook.com": "Meta", "whatsapp.net": "WhatsApp", "github.com": "GitHub",
          "nflxvideo.net": "Netflix", "apple.com": "Apple", "aaplimg.com": "Apple",
          "microsoft.com": "Microsoft", "msedge.net": "Microsoft", "telegram.org": "Telegram",
          "fedoraproject.org": "Fedora", "hetzner.com": "Hetzner", "your-server.de": "Hetzner",
          "ovh.net": "OVH", "steampowered.com": "Steam", "valve.net": "Steam", "mozilla.com": "Mozilla",
          "twitter.com": "X", "twttr.com": "X", "discord.com": "Discord"}

# First word of a network's registered name -> what people call it
SHORT_OWNER = {"microsoft": "Microsoft", "microsoft-corp-msn-as-block": "Microsoft", "anthropic": "Anthropic",
               "google": "Google", "amazon": "Amazon AWS", "amazon.com": "Amazon AWS", "amazon-02": "Amazon AWS",
               "amazon-aes": "Amazon AWS", "akamai": "Akamai", "facebook": "Meta", "apple": "Apple",
               "github": "GitHub", "hetzner": "Hetzner", "ovh": "OVH", "netflix": "Netflix", "valve": "Steam"}

# These answer no reverse lookups. Published address ranges of the owners.
RANGES = [(ipaddress.ip_network(n), owner) for owner, nets in {
    "Cloudflare": "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 "
                  "108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 "
                  "162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 1.1.1.0/24 "
                  "1.0.0.0/24 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 "
                  "2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32",
    "Fastly": "151.101.0.0/16 199.232.0.0/16 146.75.0.0/17 2a04:4e42::/32",
    "Telegram": "149.154.160.0/20 91.108.4.0/22 91.108.8.0/21 91.108.16.0/21 91.108.56.0/22 "
                "2001:67c:4e8::/48 2001:b28:f23d::/48",
}.items() for n in nets.split()]


@dataclass
class Flow:
    """All connections of one app to one server and port."""
    app: str
    proto: str                  # TCP or UDP
    ip: str
    port: int
    down: float | None = 0.0    # bytes per second, None when the system does not tell
    up: float | None = 0.0
    pid: int = 0
    exe: str = ""               # program file
    user: str = ""              # name, or number while the full view is off
    unit: str = ""              # systemd service or session scope
    beside: str = ""            # with a VPN on, not inside it: "tunnel", "lan" or "bypass"
    rtt: float | None = None    # milliseconds there and back, the slowest of its connections
    parts: int = 0              # packets with data that were sent, and how many of them once more
    again: int = 0

    @property
    def system(self) -> bool:
        """Runs for the computer and not for a person"""
        return not self.app or self.unit.startswith("/system.slice/")

    @property
    def total(self) -> float:
        return (self.down or 0) + (self.up or 0)

    @property
    def address(self) -> str:
        return f"[{self.ip}]:{self.port}" if ":" in self.ip else f"{self.ip}:{self.port}"

    @property
    def lost(self) -> float | None:
        """Percent of the packets that had to be sent again. A handful says nothing."""
        return min(100.0, 100 * self.again / self.parts) if self.parts >= 20 else None

    @property
    def service(self) -> str:
        if self.proto == "UDP" and self.port == 443:
            return "QUIC"
        return SERVICES.get(self.port, "")


@dataclass
class Link:
    """One single connection inside a flow, for the history"""
    key: str
    flow: Flow
    down: float | None = None   # TCP: bytes since it began. UDP: since the last look
    up: float | None = None
    waiting: bool = False       # nobody has answered yet


@dataclass
class Snapshot:
    flows: list[Flow] = field(default_factory=list)     # busiest first
    tunnel: str = ""                                    # address of the VPN server
    rated: bool = LINUX                                 # do TCP flows have a speed?
    seconds: float = 0                                  # time since the last look
    unseen: dict = field(default_factory=dict)          # {"down": , "up": } in no flow
    beside: list[Flow] = field(default_factory=list)    # the tunnel itself, the home network, anything past the VPN
    full: bool = False                                  # does root tell us every program?
    links: list[Link] = field(default_factory=list)     # every connection by itself
    closed: list[tuple] = field(default_factory=list)   # (key, address, port, way, seconds ago): just ended
    started: dict = field(default_factory=dict)         # {(address, port): connections begun since the last look}

    def busiest(self, side: str) -> Flow | None:
        best = max(self.flows, key=lambda f: getattr(f, side) or 0, default=None)
        return best if best and getattr(best, side) else None

    def top_app(self) -> tuple[str, str, float] | None:
        """(app, "rate" | "conn", value)"""
        count: Counter = Counter()
        for f in self.flows:
            count[f.app] += f.total if self.rated else 1
        if not count:
            return None
        app, n = count.most_common(1)[0]
        return (app, "rate" if self.rated else "conn", n) if n else None

    def udp(self) -> list[Flow]:
        return [f for f in self.flows if f.proto == "UDP" and f.port != 53]


def split_address(text: str) -> tuple[str, int]:
    """'[2a00::1]:443', '10.0.0.5%wlan0:4000' and '[::ffff:1.2.3.4]:80' -> (address, port)"""
    host, _, port = text.rpartition(":")
    host = host.strip("[]").split("%")[0]
    try:
        ip = ipaddress.ip_address(host)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return str(ip), int(port)
    except ValueError:
        return "", 0


# ss leaves the state out where only one is possible, as with UDP
_LINE = re.compile(r'^(?:[A-Z][\w-]*\s+)?\d+\s+\d+\s+(\S+)\s+(\S+)(?:\s+users:\(\("([^"]*)",pid=(\d+),fd=\d+\)\S*)?(.*)')


def outward(ip: str) -> bool:
    """Out on the internet, and one computer instead of a whole group?"""
    address = ipaddress.ip_address(ip)
    return address.is_global and not address.is_multicast


def unit_name(group: str) -> str:
    """'/system.slice/nordvpnd.service' -> 'nordvpnd'; '' if the control group has no such name"""
    parts = [p for p in group.split("/") if p.endswith((".service", ".scope")) and not p.startswith("user@")]
    if not parts:
        return ""
    name = re.sub(r"\\x([0-9a-f]{2})", lambda m: chr(int(m[1], 16)), parts[-1].rsplit(".", 1)[0])
    if name.startswith(("session-", "init", "vte-spawn-")):
        return ""
    if name.startswith("app-"):                 # app-gnome-org.mozilla.firefox-4711
        name = re.sub(r"^app-((gnome|kde|flatpak|dbus-[^-]*)-)?|(-\d+|@[^@]*)$", "", name)
    name = re.sub(r"^(docker|libpod|crio)-[0-9a-f]{12,}$", r"\1", name)
    return name.split("@")[0][:60]


@dataclass
class Socket:
    app: str
    rx: int = 0
    tx: int = 0
    pid: int = 0
    unit: str = ""
    uid: str = ""
    waiting: bool = False
    rtt: float | None = None
    parts: int = 0
    again: int = 0

    @property
    def system(self) -> bool:
        return not self.app or self.unit.startswith("/system.slice/")


def parse_ss(text: str) -> dict[tuple, Socket]:
    """{(local, remote): socket}, without this computer talking to itself"""
    out = {}
    for line in block.tidy_ss(text).splitlines():
        m = _LINE.match(line)
        if not m:
            continue
        ip, port = split_address(m[2])
        if not port or ipaddress.ip_address(ip).is_loopback:
            continue
        # The control group is named by the user as well, so nothing after its beginning may stand for what comes before.
        before, _, after = m[5].partition(" cgroup:")

        def number(name, part):
            f = re.findall(rf"(?<!\S){name}[:=](\d+)", part)
            return int(f[-1]) if f else 0
        unit = after.split(" ")[0] if after.startswith("/") else ""
        rtt = re.findall(r"(?<!\S)rtt:(\d{1,7}(?:\.\d{1,6})?)/", after or before)
        again = re.findall(r"(?<!\S)retrans:\d{1,9}/(\d{1,12})", after or before)
        out[m[1], m[2]] = Socket(m[3] or unit_name(unit), number("bytes_received", after or before), number("bytes_acked", after or before),
                                 int(m[4] or 0), unit, str(number("uid", before)) if "ino:" in before else "",
                                 line.startswith("SYN-SENT"), float(rtt[-1]) if rtt else None, number("data_segs_out", after or before), int(again[-1]) if again else 0)
    return out


def parse_closed(text: str) -> dict[tuple, float]:
    """{(local, remote): seconds since the end}. The system remembers a closed connection for a minute."""
    out = {}
    for line in text.splitlines():
        m, t = _LINE.match(line), re.search(r"timer:\(timewait,(?:(\d+)min)?(?:([\d.]+)sec)?", line)
        if m and t:
            ip, port = split_address(m[2])
            if port and not ipaddress.ip_address(ip).is_loopback:
                out[m[1], m[2]] = max(0.0, 60 - 60 * int(t[1] or 0) - float(t[2] or 0))
    return out


def ask_full_view(timeout=4) -> dict | None:
    """What the root service of the full view sees, or None if it is off"""
    if not LINUX or not block.SOCKET.exists():
        return None
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(timeout)
            s.connect(str(block.SOCKET))
            s.sendall(b"\n")
            parts = []
            while not parts or not parts[-1].endswith(b"\n"):
                part = s.recv(262_144)
                if not part:
                    return None
                parts.append(part)
        data = json.loads(b"".join(parts))
        return data if data.get("version") == 1 else None
    except (OSError, ValueError, AttributeError):
        return None


class Connections:
    def __init__(self, clock=time.monotonic):
        self._clock, self._last = clock, None

    def reset(self):
        self._last = None

    def sample(self, outside: str | None = None, nic: str | None = None) -> Snapshot | None:
        """nic: the adapter in use, to compare its traffic with the connections.
        outside: this computer's address in the home network while a VPN is on.

        Connections from there are the VPN tunnel itself, which carries
        everything a second time, or stay in the home network.
        """
        if LINUX:
            view = ask_full_view()
            texts = (view["tcp"], view["udp"]) if view else (run("ss", "-tinpeHO"), run("ss", "-unpeHO"))
            c = psutil.net_io_counters(pernic=True).get(nic) if nic else None
            return self._linux(*texts, outside, (nic, c.bytes_recv, c.bytes_sent) if c else None, view,
                               run("ss", "-tnoH", "state", "time-wait"))
        return self._psutil(outside)

    def _linux(self, tcp: str, udp: str, outside: str | None, wire=None, view: dict | None = None,
               closed: str = "") -> Snapshot | None:
        now, socks = self._clock(), parse_ss(tcp)
        counts = {k: v for k, v in (view or {}).get("counts", {}).items()}
        last, self._last = self._last, (now, socks, wire, counts if view else None, (view or {}).get("syns"))
        if last:
            for key, s in socks.items():
                old = last[1].get(key)
                if old and old.pid and not s.pid:    # closed by its app, but still sending the rest
                    s.app, s.pid, s.unit, s.uid = old.app, old.pid, old.unit, old.uid
        if not last or now <= last[0]:
            return None                           # speeds need two readings
        dt = now - last[0]
        snap, flows, beside = Snapshot(rated=True, seconds=dt, full=bool(view)), {}, {}
        cards = (view or {}).get("processes", {})

        def flow(table: dict, s: Socket, proto: str, ip: str, port: int, rate) -> Flow:
            f = table.get((s.app, proto, ip, port))
            if not f:
                card = cards.get(str(s.pid)) or {}
                f = table[s.app, proto, ip, port] = Flow(
                    s.app, proto, ip, port, rate, rate, s.pid, card.get("exe") or self._exe(s.pid),
                    card.get("user") or s.uid, card.get("unit") or s.unit)
            return f
        for key, s in socks.items():
            old = last[1].get(key) or Socket("")
            ip, port = split_address(key[1])
            f = flow(beside if outside and split_address(key[0])[0] == outside else flows, s, "TCP", ip, port, 0.0)
            f.down += max(0, s.rx - old.rx) / dt
            f.up += max(0, s.tx - old.tx) / dt
            f.rtt = s.rtt if f.rtt is None else max(f.rtt, s.rtt or 0)
            f.parts, f.again = f.parts + s.parts, f.again + s.again
            snap.links.append(Link(" ".join(key), f, s.rx, s.tx, s.waiting))
        for key, s in parse_ss(udp).items():
            ip, port = split_address(key[1])
            flow(beside if outside and split_address(key[0])[0] == outside else flows, s, "UDP", ip, port,
                 0.0 if view else None)
        if view and last[3] is not None:
            self._count_udp(counts, last[3], dt, flows, beside, outside, wire)
        if wire and last[2] and wire[0] == last[2][0]:       # same moment, same adapter
            for i, side in ((1, "down"), (2, "up")):
                seen = sum(getattr(f, side) or 0 for f in flows.values())
                snap.unseen[side] = max(0.0, (wire[i] - last[2][i]) / dt - seen)
        self._sort_beside(snap, list(beside.values()))
        for f in (*flows.values(), *beside.values()):
            if f.proto == "UDP":
                snap.links.append(Link(f"udp {f.app} {f.ip} {f.port}", f, *(None if v is None else v * dt for v in (f.down, f.up))))
        snap.closed = [(" ".join(key), *split_address(key[1]), self._way(snap, *key, outside), ago)
                       for key, ago in parse_closed(closed).items()]
        if view and view.get("syns") is not None and last[4] is not None:
            for key, n in view["syns"].items():
                nic, ip, port = key.split(" ")
                more = n - last[4].get(key, 0)
                if more > 0 and (outside or not wire or nic == wire[0]):
                    snap.started[ip, int(port)] = snap.started.get((ip, int(port)), 0) + more
        snap.flows = sorted(flows.values(), key=lambda f: (-f.total, f.app.lower(), f.ip, f.port))
        return snap

    @staticmethod
    def _count_udp(counts, before, dt, flows, beside, outside, wire):
        """The firewall counted UDP per adapter and address; ss knows whose address that is."""
        for key, (rx, tx) in counts.items():
            nic, ip, port = key.split(" ")
            rx0, tx0 = before.get(key, (0, 0))
            rx, tx = max(0, rx - rx0), max(0, tx - tx0)
            if not rx + tx:
                continue
            if wire and nic != wire[0]:
                if not outside:
                    continue                      # some other adapter, for example of a virtual machine
                table = beside
            else:
                table = flows
            mine = [f for f in table.values() if f.proto == "UDP" and f.ip == ip and f.port == int(port)]
            if not mine:
                if not outward(ip):
                    continue                      # chatter in the home network
                mine = [table.setdefault(("", "UDP", ip, int(port)), Flow("", "UDP", ip, int(port)))]
            mine[0].down += rx / dt
            mine[0].up += tx / dt

    @staticmethod
    def _way(snap: Snapshot, local: str, remote: str, outside: str | None) -> str:
        """Like Flow.beside, for a connection that is already gone"""
        if not outside or split_address(local)[0] != outside:
            return ""
        ip, port = split_address(remote)
        return "lan" if not outward(ip) else "tunnel" if snap.tunnel in (f"{ip}:{port}", f"[{ip}]:{port}") else "bypass"

    @staticmethod
    def _sort_beside(snap: Snapshot, beside: list[Flow]):
        """Finds the tunnel: the busiest connection of the system to the internet, past the VPN."""
        own = [f for f in beside if f.system and outward(f.ip)]
        tunnel = max(own, key=lambda f: (f.total, f.down is None), default=None)
        for f in beside:
            f.beside = "tunnel" if f is tunnel else "bypass" if outward(f.ip) else "lan"
        if tunnel:
            snap.tunnel = tunnel.address
        snap.beside = sorted(beside, key=lambda f: (("bypass", "tunnel", "lan").index(f.beside), -f.total))

    @staticmethod
    def _exe(pid: int) -> str:
        try:
            return block.exe_of(pid) if pid else ""
        except OSError:                            # another user's program
            return ""

    @staticmethod
    def _psutil(outside: str | None) -> Snapshot:
        snap, flows, names, files = Snapshot(rated=False), {}, {}, {}
        try:
            conns = psutil.net_connections("tcp")
        except (psutil.Error, OSError):
            return snap
        for c in conns:
            if c.status not in ("ESTABLISHED", "TIME_WAIT") or not c.raddr or (outside and c.laddr.ip == outside):
                continue
            ip, port = split_address(f"[{c.raddr.ip}]:{c.raddr.port}")
            if not port or ipaddress.ip_address(ip).is_loopback:
                continue
            link = f"[{c.laddr.ip}]:{c.laddr.port} [{ip}]:{port}"
            if c.status == "TIME_WAIT":
                snap.closed.append((link, ip, port, "", 0.0))
                continue
            if c.pid not in names:
                names[c.pid] = files[c.pid] = ""
                try:
                    p = psutil.Process(c.pid) if c.pid else None
                    names[c.pid] = p.name().removesuffix(".exe") if p else ""
                    files[c.pid] = p.exe() if p else ""
                except (psutil.Error, OSError):
                    pass
            key = (names[c.pid], "TCP", ip, port)
            snap.links.append(Link(link, flows.setdefault(key, Flow(*key, None, None, c.pid or 0, files[c.pid]))))
        snap.flows = sorted(flows.values(), key=lambda f: (f.app.lower(), f.ip, f.port))
        return snap


HOSTNAME = re.compile(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63}){1,20}")


def has_address(name: str, ip: str) -> bool:
    """Whoever owns an address writes its reverse name and can claim to be google.com.
    Only the real owner of the name can point it back at the address."""
    try:
        return ip in {str(ipaddress.ip_address(a[4][0].split("%")[0])) for a in socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError, ValueError):
        return False


# In front of other people's websites, or rented out to them
HOSTS = {"Cloudflare", "Fastly", "Akamai", "Amazon CloudFront", "Amazon AWS", "Google Cloud"}
VIRTUAL = "VPN/proxy"                            # addresses that exist only inside this computer
_VIRTUAL_NET = ipaddress.ip_network("198.18.0.0/15")


class Names:
    """Server names, looked up in the background and remembered: reverse DNS, then
    the owner of the network, and the website behind a shared address."""
    KEEP = 1000

    def __init__(self, resolve=None, owner=network_owner, sites=None, confirm=None):
        self._resolve, self._owner, self._known = resolve or (lambda ip: socket.gethostbyaddr(ip)[0]), owner, OrderedDict()
        self._confirm = confirm or (has_address if resolve is None else lambda name, ip: True)
        self._owners: dict[str, str] = {}
        self.sites = sites or SiteMap()
        self.servers: list[str] = []             # DNS servers in use
        self._queue, self._lock, self._started = SimpleQueue(), threading.Lock(), False

    def host(self, ip: str) -> str:
        """The full reverse name, "" while unknown."""
        with self._lock:
            if ip in self._known:
                self._known.move_to_end(ip)
                return self._known[ip]
            self._known[ip] = ""
            while len(self._known) > self.KEEP:
                self._owners.pop(self._known.popitem(last=False)[0], None)
            if not self._started:
                self._started = True
                for _ in range(3):      # one slow answer must not hold up the others
                    threading.Thread(target=self._work, daemon=True).start()
        if ipaddress.ip_address(ip).is_global:
            self._queue.put(ip)
        return ""

    def _work(self):
        while True:
            ip = self._queue.get()
            try:
                name = self._resolve(ip).rstrip(".").lower()
                if name and not (HOSTNAME.fullmatch(name) and self._confirm(name, ip)):
                    name = ""
            except (OSError, UnicodeError):
                name = ""
            if not name:
                try:
                    owner = self._owner(ip, self.servers)
                except (OSError, ValueError, UnicodeError):
                    owner = ""
                with self._lock:
                    self._owners[ip] = SHORT_OWNER.get(owner.lower().split(" ")[0], owner)
            with self._lock:
                self._known[ip] = name

    def pending(self, ip: str) -> bool:
        """Starts the lookup of an address, true until its answer is there."""
        if not ipaddress.ip_address(ip).is_global or self.owner(ip):
            return False
        return not self.looked_up(ip)

    def looked_up(self, ip: str) -> bool:
        """Both lookups are done, whatever they found."""
        return ip in self._owners

    def owner(self, ip: str) -> str:
        """Who the address belongs to: a known company, else the domain, else ""."""
        addr = ipaddress.ip_address(ip)
        if not addr.is_global:
            if addr.version == 4 and addr in _VIRTUAL_NET:
                return VIRTUAL
            return "LAN" if addr.is_private or addr.is_link_local else ""
        for network, owner in RANGES:
            if addr.version == network.version and addr in network:
                return owner
        labels = self.host(ip).split(".")
        for n in (2, 3):
            if owner := OWNERS.get(".".join(labels[-n:])):
                return owner
        # co.uk, com.tr and the like need one label more
        n = 3 if len(labels) > 2 and len(labels[-1]) == 2 and len(labels[-2]) <= 3 else 2
        return ".".join(labels[-n:]) or self._owners.get(ip, "")

    def domains(self, ip: str) -> list[str]:
        """Known websites with this address, only where the owner does not say it"""
        if seen := self.sites.seen(ip):
            return seen
        owner = self.owner(ip)
        return self.sites.find(ip) if owner in HOSTS or owner == VIRTUAL or ip in self._owners else []

    def site(self, ip: str) -> str:
        """Short name for people: the website if it can be told, else the owner, else ""."""
        found = self.domains(ip)
        return ", ".join(found[:2]) + ("…" if len(found) > 2 else "") if found else self.owner(ip)
