"""Network and system facts. No Qt in here, so it can be tested on its own."""
from __future__ import annotations

import http.client
import ipaddress
import json
import platform
import re
import socket
import ssl
import subprocess
import sys
import time
from dataclasses import dataclass

import psutil

UA = {"User-Agent": "sysnet (+https://github.com/canyorg/sysnet-monitoring)", "Accept": "*/*"}
TIMEOUT = 6

# Plain "what is my IP" services, tried in order.
IP_SERVICES = [
    ("api.ipify.org", "/"),
    ("checkip.amazonaws.com", "/"),
    ("icanhazip.com", "/"),
]

DNS_NAMES = {
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare",
    "1.1.1.2": "Cloudflare", "1.0.0.2": "Cloudflare",
    "1.1.1.3": "Cloudflare", "1.0.0.3": "Cloudflare",
    "2606:4700:4700::1111": "Cloudflare", "2606:4700:4700::1001": "Cloudflare",
    "8.8.8.8": "Google", "8.8.4.4": "Google",
    "2001:4860:4860::8888": "Google", "2001:4860:4860::8844": "Google",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "2620:fe::fe": "Quad9",
    "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
    "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard",
    "194.242.2.2": "Mullvad", "194.242.2.3": "Mullvad", "194.242.2.4": "Mullvad",
    "10.64.0.1": "Mullvad VPN",
    "103.86.96.100": "NordVPN", "103.86.99.100": "NordVPN",
}


class RateLimited(Exception):
    pass


# ---------------------------------------------------------------- public IP

_own_ports: dict[int, float] = {}


def connect(conn: http.client.HTTPConnection):
    """Opens a connection and remembers for a while that it is one of this program."""
    conn.connect()
    now = time.monotonic()
    for port, at in list(_own_ports.items()):
        if now - at > 300:
            _own_ports.pop(port, None)
    _own_ports[conn.sock.getsockname()[1]] = now


def is_own(port: int) -> bool:
    """Did this program use the local port in the last minutes? A closed connection no longer says whose it was."""
    return time.monotonic() - _own_ports.get(port, -1e9) < 300


def https_get(host: str, path: str, ipv4: bool = True) -> str:
    # Binding to 0.0.0.0 makes IPv6 targets fail, so Python moves on to IPv4.
    conn = http.client.HTTPSConnection(
        host, timeout=TIMEOUT, context=ssl.create_default_context(),
        source_address=("0.0.0.0", 0) if ipv4 else None,
    )
    try:
        connect(conn)
        conn.request("GET", path, headers=UA)
        res = conn.getresponse()
        body = res.read(65536).decode("utf-8", "replace")
    finally:
        conn.close()
    if res.status == 429:
        raise RateLimited(host)
    if res.status != 200:
        raise OSError(f"{host}: HTTP {res.status}")
    return body


def public_ip(get=https_get) -> str | None:
    """Public address, IPv4 if there is one. None when nothing answers."""
    for ipv4 in (True, False):
        for host, path in IP_SERVICES:
            try:
                return str(ipaddress.ip_address(get(host, path, ipv4).strip()))
            except (OSError, ValueError, http.client.HTTPException, RateLimited):
                continue
    return None


@dataclass(frozen=True)
class Geo:
    country: str = ""
    city: str = ""
    isp: str = ""


def _word(x) -> str:
    """One short line of text, whatever the service sends"""
    return "".join(c for c in x if c.isprintable())[:80].strip() if isinstance(x, str) else ""


def _country(x) -> str:
    return x.upper() if isinstance(x, str) and re.fullmatch(r"[A-Za-z]{2}", x) else ""


def _parse_ipwhois(d: dict) -> Geo:
    if not isinstance(d, dict) or not d.get("success"):
        raise ValueError("lookup failed")
    c = d.get("connection")
    c = c if isinstance(c, dict) else {}
    return Geo(_country(d.get("country_code")), _word(d.get("city")), _word(c.get("isp")) or _word(c.get("org")))


def _parse_ipinfo(d: dict) -> Geo:
    if not isinstance(d, dict) or not _country(d.get("country")):
        raise ValueError("lookup failed")
    return Geo(_country(d["country"]), _word(d.get("city")), re.sub(r"^AS\d+\s+", "", _word(d.get("org"))))


def short_city(city: str) -> str:
    """'Frankfurt am Main (Innenstadt I)' -> 'Frankfurt'"""
    return re.split(r"\s+(?:\(|am |an der |im |in der )", city)[0]


GEO_SERVICES = [
    ("ipwho.is", "/{ip}", _parse_ipwhois),
    ("ipinfo.io", "/{ip}/json", _parse_ipinfo),
]


class GeoLookup:
    """Looks an address up once, then answers from memory."""

    def __init__(self, get=https_get, clock=time.monotonic):
        self._get, self._clock = get, clock
        self._cache: dict[str, Geo] = {}
        self._blocked: dict[str, float] = {}

    def __call__(self, ip: str) -> Geo | None:
        if ip in self._cache:
            return self._cache[ip]
        for host, path, parse in GEO_SERVICES:
            if self._clock() < self._blocked.get(host, float("-inf")):
                continue
            for ipv4 in (True, False):
                try:
                    geo = parse(json.loads(self._get(host, path.format(ip=ip), ipv4)))
                except RateLimited:
                    self._blocked[host] = self._clock() + 3600
                    break
                except (OSError, ValueError, AttributeError, http.client.HTTPException):
                    continue
                self._cache[ip] = geo
                return geo
        return None


# ------------------------------------------------------------ active adapter

def local_ip() -> str | None:
    """Address the system would use to reach the internet. Sends no packet."""
    for fam, target in ((socket.AF_INET, "1.1.1.1"),
                        (socket.AF_INET6, "2606:4700:4700::1111")):
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.connect((target, 53))
                return s.getsockname()[0]
        except OSError:
            continue
    return None


def active_nic(ip: str | None) -> str | None:
    if ip:
        for name, addrs in psutil.net_if_addrs().items():
            if any(a.address.split("%")[0] == ip for a in addrs):
                return name
    return None


class Traffic:
    """Bytes per second on the active adapter only.

    Summing all adapters would count VPN traffic twice (tunnel + Wi-Fi).
    """

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._last = None
        self.delta = (0, 0)      # bytes since the previous sample

    def sample(self, nic: str | None) -> tuple[float, float]:
        c = psutil.net_io_counters(pernic=True).get(nic) if nic else None
        now, prev = self._clock(), self._last
        self._last = (nic, now, c.bytes_recv, c.bytes_sent) if c else None
        self.delta = (0, 0)
        if not c or not prev or prev[0] != nic or now <= prev[1]:
            return 0.0, 0.0
        dt = now - prev[1]
        self.delta = (max(0, c.bytes_recv - prev[2]), max(0, c.bytes_sent - prev[3]))
        return self.delta[0] / dt, self.delta[1] / dt


# ---------------------------------------------------------------------- DNS

def _clean(servers) -> list[str]:
    out = []
    for s in servers:
        # resolvectl may print 1.1.1.1:853#name, [::1]:53 or fe80::1%2
        s = s.split("#")[0].split("%")[0].strip()
        m = re.match(r"^\[(.+)\](?::\d+)?$", s) or re.match(r"^([\d.]+):\d+$", s)
        s = m.group(1) if m else s
        try:
            s = str(ipaddress.ip_address(s))
        except ValueError:
            continue
        if s not in out:
            out.append(s)
    return out


def parse_resolvectl(text: str) -> list[str]:
    """Servers that systemd-resolved sends ordinary lookups to."""
    scopes: list[dict] = []
    key = None
    for line in text.splitlines():
        if re.match(r"^(Global|Link \d+)", line):
            scopes.append({"global": line.startswith("Global"), "f": {}})
            key = None
            continue
        if not scopes or not line.strip():
            continue
        m = re.match(r"^\s*([A-Z][A-Za-z/ ]*):(?:\s+(.*))?$", line)
        if m:
            key = m.group(1).strip()
            scopes[-1]["f"].setdefault(key, []).extend((m.group(2) or "").split())
        elif key:  # continuation line of the previous field
            scopes[-1]["f"][key].extend(line.split())

    def servers(s):
        f = s["f"]
        return _clean(f.get("Current DNS Server", []) + f.get("DNS Servers", []))

    with_dns = [s for s in scopes if servers(s)]
    # "~." means "send everything here"; VPN clients set it on their tunnel.
    catch_all = [s for s in with_dns if "~." in s["f"].get("DNS Domain", [])]
    default = [s for s in with_dns if s["global"]
               or "+DefaultRoute" in s["f"].get("Protocols", [])
               or "yes" in s["f"].get("Default Route", [])]
    out: list[str] = []
    for s in catch_all or default:
        out += [x for x in servers(s) if x not in out]
    return out


def resolv_conf(path="/etc/resolv.conf") -> list[str]:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return _clean(re.findall(r"^\s*nameserver\s+(\S+)", f.read(), re.M))
    except OSError:
        return []


def _dns_linux() -> list[str]:
    conf = resolv_conf()
    if conf and conf[0] not in ("127.0.0.53", "127.0.0.54"):
        return conf
    try:
        r = subprocess.run(["resolvectl", "status", "--no-pager"], timeout=4,
                           capture_output=True, text=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
        found = parse_resolvectl(r.stdout)
    except (OSError, subprocess.SubprocessError):
        found = []
    return found or resolv_conf("/run/systemd/resolve/resolv.conf") or conf


_TCPIP = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
_ADAPTERS = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"


def _reg_list(key, name) -> list[str]:
    import winreg
    try:
        v = winreg.QueryValueEx(key, name)[0]
    except OSError:
        return []
    return v if isinstance(v, list) else re.split(r"[ ,]+", str(v or ""))


def _windows_adapter(ip: str | None) -> tuple[str, list[str]]:
    """(adapter id, DNS servers) of the adapter that owns this address"""
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _TCPIP) as root:
        for i in range(winreg.QueryInfoKey(root)[0]):
            guid = winreg.EnumKey(root, i)
            with winreg.OpenKey(root, guid) as k:
                if ip and ip in _reg_list(k, "IPAddress") + _reg_list(k, "DhcpIPAddress"):
                    # A manually set server wins over the one from DHCP.
                    return guid, (_clean(_reg_list(k, "NameServer"))
                                  or _clean(_reg_list(k, "DhcpNameServer")))
    return "", []


def windows_driver(ip: str | None) -> str:
    """Driver name of that adapter, such as "WireGuard Tunnel"."""
    import winreg
    try:
        guid = _windows_adapter(ip)[0].lower()
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _ADAPTERS) as root:
            for i in range(winreg.QueryInfoKey(root)[0] if guid else 0):
                try:
                    with winreg.OpenKey(root, winreg.EnumKey(root, i)) as k:
                        if winreg.QueryValueEx(k, "NetCfgInstanceId")[0].lower() == guid:
                            return str(winreg.QueryValueEx(k, "DriverDesc")[0])
                except OSError:
                    continue
    except OSError:
        pass
    return ""


def dns_servers(ip: str | None) -> list[str]:
    try:
        if sys.platform == "win32":
            return _windows_adapter(ip)[1]
        if sys.platform.startswith("linux"):
            return _dns_linux()
        return resolv_conf()
    except OSError:
        return []


def dns_label(servers: list[str], router: str = "router") -> str:
    if not servers:
        return ""
    first = servers[0]
    name = DNS_NAMES.get(first)
    if not name:
        a = ipaddress.ip_address(first)
        if a.is_loopback:
            name = "localhost"
        elif a.is_private or a.is_link_local:
            name = router
    more = f" +{len(servers) - 1}" if len(servers) > 1 else ""
    return f"{first}{f' ({name})' if name else ''}{more}"


# ----------------------------------------------------------------------- OS

def os_label() -> str:
    if sys.platform == "win32":
        build = sys.getwindowsversion().build
        text = f"Windows {'11' if build >= 22000 else '10'}"
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
                text += f" {winreg.QueryValueEx(k, 'DisplayVersion')[0]}"
        except OSError:
            pass
        return f"{text} ({build})"
    if sys.platform == "darwin":
        return f"macOS {platform.mac_ver()[0]}"
    try:
        r = platform.freedesktop_os_release()
        name = f"{r.get('NAME', 'Linux')} {r.get('VERSION_ID', '')}".strip()
    except OSError:
        name = "Linux"
    return f"{name} · {platform.release().split('-')[0]}"


def human_rate(b: float) -> str:
    if b < 1000:
        return f"{b:.0f} B/s"
    for unit in ("KB", "MB", "GB"):
        b /= 1000
        if b < 999.5 or unit == "GB":
            return f"{b:.0f} {unit}/s" if b >= 99.5 else f"{b:.1f} {unit}/s"
    return ""


def human_size(b: float) -> str:
    if b < 1000:
        return f"{b:.0f} B"
    return human_rate(b).removesuffix("/s")
