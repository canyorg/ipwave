"""VPN state, ping, DNS leak check, LAN details. No Qt in here."""
from __future__ import annotations

import ctypes
import ipaddress
import os
import random
import re
import socket
import struct
import subprocess
import sys
import time
from collections import deque

import psutil

from . import net

WIN = sys.platform == "win32"
LINUX = sys.platform.startswith("linux")
NO_WINDOW = {"creationflags": 0x08000000} if WIN else {}


def system_folder() -> str:
    """C:\\Windows\\System32, asked from Windows itself"""
    path = ctypes.create_unicode_buffer(260)
    ctypes.windll.kernel32.GetSystemDirectoryW(path, 260)
    return path.value


def tool_path(name: str, folder: str | None = None) -> str:
    """Windows looks for a program beside the caller first. There, in the downloads folder for example,
    a stranger's arp.exe could lie, so only the one from the system counts."""
    return os.path.join(folder or system_folder(), name + ".exe") if WIN or folder else name


def clean(text: str, most=200) -> str:
    """One line that looks like what it is: no control characters, and none that turn the writing direction around"""
    return " ".join("".join(c if c.isprintable() else " " for c in text[:4 * most]).split())[:most]


def run(*cmd: str, timeout=4) -> str:
    env = None if WIN else {**os.environ, "LC_ALL": "C",
                            "PATH": os.environ.get("PATH", "/usr/bin:/bin") + ":/usr/sbin:/sbin"}
    try:
        return subprocess.run([tool_path(cmd[0]), *cmd[1:]], capture_output=True, timeout=timeout, env=env, text=True,
                              encoding="utf-8", errors="replace", **NO_WINDOW).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


# ---------------------------------------------------------------------- VPN

VPN_NAME = re.compile(r"^(wg|tun|tap|ppp|utun|nordlynx|proton|tailscale|zt)|"
                      r"mullvad|wireguard|openvpn|vpn|^nord|tailscale", re.I)
TUNNEL_TYPES = {"65534", "512", "768", "778"}      # kernel: no link layer, PPP, IPIP, GRE
VPN_DRIVER = re.compile(r"wireguard|wintun|tap-windows|tap-|openvpn|mullvad|vpn|tailscale", re.I)


def is_vpn(nic: str | None, ip: str | None = None, sysfs="/sys/class/net") -> bool | None:
    """Is internet traffic leaving through a VPN adapter? None when offline."""
    if not nic:
        return None
    if VPN_NAME.search(nic):
        return True
    if LINUX:
        try:
            with open(f"{sysfs}/{nic}/uevent", encoding="utf-8") as f:
                if "DEVTYPE=wireguard" in f.read():
                    return True
        except OSError:
            pass
        try:      # WireGuard, tun and OpenVPN's kernel driver all have no link layer
            with open(f"{sysfs}/{nic}/type", encoding="utf-8") as f:
                if f.read().strip() in TUNNEL_TYPES and not nic.startswith("ww"):   # ww: mobile modem
                    return True
        except OSError:
            pass
        return os.path.exists(f"{sysfs}/{nic}/tun_flags")
    if WIN:
        return bool(VPN_DRIVER.search(net.windows_driver(ip)))
    return False


class VpnGuard:
    """Turns VPN states into events; being offline for a moment is not one."""

    def __init__(self):
        self.state: bool | None = None

    def update(self, vpn: bool | None) -> str | None:
        if vpn is None:
            return None
        old, self.state = self.state, vpn
        if old is None or old == vpn:
            return None
        return "up" if vpn else "down"


# --------------------------------------------------------------------- ping

def _checksum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


def _ping_socket(host: str, timeout: float) -> float | None:
    seq, body = random.randrange(65536), b"sysnet--"
    head = struct.pack("!BBHHH", 8, 0, 0, 0, seq)
    head = struct.pack("!BBHHH", 8, 0, _checksum(head + body), 0, seq)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as s:
        start = time.perf_counter()
        s.sendto(head + body, (host, 0))
        while (left := timeout - (time.perf_counter() - start)) > 0:
            s.settimeout(left)
            try:
                reply = s.recv(256)
            except TimeoutError:
                break
            if len(reply) >= 8 and reply[0] == 0 and struct.unpack("!H", reply[6:8])[0] == seq:
                return (time.perf_counter() - start) * 1000
    return None


def _ping_command(host: str, timeout: float) -> float | None:
    m = re.search(r"time[=<]([\d.]+)", run("ping", "-n", "-c", "1", host, timeout=timeout + 0.5))
    return float(m.group(1)) if m else None


def _ping_windows(host: str, timeout: float) -> float | None:
    from ctypes import wintypes as w
    api = ctypes.WinDLL("iphlpapi")
    api.IcmpCreateFile.restype = w.HANDLE
    api.IcmpCloseHandle.argtypes = [w.HANDLE]
    api.IcmpSendEcho.argtypes = [w.HANDLE, w.DWORD, w.LPVOID, w.WORD, w.LPVOID,
                                 w.LPVOID, w.DWORD, w.DWORD]
    api.IcmpSendEcho.restype = w.DWORD
    handle = api.IcmpCreateFile()
    try:
        body, buf = b"sysnet--", ctypes.create_string_buffer(256)
        addr = struct.unpack("<I", socket.inet_aton(host))[0]
        n = api.IcmpSendEcho(handle, addr, body, len(body), None, buf, 256, int(timeout * 1000))
        _, status, rtt = struct.unpack("<III", buf.raw[:12])
        return float(rtt) if n and status == 0 else None
    finally:
        api.IcmpCloseHandle(handle)


def ping(host="1.1.1.1", timeout=1.5) -> float | None:
    """Round trip in milliseconds, or None if it was lost. Needs no root."""
    try:
        if WIN:
            return _ping_windows(host, timeout)
        if LINUX:
            try:
                return _ping_socket(host, timeout)
            except PermissionError:   # unprivileged ICMP switched off
                pass
        return _ping_command(host, timeout)
    except OSError:
        return None


class PingStats:
    def __init__(self, size=30):
        self.results: deque = deque(maxlen=size)

    def add(self, ms: float | None):
        self.results.append(ms)

    def summary(self) -> tuple[float | None, int]:
        """(median of the last few replies, loss in percent)"""
        if not self.results:
            return None, 0
        lost = sum(r is None for r in self.results)
        recent = sorted(r for r in list(self.results)[-5:] if r is not None)
        return (recent[len(recent) // 2] if recent else None,
                round(100 * lost / len(self.results)))


# ---------------------------------------------------------------- DNS leak

WHOAMI = "whoami.ds.akahelp.net"   # Akamai: answers with the resolver's own address


def dns_query(name: str, qid: int) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!2H", 16, 1)


def _skip_name(data: bytes, i: int) -> int:
    while data[i]:
        if data[i] >= 0xC0:
            return i + 2
        i += data[i] + 1
    return i + 1


def parse_txt(data: bytes, qid: int) -> list[list[str]]:
    """TXT records in a DNS reply, each as its list of strings."""
    out = []
    try:
        rid, flags, qd, an, _, _ = struct.unpack("!6H", data[:12])
        if rid != qid or not flags & 0x8000 or flags & 0xF:
            return []
        i = 12
        for _ in range(qd):
            i = _skip_name(data, i) + 4
        for _ in range(an):
            i = _skip_name(data, i)
            kind, _, _, size = struct.unpack("!2HIH", data[i:i + 10])
            i += 10
            end, parts = i + size, []
            if kind == 16:
                j = i
                while j < end:
                    parts.append(data[j + 1:j + 1 + data[j]].decode("ascii", "replace"))
                    j += data[j] + 1
                out.append(parts)
            i = end
    except (IndexError, struct.error):
        return []
    return out


def resolver_from_txt(records: list[list[str]]) -> str | None:
    for rec in records:
        if len(rec) >= 2 and rec[0] == "ns":
            try:
                return str(ipaddress.ip_address(rec[1]))
            except ValueError:
                pass
    return None


def real_resolver(servers: list[str]) -> str | None:
    """Address of the DNS resolver that really does the lookups for us."""
    if LINUX:
        servers = net.resolv_conf() or servers   # goes through the system's own path
    for server in servers[:2]:
        for _ in range(2):
            qid = random.randrange(65536)
            try:
                fam = socket.AF_INET6 if ":" in server else socket.AF_INET
                with socket.socket(fam, socket.SOCK_DGRAM) as s:
                    s.settimeout(2)
                    s.connect((server, 53))
                    s.send(dns_query(WHOAMI, qid))
                    found = resolver_from_txt(parse_txt(s.recv(2048), qid))
                if found:
                    return found
            except OSError:
                continue
    return None


def txt(name: str, servers: list[str]) -> list[str]:
    """TXT records from the system's own DNS, each as one text"""
    if LINUX:
        servers = net.resolv_conf() or servers
    for server in servers[:2]:
        qid = random.randrange(65536)
        try:
            with socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2)
                s.connect((server, 53))
                s.send(dns_query(name, qid))
                if found := parse_txt(s.recv(2048), qid):
                    return ["".join(r) for r in found]
        except OSError:
            continue
    return []


def owner_from_asn(text: str) -> str:
    """'8075 | US | arin | 1997-03-31 | MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation, US' -> 'Microsoft'"""
    name = text.rsplit("|", 1)[-1].strip()
    name = re.sub(r",\s*[A-Z]{2}$", "", name)
    name = name.split(" - ", 1)[-1]
    name = re.sub(r"[,.]?\s+(Inc|LLC|L\.L\.C|Ltd|Limited|GmbH|AG|S\.?A|B\.?V|AB|Corp|Corporation|PBC|Co)\b.*$", "", name)
    return name.strip(" ,.\"")[:40]


def network_owner(ip: str, servers: list[str] = ()) -> str:
    """Who runs the network of an address. Team Cymru answers this over DNS."""
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        name = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        name = ".".join(reversed(a.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"
    for record in txt(name, list(servers)):
        if m := re.match(r"(\d+)", record):
            for answer in txt(f"AS{m[1]}.asn.cymru.com", list(servers)):
                return owner_from_asn(answer)
    return ""


def leak_verdict(vpn: bool | None, resolver_isp: str, exit_isp: str, home_isp: str) -> str:
    """info: no VPN, nothing to leak. ok / leak / check: with a VPN."""
    if not vpn:
        return "info"
    if resolver_isp and resolver_isp == exit_isp:
        return "ok"
    if resolver_isp and resolver_isp == home_isp:
        return "leak"
    return "check"


# ---------------------------------------------------------------------- LAN

VIRTUAL = re.compile(r"^(lo|docker|br-|virbr|veth|vmnet|vboxnet|podman)|loopback|vethernet|"
                     r"virtualbox|vmware|bluetooth", re.I)


def lan_adapter(local: str | None, vpn: bool | None) -> tuple[str | None, str | None]:
    """(name, address) in the home network, also while a VPN carries the traffic."""
    if not vpn:
        return net.active_nic(local), local
    stats = psutil.net_if_stats()
    for nic, addrs in psutil.net_if_addrs().items():
        if VIRTUAL.search(nic) or VPN_NAME.search(nic) or not (nic in stats and stats[nic].isup):
            continue
        for a in addrs:
            if a.family == socket.AF_INET and a.address != local and \
                    not a.address.startswith(("127.", "169.254.")):
                return nic, a.address
    return None, None


def lan_ip(local: str | None, vpn: bool | None) -> str | None:
    return lan_adapter(local, vpn)[1]


def parse_nmcli(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("yes:"):
            return re.sub(r"\\(.)", r"\1", line[4:])
    return ""


def parse_netsh(text: str) -> str:
    m = re.search(r"^\s*SSID\s*:\s*(.+?)\s*$", text, re.M)
    return m.group(1) if m else ""


def wifi_name() -> str:
    if WIN:
        return parse_netsh(run("netsh", "wlan", "show", "interfaces"))
    if LINUX:
        return parse_nmcli(run("nmcli", "-t", "-f", "ACTIVE,SSID", "device", "wifi", "list", "--rescan", "no"))
    return ""


# --------------------------------------------------------- how we are connected

WEAK_DBM, WEAK_PERCENT = -70, 50


def parse_iw(link: str, power: str) -> dict:
    out = {}
    if m := re.search(r"freq: (\d+)", link):
        out["ghz"] = 2.4 if int(m[1]) < 3000 else 5 if int(m[1]) < 5950 else 6
    if m := re.search(r"signal: (-\d+) dBm", link):
        out["signal"], out["weak"] = f"{m[1]} dBm", int(m[1]) < WEAK_DBM
    if m := re.search(r"Power save: (on|off)", power):
        out["powersave"] = m[1] == "on"
    return out


def parse_netsh_link(text: str) -> dict:
    """Works in every Windows language: looks at the values, not the names."""
    out = {}
    if m := re.search(r":\s*(2[.,]4|5|6)\s*GHz", text):
        out["ghz"] = 2.4 if m[1].startswith("2") else int(m[1])
    if m := re.search(r":\s*(\d+)\s*%", text):
        out["signal"], out["weak"] = f"{m[1]}%", int(m[1]) < WEAK_PERCENT
    return out


def link_info() -> dict:
    """Wi-Fi or cable, with the details that explain a slow line."""
    local = net.local_ip()
    nic = lan_adapter(local, is_vpn(net.active_nic(local), local))[0]
    if not nic:
        return {}
    if LINUX and os.path.exists(f"/sys/class/net/{nic}/wireless"):
        return {"kind": "wifi", **parse_iw(run("iw", "dev", nic, "link"),
                                           run("iw", "dev", nic, "get", "power_save"))}
    if WIN and re.search(r"wi-?fi|wlan|wireless|drahtlos|kablosuz|беспроводн", nic, re.I):
        return {"kind": "wifi", **parse_netsh_link(run("netsh", "wlan", "show", "interfaces"))}
    stats = psutil.net_if_stats().get(nic)
    return {"kind": "cable", "mbps": stats.speed if stats and stats.speed < 100_000 else 0}
