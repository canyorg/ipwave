"""What kind of device is that? Asks the way any computer in a home network does: ping, the Windows
name (NetBIOS), Bonjour (mDNS) and UPnP. No port scan and no login. No Qt.
"""
from __future__ import annotations

import random
import re
import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .probe import WIN, run

TIMEOUT = 1.2
SSDP = b'M-SEARCH * HTTP/1.1\r\nHOST: %s:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: %s\r\n\r\n'


@dataclass
class Answers:
    ttl: int = 0                 # how many hops an answer may still make: starts at 64, 128 or 255
    windows: str = ""            # NetBIOS name
    services: set = field(default_factory=set)     # Bonjour, for example "_airplay._tcp"
    upnp: str = ""               # what its UPnP server calls itself

    @property
    def name(self) -> str:
        return self.windows


def ask(ip: str) -> Answers:
    with ThreadPoolExecutor(4) as pool:
        return Answers(*pool.map(lambda question: question(ip), (ttl, netbios, bonjour, upnp)))


def ttl(ip: str) -> int:
    text = run("ping", *(("-n", "1", "-w", "1000") if WIN else ("-n", "-c", "1", "-W", "1")), ip)
    m = re.search(r"\bttl[=:](\d+)", text, re.I)
    return int(m[1]) if m else 0


def _send(ip: str, port: int, data: bytes, answers=1) -> list[bytes]:
    got = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(TIMEOUT)
            s.connect((ip, port))                       # only answers from this device count
            s.send(data)
            while len(got) < answers:
                got.append(s.recv(4096))
    except OSError:
        pass
    return got


def netbios(ip: str) -> str:
    number = random.randrange(65536)
    question = struct.pack("!6H", number, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\0" + struct.pack("!2H", 0x21, 1)
    return next((parse_netbios(d, number) for d in _send(ip, 137, question)), "")


def parse_netbios(data: bytes, number: int) -> str:
    """The first unique name of the kind "workstation" in the answer"""
    try:
        if struct.unpack("!H", data[:2])[0] != number:
            return ""
        i = 12 + 34 + 10                                # header, repeated name, kind and lengths
        for n in range(data[i]):
            name, kind, flags = struct.unpack("!15sBH", data[i + 1 + 18 * n:i + 19 + 18 * n])
            if kind == 0 and not flags & 0x8000:
                return "".join(c for c in name.decode("ascii", "replace").strip() if c.isprintable())
    except (IndexError, struct.error):
        pass
    return ""


def bonjour(ip: str) -> set[str]:
    labels = ("_services", "_dns-sd", "_udp", "local")
    question = struct.pack("!6H", 0, 0, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in labels) + b"\0" + struct.pack("!2H", 12, 0x8001)
    return set().union(*map(parse_bonjour, _send(ip, 5353, question, 2)))


def parse_bonjour(data: bytes) -> set[str]:
    """Every service name in the packet, wherever it stands"""
    return {f"_{a.decode()}._{b.decode()}" for a, b in re.findall(rb"[\x02-\x3f]_([a-zA-Z0-9-]{1,30})\x04_(tcp|udp)", data)
            if a != b"dns-sd"}


def upnp(ip: str) -> str:
    for target in (b"upnp:rootdevice", b"ssdp:all"):
        for data in _send(ip, 1900, SSDP % (ip.encode(), target)):
            if m := re.search(rb"^server:[ \t]*([^\r\n]{1,120})", data, re.I | re.M):
                return "".join(c for c in m[1].decode("utf-8", "replace") if c.isprintable()).strip()
    return ""


# What people see first: names. Then what the device says about itself, then its maker.
NAMES = (("iphone", "iOS"), ("ipad", "iPadOS"), (r"mac-?book|imac|mac-?mini|mac-?studio", "macOS"), ("apple-?tv", "tvOS"),
         (r"android|galaxy|pixel-|redmi|xiaomi|poco-|oneplus|huawei|honor-|oppo|realme", "Android"),
         (r"desktop-[a-z0-9]{7}$|laptop-[a-z0-9]{8}$|^win(dows)?[-0-9]", "Windows"), (r"raspberry", "Raspberry Pi OS"),
         (r"webos|lg-?tv", "webOS"), (r"tizen|samsung.*tv|\[tv\]", "Tizen"), (r"playstation|^ps[345]", "PlayStation"), ("xbox", "Xbox"),
         ("nintendo", "Nintendo"), (r"fritz", "FRITZ!OS"), ("synology|diskstation", "Synology DSM"),
         (r"^(fedora|ubuntu|debian|archlinux|manjaro|linuxmint|opensuse)", "Linux"),
         (r"^esp[-_]|shelly|tasmota|tuya|wled|sonoff", "os_small"), (r"printer|drucker|officejet|laserjet|deskjet|epson|brother|canon", "os_printer"),
         (r"chromecast|google-home|nest-", "Google Cast"), ("echo-|amazon-|fire-?tv", "Fire OS"))
UPNP = (("windows", "Windows"), (r"fritz", "FRITZ!OS"), ("webos", "webOS"), (r"tizen|sec_hhp|samsung", "Tizen"), ("roku", "Roku OS"),
        ("playstation", "PlayStation"), ("darwin|macos", "macOS"), ("android", "Android"), (r"openwrt", "OpenWrt"), (r"linux/?[\d.]*", "Linux"))
SERVICES = (("_apple-mobdev2._tcp", "iOS"), ("_androidtvremote2._tcp", "Android TV"), ("_googlecast._tcp", "Google Cast"),
            ("_amzn-wplay._tcp", "Fire OS"), ("_ipp._tcp", "os_printer"), ("_ipps._tcp", "os_printer"), ("_pdl-datastream._tcp", "os_printer"),
            ("_adisk._tcp", "macOS"), ("_companion-link._tcp", "Apple"), ("_airplay._tcp", "Apple"), ("_workstation._tcp", "Linux"),
            ("_hap._tcp", "os_small"))
MAKERS = (("apple", "Apple (iOS / macOS)"), ("raspberry", "Raspberry Pi OS"), (r"avm\b", "FRITZ!OS"), ("nintendo", "Nintendo"),
          ("sony interactive", "PlayStation"), (r"espressif|tuya|shelly|itead", "os_small"), ("sonos", "Sonos"), ("roku", "Roku OS"),
          (r"hewlett packard$|hp inc|canon|epson|brother|kyocera|lexmark", "os_printer"), ("synology", "Synology DSM"),
          (r"samsung|xiaomi|huawei|oneplus|oppo|motorola|google", "Android"), ("vmware|proxmox|qemu", "os_virtual"))


def judge(a: Answers, name: str, vendor: str, private: bool, router: bool) -> tuple[str, bool, list[str]]:
    """(system, did the device say it itself?, signs)"""
    signs = [f"TTL {a.ttl}"] if a.ttl else []
    signs += [f"NetBIOS: {a.windows}"] if a.windows else []
    signs += [f"UPnP: {a.upnp}"] if a.upnp else []
    signs += ["Bonjour: " + ", ".join(sorted(a.services)[:8])] if a.services else []

    def match(table, text):
        return next((system for pattern, system in table if re.search(pattern, text, re.I)), "") if text else ""
    said = match(UPNP, a.upnp)
    if said and said != "Linux":
        return said, True, signs
    if a.windows and a.ttl > 64:
        return "Windows", True, signs
    by_service = next((system for service, system in SERVICES if service in a.services), "")
    by_name = match(NAMES, name)
    if by_name and not (router and by_name == "Linux"):
        return by_name, False, signs + [name]
    if by_service:
        return by_service, by_service not in ("Apple", "os_small"), signs
    if a.windows and not a.ttl:
        return "Windows", False, signs
    if router:
        return match(MAKERS, vendor) if re.search(r"avm\b", vendor, re.I) else said or "os_network", bool(said), signs
    if by_maker := match(MAKERS, vendor):
        return by_maker, False, signs + [vendor]
    if said or a.windows:
        return "Linux", bool(said), signs               # Samba answers to NetBIOS too
    if 64 < a.ttl <= 128:
        return "Windows", False, signs
    if private:
        return "os_phone", False, signs
    if a.ttl > 128:
        return "os_network", False, signs
    return ("os_unixlike", False, signs) if a.ttl else ("", False, signs)
