"""Reads the network log of Chromium browsers (Brave, Chrome, Chromium, Edge, Vivaldi).

The browser writes it itself, through brave://net-export or a start option. It knows what
nobody outside the browser can see: the exact website of every address, also for QUIC.
Only host names and amounts are taken from it, never full addresses of pages. No Qt.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import psutil

from .conns import split_address

LARGEST = 1_500_000_000          # bytes of a log file
MOST_HOSTS = 600
MAX_MB = 200                     # the browser drops older events beyond this


# ------------------------------------------------------------------ reading

class NotALog(Exception):
    pass


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _number(x) -> int:
    """A time or an amount; 0 if it is something else"""
    try:
        n = int(x)
        return n if 0 <= n < 1 << 53 else 0
    except (ValueError, TypeError, OverflowError):
        return 0


def _group_host(group: str) -> str:
    """'pm/https://pypi.org <https://pypi.org same_site>' -> 'pypi.org'"""
    m = re.search(r"\b(?:https?|wss?)://(\[[^\]]+\]|[^\s/:<]+)", group)
    return m[1].lower() if m else ""


def _outside(host: str) -> bool:
    """A real destination, not this computer"""
    if not host or host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        a = ipaddress.ip_address(host.strip("[]"))
        return not (a.is_loopback or a.is_unspecified)
    except ValueError:
        return True


def _events(path: Path):
    """The constants, then one event after the other. The end may be missing."""
    if path.stat().st_size > LARGEST:
        raise NotALog("too large")
    with open(path, encoding="utf-8", errors="replace") as f:
        first = f.readline().strip()
        try:
            yield json.loads(first.rstrip(",") + ("" if first.endswith("}") and first.count('"events"') else "}"))["constants"]
        except (ValueError, KeyError, TypeError):
            yield from _whole(path)
            return
        for line in f:
            line = line.strip()
            if line.startswith('"events"'):
                line = line.split("[", 1)[-1].strip()
            last = line.endswith("],")
            line = line[:-2] if last else line.rstrip(",")
            if line.startswith('"polledData"'):
                try:
                    yield {"polled": json.loads(re.sub(r"\}\s*$", "", line.partition(":")[2].strip()) or "null")}
                except ValueError:
                    pass
            elif line.startswith("{"):
                try:
                    yield json.loads(line)
                except ValueError:
                    continue


def _whole(path: Path):
    """For logs that some tool has reformatted"""
    if path.stat().st_size > 200_000_000:
        raise NotALog("unknown format")
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        yield data["constants"]
        yield from data["events"]
        yield {"polled": data.get("polledData")}
    except (ValueError, KeyError, TypeError):
        raise NotALog("not a browser network log") from None


@dataclass
class Host:
    requests: int = 0
    down: int = 0
    up: int = 0
    quic: bool = False
    plain: bool = False          # unencrypted HTTP

    def __post_init__(self):
        self.ips, self.pages, self.errors, self.extensions = Counter(), Counter(), Counter(), set()


def parse(path: str | Path) -> dict:
    """What the log says about each host. Raises NotALog or OSError."""
    stream = _events(Path(path))
    constants = next(stream)
    try:
        kinds = {v: k for k, v in constants["logEventTypes"].items()}
        errors = {v: k for k, v in constants["netError"].items()}
        offset = _number(constants.get("timeTickOffset", 0))
    except (KeyError, TypeError, ValueError, AttributeError):
        raise NotALog("not a browser network log") from None
    hosts: dict[str, Host] = defaultdict(Host)
    group: dict[int, str] = {}                     # job -> host
    socket_host: dict[int, str] = {}
    socket_ip: dict[int, str] = {}
    traffic: dict[int, list[int]] = defaultdict(lambda: [0, 0])
    requests: dict[int, str] = {}
    names: dict[str, str] = {}                     # extension -> name
    dns_mode, first, last, count = None, None, None, 0
    for e in stream:
        if "polled" in e:
            for part in e["polled"] if isinstance(e["polled"], list) else [e["polled"]]:
                part = part if isinstance(part, dict) else {}
                config = (part.get("hostResolverInfo") or {}).get("dns_config") or {}
                if "secure_dns_mode" in config:
                    dns_mode = config["secure_dns_mode"], bool((config.get("doh_config") or {}).get("servers"))
                for x in part.get("extensionInfo") or []:
                    if isinstance(x, dict) and x.get("id"):
                        names[x["id"]] = str(x.get("name", ""))[:80]
            continue
        try:
            kind, source, p = kinds.get(e["type"], ""), e["source"]["id"], e.get("params") or {}
        except (KeyError, TypeError):
            continue
        if kind in ("SOCKET_BYTES_RECEIVED", "SOCKET_BYTES_SENT"):
            traffic[source][kind.endswith("SENT")] += _number(p.get("byte_count", 0))
            continue
        if kind in ("QUIC_SESSION_PACKET_RECEIVED", "QUIC_SESSION_PACKET_SENT"):
            traffic[source][kind.endswith("SENT")] += _number(p.get("size", 0))
            if p.get("peer_address") and source not in socket_ip:
                socket_ip[source] = split_address(p["peer_address"])[0]
            continue
        dependency = (p.get("source_dependency") or {}).get("id")
        if kind == "URL_REQUEST_START_JOB":
            if p.get("url"):
                url, host = p["url"], _host(p["url"])
                if not _outside(host) or not url.startswith(("http:", "https:", "ws:", "wss:")):
                    continue
                count += 1
                at = offset + _number(e.get("time", 0))
                first, last = min(first or at, at), max(last or at, at)
                requests[source] = host
                h = hosts[host]
                h.requests += 1
                h.plain |= url.startswith(("http:", "ws:"))
                page = str(p.get("network_isolation_key", "")).split(" ")[0]
                if page.startswith("http") and _host(page) and not _same_site(_host(page), host):
                    h.pages[_host(page)] += 1
                for origin in (str(p.get("initiator", "")), page):
                    if m := re.match(r"chrome-extension://([a-p]{32})", origin):
                        h.extensions.add(m[1])
            elif p.get("net_error") and source in requests:
                hosts[requests[source]].errors[errors.get(p["net_error"], str(p["net_error"]))] += 1
        elif kind == "QUIC_SESSION" and p.get("host"):
            socket_host[source] = p["host"].lower()
            hosts[p["host"].lower()].quic = True
        elif "group_id" in p:
            group[source] = _group_host(str(p["group_id"]))
        elif kind == "TCP_CONNECT" and p.get("remote_address"):
            socket_ip[source] = split_address(p["remote_address"])[0]
        elif dependency is not None and kind in ("CONNECT_JOB_SET_SOCKET", "SOCKET_POOL_BOUND_TO_SOCKET"):
            if group.get(source):
                socket_host.setdefault(dependency, group[source])
        elif kind == "HTTP2_SESSION" and p.get("host"):
            group[source] = p["host"].rsplit(":", 1)[0].lower()
        elif kind == "HTTP2_SESSION_INITIALIZED" and dependency is not None and group.get(source):
            socket_host.setdefault(dependency, group[source])
    for source, (down, up) in traffic.items():
        host, ip = socket_host.get(source, ""), socket_ip.get(source, "")
        if not _outside(host):
            continue
        h = hosts[host]
        h.down += down
        h.up += up
        if ip and _outside(ip):                    # a local proxy hides the real address
            h.ips[ip] += down + up + 1
    found = {k: h for k, h in hosts.items() if _outside(k)}
    order = sorted(found, key=lambda k: (-(found[k].down + found[k].up), -found[k].requests))[:MOST_HOSTS]
    used = {x for k in order for x in found[k].extensions}
    return {
        "browser": _browser_name(constants), "start": first, "end": last, "requests": count,
        "secure_dns": None if dns_mode is None else {0: "off", 1: "automatic", 2: "secure"}.get(dns_mode[0], "off"),
        "secure_dns_in_use": bool(dns_mode and dns_mode[0] and dns_mode[1]),
        "extensions": {x: names.get(x) or extension_name(x) for x in sorted(used)},
        "hosts": {k: {"requests": h.requests, "down": h.down, "up": h.up, "quic": h.quic, "plain": h.plain,
                      "ips": [ip for ip, _ in h.ips.most_common(6)], "pages": [x for x, _ in h.pages.most_common(5)],
                      "errors": dict(h.errors.most_common(4)), "extensions": sorted(h.extensions)}
                  for k, h in ((k, found[k]) for k in order)}}


def _same_site(a: str, b: str) -> bool:
    return a.split(".")[-2:] == b.split(".")[-2:]


def _browser_name(constants: dict) -> str:
    info = constants.get("clientInfo") or {}
    return f"{info.get('name', '')} {info.get('version', '')}".strip()[:60]


def finished(path: Path) -> bool:
    """The browser has written the end of the log."""
    try:
        size = path.stat().st_size
        if size < 1000:
            return False
        with open(path, "rb") as f:
            f.seek(-min(size, 20), os.SEEK_END)
            return f.read().rstrip().endswith((b"}", b"]}"))
    except OSError:
        return False


# ----------------------------------------------------------------- browsers

FOLDERS = {"Brave": "BraveSoftware/Brave-Browser", "Chrome": "google-chrome", "Chromium": "chromium",
           "Edge": "microsoft-edge", "Vivaldi": "vivaldi"}


def extension_name(extension: str) -> str:
    """Name of an installed extension, from its own files"""
    home = Path.home()
    bases = [home / ".config" / f for f in FOLDERS.values()] + \
        [home / ".var/app" / b.flatpak / "config" / FOLDERS[b.name] for b in BROWSERS if b.flatpak]
    if local := os.environ.get("LOCALAPPDATA"):
        bases += [Path(local) / p / "User Data" for p in ("BraveSoftware/Brave-Browser", "Google/Chrome", "Microsoft/Edge")]
    for base in bases:
        for file in sorted(base.glob(f"*/Extensions/{extension}/*/manifest.json"), reverse=True):
            try:
                manifest = json.loads(file.read_text(encoding="utf-8-sig"))
                name = str(manifest.get("name", ""))
                if m := re.fullmatch(r"__MSG_(\w+)__", name):
                    folder = file.parent / "_locales" / manifest.get("default_locale", "en") / "messages.json"
                    texts = {k.lower(): v for k, v in json.loads(folder.read_text(encoding="utf-8-sig")).items()}
                    name = str(texts[m[1].lower()]["message"])
                return name[:80]
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                continue
    return ""


@dataclass(frozen=True)
class Browser:
    name: str
    commands: tuple[str, ...]
    process: tuple[str, ...]
    flatpak: str = ""
    scheme: str = "chrome"

    def found(self) -> list[str] | None:
        """How to start it here"""
        for c in self.commands:
            if path := shutil.which(c):
                return [path]
        if self.flatpak and shutil.which("flatpak") and (
                (Path("/var/lib/flatpak/app") / self.flatpak).exists()
                or (Path.home() / ".local/share/flatpak/app" / self.flatpak).exists()):
            return ["flatpak", "run", self.flatpak]
        return None


BROWSERS = [
    Browser("Brave", ("brave-browser", "brave-browser-stable", "brave"), ("brave", "brave-browser"),
            "com.brave.Browser", "brave"),
    Browser("Chrome", ("google-chrome", "google-chrome-stable"), ("chrome", "google-chrome"), "com.google.Chrome"),
    Browser("Chromium", ("chromium-browser", "chromium"), ("chromium", "chromium-browser", "chromium-browse"),
            "org.chromium.Chromium"),
    Browser("Edge", ("microsoft-edge", "microsoft-edge-stable"), ("msedge", "microsoft-edge"),
            "com.microsoft.Edge", "edge"),
    Browser("Vivaldi", ("vivaldi", "vivaldi-stable"), ("vivaldi-bin", "vivaldi"), "com.vivaldi.Vivaldi", "vivaldi"),
]


def installed() -> list[Browser]:
    return [b for b in BROWSERS if b.found()]


def running(b: Browser) -> list[psutil.Process]:
    """Its main processes; page and helper processes have --type=..."""
    out = []
    for p in psutil.process_iter(["name", "uids"]):
        try:
            if p.info["name"] in b.process and (not p.info["uids"] or p.info["uids"].real == os.getuid()) \
                    and p.status() != psutil.STATUS_ZOMBIE and not any(a.startswith("--type=") for a in p.cmdline()):
                out.append(p)
        except (psutil.Error, OSError):
            continue
    return out


def close(b: Browser, patience: float = 20) -> bool:
    """Asks the browser to quit the normal way, so that it can restore its tabs."""
    processes = running(b)
    for p in processes:
        try:
            p.send_signal(signal.SIGTERM)
        except psutil.Error:
            pass
    end = time.monotonic() + patience
    while running(b):
        if time.monotonic() > end:
            return False
        time.sleep(0.3)
    return True


def log_path(b: Browser, folder: Path) -> Path:
    """Where the browser may write: a Flatpak sees only its own folder."""
    command = b.found() or []
    base = Path.home() / ".var/app" / b.flatpak / "cache" if command[:1] == ["flatpak"] else Path(folder) / "netlog"
    return base / "sysnet-netlog.json"


def record(b: Browser, folder: Path, seconds: int) -> Path:
    """Starts the browser with its own tabs and a log that ends by itself."""
    path = log_path(b, folder)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.unlink(missing_ok=True)
    subprocess.Popen([*b.found(), f"--log-net-log={path}", f"--net-log-duration={seconds}",
                      f"--net-log-max-size-mb={MAX_MB}", "--restore-last-session"],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)           # goes on when SysNet is closed
    return path


def exported(folder: Path, since: float = 0) -> Path | None:
    """The newest finished file from the net-export page"""
    files = []
    try:
        for p in Path(folder).glob("*net-export-log*.json"):
            if p.stat().st_mtime > since:
                files.append((p.stat().st_mtime, p))
    except OSError:
        return None
    files.sort()
    return files[-1][1] if files and finished(files[-1][1]) else None
