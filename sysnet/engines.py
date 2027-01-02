"""The virus scanners behind the protection: ClamAV on Linux, the installed antivirus on Windows, a list of known
malware, and VirusTotal when the user has entered a key. No Qt."""
from __future__ import annotations

import ctypes
import http.client
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from . import net
from .probe import NO_WINDOW, WIN, clean, run
from .risk import download

HASHES = ("raw.githubusercontent.com", "/Neo23x0/signature-base/master/iocs/hash-iocs.txt")       # the list of the scanner LOKI, Detection Rule License 1.1
EMPTY = {"d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
PATH = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin"


@dataclass
class Hit:
    path: str
    name: str                                   # what the scanner calls it
    engine: str


# ------------------------------------------------------- a list of known malware

def parse_hashes(text: str) -> dict[str, str]:
    """HASH;comment, one per line"""
    out = {}
    for line in text.splitlines():
        value, _, comment = line.partition(";")
        value = value.strip().lower()
        if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", value) and value not in EMPTY and len(out) < 200_000:
            out[value] = clean(re.sub(r"https?://\S+", "", comment).strip(" -"), 80) or "malware"
    return out


class KnownBad:
    MAX_AGE = 20 * 3600

    def __init__(self, folder: Path, get=download, clock=time.time):
        self.path, self._get, self._clock = Path(folder) / "lists" / "malware.txt", get, clock
        self.names: dict[str, str] = {}
        self._tried = 0.0

    def load(self):
        try:
            self.names = parse_hashes(self.path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            self.names = {}

    def refresh(self) -> bool:
        """Once a day; asks at most every half hour when that fails. Call it from a side thread."""
        if not self.names:
            self.load()
        now = self._clock()
        try:
            if 0 <= now - self.path.stat().st_mtime < self.MAX_AGE:
                return False
        except OSError:
            pass
        if now - self._tried < 1800:
            return False
        self._tried = now
        try:
            text = self._get(*HASHES)
            if not (names := parse_hashes(text)):
                return False
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".new")
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, self.path)
            os.utime(self.path, (now, now))
            self.names = names
            return True
        except (OSError, ValueError, http.client.HTTPException):
            return False

    def find(self, *values: str) -> str:
        return next((self.names[v] for v in values if v in self.names), "")


# ----------------------------------------------------------------------- ClamAV

class Clam:
    name = "ClamAV"

    def __init__(self, base: str = "", which=shutil.which):
        self.base, self._which = base, which                         # base: another folder of signatures, for the tests
        self._daemon, self._asked = False, -1e9

    @property
    def tool(self) -> str:
        return self._which("clamscan", path=PATH) or "" if not WIN else ""

    def signatures(self) -> float:
        """When the signatures were last renewed; 0: there are none"""
        newest = 0.0
        for folder in [self.base] if self.base else ["/var/lib/clamav", "/var/lib/clamav-unofficial-sigs"]:
            try:
                with os.scandir(folder) as files:
                    newest = max([newest, *(f.stat().st_mtime for f in files if f.name.startswith(("daily", "main")) or self.base)])
            except OSError:
                pass
        return newest

    def ready(self) -> bool:
        return bool(self.tool) and self.signatures() > 0

    def daemon(self) -> bool:
        """clamd keeps the signatures in memory: a file then takes no time at all. Asked every five minutes."""
        if time.monotonic() - self._asked > 300 and not self.base:
            self._asked, tool = time.monotonic(), self._which("clamdscan", path=PATH)
            try:
                self._daemon = bool(tool) and subprocess.run([tool, "--ping", "1"], capture_output=True, timeout=10).returncode == 0
            except (OSError, subprocess.SubprocessError):
                self._daemon = False
        return self._daemon

    def scan(self, paths: list[str], cancel=None, seen=None, timeout=900, whole=False) -> tuple[list[Hit], bool]:
        """(what was found, did it work). whole: paths are folders. seen(path) is called for each file that was looked at."""
        paths = [p for p in paths if "\n" not in p and "\r" not in p and os.path.exists(p)]
        if not paths or not self.ready():
            return [], not paths
        fast = self.daemon()
        with tempfile.NamedTemporaryFile("w", suffix=".list", encoding="utf-8", errors="surrogateescape") as names:
            names.write("\n".join(paths) + "\n")
            names.flush()
            if fast:
                cmd = [self._which("clamdscan", path=PATH), "--fdpass", "--multiscan", "--no-summary", "--stdout", f"--file-list={names.name}"]
            else:
                cmd = [self.tool, "--no-summary", "--stdout", "--max-filesize=500M", "--max-scansize=1000M", "--follow-dir-symlinks=0", "--follow-file-symlinks=0", f"--file-list={names.name}",
                       *(["--recursive", "--cross-fs=no"] if whole else []), *([f"--database={self.base}"] if self.base else [])]
            code, out = stream(["nice", "-n", "15", *cmd], cancel, timeout, lambda line: seen and seen(line.rsplit(": ", 1)[0]))
        found = []
        for line in out:
            if m := re.fullmatch(r"(.+): (.+) FOUND", line):
                found.append(Hit(m[1], clean(m[2], 100), self.name))
        return found, code in (0, 1)


def stream(cmd: list[str], cancel, timeout: float, each=None) -> tuple[int, list[str]]:
    """Runs a long command and reads its lines; keeps only those that say that something was found"""
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="surrogateescape", **NO_WINDOW)
    except OSError:
        return -1, []
    over = threading.Event()

    def watch():
        end = time.monotonic() + timeout
        while not over.wait(0.3):
            if time.monotonic() > end or (cancel and cancel.is_set()):
                p.kill()
                return
    threading.Thread(target=watch, daemon=True).start()
    out = []
    try:
        for line in p.stdout:
            line = line.rstrip("\r\n")
            if each:
                each(line)
            if (line.endswith(" FOUND") or WIN) and len(out) < 20_000:
                out.append(line)
        return p.wait(), out
    finally:
        over.set()
        p.stdout.close()


# -------------------------------------------------------- Windows: the installed antivirus

class Amsi:
    """Windows hands the contents to whichever antivirus is installed and passes on its answer. Needs no rights."""
    MOST = 60_000_000
    _lock = threading.Lock()

    def __init__(self):
        self._context = None

    def scan(self, path: str) -> bool | None:
        """True: malware. None: nobody answered"""
        if not WIN:
            return None
        try:
            if os.path.getsize(path) > self.MOST:
                return None
            data = Path(path).read_bytes()
            with self._lock:
                dll = ctypes.WinDLL("amsi.dll", winmode=0x800)
                if self._context is None:
                    context = ctypes.c_void_p()
                    if dll.AmsiInitialize(ctypes.c_wchar_p("SysNet Monitoring"), ctypes.byref(context)):
                        return None
                    self._context = context
                result = ctypes.c_int()
                buffer = ctypes.create_string_buffer(data, len(data) or 1)
                if dll.AmsiScanBuffer(self._context, buffer, ctypes.c_ulong(len(data)), ctypes.c_wchar_p(os.path.basename(path)[:200]), None, ctypes.byref(result)):
                    return None
                return result.value >= 32768
        except (OSError, AttributeError, ValueError, MemoryError):
            return None


class Defender:
    name = "Microsoft Defender"

    def __init__(self):
        self.amsi = Amsi()

    @property
    def tool(self) -> str:
        if not WIN:
            return ""
        base = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft/Windows Defender/Platform"
        try:
            places = sorted(base.iterdir(), key=lambda p: [int(x) for x in re.findall(r"\d+", p.name)], reverse=True)
        except OSError:
            places = []
        for p in [*places, Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Defender"]:
            if (p / "MpCmdRun.exe").is_file():
                return str(p / "MpCmdRun.exe")
        return ""

    def ready(self) -> bool:
        return bool(self.tool)

    def signatures(self) -> float:
        return 0.0

    def status(self) -> dict:
        """Is the real-time protection of Windows itself on, and how old are its signatures?"""
        text = run("WindowsPowerShell\\v1.0\\powershell", "-NoProfile", "-NonInteractive", "-Command",
                   "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusSignatureAge,IsTamperProtected,AMRunningMode | ConvertTo-Json -Compress", timeout=30) if WIN else ""
        try:
            data = json.loads(text)
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def scan(self, paths: list[str], cancel=None, seen=None, timeout=900, whole=False, kind=3) -> tuple[list[Hit], bool]:
        """kind: 1 quick, 2 the whole computer, 3 these paths"""
        out, worked = [], True
        for path in paths if kind == 3 else [""]:
            if cancel and cancel.is_set():
                break
            if kind == 3 and not whole and (said := self.amsi.scan(path)) is not None:
                if said:
                    out.append(Hit(path, "", "AMSI"))
                if seen:
                    seen(path)
                continue
            if not self.tool:
                worked = False
                continue
            cmd = [self.tool, "-Scan", "-ScanType", str(kind), *(["-File", path, "-DisableRemediation"] if kind == 3 else [])]
            code, lines = stream(cmd, cancel, timeout)
            hits = parse_defender(lines, path)
            out += hits or ([Hit(path, "", self.name)] if code == 2 and any("threat" in x.lower() for x in lines) else [])
            worked &= code in (0, 2)
            if seen:
                seen(path)
        return out, worked


def parse_defender(lines: list[str], path: str) -> list[Hit]:
    """Threat : Virus:DOS/EICAR_Test_File  /  Resources : 1 total  /  file : C:\\x"""
    out, name = [], ""
    for line in lines:
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "threat" and value:
            name = clean(value, 100)
        elif key in ("file", "containerfile") and name and re.match(r"[A-Za-z]:\\", value):
            out.append(Hit(value.split("->")[0], name, Defender.name))
    return out or ([Hit(path, name, Defender.name)] if name else [])


# ------------------------------------------------------------------- VirusTotal

@dataclass
class Opinion:
    known: bool = False
    bad: int = 0                                # scanners that call it malicious
    odd: int = 0
    total: int = 0
    name: str = ""                              # what most of them call it
    sandbox: list = field(default_factory=list)  # what was seen when it ran in VirusTotal's own computers
    sent: bool = False
    error: str = ""                             # texts: vt_<error>
    link: str = ""


class VirusTotal:
    """With the user's own free key: four questions a minute and 500 a day"""
    HOST = "www.virustotal.com"
    PER_MINUTE, PER_DAY = 4, 500
    SMALL, LARGE = 32_000_000, 100_000_000

    def __init__(self, key: str, host="", clock=time.monotonic, sleep=time.sleep, secure=True):
        self.key, self.host = key.strip(), host or self.HOST
        self._clock, self._sleep, self._secure = clock, sleep, secure
        self._asked: deque = deque(maxlen=self.PER_DAY)
        self._lock = threading.Lock()

    def wait(self, cancel=None) -> bool:
        """Keeps to the limits. False: not today any more, or cancelled."""
        while True:
            with self._lock:
                now = self._clock()
                if len(self._asked) >= self.PER_DAY and now - self._asked[0] < 86400:
                    return False
                last = [t for t in self._asked if now - t < 61]
                if len(last) < self.PER_MINUTE:
                    self._asked.append(now)
                    return True
                pause = 61 - (now - last[0])
            if cancel and cancel.is_set():
                return False
            self._sleep(min(2.0, max(0.05, pause)))

    def request(self, method: str, path: str, body=None, headers=None, host="", timeout=60) -> tuple[int, dict]:
        conn = (http.client.HTTPSConnection(host or self.host, timeout=timeout, context=ssl.create_default_context()) if self._secure
                else http.client.HTTPConnection(host or self.host, timeout=timeout))
        try:
            net.connect(conn)
            conn.request(method, path, body=body, headers={**net.UA, "Accept": "application/json", "x-apikey": self.key, **(headers or {})})
            res = conn.getresponse()
            raw = res.read(8_000_000)
        finally:
            conn.close()
        try:
            data = json.loads(raw)
        except ValueError:
            data = {}
        return res.status, data if isinstance(data, dict) else {}

    def ask(self, sha256: str, cancel=None) -> Opinion:
        """Only the fingerprint leaves the computer"""
        o = Opinion(link=f"https://www.virustotal.com/gui/file/{sha256}")
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            o.error = "file"
            return o
        if not self.wait(cancel):
            o.error = "limit"
            return o
        try:
            code, data = self.request("GET", f"/api/v3/files/{sha256}")
        except (OSError, http.client.HTTPException):
            o.error = "offline"
            return o
        if code == 404:
            return o
        if code != 200:
            o.error = {401: "key", 403: "key", 429: "limit"}.get(code, "offline")
            return o
        return read_opinion(data, o)

    def send(self, path: str, sha256: str, cancel=None, patience=600) -> Opinion:
        """Uploads the file and waits for the verdict. Whoever pays VirusTotal can read it afterwards."""
        o = Opinion(link=f"https://www.virustotal.com/gui/file/{sha256}")
        try:
            size = os.path.getsize(path)
            if size > self.LARGE:
                o.error = "large"
                return o
            where, host = "/api/v3/files", ""
            if size > self.SMALL:
                if not self.wait(cancel):
                    o.error = "limit"
                    return o
                code, data = self.request("GET", "/api/v3/files/upload_url")
                m = re.fullmatch(r"https://([a-z0-9.-]+\.virustotal\.com)(/\S*)", str(data.get("data")))       # nobody else gets the file or the key
                if code != 200 or not m:
                    o.error = "offline"
                    return o
                host, where = m[1], m[2]
            if not self.wait(cancel):
                o.error = "limit"
                return o
            line = f"sysnet{secrets.token_hex(12)}"
            ending = re.sub(r"[^A-Za-z0-9.]", "", os.path.splitext(path)[1])[:10]                              # the name of the file may be private
            head = f'--{line}\r\nContent-Disposition: form-data; name="file"; filename="sample{ending}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()
            tail = f"\r\n--{line}--\r\n".encode()
            with open(path, "rb") as f:
                body = _Parts(head, f, size, tail)
                code, data = self.request("POST", where, body, {"Content-Type": f"multipart/form-data; boundary={line}", "Content-Length": str(len(head) + size + len(tail))}, host, 300)
            if code == 409:                                   # somebody sent it a moment ago
                return self.ask(sha256, cancel)
            if code != 200:
                o.error = {401: "key", 403: "key", 429: "limit", 413: "large"}.get(code, "offline")
                return o
            o.sent, id = True, str((data.get("data") or {}).get("id", ""))
            end = self._clock() + patience
            while re.fullmatch(r"[\w=+/-]{10,200}", id) and self._clock() < end and not (cancel and cancel.is_set()):
                self._sleep(20)
                if not self.wait(cancel):
                    break
                code, data = self.request("GET", f"/api/v3/analyses/{id}")
                if code == 200 and ((data.get("data") or {}).get("attributes") or {}).get("status") == "completed":
                    last = self.ask(sha256, cancel)
                    last.sent = True
                    return last
            o.error = "slow"
        except (OSError, http.client.HTTPException, AttributeError, TypeError):
            o.error = "offline"
        return o


class _Parts:
    """A large upload without having it in memory"""

    def __init__(self, head: bytes, file, size: int, tail: bytes):
        self._head, self._file, self._left, self._tail = head, file, size, tail

    def read(self, n=65536) -> bytes:
        if self._head:
            out, self._head = self._head, b""
            return out
        if self._left > 0:
            out = self._file.read(min(n, self._left))
            self._left -= len(out)
            if not out:
                raise OSError("the file became shorter")
            return out
        out, self._tail = self._tail, b""
        return out


def read_opinion(data: dict, o: Opinion) -> Opinion:
    """The object of a file at VirusTotal. Every field may be missing or of another kind."""
    a = (data.get("data") or {}).get("attributes") if isinstance(data.get("data"), dict) else None
    if not isinstance(a, dict):
        o.error = "offline"
        return o

    def number(x):
        return x if isinstance(x, int) and 0 <= x < 1000 else 0
    stats = a.get("last_analysis_stats") if isinstance(a.get("last_analysis_stats"), dict) else {}
    o.known, o.bad, o.odd = True, number(stats.get("malicious")), number(stats.get("suspicious"))
    o.total = o.bad + o.odd + number(stats.get("undetected")) + number(stats.get("harmless"))
    named = a.get("popular_threat_classification")
    o.name = clean(str(named.get("suggested_threat_label") or ""), 80) if isinstance(named, dict) else ""
    seen = a.get("sandbox_verdicts")
    for name, v in list(seen.items())[:20] if isinstance(seen, dict) else []:
        if isinstance(v, dict) and v.get("category") in ("malicious", "suspicious"):
            words = v.get("malware_names") or v.get("malware_classification") or []
            o.sandbox.append(clean(f"{v.get('sandbox_name') or name}: {v['category']} {', '.join(map(str, words[:3])) if isinstance(words, list) else ''}", 120))
    return o


def local():
    """The scanner of this system"""
    return Defender() if WIN else Clam()
