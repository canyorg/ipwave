"""Backups: what, where to, how often and for how long. No Qt.

Three ways: "smart" (the program restic: only what changed, encrypted), "single" (one zip, or one encrypted archive) and
"mirror" (ordinary files on a disk, older versions beside them). The places: a USB disk, a server over SSH, Google
Drive (the program rclone), Proton Drive (Proton's own program), a folder, or, for the image, just this computer. Nothing happens before the user has made a backup plan and switched it on.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

import psutil

from . import block
from .bridge import Bridge
from .probe import LINUX, NO_WINDOW, WIN, clean
from .store import _JsonFile, is_number

IMAGE, ALL, CHOSEN = "image", "all", "chosen"                      # the whole system, the home folder, some folders
SMART, SINGLE, MIRROR = "smart", "single", "mirror"
USB, SSH, DRIVE, PROTON, FOLDER, HERE = "usb", "ssh", "drive", "proton", "folder", "here"      # HERE: the image stays where it was made
WHAT, WAYS, PLACES = (IMAGE, ALL, CHOSEN), (SMART, SINGLE, MIRROR), (HERE, USB, SSH, DRIVE, PROTON, FOLDER)
RHYTHMS = {"always": 900, "daily": 86400, "weekly": 7 * 86400, "monthly": 30 * 86400, "hand": float("inf")}      # hand: only when the user presses the button
KEEP = {"daily": 7, "weekly": 4, "monthly": 3}                     # every day, every week, and this and the last two months
RETRY, PRUNE, CHECK = 1800, 86400, 30 * 86400
OPEN = "sysnet"                                                    # the password of a smart backup without encryption: restic always wants one
HOST = re.compile(r"(?!-)[A-Za-z0-9.:_-]{1,200}")
USER = re.compile(r"(?!-)[A-Za-z0-9._@\\-]{1,64}")
FAR = re.compile(r"(?!-)[\w./~@+ -]{1,300}")                       # a path on a server: nothing that a shell or sftp could misunderstand
UUID = re.compile(r"[0-9A-Za-z-]{4,64}")
SKIP = (".cache", ".local/share/sysnet-data/proton", ".local/share/Trash", ".local/share/sysnet-data/checking", ".local/share/sysnet-data/quarantine", ".local/share/baloo", ".local/share/gvfs-metadata", ".thumbnails", ".npm/_cacache", ".cargo/registry", ".gradle/caches",
        ".var/app/*/cache", "AppData/Local/Temp", "AppData/Local/Microsoft/Windows/INetCache", "AppData/Local/Microsoft/Windows/WebCache", "AppData/Local/Packages/*/AC/Temp", "AppData/Local/CrashDumps",
        "AppData/Local/sysnet-data/checking", "AppData/Local/sysnet-data/quarantine", "NTUSER.DAT*", "ntuser.dat.LOG*", "*/Cache/Cache_Data", "*/Code Cache", "*/GPUCache")
KEYS = (".local/share/sysnet-data/keys.json", "AppData/Local/sysnet-data/keys.json")      # only into encrypted backups
DONE = re.compile(r"(?P<head>[\w-]+)_(?P<at>\d{4}-\d\d-\d\d_\d\d-\d\d)\.(zip|iso|tar\.gz\.gpg|iso\.gpg)")


class Trouble(Exception):
    """key of a text: bk_e_<key>; detail: what the program said"""

    def __init__(self, key: str, detail=""):
        super().__init__(f"{key}: {detail}")
        self.key, self.detail = key, clean(detail, 300)


# ---------------------------------------------------------------- the plans

def tidy(p: dict) -> dict | None:
    """A plan with every field checked, or None"""
    if not isinstance(p, dict) or not all(isinstance(p.get(k), str) for k in ("what", "place")) or p["what"] not in WHAT or p["place"] not in PLACES:
        return None

    def text(x, most=300):
        return clean(x, most) if isinstance(x, str) else ""

    def number(x, low, high, otherwise):
        return int(x) if is_number(x) and low <= x <= high else otherwise
    where, keep = p.get("where") if isinstance(p.get("where"), dict) else {}, p.get("keep") if isinstance(p.get("keep"), dict) else {}

    def one_of(x, some, otherwise):
        return x if isinstance(x, str) and x in some else otherwise
    what, place, way = p["what"], p["place"], one_of(p.get("way"), WAYS, SMART)
    if way == MIRROR and (what == IMAGE or place not in (USB, FOLDER)):
        way = SMART
    if place == HERE and (what != IMAGE or not LINUX):
        return None
    if place == HERE:
        way = SINGLE
    out = {"id": p["id"] if isinstance(p.get("id"), str) and re.fullmatch(r"[0-9a-f]{12}", p["id"]) else secrets.token_hex(6), "name": text(p.get("name"), 60), "on": p.get("on") is True, "what": what, "way": way, "place": place,
           "paths": [x for x in p.get("paths") or [] if isinstance(x, str) and os.path.isabs(x) and "\n" not in x and len(x) < 2000][:200] if isinstance(p.get("paths"), list) else [],
           "skip": [text(x, 200) for x in p.get("skip") or [] if text(x)][:200] if isinstance(p.get("skip"), list) else [],
           "home": p.get("home") is not False, "secret": p.get("secret") is not False and way != MIRROR and place != HERE, "every": one_of(p.get("every"), RHYTHMS, "daily"),
           "keep": {k: number(keep.get(k), 0, 100, n) for k, n in KEEP.items()}, "three": p.get("three") is True and way != MIRROR and place != HERE, "at": number(p.get("at"), 0, 23, -1), "limit": number(p.get("limit"), 0, 100_000, 0),
           "where": {"uuid": text(where.get("uuid"), 64), "label": text(where.get("label"), 60), "folder": text(where.get("folder"), 200), "host": text(where.get("host"), 200), "user": text(where.get("user"), 64),
                     "port": number(where.get("port"), 1, 65535, 22), "path": text(where.get("path"), 300)}}
    if what == IMAGE and out["every"] == "always":
        out["every"] = "weekly"
    out["wish"] = p.get("wish") is True                             # "back up now" was pressed: the next image goes out at once
    for k in ("tried", "done", "pruned", "checked", "size", "files", "began"):
        out[k] = p[k] if is_number(p.get(k)) and p[k] >= 0 else 0
    out["error"], out["detail"], out["source"] = text(p.get("error"), 30), text(p.get("detail"), 300), text(p.get("source"), 200)
    return out


def flaw(p: dict) -> str:
    """Why this plan cannot work; "" when it can"""
    w = p["where"]
    if p["what"] == CHOSEN and not p["paths"]:
        return "paths"
    if p["place"] == USB and not UUID.fullmatch(w["uuid"]):
        return "usb"
    if p["place"] == SSH and not (HOST.fullmatch(w["host"]) and USER.fullmatch(w["user"]) and FAR.fullmatch(w["path"] or "sysnet-backup")):
        return "ssh"
    if p["place"] == FOLDER and not os.path.isabs(w["path"]):
        return "folder"
    if p["place"] in (USB, DRIVE, PROTON) and w["folder"] and (not FAR.fullmatch(w["folder"]) or ".." in w["folder"].split("/") or w["folder"].startswith(("/", "~"))):
        return "folder"
    if p["way"] == SINGLE and p["secret"] and not LINUX:
        return "single_secret"
    if p["what"] == IMAGE and WIN and p["place"] != USB:
        return "image_windows"
    return ""


def outside(p: dict) -> bool:
    """Does a copy of this plan survive when the disk of this computer dies?"""
    if p["place"] == FOLDER:
        return device(p["where"]["path"]) not in {device(str(Path.home())), device(os.environ.get("SystemDrive", "C:") + "\\" if WIN else "/")}
    return p["place"] != HERE


def device(path: str) -> str:
    """The disk that a path is on; on btrfs several folders are volumes of their own on the same one"""
    best = ("", "")
    path = os.path.normcase(os.path.realpath(path))
    for d in psutil.disk_partitions(all=True):
        m = os.path.normcase(d.mountpoint)
        if len(m) > len(best[0]) and (path == m or path.startswith(m.rstrip("/\\") + os.sep)):
            best = (m, d.device)
    return best[1]


def three(times: list[float]) -> set[float]:
    """Three backups: the newest, one that is up to a week old and one that is up to five weeks old.

    Counting by the calendar would leave, on the first of a month, nothing that is older than a few days. So the middle
    one moves on only when it is a week old, and the oldest goes only when it is a month old; its place is then taken by
    the one from a week ago. After the first weeks there is always one that is at least a week old."""
    kept: list[float] = []
    for t in sorted(set(times)):
        kept.append(t)
        if len(kept) > 3:
            month, week, before, new = kept
            kept.remove(before if new - week < 6.9 * 86400 else week if new - month < 29.5 * 86400 else month)
    return set(kept)


def slot(at: int, now: float) -> float:
    """The last time that the clock showed this hour"""
    d = datetime.fromtimestamp(now).replace(hour=at, minute=0, second=0, microsecond=0)
    return (d if d.timestamp() <= now else d - timedelta(days=1)).timestamp()


def due(p: dict, now: float) -> bool:
    if not p["on"] or flaw(p):
        return False
    if p["error"] and now - p["tried"] < RETRY and now >= p["tried"]:
        return False
    if p["what"] == IMAGE and LINUX and (p["wish"] or p["place"] == HERE):
        return True                                                # as soon as there is a new one
    if p["every"] == "hand":
        return False
    if p["at"] >= 0 and p["every"] != "always" and not (p["what"] == IMAGE and LINUX):      # at its hour, or as soon as the computer runs again
        last_time = slot(p["at"], now)
        return p["done"] > now or p["done"] < last_time and (p["every"] == "daily" or last_time - p["done"] > RHYTHMS[p["every"]] - 43200)
    return not 0 <= now - p["done"] < RHYTHMS[p["every"]] * (0.97 if p["every"] != "always" else 1)


def late(p: dict, now: float) -> bool:
    """Is the newest backup much older than it should be?"""
    return p["on"] and p["every"] != "hand" and now - (p["done"] or p["began"] or now) > max(2 * 86400, 2.5 * RHYTHMS[p["every"]])


def survivors(times: list[float], keep: dict) -> set[float]:
    """Which of these backups stay: the newest of each of the last days, weeks and months, and the newest of all"""
    out, times = set(times and [max(times)]), sorted(times, reverse=True)
    for name, shape in (("daily", "%Y-%m-%d"), ("weekly", "%G-%V"), ("monthly", "%Y-%m")):
        seen = {}
        for t in times:
            seen.setdefault(datetime.fromtimestamp(t).strftime(shape), t)
        out |= set(list(seen.values())[:keep[name]])
    return out


# ----------------------------------------------------------------- programs

def find(name: str) -> str:
    """restic, rclone, gpg, ssh: never from the current folder"""
    if LINUX:
        return shutil.which(name, path="/usr/bin:/bin:/usr/local/bin:/home/linuxbrew/.linuxbrew/bin") or ""
    places = [os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Microsoft\WinGet\Links"), os.path.join(os.environ.get("ProgramFiles", ""), r"WinGet\Links"), os.path.join(os.environ.get("ProgramData", ""), r"chocolatey\bin"),
              os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\OpenSSH"), os.path.join(os.environ.get("USERPROFILE", ""), r"scoop\shims")]
    return next((p for d in places if os.path.isabs(d) and os.path.isfile(p := os.path.join(d, name + ".exe"))), "")


def missing(p: dict) -> list[str]:
    """Programs that this plan needs and that are not there"""
    need = (["restic"] if p["way"] == SMART else []) + (["rclone"] if p["place"] == DRIVE else []) + (["proton-drive"] if p["place"] == PROTON else []) + (["ssh", "sftp"] if p["place"] == SSH else []) + (["gpg"] if p["way"] == SINGLE and p["secret"] else []) + \
        (["rear"] if p["what"] == IMAGE and LINUX else [])
    if p["what"] == IMAGE and WIN:
        need = []
    return [n for n in need if not (find(n) or n == "proton-drive" and proton() or n == "rear" and shutil.which("rear", path="/usr/sbin:/usr/bin:/sbin"))]


def call(cmd: list[str], env=None, text="", timeout=120.0, cancel=None, each=None, feed=None, cwd=None) -> tuple[int, str, str]:
    """(exit code, output, errors). each(line): the output as it comes. feed(pipe): writes the input."""
    full = {**os.environ, **({} if WIN else {"LC_ALL": "C.UTF-8"}), **(env or {})}
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=full, cwd=cwd, **NO_WINDOW)
    except OSError as e:
        return -1, "", str(e)
    over, errors, out = threading.Event(), [], []

    def guard():
        end = time.monotonic() + timeout
        while not over.wait(0.3):
            if time.monotonic() > end or cancel and cancel.is_set():
                p.kill()
                return

    def listen():
        for raw in p.stderr:
            errors.append(raw.decode("utf-8", "replace").rstrip())
            del errors[:-60]
    threads = [threading.Thread(target=f, daemon=True) for f in (guard, listen)]
    for t in threads:
        t.start()
    try:
        def write():
            try:
                feed(p.stdin) if feed else p.stdin.write(text.encode())
                p.stdin.close()
            except OSError:
                pass
        w = threading.Thread(target=write, daemon=True)
        w.start()
        for raw in p.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if each and each(line):
                continue
            out.append(line)
            del out[:-20_000]
        code = p.wait()
        w.join(10)
    finally:
        over.set()
        for t in threads:
            t.join(2)
        for f in (p.stdout, p.stderr):
            f.close()
    return code, "\n".join(out), "\n".join(errors)


# -------------------------------------------------------------------- disks

def disks() -> list[dict]:
    """Disks that a backup can go to: [{"uuid", "label", "mount", "free", "total"}]; not the one that the system runs from"""
    out, names = [], {}
    if LINUX:
        for p in Path("/dev/disk/by-uuid").glob("*"):
            names[os.path.realpath(p)] = p.name
    here = os.stat(Path.home()).st_dev if not WIN else os.environ.get("SystemDrive", "C:").upper()
    for d in psutil.disk_partitions(all=False):
        try:
            if LINUX:
                uuid = names.get(os.path.realpath(d.device), "")
                if not uuid or os.stat(d.mountpoint).st_dev == here or d.mountpoint == "/" or d.mountpoint.startswith(("/boot", "/snap", "/var")) or d.fstype in ("squashfs", "iso9660"):
                    continue
            else:
                if d.mountpoint[:2].upper() == here or "cdrom" in d.opts:
                    continue
                uuid = serial(d.mountpoint)
            if UUID.fullmatch(uuid):
                use = psutil.disk_usage(d.mountpoint)
                out.append({"uuid": uuid, "label": clean(os.path.basename(d.mountpoint.rstrip("/\\")) or d.mountpoint, 60), "mount": d.mountpoint, "free": use.free, "total": use.total})
        except OSError:
            continue
    return out


def serial(mount: str) -> str:
    """Windows gives every volume a number"""
    import ctypes
    n = ctypes.c_ulong()
    return f"{n.value:08X}" if ctypes.windll.kernel32.GetVolumeInformationW(ctypes.c_wchar_p(mount), None, 0, ctypes.byref(n), None, None, None, 0) else ""


def size_of(path: str) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                continue
    return total


# ----------------------------------------------------------- one plan at work

class Work:
    """Carries out one plan. Raises Trouble."""

    def __init__(self, plan: dict, folder: Path, password="", cancel=None, tell=None, clock=time.time, find_disks=None):
        self.p, self.folder, self.password = plan, Path(folder), password if plan["secret"] else OPEN
        self.cancel, self._tell, self._clock, self._disks = cancel or threading.Event(), tell or (lambda percent, text: None), clock, find_disks or disks
        self._bridge: Bridge | None = None
        self.unread, self.sizes = 0, {}
        self.tag = "sysnet-" + plan["id"]

    def check_cancel(self):
        if self.cancel.is_set():
            raise Trouble("stopped")

    # -- where

    def near(self) -> str:
        """The folder on a disk, made if need be. Never on the system's own disk by mistake when the USB disk is not there."""
        w = self.p["where"]
        if self.p["place"] == USB:
            disk = next((d for d in self._disks() if d["uuid"] == w["uuid"]), None)
            if not disk:
                raise Trouble("unplugged", w["label"])
            base = os.path.join(disk["mount"], *(w["folder"] or "SysNet-Backup").split("/"))
        else:
            base = w["path"]
            if not os.path.isdir(os.path.dirname(base.rstrip("/\\")) or base) and not os.path.isdir(base):
                raise Trouble("folder_gone", base)
        try:
            os.makedirs(base, exist_ok=True)
        except OSError as e:
            raise Trouble("write", e.strerror or "") from None
        for inner in self.sources():
            if os.path.isdir(inner) and os.path.realpath(base) == os.path.realpath(inner):
                raise Trouble("inside")
        return base

    def far(self) -> str:
        """The folder on a server or in Drive"""
        w = self.p["where"]
        return (w["path"] or "sysnet-backup").rstrip("/") if self.p["place"] == SSH else (w["folder"] or "SysNet-Backup").strip("/")

    def ssh_options(self) -> list[str]:
        return ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30"]

    def sftp(self, *commands: str, timeout=600.0) -> tuple[int, str, str]:
        w = self.p["where"]
        return call([find("sftp"), "-b", "-", "-P", str(w["port"]), *self.ssh_options(), "-o", f"User={w['user']}", w["host"]], text="\n".join(commands) + "\n", timeout=timeout, cancel=self.cancel)

    def rclone(self, *args: str, timeout=600.0, each=None) -> tuple[int, str, str]:
        return call([find("rclone"), "--config", str(rclone_file(self.folder)), "--log-level", "NOTICE", *args], timeout=timeout, cancel=self.cancel, each=each)

    # -- what

    def sources(self) -> list[str]:
        if self.p["what"] == IMAGE:
            return [str(newest_image() or "")]
        return [str(Path.home())] if self.p["what"] == ALL else self.p["paths"]

    def excludes(self) -> list[str]:
        """Whole paths, and patterns with *"""
        home = Path.home()
        own = [str(home / x) for x in SKIP] + [str(self.folder / "restic"), str(self.folder / "checking"), str(self.folder / "quarantine")]
        if not self.p["secret"]:
            own += [str(home / x) for x in KEYS] + [str(self.folder / "keys.json"), str(rclone_file(self.folder))]
        if self.p["place"] in (USB, FOLDER):
            own.append(self.near())                                # the backup must not swallow itself
        return own + [x if os.path.isabs(x) or x.startswith("*") else f"*/{x}" for x in self.p["skip"]]

    def files(self):
        """(path, name inside the backup) of every file, without what is left out"""
        gone = [os.path.normcase(x).replace("\\", "/") for x in self.excludes()]
        plain, wild = {x for x in gone if not re.search(r"[*?\[]", x)}, [re.compile(fnmatch.translate(x)) for x in gone if re.search(r"[*?\[]", x)]

        def out(path):
            low = os.path.normcase(path).replace("\\", "/")
            return low in plain or any(w.match(low) for w in wild)
        for source in self.sources():
            top = os.path.dirname(source.rstrip("/\\"))
            if os.path.isfile(source):
                yield source, os.path.basename(source)
                continue
            for root, folders, files in os.walk(source):
                folders[:] = sorted(f for f in folders if not out(os.path.join(root, f)) and not os.path.islink(os.path.join(root, f)))
                for f in sorted(files):
                    path = os.path.join(root, f)
                    if not out(path):
                        yield path, os.path.relpath(path, top).replace("\\", "/")

    # -- the work

    def run(self) -> dict:
        """{"size": bytes at the target, "files": how many, "unread": could not be read}"""
        if why := flaw(self.p):
            raise Trouble(why)
        if gone := missing(self.p):
            raise Trouble("tools", ", ".join(gone))
        if self.p["secret"] and len(self.password) < 8:
            raise Trouble("password")
        for s in self.sources() if not (self.p["what"] == IMAGE and WIN) else ():
            if not s or not os.path.exists(s):
                raise Trouble("no_image" if self.p["what"] == IMAGE else "source", s)
        self._tell(0, "")
        if self.p["what"] == IMAGE and WIN:
            return self.windows_image()
        if self.p["place"] == HERE:                                # the root part has done the work
            return {"size": os.path.getsize(self.sources()[0]), "files": 1, "unread": 0}
        return {SMART: self.smart, SINGLE: self.single, MIRROR: self.mirror}[self.p["way"]]()

    def windows_image(self) -> dict:
        """Windows' own system image, on another disk. It asks for the administrator first."""
        from . import harden
        disk = next((d for d in self._disks() if d["uuid"] == self.p["where"]["uuid"]), None)
        if not disk or not re.fullmatch(r"[A-Z]:\\?", disk["mount"]):
            raise Trouble("unplugged", self.p["where"]["label"])
        self._tell(-1, disk["mount"])
        code = harden.elevated(f"& \"$env:SystemRoot\\System32\\wbadmin.exe\" start backup -backupTarget:{disk['mount'][:2]} -allCritical -quiet; exit $LASTEXITCODE", 86400, self.cancel)
        self.check_cancel()
        if code is None:
            raise Trouble("click")
        if code:
            raise Trouble("windows", f"wbadmin {code}")
        return {"size": size_of(os.path.join(disk["mount"], "WindowsImageBackup")), "files": 1, "unread": 0}

    # -- smart: restic

    def repository(self) -> str:
        w = self.p["where"]
        if self.p["place"] in (USB, FOLDER):
            return os.path.join(self.near(), "smart-" + self.p["id"])
        if self.p["place"] == PROTON:
            if not self._bridge:
                self._bridge = Bridge(ProtonStore(self, f"{self.far()}/smart-{self.p['id']}"), Trouble)
            return self._bridge.address
        if self.p["place"] == DRIVE:
            return f"rclone:sysnet:{self.far()}/smart-{self.p['id']}"
        path = f"{self.far()}/smart-{self.p['id']}"
        host = f"[{w['host']}]" if ":" in w["host"] else w["host"]
        return f"sftp://{w['user']}@{host}:{w['port']}/{path}" if not path.startswith("/") else f"sftp://{w['user']}@{host}:{w['port']}//{path.lstrip('/')}"

    def restic(self, *args: str, timeout=3600.0, each=None) -> tuple[int, str, str]:
        cache = self.folder / "restic"
        cache.mkdir(parents=True, exist_ok=True)
        extra = []
        if self.p["place"] == SSH:
            w = self.p["where"]                                    # restic's own way to call ssh, with our careful options
            extra = ["-o", option("sftp.command=" + " ".join([quoted(find("ssh")), *self.ssh_options(), "-p", str(w["port"]), "-l", w["user"], w["host"], "-s", "sftp"]))]
        if self.p["place"] == DRIVE:
            extra = ["-o", option("rclone.program=" + quoted(find("rclone")))]
        where, cancel, more = self.repository(), self.cancel, {}
        if self._bridge:
            extra, more, cancel, self._bridge.error = ["-o", "rest.connections=2"], {"RESTIC_PACK_SIZE": "64"}, _Either(self), None
        code, out, said = call([find("restic"), *extra, *args], {"RESTIC_REPOSITORY": where, **more, "RESTIC_PASSWORD": self.password, "RESTIC_CACHE_DIR": str(cache), "RCLONE_CONFIG": str(rclone_file(self.folder)), "RESTIC_PROGRESS_FPS": "1"},
                    timeout=timeout, cancel=cancel, each=each)
        if code and self._bridge and self._bridge.error and not self.cancel.is_set():
            raise self._bridge.error if isinstance(self._bridge.error, Trouble) else Trouble("failed", str(self._bridge.error))
        return code, out, said

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self._bridge:
            self._bridge.close()
            self._bridge = None

    def judge(self, code: int, said: str) -> Trouble:
        """What went wrong, in one of a few words"""
        low = said.lower()
        if self.cancel.is_set():
            return Trouble("stopped")
        if self.p["place"] == PROTON and any(w in low for w in ("need to login", "need to log in", "session expired", "invalid refresh token", "not logged in")):
            (self.folder / "proton.ok").unlink(missing_ok=True)
            return Trouble("proton")
        for key, words in (("password", ("wrong password", "no key found")), ("hostkey", ("host key verification failed", "host identification has changed")), ("login", ("permission denied (", "too many authentication", "permission denied, please")),
                           ("signin", ("find section in config", "invalid_grant", "token has been expired", "failed to get token", "empty token")), ("full", ("no space left", "not enough space", "disk full", "storagequotaexceeded", "quota exceeded", "storage quota", "insufficient storage", "storage is full")),
                           ("locked", ("already locked",)), ("offline", ("could not resolve", "no route to host", "connection timed out", "connection refused", "network is unreachable", "no such host", "i/o timeout", "connection reset"))):
            if any(w in low for w in words):
                return Trouble(key, last(said))
        return Trouble("failed", last(said) or str(code))

    def smart(self) -> dict:
        p, now = self.p, self._clock()
        code, _, said = self.restic("cat", "config", "--no-lock", timeout=180)
        if code:
            trouble = self.judge(code, said)
            if trouble.key != "failed":
                raise trouble
            code, _, said = self.restic("init", timeout=300)
            if code:
                raise self.judge(code, said)
        self.restic("unlock", timeout=180)                         # only locks of programs that no longer run
        self.check_cancel()
        found = {}

        def each(line):
            try:
                x = json.loads(line)
            except ValueError:
                return False
            if isinstance(x, dict) and x.get("message_type") == "status":
                files = x.get("current_files")
                self._tell(min(99, round(100 * float(x.get("percent_done") or 0))), str(files[0]) if isinstance(files, list) and files else "")
            elif isinstance(x, dict) and x.get("message_type") == "summary":
                found.update(x)
            return True
        with tempfile.TemporaryDirectory(prefix="sysnet-") as tmp:
            lists = {"from": self.sources(), "without": [re.sub(r"(?<!\*)\*(?=/|\\)", "**", x).replace("$", "$$") for x in self.excludes()]}        # to restic a single * ends at the next folder
            for name, rows in lists.items():
                Path(tmp, name).write_text("\n".join(rows) + "\n", encoding="utf-8", errors="surrogateescape")
            code, _, said = self.restic("backup", "--json", "--host", host_name(), "--tag", self.tag, "--files-from-verbatim", os.path.join(tmp, "from"), "--exclude-file", os.path.join(tmp, "without"), "--exclude-caches",
                                        *(["--one-file-system"] if p["what"] == ALL and not WIN else []), timeout=7 * 86400, each=each)
        if code not in (0, 3):                                     # 3: some files could not be read
            raise self.judge(code, said)
        self.unread = sum('"item"' in x or "error:" in x.lower() for x in said.splitlines()) if code == 3 else 0
        self.check_cancel()
        self._tell(99, "")
        prune = now - p["pruned"] > PRUNE
        if p["three"]:
            snaps = self.snapshots()
            stay = three([s["at"] for s in snaps])
            if gone := [s["id"] for s in snaps if s["at"] not in stay]:
                code, _, said = self.restic("forget", *gone, *(["--prune"] if prune else []), timeout=86400)
                if code:
                    raise self.judge(code, said)
            return self.after(found, now, prune)
        keep = [f"--keep-{k}={n}" for k, n in p["keep"].items() if n]
        code, _, said = self.restic("forget", "--tag", self.tag, "--group-by", "tags", "--keep-last", "1", *(["--keep-hourly", "24", "--keep-within", "3h"] if p["every"] == "always" else []), *keep, *(["--prune"] if prune else []), timeout=86400)
        if code:
            raise self.judge(code, said)
        return self.after(found, now, prune)

    def after(self, found: dict, now: float, prune: bool) -> dict:
        p, size = self.p, self.shrink()
        out = {"size": size, "files": int(found.get("total_files_processed") or 0), "unread": self.unread, "pruned": now if prune else p["pruned"], "checked": p["checked"]}
        if now - p["checked"] > CHECK:                             # once a month a part of the data is really read again
            code, _, said = self.restic("check", "--read-data-subset=3%", timeout=86400)
            if code and not self.cancel.is_set():
                raise Trouble("damaged", last(said))
            out["checked"] = now
        return out

    def weight(self) -> int:
        code, out, said = self.restic("stats", "--mode", "raw-data", "--json", timeout=3600)
        try:
            return int(json.loads(out.splitlines()[-1])["total_size"]) if not code else 0
        except (ValueError, KeyError, IndexError, TypeError):
            return 0

    def shrink(self) -> int:
        """Keeps to the limit: the oldest go first, the newest always stays"""
        size, most = self.weight(), self.p["limit"] * 10**9
        for _ in range(200):
            if not most or size <= most:
                return size
            snaps = self.snapshots()
            if len(snaps) < 2:
                raise Trouble("limit", f"{size / 1e9:.1f} GB")
            code, _, said = self.restic("forget", snaps[-1]["id"], "--prune", timeout=86400)
            if code:
                raise self.judge(code, said)
            size = self.weight()
        return size

    def snapshots(self) -> list[dict]:
        """[{"id", "at", "name"}], the newest first"""
        p = self.p
        if p["place"] == HERE:
            image = newest_image()
            return [{"id": image.name, "at": image.stat().st_mtime, "name": image.name}] if image else []
        if p["way"] == SMART:
            code, out, said = self.restic("snapshots", "--json", "--tag", self.tag, "--no-lock", timeout=300)
            if code:
                raise self.judge(code, said)
            found = []
            try:
                for s in json.loads(out.splitlines()[-1] if out.strip() else "[]") or []:
                    if re.fullmatch(r"[0-9a-f]{8,64}", str(s.get("id"))):
                        found.append({"id": s["id"], "at": datetime.fromisoformat(re.sub(r"\.\d+", "", s["time"]).replace("Z", "+00:00")).timestamp(), "name": ", ".join(map(str, s.get("paths") or []))[:200]})
            except (ValueError, KeyError, TypeError, AttributeError, IndexError):
                raise Trouble("damaged") from None
        elif p["way"] == SINGLE:
            found = [{"id": n, "at": t, "name": n} for n, t in self.singles().items()]
        else:
            base, found = self.near(), []
            if os.path.isdir(os.path.join(base, "current")):
                found.append({"id": "current", "at": max(p["done"], self._clock()), "name": "current"})
            for x in os.listdir(os.path.join(base, "older")) if os.path.isdir(os.path.join(base, "older")) else []:
                try:
                    found.append({"id": x, "at": datetime.strptime(x, "%Y-%m-%d_%H-%M-%S").timestamp(), "name": x})
                except ValueError:
                    continue
        return sorted(found, key=lambda s: -s["at"])

    # -- single: one file each time

    def ending(self) -> str:
        return (".iso" if self.p["what"] == IMAGE else ".tar.gz" if self.p["secret"] else ".zip") + (".gpg" if self.p["secret"] else "")

    def single(self) -> dict:
        p, now = self.p, self._clock()
        name = f"{host_name()}-{p['id']}_{datetime.fromtimestamp(now):%Y-%m-%d_%H-%M}{self.ending()}"
        near = self.near() if p["place"] in (USB, FOLDER) else ""
        work = near or str(self.folder / "backup-work")
        os.makedirs(work, mode=0o700, exist_ok=True)
        for old in Path(work).iterdir():                           # left behind by a power cut
            if old.name.endswith(".part") or not near and DONE.fullmatch(old.name):
                old.unlink(missing_ok=True)
        part = os.path.join(work, name + ".part")
        plain_image = p["what"] == IMAGE and not p["secret"]
        try:
            if plain_image and not near:
                files, part = 1, self.sources()[0]                 # nothing has to be made, only sent
            else:
                files = self.pack(part)
            size = os.path.getsize(part)
            if p["limit"] and size > p["limit"] * 10**9:
                raise Trouble("limit", f"{size / 1e9:.1f} GB")
            if near:
                os.replace(part, os.path.join(near, name))
            else:
                self.send(part, name)
        except OSError as e:
            raise Trouble("full" if e.errno == 28 else "write", e.strerror or "") from None
        finally:
            if part.endswith(".part"):
                Path(part).unlink(missing_ok=True)
        self.tidy_singles()
        return {"size": sum(self.sizes.values()), "files": files, "unread": self.unread}

    def pack(self, target: str) -> int:
        """Makes the file, encrypted on the fly if wanted: nothing readable touches the disk on the way"""
        n, began = 0, time.monotonic()
        with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb") as out:
            if not self.p["secret"]:
                if self.p["what"] == IMAGE:
                    return self.pour(self.sources()[0], out)
                with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=5, strict_timestamps=False) as z:
                    for path, name in self.files():
                        self.check_cancel()
                        try:
                            if stat.S_ISREG(os.lstat(path).st_mode):
                                z.write(path, name)
                                n += 1
                        except (OSError, ValueError):
                            self.unread += 1
                        if time.monotonic() - began > 1:
                            began = time.monotonic()
                            self._tell(-1, path)
                return n
            count = [0]

            def feed(pipe):
                if self.p["what"] == IMAGE:
                    count[0] = self.pour(self.sources()[0], pipe)
                    return
                with tarfile.open(fileobj=pipe, mode="w|gz", format=tarfile.PAX_FORMAT, errorlevel=0) as t:
                    for path, name in self.files():
                        if self.cancel.is_set():
                            return
                        try:
                            t.add(path, name, recursive=False)
                            count[0] += 1
                            self._tell(-1, path)
                        except (OSError, ValueError, tarfile.TarError):
                            self.unread += 1
            read, write = os.pipe()
            os.write(write, self.password.encode())                # not on the command line, where every program could read it
            os.close(write)
            with tempfile.TemporaryDirectory(prefix="sysnet-") as home:
                try:
                    p = subprocess.Popen([find("gpg"), "--homedir", home, "--batch", "--yes", "--quiet", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", str(read), "--symmetric", "--cipher-algo", "AES256", "--digest-algo", "SHA512",
                                          "--s2k-mode", "3", "--s2k-count", "65011712", "--compress-algo", "none"], stdin=subprocess.PIPE, stdout=out, stderr=subprocess.PIPE, pass_fds=(read,))
                finally:
                    os.close(read)
                try:
                    feed(p.stdin)
                    p.stdin.close()
                except OSError:
                    pass
                said = p.stderr.read().decode("utf-8", "replace")
                p.stderr.close()
                if p.wait() or self.cancel.is_set():
                    self.check_cancel()
                    raise Trouble("full" if "no space" in said.lower() else "failed", last(said))
            return count[0]

    def pour(self, path: str, out) -> int:
        done, size = 0, os.path.getsize(path) or 1
        with open(path, "rb") as f:
            while part := f.read(4 << 20):
                self.check_cancel()
                out.write(part)
                done += len(part)
                self._tell(min(99, round(100 * done / size)), path)
        return 1

    def send(self, path: str, name: str):
        folder, here = self.far(), path.replace("\\", "/")           # sftp takes \ for a sign of its own
        if self.p["place"] == SSH:
            steps = []
            for i in range(1, len(folder.split("/")) + 1):
                if step := "/".join(folder.split("/")[:i]):
                    steps.append(f'-mkdir "{step}"')
            code, _, said = self.sftp(*steps, f'put "{here}" "{folder}/{name}.part"', f'rename "{folder}/{name}.part" "{folder}/{name}"', timeout=7 * 86400)
        elif self.p["place"] == PROTON:
            return self.send_proton(path, name)
        else:
            code, _, said = self.rclone("copyto", path, f"sysnet:{folder}/{name}", timeout=7 * 86400)
        if code:
            raise self.judge(code, said)

    # -- Proton Drive, with Proton's own program

    def proton(self, *args: str, timeout=600.0, cwd=None):
        """Its answer, read from JSON; raises Trouble"""
        code, out, said = call([proton(), *args, "--json"], {"PROTON_DRIVE_LOG_LEVEL": "WARNING"}, timeout=timeout, cancel=self.cancel, cwd=cwd)
        try:
            answer = json.loads(out) if out.strip() else None
        except ValueError:
            answer = None
        if isinstance(answer, dict) and answer.get("failedItems"):
            bad = answer.get("failures")
            raise self.judge(1, str(bad[0].get("error")) if isinstance(bad, list) and bad and isinstance(bad[0], dict) else said)
        if code or answer is None:
            raise self.judge(code or 1, said or out)
        return answer

    def proton_list(self, folder: str) -> list[dict]:
        """[{"uid", "name", "type", "size"}] of a folder"""
        rows = self.proton("filesystem", "list", folder)
        out = []
        for r in rows if isinstance(rows, list) else []:
            name = r.get("name") if isinstance(r, dict) else None
            name = name.get("value") if isinstance(name, dict) and name.get("ok") else name
            if isinstance(name, str) and isinstance(r.get("uid"), str) and re.fullmatch(r"[\w=+~.-]{5,300}", r["uid"]):
                last_one = r.get("activeRevision") if isinstance(r.get("activeRevision"), dict) else {}
                size = last_one.get("claimedSize", r.get("totalStorageSize"))
                out.append({"uid": r["uid"], "name": name, "type": r.get("type"), "size": int(size) if is_number(size) and size >= 0 else 0})
        return out

    def proton_folder(self, make=False, at="") -> str:
        """The folder of the backups; "" when it is not there"""
        parts, at = (at or self.far()).split("/"), "/my-files"
        for part in parts:
            if not any(r["name"] == part and r["type"] == "folder" for r in self.proton_list(at)):
                if not make:
                    return ""
                self.proton("filesystem", "create-folder", at, part)
            at += "/" + part
        return at

    def send_proton(self, path: str, name: str):
        """It takes the name from the file, so the file gets its final name first. A link is enough for the image, which is large."""
        folder, size = self.proton_folder(make=True), os.path.getsize(path)
        if path.endswith(".part"):
            place = Path(path).parent
            os.replace(path, place / name)
        else:
            place = Path(path).parent / "send"                     # beside the image, because links do not reach across volumes
            shutil.rmtree(place, ignore_errors=True)
            place.mkdir(mode=0o700)
            os.link(path, place / name)
        try:
            self._tell(-1, "Proton Drive")
            self.proton("filesystem", "upload", name, folder, "--file-conflict-strategy", "create-new-revision", "--skip-thumbnails", timeout=7 * 86400, cwd=str(place))
            if not any(r["name"] == name and r["size"] in (0, size) for r in self.proton_list(folder)):
                raise Trouble("failed", "Proton Drive: " + name)
        finally:
            (place / name).unlink(missing_ok=True)
            if place.name == "send":
                shutil.rmtree(place, ignore_errors=True)

    def singles(self) -> dict[str, float]:
        """{name: when} of this plan's files at the target"""
        self.sizes = {}
        if self.p["place"] in (USB, FOLDER):
            base = self.near()
            rows = [(f, os.path.getsize(os.path.join(base, f))) for f in os.listdir(base)]
        elif self.p["place"] == SSH:
            code, out, said = self.sftp(f'ls -l "{self.far()}"')
            if code and "no such file" not in said.lower() and "not found" not in said.lower():
                raise self.judge(code, said)
            rows = [(f[-1].rsplit("/", 1)[-1], int(f[4])) for line in out.splitlines() if len(f := line.split()) >= 9 and f[4].isdigit()]
        elif self.p["place"] == PROTON:
            folder = self.proton_folder()
            rows = [(r["name"], r["size"]) for r in (self.proton_list(folder) if folder else []) if r["type"] == "file"]
        else:
            code, out, said = self.rclone("lsf", "--format", "sp", "--separator", "|", f"sysnet:{self.far()}")
            if code and "not found" not in said.lower():
                raise self.judge(code, said)
            rows = [(n, int(s)) for s, _, n in (line.partition("|") for line in out.splitlines()) if s.isdigit()]
        found, mine = {}, f"{self.p['id']}_"
        for name, size in rows:
            if (m := DONE.fullmatch(name)) and mine in name:
                try:
                    found[name] = datetime.strptime(m["at"], "%Y-%m-%d_%H-%M").timestamp()
                    self.sizes[name] = size
                except ValueError:
                    continue
        return found

    def tidy_singles(self):
        found = self.singles()
        stay = three(list(found.values())) if self.p["three"] else survivors(list(found.values()), self.p["keep"])
        for name, at in sorted(found.items(), key=lambda x: x[1]):
            over = self.p["limit"] and sum(self.sizes.values()) > self.p["limit"] * 10**9 and at != max(found.values())
            if at not in stay or over:
                self.remove(name)
                self.sizes.pop(name, None)

    def remove(self, name: str):
        if self.p["place"] in (USB, FOLDER):
            Path(self.near(), name).unlink(missing_ok=True)
        elif self.p["place"] == SSH:
            self.sftp(f'rm "{self.far()}/{name}"')
        elif self.p["place"] == PROTON:                            # by its number, so that never another file with this name goes
            for r in self.proton_list(self.proton_folder()):
                if r["name"] == name and r["type"] == "file":
                    done = self.proton("filesystem", "trash", f"{self.proton_folder()}/{r['uid']}")
                    if isinstance(done, list) and all(isinstance(x, dict) and x.get("ok") for x in done):
                        self.proton("filesystem", "delete", f"/trash/{r['uid']}")          # the trash would count as used space
        else:
            self.rclone("deletefile", f"sysnet:{self.far()}/{name}")

    # -- mirror: ordinary files, like a synchronised folder, but nothing is ever lost at once

    def mirror(self) -> dict:
        base, now = self.near(), self._clock()
        current, older = os.path.join(base, "current"), os.path.join(base, "older", f"{datetime.fromtimestamp(now):%Y-%m-%d_%H-%M-%S}")
        os.makedirs(current, exist_ok=True)
        seen, n, size = set(), 0, 0
        for path, name in self.files():
            self.check_cancel()
            target = os.path.join(current, *name.split("/"))
            try:
                s = os.lstat(path)
                if not stat.S_ISREG(s.st_mode):
                    continue
                seen.add(os.path.normcase(target))
                n, size = n + 1, size + s.st_size
                try:
                    old = os.lstat(target)
                    if old.st_size == s.st_size and abs(old.st_mtime - s.st_mtime) < 2.1:       # FAT counts in steps of two seconds
                        continue
                    self.aside(target, current, older)
                except FileNotFoundError:
                    pass
                self._tell(-1, path)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.copyfile(path, target + ".part", follow_symlinks=False)
                os.utime(target + ".part", ns=(s.st_atime_ns, s.st_mtime_ns))
                os.replace(target + ".part", target)
            except OSError as e:
                if e.errno == 28:
                    raise Trouble("full") from None
                self.unread += 1
        for root, _, files in os.walk(current):                    # what is gone at home goes to the older versions
            for f in files:
                target = os.path.join(root, f)
                if os.path.normcase(target) not in seen:
                    self.aside(target, current, older)
        for root, _, _ in os.walk(current, topdown=False):
            try:
                os.rmdir(root)
            except OSError:
                pass
        os.makedirs(current, exist_ok=True)
        keep = max(self.p["keep"]["daily"], 7 * self.p["keep"]["weekly"], 31 * self.p["keep"]["monthly"]) * 86400
        past = os.path.join(base, "older")
        total = size_of(base)
        for name in sorted(os.listdir(past) if os.path.isdir(past) else []):
            try:
                at = datetime.strptime(name, "%Y-%m-%d_%H-%M-%S").timestamp()
            except ValueError:
                continue
            if now - at > keep or self.p["limit"] and total > self.p["limit"] * 10**9:
                total -= size_of(os.path.join(past, name))
                shutil.rmtree(os.path.join(past, name), ignore_errors=True)
        if self.p["limit"] and total > self.p["limit"] * 10**9:
            raise Trouble("limit", f"{total / 1e9:.1f} GB")
        return {"size": total, "files": n, "unread": self.unread}

    @staticmethod
    def aside(target: str, current: str, older: str):
        place = os.path.join(older, os.path.relpath(target, current))
        os.makedirs(os.path.dirname(place), exist_ok=True)
        os.replace(target, place)

    # -- back again

    def restore(self, id: str, target: str) -> int:
        """Brings one backup back into an empty folder of its own, never over existing files. Returns how many files."""
        name = f"SysNet-{datetime.now():%Y-%m-%d_%H-%M-%S}"
        where = next(w for n in range(1000) if not os.path.lexists(w := Path(target) / (f"{name}-{n}" if n else name)))
        where.mkdir(parents=True)
        os.chmod(where, 0o700)
        p = self.p
        if p["way"] == SMART:
            if not re.fullmatch(r"[0-9a-f]{8,64}", id):
                raise Trouble("damaged")
            code, _, said = self.restic("restore", id, "--target", str(where), timeout=7 * 86400)
            if code:
                raise self.judge(code, said)
        elif p["way"] == MIRROR:
            base = os.path.join(self.near(), *(("current",) if id == "current" else ("older", os.path.basename(id))))
            shutil.copytree(base, where, dirs_exist_ok=True, symlinks=True)
        else:
            if p["place"] == HERE:
                image = newest_image()
                if not image or image.name != id:
                    raise Trouble("no_image")
                shutil.copyfile(image, where / id)
                return 1
            if not DONE.fullmatch(id):
                raise Trouble("damaged")
            path = str(where / id)
            if p["place"] in (USB, FOLDER):
                shutil.copyfile(os.path.join(self.near(), id), path)
            elif p["place"] == PROTON:
                self.proton("filesystem", "download", f"{self.proton_folder()}/{id}", str(where), timeout=7 * 86400)
                if not os.path.isfile(path):
                    raise Trouble("failed", id)
            else:
                here = path.replace("\\", "/")
                code, _, said = self.sftp(f'get "{self.far()}/{id}" "{here}"', timeout=7 * 86400) if p["place"] == SSH else self.rclone("copyto", f"sysnet:{self.far()}/{id}", path, timeout=7 * 86400)
                if code:
                    raise self.judge(code, said)
            self.unpack(path, where)
        return sum(len(f) for _, _, f in os.walk(where))

    def unpack(self, path: str, where: Path):
        if path.endswith(".gpg"):
            clear = path.removesuffix(".gpg")
            read, write = os.pipe()
            os.write(write, self.password.encode())
            os.close(write)
            with tempfile.TemporaryDirectory(prefix="sysnet-") as home, open(clear, "xb") as out:
                try:
                    p = subprocess.run([find("gpg"), "--homedir", home, "--batch", "--quiet", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", str(read), "--decrypt", path], stdout=out, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, pass_fds=(read,))
                finally:
                    os.close(read)
            if p.returncode:
                os.unlink(clear)
                raise Trouble("password" if b"Bad session key" in p.stderr or b"decryption failed" in p.stderr else "damaged", last(p.stderr.decode("utf-8", "replace")))
            os.unlink(path)
            path = clear
        try:
            if path.endswith(".zip"):
                with zipfile.ZipFile(path) as z:
                    z.extractall(where)                            # nosec B202: cuts off .. and absolute paths by itself
                os.unlink(path)
            elif path.endswith(".tar.gz"):
                with tarfile.open(path) as t:
                    t.extractall(where, filter="data")
                os.unlink(path)
        except (zipfile.BadZipFile, tarfile.TarError, EOFError) as e:
            raise Trouble("damaged", str(e)) from None


def quoted(program: str) -> str:
    """For an option of restic that holds a command line; a backslash has a meaning of its own there"""
    return '"' + program.replace("\\", "/") + '"' if WIN else program


def option(text: str) -> str:
    """restic splits its options like a line of a table, so one with quotes needs quotes of its own"""
    return '"' + text.replace('"', '""') + '"' if '"' in text or "," in text else text


def last(text: str) -> str:
    return next((x for x in reversed(text.splitlines()) if x.strip()), "")


def host_name() -> str:
    return re.sub(r"[^A-Za-z0-9-]", "", socket.gethostname().split(".")[0])[:30] or "computer"


class _Either:
    """Ends restic when the user wants it, and also when Proton says no: otherwise restic would go on trying for a quarter of an hour"""

    def __init__(self, work):
        self.work = work

    def is_set(self) -> bool:
        b = self.work._bridge
        return self.work.cancel.is_set() or bool(b and isinstance(b.error, Trouble) and b.error.key in ("proton", "full", "stopped"))


class ProtonStore:
    """What the bridge needs: folders and files of one backup at Proton"""

    def __init__(self, work, base: str):
        self.work, self.base, self._made = work, base, set()

    def _at(self, kind: str) -> str:
        return f"{self.base}/{kind}" if kind else self.base

    def listed(self, kind: str) -> dict[str, int]:
        folder = self.work.proton_folder(at=self._at(kind))
        return {r["name"]: r["size"] for r in self.work.proton_list(folder) if r["type"] == "file"} if folder else {}

    def make(self, kind: str):
        if kind not in self._made:
            self.work.proton_folder(make=True, at=self._at(kind))
            self._made.add(kind)

    def put(self, path: Path, kind: str):
        self.work.proton("filesystem", "upload", path.name, f"/my-files/{self._at(kind)}", "--file-conflict-strategy", "create-new-revision", "--skip-thumbnails", timeout=86400, cwd=str(path.parent))

    def get(self, kind: str, name: str, target: Path):
        self.work.proton("filesystem", "download", f"/my-files/{self._at(kind)}/{name}", str(target), timeout=86400)

    def drop(self, kind: str, name: str):
        """The name is the checksum of the content, so there is no second one like it, in the trash neither"""
        done = self.work.proton("filesystem", "trash", f"/my-files/{self._at(kind)}/{name}")
        if isinstance(done, list) and all(isinstance(x, dict) and x.get("ok") for x in done):
            self.work.proton("filesystem", "delete", f"/trash/{name}")


def newest_image(folder: Path | None = None) -> Path | None:
    """The finished image that the root part left for the user"""
    try:
        found = [p for p in ((folder or block.image_folder()) / "out").glob("system-*.iso") if p.is_file() and not p.is_symlink()]
        return max(found, key=lambda p: p.stat().st_mtime, default=None)
    except OSError:
        return None


def image_news(folder: Path | None = None) -> dict:
    """What the root part says about the last image"""
    try:
        raw = json.loads(((folder or block.image_folder()) / "state.json").read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) and raw.get("state") in ("running", "space", "done", "failed") else {}
    except (OSError, ValueError):
        return {}


# --------------------------------------------------------- server and Drive

PROTON_VERSION = "0.9.0"
PROTON_FILES = {("linux", "x86_64"): ("linux-x64/proton-drive", "3533025ba69ae112b64e3e01fbcc1ad0688136a4043f6cf6a72886967d85fdcd9ec235479c2e113171614be5225bfba93427509a05ca5aa6071d924fa7e91ca8"),
                ("linux", "aarch64"): ("linux-arm64/proton-drive", "c8d5a6b174e57f06d05cb5483400b9963faf58e743b6b33706bb73ecff718047ffce6b439994255b94b5b226b90d2e91bef7418ec96c1c3f5d8bf39b6cd01321"),
                ("win32", "amd64"): ("windows-x64/proton-drive.exe", "c68f2725b21bd8eddf83b816a059beeab4f1d2f0bb459e6bb53d1b1b972ea971e9d9f191d9cb2aa41f6560c04936aa60f28bb6382191cb0e4e51dd41d36c8bed")}


def proton_folder() -> Path:
    base = os.environ.get("LOCALAPPDATA") if WIN else os.environ.get("XDG_DATA_HOME")
    return Path(base or Path.home() / ".local/share") / "sysnet-data" / "proton"


def proton() -> str:
    """Proton's own program: installed by the user, or the one that SysNet fetched, which is compared with its checksum before every start"""
    if there := find("proton-drive"):
        return there
    there, want = proton_folder() / ("proton-drive.exe" if WIN else "proton-drive"), proton_file()[1]
    try:
        s = there.stat()
        if _checked.get(str(there)) != (s.st_mtime_ns, s.st_size, s.st_ino):
            if not want or hash_of(there) != want:
                return ""
            _checked[str(there)] = (s.st_mtime_ns, s.st_size, s.st_ino)
        return str(there)
    except OSError:
        return ""


_checked: dict = {}


def proton_file() -> tuple[str, str]:
    """(address, SHA-512) for this computer, or two empty texts"""
    path, want = PROTON_FILES.get((sys.platform, platform.machine().lower()), ("", ""))
    return f"https://proton.me/download/drive/cli/{PROTON_VERSION}/{path}" if path else "", want


def hash_of(path: Path) -> str:
    h = hashlib.sha512()
    with open(path, "rb") as f:
        while part := f.read(4 << 20):
            h.update(part)
    return h.hexdigest()


def fetch_proton(cancel=None) -> str:
    """Gets Proton's program from Proton. What does not have the known checksum is thrown away."""
    address, want = proton_file()
    if not address:
        raise Trouble("tools", "proton-drive")
    folder = proton_folder()
    folder.mkdir(parents=True, exist_ok=True)
    fresh, there = folder / "fresh", folder / ("proton-drive.exe" if WIN else "proton-drive")
    fresh.unlink(missing_ok=True)
    try:
        with urllib.request.urlopen(urllib.request.Request(address, headers={"User-Agent": "sysnet-monitoring"}), timeout=60) as r, open(fresh, "xb") as f:      # nosec B310: the address is fixed
            size = 0
            while part := r.read(1 << 20):
                size += len(part)
                if size > 600 << 20 or cancel and cancel.is_set():
                    raise Trouble("stopped")
                f.write(part)
        if hash_of(fresh) != want:
            raise Trouble("damaged_program", "proton-drive")
        os.chmod(fresh, 0o700)
        os.replace(fresh, there)
    except OSError as e:
        raise Trouble("offline", str(e)) from None
    finally:
        fresh.unlink(missing_ok=True)
    return str(there)


def connect_proton(folder: Path, cancel=None):
    """Proton's sign-in page opens in the browser. Its program keeps the session in the keyring; SysNet never sees the password."""
    program = proton() or fetch_proton(cancel)
    code, out, said = call([program, "auth", "login"], {"PROTON_DRIVE_LOG_LEVEL": "WARNING"}, timeout=300, cancel=cancel)
    if code:
        raise Trouble("stopped" if cancel and cancel.is_set() else "proton", last(said) or last(out))
    (Path(folder) / "proton.ok").write_text("")


def proton_ready(folder: Path) -> bool:
    return bool(proton()) and (Path(folder) / "proton.ok").exists()


def fingerprints(host: str, port: int) -> tuple[list[str], str]:
    """(fingerprints to compare, lines for known_hosts) of a server; raises Trouble"""
    if not HOST.fullmatch(host) or not 0 < port < 65536:
        raise Trouble("ssh")
    code, out, said = call([find("ssh-keyscan"), "-T", "10", "-p", str(port), host], timeout=30)
    lines = [x for x in out.splitlines() if x and not x.startswith("#")]
    if not lines:
        raise Trouble("offline", last(said))
    code, prints, _ = call([find("ssh-keygen"), "-lf", "-"], text="\n".join(lines) + "\n", timeout=20)
    return [clean(x, 160) for x in prints.splitlines()][:6], "\n".join(lines) + "\n"


def trust(lines: str):
    """After the user has compared the fingerprint"""
    folder = Path.home() / ".ssh"
    folder.mkdir(mode=0o700, exist_ok=True)
    with os.fdopen(os.open(folder / "known_hosts", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8") as f:
        f.write(lines)


def rclone_file(folder: Path) -> Path:
    return Path(folder) / "rclone.conf"


def drive_ready(folder: Path) -> bool:
    try:
        text = rclone_file(folder).read_text(encoding="utf-8")
        return "[sysnet]" in text and "token" in text
    except OSError:
        return False


def connect_drive(folder: Path, client="", secret="", cancel=None):
    """Opens the browser, where the user allows it. Only files that this program makes can be seen with that permission."""
    if not find("rclone"):
        raise Trouble("tools", "rclone")
    if client and not re.fullmatch(r"[\w.-]{10,200}", client) or secret and not re.fullmatch(r"[\w.-]{5,200}", secret):
        raise Trouble("signin")
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    fresh = folder / "rclone.new"
    fresh.unlink(missing_ok=True)
    os.close(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    try:
        code, _, said = call([find("rclone"), "--config", str(fresh), "config", "create", "sysnet", "drive", "scope=drive.file", "config_is_local=true", *([f"client_id={client}", f"client_secret={secret}"] if client else [])], timeout=300, cancel=cancel)
        if code or "token" not in fresh.read_text(encoding="utf-8", errors="replace"):
            raise Trouble("stopped" if cancel and cancel.is_set() else "signin", last(said))
        os.chmod(fresh, 0o600)
        os.replace(fresh, rclone_file(folder))
    finally:
        fresh.unlink(missing_ok=True)


def forget_drive(folder: Path):
    rclone_file(folder).unlink(missing_ok=True)


# ------------------------------------------------------------- all the plans

class Plans(_JsonFile):
    """The plans, when they are due, and how the last one went"""

    def __init__(self, folder: Path, clock=time.time):
        super().__init__(Path(folder) / "backup.json", [])
        self.folder, self._clock, self.lock = Path(folder), clock, threading.RLock()
        self.data = [t for p in self.data[:50] if (t := tidy(p))]
        self.now: dict = {}                                        # {"id", "percent", "text"} of the plan at work
        self.cancel = threading.Event()
        self.paused = 0.0                                          # after an alarm about ransomware: no old backup is replaced

    def listed(self) -> list[dict]:
        with self.lock:
            return [json.loads(json.dumps(p)) for p in self.data]

    def get(self, id: str) -> dict | None:
        return next((p for p in self.listed() if p["id"] == id), None)

    def put(self, p: dict) -> dict | None:
        p = tidy(p)
        if p:
            with self.lock:
                i = next((i for i, x in enumerate(self.data) if x["id"] == p["id"]), None)
                p["began"] = p["began"] or round(self._clock())
                if i is None:
                    self.data.append(p)
                else:
                    self.data[i] = p
                self.save()
        return p

    def remove(self, id: str):
        """Forgets the plan; the backups themselves stay where they are"""
        with self.lock:
            self.data = [p for p in self.data if p["id"] != id]
            self.save()

    def mark(self, p: dict, error: str):
        if p["error"] != error:
            self.put({**p, "error": error, "detail": p["where"]["label"] if error == "unplugged" else ""})

    def next(self, find_disks=None) -> dict | None:
        """The plan that should run now. A disk that is not there is only noted; as soon as it is plugged in, its turn has come."""
        now, there = self._clock(), None
        if self.now or now - self.paused < 86400:
            return None
        for p in self.listed():
            if due({**p, "error": ""} if p["error"] in ("unplugged", "click") else p, now):
                if p["place"] == USB:
                    there = {d["uuid"] for d in (find_disks or disks)()} if there is None else there
                    if p["where"]["uuid"] not in there:
                        self.mark(p, "unplugged")
                        continue
                if p["what"] == IMAGE and WIN:                     # Windows asks the user each time, so the user has to start it
                    self.mark(p, "click")
                    continue
                if p["what"] == IMAGE and LINUX:
                    image = newest_image()
                    if not image or image.name + str(image.stat().st_mtime_ns) == p["source"]:
                        continue                                   # the root part has not made a new one yet
                return p
        return None

    def run(self, id: str, password: str, make=Work, **more) -> dict:
        """Blocks until it is over; the result is written into the plan and returned"""
        p = self.get(id)
        if not p:
            return {}
        with self.lock:
            if self.now:
                return p
            self.now = {"id": id, "percent": 0, "text": ""}
        self.cancel.clear()

        def tell(percent, text):
            self.now = {"id": id, "percent": percent, "text": clean(text, 300)}
        p["tried"] = int(self._clock())
        source = ""
        try:
            if p["what"] == IMAGE and LINUX and (image := newest_image()):
                source = image.name + str(image.stat().st_mtime_ns)
            work = make(p, self.folder, password, self.cancel, tell, **more)
            try:
                result = work.run()
            finally:
                if isinstance(work, Work):
                    work.close()
            p.update(done=int(self._clock()), wish=False, error="unread" if result.get("unread") else "", detail=str(result.get("unread") or ""), source=source, **{k: result[k] for k in ("size", "files", "pruned", "checked") if k in result})
        except Trouble as e:
            p.update(error=e.key, detail=e.detail)
        except Exception as e:                                     # one odd file system must not end the backups for good
            p.update(error="failed", detail=f"{type(e).__name__}: {e}"[:300])
        finally:
            self.now = {}
        with self.lock:
            now = self.get(id)                                     # the user may have changed or removed it meanwhile
            if now:
                self.put({**now, **{k: p[k] for k in ("tried", "done", "error", "detail", "source", "size", "files", "pruned", "checked", "wish")}})
        return p

    def summary(self) -> tuple[str, dict]:
        """("off", "good", "here" (no copy outside this computer), "late" or "bad", the plan that matters most) for the security window"""
        plans, now = [p for p in self.listed() if p["on"]], self._clock()
        if not plans:
            return "off", {}
        for p in plans:
            if late(p, now):
                return "late", p
        for p in plans:
            if p["error"] not in ("", "unread", "unplugged", "stopped", "click"):
                return "bad", p
        best = max(plans, key=lambda p: p["done"])
        if not best["done"]:
            return "late", best
        return ("good" if any(outside(p) for p in plans) else "here"), best


def new_password() -> str:
    """Six groups of four letters that are easy to copy by hand: about 118 bits"""
    letters = "abcdefghjkmnpqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(letters) for _ in range(4)) for _ in range(6))
