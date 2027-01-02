"""Does something on this computer look like a break-in? Signs are called indicators of compromise, IoC. No Qt.

Commands that intruders like, connections to known control servers, shells that hang on a connection, programs in
odd places, thieves at the password files, and the processor or memory running wild. Everything is compared on this
computer. A sign is not a proof: each alarm says what it could be besides an attack.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import threading
import time
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from . import block, conns, forensics
from .block import HOSTILE, LOOKING
from .probe import LINUX, WIN, clean, run
from .store import _JsonFile, is_number, texts

NOTE, WARN, DANGER = 1, 2, 3               # only written down, worth a message, act now
# Ports that the tools of attackers use when nobody chooses another one. Number -> technique
BACKDOOR = {1337: "T1571", 4444: "T1571", 4445: "T1571", 31337: "T1571", 12345: "T1571", 12346: "T1571", 54321: "T1571", 6666: "T1571", 9999: "T1571", 1234: "T1571"}
CHAT = {6660, 6661, 6662, 6663, 6664, 6665, 6667, 6668, 6669, 6697}              # IRC, once the way to command whole networks of hijacked computers
MINING = {3333, 3334, 14433, 14444, 45560, 45700, 20535, 20580}
KNOWN_USE = {9999: "", 1234: "", 6666: ""}                                          # also ordinary test servers: only outside the home network
MANY_PEERS = 12                            # a program with that many partners shares files; its ports are chance
ODD_PLACE = re.compile(r"^(/tmp/(?!\.mount_)|/var/tmp/|/dev/shm/|/run/shm/|memfd:|/memfd:)|/\.cache/(?!(ms-playwright|puppeteer|selenium|uv|pypoetry|pre-commit|bazel|electron|JetBrains)/)|"
                       r"\\AppData\\Local\\Temp\\|\\Windows\\Temp\\|\\Users\\Public\\|\\PerfLogs\\|\\\$Recycle\.Bin\\|^[A-Z]:\\ProgramData\\[^\\]+\.exe$", re.I)
SAFE_PLACE = ("/usr/", "/opt/", "/nix/store/", "/snap/", "/var/lib/flatpak/", "/app/", "/lib/", "/bin/", "/sbin/") if not WIN else ()
LIVING_OFF = {"mshta": DANGER, "wscript": DANGER, "cscript": DANGER, "regsvr32": DANGER, "installutil": DANGER, "regasm": DANGER, "msbuild": WARN,
              "certutil": WARN, "bitsadmin": WARN, "rundll32": WARN, "powershell": WARN, "powershell_ise": WARN, "pwsh": WARN, "cmd": DANGER,
              "bash": DANGER, "sh": DANGER, "dash": DANGER, "zsh": DANGER, "nc": WARN, "ncat": WARN, "netcat": WARN, "socat": WARN, "telnet": WARN}
OFFICE = {"winword", "excel", "powerpnt", "outlook", "msaccess", "onenote", "acrord32", "acrobat", "foxitreader", "eqnedt32", "soffice.bin", "evince", "okular"}
SCRIPTERS = {"cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "bash", "sh", "dash", "certutil", "bitsadmin", "curl", "wget"}
WINDOWS_OWN = {"svchost", "lsass", "csrss", "services", "winlogon", "smss", "wininit", "spoolsv", "taskhostw", "lsaiso", "dwm"}
CONTAINER = re.compile(r"/?memfd:(runc|crun|youki|conmon)")                  # these copy themselves into memory on purpose
KERNEL_NAME = re.compile(r"^\[?(kworker|kthreadd|ksoftirqd|migration|rcu_\w+|kswapd\d*|watchdog|khugepaged|kdevtmpfs|jbd2)\b[/\d:\w-]*\]?$")
BURST, BURST_KINDS, BURST_TIME = 5, 4, 300          # points, different questions, seconds: somebody looks around
HIGH_CPU, CPU_MINUTES = 90, 5
CPU_LIMITS = (0, 80, 90, 95)
LOW_MEMORY = 6                                      # percent left
UPLOAD, UPLOAD_TIME = 1_000_000_000, 3600
AGAIN = 6 * 3600                                    # the same sign is told again after this time
LIMIT, KEEP = 1500, 120 * 86400

# Who may open the treasures, by the name of its file. All others get at least a line, and the odd ones an alarm.
BROWSERS = {"firefox", "firefox-bin", "firefox-esr", "chrome", "google-chrome", "chromium", "chromium-browser", "brave", "brave-browser", "msedge", "microsoft-edge", "vivaldi",
            "vivaldi-bin", "opera", "librewolf", "zen", "zen-bin", "thunderbird", "thunderbird-bin", "floorp", "waterfox", "plugin-container", "electron"}
OPENERS = {
    "passwords": BROWSERS, "cookies": BROWSERS,
    "ssh": {"ssh", "sshd", "ssh-agent", "ssh-add", "ssh-keygen", "scp", "sftp", "gnome-keyring-daemon", "gcr-ssh-agent", "gcr4-ssh-agent", "keepassxc", "remmina", "filezilla", "sshfs", "autossh",
            "ssh-keysign", "sshd-session", "sshd-auth", "git", "virt-viewer", "ksshaskpass"},
    "gpg": {"gpg", "gpg2", "gpg-agent", "gpgsm", "keyboxd", "scdaemon", "seahorse", "kleopatra"},
    "keyring": {"gnome-keyring-daemon", "gnome-keyring", "kwalletd5", "kwalletd6", "ksecretd", "kwalletmanager5", "seahorse", "keepassxc", "oo7-daemon", "xdg-desktop-portal"},
    "cloud": {"aws", "gcloud", "az", "kubectl", "k9s", "helm", "docker", "dockerd", "podman", "buildah", "skopeo", "gh", "git", "git-credential-store", "git-remote-http", "git-remote-https", "curl", "wget",
              "node", "npm", "pnpm", "yarn", "bun", "twine", "terraform", "code", "docker-compose", "docker-buildx", "credential-helper"},
    "wallet": BROWSERS | {"bitcoin-qt", "bitcoind", "electrum", "exodus", "solana", "geth"},
    "shadow": {"sudo", "su", "login", "unix_chkpwd", "unix_update", "gdm-session-worker", "gdm-session-wor", "sddm-helper", "lightdm", "polkit-agent-helper-1", "passwd", "chpasswd", "chage", "sshd", "sshd-session", "sshd-auth",
               "systemd", "systemd-executor", "systemd-sysusers", "systemd-tmpfiles", "systemd-userdbd", "systemd-userwork", "systemd-homed", "accounts-daemon", "useradd", "usermod", "userdel", "groupadd", "groupmod",
               "groupdel", "gpasswd", "pwck", "grpck", "vipw", "visudo", "crond", "cron", "pkexec", "run0", "polkitd", "rpm", "dnf", "dnf5", "dnf5daemon-server", "dpkg", "apt", "apt-get", "sssd", "sssd_be", "kscreenlocker_greet",
               "kcheckpass", "greetd", "cupsd", "newgrp", "sg", "authselect", "pwconv", "grpconv", "adduser", "vsftpd", "dovecot", "atd", "doas", "sulogin", "packagekitd", "nscd", "systemd-logind", "restorecon", "aide", "sysnet-block"},
}
COPIERS = {"nautilus", "nautilus-previewer", "dolphin", "thunar", "nemo", "caja", "pcmanfm", "rsync", "restic", "borg", "duplicity", "deja-dup", "kopia", "rclone", "timeshift", "snapper", "tracker-miner-fs-3", "tracker-extract-3", "localsearch-3", "localsearch-extractor-3", "baloo_file",
           "baloo_file_extractor", "updatedb", "clamscan", "clamd", "freshclam", "rkhunter", "restorecon", "syncthing", "nextcloud", "dropbox", "insync", "lsof", "fapolicyd", "auditd", "aide"}


@dataclass
class Sign:
    """Something worth an alarm"""
    kind: str                       # texts: i_<kind>, i_<kind>_why
    level: int
    who: str                        # the program
    what: str = ""                  # what it did: command, address, file
    attack: str = ""                # technique in MITRE ATT&CK
    more: str = ""                  # where it came from
    key: str = ""                   # the same key is the same matter
    hand: bool = False              # typed by the user in a terminal
    values: dict = field(default_factory=dict)
    pid: int = 0                    # for stopping it, if the user wants that
    exe: str = ""
    ip: str = ""
    act: str = ""                   # what a rule of the user asks for

    def __post_init__(self):
        self.who, self.what, self.more = clean(self.who, 80), clean(self.what, 400), clean(self.more, 300)
        self.key = self.key or f"{self.kind}|{self.who}|{self.what[:120]}"


class Alarms(_JsonFile):
    """Everything that was noticed, newest last, and what the user said about it"""

    def __init__(self, folder: Path, clock=time.time):
        super().__init__(Path(folder) / "alarms.json", {})
        self._clock, self._lock, self._dirty = clock, threading.RLock(), False
        rows, known = self.data.get("rows"), self.data.get("known")
        self.rows: list[dict] = [e for e in rows if isinstance(e, dict) and self.good(e)] if isinstance(rows, list) else []
        self.known: dict[str, float] = {k: v for k, v in known.items() if is_number(v)} if isinstance(known, dict) else {}

    @staticmethod
    def good(e: dict) -> bool:
        return is_number(e.get("at")) and is_number(e.get("last")) and is_number(e.get("count")) and e.get("level") in (NOTE, WARN, DANGER) and \
            all(isinstance(e.get(k), str) for k in ("kind", "who", "what", "attack", "more", "key")) and texts(e, "title", "text", "exe") and is_number(e.get("pid", 0)) and isinstance(e.get("values", {}), dict)

    def add(self, s: Sign, title="", text="") -> dict | None:
        """Writes it down. Returns the entry if it is worth a message now."""
        now = round(self._clock(), 1)
        with self._lock:
            level = NOTE if s.key in self.known else s.level
            self._dirty = True
            old = next((e for e in reversed(self.rows) if e["key"] == s.key and now - e["last"] < 86400), None)
            if old:
                fresh = level > old["level"] or now - old.get("told", 0) >= AGAIN
                old.update(last=now, count=old["count"] + 1, level=max(old["level"], level) if s.key not in self.known else NOTE, more=s.more or old["more"], values=s.values or old.get("values", {}))
                if level == NOTE or not fresh:
                    return None
                old["told"], old["seen"] = now, False
                return dict(old)
            e = {"at": now, "last": now, "count": 1, "level": level, "kind": s.kind, "who": s.who, "what": s.what, "attack": s.attack, "more": s.more, "key": s.key,
                 "seen": level == NOTE, "told": now if level > NOTE else 0, "hand": s.hand, "values": s.values}
            if s.pid or s.exe:
                e.update(pid=s.pid, exe=s.exe[:1000])
            if title:
                e.update(title=clean(title, 200), text=clean(text, 600))
            self.rows = [*self.rows, e][-LIMIT:]
            return dict(e) if level > NOTE else None

    def listed(self, since=0.0, least=NOTE) -> list[dict]:
        with self._lock:
            return [dict(e) for e in sorted(self.rows, key=lambda e: -e["last"]) if e["last"] >= since and e["level"] >= least]

    def unseen(self) -> list[dict]:
        return [e for e in self.listed(least=WARN) if not e.get("seen")]

    def see(self):
        with self._lock:
            for e in self.rows:
                self._dirty |= not e.get("seen")
                e["seen"] = True

    def accept(self, key: str, on=True):
        """The user knows this one: from now on it is only written down"""
        with self._lock:
            self._dirty = True
            if on:
                self.known[key] = self._clock()
                self.known = dict(list(self.known.items())[-1000:])
            else:
                self.known.pop(key, None)
            for e in self.rows:
                if e["key"] == key and on:
                    e["level"], e["seen"] = NOTE, True

    def clear(self):
        with self._lock:
            self.rows, self._dirty = [], True

    def save_if(self, keep: bool):
        with self._lock:
            if keep and self._dirty:
                self._dirty = False
                first = self._clock() - KEEP
                self.rows = [e for e in self.rows if e["last"] > first]
                self.data = {"rows": self.rows, "known": self.known}
                self.save()


class Access(_JsonFile):
    """Which program opened which of the few files with passwords and keys. Never what is in them."""

    def __init__(self, folder: Path, clock=time.time):
        super().__init__(Path(folder) / "access.json", [])
        self._clock, self._dirty, self._lock = clock, False, threading.Lock()

    def fits(self, _, e):
        return is_number(e.get("at")) and is_number(e.get("last")) and is_number(e.get("count")) and all(isinstance(e.get(k), str) for k in ("kind", "path", "app", "exe", "script"))

    def add(self, e: dict, odd: int, by: int):
        with self._lock:
            self._dirty = True
            key = (e["path"], e["app"], e["exe"], e["script"])
            old = next((x for x in reversed(self.data) if (x["path"], x["app"], x["exe"], x["script"]) == key and e["last"] - x["at"] < 86400), None)
            if old:
                old["last"], old["count"], old["odd"] = max(old["last"], e["last"]), old["count"] + by, max(odd, int(old.get("odd") or 0))
            else:
                self.data = [*self.data, {**e, "count": by, "odd": odd}][-3000:]

    def listed(self, since=0.0) -> list[dict]:
        with self._lock:
            return sorted((dict(e) for e in self.data if e["last"] >= since), key=lambda e: -e["last"])

    def save_if(self, keep: bool):
        with self._lock:
            if keep and self._dirty:
                self._dirty, first = False, self._clock() - KEEP
                self.data = [e for e in self.data if e["last"] > first]
                self.save()

    def clear(self):
        with self._lock:
            self.data, self._dirty = [], False
            self.save()


# ------------------------------------------------------------------ commands

def of_command(e: dict) -> list[Sign]:
    """What one started command is worth. Looking around counts only together with more of it."""
    out = []
    for kind, weight, attack, word in e["hits"]:
        if weight == LOOKING:
            continue
        quiet = e.get("install") and weight < HOSTILE
        level = NOTE if e.get("hand") or quiet else DANGER if weight == HOSTILE else WARN
        who = block.plain_name(e.get("exe") or e["cmd"].split(" ")[0]) or "?"
        out.append(Sign(kind, level, who, e["cmd"], attack, " ← ".join(e.get("from", [])[:5]), f"{kind}|{attack}|{e['cmd'][:80]}", bool(e.get("hand")),
                        pid=e["pid"] if type(e.get("pid")) is int else 0, exe=str(e.get("exe") or "")))
    return out[:1]                       # the strongest says it all


STARTERS = {"systemd", "init", "crond", "cron", "atd", "services", "svchost", "explorer", "launchd", "containerd-shim", "gnome-shell", "plasmashell"}


class Looking:
    """One whoami means nothing. Who am I, what runs here, who else is here, which way out, all within minutes and not by hand: that is how an intruder begins."""

    def __init__(self):
        self.seen: dict[int, deque] = {}

    def add(self, e: dict) -> Sign | None:
        if e.get("hand") or e.get("install"):
            return None
        # the nearest ancestor that is still a shell or a service, so that all commands of one visitor come together
        line = e.get("line", [])[1:]
        names = e.get("from", [])
        # (below systemd and the like, where everything hangs together, the topmost shell counts)
        place, before = 0, 0
        for p, n in zip(line, names):
            if block.plain_name(n) not in block.SHELLS:
                place = before or p if n.lower() in STARTERS else p
                break
            before = p
        place = place or before or (line[0] if line else 0)
        items = self.seen.setdefault(place, deque(maxlen=60))
        items.append((e["at"], [(h[2], h[3], h[1]) for h in e["hits"] if h[0] == "looking"], re.sub(r"^\S*sh -c ", "", e["cmd"])))
        while items and e["at"] - items[0][0] > BURST_TIME:
            items.popleft()
        if len(self.seen) > 500:
            self.seen = {k: v for k, v in self.seen.items() if v and e["at"] - v[-1][0] < BURST_TIME}
        words = {w: weight for _, hits, _ in items for _, w, weight in hits}
        kinds = {a for _, hits, _ in items for a, _, _ in hits}
        if sum(words.values()) < BURST or len(kinds) < BURST_KINDS:
            return None
        commands = list(dict.fromkeys(c for _, _, c in items))
        items.clear()
        who = next((n for n in names if block.plain_name(n) not in block.SHELLS), names[0] if names else "?")
        return Sign("recon", DANGER if len(kinds) > BURST_KINDS else WARN, who, " · ".join(commands)[:400], "T1082", " ← ".join(names[:5]), f"recon|{who}")


# --------------------------------------------------------------- connections

def origin(pid: int) -> tuple[bool, bool]:
    """(started by the user in a terminal, started by SysNet itself)"""
    me = os.getpid()
    if LINUX:
        try:
            line = block.family(pid)
            return block.by_hand(line, bool(block.stat_of(pid)[2])), me in [p for p, _ in line]
        except (OSError, ValueError, IndexError):
            return False, False
    try:
        parents = psutil.Process(pid).parents()[:8]
        return typed([p.name().lower().removesuffix(".exe") for p in parents]), pid == me or me in [p.pid for p in parents]
    except (psutil.Error, OSError):
        return False, False


def typed(up: list[str]) -> bool:
    """Windows: only shells and terminals between the program and the desktop"""
    for name in up:
        if name == "explorer" or name in block.TERMINALS:
            return bool(up) and up[0] != "explorer"
        if name not in block.SHELLS and name not in ("conhost", "py"):
            return False
    return False


def of_flow(f: conns.Flow, peers: int, c2: bool, hand: bool, signed=None) -> Sign | None:
    """One program and its partner on the internet"""
    name = block.plain_name(f.app or f.exe or "")
    ip = ipaddress.ip_address(f.ip)
    outside = ip.is_global and not ip.is_multicast
    spot, who = f"{f.address} {f.proto}", f.app or "?"

    def sign(kind, level, attack, key=""):
        return Sign(kind, NOTE if hand and kind not in ("c2", "revshell") else level, who, spot, attack, f.exe, key or f"{kind}|{who}|{f.ip}", hand, pid=f.pid, exe=f.exe or "", ip=f.ip)
    if c2 and outside:
        return sign("c2", DANGER, "T1071")
    if f.proto == "TCP" and name in LIVING_OFF and (outside or (name in block.SHELLS and not ip.is_loopback)):
        level = LIVING_OFF[name]
        kind = "revshell" if name in block.SHELLS - {"powershell", "pwsh"} else "lolbin"
        return sign(kind, level, "T1059" if kind == "revshell" else "T1218", f"{kind}|{who}|{f.ip}")
    if ODD_PLACE.search(f.exe or "") and outside and not (signed and signed(f.exe)):
        return sign("loose", WARN if WIN else DANGER, "T1071", f"loose|{f.exe}")
    if f.proto == "TCP" and peers < MANY_PEERS and not f.exe.startswith("/app/"):
        if f.port in BACKDOOR and (outside or f.port not in KNOWN_USE):
            return sign("port", DANGER if outside else WARN, BACKDOOR[f.port], f"port|{who}|{f.port}")
        if outside and f.port in MINING:
            return sign("mining", WARN, "T1496", f"mining|{who}|{f.port}")
        if outside and f.port in CHAT:
            return sign("irc", WARN, "T1071", f"irc|{who}|{f.port}")
    return None


def of_door(d, hand: bool) -> Sign | None:
    """A program that waits for others at a port known from attacks"""
    if d.proto != "TCP" or d.port not in BACKDOOR or d.port in KNOWN_USE or d.reach != "network":
        if not (d.proto == "TCP" and d.reach == "network" and block.plain_name(d.app) in ("nc", "ncat", "netcat", "socat", *block.SHELLS)):
            return None
    return Sign("listen", NOTE if hand else DANGER if d.port in BACKDOOR else WARN, d.app or "?", f"{d.port}/TCP", "T1571", d.exe, f"listen|{d.app}|{d.port}", hand, pid=d.pid or 0, exe=d.exe or "")


class Uploads:
    """Does a program that normally sends little suddenly send very much to one place?"""

    def __init__(self, folder: Path, clock=time.time):
        self._clock, self.sent, self.lately = clock, {}, {}
        self.file = _JsonFile(Path(folder) / "uploads.json", {})
        self.most = {k: v for k, v in self.file.data.items() if is_number(v)}             # program -> largest hour so far

    def add(self, flows: list, seconds: float) -> list[Sign]:
        now, out = self._clock(), []
        for f in flows:
            if f.up and f.app and 0 < seconds < 120 and conns.outward(f.ip):
                box = self.sent.setdefault((f.app, f.ip), deque())
                if box and now - box[-1][0] < 60:
                    box[-1][1] += f.up * seconds
                else:
                    box.append([now, f.up * seconds])
        for (app, ip), box in list(self.sent.items()):
            while box and now - box[0][0] > UPLOAD_TIME:
                box.popleft()
            if not box:
                del self.sent[app, ip]
                continue
            total = sum(x[1] for x in box)
            if total >= UPLOAD and total > 3 * self.most.get(app, 0):
                out.append(Sign("upload", WARN, app, ip, "T1048", key=f"upload|{app}", values={"gb": round(total / 1e9, 1)}))
                self.learn(app, total)
            self.lately.setdefault(app, deque())
            if not self.lately[app] or now - self.lately[app][-1][0] >= 300:
                self.lately[app].append((now, total))
        for app, seen in list(self.lately.items()):           # only what is over counts as usual, not the upload going on
            while seen and now - seen[0][0] > UPLOAD_TIME:
                self.learn(app, seen.popleft()[1])
            if not seen:
                del self.lately[app]
        return out

    def learn(self, app: str, total: float):
        if total > max(self.most.get(app, 0), UPLOAD / 20):
            self.most[app] = total
            self.file.data = dict(list(self.most.items())[-300:])
            self.file.save()


# ----------------------------------------------------------------- processes

def of_process(name: str, exe: str, args: list[str], parent: str = "", kernel=False) -> Sign | None:
    """Is a running program something else than it says?"""
    short = block.plain_name(name)
    if LINUX:
        if exe and not kernel and (KERNEL_NAME.match(name) or (args and re.match(r"^\[[\w/:.-]+\]$", args[0]))):
            return Sign("faked", DANGER, name, exe, "T1036.004", key=f"faked|{exe}")
        if exe.endswith(" (deleted)") and ODD_PLACE.search(exe) and not CONTAINER.match(exe):
            return Sign("gone", DANGER, name, exe, "T1070.004", key=f"gone|{name}")
    elif exe and short in WINDOWS_OWN and not re.search(r"\\windows\\(system32|syswow64|winsxs)\\", exe, re.I):
        return Sign("faked", DANGER, name, exe, "T1036.005", key=f"faked|{exe}")
    if parent and block.plain_name(parent) in OFFICE and short in SCRIPTERS:
        return Sign("office", DANGER if WIN else WARN, name, block.mask(" ".join(args)), "T1566.001", parent, f"office|{parent}|{name}")
    return None


class Newcomers:
    """Without the root service, and on Windows: looks once a second which programs were started. Very short ones are missed."""

    def __init__(self):
        self.last: set[int] | None = None
        self.me = os.getpid()
        self.n = 0

    def look(self) -> list[dict]:
        now = set(psutil.pids())
        fresh, self.last = (now - self.last if self.last is not None else set()), now
        out = []
        for pid in sorted(fresh)[:200]:
            try:
                if LINUX:
                    args = block.arguments(pid)
                    event = block.describe(pid, args)
                    if event and self.me in event["line"]:
                        event = None
                else:
                    event = self.windows(pid)
            except (psutil.Error, OSError, ValueError, IndexError):
                continue
            if event:
                self.n += 1
                out.append({**event, "n": self.n, "at": time.time()})
        return out

    def windows(self, pid: int) -> dict | None:
        p = psutil.Process(pid)
        args = p.cmdline()
        hits = block.judge(args)
        name = p.name()
        if not hits and block.plain_name(name) not in SCRIPTERS:
            return None
        parents = p.parents()[:10]
        if self.me in [q.pid for q in parents]:
            return None
        names = []
        for q in parents:
            try:
                names.append(q.name().removesuffix(".exe"))
            except psutil.Error:
                names.append("?")
        try:
            exe = p.exe()
        except psutil.Error:
            exe = ""
        sign = of_process(name.removesuffix(".exe"), exe, args, names[0] if names else "")
        if sign and sign.kind == "office":
            hits = [("office", HOSTILE, sign.attack, names[0]), *hits]
        if not hits:
            return None
        up = [n.lower() for n in names]
        return {"pid": pid, "uid": 0, "exe": exe, "cmd": block.mask(" ".join(args)), "hits": hits[:4], "from": names[:8], "line": [pid, *(q.pid for q in parents)],
                "root": parents[-1].pid if parents else pid, "hand": typed(up), "install": any(n in ("msiexec", "trustedinstaller", "tiworker") for n in up)}


def ask_service(timeout=3) -> dict | None:
    """Commands and opened files as the root service noticed them; None if it does not run or is older"""
    if not LINUX or not block.SOCKET.exists():
        return None
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(timeout)
            s.connect(str(block.SOCKET))
            s.sendall(b"watch\n")
            parts = []
            while not parts or not parts[-1].endswith(b"\n"):
                part = s.recv(262_144)
                if not part:
                    return None
                parts.append(part)
        data = json.loads(b"".join(parts))
        return data if data.get("version") == 1 and isinstance(data.get("commands"), list) else None
    except (OSError, ValueError, AttributeError):
        return None


# --------------------------------------------------------------------- files

def of_file(e: dict) -> tuple[int, Sign | None]:
    """(how odd: 0 usual, 1 worth a line, 2 alarm; the sign). A name counts only if the file lies where only root can put it."""
    exe = str(e.get("exe") or "")
    name = os.path.basename(exe.removesuffix(" (deleted)").removesuffix(block.FLATPAK)) or str(e.get("name", "?"))
    real = exe.startswith(SAFE_PLACE) and not exe.endswith(block.OTHER) or not exe         # deleted: after an update the old one runs on
    script = str(e.get("script") or "")
    usual = name in OPENERS.get(e["kind"], ()) or name.startswith(tuple(f"{b}-" for b in ("firefox", "chrome"))) and e["kind"] in ("passwords", "cookies")
    interpreter = bool(block.RUNNER.fullmatch(block.plain_name(name))) and name not in ("sudo", "doas", "env")
    if interpreter and script.startswith(("/usr/", "/opt/")):           # a program of a package that is written in Python
        usual = usual or os.path.basename(script) in {*OPENERS.get(e["kind"], ()), *COPIERS} or e["kind"] == "shadow"
    if real and (usual or name in COPIERS) or not exe and usual:
        return 0, None
    if e.get("hand") or any(n in block.INSTALLERS for n in e.get("from", [])):
        return 1, None
    shown = f"{name} {script}".strip()
    own_copy = usual and not real and not ODD_PLACE.search(exe) and not exe.endswith(block.OTHER)          # a browser unpacked into the home folder
    level = WARN if own_copy else DANGER if (interpreter or not real or block.plain_name(name) in ("cat", "cp", "tar", "base64", "curl", "zip", "sqlite3", "dd", "xxd", "strings")) and e["kind"] != "cloud" else WARN
    return 2, Sign("files", level, shown, forensics.tidy(e["path"]), {"ssh": "T1552.004", "gpg": "T1552.004", "cookies": "T1539", "shadow": "T1003.008", "cloud": "T1552.001",
                                                                        "wallet": "T1005"}.get(e["kind"], "T1555"),
                   " ← ".join(e.get("from", [])[:5]), f"files|{name}|{script}|{e['kind']}", values={"kind": e["kind"]})


# ------------------------------------------------------ memory and processor

class Memory:
    """Is the memory running out, or does one program take far more than it ever did?"""
    LEARN, TIMES = 120, 2.5                                     # looks at 30 seconds, and how often its usual amount

    def __init__(self, folder: Path):
        self.file = _JsonFile(Path(folder) / "usual.json", {})
        self.usual = {k: v for k, v in self.file.data.items() if isinstance(v, list) and len(v) == 2 and all(map(is_number, v))}     # program -> [looks, usual bytes]
        self._high: Counter = Counter()
        self._low = self._turn = 0

    def add(self, groups: list, free_percent: float, total: int) -> list[Sign]:
        """groups: programs with .name and .memory"""
        out, self._turn = [], self._turn + 1
        big = sorted(groups, key=lambda g: -g.memory)[:40]
        for g in big:
            n, usual = self.usual.get(g.name, [0, 0])
            limit = max(0.2 * total, self.TIMES * usual) if n >= self.LEARN else 0.5 * total
            self._high[g.name] = self._high[g.name] + 1 if g.memory > limit else 0
            if self._high[g.name] == 4:                          # two minutes
                out.append(Sign("ram", WARN, g.name, "", "", key=f"ram|{g.name}", values={"gb": round(g.memory / 1e9, 1), "usual": round(usual / 1e9, 1) if n >= self.LEARN else 0,
                                                                                            "percent": round(100 * g.memory / total)}))
            # the usual amount follows slowly, upwards faster than downwards, so that a heavy day is soon normal
            self.usual[g.name] = [n + 1, max(g.memory, usual * 0.9998) if n < self.LEARN or g.memory <= limit else usual + (g.memory - usual) * 0.01]
        self._low = self._low + 1 if free_percent < LOW_MEMORY else 0
        if self._low == 2 and big:
            out.append(Sign("lowram", WARN, big[0].name, "", "", key="lowram", values={"free": round(free_percent), "gb": round(big[0].memory / 1e9, 1)}))
        if self._turn % 20 == 0:
            if len(self.usual) > 400:
                self.usual = dict(sorted(self.usual.items(), key=lambda x: -x[1][1])[:300])
            self.file.data = self.usual
            self.file.save()
        return out


class Processor:
    """Busy for minutes? Judged by a slow average, so that a short pause does not hide it."""

    def __init__(self, limit=HIGH_CPU, clock=time.monotonic):
        from .sysinfo import HeatGuard
        self.limit, self._clock, self._at, self.mean = limit, clock, None, None
        self._guard = HeatGuard(limit, clock, CPU_MINUTES * 60, 3600)

    def update(self, percent: float) -> bool:
        now = self._clock()
        gap, self._at = now - self._at if self._at is not None else 0, now
        if self.mean is None or gap > 60:
            self.mean, self._guard._since = percent, None
        else:
            self.mean += (percent - self.mean) * min(1.0, gap / 45)
        return self._guard.update(self.mean)


# --------------------------------------------------------------- the watchman

class Watchman:
    """Puts all of it together. look() is called about once a second from a thread of its own."""

    def __init__(self, folder: Path, clock=time.time, lists=None, follower=None):
        self._clock, self.lists, self.follower = clock, lists, follower                 # follower: looks for what the user's own rules ask
        self.alarms, self.access = Alarms(folder, clock), Access(folder, clock)
        self.uploads, self.memory = Uploads(folder, clock), Memory(folder)
        self.looking, self.newcomers = Looking(), Newcomers()
        self.snapshot, self._seen = None, None                 # the newest connections, put here by the panel
        self._began, self._n, self._files, self._due = 0.0, 0, {}, {}
        self._hands: OrderedDict[int, tuple] = OrderedDict()
        self._signed: dict[str, bool] = {}
        self._checked: dict[int, float] = {}
        self.country = lambda ip: ""
        self.sees_commands = self.sees_files = False           # does the root service tell us?

    def due(self, name: str, every: float) -> bool:
        now = time.monotonic()
        if now < self._due.get(name, 0):
            return False
        self._due[name] = now + every
        return True

    def look(self) -> list[Sign]:
        out = []
        if self.due("service", 2):
            out += self.take(ask_service())
        if not self.sees_commands:
            for e in self.newcomers.look():
                out += self.command(e)
        if self.snapshot is not None and self.snapshot is not self._seen:
            self._seen = self.snapshot
            out += self.flows(self._seen)
            if self.follower:
                out += self.follower.flows([*self._seen.flows, *self._seen.beside], self.country)
        if self.due("processes", 20):
            out += self.processes()
        if self.due("doors", 60):
            out += self.doors()
        if self.follower:
            out += self.follower.look()
        return out

    # -- commands and files from the root service

    def command(self, e: dict) -> list[Sign]:
        out = of_command(e)
        if any(h[0] == "looking" for h in e["hits"]) and (s := self.looking.add(e)):
            out.append(s)
        if self.follower:
            out += self.follower.told(e)
        return out

    def take(self, data: dict | None) -> list[Sign]:
        self.sees_commands = bool(data and data.get("sees_commands"))
        self.sees_files = bool(data and data.get("watched"))
        if not data:
            return []
        out = []
        if data.get("began") != self._began:                  # the service was started anew and counts from one again
            self._began, self._n, self._files = data.get("began"), 0, {}
        for e in data["commands"]:
            try:
                if e["n"] > self._n:
                    self._n = e["n"]
                    out += self.command(e)
            except (KeyError, TypeError, ValueError, IndexError, AttributeError):
                continue
        for e in data.get("files") or []:
            try:
                key = (e["path"], e["exe"], e["script"])
                had = self._files.get(key, (0, 0, 0))
                if e["n"] <= had[0]:
                    continue
                by = e["count"] - had[1] if e["at"] == had[2] else e["count"]
                self._files[key] = (e["n"], e["count"], e["at"])
                odd, sign = of_file(e)
                app = os.path.basename(str(e["exe"]).removesuffix(" (deleted)").removesuffix(block.FLATPAK).removesuffix(block.OTHER)) or clean(str(e.get("name") or "?"), 60)
                self.access.add({"at": e["at"], "last": e["last"], "kind": e["kind"], "path": forensics.tidy(e["path"]), "app": clean(app, 60), "exe": forensics.tidy(e["exe"]),
                                 "script": forensics.tidy(e["script"])}, odd, max(1, by))
                if sign:
                    out.append(sign)
                if self.follower and by > 0:
                    out += self.follower.rules.feed("file", f"{app} {forensics.tidy(e['path'])}", forensics.tidy(e["exe"]))
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
        return out

    # -- connections, ports, processes

    def origin(self, pid: int) -> tuple[bool, bool]:
        if not pid:
            return False, False
        now = time.monotonic()
        value = self._hands.get(pid)
        if not value or now - value[0] > 300:
            value = self._hands[pid] = (now, origin(pid))
            while len(self._hands) > 500:
                self._hands.popitem(last=False)
        return value[1]

    def signed(self, path: str) -> bool:
        """Windows: does a valid signature vouch for the program? Installers often run from the Temp folder."""
        if not WIN:
            return False
        if path not in self._signed:
            if len(self._signed) > 200:
                self._signed.clear()
            quoted = path.replace("'", "''")
            self._signed[path] = run("WindowsPowerShell\\v1.0\\powershell", "-NoProfile", "-NonInteractive", "-Command",
                                     f"(Get-AuthenticodeSignature -LiteralPath '{quoted}').Status", timeout=20).strip() == "Valid"
        return self._signed[path]

    def flows(self, snap) -> list[Sign]:
        peers: dict[str, set] = {}
        for f in snap.flows:
            peers.setdefault(f.app, set()).add(f.ip)
        out = self.uploads.add(snap.flows, snap.seconds)
        for f in [*snap.flows, *snap.beside]:
            if f.beside == "tunnel":
                continue
            hand, ours = self.origin(f.pid)
            if ours:
                continue
            try:
                c2 = bool(self.lists and self.lists.control(f.ip))
                if s := of_flow(f, len(peers.get(f.app, ())), c2, hand, self.signed):
                    out.append(s)
            except ValueError:
                continue
        return out

    def doors(self) -> list[Sign]:
        from . import doors
        found = doors.look()[0]
        return [*(s for d in found if (s := of_door(d, self.origin(d.pid)[0]))), *(self.follower.doors(found) if self.follower else ())]

    def processes(self) -> list[Sign]:
        """Each process once, soon after it began; a shell on a connection also later"""
        out, alive = [], {}
        me = os.getpid()
        for p in psutil.process_iter(["pid", "name", "create_time", "ppid"]):
            i = p.info
            key = i["pid"]
            alive[key] = i["create_time"] or 0.0
            name = i["name"] or ""
            shell = LINUX and name in block.SHELLS
            if (self._checked.get(key) == alive[key] and not shell) or key in (0, me) or i["ppid"] == me:
                continue
            kernel = LINUX and (i["ppid"] == 2 or key == 2)
            if kernel:
                continue
            try:
                exe = os.readlink(f"/proc/{key}/exe") if LINUX else p.exe()
            except (OSError, psutil.Error):
                continue                                         # somebody else's: the service sees to those
            try:
                args = block.arguments(key) if LINUX else p.cmdline()
                parent = psutil.Process(i["ppid"]).name() if i["ppid"] else ""
            except (OSError, psutil.Error):
                args, parent = [], ""
            if s := of_process(name.removesuffix(".exe"), exe, args, parent.removesuffix(".exe")):
                s.pid, s.exe = key, exe
                out.append(s)
            elif shell and block.wired(key):
                line = block.family(key)
                out.append(Sign("revshell", DANGER, name, block.mask(" ".join(args)), "T1059", " ← ".join(n for _, n in line[1:6]), f"revshell|{key}|{alive[key]:.0f}", pid=key, exe=exe))
        self._checked = alive
        return out

    def beacons(self, found: list, label=lambda r: r.host) -> list[Sign]:
        """found: judged rhythms. Only those that are bad, or odd and from a program of no package, steady, and not by hand"""
        from .beacon import BAD, ODD
        out = []
        for r in found:
            if r.verdict == BAD or (r.verdict == ODD and "b_loose" in r.why and "b_nosite" in r.why and r.tight):
                out.append(Sign("beacon", DANGER if "b_listed" in r.why else WARN, r.app or "?", f"{label(r)}:{r.port}", "T1071", r.entry.exe, f"beacon|{r.app}|{r.host}|{r.port}",
                                values={"seconds": round(r.interval), "n": len(r.times)}))
        return out

    def save(self, keep: bool):
        self.alarms.save_if(keep)
        self.access.save_if(keep)


