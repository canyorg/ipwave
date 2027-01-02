"""The system's own diary, easier to read: systemd's journal on Linux, the event log on Windows. Only reads. No Qt.

explain() says in plain words what the entries mean that matter, and which of them can be traces of an attack.
"""
from __future__ import annotations

import csv
import html
import io
import json
import os
import re
import shutil
import subprocess
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime

from . import block, logins
from .probe import LINUX, NO_WINDOW, WIN, clean, run, tool_path

CRITICAL, ERROR, WARNING, INFO = 1, 2, 3, 4
MOST = 3000
SPANS = (3600, 86400, 7 * 86400, 30 * 86400)
SUPPORTED = LINUX or WIN


@dataclass(frozen=True)
class Event:
    time: float
    level: int
    source: str
    text: str
    id: int = 0                  # Windows only
    log: str = ""                # Windows: System, Application, Security, ...
    trusted: bool = True         # Linux: written by root or the system. Everybody may write into the journal.


@dataclass(frozen=True)
class Meaning:
    key: str                     # text: e_<key>
    attack: bool                 # can it be a trace of an attack?
    source: re.Pattern
    text: re.Pattern
    ids: frozenset = frozenset()


def _m(key: str, attack: bool, source: str, text: str, *ids: int) -> Meaning:
    return Meaning(key, attack, re.compile(source, re.I), re.compile(text, re.I), frozenset(ids))


ON_LINUX = [
    _m("wrong", True, r"^(sshd|sudo|su|login|gdm|sddm|kscreenlocker|polkit|unix_chkpwd)", r"failed password|authentication failure|password check failed|incorrect password attempt"),
    _m("ssh_in", True, r"^sshd", r"^accepted \w+ for"),
    _m("sudo", False, r"^(sudo|pkexec|run0)", r"COMMAND=|executing command"),
    _m("no_sudo", True, r"^sudo", r"not in the sudoers|not allowed to (run|execute)"),
    _m("user_new", True, r"^(useradd|groupadd|systemd-sysusers|usermod|gpasswd|groupmod)", r"new (user|group)|add .* to (group|shadow)|creating (user|group)"),
    _m("password", True, r"^(passwd|chpasswd)", r"password changed"),
    _m("firewall_off", True, r"^(systemd|ufw|firewalld)", r"(stopped|deactivated).{0,20}(firewalld|ufw|nftables)|firewall (stopped|disabled)"),
    _m("audit_off", True, r"^(systemd|auditd)", r"stopped.{0,20}(audit|journal)|daemon is exiting"),
    _m("selinux", False, r"^(audit|setroubleshoot|kernel|type=)", r"avc:?\s+denied|selinux is preventing"),
    _m("module", True, r"^kernel", r"module verification failed|loading out-of-tree module|tainting kernel"),
    _m("promisc", True, r"^kernel", r"entered promiscuous mode"),
    _m("oom", False, r"^(kernel|systemd-oomd|systemd)", r"out of memory: killed|oom-kill|killed .{0,80}memory pressure"),
    _m("crash", False, r"^(kernel|systemd-coredump|abrt)", r"segfault at|dumped core|general protection fault"),
    _m("disk", False, r"^(kernel|smartd|udisksd)", r"i/o error|ata\d.{0,40}(failed|error)|nvme.{0,40}(timeout|reset)|(ext4|btrfs|xfs).{0,40}(error|corrupt)|failing smart|unreadable"),
    _m("heat", False, r"^(kernel|thermald)", r"temperature above threshold|critical temperature|throttl"),
    _m("usb", False, r"^kernel", r"new (low|full|high|super)\S*-speed.{0,20}usb device"),
    _m("service", False, r"^systemd", r"failed with result|failed to start|entered failed state"),
    _m("gpu", False, r"^kernel", r"(amdgpu|i915|nouveau|nvrm|xe).{0,80}(hang|reset|timeout|error)"),
    _m("network", False, r"^(networkmanager|wpa_supplicant|kernel)", r"deauthenticat|association.{0,20}(failed|reject)|activation: failed|carrier lost|link is down"),
    _m("dns", False, r"^systemd-resolved", r"degraded|failed|dnssec validation"),
    _m("boot", False, r"^systemd", r"^(startup finished|reached target.{0,20}shutdown|system is rebooting|system is powering down)"),
    _m("install", False, r"^(dnf|dnf5\w*|yum|rpm|apt|dpkg|packagekitd|flatpak)", r"install|upgrad|remov|erase"),
]
ON_WINDOWS = [
    _m("wrong", True, r"Security-Auditing", r"", 4625, 4771, 4776),
    _m("locked", True, r"Security-Auditing", r"", 4740),
    _m("user_new", True, r"Security-Auditing", r"", 4720, 4722, 4728, 4732, 4756),
    _m("password", True, r"Security-Auditing", r"", 4723, 4724),
    _m("log_gone", True, r"Eventlog", r"", 1102, 104),
    _m("service_new", True, r"Service Control Manager|Security-Auditing", r"", 7045, 4697),
    _m("task_new", True, r"Security-Auditing|TaskScheduler", r"", 4698, 4702, 106),
    _m("virus", True, r"Windows Defender", r"", 1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119),
    _m("virus_off", True, r"Windows Defender", r"", 5001, 5007, 5010, 5012, 5013, 3002),
    _m("script", True, r"PowerShell", r"", 4104, 4103),
    _m("firewall_off", True, r"Windows Firewall|Firewall", r"", 2003, 2082, 2097),
    _m("rdp_in", True, r"TerminalServices", r"", 21, 25, 1149),
    _m("power", False, r"Kernel-Power|EventLog", r"", 41, 6008),
    _m("crash", False, r"Application Error|Application Hang|Windows Error Reporting|\.NET Runtime", r"", 1000, 1001, 1002, 1026),
    _m("blue", False, r"WER-SystemErrorReporting|BugCheck", r"", 1001),
    _m("disk", False, r"^(disk|Ntfs|storahci|stornvme|volmgr|volsnap)$|Microsoft-Windows-Ntfs", r"", 7, 11, 15, 51, 55, 98, 129, 153, 157),
    _m("oom", False, r"Resource-Exhaustion", r"", 2004),
    _m("service", False, r"Service Control Manager", r"", 7000, 7001, 7009, 7011, 7022, 7023, 7024, 7031, 7034),
    _m("install", False, r"WindowsUpdateClient|MsiInstaller", r"", 19, 20, 43, 44, 1033, 1034, 11707, 11724),
    _m("dns", False, r"DNS Client", r"", 1014),
    _m("com", False, r"DistributedCOM", r"", 10016, 10010),
    _m("boot", False, r"EventLog|Kernel-General", r"", 6005, 6006, 12, 13),
]


SCRIPT_ONLY = _m("script", False, "PowerShell", "", 4104, 4103)


def explain(e: Event) -> Meaning | None:
    if e.id in SCRIPT_ONLY.ids and "PowerShell" in e.source:          # Windows also writes down its own; the contents decide
        return next((m for m in ON_WINDOWS if m.key == "script"), None) if any(h[1] > block.LOOKING for h in block.judge(["powershell", "-c", e.text])) else SCRIPT_ONLY
    for m in ON_WINDOWS if e.id else ON_LINUX:
        if (e.id in m.ids if m.ids else e.trusted and m.text.search(e.text[:1000])) and m.source.search(e.source):
            return m
    return None


# ------------------------------------------------------------------ Linux

TRUSTED = {"0", ""}


def parse_journal(text: str) -> list[Event]:
    out = []
    for line in text.splitlines():
        try:
            e = json.loads(line)
            message = e.get("MESSAGE", "")
            if isinstance(message, list):                       # bytes that are no text
                message = bytes(x for x in message[:4000] if isinstance(x, int) and 0 <= x < 256).decode("utf-8", "replace")
            kernel = e.get("_TRANSPORT") == "kernel"
            comm, uid = str(e.get("_COMM", "")), str(e.get("_UID", ""))
            source = "kernel" if kernel else str(e.get("SYSLOG_IDENTIFIER") or comm or "?")
            level = {0: 1, 1: 1, 2: 1, 3: 2, 4: 3}.get(int(e.get("PRIORITY", 6)), 4)
            out.append(Event(int(e["__REALTIME_TIMESTAMP"]) / 1e6, level, clean(source, 60), block.mask(str(message), 800),
                             trusted=kernel or uid in TRUSTED and bool(uid) or e.get("_TRANSPORT") == "audit" or comm in logins.ASKING))
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            continue
    return out


def journal(since: float, level: int, most: int, only=()) -> list[Event]:
    return parse_journal(run("journalctl", "-q", "--no-pager", "-r", "-o", "json", "--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_UID,_TRANSPORT", "-n", str(most),
                             "-S", f"@{int(since)}", "-p", {1: "2", 2: "3", 3: "4"}.get(level, "6"), *only, timeout=40))


# ---------------------------------------------------------------- Windows

LOGS = ("System", "Application", "Security", "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall")
SCRIPT = """$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$since=[DateTimeOffset]::FromUnixTimeSeconds({since}).LocalDateTime
& {{ foreach($log in {logs}){{
 Get-WinEvent -FilterHashtable @{{LogName=$log;StartTime=$since{level}}} -MaxEvents {most} | ForEach-Object {{
  $t=$_.Message; if(-not $t){{$t=($_.Properties | ForEach-Object {{$_.Value}}) -join ' '}}
  if($t.Length -gt 800){{$t=$t.Substring(0,800)}}
  [pscustomobject]@{{t=([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds();l=$_.Level;s=$_.ProviderName;i=$_.Id;g=$log;m=($t -replace '\\s+',' ')}}
 }}
}} }} | ConvertTo-Csv -NoTypeInformation"""


def parse_csv(text: str) -> list[Event]:
    out, rows = [], csv.DictReader(io.StringIO(text))
    while True:
        try:
            r = next(rows)
        except StopIteration:
            return out
        except csv.Error:                                       # one endless field: nothing sensible follows
            return out
        try:
            level = int(r["l"])
            out.append(Event(int(r["t"]) / 1000, level if level in (1, 2, 3) else 4, clean(r["s"] or "?", 80), block.mask(r["m"] or "", 800), int(r["i"]), clean(r["g"] or "", 80)))
        except (ValueError, KeyError, TypeError):
            continue


def windows(since: float, level: int, most: int, logs=LOGS) -> list[Event]:
    script = SCRIPT.format(
        since=int(since), logs=",".join(f"'{x}'" for x in logs), level={1: ";Level=1", 2: ";Level=1,2", 3: ";Level=1,2,3"}.get(level, ""), most=most // 3)
    return parse_csv(run("WindowsPowerShell\\v1.0\\powershell", "-NoProfile", "-NonInteractive", "-Command", script, timeout=90))


# ------------------------------------------------------------------- both

def allowed() -> bool:
    """May the user read all of it? Otherwise only the own entries (Linux) or everything but Security (Windows) are there."""
    if LINUX:
        return logins.allowed()
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


# The parts of the log, like the tree in the Event Viewer of Windows: key (texts: l_<key>) -> what journalctl is asked for, or the names of the logs
PARTS = {"all": (), "security": ("SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10", "+", "_TRANSPORT=audit"), "kernel": ("_TRANSPORT=kernel",), "services": ("_PID=1",), "mine": ("_UID={uid}",),
         "packages": tuple(f"SYSLOG_IDENTIFIER={x}" for x in ("dnf", "dnf5", "dnf5daemon-server", "rpm", "packagekitd", "PackageKit", "apt", "apt-get", "dpkg", "flatpak", "fwupd", "rpm-ostree", "sysnet-update", "unattended-upgrade")),
         "network": tuple(f"SYSLOG_IDENTIFIER={x}" for x in ("NetworkManager", "wpa_supplicant", "systemd-resolved", "systemd-networkd", "firewalld", "nordvpnd", "ModemManager", "bluetoothd", "avahi-daemon", "sysnet-block")),
         "remote": tuple(f"SYSLOG_IDENTIFIER={x}" for x in ("sshd", "sshd-session", "gnome-remote-desktop", "xrdp", "vsftpd", "smbd", "winbindd")),
         "timers": tuple(f"SYSLOG_IDENTIFIER={x}" for x in ("crond", "CROND", "CRON", "cron", "anacron", "atd", "run-parts")),
         "crashes": tuple(f"SYSLOG_IDENTIFIER={x}" for x in ("systemd-coredump", "abrt-server", "abrtd", "abrt-notification", "systemd-oomd"))} if not WIN else {
    "all": (), "application": ("Application",), "security": ("Security",), "setup": ("Setup",), "system": ("System",), "defender": ("Microsoft-Windows-Windows Defender/Operational",),
    "powershell": ("Microsoft-Windows-PowerShell/Operational", "Windows PowerShell"), "network": ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "Microsoft-Windows-WLAN-AutoConfig/Operational", "Microsoft-Windows-NetworkProfile/Operational"),
    "remote": ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "OpenSSH/Operational"),
    "timers": ("Microsoft-Windows-TaskScheduler/Operational",), "packages": ("Microsoft-Windows-WindowsUpdateClient/Operational", "Microsoft-Windows-AppXDeploymentServer/Operational"),
    "usb": ("Microsoft-Windows-DriverFrameworks-UserMode/Operational", "Microsoft-Windows-Kernel-PnP/Configuration"), "code": ("Microsoft-Windows-CodeIntegrity/Operational", "Microsoft-Windows-AppLocker/EXE and DLL")}


def part(name: str, seconds: float, level: int = INFO, most: int = MOST) -> list[Event]:
    """One part of the log, newest first"""
    if name == "all" or name not in PARTS:
        return read(seconds, level, most)
    since = time.time() - seconds
    if LINUX:
        words = [w.format(uid=os.getuid()) for w in PARTS[name]]
        found = journal(since, level, most, words) if shutil.which("journalctl") else []
    else:
        found = windows(since, level, most * 3, PARTS[name]) if WIN else []
    return sorted(found, key=lambda e: -e.time)[:most]


def since(moment: float, most=2000) -> list[Event]:
    """What was written after that moment; for the user's own rules, so it has to be quick"""
    if LINUX:
        return journal(moment, INFO, most) if shutil.which("journalctl") else []
    return [e for log in LOGS for e in wevtutil(log, max(5, time.time() - moment + 5), most // 4)] if WIN else []


def parse_wevtutil(text: str, log="") -> list[Event]:
    """Entries as XML, read with plain searches: the contents come from strangers, and an XML parser can be attacked"""
    out = []
    for one in text.split("<Event ")[1:]:
        def find(pattern, one=one):
            m = re.search(pattern, one)
            return html.unescape(m[1]) if m else ""
        try:
            moment = datetime.fromisoformat(re.sub(r"(\.\d{1,6})\d*Z$", r"\1+00:00", find(r"<TimeCreated SystemTime=['\"]([^'\"]+)")).replace("Z", "+00:00"))
            level, words = int(find(r"<Level>(\d+)") or 4), find(r"(?s)<Message>(.*?)</Message>") or " ".join(html.unescape(x) for x in re.findall(r"<Data[^>]*>([^<]*)", one))
            out.append(Event(moment.timestamp(), level if level in (1, 2, 3) else 4, clean(find(r"<Provider Name=['\"]([^'\"]*)") or "?", 80), block.mask(re.sub(r"\s+", " ", words), 800), int(find(r"<EventID[^>]*>(\d+)")), log))
        except (ValueError, OverflowError):
            continue
    return out


def wevtutil(log: str, seconds: float, most: int) -> list[Event]:
    """A tenth of the time that PowerShell needs"""
    try:
        p = subprocess.run([tool_path("wevtutil"), "qe", log, f"/q:*[System[TimeCreated[timediff(@SystemTime) <= {int(seconds * 1000)}]]]", "/f:RenderedXml", "/rd:true", f"/c:{most}", "/uni:true"],
                           capture_output=True, stdin=subprocess.DEVNULL, timeout=30, **NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_wevtutil(p.stdout.decode("utf-16-le", "replace").lstrip("\ufeff"), log)


def read(seconds: float, level: int = INFO, most: int = MOST) -> list[Event]:
    """Newest first"""
    since = time.time() - seconds
    found = journal(since, level, most) if LINUX and shutil.which("journalctl") else windows(since, level, most) if WIN else []
    return sorted(found, key=lambda e: -e.time)[:most]


def security(seconds: float) -> list[Event]:
    """Only entries that can be traces of an attack, of every importance"""
    if LINUX:
        found = parse_journal(run("journalctl", "-q", "--no-pager", "-r", "-o", "json", "--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_UID,_TRANSPORT", "-n", "20000",
                                  "-S", f"@{time.time() - seconds:.0f}", *(f"SYSLOG_FACILITY={n}" for n in (0, 3, 4, 10)), timeout=40)) if shutil.which("journalctl") else []
    else:
        found = windows(time.time() - seconds, INFO, 3000) if WIN else []
    return [e for e in found if (m := explain(e)) and m.attack]


def without_attacks(events: list[Event]) -> list[Event]:
    return [e for e in events if not ((m := explain(e)) and m.attack)]


def same(text: str) -> str:
    """Two entries that differ only in numbers are the same matter"""
    return re.sub(r"0x[0-9a-f]+|\d+", "#", text.lower())[:120]


def summary(events: list[Event], most=40) -> list[dict]:
    """Equal entries together, the most important first; for the AI and for the head of the page"""
    table: dict[tuple, list[Event]] = {}
    for e in events:
        table.setdefault((e.source, e.id, same(e.text)), []).append(e)
    rows = sorted(table.values(), key=lambda v: (not ((m := explain(v[0])) and m.attack), min(e.level for e in v), -len(v)))
    out = []
    for some in rows[:most]:
        m = explain(some[0])
        out.append({"times": len(some), "last": datetime.fromtimestamp(max(e.time for e in some)).isoformat(timespec="minutes"), "level": ("critical", "error", "warning", "info")[some[0].level - 1],
                    "source": some[0].source, **({"id": some[0].id} if some[0].id else {}), "text": some[0].text[:300], "known_as": m.key if m else ""})
    return out


def counts(events: list[Event]) -> Counter:
    return Counter(e.level for e in events)
