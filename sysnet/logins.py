"""Wrong passwords for this computer, and logins over SSH, as the system wrote them down. No Qt."""
from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass

from .probe import LINUX, clean, run

SSH = re.compile(r"^(Failed|Accepted) (\S+) for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh2.*)?$", re.S)      # the last "from": a name may contain one
PAM = re.compile(r"^pam_unix\(([\w-]+):auth\): authentication failure;.*? rhost=(\S*)(?:\s+user=(.*))?$", re.S)
# Everybody may write lines into the log. Believed are only those the system itself marked as coming from root or from these programs.
ASKING = {"sudo", "su", "login", "gdm-session-wor", "sddm-helper", "kscreenlocker_g", "kcheckpass", "polkit-agent-he", "unix_chkpwd", "lightdm", "xscreensaver-aut", "greetd"}
MANY, WITHIN = 5, 600                     # this many wrong passwords within seconds are worth a message


@dataclass(frozen=True)
class Login:
    time: float
    ok: bool
    way: str                              # "ssh", "sudo", "screen", ...
    user: str
    address: str = ""


def parse(text: str) -> list[Login]:
    out = []
    for line in text.splitlines():
        try:
            e = json.loads(line)
            message, comm, uid, moment = str(e.get("MESSAGE", ""))[:2000], str(e.get("_COMM", "")), str(e.get("_UID", "")), int(e["__REALTIME_TIMESTAMP"]) / 1e6
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            continue
        if comm.startswith("sshd") and uid == "0" and (m := SSH.match(message)):
            out.append(Login(moment, m[1] == "Accepted", "ssh", clean(m[3], 60), clean(m[4], 60)))
        elif (m := PAM.match(message)) and m[1] != "sshd" and (uid == "0" or comm in ASKING):
            way = "sudo" if m[1] in ("sudo", "sudo-i") else "su" if m[1].startswith("su") else "polkit" if m[1].startswith("polkit") else "screen"
            out.append(Login(moment, False, way, clean(m[3] or "", 60), clean(m[2], 60)))
    return out


def supported() -> bool:
    return LINUX and bool(shutil.which("journalctl"))


def allowed() -> bool:
    """Only members of these groups may read the system's log."""
    import grp
    import os
    if os.geteuid() == 0:
        return True
    names = set()
    for g in os.getgroups():
        try:
            names.add(grp.getgrgid(g).gr_name)
        except KeyError:
            continue
    return bool(names & {"wheel", "adm", "systemd-journal"})


def read(since: float) -> list[Login]:
    return parse(run("journalctl", "-q", "--no-pager", "-o", "json", "--output-fields=MESSAGE,_COMM,_UID", "-n", "20000", "-S", f"@{since:.0f}",
                     "SYSLOG_FACILITY=10", "SYSLOG_FACILITY=4", timeout=30))


def burst(found: list[Login]) -> list[Login]:
    """The largest heap of wrong passwords within ten minutes, if there are enough"""
    wrong, best = sorted((x for x in found if not x.ok), key=lambda x: x.time), []
    for i, x in enumerate(wrong):
        heap = [y for y in wrong[i:] if y.time - x.time <= WITHIN]
        best = heap if len(heap) > len(best) else best
    return best if len(best) >= MANY else []
