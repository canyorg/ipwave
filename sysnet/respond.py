"""What SysNet does about an alarm, once the user has switched that on: stop the program, lock its file away, block the address. No Qt.

It keeps to what belongs to the user and leaves everything alone that the desktop needs, so that a false alarm costs a
program and not the session. Every step can be read in the alarm afterwards.
"""
from __future__ import annotations

import os

import psutil

from . import block
from .ioc import DANGER, Sign
from .rules import BLOCK, LOCK, STOP
from .shield import system_file
from .vault import Refused

# Without these there is no desktop, no network, or no way to answer an alarm
KEEP = {"systemd", "init", "gnome-shell", "plasmashell", "kwin_wayland", "kwin_x11", "xorg", "xwayland", "gdm-wayland-session", "gdm-x-session", "gnome-session-binary", "gnome-session-service", "ksmserver", "startplasma-wayland",
        "dbus-daemon", "dbus-broker", "dbus-broker-launch", "pipewire", "pipewire-pulse", "wireplumber", "networkmanager", "sddm-helper", "sway", "hyprland", "mutter-x11-frames", "xdg-desktop-portal", "gnome-keyring-daemon",
        "explorer", "csrss", "winlogon", "services", "lsass", "smss", "wininit", "svchost", "dwm", "sihost", "taskhostw", "fontdrvhost", "ctfmon", "runtimebroker", "startmenuexperiencehost", "shellexperiencehost", "system", "registry",
        "msmpeng", "sysnetmonitoring"}
AUTOMATIC = {"revshell", "c2", "faked", "gone", "trap", "files", "office", "loose", "miner", "port", "listen"}          # signs that are strong enough by themselves
LOCKABLE = {"faked", "loose", "malware"}                    # here the program file itself is the suspect


def untouchable(p: psutil.Process) -> bool:
    try:
        me = psutil.Process()
        if p.pid < 5 or p.pid == me.pid or p.pid in [q.pid for q in me.parents()]:
            return True
        return block.plain_name(p.name()).lower().removesuffix(".exe") in KEEP
    except psutil.Error:
        return True


def stop(pid: int, exe: str = "", pause=False) -> str:
    """Ends (or pauses) a program and what it started. "" when done, else the key of a text: q_<key>"""
    try:
        p = psutil.Process(pid)
        try:
            now = p.exe()
        except psutil.AccessDenied:
            return "denied"
        if exe and os.path.basename(now.removesuffix(" (deleted)")) != os.path.basename(exe.removesuffix(" (deleted)")):
            return "gone"                                   # the number belongs to another program by now
        if untouchable(p):
            return "needed"
        family = [p, *(q for q in p.children(recursive=True) if not untouchable(q))]
        for q in family:
            try:
                q.suspend() if pause else q.kill()
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied:
                if q is p:
                    return "denied"
        return ""
    except (psutil.NoSuchProcess, ValueError):
        return "gone"
    except (psutil.Error, OSError):
        return "denied"


def resume(pid: int) -> bool:
    try:
        p = psutil.Process(pid)
        for q in [p, *p.children(recursive=True)]:
            q.resume()
        return True
    except (psutil.Error, OSError):
        return False


def lock(exe: str, shield, why: str) -> str:
    """The program file goes into quarantine"""
    exe = exe.removesuffix(" (deleted)")
    if not exe or not os.path.isabs(exe):
        return "gone"
    if system_file(exe) or block.NEEDED.search(exe):
        return "system"
    try:
        shield.stop_program(exe)
        shield.vault.take(exe, why)
        return ""
    except Refused as e:
        return str(e)


def wanted(s: Sign) -> set[str]:
    """What should be done about this one: by the rule of the user, or because the sign is strong"""
    if s.act:
        return {STOP: {STOP}, LOCK: {STOP, LOCK}, BLOCK: {BLOCK}}.get(s.act, set())
    if s.level < DANGER or s.hand or s.kind not in AUTOMATIC:
        return set()
    return {STOP, *({LOCK} if s.kind in LOCKABLE else ())}


def intervene(s: Sign, shield) -> list[tuple[str, str]]:
    """[(what was tried, "" or the key of an error)]. Blocking an address needs the password, so the panel does that."""
    todo, out = wanted(s), []
    if STOP in todo and s.pid:
        pause = s.kind == "trap"                            # who it was is only a good guess there, so nothing gets lost
        out.append(("pause" if pause else "stop", stop(s.pid, s.exe, pause)))
    if LOCK in todo and s.exe:
        out.append(("lock", lock(s.exe, shield, s.kind)))
    return out
