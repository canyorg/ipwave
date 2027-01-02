"""Which program uses the camera or the microphone right now? Only that, never what they see or hear. No Qt."""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

from .probe import WIN, clean, run

# sound services themselves, and programs that only draw the level
NOT_MEANT = {"pipewire", "pipewire-pulse", "wireplumber", "pulseaudio", "pavucontrol", "plasmashell", "gnome-shell", "gnome-control-center", "cava", "easyeffects"}


def program(pid, root: Path = Path("/")) -> tuple[str, bool]:
    """(name of the running file, is it one that only root could have put there?)"""
    try:
        exe = os.readlink(root / "proc" / str(int(pid)) / "exe")
    except (OSError, ValueError, TypeError):
        return "", False
    path = exe.removesuffix(" (deleted)")
    return os.path.basename(path), path == exe and path.startswith(("/usr/", "/nix/store/"))


def parse_pipewire(text: str, root: Path = Path("/")) -> set[tuple[str, str]]:
    """{("camera" or "mic", program)} from pw-dump. Programs describe themselves there, so as little as possible is believed."""
    out = set()
    try:
        items = [n for n in json.loads(text) if isinstance(n, dict) and isinstance(n.get("info"), dict)]
    except (ValueError, RecursionError, TypeError):
        return out
    props = {n.get("id"): n["info"].get("props") if isinstance(n["info"].get("props"), dict) else {} for n in items}
    sources: dict = {}                               # receiving node -> [(kind, driver) of each node that it listens to]
    for n in items:
        if "input-node-id" in n["info"]:
            p = props.get(n["info"].get("output-node-id"), {})
            sources.setdefault(n["info"]["input-node-id"], []).append((str(p.get("media.class", "")), p.get("device.api")))
    for n in items:
        p = props.get(n.get("id")) or n["info"].get("props") or {}
        if not isinstance(p, dict) or n["info"].get("state") != "running":
            continue
        heard, kind = sources.get(n.get("id")), ""
        flagged = any(str(p.get(k)).lower() in ("true", "1") for k in ("stream.monitor", "stream.capture.sink"))
        if p.get("media.class") == "Stream/Input/Audio" and str(p.get("resample.peaks")).lower() not in ("true", "1"):
            # listening to the loudspeakers is not listening to the microphone; the connection counts, not what the program says
            kind = "mic" if (any("Source" in k for k, _ in heard) if heard else not flagged) else ""
        elif p.get("media.class") == "Stream/Input/Video":       # a shared screen also comes this way, but not from a driver
            kind = "camera" if p.get("media.role") == "Camera" or any(driver in ("v4l2", "libcamera") for _, driver in heard or ()) else ""
        if not kind:
            continue
        said = clean(str(p.get("application.process.binary") or p.get("application.name") or p.get("node.name") or "?"), 60)
        client = props.get(p.get("client.id"), {})
        name, trusted = program(client.get("pipewire.sec.pid"), root)
        if name in ("", "pipewire-pulse", "pipewire", "xdg-desktop-portal"):        # only passes it on
            name, trusted = program(p.get("application.process.id") or client.get("application.process.id"), root)
        if (name or said).lower() in NOT_MEANT and trusted:
            continue
        shown = said if not name else name if said == "?" or said.lower() == name.lower() else f"{said} ({name})"
        out.add((kind, clean(shown, 60)))
    return out


def microphone_runs(root: Path = Path("/")) -> bool:
    for f in (root / "proc/asound").glob("card*/pcm*c/sub*/status"):
        try:
            if "RUNNING" in f.read_text():
                return True
        except OSError:
            continue
    return False


def camera_awake(root: Path = Path("/")) -> bool:
    """An unused camera is asleep. Where that cannot be seen, it has to be looked up."""
    cameras = list((root / "sys/class/video4linux").glob("video*"))
    for c in cameras:
        try:
            if (c / "device/../power/runtime_status").read_text().strip() != "suspended":
                return True
        except OSError:
            return True
    return False


def open_cameras(root: Path = Path("/")) -> set[tuple[str, str]]:
    out = set()
    for p in (root / "proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            if any(os.readlink(f"{p}/fd/{n}").startswith("/dev/video") for n in os.listdir(p / "fd")):
                name, trusted = program(p.name, root)
                if name.lower() not in NOT_MEANT or not trusted:          # not everything that is called pipewire is it
                    out.add(("camera", clean(name or "?", 60)))
        except OSError:                                       # ended meanwhile, or another user's
            continue
    return out


class Eyes:
    """Cheap while nothing happens: first a look whether the device runs at all"""
    FULL = 12                                                 # every so many looks also devices that cannot be seen that way, like Bluetooth

    def __init__(self):
        self._turn, self._had = -1, False

    def look(self) -> set[tuple[str, str]]:
        if WIN:
            return windows()
        self._turn += 1
        out = open_cameras() if camera_awake() else set()
        if (microphone_runs() or self._turn % self.FULL == 0 or out or self._had) and shutil.which("pw-dump"):
            found = parse_pipewire(run("pw-dump", "-N", timeout=5) or run("pw-dump", timeout=5))
            self._had, out = bool(found), out | found
        return out


def windows() -> set[tuple[str, str]]:
    """Windows keeps the time each program began and ended; no end means it goes on."""
    import winreg
    out = set()

    def keys(k):
        for i in range(winreg.QueryInfoKey(k)[0]):
            yield winreg.EnumKey(k, i)
    for kind, word in (("webcam", "camera"), ("microphone", "mic")):
        base = rf"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{kind}"
        for path in (base, base + r"\NonPackaged"):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as k:
                    for name in keys(k):
                        try:
                            with winreg.OpenKey(k, name) as sub:
                                if winreg.QueryValueEx(sub, "LastUsedTimeStart")[0] and winreg.QueryValueEx(sub, "LastUsedTimeStop")[0] == 0:
                                    out.add((word, re.split(r"[#\\]", name)[-1].split("_")[0][:60]))
                        except OSError:
                            continue
            except OSError:
                continue
    return out


def consents() -> list[tuple[str, str, float, float]]:
    """Windows also writes down the last use of location, contacts and the screen: [(kind, program, start, end)]; end 0 means it goes on"""
    if not WIN:
        return []
    import winreg
    out = []
    for folder, kind in (("location", "location"), ("contacts", "contacts"), ("graphicsCaptureProgrammatic", "screen"), ("graphicsCaptureWithoutBorder", "screen")):
        base = rf"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{folder}"
        for path in (base, base + r"\NonPackaged"):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as k:
                    for i in range(winreg.QueryInfoKey(k)[0]):
                        name = winreg.EnumKey(k, i)
                        try:
                            with winreg.OpenKey(k, name) as sub:
                                start, stop = (winreg.QueryValueEx(sub, f"LastUsedTime{x}")[0] / 1e7 - 11_644_473_600 for x in ("Start", "Stop"))
                        except (OSError, TypeError):
                            continue
                        if start > 0:
                            out.append((kind, re.split(r"[#\\]", name)[-1].split("_")[0][:60], start, max(0.0, stop)))
            except OSError:
                continue
    return out
