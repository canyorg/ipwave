"""Which program uses the camera or the microphone right now? Only that, never what they see or hear. No Qt."""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

from .probe import WIN, run

# sound services themselves, and programs that only draw the level
NOT_MEANT = {"pipewire", "pipewire-pulse", "wireplumber", "pulseaudio", "pavucontrol", "plasmashell", "gnome-shell", "gnome-control-center", "cava", "easyeffects"}


def parse_pipewire(text: str) -> set[tuple[str, str]]:
    """{("camera" or "mic", program)} from pw-dump"""
    out = set()
    try:
        nodes = json.loads(text)
    except (ValueError, RecursionError):
        return out
    for n in nodes if isinstance(nodes, list) else []:
        info = n.get("info") if isinstance(n, dict) else None
        props = info.get("props") if isinstance(info, dict) else None
        if not isinstance(props, dict) or info.get("state") != "running":
            continue
        name = str(props.get("application.process.binary") or props.get("application.name") or props.get("node.name") or "?")[:60]
        kind = props.get("media.class")
        # what comes out of the speakers, or only its level, is not the microphone
        other = any(str(props.get(k)).lower() in ("true", "1") for k in ("stream.monitor", "stream.capture.sink", "resample.peaks"))
        if name.lower() in NOT_MEANT:
            continue
        if kind == "Stream/Input/Audio" and not other:
            out.add(("mic", name))
        elif kind == "Stream/Input/Video" and props.get("media.role") == "Camera":
            out.add(("camera", name))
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
                name = os.path.basename(os.readlink(p / "exe").removesuffix(" (deleted)")) or (p / "comm").read_text().strip()
                if name.lower() not in NOT_MEANT:
                    out.add(("camera", name[:60]))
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
