"""Settings of this computer that can slow the internet down: what is set now, and what would help? No Qt.

None of them makes the line faster than the contract. They only take away what holds it back. The ones
that need root on Linux are carried out by block.py, everything else here, with the rights of the user.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median

from . import block, cpulimit, probe
from .probe import LINUX, NO_WINDOW, WIN, run

ON, OFF, FINE, CANNOT = "on", "off", "fine", "cannot"      # ours and on; could be on; good without us; not possible here
ORDER = ("wifi", "band", "nord", "energy", "window", "buffers", "bbr", "mtu")
ROOT = block.TUNING if LINUX else ()
TRIALS = ("bbr", "mtu")                                    # help only in some places, so nobody is told to take them
WIFI_PLAN = ("SCHEME_CURRENT", "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1", "12bbebe6-58d6-4636-95bb-3217ef867c1a")
WINDOW_WORDS = ("Normal", "Restricted", "HighlyRestricted", "Disabled", "Experimental")
PROFILES = (("org.freedesktop.UPower.PowerProfiles", "/org/freedesktop/UPower/PowerProfiles"), ("net.hadess.PowerProfiles", "/net/hadess/PowerProfiles"))
NEAR = 40                                                  # percent; a weaker 5 GHz signal would be no gain
UUID = re.compile(r"[0-9a-fA-F-]{36}")


@dataclass
class Item:
    key: str
    state: str
    advised: bool = False
    note: str = ""                       # key of a text that says why, if there is more to say


@dataclass
class Look:
    items: list[Item] = field(default_factory=list)
    link: dict = field(default_factory=dict)
    wifi_id: str = ""                    # the connection of NetworkManager in use


def do(*cmd: str, timeout=20) -> tuple[bool, str]:
    """(did it work, what it said)"""
    env = None if WIN else {**os.environ, "LC_ALL": "C"}
    try:
        p = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout, env=env, text=True, encoding="utf-8", errors="replace", **NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as e:
        return False, probe.clean(str(e))
    lines = [x for x in map(probe.clean, (p.stderr or p.stdout).splitlines()) if x]
    return p.returncode == 0, lines[-1] if lines else ""


# ------------------------------------------------------------------- Linux

def fields(line: str) -> list[str]:
    """A line of nmcli -t; a colon inside a value is written as \\:"""
    return [re.sub(r"\\(.)", r"\1", x) for x in re.findall(r"(?:^|:)((?:[^:\\]|\\.)*)", line)]


def parse_active(text: str) -> str:
    """The Wi-Fi connection in use"""
    return next((f[0] for f in map(fields, text.splitlines()) if len(f) == 2 and "wireless" in f[1] and UUID.fullmatch(f[0])), "")


def parse_scan(text: str) -> dict:
    """{"ghz": of the access point in use, "near": is the same network also there on 5 GHz?}"""
    rows = [f for f in map(fields, text[:200_000].splitlines()) if len(f) == 4]
    used = next((f for f in rows if f[0] == "yes"), None)
    if not used or not used[1]:
        return {}

    def mhz(f) -> int:
        m = re.match(r"(\d{4,5})\b", f[2])
        return int(m[1]) if m else 0
    near = any(f[1] == used[1] and 4900 <= mhz(f) < 5950 and f[3].isdigit() and int(f[3]) >= NEAR for f in rows)
    return {"ghz": 2.4 if 0 < mhz(used) < 3000 else 5 if mhz(used) < 5950 else 6, "near": near}


def parse_nord(text: str) -> str:
    """The way NordVPN connects, in its own word. Before 6.0 it was called technology."""
    m = re.search(r"^\W*(?:Technology|Protocol): *([A-Za-z_ ]{3,20}?)\s*$", text[:5000], re.M)
    return m[1].lower().replace(" ", "_") if m else ""


def energy_profile() -> str:
    for name, path in PROFILES:
        m = re.fullmatch(r's "(power-saver|balanced|performance)"', run("busctl", "--system", "get-property", name, path, name, "ActiveProfile").strip())
        if m:
            return m[1]
    return ""


def numbers(name: str) -> list[int]:
    try:
        return [int(x) for x in block.knob(name).read_text().split()]
    except (OSError, ValueError):
        return []


def words(name: str) -> list[str]:
    try:
        return block.knob(name).read_text().split()
    except OSError:
        return []


def has_bbr() -> bool:
    if "bbr" in words("ipv4/tcp_available_congestion_control"):
        return True
    folder = Path("/lib/modules") / os.uname().release / "kernel/net/ipv4"
    return any(folder.glob("tcp_bbr.ko*"))


def look_linux(before: dict) -> Look:
    kept, out = block.read_options()["net"], Look(link=probe.link_info())
    wifi, nics = out.link.get("kind") == "wifi", block.wifi_adapters()
    if nics:
        ours, saving = "wifi" in kept or block.wifi_kept(), [block.wifi_saves(n) for n in nics]
        known = [s for s in saving if s is not None]
        state = ON if ours else FINE if known and not any(known) else OFF
        out.items.append(Item("wifi", state, state == OFF and wifi))
    if wifi and shutil.which("nmcli"):
        out.wifi_id = parse_active(run("nmcli", "-t", "-f", "UUID,TYPE", "connection", "show", "--active"))
        band = run("nmcli", "-g", "802-11-wireless.band", "connection", "show", out.wifi_id).strip() if out.wifi_id else ""
        seen = parse_scan(run("nmcli", "-t", "-f", "ACTIVE,SSID,FREQ,SIGNAL", "device", "wifi", "list", "--rescan", "no"))
        if out.wifi_id:
            if band == "a":
                out.items.append(Item("band", ON if "band:" + out.wifi_id in before else FINE))
            elif band or seen.get("ghz", 2.4) != 2.4:
                out.items.append(Item("band", FINE))
            else:
                near = bool(seen.get("near"))
                out.items.append(Item("band", OFF if near else CANNOT, near, "" if near else "o_band_none"))
    if shutil.which("nordvpn"):
        now = parse_nord(run("nordvpn", "settings", timeout=8))
        if now:
            state = (ON if "nord" in before else FINE) if now == "nordlynx" else OFF
            out.items.append(Item("nord", state, now.startswith("openvpn"), "o_nord_whisper" if "whisper" in now else ""))
    profile = energy_profile()
    if profile:
        state = (ON if "energy" in before else FINE) if profile != "power-saver" else OFF
        out.items.append(Item("energy", state, state == OFF))
    if all(numbers(n) for n in block.BUFFERS):
        small = [n for n, want in block.BUFFERS.items() if numbers(n)[-1] < want]
        out.items.append(Item("buffers", ON if "buffers" in kept else OFF if small else FINE, bool(small)))
    way = words("ipv4/tcp_congestion_control")
    if way:
        out.items.append(Item("bbr", ON if "bbr" in kept else FINE if way == ["bbr"] else OFF if has_bbr() else CANNOT, note="" if way == ["bbr"] or has_bbr() else "o_bbr_none"))
    if probing := numbers("ipv4/tcp_mtu_probing"):
        out.items.append(Item("mtu", ON if "mtu" in kept else FINE if probing[0] else OFF))
    return out


def set_linux(key: str, on: bool, before: dict, wifi_id: str) -> tuple[bool, str]:
    """Carries out one of the settings that need no root, and keeps in before what was there"""
    if key == "energy":
        name, path = next(((n, p) for n, p in PROFILES if run("busctl", "--system", "get-property", n, p, n, "ActiveProfile").strip()), PROFILES[0])
        ok, said = do("busctl", "--system", "set-property", name, path, name, "ActiveProfile", "s", "balanced" if on else "power-saver")
        if ok:
            before.update(energy="power-saver") if on else before.pop("energy", None)
        return ok, said
    if key == "nord":
        now = parse_nord(run("nordvpn", "settings", timeout=8))
        want = "nordlynx" if on else before.get("nord") if re.fullmatch(r"[a-z_]{3,20}", str(before.get("nord"))) else "openvpn"
        ok, said = do("nordvpn", "set", "technology", want)
        if not ok:                                # since 6.0
            ok, said = do("nordvpn", "set", "protocol", "openvpn_udp" if want == "openvpn" else want)
        if ok:
            before.update(nord=now) if on else before.pop("nord", None)
        return ok, said
    if key == "band" and UUID.fullmatch(wifi_id):
        old = run("nmcli", "-g", "802-11-wireless.band", "connection", "show", wifi_id).strip()
        new = "a" if on else ""
        ok, said = do("nmcli", "connection", "modify", wifi_id, "802-11-wireless.band", new)
        if ok:
            ok, said = do("nmcli", "--wait", "30", "connection", "up", wifi_id, timeout=45)
            if not ok:                            # never leave somebody without internet
                do("nmcli", "connection", "modify", wifi_id, "802-11-wireless.band", old)
                do("nmcli", "--wait", "30", "connection", "up", wifi_id, timeout=45)
        if ok:
            before.update({"band:" + wifi_id: old}) if on else before.pop("band:" + wifi_id, None)
        return ok, said
    return False, key


# ----------------------------------------------------------------- Windows

def powershell(command: str, timeout=20) -> str:
    return run("WindowsPowerShell\\v1.0\\powershell", "-NoProfile", "-NonInteractive", "-Command", command, timeout=timeout).strip()


def parse_plan(text: str) -> list[int] | None:
    """[plugged in, on battery], 0 (full speed) to 3: the last two numbers, in every language"""
    found = [int(x, 16) for x in re.findall(r"\b0x([0-9a-fA-F]{8})\b", text)][-2:]
    return found if len(found) == 2 and all(0 <= x <= 3 for x in found) else None


def wifi_plan() -> list[int] | None:
    ok, text = cpulimit.powercfg("/qh", *WIFI_PLAN)
    return parse_plan(text) if ok else None


def window_word() -> str:
    word = powershell("(Get-NetTCPSetting -SettingName Internet).AutoTuningLevelLocal")
    return word if word in WINDOW_WORDS else ""


def look_windows(before: dict) -> Look:
    out = Look(link=probe.link_info())
    wifi, plan, word = out.link.get("kind") == "wifi", wifi_plan(), window_word()
    if plan:
        out.items.append(Item("wifi", (ON if "wifi" in before else FINE) if plan == [0, 0] else OFF, wifi and plan != [0, 0]))
    if word:
        out.items.append(Item("window", (ON if "window" in before else FINE) if word in ("Normal", "Experimental") else OFF, word not in ("Normal", "Experimental")))
    return out


def set_windows(key: str, on: bool, before: dict) -> tuple[bool, str]:
    if key == "wifi":
        old = before.get("wifi")
        now, want = wifi_plan(), [0, 0] if on else old if isinstance(old, list) and len(old) == 2 and all(type(x) is int and 0 <= x <= 3 for x in old) else [0, 2]
        for args in (("/setacvalueindex", *WIFI_PLAN, str(want[0])), ("/setdcvalueindex", *WIFI_PLAN, str(want[1])), ("/setactive", "SCHEME_CURRENT")):
            ok, said = cpulimit.powercfg(*args)
            if not ok:
                return False, said
        before.update(wifi=now) if on else before.pop("wifi", None)
        return True, ""
    if key == "window":
        now, old = window_word(), before.get("window")
        want = "Normal" if on else old if old in WINDOW_WORDS else "Normal"
        # Windows asks whether this may be changed; netsh is the one from the system folder
        powershell(f"Start-Process -FilePath '{probe.tool_path('netsh')}' -ArgumentList 'interface tcp set global autotuninglevel={want.lower()}' "
                   "-Verb RunAs -Wait -WindowStyle Hidden", timeout=120)
        if window_word() != want:
            return False, ""
        before.update(window=now) if on else before.pop("window", None)
        return True, ""
    return False, key


# -------------------------------------------------------------------- both

def look(before: dict) -> Look:
    found = look_windows(before) if WIN else look_linux(before) if LINUX else Look(link=probe.link_info())
    found.items.sort(key=lambda i: ORDER.index(i.key))
    return found


def change(key: str, on: bool, before: dict, wifi_id: str = "") -> tuple[bool, str]:
    return set_windows(key, on, before) if WIN else set_linux(key, on, before, wifi_id)


def hints(link: dict, vpn: bool | None) -> list[str]:
    """What no setting can do. Keys of texts, the most useful first."""
    wifi = link.get("kind") == "wifi"
    return [k for k, yes in (("t_port", link.get("kind") == "cable" and 0 < link.get("mbps", 0) <= 100), ("t_signal", wifi and link.get("weak")),
                             ("t_cable", wifi), ("t_vpn", vpn)) if yes]


# ------------------------------------------------------------ did it help?

ENOUGH, CLEAR = 2, 10                    # tests afterwards, percent


@dataclass
class Effect:
    before: dict | None = None           # {"down", "up", "n"}
    after: dict | None = None
    down: int = 0                        # change in percent
    up: int = 0
    verdict: str = ""                    # "better", "worse", "same"; "" as long as nobody can tell


def effect(entries: list[dict], since: datetime) -> Effect:
    """Speed tests from the two weeks before a change against the ones after it, made in the same way: VPN or not, Wi-Fi or cable"""
    def kind(e):
        return bool(e.get("vpn")), (e.get("link") or {}).get("kind")

    def middle(found):
        return {"down": median(e["down"] for e in found), "up": median(e["up"] for e in found), "n": len(found)} if found else None
    dated = [(datetime.fromisoformat(e["time"]), e) for e in entries]
    after = [e for t, e in dated if t > since]
    if not after:
        return Effect(before=middle([e for t, e in dated if since - timedelta(days=14) <= t <= since][-5:]))
    same = kind(after[-1])
    out = Effect(middle([e for t, e in dated if since - timedelta(days=14) <= t <= since and kind(e) == same][-5:]), middle([e for e in after if kind(e) == same]))
    if out.before and out.before["down"] > 0 and out.before["up"] > 0:
        out.down, out.up = (round(100 * (out.after[k] / out.before[k] - 1)) for k in ("down", "up"))
        if out.after["n"] >= ENOUGH:
            out.verdict = "worse" if min(out.down, out.up) <= -CLEAR else "better" if max(out.down, out.up) >= CLEAR else "same"
    return out
