"""Which USB devices are plugged in? No Qt."""
from __future__ import annotations

import re
from pathlib import Path

from .probe import WIN, clean

# what an interface is for, from the numbers that every USB device must tell
KINDS = {"01": "audio", "03": "input", "08": "storage", "0e": "camera", "07": "printer", "0b": "card"}


def devices(root: Path = Path("/")) -> dict[str, dict]:
    """{"046d:c52b:serial": {"name", "id", "serial", "kinds"}}; hubs are left out"""
    if WIN:
        return windows()
    out = {}
    try:
        folders = sorted((root / "sys/bus/usb/devices").iterdir())
    except OSError:
        return out
    for d in folders:
        if ":" in d.name or d.name.startswith("usb"):
            continue

        def text(name, d=d):
            try:
                return clean((d / name).read_text(errors="replace"), 80)
            except OSError:
                return ""
        vendor, product = text("idVendor"), text("idProduct")
        if not vendor or text("bDeviceClass") == "09":
            continue
        kinds = set()
        for i in d.glob(d.name + ":*"):
            def number(name, i=i):
                try:
                    return (i / name).read_text().strip().lower()
                except OSError:
                    return ""
            c, sub, protocol = number("bInterfaceClass"), number("bInterfaceSubClass"), number("bInterfaceProtocol")
            kinds.add("keyboard" if (c, protocol) == ("03", "01") else "bluetooth" if (c, sub, protocol) == ("e0", "01", "01") else
                      "network" if (c == "02" and sub in ("06", "0d", "0e")) or (c, sub) == ("e0", "01") or (c, sub, protocol) == ("ef", "04", "01")
                      else KINDS.get(c, ""))
        kinds.discard("")
        name = " ".join(x for x in (text("manufacturer"), text("product")) if x) or f"{vendor}:{product}"
        serial = text("serial")
        out[f"{vendor}:{product}:{serial}"] = {"name": name, "id": f"{vendor}:{product}", "serial": serial, "kinds": sorted(kinds)}
    return out


def parse_windows(found: list[tuple[str, str, str]]) -> dict[str, dict]:
    """found: (instance id, name, class) of everything that is present"""
    out, more = {}, {}
    for where, name, kind in found:
        m = re.match(r"(USB|HID|USBSTOR)\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})(&MI_\w+|&REV_\w+|&COL\w+)*\\(.*)", where, re.I)
        if not m:
            continue
        ident = f"{m[2]}:{m[3]}".lower()
        word = {"keyboard": "keyboard", "mouse": "input", "camera": "camera", "image": "camera", "media": "audio", "bluetooth": "bluetooth",
                "net": "network", "diskdrive": "storage", "smartcardreader": "card", "printer": "printer"}.get(kind.lower(), "")
        if kind.lower() == "usb" and re.search("storage|speicher|depolama|запомина", name, re.I):
            word = "storage"
        if word:
            more.setdefault(ident, set()).add(word)
        if m[1].upper() == "USB" and "&MI_" not in where.upper() and not re.search(r"\bhub\b", name, re.I):
            serial = "" if "&" in m[5] else m[5]             # Windows made the others up; they change with the socket
            out[f"{ident}:{serial}"] = {"name": clean(name, 80) or ident, "id": ident, "serial": serial, "kinds": []}
    for e in out.values():
        e["kinds"] = sorted(more.get(e["id"], ()))
    return out


def windows() -> dict[str, dict]:
    import ctypes
    from ctypes import wintypes

    class Guid(ctypes.Structure):
        _fields_ = [("a", wintypes.DWORD), ("b", wintypes.WORD), ("c", wintypes.WORD), ("d", ctypes.c_ubyte * 8)]

    class Info(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("guid", Guid), ("inst", wintypes.DWORD), ("reserved", ctypes.c_void_p)]
    api = ctypes.WinDLL("setupapi", use_last_error=True)
    api.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    api.SetupDiGetClassDevsW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.HWND, wintypes.DWORD]
    api.SetupDiEnumDeviceInfo.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Info)]
    api.SetupDiGetDeviceInstanceIdW.argtypes = [ctypes.c_void_p, ctypes.POINTER(Info), wintypes.LPWSTR, wintypes.DWORD, ctypes.c_void_p]
    api.SetupDiGetDeviceRegistryPropertyW.argtypes = [ctypes.c_void_p, ctypes.POINTER(Info), wintypes.DWORD, ctypes.c_void_p,
                                                      ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
    api.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
    handle = api.SetupDiGetClassDevsW(None, None, None, 0x6)           # present, all classes
    if handle in (None, ctypes.c_void_p(-1).value):
        return {}
    found, i = [], 0
    try:
        while True:
            info = Info(size=ctypes.sizeof(Info))
            if not api.SetupDiEnumDeviceInfo(handle, i, ctypes.byref(info)):
                break
            i += 1
            where = ctypes.create_unicode_buffer(400)
            if not api.SetupDiGetDeviceInstanceIdW(handle, ctypes.byref(info), where, 400, None) or not where.value.upper().startswith(("USB\\", "HID\\")):
                continue

            def text(number, info=info):
                buffer = ctypes.create_unicode_buffer(300)
                ok = api.SetupDiGetDeviceRegistryPropertyW(handle, ctypes.byref(info), number, None, buffer, ctypes.sizeof(buffer) - 2, None)
                return buffer.value if ok else ""
            found.append((where.value, text(12) or text(0), text(7)))       # friendly name or description, class
    finally:
        api.SetupDiDestroyDeviceInfoList(handle)
    return parse_windows(found)
