"""The floating panel."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from collections import deque
from datetime import datetime
from pathlib import Path

if sys.platform.startswith("linux") and os.environ.get("DISPLAY"):
    # Native Wayland windows may not stay on top or remember their position,
    # so prefer XWayland and fall back to Wayland if xcb cannot start.
    os.environ.setdefault("QT_QPA_PLATFORM", "xcb;wayland")

from PySide6.QtCore import (QDir, QLocale, QLockFile, QObject, QPoint, QPointF, QRect, QRectF,
                            QSettings, QStandardPaths, Qt, QTimer, Signal)
from PySide6.QtGui import (QAction, QColor, QFont, QFontMetrics, QGuiApplication, QIcon,
                           QLinearGradient, QPainter, QPainterPath, QPen, QPixmap)
from PySide6.QtWidgets import (QApplication, QDialog, QDialogButtonBox, QHeaderView, QMenu,
                               QSystemTrayIcon, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from . import net, probe, store

HERE = Path(__file__).resolve().parent
W, H, PAD = 284, 142, 12
MORE = 64              # extra height when the details are open
SAMPLE_MS = 500        # traffic reading
FRAME_MS = 50          # wave animation
POINTS = 60            # 30 seconds of history
IP_EVERY = 60          # seconds between public IP checks
RETRY_EVERY = 10       # same, while offline
LOCAL_EVERY = 3        # adapter change check (VPN on/off, other Wi-Fi)
DNS_EVERY = 15
LEAK_EVERY = 600       # DNS leak check; also after every IP change
PING_EVERY = 2
APP_EVERY = 4          # busiest app, only while the details are open
WIFI_EVERY = 60
SAVE_EVERY_MS = 60_000

BG, EDGE = QColor(16, 20, 28, 238), QColor(255, 255, 255, 28)
TEXT, DIM = QColor("#eef2f7"), QColor("#8b97a8")
DOWN, UP, WARN = QColor("#38bdf8"), QColor("#fb923c"), QColor("#f87171")
GOOD, MAYBE = QColor("#4ade80"), QColor("#facc15")

TR = QLocale.system().language() == QLocale.Language.Turkish
T = {
    "wait": "alınıyor…" if TR else "loading…",
    "offline": "çevrimdışı" if TR else "offline",
    "noloc": "konum yok" if TR else "no location",
    "os": "OS",
    "copied": "kopyalandı" if TR else "copied",
    "copy": "IP'yi kopyala" if TR else "Copy IP",
    "copyall": "Tüm bilgileri kopyala" if TR else "Copy all details",
    "refresh": "Şimdi yenile" if TR else "Refresh now",
    "hide": "IP'yi gizle" if TR else "Hide IP",
    "top": "Her zaman üstte" if TR else "Always on top",
    "auto": "Açılışta başlat" if TR else "Start at login",
    "more": "Ayrıntıları göster" if TR else "Show details",
    "leaktest": "DNS testini çalıştır" if TR else "Run DNS test",
    "notify": "VPN düşünce bildir" if TR else "Notify when VPN drops",
    "history": "IP geçmişi…" if TR else "IP history…",
    "keep": "IP geçmişini kaydet" if TR else "Keep IP history",
    "clear": "Geçmişi sil" if TR else "Clear history",
    "vpn_down": "VPN bağlantısı düştü" if TR else "VPN connection dropped",
    "vpn_down_text": ("Trafiğin artık VPN dışından gidiyor." if TR
                      else "Your traffic is no longer going through the VPN."),
    "noping": "ping yok" if TR else "no ping",
    "test": "Test", "app": "App", "data": "Veri" if TR else "Data", "lan": "LAN",
    "testing": "deneniyor…" if TR else "testing…",
    "ok": "sızıntı yok" if TR else "no leak",
    "leak": "SIZINTI" if TR else "LEAK",
    "check": "kontrol et" if TR else "check",
    "conns": "bağlantı" if TR else "connections",
    "udp": "UDP/QUIC veya başka" if TR else "UDP/QUIC or other",
    "today": "bugün" if TR else "today",
    "month": "bu ay" if TR else "month",
    "cols": (["Zaman", "IP", "Konum", "ISP", "VPN"] if TR
             else ["Time", "IP", "Location", "ISP", "VPN"]),
    "quit": "Çıkış" if TR else "Quit",
}


# --------------------------------------------------------------- background

class Watcher(QObject):
    """Does everything slow on its own thread and reports with signals."""
    ip = Signal(object, object)     # address or None, Geo or None
    dns = Signal(list)
    adapter = Signal(object, object, object)    # name, VPN on?, LAN address
    wifi = Signal(str)
    resolver = Signal(object)                   # Geo of the real DNS resolver

    def __init__(self):
        super().__init__()
        self._wake, self._stop = threading.Event(), False
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._thread.start()

    def refresh(self):
        self._wake.set()

    def stop(self):
        self._stop = True
        self._wake.set()

    def _run(self):
        geo = net.GeoLookup()
        seen, last_addr, servers = object(), None, []
        next_ip = next_dns = next_leak = next_wifi = 0.0
        while not self._stop:
            now = time.monotonic()
            local = net.local_ip()
            nic = net.active_nic(local)
            if (local, nic) != seen or self._wake.is_set():
                seen, next_ip, next_dns, next_leak, next_wifi = (local, nic), 0.0, 0.0, 0.0, 0.0
                self._wake.clear()
                vpn = probe.is_vpn(nic, local)
                self.adapter.emit(nic, vpn, probe.lan_ip(local, vpn))
            if now >= next_dns:
                servers = net.dns_servers(local)
                self.dns.emit(servers)
                next_dns = now + DNS_EVERY
            if now >= next_ip:
                addr = net.public_ip() if local else None
                if self._stop:
                    return
                self.ip.emit(addr, geo(addr) if addr else None)
                next_ip = time.monotonic() + (IP_EVERY if addr else RETRY_EVERY)
                if addr != last_addr:
                    last_addr, next_leak = addr, 0.0
            if now >= next_leak and last_addr:
                found = probe.real_resolver(servers)
                self.resolver.emit(geo(found) if found else None)
                next_leak = time.monotonic() + LEAK_EVERY
            if now >= next_wifi:
                self.wifi.emit(probe.wifi_name())
                next_wifi = now + WIFI_EVERY
            self._wake.wait(LOCAL_EVERY)


class Meter(QObject):
    """Ping and busiest app, on a second thread so slow lookups never delay them."""
    ping = Signal(object, int)
    app = Signal(object)

    def __init__(self):
        super().__init__()
        self.online, self.want_app, self.restart = False, False, False
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _run(self):
        stats, top, next_app = probe.PingStats(), probe.TopApp(), 0.0
        while not self._stop.wait(PING_EVERY):
            if self.restart:
                self.restart, stats = False, probe.PingStats()
            if self.online:
                stats.add(probe.ping())
                if self.restart:     # the network changed during this ping
                    continue
                self.ping.emit(*stats.summary())
            if not self.want_app:
                top.reset()
                next_app = 0.0
            elif time.monotonic() >= next_app:
                self.app.emit(top.sample())
                next_app = time.monotonic() + APP_EVERY - 0.5


# ---------------------------------------------------------------- autostart

def launch_command() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable]
    exe = shutil.which("ipwave", path=str(Path(sys.executable).parent))
    return [exe] if exe else [sys.executable, str(HERE.parent / "run.py")]


class Autostart:
    KEY = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run"
    supported = sys.platform == "win32" or sys.platform.startswith("linux")

    @staticmethod
    def _file() -> Path:
        cfg = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
        return Path(cfg) / "autostart" / "ipwave.desktop"

    @classmethod
    def enabled(cls) -> bool:
        if sys.platform == "win32":
            return QSettings(cls.KEY, QSettings.Format.NativeFormat).contains("IPWave")
        return cls._file().exists()

    @classmethod
    def set(cls, on: bool):
        cmd = " ".join(f'"{c}"' for c in launch_command())
        if sys.platform == "win32":
            reg = QSettings(cls.KEY, QSettings.Format.NativeFormat)
            reg.setValue("IPWave", cmd) if on else reg.remove("IPWave")
        elif on:
            cls._file().parent.mkdir(parents=True, exist_ok=True)
            cls._file().write_text("[Desktop Entry]\nType=Application\nName=IPWave\n"
                                   f"Exec={cmd}\nIcon=ipwave\nTerminal=false\n", encoding="utf-8")
        else:
            cls._file().unlink(missing_ok=True)


# -------------------------------------------------------------------- panel

def ui_font(px: float, bold=False, mono=False) -> QFont:
    f = QFont()
    if mono:
        f.setFamilies(["JetBrains Mono", "Cascadia Mono", "Adwaita Mono", "Source Code Pro",
                       "Consolas", "DejaVu Sans Mono", "monospace"])
        f.setStyleHint(QFont.StyleHint.Monospace)
    f.setPixelSize(round(px))
    f.setWeight(QFont.Weight.DemiBold if bold else QFont.Weight.Normal)
    return f


class Panel(QWidget):
    def __init__(self, settings: QSettings, folder: Path, watcher: Watcher | None = None,
                 meter: Meter | None = None):
        super().__init__()
        self.cfg, self.watcher, self.meter = settings, watcher, meter
        self.history, self.usage = store.History(folder), store.Usage(folder)
        self.guard = probe.VpnGuard()
        self.vpn, self.lan, self.wifi = None, None, ""
        self.ping: tuple[float | None, int] | None = None
        self.resolver, self.tested = None, False
        self.top_app = None
        self.tray = None
        self._history_window = None
        self.addr, self.geo, self.loaded = None, None, False
        self.dns: list[str] = []
        self.nic = None
        self.os_text = net.os_label()
        self.hidden = self.cfg.value("hide_ip", False, bool)
        self.on_top = self.cfg.value("on_top", True, bool)
        self.open = self.cfg.value("details", False, bool)
        self.notify = self.cfg.value("notify_vpn", True, bool)
        self.keep = self.cfg.value("keep_history", True, bool)
        self.traffic = net.Traffic()
        self.down = deque([0.0] * (POINTS + 2), maxlen=POINTS + 2)
        self.up = deque([0.0] * (POINTS + 2), maxlen=POINTS + 2)
        self.peak = 20_000.0
        self.sampled = time.monotonic()
        self.flash_until = 0.0
        self._press: QPoint | None = None
        self._flag_code, self._flag = "", QPixmap()

        self.setFixedSize(W, H + (MORE if self.open else 0))
        self.setWindowTitle("IPWave")
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setMouseTracking(True)
        self._flags()
        self._restore_position()

        self._saver = QTimer(self, singleShot=True, interval=400)
        self._saver.timeout.connect(lambda: self.cfg.setValue("pos", self.pos()))
        self._sampler = QTimer(self, interval=SAMPLE_MS)
        self._sampler.timeout.connect(self.take_sample)
        self._sampler.start()
        self._frames = QTimer(self, interval=FRAME_MS)
        self._frames.timeout.connect(self._frame)
        self._frames.start()

        self._usage_saver = QTimer(self, interval=SAVE_EVERY_MS)
        self._usage_saver.timeout.connect(self.usage.save)
        self._usage_saver.start()

        if meter:
            meter.want_app = self.open
            meter.ping.connect(self.set_ping)
            meter.app.connect(self.set_app)
        if watcher:
            watcher.wifi.connect(self.set_wifi)
            watcher.resolver.connect(self.set_resolver)
            watcher.ip.connect(self.set_ip)
            watcher.dns.connect(self.set_dns)
            watcher.adapter.connect(self.set_nic)

    # -- window

    def _flags(self):
        f = Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint
        if self.on_top:
            f |= Qt.WindowType.WindowStaysOnTopHint
        self.setWindowFlags(f)

    def _restore_position(self):
        pos = self.cfg.value("pos")
        if isinstance(pos, QPoint):
            r = QRect(pos, self.size())
            for s in QGuiApplication.screens():
                seen = s.availableGeometry().intersected(r)
                if seen.width() > 60 and seen.height() > 40:
                    self.move(pos)
                    return
        a = QGuiApplication.primaryScreen().availableGeometry()
        self.move(a.right() - W - 24, a.top() + 24)

    def moveEvent(self, _):
        if hasattr(self, "_saver"):
            self._saver.start()

    # -- data

    def set_ip(self, addr, geo):
        self.addr, self.geo, self.loaded = addr, geo, True
        if geo and geo.isp and self.vpn is False:
            self.cfg.setValue("home_isp", geo.isp)   # needed to recognise a leak later
        if addr and self.keep:
            self.history.record(addr, geo, self.vpn)
        self._tooltip()
        self.update()

    def set_dns(self, servers):
        self.dns = servers
        self._tooltip()
        self.update()

    def _tooltip(self):
        self.setToolTip("" if self.hidden else self.details())

    def set_nic(self, nic, vpn, lan):
        self.nic, self.vpn, self.lan = nic, vpn, lan
        self.ping, self.resolver, self.tested = None, None, False
        if self.meter:
            self.meter.online, self.meter.restart = nic is not None, True
        if self.guard.update(vpn) == "down" and self.notify:
            self.alert(T["vpn_down"], T["vpn_down_text"])
        self.update()

    def set_wifi(self, name):
        self.wifi = name
        self.update()

    def set_ping(self, ms, loss):
        self.ping = (ms, loss)
        self.update()

    def set_resolver(self, geo):
        self.resolver, self.tested = geo, True
        self.update()

    def set_app(self, app):
        self.top_app = app
        self.update()

    def alert(self, title, text):
        if self.tray:
            self.tray.showMessage(title, text, QSystemTrayIcon.MessageIcon.Warning)
        elif tool := shutil.which("notify-send"):
            subprocess.Popen([tool, "-u", "critical", "-a", "IPWave", "-i", "ipwave", title, text],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def take_sample(self):
        d, u = self.traffic.sample(self.nic)
        self.usage.add(*self.traffic.delta)
        self.add_sample(d, u)

    def add_sample(self, d, u):
        self.down.append(d)
        self.up.append(u)
        self.sampled = time.monotonic()
        self.update()

    def _frame(self):
        target = max(20_000.0, max(self.down), max(self.up))
        self.peak += (target - self.peak) * 0.15
        if any(self.down) or any(self.up):   # nothing to animate on a flat line
            self.update(self.wave_rect())

    # -- text

    def ip_text(self) -> str:
        if not self.addr:
            return "—" if not self.loaded else T["offline"]
        if self.hidden:
            return "•••.•••.•••.•••"
        return self.addr

    def place_text(self) -> str:
        if not self.loaded:
            return T["wait"]
        if not self.addr:
            return ""
        if not self.geo:
            return T["noloc"]
        return ", ".join(x for x in (self.geo.country, net.short_city(self.geo.city)) if x)

    def ping_text(self) -> str:
        if not self.nic or not self.ping:
            return ""
        ms, loss = self.ping
        if loss == 100:
            return T["noping"]
        text = "—" if ms is None else f"{ms:.0f} ms"
        return f"{text} · %{loss}" if loss and TR else f"{text} · {loss}%" if loss else text

    def verdict(self) -> str:
        if not self.resolver:
            return "none"
        return probe.leak_verdict(self.vpn, self.resolver.isp, self.geo.isp if self.geo else "",
                                  self.cfg.value("home_isp", "", str))

    def leak_text(self) -> str:
        if not self.resolver:
            return "—" if self.tested or not self.nic else T["testing"]
        who = self.resolver.isp + (f" ({self.resolver.country})" if self.resolver.country else "")
        v = self.verdict()
        return who if v == "info" else f"{T[v]} · {who}"

    def app_text(self) -> str:
        if not self.top_app:
            return "—"
        name, kind, value = self.top_app
        if kind == "conn":
            return f"{name} · {value} {T['conns']}"
        # ss sees TCP only. If most of the traffic is something else, say so.
        recent = [d + u for d, u in zip(list(self.down)[-8:], list(self.up)[-8:])]
        rest = sum(recent) / len(recent) - value
        if rest > max(value, 100_000):
            return f"{T['udp']} · {net.human_rate(rest)}"
        return f"{name or '?'} · {net.human_rate(value)}"

    def usage_text(self) -> str:
        day, month = self.usage.totals()
        return f"{T['today']} {net.human_size(day)} · {T['month']} {net.human_size(month)}"

    def lan_text(self) -> str:
        ip = "•••" if self.hidden and self.lan else self.lan
        return " · ".join(x for x in (ip, self.wifi) if x) or "—"

    def details(self) -> str:
        return "\n".join([f"IP: {self.addr or T['offline']}",
                          f"Location: {self.place_text() or '-'}",
                          f"ISP: {self.geo.isp if self.geo else '-'}",
                          f"DNS: {', '.join(self.dns) or '-'}", f"DNS test: {self.leak_text()}",
                          f"VPN: {'-' if self.vpn is None else 'on' if self.vpn else 'off'}",
                          f"Ping: {self.ping_text() or '-'}", f"LAN: {self.lan_text()}",
                          f"OS: {self.os_text}"])

    def flag(self) -> QPixmap:
        code = (self.geo.country if self.geo and self.addr else "").lower()
        if code != self._flag_code:
            self._flag_code = code
            self._flag = QPixmap()
            try:
                with zipfile.ZipFile(HERE / "flags.zip") as z:
                    self._flag.loadFromData(z.read(f"{code}.png"))
            except (KeyError, OSError):
                pass
        return self._flag

    # -- drawing

    def wave_rect(self) -> QRect:
        return QRect(1, self.height() - 44, W - 2, 43)

    def ip_rect(self) -> QRect:
        return QRect(PAD, 9, 146, 22)

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        shape = QPainterPath()
        shape.addRoundedRect(QRectF(0.5, 0.5, W - 1, self.height() - 1), 12, 12)
        p.fillPath(shape, BG)
        p.save()
        p.setClipPath(shape)
        self._wave(p, self.down, DOWN, -1)
        self._wave(p, self.up, UP, 1)
        p.restore()
        p.setPen(QPen(EDGE, 1))
        p.drawPath(shape)
        self._header(p)
        self._rows(p)

    def _header(self, p):
        r = self.ip_rect()
        text, px = self.ip_text(), 16
        while px > 9 and QFontMetrics(ui_font(px, True, True)).horizontalAdvance(text) > r.width():
            px -= 1
        font = ui_font(px, True, True)
        text = QFontMetrics(font).elidedText(text, Qt.TextElideMode.ElideMiddle, r.width())
        p.setFont(font)
        p.setPen(TEXT if self.addr or not self.loaded else WARN)
        p.drawText(r, Qt.AlignmentFlag.AlignVCenter, text)

        copied = time.monotonic() < self.flash_until
        place = T["copied"] if copied else self.place_text()
        flag = QPixmap() if copied else self.flag()
        font = ui_font(11)
        fm = QFontMetrics(font)
        room = W - PAD - r.right() - 8 - (0 if flag.isNull() else 25)
        place = fm.elidedText(place, Qt.TextElideMode.ElideRight, room)
        w = fm.horizontalAdvance(place)
        p.setFont(font)
        p.setPen(DOWN if copied else TEXT)
        p.drawText(QRect(W - PAD - w - 1, r.y(), w + 2, r.height()), Qt.AlignmentFlag.AlignVCenter, place)
        if not flag.isNull():
            box = QRectF(W - PAD - w - 26, r.center().y() - 6, 20, 15)
            clip = QPainterPath()
            clip.addRoundedRect(box, 2.5, 2.5)
            p.save()
            p.setClipPath(clip)
            p.drawPixmap(box, flag, QRectF(flag.rect()))
            p.restore()

    def _rows(self, p):
        v = self.verdict()
        tint = {"leak": WARN, "check": MAYBE, "ok": GOOD}.get(v, TEXT)
        rows = [("ISP", (self.geo.isp if self.geo else "") or "—", TEXT, 54),
                ("DNS", net.dns_label(self.dns) or "—", WARN if v == "leak" else TEXT, 0),
                (T["os"], self.os_text, TEXT, 18)]
        if self.open:
            rows += [(T["test"], self.leak_text(), tint, 0), (T["app"], self.app_text(), TEXT, 0),
                     (T["data"], self.usage_text(), TEXT, 0), (T["lan"], self.lan_text(), TEXT, 0)]
        font = ui_font(11)
        fm = QFontMetrics(font)
        p.setFont(font)
        for i, (k, text, color, reserve) in enumerate(rows):
            y = 36 + i * 16
            p.setPen(DIM)
            p.drawText(QRect(PAD, y, 30, 16), Qt.AlignmentFlag.AlignVCenter, k)
            p.setPen(color)
            room = W - 2 * PAD - 32 - reserve
            p.drawText(QRect(PAD + 32, y, room, 16), Qt.AlignmentFlag.AlignVCenter,
                       fm.elidedText(text, Qt.TextElideMode.ElideRight, room))
        right = Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight
        if self.vpn is not None:
            color = GOOD if self.vpn else WARN
            r = QRect(W - PAD - 50, 36, 50, 16)
            p.setPen(color)
            p.drawText(r, right, "VPN")
            x = r.right() - fm.horizontalAdvance("VPN") - 9
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(color)
            p.drawEllipse(QRectF(x, r.center().y() - 2.5, 6, 6))
            p.setBrush(Qt.BrushStyle.NoBrush)
        c = self.arrow_rect().center()
        dy = -2 if self.open else 2
        p.setPen(QPen(DIM, 1.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawPolyline([QPointF(c.x() - 4, c.y() - dy), QPointF(c.x(), c.y() + dy),
                        QPointF(c.x() + 4, c.y() - dy)])

        font = ui_font(11, True)
        p.setFont(font)
        r = QRect(PAD, self.height() - 56, W - 2 * PAD, 14)
        p.setPen(DOWN)
        p.drawText(r, Qt.AlignmentFlag.AlignVCenter, f"↓ {net.human_rate(self.down[-1])}")
        p.setPen(UP)
        p.drawText(r, right, f"↑ {net.human_rate(self.up[-1])}")
        p.setFont(ui_font(11))
        p.setPen(WARN if self.ping and self.ping[1] >= 5 else DIM)
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, self.ping_text())

    def arrow_rect(self) -> QRect:
        return QRect(W - PAD - 16, 68, 20, 16)

    def _wave(self, p, data, color, direction):
        """Incoming grows up from the middle line, outgoing grows down."""
        box = QRectF(self.wave_rect())
        mid, amp = box.center().y(), box.height() / 2 - 3
        step = box.width() / (POINTS - 1)
        phase = min(1.0, (time.monotonic() - self.sampled) * 1000 / SAMPLE_MS)
        # Square root keeps small traffic visible beside a big download.
        pts = [QPointF(box.left() + (i - phase) * step,
                       mid + direction * (1 + amp * min(1.0, (v / self.peak) ** 0.5)))
               for i, v in enumerate(data)]
        line = QPainterPath(pts[0])
        for a, b in zip(pts[1:], pts[2:]):   # curve through the midpoints
            line.quadTo(a, (a + b) / 2)
        line.lineTo(pts[-1])
        area = QPainterPath(line)
        area.lineTo(pts[-1].x(), mid)
        area.lineTo(pts[0].x(), mid)
        area.closeSubpath()
        g = QLinearGradient(0, mid, 0, mid + direction * amp)
        near, far = QColor(color), QColor(color)
        near.setAlpha(30)
        far.setAlpha(150)
        g.setColorAt(0, near)
        g.setColorAt(1, far)
        p.fillPath(area, g)
        p.setPen(QPen(color, 1.4))
        p.drawPath(line)

    # -- mouse

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._press = e.position().toPoint()

    def mouseMoveEvent(self, e):
        pos = e.position().toPoint()
        over = self.arrow_rect().contains(pos) or (self.ip_rect().contains(pos) and self.addr)
        self.setCursor(Qt.CursorShape.PointingHandCursor if over else Qt.CursorShape.ArrowCursor)
        if self._press is not None and (pos - self._press).manhattanLength() > 4:
            start, self._press = self._press, None
            handle = self.windowHandle()
            if not (handle and handle.startSystemMove()):
                self.move(e.globalPosition().toPoint() - start)
                self._press = start

    def mouseReleaseEvent(self, e):
        if self._press is not None and self.ip_rect().contains(self._press):
            self.copy(self.addr)
        elif self._press is not None and self.arrow_rect().contains(self._press):
            self.toggle_details(not self.open)
        self._press = None

    def copy(self, text):
        if text:
            QGuiApplication.clipboard().setText(text)
            self.flash_until = time.monotonic() + 1.2
            self.update()

    # -- menu

    def contextMenuEvent(self, e):
        self.build_menu(QMenu(self)).exec(e.globalPos())

    def build_menu(self, m: QMenu) -> QMenu:
        m.clear()

        def add(text, slot, checked=None, enabled=True):
            a = QAction(text, m)
            a.setEnabled(enabled)
            if checked is not None:
                a.setCheckable(True)
                a.setChecked(checked)
            a.triggered.connect(slot)
            m.addAction(a)

        add(T["copy"], lambda: self.copy(self.addr), enabled=bool(self.addr))
        add(T["copyall"], lambda: self.copy(self.details()))
        add(T["refresh"], self.refresh)
        add(T["leaktest"], self.run_leak_test)
        add(T["history"], self.show_history)
        m.addSeparator()
        add(T["more"], self.toggle_details, self.open)
        add(T["hide"], self.toggle_hidden, self.hidden)
        add(T["top"], self.toggle_top, self.on_top)
        add(T["notify"], self.toggle_notify, self.notify)
        add(T["keep"], self.toggle_keep, self.keep)
        if Autostart.supported:
            add(T["auto"], lambda on: Autostart.set(on), Autostart.enabled())
        m.addSeparator()
        add(T["quit"], QApplication.quit)
        return m

    def refresh(self):
        if self.watcher:
            self.watcher.refresh()

    def run_leak_test(self):
        self.toggle_details(True)
        self.refresh()

    def toggle_details(self, on):
        if on == self.open:
            return
        self.open = on
        self.cfg.setValue("details", on)
        if self.meter:
            self.meter.want_app = on
        self.top_app = None
        self.setFixedSize(W, H + (MORE if on else 0))
        screen = self.screen().availableGeometry()
        if self.y() + self.height() > screen.bottom():   # opened at the bottom edge
            self.move(self.x(), max(screen.top(), screen.bottom() - self.height()))
        self.update()

    def toggle_notify(self, on):
        self.notify = on
        self.cfg.setValue("notify_vpn", on)

    def toggle_keep(self, on):
        self.keep = on
        self.cfg.setValue("keep_history", on)

    def show_history(self):
        self._history_window = HistoryWindow(self.history)
        self._history_window.show()

    def toggle_hidden(self, on):
        self.hidden = on
        self.cfg.setValue("hide_ip", on)
        self._tooltip()
        self.update()

    def toggle_top(self, on):
        self.on_top = on
        self.cfg.setValue("on_top", on)
        pos = self.pos()
        self._flags()
        self.move(pos)
        self.show()


class HistoryWindow(QDialog):
    def __init__(self, history: store.History):
        super().__init__()
        self.history = history
        self.setWindowTitle("IPWave — " + T["history"].rstrip("…"))
        self.resize(680, 380)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(T["cols"])
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().hide()
        head = self.table.horizontalHeader()
        head.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        head.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        clear = buttons.addButton(T["clear"], QDialogButtonBox.ButtonRole.DestructiveRole)
        clear.clicked.connect(self.clear)
        buttons.rejected.connect(self.close)
        box = QVBoxLayout(self)
        box.addWidget(self.table)
        box.addWidget(buttons)
        self.fill()

    def fill(self):
        self.table.setRowCount(0)
        for e in reversed(self.history.data):
            when = datetime.fromisoformat(e["time"]).strftime("%d.%m.%Y %H:%M")
            place = ", ".join(x for x in (e.get("country"), e.get("city")) if x)
            row = self.table.rowCount()
            self.table.insertRow(row)
            for col, text in enumerate([when, e["ip"], place, e.get("isp", ""), "✓" if e.get("vpn") else ""]):
                self.table.setItem(row, col, QTableWidgetItem(text))

    def clear(self):
        self.history.clear()
        self.fill()


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("IPWave")
    app.setDesktopFileName("ipwave")
    app.setWindowIcon(QIcon(str(HERE / "icon.png")))
    app.setQuitOnLastWindowClosed(False)
    lock = QLockFile(QDir.temp().filePath(f"ipwave-{os.environ.get('USER') or os.environ.get('USERNAME')}.lock"))
    if not lock.tryLock(100):
        print("IPWave is already running.", file=sys.stderr)
        return 0
    cfg = QSettings(QSettings.Format.IniFormat, QSettings.Scope.UserScope, "ipwave", "ipwave")
    folder = Path(QStandardPaths.writableLocation(
        QStandardPaths.StandardLocation.GenericDataLocation)) / "ipwave-data"
    watcher, meter = Watcher(), Meter()
    panel = Panel(cfg, folder, watcher, meter)
    panel.show()
    if sys.platform == "win32" and QSystemTrayIcon.isSystemTrayAvailable():
        tray_menu = QMenu()          # Windows shows notifications through a tray icon
        tray_menu.aboutToShow.connect(lambda: panel.build_menu(tray_menu))
        panel.build_menu(tray_menu)
        panel.tray = QSystemTrayIcon(app.windowIcon(), app)
        panel.tray.setToolTip("IPWave")
        panel.tray.setContextMenu(tray_menu)
        panel.tray.show()
    watcher.start()
    meter.start()
    app.aboutToQuit.connect(watcher.stop)
    app.aboutToQuit.connect(meter.stop)
    app.aboutToQuit.connect(panel.usage.save)
    if "--smoke-test" in sys.argv:   # used by CI: start, run briefly, exit
        QTimer.singleShot(8000, lambda: (print(panel.details()), app.quit()))
    code = app.exec()
    cfg.sync()
    return code


if __name__ == "__main__":
    sys.exit(main())
