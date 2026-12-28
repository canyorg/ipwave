"""The floating panel."""
from __future__ import annotations

import html
import os
import shutil
import socket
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
                            QSettings, QStandardPaths, Qt, QTimer, QUrl, Signal)
from PySide6.QtGui import (QAction, QActionGroup, QColor, QDesktopServices, QFont, QFontMetrics, QGuiApplication, QIcon,
                           QLinearGradient, QPainter, QPainterPath, QPen, QPixmap)
from PySide6.QtNetwork import QNetworkInformation
from PySide6.QtWidgets import (QApplication, QDialog, QHBoxLayout, QHeaderView, QInputDialog, QLabel, QMenu,
                               QPushButton, QSystemTrayIcon, QTableWidget, QTableWidgetItem,
                               QTabWidget, QVBoxLayout, QWidget)

from . import advice, net, probe, speed, store
from .i18n import LANGUAGES, T

HERE = Path(__file__).resolve().parent
W, H, PAD = 284, 142, 12
MORE = 80              # extra height when the details are open
SAMPLE_MS = 500        # traffic reading
FRAME_MS = 50          # wave animation
POINTS = 60            # 30 seconds of history
IP_EVERY = 60          # seconds between public IP checks
RETRY_EVERY = 10       # same, while offline
LOCAL_EVERY = 1.5      # adapter change check (VPN on/off, other Wi-Fi)
STARTUP = 15           # seconds before a new connection without answers counts as offline
DROP_MS = 8000         # a VPN that is back within this time only reconnected
DNS_EVERY = 15
LEAK_EVERY = 600       # DNS leak check; also after every IP change
PING_EVERY = 2
APP_EVERY = 4          # busiest app, only while the details are open
WIFI_EVERY = 60
SAVE_EVERY_MS = 60_000
DAILY_HOURS = 20       # automatic speed test: about once a day
SETTLE = 300           # seconds on the same network before it may start
QUIET = 60_000         # bytes/s; the test waits until nobody needs the line
RECHECK = 180          # a slow result is measured again before anyone is told

BG, EDGE = QColor(16, 20, 28, 238), QColor(255, 255, 255, 28)
TEXT, DIM = QColor("#eef2f7"), QColor("#8b97a8")
DOWN, UP, WARN = QColor("#38bdf8"), QColor("#fb923c"), QColor("#f87171")
GOOD, MAYBE = QColor("#4ade80"), QColor("#facc15")

HELP = "https://github.com/canyorg/ipwave/blob/main/README{}.md"

STYLE = """
QMenu, QDialog { background: #161b26; color: #eef2f7; }
QMenu { border: 1px solid #2b3446; padding: 5px; }
QMenu::item { padding: 5px 22px 5px 26px; border-radius: 5px; }
QMenu::item:selected { background: #27324a; }
QMenu::item:disabled { color: #5d6878; }
QMenu::separator { height: 1px; background: #2b3446; margin: 5px 8px; }
QToolTip { background: #161b26; color: #eef2f7; border: 1px solid #2b3446; }
QTabWidget::pane { border: 1px solid #2b3446; }
QTabBar::tab { background: #161b26; color: #8b97a8; padding: 7px 16px; }
QTabBar::tab:selected { color: #eef2f7; border-bottom: 2px solid #38bdf8; }
QTableWidget { background: #10141c; alternate-background-color: #141a25; color: #eef2f7;
               gridline-color: #222a39; border: none; selection-background-color: #27324a; }
QHeaderView::section { background: #161b26; color: #8b97a8; border: none; padding: 6px; }
QLabel { color: #8b97a8; }
QPushButton { background: #27324a; color: #eef2f7; border: none; border-radius: 5px; padding: 6px 14px; }
QPushButton:hover { background: #33415f; }
"""


def system_language() -> str:
    code = QLocale.system().name()[:2]
    return code if code in LANGUAGES else "en"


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
        self._wake, self._stop = threading.Event(), threading.Event()
        self._geo = net.GeoLookup()
        self._round = 0          # grows with every network change

    def start(self):
        threading.Thread(target=self._watch, daemon=True).start()

    def refresh(self):
        self._wake.set()

    def stop(self):
        self._stop.set()
        self._wake.set()

    @staticmethod
    def _look() -> tuple:
        """What identifies the current route. A VPN that reconnects often gets
        the same name and address again, but its adapter has a new number."""
        local = net.local_ip()
        nic = net.active_nic(local)
        try:
            number = socket.if_nametoindex(nic) if nic else 0
        except OSError:
            number = 0
        return local, nic, number

    def _watch(self):
        """Only looks at the adapters, so slow internet can never delay the VPN light."""
        seen = None
        while not self._stop.is_set():
            asked = self._wake.is_set()
            self._wake.clear()
            now = self._look()
            if now != seen or asked:
                seen = now
                self._round += 1
                local, nic, _ = now
                vpn = probe.is_vpn(nic, local)
                self.adapter.emit(nic, vpn, probe.lan_ip(local, vpn))
                threading.Thread(target=self._fetch, args=(self._round, now), daemon=True).start()
            self._wake.wait(LOCAL_EVERY)

    def _fetch(self, my_round: int, look: tuple):
        """Slow questions about one connection. Ends when the network changes."""
        local, start = look[0], time.monotonic()
        last_addr, servers = None, []
        next_ip = next_dns = next_leak = next_wifi = 0.0

        def valid():      # an answer that came over another route is worthless
            return self._round == my_round and not self._stop.is_set() and self._look() == look

        while self._round == my_round and not self._stop.is_set():
            now = time.monotonic()
            if now >= next_dns:
                servers = net.dns_servers(local)
                if valid():
                    self.dns.emit(servers)
                next_dns = now + DNS_EVERY
            if now >= next_ip:
                addr = net.public_ip() if local else None
                place = self._geo(addr) if addr else None
                if not valid():
                    self._stop.wait(0.5)
                    continue
                early = local and not addr and time.monotonic() - start < STARTUP
                if not early:       # a new VPN tunnel needs a moment before it carries data
                    self.ip.emit(addr, place)
                next_ip = time.monotonic() + (IP_EVERY if addr else 2 if early else RETRY_EVERY)
                if addr != last_addr:
                    last_addr, next_leak = addr, 0.0
            if now >= next_leak and last_addr:
                found = probe.real_resolver(servers)
                place = self._geo(found) if found else None
                if valid():
                    self.resolver.emit(place)
                next_leak = time.monotonic() + LEAK_EVERY
            if now >= next_wifi:
                name = probe.wifi_name()
                if valid():
                    self.wifi.emit(name)
                next_wifi = now + WIFI_EVERY
            self._stop.wait(1)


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


class SpeedTest(QObject):
    """Runs one speed test at a time on its own thread."""
    progress = Signal(str, float)       # "down" or "up", Mbps right now
    done = Signal(object, str)          # result or None, name of the error text or ""

    def __init__(self):
        super().__init__()
        self._cancel, self._thread = threading.Event(), None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self):
        if not self.running:
            self._cancel = threading.Event()
            self._thread = threading.Thread(target=self._run, args=(self._cancel,), daemon=True)
            self._thread.start()

    def stop(self):
        self._cancel.set()

    def _run(self, cancel):
        try:
            self.done.emit(speed.run_test(cancel, self.progress.emit, link=probe.link_info), "")
        except speed.Cancelled:
            self.done.emit(None, "")
        except net.RateLimited:
            self.done.emit(None, "limited")
        except speed.Failed:
            self.done.emit(None, "failed")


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


def timer(parent: QObject, ms: int, once=False) -> QTimer:
    # Setters, not keyword arguments: PySide6 on Python 3.14 can reject those.
    t = QTimer(parent)
    t.setInterval(ms)
    t.setSingleShot(once)
    return t


def metered() -> bool:
    """True on mobile data and other connections marked as metered."""
    try:
        if not QNetworkInformation.instance():
            QNetworkInformation.loadBackendByFeatures(QNetworkInformation.Feature.Metered)
        info = QNetworkInformation.instance()
        return bool(info and info.isMetered())
    except (AttributeError, RuntimeError):
        return False


class Panel(QWidget):
    report_wanted = Signal()        # the button in a notification was pressed

    def __init__(self, settings: QSettings, folder: Path, watcher: Watcher | None = None,
                 meter: Meter | None = None, tester: SpeedTest | None = None):
        super().__init__()
        self.cfg, self.watcher, self.meter = settings, watcher, meter
        T.set(self.cfg.value("language", "", str) or system_language())
        self.history, self.usage = store.History(folder), store.Usage(folder)
        self.speeds, self.tester = store.SpeedLog(folder), tester
        self.test_now: tuple[str, float] | None = None      # direction and speed while testing
        self.test_note = ""
        self.test_context = ("", None)                      # ISP and VPN at the start
        self.test_auto = False
        self.daily = self.cfg.value("daily_test", True, bool)
        self.recheck = False
        self.not_before = 0.0                               # next automatic try
        self.report = self.assess_last()
        self._report_window = None
        self.report_wanted.connect(self.show_report)
        self.guard = probe.VpnGuard()
        self.drop_told = False
        self.vpn, self.lan, self.wifi = None, None, ""
        self.ping: tuple[float | None, int] | None = None
        self.resolver, self.tested = None, False
        self.top_app = None
        self.tray, self.alert_report = None, False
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

        self._saver = timer(self, 400, once=True)
        self._saver.timeout.connect(lambda: self.cfg.setValue("pos", self.pos()))
        self._sampler = timer(self, SAMPLE_MS)
        self._sampler.timeout.connect(self.take_sample)
        self._sampler.start()
        self._frames = timer(self, FRAME_MS)
        self._frames.timeout.connect(self._frame)
        self._frames.start()

        self._usage_saver = timer(self, SAVE_EVERY_MS)
        self._usage_saver.timeout.connect(self.usage.save)
        self._usage_saver.start()

        self._drop = timer(self, DROP_MS, once=True)
        self._drop.timeout.connect(self.vpn_dropped)
        self._daily = timer(self, 30_000)
        self._daily.timeout.connect(self.daily_check)
        self._daily.start()

        if tester:
            tester.progress.connect(self.set_test_progress)
            tester.done.connect(self.set_test_result)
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
        if (nic, vpn) != (self.nic, self.vpn):      # the old address no longer applies
            self.addr, self.geo, self.loaded = None, None, nic is None
        self.nic, self.vpn, self.lan = nic, vpn, lan
        self.not_before = max(self.not_before, time.monotonic() + SETTLE)
        self.ping, self.resolver, self.tested = None, None, False
        if self.meter:
            self.meter.online, self.meter.restart = nic is not None, True
        if self.test_now:      # half on the VPN and half off it would mean nothing
            self.stop_speed_test()
        event = self.guard.update(vpn)
        if event == "down":
            self._drop.start()
        elif event == "up":
            self._drop.stop()
            if self.drop_told and self.notify:
                self.alert(T["vpn_up"], T["vpn_up_text"])
            self.drop_told = False
        self.update()

    def vpn_dropped(self):
        if self.vpn is None:           # offline right now, so nothing leaks: look again later
            self._drop.start()
        elif not self.vpn:
            self.drop_told = True
            if self.notify:
                self.alert(T["vpn_down"], T["vpn_down_text"])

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

    def daily_due(self) -> bool:
        try:
            last = datetime.fromisoformat(self.cfg.value("daily_last", "", str))
        except ValueError:
            return True
        hours = (datetime.now() - last).total_seconds() / 3600
        return hours >= DAILY_HOURS or hours < 0      # below 0: the clock was wrong

    def daily_check(self):
        """Starts the automatic test when it is due and disturbs nobody."""
        if (self.daily and self.tester and self.addr and self.geo and not self.test_now
                and time.monotonic() >= self.not_before and (self.recheck or self.daily_due())
                and (sum(self.down) + sum(self.up)) / len(self.down) < QUIET and not metered()):
            self.start_speed_test(auto=True)

    def daily_result(self, ok: bool):
        """True: tell the user. A slow first result is measured again."""
        if not ok:
            self.not_before = time.monotonic() + 3600
            return False
        if self.report.problems and not self.recheck:
            self.recheck, self.not_before = True, time.monotonic() + RECHECK
            return False
        self.recheck = False
        self.cfg.setValue("daily_last", datetime.now().isoformat(timespec="seconds"))
        return bool(self.report.problems)

    def assess_last(self) -> advice.Report:
        last = self.speeds.last
        if not last:
            return advice.Report()
        past = [e for e in self.speeds.data if e is not last]
        return advice.assess(last, past, self.cfg.value("expected", 0, int))

    def start_speed_test(self, auto=False):
        if self.tester and not self.tester.running and self.nic:
            self.test_auto = auto
            if not auto:
                self.toggle_details(True)
            self.test_now, self.test_note = ("down", 0.0), ""
            self.test_context = (self.geo.isp if self.geo else "", self.vpn)
            self.tester.start()
            self.update()

    def stop_by_hand(self):
        if self.test_auto:       # not wanted now, so not again today
            self.recheck = False
            self.cfg.setValue("daily_last", datetime.now().isoformat(timespec="seconds"))
        self.stop_speed_test()

    def stop_speed_test(self):
        if self.tester:
            self.tester.stop()

    def set_test_progress(self, kind, mbps):
        self.test_now = (kind, mbps)
        self.update()

    def set_test_result(self, result, error):
        auto, self.test_auto = self.test_auto, False
        self.test_now, self.test_note = None, "" if auto else error
        if result:
            loss = self.ping[1] if self.ping and self.ping[1] < 100 else 0
            self.speeds.record({**result, "loss": loss, "auto": auto}, *self.test_context, keep=self.keep)
            self.report = self.assess_last()
            if self._report_window and self._report_window.isVisible():
                self.show_report()
            if self._history_window:
                self._history_window.fill()
        if auto and (result or error) and self.daily_result(bool(result)):
            self.alert_slow()
        self.update()

    def alert_slow(self):
        r, last = self.report, self.speeds.last
        mbps = f"↓ {speed.human_mbps(last['down'])}  ↑ {speed.human_mbps(last['up'])} {T['mbps']}"
        usual = f"  ({T['usual']}: ↓ {speed.human_mbps(r.usual_down)})" if r.usual_down else ""
        self.alert(T["slow_title" if r.slow else "problem_title"],
                   f"{mbps}{usual}\n{T[r.problems[0]]}", report=True)

    def alert(self, title, text, report=False):
        if self.tray:
            self.alert_report = report
            self.tray.showMessage(title, text, QSystemTrayIcon.MessageIcon.Warning)
        elif tool := shutil.which("notify-send"):
            cmd = [tool, "-u", "normal" if report else "critical", "-a", "IPWave", "-i", "ipwave"]
            button = ["-A", f"report={T['open_report']}"] if report else []
            threading.Thread(target=self._notify, args=(cmd, button, [title, text]), daemon=True).start()

    def _notify(self, cmd, button, texts):
        try:      # with a button, notify-send waits and prints what was pressed
            done = subprocess.run(cmd + button + texts, capture_output=True, text=True)
            if button and done.returncode:       # older notify-send without buttons
                subprocess.run(cmd + texts, capture_output=True)
            elif done.stdout.strip() == "report":
                self.report_wanted.emit()
        except (OSError, RuntimeError):
            pass

    def tray_clicked(self):
        if self.alert_report:
            self.show_report()

    def show_report(self):
        if self._report_window:
            self._report_window.close()
        self._report_window = ReportWindow(self)
        self._report_window.show()
        self._report_window.raise_()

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
        return f"{text} · {T.percent(loss)}" if loss else text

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
        return f"{name or T['system']} · {net.human_rate(value)}"

    def usage_text(self) -> str:
        day, month = self.usage.totals()
        return f"{T['today']} {net.human_size(day)} · {T['month']} {net.human_size(month)}"

    def speed_text(self) -> str:
        if self.test_now:
            kind, mbps = self.test_now
            return f"{'↓' if kind == 'down' else '↑'} {speed.human_mbps(mbps)} {T['mbps']}…"
        if self.test_note:
            return T[self.test_note]
        last = self.speeds.last
        if not last:
            return T["start"]
        when = datetime.fromisoformat(last["time"])
        when = when.strftime("%H:%M" if when.date() == datetime.now().date() else "%d.%m.")
        return (f"↓ {speed.human_mbps(last['down'])}  ↑ {speed.human_mbps(last['up'])} "
                f"{T['mbps']} · {when}")

    def lan_text(self) -> str:
        ip = "•••" if self.hidden and self.lan else self.lan
        return " · ".join(x for x in (ip, self.wifi) if x) or "—"

    def details(self) -> str:
        return "\n".join([f"IP: {self.addr or T['offline']}",
                          f"Location: {self.place_text() or '-'}",
                          f"ISP: {self.geo.isp if self.geo else '-'}",
                          f"DNS: {', '.join(self.dns) or '-'}", f"DNS test: {self.leak_text()}",
                          f"VPN: {'-' if self.vpn is None else 'on' if self.vpn else 'off'}",
                          f"Speed: {self.speed_text()}",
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
            rows += [(T["test"], self.leak_text(), tint, 0),
                     (T["speed"], self.speed_text(),
                      DOWN if self.test_now else WARN if self.report.problems else TEXT, 18),
                     (T["app"], self.app_text(), TEXT, 0),
                     (T["data"], self.usage_text(), TEXT, 0), (T["lan"], self.lan_text(), TEXT, 0)]
        font = ui_font(11)
        fm = QFontMetrics(font)
        p.setFont(font)
        gap = max(32, 8 + max(fm.horizontalAdvance(row[0]) for row in rows))
        for i, (k, text, color, reserve) in enumerate(rows):
            y = 36 + i * 16
            p.setPen(DIM)
            p.drawText(QRect(PAD, y, gap, 16), Qt.AlignmentFlag.AlignVCenter, k)
            p.setPen(color)
            room = W - 2 * PAD - gap - reserve
            p.drawText(QRect(PAD + gap, y, room, 16), Qt.AlignmentFlag.AlignVCenter,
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

        if self.open:          # play or stop sign of the speed test
            c = QPointF(W - PAD - 6, self.speed_rect().center().y() + 0.5)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(DOWN)
            if self.test_now:
                p.drawRect(QRectF(c.x() - 3.5, c.y() - 3.5, 7, 7))
            else:
                p.drawPolygon([QPointF(c.x() - 3, c.y() - 4.5), QPointF(c.x() + 4.5, c.y()),
                               QPointF(c.x() - 3, c.y() + 4.5)])
            p.setBrush(Qt.BrushStyle.NoBrush)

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

    def speed_rect(self) -> QRect:
        return QRect(PAD, 100, W - 2 * PAD, 16) if self.open else QRect()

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
        over = self.speed_rect().contains(pos) or self.arrow_rect().contains(pos) or (self.ip_rect().contains(pos) and self.addr)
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
        elif self._press is not None and self.speed_rect().contains(self._press):
            self.stop_by_hand() if self.test_now else self.start_speed_test()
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
        if self.test_now:
            add(T["speedstop"], self.stop_by_hand)
        else:
            add(T["speedtest"], lambda: self.start_speed_test(), enabled=bool(self.nic))
        add(T["leaktest"], self.run_leak_test)
        add(T["report"], self.show_report, enabled=self.speeds.last is not None)
        add(T["history"], self.show_history)
        m.addSeparator()
        add(T["more"], self.toggle_details, self.open)
        add(T["hide"], self.toggle_hidden, self.hidden)
        add(T["top"], self.toggle_top, self.on_top)
        add(T["notify"], self.toggle_notify, self.notify)
        add(T["daily"], self.toggle_daily, self.daily)
        add(T["keep"], self.toggle_keep, self.keep)
        if Autostart.supported:
            add(T["auto"], lambda on: Autostart.set(on), Autostart.enabled())
        m.addSeparator()
        add(T["expected"], self.ask_expected)
        sub = m.addMenu(T["language"])
        group = QActionGroup(sub)
        for code, name in LANGUAGES.items():
            a = QAction(name, sub)
            a.setCheckable(True)
            a.setChecked(code == T.lang)
            a.triggered.connect(lambda _, c=code: self.set_language(c))
            group.addAction(a)
            sub.addAction(a)
        add(T["help"], lambda: QDesktopServices.openUrl(
            QUrl(HELP.format("" if T.lang == "en" else "." + T.lang))))
        add(T["quit"], QApplication.quit)
        return m

    def set_language(self, code):
        T.set(code)
        self.cfg.setValue("language", code)
        for window in (self._history_window, self._report_window):
            if window:
                window.close()
        self._tooltip()
        self.update()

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

    def on_cleared(self):
        self.report = self.assess_last()
        self.update()

    def toggle_daily(self, on):
        self.daily, self.recheck = on, False
        self.cfg.setValue("daily_test", on)

    def ask_expected(self):
        value, ok = QInputDialog.getInt(None, "IPWave", T["expected_ask"],
                                        self.cfg.value("expected", 0, int), 0, 100_000, 10)
        if ok:
            self.cfg.setValue("expected", value)
            self.report = self.assess_last()
            self.update()

    def toggle_keep(self, on):
        self.keep = on
        self.cfg.setValue("keep_history", on)

    def show_history(self):
        self._history_window = HistoryWindow(self.history, self.speeds)
        self._history_window.cleared.connect(self.on_cleared)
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
    cleared = Signal()

    def __init__(self, history: store.History, speeds: store.SpeedLog):
        super().__init__()
        self.history, self.speeds = history, speeds
        self.setWindowTitle("IPWave — " + T["history"].rstrip("…"))
        self.resize(760, 400)
        self.summary = QLabel()
        self.speed_table = self._table(T["speed_cols"], stretch=5)
        self.ip_table = self._table(T["ip_cols"], stretch=3)
        page = QWidget()
        inner = QVBoxLayout(page)
        inner.addWidget(self.summary)
        inner.addWidget(self.speed_table)
        self.tabs = QTabWidget()
        self.tabs.addTab(page, T["tab_speed"])
        self.tabs.addTab(self.ip_table, T["tab_ip"])
        clear, close = QPushButton(T["clear"]), QPushButton(T["close"])
        clear.clicked.connect(self.clear)
        close.clicked.connect(self.close)
        for button in (clear, close):
            button.setAutoDefault(False)
        row = QHBoxLayout()
        row.addWidget(clear)
        row.addStretch()
        row.addWidget(close)
        box = QVBoxLayout(self)
        box.addWidget(self.tabs)
        box.addLayout(row)
        self.fill()

    @staticmethod
    def _table(columns: str, stretch: int) -> QTableWidget:
        names = columns.split("|")
        t = QTableWidget(0, len(names))
        t.setHorizontalHeaderLabels(names)
        t.setAlternatingRowColors(True)
        t.setShowGrid(False)
        t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        t.verticalHeader().hide()
        head = t.horizontalHeader()
        head.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        head.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        head.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
        return t

    @staticmethod
    def _rows(table: QTableWidget, rows: list[list[str]]):
        table.setRowCount(len(rows))
        for y, row in enumerate(rows):
            for x, text in enumerate(row):
                table.setItem(y, x, QTableWidgetItem(text))

    def fill(self):
        def when(e):
            return datetime.fromisoformat(e["time"]).strftime("%d.%m.%Y %H:%M")

        def ms(v):
            return "—" if v is None else f"{v:.0f} ms"

        def tick(e):
            return "✓" if e.get("vpn") else ""

        def mbps(v):
            return f"{speed.human_mbps(v)} {T['mbps']}"

        self._rows(self.speed_table, [
            [when(e), "↓ " + mbps(e["down"]), "↑ " + mbps(e["up"]), ms(e.get("ping")),
             ms(e.get("loaded")), e.get("isp", ""), tick(e), "✓" if e.get("auto") else ""] for e in reversed(self.speeds.data)])
        self._rows(self.ip_table, [
            [when(e), e["ip"], ", ".join(x for x in (e.get("country"), e.get("city")) if x),
             e.get("isp", ""), tick(e)] for e in reversed(self.history.data)])
        n, down, up = self.speeds.average()
        self.summary.setText(f"{T['average'].format(n=n)}:  ↓ {mbps(down)}   ↑ {mbps(up)}" if n else T["empty"])

    def clear(self):
        (self.speeds if self.tabs.currentIndex() == 0 else self.history).clear()
        self.cleared.emit()
        self.fill()


def report_facts(entry: dict, r: advice.Report, expected: int) -> list[tuple[str, str]]:
    def mbps(v):
        return f"{speed.human_mbps(v)} {T['mbps']}"

    def line(value, usual, contract=0):
        extra = [f"{T['usual']}: {mbps(usual)}"] if usual else []
        extra += [f"{T['contract']}: {mbps(contract)}"] if contract else []
        return mbps(value) + (f"   ({', '.join(extra)})" if extra else "")

    rows = [(T["down"], line(entry["down"], r.usual_down, expected)), (T["up"], line(entry["up"], r.usual_up))]
    for key, name in (("ping", "Ping"), ("loaded", T["under_load"])):
        if entry.get(key) is not None:
            rows.append((name, f"{entry[key]:.0f} ms"))
    if entry.get("loss"):
        rows.append((T["loss"], T.percent(entry["loss"])))
    link = entry.get("link") or {}
    if link:
        parts = ["Wi-Fi" if link["kind"] == "wifi" else T["cable"]]
        if link.get("ghz"):
            parts.append(f"{link['ghz']} GHz")
        if link.get("signal"):
            parts.append(link["signal"])
        if link.get("mbps"):
            parts.append(mbps(link["mbps"]))
        if link.get("powersave"):
            parts.append(T["ps_on"])
        rows.append((T["lan"], " · ".join(parts)))
    rows.append(("ISP", (entry.get("isp") or "—") + (" · VPN" if entry.get("vpn") else "")))
    return rows


class ReportWindow(QDialog):
    def __init__(self, panel: Panel):
        super().__init__()
        entry, r = panel.speeds.last, panel.report
        self.setWindowTitle("IPWave — " + T["report"].rstrip("…"))
        self.setMinimumWidth(540)
        title = T["good_title" if not r.problems else "slow_title" if r.slow else "problem_title"]
        when = datetime.fromisoformat(entry["time"]).strftime("%d.%m.%Y %H:%M")
        rows = report_facts(entry, r, panel.cfg.value("expected", 0, int))
        lines, plain = [], [f"IPWave — {title}", when, ""]
        color = (WARN if r.problems else GOOD).name()
        lines.append(f'<p style="font-size:17px; font-weight:600; color:{color}">{title}</p><p>{when}</p><table>')
        for name, value in rows:
            lines.append(f'<tr><td style="padding:2px 18px 2px 0">{html.escape(name)}</td>'
                         f'<td style="color:#eef2f7">{html.escape(value)}</td></tr>')
            plain.append(f"{name}: {value}")
        lines.append("</table>")
        if r.problems:
            lines.append(f'<p style="font-weight:600; color:#eef2f7">{T["found"]}</p><ul>')
            lines += [f"<li>{T[k]}</li>" for k in r.problems]
            lines.append(f'</ul><p style="font-weight:600; color:#eef2f7">{T["try"]}</p><ol>')
            plain += ["", T["found"] + ":"] + [f"- {T[k]}" for k in r.problems] + ["", T["try"] + ":"]
            for i, k in enumerate(r.tips, 1):
                command = advice.POWERSAVE_FIX if k == "t_powersave" else ""
                code = f'<br><code style="color:#38bdf8">{html.escape(command)}</code>' if command else ""
                lines.append(f'<li style="margin-bottom:5px">{T[k]}{code}</li>')
                plain.append(f"{i}. {T[k]}" + (f"\n   {command}" if command else ""))
            lines.append("</ol>")
        self.text = "\n".join(plain)
        label = QLabel("".join(lines))
        label.setTextFormat(Qt.TextFormat.RichText)
        label.setWordWrap(True)
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        copy, again, close = QPushButton(T["copyreport"]), QPushButton(T["again"]), QPushButton(T["close"])
        copy.clicked.connect(lambda: QGuiApplication.clipboard().setText(self.text))
        again.clicked.connect(lambda: panel.start_speed_test())
        close.clicked.connect(self.close)
        row = QHBoxLayout()
        row.addWidget(copy)
        row.addStretch()
        row.addWidget(again)
        row.addWidget(close)
        box = QVBoxLayout(self)
        box.addWidget(label)
        box.addStretch()
        box.addLayout(row)


def speed_test_in_terminal() -> int:
    """ipwave --speed-test"""
    try:
        r = speed.run_test(threading.Event())
    except (speed.Failed, net.RateLimited) as e:
        print(f"Speed test failed: {e or 'server busy'}", file=sys.stderr)
        return 1
    print(f"Download: {r['down']} Mbps\nUpload: {r['up']} Mbps\n"
          f"Ping: {r['ping']} ms\nPing under load: {r['loaded']} ms")
    return 0


def main() -> int:
    if "--speed-test" in sys.argv:
        return speed_test_in_terminal()
    app = QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    app.setApplicationName("IPWave")
    app.setDesktopFileName("ipwave")
    app.setWindowIcon(QIcon(str(HERE / "icon.png")))
    app.setQuitOnLastWindowClosed(False)
    lock = QLockFile(QDir.temp().filePath(f"ipwave-{os.environ.get('USER') or os.environ.get('USERNAME')}.lock"))
    if not lock.tryLock(100):
        # An older copy may still run after an update; do not fail silently.
        print("IPWave is already running. Quit it first (right-click, Quit).", file=sys.stderr)
        return 0
    cfg = QSettings(QSettings.Format.IniFormat, QSettings.Scope.UserScope, "ipwave", "ipwave")
    folder = Path(QStandardPaths.writableLocation(
        QStandardPaths.StandardLocation.GenericDataLocation)) / "ipwave-data"
    watcher, meter, tester = Watcher(), Meter(), SpeedTest()
    panel = Panel(cfg, folder, watcher, meter, tester)
    panel.show()
    if sys.platform == "win32" and QSystemTrayIcon.isSystemTrayAvailable():
        tray_menu = QMenu()          # Windows shows notifications through a tray icon
        tray_menu.aboutToShow.connect(lambda: panel.build_menu(tray_menu))
        panel.build_menu(tray_menu)
        panel.tray = QSystemTrayIcon(app.windowIcon(), app)
        panel.tray.setToolTip("IPWave")
        panel.tray.setContextMenu(tray_menu)
        panel.tray.messageClicked.connect(panel.tray_clicked)
        panel.tray.show()
    watcher.start()
    meter.start()
    app.aboutToQuit.connect(watcher.stop)
    app.aboutToQuit.connect(meter.stop)
    app.aboutToQuit.connect(tester.stop)
    app.aboutToQuit.connect(panel.usage.save)
    if "--smoke-test" in sys.argv:
        panel.daily = False
    elif Autostart.supported and not cfg.value("autostart_asked", False, bool):
        cfg.setValue("autostart_asked", True)     # on by default, once; the menu turns it off
        if len(launch_command()) == 1:            # not when run from the source folder
            Autostart.set(True)
    if "--smoke-test" in sys.argv:   # used by CI: start, run briefly, exit
        QTimer.singleShot(8000, lambda: (print(panel.details()), app.quit()))
    code = app.exec()
    cfg.sync()
    return code


if __name__ == "__main__":
    sys.exit(main())
