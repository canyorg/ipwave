"""Draws the README pictures in every language, with sample data only.

Usage: QT_QPA_PLATFORM=offscreen python assets/screenshot.py
"""
import math
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QPainter, QPixmap
from PySide6.QtWidgets import QApplication, QMenu

from ipwave import app as A
from ipwave.i18n import LANGUAGES
from ipwave.net import Geo

OUT = Path(__file__).resolve().parent
NOW = datetime.now().replace(hour=14, minute=32, second=0)
qt = QApplication(sys.argv)
qt.setStyleSheet(A.STYLE)


def grab(widget) -> QPixmap:
    img = QPixmap(2 * widget.width(), 2 * widget.height())
    img.setDevicePixelRatio(2)
    img.fill(Qt.GlobalColor.transparent)
    widget.render(img, A.QPoint(), A.QRect(), A.QWidget.RenderFlag.DrawChildren)
    return img


def panel(lang: str) -> A.Panel:
    tmp = Path(tempfile.mkdtemp())
    cfg = QSettings(str(tmp / "x.ini"), QSettings.Format.IniFormat)
    cfg.setValue("language", lang)
    w = A.Panel(cfg, tmp)
    w._sampler.stop()
    w._frames.stop()
    w.os_text = "Fedora Linux 43 · 6.17.8"
    w.usage.add(1_840_000_000, 210_000_000)
    home, vpn = "M-net Telekommunikations GmbH", "31173 Services AB"
    for days, ip, geo, on in ((3, "198.51.100.23", Geo("DE", "Munich", home), False),
                              (2, "203.0.113.90", Geo("SE", "Malmö", vpn), True),
                              (1, "198.51.100.61", Geo("DE", "Munich", home), False)):
        w.history.record(ip, geo, on, NOW - timedelta(days=days, minutes=47 * days))
    for days, down, up, ping, load, isp, on in ((3, 94.1, 38.7, 9, 31, home, False),
                                                (2, 81.6, 35.2, 28, 52, vpn, True),
                                                (1, 95.3, 39.0, 9, 29, home, False),
                                                (0, 87.4, 36.9, 18, 41, vpn, True)):
        w.speeds.record({"down": down, "up": up, "ping": ping, "loaded": load, "auto": days < 3}, isp, on,
                        NOW - timedelta(days=days, minutes=13 * days))
    for k in range(A.POINTS + 2):
        s = max(0, math.sin(k / 5) + .6 * math.sin(k / 2.3))
        w.add_sample(s * 6e6 + 3e4, abs(math.sin(k / 7 + 1)) ** 3 * 1.4e6 + 8e3)
    w.peak = max(w.down)
    w.report = w.assess_last()
    w.set_nic("wg0-mullvad", True, "192.168.178.24")
    w.set_wifi("Home 5G")
    w.set_dns(["10.64.0.1"])
    w.set_ip("203.0.113.47", Geo("DE", "Frankfurt am Main", vpn))
    w.resolver, w.ping = Geo("DE", "", vpn), (18, 0)
    return w


for lang in LANGUAGES:
    end = "" if lang == "en" else f".{lang}"
    w = panel(lang)
    shots = [grab(w)]
    w.toggle_details(True)
    w.top_app = ("firefox", "rate", 5.9e6)
    shots.append(grab(w))
    menu = w.build_menu(QMenu())
    menu.resize(menu.sizeHint())
    shots.append(grab(menu))
    width = sum(s.width() // 2 + 20 for s in shots)
    height = max(s.height() // 2 for s in shots) + 20
    sheet = QPixmap(2 * width, 2 * height)
    sheet.setDevicePixelRatio(2)
    sheet.fill(Qt.GlobalColor.transparent)
    p, x = QPainter(sheet), 10
    for s in shots:
        p.drawPixmap(x, 10, s)
        x += s.width() // 2 + 20
    p.end()
    sheet.save(str(OUT / f"screenshot{end}.png"))
    w.speeds.record({"down": 2.9, "up": 4.5, "ping": 17, "loaded": 434, "loss": 0, "auto": True,
                     "link": {"kind": "wifi", "ghz": 2.4, "signal": "-58 dBm", "weak": False,
                              "powersave": True}}, "M-net Telekommunikations GmbH", False, NOW)
    w.report = w.assess_last()
    r = A.ReportWindow(w)
    r.resize(620, r.sizeHint().height())
    r.ensurePolished()
    r.layout().activate()
    r.resize(620, max(r.layout().heightForWidth(620), 100))
    qt.processEvents()
    grab(r).save(str(OUT / f"report{end}.png"))
    w.speeds.data.pop()
    h = A.HistoryWindow(w.history, w.speeds)
    h.resize(820, 310)
    h.ensurePolished()
    qt.processEvents()
    grab(h).save(str(OUT / f"history{end}.png"))
