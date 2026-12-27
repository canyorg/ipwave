"""Renders the README picture with sample data (documentation-only IP range)."""
import math
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QPainter, QPixmap
from PySide6.QtWidgets import QApplication

from ipwave import app as A
from ipwave.net import Geo

qt = QApplication(sys.argv)
CASES = [
    ("203.0.113.47", Geo("DE", "Frankfurt am Main", "31173 Services AB"), ["10.64.0.1"], "Fedora Linux 43 · 6.17.8"),
    ("203.0.113.147", Geo("DE", "Munich", "M-net Telekommunikations GmbH"), ["192.168.178.1", "fd00::1"], "Windows 11 25H2 (26200)"),
    ("2001:db8:1234:5678:9abc:def0:1234:5678", Geo("US", "New York", "A very long provider name that cannot possibly fit"), ["2606:4700:4700::1111", "1.1.1.1"], "Ubuntu 24.04 · 6.8.0"),
    (None, None, [], "Fedora Linux 43 · 6.17.8"),
]
STATES = [  # vpn, resolver, ping, app, details open
    (True, Geo("SE", "", "31173 Services AB"), (18, 0), ("firefox", "rate", 5.9e6), False),
    (True, Geo("DE", "", "M-net Telekommunikations GmbH"), (24, 7), ("firefox", "rate", 5.9e6), True),
    (False, Geo("US", "", "Google LLC"), (31, 0), ("chrome", "conn", 23), True),
    (None, None, None, None, True),
]
README = "--readme" in sys.argv
if README:   # the same connection, closed and open
    CASES[1] = CASES[0]
    STATES[1] = (True, STATES[0][1], (18, 0), STATES[0][3], True)
n = 2 if README else len(CASES)
sheet = QPixmap(2 * (A.W + 20) * n, 2 * (A.H + A.MORE + 20))
sheet.setDevicePixelRatio(2)
sheet.fill(Qt.GlobalColor.transparent)
p = QPainter(sheet)
for i, (ip, geo, dns, osname) in enumerate(CASES[:n]):
    vpn, resolver, ping, top, is_open = STATES[i]
    tmp = Path(tempfile.mkdtemp())
    cfg = QSettings(str(tmp / "x.ini"), QSettings.Format.IniFormat)
    cfg.setValue("home_isp", "M-net Telekommunikations GmbH")
    w = A.Panel(cfg, tmp)
    w._sampler.stop()
    w._frames.stop()
    w.os_text = osname
    w.toggle_details(is_open)
    w.usage.add(1_840_000_000, 210_000_000)
    for k in range(A.POINTS + 2):
        s = max(0, math.sin(k / 5) + .6 * math.sin(k / 2.3)) if ip else 0
        w.add_sample(s * 6e6 + (3e4 if ip else 0), (abs(math.sin(k / 7 + 1)) ** 3 * 1.4e6 + 8e3) if ip else 0)
    w.peak = max(20000, *w.down)
    w.set_nic("eth0" if ip else None, vpn, "192.168.178.24" if ip else None)
    w.set_wifi("Home 5G" if ip else "")
    w.set_dns(dns)
    w.set_ip(ip, geo)
    w.resolver, w.ping, w.top_app = resolver, ping, top
    img = QPixmap(2 * w.width(), 2 * w.height())
    img.setDevicePixelRatio(2)
    img.fill(Qt.GlobalColor.transparent)
    w.render(img, A.QPoint(), A.QRect(), A.QWidget.RenderFlag.DrawChildren)
    p.drawPixmap(10 + i * (A.W + 20), 10, img)
p.end()
sheet.save(sys.argv[1])
