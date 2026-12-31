"""Window for the browser's own network log: record it, open it, read it."""
from __future__ import annotations

import csv
import io
import threading
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QStandardPaths, Qt, Signal
from PySide6.QtGui import QColor, QIcon
from PySide6.QtWidgets import (QComboBox, QDialog, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMenu,
                               QPushButton, QTableWidgetItem, QVBoxLayout)

from . import block, conns, net, netlog, risk
from .app import (BLOCK_FOR, DOWN, GOOD, MAYBE, UP, WARN, HistoryWindow, NumberItem, duration, flag_picture, timer)
from .i18n import T
from .qsafe import QMessageBox, plain, popup

MINUTES = (1, 3, 5, 15)


def findings(panel, log: dict) -> list[tuple[QColor, str]]:
    """What stands out, without any AI"""
    out, hosts = [], log["hosts"]

    def some(names) -> str:
        names = list(names)
        return ", ".join(names[:4]) + (f" +{len(names) - 4}" if len(names) > 4 else "")
    risky = [h for h, d in hosts.items() if host_risk(panel, d) >= risk.DANGER]
    if risky:
        out.append((WARN, T["log_risky"].format(hosts=some(risky))))
    bad = [h for h, d in hosts.items() if any("CERT" in e for e in d["errors"])]
    if bad:
        out.append((WARN, T["log_cert"].format(hosts=some(bad))))
    plain = [h for h, d in hosts.items() if d["plain"] and d["down"] + d["up"] and panel.names_outside(d["ips"])]
    if plain:
        out.append((MAYBE, T["log_plain"].format(hosts=some(plain))))
    if log.get("secure_dns_in_use") and panel.vpn:
        out.append((MAYBE, T["log_dns"]))
    talking = {e: [h for h, d in hosts.items() if e in d["extensions"]] for e in log["extensions"]}
    for e, theirs in sorted(talking.items(), key=lambda x: -len(x[1]))[:4]:
        out.append((DOWN, T["log_extension"].format(name=log["extensions"][e] or e, hosts=some(theirs))))
    third = [h for h, d in hosts.items() if d["pages"]]
    if third:
        out.append((DOWN, T["log_third"].format(n=len(third), all=len(hosts))))
    return out


def host_risk(panel, data: dict) -> int:
    return max((panel.lists.score(ip, 443)[0] or 0 for ip in data["ips"]), default=0) if panel.risk_on else 0


def to_csv(log: dict) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["host", "ips", "requests", "download_bytes", "upload_bytes", "quic", "unencrypted", "pages", "errors"])
    for host, d in log["hosts"].items():
        host = "'" + host if host[:1] in tuple("=+-@") else host
        w.writerow([host, " ".join(d["ips"]), d["requests"], d["down"], d["up"], int(d["quic"]), int(d["plain"]),
                    " ".join(d["pages"]), " ".join(d["errors"])])
    return out.getvalue()


class BrowserWindow(QDialog):
    parsed = Signal(object, str)          # summary or None, error
    closed_browser = Signal(bool)

    def __init__(self, panel):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["browser"].rstrip("…"))
        self.resize(1080, 700)
        self.recording: Path | None = None
        self.until, self.busy = 0.0, False
        self.opened, self.taken = time.time(), set()
        self.browser, self.minutes = QComboBox(), QComboBox()
        for b in netlog.installed() if conns.LINUX else []:
            self.browser.addItem(b.name, b)
        for n in MINUTES:
            self.minutes.addItem(T["min"].format(n=n), n * 60)
        self.minutes.setCurrentIndex(1)
        self.start = QPushButton(T["log_start"])
        self.open = QPushButton(T["log_open"])
        self.copy = QPushButton(T["log_copy"])
        note = QLabel(T["log_note"])
        note.setWordWrap(True)
        self.status, self.head, self.facts = QLabel(), QLabel(), QLabel()
        for label in (self.status, self.facts):
            label.setWordWrap(True)
        self.facts.setTextFormat(Qt.TextFormat.RichText)
        self.search = QLineEdit()
        self.search.setPlaceholderText(T["search"])
        self.table = HistoryWindow._table(T["log_cols"], stretch=0)
        self.table.horizontalHeader().setSortIndicatorShown(True)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.open_menu)
        self.ask, self.save = QPushButton(T["ai_ask"]), QPushButton(T["save_csv"])
        self.clear, close = QPushButton(T["clear"]), QPushButton(T["close"])

        def row(*widgets, stretch=None):
            line = QHBoxLayout()
            for w in widgets:
                line.addStretch() if w is None else line.addWidget(w, 1 if w is stretch else 0)
            box.addLayout(line)
        box = QVBoxLayout(self)
        row(self.browser, self.minutes, self.start, None, self.copy, self.open)
        for widget in (note, self.status, self.facts):
            box.addWidget(widget)
        row(self.head, self.search, stretch=self.search)
        box.addWidget(self.table, 1)
        row(self.clear, None, self.ask, self.save, close)
        for button in (self.start, self.open, self.copy, self.ask, self.save, self.clear, close):
            button.setAutoDefault(False)
        if not self.browser.count():
            for widget in (self.browser, self.minutes, self.start):
                widget.hide()
        self.start.clicked.connect(self.begin)
        self.open.clicked.connect(self.choose)
        self.copy.clicked.connect(self.copy_address)
        self.search.textChanged.connect(self.fill)
        self.ask.clicked.connect(self.ask_ai)
        self.save.clicked.connect(self.save_csv)
        self.clear.clicked.connect(self.forget)
        close.clicked.connect(self.close)
        self.parsed.connect(self.show_result)
        self.closed_browser.connect(self.after_close)
        self._tick = timer(self, 1500)
        self._tick.timeout.connect(self.look)
        self._tick.start()
        self.table.sortByColumn(3, Qt.SortOrder.DescendingOrder)
        panel.countries.load()
        self.fill()

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)

    def say(self, text: str, color: QColor = MAYBE):
        self.status.setStyleSheet(f"color: {color.name()}")
        self.status.setText(plain(text))

    # -- getting a log

    def begin(self):
        b = self.browser.currentData()
        if self.busy or self.recording:
            return
        if not netlog.running(b):
            self.after_close(True)
            return
        question = T["log_restart"].format(name=b.name)
        if QMessageBox.question(self, "SysNet Monitoring", question) != QMessageBox.StandardButton.Yes:
            return
        self.busy = True
        self.say(T["log_closing"].format(name=b.name))
        self.fill_buttons()

        def work():
            done = netlog.close(b)
            try:
                self.closed_browser.emit(done)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()

    def after_close(self, ok: bool):
        self.busy = False
        b = self.browser.currentData()
        if not ok:
            self.say(T["log_not_closed"].format(name=b.name), WARN)
        else:
            try:
                seconds = self.minutes.currentData()
                self.recording = netlog.record(b, self.panel.folder, seconds)
                self.until = time.time() + seconds
            except (OSError, TypeError) as e:
                self.say(str(e), WARN)
        self.fill_buttons()
        self.look()

    def look(self):
        """Waits for the own recording, and for a file from the net-export page."""
        if self.busy:
            return
        if self.recording:
            left = self.until - time.time()
            if netlog.finished(self.recording):
                self.read(self.recording, own=True)
            elif left > 0:
                self.say(T["log_running"].format(time=f"{int(left) // 60}:{int(left) % 60:02}"), GOOD)
            elif left > -20:
                self.say(T["log_writing"])
            else:
                self.say(T["log_late"].format(name=self.browser.currentText()))
            return
        folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
        file = netlog.exported(Path(folder), self.opened) if folder else None
        if file and (file, file.stat().st_mtime) not in self.taken:
            self.taken.add((file, file.stat().st_mtime))
            self.read(file)

    def copy_address(self):
        b = self.browser.currentData()
        address = f"{b.scheme if b else 'chrome'}://net-export"
        self.panel.copy(address)
        self.say(T["log_copied"].format(address=address), GOOD)

    def choose(self):
        folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
        path, _ = QFileDialog.getOpenFileName(self, "SysNet Monitoring", folder, "JSON (*.json)")
        if path:
            self.read(Path(path))

    def read(self, path: Path, own=False):
        self.busy, self.recording = True, None
        self.say(T["log_reading"])
        self.fill_buttons()

        def work():
            log, error = None, ""
            try:
                log = netlog.parse(path)
                if not log["hosts"]:
                    log, error = None, "empty"
            except netlog.NotALog:
                error = "bad"
            except OSError as e:
                error = str(e)
            if own:                      # it holds more than needed, and has done its work
                path.unlink(missing_ok=True)
            try:
                self.parsed.emit(log, error)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()

    def show_result(self, log, error: str):
        self.busy = False
        if log:
            self.panel.set_browser_log(log)
            self.say(T["log_ready"], GOOD)
        else:
            self.say({"bad": T["log_bad"], "empty": T["log_empty"]}.get(error, error), WARN)
        self.fill()

    # -- showing it

    def fill_buttons(self):
        idle = not self.busy and not self.recording
        for widget in (self.start, self.open, self.browser, self.minutes):
            widget.setEnabled(idle)
        for widget in (self.ask, self.save, self.clear, self.search):
            widget.setEnabled(bool(self.panel.browser_log))

    def fill(self):
        self.fill_buttons()
        log = self.panel.browser_log
        if not log:
            self.head.setText(T["log_none"])
            self.facts.clear()
            self.table.setRowCount(0)
            return
        minutes = max(1, round(((log["end"] or 0) - (log["start"] or 0)) / 60000))
        self.head.setText(plain(f"{log['browser']}   ·   {datetime.fromtimestamp((log['start'] or 0) / 1000):%d.%m. %H:%M}, "
                          f"{T['min'].format(n=minutes)}   ·   {len(log['hosts'])} {T['log_sites']}"))
        self.facts.setText("<br>".join(f'<span style="color:{c.name()}">●</span> {_escape(t)}'
                                       for c, t in findings(self.panel, log)))
        wanted = self.search.text().strip().lower()
        self.table.setSortingEnabled(False)
        rows = [(h, d) for h, d in log["hosts"].items()
                if not wanted or wanted in " ".join([h, *d["ips"], *d["pages"]]).lower()]
        self.table.setRowCount(len(rows))
        for y, (host, d) in enumerate(rows):
            code = next((c for c in map(self.panel.countries.code, d["ips"]) if c), "")
            value = host_risk(self.panel, d)
            how = " · ".join(x for x in ("QUIC" if d["quic"] else "", "HTTP" if d["plain"] else "",
                                         *d["errors"]) if x) or "HTTPS"
            pages = ", ".join(d["pages"][:2]) + (f"  +{len(d['pages']) - 2}" if len(d["pages"]) > 2 else "")
            cells = [QTableWidgetItem(host), NumberItem(f"● {value}/10" if value else "—", value),
                     NumberItem(str(d["requests"]), d["requests"]),
                     NumberItem(net.human_size(d["down"]), d["down"]), NumberItem(net.human_size(d["up"]), d["up"]),
                     QTableWidgetItem((d["ips"][0] if d["ips"] else "—")
                                      + (f"  +{len(d['ips']) - 1}" if len(d["ips"]) > 1 else "")),
                     QTableWidgetItem(self.panel.countries.name(code, T.lang) if code else "—"),
                     QTableWidgetItem(how), QTableWidgetItem(pages or "—")]
            for x, item in enumerate(cells):
                self.table.setItem(y, x, item)
            cells[3].setForeground(DOWN)
            cells[4].setForeground(UP)
            cells[5].setToolTip(plain("\n".join(d["ips"])))
            cells[8].setToolTip(plain("\n".join(d["pages"])))
            if value:
                cells[1].setForeground(QColor(risk.color(value)))
            if d["plain"] or d["errors"]:
                cells[7].setForeground(MAYBE)
            flag = flag_picture(code)
            if not flag.isNull():
                cells[6].setIcon(QIcon(flag))
        self.table.setSortingEnabled(True)

    def build_menu(self, host: str) -> QMenu:
        m = QMenu(self)
        ips = self.panel.browser_log["hosts"][host]["ips"]
        for target in [host, *ips[:1]] if block.supported() else []:
            sub = m.addMenu(T["block_ip"].format(ip=target))
            for unit, n, seconds in BLOCK_FOR:
                sub.addAction(duration(unit, n)).triggered.connect(
                    lambda _=False, t=target, s=seconds: self.panel.block_target(t, s, self))
        return m

    def open_menu(self, pos):
        y = self.table.rowAt(pos.y())
        if y >= 0 and self.panel.browser_log:
            m = self.build_menu(self.table.item(y, 0).text())
            if m.actions():
                popup(m, self.table.viewport().mapToGlobal(pos))

    def ask_ai(self):
        self.panel.show_ai()
        if self.panel.ai_connected() and not self.panel.analyst.busy:
            self.panel.start_analysis()

    def save_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "SysNet Monitoring", str(Path.home() / "sysnet-browser.csv"), "CSV (*.csv)")
        if path:
            try:
                Path(path).write_text(to_csv(self.panel.browser_log), encoding="utf-8")
            except OSError as e:
                self.say(str(e), WARN)

    def forget(self):
        self.panel.set_browser_log(None)
        self.status.clear()
        self.fill()


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;")
