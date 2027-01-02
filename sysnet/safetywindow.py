"""Security window: score, programs that were online, devices at home. And "What is this?"."""
from __future__ import annotations

import html
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QGuiApplication
from PySide6.QtWidgets import (QCheckBox, QDialog, QHBoxLayout, QLabel, QMenu, QPushButton, QTabWidget, QVBoxLayout,
                               QWidget)

from . import app as A
from . import block, conns, health, lan, net, updates
from .conns import Flow
from .hardenpage import HardenPage
from .i18n import T
from .qsafe import QMessageBox, plain, popup

COLORS = {health.GOOD: A.GOOD, health.MID: A.MAYBE, health.BAD: A.WARN, health.UNKNOWN: A.DIM}


def button(text: str, slot) -> QPushButton:
    b = QPushButton(text)
    b.setAutoDefault(False)
    b.clicked.connect(slot)
    return b


def day(moment: float | None) -> str:
    if not moment:
        return "—"
    d = datetime.fromtimestamp(moment)
    return d.strftime("%H:%M" if d.date() == datetime.now().date() else "%d.%m. %H:%M")


def score_color(n: int | None) -> QColor:
    return A.DIM if n is None else A.GOOD if n >= 80 else A.MAYBE if n >= 55 else A.WARN


def system_text(d: lan.Device) -> str:
    if not d.system:
        return "—"
    name = T[d.system] if d.system.startswith("os_") else d.system
    return name if d.certain or d.system == "os_unixlike" else T["os_likely"].format(os=name)


class SafetyWindow(QDialog):
    def __init__(self, panel: A.Panel, tab: int = 0):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["safety"])
        self.resize(940, 640)
        self.tabs = QTabWidget()
        self.checks: list[health.Check] = []
        self.shown: list = []
        self.devices: list[lan.Device] = []
        for name, make in zip([*T["safety_tabs"].split("|"), T["u_tab"]], (self._score_tab, self._program_tab, self._lan_tab, self._update_tab)):
            self.tabs.addTab(make(), name)
        self.harden = HardenPage(panel)
        self.tabs.addTab(self.harden, T["d_tab"])
        self.tabs.currentChanged.connect(self.turn)
        self.tabs.setCurrentIndex(tab)
        box = QVBoxLayout(self)
        box.addWidget(self.tabs)
        row = QHBoxLayout()
        row.addStretch()
        row.addWidget(button(T["close"], self.close))
        box.addLayout(row)
        self._tick = A.timer(self, 5000)
        self._tick.timeout.connect(self.fill_programs)
        self._tick.start()
        self.fill_checks()
        self.fill_programs()
        self.fill_devices()
        self.fill_updates()

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)

    def turn(self, *_):
        """Hardening is only looked at when somebody wants to see it"""
        if self.tabs.currentWidget() is self.harden and not self.harden.asked:
            self.harden.refresh()

    # -- updates

    def _update_tab(self) -> QWidget:
        page, note = QWidget(), QLabel(T["u_note"])
        note.setWordWrap(True)
        self.update_head, self.sysnet_head = QLabel(), QLabel()
        for w in (self.update_head, self.sysnet_head):
            w.setWordWrap(True)
            w.setTextFormat(Qt.TextFormat.PlainText)
        self.update_again = button(T["check_again"], lambda: self.panel.look_for_updates(by_hand=True))
        self.get_sysnet = button(T["u_get"], lambda: A.QDesktopServices.openUrl(A.QUrl(updates.RELEASES)))
        self.update_table = A.HistoryWindow._table(T["u_cols"], stretch=0)
        self.update_table.setSelectionMode(A.QTableWidget.SelectionMode.ExtendedSelection)
        self.update_table.itemSelectionChanged.connect(self.name_updates)
        self.install_all, self.install_safe = button(T["u_all"], lambda: self.install("all")), button(T["u_safe"], lambda: self.install("security"))
        self.install_chosen, self.install_flatpak = button(T["u_chosen"], lambda: self.install("chosen")), button(T["u_flatpak"], lambda: self.install("flatpak"))
        self.open_windows = button(T["u_windows"], lambda: A.QDesktopServices.openUrl(A.QUrl("ms-settings:windowsupdate")))
        self.update_command = button(T["copy_cmd"], lambda: QGuiApplication.clipboard().setText(self.panel.waiting.command if self.panel.waiting else ""))
        box, top, own, low = QVBoxLayout(page), QHBoxLayout(), QHBoxLayout(), QHBoxLayout()
        box.addWidget(note)
        top.addWidget(self.update_head, 1)
        top.addWidget(self.update_again)
        own.addWidget(self.sysnet_head, 1)
        own.addWidget(self.get_sysnet)
        box.addLayout(top)
        box.addLayout(own)
        box.addWidget(self.update_table, 1)
        for w in (self.install_all, self.install_safe, self.install_chosen, self.install_flatpak, self.open_windows, self.update_command):
            low.addWidget(w)
        low.addStretch()
        box.addLayout(low)
        return page

    def fill_updates(self):
        p, w = self.panel, self.panel.waiting
        items = w.items if w else []
        say = T["u_busy"] if p.installing else T["score_wait"] if p.updates_busy or not w else p.update_note or (
            T["u_head"].format(n=len(items), s=w.security) if items else T["u_none"] if w.asked else T["u_silent"])
        self.update_head.setText(say)
        color = A.MAYBE if p.installing else A.WARN if w and w.security else A.GOOD if w and w.asked and not items else A.TEXT
        self.update_head.setStyleSheet(f"color: {color.name()}; font-size: 14px; font-weight: 600;")
        for x in (self.sysnet_head, self.get_sysnet):
            x.setVisible(bool(w and w.newer))
        self.sysnet_head.setText(T["u_sysnet"].format(v=w.newer) if w and w.newer else "")
        rows = [[u.name, u.old or "—", u.new or "—", T["u_security" if u.security else "u_normal"], u.where if u.where != "system" else w.tool or "system"] for u in items]
        A.HistoryWindow._rows(self.update_table, rows)
        for y, u in enumerate(items):
            if u.security:
                self.update_table.item(y, 3).setForeground(A.WARN)
        where = {u.where for u in items}
        self.install_all.setVisible("system" in where and bool(w.tool) or "winget" in where)
        self.install_safe.setVisible("system" in where and w.tool == "dnf" and w.security > 0)
        self.install_chosen.setVisible("winget" in where)
        self.install_flatpak.setVisible("flatpak" in where)
        self.open_windows.setVisible("windows" in where)
        self.update_command.setVisible("system" in where and bool(w.command))
        self.update_again.setEnabled(not p.updates_busy and not p.installing)
        self.name_updates()

    def name_updates(self):
        free = not self.panel.installing and not self.panel.block_busy
        for b in (self.install_all, self.install_safe, self.install_flatpak):
            b.setEnabled(free)
        self.install_chosen.setEnabled(free and bool(self.chosen_updates()))

    def chosen_updates(self) -> list[updates.Update]:
        items = self.panel.waiting.items if self.panel.waiting else []
        return [items[i.row()] for i in self.update_table.selectionModel().selectedRows() if i.row() < len(items) and items[i.row()].where == "winget"]

    def install(self, what: str):
        w = self.panel.waiting
        if not w:
            return
        programs = self.chosen_updates() if what == "chosen" else [u for u in w.items if u.where == "winget"] if what == "all" and w.tool == "winget" else []
        text = T["u_ask"] + (f"\n\n{T['u_terms']}\n" + "\n".join(u.name for u in programs[:25]) + ("\n…" if len(programs) > 25 else "") if programs else "")
        if QMessageBox.question(self, "SysNet Monitoring", text) == QMessageBox.StandardButton.Yes:
            self.panel.install_updates("winget" if programs else what, [u.id for u in programs])

    # -- score

    def _score_tab(self) -> QWidget:
        page = QWidget()
        self.number, self.verdict = QLabel(), QLabel()
        font = QFont(self.number.font())
        font.setPixelSize(30)
        font.setBold(True)
        self.number.setFont(font)
        note = QLabel(T["score_note"])
        self.again = button(T["check_again"], self.panel.check_health)
        top = QHBoxLayout()
        words = QVBoxLayout()
        words.addWidget(self.verdict)
        words.addWidget(note)
        top.addWidget(self.number)
        top.addSpacing(14)
        top.addLayout(words, 1)
        top.addWidget(self.again)
        self.table = A.HistoryWindow._table(T["check_cols"], stretch=2)
        self.table.itemSelectionChanged.connect(self.show_check)
        self.how = QLabel()
        self.how.setWordWrap(True)
        self.how.setMinimumHeight(88)
        self.how.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.how.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.fix, self.command = button(T["fix_now"], self.do_fix), button(T["copy_cmd"], self.copy_command)
        row = QHBoxLayout()
        row.addWidget(self.fix)
        row.addWidget(self.command)
        row.addStretch()
        self.active = QLabel()
        self.active.setWordWrap(True)
        self.active.setTextFormat(Qt.TextFormat.RichText)
        self.active.setStyleSheet("background: #10141c; border: 1px solid #222a39; border-radius: 7px; padding: 9px;")
        self.active.linkActivated.connect(lambda where: {"protection": self.panel.show_protection, "backup": self.panel.show_backup}.get(where, lambda: self.panel.show_protection(3))())
        box = QVBoxLayout(page)
        box.addLayout(top)
        box.addWidget(self.active)
        box.addWidget(self.table)
        box.addWidget(self.how)
        box.addLayout(row)
        return page

    def fill_checks(self):
        busy, self.checks = self.panel.health_busy, self.panel.health
        n = health.score(self.checks) if self.checks else None
        self.number.setText(T["score_of"].format(n=n) if n is not None else "—")
        self.number.setStyleSheet(f"color: {score_color(n).name()}")
        self.verdict.setText(T["score_wait"] if n is None else T["score_good" if n >= 80 else "score_mid" if n >= 55 else "score_bad"])
        self.again.setEnabled(not busy)
        self.again.setText(T["score_wait"] if busy else T["check_again"])
        colors = {"good": A.GOOD, "mid": A.MAYBE, "bad": A.WARN, "off": A.DIM}
        self.active.setText(" &nbsp;&nbsp; ".join(f"<span style='white-space:nowrap'><span style='color:{colors[state].name()}'>●</span> <a href='{name}' style='color:#c9d3e0; text-decoration:none'>{html.escape(T['gd_' + name])}:</a> "
                                                  f"<span style='color:{colors[state].name()}'>{html.escape(text)}</span></span>" for name, state, text in self.panel.guards()))
        chosen = self.selected_check()
        rows = []
        for c in self.checks:
            value = T["days_ago"].format(n=c.value) if c.key == "updates" and c.value else c.value
            got = "—" if c.state == health.UNKNOWN else f"{c.points * health.SHARE[c.state]:g} / {c.points}"
            rows.append([T["h_" + c.key], T["s_" + c.state], value or "—", got])
        A.HistoryWindow._rows(self.table, rows)
        for y, c in enumerate(self.checks):
            self.table.item(y, 1).setForeground(COLORS[c.state])
            self.table.item(y, 1).setText("● " + self.table.item(y, 1).text())
        keys = [c.key for c in self.checks]
        if keys:
            self.table.selectRow(keys.index(chosen.key) if chosen and chosen.key in keys else 0)
        self.show_check()

    def selected_check(self) -> health.Check | None:
        rows = self.table.selectionModel().selectedRows()
        return self.checks[rows[0].row()] if rows and rows[0].row() < len(self.checks) else None

    def show_check(self):
        c = self.selected_check()
        say = {health.GOOD: "s_fine", health.UNKNOWN: "s_blind"}
        text = f"<p style='color:{A.TEXT.name()}'>{html.escape(T[say.get(c.state, 'h_' + c.key + '_how')])}</p>" if c else ""
        if c and c.command:
            text += f"<p><code style='color:{A.DOWN.name()}'>{html.escape(c.command)}</code></p>"
        self.how.setText(text)
        self.command.setVisible(bool(c and c.command))
        self.fix.setVisible(bool(c and c.action))
        self.fix.setEnabled(not self.panel.block_busy)

    def copy_command(self):
        if c := self.selected_check():
            QGuiApplication.clipboard().setText(c.command)

    def do_fix(self):
        c = self.selected_check()
        if not c or not c.action:
            return
        if c.action in ("programs", "updates"):
            self.tabs.setCurrentIndex(1 if c.action == "programs" else 3)
        else:
            self.panel.fix(c.action, self)

    # -- programs

    def _program_tab(self) -> QWidget:
        page = QWidget()
        self.program_head = QLabel()
        self.program_head.setWordWrap(True)
        self.programs = A.HistoryWindow._table(T["prog_cols"], stretch=5)
        self.programs.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.programs.customContextMenuRequested.connect(self.open_program_menu)
        self.programs.cellDoubleClicked.connect(lambda y, _: self.show_program(y))
        tell = QCheckBox(T["prog_alert"])
        tell.setChecked(self.panel.tell_new)
        tell.toggled.connect(self.panel.toggle_new)
        box = QVBoxLayout(page)
        box.addWidget(self.program_head)
        box.addWidget(self.programs)
        box.addWidget(tell)
        return page

    def fill_programs(self):
        log = self.panel.programs
        self.program_head.setText((T["prog_learn"] + "\n" if log.learning else "") + T["prog_note"])
        amounts = {a: r.total for a, r in self.panel.traffic_log.report(7, "app")}
        entries = log.entries()
        rows = [[e["name"], e["package"] or T["prog_none"] if "package" in e else "—", day(e["first"]), day(e.get("last")),
                 net.human_size(amounts.get(e["name"], 0)), e.get("exe", "") or e.get("unit", "").rsplit("/", 1)[-1] or "—"]
                for e in entries]
        if rows == self.shown:
            return
        self.shown, self.entries = rows, entries
        y = self.programs.currentRow()
        A.HistoryWindow._rows(self.programs, rows)
        for i, e in enumerate(entries):
            if e.get("package") == "" and "package" in e:
                self.programs.item(i, 1).setForeground(A.MAYBE)
            self.programs.item(i, 5).setToolTip(plain(rows[i][5]))
        if 0 <= y < len(rows):
            self.programs.selectRow(y)

    def program_flow(self, y: int) -> Flow:
        e = self.entries[y]
        return Flow(e["name"], "TCP", e.get("ip", ""), e.get("port", 0), exe=e.get("exe", ""), unit=e.get("unit", ""))

    def show_program(self, y: int):
        self.panel.show_details(self.program_flow(y))

    def open_program_menu(self, pos):
        y = self.programs.rowAt(pos.y())
        if y >= 0:
            m, f = QMenu(self), self.program_flow(y)
            m.addAction(T["what"]).triggered.connect(lambda: self.panel.show_details(f))
            self.panel.add_app_block(m, f, self)
            popup(m, self.programs.viewport().mapToGlobal(pos))

    # -- home network

    def _lan_tab(self) -> QWidget:
        page = QWidget()
        self.lan_head = QLabel()
        self.lan_head.setWordWrap(True)
        self.look = button(T["lan_scan"], lambda: self.panel.scan_lan(self))
        self.lan_table = A.HistoryWindow._table(T["lan_cols"], stretch=0)
        self.lan_table.itemSelectionChanged.connect(self.name_trust)
        self.watch = QCheckBox(T["lan_watch"])
        self.watch.toggled.connect(self.set_watch)
        self.trust = button(T["lan_trust"], self.do_trust)
        note = QLabel(T["lan_note"])
        note.setWordWrap(True)
        top, row = QHBoxLayout(), QHBoxLayout()
        top.addWidget(self.lan_head, 1)
        top.addWidget(self.look)
        row.addWidget(self.watch)
        row.addStretch()
        row.addWidget(self.trust)
        box = QVBoxLayout(page)
        box.addLayout(top)
        box.addWidget(self.lan_table)
        box.addWidget(note)
        box.addLayout(row)
        return page

    def fill_devices(self):
        p = self.panel
        devices, key = p.devices_now or [], p.devices.network(p.devices_now or [])
        self.devices, known = devices, p.devices.known(key)
        self.look.setEnabled(not p.lan_busy)
        self.lan_head.setText(plain(T["lan_busy"] if p.lan_busy else T[p.lan_note] if p.lan_note else
                              " · ".join(x for x in (T["lan_found"].format(n=len(devices)), p.wifi, p.lan_area()) if x) if devices else T["lan_idle"]))
        rows = []
        for d in devices:
            e = known.get(d.mac, {})
            state = T["lan_" + d.kind] if d.kind else T["lan_known"] if e.get("ok", True) else T["lan_new"]
            rows.append([d.name or "—", d.ip, system_text(d), d.vendor or (T["lan_private"] if d.private else "—"), d.mac, day(e.get("first")), state])
        A.HistoryWindow._rows(self.lan_table, rows)
        for y, d in enumerate(devices):
            if d.signs:
                self.lan_table.item(y, 2).setToolTip(plain(T["os_signs"] + ":\n" + "\n".join(d.signs)))
            if not known.get(d.mac, {}).get("ok", True):
                for x in range(7):
                    self.lan_table.item(y, x).setForeground(A.WARN)
        self.watch.blockSignals(True)
        self.watch.setChecked(p.devices.watched(key))
        self.watch.blockSignals(False)
        self.watch.setEnabled(bool(key))
        self.name_trust()

    def name_trust(self):
        self.trust.setEnabled(any(not self.panel.devices.known(k).get(m, {}).get("ok", True) for k, m in self.chosen_devices()))

    def chosen_devices(self) -> list[tuple[str, str]]:
        key = self.panel.devices.network(self.devices)
        return [(key, self.devices[i.row()].mac) for i in self.lan_table.selectionModel().selectedRows() if i.row() < len(self.devices)]

    def do_trust(self):
        for key, mac in self.chosen_devices():
            self.panel.devices.trust(key, mac)
        self.fill_devices()

    def set_watch(self, on: bool):
        self.panel.devices.watch(self.panel.devices.network(self.devices), on)


class DetailsWindow(QDialog):
    """One connection or program, explained"""

    def __init__(self, panel: A.Panel, flow: Flow):
        super().__init__()
        self.panel, self.flow = panel, flow
        self.setWindowTitle(f"SysNet Monitoring — {flow.app or T['nameless']}")
        self.resize(640, 420)
        self.text = QLabel()
        self.text.setWordWrap(True)
        self.text.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        row = QHBoxLayout()
        self.stop = button(T["block_app"].format(app=flow.app or "?") + " ▾", self.open_menu)
        row.addWidget(self.stop)
        self.more = button(T["view_button"], lambda: panel.set_view(True, self))
        row.addWidget(self.more)
        row.addStretch()
        row.addWidget(button(T["close"], self.close))
        box = QVBoxLayout(self)
        box.addWidget(self.text, 1)
        box.addLayout(row)
        self._tick = A.timer(self, 250)
        self._tick.timeout.connect(self.fill)
        self._tick.start()
        self.fill()

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)

    def path(self, facts: dict | None) -> str:
        return (facts or {}).get("exe") or self.flow.exe

    def fill(self):
        facts = self.panel.identifier.ask(self.flow)
        if facts is not None:
            self._tick.stop()
        self.facts = facts or {}
        self.stop.setVisible(block.supported() and bool(self.path(facts)))
        self.more.setVisible(block.supported() and not self.panel.full_view())
        self.text.setText(self.describe(self.facts, ready=facts is not None))

    def describe(self, facts: dict, ready=True) -> str:
        f, rows = self.flow, []

        def add(key, value):
            if value:
                rows.append(f"<tr><td style='color:{A.DIM.name()}; padding-right:16px'>{T[key]}</td>"
                            f"<td style='color:{A.TEXT.name()}'>{html.escape(str(value))}</td></tr>")
        path, package = self.path(facts), facts.get("package")
        add("d_program", f.app or T["nameless"])
        add("d_file", path)
        add("d_service", " — ".join(x for x in (facts.get("service"), facts.get("description")) if x) or facts.get("unit"))
        user = facts.get("user") or f.user
        add("d_user", "root" if user == "0" else user)
        if package:
            add("d_package", " ".join(x for x in (package, facts.get("version")) if x)
                + (f" · {facts['maker']}" if facts.get("maker") else "") + (f"\n{facts['summary']}" if facts.get("summary") else ""))
        add("d_started", datetime.fromtimestamp(facts["started"]).strftime("%d.%m.%Y %H:%M") if facts.get("started") else "")
        add("d_parent", facts.get("parent"))
        if f.ip:
            site, code = self.panel.site_text(f.ip), self.panel.countries.code(f.ip)
            place = self.panel.countries.name(code, T.lang) if code else ""
            add("d_server", " · ".join(x for x in (site, f"{f.address} {f.proto}", place) if x))
            add("d_way", T["way_" + f.beside] if f.beside else T["through_vpn"] if self.panel.vpn else "")
            value, reasons = self.panel.rate(f)
            if value:
                add("r_word", f"{value}/10 — {self.panel.reason_text(reasons)}")
        if conns.LINUX and f.ip:
            add("d_command", f"sudo ss -tunpe dst {f.ip}")
        if not ready:
            verdict, color = T["looking"], A.DIM
        elif facts.get("other"):
            verdict, color = T["v_other"], A.WARN
        elif facts.get("deleted"):
            verdict, color = T["v_deleted"], A.MAYBE
        elif package:
            verdict, color = T["v_package"].format(package=package), A.GOOD
        elif path and "package" in facts:
            verdict, color = T["v_loose"], A.MAYBE
        else:
            verdict, color = T["v_unknown"], A.DIM
        return f"<p style='color:{color.name()}'><b>{html.escape(verdict)}</b></p><table cellspacing='5'>{''.join(rows)}</table>"

    def open_menu(self):
        m = QMenu(self)
        flow = Flow(self.flow.app, self.flow.proto, self.flow.ip, self.flow.port, exe=self.path(self.facts), unit=self.flow.unit)
        for a in self.panel.app_block_actions(m, flow, self):
            m.addAction(a)
        popup(m, self.stop.mapToGlobal(self.stop.rect().topLeft()))
