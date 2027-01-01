"""Pages of the system window: health of the disks, and the start of the computer"""
from __future__ import annotations

import os
import threading

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget

from . import app as A
from . import block, boot, diskhealth, net, sysinfo
from .i18n import T
from .powerpage import button
from .probe import WIN
from .qsafe import QMessageBox, plain

STATES = {diskhealth.GOOD: ("k_good", A.GOOD), diskhealth.WEAR: ("k_wear", A.MAYBE), diskhealth.BAD: ("k_bad", A.WARN), diskhealth.UNKNOWN: ("k_unknown", A.DIM)}


def seconds(s: float) -> str:
    return f"{s * 1000:.0f} ms" if s < 1 else f"{s:.1f} s" if s < 60 else f"{int(s // 60)} min {s % 60:.0f} s"


def days_text(days: float | None) -> str:
    return T["k_never"] if days is None or days > 3650 else T["k_days"].format(n=round(days))


def heading(key: str) -> QLabel:
    text = QLabel(T[key])
    text.setStyleSheet("color: #eef2f7; font-weight: 600;")
    return text


class Background(QWidget):
    """Asks something slow on a thread of its own"""
    ready = Signal(object)

    def __init__(self):
        super().__init__()
        self.busy = False
        self.ready.connect(self._arrived)

    def ask(self, work):
        if self.busy:
            return
        self.busy = True

        def run():
            try:
                result = work()
            except Exception as e:                     # the window must not wait for ever
                print(f"SysNet: {type(e).__name__}: {e}")
                result = None
            try:
                self.ready.emit(result)
            except RuntimeError:                       # the window was closed meanwhile
                pass
        threading.Thread(target=run, daemon=True).start()

    def _arrived(self, result):
        self.busy = False
        self.show_result(result)


class DiskPage(Background):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.drives, self.asked = panel, panel.drives, False
        self.head = QLabel(T["k_reading"])
        self.head.setWordWrap(True)
        self.table, self.space = A.HistoryWindow._table(T["k_cols"], stretch=0), A.HistoryWindow._table(T["k_space_cols"], stretch=0)
        note = QLabel(T["k_note"])
        note.setWordWrap(True)
        box = QVBoxLayout(self)
        for w in (heading("k_drives"), self.head, self.table, heading("k_space"), self.space, note):
            box.addWidget(w, 1 if isinstance(w, QTableWidget) else 0)

    def fill(self):
        if not self.asked:
            self.asked = True
            self.ask(diskhealth.drives)
        self.draw()

    def show_result(self, drives):
        self.drives = self.panel.drives = drives or []
        self.draw()

    def draw(self):
        found = self.drives
        if self.busy and not found:
            self.head.setText(T["k_reading"])
        else:
            states = {d.state for d in found}
            key, color = (("k_nothing", A.DIM) if not states - {diskhealth.UNKNOWN} else ("k_alarm", A.WARN) if diskhealth.BAD in states else
                          ("k_warn", A.MAYBE) if diskhealth.WEAR in states else ("k_fine", A.GOOD))
            self.head.setText(T[key])
            self.head.setStyleSheet(f"color: {color.name()};")
        A.HistoryWindow._rows(self.table, [[d.name, d.kind.upper(), net.human_size(d.size), T[STATES[d.state][0]], T.percent(d.used) if d.used is not None else "—",
                                            f"{d.temp:.0f} °C" if d.temp is not None else "—", A.duration("hour", round(d.hours)) if d.hours else "—"] for d in found])
        for y, d in enumerate(found):
            self.table.item(y, 3).setForeground(STATES[d.state][1])
        rows = []
        for d in self.panel.system.disks if self.panel.system else sysinfo.disks():
            rate = self.panel.disk_log.rate(d.path)
            change = ("+" if rate[0] >= 0 else "−") + net.human_size(abs(rate[0])) if rate else "—"
            rows.append([d.path, T.percent(round(d.percent)), net.human_size(d.free), change, days_text(rate[1]) if rate else T["k_learning"]])
        A.HistoryWindow._rows(self.space, rows)


class StartPage(Background):
    """What held up the start, and what may be left out"""

    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.result, self.rows, self.programs, self.waiting = panel, None, [], [], False
        self.head = QLabel(T["wait"])
        self.head.setTextFormat(Qt.TextFormat.RichText)
        self.head.setWordWrap(True)
        self.table, self.logins = A.HistoryWindow._table(T["s_cols"], stretch=2), A.HistoryWindow._table(T["s_login_cols"], stretch=1)
        self.switch, self.login_switch = button(T["s_turn_off"], self.change), button(T["s_turn_off"], self.change_program)
        self.table.itemSelectionChanged.connect(self.name_buttons)
        self.logins.itemSelectionChanged.connect(self.name_buttons)
        for t in (self.table, self.logins):
            t.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.note = QLabel(T["s_windows" if WIN else "s_note"])
        self.note.setWordWrap(True)
        box, row, low = QVBoxLayout(self), QHBoxLayout(), QHBoxLayout()
        box.addWidget(self.head)
        box.addWidget(self.table, 3)
        row.addWidget(self.note, 1)
        row.addWidget(self.switch)
        box.addLayout(row)
        low.addWidget(heading("s_logins"), 1)
        low.addWidget(button(T["s_open"], lambda: os.startfile("ms-settings:startupapps")) if WIN else self.login_switch)
        box.addLayout(low)
        box.addWidget(self.logins, 2)
        for w in (self.table, self.switch) if WIN else ():
            w.hide()

    def fill(self):
        if self.result is None:
            self.ask(lambda: (boot.look(), boot.programs()))

    def show_result(self, result):
        self.result, self.programs = result or ({"times": {}, "blame": [], "units": {}}, [])
        look, times = self.result, self.result["times"]
        if times:
            self.panel.boot_log.add(times["total"], boot.boot_id(), self.panel.keep)
            before = [e["total"] for e in self.panel.boot_log.data[:-1]][-10:]
            usual = "  " + T["s_usual"].format(n=seconds(sum(before) / len(before))) if before else ""
            parts = "  ·  ".join(f"{T['s_' + p]} {seconds(times[p])}" for p in boot.PARTS if p in times)
            self.head.setText(f"<b style='color:#eef2f7'>{T['s_total'].format(n=seconds(times['total']))}</b>{usual}<br>{parts}")
        else:
            self.head.setText("" if WIN else T["s_nothing"])
        times_of = dict(look["blame"])
        names = [n for n, _ in look["blame"][:25]] + [n for n in look["units"] if n not in dict(look["blame"][:25])]
        self.rows = names
        A.HistoryWindow._rows(self.table, [[n, seconds(times_of[n]) if n in times_of else "—", self.what(n),
                                            "" if n not in look["units"] else T["s_yes" if look["units"][n] else "s_no"]] for n in names])
        for y, n in enumerate(names):
            if times_of.get(n, 0) >= 5:
                self.table.item(y, 1).setForeground(A.MAYBE)
            if n in look["units"]:
                self.table.item(y, 3).setForeground(A.TEXT if look["units"][n] else A.GOOD)
        self.fill_programs()
        self.name_buttons()

    def what(self, name: str) -> str:
        return T["u_" + name.rsplit(".", 1)[0]] if name in block.OPTIONAL else ""

    def fill_programs(self):
        A.HistoryWindow._rows(self.logins, [[p["name"], p["does"], T["s_yes" if p["on"] else "s_no"]] for p in self.programs])
        for y, p in enumerate(self.programs):
            self.logins.item(y, 1).setToolTip(plain(p["does"]))

    def chosen(self) -> str:
        y = self.table.currentRow()
        return self.rows[y] if self.table.selectedItems() and 0 <= y < len(self.rows) else ""

    def name_buttons(self):
        name, units = self.chosen(), (self.result or {}).get("units", {})
        self.switch.setEnabled(name in units and not self.waiting and not self.panel.block_busy)
        self.switch.setText(T["s_turn_off" if units.get(name, True) else "s_turn_on"])
        y = self.logins.currentRow()
        picked = bool(self.logins.selectedItems()) and 0 <= y < len(self.programs)
        self.login_switch.setEnabled(picked)
        self.login_switch.setText(T["s_turn_off" if not picked or self.programs[y]["on"] else "s_turn_on"])

    def change(self):
        name = self.chosen()
        on = self.result["units"].get(name)
        if on is None or self.waiting or self.panel.block_busy:
            return
        if on and QMessageBox.question(self, "SysNet Monitoring", T["s_ask"].format(name=name, what=self.what(name))) != QMessageBox.StandardButton.Yes:
            return
        self.waiting = True
        self.panel.root_step("boot", "off" if on else "on", name, after=self.done)
        self.name_buttons()

    def done(self, _ok: bool):
        self.waiting, self.result = False, None
        self.fill()

    def change_program(self):
        y = self.logins.currentRow()
        if self.logins.selectedItems() and 0 <= y < len(self.programs):
            p = self.programs[y]
            if boot.set_program(p["id"], not p["on"]):
                p["on"] = not p["on"]
                self.logins.setItem(y, 2, QTableWidgetItem(T["s_yes" if p["on"] else "s_no"]))
            self.name_buttons()
