"""The user's own alarm rules: a list, and the window in which one is made"""
from __future__ import annotations

import os

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QDialog, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QMenu, QSpinBox, QTableWidgetItem, QVBoxLayout, QWidget

from . import app as A
from . import ioc, rules
from .alarmwindow import COLORS, note_label, when, words
from .i18n import T
from .powerpage import button
from .probe import WIN
from .qsafe import QMessageBox, plain, popup

OTHER_SYSTEM = {"rdp": False, "service": False, "newservice": not WIN}               # templates that make no sense here


def condition(r: dict) -> str:
    """The rule in words"""
    if r["source"] in rules.NUMBERS:
        text = T["r_above"].format(n=f"{r['limit']} °C" if r["source"] == "temperature" else T.percent(r["limit"])) + ("" if r["source"] == "disk" else ", " + T["r_for"].format(n=r["minutes"]))
    else:
        text = r["text"] or T["r_any"]
        if r["not"]:
            text += "  " + T["r_except"].format(what=r["not"])
        if r["count"] > 1:
            text += "  " + T["r_times"].format(n=r["count"], m=r["minutes"])
    return text


class RuleDialog(QDialog):
    def __init__(self, panel: A.Panel, r: dict | None = None):
        super().__init__()
        self.panel, self.rule = panel, rules.tidy(r or {"source": "log", "name": ""})
        self.setWindowTitle("SysNet Monitoring — " + T["r_title"])
        self.resize(660, 440)
        self.name, self.source, self.text, self.skip = QLineEdit(self.rule["name"] if r else ""), QComboBox(), QLineEdit(self.rule["text"]), QLineEdit(self.rule["not"])
        self.name.setMaxLength(80)
        for w in (self.text, self.skip):
            w.setMaxLength(rules.LONG)
        names = words("r_sources")
        for s in rules.SOURCES:
            self.source.addItem(names[s], s)
        self.source.setCurrentIndex(self.source.findData(self.rule["source"]))
        self.pick = button(T["r_pick"], self.choose_folder)
        self.hint = QLabel()
        self.hint.setWordWrap(True)
        self.count, self.minutes, self.limit = QSpinBox(), QSpinBox(), QSpinBox()
        for box, low, high, value in ((self.count, 1, 1000, self.rule["count"]), (self.minutes, 1, 1440, self.rule["minutes"]), (self.limit, 1, 120, self.rule["limit"])):
            box.setRange(low, high)
            box.setValue(value)
            box.setStyleSheet("background: #10141c; color: #eef2f7; border: 1px solid #2b3446; padding: 4px;")
        self.level, self.act = QComboBox(), QComboBox()
        for n in (ioc.NOTE, ioc.WARN, ioc.DANGER):
            self.level.addItem(T[f"g_{n}"], n)
        self.level.setCurrentIndex(self.level.findData(self.rule["level"]))
        self.warning = QLabel()
        self.warning.setWordWrap(True)
        self.warning.setStyleSheet(f"color: {A.MAYBE.name()};")
        self.form = form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        line = QHBoxLayout()
        line.addWidget(self.text, 1)
        line.addWidget(self.pick)
        self.line = QWidget()
        line.setContentsMargins(0, 0, 0, 0)
        self.line.setLayout(line)
        for key, w in (("r_name", self.name), ("r_when", self.source), ("r_text", self.line), ("", self.hint), ("r_not", self.skip), ("r_limit", self.limit), ("r_count", self.count), ("r_minutes", self.minutes), ("r_level", self.level),
                       ("r_act", self.act)):
            form.addRow(T[key] if key else "", w)
        box, low = QVBoxLayout(self), QHBoxLayout()
        box.addLayout(form)
        box.addWidget(self.warning)
        box.addStretch()
        low.addStretch()
        low.addWidget(button(T["r_cancel"], self.reject))
        self.ok = button(T["r_save"], self.finish)
        self.ok.setDefault(True)
        low.addWidget(self.ok)
        box.addLayout(low)
        self.source.currentIndexChanged.connect(self.turn)
        self.act.currentIndexChanged.connect(self.warn)
        self.turn()
        self.act.setCurrentIndex(max(0, self.act.findData(self.rule["act"])))
        self.warn()

    def turn(self, *_):
        """Only the fields that this kind of event has"""
        s = self.source.currentData()
        number, place = s in rules.NUMBERS, s in rules.PLACES
        for w, on in ((self.line, not number), (self.hint, True), (self.skip, not number), (self.limit, number), (self.count, not number and not place), (self.minutes, not place and s != "disk")):
            self.form.setRowVisible(w, on)
        self.pick.setVisible(place)
        self.hint.setText(T["r_hint_" + s])
        self.limit.setSuffix(" °C" if s == "temperature" else " %")
        before = self.act.currentData()
        self.act.blockSignals(True)
        self.act.clear()
        for name in rules.ACTIONS.get(s, (rules.TELL,)):
            self.act.addItem(words("r_acts")[name], name)
        self.act.setCurrentIndex(max(0, self.act.findData(before)))
        self.act.blockSignals(False)
        self.warn()

    def warn(self, *_):
        act = self.act.currentData()
        self.warning.setText("" if act in (None, rules.TELL) else T["r_warn"] if self.panel.shield.options["respond"] else T["r_warn_off"])

    def choose_folder(self):
        if path := QFileDialog.getExistingDirectory(self, T["r_pick"], os.path.expanduser("~")):
            self.text.setText(path)

    def finish(self):
        s, text = self.source.currentData(), self.text.text().strip()
        if s in rules.PLACES and not os.path.isabs(os.path.expanduser(text)):
            QMessageBox.information(self, "SysNet Monitoring", T["r_need_place"])
            return
        # everything a program or the log does, without a word to look for, would be an alarm every second
        if s in ("log", "command", "connection", "program") and not text.strip("*| "):
            QMessageBox.information(self, "SysNet Monitoring", T["r_need_text"])
            return
        self.rule = {**self.rule, "name": self.name.text().strip() or words("r_sources")[s], "source": s, "text": text, "not": self.skip.text().strip(), "count": self.count.value(), "minutes": self.minutes.value(),
                     "limit": self.limit.value(), "level": self.level.currentData(), "act": self.act.currentData()}
        self.accept()


class RulePage(QWidget):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.items, self._filling = panel, [], False
        self.table = A.HistoryWindow._table(T["r_cols"], stretch=2)
        self.table.itemSelectionChanged.connect(self.name)
        self.table.itemChanged.connect(self.ticked)
        self.table.doubleClicked.connect(lambda *_: self.edit())
        self.add, self.ready = button(T["r_new"], self.create), button(T["r_ready"], self.templates)
        self.change, self.drop = button(T["r_edit"], self.edit), button(T["r_delete"], self.remove)
        self.state = QLabel()
        self.state.setWordWrap(True)
        self.turn = button("", lambda: panel.show_protection(3))
        box, row, low = QVBoxLayout(self), QHBoxLayout(), QHBoxLayout()
        box.addWidget(note_label("r_note"))
        row.addWidget(self.state, 1)
        row.addWidget(self.turn)
        box.addLayout(row)
        box.addWidget(self.table, 1)
        for w in (self.add, self.ready, self.change, self.drop):
            low.addWidget(w)
        low.addStretch()
        box.addLayout(low)

    def refresh(self, *_):
        found = self.panel.rules.listed()
        on = self.panel.shield.options["respond"]
        self.state.setText(T["r_on" if on else "r_off"])
        self.turn.setText(T["r_settings"])
        if found != self.items or not self.table.rowCount():
            old = self.chosen()
            self._filling, self.items = True, found
            names, acts = words("r_sources"), words("r_acts")
            A.HistoryWindow._rows(self.table, [["", r["name"], f"{names[r['source']]}: {condition(r)}", T[f"g_{r['level']}"], acts[r["act"]], f"{r['hits']:n}" + (f" · {when(r['last'])}" if r["last"] else "")] for r in found])
            for y, r in enumerate(found):
                tick = QTableWidgetItem()
                tick.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                tick.setCheckState(Qt.CheckState.Checked if r["on"] else Qt.CheckState.Unchecked)
                self.table.setItem(y, 0, tick)
                self.table.item(y, 2).setToolTip(plain(condition(r)))
                self.table.item(y, 3).setForeground(COLORS[r["level"]])
            self._filling = False
            if old and old["id"] in (ids := [r["id"] for r in found]):
                self.table.selectRow(ids.index(old["id"]))
        self.name()

    def chosen(self) -> dict | None:
        rows = self.table.selectionModel().selectedRows()
        return self.items[rows[0].row()] if rows and rows[0].row() < len(self.items) else None

    def name(self):
        for w in (self.change, self.drop):
            w.setEnabled(self.chosen() is not None)

    def ticked(self, item):
        if not self._filling and item.column() == 0 and item.row() < len(self.items):
            self.panel.rules.put({**self.items[item.row()], "on": item.checkState() == Qt.CheckState.Checked})
            self.refresh()

    def ask(self, r: dict | None):
        d = RuleDialog(self.panel, r)
        if d.exec() == QDialog.DialogCode.Accepted:
            self.panel.rules.put(d.rule)
        d.deleteLater()
        self.refresh()

    def create(self):
        self.ask(None)

    def edit(self):
        if r := self.chosen():
            self.ask(r)

    def build_templates(self) -> QMenu:
        m = QMenu(self)
        for key, values in rules.TEMPLATES:
            if not OTHER_SYSTEM.get(key):
                m.addAction(T["r_t_" + key]).triggered.connect(lambda *_, k=key, v=values: self.ask({**v, "name": T["r_t_" + k]}))
        return m

    def templates(self):
        popup(self.build_templates(), self.ready.mapToGlobal(self.ready.rect().topLeft()))

    def remove(self):
        if (r := self.chosen()) and QMessageBox.question(self, "SysNet Monitoring", T["r_drop_ask"].format(name=r["name"])) == QMessageBox.StandardButton.Yes:
            self.panel.rules.remove(r["id"])
            self.refresh()
