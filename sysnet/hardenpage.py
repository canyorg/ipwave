"""The tab "Hardening" of the security window: what could be closed, why, and what it costs"""
from __future__ import annotations

import html

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QCheckBox, QFrame, QHBoxLayout, QLabel, QScrollArea, QVBoxLayout, QWidget

from . import app as A
from . import block, harden
from .i18n import T, TEXTS
from .machinepages import Background
from .powerpage import button
from .probe import WIN
from .qsafe import QMessageBox

LOOKS = {harden.GOOD: ("d_good", A.GOOD), harden.OURS: ("d_ours", A.GOOD), harden.OPEN: ("d_open", A.MAYBE), harden.UNKNOWN: ("d_unknown", A.DIM)}


def label(text="", color="#c9d3e0") -> QLabel:
    out = QLabel(text)
    out.setTextFormat(Qt.TextFormat.PlainText)
    out.setWordWrap(True)
    out.setStyleSheet(f"color: {color};")
    return out


class Card(QFrame):
    def __init__(self, item: harden.Item, moved):
        super().__init__()
        self.item = item
        self.setObjectName("card")
        self.setStyleSheet("#card { background: #10141c; border: 1px solid #222a39; border-radius: 7px; }")
        name, why = T["d_" + item.key].split("|", 1)
        row, box = QHBoxLayout(), QVBoxLayout(self)
        self.can = bool(item.how) and (item.state == harden.OPEN or item.state == harden.OURS)
        self.tick = QCheckBox(name)
        self.tick.setStyleSheet("font-weight: 600;")
        self.tick.setChecked(item.state in (harden.GOOD, harden.OURS))
        self.tick.setEnabled(self.can)
        self.tick.toggled.connect(lambda *_: moved())
        key, color = LOOKS[item.state]
        state = label(T["d_important"] if item.state == harden.OPEN and item.weight == 3 else T[key], A.WARN.name() if item.state == harden.OPEN and item.weight == 3 else color.name())
        state.setWordWrap(False)
        row.addWidget(self.tick, 1)
        row.addWidget(state)
        box.setContentsMargins(12, 9, 12, 10)
        box.setSpacing(4)
        box.addLayout(row)
        box.addWidget(label(why))
        if item.value:
            box.addWidget(label(item.value, "#8b97a8"))
        line = item.command if item.state in (harden.OPEN, harden.UNKNOWN) else item.undo
        if line and not item.how:
            row = QHBoxLayout()
            code = label()
            code.setTextFormat(Qt.TextFormat.RichText)
            code.setText(f"<code>{html.escape(line)}</code>")
            code.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            row.addWidget(code, 1)
            row.addWidget(button(T["copy_cmd" if item.state != harden.OURS else "d_undo_copy"], lambda: QGuiApplication.clipboard().setText(line)))
            box.addLayout(row)

    @property
    def changed(self) -> bool:
        return self.can and self.tick.isChecked() != (self.item.state == harden.OURS)


class HardenPage(Background):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.items, self.cards, self.waiting, self.asked = panel, [], [], False, False
        self.head = label(T["wait"])
        self.list = QWidget()
        self.list.setObjectName("list")
        self.list.setStyleSheet("#list { background: #161b26; }")
        self.rows = QVBoxLayout(self.list)
        self.rows.setContentsMargins(0, 0, 6, 0)
        scroll = QScrollArea()
        scroll.setWidget(self.list)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.again, self.apply = button(T["check_again"], self.refresh), button(T["l_apply"], self.carry_out)
        box, top, low = QVBoxLayout(self), QHBoxLayout(), QHBoxLayout()
        box.addWidget(label(T["d_intro"], "#8b97a8"))
        top.addWidget(self.head, 1)
        top.addWidget(self.again)
        box.addLayout(top)
        box.addWidget(scroll, 1)
        low.addWidget(label(T["d_foot_win" if WIN else "d_foot"], "#8b97a8"), 1)
        low.addWidget(self.apply)
        box.addLayout(low)

    def refresh(self, *_):
        self.asked = True
        before = dict(self.panel.hard_before.data)
        self.ask(lambda: harden.look(before))
        self.name()

    def show_result(self, result):
        if self.waiting:
            self.waiting = False
            if isinstance(result, list) and result:
                QMessageBox.warning(self, "SysNet Monitoring", T["d_failed"] + "\n" + "\n".join(T["d_" + k].split("|")[0] if "d_" + k in TEXTS else k for k in result))
            self.refresh()
            return
        self.items = result or []
        self.panel.hard_items = self.items
        for c in self.cards:
            c.hide()
            self.rows.removeWidget(c)
            c.deleteLater()
        while self.rows.count():
            self.rows.takeAt(0)
        self.cards = [Card(i, self.name) for i in self.items]
        for c in self.cards:
            self.rows.addWidget(c)
        self.rows.addStretch()
        self.name()

    def name(self):
        busy = self.busy or self.waiting or self.panel.block_busy
        self.apply.setEnabled(not busy and any(c.changed for c in self.cards))
        self.again.setEnabled(not busy)
        points, loose = harden.score(self.items), sum(i.state == harden.OPEN for i in self.items)
        if points is None:
            self.head.setText(T["wait"] if busy else T["d_empty"])
            return
        self.head.setText(T["d_top"].format(points=points, n=loose) if loose else T["d_all"])
        self.head.setStyleSheet(f"color: {(A.GOOD if points >= 80 else A.MAYBE if points >= 50 else A.WARN).name()}; font-size: 15px; font-weight: 600;")

    def carry_out(self):
        changes = [(c.item, c.tick.isChecked()) for c in self.cards if c.changed]
        if not changes or self.busy or self.waiting or self.panel.block_busy:
            return
        self.waiting = True
        self.todo = [(i.key, on) for i, on in changes if i.how != "root"]
        if any(i.how == "root" for i, _ in changes):
            groups = {c.item.key[2:] for c in self.cards if c.item.how == "root" and c.tick.isChecked() and c.item.state != harden.GOOD}
            shown = {c.item.key[2:] for c in self.cards}
            groups |= {g for g in block.read_options()["hard"] if g not in shown}
            self.panel.root_step("harden", *([g for g in block.HARD if g in groups] or ["off"]), after=self.root_done)
        else:
            self.root_done(True)
        self.name()

    def root_done(self, ok: bool):
        if not ok:
            self.waiting = False
            self.refresh()
            return
        todo, before = self.todo, self.panel.hard_before

        def work():
            on, off = [k for k, x in todo if x], [k for k, x in todo if not x]
            if WIN:
                return [*(harden.windows_change([k[2:] for k in on], True, before) if on else []), *(harden.windows_change([k[2:] for k in off], False, before) if off else [])]
            return harden.own(on)
        self.ask(work)
        self.name()
