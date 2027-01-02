"""The page "Open ports" of the connections window"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QVBoxLayout

from . import app as A
from . import doors
from .i18n import T
from .machinepages import Background
from .probe import clean
from .qsafe import plain, popup

EVERY = 5_000


def user_name(user: str) -> str:
    """Without the full view Linux tells only the number"""
    if user.isdecimal():
        try:
            import pwd
            return pwd.getpwuid(int(user)).pw_name
        except (ImportError, KeyError, OverflowError):
            pass
    return user


class DoorPage(Background):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.found, self.paused = panel, [], False
        self.head, self.note = QLabel(T["wait"]), QLabel()
        for w in (self.head, self.note):
            w.setTextFormat(Qt.TextFormat.PlainText)
            w.setWordWrap(True)
        self.table = A.HistoryWindow._table(T["d_cols"], stretch=2)
        self.table.cellDoubleClicked.connect(lambda y, _: panel.show_details(self.found[y].flow))
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.open_menu)
        box = QVBoxLayout(self)
        box.addWidget(self.head)
        box.addWidget(self.table, 1)
        box.addWidget(self.note)
        self._tick = A.timer(self, EVERY)
        self._tick.timeout.connect(self.refresh)

    def watch(self, on: bool):
        if on:
            self._tick.start()
            self.refresh()
        else:
            self._tick.stop()

    def refresh(self):
        if not self.paused:
            self.ask(doors.look)

    def show_result(self, result):
        if self.paused:
            return
        self.found, left_out = result or ([], 0)
        chosen, seen = self.table.currentRow(), self.table.verticalScrollBar().value()
        outside = [d for d in self.found if d.reach == doors.NETWORK]
        naked = sorted({d.service for d in self.found if d.naked})
        text = T["d_head"].format(n=len(outside), m=len(self.found) - len(outside)) if self.found else T["d_none"]
        self.head.setText(text + ("\n" + T["d_naked"].format(names=", ".join(naked)) if naked else ""))
        self.head.setStyleSheet(f"color: {(A.WARN if naked else A.TEXT).name()};")
        self.note.setText(T["d_note"].format(n=left_out))
        A.HistoryWindow._rows(self.table, [[f"{d.port} · {d.proto}", clean(self.panel.app_name(d.flow)), d.service or "—", T["d_" + d.reach],
                                            ", ".join(d.addresses[:3]) + (" …" if len(d.addresses) > 3 else ""), clean(user_name(d.user))] for d in self.found])
        for y, d in enumerate(self.found):
            self.table.item(y, 3).setForeground(A.WARN if d.naked else A.MAYBE if d.reach == doors.NETWORK else A.GOOD)
            if d.exe:
                self.table.item(y, 1).setToolTip(plain(d.exe))
        if 0 <= chosen < len(self.found):
            self.table.setCurrentCell(chosen, 0)
        self.table.verticalScrollBar().setValue(seen)

    def build_menu(self, d: doors.Door):
        m = A.QMenu(self)
        m.addAction(T["what"]).triggered.connect(lambda: self.panel.show_details(d.flow))
        self.panel.add_app_block(m, d.flow, self)
        return m

    def open_menu(self, pos):
        y = self.table.rowAt(pos.y())
        if y >= 0:
            self.paused = True                        # the list stands still while its menu is open
            popup(self.build_menu(self.found[y]), self.table.viewport().mapToGlobal(pos))
            self.paused = False
