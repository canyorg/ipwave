"""Tab "Go back": the system of yesterday, last week or last month, with one click and a restart"""
from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime

from PySide6.QtWidgets import QHBoxLayout, QVBoxLayout, QWidget

from . import app as A
from . import block
from .alarmwindow import when
from .i18n import T
from .powerpage import button
from .probe import LINUX, WIN
from .protectwindow import chosen, label
from .qsafe import QMessageBox
from .store import is_number

WHY = {"auto": "sn_auto", "hand": "sn_hand", "update": "sn_update", "back": "sn_back"}


def news() -> dict:
    """What the root part wrote down: {"rows": [{"id", "at", "why", "kernel"}], "state", "pending"}"""
    try:
        raw = json.loads(block.snap_file().read_text(encoding="utf-8"))
        rows = [r for r in raw["rows"] if block.SNAP_ID.fullmatch(str(r.get("id"))) and is_number(r.get("at")) and r.get("why") in WHY]
        pending = raw.get("pending") if raw.get("pending") and raw.get("boot") == block.boot_id() else ""
        return {"rows": rows, "state": str(raw.get("state") or ""), "pending": str(pending or "")}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return {"rows": [], "state": "", "pending": ""}


def ago(at: float, now: datetime | None = None) -> str:
    n = ((now or datetime.now()).date() - datetime.fromtimestamp(at).date()).days
    return T["sn_today"] if n <= 0 else T["sn_yesterday"] if n == 1 else T["days_ago"].format(n=n)


class SnapPage(QWidget):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.items, self._shown, self.able = panel, [], None, None
        self.head, self.more = label(), label("", "#c9d3e0")
        self.table = A.HistoryWindow._table(T["sn_cols"], stretch=2)
        self.table.itemSelectionChanged.connect(self.name)
        self.turn, self.now = button("", self.switch), button(T["sn_now"], lambda: self.step("now"))
        self.drop, self.back = button(T["r_delete"], self.remove), button(T["sn_go"], self.go)
        box, top, low = QVBoxLayout(self), QHBoxLayout(), QHBoxLayout()
        box.addWidget(label(T["sn_note_win" if WIN else "sn_note"]))
        top.addWidget(self.head, 1)
        top.addWidget(self.turn)
        box.addLayout(top)
        box.addWidget(self.more)
        box.addWidget(self.table, 1)
        for w in (self.now, self.drop):
            low.addWidget(w)
        low.addStretch()
        low.addWidget(self.back)
        box.addLayout(low)
        for w in (self.table, self.now, self.drop, self.back) if WIN else ():
            w.hide()
        if WIN:
            box.addStretch()

    def refresh(self, *_):
        if WIN:
            self.turn.setText(T["sn_open_win"])
            self.more.hide()
            return
        if self.able is None:
            self.able = block.snap_able() if LINUX else "Linux"
        n, on = news(), block.read_options()["snap"]
        key = "sn_h_unable" if self.able else "sn_h_pending" if n["pending"] else "sn_h_space" if n["state"] == "space" else "sn_h_elsewhere" if n["state"] == "elsewhere" else "sn_h_on" if on else "sn_h_off"
        color = {"sn_h_on": A.GOOD, "sn_h_off": A.DIM, "sn_h_unable": A.DIM}.get(key, A.MAYBE)
        self.head.setText(T[key].format(n=len(n["rows"])))
        self.head.setStyleSheet(f"color: {color.name()}; font-size: 15px; font-weight: 600;")
        self.turn.setText(T["sn_restart" if n["pending"] else "sn_off" if on else "sn_on"])
        rows = [[when(r["at"]), ago(r["at"]), T[WHY[r["why"]]], r["kernel"] or "—"] for r in n["rows"]]
        if rows != self._shown:
            old = chosen(self.table, self.items)
            self._shown, self.items = rows, n["rows"]
            A.HistoryWindow._rows(self.table, rows)
            ids = [r["id"] for r in self.items]
            if ids:
                self.table.selectRow(ids.index(old["id"]) if old and old["id"] in ids else 0)
        self.pending = n["pending"]
        self.name()

    pending = ""

    def name(self):
        busy, r = self.panel.block_busy, chosen(self.table, self.items)
        self.turn.setEnabled(not busy and not self.able)
        self.now.setEnabled(not busy and not self.able and not self.pending)
        self.drop.setEnabled(bool(r) and not busy and not self.pending)
        self.back.setEnabled(bool(r) and not busy and not self.able)
        self.more.setText(T["wait"] if busy else self.able_text() if self.able else T["sn_menu"])

    def able_text(self) -> str:
        return T["sn_why"].format(why=re.sub(r"[\x00-\x1f]", " ", self.able)[:200])

    def step(self, *args, after=None):
        def then(ok):
            self._shown = None
            self.refresh()
            if ok and after:
                after()
        self.panel.root_step("snap", *args, after=then)
        self.name()

    def switch(self):
        if WIN:
            try:
                os.startfile(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\rstrui.exe"))
            except OSError as e:
                QMessageBox.warning(self, "SysNet Monitoring", str(e))
        elif self.pending:
            self.restart()
        else:
            self.step("off" if block.read_options()["snap"] else "on")

    def remove(self):
        r = chosen(self.table, self.items)
        if r and QMessageBox.question(self, "SysNet Monitoring", T["sn_drop_ask"].format(when=when(r["at"]))) == QMessageBox.StandardButton.Yes:
            self.step("drop", r["id"])

    def go(self):
        r = chosen(self.table, self.items)
        if r and QMessageBox.question(self, "SysNet Monitoring", T["sn_go_ask"].format(when=f"{when(r['at'])} ({ago(r['at'])})")) == QMessageBox.StandardButton.Yes:
            self.step("back", r["id"], after=self.restart)

    def restart(self):
        if QMessageBox.question(self, "SysNet Monitoring", T["sn_restart_ask"]) == QMessageBox.StandardButton.Yes:
            subprocess.Popen(["systemctl", "reboot"], stdin=subprocess.DEVNULL)
