"""Window "Backup": the plans, a dialog to make one, and the way back"""
from __future__ import annotations

import os
import shutil
import threading
import time
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout, QHBoxLayout, QLineEdit, QListWidget, QMenu, QProgressBar, QPushButton, QScrollArea, QSpinBox, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget)

from . import app as A
from . import backup, block, updates
from .alarmwindow import when, words
from .i18n import T, TEXTS
from .machinepages import Background
from .powerpage import button
from .probe import LINUX, WIN
from .protectwindow import amount, chosen, label
from .qsafe import QMessageBox, plain, popup
from .snappage import SnapPage

READY = (("image", {"what": backup.IMAGE, "way": backup.SINGLE, "place": backup.HERE if LINUX else backup.USB, "every": "weekly", "secret": False, "keep": {"daily": 0, "weekly": 2, "monthly": 1}, "three": True}),
         ("all", {"what": backup.ALL, "way": backup.SMART, "place": backup.USB, "every": "daily"}),
         ("chosen", {"what": backup.CHOSEN, "way": backup.SMART, "place": backup.DRIVE, "every": "daily"}),
         ("sync", {"what": backup.CHOSEN, "way": backup.MIRROR, "place": backup.USB, "every": "always"}))
BOX = "background: #10141c; color: #eef2f7; border: 1px solid #2b3446; padding: 4px;"


def target(p: dict) -> str:
    w = p["where"]
    return {backup.USB: f"{T['bk_usb']} {w['label']}", backup.SSH: f"{w['user']}@{w['host']}", backup.DRIVE: "Google Drive", backup.PROTON: "Proton Drive", backup.HERE: T["bk_here"], backup.FOLDER: w["path"]}[p["place"]].strip()


def problem(p: dict) -> str:
    key = "bk_e_" + p["error"]
    return T[key].format(detail=p["detail"]) if p["error"] and key in TEXTS else ""


def state_of(p: dict, now: dict) -> tuple[str, object]:
    if now.get("id") == p["id"]:
        return T["bk_running"] + (f" {T.percent(now['percent'])}" if now["percent"] > 0 else ""), A.MAYBE
    if why := backup.flaw(p):
        return T["bk_e_" + why].format(detail=""), A.WARN
    if p["error"]:
        return problem(p).split(". ")[0], A.MAYBE if p["error"] in ("unread", "unplugged", "click", "stopped") else A.WARN
    if p["what"] == backup.IMAGE and LINUX and p["on"]:
        news = backup.image_news()
        if not block.read_options()["image"]:
            return T["bk_image_setup"], A.WARN
        if news.get("state") == "running":
            return T["bk_image_running"], A.MAYBE
        if news.get("state") == "space":
            return T["bk_image_space"].format(need=amount(float(news.get("need") or 0)), free=amount(float(news.get("free") or 0))), A.WARN
        if news.get("state") == "failed":
            return T["bk_image_failed"].format(detail=plain_word(news.get("error"))), A.WARN
    if p["done"]:
        return T["bk_good"].format(when=when(p["done"])), A.GOOD
    return T["bk_waiting" if p["on"] and p["every"] != "hand" else "bk_never"], A.DIM


def plain_word(x) -> str:
    return backup.clean(str(x or ""), 200)


class PlanDialog(QDialog):
    def __init__(self, panel: A.Panel, p: dict | None = None, password=""):
        super().__init__()
        self.place_before = (p or {}).get("place", backup.USB)
        self.panel, self.plan, self.old_password = panel, backup.tidy(p or {"what": backup.ALL, "place": backup.USB}), password
        self.fresh = panel.plans.get(self.plan["id"]) is None
        self.setWindowTitle("SysNet Monitoring — " + T["bk_title"])
        self.resize(760, 760)
        p, w = self.plan, self.plan["where"]

        def combo(key, options, value):
            box, names = QComboBox(), words(key)
            for o in options:
                box.addItem(names[o], o)
            box.setCurrentIndex(max(0, box.findData(value)))
            return box

        def line(text, hint="", most=300):
            box = QLineEdit(text)
            box.setMaxLength(most)
            box.setPlaceholderText(hint)
            return box

        def number(low, high, value, end=""):
            box = QSpinBox()
            box.setRange(low, high)
            box.setValue(value)
            box.setSuffix(end)
            box.setButtonSymbols(QSpinBox.ButtonSymbols.NoButtons)          # type it, or use the arrow keys and the wheel
            box.setStyleSheet(BOX)
            return box
        self.name = line(p["name"], T["bk_name_hint"], 60)
        self.what, self.place = combo("bk_whats", backup.WHAT, p["what"]), combo("bk_places", backup.PLACES if LINUX else backup.PLACES[1:], p["place"])
        self.way, self.every = combo("bk_ways", backup.WAYS, p["way"]), combo("bk_rhythms", backup.RHYTHMS, p["every"])
        self.what_hint, self.way_hint = label(), label()
        self.home = QCheckBox(T["bk_home"])
        self.home.setChecked(p["home"])
        self.paths = QListWidget()
        self.paths.addItems(p["paths"])
        self.paths.setMaximumHeight(90)
        self.paths.setStyleSheet("background: #10141c; color: #eef2f7; border: 1px solid #2b3446;")
        self.skip = line(", ".join(p["skip"]), T["bk_skip_hint"], 2000)
        # where
        self.disk, self.disks = QComboBox(), backup.disks()
        for d in self.disks:
            self.disk.addItem(T["bk_disk"].format(name=d["label"], free=amount(d["free"]), total=amount(d["total"])), d["uuid"])
        if w["uuid"] and self.disk.findData(w["uuid"]) < 0:
            self.disk.addItem(T["bk_disk_gone"].format(name=w["label"]), w["uuid"])
        self.disk.setCurrentIndex(max(0, self.disk.findData(w["uuid"])))
        self.folder = line(w["folder"], "SysNet-Backup", 200)
        self.path = line(w["path"] if p["place"] == backup.FOLDER else "")
        self.host, self.user, self.port, self.far = line(w["host"], "server.example.org", 200), line(w["user"], "anna", 64), number(1, 65535, w["port"]), line(w["path"] if p["place"] == backup.SSH else "", "sysnet-backup")
        self.check, self.drive = button(T["bk_check"], self.check_server), button("", self.connect_drive)
        self.proton = button("", self.connect_proton)
        self.client, self.client_secret = line("", T["bk_client_hint"], 200), line("", "", 200)
        self.client_secret.setEchoMode(QLineEdit.EchoMode.Password)
        # safe
        self.secret = QCheckBox(T["bk_secret"])
        self.secret.setChecked(p["secret"])
        self.password = line(password, T["bk_password_hint"], 200)
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.show_it = QCheckBox(T["bk_show"])
        self.show_it.toggled.connect(lambda on: self.password.setEchoMode(QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password))
        self.written = QCheckBox(T["bk_written"])
        self.written.setChecked(bool(password))
        self.password.textEdited.connect(lambda *_: self.written.setChecked(False))
        self.three = QCheckBox(T["bk_three"])
        self.three.setChecked(p["three"])
        self.three.toggled.connect(self.turn)
        self.at = QComboBox()
        for h in range(-1, 24):
            self.at.addItem(T["bk_any_time"] if h < 0 else f"{h:02}:00", h)
        self.at.setCurrentIndex(self.at.findData(p["at"]))
        self.keep = {k: number(0, 100, p["keep"][k]) for k in backup.KEEP}
        self.limit = number(0, 100_000, p["limit"], " GB")
        self.limit.setSpecialValueText(T["bk_no_limit"])
        self.said = label("", A.MAYBE.name())

        def row(*widgets):
            box, line_ = QWidget(), QHBoxLayout()
            line_.setContentsMargins(0, 0, 0, 0)
            for x in widgets:
                line_.addWidget(x, 1 if isinstance(x, (QLineEdit, QListWidget, QComboBox)) else 0)
            if not any(isinstance(x, (QLineEdit, QListWidget, QComboBox)) for x in widgets):
                line_.addStretch()
            box.setLayout(line_)
            return box
        add, drop = button(T["bk_add"], self.add_path), button(T["bk_drop"], lambda: [self.paths.takeItem(self.paths.row(x)) for x in self.paths.selectedItems()])
        side = QVBoxLayout()
        side.addWidget(add)
        side.addWidget(drop)
        side.addStretch()
        folders, inner = QWidget(), QHBoxLayout()
        inner.setContentsMargins(0, 0, 0, 0)
        inner.addWidget(self.paths, 1)
        inner.addLayout(side)
        folders.setLayout(inner)
        folders.setFixedHeight(92)
        self.rows = {"name": self.name, "what": self.what, "what_hint": self.what_hint, "home": self.home, "paths": folders, "skip": self.skip, "place": self.place, "disk": row(self.disk, button(T["check_again"], self.find_disks)), "folder": self.folder,
                     "path": row(self.path, button(T["r_pick"], self.pick_folder)), "host": row(self.host, self.port), "user": self.user, "far": row(self.far, self.check), "drive": row(self.drive), "proton": row(self.proton), "client": self.client, "client_secret": self.client_secret,
                     "way": self.way, "way_hint": self.way_hint, "secret": self.secret, "password": row(self.password, self.show_it, button(T["bk_make"], self.make_password)), "written": self.written, "every": self.every, "at": self.at, "three": self.three,
                     "keep": row(*(x for k, b in self.keep.items() for x in (label(T["bk_keep_" + k], wrap=False), b))), "limit": self.limit}
        self.form = QFormLayout()
        self.form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        for key, x in self.rows.items():
            self.form.addRow(T["bk_f_" + key] if "bk_f_" + key in TEXTS else "", x)
        page, scroll = QWidget(), QScrollArea()
        page.setObjectName("page")
        page.setStyleSheet("#page { background: #161b26; }")
        page.setLayout(self.form)
        scroll.setWidget(page)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        box, low = QVBoxLayout(self), QHBoxLayout()
        box.addWidget(scroll, 1)
        box.addWidget(self.said)
        low.addStretch()
        low.addWidget(button(T["r_cancel"], self.reject))
        self.ok = button(T["r_save"], self.finish)
        low.addWidget(self.ok)
        box.addLayout(low)
        for x in (self.what, self.place, self.way, self.every):
            x.currentIndexChanged.connect(self.turn)
        self.secret.toggled.connect(self.turn)
        self.turn()

    def turn(self, *_):
        """Only what belongs to this choice can be seen"""
        what, place = self.what.currentData(), self.place.currentData()
        image_win = what == backup.IMAGE and WIN
        if LINUX:                                               # only the image can stay here
            self.place.model().item(0).setEnabled(what == backup.IMAGE)
            if place == backup.HERE and what != backup.IMAGE:
                self.place.setCurrentIndex(1)
                return
        if self.place_before != place:
            self.place_before = place
            if place in (backup.DRIVE, backup.SSH, backup.PROTON):                  # Proton encrypts by itself; at the others somebody could read along
                self.secret.setChecked(place != backup.PROTON)
        for i in range(self.way.count()):                       # ways that are not possible here
            way = self.way.itemData(i)
            able = not (way == backup.MIRROR and (what == backup.IMAGE or place not in (backup.USB, backup.FOLDER)) or place == backup.HERE and way != backup.SINGLE)
            self.way.model().item(i).setEnabled(able)
            if not able and self.way.currentIndex() == i:
                self.way.setCurrentIndex(1 if place == backup.HERE else 0)
                return
        way = self.way.currentData()
        here = place == backup.HERE
        secret = self.secret.isChecked() and way != backup.MIRROR and not here
        shown = {"home": what == backup.IMAGE and LINUX, "paths": what == backup.CHOSEN, "skip": what != backup.IMAGE, "disk": place == backup.USB, "folder": place in (backup.USB, backup.DRIVE, backup.PROTON) and not image_win, "path": place == backup.FOLDER,
                 "host": place == backup.SSH, "user": place == backup.SSH, "far": place == backup.SSH, "drive": place == backup.DRIVE, "client": place == backup.DRIVE, "client_secret": place == backup.DRIVE, "proton": place == backup.PROTON, "way": not image_win and not here, "way_hint": not image_win and not here,
                 "secret": way != backup.MIRROR and not image_win and not here, "password": secret and not image_win, "written": secret and not image_win, "keep": not image_win and not here and not (self.three.isChecked() and way != backup.MIRROR), "three": not image_win and not here and way != backup.MIRROR, "at": what != backup.IMAGE and self.every.currentData() in ("daily", "weekly", "monthly"), "limit": not image_win and not here}
        for key, x in self.rows.items():
            self.form.setRowVisible(x, shown.get(key, True))
        size = (backup.newest_image().stat().st_size if what == backup.IMAGE and LINUX and backup.newest_image() else 0)
        self.what_hint.setText(T["bk_w_image_win" if image_win else "bk_w_" + what] + (" " + T["bk_image_size"].format(size=amount(size)) if size else ""))
        self.way_hint.setText(T["bk_y_" + way])
        self.drive.setText(T["bk_drive_again" if backup.drive_ready(self.panel.folder) else "bk_drive"])
        self.proton.setText(T["bk_proton_again" if backup.proton_ready(self.panel.folder) else "bk_proton"])
        self.said.setText(T["bk_only_here"] if here else T["bk_proton_safe"] if place == backup.PROTON and not secret else "" if secret or image_win or way == backup.MIRROR and place == backup.USB else T["bk_plain"])

    def find_disks(self):
        now = self.disk.currentData()
        self.disk.clear()
        self.disks = backup.disks()
        for d in self.disks:
            self.disk.addItem(T["bk_disk"].format(name=d["label"], free=amount(d["free"]), total=amount(d["total"])), d["uuid"])
        self.disk.setCurrentIndex(max(0, self.disk.findData(now)))
        self.said.setText("" if self.disks else T["bk_no_disk"])

    def add_path(self):
        if path := QFileDialog.getExistingDirectory(self, T["bk_add"], str(Path.home())):
            if path not in [self.paths.item(i).text() for i in range(self.paths.count())]:
                self.paths.addItem(path)

    def pick_folder(self):
        if path := QFileDialog.getExistingDirectory(self, T["r_pick"], self.path.text() or str(Path.home())):
            self.path.setText(os.path.join(path, "SysNet-Backup"))

    def make_password(self):
        self.password.setText(backup.new_password())
        self.show_it.setChecked(True)
        self.written.setChecked(False)
        QGuiApplication.clipboard().setText(self.password.text())
        self.said.setText(T["bk_copied"])

    def waiting(self, work):
        """A short question to somebody else, with a busy cursor; the window stays alive"""
        out, done = [None], threading.Event()

        def run():
            try:
                out[0] = work()
            except backup.Trouble as e:
                out[0] = e
            except Exception as e:
                out[0] = backup.Trouble("failed", str(e))
            done.set()
        self.setEnabled(False)
        threading.Thread(target=run, daemon=True).start()
        while not done.wait(0.03):
            A.QApplication.processEvents()
        self.setEnabled(True)
        return out[0]

    def check_server(self):
        p = self.collect()
        if backup.flaw({**p, "what": backup.ALL, "way": backup.SMART}):
            self.said.setText(T["bk_e_ssh"].format(detail=""))
            return
        self.said.setText(T["wait"])
        w = p["where"]
        work = backup.Work(p, self.panel.folder)
        answer = self.waiting(lambda: work.sftp("pwd", timeout=40))
        if isinstance(answer, tuple) and answer[0] and "verification failed" in answer[2].lower() and "has changed" not in answer[2].lower():
            found = self.waiting(lambda: backup.fingerprints(w["host"], w["port"]))
            if isinstance(found, backup.Trouble):
                answer = found
            elif QMessageBox.question(self, "SysNet Monitoring", T["bk_trust"].format(host=w["host"], prints="\n".join(found[0]))) == QMessageBox.StandardButton.Yes:
                backup.trust(found[1])
                answer = self.waiting(lambda: work.sftp("pwd", timeout=40))
            else:
                self.said.setText("")
                return
        if isinstance(answer, backup.Trouble):
            self.said.setText(T["bk_e_" + answer.key].format(detail=answer.detail))
        elif answer[0]:
            e = work.judge(answer[0], answer[2])
            self.said.setText(T["bk_e_" + e.key].format(detail=e.detail))
        else:
            self.said.setText(T["bk_server_good"])

    def connect_drive(self):
        self.said.setText(T["bk_browser"])
        answer = self.waiting(lambda: backup.connect_drive(self.panel.folder, self.client.text().strip(), self.client_secret.text().strip()))
        self.turn()
        self.said.setText(T["bk_e_" + answer.key].format(detail=answer.detail) if isinstance(answer, backup.Trouble) else T["bk_drive_good"])

    def connect_proton(self):
        if not backup.proton():
            if QMessageBox.question(self, "SysNet Monitoring", T["bk_proton_get"].format(version=backup.PROTON_VERSION)) != QMessageBox.StandardButton.Yes:
                return
        self.said.setText(T["bk_browser"])
        answer = self.waiting(lambda: backup.connect_proton(self.panel.folder))
        self.turn()
        self.said.setText(T["bk_e_" + answer.key].format(detail=answer.detail) if isinstance(answer, backup.Trouble) else T["bk_proton_good"])

    def collect(self) -> dict:
        place, disk = self.place.currentData(), next((d for d in self.disks if d["uuid"] == self.disk.currentData()), None)
        old = self.plan["where"]
        return backup.tidy({**self.plan, "name": self.name.text().strip() or words("bk_whats")[self.what.currentData()], "what": self.what.currentData(), "way": self.way.currentData(), "place": place,
                            "paths": [self.paths.item(i).text() for i in range(self.paths.count())], "skip": [x.strip() for x in self.skip.text().split(",") if x.strip()], "home": self.home.isChecked(), "secret": self.secret.isChecked() and not (self.what.currentData() == backup.IMAGE and WIN),
                            "every": self.every.currentData(), "keep": {k: b.value() for k, b in self.keep.items()}, "limit": self.limit.value(), "three": self.three.isChecked(), "at": self.at.currentData(),
                            "where": {"uuid": self.disk.currentData() or "", "label": disk["label"] if disk else old["label"], "folder": self.folder.text().strip(), "host": self.host.text().strip(), "user": self.user.text().strip(), "port": self.port.value(),
                                      "path": (self.far if place == backup.SSH else self.path).text().strip()}})

    def finish(self):
        p, password = self.collect(), self.password.text()
        if why := backup.flaw(p):
            self.said.setText(T["bk_e_" + why].format(detail=""))
            return
        if p["place"] == backup.DRIVE and not backup.drive_ready(self.panel.folder):
            self.said.setText(T["bk_e_signin"].format(detail=""))
            return
        if p["place"] == backup.PROTON and not backup.proton_ready(self.panel.folder):
            self.said.setText(T["bk_e_proton"].format(detail=""))
            return
        if p["secret"]:
            if len(password) < 8 or "\n" in password:
                self.said.setText(T["bk_e_password"].format(detail=""))
                return
            if not self.written.isChecked():
                self.said.setText(T["bk_write_it"])
                return
        if p["place"] in (backup.DRIVE, backup.SSH) and not p["secret"] and QMessageBox.question(self, "SysNet Monitoring", T["bk_plain_ask"]) != QMessageBox.StandardButton.Yes:
            return
        old = self.panel.plans.get(p["id"])
        if old and any(old[k] != p[k] for k in ("way", "place", "where", "secret", "what")) or old and p["secret"] and password != self.old_password:
            p["id"], p["done"], p["error"], p["source"], p["pruned"], p["checked"] = backup.secrets.token_hex(6), 0, "", "", 0, 0      # another target or password: a new store; the old one stays where it is
            self.replaced = old["id"]
        if self.fresh:
            p["on"] = True
        self.plan, self.old_password = p, password
        self.accept()

    replaced = ""


class PlanPage(QWidget):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.items, self._filling, self._shown = panel, [], False, None
        self.head, self.sub = label(), label("", "#c9d3e0")
        self.table = A.HistoryWindow._table(T["bk_cols"], stretch=5)
        self.table.itemSelectionChanged.connect(self.name)
        self.table.itemChanged.connect(self.ticked)
        self.table.doubleClicked.connect(lambda *_: self.edit())
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(8)
        self.bar.setStyleSheet("QProgressBar { background: #2a3242; border: none; border-radius: 4px; } QProgressBar::chunk { background: #38bdf8; border-radius: 4px; }")
        self.detail = label("", "#c9d3e0")
        self.copy, line, words_ = QWidget(), QHBoxLayout(), label(T["bk_copy_text"], A.TEXT.name())
        self.copy.setObjectName("copy")
        self.copy.setStyleSheet("#copy { background: #2a2410; border: 1px solid #6b5a1c; border-radius: 7px; }")
        line.addWidget(words_, 1)
        for name, place in ((T["bk_usb"], backup.USB), ("Google Drive", backup.DRIVE), ("Proton Drive", backup.PROTON)):
            line.addWidget(button(name, lambda *_, x=place: self.second(x)))
        self.copy.setLayout(line)
        self.tools: QPushButton = button("", self.install)
        self.resume = button(T["bk_resume"], self.go_on)
        self.new, self.change, self.drop = button(T["bk_new"], self.choose), button(T["r_edit"], self.edit), button(T["r_delete"], self.remove)
        self.now, self.halt = button(T["bk_now"], self.start), button(T["p_halt"], lambda: panel.plans.cancel.set())
        box, top, low = QVBoxLayout(self), QHBoxLayout(), QHBoxLayout()
        box.addWidget(label(T["bk_note"]))
        top.addWidget(self.head, 1)
        top.addWidget(self.resume)
        top.addWidget(self.tools)
        box.addLayout(top)
        box.addWidget(self.copy)
        box.addWidget(self.sub)
        box.addWidget(self.bar)
        box.addWidget(self.table, 1)
        box.addWidget(self.detail)
        for w in (self.new, self.change, self.drop):
            low.addWidget(w)
        low.addStretch()
        for w in (self.halt, self.now):
            low.addWidget(w)
        box.addLayout(low)

    def refresh(self, *_):
        plans = self.panel.plans
        found, now = plans.listed(), plans.now
        state, p = plans.summary()
        paused = time.time() - plans.paused < 86400
        text, color = {"off": (T["bk_h_off"], A.DIM), "good": (T["bk_h_good"].format(when=when(p["done"]) if p.get("done") else ""), A.GOOD), "here": (T["bk_h_here"].format(when=when(p["done"]) if p.get("done") else ""), A.MAYBE), "late": (T["bk_h_late"], A.MAYBE), "bad": (T["bk_h_bad"], A.WARN)}[state]
        if paused:
            text, color = T["bk_paused"], A.WARN
        self.head.setText(text)
        self.head.setStyleSheet(f"color: {color.name()}; font-size: 15px; font-weight: 600;")
        self.resume.setVisible(paused)
        self.copy.setVisible(any(x["on"] for x in found) and not any(x["on"] and backup.outside(x) for x in found))
        self.need = sorted({n for x in found if x["on"] or x["error"] == "tools" for n in backup.missing(x)})
        self.tools.setVisible(bool(self.need) and not self.panel.scanner_busy)
        self.tools.setText(T["bk_install"].format(what=", ".join(self.need)))
        running = next((x for x in found if x["id"] == now.get("id")), None)
        self.sub.setText(self.sub.fontMetrics().elidedText(f"{running['name']}: {now.get('text') or T['wait']}", Qt.TextElideMode.ElideMiddle, 900) if running else self.panel.scanner_note)
        self.sub.setVisible(bool(self.sub.text()))
        self.bar.setVisible(bool(now))
        percent = now.get("percent", -1)
        self.bar.setRange(0, 100 if percent > 0 else 0)
        if percent > 0:
            self.bar.setValue(percent)
        rows = [["", x["name"], target(x), words("bk_rhythms")[x["every"]] + (f", {x['at']:02}:00" if x["at"] >= 0 and x["every"] in ("daily", "weekly", "monthly") and x["what"] != backup.IMAGE else ""), amount(x["size"]) if x["size"] else "—", "● " + state_of(x, now)[0]] for x in found]
        if (rows, [x["on"] for x in found]) != self._shown:
            self._shown, old = (rows, [x["on"] for x in found]), chosen(self.table, self.items)
            self._filling, self.items = True, found
            A.HistoryWindow._rows(self.table, rows)
            for y, x in enumerate(found):
                tick = QTableWidgetItem()
                tick.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                tick.setCheckState(Qt.CheckState.Checked if x["on"] else Qt.CheckState.Unchecked)
                self.table.setItem(y, 0, tick)
                self.table.item(y, 5).setForeground(state_of(x, now)[1])
                self.table.item(y, 5).setToolTip(plain(problem(x)))
            self._filling = False
            ids = [x["id"] for x in found]
            if found:
                self.table.selectRow(ids.index(old["id"]) if old and old["id"] in ids else 0)
        self.items = found
        self.name()

    def name(self):
        p, busy = chosen(self.table, self.items), bool(self.panel.plans.now)
        for w in (self.change, self.drop):
            w.setEnabled(bool(p) and self.panel.plans.now.get("id") != (p or {}).get("id"))
        self.now.setEnabled(bool(p) and not busy)
        self.halt.setVisible(busy)
        if not p:
            self.detail.setText("")
            return
        keep = T["bk_three_short"] if p["three"] else ", ".join(f"{T['bk_keep_' + k]} {n}" for k, n in p["keep"].items() if n)
        parts = [words("bk_whats")[p["what"]], words("bk_ways")[p["way"]], T["bk_secret_on" if p["secret"] else "bk_secret_off"], T["bk_keeps"].format(what=keep) if keep else "", f"{T['bk_f_limit']} {p['limit']} GB" if p["limit"] else ""]
        if p["what"] == backup.IMAGE and WIN or p["place"] == backup.HERE:
            parts = parts[:1]
        self.detail.setText("  ·  ".join(x for x in parts if x) + (f"\n{problem(p)}" if p["error"] else "") + ("\n" + T["bk_space_tip"] if p["what"] == backup.IMAGE and LINUX and p["home"] and backup.image_news().get("state") == "space" else ""))

    def ticked(self, item):
        if not self._filling and item.column() == 0 and item.row() < len(self.items):
            self.panel.save_backup({**self.items[item.row()], "on": item.checkState() == Qt.CheckState.Checked, "error": ""})
            self.refresh()

    def build_menu(self) -> QMenu:
        m = QMenu(self)
        for key, values in READY:
            m.addAction(T["bk_r_" + key]).triggered.connect(lambda *_, v=values, k=key: self.ask({**v, "name": T["bk_r_" + k].split(" (")[0]}))
        return m

    def choose(self):
        popup(self.build_menu(), self.new.mapToGlobal(self.new.rect().topLeft()))

    def ask(self, p: dict):
        d = PlanDialog(self.panel, p, self.panel.analyst.keys.get("backup-" + p["id"]) if p.get("id") and p.get("secret") else "")
        if d.exec() == QDialog.DialogCode.Accepted:
            if d.replaced:
                old = self.panel.plans.get(d.replaced)              # its backups can still be brought back
                self.panel.plans.put({**old, "on": False, "name": T["bk_old"].format(name=old["name"])[:60]})
            self.panel.save_backup(d.plan, d.old_password)
        d.deleteLater()
        self._shown = None
        self.refresh()

    def second(self, place: str):
        """The same once more, to another place. In the cloud of somebody who can read it, encrypted."""
        like = next((x for x in self.items if x["on"] and x["place"] == backup.HERE), None) or next((x for x in self.items if x["on"]), {"what": backup.ALL, "every": "daily"})
        name = {backup.USB: T["bk_usb"], backup.DRIVE: "Google Drive", backup.PROTON: "Proton Drive"}[place]
        what = {k: like[k] for k in ("what", "paths", "skip", "home", "every", "keep", "three", "at") if k in like}
        self.ask({**what, "place": place, "way": backup.SINGLE if what["what"] == backup.IMAGE else backup.SMART, "secret": place == backup.DRIVE, **({"three": True} if what["what"] == backup.IMAGE else {}), "name": f"{words('bk_whats')[what['what']].split(' (')[0]}, {name}"})

    def edit(self):
        if p := chosen(self.table, self.items):
            self.ask(p)

    def remove(self):
        p = chosen(self.table, self.items)
        if p and QMessageBox.question(self, "SysNet Monitoring", T["bk_drop_here" if p["place"] == backup.HERE else "bk_drop_ask"].format(name=p["name"])) == QMessageBox.StandardButton.Yes:
            self.panel.drop_backup(p["id"])
            self.refresh()

    def start(self):
        p = chosen(self.table, self.items)
        if not p:
            return
        if p["what"] == backup.IMAGE and LINUX:
            image = backup.newest_image()
            if p["on"] and not block.read_options()["image"]:      # the password was not given when the plan was made
                self.panel.fit_image()
                return
            if not image or image.name + str(image.stat().st_mtime_ns) == p["source"]:      # a new one has to be made first
                if not p["on"]:
                    QMessageBox.information(self, "SysNet Monitoring", T["bk_image_on"])
                elif QMessageBox.question(self, "SysNet Monitoring", T["bk_image_now"]) == QMessageBox.StandardButton.Yes:
                    self.panel.plans.put({**p, "wish": True})      # and this plan takes it as soon as it is there
                    self.panel.root_step("image", "now")
                return
        self.panel.start_backup(p["id"])

    def go_on(self):
        if QMessageBox.question(self, "SysNet Monitoring", T["bk_resume_ask"]) == QMessageBox.StandardButton.Yes:
            self.panel.plans.paused = 0.0
            self.refresh()

    def install(self):
        panel = self.panel
        if QMessageBox.question(self, "SysNet Monitoring", T["bk_install_ask"].format(what=", ".join(self.need))) != QMessageBox.StandardButton.Yes:
            return
        panel.scanner_busy, panel.scanner_note, need = True, T["bk_installing"], set(self.need)

        def work():
            done = (True, "")
            if "proton-drive" in need:
                need.discard("proton-drive")
                try:
                    backup.fetch_proton()
                except backup.Trouble as e:
                    done = (False, e.detail or e.key)
            if not done[0] or not need:
                pass
            elif WIN:
                done = updates.install_winget([{"restic": "restic.restic", "rclone": "Rclone.Rclone"}[n] for n in need if n in ("restic", "rclone")], "install")
            else:
                for what in (["backup"] if need - {"rear"} else []) + (["image"] if "rear" in need else []):
                    done = block.ask_root("install", what, timeout=3600) if done[0] else done
            try:
                panel.tools_done.emit(*done)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()
        self.refresh()


class BackPage(Background):
    """What was backed up, and back again"""

    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.items, self.job, self.found = panel, [], "", []
        self.plan = QComboBox()
        self.plan.currentIndexChanged.connect(self.read)
        self.head = label("", A.TEXT.name())
        self.table = A.HistoryWindow._table(T["bk_back_cols"], stretch=1)
        self.back, self.again = button(T["bk_restore"], self.restore), button(T["check_again"], self.read)
        box, row, low = QVBoxLayout(self), QHBoxLayout(), QHBoxLayout()
        box.addWidget(label(T["bk_back_note"]))
        row.addWidget(self.plan, 1)
        row.addWidget(self.again)
        box.addLayout(row)
        box.addWidget(self.head)
        box.addWidget(self.table, 1)
        low.addStretch()
        low.addWidget(self.back)
        box.addLayout(low)

    def refresh(self, *_):
        plans = [p for p in self.panel.plans.listed() if not (p["what"] == backup.IMAGE and WIN)]
        if [p["id"] for p in plans] != [p["id"] for p in self.items]:
            self.items = plans
            self.plan.blockSignals(True)
            self.plan.clear()
            for p in plans:
                self.plan.addItem(f"{p['name']} · {target(p)}", p["id"])
            self.plan.blockSignals(False)
            self.read()
        self.back.setEnabled(bool(self.found) and not self.busy)

    def work(self) -> backup.Work | None:
        p = self.panel.plans.get(self.plan.currentData() or "")
        return backup.Work(p, self.panel.folder, self.panel.analyst.keys.get("backup-" + p["id"]) if p["secret"] else "") if p else None

    def read(self, *_):
        if self.busy:
            return
        self.found, self.job = [], "list"
        A.HistoryWindow._rows(self.table, [])
        self.head.setText(T["wait"] if self.plan.count() else T["bk_h_off"])
        if self.plan.count():
            def work():
                try:
                    with self.work() as w:
                        return w.snapshots()
                except backup.Trouble as e:
                    return e
            self.ask(work)

    def show_result(self, result):
        if isinstance(result, backup.Trouble):
            self.head.setText(T["bk_e_" + result.key].format(detail=result.detail))
        elif self.job == "list":
            self.found = result or []
            self.head.setText(T["bk_found"].format(n=len(self.found)) if self.found else T["bk_nothing"])
            A.HistoryWindow._rows(self.table, [[when(s["at"]), T["bk_current"] if s["name"] == "current" else s["name"]] for s in self.found])
            if self.found:
                self.table.selectRow(0)
        elif result:
            self.head.setText(T["bk_restored"].format(n=f"{result[0]:n}"))
            QDesktopServices.openUrl(A.QUrl.fromLocalFile(result[1]))
        self.back.setEnabled(bool(self.found))

    def restore(self):
        s = chosen(self.table, self.found)
        if not s or self.busy:
            return
        folder = QFileDialog.getExistingDirectory(self, T["bk_restore"], str(Path.home()))
        if not folder:
            return
        self.job = "back"
        self.head.setText(T["bk_restoring"])

        def work():
            try:
                with self.work() as w:
                    return w.restore(s["id"], folder), folder
            except backup.Trouble as e:
                return e
            except (OSError, shutil.Error) as e:
                return backup.Trouble("write", str(e))
        self.ask(work)
        self.back.setEnabled(False)


class BackupWindow(QDialog):
    def __init__(self, panel: A.Panel, tab: int = 0):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["bk_menu"])
        self.resize(1000, 560)
        self.tabs = QTabWidget()
        self.plans, self.back, self.snaps = self.pages = PlanPage(panel), BackPage(panel), SnapPage(panel)
        for name, page in zip(T["bk_tabs"].split("|"), self.pages):
            self.tabs.addTab(page, name)
        self.tabs.setCurrentIndex(tab)
        self.tabs.currentChanged.connect(self.refresh)
        box, row = QVBoxLayout(self), QHBoxLayout()
        box.addWidget(self.tabs)
        row.addStretch()
        row.addWidget(button(T["close"], self.close))
        box.addLayout(row)
        self._tick = A.timer(self, 1000)
        self._tick.timeout.connect(self.refresh)
        self._tick.start()
        self.refresh()

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)

    def refresh(self, *_):
        self.tabs.currentWidget().refresh()
