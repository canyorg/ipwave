"""Window "Security watch": what starts by itself, camera and microphone, USB, logins"""
from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QCheckBox, QComboBox, QDialog, QHBoxLayout, QLabel, QLineEdit, QTableWidget, QTabWidget, QVBoxLayout, QWidget

from . import app as A
from . import logins, persist
from .i18n import T
from .powerpage import button
from .probe import WIN
from .qsafe import QMessageBox, plain
from .reports import hours

SHOWN = 1000


def words(key: str) -> dict[str, str]:
    """"a=b|c=d" as a dictionary"""
    return dict(x.split("=", 1) for x in T[key].split("|"))


def when(moment: float) -> str:
    return datetime.fromtimestamp(moment).strftime("%d.%m.%Y %H:%M")


def length(e: dict) -> str:
    if not e.get("end"):
        return T["w_running"]
    gone = e["end"] - e["at"]
    return T["w_short"] if gone < 60 else hours(gone / 3600)


class WatchWindow(QDialog):
    def __init__(self, panel: A.Panel, tab: int = 0):
        super().__init__()
        self.panel, self.keys, self.items, self.shown = panel, [], [], {}
        self.setWindowTitle("SysNet Monitoring — " + T["w_menu"].rstrip("…"))
        self.resize(1000, 640)
        self.tabs = QTabWidget()
        for name, make in zip(T["w_tabs"].split("|"), (self._start_tab, self._eyes_tab, self._usb_tab, self._login_tab)):
            self.tabs.addTab(make(), name)
        self.tabs.setCurrentIndex(tab)
        self.tabs.currentChanged.connect(self.fill)
        box, row = QVBoxLayout(self), QHBoxLayout()
        box.addWidget(self.tabs)
        row.addStretch()
        row.addWidget(button(T["close"], self.close))
        box.addLayout(row)
        self._tick = A.timer(self, 5000)
        self._tick.timeout.connect(self.fill)
        self._tick.start()
        self.fill()

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)

    def page(self, note: str, table: QTableWidget, alert: str, kinds: tuple[str, ...], extra=()) -> tuple[QWidget, QLabel]:
        """Explanation, what is going on, table, and below: tell me, buttons, delete"""
        page, head, text = QWidget(), QLabel(), QLabel(T[note])
        text.setWordWrap(True)
        head.setWordWrap(True)
        head.setStyleSheet("color: #eef2f7;")
        head.setTextFormat(Qt.TextFormat.PlainText)
        tell = QCheckBox(T["w_tell"])
        tell.setChecked(self.panel.tells(alert))
        tell.toggled.connect(lambda on: self.panel.set_tell(alert, on))
        box, low = QVBoxLayout(page), QHBoxLayout()
        for w in (text, head, table):
            box.addWidget(w, 1 if w is table else 0)
        low.addWidget(tell)
        low.addStretch()
        for b in extra:
            low.addWidget(b)
        low.addWidget(button(T["w_forget"], lambda: self.forget(*kinds)))
        box.addLayout(low)
        return page, head

    def forget(self, *kinds):
        if QMessageBox.question(self, "SysNet Monitoring", T["w_forget_ask"]) == QMessageBox.StandardButton.Yes:
            self.panel.watch.clear(*kinds)
            self.fill()

    def fill(self, *_):
        (self.fill_starts, self.fill_eyes, self.fill_usb, self.fill_logins)[self.tabs.currentIndex()]()

    def put(self, table: QTableWidget, rows: list[list[str]], marks=()):
        """Only when something changed, so that the selection stays; marks: (row, column, color)"""
        if self.shown.get(table) == (rows, list(marks)):
            return
        self.shown[table] = (rows, list(marks))
        A.HistoryWindow._rows(table, rows)
        for y, x, color in marks:
            table.item(y, x).setForeground(color)
        for y, row in enumerate(rows):
            for x, text in enumerate(row):
                if len(text) > 40:
                    table.item(y, x).setToolTip(plain(text))

    # -- what starts by itself

    def _start_tab(self):
        self.now, self.past = A.HistoryWindow._table(T["w_start_cols"], stretch=3), A.HistoryWindow._table(T["w_past_cols"], stretch=4)
        self.now.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.now.itemSelectionChanged.connect(self.name_buttons)
        self.now.cellDoubleClicked.connect(lambda y, _: self.show_start(y))
        self.accept, self.copy = button(T["w_accept"], self.do_accept), button(T["w_copy"], self.do_copy)
        page, self.start_head = self.page("w_start_note", self.now, "starts", ("start",), (self.copy, self.accept))
        self.view, self.search = QComboBox(), QLineEdit()
        self.view.addItems([T["w_now"], T["w_past"]])
        self.view.currentIndexChanged.connect(self.fill_starts)
        self.search.setPlaceholderText(T["w_search"])
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.fill_starts)
        row = QHBoxLayout()
        row.addWidget(self.view)
        row.addWidget(self.search, 1)
        page.layout().insertLayout(2, row)
        page.layout().insertWidget(4, self.past, 1)
        return page

    def fill_starts(self, *_):
        past, word, kinds = self.view.currentIndex() == 1, self.search.text().strip().lower(), words("w_kinds")
        self.now.setVisible(not past)
        self.past.setVisible(past)
        everything = self.panel.watch.starts()
        new = sum(bool(e.get("new")) for _, e in everything)
        self.start_head.setText(T["w_counts"].format(n=len(everything), new=new, odd=sum(persist.odd(e) for _, e in everything)) if everything else T["w_learning"])

        def fits(*texts):
            return not word or any(word in t.lower() for t in texts)
        if past:
            found = [e for e in self.panel.watch.listed("start") if fits(e["name"], e.get("more", ""))][:SHOWN]
            self.put(self.past, [[when(e["at"]), T["w_" + e["what"]] if e["what"] in ("new", "changed", "gone") else e["what"],
                                  kinds.get(str(e.get("sort")), ""), e["name"], e.get("more", "")] for e in found],
                     [(y, 1, A.MAYBE) for y, e in enumerate(found) if e.get("new")])
        else:
            found = [(k, e) for k, e in everything if fits(e["name"], e["does"], e["file"], e.get("package", ""), persist.ATTACK.get(e["kind"], ""))][:SHOWN]
            self.keys, self.items = [k for k, _ in found], [e for _, e in found]
            first = min((e.get("first", 0) for _, e in everything), default=0)
            rows, marks = [], []
            for y, e in enumerate(self.items):
                state = T["w_new"] if e.get("new") else T["w_odd"] if persist.odd(e) else ""
                if state:
                    marks.append((y, 0, A.WARN if persist.odd(e) else A.MAYBE))
                rows.append([state, kinds.get(e["kind"], e["kind"]), e["name"], e["does"] or e["file"], e.get("package", "") or "—", persist.ATTACK.get(e["kind"], ""),
                             T["w_before"] if e.get("first", 0) <= first + 1 else when(e["first"])])
            self.put(self.now, rows, marks)
        self.name_buttons()

    def chosen(self) -> list[int]:
        return sorted({i.row() for i in self.now.selectedItems() if i.row() < len(self.items)}) if not self.view.currentIndex() else []

    def name_buttons(self):
        rows = self.chosen()
        self.accept.setEnabled(any(self.items[y].get("new") for y in rows))
        self.copy.setEnabled(bool(rows))

    def do_accept(self):
        self.panel.watch.accept([self.keys[y] for y in self.chosen()])
        self.fill_starts()

    def do_copy(self):
        QApplication.clipboard().setText("\n\n".join(f"{self.items[y]['name']}\n{self.items[y]['file']}\n{self.items[y]['does']}".strip() for y in self.chosen()))

    def show_start(self, y: int):
        if y < len(self.items):
            e = self.items[y]
            QMessageBox.information(self, e["name"][:60], "\n\n".join(x for x in (
                f"{words('w_kinds').get(e['kind'], e['kind'])}  ·  ATT&CK {persist.ATTACK.get(e['kind'], '—')}", e["does"], e["file"],
                f"{T['d_package']}: {e.get('package') or '—'}", T["w_start_hint"] if e.get("new") else "") if x))

    # -- camera and microphone

    def _eyes_tab(self):
        self.eyes = A.HistoryWindow._table(T["w_eyes_cols"], stretch=2)
        page, self.eyes_head = self.page("w_eyes_note", self.eyes, "eyes", ("camera", "mic"))
        return page

    def fill_eyes(self):
        using = ", ".join(f"{name} ({T['w_' + kind]})" for kind, name in sorted(self.panel.watch.using))
        self.eyes_head.setText(T["w_eyes_now"].format(list=using) if using else T["w_eyes_none"])
        found = self.panel.watch.listed("camera", "mic")[:SHOWN]
        self.put(self.eyes, [[when(e["at"]), T["w_" + e["kind"]], e["name"], length(e), T["w_yes"] if e.get("new") else ""] for e in found],
                 [(y, 3, A.MAYBE) for y, e in enumerate(found) if not e.get("end")])

    # -- USB

    def _usb_tab(self):
        self.usb = A.HistoryWindow._table(T["w_usb_cols"], stretch=2)
        page, self.usb_head = self.page("w_usb_note", self.usb, "usb", ("usb",))
        return page

    def fill_usb(self):
        kinds = words("w_usb_kinds")

        def name(text: str) -> str:
            return ", ".join(kinds.get(k, k) for k in text.split(", ") if k)
        now = self.panel.watch.plugged().values()
        self.usb_head.setText(T["w_usb_now"].format(list=", ".join(d["name"] + (f" ({name(', '.join(d['kinds']))})" if d["kinds"] else "") for d in now)) if now else T["w_usb_none"])
        found = self.panel.watch.listed("usb")[:SHOWN]
        self.put(self.usb, [[when(e["at"]), T["w_in" if e["what"] == "in" else "w_out"], e["name"], name(e.get("more", "")), str(e.get("id", "")), T["w_yes"] if e.get("new") else ""]
                            for e in found], [(y, 3, A.MAYBE) for y, e in enumerate(found) if e.get("new") and "keyboard" in e.get("more", "")])

    # -- logins

    def _login_tab(self):
        self.logins = A.HistoryWindow._table(T["w_login_cols"], stretch=3)
        page, self.login_head = self.page("w_login_note", self.logins, "logins", ("login",))
        self.login_head.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        return page

    def fill_logins(self):
        found, ways = self.panel.watch.listed("login"), words("w_ways")
        if WIN:
            self.login_head.setText(T["w_login_windows"])
        elif logins.supported() and not logins.allowed():
            self.login_head.setText(T["w_login_rights"] + "\nsudo usermod -aG systemd-journal $USER")
        else:
            recent = [e for e in found if e["at"] > datetime.now().timestamp() - 30 * 86400]
            self.login_head.setText(T["w_login_sum"].format(wrong=sum(e["what"] == "wrong" for e in recent), ok=sum(e["what"] == "ok" for e in recent)))
        found = found[:SHOWN]
        self.put(self.logins, [[when(e["at"]), T["w_ok" if e["what"] == "ok" else "w_wrong"], ways.get(str(e.get("way")), ""), e["name"], e.get("more", "") or "—"] for e in found],
                 [(y, 1, A.GOOD if e["what"] == "ok" else A.MAYBE) for y, e in enumerate(found)])
