"""Window "Alarms and logs": signs of a break-in, which program reached for what, and the system's own log"""
from __future__ import annotations

import csv
import html
import os
import re
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QSplitter, QTabWidget, QTextBrowser, QVBoxLayout, QWidget

from . import ai, block, eventlog, eyes, ioc, net, persist, rules
from . import app as A
from .i18n import T, TEXTS
from .machinepages import Background
from .powerpage import button
from .probe import LINUX, WIN
from .qsafe import QMessageBox, plain

SHOWN = 1000
COLORS = {ioc.NOTE: A.DIM, ioc.WARN: A.MAYBE, ioc.DANGER: A.WARN}
TREASURE = ("passwords", "cookies", "ssh", "gpg", "keyring", "cloud", "wallet", "shadow")


def words(key: str) -> dict[str, str]:
    return dict(x.split("=", 1) for x in T[key].split("|"))


def when(moment: float) -> str:
    d = datetime.fromtimestamp(moment)
    return d.strftime("%H:%M:%S" if d.date() == datetime.now().date() else "%d.%m. %H:%M")


def fill(text: str, e: dict) -> str:
    """Only the known places are filled; the words come from outside and may hold braces themselves"""
    values = {"who": e.get("who") or "?", "what": shown(e), **(e.get("values") or {})}
    for k, v in values.items():
        text = text.replace("{" + k + "}", str(v))
    return text


def shown(e: dict) -> str:
    kind = (e.get("values") or {}).get("kind")
    return words("a_kinds").get(kind, e["what"]) if e["kind"] == "files" and kind else e["what"]


def title(e: dict) -> str:
    return e["title"] if e.get("title") else fill(T[f"i_{e['kind']}"], e) if f"i_{e['kind']}" in TEXTS else f"{e['kind']}: {e['who']}"


def detail(e: dict) -> str:
    """What the title does not say already"""
    told = e["what"] and e["what"] in title(e)
    return (e["more"] if told else e["what"]) or e["what"] or reason(e).split(". ")[0]


def reason(e: dict) -> str:
    return e["text"] if e.get("title") else fill(T[f"i_{e['kind']}_why"], e) if f"i_{e['kind']}_why" in TEXTS else ""


def note_label(key: str) -> QLabel:
    text = QLabel(T[key])
    text.setWordWrap(True)
    return text


class AlarmPage(QWidget):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.items, self._shown = panel, [], None
        self.head = QLabel()
        self.head.setWordWrap(True)
        self.head.setTextFormat(Qt.TextFormat.PlainText)
        self.blind = QLabel()
        self.blind.setWordWrap(True)
        self.more = button(T["view_button"], lambda: panel.set_view(True, self))
        self.view, self.search = QComboBox(), QLineEdit()
        self.view.addItems([T["g_all"], T["g_bad"]])
        self.view.currentIndexChanged.connect(self.refresh)
        self.search.setPlaceholderText(T["g_search"])
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.refresh)
        self.table = A.HistoryWindow._table(T["g_cols"], stretch=3)
        self.table.itemSelectionChanged.connect(self.explain)
        self.text = QTextBrowser()
        self.text.setOpenLinks(False)
        self.known, self.stop, self.act = button(T["g_known"], self.accept), button(T["g_block"], self.block), button(T["q_button"], self.end)
        self.ask, self.copy = button("", self.question), button(T["w_copy"], self.do_copy)
        self.hand = QCheckBox(T["g_own"])
        self.hand.setChecked(panel.cfg.value("ioc_hand", False, bool))
        self.hand.toggled.connect(lambda on: panel.cfg.setValue("ioc_hand", on))
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.text)
        split.setSizes([340, 190])
        box, row, sight, low = QVBoxLayout(self), QHBoxLayout(), QHBoxLayout(), QHBoxLayout()
        box.addWidget(note_label("g_note"))
        box.addWidget(self.head)
        sight.addWidget(self.blind, 1)
        sight.addWidget(self.more)
        box.addLayout(sight)
        row.addWidget(self.view)
        row.addWidget(self.search, 1)
        box.addLayout(row)
        box.addWidget(split, 1)
        for w in (self.known, self.act, self.stop, self.ask, self.copy):
            low.addWidget(w)
        low.addStretch()
        low.addWidget(self.hand)
        low.addWidget(button(T["w_forget"], self.forget))
        box.addLayout(low)

    def refresh(self, *_):
        guard = self.panel.watchman
        day = guard.alarms.listed(time.time() - 86400)
        count = {n: sum(e["level"] == n for e in day) for n in (ioc.NOTE, ioc.WARN, ioc.DANGER)}
        bad = count[ioc.DANGER] + count[ioc.WARN]
        self.head.setText(T["g_count"].format(danger=count[ioc.DANGER], warn=count[ioc.WARN], note=count[ioc.NOTE]) if day else T["g_calm"])
        self.head.setStyleSheet(f"color: {(A.WARN if count[ioc.DANGER] else A.MAYBE if bad else A.GOOD).name()}; font-size: 14px; font-weight: 600;")
        blind = WIN or LINUX and not guard.sees_commands
        self.blind.setVisible(blind)
        self.blind.setText(T["g_windows" if WIN else "g_blind"])
        self.more.setVisible(blind and block.supported())
        word = self.search.text().strip().lower()
        found = [e for e in guard.alarms.listed(least=ioc.WARN if self.view.currentIndex() else ioc.NOTE)
                 if not word or any(word in t.lower() for t in (title(e), e["what"], e["more"], e["attack"], e["who"]))][:SHOWN]
        rows = [[when(e["last"]), "● " + T[f"g_{e['level']}"], title(e), detail(e), e["attack"], f"{e['count']:n}"] for e in found]
        chosen = self.chosen()
        if rows != self._shown:
            self._shown = rows
            self.items = found
            self.table.blockSignals(True)
            A.HistoryWindow._rows(self.table, rows)
            for y, e in enumerate(found):
                self.table.item(y, 1).setForeground(COLORS[e["level"]])
                self.table.item(y, 3).setToolTip(plain(e["what"]))
            self.table.blockSignals(False)
            keys = [(e["at"], e["key"]) for e in found]
            if found:
                self.table.selectRow(keys.index((chosen["at"], chosen["key"])) if chosen and (chosen["at"], chosen["key"]) in keys else 0)
        self.items = found
        self.explain()

    def chosen(self) -> dict | None:
        rows = self.table.selectionModel().selectedRows()
        return self.items[rows[0].row()] if rows and rows[0].row() < len(self.items) else None

    def address(self, e: dict | None) -> str:
        if not e or e["kind"] not in ("c2", "port", "mining", "irc", "loose", "lolbin", "revshell", "upload", "risk"):
            return ""
        text = e["what"].split(" ")[0]
        host = text.rpartition(":")[0].strip("[]") if text.count(":") == 1 or text.startswith("[") else text
        try:
            return block.parse_target(host)[1] if block.parse_target(host)[0] == "ip" else ""
        except ValueError:
            return ""

    def explain(self):
        e = self.chosen()
        accepted = bool(e) and e["key"] in self.panel.watchman.alarms.known
        self.known.setEnabled(bool(e))
        self.known.setText(T["g_unknown" if accepted else "g_known"])
        self.copy.setEnabled(bool(e))
        self.stop.setVisible(block.supported())
        self.act.setEnabled(bool(e) and bool(e.get("pid") or e.get("exe") or e["kind"] in ("malware", "suspect")))
        self.stop.setEnabled(bool(self.address(e)) and not self.panel.block_busy)
        self.ask.setText(T["g_ask"].format(name=ai.PROVIDERS[self.panel.ai_provider]["name"]))
        self.ask.setVisible(self.panel.ai_connected())
        self.ask.setEnabled(not self.panel.analyst.busy)
        place = self.text.verticalScrollBar().value()
        self.text.setHtml(self.describe(e, accepted) if e else "")
        self.text.verticalScrollBar().setValue(place)

    @staticmethod
    def describe(e: dict, accepted=False) -> str:
        def row(name, value, code=False):
            return f"<tr><td style='color:{A.DIM.name()}; padding-right:16px'>{html.escape(name)}</td><td>{'<code>' if code else ''}{html.escape(value)}{'</code>' if code else ''}</td></tr>" if value else ""
        level = e["level"]
        out = [f"<p style='font-size:15px; font-weight:600; color:{COLORS[level].name() if level > 1 else A.TEXT.name()}'>{html.escape(title(e))}</p>", f"<p>{html.escape(reason(e))}</p>"]
        out.append("<table cellspacing='3'>" + row(T["g_command"], e["what"] if e["what"] != reason(e) else "", True) + row(T["d_file" if re.match(r"/|[A-Za-z]:\\", e["more"]) else "g_from"], e["more"]) +
                   row("MITRE ATT&CK", e["attack"]) + row(T["last_day"] if e["count"] > 1 else "", f"{when(e['at'])} – {when(e['last'])}, {T['a_times'].format(n=e['count'])}" if e["count"] > 1 else "") + "</table>")
        for what, error in e.get("done") or []:
            if f"q_{what}" in TEXTS and (not error or f"q_{error}" in TEXTS or f"v_{error}" in TEXTS):
                text = T[f"q_{what}"] + (f" {T['q_failed']} {T['q_' + error] if 'q_' + error in TEXTS else T['v_' + error]}" if error else "")
                out.append(f"<p style='color:{(A.MAYBE if error else A.GOOD).name()}'>{html.escape(text)}</p>")
        if e.get("hand"):
            out.append(f"<p>{html.escape(T['g_hand'])}</p>")
        elif accepted:
            out.append(f"<p>{html.escape(T['g_accepted'])}</p>")
        elif level > ioc.NOTE and e["kind"] not in ("ram", "lowram", "cpu", "heat", "disk", "vpn"):
            out.append(f"<p style='color:{A.MAYBE.name()}'>{html.escape(T['g_todo'])}</p>")
        return "".join(out)

    def accept(self):
        if e := self.chosen():
            self.panel.watchman.alarms.accept(e["key"], e["key"] not in self.panel.watchman.alarms.known)
            self._shown = None
            self.refresh()
            self.panel.update()

    def block(self):
        if target := self.address(self.chosen()):
            self.panel.show_blocks(target)

    def end(self):
        e = self.chosen()
        if not e:
            return
        if e["kind"] in ("malware", "suspect"):
            self.panel.show_protection(0)
        elif QMessageBox.question(self, "SysNet Monitoring", T["q_ask"].format(who=e["who"] or e.get("exe", ""))) == QMessageBox.StandardButton.Yes:
            self.panel.act_on(e)

    def question(self):
        self.panel.show_ai()
        self.panel.start_analysis()

    def do_copy(self):
        if e := self.chosen():
            QApplication.clipboard().setText("\n".join(x for x in (f"{datetime.fromtimestamp(e['last']):%Y-%m-%d %H:%M:%S}  {title(e)}", e["what"], e["more"], e["attack"]) if x))

    def forget(self):
        if QMessageBox.question(self, "SysNet Monitoring", T["w_forget_ask"]) == QMessageBox.StandardButton.Yes:
            self.panel.watchman.alarms.clear()
            self._shown = None
            self.refresh()
            self.panel.update()


class AccessPage(Background):
    """Everything that is known about one program, in one line"""
    PERIODS = (("last_day", 86400), ("last_week", 7 * 86400), ("last_month", 30 * 86400))

    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.names, self.table_of, self._rows = panel, [], {}, None
        self.period, self.search = QComboBox(), QLineEdit()
        for key, seconds in self.PERIODS:
            self.period.addItem(T[key], seconds)
        self.period.currentIndexChanged.connect(self.refresh)
        self.search.setPlaceholderText(T["w_search"])
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.show_table)
        self.table = A.HistoryWindow._table(T["a_cols"], stretch=6)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)          # long texts wrap
        self.table.itemSelectionChanged.connect(self.show_lines)
        self.head = QLabel(T["a_pick"])
        self.head.setTextFormat(Qt.TextFormat.PlainText)
        self.head.setStyleSheet("color: #eef2f7; font-weight: 600;")
        self.lines = A.HistoryWindow._table(T["a_line_cols"], stretch=2)
        self.blind = QLabel(T["g_windows" if WIN else "g_blind"])
        self.blind.setWordWrap(True)
        top, low, split = QWidget(), QWidget(), QSplitter(Qt.Orientation.Vertical)
        for w, parts in ((top, (self.table,)), (low, (self.head, self.lines))):
            inner = QVBoxLayout(w)
            inner.setContentsMargins(0, 0, 0, 0)
            for p in parts:
                inner.addWidget(p)
            split.addWidget(w)
        split.setSizes([330, 220])
        box, row = QVBoxLayout(self), QHBoxLayout()
        box.addWidget(note_label("a_note"))
        box.addWidget(self.blind)
        row.addWidget(self.period)
        row.addWidget(self.search, 1)
        box.addLayout(row)
        box.addWidget(split, 1)

    def refresh(self, *_):
        since = time.time() - self.period.currentData()
        self.blind.setVisible(WIN or not self.panel.watchman.sees_files)
        self.ask(lambda: self.collect(since))

    def collect(self, since: float) -> dict[str, dict]:
        """program -> {"last", "net": (places, down, up), "camera", "mic", "location", "files": {kind: times}, "odd", "start", "lines": [(time, what, details, odd)]}"""
        p, out = self.panel, {}

        def card(name: str) -> dict:
            return out.setdefault(name, {"last": 0.0, "net": None, "camera": 0, "mic": 0, "location": 0, "files": {}, "odd": 0, "start": False, "lines": []})
        places: dict[str, list[str]] = {}
        for x in p.flow_log.top("site", since, most=3000):
            for app in x["apps"]:
                if len(box := places.setdefault(app, [])) < 8:
                    box.append(x["key"])
        for r in p.flow_log.top("app", since, most=400):
            c = card(r["key"] or T["nameless"])
            c["net"], c["last"] = (r["ips"], r["down"], r["up"]), max(c["last"], r["last"])
            c["lines"].append((r["last"], T["a_net"], f"{r['count']:n} → {', '.join(places.get(r['key'], []))}", 0))
        for e in p.programs.entries():
            if e["first"] >= since:
                card(e["name"])["lines"].append((e["first"], T["a_first"], e.get("exe", ""), 0))
        kinds = words("a_kinds")
        for e in p.watchman.access.listed(since):
            c = card(e["app"])
            c["files"][e["kind"]] = c["files"].get(e["kind"], 0) + round(e["count"])
            c["odd"], c["last"] = max(c["odd"], int(e.get("odd") or 0)), max(c["last"], e["last"])
            c["lines"].append((e["last"], kinds.get(e["kind"], e["kind"]), f"{e['path']}  ·  {T['a_times'].format(n=round(e['count']))}" + (f"  ·  {e['script']}" if e["script"] else ""), int(e.get("odd") or 0)))
        names = {"camera": "w_camera", "mic": "w_mic", "location": "a_location", "contacts": "a_contacts", "screen": "a_screen"}
        seen = [(e["kind"], e["name"], e["at"], e.get("end") or 0) for e in p.watch.listed("camera", "mic") if e["at"] >= since]
        for kind, name, start, end in [*seen, *(x for x in eyes.consents() if x[2] >= since and x[0] in names and (x[0] not in ("camera", "mic")))]:
            c = card(name)
            if kind in c:
                c[kind] += 1
            c["last"] = max(c["last"], start)
            c["lines"].append((start, T[names[kind]], f"– {when(end)}" if end else T["w_running"], 0))
        starts = [e for _, e in p.watch.starts() if e["kind"] in ("autostart", "service", "run", "winservice", "task", "timer", "cron")]
        for name, c in out.items():
            short = block.plain_name(name)
            if len(short) > 2 and (e := next((e for e in starts if short in {block.plain_name(w) for w in e["does"].split()[:6]}), None)):
                c["start"] = True
                c["lines"].append((e.get("first", 0), T["a_cols"].split("|")[7], e["name"], int(persist.odd(e))))
        return out

    def show_result(self, result):
        if result is not None:
            self.table_of = result
            self.show_table()

    def show_table(self, *_):
        word, kinds = self.search.text().strip().lower(), words("a_kinds")
        found = sorted(((n, c) for n, c in self.table_of.items() if not word or word in n.lower() or any(word in f"{w} {d}".lower() for _, w, d, _ in c["lines"])),
                       key=lambda x: (-x[1]["odd"], -x[1]["last"]))[:SHOWN]
        rows = []
        for name, c in found:
            places = T["a_sites"].format(n=c["net"][0], down=net.human_size(c["net"][1]), up=net.human_size(c["net"][2])) if c["net"] else "—"
            rows.append([name, when(c["last"]) if c["last"] else "—", places, *(T["a_times"].format(n=c[k]) if c[k] else "—" for k in ("camera", "mic", "location")),
                         ", ".join(f"{kinds.get(k, k)}" + (f" ({n})" if n > 1 else "") for k, n in c["files"].items()) + (f"  ⚠ {T['a_odd']}" if c["odd"] > 1 else "") or "—", T["w_yes"] if c["start"] else ""])
        if rows == self._rows:
            return
        y = self.table.currentRow()
        chosen = self.names[y] if 0 <= y < len(self.names) else ""
        self._rows, self.names = rows, [n for n, _ in found]
        A.HistoryWindow._rows(self.table, rows)
        for i, (_, c) in enumerate(found):
            for x, hot in ((3, c["camera"]), (4, c["mic"]), (6, c["odd"])):
                if hot:
                    self.table.item(i, x).setForeground(A.WARN if x == 6 and c["odd"] > 1 else A.MAYBE)
        if rows:
            self.table.selectRow(self.names.index(chosen) if chosen in self.names else 0)
        self.show_lines()

    def show_lines(self):
        y = self.table.currentRow()
        name = self.names[y] if 0 <= y < len(self.names) else ""
        self.head.setText(T["a_line"].format(app=name) if name else T["a_pick"] if self.names else T["a_none"])
        lines = sorted(self.table_of.get(name, {}).get("lines", []), key=lambda x: -x[0])[:SHOWN]
        A.HistoryWindow._rows(self.lines, [[when(t) if t else "—", what, details] for t, what, details, _ in lines])
        for i, (*_, odd) in enumerate(lines):
            if odd > 1:
                self.lines.item(i, 1).setForeground(A.WARN)


class LogPage(Background):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.events, self.items = panel, [], []
        self.view, self.period, self.search = QComboBox(), QComboBox(), QLineEdit()
        self.view.addItems(T["e_views"].split("|"))
        self.parts = QListWidget()
        self.parts.setFixedWidth(170)
        self.parts.setStyleSheet("QListWidget { background: #10141c; color: #c9d3e0; border: 1px solid #2b3446; outline: none; } QListWidget::item { padding: 6px 8px; } QListWidget::item:selected { background: #27324a; color: #eef2f7; }")
        for name in eventlog.PARTS:
            item = QListWidgetItem(T["l_" + name])
            item.setData(Qt.ItemDataRole.UserRole, name)
            self.parts.addItem(item)
        self.parts.setCurrentRow(0)
        self.parts.currentRowChanged.connect(self.turn_part)
        for key, seconds in (("last_hour", 3600), ("last_day", 86400), ("last_week", 7 * 86400), ("last_month", 30 * 86400)):
            self.period.addItem(T[key], seconds)
        self.period.setCurrentIndex(1)
        self.view.currentIndexChanged.connect(self.refresh)
        self.period.currentIndexChanged.connect(self.refresh)
        self.search.setPlaceholderText(T["e_search"])
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.show_table)
        self.head, self.rights = QLabel(T["wait"]), QLabel()
        for w in (self.head, self.rights):
            w.setWordWrap(True)
            w.setTextFormat(Qt.TextFormat.PlainText)
        self.head.setStyleSheet("color: #eef2f7;")
        self.rights.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.rights.setVisible(not eventlog.allowed())
        self.rights.setText(T["e_admin"] if WIN else T["e_rights"] + "\nsudo usermod -aG systemd-journal $USER")
        self.table = A.HistoryWindow._table(T["e_cols"], stretch=3)
        self.table.itemSelectionChanged.connect(self.explain)
        self.text = QTextBrowser()
        self.text.setOpenLinks(False)
        self.again = button(T["check_again"], self.refresh)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.text)
        split.setSizes([390, 130])
        box, row, low = QVBoxLayout(self), QHBoxLayout(), QHBoxLayout()
        box.addWidget(note_label("e_note"))
        box.addWidget(self.rights)
        for w in (self.view, self.period, self.again):
            row.addWidget(w)
        row.addWidget(self.search, 1)
        box.addLayout(row)
        box.addWidget(self.head)
        middle = QHBoxLayout()
        middle.addWidget(self.parts)
        middle.addWidget(split, 1)
        box.addLayout(middle, 1)
        self.make = button(T["r_from"], self.make_rule)
        low.addWidget(self.make)
        low.addWidget(button(T["e_save"], self.save))
        low.addStretch()
        box.addLayout(low)

    def turn_part(self, *_):
        """In a part of the log everything is shown at first"""
        if self.parts.currentRow() and self.view.currentIndex() == 0:
            self.view.setCurrentIndex(self.view.count() - 1)      # reads anew by itself
        else:
            self.refresh()

    def refresh(self, *_):
        view, seconds = self.view.currentIndex(), self.period.currentData()
        part = self.parts.currentItem().data(Qt.ItemDataRole.UserRole)
        self.wanted = (view, seconds, part)
        if self.busy:
            return
        self.again.setEnabled(False)
        self.head.setText(T["wait"])
        wanted = self.wanted
        level = {1: eventlog.ERROR, 2: eventlog.WARNING}.get(view, eventlog.INFO)

        def work():
            if view == 0 and part == "all":
                return wanted, eventlog.security(seconds)
            found = eventlog.read(seconds, level) if part == "all" else eventlog.part(part, seconds, level)
            return wanted, [e for e in found if view or (m := eventlog.explain(e)) and m.attack]
        self.ask(work)

    def show_result(self, result):
        self.again.setEnabled(True)
        if result and result[0] != self.wanted:             # chosen anew meanwhile
            self.refresh()
            return
        self.events = result[1] if result else []
        self.show_table()

    def show_table(self, *_):
        word, levels = self.search.text().strip().lower(), T["e_levels"].split("|")
        self.items = [e for e in self.events if not word or word in e.text.lower() or word in e.source.lower() or word == str(e.id)][:SHOWN]
        rows, marks = [], []
        security = 0
        for y, e in enumerate(self.items):
            m = eventlog.explain(e)
            security += bool(m and m.attack)
            if m:
                marks.append((y, m))
            rows.append([when(e.time), "● " + levels[e.level - 1], e.source + (f" · {e.id}" if e.id else ""), e.text[:300], T[f"e_{m.key}"].split("|")[0] if m else ""])
        self.head.setText(T["e_sum"].format(n=len(self.items), bad=sum(e.level <= 2 for e in self.items), warn=sum(e.level == 3 for e in self.items), sec=security) if rows else T["a_none"])
        self.table.blockSignals(True)
        A.HistoryWindow._rows(self.table, rows)
        for y, e in enumerate(self.items):
            self.table.item(y, 1).setForeground(A.WARN if e.level <= 2 else A.MAYBE if e.level == 3 else A.DIM)
        for y, m in marks:
            self.table.item(y, 4).setForeground(A.MAYBE if m.attack else A.DOWN)
        self.table.blockSignals(False)
        if rows:
            self.table.selectRow(0)
        self.explain()

    def chosen(self) -> eventlog.Event | None:
        rows = self.table.selectionModel().selectedRows()
        return self.items[rows[0].row()] if rows and rows[0].row() < len(self.items) else None

    def make_rule(self):
        from .rulepage import RuleDialog
        if not (e := self.chosen()):
            return
        m = eventlog.explain(e)
        d = RuleDialog(self.panel, rules.from_entry(e.source, e.id, e.text, T[f"e_{m.key}"].split("|")[0] if m else e.source))
        if d.exec() == QDialog.DialogCode.Accepted:
            self.panel.rules.put(d.rule)
        d.deleteLater()

    def explain(self):
        e = self.chosen()
        self.make.setEnabled(bool(e))
        if not e:
            self.text.setHtml("")
            return
        m = eventlog.explain(e)
        name, why = T[f"e_{m.key}"].split("|", 1) if m else ("", T["e_unknown"])
        self.text.setHtml((f"<p style='font-size:14px; font-weight:600; color:{A.TEXT.name()}'>{html.escape(name)}</p>" if name else "") + f"<p>{html.escape(why)}"
                          + (f" <span style='color:{A.MAYBE.name()}'>{html.escape(T['e_trace'])}</span>" if m and m.attack else "") + "</p>"
                          f"<p><code>{html.escape(datetime.fromtimestamp(e.time).strftime('%Y-%m-%d %H:%M:%S'))}  {html.escape(e.source)}{f' {e.id}' if e.id else ''}: {html.escape(e.text)}</code></p>")

    def save(self):
        start = Path.home() / f"sysnet-events-{datetime.now():%Y-%m-%d}.csv"
        path, _ = QFileDialog.getSaveFileName(self, "SysNet Monitoring", str(start), "CSV (*.csv)")
        if not path:
            return
        try:
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8-sig", newline="") as f:
                out = csv.writer(f, delimiter=";")
                out.writerow(["time", "level", "source", "id", "log", "message", "meaning"])
                for e in self.items:
                    m = eventlog.explain(e)
                    out.writerow([datetime.fromtimestamp(e.time).isoformat(timespec="seconds"), ("critical", "error", "warning", "info")[e.level - 1],
                                  *("'" + x if x[:1] in "=+-@" else x for x in (e.source, str(e.id or ""), e.log, e.text)), T[f"e_{m.key}"].split("|")[0] if m else ""])
        except OSError as e:
            QMessageBox.warning(self, "SysNet Monitoring", str(e))


class AlarmWindow(QDialog):
    def __init__(self, panel: A.Panel, tab: int = 0):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["g_menu"])
        self.resize(1080, 720)
        self.tabs = QTabWidget()
        from .rulepage import RulePage
        self.alarms, self.access, self.log, self.rules = self.pages = AlarmPage(panel), AccessPage(panel), LogPage(panel), RulePage(panel)
        for name, page in zip(T["g_tabs"].split("|"), self.pages):
            self.tabs.addTab(page, name)
        self._opened = set()
        self.tabs.setCurrentIndex(tab)
        self.tabs.currentChanged.connect(self.turn)
        box, row = QVBoxLayout(self), QHBoxLayout()
        box.addWidget(self.tabs)
        row.addStretch()
        row.addWidget(button(T["close"], self.close))
        box.addLayout(row)
        self._tick, self._n = A.timer(self, 3000), 0
        self._tick.timeout.connect(self.refresh)
        self._tick.start()
        self.turn()

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)

    def turn(self, *_):
        page = self.tabs.currentWidget()
        if page is not self.log or page not in self._opened:       # the log is read only when asked
            page.refresh()
        self._opened.add(page)
        if page is self.alarms:
            self.panel.watchman.alarms.see()
            self.panel.update()

    def refresh(self):
        self._n += 1
        page = self.tabs.currentWidget()
        if page is self.rules:
            page.refresh()
        elif page is self.alarms:
            page.refresh()
            if self.isActiveWindow():
                self.panel.watchman.alarms.see()
        elif page is self.access and self._n % 5 == 0:
            page.refresh()
