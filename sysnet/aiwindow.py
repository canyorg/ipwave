"""Window for the optional analysis by Claude or ChatGPT: settings, reports, what is sent."""
from __future__ import annotations

import html
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDialog, QHBoxLayout, QLabel, QLineEdit, QPushButton,
                               QTableWidget, QTableWidgetItem, QTextBrowser, QVBoxLayout)

from . import ai, risk
from .app import AI_HOURS, GOOD, HOUR_CHOICES, MAYBE, WARN, HistoryWindow
from .i18n import T
from .qsafe import plain


def report_html(entry: dict) -> str:
    """Everything from the AI is escaped: it is text, never markup."""
    def text(s):
        return html.escape(s).replace("\n", "<br>")

    out = []
    if entry.get("grade") is not None:
        n = round(entry["grade"])
        color = GOOD if n >= 75 else MAYBE if n >= 50 else WARN
        verdict = (entry.get("attack") or {}).get("verdict")
        tone = {"none": GOOD, "unclear": MAYBE, "likely": WARN}.get(verdict)
        out.append(f'<table cellspacing="0" cellpadding="0"><tr><td style="font-size:34px; font-weight:700; color:{color.name()}; padding-right:16px">{n}<span style="font-size:15px; color:#8b97a8">/100</span></td>'
                   f'<td style="vertical-align:middle"><b>{T["ai_grade"]}</b><br>{text(entry.get("grade_why", ""))}</td></tr></table>')
        if tone:
            out.append(f'<p style="font-size:15px; font-weight:600; margin-top:14px; color:{tone.name()}">{T["ai_attack"]} {T["ai_attack_" + verdict]}</p><p>{text(entry["attack"].get("text", ""))}</p>')
    if not entry["problems"]:
        out.append(f'<p style="font-size:16px; font-weight:600; color:{GOOD.name()}">{T["ai_good"]}</p>')
    out.append(f'<p>{text(entry["summary"])}</p>')
    if entry.get("history"):
        out.append(f'<p style="font-size:15px; font-weight:600; margin-top:14px">{T["ai_history"]}</p>'
                   f'<p>{text(entry["history"])}</p>')
    for p in entry["problems"]:
        out.append(f'<p style="font-size:15px; font-weight:600; margin-top:14px; color:{risk.color(p["severity"])}">'
                   f'● {p["severity"]}/10 &nbsp; {text(p["title"])}'
                   + (f'<span style="font-size:12px; font-weight:400; color:#8b97a8"> &nbsp; {T["ai_" + p["confidence"]]}</span>'
                      if p.get("confidence") in ("low", "medium", "high") else "") + "</p>")
        for key, name in (("why", "ai_why"), ("evidence", "ai_evidence"), ("technique", "ai_technique")):
            if p.get(key):
                out.append(f'<p><b>{T[name]}:</b> {text(p[key])}</p>')
        for key in ("verify", "fix"):
            if p.get(key):
                out.append(f'<p style="margin-bottom:0"><b>{T["ai_" + key]}:</b></p><ol style="margin-top:2px">'
                           + "".join(f"<li>{text(x)}</li>" for x in p[key]) + "</ol>")
    if entry.get("improvements"):
        areas = dict(x.split("=", 1) for x in T["ai_areas"].split("|"))
        out.append(f'<p style="font-size:15px; font-weight:600; margin-top:18px">{T["ai_better"]}</p>')
        for x in entry["improvements"]:
            out.append(f'<p style="margin-bottom:0"><b>{text(x["title"])}</b>' + (f' <span style="color:#8b97a8">· {text(areas[x["area"]])}</span>' if x.get("area") in areas else "") + f'<br>{text(x["why"])}</p>'
                       + ('<ol style="margin-top:2px">' + "".join(f"<li>{text(s)}</li>" for s in x["how"]) + "</ol>" if x.get("how") else ""))
    if entry.get("reviewed"):
        out.append(f'<p style="font-size:15px; font-weight:600; margin-top:18px">{T["ai_reviewed"]}</p>'
                   '<table cellpadding="4">')
        for r in entry["reviewed"]:
            word, color = {"normal": ("ai_normal", GOOD), "suspicious": ("ai_suspicious", WARN)}.get(
                r["verdict"], ("ai_unclear", MAYBE))
            out.append(f'<tr><td style="color:{color.name()}">● {T[word]}</td><td><b>{text(r["app"])}</b></td>'
                       f'<td>{text(r["destination"])}</td><td>{text(r["note"])}</td></tr>')
        out.append("</table>")
    if any(entry.get("tokens") or ()):
        read, written = (f"{n:,}".replace(",", " ") for n in entry["tokens"])
        out.append(f'<p style="color:#8b97a8">{text(entry["model"])} · {T["ai_tokens"].format(i=read, o=written)}</p>')
    return "".join(out)


class AiWindow(QDialog):
    def __init__(self, panel):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["ai_title"])
        self.resize(900, 820)
        cfg = panel.cfg
        self.provider, self.model, self.hours = QComboBox(), QComboBox(), QComboBox()
        for key, p in ai.PROVIDERS.items():
            self.provider.addItem(p["name"], key)
        self.provider.setCurrentIndex(self.provider.findData(panel.ai_provider))
        self.model.setEditable(True)
        self.model.setMinimumWidth(190)
        for h in HOUR_CHOICES:
            self.hours.addItem(T["every_h"].format(n=h), h)
        self.hours.setCurrentIndex(max(0, self.hours.findData(cfg.value("ai_hours", AI_HOURS, int))))
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.save, self.delete = QPushButton(T["ai_save"]), QPushButton(T["ai_delete"])
        self.link = QLabel()
        self.link.setOpenExternalLinks(True)
        self.on = QCheckBox(T["ai_on"])
        self.on.setChecked(panel.ai_on)
        self.note = QLabel()
        self.note.setWordWrap(True)
        self.status = QLabel()
        self.status.setWordWrap(True)
        self.past = QComboBox()
        self.view = QTextBrowser()
        self.view.setOpenLinks(False)
        self.plan_head = QLabel(T["act_head"])
        self.plan_head.setWordWrap(True)
        self.plan = HistoryWindow._table(T["act_cols"], stretch=1)
        self.plan.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.plan.setWordWrap(True)
        self.apply = QPushButton(T["act_apply"])
        self.apply.clicked.connect(self.apply_plan)
        self.now, self.show_data = QPushButton(T["ai_now"]), QPushButton(T["ai_show"])
        self.clear, close = QPushButton(T["clear"]), QPushButton(T["close"])

        def row(*widgets, stretch=None):
            line = QHBoxLayout()
            for w in widgets:
                line.addStretch() if w is None else line.addWidget(w, 1 if w is stretch else 0)
            box.addLayout(line)
        box = QVBoxLayout(self)
        self.price = QLabel()
        self.price.setToolTip(T["ai_cost_tip"])
        row(self.provider, self.model, None, self.on, self.hours, self.price)
        self.parts = {}
        for name in ai.PARTS:
            tick = self.parts[name] = QCheckBox(T["ai_part_" + name])
            tick.setChecked(panel.ai_part(name))
            tick.toggled.connect(lambda on, n=name: cfg.setValue("ai_part_" + n, on))
        row(QLabel(T["ai_parts"]), *self.parts.values(), None)
        row(QLabel(T["ai_key"]), self.key, self.save, self.delete, self.link, stretch=self.key)
        box.addWidget(self.note)
        row(self.now, self.show_data, None, self.past)
        box.addWidget(self.status)
        box.addWidget(self.view, 1)
        box.addWidget(self.plan_head)
        box.addWidget(self.plan)
        row(self.clear, None, self.apply, close)
        for button in (self.save, self.delete, self.now, self.show_data, self.clear, self.apply, close):
            button.setAutoDefault(False)

        self.provider.currentIndexChanged.connect(self.choose_provider)
        self.model.currentTextChanged.connect(self.choose_model)
        self.hours.currentIndexChanged.connect(self.choose_hours)
        self.on.clicked.connect(self.switch)
        self.save.clicked.connect(lambda: self.store_key(self.key.text()))
        self.key.returnPressed.connect(lambda: self.store_key(self.key.text()))
        self.delete.clicked.connect(lambda: self.store_key(""))
        self.now.clicked.connect(self.analyse)
        self.show_data.clicked.connect(lambda: panel.start_analysis(only_show=True))
        self.past.currentIndexChanged.connect(self.show_past)
        self.clear.clicked.connect(self.forget)
        close.clicked.connect(self.close)
        panel.analyst.facts.connect(self.show_facts)
        self.data_shown = False
        self.choose_provider()

    # -- settings

    def has_key(self) -> bool:
        return self.panel.ai_connected()

    def choose_provider(self):
        name = self.provider.currentData()
        self.panel.cfg.setValue("ai_provider", name)
        p = ai.PROVIDERS[name]
        self.model.blockSignals(True)
        self.model.clear()
        self.model.addItems(p["models"])
        self.model.setCurrentText(self.panel.ai_model())
        self.model.blockSignals(False)
        self.link.setText(f'<a style="color:#38bdf8" href="{p["keys"]}">{T["ai_get_key"]}</a>')
        self.note.setText(T["ai_note"].format(name=p["name"]))
        self.key.clear()
        if not self.has_key():
            self.turn_off()
        self.fill()

    def choose_model(self, text: str):
        self.panel.cfg.setValue(f"ai_model_{self.panel.ai_provider}", text.strip())
        self.name_price()

    def choose_hours(self):
        self.panel.cfg.setValue("ai_hours", self.hours.currentData())
        self.name_price()

    def name_price(self):
        model = self.panel.ai_model()
        last = next((e.get("tokens") for e in reversed(self.panel.reports.data) if e.get("model") == model), None)
        n = ai.cost(model, self.hours.currentData() or AI_HOURS, last)
        self.price.setText("" if n is None else T["ai_cost"].format(n=f"{n:.2f}" if n < 10 else f"{n:.0f}"))

    def turn_off(self):
        self.on.setChecked(False)
        self.panel.set_ai(False)

    def store_key(self, key: str):
        self.panel.analyst.keys.set(self.panel.ai_provider, key)
        self.panel.cfg.setValue(f"ai_key_{self.panel.ai_provider}", bool(key.strip()))
        if key.strip() and not self.panel.cfg.contains("ai_more"):
            self.panel.cfg.setValue("ai_more", True)              # the note above the key says what it sees
        self.panel.ai_error = ""
        self.key.clear()
        if not key.strip():
            self.turn_off()
        self.fill()
        self.panel.update()

    def switch(self, on: bool):
        if on and not self.has_key():
            self.turn_off()
            self.say(T["ai_need_key"], MAYBE)
            return
        self.panel.set_ai(on)

    def analyse(self):
        if self.has_key():
            self.panel.start_analysis()
        else:
            self.say(T["ai_need_key"], MAYBE)

    def forget(self):
        self.panel.reports.clear()
        self.fill()

    # -- content

    def say(self, text: str, color: QColor):
        self.status.setStyleSheet(f"color: {color.name()}")
        self.status.setText(plain(text))

    def fill(self):
        busy = self.panel.analyst.busy
        self.name_price()
        self.key.setPlaceholderText(T["ai_key_set"] if self.has_key() else "")
        self.delete.setVisible(self.has_key())
        for button in (self.now, self.show_data):
            button.setEnabled(not busy)
        if busy:
            self.say(T["ai_busy"], MAYBE)
        else:
            self.say(f"{T['ai_failed']}: {self.panel.ai_error}" if self.panel.ai_error else "", WARN)
        entries = list(reversed(self.panel.reports.data))
        self.past.blockSignals(True)
        self.past.clear()
        for e in entries:
            worst = max((p["severity"] for p in e["problems"]), default=0)
            name = ai.PROVIDERS.get(e["provider"], {}).get("name", e["provider"])
            self.past.addItem(f"{datetime.fromisoformat(e['time']):%d.%m. %H:%M} · {name}" + (f" · {round(e['grade'])}/100" if e.get("grade") is not None else "")
                              + (f" · {worst}/10" if worst else " · ✓"), e)
        self.past.blockSignals(False)
        self.past.setVisible(bool(entries))
        self.clear.setEnabled(bool(entries))
        if not (self.data_shown and busy):
            self.show_past()

    def show_past(self):
        self.data_shown = False
        entry = self.past.currentData()
        self.view.setHtml(report_html(entry) if entry else f"<p>{T['ai_none']}</p>")
        self.fill_plan()

    # -- proposed changes

    def actions(self) -> list[dict]:
        """The list inside the stored report, not a copy: what is done gets marked there."""
        when = (self.past.currentData() or {}).get("time")
        return next((e.get("actions", []) for e in self.panel.reports.data if e["time"] == when), [])

    def fill_plan(self):
        actions = self.actions()
        newest = self.past.currentIndex() <= 0            # old proposals are only shown
        for widget in (self.plan_head, self.plan, self.apply):
            widget.setVisible(bool(actions))
        self.plan.setRowCount(len(actions))
        for y, a in enumerate(actions):
            warning = self.panel.action_warning(a)
            what = QTableWidgetItem(self.panel.action_text(a))
            if a["done"]:
                what.setText(f"✓ {what.text()}\n{T['act_done'].format(time=datetime.fromisoformat(a['done']).strftime('%d.%m. %H:%M'))}")
                what.setForeground(GOOD)
            elif newest:
                sure = not warning and (a["confidence"] == "high" or a["risk"] >= risk.DANGER or a["kind"] != "block")
                what.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
                what.setCheckState(Qt.CheckState.Checked if sure else Qt.CheckState.Unchecked)
            self.plan.setItem(y, 0, what)
            self.plan.setItem(y, 1, QTableWidgetItem(a["reason"] + (f"\n⚠ {warning}" if warning else "")))
        self.plan.resizeRowsToContents()
        rows = sum(self.plan.rowHeight(y) for y in range(len(actions)))
        self.plan.setFixedHeight(min(240, rows + self.plan.horizontalHeader().sizeHint().height() + 6))
        self.apply.setEnabled(newest and not self.panel.block_busy and not all(a["done"] for a in actions))

    def apply_plan(self):
        chosen = [a for y, a in enumerate(self.actions())
                  if not a["done"] and self.plan.item(y, 0).checkState() == Qt.CheckState.Checked]
        if not chosen:
            self.say(T["act_none"], MAYBE)
            return
        self.panel.apply_actions(chosen)
        if self.panel.block_busy:
            self.apply.setEnabled(False)
            self.say(T["block_wait"], MAYBE)

    def applied(self, ok: bool, error: str, mine: bool):
        self.fill_plan()
        if mine:
            self.say(T["act_ok"] if ok else error or T["act_cancelled"], GOOD if ok else WARN)

    def show_facts(self, text: str):
        self.fill()
        self.data_shown = True
        for widget in (self.plan_head, self.plan, self.apply):
            widget.hide()
        self.view.setPlainText(text)
