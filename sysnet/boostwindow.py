"""The window "Speed up the internet": what holds this computer back, switched with a tick, and whether it helped"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QDialog, QFrame, QHBoxLayout, QLabel, QScrollArea, QVBoxLayout, QWidget

from . import app as A
from . import block, boost, speed
from .i18n import T
from .machinepages import Background, heading
from .powerpage import button
from .qsafe import QMessageBox

STATES = {boost.ON: ("o_on", A.GOOD), boost.FINE: ("o_fine", A.GOOD), boost.OFF: ("o_off", A.DIM), boost.CANNOT: ("o_cannot", A.DIM)}


def label(text="", color="#c9d3e0") -> QLabel:
    out = QLabel(text)
    out.setTextFormat(Qt.TextFormat.PlainText)
    out.setWordWrap(True)
    out.setStyleSheet(f"color: {color};")
    return out


class Card(QFrame):
    """One setting: a tick, how it stands, and what it means"""

    def __init__(self, item: boost.Item, moved):
        super().__init__()
        self.item = item
        self.setObjectName("card")
        self.setStyleSheet("#card { background: #10141c; border: 1px solid #222a39; border-radius: 7px; }")
        self.tick, self.state = QCheckBox(T["o_" + item.key]), QLabel()
        self.tick.setStyleSheet("font-weight: 600;")
        self.tick.setChecked(item.state in (boost.ON, boost.FINE))
        self.tick.setEnabled(item.state in (boost.ON, boost.OFF))
        self.tick.toggled.connect(lambda *_: moved())
        key, color = STATES[item.state]
        if item.state == boost.OFF and (item.advised or item.key in boost.TRIALS):
            key, color = ("o_advised", A.MAYBE) if item.advised else ("o_trial", A.DIM)
        self.state.setText(T[key])
        self.state.setStyleSheet(f"color: {color.name()};")
        row, box = QHBoxLayout(), QVBoxLayout(self)
        row.addWidget(self.tick, 1)
        row.addWidget(self.state)
        box.setContentsMargins(12, 9, 12, 10)
        box.setSpacing(5)
        box.addLayout(row)
        box.addWidget(label(T["o_" + item.key + "_why"]))
        if item.note:
            box.addWidget(label(T[item.note], A.MAYBE.name()))

    @property
    def changed(self) -> bool:
        return self.item.state in (boost.ON, boost.OFF) and self.tick.isChecked() != (self.item.state == boost.ON)


class BoostPage(Background):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.look, self.waiting, self.errors, self.todo = panel, None, False, [], []
        self.cards: list[Card] = []
        self.effect, self.head = label(), label(T["wait"])
        self.test = button(T["speedtest"], lambda: panel.start_speed_test())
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
        self.pick, self.undo, self.apply = button(T["o_pick"], self.choose), button(T["o_undo"], self.undo_all), button(T["l_apply"], self.carry_out)
        self.hints = label()
        box, top, low = QVBoxLayout(self), QHBoxLayout(), QHBoxLayout()
        box.setContentsMargins(0, 0, 0, 0)
        box.addWidget(label(T["o_intro"], "#8b97a8"))
        box.addWidget(self.head)
        box.addWidget(scroll, 1)
        for w in (self.pick, self.undo):
            low.addWidget(w)
        low.addStretch()
        low.addWidget(self.apply)
        box.addLayout(low)
        box.addSpacing(4)
        box.addWidget(heading("o_effect"))
        top.addWidget(self.effect, 1)
        top.addWidget(self.test)
        box.addLayout(top)
        self.hint_head = heading("o_hints")
        box.addWidget(self.hint_head)
        box.addWidget(self.hints)
        self.refresh()

    def refresh(self):
        before = dict(self.panel.boosts.before)
        self.ask(lambda: boost.look(before))
        self.name()
        self.fill_effect()

    def show_result(self, result):
        if self.waiting:                          # the changes are done, now look at what is there
            self.waiting = False
            self.errors += result if isinstance(result, list) else []
            if self.errors:
                QMessageBox.warning(self, "SysNet Monitoring", "\n".join(self.errors))
                self.errors = []
            self.refresh()
            return
        self.look = result or boost.Look()
        for c in self.cards:
            c.hide()
            self.rows.removeWidget(c)
            c.deleteLater()
        while self.rows.count():
            self.rows.takeAt(0)
        self.cards = [Card(i, self.name) for i in self.look.items]
        for c in self.cards:
            self.rows.addWidget(c)
        self.rows.addStretch()
        found = boost.hints(self.look.link, self.panel.vpn)
        self.hints.setText("\n".join("•  " + T[k] for k in found))
        for w in (self.hints, self.hint_head):
            w.setVisible(bool(found))
        self.name()

    def name(self):
        busy = self.busy or self.waiting or self.panel.block_busy
        advised = [c for c in self.cards if c.item.advised and c.item.state == boost.OFF]
        self.apply.setEnabled(not busy and any(c.changed for c in self.cards))
        self.pick.setEnabled(not busy and any(not c.tick.isChecked() for c in advised))
        self.undo.setEnabled(not busy and any(c.item.state == boost.ON for c in self.cards))
        for c in self.cards:
            c.tick.setEnabled(not busy and c.item.state in (boost.ON, boost.OFF))
        if self.waiting:
            text, color = T["o_working"], A.MAYBE
        elif self.look is None:
            text, color = T["wait"], A.DIM
        elif advised:
            text, color = T["o_found"].format(n=len(advised)), A.MAYBE
        else:
            text, color = T["o_good" if self.cards else "o_none"], A.GOOD if self.cards else A.DIM
        self.head.setText(text)
        self.head.setStyleSheet(f"color: {color.name()}; font-size: 14px; font-weight: 600;")

    def choose(self):
        for c in self.cards:
            if c.item.advised and c.item.state == boost.OFF:
                c.tick.setChecked(True)

    def undo_all(self):
        for c in self.cards:
            if c.item.state in (boost.ON, boost.OFF):
                c.tick.setChecked(False)
        self.carry_out()

    def carry_out(self):
        changes = [(c.item.key, c.tick.isChecked()) for c in self.cards if c.changed]
        if not changes or self.busy or self.waiting or self.panel.block_busy:
            return
        self.waiting, self.errors = True, []
        # the Wi-Fi connects again, so that comes last
        self.todo = sorted([(k, on) for k, on in changes if k not in boost.ROOT], key=lambda x: x[0] == "band")
        if any(k in boost.ROOT for k, _ in changes):
            shown = {c.item.key for c in self.cards}
            names = {n for n in block.read_options()["net"] if n not in shown}
            names |= {c.item.key for c in self.cards if c.item.key in boost.ROOT and c.tick.isChecked() and c.item.state != boost.FINE}
            self.panel.root_step("net", *([n for n in boost.ROOT if n in names] or ["off"]), after=self.root_done)
        else:
            self.root_done(True, asked=False)
        self.name()

    def root_done(self, ok: bool, asked=True):
        if not ok:                                # refused or cancelled: leave the rest alone too
            self.waiting, self.todo = False, []
            self.refresh()
            return
        todo, boosts, wifi_id = self.todo, self.panel.boosts, self.look.wifi_id
        if asked:
            boosts.note()

        def work():
            errors = []
            for key, on in todo:
                done, said = boost.change(key, on, boosts.before, wifi_id)
                if done:
                    boosts.note()                 # written down at once: the window may be closed meanwhile
                else:
                    errors.append(f"{T['o_' + key]}: {said or T['root_failed']}")
            return errors
        self.ask(work)
        self.name()

    def fill_effect(self):
        since, entries = self.panel.boosts.changed, self.panel.speeds.data
        if not self.panel.keep:
            self.effect.setText(T["o_keep"])
            return
        if since is None:
            self.effect.setText(T["o_first"])
            return

        def line(key, m):
            return T[key].format(down=speed.human_mbps(m["down"]), up=speed.human_mbps(m["up"]), n=m["n"])
        e, lines, color = boost.effect(entries, since), [T["o_since"].format(when=since.strftime("%d.%m.%Y %H:%M"))], "#c9d3e0"
        if e.before:
            lines.append(line("o_before", e.before))
        if e.after:
            lines.append(line("o_after", e.after))
        if not e.after:
            lines.append(T["o_need"])
        elif not e.before:
            lines.append(T["o_nothing_before"])
        else:
            change = T["o_change"].format(**{k: ("+" if n >= 0 else "−") + T.percent(abs(n)) for k, n in (("down", e.down), ("up", e.up))})
            lines.append(change + "  " + T["o_" + e.verdict if e.verdict else "o_more"])
            color = {"better": A.GOOD.name(), "worse": A.WARN.name()}.get(e.verdict, color)
        self.effect.setText("\n".join(lines))
        self.effect.setStyleSheet(f"color: {color};")


class BoostWindow(QDialog):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.setWindowTitle("SysNet Monitoring — " + T["o_menu"].rstrip("…"))
        self.page = BoostPage(panel)
        box, row = QVBoxLayout(self), QHBoxLayout()
        box.addWidget(self.page, 1)
        row.addStretch()
        row.addWidget(button(T["close"], self.close))
        box.addLayout(row)
        self.resize(760, 780)
