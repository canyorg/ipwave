"""The page "Power": highest speed of the processor, one or several, and a battery that is not always full"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QComboBox, QFrame, QHBoxLayout, QLabel, QPushButton, QScrollArea, QSlider, QVBoxLayout, QWidget

from . import app as A
from . import block, cpulimit
from .i18n import T
from .qsafe import QMessageBox

WANT = {"battery": 60, "plugged": 100, "hot": 60}            # suggested
HEAD = "color: #eef2f7; font-size: 14px; font-weight: 600;"


def explain(key: str) -> QLabel:
    text = QLabel(T[key])
    text.setTextFormat(Qt.TextFormat.RichText)
    text.setWordWrap(True)
    text.setStyleSheet("color: #c9d3e0;")
    return text


def button(text: str, work) -> QPushButton:
    b = QPushButton(text)
    b.setAutoDefault(False)
    b.clicked.connect(lambda *_: work())
    return b


class Slider(QSlider):
    def wheelEvent(self, e):
        e.ignore()                                    # scrolling the page must not change a value


class Percents(QComboBox):
    def __init__(self, values, name=lambda n: T.percent(n)):
        super().__init__()
        for n in values:
            self.addItem(name(n), n)

    def choose(self, n: int):
        i = min(range(self.count()), key=lambda i: abs(self.itemData(i) - n))
        self.blockSignals(True)
        self.setCurrentIndex(i)
        self.blockSignals(False)

    def wheelEvent(self, e):
        e.ignore()


class LimitPage(QScrollArea):
    """The highest speed of the processor: raise it, lower it, and what that means"""
    PRESETS = (50, 70, 85, 100)

    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.top = panel, cpulimit.top_ghz()
        self.touched, self.waiting, self.charge_touched = False, False, False
        self.look = cpulimit.State()
        ask, self.value, self.speed, self.state = QLabel(T["l_ask"]), QLabel(), QLabel(), QLabel()
        ask.setStyleSheet(HEAD)
        self.value.setMinimumWidth(86)
        self.state.setWordWrap(True)
        self.slider = Slider(Qt.Orientation.Horizontal)
        self.slider.setRange(block.SLOWEST // cpulimit.STEP, 100 // cpulimit.STEP)
        self.slider.setPageStep(2)
        self.slider.setMinimumHeight(24)
        self.slider.valueChanged.connect(self.moved)
        self.less = button("−", lambda: self.slider.setValue(self.slider.value() - 1))
        self.more = button("+", lambda: self.slider.setValue(self.slider.value() + 1))
        self.apply, self.off = button(T["l_apply"], self.set), button(T["l_off"], self.remove)
        self.presets = [button(f"{name} {T.percent(n)}", lambda n=n: self.slider.setValue(n // cpulimit.STEP))
                        for name, n in zip(T["l_names"].split("|"), self.PRESETS)]
        self.single, self.several = QWidget(), QWidget()
        line, row, one = QHBoxLayout(), QHBoxLayout(), QVBoxLayout(self.single)
        one.setContentsMargins(0, 0, 0, 0)
        for w in (self.less, self.slider, self.more, self.value):
            line.addWidget(w, 1 if w is self.slider else 0)
        for b in self.presets:
            row.addWidget(b)
        row.addWidget(self.speed, 1)
        one.addLayout(line)
        one.addLayout(row)
        for b in (self.less, self.more):
            b.setFixedWidth(44)
            b.setStyleSheet("font-size: 16px; font-weight: 700; padding: 4px;")
        self.automatic = QCheckBox(T["p_auto"])
        self.automatic.toggled.connect(self.moved)
        many = QHBoxLayout(self.several)
        many.setContentsMargins(0, 0, 0, 0)
        self.fields = {}
        for key, want in WANT.items():
            self.fields[key] = box = Percents(range(100, block.SLOWEST + 5, -cpulimit.STEP))
            box.choose(want)
            box.currentIndexChanged.connect(self.moved)
            if key != "hot" or not cpulimit.WIN:
                many.addWidget(QLabel(T["p_" + key]))
                many.addWidget(box)
                many.addSpacing(16)
        many.addStretch()
        last = QHBoxLayout()
        last.addWidget(self.automatic, 1)
        last.addWidget(self.apply)
        last.addWidget(self.off)

        page = QWidget()
        page.setObjectName("power")
        page.setStyleSheet("#power { background: #161b26; }")
        box = QVBoxLayout(page)
        box.setSpacing(9)
        for w in (ask, self.single, self.several):
            box.addWidget(w)
        box.addLayout(last)
        box.addWidget(self.state)
        intel = block.cpu_files()[0] if not cpulimit.WIN else None
        for key in ("l_what", "l_why", "l_which", "l_stays_windows" if cpulimit.WIN else "l_stays" if intel else "l_stays_linux"):
            box.addWidget(explain(key))
        self.command = QLabel()
        self.command.setTextFormat(Qt.TextFormat.PlainText)
        self.command.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.command.setStyleSheet("background: #10141c; color: #c9d3e0; font-family: monospace; padding: 6px;")
        self.command.setVisible(intel is not None)
        box.addWidget(self.command)

        rule = QFrame()
        rule.setFixedHeight(1)
        rule.setStyleSheet("background: #2b3446;")
        care, self.charge_state = QLabel(T["p_care"]), QLabel()
        care.setStyleSheet(HEAD)
        self.charge_state.setWordWrap(True)
        self.charge = Percents((60, 70, 80, 90, 100), lambda n: T["p_full"] if n == 100 else T["p_stop"].format(n=T.percent(n)))
        self.charge.currentIndexChanged.connect(self.charge_moved)
        self.charge_apply = button(T["l_apply"], self.set_charge)
        row = QHBoxLayout()
        row.addWidget(self.charge)
        row.addWidget(self.charge_apply)
        row.addWidget(self.charge_state, 1)
        self.care = [care, self.charge, self.charge_apply]
        box.addSpacing(6)
        box.addWidget(rule)
        box.addWidget(care)
        box.addLayout(row)
        box.addWidget(explain("p_care_why"))
        box.addStretch()
        self.setWidget(page)
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.fill()

    def wanted(self) -> int:
        return self.slider.value() * cpulimit.STEP

    def wanted_auto(self) -> dict | None:
        """What is chosen, in the same shape as what applies"""
        if not self.automatic.isChecked():
            return None
        return {k: box.currentData() for k, box in self.fields.items() if k != "hot" or not cpulimit.WIN}

    def fill(self):
        """Looks again at what applies"""
        self.look = k = cpulimit.state()
        if not self.touched and k.now:
            for w in (self.slider, self.automatic):
                w.blockSignals(True)
            self.slider.setValue(round((k.kept or (100 if k.auto else k.now)) / cpulimit.STEP))
            self.automatic.setChecked(bool(k.auto))
            for w in (self.slider, self.automatic):
                w.blockSignals(False)
            for name, n in (k.auto or {}).items():
                self.fields[name].choose(n)
        self.name()
        self.name_charge()

    def moved(self, *_):
        self.touched = True
        self.name()

    def name(self):
        k, n, several = self.look, self.wanted(), self.wanted_auto()
        can, busy = k.now is not None, self.waiting or self.panel.block_busy
        self.single.setVisible(several is None)
        self.several.setVisible(several is not None)
        self.value.setText(T.percent(n))
        self.value.setStyleSheet(f"color: {(A.GOOD if n < 100 else A.TEXT).name()}; font-size: 22px; font-weight: 700;")
        self.speed.setText(T["l_ghz"].format(n=f"{self.top * n / 100:.1f}", top=f"{self.top:.1f}") if self.top and can else "")
        self.command.setText(f"echo {n if several is None else k.now or 100} | sudo tee /sys/devices/system/cpu/intel_pstate/max_perf_pct")
        other = can and not k.auto and abs(k.now - (k.kept or 100)) > 2
        for w in (self.slider, self.automatic, *self.presets, *self.fields.values()):
            w.setEnabled(can and not busy)
        self.less.setEnabled(can and not busy and self.slider.value() > self.slider.minimum())
        self.more.setEnabled(can and not busy and self.slider.value() < self.slider.maximum())
        changed = several != k.auto if several or k.auto else n != (k.kept or 100) or other
        self.apply.setEnabled(can and not busy and bool(changed))
        self.off.setEnabled(can and not busy and bool(k.kept or k.auto or other))
        show = T.percent
        if not can:
            text, color = T["l_cannot"], A.MAYBE
        elif busy:
            text, color = T["block_wait"], A.MAYBE
        elif k.auto:
            text = T["p_auto_on" if "hot" in k.auto else "p_auto_windows"].format(now=show(k.now), **{a: show(b) for a, b in k.auto.items()})
            color = A.GOOD
        elif k.kept and other:
            text, color = T["l_changed"].format(n=show(k.kept), now=show(k.now)), A.MAYBE
        elif k.kept:
            text, color = T["l_kept"].format(n=show(k.kept)), A.GOOD
        elif other:
            text, color = T["l_strange"].format(n=show(k.now)), A.MAYBE
        else:
            text, color = T["l_none"], A.DIM
        self.state.setText(text)
        self.state.setStyleSheet(f"color: {color.name()};")

    def set(self):
        several = self.wanted_auto()
        if several:
            self.carry_out("auto", *(str(several[k]) for k in WANT if k in several))
        else:
            self.carry_out("cpu", str(self.wanted()) if self.wanted() < 100 else "off")

    def remove(self):
        self.carry_out("cpu", "off")

    def carry_out(self, *args):
        if self.waiting or self.panel.block_busy:
            return
        if cpulimit.WIN:
            values = [int(a) for a in args[1:] if a != "off"] or [100]          # "auto": battery first
            ok, error = cpulimit.set_windows(*reversed(values))
            if not ok:
                QMessageBox.warning(self, "SysNet Monitoring", f"{T['root_failed']}: {error}")
            self.done(ok)
            return
        self.waiting = True
        self.panel.root_step(*args, after=self.done)
        self.name()
        self.name_charge()

    def done(self, ok: bool):
        self.waiting = False
        if ok:
            self.touched = self.charge_touched = False
        self.fill()

    # -- battery

    def charge_moved(self, *_):
        self.charge_touched = True
        self.name_charge()

    def name_charge(self):
        now = None if cpulimit.WIN else block.charge_now()
        kept = None if cpulimit.WIN else block.read_options()["charge"]
        if not self.charge_touched:
            self.charge.choose(kept or now or 100)
        busy = self.waiting or self.panel.block_busy
        self.charge.setEnabled(now is not None and not busy)
        self.charge_apply.setEnabled(now is not None and not busy and self.charge.currentData() != (kept or now))
        if now is None:
            text, color = T["p_care_windows" if cpulimit.WIN else "p_care_none"], A.DIM
        elif kept:
            text, color = T["p_care_on"].format(n=T.percent(kept)), A.GOOD
        elif now < 100:
            text, color = T["p_care_other"].format(n=T.percent(now)), A.DIM
        else:
            text, color = T["p_care_off"], A.DIM
        self.charge_state.setText(text)
        self.charge_state.setStyleSheet(f"color: {color.name()};")

    def set_charge(self):
        n = self.charge.currentData()
        self.carry_out("charge", str(n) if n < 100 else "off")
