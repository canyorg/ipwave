"""Charts and reports about temperature, processor, memory and fan, and which programs were at work."""
from __future__ import annotations

import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QApplication, QComboBox, QFileDialog, QHBoxLayout, QLabel, QPushButton, QToolTip, QVBoxLayout, QWidget

from . import app as A
from . import cpulimit, heatlog, net
from .i18n import T
from .qsafe import QMessageBox

COOL, WARM, HOT = QColor("#60a5fa"), QColor("#a78bfa"), QColor("#f87171")
EMPTY, FRAME = QColor("#2a3242"), QColor("#39445a")


def mix(a: QColor, b: QColor, t: float) -> QColor:
    t = min(1.0, max(0.0, t))
    return QColor(*(round(x + (y - x) * t) for x, y in zip(a.getRgb()[:3], b.getRgb()[:3])))


def load_color(percent: float) -> QColor:
    return mix(A.GOOD, A.MAYBE, percent / 60) if percent < 60 else mix(A.MAYBE, A.WARN, (percent - 60) / 30)


def heat_color(temp: float) -> QColor:
    return mix(COOL, WARM, (temp - 40) / 25) if temp < 65 else mix(WARM, HOT, (temp - 65) / 25)


def hours(h: float) -> str:
    minutes = round(h * 60)
    return " ".join(x for x in (A.duration("hour", minutes // 60) if minutes >= 60 else "", A.duration("min", minutes % 60)) if x)


PERIODS = ((1, 600), (7, 3600), (30, 6 * 3600), (365, 86400))         # days, seconds per point


class Scale:
    """What the chart and the bars measure"""

    def __init__(self, low, high, ticks, color, unit, short, edges, names=None):
        self.low, self.high, self.ticks, self.color, self.unit, self.short, self.edges = low, high, ticks, color, unit, short, edges
        self.names = names or (lambda e: ["< " + unit(e[0]), *(unit(f"{a}–{b}") for a, b in zip(e, e[1:])), "≥ " + unit(e[-1])])

    def bands(self) -> list[tuple[str, QColor]]:
        """(name, color) of each stretch between the edges"""
        e = self.edges
        middle = [(a + b) / 2 for a, b in zip((e[0] - 10, *e), (*e, e[-1] + 10))]
        return [(n, self.color(m)) for n, m in zip(self.names(e), middle)]


FAN_TICKS = (0, 2000, 4000, 6000)
HEAT = Scale(30, 105, (40, 60, 80, 100), heat_color, lambda v: f"{v} °C", lambda v: f"{v}°", heatlog.EDGES)
LOAD = Scale(0, 100, (0, 25, 50, 75, 100), load_color, lambda v: T.percent(v), lambda v: T.percent(v), heatlog.LOAD_EDGES)
MEMORY = Scale(0, 100, (0, 25, 50, 75, 100), lambda p: load_color(max(0, (p - 30) * 1.3)), lambda v: T.percent(v), lambda v: T.percent(v), heatlog.MEMORY_EDGES)
FAN = Scale(0, 7000, FAN_TICKS, lambda v: mix(COOL, WARM, v / 3500) if v < 3500 else mix(WARM, HOT, (v - 3500) / 2000), lambda v: f"{v} {T['rpm']}", lambda v: f"{v}",
            heatlog.FAN_EDGES, lambda e: [T["fan_still"], f"< {e[1]}", *(f"{a}–{b}" for a, b in zip(e[1:], e[2:])), f"≥ {e[-1]}"])


class HeatChart(QWidget):
    """Lowest, average and highest value over time"""
    LEFT, BOTTOM = 40, 22
    picked = Signal(object)                     # the part that was clicked, or None

    def __init__(self, scale: Scale = HEAT):
        super().__init__()
        self.scale = scale
        self.parts, self.days, self.step, self.limit, self.chosen = [], 1, 600, 0, None
        self.setMinimumHeight(130)
        self.setMouseTracking(True)

    def show_parts(self, parts, days, step, limit=0):
        self.parts, self.days, self.step, self.limit = parts, days, step, limit
        self.update()

    def box(self) -> QRectF:
        return QRectF(self.LEFT, 10, self.width() - self.LEFT - 10, self.height() - self.BOTTOM - 10)

    def span(self) -> tuple[float, float]:
        end = time.time()
        return end - self.days * 86400, end

    def x(self, moment: float) -> float:
        (first, last), box = self.span(), self.box()
        return box.left() + box.width() * min(1.0, max(0.0, (moment - first) / (last - first)))

    def y(self, value: float) -> float:
        box, k = self.box(), self.scale
        return box.bottom() - box.height() * (min(k.high, max(k.low, value)) - k.low) / (k.high - k.low)

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        box = self.box()
        p.setFont(A.ui_font(10))
        for tick in self.scale.ticks:
            p.setPen(QPen(QColor("#222a39"), 1))
            p.drawLine(QPointF(box.left(), self.y(tick)), QPointF(box.right(), self.y(tick)))
            p.setPen(A.DIM)
            p.drawText(QRectF(0, self.y(tick) - 8, self.LEFT - 6, 16), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, self.scale.short(tick))
        first, last = self.span()
        shape = "%H:%M" if self.days == 1 else "%d.%m." if self.days < 300 else "%m.%Y"
        n = 7 if self.days == 7 else 6
        for i in range(n + 1):
            moment = first + (last - first) * i / n
            text = datetime.fromtimestamp(moment).strftime(shape)
            w = p.fontMetrics().horizontalAdvance(text)
            p.drawText(QPointF(min(max(self.x(moment) - w / 2, box.left()), box.right() - w), self.height() - 6), text)
        if self.limit:
            p.setPen(QPen(A.WARN, 1, Qt.PenStyle.DashLine))
            p.drawLine(QPointF(box.left(), self.y(self.limit)), QPointF(box.right(), self.y(self.limit)))
        if self.chosen is not None:
            left = self.x(self.chosen)
            p.fillRect(QRectF(left, box.top(), max(3, self.x(self.chosen + self.step) - left), box.height()), QColor(238, 242, 247, 50))
        run: list = []
        for part in [*self.parts, None]:           # a gap means the computer was off
            if run and (part is None or part.start - run[-1].start > 1.6 * self.step):
                self._run(p, run)
                run = []
            if part:
                run.append(part)

    def _run(self, p, run):
        def points(value):
            out = [QPointF(self.x(q.start + self.step / 2), self.y(value(q))) for q in run]
            wide = max(1.5, (self.x(run[0].start + self.step) - self.x(run[0].start)) / 2)
            return [QPointF(out[0].x() - wide, out[0].y()), *out, QPointF(out[-1].x() + wide, out[-1].y())]
        p.setPen(Qt.PenStyle.NoPen)
        band = QColor(WARM)
        band.setAlpha(60)
        p.setBrush(band)
        p.drawPolygon(points(lambda q: q.high) + points(lambda q: q.low)[::-1])
        line = points(lambda q: q.mean)
        for a, b in zip(line, line[1:]):
            k = self.scale
            middle = k.low + (k.high - k.low) * (self.box().bottom() - (a.y() + b.y()) / 2) / self.box().height()
            p.setPen(QPen(k.color(middle), 2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            p.drawLine(a, b)

    def near(self, at: float):
        near = min(self.parts, key=lambda q: abs(self.x(q.start + self.step / 2) - at), default=None)
        return near if near and abs(self.x(near.start + self.step / 2) - at) < 12 else None

    def mousePressEvent(self, e):
        part = self.near(e.position().x())
        self.chosen = part.start if part else None
        self.update()
        self.picked.emit(part)

    def mouseMoveEvent(self, e):
        near = self.near(e.position().x())
        self.setCursor(Qt.CursorShape.PointingHandCursor if near else Qt.CursorShape.ArrowCursor)
        if near:
            when = datetime.fromtimestamp(near.start).strftime("%d.%m.%Y" if self.step >= 86400 else "%d.%m. %H:%M")
            QToolTip.showText(e.globalPosition().toPoint(), "\n".join([when] + [f"{T[key]}: {self.scale.unit(round(value))}" for key, value in (
                ("t_mean", near.mean), ("t_high", near.high), ("t_low", near.low))]), self)
        else:
            QToolTip.hideText()


class HeatBands(QWidget):
    """How long the processor spent in which range"""

    def __init__(self, scale: Scale = HEAT):
        super().__init__()
        self.scale = scale
        self.spent = [0.0] * 6
        self.setFixedHeight(6 * 18 + 4)

    def show_spent(self, spent):
        self.spent = spent
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        total, room = sum(self.spent) or 1, self.width() - 72 - 124
        for i, ((name, color), seconds) in enumerate(zip(self.scale.bands(), self.spent)):
            y, share = 2 + i * 18, seconds / total
            p.setFont(A.ui_font(11))
            p.setPen(A.TEXT)
            p.drawText(QRectF(0, y, 68, 16), Qt.AlignmentFlag.AlignVCenter, name)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(EMPTY)
            p.drawRoundedRect(QRectF(72, y + 3, room, 10), 3, 3)
            if seconds:
                p.setBrush(color)
                p.drawRoundedRect(QRectF(72, y + 3, max(4, room * share), 10), 3, 3)
            p.setPen(A.DIM)
            text = f"{T.percent(round(100 * share))} · {hours(seconds / 3600)}" if seconds else "—"
            p.drawText(QRectF(72 + room + 8, y, 116, 16), Qt.AlignmentFlag.AlignVCenter, text)


class ProgramBars(QWidget):
    """Name, bar, number"""
    ROWS = 6

    def __init__(self, by_memory: bool):
        super().__init__()
        self.by_memory, self.rows = by_memory, []
        self.setFixedHeight(self.ROWS * 18 + 4)

    def text(self, row) -> str:
        return net.human_size(row[2]) if self.by_memory else T.percent(round(row[1], 1) if row[1] < 10 else round(row[1]))

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setFont(A.ui_font(11))
        if not self.rows:
            p.setPen(A.DIM)
            p.drawText(QRectF(0, 2, self.width(), 40), Qt.AlignmentFlag.AlignLeft | Qt.TextFlag.TextWordWrap, T["top_none"])
            return
        i = 2 if self.by_memory else 1
        most, name_wide = self.rows[0][i] or 1, min(150, int(self.width() * 0.4))
        room = self.width() - name_wide - 76
        for n, row in enumerate(self.rows[:self.ROWS]):
            y = 2 + n * 18
            p.setPen(A.TEXT)
            p.drawText(QRectF(0, y, name_wide - 6, 16), Qt.AlignmentFlag.AlignVCenter,
                       p.fontMetrics().elidedText(row[0], Qt.TextElideMode.ElideRight, name_wide - 8))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(COOL if self.by_memory else load_color(row[1]))
            p.drawRoundedRect(QRectF(name_wide, y + 3, max(3, room * row[i] / most), 10), 3, 3)
            p.setPen(A.DIM)
            p.drawText(QRectF(name_wide + room + 8, y, 68, 16), Qt.AlignmentFlag.AlignVCenter, self.text(row))


class TopPrograms(QWidget):
    """The programs behind the numbers, for the whole time or for the point that was clicked"""
    back = Signal()

    def __init__(self, by_memory=False):
        super().__init__()
        self.by_memory, self.rows, self.single = by_memory, [], False
        self.title, self.all = QLabel(), QPushButton(T["top_back"])
        self.all.setAutoDefault(False)
        self.all.setStyleSheet("padding: 1px 8px;")
        self.all.clicked.connect(self.back.emit)
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(3)
        line = QHBoxLayout()
        line.addWidget(self.title, 1)
        line.addWidget(self.all)
        box.addLayout(line)
        self.area = ProgramBars(by_memory)
        box.addWidget(self.area)

    def show_rows(self, rows, when=""):
        """rows: [(program, percent of the processor, bytes)]"""
        self.rows, self.single = sorted(rows, key=lambda r: -r[2 if self.by_memory else 1]), bool(when)
        self.title.setText((when + "  ·  " if when else "") + T["top_ram" if self.by_memory else "top_all"])
        self.title.setStyleSheet(f"color: {(A.TEXT if when else A.DIM).name()};")
        self.all.setVisible(bool(when))
        self.area.rows = self.rows
        self.area.update()


class Report(QWidget):
    """Chart, bars, programs and a verdict about one of the records; saving and copying always take all."""
    scale, spent, lines, sure = HEAT, "t_spent", "t_lines", "t_clear"
    by_memory = False
    limit_wanted = Signal()

    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.moment = panel, None
        self.period = QComboBox()
        self.period.addItems(T["heat_periods"].split("|"))
        self.period.currentIndexChanged.connect(self.choose)
        self.facts, self.verdict, title, note = QLabel(), QLabel(), QLabel(T[self.spent]), QLabel(T[self.lines])
        self.facts.setTextFormat(Qt.TextFormat.RichText)
        self.verdict.setWordWrap(True)
        note.setWordWrap(True)
        self.chart, self.bands, self.top = HeatChart(self.scale), HeatBands(self.scale), TopPrograms(self.by_memory)
        self.chart.picked.connect(self.pick)
        self.chart.setToolTip(T["top_hint"])
        self.top.back.connect(lambda: self.pick(None))
        self.limit = QPushButton(T["l_open"])
        copy, save, clear = (QPushButton(T[k]) for k in ("copyreport", "c_save", "t_delete"))
        top, low, middle, left = QHBoxLayout(), QHBoxLayout(), QHBoxLayout(), QVBoxLayout()
        top.addWidget(self.period)
        top.addWidget(self.facts, 1)
        for button, work in ((self.limit, self.limit_wanted.emit), (copy, lambda: QApplication.clipboard().setText(self.text())), (save, self.save), (clear, self.clear)):
            button.setAutoDefault(False)
            button.clicked.connect(lambda *_, w=work: w())
            low.addWidget(button)
        low.insertStretch(1)
        left.setSpacing(3)
        left.addWidget(title)
        left.addWidget(self.bands)
        left.addStretch()
        right = QVBoxLayout()
        right.addWidget(self.top)
        right.addStretch()
        middle.addLayout(left, 1)
        middle.addSpacing(18)
        middle.addLayout(right, 1)
        box = QVBoxLayout(self)
        box.addLayout(top)
        box.addWidget(self.verdict)
        box.addWidget(self.chart, 1)
        box.addWidget(note)
        box.addLayout(middle)
        box.addLayout(low)
        self.fill()

    def log(self) -> heatlog.HeatLog:
        raise NotImplementedError

    def choose(self, i: int):
        self.panel.cfg.setValue("heat_period", i)
        self.moment = self.chart.chosen = None
        self.fill()

    def pick(self, part):
        """A point of the chart was clicked"""
        self.moment = (part.start, part.start + self.chart.step) if part else None
        self.chart.chosen = part.start if part else None
        self.chart.update()
        self.fill_programs()

    def clear(self):
        if QMessageBox.question(self, "SysNet Monitoring", T[self.sure]) == QMessageBox.StandardButton.Yes:
            self.log().clear()
            self.fill()

    def fill(self):
        i = self.panel.cfg.value("heat_period", 0, int) % len(PERIODS)         # the same in all reports
        if i != self.period.currentIndex():
            self.period.blockSignals(True)
            self.period.setCurrentIndex(i)
            self.period.blockSignals(False)
            self.moment = self.chart.chosen = None
        days, step = PERIODS[i]
        total, parts = self.log().report(days, step)
        self.chart.show_parts(parts, days, step, self.alarm())
        self.bands.show_spent(total.spent)
        self.facts.setText("&nbsp;&nbsp; ".join(f"{name}: <b style='color:{color.name()}'>{value}</b>" for name, value, color in self.cells(total)) if total.seconds else "")
        self.verdict.setText(self.judge(total) if total.seconds else self.empty())
        self.fill_programs()

    def fill_programs(self):
        now = time.time()
        if self.moment:
            first = datetime.fromtimestamp(self.moment[0])
            when = first.strftime("%d.%m.%Y" if self.chart.step >= 86400 else "%d.%m. %H:%M")
            if self.chart.step < 86400:
                when += datetime.fromtimestamp(self.moment[1]).strftime("–%H:%M")
            self.top.show_rows(self.panel.program_log.report(*self.moment), when)
        else:
            self.top.show_rows(self.panel.program_log.report(now - PERIODS[self.period.currentIndex()][0] * 86400, now))

    def alarm(self) -> float:
        return 0

    def empty(self) -> str:
        return T["t_empty"]

    def cells(self, total):
        """(name, value, color) for the line on top"""
        k, hot = self.scale, self.hot(total)
        return ([(T[key], k.unit(round(v)), k.color(v)) for key, v in (("t_mean", total.mean), ("t_high", total.high), ("t_low", total.low))]
                + [(self.hot_name(), hours(hot / 3600) or "—", A.WARN if hot else A.TEXT), (T["t_on"], hours(total.seconds / 3600), A.TEXT)])

    # -- all records as a text or a file

    def records(self):
        days, step = PERIODS[self.period.currentIndex()]
        w = self.panel
        return days, [log.report(days, step) for log in (w.load_log, w.heat_log, w.memory_log, w.fan_log)]      # like heatlog.FIELDS

    def text(self) -> str:
        days, records = self.records()
        now = time.time()
        first, last = (datetime.fromtimestamp(t).strftime("%d.%m.%Y %H:%M") for t in (now - days * 86400, now))
        limit = cpulimit.now()
        lines = [f"SysNet Monitoring — {T['c_report']} ({self.period.currentText()}, {first} – {last})",
                 "  ·  ".join(x for x in (self.panel.cpu_name, T["l_button"].format(n=T.percent(limit)).rstrip("…") if limit else "") if x)]
        for name, scale, (total, _) in zip((T["c_use"], T["h_temp"], T["ram_report"], T["fan_report"]), (LOAD, HEAT, MEMORY, FAN), records):
            lines += ["", name]
            if not total.seconds:
                lines.append("  " + T["t_empty"])
                continue
            lines.append("  " + ", ".join(f"{T[key]} {scale.unit(round(v))}" for key, v in (("t_mean", total.mean), ("t_high", total.high), ("t_low", total.low)))
                         + f", {T['t_on']} {hours(total.seconds / 3600)}")
            lines += [f"  {band}: {T.percent(round(100 * s / total.seconds))}  ({hours(s / 3600)})" for (band, _), s in zip(scale.bands(), total.spent) if s]
        programs = self.panel.program_log.report(*(self.moment or (now - days * 86400, now)))
        if programs:
            lines += ["", T["top_all"] + (f" ({self.top.title.text().split('  ·  ')[0]})" if self.moment else "")]
            lines += [f"  {n}: {T.percent(round(cpu, 1))}, {net.human_size(memory)}" for n, cpu, memory in programs[:10]]
        return "\n".join(lines)

    def save(self):
        path, kind = QFileDialog.getSaveFileName(self, "SysNet Monitoring", str(Path.home() / "sysnet-processor.csv"), "CSV (*.csv);;JSON (*.json)")
        if path:
            try:
                self.write(Path(path), "json" in kind)
            except OSError as e:
                QMessageBox.warning(self, "SysNet Monitoring", str(e))

    def write(self, path: Path, as_json=False):
        days, records = self.records()
        if path.suffix.lower() not in (".csv", ".json"):
            path = path.with_name(path.name + (".json" if as_json else ".csv"))
        elif as_json and path.name == "sysnet-processor.csv":         # the suggested name, but the other kind was chosen
            path = path.with_suffix(".json")
        now = time.time()
        programs = [{"program": n, "cpu_average_percent": round(cpu, 2), "memory_average_bytes": round(memory)}
                    for n, cpu, memory in self.panel.program_log.report(now - days * 86400, now)[:30]]
        path.write_text(heatlog.to_json(records, days, processor=self.panel.cpu_name, processor_limit_percent=cpulimit.now(), busiest_programs=programs)
                        if path.suffix.lower() == ".json" else heatlog.to_csv([parts for _, parts in records]), encoding="utf-8")


class HeatReport(Report):
    def log(self):
        return self.panel.heat_log

    def alarm(self):
        return self.panel.heat.limit

    def empty(self):
        return T["t_nosensor" if self.panel.system is not None and self.panel.system.temp is None else "t_empty"]

    @staticmethod
    def hot(total):
        return sum(total.spent[-2:])

    @staticmethod
    def hot_name():
        return T["t_hot"]

    def judge(self, total):
        share = self.hot(total) / total.seconds
        return T["t_toohot" if share > 0.1 or total.mean >= 78 else "t_warm" if total.mean >= 60 or share > 0.01 else "t_cool"]


class LoadReport(Report):
    scale, spent, lines, sure = LOAD, "c_spent", "c_lines", "c_clear"

    def log(self):
        return self.panel.load_log

    @staticmethod
    def hot(total):
        return total.spent[-1]

    @staticmethod
    def hot_name():
        return T["c_hot"].format(n=T.percent(90))

    def judge(self, total):
        return T["c_busy" if total.mean >= 50 or self.hot(total) / total.seconds > 0.1 else "c_normal" if total.mean >= 12 else "c_idle"]


class MemoryReport(Report):
    scale, spent, lines, sure = MEMORY, "ram_spent", "ram_lines", "ram_clear"
    by_memory = True

    def log(self):
        return self.panel.memory_log

    hot, hot_name = staticmethod(LoadReport.hot), staticmethod(LoadReport.hot_name)

    def judge(self, total):
        full = self.hot(total) / total.seconds
        return T["ram_full" if full > 0.15 else "ram_tight" if full > 0.01 or total.mean > 80 else "ram_free"]


class FanReport(Report):
    """Only shows; nothing in SysNet ever sets the speed of a fan."""
    scale, spent, lines, sure = FAN, "fan_spent", "fan_lines", "fan_clear"

    def log(self):
        return self.panel.fan_log

    def empty(self):
        return T["fan_none" if self.panel.system is not None and self.panel.system.fan is None else "t_empty"]

    @staticmethod
    def hot(total):
        return sum(total.spent[-2:])

    @staticmethod
    def hot_name():
        return T["c_hot"].format(n=f"4000 {T['rpm']}")

    def cells(self, total):
        look = self.panel.system
        now = [(T["now_is"], fan_text(look.fan), FAN.color(look.fan))] if look and look.fan is not None else []
        cells = super().cells(total)
        return now + cells[:2] + cells[3:]                  # the lowest is nearly always 0

    def judge(self, total):
        look = self.panel.system
        if look and look.fan == 0 and (look.temp or 0) >= 85:
            return T["fan_stuck"]
        loud = self.hot(total) / total.seconds
        return T["fan_loud" if loud > 0.25 else "fan_busy" if loud > 0.03 or total.mean > 2500 else "fan_quiet"]


def fan_text(speed: float) -> str:
    return T["fan_still"] if speed < 1 else f"{speed:.0f} {T['rpm']}"
