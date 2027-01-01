"""System window: processor, memory, battery and disks on top, the processes below."""
from __future__ import annotations

import time
from collections import deque
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMenu, QPushButton, QSlider, QTableWidget,
                               QTableWidgetItem, QTabWidget, QToolTip, QVBoxLayout, QWidget)

from . import app as A
from . import block, conns, cpulimit, heatlog, net, sysinfo
from .i18n import T
from .qsafe import QMessageBox, popup
from .sysinfo import Look, Process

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


class Overview(QWidget):
    """Drawn like a terminal monitor"""
    KEEP, ROW = 60, 22

    def __init__(self, name: str):
        super().__init__()
        self.name, self.look = name, Look()
        self.cores: list[deque] = []
        self.temps: list[deque] = []
        self.setMinimumHeight(self.wanted())

    def columns(self) -> int:
        return 2 if len(self.look.cores) <= 16 else 3 if len(self.look.cores) <= 24 else 4

    def wanted(self) -> int:
        n = len(self.look.cores)
        return max(286, 96 + -(-n // self.columns()) * self.ROW)

    def show_look(self, look: Look):
        self.look = look
        if len(self.cores) != len(look.cores):
            self.cores = [deque(maxlen=self.KEEP) for _ in look.cores]
            self.temps = [deque(maxlen=self.KEEP) for _ in look.cores]
        for history, value in zip(self.cores, look.cores):
            history.append(value)
        for history, value in zip(self.temps, look.core_temps):
            history.append(value)
        self.setMinimumHeight(self.wanted())
        self.update()

    # -- drawing

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        width = (self.width() - 12) * 0.58
        self._cpu(p, QRectF(0, 8, width, self.height() - 10))
        x, w = width + 12, self.width() - width - 12
        disks = self.look.disks[:3]
        tall = [30 + 22 * (2 if self.look.swap and self.look.swap.total else 1), 30 + 22 * max(1, len(disks))]
        rest = self.height() - 10 - sum(tall) - 24
        y = 8
        self._memory(p, QRectF(x, y, w, tall[0]))
        y += tall[0] + 12
        self._disks(p, QRectF(x, y, w, tall[1]), disks)
        y += tall[1] + 12
        self._battery(p, QRectF(x, y, w, rest))

    def _box(self, p, r: QRectF, title: str, right: str = "", tint: QColor | None = None):
        p.setBrush(QColor("#10141c"))
        p.setPen(QPen(FRAME, 1))
        p.drawRoundedRect(r, 6, 6)
        p.setFont(A.ui_font(12, True, True))
        fm = p.fontMetrics()
        for text, left in ((title, True), (right, False)):
            if text:
                w = fm.horizontalAdvance(text)
                x = r.left() + 14 if left else r.right() - 14 - w
                p.fillRect(QRectF(x - 5, r.top() - 2, w + 10, 4), QColor("#161b26"))
                p.fillRect(QRectF(x - 5, r.top() + 0.5, w + 10, 3), QColor("#10141c"))
                self._text(p, x, r.top() - 8, w + 2, text, A.TEXT if left or not tint else tint, True)

    @staticmethod
    def _text(p, x, y, w, text, color, bold=False, right=False, size=11):
        p.setFont(A.ui_font(size, bold, True))
        p.setPen(color)
        text = p.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, int(w) + 1)
        p.drawText(QRectF(x, y, w, 16), Qt.AlignmentFlag.AlignVCenter | (Qt.AlignmentFlag.AlignRight if right else Qt.AlignmentFlag.AlignLeft), text)

    @staticmethod
    def _blocks(p, x, y, w, percent, color=load_color, h=9.0):
        """■■■■□□□□"""
        n = max(1, int(w // 8))
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(n):
            on = percent > 0 and i < max(1, round(n * percent / 100))
            p.setBrush(color(100 * (i + 1) / n) if on else EMPTY)
            p.drawRoundedRect(QRectF(x + i * 8, y, 6, h), 1, 1)

    @staticmethod
    def _spark(p, x, y, w, h, values, low, high, color):
        """Newest on the right, a dot line where nothing happens"""
        n = int(w // 4)
        shown = list(values)[-n:]
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(n):
            j = i - (n - len(shown))
            v = shown[j] if j >= 0 else None
            tall = 2.0 if v is None else max(2.0, h * min(1.0, max(0.0, (v - low) / (high - low))))
            p.setBrush(EMPTY if v is None else color(v))
            p.drawRect(QRectF(x + i * 4, y + h - tall, 3, tall))

    def _heat(self, p, right, y, temp):
        if temp is not None:
            self._text(p, right - 46, y, 46, f"{temp:.0f}°C", heat_color(temp), right=True)

    def _cpu(self, p, r: QRectF):
        k = self.look
        self._box(p, r, self.name or "CPU", f"{T['h_temp']} {k.temp:.0f}°C" if k.temp is not None else "",
                  heat_color(k.temp) if k.temp is not None else None)
        x, w, y = r.left() + 12, r.width() - 24, r.top() + 16
        self._text(p, x, y, 34, "CPU", A.TEXT, True)
        self._blocks(p, x + 38, y + 3.5, w - 38 - 46, k.cpu)
        self._text(p, x + w - 44, y, 44, f"{k.cpu:.0f}%", load_color(k.cpu), True, True)
        columns, n = self.columns(), len(k.cores)
        rows, wide = -(-n // columns) if n else 0, w / columns
        for column in range(columns if n else 0):              # what the two numbers mean
            left, room = x + column * wide, wide - (12 if column < columns - 1 else 0)
            self._text(p, left + 30, y + 23, 90, T["h_use"], A.DIM, size=9)
            if k.temp is not None:
                self._text(p, left + room - 90, y + 23, 90, T["h_temp"], A.DIM, right=True, size=9)
        y += 42
        step = min(44.0, max(self.ROW, (r.bottom() - 26 - y) / rows)) if rows else 0
        tall = min(24.0, step - 10)
        for i, value in enumerate(k.cores):
            column, row = divmod(i, rows)
            cx, cy, cw = x + column * wide, y + row * step, wide - (12 if column < columns - 1 else 0)
            temp = k.core_temps[i] if i < len(k.core_temps) else None
            tail = 48 if temp is not None else 0
            self._text(p, cx, cy, 28, f"C{i}", A.TEXT, True)
            room = cw - 30 - 38 - tail - 4
            small = 26 if temp is not None and room > 90 else 0
            self._spark(p, cx + 30, cy + 14 - tall, room - (small + 6 if small else 0), tall, self.cores[i], 0, 100, load_color)
            if small:
                self._spark(p, cx + cw - tail - 38 - small - 4, cy + 14 - tall, small, tall, self.temps[i], 35, 100, heat_color)
            self._text(p, cx + cw - tail - 38, cy, 36, f"{value:.0f}%", load_color(value), right=True)
            self._heat(p, cx + cw, cy, temp)
        if k.ghz:
            self._text(p, x, r.bottom() - 22, w / 2, T["clock"].format(n=f"{k.ghz:.1f}"), A.DIM)
        if k.load:
            self._text(p, x, r.bottom() - 22, w, f"{T['load_avg']}: " + " ".join(f"{v:.2f}" for v in k.load), A.DIM, right=True)

    def _bar_line(self, p, r, y, name, percent, text):
        x, w = r.left() + 12, r.width() - 24
        self._text(p, x, y, 62, name, A.TEXT, True)
        words = w - 66 - 88 - 40
        self._blocks(p, x + 66, y + 3.5, 82, percent)
        self._text(p, x + 66 + 80, y, 40, f"{percent:.0f}%", load_color(percent), True, True)
        self._text(p, x + w - words, y, words, text, A.DIM, right=True, size=10)

    def _memory(self, p, r):
        self._box(p, r, T["ram"])
        for i, (name, m) in enumerate((("RAM", self.look.memory), (T["swap"], self.look.swap))):
            if m and m.total:
                free = getattr(m, "available", m.free if name != "RAM" else 0)
                self._bar_line(p, r, r.top() + 14 + 22 * i, name, m.percent,
                               T["free_of"].format(free=net.human_size(free), total=net.human_size(m.total)))

    def _disks(self, p, r, disks):
        self._box(p, r, T["disk"])
        for i, d in enumerate(disks):
            name = d.path if len(d.path) < 9 else d.path.rstrip("/\\").replace("\\", "/").rsplit("/", 1)[-1]
            self._bar_line(p, r, r.top() + 14 + 22 * i, name, d.percent,
                           T["free_of"].format(free=net.human_size(d.free), total=net.human_size(d.total)))

    def battery_lines(self) -> list[tuple[str, QColor]]:
        b = self.look.battery
        if not b:
            return [(T["b_none"], A.DIM)]
        if b.state == "full":
            first = T["b_full"]
        elif b.hours is None:
            first = T["b_wait"]
        else:
            first = T["b_left" if b.state == "discharging" else "b_until"].format(time=hours(b.hours))
        if b.watts:
            first += f"  ·  {b.watts:.1f} W"
        low = b.state == "discharging" and (b.percent <= 15 or (b.hours is not None and b.hours < 0.5))
        lines = [(first, A.WARN if low else A.TEXT)]
        if b.health is not None:
            health = b.real_health
            color = A.MAYBE if health is None else A.GOOD if health >= 80 else A.MAYBE if health >= 60 else A.WARN
            word = T["b_unsure"] if health is None else T["b_health"].format(n=T.percent(round(health))) + (f" ({T['b_measured']})" if b.measured else "")
            lines.append(("  ·  ".join([word] + ([T["b_cycles"].format(n=b.cycles)] if b.cycles else [])), color))
            if health is None:
                lines.append((T["b_claims"].format(n=T.percent(round(b.health)), c=b.cycles), A.DIM))
                lines.append((T["b_measure"], A.DIM))
            else:
                lines.append((T["b_new"].format(full=f"{b.measured or b.full_wh:.0f}", new=f"{b.new_wh:.0f}"), A.DIM))
        return lines

    def _battery(self, p, r):
        b = self.look.battery
        self._box(p, r, T["battery"], f"{b.percent:.0f}%" if b else "")
        x, y, w = r.left() + 12, r.top() + 14, r.width() - 24
        if b:
            self._blocks(p, x, y + 3, w, b.percent, lambda _: A.WARN if b.percent <= 15 else A.MAYBE if b.percent <= 30 else A.GOOD, 10)
            y += 20
        for text, color in self.battery_lines():
            if y + 14 < r.bottom():
                self._text(p, x, y, w, text, color)
                y += 17


PERIODS = ((1, 600), (7, 3600), (30, 6 * 3600), (365, 86400))         # days, seconds per point


class Scale:
    """What the chart and the bars measure"""

    def __init__(self, low, high, ticks, color, unit, short, edges):
        self.low, self.high, self.ticks, self.color, self.unit, self.short, self.edges = low, high, ticks, color, unit, short, edges

    def bands(self) -> list[tuple[str, QColor]]:
        """(name, color) of each stretch between the edges"""
        e = self.edges
        names = ["< " + self.unit(e[0]), *(self.unit(f"{a}–{b}") for a, b in zip(e, e[1:])), "≥ " + self.unit(e[-1])]
        middle = [(a + b) / 2 for a, b in zip((e[0] - 10, *e), (*e, e[-1] + 10))]
        return [(n, self.color(m)) for n, m in zip(names, middle)]


HEAT = Scale(30, 105, (40, 60, 80, 100), heat_color, lambda v: f"{v} °C", lambda v: f"{v}°", heatlog.EDGES)
LOAD = Scale(0, 100, (0, 25, 50, 75, 100), load_color, lambda v: T.percent(v), lambda v: T.percent(v), heatlog.LOAD_EDGES)


class HeatChart(QWidget):
    """Lowest, average and highest value over time"""
    LEFT, BOTTOM = 40, 22

    def __init__(self, scale: Scale = HEAT):
        super().__init__()
        self.scale = scale
        self.parts, self.days, self.step, self.limit = [], 1, 600, 0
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

    def mouseMoveEvent(self, e):
        at = e.position().x()
        near = min(self.parts, key=lambda q: abs(self.x(q.start + self.step / 2) - at), default=None)
        if near and abs(self.x(near.start + self.step / 2) - at) < 12:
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
        total, room = sum(self.spent) or 1, self.width() - 72 - 150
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
            text = f"{T.percent(round(100 * share))}  ·  {hours(seconds / 3600)}" if seconds else "—"
            p.drawText(QRectF(72 + room + 10, y, 140, 16), Qt.AlignmentFlag.AlignVCenter, text)


class Report(QWidget):
    """Chart, bars and a verdict about one of the two records; saving and copying always take both."""
    scale, spent, lines, sure = HEAT, "t_spent", "t_lines", "t_clear"
    limit_wanted = Signal()

    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel = panel
        self.period = QComboBox()
        self.period.addItems(T["heat_periods"].split("|"))
        self.period.currentIndexChanged.connect(self.choose)
        self.facts, self.verdict, title, note = QLabel(), QLabel(), QLabel(T[self.spent]), QLabel(T[self.lines])
        self.facts.setTextFormat(Qt.TextFormat.RichText)
        self.chart, self.bands = HeatChart(self.scale), HeatBands(self.scale)
        self.limit = QPushButton(T["l_open"])
        copy, save, clear = (QPushButton(T[k]) for k in ("copyreport", "c_save", "t_delete"))
        top, low = QHBoxLayout(), QHBoxLayout()
        top.addWidget(self.period)
        top.addWidget(self.facts, 1)
        for button, work in ((self.limit, self.limit_wanted.emit), (copy, lambda: QApplication.clipboard().setText(self.text())), (save, self.save), (clear, self.clear)):
            button.setAutoDefault(False)
            button.clicked.connect(lambda *_, w=work: w())
            low.addWidget(button)
        low.insertStretch(1)
        box = QVBoxLayout(self)
        box.addLayout(top)
        box.addWidget(self.verdict)
        box.addWidget(self.chart, 1)
        box.addWidget(note)
        box.addWidget(title)
        box.addWidget(self.bands)
        box.addLayout(low)
        self.fill()

    def log(self) -> heatlog.HeatLog:
        raise NotImplementedError

    def choose(self, i: int):
        self.panel.cfg.setValue("heat_period", i)
        self.fill()

    def clear(self):
        if QMessageBox.question(self, "SysNet Monitoring", T[self.sure]) == QMessageBox.StandardButton.Yes:
            self.log().clear()
            self.fill()

    def fill(self):
        i = self.panel.cfg.value("heat_period", 0, int) % len(PERIODS)         # the same in both reports
        if i != self.period.currentIndex():
            self.period.blockSignals(True)
            self.period.setCurrentIndex(i)
            self.period.blockSignals(False)
        days, step = PERIODS[i]
        total, parts = self.log().report(days, step)
        self.chart.show_parts(parts, days, step, self.alarm())
        self.bands.show_spent(total.spent)
        self.facts.setText("&nbsp;&nbsp; ".join(f"{name}: <b style='color:{color.name()}'>{value}</b>" for name, value, color in self.cells(total)) if total.seconds else "")
        self.verdict.setText(self.judge(total) if total.seconds else self.empty())

    def alarm(self) -> float:
        return 0

    def empty(self) -> str:
        return T["t_empty"]

    def cells(self, total):
        """(name, value, color) for the line on top"""
        k, hot = self.scale, self.hot(total)
        return ([(T[key], k.unit(round(v)), k.color(v)) for key, v in (("t_mean", total.mean), ("t_high", total.high), ("t_low", total.low))]
                + [(self.hot_name(), hours(hot / 3600) or "—", A.WARN if hot else A.TEXT), (T["t_on"], hours(total.seconds / 3600), A.TEXT)])

    # -- both records as a text or a file

    def records(self):
        days, step = PERIODS[self.period.currentIndex()]
        return days, self.panel.heat_log.report(days, step), self.panel.load_log.report(days, step)

    def text(self) -> str:
        days, heat, load = self.records()
        now = time.time()
        first, last = (datetime.fromtimestamp(t).strftime("%d.%m.%Y %H:%M") for t in (now - days * 86400, now))
        limit = cpulimit.now()
        lines = [f"SysNet Monitoring — {T['c_report']} ({self.period.currentText()}, {first} – {last})",
                 "  ·  ".join(x for x in (self.panel.cpu_name, T["l_button"].format(n=T.percent(limit)).rstrip("…") if limit else "") if x)]
        for name, kind, (total, _) in ((T["c_use"], LoadReport, load), (T["h_temp"], HeatReport, heat)):
            lines += ["", name]
            if not total.seconds:
                lines.append("  " + T["t_empty"])
                continue
            unit = kind.scale.unit
            lines.append("  " + ", ".join(f"{T[key]} {unit(round(v))}" for key, v in (("t_mean", total.mean), ("t_high", total.high), ("t_low", total.low)))
                         + f", {T['t_on']} {hours(total.seconds / 3600)}")
            lines += [f"  {band}: {T.percent(round(100 * s / total.seconds))}  ({hours(s / 3600)})" for (band, _), s in zip(kind.scale.bands(), total.spent) if s]
        return "\n".join(lines)

    def save(self):
        path, kind = QFileDialog.getSaveFileName(self, "SysNet Monitoring", str(Path.home() / "sysnet-processor.csv"), "CSV (*.csv);;JSON (*.json)")
        if path:
            try:
                self.write(Path(path), "json" in kind)
            except OSError as e:
                QMessageBox.warning(self, "SysNet Monitoring", str(e))

    def write(self, path: Path, as_json=False):
        days, heat, load = self.records()
        if path.suffix.lower() not in (".csv", ".json"):
            path = path.with_name(path.name + (".json" if as_json else ".csv"))
        elif as_json and path.name == "sysnet-processor.csv":         # the suggested name, but the other kind was chosen
            path = path.with_suffix(".json")
        path.write_text(heatlog.to_json(heat, load, days, processor=self.panel.cpu_name, processor_limit_percent=cpulimit.now())
                        if path.suffix.lower() == ".json" else heatlog.to_csv(heat[1], load[1]), encoding="utf-8")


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


class LimitPage(QWidget):
    """The highest speed of the processor: raise it, lower it, and what that means"""
    PRESETS = (50, 70, 85, 100)

    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.top = panel, cpulimit.top_ghz()
        self.touched, self.waiting = False, False
        ask, self.value, self.speed, self.state = QLabel(T["l_ask"]), QLabel(), QLabel(), QLabel()
        ask.setStyleSheet("color: #eef2f7; font-size: 14px; font-weight: 600;")
        self.value.setMinimumWidth(86)
        self.state.setWordWrap(True)
        self.slider = QSlider(Qt.Orientation.Horizontal)
        self.slider.setRange(block.SLOWEST // cpulimit.STEP, 100 // cpulimit.STEP)
        self.slider.setPageStep(2)
        self.slider.setMinimumHeight(24)
        self.slider.valueChanged.connect(self.moved)
        self.less, self.more = QPushButton("−"), QPushButton("+")
        self.less.clicked.connect(lambda: self.slider.setValue(self.slider.value() - 1))
        self.more.clicked.connect(lambda: self.slider.setValue(self.slider.value() + 1))
        self.apply, self.off = QPushButton(T["l_apply"]), QPushButton(T["l_off"])
        self.apply.clicked.connect(lambda: self.set(self.wanted()))
        self.off.clicked.connect(lambda: self.set(100))
        self.presets = [QPushButton(f"{name} {T.percent(n)}") for name, n in zip(T["l_names"].split("|"), self.PRESETS)]
        line, row = QHBoxLayout(), QHBoxLayout()
        for w in (self.less, self.slider, self.more, self.value):
            line.addWidget(w, 1 if w is self.slider else 0)
        for b, n in zip(self.presets, self.PRESETS):
            b.clicked.connect(lambda *_, n=n: self.slider.setValue(n // cpulimit.STEP))
            row.addWidget(b)
        row.addWidget(self.speed, 1)
        row.addWidget(self.apply)
        row.addWidget(self.off)
        for b in (self.less, self.more, self.apply, self.off, *self.presets):
            b.setAutoDefault(False)
        for b, name in ((self.less, "−"), (self.more, "+")):
            b.setFixedWidth(44)
            b.setStyleSheet("font-size: 16px; font-weight: 700; padding: 4px;")
            b.setAccessibleName(name)
        box = QVBoxLayout(self)
        box.setSpacing(9)
        for part in (ask, line, row, self.state):
            (box.addLayout if isinstance(part, QHBoxLayout) else box.addWidget)(part)
        one = block.cpu_files()[0] if not cpulimit.WIN else None
        for key in ("l_what", "l_why", "l_which", "l_stays_windows" if cpulimit.WIN else "l_stays" if one else "l_stays_linux"):
            text = QLabel(T[key])
            text.setTextFormat(Qt.TextFormat.RichText)
            text.setWordWrap(True)
            text.setStyleSheet("color: #c9d3e0;")
            box.addWidget(text)
        self.command = QLabel()
        self.command.setTextFormat(Qt.TextFormat.PlainText)
        self.command.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.command.setStyleSheet("background: #10141c; color: #c9d3e0; font-family: monospace; padding: 6px;")
        self.command.setVisible(one is not None)
        box.addWidget(self.command)
        box.addStretch()
        self.now = self.kept = None
        self.fill()

    def wanted(self) -> int:
        return self.slider.value() * cpulimit.STEP

    def fill(self):
        """Looks again at what applies"""
        self.now, self.kept = cpulimit.now(), cpulimit.kept()
        if not self.touched and self.now:
            self.slider.blockSignals(True)
            self.slider.setValue(round((self.kept or self.now) / cpulimit.STEP))
            self.slider.blockSignals(False)
        self.name()

    def moved(self, _):
        self.touched = True
        self.name()

    def name(self):
        n, can, busy = self.wanted(), self.now is not None, self.waiting or self.panel.block_busy
        self.value.setText(T.percent(n))
        self.value.setStyleSheet(f"color: {(A.GOOD if n < 100 else A.TEXT).name()}; font-size: 22px; font-weight: 700;")
        self.speed.setText(T["l_ghz"].format(n=f"{self.top * n / 100:.1f}", top=f"{self.top:.1f}") if self.top and can else "")
        self.command.setText(f"echo {n} | sudo tee /sys/devices/system/cpu/intel_pstate/max_perf_pct")
        off = self.now is not None and abs(self.now - (self.kept or 100)) > 2
        for w in (self.slider, *self.presets):
            w.setEnabled(can and not busy)
        self.less.setEnabled(can and not busy and self.slider.value() > self.slider.minimum())
        self.more.setEnabled(can and not busy and self.slider.value() < self.slider.maximum())
        self.apply.setEnabled(can and not busy and (n != (self.kept or 100) or off))
        self.off.setEnabled(can and not busy and bool(self.kept or off))
        show = T.percent
        if not can:
            text, color = T["l_cannot"], A.MAYBE
        elif busy:
            text, color = T["block_wait"], A.MAYBE
        elif self.kept and off:
            text, color = T["l_changed"].format(n=show(self.kept), now=show(self.now)), A.MAYBE
        elif self.kept:
            text, color = T["l_kept"].format(n=show(self.kept)), A.GOOD
        elif off:
            text, color = T["l_strange"].format(n=show(self.now)), A.MAYBE
        else:
            text, color = T["l_none"], A.DIM
        self.state.setText(text)
        self.state.setStyleSheet(f"color: {color.name()};")

    def set(self, percent: int):
        if self.waiting or self.panel.block_busy:
            return
        if cpulimit.WIN:
            ok, error = cpulimit.set_windows(percent)
            if not ok:
                QMessageBox.warning(self, "SysNet Monitoring", f"{T['root_failed']}: {error}")
            self.done(ok)
            return
        self.waiting = True
        self.panel.root_step("cpu", str(percent) if percent < 100 else "off", after=self.done)
        self.name()

    def done(self, ok: bool):
        self.waiting = False
        if ok:
            self.touched = False
        self.fill()


class Meterbar(QTableWidgetItem):
    """Sorts by its number"""

    def __init__(self, text: str, value: float):
        super().__init__(text)
        self.value = value
        self.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

    def __lt__(self, other):
        return self.value < getattr(other, "value", 0)


class SystemWindow(QDialog):
    def __init__(self, panel: A.Panel, search: str = ""):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["sys_title"])
        self.resize(980, 800)
        self.view = Overview(panel.cpu_name)
        self.search = QLineEdit(search)
        self.search.setPlaceholderText(T["proc_search"])
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.fill)
        self.by_program = QCheckBox(T["proc_group"])
        self.by_program.setChecked(panel.cfg.value("group_processes", True, bool))
        self.by_program.toggled.connect(self.regroup)
        self.count = QLabel()
        self.table = A.HistoryWindow._table(T["proc_cols"], stretch=0)
        head = self.table.horizontalHeader()
        for x, wide in enumerate((0, 80, 120, 80, 90, 110, 90)):       # fixed: measuring every cell each time costs a lot
            if wide:
                head.setSectionResizeMode(x, QHeaderView.ResizeMode.Interactive)
                self.table.setColumnWidth(x, wide)
        head.setSortIndicatorShown(True)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(3, Qt.SortOrder.DescendingOrder)
        self.table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.open_menu)
        self.table.itemSelectionChanged.connect(self.name_buttons)
        self.table.cellDoubleClicked.connect(lambda *_: self.details())
        self.stop, self.force = QPushButton(T["proc_end"]), QPushButton(T["proc_kill"])
        self.stop.clicked.connect(lambda: self.end(False))
        self.force.clicked.connect(lambda: self.end(True))
        close = QPushButton(T["close"])
        close.clicked.connect(self.close)
        top, bottom = QHBoxLayout(), QHBoxLayout()
        top.addWidget(self.search, 1)
        top.addWidget(self.by_program)
        top.addWidget(self.count)
        for b in (self.stop, self.force, close):
            b.setAutoDefault(False)
        bottom.addWidget(self.stop)
        bottom.addWidget(self.force)
        bottom.addStretch()
        bottom.addWidget(close)
        page = QWidget()
        inner = QVBoxLayout(page)
        inner.addLayout(top)
        inner.addWidget(self.table, 1)
        self.report, self.load_report, self.limit_page = HeatReport(panel), LoadReport(panel), LimitPage(panel)
        for report in (self.report, self.load_report):
            report.limit_wanted.connect(lambda: self.tabs.setCurrentWidget(self.limit_page))
        self.tabs = QTabWidget()
        for part, name in zip((page, self.report, self.load_report, self.limit_page), T["sys_tabs"].split("|")):
            self.tabs.addTab(part, name)
        self.tabs.currentChanged.connect(self.changed_tab)
        box = QVBoxLayout(self)
        box.addWidget(self.view)
        box.addWidget(self.tabs, 1)
        box.addLayout(bottom)
        self._tick = A.timer(self, 60_000)
        self._tick.timeout.connect(self.look_again)
        self._tick.start()
        self.processes: list[Process] = []
        self.paused = False
        if panel.system:
            self.show_look(panel.system)
        self.name_buttons()

    def changed_tab(self, i: int):
        for b in (self.stop, self.force):
            b.setVisible(i == 0)
        self.look_again()

    def look_again(self):
        """Only what is visible; the processes come by themselves"""
        seen = self.tabs.currentWidget()
        if seen in (self.report, self.load_report):
            limit = cpulimit.now()
            seen.limit.setText(T["l_button"].format(n=T.percent(limit)) if limit else T["l_open"])
            seen.fill()
        elif seen is self.limit_page:
            seen.fill()

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)
        self.panel.watch_system(False)

    def show_look(self, look: Look):
        self.view.show_look(look)
        if look.processes is not None:
            self.processes = look.processes
            self.fill()

    def regroup(self, on: bool):
        self.panel.cfg.setValue("group_processes", on)
        self.table.clearSelection()
        self.fill()

    def rows(self) -> list[tuple[str, list[Process]]]:
        """(key that survives an update, processes in this row)"""
        word = self.search.text().strip().lower()
        found = [p for p in self.processes if not word or word in p.name.lower() or word in p.user.lower() or word == str(p.pid)]
        if self.by_program.isChecked():
            return [(g.name, g.members) for g in sysinfo.group(found)]
        return [(f"{p.pid} {p.start}", [p]) for p in found]

    def fill(self):
        if self.paused:
            return
        t, chosen, seen = self.table, set(self.chosen_keys()), t_scroll(self.table)
        rows = self.rows()
        self.count.setText(T["proc_count"].format(n=sum(len(m) for _, m in rows)))
        t.setUpdatesEnabled(False)
        t.blockSignals(True)
        t.setSortingEnabled(False)
        t.setRowCount(len(rows))
        for y, (key, members) in enumerate(rows):
            first, cpu, memory = members[0], sum(p.cpu for p in members), sum(p.memory for p in members)
            many = len(members) > 1
            users = sorted({p.user for p in members})
            name = QTableWidgetItem(f"{first.name}  ×{len(members)}" if many else first.name)
            name.setData(Qt.ItemDataRole.UserRole, key)
            states = {p.state for p in members}
            items = [name, Meterbar("—" if many else str(first.pid), min(p.pid for p in members)),
                     QTableWidgetItem(users[0].rsplit("\\", 1)[-1] + (" …" if len(users) > 1 else "")), Meterbar(f"{cpu:.1f}%", cpu),
                     Meterbar(net.human_size(memory), memory), Meterbar(str(sum(p.threads for p in members)), sum(p.threads for p in members)),
                     QTableWidgetItem("running" if "running" in states else "zombie" if states == {"zombie"} else first.state)]
            if cpu >= 1:
                items[3].setForeground(load_color(min(100, cpu * 2)))
            for x, item in enumerate(items):
                t.setItem(y, x, item)
        t.setSortingEnabled(True)
        t.clearSelection()
        if chosen:
            t.setSelectionMode(QTableWidget.SelectionMode.MultiSelection)
            for y in range(t.rowCount()):
                if t.item(y, 0).data(Qt.ItemDataRole.UserRole) in chosen:
                    t.selectRow(y)
            t.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        t.verticalScrollBar().setValue(seen)
        t.blockSignals(False)
        t.setUpdatesEnabled(True)
        self.name_buttons()

    def chosen_keys(self) -> list[str]:
        return [self.table.item(i.row(), 0).data(Qt.ItemDataRole.UserRole) for i in self.table.selectionModel().selectedRows()]

    def chosen(self) -> list[Process]:
        keys = set(self.chosen_keys())
        return [p for key, members in self.rows() if key in keys for p in members]

    def name_buttons(self):
        on = bool(self.table.selectionModel().selectedRows())
        self.stop.setEnabled(on)
        self.force.setEnabled(on)

    def flow(self) -> conns.Flow | None:
        found = self.chosen()
        if not found:
            return None
        p = max(found, key=lambda p: p.cpu)
        return conns.Flow(p.name, "", "", 0, pid=p.pid, exe=conns.Connections._exe(p.pid) if conns.LINUX else "", user=p.user)

    def details(self):
        if f := self.flow():
            self.panel.show_details(f)

    def build_menu(self) -> QMenu:
        m, f = QMenu(self), self.flow()
        m.addAction(T["what"]).triggered.connect(self.details)
        if f:
            self.panel.add_app_block(m, f, self)
        m.addSeparator()
        m.addAction(T["proc_end"]).triggered.connect(lambda: self.end(False))
        m.addAction(T["proc_kill"]).triggered.connect(lambda: self.end(True))
        return m

    def open_menu(self, pos):
        if self.table.rowAt(pos.y()) >= 0 and self.chosen():
            self.paused = True               # the list stands still while its menu is open
            popup(self.build_menu(), self.table.viewport().mapToGlobal(pos))
            self.paused = False

    def end(self, force: bool):
        found = self.chosen()
        if not found:
            return
        names = list(dict.fromkeys(p.name for p in found))
        name = ", ".join(names[:3]) + (" …" if len(names) > 3 else "")
        if len(found) > len(names):
            name += f" (×{len(found)})"
        words = [T["proc_ask_kill" if force else "proc_ask"].format(name=name)]
        words += [T["proc_session"].format(name=n) for n in names if sysinfo.SESSION.fullmatch(n)][:2]
        foreign = [p for p in found if not p.mine]
        if foreign and block.supported():
            words.append(T["proc_root"])
        self.paused = True
        yes = QMessageBox.question(self, "SysNet Monitoring", "\n\n".join(words)) == QMessageBox.StandardButton.Yes
        self.paused = False
        if yes:
            self.panel.end_processes(found, force, self)


def t_scroll(table: QTableWidget) -> int:
    return table.verticalScrollBar().value()
